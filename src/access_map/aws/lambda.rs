//! Lambda ListFunctions protocol fields consumed by access-map inventory.

use std::{borrow::Cow, iter::Peekable};

use aws_smithy_json::deserialize::{
    JsonTokenIterator, Token,
    error::DeserializeError,
    json_token_iter,
    token::{expect_start_object, expect_string_or_null, skip_value},
};
use aws_smithy_runtime_api::{box_error::BoxError, client::orchestrator::HttpRequest};

use super::inventory::{EndpointRules, Operation, rest_json_error, rest_page_request};

pub(super) const LIST_FUNCTIONS: Operation<Page> = Operation {
    service_id: "Lambda",
    signing_name: "lambda",
    action: "ListFunctions",
    endpoint: EndpointRules::Regional,
    sensitive_output: true,
    request,
    parse_page,
    parse_error: rest_json_error,
};

#[derive(Debug, Default)]
pub(super) struct Page {
    pub(super) function_arns: Vec<String>,
    pub(super) next_token: Option<String>,
}

fn request(next_token: Option<String>) -> Result<HttpRequest, BoxError> {
    rest_page_request("/2015-03-31/functions", "Marker", next_token)
}

type Tokens<'a> = Peekable<JsonTokenIterator<'a>>;

fn parse_page(body: &[u8]) -> Result<Page, BoxError> {
    let mut page = Page::default();
    if body.is_empty() {
        return Ok(page);
    }

    let mut tokens = json_token_iter(body).peekable();
    expect_start_object(tokens.next())?;
    while let Some(field) = next_key(&mut tokens)? {
        match field.as_ref() {
            "Functions" => page.function_arns = function_arns(&mut tokens)?,
            "NextMarker" => page.next_token = read_string(&mut tokens)?,
            _ => skip_value(&mut tokens)?,
        }
    }
    if tokens.next().is_some() {
        return Err(DeserializeError::custom("unexpected data after Lambda page").into());
    }
    Ok(page)
}

fn function_arns(tokens: &mut Tokens<'_>) -> Result<Vec<String>, DeserializeError> {
    match tokens.next().transpose()? {
        Some(Token::ValueNull { .. }) => return Ok(Vec::new()),
        Some(Token::StartArray { .. }) => {}
        _ => return Err(DeserializeError::custom("expected array or null for Functions")),
    }

    let mut arns = Vec::new();
    // Ignore other Lambda configuration fields, which can contain sensitive data.
    while !matches!(tokens.peek(), Some(Ok(Token::EndArray { .. }))) {
        expect_start_object(tokens.next())?;
        let mut arn = None;
        while let Some(field) = next_key(tokens)? {
            if field == "FunctionArn" {
                arn = read_string(tokens)?;
            } else {
                skip_value(tokens)?;
            }
        }
        arns.extend(arn);
    }
    tokens.next();
    Ok(arns)
}

fn next_key<'a>(tokens: &mut Tokens<'a>) -> Result<Option<Cow<'a, str>>, DeserializeError> {
    match tokens.next().transpose()? {
        Some(Token::ObjectKey { key, .. }) => Ok(Some(key.to_unescaped()?)),
        Some(Token::EndObject { .. }) => Ok(None),
        _ => Err(DeserializeError::custom("expected object key or end of object")),
    }
}

fn read_string(tokens: &mut Tokens<'_>) -> Result<Option<String>, DeserializeError> {
    match expect_string_or_null(tokens.next())? {
        Some(value) => Ok(Some(value.to_unescaped()?.into_owned())),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lambda_get_uses_rest_path_and_encodes_the_marker() {
        let initial = request(None).unwrap();
        assert_eq!(initial.method(), "GET");
        assert_eq!(initial.uri(), "/2015-03-31/functions");
        assert_eq!(initial.body().bytes().unwrap(), b"");
        assert!(initial.headers().get("content-type").is_none());

        let next = request(Some("next+page &x".into())).unwrap();
        assert_eq!(next.uri(), "/2015-03-31/functions?Marker=next%2Bpage%20%26x");
    }

    #[test]
    fn lambda_only_retains_function_arns_and_the_last_cursor() {
        let page = parse_page(
            br#"{
                "Functions": [
                    {"FunctionArn": "arn:aws:lambda:us-west-2:123456789012:function:first"},
                    {"Ignored": {"FunctionArn": "nested"}},
                    {"FunctionArn": "replaced", "FunctionArn": "arn:aws:lambda:us-west-2:123456789012:function:second"},
                    {"FunctionArn": null}
                ],
                "NextMarker": "replaced",
                "NextMarker": "next\u002bpage"
            }"#,
        )
        .unwrap();
        assert_eq!(
            page.function_arns,
            [
                "arn:aws:lambda:us-west-2:123456789012:function:first",
                "arn:aws:lambda:us-west-2:123456789012:function:second"
            ],
        );
        assert_eq!(page.next_token.as_deref(), Some("next+page"));
        assert!(parse_page(br#"{"Functions":null}"#).unwrap().function_arns.is_empty());
        assert!(parse_page(b"").unwrap().function_arns.is_empty());
        assert!(parse_page(br#"{"Functions":[null]}"#).is_err());
        assert!(parse_page(br#"{"NextMarker":false}"#).is_err());
    }
}

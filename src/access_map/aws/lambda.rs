//! Lambda ListFunctions protocol fields consumed by access-map inventory.

use aws_smithy_runtime_api::{box_error::BoxError, client::orchestrator::HttpRequest};

use super::inventory::{
    EndpointRules, Operation, aws_opt_object_vec, aws_opt_string, parse_aws_json_object,
    rest_json_error, rest_page_request,
};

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

fn parse_page(body: &[u8]) -> Result<Page, BoxError> {
    let obj = parse_aws_json_object(body)?;
    let mut function_arns = Vec::new();
    for entry in aws_opt_object_vec(&obj, "Functions")? {
        if let Some(arn) = aws_opt_string(entry, "FunctionArn")? {
            function_arns.push(arn);
        }
    }
    let next_token = aws_opt_string(&obj, "NextMarker")?;
    Ok(Page { function_arns, next_token })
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

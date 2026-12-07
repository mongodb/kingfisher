//! SSM DescribeParameters protocol fields consumed by access-map inventory.

use aws_smithy_runtime_api::{box_error::BoxError, client::orchestrator::HttpRequest};
use serde::Deserialize;

use super::inventory::{
    EndpointRules, JsonObject, Operation, aws_json_request, json_1_1_error, parse_json_object,
};

pub(super) const DESCRIBE_PARAMETERS: Operation<Page> = Operation {
    service_id: "SSM",
    signing_name: "ssm",
    action: "DescribeParameters",
    endpoint: EndpointRules::GovCloudFips,
    sensitive_output: false,
    request: serialize_request,
    parse_page,
    parse_error: json_1_1_error,
};

#[derive(Debug, Default)]
pub(super) struct Page {
    pub(super) parameter_names: Vec<String>,
    pub(super) next_token: Option<String>,
}

pub(super) fn serialize_request(next_token: Option<String>) -> Result<HttpRequest, BoxError> {
    aws_json_request(
        "application/x-amz-json-1.1",
        "AmazonSSM.DescribeParameters",
        "NextToken",
        next_token,
    )
}

pub(super) fn parse_page(body: &[u8]) -> Result<Page, BoxError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Response {
        parameters: Option<Vec<JsonObject<Parameter>>>,
        next_token: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Parameter {
        name: Option<String>,
    }

    let response: Response = parse_json_object(body)?;
    Ok(Page {
        parameter_names: response
            .parameters
            .unwrap_or_default()
            .into_iter()
            .filter_map(|JsonObject(parameter)| parameter.name)
            .collect(),
        next_token: response.next_token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_ssm_json_1_1_with_only_the_pagination_token() {
        for (token, expected) in
            [(None, "{}"), (Some("next\"+page".into()), r#"{"NextToken":"next\"+page"}"#)]
        {
            let request = serialize_request(token).unwrap();
            assert_eq!(request.method(), "POST");
            assert_eq!(request.uri(), "/");
            assert_eq!(request.headers().get("content-type"), Some("application/x-amz-json-1.1"));
            assert_eq!(request.headers().get("x-amz-target"), Some("AmazonSSM.DescribeParameters"));
            assert_eq!(request.body().bytes(), Some(expected.as_bytes()));
        }
    }

    #[test]
    fn keeps_parameter_names_and_the_next_token_in_response_order() {
        let page = parse_page(
            br#"{
                "Parameters": [
                    {"Name":"/first", "Type":"SecureString"},
                    {"ARN":"arn:aws:ssm:us-east-1:123456789012:parameter/no-name"},
                    {"Name":null},
                    {"Name":"/second"}
                ],
                "NextToken":"next+page"
            }"#,
        )
        .unwrap();
        assert_eq!(page.parameter_names, ["/first", "/second"]);
        assert_eq!(page.next_token.as_deref(), Some("next+page"));
        for body in [b"".as_slice(), b"{}", br#"{"Parameters":null,"NextToken":null}"#] {
            let empty = parse_page(body).unwrap();
            assert!(empty.parameter_names.is_empty());
            assert_eq!(empty.next_token, None);
        }
        for invalid in [
            b"[]".as_slice(),
            br#"{"Parameters":[["not-an-object"]]}"#,
            br#"{"Parameters":[{"Name":32}]}"#,
        ] {
            assert!(parse_page(invalid).is_err());
        }
    }
}

//! AWS JSON inventory request and response fields used by the access map.

use aws_smithy_runtime_api::box_error::BoxError;
use serde::Deserialize;

use super::inventory::{
    EndpointRules, JsonObject, Operation, aws_json_request, json_1_0_error,
    json_1_0_query_compatible_error, json_1_1_error, parse_json_object,
};

const JSON_1_0: &str = "application/x-amz-json-1.0";
const JSON_1_1: &str = "application/x-amz-json-1.1";

pub(super) const LIST_TABLES: Operation<Page<String>> = Operation {
    service_id: "DynamoDB",
    signing_name: "dynamodb",
    action: "ListTables",
    endpoint: EndpointRules::DynamoDb,
    sensitive_output: false,
    request: |token| {
        aws_json_request(JSON_1_0, "DynamoDB_20120810.ListTables", "ExclusiveStartTableName", token)
    },
    parse_page: parse_tables,
    parse_error: json_1_0_error,
};

pub(super) const LIST_KEYS: Operation<Page<KmsKey>> = Operation {
    service_id: "KMS",
    signing_name: "kms",
    action: "ListKeys",
    endpoint: EndpointRules::Regional,
    sensitive_output: false,
    request: |token| aws_json_request(JSON_1_1, "TrentService.ListKeys", "Marker", token),
    parse_page: parse_keys,
    parse_error: json_1_1_error,
};

pub(super) const LIST_SECRETS: Operation<Page<String>> = Operation {
    service_id: "Secrets Manager",
    signing_name: "secretsmanager",
    action: "ListSecrets",
    endpoint: EndpointRules::SecretsManager,
    sensitive_output: false,
    request: |token| aws_json_request(JSON_1_1, "secretsmanager.ListSecrets", "NextToken", token),
    parse_page: parse_secrets,
    parse_error: json_1_1_error,
};

pub(super) const DESCRIBE_REPOSITORIES: Operation<Page<String>> = Operation {
    service_id: "ECR",
    signing_name: "ecr",
    action: "DescribeRepositories",
    endpoint: EndpointRules::Ecr,
    sensitive_output: false,
    request: |token| {
        aws_json_request(
            JSON_1_1,
            "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories",
            "nextToken",
            token,
        )
    },
    parse_page: parse_repositories,
    parse_error: json_1_1_error,
};

pub(super) const LIST_QUEUES: Operation<Page<String>> = Operation {
    service_id: "SQS",
    signing_name: "sqs",
    action: "ListQueues",
    endpoint: EndpointRules::GovCloudFips,
    sensitive_output: false,
    request: |token| {
        let mut request = aws_json_request(JSON_1_0, "AmazonSQS.ListQueues", "NextToken", token)?;
        request.headers_mut().insert("x-amzn-query-mode", "true");
        Ok(request)
    },
    parse_page: parse_queues,
    parse_error: json_1_0_query_compatible_error,
};

#[derive(Debug)]
pub(super) struct Page<Item> {
    pub(super) items: Vec<Item>,
    pub(super) next_token: Option<String>,
}

#[derive(Debug)]
pub(super) struct KmsKey {
    pub(super) id: String,
    pub(super) arn: Option<String>,
}

fn parse_tables(body: &[u8]) -> Result<Page<String>, BoxError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Response {
        table_names: Option<Vec<String>>,
        last_evaluated_table_name: Option<String>,
    }

    let response: Response = parse_json_object(body)?;
    Ok(Page {
        items: response.table_names.unwrap_or_default(),
        next_token: response.last_evaluated_table_name,
    })
}

fn parse_keys(body: &[u8]) -> Result<Page<KmsKey>, BoxError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Key {
        key_id: Option<String>,
        key_arn: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Response {
        keys: Option<Vec<JsonObject<Key>>>,
        next_marker: Option<String>,
    }

    let response: Response = parse_json_object(body)?;
    let items = response
        .keys
        .unwrap_or_default()
        .into_iter()
        .filter_map(|JsonObject(key)| key.key_id.map(|id| KmsKey { id, arn: key.key_arn }))
        .collect();
    Ok(Page { items, next_token: response.next_marker })
}

fn parse_secrets(body: &[u8]) -> Result<Page<String>, BoxError> {
    #[derive(Deserialize)]
    struct Secret {
        #[serde(rename = "ARN")]
        arn: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Response {
        secret_list: Option<Vec<JsonObject<Secret>>>,
        next_token: Option<String>,
    }

    let response: Response = parse_json_object(body)?;
    let items = response
        .secret_list
        .unwrap_or_default()
        .into_iter()
        .filter_map(|JsonObject(secret)| secret.arn)
        .collect();
    Ok(Page { items, next_token: response.next_token })
}

fn parse_repositories(body: &[u8]) -> Result<Page<String>, BoxError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Repository {
        repository_arn: Option<String>,
        repository_name: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Response {
        repositories: Option<Vec<JsonObject<Repository>>>,
        next_token: Option<String>,
    }

    let response: Response = parse_json_object(body)?;
    let items = response
        .repositories
        .unwrap_or_default()
        .into_iter()
        .filter_map(|JsonObject(repository)| {
            repository.repository_arn.or(repository.repository_name)
        })
        .collect();
    Ok(Page { items, next_token: response.next_token })
}

fn parse_queues(body: &[u8]) -> Result<Page<String>, BoxError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Response {
        queue_urls: Option<Vec<String>>,
        next_token: Option<String>,
    }

    let response: Response = parse_json_object(body)?;
    Ok(Page { items: response.queue_urls.unwrap_or_default(), next_token: response.next_token })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_requests_keep_operation_targets_and_cursor_names() {
        for (request, content_type, target, cursor) in [
            (
                LIST_TABLES.request,
                JSON_1_0,
                "DynamoDB_20120810.ListTables",
                "ExclusiveStartTableName",
            ),
            (LIST_KEYS.request, JSON_1_1, "TrentService.ListKeys", "Marker"),
            (LIST_SECRETS.request, JSON_1_1, "secretsmanager.ListSecrets", "NextToken"),
            (
                DESCRIBE_REPOSITORIES.request,
                JSON_1_1,
                "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories",
                "nextToken",
            ),
            (LIST_QUEUES.request, JSON_1_0, "AmazonSQS.ListQueues", "NextToken"),
        ] {
            let first = request(None).unwrap();
            assert_eq!(first.body().bytes(), Some(b"{}".as_slice()));

            let token = "cursor/with=quotes\"";
            let continuation = request(Some(token.into())).unwrap();
            assert_eq!(continuation.method(), "POST");
            assert_eq!(continuation.uri(), "/");
            assert_eq!(continuation.headers().get("content-type"), Some(content_type));
            assert_eq!(continuation.headers().get("x-amz-target"), Some(target));
            assert_eq!(
                continuation.headers().get("x-amzn-query-mode"),
                (target == "AmazonSQS.ListQueues").then_some("true")
            );
            let body: serde_json::Value =
                serde_json::from_slice(continuation.body().bytes().unwrap()).unwrap();
            assert_eq!(body, serde_json::json!({ (cursor): token }));
        }
    }

    #[test]
    fn json_list_pages_keep_provider_fields_and_cursors() {
        let tables =
            parse_tables(br#"{"TableNames":["table"],"LastEvaluatedTableName":"last"}"#).unwrap();
        assert_eq!(tables.items, ["table"]);
        assert_eq!(tables.next_token.as_deref(), Some("last"));

        let keys = parse_keys(br#"{"Keys":[{"KeyId":"key-1","KeyArn":"arn:key-1"},{"KeyId":"key-2"},{"KeyArn":"arn:missing-id"}],"NextMarker":"next"}"#).unwrap();
        assert_eq!(keys.items.len(), 2);
        assert_eq!(keys.items[0].id, "key-1");
        assert_eq!(keys.items[0].arn.as_deref(), Some("arn:key-1"));
        assert_eq!(keys.items[1].id, "key-2");
        assert_eq!(keys.items[1].arn, None);
        assert_eq!(keys.next_token.as_deref(), Some("next"));

        let secrets = parse_secrets(
            br#"{"SecretList":[{"ARN":"arn:secret"},{"Name":"missing-arn"}],"NextToken":"next"}"#,
        )
        .unwrap();
        assert_eq!(secrets.items, ["arn:secret"]);
        assert_eq!(secrets.next_token.as_deref(), Some("next"));

        let repositories = parse_repositories(br#"{"repositories":[{"repositoryArn":"arn:repo","repositoryName":"ignored"},{"repositoryName":"fallback"},{}],"nextToken":"next"}"#).unwrap();
        assert_eq!(repositories.items, ["arn:repo", "fallback"]);
        assert_eq!(repositories.next_token.as_deref(), Some("next"));

        let queues = parse_queues(br#"{"QueueUrls":["https://sqs.us-east-1.amazonaws.com/123456789012/queue"],"NextToken":"next"}"#).unwrap();
        assert_eq!(queues.items, ["https://sqs.us-east-1.amazonaws.com/123456789012/queue"]);
        assert_eq!(queues.next_token.as_deref(), Some("next"));
    }

    #[test]
    fn json_list_pages_keep_empty_and_null_collections() {
        let empty = parse_keys(b"").unwrap();
        assert!(empty.items.is_empty());
        assert!(empty.next_token.is_none());

        let nulls = parse_tables(br#"{"TableNames":null,"LastEvaluatedTableName":null}"#).unwrap();
        assert!(nulls.items.is_empty());
        assert!(nulls.next_token.is_none());
    }

    #[test]
    fn json_list_pages_reject_malformed_values() {
        assert!(parse_queues(br#"[[]]"#).is_err());
        assert!(parse_queues(br#"{"QueueUrls":[null]}"#).is_err());
        assert!(parse_tables(br#"{"TableNames":[4]}"#).is_err());
    }
}

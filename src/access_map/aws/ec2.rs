//! EC2 DescribeInstances protocol fields consumed by access-map inventory.

use aws_smithy_types::error::metadata::{Builder as ErrorMetadataBuilder, ErrorMetadata};

use super::inventory::{
    EndpointRules, Operation, query_request,
    xml_dom::{Document, ScopedDecoder, XmlDecodeError, try_data},
};

pub(super) const DESCRIBE_INSTANCES: Operation<Page> = Operation {
    service_id: "EC2",
    signing_name: "ec2",
    action: "DescribeInstances",
    endpoint: EndpointRules::GovCloudFips,
    sensitive_output: false,
    request: |token| query_request("DescribeInstances", "2016-11-15", "NextToken", token),
    parse_page: |body| Ok(parse_page(body)?),
    parse_error: |response, _| {
        Ok(parse_error_metadata(response.body().bytes().expect("Smithy loaded the response body"))?)
    },
};

#[derive(Debug, Default)]
pub(super) struct Page {
    pub(super) next_token: Option<String>,
    pub(super) instance_ids: Vec<String>,
}

fn parse_page(body: &[u8]) -> Result<Page, XmlDecodeError> {
    let mut document = Document::try_from(body)?;
    let mut root = document.root_element()?;
    if !root.start_el().matches("DescribeInstancesResponse") {
        return Err(XmlDecodeError::custom("expected DescribeInstancesResponse"));
    }
    let mut page = Page::default();
    while let Some(mut tag) = root.next_tag() {
        match tag.start_el().local() {
            "nextToken" => page.next_token = Some(try_data(&mut tag)?.into_owned()),
            "reservationSet" => page.instance_ids = parse_reservations(&mut tag)?,
            _ => {}
        }
    }
    Ok(page)
}

fn parse_reservations(
    reservations: &mut ScopedDecoder<'_, '_>,
) -> Result<Vec<String>, XmlDecodeError> {
    let mut ids = Vec::new();
    while let Some(mut reservation) = reservations.next_tag() {
        if !reservation.start_el().matches("item") {
            continue;
        }
        let start = ids.len();
        while let Some(mut instances) = reservation.next_tag() {
            if !instances.start_el().matches("instancesSet") {
                continue;
            }
            ids.truncate(start);
            while let Some(mut instance) = instances.next_tag() {
                if !instance.start_el().matches("item") {
                    continue;
                }
                let mut id = None;
                while let Some(mut field) = instance.next_tag() {
                    if field.start_el().matches("instanceId") {
                        id = Some(try_data(&mut field)?.into_owned());
                    }
                }
                ids.extend(id);
            }
        }
    }
    Ok(ids)
}

fn parse_error_metadata(body: &[u8]) -> Result<ErrorMetadataBuilder, XmlDecodeError> {
    let mut document = Document::try_from(body)?;
    let mut root = document.root_element()?;
    let mut metadata = ErrorMetadata::builder();
    while let Some(mut errors) = root.next_tag() {
        if errors.start_el().local() != "Errors" {
            continue;
        }
        while let Some(mut error) = errors.next_tag() {
            if error.start_el().local() != "Error" {
                continue;
            }
            while let Some(mut field) = error.next_tag() {
                match field.start_el().local() {
                    "Code" => metadata = metadata.code(try_data(&mut field)?),
                    "Message" => metadata = metadata.message(try_data(&mut field)?),
                    _ => {}
                }
            }
        }
    }
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
    use aws_smithy_types::error::metadata::ProvideErrorMetadata;
    use aws_smithy_types::retry::RetryConfig;
    use aws_types::{SdkConfig, region::Region};

    use crate::access_map::aws::inventory::Client;
    use wiremock::{
        Mock, MockServer, Request, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;

    #[tokio::test]
    async fn ec2_pages_use_signed_query_and_retry_throttling() {
        let server = MockServer::start().await;
        let calls = AtomicUsize::new(0);
        Mock::given(method("POST"))
            .and(path("/ec2/"))
            .respond_with(move |request: &Request| {
                assert!(request.headers["authorization"].to_str().unwrap().contains("/us-gov-west-1/ec2/aws4_request"));
                assert_eq!(request.headers["x-amz-security-token"], "fixture-session");
                assert_eq!(request.headers["content-type"], "application/x-www-form-urlencoded");
                match calls.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        assert_eq!(request.body, b"Action=DescribeInstances&Version=2016-11-15");
                        ResponseTemplate::new(400).set_body_string("<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>retry</Message></Error></Errors></Response>")
                    }
                    1 => {
                        assert_eq!(request.body, b"Action=DescribeInstances&Version=2016-11-15");
                        ResponseTemplate::new(200).set_body_string("<DescribeInstancesResponse xmlns=\"http://ec2.amazonaws.com/doc/2016-11-15/\"><nextToken>next+page &amp;x</nextToken><reservationSet><item><instancesSet><item><instanceId>i-example</instanceId></item><item><tagSet><item><instanceId>not-an-instance</instanceId></item></tagSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>")
                    }
                    _ => {
                        assert_eq!(request.body, b"Action=DescribeInstances&Version=2016-11-15&NextToken=next%2Bpage%20%26x");
                        ResponseTemplate::new(403).insert_header("x-amzn-requestid", "fixture-request-id").set_body_string("<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>denied &amp; restricted</Message></Error></Errors></Response>")
                    }
                }
            })
            .expect(3)
            .mount(&server)
            .await;

        let config = SdkConfig::builder()
            .behavior_version(
                aws_smithy_runtime_api::client::behavior_version::BehaviorVersion::latest(),
            )
            .region(Region::new("us-gov-west-1"))
            .credentials_provider(SharedCredentialsProvider::new(Credentials::new(
                "AKIAIOSFODNN7EXAMPLE",
                "fixture-secret",
                Some("fixture-session".into()),
                None,
                "test",
            )))
            .endpoint_url(format!("{}/ec2", server.uri()))
            .retry_config(RetryConfig::standard().with_max_attempts(2))
            .build();
        let client = Client::new(&config, DESCRIBE_INSTANCES);
        let first_page = client.send(None).await.unwrap();
        assert_eq!(first_page.instance_ids, ["i-example"]);
        assert_eq!(first_page.next_token.as_deref(), Some("next+page &x"));

        let error = client.send(first_page.next_token).await.unwrap_err();
        assert_eq!(error.code(), Some("UnauthorizedOperation"));
        assert_eq!(error.message(), Some("denied & restricted"));
        assert_eq!(
            aws_types::request_id::RequestId::request_id(error.as_ref()),
            Some("fixture-request-id")
        );
    }
}

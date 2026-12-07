//! SNS ListTopics protocol fields consumed by access-map inventory.

use aws_smithy_runtime_api::{box_error::BoxError, client::orchestrator::HttpRequest};
use aws_smithy_xml::decode::{Document, ScopedDecoder, XmlDecodeError, try_data};

use super::inventory::{EndpointRules, Operation, query_request, wrapped_xml_error};

const ACTION: &str = "ListTopics";

pub(super) const LIST_TOPICS: Operation<Page> = Operation {
    service_id: "SNS",
    signing_name: "sns",
    action: ACTION,
    endpoint: EndpointRules::Sns,
    sensitive_output: false,
    request,
    parse_page,
    parse_error: wrapped_xml_error,
};

#[derive(Debug, Default)]
pub(super) struct Page {
    pub(super) topic_arns: Vec<String>,
    pub(super) next_token: Option<String>,
}

fn request(next_token: Option<String>) -> Result<HttpRequest, BoxError> {
    query_request(ACTION, "2010-03-31", "NextToken", next_token)
}

fn parse_page(body: &[u8]) -> Result<Page, BoxError> {
    let mut document = Document::try_from(body)?;
    let mut root = document.root_element()?;
    if !root.start_el().matches("ListTopicsResponse") {
        return Err(XmlDecodeError::custom("expected ListTopicsResponse").into());
    }
    let mut result = root
        .next_tag()
        .filter(|tag| tag.start_el().matches("ListTopicsResult"))
        .ok_or_else(|| XmlDecodeError::custom("expected ListTopicsResult"))?;

    let mut page = Page::default();
    while let Some(mut tag) = result.next_tag() {
        match tag.start_el().local() {
            "Topics" => page.topic_arns = topic_arns(&mut tag)?,
            "NextToken" => page.next_token = Some(try_data(&mut tag)?.into_owned()),
            _ => {}
        }
    }
    Ok(page)
}

fn topic_arns(topics: &mut ScopedDecoder<'_, '_>) -> Result<Vec<String>, XmlDecodeError> {
    let mut arns = Vec::new();
    while let Some(mut topic) = topics.next_tag() {
        if !topic.start_el().matches("member") {
            continue;
        }
        let mut arn = None;
        while let Some(mut field) = topic.next_tag() {
            if field.start_el().matches("TopicArn") {
                arn = Some(try_data(&mut field)?.into_owned());
            }
        }
        arns.extend(arn);
    }
    Ok(arns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sns_query_pages_use_the_aws_version_and_encode_next_token() {
        let initial = request(None).unwrap();
        assert_eq!(initial.method(), "POST");
        assert_eq!(initial.uri(), "/");
        assert_eq!(initial.body().bytes().unwrap(), b"Action=ListTopics&Version=2010-03-31");

        let next = request(Some("next+page &x".into())).unwrap();
        assert_eq!(
            next.body().bytes().unwrap(),
            b"Action=ListTopics&Version=2010-03-31&NextToken=next%2Bpage%20%26x"
        );
    }

    #[test]
    fn sns_only_reads_direct_topic_arns_and_resumes_from_next_token() {
        let page = parse_page(
            br#"<ListTopicsResponse xmlns="http://sns.amazonaws.com/doc/2010-03-31/">
              <ListTopicsResult>
                <Topics>
                  <member><TopicArn>arn:aws:sns:us-west-2:123456789012:topic-a</TopicArn></member>
                  <member><Ignore><TopicArn>nested</TopicArn></Ignore></member>
                  <member><TopicArn>arn:aws:sns:us-west-2:123456789012:topic-b</TopicArn></member>
                </Topics>
                <NextToken>next+page &amp;x</NextToken>
              </ListTopicsResult>
              <ResponseMetadata><RequestId>id</RequestId></ResponseMetadata>
            </ListTopicsResponse>"#,
        )
        .unwrap();
        assert_eq!(
            page.topic_arns,
            [
                "arn:aws:sns:us-west-2:123456789012:topic-a",
                "arn:aws:sns:us-west-2:123456789012:topic-b"
            ],
        );
        assert_eq!(page.next_token.as_deref(), Some("next+page &x"));
        assert!(parse_page(b"<ListTopicsResponse/>").is_err());
        assert!(
            parse_page(b"<ListTopicsResponse><Other/><ListTopicsResult/></ListTopicsResponse>")
                .is_err()
        );
    }
}

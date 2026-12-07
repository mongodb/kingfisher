//! RDS DescribeDBInstances protocol fields consumed by access-map inventory.

use aws_smithy_xml::decode::{Document, ScopedDecoder, XmlDecodeError, try_data};

use super::inventory::{EndpointRules, Operation, query_request, wrapped_xml_error};

pub(super) const DESCRIBE_DB_INSTANCES: Operation<Page> = Operation {
    service_id: "RDS",
    signing_name: "rds",
    action: "DescribeDBInstances",
    endpoint: EndpointRules::GovCloudFips,
    sensitive_output: true,
    request: |token| query_request("DescribeDBInstances", "2014-10-31", "Marker", token),
    parse_page: |body| Ok(parse_page(body)?),
    parse_error: wrapped_xml_error,
};

#[derive(Debug, Default)]
pub(super) struct Page {
    pub(super) instance_names: Vec<String>,
    pub(super) next_token: Option<String>,
}

fn parse_page(body: &[u8]) -> Result<Page, XmlDecodeError> {
    let mut document = Document::try_from(body)?;
    let mut root = document.root_element()?;
    if !root.start_el().matches("DescribeDBInstancesResponse") {
        return Err(XmlDecodeError::custom("expected DescribeDBInstancesResponse"));
    }
    let mut result = root
        .next_tag()
        .filter(|tag| tag.start_el().matches("DescribeDBInstancesResult"))
        .ok_or_else(|| XmlDecodeError::custom("expected DescribeDBInstancesResult"))?;
    let mut page = Page::default();
    while let Some(mut tag) = result.next_tag() {
        match tag.start_el().local() {
            "DBInstances" => page.instance_names = parse_instance_names(&mut tag)?,
            "Marker" => page.next_token = Some(try_data(&mut tag)?.into_owned()),
            _ => {}
        }
    }
    Ok(page)
}

fn parse_instance_names(
    instances: &mut ScopedDecoder<'_, '_>,
) -> Result<Vec<String>, XmlDecodeError> {
    let mut names = Vec::new();
    while let Some(mut instance) = instances.next_tag() {
        if !instance.start_el().matches("DBInstance") {
            continue;
        }
        let (mut arn, mut identifier) = (None, None);
        while let Some(mut field) = instance.next_tag() {
            let target = match field.start_el().local() {
                "DBInstanceArn" => &mut arn,
                "DBInstanceIdentifier" => &mut identifier,
                _ => continue,
            };
            *target = Some(try_data(&mut field)?.into_owned());
        }
        names.extend(arn.or(identifier));
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_instance_names_and_marker_from_the_rds_result() {
        let page = parse_page(
            br#"<r:DescribeDBInstancesResponse xmlns:r="http://rds.amazonaws.com/doc/2014-10-31/">
                <r:DescribeDBInstancesResult>
                    <r:DBInstances>
                        <r:DBInstance>
                            <r:DBInstanceArn>arn:aws:rds:us-west-2:123456789012:db:primary</r:DBInstanceArn>
                            <r:DBInstanceIdentifier>ignored</r:DBInstanceIdentifier>
                        </r:DBInstance>
                        <r:DBInstance><r:DBInstanceIdentifier>legacy</r:DBInstanceIdentifier></r:DBInstance>
                        <r:DBInstance><r:Other><r:DBInstanceArn>nested</r:DBInstanceArn></r:Other></r:DBInstance>
                    </r:DBInstances>
                    <r:Marker>page+1&amp;name=example</r:Marker>
                </r:DescribeDBInstancesResult>
                <r:ResponseMetadata><r:RequestId>request-id</r:RequestId></r:ResponseMetadata>
            </r:DescribeDBInstancesResponse>"#,
        )
        .unwrap();
        assert_eq!(
            page.instance_names,
            ["arn:aws:rds:us-west-2:123456789012:db:primary", "legacy"]
        );
        assert_eq!(page.next_token.as_deref(), Some("page+1&name=example"));
    }

    #[test]
    fn requires_the_result_wrapper_and_flat_field_values() {
        assert!(parse_page(br#"<UnexpectedResponse/>"#).is_err());
        assert!(parse_page(
            br#"<DescribeDBInstancesResponse><ResponseMetadata/><DescribeDBInstancesResult/></DescribeDBInstancesResponse>"#,
        ).is_err());
        assert!(parse_page(
            br#"<DescribeDBInstancesResponse><DescribeDBInstancesResult><Marker><Nested/></Marker></DescribeDBInstancesResult></DescribeDBInstancesResponse>"#,
        ).is_err());
    }
}

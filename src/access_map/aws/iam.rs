//! Lightweight IAM Query and S3 ListBuckets protocol clients for AWS access-map.

use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        orchestrator::{HttpRequest, HttpResponse},
        result::SdkError,
    },
};
use aws_smithy_types::date_time::{DateTime, Format};
use aws_types::SdkConfig;

use super::inventory::{
    Client, EndpointRules, Operation, QueryFormWriter, ServiceError, post, rest_page_request,
    s3_xml_error, wrapped_xml_error,
    xml_dom::{Document, ScopedDecoder, XmlDecodeError, try_data},
};

const IAM_API_VERSION: &str = "2010-05-08";

pub(super) type IamError = Box<SdkError<ServiceError, HttpResponse>>;

#[derive(Debug)]
struct IamQueryRequest {
    action: &'static str,
    params: Vec<(&'static str, String)>,
}

const IAM_QUERY: Operation<Vec<u8>, IamQueryRequest> = Operation {
    service_id: "IAM",
    signing_name: "iam",
    action: "IamQuery",
    endpoint: EndpointRules::IamGlobal,
    sensitive_output: false,
    request: serialize_iam_query,
    parse_page: |body| Ok(body.to_vec()),
    parse_error: wrapped_xml_error,
};

fn serialize_iam_query(req: IamQueryRequest) -> Result<HttpRequest, BoxError> {
    let mut body = String::new();
    let mut writer = QueryFormWriter::new(&mut body, req.action, IAM_API_VERSION);
    for (key, value) in &req.params {
        writer.param(key, value);
    }
    post(body, "application/x-www-form-urlencoded", None)
}

#[derive(Clone, Debug, Default)]
pub(super) struct IamTag {
    pub(super) key: String,
    pub(super) value: String,
}

#[derive(Clone, Debug, Default)]
pub(super) struct IamUser {
    pub(super) arn: String,
    pub(super) user_id: String,
    pub(super) path: String,
    pub(super) has_permissions_boundary: bool,
    pub(super) tags: Vec<IamTag>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct IamGroup {
    pub(super) group_name: String,
    pub(super) arn: String,
}

#[derive(Clone, Debug, Default)]
pub(super) struct IamRole {
    pub(super) arn: String,
    pub(super) role_name: String,
    pub(super) role_id: String,
    pub(super) path: String,
    pub(super) max_session_duration: Option<i32>,
    pub(super) has_permissions_boundary: bool,
    pub(super) assume_role_policy_document: Option<String>,
    pub(super) tags: Vec<IamTag>,
}

impl IamRole {
    pub(super) fn arn(&self) -> &str {
        &self.arn
    }

    pub(super) fn role_name(&self) -> &str {
        &self.role_name
    }

    pub(super) fn role_id(&self) -> &str {
        &self.role_id
    }

    pub(super) fn path(&self) -> &str {
        &self.path
    }

    pub(super) fn max_session_duration(&self) -> Option<i32> {
        self.max_session_duration
    }

    pub(super) fn assume_role_policy_document(&self) -> Option<&str> {
        self.assume_role_policy_document.as_deref()
    }

    pub(super) fn tags(&self) -> &[IamTag] {
        &self.tags
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct AttachedPolicy {
    pub(super) policy_name: Option<String>,
    pub(super) policy_arn: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum PolicyEntity {
    Role,
    User,
    Group,
}

impl PolicyEntity {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Role => "role",
            Self::User => "user",
            Self::Group => "group",
        }
    }

    fn param_name(self) -> &'static str {
        match self {
            Self::Role => "RoleName",
            Self::User => "UserName",
            Self::Group => "GroupName",
        }
    }

    fn list_attached_action(self) -> &'static str {
        match self {
            Self::Role => "ListAttachedRolePolicies",
            Self::User => "ListAttachedUserPolicies",
            Self::Group => "ListAttachedGroupPolicies",
        }
    }

    fn list_inline_action(self) -> &'static str {
        match self {
            Self::Role => "ListRolePolicies",
            Self::User => "ListUserPolicies",
            Self::Group => "ListGroupPolicies",
        }
    }

    fn get_inline_action(self) -> &'static str {
        match self {
            Self::Role => "GetRolePolicy",
            Self::User => "GetUserPolicy",
            Self::Group => "GetGroupPolicy",
        }
    }
}

pub(super) struct IamClient {
    inner: Client<Vec<u8>, IamQueryRequest>,
}

impl IamClient {
    pub(super) fn new(config: &SdkConfig) -> Self {
        Self { inner: Client::new(config, IAM_QUERY) }
    }

    async fn call<T>(
        &self,
        action: &'static str,
        params: Vec<(&'static str, String)>,
        parse: fn(&[u8]) -> Result<T, XmlDecodeError>,
    ) -> Result<T, IamError> {
        let body = self.inner.send(IamQueryRequest { action, params }).await?;
        parse(&body).map_err(|err| Box::new(SdkError::construction_failure(err)))
    }

    pub(super) async fn get_access_key_last_used(
        &self,
        access_key_id: &str,
    ) -> Result<Option<String>, IamError> {
        self.call(
            "GetAccessKeyLastUsed",
            vec![("AccessKeyId", access_key_id.to_owned())],
            parse_access_key_last_used,
        )
        .await
    }

    pub(super) async fn get_user(&self, user_name: &str) -> Result<Option<IamUser>, IamError> {
        self.call("GetUser", vec![("UserName", user_name.to_owned())], parse_get_user).await
    }

    pub(super) async fn list_groups_for_user(
        &self,
        user_name: &str,
        marker: Option<&str>,
    ) -> Result<(Vec<IamGroup>, Option<String>), IamError> {
        let mut params = vec![("UserName", user_name.to_owned())];
        if let Some(marker) = marker {
            params.push(("Marker", marker.to_owned()));
        }
        self.call("ListGroupsForUser", params, parse_list_groups_for_user).await
    }

    pub(super) async fn get_role(&self, role_name: &str) -> Result<Option<IamRole>, IamError> {
        self.call("GetRole", vec![("RoleName", role_name.to_owned())], parse_get_role).await
    }

    pub(super) async fn list_roles(
        &self,
        marker: Option<&str>,
    ) -> Result<(Vec<IamRole>, Option<String>), IamError> {
        let mut params = Vec::new();
        if let Some(marker) = marker {
            params.push(("Marker", marker.to_owned()));
        }
        self.call("ListRoles", params, parse_list_roles).await
    }

    pub(super) async fn list_attached_policies(
        &self,
        entity: PolicyEntity,
        entity_name: &str,
        marker: Option<&str>,
    ) -> Result<(Vec<AttachedPolicy>, Option<String>), IamError> {
        let mut params = vec![(entity.param_name(), entity_name.to_owned())];
        if let Some(marker) = marker {
            params.push(("Marker", marker.to_owned()));
        }
        self.call(entity.list_attached_action(), params, parse_list_attached_policies).await
    }

    pub(super) async fn list_inline_policies(
        &self,
        entity: PolicyEntity,
        entity_name: &str,
        marker: Option<&str>,
    ) -> Result<(Vec<String>, Option<String>), IamError> {
        let mut params = vec![(entity.param_name(), entity_name.to_owned())];
        if let Some(marker) = marker {
            params.push(("Marker", marker.to_owned()));
        }
        self.call(entity.list_inline_action(), params, parse_list_inline_policies).await
    }

    pub(super) async fn get_inline_policy(
        &self,
        entity: PolicyEntity,
        entity_name: &str,
        policy_name: &str,
    ) -> Result<String, IamError> {
        self.call(
            entity.get_inline_action(),
            vec![
                (entity.param_name(), entity_name.to_owned()),
                ("PolicyName", policy_name.to_owned()),
            ],
            parse_inline_policy_document,
        )
        .await
    }

    pub(super) async fn get_policy_default_version(
        &self,
        policy_arn: &str,
    ) -> Result<Option<String>, IamError> {
        self.call(
            "GetPolicy",
            vec![("PolicyArn", policy_arn.to_owned())],
            parse_policy_default_version,
        )
        .await
    }

    pub(super) async fn get_policy_version_document(
        &self,
        policy_arn: &str,
        version_id: &str,
    ) -> Result<Option<String>, IamError> {
        self.call(
            "GetPolicyVersion",
            vec![("PolicyArn", policy_arn.to_owned()), ("VersionId", version_id.to_owned())],
            parse_policy_version_document,
        )
        .await
    }
}

fn parse_result<T>(
    body: &[u8],
    matches_result: impl Fn(&str) -> bool,
    parse: impl FnOnce(&mut ScopedDecoder<'_, '_>) -> Result<T, XmlDecodeError>,
    default: impl FnOnce() -> Result<T, XmlDecodeError>,
) -> Result<T, XmlDecodeError> {
    let mut doc = Document::try_from(body)?;
    let mut root = doc.root_element()?;
    while let Some(mut tag) = root.next_tag() {
        if matches_result(tag.start_el().local()) {
            return parse(&mut tag);
        }
    }
    default()
}

fn parse_tags(tags: &mut ScopedDecoder<'_, '_>) -> Result<Vec<IamTag>, XmlDecodeError> {
    let mut out = Vec::new();
    while let Some(mut member) = tags.next_tag() {
        if !member.start_el().matches("member") {
            continue;
        }
        let mut tag = IamTag::default();
        while let Some(mut field) = member.next_tag() {
            match field.start_el().local() {
                "Key" => tag.key = try_data(&mut field)?.into_owned(),
                "Value" => tag.value = try_data(&mut field)?.into_owned(),
                _ => {}
            }
        }
        out.push(tag);
    }
    Ok(out)
}

fn parse_role_element(role_el: &mut ScopedDecoder<'_, '_>) -> Result<IamRole, XmlDecodeError> {
    let mut role = IamRole::default();
    while let Some(mut field) = role_el.next_tag() {
        match field.start_el().local() {
            "Arn" => role.arn = try_data(&mut field)?.into_owned(),
            "RoleName" => role.role_name = try_data(&mut field)?.into_owned(),
            "RoleId" => role.role_id = try_data(&mut field)?.into_owned(),
            "Path" => role.path = try_data(&mut field)?.into_owned(),
            "MaxSessionDuration" => {
                role.max_session_duration = try_data(&mut field)?.trim().parse::<i32>().ok();
            }
            "PermissionsBoundary" => role.has_permissions_boundary = true,
            "AssumeRolePolicyDocument" => {
                role.assume_role_policy_document = Some(try_data(&mut field)?.into_owned());
            }
            "Tags" => role.tags = parse_tags(&mut field)?,
            _ => {}
        }
    }
    Ok(role)
}

fn parse_access_key_last_used(body: &[u8]) -> Result<Option<String>, XmlDecodeError> {
    parse_result(
        body,
        |name| name == "GetAccessKeyLastUsedResult",
        |result| {
            while let Some(mut tag) = result.next_tag() {
                if tag.start_el().local() != "AccessKeyLastUsed" {
                    continue;
                }
                while let Some(mut field) = tag.next_tag() {
                    if field.start_el().local() == "LastUsedDate" {
                        let raw = try_data(&mut field)?;
                        return Ok(DateTime::from_str(raw.trim(), Format::DateTime)
                            .ok()
                            .and_then(|dt| dt.fmt(Format::DateTime).ok()));
                    }
                }
            }
            Ok(None)
        },
        || Ok(None),
    )
}

fn parse_get_user(body: &[u8]) -> Result<Option<IamUser>, XmlDecodeError> {
    parse_result(
        body,
        |name| name == "GetUserResult",
        |result| {
            while let Some(mut tag) = result.next_tag() {
                if tag.start_el().local() != "User" {
                    continue;
                }
                let mut user = IamUser::default();
                while let Some(mut field) = tag.next_tag() {
                    match field.start_el().local() {
                        "Arn" => user.arn = try_data(&mut field)?.into_owned(),
                        "UserId" => user.user_id = try_data(&mut field)?.into_owned(),
                        "Path" => user.path = try_data(&mut field)?.into_owned(),
                        "PermissionsBoundary" => user.has_permissions_boundary = true,
                        "Tags" => user.tags = parse_tags(&mut field)?,
                        _ => {}
                    }
                }
                return Ok(Some(user));
            }
            Ok(None)
        },
        || Ok(None),
    )
}

fn parse_list_groups_for_user(
    body: &[u8],
) -> Result<(Vec<IamGroup>, Option<String>), XmlDecodeError> {
    parse_result(
        body,
        |name| name == "ListGroupsForUserResult",
        |result| {
            let mut groups = Vec::new();
            let mut is_truncated = false;
            let mut marker = None;
            while let Some(mut tag) = result.next_tag() {
                match tag.start_el().local() {
                    "Groups" => {
                        while let Some(mut member) = tag.next_tag() {
                            if !member.start_el().matches("member") {
                                continue;
                            }
                            let mut group = IamGroup::default();
                            while let Some(mut field) = member.next_tag() {
                                match field.start_el().local() {
                                    "GroupName" => {
                                        group.group_name = try_data(&mut field)?.into_owned();
                                    }
                                    "Arn" => group.arn = try_data(&mut field)?.into_owned(),
                                    _ => {}
                                }
                            }
                            groups.push(group);
                        }
                    }
                    "IsTruncated" => is_truncated = try_data(&mut tag)?.trim() == "true",
                    "Marker" => marker = Some(try_data(&mut tag)?.into_owned()),
                    _ => {}
                }
            }
            Ok((groups, is_truncated.then_some(marker).flatten()))
        },
        || Ok((Vec::new(), None)),
    )
}

fn parse_get_role(body: &[u8]) -> Result<Option<IamRole>, XmlDecodeError> {
    parse_result(
        body,
        |name| name == "GetRoleResult",
        |result| {
            while let Some(mut tag) = result.next_tag() {
                if tag.start_el().local() == "Role" {
                    return Ok(Some(parse_role_element(&mut tag)?));
                }
            }
            Ok(None)
        },
        || Ok(None),
    )
}

fn parse_list_roles(body: &[u8]) -> Result<(Vec<IamRole>, Option<String>), XmlDecodeError> {
    parse_result(
        body,
        |name| name == "ListRolesResult",
        |result| {
            let mut roles = Vec::new();
            let mut is_truncated = false;
            let mut marker = None;
            while let Some(mut tag) = result.next_tag() {
                match tag.start_el().local() {
                    "Roles" => {
                        while let Some(mut member) = tag.next_tag() {
                            if member.start_el().matches("member") {
                                roles.push(parse_role_element(&mut member)?);
                            }
                        }
                    }
                    "IsTruncated" => is_truncated = try_data(&mut tag)?.trim() == "true",
                    "Marker" => marker = Some(try_data(&mut tag)?.into_owned()),
                    _ => {}
                }
            }
            Ok((roles, is_truncated.then_some(marker).flatten()))
        },
        || Ok((Vec::new(), None)),
    )
}

fn parse_list_attached_policies(
    body: &[u8],
) -> Result<(Vec<AttachedPolicy>, Option<String>), XmlDecodeError> {
    parse_result(
        body,
        |name| name.ends_with("Result"),
        |result| {
            let mut policies = Vec::new();
            let mut is_truncated = false;
            let mut marker = None;
            while let Some(mut tag) = result.next_tag() {
                match tag.start_el().local() {
                    "AttachedPolicies" => {
                        while let Some(mut member) = tag.next_tag() {
                            if !member.start_el().matches("member") {
                                continue;
                            }
                            let mut policy = AttachedPolicy::default();
                            while let Some(mut field) = member.next_tag() {
                                match field.start_el().local() {
                                    "PolicyName" => {
                                        policy.policy_name =
                                            Some(try_data(&mut field)?.into_owned());
                                    }
                                    "PolicyArn" => {
                                        policy.policy_arn =
                                            Some(try_data(&mut field)?.into_owned());
                                    }
                                    _ => {}
                                }
                            }
                            policies.push(policy);
                        }
                    }
                    "IsTruncated" => is_truncated = try_data(&mut tag)?.trim() == "true",
                    "Marker" => marker = Some(try_data(&mut tag)?.into_owned()),
                    _ => {}
                }
            }
            Ok((policies, is_truncated.then_some(marker).flatten()))
        },
        || Ok((Vec::new(), None)),
    )
}

fn parse_list_inline_policies(
    body: &[u8],
) -> Result<(Vec<String>, Option<String>), XmlDecodeError> {
    parse_result(
        body,
        |name| name.ends_with("Result"),
        |result| {
            let mut names = Vec::new();
            let mut is_truncated = false;
            let mut marker = None;
            while let Some(mut tag) = result.next_tag() {
                match tag.start_el().local() {
                    "PolicyNames" => {
                        while let Some(mut member) = tag.next_tag() {
                            if member.start_el().matches("member") {
                                names.push(try_data(&mut member)?.into_owned());
                            }
                        }
                    }
                    "IsTruncated" => is_truncated = try_data(&mut tag)?.trim() == "true",
                    "Marker" => marker = Some(try_data(&mut tag)?.into_owned()),
                    _ => {}
                }
            }
            Ok((names, is_truncated.then_some(marker).flatten()))
        },
        || Ok((Vec::new(), None)),
    )
}

fn parse_inline_policy_document(body: &[u8]) -> Result<String, XmlDecodeError> {
    parse_result(
        body,
        |name| name.ends_with("Result"),
        |result| {
            while let Some(mut field) = result.next_tag() {
                if field.start_el().local() == "PolicyDocument" {
                    return Ok(try_data(&mut field)?.into_owned());
                }
            }
            Err(XmlDecodeError::custom("missing PolicyDocument"))
        },
        || Err(XmlDecodeError::custom("missing PolicyDocument")),
    )
}

fn parse_policy_default_version(body: &[u8]) -> Result<Option<String>, XmlDecodeError> {
    parse_result(
        body,
        |name| name == "GetPolicyResult",
        |result| {
            while let Some(mut tag) = result.next_tag() {
                if tag.start_el().local() != "Policy" {
                    continue;
                }
                while let Some(mut field) = tag.next_tag() {
                    if field.start_el().local() == "DefaultVersionId" {
                        return Ok(Some(try_data(&mut field)?.into_owned()));
                    }
                }
            }
            Ok(None)
        },
        || Ok(None),
    )
}

fn parse_policy_version_document(body: &[u8]) -> Result<Option<String>, XmlDecodeError> {
    parse_result(
        body,
        |name| name == "GetPolicyVersionResult",
        |result| {
            while let Some(mut tag) = result.next_tag() {
                if tag.start_el().local() != "PolicyVersion" {
                    continue;
                }
                while let Some(mut field) = tag.next_tag() {
                    if field.start_el().local() == "Document" {
                        return Ok(Some(try_data(&mut field)?.into_owned()));
                    }
                }
            }
            Ok(None)
        },
        || Ok(None),
    )
}

#[derive(Debug, Default)]
pub(super) struct BucketPage {
    pub(super) bucket_names: Vec<String>,
    pub(super) continuation_token: Option<String>,
}

pub(super) const S3_LIST_BUCKETS: Operation<BucketPage> = Operation {
    service_id: "S3",
    signing_name: "s3",
    action: "ListBuckets",
    endpoint: EndpointRules::S3Global,
    sensitive_output: false,
    request: |token| rest_page_request("/", "continuation-token", token),
    parse_page: parse_list_buckets,
    parse_error: s3_xml_error,
};

fn parse_list_buckets(body: &[u8]) -> Result<BucketPage, BoxError> {
    let mut doc = Document::try_from(body)?;
    let mut root = doc.root_element()?;
    if !root.start_el().matches("ListAllMyBucketsResult") {
        return Err(XmlDecodeError::custom("expected ListAllMyBucketsResult").into());
    }
    let mut page = BucketPage::default();
    while let Some(mut tag) = root.next_tag() {
        match tag.start_el().local() {
            "Buckets" => {
                while let Some(mut bucket) = tag.next_tag() {
                    if !bucket.start_el().matches("Bucket") {
                        continue;
                    }
                    while let Some(mut field) = bucket.next_tag() {
                        if field.start_el().local() == "Name" {
                            page.bucket_names.push(try_data(&mut field)?.into_owned());
                        }
                    }
                }
            }
            "ContinuationToken" => {
                let token = try_data(&mut tag)?.into_owned();
                if !token.is_empty() {
                    page.continuation_token = Some(token);
                }
            }
            _ => {}
        }
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iam_role_with_tags_boundary_and_trust_policy() {
        let xml = br#"<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
          <GetRoleResult>
            <Role>
              <Path>/service-role/</Path>
              <RoleName>deploy</RoleName>
              <RoleId>AROAEXAMPLE</RoleId>
              <Arn>arn:aws:iam::123456789012:role/service-role/deploy</Arn>
              <AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%7D</AssumeRolePolicyDocument>
              <MaxSessionDuration>3600</MaxSessionDuration>
              <PermissionsBoundary><PermissionsBoundaryArn>arn:aws:iam::123456789012:policy/bound</PermissionsBoundaryArn></PermissionsBoundary>
              <Tags><member><Key>env</Key><Value>prod</Value></member></Tags>
            </Role>
          </GetRoleResult>
        </GetRoleResponse>"#;
        let role = parse_get_role(xml).unwrap().unwrap();
        assert_eq!(role.arn(), "arn:aws:iam::123456789012:role/service-role/deploy");
        assert_eq!(role.role_name(), "deploy");
        assert_eq!(role.role_id(), "AROAEXAMPLE");
        assert_eq!(role.path(), "/service-role/");
        assert_eq!(role.max_session_duration(), Some(3600));
        assert!(role.has_permissions_boundary);
        assert_eq!(
            role.assume_role_policy_document(),
            Some("%7B%22Version%22%3A%222012-10-17%22%7D")
        );
        assert_eq!(role.tags().len(), 1);
        assert_eq!(role.tags()[0].key, "env");
        assert_eq!(role.tags()[0].value, "prod");
    }

    #[test]
    fn parses_s3_list_buckets_and_continuation_token() {
        let xml = br#"<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
          <Buckets>
            <Bucket><Name>alpha</Name><CreationDate>2024-01-01T00:00:00Z</CreationDate></Bucket>
            <Bucket><Name>beta</Name></Bucket>
          </Buckets>
          <ContinuationToken>tok-2</ContinuationToken>
        </ListAllMyBucketsResult>"#;
        let page = parse_list_buckets(xml).unwrap();
        assert_eq!(page.bucket_names, ["alpha", "beta"]);
        assert_eq!(page.continuation_token.as_deref(), Some("tok-2"));
    }
}

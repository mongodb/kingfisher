use std::time::Duration;

use anyhow::{Result, ensure};
use reqwest::{Client, header};
use serde_json::Value;
use tracing::{debug, warn};

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ProviderMetadata,
    ResourceExposure, RoleBinding, Severity, build_recommendations, json_array, json_bool,
    json_str, json_string, severity_to_str,
};

const TERRAFORM_API: &str = "https://app.terraform.io";
const AUTH_TOKEN_PATH: &str = "/api/v2/authentication-tokens/";
const LAST_USED_SOURCE: &str = "HCP Terraform token activity";

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Terraform token",
        "Terraform access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, TERRAFORM_API).await
}

async fn map_access_from_token_at(token: &str, api_base: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("Terraform", None)?;

    map_access_with_client(&client, token, api_base).await
}

async fn map_access_with_client(
    client: &Client,
    token: &str,
    api_base: &str,
) -> Result<AccessMapResult> {
    let account = fetch_account(client, token, api_base).await?;

    let account_data = account.get("data");
    let attrs = account_data.and_then(|d| d.get("attributes"));
    let auth_token_id = account_data
        .and_then(|data| data.get("links"))
        .and_then(|links| json_str(links, "auth-token"))
        .and_then(auth_token_id_from_link);
    let last_used_at = if let Some(id) = auth_token_id {
        fetch_token_last_used(client, token, api_base, id).await.unwrap_or_else(|err| {
            debug!("Terraform access-map: token activity unavailable: {err}");
            None
        })
    } else {
        None
    };
    let provider_metadata = last_used_at.as_ref().map(|_| ProviderMetadata {
        credential_last_used_source: Some(LAST_USED_SOURCE.into()),
        ..ProviderMetadata::default()
    });

    let attr_username = attrs.and_then(|a| json_string(a, "username"));
    let attr_email = attrs.and_then(|a| json_string(a, "email"));
    let username = attr_username
        .clone()
        .or_else(|| attr_email.clone())
        .unwrap_or_else(|| "terraform_user".to_string());

    let is_service_account =
        attrs.and_then(|a| json_bool(a, "is-service-account")).unwrap_or(false);

    let identity = AccessSummary {
        id: username.clone(),
        access_type: if is_service_account { "service_account".into() } else { "user".into() },
        project: None,
        tenant: None,
        account_id: account_data.and_then(|d| json_string(d, "id")),
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();
    let mut all_scopes: Vec<String> = Vec::new();

    let orgs = list_organizations(client, token, api_base).await.unwrap_or_else(|err| {
        warn!("Terraform access-map: organization enumeration failed: {err}");
        Vec::new()
    });

    let mut has_org_admin = false;
    let mut has_workspace_write = false;

    for org in &orgs {
        let mut org_admin = false;
        let mut org_workspace_write = false;
        let org_attrs = org.get("attributes");
        let org_name = org_attrs
            .and_then(|a| json_string(a, "name"))
            .unwrap_or_else(|| "unknown_org".to_string());

        let org_perms = org_attrs.and_then(|a| a.get("permissions"));
        let mut org_perm_list = Vec::new();

        if let Some(perms) = org_perms {
            let has = |k: &str| json_bool(perms, k) == Some(true);
            for key in ["can-manage-modules", "can-manage-providers", "can-destroy"] {
                if has(key) {
                    permissions.admin.push(format!("{org_name}:{key}"));
                    all_scopes.push(format!("{org_name}:{key}"));
                    org_admin = true;
                }
            }
            for key in ["can-create-workspace", "can-update"] {
                if has(key) {
                    permissions.risky.push(format!("{org_name}:{key}"));
                    all_scopes.push(format!("{org_name}:{key}"));
                    org_workspace_write = true;
                }
            }
            if has("can-access-via-teams") {
                permissions.read_only.push(format!("{org_name}:can-access-via-teams"));
                all_scopes.push(format!("{org_name}:can-access-via-teams"));
            }
            for key in [
                "can-manage-modules",
                "can-manage-providers",
                "can-create-workspace",
                "can-update",
                "can-destroy",
            ] {
                if has(key) {
                    org_perm_list.push(key.to_string());
                }
            }
        }

        roles.push(RoleBinding {
            name: format!("org:{org_name}"),
            source: "terraform".into(),
            permissions: org_perm_list.clone(),
        });

        resources.push(ResourceExposure {
            resource_type: "organization".into(),
            name: org_name.clone(),
            permissions: org_perm_list,
            risk: severity_to_str(if org_admin {
                Severity::Critical
            } else if org_workspace_write {
                Severity::High
            } else {
                Severity::Medium
            })
            .to_string(),
            reason: "Terraform Cloud organization accessible with this token".into(),
        });

        has_org_admin |= org_admin;
        has_workspace_write |= org_workspace_write;

        let workspaces =
            list_workspaces(client, token, &org_name, api_base).await.unwrap_or_else(|err| {
                warn!("Terraform access-map: workspace enumeration for {org_name} failed: {err}");
                Vec::new()
            });

        for ws in &workspaces {
            let ws_attrs = ws.get("attributes");
            let ws_name = ws_attrs
                .and_then(|a| json_string(a, "name"))
                .unwrap_or_else(|| "unknown_workspace".to_string());

            let is_auto_apply = ws_attrs.and_then(|a| json_bool(a, "auto-apply")).unwrap_or(false);
            let is_locked = ws_attrs.and_then(|a| json_bool(a, "locked")).unwrap_or(false);

            let mut ws_notes = Vec::new();
            if is_auto_apply {
                ws_notes.push("auto-apply enabled");
            }
            if !is_locked {
                ws_notes.push("unlocked");
            }

            let ws_risk = if org_workspace_write && is_auto_apply && !is_locked {
                Severity::High
            } else if org_workspace_write {
                Severity::Medium
            } else {
                Severity::Low
            };

            resources.push(ResourceExposure {
                resource_type: "workspace".into(),
                name: format!("{org_name}/{ws_name}"),
                permissions: vec!["workspace:read".to_string()],
                risk: severity_to_str(ws_risk).to_string(),
                reason: if ws_notes.is_empty() {
                    "Workspace accessible with this token".to_string()
                } else {
                    format!("Workspace accessible ({})", ws_notes.join(", "))
                },
            });
        }
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(has_org_admin, has_workspace_write, &orgs);

    if orgs.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: username.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Terraform Cloud account associated with the token".into(),
        });
        risk_notes.push("Token did not enumerate any organizations".into());
    }

    if is_service_account {
        risk_notes.push("Token belongs to a service account".into());
    }

    Ok(AccessMapResult {
        cloud: "terraform".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: attr_username.clone(),
            username: attr_username,
            account_type: Some(
                if is_service_account { "service_account" } else { "user" }.to_string(),
            ),
            company: None,
            location: None,
            email: attr_email,
            url: None,
            token_type: None,
            created_at: None,
            last_used_at,
            expires_at: None,
            user_id: account_data.and_then(|d| json_string(d, "id")),
            scopes: all_scopes,
        }),
        provider_metadata,
        fingerprint: None,
    })
}

fn terraform_get(client: &Client, url: String, token: &str) -> reqwest::RequestBuilder {
    client
        .get(url)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/vnd.api+json")
}

async fn fetch_account(client: &Client, token: &str, api_base: &str) -> Result<Value> {
    super::send_for_json(
        terraform_get(client, format!("{api_base}/api/v2/account/details"), token),
        "Terraform access-map: failed to fetch account details",
        "Terraform access-map: account lookup failed with",
        "Terraform access-map: invalid account JSON",
    )
    .await
}

fn auth_token_id_from_link(link: &str) -> Option<&str> {
    // Accept the documented relative link for the authenticating token only.
    let id = link.strip_prefix(AUTH_TOKEN_PATH)?;
    let suffix = id.strip_prefix("at-")?;
    (!suffix.is_empty()
        && suffix.len() <= 128
        && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    .then_some(id)
}

async fn fetch_token_last_used(
    client: &Client,
    token: &str,
    api_base: &str,
    id: &str,
) -> Result<Option<String>> {
    let req = client
        .get(format!("{api_base}{AUTH_TOKEN_PATH}{id}"))
        .bearer_auth(token)
        .header(header::ACCEPT, "application/vnd.api+json")
        .timeout(Duration::from_secs(5));
    let body = super::send_for_json(
        req,
        "Terraform token activity request failed",
        "Terraform token activity lookup returned",
        "Invalid Terraform token activity JSON",
    )
    .await?;
    let data = body
        .get("data")
        .filter(|v| v.is_object())
        .ok_or_else(|| anyhow::anyhow!("Invalid Terraform token activity JSON"))?;
    let returned_id = json_str(data, "id")
        .ok_or_else(|| anyhow::anyhow!("Invalid Terraform token activity JSON"))?;
    ensure!(returned_id == id, "Terraform returned activity for a different token");
    let attrs = data
        .get("attributes")
        .filter(|v| v.is_object())
        .ok_or_else(|| anyhow::anyhow!("Invalid Terraform token activity JSON"))?;
    Ok(json_str(attrs, "last-used-at")
        .and_then(crate::util::parse_rfc3339_timestamp)
        .map(crate::util::format_rfc3339_auto_si))
}

async fn list_organizations(client: &Client, token: &str, api_base: &str) -> Result<Vec<Value>> {
    let (status, _, bytes) = super::send_for_bytes(
        terraform_get(client, format!("{api_base}/api/v2/organizations"), token),
        "Terraform access-map: failed to list organizations",
    )
    .await?;
    if !status.is_success() {
        warn!("Terraform access-map: organization enumeration failed with HTTP {status}");
        return Ok(Vec::new());
    }
    let body = super::parse_json_value(&bytes, "Terraform access-map: invalid organizations JSON")?;
    Ok(json_array(&body, "data").to_vec())
}

async fn list_workspaces(
    client: &Client,
    token: &str,
    org_name: &str,
    api_base: &str,
) -> Result<Vec<Value>> {
    let mut workspaces = Vec::new();
    let mut page = 1;

    loop {
        let url = format!(
            "{api_base}/api/v2/organizations/{org_name}/workspaces?page%5Bnumber%5D={page}&page%5Bsize%5D=100"
        );
        let (status, _, bytes) = super::send_for_bytes(
            terraform_get(client, url, token),
            "Terraform access-map: failed to list workspaces",
        )
        .await?;
        if !status.is_success() {
            warn!("Terraform access-map: workspace enumeration failed with HTTP {status}");
            break;
        }
        let body =
            super::parse_json_value(&bytes, "Terraform access-map: invalid workspaces JSON")?;
        let data = json_array(&body, "data");
        if data.is_empty() {
            break;
        }
        workspaces.extend_from_slice(data);
        page += 1;
    }

    Ok(workspaces)
}

fn derive_severity(has_org_admin: bool, has_workspace_write: bool, orgs: &[Value]) -> Severity {
    if has_org_admin {
        return Severity::Critical;
    }

    if has_workspace_write && !orgs.is_empty() {
        return Severity::High;
    }

    if !orgs.is_empty() {
        return Severity::Medium;
    }

    Severity::Low
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn token_header_is_never_forwarded_to_a_redirect() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{header, method},
        };
        let server = MockServer::start().await;
        let destination = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header("Authorization", "Bearer test-token"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", destination.uri().replace("127.0.0.1", "localhost")),
            )
            .expect(1)
            .mount(&server)
            .await;
        assert!(super::map_access_from_token_at("test-token", &server.uri()).await.is_err());
        assert!(destination.received_requests().await.unwrap().is_empty());
    }

    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param},
    };

    #[tokio::test]
    async fn usage_lookup_requires_and_matches_the_authenticating_token_id() {
        let destination = MockServer::start().await;
        let token_path = "/api/v2/authentication-tokens/at-actor123";
        let activity = |id: &str, last_used_at: Option<&str>| {
            ResponseTemplate::new(200).set_body_json(json!({
                "data": {"id": id, "attributes": {"last-used-at": last_used_at}}
            }))
        };
        let foreign_url = format!("{}{token_path}", destination.uri());
        let date = "2024-02-12T01:23:45.123-05:00";
        for (link, token_response, expected) in [
            (
                Some(token_path),
                Some(activity("at-actor123", Some(date))),
                Some("2024-02-12T06:23:45.123Z"),
            ),
            (Some(token_path), Some(activity("at-other456", Some(date))), None),
            (Some(token_path), Some(activity("at-actor123", None)), None),
            (Some(token_path), Some(ResponseTemplate::new(403)), None),
            (
                Some(token_path),
                Some(ResponseTemplate::new(302).insert_header("Location", &foreign_url)),
                None,
            ),
            (Some(foreign_url.as_str()), None, None),
            (None, None, None),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/api/v2/account/details"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "data": {"attributes": {"username": "example"}, "links": {"auth-token": link}}
                })))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/v2/organizations"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
                .mount(&server)
                .await;
            let expected_requests = u64::from(token_response.is_some());
            Mock::given(method("GET"))
                .and(path(token_path))
                .and(header("authorization", "Bearer test-token"))
                .respond_with(token_response.unwrap_or_else(|| ResponseTemplate::new(404)))
                .expect(expected_requests)
                .mount(&server)
                .await;

            let result = map_access_from_token_at("test-token", &server.uri()).await.unwrap();
            assert_eq!(result.identity.id, "example");
            assert_eq!(result.token_details.unwrap().last_used_at.as_deref(), expected);
            assert_eq!(
                result
                    .provider_metadata
                    .and_then(|metadata| metadata.credential_last_used_source)
                    .as_deref(),
                expected.map(|_| LAST_USED_SOURCE),
            );
        }
        assert!(destination.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn organization_permissions_do_not_inflate_other_resource_risk() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/account/details"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"data": {"id": "user", "attributes": { "username": "member" }}}),
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET")).and(path("/api/v2/organizations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": [
                { "attributes": { "name": "admin-org", "permissions": { "can-destroy": true, "can-update": true } } },
                { "attributes": { "name": "read-org", "permissions": { "can-destroy": false, "can-update": false } } }
            ] }))).mount(&server).await;
        for org in ["admin-org", "read-org"] {
            Mock::given(method("GET")).and(path(format!("/api/v2/organizations/{org}/workspaces"))).and(query_param("page[number]", "1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": [{ "attributes": { "name": "workspace", "auto-apply": true, "locked": false } }] })))
                .mount(&server).await;
            Mock::given(method("GET"))
                .and(path(format!("/api/v2/organizations/{org}/workspaces")))
                .and(query_param("page[number]", "2"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": [] })))
                .mount(&server)
                .await;
        }
        let result = map_access_with_client(&Client::new(), "token", &server.uri()).await.unwrap();
        let risk_for = |name: &str| {
            result.resources.iter().find(|resource| resource.name == name).unwrap().risk.as_str()
        };
        assert_eq!(risk_for("admin-org"), "critical");
        assert_eq!(risk_for("admin-org/workspace"), "high");
        assert_eq!(risk_for("read-org"), "medium");
        assert_eq!(risk_for("read-org/workspace"), "low");
        assert!(matches!(result.severity, Severity::Critical));
    }
}

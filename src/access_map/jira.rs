use std::time::Duration;

use anyhow::{Result, anyhow};
use jiff::Timestamp;
use reqwest::{Client, Url, header};
use tracing::{debug, warn};

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ProviderMetadata,
    ResourceExposure, RoleBinding, Severity, build_recommendations,
};

// ─── API response types ─────────────────────────────────────────────────────

struct JiraUser {
    account_id: Option<String>,
    email_address: Option<String>,
    display_name: Option<String>,
    active: bool,
    account_type: Option<String>,
}

struct JiraProject {
    key: String,
    name: String,
    project_type_key: Option<String>,
}

struct JiraCredentialFile {
    token: String,
    base_url: String,
    activity: Option<JiraActivityCredentials>,
}

struct JiraActivityCredentials {
    account_id: String,
    token_id: String,
    audit_token: String,
}

// ─── Permission classification ──────────────────────────────────────────────

const ADMIN_PERMISSIONS: &[&str] = &["SYSTEM_ADMIN", "ADMINISTER_PROJECTS"];
const RISKY_PERMISSIONS: &[&str] =
    &["DELETE_ISSUES", "EDIT_ISSUES", "CREATE_ISSUES", "MANAGE_WATCHERS"];
const READ_PERMISSIONS: &[&str] = &["BROWSE_PROJECTS"];

const CHECKED_PERMISSIONS: &str = "BROWSE_PROJECTS,CREATE_ISSUES,EDIT_ISSUES,DELETE_ISSUES,MANAGE_WATCHERS,ADMINISTER_PROJECTS,SYSTEM_ADMIN";
const JIRA_PROJECTS_PAGE_SIZE: usize = 50;
const MAX_PROJECT_PAGES: usize = 50;

// ─── Public entry points ────────────────────────────────────────────────────

/// Entry point when invoked via `kingfisher access-map jira <CREDENTIAL>`.
pub(super) async fn map_access_with_policy(
    args: &AccessMapArgs,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "Jira credential",
        "Jira access-map requires a credential file containing the token and base URL",
    )?;

    let credential = parse_jira_credentials(&raw)?;
    let validated_url =
        super::validate_https_instance_url("Jira", &credential.base_url, allow_internal_ips)
            .await?;
    let client = super::build_ssrf_http_client(
        "Jira",
        Some(20),
        allow_internal_ips,
        super::is_loopback_http(&validated_url),
    )?;
    let activity = match credential.activity.as_ref() {
        Some(config) => {
            lookup_atlassian_activity(config).await.map(|date| (config.account_id.as_str(), date))
        }
        None => None,
    };
    map_access_with_client(&client, &credential.token, validated_url.as_str(), activity).await
}

/// Map access for a Jira token + base URL discovered during scanning.
pub(super) async fn map_access_from_token_and_url_with_policy(
    token: &str,
    base_url: &str,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let validated_url =
        super::validate_https_instance_url("Jira", base_url, allow_internal_ips).await?;
    let client = super::build_ssrf_http_client(
        "Jira",
        Some(20),
        allow_internal_ips,
        super::is_loopback_http(&validated_url),
    )?;
    map_access_with_client(&client, token, validated_url.as_str(), None).await
}

fn jira_client() -> Result<Client> {
    super::build_http_client("Jira", Some(20))
}

async fn map_access_with_client(
    client: &Client,
    token: &str,
    base_url: &str,
    activity: Option<(&str, Timestamp)>,
) -> Result<AccessMapResult> {
    map_access_with_client_and_limit(client, token, base_url, activity, MAX_PROJECT_PAGES).await
}

async fn map_access_with_client_and_limit(
    client: &Client,
    token: &str,
    base_url: &str,
    activity: Option<(&str, Timestamp)>,
    max_project_pages: usize,
) -> Result<AccessMapResult> {
    let base_url = base_url.trim_end_matches('/');

    let mut risk_notes: Vec<String> = Vec::new();
    let mut permissions = PermissionSummary::default();

    // ── 1. Identity ─────────────────────────────────────────────────────────
    let user = fetch_myself(client, token, base_url).await?;
    let last_used_at = activity
        .filter(|(account_id, _)| Some(*account_id) == user.account_id.as_deref())
        .map(|(_, date)| crate::util::format_rfc3339_auto_si(date));
    let provider_metadata = last_used_at.as_ref().map(|_| ProviderMetadata {
        credential_last_used_source: Some("Atlassian Cloud managed-account token activity".into()),
        ..ProviderMetadata::default()
    });

    let identity_id = user
        .email_address
        .clone()
        .or_else(|| user.account_id.clone())
        .unwrap_or_else(|| "unknown_jira_user".to_string());

    if !user.active {
        risk_notes.push("Jira account is marked as inactive".to_string());
    }

    // ── 2. Permissions ──────────────────────────────────────────────────────
    let granted_perms = fetch_permissions(client, token, base_url).await.unwrap_or_else(|err| {
        warn!("Jira access-map: permission check failed: {err}");
        risk_notes.push(format!("Permission enumeration failed: {err}"));
        Vec::new()
    });

    for perm in &granted_perms {
        if ADMIN_PERMISSIONS.contains(&perm.as_str()) {
            permissions.admin.push(perm.clone());
        } else if RISKY_PERMISSIONS.contains(&perm.as_str()) {
            permissions.risky.push(perm.clone());
        } else if READ_PERMISSIONS.contains(&perm.as_str()) {
            permissions.read_only.push(perm.clone());
        }
    }

    // ── 3. Projects (resources) ─────────────────────────────────────────────
    let (projects, project_note) = fetch_projects(client, token, base_url, max_project_pages).await;
    if let Some(note) = project_note {
        risk_notes.push(note);
    }

    // ── Build roles ─────────────────────────────────────────────────────────
    let roles = vec![RoleBinding {
        name: format!("jira_user:{}", user.account_type.as_deref().unwrap_or("unknown")),
        source: "jira".into(),
        permissions: granted_perms.clone(),
    }];

    // ── Build resources ─────────────────────────────────────────────────────
    let mut resources: Vec<ResourceExposure> = Vec::new();
    for proj in &projects {
        let has_write = granted_perms.iter().any(|p| {
            ADMIN_PERMISSIONS.contains(&p.as_str()) || RISKY_PERMISSIONS.contains(&p.as_str())
        });
        let risk = if has_write { "medium" } else { "low" };
        resources.push(ResourceExposure {
            resource_type: "jira_project".into(),
            name: format!("{} ({})", proj.name, proj.key),
            permissions: granted_perms.clone(),
            risk: risk.into(),
            reason: format!(
                "Jira {} project accessible by this token",
                proj.project_type_key.as_deref().unwrap_or("unknown")
            ),
        });
    }

    // ── Severity ────────────────────────────────────────────────────────────
    let severity = derive_severity(&permissions);

    // ── Risk notes ──────────────────────────────────────────────────────────
    if permissions.admin.contains(&"SYSTEM_ADMIN".to_string()) {
        risk_notes
            .push("Token has SYSTEM_ADMIN privilege — full Jira administration access".into());
    }
    if permissions.admin.contains(&"ADMINISTER_PROJECTS".to_string()) {
        risk_notes.push("Token can administer projects — project configuration access".into());
    }

    Ok(AccessMapResult {
        cloud: "jira".into(),
        identity: AccessSummary {
            id: identity_id,
            access_type: user.account_type.unwrap_or_else(|| "token".into()),
            project: None,
            tenant: None,
            account_id: user.account_id.clone(),
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: user.display_name,
            username: None,
            account_type: Some("api_token".into()),
            company: None,
            location: None,
            email: user.email_address,
            url: Some(base_url.to_string()),
            token_type: Some("bearer".into()),
            created_at: None,
            last_used_at,
            expires_at: None,
            user_id: user.account_id,
            scopes: granted_perms,
        }),
        provider_metadata,
        fingerprint: None,
    })
}

// ─── API helpers ────────────────────────────────────────────────────────────

async fn lookup_atlassian_activity(config: &JiraActivityCredentials) -> Option<Timestamp> {
    let observer = jira_client().ok()?;
    let base = Url::parse("https://api.atlassian.com").expect("valid Atlassian Cloud API URL");
    fetch_last_use(&observer, base, config).await
}

async fn fetch_last_use(
    client: &Client,
    mut base: Url,
    activity: &JiraActivityCredentials,
) -> Option<Timestamp> {
    // Documentation: https://developer.atlassian.com/cloud/admin/user-management/rest/api-group-api-tokens/
    base.path_segments_mut().ok()?.extend(["users", &activity.account_id, "manage", "api-tokens"]);
    let req = client
        .get(base)
        .bearer_auth(&activity.audit_token)
        .header(header::ACCEPT, "application/json")
        .timeout(Duration::from_secs(5));
    let (status, _, body) = super::send_for_bytes(req, "Atlassian Cloud token activity")
        .await
        .inspect_err(|_| debug!("Atlassian Cloud token activity lookup failed"))
        .ok()?;
    if !status.is_success() {
        debug!(status = %status, "Atlassian Cloud token activity lookup failed");
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
    val.as_array()?
        .iter()
        .find(|record| super::json_str(record, "id") == Some(activity.token_id.as_str()))
        .and_then(|record| super::json_str(record, "lastAccess"))
        .and_then(crate::util::parse_rfc3339_timestamp)
}

async fn fetch_myself(client: &Client, token: &str, base_url: &str) -> Result<JiraUser> {
    let v = super::bearer_get_json(
        client,
        &format!("{base_url}/rest/api/3/myself"),
        token,
        "Jira access-map: failed to query myself endpoint",
        "Jira access-map: myself endpoint returned",
        "Jira access-map: invalid myself JSON response",
    )
    .await?;
    Ok(JiraUser {
        account_id: super::json_string(&v, "accountId"),
        email_address: super::json_string(&v, "emailAddress"),
        display_name: super::json_string(&v, "displayName"),
        active: super::json_bool(&v, "active").unwrap_or(false),
        account_type: super::json_string(&v, "accountType"),
    })
}

async fn fetch_permissions(client: &Client, token: &str, base_url: &str) -> Result<Vec<String>> {
    let url = format!("{base_url}/rest/api/3/mypermissions?permissions={CHECKED_PERMISSIONS}");
    let v = super::bearer_get_json(
        client,
        &url,
        token,
        "Jira access-map: failed to query mypermissions endpoint",
        "Jira access-map: mypermissions endpoint returned",
        "Jira access-map: invalid mypermissions JSON response",
    )
    .await?;
    let perms = v
        .get("permissions")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| anyhow!("Jira access-map: invalid mypermissions JSON response"))?;
    let granted: Vec<String> = perms
        .iter()
        .filter(|(_, entry)| super::json_bool(entry, "havePermission").unwrap_or(false))
        .map(|(name, _)| name.clone())
        .collect();
    Ok(granted)
}

async fn fetch_projects(
    client: &Client,
    token: &str,
    base_url: &str,
    max_pages: usize,
) -> (Vec<JiraProject>, Option<String>) {
    let mut projects = Vec::new();
    let mut start_at = 0usize;
    let max_pages = max_pages.max(1);

    for page in 1..=max_pages {
        let mut url = match Url::parse(&format!("{base_url}/rest/api/3/project/search")) {
            Ok(url) => url,
            Err(err) => {
                let note = format!("Project enumeration failed: invalid URL: {err}");
                warn!("Jira access-map: {note}");
                return (projects, Some(note));
            }
        };
        url.query_pairs_mut()
            .append_pair("startAt", &start_at.to_string())
            .append_pair("maxResults", &JIRA_PROJECTS_PAGE_SIZE.to_string());

        let v = match super::bearer_get_json(
            client,
            url.as_str(),
            token,
            "Jira access-map: failed to query project search endpoint",
            "Jira access-map: project search endpoint returned",
            "Jira access-map: invalid project search JSON response",
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                let note = if page == 1 {
                    format!("Project enumeration failed: {err}")
                } else {
                    format!(
                        "Project enumeration stopped on page {page} (startAt={start_at}): {err}; results are partial"
                    )
                };
                warn!("Jira access-map: {note}");
                return (projects, Some(note));
            }
        };

        let Some(arr) = v.get("values").and_then(serde_json::Value::as_array) else {
            let note = if page == 1 {
                "Project enumeration failed: invalid project search JSON response".to_string()
            } else {
                format!(
                    "Project enumeration stopped on page {page} (startAt={start_at}): invalid project search JSON response; results are partial"
                )
            };
            warn!("Jira access-map: {note}");
            return (projects, Some(note));
        };

        let mut page_projects = Vec::with_capacity(arr.len());
        for item in arr {
            let (Some(key), Some(name)) =
                (super::json_string(item, "key"), super::json_string(item, "name"))
            else {
                let note = if page == 1 {
                    "Project enumeration failed: invalid project entry in search response"
                        .to_string()
                } else {
                    format!(
                        "Project enumeration stopped on page {page} (startAt={start_at}): invalid project entry in search response; results are partial"
                    )
                };
                warn!("Jira access-map: {note}");
                return (projects, Some(note));
            };
            page_projects.push(JiraProject {
                key,
                name,
                project_type_key: super::json_string(item, "projectTypeKey"),
            });
        }
        let count = page_projects.len();
        projects.extend(page_projects);

        let response_start = super::json_u64(&v, "startAt").map(|n| n as usize).unwrap_or(start_at);
        let is_last = super::json_bool(&v, "isLast");
        let total = super::json_u64(&v, "total").map(|n| n as usize);
        let next_start = response_start.saturating_add(count);

        if is_last == Some(true)
            || count == 0
            || total.is_some_and(|total| next_start >= total)
            || (is_last.is_none() && total.is_none() && count < JIRA_PROJECTS_PAGE_SIZE)
        {
            return (projects, None);
        }

        if next_start <= start_at {
            let note = "Project enumeration stopped because pagination cursor did not advance; results may be partial".to_string();
            warn!("Jira access-map: {note}");
            return (projects, Some(note));
        }

        if page == max_pages {
            let note = format!(
                "Project enumeration stopped after {max_pages} pages; results may be partial"
            );
            warn!("Jira access-map: {note}");
            return (projects, Some(note));
        }

        start_at = next_start;
    }

    (projects, None)
}

// ─── Credential parsing ─────────────────────────────────────────────────────

fn parse_jira_credentials(raw: &str) -> Result<JiraCredentialFile> {
    if raw.trim_start().starts_with('{') {
        let v: serde_json::Value = serde_json::from_slice(raw.as_bytes())
            .map_err(|_| anyhow!("Invalid Jira credential JSON; expected token and base_url"))?;
        let token = super::json_string(&v, "token")
            .or_else(|| super::json_string(&v, "api_token"))
            .or_else(|| super::json_string(&v, "apiToken"))
            .ok_or_else(|| anyhow!("Invalid Jira credential JSON; expected token and base_url"))?
            .trim()
            .to_owned();
        let base_url = super::json_string(&v, "base_url")
            .or_else(|| super::json_string(&v, "baseUrl"))
            .or_else(|| super::json_string(&v, "url"))
            .or_else(|| super::json_string(&v, "domain"))
            .ok_or_else(|| anyhow!("Invalid Jira credential JSON; expected token and base_url"))?
            .trim()
            .to_owned();
        let activity = match v.get("activity").filter(|a| !a.is_null()) {
            Some(a) => {
                let account_id = super::json_string(a, "account_id")
                    .ok_or_else(|| {
                        anyhow!("Invalid Jira credential JSON; expected token and base_url")
                    })?
                    .trim()
                    .to_owned();
                let token_id = super::json_string(a, "token_id")
                    .ok_or_else(|| {
                        anyhow!("Invalid Jira credential JSON; expected token and base_url")
                    })?
                    .trim()
                    .to_owned();
                let audit_token = super::json_string(a, "audit_token")
                    .ok_or_else(|| {
                        anyhow!("Invalid Jira credential JSON; expected token and base_url")
                    })?
                    .trim()
                    .to_owned();
                if account_id.is_empty()
                    || account_id.len() > 128
                    || !account_id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_')
                    })
                    || token_id.is_empty()
                    || token_id.len() > 128
                    || audit_token.is_empty()
                    || audit_token == token
                {
                    return Err(anyhow!(
                        "Jira activity requires account_id, token_id, and a separate audit_token"
                    ));
                }
                Some(JiraActivityCredentials { account_id, token_id, audit_token })
            }
            None => None,
        };
        return Ok(JiraCredentialFile { token, base_url, activity });
    }

    // Fall back to line-based: first line = token, second line = base_url
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if lines.len() >= 2 {
        return Ok(JiraCredentialFile {
            token: lines[0].into(),
            base_url: lines[1].into(),
            activity: None,
        });
    }

    Err(anyhow!(
        "Jira credential format not recognized. Provide JSON with token + base_url, or two lines (token, base_url)."
    ))
}

// ─── Severity derivation ────────────────────────────────────────────────────

fn derive_severity(permissions: &PermissionSummary) -> Severity {
    if permissions.admin.iter().any(|p| p == "SYSTEM_ADMIN") {
        Severity::Critical
    } else if permissions.admin.iter().any(|p| p == "ADMINISTER_PROJECTS") {
        Severity::High
    } else if !permissions.risky.is_empty() {
        Severity::Medium
    } else {
        Severity::Low
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param},
    };

    #[tokio::test]
    async fn atlassian_activity_matches_the_token_id_and_authenticated_account() {
        let server = MockServer::start().await;
        let credential = parse_jira_credentials(
            r#"{
            "token": "target", "base_url": "https://example.invalid",
            "activity": {"account_id": "account-1", "token_id": "target-id", "audit_token": "audit"}
        }"#,
        )
        .unwrap();
        let activity = credential.activity.unwrap();
        Mock::given(method("GET"))
            .and(path("/users/account-1/manage/api-tokens"))
            .and(header("authorization", "Bearer audit"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"id":"other-id","lastAccess":"2026-01-03T01:02:03Z"},
                {"id":"target-id","lastAccess":"2026-01-02T01:02:03Z"}
            ])))
            .expect(1)
            .mount(&server)
            .await;
        for (endpoint, body) in [
            ("/rest/api/3/myself", json!({"accountId": "account-1", "active": true})),
            ("/rest/api/3/mypermissions", json!({"permissions": {}})),
            (
                "/rest/api/3/project/search",
                json!({"values": [], "startAt": 0, "maxResults": 50, "total": 0, "isLast": true}),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(endpoint))
                .and(header("authorization", "Bearer target"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(2)
                .mount(&server)
                .await;
        }
        let client = jira_client().unwrap();
        let base = server.uri();
        let date = fetch_last_use(&client, base.parse().unwrap(), &activity).await.unwrap();
        for (account, expected) in
            [("account-1", Some("2026-01-02T01:02:03Z")), ("different-account", None)]
        {
            let mapped =
                map_access_with_client(&client, &credential.token, &base, Some((account, date)))
                    .await
                    .unwrap();
            assert_eq!(mapped.token_details.unwrap().last_used_at.as_deref(), expected);
        }
    }

    #[tokio::test]
    async fn paginates_projects_via_project_search_endpoint() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/myself"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accountId": "acc-1", "emailAddress": "alice@example.test", "active": true
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/mypermissions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "permissions": {"BROWSE_PROJECTS": {"havePermission": true}}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/project/search"))
            .and(query_param("startAt", "0"))
            .and(query_param("maxResults", "50"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "startAt": 0,
                "maxResults": 50,
                "total": 3,
                "isLast": false,
                "values": [
                    {"key": "ENG", "name": "Engineering", "projectTypeKey": "software"},
                    {"key": "SEC", "name": "Security", "projectTypeKey": "software"}
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/project/search"))
            .and(query_param("startAt", "2"))
            .and(query_param("maxResults", "50"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "startAt": 2,
                "maxResults": 50,
                "total": 3,
                "isLast": true,
                "values": [
                    {"key": "OPS", "name": "Operations", "projectTypeKey": "service_desk"}
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = jira_client().unwrap();
        let result =
            map_access_with_client_and_limit(&client, "jira-token", &server.uri(), None, 10)
                .await
                .unwrap();
        let project_names: Vec<&str> = result
            .resources
            .iter()
            .filter(|r| r.resource_type == "jira_project")
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(project_names, vec!["Engineering (ENG)", "Security (SEC)", "Operations (OPS)"]);
        assert!(result.risk_notes.is_empty(), "unexpected risk_notes: {:?}", result.risk_notes);
    }

    #[tokio::test]
    async fn records_partial_coverage_on_project_search_cap_and_mid_pagination_error() {
        let client = jira_client().unwrap();

        // Case 1: Page cap stops traversal and persists partial note.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/myself"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accountId": "acc-1", "active": true
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/mypermissions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"permissions": {}})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/project/search"))
            .and(query_param("startAt", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "startAt": 0, "maxResults": 50, "total": 100, "isLast": false,
                "values": [{"key": "P1", "name": "One"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/project/search"))
            .and(query_param("startAt", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "startAt": 1, "maxResults": 50, "total": 100, "isLast": false,
                "values": [{"key": "P2", "name": "Two"}]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let capped =
            map_access_with_client_and_limit(&client, "jira-token", &server.uri(), None, 2)
                .await
                .unwrap();
        assert_eq!(capped.resources.len(), 2);
        assert!(capped.risk_notes.iter().any(|n| n.contains("stopped after 2 pages")));
        assert_eq!(super::super::assessment::assess_for_test(&capped).coverage, "partial");

        // Case 2: Page 2 error preserves page 1 projects and records a partial note.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/myself"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accountId": "acc-1", "active": true
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/mypermissions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"permissions": {}})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/project/search"))
            .and(query_param("startAt", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "startAt": 0, "maxResults": 50, "total": 10, "isLast": false,
                "values": [{"key": "KEPT", "name": "Kept Project"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/project/search"))
            .and(query_param("startAt", "1"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;

        let partial =
            map_access_with_client_and_limit(&client, "jira-token", &server.uri(), None, 5)
                .await
                .unwrap();
        assert!(partial.resources.iter().any(|r| r.name == "Kept Project (KEPT)"));
        assert!(partial.risk_notes.iter().any(|n| n.contains("stopped on page 2")));
        assert_eq!(super::super::assessment::assess_for_test(&partial).coverage, "partial");
    }

    #[tokio::test]
    async fn jira_rejects_non_https_and_private_ip_base_urls_by_default() {
        let http_err =
            map_access_from_token_and_url_with_policy("jira-token", "http://example.com", false)
                .await
                .unwrap_err();
        assert!(http_err.to_string().contains("https://"), "{http_err}");

        let ssrf_err = map_access_from_token_and_url_with_policy(
            "jira-token",
            "https://169.254.169.254",
            false,
        )
        .await
        .unwrap_err();
        assert!(
            ssrf_err.to_string().contains("blocked") || ssrf_err.to_string().contains("internal"),
            "{ssrf_err}"
        );
    }
}

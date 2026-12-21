use anyhow::{Result, anyhow};
use reqwest::{Client, StatusCode, header};
use serde_json::Value;
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const HARNESS_API: &str = "https://app.harness.io";

struct HarnessOrg {
    identifier: Option<String>,
    name: Option<String>,
    account_identifier: Option<String>,
}

struct HarnessProject {
    identifier: Option<String>,
    name: Option<String>,
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Harness token",
        "Harness access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, HARNESS_API).await
}

async fn map_access_from_token_at(token: &str, api_base: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("Harness", None)?;
    let api_base = api_base.trim_end_matches('/');

    let aggregate = fetch_api_key_aggregate(&client, api_base, token).await?;
    let discovered_scopes = extract_first_string_vec(
        aggregate.as_ref(),
        &["data.scopes", "scopes", "data.permissions", "permissions"],
    );

    let token_name = extract_first_string(
        aggregate.as_ref(),
        &["data.name", "name", "data.identifier", "identifier"],
    );
    let token_id =
        extract_first_string(aggregate.as_ref(), &["data.id", "id", "data.uuid", "uuid"]);
    let account_id = extract_first_string(
        aggregate.as_ref(),
        &["data.accountIdentifier", "accountIdentifier", "data.accountId", "accountId"],
    );

    let mut risk_notes = Vec::new();
    let orgs = list_organizations(&client, api_base, token).await.unwrap_or_else(|err| {
        warn!("Harness access-map: organization enumeration failed: {err}");
        risk_notes.push(format!("Organization enumeration failed: {err}"));
        Vec::new()
    });

    let mut resources = Vec::new();
    let mut roles = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut total_projects = 0usize;

    for scope in &discovered_scopes {
        roles.push(RoleBinding {
            name: format!("scope:{scope}"),
            source: "harness".into(),
            permissions: vec![scope.clone()],
        });

        let scope_lc = scope.to_ascii_lowercase();
        if scope_lc.contains("admin") || scope_lc.contains("manage") || scope_lc.contains("owner") {
            permissions.admin.push(scope.clone());
        } else if scope_lc.contains("write")
            || scope_lc.contains("create")
            || scope_lc.contains("update")
            || scope_lc.contains("delete")
            || scope_lc.contains("execute")
        {
            permissions.risky.push(scope.clone());
        } else {
            permissions.read_only.push(scope.clone());
        }
    }

    for org in &orgs {
        let org_name = org
            .identifier
            .clone()
            .or_else(|| org.name.clone())
            .unwrap_or_else(|| "unknown_org".to_string());

        resources.push(ResourceExposure {
            resource_type: "organization".into(),
            name: org_name.clone(),
            permissions: vec!["organization:read".to_string()],
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Organization visible to this API key".to_string(),
        });

        let projects =
            list_projects(&client, api_base, token, &org_name).await.unwrap_or_else(|err| {
                warn!("Harness access-map: project enumeration for {org_name} failed: {err}");
                risk_notes.push(format!("Project enumeration for org {org_name} failed: {err}"));
                Vec::new()
            });

        total_projects += projects.len();
        for project in &projects {
            let project_name = project
                .identifier
                .clone()
                .or_else(|| project.name.clone())
                .unwrap_or_else(|| "unknown_project".to_string());

            resources.push(ResourceExposure {
                resource_type: "project".into(),
                name: format!("{org_name}/{project_name}"),
                permissions: vec!["project:read".to_string()],
                risk: severity_to_str(Severity::Medium).to_string(),
                reason: "Project visible to this API key".to_string(),
            });
        }
    }

    if resources.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: account_id.clone().unwrap_or_else(|| "harness_account".to_string()),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Harness account associated with this API key".into(),
        });
        risk_notes.push(
            "No organizations/projects were enumerable with this key (scope-limited or API access restricted)"
                .into(),
        );
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&permissions, total_projects);
    let identity_label = token_name.unwrap_or_else(|| "harness_api_key".to_string());

    Ok(AccessMapResult {
        cloud: "harness".into(),
        identity: AccessSummary {
            id: identity_label,
            access_type: "token".into(),
            project: None,
            tenant: None,
            account_id: account_id
                .or_else(|| orgs.iter().find_map(|o| o.account_identifier.clone())),
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: None,
            username: None,
            account_type: Some("api_key".into()),
            company: None,
            location: None,
            email: None,
            url: Some("https://app.harness.io/".into()),
            token_type: Some("pat".into()),
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: token_id,
            scopes: discovered_scopes,
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

async fn fetch_api_key_aggregate(
    client: &Client,
    api_base: &str,
    token: &str,
) -> Result<Option<Value>> {
    let req = client
        .get(format!("{api_base}/ng/api/apikey/aggregate"))
        .header("x-api-key", token)
        .header(header::ACCEPT, "application/json");
    let (status, _, body) = super::send_for_bytes(
        req,
        "Harness access-map: failed to query API key aggregate endpoint",
    )
    .await?;

    match status {
        StatusCode::OK | StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN => {
            let json = super::parse_json_value(
                &body,
                "Harness access-map: invalid JSON from aggregate endpoint",
            )?;
            Ok(Some(json))
        }
        StatusCode::UNAUTHORIZED => {
            Err(anyhow!("Harness access-map: token rejected with HTTP 401"))
        }
        status => {
            warn!("Harness access-map: aggregate endpoint returned HTTP {}", status);
            Ok(None)
        }
    }
}

async fn list_organizations(
    client: &Client,
    api_base: &str,
    token: &str,
) -> Result<Vec<HarnessOrg>> {
    let mut orgs = Vec::new();
    let mut page = 1usize;

    loop {
        let req = client
            .get(format!("{api_base}/v1/orgs?limit=100&page={page}"))
            .header("x-api-key", token)
            .header(header::ACCEPT, "application/json");
        let (status, _, body) =
            super::send_for_bytes(req, "Harness access-map: failed to list organizations").await?;

        match status {
            StatusCode::OK => {
                let json = super::parse_json_value(
                    &body,
                    "Harness access-map: invalid organizations JSON",
                )?;
                let items = extract_collection_slice(&json);
                if items.is_empty() {
                    break;
                }
                for item in items {
                    orgs.push(HarnessOrg {
                        identifier: super::json_string(item, "identifier"),
                        name: super::json_string(item, "name"),
                        account_identifier: super::json_string(item, "accountIdentifier"),
                    });
                }
                page += 1;
            }
            StatusCode::UNAUTHORIZED => {
                return Err(anyhow!("Harness access-map: organization listing unauthorized (401)"));
            }
            StatusCode::FORBIDDEN => break,
            status => {
                warn!("Harness access-map: org enumeration returned HTTP {}", status);
                break;
            }
        }
    }

    Ok(orgs)
}

async fn list_projects(
    client: &Client,
    api_base: &str,
    token: &str,
    org: &str,
) -> Result<Vec<HarnessProject>> {
    let mut projects = Vec::new();
    let mut page = 1usize;

    loop {
        let req = client
            .get(format!("{api_base}/v1/orgs/{org}/projects?limit=100&page={page}"))
            .header("x-api-key", token)
            .header(header::ACCEPT, "application/json");
        let (status, _, body) =
            super::send_for_bytes(req, "Harness access-map: failed to list projects").await?;

        match status {
            StatusCode::OK => {
                let json =
                    super::parse_json_value(&body, "Harness access-map: invalid projects JSON")?;
                let items = extract_collection_slice(&json);
                if items.is_empty() {
                    break;
                }
                for item in items {
                    projects.push(HarnessProject {
                        identifier: super::json_string(item, "identifier"),
                        name: super::json_string(item, "name"),
                    });
                }
                page += 1;
            }
            StatusCode::UNAUTHORIZED => {
                return Err(anyhow!("Harness access-map: project listing unauthorized (401)"));
            }
            StatusCode::FORBIDDEN => break,
            status => {
                warn!(
                    "Harness access-map: project enumeration for org {org} returned HTTP {}",
                    status
                );
                break;
            }
        }
    }

    Ok(projects)
}

fn extract_collection_slice(value: &Value) -> &[Value] {
    if let Some(arr) = value.as_array() {
        return arr;
    }
    if let Some(data) = value.get("data") {
        if let Some(arr) = data.as_array() {
            return arr;
        }
        if let Some(arr) = data.get("content").and_then(Value::as_array) {
            return arr;
        }
        if let Some(arr) = data.get("items").and_then(Value::as_array) {
            return arr;
        }
    }
    if let Some(arr) = value.get("content").and_then(Value::as_array) {
        return arr;
    }
    &[]
}

fn extract_first_string(value: Option<&Value>, paths: &[&str]) -> Option<String> {
    let value = value?;
    for path in paths {
        if let Some(v) = value_at_path(value, path)
            && let Some(s) = v.as_str()
            && !s.is_empty()
        {
            return Some(s.to_string());
        }
    }
    None
}

fn extract_first_string_vec(value: Option<&Value>, paths: &[&str]) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };

    for path in paths {
        if let Some(v) = value_at_path(value, path)
            && let Some(arr) = v.as_array()
        {
            let mut out: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .filter(|s| !s.is_empty())
                .collect();
            out.sort();
            out.dedup();
            if !out.is_empty() {
                return out;
            }
        }
    }

    Vec::new()
}

fn value_at_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

fn derive_severity(permissions: &PermissionSummary, total_projects: usize) -> Severity {
    if !permissions.admin.is_empty() {
        return Severity::High;
    }

    if !permissions.risky.is_empty() || total_projects > 0 {
        return Severity::Medium;
    }

    Severity::Low
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{any, header, method},
    };

    #[tokio::test]
    async fn api_key_header_is_never_forwarded_to_cross_origin_redirect() {
        let origin = MockServer::start().await;
        let destination = MockServer::start().await;

        Mock::given(method("GET"))
            .and(header("x-api-key", "secret-harness-key"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/steal", destination.uri())),
            )
            .mount(&origin)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&destination)
            .await;

        let _ = map_access_from_token_at("secret-harness-key", &origin.uri()).await;
        assert!(destination.received_requests().await.unwrap().is_empty());
    }
}

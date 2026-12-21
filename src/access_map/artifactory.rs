use anyhow::{Context, Result, anyhow};
use reqwest::{Client, Url, header};
use serde_json::Value;
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ProviderMetadata,
    ResourceExposure, RoleBinding, Severity, build_recommendations, jfrog, severity_to_str,
};

const MAX_REPO_RESOURCES: usize = 100;

struct ArtifactoryUser {
    name: Option<String>,
    email: Option<String>,
    admin: Option<bool>,
    groups: Vec<String>,
}

struct ArtifactoryRepo {
    key: Option<String>,
    repo_type: Option<String>,
    package_type: Option<String>,
}

/// Entry point when invoked via the CLI `access-map jfrog-art` subcommand.
pub(super) async fn map_access_with_policy(
    args: &AccessMapArgs,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "Artifactory credential file",
        "Artifactory access-map requires a credential file with token (and optionally base_url)",
    )?;
    let (token, base_url) = parse_artifactory_credentials(&raw)?;
    match base_url {
        Some(url) => {
            map_access_from_token_and_url_with_policy(&token, &url, allow_internal_ips).await
        }
        None => map_access_from_token(&token).await,
    }
}

/// Maps an Artifactory token without a known base URL.
/// Probes the shared JFrog cloud endpoint; instance-specific mapping requires a base URL.
pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    // A shared-endpoint probe cannot discover the token's Artifactory instance.
    // Return its observed ping result without claiming complete access mapping.
    let client = jfrog::build_client(false, false)?;
    let cloud_url = Url::parse("https://access.jfrog.io").context("Invalid JFrog cloud URL")?;

    // Try the JFrog cloud ping endpoint as a basic validation
    let ping_ok = ping_artifactory(&client, token, &cloud_url).await;

    let mut risk_notes = Vec::new();
    let mut permissions = PermissionSummary::default();

    if ping_ok {
        permissions.read_only.push("system:ping".to_string());
        risk_notes.push(
            "Token responded to JFrog cloud ping; base_url unknown so full mapping not possible"
                .to_string(),
        );
    } else {
        risk_notes.push(
            "Token did not respond to JFrog cloud ping; provide base_url for full mapping"
                .to_string(),
        );
    }

    let severity = Severity::Medium;
    Ok(AccessMapResult {
        cloud: "artifactory".into(),
        identity: AccessSummary {
            id: "unknown_artifactory_user".into(),
            access_type: "token".into(),
            project: None,
            tenant: None,
            account_id: None,
        },
        roles: Vec::new(),
        permissions,
        resources: Vec::new(),
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            token_type: Some("bearer_token".into()),
            ..Default::default()
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

/// Maps an Artifactory token with a known base URL to an access profile.
#[cfg(test)]
pub async fn map_access_from_token_and_url(token: &str, base_url: &str) -> Result<AccessMapResult> {
    map_access_from_token_and_url_with_policy(token, base_url, false).await
}

pub(super) async fn map_access_from_token_and_url_with_policy(
    token: &str,
    base_url: &str,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let base_url = jfrog::validate_instance_url(base_url, allow_internal_ips).await?;
    let display_base_url = base_url.as_str().trim_end_matches('/').to_string();
    let client = jfrog::build_client(allow_internal_ips, jfrog::is_loopback_http(&base_url))?;

    let mut risk_notes = Vec::new();
    let mut permissions = PermissionSummary::default();

    let last_used_at = jfrog::fetch_token_last_used(&client, token, &base_url).await;
    let provider_metadata = last_used_at.as_ref().map(|_| ProviderMetadata {
        credential_last_used_source: Some(jfrog::LAST_USED_SOURCE.into()),
        ..ProviderMetadata::default()
    });

    // Fetch current user info
    let user = fetch_current_user(&client, token, &base_url).await?;

    let username = user.name.clone().unwrap_or_default();
    let user_email = user.email.clone();
    let is_admin = user.admin.unwrap_or(false);
    let groups = user.groups.clone();

    let has_deployer = groups.iter().any(|g| g.to_lowercase().contains("deploy"));

    // Classify
    if is_admin {
        permissions.admin.push("artifactory:admin".to_string());
        permissions.admin.push("repositories:manage".to_string());
        permissions.admin.push("security:manage".to_string());
        permissions.admin.push("system:configure".to_string());
        risk_notes.push("Admin flag is set - full Artifactory control".to_string());
    }

    if has_deployer {
        permissions.risky.push("artifacts:deploy".to_string());
        permissions.risky.push("artifacts:delete".to_string());
        risk_notes.push("User is in a deployer group - supply chain risk".to_string());
    }

    for group in &groups {
        permissions.read_only.push(format!("group:{group}"));
    }

    // Fetch repositories
    let repos = fetch_repositories(&client, token, &base_url).await.unwrap_or_else(|err| {
        warn!("Artifactory access-map: repository listing failed: {err}");
        risk_notes.push(format!("Repository listing failed: {err}"));
        Vec::new()
    });

    if !repos.is_empty() {
        permissions.read_only.push("repositories:list".to_string());
    }

    permissions.sort_and_dedup();

    let severity = if is_admin {
        Severity::Critical
    } else if has_deployer {
        Severity::High
    } else {
        Severity::Medium
    };

    let roles = vec![RoleBinding {
        name: if is_admin { "artifactory:admin".into() } else { "artifactory:user".into() },
        source: "artifactory".into(),
        permissions: groups.iter().map(|g| format!("group:{g}")).collect(),
    }];

    let mut resources = vec![ResourceExposure {
        resource_type: "artifactory_instance".into(),
        name: display_base_url.clone(),
        permissions: if is_admin { vec!["admin".into()] } else { vec!["authenticated".into()] },
        risk: severity_to_str(severity).to_string(),
        reason: "Artifactory instance accessible with this token".to_string(),
    }];

    for repo in repos.iter().take(MAX_REPO_RESOURCES) {
        let repo_key = repo.key.clone().unwrap_or_default();
        let repo_type = repo.repo_type.clone().unwrap_or_default();
        let pkg_type = repo.package_type.clone().unwrap_or_default();

        let repo_risk = if has_deployer || is_admin { Severity::High } else { Severity::Low };

        resources.push(ResourceExposure {
            resource_type: format!("repository:{repo_type}"),
            name: repo_key,
            permissions: vec![format!("package_type:{pkg_type}")],
            risk: severity_to_str(repo_risk).to_string(),
            reason: if has_deployer || is_admin {
                "Repository with deploy/admin access - supply chain risk".to_string()
            } else {
                "Repository visible to this token".to_string()
            },
        });
    }

    if repos.len() > MAX_REPO_RESOURCES {
        risk_notes.push(format!(
            "Repository list truncated to first {MAX_REPO_RESOURCES} entries ({} total)",
            repos.len()
        ));
    }

    let identity_id = user_email.clone().unwrap_or_else(|| username.clone());

    Ok(AccessMapResult {
        cloud: "artifactory".into(),
        identity: AccessSummary {
            id: if identity_id.is_empty() { "artifactory_token".to_string() } else { identity_id },
            access_type: if is_admin { "admin".into() } else { "user".into() },
            project: None,
            tenant: None,
            account_id: None,
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: Some(username),
            username: None,
            account_type: Some(if is_admin { "admin".into() } else { "user".into() }),
            company: None,
            location: None,
            email: user_email,
            url: Some(display_base_url),
            token_type: Some("bearer_token".into()),
            created_at: None,
            last_used_at,
            expires_at: None,
            user_id: None,
            scopes: groups,
        }),
        provider_metadata,
        fingerprint: None,
    })
}

fn parse_artifactory_credentials(raw: &str) -> Result<(String, Option<String>)> {
    if let Ok(json) = serde_json::from_slice::<Value>(raw.as_bytes()) {
        let token = json
            .get("token")
            .or_else(|| json.get("access_token"))
            .or_else(|| json.get("api_key"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string());
        let base_url = json
            .get("base_url")
            .or_else(|| json.get("url"))
            .or_else(|| json.get("instance_url"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string());

        if let Some(token) = token {
            return Ok((token, base_url));
        }
    }

    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    match lines.len() {
        1 => Ok((lines[0].to_string(), None)),
        n if n >= 2 => Ok((lines[0].to_string(), Some(lines[1].to_string()))),
        _ => Err(anyhow!(
            "Artifactory credential format not recognized. Provide JSON with token (+ optional base_url), or lines."
        )),
    }
}

async fn ping_artifactory(client: &Client, token: &str, base_url: &Url) -> bool {
    let Ok(url) = jfrog::endpoint_url(base_url, &["artifactory", "api", "system", "ping"]) else {
        return false;
    };
    let resp = client.get(url).bearer_auth(token).send().await;

    matches!(resp, Ok(r) if r.status().is_success())
}

async fn fetch_current_user(
    client: &Client,
    token: &str,
    base_url: &Url,
) -> Result<ArtifactoryUser> {
    let url = jfrog::endpoint_url(base_url, &["artifactory", "api", "security", "current"])?;
    let resp = client
        .get(url)
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("Artifactory access-map: failed to query security/current endpoint")?;

    if !resp.status().is_success() {
        return Err(anyhow!(
            "Artifactory access-map: security/current endpoint returned HTTP {}",
            resp.status()
        ));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(reqwest::Error::without_url)
        .context("Artifactory access-map: invalid security/current JSON")?;
    let v =
        super::parse_json_value(&bytes, "Artifactory access-map: invalid security/current JSON")?;
    Ok(ArtifactoryUser {
        name: super::json_string(&v, "name"),
        email: super::json_string(&v, "email"),
        admin: super::json_bool(&v, "admin"),
        groups: super::json_string_vec(&v, "groups"),
    })
}

async fn fetch_repositories(
    client: &Client,
    token: &str,
    base_url: &Url,
) -> Result<Vec<ArtifactoryRepo>> {
    let url = jfrog::endpoint_url(base_url, &["artifactory", "api", "repositories"])?;
    let resp = client
        .get(url)
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("Artifactory access-map: failed to query repositories endpoint")?;

    if !resp.status().is_success() {
        return Err(anyhow!(
            "Artifactory access-map: repositories endpoint returned HTTP {}",
            resp.status()
        ));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(reqwest::Error::without_url)
        .context("Artifactory access-map: invalid repositories JSON")?;
    let v = super::parse_json_value(&bytes, "Artifactory access-map: invalid repositories JSON")?;
    let arr =
        v.as_array().ok_or_else(|| anyhow!("Artifactory access-map: invalid repositories JSON"))?;
    Ok(arr
        .iter()
        .map(|r| ArtifactoryRepo {
            key: super::json_string(r, "key"),
            repo_type: super::json_string(r, "type"),
            package_type: super::json_string(r, "packageType"),
        })
        .collect())
}

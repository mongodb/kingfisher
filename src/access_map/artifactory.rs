use anyhow::{Context, Result, anyhow};
use reqwest::{Client, Url, header};
use serde::Deserialize;
use serde_json::Value;
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ProviderMetadata,
    ResourceExposure, RoleBinding, Severity, build_recommendations, jfrog,
};

const MAX_REPO_RESOURCES: usize = 100;

#[derive(Deserialize)]
struct ArtifactoryUser {
    name: Option<String>,
    email: Option<String>,
    admin: Option<bool>,
    #[expect(dead_code)]
    #[serde(rename = "profileUpdatable")]
    profile_updatable: Option<bool>,
    #[serde(default)]
    groups: Vec<String>,
}

#[derive(Deserialize)]
struct ArtifactoryRepo {
    key: Option<String>,
    #[serde(rename = "type")]
    repo_type: Option<String>,
    #[serde(rename = "packageType")]
    package_type: Option<String>,
}

/// Entry point when invoked via the CLI `access-map jfrog-art` subcommand.
pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let path = args.credential_path.as_deref().ok_or_else(|| {
        anyhow!(
            "Artifactory access-map requires a credential file with token (and optionally base_url)"
        )
    })?;
    let raw = std::fs::read_to_string(path).with_context(|| {
        format!("Failed to read Artifactory credential file from {}", path.display())
    })?;
    let (token, base_url) = parse_artifactory_credentials(&raw)?;
    match base_url {
        Some(url) => map_access_from_token_and_url(&token, &url).await,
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

    permissions.admin.sort();
    permissions.admin.dedup();
    permissions.risky.sort();
    permissions.risky.dedup();
    permissions.read_only.sort();
    permissions.read_only.dedup();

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
    if let Ok(json) = serde_json::from_str::<Value>(raw) {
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

    resp.json().await.context("Artifactory access-map: invalid security/current JSON")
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

    resp.json().await.context("Artifactory access-map: invalid repositories JSON")
}

fn severity_to_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Unknown => "unknown",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

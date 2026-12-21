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

struct XrayRepo {
    name: Option<String>,
    repo_type: Option<String>,
}

struct XrayPolicy {
    name: Option<String>,
    policy_type: Option<String>,
}

/// Entry point when invoked via the CLI `access-map jfrog-xray` subcommand.
pub(super) async fn map_access_with_policy(
    args: &AccessMapArgs,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "JFrog Xray credential file",
        "JFrog Xray access-map requires a credential file with token (and optionally base_url)",
    )?;
    let (token, base_url) = parse_xray_credentials(&raw)?;
    match base_url {
        Some(url) => {
            map_access_from_token_and_url_with_policy(&token, &url, allow_internal_ips).await
        }
        None => map_access_from_token(&token).await,
    }
}

/// Maps a JFrog Xray token without a known base URL.
pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    let client = jfrog::build_client(false, false)?;
    let cloud_url = Url::parse("https://access.jfrog.io").context("Invalid JFrog cloud URL")?;

    // Without a base URL, try the generic JFrog cloud endpoint
    let ping_ok = ping_xray(&client, token, &cloud_url).await;

    let mut risk_notes = Vec::new();
    let mut permissions = PermissionSummary::default();

    if ping_ok {
        permissions.read_only.push("system:ping".to_string());
        risk_notes.push("Token responded to JFrog Xray cloud ping; base_url unknown so full mapping not possible".to_string());
    } else {
        risk_notes.push(
            "Token did not respond to JFrog Xray cloud ping; provide base_url for full mapping"
                .to_string(),
        );
    }

    let severity = Severity::Medium;
    Ok(AccessMapResult {
        cloud: "jfrog_xray".into(),
        identity: AccessSummary {
            id: "unknown_xray_user".into(),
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

/// Maps a JFrog Xray token with a known base URL to an access profile.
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

    // Ping
    let ping_ok = ping_xray(&client, token, &base_url).await;
    if !ping_ok {
        return Err(anyhow!("JFrog Xray access-map: ping failed"));
    }
    permissions.read_only.push("system:ping".to_string());

    // Fetch repos under binary manager
    let repos = fetch_repos(&client, token, &base_url).await.unwrap_or_else(|err| {
        warn!("JFrog Xray access-map: repo listing failed: {err}");
        risk_notes.push(format!("Repository listing failed: {err}"));
        Vec::new()
    });

    if !repos.is_empty() {
        permissions.read_only.push("repos:list".to_string());
    }

    // Fetch policies
    let policies = fetch_policies(&client, token, &base_url).await.unwrap_or_else(|err| {
        warn!("JFrog Xray access-map: policy listing failed: {err}");
        risk_notes.push(format!("Policy listing failed: {err}"));
        Vec::new()
    });

    let has_policy_access = !policies.is_empty();
    if has_policy_access {
        permissions.risky.push("policies:list".to_string());
        risk_notes.push(format!("Can view {} security policies", policies.len()));
    }

    // Treat non-empty policy/repository listings as capability hints. These
    // read-only probes do not establish write or policy-management permission.
    let can_manage_policies = has_policy_access && !policies.is_empty();
    let can_scan_repos = !repos.is_empty();

    if can_manage_policies {
        permissions.risky.push("policies:read".to_string());
        risk_notes.push("Policy management access detected".to_string());
    }

    if can_scan_repos {
        permissions.risky.push("repos:scan_control".to_string());
        risk_notes.push("Repository scanning control access detected".to_string());
    }

    permissions.sort_and_dedup();

    // Both capability hints yield High; either alone yields Medium.
    let severity = if can_manage_policies && can_scan_repos {
        Severity::High
    } else if can_manage_policies || can_scan_repos {
        Severity::Medium
    } else {
        Severity::Low
    };

    let roles = vec![RoleBinding {
        name: if can_manage_policies {
            "xray:policy_manager".into()
        } else if can_scan_repos {
            "xray:scanner".into()
        } else {
            "xray:viewer".into()
        },
        source: "jfrog_xray".into(),
        permissions: permissions
            .admin
            .iter()
            .chain(permissions.risky.iter())
            .chain(permissions.read_only.iter())
            .cloned()
            .collect(),
    }];

    let mut resources = vec![ResourceExposure {
        resource_type: "xray_instance".into(),
        name: display_base_url.clone(),
        permissions: vec!["authenticated".into()],
        risk: severity_to_str(severity).to_string(),
        reason: "JFrog Xray instance accessible with this token".to_string(),
    }];

    for repo in repos.iter().take(MAX_REPO_RESOURCES) {
        let repo_name = repo.name.clone().unwrap_or_default();
        let repo_type = repo.repo_type.clone().unwrap_or_default();

        resources.push(ResourceExposure {
            resource_type: format!("xray_repo:{repo_type}"),
            name: repo_name,
            permissions: vec!["scan:visible".into()],
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Repository visible in Xray scan configuration".to_string(),
        });
    }

    if repos.len() > MAX_REPO_RESOURCES {
        risk_notes.push(format!(
            "Repository list truncated to first {MAX_REPO_RESOURCES} entries ({} total)",
            repos.len()
        ));
    }

    for policy in &policies {
        if let Some(name) = &policy.name {
            let policy_type = policy.policy_type.clone().unwrap_or_else(|| "unknown".to_string());
            resources.push(ResourceExposure {
                resource_type: format!("xray_policy:{policy_type}"),
                name: name.clone(),
                permissions: vec!["policy:read".into()],
                risk: severity_to_str(Severity::Medium).to_string(),
                reason: "Security policy visible to this token".to_string(),
            });
        }
    }

    Ok(AccessMapResult {
        cloud: "jfrog_xray".into(),
        identity: AccessSummary {
            id: "xray_token".into(),
            access_type: "token".into(),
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
            url: Some(display_base_url),
            token_type: Some("bearer_token".into()),
            last_used_at,
            ..Default::default()
        }),
        provider_metadata,
        fingerprint: None,
    })
}

fn parse_xray_credentials(raw: &str) -> Result<(String, Option<String>)> {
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
            "JFrog Xray credential format not recognized. Provide JSON with token (+ optional base_url), or lines."
        )),
    }
}

async fn ping_xray(client: &Client, token: &str, base_url: &Url) -> bool {
    let Ok(url) = jfrog::endpoint_url(base_url, &["xray", "api", "v1", "system", "ping"]) else {
        return false;
    };
    let resp = client.get(url).bearer_auth(token).send().await;

    matches!(resp, Ok(r) if r.status().is_success())
}

async fn fetch_repos(client: &Client, token: &str, base_url: &Url) -> Result<Vec<XrayRepo>> {
    let url = jfrog::endpoint_url(base_url, &["xray", "api", "v1", "binMgr", "default", "repos"])?;
    let resp = client
        .get(url)
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("JFrog Xray access-map: failed to query binMgr repos endpoint")?;

    if !resp.status().is_success() {
        return Err(anyhow!(
            "JFrog Xray access-map: binMgr repos endpoint returned HTTP {}",
            resp.status()
        ));
    }

    // The response may be a direct array or wrapped in an object
    let bytes = resp
        .bytes()
        .await
        .map_err(reqwest::Error::without_url)
        .context("JFrog Xray access-map: invalid binMgr repos JSON")?;
    let body = super::parse_json_value(&bytes, "JFrog Xray access-map: invalid binMgr repos JSON")?;

    let items = body.as_array().or_else(|| body.get("repos").and_then(Value::as_array));
    Ok(items
        .map(|arr| {
            arr.iter()
                .filter(|v| v.is_object())
                .map(|v| XrayRepo {
                    name: super::json_string(v, "name"),
                    repo_type: super::json_string(v, "type"),
                })
                .collect()
        })
        .unwrap_or_default())
}

async fn fetch_policies(client: &Client, token: &str, base_url: &Url) -> Result<Vec<XrayPolicy>> {
    let url = jfrog::endpoint_url(base_url, &["xray", "api", "v1", "policies"])?;
    let resp = client
        .get(url)
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("JFrog Xray access-map: failed to query policies endpoint")?;

    if !resp.status().is_success() {
        return Err(anyhow!(
            "JFrog Xray access-map: policies endpoint returned HTTP {}",
            resp.status()
        ));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(reqwest::Error::without_url)
        .context("JFrog Xray access-map: invalid policies JSON")?;
    let body = super::parse_json_value(&bytes, "JFrog Xray access-map: invalid policies JSON")?;

    let items = body.as_array().or_else(|| body.get("policies").and_then(Value::as_array));
    Ok(items
        .map(|arr| {
            arr.iter()
                .filter(|v| v.is_object())
                .map(|v| XrayPolicy {
                    name: super::json_string(v, "name"),
                    policy_type: super::json_string(v, "type"),
                })
                .collect()
        })
        .unwrap_or_default())
}

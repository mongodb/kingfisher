use anyhow::{Context, Result, anyhow};
use kingfisher_core::url::{Host, Url};
use kingfisher_scanner::validation::http_client::{Client, header};
use log::warn;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

// ---------------------------------------------------------------------------
// API response types
// ---------------------------------------------------------------------------

struct TokenResponse {
    access_token: String,
    token_type: String,
    scope: String,
    expires_in: i64,
}

struct Auth0Client {
    client_id: String,
    name: String,
    app_type: String,
}

struct Auth0ResourceServer {
    identifier: String,
    name: String,
}

// ---------------------------------------------------------------------------
// Scope classification
// ---------------------------------------------------------------------------

fn classify_scope(scope: &str) -> ScopeCategory {
    if scope.starts_with("create:") || scope.starts_with("delete:") {
        return ScopeCategory::Admin;
    }
    if scope == "update:users" || scope == "update:clients" {
        return ScopeCategory::Admin;
    }
    if scope.starts_with("read:users")
        || scope.starts_with("read:clients")
        || scope.starts_with("update:")
    {
        return ScopeCategory::Risky;
    }
    if scope.starts_with("read:stats") || scope.starts_with("read:logs") {
        return ScopeCategory::Read;
    }
    // Default: treat unknown read: as read, unknown others as risky
    if scope.starts_with("read:") { ScopeCategory::Read } else { ScopeCategory::Risky }
}

enum ScopeCategory {
    Admin,
    Risky,
    Read,
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

#[inline(never)]
pub(super) fn map_access_from_credential_str(raw: &str) -> Result<AccessMapResult> {
    let json = super::parse_json_value(
        raw.as_bytes(),
        "Auth0 credential file must be valid JSON with client_id, client_secret, and domain",
    )?;
    let client_id = super::require_json_str(&json, "Auth0", "client_id")?;
    let client_secret = super::require_json_str(&json, "Auth0", "client_secret")?;
    let domain = super::require_json_str(&json, "Auth0", "domain")?;

    map_access_from_credentials(client_id, client_secret, domain)
}

pub fn map_access_from_credentials(
    client_id: &str,
    client_secret: &str,
    domain: &str,
) -> Result<AccessMapResult> {
    map_access_from_credentials_with_policy(client_id, client_secret, domain, false)
}

pub fn map_access_from_credentials_with_policy(
    client_id: &str,
    client_secret: &str,
    domain: &str,
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let (base_url, domain) = validate_auth0_domain(domain, allow_internal_ips)?;
    let client = super::build_ssrf_http_client(
        "Auth0",
        None,
        allow_internal_ips,
        base_url.scheme() == "http",
    )?;

    let mut risk_notes: Vec<String> = Vec::new();
    let mut permissions = PermissionSummary::default();

    // Step 1: exchange credentials for management API token
    let token_resp = fetch_token(&client, client_id, client_secret, &base_url)?;
    let scopes: Vec<String> =
        token_resp.scope.split_whitespace().map(String::from).filter(|s| !s.is_empty()).collect();

    // Classify scopes
    for scope in &scopes {
        match classify_scope(scope) {
            ScopeCategory::Admin => permissions.admin.push(scope.clone()),
            ScopeCategory::Risky => permissions.risky.push(scope.clone()),
            ScopeCategory::Read => permissions.read_only.push(scope.clone()),
        }
    }

    // Step 2: list clients
    let clients =
        fetch_clients(&client, &token_resp.access_token, &base_url).unwrap_or_else(|err| {
            warn!("Auth0 access-map: client listing failed: {err}");
            risk_notes.push(format!("Client listing failed: {err}"));
            Vec::new()
        });

    // Step 3: list resource servers
    let resource_servers = fetch_resource_servers(&client, &token_resp.access_token, &base_url)
        .unwrap_or_else(|err| {
            warn!("Auth0 access-map: resource server listing failed: {err}");
            risk_notes.push(format!("Resource server listing failed: {err}"));
            Vec::new()
        });

    // Determine severity
    let has_admin = !permissions.admin.is_empty();
    let has_risky = !permissions.risky.is_empty();
    let severity = if has_admin {
        Severity::Critical
    } else if has_risky {
        Severity::High
    } else {
        Severity::Medium
    };

    if !clients.is_empty() {
        risk_notes.push(format!("Management API can enumerate {} client(s)", clients.len()));
    }

    let roles = vec![RoleBinding {
        name: "auth0_client_credentials".into(),
        source: "auth0".into(),
        permissions: scopes.clone(),
    }];

    let mut resources = vec![ResourceExposure {
        resource_type: "auth0_tenant".into(),
        name: domain.clone(),
        permissions: scopes.clone(),
        risk: severity_to_str(severity).to_string(),
        reason: "Auth0 tenant reachable with these client credentials".to_string(),
    }];

    for c in &clients {
        resources.push(ResourceExposure {
            resource_type: "auth0_client".into(),
            name: if c.name.is_empty() { c.client_id.clone() } else { c.name.clone() },
            permissions: vec![format!("app_type:{}", c.app_type)],
            risk: severity_to_str(Severity::Medium).to_string(),
            reason: "Auth0 client application visible to management API".to_string(),
        });
    }

    for rs in &resource_servers {
        resources.push(ResourceExposure {
            resource_type: "auth0_resource_server".into(),
            name: if rs.name.is_empty() { rs.identifier.clone() } else { rs.name.clone() },
            permissions: vec!["resource_server:visible".into()],
            risk: severity_to_str(Severity::Medium).to_string(),
            reason: "Auth0 resource server (API) visible to management API".to_string(),
        });
    }

    permissions.sort_and_dedup();

    Ok(AccessMapResult {
        cloud: "auth0".into(),
        identity: AccessSummary {
            id: format!("{client_id}@{domain}"),
            access_type: "client_credentials".into(),
            project: None,
            tenant: Some(domain.clone()),
            account_id: None,
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: Some(client_id.to_string()),
            token_type: Some(token_resp.token_type),
            scopes,
            expires_at: if token_resp.expires_in > 0 {
                Some(format!("{}s from issuance", token_resp.expires_in))
            } else {
                None
            },
            ..Default::default()
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

// ---------------------------------------------------------------------------
// API helpers
// ---------------------------------------------------------------------------

fn validate_auth0_domain(domain: &str, allow_internal_ips: bool) -> Result<(Url, String)> {
    let trimmed = domain.trim().trim_end_matches('/');
    anyhow::ensure!(!trimmed.is_empty(), "Auth0 domain must not be empty");
    let candidate = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let url = super::validate_https_instance_url("Auth0", &candidate, allow_internal_ips)?;
    anyhow::ensure!(
        url.path().is_empty() || url.path() == "/",
        "Invalid Auth0 domain: unexpected path component"
    );
    if !allow_internal_ips {
        anyhow::ensure!(url.port().is_none(), "Invalid Auth0 domain: explicit port not allowed");
        anyhow::ensure!(
            matches!(url.host(), Some(Host::Domain(_))),
            "Invalid Auth0 domain: IP literal hosts are not allowed"
        );
    }
    let host_display =
        url.host_str().ok_or_else(|| anyhow!("Invalid Auth0 domain: missing host"))?.to_string();
    Ok((url, host_display))
}

fn fetch_token(
    client: &Client,
    client_id: &str,
    client_secret: &str,
    base_url: &Url,
) -> Result<TokenResponse> {
    let token_url = base_url.join("/oauth/token").context("Invalid Auth0 token URL")?;
    let audience = base_url.join("/api/v2/").context("Invalid Auth0 audience URL")?.to_string();
    let body = serde_json::json!({
        "client_id": client_id,
        "client_secret": client_secret,
        "audience": audience,
        "grant_type": "client_credentials",
    });

    let v = super::send_for_json(
        client
            .post(token_url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .json(&body),
        "Auth0 access-map: failed to exchange client credentials",
        "Auth0 access-map: token exchange failed with",
        "Auth0 access-map: invalid token response JSON",
    )?;
    Ok(TokenResponse {
        access_token: super::json_string(&v, "access_token")
            .ok_or_else(|| anyhow!("Auth0 access-map: invalid token response JSON"))?,
        token_type: super::json_string(&v, "token_type").unwrap_or_default(),
        scope: super::json_string(&v, "scope").unwrap_or_default(),
        expires_in: super::json_i64(&v, "expires_in").unwrap_or(0),
    })
}

fn fetch_clients(client: &Client, access_token: &str, base_url: &Url) -> Result<Vec<Auth0Client>> {
    let url = base_url.join("/api/v2/clients").context("Invalid Auth0 clients URL")?;
    let v = super::bearer_get_json(
        client,
        url.as_str(),
        access_token,
        "Auth0 access-map: failed to list clients",
        "Auth0 access-map: client listing returned",
        "Auth0 access-map: invalid client list JSON",
    )?;
    let arr = v.as_array().ok_or_else(|| anyhow!("Auth0 access-map: invalid client list JSON"))?;
    Ok(arr
        .iter()
        .map(|c| Auth0Client {
            client_id: super::json_string(c, "client_id").unwrap_or_default(),
            name: super::json_string(c, "name").unwrap_or_default(),
            app_type: super::json_string(c, "app_type").unwrap_or_default(),
        })
        .collect())
}

fn fetch_resource_servers(
    client: &Client,
    access_token: &str,
    base_url: &Url,
) -> Result<Vec<Auth0ResourceServer>> {
    let url =
        base_url.join("/api/v2/resource-servers").context("Invalid Auth0 resource-servers URL")?;
    let v = super::bearer_get_json(
        client,
        url.as_str(),
        access_token,
        "Auth0 access-map: failed to list resource servers",
        "Auth0 access-map: resource server listing returned",
        "Auth0 access-map: invalid resource server list JSON",
    )?;
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("Auth0 access-map: invalid resource server list JSON"))?;
    Ok(arr
        .iter()
        .map(|rs| Auth0ResourceServer {
            identifier: super::json_string(rs, "identifier").unwrap_or_default(),
            name: super::json_string(rs, "name").unwrap_or_default(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth0_domain_rejects_userinfo_ports_paths_and_internal_ips() {
        for bad in [
            "",
            "evil.com@169.254.169.254",
            "169.254.169.254",
            "127.0.0.1",
            "tenant.auth0.com:8443",
            "https://tenant.auth0.com/extra/path",
            "https://tenant.auth0.com?foo=bar",
            "http://tenant.auth0.com",
        ] {
            assert!(
                validate_auth0_domain(bad, false).is_err(),
                "expected Auth0 domain rejection for {bad:?}"
            );
        }
    }
}

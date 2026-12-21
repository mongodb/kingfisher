use anyhow::{Context, Result, anyhow};
use reqwest::{Client, header};
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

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
    app_id: String,
    scope: String,
    expires_in: i64,
}

struct UserInfo {
    user_id: String,
    name: String,
    payer_id: String,
}

// ---------------------------------------------------------------------------
// Scope classification
// ---------------------------------------------------------------------------

fn classify_scope(scope: &str) -> ScopeCategory {
    if scope == "openid" || scope.contains("/services/identity/management") {
        return ScopeCategory::Admin;
    }
    if scope.contains("/services/payments/") || scope.contains("/services/disputes/") {
        return ScopeCategory::Risky;
    }
    if scope.contains("/services/reporting/") {
        return ScopeCategory::Read;
    }
    // Default: treat unknown URI scopes as risky
    ScopeCategory::Risky
}

enum ScopeCategory {
    Admin,
    Risky,
    Read,
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let raw = super::read_credential_file(
        args,
        "PayPal credential file",
        "PayPal access-map requires a credential file with client_id and client_secret",
    )?;
    let json = super::parse_json_value(
        raw.as_bytes(),
        "PayPal credential file must be valid JSON with client_id and client_secret",
    )?;

    let client_id = json
        .get("client_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("PayPal credential JSON missing 'client_id'"))?;
    let client_secret = json
        .get("client_secret")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("PayPal credential JSON missing 'client_secret'"))?;

    map_access_from_credentials(client_id, client_secret).await
}

pub async fn map_access_from_credentials(
    client_id: &str,
    client_secret: &str,
) -> Result<AccessMapResult> {
    let client = super::build_http_client("PayPal", None)?;

    let mut risk_notes: Vec<String> = Vec::new();
    let mut permissions = PermissionSummary::default();

    // Try live first, then sandbox
    let (token_resp, is_sandbox) =
        match fetch_token(&client, client_id, client_secret, "api-m.paypal.com").await {
            Ok(resp) => (resp, false),
            Err(_live_err) => {
                let sandbox_resp =
                    fetch_token(&client, client_id, client_secret, "api-m.sandbox.paypal.com")
                        .await
                        .context(
                            "PayPal access-map: token exchange failed for both live and sandbox",
                        )?;
                risk_notes.push("Credentials are for the PayPal sandbox environment".to_string());
                (sandbox_resp, true)
            }
        };

    let base_host = if is_sandbox { "api-m.sandbox.paypal.com" } else { "api-m.paypal.com" };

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

    // Fetch user info
    let user_info =
        fetch_user_info(&client, &token_resp.access_token, base_host).await.unwrap_or_else(|err| {
            warn!("PayPal access-map: user info lookup failed: {err}");
            risk_notes.push(format!("User info lookup failed: {err}"));
            UserInfo { user_id: String::new(), name: String::new(), payer_id: String::new() }
        });

    // Determine severity
    let has_payment_scopes = scopes.iter().any(|s| s.contains("/services/payments/"));
    let severity = if is_sandbox {
        Severity::Medium
    } else if has_payment_scopes {
        Severity::Critical
    } else {
        Severity::High // live read-only is still High
    };

    let environment = if is_sandbox { "sandbox" } else { "live" };
    risk_notes.push(format!("PayPal environment: {environment}"));

    if !token_resp.app_id.is_empty() {
        risk_notes.push(format!("PayPal app_id: {}", token_resp.app_id));
    }

    let identity_id = if !user_info.payer_id.is_empty() {
        user_info.payer_id.clone()
    } else if !token_resp.app_id.is_empty() {
        token_resp.app_id.clone()
    } else {
        client_id.to_string()
    };

    let roles = vec![RoleBinding {
        name: format!("paypal_client_credentials_{environment}"),
        source: "paypal".into(),
        permissions: scopes.clone(),
    }];

    let resources = vec![ResourceExposure {
        resource_type: "paypal_account".into(),
        name: identity_id.clone(),
        permissions: scopes.clone(),
        risk: severity_to_str(severity).to_string(),
        reason: format!("PayPal {environment} account reachable with these credentials"),
    }];

    permissions.sort_and_dedup();

    Ok(AccessMapResult {
        cloud: "paypal".into(),
        identity: AccessSummary {
            id: identity_id,
            access_type: "client_credentials".into(),
            project: if token_resp.app_id.is_empty() { None } else { Some(token_resp.app_id) },
            tenant: None,
            account_id: if user_info.payer_id.is_empty() { None } else { Some(user_info.payer_id) },
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: if user_info.name.is_empty() { None } else { Some(user_info.name) },
            token_type: Some(token_resp.token_type),
            scopes,
            expires_at: if token_resp.expires_in > 0 {
                Some(format!("{}s from issuance", token_resp.expires_in))
            } else {
                None
            },
            user_id: if user_info.user_id.is_empty() { None } else { Some(user_info.user_id) },
            ..Default::default()
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

// ---------------------------------------------------------------------------
// API helpers
// ---------------------------------------------------------------------------

async fn fetch_token(
    client: &Client,
    client_id: &str,
    client_secret: &str,
    host: &str,
) -> Result<TokenResponse> {
    let v = super::send_for_json(
        client
            .post(format!("https://{host}/v1/oauth2/token"))
            .basic_auth(client_id, Some(client_secret))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body("grant_type=client_credentials"),
        "PayPal access-map: failed to exchange credentials",
        "PayPal access-map: token exchange failed with",
        "PayPal access-map: invalid token response JSON",
    )
    .await?;
    Ok(TokenResponse {
        access_token: super::json_string(&v, "access_token")
            .ok_or_else(|| anyhow!("PayPal access-map: invalid token response JSON"))?,
        token_type: super::json_string(&v, "token_type").unwrap_or_default(),
        app_id: super::json_string(&v, "app_id").unwrap_or_default(),
        scope: super::json_string(&v, "scope").unwrap_or_default(),
        expires_in: super::json_i64(&v, "expires_in").unwrap_or(0),
    })
}

async fn fetch_user_info(client: &Client, access_token: &str, host: &str) -> Result<UserInfo> {
    let v = super::bearer_get_json(
        client,
        &format!("https://{host}/v1/identity/oauth2/userinfo?schema=paypalv1.1"),
        access_token,
        "PayPal access-map: failed to fetch user info",
        "PayPal access-map: user info returned",
        "PayPal access-map: invalid user info JSON",
    )
    .await?;
    Ok(UserInfo {
        user_id: super::json_string(&v, "user_id").unwrap_or_default(),
        name: super::json_string(&v, "name").unwrap_or_default(),
        payer_id: super::json_string(&v, "payer_id").unwrap_or_default(),
    })
}

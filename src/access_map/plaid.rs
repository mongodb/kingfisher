use anyhow::{Result, anyhow};
use kingfisher_scanner::validation::http_client::{Client, StatusCode, header};
use log::warn;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

// ---------------------------------------------------------------------------
// Environment detection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum PlaidEnvironment {
    Production,
    Development,
    Sandbox,
}

impl PlaidEnvironment {
    fn host(self) -> &'static str {
        match self {
            PlaidEnvironment::Production => "production.plaid.com",
            PlaidEnvironment::Development => "development.plaid.com",
            PlaidEnvironment::Sandbox => "sandbox.plaid.com",
        }
    }

    fn label(self) -> &'static str {
        match self {
            PlaidEnvironment::Production => "production",
            PlaidEnvironment::Development => "development",
            PlaidEnvironment::Sandbox => "sandbox",
        }
    }

    fn severity(self) -> Severity {
        match self {
            PlaidEnvironment::Production => Severity::Critical,
            PlaidEnvironment::Development => Severity::High,
            PlaidEnvironment::Sandbox => Severity::Low,
        }
    }
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

#[inline(never)]
pub(super) fn map_access_from_credential_str(raw: &str) -> Result<AccessMapResult> {
    let json = super::parse_json_value(
        raw.as_bytes(),
        "Plaid credential file must be valid JSON with client_id and secret",
    )?;
    let client_id = super::require_json_str(&json, "Plaid", "client_id")?;
    let secret = super::require_json_str(&json, "Plaid", "secret")?;

    map_access_from_credentials(client_id, secret)
}

pub fn map_access_from_credentials(client_id: &str, secret: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("Plaid", None)?;

    let mut risk_notes: Vec<String> = Vec::new();
    let mut permissions = PermissionSummary::default();

    // Detect environment by trying production -> development -> sandbox
    let (env, institutions_total) = detect_environment(&client, client_id, secret)?;

    risk_notes.push(format!("Plaid environment: {}", env.label()));

    if let Some(total) = institutions_total {
        risk_notes.push(format!("Institutions available: {total}"));
    }

    // Classify permissions based on environment
    match env {
        PlaidEnvironment::Production => {
            permissions.admin.push("production:api_access".to_string());
            permissions.admin.push("production:real_financial_data".to_string());
        }
        PlaidEnvironment::Development => {
            permissions.risky.push("development:api_access".to_string());
            permissions.risky.push("development:test_financial_data".to_string());
        }
        PlaidEnvironment::Sandbox => {
            permissions.read_only.push("sandbox:api_access".to_string());
            permissions.read_only.push("sandbox:mock_data".to_string());
        }
    }

    // Try item/get (will likely fail without an access_token, but that's fine)
    match try_item_get(&client, client_id, secret, env) {
        Ok(()) => {
            risk_notes.push("item/get endpoint is reachable".to_string());
        }
        Err(err) => {
            // Expected to fail without access_token - not an error
            warn!("Plaid access-map: item/get probe (expected to fail): {err}");
        }
    }

    let severity = env.severity();

    let roles = vec![RoleBinding {
        name: format!("plaid_api_key_{}", env.label()),
        source: "plaid".into(),
        permissions: permissions
            .admin
            .iter()
            .chain(permissions.risky.iter())
            .chain(permissions.read_only.iter())
            .cloned()
            .collect(),
    }];

    let resources = vec![ResourceExposure {
        resource_type: "plaid_account".into(),
        name: format!("{client_id}@{}", env.label()),
        permissions: vec![format!("{}:api_access", env.label())],
        risk: severity_to_str(severity).to_string(),
        reason: format!("Plaid {} API access with real financial data implications", env.label()),
    }];

    permissions.sort_and_dedup();

    Ok(AccessMapResult {
        cloud: "plaid".into(),
        identity: AccessSummary {
            id: client_id.to_string(),
            access_type: "api_key".into(),
            project: Some(env.label().to_string()),
            tenant: None,
            account_id: Some(client_id.to_string()),
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: Some(format!("plaid_{}", env.label())),
            token_type: Some("client_credentials".into()),
            ..Default::default()
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

// ---------------------------------------------------------------------------
// API helpers
// ---------------------------------------------------------------------------

fn detect_environment(
    client: &Client,
    client_id: &str,
    secret: &str,
) -> Result<(PlaidEnvironment, Option<i64>)> {
    for env in
        [PlaidEnvironment::Production, PlaidEnvironment::Development, PlaidEnvironment::Sandbox]
    {
        if let Ok(total) = try_institutions_get(client, client_id, secret, env) {
            return Ok((env, Some(total)));
        }
    }

    Err(anyhow!("Plaid access-map: credentials not valid for production, development, or sandbox"))
}

fn try_institutions_get(
    client: &Client,
    client_id: &str,
    secret: &str,
    env: PlaidEnvironment,
) -> Result<i64> {
    let body = serde_json::json!({
        "client_id": client_id,
        "secret": secret,
        "count": 1,
        "offset": 0,
        "country_codes": ["US"],
    });

    let req = client
        .post(format!("https://{}/institutions/get", env.host()))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .json(&body);
    let (status, _, bytes) =
        super::send_for_bytes(req, "Plaid access-map: failed to query institutions/get")?;

    if status != StatusCode::OK {
        return Err(anyhow!(
            "Plaid access-map: institutions/get returned HTTP {} on {}",
            status,
            env.host()
        ));
    }

    let v = super::parse_json_value(&bytes, "Plaid access-map: invalid institutions/get JSON")?;
    Ok(super::json_i64(&v, "total").unwrap_or(0))
}

fn try_item_get(
    client: &Client,
    client_id: &str,
    secret: &str,
    env: PlaidEnvironment,
) -> Result<()> {
    let body = serde_json::json!({
        "client_id": client_id,
        "secret": secret,
        "access_token": "",
    });

    let req = client
        .post(format!("https://{}/item/get", env.host()))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .json(&body);
    let (status, _, _) = super::send_for_bytes(req, "Plaid access-map: failed to query item/get")?;

    if status.is_success() {
        Ok(())
    } else {
        Err(anyhow!("Plaid access-map: item/get returned HTTP {}", status))
    }
}

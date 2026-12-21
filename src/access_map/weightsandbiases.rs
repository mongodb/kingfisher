use anyhow::{Result, anyhow};
use reqwest::{Client, header};
use serde_json::json;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const WANDB_API: &str = "https://api.wandb.ai/graphql";

#[derive(Default)]
struct Viewer {
    id: Option<String>,
    username: Option<String>,
    email: Option<String>,
    name: Option<String>,
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Weights & Biases token",
        "Weights & Biases access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("Weights & Biases", None)?;

    let viewer = fetch_viewer(&client, token).await?;
    let token_kind = detect_token_type(token).to_string();

    let identity_id = viewer
        .email
        .clone()
        .or_else(|| viewer.username.clone())
        .or_else(|| viewer.name.clone())
        .or_else(|| viewer.id.clone())
        .unwrap_or_else(|| "wandb_user".to_string());

    let mut permissions = PermissionSummary::default();
    permissions.risky.push("workspace:api_access".to_string());
    permissions.read_only.push("viewer:read".to_string());

    let mut roles = Vec::new();
    roles.push(RoleBinding {
        name: format!("token_type:{token_kind}"),
        source: "weightsandbiases".into(),
        permissions: vec![format!("token:{token_kind}")],
    });

    let resources = vec![ResourceExposure {
        resource_type: "account".into(),
        name: identity_id.clone(),
        permissions: vec!["viewer:read".to_string(), "workspace:api_access".to_string()],
        risk: severity_to_str(Severity::Medium).to_string(),
        reason: "W&B account reachable with this API key".to_string(),
    }];

    let risk_notes = vec![
        "W&B does not expose fine-grained token scopes in this introspection path".to_string(),
    ];
    let severity = Severity::Medium;

    Ok(AccessMapResult {
        cloud: "weightsandbiases".into(),
        identity: AccessSummary {
            id: identity_id,
            access_type: "token".into(),
            project: None,
            tenant: None,
            account_id: viewer.id.clone(),
        },
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: viewer.name,
            username: viewer.username,
            account_type: Some("api_key".into()),
            company: None,
            location: None,
            email: viewer.email,
            url: Some("https://wandb.ai/settings".into()),
            token_type: Some(token_kind),
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: viewer.id,
            scopes: Vec::new(),
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

async fn fetch_viewer(client: &Client, token: &str) -> Result<Viewer> {
    let body = super::send_for_json(
        client
            .post(WANDB_API)
            .basic_auth("api", Some(token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .json(&json!({
                "query": "query { viewer { id username email name } }"
            })),
        "Weights & Biases access-map: failed to query viewer",
        "Weights & Biases access-map: viewer lookup failed with",
        "Weights & Biases access-map: invalid GraphQL response JSON",
    )
    .await?;

    let viewer = body.get("data").and_then(|d| d.get("viewer")).filter(|v| v.is_object());
    let errors = super::json_array(&body, "errors");
    if !errors.is_empty() && viewer.is_none() {
        let msg = errors
            .iter()
            .filter_map(|e| super::json_str(e, "message"))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(anyhow!("Weights & Biases access-map: GraphQL returned errors: {msg}"));
    }

    let v =
        viewer.ok_or_else(|| anyhow!("Weights & Biases access-map: viewer data not present"))?;
    Ok(Viewer {
        id: super::json_string(v, "id"),
        username: super::json_string(v, "username"),
        email: super::json_string(v, "email"),
        name: super::json_string(v, "name"),
    })
}

fn detect_token_type(token: &str) -> &'static str {
    if token.starts_with("wandb_v1_") {
        "wandb_v1"
    } else if token.len() == 40 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        "legacy_api_key"
    } else {
        "api_key"
    }
}

use anyhow::Result;
use reqwest::Client;
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const AIRTABLE_API: &str = "https://api.airtable.com";

struct AirtableWhoami {
    id: Option<String>,
    email: Option<String>,
    scopes: Vec<String>,
}

struct AirtableBase {
    id: Option<String>,
    name: Option<String>,
    permission_level: Option<String>,
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Airtable token",
        "Airtable access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("Airtable", None)?;

    let whoami = fetch_whoami(&client, token).await?;

    let username = whoami
        .email
        .clone()
        .unwrap_or_else(|| whoami.id.clone().unwrap_or_else(|| "airtable_user".to_string()));

    let identity = AccessSummary {
        id: username.clone(),
        access_type: "user".into(),
        project: None,
        tenant: None,
        account_id: whoami.id.clone(),
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();

    for scope in &whoami.scopes {
        let role = RoleBinding {
            name: format!("scope:{scope}"),
            source: "airtable".into(),
            permissions: vec![scope.clone()],
        };
        roles.push(role);

        match classify_scope(scope) {
            ScopeRisk::Admin => permissions.admin.push(scope.clone()),
            ScopeRisk::Write => permissions.risky.push(scope.clone()),
            ScopeRisk::Read => permissions.read_only.push(scope.clone()),
        }
    }

    let bases = list_bases(&client, token).await.unwrap_or_else(|err| {
        warn!("Airtable access-map: base enumeration failed: {err}");
        Vec::new()
    });

    for base in &bases {
        let base_name = base
            .name
            .clone()
            .or_else(|| base.id.clone())
            .unwrap_or_else(|| "unknown_base".to_string());

        let perm_level = base.permission_level.as_deref().unwrap_or("unknown");

        let risk = match perm_level {
            "create" => Severity::High,
            "edit" => Severity::Medium,
            "read" | "comment" => Severity::Low,
            _ => Severity::Medium,
        };

        resources.push(ResourceExposure {
            resource_type: "base".into(),
            name: base_name.clone(),
            permissions: vec![format!("permissionLevel:{perm_level}")],
            risk: severity_to_str(risk).to_string(),
            reason: format!("Airtable base accessible with {perm_level} permission"),
        });
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&whoami.scopes, &bases);

    if bases.is_empty() && whoami.scopes.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: username.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "Airtable account associated with the token".into(),
        });
        risk_notes.push("Token did not enumerate any bases or scopes".into());
    }

    Ok(AccessMapResult {
        cloud: "airtable".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: None,
            username: whoami.email.clone(),
            account_type: None,
            company: None,
            location: None,
            email: whoami.email.clone(),
            url: None,
            token_type: None,
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: whoami.id,
            scopes: whoami.scopes,
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

async fn fetch_whoami(client: &Client, token: &str) -> Result<AirtableWhoami> {
    let v = super::bearer_get_json(
        client,
        &format!("{AIRTABLE_API}/v0/meta/whoami"),
        token,
        "Airtable access-map: failed to fetch whoami",
        "Airtable access-map: whoami lookup failed with",
        "Airtable access-map: invalid whoami JSON",
    )
    .await?;
    Ok(AirtableWhoami {
        id: super::json_string(&v, "id"),
        email: super::json_string(&v, "email"),
        scopes: super::json_string_vec(&v, "scopes"),
    })
}

async fn list_bases(client: &Client, token: &str) -> Result<Vec<AirtableBase>> {
    let Some(v) = super::bearer_get_optional_json(
        client,
        &format!("{AIRTABLE_API}/v0/meta/bases"),
        token,
        "Airtable access-map: failed to list bases",
        "Airtable access-map: base enumeration failed with",
        "Airtable access-map: invalid bases JSON",
    )
    .await?
    else {
        return Ok(Vec::new());
    };
    Ok(super::json_array(&v, "bases")
        .iter()
        .map(|b| AirtableBase {
            id: super::json_string(b, "id"),
            name: super::json_string(b, "name"),
            permission_level: super::json_string(b, "permissionLevel"),
        })
        .collect())
}

enum ScopeRisk {
    Admin,
    Write,
    Read,
}

fn classify_scope(scope: &str) -> ScopeRisk {
    match scope {
        "schema:bases:write" | "user.email:read" => ScopeRisk::Admin,
        "data.records:write" | "data.recordComments:write" => ScopeRisk::Write,
        _ if scope.contains(":write") => ScopeRisk::Write,
        _ => ScopeRisk::Read,
    }
}

fn has_admin_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|s| matches!(s.as_str(), "schema:bases:write" | "user.email:read"))
}

fn has_write_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|s| s.contains(":write"))
}

fn derive_severity(scopes: &[String], bases: &[AirtableBase]) -> Severity {
    if has_admin_scope(scopes) {
        return Severity::Critical;
    }

    let has_write = has_write_scope(scopes);
    if has_write && bases.len() > 5 {
        return Severity::High;
    }

    if has_write {
        return Severity::Medium;
    }

    Severity::Low
}

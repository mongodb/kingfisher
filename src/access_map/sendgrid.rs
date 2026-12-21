use anyhow::Result;
use reqwest::Client;
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const SENDGRID_API: &str = "https://api.sendgrid.com";

struct SendGridAccount {
    account_type: Option<String>,
    reputation: Option<f64>,
}

#[derive(Default)]
struct SendGridProfile {
    city: Option<String>,
    company: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    username: Option<String>,
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "SendGrid token",
        "SendGrid access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("SendGrid", None)?;

    let account = fetch_account(&client, token).await?;

    let profile = fetch_profile(&client, token).await.unwrap_or_else(|err| {
        warn!("SendGrid access-map: profile lookup failed: {err}");
        SendGridProfile::default()
    });

    let username = profile
        .username
        .clone()
        .or_else(|| profile.email.clone())
        .unwrap_or_else(|| "sendgrid_user".to_string());

    let identity = AccessSummary {
        id: username.clone(),
        access_type: account.account_type.clone().unwrap_or_else(|| "api_key".into()),
        project: None,
        tenant: profile.company.clone(),
        account_id: profile.username.clone(),
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();

    // Fetch scopes
    let scopes = fetch_scopes(&client, token).await.unwrap_or_else(|err| {
        warn!("SendGrid access-map: scopes lookup failed: {err}");
        Vec::new()
    });

    for scope in &scopes {
        let role = RoleBinding {
            name: format!("scope:{scope}"),
            source: "sendgrid".into(),
            permissions: vec![scope.clone()],
        };
        roles.push(role);

        match classify_scope(scope) {
            ScopeRisk::Admin => permissions.admin.push(scope.clone()),
            ScopeRisk::Write => permissions.risky.push(scope.clone()),
            ScopeRisk::Read => permissions.read_only.push(scope.clone()),
        }
    }

    // Check for other API keys (indicates admin access)
    let other_api_keys = fetch_api_keys(&client, token).await.unwrap_or_else(|err| {
        warn!("SendGrid access-map: API keys enumeration failed: {err}");
        Vec::new()
    });

    if !other_api_keys.is_empty() {
        risk_notes.push(format!("Token can enumerate {} other API keys", other_api_keys.len()));
    }

    // Add account resource
    resources.push(ResourceExposure {
        resource_type: "account".into(),
        name: username.clone(),
        permissions: scopes.clone(),
        risk: severity_to_str(if has_admin_scope(&scopes) {
            Severity::Critical
        } else if has_mail_send(&scopes) {
            Severity::High
        } else {
            Severity::Medium
        })
        .to_string(),
        reason: "SendGrid account accessible with this token".to_string(),
    });

    if has_mail_send(&scopes) {
        resources.push(ResourceExposure {
            resource_type: "capability".into(),
            name: "mail.send".into(),
            permissions: vec!["mail.send".into()],
            risk: severity_to_str(Severity::High).to_string(),
            reason: "Token can send email as the organization - phishing risk".to_string(),
        });
    }

    for key_name in &other_api_keys {
        resources.push(ResourceExposure {
            resource_type: "api_key".into(),
            name: key_name.clone(),
            permissions: vec!["api_keys.read".into()],
            risk: severity_to_str(Severity::Medium).to_string(),
            reason: "API key enumerable with this token".to_string(),
        });
    }

    if let Some(rep) = account.reputation {
        risk_notes.push(format!("Sender reputation: {rep:.1}"));
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&scopes);

    if scopes.is_empty() {
        resources.push(ResourceExposure {
            resource_type: "account".into(),
            name: username.clone(),
            permissions: Vec::new(),
            risk: severity_to_str(Severity::Low).to_string(),
            reason: "SendGrid account associated with the token".into(),
        });
        risk_notes.push("Token did not enumerate any scopes".into());
    }

    Ok(AccessMapResult {
        cloud: "sendgrid".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: profile.first_name.as_ref().map(|f| {
                let last = profile.last_name.as_deref().unwrap_or("");
                format!("{f} {last}").trim().to_string()
            }),
            username: profile.username,
            account_type: account.account_type,
            company: profile.company,
            location: profile.city,
            email: profile.email,
            url: None,
            token_type: None,
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: None,
            scopes,
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

async fn fetch_account(client: &Client, token: &str) -> Result<SendGridAccount> {
    let v = super::bearer_get_json(
        client,
        &format!("{SENDGRID_API}/v3/user/account"),
        token,
        "SendGrid access-map: failed to fetch account info",
        "SendGrid access-map: account lookup failed with",
        "SendGrid access-map: invalid account JSON",
    )
    .await?;
    Ok(SendGridAccount {
        account_type: super::json_string(&v, "type"),
        reputation: v.get("reputation").and_then(serde_json::Value::as_f64),
    })
}

async fn fetch_profile(client: &Client, token: &str) -> Result<SendGridProfile> {
    let v = super::bearer_get_json(
        client,
        &format!("{SENDGRID_API}/v3/user/profile"),
        token,
        "SendGrid access-map: failed to fetch user profile",
        "SendGrid access-map: profile lookup failed with",
        "SendGrid access-map: invalid profile JSON",
    )
    .await?;
    Ok(SendGridProfile {
        city: super::json_string(&v, "city"),
        company: super::json_string(&v, "company"),
        email: super::json_string(&v, "email"),
        first_name: super::json_string(&v, "first_name"),
        last_name: super::json_string(&v, "last_name"),
        username: super::json_string(&v, "username"),
    })
}

async fn fetch_scopes(client: &Client, token: &str) -> Result<Vec<String>> {
    let Some(v) = super::bearer_get_optional_json(
        client,
        &format!("{SENDGRID_API}/v3/scopes"),
        token,
        "SendGrid access-map: failed to fetch scopes",
        "SendGrid access-map: scopes lookup failed with",
        "SendGrid access-map: invalid scopes JSON",
    )
    .await?
    else {
        return Ok(Vec::new());
    };
    Ok(super::json_string_vec(&v, "scopes"))
}

async fn fetch_api_keys(client: &Client, token: &str) -> Result<Vec<String>> {
    let Some(v) = super::bearer_get_optional_json(
        client,
        &format!("{SENDGRID_API}/v3/api_keys"),
        token,
        "SendGrid access-map: failed to list API keys",
        "SendGrid access-map: API keys enumeration failed with",
        "SendGrid access-map: invalid API keys JSON",
    )
    .await?
    else {
        return Ok(Vec::new());
    };
    Ok(super::json_array(&v, "result")
        .iter()
        .map(|k| super::json_string(k, "name").unwrap_or_else(|| "unnamed_key".to_string()))
        .collect())
}

enum ScopeRisk {
    Admin,
    Write,
    Read,
}

fn classify_scope(scope: &str) -> ScopeRisk {
    match scope {
        "api_keys.create" | "api_keys.delete" | "api_keys.update" | "user.account.update" => {
            ScopeRisk::Admin
        }
        s if s.starts_with("mail.send")
            || s.starts_with("marketing.")
            || s.starts_with("templates.")
            || s.starts_with("stats.") =>
        {
            ScopeRisk::Write
        }
        _ if scope.ends_with(".read") => ScopeRisk::Read,
        _ => ScopeRisk::Read,
    }
}

fn has_admin_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|s| {
        matches!(
            s.as_str(),
            "api_keys.create" | "api_keys.delete" | "api_keys.update" | "user.account.update"
        )
    })
}

fn has_mail_send(scopes: &[String]) -> bool {
    scopes.iter().any(|s| s == "mail.send")
}

fn derive_severity(scopes: &[String]) -> Severity {
    if has_admin_scope(scopes) {
        return Severity::Critical;
    }

    if has_mail_send(scopes) {
        return Severity::High;
    }

    let has_read = scopes.iter().any(|s| s.ends_with(".read"));
    if has_read {
        return Severity::Medium;
    }

    Severity::Low
}

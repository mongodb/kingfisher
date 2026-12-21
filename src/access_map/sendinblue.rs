use anyhow::Result;
use reqwest::{Client, header};
use tracing::warn;

use crate::cli::commands::access_map::AccessMapArgs;

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ResourceExposure,
    RoleBinding, Severity, build_recommendations, severity_to_str,
};

const BREVO_API: &str = "https://api.brevo.com";

struct BrevoAccount {
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    company_name: Option<String>,
    plan: Vec<BrevoPlan>,
}

struct BrevoPlan {
    plan_type: Option<String>,
    credits: Option<f64>,
}

struct BrevoSender {
    name: Option<String>,
    email: Option<String>,
}

pub async fn map_access(args: &AccessMapArgs) -> Result<AccessMapResult> {
    let token = super::read_credential_file(
        args,
        "Brevo (Sendinblue) token",
        "Brevo (Sendinblue) access-map requires a validated token from scan results",
    )?;

    map_access_from_token(&token).await
}

pub async fn map_access_from_token(token: &str) -> Result<AccessMapResult> {
    map_access_from_token_at(token, BREVO_API).await
}

async fn map_access_from_token_at(token: &str, api_base: &str) -> Result<AccessMapResult> {
    let client = super::build_http_client("Brevo", None)?;
    let api_base = api_base.trim_end_matches('/');

    let account = fetch_account(&client, api_base, token).await?;

    let username = account.email.clone().unwrap_or_else(|| "brevo_user".to_string());

    let identity = AccessSummary {
        id: username.clone(),
        access_type: "api_key".into(),
        project: None,
        tenant: account.company_name.clone(),
        account_id: account.email.clone(),
    };

    let mut risk_notes = Vec::new();
    let mut resources = Vec::new();
    let mut permissions = PermissionSummary::default();
    let mut roles = Vec::new();
    let mut detected_scopes: Vec<String> = Vec::new();

    // Brevo API keys are full-access; determine capabilities by probing endpoints
    let senders = fetch_senders(&client, api_base, token).await.unwrap_or_else(|err| {
        warn!("Brevo access-map: senders lookup failed: {err}");
        Vec::new()
    });

    let contacts_accessible = probe_contacts(&client, api_base, token).await;
    let templates_accessible = probe_templates(&client, api_base, token).await;

    // Brevo doesn't have granular scopes; full API key grants everything
    detected_scopes.push("account.read".into());

    if !senders.is_empty() {
        detected_scopes.push("senders.read".into());
        detected_scopes.push("email.send".into());
        risk_notes.push(format!(
            "Token has access to {} configured senders - email sending possible",
            senders.len()
        ));
    }

    if contacts_accessible {
        detected_scopes.push("contacts.read".into());
        detected_scopes.push("contacts.write".into());
    }

    if templates_accessible {
        detected_scopes.push("templates.read".into());
        detected_scopes.push("templates.write".into());
    }

    // Since Brevo API keys are full-access, classify as admin
    permissions.admin.push("full_api_key".into());
    roles.push(RoleBinding {
        name: "full_api_key".into(),
        source: "brevo".into(),
        permissions: detected_scopes.clone(),
    });

    for scope in &detected_scopes {
        match classify_scope(scope) {
            ScopeRisk::Admin => { /* already added full_api_key above */ }
            ScopeRisk::Write => permissions.risky.push(scope.clone()),
            ScopeRisk::Read => permissions.read_only.push(scope.clone()),
        }
    }

    // Account-level resource
    resources.push(ResourceExposure {
        resource_type: "account".into(),
        name: username.clone(),
        permissions: detected_scopes.clone(),
        risk: severity_to_str(if !senders.is_empty() { Severity::High } else { Severity::Medium })
            .to_string(),
        reason: "Brevo account accessible with full API key".to_string(),
    });

    // Add plan information
    for plan in &account.plan {
        let plan_type = plan.plan_type.as_deref().unwrap_or("unknown");
        let credits = plan.credits.unwrap_or(0.0);
        risk_notes.push(format!("Plan: {plan_type}, credits: {credits}"));

        resources.push(ResourceExposure {
            resource_type: "plan".into(),
            name: plan_type.to_string(),
            permissions: vec!["account.read".into()],
            risk: severity_to_str(Severity::Low).to_string(),
            reason: format!("Brevo plan with {credits} credits"),
        });
    }

    // Sender resources
    for sender in &senders {
        let sender_name = sender.name.clone().unwrap_or_else(|| "unnamed_sender".to_string());
        let sender_email = sender.email.clone().unwrap_or_default();

        resources.push(ResourceExposure {
            resource_type: "sender".into(),
            name: format!("{sender_name} <{sender_email}>"),
            permissions: vec!["email.send".into()],
            risk: severity_to_str(Severity::High).to_string(),
            reason: "Configured sender - can be used to send email".to_string(),
        });
    }

    if contacts_accessible {
        resources.push(ResourceExposure {
            resource_type: "capability".into(),
            name: "contacts".into(),
            permissions: vec!["contacts.read".into(), "contacts.write".into()],
            risk: severity_to_str(Severity::Medium).to_string(),
            reason: "Contact list accessible - contains recipient PII".to_string(),
        });
    }

    if templates_accessible {
        resources.push(ResourceExposure {
            resource_type: "capability".into(),
            name: "templates".into(),
            permissions: vec!["templates.read".into(), "templates.write".into()],
            risk: severity_to_str(Severity::Medium).to_string(),
            reason: "Email templates accessible and modifiable".to_string(),
        });
    }

    permissions.sort_and_dedup();

    let severity = derive_severity(&senders);

    Ok(AccessMapResult {
        cloud: "sendinblue".into(),
        identity,
        roles,
        permissions,
        resources,
        severity,
        recommendations: build_recommendations(severity),
        risk_notes,
        token_details: Some(AccessTokenDetails {
            name: account.first_name.as_ref().map(|f| {
                let last = account.last_name.as_deref().unwrap_or("");
                format!("{f} {last}").trim().to_string()
            }),
            username: account.email.clone(),
            account_type: account.plan.first().and_then(|p| p.plan_type.clone()),
            company: account.company_name,
            location: None,
            email: account.email,
            url: None,
            token_type: Some("api_key".into()),
            created_at: None,
            last_used_at: None,
            expires_at: None,
            user_id: None,
            scopes: detected_scopes,
        }),
        provider_metadata: None,
        fingerprint: None,
    })
}

async fn fetch_account(client: &Client, api_base: &str, token: &str) -> Result<BrevoAccount> {
    let v = super::send_for_json(
        client
            .get(format!("{api_base}/v3/account"))
            .header("api-key", token)
            .header(header::ACCEPT, "application/json"),
        "Brevo access-map: failed to fetch account info",
        "Brevo access-map: account lookup failed with",
        "Brevo access-map: invalid account JSON",
    )
    .await?;
    let plan = super::json_array(&v, "plan")
        .iter()
        .map(|p| BrevoPlan {
            plan_type: super::json_string(p, "type"),
            credits: p.get("credits").and_then(serde_json::Value::as_f64),
        })
        .collect();
    Ok(BrevoAccount {
        email: super::json_string(&v, "email"),
        first_name: super::json_string(&v, "firstName"),
        last_name: super::json_string(&v, "lastName"),
        company_name: super::json_string(&v, "companyName"),
        plan,
    })
}

async fn fetch_senders(client: &Client, api_base: &str, token: &str) -> Result<Vec<BrevoSender>> {
    let v = super::send_for_json(
        client
            .get(format!("{api_base}/v3/senders"))
            .header("api-key", token)
            .header(header::ACCEPT, "application/json"),
        "Brevo access-map: failed to fetch senders",
        "Brevo access-map: senders lookup failed with",
        "Brevo access-map: invalid senders JSON",
    )
    .await?;
    Ok(super::json_array(&v, "senders")
        .iter()
        .map(|s| BrevoSender {
            name: super::json_string(s, "name"),
            email: super::json_string(s, "email"),
        })
        .collect())
}

async fn probe_contacts(client: &Client, api_base: &str, token: &str) -> bool {
    let req = client
        .get(format!("{api_base}/v3/contacts?limit=1"))
        .header("api-key", token)
        .header(header::ACCEPT, "application/json");
    match super::send_for_bytes(req, "Brevo access-map: contacts probe failed").await {
        Ok((status, _, _)) => status.is_success(),
        Err(err) => {
            warn!("Brevo access-map: contacts probe failed: {err}");
            false
        }
    }
}

async fn probe_templates(client: &Client, api_base: &str, token: &str) -> bool {
    let req = client
        .get(format!("{api_base}/v3/smtp/templates?limit=1"))
        .header("api-key", token)
        .header(header::ACCEPT, "application/json");
    match super::send_for_bytes(req, "Brevo access-map: templates probe failed").await {
        Ok((status, _, _)) => status.is_success(),
        Err(err) => {
            warn!("Brevo access-map: templates probe failed: {err}");
            false
        }
    }
}

enum ScopeRisk {
    Admin,
    Write,
    Read,
}

fn classify_scope(scope: &str) -> ScopeRisk {
    match scope {
        "full_api_key" => ScopeRisk::Admin,
        s if s.contains(".write") || s == "email.send" => ScopeRisk::Write,
        _ => ScopeRisk::Read,
    }
}

fn derive_severity(senders: &[BrevoSender]) -> Severity {
    if !senders.is_empty() {
        return Severity::High;
    }

    Severity::Medium
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{any, header, method, path},
    };

    #[tokio::test]
    async fn api_key_header_is_never_forwarded_to_cross_origin_redirect() {
        let origin = MockServer::start().await;
        let destination = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v3/account"))
            .and(header("api-key", "secret-brevo-key"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/steal", destination.uri())),
            )
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&destination)
            .await;

        assert!(map_access_from_token_at("secret-brevo-key", &origin.uri()).await.is_err());
        assert!(destination.received_requests().await.unwrap().is_empty());
    }
}

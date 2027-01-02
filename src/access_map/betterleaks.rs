//! Opt-in access mapping from a custom or built-in Betterleaks v2 analysis program.

use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow};
use kingfisher_core::fx_hash::FxHashMap;
use kingfisher_rules::{
    BetterleaksValidation, Confidence, Validation, get_builtin_rules,
    liquid::{self, ValueView},
};
use kingfisher_scanner::validation::{
    betterleaks::{
        BetterleaksAnalysisEvidence, analyze_with_evidence_sync, validate_with_evidence_sync,
    },
    limits::{ResourceTimeout, timeout_sync},
};
use serde_json::{Map, Value};

use super::{
    AccessMapResult, AccessSummary, AccessTokenDetails, PermissionSummary, ProviderMetadata,
    Severity,
};

fn builtin_betterleaks_configs() -> Result<&'static FxHashMap<String, BetterleaksValidation>> {
    static CONFIGS: OnceLock<FxHashMap<String, BetterleaksValidation>> = OnceLock::new();
    if let Some(configs) = CONFIGS.get() {
        return Ok(configs);
    }
    let rules = get_builtin_rules(Some(Confidence::Low))
        .context("Failed to load built-in rules for Betterleaks access mapping")?;
    let mut map = FxHashMap::default();
    for (id, syntax) in rules.rules {
        if let Some(Validation::Betterleaks(config)) = syntax.validation {
            map.insert(id, config);
        }
    }
    let _ = CONFIGS.set(map);
    Ok(CONFIGS.get().expect("builtin Betterleaks configs initialized"))
}

/// Validate an Algolia application ID before interpolating it into a DNS hostname.
pub(crate) fn validate_algolia_app_id(raw: &str) -> Result<String> {
    let app_id = raw.trim();
    if app_id.is_empty()
        || app_id.len() > 59
        || app_id.starts_with('-')
        || app_id.ends_with('-')
        || !app_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(anyhow!(
            "Invalid Algolia app_id: must contain only ASCII alphanumerics or hyphens (1-59 chars)"
        ));
    }
    Ok(app_id.to_string())
}

/// Build an `AnalysisRequest` targeting an embedded built-in Betterleaks rule.
pub(crate) fn build_builtin_request(
    rule_id: &str,
    secret: &str,
    components: &[(&str, &str)],
    fingerprint: String,
    allow_internal_ips: bool,
) -> Result<AnalysisRequest> {
    let configs = builtin_betterleaks_configs()?;
    let config = configs
        .get(rule_id)
        .cloned()
        .ok_or_else(|| anyhow!("built-in Betterleaks rule '{rule_id}' not found"))?;
    if config.analyze.is_none() {
        return Err(anyhow!("rule '{rule_id}' has no Betterleaks analyze program"));
    }

    let captures = vec![("TOKEN".to_string(), secret.to_string(), 0, secret.len())];
    let mut globals = liquid::Object::new();
    globals
        .insert("__BETTERLEAKS_RULE_ID".into(), liquid::model::Value::scalar(rule_id.to_owned()));
    let mut cap_obj = Map::new();
    cap_obj.insert("TOKEN".to_string(), Value::String(secret.to_string()));
    if let Ok(value) = liquid::model::to_value(&cap_obj) {
        globals.insert("__BETTERLEAKS_FINDING_CAPTURES".into(), value);
    }
    if !components.is_empty() {
        let mut comp_map = Map::new();
        for (comp_id, val) in components {
            if !val.is_empty() {
                comp_map.insert(
                    (*comp_id).to_string(),
                    serde_json::json!({ "secret": *val, "captures": [] }),
                );
                if let Some(var_name) = config.components.get(*comp_id) {
                    globals
                        .insert(var_name.clone(), liquid::model::Value::scalar((*val).to_owned()));
                }
            }
        }
        if !comp_map.is_empty()
            && let Ok(value) = liquid::model::to_value(&comp_map)
        {
            globals.insert("__BETTERLEAKS_COMPONENTS".into(), value);
        }
    }

    Ok(AnalysisRequest {
        allow_internal_ips,
        rule_id: rule_id.to_string(),
        config,
        captures,
        globals,
        validation_result: None,
        fingerprint,
    })
}

/// Run an embedded built-in Betterleaks rule's `validate` + `analyze` directly.
pub(crate) fn map_builtin_rule(
    rule_id: &str,
    secret: &str,
    components: &[(&str, &str)],
    allow_internal_ips: bool,
) -> Result<AccessMapResult> {
    let request =
        build_builtin_request(rule_id, secret, components, String::new(), allow_internal_ips)?;
    map_access_with_evidence(request, None)
}

#[derive(Clone)]
pub struct AnalysisRequest {
    pub allow_internal_ips: bool,
    pub rule_id: String,
    pub config: BetterleaksValidation,
    pub captures: Vec<(String, String, usize, usize)>,
    pub globals: liquid::Object,
    pub validation_result: Option<Value>,
    pub fingerprint: String,
}

impl std::fmt::Debug for AnalysisRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnalysisRequest").field("rule_id", &self.rule_id).finish_non_exhaustive()
    }
}

pub(crate) fn map_access_with_evidence(
    request: AnalysisRequest,
    evidence: Option<BetterleaksAnalysisEvidence>,
) -> Result<AccessMapResult> {
    timeout_sync(std::time::Duration::from_secs(30), move || map_access_inner(request, evidence))
        .context("Betterleaks credential analysis timed out")?
}

fn build_analysis_client(
    allow_internal_ips: bool,
) -> Result<kingfisher_scanner::validation::http_client::Client> {
    let mut client_builder = kingfisher_scanner::validation::http_client::Client::builder()
        .user_agent(crate::validation::GLOBAL_USER_AGENT.as_str())
        .redirect(kingfisher_scanner::validation::http_client::redirect::Policy::none())
        .resource_timeout(std::time::Duration::from_secs(30));
    if !allow_internal_ips {
        client_builder = client_builder.dns_resolver(std::sync::Arc::new(
            kingfisher_scanner::validation::SsrfSafeResolver::new(false),
        ));
    }
    Ok(client_builder.build()?)
}

fn map_access_inner(
    request: AnalysisRequest,
    evidence: Option<BetterleaksAnalysisEvidence>,
) -> Result<AccessMapResult> {
    let mut credentials: Vec<String> =
        request.captures.iter().map(|(_, value, ..)| value.clone()).collect();
    for variable in request.config.components.values() {
        if let Some(value) = request
            .globals
            .get(variable.as_str())
            .or_else(|| request.globals.get(variable.to_uppercase().as_str()))
        {
            credentials.push(value.to_kstr().to_string());
        }
    }
    for name in ["__BETTERLEAKS_COMPONENTS", "__BETTERLEAKS_FINDING_CAPTURES"] {
        if let Some(value) =
            request.globals.get(name).and_then(|value| serde_json::to_value(value).ok())
        {
            let value = if let Value::String(source) = value {
                serde_json::from_slice(source.as_bytes()).unwrap_or(Value::Null)
            } else {
                value
            };
            credential_strings(&value, &mut credentials);
        }
    }
    credentials.retain(|value| !value.is_empty());
    crate::util::sort_stable_by(&mut credentials, |a, b| b.len().cmp(&a.len()));
    credentials.dedup();
    let client = build_analysis_client(request.allow_internal_ips)?;
    let (validation, evidence) = match request.validation_result {
        Some(validation) => (validation, evidence),
        None => {
            let (validation, evidence) = validate_with_evidence_sync(
                &request.config,
                &request.captures,
                &request.globals,
                &client,
                request.allow_internal_ips,
            );
            if !validation.valid {
                if request.rule_id == "betterleaks.algolia-api-key"
                    && let Some(public_search_map) =
                        algolia_public_search_key_result(&request, &validation.body)
                {
                    return Ok(public_search_map);
                }
                // A provider or rule may echo the submitted credential in its
                // reason or metadata. Only report the locally classified outcome.
                anyhow::bail!(
                    "Credential validation failed for {}: {}",
                    request.rule_id,
                    validation.outcome.display_name()
                );
            }
            (validation.analysis_data.unwrap_or(Value::Null), evidence)
        }
    };
    let mut analysis = analyze_with_evidence_sync(
        &request.config,
        &request.captures,
        &request.globals,
        &client,
        request.allow_internal_ips,
        &validation,
        evidence.as_ref(),
    )?;
    sanitize_analysis(&mut analysis, &credentials);
    Ok(analysis_result(&request.rule_id, analysis))
}

fn credential_strings(value: &Value, output: &mut Vec<String>) {
    match value {
        Value::String(value) => output.push(value.clone()),
        Value::Array(values) => {
            for value in values {
                credential_strings(value, output);
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                credential_strings(value, output);
            }
        }
        _ => {}
    }
}

fn sanitize_analysis(value: &mut Value, credentials: &[String]) {
    for field in ["reason", "metadata"] {
        if let Some(value) = value.get_mut(field) {
            redact_value(value, credentials);
        }
    }
    if let Some(identity) = value.get_mut("identity") {
        redact_identity(identity, credentials);
    }
}

fn redact_identity(value: &mut Value, credentials: &[String]) {
    match value {
        Value::Object(values) => {
            for value in values.values_mut() {
                redact_identity(value, credentials);
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_identity(value, credentials);
            }
        }
        _ => redact_value(value, credentials),
    }
}

fn redact_value(value: &mut Value, credentials: &[String]) {
    let sanitize = |value: &str| {
        credentials
            .iter()
            .fold(value.to_string(), |value, credential| value.replace(credential, "[REDACTED]"))
    };
    match value {
        Value::String(value) => *value = sanitize(value),
        Value::Array(values) => {
            for value in values {
                redact_value(value, credentials);
            }
        }
        Value::Object(values) => {
            let original = std::mem::take(values);
            for (name, mut value) in original {
                redact_value(&mut value, credentials);
                values.insert(sanitize(&name), value);
            }
        }
        _ => {}
    }
}

/// Map built-in Betterleaks rule IDs that back canonical Kingfisher access-map
/// providers back to their stable provider identifier (e.g. `"slack"`, `"algolia"`).
/// Custom rules and unmapped Betterleaks rules keep their literal `rule_id`.
fn canonical_provider_name(rule_id: &str) -> &str {
    match rule_id {
        "betterleaks.slack-bot-token"
        | "betterleaks.slack-user-token"
        | "betterleaks.slack-app-token"
        | "betterleaks.slack-config-access-token"
        | "betterleaks.slack-config-refresh-token"
        | "betterleaks.slack-legacy-bot-token"
        | "betterleaks.slack-legacy-token" => "slack",
        "betterleaks.airtable-personnal-access-token" => "airtable",
        "betterleaks.algolia-api-key" => "algolia",
        "betterleaks.harness-api-key" => "harness",
        "betterleaks.huggingface-access-token" => "huggingface",
        "betterleaks.paypal-client-secret.1" => "paypal",
        "betterleaks.sendgrid-api-token" => "sendgrid",
        "betterleaks.square-access-token" => "square",
        "betterleaks.weights-and-biases-api-key" | "betterleaks.weights-and-biases-api-key-v1" => {
            "weightsandbiases"
        }
        _ => rule_id,
    }
}

/// Betterleaks treats public/read-only Algolia Search API keys as `invalid` during
/// validation so scans skip public frontend keys, while reporting their ACL list in
/// `metadata.acl`. Preserve explicit blast-radius mapping for those read-only keys.
fn algolia_public_search_key_result(
    request: &AnalysisRequest,
    validation_body: &str,
) -> Option<AccessMapResult> {
    let parsed: Value = serde_json::from_str(validation_body).ok()?;
    let reason = parsed.get("reason").and_then(Value::as_str)?;
    if reason != "Public Algolia Search API key" {
        return None;
    }
    let acl: Vec<String> = parsed["metadata"]["acl"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if acl.is_empty() {
        return None;
    }

    let app_id = request
        .globals
        .get("__BETTERLEAKS_COMPONENTS")
        .and_then(|v| serde_json::to_value(v).ok())
        .and_then(|v| {
            let v = if let Value::String(s) = v {
                serde_json::from_str(&s).unwrap_or(Value::Null)
            } else {
                v
            };
            v.get("algolia-application-id")
                .and_then(|c| c.get("secret"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .or_else(|| {
            request.config.components.get("algolia-application-id").and_then(|var| {
                request
                    .globals
                    .get(var.as_str())
                    .or_else(|| request.globals.get(var.to_uppercase().as_str()))
                    .map(|v| v.to_kstr().to_string())
            })
        })
        .filter(|s| !s.is_empty());

    let analysis = serde_json::json!({
        "identity": {
            "account": {
                "id": app_id.as_deref().unwrap_or("unknown"),
            }
        },
        "capabilities": ["read"],
        "severity": "low",
        "reason": reason,
        "metadata": {
            "token_type": "search_api_key",
            "acl": acl,
            "application_id": app_id,
        }
    });
    let mut result = analysis_result(&request.rule_id, analysis);
    result.permissions.read_only = acl;
    Some(result)
}

fn analysis_result(rule_id: &str, analysis: Value) -> AccessMapResult {
    let identity = &analysis["identity"];
    let metadata = &analysis["metadata"];
    let capabilities: Vec<String> = analysis["capabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let mut permissions = PermissionSummary::default();
    for capability in &capabilities {
        match capability.as_str() {
            "admin" | "manage_users" => permissions.admin.push(capability.clone()),
            "create_credentials" => permissions.privilege_escalation.push(capability.clone()),
            "write" | "read_secrets" => permissions.risky.push(capability.clone()),
            "read" => permissions.read_only.push(capability.clone()),
            _ => {}
        }
    }
    let severity = match analysis["severity"].as_str() {
        Some("critical") => Severity::Critical,
        Some("high") => Severity::High,
        Some("medium") => Severity::Medium,
        Some("low") => Severity::Low,
        _ => Severity::Unknown,
    };
    let non_empty =
        |v: &Value| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
    let string_list = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let account_id = non_empty(&identity["account"]["id"]);
    let tenant = non_empty(&identity["account"]["name"]);
    let user_id = non_empty(&identity["id"]);
    let username = non_empty(&identity["username"]);
    let name = non_empty(&identity["name"]);
    let email = non_empty(&identity["email"]);
    let token_type = non_empty(&metadata["token_type"]).or_else(|| non_empty(&metadata["role"]));
    let expires_at = non_empty(&metadata["expires_at"]);
    let scopes = {
        let s = string_list(&metadata["scopes"]);
        if !s.is_empty() {
            s
        } else {
            let acl = string_list(&metadata["acl"]);
            if !acl.is_empty() { acl } else { string_list(&metadata["permissions"]) }
        }
    };
    let token_details = if name.is_some()
        || username.is_some()
        || email.is_some()
        || token_type.is_some()
        || expires_at.is_some()
        || user_id.is_some()
        || !scopes.is_empty()
    {
        Some(AccessTokenDetails {
            name: name.clone(),
            username: username.clone(),
            email: email.clone(),
            token_type,
            expires_at,
            user_id: user_id.clone(),
            scopes,
            ..Default::default()
        })
    } else {
        None
    };
    let risk_notes = if capabilities.is_empty() {
        vec![
            "Analysis established no positive capabilities; the credential's risk is unknown."
                .into(),
        ]
    } else {
        Vec::new()
    };
    AccessMapResult {
        cloud: canonical_provider_name(rule_id).to_owned(),
        fingerprint: None,
        identity: AccessSummary {
            id: user_id
                .or(username)
                .or(name)
                .or(email)
                .or_else(|| account_id.clone())
                .or_else(|| non_empty(&metadata["app_id"]))
                .unwrap_or_else(|| "unknown".into()),
            access_type: "credential".into(),
            project: None,
            tenant,
            account_id,
        },
        roles: Vec::new(),
        permissions,
        resources: Vec::new(),
        severity,
        recommendations: vec!["Revoke exposed credentials and review observed access.".into()],
        risk_notes,
        token_details,
        provider_metadata: Some(ProviderMetadata {
            betterleaks_analysis: Some(analysis),
            ..Default::default()
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_mapping_omits_validation_body_and_credentials() {
        let request = AnalysisRequest {
            allow_internal_ips: false,
            rule_id: "custom.fixture".to_owned(),
            config: serde_json::from_value(serde_json::json!({
                "expression": r#"{"result":"invalid","reason":finding.secret,"metadata":{"detail":"private-provider-data"}}"#,
                "analyze": r#"{"capabilities":[]}"#,
            })).unwrap(),
            captures: vec![("TOKEN".into(), "private-credential".into(), 0, 18)],
            globals: liquid::Object::new(),
            validation_result: None,
            fingerprint: String::new(),
        };
        let error = map_access_inner(request, None).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("custom.fixture"));
        assert!(!message.contains("private-credential"));
        assert!(!message.contains("private-provider-data"));
    }

    #[test]
    fn analysis_preserves_public_evidence_and_maps_positive_capabilities() {
        let public = serde_json::json!({
            "identity": {"id":"alice", "account":{"id":"account-7", "name":"Example", "domains":["example.test"]}},
            "severity": "high",
            "capabilities": ["read", "read_secrets"],
            "metadata": {"scopes":["secrets:read"]}
        });
        let mapped = analysis_result("custom.acme", public.clone());
        assert_eq!(mapped.identity.id, "alice");
        assert_eq!(mapped.identity.account_id.as_deref(), Some("account-7"));
        assert_eq!(mapped.identity.tenant.as_deref(), Some("Example"));
        assert!(matches!(mapped.severity, Severity::High));
        assert_eq!(mapped.permissions.read_only, ["read"]);
        assert_eq!(mapped.permissions.risky, ["read_secrets"]);
        assert_eq!(mapped.provider_metadata.unwrap().betterleaks_analysis, Some(public));
    }
    #[test]
    fn analysis_without_positive_grants_retains_unknown_risk() {
        let mapped = analysis_result("custom.acme", serde_json::json!({"severity":"unknown"}));
        assert!(matches!(mapped.severity, Severity::Unknown));
        assert!(mapped.risk_notes[0].contains("unknown"));
    }

    #[test]
    fn analysis_uses_canonical_severity_and_username_identity() {
        let mapped = analysis_result(
            "custom.acme",
            serde_json::json!({"identity":{"username":"alice"}, "capabilities":["read"],"severity":"medium"}),
        );
        assert_eq!(mapped.identity.id, "alice");
        assert!(matches!(mapped.severity, Severity::Medium));
        let write = analysis_result(
            "custom.acme",
            serde_json::json!({"capabilities":["write"],"severity":"high"}),
        );
        assert!(matches!(write.severity, Severity::High));
    }
    #[test]
    fn public_analysis_redacts_primary_and_component_values_recursively() {
        let mut evidence = serde_json::json!({"identity":{"id":"secret-account"},"metadata":{"secret-token":["Bearer secret-token",{"nested":"secret-account"}]},"capabilities":["read"],"severity":"medium"});
        sanitize_analysis(&mut evidence, &["secret-token".into(), "secret-account".into()]);
        let output = serde_json::to_string(&evidence).unwrap();
        assert!(!output.contains("secret-token"));
        assert!(!output.contains("secret-account"));
        assert_eq!(evidence["capabilities"], serde_json::json!(["read"]));
        assert_eq!(evidence["metadata"]["[REDACTED]"][0], "Bearer [REDACTED]");
    }

    #[tokio::test]
    async fn analysis_client_enforces_connect_time_ssrf_resolver_unless_allowed() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        let server = MockServer::start().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
        let url = format!("http://localhost:{}/probe", server.address().port());

        let blocked = build_analysis_client(false).unwrap();
        assert!(blocked.get(&url).send().is_err());
        assert!(server.received_requests().await.unwrap().is_empty());

        let allowed = build_analysis_client(true).unwrap();
        let resp = allowed.get(&url).send().unwrap();
        assert_eq!(resp.status(), kingfisher_scanner::validation::http_client::StatusCode::OK);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[test]
    fn empty_identity_fields_fall_back_and_populate_token_details() {
        let public = serde_json::json!({
            "identity": {"id": "", "username": "  ", "name": "Ops Key", "email": "ops@example.test", "account": {"id": "acct-9", "name": ""}},
            "severity": "medium",
            "capabilities": ["read"],
            "metadata": {"scopes": ["read:data", ""], "role": "service", "expires_at": "2027-01-01"}
        });
        let mapped = analysis_result("betterleaks.test", public);
        assert_eq!(mapped.identity.id, "Ops Key");
        assert_eq!(mapped.identity.account_id.as_deref(), Some("acct-9"));
        assert!(mapped.identity.tenant.is_none());
        let details = mapped.token_details.expect("token_details populated");
        assert_eq!(details.name.as_deref(), Some("Ops Key"));
        assert_eq!(details.email.as_deref(), Some("ops@example.test"));
        assert_eq!(details.token_type.as_deref(), Some("service"));
        assert_eq!(details.expires_at.as_deref(), Some("2027-01-01"));
        assert_eq!(details.scopes, ["read:data"]);
    }

    #[test]
    fn validate_algolia_app_id_rejects_injection_and_accepts_valid_labels() {
        assert_eq!(validate_algolia_app_id("MYAPP123").unwrap(), "MYAPP123");
        assert_eq!(validate_algolia_app_id(" my-app-1 ").unwrap(), "my-app-1");
        assert!(validate_algolia_app_id("").is_err());
        assert!(validate_algolia_app_id("-bad").is_err());
        assert!(validate_algolia_app_id("bad-").is_err());
        assert!(validate_algolia_app_id("evil.attacker.com").is_err());
        assert!(validate_algolia_app_id("a/b").is_err());
    }

    #[test]
    fn retired_provider_builtin_rules_have_analyze_programs() {
        for (rule_id, components) in [
            ("betterleaks.airtable-personnal-access-token", &[][..]),
            ("betterleaks.algolia-api-key", &[("algolia-application-id", "APP123")][..]),
            ("betterleaks.harness-api-key", &[][..]),
            ("betterleaks.huggingface-access-token", &[][..]),
            ("betterleaks.paypal-client-secret.1", &[("paypal-client-id.1", "CID123")][..]),
            ("betterleaks.sendgrid-api-token", &[][..]),
            ("betterleaks.slack-bot-token", &[][..]),
            ("betterleaks.slack-user-token", &[][..]),
            ("betterleaks.square-access-token", &[][..]),
            ("betterleaks.weights-and-biases-api-key", &[][..]),
            ("betterleaks.weights-and-biases-api-key-v1", &[][..]),
        ] {
            let req =
                build_builtin_request(rule_id, "synthetic-secret", components, "fp".into(), false)
                    .unwrap_or_else(|err| panic!("failed for {rule_id}: {err}"));
            assert!(req.config.analyze.is_some(), "{rule_id} must have analyze program");
        }
    }

    #[test]
    fn canonical_provider_name_maps_retired_providers_and_preserves_custom_rules() {
        for (rule_id, expected) in [
            ("betterleaks.slack-bot-token", "slack"),
            ("betterleaks.slack-user-token", "slack"),
            ("betterleaks.airtable-personnal-access-token", "airtable"),
            ("betterleaks.algolia-api-key", "algolia"),
            ("betterleaks.harness-api-key", "harness"),
            ("betterleaks.huggingface-access-token", "huggingface"),
            ("betterleaks.paypal-client-secret.1", "paypal"),
            ("betterleaks.sendgrid-api-token", "sendgrid"),
            ("betterleaks.square-access-token", "square"),
            ("betterleaks.weights-and-biases-api-key", "weightsandbiases"),
            ("betterleaks.weights-and-biases-api-key-v1", "weightsandbiases"),
            ("custom.acme", "custom.acme"),
        ] {
            let mapped = analysis_result(rule_id, serde_json::json!({"severity": "medium"}));
            assert_eq!(mapped.cloud, expected, "unexpected cloud for {rule_id}");
        }
    }

    #[test]
    fn algolia_public_search_key_maps_as_low_severity_read_only() {
        let req = build_builtin_request(
            "betterleaks.algolia-api-key",
            "0123456789abcdef0123456789abcdef",
            &[("algolia-application-id", "APP123")],
            "fp".into(),
            false,
        )
        .unwrap();
        let body = r#"{"metadata":{"acl":["search","listIndexes"]},"reason":"Public Algolia Search API key","result":"invalid"}"#;
        let mapped = algolia_public_search_key_result(&req, body)
            .expect("public Algolia search key must map");
        assert_eq!(mapped.cloud, "algolia");
        assert_eq!(mapped.identity.id, "APP123");
        assert_eq!(mapped.identity.account_id.as_deref(), Some("APP123"));
        assert!(matches!(mapped.severity, Severity::Low));
        assert_eq!(mapped.permissions.read_only, ["search", "listIndexes"]);
        let details = mapped.token_details.expect("token_details");
        assert_eq!(details.token_type.as_deref(), Some("search_api_key"));
        assert_eq!(details.scopes, ["search", "listIndexes"]);
    }
}

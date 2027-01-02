//! Explicit, rule-driven credential revocation for embedding applications.
use std::{collections::BTreeMap, time::Duration};

use super::http_client::{self, Client};
use super::revocation::{
    DirectRevocationResult, execute_http_revocation_sync, execute_multi_step_revocation_sync,
};
use anyhow::{Context, Result, ensure};
use kingfisher_rules::{
    Revocation, Rule,
    liquid::{self, Object, ValueView, model::Value},
};

/// Reusable, explicitly invoked revocation runner (requires `validation`).
///
/// Scanning and validation never call this API. Reuse a validated credential
/// snapshot, or supply a rule, secret, companion variables and endpoint overrides.
/// HTTP rule requests are not retried. AWS STS identity lookup may retry transient
/// failures, but IAM mutations retry only definitive throttling responses.
/// Async calls run blocking provider operations on worker threads.
/// Provider responses in results and errors may contain sensitive information.
pub struct Revoker {
    client: Client,
    parser: liquid::Parser,
    timeout: Duration,
}

impl Revoker {
    /// Classify a failure without exposing URLs, credentials, or provider bodies.
    /// Categories describe transport/response failures; an unknown category can
    /// also indicate rule configuration or a provider-specific helper failure.
    pub fn error_category(error: &anyhow::Error) -> &'static str {
        if error.is::<super::revocation::RevocationIndeterminate>() {
            return "provider_unknown";
        }
        if error.is::<super::SsrfBlockedError>() {
            return "target_blocked";
        }
        if error.downcast_ref::<super::limits::Elapsed>().is_some() {
            return "timeout";
        }
        if let Some(error) = error.downcast_ref::<http_client::Error>() {
            if error.is_timeout() {
                "timeout"
            } else if error.is_connect() {
                "connection"
            } else if error.is_status() {
                "http_status"
            } else if error.is_body() || error.is_decode() {
                "response"
            } else {
                "request"
            }
        } else if error.downcast_ref::<std::io::Error>().is_some() {
            "io"
        } else {
            "configuration_or_provider"
        }
    }

    /// Create a runner with strict TLS, redirects disabled, and a 10-second deadline.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client or Liquid template parser cannot be initialized.
    pub fn new() -> Result<Self> {
        Self::with_client(
            Client::builder().redirect(http_client::redirect::Policy::none()).build()?,
        )
    }

    /// Use an application-owned HTTP client. Configure TLS, proxies, and redirects
    /// for the intended endpoints. AWS and GCP helpers use their own transports;
    /// the total deadline still applies. HTTP rules may reach internal addresses.
    ///
    /// # Errors
    ///
    /// Returns an error if the Liquid template parser cannot be initialized.
    pub fn with_client(client: Client) -> Result<Self> {
        Ok(Self {
            client,
            parser: kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()?,
            timeout: Duration::from_secs(10),
        })
    }

    /// Set a nonzero total deadline for each call, including multi-step requests.
    /// A timeout cannot undo an already submitted revocation request; its outcome
    /// may be unknown. Do not automatically retry a timed-out operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the duration is zero.
    pub fn timeout(mut self, timeout: Duration) -> Result<Self> {
        ensure!(!timeout.is_zero(), "Revocation timeout must be nonzero");
        self.timeout = timeout;
        Ok(self)
    }

    /// Revoke a verified active result using its original rule and resolved inputs.
    /// No components are re-associated and no environment/configuration is read.
    /// Calling this method is an explicit destructive action; validation alone
    /// never revokes credentials.
    ///
    /// # Errors
    ///
    /// Rejects non-active results and absent/redacted/unsupported inputs before
    /// making requests. Execution errors have the same semantics as [`Self::revoke`].
    pub async fn revoke_validated(
        &self,
        validated: &super::ValidatedFinding,
    ) -> Result<DirectRevocationResult> {
        let revoker = Self {
            client: self.client.clone(),
            parser: self.parser.clone(),
            timeout: self.timeout,
        };
        let validated = validated.clone();
        http_client::spawn_blocking_future(move || revoker.revoke_validated_sync(&validated)).await
    }

    /// Synchronous counterpart to [`Self::revoke_validated`].
    #[doc(hidden)]
    pub fn revoke_validated_sync(
        &self,
        validated: &super::ValidatedFinding,
    ) -> Result<DirectRevocationResult> {
        ensure!(
            validated.outcome.is_verified_active(),
            "Revocation requires verified_active validation"
        );
        let credential = validated.credential.as_ref().context("No resolved credential inputs")?;
        let inputs = credential.revocation.as_ref().context("No resolved revocation inputs")?;
        let selected = validated.finding.rule().syntax().selected_revocation(
            inputs.variables.get("VALIDATION_FALLBACK_ID").map(String::as_str),
        )?;
        if let Some(Revocation::Betterleaks(config)) = selected.as_deref() {
            let mut globals = Object::new();
            for (name, value) in &inputs.variables {
                globals.insert(name.clone(), Value::scalar(value.clone()));
            }
            globals.insert("TOKEN".into(), Value::scalar(inputs.secret.clone()));
            super::betterleaks::add_finding_globals(
                &mut globals,
                &validated.finding,
                &credential.components,
            );
            let captures = globals
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_kstr().to_string(), 0, 0))
                .collect::<Vec<_>>();
            let config = config.clone();
            let client = self.client.clone();
            let mut result = super::limits::timeout_sync(self.timeout, move || {
                super::betterleaks::revoke_sync(&config, &captures, &globals, &client, true)
            })
            .context(super::revocation::RevocationSubmitted)
            .context("Revocation timed out; the credential may already have been revoked")??;
            result.rule_id = validated.finding.rule_id.clone();
            result.rule_name = validated.finding.rule().name().to_string();
            return Ok(result);
        }
        self.revoke_selected(validated.finding.rule(), &inputs.secret, &inputs.variables)
    }

    /// Revoke a known secret using a built-in or custom rule, without scanning.
    ///
    /// Variable names are case-sensitive (normally uppercase). `TOKEN` is reserved
    /// and always comes from `secret`. No environment variables or CLI defaults are
    /// read. Missing configuration and execution failures return errors;
    /// a completed provider response is evaluated by the rule's success matcher.
    /// Direct calls use only primary revocation and reject reserved HTTP endpoint
    /// selection variables. Use [`Self::revoke_validated`] for fallback environments.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty secret, reserved `TOKEN` variable, missing or
    /// unsupported revocation configuration, template/transport failures, or timeout.
    /// A completed response that fails the success matcher is returned with
    /// `revoked: false`, rather than treated as a transport error. A Betterleaks
    /// program returning `unknown` raises [`super::revocation::RevocationIndeterminate`].
    pub async fn revoke(
        &self,
        rule: &Rule,
        secret: &str,
        variables: &BTreeMap<String, String>,
    ) -> Result<DirectRevocationResult> {
        let revoker = Self {
            client: self.client.clone(),
            parser: self.parser.clone(),
            timeout: self.timeout,
        };
        let rule = rule.clone();
        let secret = secret.to_owned();
        let variables = variables.clone();
        http_client::spawn_blocking_future(move || revoker.revoke_sync(&rule, &secret, &variables))
            .await
    }

    /// Synchronous counterpart to [`Self::revoke`].
    #[doc(hidden)]
    pub fn revoke_sync(
        &self,
        rule: &Rule,
        secret: &str,
        variables: &BTreeMap<String, String>,
    ) -> Result<DirectRevocationResult> {
        ensure!(
            !variables.keys().any(|name| super::http_validation::is_validation_endpoint_var(name)),
            "HTTP endpoint selection variables are reserved; use revoke_validated for a selected environment"
        );
        self.revoke_selected(rule, secret, variables)
    }

    fn revoke_selected(
        &self,
        rule: &Rule,
        secret: &str,
        variables: &BTreeMap<String, String>,
    ) -> Result<DirectRevocationResult> {
        ensure!(!secret.is_empty(), "Secret cannot be empty");
        ensure!(!variables.contains_key("TOKEN"), "TOKEN is reserved; pass it as the secret");
        let fallback_id = variables.get("VALIDATION_FALLBACK_ID").map(String::as_str);
        let revocation = rule
            .syntax()
            .selected_revocation(fallback_id)?
            .context("Selected environment has no revocation")?
            .into_owned();
        if fallback_id.is_some() {
            let mut values = variables.clone();
            values.insert("TOKEN".into(), secret.to_owned());
            let mut diagnostics = Vec::new();
            super::preparation::revocation(&self.parser, &revocation, &values, &mut diagnostics);
            ensure!(
                diagnostics.is_empty(),
                "Selected fallback revocation has missing or invalid inputs"
            );
        }
        let mut globals = Object::new();
        for (name, value) in variables {
            globals.insert(name.clone(), Value::scalar(value.clone()));
        }
        globals.insert("TOKEN".into(), Value::scalar(secret.to_owned()));

        let client = self.client.clone();
        let parser = self.parser.clone();
        let timeout = self.timeout;
        let secret = secret.to_owned();
        let variables = variables.clone();
        let rule_id = rule.id().to_owned();
        let rule_name = rule.name().to_owned();

        super::limits::timeout_sync(timeout, move || {
            let mut result = match &revocation {
                Revocation::Betterleaks(config) => {
                    let captures = globals
                        .iter()
                        .map(|(name, value)| (name.to_string(), value.to_kstr().to_string(), 0, 0))
                        .collect::<Vec<_>>();
                    super::betterleaks::revoke_sync(config, &captures, &globals, &client, true)?
                }
                Revocation::Http(http) => {
                    ensure!(
                        http.request.response_matcher.as_ref().is_some_and(|m| !m.is_empty()),
                        "Revocation requires a response matcher"
                    );
                    execute_http_revocation_sync(http, &globals, &client, &parser, timeout, 0)?
                }
                Revocation::HttpMultiStep(multi) => {
                    ensure!(
                        (1..=2).contains(&multi.steps.len()),
                        "Revocation requires one or two steps"
                    );
                    ensure!(
                        multi
                            .steps
                            .last()
                            .and_then(|step| step.request.response_matcher.as_ref())
                            .is_some_and(|m| !m.is_empty()),
                        "Final revocation step requires a response matcher"
                    );
                    execute_multi_step_revocation_sync(
                        multi,
                        &mut globals,
                        &client,
                        &parser,
                        timeout,
                        0,
                    )?
                }
                Revocation::AWS => {
                    let akid = variables
                        .get("AKID")
                        .or_else(|| variables.get("ACCESS_KEY_ID"))
                        .context("AWS revocation requires AKID or ACCESS_KEY_ID")?;
                    super::aws::validate_aws_credentials_input(akid, &secret)
                        .map_err(anyhow::Error::msg)?;
                    let (revoked, message) = super::aws::revoke_aws_access_key_sync(akid, &secret)?;
                    DirectRevocationResult {
                        rule_id: String::new(),
                        rule_name: String::new(),
                        revoked,
                        status_code: None,
                        message,
                    }
                }
                Revocation::GCP => {
                    let key_id =
                        variables.get("KEY_ID").or_else(|| variables.get("PRIVATE_KEY_ID"));
                    let outcome = super::gcp::revoke_gcp_service_account_key_sync(
                        &secret,
                        key_id.map(String::as_str),
                    )?;
                    DirectRevocationResult {
                        rule_id: String::new(),
                        rule_name: String::new(),
                        revoked: outcome.revoked,
                        status_code: outcome.status_code,
                        message: outcome.message,
                    }
                }
            };
            result.rule_id = rule_id;
            result.rule_name = rule_name;
            Ok(result)
        })
        .context(super::revocation::RevocationSubmitted)
        .context("Revocation timed out; the credential may already have been revoked")?
    }
}

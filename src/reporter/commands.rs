//! Suggested validation, revocation, and access-map commands for reported findings.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use kingfisher_scanner::validation::http_validation::is_auto_provided_request_var;

use crate::{
    rules::Revocation,
    template_vars::extract_template_vars,
    validation_body::{self, ValidationResponseBody},
};

/// Shell-escape a string for POSIX shells using single quotes.
/// Generated commands must be adapted before use in PowerShell or cmd.exe.
fn escape_for_shell(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Scalar secrets already travel as TOKEN and component variables. Preserve private
/// scan context only when a program can inspect captures or the finding's rule ID.
/// Unknown/dynamic accesses retain the complete relevant context conservatively.
fn required_betterleaks_context_vars(
    expression: &crate::rules::BetterleaksExpr,
    vars: &mut BTreeSet<String>,
) {
    use crate::rules::BetterleaksExpr;

    match expression {
        BetterleaksExpr::Member { node, property, .. } => {
            if matches!(node.as_ref(), BetterleaksExpr::Identifier { value } if value == "finding")
            {
                match property.as_ref() {
                    BetterleaksExpr::String { value } if value == "secret" => return,
                    BetterleaksExpr::String { value } if value == "captures" => {
                        vars.insert("__BETTERLEAKS_FINDING_CAPTURES".into());
                        return;
                    }
                    BetterleaksExpr::String { value } if value == "rule_id" => {
                        vars.insert("__BETTERLEAKS_RULE_ID".into());
                        return;
                    }
                    _ => {}
                }
            }
            if let BetterleaksExpr::Member { node, property: selector, .. } = node.as_ref()
                && matches!(node.as_ref(), BetterleaksExpr::Identifier { value } if value == "components")
                && matches!(property.as_ref(), BetterleaksExpr::String { value } if value == "secret")
            {
                // The component secret is provided by its ordinary --var. A dynamic
                // selector can itself inspect other context, which still needs saving.
                required_betterleaks_context_vars(selector, vars);
                return;
            }
            required_betterleaks_context_vars(node, vars);
            required_betterleaks_context_vars(property, vars);
        }
        BetterleaksExpr::Identifier { value } if value == "finding" => {
            vars.extend(["__BETTERLEAKS_FINDING_CAPTURES".into(), "__BETTERLEAKS_RULE_ID".into()]);
        }
        BetterleaksExpr::Identifier { value } if value == "components" => {
            vars.insert("__BETTERLEAKS_COMPONENTS".into());
        }
        BetterleaksExpr::Unary { node, .. }
        | BetterleaksExpr::Chain { node }
        | BetterleaksExpr::Predicate { node } => required_betterleaks_context_vars(node, vars),
        BetterleaksExpr::Binary { left, right, .. } => {
            required_betterleaks_context_vars(left, vars);
            required_betterleaks_context_vars(right, vars);
        }
        BetterleaksExpr::Slice { node, from, to } => {
            required_betterleaks_context_vars(node, vars);
            required_betterleaks_context_vars(from, vars);
            required_betterleaks_context_vars(to, vars);
        }
        BetterleaksExpr::Call { callee, arguments } => {
            required_betterleaks_context_vars(callee, vars);
            for argument in arguments {
                required_betterleaks_context_vars(argument, vars);
            }
        }
        BetterleaksExpr::Builtin { arguments, .. } => {
            for argument in arguments {
                required_betterleaks_context_vars(argument, vars);
            }
        }
        BetterleaksExpr::Conditional { cond, exp1, exp2 } => {
            required_betterleaks_context_vars(cond, vars);
            required_betterleaks_context_vars(exp1, vars);
            required_betterleaks_context_vars(exp2, vars);
        }
        BetterleaksExpr::VariableDeclarator { value, expr, .. } => {
            required_betterleaks_context_vars(value, vars);
            required_betterleaks_context_vars(expr, vars);
        }
        BetterleaksExpr::Sequence { nodes }
        | BetterleaksExpr::Array { nodes }
        | BetterleaksExpr::Map { pairs: nodes } => {
            for node in nodes {
                required_betterleaks_context_vars(node, vars);
            }
        }
        BetterleaksExpr::Pair { key, value } => {
            required_betterleaks_context_vars(key, vars);
            required_betterleaks_context_vars(value, vars);
        }
        _ => {}
    }
}

fn required_vars_for_validation(validation: &crate::rules::Validation) -> BTreeSet<String> {
    use crate::rules::Validation;
    let mut vars = BTreeSet::new();

    match validation {
        Validation::Assumed => {}
        Validation::Ethereum(_) => {
            vars.insert("TOKEN".to_string());
        }
        Validation::Http(http) => {
            for url in http.request.urls() {
                vars.extend(extract_template_vars(url));
            }
            for (k, v) in &http.request.headers {
                vars.extend(extract_template_vars(k));
                vars.extend(extract_template_vars(v));
            }
            if let Some(body) = &http.request.body {
                vars.extend(extract_template_vars(body));
            }
        }
        Validation::Grpc(grpc) => {
            vars.extend(extract_template_vars(&grpc.request.url));
            for (k, v) in &grpc.request.headers {
                vars.extend(extract_template_vars(k));
                vars.extend(extract_template_vars(v));
            }
            if let Some(body) = &grpc.request.body {
                vars.extend(extract_template_vars(body));
            }
        }
        Validation::Betterleaks(validation) => {
            vars.insert("TOKEN".to_string());
            vars.extend(validation.components.values().cloned());
            required_betterleaks_context_vars(&validation.expression, &mut vars);
        }
        Validation::AWS => {
            vars.insert("AKID".to_string());
            vars.insert("TOKEN".to_string());
        }
        Validation::GCP => {
            vars.insert("TOKEN".to_string());
        }
        Validation::MongoDB
        | Validation::MySQL
        | Validation::Postgres
        | Validation::Jdbc
        | Validation::CredentialUri
        | Validation::JWT => {
            vars.insert("TOKEN".to_string());
        }
        Validation::AzureStorage => {
            vars.insert("TOKEN".to_string());
            vars.insert("AZURENAME".to_string());
        }
        Validation::Coinbase => {
            vars.insert("TOKEN".to_string());
            vars.insert("CRED_NAME".to_string());
        }
        Validation::Raw(raw) => {
            vars.extend(kingfisher_scanner::validation::raw::required_vars(raw));
        }
    }

    vars.retain(|var| !is_auto_provided_request_var(var));

    vars
}

fn required_vars_for_revocation(revocation: &Revocation) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();

    match revocation {
        Revocation::AWS => {
            vars.insert("AKID".to_string());
            vars.insert("TOKEN".to_string());
        }
        Revocation::Betterleaks(config) => {
            vars.insert("TOKEN".into());
            vars.extend(config.components.values().cloned());
            vars.extend(config.expression.env_input_vars());
            required_betterleaks_context_vars(&config.expression, &mut vars);
        }
        Revocation::GCP => {
            vars.insert("TOKEN".to_string());
        }
        Revocation::Http(http) => {
            if !http.request.fallback_urls.is_empty() {
                vars.extend([
                    "VALIDATION_ENDPOINT_INDEX".into(),
                    "VALIDATION_ENDPOINT_COUNT".into(),
                    "VALIDATION_ORIGIN".into(),
                ]);
            }
            for url in http.request.urls() {
                vars.extend(extract_template_vars(url));
            }
            for (k, v) in &http.request.headers {
                vars.extend(extract_template_vars(k));
                vars.extend(extract_template_vars(v));
            }
            if let Some(body) = &http.request.body {
                vars.extend(extract_template_vars(body));
            }
        }
        Revocation::HttpMultiStep(multi) => {
            for step in &multi.steps {
                if !step.request.fallback_urls.is_empty() {
                    vars.extend([
                        "VALIDATION_ENDPOINT_INDEX".into(),
                        "VALIDATION_ENDPOINT_COUNT".into(),
                        "VALIDATION_ORIGIN".into(),
                    ]);
                }
                for url in step.request.urls() {
                    vars.extend(extract_template_vars(url));
                }
                for (k, v) in &step.request.headers {
                    vars.extend(extract_template_vars(k));
                    vars.extend(extract_template_vars(v));
                }
                if let Some(body) = &step.request.body {
                    vars.extend(extract_template_vars(body));
                }
            }
        }
    }

    vars
}

/// The validation cache also stores trusted provider configuration alongside
/// captures. Only expose endpoint variables used by this rule in the report.
pub(super) fn rule_input_vars(rule: &crate::rules::rule::RuleSyntax) -> BTreeSet<String> {
    use crate::rules::Validation;

    if !rule.fallbacks.is_empty()
        && let Ok(inputs) = crate::direct_revoke::fallback_input_vars(rule)
    {
        return inputs;
    }
    let mut inputs = match &rule.validation {
        Some(Validation::Betterleaks(config)) => {
            let mut vars = config.expression.env_input_vars();
            if let Some(analyze) = &config.analyze {
                vars.extend(analyze.env_input_vars());
            }
            vars
        }
        Some(validation) => required_vars_for_validation(validation),
        None => BTreeSet::new(),
    };
    if let Some(action) = &rule.revocation {
        inputs.extend(required_vars_for_revocation(action));
    }
    inputs.extend(rule.depends_on_rule.iter().flatten().map(|dep| dep.variable.to_uppercase()));
    inputs
}

/// Build the --var arguments string from dependent captures, but only for variables that are
/// required by the validation/revocation templates.
fn build_var_args(
    dependent_captures: &std::collections::BTreeMap<String, String>,
    akid_from_captures: Option<&str>,
    akid_from_validation_body: Option<&str>,
    required_vars: &BTreeSet<String>,
) -> String {
    let mut var_args = Vec::new();

    // Add AKID if available (for AWS)
    let dependent_akid_is_present =
        dependent_captures.get("AKID").is_some_and(|value| !value.is_empty());
    if let Some(akid) = akid_from_captures.or(akid_from_validation_body)
        && !akid.is_empty()
        && required_vars.contains("AKID")
        && !dependent_akid_is_present
    {
        var_args.push(format!("--var AKID={}", escape_for_shell(akid)));
    }

    // Add dependent captures only when required by the templates.
    // This avoids generating commands like `--var BODY=...` for tokens whose named captures
    // are just internal parsing aids (e.g., checksum payloads).
    for (name, value) in dependent_captures {
        let name_upper = name.to_ascii_uppercase();
        if required_vars.contains(&name_upper)
            && !name.eq_ignore_ascii_case("TOKEN")
            && !value.is_empty()
        {
            if is_plain_var_name(name) {
                var_args.push(format!("--var {}={}", name, escape_for_shell(value)));
            } else {
                var_args.push(format!("--var={}", escape_for_shell(&format!("{name}={value}"))));
            }
        }
    }

    if var_args.is_empty() { String::new() } else { format!("{} ", var_args.join(" ")) }
}

fn is_plain_var_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Build rule-loading flags for a direct command emitted from a scan result.
fn build_rule_loading_args(rules_path: &[PathBuf], load_builtins: bool) -> Option<String> {
    let mut args = rules_path
        .iter()
        .map(|path| path.to_str().map(|path| format!("--rules-path {}", escape_for_shell(path))))
        .collect::<Option<Vec<_>>>()?;
    if !load_builtins {
        args.push("--no-builtins".to_string());
    }

    Some(if args.is_empty() { String::new() } else { format!("{} ", args.join(" ")) })
}

pub(super) fn with_rule_loading(
    command: Option<String>,
    rules_path: &[PathBuf],
    load_builtins: bool,
) -> Option<String> {
    let mut command = command?;
    let loading = build_rule_loading_args(rules_path, load_builtins)?;
    if !loading.is_empty() {
        command.push(' ');
        command.push_str(loading.trim());
    }
    Some(command)
}

pub(super) fn build_validate_command_for_rule(
    rule: &crate::rules::rule::RuleSyntax,
    snippet: &str,
    variables: &BTreeMap<String, String>,
    akid_from_captures: Option<&str>,
    akid_from_body: Option<&str>,
) -> Option<String> {
    let validation = rule.validation.as_ref()?;
    let enabled = variables
        .get("VALIDATION_ENDPOINT_COUNT")
        .is_some_and(|count| count.parse::<usize>().is_ok_and(|count| count > 1));
    if enabled && matches!(validation, crate::rules::Validation::Http(_)) {
        let mut required = BTreeSet::new();
        for (_, http) in rule.http_validations(true).ok()? {
            required.extend(required_vars_for_validation(&crate::rules::Validation::Http(http)));
        }
        let args = build_var_args(variables, akid_from_captures, akid_from_body, &required);
        return Some(format!(
            "kingfisher validate --rule {} --fallbacks {}{}",
            escape_for_shell(&rule.id),
            args,
            escape_for_shell(snippet)
        ));
    }
    build_validate_command(
        &rule.id,
        validation,
        snippet,
        variables,
        akid_from_captures,
        akid_from_body,
    )
}

/// Fallback CLI commands revalidate; do not expose or trust a previous endpoint selection.
pub(super) fn build_revoke_command_for_rule(
    rule: &crate::rules::rule::RuleSyntax,
    revocation: &Revocation,
    snippet: &str,
    variables: &BTreeMap<String, String>,
    akid_from_captures: Option<&str>,
    akid_from_body: Option<&str>,
) -> Option<String> {
    let enabled = variables.contains_key("VALIDATION_FALLBACK_ID")
        || variables
            .get("VALIDATION_ENDPOINT_COUNT")
            .is_some_and(|count| count.parse::<usize>().is_ok_and(|count| count > 1));
    if enabled {
        let required = crate::direct_revoke::fallback_input_vars(rule).ok()?;
        let args = build_var_args(variables, akid_from_captures, akid_from_body, &required);
        return Some(format!(
            "kingfisher revoke --rule {} --fallbacks {}{}",
            escape_for_shell(&rule.id),
            args,
            escape_for_shell(snippet)
        ));
    }

    // Operational revokers can use different inputs from the detector (AWS
    // reports the access key ID, while its typed revoker takes the secret key).
    let mut bound_variables = variables.clone();
    let mut secret = snippet;
    if let Some(crate::rules::Validation::Betterleaks(validation)) = &rule.validation
        && let Some(bindings) = &validation.capabilities.revocation_bindings
    {
        secret = resolve_betterleaks_capability_source(
            &bindings.secret,
            snippet,
            validation,
            variables,
        )?;
        for (name, source) in &bindings.variables {
            let value =
                resolve_betterleaks_capability_source(source, snippet, validation, variables)?;
            bound_variables.insert(name.to_ascii_uppercase(), value.to_string());
        }
    }
    build_revoke_command(
        &rule.id,
        revocation,
        secret,
        &bound_variables,
        akid_from_captures,
        akid_from_body,
    )
}

/// Generate a legacy direct-primary revoke command, preserving historical bindings.
///
/// Returns `None` if required AWS AKID data is missing or the variables carry
/// fallback selection state. The latter is a defense-in-depth guard for direct
/// callers: only the rule-aware helper can regenerate discovery inputs safely.
pub(super) fn build_revoke_command(
    rule_id: &str,
    revocation: &Revocation,
    snippet: &str,
    dependent_captures: &std::collections::BTreeMap<String, String>,
    akid_from_captures: Option<&str>,
    akid_from_validation_body: Option<&str>,
) -> Option<String> {
    // This helper has no RuleSyntax with which to discover fallback inputs.
    // Only the rule-aware helper can emit a safe validate-to-select command.
    // Never serialize a stale environment selection as caller-supplied state.
    if dependent_captures.contains_key("VALIDATION_FALLBACK_ID")
        || dependent_captures
            .get("VALIDATION_ENDPOINT_COUNT")
            .is_some_and(|count| count.parse::<usize>().is_ok_and(|count| count > 1))
    {
        return None;
    }
    let required_vars = required_vars_for_revocation(revocation);

    let var_args = build_var_args(
        dependent_captures,
        akid_from_captures,
        akid_from_validation_body,
        &required_vars,
    );

    match revocation {
        Revocation::AWS => {
            // AWS needs the access key ID (AKID) in addition to the secret
            // Try to get it from captures first, then from validation response body
            let akid = dependent_captures
                .get("AKID")
                .map(String::as_str)
                .or(akid_from_captures)
                .or(akid_from_validation_body)?;
            if akid.is_empty() {
                return None;
            }
            Some(format!(
                "kingfisher revoke --rule {} {}{}",
                escape_for_shell(rule_id),
                var_args,
                escape_for_shell(snippet)
            ))
        }
        Revocation::GCP => {
            // GCP revocation uses the service account JSON key (which is the snippet)
            Some(format!(
                "kingfisher revoke --rule {} {}{}",
                escape_for_shell(rule_id),
                var_args,
                escape_for_shell(snippet)
            ))
        }
        Revocation::Http(_) | Revocation::Betterleaks(_) => {
            // HTTP-based revocation with dependent variables
            Some(format!(
                "kingfisher revoke --rule {} {}{}",
                escape_for_shell(rule_id),
                var_args,
                escape_for_shell(snippet)
            ))
        }
        Revocation::HttpMultiStep(_) => {
            // Multi-step HTTP revocation with dependent variables
            Some(format!(
                "kingfisher revoke --rule {} {}{}",
                escape_for_shell(rule_id),
                var_args,
                escape_for_shell(snippet)
            ))
        }
    }
}

pub(super) fn resolve_betterleaks_capability_source<'a>(
    source: &str,
    finding_secret: &'a str,
    validation: &crate::rules::BetterleaksValidation,
    dependent_captures: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    if source == "finding.secret" {
        return Some(finding_secret);
    }
    let component_id = source.strip_prefix("components.")?;
    let variable = validation.components.get(component_id)?;
    dependent_captures.get(variable).map(String::as_str)
}

/// Generate a kingfisher validate command for a finding.
///
/// Returns `None` if the rule doesn't have validation configured or required data is missing.
pub(super) fn build_validate_command(
    rule_id: &str,
    validation: &crate::rules::Validation,
    snippet: &str,
    dependent_captures: &std::collections::BTreeMap<String, String>,
    akid_from_captures: Option<&str>,
    akid_from_validation_body: Option<&str>,
) -> Option<String> {
    use crate::rules::Validation;

    let mut required_vars = required_vars_for_validation(validation);
    let is_aws_session_token = matches!(validation, Validation::AWS)
        && dependent_captures.get("AWS_SECRET_ACCESS_KEY").is_some_and(|value| !value.is_empty());
    if is_aws_session_token {
        required_vars.insert("AWS_SECRET_ACCESS_KEY".to_string());
    }
    if matches!(validation, Validation::Raw(kind) if kind == "smtp") {
        // Preserve a detected explicit endpoint instead of silently probing default ports.
        required_vars.insert("SMTP_PORT".to_string());
    }

    let var_args = build_var_args(
        dependent_captures,
        akid_from_captures,
        akid_from_validation_body,
        &required_vars,
    );

    let command_secret = match validation {
        Validation::Assumed => return None,
        Validation::Betterleaks(config) if rule_id == "betterleaks.aws-access-token" => {
            // This built-in detects lone access IDs, but its aws.validate call
            // always needs the secret component. Other programs may genuinely
            // support absent optional components, so don't require all of them.
            let variable = config.components.get("aws-secret-access-key")?;
            dependent_captures.get(variable).filter(|secret| !secret.is_empty())?;
            snippet
        }
        Validation::AWS => {
            // AWS needs the access key ID (AKID) in addition to the secret.
            dependent_captures
                .get("AKID")
                .map(String::as_str)
                .filter(|value| !value.is_empty())
                .or(akid_from_captures.filter(|value| !value.is_empty()))
                .or(akid_from_validation_body.filter(|value| !value.is_empty()))?;
            snippet
        }
        Validation::CredentialUri => dependent_captures
            .get("URI")
            .map(String::as_str)
            .filter(|uri| !uri.is_empty())
            .unwrap_or(snippet),
        _ => snippet,
    };
    Some(format!(
        "kingfisher validate --rule {} {}{}",
        escape_for_shell(rule_id),
        var_args,
        escape_for_shell(command_secret)
    ))
}

pub(super) struct BlastRadiusCommandContext<'a> {
    pub(super) dependent_captures: &'a BTreeMap<String, String>,
    pub(super) akid_from_captures: Option<&'a str>,
    pub(super) akid_from_validation_body: Option<&'a str>,
    pub(super) rules_path: &'a [PathBuf],
    pub(super) load_builtins: bool,
}

/// Generate a direct blast-radius command when the finding can be mapped by a known handler.
pub(super) fn build_blast_radius_command(
    rule_id: &str,
    validation: &crate::rules::Validation,
    is_aws_session_token: bool,
    snippet: &str,
    context: &BlastRadiusCommandContext<'_>,
) -> Option<String> {
    use crate::rules::Validation;

    let BlastRadiusCommandContext {
        dependent_captures,
        akid_from_captures,
        akid_from_validation_body,
        rules_path,
        load_builtins,
    } = context;

    let mut required_vars = BTreeSet::new();
    let command_secret = match validation {
        Validation::CredentialUri => {
            let uri = dependent_captures
                .get("URI")
                .map(String::as_str)
                .filter(|uri| !uri.is_empty())
                .unwrap_or(snippet);
            let scheme = dependent_captures.get("SCHEME").map(String::as_str);
            match crate::validation::classify_credential_uri(uri, scheme) {
                crate::validation::CredentialUriTarget::Postgres(_)
                | crate::validation::CredentialUriTarget::MongoDB(_)
                | crate::validation::CredentialUriTarget::MySQL(_) => uri,
                crate::validation::CredentialUriTarget::Http(_)
                | crate::validation::CredentialUriTarget::Jdbc(_)
                | crate::validation::CredentialUriTarget::Unsupported(_) => return None,
            }
        }
        _ => snippet,
    };
    match validation {
        Validation::Betterleaks(validation) => {
            if let Some(mapping) = validation.capabilities.access_map.as_ref() {
                for source in mapping.inputs.values() {
                    if let Some(component) = source.strip_prefix("components.") {
                        let variable = validation.components.get(component)?.to_ascii_uppercase();
                        if dependent_captures.get(&variable).is_none_or(String::is_empty) {
                            return None;
                        }
                        required_vars.insert(variable);
                    }
                }
            } else {
                let analyze = validation.analyze.as_ref()?;
                required_vars.extend(validation.components.values().cloned());
                required_vars.extend(validation.expression.env_input_vars());
                required_vars.extend(analyze.env_input_vars());
                required_betterleaks_context_vars(&validation.expression, &mut required_vars);
                required_betterleaks_context_vars(analyze, &mut required_vars);
            }
        }
        Validation::Http(_)
            if kingfisher_rules::rule::veles_access_map_handler(rule_id).is_some() => {}
        Validation::AWS => {
            required_vars.insert("AKID".to_string());
            let akid_from_dependencies = dependent_captures
                .get("AKID")
                .map(String::as_str)
                .filter(|value| !value.is_empty());
            let has_secret_access_key = dependent_captures
                .get("AWS_SECRET_ACCESS_KEY")
                .is_some_and(|value| !value.is_empty());
            if is_aws_session_token && !has_secret_access_key {
                return None;
            }
            if has_secret_access_key {
                required_vars.insert("AWS_SECRET_ACCESS_KEY".to_string());
            }
            akid_from_dependencies
                .or(akid_from_captures.filter(|value| !value.is_empty()))
                .or(akid_from_validation_body.filter(|value| !value.is_empty()))?;
        }
        Validation::GCP => {}
        Validation::AzureStorage => {
            required_vars.insert("AZURENAME".to_string());
            if dependent_captures.get("AZURENAME").is_none_or(String::is_empty) {
                return None;
            }
        }
        Validation::CredentialUri
        | Validation::Postgres
        | Validation::MongoDB
        | Validation::MySQL => {}
        _ => return None,
    }
    let var_args = build_var_args(
        dependent_captures,
        *akid_from_captures,
        *akid_from_validation_body,
        &required_vars,
    );
    let rule_loading_args = build_rule_loading_args(rules_path, *load_builtins)?;
    Some(format!(
        "kingfisher blast-radius --rule {} {}{}{}",
        escape_for_shell(rule_id),
        rule_loading_args,
        var_args,
        escape_for_shell(command_secret)
    ))
}

/// Extract AWS Access Key ID from validation response body if present.
pub(super) fn extract_akid_from_validation_body(body: &ValidationResponseBody) -> Option<String> {
    static AKID_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            // IAM user/role/group/policy identifiers (AIDA/AROA/etc.) are not keys.
            r"(?xi-u)\b(?:A3T[A-Z0-9]|AKIA|ASIA)[0-9A-Z]{16}\b",
        )
        .expect("AKID regex should compile")
    });

    let text = validation_body::clone_as_string(body);
    AKID_RE.find(&text).map(|m| m.as_str().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_identity_metadata_is_not_an_aws_access_key() {
        for prefix in ["AIDA", "AROA", "AGPA", "AIPA", "ANPA", "ANVA"] {
            let body = validation_body::from_string(format!(
                r#"{{"metadata":{{"userid":"{prefix}ABCDEFGHIJKLMNOP"}},"result":"valid"}}"#
            ));
            let fallback = extract_akid_from_validation_body(&body);
            assert_eq!(fallback, None, "{prefix}");
            assert!(
                build_revoke_command(
                    "custom.unbound-aws-secret",
                    &Revocation::AWS,
                    "synthetic-secret",
                    &BTreeMap::new(),
                    None,
                    fallback.as_deref()
                )
                .is_none(),
                "identity metadata must not generate an unbound AWS revocation command"
            );
        }
        for prefix in ["AKIA", "ASIA", "A3T0"] {
            let key = format!("{prefix}ABCDEFGHIJKLMNOP");
            let body = validation_body::from_string(format!("Access key: {key}"));
            assert_eq!(extract_akid_from_validation_body(&body).as_deref(), Some(key.as_str()));
        }
    }

    #[test]
    fn fallback_validate_commands_preserve_akid_discovered_outside_variables() {
        let rule: crate::rules::rule::RuleSyntax = serde_json::from_value(serde_json::json!({
            "id":"custom.commands","name":"Commands","pattern":"(secret)",
            "validation":{"type":"Http","content":{"request":{
                "method":"GET","url":"https://primary.example/me",
                "headers":{"X-Access-Key":"{{ AKID }}"},
                "response_matcher":[{"type":"StatusMatch","status":[200]}]
            }}},
            "fallbacks":[{"id":"secondary","reuse_primary_validation_logic":true,
                "url":"https://secondary.example/me"}]
        }))
        .unwrap();
        let vars = BTreeMap::from([("VALIDATION_ENDPOINT_COUNT".into(), "2".into())]);
        for (capture, body) in [(Some("capture-akid"), None), (None, Some("response-akid"))] {
            let command =
                build_validate_command_for_rule(&rule, "secret", &vars, capture, body).unwrap();
            assert!(command.contains("--fallbacks"));
            assert!(command.contains(&format!("--var AKID='{}'", capture.or(body).unwrap())));
            assert!(!command.contains("VALIDATION_"));
        }
    }

    #[test]
    fn fallback_revoke_commands_include_discovery_inputs_but_not_stale_selection() {
        let action = serde_json::json!({"type":"Http","content":{"request":{
            "method":"DELETE","url":"{{ VALIDATION_ORIGIN }}/revoke",
            "headers":{"Authorization":"Bearer {{ TOKEN }}"},
            "response_matcher":[{"type":"StatusMatch","status":[200]}]
        }}});
        let rule: crate::rules::rule::RuleSyntax = serde_json::from_value(serde_json::json!({
            "id":"custom.commands","name":"Commands","pattern":"(secret)",
            "validation":{"type":"Http","content":{"request":{
                "method":"GET","url":"https://primary.example/me",
                "headers":{"Authorization":"Bearer {{ TOKEN }}", "X-Account":"{{ ACCOUNT_ID }}"},
                "response_matcher":[{"type":"StatusMatch","status":[200]}]
            }}},
            "revocation":action,
            "fallbacks":[{"id":"secondary","reuse_primary_validation_logic":true,
                "url":"https://secondary.example/me","revocation":action}]
        }))
        .unwrap();
        for id in [None, Some("secondary")] {
            let mut vars = BTreeMap::from([
                ("ACCOUNT_ID".into(), "account-7".into()),
                ("VALIDATION_ENDPOINT_COUNT".into(), "2".into()),
                ("VALIDATION_ORIGIN".into(), "https://secondary.example".into()),
                ("VALIDATION_URL".into(), "https://secondary.example/me?secret=private".into()),
            ]);
            if let Some(id) = id {
                vars.insert("VALIDATION_FALLBACK_ID".into(), id.into());
            }
            let selected = rule.selected_revocation(id).unwrap().unwrap();
            let command =
                build_revoke_command_for_rule(&rule, &selected, "secret", &vars, None, None)
                    .unwrap();
            assert!(command.contains("--fallbacks"));
            assert!(command.contains("--var ACCOUNT_ID='account-7'"));
            assert!(!command.contains("VALIDATION_"));
            assert!(!command.contains("private"));
        }
    }

    #[test]
    fn legacy_revoke_helper_rejects_selection_that_requires_rule_context() {
        for url in [
            serde_json::json!("https://primary.example/revoke"),
            serde_json::json!([
                "https://primary.example/revoke",
                "https://secondary.example/revoke"
            ]),
        ] {
            let revocation = serde_json::from_value(serde_json::json!({
                "type": "Http", "content": {"request": {
                    "method": "DELETE", "url": url,
                    "headers": {"Authorization": "Bearer {{ TOKEN }}"}
                }}
            }))
            .unwrap();
            let variables = BTreeMap::from([
                ("VALIDATION_ENDPOINT_INDEX".into(), "1".into()),
                ("VALIDATION_ENDPOINT_COUNT".into(), "2".into()),
                ("VALIDATION_ORIGIN".into(), "https://secondary.example".into()),
                ("VALIDATION_URL".into(), "https://secondary.example/check?secret=private".into()),
            ]);
            assert!(
                build_revoke_command(
                    "custom.fallback",
                    &revocation,
                    "secret",
                    &variables,
                    None,
                    None,
                )
                .is_none()
            );
            assert!(
                build_revoke_command(
                    "custom.fallback",
                    &revocation,
                    "secret",
                    &BTreeMap::from([("VALIDATION_FALLBACK_ID".into(), "secondary".into())]),
                    None,
                    None,
                )
                .is_none()
            );
        }
    }

    #[test]
    fn betterleaks_commands_preserve_exact_primary_and_component_capture_context() {
        let expression = "finding.captures.OriginalName == 'primary-value' && components.helper.captures.MixedCase != '' && finding.rule_id == 'custom.primary'";
        let validation:crate::rules::Validation=serde_json::from_value(serde_json::json!({
            "type":"Betterleaks", "content":{"expression":expression,"components":{"helper":"COMPONENT"}}
        })).unwrap();
        let revocation:Revocation=serde_json::from_value(serde_json::json!({
            "type":"Betterleaks", "content":{"expression":expression,"components":{"helper":"COMPONENT"}}
        })).unwrap();
        let component_context = serde_json::json!({"custom.helper":{
            "secret":"component-secret","captures":{"MixedCase":"O'Reilly"}
        }})
        .to_string();
        let primary_context = serde_json::json!({"OriginalName":"primary-value"}).to_string();
        let variables = BTreeMap::from([
            ("COMPONENT".into(), "component-secret".into()),
            ("__BETTERLEAKS_COMPONENTS".into(), component_context.clone()),
            ("__BETTERLEAKS_FINDING_CAPTURES".into(), primary_context.clone()),
            ("__BETTERLEAKS_RULE_ID".into(), "custom.primary".into()),
        ]);
        let commands = [
            build_validate_command("custom.primary", &validation, "secret", &variables, None, None)
                .unwrap(),
            build_revoke_command("custom.primary", &revocation, "secret", &variables, None, None)
                .unwrap(),
        ];
        for command in commands {
            assert!(command.contains(&format!(
                "--var __BETTERLEAKS_COMPONENTS={}",
                escape_for_shell(&component_context)
            )));
            assert!(command.contains(&format!(
                "--var __BETTERLEAKS_FINDING_CAPTURES={}",
                escape_for_shell(&primary_context)
            )));
            assert!(command.contains("--var __BETTERLEAKS_RULE_ID='custom.primary'"));
        }
    }

    #[test]
    fn betterleaks_revoke_commands_preserve_literal_env_inputs_without_changing_validation() {
        let config = serde_json::json!({
            "source": "env.get('SOURCE_ONLY')",
            "expression": "[env.get('RESEND_ADMIN_API_KEY'), env.get('RESEND_API_KEY_ID'), env.getOrDefault('OPTIONAL', ''), components.helper.secret]",
            "analyze": "env.get('ANALYZE_ONLY')",
            "components": {"helper": "COMPONENT"}
        });
        let validation = serde_json::from_value(serde_json::json!({
            "type": "Betterleaks", "content": config
        }))
        .unwrap();
        let revocation = serde_json::from_value(serde_json::json!({
            "type": "Betterleaks", "content": config
        }))
        .unwrap();
        let variables = BTreeMap::from([
            ("COMPONENT".into(), "component-secret".into()),
            ("RESEND_ADMIN_API_KEY".into(), "admin'key".into()),
            ("RESEND_API_KEY_ID".into(), "key-7".into()),
            ("OPTIONAL".into(), "optional-value".into()),
            ("SOURCE_ONLY".into(), "source-value".into()),
            ("ANALYZE_ONLY".into(), "analysis-value".into()),
            ("UNRELATED".into(), "unrelated-value".into()),
        ]);
        assert_eq!(
            build_revoke_command(
                "custom.env-revoker",
                &revocation,
                "secret",
                &variables,
                None,
                None
            )
            .unwrap(),
            format!(
                "kingfisher revoke --rule 'custom.env-revoker' --var COMPONENT='component-secret' --var RESEND_ADMIN_API_KEY={} --var RESEND_API_KEY_ID='key-7' 'secret'",
                escape_for_shell("admin'key")
            )
        );
        assert_eq!(
            build_validate_command(
                "custom.env-revoker",
                &validation,
                "secret",
                &variables,
                None,
                None
            )
            .unwrap(),
            "kingfisher validate --rule 'custom.env-revoker' --var COMPONENT='component-secret' 'secret'"
        );
        // Static discovery does not make all branches' inputs mandatory.
        assert_eq!(
            build_revoke_command(
                "custom.env-revoker",
                &revocation,
                "secret",
                &BTreeMap::new(),
                None,
                None
            )
            .unwrap(),
            "kingfisher revoke --rule 'custom.env-revoker' 'secret'"
        );
    }

    #[test]
    fn build_var_args_shell_escapes_unusual_variable_names() {
        let mut captures = BTreeMap::new();
        captures.insert("EVIL$(id)".to_string(), "val".to_string());
        captures.insert("PLAIN_NAME".to_string(), "safe".to_string());
        let required = BTreeSet::from(["EVIL$(ID)".to_string(), "PLAIN_NAME".to_string()]);
        let args = build_var_args(&captures, None, None, &required);
        assert!(args.contains("--var='EVIL$(id)=val'"), "got: {args}");
        assert!(args.contains("--var PLAIN_NAME='safe'"), "got: {args}");
    }

    #[test]
    fn betterleaks_secret_only_commands_omit_private_scan_context() {
        let config = serde_json::json!({
            "expression":"finding[ 'secret' ] != '' && components[ 'helper' ][ 'secret' ] != ''",
            "components":{"helper":"COMPONENT"}
        });
        let validation = serde_json::from_value(serde_json::json!({
            "type":"Betterleaks", "content":config
        }))
        .unwrap();
        let revocation = serde_json::from_value(serde_json::json!({
            "type":"Betterleaks", "content":config
        }))
        .unwrap();
        let variables = BTreeMap::from([
            ("COMPONENT".into(), "component-secret".into()),
            ("__BETTERLEAKS_COMPONENTS".into(), "private component context".into()),
            ("__BETTERLEAKS_FINDING_CAPTURES".into(), "private capture context".into()),
            ("__BETTERLEAKS_RULE_ID".into(), "custom.primary".into()),
        ]);
        for (operation, command) in [
            (
                "validate",
                build_validate_command(
                    "custom.primary",
                    &validation,
                    "secret",
                    &variables,
                    None,
                    None,
                ),
            ),
            (
                "revoke",
                build_revoke_command(
                    "custom.primary",
                    &revocation,
                    "secret",
                    &variables,
                    None,
                    None,
                ),
            ),
        ] {
            assert_eq!(
                command.unwrap(),
                format!(
                    "kingfisher {operation} --rule 'custom.primary' --var COMPONENT='component-secret' 'secret'"
                )
            );
        }
    }

    #[test]
    fn betterleaks_commands_do_not_require_genuinely_optional_components() {
        let validation = serde_json::from_value(serde_json::json!({
            "type":"Betterleaks", "content":{
                "expression":"(components.helper?.secret ?? finding.secret) != ''",
                "components":{"helper":"COMPONENT"}
            }
        }))
        .unwrap();
        assert_eq!(
            build_validate_command(
                "custom.optional",
                &validation,
                "secret",
                &BTreeMap::new(),
                None,
                None,
            )
            .unwrap(),
            "kingfisher validate --rule 'custom.optional' 'secret'"
        );
    }

    #[test]
    fn betterleaks_aliased_and_dynamic_context_access_remains_available() {
        for expression in [
            "let f = finding; let c = components; f.captures.id == c.helper.captures.id",
            "let field = 'captures'; finding[field].id == components.helper[field].id",
            "components[finding.captures.helper].secret != '' && finding.rule_id != ''",
        ] {
            let validation: crate::rules::Validation = serde_json::from_value(serde_json::json!({
                "type":"Betterleaks", "content":{"expression":expression}
            }))
            .unwrap();
            let required = required_vars_for_validation(&validation);
            assert!(required.contains("__BETTERLEAKS_FINDING_CAPTURES"), "{expression}");
            assert!(required.contains("__BETTERLEAKS_RULE_ID"), "{expression}");
            if !expression.starts_with("components[") {
                assert!(required.contains("__BETTERLEAKS_COMPONENTS"), "{expression}");
            }
        }
    }
    use crate::rules::rule::Confidence;

    fn default_blast_radius_context(
        dependent_captures: &BTreeMap<String, String>,
    ) -> BlastRadiusCommandContext<'_> {
        BlastRadiusCommandContext {
            dependent_captures,
            akid_from_captures: None,
            akid_from_validation_body: None,
            rules_path: &[],
            load_builtins: true,
        }
    }

    #[test]
    fn build_var_args_ignores_unrequired_named_captures() {
        let dependent = BTreeMap::from([
            ("BODY".to_string(), "payload-part".to_string()),
            ("CHECKSUM".to_string(), "abc123".to_string()),
        ]);
        let required = BTreeSet::from(["TOKEN".to_string()]);

        let args = build_var_args(&dependent, None, None, &required);
        assert_eq!(args, "");
    }

    #[test]
    fn build_validate_command_omits_body_checksum_vars_for_vercel_like_http_rule() {
        let validation = crate::rules::Validation::Http(crate::rules::HttpValidation {
            auth: None,
            request: crate::rules::HttpRequest {
                method: "GET".to_string(),
                url: "https://api.vercel.com/v2/user".to_string(),
                fallback_urls: Vec::new(),
                headers: BTreeMap::from([(
                    "Authorization".to_string(),
                    "Bearer {{TOKEN}}".to_string(),
                )]),
                body: None,
                response_matcher: None,
                multipart: None,
                response_is_html: false,
            },
            multipart: None,
        });
        let dependent = BTreeMap::from([
            ("BODY".to_string(), "payload-part".to_string()),
            ("CHECKSUM".to_string(), "abc123".to_string()),
        ]);

        let cmd = build_validate_command(
            "custom.vercel.token",
            &validation,
            "vcp_testtoken",
            &dependent,
            None,
            None,
        )
        .expect("validate command should be generated");

        assert!(!cmd.contains("--var BODY="), "command should not include BODY var: {}", cmd);
        assert!(
            !cmd.contains("--var CHECKSUM="),
            "command should not include CHECKSUM var: {}",
            cmd
        );
        assert!(cmd.contains("kingfisher validate --rule 'custom.vercel.token'"));
    }

    #[test]
    fn credential_uri_validate_command_uses_uri_instead_of_reported_password() {
        // kingfisher:ignore (test fixture, not a real credential)
        let uri = "postgresql://alice:hunter2@db.internal/app";
        let dependent = BTreeMap::from([("URI".to_string(), uri.to_string())]);

        let command = build_validate_command(
            "betterleaks.generic-credential-uri",
            &crate::rules::Validation::CredentialUri,
            "hunter2",
            &dependent,
            None,
            None,
        )
        .expect("validate command should be generated");

        assert!(command.contains(uri));
        assert!(!command.ends_with("'hunter2'"));
    }

    #[test]
    fn smtp_validate_command_preserves_optional_explicit_port() {
        let mut dependent = BTreeMap::from([
            ("SMTP_HOST".into(), "smtp.example.com".into()),
            ("SMTP_USERNAME".into(), "user@example.com".into()),
            ("SMTP_PORT".into(), "2525".into()),
        ]);
        let validation = crate::rules::Validation::Raw("smtp".into());
        let command = build_validate_command(
            "custom.smtp.password",
            &validation,
            "fixture-password",
            &dependent,
            None,
            None,
        )
        .unwrap();
        assert!(command.contains("--var SMTP_HOST='smtp.example.com'"));
        assert!(command.contains("--var SMTP_USERNAME='user@example.com'"));
        assert!(command.contains("--var SMTP_PORT='2525'"));
        dependent.remove("SMTP_PORT");
        let command = build_validate_command(
            "custom.smtp.password",
            &validation,
            "fixture-password",
            &dependent,
            None,
            None,
        )
        .unwrap();
        assert!(!command.contains("--var SMTP_PORT"));
    }

    #[test]
    fn credential_uri_blast_radius_command_requires_supported_database_target() {
        // kingfisher:ignore (test fixture, not a real credential)
        let database_uri = "postgresql://alice:hunter2@db.internal/app";
        let database_captures = BTreeMap::from([
            ("URI".to_string(), database_uri.to_string()),
            ("SCHEME".to_string(), "postgresql".to_string()),
        ]);
        let database_command = build_blast_radius_command(
            "betterleaks.generic-credential-uri",
            &crate::rules::Validation::CredentialUri,
            false,
            "hunter2",
            &default_blast_radius_context(&database_captures),
        )
        .expect("database credential URI should support blast-radius mapping");
        assert!(database_command.contains(database_uri));

        let http_captures = BTreeMap::from([
            ("URI".to_string(), "https://alice:hunter2@service.example/api".to_string()),
            ("SCHEME".to_string(), "https".to_string()),
        ]);
        assert!(
            build_blast_radius_command(
                "betterleaks.generic-credential-uri",
                &crate::rules::Validation::CredentialUri,
                false,
                "hunter2",
                &default_blast_radius_context(&http_captures),
            )
            .is_none()
        );
    }

    #[test]
    fn build_validate_command_includes_static_secret_for_aws_session_token() {
        let dependent = BTreeMap::from([(
            "AWS_SECRET_ACCESS_KEY".to_string(),
            "aws-static-secret".to_string(),
        )]);

        let cmd = build_validate_command(
            "custom.aws.session-token",
            &crate::rules::Validation::AWS,
            "session-token",
            &dependent,
            Some("ASIAIOSFODNN7EXAMPLE"),
            None,
        )
        .expect("validate command should be generated");

        assert!(cmd.contains("--var AKID='ASIAIOSFODNN7EXAMPLE'"), "{cmd}");
        assert!(cmd.contains("--var AWS_SECRET_ACCESS_KEY='aws-static-secret'"), "{cmd}");
        assert!(cmd.ends_with("'session-token'"), "{cmd}");
    }

    #[test]
    fn aws_session_token_blast_radius_command_requires_static_secret() {
        assert!(
            build_blast_radius_command(
                "betterleaks.aws-session-token",
                &crate::rules::Validation::AWS,
                true,
                "session-token",
                &BlastRadiusCommandContext {
                    dependent_captures: &BTreeMap::new(),
                    akid_from_captures: Some("ASIAIOSFODNN7EXAMPLE"),
                    akid_from_validation_body: None,
                    rules_path: &[],
                    load_builtins: true,
                },
            )
            .is_none()
        );

        let dependent = BTreeMap::from([(
            "AWS_SECRET_ACCESS_KEY".to_string(),
            "aws-static-secret".to_string(),
        )]);
        let command = build_blast_radius_command(
            "betterleaks.aws-session-token",
            &crate::rules::Validation::AWS,
            true,
            "session-token",
            &BlastRadiusCommandContext {
                dependent_captures: &dependent,
                akid_from_captures: Some("ASIAIOSFODNN7EXAMPLE"),
                akid_from_validation_body: None,
                rules_path: &[],
                load_builtins: true,
            },
        )
        .expect("complete session credentials should produce a blast-radius command");
        assert!(command.contains("--var AWS_SECRET_ACCESS_KEY='aws-static-secret'"));
    }

    #[test]
    fn aws_session_token_commands_accept_dependency_only_access_key_id() {
        let dependent = BTreeMap::from([
            ("AKID".to_string(), "ASIAIOSFODNN7EXAMPLE".to_string()),
            ("AWS_SECRET_ACCESS_KEY".to_string(), "aws-static-secret".to_string()),
        ]);

        let validate_command = build_validate_command(
            "betterleaks.aws-session-token",
            &crate::rules::Validation::AWS,
            "session-token",
            &dependent,
            None,
            None,
        )
        .expect("dependency-only credentials should produce a validate command");
        assert!(validate_command.contains("--var AKID='ASIAIOSFODNN7EXAMPLE'"));

        let blast_radius_command = build_blast_radius_command(
            "betterleaks.aws-session-token",
            &crate::rules::Validation::AWS,
            true,
            "session-token",
            &default_blast_radius_context(&dependent),
        )
        .expect("dependency-only credentials should produce a blast-radius command");
        assert!(blast_radius_command.contains("--var AKID='ASIAIOSFODNN7EXAMPLE'"));
        assert!(blast_radius_command.contains("--var AWS_SECRET_ACCESS_KEY='aws-static-secret'"));
    }

    #[test]
    fn aws_commands_ignore_empty_dependency_values() {
        let dependent = BTreeMap::from([
            ("AKID".to_string(), String::new()),
            ("AWS_SECRET_ACCESS_KEY".to_string(), "aws-static-secret".to_string()),
        ]);

        let command = build_blast_radius_command(
            "betterleaks.aws-session-token",
            &crate::rules::Validation::AWS,
            true,
            "session-token",
            &BlastRadiusCommandContext {
                dependent_captures: &dependent,
                akid_from_captures: Some("ASIAIOSFODNN7EXAMPLE"),
                akid_from_validation_body: None,
                rules_path: &[],
                load_builtins: true,
            },
        )
        .expect("a non-empty captured access key ID should be used as a fallback");

        assert!(command.contains("--var AKID='ASIAIOSFODNN7EXAMPLE'"));
        assert!(!command.contains("--var AKID=''"));
    }

    #[test]
    fn blast_radius_command_preserves_custom_rule_loading_flags() {
        let rules_path = PathBuf::from("team's rules");
        let command = build_blast_radius_command(
            "custom.example",
            &crate::rules::Validation::GCP,
            false,
            "credential",
            &BlastRadiusCommandContext {
                dependent_captures: &BTreeMap::new(),
                akid_from_captures: None,
                akid_from_validation_body: None,
                rules_path: &[rules_path],
                load_builtins: false,
            },
        )
        .expect("custom rule should produce a blast-radius command");

        assert!(command.contains("--rule 'custom.example'"), "{command}");
        assert!(command.contains("--rules-path 'team'\\''s rules'"), "{command}");
        assert!(command.contains("--no-builtins"), "{command}");
    }

    #[test]
    fn generated_commands_quote_custom_rule_ids() {
        let rule_id = "custom.example; echo unsafe";
        let validation = crate::rules::Validation::GCP;
        let validate = build_validate_command(
            rule_id,
            &validation,
            "credential",
            &BTreeMap::new(),
            None,
            None,
        )
        .expect("custom rule should produce a validate command");
        let blast_radius = build_blast_radius_command(
            rule_id,
            &validation,
            false,
            "credential",
            &default_blast_radius_context(&BTreeMap::new()),
        )
        .expect("custom rule should produce a blast-radius command");

        assert!(validate.contains("--rule 'custom.example; echo unsafe'"), "{validate}");
        assert!(blast_radius.contains("--rule 'custom.example; echo unsafe'"), "{blast_radius}");
    }

    #[test]
    fn extract_template_vars_includes_filter_argument_vars() {
        let text = "Basic {{ NEXT_PUBLIC_VERCEL_APP_CLIENT_ID | default: VERCEL_APP_CLIENT_ID | append: ':' | append: VERCEL_APP_CLIENT_SECRET | b64enc }}";
        let vars = extract_template_vars(text);

        assert!(vars.contains("NEXT_PUBLIC_VERCEL_APP_CLIENT_ID"));
        assert!(vars.contains("VERCEL_APP_CLIENT_ID"));
        assert!(vars.contains("VERCEL_APP_CLIENT_SECRET"));
        assert!(!vars.contains("APPEND"));
        assert!(!vars.contains("DEFAULT"));
        assert!(!vars.contains("B64ENC"));
    }

    #[test]
    fn build_revoke_command_is_emitted_when_required_vars_missing() {
        // Revocation template requires ACCOUNTIDENTIFIER, but the finding doesn't have it.
        let revocation = Revocation::Http(crate::rules::HttpValidation { auth: None,
            request: crate::rules::HttpRequest {
                method: "DELETE".to_string(),
                url: "https://example.com/revoke?accountIdentifier={{ ACCOUNTIDENTIFIER }}&token={{ TOKEN }}"
                    .to_string(),
                fallback_urls: Vec::new(),
                headers: BTreeMap::new(),
                body: None,
                response_matcher: None,
                multipart: None,
                response_is_html: false,
            },
            multipart: None,
        });

        let cmd = build_revoke_command(
            "custom.example.token",
            &revocation,
            "secret",
            &BTreeMap::new(),
            None,
            None,
        );

        let cmd = cmd.expect("command should still be emitted when vars are missing");
        assert!(cmd.contains("kingfisher revoke --rule 'custom.example.token'"));
        assert!(cmd.contains("'secret'"));
    }

    #[test]
    fn betterleaks_aws_commands_bind_credentials_without_private_scan_context() {
        let mut rules = crate::defaults::get_builtin_rules(Some(Confidence::Low)).unwrap();
        let syntax = rules.rules.remove("betterleaks.aws-access-token").unwrap();
        let Some(crate::rules::Validation::Betterleaks(validation)) = &syntax.validation else {
            panic!("AWS should use Betterleaks validation");
        };
        let component_variable = validation.components["aws-secret-access-key"].clone();
        let mut variables = BTreeMap::from([(
            component_variable,
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
        )]);
        let finding_secret = "AKIAIOSFODNN7EXAMPLE";
        variables.extend([
            (
                "__BETTERLEAKS_COMPONENTS".into(),
                serde_json::json!({
                    "betterleaks.aws-secret-access-key": {
                        "secret":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "captures":{}
                    }
                })
                .to_string(),
            ),
            ("__BETTERLEAKS_FINDING_CAPTURES".into(), "{}".into()),
            ("__BETTERLEAKS_RULE_ID".into(), syntax.id.clone()),
        ]);

        let validate =
            build_validate_command_for_rule(&syntax, finding_secret, &variables, None, None)
                .unwrap();
        assert_eq!(
            validate,
            "kingfisher validate --rule 'betterleaks.aws-access-token' --var AWS_SECRET_ACCESS_KEY='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' 'AKIAIOSFODNN7EXAMPLE'"
        );

        let revoke = build_revoke_command_for_rule(
            &syntax,
            syntax.revocation.as_ref().unwrap(),
            finding_secret,
            &variables,
            None,
            None,
        )
        .unwrap();

        assert_eq!(
            revoke,
            "kingfisher revoke --rule 'betterleaks.aws-access-token' --var AKID='AKIAIOSFODNN7EXAMPLE' 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'"
        );

        variables.remove("AWS_SECRET_ACCESS_KEY");
        assert!(
            build_validate_command_for_rule(&syntax, finding_secret, &variables, None, None)
                .is_none()
        );
        variables.insert("AWS_SECRET_ACCESS_KEY".into(), String::new());
        assert!(
            build_validate_command_for_rule(&syntax, finding_secret, &variables, None, None)
                .is_none()
        );
        variables.remove("AWS_SECRET_ACCESS_KEY");
        assert!(
            build_revoke_command_for_rule(
                &syntax,
                syntax.revocation.as_ref().unwrap(),
                finding_secret,
                &variables,
                None,
                None,
            )
            .is_none()
        );
    }
}

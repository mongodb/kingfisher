//! Shared HTTP revocation execution used by the CLI and language bindings.
//! Callers must explicitly authorize revocation and configure transport policy.
use super::{
    SSRF_BLOCKED_MESSAGE, SsrfBlockedError, check_url_resolvable_sync,
    http_client::{self, Client, HeaderMap, RequestBuilder, Response, StatusCode, Url, header},
    http_validation::build_request_builder_with_budget,
    validate_response,
};
use anyhow::{Context, Result, anyhow, bail};
use kingfisher_rules::{
    HttpMultiStepRevocation, HttpRequest, HttpValidation, ResponseExtractor, RevocationStep,
    liquid::{self, Object, ValueView, model::Value},
    liquid_filters::{TemplateWorkBudget, template_uses_crypto_filters},
};
use log::debug;
use serde::Serialize;
use std::time::Duration;

/// An error after submission cannot prove that a remote mutation did not happen.
#[derive(Debug, thiserror::Error)]
#[error("revocation request may have been sent; verify provider state before retrying")]
#[doc(hidden)]
pub struct RevocationSubmitted;

/// A provider program completed without confirming whether revocation happened.
/// This is an indeterminate outcome and must not be treated as a safe retry.
#[derive(Debug, thiserror::Error)]
#[error("provider could not confirm credential revocation; verify provider state before retrying")]
pub struct RevocationIndeterminate;

const MAX_REVOCATION_RESPONSE_BYTES: usize = 1024 * 1024;

fn read_bounded_revocation_body(mut response: Response) -> Result<String> {
    if let Some(len) = response.content_length()
        && len > MAX_REVOCATION_RESPONSE_BYTES as u64
    {
        bail!("Response body exceeded {MAX_REVOCATION_RESPONSE_BYTES} byte limit");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk()? {
        if bytes.len().saturating_add(chunk.len()) > MAX_REVOCATION_RESPONSE_BYTES {
            bail!("Response body exceeded {MAX_REVOCATION_RESPONSE_BYTES} byte limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn submitted_error(error: anyhow::Error, may_mutate: bool) -> anyhow::Error {
    if may_mutate { error.context(RevocationSubmitted) } else { error }
}

fn is_mutating_method(method: &str) -> bool {
    !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS")
}

fn selected_url<'a>(request: &'a HttpRequest, globals: &Object) -> Result<&'a str> {
    if request.fallback_urls.is_empty() {
        return Ok(&request.url);
    }
    let index = globals
        .get("VALIDATION_ENDPOINT_INDEX")
        .and_then(|value| value.to_kstr().parse::<usize>().ok())
        .context(
            "Revocation URL lists require VALIDATION_ENDPOINT_INDEX from successful validation",
        )?;
    request.urls().nth(index).context("Validated endpoint index is outside the revocation URL list")
}

fn send_revocation_request(
    request: RequestBuilder,
    retries: u32,
    may_mutate: bool,
    timeout: Duration,
    allow_internal_ips: bool,
) -> Result<Response> {
    // Resolve deferred builder errors before any request can be submitted.
    let (client, request) = request.build_split();
    let request = request.context("Cannot build revocation request")?;
    for attempt in 0..=retries {
        check_revocation_target(request.url(), timeout, allow_internal_ips)?;
        let cloned_request = request.try_clone().context("Cannot clone revocation request")?;
        let response = client.execute(cloned_request).map_err(|error| {
            let could_submit = may_mutate && !error.is_builder();
            submitted_error(error.into(), could_submit)
        })?;
        // A custom endpoint can return 429 after applying a mutation. Only
        // read-only lookup steps can safely retry rate-limited requests.
        if response.status() != StatusCode::TOO_MANY_REQUESTS || may_mutate || attempt == retries {
            if response.status() == StatusCode::TOO_MANY_REQUESTS {
                return response
                    .error_for_status()
                    .map_err(|error| submitted_error(error.into(), may_mutate));
            }
            if response.status().is_server_error()
                || response.status() == StatusCode::REQUEST_TIMEOUT
            {
                return response
                    .error_for_status()
                    .map_err(|error| submitted_error(error.into(), may_mutate));
            }
            return Ok(response);
        }
        std::thread::sleep(Duration::from_millis(100 * (1u64 << attempt.min(4))));
    }
    unreachable!("bounded HTTP retry loop always returns")
}

fn check_revocation_target(url: &Url, timeout: Duration, allow_internal_ips: bool) -> Result<()> {
    if allow_internal_ips {
        return Ok(());
    }
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none(),
        "Revocation requires an HTTP(S) URL without user information"
    );
    let url = url.clone();
    match super::limits::timeout_sync(timeout, move || check_url_resolvable_sync(&url, false)) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) if error.is::<SsrfBlockedError>() => {
            Err(SsrfBlockedError(SSRF_BLOCKED_MESSAGE.into()).into())
        }
        Ok(Err(_)) => bail!("Could not resolve revocation target"),
        Err(_) => bail!("Timed out resolving revocation target"),
    }
}

/// Result of a direct revocation attempt.
#[derive(Debug, Clone, Serialize)]
pub struct DirectRevocationResult {
    /// The rule ID that was used for revocation.
    pub rule_id: String,
    /// The rule name.
    pub rule_name: String,
    /// Whether the secret was revoked successfully.
    pub revoked: bool,
    /// HTTP status code from the revocation request (if applicable).
    pub status_code: Option<u16>,
    /// Response body or error message.
    pub message: String,
}

/// Render the revocation URL using Liquid templates.
fn render_and_parse_url(
    parser: &liquid::Parser,
    globals: &Object,
    url_template: &str,
    budget: &mut TemplateWorkBudget,
) -> Result<Url> {
    let template =
        parser.parse(url_template).map_err(|_| anyhow!("Failed to parse URL template"))?;

    let rendered =
        budget.render(&template, globals).map_err(|_| anyhow!("Failed to render URL template"))?;

    Url::parse(&rendered).map_err(|_| anyhow!("Invalid rendered URL"))
}

fn revocation_url(
    parser: &liquid::Parser,
    globals: &Object,
    request: &HttpRequest,
    budget: &mut TemplateWorkBudget,
) -> Result<Url> {
    let url = render_and_parse_url(parser, globals, selected_url(request, globals)?, budget)?;
    if requires_accepted_origin(request, globals) {
        ensure_accepted_origin(&url, globals)?;
    }
    Ok(url)
}

fn requires_accepted_origin(request: &HttpRequest, globals: &Object) -> bool {
    let fallback_validation = globals
        .get("VALIDATION_ENDPOINT_COUNT")
        .is_some_and(|value| value.to_kstr().parse::<usize>().is_ok_and(|count| count > 1))
        && globals.get("VALIDATION_ENDPOINT_INDEX").is_none_or(|value| value.to_kstr() != "0");
    fallback_validation
        || globals.contains_key("VALIDATION_FALLBACK_ID")
        || !request.fallback_urls.is_empty()
}

fn ensure_accepted_origin(url: &Url, globals: &Object) -> Result<()> {
    let accepted_origin = globals
        .get("VALIDATION_ORIGIN")
        .context("Fallback revocation requires VALIDATION_ORIGIN from successful validation")?;
    anyhow::ensure!(
        accepted_origin.to_kstr() == url.origin().ascii_serialization(),
        "Revocation must use the origin that accepted the credential; use VALIDATION_ORIGIN or a matching URL list"
    );
    Ok(())
}

/// Read only the origin when the rest of a template depends on a provider response.
fn fixed_template_origin(template: &str, globals: &Object) -> Option<Url> {
    let template = template.trim_start();
    if let Some((expression, tail)) =
        template.strip_prefix("{{").and_then(|rest| rest.split_once("}}"))
    {
        let name = expression.trim().trim_matches('-').trim();
        if matches!(name, "VALIDATION_ORIGIN" | "VALIDATION_URL")
            && (tail.is_empty() || tail.starts_with(['/', '?', '#']))
        {
            return Url::parse(&globals.get(name)?.to_kstr()).ok();
        }
        return None;
    }
    let (scheme, rest) = template.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let boundary = rest.find(['/', '?', '#']).map(|index| scheme.len() + 3 + index);
    let authority_end = boundary.unwrap_or(template.len());
    if template[..authority_end].contains(['{', '}', '\\']) {
        return None;
    }
    // Keep the delimiter so URL parsing sees any spaces before it inside the authority.
    let prefix_end = boundary.map_or(authority_end, |index| index + 1);
    Url::parse(&template[..prefix_end]).ok()
}

/// Render Liquid templates within an extractor's string fields.
///
/// This allows extraction patterns/paths to use `{{ TOKEN | prefix: 8 }}` etc.
/// so that multi-step revocations can locate the correct item in a list response.
fn render_extractor(
    extractor: &ResponseExtractor,
    parser: &liquid::Parser,
    globals: &Object,
    budget: &mut TemplateWorkBudget,
) -> Result<ResponseExtractor> {
    let mut render = |template_str: &str| -> Result<String> {
        if !template_str.contains("{{") && !template_str.contains("{%") {
            return Ok(template_str.to_string());
        }
        let template = parser
            .parse(template_str)
            .map_err(|_| anyhow!("Failed to parse extractor template"))?;
        // Do not expose Liquid's runtime input/source-expression error contexts.
        budget
            .render(&template, globals)
            .map_err(|_| anyhow!("Failed to render extractor template"))
    };

    match extractor {
        ResponseExtractor::JsonPath { path } => {
            Ok(ResponseExtractor::JsonPath { path: render(path)? })
        }
        ResponseExtractor::Regex { pattern } => {
            Ok(ResponseExtractor::Regex { pattern: render(pattern)? })
        }
        ResponseExtractor::Header { name } => Ok(ResponseExtractor::Header { name: render(name)? }),
        // Body and StatusCode have no string fields to render
        other => Ok(other.clone()),
    }
}

fn truncate_with_ellipsis(input: &str, max_chars: usize) -> String {
    let truncated: String = input.chars().take(max_chars).collect();
    if input.chars().count() > max_chars { format!("{}...", truncated) } else { input.to_string() }
}

/// Extract a value from an HTTP response using the specified extractor.
fn extract_value_from_response(
    extractor: &ResponseExtractor,
    body: &str,
    headers: &HeaderMap,
    status: &StatusCode,
) -> Result<String> {
    match extractor {
        ResponseExtractor::JsonPath { path } => {
            let json: serde_json::Value = serde_json::from_slice(body.as_bytes())
                .context("Response body is not valid JSON")?;

            // Simple JSONPath implementation supporting basic paths like:
            // $.field, $.field.nested, $.array[0], $.array[0].field, $[0], $[0].field
            let normalized = path.trim_start_matches('$').trim_start_matches('.');
            let path_parts: Vec<&str> = normalized.split('.').collect();

            let mut current = &json;
            for part in path_parts {
                if let Some((array_name, index_str)) = part.split_once('[') {
                    let index: usize =
                        index_str.trim_end_matches(']').parse().context("Invalid array index")?;

                    if !array_name.is_empty() {
                        current = current
                            .get(array_name)
                            .ok_or_else(|| anyhow!("Field '{}' not found", array_name))?;
                    }

                    current = current
                        .get(index)
                        .ok_or_else(|| anyhow!("Array index {} not found", index))?;
                } else {
                    current =
                        current.get(part).ok_or_else(|| anyhow!("Field '{}' not found", part))?;
                }
            }

            match current {
                serde_json::Value::String(s) => Ok(s.clone()),
                serde_json::Value::Number(n) => Ok(n.to_string()),
                serde_json::Value::Bool(b) => Ok(b.to_string()),
                _ => Ok(current.to_string()),
            }
        }
        ResponseExtractor::Regex { pattern } => {
            let re = regex::bytes::Regex::new(pattern)
                .or_else(|_| regex::bytes::RegexBuilder::new(pattern).unicode(false).build())
                .context(format!("Invalid regex pattern: {}", pattern))?;
            let caps = re
                .captures(body.as_bytes())
                .ok_or_else(|| anyhow!("Regex pattern did not match response body"))?;

            caps.get(1)
                .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                .map(str::to_string)
                .ok_or_else(|| anyhow!("No capture group found in regex pattern"))
        }
        ResponseExtractor::Header { name } => headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("Header '{}' not found in response", name)),
        ResponseExtractor::Body => Ok(body.to_string()),
        ResponseExtractor::StatusCode => Ok(status.as_u16().to_string()),
    }
}

/// Execute HTTP revocation against the provided rule.
pub async fn execute_http_revocation(
    http_revocation: &HttpValidation,
    globals: &Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
) -> Result<DirectRevocationResult> {
    execute_http_revocation_with_policy(
        http_revocation,
        globals,
        client,
        parser,
        timeout,
        retries,
        true,
    )
    .await
}

/// Synchronous counterpart to [`execute_http_revocation`].
#[doc(hidden)]
pub fn execute_http_revocation_sync(
    http_revocation: &HttpValidation,
    globals: &Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
) -> Result<DirectRevocationResult> {
    execute_http_revocation_with_policy_sync(
        http_revocation,
        globals,
        client,
        parser,
        timeout,
        retries,
        true,
    )
}

/// Execute HTTP revocation with the caller's target address policy.
#[doc(hidden)]
pub async fn execute_http_revocation_with_policy(
    http_revocation: &HttpValidation,
    globals: &Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
    allow_internal_ips: bool,
) -> Result<DirectRevocationResult> {
    let http_revocation = http_revocation.clone();
    let globals = globals.clone();
    let client = client.clone();
    let parser = parser.clone();
    http_client::spawn_blocking_future(move || {
        execute_http_revocation_with_policy_sync(
            &http_revocation,
            &globals,
            &client,
            &parser,
            timeout,
            retries,
            allow_internal_ips,
        )
    })
    .await
}

/// Synchronous counterpart to [`execute_http_revocation_with_policy`].
#[doc(hidden)]
pub fn execute_http_revocation_with_policy_sync(
    http_revocation: &HttpValidation,
    globals: &Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
    allow_internal_ips: bool,
) -> Result<DirectRevocationResult> {
    anyhow::ensure!(http_revocation.auth.is_none(), "OAuth2 auth is supported for validation only");
    let matchers = http_revocation
        .request
        .response_matcher
        .as_deref()
        .filter(|matchers| !matchers.is_empty())
        .context("Revocation response_matcher is required")?;
    let mut budget = TemplateWorkBudget::default();
    let url = revocation_url(parser, globals, &http_revocation.request, &mut budget)?;

    debug!("Submitting HTTP revocation");

    let request_builder = build_request_builder_with_budget(
        client,
        &http_revocation.request.method,
        &url,
        &http_revocation.request.headers,
        &http_revocation.request.body,
        timeout,
        parser,
        globals,
        &mut budget,
    )
    .map_err(|e| anyhow!("Failed to build request: {e}"))?;

    let response =
        send_revocation_request(request_builder, retries, true, timeout, allow_internal_ips)
            .context("Request failed")?;

    let status = response.status();
    let headers = response.headers().clone();
    let body = read_bounded_revocation_body(response)
        .context("Failed to read response body")
        .context(RevocationSubmitted)?;

    let display_body = truncate_with_ellipsis(&body, 500);
    let body_len = body.chars().count();

    debug!(
        "Revocation response: status={}, content_type={}, body_len={}",
        status,
        response_content_type(&headers),
        body_len
    );

    let html_allowed = http_revocation.request.response_is_html;
    let revoked = validate_response(matchers, &body, &status, &headers, html_allowed);

    Ok(DirectRevocationResult {
        rule_id: String::new(),
        rule_name: String::new(),
        revoked,
        status_code: Some(status.as_u16()),
        message: display_body,
    })
}

/// Execute a single revocation step and extract variables from the response.
#[allow(clippy::too_many_arguments)]
fn execute_revocation_step(
    step: &RevocationStep,
    globals: &mut Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
    step_number: usize,
    is_final_step: bool,
    prepared_url: Option<(Url, TemplateWorkBudget)>,
    allow_internal_ips: bool,
) -> Result<(StatusCode, HeaderMap, String)> {
    let default_step_name = format!("step_{}", step_number);
    let step_name = step.name.as_deref().unwrap_or(&default_step_name);

    debug!("Executing revocation step {}: {}", step_number, step_name);

    let (url, mut budget) = match prepared_url {
        Some(prepared) => prepared,
        None => {
            let mut budget = TemplateWorkBudget::default();
            let url = revocation_url(parser, globals, &step.request, &mut budget)?;
            (url, budget)
        }
    };

    let request_builder = build_request_builder_with_budget(
        client,
        &step.request.method,
        &url,
        &step.request.headers,
        &step.request.body,
        timeout,
        parser,
        globals,
        &mut budget,
    )
    .map_err(|e| anyhow!("Failed to build request for {step_name}: {e}"))?;

    // The final step is the revocation action, even for a custom GET endpoint.
    let may_mutate = is_final_step || is_mutating_method(&step.request.method);
    let response =
        send_revocation_request(request_builder, retries, may_mutate, timeout, allow_internal_ips)
            .with_context(|| format!("Request failed for {step_name}"))?;

    let status = response.status();
    let headers = response.headers().clone();
    let body = read_bounded_revocation_body(response)
        .with_context(|| format!("Failed to read response body for {}", step_name))
        .map_err(|error| submitted_error(error, may_mutate))?;

    let display_body = truncate_with_ellipsis(&body, 500);
    let body_len = body.chars().count();

    debug!(
        "Step {} response: status={}, content_type={}, body_len={}",
        step_number,
        status,
        response_content_type(&headers),
        body_len
    );

    // Extract variables from the response if configured
    if let Some(extractors) = &step.extract {
        debug!("Extracting {} variable(s) from step {} response", extractors.len(), step_number);

        for (var_name, extractor) in extractors {
            // Render any Liquid templates in the extractor (e.g., {{ TOKEN | prefix: 8 }})
            let rendered_extractor = render_extractor(extractor, parser, globals, &mut budget)
                .with_context(|| {
                    format!(
                        "Failed to render extractor template for '{}' in step {}",
                        var_name, step_number
                    )
                })
                .map_err(|error| submitted_error(error, may_mutate))?;
            debug!("Step {}: Rendered extractor for '{}'", step_number, var_name);

            match extract_value_from_response(&rendered_extractor, &body, &headers, &status) {
                Ok(value) => {
                    debug!("Step {}: Extracted variable {}", step_number, var_name);
                    globals.insert(var_name.to_uppercase(), Value::scalar(value));
                }
                Err(e) => {
                    return Err(submitted_error(
                        anyhow!(
                            "Failed to extract variable '{}' in step {}: {}\nResponse status: {}\nResponse body: {}",
                            var_name,
                            step_number,
                            e,
                            status,
                            display_body
                        ),
                        may_mutate,
                    ));
                }
            }
        }
    }

    Ok((status, headers, body))
}

fn response_content_type(headers: &HeaderMap) -> &str {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown")
}

/// Execute multi-step HTTP revocation.
pub async fn execute_multi_step_revocation(
    multi_step: &HttpMultiStepRevocation,
    globals: &mut Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
) -> Result<DirectRevocationResult> {
    execute_multi_step_revocation_with_policy(
        multi_step, globals, client, parser, timeout, retries, true,
    )
    .await
}

/// Synchronous counterpart to [`execute_multi_step_revocation`].
#[doc(hidden)]
pub fn execute_multi_step_revocation_sync(
    multi_step: &HttpMultiStepRevocation,
    globals: &mut Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
) -> Result<DirectRevocationResult> {
    execute_multi_step_revocation_with_policy_sync(
        multi_step, globals, client, parser, timeout, retries, true,
    )
}

/// Execute multi-step HTTP revocation with the caller's target address policy.
#[doc(hidden)]
pub async fn execute_multi_step_revocation_with_policy(
    multi_step: &HttpMultiStepRevocation,
    globals: &mut Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
    allow_internal_ips: bool,
) -> Result<DirectRevocationResult> {
    let multi_step = multi_step.clone();
    let mut owned_globals = std::mem::take(globals);
    let client = client.clone();
    let parser = parser.clone();
    let (owned_globals, result) = http_client::spawn_blocking_future(move || {
        let result = execute_multi_step_revocation_with_policy_sync(
            &multi_step,
            &mut owned_globals,
            &client,
            &parser,
            timeout,
            retries,
            allow_internal_ips,
        );
        (owned_globals, result)
    })
    .await;
    *globals = owned_globals;
    result
}

/// Synchronous counterpart to [`execute_multi_step_revocation_with_policy`].
#[doc(hidden)]
pub fn execute_multi_step_revocation_with_policy_sync(
    multi_step: &HttpMultiStepRevocation,
    globals: &mut Object,
    client: &Client,
    parser: &liquid::Parser,
    timeout: Duration,
    retries: u32,
    allow_internal_ips: bool,
) -> Result<DirectRevocationResult> {
    if multi_step.steps.is_empty() {
        bail!("Multi-step revocation must have at least one step");
    }

    if multi_step.steps.len() > 2 {
        bail!(
            "Multi-step revocation supports a maximum of 2 steps, got {}",
            multi_step.steps.len()
        );
    }

    if multi_step
        .steps
        .last()
        .and_then(|step| step.request.response_matcher.as_ref())
        .is_none_or(|matchers| matchers.is_empty())
    {
        bail!("Final revocation step must have response_matcher");
    }
    // Resolve every endpoint selection before any step may mutate provider state.
    let mut endpoint_globals = globals.clone();
    let mut prepared_urls = Vec::with_capacity(multi_step.steps.len());
    let mut earlier_extracts = false;
    let mut earlier_mutation = false;
    for step in &multi_step.steps {
        anyhow::ensure!(
            !step.extract.iter().flat_map(|extract| extract.keys()).any(|name| {
                super::http_validation::is_validation_endpoint_var(&name.to_uppercase())
            }),
            "Revocation response extractors cannot replace validated endpoint variables"
        );
        let source = selected_url(&step.request, globals)?;
        let restrict_origin = requires_accepted_origin(&step.request, globals);
        let check_selection = restrict_origin || globals.contains_key("VALIDATION_ENDPOINT_COUNT");
        let check_target_early = !allow_internal_ips && earlier_mutation;
        let mut prepared = None;
        if !earlier_extracts && (check_selection || check_target_early) {
            // Keep the rendered URL and its spent budget for the actual request.
            let mut budget = TemplateWorkBudget::default();
            let url = revocation_url(parser, globals, &step.request, &mut budget)?;
            if check_target_early {
                check_revocation_target(&url, timeout, allow_internal_ips)?;
            }
            prepared = Some((url, budget));
        } else if earlier_extracts && (check_selection || check_target_early) {
            let origin = fixed_template_origin(source, globals);
            if check_selection && template_uses_crypto_filters(source) {
                // A response value can supply binary data for crypto filters.
                // Check syntax and any fixed origin without rendering the path.
                parser.parse(source).map_err(|_| anyhow!("Failed to parse URL template"))?;
                if restrict_origin && let Some(origin) = &origin {
                    ensure_accepted_origin(origin, globals)?;
                } else if restrict_origin && earlier_mutation {
                    bail!(
                        "Revocation URL after a mutating step must start with VALIDATION_ORIGIN or a fixed origin matching validation"
                    );
                }
            } else if check_selection {
                // Retain legacy preflight for templates that render with placeholder text.
                revocation_url(
                    parser,
                    &endpoint_globals,
                    &step.request,
                    &mut TemplateWorkBudget::default(),
                )?;
            }
            if check_target_early && let Some(origin) = &origin {
                check_revocation_target(origin, timeout, allow_internal_ips)?;
            }
        }
        prepared_urls.push(prepared);
        for name in step.extract.iter().flat_map(|extract| extract.keys()) {
            endpoint_globals.insert(name.to_uppercase(), Value::scalar("prepared-response-value"));
            earlier_extracts = true;
        }
        earlier_mutation |= is_mutating_method(&step.request.method);
    }
    let num_steps = multi_step.steps.len();
    debug!("Executing {}-step revocation", num_steps);

    // Preserve ambiguity if a later configuration failure follows a mutating step.
    let mut mutation_completed = false;
    for (i, (step, prepared_url)) in multi_step.steps.iter().zip(prepared_urls).enumerate() {
        let step_number = i + 1;
        let is_final_step = step_number == num_steps;

        let (status, headers, body) = match execute_revocation_step(
            step,
            globals,
            client,
            parser,
            timeout,
            retries,
            step_number,
            is_final_step,
            prepared_url,
            allow_internal_ips,
        ) {
            Ok(response) => response,
            Err(error) if mutation_completed => return Err(error.context(RevocationSubmitted)),
            Err(error) => return Err(error),
        };
        mutation_completed |= is_mutating_method(&step.request.method);

        if is_final_step {
            // Final step: validate response to determine success
            let display_body = truncate_with_ellipsis(&body, 500);

            let matchers = step
                .request
                .response_matcher
                .as_deref()
                .ok_or_else(|| anyhow!("Final revocation step must have response_matcher"))?;

            let html_allowed = step.request.response_is_html;
            let revoked = validate_response(matchers, &body, &status, &headers, html_allowed);

            return Ok(DirectRevocationResult {
                rule_id: String::new(),
                rule_name: String::new(),
                revoked,
                status_code: Some(status.as_u16()),
                message: display_body,
            });
        } else {
            // Intermediate step: just log the response
            debug!("Step {} completed with status {}", step_number, status);
        }
    }

    // This should never happen due to the checks above, but keep for safety
    Err(anyhow!("Multi-step revocation did not complete"))
}

#[cfg(test)]
mod tests {
    use super::super::http_client::{HeaderMap, HeaderValue, StatusCode};
    use super::*;

    #[test]
    fn fixed_template_origin_accepts_literal_and_validated_origins() {
        const ORIGIN: &str = "https://provider.invalid:8443";
        let globals = liquid::object!({
            "VALIDATION_ORIGIN": ORIGIN,
            "VALIDATION_URL": "https://provider.invalid:8443/validated?source=scan",
        });
        for (source, expected) in [
            ("HTTPS://PROVIDER.INVALID:8443/v1/{{ ID }}", ORIGIN),
            ("https://provider.invalid:8443?token={{ TOKEN }}", ORIGIN),
            ("https://provider.invalid:8443#{{ FRAGMENT }}", ORIGIN),
            ("http://[::1]:8080/{{ ID }}", "http://[::1]:8080"),
            ("{{ VALIDATION_ORIGIN }}", ORIGIN),
            ("{{- VALIDATION_ORIGIN -}}/{{ ID }}", ORIGIN),
            ("{{ VALIDATION_URL }}?token={{ TOKEN }}", ORIGIN),
        ] {
            let url = fixed_template_origin(source, &globals).unwrap_or_else(|| panic!("{source}"));
            assert_eq!(url.origin().ascii_serialization(), expected, "{source}");
        }
    }

    #[test]
    fn fixed_template_origin_rejects_ambiguous_and_malformed_authorities() {
        let globals = liquid::object!({"VALIDATION_ORIGIN": "https://provider.invalid"});
        for source in [
            "{{ HOST }}/path",
            "{{ VALIDATION_URL }}/path",
            "{{ VALIDATION_ORIGIN }}{{ SUFFIX }}/path",
            "{{ VALIDATION_ORIGIN }}{% if USE_OTHER %}{{ SUFFIX }}{% endif %}/path",
            "{{ VALIDATION_ORIGIN | downcase }}/path",
            "https://{{ HOST }}/path",
            "https://provider.invalid:{{ PORT }}/path",
            "https://user@provider.invalid{% if USE_OTHER %}{{ SUFFIX }}{% endif %}/path",
            r"https://provider.invalid\{{ SUFFIX }}/path",
            "https://provider.invalid /{{ ID }}",
            "https:///{{ HOST }}",
            "//provider.invalid/{{ ID }}",
            "ftp://provider.invalid/{{ ID }}",
        ] {
            assert!(fixed_template_origin(source, &globals).is_none(), "{source}");
        }
    }

    #[test]
    fn crypto_revocation_templates_do_not_expose_liquid_inputs() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let globals = liquid::object!({"TOKEN": "SENSITIVE-KEY-MATERIAL"});
        for source in [
            "{{ TOKEN | ec_public_key: 'P-256' }}",
            "{{ 'SENSITIVE-KEY-MATERIAL' | ec_public_key: 'P-256' }}",
            "{{ 'SENSITIVE-KEY-MATERIAL' | unknown_crypto_filter }}",
        ] {
            let error =
                render_and_parse_url(&parser, &globals, source, &mut TemplateWorkBudget::default())
                    .unwrap_err();
            assert!(!format!("{error:#}").contains("SENSITIVE-KEY-MATERIAL"));
            let extractor = ResponseExtractor::JsonPath { path: source.into() };
            let error =
                render_extractor(&extractor, &parser, &globals, &mut TemplateWorkBudget::default())
                    .unwrap_err();
            assert!(!format!("{error:#}").contains("SENSITIVE-KEY-MATERIAL"));
        }
        assert_eq!(
            render_and_parse_url(
                &parser,
                &globals,
                "{{ TOKEN }}",
                &mut TemplateWorkBudget::default()
            )
            .unwrap_err()
            .to_string(),
            "Invalid rendered URL"
        );
    }

    #[tokio::test]
    async fn fallback_id_alone_checks_every_origin_before_the_first_mutation() {
        use std::net::{Ipv4Addr, TcpListener};
        let accepted = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        accepted.set_nonblocking(true).unwrap();
        other.set_nonblocking(true).unwrap();
        let accepted_origin = format!("http://{}", accepted.local_addr().unwrap());
        let other_origin = format!("http://{}", other.local_addr().unwrap());
        let program: HttpMultiStepRevocation = serde_json::from_value(serde_json::json!({"steps":[
            {"request":{"method":"DELETE","url":format!("{accepted_origin}/first")}},
            {"request":{"method":"DELETE","url":format!("{other_origin}/last"),
                "response_matcher":[{"type":"StatusMatch","status":[200]}]}}
        ]}))
        .unwrap();
        let mut globals = liquid::object!({
            "VALIDATION_FALLBACK_ID": "secondary",
            "VALIDATION_ORIGIN": accepted_origin,
        });
        let parser = liquid::ParserBuilder::with_stdlib().build().unwrap();
        let error = execute_multi_step_revocation(
            &program,
            &mut globals,
            &Client::new(),
            &parser,
            Duration::from_secs(2),
            0,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("origin that accepted"));
        assert_eq!(accepted.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(other.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn fallback_revocation_crypto_uses_the_real_extracted_response() {
        use axum::{
            Router,
            routing::{delete, post},
        };

        let app =
            Router::new()
                .route("/start", post(|| async { r#"{"challenge":"Y2hhbGxlbmdl"}"# }))
                .route(
                    "/confirm",
                    delete(|uri: axum::http::Uri| async move {
                        assert!(uri.query().is_some_and(
                            |query| query.starts_with("signature=") && query.len() > 50
                        ));
                        StatusCode::OK
                    }),
                );
        let listener =
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let accepted_origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let program: HttpMultiStepRevocation = serde_json::from_value(serde_json::json!({"steps":[
            {"request":{"method":"POST","url":"{{ VALIDATION_ORIGIN }}/start"},
             "extract":{"CHALLENGE":{"type":"JsonPath","path":"$.challenge"}}},
            {"request":{"method":"DELETE",
                "url":"{{ VALIDATION_ORIGIN }}/confirm?signature={{ CHALLENGE | ecdsa_sign: TOKEN, 'P-256' | url_encode }}",
                "response_matcher":[{"type":"StatusMatch","status":[200]}]}}
        ]})).unwrap();
        let mut globals = liquid::object!({
            "VALIDATION_FALLBACK_ID": "secondary",
            "VALIDATION_ORIGIN": accepted_origin,
            // Synthetic test scalar, with the final byte set to 1.
            "TOKEN": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=",
        });
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let result = execute_multi_step_revocation(
            &program,
            &mut globals,
            &Client::builder().no_proxy().build().unwrap(),
            &parser,
            Duration::from_secs(2),
            0,
        )
        .await
        .unwrap();
        server.abort();
        assert!(result.revoked);
    }

    #[tokio::test]
    async fn response_extractors_use_the_remaining_revocation_step_budget() {
        use axum::{Router, routing::get};

        let app = Router::new().route("/start", get(|| async { r#"{"id":"42"}"# }));
        let listener =
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let accepted_origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let work = "{% for i in (1..1700) %}{% assign ignored = 'a' | sha512 %}{% endfor %}";
        let program: HttpMultiStepRevocation = serde_json::from_value(serde_json::json!({"steps":[
            {"request":{"method":"GET","url":format!("{{{{ VALIDATION_ORIGIN }}}}/start{work}"),
                "headers":{"x-work":format!("proof{work}")}},
             "extract":{"ID":{"type":"JsonPath","path":format!("$.id{work}")}}},
            {"request":{"method":"DELETE","url":"{{ VALIDATION_ORIGIN }}/confirm/{{ ID }}",
                "response_matcher":[{"type":"StatusMatch","status":[200]}]}}
        ]}))
        .unwrap();
        let mut globals = liquid::object!({
            "VALIDATION_FALLBACK_ID": "secondary",
            "VALIDATION_ORIGIN": accepted_origin,
        });
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let error = execute_multi_step_revocation(
            &program,
            &mut globals,
            &Client::builder().no_proxy().build().unwrap(),
            &parser,
            Duration::from_secs(2),
            0,
        )
        .await
        .unwrap_err();
        server.abort();
        assert!(format!("{error:#}").contains("Failed to render extractor template"));
        assert!(!error.is::<RevocationSubmitted>());
    }
    // ---- extract_value_from_response: JsonPath ----

    #[test]
    fn jsonpath_simple_field() {
        let ext = ResponseExtractor::JsonPath { path: "$.name".into() };
        let body = r#"{"name":"alice"}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "alice");
    }

    #[test]
    fn jsonpath_nested_field() {
        let ext = ResponseExtractor::JsonPath { path: "$.data.user.id".into() };
        let body = r#"{"data":{"user":{"id":"u-123"}}}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "u-123");
    }

    #[test]
    fn jsonpath_numeric_value() {
        let ext = ResponseExtractor::JsonPath { path: "$.count".into() };
        let body = r#"{"count":42}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "42");
    }

    #[test]
    fn jsonpath_boolean_value() {
        let ext = ResponseExtractor::JsonPath { path: "$.active".into() };
        let body = r#"{"active":true}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "true");
    }

    #[test]
    fn jsonpath_array_index_zero() {
        let ext = ResponseExtractor::JsonPath { path: "$.items[0]".into() };
        let body = r#"{"items":["first","second","third"]}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "first");
    }

    #[test]
    fn jsonpath_array_index_nested_field() {
        let ext = ResponseExtractor::JsonPath { path: "$.items[0].token_id".into() };
        let body = r#"{"items":[{"token_id":"tok-abc"},{"token_id":"tok-def"}]}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "tok-abc");
    }

    #[test]
    fn jsonpath_array_second_element() {
        let ext = ResponseExtractor::JsonPath { path: "$.data[1].name".into() };
        let body = r#"{"data":[{"name":"a"},{"name":"b"}]}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "b");
    }

    #[test]
    fn jsonpath_root_array_index_field() {
        // Used by custom.jira.3 revocation: GET /rest/pat/latest/tokens
        // returns a JSON array at the document root, and the rule extracts
        // JIRA_TOKEN_ID with path "$[0].id".
        let ext = ResponseExtractor::JsonPath { path: "$[0].id".into() };
        let body = r#"[{"id":278,"name":"ITSYSENG-8330"}]"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "278");
    }

    #[test]
    fn jsonpath_root_array_index_scalar() {
        let ext = ResponseExtractor::JsonPath { path: "$[1]".into() };
        let body = r#"["a","b","c"]"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "b");
    }

    #[test]
    fn jsonpath_missing_top_level_field() {
        let ext = ResponseExtractor::JsonPath { path: "$.nonexistent".into() };
        let body = r#"{"name":"alice"}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        let err = result.unwrap_err();
        assert!(err.to_string().contains("not found"), "Expected 'not found', got: {}", err);
    }

    #[test]
    fn jsonpath_missing_nested_field() {
        let ext = ResponseExtractor::JsonPath { path: "$.data.missing.deep".into() };
        let body = r#"{"data":{"other":"value"}}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert!(result.is_err());
    }

    #[test]
    fn jsonpath_array_index_out_of_bounds() {
        let ext = ResponseExtractor::JsonPath { path: "$.items[5]".into() };
        let body = r#"{"items":["only","two"]}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        let err = result.unwrap_err();
        assert!(err.to_string().contains("not found"), "Expected 'not found', got: {}", err);
    }

    #[test]
    fn jsonpath_invalid_json_body() {
        let ext = ResponseExtractor::JsonPath { path: "$.field".into() };
        let body = "not json at all";
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("not valid JSON"),
            "Expected JSON parse error, got: {}",
            err
        );
    }

    #[test]
    fn jsonpath_object_value_returns_json_string() {
        let ext = ResponseExtractor::JsonPath { path: "$.nested".into() };
        let body = r#"{"nested":{"a":1,"b":2}}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        let val = result.unwrap();
        // When the value is not a string/number/bool, it should be serialized as JSON
        let parsed: serde_json::Value = serde_json::from_str(&val).unwrap();
        assert_eq!(parsed["a"], 1);
        assert_eq!(parsed["b"], 2);
    }

    // ---- extract_value_from_response: Regex ----

    #[test]
    fn regex_with_capture_group() {
        let ext = ResponseExtractor::Regex { pattern: r#"token_id":\s*"([^"]+)"#.into() };
        let body = r#"{"token_id": "abc-123-def"}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "abc-123-def");
    }

    #[test]
    fn regex_no_capture_group() {
        let ext = ResponseExtractor::Regex { pattern: r"token_id".into() };
        let body = r#"{"token_id": "abc"}"#;
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("No capture group"),
            "Expected 'No capture group', got: {}",
            err
        );
    }

    #[test]
    fn regex_pattern_does_not_match() {
        let ext = ResponseExtractor::Regex { pattern: r"xyz_(\d+)".into() };
        let body = "no match here";
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("did not match"),
            "Expected 'did not match', got: {}",
            err
        );
    }

    #[test]
    fn regex_invalid_pattern() {
        let ext = ResponseExtractor::Regex { pattern: r"[invalid".into() };
        let body = "anything";
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert!(result.is_err());
    }

    #[test]
    fn regex_multiple_capture_groups_uses_first() {
        let ext = ResponseExtractor::Regex { pattern: r"(\w+):(\w+)".into() };
        let body = "key:value";
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "key");
    }

    // ---- extract_value_from_response: Header ----

    #[test]
    fn header_extraction_found() {
        let ext = ResponseExtractor::Header { name: "x-request-id".into() };
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", HeaderValue::from_static("req-456"));
        let result = extract_value_from_response(&ext, "", &headers, &StatusCode::OK);
        assert_eq!(result.unwrap(), "req-456");
    }

    #[test]
    fn header_extraction_missing() {
        let ext = ResponseExtractor::Header { name: "x-missing".into() };
        let result = extract_value_from_response(&ext, "", &HeaderMap::new(), &StatusCode::OK);
        let err = result.unwrap_err();
        assert!(err.to_string().contains("not found"), "Expected 'not found', got: {}", err);
    }

    // ---- extract_value_from_response: Body ----

    #[test]
    fn body_extraction() {
        let ext = ResponseExtractor::Body;
        let body = "the full response body";
        let result = extract_value_from_response(&ext, body, &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "the full response body");
    }

    #[test]
    fn body_extraction_empty() {
        let ext = ResponseExtractor::Body;
        let result = extract_value_from_response(&ext, "", &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "");
    }

    // ---- extract_value_from_response: StatusCode ----

    #[test]
    fn status_code_extraction_200() {
        let ext = ResponseExtractor::StatusCode;
        let result = extract_value_from_response(&ext, "", &HeaderMap::new(), &StatusCode::OK);
        assert_eq!(result.unwrap(), "200");
    }

    #[test]
    fn status_code_extraction_404() {
        let ext = ResponseExtractor::StatusCode;
        let result =
            extract_value_from_response(&ext, "", &HeaderMap::new(), &StatusCode::NOT_FOUND);
        assert_eq!(result.unwrap(), "404");
    }

    #[test]
    fn status_code_extraction_201() {
        let ext = ResponseExtractor::StatusCode;
        let result = extract_value_from_response(&ext, "", &HeaderMap::new(), &StatusCode::CREATED);
        assert_eq!(result.unwrap(), "201");
    }

    // ---- extract_template_vars ----

    #[test]
    fn render_extractor_renders_liquid_in_regex() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let mut globals = Object::new();
        globals.insert(
            "TOKEN".into(),
            // kingfisher:ignore (test fixture, not a real token)
            Value::scalar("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".to_string()),
        );

        let extractor = ResponseExtractor::Regex {
            pattern: r#""key":"([^"]+)","token":"{{ TOKEN | prefix: 8 }}"#.to_string(),
        };

        let rendered =
            render_extractor(&extractor, &parser, &globals, &mut TemplateWorkBudget::default())
                .unwrap();
        match rendered {
            ResponseExtractor::Regex { pattern } => {
                assert_eq!(pattern, r#""key":"([^"]+)","token":"npm_rmll"#);
            }
            _ => panic!("Expected Regex variant"),
        }
    }

    #[test]
    fn render_extractor_regex_matches_correct_token_in_npm_response() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let mut globals = Object::new();
        let token = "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"; // kingfisher:ignore
        globals.insert("TOKEN".into(), Value::scalar(token.to_string()));

        // Match both ends exposed by npm's truncated token response.
        let extractor = ResponseExtractor::Regex {
            pattern:
                r#""key":"([^"]+)","token":"{{ TOKEN | prefix: 8 }}\.\.\.{{ TOKEN | suffix: 4 }}""#
                    .to_string(),
        };
        let rendered =
            render_extractor(&extractor, &parser, &globals, &mut TemplateWorkBudget::default())
                .unwrap();

        // Simulated npm API response with multiple tokens
        let body = r#"{"objects":[{"key":"e089a40c-800b-4ec0-95b1-c17a63305887","token":"npm_yJcQ...rEf1"},{"key":"43c14e2d-8b5d-4f8b-91cd-280a7afead0c","token":"npm_rmll...aQIU"},{"key":"1ced5278-29a9-4266-bf8e-03223bc9c30c","token":"npm_ahWC...2pw1"}]}"#;

        let result =
            extract_value_from_response(&rendered, body, &HeaderMap::new(), &StatusCode::OK)
                .unwrap();

        // Should extract the key for the token matching both ends, not merely the first prefix.
        assert_eq!(result, "43c14e2d-8b5d-4f8b-91cd-280a7afead0c");
    }

    #[test]
    fn render_extractor_leaves_non_template_patterns_unchanged() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let globals = Object::new();

        let extractor = ResponseExtractor::JsonPath { path: "$.objects[0].key".to_string() };
        let rendered =
            render_extractor(&extractor, &parser, &globals, &mut TemplateWorkBudget::default())
                .unwrap();
        match rendered {
            ResponseExtractor::JsonPath { path } => {
                assert_eq!(path, "$.objects[0].key");
            }
            _ => panic!("Expected JsonPath variant"),
        }
    }

    // ---- truncate_with_ellipsis ----

    #[test]
    fn truncate_with_ellipsis_no_truncation() {
        let input = "ok";
        let output = truncate_with_ellipsis(input, 500);
        assert_eq!(output, input);
    }

    #[test]
    fn truncate_with_ellipsis_handles_unicode() {
        let input = "é".repeat(501);
        let output = truncate_with_ellipsis(&input, 500);

        assert!(output.ends_with("..."));
        assert_eq!(output.chars().count(), 503);
        assert!(output.chars().take(500).all(|ch| ch == 'é'));
    }

    #[tokio::test]
    async fn debug_logs_omit_sensitive_revocation_response_bodies() {
        use std::sync::{Arc, Mutex, Once};

        use axum::{
            Router,
            http::{HeaderValue, header},
            routing::{delete, post},
        };

        static CAPTURE: Mutex<Option<Arc<Mutex<Vec<String>>>>> = Mutex::new(None);

        struct RevocationLogCapture;

        impl log::Log for RevocationLogCapture {
            fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
                metadata.target().starts_with("kingfisher_scanner::validation::revocation")
                    && CAPTURE.lock().unwrap().is_some()
            }
            fn log(&self, record: &log::Record<'_>) {
                if !record.target().starts_with("kingfisher_scanner::validation::revocation") {
                    return;
                }
                if let Some(buf) = CAPTURE.lock().unwrap().as_ref() {
                    buf.lock().unwrap().push(record.args().to_string());
                }
            }
            fn flush(&self) {}
        }

        static INIT: Once = Once::new();
        static LOGGER: RevocationLogCapture = RevocationLogCapture;
        INIT.call_once(|| {
            let _ = log::set_logger(&LOGGER);
            log::set_max_level(log::LevelFilter::Trace);
        });

        struct CaptureGuard;
        impl CaptureGuard {
            fn install(sink: Arc<Mutex<Vec<String>>>) -> Self {
                *CAPTURE.lock().unwrap() = Some(sink);
                Self
            }
        }
        impl Drop for CaptureGuard {
            fn drop(&mut self) {
                *CAPTURE.lock().unwrap() = None;
            }
        }

        const SINGLE_SECRET: &str = "SENSITIVE_SINGLE_STEP_TOKEN_98765";
        const STEP1_SECRET: &str = "SENSITIVE_STEP1_SECRET_54321";
        const STEP2_SECRET: &str = "SENSITIVE_STEP2_SECRET_11223";
        const TOKEN_PREFIX: &str = "tok_prefix_secret";

        let app = Router::new()
            .route(
                "/single",
                post(|| async {
                    (
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json; charset=utf-8"),
                        )],
                        format!(r#"{{"revoked":true,"replacement_token":"{SINGLE_SECRET}"}}"#),
                    )
                }),
            )
            .route(
                "/step1",
                post(|| async {
                    (
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json; charset=utf-8"),
                        )],
                        format!(
                            r#"{{"prefix":"tok_pref","id":"id-42","leaked":"{STEP1_SECRET}"}}"#
                        ),
                    )
                }),
            )
            .route(
                "/step2/id-42",
                delete(|| async {
                    (
                        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                        format!("revoked {STEP2_SECRET}"),
                    )
                }),
            );

        let listener =
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::builder().no_proxy().build().unwrap();
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();

        let single_revocation: HttpValidation = serde_json::from_value(serde_json::json!({
            "request": {
                "method": "POST",
                "url": format!("{origin}/single"),
                "response_matcher": [{"type": "StatusMatch", "status": [200]}]
            }
        }))
        .unwrap();

        let single_capture: Arc<Mutex<Vec<String>>> = Arc::default();
        let multi_capture: Arc<Mutex<Vec<String>>> = Arc::default();

        let single_result = {
            let _guard = CaptureGuard::install(single_capture.clone());
            execute_http_revocation(
                &single_revocation,
                &liquid::object!({"TOKEN": TOKEN_PREFIX}),
                &client,
                &parser,
                Duration::from_secs(2),
                0,
            )
            .await
            .unwrap()
        };
        assert!(single_result.revoked);
        assert!(single_result.message.contains(SINGLE_SECRET));
        let single_logs = single_capture.lock().unwrap().join("\n");
        assert!(
            !single_logs.contains(SINGLE_SECRET),
            "debug logs leaked response body: {single_logs}"
        );
        assert!(single_logs.contains("content_type=application/json"), "logs: {single_logs}");
        assert!(single_logs.contains("body_len="), "logs: {single_logs}");

        let multi_revocation: HttpMultiStepRevocation = serde_json::from_value(serde_json::json!({
            "steps": [
                {
                    "request": {"method": "POST", "url": format!("{origin}/step1")},
                    "extract": {
                        "TOKEN_ID": {
                            "type": "Regex",
                            "pattern": r#""prefix":"{{ TOKEN | prefix: 8 }}","id":"([^"]+)""#
                        }
                    }
                },
                {
                    "request": {
                        "method": "DELETE",
                        "url": format!("{origin}/step2/{{{{ TOKEN_ID }}}}"),
                        "response_matcher": [{"type": "StatusMatch", "status": [200]}]
                    }
                }
            ]
        }))
        .unwrap();

        let mut globals = liquid::object!({"TOKEN": TOKEN_PREFIX});
        let multi_result = {
            let _guard = CaptureGuard::install(multi_capture.clone());
            execute_multi_step_revocation(
                &multi_revocation,
                &mut globals,
                &client,
                &parser,
                Duration::from_secs(2),
                0,
            )
            .await
            .unwrap()
        };
        server.abort();
        assert!(multi_result.revoked);
        assert!(multi_result.message.contains(STEP2_SECRET));
        let multi_logs = multi_capture.lock().unwrap().join("\n");
        assert!(!multi_logs.contains(STEP1_SECRET), "debug logs leaked step 1 body: {multi_logs}");
        assert!(!multi_logs.contains(STEP2_SECRET), "debug logs leaked step 2 body: {multi_logs}");
        assert!(
            !multi_logs.contains("tok_pref"),
            "debug logs leaked rendered extractor: {multi_logs}"
        );
        assert!(multi_logs.contains("content_type=application/json"), "logs: {multi_logs}");
        assert!(multi_logs.contains("content_type=text/plain"), "logs: {multi_logs}");
        assert!(multi_logs.contains("body_len="), "logs: {multi_logs}");
    }
}

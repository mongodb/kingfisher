use super::http_client::{
    self, Client, HeaderMap, HeaderName, HeaderValue, Method, RequestBuilder, Response, Url, header,
};
use super::limits::ResourceTimeout;
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    str::FromStr,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Error, Result, anyhow, bail};
use aws_lc_rs::digest::{Context as DigestContext, SHA1_FOR_LEGACY_USE_ONLY};
use http::StatusCode;
use jiff::Timestamp;
use kingfisher_core::hex;
use kingfisher_core::xml::{XmlEvent, XmlReader};
use kingfisher_rules::liquid::{self, Object, model::Value};
use log::debug;
use parking_lot::{Condvar, Mutex};

/// Error returned by [`check_url_resolvable`] when an IP address fails the
/// SSRF safety check. Callers can downcast `Box<dyn Error>` to distinguish
/// SSRF blocks from other resolution failures.
#[derive(Debug)]
pub struct SsrfBlockedError(pub String);

impl std::fmt::Display for SsrfBlockedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SsrfBlockedError {}

/// Operator-facing text recorded on a finding when a validation target was
/// refused by the SSRF gate.
///
/// Deliberately constant: the connection outcome must not leak whether the
/// blocked host/port was open, closed, or filtered, otherwise the scan report
/// becomes an internal-network port-scanning oracle.
pub const SSRF_BLOCKED_MESSAGE: &str =
    "skipped non-public host (SSRF protection; use --allow-internal-ips to permit)";

use super::GLOBAL_USER_AGENT;
use kingfisher_rules::{ResponseMatcher, liquid_filters::TemplateWorkBudget};

/// Build a deterministic cache key from the immutable parts of an HTTP request.
pub fn generate_http_cache_key_parts(
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&str>,
) -> String {
    let method = method.to_uppercase();

    let mut hasher = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    hasher.update(method.as_bytes());
    hasher.update(b"\0");
    hasher.update(url.as_bytes());
    hasher.update(b"\0");

    for (k, v) in headers {
        hasher.update(k.as_bytes());
        hasher.update(b":");
        hasher.update(v.as_bytes());
        hasher.update(b"\0");
    }

    if let Some(b) = body {
        hasher.update(b"BODY\0");
        hasher.update(b.as_bytes());
        hasher.update(b"\0");
    }

    format!("HTTP:{}", hex::encode(hasher.finish().as_ref()))
}

/// Parse an HTTP method from a string.
pub fn parse_http_method(method_str: &str) -> Result<Method, String> {
    Method::from_str(method_str).map_err(|_| format!("Invalid HTTP method: {}", method_str))
}

fn format_rfc1123(now: Timestamp) -> String {
    kingfisher_core::time_fmt::format_http_gmt(now.as_second())
}

pub fn is_auto_provided_request_var(var: &str) -> bool {
    matches!(var, "REQUEST_RFC1123_DATE" | "REQUEST_UNIX_MILLIS")
}

/// Variables reserved for a successful HTTP validation endpoint snapshot.
pub fn is_validation_endpoint_var(var: &str) -> bool {
    matches!(
        var,
        "VALIDATION_ENDPOINT_INDEX"
            | "VALIDATION_FALLBACK_ID"
            | "VALIDATION_ENDPOINT_COUNT"
            | "VALIDATION_URL"
            | "VALIDATION_ORIGIN"
    )
}

/// Clone `globals` and add stable request-scoped values for templated request rendering.
///
/// These values are computed once so the same generated timestamp can be reused across the URL,
/// headers, body, and multipart parts of a single request.
pub fn with_request_template_globals(globals: &Object) -> Object {
    let mut out = globals.clone();
    let now = Timestamp::now();

    if !out.contains_key("REQUEST_RFC1123_DATE") {
        out.insert("REQUEST_RFC1123_DATE".into(), Value::scalar(format_rfc1123(now)));
    }
    if !out.contains_key("REQUEST_UNIX_MILLIS") {
        out.insert("REQUEST_UNIX_MILLIS".into(), Value::scalar(now.as_millisecond().to_string()));
    }

    out
}

/// Clone `globals` and add stable placeholder values for request-scoped template vars that
/// would otherwise make HTTP validation cache keys vary per execution.
pub fn with_cache_key_template_globals(globals: &Object) -> Object {
    let mut out = globals.clone();

    if !out.contains_key("REQUEST_RFC1123_DATE") {
        out.insert("REQUEST_RFC1123_DATE".into(), Value::scalar("REQUEST_RFC1123_DATE"));
    }
    if !out.contains_key("REQUEST_UNIX_MILLIS") {
        out.insert("REQUEST_UNIX_MILLIS".into(), Value::scalar("REQUEST_UNIX_MILLIS"));
    }

    out
}

/// Build an HTTP [`RequestBuilder`] using the provided parameters.
#[allow(clippy::too_many_arguments)]
pub fn build_request_builder(
    client: &Client,
    method_str: &str,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: &Option<String>,
    timeout: Duration,
    parser: &liquid::Parser,
    globals: &liquid::Object,
) -> Result<RequestBuilder, String> {
    build_request_builder_with_budget(
        client,
        method_str,
        url,
        headers,
        body,
        timeout,
        parser,
        globals,
        &mut TemplateWorkBudget::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_request_builder_with_budget(
    client: &Client,
    method_str: &str,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: &Option<String>,
    timeout: Duration,
    parser: &liquid::Parser,
    globals: &liquid::Object,
    budget: &mut TemplateWorkBudget,
) -> Result<RequestBuilder, String> {
    let method = parse_http_method(method_str).map_err(|err_msg| {
        debug!("{}", err_msg);
        err_msg
    })?;
    let mut request_builder = client.request(method, url.clone()).resource_timeout(timeout);
    let custom_headers = process_headers_with_budget(headers, parser, globals, budget)
        .map_err(|e| format!("Error processing headers: {}", e))?;

    let user_agent = GLOBAL_USER_AGENT.as_str();
    let standard_headers = [
        (header::USER_AGENT, user_agent),
        (
            header::ACCEPT,
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        ),
        (header::ACCEPT_LANGUAGE, "en-US,en;q=0.5"),
        (header::ACCEPT_ENCODING, "gzip, deflate"),
        (header::CONNECTION, "keep-alive"),
    ];
    let mut combined_headers = HeaderMap::new();
    for (name, value) in &standard_headers {
        if let Ok(hv) = HeaderValue::from_str(value) {
            combined_headers.insert(name.clone(), hv);
        }
    }
    for (name, value) in custom_headers.iter() {
        combined_headers.insert(name.clone(), value.clone());
    }
    request_builder = request_builder.headers(combined_headers);

    if let Some(body_template) = body {
        let template = parser.parse(body_template).map_err(|error| {
            // The returned error can reach reports, so it never quotes template literals.
            // Parse errors contain only rule source (no runtime inputs), so log them for rule
            // authors, except where the source may embed key material for crypto filters.
            if !kingfisher_rules::liquid_filters::template_uses_crypto_filters(body_template) {
                debug!("Error parsing body template: {error}");
            }
            "Error parsing body template".to_string()
        })?;
        let rendered_body = budget
            .render(&template, globals)
            // Liquid's outer FilterChain can attach secret inputs even to sanitized filter errors.
            .map_err(|_| "Error rendering body template".to_string())?;
        request_builder = request_builder.body(rendered_body);
    }

    Ok(request_builder)
}

/// Process headers from a BTreeMap, rendering any Liquid templates.
///
/// For backward compatibility, invalid templates/fields are omitted, not fatal. Headers that
/// apply a newly added cryptographic filter instead fail closed at every stage: parsing,
/// rendering, and HTTP field conversion. Sending without authentication could make a live
/// credential look revoked. Legacy hashing/HMAC filters retain the omission behavior.
/// Logs name the (rule-defined) header key but never its template, value, or the URL.
pub fn process_headers(
    headers: &BTreeMap<String, String>,
    parser: &liquid::Parser,
    globals: &Object,
    _url: &Url,
) -> Result<HeaderMap> {
    process_headers_with_budget(headers, parser, globals, &mut TemplateWorkBudget::default())
}

fn process_headers_with_budget(
    headers: &BTreeMap<String, String>,
    parser: &liquid::Parser,
    globals: &Object,
    budget: &mut TemplateWorkBudget,
) -> Result<HeaderMap> {
    let mut headers_map = HeaderMap::new();
    for (key, value) in headers {
        let uses_crypto = kingfisher_rules::liquid_filters::template_uses_crypto_filters(value);
        let template = match parser.parse(value) {
            Ok(t) => t,
            Err(error) => {
                if uses_crypto {
                    bail!("Failed to parse cryptographic header '{key}'");
                }
                // Parse errors quote only rule source, never runtime inputs.
                debug!("Error parsing template for header '{key}': {error}");
                continue;
            }
        };

        let header_value = match budget.render(&template, globals) {
            Ok(s) => s,
            Err(_) => {
                // Liquid adds runtime inputs outside a filter's own sanitized error.
                if uses_crypto {
                    bail!("Failed to render cryptographic header '{key}'");
                }
                debug!("Failed to render template for header '{key}'");
                continue;
            }
        };

        let cleaned_key = key.trim().replace(&['\n', '\r'][..], "");
        let cleaned_value = header_value.trim().replace(&['\n', '\r'][..], "");
        let name = match HeaderName::from_str(&cleaned_key) {
            Ok(n) => n,
            Err(_) => {
                if uses_crypto {
                    bail!("Invalid name for cryptographic header '{key}'");
                }
                debug!("Invalid header name '{cleaned_key}'");
                continue;
            }
        };
        let value = match HeaderValue::from_str(&cleaned_value) {
            Ok(v) => v,
            Err(_) => {
                if uses_crypto {
                    bail!("Invalid value for cryptographic header '{key}'");
                }
                debug!("Invalid rendered value for header '{key}'");
                continue;
            }
        };
        headers_map.insert(name, value);
    }
    Ok(headers_map)
}

/// Returns `true` when an [`http_client::Error`] is permanently non-retryable (SSRF
/// block, permanent DNS NXDOMAIN/EAI_NONAME, or TLS/certificate failure).
pub(crate) fn is_non_retryable_http_error(req_err: &http_client::Error) -> bool {
    if req_err.is_builder()
        || error_contains_ssrf_block(req_err)
        || super::host_scheduler::is_tls_error(req_err)
    {
        return true;
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(req_err);
    while let Some(e) = current {
        if e.is::<PermanentDnsError>() || e.is::<SsrfBlockedError>() {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && (inner.is::<PermanentDnsError>() || inner.is::<SsrfBlockedError>())
        {
            return true;
        }
        current = e.source();
    }
    false
}

/// Returns `true` when an error is permanently non-retryable (SSRF block,
/// permanent DNS NXDOMAIN/EAI_NONAME, TLS/certificate failure, or a tripped
/// dead-host circuit breaker).
pub(crate) fn is_non_retryable_request_error(err: &Error) -> bool {
    if let Some(req_err) = err.downcast_ref::<http_client::Error>()
        && is_non_retryable_http_error(req_err)
    {
        return true;
    }
    for cause in err.chain() {
        if cause.is::<SsrfBlockedError>() || cause.is::<PermanentDnsError>() {
            return true;
        }
    }
    false
}

fn should_retry_http_result(res: &Result<Response, Error>, _attempt: usize) -> bool {
    match res {
        Ok(resp)
            if matches!(
                resp.status(),
                StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
                    // Common when validation concurrency hits per-service limits.
                    | StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::REQUEST_TIMEOUT
            ) =>
        {
            true
        }
        Err(err) => !is_non_retryable_request_error(err),
        _ => false,
    }
}

pub async fn retry_multipart_request<F, Fut>(
    mut build_request: F,
    max_retries: usize,
    backoff_min: Duration,
    backoff_max: Duration,
) -> Result<Response, Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = RequestBuilder>,
{
    let mut retries = 0;
    while retries <= max_retries {
        let rb = build_request().await;
        let result =
            http_client::spawn_blocking_future(move || rb.send().map_err(Error::from)).await;
        if !should_retry_http_result(&result, retries) {
            return result;
        }
        retries += 1;
        if retries > max_retries {
            // Keep the transport error chain for safe operational classification.
            // Formatting it into a new error discarded DNS/TLS/timeout identity.
            if let Err(error) = result {
                return Err(error.context("Max retries reached"));
            }
            break;
        }
        let backoff =
            backoff_min.saturating_mul(2u32.saturating_pow(retries as u32)).min(backoff_max);
        http_client::spawn_blocking_future(move || std::thread::sleep(backoff)).await;
    }
    Err(anyhow!("Max retries reached"))
}

/// Synchronous counterpart to [`retry_multipart_request`].
#[doc(hidden)]
pub fn retry_multipart_request_sync<F>(
    mut build_request: F,
    max_retries: usize,
    backoff_min: Duration,
    backoff_max: Duration,
) -> Result<Response, Error>
where
    F: FnMut() -> RequestBuilder,
{
    let mut retries = 0;
    while retries <= max_retries {
        let rb = build_request();
        let result = rb.send().map_err(Error::from);
        if !should_retry_http_result(&result, retries) {
            return result;
        }
        retries += 1;
        if retries > max_retries {
            if let Err(error) = result {
                return Err(error.context("Max retries reached"));
            }
            break;
        }
        let backoff =
            backoff_min.saturating_mul(2u32.saturating_pow(retries as u32)).min(backoff_max);
        std::thread::sleep(backoff);
    }
    Err(anyhow!("Max retries reached"))
}

pub async fn retry_request(
    request_builder: RequestBuilder,
    max_retries: u32,
    backoff_min: Duration,
    backoff_max: Duration,
) -> Result<Response, Error> {
    http_client::spawn_blocking_future(move || {
        retry_request_with_scheduler_sync(
            request_builder,
            max_retries,
            backoff_min,
            backoff_max,
            None,
            None,
        )
    })
    .await
}

pub fn retry_request_sync(
    request_builder: RequestBuilder,
    max_retries: u32,
    backoff_min: Duration,
    backoff_max: Duration,
) -> Result<Response, Error> {
    retry_request_with_scheduler_sync(
        request_builder,
        max_retries,
        backoff_min,
        backoff_max,
        None,
        None,
    )
}

pub(crate) fn retry_request_with_scheduler_sync(
    request_builder: RequestBuilder,
    max_retries: u32,
    backoff_min: Duration,
    backoff_max: Duration,
    scheduler: Option<&super::host_scheduler::HostScheduler>,
    target_url: Option<&Url>,
) -> Result<Response, Error> {
    // Builder errors are deferred until build. Resolve them before reserving a
    // host permit or cloning the request for a retry.
    let (client, request) = request_builder.build_split();
    let request = request?;
    for attempt in 0..=max_retries as usize {
        let host_permit = match (scheduler, target_url) {
            (Some(scheduler), Some(url)) => match scheduler.acquire_if_healthy(url) {
                Ok(permit) => permit,
                Err(err) => return Err(anyhow!("Validation skipped: {}", err.skip_reason())),
            },
            _ => None,
        };
        let res = client.execute(request.clone());
        drop(host_permit);
        match res {
            Ok(resp) => {
                if let (Some(scheduler), Some(url)) = (scheduler, target_url) {
                    scheduler.record_success(url);
                }
                let ok_res = Ok(resp);
                if attempt == max_retries as usize || !should_retry_http_result(&ok_res, attempt) {
                    return ok_res;
                }
            }
            Err(err) => {
                let tripped = if let (Some(scheduler), Some(url)) = (scheduler, target_url) {
                    scheduler.record_http_error(url, &err);
                    !scheduler.check_host(url)
                } else {
                    false
                };
                let wrapped = Err(Error::from(err));
                if tripped
                    || attempt == max_retries as usize
                    || !should_retry_http_result(&wrapped, attempt)
                {
                    return wrapped;
                }
            }
        }
        let min_ms = backoff_min.as_millis() as u64;
        let max_ms = backoff_max.as_millis() as u64;
        let exp = 2u64.saturating_pow(attempt as u32);
        let max_delay = min_ms.saturating_mul(exp).min(max_ms).max(min_ms);
        let jitter = super::crypto_hash::random_range_u64(min_ms, max_delay);
        std::thread::sleep(Duration::from_millis(jitter));
    }
    Err(anyhow!("Max retries reached"))
}

/// Return `true` when the body is very likely HTML.
fn body_looks_like_html(body: &str, headers: &HeaderMap) -> bool {
    let header_says_html = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            let ct = ct.to_ascii_lowercase();
            ct.contains("text/html") || ct.contains("application/xhtml")
        })
        .unwrap_or(false);

    let mut end = 1024.min(body.len());
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    let probe = &body[..end];
    let trimmed = probe.trim_start_matches(|c: char| c.is_whitespace());
    let probe = trimmed.to_ascii_lowercase();
    let body_looks_htmlish = probe.starts_with('<') && probe.contains("<html");

    header_says_html && body_looks_htmlish
}

/// Validate the response by checking word and status matchers.
pub fn validate_response(
    matchers: &[ResponseMatcher],
    body: &str,
    status: &StatusCode,
    headers: &HeaderMap,
    html_allowed: bool,
) -> bool {
    let word_ok = matchers
        .iter()
        .filter_map(|m| {
            if let ResponseMatcher::WordMatch { words, match_all_words, negative, .. } = m {
                let raw = if *match_all_words {
                    words.iter().all(|w| body.contains(w))
                } else {
                    words.iter().any(|w| body.contains(w))
                };
                Some(if *negative { !raw } else { raw })
            } else {
                None
            }
        })
        .all(|b| b);

    let status_code = status.as_u16();
    let status_ok = matchers
        .iter()
        .filter_map(|m| {
            if let ResponseMatcher::StatusMatch {
                status: expected,
                match_all_status,
                negative,
                ..
            } = m
            {
                let raw = if *match_all_status {
                    expected.iter().all(|&s| s == status_code)
                } else {
                    expected.contains(&status_code)
                };
                Some(if *negative { !raw } else { raw })
            } else {
                None
            }
        })
        .all(|b| b);

    let header_ok = matchers
        .iter()
        .filter_map(|m| {
            if let ResponseMatcher::HeaderMatch { header, expected, match_all_values, .. } = m {
                let val = headers
                    .get(header)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                Some(if *match_all_values {
                    expected.iter().all(|e| val.contains(&e.to_ascii_lowercase()))
                } else {
                    expected.iter().any(|e| val.contains(&e.to_ascii_lowercase()))
                })
            } else {
                None
            }
        })
        .all(|b| b);

    let json_ok = matchers
        .iter()
        .filter_map(|m| {
            if matches!(m, ResponseMatcher::JsonValid { .. }) {
                Some(serde_json::from_slice::<serde::de::IgnoredAny>(body.as_bytes()).is_ok())
            } else {
                None
            }
        })
        .all(|b| b);

    let xml_ok = matchers
        .iter()
        .filter_map(|m| {
            if matches!(m, ResponseMatcher::XmlValid { .. }) {
                Some(is_valid_xml(body))
            } else {
                None
            }
        })
        .all(|b| b);

    let html_detected = body_looks_like_html(body, headers);
    let html_ok = html_allowed || !html_detected;

    word_ok && status_ok && header_ok && json_ok && xml_ok && html_ok
}

fn is_valid_xml(body: &str) -> bool {
    let body = body.strip_prefix('\u{feff}').unwrap_or(body);
    let mut reader = XmlReader::new(body);
    let mut depth = 0usize;
    let mut root_count = 0usize;
    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) => {
                if e.validate_attributes().is_err() {
                    return false;
                }
                if depth == 0 {
                    root_count += 1;
                    if root_count > 1 {
                        return false;
                    }
                }
                depth += 1;
            }
            Ok(XmlEvent::Empty(e)) => {
                if e.validate_attributes().is_err() {
                    return false;
                }
                if depth == 0 {
                    root_count += 1;
                    if root_count > 1 {
                        return false;
                    }
                }
            }
            Ok(XmlEvent::End(_)) => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            Ok(XmlEvent::Text(text)) => {
                if depth == 0 && !text.trim().is_empty() {
                    return false;
                }
            }
            Ok(XmlEvent::CData(_)) => {
                if depth == 0 {
                    return false;
                }
            }
            Ok(XmlEvent::Eof) => break,
            Err(_) => return false,
        }
    }
    depth == 0 && root_count == 1
}

/// Returns `true` if the IP address is safe for outbound validation requests
/// (i.e., it is a publicly routable address, not internal/reserved).
///
/// Blocks common IANA special-purpose ranges from RFC 6890 and RFC 8190.
pub fn is_ssrf_safe_ip(ip: &IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // 0.0.0.0/8 — "This host on this network" (RFC 1122); not routable
            if octets[0] == 0 {
                return false;
            }
            // Private ranges (RFC 1918)
            if octets[0] == 10 {
                return false;
            }
            if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                return false;
            }
            if octets[0] == 192 && octets[1] == 168 {
                return false;
            }
            // Link-local (169.254.0.0/16) — includes AWS metadata 169.254.169.254
            if octets[0] == 169 && octets[1] == 254 {
                return false;
            }
            // CGNAT / Shared Address Space (100.64.0.0/10)
            if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                return false;
            }
            // IANA Special Purpose (192.0.0.0/24, RFC 6890)
            if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
                return false;
            }
            // Documentation ranges (RFC 5737)
            if octets[0] == 192 && octets[1] == 0 && octets[2] == 2 {
                return false;
            }
            // 6to4 relay anycast (192.88.99.0/24, RFC 7526 — deprecated)
            if octets[0] == 192 && octets[1] == 88 && octets[2] == 99 {
                return false;
            }
            if octets[0] == 198 && octets[1] == 51 && octets[2] == 100 {
                return false;
            }
            if octets[0] == 203 && octets[1] == 0 && octets[2] == 113 {
                return false;
            }
            // Benchmarking (198.18.0.0/15)
            if octets[0] == 198 && (18..=19).contains(&octets[1]) {
                return false;
            }
            // Reserved for future use (240.0.0.0/4) — not routable
            if octets[0] >= 240 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            // IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) — apply IPv4 checks
            // to prevent bypassing via e.g. ::ffff:127.0.0.1 or ::ffff:10.0.0.1
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ssrf_safe_ip(&IpAddr::V4(mapped));
            }
            let segments = v6.segments();
            // IPv4-compatible IPv6 addresses (::/96, e.g., ::127.0.0.1) are
            // deprecated (RFC 4291 §2.5.5.1) and can bypass IPv4-only checks.
            // Reject the entire ::/96 range.
            if segments[..6].iter().all(|&s| s == 0) {
                return false;
            }
            // IPv4-translated IPv6 addresses (::ffff:0:a.b.c.d, RFC 2765)
            if segments[..4].iter().all(|&s| s == 0) && segments[4] == 0xffff && segments[5] == 0 {
                let embedded = std::net::Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                );
                return is_ssrf_safe_ip(&IpAddr::V4(embedded));
            }
            // NAT64 well-known prefix (64:ff9b::/96, RFC 6052)
            if segments[0] == 0x0064
                && segments[1] == 0xff9b
                && segments[2..6].iter().all(|&s| s == 0)
            {
                let embedded = std::net::Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                );
                return is_ssrf_safe_ip(&IpAddr::V4(embedded));
            }
            // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215)
            if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
                return false;
            }
            // Discard-only address block (100::/64, RFC 6666)
            if segments[0] == 0x0100 && segments[1..4].iter().all(|&s| s == 0) {
                return false;
            }
            // 6to4 addresses (2002::/16, RFC 3056) embed an IPv4 address in bits 16..48
            if segments[0] == 0x2002 {
                let embedded = std::net::Ipv4Addr::new(
                    (segments[1] >> 8) as u8,
                    segments[1] as u8,
                    (segments[2] >> 8) as u8,
                    segments[2] as u8,
                );
                return is_ssrf_safe_ip(&IpAddr::V4(embedded));
            }
            // Unique local (fc00::/7)
            if segments[0] & 0xfe00 == 0xfc00 {
                return false;
            }
            // Link-local (fe80::/10)
            if segments[0] & 0xffc0 == 0xfe80 {
                return false;
            }
            // Site-local (fec0::/10) — deprecated (RFC 3879) but still non-routable
            if segments[0] & 0xffc0 == 0xfec0 {
                return false;
            }
            // Benchmarking (2001:2::/48, RFC 5180)
            if segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0 {
                return false;
            }
            // Documentation (2001:db8::/32)
            if segments[0] == 0x2001 && segments[1] == 0x0db8 {
                return false;
            }
            true
        }
    }
}

/// Returns `true` if `error` or any error in its `.source()` chain is an
/// [`SsrfBlockedError`].
///
/// This lets HTTP callers distinguish a connect-time refusal by
/// [`SsrfSafeResolver`] from ordinary network or DNS failures.
pub fn error_contains_ssrf_block(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if err.is::<SsrfBlockedError>() {
            return true;
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && error_contains_ssrf_block(inner)
        {
            return true;
        }
        current = err.source();
    }
    false
}

/// [`http_client::DnsResolver`] implementation that validates every resolved IP
/// address against [`is_ssrf_safe_ip`] at connection time.
///
/// Attaching this resolver to an [`http_client::Client`] eliminates the
/// DNS-rebinding TOCTOU window between preflight [`check_url_resolvable`] and
/// the actual socket dial.
#[derive(Debug, Clone, Copy)]
pub struct SsrfSafeResolver {
    allow_internal_ips: bool,
}

impl SsrfSafeResolver {
    pub const fn new(allow_internal_ips: bool) -> Self {
        Self { allow_internal_ips }
    }
}

impl http_client::DnsResolver for SsrfSafeResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
        resolve_host_addresses_sync(host, port, self.allow_internal_ips)
    }
}

/// Synchronously check if a URL can be resolved via DNS, with SSRF protection
/// against internal/private IP addresses.
pub fn check_url_resolvable_sync(
    url: &Url,
    allow_internal_ips: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let host = url.host_str().ok_or("No host in URL")?;
    let port = url.port().unwrap_or(if url.scheme() == "https" { 443 } else { 80 });
    check_host_resolvable_sync(host, port, allow_internal_ips)
}

/// Check if a URL can be resolved via DNS, with SSRF protection against
/// internal/private IP addresses.
///
/// Callers making HTTP requests should also attach [`SsrfSafeResolver`] to their
/// [`http_client::Client`] so resolved IP addresses are validated again at
/// connection time (closing the DNS-rebinding TOCTOU window) and disable
/// automatic redirects.
pub async fn check_url_resolvable(
    url: &Url,
    allow_internal_ips: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let url = url.clone();
    http_client::spawn_blocking_future(move || check_url_resolvable_sync(&url, allow_internal_ips))
        .await
        .map_err(|err| err as Box<dyn std::error::Error>)
}

/// Synchronously apply the same SSRF gate as [`check_url_resolvable_sync`] to a
/// bare `host` / `port` pair.
pub fn check_host_resolvable_sync(
    host: &str,
    port: u16,
    allow_internal_ips: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    resolve_host_addresses_sync(host, port, allow_internal_ips).map(|_| ())
}

/// Apply the same SSRF gate as [`check_url_resolvable`] to a bare `host` /
/// `port` pair.
///
/// This exists for non-HTTP validators (MongoDB, MySQL, Postgres, JDBC, …)
/// whose connection targets are not expressible as an [`Url`] — for example
/// comma-separated MongoDB seed lists or multi-host Postgres configs. Callers
/// must invoke this for **every** host they are about to dial, because a single
/// unchecked host is enough to turn the scanner into an SSRF primitive.
pub async fn check_host_resolvable(
    host: &str,
    port: u16,
    allow_internal_ips: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let host = host.to_owned();
    http_client::spawn_blocking_future(move || {
        resolve_host_addresses_sync(&host, port, allow_internal_ips).map(|_| ())
    })
    .await
    .map_err(|err| err as Box<dyn std::error::Error>)
}

const DNS_POSITIVE_TTL: Duration = Duration::from_secs(30);
const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(10);
const MAX_DNS_CACHE_ENTRIES: usize = 2048;

/// Error returned when DNS resolution definitively fails (e.g. NXDOMAIN or empty
/// answer) rather than encountering a transient resolver error.
#[derive(Debug, Clone)]
pub(crate) struct PermanentDnsError(pub(crate) String);

impl std::fmt::Display for PermanentDnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PermanentDnsError {}

fn is_transient_dns_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(11002)) {
        // Winsock WSATRY_AGAIN (non-authoritative host not found / temporary DNS error).
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("try again")
        || msg.contains("temporary failure")
        || msg.contains("temporary error")
        || msg.contains("temporarily unavailable")
        || msg.contains("timed out")
        || msg.contains("timeout")
        || msg.contains("eai_again")
        || msg.contains("servfail")
        || msg.contains("server failure")
        || msg.contains("refused")
}

#[derive(Clone)]
enum DnsCacheValue {
    Addresses(Arc<[IpAddr]>),
    PermanentNegative(String),
}

#[derive(Clone)]
struct DnsCacheEntry {
    value: DnsCacheValue,
    expires_at: Instant,
}

struct DnsInFlight {
    done: Mutex<bool>,
    condvar: Condvar,
}

static DNS_CACHE: OnceLock<Mutex<HashMap<String, DnsCacheEntry>>> = OnceLock::new();
static DNS_IN_FLIGHT: OnceLock<Mutex<HashMap<String, Arc<DnsInFlight>>>> = OnceLock::new();

fn dns_cache() -> &'static Mutex<HashMap<String, DnsCacheEntry>> {
    DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dns_in_flight() -> &'static Mutex<HashMap<String, Arc<DnsInFlight>>> {
    DNS_IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Clear the short-TTL DNS resolution cache at scan boundaries.
#[cfg(any(test, feature = "__cli-internals"))]
pub(crate) fn clear_dns_cache() {
    if let Some(cache) = DNS_CACHE.get() {
        let mut map = cache.lock();
        map.clear();
        map.shrink_to_fit();
    }
}

fn dns_cache_get(key: &str, now: Instant) -> Option<DnsCacheValue> {
    let mut cache = dns_cache().lock();
    match cache.get(key) {
        Some(entry) if now < entry.expires_at => Some(entry.value.clone()),
        Some(_) => {
            cache.remove(key);
            None
        }
        None => None,
    }
}

fn dns_cache_insert(key: String, value: DnsCacheValue, ttl: Duration) {
    let now = Instant::now();
    let mut cache = dns_cache().lock();
    if cache.len() >= MAX_DNS_CACHE_ENTRIES && !cache.contains_key(&key) {
        cache.retain(|_, entry| now < entry.expires_at);
        if cache.len() >= MAX_DNS_CACHE_ENTRIES {
            // Drop oldest entry when saturated with active entries.
            if let Some(oldest) =
                cache.iter().min_by_key(|(_, entry)| entry.expires_at).map(|(k, _)| k.clone())
            {
                cache.remove(&oldest);
            }
        }
    }
    cache.insert(key, DnsCacheEntry { value, expires_at: now + ttl });
}

struct DnsInFlightGuard {
    key: String,
    state: Arc<DnsInFlight>,
}

impl Drop for DnsInFlightGuard {
    fn drop(&mut self) {
        let mut inflight = dns_in_flight().lock();
        if inflight.get(&self.key).is_some_and(|existing| Arc::ptr_eq(existing, &self.state)) {
            inflight.remove(&self.key);
        }
        drop(inflight);
        let mut done = self.state.done.lock();
        *done = true;
        self.state.condvar.notify_all();
    }
}

fn finish_dns_result(
    value: DnsCacheValue,
    host: &str,
    port: u16,
    allow_internal_ips: bool,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    match value {
        DnsCacheValue::Addresses(ips) => {
            if ips.is_empty() {
                return Err("Failed to resolve URL".into());
            }
            for ip in ips.iter() {
                if !allow_internal_ips && !is_ssrf_safe_ip(ip) {
                    return Err(SsrfBlockedError(format!(
                        "SSRF protection: resolved IP {} for host '{}' is not a public address. \
                         Use --allow-internal-ips to permit internal addresses.",
                        ip, host
                    ))
                    .into());
                }
            }
            Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
        }
        DnsCacheValue::PermanentNegative(err) => Err(Box::new(PermanentDnsError(err))),
    }
}

/// Synchronously resolve once and retain the SSRF-approved addresses for callers
/// that can pin connections.
pub(crate) fn resolve_host_addresses_sync(
    host: &str,
    port: u16,
    allow_internal_ips: bool,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    // Tolerate bracketed IPv6 literals (`[::1]`) and a stray trailing dot on
    // fully-qualified names (`example.com.`).
    let host = host.trim();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);

    if host.is_empty() {
        return Err("No host to resolve".into());
    }

    // If the host is already an IP literal, check it directly without DNS.
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !allow_internal_ips && !is_ssrf_safe_ip(&ip) {
            return Err(SsrfBlockedError(format!(
                "SSRF protection: resolved IP {} for host '{}' is not a public address. \
                 Use --allow-internal-ips to permit internal addresses.",
                ip, host
            ))
            .into());
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    // Hostname — check short-TTL cache, coalescing concurrent lookups per hostname.
    // SSRF validation is always applied against the caller's policy on every read.
    let cache_key = host.to_ascii_lowercase();
    loop {
        let now = Instant::now();
        if let Some(hit) = dns_cache_get(&cache_key, now) {
            return finish_dns_result(hit, host, port, allow_internal_ips);
        }

        enum Role {
            Owner(DnsInFlightGuard),
            Waiter(Arc<DnsInFlight>),
            Hit(DnsCacheValue),
        }

        let role = {
            let mut inflight = dns_in_flight().lock();
            if let Some(hit) = dns_cache_get(&cache_key, Instant::now()) {
                Role::Hit(hit)
            } else if let Some(existing) = inflight.get(&cache_key) {
                Role::Waiter(Arc::clone(existing))
            } else {
                let state =
                    Arc::new(DnsInFlight { done: Mutex::new(false), condvar: Condvar::new() });
                inflight.insert(cache_key.clone(), Arc::clone(&state));
                Role::Owner(DnsInFlightGuard { key: cache_key.clone(), state })
            }
        };

        match role {
            Role::Hit(hit) => return finish_dns_result(hit, host, port, allow_internal_ips),
            Role::Waiter(existing) => {
                let mut done = existing.done.lock();
                while !*done {
                    existing.condvar.wait(&mut done);
                }
            }
            Role::Owner(guard) => {
                let lookup_res = (host, port).to_socket_addrs();
                let value = match lookup_res {
                    Ok(addrs) => {
                        let mut ips = Vec::new();
                        for socket_addr in addrs {
                            let ip = socket_addr.ip();
                            if !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        }
                        if ips.is_empty() {
                            let val = DnsCacheValue::PermanentNegative(
                                "Failed to resolve URL".to_string(),
                            );
                            dns_cache_insert(cache_key, val.clone(), DNS_NEGATIVE_TTL);
                            val
                        } else {
                            let val = DnsCacheValue::Addresses(ips.into());
                            dns_cache_insert(cache_key, val.clone(), DNS_POSITIVE_TTL);
                            val
                        }
                    }
                    Err(err) => {
                        if is_transient_dns_error(&err) {
                            drop(guard);
                            return Err(err.into());
                        }
                        let val = DnsCacheValue::PermanentNegative(err.to_string());
                        dns_cache_insert(cache_key, val.clone(), DNS_NEGATIVE_TTL);
                        val
                    }
                };
                drop(guard);
                return finish_dns_result(value, host, port, allow_internal_ips);
            }
        }
    }
}

/// Resolve once and retain the SSRF-approved addresses for callers that can pin connections.
#[cfg(test)]
pub(crate) async fn resolve_host_addresses(
    host: &str,
    port: u16,
    allow_internal_ips: bool,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    let host = host.to_owned();
    http_client::spawn_blocking_future(move || {
        resolve_host_addresses_sync(&host, port, allow_internal_ips)
    })
    .await
}

/// Backwards-compatible wrapper: checks URL resolvability with SSRF protection
/// enabled (i.e., `allow_internal_ips = false`).
#[deprecated(since = "0.1.0", note = "use check_url_resolvable(url, allow_internal_ips) instead")]
pub async fn check_url_resolvable_safe(url: &Url) -> Result<(), Box<dyn std::error::Error>> {
    check_url_resolvable(url, false).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use kingfisher_rules::liquid::ValueView;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn crypto_body_errors_do_not_expose_liquid_input_or_source() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let client = Client::new();
        let globals = liquid::object!({"TOKEN": "SENSITIVE-KEY-MATERIAL"});
        for body in [
            "{{ TOKEN | ec_public_key: 'P-256' }}",
            "{{ 'SENSITIVE-KEY-MATERIAL' | ec_public_key: 'P-256' }}",
            "{{ 'SENSITIVE-KEY-MATERIAL' | unknown_crypto_filter }}",
        ] {
            let error = build_request_builder(
                &client,
                "POST",
                &Url::parse("https://crypto.example.invalid").unwrap(),
                &BTreeMap::new(),
                &Some(body.into()),
                Duration::from_secs(1),
                &parser,
                &globals,
            )
            .unwrap_err();
            assert!(!error.contains("SENSITIVE-KEY-MATERIAL"));
            assert!(
                error == "Error rendering body template" || error == "Error parsing body template"
            );
        }
    }

    #[test]
    fn crypto_header_errors_fail_the_request_while_legacy_headers_are_omitted() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let client = Client::new();
        let globals = liquid::object!({"TOKEN": "SENSITIVE-KEY-MATERIAL", "OTHER": "x"});
        let build = |value: &str| {
            let headers = BTreeMap::from([
                ("Authorization".into(), value.into()),
                ("Content-Type".into(), "application/json".into()),
            ]);
            // Build only: no request is sent by this test.
            build_request_builder(
                &client,
                "POST",
                &Url::parse("https://crypto.example.invalid").unwrap(),
                &headers,
                &None,
                Duration::from_secs(1),
                &parser,
                &globals,
            )
        };
        // A failed signature/key header must not be silently dropped: the provider would
        // reject the unauthenticated request and the live credential would look inactive.
        for value in [
            "{{ TOKEN | ec_public_key: 'P-256' }}",
            "{{ 'SENSITIVE-KEY-MATERIAL' | ec_public_key: 'P-256' }}",
            "Signature {{ OTHER | b64enc | ecdsa_sign: TOKEN, 'P-256' }}",
        ] {
            let error = build(value).unwrap_err();
            assert!(error.contains("Failed to render cryptographic header 'Authorization'"));
            assert!(!error.contains("SENSITIVE-KEY-MATERIAL"));
        }
        // Legacy, non-crypto header failures keep the historical omission behavior.
        let request = build("{{ TOKEN | unknown_legacy_filter }}").unwrap().build().unwrap();
        assert!(!request.headers().contains_key("authorization"));
        assert_eq!(request.headers()["content-type"], "application/json");
    }

    #[test]
    fn crypto_header_parse_and_http_field_errors_fail_closed() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let globals = liquid::object!({"TOKEN": "SENSITIVE-KEY-MATERIAL"});
        let url = Url::parse("https://crypto.example.invalid").unwrap();
        for (key, value, expected) in [
            (
                "Authorization",
                "{{ TOKEN | ecdsa_sign: TOKEN }}",
                "Failed to parse cryptographic header 'Authorization'",
            ),
            (
                "Authorization",
                "{{ TOKEN | ed25519_sign }}",
                "Failed to parse cryptographic header 'Authorization'",
            ),
            (
                "Authorization",
                "{% assign proof = TOKEN | ecdsa_sign: TOKEN %}{{ proof }}",
                "Failed to parse cryptographic header 'Authorization'",
            ),
            (
                "Invalid Header",
                "{{ TOKEN | sha512 }}",
                "Invalid name for cryptographic header 'Invalid Header'",
            ),
            (
                "Authorization",
                "{{ TOKEN | sha512 }}\0",
                "Invalid value for cryptographic header 'Authorization'",
            ),
        ] {
            let headers = BTreeMap::from([(key.into(), value.into())]);
            let error = process_headers(&headers, &parser, &globals, &url).unwrap_err();
            assert_eq!(error.to_string(), expected);
            assert!(!error.to_string().contains("SENSITIVE-KEY-MATERIAL"));
        }
    }

    #[test]
    fn legacy_headers_ignore_inert_crypto_names_and_keep_omission_behavior() {
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let globals = liquid::object!({"TOKEN": "legacy-token"});
        let url = Url::parse("https://crypto.example.invalid").unwrap();
        // These templates do not apply new crypto filters, even if their source mentions one.
        for value in [
            "| sha512 {{ MISSING }}",
            "{% comment %}| sha512{% endcomment %}{{ MISSING }}",
            "{% raw %}{{ TOKEN | sha512 }}{% endraw %}{{ MISSING }}",
            "{{ '| sha512' }}{{ MISSING }}",
            "{% assign literal = '| sha512' %}{{ MISSING }}",
            "{{ TOKEN | unknown_legacy_filter }}",
            "{{ TOKEN | sha256 }}\0",
        ] {
            let headers = BTreeMap::from([
                ("Authorization".into(), value.into()),
                ("Content-Type".into(), "application/json".into()),
                ("Invalid Header".into(), "legacy-value".into()),
            ]);
            let rendered = process_headers(&headers, &parser, &globals, &url).unwrap();
            assert!(!rendered.contains_key("authorization"), "{value}");
            assert_eq!(rendered["content-type"], "application/json");
            assert_eq!(rendered.len(), 1);
        }
        // Old cryptographic helpers are not reclassified as new crypto-policy opt-ins.
        for value in [
            "{{ TOKEN | sha256 }}",
            "{{ TOKEN | hmac_sha1: 'key' }}",
            "{{ TOKEN | hmac_sha256: 'key' }}",
            "{{ TOKEN | hmac_sha384: 'key' }}",
        ] {
            let expected = parser.parse(value).unwrap().render(&globals).unwrap();
            let headers = BTreeMap::from([("Authorization".into(), value.into())]);
            let rendered = process_headers(&headers, &parser, &globals, &url).unwrap();
            assert_eq!(rendered["authorization"], expected, "{value}");
            let invalid = BTreeMap::from([("Authorization".into(), format!("{value}\0"))]);
            assert!(process_headers(&invalid, &parser, &globals, &url).unwrap().is_empty());
        }
    }

    #[test]
    fn request_template_globals_add_stable_values() {
        let globals = Object::new();
        let rendered = with_request_template_globals(&globals);

        let date = rendered.get("REQUEST_RFC1123_DATE").unwrap().to_kstr().to_string();
        let millis = rendered.get("REQUEST_UNIX_MILLIS").unwrap().to_kstr().to_string();

        assert!(date.ends_with(" GMT"), "unexpected date format: {date}");
        assert!(kingfisher_core::time_fmt::parse_rfc2822_unix_secs(&date).is_some());

        let millis_val: i128 = millis.parse().unwrap();
        assert!(millis_val > 0);
    }

    #[test]
    fn request_and_cache_key_globals_preserve_explicit_overrides() {
        let mut globals = Object::new();
        globals.insert("REQUEST_RFC1123_DATE".into(), Value::scalar("custom-date"));
        globals.insert("REQUEST_UNIX_MILLIS".into(), Value::scalar("123"));

        for (source, rendered) in [
            ("request", with_request_template_globals(&globals)),
            ("cache key", with_cache_key_template_globals(&globals)),
        ] {
            assert_eq!(
                rendered.get("REQUEST_RFC1123_DATE").unwrap().to_kstr(),
                "custom-date",
                "{source}"
            );
            assert_eq!(rendered.get("REQUEST_UNIX_MILLIS").unwrap().to_kstr(), "123", "{source}");
        }
    }

    #[test]
    fn cache_key_template_globals_use_stable_placeholders() {
        let globals = Object::new();
        let rendered = with_cache_key_template_globals(&globals);

        assert_eq!(rendered.get("REQUEST_RFC1123_DATE").unwrap().to_kstr(), "REQUEST_RFC1123_DATE");
        assert_eq!(rendered.get("REQUEST_UNIX_MILLIS").unwrap().to_kstr(), "REQUEST_UNIX_MILLIS");
    }

    #[test]
    fn rejects_ipv4_loopback() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255))));
    }

    #[test]
    fn rejects_ipv4_unspecified() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    }

    #[test]
    fn rejects_ipv4_this_network() {
        // 0.0.0.0/8 — "This host on this network" (RFC 1122)
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(0, 255, 255, 255))));
    }

    #[test]
    fn rejects_ipv4_private_rfc1918() {
        // 10.0.0.0/8
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))));
        // 172.16.0.0/12
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(172, 31, 255, 255))));
        // 192.168.0.0/16
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255))));
    }

    #[test]
    fn rejects_link_local_and_metadata() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1))));
        // AWS/GCP/Azure metadata endpoint
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    }

    #[test]
    fn rejects_cgnat() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(100, 127, 255, 255))));
    }

    #[test]
    fn rejects_documentation_ranges() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
    }

    #[test]
    fn rejects_benchmarking() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(198, 19, 255, 255))));
    }

    #[test]
    fn rejects_reserved_and_broadcast() {
        // 240.0.0.0/4 — reserved for future use (includes broadcast)
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(250, 1, 2, 3))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::BROADCAST)));
    }

    #[test]
    fn rejects_multicast() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
    }

    #[test]
    fn rejects_ipv6_loopback() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn rejects_ipv6_unspecified() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }

    #[test]
    fn rejects_ipv6_unique_local() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))));
    }

    #[test]
    fn rejects_ipv6_link_local() {
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))));
    }

    #[test]
    fn rejects_ipv6_site_local() {
        // fec0::/10 — deprecated site-local (RFC 3879)
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0xfeff, 0, 0, 0, 0, 0, 0, 1))));
    }

    #[test]
    fn rejects_ipv6_documentation() {
        // 2001:db8::/32 — documentation range (RFC 3849)
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))));
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xffff, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6() {
        // ::ffff:127.0.0.1 — IPv4-mapped loopback
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001
        ))));
        // ::ffff:10.0.0.1 — IPv4-mapped private
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001
        ))));
        // ::ffff:169.254.169.254 — IPv4-mapped metadata endpoint
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe
        ))));
        // ::ffff:192.168.1.1 — IPv4-mapped private
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0xc0a8, 0x0101
        ))));
        // ::ffff:8.8.8.8 — IPv4-mapped public (should be allowed)
        assert!(is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0808, 0x0808))));
    }

    #[test]
    fn rejects_ipv4_compatible_ipv6() {
        // ::127.0.0.1 — deprecated IPv4-compatible IPv6 (loopback)
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x7f00, 0x0001))));
        // ::10.0.0.1 — deprecated IPv4-compatible IPv6 (private)
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0a00, 0x0001))));
        // ::8.8.8.8 — even public IPv4 in ::/96 is rejected (deprecated range)
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0808, 0x0808))));
    }

    #[test]
    fn rejects_iana_special_purpose() {
        // 192.0.0.0/24 — IANA special-purpose (RFC 6890)
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1))));
    }

    #[test]
    fn rejects_6to4_relay_anycast() {
        // 192.88.99.0/24 — 6to4 relay anycast (RFC 7526, deprecated)
        assert!(!is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(192, 88, 99, 1))));
    }

    #[test]
    fn rejects_ipv6_benchmarking() {
        // 2001:2::/48 — benchmarking (RFC 5180)
        assert!(!is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0x2001, 0x0002, 0, 0, 0, 0, 0, 1))));
    }

    #[test]
    fn accepts_public_ipv4() {
        assert!(is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn accepts_public_ipv6() {
        assert!(is_ssrf_safe_ip(&IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111))));
    }

    #[test]
    fn accepts_edge_cases_outside_private_ranges() {
        // 172.15.x.x is NOT private (private is 172.16-31)
        assert!(is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(172, 15, 255, 255))));
        // 172.32.x.x is NOT private
        assert!(is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(172, 32, 0, 1))));
        // 100.63.x.x is NOT CGNAT (CGNAT is 100.64-127)
        assert!(is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(100, 63, 255, 255))));
        // 100.128.x.x is NOT CGNAT
        assert!(is_ssrf_safe_ip(&IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
    }

    #[tokio::test]
    async fn check_url_resolvable_rejects_localhost() {
        let url = Url::parse("https://localhost/test").unwrap();
        let result = check_url_resolvable(&url, false).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("SSRF protection"), "expected SSRF error, got: {}", err);
    }

    #[tokio::test]
    async fn check_url_resolvable_allows_localhost_when_permitted() {
        let url = Url::parse("https://localhost/test").unwrap();
        // With allow_internal_ips=true, localhost should resolve successfully
        let result = check_url_resolvable(&url, true).await;
        assert!(result.is_ok(), "expected Ok with allow_internal_ips=true, got: {:?}", result);
    }

    #[tokio::test]
    async fn check_url_resolvable_rejects_ipv6_loopback_literal() {
        // URL host_str() retains IPv6 brackets; the host checker strips them.
        let url = Url::parse("https://[::1]/test").unwrap();
        let result = check_url_resolvable(&url, false).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("SSRF protection"), "expected SSRF error, got: {}", err);
    }

    #[tokio::test]
    async fn check_host_resolvable_rejects_rfc1918_literals() {
        for host in ["10.0.0.1", "172.17.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1"] {
            let result = check_host_resolvable(host, 3306, false).await;
            assert!(result.is_err(), "expected {host} to be blocked");
            let err = result.unwrap_err().to_string();
            assert!(err.contains("SSRF protection"), "expected SSRF error for {host}, got: {err}");
        }
    }

    #[tokio::test]
    async fn check_host_resolvable_allows_public_literals() {
        assert!(check_host_resolvable("8.8.8.8", 27017, false).await.is_ok());
        assert!(check_host_resolvable("2606:4700::1111", 27017, false).await.is_ok());
    }

    #[tokio::test]
    async fn resolved_addresses_retain_ports_and_apply_the_ssrf_gate() {
        for host in ["8.8.8.8", "[2606:4700::1111]"] {
            let addresses = resolve_host_addresses(host, 587, false).await.unwrap();
            assert_eq!(addresses.len(), 1);
            assert_eq!(addresses[0].port(), 587);
            assert!(is_ssrf_safe_ip(&addresses[0].ip()));
        }
        for host in ["127.0.0.1", "[::1]", "localhost."] {
            let error = resolve_host_addresses(host, 465, false).await.unwrap_err();
            assert!(error.downcast_ref::<SsrfBlockedError>().is_some());
            let addresses = resolve_host_addresses(host, 465, true).await.unwrap();
            assert!(!addresses.is_empty());
            assert!(addresses.iter().all(|address| address.port() == 465));
            assert!(addresses.iter().all(|address| address.ip().is_loopback()));
        }
    }

    #[tokio::test]
    async fn check_host_resolvable_handles_bracketed_ipv6_and_trailing_dot() {
        // Database connection strings hand us hosts in shapes `Url` never produces.
        assert!(check_host_resolvable("[fd00::1]", 27017, false).await.is_err());
        assert!(check_host_resolvable("[2606:4700::1111]", 27017, false).await.is_ok());
        assert!(check_host_resolvable("localhost.", 5432, false).await.is_err());
    }

    #[tokio::test]
    async fn check_host_resolvable_honors_opt_in() {
        assert!(check_host_resolvable("10.0.0.1", 3306, true).await.is_ok());
    }

    #[tokio::test]
    async fn check_host_resolvable_rejects_empty_host() {
        assert!(check_host_resolvable("   ", 3306, false).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ssrf_safe_resolver_blocks_localhost_at_connect_time_and_preserves_error_type() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        let app = axum::Router::new().fallback(move || {
            seen.fetch_add(1, Ordering::SeqCst);
            async { "ok" }
        });
        let listener =
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let blocking_client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(SsrfSafeResolver::new(false)))
            .build()
            .unwrap();
        let err = tokio::task::spawn_blocking(move || {
            blocking_client.get(format!("http://localhost:{port}/rebind")).send()
        })
        .await
        .unwrap()
        .expect_err("connect-time SSRF resolver must refuse localhost");
        assert!(
            error_contains_ssrf_block(&err),
            "HTTP connect error should preserve SsrfBlockedError in source chain: {err:?}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let allowing_client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(SsrfSafeResolver::new(true)))
            .build()
            .unwrap();
        let resp = tokio::task::spawn_blocking(move || {
            allowing_client.get(format!("http://localhost:{port}/rebind")).send()
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        server.abort();
    }

    #[test]
    fn is_valid_xml_validates_well_formed_and_rejects_malformed_documents() {
        assert!(is_valid_xml("<root attr=\"ok\"><child>hello &amp; world</child></root>"));
        assert!(is_valid_xml("\u{feff}<?xml version=\"1.0\"?><empty id=\"1\"/>"));
        assert!(is_valid_xml("<!-- comment --><root><![CDATA[<not-tag>]]></root>"));
        assert!(!is_valid_xml(""));
        assert!(!is_valid_xml("plain text"));
        assert!(!is_valid_xml("<root><child></root>"));
        assert!(!is_valid_xml("<a/><b/>"));
        assert!(!is_valid_xml("trailing <root/>"));
        assert!(!is_valid_xml("<root foo=bar/>"));
        assert!(!is_valid_xml("<root a=\"1\" a=\"2\"/>"));
        assert!(!is_valid_xml("<root foo=bar></root>"));
        assert!(!is_valid_xml("<root a=\"1\" a=\"2\"></root>"));
    }

    #[test]
    fn transient_dns_error_classification_allows_retries() {
        assert!(is_transient_dns_error(&std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "dns lookup timed out",
        )));
        assert!(is_transient_dns_error(&std::io::Error::other(
            "Temporary failure in name resolution",
        )));
        assert!(is_transient_dns_error(&std::io::Error::other("EAI_AGAIN")));
        assert!(!is_transient_dns_error(&std::io::Error::other(
            "failed to lookup address information: nodename nor servname provided, or not known",
        )));
        assert!(!is_transient_dns_error(&std::io::Error::other(
            "failed to lookup address information: Name or service not known",
        )));
    }

    #[tokio::test]
    async fn dns_cache_preserves_ssrf_gate_across_allow_internal_ips_modes() {
        clear_dns_cache();
        // Warm cache with allow_internal_ips = true
        let allowed = resolve_host_addresses("localhost", 8080, true).await.unwrap();
        assert!(!allowed.is_empty());
        assert!(allowed.iter().all(|addr| addr.port() == 8080));

        // Cached entry must STILL be rejected when allow_internal_ips = false
        let blocked = resolve_host_addresses("localhost", 8080, false).await.unwrap_err();
        assert!(
            blocked.downcast_ref::<SsrfBlockedError>().is_some(),
            "cached loopback entry must never bypass SSRF check: {blocked:?}"
        );

        // Cache hit must also preserve the caller's requested port
        let allowed_alt_port = resolve_host_addresses("localhost", 9090, true).await.unwrap();
        assert!(allowed_alt_port.iter().all(|addr| addr.port() == 9090));

        clear_dns_cache();
        assert!(DNS_CACHE.get().is_none_or(|cache| cache.lock().is_empty()));
    }

    #[test]
    fn validate_response_status_and_json_matchers() {
        let status_matcher = vec![ResponseMatcher::StatusMatch {
            r#type: "StatusMatch".into(),
            status: vec![200, 204],
            match_all_status: false,
            negative: false,
        }];
        let headers = HeaderMap::new();
        assert!(validate_response(&status_matcher, "", &StatusCode::OK, &headers, false));
        assert!(validate_response(&status_matcher, "", &StatusCode::NO_CONTENT, &headers, false));
        assert!(!validate_response(
            &status_matcher,
            "",
            &StatusCode::UNAUTHORIZED,
            &headers,
            false
        ));

        let json_matcher = vec![ResponseMatcher::JsonValid { r#type: "JsonValid".into() }];
        assert!(validate_response(
            &json_matcher,
            r#"{"ok":true,"n":1}"#,
            &StatusCode::OK,
            &headers,
            false
        ));
        assert!(!validate_response(&json_matcher, "not json", &StatusCode::OK, &headers, false));
    }

    #[test]
    fn retry_request_returns_deferred_builder_errors_without_retrying() {
        let client = Client::builder().no_proxy().build().unwrap();
        let invalid = || client.get("https://example.invalid").header("X-Test", "invalid\nvalue");
        let err = retry_request_sync(invalid(), 2, Duration::ZERO, Duration::ZERO).unwrap_err();
        assert!(err.downcast_ref::<http_client::Error>().unwrap().is_builder());

        let mut attempts = 0;
        let err = retry_multipart_request_sync(
            || {
                attempts += 1;
                invalid()
            },
            2,
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(err.downcast_ref::<http_client::Error>().unwrap().is_builder());
        assert_eq!(attempts, 1);
    }

    #[tokio::test]
    async fn retry_request_fast_fails_on_ssrf_block_without_backoff() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Count connection attempts directly. Elapsed time also includes
        // scheduling and localhost resolution, which vary across CI hosts.
        #[derive(Debug, Default)]
        struct CountingResolver(AtomicUsize);
        impl http_client::DnsResolver for CountingResolver {
            fn resolve(
                &self,
                host: &str,
                port: u16,
            ) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                SsrfSafeResolver::new(false).resolve(host, port)
            }
        }

        let resolver = Arc::new(CountingResolver::default());
        let client = Client::builder().no_proxy().dns_resolver(resolver.clone()).build().unwrap();
        let req = client.get("http://localhost:9/ssrf-fast-fail");
        let err = retry_request(req, 3, Duration::ZERO, Duration::ZERO)
            .await
            .expect_err("SSRF-blocked request must fail");
        assert!(
            err.chain().any(|cause| cause.downcast_ref::<SsrfBlockedError>().is_some()),
            "SSRF block must be preserved in error chain: {err:?}"
        );
        assert_eq!(resolver.0.load(Ordering::Relaxed), 1, "SSRF blocks must not be retried");
    }

    #[test]
    fn retry_request_with_scheduler_short_circuits_after_dead_host_trips() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let scheduler =
            super::super::host_scheduler::HostScheduler::for_test(2, 2, Duration::from_secs(60));
        let client = Client::builder().no_proxy().build().unwrap();
        let url = format!("http://127.0.0.1:{closed_port}/dead");
        let parsed = Url::parse(&url).unwrap();

        // First call with 1 retry records 2 connect failures and trips the breaker.
        let _ = retry_request_with_scheduler_sync(
            client.get(&url),
            1,
            Duration::from_millis(10),
            Duration::from_millis(20),
            Some(&scheduler),
            Some(&parsed),
        )
        .expect_err("closed port must fail");

        assert!(!scheduler.check_host(&parsed), "breaker should be open after 2 connect failures");
    }
}

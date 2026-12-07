use super::limits::ResourceTimeout;
use std::{collections::BTreeMap, future::Future, net::IpAddr, str::FromStr, time::Duration};

use anyhow::{Error, Result, anyhow, bail};
use http::StatusCode;
use liquid::Object;
use liquid_core::Value;
use quick_xml::de::from_str as xml_from_str;
use reqwest::{
    Client, Method, RequestBuilder, Response, Url, header,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use serde::de::IgnoredAny;
use sha1::{Digest, Sha1};
use time::{OffsetDateTime, format_description::well_known::Rfc2822};
use tokio::{net::lookup_host, time::sleep};
use tracing::debug;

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

    let mut hasher = Sha1::new();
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

    format!("HTTP:{}", hex::encode(hasher.finalize()))
}

/// Parse an HTTP method from a string.
pub fn parse_http_method(method_str: &str) -> Result<Method, String> {
    Method::from_str(method_str).map_err(|_| format!("Invalid HTTP method: {}", method_str))
}

fn format_rfc1123(now: OffsetDateTime) -> String {
    let rendered =
        now.format(&Rfc2822).unwrap_or_else(|_| "Thu, 01 Jan 1970 00:00:00 +0000".to_string());
    rendered.strip_suffix(" +0000").map(|prefix| format!("{prefix} GMT")).unwrap_or(rendered)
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
    let now = OffsetDateTime::now_utc();

    if !out.contains_key("REQUEST_RFC1123_DATE") {
        out.insert("REQUEST_RFC1123_DATE".into(), Value::scalar(format_rfc1123(now)));
    }
    if !out.contains_key("REQUEST_UNIX_MILLIS") {
        out.insert(
            "REQUEST_UNIX_MILLIS".into(),
            Value::scalar((now.unix_timestamp_nanos() / 1_000_000).to_string()),
        );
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

/// Build a reqwest RequestBuilder using the provided parameters.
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
        (header::ACCEPT_ENCODING, "gzip, deflate, br"),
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

/// Exponential‐backoff retry helper that always returns `Result<T, anyhow::Error>`.
async fn retry_with_backoff<F, Fut, T>(
    mut operation: F,
    is_retryable: impl Fn(&Result<T, Error>, usize) -> bool,
    max_retries: usize,
    backoff_min: Duration,
    backoff_max: Duration,
) -> Result<T, Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, Error>>,
{
    let mut retries = 0;
    while retries <= max_retries {
        let result = operation().await;
        if !is_retryable(&result, retries) {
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
        sleep(backoff).await;
    }
    Err(anyhow!("Max retries reached"))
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
    retry_with_backoff(
        move || {
            let fut = build_request();
            async move {
                let rb = fut.await;
                rb.send().await.map_err(Error::from)
            }
        },
        |res: &Result<_, Error>, _attempt| match res {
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
            Err(_) => true,
            _ => false,
        },
        max_retries,
        backoff_min,
        backoff_max,
    )
    .await
}

pub async fn retry_request(
    request_builder: RequestBuilder,
    max_retries: u32,
    backoff_min: Duration,
    backoff_max: Duration,
) -> Result<Response, Error> {
    retry_with_backoff(
        move || {
            let rb =
                request_builder.try_clone().expect("retry_request: failed to clone RequestBuilder");
            async move { rb.send().await.map_err(Error::from) }
        },
        |res: &Result<_, Error>, _attempt| match res {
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
            Err(_) => true,
            _ => false,
        },
        max_retries as usize,
        backoff_min,
        backoff_max,
    )
    .await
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
                    expected.iter().all(|s| s.to_string() == status.as_str())
                } else {
                    expected.iter().any(|s| s.to_string() == status.as_str())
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
                Some(serde_json::from_str::<serde_json::Value>(body).is_ok())
            } else {
                None
            }
        })
        .all(|b| b);

    let xml_ok = matchers
        .iter()
        .filter_map(|m| {
            if matches!(m, ResponseMatcher::XmlValid { .. }) {
                Some(xml_from_str::<IgnoredAny>(body).is_ok())
            } else {
                None
            }
        })
        .all(|b| b);

    let html_detected = body_looks_like_html(body, headers);
    let html_ok = html_allowed || !html_detected;

    word_ok && status_ok && header_ok && json_ok && xml_ok && html_ok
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
/// This lets HTTP callers distinguish a connect-time SSRF refusal from
/// [`SsrfSafeResolver`] (which `reqwest` wraps inside a connect `reqwest::Error`)
/// from ordinary network or DNS failures.
pub fn error_contains_ssrf_block(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if err.is::<SsrfBlockedError>() {
            return true;
        }
        current = err.source();
    }
    false
}

/// `reqwest::dns::Resolve` implementation that validates every resolved IP address against
/// [`is_ssrf_safe_ip`] at connection time.
///
/// Attaching this resolver to a `reqwest::Client` eliminates the DNS-rebinding TOCTOU
/// window between preflight [`check_url_resolvable`] and the actual socket dial.
#[derive(Debug, Clone, Copy)]
pub struct SsrfSafeResolver {
    allow_internal_ips: bool,
}

impl SsrfSafeResolver {
    pub const fn new(allow_internal_ips: bool) -> Self {
        Self { allow_internal_ips }
    }
}

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let allow_internal_ips = self.allow_internal_ips;
        Box::pin(async move {
            let addrs = resolve_host_addresses(&host, 0, allow_internal_ips).await?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Check if a URL can be resolved via DNS, with SSRF protection against
/// internal/private IP addresses.
///
/// Callers making HTTP requests with `reqwest` should also attach
/// [`SsrfSafeResolver`] to their `reqwest::Client` so resolved IP addresses are
/// validated again at connection time (closing the DNS-rebinding TOCTOU window)
/// and disable automatic redirects.
pub async fn check_url_resolvable(
    url: &Url,
    allow_internal_ips: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let host = url.host_str().ok_or("No host in URL")?;
    let port = url.port().unwrap_or(if url.scheme() == "https" { 443 } else { 80 });
    check_host_resolvable(host, port, allow_internal_ips).await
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
    resolve_host_addresses(host, port, allow_internal_ips)
        .await
        .map(|_| ())
        .map_err(|err| err as Box<dyn std::error::Error>)
}

/// Resolve once and retain the SSRF-approved addresses for callers that can pin connections.
pub(crate) async fn resolve_host_addresses(
    host: &str,
    port: u16,
    allow_internal_ips: bool,
) -> Result<Vec<std::net::SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    // Tolerate bracketed IPv6 literals (`[::1]`) and a stray trailing dot on
    // fully-qualified names (`example.com.`).
    let host = host.trim();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);

    if host.is_empty() {
        return Err("No host to resolve".into());
    }

    // If the host is already an IP literal, check it directly without DNS.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !allow_internal_ips && !is_ssrf_safe_ip(&ip) {
            return Err(SsrfBlockedError(format!(
                "SSRF protection: resolved IP {} for host '{}' is not a public address. \
                 Use --allow-internal-ips to permit internal addresses.",
                ip, host
            ))
            .into());
        }
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }

    // Hostname — resolve via DNS and check each resolved address.
    let addr = format!("{}:{}", host, port);
    let addresses: Vec<_> = lookup_host(&addr).await?.collect();
    for socket_addr in &addresses {
        if !allow_internal_ips && !is_ssrf_safe_ip(&socket_addr.ip()) {
            return Err(SsrfBlockedError(format!(
                "SSRF protection: resolved IP {} for host '{}' is not a public address. \
                 Use --allow-internal-ips to permit internal addresses.",
                socket_addr.ip(),
                host
            ))
            .into());
        }
    }
    if addresses.is_empty() {
        return Err("Failed to resolve URL".into());
    }
    Ok(addresses)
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
    use liquid_core::ValueView;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use time::OffsetDateTime;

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
        assert!(OffsetDateTime::parse(&date.replace(" GMT", " +0000"), &Rfc2822).is_ok());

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

    #[tokio::test]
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
        let err = blocking_client
            .get(format!("http://localhost:{port}/rebind"))
            .send()
            .await
            .expect_err("connect-time SSRF resolver must refuse localhost");
        assert!(
            error_contains_ssrf_block(&err),
            "reqwest connect error should preserve SsrfBlockedError in source chain: {err:?}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let allowing_client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(SsrfSafeResolver::new(true)))
            .build()
            .unwrap();
        let resp =
            allowing_client.get(format!("http://localhost:{port}/rebind")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        server.abort();
    }
}

use std::{
    collections::HashSet,
    fmt,
    path::Path,
    time::{Duration, SystemTime},
};

use crate::access_map::aws::inventory::xml_dom::{Document, try_data};
use anyhow::{Context, Result};
use aws_credential_types::{
    Credentials,
    provider::{ProvideCredentials, SharedCredentialsProvider},
};
use kingfisher_scanner::validation::{
    aws::sign_aws_v4_headers,
    limits::{ResourceConnectTimeout, ResourceTimeout},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use tracing::warn;

#[cfg(test)]
use crate::object_cache::ObjectCache;
use crate::object_cache::{ObjectScanOptions, ObjectVersion};
pub use crate::path_selection::PathSelection as S3ObjectFilters;

// RFC 3986 unreserved characters (`A-Z a-z 0-9 - _ . ~`) stay unencoded in S3 key segments.
const S3_SEGMENT_ENCODE_SET: &AsciiSet =
    &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
const S3_MAX_LIST_BYTES: usize = 32 * 1024 * 1024;
const S3_MAX_PAGE_ENTRIES: usize = 10_000;
const S3_MAX_PAGES_PER_PREFIX: usize = 100_000;
const S3_LIST_TIMEOUT: Duration = Duration::from_secs(60);
const S3_OBJECT_TIMEOUT: Duration = Duration::from_secs(300);
const S3_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct ListedObject {
    key: Option<String>,
    e_tag: Option<String>,
    last_modified: Option<String>,
    size: Option<u64>,
}

#[derive(Debug, Default)]
struct ListObjectsPage {
    contents: Vec<ListedObject>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

#[derive(Debug)]
struct S3ApiError {
    status: u16,
    code: Option<String>,
    message: Option<String>,
    bucket_region: Option<String>,
}

impl fmt::Display for S3ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.code.as_deref(), self.message.as_deref()) {
            (Some(code), Some(msg)) => write!(f, "S3 error {code} (HTTP {}): {msg}", self.status),
            (Some(code), None) => write!(f, "S3 error {code} (HTTP {})", self.status),
            (None, Some(msg)) => write!(f, "S3 HTTP {} error: {msg}", self.status),
            (None, None) => write!(f, "S3 HTTP {} error", self.status),
        }
    }
}

impl std::error::Error for S3ApiError {}

#[derive(Clone)]
struct S3Client {
    http: reqwest::Client,
    region: String,
    endpoint: Option<String>,
    force_path_style: bool,
    credentials: Option<SharedCredentialsProvider>,
}

impl S3Client {
    fn new(
        region: String,
        endpoint: Option<String>,
        force_path_style: bool,
        credentials: Option<SharedCredentialsProvider>,
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if !kingfisher_scanner::validation::limits::NetworkLimits::current().no_timeouts {
            builder = builder
                .resource_connect_timeout(Duration::from_secs(30))
                .read_timeout(S3_READ_IDLE_TIMEOUT);
        }
        let http = builder.build().context("Failed to build S3 HTTP client")?;
        Ok(Self { http, region, endpoint, force_path_style, credentials })
    }

    async fn cache_auth_scope(
        &self,
        profile: Option<&str>,
        role_arn: Option<&str>,
    ) -> Result<String> {
        let Some(provider) = &self.credentials else {
            return Ok("anonymous".to_owned());
        };
        let creds = provider
            .provide_credentials()
            .await
            .context("Failed to resolve AWS credentials for S3 cache scope")?;
        let profile = profile.unwrap_or("");
        let account_id = creds.account_id().map(|id| id.as_str()).unwrap_or("");
        if let Some(role) = role_arn {
            return Ok(crate::object_cache::auth_scope_fingerprint(
                "s3-role",
                &[role.as_bytes(), profile.as_bytes(), account_id.as_bytes()],
            ));
        }
        if let Some(session_token) = creds.session_token() {
            return Ok(crate::object_cache::auth_scope_fingerprint(
                "s3-session",
                &[
                    profile.as_bytes(),
                    account_id.as_bytes(),
                    creds.access_key_id().as_bytes(),
                    creds.secret_access_key().as_bytes(),
                    session_token.as_bytes(),
                ],
            ));
        }
        Ok(crate::object_cache::auth_scope_fingerprint(
            "s3-key",
            &[
                profile.as_bytes(),
                account_id.as_bytes(),
                creds.access_key_id().as_bytes(),
                creds.secret_access_key().as_bytes(),
            ],
        ))
    }

    fn bucket_base_url(&self, bucket: &str) -> Result<String> {
        let use_path_style = self.force_path_style
            || !is_virtual_hostable_bucket(bucket)
            || self.endpoint.as_deref().is_some_and(endpoint_prefers_path_style);

        if let Some(endpoint) = &self.endpoint {
            let trimmed = endpoint.trim_end_matches('/');
            if use_path_style {
                return Ok(format!("{trimmed}/{}", encode_s3_segment(bucket)));
            }
            let mut url = reqwest::Url::parse(trimmed).context("Invalid custom S3 endpoint URL")?;
            let host = url.host_str().context("Custom S3 endpoint URL has no host")?;
            url.set_host(Some(&format!("{bucket}.{host}")))
                .context("Failed to construct virtual-hosted custom S3 endpoint")?;
            return Ok(url.as_str().trim_end_matches('/').to_owned());
        }

        let suffix = s3_partition_dns_suffix(&self.region);
        if use_path_style {
            Ok(format!("https://s3.{}.{suffix}/{}", self.region, encode_s3_segment(bucket)))
        } else {
            Ok(format!("https://{bucket}.s3.{}.{suffix}", self.region))
        }
    }

    async fn send_get(&self, url: &str, timeout: Duration) -> Result<reqwest::Response> {
        let mut request = self.http.get(url).resource_timeout(timeout);
        if let Some(provider) = &self.credentials {
            let creds = provider
                .provide_credentials()
                .await
                .context("Failed to load AWS credentials for S3 request")?;
            let signed = sign_aws_v4_headers(
                "GET",
                url,
                &[],
                &[],
                &creds,
                &self.region,
                "s3",
                SystemTime::now(),
                true,
            )
            .context("Failed to sign S3 request")?;
            for (name, value) in signed {
                request = request.header(name, value);
            }
        }
        request.send().await.context("Failed to send S3 HTTP request")
    }

    async fn list_objects_v2(
        &self,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
    ) -> std::result::Result<ListObjectsPage, anyhow::Error> {
        let base = self.bucket_base_url(bucket)?;
        // RFC 3986 percent-encoding (`%20` for spaces, not `+`) so the raw query matches SigV4's
        // canonical query string without turning spaces into `%2B`.
        let mut params = Vec::with_capacity(3);
        if let Some(token) = continuation_token {
            params.push(format!("continuation-token={}", encode_s3_segment(token)));
        }
        params.push("list-type=2".to_string());
        if !prefix.is_empty() {
            params.push(format!("prefix={}", encode_s3_segment(prefix)));
        }
        let url = format!("{base}/?{}", params.join("&"));
        let response = self.send_get(&url, S3_LIST_TIMEOUT).await?;
        let status = response.status();
        if !status.is_success() {
            let bucket_region = extract_bucket_region(response.headers());
            let body = crate::util::read_response_bytes_limited(
                response,
                crate::util::ERROR_BODY_MAX_BYTES,
            )
            .await
            .unwrap_or_default();
            return Err(parse_s3_error(status.as_u16(), &body, bucket_region).into());
        }
        let body = crate::util::read_response_bytes_limited(response, S3_MAX_LIST_BYTES)
            .await
            .context("Failed to read S3 listing response body")?;
        parse_list_objects_v2(&body).context("Failed to parse S3 ListObjectsV2 XML response")
    }

    async fn get_object(
        &self,
        bucket: &str,
        key: &str,
    ) -> std::result::Result<reqwest::Response, S3GetError> {
        if key_has_dot_segment(key) {
            return Err(S3GetError::Other(anyhow::anyhow!(
                "Refusing S3 key containing dot traversal segment"
            )));
        }
        let base = self.bucket_base_url(bucket).map_err(S3GetError::Other)?;
        let encoded_key = encode_s3_key(key);
        let url = format!("{base}/{encoded_key}");
        let response = self.send_get(&url, S3_OBJECT_TIMEOUT).await.map_err(S3GetError::Other)?;
        let status = response.status();
        if !status.is_success() {
            let bucket_region = extract_bucket_region(response.headers());
            let body = crate::util::read_response_bytes_limited(
                response,
                crate::util::ERROR_BODY_MAX_BYTES,
            )
            .await
            .unwrap_or_default();
            return Err(S3GetError::Api(parse_s3_error(status.as_u16(), &body, bucket_region)));
        }
        Ok(response)
    }
}

enum S3GetError {
    Api(S3ApiError),
    Other(anyhow::Error),
}

fn key_has_dot_segment(key: &str) -> bool {
    key.split('/').any(|seg| {
        seg == "."
            || seg == ".."
            || matches!(
                percent_encoding::percent_decode_str(seg).decode_utf8_lossy().as_ref(),
                "." | ".."
            )
    })
}

fn encode_s3_segment(segment: &str) -> String {
    utf8_percent_encode(segment, S3_SEGMENT_ENCODE_SET).to_string()
}

fn encode_s3_key(key: &str) -> String {
    key.split('/').map(encode_s3_segment).collect::<Vec<_>>().join("/")
}

fn is_virtual_hostable_bucket(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && !bucket.contains('.')
        && !bucket.starts_with('-')
        && !bucket.ends_with('-')
        && bucket.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn endpoint_prefers_path_style(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return true;
    };
    match url.host() {
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => true,
        Some(url::Host::Domain(host)) => {
            host.eq_ignore_ascii_case("localhost") || !url.path().trim_matches('/').is_empty()
        }
        None => true,
    }
}

fn s3_partition_dns_suffix(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else if region.starts_with("eusc-") {
        "amazonaws.eu"
    } else if region.starts_with("us-iso-") {
        "c2s.ic.gov"
    } else if region.starts_with("us-isob-") {
        "sc2s.sgov.gov"
    } else if region.starts_with("eu-isoe-") {
        "cloud.adc-e.uk"
    } else if region.starts_with("us-isof-") {
        "csp.hci.ic.gov"
    } else {
        "amazonaws.com"
    }
}

fn extract_bucket_region(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get("x-amz-bucket-region")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|region| !region.is_empty())
        .map(str::to_owned)
}

fn parse_s3_error(status: u16, body: &[u8], bucket_region: Option<String>) -> S3ApiError {
    let mut code = None;
    let mut message = None;
    if let Ok(mut doc) = Document::try_from(body)
        && let Ok(mut root) = doc.root_element()
        && root.start_el().local() == "Error"
    {
        while let Some(mut field) = root.next_tag() {
            match field.start_el().local() {
                "Code" => {
                    if let Ok(v) = try_data(&mut field) {
                        code = Some(v.into_owned());
                    }
                }
                "Message" => {
                    if let Ok(v) = try_data(&mut field) {
                        message = Some(v.into_owned());
                    }
                }
                _ => {}
            }
        }
    }
    S3ApiError { status, code, message, bucket_region }
}

fn parse_list_objects_v2(body: &[u8]) -> Result<ListObjectsPage> {
    let mut doc = Document::try_from(body)?;
    let mut root = doc.root_element()?;
    anyhow::ensure!(
        root.start_el().local() == "ListBucketResult",
        "expected ListBucketResult XML element"
    );
    let mut page = ListObjectsPage::default();
    while let Some(mut tag) = root.next_tag() {
        match tag.start_el().local() {
            "IsTruncated" => {
                page.is_truncated = try_data(&mut tag)?.trim().eq_ignore_ascii_case("true");
            }
            "NextContinuationToken" => {
                let token = try_data(&mut tag)?.into_owned();
                if !token.is_empty() {
                    page.next_continuation_token = Some(token);
                }
            }
            "Contents" => {
                anyhow::ensure!(
                    page.contents.len() < S3_MAX_PAGE_ENTRIES,
                    "S3 ListObjectsV2 page exceeded {S3_MAX_PAGE_ENTRIES} entries"
                );
                let mut obj = ListedObject::default();
                while let Some(mut field) = tag.next_tag() {
                    match field.start_el().local() {
                        "Key" => obj.key = Some(try_data(&mut field)?.into_owned()),
                        "ETag" => obj.e_tag = Some(try_data(&mut field)?.into_owned()),
                        "LastModified" => {
                            obj.last_modified = Some(try_data(&mut field)?.into_owned());
                        }
                        "Size" => obj.size = try_data(&mut field)?.trim().parse::<u64>().ok(),
                        _ => {}
                    }
                }
                page.contents.push(obj);
            }
            _ => {}
        }
    }
    Ok(page)
}

fn object_version(object: &ListedObject) -> ObjectVersion {
    ObjectVersion {
        identity: object.e_tag.clone(),
        modified: object.last_modified.clone(),
        size: object.size,
    }
}

pub async fn visit_bucket_objects<F>(
    bucket: &str,
    prefix: Option<&str>,
    role_arn: Option<&str>,
    profile: Option<&str>,
    visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    let filters = S3ObjectFilters {
        include_prefixes: prefix.map(str::to_owned).into_iter().collect(),
        ..Default::default()
    };
    visit_bucket_objects_filtered(bucket, &filters, role_arn, profile, visitor).await
}

/// List only included scopes and download objects that pass all configured filters.
pub async fn visit_bucket_objects_filtered<F>(
    bucket: &str,
    filters: &S3ObjectFilters,
    role_arn: Option<&str>,
    profile: Option<&str>,
    visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    visit_bucket_objects_cached(bucket, filters, role_arn, profile, None, None, visitor).await
}

/// Optionally persist listing progress and content to resume interrupted scans
/// and avoid downloading unchanged objects. Cached objects are still scanned.
pub async fn visit_bucket_objects_cached<F>(
    bucket: &str,
    filters: &S3ObjectFilters,
    role_arn: Option<&str>,
    profile: Option<&str>,
    state_dir: Option<&Path>,
    max_object_bytes: Option<u64>,
    mut visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    visit_bucket_objects_with_options(
        bucket,
        filters,
        role_arn,
        profile,
        ObjectScanOptions { cache_dir: state_dir, max_object_bytes, ..Default::default() },
        &mut visitor,
    )
    .await
}

pub(crate) async fn visit_bucket_objects_with_options(
    bucket: &str,
    filters: &S3ObjectFilters,
    role_arn: Option<&str>,
    profile: Option<&str>,
    options: ObjectScanOptions<'_>,
    visitor: &mut dyn FnMut(String, Vec<u8>) -> Result<()>,
) -> Result<()> {
    filters.check()?;
    let explicit_creds =
        if let (Ok(k), Ok(s)) = (std::env::var("KF_AWS_KEY"), std::env::var("KF_AWS_SECRET")) {
            let session_token = std::env::var("KF_AWS_SESSION_TOKEN").ok();
            Some(Credentials::new(k, s, session_token, None, "kf_env"))
        } else {
            None
        };
    let anonymous = profile.is_none() && explicit_creds.is_none() && role_arn.is_none();
    let config = crate::aws_auth::load_aws_sdk_config(crate::aws_auth::AwsLoadOptions {
        profile: profile.map(str::to_owned),
        credentials: explicit_creds,
        anonymous,
        no_timeouts: kingfisher_scanner::validation::limits::NetworkLimits::current().no_timeouts,
        ..Default::default()
    })
    .await;
    let endpoint = configured_endpoint(&config);
    let region =
        config.region().map(|r| r.as_ref().to_owned()).unwrap_or_else(|| "us-east-1".into());
    let credentials = if let Some(role) = role_arn {
        Some(crate::aws_auth::assume_role_credentials_provider(
            &config,
            role.to_string(),
            "kingfisher".to_string(),
            None,
        ))
    } else if anonymous {
        None
    } else {
        config.credentials_provider()
    };
    let client = S3Client::new(region, endpoint.clone(), false, credentials)?;

    visit_with_client_cached_dyn(
        client,
        bucket,
        filters,
        options,
        endpoint.as_deref(),
        profile,
        role_arn,
        visitor,
    )
    .await
}

// Match the SDK's endpoint override precedence, including service-specific profile settings.
fn configured_endpoint(config: &aws_types::SdkConfig) -> Option<String> {
    if config.get_origin("endpoint_url").is_client_config() {
        return config.endpoint_url().map(str::to_owned);
    }
    let key = aws_types::service_config::ServiceConfigKey::builder()
        .service_id("S3")
        .env("AWS_ENDPOINT_URL")
        .profile("endpoint_url")
        .build()
        .expect("all service config key fields are set");
    config
        .service_config()
        .and_then(|config| config.load_config(key))
        .or_else(|| config.endpoint_url().map(str::to_owned))
}

fn cache_source(bucket: &str, endpoint: Option<&str>) -> String {
    match endpoint {
        // Persist no credentials or query strings that an endpoint override might contain.
        Some(endpoint) => {
            format!("s3://{bucket}?endpoint={}", blake3::hash(endpoint.as_bytes()).to_hex())
        }
        None => format!("s3://{bucket}"),
    }
}

#[cfg(test)]
async fn visit_with_client<F>(
    client: S3Client,
    bucket: &str,
    filters: &S3ObjectFilters,
    mut visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    visit_with_client_cached_dyn(
        client,
        bucket,
        filters,
        Default::default(),
        None,
        None,
        None,
        &mut visitor,
    )
    .await
}

#[cfg(test)]
async fn visit_with_client_cached<F>(
    client: S3Client,
    bucket: &str,
    filters: &S3ObjectFilters,
    state_dir: Option<&Path>,
    max_object_bytes: Option<u64>,
    endpoint: Option<&str>,
    mut visitor: F,
) -> Result<()>
where
    F: FnMut(String, Vec<u8>) -> Result<()>,
{
    visit_with_client_cached_dyn(
        client,
        bucket,
        filters,
        ObjectScanOptions { cache_dir: state_dir, max_object_bytes, ..Default::default() },
        endpoint,
        None,
        None,
        &mut visitor,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn visit_with_client_cached_dyn(
    mut client: S3Client,
    bucket: &str,
    filters: &S3ObjectFilters,
    options: ObjectScanOptions<'_>,
    endpoint: Option<&str>,
    profile: Option<&str>,
    role_arn: Option<&str>,
    visitor: &mut dyn FnMut(String, Vec<u8>) -> Result<()>,
) -> Result<()> {
    filters.check()?;
    let max_object_bytes = options.max_object_bytes;
    let excludes = crate::build_exclude_globset(options.exclusions)?;
    let auth_scope = if options.cache_dir.is_some() {
        client.cache_auth_scope(profile, role_arn).await?
    } else {
        "anonymous".to_owned()
    };
    let mut state = options.open_cache(&cache_source(bucket, endpoint), &auth_scope, filters)?;
    // Defer replaying previously checkpointed objects until the current credentials
    // have successfully listed the bucket.
    let mut pending_replay =
        state.as_ref().map(|cache| cache.completed_objects()).unwrap_or_default();
    let mut region_redirected = false;
    let prefixes = filters.listing_prefixes(None);
    for prefix in &prefixes {
        if state.as_ref().is_some_and(|state| state.scope_complete(prefix)) {
            continue;
        }
        let mut continuation_token =
            state.as_ref().and_then(|state| state.continuation_token(prefix));
        let mut seen_tokens = HashSet::new();
        if let Some(token) = &continuation_token {
            seen_tokens.insert(token.clone());
        }
        let mut pages_fetched: usize = 0;
        loop {
            pages_fetched += 1;
            anyhow::ensure!(
                pages_fetched <= S3_MAX_PAGES_PER_PREFIX,
                "S3 listing exceeded maximum pagination depth ({S3_MAX_PAGES_PER_PREFIX} pages)"
            );
            let resp = list_objects_with_redirect_retry(
                &mut client,
                bucket,
                prefix,
                continuation_token.as_deref(),
                endpoint,
                &mut region_redirected,
            )
            .await
            .context("Failed to list objects in bucket")?;

            if !pending_replay.is_empty()
                && let Some(cache) = &state
            {
                for key in std::mem::take(&mut pending_replay) {
                    visitor(key.clone(), cache.read(&key)?)?;
                }
            }

            // Process objects
            for obj in resp.contents {
                if let Some(key) = obj.key.as_ref() {
                    let listed_size = object_version(&obj).size;
                    if !filters.matches(key)
                        || excludes.as_ref().is_some_and(|set| set.is_match(key))
                        || (key.ends_with('/') && listed_size == Some(0))
                        || max_object_bytes
                            .is_some_and(|limit| listed_size.is_some_and(|size| size > limit))
                    {
                        continue;
                    }
                    if key_has_dot_segment(key) {
                        warn!(object = %key, "Skipping S3 object key containing dot traversal segment");
                        continue;
                    }
                    let cached = state
                        .as_ref()
                        .map(|state| state.cached(key, &object_version(&obj)))
                        .transpose()?
                        .flatten();
                    let data = if let Some(data) = cached {
                        data
                    } else {
                        let response = match client.get_object(bucket, key).await {
                            Ok(response) => response,
                            Err(S3GetError::Api(api_err))
                                if api_err.code.as_deref() == Some("NoSuchKey")
                                    || api_err.status == 404 =>
                            {
                                warn!(object = %key, "S3 object disappeared after listing; skipping it until the next scan");
                                continue;
                            }
                            Err(S3GetError::Api(api_err)) => {
                                return Err(api_err)
                                    .with_context(|| format!("Failed to fetch object {key}"));
                            }
                            Err(S3GetError::Other(err)) => {
                                return Err(err)
                                    .with_context(|| format!("Failed to fetch object {key}"));
                            }
                        };
                        if max_object_bytes.is_some_and(|limit| {
                            response.content_length().is_some_and(|len| len > limit)
                        }) {
                            continue;
                        }
                        let Some(data) = read_body(response, max_object_bytes).await? else {
                            continue;
                        };
                        data
                    };
                    if let Some(state) = &mut state {
                        state.store(key, object_version(&obj), &data)?;
                    }
                    visitor(key.clone(), data)?;
                }
            }

            // Continue or finish pagination
            if resp.is_truncated {
                let next = resp
                    .next_continuation_token
                    .context("Truncated S3 listing has no continuation token")?;
                anyhow::ensure!(
                    seen_tokens.insert(next.clone()),
                    "S3 listing repeated a continuation token"
                );
                continuation_token = Some(next);
            } else {
                if let Some(state) = &mut state {
                    state.finish_page(prefix, None)?;
                }
                break;
            }
            if let Some(state) = &mut state {
                state.finish_page(prefix, continuation_token.clone())?;
            }
        }
    }

    if !pending_replay.is_empty()
        && let Some(cache) = &state
    {
        let probe_prefix = prefixes.first().map(String::as_str).unwrap_or("");
        list_objects_with_redirect_retry(
            &mut client,
            bucket,
            probe_prefix,
            None,
            endpoint,
            &mut region_redirected,
        )
        .await
        .context("Failed to verify bucket access before replaying cached objects")?;
        for key in std::mem::take(&mut pending_replay) {
            visitor(key.clone(), cache.read(&key)?)?;
        }
    }

    if let Some(state) = &mut state {
        state.finish()?;
    }

    Ok(())
}

async fn list_objects_with_redirect_retry(
    client: &mut S3Client,
    bucket: &str,
    prefix: &str,
    continuation_token: Option<&str>,
    endpoint: Option<&str>,
    region_redirected: &mut bool,
) -> Result<ListObjectsPage> {
    loop {
        match client.list_objects_v2(bucket, prefix, continuation_token).await {
            Ok(resp) => return Ok(resp),
            Err(err) => {
                if let Some(api_err) = err.downcast_ref::<S3ApiError>()
                    && api_err.code.as_deref() == Some("PermanentRedirect")
                    && !*region_redirected
                {
                    *region_redirected = true;
                    let region_str = match api_err.bucket_region.clone() {
                        Some(region) => Some(region),
                        // Never leak custom-endpoint bucket names to public s3.amazonaws.com.
                        None if endpoint.is_some() => None,
                        None => {
                            let url = format!("https://{bucket}.s3.amazonaws.com");
                            let head = reqwest::Client::builder()
                                .redirect(reqwest::redirect::Policy::none())
                                .resource_connect_timeout(Duration::from_secs(30))
                                .resource_timeout(Duration::from_secs(30))
                                .build()
                                .context("Failed to build S3 region lookup HTTP client")?
                                .head(&url)
                                .send()
                                .await
                                .context("Failed to HEAD bucket for region")?;
                            extract_bucket_region(head.headers())
                        }
                    };

                    if let Some(region_str) = region_str {
                        // Retain the original credential provider, including assumed roles.
                        client.region = region_str;
                        // Retry the same scoped page in the correct region.
                        continue;
                    }
                }

                // Any other error is fatal
                return Err(err);
            }
        }
    }
}

async fn read_body(mut response: reqwest::Response, limit: Option<u64>) -> Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.context("Failed to read S3 object body")? {
        if limit.is_some_and(|limit| data.len() as u64 + chunk.len() as u64 > limit) {
            return Ok(None);
        }
        data.extend_from_slice(&chunk);
    }
    Ok(Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param, query_param_is_missing},
    };

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn client(server: &MockServer) -> S3Client {
        S3Client::new(
            "us-east-1".into(),
            Some(server.uri()),
            true,
            Some(SharedCredentialsProvider::new(Credentials::new(
                "test", "test", None, None, "test",
            ))),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn checkpoint_resumes_scopes_and_incremental_downloads_preserve_complete_results() {
        let server = MockServer::start().await;
        let directory = tempfile::tempdir().unwrap();
        let filters = S3ObjectFilters {
            include_prefixes: strings(&["configs/", "deploy/"]),
            ..Default::default()
        };
        Mock::given(method("GET")).and(path("/bucket/")).and(query_param("prefix", "configs/"))
            .and(query_param_is_missing("continuation-token"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>next</NextContinuationToken><Contents><Key>configs/first.env</Key><ETag>v1</ETag></Contents></ListBucketResult>"))
            .expect(1).mount(&server).await;
        Mock::given(method("GET"))
            .and(path("/bucket/configs/first.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string("first secret"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(query_param("continuation-token", "next"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_string("<Error><Code>AccessDenied</Code></Error>"),
            )
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            visit_with_client_cached(
                client(&server),
                "bucket",
                &filters,
                Some(directory.path()),
                None,
                Some(&server.uri()),
                |_, _| Ok(())
            )
            .await
            .is_err()
        );
        server.verify().await;
        server.reset().await;

        Mock::given(method("GET")).and(path("/bucket/")).and(query_param("prefix", "configs/"))
            .and(query_param("continuation-token", "next"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>configs/second.env</Key><ETag>v1</ETag></Contents></ListBucketResult>"))
            .expect(1).mount(&server).await;
        Mock::given(method("GET"))
            .and(path("/bucket/configs/second.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string("second secret"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/bucket/"))
            .and(query_param("prefix", "deploy/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let mut replayed = Vec::new();
        visit_with_client_cached(
            client(&server),
            "bucket",
            &filters,
            Some(directory.path()),
            None,
            Some(&server.uri()),
            |key, bytes| {
                replayed.push((key, bytes));
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            replayed,
            vec![
                ("configs/first.env".into(), b"first secret".to_vec()),
                ("configs/second.env".into(), b"second secret".to_vec())
            ]
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
        server.verify().await;
        server.reset().await;

        // A completed run lists afresh, downloads only a changed version, and
        // excludes deleted objects from the new report.
        Mock::given(method("GET")).and(path("/bucket/")).and(query_param("prefix", "configs/"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>configs/first.env</Key><ETag>v1</ETag></Contents><Contents><Key>configs/second.env</Key><ETag>v2</ETag></Contents></ListBucketResult>"))
            .expect(1).mount(&server).await;
        Mock::given(method("GET"))
            .and(path("/bucket/configs/second.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string("changed secret"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/bucket/"))
            .and(query_param("prefix", "deploy/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let mut current = Vec::new();
        visit_with_client_cached(
            client(&server),
            "bucket",
            &filters,
            Some(directory.path()),
            None,
            Some(&server.uri()),
            |key, bytes| {
                current.push((key, bytes));
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            current,
            vec![
                ("configs/first.env".into(), b"first secret".to_vec()),
                ("configs/second.env".into(), b"changed secret".to_vec())
            ]
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn limits_listed_and_streamed_sizes_and_skips_only_empty_directory_markers() {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let filters = S3ObjectFilters::default();
        let policy = (&filters, Some(10u64));
        let test_client = client(&server);
        let auth_scope = test_client.cache_auth_scope(None, None).await.unwrap();
        let old_version = ObjectVersion { identity: Some("old".into()), ..Default::default() };
        {
            let mut cache =
                ObjectCache::open_scoped(root.path(), "s3://bucket", &auth_scope, &policy).unwrap();
            cache.store("deleted", old_version.clone(), b"old").unwrap();
            cache.finish_page("", None).unwrap();
            cache.finish().unwrap();
        }
        Mock::given(path("/bucket/"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>listed-large</Key><Size>11</Size></Contents><Contents><Key>understated</Key><Size>1</Size></Contents><Contents><Key>payload/</Key><Size>3</Size></Contents><Contents><Key>marker/</Key><Size>0</Size></Contents><Contents><Key>deleted</Key><Size>3</Size></Contents><Contents><Key>raw-deleted</Key><Size>3</Size></Contents><Contents><Key>boundary</Key><Size>10</Size></Contents></ListBucketResult>"))
            .expect(1).mount(&server).await;
        for (key, data) in
            [("understated", "01234567890"), ("payload/", "key"), ("boundary", "0123456789")]
        {
            Mock::given(path(format!("/bucket/{key}")))
                .respond_with(ResponseTemplate::new(200).set_body_string(data))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(path("/bucket/deleted"))
            .respond_with(
                ResponseTemplate::new(404).set_body_string("<Error><Code>NoSuchKey</Code></Error>"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/bucket/raw-deleted"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let mut seen = Vec::new();
        visit_with_client_cached(
            client(&server),
            "bucket",
            &filters,
            Some(root.path()),
            Some(10),
            None,
            |key, data| {
                seen.push((key, data));
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            seen,
            [("payload/".into(), b"key".to_vec()), ("boundary".into(), b"0123456789".to_vec())]
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 6);
        let cache =
            ObjectCache::open_scoped(root.path(), "s3://bucket", &auth_scope, &policy).unwrap();
        assert!(cache.cached("deleted", &old_version).unwrap().is_none());
        // Exercise the streaming guard independently of HTTP Content-Length preflight.
        let make_response = |bytes: &'static [u8]| {
            reqwest::Response::from(http::Response::new(reqwest::Body::from(bytes)))
        };
        assert!(read_body(make_response(b"1234"), Some(3)).await.unwrap().is_none());
        assert_eq!(read_body(make_response(b"123"), Some(3)).await.unwrap().unwrap(), b"123");
    }

    #[tokio::test]
    async fn matching_bucket_names_and_etags_on_different_endpoints_do_not_share_content() {
        let root = tempfile::tempdir().unwrap();
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        for (server, body) in [(&first, "first endpoint"), (&second, "second endpoint")] {
            Mock::given(path("/bucket/"))
                .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>key</Key><ETag>v1</ETag></Contents></ListBucketResult>"))
                .expect(1).mount(server).await;
            Mock::given(path("/bucket/key"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .expect(1)
                .mount(server)
                .await;
            let mut seen = Vec::new();
            visit_with_client_cached(
                client(server),
                "bucket",
                &S3ObjectFilters::default(),
                Some(root.path()),
                None,
                Some(&server.uri()),
                |_, bytes| {
                    seen.push(bytes);
                    Ok(())
                },
            )
            .await
            .unwrap();
            assert_eq!(seen, [body.as_bytes().to_vec()]);
            server.verify().await;
        }
    }

    #[test]
    fn endpoint_identity_respects_sdk_override_precedence_without_persisting_credentials() {
        #[derive(Debug)]
        struct ServiceEndpoint;
        impl aws_types::service_config::LoadServiceConfig for ServiceEndpoint {
            fn load_config(
                &self,
                key: aws_types::service_config::ServiceConfigKey<'_>,
            ) -> Option<String> {
                assert_eq!(key.service_id(), "S3");
                assert_eq!(key.env(), "AWS_ENDPOINT_URL");
                assert_eq!(key.profile(), "endpoint_url");
                Some("https://service.example".into())
            }
        }
        let config = aws_types::SdkConfig::builder()
            .endpoint_url("https://global.example")
            .service_config(ServiceEndpoint)
            .build();
        assert_eq!(configured_endpoint(&config).as_deref(), Some("https://service.example"));
        let mut builder = config.to_builder();
        builder.insert_origin("endpoint_url", aws_types::origin::Origin::shared_config());
        assert_eq!(
            configured_endpoint(&builder.build()).as_deref(),
            Some("https://global.example")
        );
        let source =
            cache_source("bucket", Some("https://user:secret@custom.example/path?token=hidden"));
        assert!(!source.contains("secret"));
        assert!(!source.contains("hidden"));
        assert_ne!(source, cache_source("bucket", Some("https://other.example")));
    }

    #[tokio::test]
    async fn different_credentials_and_anonymous_do_not_share_or_replay_cached_objects() {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let filters = S3ObjectFilters::default();

        // Principal A completes page 1 and fails on page 2, leaving a checkpoint in root.
        Mock::given(path("/bucket/"))
            .and(query_param_is_missing("continuation-token"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>p2</NextContinuationToken><Contents><Key>secret.env</Key><ETag>v1</ETag></Contents></ListBucketResult>",
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/bucket/secret.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string("principal-a-secret"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/bucket/"))
            .and(query_param("continuation-token", "p2"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;

        let creds_a = SharedCredentialsProvider::new(Credentials::new(
            "AKIAEXAMPLEAAAAAAAAA",
            "secret-a",
            None,
            None,
            "test",
        ));
        let client_a =
            S3Client::new("us-east-1".into(), Some(server.uri()), true, Some(creds_a)).unwrap();
        assert!(
            visit_with_client_cached(
                client_a.clone(),
                "bucket",
                &filters,
                Some(root.path()),
                None,
                Some(&server.uri()),
                |_, _| Ok(()),
            )
            .await
            .is_err()
        );
        server.verify().await;
        server.reset().await;

        // 1) Even principal A must not replay cached objects when listing fails (403).
        Mock::given(path("/bucket/"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;
        let mut replayed = Vec::new();
        assert!(
            visit_with_client_cached(
                client_a,
                "bucket",
                &filters,
                Some(root.path()),
                None,
                Some(&server.uri()),
                |k, _| {
                    replayed.push(k);
                    Ok(())
                },
            )
            .await
            .is_err()
        );
        assert!(replayed.is_empty(), "cached objects must not replay before listing succeeds");
        server.verify().await;
        server.reset().await;

        // 2) Anonymous and principal B get isolated cache namespaces and cannot see principal A's cached objects.
        Mock::given(path("/bucket/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            ))
            .expect(2)
            .mount(&server)
            .await;
        let anon_client =
            S3Client::new("us-east-1".into(), Some(server.uri()), true, None).unwrap();
        let mut seen = Vec::new();
        visit_with_client_cached(
            anon_client,
            "bucket",
            &filters,
            Some(root.path()),
            None,
            Some(&server.uri()),
            |k, _| {
                seen.push(k);
                Ok(())
            },
        )
        .await
        .unwrap();
        visit_with_client_cached(
            client(&server),
            "bucket",
            &filters,
            Some(root.path()),
            None,
            Some(&server.uri()),
            |k, _| {
                seen.push(k);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert!(seen.is_empty());
        server.verify().await;
    }

    #[test]
    fn scopes_collapse_duplicates_and_nested_prefixes() {
        let filters = S3ObjectFilters {
            include_prefixes: strings(&[
                "deploy/",
                "configs/generated/",
                "configs/",
                "configs/",
                "skip/",
            ]),
            exclude_prefixes: strings(&["skip/"]),
            ..Default::default()
        };
        assert_eq!(filters.listing_prefixes(None), strings(&["configs/", "deploy/"]));
        assert_eq!(S3ObjectFilters::default().listing_prefixes(None), strings(&[""]));
    }

    #[tokio::test]
    async fn list_objects_v2_percent_encodes_spaces_in_prefix_as_rfc3986() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/bucket/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            ))
            .expect(1)
            .mount(&server)
            .await;

        let s3 = client(&server);
        s3.list_objects_v2("bucket", "my folder/a+b/", Some("tok en+1")).await.unwrap();
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        let raw_query = reqs[0].url.query().unwrap();
        assert!(
            raw_query.contains("prefix=my%20folder%2Fa%2Bb%2F"),
            "expected RFC 3986 %20/%2B encoding in query, got: {raw_query}"
        );
        assert!(
            raw_query.contains("continuation-token=tok%20en%2B1"),
            "expected RFC 3986 %20/%2B encoding for continuation-token, got: {raw_query}"
        );
        assert!(!raw_query.contains('+'), "query must not encode space as '+': {raw_query}");
    }

    #[test]
    fn filters_use_literal_prefixes_and_case_insensitive_final_extensions() {
        let filters = S3ObjectFilters {
            include_prefixes: strings(&["configs/"]),
            exclude_prefixes: strings(&["configs/generated/"]),
            include_extensions: strings(&[".json", "env", "YAML"]),
            exclude_extensions: strings(&["yaml"]),
        };
        for key in ["configs/settings.JSON", "configs/.env"] {
            assert!(filters.matches(key), "{key}");
        }
        for key in [
            "configs/generated/key.json",
            "configs/key.yaml",
            "Configs/key.json",
            "other/key.json",
            "configs/a.json.bak",
            "configs/",
            "configs/README",
        ] {
            assert!(!filters.matches(key), "{key}");
        }
    }

    #[tokio::test]
    async fn scoped_pagination_filters_before_get_and_does_not_duplicate_objects() {
        let server = MockServer::start().await;
        let filters = S3ObjectFilters {
            include_prefixes: strings(&["configs/", "configs/nested/", "deploy/"]),
            exclude_prefixes: strings(&["configs/generated/"]),
            include_extensions: strings(&["json", ".env"]),
            ..Default::default()
        };
        Mock::given(method("GET")).and(path("/bucket/")).and(query_param("prefix", "configs/"))
            .and(query_param_is_missing("continuation-token"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>page2</NextContinuationToken><Contents><Key>configs/key.json</Key></Contents><Contents><Key>configs/generated/key.json</Key></Contents><Contents><Key>configs/image.png</Key></Contents></ListBucketResult>"))
            .expect(1).mount(&server).await;
        Mock::given(method("GET")).and(path("/bucket/")).and(query_param("prefix", "configs/"))
            .and(query_param("continuation-token", "page2"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>configs/nested/.env</Key></Contents><Contents><Key>configs/vendor/secret.json</Key></Contents><Contents><Key>configs/nested/package-lock.json</Key></Contents></ListBucketResult>"))
            .expect(1).mount(&server).await;
        Mock::given(method("GET")).and(path("/bucket/")).and(query_param("prefix", "deploy/"))
            .and(query_param_is_missing("continuation-token"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>deploy/key.json</Key></Contents></ListBucketResult>"))
            .expect(1).mount(&server).await;
        for key in ["configs/key.json", "configs/nested/.env", "deploy/key.json"] {
            Mock::given(method("GET"))
                .and(path(format!("/bucket/{key}")))
                .respond_with(ResponseTemplate::new(200).set_body_string("secret fixture"))
                .expect(1)
                .mount(&server)
                .await;
        }
        let mut keys = Vec::new();
        visit_with_client_cached_dyn(
            client(&server),
            "bucket",
            &filters,
            ObjectScanOptions {
                exclusions: &strings(&["vendor/", "package-lock.json"]),
                ..Default::default()
            },
            None,
            None,
            None,
            &mut |key, bytes| {
                assert_eq!(bytes, b"secret fixture");
                keys.push(key);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(keys, strings(&["configs/key.json", "configs/nested/.env", "deploy/key.json"]));
        assert_eq!(server.received_requests().await.unwrap().len(), 6);
    }

    #[tokio::test]
    async fn malformed_pagination_and_access_denial_fail_clearly() {
        for body in [
            "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>",
            "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>same</NextContinuationToken></ListBucketResult>",
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/bucket/"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&server)
                .await;
            assert!(
                visit_with_client(
                    client(&server),
                    "bucket",
                    &S3ObjectFilters::default(),
                    |_, _| Ok(())
                )
                .await
                .is_err()
            );
            assert!(server.received_requests().await.unwrap().len() <= 2);
        }
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_string("<Error><Code>AccessDenied</Code></Error>"),
            )
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            visit_with_client(
                client(&server),
                "bucket",
                &S3ObjectFilters::default(),
                |_, _| Ok(())
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn permanent_redirect_uses_response_region_header_and_avoids_public_head_for_custom_endpoint()
     {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/bucket/"))
            .respond_with(
                ResponseTemplate::new(301)
                    .insert_header("x-amz-bucket-region", "eu-west-1")
                    .set_body_string("<Error><Code>PermanentRedirect</Code></Error>"),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/bucket/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            ))
            .expect(1)
            .mount(&server)
            .await;

        let endpoint = server.uri();
        visit_with_client_cached(
            client(&server),
            "bucket",
            &S3ObjectFilters::default(),
            None,
            None,
            Some(endpoint.as_str()),
            |_, _| Ok(()),
        )
        .await
        .unwrap();

        let no_header_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/private-bucket/"))
            .respond_with(
                ResponseTemplate::new(301)
                    .set_body_string("<Error><Code>PermanentRedirect</Code></Error>"),
            )
            .expect(1)
            .mount(&no_header_server)
            .await;
        let custom_endpoint = no_header_server.uri();
        assert!(
            visit_with_client_cached(
                client(&no_header_server),
                "private-bucket",
                &S3ObjectFilters::default(),
                None,
                None,
                Some(custom_endpoint.as_str()),
                |_, _| Ok(()),
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn traversal_keys_are_skipped_and_never_requested() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/bucket/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<ListBucketResult><IsTruncated>false</IsTruncated>\
                 <Contents><Key>configs/../../victim</Key><Size>6</Size></Contents>\
                 <Contents><Key>configs/%2e%2e/victim2</Key><Size>6</Size></Contents>\
                 <Contents><Key>configs/safe.env</Key><Size>4</Size></Contents>\
                 </ListBucketResult>",
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/bucket/configs/safe.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string("good"))
            .expect(1)
            .mount(&server)
            .await;

        let mut seen = Vec::new();
        visit_with_client(client(&server), "bucket", &S3ObjectFilters::default(), |key, _| {
            seen.push(key);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(seen, vec!["configs/safe.env"]);
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        assert!(client(&server).get_object("bucket", "a/../b").await.is_err());
    }

    #[test]
    fn parse_list_objects_v2_rejects_excessive_entries_per_page() {
        let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
        for i in 0..=S3_MAX_PAGE_ENTRIES {
            xml.push_str(&format!("<Contents><Key>k{i}</Key></Contents>"));
        }
        xml.push_str("</ListBucketResult>");
        assert!(parse_list_objects_v2(xml.as_bytes()).is_err());
    }
}

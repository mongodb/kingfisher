//! AWS credential validation via STS GetCallerIdentity.
//!
//! This module provides functionality to validate AWS access keys by making
//! an STS GetCallerIdentity call.

use super::limits::timeout;
use kingfisher_core::ValidationOutcome;
use std::{
    collections::HashSet,
    sync::{LazyLock, OnceLock, RwLock},
    time::Duration,
};

use anyhow::{Result, anyhow};
use aws_credential_types::{
    Credentials,
    provider::{ProvideCredentials, SharedCredentialsProvider},
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        http::{
            HttpClient, HttpConnector, HttpConnectorFuture, HttpConnectorSettings,
            SharedHttpClient, SharedHttpConnector, http_client_fn,
        },
        orchestrator::{HttpRequest, HttpResponse},
        result::ConnectorError,
        runtime_components::{RuntimeComponents, RuntimeComponentsBuilder},
    },
};
use aws_smithy_types::body::SdkBody;
use aws_smithy_types::config_bag::ConfigBag;
use aws_types::{SdkConfig, region::Region, service_config::ServiceConfigKey};
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http::{
    StatusCode,
    header::{CONTENT_TYPE, HeaderName, HeaderValue, USER_AGENT},
};
use http_body_util::BodyExt;
use rand::{RngExt, rng};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::{sync::Semaphore, time::sleep};

use super::GLOBAL_USER_AGENT;

static AWS_VALIDATION_SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();
static AWS_REQWEST_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static AWS_NO_TIMEOUT_REQWEST_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

const AWS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
const AWS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const AWS_IDENTITY_MAX_ATTEMPTS: usize = 3;
const AWS_DEFAULT_REGION: &str = "us-east-1";

/// Built-in list of known canary/honeypot AWS account IDs that should be skipped.
const BUILTIN_SKIP_ACCOUNT_IDS: &[&str] = &[
    "052310077262",
    "171436882533",
    "528757803018",
    "534261010715",
    "538784191382",
    "595918472158",
    "729780141977",
    "893192397702",
    "992382622183",
];

static AWS_SKIP_ACCOUNT_IDS: LazyLock<RwLock<HashSet<String>>> = LazyLock::new(|| {
    let mut set = HashSet::new();
    set.extend(BUILTIN_SKIP_ACCOUNT_IDS.iter().map(|id| id.to_string()));
    RwLock::new(set)
});

fn aws_reqwest_client() -> &'static reqwest::Client {
    if super::limits::NetworkLimits::current().no_timeouts {
        AWS_NO_TIMEOUT_REQWEST_CLIENT.get_or_init(|| {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("failed to build shared AWS reqwest client")
        })
    } else {
        AWS_REQWEST_CLIENT.get_or_init(|| {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(AWS_CONNECT_TIMEOUT)
                .build()
                .expect("failed to build shared AWS reqwest client")
        })
    }
}

const MAX_AWS_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

async fn read_bounded_reqwest_bytes(mut resp: reqwest::Response) -> Result<Bytes> {
    if let Some(len) = resp.content_length()
        && len > MAX_AWS_RESPONSE_BYTES as u64
    {
        return Err(anyhow!("AWS response exceeded {MAX_AWS_RESPONSE_BYTES} byte limit"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > MAX_AWS_RESPONSE_BYTES {
            return Err(anyhow!("AWS response exceeded {MAX_AWS_RESPONSE_BYTES} byte limit"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(out))
}

fn is_definitive_sts_auth_rejection(err: &AwsQueryError) -> bool {
    let AwsQueryError::Service { status, code, .. } = err else {
        return false;
    };
    if !matches!(status.as_u16(), 400 | 401 | 403) {
        return false;
    }
    matches!(
        code.as_deref(),
        Some(
            "InvalidClientTokenId"
                | "SignatureDoesNotMatch"
                | "UnrecognizedClientException"
                | "IncompleteSignature"
                | "ExpiredToken"
                | "ExpiredTokenException"
                | "InvalidAccessKeyId"
                | "AuthFailure"
                | "MissingAuthenticationToken"
        )
    )
}

#[derive(Debug, Clone)]
struct ReqwestSmithyConnector {
    read_timeout: Option<Duration>,
}

impl HttpConnector for ReqwestSmithyConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let no_timeouts = super::limits::NetworkLimits::current().no_timeouts;
        let client = aws_reqwest_client().clone();
        let read_timeout = if no_timeouts { None } else { self.read_timeout };
        HttpConnectorFuture::new(async move {
            let method = reqwest::Method::from_bytes(request.method().as_bytes())
                .map_err(|err| ConnectorError::user(Box::new(err)))?;
            let url = request.uri().to_string();
            let mut req_builder = client.request(method, &url);
            for (name, value) in request.headers().iter() {
                if name.eq_ignore_ascii_case("host") {
                    continue;
                }
                req_builder = req_builder.header(name, value);
            }
            if let Some(t) = read_timeout {
                req_builder = req_builder.timeout(t);
            }

            let body_bytes = if let Some(bytes) = request.body().bytes() {
                Bytes::copy_from_slice(bytes)
            } else {
                request
                    .into_body()
                    .collect()
                    .await
                    .map_err(|err| ConnectorError::other(err, None))?
                    .to_bytes()
            };
            if !body_bytes.is_empty() {
                req_builder = req_builder.body(body_bytes);
            }

            let resp = req_builder.send().await.map_err(|err| {
                if err.is_timeout() {
                    ConnectorError::timeout(Box::new(err))
                } else if err.is_connect() {
                    ConnectorError::io(Box::new(err)).never_connected()
                } else {
                    ConnectorError::io(Box::new(err))
                }
            })?;

            let status_u16 = resp.status().as_u16();
            let headers = resp.headers().clone();
            let resp_bytes = read_bounded_reqwest_bytes(resp)
                .await
                .map_err(|err| ConnectorError::io(Box::new(std::io::Error::other(err))))?;

            let smithy_status = aws_smithy_runtime_api::http::StatusCode::try_from(status_u16)
                .map_err(|err| ConnectorError::other(Box::new(err), None))?;
            let mut out = HttpResponse::new(smithy_status, SdkBody::from(resp_bytes));
            for (name, value) in headers.iter() {
                if let Ok(val_str) = value.to_str() {
                    out.headers_mut().append(name.as_str().to_string(), val_str.to_string());
                }
            }
            Ok(out)
        })
    }
}

/// Shared reqwest-backed `SharedHttpClient` for AWS Smithy runtime callers.
#[doc(hidden)]
pub fn shared_smithy_http_client() -> SharedHttpClient {
    http_client_fn(|settings, _rc| {
        SharedHttpConnector::new(ReqwestSmithyConnector { read_timeout: settings.read_timeout() })
    })
}

fn build_base_config(credentials: Credentials) -> SdkConfig {
    build_base_config_with_region(credentials, AWS_DEFAULT_REGION)
}

fn build_base_config_with_region(credentials: Credentials, region: &str) -> SdkConfig {
    SdkConfig::builder()
        .region(Region::new(region.to_owned()))
        .credentials_provider(SharedCredentialsProvider::new(credentials))
        .build()
}

fn extract_account_id(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.len() == 12 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Some(trimmed.to_string());
    }

    static ACCOUNT_ID_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(\d{12})").expect("valid regex"));
    ACCOUNT_ID_RE.captures(trimmed).and_then(|caps| caps.get(1)).map(|m| m.as_str().to_string())
}

/// Set the maximum number of concurrent AWS validations. Call before first use.
pub fn set_aws_validation_concurrency(max: usize) {
    AWS_VALIDATION_SEMAPHORE.set(Semaphore::new(max)).ok();
}

fn aws_validation_semaphore() -> &'static Semaphore {
    AWS_VALIDATION_SEMAPHORE.get_or_init(|| Semaphore::new(15))
}

/// Configure the list of AWS account IDs to skip during validation.
///
/// This is useful for skipping known canary/honeypot accounts.
pub fn set_aws_skip_account_ids<I, S>(ids: I)
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut guard = match AWS_SKIP_ACCOUNT_IDS.write() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.clear();

    guard.extend(BUILTIN_SKIP_ACCOUNT_IDS.iter().map(|id| id.to_string()));

    for raw in ids.into_iter() {
        let value = raw.into();
        if value.trim().is_empty() {
            continue;
        }
        if let Some(normalized) = extract_account_id(&value) {
            guard.insert(normalized);
        } else {
            tracing::warn!("Ignoring invalid AWS account ID in skip list: {value}");
        }
    }
}

/// Check if an AWS access key should be skipped based on the skip list.
///
/// Returns `Some(account_id)` if the key should be skipped.
pub fn should_skip_aws_validation(access_key_id: &str) -> Option<String> {
    let guard = AWS_SKIP_ACCOUNT_IDS.read().ok()?;
    if guard.is_empty() {
        return None;
    }

    let account = aws_key_to_account_number(access_key_id).ok()?;
    if guard.contains(&account) { Some(account) } else { None }
}

/// Generate a standardized cache key for AWS validation attempts.
pub fn generate_aws_cache_key(
    aws_access_key_id: &str,
    aws_secret_access_key: &str,
    session_token: Option<&str>,
) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(aws_access_key_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(aws_secret_access_key.as_bytes());
    if let Some(session_token) = session_token {
        hasher.update(b"\0");
        hasher.update(session_token.as_bytes());
    }
    format!("AWS:{}", hex::encode(hasher.finalize()))
}

/// Validate AWS credentials format before attempting validation.
pub fn validate_aws_credentials_input(access_key_id: &str, secret_key: &str) -> Result<(), String> {
    // Validate access key ID format (20 chars, usable AWS access-key prefixes including STS)
    if access_key_id.len() != 20 {
        return Err("Invalid AWS access key ID format".to_string());
    }
    if !access_key_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("AWS access key ID contains invalid characters".to_string());
    }
    let prefix = &access_key_id[..4];
    // IAM principal IDs (for example AIDA/AROA) are deliberately rejected here:
    // they are not usable access-key IDs for STS credential validation.
    let valid_prefix = matches!(prefix, "AKIA" | "ASIA") || prefix.starts_with("A3T");
    if !valid_prefix {
        return Err("Invalid AWS access key ID format".to_string());
    }
    // Validate secret key format (should be at least 40 chars)
    if secret_key.len() < 40 {
        return Err("Invalid AWS secret key format".to_string());
    }

    Ok(())
}

fn is_transient_read_response(code: Option<&str>, status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
        || code.is_some_and(|code| {
            code.contains("Throttl")
                || matches!(
                    code,
                    "InternalError"
                        | "InternalErrorException"
                        | "InternalFailure"
                        | "InternalFailureException"
                        | "RequestTimeout"
                        | "RequestTimeoutException"
                        | "ServiceUnavailable"
                        | "ServiceUnavailableException"
                )
        })
}

fn is_query_error_transient(error: &AwsQueryError) -> bool {
    match error {
        AwsQueryError::Service { status, code, .. } => {
            is_transient_read_response(code.as_deref(), *status)
        }
        AwsQueryError::Transport(_) => true,
        AwsQueryError::Construction(_) => false,
    }
}

/// IAM operation to use when revoking an AWS access key.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AwsRevocationAction {
    /// Disable the key while retaining it on the IAM user.
    #[default]
    Deactivate,
    /// Permanently delete the key.
    Delete,
}

impl std::fmt::Display for AwsRevocationAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Deactivate => "deactivate",
            Self::Delete => "delete",
        })
    }
}

/// Credentials that sign the IAM revocation request.
#[derive(Clone, Copy, Default)]
#[non_exhaustive]
pub enum AwsRevocationCredentials<'a> {
    /// Sign with the discovered access key itself.
    #[default]
    SelfCredentials,
    /// Sign with an explicitly supplied SDK configuration, such as an incident-response profile.
    Responder(&'a SdkConfig),
}

impl std::fmt::Debug for AwsRevocationCredentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SelfCredentials => f.write_str("SelfCredentials"),
            Self::Responder(_) => f.write_str("Responder(..)"),
        }
    }
}

/// Identifies which credentials signed an AWS revocation request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AwsRevocationActor {
    /// The discovered credential signed its own deactivation request.
    SelfCredentials,
    /// Separately supplied responder credentials signed the request.
    Responder,
}

impl std::fmt::Display for AwsRevocationActor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SelfCredentials => "self_credentials",
            Self::Responder => "responder",
        })
    }
}

/// Options for detailed AWS access-key revocation.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct AwsRevocationOptions<'a> {
    /// IAM operation to perform. Deactivation is the safe default.
    pub action: AwsRevocationAction,
    /// Credentials that sign the IAM request.
    pub credentials: AwsRevocationCredentials<'a>,
    /// Target IAM user name. With self credentials, it must match the STS-resolved identity.
    pub target_user_name: Option<&'a str>,
    /// Explicit AWS region used for STS and IAM endpoint resolution.
    ///
    /// When omitted, responder credentials retain their configured region and self credentials
    /// use `us-east-1`. Select a region in the target partition for AWS GovCloud or AWS China.
    pub region: Option<&'a str>,
    /// Timeout applied independently to each STS lookup and IAM mutation attempt.
    pub attempt_timeout: Duration,
}

impl<'a> Default for AwsRevocationOptions<'a> {
    fn default() -> Self {
        Self {
            action: AwsRevocationAction::default(),
            credentials: AwsRevocationCredentials::default(),
            target_user_name: None,
            region: None,
            attempt_timeout: AWS_ATTEMPT_TIMEOUT,
        }
    }
}

impl<'a> AwsRevocationOptions<'a> {
    /// Construct options that use separately supplied responder credentials.
    pub fn responder(config: &'a SdkConfig) -> Self {
        Self { credentials: AwsRevocationCredentials::Responder(config), ..Self::default() }
    }

    /// Select the IAM action to perform.
    pub fn with_action(mut self, action: AwsRevocationAction) -> Self {
        self.action = action;
        self
    }

    /// Supply the IAM user that owns the target key.
    pub fn with_target_user_name(mut self, user_name: &'a str) -> Self {
        self.target_user_name = Some(user_name);
        self
    }

    /// Select the AWS region used to resolve STS and IAM endpoints.
    pub fn with_region(mut self, region: &'a str) -> Self {
        self.region = Some(region);
        self
    }

    /// Set the timeout for each individual AWS request.
    ///
    /// A zero duration is rejected before any network request is made.
    pub fn with_attempt_timeout(mut self, attempt_timeout: Duration) -> Self {
        self.attempt_timeout = attempt_timeout;
        self
    }
}

fn effective_revocation_region(
    options: &AwsRevocationOptions<'_>,
) -> std::result::Result<String, &'static str> {
    let explicit_region = match options.region.map(str::trim) {
        Some("") => return Err("AWS revocation region must not be empty"),
        region => region,
    };
    let configured_responder_region = match options.credentials {
        AwsRevocationCredentials::Responder(config) => {
            config.region().map(|region| region.as_ref())
        }
        AwsRevocationCredentials::SelfCredentials => None,
    };
    let region = explicit_region.or(configured_responder_region).unwrap_or(AWS_DEFAULT_REGION);
    let parts: Vec<_> = region.split('-').collect();
    if parts.len() < 3
        || parts[0].len() != 2
        || !parts[..parts.len() - 1]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase()))
        || !parts
            .last()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("AWS revocation region has an invalid format");
    }
    Ok(region.to_string())
}

/// Semantic outcome of an AWS access-key revocation attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AwsRevocationStatus {
    /// AWS confirmed that the requested IAM mutation succeeded.
    Succeeded,
    /// The signing principal was not authorized or its credentials were rejected.
    NotAuthorized,
    /// The target user or access key did not exist.
    NotFound,
    /// The credential or caller type cannot be revoked through this API.
    Unsupported,
    /// The operation failed before AWS could perform the mutation.
    Failed,
    /// The mutation might have reached AWS, so its outcome must be verified before retrying.
    Unknown,
}

impl std::fmt::Display for AwsRevocationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Succeeded => "succeeded",
            Self::NotAuthorized => "not_authorized",
            Self::NotFound => "not_found",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        })
    }
}

/// Detailed result of an AWS access-key revocation attempt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct AwsRevocationResult {
    /// Semantic outcome of the attempt.
    pub status: AwsRevocationStatus,
    /// IAM operation that was requested.
    pub action: AwsRevocationAction,
    /// Credentials that signed (or would have signed) the request.
    pub actor: AwsRevocationActor,
    /// Human-readable explanation suitable for logs and CLI output.
    pub message: String,
    /// Target AWS account, when it could be determined.
    pub account_id: Option<String>,
    /// Target IAM user, when it could be determined.
    pub user_name: Option<String>,
    /// AWS service error code, when AWS returned one.
    pub error_code: Option<String>,
    /// AWS request ID, when AWS returned one.
    pub request_id: Option<String>,
}

impl AwsRevocationResult {
    /// Whether AWS confirmed the requested IAM mutation.
    pub fn succeeded(&self) -> bool {
        self.status == AwsRevocationStatus::Succeeded
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AwsAccessKeyKind {
    LongTerm,
    Temporary,
    Unknown,
}

fn classify_access_key(access_key_id: &str) -> AwsAccessKeyKind {
    if access_key_id.len() != 20
        || !access_key_id.chars().all(|character| character.is_ascii_alphanumeric())
    {
        return AwsAccessKeyKind::Unknown;
    }

    if access_key_id.starts_with("ASIA") {
        AwsAccessKeyKind::Temporary
    } else if access_key_id.starts_with("AKIA") || access_key_id.starts_with("A3T") {
        AwsAccessKeyKind::LongTerm
    } else {
        AwsAccessKeyKind::Unknown
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum AwsPrincipal {
    User { account_id: String, user_name: String },
    Root { account_id: String },
    AssumedRole { account_id: String },
    FederatedUser { account_id: String },
    Other { account_id: String },
}

fn principal_account_id(principal: &AwsPrincipal) -> &str {
    match principal {
        AwsPrincipal::User { account_id, .. }
        | AwsPrincipal::Root { account_id }
        | AwsPrincipal::AssumedRole { account_id }
        | AwsPrincipal::FederatedUser { account_id }
        | AwsPrincipal::Other { account_id } => account_id,
    }
}

fn responder_can_address_root(target_account_id: &str, responder: &AwsPrincipal) -> bool {
    matches!(
        responder,
        AwsPrincipal::Root { account_id } if account_id == target_account_id
    )
}

fn parse_aws_principal_arn(arn: &str) -> std::result::Result<AwsPrincipal, String> {
    let mut parts = arn.splitn(6, ':');
    let prefix = parts.next();
    let partition = parts.next();
    let service = parts.next();
    let _region = parts.next();
    let account_id = parts.next();
    let resource = parts.next();

    let (Some("arn"), Some(partition), Some(service), Some(account_id), Some(resource)) =
        (prefix, partition, service, account_id, resource)
    else {
        return Err(format!("invalid AWS principal ARN: {arn}"));
    };
    if partition.is_empty()
        || account_id.len() != 12
        || !account_id.chars().all(|character| character.is_ascii_digit())
    {
        return Err(format!("invalid AWS principal ARN: {arn}"));
    }

    let account_id = account_id.to_string();
    match (service, resource) {
        ("iam", "root") => Ok(AwsPrincipal::Root { account_id }),
        ("iam", resource) if resource.starts_with("user/") => {
            let user_name = resource
                .strip_prefix("user/")
                .and_then(|path| path.rsplit('/').next())
                .filter(|name| !name.is_empty())
                .ok_or_else(|| format!("invalid IAM user ARN: {arn}"))?;
            Ok(AwsPrincipal::User { account_id, user_name: user_name.to_string() })
        }
        ("sts", resource) if resource.starts_with("assumed-role/") => {
            Ok(AwsPrincipal::AssumedRole { account_id })
        }
        ("sts", resource) if resource.starts_with("federated-user/") => {
            Ok(AwsPrincipal::FederatedUser { account_id })
        }
        _ => Ok(AwsPrincipal::Other { account_id }),
    }
}

/// Parsed response from STS `GetCallerIdentity`.
#[derive(Debug, Clone, Default)]
pub struct AwsCallerIdentity {
    pub arn: Option<String>,
    pub account: Option<String>,
    pub user_id: Option<String>,
}

#[derive(Debug)]
struct AwsIdentity {
    arn: String,
    account_id: Option<String>,
}

#[derive(Debug)]
struct AwsIdentityFailure {
    status: AwsRevocationStatus,
    message: String,
    error_code: Option<String>,
    request_id: Option<String>,
}

fn revocation_status_for_service_code(code: Option<&str>) -> AwsRevocationStatus {
    match code {
        Some(
            "AccessDenied"
            | "AccessDeniedException"
            | "AuthFailure"
            | "ExpiredToken"
            | "ExpiredTokenException"
            | "IncompleteSignature"
            | "InvalidAccessKeyId"
            | "InvalidClientTokenId"
            | "InvalidSignatureException"
            | "MissingAuthenticationToken"
            | "SignatureDoesNotMatch"
            | "TokenRefreshRequired"
            | "Unauthorized"
            | "UnauthorizedException"
            | "UnrecognizedClientException",
        ) => AwsRevocationStatus::NotAuthorized,
        Some("NoSuchEntity" | "NoSuchEntityException") => AwsRevocationStatus::NotFound,
        _ => AwsRevocationStatus::Failed,
    }
}

fn revocation_status_for_iam_service_error(
    code: Option<&str>,
    http_status: StatusCode,
) -> AwsRevocationStatus {
    if http_status.is_server_error()
        || http_status == StatusCode::REQUEST_TIMEOUT
        || matches!(
            code,
            Some(
                "InternalError"
                    | "InternalErrorException"
                    | "InternalFailure"
                    | "InternalFailureException"
                    | "RequestTimeout"
                    | "RequestTimeoutException"
                    | "ServiceFailure"
                    | "ServiceFailureException"
                    | "ServiceUnavailable"
                    | "ServiceUnavailableException"
            )
        )
    {
        AwsRevocationStatus::Unknown
    } else {
        revocation_status_for_service_code(code)
    }
}

fn identity_failure_from_query_error(error: &AwsQueryError) -> AwsIdentityFailure {
    let (error_code, request_id) = match error {
        AwsQueryError::Service { code, request_id, .. } => (code.clone(), request_id.clone()),
        AwsQueryError::Construction(_) | AwsQueryError::Transport(_) => (None, None),
    };
    let status = revocation_status_for_service_code(error_code.as_deref());
    AwsIdentityFailure {
        status,
        message: format!("AWS identity lookup failed: {error}"),
        request_id,
        error_code,
    }
}

fn sts_endpoint_and_signing_region(config: &SdkConfig, region: &str) -> (String, String) {
    let region = if region.trim().is_empty() { AWS_DEFAULT_REGION } else { region.trim() };
    let use_fips = config.use_fips().unwrap_or(false);
    let use_dual_stack = config.use_dual_stack().unwrap_or(false);
    let fips = if use_fips { "-fips" } else { "" };

    let default_url = if region.starts_with("cn-") {
        if use_dual_stack {
            format!("https://sts{fips}.{region}.api.amazonwebservices.com.cn")
        } else {
            format!("https://sts{fips}.{region}.amazonaws.com.cn")
        }
    } else if region.starts_with("eusc-") {
        format!("https://sts{fips}.{region}.amazonaws.eu")
    } else if region.starts_with("us-iso-") {
        format!("https://sts{fips}.{region}.c2s.ic.gov")
    } else if region.starts_with("us-isob-") {
        format!("https://sts{fips}.{region}.sc2s.sgov.gov")
    } else if region.starts_with("eu-isoe-") {
        format!("https://sts{fips}.{region}.cloud.adc-e.uk")
    } else if region.starts_with("us-isof-") {
        format!("https://sts{fips}.{region}.csp.hci.ic.gov")
    } else if use_dual_stack {
        format!("https://sts{fips}.{region}.api.aws")
    } else {
        format!("https://sts{fips}.{region}.amazonaws.com")
    };

    let service_endpoint = if config.get_origin("endpoint_url").is_client_config() {
        None
    } else {
        config.service_config().and_then(|sc| {
            sc.load_config(
                ServiceConfigKey::builder()
                    .service_id("STS")
                    .env("AWS_ENDPOINT_URL")
                    .profile("endpoint_url")
                    .build()
                    .expect("valid STS endpoint service config key"),
            )
        })
    };
    let endpoint = service_endpoint
        .or_else(|| config.endpoint_url().map(str::to_string))
        .unwrap_or(default_url);
    (endpoint, region.to_string())
}

fn parse_sts_get_caller_identity_xml(body: &[u8]) -> AwsCallerIdentity {
    use quick_xml::{Reader, events::Event};

    let text = String::from_utf8_lossy(body);
    let mut reader = Reader::from_str(&text);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut out = AwsCallerIdentity::default();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let target = match e.local_name().as_ref() {
                    "Arn" if out.arn.is_none() => Some(&mut out.arn),
                    "Account" if out.account.is_none() => Some(&mut out.account),
                    "UserId" if out.user_id.is_none() => Some(&mut out.user_id),
                    _ => None,
                };
                if let Some(slot) = target
                    && let Ok(val) = reader.read_text(e.name())
                {
                    let val = val.into_inner();
                    if !val.is_empty() {
                        *slot = Some(val.into_owned());
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

async fn send_sts_get_caller_identity(
    config: &SdkConfig,
    region: &str,
) -> std::result::Result<AwsCallerIdentity, AwsQueryError> {
    let (endpoint, signing_region) = sts_endpoint_and_signing_region(config, region);
    let body = send_aws_query(
        config,
        "sts",
        &signing_region,
        &endpoint,
        "GetCallerIdentity",
        "2011-06-15",
        &[],
    )
    .await?;
    Ok(parse_sts_get_caller_identity_xml(&body))
}

/// Calls STS `GetCallerIdentity` using SigV4 over the supplied `SdkConfig`.
#[doc(hidden)]
pub async fn get_caller_identity(config: &SdkConfig) -> Result<AwsCallerIdentity> {
    let region = config.region().map(|r| r.as_ref()).unwrap_or(AWS_DEFAULT_REGION);
    let max_attempts = config
        .retry_config()
        .map(|retry| usize::try_from(retry.max_attempts()).unwrap_or(1).max(1))
        .unwrap_or(AWS_IDENTITY_MAX_ATTEMPTS);
    for attempt in 1..=max_attempts {
        match timeout(AWS_ATTEMPT_TIMEOUT, send_sts_get_caller_identity(config, region)).await {
            Ok(Ok(identity)) => return Ok(identity),
            Ok(Err(error)) => {
                if !is_query_error_transient(&error) || attempt == max_attempts {
                    return Err(anyhow!("{error}"));
                }
            }
            Err(_) if attempt == max_attempts => {
                return Err(anyhow!("AWS sts:GetCallerIdentity timed out"));
            }
            Err(_) => {}
        }
        let max_delay = 100u64 * 2u64.pow((attempt - 1) as u32);
        let sleep_ms = rng().random_range(0..=max_delay);
        sleep(Duration::from_millis(sleep_ms)).await;
    }
    unreachable!("get_caller_identity loop always returns")
}

async fn lookup_aws_identity(
    config: &SdkConfig,
    region: &str,
    attempt_timeout: Duration,
) -> std::result::Result<AwsIdentity, AwsIdentityFailure> {
    // Keep read retries explicit and bounded. IAM mutations use a separate, single-attempt client.
    for attempt in 1..=AWS_IDENTITY_MAX_ATTEMPTS {
        match timeout(attempt_timeout, send_sts_get_caller_identity(config, region)).await {
            Ok(Ok(identity)) => {
                let Some(arn) = identity.arn.filter(|arn| !arn.is_empty()) else {
                    return Err(AwsIdentityFailure {
                        status: AwsRevocationStatus::Failed,
                        message: "AWS GetCallerIdentity returned no ARN".to_string(),
                        error_code: None,
                        request_id: None,
                    });
                };
                return Ok(AwsIdentity {
                    arn,
                    account_id: identity.account.filter(|account| !account.is_empty()),
                });
            }
            Ok(Err(error)) => {
                if !is_query_error_transient(&error) || attempt == AWS_IDENTITY_MAX_ATTEMPTS {
                    return Err(identity_failure_from_query_error(&error));
                }
            }
            Err(_) if attempt == AWS_IDENTITY_MAX_ATTEMPTS => {
                return Err(AwsIdentityFailure {
                    status: AwsRevocationStatus::Failed,
                    message: "AWS identity lookup timed out".to_string(),
                    error_code: None,
                    request_id: None,
                });
            }
            Err(_) => {}
        }

        let max_delay = 100u64 * 2u64.pow((attempt - 1) as u32);
        // Drop the thread-local RNG before awaiting: keeping its temporary in
        // the sleep expression makes the entire revocation future non-Send.
        let sleep_ms = rng().random_range(0..=max_delay);
        sleep(Duration::from_millis(sleep_ms)).await;
    }

    unreachable!("identity lookup loop always returns")
}

fn base_revocation_result(
    status: AwsRevocationStatus,
    action: AwsRevocationAction,
    actor: AwsRevocationActor,
    message: impl Into<String>,
    account_id: Option<String>,
    user_name: Option<String>,
) -> AwsRevocationResult {
    AwsRevocationResult {
        status,
        action,
        actor,
        message: message.into(),
        account_id,
        user_name,
        error_code: None,
        request_id: None,
    }
}

fn identity_failure_result(
    failure: AwsIdentityFailure,
    action: AwsRevocationAction,
    actor: AwsRevocationActor,
    account_id: Option<String>,
    user_name: Option<String>,
) -> AwsRevocationResult {
    AwsRevocationResult {
        status: failure.status,
        action,
        actor,
        message: failure.message,
        account_id,
        user_name,
        error_code: failure.error_code,
        request_id: failure.request_id,
    }
}

#[derive(Debug)]
enum AwsQueryError {
    Construction(String),
    Transport(String),
    Service {
        status: StatusCode,
        code: Option<String>,
        message: Option<String>,
        request_id: Option<String>,
    },
}

impl std::fmt::Display for AwsQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Construction(message) | Self::Transport(message) => f.write_str(message),
            Self::Service { status, code, message, .. } => match (code, message) {
                (Some(code), Some(message)) => write!(f, "{code}: {message}"),
                (Some(code), None) => f.write_str(code),
                (None, Some(message)) => f.write_str(message),
                (None, None) => write!(f, "service error (HTTP {})", status.as_u16()),
            },
        }
    }
}

fn iam_endpoint_and_signing_region(config: &SdkConfig, region: &str) -> (String, &'static str) {
    let use_fips = config.use_fips().unwrap_or(false);
    let use_dual_stack = config.use_dual_stack().unwrap_or(false);

    let (default_url, signing_region) = if region.starts_with("cn-") {
        let url = match (use_fips, use_dual_stack) {
            (true, true) => "https://iam-fips.api.amazonwebservices.com.cn",
            (true, false) => "https://iam-fips.amazonaws.com.cn",
            (false, true) => "https://iam.cn-north-1.api.amazonwebservices.com.cn",
            (false, false) => "https://iam.cn-north-1.amazonaws.com.cn",
        };
        (url, "cn-north-1")
    } else if region.starts_with("us-gov-") {
        let url = if use_dual_stack {
            "https://iam.us-gov.api.aws"
        } else {
            "https://iam.us-gov.amazonaws.com"
        };
        (url, "us-gov-west-1")
    } else if region.starts_with("eusc-") {
        let url = if use_fips {
            "https://iam-fips.amazonaws.eu"
        } else {
            "https://iam.eusc-de-east-1.amazonaws.eu"
        };
        (url, "eusc-de-east-1")
    } else if region.starts_with("us-iso-") {
        let url = if use_fips {
            "https://iam-fips.us-iso-east-1.c2s.ic.gov"
        } else {
            "https://iam.us-iso-east-1.c2s.ic.gov"
        };
        (url, "us-iso-east-1")
    } else if region.starts_with("us-isob-") {
        let url = if use_fips {
            "https://iam-fips.us-isob-east-1.sc2s.sgov.gov"
        } else {
            "https://iam.us-isob-east-1.sc2s.sgov.gov"
        };
        (url, "us-isob-east-1")
    } else if region.starts_with("eu-isoe-") {
        let url = if use_fips {
            "https://iam-fips.eu-isoe-west-1.cloud.adc-e.uk"
        } else {
            "https://iam.eu-isoe-west-1.cloud.adc-e.uk"
        };
        (url, "eu-isoe-west-1")
    } else if region.starts_with("us-isof-") {
        let url = if use_fips {
            "https://iam-fips.us-isof-south-1.csp.hci.ic.gov"
        } else {
            "https://iam.us-isof-south-1.csp.hci.ic.gov"
        };
        (url, "us-isof-south-1")
    } else {
        let url = match (use_fips, use_dual_stack) {
            (true, true) => "https://iam-fips.global.api.aws",
            (true, false) => "https://iam-fips.amazonaws.com",
            (false, true) => "https://iam.global.api.aws",
            (false, false) => "https://iam.amazonaws.com",
        };
        (url, "us-east-1")
    };

    let service_endpoint = if config.get_origin("endpoint_url").is_client_config() {
        None
    } else {
        config.service_config().and_then(|sc| {
            sc.load_config(
                ServiceConfigKey::builder()
                    .service_id("IAM")
                    .env("AWS_ENDPOINT_URL")
                    .profile("endpoint_url")
                    .build()
                    .expect("valid IAM endpoint service config key"),
            )
        })
    };
    let endpoint = service_endpoint
        .or_else(|| config.endpoint_url().map(str::to_string))
        .unwrap_or_else(|| default_url.to_string());
    (endpoint, signing_region)
}

fn parse_iam_error_xml(body: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    use quick_xml::{Reader, events::Event};

    let text = String::from_utf8_lossy(body);
    let mut reader = Reader::from_str(&text);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut code = None;
    let mut message = None;
    let mut request_id = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let target = match e.local_name().as_ref() {
                    "Code" if code.is_none() => Some(&mut code),
                    "Message" if message.is_none() => Some(&mut message),
                    "RequestId" if request_id.is_none() => Some(&mut request_id),
                    _ => None,
                };
                if let Some(slot) = target
                    && let Ok(val) = reader.read_text(e.name())
                {
                    let val = val.into_inner();
                    if !val.is_empty() {
                        *slot = Some(val.into_owned());
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    (code, message, request_id)
}

/// Compute AWS Signature Version 4 headers (`x-amz-date`, optional `x-amz-security-token`,
/// optional `x-amz-content-sha256` when `s3_mode` is true, and `authorization`).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_v4_headers(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    credentials: &Credentials,
    region: &str,
    service: &str,
    time: std::time::SystemTime,
    s3_mode: bool,
) -> Result<Vec<(String, String)>> {
    let parsed = url::Url::parse(url).map_err(|e| anyhow!("invalid SigV4 URL {url:?}: {e}"))?;
    let host_part = parsed.host_str().ok_or_else(|| anyhow!("SigV4 URL missing host: {url:?}"))?;
    let host_header = match parsed.port() {
        Some(port) => format!("{host_part}:{port}"),
        None => host_part.to_string(),
    };

    let amz_date = jiff::Timestamp::try_from(time)
        .map_err(|e| anyhow!("invalid SigV4 timestamp: {e}"))?
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let date_stamp = &amz_date[..8];

    let payload_hash = hex::encode(Sha256::digest(body));

    // Canonical URI path
    let raw_path = parsed.path();
    let path_str = if raw_path.is_empty() { "/" } else { raw_path };
    let canonical_uri = encode_sigv4_path(path_str, s3_mode);

    // Canonical query string (decode raw %XX without turning '+' into space, then RFC 3986 encode)
    let mut query_pairs: Vec<(String, String)> = Vec::new();
    if let Some(q) = parsed.query()
        && !q.is_empty()
    {
        for item in q.split('&') {
            if item.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = item.split_once('=').unwrap_or((item, ""));
            let dec_k = percent_encoding::percent_decode_str(raw_k).collect::<Vec<u8>>();
            let dec_v = percent_encoding::percent_decode_str(raw_v).collect::<Vec<u8>>();
            query_pairs.push((sigv4_uri_encode(&dec_k, false), sigv4_uri_encode(&dec_v, false)));
        }
        query_pairs.sort();
    }
    let canonical_query =
        query_pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");

    // Collect and normalize headers to sign.
    let mut header_map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut has_host = false;
    for &(k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if lower == "authorization" {
            continue;
        }
        if lower == "host" {
            has_host = true;
        }
        header_map.entry(lower).or_default().push(normalize_header_value(v));
    }
    if !has_host {
        header_map.entry("host".to_string()).or_default().push(host_header);
    }

    let mut out_headers: Vec<(String, String)> = Vec::with_capacity(4);
    header_map.insert("x-amz-date".to_string(), vec![amz_date.clone()]);
    out_headers.push(("x-amz-date".to_string(), amz_date.clone()));

    if s3_mode {
        header_map.insert("x-amz-content-sha256".to_string(), vec![payload_hash.clone()]);
        out_headers.push(("x-amz-content-sha256".to_string(), payload_hash.clone()));
    }
    if let Some(token) = credentials.session_token() {
        header_map.insert("x-amz-security-token".to_string(), vec![normalize_header_value(token)]);
        out_headers.push(("x-amz-security-token".to_string(), token.to_string()));
    }

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (idx, (k, vals)) in header_map.iter().enumerate() {
        if idx > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
    }

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{}", credentials.secret_access_key()).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id()
    );
    out_headers.push(("authorization".to_string(), authorization));

    Ok(out_headers)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn normalize_header_value(val: &str) -> String {
    let trimmed = val.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn is_sigv4_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

fn sigv4_uri_encode(bytes: &[u8], preserve_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if is_sigv4_unreserved(b) || (preserve_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn encode_sigv4_path(path: &str, single_encode: bool) -> String {
    if !single_encode {
        return sigv4_uri_encode(path.as_bytes(), true);
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push((bytes[i + 1] as char).to_ascii_uppercase());
            out.push((bytes[i + 2] as char).to_ascii_uppercase());
            i += 3;
        } else if is_sigv4_unreserved(b) || b == b'/' {
            out.push(b as char);
            i += 1;
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
            i += 1;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_signed_aws_query_request(
    config: &SdkConfig,
    service: &str,
    signing_region: &str,
    endpoint: &str,
    credentials: Credentials,
    action: &str,
    version: &str,
    params: &[(&str, &str)],
) -> std::result::Result<HttpRequest, AwsQueryError> {
    let url = endpoint.parse::<http::Uri>().map_err(|err| {
        AwsQueryError::Construction(format!("invalid {service} endpoint URL {endpoint:?}: {err}"))
    })?;

    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("Action", action).append_pair("Version", version);
    for (k, v) in params {
        form.append_pair(k, v);
    }
    let body_bytes = form.finish().into_bytes();

    let user_agent = HeaderValue::from_str(GLOBAL_USER_AGENT.as_str())
        .map_err(|err| AwsQueryError::Construction(err.to_string()))?;
    let mut req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(USER_AGENT, user_agent)
        .body(SdkBody::from(body_bytes.clone()))
        .map_err(|err| AwsQueryError::Construction(err.to_string()))?;

    let signing_time =
        config.time_source().map(|ts| ts.now()).unwrap_or_else(std::time::SystemTime::now);
    let signable_headers = req
        .headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)))
        .collect::<Vec<_>>();
    let signed = sign_aws_v4_headers(
        req.method().as_str(),
        &req.uri().to_string(),
        &signable_headers,
        &body_bytes,
        &credentials,
        signing_region,
        service,
        signing_time,
        false,
    )
    .map_err(|err| AwsQueryError::Construction(err.to_string()))?;
    for (name, value) in signed {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|err| AwsQueryError::Construction(err.to_string()))?;
        let header_val = HeaderValue::from_str(&value)
            .map_err(|err| AwsQueryError::Construction(err.to_string()))?;
        req.headers_mut().insert(header_name, header_val);
    }

    HttpRequest::try_from(req).map_err(|err| AwsQueryError::Construction(err.to_string()))
}

/// Build an `SharedHttpConnector` for an `SdkConfig` without requiring `aws-smithy-runtime`.
#[doc(hidden)]
pub fn smithy_http_connector(
    config: &SdkConfig,
    settings: &HttpConnectorSettings,
) -> std::result::Result<SharedHttpConnector, String> {
    let http_client = config.http_client().unwrap_or_else(shared_smithy_http_client);
    let components = iam_runtime_components(config)?;
    Ok(http_client.http_connector(settings, &components))
}

fn iam_runtime_components(config: &SdkConfig) -> std::result::Result<RuntimeComponents, String> {
    use aws_smithy_runtime_api::client::{
        auth::{AuthScheme, AuthSchemeId, Sign, static_resolver::StaticAuthSchemeOptionResolver},
        endpoint::{EndpointFuture, EndpointResolverParams, ResolveEndpoint},
        identity::{
            IdentityFuture, ResolveCachedIdentity, ResolveIdentity, SharedIdentityResolver,
        },
        interceptors::context::InterceptorContext,
        retries::{RetryStrategy, ShouldAttempt},
        runtime_components::GetIdentityResolver,
    };

    #[derive(Debug)]
    struct UnusedEndpointResolver;
    impl ResolveEndpoint for UnusedEndpointResolver {
        fn resolve_endpoint<'a>(&'a self, _: &'a EndpointResolverParams) -> EndpointFuture<'a> {
            unreachable!("endpoint resolved directly for IAM revocation")
        }
    }

    #[derive(Debug)]
    struct UnusedAuthScheme;
    impl AuthScheme for UnusedAuthScheme {
        fn scheme_id(&self) -> AuthSchemeId {
            AuthSchemeId::new("unused")
        }

        fn identity_resolver(&self, _: &dyn GetIdentityResolver) -> Option<SharedIdentityResolver> {
            None
        }

        fn signer(&self) -> &dyn Sign {
            unreachable!("signing performed directly for IAM revocation")
        }
    }

    #[derive(Debug)]
    struct UnusedIdentityResolver;
    impl ResolveIdentity for UnusedIdentityResolver {
        fn resolve_identity<'a>(
            &'a self,
            _: &'a RuntimeComponents,
            _: &'a ConfigBag,
        ) -> IdentityFuture<'a> {
            unreachable!("credentials resolved directly for IAM revocation")
        }
    }

    #[derive(Debug)]
    struct UnusedIdentityCache;
    impl ResolveCachedIdentity for UnusedIdentityCache {
        fn resolve_cached_identity<'a>(
            &'a self,
            _: SharedIdentityResolver,
            _: &'a RuntimeComponents,
            _: &'a ConfigBag,
        ) -> IdentityFuture<'a> {
            unreachable!("credentials resolved directly for IAM revocation")
        }
    }

    #[derive(Debug)]
    struct UnusedRetryStrategy;
    impl RetryStrategy for UnusedRetryStrategy {
        fn should_attempt_initial_request(
            &self,
            _: &RuntimeComponents,
            _: &ConfigBag,
        ) -> std::result::Result<ShouldAttempt, BoxError> {
            unreachable!("retries managed directly for IAM revocation")
        }

        fn should_attempt_retry(
            &self,
            _: &InterceptorContext,
            _: &RuntimeComponents,
            _: &ConfigBag,
        ) -> std::result::Result<ShouldAttempt, BoxError> {
            unreachable!("retries managed directly for IAM revocation")
        }
    }

    let mut builder = RuntimeComponentsBuilder::new("kingfisher-iam")
        .with_auth_scheme(UnusedAuthScheme)
        .with_auth_scheme_option_resolver(Some(StaticAuthSchemeOptionResolver::new(vec![])))
        .with_endpoint_resolver(Some(UnusedEndpointResolver))
        .with_identity_resolver(AuthSchemeId::new("unused"), UnusedIdentityResolver)
        .with_identity_cache(Some(UnusedIdentityCache))
        .with_retry_strategy(Some(UnusedRetryStrategy));
    if let Some(time_source) = config.time_source() {
        builder = builder.with_time_source(Some(time_source));
    }
    if let Some(sleep_impl) = config.sleep_impl() {
        builder = builder.with_sleep_impl(Some(sleep_impl));
    }
    builder.build().map_err(|err| err.to_string())
}

async fn send_aws_query(
    config: &SdkConfig,
    service: &str,
    signing_region: &str,
    endpoint: &str,
    action: &str,
    version: &str,
    params: &[(&str, &str)],
) -> std::result::Result<Bytes, AwsQueryError> {
    let provider = config.credentials_provider().ok_or_else(|| {
        AwsQueryError::Construction("no AWS credentials provider configured".to_string())
    })?;
    let credentials = provider.provide_credentials().await.map_err(|err| {
        AwsQueryError::Construction(format!("failed to load AWS credentials: {err}"))
    })?;

    let http_request = build_signed_aws_query_request(
        config,
        service,
        signing_region,
        endpoint,
        credentials,
        action,
        version,
        params,
    )?;

    let (status, header_request_id, collected) = if let Some(http_client) = config.http_client() {
        let runtime_components =
            iam_runtime_components(config).map_err(AwsQueryError::Construction)?;
        let connector = http_client
            .http_connector(&HttpConnectorSettings::builder().build(), &runtime_components);

        let response = connector
            .call(http_request)
            .await
            .map_err(|err| AwsQueryError::Transport(err.to_string()))?;

        let status: StatusCode = response.status().into();
        let header_request_id = response
            .headers()
            .get("x-amzn-requestid")
            .or_else(|| response.headers().get("x-amz-request-id"))
            .map(str::to_string);
        let mut body = response.into_body();
        let mut collected = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|err| {
                AwsQueryError::Transport(format!("failed to read {service} response: {err}"))
            })?;
            if let Some(chunk) = frame.data_ref() {
                if collected.len().saturating_add(chunk.len()) > MAX_AWS_RESPONSE_BYTES {
                    return Err(AwsQueryError::Transport(format!(
                        "{service} response exceeded {MAX_AWS_RESPONSE_BYTES} byte limit"
                    )));
                }
                collected.extend_from_slice(chunk);
            }
        }
        (status, header_request_id, Bytes::from(collected))
    } else {
        let url = http_request.uri().to_string();
        let mut req = aws_reqwest_client().post(&url);
        for (name, value) in http_request.headers().iter() {
            if name.eq_ignore_ascii_case("host") {
                continue;
            }
            req = req.header(name, value);
        }
        if let Some(body) = http_request.body().bytes() {
            req = req.body(Bytes::copy_from_slice(body));
        }
        let response = req.send().await.map_err(|err| AwsQueryError::Transport(err.to_string()))?;
        let status = response.status();
        let header_request_id = response
            .headers()
            .get("x-amzn-requestid")
            .or_else(|| response.headers().get("x-amz-request-id"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let collected = read_bounded_reqwest_bytes(response).await.map_err(|err| {
            AwsQueryError::Transport(format!("failed to read {service} response: {err}"))
        })?;
        (status, header_request_id, collected)
    };

    if status.is_success() {
        return Ok(collected);
    }

    let (code, message, xml_request_id) = parse_iam_error_xml(&collected);
    Err(AwsQueryError::Service {
        status,
        code,
        message,
        request_id: header_request_id.or(xml_request_id),
    })
}

async fn send_iam_query(
    config: &SdkConfig,
    region: &str,
    action: &str,
    params: &[(&str, &str)],
) -> std::result::Result<(), AwsQueryError> {
    let (endpoint, signing_region) = iam_endpoint_and_signing_region(config, region);
    send_aws_query(config, "iam", signing_region, &endpoint, action, "2010-05-08", params).await?;
    Ok(())
}

fn is_definitive_iam_throttling(error: &AwsQueryError) -> bool {
    let AwsQueryError::Service { status, code, .. } = error else {
        return false;
    };
    // Never repeat an ambiguous timeout or server failure, even with a throttling code.
    !status.is_server_error()
        && *status != StatusCode::REQUEST_TIMEOUT
        && (*status == StatusCode::TOO_MANY_REQUESTS
            || matches!(
                code.as_deref(),
                Some(
                    "Throttling"
                        | "ThrottlingException"
                        | "ThrottledException"
                        | "TooManyRequestsException"
                        | "RequestLimitExceeded"
                )
            ))
}

async fn retry_iam_throttling<F, Fut>(
    attempt_timeout: Duration,
    mut request: F,
) -> std::result::Result<std::result::Result<(), AwsQueryError>, tokio::time::error::Elapsed>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<(), AwsQueryError>>,
{
    for attempt in 1..=3 {
        let result = timeout(attempt_timeout, request()).await;
        if attempt == 3 || !matches!(&result, Ok(Err(error)) if is_definitive_iam_throttling(error))
        {
            return result;
        }
        sleep(Duration::from_millis(100 * (1 << (attempt - 1)))).await;
    }
    unreachable!("bounded IAM retry loop always returns")
}

fn iam_failure_result(
    error: &AwsQueryError,
    action: AwsRevocationAction,
    actor: AwsRevocationActor,
    account_id: Option<String>,
    user_name: Option<String>,
) -> AwsRevocationResult {
    let (error_code, request_id, status) = match error {
        AwsQueryError::Transport(_) => (None, None, AwsRevocationStatus::Unknown),
        AwsQueryError::Service { status, code, request_id, .. } => (
            code.clone(),
            request_id.clone(),
            revocation_status_for_iam_service_error(code.as_deref(), *status),
        ),
        AwsQueryError::Construction(_) => (None, None, AwsRevocationStatus::Failed),
    };
    let message = if status == AwsRevocationStatus::Unknown {
        format!(
            "AWS {action} outcome is unknown because the IAM request may have been sent: {error}. Verify the access key state before retrying."
        )
    } else if status == AwsRevocationStatus::NotAuthorized {
        let permission = match action {
            AwsRevocationAction::Deactivate => "iam:UpdateAccessKey",
            AwsRevocationAction::Delete => "iam:DeleteAccessKey",
        };
        format!(
            "AWS access-key {action} was not authorized: {error}. The signing principal needs {permission} for the target IAM user."
        )
    } else {
        format!("AWS access-key {action} failed: {error}")
    };

    AwsRevocationResult {
        status,
        action,
        actor,
        message,
        account_id,
        user_name,
        error_code,
        request_id,
    }
}

/// Revoke an AWS access key with an explicit action and signing-credential strategy.
///
/// Identity lookups are safely retried. IAM mutations retry only definitive throttling responses
/// (at most three attempts), with SDK retries disabled. A timeout or transport failure is reported as
/// [`AwsRevocationStatus::Unknown`] so callers do not blindly repeat an irreversible operation.
pub async fn revoke_aws_access_key_with_options(
    aws_access_key_id: &str,
    aws_secret_access_key: &str,
    options: AwsRevocationOptions<'_>,
) -> Result<AwsRevocationResult> {
    revoke_aws_access_key_impl(aws_access_key_id, aws_secret_access_key, options, None).await
}

async fn revoke_aws_access_key_impl(
    aws_access_key_id: &str,
    aws_secret_access_key: &str,
    options: AwsRevocationOptions<'_>,
    target_config: Option<&SdkConfig>,
) -> Result<AwsRevocationResult> {
    let action = options.action;
    let actor = match options.credentials {
        AwsRevocationCredentials::SelfCredentials => AwsRevocationActor::SelfCredentials,
        AwsRevocationCredentials::Responder(_) => AwsRevocationActor::Responder,
    };
    let effective_region = match effective_revocation_region(&options) {
        Ok(region) => region,
        Err(message) => {
            return Ok(base_revocation_result(
                AwsRevocationStatus::Failed,
                action,
                actor,
                message,
                None,
                None,
            ));
        }
    };
    let region = effective_region.as_str();
    if options.attempt_timeout.is_zero() {
        return Ok(base_revocation_result(
            AwsRevocationStatus::Failed,
            action,
            actor,
            "AWS revocation attempt timeout must be greater than zero",
            None,
            None,
        ));
    }
    let attempt_timeout = options.attempt_timeout;

    match classify_access_key(aws_access_key_id) {
        AwsAccessKeyKind::Temporary => {
            return Ok(base_revocation_result(
                AwsRevocationStatus::Unsupported,
                action,
                actor,
                "AWS STS session credentials (ASIA) cannot be revoked with IAM access-key APIs",
                None,
                None,
            ));
        }
        AwsAccessKeyKind::Unknown => {
            return Ok(base_revocation_result(
                AwsRevocationStatus::Unsupported,
                action,
                actor,
                "Unsupported AWS access key ID format",
                None,
                None,
            ));
        }
        AwsAccessKeyKind::LongTerm => {}
    }

    let encoded_account_id = aws_key_to_account_number(aws_access_key_id).ok();
    let target_credentials = Credentials::new(
        aws_access_key_id,
        aws_secret_access_key,
        None,
        None,
        "kingfisher-revocation-target",
    );

    let (iam_config_source, account_id, user_name) = match options.credentials {
        AwsRevocationCredentials::SelfCredentials => {
            let target_config = match target_config {
                Some(config) => config.clone(),
                None => build_base_config_with_region(target_credentials, region),
            };
            let identity = match lookup_aws_identity(&target_config, region, attempt_timeout).await
            {
                Ok(identity) => identity,
                Err(failure) => {
                    return Ok(identity_failure_result(
                        failure,
                        action,
                        actor,
                        encoded_account_id,
                        None,
                    ));
                }
            };
            let principal = match parse_aws_principal_arn(&identity.arn) {
                Ok(principal) => principal,
                Err(message) => {
                    return Ok(base_revocation_result(
                        AwsRevocationStatus::Unsupported,
                        action,
                        actor,
                        message,
                        identity.account_id,
                        None,
                    ));
                }
            };
            match principal {
                AwsPrincipal::User { account_id, user_name } => {
                    if let Some(supplied_user_name) = options.target_user_name.map(str::trim)
                        && supplied_user_name != user_name
                    {
                        return Ok(base_revocation_result(
                            AwsRevocationStatus::Unsupported,
                            action,
                            actor,
                            format!(
                                "Supplied target user {supplied_user_name:?} does not match caller identity {user_name:?}"
                            ),
                            Some(account_id),
                            Some(user_name),
                        ));
                    }
                    (target_config, Some(account_id), Some(user_name))
                }
                AwsPrincipal::Root { account_id } => {
                    if options.target_user_name.is_some() {
                        return Ok(base_revocation_result(
                            AwsRevocationStatus::Unsupported,
                            action,
                            actor,
                            "A target user name cannot be used with AWS root credentials",
                            Some(account_id),
                            None,
                        ));
                    }
                    (target_config, Some(account_id), None)
                }
                AwsPrincipal::AssumedRole { account_id } => {
                    return Ok(base_revocation_result(
                        AwsRevocationStatus::Unsupported,
                        action,
                        actor,
                        "AWS assumed-role credentials cannot revoke an IAM access key as self",
                        Some(account_id),
                        None,
                    ));
                }
                AwsPrincipal::FederatedUser { account_id } => {
                    return Ok(base_revocation_result(
                        AwsRevocationStatus::Unsupported,
                        action,
                        actor,
                        "AWS federated-user credentials cannot revoke an IAM access key as self",
                        Some(account_id),
                        None,
                    ));
                }
                AwsPrincipal::Other { account_id } => {
                    return Ok(base_revocation_result(
                        AwsRevocationStatus::Unsupported,
                        action,
                        actor,
                        format!("Unsupported AWS caller identity: {}", identity.arn),
                        Some(account_id),
                        None,
                    ));
                }
            }
        }
        AwsRevocationCredentials::Responder(responder_config) => {
            let explicit_user_name = options
                .target_user_name
                .map(str::trim)
                .filter(|user_name| !user_name.is_empty())
                .map(str::to_string);

            let (target_account_id, target_user_name, target_is_root) = if let Some(user_name) =
                explicit_user_name
            {
                // Access-key account decoding is useful context, but it is not an AWS-supported
                // authorization check and is unavailable for some legacy keys. Only an STS result
                // may establish the target account for the mismatch guard below.
                (None, Some(user_name), false)
            } else {
                let target_config = match target_config {
                    Some(config) => config.clone(),
                    None => build_base_config_with_region(target_credentials, region),
                };
                let identity =
                    match lookup_aws_identity(&target_config, region, attempt_timeout).await {
                        Ok(identity) => identity,
                        Err(failure) => {
                            return Ok(identity_failure_result(failure, action, actor, None, None));
                        }
                    };
                match parse_aws_principal_arn(&identity.arn) {
                    Ok(AwsPrincipal::User { account_id, user_name }) => {
                        (Some(account_id), Some(user_name), false)
                    }
                    Ok(AwsPrincipal::Root { account_id }) => (Some(account_id), None, true),
                    Ok(
                        AwsPrincipal::AssumedRole { account_id }
                        | AwsPrincipal::FederatedUser { account_id }
                        | AwsPrincipal::Other { account_id },
                    ) => {
                        return Ok(base_revocation_result(
                            AwsRevocationStatus::Unsupported,
                            action,
                            actor,
                            format!("Target credential has no IAM user identity: {}", identity.arn),
                            Some(account_id),
                            None,
                        ));
                    }
                    Err(message) => {
                        return Ok(base_revocation_result(
                            AwsRevocationStatus::Unsupported,
                            action,
                            actor,
                            message,
                            identity.account_id,
                            None,
                        ));
                    }
                }
            };

            let responder_identity =
                match lookup_aws_identity(responder_config, region, attempt_timeout).await {
                    Ok(identity) => identity,
                    Err(failure) => {
                        return Ok(identity_failure_result(
                            failure,
                            action,
                            actor,
                            target_account_id,
                            target_user_name,
                        ));
                    }
                };
            let responder_principal = parse_aws_principal_arn(&responder_identity.arn).ok();
            let responder_account_id = responder_identity.account_id.or_else(|| {
                responder_principal
                    .as_ref()
                    .map(|principal| principal_account_id(principal).to_string())
            });
            if let (Some(target), Some(responder)) =
                (target_account_id.as_deref(), responder_account_id.as_deref())
                && target != responder
            {
                return Ok(base_revocation_result(
                    AwsRevocationStatus::Unsupported,
                    action,
                    actor,
                    format!("Responder account {responder} does not match target account {target}"),
                    target_account_id,
                    target_user_name,
                ));
            }
            if target_is_root {
                let Some(target_account_id) = target_account_id.as_deref() else {
                    unreachable!("root target identity always has an account")
                };
                if !responder_principal.as_ref().is_some_and(|principal| {
                    responder_can_address_root(target_account_id, principal)
                }) {
                    return Ok(base_revocation_result(
                        AwsRevocationStatus::Unsupported,
                        action,
                        actor,
                        "A root access key can only be revoked without UserName by root credentials in the same account",
                        Some(target_account_id.to_string()),
                        None,
                    ));
                }
            }

            (responder_config.clone(), target_account_id, target_user_name)
        }
    };

    let mut params: Vec<(&str, &str)> = vec![("AccessKeyId", aws_access_key_id)];
    if let Some(user_name) = user_name.as_deref() {
        params.push(("UserName", user_name));
    }

    let (iam_action, success_message, timeout_message) = match action {
        AwsRevocationAction::Deactivate => {
            params.push(("Status", "Inactive"));
            (
                "UpdateAccessKey",
                "AWS access key set to Inactive",
                "AWS deactivate outcome is unknown because the IAM request timed out after it may have been sent. Verify the access key state before retrying.",
            )
        }
        AwsRevocationAction::Delete => (
            "DeleteAccessKey",
            "AWS access key deleted",
            "AWS delete outcome is unknown because the IAM request timed out after it may have been sent. Verify the access key state before retrying.",
        ),
    };

    match retry_iam_throttling(attempt_timeout, || {
        send_iam_query(&iam_config_source, region, iam_action, &params)
    })
    .await
    {
        Ok(Ok(())) => Ok(base_revocation_result(
            AwsRevocationStatus::Succeeded,
            action,
            actor,
            success_message,
            account_id,
            user_name,
        )),
        Ok(Err(error)) => Ok(iam_failure_result(&error, action, actor, account_id, user_name)),
        Err(_) => Ok(base_revocation_result(
            AwsRevocationStatus::Unknown,
            action,
            actor,
            timeout_message,
            account_id,
            user_name,
        )),
    }
}

/// Revoke (deactivate) an AWS access key via IAM using the key's own credentials.
///
/// This compatibility wrapper preserves the original API. New callers should use
/// [`revoke_aws_access_key_with_options`] to inspect structured outcomes or supply responder
/// credentials.
pub async fn revoke_aws_access_key(
    aws_access_key_id: &str,
    aws_secret_access_key: &str,
) -> Result<(bool, String)> {
    let result = revoke_aws_access_key_with_options(
        aws_access_key_id,
        aws_secret_access_key,
        AwsRevocationOptions::default(),
    )
    .await?;
    match result.status {
        AwsRevocationStatus::Unknown => {
            Err(anyhow!(result.message).context(super::revocation::RevocationSubmitted))
        }
        _ => Ok((result.succeeded(), result.message)),
    }
}

/// Validate AWS credentials by calling STS GetCallerIdentity.
///
/// Returns `(is_valid, message)` where message is the ARN on success or an error message.
pub async fn validate_aws_credentials(
    aws_access_key_id: &str,
    aws_secret_access_key: &str,
    session_token: Option<&str>,
) -> Result<(bool, String)> {
    let result =
        validate_aws_credentials_detailed(aws_access_key_id, aws_secret_access_key, session_token)
            .await?;
    Ok((result.is_valid, result.message))
}

#[derive(Default)]
pub(super) struct AwsValidationDetails {
    pub user_id: Option<String>,
    pub account_id: Option<String>,
    pub error_code: Option<String>,
}

struct AwsStsValidation {
    is_valid: bool,
    message: String,
    details: AwsValidationDetails,
}

async fn validate_aws_credentials_detailed(
    aws_access_key_id: &str,
    aws_secret_access_key: &str,
    session_token: Option<&str>,
) -> Result<AwsStsValidation> {
    let _permit = aws_validation_semaphore().acquire().await.expect("semaphore closed");

    // Create static credentials
    let credentials = Credentials::new(
        aws_access_key_id,
        aws_secret_access_key,
        session_token.map(str::to_owned),
        None,     // expiry
        "static", // provider name
    );
    let config = build_base_config(credentials);

    execute_sts_validation(&config).await
}

async fn execute_sts_validation(config: &SdkConfig) -> Result<AwsStsValidation> {
    const MAX_ATTEMPTS: usize = 3;
    const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
    let region = config.region().map(|r| r.as_ref()).unwrap_or(AWS_DEFAULT_REGION);

    for attempt in 1..=MAX_ATTEMPTS {
        let result = timeout(ATTEMPT_TIMEOUT, send_sts_get_caller_identity(config, region)).await;
        match result {
            Ok(Ok(identity)) => {
                let arn = identity.arn.unwrap_or_else(|| "Unknown".to_string());
                return Ok(AwsStsValidation {
                    is_valid: true,
                    message: arn,
                    details: AwsValidationDetails {
                        user_id: identity.user_id,
                        account_id: identity.account,
                        error_code: None,
                    },
                });
            }
            Ok(Err(e)) => {
                if is_query_error_transient(&e) {
                    if attempt == MAX_ATTEMPTS {
                        return Err(anyhow!("AWS validation failed: {}", e));
                    }
                } else if is_definitive_sts_auth_rejection(&e) {
                    let error_code = match &e {
                        AwsQueryError::Service { code, .. } => code.clone(),
                        _ => None,
                    };
                    return Ok(AwsStsValidation {
                        is_valid: false,
                        message: e.to_string(),
                        details: AwsValidationDetails { error_code, ..Default::default() },
                    });
                } else {
                    return Err(anyhow!("AWS validation inconclusive: {}", e));
                }
            }
            Err(_) => {
                if attempt == MAX_ATTEMPTS {
                    return Err(anyhow!("AWS validation timed out"));
                }
            }
        }
        let max_delay = 100u64 * 2u64.pow((attempt - 1) as u32);
        let sleep_ms = rng().random_range(0..=max_delay);
        sleep(Duration::from_millis(sleep_ms)).await;
    }
    Err(anyhow!("AWS validation failed"))
}

fn decode_rfc4648_base32_unpadded(input: &str) -> Option<Vec<u8>> {
    if !input.is_ascii() {
        return None;
    }
    // Compute floor(len * 5 / 8) without overflowing intermediate arithmetic.
    let output_len = input.len() / 8 * 5 + input.len() % 8 * 5 / 8;
    let mut output = Vec::with_capacity(output_len);
    let mut pending = 0u16;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return None,
        };
        // At most seven leftover bits plus this five-bit symbol are retained.
        pending = (pending << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((pending >> bits) as u8);
            pending &= (1u16 << bits) - 1;
        }
    }
    // Preserve the legacy decoder's permissive lengths and ignored tail bits;
    // adding canonical-length or zero-tail checks would change AWS key handling.
    Some(output)
}

/// Converts an AWS Key ID to an AWS Account Number.
///
/// It assumes that the Key ID has a specific format and extracts the account
/// number encoded within it.
///
/// Reference: <https://medium.com/@TalBeerySec/a-short-note-on-aws-key-id-f88cc4317489>
pub fn aws_key_to_account_number(aws_key_id: &str) -> Result<String, Box<dyn std::error::Error>> {
    if !aws_key_id.is_ascii() {
        return Err("AWSKeyID must contain only ASCII characters".into());
    }
    // Ensure the AWS Key ID is at least 5 characters long
    if aws_key_id.len() < 5 {
        return Err("AWSKeyID is too short".into());
    }

    // Check if the 5th character is 'I' or 'J'
    let fifth_char = aws_key_id.as_bytes()[4] as char;
    if fifth_char == 'I' || fifth_char == 'J' {
        let err_msg =
            format!("Not possible to retrieve account number for {} keys", &aws_key_id[..5]);
        return Err(err_msg.into());
    }

    // Remove the Key ID prefix (first 4 characters)
    let trimmed_aws_key_id = &aws_key_id[4..];

    // Decode the trimmed Key ID from base32
    let decoded = decode_rfc4648_base32_unpadded(&trimmed_aws_key_id.to_uppercase())
        .ok_or("Error decoding AWSKeyID")?;

    if decoded.len() < 6 {
        return Err("Decoded AWSKeyID is too short".into());
    }

    // Create an 8-byte array initialized to zeros
    let mut data = [0u8; 8];
    // Copy decoded[0..6] into data[2..8]
    data[2..8].copy_from_slice(&decoded[0..6]);

    // Interpret data as a big-endian u64
    let z = u64::from_be_bytes(data);

    // Define the mask
    const MASK: u64 = 0x7FFFFFFFFF80;

    // Calculate the account number
    let account_num = (z & MASK) >> 7;

    // Return the account number formatted as a 12-digit string
    Ok(format!("{:012}", account_num))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_matches_aws_official_iam_list_users_vector_and_s3_mode() {
        // AWS official SigV4 documentation test vector:
        // GET https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08
        // Timestamp: 2015-08-30T12:36:00Z (UNIX 1440938160)
        let creds = Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            None,
            "test",
        );
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_440_938_160);
        let signed = sign_aws_v4_headers(
            "GET",
            "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
            &[("content-type", "application/x-www-form-urlencoded; charset=utf-8")],
            b"",
            &creds,
            "us-east-1",
            "iam",
            time,
            false,
        )
        .unwrap();
        let map: std::collections::HashMap<_, _> = signed.into_iter().collect();
        assert_eq!(map["x-amz-date"], "20150830T123600Z");
        assert_eq!(
            map["authorization"],
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
        assert!(!map.contains_key("x-amz-content-sha256"));

        // S3 mode: single-encodes pre-encoded paths and emits x-amz-content-sha256 + session token
        let s3_creds = Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            Some("tok123".to_string()),
            None,
            "test",
        );
        let s3_signed = sign_aws_v4_headers(
            "GET",
            "https://my-bucket.s3.us-east-1.amazonaws.com/dir%20a/file+b?list-type=2",
            &[],
            b"",
            &s3_creds,
            "us-east-1",
            "s3",
            time,
            true,
        )
        .unwrap();
        let s3_map: std::collections::HashMap<_, _> = s3_signed.into_iter().collect();
        assert_eq!(
            s3_map["x-amz-content-sha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(s3_map["x-amz-security-token"], "tok123");
        assert!(
            s3_map["authorization"].contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
            )
        );
    }

    async fn test_config(endpoint: &str, key: &str) -> SdkConfig {
        SdkConfig::builder()
            .credentials_provider(SharedCredentialsProvider::new(Credentials::new(
                key,
                "fixtureSecretKeyLongEnoughForSigning1234567890",
                None,
                None,
                "test",
            )))
            .region(Region::new("us-east-1"))
            .endpoint_url(endpoint)
            .build()
    }

    #[tokio::test]
    async fn aws_safety_guards_send_no_mutations() {
        use axum::{Router, body::Bytes, http::HeaderMap, response::IntoResponse, routing::post};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        for (target_arn, responder_arn, explicit_user, key, expected_reads) in [
            (
                "arn:aws:iam::123456789012:user/target",
                "arn:aws:iam::123456789012:user/responder",
                Some("different"),
                "AKIAIOSFODNN7EXAMPLE",
                1,
            ),
            (
                "arn:aws:iam::123456789012:root",
                "arn:aws:iam::123456789012:user/responder",
                None,
                "AKIAIOSFODNN7EXAMPLE",
                2,
            ),
            (
                "arn:aws:iam::123456789012:user/target",
                "arn:aws:iam::999999999999:user/responder",
                None,
                "AKIAIOSFODNN7EXAMPLE",
                2,
            ),
            (
                "arn:aws:iam::123456789012:user/target",
                "arn:aws:iam::123456789012:user/responder",
                None,
                "ASIAIOSFODNN7EXAMPLE",
                0,
            ),
        ] {
            let mutations = Arc::new(AtomicUsize::new(0));
            let reads = Arc::new(AtomicUsize::new(0));
            let observed_mutations = mutations.clone();
            let observed_reads = reads.clone();
            let app = Router::new().route("/", post(move |headers: HeaderMap, body: Bytes| {
                let mutations = observed_mutations.clone();
                let reads = observed_reads.clone();
                async move {
                    if !String::from_utf8_lossy(&body).contains("Action=GetCallerIdentity") {
                        mutations.fetch_add(1, Ordering::SeqCst);
                        return StatusCode::NO_CONTENT.into_response();
                    }
                    reads.fetch_add(1, Ordering::SeqCst);
                    let arn = if headers["authorization"].to_str().unwrap().contains("AKIARESPONDER") { responder_arn } else { target_arn };
                    (StatusCode::OK, [("content-type", "text/xml")], format!("<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><GetCallerIdentityResult><Arn>{arn}</Arn><Account>{}</Account><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>", arn.split(':').nth(4).unwrap())).into_response()
                }
            }));
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let target = test_config(&endpoint, key).await;
            let responder = test_config(&endpoint, "AKIARESPONDEREXAMPLE").await;
            let options = if let Some(user) = explicit_user {
                AwsRevocationOptions::default().with_target_user_name(user)
            } else {
                AwsRevocationOptions::responder(&responder)
            };
            let result = revoke_aws_access_key_impl(key, "fixtureSecret", options, Some(&target))
                .await
                .unwrap();
            server.abort();
            assert_eq!(result.status, AwsRevocationStatus::Unsupported);
            assert_eq!(mutations.load(Ordering::SeqCst), 0);
            assert_eq!(reads.load(Ordering::SeqCst), expected_reads);
        }
    }

    #[tokio::test]
    async fn sts_validation_retains_v2_identity_and_error_fields() {
        use axum::{Router, routing::post};
        for (status, body, expected_user, expected_error) in [
            (
                StatusCode::OK,
                r#"<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/alice</Arn><Account>123456789012</Account><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>"#,
                Some("AIDAEXAMPLE"),
                None,
            ),
            (
                StatusCode::FORBIDDEN,
                r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>ExpiredToken</Code><Message>The token expired</Message></Error></ErrorResponse>"#,
                None,
                Some("ExpiredToken"),
            ),
        ] {
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                axum::serve(
                    listener,
                    Router::new().route(
                        "/",
                        post(move || async move { (status, [("content-type", "text/xml")], body) }),
                    ),
                )
                .await
                .unwrap();
            });
            let config = test_config(&endpoint, "AKIAIOSFODNN7EXAMPLE").await;
            let result = execute_sts_validation(&config).await.unwrap();
            assert_eq!(result.is_valid, status == StatusCode::OK);
            assert_eq!(result.details.user_id.as_deref(), expected_user);
            assert_eq!(result.details.error_code.as_deref(), expected_error);
            if result.is_valid {
                assert_eq!(result.details.account_id.as_deref(), Some("123456789012"));
            }
            server.abort();
        }
    }

    #[test]
    fn definitive_sts_auth_rejection_distinguishes_invalid_from_ambiguous_errors() {
        let mk = |status: StatusCode, code: &str| AwsQueryError::Service {
            status,
            code: Some(code.to_string()),
            message: None,
            request_id: None,
        };
        assert!(is_definitive_sts_auth_rejection(&mk(
            StatusCode::FORBIDDEN,
            "InvalidClientTokenId"
        )));
        assert!(is_definitive_sts_auth_rejection(&mk(StatusCode::FORBIDDEN, "ExpiredToken")));
        assert!(!is_definitive_sts_auth_rejection(&mk(StatusCode::FORBIDDEN, "AccessDenied")));
        assert!(!is_definitive_sts_auth_rejection(&mk(
            StatusCode::FORBIDDEN,
            "RequestTimeTooSkewed"
        )));
        assert!(!is_definitive_sts_auth_rejection(&mk(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InvalidClientTokenId"
        )));
    }

    #[test]
    fn non_ascii_key_ids_and_malformed_regions_are_rejected() {
        for key in ["AKIéEXAMPLE", "ééééé", "AKIAXéAMPLE"] {
            assert!(aws_key_to_account_number(key).is_err());
        }
        for region in
            ["https://example.com", "us-east-1/path", "US-EAST-1", "us--east-1", "us-east"]
        {
            assert!(
                effective_revocation_region(&AwsRevocationOptions::default().with_region(region))
                    .is_err()
            );
        }
        for region in ["us-east-1", "us-gov-west-1", "us-iso-east-1", "eu-isoe-west-1"] {
            assert_eq!(
                effective_revocation_region(&AwsRevocationOptions::default().with_region(region))
                    .unwrap(),
                region
            );
        }
    }

    #[test]
    fn base32_unpadded_decoder_preserves_rfc4648_vectors_and_legacy_tails() {
        let vectors: &[(&str, &[u8])] = &[
            ("", b""),
            ("MY", b"f"),
            ("MZXQ", b"fo"),
            ("MZXW6", b"foo"),
            ("MZXW6YQ", b"foob"),
            ("MZXW6YTB", b"fooba"),
            ("MZXW6YTBOI", b"foobar"),
            ("AD7YAAD7AE", &[0x00, 0xff, 0x80, 0x00, 0x7f, 0x01]),
            // The historical unpadded decoder accepts impossible RFC 4648
            // lengths and discards unused bits, including nonzero tail bits.
            ("A", b""),
            ("7", b""),
            ("AAA", &[0x00]),
            ("AAAAAA", &[0x00, 0x00, 0x00]),
            ("MZ", b"f"),
            ("MZX", b"f"),
            ("MZXR", b"fo"),
            ("MZXW7", b"foo"),
            ("MZXW6Z", b"foo"),
            ("MZXW6YR", b"foob"),
            ("MZXW6YTB7", b"fooba"),
        ];
        for &(input, expected) in vectors {
            assert_eq!(
                decode_rfc4648_base32_unpadded(input).as_deref(),
                Some(expected),
                "{input:?}"
            );
        }
        for length in 0..=32 {
            assert_eq!(
                decode_rfc4648_base32_unpadded(&"7".repeat(length)),
                Some(vec![0xff; length * 5 / 8]),
                "length {length}"
            );
        }
    }

    #[test]
    fn base32_unpadded_decoder_rejects_case_padding_and_invalid_symbols() {
        for input in [
            "my", "mY", "MY======", "MZXQ====", "=", "========", "AA=AA", "AA0AA", "AA1AA",
            "AA8AA", "AA9AA", "AA+AA", "AA/AA", "AA-AA", "AA_AA", "AA AA", "AA\tAA", "AA\nAA",
            "AA\0AA", "AAéAA", "ＡＡ",
        ] {
            assert!(decode_rfc4648_base32_unpadded(input).is_none(), "accepted {input:?}");
        }
        // Validate every ASCII byte, including otherwise-discarded tail symbols.
        for byte in 0..=127u8 {
            let input = format!("AAAAAAAA{}", char::from(byte));
            let valid = byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte);
            assert_eq!(decode_rfc4648_base32_unpadded(&input).is_some(), valid, "byte {byte}");
        }
    }

    #[test]
    fn aws_account_number_preserves_base32_normalization_and_edge_lengths() {
        for key in ["AKIAXYZDQCEN4B6JSJQI", "AKIAxyzdqcen4b6jsjqi", "akiaxYzDqCeN4b6JsJqI"] {
            assert_eq!(aws_key_to_account_number(key).unwrap(), "534261010715");
        }
        for length in 10..=18 {
            // Preserve accepted nonstandard lengths rather than silently adding
            // canonical RFC 4648 length checks to account-number discovery.
            let key = format!("AKIA{}", "A".repeat(length));
            assert_eq!(aws_key_to_account_number(&key).unwrap(), "000000000000");
        }
        for suffix in ["7777777777", "7777777777777777"] {
            assert_eq!(
                aws_key_to_account_number(&format!("AKIA{suffix}")).unwrap(),
                "1099511627775"
            );
        }
        // Historically, the I/J legacy-key guard precedes case normalization.
        for (suffix, account) in
            [("iAAAAAAAAAAAAAAA", "549755813888"), ("jAAAAAAAAAAAAAAA", "618475290624")]
        {
            assert_eq!(aws_key_to_account_number(&format!("AKIA{suffix}")).unwrap(), account);
        }
        for suffix in ["IAAAAAAAAAAAAAAA", "JAAAAAAAAAAAAAAA"] {
            assert!(aws_key_to_account_number(&format!("AKIA{suffix}")).is_err());
        }
        for suffix in ["A", "MY", "AAA", "AAAAAA", "AAAAAAAAA"] {
            let error = aws_key_to_account_number(&format!("AKIA{suffix}")).unwrap_err();
            assert_eq!(error.to_string(), "Decoded AWSKeyID is too short");
        }
        for suffix in ["AAAAAAAAAA=", "AAAAAAAAA0", "AAAAAAAAA_", "AAAAAAAAA ", "AAAAAAAAA\0"] {
            let error = aws_key_to_account_number(&format!("AKIA{suffix}")).unwrap_err();
            assert_eq!(error.to_string(), "Error decoding AWSKeyID");
        }
        assert!(aws_key_to_account_number("AKIAAAAAAAAAAé").is_err());
    }

    #[test]
    fn test_aws_key_to_account_number() {
        // Known test case from the original implementation
        let result = aws_key_to_account_number("AKIAXYZDQCEN4B6JSJQI");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "534261010715");
    }

    #[test]
    fn test_invalid_key_length() {
        let result = aws_key_to_account_number("AKIA");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_credentials_format() {
        assert!(
            validate_aws_credentials_input(
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            )
            .is_ok()
        );
        assert!(validate_aws_credentials_input("short", "secret").is_err());
        assert!(validate_aws_credentials_input("AKIAIOSFODNN7EXAMPLE", "short").is_err());
    }

    #[test]
    fn aws_session_credentials_use_a_distinct_cache_key() {
        let static_key = generate_aws_cache_key(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
        );
        let session_key = generate_aws_cache_key(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("session-token"),
        );

        assert_ne!(static_key, session_key);
    }

    #[test]
    fn classifies_access_key_kinds_without_network_access() {
        assert_eq!(classify_access_key("AKIAIOSFODNN7EXAMPLE"), AwsAccessKeyKind::LongTerm);
        assert_eq!(classify_access_key("ASIAIOSFODNN7EXAMPLE"), AwsAccessKeyKind::Temporary);
        assert_eq!(classify_access_key("A3TAXYZDQCEN4B6JSJQI"), AwsAccessKeyKind::LongTerm);
        assert_eq!(classify_access_key("AROA1234567890123456"), AwsAccessKeyKind::Unknown);
        assert_eq!(classify_access_key("AKIA-short"), AwsAccessKeyKind::Unknown);
    }

    #[test]
    fn parses_iam_user_arns_across_partitions_and_paths() {
        assert_eq!(
            parse_aws_principal_arn("arn:aws:iam::123456789012:user/service/backup").unwrap(),
            AwsPrincipal::User {
                account_id: "123456789012".to_string(),
                user_name: "backup".to_string(),
            }
        );
        assert_eq!(
            parse_aws_principal_arn("arn:aws-us-gov:iam::210987654321:user/incident-responder")
                .unwrap(),
            AwsPrincipal::User {
                account_id: "210987654321".to_string(),
                user_name: "incident-responder".to_string(),
            }
        );
        assert_eq!(
            parse_aws_principal_arn("arn:aws-cn:iam::111122223333:root").unwrap(),
            AwsPrincipal::Root { account_id: "111122223333".to_string() }
        );
    }

    #[test]
    fn identifies_unsupported_sts_principals() {
        assert_eq!(
            parse_aws_principal_arn(
                "arn:aws:sts::123456789012:assumed-role/incident-response/session"
            )
            .unwrap(),
            AwsPrincipal::AssumedRole { account_id: "123456789012".to_string() }
        );
        assert_eq!(
            parse_aws_principal_arn("arn:aws:sts::123456789012:federated-user/alice").unwrap(),
            AwsPrincipal::FederatedUser { account_id: "123456789012".to_string() }
        );
    }

    #[test]
    fn only_same_account_root_credentials_can_address_a_root_target() {
        let same_account_root = parse_aws_principal_arn("arn:aws:iam::123456789012:root").unwrap();
        let other_account_root = parse_aws_principal_arn("arn:aws:iam::210987654321:root").unwrap();
        let iam_user = parse_aws_principal_arn("arn:aws:iam::123456789012:user/responder").unwrap();

        assert!(responder_can_address_root("123456789012", &same_account_root));
        assert!(!responder_can_address_root("123456789012", &other_account_root));
        assert!(!responder_can_address_root("123456789012", &iam_user));
    }

    #[test]
    fn maps_iam_service_codes_to_structured_statuses() {
        assert_eq!(
            revocation_status_for_service_code(Some("AccessDenied")),
            AwsRevocationStatus::NotAuthorized
        );
        assert_eq!(
            revocation_status_for_service_code(Some("NoSuchEntity")),
            AwsRevocationStatus::NotFound
        );
        assert_eq!(
            revocation_status_for_service_code(Some("ServiceFailure")),
            AwsRevocationStatus::Failed
        );
        assert_eq!(revocation_status_for_service_code(None), AwsRevocationStatus::Failed);

        assert_eq!(
            revocation_status_for_iam_service_error(
                Some("ServiceFailure"),
                StatusCode::BAD_REQUEST
            ),
            AwsRevocationStatus::Unknown
        );
        assert_eq!(
            revocation_status_for_iam_service_error(None, StatusCode::INTERNAL_SERVER_ERROR),
            AwsRevocationStatus::Unknown
        );
        assert_eq!(
            revocation_status_for_iam_service_error(None, StatusCode::REQUEST_TIMEOUT),
            AwsRevocationStatus::Unknown
        );
        assert_eq!(
            revocation_status_for_iam_service_error(
                Some("RequestTimeout"),
                StatusCode::BAD_REQUEST
            ),
            AwsRevocationStatus::Unknown
        );
        assert_eq!(
            revocation_status_for_iam_service_error(Some("ExpiredToken"), StatusCode::FORBIDDEN),
            AwsRevocationStatus::NotAuthorized
        );
        assert_eq!(
            revocation_status_for_iam_service_error(Some("NoSuchEntity"), StatusCode::NOT_FOUND),
            AwsRevocationStatus::NotFound
        );
    }

    #[test]
    fn retries_transient_sts_responses() {
        assert!(is_transient_read_response(Some("ThrottlingException"), StatusCode::BAD_REQUEST));
        assert!(is_transient_read_response(Some("InternalError"), StatusCode::BAD_REQUEST));
        assert!(is_transient_read_response(None, StatusCode::BAD_GATEWAY));
        assert!(is_transient_read_response(None, StatusCode::GATEWAY_TIMEOUT));
        assert!(is_transient_read_response(None, StatusCode::REQUEST_TIMEOUT));
        assert!(!is_transient_read_response(Some("AccessDenied"), StatusCode::FORBIDDEN));
    }

    #[test]
    fn structured_values_have_stable_lowercase_names() {
        assert_eq!(AwsRevocationAction::default().to_string(), "deactivate");
        assert_eq!(AwsRevocationStatus::NotAuthorized.to_string(), "not_authorized");
        assert_eq!(AwsRevocationActor::Responder.to_string(), "responder");
        assert_eq!(serde_json::to_string(&AwsRevocationAction::Delete).unwrap(), "\"delete\"");
    }

    #[test]
    fn revocation_options_have_safe_region_and_timeout_defaults() {
        let options = AwsRevocationOptions::default();
        assert_eq!(effective_revocation_region(&options).unwrap(), "us-east-1");
        assert_eq!(options.attempt_timeout, Duration::from_secs(5));

        let responder_config = SdkConfig::builder().region(Region::new("us-gov-west-1")).build();
        let responder = AwsRevocationOptions::responder(&responder_config);
        assert_eq!(effective_revocation_region(&responder).unwrap(), "us-gov-west-1");

        let explicit =
            responder.with_region("cn-north-1").with_attempt_timeout(Duration::from_secs(12));
        assert_eq!(effective_revocation_region(&explicit).unwrap(), "cn-north-1");
        assert_eq!(explicit.attempt_timeout, Duration::from_secs(12));
    }

    #[tokio::test]
    async fn zero_revocation_timeout_is_rejected_before_network_access() {
        let result = revoke_aws_access_key_with_options(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            AwsRevocationOptions::default().with_attempt_timeout(Duration::ZERO),
        )
        .await
        .unwrap();

        assert_eq!(result.status, AwsRevocationStatus::Failed);
        assert!(result.message.contains("greater than zero"));
    }
}

#[derive(Debug)]
pub struct AwsCredentialValidation {
    pub is_valid: bool,
    pub status: StatusCode,
    pub outcome: ValidationOutcome,
    pub message: String,
    pub identity: Option<String>,
    pub account_id: Option<String>,
}

/// Validate one explicit AWS credential pair using the policy shared by scan and direct paths.
pub async fn validate_aws_credential_pair(
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
) -> AwsCredentialValidation {
    validate_aws_credential_pair_detailed(access_key_id, secret_access_key, session_token).await.0
}

pub(super) async fn validate_aws_credential_pair_detailed(
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
) -> (AwsCredentialValidation, AwsValidationDetails) {
    let account_id = aws_key_to_account_number(access_key_id).ok();

    if let Some(account_id) = should_skip_aws_validation(access_key_id) {
        return (
            AwsCredentialValidation {
                is_valid: false,
                status: StatusCode::PRECONDITION_REQUIRED,
                outcome: ValidationOutcome::Skipped,
                message: format!(
                    "(skip list entry) AWS validation not attempted for account {}.",
                    account_id
                ),
                identity: None,
                account_id: Some(account_id),
            },
            AwsValidationDetails::default(),
        );
    }

    if let Err(message) = validate_aws_credentials_input(access_key_id, secret_access_key) {
        return (
            AwsCredentialValidation {
                is_valid: false,
                status: StatusCode::BAD_REQUEST,
                outcome: ValidationOutcome::Unavailable,
                message,
                identity: None,
                account_id,
            },
            AwsValidationDetails::default(),
        );
    }

    match validate_aws_credentials_detailed(access_key_id, secret_access_key, session_token).await {
        Ok(result) => {
            let details = result.details;
            let outcome = AwsCredentialValidation {
                is_valid: result.is_valid,
                status: if result.is_valid { StatusCode::OK } else { StatusCode::FORBIDDEN },
                outcome: if result.is_valid {
                    ValidationOutcome::VerifiedActive
                } else {
                    ValidationOutcome::VerifiedInactive
                },
                identity: result.is_valid.then(|| result.message.clone()),
                message: result.message,
                account_id: details.account_id.clone().or(account_id),
            };
            (outcome, details)
        }
        Err(error) => (
            AwsCredentialValidation {
                is_valid: false,
                status: StatusCode::BAD_GATEWAY,
                outcome: ValidationOutcome::Unavailable,
                message: error.to_string(),
                identity: None,
                account_id,
            },
            AwsValidationDetails::default(),
        ),
    }
}

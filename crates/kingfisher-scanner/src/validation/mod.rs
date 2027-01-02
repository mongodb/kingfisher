//! Credential validation module for Kingfisher.
//!
//! This module provides functionality for validating detected secrets by checking
//! if they are still active/valid. All validation is gated behind the optional `validation` feature.
//!
//! # Features
//!
//! Enable validation in your `Cargo.toml`:
//!
//! ```toml
//! [dependencies]
//! kingfisher-scanner = { version = "7.0.0", features = ["validation"] }
//! ```
//!
//! Prefer `Validator` for automatic rule dispatch, credential association,
//! bounded concurrency, and explicit results (requires `validation`).
//! The protocol helpers below remain available for custom orchestration.
//!
//! # Available Validators
//!
//! - **HTTP**: Generic HTTP-based validation via configurable requests
//! - **gRPC**: Unary requests with trailers
//! - **AWS**: AWS credential validation via STS
//! - **GCP**: GCP service account validation
//! - **Azure**: Azure Storage credential validation
//! - **Databases**: MongoDB, MySQL, Postgres, JDBC
//! - **JWT**: JWT token validation
//! - **Raw**: provider/protocol-specific validators that need custom logic
//! - **SMTP**: TLS-protected AUTH PLAIN/LOGIN without sending messages, via CredentialUri or Raw
//! - **Ethereum**: network-free key parsing and address derivation

pub mod http_client;
pub mod limits;

pub(crate) mod candidates;
pub(crate) mod crypto_hash;
pub(crate) mod host_scheduler;
pub(crate) mod saslprep;
mod utils;
mod validation_body;

use kingfisher_core::ValidationOutcome;

pub mod http_validation;
mod oauth2;
pub use oauth2::OAuth2TokenCache;

pub mod revocation;

mod revoker;

pub use revoker::Revoker;

pub mod aws;
pub mod aws_types;

pub mod azure;

#[doc(hidden)]
pub mod bson_lite;

pub mod coinbase;

pub mod gcp;

pub mod jwt;

pub mod jdbc;

pub mod mongodb;

pub mod mysql;

pub mod postgres;

pub mod ethereum;

pub mod raw;

pub use utils::{find_closest_variable, process_captures};
pub use validation_body::{ValidationResponseBody, as_str, clone_as_string, from_string};

pub use http_validation::{
    SSRF_BLOCKED_MESSAGE, SsrfBlockedError, SsrfSafeResolver, build_request_builder,
    check_host_resolvable, check_url_resolvable, error_contains_ssrf_block,
    generate_http_cache_key_parts, is_ssrf_safe_ip, parse_http_method, process_headers,
    retry_multipart_request, retry_request, validate_response, with_request_template_globals,
};

#[doc(hidden)]
pub use http_validation::{
    check_host_resolvable_sync, check_url_resolvable_sync, retry_multipart_request_sync,
    retry_request_sync,
};

pub use raw::{RawValidationOutcome, required_vars as raw_required_vars, validate_raw};

#[doc(hidden)]
pub use raw::validate_raw_sync;

#[expect(deprecated)]
pub use http_validation::check_url_resolvable_safe;

pub use aws::{
    AwsRevocationAction, AwsRevocationActor, AwsRevocationCredentials, AwsRevocationOptions,
    AwsRevocationResult, AwsRevocationStatus, aws_key_to_account_number, generate_aws_cache_key,
    revoke_aws_access_key, revoke_aws_access_key_with_options, set_aws_skip_account_ids,
    set_aws_validation_concurrency, should_skip_aws_validation, validate_aws_credentials,
    validate_aws_credentials_input,
};

#[doc(hidden)]
pub use aws::{
    revoke_aws_access_key_sync, revoke_aws_access_key_with_options_sync,
    validate_aws_credentials_sync,
};

use std::sync::{LazyLock, OnceLock};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use kingfisher_core::fx_hash::FxHashMap;
use parking_lot::RwLock;

/// User agent string used for HTTP validation requests.
pub static GLOBAL_USER_AGENT: LazyLock<String> = LazyLock::new(build_user_agent);

static USER_AGENT_SUFFIX: OnceLock<String> = OnceLock::new();

const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
         AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/140.0.0.0 Safari/537.36";

fn build_user_agent() -> String {
    let base = format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    if let Some(suffix) = USER_AGENT_SUFFIX.get() {
        format!("{base} {suffix} {BROWSER_USER_AGENT}")
    } else {
        format!("{base} {BROWSER_USER_AGENT}")
    }
}

/// Configure a user-agent suffix that is appended after the Kingfisher package name/version.
///
/// The suffix is inserted before the browser portion of the user-agent. Empty or whitespace-only
/// values are ignored. This should be called once near program start prior to accessing
/// [`GLOBAL_USER_AGENT`].
pub fn set_user_agent_suffix<S: Into<String>>(suffix: Option<S>) {
    if let Some(suffix) = suffix {
        let trimmed = suffix.into().trim().to_string();
        if trimmed.is_empty() {
            return;
        }
        let _ = USER_AGENT_SUFFIX.set(trimmed);
    }
}

/// Cache duration for validation results (20 minutes).
pub const VALIDATION_CACHE_SECONDS: u64 = 1200;

/// Concurrent memoization map for validation results.
#[derive(Default)]
pub struct ValidationCache {
    entries: RwLock<FxHashMap<String, CachedResponse>>,
}

/// Snapshot entry returned by [`ValidationCache::get`].
pub struct CacheEntry {
    value: CachedResponse,
}

impl CacheEntry {
    /// Borrow the cached response.
    pub fn value(&self) -> &CachedResponse {
        &self.value
    }
}

impl ValidationCache {
    /// Create an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up a cached validation response by key.
    pub fn get(&self, key: &str) -> Option<CacheEntry> {
        self.entries.read().get(key).cloned().map(|value| CacheEntry { value })
    }

    /// Insert or replace a cached validation response.
    pub fn insert(&self, key: String, value: CachedResponse) -> CacheEntry {
        self.entries.write().insert(key, value.clone());
        CacheEntry { value }
    }

    /// Return the number of cached entries.
    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    /// Return whether the cache has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }

    /// Check whether `key` is currently cached.
    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.read().contains_key(key)
    }

    /// Remove and return the cached entry for `key`, if present.
    pub fn remove(&self, key: &str) -> Option<(String, CachedResponse)> {
        self.entries.write().remove_entry(key)
    }

    /// Remove all cached entries.
    pub fn clear(&self) {
        self.entries.write().clear();
    }
}

/// Cache type used for validation memoization.
pub type Cache = Arc<ValidationCache>;

/// A cached validation response.
#[derive(Clone)]
pub struct CachedResponse {
    /// The response body from validation.
    pub body: ValidationResponseBody,
    /// The HTTP status code.
    pub status: http::StatusCode,
    /// Whether the credential was valid.
    pub is_valid: bool,
    /// Semantic validation classification, including offline outcomes.
    pub outcome: ValidationOutcome,
    /// Private successful endpoint identity. Values may contain credentials.
    pub endpoint_variables: std::collections::BTreeMap<String, String>,
    /// When this result was cached.
    pub timestamp: Instant,
}

impl CachedResponse {
    /// Create a new cached response.
    pub fn new(body: ValidationResponseBody, status: http::StatusCode, is_valid: bool) -> Self {
        let outcome = ValidationOutcome::from_legacy(false, is_valid, status.as_u16());
        Self {
            body,
            status,
            is_valid,
            outcome,
            endpoint_variables: Default::default(),
            timestamp: Instant::now(),
        }
    }

    /// Override the inferred legacy outcome with an explicit semantic outcome.
    pub fn with_outcome(mut self, outcome: ValidationOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    /// Check if this cached response is still valid.
    pub fn is_still_valid(&self, cache_duration: Duration) -> bool {
        self.timestamp.elapsed() < cache_duration
    }
}

impl std::fmt::Debug for CachedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedResponse")
            .field("status", &self.status)
            .field("is_valid", &self.is_valid)
            .field("outcome", &self.outcome)
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_response_expiry() {
        let response = CachedResponse::new(from_string("test"), http::StatusCode::OK, true);

        assert!(response.is_still_valid(Duration::from_secs(60)));
        assert!(response.is_still_valid(Duration::from_secs(1)));
    }
}

/// Shared Betterleaks expression interpreter used by the CLI and embedding API.
pub mod betterleaks;

/// Unary gRPC transport and template helpers.
pub mod grpc;

mod preparation;
pub(crate) mod template_vars;
mod validator;

pub use preparation::{
    CredentialInputDiagnostic, revocation as inspect_revocation,
    rule_validation as inspect_rule_validation,
};

pub use validator::{
    ResolvedCredential, RevocationInputs, ValidatedFinding, Validator, ValidatorBuilder,
};

mod result;

pub use result::{ValidationReason, ValidationResult};

pub mod credential_uri;

pub mod engine;

pub use engine::ValidationEngine;

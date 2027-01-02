use std::{
    collections::{BTreeMap, VecDeque},
    panic::AssertUnwindSafe,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use kingfisher_core::ValidationOutcome;
use kingfisher_core::fx_hash::{FxHashMap, FxHashSet};
use kingfisher_rules::liquid::{self, Parser};
use kingfisher_scanner::validation::{
    http_client::StatusCode,
    limits::{self, SyncSemaphore},
};
use log::{info, trace, warn};
use parking_lot::RwLock;

use crate::{
    access_map::{AccessMapRequest, CollectedAccessMapRequest, FastlyValidationActivity},
    blob::BlobId,
    findings_store::FindingsStore,
    location::OffsetSpan,
    matcher::{OwnedBlobMatch, SerializableCaptures},
    provider_endpoints::ProviderEndpointOverrides,
    rules::rule::{BetterleaksAccessMapHandler, Rule, Validation},
    validation::{
        CachedResponse, CredentialUriTarget, classify_credential_uri, collect_missing_dependencies,
        internal_ip_policy::RuleInternalIpPolicy, utils, validate_scan_match,
        validate_scan_match_with_cancel, validation_context_values,
    },
    validation_body,
    validation_rate_limit::ValidationRateLimiter,
};
use kingfisher_scanner::validation::betterleaks::BetterleaksAnalysisEvidence;

struct AccessMapCandidate {
    request: AccessMapRequest,
    betterleaks_evidence: Option<BetterleaksAnalysisEvidence>,
}

#[derive(Clone, Default)]
pub struct AccessMapCollector {
    inner: Arc<RwLock<FxHashMap<u64, AccessMapCandidate>>>,
    finding_fingerprints: Arc<RwLock<FxHashMap<u64, FxHashSet<String>>>>,
    fastly_activity: Arc<RwLock<FxHashMap<u64, FastlyValidationActivity>>>,
    internal_ip_policy: RuleInternalIpPolicy,
    tls_mode: crate::cli::global::TlsMode,
    provider_endpoints: Arc<ProviderEndpointOverrides>,
}

struct ValidationInFlight {
    done: parking_lot::Mutex<bool>,
    condvar: parking_lot::Condvar,
}

impl ValidationInFlight {
    fn new() -> Self {
        Self { done: parking_lot::Mutex::new(false), condvar: parking_lot::Condvar::new() }
    }

    fn complete(&self) {
        let mut guard = self.done.lock();
        *guard = true;
        self.condvar.notify_all();
    }

    fn wait(&self) {
        let mut guard = self.done.lock();
        while !*guard {
            self.condvar.wait(&mut guard);
        }
    }
}

/// Build the same access-map request used by scanning for one known finding.
#[cfg(test)]
pub(crate) fn direct_access_map_requests(
    rule: Arc<Rule>,
    secret: &str,
    dependent_captures: BTreeMap<String, String>,
) -> Vec<AccessMapRequest> {
    direct_access_map_requests_with_options(
        rule,
        secret,
        dependent_captures,
        RuleInternalIpPolicy::default(),
        crate::cli::global::TlsMode::Strict,
    )
}

pub(crate) fn direct_access_map_requests_with_options(
    rule: Arc<Rule>,
    secret: &str,
    dependent_captures: BTreeMap<String, String>,
    internal_ip_policy: RuleInternalIpPolicy,
    tls_mode: crate::cli::global::TlsMode,
) -> Vec<AccessMapRequest> {
    let collector = AccessMapCollector::default()
        .with_internal_ip_policy(internal_ip_policy)
        .with_tls_mode(tls_mode);
    let mut synthetic_captures = smallvec::smallvec![crate::matcher::SerializableCapture {
        name: Some(crate::util::intern("TOKEN")),
        match_number: 0,
        start: 0,
        end: secret.len(),
        value: secret.into(),
    }];
    // Betterleaks dependent values are supplied to programs as globals, not finding
    // captures. Treating direct `--var`/endpoint values as captures would make analysis
    // redact ordinary configuration such as an environment name.
    if !matches!(rule.syntax().validation, Some(Validation::Betterleaks(_))) {
        synthetic_captures.extend(dependent_captures.iter().enumerate().map(
            |(index, (name, value))| crate::matcher::SerializableCapture {
                name: Some(crate::util::intern(name)),
                match_number: index.saturating_add(1).try_into().unwrap_or(i32::MAX),
                start: 0,
                end: value.len(),
                value: value.as_str().into(),
            },
        ));
    }
    let captures = SerializableCaptures { captures: synthetic_captures };
    let owned = OwnedBlobMatch {
        rule,
        blob_id: BlobId::new(b"direct-access-map"),
        finding_fingerprint: 0,
        matching_input_offset_span: OffsetSpan { start: 0, end: secret.len() },
        captures,
        validation_response_body: None,
        validation_response_status: StatusCode::OK,
        validation_success: true,
        validation_outcome: ValidationOutcome::VerifiedActive,
        calculated_entropy: 0.0,
        is_base64: false,
        dependent_captures,
        ambiguous_dependencies: Default::default(),
        dependency_candidates: Default::default(),
    };
    maybe_record_access_map(&owned, Some(&collector));
    collector.into_collected_requests().into_iter().map(|item| item.request).collect()
}

#[allow(dead_code)] // Retained for standalone providers awaiting compatible Betterleaks validators.
impl AccessMapCollector {
    pub(crate) fn with_internal_ip_policy(mut self, policy: RuleInternalIpPolicy) -> Self {
        self.internal_ip_policy = policy;
        self
    }

    pub(crate) fn with_tls_mode(mut self, tls_mode: crate::cli::global::TlsMode) -> Self {
        self.tls_mode = tls_mode;
        self
    }

    pub(crate) fn with_provider_endpoints(
        mut self,
        provider_endpoints: Arc<ProviderEndpointOverrides>,
    ) -> Self {
        self.provider_endpoints = provider_endpoints;
        self
    }

    fn lax_tls_for_rule(&self, rule: &Rule) -> bool {
        match self.tls_mode {
            crate::cli::global::TlsMode::Strict => false,
            crate::cli::global::TlsMode::Lax => {
                rule.tls_mode() == Some(kingfisher_rules::TlsMode::Lax)
            }
            crate::cli::global::TlsMode::Off => true,
        }
    }
    fn record_request(&self, key: u64, request: AccessMapRequest) {
        self.record_request_with_evidence(key, request, None);
    }
    fn record_request_with_evidence(
        &self,
        key: u64,
        request: AccessMapRequest,
        betterleaks_evidence: Option<BetterleaksAnalysisEvidence>,
    ) {
        self.finding_fingerprints
            .write()
            .entry(key)
            .or_default()
            .insert(request.finding_fingerprint().to_string());
        self.inner
            .write()
            .entry(key)
            .or_insert(AccessMapCandidate { request, betterleaks_evidence });
    }

    pub fn record_aws(
        &self,
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(
            format!("aws|{access_key}|{secret_key}|{}", session_token.unwrap_or_default())
                .as_bytes(),
        );
        self.record_request(
            key,
            AccessMapRequest::Aws {
                access_key: access_key.to_string(),
                secret_key: secret_key.to_string(),
                session_token: session_token.map(str::to_owned),
                fingerprint,
            },
        );
    }

    pub fn record_gcp(&self, credential_json: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(credential_json.as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Gcp { credential_json: credential_json.to_string(), fingerprint },
        );
    }

    pub fn record_gcp_api_key(&self, api_key: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(api_key.as_bytes());
        self.record_request(
            key,
            AccessMapRequest::GcpApiKey { api_key: api_key.to_string(), fingerprint },
        );
    }

    pub fn record_azure(
        &self,
        credential_json: &str,
        containers: Option<Vec<String>>,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(credential_json.as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Azure {
                credential_json: credential_json.to_string(),
                containers,
                fingerprint,
            },
        );
    }

    pub fn record_azure_devops(&self, token: &str, organization: &str, fingerprint: String) {
        let key =
            xxhash_rust::xxh3::xxh3_64(format!("azure_devops|{organization}|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::AzureDevops {
                token: token.to_string(),
                organization: organization.to_string(),
                fingerprint,
            },
        );
    }

    pub fn record_github(&self, token: &str, fingerprint: String) {
        self.record_github_at(token, None, fingerprint);
    }

    pub fn record_github_at(&self, token: &str, api_endpoint: Option<&str>, fingerprint: String) {
        let endpoint = api_endpoint
            .map(|endpoint| endpoint.trim_end_matches('/'))
            .filter(|endpoint| endpoint.trim_end_matches('/') != "https://api.github.com");
        let key = xxhash_rust::xxh3::xxh3_64(
            format!("github|{}|{token}", endpoint.unwrap_or("https://api.github.com")).as_bytes(),
        );
        let request = match endpoint {
            Some(api_endpoint) => AccessMapRequest::GithubAt {
                token: token.to_string(),
                fingerprint,
                api_endpoint: api_endpoint.to_string(),
            },
            None => AccessMapRequest::Github { token: token.to_string(), fingerprint },
        };
        self.record_request(key, request);
    }

    pub fn record_gitlab(&self, token: &str, fingerprint: String) {
        self.record_gitlab_at(token, None, fingerprint);
    }

    pub fn record_gitlab_at(&self, token: &str, api_endpoint: Option<&str>, fingerprint: String) {
        let endpoint = api_endpoint
            .map(|endpoint| endpoint.trim_end_matches('/'))
            .filter(|endpoint| endpoint.trim_end_matches('/') != "https://gitlab.com/api/v4");
        let key = xxhash_rust::xxh3::xxh3_64(
            format!("gitlab|{}|{token}", endpoint.unwrap_or("https://gitlab.com/api/v4"))
                .as_bytes(),
        );
        let request = match endpoint {
            Some(api_endpoint) => AccessMapRequest::GitlabAt {
                token: token.to_string(),
                fingerprint,
                api_endpoint: api_endpoint.to_string(),
            },
            None => AccessMapRequest::Gitlab { token: token.to_string(), fingerprint },
        };
        self.record_request(key, request);
    }

    pub fn record_slack(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("slack|{token}").as_bytes());
        self.record_request(key, AccessMapRequest::Slack { token: token.to_string(), fingerprint });
    }

    pub fn record_postgres(
        &self,
        uri: &str,
        lax_tls: bool,
        allow_internal_ips: bool,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("postgres|{uri}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Postgres {
                uri: uri.to_string(),
                lax_tls,
                allow_internal_ips,
                fingerprint,
            },
        );
    }

    pub fn record_mongodb(
        &self,
        uri: &str,
        lax_tls: bool,
        allow_internal_ips: bool,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("mongodb|{uri}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::MongoDB {
                uri: uri.to_string(),
                lax_tls,
                allow_internal_ips,
                fingerprint,
            },
        );
    }

    pub fn record_huggingface(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("huggingface|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::HuggingFace { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_gitea(&self, token: &str, fingerprint: String) {
        self.record_gitea_at(token, None, fingerprint);
    }

    pub fn record_gitea_at(&self, token: &str, api_endpoint: Option<&str>, fingerprint: String) {
        let endpoint = api_endpoint
            .map(|endpoint| endpoint.trim_end_matches('/'))
            .filter(|endpoint| endpoint.trim_end_matches('/') != "https://gitea.com/api/v1");
        let key = xxhash_rust::xxh3::xxh3_64(
            format!("gitea|{}|{token}", endpoint.unwrap_or("https://gitea.com/api/v1")).as_bytes(),
        );
        let request = match endpoint {
            Some(api_endpoint) => AccessMapRequest::GiteaAt {
                token: token.to_string(),
                fingerprint,
                api_endpoint: api_endpoint.to_string(),
            },
            None => AccessMapRequest::Gitea { token: token.to_string(), fingerprint },
        };
        self.record_request(key, request);
    }

    pub fn record_bitbucket(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("bitbucket|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Bitbucket { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_buildkite(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("buildkite|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Buildkite { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_harness(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("harness|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Harness { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_openai(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("openai|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::OpenAI { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_anthropic(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("anthropic|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Anthropic { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_salesforce(&self, token: &str, instance: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("salesforce|{instance}|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Salesforce {
                token: token.to_string(),
                instance: instance.to_string(),
                fingerprint,
            },
        );
    }

    pub fn record_weightsandbiases(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("weightsandbiases|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::WeightsAndBiases { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_microsoft_teams(&self, webhook_url: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("microsoft_teams|{webhook_url}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::MicrosoftTeams { webhook_url: webhook_url.to_string(), fingerprint },
        );
    }

    pub fn record_airtable(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("airtable|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Airtable { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_alibaba(
        &self,
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(
            format!("alibaba|{access_key}|{secret_key}|{}", session_token.unwrap_or("")).as_bytes(),
        );
        self.record_request(
            key,
            AccessMapRequest::Alibaba {
                access_key: access_key.to_string(),
                secret_key: secret_key.to_string(),
                session_token: session_token.map(|value| value.to_string()),
                fingerprint,
            },
        );
    }

    pub fn record_algolia(&self, app_id: &str, api_key: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("algolia|{app_id}|{api_key}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Algolia {
                app_id: app_id.to_string(),
                api_key: api_key.to_string(),
                fingerprint,
            },
        );
    }

    pub fn record_artifactory(
        &self,
        token: &str,
        base_url: Option<&str>,
        allow_internal_ips: bool,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("artifactory|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Artifactory {
                token: token.to_string(),
                base_url: base_url.map(|s| s.to_string()),
                allow_internal_ips,
                fingerprint,
            },
        );
    }

    pub fn record_auth0(
        &self,
        client_id: &str,
        client_secret: &str,
        domain: &str,
        allow_internal_ips: bool,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(
            format!("auth0|{domain}|{client_id}|{client_secret}|{allow_internal_ips}").as_bytes(),
        );
        self.record_request(
            key,
            AccessMapRequest::Auth0 {
                client_id: client_id.to_string(),
                client_secret: client_secret.to_string(),
                domain: domain.to_string(),
                allow_internal_ips,
                fingerprint,
            },
        );
    }

    pub fn record_circleci(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("circleci|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::CircleCI { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_digitalocean(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("digitalocean|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::DigitalOcean { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_fastly(&self, token: &str, fingerprint: String) {
        self.record_fastly_with_activity(token, fingerprint, None);
    }

    fn record_fastly_with_activity(
        &self,
        token: &str,
        fingerprint: String,
        activity: Option<FastlyValidationActivity>,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("fastly|{token}").as_bytes());
        if let Some(activity) = activity {
            self.fastly_activity.write().entry(key).or_insert(activity);
        }
        self.record_request(
            key,
            AccessMapRequest::Fastly { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_hubspot(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("hubspot|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::HubSpot { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_ibm_cloud(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("ibm_cloud|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::IbmCloud { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_jira(
        &self,
        token: &str,
        base_url: &str,
        allow_internal_ips: bool,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("jira|{base_url}|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Jira {
                token: token.to_string(),
                base_url: base_url.to_string(),
                allow_internal_ips,
                fingerprint,
            },
        );
    }

    pub fn record_mysql(
        &self,
        uri: &str,
        lax_tls: bool,
        allow_internal_ips: bool,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("mysql|{uri}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::MySQL {
                uri: uri.to_string(),
                lax_tls,
                allow_internal_ips,
                fingerprint,
            },
        );
    }

    pub fn record_paypal(&self, client_id: &str, client_secret: &str, fingerprint: String) {
        let key =
            xxhash_rust::xxh3::xxh3_64(format!("paypal|{client_id}|{client_secret}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::PayPal {
                client_id: client_id.to_string(),
                client_secret: client_secret.to_string(),
                fingerprint,
            },
        );
    }

    pub fn record_plaid(&self, client_id: &str, secret: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("plaid|{client_id}|{secret}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Plaid {
                client_id: client_id.to_string(),
                secret: secret.to_string(),
                fingerprint,
            },
        );
    }

    pub fn record_sendgrid(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("sendgrid|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::SendGrid { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_sendinblue(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("sendinblue|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Sendinblue { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_shopify(&self, token: &str, subdomain: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("shopify|{subdomain}|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Shopify {
                token: token.to_string(),
                subdomain: subdomain.to_string(),
                fingerprint,
            },
        );
    }

    pub fn record_square(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("square|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Square { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_stripe(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("stripe|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Stripe { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_terraform(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("terraform|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Terraform { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_xray(
        &self,
        token: &str,
        base_url: Option<&str>,
        allow_internal_ips: bool,
        fingerprint: String,
    ) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("xray|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Xray {
                token: token.to_string(),
                base_url: base_url.map(|s| s.to_string()),
                allow_internal_ips,
                fingerprint,
            },
        );
    }

    pub fn record_zendesk(&self, token: &str, subdomain: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("zendesk|{subdomain}|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Zendesk {
                token: token.to_string(),
                subdomain: subdomain.to_string(),
                fingerprint,
            },
        );
    }

    pub fn record_monday(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("monday|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Monday { token: token.to_string(), fingerprint },
        );
    }

    pub fn record_asana(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("asana|{token}").as_bytes());
        self.record_request(key, AccessMapRequest::Asana { token: token.to_string(), fingerprint });
    }

    pub fn record_pinecone(&self, token: &str, fingerprint: String) {
        let key = xxhash_rust::xxh3::xxh3_64(format!("pinecone|{token}").as_bytes());
        self.record_request(
            key,
            AccessMapRequest::Pinecone { token: token.to_string(), fingerprint },
        );
    }

    #[cfg(test)]
    fn into_requests(self) -> Vec<AccessMapRequest> {
        self.into_collected_requests().into_iter().map(|collected| collected.request).collect()
    }

    pub(crate) fn into_collected_requests(self) -> Vec<CollectedAccessMapRequest> {
        let inner = self.inner.read();
        let fingerprints_map = self.finding_fingerprints.read();
        let fastly_map = self.fastly_activity.read();
        let mut requests: Vec<_> = inner
            .iter()
            .map(|(&key, entry)| {
                let mut finding_fingerprints = fingerprints_map
                    .get(&key)
                    .map(|fingerprints| fingerprints.iter().cloned().collect::<Vec<_>>())
                    .unwrap_or_else(|| vec![entry.request.finding_fingerprint().to_string()]);
                kingfisher_core::sort_stable(&mut finding_fingerprints);
                CollectedAccessMapRequest {
                    request: entry.request.clone(),
                    finding_fingerprints,
                    betterleaks_evidence: entry.betterleaks_evidence.clone(),
                    fastly_activity: fastly_map.get(&key).cloned(),
                }
            })
            .collect();
        crate::util::sort_stable_by(&mut requests, |a, b| {
            a.finding_fingerprints.first().cmp(&b.finding_fingerprints.first())
        });
        requests
    }
}

/// Groups matches that share a validation cache key. Each group yields one
/// representative to validate, its duplicates, and how many of the group's
/// occurrences are reportable (visible), which is what the progress counter counts.
fn group_reportable_for_validation<T>(
    items: impl IntoIterator<Item = (T, bool)>,
    key: impl Fn(&T) -> String,
    reportable: impl Fn(bool) -> bool,
) -> Vec<(T, Vec<T>, u64)> {
    let mut by_key: FxHashMap<String, (Vec<T>, u64)> = FxHashMap::default();
    for (item, visible) in items {
        let (group, count) = by_key.entry(key(&item)).or_default();
        group.push(item);
        *count += u64::from(reportable(visible));
    }
    by_key.into_values().map(|(mut group, checked)| (group.remove(0), group, checked)).collect()
}

/// Computes the effective async validation concurrency limit for a scan.
///
/// Validation is network I/O bound rather than CPU bound. Preserve serial
/// execution for explicit `--jobs 1`, while decoupling multi-job scans from
/// the CPU worker count (64..=128 global slots paired with `HostScheduler`
/// per-host concurrency caps so slow/dead endpoints do not starve healthy ones).
pub(crate) fn effective_validation_concurrency(num_jobs: usize) -> usize {
    let cpu_jobs = if num_jobs > 0 {
        num_jobs
    } else {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    };
    if cpu_jobs <= 1 { 1 } else { cpu_jobs.saturating_mul(8).clamp(64, 128) }
}

const STREAMING_VALIDATION_QUEUE_CAPACITY: usize = 2048;
const STREAMING_VALIDATION_SEEN_LIMIT: usize = 65_536;

fn is_streaming_validation_eligible(m: &crate::matcher::Match) -> bool {
    let syntax = m.rule.syntax();
    m.visible
        && syntax.is_authoritative()
        && syntax.depends_on_rule.is_empty()
        && syntax.validation.is_some()
        && !matches!(syntax.validation, Some(Validation::Assumed))
        && m.ambiguous_dependencies.is_empty()
        && m.dependency_candidates.is_empty()
}

struct StreamQueueState {
    queue: VecDeque<OwnedBlobMatch>,
    stop_accepting: bool,
    cancel_in_flight: bool,
}

#[derive(Clone)]
struct StreamQueue {
    state: Arc<parking_lot::Mutex<StreamQueueState>>,
    condvar: Arc<parking_lot::Condvar>,
    capacity: usize,
}

impl StreamQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Arc::new(parking_lot::Mutex::new(StreamQueueState {
                queue: VecDeque::new(),
                stop_accepting: false,
                cancel_in_flight: false,
            })),
            condvar: Arc::new(parking_lot::Condvar::new()),
            capacity,
        }
    }

    #[allow(clippy::result_large_err)]
    fn try_send(&self, item: OwnedBlobMatch) -> std::result::Result<(), OwnedBlobMatch> {
        let mut state = self.state.lock();
        if state.stop_accepting || state.cancel_in_flight || state.queue.len() >= self.capacity {
            return Err(item);
        }
        state.queue.push_back(item);
        self.condvar.notify_one();
        Ok(())
    }

    fn pop_blocking(&self) -> Option<OwnedBlobMatch> {
        let mut state = self.state.lock();
        loop {
            if state.cancel_in_flight || state.stop_accepting {
                return None;
            }
            if let Some(item) = state.queue.pop_front() {
                return Some(item);
            }
            self.condvar.wait(&mut state);
        }
    }

    fn is_stopped_or_canceled(&self) -> bool {
        let state = self.state.lock();
        state.stop_accepting || state.cancel_in_flight
    }

    fn finish_submission(&self) {
        let mut state = self.state.lock();
        state.stop_accepting = true;
        state.queue.clear();
        self.condvar.notify_all();
    }

    fn cancel(&self) {
        let mut state = self.state.lock();
        state.stop_accepting = true;
        state.cancel_in_flight = true;
        state.queue.clear();
        self.condvar.notify_all();
    }
}

/// Non-blocking sender passed to the datastore writer thread so simple,
/// non-dependent findings begin background validation while scanning continues.
#[derive(Clone)]
pub(crate) struct StreamingValidationSender {
    tx: StreamQueue,
    seen: Arc<Mutex<FxHashSet<String>>>,
    stop_accepting: Arc<AtomicBool>,
}

impl StreamingValidationSender {
    /// Queues an eligible finding for background validation without blocking
    /// scan workers. Queue-full drops are harmless because the post-scan
    /// validation phase still processes every finding in the datastore.
    pub(crate) fn try_submit_match(&self, m: &crate::matcher::Match) {
        if self.stop_accepting.load(Ordering::Relaxed) || !is_streaming_validation_eligible(m) {
            return;
        }
        let secret = validation_input(&m.rule, &m.groups);
        let key = validation_group_key(m.rule.id(), secret, &m.groups);
        {
            let seen = self.seen.lock().unwrap();
            if seen.len() >= STREAMING_VALIDATION_SEEN_LIMIT || seen.contains(&key) {
                return;
            }
        }
        let om = OwnedBlobMatch::convert_match_to_owned_blobmatch(m, Arc::clone(&m.rule));
        if self.tx.try_send(om).is_ok() {
            let mut seen = self.seen.lock().unwrap();
            if seen.len() < STREAMING_VALIDATION_SEEN_LIMIT {
                seen.insert(key);
            }
        }
    }
}

/// Runs validation for simple findings concurrently with scanning,
/// warming `VALIDATION_CACHE` and coalescing in-flight work with
/// `run_secret_validation`.
pub(crate) struct StreamingValidator {
    queue: StreamQueue,
    seen: Arc<Mutex<FxHashSet<String>>>,
    stop_accepting: Arc<AtomicBool>,
    permits: Arc<SyncSemaphore>,
    cancel: Arc<kingfisher_scanner::__cli_internals::validation_cancel::CancelSignal>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl StreamingValidator {
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn spawn(
        parser: Parser,
        clients: crate::validation::ValidationClients,
        permits: Arc<SyncSemaphore>,
        rate_limiter: Option<Arc<ValidationRateLimiter>>,
        provider_endpoints: Arc<ProviderEndpointOverrides>,
        validation_timeout: Duration,
        validation_retries: u32,
        max_body_len: usize,
        network_limits: limits::NetworkLimits,
    ) -> Self {
        let queue = StreamQueue::new(STREAMING_VALIDATION_QUEUE_CAPACITY);
        let seen = Arc::new(Mutex::new(FxHashSet::default()));
        let stop_accepting = Arc::new(AtomicBool::new(false));
        let cancel = kingfisher_scanner::__cli_internals::validation_cancel::CancelSignal::new();

        let queue_worker = queue.clone();
        let worker_permits = Arc::clone(&permits);
        let worker_cancel = Arc::clone(&cancel);
        let clients = clients.ensure_scan_run();

        let handle = std::thread::Builder::new()
            .name("kf-stream-val".to_string())
            .spawn(move || {
                let empty_missing: Arc<FxHashMap<String, Vec<String>>> =
                    Arc::new(FxHashMap::default());
                let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();

                while let Some(mut om) = queue_worker.pop_blocking() {
                    let permit = loop {
                        if queue_worker.is_stopped_or_canceled() {
                            break None;
                        }
                        if let Some(permit) = worker_permits
                            .try_acquire_owned_until(Instant::now() + Duration::from_millis(25))
                        {
                            break Some(permit);
                        }
                    };
                    let Some(permit) = permit else {
                        break;
                    };

                    if queue_worker.is_stopped_or_canceled()
                        || crate::validation::is_validation_cached_or_in_flight(
                            &om,
                            clients.http_fallbacks,
                        )
                    {
                        drop(permit);
                        continue;
                    }

                    let mut still_running = Vec::with_capacity(workers.len());
                    for worker in workers.drain(..) {
                        if worker.is_finished() {
                            let _ = worker.join();
                        } else {
                            still_running.push(worker);
                        }
                    }
                    workers = still_running;

                    let parser = parser.clone();
                    let clients = clients.clone();
                    let rate_limiter = rate_limiter.clone();
                    let provider_endpoints = provider_endpoints.clone();
                    let empty_missing = Arc::clone(&empty_missing);
                    let cancel = Arc::clone(&worker_cancel);
                    if let Ok(worker) = std::thread::Builder::new()
                        .name("kf-stream-val-worker".to_string())
                        .spawn(move || {
                            let _permit = permit;
                            network_limits.sync_scope(|| {
                                validate_scan_match_with_cancel(
                                    &mut om,
                                    &parser,
                                    &clients,
                                    &empty_missing,
                                    validation_timeout,
                                    validation_retries,
                                    rate_limiter.as_deref(),
                                    &provider_endpoints,
                                    max_body_len,
                                    Some(&cancel),
                                );
                            });
                        })
                    {
                        workers.push(worker);
                    }
                }

                for worker in workers {
                    let _ = worker.join();
                }
            })
            .expect("failed to spawn streaming validation thread");

        Self { queue, seen, stop_accepting, permits, cancel, handle: Some(handle) }
    }

    pub(crate) fn sender(&self) -> StreamingValidationSender {
        StreamingValidationSender {
            tx: self.queue.clone(),
            seen: Arc::clone(&self.seen),
            stop_accepting: Arc::clone(&self.stop_accepting),
        }
    }

    pub(crate) fn permits(&self) -> Arc<SyncSemaphore> {
        Arc::clone(&self.permits)
    }

    /// Stops starting new background validations once scanning finishes while
    /// allowing already-started requests to complete and coalesce with
    /// `run_secret_validation`.
    pub(crate) fn finish_submission(&mut self) {
        self.stop_accepting.store(true, Ordering::Release);
        self.queue.finish_submission();
        if let Ok(mut seen) = self.seen.lock() {
            seen.clear();
            seen.shrink_to_fit();
        }
    }

    /// Waits for any remaining in-flight background validations to finish so no
    /// task outlives the scan's validation cache lifetime.
    pub(crate) fn join(mut self) {
        self.finish_submission();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    /// Aborts any in-flight background validations and awaits their shutdown so
    /// no task can access or mutate global validation caches after returning.
    pub(crate) fn cancel_and_join(mut self) {
        self.stop_accepting.store(true, Ordering::Release);
        self.cancel.cancel();
        self.queue.cancel();
        if let Ok(mut seen) = self.seen.lock() {
            seen.clear();
            seen.shrink_to_fit();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for StreamingValidator {
    fn drop(&mut self) {
        self.stop_accepting.store(true, Ordering::Release);
        self.cancel.cancel();
        self.queue.cancel();
        if let Ok(mut seen) = self.seen.lock() {
            seen.clear();
            seen.shrink_to_fit();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[expect(clippy::too_many_arguments)]
pub fn run_secret_validation(
    datastore: Arc<Mutex<FindingsStore>>,
    parser: &Parser,
    clients: &crate::validation::ValidationClients,
    num_jobs: usize,
    range: Option<std::ops::Range<usize>>,
    access_map: Option<AccessMapCollector>,
    rate_limiter: Option<Arc<ValidationRateLimiter>>,
    provider_endpoints: Arc<ProviderEndpointOverrides>,
    validation_timeout: Duration,
    validation_retries: u32,
    max_body_len: usize,
) -> Result<()> {
    run_secret_validation_with_permits(
        datastore,
        parser,
        clients,
        num_jobs,
        range,
        access_map,
        rate_limiter,
        provider_endpoints,
        validation_timeout,
        validation_retries,
        max_body_len,
        None,
    )
}

#[expect(clippy::too_many_arguments)]
pub(crate) fn run_secret_validation_with_permits(
    datastore: Arc<Mutex<FindingsStore>>,
    parser: &Parser,
    clients: &crate::validation::ValidationClients,
    num_jobs: usize,
    range: Option<std::ops::Range<usize>>,
    access_map: Option<AccessMapCollector>,
    rate_limiter: Option<Arc<ValidationRateLimiter>>,
    provider_endpoints: Arc<ProviderEndpointOverrides>,
    validation_timeout: Duration,
    validation_retries: u32,
    max_body_len: usize,
    shared_permits: Option<Arc<SyncSemaphore>>,
) -> Result<()> {
    let scan_clients = clients.ensure_scan_run();
    let clients = &scan_clients;

    // ── 1. Concurrency & counters ───────────────────────────────────────────
    let validation_concurrency = effective_validation_concurrency(num_jobs);
    let validation_permits =
        shared_permits.unwrap_or_else(|| Arc::new(SyncSemaphore::new(validation_concurrency)));
    let success_count = Arc::new(AtomicUsize::new(0));
    let fail_count = Arc::new(AtomicUsize::new(0));

    // ── 2. Partition matches into disjoint index sets in a single pass ──────
    //  • simple_indices + simple_reps: blobs where no rule has dependencies
    //  • dependent_blobs: exact match indices per blob needing dependency context
    //  Never clone Arc<FindingsStoreMessage> here so Arc::make_mut updates in-place.
    let start = range.as_ref().map_or(0, |r| r.start);
    let (simple_indices, simple_reps, dependent_blobs, reportable_total) = {
        let ds = datastore.lock().unwrap();
        let all = ds.get_matches();
        let slice = if let Some(ref r) = range { &all[r.clone()] } else { all };

        let reportable_total = slice
            .iter()
            .filter(|message| crate::scan_progress::reportable(message.2.visible))
            .count() as u64;
        let mut by_blob: FxHashMap<BlobId, Vec<usize>> = FxHashMap::default();
        for (offset, arc_msg) in slice.iter().enumerate() {
            by_blob.entry(arc_msg.1.id).or_default().push(start + offset);
        }

        let mut simple_indices = Vec::new();
        let mut representatives: FxHashMap<String, (OwnedBlobMatch, u64)> = FxHashMap::default();
        let mut dep_blobs: FxHashMap<BlobId, Vec<usize>> = FxHashMap::default();
        for (blob_id, indices) in by_blob {
            if indices.iter().any(|&idx| !all[idx].2.rule.syntax().depends_on_rule.is_empty()) {
                dep_blobs.insert(blob_id, indices);
            } else {
                for idx in indices {
                    simple_indices.push(idx);
                    let arc_msg = &all[idx];
                    // Group by the actual validator input: CredentialUri uses the full URI;
                    // other rules use their primary capture. External fingerprint compatibility
                    // is handled separately by reporting and must not select validator inputs.
                    let secret = validation_input(&arc_msg.2.rule, &arc_msg.2.groups);
                    let group_key =
                        validation_group_key(arc_msg.2.rule.id(), secret, &arc_msg.2.groups);
                    trace!(
                        "Grouping finding for validation rule_id={} external_fingerprint={} validation_group_key={}",
                        arc_msg.2.rule.id(),
                        arc_msg.2.finding_fingerprint,
                        group_key
                    );
                    // Validate one representative, but advance all reportable findings resolved
                    // by that check. Hidden helpers still validate without entering the counters.
                    let checked = u64::from(crate::scan_progress::reportable(arc_msg.2.visible));
                    representatives
                        .entry(group_key)
                        .and_modify(|(_, count)| *count += checked)
                        .or_insert_with(|| {
                            (
                                OwnedBlobMatch::convert_match_to_owned_blobmatch(
                                    &arc_msg.2,
                                    arc_msg.2.rule.clone(),
                                ),
                                checked,
                            )
                        });
                }
            }
        }
        (simple_indices, representatives, dep_blobs, reportable_total)
    };
    let validation_progress = crate::scan_progress::validating(reportable_total);

    if !simple_reps.is_empty() || !dependent_blobs.is_empty() {
        info!("Starting secret validation phase...");
    }

    // Run Phase 1 (simple globally-deduplicated rules) and Phase 2 (dependent blobs)
    // concurrently, sharing `validation_permits` so total active validations remain
    // strictly bounded while neither phase blocks behind the other's tail stragglers.
    let phase1 = || {
        if simple_reps.is_empty() {
            return;
        }
        trace!(
            "Validation grouping complete (internal dedup) total_findings={} unique_validation_groups={}",
            simple_indices.len(),
            simple_reps.len()
        );

        let validation_results = RwLock::new(FxHashMap::<String, CachedResponse>::default());
        let empty_missing: FxHashMap<String, Vec<String>> = FxHashMap::default();
        let empty_cache: RwLock<FxHashMap<String, CachedResponse>> =
            RwLock::new(FxHashMap::default());
        let empty_inflight: RwLock<FxHashMap<String, Arc<ValidationInFlight>>> =
            RwLock::new(FxHashMap::default());

        limits::run_bounded_unordered_sync(
            simple_reps.into_iter(),
            validation_concurrency,
            |(key, (mut om, checked))| {
                let _permit = if crate::validation::is_validation_cached_or_in_flight(
                    &om,
                    clients.http_fallbacks,
                ) {
                    None
                } else {
                    Some(validation_permits.acquire_owned())
                };
                validate_single(
                    &mut om,
                    parser,
                    clients,
                    &empty_missing,
                    &empty_cache,
                    &empty_inflight,
                    &success_count,
                    &fail_count,
                    access_map.as_ref(),
                    rate_limiter.as_deref(),
                    &provider_endpoints,
                    validation_timeout,
                    validation_retries,
                    max_body_len,
                );

                let cr = CachedResponse {
                    body: om.validation_response_body.clone(),
                    status: om.validation_response_status,
                    is_valid: om.validation_success,
                    outcome: om.validation_outcome,
                    endpoint_variables: crate::validation::endpoint_variables(
                        &om.dependent_captures,
                    ),
                    timestamp: Instant::now(),
                };
                validation_results.write().insert(key, cr);
                validation_progress.advance(checked);
            },
            |()| {},
        );

        // Apply Phase 1 results in-place to the disjoint simple index set.
        let validation_results = validation_results.into_inner();
        let mut ds = datastore.lock().unwrap();
        let matches = ds.get_matches_mut();
        for index in simple_indices {
            let match_arc = &mut matches[index];
            let secret = validation_input(&match_arc.2.rule, &match_arc.2.groups);
            let key = validation_group_key(match_arc.2.rule.id(), secret, &match_arc.2.groups);
            if let Some(cr) = validation_results.get(&key) {
                let (_, _, existing) = Arc::make_mut(match_arc);
                existing.validation_success = cr.is_valid;
                existing.validation_response_status = cr.status.as_u16();
                existing.validation_response_body = cr.body.clone();
                existing.validation_outcome = cr.outcome;
                crate::validation::apply_endpoint_variables(
                    &existing.rule,
                    &mut existing.dependent_captures,
                    cr.endpoint_variables.clone(),
                );
            }
        }
    };

    let phase2 = || {
        if dependent_blobs.is_empty() {
            return;
        }
        let mut blob_ids: Vec<_> = dependent_blobs.keys().cloned().collect();
        kingfisher_core::sort_stable(&mut blob_ids);

        let val_cache = RwLock::new(FxHashMap::<String, CachedResponse>::default());
        let in_flight = RwLock::new(FxHashMap::<String, Arc<ValidationInFlight>>::default());

        // Flatten dependent-blob groups into a single bounded worker pool
        // (`validation_concurrency` threads total instead of nested N^2 pools).
        // Each blob is expanded lazily by the iterator, and each finished group
        // commits its disjoint indices immediately so response bodies are freed.
        let work_items = blob_ids.into_iter().flat_map(|blob_id| {
            let indices = &dependent_blobs[&blob_id];
            let (owned, visibility) = {
                let ds = datastore.lock().unwrap();
                let all = ds.get_matches();
                let mut owned = Vec::with_capacity(indices.len());
                let mut visibility = Vec::with_capacity(indices.len());
                for &index in indices {
                    let arc_msg = &all[index];
                    owned.push(OwnedBlobMatch::convert_match_to_owned_blobmatch(
                        &arc_msg.2,
                        arc_msg.2.rule.clone(),
                    ));
                    visibility.push(arc_msg.2.visible);
                }
                (owned, visibility)
            };

            let missing_deps = Arc::new(collect_missing_dependencies(&owned, None));
            let reps = group_reportable_for_validation(
                owned.into_iter().zip(visibility),
                |om| build_cache_key_with_policy(om, clients.http_fallbacks),
                crate::scan_progress::reportable,
            );
            reps.into_iter().map(move |(rep, dups, checked)| {
                (blob_id, Arc::clone(&missing_deps), rep, dups, checked)
            })
        });

        limits::run_bounded_unordered_sync(
            work_items,
            validation_concurrency,
            |(blob_id, missing_deps, mut rep, mut dups, checked)| {
                let _permit = if !crate::validation::candidates::ready_with_fallbacks(
                    &rep,
                    clients.http_fallbacks,
                ) && crate::validation::is_validation_cached_or_in_flight(
                    &rep,
                    clients.http_fallbacks,
                ) {
                    None
                } else {
                    Some(validation_permits.acquire_owned())
                };
                validate_single(
                    &mut rep,
                    parser,
                    clients,
                    &missing_deps,
                    &val_cache,
                    &in_flight,
                    &success_count,
                    &fail_count,
                    access_map.as_ref(),
                    rate_limiter.as_deref(),
                    &provider_endpoints,
                    validation_timeout,
                    validation_retries,
                    max_body_len,
                );
                for d in &mut dups {
                    d.validation_success = rep.validation_success;
                    d.validation_response_body = rep.validation_response_body.clone();
                    d.validation_response_status = rep.validation_response_status;
                    d.validation_outcome = rep.validation_outcome;
                    d.dependent_captures = rep.dependent_captures.clone();
                    d.ambiguous_dependencies = rep.ambiguous_dependencies.clone();
                    d.dependency_candidates = rep.dependency_candidates.clone();
                }
                // Advance per resolved reportable group, not per blob:
                // a blob can contain many slow independent checks.
                validation_progress.advance(checked);
                let mut out = vec![rep];
                out.extend(dups);
                (blob_id, out)
            },
            |(blob_id, group)| {
                type DepUpdate = (
                    bool,
                    crate::validation_body::ValidationResponseBody,
                    u16,
                    kingfisher_core::ValidationOutcome,
                    std::collections::BTreeMap<String, String>,
                    std::collections::BTreeMap<String, usize>,
                );
                let mut dep_updates: FxHashMap<(BlobId, OffsetSpan, String), DepUpdate> =
                    FxHashMap::default();
                for om in group {
                    dep_updates.insert(
                        (om.blob_id, om.matching_input_offset_span, om.rule.id().to_string()),
                        (
                            om.validation_success,
                            om.validation_response_body,
                            om.validation_response_status.as_u16(),
                            om.validation_outcome,
                            om.dependent_captures,
                            om.ambiguous_dependencies,
                        ),
                    );
                }

                // Indices remain stable during validation. Commit this group's
                // occurrences immediately so response bodies are freed right away.
                let indices = &dependent_blobs[&blob_id];
                let mut ds = datastore.lock().unwrap();
                let matches = ds.get_matches_mut();
                for &index in indices {
                    let match_arc = &mut matches[index];
                    if let Some((success, body, status, outcome, dep_caps, ambiguity)) = dep_updates
                        .get(&(
                            match_arc.2.blob_id,
                            match_arc.2.location.offset_span,
                            match_arc.2.rule.id().to_string(),
                        ))
                    {
                        let (_, _, existing) = Arc::make_mut(match_arc);
                        existing.validation_success = *success;
                        existing.validation_response_status = *status;
                        existing.validation_response_body = body.clone();
                        existing.validation_outcome = *outcome;
                        existing.dependent_captures = dep_caps.clone();
                        existing.ambiguous_dependencies = ambiguity.clone();
                        if outcome.is_verified_active() {
                            existing.dependency_candidates.clear();
                        }
                    }
                }
            },
        );
    };

    limits::join2_sync(phase1, phase2);

    clients.log_phase_profile();

    // Validation intentionally executes once per unique credential, but alert correlation is
    // occurrence-specific: the same credential at two source locations has two finding
    // fingerprints. Revisit the updated store after validation so the collector sees every
    // occurrence, including matches dropped from the Phase 1 representative set. Existing
    // requests are still deduplicated by credential inside AccessMapCollector.
    //
    // Only runs under --blast-radius, and pre-filters on the stored validation outcome so the
    // per-match `OwnedBlobMatch` clone is paid only for credentials that actually validated
    // — on a large repo the overwhelming majority of matches never reach the mapper.
    if let Some(collector) = access_map.as_ref() {
        let ds = datastore.lock().unwrap();
        let matches = ds.get_matches();
        let slice = if let Some(ref range) = range { &matches[range.clone()] } else { matches };
        for message in slice {
            let stored = &message.2;
            if !is_access_map_candidate(
                &stored.rule,
                stored.validation_success,
                stored.validation_response_status,
            ) {
                continue;
            }
            let om =
                OwnedBlobMatch::convert_match_to_owned_blobmatch(stored, Arc::clone(&stored.rule));
            maybe_record_access_map(&om, Some(collector));
        }
    }

    Ok(())
}

// ---------------------------------------------------
// The core validation logic
// ---------------------------------------------------
#[allow(clippy::too_many_arguments)]
fn validate_single(
    om: &mut OwnedBlobMatch,
    parser: &Parser,
    clients: &crate::validation::ValidationClients,
    missing_deps: &FxHashMap<String, Vec<String>>,
    cache: &RwLock<FxHashMap<String, CachedResponse>>,
    in_progress: &RwLock<FxHashMap<String, Arc<ValidationInFlight>>>,
    success_count: &AtomicUsize,
    fail_count: &AtomicUsize,
    access_map: Option<&AccessMapCollector>,
    rate_limiter: Option<&ValidationRateLimiter>,
    provider_endpoints: &Arc<ProviderEndpointOverrides>,
    validation_timeout: Duration,
    validation_retries: u32,
    max_body_len: usize,
) {
    if !om.rule.syntax().is_authoritative() {
        om.validation_success = false;
        om.validation_response_body = None;
        om.validation_response_status = StatusCode::CONTINUE;
        om.validation_outcome = ValidationOutcome::NotAttempted;
        return;
    }

    // Candidate searches cache each resolved tuple in validate_scan_match.
    // Do not cache an aggregate response without its selected dependencies.
    // Each attempt contains validator panics in validate_resolved_match. An
    // unresolved search is inconclusive, so it must not increment fail_count.
    if crate::validation::candidates::ready_with_fallbacks(om, clients.http_fallbacks) {
        validate_scan_match(
            om,
            parser,
            clients,
            missing_deps,
            validation_timeout,
            validation_retries,
            rate_limiter,
            provider_endpoints,
            max_body_len,
        );
        if om.validation_outcome.is_verified_active() {
            success_count.fetch_add(1, Ordering::Relaxed);
        }
        maybe_record_access_map(om, access_map);
        return;
    }
    if crate::validation::skip_ambiguous_dependencies(om) {
        return;
    }
    let cache_key = build_cache_key_with_policy(om, clients.http_fallbacks);
    if let Some(cached) = cache.read().get(&cache_key).cloned() {
        apply_cached_response(om, &cached, success_count, fail_count, access_map);
        return;
    }

    let in_flight = Arc::new(ValidationInFlight::new());
    let wait = {
        let mut map = in_progress.write();
        match map.entry(cache_key.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => Some(entry.get().clone()),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Arc::clone(&in_flight));
                None
            }
        }
    };
    if let Some(wait) = wait {
        wait.wait();
        if let Some(cached) = cache.read().get(&cache_key).cloned() {
            apply_cached_response(om, &cached, success_count, fail_count, access_map);
        }
        return;
    }
    // If we reach here, we're the first worker to validate this key
    // Perform validation
    let outcome = ValidationRunOutcome::from_panic_result(catch_validation_panic(|| {
        validate_scan_match(
            om,
            parser,
            clients,
            missing_deps,
            validation_timeout,
            validation_retries,
            rate_limiter,
            provider_endpoints.as_ref(),
            max_body_len,
        );
    }));
    apply_validation_outcome(om, &cache_key, outcome, success_count, fail_count, cache);
    maybe_record_access_map(om, access_map);
    if let Some(in_flight) = in_progress.write().remove(&cache_key) {
        in_flight.complete();
    }
}

/// Result of attempting to validate a single match.
///
/// Flattens panic handling into a self-describing enum so call sites and
/// signatures stay readable. Validation timeouts are handled inside
/// `validate_scan_match`, where the module-local de-dupe state can be cleaned.
enum ValidationRunOutcome {
    /// Validation ran to completion; the match's own fields describe whether it
    /// succeeded or failed.
    Completed,
    /// Validation panicked. The payload is discarded because it may contain secrets.
    Panicked,
}

impl ValidationRunOutcome {
    fn from_panic_result(result: std::result::Result<(), ()>) -> Self {
        match result {
            Ok(()) => ValidationRunOutcome::Completed,
            Err(()) => ValidationRunOutcome::Panicked,
        }
    }
}

fn count_validation_outcome(
    outcome: ValidationOutcome,
    success_count: &AtomicUsize,
    fail_count: &AtomicUsize,
) {
    if outcome.is_actionable() {
        success_count.fetch_add(1, Ordering::Relaxed);
    } else if matches!(
        outcome,
        ValidationOutcome::VerifiedInactive | ValidationOutcome::InvalidMaterial
    ) {
        fail_count.fetch_add(1, Ordering::Relaxed);
    }
}

fn apply_cached_response(
    om: &mut OwnedBlobMatch,
    cached: &CachedResponse,
    success_count: &AtomicUsize,
    fail_count: &AtomicUsize,
    access_map: Option<&AccessMapCollector>,
) {
    om.validation_success = cached.is_valid;
    om.validation_response_body = cached.body.clone();
    om.validation_response_status = cached.status;
    om.validation_outcome = cached.outcome;
    crate::validation::apply_endpoint_variables(
        &om.rule,
        &mut om.dependent_captures,
        cached.endpoint_variables.clone(),
    );
    count_validation_outcome(om.validation_outcome, success_count, fail_count);
    maybe_record_access_map(om, access_map);
}

fn apply_validation_outcome(
    om: &mut OwnedBlobMatch,
    cache_key: &str,
    outcome: ValidationRunOutcome,
    success_count: &AtomicUsize,
    fail_count: &AtomicUsize,
    cache: &RwLock<FxHashMap<String, CachedResponse>>,
) {
    match outcome {
        ValidationRunOutcome::Completed => {
            count_validation_outcome(om.validation_outcome, success_count, fail_count);
        }
        ValidationRunOutcome::Panicked => {
            warn!("validator panicked; marking match as failed rule_id={}", om.rule.id());
            om.validation_success = false;
            om.validation_response_body = validation_body::from_string(format!(
                "Validation panicked for rule {}",
                om.rule.id()
            ));
            om.validation_response_status = StatusCode::INTERNAL_SERVER_ERROR;
            om.refresh_validation_outcome();
        }
    }
    cache.write().insert(
        cache_key.to_owned(),
        CachedResponse {
            is_valid: om.validation_success,
            status: om.validation_response_status,
            body: om.validation_response_body.clone(),
            outcome: om.validation_outcome,
            endpoint_variables: crate::validation::endpoint_variables(&om.dependent_captures),
            timestamp: Instant::now(),
        },
    );
}

#[cfg(test)]
fn is_counted_validation_status(status: StatusCode) -> bool {
    !matches!(status, StatusCode::CONTINUE | StatusCode::PRECONDITION_REQUIRED)
}

/// Defensive, last-resort boundary around a validator invocation.
///
/// Validators perform network I/O and parse untrusted responses, so a stray
/// `panic!`/`unwrap` would otherwise tear down the entire scan. We catch the
/// unwind here and fail just the one match. The panic payload is discarded
/// immediately because it may contain secret material.
/// This only contains unwinding panics; `panic = "abort"` terminates the process.
///
/// `AssertUnwindSafe` is required because the closure borrows `&mut om`. It is
/// sound for this use because the unwind is never observed as a partial result:
/// on the panic path [`apply_validation_outcome`] unconditionally overwrites the
/// match's validation fields (`validation_success`, `validation_response_status`,
/// `validation_response_body`) with a deterministic failure state. The shared
/// counters and response cache are only mutated *after* this boundary returns,
/// so a panic cannot leave them inconsistent.
fn catch_validation_panic<F>(f: F) -> std::result::Result<(), ()>
where
    F: FnOnce(),
{
    std::panic::catch_unwind(AssertUnwindSafe(f)).map_err(|_payload| ())
}

fn validation_input<'a>(
    rule: &Rule,
    captures: &'a crate::matcher::SerializableCaptures,
) -> &'a str {
    if matches!(&rule.syntax().validation, Some(Validation::CredentialUri)) {
        return captures
            .captures
            .iter()
            .find(|capture| capture.name.is_some_and(|name| name.eq_ignore_ascii_case("URI")))
            .or_else(|| captures.captures.first())
            .map_or("", |capture| capture.raw_value());
    }
    captures.captures.first().map_or("", |capture| capture.raw_value())
}

#[cfg(test)]
fn build_cache_key(om: &OwnedBlobMatch) -> String {
    build_cache_key_with_policy(om, false)
}

fn build_cache_key_with_policy(om: &OwnedBlobMatch, http_fallbacks: bool) -> String {
    let validation_input = validation_input(&om.rule, &om.captures);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kingfisher.validation-cache.v1\0");
    hash_cache_key_part(&mut hasher, om.rule.id().as_bytes());
    if matches!(om.rule.syntax().validation, Some(Validation::Http(_))) {
        hasher.update(&[u8::from(http_fallbacks)]);
    }
    hash_cache_key_part(&mut hasher, validation_input.as_bytes());

    for (variable, count) in &om.ambiguous_dependencies {
        hash_cache_key_part(&mut hasher, variable.as_bytes());
        hash_cache_key_part(&mut hasher, &count.to_le_bytes());
    }

    for (variable, candidates) in &om.dependency_candidates {
        hash_cache_key_part(&mut hasher, variable.as_bytes());
        for candidate in candidates {
            hash_cache_key_part(&mut hasher, candidate.as_bytes());
        }
    }

    for (variable, value) in validation_context_values(om) {
        hash_cache_key_part(&mut hasher, variable.as_bytes());
        if let Some(value) = value {
            hash_cache_key_part(&mut hasher, value.as_bytes());
        } else {
            hash_cache_key_part(&mut hasher, b"<missing>");
        }
    }

    hasher.finalize().to_hex().to_string()
}

fn validation_group_key(rule_id: &str, secret: &str, captures: &SerializableCaptures) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kingfisher.validation-group.v1\0");
    hash_cache_key_part(&mut hasher, rule_id.as_bytes());
    hash_cache_key_part(&mut hasher, secret.as_bytes());
    // Simple rules can still use named captures in their validator requests.
    let mut values = BTreeMap::new();
    for (name, value, ..) in crate::validation::utils::process_captures(captures) {
        values.insert(name, value);
    }
    for (name, value) in values {
        hash_cache_key_part(&mut hasher, name.as_bytes());
        hash_cache_key_part(&mut hasher, value.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

fn hash_cache_key_part(hasher: &mut blake3::Hasher, part: &[u8]) {
    hasher.update(&(part.len() as u64).to_le_bytes());
    hasher.update(part);
}

/// Whether a match is worth handing to the access mapper.
///
/// Split out so the post-validation sweep in `run_secret_validation` can apply
/// the same gate to a stored `Match` *before* paying for an `OwnedBlobMatch`
/// conversion, which clones the match's captures and blob metadata.
fn is_access_map_candidate(
    rule: &Rule,
    validation_success: bool,
    validation_response_status: u16,
) -> bool {
    if !rule.syntax().is_authoritative() {
        return false;
    }
    validation_success
        || (matches!(
            &rule.syntax().validation,
            Some(Validation::Betterleaks(validation))
                if validation
                    .capabilities
                    .access_map
                    .as_ref()
                    .is_some_and(|mapping| mapping.reachable_2xx)
        ) && (200..300).contains(&validation_response_status))
        || (rule.id().starts_with("kingfisher.gitlab.")
            && (200..300).contains(&validation_response_status))
}

fn maybe_record_access_map(om: &OwnedBlobMatch, collector: Option<&AccessMapCollector>) {
    let validation_ok = is_access_map_candidate(
        &om.rule,
        om.validation_success,
        om.validation_response_status.as_u16(),
    );
    let collector = match collector {
        Some(c) if validation_ok => c,
        _ => return,
    };

    let captures = utils::process_captures(&om.captures);
    let fp = om.finding_fingerprint.to_string();

    match &om.rule.syntax().validation {
        Some(Validation::AWS) => {
            let token = captures
                .iter()
                .find(|(name, ..)| name == "TOKEN")
                .map(|(_, value, ..)| value.clone())
                .unwrap_or_default();
            let is_session_token_rule = crate::validation::is_aws_session_token_rule(&om.rule);
            let secret = if is_session_token_rule {
                om.dependent_captures.get("AWS_SECRET_ACCESS_KEY").cloned().unwrap_or_default()
            } else {
                token.clone()
            };
            let session_token = is_session_token_rule.then_some(token.as_str());

            let mut akid = utils::find_closest_variable(&captures, token.as_str(), "TOKEN", "AKID")
                .or_else(|| om.dependent_captures.get("AKID").cloned())
                .unwrap_or_default();

            if akid.is_empty() {
                akid = extract_akid_from_body(&om.validation_response_body).unwrap_or_default();
            }

            if !akid.is_empty() && !secret.is_empty() {
                collector.record_aws(&akid, &secret, session_token, fp.clone());
            }
        }
        Some(Validation::GCP) => {
            if let Some((_, value, ..)) = captures.iter().find(|(name, ..)| name == "TOKEN")
                && !value.is_empty()
            {
                collector.record_gcp(value, fp.clone());
            }
        }
        Some(Validation::AzureStorage) => {
            let storage_key = captures
                .iter()
                .find(|(name, ..)| name == "TOKEN")
                .map(|(_, value, ..)| value.clone())
                .unwrap_or_default();
            let storage_account =
                utils::find_closest_variable(&captures, storage_key.as_str(), "TOKEN", "AZURENAME")
                    .unwrap_or_default();

            let mut storage_account = storage_account;
            if storage_account.is_empty() {
                storage_account =
                    extract_azure_storage_account_from_body(&om.validation_response_body)
                        .unwrap_or_default();
            }
            let containers_hint =
                extract_azure_storage_containers_from_body(&om.validation_response_body);

            if !storage_account.is_empty() && !storage_key.is_empty() {
                let creds_json = format!(
                    r#"{{"storage_account":"{}","storage_key":"{}"}}"#,
                    storage_account, storage_key
                );
                collector.record_azure(&creds_json, containers_hint, fp.clone());
            }
        }
        Some(Validation::JWT) => {
            record_rule_id_access_map(om, collector, &captures, &fp);
        }
        Some(Validation::Postgres) => {
            if let Some((_, value, ..)) = captures.iter().find(|(name, ..)| name == "TOKEN")
                && !value.is_empty()
            {
                let lax_tls = collector.lax_tls_for_rule(&om.rule);
                let allow_internal_ips = collector.internal_ip_policy.allows(&om.rule);
                collector.record_postgres(value, lax_tls, allow_internal_ips, fp.clone());
            }
        }
        Some(Validation::MongoDB) => {
            if let Some((_, value, ..)) = captures.iter().find(|(name, ..)| name == "TOKEN")
                && !value.is_empty()
            {
                let lax_tls = collector.lax_tls_for_rule(&om.rule);
                let allow_internal_ips = collector.internal_ip_policy.allows(&om.rule);
                collector.record_mongodb(value, lax_tls, allow_internal_ips, fp.clone());
            }
        }
        Some(Validation::MySQL) => {
            if let Some((_, value, ..)) = captures.iter().find(|(name, ..)| name == "TOKEN")
                && !value.is_empty()
            {
                let lax_tls = collector.lax_tls_for_rule(&om.rule);
                let allow_internal_ips = collector.internal_ip_policy.allows(&om.rule);
                collector.record_mysql(value, lax_tls, allow_internal_ips, fp.clone());
            }
        }
        Some(Validation::CredentialUri) => {
            let uri = captures
                .iter()
                .find(|(name, ..)| name.eq_ignore_ascii_case("URI"))
                .or_else(|| captures.iter().find(|(name, ..)| name.eq_ignore_ascii_case("TOKEN")))
                .map(|(_, value, ..)| value.as_str())
                .unwrap_or_default();
            let scheme = captures
                .iter()
                .find(|(name, ..)| name.eq_ignore_ascii_case("SCHEME"))
                .map(|(_, value, ..)| value.as_str());
            let lax_tls = collector.lax_tls_for_rule(&om.rule);
            let allow_internal_ips = collector.internal_ip_policy.allows(&om.rule);
            match classify_credential_uri(uri, scheme) {
                CredentialUriTarget::Postgres(uri) => {
                    collector.record_postgres(&uri, lax_tls, allow_internal_ips, fp.clone())
                }
                CredentialUriTarget::MongoDB(uri) => {
                    collector.record_mongodb(&uri, lax_tls, allow_internal_ips, fp.clone())
                }
                CredentialUriTarget::MySQL(uri) => {
                    collector.record_mysql(&uri, lax_tls, allow_internal_ips, fp.clone())
                }
                CredentialUriTarget::Http(_)
                | CredentialUriTarget::Jdbc(_)
                | CredentialUriTarget::Unsupported(_) => {}
            }
        }
        Some(Validation::Betterleaks(validation)) => {
            record_betterleaks_access_map(om, validation, collector, &captures, &fp);
        }
        _ => record_rule_id_access_map(om, collector, &captures, &fp),
    }
}

/// Access-map dispatch for rules that do not carry a Betterleaks `access_map`
/// capability, keyed on rule ID.
///
/// Two populations reach here:
///
/// * **Veles rules** (`veles.*`), which use `Validation::Http` and so never hit
///   the Betterleaks handler dispatch.
/// * **Kingfisher 1.x rules** (`kingfisher.*`), which are still loadable via
///   `--rules-path` even though the built-in 2.x catalog no longer contains
///   them.
fn record_rule_id_access_map(
    om: &OwnedBlobMatch,
    collector: &AccessMapCollector,
    captures: &[(String, String, usize, usize)],
    fingerprint: &str,
) {
    if record_veles_access_map(om, collector, captures, fingerprint) {
        return;
    }
    record_legacy_access_map(om, collector, captures, fingerprint);
}

/// Access-map dispatch for validated Veles rules.
///
/// Veles detectors validate through `Validation::Http`, so without this they
/// would fall through to the `kingfisher.*` chain and match nothing, silently
/// dropping access mapping for providers Kingfisher still fully supports.
///
/// Only rules whose reported secret is directly usable as a bearer credential
/// against the provider API are wired up. Deliberately excluded:
///
/// * `veles.secrets/bitbucketcredentials` — the secret is a git URL with
///   embedded basic-auth credentials, not an API token.
///
/// Returns `true` when the rule was handled.
fn record_veles_access_map(
    om: &OwnedBlobMatch,
    collector: &AccessMapCollector,
    captures: &[(String, String, usize, usize)],
    fingerprint: &str,
) -> bool {
    let id = om.rule.id();
    if !id.starts_with("veles.") {
        return false;
    }

    let token = captures
        .iter()
        .find(|(name, ..)| name == "TOKEN")
        .map(|(_, value, ..)| value.as_str())
        .unwrap_or_default();
    if token.is_empty() {
        return false;
    }
    let fp = || fingerprint.to_string();

    match kingfisher_rules::rule::veles_access_map_handler(id) {
        Some("circleci") => {
            collector.record_circleci(token, fp());
            true
        }
        Some("slack") => {
            collector.record_slack(token, fp());
            true
        }
        Some("digitalocean") => {
            collector.record_digitalocean(token, fp());
            true
        }
        Some("sendgrid") => {
            collector.record_sendgrid(token, fp());
            true
        }
        _ => false,
    }
}

/// Access-map dispatch for Kingfisher 1.x (`kingfisher.*`) rules.
///
/// These handlers support the 1.x YAML catalog loaded through `--rules-path`.
/// The bundled 2.x catalog has no `kingfisher.*` IDs; its rules use the
/// Betterleaks capability or Veles dispatch instead.
///
/// See `crates/kingfisher-rules/data/legacy-rule-aliases.yml` for the 1.x → 2.x
/// provider mapping.
fn record_legacy_access_map(
    om: &OwnedBlobMatch,
    collector: &AccessMapCollector,
    captures: &[(String, String, usize, usize)],
    fingerprint: &str,
) {
    let id = om.rule.id();
    let capture = |names: &[&str]| {
        captures
            .iter()
            .find(|(name, ..)| names.contains(&name.as_str()))
            .map(|(_, value, ..)| value.clone())
            .unwrap_or_default()
    };
    let capture_or_dependency = |names: &[&str], dependency: &str| {
        let value = capture(names);
        if value.is_empty() {
            om.dependent_captures.get(dependency).cloned().unwrap_or_default()
        } else {
            value
        }
    };
    let token = capture(&["TOKEN"]);
    let fp = || fingerprint.to_string();
    let allow_internal_ips = collector.internal_ip_policy.allows(&om.rule);
    let is_direct = om.blob_id == BlobId::new(b"direct-access-map");
    let validation_uses_any = |names: &[&str]| match om.rule.syntax().validation.as_ref() {
        Some(Validation::Http(http)) => names.iter().any(|n| http.request.url.contains(n)),
        Some(Validation::Betterleaks(bl)) => {
            names.iter().any(|n| bl.components.values().any(|v| v == n))
        }
        _ => false,
    };

    if id == "kingfisher.azure.10" && matches!(&om.rule.syntax().validation, Some(Validation::JWT))
    {
        if !token.is_empty() {
            let credentials = serde_json::json!({ "access_token": token });
            collector.record_azure(&credentials.to_string(), None, fp());
        }
        return;
    }

    if id.starts_with("kingfisher.github.") && !token.is_empty() {
        collector.record_github_at(
            &token,
            om.dependent_captures.get("GITHUB_API_BASE_URL").map(String::as_str),
            fp(),
        );
    } else if id.starts_with("kingfisher.gitlab.") && !token.is_empty() {
        collector.record_gitlab_at(
            &token,
            om.dependent_captures.get("GITLAB_API_BASE_URL").map(String::as_str),
            fp(),
        );
    } else if id.starts_with("kingfisher.slack.") && !token.is_empty() {
        collector.record_slack(&token, fp());
    } else if id.starts_with("kingfisher.huggingface.") && !token.is_empty() {
        collector.record_huggingface(&token, fp());
    } else if id.starts_with("kingfisher.gitea.") && !token.is_empty() {
        collector.record_gitea_at(
            &token,
            om.dependent_captures.get("GITEA_API_BASE_URL").map(String::as_str),
            fp(),
        );
    } else if id.starts_with("kingfisher.bitbucket.") && !token.is_empty() {
        collector.record_bitbucket(&token, fp());
    } else if id.starts_with("kingfisher.buildkite.") && !token.is_empty() {
        collector.record_buildkite(&token, fp());
    } else if id.starts_with("kingfisher.harness.") && !token.is_empty() {
        collector.record_harness(&token, fp());
    } else if id.starts_with("kingfisher.openai.") && !token.is_empty() {
        collector.record_openai(&token, fp());
    } else if id.starts_with("kingfisher.anthropic.") && !token.is_empty() {
        collector.record_anthropic(&token, fp());
    } else if id.starts_with("kingfisher.wandb.") && !token.is_empty() {
        collector.record_weightsandbiases(&token, fp());
    } else if (id.starts_with("kingfisher.msteams.")
        || id.starts_with("kingfisher.microsoftteamswebhook."))
        && !token.is_empty()
    {
        collector.record_microsoft_teams(&token, fp());
    } else if id.starts_with("kingfisher.airtable.") && !token.is_empty() {
        collector.record_airtable(&token, fp());
    } else if id.starts_with("kingfisher.circleci.") && !token.is_empty() {
        collector.record_circleci(&token, fp());
    } else if id.starts_with("kingfisher.digitalocean.") && !token.is_empty() {
        collector.record_digitalocean(&token, fp());
    } else if id.starts_with("kingfisher.fastly.") && !token.is_empty() {
        collector.record_fastly(&token, fp());
    } else if id.starts_with("kingfisher.hubspot.") && !token.is_empty() {
        collector.record_hubspot(&token, fp());
    } else if id.starts_with("kingfisher.ibm.") && !token.is_empty() {
        collector.record_ibm_cloud(&token, fp());
    } else if id.starts_with("kingfisher.sendgrid.") && !token.is_empty() {
        collector.record_sendgrid(&token, fp());
    } else if (id.starts_with("kingfisher.sendinblue.") || id.starts_with("kingfisher.brevo."))
        && !token.is_empty()
    {
        collector.record_sendinblue(&token, fp());
    } else if id.starts_with("kingfisher.square.") && !token.is_empty() {
        collector.record_square(&token, fp());
    } else if id.starts_with("kingfisher.stripe.") && !token.is_empty() {
        collector.record_stripe(&token, fp());
    } else if id.starts_with("kingfisher.terraform.") && !token.is_empty() {
        collector.record_terraform(&token, fp());
    } else if id.starts_with("kingfisher.monday.") && !token.is_empty() {
        collector.record_monday(&token, fp());
    } else if matches!(id, "kingfisher.asana.3" | "kingfisher.asana.4" | "kingfisher.asana.5")
        && !token.is_empty()
    {
        collector.record_asana(&token, fp());
    } else if id == "kingfisher.pinecone.1" && !token.is_empty() {
        collector.record_pinecone(&token, fp());
    } else if id.starts_with("kingfisher.azure.devops.") {
        let mut organization =
            utils::find_closest_variable(captures, &token, "TOKEN", "AZURE_DEVOPS_ORG")
                .unwrap_or_default();
        if organization.is_empty() {
            organization = extract_azure_devops_org_from_body(&om.validation_response_body)
                .unwrap_or_default();
        }
        if !token.is_empty() && !organization.is_empty() {
            collector.record_azure_devops(&token, &organization, fp());
        }
    } else if matches!(id, "kingfisher.azure.6" | "kingfisher.azure.9") {
        let tenant_id = utils::find_closest_variable(captures, &token, "TOKEN", "AZURE_TENANT_ID")
            .or_else(|| om.dependent_captures.get("AZURE_TENANT_ID").cloned())
            .unwrap_or_default();
        let client_id = utils::find_closest_variable(captures, &token, "TOKEN", "AZURE_CLIENT_ID")
            .or_else(|| om.dependent_captures.get("AZURE_CLIENT_ID").cloned())
            .unwrap_or_default();
        if !tenant_id.is_empty() && !client_id.is_empty() && !token.is_empty() {
            let credentials = serde_json::json!({
                "tenant_id": tenant_id,
                "client_id": client_id,
                "client_secret": token,
            });
            collector.record_azure(&credentials.to_string(), None, fp());
        }
    } else if id == "kingfisher.alibabacloud.2" {
        let access_key = utils::find_closest_variable(captures, &token, "TOKEN", "AKID")
            .or_else(|| om.dependent_captures.get("AKID").cloned())
            .unwrap_or_default();
        if !access_key.is_empty() && !token.is_empty() {
            collector.record_alibaba(&access_key, &token, None, fp());
        }
    } else if id == "kingfisher.alibabacloud.5" {
        let access_key = utils::find_closest_variable(captures, &token, "TOKEN", "STS_AKID")
            .or_else(|| om.dependent_captures.get("STS_AKID").cloned())
            .unwrap_or_default();
        let session_token =
            utils::find_closest_variable(captures, &token, "TOKEN", "SECURITY_TOKEN")
                .or_else(|| om.dependent_captures.get("SECURITY_TOKEN").cloned())
                .unwrap_or_default();
        if !access_key.is_empty() && !token.is_empty() && !session_token.is_empty() {
            collector.record_alibaba(&access_key, &token, Some(&session_token), fp());
        }
    } else if id.starts_with("kingfisher.salesforce.") {
        let instance = capture_or_dependency(&["INSTANCE"], "INSTANCE");
        if !token.is_empty() && !instance.is_empty() {
            collector.record_salesforce(&token, &instance, fp());
        }
    } else if id.starts_with("kingfisher.algolia.") {
        let app_id = capture_or_dependency(&["APPID"], "APPID");
        if !token.is_empty() && !app_id.is_empty() {
            collector.record_algolia(&app_id, &token, fp());
        }
    } else if id.starts_with("kingfisher.artifactory.") && !token.is_empty() {
        let host = collector
            .provider_endpoints
            .override_value("ARTIFACTORY_BASE_URL")
            .map(str::to_string)
            .filter(|v| !v.is_empty())
            .or_else(|| {
                (is_direct
                    || validation_uses_any(&["HOST", "URL", "JFROGURL", "ARTIFACTORY_BASE_URL"]))
                .then(|| {
                    om.dependent_captures
                        .get("ARTIFACTORY_BASE_URL")
                        .cloned()
                        .filter(|v| !v.is_empty())
                        .unwrap_or_else(|| capture_or_dependency(&["HOST", "URL"], "HOST"))
                })
                .filter(|v| !v.is_empty())
            });
        collector.record_artifactory(&token, host.as_deref(), allow_internal_ips, fp());
    } else if id.starts_with("kingfisher.auth0.") {
        let client_id = capture_or_dependency(&["CLIENTID"], "CLIENTID");
        let domain = capture_or_dependency(&["DOMAIN"], "DOMAIN");
        if !token.is_empty() && !client_id.is_empty() && !domain.is_empty() {
            collector.record_auth0(&client_id, &token, &domain, allow_internal_ips, fp());
        }
    } else if id.starts_with("kingfisher.jira.") {
        let domain = collector
            .provider_endpoints
            .override_value("JIRA_CLOUD_BASE_URL")
            .or_else(|| collector.provider_endpoints.override_value("JIRA_BASE_URL"))
            .map(str::to_string)
            .filter(|v| !v.is_empty())
            .or_else(|| {
                (is_direct
                    || validation_uses_any(&[
                        "DOMAIN",
                        "URL",
                        "JIRADCDOMAIN",
                        "JIRA_CLOUD_BASE_URL",
                        "JIRA_BASE_URL",
                    ]))
                .then(|| {
                    om.dependent_captures
                        .get("JIRA_CLOUD_BASE_URL")
                        .or_else(|| om.dependent_captures.get("JIRA_BASE_URL"))
                        .cloned()
                        .filter(|v| !v.is_empty())
                        .unwrap_or_else(|| capture_or_dependency(&["DOMAIN", "URL"], "DOMAIN"))
                })
                .filter(|v| !v.is_empty())
            });
        if !token.is_empty()
            && let Some(domain) = domain
        {
            let base_url =
                if domain.starts_with("http") { domain } else { format!("https://{domain}") };
            collector.record_jira(&token, &base_url, allow_internal_ips, fp());
        }
    } else if id.starts_with("kingfisher.paypal.") {
        let client_id = capture_or_dependency(&["CLIENTID"], "CLIENTID");
        if !token.is_empty() && !client_id.is_empty() {
            collector.record_paypal(&client_id, &token, fp());
        }
    } else if id.starts_with("kingfisher.plaid.") {
        let client_id = capture_or_dependency(&["CLIENTID"], "CLIENTID");
        if !token.is_empty() && !client_id.is_empty() {
            collector.record_plaid(&client_id, &token, fp());
        }
    } else if id.starts_with("kingfisher.shopify.") {
        let subdomain = capture_or_dependency(&["DOMAIN", "SUBDOMAIN"], "DOMAIN");
        if !token.is_empty() && !subdomain.is_empty() {
            collector.record_shopify(&token, &subdomain, fp());
        }
    } else if id.starts_with("kingfisher.jfrog.") || id.starts_with("kingfisher.xray.") {
        if !token.is_empty() {
            // Only send a bearer token to a captured JFrog/Xray host when it came from an
            // operator endpoint override, explicit direct mapping, or a host variable that
            // actually participated in successful validation.
            let host = collector
                .provider_endpoints
                .override_value("ARTIFACTORY_BASE_URL")
                .map(str::to_string)
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    (is_direct
                        || validation_uses_any(&[
                            "HOST",
                            "URL",
                            "JFROGURL",
                            "ARTIFACTORY_BASE_URL",
                        ]))
                    .then(|| {
                        om.dependent_captures
                            .get("ARTIFACTORY_BASE_URL")
                            .cloned()
                            .filter(|v| !v.is_empty())
                            .unwrap_or_else(|| capture_or_dependency(&["HOST", "URL"], "HOST"))
                    })
                    .filter(|v| !v.is_empty())
                });
            collector.record_xray(&token, host.as_deref(), allow_internal_ips, fp());
        }
    } else if id.starts_with("kingfisher.zendesk.") {
        let subdomain = capture_or_dependency(&["SUBDOMAIN", "DOMAIN"], "SUBDOMAIN");
        if !token.is_empty() && !subdomain.is_empty() {
            collector.record_zendesk(&token, &subdomain, fp());
        }
    }
}

fn record_betterleaks_access_map(
    om: &OwnedBlobMatch,
    validation: &kingfisher_rules::rule::BetterleaksValidation,
    collector: &AccessMapCollector,
    captures: &[(String, String, usize, usize)],
    fingerprint: &str,
) {
    if validation.analyze.is_some()
        && validation
            .capabilities
            .access_map
            .as_ref()
            .is_none_or(|m| m.handler == BetterleaksAccessMapHandler::Huggingface)
    {
        let mut globals = liquid::Object::new();
        for (name, value) in &om.dependent_captures {
            globals.insert(name.clone(), liquid::model::Value::scalar(value.clone()));
        }
        globals.insert(
            "__BETTERLEAKS_RULE_ID".into(),
            liquid::model::Value::scalar(om.rule.id().to_owned()),
        );
        crate::validation::populate_betterleaks_globals(om, &mut globals);
        let capture_values: Vec<(&str, &str)> =
            captures.iter().map(|(name, value, _, _)| (name.as_str(), value.as_str())).collect();
        let key = xxhash_rust::xxh3::xxh3_64(
            format!(
                "expr-analysis|{}|{:?}|{:?}",
                om.rule.id(),
                capture_values,
                om.dependent_captures
            )
            .as_bytes(),
        );
        let cached = crate::validation::cached_betterleaks_validation(om);
        let (validation_result, evidence) =
            cached.map_or((None, None), |cached| (Some(cached.result), cached.evidence));
        collector.record_request_with_evidence(
            key,
            AccessMapRequest::Betterleaks(Box::new(
                crate::access_map::betterleaks::AnalysisRequest {
                    allow_internal_ips: collector.internal_ip_policy.allows(&om.rule),
                    rule_id: om.rule.id().to_owned(),
                    config: validation.clone(),
                    captures: captures.to_vec(),
                    globals,
                    validation_result,
                    fingerprint: fingerprint.to_owned(),
                },
            )),
            evidence,
        );
        return;
    }
    let Some(mapping) = validation.capabilities.access_map.as_ref() else {
        return;
    };
    let token = captures
        .iter()
        .find(|(name, ..)| name == "TOKEN")
        .map(|(_, value, ..)| value.as_str())
        .unwrap_or_default();
    if token.is_empty() {
        return;
    }
    let value = |input: &str| {
        let Some(source) = mapping.inputs.get(input).map(String::as_str) else {
            return "";
        };
        if source == "finding.secret" {
            return token;
        }
        source
            .strip_prefix("components.")
            .and_then(|id| validation.components.get(id))
            .and_then(|variable| om.dependent_captures.get(variable))
            .map(String::as_str)
            .unwrap_or_default()
    };
    let fp = || fingerprint.to_string();

    match mapping.handler {
        BetterleaksAccessMapHandler::Aws => {
            let secret = value("secret");
            if !secret.is_empty() {
                collector.record_aws(token, secret, None, fp());
            }
        }
        BetterleaksAccessMapHandler::Gcp => {
            collector.record_gcp(token, fp());
        }
        BetterleaksAccessMapHandler::GcpApiKey => {
            collector.record_gcp_api_key(token, fp());
        }
        BetterleaksAccessMapHandler::AzureClientSecret => {
            let tenant_id = value("tenant_id");
            let client_id = value("client_id");
            if !tenant_id.is_empty() && !client_id.is_empty() {
                let credentials = serde_json::json!({
                    "tenant_id": tenant_id,
                    "client_id": client_id,
                    "client_secret": token,
                });
                collector.record_azure(&credentials.to_string(), None, fp());
            }
        }
        BetterleaksAccessMapHandler::AzureStorage => {
            let account = value("account");
            if !account.is_empty() {
                let credentials = serde_json::json!({
                    "storage_account": account,
                    "storage_key": token,
                });
                collector.record_azure(&credentials.to_string(), None, fp());
            }
        }
        BetterleaksAccessMapHandler::Algolia => {
            let app_id = value("app_id");
            if !app_id.is_empty() {
                collector.record_algolia(app_id, token, fp());
            }
        }
        BetterleaksAccessMapHandler::Alibaba => {
            let access_key = value("access_key");
            if !access_key.is_empty() {
                let session_token = value("session_token");
                collector.record_alibaba(
                    access_key,
                    token,
                    (!session_token.is_empty()).then_some(session_token),
                    fp(),
                );
            }
        }
        BetterleaksAccessMapHandler::Artifactory => {
            let host = value("host");
            let base_url = if host.is_empty() {
                None
            } else if host.starts_with("http") {
                Some(host.to_string())
            } else {
                Some(format!("https://{host}"))
            };
            collector.record_artifactory(
                token,
                base_url.as_deref(),
                collector.internal_ip_policy.allows(&om.rule),
                fp(),
            );
        }
        BetterleaksAccessMapHandler::Salesforce => {
            let instance = value("instance");
            if !instance.is_empty() {
                collector.record_salesforce(token, instance, fp());
            }
        }
        BetterleaksAccessMapHandler::Airtable => collector.record_airtable(token, fp()),
        BetterleaksAccessMapHandler::Anthropic => collector.record_anthropic(token, fp()),
        BetterleaksAccessMapHandler::Auth0 => {
            let client_id = value("client_id");
            let domain = value("domain");
            if !client_id.is_empty() && !domain.is_empty() {
                collector.record_auth0(
                    client_id,
                    token,
                    domain,
                    collector.internal_ip_policy.allows(&om.rule),
                    fp(),
                );
            }
        }
        BetterleaksAccessMapHandler::Buildkite => collector.record_buildkite(token, fp()),
        BetterleaksAccessMapHandler::Circleci => collector.record_circleci(token, fp()),
        BetterleaksAccessMapHandler::Digitalocean => collector.record_digitalocean(token, fp()),
        BetterleaksAccessMapHandler::Fastly => {
            let activity = crate::validation::cached_fastly_token_usage(om)
                .map(|last_used_at| FastlyValidationActivity { last_used_at });
            collector.record_fastly_with_activity(token, fp(), activity);
        }
        BetterleaksAccessMapHandler::Github => collector.record_github_at(
            token,
            om.dependent_captures.get("GITHUB_API_BASE_URL").map(String::as_str),
            fp(),
        ),
        BetterleaksAccessMapHandler::Gitlab => collector.record_gitlab_at(
            token,
            om.dependent_captures.get("GITLAB_API_BASE_URL").map(String::as_str),
            fp(),
        ),
        BetterleaksAccessMapHandler::Harness => collector.record_harness(token, fp()),
        BetterleaksAccessMapHandler::Huggingface => collector.record_huggingface(token, fp()),
        BetterleaksAccessMapHandler::IbmCloud => collector.record_ibm_cloud(token, fp()),
        BetterleaksAccessMapHandler::Monday => collector.record_monday(token, fp()),
        BetterleaksAccessMapHandler::Openai => collector.record_openai(token, fp()),
        BetterleaksAccessMapHandler::Paypal => {
            let client_id = value("client_id");
            if !client_id.is_empty() {
                collector.record_paypal(client_id, token, fp());
            }
        }
        BetterleaksAccessMapHandler::Pinecone => collector.record_pinecone(token, fp()),
        BetterleaksAccessMapHandler::Sendgrid => collector.record_sendgrid(token, fp()),
        BetterleaksAccessMapHandler::Sendinblue => collector.record_sendinblue(token, fp()),
        BetterleaksAccessMapHandler::Stripe => collector.record_stripe(token, fp()),
        BetterleaksAccessMapHandler::Terraform => collector.record_terraform(token, fp()),
        BetterleaksAccessMapHandler::WeightsAndBiases => {
            collector.record_weightsandbiases(token, fp());
        }
        other => {
            log::debug!("Unhandled Betterleaks access-map handler: {other:?}");
        }
    }
}

fn extract_akid_from_body(body: &validation_body::ValidationResponseBody) -> Option<String> {
    static AKID_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?xi-u)\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[0-9A-Z]{16}\b",
        )
        .expect("valid regex")
    });

    let text = validation_body::clone_as_string(body);
    AKID_RE.find(&text).map(|m| m.as_str().to_string())
}

fn extract_azure_storage_account_from_body(
    body: &validation_body::ValidationResponseBody,
) -> Option<String> {
    static ACCOUNT_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i-u)Account:\s*([a-z0-9]{3,24})").expect("valid regex")
    });

    let text = validation_body::clone_as_string(body);
    ACCOUNT_RE.captures(&text).and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
}

fn extract_azure_storage_containers_from_body(
    body: &validation_body::ValidationResponseBody,
) -> Option<Vec<String>> {
    static CONTAINERS_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i-u:Containers:)\s*(\[[^\]]*\])").expect("valid regex")
    });

    let text = validation_body::clone_as_string(body);
    let capture = CONTAINERS_RE
        .captures(&text)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))?;
    serde_json::from_slice::<Vec<String>>(capture.as_bytes()).ok()
}

#[allow(dead_code)] // Retained with the Azure DevOps access-map collector above.
fn extract_azure_devops_org_from_body(
    body: &validation_body::ValidationResponseBody,
) -> Option<String> {
    static ORG_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?i-u)https?://dev\.azure\.com/([a-z0-9][a-z0-9-]{0,61}[a-z0-9])"#)
            .expect("valid regex")
    });

    let text = validation_body::clone_as_string(body);
    ORG_RE.captures(&text).and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blob::BlobId,
        matcher::{OwnedBlobMatch, SerializableCapture, SerializableCaptures},
        rules::rule::{Confidence, DependsOnRule, Rule, RuleSyntax},
        util::intern,
    };
    use smallvec::smallvec;
    use std::sync::Arc;

    fn make_owned_blob_match() -> OwnedBlobMatch {
        OwnedBlobMatch {
            rule: Arc::new(Rule::new(RuleSyntax {
                name: "panic-test".to_string(),
                id: "test.panic".to_string(),
                pattern: "panic".to_string(),
                min_entropy: 0.0,
                confidence: Confidence::Low,
                visible: true,
                examples: vec![],
                negative_examples: vec![],
                references: vec![],
                validation: None,
                revocation: None,
                depends_on_rule: vec![],
                pattern_requirements: None,
                tls_mode: None,
                path: None,
                betterleaks_filter: None,
                betterleaks_secret_group: None,
                specificity: 0,
                tags: Vec::new(),
                betterleaks_path_only: false,
                keywords: Vec::new(),
                authoritative: true,
                vectorscan_compatible: true,
                fallbacks: Vec::new(),
            })),
            blob_id: BlobId::new(b"panic-test-blob"),
            finding_fingerprint: 1,
            matching_input_offset_span: OffsetSpan { start: 0, end: 5 },
            captures: SerializableCaptures {
                captures: smallvec![SerializableCapture {
                    name: None,
                    match_number: 0,
                    start: 0,
                    end: 5,
                    value: "panic".into(),
                }],
            },
            validation_response_body: None,
            validation_response_status: StatusCode::CONTINUE,
            validation_success: false,
            validation_outcome: kingfisher_core::ValidationOutcome::NotAttempted,
            calculated_entropy: 0.0,
            is_base64: false,
            dependent_captures: std::collections::BTreeMap::new(),
            ambiguous_dependencies: Default::default(),
            dependency_candidates: Default::default(),
        }
    }

    #[test]
    fn source_host_mapping_preserves_endpoint_and_deduplicates_per_instance() {
        let collector = AccessMapCollector::default();
        collector.record_github_at(
            "same-token",
            Some("https://one.example.test/api/v3"),
            "one".into(),
        );
        collector.record_github_at(
            "same-token",
            Some("https://two.example.test/api/v3"),
            "two".into(),
        );
        collector.record_github_at(
            "same-token",
            Some("https://one.example.test/api/v3"),
            "three".into(),
        );
        let requests = collector.into_collected_requests();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().any(|item| matches!(&item.request, AccessMapRequest::GithubAt { api_endpoint, .. } if api_endpoint == "https://one.example.test/api/v3") && item.finding_fingerprints.len() == 2));
    }

    #[test]
    fn counted_validation_status_excludes_skipped_statuses() {
        assert!(!is_counted_validation_status(StatusCode::CONTINUE));
        assert!(!is_counted_validation_status(StatusCode::PRECONDITION_REQUIRED));
        assert!(is_counted_validation_status(StatusCode::OK));
        assert!(is_counted_validation_status(StatusCode::UNAUTHORIZED));
    }

    #[test]
    fn http_cache_keys_isolate_fallback_execution_policy() {
        let mut matched = make_owned_blob_match();
        Arc::make_mut(&mut matched.rule).syntax.validation = Some(serde_json::from_value(serde_json::json!({
            "type":"Http", "content":{"request":{"method":"GET","url":"https://primary.example/me"}}
        })).unwrap());
        assert_ne!(
            build_cache_key_with_policy(&matched, false),
            build_cache_key_with_policy(&matched, true)
        );
        matched.dependent_captures.insert("VALIDATION_FALLBACK_ID".into(), "untrusted".into());
        crate::validation::apply_endpoint_variables(
            &matched.rule,
            &mut matched.dependent_captures,
            std::collections::BTreeMap::from([
                ("VALIDATION_ENDPOINT_INDEX".into(), "0".into()),
                ("VALIDATION_ENDPOINT_COUNT".into(), "1".into()),
            ]),
        );
        assert!(!matched.dependent_captures.contains_key("VALIDATION_FALLBACK_ID"));
        assert_ne!(
            crate::validation::validation_dedup_key_with_policy(&matched, false),
            crate::validation::validation_dedup_key_with_policy(&matched, true)
        );
    }

    #[test]
    fn credential_uri_cache_key_uses_the_full_validator_input() {
        let mut first = make_owned_blob_match();
        Arc::make_mut(&mut first.rule).syntax.validation = Some(Validation::CredentialUri);
        first.captures = SerializableCaptures {
            captures: smallvec![
                SerializableCapture {
                    name: Some("TOKEN"),
                    match_number: 4,
                    start: 20,
                    end: 27,
                    value: "hunter2".into(),
                },
                SerializableCapture {
                    name: Some("URI"),
                    match_number: 1,
                    start: 0,
                    end: 45,
                    // kingfisher:ignore (test fixture, not a real credential)
                    value: "postgresql://alice:hunter2@one.internal/app".into(),
                }
            ],
        };
        let mut second = first.clone();
        // kingfisher:ignore (test fixture, not a real credential)
        second.captures.captures[1].value = "postgresql://alice:hunter2@two.internal/app".into();

        assert_ne!(build_cache_key(&first), build_cache_key(&second));
    }

    #[test]
    fn dependent_cache_key_uses_values_instead_of_source_location() {
        let mut first = make_owned_blob_match();
        Arc::make_mut(&mut first.rule).syntax.depends_on_rule = vec![Some(DependsOnRule {
            rule_id: "test.component".to_string(),
            verify_candidates: false,
            variable: "COMPONENT".to_string(),
            optional: false,
            within: None,
        })];
        first.dependent_captures.insert("COMPONENT".to_string(), "same-context".to_string());

        let mut second = first.clone();
        second.blob_id = BlobId::new(b"different-blob");
        second.matching_input_offset_span = OffsetSpan { start: 100, end: 105 };

        assert_eq!(build_cache_key(&first), build_cache_key(&second));

        second.dependent_captures.insert("COMPONENT".to_string(), "different-context".to_string());
        assert_ne!(build_cache_key(&first), build_cache_key(&second));
    }

    #[test]
    fn validated_credential_uri_routes_to_postgres_access_map() {
        let mut finding = make_owned_blob_match();
        Arc::make_mut(&mut finding.rule).syntax.validation = Some(Validation::CredentialUri);
        finding.validation_success = true;
        finding.validation_response_status = StatusCode::OK;
        finding.captures = SerializableCaptures {
            captures: smallvec![
                SerializableCapture {
                    name: Some("TOKEN"),
                    match_number: 4,
                    start: 20,
                    end: 27,
                    value: "hunter2".into(),
                },
                SerializableCapture {
                    name: Some("URI"),
                    match_number: 1,
                    start: 0,
                    end: 45,
                    // kingfisher:ignore (test fixture, not a real credential)
                    value: "POSTGRESQL://alice:hunter2@db.internal/app".into(),
                },
                SerializableCapture {
                    name: Some("SCHEME"),
                    match_number: 2,
                    start: 0,
                    end: 10,
                    value: "POSTGRESQL".into(),
                }
            ],
        };
        let collector = AccessMapCollector::default();

        maybe_record_access_map(&finding, Some(&collector));

        let requests = collector.into_collected_requests();
        assert_eq!(requests.len(), 1);
        match &requests[0].request {
            AccessMapRequest::Postgres { uri, .. } => {
                // kingfisher:ignore (test fixture, not a real credential)
                assert_eq!(uri, "postgresql://alice:hunter2@db.internal/app");
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn direct_azure_storage_mapping_materializes_supplied_account_capture() {
        let mut matched = make_owned_blob_match();
        Arc::make_mut(&mut matched.rule).syntax.validation = Some(Validation::AzureStorage);
        let requests = direct_access_map_requests(
            matched.rule,
            "storage-key",
            BTreeMap::from([("AZURENAME".to_string(), "storage-account".to_string())]),
        );

        assert_eq!(requests.len(), 1);
        match &requests[0] {
            AccessMapRequest::Azure { credential_json, .. } => {
                let credential: serde_json::Value = serde_json::from_str(credential_json).unwrap();
                assert_eq!(credential["storage_account"], "storage-account");
                assert_eq!(credential["storage_key"], "storage-key");
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn extract_azure_storage_containers_parses_bracketed_list() {
        let body = validation_body::from_string(
            r#"Valid Azure Storage key; Containers: ["logs", "backups", "public-assets"]"#
                .to_string(),
        );
        assert_eq!(
            extract_azure_storage_containers_from_body(&body),
            Some(vec!["logs".to_string(), "backups".to_string(), "public-assets".to_string()])
        );
    }

    #[test]
    fn access_map_collector_dedupes_monday_and_asana_tokens() {
        let collector = AccessMapCollector::default();
        collector.record_monday("monday-token-1", "fp-2".into());
        collector.record_asana("2/asana-token-1", "fp-4".into());
        collector.record_monday("monday-token-1", "fp-1".into());
        collector.record_asana("2/asana-token-1", "fp-3".into());

        let requests = collector.into_collected_requests();
        assert_eq!(requests.len(), 2);
        match &requests[0].request {
            AccessMapRequest::Monday { token, .. } => assert_eq!(token, "monday-token-1"),
            other => panic!("unexpected request: {other:?}"),
        }
        assert_eq!(requests[0].finding_fingerprints, ["fp-1", "fp-2"]);
        match &requests[1].request {
            AccessMapRequest::Asana { token, .. } => assert_eq!(token, "2/asana-token-1"),
            other => panic!("unexpected request: {other:?}"),
        }
        assert_eq!(requests[1].finding_fingerprints, ["fp-3", "fp-4"]);
    }

    #[test]
    fn fastly_collector_retains_the_first_checked_activity_across_findings() {
        let collector = AccessMapCollector::default();
        collector.record_fastly("test-token", "first".into());
        collector.record_fastly_with_activity(
            "test-token",
            "second".into(),
            Some(FastlyValidationActivity { last_used_at: None }),
        );
        collector.record_fastly_with_activity(
            "test-token",
            "third".into(),
            Some(FastlyValidationActivity { last_used_at: Some("2025-01-01T00:00:00Z".into()) }),
        );

        let requests = collector.into_collected_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].finding_fingerprints, ["first", "second", "third"]);
        assert!(requests[0].fastly_activity.as_ref().unwrap().last_used_at.is_none());
    }

    #[test]
    fn access_map_collector_dedupes_alibaba_credentials() {
        let collector = AccessMapCollector::default();
        collector.record_alibaba("LTAIexample", "secret-value", None, "fp-1".to_string());
        collector.record_alibaba("LTAIexample", "secret-value", None, "fp-2".to_string());

        let requests = collector.into_requests();
        assert_eq!(requests.len(), 1);
        match &requests[0] {
            AccessMapRequest::Alibaba { access_key, secret_key, session_token, .. } => {
                assert_eq!(access_key, "LTAIexample");
                assert_eq!(secret_key, "secret-value");
                assert!(session_token.is_none());
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn imported_aws_and_gcp_rules_use_native_scope_aware_request_variants() {
        let mut rules = kingfisher_rules::get_betterleaks_rules(Some(Confidence::Low)).unwrap();
        for id in ["betterleaks.aws-access-token", "betterleaks.gcp-service-account"] {
            let syntax = rules.rules.remove(id).expect("imported cloud rule should exist");
            let mut dependencies = BTreeMap::new();
            if id == "betterleaks.aws-access-token" {
                let Some(Validation::Betterleaks(validation)) = &syntax.validation else {
                    panic!("expected imported AWS validation");
                };
                dependencies.insert(
                    validation.components["aws-secret-access-key"].clone(),
                    "secret-access-key".into(),
                );
            }
            let requests = direct_access_map_requests_with_options(
                Arc::new(Rule::new(syntax)),
                "credential-fixture",
                dependencies,
                RuleInternalIpPolicy::default(),
                crate::cli::global::TlsMode::Strict,
            );
            assert_eq!(requests.len(), 1, "{id}");
            assert!(
                matches!(
                    (&requests[0], id),
                    (AccessMapRequest::Aws { .. }, "betterleaks.aws-access-token")
                        | (AccessMapRequest::Gcp { .. }, "betterleaks.gcp-service-account")
                ),
                "{id} must use the native dispatcher that receives BlastRadiusOptions"
            );
        }
    }

    #[test]
    fn betterleaks_composite_aws_validation_feeds_access_map() {
        let mut rules = kingfisher_rules::get_betterleaks_rules(Some(Confidence::Low)).unwrap();
        let syntax = rules.rules.remove("betterleaks.aws-access-token").unwrap();
        let Some(Validation::Betterleaks(validation)) = syntax.validation.clone() else {
            panic!("expected Betterleaks validation");
        };
        let secret_variable = validation.components["aws-secret-access-key"].clone();
        let access_key = "AKIAIOSFODNN7EXAMPLE";
        let mut matched = make_owned_blob_match();
        matched.rule = Arc::new(Rule::new(syntax));
        matched.captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: Some(intern("TOKEN")),
                match_number: 1,
                start: 0,
                end: access_key.len(),
                value: access_key.into(),
            }],
        };
        matched.dependent_captures.insert(secret_variable, "secret-access-key".to_string());
        let captures = utils::process_captures(&matched.captures);
        let collector = AccessMapCollector::default();

        record_betterleaks_access_map(&matched, &validation, &collector, &captures, "fp-aws");

        let requests = collector.into_requests();
        assert_eq!(requests.len(), 1);
        match &requests[0] {
            AccessMapRequest::Aws { access_key, secret_key, session_token, fingerprint } => {
                assert_eq!(access_key, "AKIAIOSFODNN7EXAMPLE");
                assert_eq!(secret_key, "secret-access-key");
                assert!(session_token.is_none());
                assert_eq!(fingerprint, "fp-aws");
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn betterleaks_google_api_key_validation_feeds_access_map() {
        let mut rules = kingfisher_rules::get_betterleaks_rules(Some(Confidence::Low)).unwrap();
        let syntax = rules.rules.remove("betterleaks.gcp-api-key").unwrap();
        let Some(Validation::Betterleaks(validation)) = syntax.validation.clone() else {
            panic!("expected Betterleaks validation");
        };
        let api_key = "AIzaSyA123456789012345678901234567890123";
        let matched = betterleaks_match(syntax, api_key, &[]);
        let captures = utils::process_captures(&matched.captures);
        let collector = AccessMapCollector::default();

        record_betterleaks_access_map(
            &matched,
            &validation,
            &collector,
            &captures,
            "fp-google-api-key",
        );

        let requests = collector.into_requests();
        assert_eq!(requests.len(), 1);
        match &requests[0] {
            AccessMapRequest::GcpApiKey { api_key: recorded, fingerprint } => {
                assert_eq!(recorded, api_key);
                assert_eq!(fingerprint, "fp-google-api-key");
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn betterleaks_aws_session_token_validation_feeds_access_map() {
        let mut rules = kingfisher_rules::get_betterleaks_rules(Some(Confidence::Low)).unwrap();
        let syntax = rules.rules.remove("betterleaks.aws-session-token").unwrap();
        let mut matched = make_owned_blob_match();
        matched.rule = Arc::new(Rule::new(syntax));
        matched.captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: Some(intern("TOKEN")),
                match_number: 1,
                start: 0,
                end: "session-token".len(),
                value: "session-token".into(),
            }],
        };
        matched
            .dependent_captures
            .insert("AWS_SECRET_ACCESS_KEY".to_string(), "secret-access-key".to_string());
        matched.dependent_captures.insert("AKID".to_string(), "ASIA1234567890123456".to_string());
        matched.finding_fingerprint = 1;
        matched.validation_success = true;
        matched.validation_response_status = StatusCode::OK;
        let collector = AccessMapCollector::default();

        maybe_record_access_map(&matched, Some(&collector));

        let requests = collector.into_requests();
        assert_eq!(requests.len(), 1);
        match &requests[0] {
            AccessMapRequest::Aws { access_key, secret_key, session_token, fingerprint } => {
                assert_eq!(access_key, "ASIA1234567890123456");
                assert_eq!(secret_key, "secret-access-key");
                assert_eq!(session_token.as_deref(), Some("session-token"));
                assert_eq!(fingerprint, "1");
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    fn betterleaks_match(
        syntax: RuleSyntax,
        token: &str,
        dependencies: &[(&str, &str)],
    ) -> OwnedBlobMatch {
        let mut matched = make_owned_blob_match();
        matched.rule = Arc::new(Rule::new(syntax));
        matched.captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: Some(intern("TOKEN")),
                match_number: 1,
                start: 0,
                end: token.len(),
                value: token.into(),
            }],
        };
        matched.validation_success = true;
        matched
            .dependent_captures
            .extend(dependencies.iter().map(|(name, value)| (name.to_string(), value.to_string())));
        matched
    }

    #[test]
    fn new_betterleaks_rules_route_to_existing_access_map_handlers() {
        type AccessMapCase<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

        let mut rules = kingfisher_rules::get_betterleaks_rules(Some(Confidence::Low)).unwrap();
        let cases: [AccessMapCase<'_>; 6] = [
            (
                "betterleaks.auth0-client-secret.1",
                "auth0-client-secret",
                &[("AUTH0_CLIENT_ID_1", "auth0-client-id"), ("AUTH0_DOMAIN_1", "tenant.auth0.com")],
            ),
            ("betterleaks.digitalocean-pat", "dop_v1_fixturetoken", &[]),
            ("betterleaks.hashicorp-tf-api-token", "fixture.atlasv1.tokenvalue", &[]),
            ("betterleaks.monday-api-token.1", "monday-api-token", &[]),
            (
                "betterleaks.paypal-client-secret.1",
                "paypal-client-secret",
                &[("PAYPAL_CLIENT_ID_1", "paypal-client-id")],
            ),
            ("betterleaks.sendgrid-api-token", "SG.sendgrid-token", &[]),
        ];
        let collector = AccessMapCollector::default();

        for (id, token, dependencies) in cases {
            let syntax = rules.rules.remove(id).expect("generated rule should exist");
            let Some(Validation::Betterleaks(validation)) = syntax.validation.clone() else {
                panic!("{id} should use Betterleaks validation");
            };
            let matched = betterleaks_match(syntax, token, dependencies);
            let captures = utils::process_captures(&matched.captures);
            record_betterleaks_access_map(&matched, &validation, &collector, &captures, id);
        }

        let requests = collector.into_requests();
        assert!(requests.iter().any(|request| matches!(
            request,
            AccessMapRequest::Auth0 { client_id, client_secret, domain, .. }
                if client_id == "auth0-client-id"
                    && client_secret == "auth0-client-secret"
                    && domain == "tenant.auth0.com"
        )));
        assert!(requests.iter().any(|request| matches!(
            request,
            AccessMapRequest::DigitalOcean { token, .. } if token == "dop_v1_fixturetoken"
        )));
        assert!(requests.iter().any(|request| matches!(
            request,
            AccessMapRequest::Terraform { token, .. } if token == "fixture.atlasv1.tokenvalue"
        )));
        assert!(requests.iter().any(|request| matches!(
            request,
            AccessMapRequest::Monday { token, .. } if token == "monday-api-token"
        )));
        assert!(requests.iter().any(|request| matches!(
            request,
            AccessMapRequest::Betterleaks(req)
                if req.rule_id == "betterleaks.paypal-client-secret.1"
                    && req.captures.iter().any(|(_, v, ..)| v == "paypal-client-secret")
                    && req.globals.contains_key("PAYPAL_CLIENT_ID_1")
        )));
        assert!(requests.iter().any(|request| matches!(
            request,
            AccessMapRequest::Betterleaks(req)
                if req.rule_id == "betterleaks.sendgrid-api-token"
                    && req.captures.iter().any(|(_, v, ..)| v == "SG.sendgrid-token")
        )));
    }

    fn legacy_match(id: &str, token: &str, dependencies: &[(&str, &str)]) -> OwnedBlobMatch {
        let mut matched = make_owned_blob_match();
        let mut syntax = matched.rule.syntax().clone();
        syntax.id = id.to_string();
        syntax.name = id.to_string();
        matched.rule = Arc::new(Rule::new(syntax));
        matched.captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: Some(intern("TOKEN")),
                match_number: 1,
                start: 0,
                end: token.len(),
                value: token.into(),
            }],
        };
        matched.validation_success = true;
        matched
            .dependent_captures
            .extend(dependencies.iter().map(|(name, value)| (name.to_string(), value.to_string())));
        matched
    }

    #[test]
    fn legacy_ids_route_to_token_access_map_handlers() {
        let collector = AccessMapCollector::default();

        for (id, token) in [
            ("kingfisher.github.2", "github-token"),
            ("kingfisher.slack.1", "slack-token"),
            ("kingfisher.bitbucket.1", "bitbucket-token"),
        ] {
            maybe_record_access_map(&legacy_match(id, token, &[]), Some(&collector));
        }

        let requests = collector.into_requests();
        assert!(requests.iter().any(
            |request| matches!(request, AccessMapRequest::Github { token, .. } if token == "github-token")
        ));
        assert!(requests.iter().any(
            |request| matches!(request, AccessMapRequest::Slack { token, .. } if token == "slack-token")
        ));
        assert!(requests.iter().any(
            |request| matches!(request, AccessMapRequest::Bitbucket { token, .. } if token == "bitbucket-token")
        ));
    }

    #[test]
    fn veles_ids_route_to_token_access_map_handlers() {
        // Veles rules validate through `Validation::Http`, so they reach the
        // rule-ID dispatch rather than the Betterleaks handler dispatch. Without
        // an explicit arm they match nothing and access mapping is silently lost.
        let collector = AccessMapCollector::default();

        for (id, token) in [
            ("veles.secrets/circleciproject", "circleci-project-token"),
            ("veles.secrets/slackappconfigrefreshtoken", "xoxe-refresh-token"),
            ("veles.secrets/slackappleveltoken", "xapp-token"),
            ("veles.secrets/digitaloceanapikey", "dop_v1_token"),
            ("veles.secrets/sendgrid", "SG.token"),
        ] {
            maybe_record_access_map(&legacy_match(id, token, &[]), Some(&collector));
        }

        let requests = collector.into_requests();
        assert!(requests.iter().any(
            |request| matches!(request, AccessMapRequest::CircleCI { token, .. } if token == "circleci-project-token")
        ));
        assert!(requests.iter().any(
            |request| matches!(request, AccessMapRequest::Slack { token, .. } if token == "xoxe-refresh-token")
        ));
        assert!(requests.iter().any(
            |request| matches!(request, AccessMapRequest::Slack { token, .. } if token == "xapp-token")
        ));
        assert!(requests.iter().any(
            |request| matches!(request, AccessMapRequest::DigitalOcean { token, .. } if token == "dop_v1_token")
        ));
        assert!(requests.iter().any(
            |request| matches!(request, AccessMapRequest::SendGrid { token, .. } if token == "SG.token")
        ));
    }

    #[test]
    fn veles_rules_without_a_bearer_credential_are_not_access_mapped() {
        // The reported secret is a git URL, not an API bearer token.
        let collector = AccessMapCollector::default();

        maybe_record_access_map(
            &legacy_match(
                "veles.secrets/bitbucketcredentials",
                "https://u:p@bitbucket.org/t/r.git",
                &[],
            ),
            Some(&collector),
        );

        assert!(collector.into_requests().is_empty());
    }

    #[test]
    fn legacy_auth0_id_routes_multipart_credentials() {
        let collector = AccessMapCollector::default();
        let matched = legacy_match(
            "kingfisher.auth0.1",
            "client-secret",
            &[("CLIENTID", "client-id"), ("DOMAIN", "tenant.auth0.com")],
        );

        maybe_record_access_map(&matched, Some(&collector));

        let requests = collector.into_requests();
        assert!(matches!(
            requests.as_slice(),
            [AccessMapRequest::Auth0 { client_id, client_secret, domain, .. }]
                if client_id == "client-id"
                    && client_secret == "client-secret"
                    && domain == "tenant.auth0.com"
        ));
    }

    #[test]
    fn access_map_collector_keeps_aws_session_tokens() {
        let collector = AccessMapCollector::default();
        collector.record_aws(
            "ASIAIOSFODNN7EXAMPLE",
            "secret-value",
            Some("session-token"),
            "fp-1".to_string(),
        );

        let requests = collector.into_requests();
        assert_eq!(requests.len(), 1);
        match &requests[0] {
            AccessMapRequest::Aws { access_key, secret_key, session_token, .. } => {
                assert_eq!(access_key, "ASIAIOSFODNN7EXAMPLE");
                assert_eq!(secret_key, "secret-value");
                assert_eq!(session_token.as_deref(), Some("session-token"));
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn dependent_validation_respects_nonzero_range_start() -> Result<()> {
        use crate::{
            blob::BlobMetadata,
            matcher::Match,
            origin::{Origin, OriginSet},
        };
        let mut owned = make_owned_blob_match();
        let mut syntax = owned.rule.syntax().clone();
        syntax.id = "private.validation.range".into();
        syntax.validation = Some(Validation::Assumed);
        syntax.depends_on_rule = vec![Some(DependsOnRule {
            rule_id: "private.validation.optional".into(),
            verify_candidates: false,
            variable: "OPTIONAL".into(),
            optional: true,
            within: None,
        })];
        owned.rule = Arc::new(Rule::new(syntax));
        let m = Match::convert_owned_blobmatch_to_match(None, &owned, "file");
        let origin = Arc::new(OriginSet::single(Origin::from_file("range-fixture.txt".into())));
        let metadata = Arc::new(BlobMetadata {
            id: m.blob_id,
            num_bytes: 5,
            mime_essence: None,
            language: None,
        });
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.record_rules(&[Arc::clone(&owned.rule)]);
        store.record(
            vec![(Arc::clone(&origin), Arc::clone(&metadata), m.clone()), (origin, metadata, m)],
            false,
        );
        let store = Arc::new(Mutex::new(store));
        let parser = liquid::ParserBuilder::with_stdlib().build()?;
        let clients =
            crate::validation::ValidationClients::new(crate::cli::global::TlsMode::Strict, false)?;
        run_secret_validation(
            Arc::clone(&store),
            &parser,
            &clients,
            2,
            Some(1..2),
            None,
            None,
            Arc::new(ProviderEndpointOverrides::default()),
            Duration::from_secs(1),
            0,
            2048,
        )?;
        let store = store.lock().unwrap();
        assert_eq!(store.get_matches()[0].2.validation_outcome, ValidationOutcome::NotAttempted);
        assert_eq!(store.get_matches()[1].2.validation_outcome, ValidationOutcome::Assumed);
        Ok(())
    }

    #[test]
    fn catch_validation_panic_discards_panic_message() {
        let result = catch_validation_panic(|| {
            panic!("validator blew up");
        });

        assert_eq!(result.unwrap_err(), ());
    }

    #[test]
    fn panic_outcome_is_reported_as_unavailable_and_cached() {
        let mut om = make_owned_blob_match();
        let cache_key = build_cache_key(&om);
        let cache = RwLock::new(FxHashMap::default());
        let success_count = AtomicUsize::new(0);
        let fail_count = AtomicUsize::new(0);

        let outcome = ValidationRunOutcome::from_panic_result(catch_validation_panic(|| {
            panic!("validator blew up");
        }));

        apply_validation_outcome(&mut om, &cache_key, outcome, &success_count, &fail_count, &cache);

        assert!(!om.validation_success);
        assert_eq!(om.validation_response_status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(om.validation_outcome, kingfisher_core::ValidationOutcome::Unavailable);
        let body = validation_body::clone_as_string(&om.validation_response_body);
        assert!(body.contains("Validation panicked for rule test.panic"));
        // The raw panic payload must never leak into the user-visible body.
        assert!(!body.contains("validator blew up"));
        assert_eq!(success_count.load(Ordering::Relaxed), 0);
        assert_eq!(fail_count.load(Ordering::Relaxed), 0);

        let cached = cache.read().get(&cache_key).cloned().expect("panic result should be cached");
        assert!(!cached.is_valid);
        assert_eq!(cached.status, StatusCode::INTERNAL_SERVER_ERROR);
        let cached_body = validation_body::clone_as_string(&cached.body);
        assert!(cached_body.contains("Validation panicked for rule test.panic"));
        // The cached body must not retain the raw panic payload either.
        assert!(!cached_body.contains("validator blew up"));
    }

    #[test]
    fn effective_validation_concurrency_scales_and_honors_serial_jobs() {
        assert_eq!(effective_validation_concurrency(1), 1);
        assert_eq!(effective_validation_concurrency(2), 64);
        assert_eq!(effective_validation_concurrency(8), 64);
        assert_eq!(effective_validation_concurrency(12), 96);
        assert_eq!(effective_validation_concurrency(32), 128);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn streaming_cancellation_clears_in_flight_without_poisoning_cache() -> Result<()> {
        use crate::{
            blob::BlobMetadata,
            matcher::Match,
            origin::{Origin, OriginSet},
        };
        use http::Response;
        use http_body_util::Full;
        use kingfisher_rules::rule::{HttpRequest, HttpValidation, ResponseMatcher};

        let _cache_lock = crate::validation::VALIDATION_CACHE_TEST_LOCK.read();
        let request_seen = Arc::new(tokio::sync::Notify::new());
        let release_first = Arc::new(tokio::sync::Notify::new());
        let hit_count = Arc::new(AtomicUsize::new(0));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen_clone = Arc::clone(&request_seen);
        let release_clone = Arc::clone(&release_first);
        let hits_clone = Arc::clone(&hit_count);
        let server = crate::http_test_fixture::serve(listener, move |_req| {
            let seen = Arc::clone(&seen_clone);
            let release = Arc::clone(&release_clone);
            let hits = Arc::clone(&hits_clone);
            async move {
                let n = hits.fetch_add(1, Ordering::SeqCst);
                seen.notify_one();
                if n == 0 {
                    // Hold the first request open until the caller aborts StreamingValidator.
                    release.notified().await;
                }
                Response::builder().status(StatusCode::OK).body(Full::new("ok".into())).unwrap()
            }
        });

        let mut owned = make_owned_blob_match();
        let mut syntax = owned.rule.syntax().clone();
        syntax.id = format!("test.streaming.cancel.{}", addr.port());
        syntax.name = "Streaming Cancel Test".into();
        syntax.validation = Some(Validation::Http(HttpValidation {
            request: HttpRequest {
                method: "GET".into(),
                url: format!("http://{addr}/check?tok={{{{ TOKEN }}}}"),
                headers: std::collections::BTreeMap::new(),
                body: None,
                multipart: None,
                response_matcher: Some(vec![ResponseMatcher::StatusMatch {
                    r#type: "StatusMatch".into(),
                    status: vec![200],
                    match_all_status: false,
                    negative: false,
                }]),
                response_is_html: false,
                fallback_urls: Vec::new(),
            },
            multipart: None,
            auth: None,
        }));
        owned.rule = Arc::new(Rule::new(syntax));
        owned.captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: Some(intern("TOKEN")),
                match_number: 1,
                start: 0,
                end: 16,
                value: format!("cancel_tok_{:05}", addr.port()).into(),
            }],
        };

        let parser = liquid::ParserBuilder::with_stdlib().build()?;
        let clients = crate::validation::ValidationClients::with_timeout(
            crate::cli::global::TlsMode::Strict,
            true,
            Duration::from_secs(5),
            false,
        )?
        .for_scan_run();
        let permits = Arc::new(SyncSemaphore::new(4));

        let streaming = StreamingValidator::spawn(
            parser.clone(),
            clients.clone(),
            Arc::clone(&permits),
            None,
            Arc::new(ProviderEndpointOverrides::default()),
            Duration::from_secs(5),
            0,
            2048,
            limits::NetworkLimits::current(),
        );
        let m = Match::convert_owned_blobmatch_to_match(None, &owned, "file");
        streaming.sender().try_submit_match(&m);

        // Wait until the background streaming task actually enters the HTTP request.
        tokio::time::timeout(Duration::from_secs(5), request_seen.notified()).await?;

        // Drop StreamingValidator without calling join() — aborts the in-flight task!
        tokio::task::spawn_blocking(move || drop(streaming)).await?;
        // Yield briefly so the aborted task runs its Drop (InFlightOwnerGuard).
        tokio::time::sleep(Duration::from_millis(50)).await;
        release_first.notify_waiters();

        // A follow-up validation for the exact same credential must NOT see a poisoned
        // cache entry or wedge on a leaked IN_FLIGHT waiter.
        let origin = Arc::new(OriginSet::single(Origin::from_file("cancel-fixture.txt".into())));
        let metadata = Arc::new(BlobMetadata {
            id: m.blob_id,
            num_bytes: 16,
            mime_essence: None,
            language: None,
        });
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.record_rules(&[Arc::clone(&owned.rule)]);
        store.record(vec![(origin, metadata, m)], false);
        let store = Arc::new(Mutex::new(store));

        let store_for_val = Arc::clone(&store);
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                run_secret_validation(
                    store_for_val,
                    &parser,
                    &clients,
                    2,
                    None,
                    None,
                    None,
                    Arc::new(ProviderEndpointOverrides::default()),
                    Duration::from_secs(5),
                    0,
                    2048,
                )
            }),
        )
        .await???;

        let store = store.lock().unwrap();
        let validated = &store.get_matches()[0].2;
        assert!(
            validated.validation_success,
            "follow-up validation after aborted streaming task must succeed cleanly"
        );
        assert_eq!(validated.validation_response_status, StatusCode::OK);
        assert!(
            hit_count.load(Ordering::SeqCst) >= 2,
            "aborted first attempt must not poison cache; second attempt must execute"
        );

        server.abort();
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn streaming_validation_executes_before_scan_finishes_and_coalesces() -> Result<()> {
        use crate::{
            blob::BlobMetadata,
            matcher::Match,
            origin::{Origin, OriginSet},
        };
        use http::Response;
        use http_body_util::Full;
        use kingfisher_rules::rule::{HttpRequest, HttpValidation, ResponseMatcher};

        let _cache_lock = crate::validation::VALIDATION_CACHE_TEST_LOCK.read();
        let request_seen = Arc::new(tokio::sync::Notify::new());
        let hit_count = Arc::new(AtomicUsize::new(0));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen_clone = Arc::clone(&request_seen);
        let hits_clone = Arc::clone(&hit_count);
        let server = crate::http_test_fixture::serve(listener, move |_req| {
            let seen = Arc::clone(&seen_clone);
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                seen.notify_one();
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new("streamed-ok".into()))
                    .unwrap()
            }
        });

        let mut owned = make_owned_blob_match();
        let mut syntax = owned.rule.syntax().clone();
        syntax.id = format!("test.streaming.overlap.{}", addr.port());
        syntax.name = "Streaming Overlap Test".into();
        syntax.validation = Some(Validation::Http(HttpValidation {
            request: HttpRequest {
                method: "GET".into(),
                url: format!("http://{addr}/overlap?tok={{{{ TOKEN }}}}"),
                headers: std::collections::BTreeMap::new(),
                body: None,
                multipart: None,
                response_matcher: Some(vec![ResponseMatcher::StatusMatch {
                    r#type: "StatusMatch".into(),
                    status: vec![200],
                    match_all_status: false,
                    negative: false,
                }]),
                response_is_html: false,
                fallback_urls: Vec::new(),
            },
            multipart: None,
            auth: None,
        }));
        owned.rule = Arc::new(Rule::new(syntax));
        owned.captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: Some(intern("TOKEN")),
                match_number: 1,
                start: 0,
                end: 17,
                value: format!("overlap_tok_{:05}", addr.port()).into(),
            }],
        };

        let parser = liquid::ParserBuilder::with_stdlib().build()?;
        let clients = crate::validation::ValidationClients::with_timeout(
            crate::cli::global::TlsMode::Strict,
            true,
            Duration::from_secs(5),
            false,
        )?
        .for_scan_run();
        let permits = Arc::new(SyncSemaphore::new(4));

        let mut streaming = StreamingValidator::spawn(
            parser.clone(),
            clients.clone(),
            Arc::clone(&permits),
            None,
            Arc::new(ProviderEndpointOverrides::default()),
            Duration::from_secs(5),
            0,
            2048,
            limits::NetworkLimits::current(),
        );
        let m = Match::convert_owned_blobmatch_to_match(None, &owned, "file");
        // Submit duplicate matches while scanning is still active.
        streaming.sender().try_submit_match(&m);
        streaming.sender().try_submit_match(&m);

        // Proof of real overlap: the HTTP request arrives BEFORE finish_submission()
        // or run_secret_validation_with_permits() is even invoked.
        tokio::time::timeout(Duration::from_secs(5), request_seen.notified()).await?;

        streaming.finish_submission();
        let origin = Arc::new(OriginSet::single(Origin::from_file("overlap-fixture.txt".into())));
        let metadata = Arc::new(BlobMetadata {
            id: m.blob_id,
            num_bytes: 17,
            mime_essence: None,
            language: None,
        });
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.record_rules(&[Arc::clone(&owned.rule)]);
        store.record(
            vec![(Arc::clone(&origin), Arc::clone(&metadata), m.clone()), (origin, metadata, m)],
            false,
        );
        let store = Arc::new(Mutex::new(store));

        let store_for_val = Arc::clone(&store);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let shared_permits = streaming.permits();
            run_secret_validation_with_permits(
                store_for_val,
                &parser,
                &clients,
                4,
                None,
                None,
                None,
                Arc::new(ProviderEndpointOverrides::default()),
                Duration::from_secs(5),
                0,
                2048,
                Some(shared_permits),
            )?;
            streaming.join();
            Ok(())
        })
        .await??;

        assert_eq!(
            hit_count.load(Ordering::SeqCst),
            1,
            "streaming and final validation must coalesce duplicates to exactly 1 HTTP request"
        );
        let store = store.lock().unwrap();
        assert_eq!(store.get_matches().len(), 2);
        assert!(store.get_matches().iter().all(|entry| entry.2.validation_success));

        server.abort();
        Ok(())
    }

    #[test]
    fn streaming_validator_join_does_not_deadlock_with_live_sender_clone() -> Result<()> {
        let parser = liquid::ParserBuilder::with_stdlib().build()?;
        let clients =
            crate::validation::ValidationClients::new(crate::cli::global::TlsMode::Strict, true)?;
        let permits = Arc::new(SyncSemaphore::new(4));
        let streaming = StreamingValidator::spawn(
            parser,
            clients,
            permits,
            None,
            Arc::new(ProviderEndpointOverrides::default()),
            Duration::from_secs(5),
            0,
            1024,
            limits::NetworkLimits::default(),
        );
        // Intentionally retain a sender clone across join(); previously rx.recv()
        // waited indefinitely for channel closure and deadlocked.
        let _leaked_sender = streaming.sender();
        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        let join_handle = std::thread::spawn(move || {
            streaming.join();
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("StreamingValidator::join must not deadlock when a sender clone stays alive");
        join_handle.join().unwrap();
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn streaming_validator_cancel_and_join_aborts_in_flight_tasks() -> Result<()> {
        use http::Response;
        use http_body_util::Full;

        let _cache_lock = crate::validation::VALIDATION_CACHE_TEST_LOCK.read();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let started = Arc::new(tokio::sync::Notify::new());
        let started_srv = Arc::clone(&started);
        let server = crate::http_test_fixture::serve(listener, move |_request| {
            let started_srv = Arc::clone(&started_srv);
            async move {
                started_srv.notify_waiters();
                tokio::time::sleep(Duration::from_secs(30)).await;
                Response::builder().status(StatusCode::OK).body(Full::default()).unwrap()
            }
        });

        let parser = liquid::ParserBuilder::with_stdlib().build()?;
        let clients =
            crate::validation::ValidationClients::new(crate::cli::global::TlsMode::Strict, true)?;
        let permits = Arc::new(SyncSemaphore::new(4));
        let streaming = StreamingValidator::spawn(
            parser,
            clients,
            permits,
            None,
            Arc::new(ProviderEndpointOverrides::default()),
            Duration::from_secs(30),
            0,
            1024,
            limits::NetworkLimits::default(),
        );

        let yaml = format!(
            r#"
rules:
  - id: custom.streaming.cancel
    name: Streaming Cancel Test
    pattern: '(tok_cancel_[A-Za-z0-9]+)'
    validation:
      type: Http
      content:
        request:
          method: GET
          url: "http://{address}/slow"
          response_matcher:
            - type: StatusMatch
              status: [200]
"#
        );
        let rules = kingfisher_rules::Rules::from_paths_and_contents(
            [(std::path::Path::new("streaming-cancel.yml"), yaml.as_bytes())],
            kingfisher_rules::Confidence::Low,
        )?;
        let rule = Arc::new(Rule::new(rules.into_iter().next().unwrap()));
        let mut om = make_owned_blob_match();
        om.rule = rule;
        om.captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: Some(intern("TOKEN")),
                match_number: 1,
                start: 0,
                end: 14,
                value: "tok_cancel_123".into(),
            }],
        };

        let sender = streaming.sender();
        let notified = started.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        assert!(sender.tx.try_send(om).is_ok(), "queue should accept finding");
        tokio::time::timeout(Duration::from_secs(5), notified)
            .await
            .expect("streaming task should start the mock HTTP request");

        // Cancelling must abort the 30s request immediately and return promptly.
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || streaming.cancel_and_join()),
        )
        .await
        .expect("cancel_and_join must abort and drain in-flight tasks promptly")?;

        server.abort();
        Ok(())
    }

    #[test]
    fn streaming_validator_cancel_and_join_stops_provider_socket_under_no_timeouts() -> Result<()> {
        use std::io::Read;

        let _cache_lock = crate::validation::VALIDATION_CACHE_TEST_LOCK.read();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let (started_tx, started_rx) = crossbeam_channel::bounded::<()>(1);
        let (closed_tx, closed_rx) = crossbeam_channel::bounded::<()>(1);
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept client");
            let _ = socket.set_read_timeout(Some(Duration::from_secs(10)));
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = socket.read(&mut chunk).expect("read request");
                if n == 0 {
                    let _ = closed_tx.send(());
                    return;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = started_tx.send(());
            // Hold the connection open until the client shuts down/closes the socket.
            loop {
                match socket.read(&mut chunk) {
                    Ok(0) | Err(_) => {
                        let _ = closed_tx.send(());
                        return;
                    }
                    Ok(_) => {}
                }
            }
        });

        let parser = liquid::ParserBuilder::with_stdlib().build()?;
        let clients =
            crate::validation::ValidationClients::new(crate::cli::global::TlsMode::Strict, true)?;
        let permits = Arc::new(SyncSemaphore::new(4));
        let streaming = StreamingValidator::spawn(
            parser,
            clients,
            Arc::clone(&permits),
            None,
            Arc::new(ProviderEndpointOverrides::default()),
            Duration::ZERO,
            0,
            1024,
            limits::NetworkLimits { no_timeouts: true, ..Default::default() },
        );

        let yaml = format!(
            r#"
rules:
  - id: custom.streaming.cancel.notimeouts
    name: Streaming Cancel No-Timeouts Test
    pattern: '(tok_cancel_nt_[A-Za-z0-9]+)'
    validation:
      type: Http
      content:
        request:
          method: GET
          url: "http://{address}/hang"
          response_matcher:
            - type: StatusMatch
              status: [200]
"#
        );
        let rules = kingfisher_rules::Rules::from_paths_and_contents(
            [(std::path::Path::new("streaming-cancel-nt.yml"), yaml.as_bytes())],
            kingfisher_rules::Confidence::Low,
        )?;
        let rule = Arc::new(Rule::new(rules.into_iter().next().unwrap()));
        let mut om = make_owned_blob_match();
        om.rule = rule;
        om.captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: Some(intern("TOKEN")),
                match_number: 1,
                start: 0,
                end: 17,
                value: "tok_cancel_nt_123".into(),
            }],
        };
        let om_check = om.clone();

        let sender = streaming.sender();
        assert!(sender.tx.try_send(om).is_ok(), "queue should accept finding");
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("streaming task should send HTTP request under --no-timeouts");

        // Cancelling under --no-timeouts must shut down the in-flight socket and
        // join the validation worker before releasing permits and returning.
        let started_cancel = std::time::Instant::now();
        streaming.cancel_and_join();
        assert!(
            started_cancel.elapsed() < Duration::from_secs(2),
            "cancel_and_join must abort and join --no-timeouts validation promptly, took {:?}",
            started_cancel.elapsed()
        );

        closed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("provider server must observe the cancelled client socket close");

        assert_eq!(permits.available_permits(), 4, "all permits must be released after join");
        assert!(
            !crate::validation::is_validation_cached_or_in_flight(&om_check, false),
            "cancelled validation must leave neither cache nor IN_FLIGHT entries behind"
        );

        server.join().expect("server thread exited cleanly");
        Ok(())
    }
}

#[cfg(test)]
mod grouping_tests {
    use super::group_reportable_for_validation;

    #[test]
    fn suppressed_duplicates_share_validation_but_do_not_advance_progress() {
        // Two occurrences of one secret (one baseline-suppressed) and one other secret.
        let items = [("secret-a", true), ("secret-a", false), ("secret-b", true)];
        let mut groups =
            group_reportable_for_validation(items, |item| item.to_string(), |visible| visible);
        groups.sort_by_key(|(rep, _, _)| *rep);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0], ("secret-a", vec!["secret-a"], 1));
        assert_eq!(groups[1], ("secret-b", vec![], 1));

        // When hidden findings are reported, the suppressed occurrence counts too.
        let groups = group_reportable_for_validation(
            [("secret-a", true), ("secret-a", false)],
            |item| item.to_string(),
            |_| true,
        );
        assert_eq!(groups, vec![("secret-a", vec!["secret-a"], 2)]);

        // A group made only of suppressed occurrences still validates but adds nothing.
        let groups =
            group_reportable_for_validation([("hidden", false)], |item| item.to_string(), |v| v);
        assert_eq!(groups, vec![("hidden", vec![], 0)]);
    }
}

use kingfisher_scanner::validation::{
    betterleaks::BetterleaksAnalysisEvidence,
    limits::{NetworkLimits, ResourceConnectTimeout, ResourceTimeout},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    panic::AssertUnwindSafe,
    sync::Arc,
    time::{Duration, Instant},
};

use std::sync::{
    LazyLock, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use anyhow::Result;
use http::StatusCode;
use kingfisher_core::ValidationOutcome;
use kingfisher_core::fx_hash::FxHashMap;
use kingfisher_rules::liquid::{self, Object, ValueView, model::Value};
use kingfisher_scanner::validation::http_client::{self, Client};
#[cfg(test)]
use kingfisher_scanner::validation::http_client::{
    header,
    header::{HeaderMap, HeaderValue},
};
use log::{debug, warn};
use parking_lot::{Condvar, Mutex, RwLock};

use crate::{
    cli::global::TlsMode,
    location::OffsetSpan,
    matcher::{OwnedBlobMatch, SerializableCaptures},
    provider_endpoints::{
        ProviderEndpointOverrides, endpoint_var_names, hydrate_endpoint_globals_for_rule,
        is_reserved_trusted_endpoint_var,
    },
    rules::rule::{Rule, RuleSyntax, Validation},
    validation_body::{self},
};

use crate::validation_rate_limit::should_rate_limit_validation;

// Re-export TlsMode from kingfisher_rules for use in client_for_rule
pub use kingfisher_rules::TlsMode as RuleTlsMode;

pub use kingfisher_scanner::validation::CachedResponse;
pub use kingfisher_scanner::validation::aws;
pub use kingfisher_scanner::validation::http_validation as httpvalidation;
pub use kingfisher_scanner::validation::mysql::validate_mysql;
pub use kingfisher_scanner::validation::postgres::validate_postgres;
pub use kingfisher_scanner::validation::{
    azure, coinbase, gcp, jdbc, jwt, mongodb, mysql, postgres,
};
pub(crate) mod candidates;
pub(crate) mod internal_ip_policy;
pub mod utils;

use internal_ip_policy::RuleInternalIpPolicy;

static USER_AGENT_SUFFIX: OnceLock<String> = OnceLock::new();

const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
         AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/140.0.0.0 Safari/537.36";

fn build_user_agent() -> String {
    let base = format!("kingfisher/{}", env!("CARGO_PKG_VERSION"));
    if let Some(suffix) = USER_AGENT_SUFFIX.get() {
        format!("{base} {suffix} {BROWSER_USER_AGENT}")
    } else {
        format!("{base} {BROWSER_USER_AGENT}")
    }
}

pub static GLOBAL_USER_AGENT: LazyLock<String> = LazyLock::new(build_user_agent);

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

        let _ = USER_AGENT_SUFFIX.set(trimmed.clone());
        kingfisher_scanner::validation::set_user_agent_suffix(Some(trimmed));
    }
}

const VALIDATION_TIMING_TARGET: &str = "kingfisher::validation::timing";
static NEXT_VALIDATION_PHASE: AtomicU64 = AtomicU64::new(1);

struct ValidationPhaseProfile {
    phase: u64,
    started: Instant,
    by_rule: Mutex<HashMap<String, ValidationCheckTimings>>,
}

#[derive(Default)]
struct ValidationCheckTimings {
    checks: u64,
    unavailable: u64,
    interrupted: u64,
    total: Duration,
    slowest: Duration,
}

impl ValidationPhaseProfile {
    fn new() -> Self {
        Self {
            phase: NEXT_VALIDATION_PHASE.fetch_add(1, Ordering::Relaxed),
            started: Instant::now(),
            by_rule: Mutex::default(),
        }
    }

    fn start_check<'a>(&'a self, rule_id: &'a str) -> ValidationCheckTimer<'a> {
        ValidationCheckTimer { profile: self, rule_id, started: Instant::now(), outcome: None }
    }

    fn log(&self) {
        let phase = self.phase;
        let mut by_rule: Vec<_> = std::mem::take(&mut *self.by_rule.lock()).into_iter().collect();
        if by_rule.is_empty() {
            return;
        }
        debug!(target: VALIDATION_TIMING_TARGET, "Secret validation phase timing phase={} elapsed_ms={:?}", phase, self.started.elapsed().as_secs_f64() * 1000.0);
        crate::util::sort_stable_by(&mut by_rule, |(_, a), (_, b)| b.total.cmp(&a.total));
        for (rule_id, timing) in by_rule {
            // Concurrent checks overlap. The total sums individual check durations.
            debug!(target: VALIDATION_TIMING_TARGET, "Secret validation rule timing phase={} rule_id={} checks={} unavailable={} interrupted={} total_check_ms={} slowest_check_ms={}", phase, rule_id, timing.checks, timing.unavailable, timing.interrupted, timing.total.as_secs_f64() * 1000.0, timing.slowest.as_secs_f64() * 1000.0);
        }
    }
}

struct ValidationCheckTimer<'a> {
    profile: &'a ValidationPhaseProfile,
    rule_id: &'a str,
    started: Instant,
    outcome: Option<ValidationOutcome>,
}

impl ValidationCheckTimer<'_> {
    fn finish(mut self, outcome: ValidationOutcome) {
        self.outcome = Some(outcome);
    }
}

impl Drop for ValidationCheckTimer<'_> {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed();
        let mut rules = self.profile.by_rule.lock();
        let timing = rules.entry(self.rule_id.to_owned()).or_default();
        timing.checks += 1;
        timing.interrupted += u64::from(self.outcome.is_none());
        timing.unavailable += u64::from(self.outcome == Some(ValidationOutcome::Unavailable));
        timing.total += elapsed;
        timing.slowest = timing.slowest.max(elapsed);
    }
}

struct ValidationClientPool {
    timeout: Duration,
    strict: OnceLock<Client>,
    strict_internal: OnceLock<Client>,
    credential_uri: OnceLock<Client>,
    credential_uri_internal: OnceLock<Client>,
    credential_uri_lax: OnceLock<Client>,
    credential_uri_lax_internal: OnceLock<Client>,
    lax: OnceLock<Client>,
    lax_internal: OnceLock<Client>,
}

impl ValidationClientPool {
    fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            strict: OnceLock::new(),
            strict_internal: OnceLock::new(),
            credential_uri: OnceLock::new(),
            credential_uri_internal: OnceLock::new(),
            credential_uri_lax: OnceLock::new(),
            credential_uri_lax_internal: OnceLock::new(),
            lax: OnceLock::new(),
            lax_internal: OnceLock::new(),
        }
    }

    fn build_http(&self, use_lax_tls: bool, allow_internal_ips: bool) -> Result<Client> {
        NetworkLimits { no_timeouts: self.timeout.is_zero(), ..NetworkLimits::current() }
            .sync_scope(|| {
                build_validation_http_client(
                    Client::builder().user_agent(GLOBAL_USER_AGENT.as_str()),
                    self.timeout,
                    use_lax_tls,
                    allow_internal_ips,
                )
            })
    }

    fn build_uri(&self, use_lax_tls: bool, allow_internal_ips: bool) -> Result<Client> {
        NetworkLimits { no_timeouts: self.timeout.is_zero(), ..NetworkLimits::current() }
            .sync_scope(|| {
                build_credential_uri_client_with_ssrf(self.timeout, use_lax_tls, allow_internal_ips)
            })
    }

    fn http_slot(&self, use_lax_tls: bool, allow_internal_ips: bool) -> &OnceLock<Client> {
        match (use_lax_tls, allow_internal_ips) {
            (true, true) => &self.lax_internal,
            (true, false) => &self.lax,
            (false, true) => &self.strict_internal,
            (false, false) => &self.strict,
        }
    }

    fn uri_slot(&self, use_lax_tls: bool, allow_internal_ips: bool) -> &OnceLock<Client> {
        match (use_lax_tls, allow_internal_ips) {
            (true, true) => &self.credential_uri_lax_internal,
            (true, false) => &self.credential_uri_lax,
            (false, true) => &self.credential_uri_internal,
            (false, false) => &self.credential_uri,
        }
    }

    fn get_http(&self, use_lax_tls: bool, allow_internal_ips: bool) -> &Client {
        self.http_slot(use_lax_tls, allow_internal_ips).get_or_init(|| {
            self.build_http(use_lax_tls, allow_internal_ips)
                .expect("failed to build HTTP validation client")
        })
    }

    fn get_uri(&self, use_lax_tls: bool, allow_internal_ips: bool) -> &Client {
        self.uri_slot(use_lax_tls, allow_internal_ips).get_or_init(|| {
            self.build_uri(use_lax_tls, allow_internal_ips)
                .expect("failed to build credential URI validation client")
        })
    }
}

/// Holds HTTP clients for different TLS validation modes.
///
/// This struct is created once at scan startup and passed through the validation chain.
/// The appropriate client is selected based on the global TLS mode and each rule's
/// declared `tls_mode` setting. Only the primary default client is initialized eagerly;
/// secondary TLS/internal-IP/URI client variants are built lazily on first use.
#[derive(Clone)]
pub struct ValidationClients {
    oauth2_tokens: kingfisher_scanner::validation::OAuth2TokenCache,
    pool: Arc<ValidationClientPool>,
    /// The global TLS mode from CLI arguments.
    pub global_mode: TlsMode,
    /// When true, every validator may reach internal/private addresses (`--allow-internal-ips`).
    #[deprecated(
        note = "Set global access through the constructor and read it with allows_internal_ips_for_all_rules"
    )]
    pub allow_internal_ips: bool,
    rule_internal_ip_policy: RuleInternalIpPolicy,
    pub http_fallbacks: bool,
    pub unlimited_response: bool,
    /// Candidate budgets are independent of response body caps.
    pub unlimited_results: bool,
    phase_profile: Option<Arc<ValidationPhaseProfile>>,
    host_scheduler: Option<Arc<kingfisher_scanner::__cli_internals::HostScheduler>>,
}

impl ValidationClients {
    /// Create validation clients based on the global TLS mode.
    pub fn new(global_mode: TlsMode, allow_internal_ips: bool) -> anyhow::Result<Self> {
        Self::with_timeout(global_mode, allow_internal_ips, Duration::from_secs(30), false)
    }

    #[allow(deprecated)]
    pub fn with_timeout(
        global_mode: TlsMode,
        allow_internal_ips: bool,
        timeout: Duration,
        unlimited_response: bool,
    ) -> anyhow::Result<Self> {
        // Acquisition may be unlimited, but validation has its own explicit
        // deadline. Initialize only the primary active client eagerly so
        // startup errors still surface without building unused TLS pools.
        let pool = Arc::new(ValidationClientPool::new(timeout));
        let default_lax = global_mode == TlsMode::Off;
        let primary = pool.build_http(default_lax, allow_internal_ips)?;
        let _ = pool.http_slot(default_lax, allow_internal_ips).set(primary);
        Ok(Self {
            oauth2_tokens: Default::default(),
            pool,
            global_mode,
            allow_internal_ips,
            rule_internal_ip_policy: RuleInternalIpPolicy::default(),
            http_fallbacks: false,
            unlimited_response,
            unlimited_results: false,
            phase_profile: None,
            host_scheduler: None,
        })
    }

    pub(crate) fn for_scan_run(&self) -> Self {
        let phase_profile = log::log_enabled!(target: VALIDATION_TIMING_TARGET, log::Level::Debug)
            .then(|| Arc::new(ValidationPhaseProfile::new()));
        Self {
            phase_profile,
            host_scheduler: Some(Arc::new(
                kingfisher_scanner::__cli_internals::HostScheduler::new(),
            )),
            ..self.clone()
        }
    }

    pub(crate) fn ensure_scan_run(&self) -> Self {
        if self.host_scheduler.is_some() { self.clone() } else { self.for_scan_run() }
    }

    pub(crate) fn log_phase_profile(&self) {
        if let Some(profile) = &self.phase_profile {
            profile.log();
        }
    }

    /// Explicitly configure candidate budgets independently of HTTP response caps.
    pub fn with_unlimited_results(mut self, unlimited: bool) -> Self {
        self.unlimited_results = unlimited;
        self
    }

    pub fn with_http_fallbacks(mut self, enabled: bool) -> Self {
        self.http_fallbacks = enabled;
        self
    }

    /// Whether the effective validation policy allows internal IPs for every rule.
    #[allow(deprecated)]
    pub fn allows_internal_ips_for_all_rules(&self) -> bool {
        self.allow_internal_ips
    }

    fn allows_internal_ips_for_rule(&self, rule: &Rule) -> bool {
        self.allows_internal_ips_for_all_rules()
            || self.rule_internal_ip_policy.allows_rule_grant(rule)
    }

    #[allow(deprecated)]
    pub(crate) fn with_rule_internal_ip_policy(mut self, policy: RuleInternalIpPolicy) -> Self {
        self.allow_internal_ips = policy.allows_all();
        self.rule_internal_ip_policy = policy;
        self
    }

    /// Get the appropriate client for a given rule's TLS mode.
    ///
    /// The effective TLS mode depends on both the global setting and the rule's preference:
    /// - If global mode is `Off`, always use the lax client (no validation).
    /// - If global mode is `Lax` and the rule declares `tls_mode: lax`, use lax client.
    /// - Otherwise, use the strict client.
    pub fn client_for_rule(&self, rule_tls_mode: Option<kingfisher_rules::TlsMode>) -> &Client {
        self.client_for_rule_policy(rule_tls_mode, self.allows_internal_ips_for_all_rules())
    }

    fn client_for_rule_policy(
        &self,
        rule_tls_mode: Option<kingfisher_rules::TlsMode>,
        allow_internal_ips: bool,
    ) -> &Client {
        self.pool.get_http(self.should_use_lax(rule_tls_mode), allow_internal_ips)
    }

    /// Get a redirect-disabled URI client using the same TLS policy as other validators.
    pub fn credential_uri_client(
        &self,
        rule_tls_mode: Option<kingfisher_rules::TlsMode>,
    ) -> &Client {
        self.credential_uri_client_policy(rule_tls_mode, self.allows_internal_ips_for_all_rules())
    }

    fn credential_uri_client_policy(
        &self,
        rule_tls_mode: Option<kingfisher_rules::TlsMode>,
        allow_internal_ips: bool,
    ) -> &Client {
        self.pool.get_uri(self.should_use_lax(rule_tls_mode), allow_internal_ips)
    }

    /// Check if lax TLS should be used for a rule.
    ///
    /// This is useful for non-HTTP validators (Postgres, MySQL, etc.) that need to
    /// configure their own TLS settings.
    pub fn should_use_lax(&self, rule_tls_mode: Option<kingfisher_rules::TlsMode>) -> bool {
        self.global_mode == TlsMode::Off
            || (self.global_mode == TlsMode::Lax
                && rule_tls_mode == Some(kingfisher_rules::TlsMode::Lax))
    }
}

/// Build a client that cannot forward URI credentials through an automatic redirect.
pub(crate) fn build_credential_uri_client_with_ssrf(
    timeout: Duration,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<Client> {
    build_validation_http_client(Client::builder(), timeout, use_lax_tls, allow_internal_ips)
}

fn build_validation_http_client(
    builder: http_client::ClientBuilder,
    timeout: Duration,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<Client> {
    let connect_timeout = timeout.min(Duration::from_secs(5));
    Ok(builder
        .danger_accept_invalid_certs(use_lax_tls)
        .redirect(http_client::redirect::Policy::none())
        .resource_connect_timeout(connect_timeout)
        .resource_timeout(timeout)
        .dns_resolver(Arc::new(kingfisher_scanner::validation::SsrfSafeResolver::new(
            allow_internal_ips,
        )))
        .build()?)
}

#[cfg(test)]
pub(crate) fn build_credential_uri_client(timeout: Duration, use_lax_tls: bool) -> Result<Client> {
    build_credential_uri_client_with_ssrf(timeout, use_lax_tls, false)
}

type Cache = kingfisher_scanner::validation::Cache;

/// Return validator capture context before storage deduplication.
/// Include primary-rule captures as well as nearby dependency values, using the
/// same dependency precedence as request rendering. Do not include source offsets.
pub(crate) fn validation_context_values(m: &OwnedBlobMatch) -> Vec<(String, Option<String>)> {
    let mut values: HashMap<String, Option<String>> = HashMap::new();
    for (name, value, ..) in utils::process_captures(&m.captures) {
        values.insert(name, Some(value));
    }
    for dep in m.rule.syntax().depends_on_rule.iter().flatten() {
        if dep.variable.eq_ignore_ascii_case("TOKEN") {
            continue;
        }
        let variable = dep.variable.to_uppercase();
        if let Some(value) = m.dependent_captures.get(&variable) {
            values.insert(variable, Some(value.clone()));
        } else {
            values.entry(variable).or_insert(None);
        }
    }
    if matches!(m.rule.syntax().validation, Some(Validation::Betterleaks(_)))
        || matches!(m.rule.syntax().revocation, Some(crate::rules::Revocation::Betterleaks(_)))
    {
        if let Some(components) = m.dependent_captures.get("__BETTERLEAKS_COMPONENTS") {
            values.insert("__BETTERLEAKS_COMPONENTS".into(), Some(components.clone()));
        }
        values.insert(
            "__BETTERLEAKS_FINDING_CAPTURES".into(),
            Some(
                serde_json::to_string(&original_named_captures(m))
                    .expect("capture strings serialize"),
            ),
        );
    }
    let mut out: Vec<(String, Option<String>)> = values.into_iter().collect();
    crate::util::sort_stable_by(&mut out, |a, b| a.0.cmp(&b.0));
    out
}

type ValidationPatternMetadata = std::result::Result<BTreeSet<String>, String>;
static VALIDATION_PATTERN_CACHE: OnceLock<RwLock<FxHashMap<String, ValidationPatternMetadata>>> =
    OnceLock::new();

fn with_validation_pattern_metadata<T>(
    syntax: &RuleSyntax,
    read: impl FnOnce(&ValidationPatternMetadata) -> T,
) -> T {
    // Validation only needs the compile result and the original capture names.
    // Key by pattern so a custom rule can reuse an ID without sharing metadata.
    let cache = VALIDATION_PATTERN_CACHE.get_or_init(|| RwLock::new(FxHashMap::default()));
    if let Some(metadata) = cache.read().get(&syntax.pattern) {
        return read(metadata);
    }
    let compiled = syntax
        .as_anchored_regex()
        .map(|regex| regex.capture_names().flatten().map(str::to_owned).collect())
        .map_err(|error| error.to_string());
    let mut guard = cache.write();
    let metadata = guard.entry(syntax.pattern.clone()).or_insert(compiled);
    read(metadata)
}

fn original_named_captures(m: &OwnedBlobMatch) -> BTreeMap<String, String> {
    with_validation_pattern_metadata(m.rule.syntax(), |metadata| {
        let Ok(names) = metadata else { return BTreeMap::new() };
        kingfisher_core::collect_btree_map(m.captures.captures.iter().filter_map(|capture| {
            capture
                .name
                .filter(|name| names.contains(*name))
                .map(|name| (name.to_owned(), capture.raw_value().to_owned()))
        }))
    })
}

/// Decode the private JSON contexts accepted by explicit validate/revoke commands.
pub(crate) fn parse_betterleaks_context_globals(globals: &mut Object) -> Result<()> {
    for name in ["__BETTERLEAKS_COMPONENTS", "__BETTERLEAKS_FINDING_CAPTURES"] {
        if let Some(value) = globals.get(name) {
            if value.as_object().is_some() {
                continue;
            }
            let parsed = serde_json::from_slice::<serde_json::Value>(value.to_kstr().as_bytes())
                .ok()
                .filter(serde_json::Value::is_object)
                .ok_or_else(|| {
                    anyhow::anyhow!("Invalid Betterleaks capture context; expected a JSON object")
                })?;
            globals.insert(name.into(), liquid::model::to_value(&parsed)?);
        }
    }
    Ok(())
}

/// Bind original case-sensitive Expr captures without exposing private context as scalar inputs.
pub(crate) fn populate_betterleaks_globals(m: &OwnedBlobMatch, globals: &mut Object) {
    globals.insert("__BETTERLEAKS_RULE_ID".into(), Value::scalar(m.rule.id().to_owned()));
    if let Ok(captures) = liquid::model::to_value(&original_named_captures(m)) {
        globals.insert("__BETTERLEAKS_FINDING_CAPTURES".into(), captures);
    }
    if let Some(components) = m
        .dependent_captures
        .get("__BETTERLEAKS_COMPONENTS")
        .and_then(|json| serde_json::from_slice::<serde_json::Value>(json.as_bytes()).ok())
        .and_then(|value| liquid::model::to_value(&value).ok())
    {
        globals.insert("__BETTERLEAKS_COMPONENTS".into(), components);
    }
}

/// Refuse to guess which credential component or endpoint belongs to a secret.
/// Run before consulting caches so an unrelated successful pair cannot mask ambiguity.
pub(crate) fn skip_ambiguous_dependencies(m: &mut OwnedBlobMatch) -> bool {
    if m.ambiguous_dependencies.is_empty() {
        return false;
    }
    let details = m
        .ambiguous_dependencies
        .iter()
        .map(|(variable, count)| format!("{variable}: {count} distinct candidates"))
        .collect::<Vec<_>>()
        .join(", ");
    m.validation_success = false;
    m.validation_response_status = StatusCode::PRECONDITION_REQUIRED;
    m.validation_response_body = validation_body::from_string(format!(
        "Validation skipped - ambiguous dependency: {details}. Narrow the rule's within window or provide explicit context."
    ));
    m.refresh_validation_outcome();
    true
}

/// Returns an opaque key for internal validation deduplication.
///
/// Hashes the rule, actual validator input, ambiguity state, and resolved capture
/// context. CredentialUri uses its full URI rather than the reported password.
/// This scan-local key is independent of externally persisted finding fingerprints.
fn validation_dedup_key(m: &OwnedBlobMatch) -> [u8; 32] {
    validation_dedup_key_with_policy(m, false)
}

pub(crate) fn validation_dedup_key_with_policy(
    m: &OwnedBlobMatch,
    http_fallbacks: bool,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kingfisher.validation-dedup.v1\0");
    hash_key_part(&mut hasher, m.rule.syntax().id.as_bytes());
    if matches!(m.rule.syntax().validation, Some(Validation::Http(_))) {
        hasher.update(&[u8::from(http_fallbacks)]);
    }

    // CredentialUri reports the password as TOKEN but validates the complete URI. Use the actual
    // validator input so two endpoints that happen to share a password never share a result.
    let capture_value = if matches!(&m.rule.syntax().validation, Some(Validation::CredentialUri)) {
        m.captures
            .captures
            .iter()
            .find(|capture| capture.name.is_some_and(|name| name.eq_ignore_ascii_case("URI")))
            .or_else(|| m.captures.captures.first())
            .map(|capture| capture.raw_value())
    } else {
        m.captures.captures.first().map(|capture| capture.raw_value())
    };
    if let Some(val) = capture_value {
        hash_key_part(&mut hasher, val.as_bytes());
    }

    for (variable, count) in &m.ambiguous_dependencies {
        hash_key_part(&mut hasher, variable.as_bytes());
        hash_key_part(&mut hasher, &count.to_le_bytes());
    }

    for (variable, value) in validation_context_values(m) {
        hash_key_part(&mut hasher, variable.as_bytes());
        if let Some(value) = value {
            hash_key_part(&mut hasher, value.as_bytes());
        } else {
            hash_key_part(&mut hasher, b"<missing>");
        }
    }

    *hasher.finalize().as_bytes()
}

fn hash_key_part(hasher: &mut blake3::Hasher, part: &[u8]) {
    hasher.update(&(part.len() as u64).to_le_bytes());
    hasher.update(part);
}

static VALIDATION_CACHE: OnceLock<RwLock<FxHashMap<[u8; 32], CachedResponse>>> = OnceLock::new();
#[derive(Clone)]
pub(crate) struct CachedBetterleaksValidation {
    pub result: serde_json::Value,
    pub evidence: Option<BetterleaksAnalysisEvidence>,
}
// Private provider evidence for the opt-in Expr analysis stage. Never store it in a finding.
static BETTERLEAKS_ANALYSIS_CACHE: OnceLock<
    RwLock<FxHashMap<[u8; 32], CachedBetterleaksValidation>>,
> = OnceLock::new();

pub(crate) fn cached_betterleaks_validation(
    m: &OwnedBlobMatch,
) -> Option<CachedBetterleaksValidation> {
    BETTERLEAKS_ANALYSIS_CACHE.get()?.read().get(&validation_dedup_key(m)).cloned()
}

pub(crate) fn cached_fastly_token_usage(m: &OwnedBlobMatch) -> Option<Option<String>> {
    let guard = BETTERLEAKS_ANALYSIS_CACHE.get()?.read();
    let evidence = guard.get(&validation_dedup_key(m))?;
    kingfisher_scanner::validation::betterleaks::fastly_token_usage(&evidence.result)
        .map(|timestamp| timestamp.map(str::to_owned))
}

pub(crate) fn endpoint_variables(
    captures: &std::collections::BTreeMap<String, String>,
) -> std::collections::BTreeMap<String, String> {
    kingfisher_core::collect_btree_map(
        captures
            .iter()
            .filter(|(name, _)| {
                endpoint_var_names().contains(&name.as_str())
                    || matches!(
                        name.as_str(),
                        "VALIDATION_URL"
                            | "VALIDATION_FALLBACK_ID"
                            | "VALIDATION_ORIGIN"
                            | "VALIDATION_ENDPOINT_INDEX"
                            | "VALIDATION_ENDPOINT_COUNT"
                    )
            })
            .map(|(name, value)| (name.clone(), value.clone())),
    )
}

/// Replay trusted execution state without retaining finding-controlled selections.
pub(crate) fn apply_endpoint_variables(
    rule: &crate::rules::rule::Rule,
    captures: &mut std::collections::BTreeMap<String, String>,
    variables: std::collections::BTreeMap<String, String>,
) {
    if matches!(rule.syntax().validation, Some(Validation::Http(_))) {
        captures.retain(|name, _| !httpvalidation::is_validation_endpoint_var(name));
    }
    captures.extend(variables);
}

pub(crate) fn is_validation_cached_or_in_flight(m: &OwnedBlobMatch, http_fallbacks: bool) -> bool {
    if !m.rule.syntax().is_authoritative() || !m.ambiguous_dependencies.is_empty() {
        return true;
    }
    let fp = validation_dedup_key_with_policy(m, http_fallbacks);
    VALIDATION_CACHE.get().is_some_and(|cache| cache.read().contains_key(&fp))
        || IN_FLIGHT.get().is_some_and(|in_flight| in_flight.read().contains_key(&fp))
}

struct InFlightValidation {
    state: Mutex<bool>,
    condvar: Condvar,
    completed: AtomicBool,
}

impl InFlightValidation {
    fn new() -> Self {
        Self {
            state: Mutex::new(false),
            condvar: Condvar::new(),
            completed: AtomicBool::new(false),
        }
    }

    fn complete(&self) {
        self.completed.store(true, Ordering::Release);
        let mut guard = self.state.lock();
        *guard = true;
        self.condvar.notify_all();
    }

    fn wait_until(&self, deadline: Option<Instant>) -> bool {
        if self.completed.load(Ordering::Acquire) {
            return true;
        }
        let mut guard = self.state.lock();
        while !*guard {
            match deadline {
                Some(d) => {
                    if self.condvar.wait_until(&mut guard, d).timed_out() {
                        return *guard;
                    }
                }
                None => self.condvar.wait(&mut guard),
            }
        }
        true
    }
}

#[cfg(test)]
pub(crate) static VALIDATION_CACHE_TEST_LOCK: std::sync::LazyLock<RwLock<()>> =
    std::sync::LazyLock::new(|| RwLock::new(()));

static IN_FLIGHT: OnceLock<RwLock<FxHashMap<[u8; 32], Arc<InFlightValidation>>>> = OnceLock::new();

/// Ensures an owned `IN_FLIGHT` entry is always removed and waiters notified even
/// if the validation future is dropped/aborted externally before completion.
struct InFlightOwnerGuard {
    fp: [u8; 32],
    state: Option<Arc<InFlightValidation>>,
}

impl InFlightOwnerGuard {
    fn new(fp: [u8; 32]) -> Self {
        Self { fp, state: None }
    }

    fn claim(&mut self, state: Arc<InFlightValidation>) {
        self.state = Some(state);
    }

    fn is_active(&self) -> bool {
        self.state.is_some()
    }

    fn commit_and_clear(&mut self, m: &OwnedBlobMatch) {
        if let Some(state) = self.state.take() {
            cache_validation_result(self.fp, m);
            clear_in_flight_validation(self.fp, &state);
        }
    }

    fn clear_without_caching(&mut self) {
        if let Some(state) = self.state.take() {
            clear_in_flight_validation(self.fp, &state);
        }
    }
}

impl Drop for InFlightOwnerGuard {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            // Cancelled before producing a result: wake waiters without caching
            // a bogus failure so they can claim ownership and validate normally.
            clear_in_flight_validation(self.fp, &state);
        }
    }
}

fn cache_validation_result(fp: [u8; 32], m: &OwnedBlobMatch) {
    VALIDATION_CACHE.get_or_init(|| RwLock::new(FxHashMap::default())).write().insert(
        fp,
        CachedResponse {
            body: m.validation_response_body.clone(),
            status: m.validation_response_status,
            is_valid: m.validation_success,
            outcome: m.validation_outcome,
            timestamp: Instant::now(),
            endpoint_variables: endpoint_variables(&m.dependent_captures),
        },
    );
}

fn clear_in_flight_validation(fp: [u8; 32], state: &Arc<InFlightValidation>) {
    if let Some(in_flight) = IN_FLIGHT.get() {
        let mut map = in_flight.write();
        if map.get(&fp).is_some_and(|current| Arc::ptr_eq(current, state)) {
            map.remove(&fp);
        }
    }
    // Always mark our own state completed and wake waiters even if the map
    // entry was already evicted by `clear_validation_caches()`.
    state.complete();
}

/// Call this once near program start (e.g. in `main()`)
pub fn init_validation_caches() {
    VALIDATION_CACHE.set(RwLock::new(FxHashMap::default())).ok();
    IN_FLIGHT.set(RwLock::new(FxHashMap::default())).ok();
    aws::set_aws_validation_concurrency(15);
}

/// Clear the static validation caches at a scan boundary to reclaim memory and
/// prevent validation results from leaking into a later scan.
pub fn clear_validation_caches() {
    if let Some(c) = VALIDATION_PATTERN_CACHE.get() {
        let mut guard = c.write();
        guard.clear();
        guard.shrink_to_fit();
    }
    if let Some(c) = BETTERLEAKS_ANALYSIS_CACHE.get() {
        let mut guard = c.write();
        guard.clear();
        guard.shrink_to_fit();
    }
    if let Some(c) = VALIDATION_CACHE.get() {
        let mut guard = c.write();
        guard.clear();
        guard.shrink_to_fit();
    }
    if let Some(c) = IN_FLIGHT.get() {
        let mut guard = c.write();
        for (_, in_flight) in guard.drain() {
            in_flight.complete();
        }
        guard.shrink_to_fit();
    }
    kingfisher_scanner::__cli_internals::clear_dns_cache();
}

pub fn set_skip_aws_account_ids<I, S>(ids: I)
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    aws::set_aws_skip_account_ids(ids);
}

#[cfg(test)]
use kingfisher_scanner::validation::aws::validate_aws_credential_pair;

pub(crate) use kingfisher_scanner::validation::credential_uri::{
    CredentialUriTarget, classify_credential_uri,
};
#[cfg(test)]
use kingfisher_scanner::validation::credential_uri::{
    is_parseable_credential_uri, received_basic_auth_challenge, validate_http_credential_uri,
};
pub use kingfisher_scanner::validation::credential_uri::{
    is_parseable_mongodb_uri, is_parseable_mysql_uri, is_parseable_postgres_uri,
};

type DependentVariables = FxHashMap<String, Vec<(String, OffsetSpan)>>;

/// Collect dependent variables and missing dependencies from the provided matches.
pub fn collect_variables_and_dependencies(
    matches: &[OwnedBlobMatch],
) -> (DependentVariables, FxHashMap<String, Vec<String>>) {
    let mut variables = DependentVariables::default();
    let missing = collect_missing_dependencies(matches, Some(&mut variables));
    (variables, missing)
}

/// The scanner already has resolved captures. Only callers of the public
/// collection API need another copy of every value and offset.
pub(crate) fn collect_missing_dependencies(
    matches: &[OwnedBlobMatch],
    mut variables: Option<&mut DependentVariables>,
) -> FxHashMap<String, Vec<String>> {
    let mut missing: FxHashMap<String, Vec<String>> = FxHashMap::default();
    for m in matches {
        for dependency in m.rule.syntax().depends_on_rule.iter().flatten() {
            let name = dependency.variable.to_uppercase();
            if let Some(value) = m.dependent_captures.get(&name) {
                if let Some(map) = &mut variables {
                    map.entry(name)
                        .or_default()
                        .push((value.clone(), m.matching_input_offset_span));
                }
                continue;
            }
            if dependency.within.is_none() {
                let mut related =
                    matches.iter().filter(|other| other.rule.id() == dependency.rule_id).peekable();
                if related.peek().is_some() {
                    if let Some(map) = &mut variables {
                        let entries = map.entry(name).or_default();
                        for other in related {
                            // The first capture is the primary value, even with nested groups.
                            let capture = other
                                .captures
                                .captures
                                .first()
                                .expect("Expected at least one capture");
                            entries.push((
                                capture.raw_value().to_owned(),
                                other.matching_input_offset_span,
                            ));
                        }
                    }
                    continue;
                }
            }
            if !dependency.optional {
                missing.entry(m.rule.id().to_owned()).or_default().push(dependency.rule_id.clone());
            }
        }
    }
    missing
}

/// Resolve candidate inputs and run the shared validation engine with scan-scoped caching.
#[allow(clippy::too_many_arguments)]
pub fn validate_single_match(
    m: &mut OwnedBlobMatch,
    parser: &liquid::Parser,
    clients: &ValidationClients,
    _dependent_variables: &DependentVariables,
    missing_dependencies: &FxHashMap<String, Vec<String>>,
    _cache: &Cache,
    validation_timeout: Duration,
    validation_retries: u32,
    rate_limiter: Option<&crate::validation_rate_limit::ValidationRateLimiter>,
    provider_endpoints: &ProviderEndpointOverrides,
    max_body_len: usize,
) {
    // Preserve the existing library signature. These two legacy arguments
    // are unnecessary for scans, which share the scan-scoped result cache.
    validate_scan_match(
        m,
        parser,
        clients,
        missing_dependencies,
        validation_timeout,
        validation_retries,
        rate_limiter,
        provider_endpoints,
        max_body_len,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_scan_match(
    m: &mut OwnedBlobMatch,
    parser: &liquid::Parser,
    clients: &ValidationClients,
    missing_dependencies: &FxHashMap<String, Vec<String>>,
    validation_timeout: Duration,
    validation_retries: u32,
    rate_limiter: Option<&crate::validation_rate_limit::ValidationRateLimiter>,
    provider_endpoints: &ProviderEndpointOverrides,
    max_body_len: usize,
) {
    validate_scan_match_with_cancel(
        m,
        parser,
        clients,
        missing_dependencies,
        validation_timeout,
        validation_retries,
        rate_limiter,
        None,
        provider_endpoints,
        max_body_len,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_scan_match_with_cancel(
    m: &mut OwnedBlobMatch,
    parser: &liquid::Parser,
    clients: &ValidationClients,
    missing_dependencies: &FxHashMap<String, Vec<String>>,
    validation_timeout: Duration,
    validation_retries: u32,
    rate_limiter: Option<&crate::validation_rate_limit::ValidationRateLimiter>,
    rate_limiter_arc: Option<Arc<crate::validation_rate_limit::ValidationRateLimiter>>,
    provider_endpoints: &ProviderEndpointOverrides,
    max_body_len: usize,
    cancel: Option<&crossbeam_channel::Receiver<()>>,
) {
    if cancel.is_some_and(is_cancel_signaled) {
        return;
    }
    // Cover ordinary checks and candidate searches alike, including cache and
    // rate-limit waits before the shared engine starts the provider request.
    NetworkLimits {
        no_timeouts: validation_timeout.is_zero(),
        unlimited_response: clients.unlimited_response,
        unlimited_results: clients.unlimited_results,
    }
    .sync_scope(|| {
        if candidates::ready_with_fallbacks(m, clients.http_fallbacks) {
            candidates::run(m, validation_timeout, |mut attempt, remaining| {
                // Preserve endpoint inputs for generated commands on cache hits as well
                // as misses. Fixed validation URLs may still use these in headers/body.
                let mut globals = Object::new();
                populate_globals_from_captures(
                    &mut globals,
                    &utils::process_captures(&attempt.captures),
                );
                for dep in attempt.rule.syntax().depends_on_rule.iter().flatten() {
                    let name = dep.variable.to_uppercase();
                    if name != "TOKEN"
                        && let Some(value) = attempt.dependent_captures.get(&name)
                    {
                        globals.insert(name, Value::scalar(value.clone()));
                    }
                }
                hydrate_endpoint_globals_for_rule(attempt.rule.id(), &mut globals);
                provider_endpoints.apply_scan_overrides(&mut globals);
                for name in endpoint_var_names() {
                    if let Some(value) = globals.get(*name).and_then(|v| v.as_scalar()) {
                        attempt
                            .dependent_captures
                            .entry((*name).to_string())
                            .or_insert_with(|| value.to_kstr().to_string());
                    }
                }
                validate_resolved_match(
                    &mut attempt,
                    parser,
                    clients,
                    missing_dependencies,
                    remaining,
                    validation_retries,
                    rate_limiter,
                    rate_limiter_arc.clone(),
                    provider_endpoints,
                    max_body_len,
                    cancel,
                );
                attempt
            });
        } else {
            validate_resolved_match(
                m,
                parser,
                clients,
                missing_dependencies,
                validation_timeout,
                validation_retries,
                rate_limiter,
                rate_limiter_arc,
                provider_endpoints,
                max_body_len,
                cancel,
            );
        }
    });
}

fn is_cancel_signaled(cancel: &crossbeam_channel::Receiver<()>) -> bool {
    !matches!(cancel.try_recv(), Err(crossbeam_channel::TryRecvError::Empty))
}

enum ValidationAbort {
    TimedOut,
    Canceled,
}

/// Validate a single match with a configurable timeout.
#[allow(clippy::too_many_arguments)]
fn validate_resolved_match(
    m: &mut OwnedBlobMatch,
    parser: &liquid::Parser,
    clients: &ValidationClients,
    missing_dependencies: &FxHashMap<String, Vec<String>>,
    validation_timeout: Duration,
    validation_retries: u32,
    rate_limiter: Option<&crate::validation_rate_limit::ValidationRateLimiter>,
    rate_limiter_arc: Option<Arc<crate::validation_rate_limit::ValidationRateLimiter>>,
    provider_endpoints: &ProviderEndpointOverrides,
    max_body_len: usize,
    cancel: Option<&crossbeam_channel::Receiver<()>>,
) {
    if cancel.is_some_and(is_cancel_signaled) {
        return;
    }
    if matches!(m.rule.syntax().validation, Some(Validation::Betterleaks(_)))
        || matches!(m.rule.syntax().revocation, Some(crate::rules::Revocation::Betterleaks(_)))
    {
        m.dependent_captures.insert(
            "__BETTERLEAKS_FINDING_CAPTURES".into(),
            serde_json::to_string(&original_named_captures(m)).expect("capture strings serialize"),
        );
        m.dependent_captures.insert("__BETTERLEAKS_RULE_ID".into(), m.rule.id().to_owned());
    }
    if !m.rule.syntax().is_authoritative() {
        m.validation_success = false;
        m.validation_response_status = StatusCode::CONTINUE;
        m.validation_response_body = None;
        m.validation_outcome = ValidationOutcome::NotAttempted;
        return;
    }

    if skip_ambiguous_dependencies(m) {
        return;
    }
    let fp = validation_dedup_key_with_policy(m, clients.http_fallbacks);
    let deadline = (!validation_timeout.is_zero() && !NetworkLimits::current().no_timeouts)
        .then(|| Instant::now() + validation_timeout);
    // Keep the unwind boundary inside this module so the process-wide
    // validation de-dupe state is cleared before the caller observes a panic.
    // The panic branch below overwrites the match with a deterministic failure.
    // A waiter can time out before the owner; only the owner may publish a failure
    // and remove the shared entry.
    let mut in_flight_guard = InFlightOwnerGuard::new(fp);
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
        timed_validate_single_match(
            &mut in_flight_guard,
            fp,
            m,
            parser,
            clients,
            missing_dependencies,
            deadline,
            validation_retries,
            rate_limiter,
            rate_limiter_arc,
            provider_endpoints,
            max_body_len,
            cancel,
        )
    }));

    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(ValidationAbort::Canceled)) => {
            // Drop `in_flight_guard` without caching so subsequent callers can
            // claim ownership and validate normally.
        }
        Err(_panic_payload) => {
            warn!("validator panicked; marking match as failed rule_id={}", m.rule.syntax().id);
            m.validation_success = false;
            m.validation_response_body = validation_body::from_string(format!(
                "Validation panicked for rule {}",
                m.rule.syntax().id
            ));
            m.validation_response_status = StatusCode::INTERNAL_SERVER_ERROR;
            m.validation_outcome = ValidationOutcome::Unavailable;
            if in_flight_guard.is_active() {
                in_flight_guard.commit_and_clear(m);
            }
        }
        Ok(Err(ValidationAbort::TimedOut)) => {
            m.validation_success = false;
            m.validation_response_body = validation_body::from_string(format!(
                "Validation timed out after {} seconds",
                validation_timeout.as_secs()
            ));
            m.validation_response_status = StatusCode::REQUEST_TIMEOUT;
            m.validation_outcome = ValidationOutcome::Unavailable;
            if in_flight_guard.is_active() {
                in_flight_guard.commit_and_clear(m);
            }
        }
    }
}

/// Perform the actual validation of a match.
/// Concurrent occurrences share one request for the same rule, validation input,
/// and resolved capture context, including when `--no-dedup` is enabled.
#[allow(clippy::too_many_arguments)]
fn timed_validate_single_match(
    in_flight_guard: &mut InFlightOwnerGuard,
    fp: [u8; 32],
    m: &mut OwnedBlobMatch,
    parser: &liquid::Parser,
    clients: &ValidationClients,
    missing_dependencies: &FxHashMap<String, Vec<String>>,
    deadline: Option<Instant>,
    validation_retries: u32,
    rate_limiter: Option<&crate::validation_rate_limit::ValidationRateLimiter>,
    rate_limiter_arc: Option<Arc<crate::validation_rate_limit::ValidationRateLimiter>>,
    provider_endpoints: &ProviderEndpointOverrides,
    max_body_len: usize,
    cancel: Option<&crossbeam_channel::Receiver<()>>,
) -> Result<(), ValidationAbort> {
    // Select the appropriate HTTP client based on rule's TLS mode and internal-IP policy
    let rule_tls_mode = m.rule.tls_mode();
    let allow_internal_ips = clients.allows_internal_ips_for_rule(&m.rule);
    let client =
        if m.rule.syntax().depends_on_rule.iter().flatten().any(|dep| dep.verify_candidates) {
            clients.credential_uri_client_policy(rule_tls_mode, allow_internal_ips)
        } else {
            clients.client_for_rule_policy(rule_tls_mode, allow_internal_ips)
        };
    let use_lax_tls = clients.should_use_lax(rule_tls_mode);

    // This cache is cleared at the start and end of every scan, so entries
    // remain valid for the full scan even when a large scan runs longer than
    // the provider-specific cache TTL.
    loop {
        if let Some(entry) =
            VALIDATION_CACHE.get_or_init(|| RwLock::new(FxHashMap::default())).read().get(&fp)
        {
            m.validation_success = entry.is_valid;
            m.validation_response_body = entry.body.clone();
            m.validation_response_status = entry.status;
            m.validation_outcome = entry.outcome;
            apply_endpoint_variables(
                &m.rule,
                &mut m.dependent_captures,
                entry.endpoint_variables.clone(),
            );
            return Ok(());
        }
        // Claim the key atomically. A separate get followed by insert allows two
        // parallel repository phases to observe a miss and both hit the provider.
        let in_flight = Arc::new(InFlightValidation::new());
        let wait = {
            let mut map = IN_FLIGHT.get_or_init(|| RwLock::new(FxHashMap::default())).write();
            match map.entry(fp) {
                std::collections::hash_map::Entry::Occupied(entry) => Some(entry.get().clone()),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(Arc::clone(&in_flight));
                    in_flight_guard.claim(in_flight);
                    None
                }
            }
        };
        let Some(wait) = wait else {
            // Re-check VALIDATION_CACHE after claiming IN_FLIGHT to close the
            // TOCTOU window where an owner inserts into VALIDATION_CACHE and
            // removes IN_FLIGHT between our initial miss and entry(fp).
            let cached = VALIDATION_CACHE
                .get_or_init(|| RwLock::new(FxHashMap::default()))
                .read()
                .get(&fp)
                .cloned();
            if let Some(entry) = cached {
                m.validation_success = entry.is_valid;
                m.validation_response_body = entry.body;
                m.validation_response_status = entry.status;
                m.validation_outcome = entry.outcome;
                apply_endpoint_variables(
                    &m.rule,
                    &mut m.dependent_captures,
                    entry.endpoint_variables,
                );
                in_flight_guard.clear_without_caching();
                return Ok(());
            }
            break;
        };
        if cancel.is_some_and(is_cancel_signaled) {
            return Err(ValidationAbort::Canceled);
        }
        if !wait.wait_until(deadline) {
            return Err(ValidationAbort::TimedOut);
        }
        // Owner finished. Re-check VALIDATION_CACHE on the next iteration; if
        // the prior owner was cancelled before caching a result, we will claim
        // ownership and validate normally.
    }

    // 2. dependency check
    if let Some(missing) = missing_dependencies.get(&m.rule.syntax().id)
        && !missing.is_empty()
        && m.rule.syntax().depends_on_rule.iter().flatten().any(|dep| {
            !dep.optional
                && !m.dependent_captures.contains_key(&dep.variable.to_uppercase())
                && missing.contains(&dep.rule_id)
        })
    {
        m.validation_success = false;
        m.validation_response_body = validation_body::from_string(format!(
            "Validation skipped - missing dependent rules: {}",
            missing.join(", ")
        ));
        m.validation_response_status = StatusCode::PRECONDITION_REQUIRED;
        m.validation_outcome = ValidationOutcome::Skipped;
        in_flight_guard.commit_and_clear(m);
        return Ok(());
    }

    // 3. capture processing
    let pattern_error = with_validation_pattern_metadata(m.rule.syntax(), |metadata| {
        metadata.as_ref().err().cloned()
    });
    if let Some(error) = pattern_error {
        m.validation_success = false;
        m.validation_response_body = validation_body::from_string(format!("Regex error: {error}"));
        m.validation_response_status = StatusCode::INTERNAL_SERVER_ERROR;
        m.validation_outcome = ValidationOutcome::Unavailable;
        in_flight_guard.commit_and_clear(m);
        return Ok(());
    }
    let mut captured_values = utils::process_captures(&m.captures);

    for dep in m.rule.syntax().depends_on_rule.iter().flatten() {
        // Skip adding captured values for TOKEN dependencies
        if dep.variable.eq_ignore_ascii_case("TOKEN") {
            continue;
        }
        let dep_name = dep.variable.to_uppercase();
        if let Some(value) = m.dependent_captures.get(&dep_name).cloned() {
            captured_values.push((
                dep_name.clone(),
                value,
                m.matching_input_offset_span.start,
                m.matching_input_offset_span.end,
            ));
            continue;
        }
    }

    let mut globals = Object::new();
    populate_globals_from_captures(&mut globals, &captured_values);
    populate_betterleaks_globals(m, &mut globals);
    hydrate_endpoint_globals_for_rule(m.rule.id(), &mut globals);
    provider_endpoints.apply_scan_overrides(&mut globals);

    // Persist named captures (non-TOKEN) for validate/revoke command generation.
    // This is especially important for gRPC validators like Modal where TOKEN_ID is required.
    for (k, v, ..) in &captured_values {
        if k.eq_ignore_ascii_case("TOKEN") {
            continue;
        }
        let upper = k.to_uppercase();
        if is_reserved_trusted_endpoint_var(&upper) {
            continue;
        }
        m.dependent_captures.entry(upper).or_insert_with(|| v.clone());
    }
    for endpoint_var in endpoint_var_names() {
        if let Some(value) = provider_endpoints.override_value(endpoint_var) {
            m.dependent_captures.insert((*endpoint_var).to_string(), value.to_string());
        } else if let Some(value) = globals.get(*endpoint_var).and_then(|v| v.as_scalar()) {
            let value = value.to_kstr().to_string();
            if is_reserved_trusted_endpoint_var(endpoint_var) {
                m.dependent_captures.insert((*endpoint_var).to_string(), value);
            } else {
                m.dependent_captures.entry((*endpoint_var).to_string()).or_insert(value);
            }
        }
    }

    // The owner has passed cache and dependency checks. Time the rate-limit wait
    // and the validator, including retries. Dropping an unfinished timer retains
    // the time spent when the enclosing timeout or panic aborts the check.
    let timer = clients.phase_profile.as_ref().and_then(|profile| {
        match m.rule.syntax().validation.as_ref() {
            None | Some(Validation::Assumed) => None,
            Some(_) => Some(profile.start_check(m.rule.id())),
        }
    });
    {
        let rule_syntax = m.rule.syntax();
        if let (Some(limiter), Some(validation)) = (rate_limiter, rule_syntax.validation.as_ref())
            && should_rate_limit_validation(validation)
            && !matches!(validation, Validation::Http(_) | Validation::Betterleaks(_))
            && !limiter.wait_for_rule_until(m.rule.id(), deadline)
        {
            return Err(ValidationAbort::TimedOut);
        }
    }

    let remaining_timeout = match deadline {
        Some(d) => match d.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() => rem,
            _ => return Err(ValidationAbort::TimedOut),
        },
        None => Duration::ZERO,
    };

    let mut result =
        if let Some(cancel_rx) = cancel {
            if is_cancel_signaled(cancel_rx) {
                return Err(ValidationAbort::Canceled);
            }
            let client = client.clone();
            let cred_uri_client =
                clients.credential_uri_client_policy(rule_tls_mode, allow_internal_ips).clone();
            let parser = parser.clone();
            let oauth2_tokens = clients.oauth2_tokens.clone();
            let host_scheduler = clients.host_scheduler.clone();
            let http_fallbacks = clients.http_fallbacks;
            let max_response_bytes = if clients.unlimited_response { 0 } else { 1 << 20 };
            let rule = Arc::clone(&m.rule);
            let globals_owned = globals;
            let policy = NetworkLimits::current();
            let (done_tx, done_rx) = crossbeam_channel::bounded(1);
            std::thread::spawn(move || {
                let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    policy.sync_scope(|| {
                        let http_gate =
                            rate_limiter_arc.as_ref().map(|limiter| limiter.http_gate(rule.id()));
                        kingfisher_scanner::validation::ValidationEngine::new(&client, &parser)
                            .oauth2_token_cache(oauth2_tokens)
                            .host_scheduler(host_scheduler)
                            .credential_uri_client(&cred_uri_client)
                            .timeout(remaining_timeout)
                            .retries(validation_retries)
                            .http_fallbacks(http_fallbacks)
                            .http_request_gate(http_gate.as_ref().map(|gate| {
                                gate as &dyn kingfisher_scanner::validation::engine::HttpRequestGate
                            }))
                            .max_response_bytes(max_response_bytes)
                            .allow_internal_ips(allow_internal_ips)
                            .use_lax_tls(use_lax_tls)
                            .validate_sync(&rule, &globals_owned)
                    })
                }));
                let _ = done_tx.send(outcome);
            });
            let timeout_rx = deadline
                .map(|d| crossbeam_channel::after(d.saturating_duration_since(Instant::now())));
            let outcome = if let Some(timeout_rx) = timeout_rx {
                crossbeam_channel::select_biased! {
                    recv(done_rx) -> res => match res {
                        Ok(outcome) => outcome,
                        Err(_) => return Err(ValidationAbort::Canceled),
                    },
                    recv(cancel_rx) -> _ => return Err(ValidationAbort::Canceled),
                    recv(timeout_rx) -> _ => return Err(ValidationAbort::TimedOut),
                }
            } else {
                crossbeam_channel::select_biased! {
                    recv(done_rx) -> res => match res {
                        Ok(outcome) => outcome,
                        Err(_) => return Err(ValidationAbort::Canceled),
                    },
                    recv(cancel_rx) -> _ => return Err(ValidationAbort::Canceled),
                }
            };
            match outcome {
                Ok(res) => res,
                Err(payload) => std::panic::resume_unwind(payload),
            }
        } else {
            let http_gate = rate_limiter.map(|limiter| limiter.http_gate(m.rule.id()));
            kingfisher_scanner::validation::ValidationEngine::new(client, parser)
                .oauth2_token_cache(clients.oauth2_tokens.clone())
                .host_scheduler(clients.host_scheduler.clone())
                .credential_uri_client(
                    clients.credential_uri_client_policy(rule_tls_mode, allow_internal_ips),
                )
                .timeout(remaining_timeout)
                .retries(validation_retries)
                .http_fallbacks(clients.http_fallbacks)
                .http_request_gate(http_gate.as_ref().map(|gate| {
                    gate as &dyn kingfisher_scanner::validation::engine::HttpRequestGate
                }))
                .max_response_bytes(if clients.unlimited_response { 0 } else { 1 << 20 })
                .allow_internal_ips(allow_internal_ips)
                .use_lax_tls(use_lax_tls)
                .validate_sync(&m.rule, &globals)
        };
    if let Some(timer) = timer {
        timer.finish(result.outcome);
    }
    m.validation_outcome = result.outcome;
    apply_endpoint_variables(&m.rule, &mut m.dependent_captures, result.endpoint_variables());
    if let Some(validation) = result.analysis_data.take() {
        BETTERLEAKS_ANALYSIS_CACHE
            .get_or_init(|| RwLock::new(FxHashMap::default()))
            .write()
            .insert(
                fp,
                CachedBetterleaksValidation {
                    result: validation,
                    evidence: result.take_betterleaks_evidence(),
                },
            );
    }
    m.validation_success = result.outcome.is_verified_active();
    m.validation_response_status = result
        .http_status
        .and_then(|s| StatusCode::from_u16(s).ok())
        .unwrap_or(StatusCode::CONTINUE);
    let body = if result.response_body.is_empty() {
        result.reason.map(|reason| format!("Validation {:?}", reason)).unwrap_or_default()
    } else {
        result.response_body
    };
    let response_is_html = matches!(m.rule.syntax().validation.as_ref(), Some(Validation::Http(config)) if config.request.response_is_html);
    m.validation_response_body = validation_body::from_string(
        utils::format_response_body_for_display(&body, max_body_len, response_is_html),
    );

    // 5. persist result for success path
    in_flight_guard.commit_and_clear(m);
    Ok(())
}

pub(crate) use kingfisher_scanner::validation::engine::is_aws_session_token_rule;

fn populate_globals_from_captures(
    globals: &mut Object,
    captured_values: &[(String, String, usize, usize)],
) {
    let mut best_token: Option<&String> = None;

    for (k, v, ..) in captured_values {
        if k.eq_ignore_ascii_case("TOKEN") {
            if best_token.is_none_or(|best| v.len() >= best.len()) {
                best_token = Some(v);
            }
        } else {
            let upper = k.to_uppercase();
            if is_reserved_trusted_endpoint_var(&upper) {
                continue;
            }
            globals.insert(upper, Value::scalar(v.clone()));
        }
    }

    if let Some(token) = best_token {
        globals.insert("TOKEN".into(), Value::scalar(token.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::rule::{Confidence, DependsOnRule};

    #[test]
    #[allow(deprecated)]
    fn validation_clients_honor_changes_to_legacy_global_internal_ip_setting() {
        let glob = "custom.marked".to_owned();
        let args = crate::cli::GlobalArgs {
            allow_internal_ips: true,
            enable_internal_ips_for: vec![glob],
            ..Default::default()
        };
        let mut clients = ValidationClients::new(TlsMode::Strict, true)
            .unwrap()
            .with_rule_internal_ip_policy(RuleInternalIpPolicy::from_global_args(&args).unwrap());
        let marked = aws_rule("custom.marked", false);
        let other = aws_rule("custom.other", false);
        assert!(clients.allows_internal_ips_for_rule(&other));

        clients.allow_internal_ips = false;
        assert!(!clients.allows_internal_ips_for_all_rules());
        assert!(!clients.allows_internal_ips_for_rule(&other));
        assert!(clients.allows_internal_ips_for_rule(&marked));

        clients.allow_internal_ips = true;
        assert!(clients.allows_internal_ips_for_all_rules());
        assert!(clients.allows_internal_ips_for_rule(&other));
    }

    #[test]
    fn validation_profile_aggregates_completed_and_interrupted_checks_per_rule() {
        let profile = ValidationPhaseProfile::new();
        profile.start_check("custom.first").finish(ValidationOutcome::VerifiedInactive);
        profile.start_check("custom.first").finish(ValidationOutcome::Unavailable);
        drop(profile.start_check("custom.first"));
        profile.start_check("custom.second").finish(ValidationOutcome::VerifiedActive);

        let by_rule = profile.by_rule.lock();
        let first = &by_rule["custom.first"];
        assert_eq!((first.checks, first.unavailable, first.interrupted), (3, 1, 1));
        assert!(first.total >= first.slowest);
        let second = &by_rule["custom.second"];
        assert_eq!((second.checks, second.unavailable, second.interrupted), (1, 0, 0));
        assert_eq!(second.total, second.slowest);
    }

    #[test]
    fn validation_pattern_metadata_preserves_capture_names_and_compile_errors() {
        let mut syntax = aws_rule("custom.regex-metadata", false).syntax().clone();
        syntax.pattern = r"(?P<CamelCase>a)(b)".to_owned();
        assert_eq!(
            with_validation_pattern_metadata(&syntax, Clone::clone).unwrap(),
            BTreeSet::from(["CamelCase".to_owned()]),
        );

        // Reloading a custom rule with the same ID can change its pattern.
        syntax.pattern = r"(?P<lowercase>c)".to_owned();
        assert_eq!(
            with_validation_pattern_metadata(&syntax, Clone::clone).unwrap(),
            BTreeSet::from(["lowercase".to_owned()]),
        );

        syntax.pattern = "(".to_owned();
        let error = syntax.as_anchored_regex().unwrap_err().to_string();
        for _ in 0..2 {
            assert_eq!(with_validation_pattern_metadata(&syntax, Clone::clone), Err(error.clone()));
        }
    }

    #[test]
    fn private_endpoint_cache_preserves_provider_context_without_secret_captures() {
        let mut captures: std::collections::BTreeMap<String, String> = endpoint_var_names()
            .iter()
            .map(|name| ((*name).into(), format!("https://{}.example.test", name.to_lowercase())))
            .collect();
        for name in [
            "VALIDATION_URL",
            "VALIDATION_FALLBACK_ID",
            "VALIDATION_ORIGIN",
            "VALIDATION_ENDPOINT_INDEX",
            "VALIDATION_ENDPOINT_COUNT",
        ] {
            captures.insert(name.into(), "private-endpoint-context".into());
        }
        captures.insert("TOKEN".into(), "credential-secret".into());
        captures.insert("PASSWORD".into(), "dependent-secret".into());

        let cached = endpoint_variables(&captures);
        assert_eq!(cached.len(), endpoint_var_names().len() + 5);
        for name in endpoint_var_names() {
            assert_eq!(cached.get(*name), captures.get(*name));
        }
        assert!(!cached.contains_key("TOKEN"));
        assert!(!cached.contains_key("PASSWORD"));
        assert_eq!(
            cached.get("VALIDATION_URL").map(String::as_str),
            Some("private-endpoint-context")
        );
    }

    #[test]
    fn cached_provider_context_replay_does_not_add_public_access_map_requests() {
        use crate::{access_map::AccessMapRequest, scanner::AccessMapCollector};

        let original = std::collections::BTreeMap::from([
            ("GITHUB_API_BASE_URL".into(), "https://github.example.test/api/v3".into()),
            ("GITLAB_API_BASE_URL".into(), "https://gitlab.example.test/api/v4".into()),
            ("GITEA_API_BASE_URL".into(), "https://gitea.example.test/api/v1".into()),
            ("VALIDATION_ORIGIN".into(), "https://github.example.test".into()),
        ]);
        let cached_context = endpoint_variables(&original);
        let mut stored_context = std::collections::BTreeMap::new();
        stored_context.extend(cached_context.clone());
        let collector = AccessMapCollector::default();

        // These are the same private-map copies used by cache hits and the final store sweep.
        for (index, context) in
            [&original, &cached_context, &stored_context].into_iter().enumerate()
        {
            collector.record_github_at(
                "enterprise-token",
                context.get("GITHUB_API_BASE_URL").map(String::as_str),
                format!("github-{index}"),
            );
            collector.record_gitlab_at(
                "enterprise-token",
                context.get("GITLAB_API_BASE_URL").map(String::as_str),
                format!("gitlab-{index}"),
            );
            collector.record_gitea_at(
                "enterprise-token",
                context.get("GITEA_API_BASE_URL").map(String::as_str),
                format!("gitea-{index}"),
            );
        }

        let requests = collector.into_collected_requests();
        assert_eq!(requests.len(), 3, "cache/store replay must not add public-provider requests");
        for collected in requests {
            assert_eq!(collected.finding_fingerprints.len(), 3);
            match collected.request {
                AccessMapRequest::GithubAt { api_endpoint, .. } => {
                    assert_eq!(api_endpoint, original["GITHUB_API_BASE_URL"])
                }
                AccessMapRequest::GitlabAt { api_endpoint, .. } => {
                    assert_eq!(api_endpoint, original["GITLAB_API_BASE_URL"])
                }
                AccessMapRequest::GiteaAt { api_endpoint, .. } => {
                    assert_eq!(api_endpoint, original["GITEA_API_BASE_URL"])
                }
                _ => panic!("enterprise endpoint context must survive private cache/store replay"),
            }
        }
        assert_eq!(stored_context.get("VALIDATION_ORIGIN"), original.get("VALIDATION_ORIGIN"));
    }

    #[test]
    fn explicit_betterleaks_context_preserves_case_and_rejects_non_objects_without_values() {
        let mut globals = Object::new();
        globals.insert(
            "__BETTERLEAKS_FINDING_CAPTURES".into(),
            Value::scalar(r#"{"MixedCase":"capture-secret"}"#),
        );
        globals.insert(
            "__BETTERLEAKS_COMPONENTS".into(),
            Value::scalar(
                r#"{"custom.helper":{"secret":"component-secret","captures":{"Realm":"east"}}}"#,
            ),
        );
        parse_betterleaks_context_globals(&mut globals).unwrap();
        assert_eq!(
            serde_json::to_value(&globals["__BETTERLEAKS_FINDING_CAPTURES"]).unwrap(),
            serde_json::json!({"MixedCase":"capture-secret"})
        );
        assert!(globals["__BETTERLEAKS_COMPONENTS"].as_object().is_some());
        for value in ["not-json-secret", r#"["array-secret"]"#] {
            globals.insert("__BETTERLEAKS_COMPONENTS".into(), Value::scalar(value));
            let error = parse_betterleaks_context_globals(&mut globals).unwrap_err();
            assert_eq!(
                error.to_string(),
                "Invalid Betterleaks capture context; expected a JSON object"
            );
        }
    }

    #[test]
    fn credential_uri_classifier_normalizes_supported_database_schemes() {
        assert_eq!(
            classify_credential_uri(
                "POSTGRESQL://alice:hunter2@db.internal:5432/app",
                Some("POSTGRESQL")
            ),
            CredentialUriTarget::Postgres(
                "postgresql://alice:hunter2@db.internal:5432/app".to_string()
            )
        );
        assert_eq!(
            classify_credential_uri(
                "MARIADB://alice:hunter2@db.internal:3306/app",
                Some("MARIADB")
            ),
            CredentialUriTarget::MySQL("mysql://alice:hunter2@db.internal:3306/app".to_string())
        );
        assert!(is_parseable_credential_uri(
            "mongodb://alice:hunter2@mongo.internal:27017/app",
            Some("mongodb")
        ));
    }

    #[test]
    fn credential_uri_classifier_accepts_http_basic_auth_uris() {
        assert_eq!(
            classify_credential_uri("https://alice:hunter2@service.internal", Some("https")),
            CredentialUriTarget::Http("https://alice:hunter2@service.internal".to_string())
        );
        assert!(is_parseable_credential_uri(
            "https://alice:hunter2@service.internal",
            Some("https")
        ));
        assert!(!is_parseable_credential_uri(
            "postgresql://alice:hunter2@db.internal:70000/app",
            Some("postgresql")
        ));

        let malformed_https =
            classify_credential_uri("https://alice@service.internal", Some("https"));
        assert_eq!(malformed_https.scheme(), "https");
        assert!(!malformed_https.is_parseable());
    }

    #[tokio::test]
    async fn credential_uri_client_does_not_follow_redirects() {
        use http::Response;
        use http_body_util::Full;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = crate::http_test_fixture::serve(listener, |request| async move {
            match request.uri().path() {
                "/challenge" => Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header(header::LOCATION, "/target")
                    .body(Full::default()),
                "/target" => Response::builder()
                    .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Full::new("redirected".into())),
                _ => Response::builder().status(StatusCode::NOT_FOUND).body(Full::default()),
            }
            .unwrap()
        });

        let blocked = tokio::task::spawn_blocking(move || {
            build_credential_uri_client(Duration::from_secs(5), false)
                .unwrap()
                .get(format!("http://{address}/challenge"))
                .send()
                .unwrap_err()
        })
        .await
        .unwrap();
        assert!(kingfisher_scanner::validation::error_contains_ssrf_block(&blocked));

        for use_lax_tls in [false, true] {
            let (status, path) = tokio::task::spawn_blocking(move || {
                let client = build_credential_uri_client_with_ssrf(
                    Duration::from_secs(5),
                    use_lax_tls,
                    true,
                )
                .unwrap();
                let response = client.get(format!("http://{address}/challenge")).send().unwrap();
                (response.status(), response.url().path().to_string())
            })
            .await
            .unwrap();
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(path, "/challenge");
        }
        server.abort();
    }

    #[test]
    fn http_credential_uri_requires_basic_challenge_before_authentication() {
        let mut headers = HeaderMap::new();
        headers
            .append(header::WWW_AUTHENTICATE, HeaderValue::from_static("Digest realm=\"example\""));
        assert!(!received_basic_auth_challenge(StatusCode::OK, &headers));
        assert!(!received_basic_auth_challenge(StatusCode::UNAUTHORIZED, &headers));

        headers.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Digest realm=\"example\", basic = \"metadata\""),
        );
        assert!(!received_basic_auth_challenge(StatusCode::UNAUTHORIZED, &headers));

        headers
            .append(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"example\""));
        assert!(received_basic_auth_challenge(StatusCode::UNAUTHORIZED, &headers));
    }

    #[tokio::test]
    async fn http_credential_uri_rejects_plaintext_transport() {
        let client =
            Client::builder().redirect(http_client::redirect::Policy::none()).build().unwrap();
        let result = validate_http_credential_uri(
            "http://alice:hunter2@service.internal/health",
            &client,
            Duration::from_secs(5),
            0,
            true,
        )
        .await
        .unwrap_err();

        assert!(result.to_string().contains("requires HTTPS"));
    }

    #[tokio::test]
    async fn http_credential_uri_rejects_ambiguous_or_invalid_userinfo() {
        let client =
            Client::builder().redirect(http_client::redirect::Policy::none()).build().unwrap();
        let cases = [
            (
                "https://alice%3Aadmin:hunter2@service.invalid/protected",
                "usernames cannot contain ':'",
            ),
            ("https://alice%FF:hunter2@service.invalid/protected", "username is not valid UTF-8"),
            ("https://alice:hunter%FF@service.invalid/protected", "password is not valid UTF-8"),
        ];

        for (uri, expected_error) in cases {
            let error = validate_http_credential_uri(uri, &client, Duration::from_secs(5), 0, true)
                .await
                .unwrap_err();

            assert!(error.to_string().contains(expected_error), "{error}");
        }
    }

    async fn run_https_basic_auth_flow(
        authenticated_status: StatusCode,
        mode: TlsMode,
        rule_mode: Option<kingfisher_rules::TlsMode>,
    ) -> ((bool, StatusCode, String), Vec<Option<String>>) {
        use rcgen::{CertifiedKey, generate_simple_self_signed};
        use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;

        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let cert_der = cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut authorization_headers = Vec::new();
            for status in [StatusCode::UNAUTHORIZED, authenticated_status] {
                let (socket, _) = listener.accept().await.unwrap();
                let Ok(mut stream) = acceptor.accept(socket).await else {
                    break;
                };
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                loop {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8(request).unwrap();
                authorization_headers.push(
                    request
                        .lines()
                        .find_map(|line| line.strip_prefix("authorization: "))
                        .map(str::to_string),
                );

                let status_line = match status {
                    StatusCode::OK => "200 OK",
                    StatusCode::UNAUTHORIZED => "401 Unauthorized",
                    other => panic!("unsupported test status: {other}"),
                };
                let challenge = if status == StatusCode::UNAUTHORIZED {
                    "WWW-Authenticate: Basic realm=\"test\"\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 {status_line}\r\n{challenge}Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            authorization_headers
        });

        let clients = ValidationClients::new(mode, true).unwrap();
        let client = clients.credential_uri_client(rule_mode);
        let result = validate_http_credential_uri(
            &format!("https://alice:hunter2@{address}/protected"),
            client,
            Duration::from_secs(5),
            0,
            true,
        )
        .await;
        let authorization_headers = server.await.unwrap();
        let result = result.unwrap_or_else(|error| {
            assert!(authorization_headers.is_empty());
            (false, StatusCode::BAD_GATEWAY, error.to_string())
        });
        (result, authorization_headers)
    }

    #[tokio::test]
    async fn validation_clients_send_user_agent() {
        use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::method};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(|req: &Request| {
                req.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok())
                    == Some(GLOBAL_USER_AGENT.as_str())
            })
            .respond_with(ResponseTemplate::new(200))
            .expect(3)
            .mount(&server)
            .await;

        for mode in [TlsMode::Strict, TlsMode::Lax, TlsMode::Off] {
            let clients = ValidationClients::new(mode, true).unwrap();
            let response = clients.client_for_rule(None).get(server.uri()).send().unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn http_credential_uri_sends_basic_auth_only_after_https_challenge() {
        let ((valid, status, _), authorization_headers) =
            run_https_basic_auth_flow(StatusCode::OK, TlsMode::Off, None).await;

        assert!(valid);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(authorization_headers[0], None);
        assert_eq!(authorization_headers[1].as_deref(), Some("Basic YWxpY2U6aHVudGVyMg=="));
    }

    #[tokio::test]
    async fn http_credential_uri_rejects_untrusted_tls_without_opt_in() {
        for (mode, rule_mode) in [
            (TlsMode::Strict, None),
            (TlsMode::Strict, Some(kingfisher_rules::TlsMode::Lax)),
            (TlsMode::Lax, None),
        ] {
            let ((valid, status, message), headers) =
                run_https_basic_auth_flow(StatusCode::OK, mode, rule_mode).await;
            assert!(!valid);
            assert_eq!(status, StatusCode::BAD_GATEWAY);
            assert!(message.contains("challenge request failed"));
            assert!(headers.is_empty());
        }
    }

    #[tokio::test]
    async fn http_credential_uri_honors_rule_lax_opt_in() {
        let ((valid, _, _), headers) = run_https_basic_auth_flow(
            StatusCode::OK,
            TlsMode::Lax,
            Some(kingfisher_rules::TlsMode::Lax),
        )
        .await;
        assert!(valid);
        assert_eq!(headers[0], None);
        assert!(headers[1].is_some());
    }

    #[tokio::test]
    async fn http_credential_uri_treats_repeated_unauthorized_as_inactive() {
        let ((valid, status, _), authorization_headers) =
            run_https_basic_auth_flow(StatusCode::UNAUTHORIZED, TlsMode::Off, None).await;

        assert!(!valid);
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(authorization_headers[0], None);
        assert!(authorization_headers[1].is_some());
    }

    fn aws_rule(id: &str, secret_dependency: bool) -> Rule {
        Rule::new(RuleSyntax {
            name: id.to_string(),
            id: id.to_string(),
            pattern: "(secret)".to_string(),
            min_entropy: 0.0,
            confidence: Confidence::Low,
            visible: true,
            examples: Vec::new(),
            negative_examples: Vec::new(),
            references: Vec::new(),
            validation: Some(Validation::AWS),
            revocation: None,
            depends_on_rule: secret_dependency
                .then(|| DependsOnRule {
                    rule_id: "private.aws.secret".to_string(),
                    verify_candidates: false,
                    variable: "AWS_SECRET_ACCESS_KEY".to_string(),
                    optional: false,
                    within: None,
                })
                .into_iter()
                .map(Some)
                .collect(),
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
        })
    }

    #[tokio::test]
    async fn validation_clients_keep_explicit_timeouts_inside_unlimited_acquisition() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&server)
            .await;
        let clients = NetworkLimits { no_timeouts: true, ..Default::default() }.sync_scope(|| {
            ValidationClients::with_timeout(TlsMode::Strict, true, Duration::from_millis(100), true)
                .unwrap()
        });
        for client in [
            clients.pool.get_http(false, true).clone(),
            clients.pool.get_http(true, true).clone(),
            clients.pool.get_uri(false, true).clone(),
            clients.pool.get_uri(true, true).clone(),
        ] {
            let uri = server.uri();
            let response = kingfisher_scanner::validation::limits::timeout_sync(
                Duration::from_secs(2),
                move || client.get(uri).send(),
            )
            .expect("the HTTP client's own validation timeout must remain finite");
            assert!(response.unwrap_err().is_timeout());
        }
        assert!(clients.unlimited_response);
        assert!(!NetworkLimits::current().no_timeouts);
    }

    #[test]
    fn waiter_timeout_preserves_owner_and_cached_result() {
        let mut matched = OwnedBlobMatch {
            rule: Arc::new(aws_rule("test.waiter-timeout", false)),
            blob_id: crate::blob::BlobId::new(b"waiter-timeout"),
            finding_fingerprint: 1,
            matching_input_offset_span: OffsetSpan::from_range(0..6),
            captures: crate::matcher::SerializableCaptures { captures: Default::default() },
            validation_response_body: None,
            validation_response_status: StatusCode::CONTINUE,
            validation_success: false,
            validation_outcome: ValidationOutcome::NotAttempted,
            calculated_entropy: 0.0,
            is_base64: false,
            dependent_captures: Default::default(),
            ambiguous_dependencies: Default::default(),
            dependency_candidates: Default::default(),
        };
        let _cache_lock = VALIDATION_CACHE_TEST_LOCK.read();
        let variables = FxHashMap::default();
        let fp = validation_dedup_key(&matched);
        let owner = Arc::new(InFlightValidation::new());
        IN_FLIGHT
            .get_or_init(|| RwLock::new(FxHashMap::default()))
            .write()
            .insert(fp, owner.clone());
        let parser = liquid::ParserBuilder::with_stdlib().build().unwrap();
        let clients = ValidationClients::new(TlsMode::Strict, true).unwrap();
        let started = Instant::now();
        NetworkLimits { no_timeouts: true, ..Default::default() }.sync_scope(|| {
            validate_single_match(
                &mut matched,
                &parser,
                &clients,
                &variables,
                &FxHashMap::default(),
                &Cache::default(),
                Duration::from_millis(10),
                0,
                None,
                &ProviderEndpointOverrides::default(),
                1024,
            );
        });
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a validation cache waiter must keep its own deadline"
        );
        assert_eq!(matched.validation_response_status, StatusCode::REQUEST_TIMEOUT);
        assert!(Arc::ptr_eq(IN_FLIGHT.get().unwrap().read().get(&fp).unwrap(), &owner));
        assert!(!owner.completed.load(Ordering::Acquire));
        assert!(!VALIDATION_CACHE.get().unwrap().read().contains_key(&fp));

        // The owner can still publish its result, which a later occurrence reuses.
        matched.validation_success = true;
        matched.validation_response_status = StatusCode::OK;
        matched.refresh_validation_outcome();
        cache_validation_result(fp, &matched);
        clear_in_flight_validation(fp, &owner);
        matched.validation_success = false;
        validate_single_match(
            &mut matched,
            &parser,
            &clients,
            &variables,
            &FxHashMap::default(),
            &Cache::default(),
            Duration::from_millis(10),
            0,
            None,
            &ProviderEndpointOverrides::default(),
            1024,
        );
        assert!(matched.validation_success);
        assert_eq!(matched.validation_response_status, StatusCode::OK);
        VALIDATION_CACHE.get().unwrap().write().remove(&fp);
    }

    #[test]
    fn populate_globals_prefers_longest_token() {
        let captured_values = vec![
            ("TOKEN".to_string(), "short".to_string(), 0usize, 5usize),
            ("BODY".to_string(), "body".to_string(), 0usize, 4usize),
            ("TOKEN".to_string(), "longervalue".to_string(), 0usize, 11usize),
        ];

        let mut globals = Object::new();
        populate_globals_from_captures(&mut globals, &captured_values);

        assert_eq!(globals.get("TOKEN"), Some(Value::scalar("longervalue")).as_ref());
        assert_eq!(globals.get("BODY"), Some(Value::scalar("body")).as_ref());
    }

    #[test]
    fn populate_globals_handles_missing_token() {
        let captured_values = vec![("CHECKSUM".to_string(), "123456".to_string(), 0usize, 6usize)];

        let mut globals = Object::new();
        populate_globals_from_captures(&mut globals, &captured_values);

        assert!(!globals.contains_key("TOKEN"));
        assert_eq!(globals.get("CHECKSUM"), Some(Value::scalar("123456")).as_ref());
    }

    #[test]
    fn associated_betterleaks_component_wins_over_other_blob_values() {
        use crate::{
            blob::BlobId,
            matcher::{SerializableCapture, SerializableCaptures},
            util::intern,
        };
        use smallvec::smallvec;

        let mut syntax = aws_rule("betterleaks.primary", false).syntax().clone();
        syntax.validation = None;
        syntax.depends_on_rule = vec![Some(DependsOnRule {
            rule_id: "betterleaks.component".into(),
            verify_candidates: false,
            variable: "COMPONENT".into(),
            optional: false,
            within: Some("5L".into()),
        })];
        let mut primary = OwnedBlobMatch {
            rule: Arc::new(Rule::new(syntax)),
            blob_id: BlobId::new(b"associated-component"),
            finding_fingerprint: 1,
            matching_input_offset_span: OffsetSpan::from_range(20..27),
            captures: SerializableCaptures {
                captures: smallvec![SerializableCapture {
                    name: Some(intern("TOKEN")),
                    match_number: 1,
                    start: 20,
                    end: 27,
                    value: "primary".into(),
                }],
            },
            validation_response_body: None,
            validation_response_status: StatusCode::CONTINUE,
            validation_success: false,
            validation_outcome: ValidationOutcome::NotAttempted,
            calculated_entropy: 0.0,
            is_base64: false,
            dependent_captures: std::collections::BTreeMap::new(),
            ambiguous_dependencies: Default::default(),
            dependency_candidates: Default::default(),
        };
        primary.dependent_captures.insert("COMPONENT".into(), "associated".into());

        let matches = std::slice::from_ref(&primary);
        let (variables, missing) = collect_variables_and_dependencies(matches);
        assert_eq!(variables["COMPONENT"][0].0, "associated");
        assert!(missing.is_empty());
        assert_eq!(collect_missing_dependencies(matches, None), missing);

        primary.dependent_captures.clear();
        let matches = std::slice::from_ref(&primary);
        let (variables, missing) = collect_variables_and_dependencies(matches);
        assert!(variables.is_empty());
        assert_eq!(missing["betterleaks.primary"], ["betterleaks.component"]);
        assert_eq!(collect_missing_dependencies(matches, None), missing);

        // Without a proximity window, the public collector returns every
        // matching component in input order. Scans need only its presence.
        let mut syntax = primary.rule.syntax().clone();
        syntax.depends_on_rule[0].as_mut().unwrap().within = None;
        primary.rule = Arc::new(Rule::new(syntax));
        let mut first = primary.clone();
        first.rule = Arc::new(aws_rule("betterleaks.component", false));
        first.captures.captures[0].value = "first".into();
        let mut second = first.clone();
        second.captures.captures[0].value = "second".into();
        let matches = [primary, first, second];
        let (variables, missing) = collect_variables_and_dependencies(&matches);
        let values: Vec<_> = variables["COMPONENT"].iter().map(|(v, _)| v.as_str()).collect();
        assert_eq!(values, ["first", "second"]);
        assert!(missing.is_empty());
        assert_eq!(collect_missing_dependencies(&matches, None), missing);
    }

    #[test]
    fn betterleaks_aws_session_token_rule_is_detected_by_its_secret_dependency() {
        let rule = aws_rule("betterleaks.aws-session-token", true);

        assert!(is_aws_session_token_rule(&rule));
    }

    #[tokio::test]
    async fn shared_aws_validation_skips_canaries_before_network_access() {
        let result =
            validate_aws_credential_pair("AKIAXYZDQCEN4B6JSJQI", "not-a-real-secret-key", None)
                .await;

        assert!(!result.is_valid);
        assert_eq!(result.status, StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(result.outcome, ValidationOutcome::Skipped);
        assert_eq!(result.account_id.as_deref(), Some("534261010715"));
        assert!(result.message.starts_with("(skip list entry)"));
    }

    #[test]
    fn response_preview_handles_multibyte_characters() {
        let max_len = 2048;
        let mut body = "a".repeat(max_len);
        body.push('é');

        let body = utils::format_response_body_for_display(&body, max_len + 1, false);

        assert_eq!(body.len(), max_len);
        assert!(body.is_char_boundary(body.len()));
        assert!(body.ends_with('a'));
    }

    #[test]
    fn truncate_skipped_when_max_body_len_is_zero() {
        let original_len = 4096;
        let body = "x".repeat(original_len);

        let preview = utils::format_response_body_for_display(&body, 0, false);

        assert_eq!(preview.len(), original_len);
    }

    #[test]
    fn truncate_applies_custom_max_body_len() {
        let body = "y".repeat(5000);

        let preview = utils::format_response_body_for_display(&body, 1024, false);

        assert_eq!(preview.len(), 1024);
    }

    mod tls_mode_tests {
        use super::*;

        #[test]
        fn validation_clients_new_creates_both_clients() {
            let clients = ValidationClients::new(TlsMode::Strict, false).unwrap();
            assert_eq!(clients.global_mode, TlsMode::Strict);

            let clients_lax = ValidationClients::new(TlsMode::Lax, false).unwrap();
            assert_eq!(clients_lax.global_mode, TlsMode::Lax);

            let clients_off = ValidationClients::new(TlsMode::Off, false).unwrap();
            assert_eq!(clients_off.global_mode, TlsMode::Off);
        }

        #[test]
        fn client_for_rule_strict_mode_always_returns_strict_client() {
            let clients = ValidationClients::new(TlsMode::Strict, false).unwrap();

            // With no rule TLS mode
            let client1 = clients.client_for_rule(None);
            // With rule wanting lax
            let client2 = clients.client_for_rule(Some(kingfisher_rules::TlsMode::Lax));
            // With rule wanting strict
            let client3 = clients.client_for_rule(Some(kingfisher_rules::TlsMode::Strict));

            // In strict mode, all should return the same strict client
            assert!(std::ptr::eq(client1, client2));
            assert!(std::ptr::eq(client2, client3));
        }

        #[test]
        fn client_for_rule_off_mode_always_returns_lax_client() {
            let clients = ValidationClients::new(TlsMode::Off, false).unwrap();

            // With no rule TLS mode
            let client1 = clients.client_for_rule(None);
            // With rule wanting lax
            let client2 = clients.client_for_rule(Some(kingfisher_rules::TlsMode::Lax));
            // With rule wanting strict
            let client3 = clients.client_for_rule(Some(kingfisher_rules::TlsMode::Strict));

            // In off mode, all should return the same lax client
            assert!(std::ptr::eq(client1, client2));
            assert!(std::ptr::eq(client2, client3));
        }

        #[test]
        fn client_for_rule_lax_mode_respects_rule_preference() {
            let clients = ValidationClients::new(TlsMode::Lax, false).unwrap();

            // Get references to understand which is which
            let strict_client = clients.client_for_rule(None);
            let lax_client = clients.client_for_rule(Some(kingfisher_rules::TlsMode::Lax));

            // When rule doesn't specify, should get strict
            assert!(std::ptr::eq(clients.client_for_rule(None), strict_client));

            // When rule wants strict, should get strict
            assert!(std::ptr::eq(
                clients.client_for_rule(Some(kingfisher_rules::TlsMode::Strict)),
                strict_client
            ));

            // When rule wants lax, should get lax
            assert!(std::ptr::eq(
                clients.client_for_rule(Some(kingfisher_rules::TlsMode::Lax)),
                lax_client
            ));

            // Strict and lax clients should be different
            assert!(!std::ptr::eq(strict_client, lax_client));
        }

        #[test]
        fn should_use_lax_off_mode_always_returns_true() {
            let clients = ValidationClients::new(TlsMode::Off, false).unwrap();

            assert!(clients.should_use_lax(None));
            assert!(clients.should_use_lax(Some(kingfisher_rules::TlsMode::Strict)));
            assert!(clients.should_use_lax(Some(kingfisher_rules::TlsMode::Lax)));
        }

        #[test]
        fn builtin_database_validators_opt_into_lax_tls() {
            // End-to-end: the capability overlay must actually reach the
            // runtime client/validator selection for the built-in rules that
            // legitimately talk to private-CA endpoints.
            let rules = kingfisher_rules::get_builtin_rules(None).unwrap();

            for id in ["betterleaks.mongodb-connection-string", "betterleaks.jwt"] {
                let tls_mode = rules.rules.get(id).unwrap().tls_mode;
                assert_eq!(tls_mode, Some(kingfisher_rules::TlsMode::Lax), "{id}");

                // Opt-in on both sides: the operator must also ask for it.
                assert!(
                    !ValidationClients::new(TlsMode::Strict, false)
                        .unwrap()
                        .should_use_lax(tls_mode),
                    "{id} must stay strict under the default --tls-mode strict"
                );
                assert!(
                    ValidationClients::new(TlsMode::Lax, false).unwrap().should_use_lax(tls_mode),
                    "{id} must go lax under --tls-mode lax"
                );
            }

            // A rule that does not declare lax stays strict even under --tls-mode lax.
            let private_key = rules.rules.get("betterleaks.private-key").unwrap();
            assert_eq!(private_key.tls_mode, None);
            assert!(
                !ValidationClients::new(TlsMode::Lax, false)
                    .unwrap()
                    .should_use_lax(private_key.tls_mode)
            );
        }

        #[test]
        fn should_use_lax_strict_mode_always_returns_false() {
            let clients = ValidationClients::new(TlsMode::Strict, false).unwrap();

            assert!(!clients.should_use_lax(None));
            assert!(!clients.should_use_lax(Some(kingfisher_rules::TlsMode::Strict)));
            assert!(!clients.should_use_lax(Some(kingfisher_rules::TlsMode::Lax)));
        }

        #[test]
        fn should_use_lax_lax_mode_respects_rule_preference() {
            let clients = ValidationClients::new(TlsMode::Lax, false).unwrap();

            // Only true when rule explicitly opts in
            assert!(!clients.should_use_lax(None));
            assert!(!clients.should_use_lax(Some(kingfisher_rules::TlsMode::Strict)));
            assert!(clients.should_use_lax(Some(kingfisher_rules::TlsMode::Lax)));
        }

        #[test]
        fn validation_clients_initializes_secondary_slots_lazily() {
            let clients = ValidationClients::new(TlsMode::Strict, false).unwrap();
            // Primary strict client is eagerly built; other 7 slots stay uninitialized.
            assert!(clients.pool.strict.get().is_some());
            assert!(clients.pool.strict_internal.get().is_none());
            assert!(clients.pool.lax.get().is_none());
            assert!(clients.pool.lax_internal.get().is_none());
            assert!(clients.pool.credential_uri.get().is_none());
            assert!(clients.pool.credential_uri_internal.get().is_none());
            assert!(clients.pool.credential_uri_lax.get().is_none());
            assert!(clients.pool.credential_uri_lax_internal.get().is_none());

            // Accessing credential_uri initializes only that slot.
            let _ = clients.credential_uri_client(None);
            assert!(clients.pool.credential_uri.get().is_some());
            assert!(clients.pool.lax.get().is_none());

            // Each scan run attaches its own HostScheduler without mutating base clients.
            assert!(clients.host_scheduler.is_none());
            let run1 = clients.for_scan_run();
            let run2 = clients.for_scan_run();
            assert!(run1.host_scheduler.is_some());
            assert!(run2.host_scheduler.is_some());
            assert!(!Arc::ptr_eq(
                run1.host_scheduler.as_ref().unwrap(),
                run2.host_scheduler.as_ref().unwrap()
            ));
        }

        #[test]
        fn in_flight_owner_guard_preserves_newer_entry_and_clear_wakes_waiters() {
            let _cache_lock = VALIDATION_CACHE_TEST_LOCK.write();
            let fp = *blake3::hash(b"in-flight-identity-isolation-test").as_bytes();
            let old_state = Arc::new(InFlightValidation::new());
            let new_state = Arc::new(InFlightValidation::new());

            let mut old_guard = InFlightOwnerGuard::new(fp);
            IN_FLIGHT
                .get_or_init(|| RwLock::new(FxHashMap::default()))
                .write()
                .insert(fp, Arc::clone(&old_state));
            old_guard.claim(Arc::clone(&old_state));

            // Simulate a scan-boundary cache clear while a waiter is listening on old_state.
            let old_state_for_waiter = Arc::clone(&old_state);
            let waiter = std::thread::spawn(move || {
                old_state_for_waiter.wait_until(Some(Instant::now() + Duration::from_secs(1)))
            });
            clear_validation_caches();
            assert!(old_state.completed.load(Ordering::Acquire));
            assert!(
                waiter.join().unwrap(),
                "clear_validation_caches must wake waiters on removed IN_FLIGHT entries"
            );

            // A newer scan inserts its own entry for the same fingerprint; dropping
            // the stale owner guard must NOT remove the newer entry.
            IN_FLIGHT
                .get_or_init(|| RwLock::new(FxHashMap::default()))
                .write()
                .insert(fp, Arc::clone(&new_state));
            drop(old_guard);
            let current = IN_FLIGHT
                .get()
                .unwrap()
                .read()
                .get(&fp)
                .cloned()
                .expect("dropping stale guard must not remove newer scan's IN_FLIGHT entry");
            assert!(Arc::ptr_eq(&current, &new_state));
            clear_in_flight_validation(fp, &new_state);
        }
    }
}

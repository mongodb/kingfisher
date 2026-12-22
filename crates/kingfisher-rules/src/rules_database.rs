use std::{
    collections::BTreeMap,
    env, fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail};
use kingfisher_vectorscan::{BlockDatabase, Error as VectorscanError, Flag, Pattern, Scan};
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, debug_span, error, warn};
use xxhash_rust::xxh3::xxh3_128;

use crate::{
    betterleaks_filter::{
        BetterleaksFilterContext, BetterleaksFilterEngine, BetterleaksFilterFragment,
        BetterleaksFilterLineCache, BetterleaksFilterOutcome, BetterleaksFilterPrefix,
        evaluate_filter_with_engine, evaluate_filter_with_engine_and_fragment,
        evaluate_filter_with_engine_and_line_cache,
        evaluate_path_independent_with_engine_and_fragment, expr_uses_fragment_raw,
    },
    native_pattern_variants::{
        ProactiveNativePattern, chunked_prefilter_pattern, proactive_native_pattern, split_pattern,
        widen_nested_repetitions,
    },
    rule::{BetterleaksExpr, RULE_COMMENTS_PATTERN, Rule},
    rules::Rules,
    scanner_pool::ScannerPool,
};

#[cfg(windows)]
#[path = "rule_cache_security_windows.rs"]
mod cache_security_windows;

#[cfg(target_os = "macos")]
#[path = "rule_cache_security_macos.rs"]
mod cache_security_macos;

#[cfg(test)]
#[path = "rules_database_path_only_tests.rs"]
mod path_only_tests;

/// Compiled detection rules, source-path prefilters, and finding-filter helpers.
struct DependencyMetadata {
    deferred_hidden_helpers: Vec<bool>,
    transitive_hidden_dependencies: Vec<Vec<usize>>,
    required_windowed_dependencies: Vec<Vec<Vec<usize>>>,
}

///
/// Outcome of verifying a bounded-confirmation match against untruncated right-hand context.
#[cfg(feature = "__scanner-internals")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedRightContext {
    /// Original truncated-window captures remain valid with full-buffer lookaround context.
    Valid,
    /// Match span holds in the full buffer, but full-buffer assertions selected different
    /// capture groups; caller must recapture at `match_start` against the untruncated buffer.
    Recapture,
    /// Match relied on artificial EOF at the confirmation window end and is invalid in full context.
    Rejected,
}

/// Reuse one database across scans and threads. Compile a loaded [`Rules`]
/// collection with [`Self::from_rule_collection`] to retain its source prefilter.
pub struct RulesDatabase {
    // pub(crate) rules: Vec<Rule,>,
    pub(crate) rules: Vec<Arc<Rule>>,
    pub(crate) anchored_regexes: Vec<Regex>,
    endpoint_regexes: Vec<OnceLock<Option<Regex>>>,
    #[cfg(feature = "__scanner-internals")]
    replay_regexes: Vec<OnceLock<Option<crate::replay_regex::ReplayRegex>>>,
    #[cfg(feature = "__scanner-internals")]
    right_context_regexes: Vec<OnceLock<Option<regex_automata::meta::Regex>>>,
    #[cfg(feature = "__scanner-internals")]
    confirmation_maximum_lengths: Vec<OnceLock<ConfirmationLengths>>,
    pub(crate) self_identifying_flags: Vec<bool>,
    pub(crate) vsdb: BlockDatabase,
    vectorscan_prefilter_flags: Vec<bool>,
    vectorscan_exact_superset_flags: Vec<bool>,
    #[cfg(test)]
    vectorscan_approximate_prefilter_flags: Vec<bool>,
    chunked_prefilter_scanners: OnceLock<Option<Arc<ScannerPool>>>,
    path_only_rule_indices: Vec<usize>,
    deferred_hidden_helpers: Vec<bool>,
    transitive_hidden_dependencies: Vec<Vec<usize>>,
    /// For each rule, its required windowed (`!optional && within.is_some()`) dependency groups
    /// that can be satisfied only by non-path-only rules. Each inner `Vec<usize>` lists all
    /// rule indices whose exact `rule.id()` satisfies that dependency; an empty inner `Vec`
    /// means the required dependency is not loaded and can never be satisfied.
    required_windowed_dependencies: Vec<Vec<Vec<usize>>>,
    betterleaks_filter_uses_fragment_raw: Vec<bool>,
    betterleaks_rule_flags: Vec<bool>,
    has_non_betterleaks_rules: bool,
    betterleaks_prefilter: Option<BetterleaksPathPrefilter>,
    betterleaks_filter_engine: BetterleaksFilterEngine,
    cache_status: RuleCacheStatus,
}

/// Whether this database was successfully loaded from or persisted to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleCacheStatus {
    /// Caching was not requested, was unavailable/unsafe, or its write failed.
    Bypassed,
    /// A valid cache entry supplied the compiled database.
    Loaded,
    /// Compilation succeeded and the resulting entry was persisted successfully.
    Stored,
}

/// The Betterleaks source-path prefilter compiled once into its own Vectorscan database.
///
/// Scanners retain one Vectorscan scratch arena per worker thread. This keeps the prefilter ahead
/// of the main content database without recompiling its regex list for every source path.
struct BetterleaksPathPrefilter {
    expression: BetterleaksExpr,
    scanners: Option<ScannerPool>,
    filter_engine: Option<BetterleaksFilterEngine>,
}

impl BetterleaksPathPrefilter {
    fn compile(expression: BetterleaksExpr) -> Result<Self> {
        let Ok(patterns) = extract_path_prefilter_patterns(&expression) else {
            let filter_engine = BetterleaksFilterEngine::compile(std::iter::once(&expression))?;
            return Ok(Self { expression, scanners: None, filter_engine: Some(filter_engine) });
        };
        let patterns = patterns
            .into_iter()
            .enumerate()
            .map(|(id, pattern)| {
                Ok(Pattern::new(pattern.into_bytes(), Flag::default(), Some(id.try_into()?)))
            })
            .collect::<Result<Vec<_>>>()?;
        if patterns.is_empty() {
            return Ok(Self {
                expression,
                scanners: None,
                filter_engine: Some(BetterleaksFilterEngine::compile(std::iter::empty())?),
            });
        }
        let database = Arc::new(
            BlockDatabase::new(patterns)
                .context("compile the Betterleaks path prefilter with Vectorscan")?,
        );
        Ok(Self { expression, scanners: Some(ScannerPool::new(database)), filter_engine: None })
    }

    #[inline]
    fn is_match(&self, path: &str) -> Result<bool> {
        self.is_match_with_attributes(path, None)
    }

    fn is_match_with_attributes(
        &self,
        path: &str,
        attributes: Option<&BTreeMap<String, String>>,
    ) -> Result<bool> {
        let Some(scanners) = self.scanners.as_ref() else {
            return crate::betterleaks_filter::evaluate_prefilter_with_attributes(
                &self.expression,
                path,
                attributes,
                self.filter_engine.as_ref().expect("fallback prefilter engine"),
            );
        };
        let mut matched = false;
        scanners.try_with(|scanner| {
            scanner.scan(path.as_bytes(), |_id, _from, _to, _flags| {
                matched = true;
                Scan::Terminate
            })
        })??;
        Ok(matched)
    }
}

fn extract_path_prefilter_patterns(expression: &BetterleaksExpr) -> Result<Vec<String>> {
    let expression = match expression {
        BetterleaksExpr::Chain { node } | BetterleaksExpr::Predicate { node } => node.as_ref(),
        expression => expression,
    };
    let BetterleaksExpr::Call { callee, arguments } = expression else {
        bail!("Betterleaks path prefilter must be a matchesAny call");
    };
    let name = betterleaks_expression_name(callee)
        .ok_or_else(|| anyhow!("Betterleaks path prefilter uses a dynamic function call"))?;
    if !matches!(name.as_str(), "matchesAny" | "filter.matchesAny") {
        bail!("unsupported Betterleaks path prefilter function {name:?}");
    }
    let [input, patterns] = arguments.as_slice() else {
        bail!("Betterleaks path prefilter matchesAny call must have two arguments");
    };
    if betterleaks_expression_name(input).as_deref() != Some("attributes.path") {
        bail!("Betterleaks path prefilter must match attributes.path");
    }
    let BetterleaksExpr::Array { nodes } = patterns else {
        bail!("Betterleaks path prefilter patterns must be a literal array");
    };
    nodes
        .iter()
        .map(|node| match node {
            BetterleaksExpr::String { value } => Ok(value.clone()),
            _ => bail!("Betterleaks path prefilter patterns must be string literals"),
        })
        .collect()
}

fn betterleaks_expression_name(expression: &BetterleaksExpr) -> Option<String> {
    match expression {
        BetterleaksExpr::Identifier { value } => Some(value.clone()),
        BetterleaksExpr::Member { node, property, .. } => {
            let parent = betterleaks_expression_name(node)?;
            let BetterleaksExpr::String { value } = property.as_ref() else {
                return None;
            };
            Some(format!("{parent}.{value}"))
        }
        BetterleaksExpr::Chain { node } => betterleaks_expression_name(node),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct RuleCacheConfig {
    cache_dir: PathBuf,
}

impl RuleCacheConfig {
    /// Select a trusted cache directory. Unsafe locations are ignored during construction.
    ///
    /// Entries contain native Vectorscan bytecode. The directory and its ancestors must
    /// prevent modification by other users. An empty path disables caching.
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self { cache_dir: cache_dir.into() }
    }

    /// Use the explicit directory, `KF_RULE_CACHE_DIR`, or a per-user OS cache directory.
    ///
    /// When no user cache directory can be resolved, caching is disabled instead of
    /// falling back to a shared temporary directory.
    pub fn from_dir_or_env(cache_dir: Option<PathBuf>) -> Self {
        Self::new(cache_dir.or_else(default_rule_cache_dir).unwrap_or_default())
    }

    /// The configured path, or an empty path when no per-user directory is available.
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Whether a cache location was configured. Trust and availability are checked on use.
    pub fn is_enabled(&self) -> bool {
        !self.cache_dir.as_os_str().is_empty()
    }
}

const CACHE_MAGIC: &[u8] = b"KFRULEDB";
// Version 12 prefers endpoint-preserving `ExactSuperset` single-line simplification
// (keeping `Flag::default()` and bounded confirmation) and falls back to `ReplayGate`
// compaction/widening only for rules still over budget. Older entries must not bypass
// the updated native compiler policy.
const CACHE_FORMAT_VERSION: u32 = 12;
const MAX_CACHE_HEADER_BYTES: usize = 1024 * 1024;
const MAX_CACHE_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_RULE_CACHE_MAX_ENTRIES: usize = 10;
pub const DEFAULT_RULE_CACHE_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CacheHeader {
    format_version: u32,
    cache_key: String,
    rule_count: usize,
    vectorscan_version: String,
    target: String,
    database_kind: String,
    /// Corruption check before passing bytes to the native deserializer; not authentication.
    /// Legacy headers remain readable for pruning; they are never loaded without a digest.
    #[serde(default)]
    database_sha256: String,
    #[serde(default)]
    prefilter_rule_indices: Vec<usize>,
    #[serde(default)]
    exact_superset_rule_indices: Option<Vec<usize>>,
}

#[derive(Debug, Clone)]
pub struct RuleCachePruneConfig {
    pub max_entries: usize,
    /// Minimum age for pruning. Recognized temporary files have no entry floor
    /// and use at least a one-day grace period to protect concurrent writers.
    pub max_age: Duration,
    pub protected_cache_key: Option<String>,
    pub dry_run: bool,
}

impl Default for RuleCachePruneConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_RULE_CACHE_MAX_ENTRIES,
            max_age: DEFAULT_RULE_CACHE_MAX_AGE,
            protected_cache_key: None,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleCachePruneSummary {
    pub scanned_entries: usize,
    pub valid_entries: usize,
    pub invalid_entries: usize,
    pub candidate_entries: usize,
    pub candidate_bytes: u64,
    pub removed_entries: usize,
    pub removed_bytes: u64,
    pub protected_entries: usize,
    pub removal_errors: usize,
}

pub fn format_regex_pattern(pattern: &str) -> String {
    // Remove comments and whitespace while preserving the regex pattern
    let no_comment_pattern = RULE_COMMENTS_PATTERN.replace_all(pattern, "");
    // flattens multi-line regex into a single line
    no_comment_pattern
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .collect::<Vec<&str>>()
        .join("")
}

pub fn compute_rule_cache_key(rules: &[Rule]) -> String {
    compute_cache_key_from_rules(rules.iter())
}

/// Keep native refinement bounded even for unusually large custom expressions.
const MAX_NATIVE_PATTERN_VARIANTS: usize = 32;

#[derive(Clone)]
enum NativeRulePatterns {
    Exact,
    /// Endpoint-preserving superset (`L(original) ⊆ L(pattern)` with identical end offsets).
    /// Compiled with `Flag::default()` and `uses_vectorscan_prefilter = false` so bounded
    /// confirmation runs at exact endpoints without whole-buffer replay or chunked prefilters.
    ExactSuperset(String),
    /// Selective necessary gates; their first hit requests the original whole-buffer replay.
    ReplayGate(Vec<String>),
    ApproximateGate,
}

struct CompiledVectorscanDatabase {
    database: BlockDatabase,
    prefilter_flags: Vec<bool>,
    exact_superset_flags: Vec<bool>,
    #[cfg(test)]
    approximate_flags: Vec<bool>,
}

/// Compile every rule cleanly in a single pass when possible. Before invoking Vectorscan,
/// proactively simplify expensive single-line interior repetitions into endpoint-preserving
/// supersets (`ExactSuperset`) or, when multi-line bounded repetitions still exceed the
/// proactive budget, into selective necessary `ReplayGate` patterns. If an expression still
/// overflows Vectorscan's pattern size limit, widen nested repetitions or distribute
/// non-repeated alternatives into a bounded union with the same rule ID. Selective gates
/// retain one original whole-buffer Rust replay, including its captures, rejection filters,
/// and match order. Unsupported or still-oversized expressions retain the approximate
/// PREFILTER fallback. Confidence is reporting metadata and never selects a matching engine.
fn compile_vectorscan_database(rules: &[Arc<Rule>]) -> Result<CompiledVectorscanDatabase> {
    compile_vectorscan_database_detailed(rules, BlockDatabase::new)
}

#[cfg(test)]
fn compile_vectorscan_database_with(
    rules: &[Arc<Rule>],
    compile: impl FnMut(Vec<Pattern>) -> std::result::Result<BlockDatabase, VectorscanError>,
) -> Result<(BlockDatabase, Vec<bool>)> {
    let compiled = compile_vectorscan_database_detailed(rules, compile)?;
    Ok((compiled.database, compiled.prefilter_flags))
}

fn compile_vectorscan_database_detailed(
    rules: &[Arc<Rule>],
    mut compile: impl FnMut(Vec<Pattern>) -> std::result::Result<BlockDatabase, VectorscanError>,
) -> Result<CompiledVectorscanDatabase> {
    let mut modes = Vec::with_capacity(rules.len());
    let mut proactive = vec![false; rules.len()];
    for (id, rule) in rules.iter().enumerate() {
        if !rule.syntax().betterleaks_path_only
            && let Some(pattern) = proactive_native_pattern(&rule.syntax().pattern)
        {
            modes.push(match pattern {
                ProactiveNativePattern::ExactSuperset(simplified) => {
                    NativeRulePatterns::ExactSuperset(simplified)
                }
                ProactiveNativePattern::ReplayGate(gate) => {
                    NativeRulePatterns::ReplayGate(vec![gate])
                }
            });
            proactive[id] = true;
        } else {
            modes.push(NativeRulePatterns::Exact);
        }
    }

    loop {
        let mut patterns = Vec::new();
        // Native errors identify expression positions, not the potentially shared rule IDs.
        let mut expression_rules = Vec::new();
        for (id, rule) in rules.iter().enumerate() {
            let mode = &modes[id];
            let path_only = rule.syntax().betterleaks_path_only;
            let flags = if path_only || matches!(mode, NativeRulePatterns::ReplayGate(_)) {
                Flag::SINGLEMATCH
            } else if matches!(mode, NativeRulePatterns::ApproximateGate) {
                Flag::PREFILTER | Flag::SINGLEMATCH
            } else {
                Flag::default()
            };
            let variants = match mode {
                NativeRulePatterns::ExactSuperset(simplified) => std::slice::from_ref(simplified),
                NativeRulePatterns::ReplayGate(variants) => variants.as_slice(),
                NativeRulePatterns::Exact | NativeRulePatterns::ApproximateGate => {
                    std::slice::from_ref(&rule.syntax().pattern)
                }
            };
            for (variant, pattern) in variants.iter().enumerate() {
                patterns.push(Pattern::new(
                    // Metadata-only rules keep stable IDs without a callback at every byte.
                    if path_only { br"\x00".to_vec() } else { pattern.as_bytes().to_vec() },
                    flags,
                    Some(id.try_into().expect("rule count fits in u32")),
                ));
                expression_rules.push((id, variant));
            }
        }

        match compile(patterns) {
            Ok(database) => {
                let prefilter_flags = modes
                    .iter()
                    .map(|mode| {
                        !matches!(
                            mode,
                            NativeRulePatterns::Exact | NativeRulePatterns::ExactSuperset(_)
                        )
                    })
                    .collect();
                let exact_superset_flags = modes
                    .iter()
                    .map(|mode| matches!(mode, NativeRulePatterns::ExactSuperset(_)))
                    .collect();
                #[cfg(test)]
                let approximate_flags = modes
                    .iter()
                    .map(|mode| matches!(mode, NativeRulePatterns::ApproximateGate))
                    .collect();
                return Ok(CompiledVectorscanDatabase {
                    database,
                    prefilter_flags,
                    exact_superset_flags,
                    #[cfg(test)]
                    approximate_flags,
                });
            }
            Err(VectorscanError::HyperscanCompile(message, expression)) if expression >= 0 => {
                let Some(&(index, variant)) = expression_rules.get(expression as usize) else {
                    bail!(
                        "Vectorscan reported an out-of-range failing expression {expression}: \
                         {message}"
                    );
                };
                let rule = &rules[index];
                if proactive[index] && !message.contains("Pattern is too large") {
                    debug!(
                        rule_id = rule.id(),
                        %message,
                        "Proactive native pattern failed Vectorscan compilation; retrying exact pattern"
                    );
                    proactive[index] = false;
                    modes[index] = NativeRulePatterns::Exact;
                    continue;
                }
                proactive[index] = false;
                let mut variants = match &modes[index] {
                    NativeRulePatterns::Exact => vec![rule.syntax().pattern.clone()],
                    NativeRulePatterns::ExactSuperset(simplified) => vec![simplified.clone()],
                    NativeRulePatterns::ReplayGate(variants) => variants.clone(),
                    NativeRulePatterns::ApproximateGate => {
                        bail!(
                            "Vectorscan could not compile rule {} even in candidate-prefilter mode: \
                             {message}",
                            rule.id()
                        );
                    }
                };
                let available = MAX_NATIVE_PATTERN_VARIANTS - variants.len() + 1;
                if message.contains("Pattern is too large")
                    && let Some(replacements) = widen_nested_repetitions(&variants[variant])
                        .map(|gate| vec![gate])
                        .or_else(|| split_pattern(&variants[variant], available))
                {
                    variants.splice(variant..=variant, replacements);
                    debug!(
                        rule_id = rule.id(),
                        native_pattern_count = variants.len(),
                        %message,
                        "Retrying oversized Vectorscan expression as selective native gates"
                    );
                    modes[index] = NativeRulePatterns::ReplayGate(variants);
                } else {
                    debug!(
                        rule_id = rule.id(),
                        %message,
                        "Exact native refinement unavailable; using approximate candidate gate"
                    );
                    modes[index] = NativeRulePatterns::ApproximateGate;
                }
            }
            Err(error) => return Err(error).context("compile rules with Vectorscan"),
        }
    }
}

pub fn prune_rule_cache(
    cache: &RuleCacheConfig,
    config: &RuleCachePruneConfig,
) -> RuleCachePruneSummary {
    match prune_rule_cache_at(cache, config, SystemTime::now()) {
        Ok(summary) => summary,
        Err(err) => {
            debug!(
                cache_dir = %cache.cache_dir.display(),
                %err,
                "Failed to inspect Vectorscan rule cache for pruning"
            );
            RuleCachePruneSummary::default()
        }
    }
}

impl RulesDatabase {
    pub fn get_regex_by_rule_id(&self, rule_id: &str) -> Option<&Regex> {
        self.rules
            .iter()
            .position(|r| r.syntax().id == rule_id)
            .and_then(|index| self.anchored_regexes.get(index))
    }

    pub fn get_rule_by_finding_fingerprint(&self, finding_fingerprint: &str) -> Option<Arc<Rule>> {
        self.rules.iter().find(|r| r.finding_sha1_fingerprint() == finding_fingerprint).cloned()
    }

    pub fn get_rule_by_text_id(&self, text_id: &str) -> Option<Arc<Rule>> {
        self.rules.iter().find(|r| r.id() == text_id).cloned()
    }

    pub fn get_rule_by_name(&self, name: &str) -> Option<Arc<Rule>> {
        self.rules.iter().find(|r| r.name() == name).cloned()
    }

    /// Compile explicit rules without a database-level source prefilter.
    ///
    /// # Errors
    ///
    /// Returns an error if rule regexes, source-path prefilters, or finding-filter
    /// expressions cannot be compiled, or the native database cannot be allocated.
    pub fn from_rules(rules: Vec<Rule>) -> Result<Self> {
        Self::from_rules_with_betterleaks_prefilter(rules, None)
    }

    /// Compile a loaded rule collection while preserving its database-level metadata.
    ///
    /// # Errors
    ///
    /// Returns rule compilation or native allocation errors, as documented by
    /// [`Self::from_rules`].
    pub fn from_rule_collection(rules: Rules) -> Result<Self> {
        let Rules { rules, betterleaks_prefilter } = rules;
        Self::from_rules_with_betterleaks_prefilter(
            rules.into_values().map(Rule::new).collect(),
            betterleaks_prefilter,
        )
    }

    /// Compile explicit rules with an optional imported source-path prefilter.
    ///
    /// # Errors
    ///
    /// Returns an error if rule regexes, source-path prefilters, or finding-filter
    /// expressions cannot be compiled, or the native database cannot be allocated.
    pub fn from_rules_with_betterleaks_prefilter(
        rules: Vec<Rule>,
        betterleaks_prefilter: Option<BetterleaksExpr>,
    ) -> Result<Self> {
        for rule in &rules {
            rule.syntax().check_http_fallbacks()?;
        }
        let rules: Vec<Arc<Rule>> = rules.into_iter().map(Arc::new).collect();
        let betterleaks_prefilter =
            betterleaks_prefilter.map(BetterleaksPathPrefilter::compile).transpose()?;
        let betterleaks_filter_engine = BetterleaksFilterEngine::compile_for_rules(&rules)?;
        Self::from_arc_rules(rules, betterleaks_prefilter, betterleaks_filter_engine)
    }

    /// Compile explicit rules using a reusable native-database cache.
    ///
    /// # Errors
    ///
    /// Returns an error if rule regexes, source-path prefilters, or finding-filter
    /// expressions cannot be compiled, or the native database cannot be allocated.
    pub fn from_rules_with_cache(rules: Vec<Rule>, cache: &RuleCacheConfig) -> Result<Self> {
        Self::from_rules_with_cache_and_betterleaks_prefilter(rules, cache, None)
    }

    /// Compile and cache a loaded rule collection while preserving database-level metadata.
    ///
    /// Reuse entries from the same native engine build, architecture, pointer width, and
    /// endianness. The exact binding/native crate versions and full engine build version
    /// are keyed; native deserialization additionally checks CPU compatibility. Unsafe,
    /// unavailable, corrupt, or incompatible caches fall back to compilation; writes are
    /// best effort. Only the main content database is persisted, not confirmation regexes
    /// or collection-level path/finding filters. See [`RuleCacheConfig`] for directory trust.
    ///
    /// # Errors
    ///
    /// Returns rule compilation or native allocation errors, as documented by
    /// [`Self::from_rules`].
    pub fn from_rule_collection_with_cache(rules: Rules, cache: &RuleCacheConfig) -> Result<Self> {
        let Rules { rules, betterleaks_prefilter } = rules;
        Self::from_rules_with_cache_and_betterleaks_prefilter(
            rules.into_values().map(Rule::new).collect(),
            cache,
            betterleaks_prefilter,
        )
    }

    /// Compile explicit rules with a cache and an optional source-path prefilter.
    ///
    /// # Errors
    ///
    /// Returns an error if rule regexes, source-path prefilters, or finding-filter
    /// expressions cannot be compiled, or the native database cannot be allocated.
    pub fn from_rules_with_cache_and_betterleaks_prefilter(
        rules: Vec<Rule>,
        cache: &RuleCacheConfig,
        betterleaks_prefilter: Option<BetterleaksExpr>,
    ) -> Result<Self> {
        for rule in &rules {
            rule.syntax().check_http_fallbacks()?;
        }
        let rules: Vec<Arc<Rule>> = rules.into_iter().map(Arc::new).collect();
        let betterleaks_prefilter =
            betterleaks_prefilter.map(BetterleaksPathPrefilter::compile).transpose()?;
        let betterleaks_filter_engine = BetterleaksFilterEngine::compile_for_rules(&rules)?;
        Self::from_arc_rules_with_cache(
            rules,
            cache,
            betterleaks_prefilter,
            betterleaks_filter_engine,
        )
    }

    fn from_arc_rules(
        rules: Vec<Arc<Rule>>,
        betterleaks_prefilter: Option<BetterleaksPathPrefilter>,
        betterleaks_filter_engine: BetterleaksFilterEngine,
    ) -> Result<Self> {
        let _span = debug_span!("RulesDatabase::from_rules").entered();
        if rules.is_empty() {
            bail!("No rules to compile");
        }
        let t1 = Instant::now();
        let compiled = compile_vectorscan_database(&rules)?;
        let vsdb = compiled.database;
        let vectorscan_prefilter_flags = compiled.prefilter_flags;
        let vectorscan_exact_superset_flags = compiled.exact_superset_flags;
        #[cfg(test)]
        let vectorscan_approximate_prefilter_flags = compiled.approximate_flags;
        let d1 = t1.elapsed().as_secs_f64();
        let (anchored_regexes, d2) = Self::compile_regexes(&rules)?;
        let self_identifying_flags = Self::build_self_identifying_flags(&rules);
        let betterleaks_rule_flags = Self::build_betterleaks_rule_flags(&rules);
        let has_non_betterleaks_rules = betterleaks_rule_flags.contains(&false);
        let path_only_rule_indices = Self::collect_path_only_rule_indices(&rules);
        let DependencyMetadata {
            deferred_hidden_helpers,
            transitive_hidden_dependencies,
            required_windowed_dependencies,
        } = Self::build_dependency_metadata(&rules);
        let betterleaks_filter_uses_fragment_raw =
            Self::build_betterleaks_filter_uses_fragment_raw(&rules);
        debug!("Compiled {} rules: vectorscan {}s; regex {}s", rules.len(), d1, d2);
        Ok(RulesDatabase {
            endpoint_regexes: (0..rules.len()).map(|_| OnceLock::new()).collect(),
            #[cfg(feature = "__scanner-internals")]
            replay_regexes: (0..rules.len()).map(|_| OnceLock::new()).collect(),
            #[cfg(feature = "__scanner-internals")]
            right_context_regexes: (0..rules.len()).map(|_| OnceLock::new()).collect(),
            #[cfg(feature = "__scanner-internals")]
            confirmation_maximum_lengths: (0..rules.len()).map(|_| OnceLock::new()).collect(),
            rules,
            vsdb,
            anchored_regexes,
            self_identifying_flags,
            vectorscan_prefilter_flags,
            vectorscan_exact_superset_flags,
            #[cfg(test)]
            vectorscan_approximate_prefilter_flags,
            chunked_prefilter_scanners: OnceLock::new(),
            path_only_rule_indices,
            deferred_hidden_helpers,
            transitive_hidden_dependencies,
            required_windowed_dependencies,
            betterleaks_filter_uses_fragment_raw,
            betterleaks_rule_flags,
            has_non_betterleaks_rules,
            betterleaks_prefilter,
            betterleaks_filter_engine,
            cache_status: RuleCacheStatus::Bypassed,
        })
    }

    fn from_arc_rules_with_cache(
        rules: Vec<Arc<Rule>>,
        cache: &RuleCacheConfig,
        betterleaks_prefilter: Option<BetterleaksPathPrefilter>,
        betterleaks_filter_engine: BetterleaksFilterEngine,
    ) -> Result<Self> {
        let _span = debug_span!("RulesDatabase::from_rules_with_cache").entered();
        if rules.is_empty() {
            bail!("No rules to compile");
        }

        if !cache.is_enabled() {
            debug!("No per-user rule cache directory available; compiling without disk caching");
            return Self::from_arc_rules(rules, betterleaks_prefilter, betterleaks_filter_engine);
        }
        if let Err(err) = prepare_rule_cache_dir(&cache.cache_dir) {
            warn!(cache_dir = %cache.cache_dir.display(), %err, "Ignoring unsafe or unavailable rule cache directory");
            return Self::from_arc_rules(rules, betterleaks_prefilter, betterleaks_filter_engine);
        }

        let cache_key = compute_cache_key(&rules);
        let cache_path = cache.cache_dir.join(format!("{cache_key}.vscdb"));
        let mut header = CacheHeader {
            format_version: CACHE_FORMAT_VERSION,
            cache_key,
            rule_count: rules.len(),
            vectorscan_version: cache_vectorscan_version(),
            target: cache_target(),
            database_kind: "block".to_string(),
            database_sha256: String::new(),
            prefilter_rule_indices: Vec::new(),
            exact_superset_rule_indices: None,
        };

        debug!(
            cache_dir = %cache.cache_dir.display(),
            cache_path = %cache_path.display(),
            rule_count = rules.len(),
            cache_key = %header.cache_key,
            "Using Vectorscan rule cache"
        );
        let t1 = Instant::now();
        if let Some((vsdb, cached_header)) = load_cached_vectorscan_db(&cache_path, &header) {
            let d1 = t1.elapsed().as_secs_f64();
            let (anchored_regexes, d2) = Self::compile_regexes(&rules)?;
            let self_identifying_flags = Self::build_self_identifying_flags(&rules);
            let betterleaks_rule_flags = Self::build_betterleaks_rule_flags(&rules);
            let has_non_betterleaks_rules = betterleaks_rule_flags.contains(&false);
            let path_only_rule_indices = Self::collect_path_only_rule_indices(&rules);
            let DependencyMetadata {
                deferred_hidden_helpers,
                transitive_hidden_dependencies,
                required_windowed_dependencies,
            } = Self::build_dependency_metadata(&rules);
            let betterleaks_filter_uses_fragment_raw =
                Self::build_betterleaks_filter_uses_fragment_raw(&rules);
            let rule_count = rules.len();
            let mut vectorscan_prefilter_flags = vec![false; rule_count];
            for index in cached_header.prefilter_rule_indices {
                let flag = vectorscan_prefilter_flags
                    .get_mut(index)
                    .expect("cache loader checked the prefilter rule index");
                *flag = true;
            }
            let mut vectorscan_exact_superset_flags = vec![false; rule_count];
            for index in cached_header
                .exact_superset_rule_indices
                .expect("cache loader checked exact-superset metadata")
            {
                let flag = vectorscan_exact_superset_flags
                    .get_mut(index)
                    .expect("cache loader checked the exact-superset rule index");
                *flag = true;
            }
            debug!(
                "Loaded {} rules from Vectorscan cache: cache {}s; regex {}s",
                rule_count, d1, d2
            );
            return Ok(RulesDatabase {
                endpoint_regexes: (0..rule_count).map(|_| OnceLock::new()).collect(),
                #[cfg(feature = "__scanner-internals")]
                replay_regexes: (0..rule_count).map(|_| OnceLock::new()).collect(),
                #[cfg(feature = "__scanner-internals")]
                right_context_regexes: (0..rule_count).map(|_| OnceLock::new()).collect(),
                #[cfg(feature = "__scanner-internals")]
                confirmation_maximum_lengths: (0..rule_count).map(|_| OnceLock::new()).collect(),
                rules,
                vsdb,
                anchored_regexes,
                self_identifying_flags,
                vectorscan_prefilter_flags,
                vectorscan_exact_superset_flags,
                #[cfg(test)]
                vectorscan_approximate_prefilter_flags: vec![false; rule_count],
                chunked_prefilter_scanners: OnceLock::new(),
                path_only_rule_indices,
                deferred_hidden_helpers,
                transitive_hidden_dependencies,
                required_windowed_dependencies,
                betterleaks_filter_uses_fragment_raw,
                betterleaks_rule_flags,
                has_non_betterleaks_rules,
                betterleaks_prefilter,
                betterleaks_filter_engine,
                cache_status: RuleCacheStatus::Loaded,
            });
        }

        let mut db = Self::from_arc_rules(rules, betterleaks_prefilter, betterleaks_filter_engine)?;
        header.prefilter_rule_indices = db
            .vectorscan_prefilter_flags
            .iter()
            .enumerate()
            .filter_map(|(index, enabled)| enabled.then_some(index))
            .collect();
        header.exact_superset_rule_indices = Some(
            db.vectorscan_exact_superset_flags
                .iter()
                .enumerate()
                .filter_map(|(index, enabled)| enabled.then_some(index))
                .collect(),
        );
        if store_cached_vectorscan_db(&cache_path, &header, db.vectorscan_db()) {
            db.cache_status = RuleCacheStatus::Stored;
        }
        Ok(db)
    }

    fn compile_regexes(rules: &[Arc<Rule>]) -> Result<(Vec<Regex>, f64)> {
        let t2 = Instant::now();
        let mut anchored_regexes = Vec::with_capacity(rules.len());
        for rule in rules {
            if let Some(path) = rule.syntax().path.as_deref() {
                crate::rule::RuleSyntax::build_path_regex(path).map_err(|e| {
                    error!(
                        "Failed to compile path Regex for rule '{}' (ID: {}): {}",
                        rule.name(),
                        rule.id(),
                        e
                    );
                    anyhow!(
                        "Failed to compile path Regex for rule '{}' (ID: {}): {}",
                        rule.name(),
                        rule.id(),
                        e
                    )
                })?;
            }
            match rule.syntax().as_regex() {
                Ok(regex) => anchored_regexes.push(regex),
                Err(e) => {
                    error!(
                        "Failed to compile Regex for rule '{}' (ID: {}): {}",
                        rule.name(),
                        rule.id(),
                        e
                    );
                    return Err(anyhow!(
                        "Failed to compile Regex for rule '{}' (ID: {}): {}",
                        rule.name(),
                        rule.id(),
                        e
                    ));
                }
            }
        }
        let d2 = t2.elapsed().as_secs_f64();
        Ok((anchored_regexes, d2))
    }

    fn collect_path_only_rule_indices(rules: &[Arc<Rule>]) -> Vec<usize> {
        rules
            .iter()
            .enumerate()
            .filter_map(|(index, rule)| rule.syntax().betterleaks_path_only.then_some(index))
            .collect()
    }

    fn build_dependency_metadata(rules: &[Arc<Rule>]) -> DependencyMetadata {
        let mut id_to_indices: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut exact_id_to_indices: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (index, rule) in rules.iter().enumerate() {
            id_to_indices.entry(rule.id().to_ascii_lowercase()).or_default().push(index);
            exact_id_to_indices.entry(rule.id()).or_default().push(index);
        }

        let mut direct_deps: Vec<Vec<usize>> = vec![Vec::new(); rules.len()];
        let mut has_dependents = vec![false; rules.len()];
        let mut required_windowed_dependencies: Vec<Vec<Vec<usize>>> =
            vec![Vec::new(); rules.len()];
        for (index, rule) in rules.iter().enumerate() {
            for dep in rule.syntax().depends_on_rule.iter().flatten() {
                if let Some(dep_indices) = id_to_indices.get(&dep.rule_id.to_ascii_lowercase()) {
                    for &dep_index in dep_indices {
                        if dep_index != index {
                            direct_deps[index].push(dep_index);
                            has_dependents[dep_index] = true;
                        }
                    }
                }
                if !dep.optional && dep.within.is_some() {
                    let matching =
                        exact_id_to_indices.get(dep.rule_id.as_str()).cloned().unwrap_or_default();
                    // Path-only rules match without a raw Vectorscan hit, so never prune based on
                    // raw hits if any matching dependency rule is path-only.
                    if !matching
                        .iter()
                        .any(|&dep_idx| rules[dep_idx].syntax().betterleaks_path_only)
                    {
                        required_windowed_dependencies[index].push(matching);
                    }
                }
            }
        }

        // Only defer hidden rules that exist solely as same-blob dependencies and
        // cannot independently suppress visible rules via specificity.
        let deferred_hidden_helpers: Vec<bool> = rules
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                !rule.visible() && rule.syntax().specificity == 0 && has_dependents[index]
            })
            .collect();

        let mut transitive_hidden_dependencies = vec![Vec::new(); rules.len()];
        for start in 0..rules.len() {
            if direct_deps[start].is_empty() {
                continue;
            }
            let mut visited = vec![false; rules.len()];
            let mut stack = direct_deps[start].clone();
            let mut deps = Vec::new();
            while let Some(dep) = stack.pop() {
                if visited[dep] {
                    continue;
                }
                visited[dep] = true;
                if deferred_hidden_helpers[dep] {
                    deps.push(dep);
                }
                for &next in &direct_deps[dep] {
                    if !visited[next] {
                        stack.push(next);
                    }
                }
            }
            deps.sort_unstable();
            transitive_hidden_dependencies[start] = deps;
        }

        DependencyMetadata {
            deferred_hidden_helpers,
            transitive_hidden_dependencies,
            required_windowed_dependencies,
        }
    }

    fn build_betterleaks_filter_uses_fragment_raw(rules: &[Arc<Rule>]) -> Vec<bool> {
        rules
            .iter()
            .map(|rule| rule.betterleaks_filter().is_some_and(expr_uses_fragment_raw))
            .collect()
    }

    /// Whether `index` has any non-path-only required windowed `depends_on_rule` entries.
    #[doc(hidden)]
    #[inline]
    pub fn has_required_windowed_dependencies(&self, index: usize) -> bool {
        self.required_windowed_dependencies.get(index).is_some_and(|groups| !groups.is_empty())
    }

    /// Whether `index` has a required windowed `depends_on_rule` that cannot be satisfied by
    /// any rule for which `is_present(dep_index)` returns true.
    #[doc(hidden)]
    #[inline]
    pub fn has_unsatisfied_required_windowed_dependency(
        &self,
        index: usize,
        mut is_present: impl FnMut(usize) -> bool,
    ) -> bool {
        let Some(groups) = self.required_windowed_dependencies.get(index) else {
            return false;
        };
        groups.iter().any(|dep_indices| !dep_indices.iter().any(|&dep_idx| is_present(dep_idx)))
    }

    /// Whether the rule at `index` has a Betterleaks filter that may inspect `finding.fragment_raw`
    /// or fragment-relative match offsets.
    #[doc(hidden)]
    #[inline]
    pub fn betterleaks_filter_uses_fragment_raw(&self, index: usize) -> bool {
        self.betterleaks_filter_uses_fragment_raw.get(index).copied().unwrap_or(false)
    }

    /// Whether a rule is a hidden dependency helper that can only contribute when a
    /// dependent rule matches the same blob.
    #[doc(hidden)]
    #[inline]
    pub fn is_deferred_hidden_helper(&self, index: usize) -> bool {
        self.deferred_hidden_helpers.get(index).copied().unwrap_or(false)
    }

    /// Transitive hidden dependency helper rule indices required by `index`.
    #[doc(hidden)]
    #[inline]
    pub fn transitive_hidden_dependencies(&self, index: usize) -> &[usize] {
        self.transitive_hidden_dependencies.get(index).map_or(&[], Vec::as_slice)
    }

    /// Whether a rule can match a source without a native content candidate.
    #[doc(hidden)]
    pub fn has_path_only_rules(&self) -> bool {
        !self.path_only_rule_indices.is_empty()
    }

    #[inline]
    pub fn num_rules(&self) -> usize {
        self.rules.len()
    }

    /// Report the cache outcome so explicit prewarming can require persistence.
    /// Ordinary scanning still succeeds when the cache is bypassed.
    pub fn cache_status(&self) -> RuleCacheStatus {
        self.cache_status
    }

    #[inline]
    pub fn get_rule(&self, index: usize) -> Option<Arc<Rule>> {
        self.rules.get(index).cloned()
    }

    pub fn rules(&self) -> &[Arc<Rule>] {
        &self.rules
    }

    /// Returns a reference to the Vectorscan database.
    #[inline]
    pub fn vectorscan_db(&self) -> &BlockDatabase {
        &self.vsdb
    }

    /// Return whether a native candidate requests one whole-buffer Rust-regex replay.
    ///
    /// Oversized expressions use selective necessary native gates when possible, or a broader
    /// approximate prefilter otherwise. Both retain the original regex's captures and match order.
    #[inline]
    pub fn uses_vectorscan_prefilter(&self, index: usize) -> bool {
        self.vectorscan_prefilter_flags.get(index).copied().unwrap_or(false)
    }

    /// Lazily compile full-buffer replay without redundant literal prefiltering.
    ///
    /// Native gates have already established a candidate. Re-running the regex engine's
    /// extracted literal prefilter can be costly on dense source files. The finder retains
    /// the original full-input match spans and uses the original regex for every capture.
    /// Ordinary bounded candidates never allocate this additional engine. Compilation failure
    /// is cached and retains legacy confirmation rather than dropping any candidates.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    pub fn replay_regex(&self, index: usize) -> Option<&crate::replay_regex::ReplayRegex> {
        if !self.uses_vectorscan_prefilter(index) {
            return None;
        }
        let original = self.anchored_regexes.get(index)?;
        self.replay_regexes
            .get(index)?
            .get_or_init(|| match crate::replay_regex::ReplayRegex::new(original) {
                Ok(regex) => Some(regex),
                Err(error) => {
                    debug!(rule_id = self.rules[index].id(), %error, "Using original full-buffer confirmation");
                    None
                }
            })
            .as_ref()
    }

    #[cfg(test)]
    pub(crate) fn uses_approximate_vectorscan_prefilter(&self, index: usize) -> bool {
        self.vectorscan_approximate_prefilter_flags.get(index).copied().unwrap_or(false)
    }

    /// Original approximate gates for replay rules when scanning overlapping chunks.
    ///
    /// An exact native gate can miss a whole-buffer match longer than the overlap when
    /// no chunk contains its full span. Branch-compacted rules use a fast required keyword
    /// gate (`Flag::SINGLEMATCH`) while oversized widened rules retain their original
    /// `PREFILTER` expression on the same chunks and rule IDs.
    /// `None` means no replay rules or native compilation failed; callers must retain
    /// candidates conservatively when replay rules exist but this pool is unavailable.
    #[doc(hidden)]
    pub fn chunked_prefilter_scanners(&self) -> Option<Arc<ScannerPool>> {
        self.chunked_prefilter_scanners
            .get_or_init(|| {
                let patterns: Vec<_> = self
                    .rules
                    .iter()
                    .enumerate()
                    .filter(|(id, _)| self.uses_vectorscan_prefilter(*id))
                    .map(|(id, rule)| {
                        let (pattern, flags) =
                            match chunked_prefilter_pattern(&rule.syntax().pattern) {
                                Some(compact) => (compact.into_bytes(), Flag::SINGLEMATCH),
                                None => (
                                    rule.syntax().pattern.as_bytes().to_vec(),
                                    Flag::PREFILTER | Flag::SINGLEMATCH,
                                ),
                            };
                        Pattern::new(
                            pattern,
                            flags,
                            Some(id.try_into().expect("rule count fits in u32")),
                        )
                    })
                    .collect();
                if patterns.is_empty() {
                    return None;
                }
                match BlockDatabase::new(patterns) {
                    Ok(database) => Some(Arc::new(ScannerPool::new(Arc::new(database)))),
                    Err(error) => {
                        debug!(%error, "Chunked replay prefilters unavailable; retain candidates conservatively");
                        None
                    }
                }
            })
            .clone()
    }

    /// Lazily compile an endpoint regex for candidate confirmation. If wrapping
    /// exceeds the regex compiler's limit, callers retain the original search.
    pub fn endpoint_regex(&self, index: usize) -> Option<&Regex> {
        let rule = self.rules.get(index)?;
        self.endpoint_regexes
            .get(index)?
            .get_or_init(|| match rule.syntax().as_endpoint_regex() {
                Ok(regex) => Some(regex),
                Err(error) => {
                    debug!(rule_id = rule.id(), %error, "Using original candidate confirmation");
                    None
                }
            })
            .as_ref()
    }

    /// Cached safe tail bound for the rule's byte regex, compiled with Unicode disabled.
    /// `None` retains the original search for unbounded or empty-match expressions.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    pub fn confirmation_maximum_len(&self, index: usize) -> Option<usize> {
        let regex = self.anchored_regexes.get(index)?;
        self.confirmation_maximum_lengths
            .get(index)?
            .get_or_init(|| confirmation_maximum_lengths(regex))
            .safe_tail
    }

    /// Certify positive-width, assertion-free rule expressions for indexed prefix reuse.
    /// Generic regex callers must remain conservative: this follows the rule builder flags.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    pub fn confirmation_prefix_stable(&self, index: usize) -> bool {
        self.anchored_regexes
            .get(index)
            .zip(self.confirmation_maximum_lengths.get(index))
            .is_some_and(|(regex, metadata)| {
                metadata.get_or_init(|| confirmation_maximum_lengths(regex)).prefix_stable
            })
    }

    /// Return whether confirmation may restart immediately after a newline.
    ///
    /// The certificate guarantees that no match can consume a newline and then
    /// consume another byte, so matches ending later cannot cross that boundary.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    pub fn confirmation_line_restart_safe(&self, index: usize) -> bool {
        self.anchored_regexes
            .get(index)
            .zip(self.confirmation_maximum_lengths.get(index))
            .is_some_and(|(regex, metadata)| {
                metadata.get_or_init(|| confirmation_maximum_lengths(regex)).line_restart_safe
            })
    }

    /// Cached maximum consuming match length for endpoint searches, excluding unbounded runs.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    pub fn confirmation_match_maximum_len(&self, index: usize) -> Option<usize> {
        let regex = self.anchored_regexes.get(index)?;
        self.confirmation_maximum_lengths
            .get(index)?
            .get_or_init(|| confirmation_maximum_lengths(regex))
            .full_match
    }

    /// Return whether rule `index` was compiled into Vectorscan as an endpoint-preserving
    /// [`NativeRulePatterns::ExactSuperset`] whose simplified native pattern can emit extra
    /// endpoints that require full-buffer right-context verification during bounded confirmation.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    #[inline]
    pub fn uses_exact_superset(&self, index: usize) -> bool {
        self.vectorscan_exact_superset_flags.get(index).copied().unwrap_or(false)
    }

    /// Return whether the rule's regex contains a lookaround assertion that inspects bytes at
    /// or after the assertion offset (`$`, `\z`, `(?m:$)`, `(?Rm:$)`, `\b`, `\B`, `(?Rm:^)`).
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    #[inline]
    pub fn confirmation_has_right_boundary_assertion(&self, index: usize) -> bool {
        let Some(regex) = self.anchored_regexes.get(index) else {
            return true;
        };
        let Some(metadata) = self.confirmation_maximum_lengths.get(index) else {
            return true;
        };
        metadata.get_or_init(|| confirmation_maximum_lengths(regex)).has_right_boundary_assertion
    }

    #[cfg(feature = "__scanner-internals")]
    fn right_context_regex(&self, index: usize) -> Option<&regex_automata::meta::Regex> {
        let original = self.anchored_regexes.get(index)?;
        self.right_context_regexes
            .get(index)?
            .get_or_init(|| {
                match crate::replay_regex::build_meta_regex(original.as_str(), 256 * 1024) {
                    Ok(regex) => Some(regex),
                    Err(error) => {
                        debug!(
                            rule_id = self.rules[index].id(),
                            %error,
                            "Right-context meta regex unavailable; falling back to sliced context"
                        );
                        None
                    }
                }
            })
            .as_ref()
    }

    /// Verify a bounded-confirmation match against the full untruncated input so right-hand
    /// lookaround assertions (`\b`, `\B`, `$`, `\z`, `(?m:$)`, `(?Rm:$)`) cannot succeed due
    /// to artificial EOF at `scan_end`.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    pub fn confirm_bounded_right_context(
        &self,
        index: usize,
        source_bytes: &[u8],
        scan_start: usize,
        scan_end: usize,
        captures: &regex::bytes::Captures<'_>,
    ) -> Option<BoundedRightContext> {
        if scan_end >= source_bytes.len()
            || !self.uses_exact_superset(index)
            || !self.confirmation_has_right_boundary_assertion(index)
        {
            return Some(BoundedRightContext::Valid);
        }
        let full = captures.get(0)?;
        let match_start = scan_start + full.start();
        let match_end = scan_start + full.end();
        let meta = self.right_context_regex(index)?;
        let mut verified = meta.create_captures();
        meta.captures(
            regex_automata::Input::new(source_bytes)
                .span(match_start..match_end)
                .anchored(regex_automata::Anchored::Yes),
            &mut verified,
        );
        let Some(matched) = verified.get_match() else {
            return Some(BoundedRightContext::Rejected);
        };
        if matched.start() != match_start || matched.end() != match_end {
            return Some(BoundedRightContext::Rejected);
        }
        let groups_match = (1..captures.len()).all(|group| {
            let truncated =
                captures.get(group).map(|m| (scan_start + m.start())..(scan_start + m.end()));
            let full_ctx = verified.get_group(group).map(|span| span.start..span.end);
            truncated == full_ctx
        });
        Some(if groups_match { BoundedRightContext::Valid } else { BoundedRightContext::Recapture })
    }

    /// Find the earliest match start in `search_start..scan_end` that ends at `scan_end`
    /// while evaluating lookaround assertions against the full `source_bytes`.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    pub fn find_bounded_right_context_start(
        &self,
        index: usize,
        source_bytes: &[u8],
        search_start: usize,
        scan_end: usize,
    ) -> Option<usize> {
        let meta = self.right_context_regex(index)?;
        let mut position = search_start;
        while position < scan_end {
            let found =
                meta.find(regex_automata::Input::new(source_bytes).span(position..scan_end))?;
            if found.end() == scan_end {
                return Some(found.start());
            }
            position = found.start().saturating_add(1);
        }
        None
    }

    /// Check whether any match starting at or after `search_start` can end at `scan_end`
    /// while evaluating lookaround assertions against the full `source_bytes`.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    pub fn confirmation_endpoint_can_match_in_context(
        &self,
        index: usize,
        source_bytes: &[u8],
        search_start: usize,
        scan_end: usize,
    ) -> Option<bool> {
        let _ = self.right_context_regex(index)?;
        Some(
            self.find_bounded_right_context_start(index, source_bytes, search_start, scan_end)
                .is_some(),
        )
    }

    /// Cheap AST-derived structural pre-check for confirmation windows and whole-buffer replays.
    ///
    /// Returns `false` only when `haystack` provably cannot contain any match of the rule's
    /// confirmation regex.
    #[cfg(feature = "__scanner-internals")]
    #[doc(hidden)]
    #[inline]
    pub fn confirmation_guard_matches(&self, index: usize, haystack: &[u8]) -> bool {
        let Some(regex) = self.anchored_regexes.get(index) else {
            return true;
        };
        let Some(metadata) = self.confirmation_maximum_lengths.get(index) else {
            return true;
        };
        metadata.get_or_init(|| confirmation_maximum_lengths(regex)).guard.matches(haystack)
    }

    /// Original regexes for full-content searches. The historical method name is
    /// retained for compatibility; these regexes are not endpoint-constrained.
    #[inline]
    pub fn anchored_regexes(&self) -> &[Regex] {
        &self.anchored_regexes
    }

    /// Evaluate metadata-only Betterleaks rules once per logical source path.
    #[doc(hidden)]
    pub fn path_only_rules(&self, path: &str) -> Result<Vec<(usize, Arc<Rule>)>> {
        self.path_only_rules_with_attributes(path, None)
    }

    #[doc(hidden)]
    pub fn path_only_rules_with_attributes(
        &self,
        path: &str,
        attributes: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<(usize, Arc<Rule>)>> {
        self.path_only_rules_for_source(path, attributes, &[])
    }

    #[doc(hidden)]
    pub fn path_only_rules_for_source(
        &self,
        path: &str,
        attributes: Option<&BTreeMap<String, String>>,
        bytes: &[u8],
    ) -> Result<Vec<(usize, Arc<Rule>)>> {
        if !self.has_path_only_rules()
            || attributes
                .and_then(|attributes| attributes.get("fs.first_fragment"))
                .is_some_and(|value| value == "false")
        {
            return Ok(Vec::new());
        }
        let mut matches = Vec::new();
        let prefiltered = self
            .betterleaks_prefilter
            .as_ref()
            .map_or(Ok(false), |prefilter| prefilter.is_match_with_attributes(path, attributes))?;
        for &index in &self.path_only_rule_indices {
            let rule = &self.rules[index];
            if (!rule.visible() && !rule.is_runtime_dependency_helper())
                || (!rule.is_runtime_dependency_helper()
                    && !rule.confidence().is_at_least(&rule.runtime_minimum_confidence()))
                || !rule.matches_path(path)
                || !rule.matches_keywords(bytes)
                || (prefiltered && self.is_betterleaks_rule(index))
            {
                continue;
            }
            let full_match = format!("file detected: {path}");
            let outcome = rule
                .betterleaks_filter()
                .map(|expression| {
                    self.evaluate_betterleaks_filter(
                        expression,
                        &BetterleaksFilterContext {
                            path,
                            attributes,
                            secret: "",
                            full_match: &full_match,
                            line: "",
                            fragment_raw: "",
                            match_start_idx: 0,
                            match_end_idx: 0,
                            match_line_start_idx: 0,
                            match_line_end_idx: 0,
                            rule_id: rule.id(),
                            description: rule.name(),
                            captures: Default::default(),
                        },
                    )
                })
                .transpose()?;
            if outcome.is_some_and(|outcome| outcome.discard) {
                continue;
            }
            matches.push((index, Arc::clone(rule)));
        }
        Ok(matches)
    }

    /// Return true when Betterleaks' database-level source prefilter excludes this path.
    ///
    /// # Errors
    ///
    /// Returns native scratch allocation, scanner borrowing, or matching errors.
    #[inline]
    pub fn is_path_prefiltered(&self, path: &str) -> Result<bool> {
        self.betterleaks_prefilter.as_ref().map_or(Ok(false), |prefilter| prefilter.is_match(path))
    }

    /// Evaluate a Betterleaks source prefilter with all available source metadata.
    pub fn is_source_prefiltered(
        &self,
        path: &str,
        attributes: &BTreeMap<String, String>,
    ) -> Result<bool> {
        self.betterleaks_prefilter.as_ref().map_or(Ok(false), |prefilter| {
            prefilter.is_match_with_attributes(path, Some(attributes))
        })
    }

    /// Source attributes referenced by finding filters and the source prefilter.
    ///
    /// `*` means an expression reads the complete attributes map or uses a dynamic
    /// key. Compute once when initializing a source worker to avoid unnecessary
    /// filesystem or Git metadata reads for ordinary path-only expressions.
    pub fn source_attribute_keys(&self) -> std::collections::BTreeSet<String> {
        fn visit(value: &serde_json::Value, keys: &mut std::collections::BTreeSet<String>) {
            if value["kind"] == "member"
                && value["node"]["kind"] == "identifier"
                && value["node"]["value"] == "attributes"
            {
                let property = &value["property"];
                if property["kind"] == "string" {
                    if let Some(name) = property["value"].as_str() {
                        keys.insert(name.into());
                    }
                } else {
                    keys.insert("*".into());
                }
                return;
            }
            if value["kind"] == "identifier" && value["value"] == "attributes" {
                keys.insert("*".into());
                return;
            }
            match value {
                serde_json::Value::Object(values) => {
                    for value in values.values() {
                        visit(value, keys);
                    }
                }
                serde_json::Value::Array(values) => {
                    for value in values {
                        visit(value, keys);
                    }
                }
                _ => {}
            }
        }
        let mut keys = std::collections::BTreeSet::from(["path".into()]);
        for expression in self
            .rules
            .iter()
            .filter_map(|rule| rule.betterleaks_filter())
            .chain(self.betterleaks_prefilter.iter().map(|prefilter| &prefilter.expression))
        {
            match serde_json::to_value(expression) {
                Ok(value) => visit(&value, &mut keys),
                Err(_) => {
                    keys.insert("*".into());
                }
            }
        }
        keys
    }

    /// Return whether the rule at `index` was imported from Betterleaks.
    #[inline]
    pub fn is_betterleaks_rule(&self, index: usize) -> bool {
        self.betterleaks_rule_flags.get(index).copied().unwrap_or(false)
    }

    /// Return whether this database contains rules not governed by the Betterleaks path prefilter.
    #[inline]
    pub fn has_non_betterleaks_rules(&self) -> bool {
        self.has_non_betterleaks_rules
    }

    /// The build-parsed Betterleaks source prefilter, if Betterleaks rules are active.
    pub fn betterleaks_prefilter(&self) -> Option<&BetterleaksExpr> {
        self.betterleaks_prefilter.as_ref().map(|prefilter| &prefilter.expression)
    }

    /// Evaluate an imported Betterleaks finding filter with the database's precompiled
    /// Vectorscan helper patterns.
    ///
    /// # Errors
    ///
    /// Returns expression evaluation errors or native allocation/matching errors.
    pub fn evaluate_betterleaks_filter(
        &self,
        expression: &BetterleaksExpr,
        context: &BetterleaksFilterContext<'_>,
    ) -> Result<BetterleaksFilterOutcome> {
        evaluate_filter_with_engine(expression, context, &self.betterleaks_filter_engine)
    }

    /// Evaluate only a certified leading secret-only OR prefix of an exact retained root.
    /// `None` requires ordinary full evaluation. A remainder borrows the unchanged original AST
    /// and requires normal full context; never restart the already-evaluated prefix.
    ///
    /// # Errors
    ///
    /// Propagates prefix/helper errors; callers must not continue with the remainder on error.
    #[doc(hidden)]
    pub fn evaluate_betterleaks_filter_prefix<'e>(
        &self,
        expression: &'e BetterleaksExpr,
        secret: &str,
    ) -> Result<Option<BetterleaksFilterPrefix<'e>>> {
        self.betterleaks_filter_engine.evaluate_prefix(expression, secret)
    }

    /// Internal scanner reuse of fixed regex results for one immutable source buffer.
    /// `line_range` must identify exactly `context.line` within that buffer; create
    /// a fresh cache for each raw or decoded buffer.
    #[doc(hidden)]
    pub fn evaluate_betterleaks_filter_with_line_cache(
        &self,
        expression: &BetterleaksExpr,
        context: &BetterleaksFilterContext<'_>,
        line_range: std::ops::Range<usize>,
        cache: &mut BetterleaksFilterLineCache,
    ) -> Result<BetterleaksFilterOutcome> {
        evaluate_filter_with_engine_and_line_cache(
            expression,
            context,
            &self.betterleaks_filter_engine,
            line_range,
            Some(cache),
        )
    }

    /// Internal scanner reuse of line-filter results and fragment character offsets.
    /// Both caches must belong to the immutable buffer used by `context`.
    #[doc(hidden)]
    pub fn evaluate_betterleaks_filter_with_caches(
        &self,
        expression: &BetterleaksExpr,
        context: &BetterleaksFilterContext<'_>,
        line_range: std::ops::Range<usize>,
        cache: &mut BetterleaksFilterLineCache,
        fragment: &BetterleaksFilterFragment<'_>,
    ) -> Result<BetterleaksFilterOutcome> {
        evaluate_filter_with_engine_and_fragment(
            expression,
            context,
            &self.betterleaks_filter_engine,
            line_range,
            Some(cache),
            fragment,
        )
    }

    /// Evaluate the path-independent prefix of a Betterleaks finding filter during content prepass.
    ///
    /// Returns `Ok(true)` only when the candidate is provably discarded regardless of path or
    /// other source `attributes`.
    #[doc(hidden)]
    pub fn evaluate_betterleaks_filter_path_independent_with_caches(
        &self,
        expression: &BetterleaksExpr,
        context: &BetterleaksFilterContext<'_>,
        line_range: std::ops::Range<usize>,
        cache: &mut BetterleaksFilterLineCache,
        fragment: &BetterleaksFilterFragment<'_>,
    ) -> Result<bool> {
        evaluate_path_independent_with_engine_and_fragment(
            expression,
            context,
            &self.betterleaks_filter_engine,
            line_range,
            Some(cache),
            fragment,
        )
    }

    /// Returns true when the rule at `index` is recognised as
    /// self-identifying by literal pattern shape (e.g. `GHP_`, `AIzaSy`,
    /// `xox[pbarose]`, PEM envelopes, Slack webhook URLs). Self-identifying
    /// rules bypass structural context gating — their regex shape already
    /// provides strong precision.
    #[inline]
    pub fn is_rule_self_identifying(&self, index: usize) -> bool {
        self.self_identifying_flags.get(index).copied().unwrap_or(false)
    }

    fn build_self_identifying_flags(rules: &[Arc<Rule>]) -> Vec<bool> {
        rules
            .iter()
            .map(|rule| {
                has_self_identifying_shape(
                    &format_regex_pattern(&rule.syntax().pattern).to_lowercase(),
                )
            })
            .collect()
    }

    fn build_betterleaks_rule_flags(rules: &[Arc<Rule>]) -> Vec<bool> {
        rules
            .iter()
            .map(|rule| {
                rule.id().starts_with("betterleaks.")
                    || rule.betterleaks_secret_group().is_some()
                    || rule.syntax().betterleaks_path_only
            })
            .collect()
    }
}

fn default_rule_cache_dir() -> Option<PathBuf> {
    default_rule_cache_dir_from(non_empty_env_path)
}

fn default_rule_cache_dir_from(get_path: impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
    if let Some(path) = get_path("KF_RULE_CACHE_DIR") {
        return Some(path);
    }

    if cfg!(windows) {
        if let Some(path) = get_path("LOCALAPPDATA") {
            return Some(path.join("Kingfisher").join("rule-cache"));
        }
        if let Some(path) = get_path("USERPROFILE") {
            return Some(path.join("AppData").join("Local").join("Kingfisher").join("rule-cache"));
        }
    }

    if cfg!(target_os = "macos")
        && let Some(path) = get_path("HOME")
    {
        return Some(path.join("Library").join("Caches").join("kingfisher").join("rule-cache"));
    }

    if let Some(path) = get_path("XDG_CACHE_HOME") {
        return Some(path.join("kingfisher").join("rule-cache"));
    }

    if let Some(path) = get_path("HOME") {
        return Some(path.join(".cache").join("kingfisher").join("rule-cache"));
    }

    None
}

fn non_empty_env_path(name: &str) -> Option<PathBuf> {
    let value = env::var_os(name)?;
    if value.is_empty() { None } else { Some(PathBuf::from(value)) }
}

fn prepare_rule_cache_dir(path: &Path) -> Result<()> {
    // Do not chmod an existing directory: a configured shared location must be rejected,
    // and changing permissions on a caller's directory would hide that configuration error.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    }
    #[cfg(windows)]
    cache_security_windows::create_directory(path)?;
    #[cfg(not(any(unix, windows)))]
    fs::create_dir_all(path)?;
    verify_rule_cache_dir(path)
}

fn verify_rule_cache_dir(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("cache location must be a directory, not a symlink");
    }
    #[cfg(target_os = "macos")]
    cache_security_macos::verify_path(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid() has no arguments or memory-safety preconditions.
        let uid = unsafe { libc::geteuid() };
        if metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
            bail!(
                "cache directory must be owned by the current user and not writable by group or others"
            );
        }
        let absolute =
            if path.is_absolute() { path.to_path_buf() } else { env::current_dir()?.join(path) };
        // Canonicalization alone would hide a replaceable symlink on the supplied
        // route (for example /tmp/someone-elses-link -> a private cache directory).
        let mut route_child_owner = uid;
        for ancestor in absolute.ancestors().skip(1) {
            let metadata = fs::symlink_metadata(ancestor)?;
            if metadata.uid() != uid && metadata.uid() != 0 {
                bail!("cache directory route is owned by another user");
            }
            if !metadata.file_type().is_symlink()
                && metadata.mode() & 0o022 != 0
                && !(metadata.mode() & 0o1000 != 0
                    && (route_child_owner == uid || route_child_owner == 0))
            {
                bail!("cache directory route is writable by group or others");
            }
            route_child_owner = metadata.uid();
            #[cfg(target_os = "macos")]
            cache_security_macos::verify_path(ancestor)?;
        }
        let canonical = fs::canonicalize(path)?;
        let mut child_owner = uid;
        for ancestor in canonical.ancestors().skip(1) {
            let metadata = fs::metadata(ancestor)?;
            if metadata.uid() != uid && metadata.uid() != 0 {
                bail!("cache directory ancestor is owned by another user");
            }
            // A sticky ancestor protects children owned by this user or trusted root. Other
            // writable ancestors could substitute the directory despite its private mode.
            if metadata.mode() & 0o022 != 0
                && !(metadata.mode() & 0o1000 != 0 && (child_owner == uid || child_owner == 0))
            {
                bail!("cache directory ancestor is writable by group or others");
            }
            child_owner = metadata.uid();
            #[cfg(target_os = "macos")]
            cache_security_macos::verify_path(ancestor)?;
        }
    }
    #[cfg(windows)]
    cache_security_windows::verify_directory(path)?;
    #[cfg(not(any(unix, windows)))]
    bail!("cache directory ownership verification is unavailable on this platform");
    Ok(())
}

fn open_cache_file(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Bind validation to the open inode, preventing a symlink substitution between
        // the permission check and read. The trusted parent prevents rename attacks.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).with_context(|| format!("open {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("cache entry must be a regular file");
    }
    if metadata.len() > MAX_CACHE_ENTRY_BYTES {
        bail!("cache entry exceeds the maximum supported size");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid() has no arguments or memory-safety preconditions.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            bail!(
                "cache entry must be owned by the current user and not writable by group or others"
            );
        }
    }
    #[cfg(windows)]
    cache_security_windows::verify_file(path, &metadata)?;
    #[cfg(target_os = "macos")]
    cache_security_macos::verify_file(&file)?;
    Ok(file)
}

fn compute_cache_key(rules: &[Arc<Rule>]) -> String {
    compute_cache_key_from_rules(rules.iter().map(|rule| rule.as_ref()))
}

fn compute_cache_key_from_rules<'a>(rules: impl IntoIterator<Item = &'a Rule>) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(format!("cache-format={CACHE_FORMAT_VERSION}\n").as_bytes());
    input.extend_from_slice(format!("vectorscan={}\n", cache_vectorscan_version()).as_bytes());
    input.extend_from_slice(format!("target={}\n", cache_target()).as_bytes());
    input.extend_from_slice(b"mode=block\n");
    for (index, rule) in rules.into_iter().enumerate() {
        input.extend_from_slice(index.to_string().as_bytes());
        input.push(0);
        input.extend_from_slice(rule.id().as_bytes());
        input.push(0);
        input.extend_from_slice(rule.syntax().pattern.as_bytes());
        input.push(u8::from(rule.syntax().betterleaks_path_only));
        input.push(0xff);
    }
    format!("{:032x}", xxh3_128(&input))
}

#[derive(Debug)]
struct CacheEntry {
    path: PathBuf,
    cache_key: String,
    modified: SystemTime,
    size: u64,
}

fn prune_rule_cache_at(
    cache: &RuleCacheConfig,
    config: &RuleCachePruneConfig,
    now: SystemTime,
) -> Result<RuleCachePruneSummary> {
    let mut summary = RuleCachePruneSummary::default();
    if !cache.is_enabled() || !cache.cache_dir.exists() {
        return Ok(summary);
    }
    verify_rule_cache_dir(&cache.cache_dir)?;
    let read_dir = match fs::read_dir(&cache.cache_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(summary),
        Err(err) => {
            return Err(err).with_context(|| format!("read {}", cache.cache_dir.display()));
        }
    };

    let mut entries = Vec::new();
    let mut temporary_entries = Vec::new();
    for entry in read_dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                debug!(%err, "Failed to read Vectorscan rule cache directory entry");
                continue;
            }
        };
        let path = entry.path();
        let temporary = is_cache_temp_path(&path);
        if !temporary && path.extension().and_then(|ext| ext.to_str()) != Some("vscdb") {
            continue;
        }
        summary.scanned_entries += 1;

        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) => continue,
            Err(err) => {
                debug!(path = %path.display(), %err, "Failed to stat Vectorscan rule cache entry");
                summary.invalid_entries += 1;
                continue;
            }
        };
        if temporary {
            // Never prune recent writers, even with an aggressive configured age.
            // Temporary entries have no retention floor or protected cache key.
            let age = now.duration_since(metadata.modified()?).unwrap_or_default();
            if age > config.max_age.max(Duration::from_secs(24 * 60 * 60)) {
                temporary_entries.push(CacheEntry {
                    path,
                    cache_key: String::new(),
                    modified: metadata.modified()?,
                    size: metadata.len(),
                });
            }
            continue;
        }
        let header = match read_cached_vectorscan_header(&path) {
            Ok(header) => header,
            Err(err) => {
                debug!(
                    path = %path.display(),
                    %err,
                    "Ignoring invalid Vectorscan rule cache entry during pruning"
                );
                summary.invalid_entries += 1;
                continue;
            }
        };
        entries.push(CacheEntry {
            path,
            cache_key: header.cache_key,
            modified: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            size: metadata.len(),
        });
    }

    summary.valid_entries = entries.len();
    entries.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.path.cmp(&b.path)));
    for entry in entries.iter().skip(config.max_entries).chain(&temporary_entries) {
        if config.protected_cache_key.as_deref() == Some(entry.cache_key.as_str()) {
            summary.protected_entries += 1;
            continue;
        }
        let age = now.duration_since(entry.modified).unwrap_or_default();
        if age <= config.max_age {
            continue;
        }

        summary.candidate_entries += 1;
        summary.candidate_bytes += entry.size;
        if config.dry_run {
            continue;
        }

        match fs::remove_file(&entry.path) {
            Ok(()) => {
                summary.removed_entries += 1;
                summary.removed_bytes += entry.size;
                debug!(path = %entry.path.display(), "Removed stale Vectorscan rule cache entry");
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                summary.removal_errors += 1;
                debug!(
                    path = %entry.path.display(),
                    %err,
                    "Failed to remove stale Vectorscan rule cache entry"
                );
            }
        }
    }

    Ok(summary)
}

fn is_cache_temp_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else { return false };
    let Some(name) = name.strip_prefix('.').and_then(|name| name.strip_suffix(".tmp")) else {
        return false;
    };
    let Some((name, uuid)) = name.rsplit_once('.') else { return false };
    let Some((name, pid)) = name.rsplit_once('.') else { return false };
    name.ends_with(".vscdb") && pid.parse::<u32>().is_ok() && uuid::Uuid::parse_str(uuid).is_ok()
}

fn cache_target() -> String {
    // Serialized databases contain pattern bytecode, not OS executables. Keep architecture
    // boundaries, but let Vectorscan's deserializer check CPU features on the receiving host.
    format!(
        "{}-{}bit-{}",
        env::consts::ARCH,
        usize::BITS,
        if cfg!(target_endian = "little") { "little" } else { "big" }
    )
}

const CACHE_VECTORSCAN_BINDING_VERSION: &str = "0.1.4";
const CACHE_VECTORSCAN_SYS_VERSION: &str = "0.1.4";

fn cache_vectorscan_version() -> String {
    // Keep the exact binding/sys pins in Cargo.toml in sync with this identity. The full
    // runtime version includes the build date: release-only keys could admit bytecode
    // from patched or differently configured native builds. Reuse within one deployed
    // build still avoids compilation across processes. CPU compatibility is checked by
    // Vectorscan itself when deserializing; OS labels alone do not establish compatibility.
    format!(
        "binding={CACHE_VECTORSCAN_BINDING_VERSION};sys={CACHE_VECTORSCAN_SYS_VERSION};runtime={}",
        kingfisher_vectorscan::version()
    )
}

fn load_cached_vectorscan_db(
    path: &Path,
    expected_header: &CacheHeader,
) -> Option<(BlockDatabase, CacheHeader)> {
    if !path.exists() {
        debug!(path = %path.display(), "No Vectorscan rule cache entry found");
        return None;
    }

    match load_cached_vectorscan_db_inner(path, expected_header) {
        Ok(cached) => {
            debug!(path = %path.display(), "Loaded Vectorscan rule cache entry");
            Some(cached)
        }
        Err(err) => {
            static REJECTION_WARNING: std::sync::Once = std::sync::Once::new();
            REJECTION_WARNING.call_once(|| {
                warn!(path = %path.display(), reason = %format!("{err:#}"),
                    "Ignoring stale or invalid Vectorscan rule cache entry; further rejections logged at debug level");
            });
            debug!(path = %path.display(), reason = %format!("{err:#}"),
                "Ignoring stale or invalid Vectorscan rule cache entry");
            None
        }
    }
}

fn load_cached_vectorscan_db_inner(
    path: &Path,
    expected_header: &CacheHeader,
) -> Result<(BlockDatabase, CacheHeader)> {
    let mut bytes = Vec::new();
    open_cache_file(path)?
        .take(MAX_CACHE_ENTRY_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() as u64 > MAX_CACHE_ENTRY_BYTES {
        bail!("cache entry exceeds the maximum supported size");
    }
    let Some(rest) = bytes.strip_prefix(CACHE_MAGIC) else {
        bail!("invalid cache magic");
    };
    if rest.len() < 4 {
        bail!("truncated cache header length");
    }

    let mut len_bytes = [0_u8; 4];
    len_bytes.copy_from_slice(&rest[..4]);
    let header_len = u32::from_le_bytes(len_bytes) as usize;
    if header_len > MAX_CACHE_HEADER_BYTES {
        bail!("cache header is too large");
    }
    let header_start = 4_usize;
    let Some(header_end) = header_start.checked_add(header_len) else {
        bail!("cache header length overflow");
    };
    if rest.len() < header_end {
        bail!("truncated cache header");
    }

    let header: CacheHeader = serde_json::from_slice(&rest[header_start..header_end])
        .context("parse Vectorscan cache header")?;
    if header.format_version != expected_header.format_version
        || header.cache_key != expected_header.cache_key
        || header.rule_count != expected_header.rule_count
        || header.vectorscan_version != expected_header.vectorscan_version
        || header.target != expected_header.target
        || header.database_kind != expected_header.database_kind
    {
        bail!("cache metadata mismatch");
    }
    if header.prefilter_rule_indices.iter().any(|&index| index >= header.rule_count) {
        bail!("cache contains out-of-range prefilter rule index");
    }
    let Some(exact_superset_rule_indices) = &header.exact_superset_rule_indices else {
        bail!("cache header missing exact-superset metadata");
    };
    if exact_superset_rule_indices.iter().any(|&index| index >= header.rule_count) {
        bail!("cache contains out-of-range exact-superset rule index");
    }

    let database_bytes = &rest[header_end..];
    if hex::encode(Sha256::digest(database_bytes)) != header.database_sha256 {
        bail!("cache database SHA-256 mismatch");
    }
    let database =
        BlockDatabase::deserialize(database_bytes).context("deserialize Vectorscan database")?;
    Ok((database, header))
}

fn read_cached_vectorscan_header(path: &Path) -> Result<CacheHeader> {
    let mut file = open_cache_file(path)?;
    let mut magic = [0_u8; 8];
    file.read_exact(&mut magic).with_context(|| format!("read magic from {}", path.display()))?;
    if magic.as_slice() != CACHE_MAGIC {
        bail!("invalid cache magic");
    }

    let mut len_bytes = [0_u8; 4];
    file.read_exact(&mut len_bytes)
        .with_context(|| format!("read header length from {}", path.display()))?;
    let header_len = u32::from_le_bytes(len_bytes) as usize;
    if header_len > MAX_CACHE_HEADER_BYTES {
        bail!("cache header is too large");
    }
    let mut header_bytes = vec![0_u8; header_len];
    file.read_exact(&mut header_bytes)
        .with_context(|| format!("read header from {}", path.display()))?;
    serde_json::from_slice(&header_bytes).context("parse Vectorscan cache header")
}

fn store_cached_vectorscan_db(path: &Path, header: &CacheHeader, vsdb: &BlockDatabase) -> bool {
    match store_cached_vectorscan_db_inner(path, header, vsdb) {
        Ok(()) => {
            debug!(path = %path.display(), "Wrote Vectorscan rule cache entry");
            true
        }
        Err(err) => {
            debug!(path = %path.display(), %err, "Failed to write Vectorscan rule cache entry");
            false
        }
    }
}

fn store_cached_vectorscan_db_inner(
    path: &Path,
    header: &CacheHeader,
    vsdb: &BlockDatabase,
) -> Result<()> {
    store_cached_vectorscan_db_with_limit(path, header, vsdb, MAX_CACHE_ENTRY_BYTES)
}

fn store_cached_vectorscan_db_with_limit(
    path: &Path,
    header: &CacheHeader,
    vsdb: &BlockDatabase,
    max_entry_bytes: u64,
) -> Result<()> {
    let Some(parent) = path.parent() else {
        bail!("cache path has no parent");
    };
    verify_rule_cache_dir(parent)?;

    let db_bytes = vsdb.serialize().context("serialize Vectorscan database")?;
    let mut header = header.clone();
    header.database_sha256 = hex::encode(Sha256::digest(&db_bytes));
    let header_bytes = serde_json::to_vec(&header).context("serialize Vectorscan cache header")?;
    if header_bytes.len() > MAX_CACHE_HEADER_BYTES {
        bail!("cache header is too large");
    }
    let entry_bytes = (CACHE_MAGIC.len() as u64)
        .saturating_add(4)
        .saturating_add(header_bytes.len() as u64)
        .saturating_add(db_bytes.len() as u64);
    if entry_bytes > max_entry_bytes {
        bail!("serialized cache entry exceeds the maximum supported size");
    }

    let tmp_path = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|name| name.to_str()).unwrap_or("rule-cache"),
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let mut created = false;
    let result = (|| -> Result<()> {
        #[cfg(not(windows))]
        let mut file = {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&tmp_path).with_context(|| format!("create {}", tmp_path.display()))?
        };
        #[cfg(windows)]
        let mut file = cache_security_windows::create_file(&tmp_path)
            .with_context(|| format!("create {}", tmp_path.display()))?;
        created = true;
        // A private directory may have inherit-only ACLs that make new files
        // writable by other accounts. Verify the actual file before publishing
        // bytecode or reporting that an entry is ready for reuse.
        #[cfg(windows)]
        cache_security_windows::verify_file(&tmp_path, &file.metadata()?)?;
        #[cfg(target_os = "macos")]
        cache_security_macos::verify_file(&file)?;
        file.write_all(CACHE_MAGIC)?;
        file.write_all(&(header_bytes.len() as u32).to_le_bytes())?;
        file.write_all(&header_bytes)?;
        file.write_all(&db_bytes)?;
        file.sync_all().with_context(|| format!("sync {}", tmp_path.display()))?;
        drop(file);
        replace_cache_file(&tmp_path, path)?;
        Ok(())
    })();
    if result.is_err() && created {
        fs::remove_file(&tmp_path).ok();
    }
    result
}

fn replace_cache_file(tmp_path: &Path, path: &Path) -> Result<()> {
    // std uses replacement semantics on Windows as well. If a destination is
    // locked, leave the previous valid entry intact and discard our temporary.
    fs::rename(tmp_path, path)
        .with_context(|| format!("rename {} to {}", tmp_path.display(), path.display()))
}

fn has_self_identifying_shape(normalized_pattern: &str) -> bool {
    const LITERAL_MARKERS: &[&str] = &[
        "ccipat_",
        "xapp-",
        "ghp_",
        "github_pat_",
        "sk_live_",
        "sk_test_",
        "ltai",
        "akia",
        "aizasy",
        "pypi-ageichlwas5vcmc",
        "https://hooks\\.slack\\.com/services/",
        "$ansible_vault",
        "<input",
    ];

    if LITERAL_MARKERS.iter().any(|needle| normalized_pattern.contains(needle)) {
        return true;
    }

    if normalized_pattern.contains("xox[pbarose]") || normalized_pattern.contains("xoxe-\\d-") {
        return true;
    }

    let has_pem_escaped_space = normalized_pattern.contains("-----begin\\s")
        && normalized_pattern.contains("private\\skey")
        && normalized_pattern.contains("-----end\\s");
    let has_pem_literal_space = normalized_pattern.contains("-----begin\\ ")
        && normalized_pattern.contains("private\\ key")
        && normalized_pattern.contains("-----end\\ ");
    has_pem_escaped_space || has_pem_literal_space
}

#[cfg(any(feature = "__scanner-internals", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum GuardAtom {
    ExactBytes(Box<[u8]>),
    /// Lowercase ASCII needle (length >= 3, at least one ASCII letter) and preferred anchor index.
    AsciiCaseInsensitive {
        needle: Box<[u8]>,
        anchor_idx: usize,
    },
    /// 1..=3 distinct non-alphanumeric ASCII bytes where at least one must occur.
    AnyOfBytes {
        bytes: [u8; 3],
        len: u8,
    },
}

#[cfg(any(feature = "__scanner-internals", test))]
impl GuardAtom {
    fn from_ascii_ci(lower: Vec<u8>) -> Self {
        // Anchor on a non-alphanumeric punctuation byte if present, otherwise the rarest ASCII
        // letter to maximize SIMD skip distance.
        let anchor_idx = lower
            .iter()
            .enumerate()
            .min_by_key(|&(_, &b)| ascii_byte_frequency_rank(b))
            .map_or(0, |(idx, _)| idx);
        Self::AsciiCaseInsensitive { needle: lower.into_boxed_slice(), anchor_idx }
    }

    fn selectivity_rank(&self) -> (u8, usize) {
        match self {
            Self::ExactBytes(bytes) if bytes.len() >= 2 => (0, usize::MAX - bytes.len()),
            Self::AsciiCaseInsensitive { needle, .. } => (1, usize::MAX - needle.len()),
            Self::ExactBytes(_) => (2, 0),
            Self::AnyOfBytes { len, .. } => (3, usize::from(*len)),
        }
    }

    fn is_useful(&self) -> bool {
        match self {
            Self::ExactBytes(bytes) => {
                bytes.len() >= 2
                    || bytes
                        .first()
                        .is_some_and(|b| !b.is_ascii_alphanumeric() && !b.is_ascii_whitespace())
            }
            Self::AsciiCaseInsensitive { needle, .. } => {
                needle.len() >= 3 && needle.iter().any(u8::is_ascii_alphabetic)
            }
            Self::AnyOfBytes { bytes, len } => {
                *len >= 1
                    && *len <= 3
                    && bytes[..usize::from(*len)].iter().all(|b| {
                        b.is_ascii() && !b.is_ascii_alphanumeric() && !b.is_ascii_whitespace()
                    })
            }
        }
    }

    #[cfg(feature = "__scanner-internals")]
    #[inline]
    fn matches(&self, haystack: &[u8]) -> bool {
        match self {
            Self::ExactBytes(needle) => match needle.len() {
                0 => true,
                1 => memchr::memchr(needle[0], haystack).is_some(),
                _ => memchr::memmem::find(haystack, needle).is_some(),
            },
            Self::AsciiCaseInsensitive { needle, anchor_idx } => {
                let len = needle.len();
                if haystack.len() < len {
                    return false;
                }
                let anchor_idx = *anchor_idx;
                let anchor = needle[anchor_idx];
                let end_limit = haystack.len() - (len - 1 - anchor_idx);
                let search = &haystack[anchor_idx..end_limit];
                if anchor.is_ascii_lowercase() {
                    let upper = anchor.to_ascii_uppercase();
                    let mut offset = 0;
                    while let Some(rel) = memchr::memchr2(anchor, upper, &search[offset..]) {
                        let start = offset + rel;
                        if haystack[start..start + len].eq_ignore_ascii_case(needle) {
                            return true;
                        }
                        offset = start + 1;
                    }
                    false
                } else {
                    let mut offset = 0;
                    while let Some(rel) = memchr::memchr(anchor, &search[offset..]) {
                        let start = offset + rel;
                        if haystack[start..start + len].eq_ignore_ascii_case(needle) {
                            return true;
                        }
                        offset = start + 1;
                    }
                    false
                }
            }
            Self::AnyOfBytes { bytes, len } => match *len {
                1 => memchr::memchr(bytes[0], haystack).is_some(),
                2 => memchr::memchr2(bytes[0], bytes[1], haystack).is_some(),
                3 => memchr::memchr3(bytes[0], bytes[1], bytes[2], haystack).is_some(),
                _ => true,
            },
        }
    }

    #[cfg(all(test, not(feature = "__scanner-internals")))]
    fn matches(&self, haystack: &[u8]) -> bool {
        match self {
            Self::ExactBytes(needle) => {
                needle.is_empty() || haystack.windows(needle.len()).any(|w| w == &**needle)
            }
            Self::AsciiCaseInsensitive { needle, .. } => {
                needle.is_empty()
                    || haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
            }
            Self::AnyOfBytes { bytes, len } => {
                let set = &bytes[..usize::from(*len)];
                haystack.iter().any(|b| set.contains(b))
            }
        }
    }
}

#[cfg(any(feature = "__scanner-internals", test))]
fn ascii_byte_frequency_rank(byte: u8) -> u8 {
    if !byte.is_ascii_alphanumeric() {
        return 0;
    }
    match byte {
        b'q' | b'z' | b'x' | b'j' => 1,
        b'v' | b'k' | b'w' | b'y' | b'f' | b'b' => 2,
        b'g' | b'h' | b'm' | b'p' | b'u' | b'c' | b'd' => 3,
        b'0'..=b'9' => 4,
        _ => 5,
    }
}

#[cfg(any(feature = "__scanner-internals", test))]
#[derive(Clone, Default, Debug)]
struct ConfirmationGuard {
    atoms: Box<[GuardAtom]>,
}

#[cfg(any(feature = "__scanner-internals", test))]
impl ConfirmationGuard {
    #[inline]
    fn matches(&self, haystack: &[u8]) -> bool {
        self.atoms.iter().all(|atom| atom.matches(haystack))
    }
}

#[cfg(any(feature = "__scanner-internals", test))]
fn extract_confirmation_guard(hir: &regex_syntax::hir::Hir) -> ConfirmationGuard {
    use regex_syntax::hir::{Class, Hir, HirKind};

    #[derive(Clone, Copy)]
    enum SingleByteToken {
        Exact(u8),
        AsciiCi(u8), // lowercase ASCII letter b'a'..=b'z'
        AnyOf([u8; 3], u8),
    }

    fn classify_class(class: &Class) -> Option<SingleByteToken> {
        let mut bytes = [0u8; 3];
        let mut len = 0usize;
        match class {
            Class::Bytes(cls) => {
                for range in cls.iter() {
                    let count = usize::from(range.end() - range.start()) + 1;
                    if len + count > 3 {
                        return None;
                    }
                    for b in range.start()..=range.end() {
                        bytes[len] = b;
                        len += 1;
                    }
                }
            }
            Class::Unicode(cls) => {
                // Only pure-ASCII classes are eligible; Unicode folding can include non-ASCII
                // code points (e.g. U+212A Kelvin K or U+017F long-s) which must never be pruned.
                for range in cls.iter() {
                    if range.end() > '\x7f' {
                        return None;
                    }
                    let start = range.start() as u8;
                    let end = range.end() as u8;
                    let count = usize::from(end - start) + 1;
                    if len + count > 3 {
                        return None;
                    }
                    for b in start..=end {
                        bytes[len] = b;
                        len += 1;
                    }
                }
            }
        }
        match len {
            1 => Some(SingleByteToken::Exact(bytes[0])),
            2 => {
                if bytes[0].is_ascii_uppercase() && bytes[1] == bytes[0].to_ascii_lowercase() {
                    Some(SingleByteToken::AsciiCi(bytes[1]))
                } else {
                    Some(SingleByteToken::AnyOf(bytes, 2))
                }
            }
            3 => Some(SingleByteToken::AnyOf(bytes, 3)),
            _ => None,
        }
    }

    fn flatten_concat<'a>(hir: &'a Hir, out: &mut Vec<&'a Hir>) {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Capture(cap) => flatten_concat(&cap.sub, out),
            HirKind::Concat(parts) => {
                for part in parts {
                    flatten_concat(part, out);
                }
            }
            HirKind::Repetition(rep) if rep.min == 1 && rep.max == Some(1) => {
                flatten_concat(&rep.sub, out);
            }
            _ => out.push(hir),
        }
    }

    fn atom_implied_by(needle: &GuardAtom, haystack_atom: &GuardAtom) -> bool {
        if needle == haystack_atom {
            return true;
        }
        match (needle, haystack_atom) {
            (GuardAtom::ExactBytes(n), GuardAtom::ExactBytes(h)) => {
                !n.is_empty() && h.windows(n.len()).any(|w| w == &**n)
            }
            (GuardAtom::AsciiCaseInsensitive { needle: n, .. }, GuardAtom::ExactBytes(h)) => {
                !n.is_empty() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
            }
            (
                GuardAtom::AsciiCaseInsensitive { needle: n, .. },
                GuardAtom::AsciiCaseInsensitive { needle: h, .. },
            ) => !n.is_empty() && h.windows(n.len()).any(|w| w == &**n),
            _ => false,
        }
    }

    fn extract_small_punct_set(atoms: &[GuardAtom]) -> Option<Vec<u8>> {
        let mut best: Option<Vec<u8>> = None;
        for atom in atoms {
            let candidate = match atom {
                GuardAtom::ExactBytes(bytes) => bytes
                    .iter()
                    .copied()
                    .find(|b| {
                        b.is_ascii() && !b.is_ascii_alphanumeric() && !b.is_ascii_whitespace()
                    })
                    .map(|b| vec![b]),
                GuardAtom::AnyOfBytes { bytes, len } => {
                    let slice = &bytes[..usize::from(*len)];
                    slice
                        .iter()
                        .all(|b| {
                            b.is_ascii() && !b.is_ascii_alphanumeric() && !b.is_ascii_whitespace()
                        })
                        .then(|| slice.to_vec())
                }
                GuardAtom::AsciiCaseInsensitive { needle, .. } => needle
                    .iter()
                    .copied()
                    .find(|b| {
                        b.is_ascii() && !b.is_ascii_alphanumeric() && !b.is_ascii_whitespace()
                    })
                    .map(|b| vec![b]),
            };
            if let Some(set) = candidate
                && best.as_ref().is_none_or(|prev| set.len() < prev.len())
            {
                best = Some(set);
            }
        }
        best
    }

    fn extract_atoms(hir: &Hir) -> Vec<GuardAtom> {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => Vec::new(),
            HirKind::Literal(lit) => {
                if lit.0.is_empty() {
                    Vec::new()
                } else {
                    vec![GuardAtom::ExactBytes(lit.0.clone())]
                }
            }
            HirKind::Class(cls) => match classify_class(cls) {
                Some(SingleByteToken::Exact(b)) => vec![GuardAtom::ExactBytes(Box::new([b]))],
                Some(SingleByteToken::AnyOf(bytes, len)) => {
                    vec![GuardAtom::AnyOfBytes { bytes, len }]
                }
                Some(SingleByteToken::AsciiCi(_)) | None => Vec::new(),
            },
            HirKind::Capture(cap) => extract_atoms(&cap.sub),
            HirKind::Repetition(rep) => {
                if rep.min >= 1 {
                    extract_atoms(&rep.sub)
                } else {
                    Vec::new()
                }
            }
            HirKind::Concat(_) => {
                let mut flat = Vec::new();
                flatten_concat(hir, &mut flat);
                let mut atoms = Vec::new();
                let mut exact_run: Vec<u8> = Vec::new();
                let mut ci_run: Vec<u8> = Vec::new();
                let mut ci_has_folded = false;

                let flush_exact = |exact_run: &mut Vec<u8>, atoms: &mut Vec<GuardAtom>| {
                    if !exact_run.is_empty() {
                        atoms.push(GuardAtom::ExactBytes(
                            std::mem::take(exact_run).into_boxed_slice(),
                        ));
                    }
                };
                let flush_ci =
                    |ci_run: &mut Vec<u8>, ci_has_folded: &mut bool, atoms: &mut Vec<GuardAtom>| {
                        if *ci_has_folded && ci_run.len() >= 3 {
                            atoms.push(GuardAtom::from_ascii_ci(std::mem::take(ci_run)));
                        } else {
                            ci_run.clear();
                        }
                        *ci_has_folded = false;
                    };

                for part in flat {
                    match part.kind() {
                        HirKind::Literal(lit) => {
                            exact_run.extend_from_slice(&lit.0);
                            if lit.0.is_ascii() {
                                for &b in &lit.0 {
                                    ci_run.push(b.to_ascii_lowercase());
                                }
                            } else {
                                flush_ci(&mut ci_run, &mut ci_has_folded, &mut atoms);
                            }
                        }
                        HirKind::Class(cls) => match classify_class(cls) {
                            Some(SingleByteToken::Exact(b)) => {
                                exact_run.push(b);
                                if b.is_ascii() {
                                    ci_run.push(b.to_ascii_lowercase());
                                } else {
                                    flush_ci(&mut ci_run, &mut ci_has_folded, &mut atoms);
                                }
                            }
                            Some(SingleByteToken::AsciiCi(lower)) => {
                                flush_exact(&mut exact_run, &mut atoms);
                                ci_run.push(lower);
                                ci_has_folded = true;
                            }
                            Some(SingleByteToken::AnyOf(bytes, len)) => {
                                flush_exact(&mut exact_run, &mut atoms);
                                flush_ci(&mut ci_run, &mut ci_has_folded, &mut atoms);
                                atoms.push(GuardAtom::AnyOfBytes { bytes, len });
                            }
                            None => {
                                flush_exact(&mut exact_run, &mut atoms);
                                flush_ci(&mut ci_run, &mut ci_has_folded, &mut atoms);
                            }
                        },
                        _ => {
                            flush_exact(&mut exact_run, &mut atoms);
                            flush_ci(&mut ci_run, &mut ci_has_folded, &mut atoms);
                            atoms.extend(extract_atoms(part));
                        }
                    }
                }
                flush_exact(&mut exact_run, &mut atoms);
                flush_ci(&mut ci_run, &mut ci_has_folded, &mut atoms);
                atoms
            }
            HirKind::Alternation(alts) => {
                if alts.is_empty() {
                    return Vec::new();
                }
                let branch_atoms: Vec<Vec<GuardAtom>> = alts.iter().map(extract_atoms).collect();
                if branch_atoms.iter().any(Vec::is_empty) {
                    return Vec::new();
                }
                let mut common = Vec::new();
                for atom in &branch_atoms[0] {
                    if branch_atoms[1..]
                        .iter()
                        .all(|other| other.iter().any(|cand| atom_implied_by(atom, cand)))
                    {
                        common.push(atom.clone());
                    }
                }
                // Check common non-alphanumeric ASCII byte set union (<= 3 bytes) across branches,
                // e.g. `(?:=|:=|:)` -> `{b':', b'='}`.
                let mut union_bytes = Vec::new();
                let mut all_have_punct = true;
                for atoms in &branch_atoms {
                    let Some(set) = extract_small_punct_set(atoms) else {
                        all_have_punct = false;
                        break;
                    };
                    for b in set {
                        if !union_bytes.contains(&b) {
                            union_bytes.push(b);
                        }
                    }
                    if union_bytes.len() > 3 {
                        all_have_punct = false;
                        break;
                    }
                }
                if all_have_punct && !union_bytes.is_empty() && union_bytes.len() <= 3 {
                    union_bytes.sort_unstable();
                    let mut buf = [0u8; 3];
                    for (i, &b) in union_bytes.iter().enumerate() {
                        buf[i] = b;
                    }
                    common.push(GuardAtom::AnyOfBytes { bytes: buf, len: union_bytes.len() as u8 });
                }
                common
            }
        }
    }

    let mut atoms: Vec<GuardAtom> =
        extract_atoms(hir).into_iter().filter(GuardAtom::is_useful).collect();
    atoms.sort_by_key(GuardAtom::selectivity_rank);
    let mut selected: Vec<GuardAtom> = Vec::with_capacity(3);
    for atom in atoms {
        if selected.iter().any(|existing| atom_implied_by(&atom, existing)) {
            continue;
        }
        selected.push(atom);
        if selected.len() == 3 {
            break;
        }
    }
    ConfirmationGuard { atoms: selected.into_boxed_slice() }
}

#[cfg(any(feature = "__scanner-internals", test))]
#[derive(Clone)]
struct ConfirmationLengths {
    prefix_stable: bool,
    /// When true, no match consumes a newline and then any further byte.
    line_restart_safe: bool,
    /// When true, the regex contains an assertion that inspects bytes at or after its offset.
    has_right_boundary_assertion: bool,
    safe_tail: Option<usize>,
    full_match: Option<usize>,
    guard: ConfirmationGuard,
}

#[cfg(any(feature = "__scanner-internals", test))]
impl Default for ConfirmationLengths {
    fn default() -> Self {
        Self {
            prefix_stable: false,
            line_restart_safe: false,
            has_right_boundary_assertion: true,
            safe_tail: None,
            full_match: None,
            guard: ConfirmationGuard::default(),
        }
    }
}

#[cfg(any(feature = "__scanner-internals", test))]
fn confirmation_maximum_lengths(regex: &Regex) -> ConfirmationLengths {
    fn compute(regex: &Regex) -> Option<ConfirmationLengths> {
        let hir = regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(regex.as_str())
            .ok()?;
        #[derive(Clone, Copy, Default)]
        struct NewlineShape {
            consumes_newline: bool,
            newline_has_suffix: bool,
        }
        fn can_consume_nonempty(hir: &regex_syntax::hir::Hir) -> bool {
            hir.properties().maximum_len().is_none_or(|length| length > 0)
        }
        fn newline_shape(hir: &regex_syntax::hir::Hir) -> NewlineShape {
            use regex_syntax::hir::{Class, HirKind};
            match hir.kind() {
                HirKind::Empty | HirKind::Look(_) => NewlineShape::default(),
                HirKind::Literal(literal) => {
                    let newline = literal.0.iter().position(|byte| *byte == b'\n');
                    NewlineShape {
                        consumes_newline: newline.is_some(),
                        newline_has_suffix: newline
                            .is_some_and(|index| index + 1 < literal.0.len()),
                    }
                }
                HirKind::Class(class) => {
                    let consumes_newline = match class {
                        Class::Bytes(class) => {
                            class.iter().any(|range| range.start() <= b'\n' && b'\n' <= range.end())
                        }
                        Class::Unicode(class) => {
                            class.iter().any(|range| range.start() <= '\n' && '\n' <= range.end())
                        }
                    };
                    NewlineShape { consumes_newline, newline_has_suffix: false }
                }
                HirKind::Capture(capture) => newline_shape(&capture.sub),
                HirKind::Alternation(parts) => {
                    parts.iter().fold(NewlineShape::default(), |shape, part| {
                        let part = newline_shape(part);
                        NewlineShape {
                            consumes_newline: shape.consumes_newline || part.consumes_newline,
                            newline_has_suffix: shape.newline_has_suffix || part.newline_has_suffix,
                        }
                    })
                }
                HirKind::Concat(parts) => {
                    let mut shape = NewlineShape::default();
                    let mut suffix_can_consume = false;
                    for part in parts.iter().rev() {
                        let part_shape = newline_shape(part);
                        shape.newline_has_suffix |= part_shape.newline_has_suffix
                            || (part_shape.consumes_newline && suffix_can_consume);
                        shape.consumes_newline |= part_shape.consumes_newline;
                        suffix_can_consume |= can_consume_nonempty(part);
                    }
                    shape
                }
                HirKind::Repetition(repetition) => {
                    let sub = newline_shape(&repetition.sub);
                    let repeats = repetition.max.is_none_or(|maximum| maximum > 1);
                    NewlineShape {
                        consumes_newline: repetition.max != Some(0) && sub.consumes_newline,
                        newline_has_suffix: sub.newline_has_suffix
                            || (sub.consumes_newline
                                && repeats
                                && can_consume_nonempty(&repetition.sub)),
                    }
                }
            }
        }
        use regex_syntax::hir::{Class, HirKind, Look};
        let looks = hir.properties().look_set();
        let has_right_boundary_assertion = !looks.is_empty()
            && looks.iter().any(|look| !matches!(look, Look::Start | Look::StartLF));
        // SearchFrom only handles consuming matches; empty-match iteration keeps the
        // regex crate's own handling of UTF-8 boundaries and repeated empty matches.
        if !hir.properties().minimum_len().is_some_and(|length| length > 0) {
            return Some(ConfirmationLengths {
                has_right_boundary_assertion,
                ..Default::default()
            });
        }
        // With no assertions, removing bytes after an indexed consuming match
        // cannot introduce a new accepting path or invalidate that match. Parse
        // with the same Unicode default as RuleSyntax::build_regex; inline flags
        // remain in regex.as_str() and are interpreted by this parser.
        let prefix_stable = looks.is_empty();
        let line_restart_safe = !newline_shape(&hir).newline_has_suffix;
        let guard = extract_confirmation_guard(&hir);
        if let Some(maximum_len) = hir.properties().maximum_len() {
            return Some(ConfirmationLengths {
                prefix_stable,
                line_restart_safe,
                has_right_boundary_assertion,
                safe_tail: Some(maximum_len),
                full_match: Some(maximum_len),
                guard,
            });
        }
        // A delimiter-terminated character run cannot grow across its literal
        // suffix. This covers unbounded hostname labels while excluding greedy
        // wildcards and alternatives that can change earlier matches at EOF.
        fn flatten<'a>(
            hir: &'a regex_syntax::hir::Hir,
            nodes: &mut Vec<&'a regex_syntax::hir::Hir>,
        ) {
            use regex_syntax::hir::HirKind;
            match hir.kind() {
                HirKind::Capture(capture) => flatten(&capture.sub, nodes),
                HirKind::Concat(parts) => parts.iter().for_each(|part| flatten(part, nodes)),
                _ => nodes.push(hir),
            }
        }
        let mut nodes = Vec::new();
        flatten(&hir, &mut nodes);
        let consuming: Vec<_> =
            nodes.iter().filter(|node| !matches!(node.kind(), HirKind::Look(_))).collect();
        if let [run, suffix, rest @ ..] = consuming.as_slice()
            && let HirKind::Repetition(repetition) = run.kind()
            && repetition.min > 0
            && repetition.max.is_none()
            && let HirKind::Class(class) = repetition.sub.kind()
            && let HirKind::Literal(literal) = suffix.kind()
            && let Some(&delimiter) = literal.0.first()
            && delimiter.is_ascii()
            && !nodes.iter().any(|node| {
                matches!(node.kind(), HirKind::Look(Look::End | Look::EndLF | Look::EndCRLF))
            })
        {
            let consumes_delimiter = match class {
                Class::Bytes(class) => {
                    class.iter().any(|range| range.start() <= delimiter && delimiter <= range.end())
                }
                Class::Unicode(class) => class.iter().any(|range| {
                    range.start() <= char::from(delimiter) && char::from(delimiter) <= range.end()
                }),
            };
            if !consumes_delimiter {
                let mut maximum_len = suffix.properties().maximum_len()?;
                for node in rest {
                    maximum_len = maximum_len.checked_add(node.properties().maximum_len()?)?;
                }
                return Some(ConfirmationLengths {
                    prefix_stable,
                    line_restart_safe,
                    has_right_boundary_assertion,
                    safe_tail: Some(maximum_len),
                    full_match: None,
                    guard,
                });
            }
        }
        Some(ConfirmationLengths {
            prefix_stable,
            line_restart_safe,
            has_right_boundary_assertion,
            guard,
            ..Default::default()
        })
    }
    compute(regex).unwrap_or_default()
}

#[cfg(test)]
mod test_vectorscan {
    use std::{
        fs,
        path::Path,
        time::{Duration, SystemTime},
    };

    use super::*;
    use crate::{Confidence, rules::Rules};

    fn write_private_cache_fixture(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
        #[cfg(windows)]
        let mut file = cache_security_windows::create_file(path)?;
        #[cfg(not(windows))]
        let mut file = {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // Avoid group-writable fixtures under a permissive test-process umask.
                options.mode(0o600);
            }
            options.open(path)?
        };
        file.write_all(contents.as_ref())?;
        Ok(())
    }

    fn native_fixture_rule(id: &str, pattern: &str) -> Arc<Rule> {
        Arc::new(Rule::new(crate::RuleSyntax::new(id, "Native refinement fixture", pattern)))
    }

    fn native_fixture_pattern(pattern: &str, flags: Flag, id: u32) -> Pattern {
        Pattern::new(pattern.as_bytes().to_vec(), flags, Some(id))
    }

    #[test]
    fn native_refinement_resplits_the_failing_variant_with_shared_rule_ids() {
        let source = r"\A(?:a{2}|b)(?:c{1}|d)\z";
        let initial = split_pattern(source, MAX_NATIVE_PATTERN_VARIANTS).unwrap();
        assert_eq!(initial.len(), 2);
        let replacements = split_pattern(&initial[1], MAX_NATIVE_PATTERN_VARIANTS - 1).unwrap();
        assert_eq!(replacements.len(), 2);
        let rules = [native_fixture_rule("kept", "keep"), native_fixture_rule("split", source)];
        let mut attempts = 0;
        let (_, replay) = compile_vectorscan_database_with(&rules, |patterns| {
            attempts += 1;
            assert_eq!(patterns[0], native_fixture_pattern("keep", Flag::default(), 0));
            match attempts {
                1 => {
                    assert_eq!(patterns.len(), 2);
                    assert_eq!(patterns[1], native_fixture_pattern(source, Flag::default(), 1));
                    Err(VectorscanError::HyperscanCompile("Pattern is too large".into(), 1))
                }
                2 => {
                    assert_eq!(
                        &patterns[1..],
                        initial
                            .iter()
                            .map(|pattern| native_fixture_pattern(pattern, Flag::SINGLEMATCH, 1))
                            .collect::<Vec<_>>()
                    );
                    // Error positions are expression indexes: index 2 is variant 1
                    // of rule 1, not rule 2 or the first variant sharing ID 1.
                    Err(VectorscanError::HyperscanCompile("Pattern is too large".into(), 2))
                }
                3 => {
                    let expected = std::iter::once(&initial[0])
                        .chain(replacements.iter())
                        .map(|pattern| native_fixture_pattern(pattern, Flag::SINGLEMATCH, 1))
                        .collect::<Vec<_>>();
                    assert_eq!(&patterns[1..], expected);
                    BlockDatabase::new(patterns)
                }
                _ => panic!("native refinement did not terminate"),
            }
        })
        .unwrap();
        assert_eq!(attempts, 3);
        assert_eq!(replay, vec![false, true]);
    }

    #[test]
    fn native_refinement_demotes_all_variants_after_a_non_size_compile_failure() {
        let source = r"\A(?:a{2}|b)(?:c{1}|d)\z";
        let variants = split_pattern(source, MAX_NATIVE_PATTERN_VARIANTS).unwrap();
        let rules = [native_fixture_rule("kept", "keep"), native_fixture_rule("demoted", source)];
        let mut attempts = 0;
        let (_, replay) = compile_vectorscan_database_with(&rules, |patterns| {
            attempts += 1;
            assert_eq!(patterns[0], native_fixture_pattern("keep", Flag::default(), 0));
            match attempts {
                1 => Err(VectorscanError::HyperscanCompile("Pattern is too large".into(), 1)),
                2 => {
                    assert_eq!(
                        &patterns[1..],
                        variants
                            .iter()
                            .map(|pattern| native_fixture_pattern(pattern, Flag::SINGLEMATCH, 1))
                            .collect::<Vec<_>>()
                    );
                    Err(VectorscanError::HyperscanCompile("Unsupported expression".into(), 2))
                }
                3 => {
                    assert_eq!(patterns.len(), 2);
                    assert_eq!(
                        patterns[1],
                        native_fixture_pattern(source, Flag::PREFILTER | Flag::SINGLEMATCH, 1)
                    );
                    BlockDatabase::new(patterns)
                }
                _ => panic!("native demotion did not terminate"),
            }
        })
        .unwrap();
        assert_eq!(attempts, 3);
        assert_eq!(replay, vec![false, true]);
    }

    #[test]
    fn native_refinement_caps_the_total_variants_before_demoting() {
        let alternatives = (1..=MAX_NATIVE_PATTERN_VARIANTS)
            .map(|count| format!("a{{{count}}}"))
            .collect::<Vec<_>>()
            .join("|");
        let source = format!(r"\A(?:{alternatives})(?:x{{1}}|y)\z");
        let variants = split_pattern(&source, MAX_NATIVE_PATTERN_VARIANTS).unwrap();
        assert_eq!(variants.len(), MAX_NATIVE_PATTERN_VARIANTS);
        assert!(split_pattern(&variants[0], 2).is_some(), "more splitting is possible without cap");
        let rules = [native_fixture_rule("capped", &source)];
        let mut attempts = 0;
        let (_, replay) = compile_vectorscan_database_with(&rules, |patterns| {
            attempts += 1;
            match attempts {
                1 => Err(VectorscanError::HyperscanCompile("Pattern is too large".into(), 0)),
                2 => {
                    assert_eq!(
                        patterns,
                        variants
                            .iter()
                            .map(|pattern| native_fixture_pattern(pattern, Flag::SINGLEMATCH, 0))
                            .collect::<Vec<_>>()
                    );
                    Err(VectorscanError::HyperscanCompile("Pattern is too large".into(), 0))
                }
                3 => {
                    assert_eq!(
                        patterns,
                        vec![native_fixture_pattern(
                            &source,
                            Flag::PREFILTER | Flag::SINGLEMATCH,
                            0
                        )]
                    );
                    BlockDatabase::new(patterns)
                }
                _ => panic!("native variant cap did not terminate refinement"),
            }
        })
        .unwrap();
        assert_eq!(attempts, 3);
        assert_eq!(replay, vec![true]);
    }

    #[test]
    fn path_only_rules_use_static_confidence_and_preserve_hidden_helpers() {
        use crate::BetterleaksExpr as Expr;

        let rule = |id: &str, configured: Confidence, helper: bool, discard: bool| {
            let mut syntax = crate::RuleSyntax::new(id, "Path-only static confidence", "unused");
            syntax.confidence = configured;
            syntax.path = Some(r"(?:^|/)credential\.env$".into());
            syntax.betterleaks_path_only = true;
            syntax.betterleaks_filter = Some(Expr::Sequence {
                nodes: vec![
                    Expr::Call {
                        callee: Box::new(Expr::Identifier { value: "setConfidence".into() }),
                        arguments: vec![Expr::String {
                            value: if configured == Confidence::Low { "high" } else { "low" }
                                .into(),
                        }],
                    },
                    Expr::Bool { value: discard },
                ],
            });
            let mut rule = Rule::new(syntax);
            rule.set_runtime_confidence_filter(Confidence::Medium, helper);
            rule
        };
        let database = RulesDatabase::from_rules(vec![
            rule("custom.low", Confidence::Low, false, false),
            rule("custom.high", Confidence::High, false, false),
            rule("custom.helper", Confidence::Low, true, false),
            rule("custom.rejected", Confidence::High, false, true),
        ])
        .unwrap();
        assert!(database.has_path_only_rules());
        for _ in 0..2 {
            let matches =
                database.path_only_rules_for_source("config/credential.env", None, b"").unwrap();
            assert_eq!(matches.len(), 2);
            for (index, matched) in &matches {
                assert!(Arc::ptr_eq(matched, &database.get_rule(*index).unwrap()));
            }
            let high = &matches.iter().find(|(_, rule)| rule.id() == "custom.high").unwrap().1;
            assert_eq!(high.confidence(), Confidence::High);
            assert!(high.visible());
            let helper = &matches.iter().find(|(_, rule)| rule.id() == "custom.helper").unwrap().1;
            assert_eq!(helper.confidence(), Confidence::Low);
            assert!(!helper.visible());
        }
        assert!(
            database.path_only_rules_for_source("config/other.env", None, b"").unwrap().is_empty()
        );
    }

    #[test]
    fn source_attribute_keys_include_prefilter_and_finding_filters_and_dynamic_keys() {
        let expression = |source: &str| {
            let validation: crate::Validation = serde_json::from_value(serde_json::json!({
                "type":"Betterleaks", "content":{"expression":source}
            }))
            .unwrap();
            let crate::Validation::Betterleaks(validation) = validation else { unreachable!() };
            validation.expression
        };
        for (filter, expected) in [
            ("attributes[\"git.message\"] == \"ignore\"", vec!["git.date", "git.message", "path"]),
            (
                "let key = \"git.message\"; attributes[key] == \"ignore\"",
                vec!["*", "git.date", "path"],
            ),
            ("attributes != {}", vec!["*", "git.date", "path"]),
        ] {
            let mut rule = crate::RuleSyntax::new("custom.metadata", "Metadata", "(secret)");
            rule.betterleaks_filter = Some(expression(filter));
            let database = RulesDatabase::from_rules_with_betterleaks_prefilter(
                vec![Rule::new(rule)],
                Some(expression("attributes[\"git.date\"] == \"ignore\"")),
            )
            .unwrap();
            assert_eq!(
                database.source_attribute_keys(),
                expected.into_iter().map(str::to_owned).collect()
            );
        }
        let collection = crate::defaults::get_builtin_rules(None).unwrap();
        let database = RulesDatabase::from_rule_collection(collection).unwrap();
        assert_eq!(
            database.source_attribute_keys(),
            std::collections::BTreeSet::from(["path".into()])
        );
    }

    #[test]
    pub fn test_vectorscan_sanity() -> Result<()> {
        use kingfisher_vectorscan::{BlockDatabase, BlockScanner, Pattern, Scan};
        let input = b"some test data for vectorscan";
        let pattern = Pattern::new(b"test".to_vec(), Flag::CASELESS | Flag::SOM_LEFTMOST, None);
        let db: BlockDatabase = BlockDatabase::new(vec![pattern])?;
        let mut scanner = BlockScanner::new(&db)?;
        let mut matches: Vec<(u64, u64)> = vec![];
        scanner.scan(input, |id: u32, from: u64, to: u64, _flags: u32| {
            println!("found pattern #{} @ [{}, {})", id, from, to);
            matches.push((from, to));
            Scan::Continue
        })?;
        assert_eq!(matches, vec![(5, 9)]);
        Ok(())
    }

    #[test]
    fn database_constructors_retain_literal_array_roots_and_allow_cloned_ast_fallback() -> Result<()>
    {
        let array = || BetterleaksExpr::Array {
            nodes: vec![BetterleaksExpr::String { value: "retained".into() }],
        };
        let mut syntax = crate::RuleSyntax::new("custom.literal-array", "Literal array", "token");
        syntax.betterleaks_filter = Some(BetterleaksExpr::Binary {
            operator: "==".into(),
            left: Box::new(array()),
            right: Box::new(array()),
        });
        let check = |database: RulesDatabase| -> Result<()> {
            let mut external = database.get_rule(0).unwrap();
            // One Arc belongs to the database, one to its filter engine, and one to this caller.
            assert_eq!(Arc::strong_count(&external), 3);
            assert!(crate::betterleaks_filter::evaluate_prefilter_with_engine(
                external.betterleaks_filter().unwrap(),
                "",
                &database.betterleaks_filter_engine,
            )?);
            let BetterleaksExpr::Binary { left, .. } =
                Arc::make_mut(&mut external).syntax.betterleaks_filter.as_mut().unwrap()
            else {
                unreachable!()
            };
            let BetterleaksExpr::Array { nodes } = left.as_mut() else { unreachable!() };
            nodes[0] = BetterleaksExpr::String { value: "changed".into() };
            assert!(!crate::betterleaks_filter::evaluate_prefilter_with_engine(
                external.betterleaks_filter().unwrap(),
                "",
                &database.betterleaks_filter_engine,
            )?);
            assert!(crate::betterleaks_filter::evaluate_prefilter_with_engine(
                database.get_rule(0).unwrap().betterleaks_filter().unwrap(),
                "",
                &database.betterleaks_filter_engine,
            )?);
            drop(database);
            assert!(Arc::get_mut(&mut external).is_some());
            Ok(())
        };
        check(RulesDatabase::from_rules(vec![Rule::new(syntax.clone())])?)?;
        let cache_dir = env::temp_dir()
            .join(format!("kingfisher-literal-array-cache-test-{}", uuid::Uuid::new_v4()));
        let cache = RuleCacheConfig::new(&cache_dir);
        for expected_status in [RuleCacheStatus::Stored, RuleCacheStatus::Loaded] {
            let database =
                RulesDatabase::from_rules_with_cache(vec![Rule::new(syntax.clone())], &cache)?;
            assert_eq!(database.cache_status(), expected_status);
            check(database)?;
        }
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn cached_vectorscan_database_round_trips() -> Result<()> {
        use kingfisher_vectorscan::{BlockScanner, Scan};

        let yaml = br#"
rules:
  - id: demo.secret
    name: Demo Secret
    pattern: "demo_[0-9]{4}"
    confidence: low
"#;
        let rules = Rules::from_paths_and_contents(
            [(Path::new("demo.yml"), yaml.as_slice())],
            Confidence::Low,
        )?;
        let rule_vec: Vec<Rule> = rules.into_iter().map(Rule::new).collect();
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        let cache = RuleCacheConfig::new(&cache_dir);

        let db = RulesDatabase::from_rules_with_cache(rule_vec.clone(), &cache)?;
        assert_eq!(db.num_rules(), 1);
        assert_eq!(db.cache_status(), RuleCacheStatus::Stored);
        assert!(!db.uses_vectorscan_prefilter(0));
        let entries = fs::read_dir(&cache_dir)?.count();
        assert_eq!(entries, 1);
        let cache_path = cache_dir.join(format!("{}.vscdb", compute_rule_cache_key(&rule_vec)));
        let old_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        fs::File::options()
            .write(true)
            .open(&cache_path)?
            .set_times(fs::FileTimes::new().set_modified(old_time))?;
        let before = fs::metadata(&cache_path)?.modified()?;

        let cached_db = RulesDatabase::from_rules_with_cache(rule_vec, &cache)?;
        assert_eq!(cached_db.cache_status(), RuleCacheStatus::Loaded);
        assert_eq!(fs::metadata(&cache_path)?.modified()?, before, "cache hit must not rewrite");
        assert!(!cached_db.uses_vectorscan_prefilter(0));
        let mut scanner = BlockScanner::new(cached_db.vectorscan_db())?;
        let mut matches = Vec::new();
        scanner.scan(b"token demo_1234", |id, _from, to, _flags| {
            matches.push((id, to));
            Scan::Continue
        })?;

        fs::remove_dir_all(cache_dir).ok();
        assert_eq!(matches, vec![(0, 15)]);
        Ok(())
    }

    #[test]
    fn cache_compatibility_keeps_the_exact_engine_build() {
        let target = cache_target();
        assert!(!target.contains(env::consts::OS));
        assert!(!target.contains(env::consts::FAMILY));
        let identity = cache_vectorscan_version();
        assert!(identity.starts_with(&format!(
            "binding={CACHE_VECTORSCAN_BINDING_VERSION};sys={CACHE_VECTORSCAN_SYS_VERSION};runtime="
        )));
        assert!(identity.ends_with(&kingfisher_vectorscan::version()));
    }

    #[test]
    fn cache_engine_identity_matches_exact_manifest_pins() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest: toml::Value =
            toml::from_str(&std::fs::read_to_string(directory.join("Cargo.toml")).unwrap())
                .unwrap();
        for (name, version) in [
            ("kingfisher-vectorscan", CACHE_VECTORSCAN_BINDING_VERSION),
            ("kingfisher-vectorscan-sys", CACHE_VECTORSCAN_SYS_VERSION),
        ] {
            let dependency = &manifest["dependencies"][name];
            let requirement =
                if dependency.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                    let workspace: toml::Value = toml::from_str(
                        &std::fs::read_to_string(directory.join("../../Cargo.toml")).unwrap(),
                    )
                    .unwrap();
                    workspace["workspace"]["dependencies"][name].clone()
                } else {
                    dependency.clone()
                };
            let requirement = requirement
                .as_str()
                .or_else(|| requirement.get("version").and_then(toml::Value::as_str))
                .expect("Vectorscan dependency must have an exact version");
            assert_eq!(requirement, format!("={version}"), "{name} cache identity drifted");
        }
    }

    #[test]
    fn cache_is_disabled_without_a_per_user_location() -> Result<()> {
        assert_eq!(default_rule_cache_dir_from(|_| None), None);
        let cache = RuleCacheConfig::new(PathBuf::new());
        assert!(!cache.is_enabled());
        assert_eq!(
            prune_rule_cache_at(&cache, &RuleCachePruneConfig::default(), SystemTime::now())?,
            RuleCachePruneSummary::default()
        );
        Ok(())
    }

    #[test]
    fn cache_header_length_is_bounded_before_allocation() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        let path = cache_dir.join("oversized.vscdb");
        let mut bytes = CACHE_MAGIC.to_vec();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        write_private_cache_fixture(&path, bytes)?;
        assert!(
            read_cached_vectorscan_header(&path).unwrap_err().to_string().contains("too large")
        );
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_cache_directory_compiles_without_reading_or_writing() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o777))?;
        let rule =
            Rule::new(crate::rule::RuleSyntax::new("demo.secret", "Demo Secret", "demo_[0-9]{4}"));
        let database =
            RulesDatabase::from_rules_with_cache(vec![rule], &RuleCacheConfig::new(&cache_dir))?;
        assert_eq!(database.num_rules(), 1);
        assert_eq!(database.cache_status(), RuleCacheStatus::Bypassed);
        assert_eq!(
            fs::read_dir(&cache_dir)?.count(),
            0,
            "unsafe directory must receive no compiled bytecode"
        );
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cache_rejects_symlinks_and_writable_entries() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        assert_eq!(fs::metadata(&cache_dir)?.permissions().mode() & 0o777, 0o700);
        let target = cache_dir.join("target.vscdb");
        fs::write(&target, b"untrusted database")?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o666))?;
        assert!(open_cache_file(&target).is_err());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
        let link = cache_dir.join("link.vscdb");
        symlink(&target, &link)?;
        assert!(open_cache_file(&link).is_err());
        let directory_link = cache_dir.with_extension("link");
        symlink(&cache_dir, &directory_link)?;
        assert!(verify_rule_cache_dir(&directory_link).is_err());
        fs::remove_file(directory_link)?;
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn cache_checks_database_sha256_before_native_deserialization() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        let rule =
            Rule::new(crate::rule::RuleSyntax::new("demo.secret", "Demo Secret", "demo_[0-9]{4}"));
        let rules = vec![rule];
        RulesDatabase::from_rules_with_cache(rules.clone(), &RuleCacheConfig::new(&cache_dir))?;
        let path = cache_dir.join(format!("{}.vscdb", compute_rule_cache_key(&rules)));
        let header = read_cached_vectorscan_header(&path)?;
        let mut bytes = fs::read(&path)?;
        *bytes.last_mut().expect("serialized database is not empty") ^= 1;
        fs::write(&path, bytes)?;
        assert!(
            load_cached_vectorscan_db_inner(&path, &header)
                .expect_err("corruption must be rejected")
                .to_string()
                .contains("SHA-256 mismatch")
        );
        RulesDatabase::from_rules_with_cache(rules, &RuleCacheConfig::new(&cache_dir))?;
        assert!(load_cached_vectorscan_db_inner(&path, &header).is_ok());
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn failed_cache_write_is_observable_without_preventing_compilation() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        let rule =
            Rule::new(crate::rule::RuleSyntax::new("demo.secret", "Demo Secret", "demo_[0-9]{4}"));
        let rules = vec![rule];
        let cache_path = cache_dir.join(format!("{}.vscdb", compute_rule_cache_key(&rules)));
        // A directory at the destination causes atomic publication to fail on every OS.
        fs::create_dir(&cache_path)?;
        let database =
            RulesDatabase::from_rules_with_cache(rules, &RuleCacheConfig::new(&cache_dir))?;
        assert_eq!(database.num_rules(), 1);
        assert_eq!(database.cache_status(), RuleCacheStatus::Bypassed);
        assert_eq!(
            fs::read_dir(&cache_dir)?.count(),
            1,
            "failed writes must remove their temporary file"
        );
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn oversized_database_is_rejected_before_cache_publication() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        let rule =
            Rule::new(crate::rule::RuleSyntax::new("demo.secret", "Demo Secret", "demo_[0-9]{4}"));
        let database = RulesDatabase::from_rules(vec![rule])?;
        let header = CacheHeader {
            format_version: CACHE_FORMAT_VERSION,
            cache_key: "size-test".to_owned(),
            rule_count: 1,
            vectorscan_version: cache_vectorscan_version(),
            target: cache_target(),
            database_kind: "block".to_owned(),
            database_sha256: String::new(),
            prefilter_rule_indices: Vec::new(),
            exact_superset_rule_indices: Some(Vec::new()),
        };
        // Exercise the real serializer and atomic publication path with a small
        // injected cap, avoiding a half-gigabyte test fixture on every platform.
        let error = store_cached_vectorscan_db_with_limit(
            &cache_dir.join("size-test.vscdb"),
            &header,
            database.vectorscan_db(),
            64,
        )
        .expect_err("oversized database must not be published");
        assert!(error.to_string().contains("exceeds the maximum supported size"));
        assert_eq!(fs::read_dir(&cache_dir)?.count(), 0);
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn cached_vectorscan_database_recompiles_rejected_entries() -> Result<()> {
        use kingfisher_vectorscan::{BlockScanner, HyperscanErrorCode};

        let yaml = br#"
rules:
  - id: demo.secret
    name: Demo Secret
    pattern: "demo_[0-9]{4}"
    confidence: low
"#;
        let rules = Rules::from_paths_and_contents(
            [(Path::new("demo.yml"), yaml.as_slice())],
            Confidence::Low,
        )?;
        let rule_vec: Vec<Rule> = rules.into_iter().map(Rule::new).collect();
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        let cache = RuleCacheConfig::new(&cache_dir);
        let original = RulesDatabase::from_rules_with_cache(rule_vec.clone(), &cache)?;
        let cache_path = cache_dir.join(format!("{}.vscdb", compute_rule_cache_key(&rule_vec)));
        let header = read_cached_vectorscan_header(&cache_path)?;
        let native_bytes = original.vectorscan_db().serialize()?;

        for rejection in
            ["cpu", "native-version", "binding-version", "architecture", "metadata", "prefilter"]
        {
            let mut bad_header = header.clone();
            let mut bad_native = native_bytes.clone();
            // Vectorscan 5.x serialization starts with u32 magic/version/length followed by
            // u64 platform. Alter only compatibility fields, leaving valid bytecode and CRC.
            // Assert the actual native rejection so this exercises CPU/version fallback.
            let expected_code = match rejection {
                "cpu" => {
                    bad_native[12..20].copy_from_slice(&u64::MAX.to_ne_bytes());
                    Some(HyperscanErrorCode::DbPlatformError)
                }
                "native-version" => {
                    bad_native[4..8].fill(0);
                    Some(HyperscanErrorCode::DbVersionError)
                }
                "binding-version" => {
                    // Even identical native runtime bytes from a previous binding/sys
                    // release must not bypass the deployed build identity check.
                    bad_header.vectorscan_version = format!(
                        "binding=0.1.2;sys=0.1.2;runtime={}",
                        kingfisher_vectorscan::version()
                    );
                    None
                }
                "architecture" => {
                    bad_header.target = "incompatible-architecture".to_string();
                    None
                }
                "metadata" => {
                    bad_header.format_version -= 1;
                    None
                }
                "prefilter" => {
                    bad_header.prefilter_rule_indices.push(header.rule_count);
                    None
                }
                _ => unreachable!(),
            };
            if let Some(expected_code) = expected_code {
                assert!(matches!(
                    BlockDatabase::deserialize(&bad_native),
                    Err(VectorscanError::Hyperscan(code, _)) if code == expected_code
                ));
            }
            // Keep the corruption checksum valid to exercise native compatibility checks.
            bad_header.database_sha256 = hex::encode(Sha256::digest(&bad_native));
            let header_bytes = serde_json::to_vec(&bad_header)?;
            let mut entry = CACHE_MAGIC.to_vec();
            entry.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
            entry.extend_from_slice(&header_bytes);
            entry.extend_from_slice(&bad_native);
            fs::write(&cache_path, entry)?;
            assert!(load_cached_vectorscan_db(&cache_path, &header).is_none(), "{rejection}");

            let rebuilt = RulesDatabase::from_rules_with_cache(rule_vec.clone(), &cache)?;
            let mut scanner = BlockScanner::new(rebuilt.vectorscan_db())?;
            let mut matches = Vec::new();
            scanner.scan(b"token demo_1234", |id, _from, to, _flags| {
                matches.push((id, to));
                Scan::Continue
            })?;
            assert_eq!(matches, vec![(0, 15)], "{rejection}");
            assert!(load_cached_vectorscan_db(&cache_path, &header).is_some(), "{rejection}");
        }
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn fallback_prefilter_bounds_callbacks_but_exact_rules_keep_all_hits() -> Result<()> {
        use kingfisher_vectorscan::BlockScanner;

        let mut builtins = crate::defaults::get_builtin_rules(Some(Confidence::Low))?;
        let generic =
            builtins.rules.remove("betterleaks.generic-api-key").expect("bundled generic");
        let exact = Rules::from_paths_and_contents(
            [(
                Path::new("exact.yml"),
                br#"
rules:
  - id: test.exact
    name: Exact keyword
    pattern: '(api_key)'
"#
                .as_slice(),
            )],
            Confidence::Low,
        )?;
        let mut rules = vec![Rule::new(generic)];
        rules.extend(exact.into_iter().map(Rule::new));
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        let cache = RuleCacheConfig::new(&cache_dir);
        let line = b"api_key = \"v7Qm2Rk9Px4Tz8Nc6Bw3Dj5H\"\n";
        let repetitions = 32_768;
        let content = line.repeat(repetitions);

        for expected_cache_status in [RuleCacheStatus::Stored, RuleCacheStatus::Loaded] {
            let database = RulesDatabase::from_rules_with_cache(rules.clone(), &cache)?;
            assert_eq!(database.cache_status(), expected_cache_status);
            assert!(database.uses_vectorscan_prefilter(0));
            assert!(!database.uses_vectorscan_prefilter(1));
            let mut scanner = BlockScanner::new(database.vectorscan_db())?;
            let mut counts = [0_usize; 2];
            scanner.scan(&content, |id, _from, _to, _flags| {
                counts[id as usize] += 1;
                Scan::Continue
            })?;
            assert_eq!(counts, [1, repetitions], "one replay request; every exact hit");
            // SINGLEMATCH resets per block and must not suppress later source buffers.
            counts.fill(0);
            scanner.scan(line, |id, _from, _to, _flags| {
                counts[id as usize] += 1;
                Scan::Continue
            })?;
            assert_eq!(counts, [1, 1]);
            assert_eq!(database.anchored_regexes()[0].captures_iter(&content).count(), repetitions);
            #[cfg(feature = "__scanner-internals")]
            {
                assert!(database.replay_regexes.iter().all(|entry| entry.get().is_none()));
                assert!(database.replay_regex(1).is_none(), "ordinary candidates stay lazy");
                assert!(database.replay_regexes[1].get().is_none());
                let replay = database.replay_regex(0).expect("replay finder compiles");
                assert!(std::ptr::eq(replay, database.replay_regex(0).unwrap()));
                assert_eq!(replay.captures_iter(&content).count(), repetitions);
                assert!(database.replay_regex(usize::MAX).is_none());
            }

            let secret = "v7Qm2Rk9Px4Tz8Nc6Bw3Dj5H";
            for (case_index, text) in [
                format!("API_KEY = \"{secret}\""),
                format!("api_key = {{\"metadata\":0,\"value\":\"{secret}\"}}"),
                format!("api_key = [{{\"value\":\"{secret}\"}}]"),
                format!("<apiKey data-note=\"context\">{secret}</apiKey>"),
                format!("api_key = <![CDATA[{secret}]]>"),
                format!("token = \n \"{secret}\""),
            ]
            .into_iter()
            .enumerate()
            {
                let mut bytes = vec![0xff, b' '];
                bytes.extend_from_slice(text.as_bytes());
                bytes.push(0xfe);
                let captures = database.anchored_regexes()[0]
                    .captures(&bytes)
                    .expect("synthetic wrapper must match the original Rust pattern");
                assert!(
                    &captures[1] == secret.as_bytes(),
                    "synthetic wrapper capture mismatch at case {case_index}"
                );
                let mut gated = false;
                scanner.scan(&bytes, |id, _, _, _| {
                    gated |= id == 0;
                    Scan::Continue
                })?;
                assert!(gated, "necessary gate must retain wrapper case {case_index}");
            }

            let broad = database
                .chunked_prefilter_scanners()
                .expect("the original generic approximate gate compiles");
            let negatives = [
                "ordinary source text without assignments or secrets".to_string(),
                "api_key plain words then p7Y9v2N6r4Q8t1H3".to_string(),
                "api_key = \"short\"".to_string(),
                format!("api_key = \"{}\"", "a.".repeat(76)),
                format!("<apiKey {}>{secret}</apiKey>", "a=\"x\" ".repeat(6)),
                format!("api_key = {{{}\"value\":\"{secret}\"}}", "\"metadata\":0,".repeat(6)),
            ];
            let mut selective_replays = 0;
            let mut broad_replays = 0;
            for text in negatives {
                assert!(!database.anchored_regexes()[0].is_match(text.as_bytes()));
                let mut gated = false;
                scanner.scan(text.as_bytes(), |id, _, _, _| {
                    gated |= id == 0;
                    Scan::Continue
                })?;
                selective_replays += usize::from(gated);
                // Widened gates may retain bounded-wrapper negatives, but the unchanged
                // original regex remains authoritative and must reject them in replay.
                #[cfg(feature = "__scanner-internals")]
                assert!(
                    database
                        .replay_regex(0)
                        .unwrap()
                        .captures_iter(text.as_bytes())
                        .next()
                        .is_none()
                );
                broad.try_with(|scanner| {
                    scanner.scan(text.as_bytes(), |id, _, _, _| {
                        broad_replays += usize::from(id == 0);
                        Scan::Continue
                    })
                })??;
            }
            assert!(
                selective_replays < broad_replays,
                "selective gates must remove old false-positive replays"
            );
        }
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn low_confidence_does_not_force_vectorscan_prefilter_mode() -> Result<()> {
        let yaml = br#"
rules:
  - id: demo.generic
    name: Generic rule
    pattern: "(?i)(?:key|secret|token)[ \\t]{0,8}[:=][ \\t]{0,4}([a-z0-9]{10,150})"
    confidence: low
"#;
        let rules = Rules::from_paths_and_contents(
            [(Path::new("generic.yml"), yaml.as_slice())],
            Confidence::Low,
        )?;
        let database = RulesDatabase::from_rules(rules.into_iter().map(Rule::new).collect())?;

        assert!(!database.uses_vectorscan_prefilter(0));
        Ok(())
    }

    #[test]
    fn proactive_gates_compile_all_builtin_rules_in_single_pass_without_multiline_replays()
    -> Result<()> {
        let default_builtins = crate::defaults::get_builtin_rules(None)?;
        let default_arc: Vec<Arc<Rule>> = default_builtins
            .rules
            .values()
            .cloned()
            .map(|syntax| Arc::new(Rule::new(syntax)))
            .collect();
        let mut default_attempts = 0usize;
        let default_compiled = compile_vectorscan_database_detailed(&default_arc, |patterns| {
            default_attempts += 1;
            BlockDatabase::new(patterns)
        })?;
        assert_eq!(default_attempts, 1, "default built-in rules must compile in one pass");
        assert!(
            default_compiled.prefilter_flags.iter().all(|&replay| !replay),
            "default built-in rules must not trigger whole-buffer ReplayGate mode"
        );
        assert!(
            default_compiled.approximate_flags.iter().all(|&approx| !approx),
            "default built-in rules must not fall back to approximate PREFILTER mode"
        );

        let builtins = crate::defaults::get_builtin_rules(Some(Confidence::Low))?;
        let arc_rules: Vec<Arc<Rule>> =
            builtins.rules.values().cloned().map(|syntax| Arc::new(Rule::new(syntax))).collect();
        let mut attempts = 0usize;
        let compiled = compile_vectorscan_database_detailed(&arc_rules, |patterns| {
            attempts += 1;
            BlockDatabase::new(patterns)
        })?;
        assert_eq!(
            attempts, 1,
            "all built-in rules (including low confidence) must compile in one pass"
        );
        assert!(
            compiled.approximate_flags.iter().all(|&approx| !approx),
            "no built-in rule should fall back to approximate PREFILTER mode"
        );
        let replay_ids: Vec<&str> = arc_rules
            .iter()
            .enumerate()
            .filter(|(idx, _)| compiled.prefilter_flags[*idx])
            .map(|(_, rule)| rule.id())
            .collect();
        assert_eq!(
            replay_ids,
            vec!["betterleaks.generic-api-key"],
            "only oversized multi-line repetition rules like generic-api-key should need ReplayGate"
        );
        Ok(())
    }

    #[test]
    fn proactive_gate_falls_back_to_exact_on_non_size_compile_error() -> Result<()> {
        let noise =
            "(?:[a-z0-9_]{0,10}[:=](?:'[^']{0,20}'|\"[^\"]{0,20}\"|[a-z0-9]{0,20})\\s*){0,8}?";
        let bloat = noise.repeat(8);
        let source =
            format!("(?i)(?:myprov_key=|myprov:\\s*{bloat}(?:key|token):)([a-z0-9]{{16}})");
        let expected_gate = match proactive_native_pattern(&source)
            .expect("fixture must trigger proactive gate")
        {
            ProactiveNativePattern::ReplayGate(gate) => gate,
            ProactiveNativePattern::ExactSuperset(other) => {
                panic!(
                    "expected ReplayGate for multi-line bloat fixture, got ExactSuperset: {other}"
                )
            }
        };
        let rules = [Arc::new(Rule::new(crate::rule::RuleSyntax::new(
            "test.proactive",
            "Proactive fallback",
            &source,
        )))];
        let mut attempts = 0usize;
        let compiled = compile_vectorscan_database_detailed(&rules, |patterns| {
            attempts += 1;
            match attempts {
                1 => {
                    assert_eq!(
                        patterns,
                        vec![Pattern::new(
                            expected_gate.as_bytes().to_vec(),
                            Flag::SINGLEMATCH,
                            Some(0),
                        )]
                    );
                    Err(VectorscanError::HyperscanCompile("Unsupported expression".into(), 0))
                }
                2 => {
                    assert_eq!(
                        patterns,
                        vec![Pattern::new(source.as_bytes().to_vec(), Flag::default(), Some(0))]
                    );
                    BlockDatabase::new(vec![Pattern::new(
                        b"myprov".to_vec(),
                        Flag::default(),
                        Some(0),
                    )])
                }
                _ => panic!("unexpected retry attempt {attempts}"),
            }
        })?;
        assert_eq!(attempts, 2);
        assert_eq!(compiled.prefilter_flags, vec![false]);
        assert_eq!(compiled.exact_superset_flags, vec![false]);
        assert_eq!(compiled.approximate_flags, vec![false]);
        Ok(())
    }

    #[test]
    fn cached_database_preserves_exact_superset_flags_and_rejects_missing_metadata() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-superset-cache-{}", uuid::Uuid::new_v4()));
        let cache = RuleCacheConfig::new(cache_dir.clone());
        let superset_rule = Rule::new(crate::rule::RuleSyntax::new(
            "acme.superset",
            "ExactSuperset rule",
            r"provider=(?:([a-z0-9]{16})\b|(?:a?a?a?a?a?a?a?a?a?a?){0,400}o)",
        ));
        let exact_rule = Rule::new(crate::rule::RuleSyntax::new(
            "acme.exact",
            "Exact rule",
            r"exact=([a-z0-9]{16})\b",
        ));
        let rules = vec![superset_rule, exact_rule];

        let stored = RulesDatabase::from_rules_with_cache(rules.clone(), &cache)?;
        assert_eq!(stored.cache_status(), RuleCacheStatus::Stored);
        assert_eq!(stored.vectorscan_exact_superset_flags, vec![true, false]);

        let loaded = RulesDatabase::from_rules_with_cache(rules.clone(), &cache)?;
        assert_eq!(loaded.cache_status(), RuleCacheStatus::Loaded);
        assert_eq!(loaded.vectorscan_exact_superset_flags, vec![true, false]);

        // Simulate a stale header that omits `exact_superset_rule_indices`: pruning can still
        // read it, while loading must reject it and rebuild cleanly.
        let cache_key = compute_rule_cache_key(&rules);
        let cache_path = cache_dir.join(format!("{cache_key}.vscdb"));
        let mut header = read_cached_vectorscan_header(&cache_path)?;
        header.exact_superset_rule_indices = None;
        assert!(store_cached_vectorscan_db(&cache_path, &header, stored.vectorscan_db()));
        assert!(read_cached_vectorscan_header(&cache_path)?.exact_superset_rule_indices.is_none());

        let rebuilt = RulesDatabase::from_rules_with_cache(rules, &cache)?;
        assert_eq!(rebuilt.cache_status(), RuleCacheStatus::Stored);
        assert_eq!(rebuilt.vectorscan_exact_superset_flags, vec![true, false]);

        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn cached_database_preserves_betterleaks_path_prefilter() -> Result<()> {
        let expression = BetterleaksExpr::Call {
            callee: Box::new(BetterleaksExpr::Identifier { value: "matchesAny".to_string() }),
            arguments: vec![
                BetterleaksExpr::Member {
                    node: Box::new(BetterleaksExpr::Identifier { value: "attributes".to_string() }),
                    property: Box::new(BetterleaksExpr::String { value: "path".to_string() }),
                    optional: false,
                    method: false,
                },
                BetterleaksExpr::Array {
                    nodes: vec![BetterleaksExpr::String {
                        value: r"(?:^|/)node_modules(?:/.*)?$".to_string(),
                    }],
                },
            ],
        };
        let yaml = br#"
rules:
  - id: demo.secret
    name: Demo Secret
    pattern: "demo_[0-9]{4}"
    confidence: medium
"#;
        let rules = Rules::from_paths_and_contents(
            [(Path::new("demo.yml"), yaml.as_slice())],
            Confidence::Medium,
        )?;
        let rule_vec: Vec<Rule> = rules.into_iter().map(Rule::new).collect();
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        let cache = RuleCacheConfig::new(&cache_dir);

        let db = RulesDatabase::from_rules_with_cache_and_betterleaks_prefilter(
            rule_vec.clone(),
            &cache,
            Some(expression.clone()),
        )?;
        assert!(db.is_path_prefiltered("repo/node_modules/package.js")?);
        assert!(!db.is_path_prefiltered("src/main.rs")?);

        let cached_db = RulesDatabase::from_rules_with_cache_and_betterleaks_prefilter(
            rule_vec,
            &cache,
            Some(expression),
        )?;
        assert!(cached_db.is_path_prefiltered("repo/node_modules/package.js")?);
        assert!(!cached_db.is_path_prefiltered("src/main.rs")?);

        fs::remove_dir_all(cache_dir).ok();
        Ok(())
    }

    #[test]
    fn cached_vectorscan_database_refreshes_corrupt_entry() -> Result<()> {
        use kingfisher_vectorscan::{BlockScanner, Scan};

        let yaml = br#"
rules:
  - id: demo.secret
    name: Demo Secret
    pattern: "demo_[0-9]{4}"
    confidence: low
"#;
        let rules = Rules::from_paths_and_contents(
            [(Path::new("demo.yml"), yaml.as_slice())],
            Confidence::Low,
        )?;
        let rule_vec: Vec<Rule> = rules.into_iter().map(Rule::new).collect();
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        let cache = RuleCacheConfig::new(&cache_dir);

        RulesDatabase::from_rules_with_cache(rule_vec.clone(), &cache)?;
        let cache_path =
            fs::read_dir(&cache_dir)?.next().expect("cache entry should exist")?.path();
        let mut corrupt = Vec::new();
        corrupt.extend_from_slice(CACHE_MAGIC);
        corrupt.extend_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&cache_path, corrupt)?;

        let refreshed_db = RulesDatabase::from_rules_with_cache(rule_vec, &cache)?;
        let mut scanner = BlockScanner::new(refreshed_db.vectorscan_db())?;
        let mut matches = Vec::new();
        scanner.scan(b"token demo_1234", |id, _from, to, _flags| {
            matches.push((id, to));
            Scan::Continue
        })?;

        assert_eq!(fs::read_dir(&cache_dir)?.count(), 1);
        fs::remove_dir_all(cache_dir).ok();
        assert_eq!(matches, vec![(0, 15)]);
        Ok(())
    }

    #[test]
    fn cached_vectorscan_database_refreshes_when_rule_pattern_changes() -> Result<()> {
        use kingfisher_vectorscan::{BlockScanner, Scan};

        fn rules_for(pattern: &str) -> Result<Vec<Rule>> {
            let yaml = format!(
                r#"
rules:
  - id: demo.secret
    name: Demo Secret
    pattern: "{pattern}"
    confidence: low
"#
            );
            let rules = Rules::from_paths_and_contents(
                [(Path::new("demo.yml"), yaml.as_bytes())],
                Confidence::Low,
            )?;
            Ok(rules.into_iter().map(Rule::new).collect())
        }

        fn scan_matches(db: &RulesDatabase, input: &[u8]) -> Result<Vec<(u32, u64)>> {
            let mut scanner = BlockScanner::new(db.vectorscan_db())?;
            let mut matches = Vec::new();
            scanner.scan(input, |id, _from, to, _flags| {
                matches.push((id, to));
                Scan::Continue
            })?;
            Ok(matches)
        }

        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        let cache = RuleCacheConfig::new(&cache_dir);

        let numeric_db = RulesDatabase::from_rules_with_cache(rules_for("demo_[0-9]{4}")?, &cache)?;
        assert_eq!(scan_matches(&numeric_db, b"token demo_1234")?, vec![(0, 15)]);
        assert_eq!(fs::read_dir(&cache_dir)?.count(), 1);

        let alpha_db = RulesDatabase::from_rules_with_cache(rules_for("demo_[a-z]{4}")?, &cache)?;
        assert_eq!(scan_matches(&alpha_db, b"token demo_1234")?, Vec::<(u32, u64)>::new());
        assert_eq!(scan_matches(&alpha_db, b"token demo_abcd")?, vec![(0, 15)]);
        assert_eq!(fs::read_dir(&cache_dir)?.count(), 2);

        fs::remove_dir_all(cache_dir).ok();
        Ok(())
    }

    #[test]
    fn legacy_matching_engine_hint_does_not_change_cache_key() -> Result<()> {
        fn rule_for(vectorscan_compatible: bool) -> Result<Rule> {
            let yaml = format!(
                r#"
rules:
  - id: demo.secret
    name: Demo Secret
    pattern: "demo_[0-9]{{4}}"
    confidence: low
    vectorscan_compatible: {vectorscan_compatible}
"#
            );
            let rules = Rules::from_paths_and_contents(
                [(Path::new("demo.yml"), yaml.as_bytes())],
                Confidence::Low,
            )?;
            Ok(Rule::new(rules.into_iter().next().expect("test rule should load")))
        }

        let vectorscan = rule_for(true)?;
        let direct_regex = rule_for(false)?;
        assert_eq!(compute_rule_cache_key(&[vectorscan]), compute_rule_cache_key(&[direct_regex]));
        Ok(())
    }

    #[test]
    fn betterleaks_path_prefilter_is_precompiled_with_vectorscan() -> Result<()> {
        let expression = BetterleaksExpr::Call {
            callee: Box::new(BetterleaksExpr::Identifier { value: "matchesAny".to_string() }),
            arguments: vec![
                BetterleaksExpr::Member {
                    node: Box::new(BetterleaksExpr::Identifier { value: "attributes".to_string() }),
                    property: Box::new(BetterleaksExpr::String { value: "path".to_string() }),
                    optional: false,
                    method: false,
                },
                BetterleaksExpr::Array {
                    nodes: vec![
                        BetterleaksExpr::String {
                            value: r"(?:^|/)node_modules(?:/.*)?$".to_string(),
                        },
                        BetterleaksExpr::String { value: r"(?i)\.png$".to_string() },
                    ],
                },
            ],
        };
        let prefilter = BetterleaksPathPrefilter::compile(expression)?;

        assert!(prefilter.is_match("repo/node_modules/package/index.js")?);
        assert!(prefilter.is_match("assets/LOGO.PNG")?);
        assert!(!prefilter.is_match("src/lib.rs")?);
        assert!(prefilter.scanners.is_some());
        Ok(())
    }

    #[test]
    fn general_and_inherited_prefilters_use_the_precompiled_filter_engine() -> Result<()> {
        for source in [
            "containsAny(attributes.path, [\"vendor/\"]) || attributes.path endsWith \".png\"",
            "(let path = attributes.path; matchesAny(path, [`^vendor/`])) || (attributes.path == \"asset.png\")",
        ] {
            let expression =
                serde_json::from_value(crate::betterleaks::parse_custom_expression(source)?)?;
            let prefilter = BetterleaksPathPrefilter::compile(expression)?;
            assert!(prefilter.filter_engine.is_some());
            assert!(prefilter.is_match("vendor/library.rs")?);
            assert!(prefilter.is_match("asset.png")?);
            assert!(!prefilter.is_match("src/lib.rs")?);
        }
        Ok(())
    }

    #[test]
    fn source_prefilters_and_path_only_filters_can_read_metadata() -> Result<()> {
        let yaml = br#"
rules:
  - id: custom.file
    name: Metadata file
    pattern: '(?:)'
    path: '\.key$'
    betterleaks_path_only: true
    betterleaks_secret_group: 0
    betterleaks_filter:
      kind: binary
      operator: '=='
      left: {kind: member, node: {kind: identifier, value: attributes}, property: {kind: string, value: git.author_email}}
      right: {kind: string, value: automation@example.test}
"#;
        let rules = Rules::from_paths_and_contents(
            [(Path::new("test.yml"), yaml.as_slice())],
            crate::Confidence::Low,
        )?;
        let db = RulesDatabase::from_rule_collection(rules)?;
        assert_eq!(db.path_only_rules("private.key")?.len(), 1);
        let attrs = BTreeMap::from([("git.author_email".into(), "automation@example.test".into())]);
        assert!(db.path_only_rules_with_attributes("private.key", Some(&attrs))?.is_empty());
        let expression = serde_json::from_value(crate::betterleaks::parse_custom_expression(
            r#"attributes["git.author_email"] == "automation@example.test""#,
        )?)?;
        let prefilter = BetterleaksPathPrefilter::compile(expression)?;
        assert!(!prefilter.is_match("source.rs")?);
        assert!(prefilter.is_match_with_attributes("source.rs", Some(&attrs))?);
        Ok(())
    }

    fn write_fake_cache_entry(cache_dir: &Path, cache_key: &str) -> Result<PathBuf> {
        let path = cache_dir.join(format!("{cache_key}.vscdb"));
        let header = CacheHeader {
            format_version: CACHE_FORMAT_VERSION,
            cache_key: cache_key.to_string(),
            rule_count: 1,
            vectorscan_version: cache_vectorscan_version(),
            target: cache_target(),
            database_kind: "block".to_string(),
            database_sha256: hex::encode(Sha256::digest(b"not-a-real-vectorscan-db")),
            prefilter_rule_indices: Vec::new(),
            exact_superset_rule_indices: Some(Vec::new()),
        };
        let header_bytes = serde_json::to_vec(&header)?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CACHE_MAGIC);
        bytes.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&header_bytes);
        bytes.extend_from_slice(b"not-a-real-vectorscan-db");
        write_private_cache_fixture(&path, bytes)?;
        Ok(path)
    }

    #[test]
    fn prune_rule_cache_removes_only_stale_owned_temporaries_without_an_entry_floor() -> Result<()>
    {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        let cache = RuleCacheConfig::new(&cache_dir);
        let old = cache_dir.join(format!(".old.vscdb.42.{}.tmp", uuid::Uuid::new_v4()));
        let recent = cache_dir.join(format!(".recent.vscdb.42.{}.tmp", uuid::Uuid::new_v4()));
        let unrelated = cache_dir.join(".notes.tmp");
        for path in [&old, &recent, &unrelated] {
            fs::write(path, b"temporary")?;
        }
        let now = SystemTime::now();
        let old_time = now - Duration::from_secs(2 * 24 * 60 * 60);
        fs::File::options()
            .write(true)
            .open(&old)?
            .set_times(fs::FileTimes::new().set_modified(old_time))?;
        let mut config =
            RuleCachePruneConfig { max_age: Duration::ZERO, dry_run: true, ..Default::default() };
        let summary = prune_rule_cache_at(&cache, &config, now)?;
        assert_eq!(summary.candidate_entries, 1);
        assert_eq!(summary.removed_entries, 0);
        assert!(old.exists());
        config.dry_run = false;
        let summary = prune_rule_cache_at(&cache, &config, now)?;
        assert_eq!(summary.removed_entries, 1);
        assert!(!old.exists());
        assert!(recent.exists());
        assert!(unrelated.exists());
        fs::remove_dir_all(cache_dir)?;
        Ok(())
    }

    #[test]
    fn prune_rule_cache_keeps_entry_floor_and_removes_old_excess_entries() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        let cache = RuleCacheConfig::new(&cache_dir);

        for index in 0..12 {
            write_fake_cache_entry(&cache_dir, &format!("entry-{index:02}"))?;
        }

        let config = RuleCachePruneConfig {
            max_entries: 10,
            max_age: Duration::ZERO,
            protected_cache_key: None,
            dry_run: false,
        };
        let summary =
            prune_rule_cache_at(&cache, &config, SystemTime::now() + Duration::from_secs(60 * 60))?;

        assert_eq!(summary.valid_entries, 12);
        assert_eq!(summary.candidate_entries, 2);
        assert_eq!(summary.removed_entries, 2);
        assert_eq!(fs::read_dir(&cache_dir)?.count(), 10);
        fs::remove_dir_all(cache_dir).ok();
        Ok(())
    }

    #[test]
    fn prune_rule_cache_never_removes_protected_cache_key() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        let cache = RuleCacheConfig::new(&cache_dir);

        write_fake_cache_entry(&cache_dir, "delete-me")?;
        let protected = write_fake_cache_entry(&cache_dir, "protected")?;

        let config = RuleCachePruneConfig {
            max_entries: 0,
            max_age: Duration::ZERO,
            protected_cache_key: Some("protected".to_string()),
            dry_run: false,
        };
        let summary =
            prune_rule_cache_at(&cache, &config, SystemTime::now() + Duration::from_secs(60 * 60))?;

        assert_eq!(summary.protected_entries, 1);
        assert_eq!(summary.removed_entries, 1);
        assert!(protected.exists());
        assert_eq!(fs::read_dir(&cache_dir)?.count(), 1);
        fs::remove_dir_all(cache_dir).ok();
        Ok(())
    }

    #[test]
    fn prune_rule_cache_ignores_invalid_cache_entries() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-rule-cache-test-{}", uuid::Uuid::new_v4()));
        prepare_rule_cache_dir(&cache_dir)?;
        let cache = RuleCacheConfig::new(&cache_dir);

        write_fake_cache_entry(&cache_dir, "valid")?;
        write_private_cache_fixture(&cache_dir.join("corrupt.vscdb"), b"nope")?;
        write_private_cache_fixture(&cache_dir.join("notes.txt"), b"not a cache entry")?;

        let config = RuleCachePruneConfig {
            max_entries: 0,
            max_age: Duration::ZERO,
            protected_cache_key: None,
            dry_run: false,
        };
        let summary =
            prune_rule_cache_at(&cache, &config, SystemTime::now() + Duration::from_secs(60 * 60))?;

        assert_eq!(summary.scanned_entries, 2);
        assert_eq!(summary.invalid_entries, 1);
        assert_eq!(summary.removed_entries, 1);
        assert!(cache_dir.join("corrupt.vscdb").exists());
        assert!(cache_dir.join("notes.txt").exists());
        fs::remove_dir_all(cache_dir).ok();
        Ok(())
    }
}
#[cfg(test)]
mod test_regex_cleaning {
    use super::*;
    #[test]
    fn test_format_regex_pattern() {
        let input = r#"(?x)
            (?i)
            (?:
              \\b
              (?:AWS|AMAZON|AMZN|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)
              (?:\\.|[\\n\\r]){0,32}?  (?# THIS IS A COMMENTCOMMENTCOMMENTCOMMENTCOMMENTCOMMENTCOMMENT)
              (?:SECRET|PRIVATE|ACCESS|KEY|TOKEN) # THIS IS A COMMENT THAT SHOULD NOT BE USED BUT MIGHT BE
              (?:\\.|[\\n\\r]){0,32}?
              \\b
              (
                [A-Za-z0-9/+=]{40}
              )
              \\b
            |
              \\b
              (?:SECRET|PRIVATE|ACCESS)
              (?:\\.|[\\n\\r]){0,16}?
              (?:KEY|TOKEN)
              (?:\\.|[\\n\\r]){0,32}?
              \\b
              (
                [A-Za-z0-9/+=]{40}
              )
              \\b
            )"#;
        let data = format_regex_pattern(input);
        println!("{}", data);
    }
}

#[cfg(test)]
mod confirmation_bounds {
    use super::*;
    use crate::RuleSyntax;

    #[test]
    fn prefix_certificates_follow_rule_builder_flags_and_assertions() {
        for (pattern, expected) in [
            (r"(ab)|(bc)", true),
            (r"(?s)BEGIN(.*?)END", true),
            (
                r"(PuTTY-User-Key-File-3:(?:[^\n]|\n){20,10240}?Private-MAC: ?[0-9a-fA-F]{40,64})",
                true,
            ),
            ("(?x)(token_ [a-z]{2}) # ignored $ and \\b\n", true),
            ("(?x)#[\n(z)|(ar)|(bar$)#]\n", false),
            (r"(z)|(ar)|(bar$)", false),
            (r"(?m)^token_[a-z]{2}$", false),
            (r"(token_[a-z]{2})\b", false),
            (r"(?u)(é+)\b", false),
            (r"()|a", false),
            (r"a*", false),
        ] {
            let rule = RuleSyntax::new("acme.prefix", "Prefix certificate", pattern);
            let regex = rule.as_regex().unwrap();
            assert_eq!(confirmation_maximum_lengths(&regex).prefix_stable, expected, "{pattern}");
        }
    }

    #[test]
    fn tail_bounds_follow_rule_builder_flags_and_delimiters() {
        for (pattern, expected) in [
            (r"(.{32})", Some(32)),
            (r"([^z]{32})", Some(32)),
            (r"(?u)(.{32})", Some(128)),
            (r"([a-z]+\.example\.com)", Some(12)),
            (r"([a-z]+z)", None),
            (r"([a-z]+\.example\.com)$", None),
            (r"()|a", None),
        ] {
            let rule = RuleSyntax::new("acme.bound", "Bound", pattern);
            let regex = rule.as_regex().unwrap();
            let bounds = confirmation_maximum_lengths(&regex);
            assert_eq!(bounds.safe_tail, expected, "{pattern}");
            let full = if pattern == r"([a-z]+\.example\.com)" { None } else { expected };
            assert_eq!(bounds.full_match, full, "{pattern}");
        }
    }

    #[test]
    fn right_boundary_assertion_certificate_classifies_lookarounds() {
        for (pattern, expected) in [
            (r"(token_[a-z]{2})", false),
            (r"^token_[a-z]{2}", false),
            (r"(?m)^token_[a-z]{2}", false),
            (r"(?Rm)^token_[a-z]{2}", true),
            (r"(token_[a-z]{2})\b", true),
            (r"(token_[a-z]{2})\B", true),
            (r"(token_[a-z]{2})$", true),
            (r"(?m)(token_[a-z]{2})$", true),
            (r"(?Rm)(token_[a-z]{2})$", true),
            (r"(token_[a-z]{2})\z", true),
            (r"()|a", false),
            (r"(?:a*)\b", true),
        ] {
            let rule = RuleSyntax::new("acme.right-boundary", "Right boundary", pattern);
            let regex = rule.as_regex().unwrap();
            assert_eq!(
                confirmation_maximum_lengths(&regex).has_right_boundary_assertion,
                expected,
                "{pattern}"
            );
        }
    }

    #[test]
    fn line_restart_certificates_allow_only_terminal_newlines() {
        for (pattern, expected) in [
            (r"token", true),
            ("token\\n", true),
            ("token\\nend", false),
            ("(?:token\\n)?", false),
            ("(?:token\\n)+", false),
            (r"(?s).*", false),
            (
                r#"(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+auth0\.com)(?:\\?['"\x60]|[\s;]|\\[nr]|$)"#,
                true,
            ),
            (r"\b([a-zA-Z0-9_-]+-[a-zA-Z0-9_-]+-PRD-[a-f0-9]{8,12}-[a-f0-9]{8,12})", true),
        ] {
            let rule = RuleSyntax::new("acme.lines", "Line restart", pattern);
            let regex = rule.as_regex().unwrap();
            assert_eq!(
                confirmation_maximum_lengths(&regex).line_restart_safe,
                expected,
                "{pattern}"
            );
        }
    }

    #[test]
    fn confirmation_guard_extracts_safe_atoms_and_respects_unicode_case_folding() {
        let exact = RuleSyntax::new("acme.guard.exact", "Exact", r"\b(mongodb(?:\+srv)?://\S+)")
            .as_regex()
            .unwrap();
        let exact_guard = confirmation_maximum_lengths(&exact).guard;
        assert!(!exact_guard.atoms.is_empty());
        assert!(exact_guard.matches(b"uri = mongodb://user:pass@host"));
        assert!(!exact_guard.matches(b"uri = postgres://user:pass@host"));

        let ci =
            RuleSyntax::new("acme.guard.ci", "CI", r"(?i)\b(?:beamer)\s*[:=]\s*([a-z0-9]{16})")
                .as_regex()
                .unwrap();
        let ci_guard = confirmation_maximum_lengths(&ci).guard;
        assert!(ci_guard.matches(b"BEAMER = abcdef0123456789"));
        assert!(!ci_guard.matches(b"other = abcdef0123456789"));

        let alt =
            RuleSyntax::new("acme.guard.alt", "Alt", r"(?:foo_token|bar_token)[=:]([0-9]{8})")
                .as_regex()
                .unwrap();
        let alt_guard = confirmation_maximum_lengths(&alt).guard;
        assert!(alt_guard.matches(b"foo_token=12345678"));
        assert!(alt_guard.matches(b"bar_token:12345678"));
        assert!(!alt_guard.matches(b"baz_other 12345678"));

        // Unicode case folding matches Kelvin sign (K) and long s (ſ) for ASCII 'k'/'s'.
        let unicode_ci = RuleSyntax::new("acme.guard.unicode", "UnicodeCI", r"(?ui)(key|secret)")
            .as_regex()
            .unwrap();
        let unicode_guard = confirmation_maximum_lengths(&unicode_ci).guard;
        assert!(unicode_guard.matches("Key".as_bytes()));
        assert!(unicode_guard.matches("ſecret".as_bytes()));
    }

    #[test]
    fn required_windowed_dependencies_exclude_optional_and_path_only_rules() {
        let mut primary = RuleSyntax::new("acme.primary", "Primary", r"\b(primary_[0-9]{8})\b");
        primary.depends_on_rule = vec![
            Some(crate::rule::DependsOnRule {
                rule_id: "acme.req".to_string(),
                variable: "REQ".to_string(),
                within: Some("200c".to_string()),
                optional: false,
                verify_candidates: false,
            }),
            Some(crate::rule::DependsOnRule {
                rule_id: "acme.opt".to_string(),
                variable: "OPT".to_string(),
                within: Some("200c".to_string()),
                optional: true,
                verify_candidates: false,
            }),
        ];
        let req = RuleSyntax::new("acme.req", "Required", r"\b(req_[0-9]{8})\b");
        let opt = RuleSyntax::new("acme.opt", "Optional", r"\b(opt_[0-9]{8})\b");
        let db = RulesDatabase::from_rules(vec![
            crate::rule::Rule::new(primary),
            crate::rule::Rule::new(req),
            crate::rule::Rule::new(opt),
        ])
        .unwrap();

        let primary_idx = db.rules().iter().position(|r| r.id() == "acme.primary").unwrap();
        let req_idx = db.rules().iter().position(|r| r.id() == "acme.req").unwrap();
        let opt_idx = db.rules().iter().position(|r| r.id() == "acme.opt").unwrap();

        assert!(db.has_required_windowed_dependencies(primary_idx));
        assert!(!db.has_required_windowed_dependencies(req_idx));
        assert!(db.has_unsatisfied_required_windowed_dependency(primary_idx, |i| i == opt_idx));
        assert!(!db.has_unsatisfied_required_windowed_dependency(primary_idx, |i| i == req_idx));
    }
}

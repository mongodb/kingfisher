use std::{
    collections::BTreeMap,
    env, fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail};
use log::{debug, error};
use regex::bytes::{Regex, RegexSet, RegexSetBuilder};
use xxhash_rust::xxh3::xxh3_128;

use crate::{
    betterleaks_filter::{
        BetterleaksFilterContext, BetterleaksFilterEngine, BetterleaksFilterFragment,
        BetterleaksFilterLineCache, BetterleaksFilterOutcome, BetterleaksFilterPrefix,
        evaluate_filter_with_engine, evaluate_filter_with_engine_and_fragment,
        evaluate_filter_with_engine_and_lazy_captures, evaluate_filter_with_engine_and_line_cache,
        evaluate_path_independent_with_engine_and_fragment, expr_is_direct_test_private_key,
        expr_uses_attributes, expr_uses_captures, expr_uses_fragment_raw, expr_uses_line,
        normalize_go_regex,
    },
    gate::{Gate, Plan, Probe},
    meta_matcher::MetaMatcher,
    rule::{BetterleaksExpr, RULE_COMMENTS_PATTERN, Rule},
    rules::Rules,
};

#[cfg(test)]
#[path = "rules_database_path_only_tests.rs"]
mod path_only_tests;

/// Compiled detection rules, source-path prefilters, and finding-filter helpers.
struct DependencyMetadata {
    deferred_hidden_helpers: Vec<bool>,
    transitive_hidden_dependencies: Vec<Vec<usize>>,
    required_windowed_dependencies: Vec<Vec<Vec<usize>>>,
}

enum InitialGate {
    Visible,
    Full,
}

/// Reuse one database across scans and threads. Compile a loaded [`Rules`]
/// collection with [`Self::from_rule_collection`] to retain its source prefilter.
pub struct RulesDatabase {
    pub(crate) rules: Vec<Arc<Rule>>,
    plan: Plan,
    visible_gate: OnceLock<Gate>,
    full_gate: OnceLock<Gate>,
    hidden_gate: OnceLock<Gate>,
    non_betterleaks_visible_gate: OnceLock<Gate>,
    probe: OnceLock<Option<Probe>>,
    visible_probe: OnceLock<Option<Probe>>,
    matchers: Vec<OnceLock<std::result::Result<Box<MetaMatcher>, String>>>,
    anchored_regexes: OnceLock<Vec<Regex>>,
    pub(crate) self_identifying_flags: Vec<bool>,
    path_only_rule_indices: Vec<usize>,
    deferred_hidden_helpers: Vec<bool>,
    has_deferred_hidden_helpers: bool,
    transitive_hidden_dependencies: Vec<Vec<usize>>,
    /// For each rule, its required windowed (`!optional && within.is_some()`) dependency groups
    /// that can be satisfied only by visible non-path-only rules. Each inner `Vec<usize>` lists
    /// all rule indices whose exact `rule.id()` satisfies that dependency; an empty inner `Vec`
    /// means the required dependency is not loaded and can never be satisfied.
    required_windowed_dependencies: Vec<Vec<Vec<usize>>>,
    betterleaks_filter_uses_fragment_raw: Vec<bool>,
    betterleaks_filter_uses_line: Vec<bool>,
    betterleaks_filter_uses_captures: Vec<bool>,
    betterleaks_filter_uses_attributes: Vec<bool>,
    gate_satisfies_keywords: Vec<bool>,
    betterleaks_rule_flags: Vec<bool>,
    has_path_regex: Vec<bool>,
    has_non_betterleaks_rules: bool,
    has_non_betterleaks_visible_rules: bool,
    betterleaks_prefilter: Option<BetterleaksPathPrefilter>,
    betterleaks_filter_engine: BetterleaksFilterEngine,
    cache_status: RuleCacheStatus,
}

/// Whether this database was loaded from or persisted to an on-disk rule cache.
///
/// The pure-Rust prefilter gate compiles directly in memory without requiring a
/// disk cache, so new compilations report [`RuleCacheStatus::Bypassed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleCacheStatus {
    /// Caching was not requested or is not needed for the pure-Rust prefilter.
    Bypassed,
    /// A valid cache entry supplied the compiled database.
    Loaded,
    /// Compilation succeeded and the resulting entry was persisted successfully.
    Stored,
}

/// The Betterleaks source-path prefilter compiled once into a pure-Rust `RegexSet`.
struct BetterleaksPathPrefilter {
    expression: BetterleaksExpr,
    regex_set: Option<RegexSet>,
    filter_engine: Option<BetterleaksFilterEngine>,
}

impl BetterleaksPathPrefilter {
    fn compile(expression: BetterleaksExpr) -> Result<Self> {
        let Ok(patterns) = extract_path_prefilter_patterns(&expression) else {
            let filter_engine = BetterleaksFilterEngine::compile(std::iter::once(&expression))?;
            return Ok(Self { expression, regex_set: None, filter_engine: Some(filter_engine) });
        };
        if patterns.is_empty() {
            return Ok(Self {
                expression,
                regex_set: None,
                filter_engine: Some(BetterleaksFilterEngine::compile(std::iter::empty())?),
            });
        }
        let normalized: Vec<String> =
            patterns.iter().map(|pattern| normalize_go_regex(pattern, true)).collect();
        let regex_set = RegexSetBuilder::new(&normalized)
            .build()
            .or_else(|_| RegexSetBuilder::new(&normalized).unicode(false).build())
            .context("compile the Betterleaks path prefilter")?;
        Ok(Self { expression, regex_set: Some(regex_set), filter_engine: None })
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
        let Some(regex_set) = self.regex_set.as_ref() else {
            return crate::betterleaks_filter::evaluate_prefilter_with_attributes(
                &self.expression,
                path,
                attributes,
                self.filter_engine.as_ref().expect("fallback prefilter engine"),
            );
        };
        Ok(regex_set.is_match(path.as_bytes()))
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

/// Configuration for the legacy rule cache directory (retained for CLI/SDK compatibility
/// and pruning stale `.vscdb` cache files from older releases).
#[derive(Debug, Clone)]
pub struct RuleCacheConfig {
    cache_dir: PathBuf,
}

impl RuleCacheConfig {
    /// Select a cache directory. An empty path disables cache lookup/pruning.
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self { cache_dir: cache_dir.into() }
    }

    /// Use the explicit directory, `KF_RULE_CACHE_DIR`, or a per-user OS cache directory.
    pub fn from_dir_or_env(cache_dir: Option<PathBuf>) -> Self {
        Self::new(cache_dir.or_else(default_rule_cache_dir).unwrap_or_default())
    }

    /// The configured path, or an empty path when no per-user directory is available.
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Whether a cache location was configured.
    pub fn is_enabled(&self) -> bool {
        !self.cache_dir.as_os_str().is_empty()
    }
}

const LEGACY_CACHE_MAGIC: &[u8] = b"KFRULEDB";
const MAX_CACHE_HEADER_BYTES: usize = 1024 * 1024;
const CACHE_KEY_FORMAT_VERSION: u32 = 15;

pub const DEFAULT_RULE_CACHE_MAX_ENTRIES: usize = 10;
pub const DEFAULT_RULE_CACHE_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[derive(Debug)]
struct LegacyCacheHeader {
    cache_key: String,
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
    let no_comment_pattern = RULE_COMMENTS_PATTERN.replace_all(pattern, "");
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

/// Prune legacy on-disk `.vscdb` rule cache entries in `cache.cache_dir()`.
pub fn prune_rule_cache(
    cache: &RuleCacheConfig,
    config: &RuleCachePruneConfig,
) -> RuleCachePruneSummary {
    match prune_rule_cache_at(cache, config, SystemTime::now()) {
        Ok(summary) => summary,
        Err(err) => {
            debug!(
                "Failed to inspect rule cache directory for pruning cache_dir={} err={}",
                cache.cache_dir.display(),
                err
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
            .and_then(|index| self.anchored_regexes().get(index))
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
    pub fn from_rules(rules: Vec<Rule>) -> Result<Self> {
        Self::from_rules_with_betterleaks_prefilter(rules, None)
    }

    /// Compile a loaded rule collection while preserving its database-level metadata.
    pub fn from_rule_collection(rules: Rules) -> Result<Self> {
        let Rules { rules, betterleaks_prefilter } = rules;
        Self::from_rules_with_betterleaks_prefilter(
            rules.into_values().map(Rule::new).collect(),
            betterleaks_prefilter,
        )
    }

    /// Compile explicit rules with an optional imported source-path prefilter.
    pub fn from_rules_with_betterleaks_prefilter(
        rules: Vec<Rule>,
        betterleaks_prefilter: Option<BetterleaksExpr>,
    ) -> Result<Self> {
        Self::compile(rules, betterleaks_prefilter, InitialGate::Visible)
    }

    /// Redaction protects hidden helpers even without a primary match. Build the full
    /// gate first so a redaction-only database never allocates a second automaton.
    #[doc(hidden)]
    pub fn from_redaction_rules(rules: Vec<Rule>) -> Result<Self> {
        Self::compile(rules, None, InitialGate::Full)
    }

    /// Compile explicit rules. The pure-Rust gate compiles directly in memory
    /// without needing an on-disk cache.
    pub fn from_rules_with_cache(rules: Vec<Rule>, _cache: &RuleCacheConfig) -> Result<Self> {
        Self::from_rules_with_betterleaks_prefilter(rules, None)
    }

    /// Compile a loaded rule collection while preserving database-level metadata.
    pub fn from_rule_collection_with_cache(rules: Rules, _cache: &RuleCacheConfig) -> Result<Self> {
        Self::from_rule_collection(rules)
    }

    /// Compile explicit rules with an optional source-path prefilter.
    pub fn from_rules_with_cache_and_betterleaks_prefilter(
        rules: Vec<Rule>,
        _cache: &RuleCacheConfig,
        betterleaks_prefilter: Option<BetterleaksExpr>,
    ) -> Result<Self> {
        Self::from_rules_with_betterleaks_prefilter(rules, betterleaks_prefilter)
    }

    fn compile(
        rules: Vec<Rule>,
        betterleaks_prefilter: Option<BetterleaksExpr>,
        initial_gate: InitialGate,
    ) -> Result<Self> {
        for rule in &rules {
            rule.syntax().check_http_fallbacks()?;
        }
        let rules: Vec<Arc<Rule>> = rules.into_iter().map(Arc::new).collect();
        let betterleaks_prefilter =
            betterleaks_prefilter.map(BetterleaksPathPrefilter::compile).transpose()?;
        let betterleaks_filter_engine = BetterleaksFilterEngine::compile_for_rules(&rules)?;
        if rules.is_empty() {
            bail!("No rules to compile");
        }

        let t0 = Instant::now();
        // Validate every rule's regex syntax and optional path regex eagerly without
        // compiling confirmation automatons until a rule actually matches a candidate,
        // planning gate limits directly per rule so HIR trees are dropped immediately.
        let plan_slice = |slice: &[Arc<Rule>]| -> Result<crate::gate::Plan> {
            let mut parser = regex_syntax::ParserBuilder::new().utf8(false).unicode(false).build();
            let mut out = Vec::with_capacity(slice.len());
            for rule in slice {
                rule.validate_and_cache_path_regex().map_err(|e| {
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
                let pattern = rule.syntax().uncommented_pattern();
                let hir = parser.parse(&pattern).map_err(|e| {
                    error!(
                        "Failed to parse Regex for rule '{}' (ID: {}): {}",
                        rule.name(),
                        rule.id(),
                        e
                    );
                    anyhow!(
                        "Failed to parse Regex for rule '{}' (ID: {}): {}",
                        rule.name(),
                        rule.id(),
                        e
                    )
                })?;
                if estimate_hir_nfa_states(&hir) > 4_096 {
                    rule.syntax().as_regex().map_err(|e| {
                        error!(
                            "Failed to compile Regex for rule '{}' (ID: {}): {}",
                            rule.name(),
                            rule.id(),
                            e
                        );
                        anyhow!(
                            "Failed to compile Regex for rule '{}' (ID: {}): {}",
                            rule.name(),
                            rule.id(),
                            e
                        )
                    })?;
                }
                let gate_hir =
                    (!rule.syntax().betterleaks_path_only && !pattern.is_empty()).then_some(&hir);
                out.push(crate::gate::plan_one(rule, gate_hir));
            }
            Ok(out)
        };

        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
        let plan = if rules.len() >= 32 && threads > 1 {
            let chunk_size = rules.len().div_ceil(threads);
            std::thread::scope(|scope| -> Result<crate::gate::Plan> {
                let handles: Vec<_> = rules
                    .chunks(chunk_size)
                    .map(|chunk| scope.spawn(move || plan_slice(chunk)))
                    .collect();
                let mut combined = Vec::with_capacity(rules.len());
                for handle in handles {
                    let part = handle
                        .join()
                        .map_err(|_| anyhow!("rule gate planning thread panicked"))??;
                    combined.extend(part);
                }
                Ok(combined)
            })?
        } else {
            plan_slice(&rules)?
        };

        let self_identifying_flags = Self::build_self_identifying_flags(&rules);
        let path_only_rule_indices = Self::collect_path_only_rule_indices(&rules);
        let DependencyMetadata {
            deferred_hidden_helpers,
            transitive_hidden_dependencies,
            required_windowed_dependencies,
        } = Self::build_dependency_metadata(&rules);
        let has_deferred_hidden_helpers = deferred_hidden_helpers.iter().any(|&flag| flag);
        let defer_helpers =
            has_deferred_hidden_helpers && matches!(initial_gate, InitialGate::Visible);
        let gate = if defer_helpers {
            Gate::build_filtered(&plan, |i| !deferred_hidden_helpers[i])
                .context("compile pure-Rust visible rule gate")?
        } else {
            Gate::build(plan.clone()).context("compile pure-Rust rule gate")?
        };
        let d_gate = t0.elapsed().as_secs_f64();
        let (ac_patterns, dense_states, always_rules) = gate.debug_stats();
        debug!(
            "Compiled {} rules into pure-Rust {} gate in {:.4}s (ac_patterns={}, dense_states={:?}, always={})",
            rules.len(),
            if defer_helpers { "visible" } else { "full" },
            d_gate,
            ac_patterns,
            dense_states,
            always_rules
        );
        let (visible_gate, full_gate) = if defer_helpers {
            (OnceLock::from(gate), OnceLock::new())
        } else {
            (OnceLock::new(), OnceLock::from(gate))
        };

        let betterleaks_filter_uses_fragment_raw =
            Self::build_betterleaks_filter_uses_fragment_raw(&rules);
        let betterleaks_filter_uses_line = Self::build_betterleaks_filter_uses_line(&rules);
        let betterleaks_filter_uses_captures = Self::build_betterleaks_filter_uses_captures(&rules);
        let betterleaks_filter_uses_attributes =
            Self::build_betterleaks_filter_uses_attributes(&rules);
        let gate_satisfies_keywords: Vec<bool> = rules
            .iter()
            .zip(plan.iter())
            .map(|(rule, limits)| {
                let kws = &rule.syntax().keywords;
                kws.is_empty() || kws.iter().any(String::is_empty) || !limits.keywords.is_empty()
            })
            .collect();
        let betterleaks_rule_flags = Self::build_betterleaks_rule_flags(&rules);
        let has_path_regex = rules.iter().map(|rule| rule.syntax().path.is_some()).collect();
        let has_non_betterleaks_rules = betterleaks_rule_flags.iter().any(|&flag| !flag);
        let has_non_betterleaks_visible_rules = deferred_hidden_helpers
            .iter()
            .zip(betterleaks_rule_flags.iter())
            .any(|(&deferred, &is_bl)| !deferred && !is_bl);
        let matchers = (0..rules.len()).map(|_| OnceLock::new()).collect();

        Ok(Self {
            rules,
            plan,
            visible_gate,
            full_gate,
            hidden_gate: OnceLock::new(),
            non_betterleaks_visible_gate: OnceLock::new(),
            probe: OnceLock::new(),
            visible_probe: OnceLock::new(),
            matchers,
            anchored_regexes: OnceLock::new(),
            self_identifying_flags,
            path_only_rule_indices,
            deferred_hidden_helpers,
            has_deferred_hidden_helpers,
            transitive_hidden_dependencies,
            required_windowed_dependencies,
            betterleaks_filter_uses_fragment_raw,
            betterleaks_filter_uses_line,
            betterleaks_filter_uses_captures,
            betterleaks_filter_uses_attributes,
            gate_satisfies_keywords,
            betterleaks_rule_flags,
            has_path_regex,
            has_non_betterleaks_rules,
            has_non_betterleaks_visible_rules,
            betterleaks_prefilter,
            betterleaks_filter_engine,
            cache_status: RuleCacheStatus::Bypassed,
        })
    }

    fn collect_path_only_rule_indices(rules: &[Arc<Rule>]) -> Vec<usize> {
        rules
            .iter()
            .enumerate()
            .filter_map(|(index, rule)| rule.syntax().betterleaks_path_only.then_some(index))
            .collect()
    }

    fn build_dependency_metadata(rules: &[Arc<Rule>]) -> DependencyMetadata {
        let mut id_to_indices: kingfisher_core::fx_hash::FxHashMap<String, Vec<usize>> =
            Default::default();
        let mut exact_id_to_indices: kingfisher_core::fx_hash::FxHashMap<&str, Vec<usize>> =
            Default::default();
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
                    if !matching
                        .iter()
                        .any(|&dep_idx| rules[dep_idx].syntax().betterleaks_path_only)
                    {
                        required_windowed_dependencies[index].push(matching);
                    }
                }
            }
        }

        let deferred_hidden_helpers: Vec<bool> = rules
            .iter()
            .enumerate()
            .map(|(index, rule)| !rule.visible() && has_dependents[index])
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
            crate::sort_stable(&mut deps);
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

    fn build_betterleaks_filter_uses_line(rules: &[Arc<Rule>]) -> Vec<bool> {
        rules.iter().map(|rule| rule.betterleaks_filter().is_some_and(expr_uses_line)).collect()
    }

    fn build_betterleaks_filter_uses_captures(rules: &[Arc<Rule>]) -> Vec<bool> {
        rules.iter().map(|rule| rule.betterleaks_filter().is_some_and(expr_uses_captures)).collect()
    }

    fn build_betterleaks_filter_uses_attributes(rules: &[Arc<Rule>]) -> Vec<bool> {
        rules
            .iter()
            .map(|rule| rule.betterleaks_filter().is_some_and(expr_uses_attributes))
            .collect()
    }

    /// Pure-Rust HIR literal/run/prefix prefilter gate covering all loaded rules.
    #[inline]
    pub fn gate(&self) -> &Gate {
        self.full_gate.get_or_init(|| {
            Gate::build(self.plan.clone()).expect("full rule gate builds from validated plan")
        })
    }

    /// Pure-Rust prefilter gate excluding deferred hidden dependency helpers.
    #[inline]
    pub fn visible_gate(&self) -> &Gate {
        if !self.has_deferred_hidden_helpers {
            return self.gate();
        }
        self.visible_gate.get_or_init(|| {
            Gate::build_filtered(&self.plan, |i| !self.deferred_hidden_helpers[i])
                .expect("visible rule gate builds from validated plan")
        })
    }

    /// Pure-Rust prefilter gate covering only deferred hidden dependency helpers,
    /// lazily compiled on first blob that matches a rule with hidden dependencies.
    #[inline]
    pub fn hidden_gate(&self) -> &Gate {
        self.hidden_gate.get_or_init(|| {
            Gate::build_filtered(&self.plan, |i| self.deferred_hidden_helpers[i])
                .expect("hidden rule gate builds from validated plan")
        })
    }

    /// Pure-Rust prefilter gate covering only non-deferred non-Betterleaks rules,
    /// lazily compiled on first blob whose path(s) are all prefiltered by Betterleaks.
    #[inline]
    pub fn non_betterleaks_visible_gate(&self) -> &Gate {
        self.non_betterleaks_visible_gate.get_or_init(|| {
            Gate::build_filtered(&self.plan, |i| {
                !self.deferred_hidden_helpers[i] && !self.betterleaks_rule_flags[i]
            })
            .expect("non-betterleaks visible rule gate builds from validated plan")
        })
    }

    /// Whether the database contains any deferred hidden dependency helper rules.
    #[inline]
    pub fn has_deferred_hidden_helpers(&self) -> bool {
        self.has_deferred_hidden_helpers
    }

    /// Whether a rule is a deferred hidden dependency helper.
    #[doc(hidden)]
    #[inline]
    pub fn is_deferred_hidden_helper(&self, index: usize) -> bool {
        self.deferred_hidden_helpers.get(index).copied().unwrap_or(false)
    }

    /// Whether the database contains any non-deferred non-Betterleaks rules.
    #[inline]
    pub fn has_non_betterleaks_visible_rules(&self) -> bool {
        self.has_non_betterleaks_visible_rules
    }

    /// Streaming 1 MiB negative-proof probe for large opaque files (all rules), lazily built on first use.
    #[inline]
    pub fn probe(&self) -> Option<&Probe> {
        self.probe.get_or_init(|| Probe::new(self.gate(), &self.rules)).as_ref()
    }

    /// Streaming 1 MiB negative-proof probe excluding deferred hidden dependency helpers, lazily built on first use.
    #[inline]
    pub fn visible_probe(&self) -> Option<&Probe> {
        if !self.has_deferred_hidden_helpers {
            return self.probe();
        }
        self.visible_probe.get_or_init(|| Probe::new(self.visible_gate(), &self.rules)).as_ref()
    }

    /// Lazily compiled `regex-automata` confirmation matcher for rule `index`.
    #[inline]
    pub fn matcher(&self, index: usize) -> Result<&MetaMatcher> {
        let cell =
            self.matchers.get(index).ok_or_else(|| anyhow!("rule index {index} out of bounds"))?;
        match cell.get_or_init(|| {
            let pattern = self.rules[index].syntax().uncommented_pattern();
            MetaMatcher::new(&pattern).map(Box::new).map_err(|err| err.to_string())
        }) {
            Ok(matcher) => Ok(matcher),
            Err(err) => bail!(
                "failed to compile confirmation matcher for rule '{}': {err}",
                self.rules[index].id()
            ),
        }
    }

    /// Whether rule `index` has a path regex constraint.
    #[inline]
    pub fn rule_has_path_regex(&self, index: usize) -> bool {
        self.has_path_regex.get(index).copied().unwrap_or(false)
    }

    /// Check whether rule `index` allows scanning `path`.
    #[inline]
    pub fn rule_matches_path(&self, index: usize, path: &str) -> bool {
        self.rules.get(index).is_some_and(|rule| rule.matches_path(path))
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

    /// Whether the rule at `index` has a Betterleaks filter that may inspect `finding.line`,
    /// line-relative match indices, or `finding.fragment_raw`.
    #[doc(hidden)]
    #[inline]
    pub fn betterleaks_filter_uses_line(&self, index: usize) -> bool {
        self.betterleaks_filter_uses_line.get(index).copied().unwrap_or(false)
    }

    /// Whether the rule at `index` has a Betterleaks filter that may inspect `finding.captures`.
    #[doc(hidden)]
    #[inline]
    pub fn betterleaks_filter_uses_captures(&self, index: usize) -> bool {
        self.betterleaks_filter_uses_captures.get(index).copied().unwrap_or(false)
    }

    /// Whether the rule at `index` has a Betterleaks filter that references `attributes`
    /// (including `attributes["path"]`).
    #[doc(hidden)]
    #[inline]
    pub fn betterleaks_filter_uses_attributes(&self, index: usize) -> bool {
        self.betterleaks_filter_uses_attributes.get(index).copied().unwrap_or(false)
    }

    /// Whether `expression` is literally `testPrivateKey(finding["secret"], finding["fragment_raw"])`.
    #[doc(hidden)]
    #[inline]
    pub fn is_direct_test_private_key_expr(&self, expression: &BetterleaksExpr) -> bool {
        expr_is_direct_test_private_key(expression)
    }

    /// Whether `Gate::scan` already guaranteed this rule's keyword requirement on the scanned
    /// buffer (true when the rule has no keywords, has an empty keyword, or all keywords are
    /// non-empty ASCII gated by the Aho-Corasick DFA).
    #[doc(hidden)]
    #[inline]
    pub fn gate_satisfies_keywords(&self, index: usize) -> bool {
        self.gate_satisfies_keywords.get(index).copied().unwrap_or(false)
    }

    /// Transitive hidden dependency helper rule indices required by `index`.
    #[doc(hidden)]
    #[inline]
    pub fn transitive_hidden_dependencies(&self, index: usize) -> &[usize] {
        self.transitive_hidden_dependencies.get(index).map_or(&[], Vec::as_slice)
    }

    /// Whether a rule can match a source without a content candidate.
    #[doc(hidden)]
    pub fn has_path_only_rules(&self) -> bool {
        !self.path_only_rule_indices.is_empty()
    }

    #[inline]
    pub fn num_rules(&self) -> usize {
        self.rules.len()
    }

    /// Report the cache outcome.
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

    /// Lazily compiled `regex::bytes::Regex` list retained for compatibility with
    /// external callers. Internal scanners use [`Self::matcher`] instead.
    #[inline]
    pub fn anchored_regexes(&self) -> &[Regex] {
        self.anchored_regexes.get_or_init(|| {
            self.rules
                .iter()
                .map(|rule| {
                    rule.syntax()
                        .as_regex()
                        .expect("rule regex syntax validated when constructing RulesDatabase")
                })
                .collect()
        })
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
    pub fn source_attribute_keys(&self) -> std::collections::BTreeSet<String> {
        let mut keys = std::collections::BTreeSet::new();
        keys.insert("path".into());
        let mut stack: Vec<&BetterleaksExpr> = self
            .rules
            .iter()
            .filter_map(|rule| rule.betterleaks_filter())
            .chain(self.betterleaks_prefilter.iter().map(|prefilter| &prefilter.expression))
            .collect();
        while let Some(expr) = stack.pop() {
            match expr {
                BetterleaksExpr::Member { node, property, .. } if matches!(node.as_ref(), BetterleaksExpr::Identifier { value } if value == "attributes") => {
                    if let BetterleaksExpr::String { value } = property.as_ref() {
                        keys.insert(value.clone());
                    } else {
                        keys.insert("*".into());
                    }
                }
                BetterleaksExpr::Identifier { value } if value == "attributes" => {
                    keys.insert("*".into());
                }
                BetterleaksExpr::Unary { node, .. }
                | BetterleaksExpr::Chain { node }
                | BetterleaksExpr::Predicate { node } => {
                    stack.push(node);
                }
                BetterleaksExpr::Binary { left, right, .. } => {
                    stack.extend([left.as_ref(), right.as_ref()]);
                }
                BetterleaksExpr::Member { node, property, .. } => {
                    stack.extend([node.as_ref(), property.as_ref()]);
                }
                BetterleaksExpr::Slice { node, from, to } => {
                    stack.extend([node.as_ref(), from.as_ref(), to.as_ref()]);
                }
                BetterleaksExpr::Call { callee, arguments } => {
                    stack.push(callee);
                    stack.extend(arguments);
                }
                BetterleaksExpr::Builtin { arguments, .. } => {
                    stack.extend(arguments);
                }
                BetterleaksExpr::Conditional { cond, exp1, exp2 } => {
                    stack.extend([cond.as_ref(), exp1.as_ref(), exp2.as_ref()]);
                }
                BetterleaksExpr::VariableDeclarator { value, expr, .. } => {
                    stack.extend([value.as_ref(), expr.as_ref()]);
                }
                BetterleaksExpr::Sequence { nodes } | BetterleaksExpr::Array { nodes } => {
                    stack.extend(nodes);
                }
                BetterleaksExpr::Map { pairs } => {
                    stack.extend(pairs);
                }
                BetterleaksExpr::Pair { key, value } => {
                    stack.extend([key.as_ref(), value.as_ref()]);
                }
                BetterleaksExpr::Nil
                | BetterleaksExpr::Identifier { .. }
                | BetterleaksExpr::Integer { .. }
                | BetterleaksExpr::Float { .. }
                | BetterleaksExpr::Bool { .. }
                | BetterleaksExpr::String { .. }
                | BetterleaksExpr::Pointer { .. } => {}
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
    /// helper patterns.
    pub fn evaluate_betterleaks_filter(
        &self,
        expression: &BetterleaksExpr,
        context: &BetterleaksFilterContext<'_>,
    ) -> Result<BetterleaksFilterOutcome> {
        evaluate_filter_with_engine(expression, context, &self.betterleaks_filter_engine)
    }

    /// Evaluate only a certified leading secret-only OR prefix of an exact retained root.
    #[doc(hidden)]
    pub fn evaluate_betterleaks_filter_prefix<'e>(
        &self,
        expression: &'e BetterleaksExpr,
        secret: &str,
    ) -> Result<Option<BetterleaksFilterPrefix<'e>>> {
        self.betterleaks_filter_engine.evaluate_prefix(expression, secret)
    }

    /// Evaluate a certified leading prefix (or full expression) using only `secret` and `full_match`.
    #[doc(hidden)]
    pub fn evaluate_betterleaks_filter_prefix_with_match<'e>(
        &self,
        expression: &'e BetterleaksExpr,
        secret: &str,
        full_match: &str,
    ) -> Result<Option<BetterleaksFilterPrefix<'e>>> {
        self.betterleaks_filter_engine.evaluate_prefix_with_match(expression, secret, full_match)
    }

    /// Internal scanner reuse of fixed regex results for one immutable source buffer.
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

    /// Internal scanner reuse of line-filter results, fragment character offsets,
    /// and lazy named-capture materialization (only invoked if `finding.captures` is read).
    #[doc(hidden)]
    #[expect(clippy::too_many_arguments)]
    pub fn evaluate_betterleaks_filter_with_caches_and_lazy_captures<'a>(
        &'a self,
        expression: &'a BetterleaksExpr,
        context: &'a BetterleaksFilterContext<'a>,
        line_range: std::ops::Range<usize>,
        cache: &mut BetterleaksFilterLineCache,
        fragment: &'a BetterleaksFilterFragment<'a>,
        captures_cell: &'a std::cell::OnceCell<BTreeMap<String, String>>,
        captures_fn: &'a (dyn Fn() -> BTreeMap<String, String> + 'a),
    ) -> Result<BetterleaksFilterOutcome> {
        evaluate_filter_with_engine_and_lazy_captures(
            expression,
            context,
            &self.betterleaks_filter_engine,
            line_range,
            Some(cache),
            fragment,
            (captures_cell, captures_fn),
        )
    }

    /// Evaluate the path-independent prefix of a Betterleaks finding filter during content prepass.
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

    /// Returns true when the rule at `index` is recognised as self-identifying by literal
    /// pattern shape (e.g. `GHP_`, `AIzaSy`, `xox[pbarose]`, PEM envelopes, Slack webhooks).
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

fn compute_cache_key_from_rules<'a>(rules: impl IntoIterator<Item = &'a Rule>) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(format!("cache-format={CACHE_KEY_FORMAT_VERSION}\n").as_bytes());
    input.extend_from_slice(b"engine=pure-rust-gate\n");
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
    let dir_meta = fs::symlink_metadata(&cache.cache_dir)?;
    if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
        bail!("cache location must be a directory, not a symlink");
    }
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
                debug!("Failed to read rule cache directory entry err={}", err);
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
                debug!("Failed to stat rule cache entry path={} err={}", path.display(), err);
                summary.invalid_entries += 1;
                continue;
            }
        };
        if temporary {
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
        let header = match read_legacy_cache_header(&path) {
            Ok(header) => header,
            Err(err) => {
                debug!(
                    "Ignoring invalid legacy rule cache entry during pruning path={} err={}",
                    path.display(),
                    err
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
    crate::sort_stable_by(&mut entries, |a, b| {
        b.modified.cmp(&a.modified).then_with(|| a.path.cmp(&b.path))
    });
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
                debug!("Removed stale legacy rule cache entry path={}", entry.path.display());
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                summary.removal_errors += 1;
                debug!(
                    "Failed to remove stale legacy rule cache entry path={} err={}",
                    entry.path.display(),
                    err
                );
            }
        }
    }

    Ok(summary)
}

fn read_legacy_cache_header(path: &Path) -> Result<LegacyCacheHeader> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut magic = [0_u8; 8];
    file.read_exact(&mut magic).with_context(|| format!("read magic from {}", path.display()))?;
    if magic.as_slice() != LEGACY_CACHE_MAGIC {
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
    let value: serde_json::Value =
        serde_json::from_slice(&header_bytes).context("parse legacy cache header")?;
    let mut obj =
        crate::rule::jv::expect_obj(value, "LegacyCacheHeader").map_err(|e| anyhow!(e))?;
    let cache_key = crate::rule::jv::req_str(&mut obj, "cache_key").map_err(|e| anyhow!(e))?;
    Ok(LegacyCacheHeader { cache_key })
}

fn is_cache_temp_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else { return false };
    let Some(name) = name.strip_prefix('.').and_then(|name| name.strip_suffix(".tmp")) else {
        return false;
    };
    let Some((name, uuid)) = name.rsplit_once('.') else { return false };
    let Some((name, pid)) = name.rsplit_once('.') else { return false };
    name.ends_with(".vscdb") && pid.parse::<u32>().is_ok() && crate::crypto::is_valid_uuid(uuid)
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

fn estimate_hir_nfa_states(hir: &regex_syntax::hir::Hir) -> usize {
    use regex_syntax::hir::{Class, HirKind};

    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => 1,
        HirKind::Literal(lit) => lit.0.len().max(1),
        HirKind::Class(Class::Bytes(cls)) => cls.ranges().len().max(1),
        HirKind::Class(Class::Unicode(cls)) => cls.ranges().len().max(1),
        HirKind::Capture(cap) => estimate_hir_nfa_states(&cap.sub).saturating_add(2),
        HirKind::Concat(items) => {
            items.iter().fold(0usize, |acc, h| acc.saturating_add(estimate_hir_nfa_states(h)))
        }
        HirKind::Alternation(items) => {
            items.iter().fold(items.len(), |acc, h| acc.saturating_add(estimate_hir_nfa_states(h)))
        }
        HirKind::Repetition(rep) => {
            let sub = estimate_hir_nfa_states(&rep.sub).max(1);
            let copies = rep.max.unwrap_or(rep.min.saturating_add(1)).max(rep.min) as usize;
            sub.saturating_mul(copies.max(1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Confidence, defaults::get_builtin_rules, gate::Search, rule::RuleSyntax};

    fn write_legacy_cache_file(dir: &Path, key: &str) -> PathBuf {
        let path = dir.join(format!("{key}.vscdb"));
        let header = serde_json::json!({ "cache_key": key }).to_string();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(LEGACY_CACHE_MAGIC);
        bytes.extend_from_slice(&(header.len() as u32).to_le_bytes());
        bytes.extend_from_slice(header.as_bytes());
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn redaction_builds_only_the_full_gate_and_scans_still_defer_helpers() -> Result<()> {
        let mut helper = RuleSyntax::new("acme.helper", "Helper", "(helper_[a-z]{8})");
        helper.visible = false;
        let mut primary = RuleSyntax::new("acme.primary", "Primary", "(primary_[a-z]{8})");
        primary.depends_on_rule.push(Some(crate::rule::DependsOnRule {
            rule_id: helper.id.clone(),
            verify_candidates: false,
            variable: "HELPER".into(),
            optional: false,
            within: None,
        }));
        let rules = vec![Rule::new(primary), Rule::new(helper)];
        let redact = RulesDatabase::from_redaction_rules(rules.clone())?;
        let scan = RulesDatabase::from_rules(rules)?;
        let input = b"helper_abcdefgh";
        let (hits, _) = redact.gate().scan_regions(input, |_| true);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, 1);
        assert!(redact.visible_gate.get().is_none());

        let (visible, _) = scan.visible_gate().scan_regions(input, |_| true);
        assert!(visible.is_empty());
        assert!(scan.full_gate.get().is_none());
        // Reusing either database for the other operation must keep the same rule indices.
        assert_eq!(scan.gate().scan_regions(input, |_| true).0, hits);
        assert_eq!(redact.visible_gate().scan_regions(input, |_| true).0, visible);
        Ok(())
    }

    #[test]
    fn catalogs_without_deferred_helpers_share_a_single_gate() -> Result<()> {
        let rules = vec![Rule::new(RuleSyntax::new("acme.key", "Key", "(key_[a-z]{8})"))];
        for db in
            [RulesDatabase::from_redaction_rules(rules.clone())?, RulesDatabase::from_rules(rules)?]
        {
            assert!(std::ptr::eq(db.gate(), db.visible_gate()));
        }
        Ok(())
    }

    #[test]
    fn test_pure_rust_gate_sanity() -> Result<()> {
        let rules = get_builtin_rules(Some(Confidence::Low))?;
        let db = RulesDatabase::from_rule_collection(rules)?;
        let input = b"aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n";
        let (regions, _) = db.gate().scan_regions(input, |_| true);
        let mut matched_aws = false;
        for (rule_id, search) in regions {
            let re = db.matcher(rule_id)?;
            let mut caps = re.captures();
            let mut scratch = re.scratch(false);
            let hit = match search {
                Search::Starts(starts) => starts.into_iter().any(|at| {
                    re.search_range_using(input, at..input.len(), true, &mut caps, &mut scratch)
                }),
                Search::Windows(windows) => windows.into_iter().any(|range| {
                    re.search_range_using(input, range, false, &mut caps, &mut scratch)
                }),
            };
            if hit && db.rules()[rule_id].id().contains("aws") {
                matched_aws = true;
            }
        }
        assert!(matched_aws, "pure-Rust gate must detect AWS access key");
        Ok(())
    }

    #[test]
    fn invalid_rule_regex_fails_on_database_construction() {
        let bad = Rule::new(RuleSyntax::new("acme.bad", "Bad regex", "(unclosed"));
        assert!(RulesDatabase::from_rules(vec![bad]).is_err());

        let huge = Rule::new(RuleSyntax::new("acme.huge", "Huge regex", "a{1000}{1000}"));
        assert!(RulesDatabase::from_rules(vec![huge]).is_err());
    }

    #[test]
    fn prune_rule_cache_keeps_entry_floor_and_removes_old_excess_entries() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-prune-test-{}", crate::crypto::uuid_v4()));
        fs::create_dir_all(&cache_dir)?;
        for i in 0..5 {
            write_legacy_cache_file(&cache_dir, &format!("key-{i:02}"));
        }
        let cache = RuleCacheConfig::new(&cache_dir);
        let config = RuleCachePruneConfig {
            max_entries: 2,
            max_age: Duration::ZERO,
            protected_cache_key: Some("key-04".to_string()),
            dry_run: false,
        };
        let summary =
            prune_rule_cache_at(&cache, &config, SystemTime::now() + Duration::from_secs(60))?;
        assert_eq!(summary.valid_entries, 5);
        assert!(summary.removed_entries >= 2);
        fs::remove_dir_all(&cache_dir)?;
        Ok(())
    }

    #[test]
    fn prune_rule_cache_ignores_invalid_cache_entries() -> Result<()> {
        let cache_dir =
            env::temp_dir().join(format!("kingfisher-prune-invalid-{}", crate::crypto::uuid_v4()));
        fs::create_dir_all(&cache_dir)?;
        fs::write(cache_dir.join("corrupt.vscdb"), b"not-a-cache")?;
        let cache = RuleCacheConfig::new(&cache_dir);
        let config = RuleCachePruneConfig {
            max_entries: 0,
            max_age: Duration::ZERO,
            protected_cache_key: None,
            dry_run: false,
        };
        let summary =
            prune_rule_cache_at(&cache, &config, SystemTime::now() + Duration::from_secs(60))?;
        assert_eq!(summary.invalid_entries, 1);
        assert_eq!(summary.removed_entries, 0);
        assert!(cache_dir.join("corrupt.vscdb").exists());
        fs::remove_dir_all(&cache_dir)?;
        Ok(())
    }

    #[test]
    fn non_ascii_keywords_are_not_dropped_by_ascii_gate() -> Result<()> {
        let mut syntax = RuleSyntax::new("acme.unicode-kw", "Unicode kw", "(tok_[a-z0-9]{8})");
        syntax.keywords = vec!["CAFÉ".to_string()];
        let db = RulesDatabase::from_rules(vec![Rule::new(syntax)])?;
        let input = "café tok_abcd1234".as_bytes();
        let (regions, _) = db.gate().scan_regions(input, |_| true);
        assert_eq!(regions.len(), 1);
        Ok(())
    }
}

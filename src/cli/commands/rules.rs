use std::{path::PathBuf, time::Duration};

use crate::{
    cli::commands::{output::OutputArgs, scan::ConfidenceLevel},
    rules_database::{DEFAULT_RULE_CACHE_MAX_AGE, DEFAULT_RULE_CACHE_MAX_ENTRIES},
};

// -----------------------------------------------------------------------------
// Rule Specifiers
// -----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct RuleSpecifierArgs {
    /// Load additional rules from file(s) or directories
    ///
    /// Directories are walked recursively for YAML and Betterleaks TOML files.
    /// This option can be repeated.
    pub rules_path: Vec<PathBuf>,

    /// Include a rule ID or family such as `betterleaks.github` (repeatable)
    ///
    /// Explicit selections replace the implicit `all`.
    pub rule: Vec<String>,

    /// Exclude a rule ID or family after inclusions (repeatable)
    ///
    /// Applied after `--rule`, so `--rule all --exclude-rule betterleaks.aws-access-token`
    /// enables everything except that rule.
    pub exclude_rule: Vec<String>,

    /// Load the built-in Betterleaks, Veles, and Kingfisher rules
    pub load_builtins: bool,
}

#[derive(Debug, Clone)]
pub struct RuleCacheArgs {
    /// Accepted for compatibility. Rules compile in memory.
    pub rule_cache: bool,

    /// Accepted for compatibility. Rules compile in memory.
    pub no_rule_cache: bool,

    /// Directory for pruning legacy rule cache files
    pub rule_cache_dir: Option<PathBuf>,

    /// Remove stale compiled rule cache entries before scanning
    pub prune_rule_cache: bool,

    /// Keep at least this many compiled rule cache entries when pruning
    pub rule_cache_max_entries: usize,

    /// Remove only compiled rule cache entries older than this duration when pruning
    pub rule_cache_max_age: Duration,
}

impl RuleCacheArgs {
    pub fn enabled(&self) -> bool {
        self.rule_cache || !self.no_rule_cache
    }
}

impl Default for RuleCacheArgs {
    fn default() -> Self {
        Self {
            rule_cache: false,
            no_rule_cache: false,
            rule_cache_dir: None,
            prune_rule_cache: false,
            rule_cache_max_entries: DEFAULT_RULE_CACHE_MAX_ENTRIES,
            rule_cache_max_age: DEFAULT_RULE_CACHE_MAX_AGE,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuleCacheDirArgs {
    /// Directory for pruning legacy rule cache files
    pub rule_cache_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct RuleCachePruneArgs {
    pub cache: RuleCacheDirArgs,

    /// Keep at least this many compiled rule cache entries
    pub max_entries: usize,

    /// Remove only compiled rule cache entries older than this duration
    pub max_age: Duration,

    /// Report what would be removed without deleting files
    pub dry_run: bool,
}

#[derive(Debug)]
pub struct RulesArgs {
    pub command: RulesCommand,
}

#[derive(Debug)]
pub enum RulesCommand {
    /// Check rules and verify positive and negative examples with scan-time content filters
    Check(RulesCheckArgs),

    /// Verify rule compilation in memory
    CompileCache(RulesCompileCacheArgs),

    /// Remove stale compiled rule cache entries
    PruneCache(RuleCachePruneArgs),

    /// List available rules
    List(RulesListArgs),
}

#[derive(Debug)]
pub struct RulesCheckArgs {
    /// Minimum rule confidence to inspect (includes low-confidence rules by default)
    pub confidence: ConfidenceLevel,

    /// Treat warnings as errors
    pub warnings_as_errors: bool,

    pub rules: RuleSpecifierArgs,
}

#[derive(Debug)]
pub struct RulesListArgs {
    /// Minimum rule confidence to inspect (includes low-confidence rules by default)
    pub confidence: ConfidenceLevel,

    pub rules: RuleSpecifierArgs,

    pub output_args: OutputArgs<RulesListOutputFormat>,

    /// Include full validation definitions (development builds only)
    #[cfg(debug_assertions)]
    pub show_validation: bool,
}

#[derive(Debug)]
pub struct RulesCompileCacheArgs {
    pub rules: RuleSpecifierArgs,

    /// Minimum confidence level for rules to compile
    pub confidence: ConfidenceLevel,

    pub cache: RuleCacheDirArgs,
}

// -----------------------------------------------------------------------------
// Rules List Output Format
// -----------------------------------------------------------------------------
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RulesListOutputFormat {
    /// A human-friendly text-based format
    Pretty,
    /// Pretty-printed JSON
    Json,
}

crate::cli::impl_cli_enum!(RulesListOutputFormat {
    Pretty => "pretty",
    Json => "json",
});

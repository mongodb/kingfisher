//! `kingfisher.yaml` project configuration.
//!
//! List and map values are additive. Scalar values follow the precedence
//! **CLI > environment > config > built-in default**.
//! The parser records explicit options in [`crate::cli::ArgSources`].
//! The `config_wins` helper in `src/app/config.rs` checks those sources before
//! applying scalar defaults from YAML.
//!
//! ```yaml
//! scan:
//!   confidence: medium
//!   redact: false
//! rules:
//!   enabled: ["all"]
//!   disabled: ["betterleaks.aws-access-token"]
//!   load_builtins: true
//!   cache: true
//!   cache_dir: ./.kingfisher-cache
//! validation:
//!   timeout: 10
//!   rps_per_rule:
//!     betterleaks.aws: 1.0
//! filters:
//!   max_file_size_mb: 256.0
//!   exclude: ["vendor/", "node_modules/"]
//!   skip_words: ["EXAMPLE", "TEST"]
//! output:
//!   format: json
//!   path: ./report.json
//! baseline:
//!   file: ./baseline.json
//! alerts:
//!   defaults:
//!     min_confidence: high
//!     include_secret: false
//!   webhooks:
//!     - url: https://hooks.slack.com/services/...
//!       format: slack
//! global:
//!   tls_mode: strict
//!   endpoints:
//!     - github=https://ghe.example.com/api/v3
//! git:
//!   clone_dir: ./clones
//!   keep_clones: false
//! ```
//!
//! This module parses configuration. The binary's private `app::config` module
//! reads the explicitly selected file and merges its values into
//! scan or offline redaction arguments.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use kingfisher_scanner::redact::{MAX_RECORD_LIMIT, Mode};
use serde_json::{Map, Value};

use crate::alerts::{AlertDetail, AlertFindingFilter, AlertFormat, AlertOn};
use crate::cli::commands::output::ReportOutputFormat;
use crate::cli::commands::scan::{ConfidenceLevel, ValidationFilter};
use crate::cli::global::TlsMode;

/// Conventional file name when users save a project-local config. The path
/// must still be passed explicitly via `--config`; nothing in the binary
/// auto-loads a file with this name.
pub const DEFAULT_CONFIG_NAME: &str = "kingfisher.yaml";

#[derive(Debug, Clone, Default)]
pub struct KingfisherConfig {
    pub scan: ScanConfig,
    pub redact: RedactConfig,
    pub rules: RulesConfig,
    pub validation: ValidationConfig,
    pub filters: FiltersConfig,
    pub output: OutputConfig,
    pub baseline: BaselineConfig,
    pub alerts: AlertsConfig,
    pub global: GlobalConfig,
    pub git: GitConfig,
}

/// Offline redaction defaults. Input and output paths are always supplied at run time.
#[derive(Debug, Clone, Default)]
pub struct RedactConfig {
    pub mode: Option<Mode>,
    pub replacement: Option<String>,
    pub resilient: Option<bool>,
    pub confidence: Option<ConfigConfidence>,
    pub stats: Option<bool>,
    pub max_record_bytes: Option<usize>,
    pub max_numbered_secrets: Option<usize>,
    pub max_pem_lines: Option<usize>,
    pub max_decode_depth: Option<usize>,
    pub jobs: Option<usize>,
}

// ----------------------------------------------------------------------------
// scan: behavioral knobs that map to top-level `scan` flags.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct ScanConfig {
    pub confidence: Option<ConfigConfidence>,
    pub min_entropy: Option<f32>,
    pub no_validate: Option<bool>,
    pub no_limits: Option<bool>,
    pub no_timeouts: Option<bool>,
    pub only_valid: Option<bool>,
    pub validation_filter: Option<ValidationFilter>,
    pub redact: Option<bool>,
    pub no_dedup: Option<bool>,
    pub turbo: Option<bool>,
    pub no_base64: Option<bool>,
    pub access_map: Option<bool>,
    pub rule_stats: Option<bool>,
    pub jobs: Option<usize>,
    pub git_repo_timeout: Option<u64>,
}

// ----------------------------------------------------------------------------
// rules: rule selection / sources.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct RulesConfig {
    /// Additive with explicit `--rule` selections; replaces the implicit `all` default.
    pub enabled: Vec<String>,
    /// Additive — merged with `--exclude-rule` exclusions.
    pub disabled: Vec<String>,
    /// Additive — merged with `--rules-path` paths.
    pub paths: Vec<PathBuf>,
    pub load_builtins: Option<bool>,
    pub cache: Option<bool>,
    pub cache_dir: Option<PathBuf>,
}

// ----------------------------------------------------------------------------
// validation: live validation tuning.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct ValidationConfig {
    pub timeout: Option<u64>,
    pub retries: Option<u32>,
    pub rps: Option<f64>,
    /// Additive map; serialized to `rule=rps` strings and concatenated with
    /// `--validation-rps-rule`.
    pub rps_per_rule: Vec<(String, f64)>,
    pub full_response: Option<bool>,
    pub max_response_length: Option<usize>,
}

// ----------------------------------------------------------------------------
// filters: file-, path-, content-, and finding-level filters.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct FiltersConfig {
    pub path_prefixes: Vec<String>,
    pub skip_path_prefixes: Vec<String>,
    pub file_extensions: Vec<String>,
    pub skip_file_extensions: Vec<String>,
    // v1 fields — additive with CLI.
    pub skip_words: Vec<String>,
    pub skip_regex: Vec<String>,
    pub exclude: Vec<String>,

    // v2 additions.
    pub exclude_vendor: Option<bool>,
    pub exclude_tests: Option<bool>,
    pub max_file_size_mb: Option<f64>,
    pub no_binary: Option<bool>,
    pub no_extract_archives: Option<bool>,
    pub extraction_depth: Option<usize>,
    pub no_inline_ignore: Option<bool>,
    pub no_ignore_if_contains: Option<bool>,
    pub no_safe_list: Option<bool>,
    pub ignore_expired_certs: Option<bool>,
    /// Additive — merged with `--ignore-comment`.
    pub extra_ignore_comments: Vec<String>,
    /// Additive — merged with `--skip-aws-account`.
    pub skip_aws_accounts: Vec<String>,
    pub skip_aws_account_file: Option<PathBuf>,
}

// ----------------------------------------------------------------------------
// output: report destination and format.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct OutputConfig {
    pub format: Option<ConfigReportFormat>,
    pub path: Option<PathBuf>,
}

// ----------------------------------------------------------------------------
// baseline: known-finding suppression.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct BaselineConfig {
    pub file: Option<PathBuf>,
    pub manage: Option<bool>,
}

// ----------------------------------------------------------------------------
// alerts: webhooks (existing) plus global defaults for the `--alert-*` flags.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct AlertsConfig {
    pub defaults: AlertsDefaultsConfig,
    pub webhooks: Vec<WebhookConfig>,
}

#[derive(Debug, Clone, Default)]
pub struct AlertsDefaultsConfig {
    pub format: Option<AlertFormat>,
    pub on: Option<AlertOn>,
    pub min_confidence: Option<ConfigConfidence>,
    pub include_secret: Option<bool>,
    pub report_url: Option<String>,
    pub detail: Option<AlertDetail>,
    pub finding_filter: Option<AlertFindingFilter>,
    pub prevent_empty: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct WebhookConfig {
    pub url: String,
    pub format: Option<AlertFormat>,
    pub on: Option<AlertOn>,
    pub min_confidence: Option<ConfigConfidence>,
    pub include_secret: Option<bool>,
    /// Per-webhook override of the global `--alert-report-url`. Useful when
    /// chat sinks should carry a pivot link but a SIEM-bound generic webhook
    /// shouldn't.
    pub report_url: Option<String>,
    /// Per-webhook override of the global `--alert-detail` mode.
    pub detail: Option<AlertDetail>,
    /// Per-webhook override of the global `--alert-finding-filter`.
    pub finding_filter: Option<AlertFindingFilter>,
    /// Per-webhook override of the global `--alert-prevent-empty`.
    pub prevent_empty: Option<bool>,
}

// ----------------------------------------------------------------------------
// global: top-level GlobalArgs flags.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct GlobalConfig {
    pub tls_mode: Option<ConfigTlsMode>,
    pub allow_internal_ips: Option<bool>,
    pub enable_rule_internal_ips: Option<bool>,
    pub enable_internal_ips_for: Vec<String>,
    pub no_update_check: Option<bool>,
    pub user_agent_suffix: Option<String>,
    /// Additive — merged with `--endpoint`. Each entry is `provider=url`.
    pub endpoints: Vec<String>,
    pub endpoint_config: Option<PathBuf>,
}

// ----------------------------------------------------------------------------
// git: clone behavior + provider API roots for git scans.
// ----------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct GitConfig {
    pub clone_dir: Option<PathBuf>,
    pub keep_clones: Option<bool>,
    pub repo_clone_limit: Option<usize>,
    pub include_contributors: Option<bool>,
    /// GitHub Enterprise / self-hosted GitHub API root used during enumeration
    /// and cloning. Equivalent to `--github-api-url` on the bare `scan` form
    /// or `--api-url` on `kingfisher scan github`. For *validation* of
    /// discovered tokens against the same instance, set
    /// `global.endpoints` (e.g. `github=https://ghe.example.com`).
    pub github_api_url: Option<String>,
    /// Self-hosted GitLab API root used during enumeration and cloning.
    /// Equivalent to `--gitlab-api-url`. Pair with a matching
    /// `global.endpoints` `gitlab=...` entry to also redirect token
    /// validation to the same instance.
    pub gitlab_api_url: Option<String>,
}

// ----------------------------------------------------------------------------
// Separate enums keep YAML names independent of the CLI's kebab-case values.
// ----------------------------------------------------------------------------
#[derive(Debug, Copy, Clone)]
pub enum ConfigConfidence {
    Low,
    Medium,
    High,
}

impl ConfigConfidence {
    fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        match s {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            _ => bail!("invalid confidence `{s}`, expected low, medium, or high"),
        }
    }
}

impl From<ConfigConfidence> for ConfidenceLevel {
    fn from(c: ConfigConfidence) -> Self {
        match c {
            ConfigConfidence::Low => ConfidenceLevel::Low,
            ConfigConfidence::Medium => ConfidenceLevel::Medium,
            ConfigConfidence::High => ConfidenceLevel::High,
        }
    }
}

impl From<ConfidenceLevel> for ConfigConfidence {
    fn from(c: ConfidenceLevel) -> Self {
        match c {
            ConfidenceLevel::Low => ConfigConfidence::Low,
            ConfidenceLevel::Medium => ConfigConfidence::Medium,
            ConfidenceLevel::High => ConfigConfidence::High,
        }
    }
}

#[derive(Debug, Copy, Clone)]
pub enum ConfigTlsMode {
    Strict,
    Lax,
    Off,
}

impl ConfigTlsMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Lax => "lax",
            Self::Off => "off",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        match s {
            "strict" => Ok(Self::Strict),
            "lax" => Ok(Self::Lax),
            "off" => Ok(Self::Off),
            _ => bail!("invalid tls_mode `{s}`, expected strict, lax, or off"),
        }
    }
}

impl From<ConfigTlsMode> for TlsMode {
    fn from(m: ConfigTlsMode) -> Self {
        match m {
            ConfigTlsMode::Strict => TlsMode::Strict,
            ConfigTlsMode::Lax => TlsMode::Lax,
            ConfigTlsMode::Off => TlsMode::Off,
        }
    }
}

impl From<TlsMode> for ConfigTlsMode {
    fn from(m: TlsMode) -> Self {
        match m {
            TlsMode::Strict => ConfigTlsMode::Strict,
            TlsMode::Lax => ConfigTlsMode::Lax,
            TlsMode::Off => ConfigTlsMode::Off,
        }
    }
}

#[derive(Debug, Copy, Clone)]
pub enum ConfigReportFormat {
    Pretty,
    Json,
    Jsonl,
    Bson,
    Toon,
    Sarif,
    Html,
}

impl ConfigReportFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pretty => "pretty",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Bson => "bson",
            Self::Toon => "toon",
            Self::Sarif => "sarif",
            Self::Html => "html",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        match s {
            "pretty" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            "jsonl" => Ok(Self::Jsonl),
            "bson" => Ok(Self::Bson),
            "toon" => Ok(Self::Toon),
            "sarif" => Ok(Self::Sarif),
            "html" => Ok(Self::Html),
            _ => bail!("invalid output format `{s}`"),
        }
    }
}

impl From<ConfigReportFormat> for ReportOutputFormat {
    fn from(f: ConfigReportFormat) -> Self {
        match f {
            ConfigReportFormat::Pretty => ReportOutputFormat::Pretty,
            ConfigReportFormat::Json => ReportOutputFormat::Json,
            ConfigReportFormat::Jsonl => ReportOutputFormat::Jsonl,
            ConfigReportFormat::Bson => ReportOutputFormat::Bson,
            ConfigReportFormat::Toon => ReportOutputFormat::Toon,
            ConfigReportFormat::Sarif => ReportOutputFormat::Sarif,
            ConfigReportFormat::Html => ReportOutputFormat::Html,
        }
    }
}

impl From<ReportOutputFormat> for ConfigReportFormat {
    fn from(f: ReportOutputFormat) -> Self {
        match f {
            ReportOutputFormat::Pretty => ConfigReportFormat::Pretty,
            ReportOutputFormat::Json => ConfigReportFormat::Json,
            ReportOutputFormat::Jsonl => ConfigReportFormat::Jsonl,
            ReportOutputFormat::Bson => ConfigReportFormat::Bson,
            ReportOutputFormat::Toon => ConfigReportFormat::Toon,
            ReportOutputFormat::Sarif => ConfigReportFormat::Sarif,
            ReportOutputFormat::Html => ConfigReportFormat::Html,
        }
    }
}

fn opt_bool(v: Value, field: &str) -> Result<Option<bool>> {
    match v {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(b)),
        _ => bail!("expected boolean for `{field}`"),
    }
}

fn opt_u64(v: Value, field: &str) -> Result<Option<u64>> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => Ok(Some(
            n.as_u64().with_context(|| format!("expected unsigned integer for `{field}`"))?,
        )),
        _ => bail!("expected unsigned integer for `{field}`"),
    }
}

fn opt_usize(v: Value, field: &str) -> Result<Option<usize>> {
    match opt_u64(v, field)? {
        None => Ok(None),
        Some(n) => {
            Ok(Some(usize::try_from(n).with_context(|| format!("integer overflow for `{field}`"))?))
        }
    }
}

fn opt_u32(v: Value, field: &str) -> Result<Option<u32>> {
    match opt_u64(v, field)? {
        None => Ok(None),
        Some(n) => {
            Ok(Some(u32::try_from(n).with_context(|| format!("integer overflow for `{field}`"))?))
        }
    }
}

fn opt_f64(v: Value, field: &str) -> Result<Option<f64>> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => {
            Ok(Some(n.as_f64().with_context(|| format!("expected number for `{field}`"))?))
        }
        _ => bail!("expected number for `{field}`"),
    }
}

fn opt_string(v: Value, field: &str) -> Result<Option<String>> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        _ => bail!("expected string for `{field}`"),
    }
}

fn opt_path(v: Value, field: &str) -> Result<Option<PathBuf>> {
    Ok(opt_string(v, field)?.map(PathBuf::from))
}

fn vec_string(v: Value, field: &str) -> Result<Vec<String>> {
    match v {
        Value::Array(items) => items
            .into_iter()
            .map(|item| match item {
                Value::String(s) => Ok(s),
                _ => bail!("expected string entry in `{field}`"),
            })
            .collect(),
        _ => bail!("expected list for `{field}`"),
    }
}

fn vec_path(v: Value, field: &str) -> Result<Vec<PathBuf>> {
    Ok(vec_string(v, field)?.into_iter().map(PathBuf::from).collect())
}

fn expect_object(v: Value, section: &str) -> Result<Map<String, Value>> {
    match v {
        Value::Object(map) => Ok(map),
        _ => bail!("expected mapping for `{section}`"),
    }
}

fn parse_validation_filter(s: &str) -> Result<ValidationFilter> {
    match s {
        "all" => Ok(ValidationFilter::All),
        "active" => Ok(ValidationFilter::Active),
        "actionable" => Ok(ValidationFilter::Actionable),
        _ => bail!("invalid validation_filter `{s}`"),
    }
}

fn validation_filter_str(f: ValidationFilter) -> &'static str {
    match f {
        ValidationFilter::All => "all",
        ValidationFilter::Active => "active",
        ValidationFilter::Actionable => "actionable",
    }
}

fn parse_alert_format(s: &str) -> Result<AlertFormat> {
    match s {
        "slack" => Ok(AlertFormat::Slack),
        "teams" => Ok(AlertFormat::Teams),
        "generic" => Ok(AlertFormat::Generic),
        "discord" => Ok(AlertFormat::Discord),
        "mattermost" => Ok(AlertFormat::Mattermost),
        "googlechat" => Ok(AlertFormat::Googlechat),
        _ => bail!("invalid alert format `{s}`"),
    }
}

fn alert_format_str(f: AlertFormat) -> &'static str {
    match f {
        AlertFormat::Slack => "slack",
        AlertFormat::Teams => "teams",
        AlertFormat::Generic => "generic",
        AlertFormat::Discord => "discord",
        AlertFormat::Mattermost => "mattermost",
        AlertFormat::Googlechat => "googlechat",
    }
}

fn parse_alert_on(s: &str) -> Result<AlertOn> {
    match s {
        "findings" => Ok(AlertOn::Findings),
        "always" => Ok(AlertOn::Always),
        _ => bail!("invalid alert `on` value `{s}`"),
    }
}

fn alert_on_str(v: AlertOn) -> &'static str {
    match v {
        AlertOn::Findings => "findings",
        AlertOn::Always => "always",
    }
}

fn parse_alert_detail(s: &str) -> Result<AlertDetail> {
    match s {
        "summary" => Ok(AlertDetail::Summary),
        "detail" => Ok(AlertDetail::Detail),
        "auto" => Ok(AlertDetail::Auto),
        _ => bail!("invalid alert detail `{s}`"),
    }
}

fn alert_detail_str(v: AlertDetail) -> &'static str {
    match v {
        AlertDetail::Summary => "summary",
        AlertDetail::Detail => "detail",
        AlertDetail::Auto => "auto",
    }
}

fn parse_alert_finding_filter(s: &str) -> Result<AlertFindingFilter> {
    match s {
        "all" => Ok(AlertFindingFilter::All),
        "exclude-inactive" => Ok(AlertFindingFilter::ExcludeInactive),
        "only-active" => Ok(AlertFindingFilter::OnlyActive),
        "access-map-only" => Ok(AlertFindingFilter::AccessMapOnly),
        _ => bail!("invalid alert finding_filter `{s}`"),
    }
}

fn alert_finding_filter_str(v: AlertFindingFilter) -> &'static str {
    match v {
        AlertFindingFilter::All => "all",
        AlertFindingFilter::ExcludeInactive => "exclude-inactive",
        AlertFindingFilter::OnlyActive => "only-active",
        AlertFindingFilter::AccessMapOnly => "access-map-only",
    }
}

fn parse_enum_opt<T>(v: Value, field: &str, f: fn(&str) -> Result<T>) -> Result<Option<T>> {
    opt_string(v, field)?.map(|s| f(&s)).transpose()
}

fn parse_config_value(root: Value) -> Result<KingfisherConfig> {
    let map = expect_object(root, "root")?;
    let mut cfg = KingfisherConfig::default();
    for (key, val) in map {
        match key.as_str() {
            "scan" => {
                for (k, v) in expect_object(val, "scan")? {
                    match k.as_str() {
                        "confidence" => {
                            cfg.scan.confidence =
                                parse_enum_opt(v, "scan.confidence", ConfigConfidence::parse)?
                        }
                        "min_entropy" => {
                            cfg.scan.min_entropy = opt_f64(v, "scan.min_entropy")?.map(|x| x as f32)
                        }
                        "no_validate" => cfg.scan.no_validate = opt_bool(v, "scan.no_validate")?,
                        "no_limits" => cfg.scan.no_limits = opt_bool(v, "scan.no_limits")?,
                        "no_timeouts" => cfg.scan.no_timeouts = opt_bool(v, "scan.no_timeouts")?,
                        "only_valid" => cfg.scan.only_valid = opt_bool(v, "scan.only_valid")?,
                        "validation_filter" => {
                            cfg.scan.validation_filter = parse_enum_opt(
                                v,
                                "scan.validation_filter",
                                parse_validation_filter,
                            )?
                        }
                        "redact" => cfg.scan.redact = opt_bool(v, "scan.redact")?,
                        "no_dedup" => cfg.scan.no_dedup = opt_bool(v, "scan.no_dedup")?,
                        "turbo" => cfg.scan.turbo = opt_bool(v, "scan.turbo")?,
                        "no_base64" => cfg.scan.no_base64 = opt_bool(v, "scan.no_base64")?,
                        "access_map" => cfg.scan.access_map = opt_bool(v, "scan.access_map")?,
                        "rule_stats" => cfg.scan.rule_stats = opt_bool(v, "scan.rule_stats")?,
                        "jobs" => cfg.scan.jobs = opt_usize(v, "scan.jobs")?,
                        "git_repo_timeout" => {
                            cfg.scan.git_repo_timeout = opt_u64(v, "scan.git_repo_timeout")?
                        }
                        other => bail!("unknown field `{other}` in `scan`"),
                    }
                }
            }
            "redact" => {
                if val.is_null() {
                    continue;
                }
                let redact = &mut cfg.redact;
                for (k, v) in expect_object(val, "redact")? {
                    match k.as_str() {
                        "mode" => {
                            redact.mode = parse_enum_opt(v, "redact.mode", |s| match s {
                                "stream" => Ok(Mode::Stream),
                                "whole" => Ok(Mode::Whole),
                                _ => bail!("invalid redact.mode `{s}`, expected stream or whole"),
                            })?
                        }
                        "replacement" => redact.replacement = opt_string(v, "redact.replacement")?,
                        "resilient" => redact.resilient = opt_bool(v, "redact.resilient")?,
                        "confidence" => {
                            redact.confidence =
                                parse_enum_opt(v, "redact.confidence", ConfigConfidence::parse)?
                        }
                        "stats" => redact.stats = opt_bool(v, "redact.stats")?,
                        "max_record_bytes" => {
                            redact.max_record_bytes = opt_usize(v, "redact.max_record_bytes")?
                        }
                        "max_numbered_secrets" => {
                            redact.max_numbered_secrets =
                                opt_usize(v, "redact.max_numbered_secrets")?
                        }
                        "max_pem_lines" => {
                            redact.max_pem_lines = opt_usize(v, "redact.max_pem_lines")?
                        }
                        "max_decode_depth" => {
                            redact.max_decode_depth = opt_usize(v, "redact.max_decode_depth")?
                        }
                        "jobs" => redact.jobs = opt_usize(v, "redact.jobs")?,
                        other => bail!("unknown field `{other}` in `redact`"),
                    }
                }
            }
            "rules" => {
                let mut saw_disabled = false;
                for (k, v) in expect_object(val, "rules")? {
                    match k.as_str() {
                        "enabled" => cfg.rules.enabled = vec_string(v, "rules.enabled")?,
                        "disabled" | "exclude" | "excluded" => {
                            if saw_disabled {
                                bail!("duplicate field `disabled` in `rules`");
                            }
                            saw_disabled = true;
                            cfg.rules.disabled = vec_string(v, "rules.disabled")?;
                        }
                        "paths" => cfg.rules.paths = vec_path(v, "rules.paths")?,
                        "load_builtins" => {
                            cfg.rules.load_builtins = opt_bool(v, "rules.load_builtins")?
                        }
                        "cache" => cfg.rules.cache = opt_bool(v, "rules.cache")?,
                        "cache_dir" => cfg.rules.cache_dir = opt_path(v, "rules.cache_dir")?,
                        other => bail!("unknown field `{other}` in `rules`"),
                    }
                }
            }
            "validation" => {
                for (k, v) in expect_object(val, "validation")? {
                    match k.as_str() {
                        "timeout" => cfg.validation.timeout = opt_u64(v, "validation.timeout")?,
                        "retries" => cfg.validation.retries = opt_u32(v, "validation.retries")?,
                        "rps" => cfg.validation.rps = opt_f64(v, "validation.rps")?,
                        "rps_per_rule" => {
                            for (rk, rv) in expect_object(v, "validation.rps_per_rule")? {
                                let n = match rv {
                                    Value::Number(num) => num
                                        .as_f64()
                                        .context("expected number in validation.rps_per_rule")?,
                                    _ => bail!("expected number for validation.rps_per_rule[{rk}]"),
                                };
                                match cfg
                                    .validation
                                    .rps_per_rule
                                    .binary_search_by(|(k, _)| k.as_str().cmp(rk.as_str()))
                                {
                                    Ok(idx) => cfg.validation.rps_per_rule[idx].1 = n,
                                    Err(idx) => cfg.validation.rps_per_rule.insert(idx, (rk, n)),
                                }
                            }
                        }
                        "full_response" => {
                            cfg.validation.full_response = opt_bool(v, "validation.full_response")?
                        }
                        "max_response_length" => {
                            cfg.validation.max_response_length =
                                opt_usize(v, "validation.max_response_length")?
                        }
                        other => bail!("unknown field `{other}` in `validation`"),
                    }
                }
            }
            "filters" => {
                for (k, v) in expect_object(val, "filters")? {
                    match k.as_str() {
                        "path_prefixes" => {
                            cfg.filters.path_prefixes = vec_string(v, "filters.path_prefixes")?
                        }
                        "skip_path_prefixes" => {
                            cfg.filters.skip_path_prefixes =
                                vec_string(v, "filters.skip_path_prefixes")?
                        }
                        "file_extensions" => {
                            cfg.filters.file_extensions = vec_string(v, "filters.file_extensions")?
                        }
                        "skip_file_extensions" => {
                            cfg.filters.skip_file_extensions =
                                vec_string(v, "filters.skip_file_extensions")?
                        }
                        "skip_words" => {
                            cfg.filters.skip_words = vec_string(v, "filters.skip_words")?
                        }
                        "skip_regex" => {
                            cfg.filters.skip_regex = vec_string(v, "filters.skip_regex")?
                        }
                        "exclude" => cfg.filters.exclude = vec_string(v, "filters.exclude")?,
                        "exclude_vendor" => {
                            cfg.filters.exclude_vendor = opt_bool(v, "filters.exclude_vendor")?
                        }
                        "exclude_tests" => {
                            cfg.filters.exclude_tests = opt_bool(v, "filters.exclude_tests")?
                        }
                        "max_file_size_mb" => {
                            cfg.filters.max_file_size_mb = opt_f64(v, "filters.max_file_size_mb")?
                        }
                        "no_binary" => cfg.filters.no_binary = opt_bool(v, "filters.no_binary")?,
                        "no_extract_archives" => {
                            cfg.filters.no_extract_archives =
                                opt_bool(v, "filters.no_extract_archives")?
                        }
                        "extraction_depth" => {
                            cfg.filters.extraction_depth = opt_usize(v, "filters.extraction_depth")?
                        }
                        "no_inline_ignore" => {
                            cfg.filters.no_inline_ignore = opt_bool(v, "filters.no_inline_ignore")?
                        }
                        "no_ignore_if_contains" => {
                            cfg.filters.no_ignore_if_contains =
                                opt_bool(v, "filters.no_ignore_if_contains")?
                        }
                        "no_safe_list" => {
                            cfg.filters.no_safe_list = opt_bool(v, "filters.no_safe_list")?
                        }
                        "ignore_expired_certs" => {
                            cfg.filters.ignore_expired_certs =
                                opt_bool(v, "filters.ignore_expired_certs")?
                        }
                        "extra_ignore_comments" => {
                            cfg.filters.extra_ignore_comments =
                                vec_string(v, "filters.extra_ignore_comments")?
                        }
                        "skip_aws_accounts" => {
                            cfg.filters.skip_aws_accounts =
                                vec_string(v, "filters.skip_aws_accounts")?
                        }
                        "skip_aws_account_file" => {
                            cfg.filters.skip_aws_account_file =
                                opt_path(v, "filters.skip_aws_account_file")?
                        }
                        other => bail!("unknown field `{other}` in `filters`"),
                    }
                }
            }
            "output" => {
                for (k, v) in expect_object(val, "output")? {
                    match k.as_str() {
                        "format" => {
                            cfg.output.format =
                                parse_enum_opt(v, "output.format", ConfigReportFormat::parse)?
                        }
                        "path" => cfg.output.path = opt_path(v, "output.path")?,
                        other => bail!("unknown field `{other}` in `output`"),
                    }
                }
            }
            "baseline" => {
                for (k, v) in expect_object(val, "baseline")? {
                    match k.as_str() {
                        "file" => cfg.baseline.file = opt_path(v, "baseline.file")?,
                        "manage" => cfg.baseline.manage = opt_bool(v, "baseline.manage")?,
                        other => bail!("unknown field `{other}` in `baseline`"),
                    }
                }
            }
            "alerts" => {
                for (k, v) in expect_object(val, "alerts")? {
                    match k.as_str() {
                        "defaults" => {
                            for (dk, dv) in expect_object(v, "alerts.defaults")? {
                                match dk.as_str() {
                                    "format" => {
                                        cfg.alerts.defaults.format = parse_enum_opt(
                                            dv,
                                            "alerts.defaults.format",
                                            parse_alert_format,
                                        )?
                                    }
                                    "on" => {
                                        cfg.alerts.defaults.on = parse_enum_opt(
                                            dv,
                                            "alerts.defaults.on",
                                            parse_alert_on,
                                        )?
                                    }
                                    "min_confidence" => {
                                        cfg.alerts.defaults.min_confidence = parse_enum_opt(
                                            dv,
                                            "alerts.defaults.min_confidence",
                                            ConfigConfidence::parse,
                                        )?
                                    }
                                    "include_secret" => {
                                        cfg.alerts.defaults.include_secret =
                                            opt_bool(dv, "alerts.defaults.include_secret")?
                                    }
                                    "report_url" => {
                                        cfg.alerts.defaults.report_url =
                                            opt_string(dv, "alerts.defaults.report_url")?
                                    }
                                    "detail" => {
                                        cfg.alerts.defaults.detail = parse_enum_opt(
                                            dv,
                                            "alerts.defaults.detail",
                                            parse_alert_detail,
                                        )?
                                    }
                                    "finding_filter" => {
                                        cfg.alerts.defaults.finding_filter = parse_enum_opt(
                                            dv,
                                            "alerts.defaults.finding_filter",
                                            parse_alert_finding_filter,
                                        )?
                                    }
                                    "prevent_empty" => {
                                        cfg.alerts.defaults.prevent_empty =
                                            opt_bool(dv, "alerts.defaults.prevent_empty")?
                                    }
                                    other => bail!("unknown field `{other}` in `alerts.defaults`"),
                                }
                            }
                        }
                        "webhooks" => {
                            let Value::Array(items) = v else {
                                bail!("expected list for `alerts.webhooks`");
                            };
                            for item in items {
                                let mut url = None;
                                let mut format = None;
                                let mut on = None;
                                let mut min_confidence = None;
                                let mut include_secret = None;
                                let mut report_url = None;
                                let mut detail = None;
                                let mut finding_filter = None;
                                let mut prevent_empty = None;
                                for (wk, wv) in expect_object(item, "alerts.webhooks[]")? {
                                    match wk.as_str() {
                                        "url" => url = opt_string(wv, "alerts.webhooks[].url")?,
                                        "format" => {
                                            format = parse_enum_opt(
                                                wv,
                                                "alerts.webhooks[].format",
                                                parse_alert_format,
                                            )?
                                        }
                                        "on" => {
                                            on = parse_enum_opt(
                                                wv,
                                                "alerts.webhooks[].on",
                                                parse_alert_on,
                                            )?
                                        }
                                        "min_confidence" => {
                                            min_confidence = parse_enum_opt(
                                                wv,
                                                "alerts.webhooks[].min_confidence",
                                                ConfigConfidence::parse,
                                            )?
                                        }
                                        "include_secret" => {
                                            include_secret =
                                                opt_bool(wv, "alerts.webhooks[].include_secret")?
                                        }
                                        "report_url" => {
                                            report_url =
                                                opt_string(wv, "alerts.webhooks[].report_url")?
                                        }
                                        "detail" => {
                                            detail = parse_enum_opt(
                                                wv,
                                                "alerts.webhooks[].detail",
                                                parse_alert_detail,
                                            )?
                                        }
                                        "finding_filter" => {
                                            finding_filter = parse_enum_opt(
                                                wv,
                                                "alerts.webhooks[].finding_filter",
                                                parse_alert_finding_filter,
                                            )?
                                        }
                                        "prevent_empty" => {
                                            prevent_empty =
                                                opt_bool(wv, "alerts.webhooks[].prevent_empty")?
                                        }
                                        other => {
                                            bail!("unknown field `{other}` in `alerts.webhooks[]`")
                                        }
                                    }
                                }
                                let url = url.context(
                                    "missing required field `url` in `alerts.webhooks[]`",
                                )?;
                                cfg.alerts.webhooks.push(WebhookConfig {
                                    url,
                                    format,
                                    on,
                                    min_confidence,
                                    include_secret,
                                    report_url,
                                    detail,
                                    finding_filter,
                                    prevent_empty,
                                });
                            }
                        }
                        other => bail!("unknown field `{other}` in `alerts`"),
                    }
                }
            }
            "global" => {
                for (k, v) in expect_object(val, "global")? {
                    match k.as_str() {
                        "tls_mode" => {
                            cfg.global.tls_mode =
                                parse_enum_opt(v, "global.tls_mode", ConfigTlsMode::parse)?
                        }
                        "allow_internal_ips" => {
                            cfg.global.allow_internal_ips =
                                opt_bool(v, "global.allow_internal_ips")?
                        }
                        "enable_rule_internal_ips" => {
                            cfg.global.enable_rule_internal_ips =
                                opt_bool(v, "global.enable_rule_internal_ips")?
                        }
                        "enable_internal_ips_for" => {
                            cfg.global.enable_internal_ips_for =
                                vec_string(v, "global.enable_internal_ips_for")?
                        }
                        "no_update_check" => {
                            cfg.global.no_update_check = opt_bool(v, "global.no_update_check")?
                        }
                        "user_agent_suffix" => {
                            cfg.global.user_agent_suffix =
                                opt_string(v, "global.user_agent_suffix")?
                        }
                        "endpoints" => cfg.global.endpoints = vec_string(v, "global.endpoints")?,
                        "endpoint_config" => {
                            cfg.global.endpoint_config = opt_path(v, "global.endpoint_config")?
                        }
                        other => bail!("unknown field `{other}` in `global`"),
                    }
                }
            }
            "git" => {
                for (k, v) in expect_object(val, "git")? {
                    match k.as_str() {
                        "clone_dir" => cfg.git.clone_dir = opt_path(v, "git.clone_dir")?,
                        "keep_clones" => cfg.git.keep_clones = opt_bool(v, "git.keep_clones")?,
                        "repo_clone_limit" => {
                            cfg.git.repo_clone_limit = opt_usize(v, "git.repo_clone_limit")?
                        }
                        "include_contributors" => {
                            cfg.git.include_contributors = opt_bool(v, "git.include_contributors")?
                        }
                        "github_api_url" => {
                            cfg.git.github_api_url = opt_string(v, "git.github_api_url")?
                        }
                        "gitlab_api_url" => {
                            cfg.git.gitlab_api_url = opt_string(v, "git.gitlab_api_url")?
                        }
                        other => bail!("unknown field `{other}` in `git`"),
                    }
                }
            }
            other => bail!("unknown field `{other}` in config"),
        }
    }
    Ok(cfg)
}

fn put_opt(m: &mut Map<String, Value>, k: &str, v: Option<Value>) {
    if let Some(val) = v {
        m.insert(k.to_string(), val);
    }
}
fn put_strs(m: &mut Map<String, Value>, k: &str, v: &[String]) {
    if !v.is_empty() {
        m.insert(k.to_string(), Value::Array(v.iter().cloned().map(Value::String).collect()));
    }
}
fn put_paths(m: &mut Map<String, Value>, k: &str, v: &[PathBuf]) {
    if !v.is_empty() {
        m.insert(
            k.to_string(),
            Value::Array(
                v.iter().map(|p| Value::String(p.to_string_lossy().into_owned())).collect(),
            ),
        );
    }
}
fn put_opt_path(m: &mut Map<String, Value>, k: &str, v: &Option<PathBuf>) {
    if let Some(p) = v {
        m.insert(k.to_string(), Value::String(p.to_string_lossy().into_owned()));
    }
}
fn put_opt_f64(m: &mut Map<String, Value>, k: &str, v: Option<f64>) {
    if let Some(n) = v.and_then(serde_json::Number::from_f64) {
        m.insert(k.to_string(), Value::Number(n));
    }
}

impl KingfisherConfig {
    pub fn to_json_value(&self) -> Value {
        let mut root = Map::new();

        let mut scan = Map::new();
        put_opt(
            &mut scan,
            "confidence",
            self.scan.confidence.map(|c| Value::String(c.as_str().into())),
        );
        put_opt_f64(&mut scan, "min_entropy", self.scan.min_entropy.map(f64::from));
        put_opt(&mut scan, "no_validate", self.scan.no_validate.map(Value::Bool));
        put_opt(&mut scan, "no_limits", self.scan.no_limits.map(Value::Bool));
        put_opt(&mut scan, "no_timeouts", self.scan.no_timeouts.map(Value::Bool));
        put_opt(&mut scan, "only_valid", self.scan.only_valid.map(Value::Bool));
        put_opt(
            &mut scan,
            "validation_filter",
            self.scan.validation_filter.map(|f| Value::String(validation_filter_str(f).into())),
        );
        put_opt(&mut scan, "redact", self.scan.redact.map(Value::Bool));
        put_opt(&mut scan, "no_dedup", self.scan.no_dedup.map(Value::Bool));
        put_opt(&mut scan, "turbo", self.scan.turbo.map(Value::Bool));
        put_opt(&mut scan, "no_base64", self.scan.no_base64.map(Value::Bool));
        put_opt(&mut scan, "access_map", self.scan.access_map.map(Value::Bool));
        put_opt(&mut scan, "rule_stats", self.scan.rule_stats.map(Value::Bool));
        put_opt(&mut scan, "jobs", self.scan.jobs.map(|n| Value::from(n as u64)));
        put_opt(&mut scan, "git_repo_timeout", self.scan.git_repo_timeout.map(Value::from));
        if !scan.is_empty() {
            root.insert("scan".into(), Value::Object(scan));
        }

        let mut redact = Map::new();
        let defaults = &self.redact;
        put_opt(
            &mut redact,
            "mode",
            defaults.mode.map(|m| {
                Value::from(match m {
                    Mode::Stream => "stream",
                    Mode::Whole => "whole",
                })
            }),
        );
        put_opt(&mut redact, "replacement", defaults.replacement.clone().map(Value::String));
        put_opt(&mut redact, "resilient", defaults.resilient.map(Value::Bool));
        put_opt(&mut redact, "confidence", defaults.confidence.map(|c| Value::from(c.as_str())));
        put_opt(&mut redact, "stats", defaults.stats.map(Value::Bool));
        put_opt(&mut redact, "max_record_bytes", defaults.max_record_bytes.map(Value::from));
        put_opt(
            &mut redact,
            "max_numbered_secrets",
            defaults.max_numbered_secrets.map(Value::from),
        );
        put_opt(&mut redact, "max_pem_lines", defaults.max_pem_lines.map(Value::from));
        put_opt(&mut redact, "max_decode_depth", defaults.max_decode_depth.map(Value::from));
        put_opt(&mut redact, "jobs", defaults.jobs.map(Value::from));
        if !redact.is_empty() {
            root.insert("redact".into(), Value::Object(redact));
        }

        let mut rules = Map::new();
        put_strs(&mut rules, "enabled", &self.rules.enabled);
        put_strs(&mut rules, "disabled", &self.rules.disabled);
        put_paths(&mut rules, "paths", &self.rules.paths);
        put_opt(&mut rules, "load_builtins", self.rules.load_builtins.map(Value::Bool));
        put_opt(&mut rules, "cache", self.rules.cache.map(Value::Bool));
        put_opt_path(&mut rules, "cache_dir", &self.rules.cache_dir);
        if !rules.is_empty() {
            root.insert("rules".into(), Value::Object(rules));
        }

        let mut val = Map::new();
        put_opt(&mut val, "timeout", self.validation.timeout.map(Value::from));
        put_opt(&mut val, "retries", self.validation.retries.map(Value::from));
        put_opt_f64(&mut val, "rps", self.validation.rps);
        if !self.validation.rps_per_rule.is_empty() {
            let mut m = Map::new();
            for (k, v) in &self.validation.rps_per_rule {
                if let Some(num) = serde_json::Number::from_f64(*v) {
                    m.insert(k.clone(), Value::Number(num));
                }
            }
            val.insert("rps_per_rule".into(), Value::Object(m));
        }
        put_opt(&mut val, "full_response", self.validation.full_response.map(Value::Bool));
        put_opt(
            &mut val,
            "max_response_length",
            self.validation.max_response_length.map(|n| Value::from(n as u64)),
        );
        if !val.is_empty() {
            root.insert("validation".into(), Value::Object(val));
        }

        let mut flt = Map::new();
        put_strs(&mut flt, "path_prefixes", &self.filters.path_prefixes);
        put_strs(&mut flt, "skip_path_prefixes", &self.filters.skip_path_prefixes);
        put_strs(&mut flt, "file_extensions", &self.filters.file_extensions);
        put_strs(&mut flt, "skip_file_extensions", &self.filters.skip_file_extensions);
        put_strs(&mut flt, "skip_words", &self.filters.skip_words);
        put_strs(&mut flt, "skip_regex", &self.filters.skip_regex);
        put_strs(&mut flt, "exclude", &self.filters.exclude);
        put_opt(&mut flt, "exclude_vendor", self.filters.exclude_vendor.map(Value::Bool));
        put_opt(&mut flt, "exclude_tests", self.filters.exclude_tests.map(Value::Bool));
        put_opt_f64(&mut flt, "max_file_size_mb", self.filters.max_file_size_mb);
        put_opt(&mut flt, "no_binary", self.filters.no_binary.map(Value::Bool));
        put_opt(&mut flt, "no_extract_archives", self.filters.no_extract_archives.map(Value::Bool));
        put_opt(
            &mut flt,
            "extraction_depth",
            self.filters.extraction_depth.map(|n| Value::from(n as u64)),
        );
        put_opt(&mut flt, "no_inline_ignore", self.filters.no_inline_ignore.map(Value::Bool));
        put_opt(
            &mut flt,
            "no_ignore_if_contains",
            self.filters.no_ignore_if_contains.map(Value::Bool),
        );
        put_opt(&mut flt, "no_safe_list", self.filters.no_safe_list.map(Value::Bool));
        put_opt(
            &mut flt,
            "ignore_expired_certs",
            self.filters.ignore_expired_certs.map(Value::Bool),
        );
        put_strs(&mut flt, "extra_ignore_comments", &self.filters.extra_ignore_comments);
        put_strs(&mut flt, "skip_aws_accounts", &self.filters.skip_aws_accounts);
        put_opt_path(&mut flt, "skip_aws_account_file", &self.filters.skip_aws_account_file);
        if !flt.is_empty() {
            root.insert("filters".into(), Value::Object(flt));
        }

        let mut out = Map::new();
        put_opt(&mut out, "format", self.output.format.map(|f| Value::String(f.as_str().into())));
        put_opt_path(&mut out, "path", &self.output.path);
        if !out.is_empty() {
            root.insert("output".into(), Value::Object(out));
        }

        let mut base = Map::new();
        put_opt_path(&mut base, "file", &self.baseline.file);
        put_opt(&mut base, "manage", self.baseline.manage.map(Value::Bool));
        if !base.is_empty() {
            root.insert("baseline".into(), Value::Object(base));
        }

        let mut alerts = Map::new();
        let mut defs = Map::new();
        put_opt(
            &mut defs,
            "format",
            self.alerts.defaults.format.map(|f| Value::String(alert_format_str(f).into())),
        );
        put_opt(
            &mut defs,
            "on",
            self.alerts.defaults.on.map(|v| Value::String(alert_on_str(v).into())),
        );
        put_opt(
            &mut defs,
            "min_confidence",
            self.alerts.defaults.min_confidence.map(|c| Value::String(c.as_str().into())),
        );
        put_opt(&mut defs, "include_secret", self.alerts.defaults.include_secret.map(Value::Bool));
        put_opt(
            &mut defs,
            "report_url",
            self.alerts.defaults.report_url.clone().map(Value::String),
        );
        put_opt(
            &mut defs,
            "detail",
            self.alerts.defaults.detail.map(|v| Value::String(alert_detail_str(v).into())),
        );
        put_opt(
            &mut defs,
            "finding_filter",
            self.alerts
                .defaults
                .finding_filter
                .map(|v| Value::String(alert_finding_filter_str(v).into())),
        );
        put_opt(&mut defs, "prevent_empty", self.alerts.defaults.prevent_empty.map(Value::Bool));
        if !defs.is_empty() {
            alerts.insert("defaults".into(), Value::Object(defs));
        }
        if !self.alerts.webhooks.is_empty() {
            let hooks = self
                .alerts
                .webhooks
                .iter()
                .map(|w| {
                    let mut wm = Map::new();
                    wm.insert("url".into(), Value::String(w.url.clone()));
                    put_opt(
                        &mut wm,
                        "format",
                        w.format.map(|f| Value::String(alert_format_str(f).into())),
                    );
                    put_opt(&mut wm, "on", w.on.map(|v| Value::String(alert_on_str(v).into())));
                    put_opt(
                        &mut wm,
                        "min_confidence",
                        w.min_confidence.map(|c| Value::String(c.as_str().into())),
                    );
                    put_opt(&mut wm, "include_secret", w.include_secret.map(Value::Bool));
                    put_opt(&mut wm, "report_url", w.report_url.clone().map(Value::String));
                    put_opt(
                        &mut wm,
                        "detail",
                        w.detail.map(|v| Value::String(alert_detail_str(v).into())),
                    );
                    put_opt(
                        &mut wm,
                        "finding_filter",
                        w.finding_filter.map(|v| Value::String(alert_finding_filter_str(v).into())),
                    );
                    put_opt(&mut wm, "prevent_empty", w.prevent_empty.map(Value::Bool));
                    Value::Object(wm)
                })
                .collect();
            alerts.insert("webhooks".into(), Value::Array(hooks));
        }
        if !alerts.is_empty() {
            root.insert("alerts".into(), Value::Object(alerts));
        }

        let mut global = Map::new();
        put_opt(
            &mut global,
            "tls_mode",
            self.global.tls_mode.map(|m| Value::String(m.as_str().into())),
        );
        put_opt(&mut global, "allow_internal_ips", self.global.allow_internal_ips.map(Value::Bool));
        put_opt(
            &mut global,
            "enable_rule_internal_ips",
            self.global.enable_rule_internal_ips.map(Value::Bool),
        );
        put_strs(&mut global, "enable_internal_ips_for", &self.global.enable_internal_ips_for);
        put_opt(&mut global, "no_update_check", self.global.no_update_check.map(Value::Bool));
        put_opt(
            &mut global,
            "user_agent_suffix",
            self.global.user_agent_suffix.clone().map(Value::String),
        );
        put_strs(&mut global, "endpoints", &self.global.endpoints);
        put_opt_path(&mut global, "endpoint_config", &self.global.endpoint_config);
        if !global.is_empty() {
            root.insert("global".into(), Value::Object(global));
        }

        let mut git = Map::new();
        put_opt_path(&mut git, "clone_dir", &self.git.clone_dir);
        put_opt(&mut git, "keep_clones", self.git.keep_clones.map(Value::Bool));
        put_opt(
            &mut git,
            "repo_clone_limit",
            self.git.repo_clone_limit.map(|n| Value::from(n as u64)),
        );
        put_opt(&mut git, "include_contributors", self.git.include_contributors.map(Value::Bool));
        put_opt(&mut git, "github_api_url", self.git.github_api_url.clone().map(Value::String));
        put_opt(&mut git, "gitlab_api_url", self.git.gitlab_api_url.clone().map(Value::String));
        if !git.is_empty() {
            root.insert("git".into(), Value::Object(git));
        }

        Value::Object(root)
    }
}

/// Parse YAML text into a config struct, validating webhook URLs, regex
/// patterns, range-bounded scalars, and endpoint formats so config errors
/// surface at the `--config` site rather than mid-scan.
pub fn parse_str(yaml: &str) -> Result<KingfisherConfig> {
    let cfg = crate::cli_yaml::parse_with(yaml.as_bytes(), |json| {
        let v: Value = serde_json::from_slice(json)?;
        parse_config_value(v)
    })
    .context("failed to parse kingfisher.yaml")?;
    validate(&cfg)?;
    Ok(cfg)
}

fn validate(cfg: &KingfisherConfig) -> Result<()> {
    if cfg.scan.only_valid == Some(true) && cfg.scan.validation_filter.is_some() {
        bail!(
            "scan.only_valid and scan.validation_filter cannot both be set; use validation_filter: active instead"
        );
    }

    // alerts.webhooks
    for (idx, w) in cfg.alerts.webhooks.iter().enumerate() {
        crate::alerts::validate_webhook_url(&w.url)
            .with_context(|| format!("alerts.webhooks[{idx}].url"))?;
        if let Some(report_url) = &w.report_url {
            kingfisher_core::url::Url::parse(report_url)
                .with_context(|| format!("alerts.webhooks[{idx}].report_url is not a valid URL"))?;
        }
    }
    if let Some(report_url) = &cfg.alerts.defaults.report_url {
        kingfisher_core::url::Url::parse(report_url)
            .context("alerts.defaults.report_url is not a valid URL")?;
    }

    // filters.skip_regex
    for (idx, pattern) in cfg.filters.skip_regex.iter().enumerate() {
        crate::safe_list::compile_user_regex(pattern)
            .with_context(|| format!("filters.skip_regex[{idx}] is not a valid regex"))?;
    }

    // Range-bounded scalars (mirror the CLI value_parser ranges).
    if let Some(size) = cfg.redact.max_record_bytes
        && !(1..=MAX_RECORD_LIMIT).contains(&size)
    {
        bail!("redact.max_record_bytes must be in 1..={MAX_RECORD_LIMIT} (got {size})");
    }
    if let Some(depth) = cfg.redact.max_decode_depth
        && depth > 5
    {
        bail!("redact.max_decode_depth must be in 0..=5 (got {depth})");
    }
    if let Some(r) = cfg.validation.retries
        && r > 5
    {
        bail!("validation.retries must be in 0..=5 (got {r})");
    }
    if let Some(size) = cfg.filters.max_file_size_mb
        && (!size.is_finite() || size < 0.0)
    {
        bail!("filters.max_file_size_mb must be finite and nonnegative");
    }
    if let Some(rps) = cfg.validation.rps
        && !(rps.is_finite() && rps > 0.0)
    {
        bail!("validation.rps must be a finite positive number (got {rps})");
    }
    for (rule, rps) in &cfg.validation.rps_per_rule {
        if rule.is_empty() {
            bail!("validation.rps_per_rule has an empty rule selector");
        }
        if !(rps.is_finite() && *rps > 0.0) {
            bail!("validation.rps_per_rule[{rule}] must be a finite positive number (got {rps})");
        }
    }

    // global.endpoints — must look like `provider=url`.
    for (idx, entry) in cfg.global.endpoints.iter().enumerate() {
        let (provider, url_str) = entry.split_once('=').with_context(|| {
            format!("global.endpoints[{idx}] must be `provider=url` (got {entry:?})")
        })?;
        if provider.is_empty() {
            bail!("global.endpoints[{idx}] has empty provider name");
        }
        kingfisher_core::url::Url::parse(url_str)
            .with_context(|| format!("global.endpoints[{idx}] URL is not valid"))?;
    }

    // git.github_api_url / git.gitlab_api_url — must parse as URLs.
    if let Some(u) = &cfg.git.github_api_url {
        kingfisher_core::url::Url::parse(u).context("git.github_api_url is not a valid URL")?;
    }
    if let Some(u) = &cfg.git.gitlab_api_url {
        kingfisher_core::url::Url::parse(u).context("git.gitlab_api_url is not a valid URL")?;
    }

    // alerts.defaults.report_url already checked above.

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_policy_round_trips_without_adding_unset_defaults() {
        let policy = serde_json::json!({
            "redact": {
                "mode": "whole", "replacement": "[MASK:{n}]", "resilient": false,
                "confidence": "medium", "stats": true, "max_record_bytes": MAX_RECORD_LIMIT,
                "max_numbered_secrets": 0, "max_pem_lines": 8, "max_decode_depth": 0, "jobs": 4
            }
        });
        let yaml = crate::cli_yaml::to_yaml_string(&policy);
        assert_eq!(parse_str(&yaml).unwrap().to_json_value(), policy);
        assert!(parse_str("redact: {}\n").unwrap().to_json_value().get("redact").is_none());
    }

    #[test]
    fn invalid_redact_policy_is_rejected() {
        for field in [
            "mode: auto",
            "confidence: unknown",
            "max_record_bytes: 0",
            "max_record_bytes: 33554433",
            "max_decode_depth: 6",
            "max_pem_lines: -1",
            "jobs: -1",
            "stats: 1",
            "output: path",
        ] {
            assert!(parse_str(&format!("redact:\n  {field}\n")).is_err(), "{field}");
        }
    }

    #[test]
    fn parse_minimal_alerts() {
        let yaml = r#"
alerts:
  webhooks:
    - url: https://example.com/hook
      format: slack
      on: findings
"#;
        let cfg = parse_str(yaml).unwrap();
        assert_eq!(cfg.alerts.webhooks.len(), 1);
        assert_eq!(cfg.alerts.webhooks[0].url, "https://example.com/hook");
        assert_eq!(cfg.alerts.webhooks[0].format, Some(AlertFormat::Slack));
        assert_eq!(cfg.alerts.webhooks[0].on, Some(AlertOn::Findings));
    }

    #[test]
    fn unquoted_yaml_strings_preserve_config_values_and_types() {
        let yaml = r#"
filters:
  skip_aws_accounts: [111122223333]
  skip_words: [true, 0xABC]
  exclude_vendor: false
  exclude_tests: true
  ignore_expired_certs: true
rules:
  enabled: [123]
"#;
        let cfg = parse_str(yaml).unwrap();
        assert_eq!(cfg.filters.skip_aws_accounts, ["111122223333"]);
        assert_eq!(cfg.filters.skip_words, ["true", "0xABC"]);
        assert_eq!(cfg.filters.exclude_vendor, Some(false));
        assert_eq!(cfg.filters.exclude_tests, Some(true));
        assert_eq!(cfg.filters.ignore_expired_certs, Some(true));
        assert_eq!(cfg.rules.enabled, ["123"]);
        assert!(parse_str(&format!("{yaml}scan: {{jobs: false}}")).is_err());
        assert!(parse_str(&format!("{yaml}filters: {{}}")).is_err());
    }

    #[test]
    fn empty_or_commented_yaml_sections_and_null_output_path_parse_cleanly() {
        let yaml = r#"
scan:
  # jobs: 4
redact:
  # mode: stream
rules:
  paths:
  enabled:
validation:
  rps_per_rule:
filters:
output:
  path: null
baseline:
alerts:
  defaults:
  webhooks:
global:
git:
"#;
        let cfg = parse_str(yaml).unwrap();
        assert!(cfg.rules.paths.is_empty());
        assert!(cfg.rules.enabled.is_empty());
        assert!(cfg.validation.rps_per_rule.is_empty());
        assert!(cfg.output.path.is_none());
        assert!(cfg.alerts.webhooks.is_empty());

        // Comment-only / empty configs remain valid defaults.
        let empty = parse_str("# empty config\n").unwrap();
        assert!(empty.rules.enabled.is_empty());
    }

    #[test]
    fn parse_filters_v1() {
        let yaml = r#"
filters:
  skip_words: ["EXAMPLE", "TEST"]
  exclude: ["vendor/", "**/node_modules/**"]
"#;
        let cfg = parse_str(yaml).unwrap();
        assert_eq!(cfg.filters.skip_words, vec!["EXAMPLE", "TEST"]);
        assert_eq!(cfg.filters.exclude.len(), 2);
    }

    #[test]
    fn parse_full_v2_schema() {
        let yaml = r#"
scan:
  confidence: high
  redact: true
  jobs: 8
  git_repo_timeout: 600
rules:
  enabled: ["all", "default"]
  disabled: ["betterleaks.github-pat", "betterleaks.github-fine-grained-pat"]
  paths: ["./custom-rules"]
  load_builtins: true
  cache: true
  cache_dir: "./.kingfisher-cache"
validation:
  timeout: 15
  retries: 2
  rps: 5.0
  rps_per_rule:
    betterleaks.aws: 1.0
    betterleaks.gcp: 0.5
  full_response: false
  max_response_length: 4096
filters:
  max_file_size_mb: 128.0
  no_binary: true
  extraction_depth: 5
  extra_ignore_comments: ["nosec"]
  skip_aws_accounts: ["111122223333"]
  exclude: ["vendor/"]
output:
  format: json
  path: "./report.json"
baseline:
  file: "./baseline.json"
  manage: false
alerts:
  defaults:
    min_confidence: high
    include_secret: false
    detail: summary
    finding_filter: only-active
    prevent_empty: true
  webhooks:
    - url: https://hooks.slack.com/services/T0/B0/AAA
      format: slack
      finding_filter: access-map-only
      prevent_empty: false
global:
  tls_mode: lax
  allow_internal_ips: true
  endpoints:
    - github=https://ghe.example.com/api/v3
git:
  clone_dir: "./clones"
  keep_clones: true
  repo_clone_limit: 50
  github_api_url: https://ghe.example.com/api/v3/
  gitlab_api_url: https://gitlab.example.com/
"#;
        let cfg = parse_str(yaml).unwrap();
        assert!(matches!(cfg.scan.confidence, Some(ConfigConfidence::High)));
        assert_eq!(cfg.scan.redact, Some(true));
        assert_eq!(cfg.scan.jobs, Some(8));
        assert_eq!(cfg.rules.enabled, vec!["all", "default"]);
        assert_eq!(
            cfg.rules.disabled,
            vec!["betterleaks.github-pat", "betterleaks.github-fine-grained-pat"]
        );
        assert_eq!(cfg.rules.paths.len(), 1);
        assert_eq!(cfg.rules.cache, Some(true));
        assert_eq!(
            cfg.rules.cache_dir.as_deref().map(|p| p.to_str().unwrap()),
            Some("./.kingfisher-cache")
        );
        assert_eq!(cfg.validation.timeout, Some(15));
        assert_eq!(cfg.validation.rps_per_rule.len(), 2);
        assert_eq!(cfg.filters.max_file_size_mb, Some(128.0));
        assert_eq!(cfg.filters.skip_aws_accounts, vec!["111122223333"]);
        assert!(matches!(cfg.output.format, Some(ConfigReportFormat::Json)));
        assert_eq!(
            cfg.baseline.file.as_deref().map(|p| p.to_str().unwrap()),
            Some("./baseline.json")
        );
        assert!(matches!(cfg.alerts.defaults.min_confidence, Some(ConfigConfidence::High)));
        assert!(matches!(cfg.alerts.defaults.detail, Some(AlertDetail::Summary)));
        assert!(matches!(cfg.alerts.defaults.finding_filter, Some(AlertFindingFilter::OnlyActive)));
        assert_eq!(cfg.alerts.defaults.prevent_empty, Some(true));
        assert!(matches!(
            cfg.alerts.webhooks[0].finding_filter,
            Some(AlertFindingFilter::AccessMapOnly)
        ));
        assert_eq!(cfg.alerts.webhooks[0].prevent_empty, Some(false));
        assert!(matches!(cfg.global.tls_mode, Some(ConfigTlsMode::Lax)));
        assert_eq!(cfg.global.endpoints.len(), 1);
        assert_eq!(cfg.git.clone_dir.as_deref().map(|p| p.to_str().unwrap()), Some("./clones"));
        assert_eq!(cfg.git.keep_clones, Some(true));
        assert_eq!(cfg.git.github_api_url.as_deref(), Some("https://ghe.example.com/api/v3/"));
        assert_eq!(cfg.git.gitlab_api_url.as_deref(), Some("https://gitlab.example.com/"));
    }

    #[test]
    fn invalid_git_github_api_url_is_rejected() {
        let err = parse_str("git:\n  github_api_url: 'not_a_url'\n").unwrap_err();
        assert!(format!("{err:#}").contains("git.github_api_url"));
    }

    #[test]
    fn invalid_git_gitlab_api_url_is_rejected() {
        let err = parse_str("git:\n  gitlab_api_url: 'also not a url'\n").unwrap_err();
        assert!(format!("{err:#}").contains("git.gitlab_api_url"));
    }

    #[test]
    fn empty_yaml_yields_default() {
        // yaml_serde rejects an empty document, so feed it the canonical empty
        // mapping. This both pins the contract (top-level must be a mapping)
        // and exercises the "no fields set" path.
        let cfg = parse_str("{}").unwrap();
        assert!(cfg.alerts.webhooks.is_empty());
        assert!(cfg.filters.skip_words.is_empty());
        assert!(cfg.scan.confidence.is_none());
        assert!(cfg.rules.enabled.is_empty());
        assert!(cfg.rules.disabled.is_empty());
        assert!(cfg.global.endpoints.is_empty());
    }

    #[test]
    fn validation_filter_parses_and_conflicts_with_only_valid() {
        let cfg = parse_str("scan:\n  validation_filter: actionable\n").unwrap();
        assert_eq!(cfg.scan.validation_filter, Some(ValidationFilter::Actionable));

        let err =
            parse_str("scan:\n  only_valid: true\n  validation_filter: actionable\n").unwrap_err();
        assert!(format!("{err:#}").contains("cannot both be set"));
    }

    #[test]
    fn parse_rules_disabled_aliases() {
        let cfg = parse_str("rules:\n  exclude: [betterleaks.github-pat]\n").unwrap();
        assert_eq!(cfg.rules.disabled, vec!["betterleaks.github-pat"]);

        let cfg = parse_str("rules:\n  excluded: [betterleaks.openai]\n").unwrap();
        assert_eq!(cfg.rules.disabled, vec!["betterleaks.openai"]);
    }

    #[test]
    fn invalid_webhook_url_is_rejected() {
        let yaml = "alerts:\n  webhooks:\n    - url: not-a-url\n";
        let err = parse_str(yaml).unwrap_err();
        assert!(format!("{err:#}").contains("alerts.webhooks[0].url"));
    }

    #[test]
    fn invalid_skip_regex_is_rejected() {
        let yaml = "filters:\n  skip_regex: ['(unclosed']\n";
        let err = parse_str(yaml).unwrap_err();
        assert!(format!("{err:#}").contains("filters.skip_regex[0]"));
    }

    #[test]
    fn unknown_field_is_rejected() {
        let yaml = "alerts:\n  webhooks: []\nbogus: 42\n";
        assert!(parse_str(yaml).is_err());
    }

    #[test]
    fn unknown_nested_field_is_rejected() {
        let yaml = "scan:\n  confidence: high\n  bogus_field: true\n";
        assert!(parse_str(yaml).is_err());
    }

    #[test]
    fn unlimited_and_large_resource_values_are_accepted() {
        for value in [0, 999] {
            let cfg = parse_str(&format!(
                "validation:\n  timeout: {value}\nfilters:\n  extraction_depth: {value}\n"
            ))
            .unwrap();
            assert_eq!(cfg.validation.timeout, Some(value));
            assert_eq!(cfg.filters.extraction_depth, Some(value as usize));
        }
    }

    #[test]
    fn invalid_file_size_is_rejected() {
        for value in ["-1", ".nan", ".inf"] {
            assert!(parse_str(&format!("filters:\n  max_file_size_mb: {value}\n")).is_err());
        }
    }

    #[test]
    fn invalid_endpoint_format_is_rejected() {
        let err = parse_str("global:\n  endpoints:\n    - 'notakvpair'\n").unwrap_err();
        assert!(format!("{err:#}").contains("global.endpoints[0]"));
    }

    #[test]
    fn invalid_endpoint_url_is_rejected() {
        let err = parse_str("global:\n  endpoints:\n    - 'github=not_a_url'\n").unwrap_err();
        assert!(format!("{err:#}").contains("global.endpoints[0]"));
    }

    #[test]
    fn invalid_rps_is_rejected() {
        let err = parse_str("validation:\n  rps: -1.0\n").unwrap_err();
        assert!(format!("{err:#}").contains("validation.rps"));
    }

    #[test]
    fn alerts_defaults_invalid_url_is_rejected() {
        let err = parse_str("alerts:\n  defaults:\n    report_url: 'not://a real url here'\n")
            .unwrap_err();
        assert!(format!("{err:#}").contains("alerts.defaults.report_url"));
    }

    #[test]
    fn empty_subsections_are_accepted() {
        // Each section must accept an empty mapping so users can stub out a
        // section without having to populate every field.
        let yaml = r#"
scan: {}
rules: {}
validation: {}
filters: {}
output: {}
baseline: {}
alerts:
  defaults: {}
  webhooks: []
global: {}
git: {}
"#;
        let cfg = parse_str(yaml).unwrap();
        assert!(cfg.scan.confidence.is_none());
        assert!(cfg.rules.enabled.is_empty());
        assert!(cfg.validation.timeout.is_none());
        assert!(cfg.filters.skip_words.is_empty());
        assert!(cfg.output.format.is_none());
        assert!(cfg.baseline.file.is_none());
        assert!(cfg.alerts.webhooks.is_empty());
        assert!(cfg.global.endpoints.is_empty());
        assert!(cfg.git.clone_dir.is_none());
    }

    #[test]
    fn validation_retries_above_max_is_rejected() {
        let err = parse_str("validation:\n  retries: 99\n").unwrap_err();
        assert!(format!("{err:#}").contains("validation.retries"));
    }

    #[test]
    fn validation_rps_per_rule_empty_selector_is_rejected() {
        let err = parse_str("validation:\n  rps_per_rule:\n    \"\": 1.0\n").unwrap_err();
        assert!(format!("{err:#}").contains("rps_per_rule"));
    }

    #[test]
    fn validation_rps_per_rule_negative_is_rejected() {
        let err =
            parse_str("validation:\n  rps_per_rule:\n    betterleaks.aws: -1.0\n").unwrap_err();
        assert!(format!("{err:#}").contains("rps_per_rule"));
    }

    #[test]
    fn endpoint_with_empty_provider_is_rejected() {
        let err = parse_str("global:\n  endpoints:\n    - '=https://example.com/'\n").unwrap_err();
        assert!(format!("{err:#}").contains("global.endpoints[0]"));
    }
}

use anyhow::{Context, bail};
use clap::{Args, Subcommand, ValueEnum, ValueHint};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    str::FromStr,
};
use tracing::debug;
use url::Url;

use crate::{
    cli::{
        commands::{
            azure::AzureRepoSpecifiers,
            bitbucket::BitbucketRepoSpecifiers,
            gitea::GiteaRepoSpecifiers,
            github::{GitHistoryMode, GitHubRepoSpecifiers},
            gitlab::GitLabRepoSpecifiers,
            huggingface::HuggingFaceRepoSpecifiers,
            inputs::{ContentFilteringArgs, InputSpecifierArgs},
            output::{OutputArgs, ReportOutputFormat},
            rules::{RuleCacheArgs, RuleSpecifierArgs},
            view,
        },
        global::RAM_GB,
    },
    git_url::GitUrl,
    rules::rule::Confidence,
    util::{expand_tilde, normalize_absolute_path},
};

/// Sentinel `max_results` meaning "keep paging while the provider returns
/// results", set by the `--all` flag. Provider fetch loops stop on the last
/// page or an empty page rather than on this bound.
pub const UNLIMITED_RESULTS: usize = usize::MAX;

/// Determine the default number of parallel scan jobs.
///
/// * Target = `available_parallelism`.
/// * Cap by RAM at ≈ 1 GiB per job (so 16 GiB ⇒ max 16 jobs).
/// * Always ≥ 1.
/// * When `-v/--verbose` is passed, the computed value is logged at DEBUG.
fn default_scan_jobs() -> usize {
    // How many logical CPUs do we see? (Falls back to 1 on error.)
    let cpu_count = std::thread::available_parallelism().map(usize::from).unwrap_or(1);

    // One scan worker per logical CPU keeps the CPU-bound matcher saturated without
    // oversubscribing the Rayon and Tokio pools.
    let desired = cpu_count;

    match *RAM_GB {
        // If we know how much RAM we have, cap by a 1 GiB-per-job heuristic.
        Some(ram_gb) => {
            let max_by_ram = ram_gb.ceil() as usize; // 1 GiB per job
            let jobs = desired.min(max_by_ram).max(1);

            debug!(
                "Using {jobs} parallel scan jobs \
                 (cpus = {cpu_count}, desired = {desired}, \
                 ram = {ram_gb:.1} GiB, cap_by_ram = {max_by_ram})"
            );
            jobs
        }
        // If RAM is unknown, just use the desired value.
        None => {
            debug!("Using {desired} parallel scan jobs (cpus = {cpu_count}, ram unknown)");
            desired
        }
    }
}

/// `kingfisher scan` command and flags
#[derive(Args, Debug, Clone)]
pub struct ScanArgs {
    /// Number of parallel scanning threads
    #[arg(global = true, long = "jobs", short = 'j', default_value_t = default_scan_jobs())]
    pub num_jobs: usize,

    #[command(flatten)]
    pub rules: RuleSpecifierArgs,

    #[command(flatten)]
    pub rule_cache: RuleCacheArgs,

    #[command(flatten)]
    pub input_specifier_args: InputSpecifierArgs,

    #[command(flatten)]
    pub content_filtering_args: ContentFilteringArgs,

    /// Minimum confidence level for reporting findings
    #[arg(global = true, long, short = 'c', default_value = "medium")]
    pub confidence: ConfidenceLevel,

    /// Temporarily offload completed findings to disk with automatic cleanup.
    /// Uses a private temporary file that is automatically removed when closed or the process exits.
    /// Offloading starts only after a repository or input root finishes, so a single-repository
    /// scan may use the same peak memory with or without this flag.
    /// Final deduplication, validation, and reporting still use an in-memory working set.
    #[arg(global = true, long, default_value_t = false)]
    pub disk_offload: bool,

    /// Disable secret validation
    #[arg(global = true, long, short = 'n', default_value_t = false)]
    pub no_validate: bool,

    /// Disable scan network, Git clone/update, repository, and validation deadlines.
    /// Overrides individual timeout settings; stalled operations can wait indefinitely.
    /// Content limits remain enabled unless --no-limits is also supplied.
    /// Cleanup waits and provider-specific probe deadlines remain bounded.
    #[arg(global = true, long, default_value_t = false)]
    pub no_timeouts: bool,

    /// Timeout for validation requests in seconds, including with --no-limits (0 = unlimited)
    #[arg(
        global = true,
        long = "validation-timeout",
        default_value_t = 10,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64)
    )]
    pub validation_timeout: u64,

    /// Number of retries for validation requests (0-5)
    #[arg(
        global = true,
        long = "validation-retries",
        default_value_t = 1,
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(0..=5)
    )]
    pub validation_retries: u32,

    /// Global validation request rate limit in requests per second
    #[arg(global = true, long = "validation-rps", value_name = "RPS")]
    pub validation_rps: Option<f64>,

    /// Rule-scoped validation request rate limit (RULE_SELECTOR=RPS), repeatable
    #[arg(global = true, long = "validation-rps-rule", value_name = "RULE_SELECTOR=RPS")]
    pub validation_rps_rule: Vec<String>,

    /// Include full validation response bodies without truncation
    #[arg(global = true, long, default_value_t = false)]
    pub full_validation_response: bool,

    /// Maximum bytes to store from validation response bodies (0 = unlimited).
    /// Overridden by --full-validation-response which forces unlimited storage.
    #[arg(
        global = true,
        long = "max-validation-response-length",
        default_value_t = 2048,
        value_name = "BYTES"
    )]
    pub max_validation_response_length: usize,

    /// Map validated credentials to identity, permissions, and resources, including risk and coverage
    /// explanations. Use only when authorized for the target account because mapping triggers
    /// additional network requests to determine granted access
    #[arg(global = true, long = "blast-radius", alias = "access-map", default_value_t = false)]
    pub access_map: bool,

    #[command(flatten)]
    pub blast_radius_options: super::access_map::BlastRadiusOptions,

    /// Display only validated findings
    #[arg(global = true, long, default_value_t = false, conflicts_with = "validation_filter")]
    pub only_valid: bool,

    /// Filter findings by validation outcome. `active` is equivalent to
    /// `--only-valid`; `actionable` includes active credentials and high-confidence
    /// assumed-valid secrets. This conflicts with the `--only-valid` compatibility alias.
    #[arg(global = true, long, value_enum, conflicts_with = "only_valid")]
    pub validation_filter: Option<ValidationFilter>,

    /// Include hidden helper-rule findings in reports and scan summaries
    #[arg(global = true, long, default_value_t = false)]
    pub include_hidden_findings: bool,

    /// Override the default minimum entropy threshold
    #[arg(global = true, long, short = 'e')]
    pub min_entropy: Option<f32>,

    /// Show performance statistics for each rule
    #[arg(global = true, long, default_value_t = false)]
    pub rule_stats: bool,

    /// Display every occurrence of a finding
    #[arg(global = true, long, default_value_t = false)]
    pub no_dedup: bool,

    /// Serve a JSON report locally and open the browser (http://127.0.0.1:7890)
    #[arg(skip)]
    pub view_report: bool,

    /// Redact findings values using a secure hash
    #[arg(global = true, long, short = 'r', default_value_t = false)]
    pub redact: bool,

    /// Skip decoding Base64 blobs before scanning
    #[arg(global = true, long, default_value_t = false)]
    pub no_base64: bool,

    /// Turbo mode: equivalent to --commit-metadata=false --no-base64 and disables MIME sniffing, language detection, and parser-based context verification
    #[arg(global = true, long = "turbo", default_value_t = false)]
    pub turbo: bool,

    /// Timeout for Git repository scanning in seconds (0 = unlimited)
    #[arg(global = true, long, default_value_t = 1800, value_name = "SECONDS")]
    pub git_repo_timeout: u64,

    /// Write incremental repository discovery, fetch, and scan audit events as JSON Lines
    #[arg(global = true, long = "audit-log", value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub audit_log: Option<PathBuf>,

    #[command(flatten)]
    pub output_args: OutputArgs<ReportOutputFormat>,

    /// Baseline file to filter known secrets
    #[arg(global = true, long, value_name = "FILE")]
    pub baseline_file: Option<std::path::PathBuf>,

    /// Create or update the baseline file with current findings
    #[arg(global = true, long, default_value_t = false)]
    pub manage_baseline: bool,

    /// Regex patterns to allow-list secret matches (repeatable)
    #[arg(global = true, long = "skip-regex", value_name = "PATTERN")]
    pub skip_regex: Vec<String>,

    /// Skipwords to allow-list secret matches (case-insensitive, repeatable)
    #[arg(global = true, long = "skip-word", value_name = "WORD")]
    pub skip_word: Vec<String>,

    /// AWS account IDs whose findings should skip live credential validation (repeatable)
    #[arg(
        global = true,
        long = "skip-aws-account",
        value_name = "ACCOUNT_ID",
        value_delimiter = ','
    )]
    pub skip_aws_account: Vec<String>,

    /// File containing AWS account IDs to skip (one per line, `#` comments ignored)
    #[arg(global = true, long = "skip-aws-account-file", value_name = "FILE")]
    pub skip_aws_account_file: Option<PathBuf>,

    /// Additional inline ignore directives to recognise (repeatable)
    #[arg(global = true, long = "ignore-comment", value_name = "DIRECTIVE")]
    pub extra_ignore_comments: Vec<String>,

    /// Disable inline ignore directives entirely
    #[arg(global = true, long = "no-ignore", default_value_t = false)]
    pub no_inline_ignore: bool,

    /// Disable rule-level `ignore_if_contains` filtering for pattern requirements
    #[arg(global = true, long = "no-ignore-if-contains", default_value_t = false)]
    pub no_ignore_if_contains: bool,

    /// Disable only the built-in safe-list for placeholders, examples, and redactions.
    /// Explicit `--skip-regex` and `--skip-word` filters still apply.
    #[arg(global = true, long = "no-safe-list", default_value_t = false)]
    pub no_safe_list: bool,

    #[arg(skip)]
    pub view_report_port: u16,
    #[arg(skip)]
    pub view_report_address: String,

    /// POST scan results to a webhook URL when scanning completes (repeatable).
    /// Use multiple `--alert-webhook` flags to fan out to several destinations.
    #[arg(global = true, long = "alert-webhook", value_name = "URL")]
    pub alert_webhook: Vec<String>,

    /// Format for `--alert-webhook` payloads. Default is inferred from the URL
    /// host (slack.com → slack, *.office.com → teams, discord.com → discord,
    /// chat.googleapis.com → googlechat, otherwise generic). Mattermost is
    /// self-hosted and never inferred — pass `--alert-format mattermost`
    /// explicitly.
    #[arg(global = true, long = "alert-format", value_name = "FORMAT")]
    pub alert_format: Option<crate::alerts::AlertFormat>,

    /// When to post alerts: only when there are findings, or always.
    #[arg(global = true, long = "alert-on", value_name = "MODE", default_value = "findings")]
    pub alert_on: crate::alerts::AlertOn,

    /// Minimum confidence required for a finding to be included in alert payloads.
    #[arg(
        global = true,
        long = "alert-min-confidence",
        value_name = "LEVEL",
        default_value = "medium"
    )]
    pub alert_min_confidence: ConfidenceLevel,

    /// Include the (possibly truncated) secret value in alert payloads.
    /// Off by default; on, the snippet is truncated to ~32 chars.
    #[arg(global = true, long = "alert-include-secret", default_value_t = false)]
    pub alert_include_secret: bool,

    /// Pivot link rendered in the payload — typically the URL of the full
    /// scan report (CI run, S3 object, SARIF in Code Scanning, etc.). When
    /// present, every alert payload includes a "Full report" link, which is
    /// the right place to send operators who hit the truncated finding cap.
    /// Falls back to env var `KINGFISHER_ALERT_REPORT_URL` if unset.
    #[arg(
        global = true,
        long = "alert-report-url",
        value_name = "URL",
        env = "KINGFISHER_ALERT_REPORT_URL"
    )]
    pub alert_report_url: Option<String>,

    /// How much per-finding detail to include in alert payloads. `auto`
    /// (default) shows up to 10 findings inline, but switches to a
    /// summary-only payload once the per-sink filtered finding count exceeds
    /// 25 — at that volume, chat detail blocks add noise and the operator
    /// should be pivoting to the full report instead.
    #[arg(global = true, long = "alert-detail", value_name = "MODE", default_value = "auto")]
    pub alert_detail: crate::alerts::AlertDetail,

    /// Restrict which findings are eligible for alert payloads, on top of
    /// `--alert-min-confidence`. `exclude-inactive` drops "Inactive
    /// Credential" findings; `only-active` keeps only "Active Credential"
    /// findings; `access-map-only` keeps only findings with a successful,
    /// matching `--blast-radius` result (requires `--blast-radius` to be set, otherwise
    /// this filter matches nothing).
    #[arg(
        global = true,
        long = "alert-finding-filter",
        value_name = "FILTER",
        default_value = "all"
    )]
    pub alert_finding_filter: crate::alerts::AlertFindingFilter,

    /// Skip a webhook entirely when `--alert-min-confidence` /
    /// `--alert-finding-filter` leave nothing to report, instead of posting
    /// an alert with an empty findings list. `--alert-on always` sinks are
    /// heartbeats and always post, so that silence keeps meaning "the scan
    /// never ran". Off by default to preserve existing behavior.
    #[arg(global = true, long = "alert-prevent-empty", default_value_t = false)]
    pub alert_prevent_empty: bool,

    /// Build and log each alert sink's resolved payload instead of POSTing
    /// it — use to validate `--alert-*` filter configuration against a real
    /// scan before wiring a production webhook URL. Dry-run payloads always
    /// redact secret values, even when `--alert-include-secret` is set.
    #[arg(global = true, long = "alert-dry-run", default_value_t = false)]
    pub alert_dry_run: bool,

    /// Per-webhook overrides loaded from `kingfisher.yaml`. Indexed in lockstep
    /// with `alert_webhook` for the trailing config-sourced URLs. Not parsed
    /// from the CLI; populated by the binary's `app::config::apply_config`.
    #[arg(skip)]
    pub config_webhook_overrides: Vec<ConfigWebhookOverride>,
}

/// Override values for a webhook entry that came from the config file.
/// Each field that is `None` falls back to the corresponding `--alert-*` CLI
/// flag's value.
#[derive(Debug, Clone, Default)]
pub struct ConfigWebhookOverride {
    pub format: Option<crate::alerts::AlertFormat>,
    pub on: Option<crate::alerts::AlertOn>,
    pub min_confidence: Option<ConfidenceLevel>,
    pub include_secret: Option<bool>,
    pub report_url: Option<String>,
    pub detail: Option<crate::alerts::AlertDetail>,
    pub finding_filter: Option<crate::alerts::AlertFindingFilter>,
    pub prevent_empty: Option<bool>,
}

/// Confidence levels for findings
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

/// Controls which validation outcomes are included in scan reports.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationFilter {
    /// Include every finding, regardless of validation outcome.
    All,
    /// Include only credentials proven active by a validator.
    Active,
    /// Include active credentials and high-confidence assumed-valid secrets.
    Actionable,
}

crate::cli::impl_value_enum_display!(ConfidenceLevel, ValidationFilter);

impl ScanArgs {
    pub(crate) fn check_pre_commit_options(&self) -> anyhow::Result<()> {
        if self.manage_baseline {
            bail!(
                "--manage-baseline requires a full scan and cannot be used with pre-commit file hooks"
            );
        }
        Ok(())
    }

    /// Effective budget for repository enumeration, scanning, and audit metadata.
    pub fn repository_timeout(&self) -> Option<std::time::Duration> {
        if self.no_timeouts || self.git_repo_timeout == 0 {
            None
        } else {
            Some(std::time::Duration::from_secs(self.git_repo_timeout))
        }
    }

    /// Rejects `--audit-log` aliasing a path the scan reads or rewrites.
    ///
    /// The audit log is opened with truncation at scan startup, before the
    /// baseline is loaded and before custom rules are read, so an aliased
    /// baseline (including the `baseline-file.yaml` default used by
    /// `--manage-baseline`), rule file, or report output would be destroyed.
    /// This runs once during CLI validation and again after kingfisher.yaml
    /// merging in the caller: `apply_config` can populate `output_args.output`
    /// from `output.path` after the CLI-only check has already passed, so the
    /// effective paths must be re-compared against the merged values.
    pub fn validate_audit_log_collisions(
        &self,
        endpoint_config: Option<&Path>,
        project_config: Option<&Path>,
    ) -> anyhow::Result<()> {
        let Some(audit_log) = &self.audit_log else { return Ok(()) };
        // Shells do not expand `~` in `--audit-log=~/...`, so normalize it
        // before comparing against the other paths.
        let audit_log = &expand_tilde(audit_log);

        if let Some(output) = &self.output_args.output
            && paths_refer_to_same_file(audit_log, output)
        {
            bail!("--audit-log and --output must use different paths");
        }

        if self.baseline_file.is_some() || self.manage_baseline {
            let baseline = self
                .baseline_file
                .clone()
                .unwrap_or_else(|| std::path::PathBuf::from("baseline-file.yaml"));
            if paths_refer_to_same_file(audit_log, &baseline) {
                bail!("--audit-log and the baseline file must use different paths");
            }
        }

        for rules_path in &self.rules.rules_path {
            let rules_path = expand_tilde(rules_path);
            if paths_refer_to_same_file(audit_log, &rules_path)
                || path_is_beneath(audit_log, &rules_path)
            {
                bail!("--audit-log must not overwrite a custom rules file");
            }
        }

        for input in &self.input_specifier_args.path_inputs {
            if input == Path::new("-") {
                continue;
            }
            if paths_refer_to_same_file(audit_log, input) || path_is_beneath(audit_log, input) {
                bail!(
                    "--audit-log must not alias or reside inside the scanned input {}",
                    input.display()
                );
            }
        }

        let file_inputs = self
            .input_specifier_args
            .gcs_service_account
            .iter()
            .chain(self.input_specifier_args.docker_archive.iter())
            .chain(self.skip_aws_account_file.iter());
        for input in file_inputs {
            if paths_refer_to_same_file(audit_log, input) {
                bail!("--audit-log must not overwrite input file {}", input.display());
            }
        }

        if let Some(endpoint_config) = endpoint_config
            && paths_refer_to_same_file(audit_log, endpoint_config)
        {
            bail!("--audit-log must not overwrite the endpoint configuration file");
        }
        if let Some(project_config) = project_config
            && paths_refer_to_same_file(audit_log, project_config)
        {
            bail!("--audit-log must not overwrite the project configuration file");
        }

        Ok(())
    }

    /// Resolve the compatibility `--only-valid` flag and the richer filter.
    pub fn effective_validation_filter(&self) -> ValidationFilter {
        if self.only_valid {
            ValidationFilter::Active
        } else {
            self.validation_filter.unwrap_or(ValidationFilter::All)
        }
    }
}

impl From<ConfidenceLevel> for Confidence {
    fn from(level: ConfidenceLevel) -> Self {
        match level {
            ConfidenceLevel::Low => Confidence::Low,
            ConfidenceLevel::Medium => Confidence::Medium,
            ConfidenceLevel::High => Confidence::High,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct ScanCommandArgs {
    #[command(flatten)]
    pub scan_args: ScanArgs,

    /// Show the effective inputs, filters, and rules without running the scan.
    #[arg(global = true, long)]
    pub preview: bool,

    /// Serve a JSON report locally and open the browser (http://127.0.0.1:7890)
    #[arg(global = true, long = "view-report", default_value_t = false)]
    pub view_report: bool,

    /// Port for the report viewer when using --view-report (default 7890)
    #[arg(
        global = true,
        long = "view-report-port",
        default_value_t = view::DEFAULT_PORT,
        value_name = "PORT"
    )]
    pub view_report_port: u16,

    /// Bind address for the report viewer when using --view-report (default 127.0.0.1). Use 0.0.0.0 to allow access from Docker or other hosts.
    #[arg(
        global = true,
        long = "view-report-address",
        default_value = view::DEFAULT_ADDRESS,
        value_name = "ADDRESS"
    )]
    pub view_report_address: String,

    #[command(subcommand)]
    pub provider: Option<ScanInputCommand>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ScanOperation {
    Scan(ScanArgs),
    ListRepositories(ListRepositoriesCommand),
}

#[derive(Debug)]
pub enum ListRepositoriesCommand {
    Github { api_url: Url, specifiers: GitHubRepoSpecifiers },
    Gitlab { api_url: Url, specifiers: GitLabRepoSpecifiers },
    Gitea { api_url: Url, specifiers: GiteaRepoSpecifiers },
    Bitbucket { api_url: Url, specifiers: BitbucketRepoSpecifiers },
    Azure { base_url: Url, specifiers: AzureRepoSpecifiers },
    Huggingface { specifiers: HuggingFaceRepoSpecifiers },
}

fn load_provider_users(
    cli_users: Vec<String>,
    user_file: Option<&Path>,
    provider: &str,
) -> anyhow::Result<Vec<String>> {
    fn is_valid_github_username(user: &str) -> bool {
        user.len() <= 39
            && !user.starts_with('-')
            // Enterprise Managed Users include an underscore before their shortcode.
            && user.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    }

    fn push_user(
        users: &mut Vec<String>,
        seen: &mut std::collections::HashSet<String>,
        raw: &str,
        source: &str,
        provider: &str,
    ) -> anyhow::Result<()> {
        let user = raw.trim().trim_start_matches('@');
        if user.is_empty() {
            return Ok(());
        }
        if !(if provider == "GitHub" {
            is_valid_github_username(user)
        } else {
            (2..=255).contains(&user.len())
                && user.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && !user.ends_with('.')
                && user.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        }) {
            bail!("Invalid {provider} username in {source}: {user:?}");
        }
        if seen.insert(user.to_ascii_lowercase()) {
            users.push(user.to_string());
        }
        Ok(())
    }

    let mut users = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for user in &cli_users {
        push_user(&mut users, &mut seen, user, "--user", provider)?;
    }

    if let Some(path) = user_file {
        let path = expand_tilde(path);
        let contents = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read {provider} user file {}", path.display()))?;
        for (line_number, line) in contents.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            push_user(
                &mut users,
                &mut seen,
                trimmed,
                &format!("{}:{}", path.display(), line_number + 1),
                provider,
            )?;
        }
    }

    Ok(users)
}

impl ScanCommandArgs {
    /// Set the repository root for a file selection supplied by a pre-commit runner.
    #[doc(hidden)]
    pub fn prepare_pre_commit_files(
        &mut self,
        files: Vec<PathBuf>,
    ) -> anyhow::Result<Vec<PathBuf>> {
        self.scan_args.check_pre_commit_options()?;
        let input = &mut self.scan_args.input_specifier_args;
        if self.provider.is_some() || input.has_any_input() || input.has_artifact_sources() {
            bail!("Pre-commit file hooks take scan targets from the runner");
        }
        if input.staged
            || input.since_commit.is_some()
            || input.since_hours.is_some()
            || input.branch.is_some()
            || input.branch_root
            || input.branch_root_commit.is_some()
        {
            bail!("Pre-commit file hooks cannot be combined with Git diff or ref selection");
        }

        let root = std::env::current_dir()
            .context("Failed to resolve the pre-commit working directory")?;
        let mut canonical_root = None;
        let files = files
            .into_iter()
            .map(|path| {
                use std::path::Component::{CurDir, Normal};
                let relative = if !path.is_absolute() {
                    path.clone()
                } else if let Ok(relative) = path.strip_prefix(&root) {
                    relative.to_owned()
                } else {
                    // The runner and the process may spell the same directory differently,
                    // e.g. /var vs /private/var on macOS. Compare resolved directories but keep
                    // the file name, so a symlinked file is still judged by its own location.
                    if canonical_root.is_none() {
                        canonical_root = root.canonicalize().ok();
                    }
                    canonical_root
                        .as_deref()
                        .zip(path.parent().and_then(|parent| parent.canonicalize().ok()))
                        .zip(path.file_name())
                        .and_then(|((root, parent), name)| {
                            parent.join(name).strip_prefix(root).ok().map(Path::to_path_buf)
                        })
                        .with_context(|| {
                            format!(
                                "Pre-commit file is outside the working directory: {}",
                                path.display()
                            )
                        })?
                };
                let mut components = relative.components();
                if components.clone().next() == Some(CurDir) {
                    components.next();
                }
                if components.as_path().as_os_str().is_empty()
                    || !components.clone().all(|component| matches!(component, Normal(_)))
                {
                    bail!("Invalid path selected by pre-commit: {}", path.display());
                }
                Ok(components.as_path().to_owned())
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        input.path_inputs.push(root);
        input.git_history = GitHistoryMode::None;
        input.scan_nested_repos = false;
        Ok(files)
    }

    fn infer_positional_git_urls(&mut self) {
        let mut inferred_git_urls = Vec::new();
        let mut retained_paths = Vec::new();

        for path in self.scan_args.input_specifier_args.path_inputs.drain(..) {
            if path.as_path() == Path::new("-") || path.exists() {
                retained_paths.push(path);
                continue;
            }

            if let Some(git_url) = parse_git_url_target(&path) {
                inferred_git_urls.push(git_url);
            } else {
                retained_paths.push(path);
            }
        }

        self.scan_args.input_specifier_args.path_inputs = retained_paths;
        self.scan_args.input_specifier_args.git_url.extend(inferred_git_urls);
    }

    /// Convert CLI arguments into a scan or repository-listing operation.
    pub fn into_operation(mut self) -> anyhow::Result<ScanOperation> {
        self.scan_args.content_filtering_args.path_selection.check()?;
        let mut used_provider_subcommand = false;

        self.scan_args.view_report = self.view_report;
        self.scan_args.view_report_port = self.view_report_port;
        self.scan_args.view_report_address = self.view_report_address.clone();

        if let Some(provider) = self.provider.take() {
            used_provider_subcommand = true;
            let scan_args = &mut self.scan_args;
            let maybe_list = match provider {
                ScanInputCommand::Filesystem(args) => {
                    if args.paths.is_empty() {
                        bail!("Provide at least one path when using the filesystem subcommand");
                    }
                    scan_args.input_specifier_args.path_inputs = args.paths;
                    scan_args.input_specifier_args.git_url = args.git_url;
                    None
                }
                ScanInputCommand::Github(args) => {
                    let mut specifiers = args.specifiers;
                    if let (Some(audit_log), Some(user_file)) =
                        (scan_args.audit_log.as_deref(), args.user_file.as_deref())
                        && paths_refer_to_same_file(
                            &expand_tilde(audit_log),
                            &expand_tilde(user_file),
                        )
                    {
                        bail!("--audit-log must not overwrite the GitHub user file");
                    }
                    specifiers.user =
                        load_provider_users(specifiers.user, args.user_file.as_deref(), "GitHub")?;
                    if args.public_events {
                        let event_users = std::mem::take(&mut specifiers.user);
                        if event_users.is_empty() {
                            bail!(
                                "You must specify at least one --user or --user-file when scanning GitHub public events"
                            );
                        }
                        if !specifiers.organization.is_empty() || specifiers.all_organizations {
                            bail!(
                                "GitHub public event scanning supports --user and --user-file only"
                            );
                        }
                        if args.include_contributors {
                            bail!("--include-contributors cannot be used with --public-events");
                        }
                        if args.list_only {
                            bail!("--list-only cannot be used with --public-events");
                        }
                        if specifiers.repo_type
                            != crate::cli::commands::github::GitHubRepoType::Source
                        {
                            bail!("--repo-type cannot be used with --public-events");
                        }

                        scan_args.input_specifier_args.github_event_user = event_users;
                        scan_args.input_specifier_args.github_event_lookback_hours =
                            args.event_lookback_hours;
                        scan_args.input_specifier_args.github_exclude = specifiers.exclude_repos;
                        scan_args.input_specifier_args.github_api_url = args.api_url;
                        scan_args.input_specifier_args.repo_clone_limit = args.repo_clone_limit;
                        None
                    } else if specifiers.is_empty() {
                        bail!(
                            "You must specify at least one --user, --user-file, --org, or use --all-orgs when scanning GitHub"
                        );
                    } else if args.list_only {
                        Some(ListRepositoriesCommand::Github { api_url: args.api_url, specifiers })
                    } else {
                        scan_args.input_specifier_args.github_include_gists =
                            specifiers.include_gists;
                        scan_args.input_specifier_args.github_user = specifiers.user;
                        scan_args.input_specifier_args.github_organization =
                            specifiers.organization;
                        scan_args.input_specifier_args.github_exclude = specifiers.exclude_repos;
                        scan_args.input_specifier_args.all_github_organizations =
                            specifiers.all_organizations;
                        scan_args.input_specifier_args.github_repo_type = specifiers.repo_type;
                        scan_args.input_specifier_args.github_api_url = args.api_url;
                        scan_args.input_specifier_args.repo_clone_limit = args.repo_clone_limit;
                        scan_args.input_specifier_args.include_contributors =
                            args.include_contributors;
                        None
                    }
                }
                ScanInputCommand::Gitlab(mut args) => {
                    if let (Some(audit_log), Some(user_file)) =
                        (scan_args.audit_log.as_deref(), args.user_file.as_deref())
                        && paths_refer_to_same_file(
                            &expand_tilde(audit_log),
                            &expand_tilde(user_file),
                        )
                    {
                        bail!("--audit-log must not overwrite the GitLab user file");
                    }
                    args.specifiers.user = load_provider_users(
                        args.specifiers.user,
                        args.user_file.as_deref(),
                        "GitLab",
                    )?;
                    if args.specifiers.is_empty() {
                        bail!(
                            "You must specify at least one --user, --user-file, --group, or use --all-groups when scanning GitLab"
                        );
                    }
                    if args.list_only {
                        Some(ListRepositoriesCommand::Gitlab {
                            api_url: args.api_url,
                            specifiers: args.specifiers,
                        })
                    } else {
                        scan_args.input_specifier_args.gitlab_include_snippets =
                            args.specifiers.include_snippets;
                        scan_args.input_specifier_args.gitlab_user = args.specifiers.user;
                        scan_args.input_specifier_args.gitlab_group = args.specifiers.group;
                        scan_args.input_specifier_args.gitlab_exclude =
                            args.specifiers.exclude_repos;
                        scan_args.input_specifier_args.all_gitlab_groups =
                            args.specifiers.all_groups;
                        scan_args.input_specifier_args.gitlab_include_subgroups =
                            args.specifiers.include_subgroups;
                        scan_args.input_specifier_args.gitlab_repo_type = args.specifiers.repo_type;
                        scan_args.input_specifier_args.gitlab_api_url = args.api_url;
                        scan_args.input_specifier_args.repo_clone_limit = args.repo_clone_limit;
                        scan_args.input_specifier_args.include_contributors =
                            args.include_contributors;
                        None
                    }
                }
                ScanInputCommand::Gitea(args) => {
                    if args.specifiers.is_empty() {
                        bail!(
                            "Specify at least one --user, --org, or use --all-orgs when scanning Gitea"
                        );
                    }
                    if args.list_only {
                        Some(ListRepositoriesCommand::Gitea {
                            api_url: args.api_url,
                            specifiers: args.specifiers,
                        })
                    } else {
                        scan_args.input_specifier_args.gitea_user = args.specifiers.user;
                        scan_args.input_specifier_args.gitea_organization =
                            args.specifiers.organization;
                        scan_args.input_specifier_args.gitea_exclude =
                            args.specifiers.exclude_repos;
                        scan_args.input_specifier_args.all_gitea_organizations =
                            args.specifiers.all_organizations;
                        scan_args.input_specifier_args.gitea_repo_type = args.specifiers.repo_type;
                        scan_args.input_specifier_args.gitea_api_url = args.api_url;
                        None
                    }
                }
                ScanInputCommand::Bitbucket(args) => {
                    if args.specifiers.is_empty() {
                        bail!(
                            "You must specify at least one --user, --workspace, --project, or use --all-workspaces when scanning Bitbucket"
                        );
                    }
                    if args.list_only {
                        Some(ListRepositoriesCommand::Bitbucket {
                            api_url: args.api_url,
                            specifiers: args.specifiers,
                        })
                    } else {
                        scan_args.input_specifier_args.bitbucket_include_snippets =
                            args.specifiers.include_snippets;
                        scan_args.input_specifier_args.bitbucket_user = args.specifiers.user;
                        scan_args.input_specifier_args.bitbucket_workspace =
                            args.specifiers.workspace;
                        scan_args.input_specifier_args.bitbucket_project = args.specifiers.project;
                        scan_args.input_specifier_args.bitbucket_exclude =
                            args.specifiers.exclude_repos;
                        scan_args.input_specifier_args.all_bitbucket_workspaces =
                            args.specifiers.all_workspaces;
                        scan_args.input_specifier_args.bitbucket_repo_type =
                            args.specifiers.repo_type;
                        scan_args.input_specifier_args.bitbucket_api_url = args.api_url;
                        None
                    }
                }
                ScanInputCommand::Azure(args) => {
                    if args.specifiers.is_empty() {
                        bail!(
                            "You must specify at least one --organization, --project, or use --all-projects when scanning Azure DevOps"
                        );
                    }
                    if args.list_only {
                        Some(ListRepositoriesCommand::Azure {
                            base_url: args.base_url,
                            specifiers: args.specifiers,
                        })
                    } else {
                        scan_args.input_specifier_args.azure_organization =
                            args.specifiers.organization;
                        scan_args.input_specifier_args.azure_project = args.specifiers.project;
                        scan_args.input_specifier_args.azure_exclude =
                            args.specifiers.exclude_repos;
                        scan_args.input_specifier_args.all_azure_projects =
                            args.specifiers.all_projects;
                        scan_args.input_specifier_args.azure_repo_type = args.specifiers.repo_type;
                        scan_args.input_specifier_args.azure_base_url = args.base_url;
                        None
                    }
                }
                ScanInputCommand::Huggingface(args) => {
                    scan_args.input_specifier_args.object_cache_dir = args.object_cache_dir;
                    if args.specifiers.is_empty() {
                        bail!(
                            "You must specify at least one --user, --org, --model, --dataset, --space, or --bucket when scanning Hugging Face"
                        );
                    }
                    if args.list_only {
                        Some(ListRepositoriesCommand::Huggingface { specifiers: args.specifiers })
                    } else {
                        scan_args.input_specifier_args.huggingface_user = args.specifiers.user;
                        scan_args.input_specifier_args.huggingface_organization =
                            args.specifiers.organization;
                        scan_args.input_specifier_args.huggingface_model = args.specifiers.model;
                        scan_args.input_specifier_args.huggingface_dataset =
                            args.specifiers.dataset;
                        scan_args.input_specifier_args.huggingface_space = args.specifiers.space;
                        scan_args.input_specifier_args.huggingface_bucket = args.specifiers.bucket;
                        scan_args.input_specifier_args.huggingface_exclude =
                            args.specifiers.exclude;
                        None
                    }
                }
                ScanInputCommand::Slack(args) => {
                    scan_args.input_specifier_args.slack_query = Some(args.query);
                    scan_args.input_specifier_args.slack_api_url = args.api_url;
                    scan_args.input_specifier_args.max_results = args.max_results;
                    None
                }
                ScanInputCommand::Teams(args) => {
                    scan_args.input_specifier_args.teams_query = Some(args.query);
                    scan_args.input_specifier_args.teams_api_url = args.api_url;
                    scan_args.input_specifier_args.max_results = args.max_results;
                    None
                }
                ScanInputCommand::Jira(args) => {
                    scan_args.input_specifier_args.jira_url = Some(args.url);
                    scan_args.input_specifier_args.jql = match &args.jql {
                        Some(jql) => {
                            Some(crate::jira::excluding_projects(jql, &args.exclude_projects)?)
                        }
                        None => None,
                    };
                    scan_args.input_specifier_args.jira_walk_projects = args
                        .walk_projects
                        .into_iter()
                        .filter(|project| {
                            !args
                                .exclude_projects
                                .iter()
                                .any(|skipped| skipped.eq_ignore_ascii_case(project))
                        })
                        .collect();
                    if args.jql.is_none()
                        && scan_args.input_specifier_args.jira_walk_projects.is_empty()
                    {
                        anyhow::bail!("every --walk-project is also listed in --skip-project");
                    }
                    scan_args.input_specifier_args.jira_max_issue_number = args.max_issue_number;
                    scan_args.input_specifier_args.max_results =
                        if args.all { UNLIMITED_RESULTS } else { args.max_results };
                    scan_args.input_specifier_args.jira_include_comments = args.include_comments;
                    scan_args.input_specifier_args.jira_include_changelog = args.include_changelog;
                    scan_args.input_specifier_args.jira_include_attachments =
                        args.include_attachments;
                    scan_args.input_specifier_args.jira_include_project_properties =
                        args.include_project_properties;
                    None
                }
                ScanInputCommand::Confluence(args) => {
                    scan_args.input_specifier_args.confluence_url = Some(args.url);
                    scan_args.input_specifier_args.cql = args.cql;
                    scan_args.input_specifier_args.confluence_options =
                        crate::confluence::ConfluenceFetchOptions {
                            include_versions: args.include_versions,
                            statuses: args.status,
                            spaces: args.spaces,
                            include_attachments: args.include_attachments,
                            include_databases: args.include_databases,
                            ..Default::default()
                        };
                    scan_args.input_specifier_args.max_results =
                        if args.all { UNLIMITED_RESULTS } else { args.max_results };
                    None
                }
                ScanInputCommand::Postman(args) => {
                    if !args.all
                        && args.workspaces.is_empty()
                        && args.collections.is_empty()
                        && args.environments.is_empty()
                    {
                        bail!(
                            "Specify --workspace, --collection, --environment, or --all when using the postman subcommand"
                        );
                    }
                    scan_args.input_specifier_args.postman_workspaces = args.workspaces;
                    scan_args.input_specifier_args.postman_collections = args.collections;
                    scan_args.input_specifier_args.postman_environments = args.environments;
                    scan_args.input_specifier_args.postman_all = args.all;
                    scan_args.input_specifier_args.postman_include_mocks_monitors =
                        args.include_mocks_monitors;
                    scan_args.input_specifier_args.postman_api_url = args.api_url;
                    scan_args.input_specifier_args.max_results = args.max_results;
                    None
                }
                ScanInputCommand::S3(args) => {
                    scan_args.input_specifier_args.s3_bucket = Some(args.bucket);
                    scan_args.input_specifier_args.s3_prefix = args.prefix;
                    scan_args.input_specifier_args.object_cache_dir = args.object_cache_dir;
                    scan_args.input_specifier_args.role_arn = args.role_arn;
                    scan_args.input_specifier_args.aws_local_profile = args.profile;
                    None
                }
                ScanInputCommand::Gcs(args) => {
                    scan_args.input_specifier_args.object_cache_dir = args.object_cache_dir;
                    scan_args.input_specifier_args.gcs_bucket = Some(args.bucket);
                    scan_args.input_specifier_args.gcs_prefix = args.prefix;
                    scan_args.input_specifier_args.gcs_service_account = args.service_account;
                    None
                }
                ScanInputCommand::AzureBlob(args) => {
                    crate::azure_blob::check_container_url(&args.container)?;
                    scan_args.input_specifier_args.azure_blob = Some(args.container);
                    scan_args.input_specifier_args.object_cache_dir = args.object_cache_dir;
                    None
                }
                ScanInputCommand::Docker(args) => {
                    if args.images.is_empty() && args.archives.is_empty() {
                        bail!(
                            "Provide at least one image or --archive path when using the docker subcommand"
                        );
                    }
                    scan_args.input_specifier_args.docker_image = args.images;
                    scan_args.input_specifier_args.docker_archive = args.archives;
                    None
                }
            };

            if let Some(list_command) = maybe_list {
                return Ok(ScanOperation::ListRepositories(list_command));
            }
        }

        let used_legacy_git_url_flag = !self.scan_args.input_specifier_args.git_url.is_empty();
        self.infer_positional_git_urls();

        if !self.scan_args.input_specifier_args.has_any_input() {
            bail!(
                "Specify a path or Git URL (for example: 'kingfisher scan github.com/org/repo'), or use a provider subcommand such as 'kingfisher scan github'"
            );
        }

        for path in &self.scan_args.input_specifier_args.path_inputs {
            if path.as_path() == Path::new("-") {
                continue;
            }

            if !path.exists() {
                bail!("Error: unrecognized scan target or path does not exist: {}", path.display());
            }
        }

        if !used_provider_subcommand {
            self.scan_args.input_specifier_args.emit_deprecated_warnings(used_legacy_git_url_flag);
        }

        if self.scan_args.manage_baseline {
            self.scan_args.no_dedup = true;
        }

        if self.scan_args.turbo {
            self.scan_args.no_base64 = true;
            self.scan_args.input_specifier_args.commit_metadata = false;
        }

        if self.scan_args.access_map && self.scan_args.no_validate {
            bail!("--blast-radius cannot be used with --no-validate");
        }
        self.scan_args.blast_radius_options.validate()?;
        if self.scan_args.blast_radius_options.is_requested() && !self.scan_args.access_map {
            bail!("blast-radius scope options require --blast-radius");
        }

        self.scan_args.validate_audit_log_collisions(None, None)?;

        Ok(ScanOperation::Scan(self.scan_args))
    }
}

/// Determines whether two output paths refer to the same file.
///
/// Plain `PathBuf` equality misses aliases such as `--output report.json
/// --audit-log ./report.json`, pre-existing symlink and hard-link aliases,
/// paths whose parent directories are symlinks, and case-variant names on
/// case-insensitive filesystems. Paths are compared after absolutizing and
/// dot-normalization. Existing paths are compared by on-disk file identity
/// (`same-file`: device/inode on Unix, volume serial/file index on Windows),
/// which detects both symlink and hard-link aliases. Not-yet-existing paths
/// are resolved through their nearest existing ancestor so symlinked parent
/// directories are followed the same way the kernel resolves them at open
/// time; because such a final component cannot be identity-checked, its
/// comparison is case-folded conservatively (on a case-insensitive filesystem
/// — the default on macOS and Windows — case variants are the same file, and
/// on a case-sensitive one distinct names differing only by case are rejected
/// as a precaution).
fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    let (Ok(a), Ok(b)) = (normalize_absolute_path(a), normalize_absolute_path(b)) else {
        return a == b;
    };
    if a == b {
        return true;
    }
    // When both paths exist, compare file identity so symlink and hard-link
    // aliases are detected on every platform: `same-file` compares device and
    // inode on Unix and volume serial number and file index on Windows. An
    // error means a path does not exist (or cannot be opened), so fall through
    // to resolution below.
    if let Ok(same) = same_file::is_same_file(&a, &b) {
        return same;
    }
    // Not both paths exist: resolve each through its nearest existing ancestor
    // so that a symlinked parent directory still aliases correctly.
    match (canonicalize_best_effort(&a), canonicalize_best_effort(&b)) {
        (Some(resolved_a), Some(resolved_b)) => {
            // Canonicalization resolves existing components to on-disk casing,
            // but not-yet-existing components keep their typed case. On
            // case-insensitive filesystems (the default on macOS and Windows)
            // case-variant names would still open the same file, so compare
            // the resolved paths case-insensitively rather than letting
            // --audit-log and --output clobber each other. On case-sensitive
            // filesystems this can conservatively flag distinct files; the
            // error tells the user exactly what to rename.
            resolved_a.to_string_lossy().to_lowercase()
                == resolved_b.to_string_lossy().to_lowercase()
        }
        _ => false,
    }
}

/// Canonicalizes a path, resolving the nearest existing ancestor when the
/// final components do not exist yet.
///
/// `fs::canonicalize` requires the whole path to exist, but output files are
/// typically created during the scan. Walking up to the closest existing
/// directory (which may be reached through a symlink) and re-appending the
/// missing components mirrors how a later open resolves the same path.
fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
    if let Ok(canonical) = fs::canonicalize(path) {
        return Some(canonical);
    }
    let mut tail = vec![path.file_name()?.to_os_string()];
    for ancestor in path.ancestors().skip(1) {
        if let Ok(canonical) = fs::canonicalize(ancestor) {
            let mut resolved = canonical;
            for component in tail.iter().rev() {
                resolved.push(component);
            }
            return Some(resolved);
        }
        tail.push(ancestor.file_name()?.to_os_string());
    }
    None
}

fn path_is_beneath(candidate: &Path, root: &Path) -> bool {
    let candidate_path = root_for_comparison(candidate);
    let root_path = root_for_comparison(root);
    if candidate_path.starts_with(&root_path) && candidate_path != root_path {
        return true;
    }
    let Some(candidate) = canonicalize_best_effort(&candidate_path) else {
        return false;
    };
    let Some(root) = canonicalize_best_effort(&root_path) else {
        return false;
    };
    candidate.starts_with(&root) && candidate != root
}

fn root_for_comparison(path: &Path) -> PathBuf {
    normalize_absolute_path(path).unwrap_or_else(|_| path.to_path_buf())
}

fn parse_git_url_target(path: &Path) -> Option<GitUrl> {
    let raw = path.to_str()?.trim();
    if raw.is_empty() || raw == "-" || raw.contains('\\') {
        return None;
    }

    if let Ok(url) = GitUrl::from_str(raw) {
        return Some(url);
    }

    if raw.contains("://")
        || raw.starts_with('/')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with('~')
    {
        return None;
    }

    let (host, suffix) = raw.split_once('/')?;
    if host.is_empty() || suffix.is_empty() {
        return None;
    }

    let path_segments = suffix.split('/').filter(|segment| !segment.is_empty()).count();
    if path_segments < 2 {
        return None;
    }

    let host_looks_valid =
        host.contains('.') || host == "localhost" || host.parse::<IpAddr>().is_ok();
    if !host_looks_valid {
        return None;
    }

    GitUrl::from_str(&format!("https://{raw}")).ok()
}

#[derive(Subcommand, Debug, Clone)]
pub enum ScanInputCommand {
    /// Scan local files, directories, or Git repositories
    #[command(hide = true)]
    Filesystem(FilesystemScanArgs),

    /// Enumerate and scan GitHub repositories
    Github(GithubScanArgs),

    /// Enumerate and scan GitLab repositories
    Gitlab(GitLabScanArgs),

    /// Enumerate and scan Gitea repositories
    Gitea(GiteaScanArgs),

    /// Enumerate and scan Bitbucket repositories
    Bitbucket(BitbucketScanArgs),

    /// Enumerate and scan Azure DevOps repositories
    Azure(AzureScanArgs),

    /// Enumerate and scan Hugging Face repositories and buckets
    Huggingface(HuggingfaceScanArgs),

    /// Scan Slack messages and files matching a search query
    Slack(SlackScanArgs),

    /// Scan Microsoft Teams messages via Microsoft Graph
    Teams(TeamsScanArgs),

    /// Scan Jira issues using JQL
    Jira(JiraScanArgs),

    /// Scan Confluence content using CQL
    Confluence(ConfluenceScanArgs),

    /// Scan Postman workspaces, collections, and environments
    Postman(PostmanScanArgs),

    /// Scan an S3 bucket
    S3(S3ScanArgs),

    /// Scan a Google Cloud Storage bucket
    Gcs(GcsScanArgs),

    /// Scan an Azure Blob Storage container
    AzureBlob(AzureBlobScanArgs),

    /// Scan Docker or OCI images
    Docker(DockerScanArgs),
}

#[derive(Args, Debug, Clone, Default)]
pub struct FilesystemScanArgs {
    /// Files, directories, HTTP(S)/SSH repository URLs, or '-' for stdin
    #[arg(value_name = "PATH", value_hint = ValueHint::AnyPath)]
    pub paths: Vec<PathBuf>,

    /// Deprecated: clone HTTP(S) or SSH repository URLs. Prefer positional targets.
    /// SSH requires OpenSSH with configured keys/agent and known hosts.
    #[arg(long = "git-url", value_hint = ValueHint::Url)]
    pub git_url: Vec<GitUrl>,
}

#[derive(Args, Debug, Clone)]
pub struct GithubScanArgs {
    #[command(flatten)]
    pub specifiers: GitHubRepoSpecifiers,

    /// Scan recent public events for the specified --user actors
    #[arg(
        long = "public-events",
        alias = "events",
        default_value_t = false,
        conflicts_with = "include_gists"
    )]
    pub public_events: bool,

    /// Look back this many hours when scanning --public-events
    #[arg(long = "event-lookback-hours", value_name = "HOURS", default_value_t = 24)]
    pub event_lookback_hours: u64,

    /// Read GitHub users from a file, one username per line (blank lines and # comments ignored)
    #[arg(long = "user-file", group = "github_users", value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub user_file: Option<PathBuf>,

    /// Include contributor repositories when scanning git URLs
    #[arg(long = "include-contributors", default_value_t = false)]
    pub include_contributors: bool,

    /// Limit the number of repositories cloned (including contributor repos)
    #[arg(long = "repo-clone-limit", value_name = "COUNT")]
    pub repo_clone_limit: Option<usize>,

    /// List matching repositories without scanning them
    #[arg(long = "list-only")]
    pub list_only: bool,

    /// Override the GitHub API URL (e.g. Enterprise)
    #[arg(
        long = "api-url",
        alias = "github-api-url",
        default_value = "https://api.github.com/",
        value_hint = ValueHint::Url
    )]
    pub api_url: Url,
}

#[derive(Args, Debug, Clone)]
pub struct GitLabScanArgs {
    /// Read GitLab users from a file, one username per line (blank lines and # comments ignored)
    #[arg(long = "user-file", value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub user_file: Option<PathBuf>,

    #[command(flatten)]
    pub specifiers: GitLabRepoSpecifiers,

    /// Include contributor repositories when scanning git URLs
    #[arg(long = "include-contributors", default_value_t = false)]
    pub include_contributors: bool,

    /// Limit the number of repositories cloned (including contributor repos)
    #[arg(long = "repo-clone-limit", value_name = "COUNT")]
    pub repo_clone_limit: Option<usize>,

    /// List matching repositories without scanning them
    #[arg(long = "list-only")]
    pub list_only: bool,

    /// Override the GitLab API URL (e.g. self-hosted)
    #[arg(
        long = "api-url",
        alias = "gitlab-api-url",
        default_value = "https://gitlab.com/",
        value_hint = ValueHint::Url
    )]
    pub api_url: Url,
}

#[derive(Args, Debug, Clone)]
pub struct GiteaScanArgs {
    #[command(flatten)]
    pub specifiers: GiteaRepoSpecifiers,

    /// List matching repositories without scanning them
    #[arg(long = "list-only")]
    pub list_only: bool,

    /// Override the Gitea API URL (e.g. self-hosted)
    #[arg(
        long = "api-url",
        alias = "gitea-api-url",
        default_value = "https://gitea.com/api/v1/",
        value_hint = ValueHint::Url
    )]
    pub api_url: Url,
}

#[derive(Args, Debug, Clone)]
pub struct BitbucketScanArgs {
    #[command(flatten)]
    pub specifiers: BitbucketRepoSpecifiers,

    /// List matching repositories without scanning them
    #[arg(long = "list-only")]
    pub list_only: bool,

    /// Override the Bitbucket API URL (Cloud or self-hosted)
    #[arg(
        long = "api-url",
        alias = "bitbucket-api-url",
        default_value = "https://api.bitbucket.org/2.0/",
        value_hint = ValueHint::Url
    )]
    pub api_url: Url,
}

#[derive(Args, Debug, Clone)]
pub struct AzureScanArgs {
    #[command(flatten)]
    pub specifiers: AzureRepoSpecifiers,

    /// List matching repositories without scanning them
    #[arg(long = "list-only")]
    pub list_only: bool,

    /// Override the Azure DevOps base URL
    #[arg(
        long = "base-url",
        alias = "azure-base-url",
        default_value = "https://dev.azure.com/",
        value_hint = ValueHint::Url
    )]
    pub base_url: Url,
}

#[derive(Args, Debug, Clone, Default)]
pub struct HuggingfaceScanArgs {
    /// Persist bucket listing checkpoints and content to reuse downloads
    #[arg(long = "object-cache-dir", value_hint = ValueHint::DirPath)]
    pub object_cache_dir: Option<PathBuf>,

    #[command(flatten)]
    pub specifiers: HuggingFaceRepoSpecifiers,

    /// List matching repositories without scanning them
    #[arg(long = "list-only")]
    pub list_only: bool,
}

#[derive(Args, Debug, Clone)]
pub struct SlackScanArgs {
    /// Slack search query to apply to messages and files
    #[arg(value_name = "QUERY")]
    pub query: String,

    /// Override the Slack API URL
    #[arg(
        long = "api-url",
        alias = "slack-api-url",
        default_value = "https://slack.com/api/",
        value_hint = ValueHint::Url
    )]
    pub api_url: Url,

    /// Maximum number of message results and file results to fetch
    #[arg(long = "max-results", default_value_t = 100)]
    pub max_results: usize,
}

#[derive(Args, Debug, Clone)]
pub struct TeamsScanArgs {
    /// Microsoft Teams search query
    #[arg(value_name = "QUERY")]
    pub query: String,

    /// Override the Microsoft Graph API URL
    #[arg(
        long = "api-url",
        alias = "teams-api-url",
        default_value = "https://graph.microsoft.com/",
        value_hint = ValueHint::Url
    )]
    pub api_url: Url,

    /// Maximum number of results to fetch
    #[arg(long = "max-results", default_value_t = 100)]
    pub max_results: usize,
}

#[derive(Args, Debug, Clone)]
pub struct JiraScanArgs {
    /// Jira base URL
    #[arg(long = "url", alias = "jira-url", value_hint = ValueHint::Url)]
    pub url: Url,

    /// JQL query to select Jira issues
    #[arg(long, alias = "jql", required_unless_present = "walk_projects")]
    pub jql: Option<String>,

    /// Read every issue of this project by key (KEY-1, KEY-2, ...) instead of searching
    /// (repeatable). For archived projects, whose issues a JQL search no longer returns; keys
    /// that do not exist are skipped.
    #[arg(long = "walk-project", value_name = "KEY")]
    pub walk_projects: Vec<String>,

    /// Last issue number to read for --walk-project; without it the walk ends after 300
    /// missing keys in a row
    #[arg(long = "max-issue-number", requires = "walk_projects")]
    pub max_issue_number: Option<u64>,

    /// Project key to exclude, regardless of case (repeatable)
    #[arg(long = "skip-project")]
    pub exclude_projects: Vec<String>,

    /// Maximum number of Jira issues to fetch
    #[arg(long = "max-results", default_value_t = 100)]
    pub max_results: usize,

    /// Fetch every issue matching the JQL query, ignoring `--max-results`
    #[arg(long = "all", conflicts_with = "max_results")]
    pub all: bool,

    /// Include Jira issue comments in the scan
    #[arg(long = "include-comments", default_value_t = false)]
    pub include_comments: bool,

    /// Include Jira issue changelog entries in the scan
    #[arg(long = "include-changelog", default_value_t = false)]
    pub include_changelog: bool,

    /// Download the files attached to each issue and scan their content, up to --max-file-size
    #[arg(long = "include-attachments", default_value_t = false)]
    pub include_attachments: bool,

    /// Also scan the properties apps store on each project of the matching issues, which can hold
    /// their configuration and credentials (one request per project and property)
    #[arg(long = "include-project-properties", default_value_t = false)]
    pub include_project_properties: bool,
}

#[derive(Args, Debug, Clone)]
pub struct ConfluenceScanArgs {
    /// Confluence base URL
    #[arg(long = "url", alias = "confluence-url", value_hint = ValueHint::Url)]
    pub url: Url,

    /// CQL query to select Confluence content (current pages only; see --status)
    #[arg(long, alias = "cql", required_unless_present = "status")]
    pub cql: Option<String>,

    /// Maximum number of results to fetch
    #[arg(long = "max-results", default_value_t = 100)]
    pub max_results: usize,

    /// Fetch every page matching the CQL query, ignoring `--max-results`
    #[arg(long = "all", conflicts_with = "max_results")]
    pub all: bool,

    /// Also scan the earlier versions of each page, which can hold secrets removed later
    /// (Confluence Cloud)
    #[arg(long = "include-versions", default_value_t = false)]
    pub include_versions: bool,

    /// Also scan pages and blog posts in this state (repeatable): archived, trashed and draft
    /// content, which a CQL query never returns, or `current` to list current pages through the
    /// pages API (with their attachments when --include-attachments is set) for spaces the
    /// search returns nothing for. They are listed rather than searched; the limit applies to
    /// this list separately.
    #[arg(long = "status", value_enum)]
    pub status: Vec<crate::confluence::ConfluenceContentStatus>,

    /// Restrict --status to this space key (repeatable); every space when omitted
    #[arg(long = "space", requires = "status")]
    pub spaces: Vec<String>,

    /// Download the file of each attachment the query returns (for example `type = attachment`)
    /// and scan its content, up to --max-file-size
    #[arg(long = "include-attachments", default_value_t = false)]
    pub include_attachments: bool,

    /// Export and scan the rows of each database the query returns (`type = database`); uses an
    /// experimental Confluence Cloud API
    #[arg(long = "include-databases", default_value_t = false)]
    pub include_databases: bool,
}

#[derive(Args, Debug, Clone)]
pub struct PostmanScanArgs {
    /// Scan a Postman workspace by ID or web URL (repeatable)
    #[arg(long = "workspace", alias = "postman-workspace", value_name = "ID_OR_URL")]
    pub workspaces: Vec<String>,

    /// Scan a single Postman collection by UID or web URL (repeatable)
    #[arg(long = "collection", alias = "postman-collection", value_name = "UID_OR_URL")]
    pub collections: Vec<String>,

    /// Scan a single Postman environment by UID (repeatable)
    #[arg(long = "environment", alias = "postman-environment", value_name = "UID")]
    pub environments: Vec<String>,

    /// Scan every workspace, collection, and environment visible to the API key
    #[arg(
        long = "all",
        alias = "postman-all",
        conflicts_with_all = ["workspaces", "collections", "environments"],
    )]
    pub all: bool,

    /// Include Postman mocks and monitors when scanning a workspace (off by default)
    #[arg(long = "include-mocks-monitors", alias = "postman-include-mocks-monitors")]
    pub include_mocks_monitors: bool,

    /// Override the Postman API base URL
    #[arg(
        long = "api-url",
        alias = "postman-api-url",
        default_value = "https://api.getpostman.com/",
        value_hint = ValueHint::Url,
    )]
    pub api_url: Url,

    /// Maximum number of resources to fetch
    #[arg(long = "max-results", default_value_t = 100)]
    pub max_results: usize,
}

#[derive(Args, Debug, Clone)]
pub struct S3ScanArgs {
    /// S3 bucket to scan
    #[arg(value_name = "BUCKET")]
    pub bucket: String,

    /// Persist listing checkpoints and object content to reuse downloads
    #[arg(long = "object-cache-dir", value_hint = ValueHint::DirPath)]
    pub object_cache_dir: Option<PathBuf>,

    /// Optional prefix within the bucket
    #[arg(long = "prefix", alias = "s3-prefix")]
    pub prefix: Option<String>,

    /// AWS IAM role ARN to assume
    #[arg(long = "role-arn")]
    pub role_arn: Option<String>,

    /// AWS profile name to use for credentials
    #[arg(long = "profile", alias = "aws-local-profile")]
    pub profile: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct GcsScanArgs {
    /// Persist listing checkpoints and object content to reuse downloads
    #[arg(long = "object-cache-dir", value_hint = ValueHint::DirPath)]
    pub object_cache_dir: Option<PathBuf>,

    /// Google Cloud Storage bucket to scan
    #[arg(value_name = "BUCKET")]
    pub bucket: String,

    /// Optional prefix within the bucket
    #[arg(long = "prefix", alias = "gcs-prefix")]
    pub prefix: Option<String>,

    /// Service account JSON file for authentication
    #[arg(long = "service-account", alias = "gcs-service-account", value_hint = ValueHint::FilePath)]
    pub service_account: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct AzureBlobScanArgs {
    /// Container URL, e.g. `https://account.blob.core.windows.net/container` (no SAS query)
    #[arg(value_name = "CONTAINER_URL", value_hint = ValueHint::Url)]
    pub container: Url,

    /// Persist listing checkpoints and object content to reuse downloads
    #[arg(long = "object-cache-dir", value_hint = ValueHint::DirPath)]
    pub object_cache_dir: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct DockerScanArgs {
    /// Docker or OCI images to scan
    #[arg(value_name = "IMAGE")]
    pub images: Vec<String>,

    /// Docker image archive files to scan, such as files produced by docker save
    #[arg(long = "archive", value_name = "PATH", value_hint = ValueHint::FilePath)]
    pub archives: Vec<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn azure_blob_options_reach_the_fetcher() {
        use crate::cli::global::{Command, CommandLineArgs};
        use clap::Parser;
        let parsed = CommandLineArgs::try_parse_from([
            "kingfisher",
            "scan",
            "azure-blob",
            "https://account.blob.core.windows.net/container",
            "--path-prefix",
            "configs/",
            "--skip-path-prefix",
            "configs/generated/",
            "--file-extension",
            "env",
            "--object-cache-dir",
            "blob-cache",
            "--format",
            "toon",
        ])
        .unwrap();
        let Command::Scan(command) = parsed.command else { panic!("expected scan") };
        let ScanOperation::Scan(scan) = command.into_operation().unwrap() else {
            panic!("expected scanning")
        };
        assert_eq!(
            scan.input_specifier_args.azure_blob.unwrap().as_str(),
            "https://account.blob.core.windows.net/container"
        );
        assert_eq!(scan.input_specifier_args.object_cache_dir, Some(PathBuf::from("blob-cache")));
        assert_eq!(scan.content_filtering_args.path_selection.include_prefixes, ["configs/"]);
        assert_eq!(
            scan.content_filtering_args.path_selection.exclude_prefixes,
            ["configs/generated/"]
        );
        assert_eq!(scan.content_filtering_args.path_selection.include_extensions, ["env"]);
        let parsed = CommandLineArgs::try_parse_from([
            "kingfisher",
            "scan",
            "azure-blob",
            "https://account.blob.core.windows.net/container?sig=secret",
        ])
        .unwrap();
        let Command::Scan(command) = parsed.command else { panic!("expected scan") };
        let error = command.into_operation().unwrap_err().to_string();
        assert!(error.contains("KF_AZURE_STORAGE_SAS"));
        assert!(!error.contains("secret"));
    }

    #[test]
    fn focused_s3_options_reach_the_fetcher_and_legacy_prefix_is_unambiguous() {
        use crate::cli::global::{Command, CommandLineArgs};
        use clap::Parser;
        let parsed = CommandLineArgs::try_parse_from([
            "kingfisher",
            "scan",
            "s3",
            "bucket",
            "--path-prefix",
            "configs/",
            "--path-prefix",
            "deploy/",
            "--skip-path-prefix",
            "configs/generated/",
            "--file-extension",
            "json",
            "--file-extension",
            ".env",
            "--skip-file-extension",
            "bak",
            "--object-cache-dir",
            "s3-state",
            "--format",
            "toon",
        ])
        .unwrap();
        let Command::Scan(command) = parsed.command else { panic!("expected scan") };
        let ScanOperation::Scan(scan) = command.into_operation().unwrap() else {
            panic!("expected scanning")
        };
        let input = scan.input_specifier_args;
        assert_eq!(input.s3_bucket.as_deref(), Some("bucket"));
        assert_eq!(
            scan.content_filtering_args.path_selection.include_prefixes,
            ["configs/", "deploy/"]
        );
        assert_eq!(
            scan.content_filtering_args.path_selection.exclude_prefixes,
            ["configs/generated/"]
        );
        assert_eq!(scan.content_filtering_args.path_selection.include_extensions, ["json", ".env"]);
        assert_eq!(scan.content_filtering_args.path_selection.exclude_extensions, ["bak"]);
        assert_eq!(input.object_cache_dir, Some(PathBuf::from("s3-state")));
        // This spelling did not exist in Kingfisher before these changes.
        for spelling in
            ["include-prefix", "exclude-prefix", "include-extension", "exclude-extension"]
        {
            let flag = format!("--{spelling}");
            assert!(
                CommandLineArgs::try_parse_from([
                    "kingfisher",
                    "scan",
                    "s3",
                    "bucket",
                    &flag,
                    "value"
                ])
                .is_err()
            );
        }
    }

    #[test]
    fn jira_excluded_projects_are_combined_with_the_search_query() {
        use crate::cli::global::{Command, CommandLineArgs};
        use clap::Parser;
        let parsed = CommandLineArgs::try_parse_from([
            "kingfisher",
            "scan",
            "jira",
            "--url",
            "https://example.atlassian.net",
            "--jql",
            "updated >= -30d ORDER BY updated DESC",
            "--skip-project",
            "archive",
            "--skip-project",
            "Sandbox",
            "--all",
        ])
        .unwrap();
        let Command::Scan(command) = parsed.command else { panic!("expected scan") };
        let ScanOperation::Scan(scan) = command.into_operation().unwrap() else {
            panic!("expected scanning")
        };
        assert_eq!(
            scan.input_specifier_args.jql.as_deref(),
            Some(
                "(updated >= -30d) AND project NOT IN (\"ARCHIVE\", \"SANDBOX\") ORDER BY updated DESC"
            )
        );
    }

    #[test]
    fn equivalent_output_paths_are_detected() {
        assert!(paths_refer_to_same_file(Path::new("report.json"), Path::new("report.json")));
        assert!(paths_refer_to_same_file(Path::new("report.json"), Path::new("./report.json")));
        assert!(paths_refer_to_same_file(Path::new("a/../report.json"), Path::new("report.json")));
        // Textual equality is not required when the paths are not normalized
        // the same way, but existing files must still resolve consistently.
        assert!(!paths_refer_to_same_file(Path::new("report.json"), Path::new("other.json")));
    }

    #[test]
    fn case_variant_names_are_treated_as_the_same_file() {
        // On case-insensitive filesystems (the default on macOS and Windows)
        // case-variant names are the same file once created, so not-yet-
        // existing paths are compared case-folded.
        assert!(paths_refer_to_same_file(Path::new("report.json"), Path::new("Report.json")));
        assert!(paths_refer_to_same_file(
            Path::new("sub/report.json"),
            Path::new("sub/REPORT.JSON")
        ));
        // Different names are still distinct.
        assert!(!paths_refer_to_same_file(Path::new("Report.json"), Path::new("Repo.json")));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_aliases_are_detected_for_existing_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("report.json");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.path().join("alias.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(paths_refer_to_same_file(&target, &link));
        assert!(paths_refer_to_same_file(Path::new("."), Path::new("./")));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_directories_are_detected_for_new_files() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // Neither output file exists yet, but both opens would resolve through
        // the symlinked parent to the same file.
        assert!(paths_refer_to_same_file(&real.join("report.json"), &link.join("report.json")));
        // Same symlinked parent, different final components: distinct files.
        assert!(!paths_refer_to_same_file(&real.join("report.json"), &link.join("other.json")));
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_aliases_are_detected() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.json");
        std::fs::write(&a, b"x").unwrap();
        let b = dir.path().join("b.json");
        std::fs::hard_link(&a, &b).unwrap();

        assert!(paths_refer_to_same_file(&a, &b));
    }

    #[test]
    fn cli_utility_path_comparisons_handle_missing_dotted_output_paths() {
        let directory = tempfile::tempdir().unwrap();
        let report = directory.path().join("report.json");
        let dotted = directory.path().join("missing").join("..").join("report.json");
        assert!(paths_refer_to_same_file(&report, &dotted));
        assert_eq!(root_for_comparison(&dotted), report);
    }

    #[test]
    fn cli_utility_path_containment_does_not_accept_parent_escape_or_sibling_prefix() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("workspace");
        let inside = root.join("subdirectory").join("..").join("audit.jsonl");
        let outside = root.join("..").join("audit.jsonl");
        let sibling = directory.path().join("workspace-other").join("audit.jsonl");
        assert!(path_is_beneath(&inside, &root));
        assert!(!path_is_beneath(&outside, &root));
        assert!(!path_is_beneath(&sibling, &root));
        assert!(!path_is_beneath(&root, &root));
    }

    #[test]
    fn audit_log_inside_scanned_directory_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("workspace");
        std::fs::create_dir(&input).unwrap();
        let audit_log = input.join("audit.jsonl");

        assert!(path_is_beneath(&audit_log, &input));
    }
}

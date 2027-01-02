//! Compact manual CLI parser replacing `clap_derive` and dead-stripping `clap_builder`
//! from the release binary.

use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use kingfisher_core::url::Url;

use crate::{
    alerts::{AlertDetail, AlertFindingFilter, AlertOn},
    cli::{
        commands::{
            access_map::{BlastRadiusOptions, parse_aws_region, parse_scope},
            azure::{AzureRepoSpecifiers, AzureRepoType},
            bitbucket::{BitbucketAuthArgs, BitbucketRepoSpecifiers, BitbucketRepoType},
            blast_radius::BlastRadiusArgs,
            config_command::{ConfigArgs, ConfigInitArgs, ConfigSubcommand},
            diff::{DiffArgs, DiffFormat},
            gitea::{GiteaRepoSpecifiers, GiteaRepoType},
            github::{GitCloneMode, GitHistoryMode, GitHubRepoSpecifiers, GitHubRepoType},
            gitlab::{GitLabRepoSpecifiers, GitLabRepoType},
            huggingface::HuggingFaceRepoSpecifiers,
            inputs::{
                ContentFilteringArgs, InputSpecifierArgs, parse_max_file_size, parse_modified_after,
            },
            output::{OutputArgs, ReportOutputFormat},
            redact::RedactArgs,
            revoke::{AwsRevocationActionArg, RevokeArgs, parse_nonblank_aws_value},
            rules::{
                RuleCacheArgs, RuleCacheDirArgs, RuleCachePruneArgs, RuleSpecifierArgs, RulesArgs,
                RulesCheckArgs, RulesCommand, RulesCompileCacheArgs, RulesListArgs,
                RulesListOutputFormat,
            },
            scan::{
                AzureBlobScanArgs, AzureScanArgs, BitbucketScanArgs, ConfidenceLevel,
                ConfluenceScanArgs, DockerScanArgs, FilesystemScanArgs, GcsScanArgs,
                GitLabScanArgs, GiteaScanArgs, GithubScanArgs, HuggingfaceScanArgs, JiraScanArgs,
                PostmanScanArgs, S3ScanArgs, ScanArgs, ScanCommandArgs, ScanInputCommand,
                SlackScanArgs, TeamsScanArgs, default_scan_jobs,
            },
            validate::ValidateArgs,
            view::{self, ViewArgs},
        },
        global::{Command, CommandLineArgs, GlobalArgs},
        help::{
            canonical_config_subcommand, canonical_rules_subcommand, canonical_scan_subcommand,
            canonical_top_level, render_help, version_string,
        },
        sources::ArgSources,
        value_enum::CliValueEnum,
    },
    confluence::{ConfluenceContentStatus, ConfluenceFetchOptions},
    git_url::GitUrl,
    path_selection::PathSelection,
    rules_database::{DEFAULT_RULE_CACHE_MAX_AGE, DEFAULT_RULE_CACHE_MAX_ENTRIES},
};

const DEFAULT_GITHUB_API_URL: &str = "https://api.github.com/";
const DEFAULT_GITLAB_API_URL: &str = "https://gitlab.com/";
const DEFAULT_GITEA_API_URL: &str = "https://gitea.com/api/v1/";
const DEFAULT_BITBUCKET_API_URL: &str = "https://api.bitbucket.org/2.0/";
const DEFAULT_AZURE_BASE_URL: &str = "https://dev.azure.com/";
const DEFAULT_SLACK_API_URL: &str = "https://slack.com/api/";
const DEFAULT_TEAMS_API_URL: &str = "https://graph.microsoft.com/";
const DEFAULT_POSTMAN_API_URL: &str = "https://api.getpostman.com/";

/// Error categories mirroring `clap::error::ErrorKind` without pulling `clap_builder` into `main`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CliErrorKind {
    DisplayHelp,
    DisplayHelpOnMissingArgumentOrSubcommand,
    DisplayVersion,
    UnknownArgument,
    InvalidSubcommand,
    InvalidValue,
    ValueValidation,
    MissingRequiredArgument,
    ArgumentConflict,
    InvalidUtf8,
}

#[derive(Clone, Debug)]
pub struct CliParseError {
    pub kind: CliErrorKind,
    pub message: String,
}

impl std::fmt::Display for CliParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliParseError {}

impl CliParseError {
    #[inline(never)]
    pub fn new(kind: CliErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }

    pub fn kind(&self) -> CliErrorKind {
        self.kind
    }

    #[inline(never)]
    fn help(path: &[&str], long: bool) -> Self {
        Self::new(CliErrorKind::DisplayHelp, render_help(path, long))
    }

    #[inline(never)]
    fn missing_subcommand(path: &[&str]) -> Self {
        Self::new(CliErrorKind::DisplayHelpOnMissingArgumentOrSubcommand, render_help(path, false))
    }

    #[inline(never)]
    fn version() -> Self {
        Self::new(CliErrorKind::DisplayVersion, version_string())
    }

    #[inline(never)]
    fn unknown(flag: &str) -> Self {
        Self::new(CliErrorKind::UnknownArgument, format!("unexpected argument '{flag}' found"))
    }

    #[inline(never)]
    fn unknown_os(tok: &OsStr) -> Self {
        Self::unknown(&tok.to_string_lossy())
    }

    #[inline(never)]
    fn extra_positional(label: &str) -> Self {
        // The extra value may itself be a credential.
        Self::new(CliErrorKind::UnknownArgument, format!("unexpected extra value for {label}"))
    }

    #[inline(never)]
    fn unknown_subcommand(cmd: &str) -> Self {
        Self::new(CliErrorKind::InvalidSubcommand, format!("unrecognized subcommand '{cmd}'"))
    }

    #[inline(never)]
    fn missing_value(flag: &str) -> Self {
        Self::new(
            CliErrorKind::InvalidValue,
            format!("a value is required for '{flag}' but none was supplied"),
        )
    }

    #[inline(never)]
    fn unexpected_value(flag: &str) -> Self {
        Self::new(
            CliErrorKind::InvalidValue,
            format!("unexpected value supplied for boolean flag '{flag}'"),
        )
    }

    #[inline(never)]
    fn invalid_value_str(flag: &str, value: &str, detail: &str) -> Self {
        Self::new(
            CliErrorKind::InvalidValue,
            format!("invalid value '{value}' for '{flag}': {detail}"),
        )
    }

    #[inline(never)]
    fn value_validation_str(flag: &str, value: &str, detail: &str) -> Self {
        Self::new(
            CliErrorKind::ValueValidation,
            format!("invalid value '{value}' for '{flag}': {detail}"),
        )
    }

    fn value_validation(flag: &str, value: &str, detail: impl std::fmt::Display) -> Self {
        Self::value_validation_str(flag, value, &detail.to_string())
    }

    #[inline(never)]
    fn missing_required(arg: &str) -> Self {
        Self::new(
            CliErrorKind::MissingRequiredArgument,
            format!("the following required arguments were not provided:\n  {arg}"),
        )
    }

    #[inline(never)]
    fn conflict(a: &str, b: &str) -> Self {
        Self::new(
            CliErrorKind::ArgumentConflict,
            format!("the argument '{a}' cannot be used with '{b}'"),
        )
    }

    #[inline(never)]
    fn invalid_utf8(label: &str) -> Self {
        Self::new(CliErrorKind::InvalidUtf8, format!("invalid UTF-8 in {label}"))
    }

    /// Exit process with clap-matching stdout/stderr and exit codes (`0` for help/version, `2` for errors).
    pub fn exit(self) -> ! {
        match self.kind {
            CliErrorKind::DisplayHelp | CliErrorKind::DisplayVersion => {
                print!("{}", self.message);
                std::process::exit(0);
            }
            CliErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                eprint!("{}", self.message);
                std::process::exit(2);
            }
            _ => {
                eprintln!("error: {}\n\nFor more information, try '--help'.", self.message);
                std::process::exit(2);
            }
        }
    }
}

type ParseResult<T> = Result<T, CliParseError>;

struct Cursor {
    args: Vec<OsString>,
    pos: usize,
    after_double_dash: bool,
}

impl Cursor {
    fn new(args: Vec<OsString>) -> Self {
        Self { args, pos: 0, after_double_dash: false }
    }

    fn peek(&self) -> Option<&OsStr> {
        self.args.get(self.pos).map(OsString::as_os_str)
    }

    fn next_os(&mut self) -> Option<OsString> {
        if self.pos < self.args.len() {
            let item = std::mem::take(&mut self.args[self.pos]);
            self.pos += 1;
            Some(item)
        } else {
            None
        }
    }

    fn take_os_value(
        &mut self,
        flag: &str,
        inline: Option<&str>,
        help_path: &[&str],
    ) -> ParseResult<OsString> {
        if let Some(val) = inline {
            return Ok(OsString::from(val));
        }
        let Some(peek) = self.peek() else {
            return Err(CliParseError::missing_value(flag));
        };
        if let Some(s) = peek.to_str() {
            if s == "--help" {
                return Err(CliParseError::help(help_path, true));
            }
            if s == "-h" {
                return Err(CliParseError::help(help_path, false));
            }
            // A missing value must not swallow a following -n or -r and silently
            // enable validation or unredacted output. Keep '-' for stdin/stdout.
            if s.starts_with('-') && s.len() > 1 {
                return Err(CliParseError::missing_value(flag));
            }
        }
        Ok(self.next_os().expect("peeked item exists"))
    }

    fn take_str(
        &mut self,
        flag: &str,
        inline: Option<&str>,
        help_path: &[&str],
    ) -> ParseResult<String> {
        let os = self.take_os_value(flag, inline, help_path)?;
        os.into_string().map_err(|_| {
            CliParseError::new(CliErrorKind::InvalidUtf8, format!("invalid UTF-8 for '{flag}'"))
        })
    }

    fn take_path(
        &mut self,
        flag: &str,
        inline: Option<&str>,
        help_path: &[&str],
    ) -> ParseResult<PathBuf> {
        self.take_os_value(flag, inline, help_path).map(PathBuf::from)
    }
}

#[inline(never)]
fn ensure_no_inline(flag: &str, inline: Option<&str>) -> ParseResult<()> {
    if inline.is_some() { Err(CliParseError::unexpected_value(flag)) } else { Ok(()) }
}

/// Compact context for long-flag parsing so match arms pass one pointer instead of 5-7 args.
struct LongFlag<'a, 'b> {
    cursor: &'a mut Cursor,
    name: &'b str,
    inline: Option<&'b str>,
    sources: &'a mut ArgSources,
    help_path: &'a [&'a str],
}

enum FlagTarget<'a> {
    Bool(&'a mut bool, &'static str),
    PushStr(&'a mut Vec<String>, &'static str),
    OptStr(&'a mut Option<String>, &'static str),
    OptPath(&'a mut Option<PathBuf>, &'static str),
    PushPath(&'a mut Vec<PathBuf>, &'static str),
    Url(&'a mut Url, &'static str),
    OptUrl(&'a mut Option<Url>, &'static str),
    Usize(&'a mut usize, &'static str),
    OptUsize(&'a mut Option<usize>, &'static str),
    U64(&'a mut u64, &'static str),
    OptU64(&'a mut Option<u64>, &'static str),
}

impl LongFlag<'_, '_> {
    #[inline(never)]
    fn ensure_unique(&self, already_set: bool) -> ParseResult<()> {
        if already_set {
            return Err(CliParseError::new(
                CliErrorKind::ArgumentConflict,
                format!("'{}' cannot be used multiple times", self.name),
            ));
        }
        Ok(())
    }

    #[inline(never)]
    fn take_str(&mut self) -> ParseResult<String> {
        self.cursor.take_str(self.name, self.inline, self.help_path)
    }

    #[inline(never)]
    fn take_path(&mut self) -> ParseResult<PathBuf> {
        self.cursor.take_path(self.name, self.inline, self.help_path)
    }

    #[inline(never)]
    fn apply(&mut self, target: FlagTarget<'_>) -> ParseResult<bool> {
        let key = match target {
            FlagTarget::Bool(dst, k) => {
                ensure_no_inline(self.name, self.inline)?;
                *dst = true;
                k
            }
            FlagTarget::PushStr(dst, k) => {
                dst.push(self.take_str()?);
                k
            }
            FlagTarget::OptStr(dst, k) => {
                self.ensure_unique(dst.is_some())?;
                *dst = Some(self.take_str()?);
                k
            }
            FlagTarget::OptPath(dst, k) => {
                *dst = Some(self.take_path()?);
                k
            }
            FlagTarget::PushPath(dst, k) => {
                dst.push(self.take_path()?);
                k
            }
            FlagTarget::Url(dst, k) => {
                *dst = parse_url_val(self.cursor, self.name, self.inline, self.help_path)?.0;
                k
            }
            FlagTarget::OptUrl(dst, k) => {
                *dst = Some(parse_url_val(self.cursor, self.name, self.inline, self.help_path)?.0);
                k
            }
            FlagTarget::Usize(dst, k) => {
                *dst = parse_from_str(self.cursor, self.name, self.inline, self.help_path)?;
                k
            }
            FlagTarget::OptUsize(dst, k) => {
                *dst = Some(parse_from_str(self.cursor, self.name, self.inline, self.help_path)?);
                k
            }
            FlagTarget::U64(dst, k) => {
                *dst = parse_from_str(self.cursor, self.name, self.inline, self.help_path)?;
                k
            }
            FlagTarget::OptU64(dst, k) => {
                *dst = Some(parse_from_str(self.cursor, self.name, self.inline, self.help_path)?);
                k
            }
        };
        if !key.is_empty() {
            self.sources.set_cli(key);
        }
        Ok(true)
    }

    fn parse_enum<T: CliValueEnum>(&mut self) -> ParseResult<T> {
        parse_enum_val(self.cursor, self.name, self.inline, self.help_path)
    }

    fn parse_from<T>(&mut self) -> ParseResult<T>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        parse_from_str(self.cursor, self.name, self.inline, self.help_path)
    }

    fn parse_url(&mut self) -> ParseResult<(Url, String)> {
        parse_url_val(self.cursor, self.name, self.inline, self.help_path)
    }
}

#[inline(never)]
fn set_opt_path(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    help_path: &[&str],
    dst: &mut Option<PathBuf>,
) -> ParseResult<()> {
    *dst = Some(cursor.take_path(flag, inline, help_path)?);
    Ok(())
}

#[inline(never)]
fn reject_positional(tok: OsString) -> ParseResult<()> {
    Err(CliParseError::unknown_os(&tok))
}

#[inline(never)]
fn set_single_positional(slot: &mut Option<String>, tok: OsString, label: &str) -> ParseResult<()> {
    if slot.is_some() {
        return Err(CliParseError::extra_positional(label));
    }
    *slot = Some(tok.into_string().map_err(|_| CliParseError::invalid_utf8(label))?);
    Ok(())
}

#[inline(never)]
fn parse_format_choice(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    help_path: &[&str],
    allowed: &[&str],
    hint: &str,
) -> ParseResult<String> {
    let raw = cursor.take_str(flag, inline, help_path)?;
    if !allowed.contains(&raw.as_str()) {
        return Err(CliParseError::invalid_value_str(flag, &raw, hint));
    }
    Ok(raw)
}

#[inline(never)]
fn parse_bool_set(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    help_path: &[&str],
) -> ParseResult<bool> {
    let raw = cursor.take_str(flag, inline, help_path)?;
    match raw.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(CliParseError::invalid_value_str(flag, &raw, "expected 'true' or 'false'")),
    }
}

#[inline(never)]
fn parse_url_val(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    help_path: &[&str],
) -> ParseResult<(Url, String)> {
    let raw = cursor.take_str(flag, inline, help_path)?;
    let url = Url::parse(&raw).map_err(|e| CliParseError::value_validation(flag, &raw, e))?;
    Ok((url, raw))
}

#[inline(never)]
fn parse_from_str<T>(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    help_path: &[&str],
) -> ParseResult<T>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    let raw = cursor.take_str(flag, inline, help_path)?;
    raw.parse::<T>().map_err(|e| CliParseError::value_validation(flag, &raw, e))
}

#[inline(never)]
fn parse_enum_index(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    help_path: &[&str],
    lookup: fn(&str) -> Option<u8>,
    possible: &'static str,
) -> ParseResult<u8> {
    let raw = cursor.take_str(flag, inline, help_path)?;
    match lookup(&raw) {
        Some(idx) => Ok(idx),
        None => {
            let err = crate::cli::value_enum::invalid_cli_enum_value(&raw, possible);
            Err(CliParseError::invalid_value_str(flag, &raw, &err))
        }
    }
}

#[inline]
fn parse_enum_val<T: CliValueEnum>(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    help_path: &[&str],
) -> ParseResult<T> {
    let idx = parse_enum_index(
        cursor,
        flag,
        inline,
        help_path,
        T::lookup_cli_index,
        T::possible_values(),
    )?;
    Ok(T::from_cli_index(idx))
}

#[inline(never)]
fn parse_range_u64(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    min: u64,
    max: u64,
    help_path: &[&str],
) -> ParseResult<u64> {
    let raw = cursor.take_str(flag, inline, help_path)?;
    let val = raw.parse::<u64>().map_err(|e| CliParseError::value_validation(flag, &raw, e))?;
    if !(min..=max).contains(&val) {
        return Err(CliParseError::value_validation(
            flag,
            &raw,
            format!("{val} is not in {min}..={max}"),
        ));
    }
    Ok(val)
}

fn parse_range_u32(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    min: u32,
    max: u32,
    help_path: &[&str],
) -> ParseResult<u32> {
    parse_range_u64(cursor, flag, inline, u64::from(min), u64::from(max), help_path)
        .map(|v| v as u32)
}

fn parse_nonempty_str(
    cursor: &mut Cursor,
    flag: &str,
    inline: Option<&str>,
    help_path: &[&str],
) -> ParseResult<String> {
    let raw = cursor.take_str(flag, inline, help_path)?;
    if raw.is_empty() {
        return Err(CliParseError::value_validation(flag, &raw, "value must not be empty"));
    }
    Ok(raw)
}

fn default_url(s: &str) -> Url {
    Url::parse(s).expect("built-in default URL must parse")
}

fn default_rule_specifiers() -> RuleSpecifierArgs {
    RuleSpecifierArgs {
        rules_path: Vec::new(),
        rule: vec!["all".to_owned()],
        exclude_rule: Vec::new(),
        load_builtins: true,
    }
}

fn default_input_specifiers() -> InputSpecifierArgs {
    InputSpecifierArgs {
        path_inputs: Vec::new(),
        git_url: Vec::new(),
        git_clone_dir: None,
        keep_clones: false,
        repo_clone_limit: None,
        include_contributors: false,
        github_user: Vec::new(),
        github_include_gists: false,
        github_organization: Vec::new(),
        github_exclude: Vec::new(),
        all_github_organizations: false,
        github_api_url: default_url(DEFAULT_GITHUB_API_URL),
        github_repo_type: GitHubRepoType::Source,
        github_event_user: Vec::new(),
        github_event_lookback_hours: 0,
        gitlab_user: Vec::new(),
        gitlab_include_snippets: false,
        gitlab_group: Vec::new(),
        gitlab_exclude: Vec::new(),
        all_gitlab_groups: false,
        gitlab_api_url: default_url(DEFAULT_GITLAB_API_URL),
        gitlab_repo_type: GitLabRepoType::All,
        gitlab_include_subgroups: false,
        huggingface_user: Vec::new(),
        huggingface_organization: Vec::new(),
        huggingface_model: Vec::new(),
        huggingface_dataset: Vec::new(),
        huggingface_space: Vec::new(),
        huggingface_bucket: Vec::new(),
        huggingface_exclude: Vec::new(),
        gitea_user: Vec::new(),
        gitea_organization: Vec::new(),
        gitea_exclude: Vec::new(),
        all_gitea_organizations: false,
        gitea_api_url: default_url(DEFAULT_GITEA_API_URL),
        gitea_repo_type: GiteaRepoType::Source,
        bitbucket_user: Vec::new(),
        bitbucket_include_snippets: false,
        bitbucket_workspace: Vec::new(),
        bitbucket_project: Vec::new(),
        bitbucket_exclude: Vec::new(),
        all_bitbucket_workspaces: false,
        bitbucket_api_url: default_url(DEFAULT_BITBUCKET_API_URL),
        bitbucket_repo_type: BitbucketRepoType::Source,
        bitbucket_auth: BitbucketAuthArgs::default(),
        azure_organization: Vec::new(),
        azure_project: Vec::new(),
        azure_exclude: Vec::new(),
        all_azure_projects: false,
        azure_base_url: default_url(DEFAULT_AZURE_BASE_URL),
        azure_repo_type: AzureRepoType::Source,
        jira_url: None,
        jql: None,
        jira_include_comments: false,
        jira_include_changelog: false,
        jira_include_attachments: false,
        jira_include_project_properties: false,
        jira_walk_projects: Vec::new(),
        jira_max_issue_number: None,
        confluence_url: None,
        cql: None,
        confluence_options: ConfluenceFetchOptions::default(),
        slack_query: None,
        slack_api_url: default_url(DEFAULT_SLACK_API_URL),
        teams_query: None,
        teams_api_url: default_url(DEFAULT_TEAMS_API_URL),
        postman_workspaces: Vec::new(),
        postman_collections: Vec::new(),
        postman_environments: Vec::new(),
        postman_all: false,
        postman_include_mocks_monitors: false,
        postman_api_url: default_url(DEFAULT_POSTMAN_API_URL),
        max_results: 100,
        s3_bucket: None,
        s3_prefix: None,
        object_cache_dir: None,
        role_arn: None,
        aws_local_profile: None,
        gcs_bucket: None,
        gcs_prefix: None,
        gcs_service_account: None,
        azure_blob: None,
        docker_image: Vec::new(),
        docker_archive: Vec::new(),
        git_clone: GitCloneMode::Bare,
        git_history: GitHistoryMode::Full,
        commit_metadata: true,
        repo_artifacts: false,
        scan_nested_repos: true,
        since_commit: None,
        since_hours: None,
        history_time_range: None,
        staged: false,
        branch: None,
        branch_root: false,
        branch_root_commit: None,
    }
}

fn default_content_filtering() -> ContentFilteringArgs {
    ContentFilteringArgs {
        path_selection: PathSelection::default(),
        max_file_size_mb: 256.0,
        no_limits: false,
        exclude: Vec::new(),
        exclude_vendor: false,
        exclude_tests: false,
        no_extract_archives: false,
        extraction_depth: 2,
        modified_after: None,
        no_binary: false,
    }
}

fn default_scan_args() -> ScanArgs {
    ScanArgs {
        num_jobs: default_scan_jobs(),
        rules: default_rule_specifiers(),
        rule_cache: RuleCacheArgs::default(),
        input_specifier_args: default_input_specifiers(),
        content_filtering_args: default_content_filtering(),
        confidence: ConfidenceLevel::Medium,
        disk_offload: false,
        no_validate: false,
        no_timeouts: false,
        validation_timeout: 10,
        validation_retries: 1,
        validation_rps: None,
        validation_rps_rule: Vec::new(),
        full_validation_response: false,
        max_validation_response_length: 2048,
        access_map: false,
        blast_radius_options: BlastRadiusOptions::default(),
        only_valid: false,
        validation_filter: None,
        include_hidden_findings: false,
        min_entropy: None,
        rule_stats: false,
        no_dedup: false,
        view_report: false,
        redact: false,
        no_base64: false,
        turbo: false,
        git_repo_timeout: 1800,
        audit_log: None,
        output_args: OutputArgs { output: None, format: ReportOutputFormat::Pretty },
        baseline_file: None,
        manage_baseline: false,
        skip_regex: Vec::new(),
        skip_word: Vec::new(),
        skip_aws_account: Vec::new(),
        skip_aws_account_file: None,
        extra_ignore_comments: Vec::new(),
        no_inline_ignore: false,
        no_ignore_if_contains: false,
        no_safe_list: false,
        ignore_expired_certs: false,
        view_report_port: 0,
        view_report_address: String::new(),
        alert_webhook: Vec::new(),
        alert_format: None,
        alert_on: AlertOn::Findings,
        alert_min_confidence: ConfidenceLevel::Medium,
        alert_include_secret: false,
        alert_report_url: None,
        alert_detail: AlertDetail::Auto,
        alert_finding_filter: AlertFindingFilter::All,
        alert_prevent_empty: false,
        alert_dry_run: false,
        config_webhook_overrides: Vec::new(),
    }
}

/// Split a long flag `--name=val` or `--name` into `(name, Option<val>)`.
fn split_long(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (raw, None),
    }
}

/// Handle a single GlobalArgs long flag. Returns `Ok(true)` if recognized.
#[inline(never)]
fn try_parse_global_long(f: &mut LongFlag<'_, '_>, global: &mut GlobalArgs) -> ParseResult<bool> {
    let target = match f.name {
        "--help" => return Err(CliParseError::help(f.help_path, true)),
        "--version" if f.help_path.is_empty() => return Err(CliParseError::version()),
        "--verbose" | "--debug" => {
            ensure_no_inline(f.name, f.inline)?;
            global.verbose = global.verbose.saturating_add(1);
            f.sources.set_cli("verbose");
            return Ok(true);
        }
        "--tls-mode" => {
            f.ensure_unique(f.sources.is_cli("tls_mode"))?;
            global.tls_mode = f.parse_enum()?;
            f.sources.set_cli("tls_mode");
            return Ok(true);
        }
        "--quiet" => FlagTarget::Bool(&mut global.quiet, "quiet"),
        "--allow-internal-ips" => {
            FlagTarget::Bool(&mut global.allow_internal_ips, "allow_internal_ips")
        }
        "--enable-rule-internal-ips" => {
            FlagTarget::Bool(&mut global.enable_rule_internal_ips, "enable_rule_internal_ips")
        }
        "--enable-internal-ips-for" => {
            FlagTarget::PushStr(&mut global.enable_internal_ips_for, "enable_internal_ips_for")
        }
        "--fallbacks" => FlagTarget::Bool(&mut global.http_fallbacks, "http_fallbacks"),
        "--ignore-certs" => FlagTarget::Bool(&mut global.ignore_certs, "ignore_certs"),
        "--self-update" | "--update" => FlagTarget::Bool(&mut global.self_update, "self_update"),
        "--no-update-check" => FlagTarget::Bool(&mut global.no_update_check, "no_update_check"),
        "--user-agent-suffix" => {
            FlagTarget::OptStr(&mut global.user_agent_suffix, "user_agent_suffix")
        }
        "--endpoint" => FlagTarget::PushStr(&mut global.endpoint, "endpoint"),
        "--endpoint-config" => FlagTarget::OptPath(&mut global.endpoint_config, "endpoint_config"),
        "--config" => FlagTarget::OptPath(&mut global.config, "config"),
        _ => return Ok(false),
    };
    f.apply(target)
}

/// Handle a single GlobalArgs short flag character. Returns `Ok(true)` if recognized.
fn try_parse_global_short(
    ch: char,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
    help_path: &[&str],
) -> ParseResult<bool> {
    match ch {
        'h' => return Err(CliParseError::help(help_path, false)),
        'V' if help_path.is_empty() => return Err(CliParseError::version()),
        'v' => {
            global.verbose = global.verbose.saturating_add(1);
            sources.set_cli("verbose");
        }
        'q' => {
            global.quiet = true;
            sources.set_cli("quiet");
        }
        _ => return Ok(false),
    }
    Ok(true)
}

type ShortFlagHandler<'a> = &'a mut dyn FnMut(
    char,
    Option<&str>,
    &mut Cursor,
    &mut ArgSources,
) -> ParseResult<Option<bool>>;

/// Dispatch a short-flag cluster (e.g. `-vvq`, `-j4`, `-fjson`, `-o`, `out.json`).
#[inline(never)]
fn parse_short_cluster(
    raw: &str,
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
    help_path: &[&str],
    handle_local: ShortFlagHandler<'_>,
) -> ParseResult<()> {
    let rest = &raw[1..];
    for (idx, ch) in rest.char_indices() {
        let tail = &rest[idx + ch.len_utf8()..];
        let inline = (!tail.is_empty()).then(|| tail.strip_prefix('=').unwrap_or(tail));
        if let Some(consumed_rest) = handle_local(ch, inline, cursor, sources)? {
            if consumed_rest {
                break;
            }
            continue;
        }
        if try_parse_global_short(ch, global, sources, help_path)? {
            continue;
        }
        return Err(CliParseError::unknown(&format!("-{ch}")));
    }
    Ok(())
}

#[inline(never)]
fn parse_short_cluster_global(
    raw: &str,
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
    help_path: &[&str],
) -> ParseResult<()> {
    parse_short_cluster(raw, cursor, global, sources, help_path, &mut |_, _, _, _| Ok(None))
}

enum ArgEvent<'a, 'b, 'c> {
    Long(&'a mut LongFlag<'b, 'c>),
    Short(char, Option<&'a str>, &'a mut Cursor, &'a mut ArgSources),
    Positional(&'a mut Option<OsString>),
}

enum ArgHandled {
    Unhandled,
    Handled,
    ConsumedShortRest,
}

impl ArgHandled {
    fn from_bool(matched: bool) -> Self {
        if matched { Self::Handled } else { Self::Unhandled }
    }

    fn from_short(res: Option<bool>) -> Self {
        match res {
            None => Self::Unhandled,
            Some(false) => Self::Handled,
            Some(true) => Self::ConsumedShortRest,
        }
    }
}

/// Shared argument-loop driver for subcommands without provider dispatch.
#[inline(never)]
fn drive_arg_loop(
    help_path: &[&str],
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
    on_event: &mut dyn FnMut(ArgEvent<'_, '_, '_>) -> ParseResult<ArgHandled>,
) -> ParseResult<()> {
    while let Some(tok) = cursor.next_os() {
        if !cursor.after_double_dash
            && let Some(s) = tok.to_str()
        {
            if s == "--" {
                cursor.after_double_dash = true;
                continue;
            }
            if s.starts_with("--") {
                let (name, inline) = split_long(s);
                let mut f = LongFlag { cursor, name, inline, sources, help_path };
                let handled = matches!(
                    on_event(ArgEvent::Long(&mut f))?,
                    ArgHandled::Handled | ArgHandled::ConsumedShortRest
                );
                if handled || try_parse_global_long(&mut f, global)? {
                    continue;
                }
                return Err(CliParseError::unknown(name));
            }
            if s.starts_with('-') && s.len() > 1 {
                parse_short_cluster(
                    s,
                    cursor,
                    global,
                    sources,
                    help_path,
                    &mut |ch, inline, cursor, sources| match on_event(ArgEvent::Short(
                        ch, inline, cursor, sources,
                    ))? {
                        ArgHandled::Unhandled => Ok(None),
                        ArgHandled::Handled => Ok(Some(false)),
                        ArgHandled::ConsumedShortRest => Ok(Some(true)),
                    },
                )?;
                continue;
            }
        }
        let mut slot = Some(tok);
        if matches!(on_event(ArgEvent::Positional(&mut slot))?, ArgHandled::Unhandled)
            && let Some(tok) = slot
        {
            return Err(CliParseError::unknown_os(&tok));
        }
    }
    Ok(())
}

/// Parse shared `RuleSpecifierArgs` long flags.
#[inline(never)]
fn try_parse_rule_spec_long(
    f: &mut LongFlag<'_, '_>,
    rules: &mut RuleSpecifierArgs,
    rule_overridden: &mut bool,
) -> ParseResult<bool> {
    match f.name {
        "--rules-path" | "--rules" => {
            f.apply(FlagTarget::PushPath(&mut rules.rules_path, "rules_path"))
        }
        "--rule" => {
            let val = f.take_str()?;
            if !*rule_overridden {
                rules.rule.clear();
                *rule_overridden = true;
            }
            rules.rule.push(val);
            f.sources.set_cli("rule");
            Ok(true)
        }
        "--exclude-rule" => f.apply(FlagTarget::PushStr(&mut rules.exclude_rule, "exclude_rule")),
        "--load-builtins" => {
            rules.load_builtins = parse_bool_set(f.cursor, f.name, f.inline, f.help_path)?;
            f.sources.set_cli("load_builtins");
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[inline(never)]
fn try_parse_rule_cache_long(
    f: &mut LongFlag<'_, '_>,
    cache: &mut RuleCacheArgs,
) -> ParseResult<bool> {
    let target = match f.name {
        "--rule-cache" => FlagTarget::Bool(&mut cache.rule_cache, "rule_cache"),
        "--no-rule-cache" => FlagTarget::Bool(&mut cache.no_rule_cache, "no_rule_cache"),
        "--rule-cache-dir" => FlagTarget::OptPath(&mut cache.rule_cache_dir, "rule_cache_dir"),
        "--prune-rule-cache" => FlagTarget::Bool(&mut cache.prune_rule_cache, "prune_rule_cache"),
        "--rule-cache-max-entries" => {
            FlagTarget::Usize(&mut cache.rule_cache_max_entries, "rule_cache_max_entries")
        }
        "--rule-cache-max-age" => {
            let raw = f.take_str()?;
            cache.rule_cache_max_age = crate::formatting::parse_duration(&raw)
                .map_err(|e| CliParseError::value_validation(f.name, &raw, e))?;
            f.sources.set_cli("rule_cache_max_age");
            return Ok(true);
        }
        _ => return Ok(false),
    };
    f.apply(target)
}

#[inline(never)]
fn try_parse_blast_radius_opts_long(
    f: &mut LongFlag<'_, '_>,
    opts: &mut BlastRadiusOptions,
) -> ParseResult<bool> {
    match f.name {
        "--aws-region" => {
            let raw = f.take_str()?;
            let parsed = parse_aws_region(&raw)
                .map_err(|e| CliParseError::value_validation(f.name, &raw, e))?;
            opts.aws_regions.push(parsed);
        }
        "--gcp-project" => {
            let raw = f.take_str()?;
            let parsed =
                parse_scope(&raw).map_err(|e| CliParseError::value_validation(f.name, &raw, e))?;
            opts.gcp_projects.push(parsed);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn try_parse_output_long<F: CliValueEnum + Send + Sync + 'static>(
    f: &mut LongFlag<'_, '_>,
    output: &mut OutputArgs<F>,
) -> ParseResult<bool> {
    match f.name {
        "--output" => f.apply(FlagTarget::OptPath(&mut output.output, "output")),
        "--format" => {
            output.format = f.parse_enum()?;
            f.sources.set_cli("format");
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn try_parse_output_short<F: CliValueEnum + Send + Sync + 'static>(
    ch: char,
    inline: Option<&str>,
    cursor: &mut Cursor,
    output: &mut OutputArgs<F>,
    sources: &mut ArgSources,
    help_path: &[&str],
) -> ParseResult<Option<bool>> {
    match ch {
        'o' => {
            output.output = Some(cursor.take_path("-o", inline, help_path)?);
            sources.set_cli("output");
            Ok(Some(true))
        }
        'f' => {
            output.format = parse_enum_val(cursor, "-f", inline, help_path)?;
            sources.set_cli("format");
            Ok(Some(true))
        }
        _ => Ok(None),
    }
}

fn apply_scan_env_vars(scan: &mut ScanArgs, sources: &mut ArgSources) {
    if !sources.is_cli("rule_cache_dir")
        && let Some(val) = std::env::var_os("KF_RULE_CACHE_DIR")
    {
        scan.rule_cache.rule_cache_dir = Some(PathBuf::from(val));
        sources.set_env("rule_cache_dir");
    }
    if !sources.is_cli("alert_report_url")
        && let Ok(val) = std::env::var("KINGFISHER_ALERT_REPORT_URL")
    {
        scan.alert_report_url = Some(val);
        sources.set_env("alert_report_url");
    }
}

/// Parse any `ScanArgs` long flag (including `RuleSpecifierArgs`, `RuleCacheArgs`,
/// `InputSpecifierArgs`, `ContentFilteringArgs`, `PathSelection`, `BlastRadiusOptions`,
/// and `OutputArgs<ReportOutputFormat>`).
#[inline(never)]
fn try_parse_scan_long(
    f: &mut LongFlag<'_, '_>,
    scan: &mut ScanArgs,
    rule_overridden: &mut bool,
    allow_legacy_inputs: bool,
) -> ParseResult<bool> {
    if try_parse_rule_spec_long(f, &mut scan.rules, rule_overridden)?
        || try_parse_rule_cache_long(f, &mut scan.rule_cache)?
        || try_parse_blast_radius_opts_long(f, &mut scan.blast_radius_options)?
        || try_parse_output_long(f, &mut scan.output_args)?
    {
        return Ok(true);
    }

    let inp = &mut scan.input_specifier_args;
    let cf = &mut scan.content_filtering_args;

    let target = match f.name {
        // ScanArgs core options
        "--jobs" => FlagTarget::Usize(&mut scan.num_jobs, "num_jobs"),
        "--confidence" => {
            scan.confidence = f.parse_enum()?;
            f.sources.set_cli("confidence");
            return Ok(true);
        }
        "--disk-offload" => FlagTarget::Bool(&mut scan.disk_offload, "disk_offload"),
        "--no-validate" => FlagTarget::Bool(&mut scan.no_validate, "no_validate"),
        "--no-timeouts" => FlagTarget::Bool(&mut scan.no_timeouts, "no_timeouts"),
        "--validation-timeout" => {
            FlagTarget::U64(&mut scan.validation_timeout, "validation_timeout")
        }
        "--validation-retries" => {
            scan.validation_retries =
                parse_range_u32(f.cursor, f.name, f.inline, 0, 5, f.help_path)?;
            f.sources.set_cli("validation_retries");
            return Ok(true);
        }
        "--validation-rps" => {
            scan.validation_rps = Some(f.parse_from()?);
            f.sources.set_cli("validation_rps");
            return Ok(true);
        }
        "--validation-rps-rule" => {
            FlagTarget::PushStr(&mut scan.validation_rps_rule, "validation_rps_rule")
        }
        "--full-validation-response" => {
            FlagTarget::Bool(&mut scan.full_validation_response, "full_validation_response")
        }
        "--max-validation-response-length" => FlagTarget::Usize(
            &mut scan.max_validation_response_length,
            "max_validation_response_length",
        ),
        "--blast-radius" | "--access-map" => FlagTarget::Bool(&mut scan.access_map, "access_map"),
        "--only-valid" => FlagTarget::Bool(&mut scan.only_valid, "only_valid"),
        "--validation-filter" => {
            scan.validation_filter = Some(f.parse_enum()?);
            f.sources.set_cli("validation_filter");
            return Ok(true);
        }
        "--include-hidden-findings" => {
            FlagTarget::Bool(&mut scan.include_hidden_findings, "include_hidden_findings")
        }
        "--min-entropy" => {
            scan.min_entropy = Some(f.parse_from()?);
            f.sources.set_cli("min_entropy");
            return Ok(true);
        }
        "--rule-stats" => FlagTarget::Bool(&mut scan.rule_stats, "rule_stats"),
        "--no-dedup" => FlagTarget::Bool(&mut scan.no_dedup, "no_dedup"),
        "--redact" => FlagTarget::Bool(&mut scan.redact, "redact"),
        "--no-base64" => FlagTarget::Bool(&mut scan.no_base64, "no_base64"),
        "--turbo" => FlagTarget::Bool(&mut scan.turbo, "turbo"),
        "--git-repo-timeout" => FlagTarget::U64(&mut scan.git_repo_timeout, "git_repo_timeout"),
        "--audit-log" => FlagTarget::OptPath(&mut scan.audit_log, "audit_log"),
        "--baseline-file" => FlagTarget::OptPath(&mut scan.baseline_file, "baseline_file"),
        "--manage-baseline" => FlagTarget::Bool(&mut scan.manage_baseline, "manage_baseline"),
        "--skip-regex" => FlagTarget::PushStr(&mut scan.skip_regex, "skip_regex"),
        "--skip-word" => FlagTarget::PushStr(&mut scan.skip_word, "skip_word"),
        "--skip-aws-account" => {
            let raw = f.take_str()?;
            for part in raw.split(',') {
                scan.skip_aws_account.push(part.to_owned());
            }
            f.sources.set_cli("skip_aws_account");
            return Ok(true);
        }
        "--skip-aws-account-file" => {
            FlagTarget::OptPath(&mut scan.skip_aws_account_file, "skip_aws_account_file")
        }
        "--ignore-comment" => {
            FlagTarget::PushStr(&mut scan.extra_ignore_comments, "extra_ignore_comments")
        }
        "--no-ignore" => FlagTarget::Bool(&mut scan.no_inline_ignore, "no_inline_ignore"),
        "--no-ignore-if-contains" => {
            FlagTarget::Bool(&mut scan.no_ignore_if_contains, "no_ignore_if_contains")
        }
        "--no-safe-list" => FlagTarget::Bool(&mut scan.no_safe_list, "no_safe_list"),
        "--ignore-expired-certs" => {
            FlagTarget::Bool(&mut scan.ignore_expired_certs, "ignore_expired_certs")
        }
        // Alert options
        "--alert-webhook" => FlagTarget::PushStr(&mut scan.alert_webhook, "alert_webhook"),
        "--alert-format" => {
            scan.alert_format = Some(f.parse_enum()?);
            f.sources.set_cli("alert_format");
            return Ok(true);
        }
        "--alert-on" => {
            scan.alert_on = f.parse_enum()?;
            f.sources.set_cli("alert_on");
            return Ok(true);
        }
        "--alert-min-confidence" => {
            scan.alert_min_confidence = f.parse_enum()?;
            f.sources.set_cli("alert_min_confidence");
            return Ok(true);
        }
        "--alert-include-secret" => {
            FlagTarget::Bool(&mut scan.alert_include_secret, "alert_include_secret")
        }
        "--alert-report-url" => FlagTarget::OptStr(&mut scan.alert_report_url, "alert_report_url"),
        "--alert-detail" => {
            scan.alert_detail = f.parse_enum()?;
            f.sources.set_cli("alert_detail");
            return Ok(true);
        }
        "--alert-finding-filter" => {
            scan.alert_finding_filter = f.parse_enum()?;
            f.sources.set_cli("alert_finding_filter");
            return Ok(true);
        }
        "--alert-prevent-empty" => {
            FlagTarget::Bool(&mut scan.alert_prevent_empty, "alert_prevent_empty")
        }
        "--alert-dry-run" => FlagTarget::Bool(&mut scan.alert_dry_run, "alert_dry_run"),
        // ContentFilteringArgs + PathSelection (all global = true)
        "--path-prefix" => {
            cf.path_selection.include_prefixes.push(parse_nonempty_str(
                f.cursor,
                f.name,
                f.inline,
                f.help_path,
            )?);
            f.sources.set_cli("include_prefixes");
            return Ok(true);
        }
        "--skip-path-prefix" => {
            cf.path_selection.exclude_prefixes.push(parse_nonempty_str(
                f.cursor,
                f.name,
                f.inline,
                f.help_path,
            )?);
            f.sources.set_cli("exclude_prefixes");
            return Ok(true);
        }
        "--file-extension" => {
            FlagTarget::PushStr(&mut cf.path_selection.include_extensions, "include_extensions")
        }
        "--skip-file-extension" => {
            FlagTarget::PushStr(&mut cf.path_selection.exclude_extensions, "exclude_extensions")
        }
        "--max-file-size" | "--max-filesize" => {
            let raw = f.take_str()?;
            cf.max_file_size_mb = parse_max_file_size(&raw)
                .map_err(|e| CliParseError::value_validation(f.name, &raw, e))?;
            f.sources.set_cli("max_file_size_mb");
            return Ok(true);
        }
        "--no-limits" => FlagTarget::Bool(&mut cf.no_limits, "no_limits"),
        "--exclude" => FlagTarget::PushStr(&mut cf.exclude, "exclude"),
        "--exclude-vendor" => FlagTarget::Bool(&mut cf.exclude_vendor, "exclude_vendor"),
        "--exclude-tests" => FlagTarget::Bool(&mut cf.exclude_tests, "exclude_tests"),
        "--no-extract-archives" => {
            FlagTarget::Bool(&mut cf.no_extract_archives, "no_extract_archives")
        }
        "--extraction-depth" => FlagTarget::Usize(&mut cf.extraction_depth, "extraction_depth"),
        "--modified-after" => {
            let raw = f.take_str()?;
            cf.modified_after = Some(
                parse_modified_after(&raw)
                    .map_err(|e| CliParseError::value_validation(f.name, &raw, e))?,
            );
            f.sources.set_cli("modified_after");
            return Ok(true);
        }
        "--no-binary" => FlagTarget::Bool(&mut cf.no_binary, "no_binary"),
        // Git & common InputSpecifierArgs (accepted on `scan` and `config init`, NOT when overridden by a provider subcommand)
        "--git-url" if allow_legacy_inputs => {
            inp.git_url.push(f.parse_from::<GitUrl>()?);
            f.sources.set_cli("git_url");
            return Ok(true);
        }
        "--git-clone-dir" if allow_legacy_inputs => {
            FlagTarget::OptPath(&mut inp.git_clone_dir, "git_clone_dir")
        }
        "--keep-clones" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.keep_clones, "keep_clones")
        }
        "--repo-clone-limit" if allow_legacy_inputs => {
            FlagTarget::OptUsize(&mut inp.repo_clone_limit, "repo_clone_limit")
        }
        "--include-contributors" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.include_contributors, "include_contributors")
        }
        "--git-clone" | "--git-clone-mode" if allow_legacy_inputs => {
            inp.git_clone = f.parse_enum()?;
            f.sources.set_cli("git_clone");
            return Ok(true);
        }
        "--git-history" if allow_legacy_inputs => {
            inp.git_history = f.parse_enum()?;
            f.sources.set_cli("git_history");
            return Ok(true);
        }
        "--commit-metadata" if allow_legacy_inputs => {
            inp.commit_metadata = parse_bool_set(f.cursor, f.name, f.inline, f.help_path)?;
            f.sources.set_cli("commit_metadata");
            return Ok(true);
        }
        "--repo-artifacts" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.repo_artifacts, "repo_artifacts")
        }
        "--scan-nested-repos" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.scan_nested_repos, "scan_nested_repos")
        }
        "--since-commit" if allow_legacy_inputs => {
            FlagTarget::OptStr(&mut inp.since_commit, "since_commit")
        }
        "--since-hours" if allow_legacy_inputs => {
            inp.since_hours =
                Some(parse_range_u32(f.cursor, f.name, f.inline, 1, u32::MAX, f.help_path)?);
            f.sources.set_cli("since_hours");
            return Ok(true);
        }
        "--staged" if allow_legacy_inputs => FlagTarget::Bool(&mut inp.staged, "staged"),
        "--branch" | "--ref" if allow_legacy_inputs => {
            FlagTarget::OptStr(&mut inp.branch, "branch")
        }
        "--branch-root" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.branch_root, "branch_root")
        }
        "--branch-root-commit" if allow_legacy_inputs => {
            FlagTarget::OptStr(&mut inp.branch_root_commit, "branch_root_commit")
        }
        // Hidden legacy provider flags on `scan` (and `config init`)
        "--github-user" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.github_user, "github_user")
        }
        "--github-organization" | "--github-org" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.github_organization, "github_organization")
        }
        "--github-exclude" | "--github-exclude-repo" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.github_exclude, "github_exclude")
        }
        "--all-github-organizations" | "--all-github-orgs" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.all_github_organizations, "all_github_organizations")
        }
        "--github-api-url" | "--api-url" if allow_legacy_inputs => {
            let (url, raw) = f.parse_url()?;
            inp.github_api_url = url;
            f.sources.set_cli_raw("github_api_url", raw);
            return Ok(true);
        }
        "--github-repo-type" if allow_legacy_inputs => {
            inp.github_repo_type = f.parse_enum()?;
            f.sources.set_cli("github_repo_type");
            return Ok(true);
        }
        "--gitlab-user" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.gitlab_user, "gitlab_user")
        }
        "--gitlab-group" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.gitlab_group, "gitlab_group")
        }
        "--gitlab-exclude" | "--gitlab-exclude-project" | "--gitlab-exclude-repo"
            if allow_legacy_inputs =>
        {
            FlagTarget::PushStr(&mut inp.gitlab_exclude, "gitlab_exclude")
        }
        "--all-gitlab-groups" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.all_gitlab_groups, "all_gitlab_groups")
        }
        "--gitlab-api-url" if allow_legacy_inputs => {
            let (url, raw) = f.parse_url()?;
            inp.gitlab_api_url = url;
            f.sources.set_cli_raw("gitlab_api_url", raw);
            return Ok(true);
        }
        "--gitlab-repo-type" if allow_legacy_inputs => {
            inp.gitlab_repo_type = f.parse_enum()?;
            f.sources.set_cli("gitlab_repo_type");
            return Ok(true);
        }
        "--gitlab-include-subgroups" | "--include-subgroups" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.gitlab_include_subgroups, "gitlab_include_subgroups")
        }
        "--huggingface-user" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.huggingface_user, "huggingface_user")
        }
        "--huggingface-organization" | "--huggingface-org" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.huggingface_organization, "huggingface_organization")
        }
        "--huggingface-model" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.huggingface_model, "huggingface_model")
        }
        "--huggingface-dataset" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.huggingface_dataset, "huggingface_dataset")
        }
        "--huggingface-space" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.huggingface_space, "huggingface_space")
        }
        "--huggingface-bucket" | "--hf-bucket" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.huggingface_bucket, "huggingface_bucket")
        }
        "--huggingface-exclude" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.huggingface_exclude, "huggingface_exclude")
        }
        "--gitea-user" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.gitea_user, "gitea_user")
        }
        "--gitea-organization" | "--gitea-org" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.gitea_organization, "gitea_organization")
        }
        "--gitea-exclude" | "--gitea-exclude-repo" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.gitea_exclude, "gitea_exclude")
        }
        "--all-gitea-organizations" | "--all-gitea-orgs" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.all_gitea_organizations, "all_gitea_organizations")
        }
        "--gitea-api-url" if allow_legacy_inputs => {
            FlagTarget::Url(&mut inp.gitea_api_url, "gitea_api_url")
        }
        "--gitea-repo-type" if allow_legacy_inputs => {
            inp.gitea_repo_type = f.parse_enum()?;
            f.sources.set_cli("gitea_repo_type");
            return Ok(true);
        }
        "--bitbucket-user" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.bitbucket_user, "bitbucket_user")
        }
        "--bitbucket-workspace" | "--bitbucket-team" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.bitbucket_workspace, "bitbucket_workspace")
        }
        "--bitbucket-project" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.bitbucket_project, "bitbucket_project")
        }
        "--bitbucket-exclude" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.bitbucket_exclude, "bitbucket_exclude")
        }
        "--all-bitbucket-workspaces" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.all_bitbucket_workspaces, "all_bitbucket_workspaces")
        }
        "--bitbucket-api-url" if allow_legacy_inputs => {
            FlagTarget::Url(&mut inp.bitbucket_api_url, "bitbucket_api_url")
        }
        "--bitbucket-repo-type" if allow_legacy_inputs => {
            inp.bitbucket_repo_type = f.parse_enum()?;
            f.sources.set_cli("bitbucket_repo_type");
            return Ok(true);
        }
        "--azure-organization" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.azure_organization, "azure_organization")
        }
        "--azure-project" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.azure_project, "azure_project")
        }
        "--azure-exclude" | "--azure-exclude-repo" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.azure_exclude, "azure_exclude")
        }
        "--all-azure-projects" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.all_azure_projects, "all_azure_projects")
        }
        "--azure-base-url" if allow_legacy_inputs => {
            FlagTarget::Url(&mut inp.azure_base_url, "azure_base_url")
        }
        "--azure-repo-type" if allow_legacy_inputs => {
            inp.azure_repo_type = f.parse_enum()?;
            f.sources.set_cli("azure_repo_type");
            return Ok(true);
        }
        "--jira-url" if allow_legacy_inputs => FlagTarget::OptUrl(&mut inp.jira_url, "jira_url"),
        "--jql" if allow_legacy_inputs => FlagTarget::OptStr(&mut inp.jql, "jql"),
        "--jira-include-comments" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.jira_include_comments, "jira_include_comments")
        }
        "--jira-include-changelog" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.jira_include_changelog, "jira_include_changelog")
        }
        "--jira-include-attachments" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.jira_include_attachments, "jira_include_attachments")
        }
        "--jira-include-project-properties" if allow_legacy_inputs => FlagTarget::Bool(
            &mut inp.jira_include_project_properties,
            "jira_include_project_properties",
        ),
        "--jira-walk-project" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.jira_walk_projects, "jira_walk_projects")
        }
        "--jira-max-issue-number" if allow_legacy_inputs => {
            FlagTarget::OptU64(&mut inp.jira_max_issue_number, "jira_max_issue_number")
        }
        "--confluence-url" if allow_legacy_inputs => {
            FlagTarget::OptUrl(&mut inp.confluence_url, "confluence_url")
        }
        "--cql" if allow_legacy_inputs => FlagTarget::OptStr(&mut inp.cql, "cql"),
        "--slack-query" if allow_legacy_inputs => {
            FlagTarget::OptStr(&mut inp.slack_query, "slack_query")
        }
        "--slack-api-url" if allow_legacy_inputs => {
            FlagTarget::Url(&mut inp.slack_api_url, "slack_api_url")
        }
        "--teams-query" if allow_legacy_inputs => {
            FlagTarget::OptStr(&mut inp.teams_query, "teams_query")
        }
        "--teams-api-url" if allow_legacy_inputs => {
            FlagTarget::Url(&mut inp.teams_api_url, "teams_api_url")
        }
        "--postman-workspace" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.postman_workspaces, "postman_workspaces")
        }
        "--postman-collection" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.postman_collections, "postman_collections")
        }
        "--postman-environment" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.postman_environments, "postman_environments")
        }
        "--postman-all" if allow_legacy_inputs => {
            FlagTarget::Bool(&mut inp.postman_all, "postman_all")
        }
        "--postman-include-mocks-monitors" if allow_legacy_inputs => FlagTarget::Bool(
            &mut inp.postman_include_mocks_monitors,
            "postman_include_mocks_monitors",
        ),
        "--postman-api-url" if allow_legacy_inputs => {
            FlagTarget::Url(&mut inp.postman_api_url, "postman_api_url")
        }
        "--max-results" if allow_legacy_inputs => {
            FlagTarget::Usize(&mut inp.max_results, "max_results")
        }
        "--s3-bucket" if allow_legacy_inputs => FlagTarget::OptStr(&mut inp.s3_bucket, "s3_bucket"),
        "--s3-prefix" if allow_legacy_inputs => FlagTarget::OptStr(&mut inp.s3_prefix, "s3_prefix"),
        "--role-arn" if allow_legacy_inputs => FlagTarget::OptStr(&mut inp.role_arn, "role_arn"),
        "--aws-local-profile" if allow_legacy_inputs => {
            FlagTarget::OptStr(&mut inp.aws_local_profile, "aws_local_profile")
        }
        "--gcs-bucket" if allow_legacy_inputs => {
            FlagTarget::OptStr(&mut inp.gcs_bucket, "gcs_bucket")
        }
        "--gcs-prefix" if allow_legacy_inputs => {
            FlagTarget::OptStr(&mut inp.gcs_prefix, "gcs_prefix")
        }
        "--gcs-service-account" if allow_legacy_inputs => {
            FlagTarget::OptPath(&mut inp.gcs_service_account, "gcs_service_account")
        }
        "--docker-image" if allow_legacy_inputs => {
            FlagTarget::PushStr(&mut inp.docker_image, "docker_image")
        }
        _ => return Ok(false),
    };
    f.apply(target)
}

fn try_parse_scan_short(
    ch: char,
    inline: Option<&str>,
    cursor: &mut Cursor,
    scan: &mut ScanArgs,
    sources: &mut ArgSources,
    help_path: &[&str],
) -> ParseResult<Option<bool>> {
    if let Some(consumed) =
        try_parse_output_short(ch, inline, cursor, &mut scan.output_args, sources, help_path)?
    {
        return Ok(Some(consumed));
    }
    match ch {
        'j' => {
            scan.num_jobs = parse_from_str(cursor, "-j", inline, help_path)?;
            sources.set_cli("num_jobs");
            Ok(Some(true))
        }
        'c' => {
            scan.confidence = parse_enum_val(cursor, "-c", inline, help_path)?;
            sources.set_cli("confidence");
            Ok(Some(true))
        }
        'n' => {
            scan.no_validate = true;
            sources.set_cli("no_validate");
            Ok(Some(false))
        }
        'e' => {
            scan.min_entropy = Some(parse_from_str(cursor, "-e", inline, help_path)?);
            sources.set_cli("min_entropy");
            Ok(Some(true))
        }
        'r' => {
            scan.redact = true;
            sources.set_cli("redact");
            Ok(Some(false))
        }
        _ => Ok(None),
    }
}

fn validate_scan_args(scan: &ScanArgs, sources: &ArgSources) -> ParseResult<()> {
    if scan.only_valid && scan.validation_filter.is_some() {
        return Err(CliParseError::conflict("--only-valid", "--validation-filter"));
    }
    if scan.rule_cache.rule_cache && scan.rule_cache.no_rule_cache {
        return Err(CliParseError::conflict("--rule-cache", "--no-rule-cache"));
    }
    let inp = &scan.input_specifier_args;
    if inp.since_hours.is_some() {
        if inp.since_commit.is_some() {
            return Err(CliParseError::conflict("--since-hours", "--since-commit"));
        }
        if inp.staged {
            return Err(CliParseError::conflict("--since-hours", "--staged"));
        }
        if inp.branch_root {
            return Err(CliParseError::conflict("--since-hours", "--branch-root"));
        }
        if inp.branch_root_commit.is_some() {
            return Err(CliParseError::conflict("--since-hours", "--branch-root-commit"));
        }
    }
    if inp.staged {
        if inp.branch_root {
            return Err(CliParseError::conflict("--staged", "--branch-root"));
        }
        if inp.branch_root_commit.is_some() {
            return Err(CliParseError::conflict("--staged", "--branch-root-commit"));
        }
    }
    if inp.branch_root {
        if inp.branch.is_none() {
            return Err(CliParseError::missing_required("--branch <GIT-REF>"));
        }
        if inp.since_commit.is_some() {
            return Err(CliParseError::conflict("--branch-root", "--since-commit"));
        }
    }
    if inp.branch_root_commit.is_some() && inp.since_commit.is_some() {
        return Err(CliParseError::conflict("--branch-root-commit", "--since-commit"));
    }
    // Legacy provider flag requirements & conflicts
    if inp.all_github_organizations && !sources.is_cli("github_api_url") {
        return Err(CliParseError::missing_required("--github-api-url <GITHUB_API_URL>"));
    }
    if inp.all_gitlab_groups && !sources.is_cli("gitlab_api_url") {
        return Err(CliParseError::missing_required("--gitlab-api-url <GITLAB_API_URL>"));
    }
    if inp.all_bitbucket_workspaces && !sources.is_cli("bitbucket_api_url") {
        return Err(CliParseError::missing_required("--bitbucket-api-url <BITBUCKET_API_URL>"));
    }
    if inp.jira_url.is_some() && inp.jql.is_none() && inp.jira_walk_projects.is_empty() {
        return Err(CliParseError::missing_required("--jql <JQL>|--jira-walk-project <PROJECT>"));
    }
    if (inp.jql.is_some()
        || inp.jira_include_comments
        || inp.jira_include_changelog
        || inp.jira_include_attachments
        || inp.jira_include_project_properties
        || !inp.jira_walk_projects.is_empty())
        && inp.jira_url.is_none()
    {
        return Err(CliParseError::missing_required("--jira-url <JIRA_URL>"));
    }
    if inp.jira_max_issue_number.is_some() && inp.jira_walk_projects.is_empty() {
        return Err(CliParseError::missing_required("--jira-walk-project <PROJECT>"));
    }
    if inp.confluence_url.is_some() && inp.cql.is_none() {
        return Err(CliParseError::missing_required("--cql <CQL>"));
    }
    if inp.cql.is_some() && inp.confluence_url.is_none() {
        return Err(CliParseError::missing_required("--confluence-url <CONFLUENCE_URL>"));
    }
    if inp.postman_all {
        if !inp.postman_workspaces.is_empty() {
            return Err(CliParseError::conflict("--postman-all", "--postman-workspace"));
        }
        if !inp.postman_collections.is_empty() {
            return Err(CliParseError::conflict("--postman-all", "--postman-collection"));
        }
        if !inp.postman_environments.is_empty() {
            return Err(CliParseError::conflict("--postman-all", "--postman-environment"));
        }
    }
    if (inp.s3_prefix.is_some() || inp.role_arn.is_some() || inp.aws_local_profile.is_some())
        && inp.s3_bucket.is_none()
    {
        return Err(CliParseError::missing_required("--s3-bucket <S3_BUCKET>"));
    }
    if (inp.gcs_prefix.is_some() || inp.gcs_service_account.is_some()) && inp.gcs_bucket.is_none() {
        return Err(CliParseError::missing_required("--gcs-bucket <GCS_BUCKET>"));
    }
    Ok(())
}

#[inline(never)]
fn try_parse_scan_wrapper_long(
    f: &mut LongFlag<'_, '_>,
    cmd: &mut ScanCommandArgs,
) -> ParseResult<bool> {
    match f.name {
        "--preview" => f.apply(FlagTarget::Bool(&mut cmd.preview, "preview")),
        "--view-report" => f.apply(FlagTarget::Bool(&mut cmd.view_report, "view_report")),
        "--view-report-port" => {
            cmd.view_report_port = f.parse_from()?;
            f.sources.set_cli("view_report_port");
            Ok(true)
        }
        "--view-report-address" => {
            cmd.view_report_address = f.take_str()?;
            f.sources.set_cli("view_report_address");
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Top-level entry point: parse argv into `(CommandLineArgs, ArgSources)`.
pub fn parse_cli_from<I, T>(argv: I) -> ParseResult<(CommandLineArgs, ArgSources)>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut raw_args: Vec<OsString> = argv.into_iter().map(Into::into).collect();
    if !raw_args.is_empty() {
        raw_args.remove(0); // binary name
    }

    let mut cursor = Cursor::new(raw_args);
    let mut global = GlobalArgs::default();
    let mut sources = ArgSources::default();
    let mut subcmd_name: Option<String> = None;

    // Parse leading global flags until the first subcommand token.
    while let Some(tok) = cursor.next_os() {
        if !cursor.after_double_dash
            && let Some(s) = tok.to_str()
        {
            if s == "--" {
                return Err(CliParseError::unknown("--"));
            }
            if s.starts_with("--") {
                let (name, inline) = split_long(s);
                let mut f = LongFlag {
                    cursor: &mut cursor,
                    name,
                    inline,
                    sources: &mut sources,
                    help_path: &[],
                };
                if try_parse_global_long(&mut f, &mut global)? {
                    continue;
                }
                return Err(CliParseError::unknown(name));
            }
            if s.starts_with('-') && s.len() > 1 {
                parse_short_cluster_global(s, &mut cursor, &mut global, &mut sources, &[])?;
                continue;
            }
            subcmd_name = Some(s.to_owned());
            break;
        }
        return Err(CliParseError::invalid_utf8("subcommand name"));
    }

    let Some(raw_sub) = subcmd_name else {
        // `kingfisher --self-update` / `kingfisher --update`? In clap, subcommand is required.
        return Err(CliParseError::missing_subcommand(&[]));
    };

    if raw_sub == "help" {
        return handle_help_subcommand(&mut cursor);
    }

    let Some(top) = canonical_top_level(&raw_sub) else {
        return Err(CliParseError::unknown_subcommand(&raw_sub));
    };

    let command = match top {
        "scan" => Command::Scan(parse_scan_command(&mut cursor, &mut global, &mut sources)?),
        "redact" => Command::Redact(parse_redact_command(&mut cursor, &mut global, &mut sources)?),
        "rules" => Command::Rules(parse_rules_command(&mut cursor, &mut global, &mut sources)?),
        "validate" => {
            Command::Validate(parse_validate_command(&mut cursor, &mut global, &mut sources)?)
        }
        "revoke" => Command::Revoke(parse_revoke_command(&mut cursor, &mut global, &mut sources)?),
        "blast-radius" => Command::BlastRadius(parse_blast_radius_command(
            &mut cursor,
            &mut global,
            &mut sources,
        )?),
        "view" => Command::View(parse_view_command(&mut cursor, &mut global, &mut sources)?),
        "diff" => Command::Diff(parse_diff_command(&mut cursor, &mut global, &mut sources)?),
        "config" => Command::Config(parse_config_command(&mut cursor, &mut global, &mut sources)?),
        "update" => {
            parse_empty_command(&mut cursor, &mut global, &mut sources, &["update"])?;
            Command::SelfUpdate
        }
        _ => unreachable!(),
    };

    Ok((CommandLineArgs { command, global_args: global }, sources))
}

fn handle_help_subcommand(cursor: &mut Cursor) -> ParseResult<(CommandLineArgs, ArgSources)> {
    let mut path: Vec<&'static str> = Vec::new();
    while let Some(tok) = cursor.next_os() {
        let s = tok.to_string_lossy();
        if s == "--help" || s == "-h" {
            return Err(CliParseError::help(&path, s == "--help"));
        }
        if path.is_empty() {
            if let Some(c) = canonical_top_level(&s) {
                path.push(c);
            } else {
                return Err(CliParseError::unknown_subcommand(&s));
            }
        } else if path.len() == 1 {
            let sub = match path[0] {
                "scan" => canonical_scan_subcommand(&s),
                "rules" => canonical_rules_subcommand(&s),
                "config" => canonical_config_subcommand(&s),
                _ => None,
            };
            if let Some(c) = sub {
                path.push(c);
            } else {
                return Err(CliParseError::unknown_subcommand(&s));
            }
        }
    }
    Err(CliParseError::help(&path, true))
}

fn parse_empty_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
    help_path: &[&str],
) -> ParseResult<()> {
    drive_arg_loop(help_path, cursor, global, sources, &mut |_| Ok(ArgHandled::Unhandled))
}

// =============================================================================
// `scan` and its 16 provider subcommands
// =============================================================================

fn parse_scan_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<ScanCommandArgs> {
    let mut cmd = ScanCommandArgs {
        scan_args: default_scan_args(),
        preview: false,
        view_report: false,
        view_report_port: view::DEFAULT_PORT,
        view_report_address: view::DEFAULT_ADDRESS.to_owned(),
        provider: None,
    };
    let mut rule_overridden = false;
    let help_path = &["scan"];

    while let Some(tok) = cursor.next_os() {
        if !cursor.after_double_dash
            && let Some(s) = tok.to_str()
        {
            if s == "--" {
                cursor.after_double_dash = true;
                continue;
            }
            if s.starts_with("--") {
                let (name, inline) = split_long(s);
                let mut f = LongFlag { cursor, name, inline, sources, help_path };
                if try_parse_scan_wrapper_long(&mut f, &mut cmd)?
                    || try_parse_scan_long(&mut f, &mut cmd.scan_args, &mut rule_overridden, true)?
                    || try_parse_global_long(&mut f, global)?
                {
                    continue;
                }
                return Err(CliParseError::unknown(name));
            }
            if s.starts_with('-') && s.len() > 1 {
                parse_short_cluster(
                    s,
                    cursor,
                    global,
                    sources,
                    help_path,
                    &mut |ch, inline, cursor, sources| {
                        try_parse_scan_short(
                            ch,
                            inline,
                            cursor,
                            &mut cmd.scan_args,
                            sources,
                            help_path,
                        )
                    },
                )?;
                continue;
            }
            if cmd.scan_args.input_specifier_args.path_inputs.is_empty() {
                if s == "help" {
                    return match cursor.next_os().and_then(|o| o.into_string().ok()) {
                        Some(sub) => {
                            if let Some(canon) = canonical_scan_subcommand(&sub) {
                                Err(CliParseError::help(&["scan", canon], true))
                            } else {
                                Err(CliParseError::unknown_subcommand(&sub))
                            }
                        }
                        None => Err(CliParseError::help(&["scan"], true)),
                    };
                }
                if let Some(provider_name) = canonical_scan_subcommand(s) {
                    cmd.provider = Some(parse_scan_provider(
                        provider_name,
                        cursor,
                        &mut cmd,
                        &mut rule_overridden,
                        global,
                        sources,
                    )?);
                    break;
                }
            }
        }
        cmd.scan_args.input_specifier_args.path_inputs.push(PathBuf::from(tok));
    }

    apply_scan_env_vars(&mut cmd.scan_args, sources);
    validate_scan_args(&cmd.scan_args, sources)?;
    Ok(cmd)
}

/// Shared driver for every `scan <provider>` subcommand: first tries provider-specific long flags,
/// then shared global `ScanCommandArgs` / `ScanArgs` / `GlobalArgs` flags (all marked `global = true`).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn drive_provider_loop(
    help_path: &[&str],
    cursor: &mut Cursor,
    cmd: &mut ScanCommandArgs,
    rule_overridden: &mut bool,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
    on_long: &mut dyn FnMut(&mut LongFlag<'_, '_>) -> ParseResult<bool>,
    on_pos: &mut dyn FnMut(OsString) -> ParseResult<()>,
) -> ParseResult<()> {
    drive_arg_loop(help_path, cursor, global, sources, &mut |event| match event {
        ArgEvent::Long(f) => Ok(ArgHandled::from_bool(
            on_long(f)?
                || try_parse_scan_wrapper_long(f, cmd)?
                || try_parse_scan_long(f, &mut cmd.scan_args, rule_overridden, false)?,
        )),
        ArgEvent::Short(ch, inline, cursor, sources) => Ok(ArgHandled::from_short(
            try_parse_scan_short(ch, inline, cursor, &mut cmd.scan_args, sources, help_path)?,
        )),
        ArgEvent::Positional(slot) => {
            on_pos(slot.take().expect("positional slot populated"))?;
            Ok(ArgHandled::Handled)
        }
    })
}

#[inline(never)]
fn parse_scan_provider(
    provider: &'static str,
    cursor: &mut Cursor,
    cmd: &mut ScanCommandArgs,
    rule_overridden: &mut bool,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<ScanInputCommand> {
    let help_path: &[&str] = &["scan", provider];
    match provider {
        "filesystem" => {
            let mut args = FilesystemScanArgs::default();
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| match f.name {
                    "--git-url" => {
                        args.git_url.push(f.parse_from::<GitUrl>()?);
                        Ok(true)
                    }
                    _ => Ok(false),
                },
                &mut |tok| {
                    args.paths.push(PathBuf::from(tok));
                    Ok(())
                },
            )?;
            Ok(ScanInputCommand::Filesystem(args))
        }
        "github" => {
            let mut args = GithubScanArgs {
                specifiers: GitHubRepoSpecifiers {
                    user: Vec::new(),
                    include_gists: false,
                    organization: Vec::new(),
                    exclude_repos: Vec::new(),
                    all_organizations: false,
                    repo_type: GitHubRepoType::Source,
                },
                public_events: false,
                event_lookback_hours: 24,
                user_file: None,
                include_contributors: false,
                repo_clone_limit: None,
                list_only: false,
                api_url: default_url(DEFAULT_GITHUB_API_URL),
            };
            let mut api_url_set = false;
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--user" | "--github-user" => {
                            FlagTarget::PushStr(&mut args.specifiers.user, "")
                        }
                        "--include-gists" => {
                            FlagTarget::Bool(&mut args.specifiers.include_gists, "")
                        }
                        "--organization" | "--org" | "--github-organization" | "--github-org" => {
                            FlagTarget::PushStr(&mut args.specifiers.organization, "")
                        }
                        "--github-exclude" | "--github-exclude-repo" => {
                            FlagTarget::PushStr(&mut args.specifiers.exclude_repos, "")
                        }
                        "--all-organizations"
                        | "--all-orgs"
                        | "--all-github-organizations"
                        | "--all-github-orgs" => {
                            FlagTarget::Bool(&mut args.specifiers.all_organizations, "")
                        }
                        "--repo-type" | "--github-repo-type" => {
                            args.specifiers.repo_type = f.parse_enum()?;
                            return Ok(true);
                        }
                        "--public-events" | "--events" => {
                            FlagTarget::Bool(&mut args.public_events, "")
                        }
                        "--event-lookback-hours" => {
                            FlagTarget::U64(&mut args.event_lookback_hours, "")
                        }
                        "--user-file" => FlagTarget::OptPath(&mut args.user_file, ""),
                        "--include-contributors" => {
                            FlagTarget::Bool(&mut args.include_contributors, "include_contributors")
                        }
                        "--repo-clone-limit" => {
                            FlagTarget::OptUsize(&mut args.repo_clone_limit, "repo_clone_limit")
                        }
                        "--list-only" => FlagTarget::Bool(&mut args.list_only, ""),
                        "--api-url" | "--github-api-url" => {
                            let (url, raw) = f.parse_url()?;
                            args.api_url = url;
                            api_url_set = true;
                            f.sources.set_nested_cli("github", "api_url");
                            f.sources.set_cli_raw("github_api_url", raw);
                            return Ok(true);
                        }
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            if args.specifiers.all_organizations && !api_url_set {
                return Err(CliParseError::missing_required("--api-url <API_URL>"));
            }
            if args.specifiers.include_gists {
                if args.public_events {
                    return Err(CliParseError::conflict("--public-events", "--include-gists"));
                }
                if args.specifiers.user.is_empty() && args.user_file.is_none() {
                    return Err(CliParseError::missing_required(
                        "--user <USER>|--user-file <FILE>",
                    ));
                }
            }
            Ok(ScanInputCommand::Github(args))
        }
        "gitlab" => {
            let mut args = GitLabScanArgs {
                user_file: None,
                specifiers: GitLabRepoSpecifiers {
                    user: Vec::new(),
                    include_snippets: false,
                    group: Vec::new(),
                    exclude_repos: Vec::new(),
                    all_groups: false,
                    repo_type: GitLabRepoType::All,
                    include_subgroups: false,
                },
                include_contributors: false,
                repo_clone_limit: None,
                list_only: false,
                api_url: default_url(DEFAULT_GITLAB_API_URL),
            };
            let mut api_url_set = false;
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--user" | "--gitlab-user" => {
                            FlagTarget::PushStr(&mut args.specifiers.user, "")
                        }
                        "--user-file" => FlagTarget::OptPath(&mut args.user_file, ""),
                        "--include-snippets" => {
                            FlagTarget::Bool(&mut args.specifiers.include_snippets, "")
                        }
                        "--group" | "--gitlab-group" => {
                            FlagTarget::PushStr(&mut args.specifiers.group, "")
                        }
                        "--gitlab-exclude"
                        | "--gitlab-exclude-project"
                        | "--gitlab-exclude-repo" => {
                            FlagTarget::PushStr(&mut args.specifiers.exclude_repos, "")
                        }
                        "--all-groups" | "--all-gitlab-groups" => {
                            FlagTarget::Bool(&mut args.specifiers.all_groups, "")
                        }
                        "--repo-type" | "--gitlab-repo-type" => {
                            args.specifiers.repo_type = f.parse_enum()?;
                            return Ok(true);
                        }
                        "--include-subgroups" | "--gitlab-include-subgroups" => {
                            FlagTarget::Bool(&mut args.specifiers.include_subgroups, "")
                        }
                        "--include-contributors" => {
                            FlagTarget::Bool(&mut args.include_contributors, "include_contributors")
                        }
                        "--repo-clone-limit" => {
                            FlagTarget::OptUsize(&mut args.repo_clone_limit, "repo_clone_limit")
                        }
                        "--list-only" => FlagTarget::Bool(&mut args.list_only, ""),
                        "--api-url" | "--gitlab-api-url" => {
                            let (url, raw) = f.parse_url()?;
                            args.api_url = url;
                            api_url_set = true;
                            f.sources.set_nested_cli("gitlab", "api_url");
                            f.sources.set_cli_raw("gitlab_api_url", raw);
                            return Ok(true);
                        }
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            if args.specifiers.all_groups && !api_url_set {
                return Err(CliParseError::missing_required("--api-url <API_URL>"));
            }
            Ok(ScanInputCommand::Gitlab(args))
        }
        "gitea" => {
            let mut args = GiteaScanArgs {
                specifiers: GiteaRepoSpecifiers {
                    user: Vec::new(),
                    organization: Vec::new(),
                    exclude_repos: Vec::new(),
                    all_organizations: false,
                    repo_type: GiteaRepoType::Source,
                },
                list_only: false,
                api_url: default_url(DEFAULT_GITEA_API_URL),
            };
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--user" | "--gitea-user" => {
                            FlagTarget::PushStr(&mut args.specifiers.user, "")
                        }
                        "--organization" | "--org" | "--gitea-organization" | "--gitea-org" => {
                            FlagTarget::PushStr(&mut args.specifiers.organization, "")
                        }
                        "--gitea-exclude" | "--gitea-exclude-repo" => {
                            FlagTarget::PushStr(&mut args.specifiers.exclude_repos, "")
                        }
                        "--all-organizations"
                        | "--all-gitea-organizations"
                        | "--all-gitea-orgs" => {
                            FlagTarget::Bool(&mut args.specifiers.all_organizations, "")
                        }
                        "--repo-type" | "--gitea-repo-type" => {
                            args.specifiers.repo_type = f.parse_enum()?;
                            return Ok(true);
                        }
                        "--list-only" => FlagTarget::Bool(&mut args.list_only, ""),
                        "--api-url" | "--gitea-api-url" => FlagTarget::Url(&mut args.api_url, ""),
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            Ok(ScanInputCommand::Gitea(args))
        }
        "bitbucket" => {
            let mut args = BitbucketScanArgs {
                specifiers: BitbucketRepoSpecifiers {
                    user: Vec::new(),
                    include_snippets: false,
                    workspace: Vec::new(),
                    project: Vec::new(),
                    exclude_repos: Vec::new(),
                    all_workspaces: false,
                    repo_type: BitbucketRepoType::Source,
                },
                list_only: false,
                api_url: default_url(DEFAULT_BITBUCKET_API_URL),
            };
            let mut api_url_set = false;
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--user" | "--bitbucket-user" => {
                            FlagTarget::PushStr(&mut args.specifiers.user, "")
                        }
                        "--include-snippets" => {
                            FlagTarget::Bool(&mut args.specifiers.include_snippets, "")
                        }
                        "--workspace" | "--bitbucket-workspace" | "--bitbucket-team" => {
                            FlagTarget::PushStr(&mut args.specifiers.workspace, "")
                        }
                        "--project" | "--bitbucket-project" => {
                            FlagTarget::PushStr(&mut args.specifiers.project, "")
                        }
                        "--bitbucket-exclude" => {
                            FlagTarget::PushStr(&mut args.specifiers.exclude_repos, "")
                        }
                        "--all-workspaces" | "--all-bitbucket-workspaces" => {
                            FlagTarget::Bool(&mut args.specifiers.all_workspaces, "")
                        }
                        "--repo-type" | "--bitbucket-repo-type" => {
                            args.specifiers.repo_type = f.parse_enum()?;
                            return Ok(true);
                        }
                        "--list-only" => FlagTarget::Bool(&mut args.list_only, ""),
                        "--api-url" | "--bitbucket-api-url" => {
                            args.api_url = f.parse_url()?.0;
                            api_url_set = true;
                            return Ok(true);
                        }
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            if args.specifiers.all_workspaces && !api_url_set {
                return Err(CliParseError::missing_required("--api-url <API_URL>"));
            }
            Ok(ScanInputCommand::Bitbucket(args))
        }
        "azure" => {
            let mut args = AzureScanArgs {
                specifiers: AzureRepoSpecifiers {
                    organization: Vec::new(),
                    project: Vec::new(),
                    all_projects: false,
                    exclude_repos: Vec::new(),
                    repo_type: AzureRepoType::Source,
                },
                list_only: false,
                base_url: default_url(DEFAULT_AZURE_BASE_URL),
            };
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--azure-organization" | "--organization" => {
                            FlagTarget::PushStr(&mut args.specifiers.organization, "")
                        }
                        "--azure-project" | "--project" => {
                            FlagTarget::PushStr(&mut args.specifiers.project, "")
                        }
                        "--all-projects" | "--azure-all-projects" => {
                            FlagTarget::Bool(&mut args.specifiers.all_projects, "")
                        }
                        "--azure-exclude" | "--azure-exclude-repo" => {
                            FlagTarget::PushStr(&mut args.specifiers.exclude_repos, "")
                        }
                        "--repo-type" | "--azure-repo-type" => {
                            args.specifiers.repo_type = f.parse_enum()?;
                            return Ok(true);
                        }
                        "--list-only" => FlagTarget::Bool(&mut args.list_only, ""),
                        "--base-url" | "--azure-base-url" => {
                            FlagTarget::Url(&mut args.base_url, "")
                        }
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            Ok(ScanInputCommand::Azure(args))
        }
        "huggingface" => {
            let mut args = HuggingfaceScanArgs {
                object_cache_dir: None,
                specifiers: HuggingFaceRepoSpecifiers::default(),
                list_only: false,
            };
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--object-cache-dir" => FlagTarget::OptPath(&mut args.object_cache_dir, ""),
                        "--huggingface-user" => FlagTarget::PushStr(&mut args.specifiers.user, ""),
                        "--huggingface-organization" | "--huggingface-org" => {
                            FlagTarget::PushStr(&mut args.specifiers.organization, "")
                        }
                        "--huggingface-model" => {
                            FlagTarget::PushStr(&mut args.specifiers.model, "")
                        }
                        "--huggingface-dataset" => {
                            FlagTarget::PushStr(&mut args.specifiers.dataset, "")
                        }
                        "--huggingface-space" => {
                            FlagTarget::PushStr(&mut args.specifiers.space, "")
                        }
                        "--huggingface-bucket" | "--bucket" | "--hf-bucket" => {
                            FlagTarget::PushStr(&mut args.specifiers.bucket, "")
                        }
                        "--huggingface-exclude" => {
                            FlagTarget::PushStr(&mut args.specifiers.exclude, "")
                        }
                        "--list-only" => FlagTarget::Bool(&mut args.list_only, ""),
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            Ok(ScanInputCommand::Huggingface(args))
        }
        "slack" | "teams" => {
            let is_slack = provider == "slack";
            let mut query: Option<String> = None;
            let mut api_url =
                default_url(if is_slack { DEFAULT_SLACK_API_URL } else { DEFAULT_TEAMS_API_URL });
            let mut max_results = 100usize;
            let alt_api_flag = if is_slack { "--slack-api-url" } else { "--teams-api-url" };
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--api-url" => FlagTarget::Url(&mut api_url, ""),
                        name if name == alt_api_flag => FlagTarget::Url(&mut api_url, ""),
                        "--max-results" => FlagTarget::Usize(&mut max_results, ""),
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut |tok| set_single_positional(&mut query, tok, "QUERY"),
            )?;
            let query = query.ok_or_else(|| CliParseError::missing_required("<QUERY>"))?;
            Ok(if is_slack {
                ScanInputCommand::Slack(SlackScanArgs { query, api_url, max_results })
            } else {
                ScanInputCommand::Teams(TeamsScanArgs { query, api_url, max_results })
            })
        }
        "jira" => {
            let mut url: Option<Url> = None;
            let mut jql: Option<String> = None;
            let mut walk_projects = Vec::new();
            let mut max_issue_number = None;
            let mut exclude_projects = Vec::new();
            let mut max_results = 100usize;
            let mut max_results_set = false;
            let mut all = false;
            let mut include_comments = false;
            let mut include_changelog = false;
            let mut include_attachments = false;
            let mut include_project_properties = false;
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--url" | "--jira-url" => FlagTarget::OptUrl(&mut url, ""),
                        "--jql" => FlagTarget::OptStr(&mut jql, ""),
                        "--walk-project" => FlagTarget::PushStr(&mut walk_projects, ""),
                        "--max-issue-number" => FlagTarget::OptU64(&mut max_issue_number, ""),
                        "--skip-project" => FlagTarget::PushStr(&mut exclude_projects, ""),
                        "--max-results" => {
                            max_results = f.parse_from()?;
                            max_results_set = true;
                            return Ok(true);
                        }
                        "--all" => FlagTarget::Bool(&mut all, ""),
                        "--include-comments" => FlagTarget::Bool(&mut include_comments, ""),
                        "--include-changelog" => FlagTarget::Bool(&mut include_changelog, ""),
                        "--include-attachments" => FlagTarget::Bool(&mut include_attachments, ""),
                        "--include-project-properties" => {
                            FlagTarget::Bool(&mut include_project_properties, "")
                        }
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            let url = url.ok_or_else(|| CliParseError::missing_required("--url <URL>"))?;
            if jql.is_none() && walk_projects.is_empty() {
                return Err(CliParseError::missing_required("--jql <JQL>"));
            }
            if max_issue_number.is_some() && walk_projects.is_empty() {
                return Err(CliParseError::missing_required("--walk-project <KEY>"));
            }
            if all && max_results_set {
                return Err(CliParseError::conflict("--all", "--max-results"));
            }
            Ok(ScanInputCommand::Jira(JiraScanArgs {
                url,
                jql,
                walk_projects,
                max_issue_number,
                exclude_projects,
                max_results,
                all,
                include_comments,
                include_changelog,
                include_attachments,
                include_project_properties,
            }))
        }
        "confluence" => {
            let mut url: Option<Url> = None;
            let mut cql: Option<String> = None;
            let mut max_results = 100usize;
            let mut max_results_set = false;
            let mut all = false;
            let mut include_versions = false;
            let mut status: Vec<ConfluenceContentStatus> = Vec::new();
            let mut spaces = Vec::new();
            let mut include_attachments = false;
            let mut include_databases = false;
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--url" | "--confluence-url" => FlagTarget::OptUrl(&mut url, ""),
                        "--cql" => FlagTarget::OptStr(&mut cql, ""),
                        "--max-results" => {
                            max_results = f.parse_from()?;
                            max_results_set = true;
                            return Ok(true);
                        }
                        "--all" => FlagTarget::Bool(&mut all, ""),
                        "--include-versions" => FlagTarget::Bool(&mut include_versions, ""),
                        "--status" => {
                            status.push(f.parse_enum()?);
                            return Ok(true);
                        }
                        "--space" => FlagTarget::PushStr(&mut spaces, ""),
                        "--include-attachments" => FlagTarget::Bool(&mut include_attachments, ""),
                        "--include-databases" => FlagTarget::Bool(&mut include_databases, ""),
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            let url = url.ok_or_else(|| CliParseError::missing_required("--url <URL>"))?;
            if cql.is_none() && status.is_empty() {
                return Err(CliParseError::missing_required("--cql <CQL>"));
            }
            if !spaces.is_empty() && status.is_empty() {
                return Err(CliParseError::missing_required("--status <STATUS>"));
            }
            if all && max_results_set {
                return Err(CliParseError::conflict("--all", "--max-results"));
            }
            Ok(ScanInputCommand::Confluence(ConfluenceScanArgs {
                url,
                cql,
                max_results,
                all,
                include_versions,
                status,
                spaces,
                include_attachments,
                include_databases,
            }))
        }
        "postman" => {
            let mut args = PostmanScanArgs {
                workspaces: Vec::new(),
                collections: Vec::new(),
                environments: Vec::new(),
                all: false,
                include_mocks_monitors: false,
                api_url: default_url(DEFAULT_POSTMAN_API_URL),
                max_results: 100,
            };
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--workspace" | "--postman-workspace" => {
                            FlagTarget::PushStr(&mut args.workspaces, "")
                        }
                        "--collection" | "--postman-collection" => {
                            FlagTarget::PushStr(&mut args.collections, "")
                        }
                        "--environment" | "--postman-environment" => {
                            FlagTarget::PushStr(&mut args.environments, "")
                        }
                        "--all" | "--postman-all" => FlagTarget::Bool(&mut args.all, ""),
                        "--include-mocks-monitors" | "--postman-include-mocks-monitors" => {
                            FlagTarget::Bool(&mut args.include_mocks_monitors, "")
                        }
                        "--api-url" | "--postman-api-url" => FlagTarget::Url(&mut args.api_url, ""),
                        "--max-results" => FlagTarget::Usize(&mut args.max_results, ""),
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut reject_positional,
            )?;
            if args.all {
                if !args.workspaces.is_empty() {
                    return Err(CliParseError::conflict("--all", "--workspace"));
                }
                if !args.collections.is_empty() {
                    return Err(CliParseError::conflict("--all", "--collection"));
                }
                if !args.environments.is_empty() {
                    return Err(CliParseError::conflict("--all", "--environment"));
                }
            }
            Ok(ScanInputCommand::Postman(args))
        }
        "s3" => {
            let mut bucket: Option<String> = None;
            let mut object_cache_dir = None;
            let mut prefix = None;
            let mut role_arn = None;
            let mut profile = None;
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--object-cache-dir" => FlagTarget::OptPath(&mut object_cache_dir, ""),
                        "--prefix" | "--s3-prefix" => FlagTarget::OptStr(&mut prefix, ""),
                        "--role-arn" => FlagTarget::OptStr(&mut role_arn, ""),
                        "--profile" | "--aws-local-profile" => FlagTarget::OptStr(&mut profile, ""),
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut |tok| set_single_positional(&mut bucket, tok, "BUCKET"),
            )?;
            let bucket = bucket.ok_or_else(|| CliParseError::missing_required("<BUCKET>"))?;
            Ok(ScanInputCommand::S3(S3ScanArgs {
                bucket,
                object_cache_dir,
                prefix,
                role_arn,
                profile,
            }))
        }
        "gcs" => {
            let mut bucket: Option<String> = None;
            let mut object_cache_dir = None;
            let mut prefix = None;
            let mut service_account = None;
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| {
                    let target = match f.name {
                        "--object-cache-dir" => FlagTarget::OptPath(&mut object_cache_dir, ""),
                        "--prefix" | "--gcs-prefix" => FlagTarget::OptStr(&mut prefix, ""),
                        "--service-account" | "--gcs-service-account" => {
                            FlagTarget::OptPath(&mut service_account, "")
                        }
                        _ => return Ok(false),
                    };
                    f.apply(target)
                },
                &mut |tok| set_single_positional(&mut bucket, tok, "BUCKET"),
            )?;
            let bucket = bucket.ok_or_else(|| CliParseError::missing_required("<BUCKET>"))?;
            Ok(ScanInputCommand::Gcs(GcsScanArgs {
                object_cache_dir,
                bucket,
                prefix,
                service_account,
            }))
        }
        "azure-blob" => {
            let mut container: Option<Url> = None;
            let mut object_cache_dir = None;
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| match f.name {
                    "--object-cache-dir" => f.apply(FlagTarget::OptPath(&mut object_cache_dir, "")),
                    _ => Ok(false),
                },
                &mut |tok| {
                    let mut raw_opt = None;
                    if container.is_some() {
                        return Err(CliParseError::unknown_os(&tok));
                    }
                    set_single_positional(&mut raw_opt, tok, "CONTAINER_URL")?;
                    let raw = raw_opt.unwrap();
                    let parsed = Url::parse(&raw)
                        .map_err(|e| CliParseError::value_validation("<CONTAINER_URL>", &raw, e))?;
                    container = Some(parsed);
                    Ok(())
                },
            )?;
            let container =
                container.ok_or_else(|| CliParseError::missing_required("<CONTAINER_URL>"))?;
            Ok(ScanInputCommand::AzureBlob(AzureBlobScanArgs { container, object_cache_dir }))
        }
        "docker" => {
            let mut images = Vec::new();
            let mut archives = Vec::new();
            drive_provider_loop(
                help_path,
                cursor,
                cmd,
                rule_overridden,
                global,
                sources,
                &mut |f| match f.name {
                    "--archive" => f.apply(FlagTarget::PushPath(&mut archives, "")),
                    _ => Ok(false),
                },
                &mut |tok| {
                    images
                        .push(tok.into_string().map_err(|_| CliParseError::invalid_utf8("IMAGE"))?);
                    Ok(())
                },
            )?;
            Ok(ScanInputCommand::Docker(DockerScanArgs { images, archives }))
        }
        _ => unreachable!(),
    }
}

// =============================================================================
// `redact`
// =============================================================================

fn parse_redact_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<RedactArgs> {
    let help_path = &["redact"];
    let mut args = RedactArgs {
        input: PathBuf::from("-"),
        stream: false,
        whole: false,
        resilient: false,
        output: None,
        replacement: "[REDACTED]".to_owned(),
        max_record_bytes: None,
        max_numbered_secrets: None,
        max_pem_lines: None,
        max_decode_depth: None,
        no_base64: false,
        jobs: None,
        stats: false,
        no_builtins: false,
        confidence: ConfidenceLevel::Low,
        rule_specifier_args: default_rule_specifiers(),
    };
    let mut input_set = false;
    let mut rule_overridden = false;

    drive_arg_loop(help_path, cursor, global, sources, &mut |event| match event {
        ArgEvent::Long(f) => {
            if try_parse_rule_spec_long(f, &mut args.rule_specifier_args, &mut rule_overridden)? {
                return Ok(ArgHandled::Handled);
            }
            let target = match f.name {
                "--stream" | "--line-buffered" => FlagTarget::Bool(&mut args.stream, ""),
                "--whole" => FlagTarget::Bool(&mut args.whole, ""),
                "--resilient" | "--lossy" => FlagTarget::Bool(&mut args.resilient, ""),
                "--output" => FlagTarget::OptPath(&mut args.output, ""),
                "--replacement" => {
                    args.replacement = f.take_str()?;
                    f.sources.set_cli("replacement");
                    return Ok(ArgHandled::Handled);
                }
                "--max-record-bytes" => FlagTarget::OptUsize(&mut args.max_record_bytes, ""),
                "--max-numbered-secrets" => {
                    FlagTarget::OptUsize(&mut args.max_numbered_secrets, "")
                }
                "--max-pem-lines" => FlagTarget::OptUsize(&mut args.max_pem_lines, ""),
                "--max-decode-depth" => FlagTarget::OptUsize(&mut args.max_decode_depth, ""),
                "--no-base64" => FlagTarget::Bool(&mut args.no_base64, ""),
                "--jobs" => FlagTarget::OptUsize(&mut args.jobs, ""),
                "--stats" => FlagTarget::Bool(&mut args.stats, ""),
                "--no-builtins" => FlagTarget::Bool(&mut args.no_builtins, ""),
                "--confidence" => {
                    args.confidence = f.parse_enum()?;
                    f.sources.set_cli("confidence");
                    return Ok(ArgHandled::Handled);
                }
                _ => return Ok(ArgHandled::Unhandled),
            };
            f.apply(target)?;
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Short('o', inline, cursor, _) => {
            set_opt_path(cursor, "-o", inline, help_path, &mut args.output)?;
            Ok(ArgHandled::ConsumedShortRest)
        }
        ArgEvent::Short('j', inline, cursor, _) => {
            args.jobs = Some(parse_from_str(cursor, "-j", inline, help_path)?);
            Ok(ArgHandled::ConsumedShortRest)
        }
        ArgEvent::Positional(slot) => {
            if input_set {
                return Ok(ArgHandled::Unhandled);
            }
            args.input = PathBuf::from(slot.take().expect("positional slot populated"));
            input_set = true;
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Short(..) => Ok(ArgHandled::Unhandled),
    })?;

    if args.stream && args.whole {
        return Err(CliParseError::conflict("--stream", "--whole"));
    }
    if args.no_base64 && args.max_decode_depth.is_some() {
        return Err(CliParseError::conflict("--no-base64", "--max-decode-depth"));
    }
    Ok(args)
}

// =============================================================================
// `rules` (`check`, `compile-cache`, `prune-cache`, `list`)
// =============================================================================

fn parse_rules_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<RulesArgs> {
    let mut subcmd: Option<&'static str> = None;
    let mut pre_rules = default_rule_specifiers();
    let mut pre_rule_overridden = false;
    let mut pre_rule_spec_set = false;
    let mut pre_confidence: Option<ConfidenceLevel> = None;
    let mut pre_output = OutputArgs { output: None, format: RulesListOutputFormat::Pretty };
    let mut pre_output_set = false;
    let help_path = &["rules"];

    while let Some(tok) = cursor.next_os() {
        if !cursor.after_double_dash
            && let Some(s) = tok.to_str()
        {
            if s == "--" {
                return Err(CliParseError::unknown("--"));
            }
            if s.starts_with("--") {
                let (name, inline) = split_long(s);
                let mut f = LongFlag { cursor, name, inline, sources, help_path };
                if try_parse_global_long(&mut f, global)? {
                    continue;
                }
                if try_parse_rule_spec_long(&mut f, &mut pre_rules, &mut pre_rule_overridden)? {
                    pre_rule_spec_set = true;
                    continue;
                }
                match name {
                    "--confidence" => {
                        pre_confidence = Some(f.parse_enum()?);
                        continue;
                    }
                    "--output" | "--format" => {
                        try_parse_output_long(&mut f, &mut pre_output)?;
                        pre_output_set = true;
                        continue;
                    }
                    _ => return Err(CliParseError::unknown(name)),
                }
            }
            if s.starts_with('-') && s.len() > 1 {
                parse_short_cluster(
                    s,
                    cursor,
                    global,
                    sources,
                    help_path,
                    &mut |ch, inline, cursor, sources| match ch {
                        'c' => {
                            pre_confidence = Some(parse_enum_val(cursor, "-c", inline, help_path)?);
                            Ok(Some(true))
                        }
                        'o' | 'f' => {
                            pre_output_set = true;
                            try_parse_output_short(
                                ch,
                                inline,
                                cursor,
                                &mut pre_output,
                                sources,
                                help_path,
                            )
                        }
                        _ => Ok(None),
                    },
                )?;
                continue;
            }
            if s == "help" {
                return match cursor.next_os().and_then(|o| o.into_string().ok()) {
                    Some(sub) => {
                        if let Some(canon) = canonical_rules_subcommand(&sub) {
                            Err(CliParseError::help(&["rules", canon], true))
                        } else {
                            Err(CliParseError::unknown_subcommand(&sub))
                        }
                    }
                    None => Err(CliParseError::help(&["rules"], true)),
                };
            }
            let Some(canon) = canonical_rules_subcommand(s) else {
                return Err(CliParseError::unknown_subcommand(s));
            };
            subcmd = Some(canon);
            break;
        }
        return Err(CliParseError::invalid_utf8("rules subcommand"));
    }

    let Some(subcmd) = subcmd else {
        return Err(CliParseError::missing_subcommand(&["rules"]));
    };

    let sub_help: &[&str] = &["rules", subcmd];
    let command = match subcmd {
        "check" => {
            if pre_output_set {
                return Err(CliParseError::unknown("--format/--output"));
            }
            let mut args = RulesCheckArgs {
                confidence: pre_confidence.unwrap_or(ConfidenceLevel::Low),
                warnings_as_errors: false,
                rules: pre_rules,
            };
            drive_arg_loop(sub_help, cursor, global, sources, &mut |event| match event {
                ArgEvent::Long(f) => {
                    if try_parse_rule_spec_long(f, &mut args.rules, &mut pre_rule_overridden)? {
                        return Ok(ArgHandled::Handled);
                    }
                    match f.name {
                        "--confidence" => args.confidence = f.parse_enum()?,
                        "--warnings-as-errors" => {
                            f.apply(FlagTarget::Bool(&mut args.warnings_as_errors, ""))?;
                        }
                        _ => return Ok(ArgHandled::Unhandled),
                    }
                    Ok(ArgHandled::Handled)
                }
                ArgEvent::Short('c', inline, cursor, _) => {
                    args.confidence = parse_enum_val(cursor, "-c", inline, sub_help)?;
                    Ok(ArgHandled::ConsumedShortRest)
                }
                ArgEvent::Short('W', ..) => {
                    args.warnings_as_errors = true;
                    Ok(ArgHandled::Handled)
                }
                _ => Ok(ArgHandled::Unhandled),
            })?;
            RulesCommand::Check(args)
        }
        "compile-cache" => {
            if pre_output_set {
                return Err(CliParseError::unknown("--format/--output"));
            }
            let mut args = RulesCompileCacheArgs {
                rules: pre_rules,
                confidence: pre_confidence.unwrap_or(ConfidenceLevel::Medium),
                cache: RuleCacheDirArgs::default(),
            };
            drive_arg_loop(sub_help, cursor, global, sources, &mut |event| match event {
                ArgEvent::Long(f) => {
                    if try_parse_rule_spec_long(f, &mut args.rules, &mut pre_rule_overridden)? {
                        return Ok(ArgHandled::Handled);
                    }
                    match f.name {
                        "--confidence" => args.confidence = f.parse_enum()?,
                        "--rule-cache-dir" => {
                            f.apply(FlagTarget::OptPath(
                                &mut args.cache.rule_cache_dir,
                                "rule_cache_dir",
                            ))?;
                        }
                        _ => return Ok(ArgHandled::Unhandled),
                    }
                    Ok(ArgHandled::Handled)
                }
                ArgEvent::Short('c', inline, cursor, _) => {
                    args.confidence = parse_enum_val(cursor, "-c", inline, sub_help)?;
                    Ok(ArgHandled::ConsumedShortRest)
                }
                _ => Ok(ArgHandled::Unhandled),
            })?;
            if args.cache.rule_cache_dir.is_none()
                && let Some(val) = std::env::var_os("KF_RULE_CACHE_DIR")
            {
                args.cache.rule_cache_dir = Some(PathBuf::from(val));
            }
            RulesCommand::CompileCache(args)
        }
        "prune-cache" => {
            if pre_output_set || pre_confidence.is_some() || pre_rule_spec_set {
                return Err(CliParseError::unknown("unsupported option for prune-cache"));
            }
            let mut args = RuleCachePruneArgs {
                cache: RuleCacheDirArgs::default(),
                max_entries: DEFAULT_RULE_CACHE_MAX_ENTRIES,
                max_age: DEFAULT_RULE_CACHE_MAX_AGE,
                dry_run: false,
            };
            drive_arg_loop(sub_help, cursor, global, sources, &mut |event| match event {
                ArgEvent::Long(f) => {
                    let target = match f.name {
                        "--rule-cache-dir" => {
                            FlagTarget::OptPath(&mut args.cache.rule_cache_dir, "")
                        }
                        "--rule-cache-max-entries" => FlagTarget::Usize(&mut args.max_entries, ""),
                        "--rule-cache-max-age" => {
                            let raw = f.take_str()?;
                            args.max_age = crate::formatting::parse_duration(&raw)
                                .map_err(|e| CliParseError::value_validation(f.name, &raw, e))?;
                            return Ok(ArgHandled::Handled);
                        }
                        "--dry-run" => FlagTarget::Bool(&mut args.dry_run, ""),
                        _ => return Ok(ArgHandled::Unhandled),
                    };
                    f.apply(target)?;
                    Ok(ArgHandled::Handled)
                }
                _ => Ok(ArgHandled::Unhandled),
            })?;
            if args.cache.rule_cache_dir.is_none()
                && let Some(val) = std::env::var_os("KF_RULE_CACHE_DIR")
            {
                args.cache.rule_cache_dir = Some(PathBuf::from(val));
            }
            RulesCommand::PruneCache(args)
        }
        "list" => {
            let mut args = RulesListArgs {
                confidence: pre_confidence.unwrap_or(ConfidenceLevel::Low),
                rules: pre_rules,
                output_args: pre_output,
                #[cfg(debug_assertions)]
                show_validation: false,
            };
            drive_arg_loop(sub_help, cursor, global, sources, &mut |event| match event {
                ArgEvent::Long(f) => {
                    if try_parse_rule_spec_long(f, &mut args.rules, &mut pre_rule_overridden)?
                        || try_parse_output_long(f, &mut args.output_args)?
                    {
                        return Ok(ArgHandled::Handled);
                    }
                    match f.name {
                        "--confidence" => args.confidence = f.parse_enum()?,
                        #[cfg(debug_assertions)]
                        "--show-validation" => {
                            f.apply(FlagTarget::Bool(&mut args.show_validation, ""))?;
                        }
                        _ => return Ok(ArgHandled::Unhandled),
                    }
                    Ok(ArgHandled::Handled)
                }
                ArgEvent::Short(ch, inline, cursor, sources) => {
                    if let Some(c) = try_parse_output_short(
                        ch,
                        inline,
                        cursor,
                        &mut args.output_args,
                        sources,
                        sub_help,
                    )? {
                        return Ok(ArgHandled::from_short(Some(c)));
                    }
                    if ch == 'c' {
                        args.confidence = parse_enum_val(cursor, "-c", inline, sub_help)?;
                        return Ok(ArgHandled::ConsumedShortRest);
                    }
                    Ok(ArgHandled::Unhandled)
                }
                ArgEvent::Positional(_) => Ok(ArgHandled::Unhandled),
            })?;
            RulesCommand::List(args)
        }
        _ => unreachable!(),
    };
    Ok(RulesArgs { command })
}

// =============================================================================
// `validate`
// =============================================================================

fn parse_validate_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<ValidateArgs> {
    let help_path = &["validate"];
    let mut rule: Option<String> = None;
    let mut secret: Option<String> = None;
    let mut args_vec = Vec::new();
    let mut variables = Vec::new();
    let mut timeout = 10u64;
    let mut retries = 1u32;
    let mut validation_rps = None;
    let mut validation_rps_rule = Vec::new();
    let mut rules_path = Vec::new();
    let mut no_builtins = false;
    let mut format = "text".to_owned();

    drive_arg_loop(help_path, cursor, global, sources, &mut |event| match event {
        ArgEvent::Long(f) => {
            let target = match f.name {
                "--rule" => FlagTarget::OptStr(&mut rule, ""),
                "--arg" => FlagTarget::PushStr(&mut args_vec, ""),
                "--var" => FlagTarget::PushStr(&mut variables, ""),
                "--timeout" => {
                    timeout = parse_range_u64(f.cursor, f.name, f.inline, 1, 60, f.help_path)?;
                    return Ok(ArgHandled::Handled);
                }
                "--retries" => {
                    retries = parse_range_u32(f.cursor, f.name, f.inline, 0, 5, f.help_path)?;
                    return Ok(ArgHandled::Handled);
                }
                "--validation-rps" => {
                    validation_rps = Some(f.parse_from()?);
                    return Ok(ArgHandled::Handled);
                }
                "--validation-rps-rule" => FlagTarget::PushStr(&mut validation_rps_rule, ""),
                "--rules-path" => FlagTarget::PushPath(&mut rules_path, ""),
                "--no-builtins" => FlagTarget::Bool(&mut no_builtins, ""),
                "--format" => {
                    format = parse_format_choice(
                        f.cursor,
                        f.name,
                        f.inline,
                        f.help_path,
                        &["text", "json", "toon"],
                        "[possible values: text, json, toon]",
                    )?;
                    return Ok(ArgHandled::Handled);
                }
                _ => return Ok(ArgHandled::Unhandled),
            };
            f.apply(target)?;
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Positional(slot) => {
            set_single_positional(
                &mut secret,
                slot.take().expect("positional slot populated"),
                "SECRET",
            )?;
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Short(..) => Ok(ArgHandled::Unhandled),
    })?;

    let rule = rule.ok_or_else(|| CliParseError::missing_required("--rule <RULE>"))?;
    Ok(ValidateArgs {
        rule,
        secret,
        args: args_vec,
        variables,
        timeout,
        retries,
        validation_rps,
        validation_rps_rule,
        rules_path,
        no_builtins,
        format,
    })
}

// =============================================================================
// `revoke`
// =============================================================================

fn parse_revoke_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<RevokeArgs> {
    let help_path = &["revoke"];
    let mut rule: Option<String> = None;
    let mut secret: Option<String> = None;
    let mut args_vec = Vec::new();
    let mut variables = Vec::new();
    let mut timeout = 10u64;
    let mut retries = 0u32;
    let mut aws_profile = None;
    let mut aws_use_default_credentials = false;
    let mut aws_user_name = None;
    let mut aws_region = None;
    let mut aws_action: Option<AwsRevocationActionArg> = None;
    let mut rules_path = Vec::new();
    let mut no_builtins = false;
    let mut format = "text".to_owned();

    drive_arg_loop(help_path, cursor, global, sources, &mut |event| match event {
        ArgEvent::Long(f) => {
            let target = match f.name {
                "--rule" => FlagTarget::OptStr(&mut rule, ""),
                "--arg" => FlagTarget::PushStr(&mut args_vec, ""),
                "--var" => FlagTarget::PushStr(&mut variables, ""),
                "--timeout" => {
                    timeout = parse_range_u64(f.cursor, f.name, f.inline, 1, 60, f.help_path)?;
                    return Ok(ArgHandled::Handled);
                }
                "--retries" => {
                    retries = parse_range_u32(f.cursor, f.name, f.inline, 0, 5, f.help_path)?;
                    return Ok(ArgHandled::Handled);
                }
                "--aws-profile" | "--aws-user-name" | "--aws-region" => {
                    let slot = match f.name {
                        "--aws-profile" => &mut aws_profile,
                        "--aws-user-name" => &mut aws_user_name,
                        _ => &mut aws_region,
                    };
                    f.ensure_unique(slot.is_some())?;
                    let raw = f.take_str()?;
                    *slot = Some(
                        parse_nonblank_aws_value(&raw)
                            .map_err(|e| CliParseError::value_validation(f.name, &raw, e))?,
                    );
                    return Ok(ArgHandled::Handled);
                }
                "--aws-use-default-credentials" => {
                    FlagTarget::Bool(&mut aws_use_default_credentials, "")
                }
                "--aws-action" => {
                    f.ensure_unique(aws_action.is_some())?;
                    aws_action = Some(f.parse_enum()?);
                    return Ok(ArgHandled::Handled);
                }
                "--rules-path" => FlagTarget::PushPath(&mut rules_path, ""),
                "--no-builtins" => FlagTarget::Bool(&mut no_builtins, ""),
                "--format" => {
                    format = parse_format_choice(
                        f.cursor,
                        f.name,
                        f.inline,
                        f.help_path,
                        &["text", "json", "toon"],
                        "[possible values: text, json, toon]",
                    )?;
                    return Ok(ArgHandled::Handled);
                }
                _ => return Ok(ArgHandled::Unhandled),
            };
            f.apply(target)?;
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Positional(slot) => {
            set_single_positional(
                &mut secret,
                slot.take().expect("positional slot populated"),
                "SECRET",
            )?;
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Short(..) => Ok(ArgHandled::Unhandled),
    })?;

    if aws_profile.is_some() && aws_use_default_credentials {
        return Err(CliParseError::conflict("--aws-profile", "--aws-use-default-credentials"));
    }
    let rule = rule.ok_or_else(|| CliParseError::missing_required("--rule <RULE>"))?;
    Ok(RevokeArgs {
        rule,
        secret,
        args: args_vec,
        variables,
        timeout,
        retries,
        aws_profile,
        aws_use_default_credentials,
        aws_user_name,
        aws_region,
        aws_action,
        rules_path,
        no_builtins,
        format,
    })
}

// =============================================================================
// `blast-radius` (`access-map`)
// =============================================================================

fn parse_blast_radius_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<BlastRadiusArgs> {
    let help_path = &["blast-radius"];
    let mut args = BlastRadiusArgs {
        analysis: BlastRadiusOptions::default(),
        rule: None,
        input: None,
        credential_path: None,
        args: Vec::new(),
        variables: Vec::new(),
        rules_path: Vec::new(),
        no_builtins: false,
        format: "json".to_owned(),
        output: None,
        view_report: false,
    };

    drive_arg_loop(help_path, cursor, global, sources, &mut |event| match event {
        ArgEvent::Long(f) => {
            if try_parse_blast_radius_opts_long(f, &mut args.analysis)? {
                return Ok(ArgHandled::Handled);
            }
            let target = match f.name {
                "--rule" => FlagTarget::OptStr(&mut args.rule, ""),
                "--arg" => FlagTarget::PushStr(&mut args.args, ""),
                "--var" => FlagTarget::PushStr(&mut args.variables, ""),
                "--rules-path" => FlagTarget::PushPath(&mut args.rules_path, ""),
                "--no-builtins" => FlagTarget::Bool(&mut args.no_builtins, ""),
                "--format" => {
                    args.format = parse_format_choice(
                        f.cursor,
                        f.name,
                        f.inline,
                        f.help_path,
                        &["text", "json", "toon", "html"],
                        "[possible values: text, json, toon, html]",
                    )?;
                    return Ok(ArgHandled::Handled);
                }
                "--output" => FlagTarget::OptPath(&mut args.output, ""),
                "--view-report" => FlagTarget::Bool(&mut args.view_report, ""),
                _ => return Ok(ArgHandled::Unhandled),
            };
            f.apply(target)?;
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Short('f', inline, cursor, _) => {
            args.format = parse_format_choice(
                cursor,
                "-f",
                inline,
                help_path,
                &["text", "json", "toon", "html"],
                "[possible values: text, json, toon, html]",
            )?;
            Ok(ArgHandled::ConsumedShortRest)
        }
        ArgEvent::Short('o', inline, cursor, _) => {
            set_opt_path(cursor, "-o", inline, help_path, &mut args.output)?;
            Ok(ArgHandled::ConsumedShortRest)
        }
        ArgEvent::Positional(slot) => {
            let tok = slot.take().expect("positional slot populated");
            if args.input.is_none() {
                set_single_positional(&mut args.input, tok, "SECRET_OR_PROVIDER")?;
            } else if args.credential_path.is_none() {
                args.credential_path = Some(PathBuf::from(tok));
            } else {
                return Err(CliParseError::extra_positional("CREDENTIAL"));
            }
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Short(..) => Ok(ArgHandled::Unhandled),
    })?;

    if args.view_report && args.output.is_some() {
        return Err(CliParseError::conflict("--view-report", "--output"));
    }
    if args.rule.is_some() && args.credential_path.is_some() {
        return Err(CliParseError::conflict("<CREDENTIAL>", "--rule"));
    }
    if args.rule.is_none()
        && (!args.args.is_empty()
            || !args.variables.is_empty()
            || !args.rules_path.is_empty()
            || args.no_builtins)
    {
        return Err(CliParseError::missing_required("--rule <RULE>"));
    }
    Ok(args)
}

// =============================================================================
// `view`
// =============================================================================

fn parse_view_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<ViewArgs> {
    let help_path = &["view"];
    let mut args = ViewArgs {
        reports: Vec::new(),
        port: view::DEFAULT_PORT,
        address: view::DEFAULT_ADDRESS.to_owned(),
        open_browser: false,
        report_bytes: None,
    };

    drive_arg_loop(help_path, cursor, global, sources, &mut |event| match event {
        ArgEvent::Long(f) => {
            match f.name {
                "--port" => args.port = f.parse_from()?,
                "--address" => args.address = f.take_str()?,
                _ => return Ok(ArgHandled::Unhandled),
            }
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Positional(slot) => {
            args.reports.push(PathBuf::from(slot.take().expect("positional slot populated")));
            Ok(ArgHandled::Handled)
        }
        ArgEvent::Short(..) => Ok(ArgHandled::Unhandled),
    })?;

    Ok(args)
}

// =============================================================================
// `diff`
// =============================================================================

fn parse_diff_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<DiffArgs> {
    let help_path = &["diff"];
    let mut previous: Option<PathBuf> = None;
    let mut current: Option<PathBuf> = None;
    let mut output = OutputArgs { output: None, format: DiffFormat::Pretty };

    drive_arg_loop(help_path, cursor, global, sources, &mut |event| match event {
        ArgEvent::Long(f) => Ok(ArgHandled::from_bool(try_parse_output_long(f, &mut output)?)),
        ArgEvent::Short(ch, inline, cursor, sources) => Ok(ArgHandled::from_short(
            try_parse_output_short(ch, inline, cursor, &mut output, sources, help_path)?,
        )),
        ArgEvent::Positional(slot) => {
            let tok = slot.take().expect("positional slot populated");
            if previous.is_none() {
                previous = Some(PathBuf::from(tok));
            } else if current.is_none() {
                current = Some(PathBuf::from(tok));
            } else {
                return Err(CliParseError::unknown_os(&tok));
            }
            Ok(ArgHandled::Handled)
        }
    })?;

    let previous = previous.ok_or_else(|| CliParseError::missing_required("<PREVIOUS>"))?;
    let current = current.ok_or_else(|| CliParseError::missing_required("<CURRENT>"))?;
    Ok(DiffArgs { previous, current, output })
}

// =============================================================================
// `config init`
// =============================================================================

fn parse_config_command(
    cursor: &mut Cursor,
    global: &mut GlobalArgs,
    sources: &mut ArgSources,
) -> ParseResult<ConfigArgs> {
    let help_path = &["config"];
    let mut subcmd: Option<&'static str> = None;

    while let Some(tok) = cursor.next_os() {
        if !cursor.after_double_dash
            && let Some(s) = tok.to_str()
        {
            if s == "--" {
                return Err(CliParseError::unknown("--"));
            }
            if s.starts_with("--") {
                let (name, inline) = split_long(s);
                let mut f = LongFlag { cursor, name, inline, sources, help_path };
                if try_parse_global_long(&mut f, global)? {
                    continue;
                }
                return Err(CliParseError::unknown(name));
            }
            if s.starts_with('-') && s.len() > 1 {
                parse_short_cluster_global(s, cursor, global, sources, help_path)?;
                continue;
            }
            if s == "help" {
                return match cursor.next_os().and_then(|o| o.into_string().ok()) {
                    Some(sub) => {
                        if let Some(canon) = canonical_config_subcommand(&sub) {
                            Err(CliParseError::help(&["config", canon], true))
                        } else {
                            Err(CliParseError::unknown_subcommand(&sub))
                        }
                    }
                    None => Err(CliParseError::help(&["config"], true)),
                };
            }
            let Some(canon) = canonical_config_subcommand(s) else {
                return Err(CliParseError::unknown_subcommand(s));
            };
            subcmd = Some(canon);
            break;
        }
        return Err(CliParseError::invalid_utf8("config subcommand"));
    }

    let Some("init") = subcmd else {
        return Err(CliParseError::missing_subcommand(&["config"]));
    };

    let sub_help = &["config", "init"];
    let mut init = ConfigInitArgs { out: None, force: false, scan_args: default_scan_args() };
    let mut rule_overridden = false;

    drive_arg_loop(sub_help, cursor, global, sources, &mut |event| match event {
        ArgEvent::Long(f) => match f.name {
            "--out" => {
                f.apply(FlagTarget::OptPath(&mut init.out, ""))?;
                Ok(ArgHandled::Handled)
            }
            "--force" => {
                f.apply(FlagTarget::Bool(&mut init.force, ""))?;
                Ok(ArgHandled::Handled)
            }
            _ => Ok(ArgHandled::from_bool(try_parse_scan_long(
                f,
                &mut init.scan_args,
                &mut rule_overridden,
                true,
            )?)),
        },
        ArgEvent::Short(ch, inline, cursor, sources) => Ok(ArgHandled::from_short(
            try_parse_scan_short(ch, inline, cursor, &mut init.scan_args, sources, sub_help)?,
        )),
        ArgEvent::Positional(slot) => {
            init.scan_args
                .input_specifier_args
                .path_inputs
                .push(PathBuf::from(slot.take().expect("positional slot populated")));
            Ok(ArgHandled::Handled)
        }
    })?;

    apply_scan_env_vars(&mut init.scan_args, sources);
    validate_scan_args(&init.scan_args, sources)?;
    Ok(ConfigArgs { command: ConfigSubcommand::Init(init) })
}

// Keep `Duration` import used in all feature configs.
const _: Duration = DEFAULT_RULE_CACHE_MAX_AGE;

#[cfg(test)]
mod tests {
    use super::parse_cli_from;

    #[test]
    fn rejects_double_dash_before_subcommand() {
        for args in [
            vec!["kingfisher", "--", "scan"],
            vec!["kingfisher", "rules", "--", "list"],
            vec!["kingfisher", "config", "--", "init"],
        ] {
            let err = parse_cli_from(args).expect_err("`--` before subcommand must fail");
            assert!(err.to_string().contains("--"), "expected unknown `--` error, got: {err}");
        }
    }

    #[test]
    fn rejects_rule_spec_flags_before_prune_cache() {
        let err =
            parse_cli_from(["kingfisher", "rules", "--rules-path", "custom.yml", "prune-cache"])
                .expect_err("`rules --rules-path ... prune-cache` must fail");
        assert!(err.to_string().contains("prune-cache"), "expected prune-cache error, got: {err}");
    }
}

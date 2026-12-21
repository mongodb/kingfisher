use std::path::PathBuf;

use clap::{Args, ValueHint};
use tracing::warn;
use url::Url;

use crate::{
    cli::commands::{
        azure::AzureRepoType,
        bitbucket::{BitbucketAuthArgs, BitbucketRepoType},
        gitea::GiteaRepoType,
        github::{GitCloneMode, GitHistoryMode, GitHubRepoType},
        gitlab::GitLabRepoType,
    },
    git_url::GitUrl,
};

const DEFAULT_GITHUB_API_URL: &str = "https://api.github.com/";
const DEFAULT_GITLAB_API_URL: &str = "https://gitlab.com/";
const DEFAULT_GITEA_API_URL: &str = "https://gitea.com/api/v1/";
const DEFAULT_BITBUCKET_API_URL: &str = "https://api.bitbucket.org/2.0/";
const DEFAULT_AZURE_BASE_URL: &str = "https://dev.azure.com/";
const DEFAULT_SLACK_API_URL: &str = "https://slack.com/api/";
const DEFAULT_TEAMS_API_URL: &str = "https://graph.microsoft.com/";
const DEFAULT_POSTMAN_API_URL: &str = "https://api.getpostman.com/";

// -----------------------------------------------------------------------------
// Inputs
// -----------------------------------------------------------------------------
#[derive(Args, Debug, Clone)]
#[command(group(
    clap::ArgGroup::new("jira_selection")
        .args(["jql", "jira_walk_projects"])
        .multiple(true)
))]
pub struct InputSpecifierArgs {
    /// Scan a file, directory, local Git repository, or HTTP(S)/SSH repository URL
    #[arg(num_args = 0.., value_hint = ValueHint::AnyPath)]
    pub path_inputs: Vec<PathBuf>,

    /// Deprecated: clone an HTTP(S) or SSH repository URL. Prefer positional targets.
    /// SSH accepts ssh:// or git@host:path and requires OpenSSH with configured keys/agent.
    #[arg(long = "git-url", value_hint = ValueHint::Url)]
    pub git_url: Vec<GitUrl>,

    /// Parent directory for cloned Git repositories and scan artifacts
    #[arg(long = "git-clone-dir", value_hint = ValueHint::DirPath, help_heading = "Git Options")]
    pub git_clone_dir: Option<PathBuf>,

    /// Keep cloned Git repositories on disk after the scan completes
    #[arg(long = "keep-clones", default_value_t = false, help_heading = "Git Options")]
    pub keep_clones: bool,

    /// Limit the number of GitHub/GitLab repositories cloned during enumeration
    #[arg(long = "repo-clone-limit", value_name = "COUNT")]
    pub repo_clone_limit: Option<usize>,

    /// Include contributor repositories when scanning GitHub or GitLab git URLs
    #[arg(long = "include-contributors", default_value_t = false)]
    pub include_contributors: bool,

    // Hidden legacy provider flags (kept for backward compatibility; prefer `scan <provider>`).
    #[arg(long, hide = true)]
    pub github_user: Vec<String>,

    /// Include public gists when enumerating GitHub users.
    #[arg(skip)]
    pub github_include_gists: bool,

    #[arg(long, alias = "github-org", hide = true)]
    pub github_organization: Vec<String>,

    #[arg(
        long = "github-exclude",
        alias = "github-exclude-repo",
        value_name = "OWNER/REPO",
        hide = true
    )]
    pub github_exclude: Vec<String>,

    #[arg(long, alias = "all-github-orgs", requires = "github_api_url", hide = true)]
    pub all_github_organizations: bool,

    #[arg(long, alias = "api-url", default_value = DEFAULT_GITHUB_API_URL, hide = true)]
    pub github_api_url: Url,

    #[arg(long, default_value_t = GitHubRepoType::Source, hide = true)]
    pub github_repo_type: GitHubRepoType,

    /// Scan public GitHub events for these users.
    #[arg(skip)]
    pub github_event_user: Vec<String>,

    /// Look back this many hours when scanning public GitHub events.
    #[arg(skip)]
    pub github_event_lookback_hours: u64,

    // GitLab Options
    #[arg(long, hide = true)]
    pub gitlab_user: Vec<String>,

    /// Include snippets when enumerating GitLab sources.
    #[arg(skip)]
    pub gitlab_include_snippets: bool,

    #[arg(long, alias = "gitlab-group", hide = true)]
    pub gitlab_group: Vec<String>,

    #[arg(
        long = "gitlab-exclude",
        alias = "gitlab-exclude-project",
        alias = "gitlab-exclude-repo",
        value_name = "GROUP/PROJECT",
        hide = true
    )]
    pub gitlab_exclude: Vec<String>,

    #[arg(long, alias = "all-gitlab-groups", requires = "gitlab_api_url", hide = true)]
    pub all_gitlab_groups: bool,

    #[arg(long, alias = "gitlab-api-url", default_value = DEFAULT_GITLAB_API_URL, hide = true)]
    pub gitlab_api_url: Url,

    #[arg(long, default_value_t = GitLabRepoType::All, hide = true)]
    pub gitlab_repo_type: GitLabRepoType,

    #[arg(long, alias = "include-subgroups", hide = true)]
    pub gitlab_include_subgroups: bool,

    // Hugging Face Options
    #[arg(long = "huggingface-user", hide = true)]
    pub huggingface_user: Vec<String>,

    #[arg(long = "huggingface-organization", alias = "huggingface-org", hide = true)]
    pub huggingface_organization: Vec<String>,

    #[arg(long = "huggingface-model", hide = true)]
    pub huggingface_model: Vec<String>,

    #[arg(long = "huggingface-dataset", hide = true)]
    pub huggingface_dataset: Vec<String>,

    #[arg(long = "huggingface-space", hide = true)]
    pub huggingface_space: Vec<String>,

    #[arg(long = "huggingface-bucket", alias = "hf-bucket", hide = true)]
    pub huggingface_bucket: Vec<String>,

    #[arg(long = "huggingface-exclude", value_name = "IDENTIFIER", hide = true)]
    pub huggingface_exclude: Vec<String>,

    // Gitea Options
    #[arg(long, hide = true)]
    pub gitea_user: Vec<String>,

    #[arg(long, alias = "gitea-org", hide = true)]
    pub gitea_organization: Vec<String>,

    #[arg(
        long = "gitea-exclude",
        alias = "gitea-exclude-repo",
        value_name = "OWNER/REPO",
        hide = true
    )]
    pub gitea_exclude: Vec<String>,

    #[arg(long, alias = "all-gitea-orgs", hide = true)]
    pub all_gitea_organizations: bool,

    #[arg(long, alias = "gitea-api-url", default_value = DEFAULT_GITEA_API_URL, hide = true)]
    pub gitea_api_url: Url,

    #[arg(long, default_value_t = GiteaRepoType::Source, hide = true)]
    pub gitea_repo_type: GiteaRepoType,

    // Bitbucket Options
    #[arg(long, hide = true)]
    pub bitbucket_user: Vec<String>,

    /// Include snippets when enumerating Bitbucket sources.
    #[arg(skip)]
    pub bitbucket_include_snippets: bool,

    #[arg(long, alias = "bitbucket-workspace", alias = "bitbucket-team", hide = true)]
    pub bitbucket_workspace: Vec<String>,

    #[arg(long, alias = "bitbucket-project", hide = true)]
    pub bitbucket_project: Vec<String>,

    #[arg(long = "bitbucket-exclude", value_name = "OWNER/REPO", hide = true)]
    pub bitbucket_exclude: Vec<String>,

    #[arg(long, alias = "all-bitbucket-workspaces", requires = "bitbucket_api_url", hide = true)]
    pub all_bitbucket_workspaces: bool,

    #[arg(long, default_value = DEFAULT_BITBUCKET_API_URL, hide = true)]
    pub bitbucket_api_url: Url,

    #[arg(long, default_value_t = BitbucketRepoType::Source, hide = true)]
    pub bitbucket_repo_type: BitbucketRepoType,

    #[command(flatten)]
    pub bitbucket_auth: BitbucketAuthArgs,

    // Azure DevOps Options
    #[arg(long = "azure-organization", hide = true)]
    pub azure_organization: Vec<String>,

    #[arg(long = "azure-project", value_name = "ORGANIZATION/PROJECT", hide = true)]
    pub azure_project: Vec<String>,

    #[arg(
        long = "azure-exclude",
        alias = "azure-exclude-repo",
        value_name = "ORGANIZATION/PROJECT/REPOSITORY",
        hide = true
    )]
    pub azure_exclude: Vec<String>,

    #[arg(long = "all-azure-projects", hide = true)]
    pub all_azure_projects: bool,

    #[arg(long = "azure-base-url", default_value = DEFAULT_AZURE_BASE_URL, hide = true)]
    pub azure_base_url: Url,

    #[arg(long = "azure-repo-type", default_value_t = AzureRepoType::Source, hide = true)]
    pub azure_repo_type: AzureRepoType,

    // Jira / Confluence / Slack / Teams / Postman / Object storage / Docker legacy flags
    #[arg(long, requires = "jira_selection", hide = true)]
    pub jira_url: Option<Url>,

    #[arg(long, requires = "jira_url", hide = true)]
    pub jql: Option<String>,

    #[arg(long = "jira-include-comments", requires = "jira_url", hide = true)]
    pub jira_include_comments: bool,

    #[arg(long = "jira-include-changelog", requires = "jira_url", hide = true)]
    pub jira_include_changelog: bool,

    #[arg(long = "jira-include-attachments", requires = "jira_url", hide = true)]
    pub jira_include_attachments: bool,

    #[arg(long = "jira-include-project-properties", requires = "jira_url", hide = true)]
    pub jira_include_project_properties: bool,

    #[arg(long = "jira-walk-project", requires = "jira_url", hide = true)]
    pub jira_walk_projects: Vec<String>,

    #[arg(long = "jira-max-issue-number", requires = "jira_walk_projects", hide = true)]
    pub jira_max_issue_number: Option<u64>,

    #[arg(long, requires = "cql", hide = true)]
    pub confluence_url: Option<Url>,

    #[arg(long, requires = "confluence_url", hide = true)]
    pub cql: Option<String>,

    /// Extra Confluence content to fetch for each page; set by `scan confluence`.
    #[arg(skip)]
    pub confluence_options: crate::confluence::ConfluenceFetchOptions,

    #[arg(long, hide = true)]
    pub slack_query: Option<String>,

    #[arg(long, default_value = DEFAULT_SLACK_API_URL, hide = true)]
    pub slack_api_url: Url,

    #[arg(long, hide = true)]
    pub teams_query: Option<String>,

    #[arg(long, default_value = DEFAULT_TEAMS_API_URL, hide = true)]
    pub teams_api_url: Url,

    #[arg(long = "postman-workspace", value_name = "ID_OR_URL", hide = true)]
    pub postman_workspaces: Vec<String>,

    #[arg(long = "postman-collection", value_name = "UID_OR_URL", hide = true)]
    pub postman_collections: Vec<String>,

    #[arg(long = "postman-environment", value_name = "UID", hide = true)]
    pub postman_environments: Vec<String>,

    #[arg(
        long = "postman-all",
        hide = true,
        conflicts_with_all = ["postman_workspaces", "postman_collections", "postman_environments"],
    )]
    pub postman_all: bool,

    #[arg(long = "postman-include-mocks-monitors", hide = true)]
    pub postman_include_mocks_monitors: bool,

    #[arg(long = "postman-api-url", default_value = DEFAULT_POSTMAN_API_URL, hide = true)]
    pub postman_api_url: Url,

    #[arg(long, default_value_t = 100, hide = true)]
    pub max_results: usize,

    #[arg(long, hide = true)]
    pub s3_bucket: Option<String>,

    #[arg(long, requires = "s3_bucket", hide = true)]
    pub s3_prefix: Option<String>,

    /// Optional bucket listing checkpoints and content cache
    #[arg(skip)]
    pub object_cache_dir: Option<PathBuf>,

    #[arg(long, requires = "s3_bucket", hide = true)]
    pub role_arn: Option<String>,

    #[arg(long, requires = "s3_bucket", hide = true)]
    pub aws_local_profile: Option<String>,

    #[arg(long, hide = true)]
    pub gcs_bucket: Option<String>,

    #[arg(long, requires = "gcs_bucket", hide = true)]
    pub gcs_prefix: Option<String>,

    #[arg(long, requires = "gcs_bucket", hide = true)]
    pub gcs_service_account: Option<PathBuf>,

    /// Azure Blob Storage container URL
    #[arg(skip)]
    pub azure_blob: Option<Url>,

    #[arg(long = "docker-image", hide = true)]
    pub docker_image: Vec<String>,

    /// Docker image archives provided by the docker subcommand
    #[arg(skip)]
    pub docker_archive: Vec<PathBuf>,

    /// Select how to clone Git repositories
    #[arg(long, default_value_t=GitCloneMode::Bare, alias="git-clone-mode")]
    pub git_clone: GitCloneMode,

    /// Scan full Git history (restricted to --branch when set), or only the selected
    /// snapshot/working tree with "none". --since-commit bounds the history range;
    /// staged and branch-root options retain their diff scope.
    #[arg(long, default_value_t=GitHistoryMode::Full)]
    pub git_history: GitHistoryMode,

    /// Include detailed Git commit context (author, committer and date) for findings.
    /// Set to 'false' to omit those details; repository links, commit IDs and file paths remain.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set, help_heading = "Git Options")]
    pub commit_metadata: bool,

    /// Also scan repository host artifacts like issues, wikis, and gists/snippets
    #[arg(long, help_heading = "Git Options")]
    pub repo_artifacts: bool,

    /// Enable or disable scanning nested git repositories
    #[arg(long, default_value_t = true)]
    pub scan_nested_repos: bool,

    /// Scan commits reachable from all refs and HEAD (or only --branch when set),
    /// excluding this ref and its ancestors. With --git-history none, scan only
    /// the net tree diff to --branch (default HEAD) instead.
    #[arg(long = "since-commit", value_name = "GIT-REF", help_heading = "Git Options")]
    pub since_commit: Option<String>,

    /// Scan Git commits from the last N whole hours, using committer timestamps.
    /// Walk all refs and HEAD unless --branch is set. Requires --git-history full.
    #[arg(
        long, value_name = "HOURS", help_heading = "Git Options",
        value_parser = clap::value_parser!(u32).range(1..),
        conflicts_with_all = ["since_commit", "staged", "branch_root", "branch_root_commit"]
    )]
    pub since_hours: Option<u32>,

    /// Inclusive Unix timestamp bounds, fixed once at scan start for every repository.
    #[arg(skip)]
    pub history_time_range: Option<(i64, i64)>,

    /// Scan only staged changes by synthesizing a temporary commit and diffing it
    /// against the current HEAD (or an empty tree when no commits exist).
    #[arg(
        long,
        help_heading = "Git Options",
        conflicts_with = "branch_root",
        conflicts_with = "branch_root_commit"
    )]
    pub staged: bool,

    /// Branch, tag, or commit whose reachable history to scan or to compare against.
    /// Use --git-history none to scan only its snapshot. Diff comparisons default to HEAD.
    #[arg(
        long,
        value_name = "GIT-REF",
        help_heading = "Git Options",
        alias = "ref",
        visible_alias = "ref"
    )]
    pub branch: Option<String>,

    /// Treat the `--branch` commit or ref as the inclusive root for the scan.
    ///
    /// When enabled, Kingfisher diffs from the parent of the selected commit
    /// through the current HEAD of the repository, ensuring the chosen commit
    /// and every descendant is scanned exactly once. Providing
    /// `--branch-root-commit` will also enable this behaviour automatically.
    #[arg(
        long = "branch-root",
        help_heading = "Git Options",
        requires = "branch",
        conflicts_with = "since_commit",
        action = clap::ArgAction::SetTrue
    )]
    pub branch_root: bool,

    /// Explicit commit or ref to use as the inclusive branch root. Supplying
    /// this flag implicitly enables branch-root scanning even if `--branch-root`
    /// is omitted.
    #[arg(
        long = "branch-root-commit",
        value_name = "GIT-REF",
        help_heading = "Git Options",
        conflicts_with = "since_commit"
    )]
    pub branch_root_commit: Option<String>,
}

impl InputSpecifierArgs {
    /// Resolve a recent-history window for callers that bypass the scan runner.
    /// The runner stores this once so all repositories share the same window.
    pub fn resolved_history_time_range(&self) -> Option<(i64, i64)> {
        self.history_time_range.or_else(|| {
            self.since_hours.map(|hours| {
                let end = jiff::Timestamp::now().as_second();
                (end - i64::from(hours) * 3600, end)
            })
        })
    }

    /// Whether provider selectors can discover repositories incrementally.
    pub fn has_repository_discovery(&self) -> bool {
        !self.github_user.is_empty()
            || !self.github_organization.is_empty()
            || self.all_github_organizations
            || !self.gitlab_user.is_empty()
            || !self.gitlab_group.is_empty()
            || self.all_gitlab_groups
            || !self.gitea_user.is_empty()
            || !self.gitea_organization.is_empty()
            || self.all_gitea_organizations
            || !self.huggingface_user.is_empty()
            || !self.huggingface_organization.is_empty()
            || !self.huggingface_model.is_empty()
            || !self.huggingface_dataset.is_empty()
            || !self.huggingface_space.is_empty()
            || !self.bitbucket_user.is_empty()
            || !self.bitbucket_workspace.is_empty()
            || !self.bitbucket_project.is_empty()
            || self.all_bitbucket_workspaces
            || !self.azure_organization.is_empty()
            || !self.azure_project.is_empty()
            || self.all_azure_projects
    }

    /// Return true when any non-local scan source has been configured.
    pub fn has_non_local_inputs(&self) -> bool {
        !self.git_url.is_empty()
            || self.has_repository_discovery()
            || !self.github_event_user.is_empty()
            || !self.huggingface_bucket.is_empty()
            || self.has_artifact_sources()
            || self.s3_bucket.is_some()
            || self.gcs_bucket.is_some()
            || self.azure_blob.is_some()
    }

    /// Return true when any scan input has been specified.
    pub fn has_any_input(&self) -> bool {
        !self.path_inputs.is_empty()
            || !self.git_url.is_empty()
            || self.has_repository_discovery()
            || !self.github_event_user.is_empty()
            || !self.huggingface_bucket.is_empty()
            || self.jira_url.is_some()
            || self.confluence_url.is_some()
            || self.slack_query.is_some()
            || self.teams_query.is_some()
            || !self.postman_workspaces.is_empty()
            || !self.postman_collections.is_empty()
            || !self.postman_environments.is_empty()
            || self.postman_all
            || self.s3_bucket.is_some()
            || self.gcs_bucket.is_some()
            || self.azure_blob.is_some()
            || !self.docker_image.is_empty()
            || !self.docker_archive.is_empty()
    }

    /// Return true when any flag has been set that schedules artifact
    /// fetching (issues/PRs/wikis, Jira, Confluence, Slack, Teams, Postman,
    /// or Docker images). Used by the scan runner to decide whether the
    /// "no inputs" guard should bail out, since artifact dirs arrive via
    /// the streaming scan channel rather than via `input_roots`.
    pub fn has_artifact_sources(&self) -> bool {
        self.repo_artifacts
            || self.jira_url.is_some()
            || self.confluence_url.is_some()
            || self.slack_query.is_some()
            || self.teams_query.is_some()
            || !self.postman_workspaces.is_empty()
            || !self.postman_collections.is_empty()
            || !self.postman_environments.is_empty()
            || self.postman_all
            || !self.docker_image.is_empty()
            || !self.docker_archive.is_empty()
    }

    /// Emit deprecation warnings for legacy top-level provider flags.
    pub fn emit_deprecated_warnings(&self, used_legacy_git_url_flag: bool) {
        if used_legacy_git_url_flag {
            warn_deprecated_provider(
                "Git URL",
                "Passing repository URLs with `--git-url` is deprecated. Pass the URL as a positional scan target instead, e.g. `kingfisher scan github.com/org/repo`.",
            );
        }

        if self.using_legacy_github_flags() {
            warn_deprecated_provider(
                "GitHub",
                "Use `kingfisher scan github …` instead of the legacy `--github-*` flags.",
            );
        }

        if self.using_legacy_gitlab_flags() {
            warn_deprecated_provider(
                "GitLab",
                "Use `kingfisher scan gitlab …` instead of the legacy `--gitlab-*` flags.",
            );
        }

        if self.using_legacy_gitea_flags() {
            warn_deprecated_provider(
                "Gitea",
                "Use `kingfisher scan gitea …` instead of the legacy `--gitea-*` flags.",
            );
        }

        if self.using_legacy_bitbucket_flags() {
            warn_deprecated_provider(
                "Bitbucket",
                "Use `kingfisher scan bitbucket …` instead of the legacy `--bitbucket-*` flags.",
            );
        }

        if self.using_legacy_azure_flags() {
            warn_deprecated_provider(
                "Azure DevOps",
                "Use `kingfisher scan azure …` instead of the legacy `--azure-*` flags.",
            );
        }

        if self.using_legacy_huggingface_flags() {
            warn_deprecated_provider(
                "Hugging Face",
                "Use `kingfisher scan huggingface …` instead of the legacy `--huggingface-*` flags.",
            );
        }

        if self.slack_query.is_some() || self.slack_api_url.as_str() != DEFAULT_SLACK_API_URL {
            warn_deprecated_provider(
                "Slack",
                "Use `kingfisher scan slack …` instead of the legacy `--slack-*` flags.",
            );
        }

        if self.teams_query.is_some() || self.teams_api_url.as_str() != DEFAULT_TEAMS_API_URL {
            warn_deprecated_provider(
                "Microsoft Teams",
                "Use `kingfisher scan teams …` instead of the legacy `--teams-*` flags.",
            );
        }

        if self.jira_url.is_some() || self.jql.is_some() || !self.jira_walk_projects.is_empty() {
            warn_deprecated_provider(
                "Jira",
                "Use `kingfisher scan jira …` instead of the legacy `--jira-*` flags.",
            );
        }

        if self.confluence_url.is_some() || self.cql.is_some() {
            warn_deprecated_provider(
                "Confluence",
                "Use `kingfisher scan confluence …` instead of the legacy `--confluence-*` flags.",
            );
        }

        if self.using_legacy_s3_flags() {
            warn_deprecated_provider(
                "Amazon S3",
                "Use `kingfisher scan s3 …` instead of the legacy `--s3-*` flags.",
            );
        }

        if self.using_legacy_gcs_flags() {
            warn_deprecated_provider(
                "Google Cloud Storage",
                "Use `kingfisher scan gcs …` instead of the legacy `--gcs-*` flags.",
            );
        }

        if !self.docker_image.is_empty() {
            warn_deprecated_provider(
                "Docker",
                "Use `kingfisher scan docker …` instead of the legacy `--docker-image` flag.",
            );
        }
    }

    fn using_legacy_github_flags(&self) -> bool {
        !self.github_user.is_empty()
            || !self.github_organization.is_empty()
            || !self.github_exclude.is_empty()
            || self.all_github_organizations
            || self.github_repo_type != GitHubRepoType::Source
            || self.github_api_url.as_str() != DEFAULT_GITHUB_API_URL
    }

    fn using_legacy_gitlab_flags(&self) -> bool {
        !self.gitlab_user.is_empty()
            || !self.gitlab_group.is_empty()
            || !self.gitlab_exclude.is_empty()
            || self.all_gitlab_groups
            || self.gitlab_include_subgroups
            || self.gitlab_repo_type != GitLabRepoType::All
            || self.gitlab_api_url.as_str() != DEFAULT_GITLAB_API_URL
    }

    fn using_legacy_gitea_flags(&self) -> bool {
        !self.gitea_user.is_empty()
            || !self.gitea_organization.is_empty()
            || !self.gitea_exclude.is_empty()
            || self.all_gitea_organizations
            || self.gitea_repo_type != GiteaRepoType::Source
            || self.gitea_api_url.as_str() != DEFAULT_GITEA_API_URL
    }

    fn using_legacy_bitbucket_flags(&self) -> bool {
        !self.bitbucket_user.is_empty()
            || !self.bitbucket_workspace.is_empty()
            || !self.bitbucket_project.is_empty()
            || !self.bitbucket_exclude.is_empty()
            || self.all_bitbucket_workspaces
            || self.bitbucket_repo_type != BitbucketRepoType::Source
            || self.bitbucket_api_url.as_str() != DEFAULT_BITBUCKET_API_URL
    }

    fn using_legacy_azure_flags(&self) -> bool {
        !self.azure_organization.is_empty()
            || !self.azure_project.is_empty()
            || !self.azure_exclude.is_empty()
            || self.all_azure_projects
            || self.azure_repo_type != AzureRepoType::Source
            || self.azure_base_url.as_str() != DEFAULT_AZURE_BASE_URL
    }

    fn using_legacy_huggingface_flags(&self) -> bool {
        !self.huggingface_user.is_empty()
            || !self.huggingface_organization.is_empty()
            || !self.huggingface_model.is_empty()
            || !self.huggingface_dataset.is_empty()
            || !self.huggingface_space.is_empty()
            || !self.huggingface_bucket.is_empty()
            || !self.huggingface_exclude.is_empty()
    }

    fn using_legacy_s3_flags(&self) -> bool {
        self.s3_bucket.is_some()
            || self.s3_prefix.is_some()
            || self.role_arn.is_some()
            || self.aws_local_profile.is_some()
    }

    fn using_legacy_gcs_flags(&self) -> bool {
        self.gcs_bucket.is_some() || self.gcs_prefix.is_some() || self.gcs_service_account.is_some()
    }
}

fn warn_deprecated_provider(provider: &str, guidance: &str) {
    warn!(
        "{provider} legacy scan flags are deprecated and will be removed in a future release. {guidance}",
        provider = provider,
        guidance = guidance
    );
}

// -----------------------------------------------------------------------------
// Content Filtering
// -----------------------------------------------------------------------------
#[derive(Args, Debug, Clone)]
pub struct ContentFilteringArgs {
    #[command(flatten)]
    pub path_selection: crate::path_selection::PathSelection,
    /// Ignore files and Git history blobs larger than the given size in MB (0 = unlimited)
    #[arg(
        global = true,
        long = "max-file-size",
        visible_alias = "max-filesize",      // also show in --help
        default_value_t = 256.0,
        value_parser = parse_max_file_size,
        value_name = "MB"
    )]
    pub max_file_size_mb: f64,

    /// Disable scan content-size, depth, and count limits. Overrides individual content limits.
    /// Network, subprocess, and repository timeouts remain enabled, along with concurrency,
    /// rate limits, exclusions, and extraction path checks.
    #[arg(global = true, long, default_value_t = false)]
    pub no_limits: bool,

    /// Skip any file or directory whose path matches this glob pattern. Multiple
    /// patterns may be provided by repeating the flag.
    #[arg(global = true, long, value_name = "PATTERN")]
    pub exclude: Vec<String>,

    /// Opt-in preset excluding common third-party dependency directories, package
    /// lockfiles, build wrappers, and static media/font assets (such as `node_modules/`,
    /// `vendor/`, `Cargo.lock`, `package-lock.json`, and `*.png`). In Git scans,
    /// blobs appearing exclusively under excluded paths are pruned before prepass
    /// inflation and scanning.
    #[arg(global = true, long = "exclude-vendor", default_value_t = false)]
    pub exclude_vendor: bool,

    /// Disable archive and SQLite, Python bytecode, and PDF text extraction
    #[arg(global = true, long = "no-extract-archives", default_value_t = false)]
    pub no_extract_archives: bool,

    /// Maximum allowed depth for extracting nested archives (0 = unlimited)
    #[arg(global = true, long = "extraction-depth", default_value_t = 2, value_parser = clap::value_parser!(usize))]
    pub extraction_depth: usize,

    /// Only scan local files modified after this timestamp (requires --git-history none).
    /// Accepts RFC 3339 / ISO 8601 timestamps (e.g. 2026-04-01T12:00:00Z, 2026-04-01)
    /// or Unix epoch seconds (e.g. 1775044800). Naive dates and timestamps use UTC.
    /// Checked via filesystem metadata before opening files.
    #[arg(
        global = true,
        long = "modified-after",
        value_name = "TIMESTAMP",
        value_parser = parse_modified_after
    )]
    pub modified_after: Option<jiff::Timestamp>,

    /// If true, do NOT scan binary files
    #[arg(global = true, long = "no-binary", default_value_t = false)]
    pub no_binary: bool,
}

/// Curated opt-in preset for `--exclude-vendor`: third-party dependency trees,
/// package lockfiles, wrapper scripts, and static media/font assets.
pub const VENDOR_EXCLUDE_PATTERNS: &[&str] = &[
    // Dependency & virtual environment directories
    "node_modules/",
    "bower_components/",
    "vendor/",
    "third_party/",
    "third-party/",
    "Pods/",
    ".venv/",
    "venv/",
    "virtualenv/",
    "__pycache__/",
    // Package lockfiles & build wrappers
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "deno.lock",
    "Cargo.lock",
    "go.sum",
    "go.work.sum",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "Gemfile.lock",
    "composer.lock",
    "gradle.lockfile",
    "Podfile.lock",
    "Package.resolved",
    "flake.lock",
    "gradlew",
    "gradlew.bat",
    "mvnw",
    "mvnw.cmd",
    // Static binary images & fonts
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.bmp",
    "*.ico",
    "*.webp",
    "*.tif",
    "*.tiff",
    "*.woff",
    "*.woff2",
    "*.ttf",
    "*.otf",
    "*.eot",
];

impl ContentFilteringArgs {
    /// Effective `--exclude` patterns, appending `VENDOR_EXCLUDE_PATTERNS` when
    /// `--exclude-vendor` is enabled.
    pub fn effective_exclude_patterns(&self) -> Vec<String> {
        if !self.exclude_vendor {
            return self.exclude.clone();
        }
        let mut patterns = Vec::with_capacity(self.exclude.len() + VENDOR_EXCLUDE_PATTERNS.len());
        patterns.extend(self.exclude.iter().cloned());
        for &preset in VENDOR_EXCLUDE_PATTERNS {
            if !patterns.iter().any(|existing| existing == preset) {
                patterns.push(preset.to_string());
            }
        }
        patterns
    }

    /// Convert the maximum file size in MB to bytes
    pub fn max_file_size_bytes(&self) -> Option<u64> {
        if self.no_limits || self.max_file_size_mb == 0.0 {
            None
        } else {
            Some((self.max_file_size_mb * 1024.0 * 1024.0) as u64)
        }
    }

    /// Convert the `--modified-after` cutoff into a `SystemTime` for filesystem comparisons.
    pub fn modified_after_system_time(&self) -> Option<std::time::SystemTime> {
        self.modified_after.and_then(datetime_to_system_time)
    }
}

fn parse_max_file_size(value: &str) -> Result<f64, String> {
    let value: f64 = value.parse().map_err(|_| "file size must be a number")?;
    if !value.is_finite() || value < 0.0 {
        return Err("file size must be finite and nonnegative (0 = unlimited)".into());
    }
    Ok(value)
}

/// Convert a UTC `Timestamp` into a `SystemTime` using checked arithmetic so
/// out-of-range values never panic across platforms.
pub fn datetime_to_system_time(dt: jiff::Timestamp) -> Option<std::time::SystemTime> {
    let dur = dt.duration_since(jiff::Timestamp::UNIX_EPOCH);
    if !dur.is_negative() {
        std::time::SystemTime::UNIX_EPOCH.checked_add(dur.unsigned_abs())
    } else {
        std::time::SystemTime::UNIX_EPOCH.checked_sub(dur.unsigned_abs())
    }
}

/// Parse a `--modified-after` timestamp into UTC.
///
/// Supports:
/// - RFC 3339 / ISO 8601 with timezone offset (e.g. `2026-04-01T12:00:00Z`, `2026-04-01T08:00:00-04:00`,
///   `2026-04-01T08:00:00-0400`)
/// - ISO 8601 date-only (`YYYY-MM-DD`, interpreted as `00:00:00Z` UTC)
/// - ISO 8601 naive datetime (`YYYY-MM-DDTHH:MM:SS[.f]` or `YYYY-MM-DD HH:MM:SS[.f]`, interpreted as UTC)
/// - Non-negative Unix epoch seconds (`1775044800` or `1775044800.5`)
pub fn parse_modified_after(raw: &str) -> Result<jiff::Timestamp, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("--modified-after timestamp cannot be empty".into());
    }

    let parsed = parse_modified_after_datetime(s).ok_or_else(|| {
        format!(
            "invalid --modified-after timestamp '{raw}': expected RFC 3339 / ISO 8601 \
             (e.g. 2026-04-01T12:00:00Z or 2026-04-01) or Unix epoch seconds (e.g. 1775044800)"
        )
    })?;

    if datetime_to_system_time(parsed).is_none() {
        return Err(format!(
            "--modified-after timestamp '{raw}' is outside the supported system time range"
        ));
    }

    Ok(parsed)
}

fn parse_modified_after_datetime(s: &str) -> Option<jiff::Timestamp> {
    if let Some(ts) = crate::util::parse_rfc3339_timestamp(s) {
        return Some(ts);
    }

    if let Ok(date) = jiff::fmt::strtime::parse("%Y-%m-%d", s).and_then(|tm| tm.to_date()) {
        return jiff::tz::Offset::UTC.to_timestamp(date.at(0, 0, 0, 0)).ok();
    }

    if let Ok(pieces) = jiff::fmt::temporal::Pieces::parse(s)
        && let Some(time) = pieces.time()
        && pieces.offset().is_none()
        && pieces.time_zone_annotation().is_none()
    {
        return jiff::tz::Offset::UTC.to_timestamp(pieces.date().to_datetime(time)).ok();
    }

    parse_unix_epoch_seconds(s)
}

fn parse_unix_epoch_seconds(s: &str) -> Option<jiff::Timestamp> {
    let (secs_str, frac_str) = match s.split_once('.') {
        Some((secs, frac)) => (secs, Some(frac)),
        None => (s, None),
    };
    if secs_str.is_empty() || !secs_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: i64 = secs_str.parse().ok()?;
    let nanos: i32 = match frac_str {
        None => 0,
        Some(frac) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut scaled = 0i32;
            let mut mult = 100_000_000i32;
            for b in frac.bytes().take(9) {
                scaled += i32::from(b - b'0') * mult;
                mult /= 10;
            }
            scaled
        }
    };
    jiff::Timestamp::new(secs, nanos).ok()
}

impl ContentFilteringArgs {
    pub fn resource_limits(&self) -> crate::limits::ResourceLimits {
        crate::limits::ResourceLimits { unlimited: self.no_limits }
    }

    pub fn archive_depth(&self) -> Option<usize> {
        if self.no_limits || self.extraction_depth == 0 {
            None
        } else {
            Some(self.extraction_depth)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::{SignedDuration, Timestamp, civil::date, tz::Offset};

    fn utc_ts(year: i16, month: i8, day: i8, hour: i8, min: i8, sec: i8) -> Timestamp {
        Offset::UTC.to_timestamp(date(year, month, day).at(hour, min, sec, 0)).unwrap()
    }

    #[test]
    fn parse_modified_after_accepts_supported_formats() {
        let expected = utc_ts(2026, 4, 1, 12, 0, 0);
        assert_eq!(parse_modified_after("2026-04-01T12:00:00Z").unwrap(), expected);
        assert_eq!(parse_modified_after("2026-04-01T08:00:00-04:00").unwrap(), expected);
        assert_eq!(parse_modified_after("2026-04-01T08:00:00-0400").unwrap(), expected);
        assert_eq!(parse_modified_after("2026-04-01 12:00:00Z").unwrap(), expected);
        assert_eq!(parse_modified_after("2026-04-01T12:00:00").unwrap(), expected);
        assert_eq!(parse_modified_after("2026-04-01 12:00:00").unwrap(), expected);
        assert_eq!(parse_modified_after("  2026-04-01T12:00:00Z  ").unwrap(), expected);
        assert_eq!(parse_modified_after(&expected.as_second().to_string()).unwrap(), expected);

        let midnight = utc_ts(2026, 4, 1, 0, 0, 0);
        assert_eq!(parse_modified_after("2026-04-01").unwrap(), midnight);

        let fractional = utc_ts(2026, 4, 1, 12, 0, 0) + SignedDuration::from_millis(500);
        assert_eq!(parse_modified_after("2026-04-01T12:00:00.5Z").unwrap(), fractional);
        assert_eq!(
            parse_modified_after(&format!("{}.5", expected.as_second())).unwrap(),
            fractional
        );
        assert_eq!(parse_modified_after("0").unwrap(), utc_ts(1970, 1, 1, 0, 0, 0));
    }

    #[test]
    fn parse_modified_after_rejects_invalid_inputs() {
        for raw in [
            "",
            "   ",
            "not-a-timestamp",
            "2026-02-30",
            "2026/04/01",
            "-100",
            "1775044800.",
            ".5",
            "1775044800.12.34",
            "9999999999999999999999999999",
        ] {
            assert!(parse_modified_after(raw).is_err(), "expected error for {raw:?}");
        }
    }

    #[test]
    fn datetime_to_system_time_round_trips_post_and_pre_epoch() {
        let base = utc_ts(2026, 4, 1, 12, 0, 0);
        // 100ns-aligned sub-second values round-trip identically on all platforms, including
        // Windows `FILETIME` (100ns resolution).
        let aligned = base + SignedDuration::from_nanos(123_456_700);
        let aligned_st = datetime_to_system_time(aligned).expect("post-epoch fits SystemTime");
        assert_eq!(Timestamp::try_from(aligned_st).unwrap(), aligned);

        let sub_100ns = base + SignedDuration::from_nanos(123_456_789);
        let sub_100ns_st = datetime_to_system_time(sub_100ns).expect("post-epoch fits SystemTime");
        #[cfg(windows)]
        assert_eq!(Timestamp::try_from(sub_100ns_st).unwrap(), aligned);
        #[cfg(not(windows))]
        assert_eq!(Timestamp::try_from(sub_100ns_st).unwrap(), sub_100ns);

        // Pre-epoch values with 100ns-aligned sub-second nanos round-trip whenever supported by
        // the host platform's `SystemTime`.
        let pre = utc_ts(1969, 12, 31, 23, 59, 59) + SignedDuration::from_nanos(250_000_000);
        if let Some(pre_st) = datetime_to_system_time(pre) {
            assert_eq!(Timestamp::try_from(pre_st).unwrap(), pre);
        }
    }

    #[test]
    fn exclude_vendor_expands_preset_and_deduplicates_user_excludes() {
        let mut filtering = ContentFilteringArgs {
            path_selection: Default::default(),
            no_limits: false,
            max_file_size_mb: 256.0,
            extraction_depth: 2,
            no_binary: true,
            no_extract_archives: false,
            exclude: vec!["node_modules/".to_string(), "*.custom".to_string()],
            exclude_vendor: false,
            modified_after: None,
        };
        assert_eq!(
            filtering.effective_exclude_patterns(),
            vec!["node_modules/".to_string(), "*.custom".to_string()]
        );

        filtering.exclude_vendor = true;
        let effective = filtering.effective_exclude_patterns();
        assert!(effective.iter().any(|p| p == "*.custom"));
        assert!(effective.iter().any(|p| p == "package-lock.json"));
        assert_eq!(
            effective.iter().filter(|p| p.as_str() == "node_modules/").count(),
            1,
            "duplicate patterns from --exclude and --exclude-vendor should be deduplicated"
        );

        let globset = crate::input::build_exclude_globset(&effective)
            .expect("valid globset")
            .expect("non-empty globset");
        assert!(globset.is_match("sub/node_modules/a/b.js"));
        assert!(globset.is_match("apps/web/package-lock.json"));
        assert!(globset.is_match("vendor/pkg/file.go"));
        assert!(globset.is_match("assets/img/logo.png"));
        assert!(!globset.is_match("assets/img/diagram.svg"));
        assert!(!VENDOR_EXCLUDE_PATTERNS.contains(&"*.svg"));
        assert!(!globset.is_match("src/main.rs"));
    }
}

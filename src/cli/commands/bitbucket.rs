use kingfisher_core::url::Url;

use crate::cli::commands::output::OutputArgs;

#[derive(Debug, Clone, Default)]
pub struct BitbucketAuthArgs {
    /// Bitbucket credentials are sourced from KF_BITBUCKET_* environment variables.
    _env_only: (),
}

/// Top-level Bitbucket command group
#[derive(Debug)]
pub struct BitbucketArgs {
    pub command: BitbucketCommand,

    /// Override Bitbucket API URL (Cloud or self-hosted)
    pub bitbucket_api_url: Url,
}

#[derive(Debug)]
pub enum BitbucketCommand {
    /// Interact with Bitbucket repositories
    Repos(BitbucketReposCommand),
}

#[derive(Debug)]
pub enum BitbucketReposCommand {
    /// List repositories for users, workspaces, or projects
    List(BitbucketReposListArgs),
}

#[derive(Debug, Clone)]
pub struct BitbucketReposListArgs {
    pub repo_specifiers: BitbucketRepoSpecifiers,

    pub output_args: OutputArgs<BitbucketOutputFormat>,

    pub auth: BitbucketAuthArgs,
}

#[derive(Debug, Clone)]
pub struct BitbucketRepoSpecifiers {
    /// Repositories belonging to these users
    pub user: Vec<String>,

    /// Include accessible workspace snippets (Bitbucket Cloud only)
    pub include_snippets: bool,

    /// Repositories belonging to these workspaces or teams
    pub workspace: Vec<String>,

    /// Repositories belonging to these Bitbucket Server projects
    pub project: Vec<String>,

    /// Skip specific repositories during enumeration (format: owner/repo)
    pub exclude_repos: Vec<String>,

    /// Enumerate all accessible workspaces or projects
    pub all_workspaces: bool,

    /// Filter repositories by type
    pub repo_type: BitbucketRepoType,
}

impl BitbucketRepoSpecifiers {
    pub fn is_empty(&self) -> bool {
        self.user.is_empty()
            && self.workspace.is_empty()
            && self.project.is_empty()
            && !self.all_workspaces
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BitbucketRepoType {
    /// Source repositories (exclude forks)
    Source,
    /// Fork repositories only
    Fork,
    /// All repositories (source and forks)
    All,
}

crate::cli::impl_cli_enum!(BitbucketRepoType {
    Source => "source",
    Fork => "fork" | "forks",
    All => "all",
});

pub type BitbucketOutputFormat = crate::cli::commands::output::GitHubOutputFormat;

impl From<BitbucketRepoType> for crate::bitbucket::RepoType {
    fn from(value: BitbucketRepoType) -> Self {
        match value {
            BitbucketRepoType::All => crate::bitbucket::RepoType::All,
            BitbucketRepoType::Source => crate::bitbucket::RepoType::Source,
            BitbucketRepoType::Fork => crate::bitbucket::RepoType::Fork,
        }
    }
}

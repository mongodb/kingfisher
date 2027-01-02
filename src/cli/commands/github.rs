use kingfisher_core::url::Url;

use crate::cli::commands::output::OutputArgs;

/// Top-level GitHub command group
#[derive(Debug)]
pub struct GitHubArgs {
    pub command: GitHubCommand,

    /// Override GitHub API URL (e.g. Enterprise)
    pub github_api_url: Url,
}

#[derive(Debug)]
pub enum GitHubCommand {
    /// Interact with GitHub repositories
    Repos(GitHubReposCommand),
}

#[derive(Debug)]
pub enum GitHubReposCommand {
    /// List repositories for a user or organization
    List(GitHubReposListArgs),
}

/// `kingfisher github repos`
#[derive(Debug, Clone)]
pub struct GitHubReposListArgs {
    pub repo_specifiers: GitHubRepoSpecifiers,

    pub output_args: OutputArgs<GitHubOutputFormat>,
}

/// Options for selecting GitHub repos
#[derive(Debug, Clone)]
pub struct GitHubRepoSpecifiers {
    /// Repositories belonging to these users
    pub user: Vec<String>,

    /// Include public gists belonging to the specified users
    pub include_gists: bool,

    /// Repositories belonging to these organizations
    pub organization: Vec<String>,

    /// Skip specific repositories when enumerating GitHub sources (format: owner/repo)
    pub exclude_repos: Vec<String>,

    /// Repositories for all organizations (Enterprise only)
    pub all_organizations: bool,

    /// Filter by repository type
    pub repo_type: GitHubRepoType,
}

impl GitHubRepoSpecifiers {
    /// Check if no GitHub sources are specified
    pub fn is_empty(&self) -> bool {
        self.user.is_empty() && self.organization.is_empty() && !self.all_organizations
    }
}

/// GitHub repository type filter
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitHubRepoType {
    /// Only source repositories (not forks)
    Source,
    /// Only fork repositories
    Fork,
    /// All repositories (source and forks)
    All,
}

impl From<GitHubRepoType> for crate::github::RepoType {
    fn from(val: GitHubRepoType) -> Self {
        match val {
            GitHubRepoType::Source => crate::github::RepoType::Source,
            GitHubRepoType::Fork => crate::github::RepoType::Fork,
            GitHubRepoType::All => crate::github::RepoType::All,
        }
    }
}

/// Output formats for GitHub commands
#[derive(Copy, Clone, Debug)]
pub enum GitHubOutputFormat {
    Pretty,
    Json,
    Jsonl,
    Bson,
    Sarif,
}

// -----------------------------------------------------------------------------
// Git Repository Cloning/History
// -----------------------------------------------------------------------------
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitCloneMode {
    /// Equivalent to `git clone --bare`
    Bare,
    /// Equivalent to `git clone --mirror`, often clones extra objects
    Mirror,
}

/// Specifies how to handle a repository's Git history.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitHistoryMode {
    /// Scan all history
    Full,
    /// Ignore history entirely
    None,
}

crate::cli::impl_cli_enum!(GitHubRepoType {
    Source => "source",
    Fork => "fork" | "forks",
    All => "all",
});

crate::cli::impl_cli_enum!(GitHubOutputFormat {
    Pretty => "pretty",
    Json => "json",
    Jsonl => "jsonl",
    Bson => "bson",
    Sarif => "sarif",
});

crate::cli::impl_cli_enum!(GitCloneMode {
    Bare => "bare",
    Mirror => "mirror",
});

crate::cli::impl_cli_enum!(GitHistoryMode {
    Full => "full",
    None => "none",
});

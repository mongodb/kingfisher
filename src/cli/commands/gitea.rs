use kingfisher_core::url::Url;

use crate::cli::commands::output::OutputArgs;

use super::github::GitHubOutputFormat;

/// Top-level Gitea command group
#[derive(Debug)]
pub struct GiteaArgs {
    pub command: GiteaCommand,

    /// Override Gitea API URL (e.g. self-hosted)
    pub gitea_api_url: Url,
}

#[derive(Debug)]
pub enum GiteaCommand {
    /// Interact with Gitea repositories
    Repos(GiteaReposCommand),
}

#[derive(Debug)]
pub enum GiteaReposCommand {
    /// List repositories for a user or organization
    List(GiteaReposListArgs),
}

/// `kingfisher gitea repos`
#[derive(Debug, Clone)]
pub struct GiteaReposListArgs {
    pub repo_specifiers: GiteaRepoSpecifiers,

    pub output_args: OutputArgs<GiteaOutputFormat>,
}

/// Options for selecting Gitea repos
#[derive(Debug, Clone)]
pub struct GiteaRepoSpecifiers {
    /// Repositories belonging to these users
    pub user: Vec<String>,

    /// Repositories belonging to these organizations
    pub organization: Vec<String>,

    /// Skip repositories when enumerating Gitea users or organizations (format: owner/repo)
    pub exclude_repos: Vec<String>,

    /// Repositories for all organizations accessible to the authenticated user
    pub all_organizations: bool,

    /// Filter by repository type
    pub repo_type: GiteaRepoType,
}

impl GiteaRepoSpecifiers {
    pub fn is_empty(&self) -> bool {
        self.user.is_empty() && self.organization.is_empty() && !self.all_organizations
    }
}

/// Gitea repository type filter
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GiteaRepoType {
    /// Only source repositories (not forks)
    Source,
    /// Only fork repositories
    Fork,
    /// Include all repositories
    All,
}

crate::cli::impl_cli_enum!(GiteaRepoType {
    Source => "source",
    Fork => "fork" | "forks",
    All => "all",
});

pub type GiteaOutputFormat = GitHubOutputFormat;

impl From<GiteaRepoType> for crate::gitea::RepoType {
    fn from(val: GiteaRepoType) -> Self {
        match val {
            GiteaRepoType::Source => crate::gitea::RepoType::Source,
            GiteaRepoType::Fork => crate::gitea::RepoType::Fork,
            GiteaRepoType::All => crate::gitea::RepoType::All,
        }
    }
}

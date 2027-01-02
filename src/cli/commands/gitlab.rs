use kingfisher_core::url::Url;

use crate::cli::commands::output::{GitHubOutputFormat, OutputArgs};

/// Top-level GitLab command group
#[derive(Debug)]
pub struct GitLabArgs {
    pub command: GitLabCommand,

    /// Override GitLab API URL (e.g. Enterprise)
    pub gitlab_api_url: Url,
}

#[derive(Debug)]
pub enum GitLabCommand {
    /// Interact with GitLab repositories
    Repos(GitLabReposCommand),
}

#[derive(Debug)]
pub enum GitLabReposCommand {
    /// List repositories for a user or group
    List(GitLabReposListArgs),
}

/// `kingfisher gitlab repos`
#[derive(Debug, Clone)]
pub struct GitLabReposListArgs {
    pub repo_specifiers: GitLabRepoSpecifiers,

    pub output_args: OutputArgs<GitLabOutputFormat>,
}

/// Options for selecting GitLab repos
#[derive(Debug, Clone)]
pub struct GitLabRepoSpecifiers {
    /// Repositories belonging to these users
    pub user: Vec<String>,

    /// Include accessible personal snippets for users and snippets in selected projects
    pub include_snippets: bool,

    /// Repositories belonging to these groups
    pub group: Vec<String>,

    /// Skip specific repositories when enumerating GitLab sources (format: group/project)
    pub exclude_repos: Vec<String>,

    /// Repositories for all groups (Enterprise only)
    pub all_groups: bool,

    /// Filter by repository type
    pub repo_type: GitLabRepoType,

    /// Include repositories from subgroups of the specified groups
    pub include_subgroups: bool,
}

impl GitLabRepoSpecifiers {
    /// Check if no GitLab sources are specified
    pub fn is_empty(&self) -> bool {
        self.user.is_empty() && self.group.is_empty() && !self.all_groups
    }
}

/// GitLab repository type filter
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitLabRepoType {
    /// All repositories the user/group has access to
    All,
    /// Only repositories owned by the user/group
    Owner,
    /// Only repositories where the user is a member
    Member,
}

crate::cli::impl_cli_enum!(GitLabRepoType {
    All => "all",
    Owner => "owner",
    Member => "member",
});

/// Output formats for GitLab commands - reusing GitHub's formats
pub type GitLabOutputFormat = GitHubOutputFormat;

impl From<GitLabRepoType> for crate::gitlab::RepoType {
    fn from(val: GitLabRepoType) -> Self {
        match val {
            GitLabRepoType::All => crate::gitlab::RepoType::All,
            GitLabRepoType::Owner => crate::gitlab::RepoType::Owner,
            GitLabRepoType::Member => crate::gitlab::RepoType::Member,
        }
    }
}

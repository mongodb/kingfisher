use kingfisher_core::url::Url;

use crate::cli::commands::output::OutputArgs;

#[derive(Debug)]
pub struct AzureArgs {
    pub command: AzureCommand,

    /// Override Azure DevOps base URL (e.g. for Azure DevOps Server)
    pub azure_base_url: Url,
}

#[derive(Debug)]
pub enum AzureCommand {
    /// Interact with Azure DevOps repositories
    Repos(AzureReposCommand),
}

#[derive(Debug)]
pub enum AzureReposCommand {
    /// List repositories for organizations or projects
    List(AzureReposListArgs),
}

#[derive(Debug, Clone)]
pub struct AzureReposListArgs {
    pub repo_specifiers: AzureRepoSpecifiers,

    pub output_args: OutputArgs<AzureOutputFormat>,
}

#[derive(Debug, Clone)]
pub struct AzureRepoSpecifiers {
    /// Repositories belonging to these Azure DevOps organizations or collections
    pub organization: Vec<String>,

    /// Repositories belonging to the specified Azure DevOps projects (format: ORGANIZATION/PROJECT)
    pub project: Vec<String>,

    /// Include repositories from all projects within the specified organizations
    pub all_projects: bool,

    /// Skip repositories when enumerating Azure sources (format: ORGANIZATION/PROJECT/REPOSITORY)
    pub exclude_repos: Vec<String>,

    /// Filter by repository type
    pub repo_type: AzureRepoType,
}

impl AzureRepoSpecifiers {
    pub fn is_empty(&self) -> bool {
        self.organization.is_empty() && self.project.is_empty()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AzureRepoType {
    Source,
    Fork,
    All,
}

impl From<AzureRepoType> for crate::azure::RepoType {
    fn from(value: AzureRepoType) -> Self {
        match value {
            AzureRepoType::Source => crate::azure::RepoType::Source,
            AzureRepoType::Fork => crate::azure::RepoType::Fork,
            AzureRepoType::All => crate::azure::RepoType::All,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub enum AzureOutputFormat {
    Pretty,
    Json,
    Jsonl,
    Bson,
    Sarif,
}

crate::cli::impl_cli_enum!(AzureRepoType {
    Source => "source",
    Fork => "fork",
    All => "all",
});

crate::cli::impl_cli_enum!(AzureOutputFormat {
    Pretty => "pretty",
    Json => "json",
    Jsonl => "jsonl",
    Bson => "bson",
    Sarif => "sarif",
});

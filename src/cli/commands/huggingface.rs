use crate::cli::commands::output::OutputArgs;

use super::github::GitHubOutputFormat;

/// Top-level Hugging Face command group
#[derive(Debug)]
pub struct HuggingFaceArgs {
    pub command: HuggingFaceCommand,
}

#[derive(Debug)]
pub enum HuggingFaceCommand {
    /// Interact with Hugging Face repositories and buckets
    Repos(HuggingFaceReposCommand),
}

#[derive(Debug)]
pub enum HuggingFaceReposCommand {
    /// List Hugging Face repositories and buckets
    List(HuggingFaceReposListArgs),
}

#[derive(Debug, Clone)]
pub struct HuggingFaceReposListArgs {
    pub repo_specifiers: HuggingFaceRepoSpecifiers,

    pub output_args: OutputArgs<HuggingFaceOutputFormat>,
}

#[derive(Debug, Clone, Default)]
pub struct HuggingFaceRepoSpecifiers {
    /// Models, datasets, Spaces, and buckets owned by these users
    pub user: Vec<String>,

    /// Models, datasets, Spaces, and buckets owned by these organizations
    pub organization: Vec<String>,

    /// Specific models to scan (format: owner/name or full URL)
    pub model: Vec<String>,

    /// Specific datasets to scan (format: owner/name or full URL)
    pub dataset: Vec<String>,

    /// Specific Spaces to scan (format: owner/name or full URL)
    pub space: Vec<String>,

    /// Specific buckets or prefixes to scan (owner/name, hf:// URI, or full URL)
    pub bucket: Vec<String>,

    /// Skip specific resources during enumeration (accepts model:, dataset:, space:, or bucket: prefixes)
    pub exclude: Vec<String>,
}

impl HuggingFaceRepoSpecifiers {
    pub fn is_empty(&self) -> bool {
        self.user.is_empty()
            && self.organization.is_empty()
            && self.model.is_empty()
            && self.dataset.is_empty()
            && self.space.is_empty()
            && self.bucket.is_empty()
    }
}

pub type HuggingFaceOutputFormat = GitHubOutputFormat;

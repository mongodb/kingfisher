//! Offline comparison of saved reports.

use std::path::PathBuf;

use super::output::OutputArgs;

#[derive(Debug)]
pub struct DiffArgs {
    /// Earlier Kingfisher JSON or JSONL report, or an earlier JSON diff
    pub previous: PathBuf,

    /// Current Kingfisher JSON or JSONL scan report
    pub current: PathBuf,

    pub output: OutputArgs<DiffFormat>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffFormat {
    Pretty,
    Json,
    Toon,
}

crate::cli::impl_cli_enum!(DiffFormat {
    Pretty => "pretty",
    Json => "json",
    Toon => "toon",
});

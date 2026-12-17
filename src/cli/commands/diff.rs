//! Offline comparison of saved reports.

use std::path::PathBuf;

use clap::{Args, ValueEnum};

use super::output::OutputArgs;

#[derive(Args, Debug)]
pub struct DiffArgs {
    /// Earlier Kingfisher JSON or JSONL report, or an earlier JSON diff
    pub previous: PathBuf,

    /// Current Kingfisher JSON or JSONL scan report
    pub current: PathBuf,

    #[command(flatten)]
    pub output: OutputArgs<DiffFormat>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DiffFormat {
    Pretty,
    Json,
    Toon,
}

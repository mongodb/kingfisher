use std::path::PathBuf;

use crate::cli::commands::{rules::RuleSpecifierArgs, scan::ConfidenceLevel};

/// Redact UTF-8 text or live log streams offline to stdout or a new file.
#[derive(Debug, Clone)]
pub struct RedactArgs {
    /// Input file path, or `-` to read from standard input
    pub input: PathBuf,

    /// Stream and flush line-by-line, including large files (default for stdin and files)
    pub stream: bool,

    /// Buffer and redact the entire input as one record for multiline detection (32 MiB limit)
    pub whole: bool,

    /// Resilient log-stream mode: never abort on invalid UTF-8, NUL bytes,
    /// oversized lines, deeply nested PEM markers, or numbering table overflow
    pub resilient: bool,

    /// Write redacted output to a new file (created with mode 0600 on Unix; never overwrites)
    pub output: Option<PathBuf>,

    /// Replacement text for each detected secret; include `{n}` for stable per-stream numbering
    pub replacement: String,

    /// Per-record byte limit (1..=33554432; defaults to 32 MiB)
    pub max_record_bytes: Option<usize>,

    /// Maximum distinct secrets tracked for `{n}` numbering (defaults to 65536)
    pub max_numbered_secrets: Option<usize>,

    /// Auto-reset an unclosed PEM private-key guard after N lines (0 disables; resilient defaults to 256)
    pub max_pem_lines: Option<usize>,

    /// Nested Base64 decoding depth (0..=5; defaults to 2)
    pub max_decode_depth: Option<usize>,

    /// Disable nested Base64 decoding (equivalent to `--max-decode-depth 0`)
    pub no_base64: bool,

    /// Worker threads for streaming bulk inputs (`0` = auto up to 16, `1` = single-threaded)
    pub jobs: Option<usize>,

    /// Print redaction statistics to stderr upon completion
    pub stats: bool,

    /// Shorthand for `--load-builtins=false`
    pub no_builtins: bool,

    /// Minimum rule confidence level to include (defaults to `low` for broad redaction coverage)
    pub confidence: ConfidenceLevel,

    pub rule_specifier_args: RuleSpecifierArgs,
}

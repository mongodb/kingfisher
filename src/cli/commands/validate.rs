use std::path::PathBuf;

/// Directly validate a known secret against a rule's validator
#[derive(Debug, Clone)]
pub struct ValidateArgs {
    /// Rule ID or unambiguous prefix for validation (e.g. betterleaks.github-pat).
    /// The `betterleaks.` prefix is optional for built-in rules.
    pub rule: String,

    /// The secret value to validate (use '-' to read from stdin)
    pub secret: Option<String>,

    /// Additional values for validation, auto-assigned to template variables.
    /// Values are assigned to non-TOKEN variables in alphabetical order.
    /// Example: --arg AKIAEXAMPLE assigns to the first required variable.
    pub args: Vec<String>,

    /// Named variables for validation template (e.g., --var AKID=xxx).
    /// Use when you know the exact variable name. Overrides --arg assignments.
    pub variables: Vec<String>,

    /// Timeout for validation requests in seconds (1-60)
    pub timeout: u64,

    /// Number of retries for validation requests (0-5)
    pub retries: u32,

    /// Global validation request rate limit in requests per second
    pub validation_rps: Option<f64>,

    /// Rule-scoped validation request rate limit (RULE_SELECTOR=RPS), repeatable
    pub validation_rps_rule: Vec<String>,

    /// Path to custom rules file or directory
    pub rules_path: Vec<PathBuf>,

    /// Skip loading builtin rules (use only custom rules from --rules-path)
    pub no_builtins: bool,

    /// Output format: text, json, or toon (`toon` is recommended for LLMs)
    pub format: String,
}

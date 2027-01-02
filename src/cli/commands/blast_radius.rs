use std::path::PathBuf;

/// Map one known credential to its effective identity and blast radius.
#[derive(Debug, Clone)]
pub struct BlastRadiusArgs {
    pub analysis: super::access_map::BlastRadiusOptions,

    /// Rule ID or prefix to use for direct blast-radius mapping
    pub rule: Option<String>,

    /// Secret for direct mapping, or provider for standalone credential-file mapping
    pub input: Option<String>,

    /// Credential artifact for standalone provider mapping
    pub credential_path: Option<PathBuf>,

    /// Additional values for mapping, auto-assigned to rule component variables
    pub args: Vec<String>,

    /// Named variables for mapping templates (for example, `--var AKID=VALUE`)
    pub variables: Vec<String>,

    /// Path to custom rules file or directory
    pub rules_path: Vec<PathBuf>,

    /// Skip loading builtin rules (use only custom rules from --rules-path)
    pub no_builtins: bool,

    /// Output format (direct: text, json, toon, html; standalone: json, html)
    pub format: String,

    /// Write output to the specified path
    pub output: Option<PathBuf>,

    /// Open the result in the embedded interactive HTML report viewer
    pub view_report: bool,
}

#[cfg(test)]
mod tests {

    use crate::cli::global::CommandLineArgs;

    #[test]
    fn direct_blast_radius_accepts_rule_and_stdin_secret() {
        let args = CommandLineArgs::try_parse_from([
            "kingfisher",
            "blast-radius",
            "--rule",
            "betterleaks.github-pat",
            "-",
            "--format",
            "json",
        ])
        .unwrap();

        match args.command {
            crate::cli::global::Command::BlastRadius(args) => {
                assert_eq!(args.rule.as_deref(), Some("betterleaks.github-pat"));
                assert_eq!(args.input.as_deref(), Some("-"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn direct_blast_radius_accepts_view_report() {
        let args = CommandLineArgs::try_parse_from([
            "kingfisher",
            "blast-radius",
            "--rule",
            "betterleaks.github-pat",
            "ghp_example",
            "--view-report",
        ])
        .unwrap();

        match args.command {
            crate::cli::global::Command::BlastRadius(args) => {
                assert!(args.view_report);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn blast_radius_preserves_short_format_flag() {
        let args =
            CommandLineArgs::try_parse_from(["kingfisher", "blast-radius", "aws", "-f", "html"])
                .unwrap();

        match args.command {
            crate::cli::global::Command::BlastRadius(args) => {
                assert_eq!(args.input.as_deref(), Some("aws"));
                assert_eq!(args.format, "html");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn direct_only_options_require_a_rule() {
        let error = CommandLineArgs::try_parse_from([
            "kingfisher",
            "blast-radius",
            "aws",
            "--rules-path",
            "custom-rules.yml",
        ])
        .unwrap_err();

        assert!(error.to_string().contains("--rule"));
    }

    #[test]
    fn view_report_rejects_silently_ignored_output_path() {
        let error = CommandLineArgs::try_parse_from([
            "kingfisher",
            "blast-radius",
            "--rule",
            "betterleaks.github-pat",
            "ghp_example",
            "--view-report",
            "--output",
            "report.json",
        ])
        .unwrap_err();

        assert!(error.to_string().contains("cannot be used with"));
    }
}

use std::path::PathBuf;

/// AWS access-key operation to perform during direct revocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AwsRevocationActionArg {
    /// Mark the access key inactive (reversible).
    Deactivate,
    /// Permanently delete the access key (irreversible).
    Delete,
}

crate::cli::impl_cli_enum!(AwsRevocationActionArg {
    Deactivate => "deactivate",
    Delete => "delete",
});

pub(crate) fn parse_nonblank_aws_value(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        Err("value must not be empty".to_string())
    } else {
        Ok(value.to_string())
    }
}

/// Revoke a known secret; --fallbacks validates first and revokes only the verified environment
#[derive(Debug, Clone)]
pub struct RevokeArgs {
    /// Rule ID or prefix to use for revocation (for example, a custom legacy rule ID).
    /// The `betterleaks.` prefix is optional for built-in rules.
    pub rule: String,

    /// The secret value to revoke (use '-' to read from stdin)
    pub secret: Option<String>,

    /// Additional values for revocation, auto-assigned to template variables.
    /// Values are assigned to non-TOKEN variables in alphabetical order.
    /// With --fallbacks, inputs cover validation and possible revocation actions; prefer --var.
    /// Example: --arg AKIAEXAMPLE assigns to the first required variable.
    pub args: Vec<String>,

    /// Named variables for revocation template (e.g., --var AKID=xxx).
    /// Use when you know the exact variable name. Overrides --arg assignments.
    pub variables: Vec<String>,

    /// Timeout for HTTP/AWS revocation requests and, with --fallbacks, the entire validation phase (1-60 seconds)
    pub timeout: u64,

    /// Read-only lookup 429 retries and fallback validation retries (0-5); never retry HTTP mutations
    pub retries: u32,

    /// AWS profile to use as a separately authorized revocation identity
    pub aws_profile: Option<String>,

    /// Use the default AWS credential chain as a separately authorized revocation identity
    pub aws_use_default_credentials: bool,

    /// IAM user that owns the AWS access key (normally resolved automatically)
    pub aws_user_name: Option<String>,

    /// AWS region for STS and IAM requests (defaults to the responder config or us-east-1)
    pub aws_region: Option<String>,

    /// AWS revocation action (defaults to deactivate); deletion must be explicitly selected
    pub aws_action: Option<AwsRevocationActionArg>,

    /// Path to custom rules file or directory
    pub rules_path: Vec<PathBuf>,

    /// Skip loading builtin rules (use only custom rules from --rules-path)
    pub no_builtins: bool,

    /// Output format: text, json, or toon (`toon` is recommended for LLMs)
    pub format: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{
        CliErrorKind, CliParseError,
        global::{Command, CommandLineArgs},
    };

    fn parse_revoke(args: &[&str]) -> Result<RevokeArgs, CliParseError> {
        let mut argv = vec!["kingfisher", "revoke"];
        argv.extend_from_slice(args);
        let parsed = CommandLineArgs::try_parse_from(argv)?;
        match parsed.command {
            Command::Revoke(revoke) => Ok(revoke),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn aws_revocation_defaults_to_self_deactivation() {
        let revoke = parse_revoke(&["--rule", "aws", "secret"]).unwrap();

        assert!(revoke.aws_action.is_none());
        assert!(revoke.aws_profile.is_none());
        assert!(!revoke.aws_use_default_credentials);
        assert!(revoke.aws_user_name.is_none());
    }

    #[test]
    fn aws_responder_credential_sources_conflict() {
        let error = parse_revoke(&[
            "--rule",
            "aws",
            "--aws-profile",
            "incident-response",
            "--aws-use-default-credentials",
            "secret",
        ])
        .unwrap_err();

        assert_eq!(error.kind(), CliErrorKind::ArgumentConflict);
    }

    #[test]
    fn aws_delete_must_be_selected_explicitly() {
        let revoke = parse_revoke(&["--rule", "aws", "--aws-action", "delete", "secret"]).unwrap();

        assert_eq!(revoke.aws_action, Some(AwsRevocationActionArg::Delete));
    }

    #[test]
    fn aws_string_options_reject_blank_values() {
        for option in ["--aws-profile", "--aws-user-name", "--aws-region"] {
            let error = parse_revoke(&["--rule", "aws", option, "   ", "secret"]).unwrap_err();

            assert_eq!(error.kind(), CliErrorKind::ValueValidation);
        }
    }
}

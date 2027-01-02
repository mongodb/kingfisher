use std::io::IsTerminal;
use std::path::PathBuf;

use std::sync::LazyLock;

use log::Level;

use crate::cli::{
    commands::{
        blast_radius::BlastRadiusArgs, config_command::ConfigArgs, diff::DiffArgs,
        redact::RedactArgs, revoke::RevokeArgs, rules::RulesArgs, scan::ScanCommandArgs,
        validate::ValidateArgs, view::ViewArgs,
    },
    parser::{CliParseError, parse_cli_from},
    sources::ArgSources,
};

/// Kingfisher - Detect and validate secrets across files and full Git history
#[deny(missing_docs)]
#[derive(Debug)]
pub struct CommandLineArgs {
    /// The command to execute
    pub command: Command,

    /// Global arguments that apply to all subcommands
    pub global_args: GlobalArgs,
}
impl CommandLineArgs {
    /// Parse command-line arguments.
    ///
    /// Automatically respects `NO_COLOR` and maps `--quiet` into disabling progress bars.
    pub fn parse_args() -> Self {
        Self::parse_args_with_sources().0
    }

    /// Parse command-line arguments and also return [`ArgSources`] so callers can
    /// distinguish "user supplied this flag" from "built-in default" — required for
    /// project-config precedence (`CLI > env > config > built-in default`).
    pub fn parse_args_with_sources() -> (Self, ArgSources) {
        Self::parse_args_from_with_sources(std::env::args_os())
    }

    /// Parse supplied arguments with the same normalization as the command line.
    #[doc(hidden)]
    pub fn parse_args_from_with_sources(
        argv: impl IntoIterator<Item = std::ffi::OsString>,
    ) -> (Self, ArgSources) {
        let (mut args, sources) =
            Self::try_parse_from_with_sources(argv).unwrap_or_else(|err| err.exit());

        // Apply NO_COLOR environment variable
        if std::env::var("NO_COLOR").is_ok() {
            args.global_args.color = Mode::Never;
        }

        // If quiet is enabled, disable progress
        if args.global_args.quiet {
            args.global_args.progress = Mode::Never;
        }

        // Handle deprecated --ignore-certs flag as alias for --tls-mode=off
        if args.global_args.ignore_certs {
            args.global_args.tls_mode = TlsMode::Off;
        }

        if let Some(suffix) = args.global_args.user_agent_suffix.as_mut() {
            let trimmed = suffix.trim();
            if trimmed.is_empty() {
                args.global_args.user_agent_suffix = None;
            } else if trimmed.len() != suffix.len() {
                *suffix = trimmed.to_string();
            }
        }

        (args, sources)
    }

    /// Parse supplied arguments without exiting or applying `NO_COLOR`/`quiet` normalization.
    #[doc(hidden)]
    pub fn try_parse_from_with_sources<I, T>(argv: I) -> Result<(Self, ArgSources), CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString>,
    {
        parse_cli_from(argv)
    }

    pub fn try_parse() -> Result<Self, CliParseError> {
        Self::try_parse_from(std::env::args_os())
    }

    pub fn parse_from<I, T>(itr: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString>,
    {
        Self::try_parse_from(itr).unwrap_or_else(|e| e.exit())
    }

    pub fn try_parse_from<I, T>(itr: I) -> Result<Self, CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString>,
    {
        Self::try_parse_from_with_sources(itr).map(|(args, _)| args)
    }
}

/// Top-level subcommands
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Command {
    /// Scan content for secrets and sensitive information
    Scan(ScanCommandArgs),

    /// Redact detected secrets from UTF-8 files or live log streams offline
    Redact(RedactArgs),

    /// Manage rules
    Rules(RulesArgs),

    /// Directly validate a known secret against a rule's validator (bypasses pattern matching)
    Validate(ValidateArgs),

    /// Directly revoke a known secret against a rule's revocation config
    Revoke(RevokeArgs),

    /// Map a credential's identity, permissions, and blast radius, including risk and coverage
    BlastRadius(BlastRadiusArgs),

    /// View JSON, JSONL, and SARIF reports in a local web UI
    View(ViewArgs),

    /// Compare two saved Kingfisher reports offline and track changes over time
    Diff(DiffArgs),

    /// Generate a reusable `kingfisher.yaml` project config
    Config(ConfigArgs),

    /// Update the Kingfisher binary
    SelfUpdate,
}

pub static RAM_GB: LazyLock<Option<f64>> =
    LazyLock::new(|| physical_memory_bytes().map(|bytes| bytes as f64 / 1024.0 / 1024.0 / 1024.0));

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn physical_memory_bytes() -> Option<u64> {
    let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
    let mut bytes = 0u64;
    let mut size = std::mem::size_of::<u64>();
    // SAFETY: the MIB and output pointers address initialized, correctly sized
    // buffers. Passing a null new-value pointer makes this a read-only query.
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as _,
            (&mut bytes as *mut u64).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (status == 0 && size == std::mem::size_of::<u64>() && bytes != 0).then_some(bytes)
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd"
))]
fn physical_memory_bytes() -> Option<u64> {
    // SAFETY: sysconf takes only a constant selector and does not access Rust memory.
    let pages = u64::try_from(unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) }).ok()?;
    // SAFETY: as above. A negative/error result is rejected before multiplication.
    let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    pages.checked_mul(page_size).filter(|bytes| *bytes != 0)
}

#[cfg(windows)]
fn physical_memory_bytes() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut memory = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: memory is initialized, and dwLength is the exact buffer size required by Windows.
    let status = unsafe { GlobalMemoryStatusEx(&mut memory) };
    (status != 0 && memory.ullTotalPhys != 0).then_some(memory.ullTotalPhys)
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd"
)))]
fn physical_memory_bytes() -> Option<u64> {
    None
}

/// Top-level global CLI arguments
#[derive(Debug, Clone)]
pub struct GlobalArgs {
    /// Enable verbose output (up to 3 times for more detail)
    pub verbose: u8,

    /// Suppress non-error messages and disable progress bars
    pub quiet: bool,

    /// TLS certificate validation mode for secret validation requests.
    ///
    /// - strict: Full WebPKI validation (default)
    /// - lax: Bypass certificate verification for rules that explicitly opt in
    /// - off: Disable all certificate validation
    pub tls_mode: TlsMode,

    /// Allow all validators to use internal/private IP addresses.
    ///
    /// By default, Kingfisher blocks HTTP requests to loopback, private,
    /// and link-local addresses during credential validation to prevent SSRF.
    /// Use --enable-rule-internal-ips or --enable-internal-ips-for for rule-level grants.
    pub allow_internal_ips: bool,

    /// Allow internal IPs for custom YAML rules with `allow_internal_ips: true`.
    pub enable_rule_internal_ips: bool,

    /// Allow internal IPs for validators whose full rule ID matches GLOB. Repeatable.
    pub enable_internal_ips_for: Vec<String>,

    /// Enable configured fallback environments; revoke validates first and acts only on the verified environment.
    /// Primary only by default; scan/validate never revoke automatically, and revocation never fails over mutations.
    pub http_fallbacks: bool,

    /// Disable TLS certificate validation (deprecated: use --tls-mode=off)
    pub ignore_certs: bool,

    /// Update the Kingfisher binary to the latest release
    pub self_update: bool,

    /// Disable automatic update checks
    pub no_update_check: bool,

    /// Append a custom suffix to the default Kingfisher user-agent string
    pub user_agent_suffix: Option<String>,

    /// Override provider API endpoints for validation/revocation (PROVIDER=URL), repeatable.
    ///
    /// Supported providers: github, gitlab, gitea, jira, jira-cloud, confluence, artifactory.
    pub endpoint: Vec<String>,

    /// YAML file containing provider endpoint overrides.
    pub endpoint_config: Option<PathBuf>,

    /// Path to a `kingfisher.yaml` project config file.
    ///
    /// **No auto-discovery** — the file is loaded only when this flag is
    /// passed explicitly. List-typed config values are concatenated onto
    /// matching CLI flags; scalar config values are applied only when the
    /// matching `--flag` was not passed (precedence: CLI > env > config >
    /// built-in default). See `docs/CONFIG.md` for the full schema.
    pub config: Option<PathBuf>,

    // Internal fields (not CLI arguments)
    pub color: Mode,

    pub progress: Mode,
}

impl Default for GlobalArgs {
    fn default() -> Self {
        Self {
            verbose: 0,
            quiet: false,
            tls_mode: TlsMode::Strict,
            allow_internal_ips: false,
            enable_rule_internal_ips: false,
            enable_internal_ips_for: Vec::new(),
            http_fallbacks: false,
            ignore_certs: false,
            self_update: false,
            no_update_check: false,
            user_agent_suffix: None,
            endpoint: Vec::new(),
            endpoint_config: None,
            config: None,
            color: Mode::Auto,
            progress: Mode::Auto,
        }
    }
}

impl GlobalArgs {
    pub fn use_color<T: IsTerminal>(&self, out: T) -> bool {
        match self.color {
            Mode::Never => false,
            Mode::Always => true,
            Mode::Auto => out.is_terminal(),
        }
    }

    pub fn use_progress(&self) -> bool {
        match self.progress {
            Mode::Never => false,
            Mode::Always => true,
            Mode::Auto => std::io::stderr().is_terminal(),
        }
    }

    pub fn log_level(&self) -> Level {
        if self.quiet {
            Level::Info
        } else {
            match self.verbose {
                0 => Level::Info,  // Default level if no `-v` is provided
                1 => Level::Debug, // `-v`
                2 => Level::Trace, // `-vv`
                _ => Level::Trace, // `-vvv` or more
            }
        }
    }
}

/// Mode for enabling or disabling features based on terminal capabilities
/// Generic mode with `auto/never/always`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Mode {
    #[default]
    Auto,
    Never,
    Always,
}

/// TLS certificate validation mode for secret validation requests.
///
/// Controls how TLS certificates are validated when connecting to endpoints
/// during credential validation (e.g., database connections, API calls).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum TlsMode {
    /// Full WebPKI certificate validation: trusted CA chain, hostname match, not expired.
    /// This is the default and most secure mode.
    #[default]
    Strict,

    /// Permit certificate-verification bypass when both the global policy and
    /// the rule opt into lax mode. Validators configure their own transports;
    /// hostname and expiry checks are not guaranteed in this mode.
    Lax,

    /// Disable all TLS certificate validation. Use with extreme caution.
    /// Equivalent to the legacy `--ignore-certs` flag.
    Off,
}

crate::cli::impl_cli_enum!(Mode {
    Auto => "auto",
    Never => "never",
    Always => "always",
});

crate::cli::impl_cli_enum!(TlsMode {
    Strict => "strict",
    Lax => "lax",
    Off => "off",
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_values_do_not_consume_scan_safeguards() {
        for flag in ["-n", "-r", "-nr", "--no-validate", "--redact"] {
            for option in ["--output", "-o", "--skip-word"] {
                let err = CommandLineArgs::try_parse_from(["kingfisher", "scan", option, flag])
                    .expect_err("expected a missing option value");
                assert_eq!(err.kind(), crate::cli::CliErrorKind::InvalidValue);
                assert!(err.message.contains(option));
            }
        }
    }

    #[test]
    fn direct_commands_reject_ambiguous_credential_targets() {
        for cmd in ["validate", "revoke", "blast-radius"] {
            let err = CommandLineArgs::try_parse_from([
                "kingfisher",
                cmd,
                "--rule",
                "first",
                "--rule=second",
            ])
            .unwrap_err();
            assert_eq!(err.kind(), crate::cli::CliErrorKind::ArgumentConflict);
            assert!(err.message.contains("--rule"));
        }
        for (flag, first, second) in [
            ("--aws-action", "deactivate", "delete"),
            ("--aws-profile", "one", "two"),
            ("--aws-user-name", "one", "two"),
            ("--aws-region", "us-east-1", "us-west-2"),
            ("--tls-mode", "strict", "off"),
        ] {
            let err = CommandLineArgs::try_parse_from([
                "kingfisher",
                "revoke",
                "--rule",
                "aws",
                flag,
                first,
                flag,
                second,
            ])
            .unwrap_err();
            assert_eq!(err.kind(), crate::cli::CliErrorKind::ArgumentConflict);
            assert!(err.message.contains(flag));
        }
    }

    #[test]
    fn extra_credentials_are_omitted_from_parse_errors() {
        for cmd in ["validate", "revoke", "blast-radius"] {
            let mut argv = vec!["kingfisher", cmd, "--rule", "example", "first-secret"];
            if cmd == "blast-radius" {
                argv.push("credential-path");
            }
            argv.push("second-secret");
            let err = CommandLineArgs::try_parse_from(argv).unwrap_err();
            assert_eq!(err.kind(), crate::cli::CliErrorKind::UnknownArgument);
            assert!(!err.message.contains("secret"));
        }
    }

    #[test]
    fn short_options_accept_equals_and_explicit_hyphen_values() {
        let args = CommandLineArgs::try_parse_from([
            "kingfisher",
            "scan",
            "-nj=2",
            "-f=toon",
            "-o=-report",
            "--skip-word=-r",
            "-",
        ])
        .unwrap();
        let Command::Scan(cmd) = args.command else { panic!("expected scan") };
        let scan = cmd.scan_args;
        assert!(scan.no_validate);
        assert_eq!(scan.num_jobs, 2);
        assert_eq!(scan.output_args.format.to_string(), "toon");
        assert_eq!(scan.output_args.output, Some(PathBuf::from("-report")));
        assert_eq!(scan.skip_word, ["-r"]);
        assert_eq!(scan.input_specifier_args.path_inputs, [PathBuf::from("-")]);
    }

    #[cfg(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    #[test]
    fn cli_utility_ram_size_is_available_for_scan_job_sizing() {
        let ram_gb = RAM_GB.expect("supported platforms should report their physical RAM");
        assert!(ram_gb.is_finite() && ram_gb > 0.0, "invalid RAM size: {ram_gb}");
    }

    #[test]
    fn tls_mode_default_is_strict() {
        assert_eq!(TlsMode::default(), TlsMode::Strict);
    }

    #[test]
    fn tls_mode_display_formats_correctly() {
        assert_eq!(TlsMode::Strict.to_string(), "strict");
        assert_eq!(TlsMode::Lax.to_string(), "lax");
        assert_eq!(TlsMode::Off.to_string(), "off");
    }

    #[test]
    fn global_args_default_has_strict_tls() {
        let args = GlobalArgs::default();
        assert_eq!(args.tls_mode, TlsMode::Strict);
        assert!(!args.ignore_certs);
    }

    #[test]
    fn tls_mode_ordering_is_correct() {
        // Strict < Lax < Off (more secure modes sort before less secure)
        assert!(TlsMode::Strict < TlsMode::Lax);
        assert!(TlsMode::Lax < TlsMode::Off);
    }

    #[test]
    fn mode_default_is_auto() {
        assert_eq!(Mode::default(), Mode::Auto);
    }
}

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

use anyhow::{Context, Result};
use kingfisher_rules::Confidence;
use kingfisher_scanner::redact::{
    DEFAULT_MAX_NUMBERED_SECRETS, DEFAULT_RESILIENT_PEM_LINES, MAX_RECORD_LIMIT, Mode, RedactStats,
    Redactor, StreamOptions,
};

use crate::{cli::commands::redact::RedactArgs, rule_loader::RuleLoader};

pub(crate) fn run_redact(args: &RedactArgs) -> Result<ExitCode> {
    let mut rule_spec = args.rule_specifier_args.clone();
    if args.no_builtins {
        rule_spec.load_builtins = false;
    }

    let confidence = Confidence::from(args.confidence);
    let loaded = RuleLoader::from_rule_specifiers(&rule_spec).load_with_confidence(confidence)?;
    let rules = loaded.resolve_enabled_rules_owned()?;
    let redactor = Redactor::from_selected_rules(rules, rule_spec.rules_path.is_empty())?;

    let from_stdin = args.input == Path::new("-");
    let mode = if args.whole { Mode::Whole } else { Mode::Stream };

    let max_decode_depth = if args.no_base64 { 0 } else { args.max_decode_depth.unwrap_or(2) };
    let max_pem_lines =
        args.max_pem_lines.unwrap_or(if args.resilient { DEFAULT_RESILIENT_PEM_LINES } else { 0 });
    let opts = StreamOptions {
        mode,
        replacement: args.replacement.clone(),
        resilient: args.resilient,
        max_record_bytes: args.max_record_bytes.unwrap_or(MAX_RECORD_LIMIT),
        max_numbered_secrets: args.max_numbered_secrets.unwrap_or(DEFAULT_MAX_NUMBERED_SECRETS),
        max_pem_lines,
        max_decode_depth,
        jobs: args.jobs.unwrap_or(0),
    };

    let logical_path =
        if from_stdin { String::new() } else { args.input.to_string_lossy().into_owned() };

    // Path predicates use slash-separated logical paths. Open the original
    // native path below, and preserve literal backslashes on Unix.
    #[cfg(windows)]
    let logical_path = logical_path.replace('\\', "/");

    let result = match &args.output {
        Some(out_path) => {
            // Open the input file before creating the output file so an invalid or
            // missing input path never leaves an empty output file behind.
            let input_file = if from_stdin {
                None
            } else {
                Some(File::open(&args.input).with_context(|| {
                    format!("failed to open input file {}", args.input.display())
                })?)
            };
            let mut out = create_private_output(out_path)
                .with_context(|| format!("failed to create output file {}", out_path.display()))?;
            let run_result = (|| -> Result<RedactStats> {
                let stats = match input_file {
                    Some(file) => redactor.redact_reader(&logical_path, file, &mut out, &opts)?,
                    None => {
                        let stdin = io::stdin();
                        let locked = stdin.lock();
                        redactor.redact_reader(&logical_path, locked, &mut out, &opts)?
                    }
                };
                out.flush()?;
                Ok(stats)
            })();
            if run_result.is_err() {
                drop(out);
                let _ = std::fs::remove_file(out_path);
            }
            run_result
        }
        None => {
            let stdout = io::stdout();
            let mut out = stdout.lock();
            run_with_input(&redactor, from_stdin, &args.input, &logical_path, &mut out, &opts)
        }
    };

    match result {
        Ok(stats) => {
            if args.stats {
                print_stats(stats);
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) if is_broken_pipe(&err) && args.output.is_none() => Ok(ExitCode::SUCCESS),
        Err(err) => Err(err),
    }
}

fn run_with_input<W: Write>(
    redactor: &Redactor,
    from_stdin: bool,
    input_path: &Path,
    logical_path: &str,
    writer: W,
    opts: &StreamOptions,
) -> Result<RedactStats> {
    if from_stdin {
        let stdin = io::stdin();
        let locked = stdin.lock();
        redactor.redact_reader(logical_path, locked, writer, opts)
    } else {
        let file = File::open(input_path)
            .with_context(|| format!("failed to open input file {}", input_path.display()))?;
        redactor.redact_reader(logical_path, file, writer, opts)
    }
}

fn create_private_output(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
    })
}

fn print_stats(stats: RedactStats) {
    let _ = writeln!(
        io::stderr(),
        "redact: records={} bytes_in={} bytes_out={} redactions={} invalid_utf8={} oversized={} pem_resets={} number_evictions={}",
        stats.records_processed,
        stats.bytes_in,
        stats.bytes_out,
        stats.redactions,
        stats.invalid_utf8_records,
        stats.oversized_records,
        stats.pem_guard_resets,
        stats.number_evictions,
    );
}

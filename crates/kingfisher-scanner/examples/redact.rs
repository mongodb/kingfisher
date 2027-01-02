//! Redact synthetic text and log streams offline, or pass a file path to redact to stdout.
use std::fs::File;
use std::io;
use std::path::PathBuf;

use kingfisher_scanner::redact::{Redactor, StreamOptions};

fn main() -> anyhow::Result<()> {
    let redactor = Redactor::new()?;
    let mut opts = StreamOptions::resilient_stream();
    opts.replacement = "[SECRET:{n}]".into();
    // `jobs: 0` (the default) auto-scales bounded worker threads up to 16 CPUs while
    // preserving exact line order, `{n}` numbering, and live-pipe flushing.
    opts.jobs = 0;

    if let Some(path) = std::env::args_os().nth(1).map(PathBuf::from) {
        let source_name = path.to_string_lossy().into_owned();
        let file = File::open(&path)?;
        let mut stdout = io::stdout().lock();
        let stats = redactor.redact_reader(&source_name, file, &mut stdout, &opts)?;
        eprintln!(
            "redacted {} secrets across {} records ({} bytes in, {} bytes out)",
            stats.redactions, stats.records_processed, stats.bytes_in, stats.bytes_out
        );
        return Ok(());
    }

    // Construct a synthetic token at runtime so no literal token appears in source.
    let token = format!("ghp_{}", "M8t6Ry3dB9qF2cK7hJ4vL5pN1xZ0sU6wE8aD");
    let single = redactor.redact(&format!("auth={token} status=200"))?;
    println!("single: {single}");

    let log_stream = format!(
        "INFO request=1 token={token}\nINFO request=2 clean=true\nINFO request=3 repeat={token}\n"
    );
    let mut redacted = Vec::new();
    let stats = redactor.redact_reader("app.log", log_stream.as_bytes(), &mut redacted, &opts)?;
    print!("{}", String::from_utf8(redacted)?);
    eprintln!(
        "stream stats: {} redactions in {} records",
        stats.redactions, stats.records_processed
    );
    Ok(())
}

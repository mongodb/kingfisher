use std::{
    borrow::Cow,
    env,
    fs::{File, OpenOptions},
    io::{BufReader, BufWriter, stdin, stdout},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use std::sync::LazyLock;

use blake3::Hasher;
use dashmap::DashSet;
use rand::RngExt;
// Generate a random salt once and use it for the entire application runtime
static APP_SALT: LazyLock<String> = LazyLock::new(generate_salt);
static REDACTION_ENABLED: AtomicBool = AtomicBool::new(false);

const MIN_TOKIO_BLOCKING_THREADS: usize = 32;
const TOKIO_BLOCKING_THREADS_PER_JOB: usize = 8;
const MAX_TOKIO_BLOCKING_THREADS: usize = 256;

/// Tracing writer that suspends the live scan spinner while writing diagnostics.
/// Non-interactive scans retain ordinary stderr output without progress escapes.
pub fn progress_log_writer() -> impl std::io::Write {
    ProgressLogWriter { writer: std::io::stderr(), terminal: crate::scan_progress::terminal() }
}

struct ProgressLogWriter<W> {
    writer: W,
    terminal: Option<indicatif::ProgressBar>,
}

impl<W: std::io::Write> std::io::Write for ProgressLogWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match &self.terminal {
            Some(terminal) => terminal.suspend(|| self.writer.write(bytes)),
            None => self.writer.write(bytes),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &self.terminal {
            Some(terminal) => terminal.suspend(|| self.writer.flush()),
            None => self.writer.flush(),
        }
    }
}

/// Per-runtime cap for Tokio's blocking thread pool.
///
/// Tokio defaults to 512 blocking threads per runtime. Kingfisher can run the
/// main and artifact-fetcher runtimes at the same time, so keeping each runtime
/// below that default avoids runaway thread growth during validation-heavy scans.
pub fn tokio_blocking_threads_limit(num_jobs: usize) -> usize {
    num_jobs
        .saturating_mul(TOKIO_BLOCKING_THREADS_PER_JOB)
        .clamp(MIN_TOKIO_BLOCKING_THREADS, MAX_TOKIO_BLOCKING_THREADS)
}

/// Default upper bound (64 MiB) for buffered JSON API responses.
pub(crate) const DEFAULT_API_RESPONSE_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound (64 KiB) for diagnostic error response bodies.
pub(crate) const ERROR_BODY_MAX_BYTES: usize = 64 * 1024;
/// Per-response upper bound (32 MiB) for repository artifact and Postman downloads.
pub(crate) const ARTIFACT_RESPONSE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Aggregate per-source written byte budget (256 MiB) for repository artifact exports.
pub(crate) const ARTIFACT_TOTAL_MAX_BYTES: usize = 256 * 1024 * 1024;
/// Maximum number of pages fetched per repository artifact list endpoint.
pub(crate) const ARTIFACT_MAX_PAGES: usize = 1_000;
/// Maximum number of items written per repository artifact export.
pub(crate) const ARTIFACT_MAX_ITEMS: usize = 50_000;

/// Read an HTTP response body into bytes up to `max_bytes`, failing fast if
/// `Content-Length` or streamed bytes exceed the limit.
#[inline(never)]
pub(crate) async fn read_response_bytes_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        anyhow::bail!("HTTP response size {len} bytes exceeds maximum allowed {max_bytes} bytes");
    }
    let initial = resp.content_length().map(|n| n.min(64 * 1024) as usize).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial);
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("HTTP response body exceeded maximum allowed {max_bytes} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Read an HTTP response body into bytes without monomorphizing `reqwest::Response::json::<T>`.
#[inline(never)]
pub(crate) async fn read_response_bytes(resp: reqwest::Response) -> anyhow::Result<Vec<u8>> {
    read_response_bytes_limited(resp, DEFAULT_API_RESPONSE_MAX_BYTES).await
}

/// Read at most `max_bytes` from an HTTP response body as lossy UTF-8 text (for error diagnostics).
#[inline(never)]
pub(crate) async fn read_response_text_prefix(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut truncated = false;
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("...[truncated]");
    }
    text
}

/// Format a UTC `jiff::Timestamp` in RFC 3339 matching chrono's `SecondsFormat::AutoSi` + `use_z`.
pub(crate) fn format_rfc3339_auto_si(ts: jiff::Timestamp) -> String {
    let nanos = ts.subsec_nanosecond();
    let precision = if nanos == 0 {
        Some(0)
    } else if nanos % 1_000_000 == 0 {
        Some(3)
    } else if nanos % 1_000 == 0 {
        Some(6)
    } else {
        Some(9)
    };
    jiff::fmt::temporal::DateTimePrinter::new().precision(precision).timestamp_to_string(&ts)
}

/// Format a UTC `jiff::Timestamp` in whole-second RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_rfc3339_secs(ts: jiff::Timestamp) -> String {
    jiff::fmt::temporal::DateTimePrinter::new().precision(Some(0)).timestamp_to_string(&ts)
}

/// Format a UTC `jiff::Timestamp` in millisecond RFC 3339 (`YYYY-MM-DDTHH:MM:SS.sssZ`).
pub(crate) fn format_rfc3339_millis(ts: jiff::Timestamp) -> String {
    jiff::fmt::temporal::DateTimePrinter::new().precision(Some(3)).timestamp_to_string(&ts)
}

/// Format a UTC `jiff::Timestamp` in RFC 3339 with `+00:00` offset (matching `chrono::DateTime::<Utc>::to_rfc3339`).
pub(crate) fn format_rfc3339_utc_offset(ts: jiff::Timestamp) -> String {
    let nanos = ts.subsec_nanosecond();
    let precision = if nanos == 0 {
        Some(0)
    } else if nanos % 1_000_000 == 0 {
        Some(3)
    } else if nanos % 1_000 == 0 {
        Some(6)
    } else {
        Some(9)
    };
    jiff::fmt::temporal::DateTimePrinter::new()
        .precision(precision)
        .timestamp_with_offset_to_string(&ts, jiff::tz::Offset::UTC)
}

/// Format a `jiff::ZonedDateTime` in strict RFC 3339 with its numeric offset (no `[IANA]` suffix).
pub(crate) fn format_zoned_rfc3339(zdt: &jiff::ZonedDateTime) -> String {
    let ts = zdt.timestamp();
    let nanos = ts.subsec_nanosecond();
    let precision = if nanos == 0 {
        Some(0)
    } else if nanos % 1_000_000 == 0 {
        Some(3)
    } else if nanos % 1_000 == 0 {
        Some(6)
    } else {
        Some(9)
    };
    jiff::fmt::temporal::DateTimePrinter::new()
        .precision(precision)
        .timestamp_with_offset_to_string(&ts, zdt.offset())
}

/// Parse an RFC 3339 / ISO 8601 timestamp with numeric offset (including `Z`, `+HH:MM`, or `+HHMM`).
pub(crate) fn parse_rfc3339_with_offset(
    input: &str,
) -> Option<(jiff::Timestamp, jiff::tz::Offset)> {
    let pieces = jiff::fmt::temporal::Pieces::parse(input).ok()?;
    let time = pieces.time()?;
    let offset = pieces.to_numeric_offset()?;
    let ts = offset.to_timestamp(pieces.date().to_datetime(time)).ok()?;
    Some((ts, offset))
}

/// Parse a UTC/offset RFC 3339 timestamp string into a `jiff::Timestamp`.
pub(crate) fn parse_rfc3339_timestamp(input: &str) -> Option<jiff::Timestamp> {
    parse_rfc3339_with_offset(input).map(|(ts, _)| ts)
}

/// Interns a string once and returns a `'static` reference to it.
pub fn intern(s: &str) -> &'static str {
    static INTERN: LazyLock<DashSet<&'static str>> = LazyLock::new(|| DashSet::with_capacity(512));

    // Fast path: string already interned?
    if let Some(existing) = INTERN.get(s) {
        return *existing;
    }

    // Slow path: allocate one new copy for eternity.
    let static_str: &'static str = Box::leak(s.to_owned().into_boxed_str());
    INTERN.insert(static_str);
    static_str
}

/// Absolute lexical path for comparisons, including paths that do not exist yet.
/// This deliberately does not resolve symlinks; callers handle file identity separately.
pub(crate) fn normalize_absolute_path(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    // Absolute paths never need a current-directory fallback. Saturating at the
    // filesystem root preserves the historical handling of `/../../file`.
    let normalized = gix::path::normalize_saturating(absolute.into(), Path::new(""))
        .map_err(std::io::Error::other)?;
    // gix intentionally preserves separators and leading dots; file-identity
    // checks also need trailing separators removed, as before.
    Ok(normalized
        .components()
        .filter(|component| !matches!(component, std::path::Component::CurDir))
        .collect())
}

pub fn is_safe_path(path: &Path) -> std::io::Result<bool> {
    // Preserve the normalizability check (including the empty-path case), not
    // a sandbox: callers may intentionally scan outside the current directory.
    if path.as_os_str().is_empty() {
        return Ok(true);
    }
    Ok(normalize_absolute_path(path)
        .map(|path| !path.components().any(|c| matches!(c, std::path::Component::ParentDir)))
        .unwrap_or(false))
}

/// Expands a leading `~` in a path to the current user's home directory.
///
/// Shells only expand `~` when it begins a whole word, so arguments such as
/// `--rules-path=~/rules` reach Kingfisher with the tilde still literal. If the
/// home directory cannot be resolved, the path is returned unchanged so callers
/// report their usual "path does not exist" errors.
pub fn expand_tilde(path: &Path) -> PathBuf {
    expand_tilde_with_home(path, current_user_home().as_deref())
}

fn current_user_home() -> Option<String> {
    if cfg!(windows) {
        if let Ok(profile) = env::var("USERPROFILE")
            && !profile.is_empty()
        {
            return Some(profile);
        }
        if let (Ok(drive), Ok(home_path)) = (env::var("HOMEDRIVE"), env::var("HOMEPATH"))
            && !drive.is_empty()
            && !home_path.is_empty()
        {
            return Some(format!("{drive}{home_path}"));
        }
        return None;
    }

    env::var("HOME").ok().filter(|home| !home.is_empty())
}

fn expand_tilde_with_home(path: &Path, home: Option<&str>) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    // The backslash separator form is only meaningful on Windows; on Unix a
    // backslash is a regular filename character, so `~\rules` names a literal
    // file and must not be rewritten to a home-relative path.
    let windows_backslash_form = cfg!(windows) && text.starts_with("~\\");
    if text != "~" && !text.starts_with("~/") && !windows_backslash_form {
        return path.to_path_buf();
    }
    let Some(home) = home.filter(|home| !home.is_empty()) else {
        return path.to_path_buf();
    };
    if text == "~" {
        return PathBuf::from(home);
    }
    // Replace only the leading '~'; the original separator is preserved so an
    // expanded home suffix cannot change how the remainder is joined.
    PathBuf::from(format!("{home}{}", &text[1..]))
}

pub fn redact_value(value: &str) -> String {
    let mut hasher = Hasher::new();
    hasher.update(APP_SALT.as_bytes());
    hasher.update(value.as_bytes());
    let hash = hasher.finalize();
    format!("[REDACTED:{}]", hash_to_short_id(&hash))
}

/// Enables or disables global output redaction.
pub fn set_redaction_enabled(enabled: bool) {
    REDACTION_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Returns true if redaction is enabled for user-facing output.
pub fn redaction_enabled() -> bool {
    REDACTION_ENABLED.load(Ordering::Relaxed)
}

/// Returns either the original value or a redacted placeholder depending on
/// the current redaction setting.
pub fn display_value(value: &str) -> Cow<'_, str> {
    if redaction_enabled() { Cow::Owned(redact_value(value)) } else { Cow::Borrowed(value) }
}
// Generate a random salt (16-character alphanumeric string)
fn generate_salt() -> String {
    let bytes: [u8; 16] = rand::rng().random();
    hex::encode(bytes)
}
// Convert full hash to shorter identifier
fn hash_to_short_id(hash: &blake3::Hash) -> String {
    hash.to_hex().chars().take(8).collect()
}
/// Represents a countable item with properly pluralized log messages.
pub enum Counted<'a> {
    Regular { singular: &'a str, count: usize },
    Explicit { singular: &'a str, count: usize, plural: &'a str },
}
impl<'a> Counted<'a> {
    /// Creates a `Counted` with explicit singular and plural forms.
    pub fn new(count: usize, singular: &'a str, plural: &'a str) -> Self {
        Counted::Explicit { singular, plural, count }
    }

    /// Creates a `Counted` with a singular form, automatically pluralizing by
    /// adding "s".
    pub fn regular(count: usize, singular: &'a str) -> Self {
        Counted::Regular { singular, count }
    }
}
impl<'a> std::fmt::Display for Counted<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Counted::Explicit { singular, plural, count } => {
                write!(f, "{} {}", count, if *count == 1 { singular } else { plural })
            }
            Counted::Regular { singular, count } => {
                write!(f, "{} {}{}", count, singular, if *count == 1 { "" } else { "s" })
            }
        }
    }
}
/// Returns a buffered writer for a specified file path or stdout if none is
/// provided.
pub fn get_writer_for_file_or_stdout<P: AsRef<Path>>(
    path: Option<P>,
) -> std::io::Result<Box<dyn std::io::Write>> {
    match path {
        None => Ok(Box::new(BufWriter::new(stdout()))),
        Some(p) => Ok(Box::new(BufWriter::new(create_no_follow(p.as_ref())?))),
    }
}

/// Create (truncating) a file for writing, refusing to follow a symlink at the
/// final path component.
///
/// A scanned repository can contain a symlink at an output path (e.g.
/// `report.json` in the workspace). Plain `File::create` follows it and
/// truncates whatever the link targets, letting a malicious repo clobber files
/// outside the workspace as the scanner user. `O_NOFOLLOW` makes the open fail
/// atomically when the final component is a symlink on Unix. Other platforms
/// use a pre-open check, which cannot eliminate the replacement race.
pub fn create_no_follow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    // Without O_NOFOLLOW, fall back to a pre-open symlink check. This is racy
    // (TOCTOU) but still rejects the common case of a committed symlink sitting
    // at the report path.
    #[cfg(not(unix))]
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("refusing to write output through symlink: {}", path.display()),
        ));
    }

    match opts.open(path) {
        Ok(file) => Ok(file),
        // O_NOFOLLOW surfaces a symlinked final component as ELOOP; report it as
        // a clear refusal rather than the opaque OS message.
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("refusing to write output through symlink: {}", path.display()),
        )),
        Err(e) => Err(e),
    }
}

/// Atomically create a brand-new file for writing without overwriting an existing
/// entry or following a symlink at the final path component.
pub fn create_new_no_follow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    #[cfg(not(unix))]
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("refusing to write output through symlink: {}", path.display()),
        ));
    }

    opts.open(path)
}
/// Returns a buffered reader for a specified file path or stdin if none is
/// provided.
pub fn get_reader_for_file_or_stdin<P: AsRef<Path>>(
    path: Option<P>,
) -> std::io::Result<Box<dyn std::io::Read>> {
    match path {
        None => Ok(Box::new(BufReader::new(stdin()))),
        Some(p) => Ok(Box::new(BufReader::new(File::open(p)?))),
    }
}
/// Determines whether the input string is valid Base64.
pub fn is_base64(input: &str) -> bool {
    input.len().is_multiple_of(4)
        && input
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'='))
}

/// Shortens a file name to at most `max_bytes` bytes, keeping its start and its end (where the
/// extension is) and cutting only between characters.
pub fn shorten_file_name(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_owned();
    }
    let tail_budget = max_bytes / 5;
    let head_budget = max_bytes.saturating_sub(tail_budget + 1);
    let mut head_end = head_budget.min(name.len());
    while !name.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = name.len().saturating_sub(tail_budget);
    while !name.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!("{}_{}", &name[..head_end], &name[tail_start..])
}

/// Trims the edges of a downloaded file name: spaces and trailing dots, which Windows drops, and
/// leading dots, except the single one of a dotfile such as `.env` that extension filters need.
pub fn trim_file_name_edges(name: &str) -> &str {
    let name = name.trim_start_matches(' ');
    let name = match name.strip_prefix('.') {
        Some(rest) if !rest.starts_with('.') => name,
        _ => name.trim_start_matches('.'),
    };
    name.trim_end_matches([' ', '.'])
}

/// True when JSON would escape part of `text`: quotes, backslashes and line breaks.
pub fn json_escapes(text: &str) -> bool {
    text.chars().any(|c| c == '"' || c == '\\' || c.is_control())
}

/// A dropped connection, a timeout or a body cut short: another attempt may succeed.
pub fn is_transient_reqwest_error(error: &reqwest::Error) -> bool {
    error.is_connect()
        || error.is_timeout()
        || error.is_request()
        || error.is_body()
        || error.is_decode()
}

/// Like [`is_transient_reqwest_error`], for an error that wraps one.
pub fn is_transient_transport_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<reqwest::Error>().is_some_and(is_transient_reqwest_error))
}

/// How long to wait before retry number `attempt` (counted from 0): 1, 2, 4 seconds.
pub fn retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(1 << attempt.min(4))
}

/// One retry allowance for a logical GET, including the response body and any
/// redirect hops. Retrying the entire download around a separate request retry
/// loop would multiply the number of attempts on a persistent failure.
#[derive(Default)]
pub(crate) struct AtlassianRetries {
    retries: u32,
}

impl AtlassianRetries {
    pub(crate) async fn get<T, F: Future<Output = anyhow::Result<T>>>(
        &mut self,
        request: impl Fn() -> reqwest::RequestBuilder,
        context: &'static str,
        read: impl Fn(reqwest::Response) -> F,
    ) -> anyhow::Result<T> {
        use std::time::Duration;

        const MAX_RETRIES: u32 = 3;
        loop {
            let result = match request().send().await {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if self.retries < MAX_RETRIES && matches!(status, 429 | 502..=504) {
                        let delay = if status == 429 {
                            response
                                .headers()
                                .get(reqwest::header::RETRY_AFTER)
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.parse::<u64>().ok())
                                .map(|secs| Duration::from_secs(secs.min(30)))
                                .unwrap_or_else(|| Duration::from_millis(250 << self.retries))
                        } else {
                            retry_delay(self.retries)
                        };
                        drop(response);
                        self.retries += 1;
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    read(response).await
                }
                // Query strings can include search text or signed download parameters.
                Err(error) => Err(anyhow::Error::new(error.without_url()).context(context)),
            };
            match result {
                Err(error)
                    if self.retries < MAX_RETRIES && is_transient_transport_error(&error) =>
                {
                    tracing::debug!("Retrying an Atlassian GET after: {error:#}");
                    let delay = retry_delay(self.retries);
                    self.retries += 1;
                    tokio::time::sleep(delay).await;
                }
                result => return result,
            }
        }
    }
}

/// Stable-partitions `items` so elements where `predicate` returns `true` come first,
/// preserving relative order within both partitions without instantiating `slice::sort`.
pub(crate) fn stable_partition_vec<T>(items: &mut Vec<T>, mut predicate: impl FnMut(&T) -> bool) {
    if items.len() < 2 {
        return;
    }
    let mut keep = Vec::with_capacity(items.len());
    let mut rest = Vec::new();
    for item in items.drain(..) {
        if predicate(&item) {
            keep.push(item);
        } else {
            rest.push(item);
        }
    }
    keep.append(&mut rest);
    *items = keep;
}

/// Non-generic stable index sort used by [`sort_stable_by`] so cold call sites share
/// one `slice::sort_by` monomorphization instead of instantiating driftsort per element type.
#[inline(never)]
fn sort_indices_stable(
    len: usize,
    cmp: &mut dyn FnMut(usize, usize) -> std::cmp::Ordering,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..len).collect();
    order.sort_by(|&a, &b| cmp(a, b));
    order
}

/// Stably sorts `items` in place using a shared non-generic index sort and O(n) cycle swaps.
pub(crate) fn sort_stable_by<T>(
    items: &mut [T],
    mut cmp: impl FnMut(&T, &T) -> std::cmp::Ordering,
) {
    let len = items.len();
    if len < 2 {
        return;
    }
    let mut order = sort_indices_stable(len, &mut |a, b| cmp(&items[a], &items[b]));
    for i in 0..len {
        if order[i] == i {
            continue;
        }
        let mut cur = i;
        while order[cur] != i {
            let next = order[cur];
            items.swap(cur, next);
            order[cur] = cur;
            cur = next;
        }
        order[cur] = cur;
    }
}

#[cfg(test)]
mod sort_tests {
    use super::{sort_stable_by, stable_partition_vec};

    #[test]
    fn stable_partition_preserves_relative_order() {
        let mut items = vec![(1, false), (2, true), (3, false), (4, true), (5, true), (6, false)];
        stable_partition_vec(&mut items, |(_, keep)| *keep);
        assert_eq!(
            items,
            vec![(2, true), (4, true), (5, true), (1, false), (3, false), (6, false)]
        );
    }

    #[test]
    fn sort_stable_by_matches_slice_sort_stability() {
        let mut actual = vec![(3, 'a'), (1, 'b'), (2, 'c'), (1, 'd'), (3, 'e'), (2, 'f'), (0, 'g')];
        let mut expected = actual.clone();
        sort_stable_by(&mut actual, |a, b| a.0.cmp(&b.0));
        expected.sort_by_key(|a| a.0);
        assert_eq!(actual, expected);
    }
}

/// Stream an attachment into a fresh file on every attempt. Discard a partial
/// file before retrying or skipping an oversized download.
pub(crate) async fn save_atlassian_attachment(
    mut response: reqwest::Response,
    dest: &Path,
    limit: Option<u64>,
) -> anyhow::Result<bool> {
    use anyhow::Context;
    use tokio::io::AsyncWriteExt;

    if let (Some(limit), Some(length)) = (limit, response.content_length())
        && length > limit
    {
        return Ok(false);
    }

    let mut file = tokio::fs::File::create(dest)
        .await
        .with_context(|| format!("Failed to create {}", dest.display()))?;
    let mut written = 0u64;
    let result = async {
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)
            .context("Failed while downloading an attachment")?
        {
            written = written.saturating_add(chunk.len() as u64);
            if limit.is_some_and(|limit| written > limit) {
                return Ok(false);
            }
            file.write_all(&chunk)
                .await
                .with_context(|| format!("Failed to write {}", dest.display()))?;
        }
        file.flush().await.with_context(|| format!("Failed to write {}", dest.display()))?;
        Ok(true)
    }
    .await;
    drop(file);
    if !matches!(result, Ok(true)) {
        let _ = tokio::fs::remove_file(dest).await;
    }
    result
}

/// Heuristic check whether a path points to test files or directories.
///
/// Looks for common substrings like "test", "tests", "spec", "fixture", or
/// "example" in any path component. Case-insensitive.
pub fn is_test_like_path(path: &Path) -> bool {
    path.components().any(|c| {
        if let std::path::Component::Normal(os) = c
            && let Some(name) = os.to_str()
        {
            let name = name.to_ascii_lowercase();
            return name.contains("test")
                || name.contains("spec")
                || name.contains("fixture")
                || name.contains("example")
                || name.contains("sample");
        }
        false
    })
}

#[cfg(test)]
mod io_tests;

#[cfg(test)]
mod tests {
    use std::{
        io::{Cursor, Read, Write},
        path::PathBuf,
    };

    use super::{is_test_like_path, *};

    #[test]
    fn long_file_names_are_cut_by_bytes_between_characters() {
        assert_eq!(shorten_file_name("report.txt", 100), "report.txt");

        let emoji = format!("{}.txt", "\u{1F600}".repeat(76));
        assert!(emoji.chars().count() <= 80 && emoji.len() > 255);
        let short = shorten_file_name(&emoji, 100);
        assert!(short.len() <= 100, "{} bytes", short.len());
        assert!(short.starts_with('\u{1F600}') && short.ends_with(".txt"));

        let ascii = format!("{}.tar.gz", "a".repeat(300));
        let short = shorten_file_name(&ascii, 100);
        assert!(short.len() <= 100 && short.ends_with(".tar.gz"));
    }

    #[test]
    fn cli_utility_path_normalization_does_not_require_existing_components() {
        let directory = tempfile::tempdir().unwrap();
        let expected = directory.path().join("report.json");
        let input = directory.path().join("missing").join("..").join("report.json");
        assert!(!input.exists());
        assert_eq!(normalize_absolute_path(&input).unwrap(), expected);
    }

    #[test]
    fn cli_utility_path_normalization_matches_relative_and_absolute_inputs() {
        let cwd = std::env::current_dir().unwrap();
        for input in [".", "./", "a/..", "a/../."] {
            assert_eq!(normalize_absolute_path(Path::new(input)).unwrap(), cwd, "{input}");
        }
        for input in ["report.json", "./report.json", "a/../report.json"] {
            assert_eq!(
                normalize_absolute_path(Path::new(input)).unwrap(),
                cwd.join("report.json"),
                "{input}"
            );
        }
    }

    #[test]
    fn cli_utility_path_normalization_cleans_dots_and_trailing_separators() {
        let directory = tempfile::tempdir().unwrap();
        let expected = directory.path().join("missing");
        for input in [expected.join("."), expected.join("")] {
            assert_eq!(normalize_absolute_path(&input).unwrap().as_os_str(), expected.as_os_str());
        }
    }

    #[test]
    fn cli_utility_path_normalization_saturates_at_filesystem_root() {
        let cwd = std::env::current_dir().unwrap();
        let root = cwd.ancestors().last().unwrap();
        let input = root.join("..").join("..").join("report.json");
        assert_eq!(normalize_absolute_path(&input).unwrap(), root.join("report.json"));
    }

    #[test]
    fn cli_utility_file_path_check_preserves_parent_relative_inputs() {
        // This is a file-path normalizability check, not a sandbox: scanning a
        // parent directory has always been allowed, including paths above CWD.
        for input in ["", ".", "..", "../report.json", "a/../../report.json"] {
            assert!(is_safe_path(Path::new(input)).unwrap(), "{input}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn cli_utility_path_normalization_preserves_non_utf8_names() {
        use std::os::unix::ffi::OsStringExt;

        let cwd = std::env::current_dir().unwrap();
        let filename = std::ffi::OsString::from_vec(b"report-\xff.json".to_vec());
        let input = Path::new("missing").join("..").join(&filename);
        assert_eq!(normalize_absolute_path(&input).unwrap(), cwd.join(filename));
    }

    #[cfg(windows)]
    #[test]
    fn cli_utility_path_normalization_preserves_windows_prefixes() {
        for (input, expected) in [
            (r"C:\workspace\missing\..\report.json", r"C:\workspace\report.json"),
            (r"C:\..\..\report.json", r"C:\report.json"),
            (r"\\server\share\missing\..\report.json", r"\\server\share\report.json"),
            (r"\\?\C:\workspace\missing\..\report.json", r"\\?\C:\workspace\report.json"),
        ] {
            assert_eq!(normalize_absolute_path(Path::new(input)).unwrap(), Path::new(expected));
        }
    }

    #[test]
    fn tokio_blocking_threads_limit_scales_and_caps() {
        assert_eq!(tokio_blocking_threads_limit(0), 32);
        assert_eq!(tokio_blocking_threads_limit(1), 32);
        assert_eq!(tokio_blocking_threads_limit(4), 32);
        assert_eq!(tokio_blocking_threads_limit(8), 64);
        assert_eq!(tokio_blocking_threads_limit(32), 256);
        assert_eq!(tokio_blocking_threads_limit(usize::MAX), 256);
    }

    /// Paths that **should** be classified as test-like.
    #[test]
    fn test_is_test_like_path_positive() {
        let positives = [
            "src/tests/helpers.rs",
            "/project/spec/controllers/user_spec.rb",
            "C:\\repo\\fixtures\\config.json",
            "examples/hello_world/main.go",
            "/home/user/scripts/local-testCert.pem",
            "samples/data/sample_input.txt",
        ];

        for p in positives {
            assert!(
                is_test_like_path(Path::new(p)),
                "Path {p:?} was expected to be test-like but was not"
            );
        }
    }

    /// Paths that **should not** be classified as test-like.
    #[test]
    fn test_is_test_like_path_negative() {
        let negatives = [
            "src/main.rs",
            "/opt/service/config/production.yml",
            "C:\\Program Files\\app\\README.md",
            "docs/architecture/overview.md",
            "assets/images/logo.png",
        ];

        for p in negatives {
            assert!(
                !is_test_like_path(Path::new(p)),
                "Path {p:?} was incorrectly classified as test-like"
            );
        }
    }

    #[test]
    fn test_counted_display_regular() {
        let single = Counted::regular(1, "rule");
        let multiple = Counted::regular(3, "rule");
        assert_eq!(format!("{}", single), "1 rule");
        assert_eq!(format!("{}", multiple), "3 rules");
    }
    #[test]
    fn test_counted_display_explicit() {
        let single = Counted::new(1, "person", "people");
        let multiple = Counted::new(5, "person", "people");
        assert_eq!(format!("{}", single), "1 person");
        assert_eq!(format!("{}", multiple), "5 people");
    }
    #[test]
    fn test_get_writer_for_file_or_stdout_stdout() {
        use std::io::Write;
        // Test writing to stdout
        let mut writer = get_writer_for_file_or_stdout::<PathBuf>(None).unwrap();
        // Write a test string to ensure it's writing to stdout without errors
        let result = writer.write(b"Test output to stdout\n");
        assert!(result.is_ok(), "Failed to write to stdout");
    }
    #[test]
    fn test_get_writer_for_file_or_stdout_file() {
        let temp_file = tempfile::NamedTempFile::new().unwrap();
        let path = temp_file.path().to_path_buf();
        // Test writing to a file
        let mut writer = get_writer_for_file_or_stdout(Some(&path)).unwrap();
        writer.write_all(b"Test content").unwrap();
        writer.flush().unwrap();
        // Verify file content
        let mut file_content = String::new();
        std::fs::File::open(&path).unwrap().read_to_string(&mut file_content).unwrap();
        assert_eq!(file_content, "Test content");
    }
    #[cfg(unix)]
    #[test]
    fn test_get_writer_for_file_refuses_symlink() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, b"ORIGINAL_CONTENT").unwrap();

        // Simulate a malicious symlink planted at the report output path.
        let link = dir.path().join("report.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = get_writer_for_file_or_stdout(Some(&link)).err();
        assert!(err.is_some(), "writer must refuse a symlinked output path");

        // The symlink target must be left untouched (not truncated).
        assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL_CONTENT");

        // A regular (non-symlink) path still works and truncates as before.
        let regular = dir.path().join("plain.json");
        std::fs::write(&regular, b"stale").unwrap();
        let mut writer = get_writer_for_file_or_stdout(Some(&regular)).unwrap();
        writer.write_all(b"fresh").unwrap();
        writer.flush().unwrap();
        drop(writer);
        assert_eq!(std::fs::read(&regular).unwrap(), b"fresh");
    }
    #[test]
    fn test_get_reader_for_file_or_stdin_stdin() {
        // Test reading from stdin (mocked)
        let input = b"stdin test content";
        let mut stdin_mock = Cursor::new(input);
        let mut reader = BufReader::new(&mut stdin_mock);
        let mut buffer = String::new();
        reader.read_to_string(&mut buffer).unwrap();
        assert_eq!(buffer, "stdin test content");
    }
    #[test]
    fn test_get_reader_for_file_or_stdin_file() {
        let temp_file = tempfile::NamedTempFile::new().unwrap();
        let path = temp_file.path().to_path_buf();
        std::fs::write(&path, "File test content").unwrap();
        // Test reading from a file
        let mut reader = get_reader_for_file_or_stdin(Some(&path)).unwrap();
        let mut buffer = String::new();
        reader.read_to_string(&mut buffer).unwrap();
        assert_eq!(buffer, "File test content");
    }
    #[test]
    fn test_is_base64_valid() {
        let valid_base64 = "SGVsbG8gV29ybGQh"; // "Hello World!" in Base64
        let valid_base64_with_padding = "SGVsbG8gdGhpcyB3b3JsZAo=";
        let valid_empty = "";
        assert!(is_base64(valid_base64));
        assert!(is_base64(valid_base64_with_padding));
        assert!(is_base64(valid_empty));
    }
    #[test]
    fn test_is_base64_invalid() {
        let invalid_base64 = "Hello World!";
        let invalid_length = "SGVsbG8"; // Not divisible by 4
        let invalid_characters = "SGVsbG8$V29ybGQh";
        assert!(!is_base64(invalid_base64));
        assert!(!is_base64(invalid_length));
        assert!(!is_base64(invalid_characters));
    }

    #[test]
    fn progress_log_writer_preserves_diagnostics_with_and_without_a_spinner() {
        for terminal in [None, Some(indicatif::ProgressBar::hidden())] {
            let mut writer = ProgressLogWriter { writer: Vec::new(), terminal };
            writer.write_all(b"warning: actionable diagnostic\n").unwrap();
            writer.flush().unwrap();
            assert_eq!(writer.writer, b"warning: actionable diagnostic\n");
        }
    }

    #[test]
    fn test_expand_tilde_expands_leading_tilde() {
        assert_eq!(
            expand_tilde_with_home(Path::new("~/rules"), Some("/home/alice")),
            PathBuf::from("/home/alice/rules")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("~/src/kingfisher-rules-113"), Some("/home/alice")),
            PathBuf::from("/home/alice/src/kingfisher-rules-113")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("~"), Some("/home/alice")),
            PathBuf::from("/home/alice")
        );
    }

    #[test]
    fn test_expand_tilde_leaves_other_paths_untouched() {
        assert_eq!(
            expand_tilde_with_home(Path::new("/abs/rules"), Some("/home/alice")),
            PathBuf::from("/abs/rules")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("relative/rules"), Some("/home/alice")),
            PathBuf::from("relative/rules")
        );
        // Mid-path tildes are not shell-expanded either.
        assert_eq!(
            expand_tilde_with_home(Path::new("rules/~"), Some("/home/alice")),
            PathBuf::from("rules/~")
        );
    }

    #[test]
    fn test_expand_tilde_without_home_is_passthrough() {
        assert_eq!(expand_tilde_with_home(Path::new("~/rules"), None), PathBuf::from("~/rules"));
        assert_eq!(
            expand_tilde_with_home(Path::new("~/rules"), Some("")),
            PathBuf::from("~/rules")
        );
    }

    #[test]
    fn test_expand_tilde_preserves_literal_after_tilde() {
        // A home whose expansion happens to end in a separator must not collapse
        // or duplicate the following separator.
        assert_eq!(
            expand_tilde_with_home(Path::new("~/rules"), Some("/home/alice/")),
            PathBuf::from("/home/alice//rules")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("~rules"), Some("/home/alice")),
            PathBuf::from("~rules")
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_expand_tilde_handles_windows_style_separator() {
        assert_eq!(
            expand_tilde_with_home(Path::new("~\\rules"), Some(r"C:\Users\alice")),
            PathBuf::from(r"C:\Users\alice\rules")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn test_expand_tilde_backslash_form_is_literal_on_unix() {
        // On Unix a backslash is a normal filename character, so `~\rules`
        // must not be rewritten to a home-relative path.
        assert_eq!(
            expand_tilde_with_home(Path::new("~\\rules"), Some("/home/alice")),
            PathBuf::from("~\\rules")
        );
    }

    #[test]
    fn test_expand_tilde_non_tilde_path_is_deterministic() {
        // The public entry point must not depend on the environment for paths
        // that need no expansion.
        assert_eq!(expand_tilde(Path::new("/abs/rules")), PathBuf::from("/abs/rules"));
    }
}

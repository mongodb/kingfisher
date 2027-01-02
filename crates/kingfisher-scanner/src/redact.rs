//! Offline rewriting of UTF-8 text and high-throughput resilient log streams.
//!
//! Compile rules once into a [`Redactor`] and start a fresh session (including
//! `{n}` numbering and multi-line PEM private-key guard state) for each input.

use std::{
    cell::OnceCell,
    collections::{HashMap, VecDeque},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    ops::{ControlFlow, Range},
    path::PathBuf,
    sync::{Arc, LazyLock},
};

use anyhow::{Result, anyhow, ensure};
use aws_lc_rs::digest::{self, SHA256};
use kingfisher_core::calculate_shannon_entropy;
use kingfisher_rules::{
    BetterleaksExpr, Confidence, MetaMatcher, Rule, RuleScratch, Rules, RulesDatabase,
    betterleaks_filter::{
        BetterleaksFilterContext, BetterleaksFilterFragment, BetterleaksFilterLineCache,
        BetterleaksFilterPrefix,
    },
    gate, get_builtin_rules,
};
use parking_lot::{Condvar, Mutex};
use regex_automata::{Span as MetaSpan, util::captures::Captures as MetaCaptures};

use crate::{ScanControl, line_index::LineIndex, primitives};

/// Maximum per-record byte limit accepted by strict and resilient modes (32 MiB).
pub const MAX_RECORD_LIMIT: usize = 32 << 20;
/// Default maximum number of distinct secrets tracked for `{n}` numbering.
pub const DEFAULT_MAX_NUMBERED_SECRETS: usize = 65_536;
const IO_BUF_CAPACITY: usize = 64 << 10;
const PARALLEL_CHUNK_BYTES: usize = 256 << 10;
/// Minimum buffered bytes before submitting a chunk to the parallel pool while
/// bulk reads (`>= PARALLEL_BULK_MIN_READ`) keep arriving (e.g. 16 KiB macOS pipe reads).
const PARALLEL_MIN_CHUNK_BYTES: usize = 64 << 10;
const PARALLEL_BULK_MIN_READ: usize = 16 << 10;
const PARALLEL_TRIGGER_BYTES: usize = 128 << 10;
const DEFAULT_AUTO_MAX_JOBS: usize = 16;
const MAX_PARALLEL_JOBS: usize = 128;
const MAX_OVERLAP: usize = 4096;
/// Default PEM guard line reset threshold in resilient mode.
pub const DEFAULT_RESILIENT_PEM_LINES: usize = 256;

/// The boundary at which the reader may release text to the writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Flush each LF or CRLF record, including a final partial line at EOF.
    Stream,
    /// Match the entire input, including across newlines, before writing.
    Whole,
}

/// Configuration for streaming or whole-document redaction.
#[derive(Clone, Debug)]
pub struct StreamOptions {
    /// Stream line-by-line or buffer the whole document before rewriting.
    pub mode: Mode,
    /// Replacement text. Include `{n}` for stable per-session numbering.
    pub replacement: String,
    /// When true, never abort the stream on invalid UTF-8, NUL bytes,
    /// oversized lines, deeply nested PEM markers, or numbering table growth.
    pub resilient: bool,
    /// Per-record byte limit (`1..=32 MiB`). Strict mode rejects oversized
    /// records. Resilient mode scans them with at most 4 KiB of overlap,
    /// capped by this limit. Patterns needing more context across a window
    /// boundary can be missed.
    pub max_record_bytes: usize,
    /// Maximum distinct secrets tracked for `{n}` numbering. Strict mode
    /// fails closed on overflow; resilient mode evicts the oldest entries in
    /// FIFO order while assigning monotonic IDs.
    pub max_numbered_secrets: usize,
    /// Maximum consecutive lines redacted after an unclosed
    /// `-----BEGIN ... PRIVATE KEY-----` header before auto-resetting the PEM
    /// guard. `0` disables auto-reset (strict default). Resilient mode
    /// defaults to 256 lines.
    pub max_pem_lines: usize,
    /// Nested Base64 decoding depth (`0..=5`, default `2`).
    pub max_decode_depth: usize,
    /// Maximum worker threads for bulk streaming redaction (`0` = automatic up
    /// to 16 CPUs; `1` = single-threaded). Small inputs and live line-by-line
    /// pipes stay on the single-threaded low-latency fast path even when `jobs`
    /// allows parallelism. Ignored in [`Mode::Whole`].
    pub jobs: usize,
}

impl Default for StreamOptions {
    fn default() -> Self {
        Self {
            mode: Mode::Stream,
            replacement: "[REDACTED]".into(),
            resilient: false,
            max_record_bytes: MAX_RECORD_LIMIT,
            max_numbered_secrets: DEFAULT_MAX_NUMBERED_SECRETS,
            max_pem_lines: 0,
            max_decode_depth: 2,
            jobs: 0,
        }
    }
}

impl StreamOptions {
    /// Preset for long-running production log streams (e.g. stdout pipes,
    /// Kubernetes/Docker logs, syslog, Fluentd/Vector).
    pub fn resilient_stream() -> Self {
        Self {
            mode: Mode::Stream,
            resilient: true,
            max_pem_lines: DEFAULT_RESILIENT_PEM_LINES,
            ..Self::default()
        }
    }
}

/// Counters recorded during a redaction pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedactStats {
    pub records_processed: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub redactions: u64,
    pub invalid_utf8_records: u64,
    pub oversized_records: u64,
    pub pem_guard_resets: u64,
    pub number_evictions: u64,
}

/// Reusable compiled rule set for secret redaction.
///
/// Each call starts with an independent stream state (numbering table and
/// multi-line private-key guard). Inline ignore comments in untrusted input are
/// never honored during redaction, and hidden component rules remain active so
/// partial secrets on live streams are redacted without waiting for companions.
/// Source discovery exclusions never skip an explicitly supplied input. Each
/// rule's own path restrictions and finding filters still apply.
pub struct Redactor {
    rules_db: Arc<RulesDatabase>,
    builtins_only: bool,
    default_max_record_bytes: usize,
    default_decode_depth: usize,
}

impl Redactor {
    /// Build a redactor using all built-in rules at all confidence levels (`Confidence::Low`).
    pub fn new() -> Result<Self> {
        let builtin = get_builtin_rules(Some(Confidence::Low))?;
        let rules: Vec<Rule> = builtin.into_iter().map(Rule::new).collect();
        Self::from_selected_rules(rules, true)
    }

    /// Compile an already selected rule set for offline redaction.
    #[doc(hidden)]
    pub fn from_selected_rules(rules: Vec<Rule>, builtins_only: bool) -> Result<Self> {
        let db = RulesDatabase::from_redaction_rules(rules)?;
        let mut redactor = Self::from_rules_database(Arc::new(db))?;
        redactor.builtins_only = builtins_only;
        Ok(redactor)
    }

    /// Build a redactor from an existing compiled [`RulesDatabase`].
    pub fn from_rules_database(rules_db: Arc<RulesDatabase>) -> Result<Self> {
        ensure!(
            rules_db
                .rules()
                .iter()
                .any(|r| !r.syntax().betterleaks_path_only && !r.syntax().pattern.is_empty()),
            "redaction requires at least one content rule"
        );
        Ok(Self {
            rules_db,
            builtins_only: false,
            default_max_record_bytes: MAX_RECORD_LIMIT,
            default_decode_depth: 2,
        })
    }

    /// Load trusted Kingfisher YAML or Betterleaks TOML files or directories,
    /// optionally combined with the built-in catalog at `confidence`.
    pub fn with_rules(paths: &[&str], load_builtins: bool, confidence: Confidence) -> Result<Self> {
        let mut by_id: HashMap<String, Rule> = HashMap::new();
        if load_builtins {
            let builtin = get_builtin_rules(Some(confidence))?;
            for syntax in builtin {
                let id = syntax.id.clone();
                by_id.insert(id, Rule::new(syntax));
            }
        }

        if !paths.is_empty() {
            let path_bufs: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
            let (custom_rules, _) = Rules::load_runtime_rules(&path_bufs, confidence)?;
            for rule in custom_rules {
                by_id.insert(rule.id().to_owned(), rule);
            }
        }

        let mut rules: Vec<Rule> = by_id.into_values().collect();
        kingfisher_core::sort_stable_by(&mut rules, |a, b| a.id().cmp(b.id()));
        Self::from_selected_rules(rules, paths.is_empty())
    }

    /// Redact a complete string with `[REDACTED]` and no filename context.
    pub fn redact(&self, input: &str) -> Result<String> {
        let mut output = Vec::with_capacity(input.len());
        self.redact_to("", &mut input.as_bytes(), &mut output, Mode::Whole, "[REDACTED]")?;
        Ok(String::from_utf8(output)?)
    }

    /// Redact arbitrary bytes lossily into valid UTF-8, tolerating invalid
    /// UTF-8 sequences, NUL bytes, and oversized inputs without aborting.
    pub fn redact_bytes_lossy(&self, input: &[u8]) -> Result<String> {
        let opts = StreamOptions {
            mode: Mode::Whole,
            resilient: true,
            max_record_bytes: self.default_max_record_bytes,
            max_decode_depth: self.default_decode_depth,
            max_pem_lines: DEFAULT_RESILIENT_PEM_LINES,
            ..StreamOptions::default()
        };
        let mut output = Vec::with_capacity(input.len());
        self.redact_with_options("", &mut &*input, &mut output, &opts)?;
        Ok(String::from_utf8(output)?)
    }

    /// Redact UTF-8 from a buffered reader into a writer. The logical `path`
    /// supplies rule context only; pass `""` for anonymous streams.
    /// The default limit is 32 MiB per line (including LF) or whole input.
    /// A stream error may follow already flushed, sanitized lines.
    pub fn redact_to(
        &self,
        path: &str,
        reader: &mut dyn BufRead,
        writer: &mut dyn Write,
        mode: Mode,
        replacement: &str,
    ) -> Result<()> {
        let opts = StreamOptions {
            mode,
            replacement: replacement.into(),
            resilient: false,
            max_record_bytes: self.default_max_record_bytes,
            max_numbered_secrets: DEFAULT_MAX_NUMBERED_SECRETS,
            max_pem_lines: 0,
            max_decode_depth: self.default_decode_depth,
            ..StreamOptions::default()
        };
        self.redact_with_options(path, reader, writer, &opts)?;
        Ok(())
    }

    /// Redact from any buffered reader into a writer using explicit
    /// [`StreamOptions`] and returning per-stream statistics.
    pub fn redact_with_options(
        &self,
        path: &str,
        reader: &mut dyn BufRead,
        writer: &mut dyn Write,
        opts: &StreamOptions,
    ) -> Result<RedactStats> {
        let mut source = DynBufSource { inner: reader };
        self.redact_source(path, &mut source, writer, opts)
    }

    /// High-throughput buffered stream redactor. Uses 64 KiB buffers for live
    /// streams and automatically engages bounded parallel worker threads with
    /// 256 KiB chunks for bulk inputs when `opts.jobs != 1`. Batches complete
    /// lines during bursts and flushes before waiting for more input.
    pub fn redact_reader<R: Read, W: Write>(
        &self,
        path: &str,
        reader: R,
        writer: W,
        opts: &StreamOptions,
    ) -> Result<RedactStats> {
        let mut source = FastBufSource {
            inner: BufReader::with_capacity(IO_BUF_CAPACITY, reader),
            partial_tail: 0,
            fresh: false,
        };
        let write_cap = if opts.mode == Mode::Stream && resolve_jobs(opts.jobs) > 1 {
            PARALLEL_CHUNK_BYTES
        } else {
            IO_BUF_CAPACITY
        };
        let mut buffered_writer = BufWriter::with_capacity(write_cap, writer);
        self.redact_source(path, &mut source, &mut buffered_writer, opts)
    }

    fn redact_source<S: InputSource>(
        &self,
        path: &str,
        source: &mut S,
        writer: &mut dyn Write,
        opts: &StreamOptions,
    ) -> Result<RedactStats> {
        let limit = opts.max_record_bytes;
        ensure!(
            (1..=MAX_RECORD_LIMIT).contains(&limit),
            "record limit must be 1 to {MAX_RECORD_LIMIT}"
        );
        ensure!(opts.max_decode_depth <= 5, "decode depth must be 0 to 5");

        let mut allowed = Vec::with_capacity(self.rules_db.num_rules());
        let mut guard_keys = false;
        // A scan can skip an entire directory. A redactor must never copy an
        // input verbatim just because it lives under e.g. node_modules.
        for (i, rule) in self.rules_db.rules().iter().enumerate() {
            let active = !rule.syntax().betterleaks_path_only
                && !rule.syntax().pattern.is_empty()
                && self.rules_db.rule_matches_path(i, path);
            allowed.push(active);
            guard_keys |= active && rule.id() == "betterleaks.private-key";
        }

        let mut keys = guard_keys.then(|| KeyGuard::new(opts.resilient, opts.max_pem_lines));
        let template = Template::parse(&opts.replacement);
        let numbers = matches!(template, Template::Numbered(_))
            .then(|| NumberTable::new(opts.max_numbered_secrets, opts.resilient));
        let mut session = Session {
            engine: self,
            path,
            allowed: &allowed,
            limit,
            depth: opts.max_decode_depth,
            template,
            numbers,
            stats: RedactStats::default(),
        };

        let workers = if opts.mode == Mode::Stream { resolve_jobs(opts.jobs) } else { 1 };
        let res = if workers > 1 {
            session.run_stream_parallel(source, writer, opts.resilient, workers, keys.as_mut())
        } else if opts.resilient {
            session.run_resilient(source, writer, opts.mode, keys.as_mut())
        } else {
            session.run_strict(source, writer, opts.mode, keys.as_mut())
        };

        if let Some(k) = &keys {
            session.stats.pem_guard_resets = k.resets;
        }
        if let Some(n) = &session.numbers {
            session.stats.number_evictions = n.evictions;
        }

        match res {
            Ok(()) => {
                flush_retry(writer)?;
                Ok(session.stats)
            }
            Err(err) => {
                if opts.mode == Mode::Stream {
                    let _ = flush_retry(writer);
                }
                Err(err)
            }
        }
    }
}

fn resolve_jobs(jobs: usize) -> usize {
    if jobs == 0 {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(DEFAULT_AUTO_MAX_JOBS)
    } else {
        jobs.min(MAX_PARALLEL_JOBS)
    }
}

trait InputSource {
    fn read_until_limited(
        &mut self,
        byte: u8,
        max_bytes: usize,
        buf: &mut Vec<u8>,
    ) -> io::Result<usize>;
    fn read_to_end_limited(&mut self, max_bytes: usize, buf: &mut Vec<u8>) -> io::Result<usize>;
    fn read_some(&mut self, dst: &mut [u8]) -> io::Result<usize>;
    fn has_buffered_line(&self) -> bool {
        false
    }
    /// Offer the complete lines of each refill once, even if the batch
    /// stops early on invalid input or a record exceeding the limit.
    fn take_burst(&mut self) -> &[u8] {
        &[]
    }
    fn consume_buffered(&mut self, n: usize) {
        debug_assert_eq!(n, 0);
    }
}

struct DynBufSource<'a> {
    inner: &'a mut dyn BufRead,
}

impl InputSource for DynBufSource<'_> {
    fn read_until_limited(
        &mut self,
        byte: u8,
        max_bytes: usize,
        buf: &mut Vec<u8>,
    ) -> io::Result<usize> {
        read_until_retry(self.inner, byte, max_bytes, buf)
    }

    fn read_to_end_limited(&mut self, max_bytes: usize, buf: &mut Vec<u8>) -> io::Result<usize> {
        read_to_end_retry(self.inner, max_bytes, buf)
    }

    fn read_some(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        read_some_retry(self.inner, dst)
    }
}

struct FastBufSource<R> {
    inner: BufReader<R>,
    /// Bytes after the last newline in the current buffer.
    partial_tail: usize,
    fresh: bool,
}

impl<R: Read> InputSource for FastBufSource<R> {
    fn read_until_limited(
        &mut self,
        byte: u8,
        max_bytes: usize,
        buf: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let buffered = self.inner.buffer().len();
        let n = read_until_retry(&mut self.inner, byte, max_bytes, buf)?;
        if n > buffered {
            // A refill can end mid-record. Find that suffix only once per
            // refill so bursts don't need a second search for every line.
            self.fresh = true;
            let rest = self.inner.buffer();
            self.partial_tail =
                memchr::memrchr(byte, rest).map_or(rest.len(), |i| rest.len() - i - 1);
        }
        Ok(n)
    }

    fn read_to_end_limited(&mut self, max_bytes: usize, buf: &mut Vec<u8>) -> io::Result<usize> {
        read_to_end_retry(&mut self.inner, max_bytes, buf)
    }

    fn read_some(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.fresh = false;
        self.partial_tail = 0;
        read_some_retry(&mut self.inner, dst)
    }

    #[inline]
    fn has_buffered_line(&self) -> bool {
        self.inner.buffer().len() > self.partial_tail
    }

    fn take_burst(&mut self) -> &[u8] {
        if !std::mem::take(&mut self.fresh) {
            return &[];
        }
        let buf = self.inner.buffer();
        &buf[..buf.len().saturating_sub(self.partial_tail)]
    }

    fn consume_buffered(&mut self, n: usize) {
        self.inner.consume(n);
    }
}

struct SliceSource<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceSource<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl InputSource for SliceSource<'_> {
    fn read_until_limited(
        &mut self,
        byte: u8,
        max_bytes: usize,
        buf: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let avail = &self.data[self.pos..];
        if avail.is_empty() || max_bytes == 0 {
            return Ok(0);
        }
        let window = &avail[..avail.len().min(max_bytes)];
        let take = memchr::memchr(byte, window).map_or(window.len(), |i| i + 1);
        buf.extend_from_slice(&window[..take]);
        self.pos += take;
        Ok(take)
    }

    fn read_to_end_limited(&mut self, max_bytes: usize, buf: &mut Vec<u8>) -> io::Result<usize> {
        let avail = &self.data[self.pos..];
        let take = avail.len().min(max_bytes);
        buf.extend_from_slice(&avail[..take]);
        self.pos += take;
        Ok(take)
    }

    fn read_some(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let avail = &self.data[self.pos..];
        let take = avail.len().min(dst.len());
        dst[..take].copy_from_slice(&avail[..take]);
        self.pos += take;
        Ok(take)
    }

    fn has_buffered_line(&self) -> bool {
        memchr::memchr(b'\n', &self.data[self.pos..]).is_some()
    }
}

/// Serves one already-started line (`prefix`, which contains no `'\n'`)
/// followed by bytes from `rest` up to and including its terminating `'\n'`
/// (or EOF), then reports EOF so `run_strict`/`run_resilient` handles that
/// exact single oversized record and leaves subsequent bytes untouched in `rest`.
struct SingleLineSource<'a, S> {
    prefix: &'a [u8],
    pos: usize,
    rest: &'a mut S,
    done: bool,
}

impl<S: InputSource> InputSource for SingleLineSource<'_, S> {
    fn read_until_limited(
        &mut self,
        byte: u8,
        max_bytes: usize,
        buf: &mut Vec<u8>,
    ) -> io::Result<usize> {
        if self.done || max_bytes == 0 {
            return Ok(0);
        }
        let mut total = 0usize;
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let take = avail.len().min(max_bytes);
            buf.extend_from_slice(&avail[..take]);
            self.pos += take;
            total += take;
        }
        if total < max_bytes {
            let n = self.rest.read_until_limited(byte, max_bytes - total, buf)?;
            total += n;
            if n == 0 || (n > 0 && buf.last() == Some(&byte)) {
                self.done = true;
            }
        }
        Ok(total)
    }

    fn read_to_end_limited(&mut self, max_bytes: usize, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.read_until_limited(b'\n', max_bytes, buf)
    }

    fn read_some(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.done || dst.is_empty() {
            return Ok(0);
        }
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let take = avail.len().min(dst.len());
            dst[..take].copy_from_slice(&avail[..take]);
            self.pos += take;
            return Ok(take);
        }
        self.rest.read_some(dst)
    }
}

fn read_some_retry<R: Read + ?Sized>(reader: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(dst) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn read_until_retry<R: BufRead + ?Sized>(
    reader: &mut R,
    delim: u8,
    max_bytes: usize,
    buf: &mut Vec<u8>,
) -> io::Result<usize> {
    let mut total = 0usize;
    while total < max_bytes {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            break;
        }
        let room = max_bytes - total;
        let window = &available[..available.len().min(room)];
        let (take, done) = match memchr::memchr(delim, window) {
            Some(pos) => (pos + 1, true),
            None => (window.len(), false),
        };
        buf.extend_from_slice(&window[..take]);
        reader.consume(take);
        total += take;
        if done {
            break;
        }
    }
    Ok(total)
}

fn read_to_end_retry<R: BufRead + ?Sized>(
    reader: &mut R,
    max_bytes: usize,
    buf: &mut Vec<u8>,
) -> io::Result<usize> {
    let mut total = 0usize;
    while total < max_bytes {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            break;
        }
        let take = available.len().min(max_bytes - total);
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
    }
    Ok(total)
}

#[inline]
fn write_all_retry(out: &mut dyn Write, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match out.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[inline]
fn flush_retry(out: &mut dyn Write) -> io::Result<()> {
    loop {
        match out.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

enum Template<'a> {
    Literal(&'a [u8]),
    Numbered(Vec<&'a [u8]>),
}

impl<'a> Template<'a> {
    fn parse(replacement: &'a str) -> Self {
        if replacement.contains("{n}") {
            Self::Numbered(replacement.split("{n}").map(str::as_bytes).collect())
        } else {
            Self::Literal(replacement.as_bytes())
        }
    }
}

#[inline]
fn fmt_usize(mut n: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    &buf[i..]
}

struct NumberTable {
    map: HashMap<[u8; 32], usize>,
    order: VecDeque<[u8; 32]>,
    limit: usize,
    next_id: usize,
    resilient: bool,
    evictions: u64,
}

impl NumberTable {
    fn new(limit: usize, resilient: bool) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            limit,
            next_id: 0,
            resilient,
            evictions: 0,
        }
    }

    #[inline]
    fn number_for(&mut self, secret: &[u8]) -> Result<usize> {
        let digest: [u8; 32] = digest::digest(&SHA256, secret).as_ref().try_into().unwrap();
        if let Some(&n) = self.map.get(&digest) {
            return Ok(n);
        }
        if self.resilient {
            if self.limit == 0 {
                self.next_id = self.next_id.saturating_add(1);
                return Ok(self.next_id);
            }
            while self.map.len() >= self.limit {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                    self.evictions += 1;
                } else {
                    break;
                }
            }
            self.next_id = self.next_id.saturating_add(1);
            let id = self.next_id;
            self.map.insert(digest, id);
            self.order.push_back(digest);
            Ok(id)
        } else {
            ensure!(self.map.len() < self.limit, "too many distinct numbered replacements");
            self.next_id += 1;
            let id = self.next_id;
            self.map.insert(digest, id);
            Ok(id)
        }
    }
}

type Regions = Vec<(usize, gate::Search)>;

/// Per-worker cap on locally cached compiled regex scratch states.
const MAX_LOCAL_RULE_CACHES: usize = 32;
/// Per-worker cap on total memory retained by local regex DFA caches (4 MiB).
const MAX_LOCAL_CACHE_BYTES: usize = 4 << 20;

/// Bounded per-worker cache of [`RuleScratch`] instances, avoiding lock
/// contention on [`MetaMatcher`]'s shared idle pool and per-line capture
/// allocations during hot stream redaction.
#[derive(Default)]
struct WorkerMatcherCache {
    keys: Vec<usize>,
    scratches: Vec<RuleScratch>,
    sizes: Vec<usize>,
    total_bytes: usize,
}

impl WorkerMatcherCache {
    fn with_match_buf<T>(
        &mut self,
        rule_id: usize,
        matcher: &MetaMatcher,
        f: impl FnOnce(&mut primitives::MatchBuf<'_>) -> T,
    ) -> T {
        let idx = if let Some(idx) = self.keys.iter().position(|&id| id == rule_id) {
            Some(idx)
        } else if self.keys.len() < MAX_LOCAL_RULE_CACHES
            && self.total_bytes < MAX_LOCAL_CACHE_BYTES
        {
            let scratch = matcher.rule_scratch();
            let size = scratch.memory_usage();
            if self.total_bytes.saturating_add(size) <= MAX_LOCAL_CACHE_BYTES {
                self.keys.push(rule_id);
                self.scratches.push(scratch);
                self.sizes.push(size);
                self.total_bytes += size;
                Some(self.keys.len() - 1)
            } else {
                None
            }
        } else {
            None
        };

        let Some(idx) = idx else {
            let mut buf = primitives::MatchBuf::pooled(matcher, false);
            return f(&mut buf);
        };

        let result = {
            let mut buf = primitives::MatchBuf::local(&mut self.scratches[idx]);
            f(&mut buf)
        };

        let new_size = self.scratches[idx].memory_usage();
        let old_size = self.sizes[idx];
        if new_size != old_size {
            self.total_bytes = self.total_bytes.saturating_sub(old_size).saturating_add(new_size);
            self.sizes[idx] = new_size;
            if self.total_bytes > MAX_LOCAL_CACHE_BYTES {
                self.total_bytes = self.total_bytes.saturating_sub(new_size);
                self.keys.swap_remove(idx);
                self.scratches.swap_remove(idx);
                self.sizes.swap_remove(idx);
            }
        }
        result
    }
}

/// Reusable per-worker scratch buffers for fast chunked stream redaction.
#[derive(Default)]
struct ChunkScratch {
    line_spans: Vec<Range<usize>>,
    regions: Regions,
    blocks: Vec<bool>,
    line_bounds: Vec<(usize, usize)>,
    b64_buf: Vec<u8>,
    matcher_cache: WorkerMatcherCache,
}

struct WorkBuffers<'buf, 'data> {
    regions: &'buf mut Regions,
    cache: &'buf mut WorkerMatcherCache,
    // Only a certified secret-only filter prefix is reusable. Borrow the
    // exact bytes from this read buffer, never retaining a secret on refill.
    prefix: PrefixCache<'data>,
}

impl<'buf, 'data> WorkBuffers<'buf, 'data> {
    fn new(regions: &'buf mut Regions, cache: &'buf mut WorkerMatcherCache) -> Self {
        Self { regions, cache, prefix: PrefixCache::default() }
    }
}

#[derive(Default)]
struct PrefixCache<'data>(Option<(usize, &'data str, BetterleaksFilterPrefix<'data>)>);

impl<'data> PrefixCache<'data> {
    fn evaluate(
        &mut self,
        db: &RulesDatabase,
        rule: usize,
        expression: &'data BetterleaksExpr,
        secret: &'data str,
    ) -> Result<Option<BetterleaksFilterPrefix<'data>>> {
        if let Some((id, previous, result)) = self.0
            && rule == id
            && secret == previous
        {
            return Ok(Some(result));
        }
        let result = db.evaluate_betterleaks_filter_prefix(expression, secret)?;
        self.0 = result.map(|p| (rule, secret, p));
        Ok(result)
    }
}

/// An accepted capture touches the right edge of an oversized window.
/// Assignments track their earliest prefix offset so we can defer them intact
/// when possible and suppress continuations only when the prefix cannot be kept.
#[derive(Default)]
struct WindowEdge {
    may_continue: bool,
    prefix_start: Option<usize>,
}

#[derive(Clone, Copy)]
struct MatcherView<'db, 'a> {
    engine: &'db Redactor,
    path: &'db str,
    allowed: &'a [bool],
    depth: usize,
    guard_keys: bool,
    resilient: bool,
}

struct Session<'db, 'a> {
    engine: &'db Redactor,
    path: &'db str,
    allowed: &'a [bool],
    limit: usize,
    depth: usize,
    template: Template<'a>,
    numbers: Option<NumberTable>,
    stats: RedactStats,
}

impl<'db, 'a> Session<'db, 'a> {
    #[inline]
    fn matcher_view(&self, guard_keys: bool, resilient: bool) -> MatcherView<'db, 'a> {
        MatcherView {
            engine: self.engine,
            path: self.path,
            allowed: self.allowed,
            depth: self.depth,
            guard_keys,
            resilient,
        }
    }
    // Only look ahead inside the existing read buffer. Leave a partial line,
    // malformed input and oversized records to the normal streaming path.
    fn finish_burst(
        &mut self,
        source: &mut dyn InputSource,
        writer: &mut dyn Write,
        resilient: bool,
        mut keys: Option<&mut KeyGuard>,
        spans: &mut Vec<Range<usize>>,
        scratch: &mut ChunkScratch,
    ) -> Result<()> {
        if !source.has_buffered_line() {
            return Ok(flush_retry(writer)?);
        }
        let data = source.take_burst();
        // Smaller bursts don't amortize the extra prefilter pass.
        if data.len() < 6 * gate::BLOCK || memchr::memchr(0, data).is_some() {
            return Ok(());
        }
        let Ok(batch) = std::str::from_utf8(data) else {
            return Ok(());
        };

        // Fast chunked path when no multi-line PEM block is currently open.
        if keys.as_ref().is_none_or(|k| k.labels.is_empty()) {
            let mut prefix_end = 0usize;
            for lf in memchr::memchr_iter(b'\n', data) {
                let end = lf + 1;
                if end - prefix_end > self.limit {
                    break;
                }
                prefix_end = end;
            }
            if prefix_end >= 6 * gate::BLOCK {
                let view = self.matcher_view(keys.is_some(), resilient);
                spans.clear();
                let outcome =
                    scan_chunk_fast(view, &data[..prefix_end], self.limit, spans, scratch);
                if matches!(outcome, ChunkOutcome::Fast { .. }) {
                    let emit = self.emit_chunk_result(
                        &data[..prefix_end],
                        outcome,
                        spans,
                        resilient,
                        keys.as_deref_mut(),
                        &mut scratch.line_spans,
                        writer,
                    );
                    spans.clear();
                    emit?;
                    source.consume_buffered(prefix_end);
                    if !source.has_buffered_line() {
                        flush_retry(writer)?;
                    }
                    return Ok(());
                }
                spans.clear();
            }
        }

        let mut work = WorkBuffers::new(&mut scratch.regions, &mut scratch.matcher_cache);
        let mut blocks = [false; IO_BUF_CAPACITY.div_ceil(gate::BLOCK)];
        self.engine.rules_db.gate().mark_redaction_blocks(data, &mut blocks);
        if keys.is_some() {
            for at in KeyGuard::five_dashes().find_iter(data) {
                blocks[at / gate::BLOCK] = true;
            }
        }

        let mut start = 0;
        let mut copied = 0;
        for lf in memchr::memchr_iter(b'\n', data) {
            let end = lf + 1;
            if end - start > self.limit {
                break;
            }
            if blocks[start / gate::BLOCK..=lf / gate::BLOCK].contains(&true)
                || keys.as_ref().is_some_and(|k| !k.labels.is_empty())
            {
                // Confirm on precisely the original record. Never join lines
                // for regex anchors, filter context, decoding, or PEM state.
                write_all_retry(writer, &data[copied..start])?;
                self.stats.bytes_out += (start - copied) as u64;
                self.write_record(
                    &batch[start..end],
                    Mode::Stream,
                    writer,
                    keys.as_deref_mut(),
                    spans,
                    &mut work,
                )?;
                copied = end;
            } else {
                self.stats.records_processed += 1;
            }
            start = end;
        }
        write_all_retry(writer, &data[copied..start])?;
        self.stats.bytes_out += (start - copied) as u64;
        self.stats.bytes_in += start as u64;
        source.consume_buffered(start);
        if !source.has_buffered_line() {
            flush_retry(writer)?;
        }
        Ok(())
    }

    fn write_record<'data>(
        &mut self,
        raw: &'data str,
        mode: Mode,
        writer: &mut dyn Write,
        keys: Option<&mut KeyGuard>,
        spans: &mut Vec<Range<usize>>,
        work: &mut WorkBuffers<'_, 'data>,
    ) -> Result<()>
    where
        'db: 'data,
    {
        let text = if mode == Mode::Stream && raw.ends_with('\n') {
            raw.strip_suffix("\r\n").unwrap_or(&raw[..raw.len() - 1])
        } else {
            raw
        };
        // Clamp any deferred spans carried over from a previous sliding window
        // so they cannot swallow the line terminator (`\r\n` / `\n`).
        if !spans.is_empty() && text.len() < raw.len() {
            for span in spans.iter_mut() {
                span.start = span.start.min(text.len());
                span.end = span.end.min(text.len());
            }
            spans.retain(|s| s.start < s.end);
        }
        self.matches(text, self.depth, spans, keys, work, None)
            .map_err(|_| anyhow!("redaction could not safely match this record"))?;
        self.write_all_spans(raw, spans, writer)?;
        spans.clear();
        self.stats.records_processed += 1;
        Ok(())
    }

    fn run_strict<S: InputSource>(
        &mut self,
        source: &mut S,
        writer: &mut dyn Write,
        mode: Mode,
        mut keys: Option<&mut KeyGuard>,
    ) -> Result<()> {
        let limit = self.limit;
        let mut bytes = Vec::with_capacity(4096.min(limit));
        let mut spans = Vec::new();
        let mut scratch = ChunkScratch::default();
        loop {
            bytes.clear();
            let n = match mode {
                Mode::Stream => source.read_until_limited(b'\n', limit + 1, &mut bytes)?,
                Mode::Whole => source.read_to_end_limited(limit + 1, &mut bytes)?,
            };
            if n == 0 {
                break;
            }
            self.stats.bytes_in += n as u64;
            if n > limit {
                let hint = match mode {
                    Mode::Whole => ". Use stream mode for line-oriented logs",
                    Mode::Stream => "",
                };
                return Err(anyhow!("redaction input exceeds the {limit} byte record limit{hint}"));
            }
            ensure!(
                memchr::memchr(0, &bytes).is_none(),
                "redaction expects UTF-8 text without NUL bytes"
            );
            let raw = std::str::from_utf8(&bytes)
                .map_err(|_| anyhow!("redaction expects valid UTF-8"))?;
            self.write_record(
                raw,
                mode,
                writer,
                keys.as_deref_mut(),
                &mut spans,
                &mut WorkBuffers::new(&mut scratch.regions, &mut scratch.matcher_cache),
            )?;
            if mode == Mode::Whole {
                break;
            }
            self.finish_burst(
                source,
                writer,
                false,
                keys.as_deref_mut(),
                &mut spans,
                &mut scratch,
            )?;
        }
        Ok(())
    }

    fn run_resilient<S: InputSource>(
        &mut self,
        source: &mut S,
        writer: &mut dyn Write,
        mode: Mode,
        mut keys: Option<&mut KeyGuard>,
    ) -> Result<()> {
        let (limit, depth) = (self.limit, self.depth);
        let mut raw_buf = Vec::with_capacity(4096.min(limit));
        let mut lossy_buf = String::new();
        let mut spans = Vec::new();
        let mut scratch = ChunkScratch::default();
        let mut in_oversized = false;
        let mut counted_invalid_for_record = false;
        let mut suppress_until_delimiter = false;
        // Keep up to a record of overlap even when the configured limit is
        // small. Otherwise a match shorter than the limit can still straddle
        // both halves of a sliding window and never be seen in full.
        let overlap_limit = limit.min(MAX_OVERLAP);
        let window_bytes = (limit + 1).max(2 * overlap_limit).max(4);

        loop {
            // Read at least one byte beyond the limit to distinguish exact-limit
            // EOF from an oversized record. Always fit a UTF-8 character.
            let room = window_bytes - raw_buf.len();
            let n = match mode {
                Mode::Stream => source.read_until_limited(b'\n', room, &mut raw_buf)?,
                Mode::Whole => source.read_to_end_limited(room, &mut raw_buf)?,
            };
            self.stats.bytes_in += n as u64;

            if raw_buf.is_empty() {
                self.stats.records_processed += u64::from(in_oversized);
                break;
            }
            // The limited reads fill the window unless they encounter LF or EOF.
            let complete_line = mode == Mode::Stream && raw_buf.last() == Some(&b'\n');
            let eof = n < room && !complete_line;
            if !in_oversized && raw_buf.len() > limit {
                in_oversized = true;
                self.stats.oversized_records += 1;
            }

            if suppress_until_delimiter {
                // Consume the remaining continuation bytes of an oversized
                // non-PEM secret until a delimiter, newline, or EOF.
                let delimiter = raw_buf.iter().position(|&b| is_secret_delimiter(b));
                // Validate even the bytes we suppress. Keep a trailing partial
                // code point for the next read so it isn't counted as invalid.
                let skip = delimiter.unwrap_or_else(|| {
                    if eof { raw_buf.len() } else { strip_incomplete_utf8_tail(&raw_buf) }
                });
                if !counted_invalid_for_record && std::str::from_utf8(&raw_buf[..skip]).is_err() {
                    self.stats.invalid_utf8_records += 1;
                    counted_invalid_for_record = true;
                }
                raw_buf.drain(..skip);
                suppress_until_delimiter = delimiter.is_none();
                if raw_buf.is_empty() && eof {
                    self.stats.records_processed += 1;
                    break;
                }
                if !eof && !complete_line && skip > 0 {
                    continue;
                }
            }

            if eof || complete_line {
                let raw_str = match std::str::from_utf8(&raw_buf) {
                    Ok(s) => s,
                    Err(_) => {
                        if !counted_invalid_for_record {
                            self.stats.invalid_utf8_records += 1;
                        }
                        write_lossy(&raw_buf, &mut lossy_buf);
                        lossy_buf.as_str()
                    }
                };
                self.write_record(
                    raw_str,
                    mode,
                    writer,
                    keys.as_deref_mut(),
                    &mut spans,
                    &mut WorkBuffers::new(&mut scratch.regions, &mut scratch.matcher_cache),
                )?;
                raw_buf.clear();
                in_oversized = false;
                counted_invalid_for_record = false;
                if mode == Mode::Stream {
                    self.finish_burst(
                        source,
                        writer,
                        true,
                        keys.as_deref_mut(),
                        &mut spans,
                        &mut scratch,
                    )?;
                }
                if eof {
                    break;
                }
                continue;
            }

            // Oversized record (no newline within `limit` bytes in Stream mode,
            // or input exceeds `limit` in Whole mode): slide an overlapping
            // window so secrets straddling the chunk split are still redacted.
            let mut valid_end = strip_incomplete_utf8_tail(&raw_buf);
            // Keep a trailing `\r` paired with a potential `\n` on the next read
            // in Stream mode so deferred spans cannot swallow `\r` from `\r\n`.
            if mode == Mode::Stream && valid_end > 1 && raw_buf[valid_end - 1] == b'\r' {
                valid_end -= 1;
            }
            let overlap = valid_end.saturating_sub(1).min(overlap_limit);
            let target_emit = valid_end.saturating_sub(overlap).max(1);

            let (text, is_lossy, emit_end) = match std::str::from_utf8(&raw_buf[..valid_end]) {
                Ok(s) => {
                    let mut boundary = floor_char_boundary(s, target_emit);
                    if boundary == 0 {
                        boundary = ceil_char_boundary(s, 1);
                    }
                    (s, false, boundary)
                }
                Err(_) => {
                    if !counted_invalid_for_record {
                        counted_invalid_for_record = true;
                        self.stats.invalid_utf8_records += 1;
                    }
                    write_lossy(&raw_buf[..valid_end], &mut lossy_buf);
                    let scaled = (lossy_buf.len().saturating_mul(target_emit) / valid_end).max(1);
                    let mut boundary = floor_char_boundary(&lossy_buf, scaled.min(lossy_buf.len()));
                    if boundary == 0 {
                        boundary = ceil_char_boundary(&lossy_buf, 1);
                    }
                    (lossy_buf.as_str(), true, boundary)
                }
            };

            let saved_keys = keys.as_deref().cloned();
            let pem_was_open = saved_keys.as_ref().is_some_and(|k| !k.labels.is_empty());
            let mut edge = WindowEdge::default();
            self.matches(
                text,
                depth,
                &mut spans,
                keys.as_deref_mut(),
                &mut WorkBuffers::new(&mut scratch.regions, &mut scratch.matcher_cache),
                Some(&mut edge),
            )
            .map_err(|_| anyhow!("redaction could not safely match this record"))?;
            merge_spans_in_place(&mut spans);

            // Never cut through the middle of a detected secret: either defer
            // it to the next chunk (when start > 0) or emit the complete span
            // (when start == 0).
            let mut cut = emit_end;
            let pem_open_after = keys.as_deref().is_some_and(|k| !k.labels.is_empty());
            let mut handled_prefix = false;
            if let Some(prefix_start) = edge.prefix_start
                && !pem_open_after
            {
                // If an assignment runs to the edge, defer its prefix intact
                // whenever we can cut at or before `prefix_start` without
                // splitting a span starting at byte 0; otherwise suppress the
                // continuation so the remainder cannot leak without its prefix.
                let desired = emit_end.min(prefix_start);
                if desired == 0 {
                    cut = text.len();
                    suppress_until_delimiter = true;
                } else if let Some(span) =
                    spans.iter().find(|s| s.start < desired && s.end > desired)
                {
                    if span.start > 0 {
                        cut = span.start;
                    } else if span.end <= prefix_start {
                        cut = span.end;
                    } else {
                        cut = text.len();
                        suppress_until_delimiter = true;
                    }
                } else {
                    cut = desired;
                }
                handled_prefix = true;
            }
            if !handled_prefix
                && let Some(span) =
                    spans.iter_mut().find(|s| s.start < emit_end && s.end > emit_end)
            {
                if span.start > 0 {
                    cut = span.start;
                } else if span.end < text.len() {
                    cut = span.end;
                } else if pem_open_after {
                    cut = KeyGuard::cut_before_or_after_marker(text, emit_end);
                    span.end = cut;
                } else {
                    // Filling a window is not enough to prove a continuation.
                    // A fixed-width match can be followed by unrelated text.
                    cut = text.len();
                    suppress_until_delimiter = edge.may_continue
                        && !pem_was_open
                        && KeyGuard::marker_end_at_start(text).is_none();
                }
            }

            // Commit KeyGuard transitions strictly for the emitted prefix
            // `0..cut` so lookahead markers in `cut..text.len()` cannot
            // corrupt or duplicate persistent PEM stack state.
            if let (Some(guard), Some(saved)) = (keys.as_deref_mut(), saved_keys) {
                *guard = saved;
                guard.commit_chunk(&text[..cut], mode == Mode::Whole);
            }

            // A deferred capture may depend on context in the emitted prefix
            // (e.g. an assignment name). Keep it even if rescanning the overlap
            // alone cannot reproduce the match.
            let emitted = spans.partition_point(|s| s.end <= cut);
            self.write_merged_spans(&text[..cut], &spans[..emitted], writer)?;
            spans.drain(..emitted);
            for span in &mut spans {
                span.start -= cut;
                span.end -= cut;
            }
            let raw_cut = if is_lossy {
                map_lossy_offset_to_raw(&raw_buf[..valid_end], cut).max(1)
            } else {
                cut.max(1)
            };
            raw_buf.drain(..raw_cut);

            if mode == Mode::Stream && !source.has_buffered_line() {
                flush_retry(writer)?;
            }
        }
        Ok(())
    }

    fn matches<'data>(
        &self,
        text: &'data str,
        depth: usize,
        spans: &mut Vec<Range<usize>>,
        keys: Option<&mut KeyGuard>,
        work: &mut WorkBuffers<'_, 'data>,
        edge: Option<&mut WindowEdge>,
    ) -> Result<()>
    where
        'db: 'data,
    {
        let view = self.matcher_view(keys.is_some(), keys.as_ref().is_some_and(|k| k.resilient));
        view.matches(text, depth, spans, keys, work, edge)
    }

    fn emit_serial_chunk(
        &mut self,
        data: &[u8],
        writer: &mut dyn Write,
        resilient: bool,
        keys: Option<&mut KeyGuard>,
    ) -> Result<()> {
        let mut slice = SliceSource::new(data);
        if resilient {
            self.run_resilient(&mut slice, writer, Mode::Stream, keys)
        } else {
            self.run_strict(&mut slice, writer, Mode::Stream, keys)
        }
    }

    fn emit_oversized_line<S: InputSource>(
        &mut self,
        prefix: &[u8],
        source: &mut S,
        writer: &mut dyn Write,
        resilient: bool,
        keys: Option<&mut KeyGuard>,
    ) -> Result<()> {
        let mut line = SingleLineSource { prefix, pos: 0, rest: source, done: false };
        if resilient {
            self.run_resilient(&mut line, writer, Mode::Stream, keys)
        } else {
            self.run_strict(&mut line, writer, Mode::Stream, keys)
        }
    }

    fn emit_chunk_with_keys(
        &mut self,
        batch: &str,
        spans: &[Range<usize>],
        keys: &mut KeyGuard,
        line_spans: &mut Vec<Range<usize>>,
        writer: &mut dyn Write,
    ) -> Result<()> {
        let data = batch.as_bytes();
        let mut start = 0usize;
        let mut span_idx = 0usize;

        for nl in memchr::memchr_iter(b'\n', data) {
            let end = nl + 1;
            let text_end = if nl > start && data[nl - 1] == b'\r' { nl - 1 } else { nl };
            line_spans.clear();
            while span_idx < spans.len() && spans[span_idx].end <= end {
                let s = &spans[span_idx];
                line_spans.push((s.start - start)..(s.end - start));
                span_idx += 1;
            }
            keys.protect(&batch[start..text_end], line_spans, true)?;
            self.write_all_spans(&batch[start..end], line_spans, writer)?;
            self.stats.records_processed += 1;
            self.stats.bytes_in += (end - start) as u64;
            start = end;
        }

        if start < data.len() {
            let raw = &batch[start..];
            line_spans.clear();
            while span_idx < spans.len() {
                let s = &spans[span_idx];
                line_spans.push((s.start - start)..(s.end - start));
                span_idx += 1;
            }
            keys.protect(raw, line_spans, true)?;
            self.write_all_spans(raw, line_spans, writer)?;
            self.stats.records_processed += 1;
            self.stats.bytes_in += raw.len() as u64;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_chunk_result(
        &mut self,
        data: &[u8],
        outcome: ChunkOutcome,
        spans: &[Range<usize>],
        resilient: bool,
        keys: Option<&mut KeyGuard>,
        line_spans: &mut Vec<Range<usize>>,
        writer: &mut dyn Write,
    ) -> Result<()> {
        match outcome {
            ChunkOutcome::Serial => self.emit_serial_chunk(data, writer, resilient, keys),
            ChunkOutcome::Fast { records, has_five_dashes } => {
                // `ChunkOutcome::Fast` is only produced after `std::str::from_utf8` succeeded.
                let batch =
                    std::str::from_utf8(data).map_err(|_| anyhow!("input is not valid UTF-8"))?;
                if let Some(guard) = keys
                    && (!guard.labels.is_empty() || has_five_dashes)
                {
                    return self.emit_chunk_with_keys(batch, spans, guard, line_spans, writer);
                }
                self.write_merged_spans(batch, spans, writer)?;
                self.stats.records_processed += records;
                self.stats.bytes_in += data.len() as u64;
                Ok(())
            }
        }
    }

    fn run_stream_parallel<S: InputSource>(
        &mut self,
        source: &mut S,
        writer: &mut dyn Write,
        resilient: bool,
        workers: usize,
        mut keys: Option<&mut KeyGuard>,
    ) -> Result<()> {
        let view = self.matcher_view(keys.is_some(), resilient);
        let limit = self.limit;

        let mut buf = vec![0u8; IO_BUF_CAPACITY];
        let mut carry = Vec::new();
        let mut spans = Vec::new();
        let mut scratch = ChunkScratch::default();
        let mut bulk_streak = 0usize;
        let mut total_read = 0usize;

        // Adaptive warmup on the main thread: small files and live interactive
        // pipes finish without spawning threads, while the first bulk chunk
        // warms lazy rule regexes before fanning out.
        loop {
            match read_next_step(source, &mut buf, &mut carry, IO_BUF_CAPACITY, 1, limit, false)? {
                ReadStep::Eof => return Ok(()),
                ReadStep::Oversized { len } => {
                    bulk_streak = 0;
                    self.emit_oversized_line(
                        &buf[..len],
                        source,
                        writer,
                        resilient,
                        keys.as_deref_mut(),
                    )?;
                }
                ReadStep::FlushAndRetry => unreachable!("allow_short_pause is false"),
                ReadStep::Chunk { len, short_read, eof } => {
                    if !short_read && !eof {
                        bulk_streak += 1;
                        total_read = total_read.saturating_add(len);
                    } else {
                        bulk_streak = 0;
                    }

                    if !eof && bulk_streak >= 2 && total_read >= PARALLEL_TRIGGER_BYTES {
                        return self.run_parallel_pool(
                            view, source, writer, resilient, workers, keys, buf, len, carry,
                        );
                    }

                    if len < 6 * gate::BLOCK {
                        self.emit_serial_chunk(
                            &buf[..len],
                            writer,
                            resilient,
                            keys.as_deref_mut(),
                        )?;
                    } else {
                        spans.clear();
                        let outcome =
                            scan_chunk_fast(view, &buf[..len], limit, &mut spans, &mut scratch);
                        self.emit_chunk_result(
                            &buf[..len],
                            outcome,
                            &spans,
                            resilient,
                            keys.as_deref_mut(),
                            &mut scratch.line_spans,
                            writer,
                        )?;
                        if short_read || eof {
                            flush_retry(writer)?;
                        }
                    }

                    if eof {
                        return Ok(());
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_parallel_pool<S: InputSource>(
        &mut self,
        view: MatcherView<'db, 'a>,
        source: &mut S,
        writer: &mut dyn Write,
        resilient: bool,
        workers: usize,
        mut keys: Option<&mut KeyGuard>,
        first_buf: Vec<u8>,
        first_len: usize,
        mut carry: Vec<u8>,
    ) -> Result<()> {
        let limit = self.limit;
        let max_in_flight = (workers * 2).max(4);
        let work_queue = WorkQueue::new();
        let result_queue = ResultQueue::new(workers);

        std::thread::scope(|scope| {
            let _cancel_on_drop = CloseOnDrop(&work_queue);

            for _ in 0..workers {
                let wq = &work_queue;
                let rq = &result_queue;
                scope.spawn(move || {
                    let mut worker_guard = WorkerGuard::new(rq, wq);
                    let mut scratch = ChunkScratch::default();
                    while let Some(mut item) = wq.pop() {
                        item.spans.clear();
                        let outcome = scan_chunk_fast(
                            view,
                            &item.buf[..item.len],
                            limit,
                            &mut item.spans,
                            &mut scratch,
                        );
                        rq.push(WorkerResult {
                            seq: item.seq,
                            buf: item.buf,
                            len: item.len,
                            spans: item.spans,
                            outcome,
                        });
                    }
                    worker_guard.finish_clean();
                });
            }

            let mut reorder: Vec<Option<WorkerResult>> = (0..max_in_flight).map(|_| None).collect();
            let mut free_bufs: Vec<Vec<u8>> = Vec::with_capacity(max_in_flight);
            let mut free_spans: Vec<Vec<Range<usize>>> = Vec::with_capacity(max_in_flight);
            let mut ready_batch: Vec<WorkerResult> = Vec::with_capacity(max_in_flight);
            let mut line_spans: Vec<Range<usize>> = Vec::new();

            let mut submit_seq = 0u64;
            let mut next_seq = 0u64;
            let mut in_flight = 0usize;

            let emit_ready = |session: &mut Self,
                              reorder: &mut [Option<WorkerResult>],
                              next_seq: &mut u64,
                              in_flight: &mut usize,
                              free_bufs: &mut Vec<Vec<u8>>,
                              free_spans: &mut Vec<Vec<Range<usize>>>,
                              line_spans: &mut Vec<Range<usize>>,
                              keys: &mut Option<&mut KeyGuard>,
                              writer: &mut dyn Write|
             -> Result<()> {
                loop {
                    let slot = (*next_seq as usize) % max_in_flight;
                    let Some(mut res) = reorder[slot].take() else {
                        break;
                    };
                    let emit_res = session.emit_chunk_result(
                        &res.buf[..res.len],
                        res.outcome,
                        &res.spans,
                        resilient,
                        keys.as_deref_mut(),
                        line_spans,
                        writer,
                    );
                    if res.buf.len() > PARALLEL_CHUNK_BYTES {
                        res.buf.truncate(PARALLEL_CHUNK_BYTES);
                        res.buf.shrink_to(PARALLEL_CHUNK_BYTES);
                    }
                    free_bufs.push(res.buf);
                    res.spans.clear();
                    free_spans.push(res.spans);
                    *next_seq += 1;
                    *in_flight -= 1;
                    emit_res?;
                }
                Ok(())
            };

            let drain_nonblocking = |session: &mut Self,
                                     reorder: &mut [Option<WorkerResult>],
                                     ready_batch: &mut Vec<WorkerResult>,
                                     next_seq: &mut u64,
                                     in_flight: &mut usize,
                                     free_bufs: &mut Vec<Vec<u8>>,
                                     free_spans: &mut Vec<Vec<Range<usize>>>,
                                     line_spans: &mut Vec<Range<usize>>,
                                     keys: &mut Option<&mut KeyGuard>,
                                     writer: &mut dyn Write|
             -> Result<()> {
                result_queue.drain_nonblocking(ready_batch)?;
                for res in ready_batch.drain(..) {
                    let slot = (res.seq as usize) % max_in_flight;
                    debug_assert!(reorder[slot].is_none());
                    reorder[slot] = Some(res);
                }
                emit_ready(
                    session, reorder, next_seq, in_flight, free_bufs, free_spans, line_spans, keys,
                    writer,
                )
            };

            let drain_all = |session: &mut Self,
                             reorder: &mut [Option<WorkerResult>],
                             ready_batch: &mut Vec<WorkerResult>,
                             next_seq: &mut u64,
                             in_flight: &mut usize,
                             free_bufs: &mut Vec<Vec<u8>>,
                             free_spans: &mut Vec<Vec<Range<usize>>>,
                             line_spans: &mut Vec<Range<usize>>,
                             keys: &mut Option<&mut KeyGuard>,
                             writer: &mut dyn Write|
             -> Result<()> {
                while *in_flight > 0 {
                    drain_nonblocking(
                        session,
                        reorder,
                        ready_batch,
                        next_seq,
                        in_flight,
                        free_bufs,
                        free_spans,
                        line_spans,
                        keys,
                        writer,
                    )?;
                    if *in_flight == 0 {
                        break;
                    }
                    let Some(res) = result_queue.pop_blocking()? else {
                        anyhow::bail!(
                            "redaction worker pool exited with {} chunk(s) still pending",
                            *in_flight
                        );
                    };
                    let slot = (res.seq as usize) % max_in_flight;
                    debug_assert!(reorder[slot].is_none());
                    reorder[slot] = Some(res);
                    emit_ready(
                        session, reorder, next_seq, in_flight, free_bufs, free_spans, line_spans,
                        keys, writer,
                    )?;
                }
                Ok(())
            };

            // Submit the triggering chunk as seq 0.
            work_queue.push(WorkItem {
                seq: submit_seq,
                buf: first_buf,
                len: first_len,
                spans: Vec::new(),
            });
            submit_seq += 1;
            in_flight += 1;

            loop {
                drain_nonblocking(
                    self,
                    &mut reorder,
                    &mut ready_batch,
                    &mut next_seq,
                    &mut in_flight,
                    &mut free_bufs,
                    &mut free_spans,
                    &mut line_spans,
                    &mut keys,
                    writer,
                )?;

                while in_flight >= max_in_flight {
                    let Some(res) = result_queue.pop_blocking()? else {
                        anyhow::bail!(
                            "redaction worker pool exited with {} chunk(s) still pending",
                            in_flight
                        );
                    };
                    let slot = (res.seq as usize) % max_in_flight;
                    debug_assert!(reorder[slot].is_none());
                    reorder[slot] = Some(res);
                    emit_ready(
                        self,
                        &mut reorder,
                        &mut next_seq,
                        &mut in_flight,
                        &mut free_bufs,
                        &mut free_spans,
                        &mut line_spans,
                        &mut keys,
                        writer,
                    )?;
                }

                let mut buf = free_bufs.pop().unwrap_or_else(|| vec![0u8; PARALLEL_CHUNK_BYTES]);
                if buf.len() < PARALLEL_CHUNK_BYTES {
                    buf.resize(PARALLEL_CHUNK_BYTES, 0);
                }

                match read_next_step(
                    source,
                    &mut buf,
                    &mut carry,
                    PARALLEL_CHUNK_BYTES,
                    PARALLEL_MIN_CHUNK_BYTES,
                    limit,
                    in_flight > 0,
                )? {
                    ReadStep::Eof => {
                        free_bufs.push(buf);
                        break;
                    }
                    ReadStep::FlushAndRetry => {
                        free_bufs.push(buf);
                        drain_all(
                            self,
                            &mut reorder,
                            &mut ready_batch,
                            &mut next_seq,
                            &mut in_flight,
                            &mut free_bufs,
                            &mut free_spans,
                            &mut line_spans,
                            &mut keys,
                            writer,
                        )?;
                        flush_retry(writer)?;
                    }
                    ReadStep::Oversized { len } => {
                        drain_all(
                            self,
                            &mut reorder,
                            &mut ready_batch,
                            &mut next_seq,
                            &mut in_flight,
                            &mut free_bufs,
                            &mut free_spans,
                            &mut line_spans,
                            &mut keys,
                            writer,
                        )?;
                        self.emit_oversized_line(
                            &buf[..len],
                            source,
                            writer,
                            resilient,
                            keys.as_deref_mut(),
                        )?;
                        if buf.len() > PARALLEL_CHUNK_BYTES {
                            buf.truncate(PARALLEL_CHUNK_BYTES);
                            buf.shrink_to(PARALLEL_CHUNK_BYTES);
                        }
                        free_bufs.push(buf);
                    }
                    ReadStep::Chunk { len, short_read, eof } => {
                        if short_read && in_flight == 0 && len < 6 * gate::BLOCK {
                            self.emit_serial_chunk(
                                &buf[..len],
                                writer,
                                resilient,
                                keys.as_deref_mut(),
                            )?;
                            free_bufs.push(buf);
                            if eof {
                                break;
                            }
                            continue;
                        }

                        let spans = free_spans.pop().unwrap_or_default();
                        work_queue.push(WorkItem { seq: submit_seq, buf, len, spans });
                        submit_seq += 1;
                        in_flight += 1;

                        if short_read || eof {
                            drain_all(
                                self,
                                &mut reorder,
                                &mut ready_batch,
                                &mut next_seq,
                                &mut in_flight,
                                &mut free_bufs,
                                &mut free_spans,
                                &mut line_spans,
                                &mut keys,
                                writer,
                            )?;
                            flush_retry(writer)?;
                            if eof {
                                break;
                            }
                        }
                    }
                }
            }

            work_queue.close();
            drain_all(
                self,
                &mut reorder,
                &mut ready_batch,
                &mut next_seq,
                &mut in_flight,
                &mut free_bufs,
                &mut free_spans,
                &mut line_spans,
                &mut keys,
                writer,
            )
        })
    }
}

enum ReadStep {
    Chunk { len: usize, short_read: bool, eof: bool },
    Oversized { len: usize },
    FlushAndRetry,
    Eof,
}

fn read_next_step<S: InputSource>(
    source: &mut S,
    buf: &mut Vec<u8>,
    carry: &mut Vec<u8>,
    target_size: usize,
    min_submit: usize,
    limit: usize,
    allow_short_pause: bool,
) -> io::Result<ReadStep> {
    let mut filled = carry.len();
    if buf.len() < target_size.max(filled) {
        buf.resize(target_size.max(filled), 0);
    }
    if filled > 0 {
        buf[..filled].copy_from_slice(carry);
        carry.clear();
    }
    // `carry` never contains `'\n'`; if it already exceeds `limit`, hand this
    // single line off to the serial path immediately.
    if filled > limit {
        return Ok(ReadStep::Oversized { len: filled });
    }

    let mut short_read = false;

    loop {
        if filled == buf.len() {
            let next_len = (buf.len().saturating_mul(2))
                .min(limit.saturating_add(1))
                .max(filled.saturating_add(1));
            buf.resize(next_len, 0);
        }

        let n = source.read_some(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
        if n < PARALLEL_BULK_MIN_READ {
            short_read = true;
        }

        let last_nl = memchr::memrchr(b'\n', &buf[..filled]);
        if let Some(nl) = last_nl {
            if short_read || filled >= min_submit {
                let chunk_len = nl + 1;
                if chunk_len < filled {
                    carry.extend_from_slice(&buf[chunk_len..filled]);
                }
                return Ok(ReadStep::Chunk { len: chunk_len, short_read, eof: false });
            }
            continue;
        }

        // No newline seen anywhere in `buf[..filled]`.
        if filled > limit {
            return Ok(ReadStep::Oversized { len: filled });
        }
        if short_read && allow_short_pause {
            carry.extend_from_slice(&buf[..filled]);
            return Ok(ReadStep::FlushAndRetry);
        }
    }

    if filled == 0 {
        return Ok(ReadStep::Eof);
    }
    if filled > limit && memchr::memrchr(b'\n', &buf[..filled]).is_none() {
        return Ok(ReadStep::Oversized { len: filled });
    }
    Ok(ReadStep::Chunk { len: filled, short_read: true, eof: true })
}

#[derive(Clone, Copy)]
enum ChunkOutcome {
    Fast { records: u64, has_five_dashes: bool },
    Serial,
}

struct WorkItem {
    seq: u64,
    buf: Vec<u8>,
    len: usize,
    spans: Vec<Range<usize>>,
}

struct WorkerResult {
    seq: u64,
    buf: Vec<u8>,
    len: usize,
    spans: Vec<Range<usize>>,
    outcome: ChunkOutcome,
}

struct WorkState {
    jobs: VecDeque<WorkItem>,
    closed: bool,
    cancelled: bool,
}

struct WorkQueue {
    state: Mutex<WorkState>,
    available: Condvar,
}

impl WorkQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(WorkState { jobs: VecDeque::new(), closed: false, cancelled: false }),
            available: Condvar::new(),
        }
    }

    fn push(&self, item: WorkItem) {
        let mut state = self.state.lock();
        if state.cancelled {
            return;
        }
        state.jobs.push_back(item);
        self.available.notify_one();
    }

    fn pop(&self) -> Option<WorkItem> {
        let mut state = self.state.lock();
        loop {
            if state.cancelled {
                return None;
            }
            if let Some(item) = state.jobs.pop_front() {
                return Some(item);
            }
            if state.closed {
                return None;
            }
            self.available.wait(&mut state);
        }
    }

    fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        self.available.notify_all();
    }

    fn cancel(&self) {
        let mut state = self.state.lock();
        state.cancelled = true;
        state.jobs.clear();
        self.available.notify_all();
    }
}

struct CloseOnDrop<'a>(&'a WorkQueue);

impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct ResultState {
    results: VecDeque<WorkerResult>,
    active_workers: usize,
    failed: bool,
}

struct ResultQueue {
    state: Mutex<ResultState>,
    ready: Condvar,
}

impl ResultQueue {
    fn new(workers: usize) -> Self {
        Self {
            state: Mutex::new(ResultState {
                results: VecDeque::new(),
                active_workers: workers,
                failed: false,
            }),
            ready: Condvar::new(),
        }
    }

    fn push(&self, res: WorkerResult) {
        let mut state = self.state.lock();
        state.results.push_back(res);
        self.ready.notify_one();
    }

    fn worker_exited(&self, failed: bool) {
        let mut state = self.state.lock();
        state.active_workers = state.active_workers.saturating_sub(1);
        if failed {
            state.failed = true;
        }
        if failed || state.active_workers == 0 {
            self.ready.notify_all();
        }
    }

    fn drain_nonblocking(&self, out: &mut Vec<WorkerResult>) -> Result<()> {
        let mut state = self.state.lock();
        if state.failed {
            anyhow::bail!("redaction worker exited unexpectedly");
        }
        out.extend(state.results.drain(..));
        Ok(())
    }

    fn pop_blocking(&self) -> Result<Option<WorkerResult>> {
        let mut state = self.state.lock();
        loop {
            if state.failed {
                anyhow::bail!("redaction worker exited unexpectedly");
            }
            if let Some(res) = state.results.pop_front() {
                return Ok(Some(res));
            }
            if state.active_workers == 0 {
                return Ok(None);
            }
            self.ready.wait(&mut state);
        }
    }
}

struct WorkerGuard<'a> {
    results: &'a ResultQueue,
    work: &'a WorkQueue,
    clean: bool,
}

impl<'a> WorkerGuard<'a> {
    fn new(results: &'a ResultQueue, work: &'a WorkQueue) -> Self {
        Self { results, work, clean: false }
    }

    fn finish_clean(&mut self) {
        self.clean = true;
    }
}

impl Drop for WorkerGuard<'_> {
    fn drop(&mut self) {
        let failed = !self.clean || std::thread::panicking();
        if failed {
            self.work.cancel();
        }
        self.results.worker_exited(failed);
    }
}

fn scan_chunk_fast<'db>(
    view: MatcherView<'db, '_>,
    data: &[u8],
    limit: usize,
    spans: &mut Vec<Range<usize>>,
    scratch: &mut ChunkScratch,
) -> ChunkOutcome {
    if data.is_empty() {
        return ChunkOutcome::Fast { records: 0, has_five_dashes: false };
    }
    if memchr::memchr(0, data).is_some() {
        return ChunkOutcome::Serial;
    }
    let Ok(batch) = std::str::from_utf8(data) else {
        return ChunkOutcome::Serial;
    };

    let has_five_dashes = view.guard_keys && KeyGuard::five_dashes().find(data).is_some();

    let block_count = data.len().div_ceil(gate::BLOCK);
    scratch.blocks.clear();
    scratch.blocks.resize(block_count, false);
    view.engine.rules_db.gate().mark_redaction_blocks(data, &mut scratch.blocks);
    let marked_blocks = scratch.blocks.iter().filter(|&&b| b).count();

    if marked_blocks == 0 && data.len() <= limit {
        let mut records = memchr::memchr_iter(b'\n', data).count() as u64;
        if data.last() != Some(&b'\n') {
            records += 1;
        }
        return ChunkOutcome::Fast { records, has_five_dashes };
    }

    // Sparse literal hits (or clean chunks larger than `limit`): only confirm
    // lines intersecting marked blocks.
    if marked_blocks == 0 || marked_blocks * 8 < block_count {
        let mut records = 0u64;
        let mut start = 0usize;
        for nl in memchr::memchr_iter(b'\n', data) {
            let end = nl + 1;
            if end - start > limit {
                return ChunkOutcome::Serial;
            }
            records += 1;
            if marked_blocks > 0
                && scratch.blocks[start / gate::BLOCK..=nl / gate::BLOCK].contains(&true)
            {
                let text_end = if nl > start && data[nl - 1] == b'\r' { nl - 1 } else { nl };
                let text = &batch[start..text_end];
                scratch.line_spans.clear();
                let mut work = WorkBuffers::new(&mut scratch.regions, &mut scratch.matcher_cache);
                if view
                    .matches(text, view.depth, &mut scratch.line_spans, None, &mut work, None)
                    .is_err()
                {
                    return ChunkOutcome::Serial;
                }
                if !scratch.line_spans.is_empty() {
                    merge_spans_in_place(&mut scratch.line_spans);
                    for s in scratch.line_spans.drain(..) {
                        spans.push((start + s.start)..(start + s.end));
                    }
                }
            }
            start = end;
        }
        if start < data.len() {
            if data.len() - start > limit {
                return ChunkOutcome::Serial;
            }
            records += 1;
            if marked_blocks > 0
                && scratch.blocks[start / gate::BLOCK..=(data.len() - 1) / gate::BLOCK]
                    .contains(&true)
            {
                let text = &batch[start..];
                scratch.line_spans.clear();
                let mut work = WorkBuffers::new(&mut scratch.regions, &mut scratch.matcher_cache);
                if view
                    .matches(text, view.depth, &mut scratch.line_spans, None, &mut work, None)
                    .is_err()
                {
                    return ChunkOutcome::Serial;
                }
                if !scratch.line_spans.is_empty() {
                    merge_spans_in_place(&mut scratch.line_spans);
                    for s in scratch.line_spans.drain(..) {
                        spans.push((start + s.start)..(start + s.end));
                    }
                }
            }
        }
        return ChunkOutcome::Fast { records, has_five_dashes };
    }

    // Dense literal hits (e.g. logs containing common words like `api` or
    // `service`, or high-density secret streams): run one 6-lane SIMD gate
    // pass over the full chunk, then confirm each triggered rule strictly on
    // isolated line slices so regex anchors, keywords, and filters preserve
    // exact line-by-line semantics.
    scratch.line_bounds.clear();
    let mut start = 0usize;
    for nl in memchr::memchr_iter(b'\n', data) {
        let end = nl + 1;
        if end - start > limit {
            return ChunkOutcome::Serial;
        }
        let text_end = if nl > start && data[nl - 1] == b'\r' { nl - 1 } else { nl };
        scratch.line_bounds.push((start, text_end));
        start = end;
    }
    if start < data.len() {
        if data.len() - start > limit {
            return ChunkOutcome::Serial;
        }
        scratch.line_bounds.push((start, data.len()));
    }
    let records = scratch.line_bounds.len() as u64;

    let rules_db = &view.engine.rules_db;
    let allowed = |i: usize| view.allowed.get(i).copied().unwrap_or(false);
    let enc_blocks = rules_db.gate().scan_regions_into(data, allowed, &mut scratch.regions);

    if scratch.regions.is_empty() && (view.depth == 0 || !enc_blocks.may_have_base64(data.len())) {
        return ChunkOutcome::Fast { records, has_five_dashes };
    }

    if !scratch.regions.is_empty() {
        let unlimited = ScanControl::default();
        let rules = rules_db.rules();
        let mut specific = scratch.regions.len();
        if view.engine.builtins_only {
            for i in (0..scratch.regions.len()).rev() {
                if rules[scratch.regions[i].0].syntax().specificity < 0 {
                    specific -= 1;
                    scratch.regions.swap(specific, i);
                }
            }
        }

        let line_bounds = scratch.line_bounds.as_slice();
        let empty_line_index: OnceCell<LineIndex> = OnceCell::new();
        let mut prefix = PrefixCache::default();
        let mut covered = 0usize;

        for (index, (rule_id, search)) in scratch.regions.drain(..).enumerate() {
            if index == specific {
                merge_spans_in_place(spans);
                covered = spans.len();
            }
            let rule = &rules[rule_id];
            let Ok(matcher) = rules_db.matcher(rule_id) else {
                return ChunkOutcome::Serial;
            };
            let min_entropy = rule.min_entropy();
            let secret_group = rule.betterleaks_secret_group();

            let rule_res =
                scratch.matcher_cache.with_match_buf(rule_id, matcher, |buf| -> Result<()> {
                    match search {
                        gate::Search::Starts(starts) => {
                            let mut s_idx = 0usize;
                            let mut line_idx = 0usize;
                            while s_idx < starts.len() && line_idx < line_bounds.len() {
                                let target = starts[s_idx];
                                while line_idx < line_bounds.len()
                                    && line_bounds[line_idx].1 <= target
                                {
                                    line_idx += 1;
                                }
                                if line_idx >= line_bounds.len() {
                                    break;
                                }
                                let (l_start, l_end) = line_bounds[line_idx];
                                while s_idx < starts.len() && starts[s_idx] < l_start {
                                    s_idx += 1;
                                }
                                let slice_start = s_idx;
                                while s_idx < starts.len() && starts[s_idx] < l_end {
                                    s_idx += 1;
                                }
                                if s_idx > slice_start {
                                    let line_text = &batch[l_start..l_end];
                                    let line_bytes = line_text.as_bytes();
                                    let filter_fragment: OnceCell<BetterleaksFilterFragment<'_>> =
                                        OnceCell::new();
                                    let mut filter_line_cache =
                                        BetterleaksFilterLineCache::default();
                                    primitives::for_each_gate_starts_buf(
                                    matcher,
                                    line_bytes,
                                    &starts[slice_start..s_idx],
                                    l_start,
                                    secret_group,
                                    &unlimited,
                                    buf,
                                    |captures, full_span, secret_span| -> Result<ControlFlow<()>> {
                                        if let Some(span) = confirm_match(
                                            view,
                                            rules_db,
                                            rule_id,
                                            rule,
                                            matcher,
                                            min_entropy,
                                            line_text,
                                            line_bytes,
                                            captures,
                                            full_span,
                                            secret_span,
                                            l_start,
                                            &spans[..covered],
                                            true,
                                            &mut prefix,
                                            &empty_line_index,
                                            &filter_fragment,
                                            &mut filter_line_cache,
                                            None,
                                        )? {
                                            spans.push(span);
                                        }
                                        Ok(ControlFlow::Continue(()))
                                    },
                                )?;
                                }
                                line_idx += 1;
                            }
                        }
                        gate::Search::Windows(windows) => {
                            let mut line_idx = 0usize;
                            let mut last_line_k = usize::MAX;
                            let mut line_next = 0usize;
                            for w in windows {
                                while line_idx < line_bounds.len()
                                    && line_bounds[line_idx].1 <= w.start
                                {
                                    line_idx += 1;
                                }
                                let mut k = line_idx;
                                while k < line_bounds.len() && line_bounds[k].0 < w.end {
                                    let (l_start, l_end) = line_bounds[k];
                                    if l_start < l_end {
                                        if k != last_line_k {
                                            last_line_k = k;
                                            line_next = 0;
                                        }
                                        let local_start = w.start.saturating_sub(l_start);
                                        let local_end = w.end.min(l_end) - l_start;
                                        if local_start < local_end {
                                            let line_text = &batch[l_start..l_end];
                                            let line_bytes = line_text.as_bytes();
                                            let filter_fragment: OnceCell<
                                                BetterleaksFilterFragment<'_>,
                                            > = OnceCell::new();
                                            let mut filter_line_cache =
                                                BetterleaksFilterLineCache::default();
                                            let _ = primitives::for_each_gate_window_buf(
                                            matcher,
                                            line_bytes,
                                            local_start..local_end,
                                            &mut line_next,
                                            secret_group,
                                            &unlimited,
                                            buf,
                                            |captures,
                                             full_span,
                                             secret_span|
                                             -> Result<ControlFlow<()>> {
                                                if let Some(span) = confirm_match(
                                                    view,
                                                    rules_db,
                                                    rule_id,
                                                    rule,
                                                    matcher,
                                                    min_entropy,
                                                    line_text,
                                                    line_bytes,
                                                    captures,
                                                    full_span,
                                                    secret_span,
                                                    l_start,
                                                    &spans[..covered],
                                                    true,
                                                    &mut prefix,
                                                    &empty_line_index,
                                                    &filter_fragment,
                                                    &mut filter_line_cache,
                                                    None,
                                                )? {
                                                    spans.push(span);
                                                }
                                                Ok(ControlFlow::Continue(()))
                                            },
                                        )?;
                                        }
                                    }
                                    k += 1;
                                }
                                while line_idx < line_bounds.len()
                                    && line_bounds[line_idx].1 <= w.end
                                {
                                    line_idx += 1;
                                }
                            }
                        }
                    }
                    Ok(())
                });
            if rule_res.is_err() {
                return ChunkOutcome::Serial;
            }
        }
    }

    if view.depth > 0 && enc_blocks.may_have_base64(data.len()) {
        let mut nested_regions = Vec::new();
        let mut nested = Vec::new();
        let mut b64_err = false;
        let _ = primitives::visit_decoded_base64_in_blocks_inner(
            data,
            &enc_blocks,
            None,
            &mut scratch.b64_buf,
            |b_start, b_end, decoded| {
                if let Ok(inner) = std::str::from_utf8(decoded) {
                    nested.clear();
                    let mut inner_keys = view.guard_keys.then(|| KeyGuard::new(view.resilient, 0));
                    let mut work =
                        WorkBuffers::new(&mut nested_regions, &mut scratch.matcher_cache);
                    if view
                        .matches(
                            inner,
                            view.depth - 1,
                            &mut nested,
                            inner_keys.as_mut(),
                            &mut work,
                            None,
                        )
                        .is_err()
                    {
                        b64_err = true;
                        return ControlFlow::Break(());
                    }
                    if !nested.is_empty() {
                        spans.push(b_start..b_end);
                    }
                }
                ControlFlow::Continue(())
            },
        );
        if b64_err {
            return ChunkOutcome::Serial;
        }
    }

    if !spans.is_empty() {
        merge_spans_in_place(spans);
    }
    ChunkOutcome::Fast { records, has_five_dashes }
}

#[allow(clippy::too_many_arguments)]
fn confirm_match<'db, 'data>(
    view: MatcherView<'db, '_>,
    rules_db: &'db RulesDatabase,
    rule_id: usize,
    rule: &'db Rule,
    matcher: &MetaMatcher,
    min_entropy: f32,
    text: &'data str,
    bytes: &'data [u8],
    captures: &MetaCaptures,
    full_span: MetaSpan,
    secret_span: MetaSpan,
    line_offset: usize,
    covered_spans: &[Range<usize>],
    single_line: bool,
    prefix: &mut PrefixCache<'data>,
    line_index: &OnceCell<LineIndex<'data>>,
    filter_fragment: &OnceCell<BetterleaksFilterFragment<'data>>,
    filter_line_cache: &mut BetterleaksFilterLineCache,
    edge: Option<&mut WindowEdge>,
) -> Result<Option<Range<usize>>>
where
    'db: 'data,
{
    // A contained capture cannot change the union. At the edge of an oversized
    // window it may still determine whether to suppress a continuation, so
    // confirm it.
    if !covered_spans.is_empty() && (edge.is_none() || secret_span.end < bytes.len()) {
        let g_start = line_offset + secret_span.start;
        let g_end = line_offset + secret_span.end;
        let i = covered_spans.partition_point(|s| s.end <= g_start);
        if covered_spans.get(i).is_some_and(|s| s.start <= g_start && g_end <= s.end) {
            return Ok(None);
        }
    }
    let full_bytes = &bytes[full_span.range()];
    if !rule.matches_keywords(full_bytes) && !rule.matches_keywords(bytes) {
        return Ok(None);
    }

    let secret_bytes = &bytes[secret_span.range()];
    if min_entropy > 0.0 && calculate_shannon_entropy(secret_bytes) <= min_entropy {
        return Ok(None);
    }

    if !primitives::check_pattern_requirements_meta(
        rule,
        matcher,
        captures,
        bytes,
        full_bytes,
        secret_bytes,
        true,
    ) {
        return Ok(None);
    }

    #[cfg(feature = "validation")]
    if !primitives::check_uri_validation_meta(rule, matcher, captures, bytes, secret_bytes) {
        return Ok(None);
    }

    // Ensure UTF-8 char boundaries before any text slicing or redaction.
    let start = floor_char_boundary(text, secret_span.start);
    let end = ceil_char_boundary(text, secret_span.end);

    if let Some(expression) = rule.betterleaks_filter() {
        let secret = &text[start..end];
        let outcome = 'filter: {
            let expression = match prefix.evaluate(rules_db, rule_id, expression, secret)? {
                Some(BetterleaksFilterPrefix::Complete(outcome)) => {
                    break 'filter outcome;
                }
                Some(BetterleaksFilterPrefix::Remainder(rem)) => rem,
                None => expression,
            };
            let full_start = floor_char_boundary(text, full_span.start);
            let full_end = ceil_char_boundary(text, full_span.end);
            let full_match = &text[full_start..full_end];
            let (match_line_start_idx, match_line_end_idx) = if single_line {
                (0, text.len())
            } else {
                let idx = line_index.get_or_init(|| LineIndex::new(bytes));
                let (raw_line_start, raw_line_end) = idx.bounds(full_start, full_end);
                (floor_char_boundary(text, raw_line_start), ceil_char_boundary(text, raw_line_end))
            };
            let line = &text[match_line_start_idx..match_line_end_idx];
            let context = BetterleaksFilterContext {
                attributes: None,
                path: view.path,
                secret,
                full_match,
                line,
                fragment_raw: text,
                match_start_idx: full_start,
                match_end_idx: full_end,
                match_line_start_idx,
                match_line_end_idx,
                rule_id: rule.id(),
                description: rule.name(),
                captures: Default::default(),
            };
            rules_db.evaluate_betterleaks_filter_with_caches_and_lazy_captures(
                expression,
                &context,
                match_line_start_idx..match_line_end_idx,
                filter_line_cache,
                filter_fragment.get_or_init(|| BetterleaksFilterFragment::new(text)),
                &OnceCell::new(),
                &|| primitives::named_captures_meta(matcher, captures, bytes),
            )?
        };
        if outcome.discard {
            return Ok(None);
        }
    }

    if start < end {
        if let Some(edge) = edge
            && secret_span.end == bytes.len()
            && rules_db.gate().limits()[rule_id].bytes.is_none_or(|max| max > full_span.len())
        {
            edge.may_continue = true;
            if full_span.start < secret_span.start {
                let prefix = floor_char_boundary(text, full_span.start);
                edge.prefix_start = Some(edge.prefix_start.map_or(prefix, |cur| cur.min(prefix)));
            }
        }
        Ok(Some((line_offset + start)..(line_offset + end)))
    } else {
        Ok(None)
    }
}

impl<'db> MatcherView<'db, '_> {
    fn matches<'data>(
        &self,
        text: &'data str,
        depth: usize,
        spans: &mut Vec<Range<usize>>,
        keys: Option<&mut KeyGuard>,
        work: &mut WorkBuffers<'_, 'data>,
        mut edge: Option<&mut WindowEdge>,
    ) -> Result<()>
    where
        'db: 'data,
    {
        let bytes = text.as_bytes();
        let rules_db = &self.engine.rules_db;
        let allowed = |i: usize| self.allowed.get(i).copied().unwrap_or(false);
        let window = if depth > 0 && bytes.len() >= 32 {
            rules_db.gate().redaction_regions_into(bytes, allowed, work.regions)
        } else {
            rules_db.gate().regions_where_into(bytes, allowed, work.regions);
            0..0
        };

        if !work.regions.is_empty() {
            let unlimited = ScanControl::default();
            let line_index: OnceCell<LineIndex> = OnceCell::new();
            let filter_fragment: OnceCell<BetterleaksFilterFragment<'_>> = OnceCell::new();
            let mut filter_line_cache = BetterleaksFilterLineCache::default();

            // Confirm specific rules before broad, negative-specificity rules.
            // Only the union of accepted spans matters to the writer.
            let rules = rules_db.rules();
            // Custom filters can fail at runtime. Evaluate them even on a
            // covered capture to preserve fail-closed error handling.
            let mut specific = work.regions.len();
            if self.engine.builtins_only {
                for i in (0..work.regions.len()).rev() {
                    if rules[work.regions[i].0].syntax().specificity < 0 {
                        specific -= 1;
                        work.regions.swap(specific, i);
                    }
                }
            }
            let mut covered = 0;
            for (index, (rule_id, search)) in work.regions.drain(..).enumerate() {
                if index == specific {
                    merge_spans_in_place(spans);
                    covered = spans.len();
                }
                let rule = &rules[rule_id];
                let matcher = rules_db.matcher(rule_id)?;
                let min_entropy = rule.min_entropy();

                work.cache.with_match_buf(rule_id, matcher, |buf| -> Result<()> {
                    primitives::for_each_gate_match_buf(
                        matcher,
                        bytes,
                        search,
                        rule.betterleaks_secret_group(),
                        &unlimited,
                        buf,
                        |captures, full_span, secret_span| -> Result<ControlFlow<()>> {
                            if let Some(span) = confirm_match(
                                *self,
                                rules_db,
                                rule_id,
                                rule,
                                matcher,
                                min_entropy,
                                text,
                                bytes,
                                captures,
                                full_span,
                                secret_span,
                                0,
                                &spans[..covered],
                                false,
                                &mut work.prefix,
                                &line_index,
                                &filter_fragment,
                                &mut filter_line_cache,
                                edge.as_deref_mut(),
                            )? {
                                spans.push(span);
                            }
                            Ok(ControlFlow::Continue(()))
                        },
                    )
                })?;
            }
        }

        if window.len() >= 32 {
            let offset = window.start;
            let mut nested_regions = Vec::new();
            let mut nested = Vec::new();
            for item in primitives::get_base64_strings(&bytes[window]) {
                if let Ok(inner) = std::str::from_utf8(&item.decoded) {
                    nested.clear();
                    // A decoded block is an independent document. An opening
                    // marker inside it must never affect the next block or line.
                    let mut inner_keys = self.guard_keys.then(|| KeyGuard::new(self.resilient, 0));
                    self.matches(
                        inner,
                        depth - 1,
                        &mut nested,
                        inner_keys.as_mut(),
                        &mut WorkBuffers::new(&mut nested_regions, work.cache),
                        None,
                    )?;
                    if !nested.is_empty() {
                        spans.push(offset + item.pos_start..offset + item.pos_end);
                        if let Some(edge) = edge.as_deref_mut()
                            && offset + item.pos_end == bytes.len()
                            && !bytes.ends_with(b"=")
                        {
                            edge.may_continue = true;
                        }
                    }
                }
            }
        }

        if let Some(keys) = keys {
            // Intermediate oversized-window lookahead must not advance the PEM
            // line counter; `commit_chunk` updates it for emitted bytes only.
            keys.protect(text, spans, edge.is_none())?;
        }
        Ok(())
    }
}

impl<'db, 'a> Session<'db, 'a> {
    #[inline]
    fn write_all_spans(
        &mut self,
        raw: &str,
        spans: &mut Vec<Range<usize>>,
        out: &mut dyn Write,
    ) -> Result<()> {
        if spans.is_empty() {
            let bytes = raw.as_bytes();
            write_all_retry(out, bytes)?;
            self.stats.bytes_out += bytes.len() as u64;
            return Ok(());
        }
        merge_spans_in_place(spans);
        self.write_merged_spans(raw, spans, out)
    }

    fn write_merged_spans(
        &mut self,
        raw: &str,
        spans: &[Range<usize>],
        out: &mut dyn Write,
    ) -> Result<()> {
        let bytes = raw.as_bytes();
        if spans.is_empty() {
            write_all_retry(out, bytes)?;
            self.stats.bytes_out += bytes.len() as u64;
            return Ok(());
        }
        let mut pos = 0usize;
        let mut num_buf = [0u8; 20];
        for span in spans {
            let prefix = &bytes[pos..span.start];
            if !prefix.is_empty() {
                write_all_retry(out, prefix)?;
                self.stats.bytes_out += prefix.len() as u64;
            }
            match (&self.template, &mut self.numbers) {
                (Template::Numbered(parts), Some(table)) => {
                    let n = table.number_for(&bytes[span.start..span.end])?;
                    let num = fmt_usize(n, &mut num_buf);
                    for (idx, part) in parts.iter().enumerate() {
                        if idx > 0 {
                            write_all_retry(out, num)?;
                            self.stats.bytes_out += num.len() as u64;
                        }
                        if !part.is_empty() {
                            write_all_retry(out, part)?;
                            self.stats.bytes_out += part.len() as u64;
                        }
                    }
                }
                (Template::Literal(lit), _) => {
                    if !lit.is_empty() {
                        write_all_retry(out, lit)?;
                        self.stats.bytes_out += lit.len() as u64;
                    }
                }
                (Template::Numbered(_), None) => {}
            }
            self.stats.redactions += 1;
            pos = span.end;
        }
        let tail = &bytes[pos..];
        if !tail.is_empty() {
            write_all_retry(out, tail)?;
            self.stats.bytes_out += tail.len() as u64;
        }
        Ok(())
    }
}

fn merge_spans_in_place(spans: &mut Vec<Range<usize>>) {
    // Single-rule spans and the already merged prefix are often ordered
    // and disjoint. Avoid allocating a second sort index in those cases.
    if spans.windows(2).all(|pair| pair[0].end <= pair[1].start) {
        return;
    }
    kingfisher_core::sort_stable_by(spans, |a, b| a.start.cmp(&b.start));
    let mut write = 0usize;
    for read in 1..spans.len() {
        let next = spans[read].clone();
        // Merge strictly overlapping spans. Adjacent matches remain distinct
        // so each can receive its own substitution.
        if next.start < spans[write].end {
            spans[write].end = spans[write].end.max(next.end);
        } else {
            write += 1;
            spans[write] = next;
        }
    }
    spans.truncate(write + 1);
}

#[inline]
fn is_secret_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(b, b'"' | b'\'' | b',' | b';' | b'}' | b']' | b')' | b'>' | b'|')
}

fn write_lossy(bytes: &[u8], out: &mut String) {
    out.clear();
    out.reserve(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            out.push('\u{FFFD}');
        }
    }
}

fn strip_incomplete_utf8_tail(bytes: &[u8]) -> usize {
    let len = bytes.len();
    let start = len.saturating_sub(3);
    for i in (start..len).rev() {
        let b = bytes[i];
        if b < 0x80 {
            return len;
        }
        if (b & 0xC0) != 0x80 {
            let expected = if b < 0xE0 {
                2
            } else if b < 0xF0 {
                3
            } else if b < 0xF8 {
                4
            } else {
                return len;
            };
            let avail = len - i;
            return if avail < expected { i } else { len };
        }
    }
    len
}

fn floor_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index < s.len() && !s.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn map_lossy_offset_to_raw(raw: &[u8], lossy_offset: usize) -> usize {
    if lossy_offset == 0 {
        return 0;
    }
    let mut lossy_pos = 0usize;
    let mut raw_pos = 0usize;
    for chunk in raw.utf8_chunks() {
        let valid_len = chunk.valid().len();
        if lossy_offset <= lossy_pos + valid_len {
            return raw_pos + (lossy_offset - lossy_pos);
        }
        lossy_pos += valid_len;
        raw_pos += valid_len;
        let invalid_len = chunk.invalid().len();
        if invalid_len > 0 {
            let rep_len = '\u{FFFD}'.len_utf8();
            if lossy_offset <= lossy_pos + rep_len {
                return raw_pos + invalid_len;
            }
            lossy_pos += rep_len;
            raw_pos += invalid_len;
        }
    }
    raw.len()
}

// Remember only bounded delimiter labels across records, never key bodies.
// A mismatched or nested END must not release the rest of the outer key.
#[derive(Clone)]
struct KeyGuard {
    labels: Vec<Box<[u8]>>,
    overflow_depth: usize,
    resilient: bool,
    max_lines: usize,
    lines_open: usize,
    resets: u64,
}

impl KeyGuard {
    fn new(resilient: bool, max_lines: usize) -> Self {
        Self {
            labels: Vec::new(),
            overflow_depth: 0,
            resilient,
            max_lines,
            lines_open: 0,
            resets: 0,
        }
    }

    fn five_dashes() -> &'static memchr::memmem::Finder<'static> {
        static FIVE_DASHES: LazyLock<memchr::memmem::Finder<'static>> =
            LazyLock::new(|| memchr::memmem::Finder::new(b"-----"));
        &FIVE_DASHES
    }

    fn marker_regex() -> &'static regex::bytes::Regex {
        static MARKER: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
            regex::bytes::Regex::new(
                r"(?i-u)-----(BEGIN|END)[ A-Z0-9_-]{0,100}?PRIVATE KEY(?: BLOCK)?-----",
            )
            .expect("valid PEM marker regex")
        });
        &MARKER
    }

    fn marker_end_at_start(text: &str) -> Option<usize> {
        let bytes = text.as_bytes();
        if !bytes.starts_with(b"-----") {
            return None;
        }
        Self::marker_regex().find(bytes).filter(|m| m.start() == 0).map(|m| m.end())
    }

    // A nested marker split by the cut would be invisible both to
    // commit_chunk and to the next window, losing a push or pop.
    fn cut_before_or_after_marker(text: &str, cut: usize) -> usize {
        if Self::five_dashes().find(text.as_bytes()).is_some() {
            for marker in Self::marker_regex().find_iter(text.as_bytes()) {
                if marker.start() >= cut {
                    break;
                }
                if marker.end() > cut {
                    return if marker.start() == 0 { marker.end() } else { marker.start() };
                }
            }
        }
        cut
    }

    // Once the bounded stack fills, count excess nesting so its END markers
    // cannot pop an outer key. The committed prefix and lookahead must agree.
    fn skip_overflow_marker(&mut self, begin: bool) -> bool {
        if begin && self.resilient && self.labels.len() >= 32 {
            self.overflow_depth = self.overflow_depth.saturating_add(1);
            return true;
        }
        if !begin && self.overflow_depth > 0 {
            self.overflow_depth -= 1;
            return true;
        }
        false
    }

    #[inline]
    fn reset_guard(&mut self) {
        self.labels.clear();
        self.overflow_depth = 0;
        self.lines_open = 0;
        self.resets += 1;
    }

    /// Advances open-line count across `bytes[from..to]`. If `self.max_lines` is
    /// reached before `to`, resets the guard and returns the byte offset where the
    /// open redaction span should end (excluding the triggering `\r\n`/`\n`).
    fn advance_segment_newlines(&mut self, bytes: &[u8], from: usize, to: usize) -> Option<usize> {
        if self.max_lines == 0 || self.labels.is_empty() || from >= to {
            return None;
        }
        let remaining = self.max_lines.saturating_sub(self.lines_open);
        if remaining == 0 {
            self.reset_guard();
            return Some(from);
        }
        let mut count = 0usize;
        for rel in memchr::memchr_iter(b'\n', &bytes[from..to]) {
            count += 1;
            if count == remaining {
                let nl = from + rel;
                let end = if nl > from && bytes[nl - 1] == b'\r' { nl - 1 } else { nl };
                self.reset_guard();
                return Some(end);
            }
        }
        self.lines_open = self.lines_open.saturating_add(count);
        None
    }

    fn protect(
        &mut self,
        text: &str,
        spans: &mut Vec<Range<usize>>,
        advance_line: bool,
    ) -> Result<()> {
        let bytes = text.as_bytes();
        // Fast SIMD absence proof: every BEGIN/END PEM marker contains "-----".
        if Self::five_dashes().find(bytes).is_none() {
            if self.labels.is_empty() {
                return Ok(());
            }
            if let Some(reset_end) = self.advance_segment_newlines(bytes, 0, bytes.len()) {
                if reset_end > 0 {
                    spans.push(0..reset_end);
                }
                return Ok(());
            }
            if !text.is_empty() {
                spans.push(0..text.len());
            }
            if advance_line && memchr::memchr(b'\n', bytes).is_none() {
                self.advance_open_lines(1);
            }
            return Ok(());
        }

        let mut start = 0;
        let mut cursor = 0;
        for m in Self::marker_regex().find_iter(bytes) {
            if !self.labels.is_empty()
                && let Some(reset_end) = self.advance_segment_newlines(bytes, cursor, m.start())
                && start < reset_end
            {
                spans.push(start..reset_end);
            }
            cursor = m.end();

            let marker = m.as_bytes();
            let begin = marker[5].eq_ignore_ascii_case(&b'B');
            if self.skip_overflow_marker(begin) {
                continue;
            }
            if begin {
                if self.labels.len() >= 32 {
                    anyhow::bail!("too many nested private-key markers");
                }
                if self.labels.is_empty() {
                    start = m.start();
                    self.lines_open = 0;
                }
                self.labels.push(marker[b"-----BEGIN".len()..].into());
            } else if self
                .labels
                .last()
                .is_some_and(|label| label.eq_ignore_ascii_case(&marker[b"-----END".len()..]))
            {
                self.labels.pop();
                if self.labels.is_empty() {
                    self.lines_open = 0;
                    spans.push(start..m.end());
                }
            }
        }
        if !self.labels.is_empty() {
            if let Some(reset_end) = self.advance_segment_newlines(bytes, cursor, bytes.len()) {
                if start < reset_end {
                    spans.push(start..reset_end);
                }
            } else {
                if start < text.len() {
                    spans.push(start..text.len());
                }
                if advance_line && memchr::memchr(b'\n', &bytes[cursor..]).is_none() {
                    self.advance_open_lines(1);
                }
            }
        }
        Ok(())
    }

    fn commit_chunk(&mut self, text: &str, count_newlines: bool) {
        let bytes = text.as_bytes();
        let mut cursor = 0;
        if Self::five_dashes().find(bytes).is_some() {
            for m in Self::marker_regex().find_iter(bytes) {
                if count_newlines {
                    let _ = self.advance_segment_newlines(bytes, cursor, m.start());
                }
                cursor = m.end();

                let marker = m.as_bytes();
                let begin = marker[5].eq_ignore_ascii_case(&b'B');
                if self.skip_overflow_marker(begin) {
                    continue;
                }
                if begin {
                    if self.labels.is_empty() {
                        self.lines_open = 0;
                    }
                    self.labels.push(marker[b"-----BEGIN".len()..].into());
                } else if self
                    .labels
                    .last()
                    .is_some_and(|label| label.eq_ignore_ascii_case(&marker[b"-----END".len()..]))
                {
                    self.labels.pop();
                    if self.labels.is_empty() {
                        self.lines_open = 0;
                    }
                }
            }
        }
        if count_newlines && !self.labels.is_empty() {
            let _ = self.advance_segment_newlines(bytes, cursor, bytes.len());
        }
    }

    #[inline]
    fn advance_open_lines(&mut self, lines: usize) {
        if self.max_lines > 0 && !self.labels.is_empty() && lines > 0 {
            self.lines_open = self.lines_open.saturating_add(lines);
            if self.lines_open >= self.max_lines {
                self.reset_guard();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_guard_abnormal_drop_cancels_queues_and_fails_result_queue() {
        let wq = WorkQueue::new();
        let rq = ResultQueue::new(2);
        {
            let _guard = WorkerGuard::new(&rq, &wq);
            // Dropped without finish_clean(), simulating a worker panic.
        }
        assert!(wq.pop().is_none(), "work queue must be cancelled after abnormal worker exit");
        assert!(rq.pop_blocking().is_err(), "result queue must report worker failure");
        let mut out = Vec::new();
        assert!(rq.drain_nonblocking(&mut out).is_err());
    }

    #[test]
    fn key_guard_whole_mode_respects_max_pem_lines() {
        let mut guard = KeyGuard::new(true, 2);
        let text = "-----BEGIN RSA PRIVATE KEY-----\nsecret_line\npublic_line\nstill_public";
        let mut spans = Vec::new();
        guard.protect(text, &mut spans, true).unwrap();
        assert_eq!(guard.resets, 1);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].clone()], "-----BEGIN RSA PRIVATE KEY-----\nsecret_line");
    }

    #[test]
    fn stream_resilient_split_crlf_preserves_cr_and_numbering() {
        let redactor = Redactor::new().unwrap();
        // Secret ends right before `\r\n`, and `max_record_bytes` cuts directly between `\r` and `\n`.
        let token = concat!("ghp_", "M8t6Ry3dB9qF2cK7hJ4vL5pN1xZ0sU6wE8aD");
        let line1 = format!("{} token={token}\r\n", "x".repeat(48));
        let split_at = line1.len() - 1; // places `\r` as the last byte of the first window
        let input = format!("{line1}second token={token}\r\n");

        let mut out = Vec::new();
        let opts = StreamOptions {
            max_record_bytes: split_at,
            resilient: true,
            jobs: 1,
            replacement: "[REDACTED:{n}]".into(),
            ..StreamOptions::default()
        };
        let stats = redactor.redact_reader("stdin", input.as_bytes(), &mut out, &opts).unwrap();
        let output = String::from_utf8(out).unwrap();
        assert_eq!(stats.redactions, 2);
        assert!(output.contains("[REDACTED:1]\r\n"), "CRLF must be preserved: {output:?}");
        assert!(output.ends_with("second token=[REDACTED:1]\r\n"), "got: {output:?}");
    }
}

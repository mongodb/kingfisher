//! Lightweight stderr progress bars, spinners, and human count/byte formatters.
//!
//! Replaces `indicatif` + `console` + `unit-prefix` + `portable-atomic` with a compact
//! zero-dependency terminal progress renderer.

use std::{
    borrow::Cow,
    fmt::{self, Write as _},
    io::{IsTerminal, Write as _},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use crate::formatting::comma_grouped;

const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Global stderr lock shared across all progress bars and `suspend()` calls so
/// progress redraws and log/report output never interleave.
static STDERR_LOCK: Mutex<()> = Mutex::new(());

/// State passed to custom [`ProgressStyle::with_key`] formatters.
pub struct ProgressState {
    started: Instant,
}

impl ProgressState {
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

type KeyFormatter = Arc<dyn Fn(&ProgressState, &mut dyn fmt::Write) + Send + Sync>;

/// Template and custom key formatters for [`ProgressBar`].
#[derive(Clone)]
pub struct ProgressStyle {
    template: String,
    keys: Vec<(&'static str, KeyFormatter)>,
}

impl Default for ProgressStyle {
    fn default() -> Self {
        Self { template: "{spinner} {msg}".to_string(), keys: Vec::new() }
    }
}

impl ProgressStyle {
    pub fn with_template(template: &str) -> Result<Self, &'static str> {
        Ok(Self { template: template.to_string(), keys: Vec::new() })
    }

    pub fn with_key<F>(mut self, key: &'static str, f: F) -> Self
    where
        F: Fn(&ProgressState, &mut dyn fmt::Write) + Send + Sync + 'static,
    {
        self.keys.push((key, Arc::new(f)));
        self
    }
}

struct ProgressInner {
    started: Instant,
    pos: AtomicU64,
    len: AtomicU64,
    tick: AtomicU64,
    finished: AtomicBool,
    drawn: AtomicBool,
    steady_tick_started: AtomicBool,
    state: Mutex<RenderState>,
}

struct RenderState {
    message: Cow<'static, str>,
    style: ProgressStyle,
}

impl ProgressInner {
    fn render_line(&self) -> String {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let pos = self.pos.load(Ordering::Relaxed);
        let len = self.len.load(Ordering::Relaxed);
        let tick = self.tick.load(Ordering::Relaxed) as usize;
        let spinner = SPINNER_FRAMES[tick % SPINNER_FRAMES.len()];
        let progress_state = ProgressState { started: self.started };

        let tpl = state.style.template.as_str();
        let mut out = String::with_capacity(tpl.len() + state.message.len() + 32);
        let mut rest = tpl;
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let after_open = &rest[open + 1..];
            let Some(close) = after_open.find('}') else {
                out.push_str(&rest[open..]);
                return out;
            };
            let key = &after_open[..close];
            match key {
                "spinner" => out.push_str(spinner),
                "msg" => out.push_str(&state.message),
                "pos" => {
                    let _ = write!(out, "{pos}");
                }
                "len" => {
                    let _ = write!(out, "{len}");
                }
                "elapsed_precise" => {
                    let secs = progress_state.elapsed().as_secs();
                    let hours = secs / 3600;
                    let mins = (secs % 3600) / 60;
                    let rem = secs % 60;
                    let _ = write!(out, "{hours:02}:{mins:02}:{rem:02}");
                }
                other => {
                    if let Some((_, fmt_fn)) = state.style.keys.iter().find(|(k, _)| *k == other) {
                        fmt_fn(&progress_state, &mut out);
                    }
                }
            }
            rest = &after_open[close + 1..];
        }
        out.push_str(rest);
        out
    }

    fn draw_locked(&self) {
        if self.finished.load(Ordering::Relaxed) {
            return;
        }
        let line = self.render_line();
        let mut stderr = std::io::stderr().lock();
        let _ = write!(stderr, "\r\x1b[2K{line}");
        let _ = stderr.flush();
        self.drawn.store(true, Ordering::Relaxed);
    }

    fn clear_locked(&self) {
        if self.drawn.swap(false, Ordering::Relaxed) {
            let mut stderr = std::io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        }
    }
}

/// Terminal progress indicator with spinner, counter, and `suspend()` support.
#[derive(Clone)]
pub struct ProgressBar {
    inner: Option<Arc<ProgressInner>>,
}

impl ProgressBar {
    pub fn hidden() -> Self {
        Self { inner: None }
    }

    pub fn new(len: u64) -> Self {
        if !std::io::stderr().is_terminal() {
            return Self::hidden();
        }
        Self {
            inner: Some(Arc::new(ProgressInner {
                started: Instant::now(),
                pos: AtomicU64::new(0),
                len: AtomicU64::new(len),
                tick: AtomicU64::new(0),
                finished: AtomicBool::new(false),
                drawn: AtomicBool::new(false),
                steady_tick_started: AtomicBool::new(false),
                state: Mutex::new(RenderState {
                    message: Cow::Borrowed(""),
                    style: ProgressStyle::default(),
                }),
            })),
        }
    }

    pub fn new_spinner() -> Self {
        Self::new(0)
    }

    pub fn with_style(self, style: ProgressStyle) -> Self {
        if let Some(inner) = &self.inner {
            inner.state.lock().unwrap_or_else(|e| e.into_inner()).style = style;
        }
        self
    }

    pub fn with_message(self, msg: impl Into<Cow<'static, str>>) -> Self {
        self.set_message(msg);
        self
    }

    pub fn set_message(&self, msg: impl Into<Cow<'static, str>>) {
        let Some(inner) = &self.inner else { return };
        inner.state.lock().unwrap_or_else(|e| e.into_inner()).message = msg.into();
        let _guard = STDERR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        inner.draw_locked();
    }

    pub fn set_length(&self, len: u64) {
        let Some(inner) = &self.inner else { return };
        inner.len.store(len, Ordering::Relaxed);
    }

    pub fn inc(&self, delta: u64) {
        let Some(inner) = &self.inner else { return };
        inner.pos.fetch_add(delta, Ordering::Relaxed);
        let _guard = STDERR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        inner.draw_locked();
    }

    pub fn enable_steady_tick(&self, interval: Duration) {
        let Some(inner) = &self.inner else { return };
        if interval.is_zero() || inner.steady_tick_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(inner);
        let _ = std::thread::Builder::new().name("kf-progress".to_string()).spawn(move || {
            while let Some(strong) = weak.upgrade() {
                if strong.finished.load(Ordering::Acquire) {
                    break;
                }
                strong.tick.fetch_add(1, Ordering::Relaxed);
                {
                    let _guard = STDERR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    strong.draw_locked();
                }
                drop(strong);
                std::thread::sleep(interval);
            }
        });
    }

    pub fn finish_and_clear(&self) {
        let Some(inner) = &self.inner else { return };
        inner.finished.store(true, Ordering::Release);
        let _guard = STDERR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        inner.clear_locked();
    }

    pub fn finish_with_message(&self, msg: impl Into<Cow<'static, str>>) {
        let Some(inner) = &self.inner else { return };
        let msg = msg.into();
        inner.state.lock().unwrap_or_else(|e| e.into_inner()).message = msg.clone();
        inner.finished.store(true, Ordering::Release);
        let _guard = STDERR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        inner.drawn.store(false, Ordering::Relaxed);
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "\r\x1b[2K{msg}");
        let _ = stderr.flush();
    }

    pub fn suspend<F: FnOnce() -> R, R>(&self, f: F) -> R {
        let Some(inner) = &self.inner else { return f() };
        let _guard = STDERR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let was_drawn = inner.drawn.load(Ordering::Relaxed);
        if was_drawn {
            inner.clear_locked();
        }
        let res = f();
        if was_drawn && !inner.finished.load(Ordering::Relaxed) {
            inner.draw_locked();
        }
        res
    }
}

/// Formats an integer with comma thousands separators.
pub struct HumanCount(pub u64);

impl fmt::Display for HumanCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&comma_grouped(self.0 as u128))
    }
}

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub struct HumanBytes(pub u64);

impl fmt::Display for HumanBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
        let bytes = self.0;
        if bytes < 1024 {
            return write!(f, "{bytes} B");
        }
        let mut value = bytes as f64;
        let mut unit = 0;
        while value >= 1024.0 && unit + 1 < UNITS.len() {
            value /= 1024.0;
            unit += 1;
        }
        write!(f, "{value:.2} {}", UNITS[unit])
    }
}

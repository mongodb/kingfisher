use std::{
    collections::{HashMap, VecDeque},
    io::{self, BufWriter, ErrorKind, Read, Write},
    net::{
        IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener as StdTcpListener, TcpStream,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use log::{error, info, trace, warn};
use memchr::memmem;

pub const DEFAULT_PORT: u16 = 7890;

const VIEWER_WORKERS: usize = 4;
const VIEWER_QUEUE_CAPACITY: usize = 16;
const MAX_REQUEST_HEADER_BYTES: usize = 16_384;
const MAX_REQUEST_HEADERS: usize = 64;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_DRAIN_BYTES: usize = 65_536;

const SECURITY_HEADERS: &[u8] = b"\
Cache-Control: no-store\r\n\
Pragma: no-cache\r\n\
Referrer-Policy: no-referrer\r\n\
X-Content-Type-Options: nosniff\r\n\
X-Frame-Options: DENY\r\n\
Cross-Origin-Resource-Policy: same-origin\r\n\
Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; script-src-attr 'none'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\r\n";

static VIEWER_LOGO_PNG: &[u8] = include_bytes!("../../../docs/viewer/kingfisher_logo.png");
static VIEWER_ASSETS: OnceLock<HashMap<&'static str, &'static [u8]>> = OnceLock::new();

/// Lazily build the embedded viewer asset map from the shared CLI asset bundle.
fn viewer_assets() -> &'static HashMap<&'static str, &'static [u8]> {
    VIEWER_ASSETS.get_or_init(|| {
        HashMap::from([
            (
                "index.html",
                crate::embedded_assets::asset_bytes(
                    crate::embedded_assets::ASSET_VIEWER_INDEX_HTML,
                ),
            ),
            (
                "investigation-demo.json",
                crate::embedded_assets::asset_bytes(
                    crate::embedded_assets::ASSET_VIEWER_INVESTIGATION_DEMO_JSON,
                ),
            ),
            ("kingfisher_logo.png", VIEWER_LOGO_PNG),
            (
                "sample-report.json",
                crate::embedded_assets::asset_bytes(
                    crate::embedded_assets::ASSET_VIEWER_SAMPLE_REPORT_JSON,
                ),
            ),
        ])
    })
}

/// Default bind address for the report viewer (localhost only for security).
pub const DEFAULT_ADDRESS: &str = "127.0.0.1";

/// View a Kingfisher blast-radius report locally.
#[derive(Debug)]
pub struct ViewArgs {
    /// Paths to JSON/JSONL/NDJSON/SARIF reports or directories containing them.
    /// The viewer merges scan findings by source tool and fingerprint.
    /// Diff reports keep distinct comparison IDs separate.
    /// Directories are scanned (non-recursively) for .json/.jsonl/.ndjson/.sarif files.
    pub reports: Vec<PathBuf>,

    /// Local port for the embedded viewer (default 7890)
    pub port: u16,

    /// Bind address for the report viewer (default 127.0.0.1). Use 0.0.0.0 to allow access from Docker or other hosts.
    pub address: String,

    pub open_browser: bool,

    pub report_bytes: Option<Vec<u8>>,
}

fn addr_in_use_error(port: u16, flag_name: &str) -> anyhow::Error {
    anyhow!(
        "Port {} is already in use. Re-run with {} <PORT> to choose a different port.",
        port,
        flag_name
    )
}

pub fn ensure_port_available(port: u16, address: &str, flag_name: &str) -> Result<()> {
    let addr: IpAddr = address.parse().context("Invalid bind address for report viewer")?;
    StdTcpListener::bind((addr, port)).map_err(|err| match err.kind() {
        ErrorKind::AddrInUse => addr_in_use_error(port, flag_name),
        _ => err.into(),
    })?;
    Ok(())
}

/// Resolve report paths: expand directories (non-recursively) into their
/// `.json` / `.jsonl` / `.sarif` children, expand tildes, and filter to valid extensions.
/// Non-matching files inside directories are silently skipped.
fn resolve_report_paths(raw: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();

    for raw_path in raw {
        let expanded = expand_tilde(raw_path)?;
        let meta = std::fs::metadata(&expanded)
            .with_context(|| format!("Cannot access path: {}", expanded.display()))?;

        if meta.is_dir() {
            let mut entries = Vec::new();
            for entry in std::fs::read_dir(&expanded)
                .with_context(|| format!("Cannot read directory: {}", expanded.display()))?
            {
                let child = entry?.path();
                if child.is_file() && is_report_extension(&child) {
                    entries.push(child);
                }
            }
            kingfisher_core::sort_stable(&mut entries);
            paths.extend(entries);
        } else if meta.is_file() {
            if !is_report_extension(&expanded) {
                warn!("Skipping file with unsupported extension path={}", expanded.display());
                continue;
            }
            paths.push(expanded);
        }
    }

    Ok(paths)
}

fn is_report_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| {
            let lower = ext.to_ascii_lowercase();
            matches!(lower.as_str(), "json" | "jsonl" | "ndjson" | "sarif")
        })
        .unwrap_or(false)
}

/// Load multiple report files and emit genuine JSONL so the viewer's
/// multi-document parser can split on newline boundaries. Imported or older
/// reports may contain pretty-printed JSON, which cannot be concatenated as
/// JSONL directly. Parse each file as one JSON value and compact it; otherwise
/// treat it as JSONL and compact each non-blank line.
// nosemgrep: std::fs::read below operates on CLI-supplied paths (the
// user explicitly ran `kingfisher view <path>`); path-traversal rules
// designed for HTTP handlers don't apply to a CLI.
fn load_and_combine_reports(paths: &[PathBuf]) -> Result<Vec<u8>> {
    let mut combined = Vec::new();
    let mut loaded = 0usize;

    for path in paths {
        // nosemgrep: CLI-supplied path — see function-level comment above.
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(err) => {
                warn!("Failed to read report file, skipping path={} err={}", path.display(), err);
                continue;
            }
        };

        let mut push_compact = |value: &serde_json::Value| -> Result<()> {
            if !combined.is_empty() && !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            kingfisher_core::json_de::write_json(&mut combined, value, false)?;
            combined.push(b'\n');
            Ok(())
        };

        match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(value) => {
                if let Err(err) = push_compact(&value) {
                    warn!(
                        "Failed to re-serialize report, skipping path={} err={}",
                        path.display(),
                        err
                    );
                    continue;
                }
            }
            Err(_) => {
                let mut any = false;
                for line in bytes.split(|b| *b == b'\n') {
                    let trimmed = match line.iter().position(|b| !b.is_ascii_whitespace()) {
                        Some(i) => &line[i..],
                        None => continue,
                    };
                    match serde_json::from_slice::<serde_json::Value>(trimmed) {
                        Ok(value) => {
                            if push_compact(&value).is_ok() {
                                any = true;
                            }
                        }
                        Err(err) => {
                            warn!(
                                "Skipping malformed JSONL line path={} err={}",
                                path.display(),
                                err
                            );
                        }
                    }
                }
                if !any {
                    warn!("No parseable JSON in report, skipping path={}", path.display());
                    continue;
                }
            }
        }
        loaded += 1;
    }

    if loaded == 0 && !paths.is_empty() {
        return Err(anyhow!("Failed to read any of the {} report file(s)", paths.len()));
    }

    if loaded > 0 {
        info!("Loaded report files loaded={} total={}", loaded, paths.len());
    }

    Ok(combined)
}

/// Run the `kingfisher view` subcommand.
pub fn run(args: ViewArgs) -> Result<()> {
    let open_browser = args.open_browser || !args.reports.is_empty() || args.report_bytes.is_some();
    let report = if let Some(report_bytes) = args.report_bytes {
        Some(report_bytes)
    } else if !args.reports.is_empty() {
        let paths = resolve_report_paths(&args.reports)?;
        if paths.is_empty() {
            warn!("No JSON/JSONL/NDJSON/SARIF report files found in the provided paths");
            None
        } else {
            let combined = load_and_combine_reports(&paths)?;
            if combined.is_empty() { None } else { Some(combined) }
        }
    } else {
        None
    };

    let addr: IpAddr = args.address.parse().context("Invalid bind address for report viewer")?;
    let listener = StdTcpListener::bind((addr, args.port)).map_err(|err| match err.kind() {
        ErrorKind::AddrInUse => addr_in_use_error(args.port, "--port"),
        _ => err.into(),
    })?;

    let address: SocketAddr =
        listener.local_addr().context("Failed to read local listener address")?;

    let url = viewer_url(address);

    info!("Starting blast-radius viewer address={}", address);
    eprintln!("Serving blast-radius viewer at {} (Ctrl+C to stop)", url);

    if open_browser && std::env::var_os("BROWSER").as_deref() != Some(std::ffi::OsStr::new("none"))
    {
        std::thread::spawn(move || {
            if let Err(err) = open_report_in_browser(&url) {
                warn!("Failed to open browser for blast-radius viewer err={}", err);
            }
        });
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let report_bytes: Option<Arc<[u8]>> = report.map(Arc::from);
    serve_blocking(listener, report_bytes, shutdown);

    Ok(())
}

#[cfg(test)]
fn wake_listener(address: SocketAddr) {
    let connect_addr = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), address.port())
        }
        _ => address,
    };
    let _ = TcpStream::connect_timeout(&connect_addr, Duration::from_millis(200));
}

fn run_browser_command(program: &Path, args: &[&str], url: &str) -> Result<bool> {
    let mut cmd = Command::new(program);
    cmd.args(args).arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(dir) = program.parent().filter(|p| !p.as_os_str().is_empty()) {
        cmd.current_dir(dir);
    } else if cfg!(unix) {
        cmd.current_dir("/");
    }
    Ok(cmd.status()?.success())
}

#[cfg(target_os = "macos")]
fn open_report_in_browser(url: &str) -> Result<()> {
    let open_bin = Path::new("/usr/bin/open");
    if run_browser_command(open_bin, &[], url)? {
        return Ok(());
    }
    if run_browser_command(open_bin, &["-b", "com.apple.Safari"], url)? {
        return Ok(());
    }
    anyhow::bail!("failed to launch browser via /usr/bin/open")
}

#[cfg(windows)]
fn open_report_in_browser(url: &str) -> Result<()> {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .context("SystemRoot environment variable is not set")?;
    let exe = PathBuf::from(root).join("System32").join("rundll32.exe");
    anyhow::ensure!(
        run_browser_command(&exe, &["url.dll,FileProtocolHandler"], url)?,
        "failed to launch browser via rundll32.exe"
    );
    Ok(())
}

#[cfg(not(any(target_os = "macos", windows)))]
fn open_report_in_browser(url: &str) -> Result<()> {
    let candidates: &[(&Path, &[&str])] = &[
        (Path::new("/usr/bin/xdg-open"), &[]),
        (Path::new("/usr/bin/gio"), &["open"]),
        (Path::new("xdg-open"), &[]),
    ];
    for &(program, args) in candidates {
        if program.is_absolute() && !program.is_file() {
            continue;
        }
        if matches!(run_browser_command(program, args, url), Ok(true)) {
            return Ok(());
        }
    }
    anyhow::bail!("failed to launch browser via xdg-open or gio")
}

fn serve_blocking(listener: StdTcpListener, report: Option<Arc<[u8]>>, shutdown: Arc<AtomicBool>) {
    let bound = listener.local_addr().expect("listener must have a local address");
    let queue = Arc::new((Mutex::new((VecDeque::<TcpStream>::new(), false)), Condvar::new()));

    // A browser can speculatively connect without sending a request. Use a
    // bounded worker pool sharing one immutable copy of the report bytes.
    std::thread::scope(|scope| {
        for _ in 0..VIEWER_WORKERS {
            let queue = Arc::clone(&queue);
            let report = report.as_ref();
            scope.spawn(move || {
                loop {
                    let stream = {
                        let (lock, cvar) = &*queue;
                        let mut state = lock.lock().expect("viewer queue poisoned");
                        loop {
                            if let Some(stream) = state.0.pop_front() {
                                break Some(stream);
                            }
                            if state.1 {
                                break None;
                            }
                            state = cvar.wait(state).expect("viewer queue poisoned");
                        }
                    };
                    let Some(mut stream) = stream else {
                        break;
                    };
                    if let Err(err) = handle_connection(&mut stream, bound, report) {
                        trace!("Failed to serve report viewer connection: {err:#}");
                    }
                }
            });
        }

        while !shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let (lock, cvar) = &*queue;
                    let mut state = lock.lock().expect("viewer queue poisoned");
                    if state.0.len() < VIEWER_QUEUE_CAPACITY {
                        state.0.push_back(stream);
                        cvar.notify_one();
                    }
                }
                Err(err) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    if !matches!(
                        err.kind(),
                        ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionRefused
                            | ErrorKind::ConnectionReset
                            | ErrorKind::Interrupted
                    ) {
                        error!("Report viewer accept error: {err}");
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        }

        let (lock, cvar) = &*queue;
        let mut state = lock.lock().expect("viewer queue poisoned");
        state.1 = true;
        cvar.notify_all();
    });
}

fn write_431_and_drain(stream: &mut TcpStream, scratch: &mut [u8]) -> io::Result<()> {
    stream.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT))?;
    stream.write_all(
        b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )?;
    let _ = stream.shutdown(Shutdown::Write);
    let drain_end = Instant::now() + DRAIN_TIMEOUT;
    let mut drained = 0usize;
    while drained < MAX_DRAIN_BYTES {
        let Some(left) = drain_end.checked_duration_since(Instant::now()) else {
            break;
        };
        if stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(scratch) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    Ok(())
}

fn handle_connection(
    stream: &mut TcpStream,
    bound: SocketAddr,
    report: Option<&Arc<[u8]>>,
) -> io::Result<()> {
    let mut buf = [0u8; MAX_REQUEST_HEADER_BYTES];
    let mut used = 0usize;
    let deadline = Instant::now() + HEADER_READ_TIMEOUT;
    loop {
        if used == buf.len() {
            return write_431_and_drain(stream, &mut buf);
        }
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(());
        };
        stream.set_read_timeout(Some(left))?;
        let n = match stream.read(&mut buf[used..]) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let search_start = used.saturating_sub(3);
        used += n;
        if memmem::find(&buf[search_start..used], b"\r\n\r\n").is_some() {
            break;
        }
    }

    stream.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT))?;
    let mut headers = [httparse::EMPTY_HEADER; MAX_REQUEST_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(&buf[..used]) {
        Ok(httparse::Status::Complete(_)) => {}
        Err(httparse::Error::TooManyHeaders) => return write_431_and_drain(stream, &mut buf),
        _ => {
            return stream.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    }

    let head = request.method == Some("HEAD");
    let path = request.path.unwrap_or("").split('?').next().unwrap_or("");
    let (status, content_type, body): (&str, Option<&str>, &[u8]) = if !request_is_authorized(
        request.headers,
        bound,
    ) {
        ("403 Forbidden", None, b"Forbidden")
    } else if !head && request.method != Some("GET") {
        return stream.write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET,HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
    } else if path == "/favicon.ico" {
        ("204 No Content", None, b"")
    } else {
        let resource = if path == "/report" {
            report.map(|bytes| (bytes.as_ref(), content_type_for("report.json")))
        } else {
            viewer_asset(path)
        };
        match resource {
            Some((bytes, mime)) => ("200 OK", Some(mime), bytes),
            None => ("404 Not Found", None, b"Not found"),
        }
    };

    // HEAD describes the same representation as GET, including its content length.
    let mut writer = BufWriter::new(stream);
    write!(writer, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len())?;
    if let Some(mime) = content_type {
        write!(writer, "Content-Type: {mime}\r\n")?;
    }
    writer.write_all(SECURITY_HEADERS)?;
    if !head {
        writer.write_all(body)?;
    }
    writer.flush()
}

fn host_matches_bound(authority: &str, bound: SocketAddr) -> bool {
    let authority = authority.trim();
    if authority.is_empty() || authority.contains(['/', '\\', '@', ' ', '\t']) {
        return false;
    }

    let (ip_opt, is_localhost, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return false;
        };
        let port = if after.is_empty() {
            80
        } else if let Some(port_str) = after.strip_prefix(':') {
            let Ok(p) = port_str.parse::<u16>() else {
                return false;
            };
            p
        } else {
            return false;
        };
        let Ok(v6) = ipv6.parse::<Ipv6Addr>() else {
            return false;
        };
        (Some(IpAddr::V6(v6)), false, port)
    } else {
        let (host, port) = if let Some((h, port_str)) = authority.rsplit_once(':') {
            let Ok(p) = port_str.parse::<u16>() else {
                return false;
            };
            (h, p)
        } else {
            (authority, 80)
        };
        if host.eq_ignore_ascii_case("localhost") {
            (None, true, port)
        } else {
            let Ok(v4) = host.parse::<Ipv4Addr>() else {
                return false;
            };
            (Some(IpAddr::V4(v4)), false, port)
        }
    };

    if port != bound.port() {
        return false;
    }

    if is_localhost {
        return bound.ip().is_loopback() || bound.ip().is_unspecified();
    }

    ip_opt.is_some_and(|ip| {
        bound.ip().is_unspecified()
            || ip == bound.ip()
            || (bound.ip().is_loopback() && ip.is_loopback())
    })
}

fn request_is_authorized(headers: &[httparse::Header<'_>], bound: SocketAddr) -> bool {
    // HTTP/1.1 requests must supply exactly one Host header matching the bound viewer address.
    // Reject duplicate Host, Origin, or Fetch Metadata headers to prevent ambiguity.
    let (mut host, mut origin, mut fetch_site) = (None, None, None);
    for header in headers {
        let slot = if header.name.eq_ignore_ascii_case("host") {
            &mut host
        } else if header.name.eq_ignore_ascii_case("origin") {
            &mut origin
        } else if header.name.eq_ignore_ascii_case("sec-fetch-site") {
            &mut fetch_site
        } else {
            continue;
        };
        let Ok(value) = std::str::from_utf8(header.value) else {
            return false;
        };
        if slot.replace(value.trim()).is_some() {
            return false;
        }
    }

    let Some(host_str) = host else {
        return false;
    };
    if !host_matches_bound(host_str, bound) {
        return false;
    }

    if let Some(origin_str) = origin {
        let Some(origin_authority) = origin_str.strip_prefix("http://") else {
            return false;
        };
        if !host_matches_bound(origin_authority, bound) {
            return false;
        }
    }

    if let Some(site) = fetch_site
        && !site.eq_ignore_ascii_case("same-origin")
        && !site.eq_ignore_ascii_case("none")
    {
        return false;
    }

    true
}

fn viewer_asset(path: &str) -> Option<(&'static [u8], &'static str)> {
    let path = path.trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    if !is_safe_path(path) {
        return None;
    }
    Some((*viewer_assets().get(path)?, content_type_for(path)))
}

fn content_type_for(path: &str) -> &'static str {
    if let Some(ext) = path.rsplit('.').next() {
        return match ext {
            "html" => "text/html; charset=utf-8",
            "js" => "application/javascript; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "json" | "jsonl" => "application/json; charset=utf-8",
            "png" => "image/png",
            _ => "application/octet-stream",
        };
    }

    "application/octet-stream"
}

fn is_safe_path(path: &str) -> bool {
    let candidate = Path::new(path);
    candidate.components().all(|comp| matches!(comp, std::path::Component::Normal(_)))
}

fn viewer_url(address: SocketAddr) -> String {
    let display = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), address.port())
        }
        _ => address,
    };
    format!("http://{display}")
}

fn expand_tilde(path: &Path) -> Result<PathBuf> {
    let path_str = path.to_string_lossy();
    let suffix = if path_str == "~" {
        Some("")
    } else {
        path_str.strip_prefix("~/").or_else(|| path_str.strip_prefix("~\\"))
    };

    if let Some(rest) = suffix {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .context("Could not resolve home directory for tilde-expanded path")?;
        let home_path = PathBuf::from(home);
        return Ok(if rest.is_empty() { home_path } else { home_path.join(rest) });
    }

    Ok(path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener as StdTcpListener, TcpStream},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread::JoinHandle,
    };

    use kingfisher_scanner::validation::http_client::{self, Method, StatusCode, header};

    use super::{
        ensure_port_available, expand_tilde, is_report_extension, serve_blocking, viewer_assets,
        viewer_url, wake_listener,
    };

    struct TestServer {
        address: SocketAddr,
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl TestServer {
        fn start(report: Option<Arc<[u8]>>) -> Self {
            let listener = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_clone = Arc::clone(&shutdown);
            let handle = std::thread::spawn(move || {
                serve_blocking(listener, report, shutdown_clone);
            });
            Self { address, shutdown, handle: Some(handle) }
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            wake_listener(self.address);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn viewer_bundle_contains_only_public_assets() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs").join("viewer");
        let expected =
            ["index.html", "investigation-demo.json", "kingfisher_logo.png", "sample-report.json"];
        let assets = viewer_assets();
        assert_eq!(assets.len(), expected.len());
        for name in expected {
            let contents = std::fs::read(root.join(name)).unwrap();
            assert!(
                AsRef::<[u8]>::as_ref(&assets[name]) == contents.as_slice(),
                "embedded asset differs from {name}"
            );
        }
    }

    #[test]
    fn viewer_http_routes_preserve_response_contract() {
        let report: Arc<[u8]> = Arc::from(b"{\"findings\":[]}\n".as_slice());
        let server = TestServer::start(Some(report.clone()));
        let address = server.address;
        let client = http_client::Client::builder().no_proxy().build().unwrap();
        let endpoint = format!("http://{address}");

        let get = client.get(format!("{endpoint}//index.html?query=1")).send().unwrap();
        assert_eq!(get.status(), StatusCode::OK);
        let headers = get.headers().clone();
        assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::PRAGMA], "no-cache");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("script-src-attr 'none'"));
        assert!(csp.contains("base-uri 'none'"));
        assert!(csp.contains("form-action 'none'"));
        let index = get.bytes().unwrap();
        assert!(index.starts_with(b"<!doctype html>"));

        let head = client.head(format!("{endpoint}/")).send().unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers()[header::CONTENT_LENGTH], index.len().to_string());
        assert_eq!(head.headers()[header::CONTENT_TYPE], headers[header::CONTENT_TYPE]);
        assert!(head.bytes().unwrap().is_empty());

        let get_report = client.get(format!("{endpoint}/report")).send().unwrap();
        assert_eq!(get_report.status(), StatusCode::OK);
        assert_eq!(get_report.headers()[header::CONTENT_TYPE], "application/json; charset=utf-8");
        assert_eq!(get_report.bytes().unwrap().as_slice(), &*report);

        for path in ["//report", "/%69ndex.html", "/AGENTS.md", "/app.js"] {
            let missing = client.get(format!("{endpoint}{path}")).send().unwrap();
            assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{path}");
            assert_eq!(missing.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(missing.bytes().unwrap(), b"Not found");
        }

        let favicon = client.head(format!("{endpoint}/favicon.ico")).send().unwrap();
        assert_eq!(favicon.status(), StatusCode::NO_CONTENT);
        assert_eq!(favicon.headers()[header::CONTENT_LENGTH], "0");
        assert!(favicon.bytes().unwrap().is_empty());

        for path in ["/", "/missing"] {
            let invalid_method =
                client.request(Method::POST, format!("{endpoint}{path}")).send().unwrap();
            assert_eq!(invalid_method.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(invalid_method.headers()[header::ALLOW], "GET,HEAD");
            assert!(!invalid_method.headers().contains_key(header::CACHE_CONTROL));
            assert!(invalid_method.bytes().unwrap().is_empty());
        }

        // Reject DNS-rebinding Host headers and cross-origin browser requests.
        let rebound = client
            .get(format!("{endpoint}/report"))
            .header(header::HOST, format!("attacker.example:{}", address.port()))
            .send()
            .unwrap();
        assert_eq!(rebound.status(), StatusCode::FORBIDDEN);

        let cross_origin = client
            .get(format!("{endpoint}/report"))
            .header(header::ORIGIN, "https://attacker.example")
            .send()
            .unwrap();
        assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);

        let cross_site = client
            .get(format!("{endpoint}/report"))
            .header("sec-fetch-site", "cross-site")
            .send()
            .unwrap();
        assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

        let localhost_ok = client
            .get(format!("{endpoint}/report"))
            .header(header::HOST, format!("localhost:{}", address.port()))
            .header("sec-fetch-site", "same-origin")
            .send()
            .unwrap();
        assert_eq!(localhost_ok.status(), StatusCode::OK);
        assert_eq!(localhost_ok.headers()["cross-origin-resource-policy"], "same-origin");
        assert_eq!(localhost_ok.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert!(
            localhost_ok.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );

        // Reject oversized request headers with 431 and duplicate Host with 403.
        let mut oversized = TcpStream::connect(address).unwrap();
        let big_val = "a".repeat(20_000);
        let raw_big = format!("GET / HTTP/1.1\r\nHost: {address}\r\nX-Pad: {big_val}\r\n\r\n");
        let _ = oversized.write_all(raw_big.as_bytes());
        let mut resp = String::new();
        oversized.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "unexpected 431 response: {resp}"
        );

        let mut dup_host = TcpStream::connect(address).unwrap();
        let raw_dup = format!("GET /report HTTP/1.1\r\nHost: {address}\r\nHost: {address}\r\n\r\n");
        dup_host.write_all(raw_dup.as_bytes()).unwrap();
        let mut dup_resp = String::new();
        dup_host.read_to_string(&mut dup_resp).unwrap();
        assert!(
            dup_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "unexpected duplicate-host response: {dup_resp}"
        );
    }

    #[test]
    fn ensure_port_available_uses_passed_flag_name_in_error() {
        let listener = match std::net::TcpListener::bind(("127.0.0.1", 0)) {
            Ok(listener) => listener,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("failed to bind local test port: {err}"),
        };
        let port = listener.local_addr().unwrap().port();

        let err = ensure_port_available(port, "127.0.0.1", "--view-report-port").unwrap_err();
        assert!(err.to_string().contains("--view-report-port <PORT>"));
    }

    #[test]
    fn report_extension_accepts_json_jsonl_ndjson_and_sarif() {
        assert!(is_report_extension(std::path::Path::new("report.json")));
        assert!(is_report_extension(std::path::Path::new("report.jsonl")));
        assert!(is_report_extension(std::path::Path::new("report.NDJSON")));
        assert!(is_report_extension(std::path::Path::new("report.sarif")));
        assert!(is_report_extension(std::path::Path::new("report.SARIF")));
        assert!(!is_report_extension(std::path::Path::new("report.txt")));
    }

    #[test]
    fn viewer_url_brackets_ipv6_addresses() {
        let v4: std::net::SocketAddr = "127.0.0.1:7890".parse().unwrap();
        let v6: std::net::SocketAddr = "[::1]:7890".parse().unwrap();
        let any_v4: std::net::SocketAddr = "0.0.0.0:7890".parse().unwrap();
        let any_v6: std::net::SocketAddr = "[::]:7890".parse().unwrap();
        assert_eq!(viewer_url(v4), "http://127.0.0.1:7890");
        assert_eq!(viewer_url(v6), "http://[::1]:7890");
        assert_eq!(viewer_url(any_v4), "http://127.0.0.1:7890");
        assert_eq!(viewer_url(any_v6), "http://[::1]:7890");
    }

    #[test]
    fn expand_tilde_handles_bare_tilde_and_separators() {
        let expected_home = std::path::PathBuf::from("/tmp/kingfisher-home");
        temp_env::with_vars(
            [("HOME", Some("/tmp/kingfisher-home")), ("USERPROFILE", None::<&str>)],
            || {
                assert_eq!(expand_tilde(std::path::Path::new("~")).unwrap(), expected_home);
                assert_eq!(
                    expand_tilde(std::path::Path::new("~/reports/out.json")).unwrap(),
                    expected_home.join("reports/out.json")
                );
                assert_eq!(
                    expand_tilde(std::path::Path::new("~\\reports")).unwrap(),
                    expected_home.join("reports")
                );
                assert_eq!(
                    expand_tilde(std::path::Path::new("~other/reports")).unwrap(),
                    std::path::PathBuf::from("~other/reports")
                );
            },
        );
        temp_env::with_vars(
            [("HOME", None::<&str>), ("USERPROFILE", Some("/tmp/win-home"))],
            || {
                assert_eq!(
                    expand_tilde(std::path::Path::new("~")).unwrap(),
                    std::path::PathBuf::from("/tmp/win-home")
                );
            },
        );
    }
}

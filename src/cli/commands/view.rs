use std::{
    collections::HashMap,
    convert::Infallible,
    io::{ErrorKind, Read},
    net::SocketAddr,
    net::TcpListener as StdTcpListener,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tracing::{error, info, trace, warn};

pub const DEFAULT_PORT: u16 = 7890;

// Embedded viewer assets (gzip-compressed at build time, decompressed lazily).
const VIEWER_BUNDLE_MAGIC: &[u8] = b"KFVIEW\x01";
static COMPRESSED_VIEWER_ASSETS: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/viewer-assets.gz"));
static VIEWER_ASSETS: OnceLock<HashMap<String, Bytes>> = OnceLock::new();

/// Lazily decompress the embedded viewer asset bundle into a path → contents map.
fn viewer_assets() -> &'static HashMap<String, Bytes> {
    VIEWER_ASSETS.get_or_init(|| {
        decompress_viewer_bundle(COMPRESSED_VIEWER_ASSETS).unwrap_or_else(|err| {
            warn!(%err, "failed to decompress embedded viewer asset bundle");
            HashMap::new()
        })
    })
}

fn decompress_viewer_bundle(data: &[u8]) -> Result<HashMap<String, Bytes>> {
    let mut decoded = Vec::new();
    GzDecoder::new(data)
        .read_to_end(&mut decoded)
        .context("failed to decompress embedded viewer asset bundle")?;

    // The assets live for the rest of the process. Share a single allocation
    // without retaining the spare capacity from read_to_end.
    let decoded = Bytes::from(decoded.into_boxed_slice());
    let mut cursor = BundleCursor::new(&decoded);
    if cursor.take(VIEWER_BUNDLE_MAGIC.len())? != VIEWER_BUNDLE_MAGIC {
        anyhow::bail!("embedded viewer asset bundle has an invalid header");
    }

    let mut assets = HashMap::new();
    loop {
        let name_len = usize::try_from(cursor.u32()?)
            .map_err(|_| anyhow!("embedded viewer asset path length exceeds platform limits"))?;
        if name_len == 0 {
            break;
        }
        let contents_len = usize::try_from(cursor.u64()?).map_err(|_| {
            anyhow!("embedded viewer asset contents length exceeds platform limits")
        })?;
        let name = std::str::from_utf8(cursor.take(name_len)?)
            .context("embedded viewer asset bundle contains a non-UTF-8 path")?;
        assets.insert(name.to_owned(), decoded.slice_ref(cursor.take(contents_len)?));
    }
    if !cursor.remaining.is_empty() {
        anyhow::bail!("embedded viewer asset bundle has trailing data");
    }
    Ok(assets)
}

struct BundleCursor<'a> {
    remaining: &'a [u8],
}

impl<'a> BundleCursor<'a> {
    fn new(contents: &'a [u8]) -> Self {
        Self { remaining: contents }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        if self.remaining.len() < length {
            anyhow::bail!("embedded viewer asset bundle is truncated");
        }
        let (result, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(result)
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("slice length is checked");
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("slice length is checked");
        Ok(u64::from_le_bytes(bytes))
    }
}

/// Default bind address for the report viewer (localhost only for security).
pub const DEFAULT_ADDRESS: &str = "127.0.0.1";

/// View a Kingfisher blast-radius report locally.
#[derive(clap::Args, Debug)]
pub struct ViewArgs {
    /// Paths to JSON/JSONL/SARIF reports or directories containing them.
    /// The viewer merges scan findings by source tool and fingerprint.
    /// Diff reports keep distinct comparison IDs separate.
    /// Directories are scanned (non-recursively) for .json/.jsonl/.sarif files.
    #[arg(value_name = "REPORT", value_hint = clap::ValueHint::AnyPath)]
    pub reports: Vec<PathBuf>,

    /// Local port for the embedded viewer (default 7890)
    #[arg(long, default_value_t = DEFAULT_PORT)]
    pub port: u16,

    /// Bind address for the report viewer (default 127.0.0.1). Use 0.0.0.0 to allow access from Docker or other hosts.
    #[arg(long, default_value = DEFAULT_ADDRESS, value_name = "ADDRESS")]
    pub address: String,

    #[arg(skip)]
    pub open_browser: bool,

    #[arg(skip)]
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
    let addr: std::net::IpAddr =
        address.parse().context("Invalid bind address for report viewer")?;
    StdTcpListener::bind((addr, port)).map_err(|err| match err.kind() {
        std::io::ErrorKind::AddrInUse => addr_in_use_error(port, flag_name),
        _ => err.into(),
    })?;
    Ok(())
}

/// Resolve report paths: expand directories (non-recursively) into their
/// `.json` / `.jsonl` / `.sarif` children, expand tildes, and filter to valid extensions.
/// Non-matching files inside directories are silently skipped.
async fn resolve_report_paths(raw: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();

    for raw_path in raw {
        let expanded = expand_tilde(raw_path)?;
        let meta = tokio::fs::metadata(&expanded)
            .await
            .with_context(|| format!("Cannot access path: {}", expanded.display()))?;

        if meta.is_dir() {
            let mut read_dir = tokio::fs::read_dir(&expanded)
                .await
                .with_context(|| format!("Cannot read directory: {}", expanded.display()))?;
            while let Some(entry) = read_dir.next_entry().await? {
                let child = entry.path();
                if child.is_file() && is_report_extension(&child) {
                    paths.push(child);
                }
            }
        } else if meta.is_file() {
            if !is_report_extension(&expanded) {
                warn!(path = %expanded.display(), "Skipping file with unsupported extension");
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
            lower == "json" || lower == "jsonl" || lower == "sarif"
        })
        .unwrap_or(false)
}

/// Load multiple report files and emit genuine JSONL so the viewer's
/// multi-document parser can split on newline boundaries. Imported or older
/// reports may contain pretty-printed JSON, which cannot be concatenated as
/// JSONL directly. Parse each file as one JSON value and compact it; otherwise
/// treat it as JSONL and compact each non-blank line.
// nosemgrep: tokio::fs::read below operates on CLI-supplied paths (the
// user explicitly ran `kingfisher view <path>`); path-traversal rules
// designed for HTTP handlers don't apply to a CLI.
async fn load_and_combine_reports(paths: &[PathBuf]) -> Result<Vec<u8>> {
    let mut combined = Vec::new();
    let mut loaded = 0usize;

    for path in paths {
        // nosemgrep: CLI-supplied path — see function-level comment above.
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(err) => {
                warn!(path = %path.display(), %err, "Failed to read report file, skipping");
                continue;
            }
        };

        let mut push_compact = |value: &serde_json::Value| -> Result<()> {
            if !combined.is_empty() && !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            serde_json::to_writer(&mut combined, value)?;
            combined.push(b'\n');
            Ok(())
        };

        match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(value) => {
                if let Err(err) = push_compact(&value) {
                    warn!(path = %path.display(), %err, "Failed to re-serialize report, skipping");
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
                            warn!(path = %path.display(), %err, "Skipping malformed JSONL line");
                        }
                    }
                }
                if !any {
                    warn!(path = %path.display(), "No parseable JSON in report, skipping");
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
        info!(loaded, total = paths.len(), "Loaded report files");
    }

    Ok(combined)
}

/// Run the `kingfisher view` subcommand.
pub async fn run(args: ViewArgs) -> Result<()> {
    let open_browser = args.open_browser || !args.reports.is_empty() || args.report_bytes.is_some();
    let report = if let Some(report_bytes) = args.report_bytes {
        Some(report_bytes)
    } else if !args.reports.is_empty() {
        let paths = resolve_report_paths(&args.reports).await?;
        if paths.is_empty() {
            warn!("No JSON/JSONL/SARIF report files found in the provided paths");
            None
        } else {
            let combined = load_and_combine_reports(&paths).await?;
            if combined.is_empty() { None } else { Some(combined) }
        }
    } else {
        None
    };

    let addr: std::net::IpAddr =
        args.address.parse().context("Invalid bind address for report viewer")?;
    let listener = TcpListener::bind((addr, args.port)).await.map_err(|err| match err.kind() {
        std::io::ErrorKind::AddrInUse => addr_in_use_error(args.port, "--port"),
        _ => err.into(),
    })?;

    let address: SocketAddr =
        listener.local_addr().context("Failed to read local listener address")?;

    let url = viewer_url(address);

    info!(%address, "Starting blast-radius viewer");
    eprintln!("Serving blast-radius viewer at {} (Ctrl+C to stop)", url);

    if open_browser {
        tokio::task::spawn_blocking(move || {
            if let Err(err) = open_report_in_browser(&url) {
                warn!(%err, "Failed to open browser for blast-radius viewer");
            }
        });
    }

    serve(listener, report.map(Bytes::from)).await
}

#[cfg(target_os = "macos")]
fn open_report_in_browser(url: &str) -> Result<()> {
    use std::process::Command;

    // Resolve any path ambiguity outside the caller's working tree.
    let output = Command::new("/usr/bin/open").current_dir("/").arg(url).output()?;
    if output.status.success() {
        return Ok(());
    }
    let fallback = Command::new("/usr/bin/open")
        .current_dir("/")
        .args(["-b", "com.apple.Safari", url])
        .output()?;
    anyhow::ensure!(
        fallback.status.success(),
        "{}",
        String::from_utf8_lossy(&fallback.stderr).trim()
    );
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn open_report_in_browser(url: &str) -> Result<()> {
    Ok(webbrowser::open(url)?)
}

async fn serve(listener: TcpListener, report: Option<Bytes>) -> ! {
    let bound = listener.local_addr().expect("listener must have a local address");
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(err) => {
                if !matches!(
                    err.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                ) {
                    error!("Report viewer accept error: {err}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                continue;
            }
        };

        let report = report.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let response = serve_request(
                    bound,
                    request.method(),
                    request.uri().path(),
                    request.headers(),
                    report.as_ref(),
                );
                std::future::ready(Ok::<_, Infallible>(response))
            });
            // Browsers use HTTP/1.1 for this plain-text loopback viewer.
            let connection = http1::Builder::new().serve_connection(TokioIo::new(stream), service);
            if let Err(err) = connection.await {
                trace!("Failed to serve report viewer connection: {err:#}");
            }
        });
    }
}

fn host_matches_bound(authority: &str, bound: SocketAddr) -> bool {
    let authority = authority.trim();
    if authority.is_empty() || authority.contains(['/', '\\', '@', ' ', '\t']) {
        return false;
    }

    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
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
        (ipv6, port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let Ok(p) = port_str.parse::<u16>() else {
            return false;
        };
        (h, p)
    } else {
        (authority, 80)
    };

    if port != bound.port() {
        return false;
    }

    if bound.ip().is_loopback() {
        host.eq_ignore_ascii_case("localhost")
            || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
    } else if bound.ip().is_unspecified() {
        host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok()
    } else {
        host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip == bound.ip())
    }
}

fn request_is_authorized(bound: SocketAddr, headers: &HeaderMap) -> bool {
    // HTTP/1.1 requests must supply exactly one Host header matching the bound viewer address.
    // This blocks DNS-rebinding pages whose browser-enforced Host is an attacker domain.
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host_header) = hosts.next() else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    let Ok(host_str) = host_header.to_str() else {
        return false;
    };
    if !host_matches_bound(host_str, bound) {
        return false;
    }

    // If the browser sends an Origin header, require it to be the same plain HTTP viewer origin.
    if let Some(origin) = headers.get(header::ORIGIN) {
        let Ok(origin_str) = origin.to_str() else {
            return false;
        };
        let Some(origin_authority) = origin_str.strip_prefix("http://") else {
            return false;
        };
        if !host_matches_bound(origin_authority, bound) {
            return false;
        }
    }

    // Block cross-origin browser fetch/subresource requests via Fetch Metadata.
    if let Some(fetch_site) = headers.get("sec-fetch-site") {
        let Ok(site) = fetch_site.to_str() else {
            return false;
        };
        if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
            return false;
        }
    }

    true
}

fn serve_request(
    bound: SocketAddr,
    method: &Method,
    path: &str,
    request_headers: &HeaderMap,
    report: Option<&Bytes>,
) -> Response<Full<Bytes>> {
    if !request_is_authorized(bound, request_headers) {
        let body = Bytes::from_static(b"Forbidden");
        let length = HeaderValue::from(body.len());
        let mut response =
            Response::new(Full::new(if method == Method::HEAD { Bytes::new() } else { body }));
        *response.status_mut() = StatusCode::FORBIDDEN;
        apply_security_headers(response.headers_mut());
        response.headers_mut().insert(header::CONTENT_LENGTH, length);
        return response;
    }

    if method != Method::GET && method != Method::HEAD {
        let mut response = Response::new(Full::default());
        *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        response.headers_mut().insert(header::ALLOW, HeaderValue::from_static("GET,HEAD"));
        response.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        return response;
    }

    let (status, body, content_type) = match path {
        "/favicon.ico" => (StatusCode::NO_CONTENT, Bytes::new(), None),
        _ => {
            let resource = if path == "/report" {
                report.map(|bytes| (bytes, content_type_for("report.json")))
            } else {
                viewer_asset(path)
            };
            match resource {
                Some((bytes, content_type)) => (StatusCode::OK, bytes.clone(), Some(content_type)),
                None => (StatusCode::NOT_FOUND, Bytes::from_static(b"Not found"), None),
            }
        }
    };

    // HEAD describes the same representation as GET, including its content length.
    let length =
        if body.is_empty() { HeaderValue::from_static("0") } else { HeaderValue::from(body.len()) };
    let mut response =
        Response::new(Full::new(if method == Method::HEAD { Bytes::new() } else { body }));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if let Some(content_type) = content_type {
        headers.insert(header::CONTENT_TYPE, content_type);
    }
    apply_security_headers(headers);
    headers.insert(header::CONTENT_LENGTH, length);
    response
}

fn viewer_asset(path: &str) -> Option<(&'static Bytes, HeaderValue)> {
    let path = path.trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    if !is_safe_path(path) {
        return None;
    }
    Some((viewer_assets().get(path)?, content_type_for(path)))
}

fn content_type_for(path: &str) -> HeaderValue {
    if let Some(ext) = path.rsplit('.').next() {
        let mime = match ext {
            "html" => "text/html; charset=utf-8",
            "js" => "application/javascript; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "json" | "jsonl" => "application/json; charset=utf-8",
            "png" => "image/png",
            _ => "application/octet-stream",
        };
        return HeaderValue::from_static(mime);
    }

    HeaderValue::from_static("application/octet-stream")
}

fn is_safe_path(path: &str) -> bool {
    let candidate = std::path::Path::new(path);
    candidate.components().all(|comp| matches!(comp, std::path::Component::Normal(_)))
}

fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'",
        ),
    );
}

fn viewer_url(address: SocketAddr) -> String {
    format!("http://{address}")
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
    use std::io::Write;

    use bytes::Bytes;
    use flate2::{Compression, write::GzEncoder};
    use http::{Method, StatusCode, Version, header};
    use tokio::net::TcpListener;

    use super::{
        VIEWER_BUNDLE_MAGIC, decompress_viewer_bundle, ensure_port_available, expand_tilde,
        is_report_extension, serve, viewer_assets, viewer_url,
    };

    #[test]
    fn viewer_bundle_contains_only_public_assets() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs").join("viewer");
        let expected =
            ["index.html", "investigation-demo.json", "kingfisher_logo.png", "sample-report.json"];
        let assets = viewer_assets();
        assert_eq!(assets.len(), expected.len());
        for name in expected {
            let contents = std::fs::read(root.join(name)).unwrap();
            assert!(assets[name].as_ref() == contents, "embedded asset differs from {name}");
        }
    }

    #[tokio::test]
    async fn viewer_http_routes_preserve_response_contract() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let report = Bytes::from_static(b"{\"findings\":[]}\n");
        let server = tokio::spawn(serve(listener, Some(report.clone())));
        let client = reqwest::Client::builder().no_proxy().http1_only().build().unwrap();
        let endpoint = format!("http://{address}");

        let get = client.get(format!("{endpoint}//index.html?query=1")).send().await.unwrap();
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(get.version(), Version::HTTP_11);
        let headers = get.headers().clone();
        assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::PRAGMA], "no-cache");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(
            headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("object-src 'none'")
        );
        let index = get.bytes().await.unwrap();
        assert!(index.starts_with(b"<!doctype html>"));

        let head = client.head(format!("{endpoint}/")).send().await.unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers()[header::CONTENT_LENGTH], index.len().to_string());
        assert_eq!(head.headers()[header::CONTENT_TYPE], headers[header::CONTENT_TYPE]);
        assert!(head.bytes().await.unwrap().is_empty());

        let get_report = client.get(format!("{endpoint}/report")).send().await.unwrap();
        assert_eq!(get_report.status(), StatusCode::OK);
        assert_eq!(get_report.headers()[header::CONTENT_TYPE], "application/json; charset=utf-8");
        assert_eq!(get_report.bytes().await.unwrap(), report);

        for path in ["//report", "/%69ndex.html", "/AGENTS.md", "/app.js"] {
            let missing = client.get(format!("{endpoint}{path}")).send().await.unwrap();
            assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{path}");
            assert_eq!(missing.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(missing.bytes().await.unwrap(), "Not found");
        }

        let favicon = client.head(format!("{endpoint}/favicon.ico")).send().await.unwrap();
        assert_eq!(favicon.status(), StatusCode::NO_CONTENT);
        assert_eq!(favicon.headers()[header::CONTENT_LENGTH], "0");
        assert!(favicon.bytes().await.unwrap().is_empty());

        for path in ["/", "/missing"] {
            let invalid_method =
                client.request(Method::POST, format!("{endpoint}{path}")).send().await.unwrap();
            assert_eq!(invalid_method.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(invalid_method.headers()[header::ALLOW], "GET,HEAD");
            assert!(!invalid_method.headers().contains_key(header::CACHE_CONTROL));
            assert!(invalid_method.bytes().await.unwrap().is_empty());
        }

        // Reject DNS-rebinding Host headers and cross-origin browser requests.
        let rebound = client
            .get(format!("{endpoint}/report"))
            .header(header::HOST, format!("attacker.example:{}", address.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(rebound.status(), StatusCode::FORBIDDEN);

        let cross_origin = client
            .get(format!("{endpoint}/report"))
            .header(header::ORIGIN, "https://attacker.example")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);

        let cross_site = client
            .get(format!("{endpoint}/report"))
            .header("sec-fetch-site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

        let localhost_ok = client
            .get(format!("{endpoint}/report"))
            .header(header::HOST, format!("localhost:{}", address.port()))
            .header("sec-fetch-site", "same-origin")
            .send()
            .await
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
        server.abort();
    }

    #[test]
    fn decompress_viewer_bundle_rejects_trailing_data() {
        let mut bundle = VIEWER_BUNDLE_MAGIC.to_vec();
        bundle.extend_from_slice(&0_u32.to_le_bytes());
        bundle.push(0);

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&bundle).unwrap();
        let compressed_bundle = encoder.finish().unwrap();

        let err = decompress_viewer_bundle(&compressed_bundle).unwrap_err();
        assert!(err.to_string().contains("trailing data"));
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
    fn report_extension_accepts_json_jsonl_and_sarif() {
        assert!(is_report_extension(std::path::Path::new("report.json")));
        assert!(is_report_extension(std::path::Path::new("report.jsonl")));
        assert!(is_report_extension(std::path::Path::new("report.sarif")));
        assert!(is_report_extension(std::path::Path::new("report.SARIF")));
        assert!(!is_report_extension(std::path::Path::new("report.txt")));
    }

    #[test]
    fn viewer_url_brackets_ipv6_addresses() {
        let v4: std::net::SocketAddr = "127.0.0.1:7890".parse().unwrap();
        let v6: std::net::SocketAddr = "[::1]:7890".parse().unwrap();
        assert_eq!(viewer_url(v4), "http://127.0.0.1:7890");
        assert_eq!(viewer_url(v6), "http://[::1]:7890");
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

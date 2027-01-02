use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::progress::{ProgressBar, ProgressStyle};
use anyhow::{Context, Result, anyhow, ensure};
use base64::Engine;
use http::StatusCode;
use kingfisher_core::hex;
use kingfisher_core::url::Url;
use kingfisher_scanner::__cli_internals::crypto_hash;
use kingfisher_scanner::validation::http_client::{self, DnsResolver};
use kingfisher_scanner::validation::http_validation::{SsrfSafeResolver, is_ssrf_safe_ip};
use kingfisher_scanner::validation::limits;
use log::debug;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::Value;
use walkdir::WalkDir;

use crate::decompress::{CompressedContent, decompress_tar_strict_with_limits};

const IMAGE_LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";
const IMAGE_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const IMAGE_DOCKER_LAYER_TAR_MEDIA_TYPE: &str = "application/vnd.docker.image.rootfs.diff.tar";
const IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE: &str =
    "application/vnd.docker.image.rootfs.diff.tar.gzip";

// Encode URI query/fragment/whitespace delimiters while preserving Docker image
// reference characters (`:`, `/`, `@`, `-`, `_`, `.`).
const DOCKER_IMAGE_PATH_ENCODE_SET: &AsciiSet =
    &CONTROLS.add(b' ').add(b'"').add(b'#').add(b'%').add(b'<').add(b'>').add(b'?').add(b'`');

enum RegistryAuth {
    Anonymous,
    Basic(String, String),
    Bearer(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OciReference {
    registry: String,
    repository: String,
    reference: String,
}

impl OciReference {
    fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        if raw.is_empty() || raw.chars().any(char::is_whitespace) {
            return Err(anyhow!("invalid image reference {raw}"));
        }

        let (without_ref, reference) = if let Some((left, digest)) = raw.split_once('@') {
            if left.is_empty() || digest.is_empty() || !digest.contains(':') {
                return Err(anyhow!("invalid image digest in {raw}"));
            }
            // Strip any tag preceding `@digest` (e.g. `repo:tag@sha256:...`).
            let name = match left.rfind('/') {
                Some(slash) => match left[slash + 1..].find(':') {
                    Some(colon) => &left[..slash + 1 + colon],
                    None => left,
                },
                None => left.split_once(':').map_or(left, |(n, _)| n),
            };
            (name, digest.to_string())
        } else {
            let last_slash = raw.rfind('/');
            let tag_sep = match last_slash {
                Some(slash) => raw[slash + 1..].find(':').map(|i| slash + 1 + i),
                None => raw.find(':'),
            };
            match tag_sep {
                Some(colon) => {
                    let tag = &raw[colon + 1..];
                    if tag.is_empty() {
                        return Err(anyhow!("empty image tag in {raw}"));
                    }
                    (&raw[..colon], tag.to_string())
                }
                None => (raw, "latest".to_string()),
            }
        };

        if without_ref.is_empty() {
            return Err(anyhow!("missing image repository in {raw}"));
        }

        let (registry, repository) = match without_ref.split_once('/') {
            Some((first, rest))
                if !rest.is_empty()
                    && (first.contains('.') || first.contains(':') || first == "localhost") =>
            {
                let reg = if first == "index.docker.io" { "docker.io" } else { first };
                let repo = if reg == "docker.io" && !rest.contains('/') {
                    format!("library/{rest}")
                } else {
                    rest.to_string()
                };
                (reg.to_string(), repo)
            }
            _ => {
                let repo = if without_ref.contains('/') {
                    without_ref.to_string()
                } else {
                    format!("library/{without_ref}")
                };
                ("docker.io".to_string(), repo)
            }
        };

        Ok(Self { registry, repository, reference })
    }

    fn registry(&self) -> &str {
        &self.registry
    }

    fn api_base_url(&self) -> String {
        let host = match self.registry.as_str() {
            "docker.io" | "index.docker.io" => "registry-1.docker.io",
            other => other,
        };
        let scheme = if host == "localhost"
            || host.starts_with("localhost:")
            || host == "127.0.0.1"
            || host.starts_with("127.0.0.1:")
            || host == "[::1]"
            || host.starts_with("[::1]:")
        {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{host}")
    }
}

#[derive(Debug, thiserror::Error)]
#[error("Docker socket not found: {0}")]
struct DockerSocketNotFound(String);

#[derive(Debug, Clone)]
enum DockerTransport {
    #[cfg(unix)]
    Unix(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
    Tcp(String),
}

#[derive(Debug, Clone)]
struct DockerApiClient {
    transport: DockerTransport,
    api_prefix: String,
    timeout: Duration,
}

const MAX_DOCKER_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;

struct DockerHttpResponse {
    status: StatusCode,
    body: DockerBodyReader,
}

enum DockerBodyReader {
    Fixed { reader: BufReader<Box<dyn Read + Send>>, remaining: u64 },
    Chunked { reader: BufReader<Box<dyn Read + Send>>, remaining_in_chunk: usize, eof: bool },
    UntilEof(BufReader<Box<dyn Read + Send>>),
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    label: &str,
) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("unexpected EOF while reading {label}"),
            ));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if bytes.len().saturating_add(take) > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{label} exceeded maximum allowed size of {max_bytes} bytes"),
                ));
            }
            bytes.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        let len = buf.len();
        if bytes.len().saturating_add(len) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{label} exceeded maximum allowed size of {max_bytes} bytes"),
            ));
        }
        bytes.extend_from_slice(buf);
        reader.consume(len);
    }
    String::from_utf8(bytes)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

impl Read for DockerBodyReader {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Fixed { reader, remaining } => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let to_read = (*remaining).min(dst.len() as u64) as usize;
                let n = reader.read(&mut dst[..to_read])?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "Docker Engine response truncated before Content-Length",
                    ));
                }
                *remaining -= n as u64;
                Ok(n)
            }
            Self::UntilEof(reader) => reader.read(dst),
            Self::Chunked { reader, remaining_in_chunk, eof } => {
                if *eof {
                    return Ok(0);
                }
                if *remaining_in_chunk == 0 {
                    let line = read_bounded_line(reader, MAX_CHUNK_LINE_BYTES, "chunk size line")?;
                    let size_str = line.trim_end_matches(['\r', '\n']);
                    let size_hex = size_str.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid HTTP chunk size '{size_hex}'"),
                        )
                    })?;
                    if size == 0 {
                        // Drain optional trailer headers until the terminating empty line.
                        let mut trailer_bytes = 0usize;
                        loop {
                            let trailer = read_bounded_line(
                                reader,
                                MAX_DOCKER_HEADER_BYTES.saturating_sub(trailer_bytes).max(1),
                                "HTTP chunk trailer",
                            )?;
                            trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                            if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                                break;
                            }
                        }
                        *eof = true;
                        return Ok(0);
                    }
                    *remaining_in_chunk = size;
                }
                let to_read = (*remaining_in_chunk).min(dst.len());
                let n = reader.read(&mut dst[..to_read])?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "Docker Engine chunked response truncated mid-chunk",
                    ));
                }
                *remaining_in_chunk -= n;
                if *remaining_in_chunk == 0 {
                    let ending = read_bounded_line(reader, 2, "chunk CRLF")?;
                    if ending != "\r\n" && ending != "\n" {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "malformed HTTP chunk terminator",
                        ));
                    }
                }
                Ok(n)
            }
        }
    }
}

fn send_docker_http1_get_blocking(
    transport: &DockerTransport,
    path: &str,
    timeout: Duration,
    clear_timeout_for_body: bool,
) -> Result<DockerHttpResponse> {
    ensure!(
        !path.contains('\r') && !path.contains('\n'),
        "invalid Docker Engine HTTP request path"
    );
    let request = format!("GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n");

    type DockerStreamReader = (BufReader<Box<dyn Read + Send>>, Option<Box<dyn FnOnce()>>);
    let (mut reader, clear_read_timeout): DockerStreamReader = match transport {
        #[cfg(unix)]
        DockerTransport::Unix(sock_path) => {
            let mut stream = UnixStream::connect(sock_path).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    anyhow!(DockerSocketNotFound(sock_path.display().to_string()))
                } else {
                    anyhow!(err)
                        .context(format!("connecting to Docker socket {}", sock_path.display()))
                }
            })?;
            stream.set_read_timeout(Some(timeout)).ok();
            stream.set_write_timeout(Some(timeout)).ok();
            stream
                .write_all(request.as_bytes())
                .and_then(|()| stream.flush())
                .context("sending Docker Engine HTTP request")?;
            let clearer = if clear_timeout_for_body {
                stream.try_clone().ok().map(|cloned| {
                    Box::new(move || {
                        let _ = cloned.set_read_timeout(None);
                    }) as Box<dyn FnOnce()>
                })
            } else {
                None
            };
            (BufReader::new(Box::new(stream)), clearer)
        }
        #[cfg(windows)]
        DockerTransport::NamedPipe(pipe) => {
            let deadline = Instant::now() + timeout;
            let mut stream = loop {
                match std::fs::OpenOptions::new().read(true).write(true).open(pipe) {
                    Ok(file) => break file,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(anyhow!(DockerSocketNotFound(pipe.clone())));
                    }
                    // ERROR_PIPE_BUSY (231): retry briefly until timeout.
                    Err(err) if err.raw_os_error() == Some(231) && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(err) => {
                        return Err(
                            anyhow!(err).context(format!("connecting to Docker named pipe {pipe}"))
                        );
                    }
                }
            };
            stream
                .write_all(request.as_bytes())
                .and_then(|()| stream.flush())
                .context("sending Docker Engine HTTP request")?;
            (BufReader::new(Box::new(stream)), None)
        }
        DockerTransport::Tcp(addr) => {
            let addrs: Vec<SocketAddr> = addr
                .to_socket_addrs()
                .with_context(|| format!("resolving Docker host {addr}"))?
                .collect();
            ensure!(!addrs.is_empty(), "Docker host {addr} resolved to no addresses");
            let deadline = Instant::now() + timeout;
            let mut last_err = None;
            let mut connected = None;
            for sock_addr in addrs {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(anyhow!("Docker Engine request timed out"));
                }
                match TcpStream::connect_timeout(&sock_addr, remaining) {
                    Ok(stream) => {
                        connected = Some(stream);
                        break;
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            let mut stream = match connected {
                Some(stream) => stream,
                None => {
                    return Err(anyhow!(
                        last_err.unwrap_or_else(|| std::io::Error::other("connection failed"))
                    ))
                    .with_context(|| format!("connecting to Docker host {addr}"));
                }
            };
            stream.set_read_timeout(Some(timeout)).ok();
            stream.set_write_timeout(Some(timeout)).ok();
            stream
                .write_all(request.as_bytes())
                .and_then(|()| stream.flush())
                .context("sending Docker Engine HTTP request")?;
            let clearer = if clear_timeout_for_body {
                stream.try_clone().ok().map(|cloned| {
                    Box::new(move || {
                        let _ = cloned.set_read_timeout(None);
                    }) as Box<dyn FnOnce()>
                })
            } else {
                None
            };
            (BufReader::new(Box::new(stream)), clearer)
        }
    };

    let status_line = read_bounded_line(&mut reader, MAX_DOCKER_HEADER_BYTES, "HTTP status line")
        .context("reading Docker Engine HTTP status line")?;
    let mut header_bytes = status_line.len();
    let status_parts: Vec<&str> =
        status_line.trim_end_matches(['\r', '\n']).splitn(3, ' ').collect();
    ensure!(
        status_parts.len() >= 2 && status_parts[0].starts_with("HTTP/1."),
        "invalid Docker Engine HTTP status line"
    );
    let status_code: u16 =
        status_parts[1].parse().context("invalid Docker Engine HTTP status code")?;
    let status = StatusCode::from_u16(status_code).context("invalid Docker Engine HTTP status")?;

    let mut chunked = false;
    let mut content_length: Option<u64> = None;
    loop {
        let remaining_header_budget = MAX_DOCKER_HEADER_BYTES.saturating_sub(header_bytes);
        ensure!(remaining_header_budget > 0, "Docker Engine HTTP headers exceeded maximum size");
        let line = read_bounded_line(&mut reader, remaining_header_budget, "HTTP header")
            .context("reading Docker Engine HTTP headers")?;
        header_bytes = header_bytes.saturating_add(line.len());
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                if value.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("chunked")) {
                    chunked = true;
                }
            } else if name.eq_ignore_ascii_case("content-length") {
                let parsed: u64 =
                    value.parse().context("invalid Docker Engine Content-Length header")?;
                if let Some(prev) = content_length {
                    ensure!(prev == parsed, "conflicting Docker Engine Content-Length headers");
                }
                content_length = Some(parsed);
            }
        }
    }

    if let Some(clearer) = clear_read_timeout {
        clearer();
    }

    let body = if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        DockerBodyReader::Fixed { reader, remaining: 0 }
    } else if chunked {
        DockerBodyReader::Chunked { reader, remaining_in_chunk: 0, eof: false }
    } else if let Some(len) = content_length {
        DockerBodyReader::Fixed { reader, remaining: len }
    } else {
        DockerBodyReader::UntilEof(reader)
    };

    Ok(DockerHttpResponse { status, body })
}

impl DockerApiClient {
    fn connect_with_socket_defaults() -> Result<Self> {
        #[cfg(unix)]
        let transport = DockerTransport::Unix(PathBuf::from("/var/run/docker.sock"));
        #[cfg(windows)]
        let transport = DockerTransport::NamedPipe(r"\\.\pipe\docker_engine".to_string());
        Ok(Self { transport, api_prefix: String::new(), timeout: Duration::from_secs(10) })
    }

    fn connect_with_host(host: &str) -> Result<Self> {
        let host = host.trim();
        let transport = if let Some(path) = host.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                DockerTransport::Unix(PathBuf::from(path))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                return Err(anyhow!("unix:// Docker hosts are unsupported on this platform"));
            }
        } else if let Some(pipe) = host.strip_prefix("npipe://") {
            #[cfg(windows)]
            {
                DockerTransport::NamedPipe(pipe.replace('/', "\\"))
            }
            #[cfg(not(windows))]
            {
                let _ = pipe;
                return Err(anyhow!("npipe:// Docker hosts are unsupported on this platform"));
            }
        } else if let Some(addr) =
            host.strip_prefix("http://").or_else(|| host.strip_prefix("tcp://"))
        {
            DockerTransport::Tcp(addr.trim_end_matches('/').to_string())
        } else {
            return Err(anyhow!("Docker host {host} requires CLI connection handling"));
        };
        Ok(Self { transport, api_prefix: String::new(), timeout: Duration::from_secs(10) })
    }

    fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn send_get(&self, path: &str, clear_timeout_for_body: bool) -> Result<DockerHttpResponse> {
        let transport = self.transport.clone();
        let path = path.to_owned();
        let timeout = self.timeout;
        limits::timeout_sync(timeout, move || {
            send_docker_http1_get_blocking(&transport, &path, timeout, clear_timeout_for_body)
        })
        .map_err(|_| anyhow!("Docker Engine request timed out"))?
    }

    fn negotiate_version(mut self) -> Result<Self> {
        let resp = self.send_get("/version", false)?;
        let status = resp.status;
        let body = read_bounded_docker_body(
            resp.body,
            MAX_DOCKER_VERSION_BYTES,
            self.timeout,
            "Docker Engine /version body",
        )?;
        if !status.is_success() {
            return Err(anyhow!("Docker Engine /version returned HTTP {status}"));
        }
        if let Ok(json) = serde_json::from_slice::<Value>(&body)
            && let Some(ver) =
                json.get("ApiVersion").and_then(Value::as_str).filter(|s| !s.is_empty())
        {
            self.api_prefix = format!("/v{ver}");
        }
        Ok(self)
    }

    fn inspect_image(&self, image: &str) -> Result<StatusCode> {
        let encoded = utf8_percent_encode(image, DOCKER_IMAGE_PATH_ENCODE_SET);
        let path = format!("{}/images/{encoded}/json", self.api_prefix);
        let resp = self.send_get(&path, false)?;
        Ok(resp.status)
    }

    fn export_image_to_file(
        &self,
        image: &str,
        tar_path: &Path,
        max_bytes: Option<u64>,
    ) -> Result<()> {
        let encoded = utf8_percent_encode(image, DOCKER_IMAGE_PATH_ENCODE_SET);
        let path = format!("{}/images/{encoded}/get", self.api_prefix);
        let resp = self.send_get(&path, true)?;
        let status = resp.status;
        if !status.is_success() {
            return Err(anyhow!("Docker Engine image export returned HTTP {status}"));
        }
        // The request deadline covers response headers. Large, actively streaming
        // exports may take longer and must still honor the byte limit.
        write_docker_api_export(resp.body, tar_path, max_bytes)
    }
}

fn parse_www_authenticate_bearer(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        .or_else(|| {
            if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
                Some(&trimmed[7..])
            } else {
                None
            }
        })?;

    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        let key = rest[key_start..i].trim();
        i += 1;
        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut buf = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                buf.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            buf
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim().to_string()
        };
        if key.eq_ignore_ascii_case("realm") {
            realm = Some(value);
        } else if key.eq_ignore_ascii_case("service") {
            service = Some(value);
        } else if key.eq_ignore_ascii_case("scope") {
            scope = Some(value);
        }
    }
    realm.map(|r| (r, service, scope))
}

const MAX_OCI_TOKEN_BYTES: u64 = 1024 * 1024;
const MAX_OCI_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OCI_LAYERS: usize = 256;
const MAX_OCI_MANIFEST_DEPTH: usize = 8;
const MAX_OCI_MANIFEST_COUNT: usize = 64;
const MAX_OCI_REDIRECTS: usize = 5;
const MAX_DOCKER_IMAGE_ENTRIES: usize = 250_000;
const OCI_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const OCI_READ_TIMEOUT: Duration = Duration::from_secs(120);
const OCI_PULL_DEADLINE: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy)]
struct DockerExtractionBudget {
    remaining_bytes: u64,
    remaining_entries: usize,
    resources: crate::limits::ResourceLimits,
}

impl DockerExtractionBudget {
    fn new(max_bytes: u64, max_entries: usize, resources: crate::limits::ResourceLimits) -> Self {
        Self { remaining_bytes: max_bytes, remaining_entries: max_entries, resources }
    }

    fn record(&mut self, bytes: u64, entries: usize) -> Result<()> {
        if self.resources.unlimited {
            return Ok(());
        }
        ensure!(
            bytes <= self.remaining_bytes,
            "Docker image extraction exceeded aggregate byte budget"
        );
        ensure!(
            entries <= self.remaining_entries,
            "Docker image extraction exceeded aggregate entry budget"
        );
        self.remaining_bytes -= bytes;
        self.remaining_entries -= entries;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct OciDnsResolver {
    allow_internal_ips: bool,
    allowed_loopback_host: Option<String>,
}

impl DnsResolver for OciDnsResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> std::result::Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
        if self.allow_internal_ips {
            return SsrfSafeResolver::new(true).resolve(host, port);
        }
        if self
            .allowed_loopback_host
            .as_deref()
            .is_some_and(|allowed| allowed.eq_ignore_ascii_case(host))
        {
            let addrs: Vec<SocketAddr> =
                (host, port).to_socket_addrs()?.filter(|addr| addr.ip().is_loopback()).collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("OCI loopback host '{host}' did not resolve to loopback"),
                )));
            }
            return Ok(addrs);
        }
        SsrfSafeResolver::new(false).resolve(host, port)
    }
}

fn url_host_is_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

const MAX_DOCKER_VERSION_BYTES: usize = 1024 * 1024;

fn read_bounded_docker_body(
    mut body: DockerBodyReader,
    max_bytes: usize,
    timeout: Duration,
    label: &str,
) -> Result<Vec<u8>> {
    let label_owned = label.to_owned();
    limits::timeout_sync(timeout, move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = body.read(&mut chunk).with_context(|| format!("reading {label_owned}"))?;
            if n == 0 {
                break;
            }
            ensure!(
                buf.len().saturating_add(n) <= max_bytes,
                "{label_owned} exceeded maximum allowed size of {max_bytes} bytes"
            );
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok(buf)
    })
    .map_err(|_| anyhow!("{label} timed out"))?
}

fn remaining_until(deadline: Instant) -> Option<Duration> {
    if limits::NetworkLimits::current().no_timeouts {
        return Some(Duration::ZERO);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() { None } else { Some(remaining) }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str().zip(b.host_str()).is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Multi-tenant registry and common public suffixes that must not be treated as a
/// shared organizational domain when deciding whether to forward credentials to
/// an OCI `WWW-Authenticate` token realm.
const UNSHARED_REALM_SUFFIXES: &[&str] = &[
    "azurecr.io",
    "amazonaws.com",
    "pkg.dev",
    "gcr.io",
    "icr.io",
    "ocir.io",
    "aliyuncs.com",
    "myhuaweicloud.com",
    "digitalocean.com",
    "heroku.com",
    "github.io",
    "gitlab.io",
    "cloudfront.net",
    "appspot.com",
    "run.app",
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.cn",
    "co.nz",
    "co.in",
    "com.sg",
    "com.hk",
    "co.za",
    "co.kr",
    "com.mx",
    "com.tw",
    "eu.org",
];

fn should_send_realm_auth(token_url: &Url, registry_origin: &Url) -> bool {
    if same_origin(token_url, registry_origin) {
        return true;
    }
    if !token_url.scheme().eq_ignore_ascii_case("https")
        || !registry_origin.scheme().eq_ignore_ascii_case("https")
    {
        return false;
    }
    let (Some(reg_host), Some(tok_host)) = (registry_origin.host_str(), token_url.host_str())
    else {
        return false;
    };
    let reg_host = reg_host.trim_end_matches('.').to_ascii_lowercase();
    let tok_host = tok_host.trim_end_matches('.').to_ascii_lowercase();
    if reg_host.parse::<IpAddr>().is_ok() || tok_host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if matches!(
        (reg_host.as_str(), tok_host.as_str()),
        ("registry-1.docker.io" | "index.docker.io" | "docker.io", "auth.docker.io")
            | ("nvcr.io", "authn.nvidia.com")
            | (
                "registry.redhat.io" | "registry.access.redhat.com" | "registry.connect.redhat.com",
                "sso.redhat.com"
            )
    ) {
        return true;
    }

    let reg_labels: Vec<&str> = reg_host.split('.').collect();
    let tok_labels: Vec<&str> = tok_host.split('.').collect();
    let common_len =
        reg_labels.iter().rev().zip(tok_labels.iter().rev()).take_while(|(a, b)| a == b).count();
    if common_len < 2 {
        return false;
    }
    let shared_suffix = reg_labels[reg_labels.len() - common_len..].join(".");
    !UNSHARED_REALM_SUFFIXES.contains(&shared_suffix.as_str())
}

fn validate_oci_url(url: &Url, registry_origin: &Url, allow_internal_ips: bool) -> Result<()> {
    let scheme = url.scheme();
    let is_loopback_registry = url_host_is_loopback(registry_origin);
    match scheme {
        "https" => {}
        "http" => {
            if !allow_internal_ips && !(is_loopback_registry && same_origin(url, registry_origin)) {
                return Err(anyhow!(
                    "OCI request refused insecure or cross-origin HTTP URL {}",
                    url.as_str()
                ));
            }
        }
        _ => {
            return Err(anyhow!("OCI request refused unsupported URL scheme '{scheme}'"));
        }
    }

    let host = url.host_str().ok_or_else(|| anyhow!("OCI URL missing host"))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if !allow_internal_ips {
        if let Ok(ip) = bare.parse::<IpAddr>() {
            let allowed_loopback =
                ip.is_loopback() && is_loopback_registry && same_origin(url, registry_origin);
            if !allowed_loopback && !is_ssrf_safe_ip(&ip) {
                return Err(anyhow!("OCI request blocked internal/private IP target '{ip}'"));
            }
        } else if bare.eq_ignore_ascii_case("localhost")
            && !(is_loopback_registry && same_origin(url, registry_origin))
        {
            return Err(anyhow!("OCI request blocked localhost target outside registry origin"));
        }
    }
    Ok(())
}

fn build_oci_http_client(base_url: &str, allow_internal_ips: bool) -> Result<http_client::Client> {
    let parsed_base = Url::parse(base_url).context("parsing OCI registry base URL")?;
    let allowed_loopback_host = if url_host_is_loopback(&parsed_base) {
        parsed_base.host_str().map(|h| h.trim_start_matches('[').trim_end_matches(']').to_owned())
    } else {
        None
    };
    let resolver = OciDnsResolver { allow_internal_ips, allowed_loopback_host };
    http_client::Client::builder()
        .redirect(http_client::redirect::Policy::none())
        .connect_timeout(OCI_CONNECT_TIMEOUT)
        .read_timeout(OCI_READ_TIMEOUT)
        .dns_resolver(Arc::new(resolver))
        .build()
        .context("building OCI registry HTTP client")
}

#[cfg(test)]
struct OciPulledLayer {
    #[allow(dead_code)]
    media_type: String,
    #[allow(dead_code)]
    digest: String,
    data: Vec<u8>,
}

enum OciStreamingHasher {
    Sha256(crypto_hash::Sha256Hasher),
    Sha384(crypto_hash::Sha384Hasher),
    Sha512(crypto_hash::Sha512Hasher),
}

fn parse_oci_digest(expected: &str) -> Result<(&str, &str)> {
    let (algorithm, hash) = expected.split_once(':').context("invalid OCI digest")?;
    let expected_len = match algorithm {
        "sha256" => 64,
        "sha384" => 96,
        "sha512" => 128,
        _ => return Err(anyhow!("unsupported OCI digest algorithm")),
    };
    ensure!(
        hash.len() == expected_len && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid OCI digest format"
    );
    Ok((algorithm, hash))
}

impl OciStreamingHasher {
    fn from_digest(expected: &str) -> Result<(Self, String)> {
        let (algorithm, hash) = parse_oci_digest(expected)?;
        let hasher = match algorithm {
            "sha256" => Self::Sha256(crypto_hash::Sha256Hasher::new()),
            "sha384" => Self::Sha384(crypto_hash::Sha384Hasher::new()),
            "sha512" => Self::Sha512(crypto_hash::Sha512Hasher::new()),
            _ => unreachable!("parse_oci_digest validates supported algorithms"),
        };
        Ok((hasher, hash.to_owned()))
    }

    fn update(&mut self, chunk: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(chunk),
            Self::Sha384(h) => h.update(chunk),
            Self::Sha512(h) => h.update(chunk),
        }
    }

    fn finalize_hex(self) -> String {
        match self {
            Self::Sha256(h) => hex::encode(h.finalize()),
            Self::Sha384(h) => hex::encode(h.finalize()),
            Self::Sha512(h) => hex::encode(h.finalize()),
        }
    }
}

fn verify_oci_digest(data: &[u8], expected: &str) -> Result<()> {
    let (mut hasher, expected_hash) = OciStreamingHasher::from_digest(expected)?;
    hasher.update(data);
    ensure!(hasher.finalize_hex() == expected_hash, "OCI digest mismatch");
    Ok(())
}

fn read_bounded_oci_bytes(
    mut resp: http_client::Response,
    max_bytes: u64,
    deadline: Instant,
    label: &str,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        ensure!(len <= max_bytes, "{label} exceeds maximum allowed size of {max_bytes} bytes");
    }
    let mut buf = Vec::new();
    let mut total = 0u64;
    loop {
        let _ = remaining_until(deadline).with_context(|| format!("{label} timed out"))?;
        let Some(chunk) = resp.chunk()? else { break };
        total = total.saturating_add(chunk.len() as u64);
        ensure!(total <= max_bytes, "{label} exceeds maximum allowed size of {max_bytes} bytes");
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn oci_content_bounded(
    resp: http_client::Response,
    expected: Option<&str>,
    max_bytes: u64,
    deadline: Instant,
    label: &str,
) -> Result<Vec<u8>> {
    let header = resp
        .headers()
        .get("docker-content-digest")
        .map(|value| value.to_str().map(str::to_owned))
        .transpose()?;
    let bytes = read_bounded_oci_bytes(resp, max_bytes, deadline, label)?;
    if let Some(digest) = expected {
        verify_oci_digest(&bytes, digest)?;
    }
    if let Some(digest) = header.as_deref()
        && Some(digest) != expected
    {
        verify_oci_digest(&bytes, digest)?;
    }
    Ok(bytes)
}

fn stream_oci_layer_to_file(
    mut resp: http_client::Response,
    dest_path: &Path,
    expected_digest: &str,
    max_bytes: u64,
    unlimited: bool,
    deadline: Instant,
) -> Result<u64> {
    let header_digest = resp
        .headers()
        .get("docker-content-digest")
        .map(|value| value.to_str().map(str::to_owned))
        .transpose()?;
    if !unlimited && let Some(len) = resp.content_length() {
        ensure!(
            len <= max_bytes,
            "OCI layer {expected_digest} exceeds maximum allowed download budget of {max_bytes} bytes"
        );
    }
    let (mut primary_hasher, primary_expected) = OciStreamingHasher::from_digest(expected_digest)?;
    let mut secondary_hasher = match header_digest.as_deref() {
        Some(hdr) if hdr != expected_digest => Some(OciStreamingHasher::from_digest(hdr)?),
        _ => None,
    };

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(dest_path)
        .with_context(|| format!("creating OCI layer file {}", dest_path.display()))?;

    let stream_res: Result<u64> = (|| {
        let mut written = 0u64;
        loop {
            let _ = remaining_until(deadline)
                .with_context(|| format!("downloading OCI layer {expected_digest} timed out"))?;
            let Some(chunk) = resp.chunk()? else { break };
            written = written.saturating_add(chunk.len() as u64);
            if !unlimited && written > max_bytes {
                anyhow::bail!(
                    "OCI layer {expected_digest} exceeded maximum allowed download budget of {max_bytes} bytes"
                );
            }
            primary_hasher.update(&chunk);
            if let Some((ref mut h, _)) = secondary_hasher {
                h.update(&chunk);
            }
            file.write_all(&chunk)?;
        }
        file.flush()?;
        drop(file);
        ensure!(primary_hasher.finalize_hex() == primary_expected, "OCI digest mismatch");
        if let Some((h, expected_hdr)) = secondary_hasher {
            ensure!(h.finalize_hex() == expected_hdr, "OCI digest mismatch");
        }
        Ok(written)
    })();

    if stream_res.is_err() {
        let _ = std::fs::remove_file(dest_path);
    }
    stream_res
}

fn oci_send_with_redirects(
    http: &http_client::Client,
    initial_url: &Url,
    registry_origin: &Url,
    accept: Option<&str>,
    auth_header: Option<(&str, &str)>,
    allow_internal_ips: bool,
    deadline: Instant,
) -> Result<http_client::Response> {
    let mut current_url = initial_url.clone();
    for hop in 0..=MAX_OCI_REDIRECTS {
        validate_oci_url(&current_url, registry_origin, allow_internal_ips)?;
        let remaining = remaining_until(deadline)
            .with_context(|| format!("OCI request to {} timed out", current_url.as_str()))?;
        let mut req = http.get(current_url.clone());
        if !remaining.is_zero() {
            req = req.timeout(remaining);
        }
        if let Some(a) = accept {
            req = req.header(http::header::ACCEPT, a);
        }
        // Only send credentials on the original origin; never leak Authorization
        // headers across cross-origin CDN/S3 redirects.
        if same_origin(&current_url, initial_url)
            && let Some((scheme_or_kind, value)) = auth_header
        {
            match scheme_or_kind {
                "bearer" => req = req.bearer_auth(value),
                "basic" => {
                    if let Some((u, p)) = value.split_once('\0') {
                        req = req.basic_auth(u, Some(p));
                    }
                }
                _ => {}
            }
        }
        let resp = req
            .send()
            .with_context(|| format!("OCI request to {} failed", current_url.as_str()))?;
        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            if hop == MAX_OCI_REDIRECTS {
                return Err(anyhow!(
                    "OCI request exceeded maximum of {MAX_OCI_REDIRECTS} redirects"
                ));
            }
            let location = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("OCI redirect response missing Location header"))?;
            current_url = current_url
                .join(location)
                .with_context(|| format!("resolving OCI redirect location '{location}'"))?;
            continue;
        }
        return Ok(resp);
    }
    Err(anyhow!("OCI request exceeded maximum of {MAX_OCI_REDIRECTS} redirects"))
}

fn format_auth_for_send(
    bearer: Option<&str>,
    auth: &RegistryAuth,
) -> Option<(&'static str, String)> {
    if let Some(tok) = bearer {
        return Some(("bearer", tok.to_owned()));
    }
    match auth {
        RegistryAuth::Anonymous => None,
        RegistryAuth::Basic(u, p) => Some(("basic", format!("{u}\0{p}"))),
        RegistryAuth::Bearer(tok) => Some(("bearer", tok.to_owned())),
    }
}

#[allow(clippy::too_many_arguments)]
fn oci_get_with_auth(
    http: &http_client::Client,
    url: &str,
    registry_origin: &Url,
    accept: Option<&str>,
    auth: &RegistryAuth,
    cached_bearer: &mut Option<String>,
    allow_internal_ips: bool,
    deadline: Instant,
) -> Result<http_client::Response> {
    let parsed_url = Url::parse(url).context("parsing OCI request URL")?;
    let initial_auth = format_auth_for_send(cached_bearer.as_deref(), auth);
    let resp = oci_send_with_redirects(
        http,
        &parsed_url,
        registry_origin,
        accept,
        initial_auth.as_ref().map(|(k, v)| (*k, v.as_str())),
        allow_internal_ips,
        deadline,
    )?;
    if resp.status() != StatusCode::UNAUTHORIZED {
        return Ok(resp);
    }

    let Some(www_auth) =
        resp.headers().get(http::header::WWW_AUTHENTICATE).and_then(|v| v.to_str().ok())
    else {
        return Ok(resp);
    };
    let Some((realm, service, scope)) = parse_www_authenticate_bearer(www_auth) else {
        return Ok(resp);
    };

    let mut token_url = Url::parse(&realm).context("parsing OCI auth realm URL")?;
    validate_oci_url(&token_url, registry_origin, allow_internal_ips)
        .context("validating OCI auth realm URL")?;
    {
        let mut pairs = token_url.query_pairs_mut();
        if let Some(svc) = service {
            pairs.append_pair("service", &svc);
        }
        if let Some(sc) = scope {
            pairs.append_pair("scope", &sc);
        }
    }
    let send_realm_auth = should_send_realm_auth(&token_url, registry_origin);
    let token_auth = if send_realm_auth { format_auth_for_send(None, auth) } else { None };
    let tok_resp = oci_send_with_redirects(
        http,
        &token_url,
        registry_origin,
        None,
        token_auth.as_ref().map(|(k, v)| (*k, v.as_str())),
        allow_internal_ips,
        deadline,
    )
    .context("requesting OCI bearer token")?;
    if !tok_resp.status().is_success() {
        return Err(anyhow!("OCI token endpoint returned HTTP {}", tok_resp.status()));
    }
    let tok_bytes =
        read_bounded_oci_bytes(tok_resp, MAX_OCI_TOKEN_BYTES, deadline, "OCI token response")
            .context("reading OCI token response")?;
    let tok_json: Value =
        serde_json::from_slice(&tok_bytes).context("parsing OCI token response")?;
    let token = tok_json
        .get("token")
        .or_else(|| tok_json.get("access_token"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("OCI token response missing token field"))?
        .to_string();
    *cached_bearer = Some(token);
    let retry_auth = format_auth_for_send(cached_bearer.as_deref(), auth);
    oci_send_with_redirects(
        http,
        &parsed_url,
        registry_origin,
        accept,
        retry_auth.as_ref().map(|(k, v)| (*k, v.as_str())),
        allow_internal_ips,
        deadline,
    )
}

struct OciManifestLayer {
    media_type: String,
    digest: String,
}

#[allow(clippy::too_many_arguments)]
fn oci_fetch_manifest_layers(
    http: &http_client::Client,
    base_url: &str,
    registry_origin: &Url,
    reference: &OciReference,
    auth: &RegistryAuth,
    accepted: &[&str],
    cached_bearer: &mut Option<String>,
    allow_internal_ips: bool,
    deadline: Instant,
) -> Result<Vec<OciManifestLayer>> {
    const MANIFEST_ACCEPT: &str = concat!(
        "application/vnd.docker.distribution.manifest.v2+json, ",
        "application/vnd.docker.distribution.manifest.list.v2+json, ",
        "application/vnd.oci.image.manifest.v1+json, ",
        "application/vnd.oci.image.index.v1+json"
    );
    let mut manifest_ref = reference.reference.clone();
    let mut by_digest = manifest_ref.contains(':');
    let mut index_depth = 0;
    let manifest: Value = loop {
        let manifest_url =
            format!("{base_url}/v2/{}/manifests/{manifest_ref}", reference.repository);
        let resp = oci_get_with_auth(
            http,
            &manifest_url,
            registry_origin,
            Some(MANIFEST_ACCEPT),
            auth,
            cached_bearer,
            allow_internal_ips,
            deadline,
        )
        .with_context(|| format!("fetching OCI manifest {manifest_url}"))?;
        if !resp.status().is_success() {
            return Err(anyhow!("OCI manifest fetch failed with HTTP {}", resp.status()));
        }
        let doc_bytes = oci_content_bounded(
            resp,
            by_digest.then_some(manifest_ref.as_str()),
            MAX_OCI_MANIFEST_BYTES,
            deadline,
            "OCI manifest",
        )
        .context("reading OCI manifest")?;
        let doc: Value = serde_json::from_slice(&doc_bytes).context("parsing OCI manifest JSON")?;
        ensure!(doc["schemaVersion"] == 2, "unsupported OCI manifest schema version");
        if let Some(media_type) = doc.get("mediaType") {
            ensure!(
                media_type.as_str().is_some_and(|ty| MANIFEST_ACCEPT.split(", ").any(|s| s == ty)),
                "unsupported OCI manifest media type"
            );
        }
        if let Some(manifests) = doc.get("manifests").and_then(Value::as_array) {
            ensure!(index_depth < MAX_OCI_MANIFEST_DEPTH, "too many nested OCI image indexes");
            index_depth += 1;
            let selected = manifests
                .iter()
                .find(|entry| {
                    let is_attestation = entry
                        .get("annotations")
                        .and_then(|a| a.get("vnd.docker.reference.type"))
                        .and_then(Value::as_str)
                        == Some("attestation-manifest");
                    let os =
                        entry.get("platform").and_then(|p| p.get("os")).and_then(Value::as_str);
                    let arch = entry
                        .get("platform")
                        .and_then(|p| p.get("architecture"))
                        .and_then(Value::as_str);
                    !is_attestation && os == Some("linux") && arch == Some("amd64")
                })
                .and_then(|entry| entry.get("digest").and_then(Value::as_str))
                .ok_or_else(|| anyhow!("no linux/amd64 manifest found in image index"))?;
            parse_oci_digest(selected).context("invalid OCI image index child digest")?;
            manifest_ref = selected.to_string();
            by_digest = true;
            continue;
        }
        break doc;
    };

    let layers_val = manifest
        .get("layers")
        .and_then(Value::as_array)
        .filter(|layers| !layers.is_empty())
        .ok_or_else(|| anyhow!("OCI image manifest contained no layers"))?;
    ensure!(
        layers_val.len() <= MAX_OCI_LAYERS,
        "OCI image manifest exceeds maximum of {MAX_OCI_LAYERS} layers"
    );
    // A partially supported image must not be reported as a complete, clean scan.
    let mut layers = Vec::with_capacity(layers_val.len());
    for entry in layers_val {
        let ty = entry["mediaType"].as_str().context("OCI layer entry missing media type")?;
        ensure!(accepted.contains(&ty), "unsupported OCI layer media type: {ty}");
        let digest = entry
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("OCI layer entry missing digest"))?;
        parse_oci_digest(digest).context("invalid OCI layer digest")?;
        layers.push(OciManifestLayer { media_type: ty.to_string(), digest: digest.to_string() });
    }
    Ok(layers)
}

#[cfg(test)]
fn oci_pull_layers(
    http: &http_client::Client,
    base_url: &str,
    reference: &OciReference,
    auth: &RegistryAuth,
    accepted: &[&str],
) -> Result<Vec<OciPulledLayer>> {
    oci_pull_layers_with_limits(
        http,
        base_url,
        reference,
        auth,
        accepted,
        false,
        MAX_DOCKER_SINGLE_STREAM_DECOMPRESSED_BYTES,
        OCI_PULL_DEADLINE,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn oci_pull_layers_with_limits(
    http: &http_client::Client,
    base_url: &str,
    reference: &OciReference,
    auth: &RegistryAuth,
    accepted: &[&str],
    allow_internal_ips: bool,
    max_total_bytes: u64,
    pull_timeout: Duration,
) -> Result<Vec<OciPulledLayer>> {
    let registry_origin = Url::parse(base_url).context("parsing OCI registry base URL")?;
    let deadline = Instant::now() + pull_timeout;
    let mut cached_bearer = None;
    let manifest_layers = oci_fetch_manifest_layers(
        http,
        base_url,
        &registry_origin,
        reference,
        auth,
        accepted,
        &mut cached_bearer,
        allow_internal_ips,
        deadline,
    )?;
    let mut remaining = max_total_bytes;
    let mut layers = Vec::with_capacity(manifest_layers.len());
    for entry in manifest_layers {
        let blob_url = format!("{base_url}/v2/{}/blobs/{}", reference.repository, entry.digest);
        let resp = oci_get_with_auth(
            http,
            &blob_url,
            &registry_origin,
            None,
            auth,
            &mut cached_bearer,
            allow_internal_ips,
            deadline,
        )
        .with_context(|| format!("downloading OCI layer {}", entry.digest))?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "OCI layer download {} failed with HTTP {}",
                entry.digest,
                resp.status()
            ));
        }
        let data = oci_content_bounded(resp, Some(&entry.digest), remaining, deadline, "OCI layer")
            .context("reading OCI layer")?;
        remaining = remaining.saturating_sub(data.len() as u64);
        layers.push(OciPulledLayer { media_type: entry.media_type, digest: entry.digest, data });
    }
    Ok(layers)
}

/// Docker/OCI image layers are often large tar streams. Keep this high enough
/// to avoid silently dropping scan coverage for normal base OS layers while
/// still bounding hostile compressed input.
// nosemgrep: this is the defensive cap — do not flag for missing-limit rules.
const MAX_DOCKER_SINGLE_STREAM_DECOMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("image is absent from the local Docker daemon")]
struct LocalImageAbsent;

#[derive(Debug, thiserror::Error)]
#[error("local Docker image was found but could not be exported")]
struct LocalImageExportFailed;

#[derive(Debug, thiserror::Error)]
#[error("Docker API export exceeds maximum allowed size of {0} bytes")]
struct DockerApiExportLimitExceeded(u64);

fn helper_get_creds(helper: &str, registry: &str) -> Option<(String, String)> {
    fn run(bin: &str, registry: &str) -> Option<(String, String)> {
        let mut child = Command::new(bin)
            .arg("get")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        {
            let stdin = child.stdin.as_mut()?;
            let _ = stdin.write_all(format!("{registry}\n").as_bytes());
        }
        let output = child.wait_with_output().ok()?;
        if !output.status.success() {
            return None;
        }
        let v: Value = serde_json::from_slice(&output.stdout).ok()?;
        let user = v.get("Username")?.as_str()?.to_string();
        let secret = v.get("Secret")?.as_str()?.to_string();
        Some((user, secret))
    }

    let bin = format!("docker-credential-{helper}");
    if let Some(creds) = run(&bin, registry) {
        return Some(creds);
    }
    if helper == "keychain"
        && bin != "docker-credential-osxkeychain"
        && let Some(creds) = run("docker-credential-osxkeychain", registry)
    {
        return Some(creds);
    }
    None
}

/// Turn `registry.example.com/foo/bar:latest` into something like
/// `registry.example.com_foo_bar_latest_4d3c9e83`
fn image_dir_name(reference: &str) -> String {
    // Keep archive paths readable without creating nested directories on Windows.
    let mut name = reference.replace(['/', '\\', ':'], "_");

    // Distinguish references that sanitize to the same readable name.
    let hash = crypto_hash::sha256(reference.as_bytes());
    let short = &hex::encode(hash)[..8];
    name.push('_');
    name.push_str(short);
    name
}

fn archive_dir_name(path: &Path) -> String {
    image_dir_name(&path.display().to_string())
}

fn progress_bar(use_progress: bool) -> ProgressBar {
    if use_progress {
        let style =
            ProgressStyle::with_template("{spinner} {msg} {pos}/{len}").expect("progress template");
        let pb = ProgressBar::new(0).with_style(style);
        pb.enable_steady_tick(Duration::from_millis(100));
        pb
    } else {
        ProgressBar::hidden()
    }
}

fn tar_wrapped_intermediate_path(archive_path: &Path, out_dir: &Path) -> Option<PathBuf> {
    let filename = archive_path.file_name()?.to_str()?.to_ascii_lowercase();
    let is_tar_wrapped = filename.ends_with(".tgz")
        || filename.ends_with(".tar.gz")
        || filename.ends_with(".tar.gzip")
        || filename.ends_with(".tar.bz2")
        || filename.ends_with(".tar.bzip2")
        || filename.ends_with(".tar.xz");

    if !is_tar_wrapped {
        return None;
    }

    let stem = archive_path.file_stem()?;
    Some(out_dir.join(stem).with_extension("decomp.tar"))
}

fn is_safe_relative_path(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

fn push_manifest_layer(
    out_dir: &Path,
    layer_path: &str,
    layer_paths: &mut Vec<PathBuf>,
    seen: &mut HashSet<PathBuf>,
) -> Result<()> {
    let relative_path = Path::new(layer_path);
    if !is_safe_relative_path(relative_path) {
        return Err(anyhow!("unsafe Docker archive layer path {layer_path}"));
    }

    let path = out_dir.join(relative_path);
    if !path.is_file() {
        return Err(anyhow!("Docker archive layer {} was not found", path.display()));
    }

    if seen.insert(path.clone()) {
        layer_paths.push(path);
    }
    Ok(())
}

fn collect_docker_manifest_layers(
    out_dir: &Path,
    layer_paths: &mut Vec<PathBuf>,
    seen: &mut HashSet<PathBuf>,
) -> Result<()> {
    let manifest_path = out_dir.join("manifest.json");
    if !manifest_path.is_file() {
        return Ok(());
    }

    let manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path)?)
        .with_context(|| format!("parsing {}", manifest_path.display()))?;
    if let Some(images) = manifest.as_array() {
        for image in images {
            if let Some(layers) = image.get("Layers").and_then(|v| v.as_array()) {
                for layer in layers {
                    if let Some(layer_path) = layer.as_str() {
                        push_manifest_layer(out_dir, layer_path, layer_paths, seen)?;
                    }
                }
            }
        }
    }

    Ok(())
}

fn blob_path_from_digest(out_dir: &Path, digest: &str) -> Option<PathBuf> {
    let (algorithm, value) = digest.split_once(':')?;
    let relative_path = Path::new("blobs").join(algorithm).join(value);
    if is_safe_relative_path(&relative_path) { Some(out_dir.join(relative_path)) } else { None }
}

fn read_bounded_oci_json_file(path: &Path) -> Result<Value> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspecting OCI JSON file {}", path.display()))?;
    ensure!(meta.file_type().is_file(), "OCI JSON file {} is not a regular file", path.display());
    ensure!(
        meta.len() <= MAX_OCI_MANIFEST_BYTES,
        "OCI JSON file {} exceeds maximum size of {MAX_OCI_MANIFEST_BYTES} bytes",
        path.display()
    );
    let mut file = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len().min(MAX_OCI_MANIFEST_BYTES) as usize);
    (&mut file).take(MAX_OCI_MANIFEST_BYTES + 1).read_to_end(&mut buf)?;
    ensure!(
        (buf.len() as u64) <= MAX_OCI_MANIFEST_BYTES,
        "OCI JSON file {} exceeds maximum size of {MAX_OCI_MANIFEST_BYTES} bytes",
        path.display()
    );
    serde_json::from_slice(&buf).with_context(|| format!("parsing OCI manifest {}", path.display()))
}

fn collect_oci_layers_from_value(
    out_dir: &Path,
    root: &Value,
    layer_paths: &mut Vec<PathBuf>,
    seen_layers: &mut HashSet<PathBuf>,
    seen_manifests: &mut HashSet<PathBuf>,
) -> Result<()> {
    // Traverse manifests iteratively with explicit depth and count bounds so
    // deeply nested or wide OCI manifest graphs cannot overflow the call stack.
    let mut stack: Vec<(Value, usize)> = vec![(root.clone(), 0)];
    let mut visited_manifests = 0usize;

    while let Some((value, depth)) = stack.pop() {
        if let Some(layers) = value.get("layers").and_then(|v| v.as_array()) {
            for layer in layers {
                if let Some(digest) = layer.get("digest").and_then(|v| v.as_str()) {
                    let path = blob_path_from_digest(out_dir, digest)
                        .ok_or_else(|| anyhow!("invalid OCI layer digest {digest}"))?;
                    if !path.is_file() {
                        return Err(anyhow!("OCI layer blob {} was not found", path.display()));
                    }
                    if seen_layers.insert(path.clone()) {
                        ensure!(
                            layer_paths.len() < MAX_OCI_LAYERS,
                            "OCI image exceeds maximum of {MAX_OCI_LAYERS} layers"
                        );
                        layer_paths.push(path);
                    }
                }
            }
        }

        if let Some(manifests) = value.get("manifests").and_then(|v| v.as_array()) {
            let mut children = Vec::new();
            for manifest in manifests {
                let is_attestation = manifest
                    .get("annotations")
                    .and_then(|v| v.get("vnd.docker.reference.type"))
                    .and_then(|v| v.as_str())
                    == Some("attestation-manifest");
                let is_unknown_platform =
                    manifest.get("platform").and_then(|v| v.get("os")).and_then(|v| v.as_str())
                        == Some("unknown");
                if is_attestation || is_unknown_platform {
                    continue;
                }

                if let Some(digest) = manifest.get("digest").and_then(|v| v.as_str()) {
                    let path = blob_path_from_digest(out_dir, digest)
                        .ok_or_else(|| anyhow!("invalid OCI manifest digest {digest}"))?;
                    if !path.is_file() || !seen_manifests.insert(path.clone()) {
                        continue;
                    }
                    let next_depth = depth + 1;
                    ensure!(
                        next_depth <= MAX_OCI_MANIFEST_DEPTH,
                        "OCI manifest nesting exceeds maximum depth of {MAX_OCI_MANIFEST_DEPTH}"
                    );
                    visited_manifests += 1;
                    ensure!(
                        visited_manifests <= MAX_OCI_MANIFEST_COUNT,
                        "OCI manifest graph exceeds maximum of {MAX_OCI_MANIFEST_COUNT} manifests"
                    );
                    let manifest_value = read_bounded_oci_json_file(&path)?;
                    children.push((manifest_value, next_depth));
                }
            }
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
    }

    Ok(())
}

fn collect_oci_layout_layers(
    out_dir: &Path,
    layer_paths: &mut Vec<PathBuf>,
    seen_layers: &mut HashSet<PathBuf>,
) -> Result<()> {
    let index_path = out_dir.join("index.json");
    if !index_path.is_file() {
        return Ok(());
    }

    let index = read_bounded_oci_json_file(&index_path)
        .with_context(|| format!("parsing {}", index_path.display()))?;
    let mut seen_manifests = HashSet::new();
    collect_oci_layers_from_value(out_dir, &index, layer_paths, seen_layers, &mut seen_manifests)
}

fn collect_saved_archive_layers(out_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut layer_paths = Vec::new();
    let mut seen = HashSet::new();

    collect_docker_manifest_layers(out_dir, &mut layer_paths, &mut seen)?;
    if layer_paths.is_empty() {
        collect_oci_layout_layers(out_dir, &mut layer_paths, &mut seen)?;
    }

    Ok(layer_paths)
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = crypto_hash::Sha256Hasher::new();
    let mut buf = [0_u8; 16 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn extension_for_extensionless_layer(path: &Path) -> Result<&'static str> {
    let mut file = File::open(path)?;
    let mut buf = [0_u8; 512];
    let len = file.read(&mut buf)?;

    if len >= 2 && buf[0] == 0x1f && buf[1] == 0x8b {
        return Ok("tar.gz");
    }
    if len >= 262 && &buf[257..262] == b"ustar" {
        return Ok("tar");
    }

    Err(anyhow!("unsupported Docker archive layer compression for {}", path.display()))
}

fn link_or_copy_layer(source: &Path, dest: &Path) -> Result<()> {
    match std::fs::hard_link(source, dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            std::fs::copy(source, dest)?;
            Ok(())
        }
    }
}

fn remove_tar_wrapped_intermediate(path: &Path, out_dir: &Path) -> Result<()> {
    if let Some(intermediate) = tar_wrapped_intermediate_path(path, out_dir)
        && intermediate.exists()
    {
        std::fs::remove_file(intermediate)?;
    }
    Ok(())
}

/// Restore the logical Docker/OCI filesystem layout from the shared extractor's
/// per-occurrence storage. Docker consumers resolve manifests by their member
/// paths and apply layers in order; later occurrences replace earlier files.
/// Generic archive scanning still retains every occurrence independently.
fn extract_docker_filesystem(
    archive_path: &Path,
    out_dir: &Path,
    budget: &mut DockerExtractionBudget,
) -> Result<()> {
    // Stage on the same filesystem so hard links avoid copying large layer
    // blobs. The staging lifetime ends only after all members are materialized.
    let mut staging_builder = tempfile::Builder::new();
    staging_builder.prefix(".kingfisher-docker-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staging_builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let staging = staging_builder.tempdir_in(out_dir)?;
    let extraction = decompress_tar_strict_with_limits(
        archive_path,
        staging.path(),
        budget.remaining_bytes,
        budget.remaining_bytes,
        budget.remaining_entries,
        budget.resources,
    )?;
    budget.record(extraction.extracted_bytes, extraction.extracted_entries)?;
    let archive_prefix = format!("{}!", archive_path.display());
    let intermediate_prefix = tar_wrapped_intermediate_path(archive_path, staging.path())
        .map(|path| format!("{}!", path.display()));
    let relative_member = |logical: &str| -> Result<PathBuf> {
        // Strip the complete known label, rather than splitting on '!': caller
        // directory names may themselves contain the archive path delimiter.
        let name = logical
            .strip_prefix(&archive_prefix)
            .or_else(|| {
                intermediate_prefix.as_ref().and_then(|prefix| logical.strip_prefix(prefix))
            })
            .ok_or_else(|| anyhow!("Docker archive member has an unexpected source label"))?;
        let path = PathBuf::from(name);
        if !is_safe_relative_path(&path) {
            return Err(anyhow!("unsafe Docker archive member path"));
        }
        Ok(path)
    };
    match extraction.content {
        CompressedContent::ArchiveFiles(entries) => {
            for (logical, source) in entries {
                let destination = out_dir.join(relative_member(&logical)?);
                if let Some(parent) = destination.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                // Removing the destination before linking prevents two archived
                // occurrences from sharing one mutable inode. Handles are closed
                // by the extractor before this step, including on Windows.
                if destination.exists() {
                    std::fs::remove_file(&destination)?;
                }
                link_or_copy_layer(&source, &destination)?;
            }
        }
        CompressedContent::Archive(entries) => {
            for (logical, bytes) in entries {
                let destination = out_dir.join(relative_member(&logical)?);
                if let Some(parent) = destination.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if destination.exists() {
                    std::fs::remove_file(&destination)?;
                }
                std::fs::write(destination, bytes)?;
            }
        }
        CompressedContent::Raw(_) | CompressedContent::RawFile(_) => {
            return Err(anyhow!(
                "Docker archive/layer {} could not be extracted as a valid TAR stream",
                archive_path.display()
            ));
        }
    }
    Ok(())
}

fn extract_layer_archive(
    path: &Path,
    out_dir: &Path,
    budget: &mut DockerExtractionBudget,
) -> Result<()> {
    let aliased_path;
    let layer_path = if path.extension().is_some() {
        path
    } else {
        let ext = extension_for_extensionless_layer(path)?;
        let digest = sha256_file(path)?;
        aliased_path = out_dir.join(format!("layer_{digest}.{ext}"));
        link_or_copy_layer(path, &aliased_path)?;
        &aliased_path
    };

    let result = extract_docker_filesystem(layer_path, out_dir, budget);
    let cleanup_result = if layer_path != path && layer_path.exists() {
        std::fs::remove_file(layer_path)
    } else {
        Ok(())
    };
    result?;
    cleanup_result?;
    remove_tar_wrapped_intermediate(layer_path, out_dir)?;

    if path.starts_with(out_dir) && path.exists() {
        std::fs::remove_file(path)?;
    }

    Ok(())
}

fn extract_saved_archive_layers(
    archive_path: &Path,
    out_dir: &Path,
    pb: &ProgressBar,
    resources: crate::limits::ResourceLimits,
) -> Result<usize> {
    pb.set_message("extracting layers");
    let mut outer_budget = DockerExtractionBudget::new(
        MAX_DOCKER_SINGLE_STREAM_DECOMPRESSED_BYTES,
        MAX_DOCKER_IMAGE_ENTRIES,
        resources,
    );
    extract_docker_filesystem(archive_path, out_dir, &mut outer_budget)?;
    remove_tar_wrapped_intermediate(archive_path, out_dir)?;

    let layer_paths = collect_saved_archive_layers(out_dir)?;

    // Move every manifest-selected layer out before extracting any filesystem
    // members. A member named layer.tar may otherwise overwrite an archive or
    // be deleted by its cleanup, and one layer can shadow a later layer's path.
    let layers = tempfile::Builder::new()
        .prefix(".kingfisher-layers-")
        .tempdir_in(out_dir.parent().unwrap_or_else(|| Path::new(".")))?;
    let mut staged = Vec::with_capacity(layer_paths.len());
    for (index, path) in layer_paths.iter().enumerate() {
        let directory = layers.path().join(index.to_string());
        std::fs::create_dir(&directory)?;
        let destination = directory.join(path.file_name().context("Layer path has no filename")?);
        std::fs::rename(path, &destination)?;
        staged.push(destination);
    }
    pb.set_length(layer_paths.len() as u64);
    let mut layers_budget = DockerExtractionBudget::new(
        MAX_DOCKER_SINGLE_STREAM_DECOMPRESSED_BYTES,
        MAX_DOCKER_IMAGE_ENTRIES,
        resources,
    );
    for p in &staged {
        extract_layer_archive(p, out_dir, &mut layers_budget)?;
        pb.inc(1);
    }

    Ok(layer_paths.len())
}

fn creds_from_docker_config(registry: &str) -> Option<(String, String)> {
    let config_dir = env::var("DOCKER_CONFIG")
        .map(PathBuf::from)
        .or_else(|_| env::var("HOME").map(|h| PathBuf::from(h).join(".docker")))
        .ok()?;
    let path = config_dir.join("config.json");
    let mut content = String::new();
    File::open(path).ok()?.read_to_string(&mut content).ok()?;
    let json: Value = serde_json::from_slice(content.as_bytes()).ok()?;

    if let Some(ch) = json.get("credHelpers").and_then(|v| v.get(registry)).and_then(|v| v.as_str())
        && let Some(creds) = helper_get_creds(ch, registry)
    {
        return Some(creds);
    }
    if let Some(store) = json.get("credsStore").and_then(|v| v.as_str())
        && let Some(creds) = helper_get_creds(store, registry)
    {
        return Some(creds);
    }

    if let Some(auths) = json.get("auths").and_then(|v| v.as_object())
        && let Some(entry) = auths
            .get(registry)
            .or_else(|| auths.get(&format!("https://{registry}")))
            .or_else(|| auths.get(&format!("http://{registry}")))
        && let Some(auth) = entry.get("auth").and_then(|v| v.as_str())
    {
        let decoded = base64::engine::general_purpose::STANDARD.decode(auth).ok()?;
        let cred = String::from_utf8(decoded).ok()?;
        if let Some((u, p)) = cred.split_once(':') {
            return Some((u.to_string(), p.to_string()));
        }
    }
    None
}

fn registry_auth(reference: &OciReference) -> RegistryAuth {
    if let Ok(token) = env::var("KF_DOCKER_TOKEN") {
        if let Some((user, pass)) = token.split_once(':') {
            return RegistryAuth::Basic(user.to_string(), pass.to_string());
        } else {
            return RegistryAuth::Bearer(token);
        }
    }
    if let Some((user, pass)) = creds_from_docker_config(reference.registry()) {
        RegistryAuth::Basic(user, pass)
    } else {
        RegistryAuth::Anonymous
    }
}

/// Resolve the endpoint before connecting: Bollard's defaults do not read Docker
/// contexts, and probing the default socket could scan an entirely different image.
fn docker_api_host(
    host: Option<&str>,
    context: Option<&str>,
    config_dir: Option<&Path>,
) -> Result<Option<String>> {
    if let Some(host) = host.filter(|value| !value.is_empty()) {
        return Ok(Some(host.to_owned()));
    }
    let context = context.filter(|value| !value.is_empty());

    let configured_context;
    let context = if let Some(context) = context {
        context
    } else if let Some(config_dir) = config_dir {
        configured_context = match std::fs::read(config_dir.join("config.json")) {
            Ok(bytes) => {
                let config: Value =
                    serde_json::from_slice(&bytes).context("reading Docker config")?;
                config.get("currentContext").and_then(Value::as_str).unwrap_or("default").to_owned()
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => "default".to_owned(),
            Err(error) => return Err(error).context("reading Docker config"),
        };
        &configured_context
    } else {
        "default"
    };
    if context.is_empty() || context == "default" {
        return Ok(None);
    }

    let config_dir =
        config_dir.ok_or_else(|| anyhow!("Docker context directory is unavailable"))?;
    for entry in std::fs::read_dir(config_dir.join("contexts/meta"))? {
        let entry = entry?;
        let metadata = entry.path().join("meta.json");
        if !metadata.is_file() {
            continue;
        }
        let metadata: Value = serde_json::from_slice(&std::fs::read(metadata)?)?;
        if metadata.get("Name").and_then(Value::as_str) != Some(context) {
            continue;
        }
        let endpoint = metadata
            .get("Endpoints")
            .and_then(|endpoints| endpoints.get("docker"))
            .ok_or_else(|| anyhow!("Docker context {context} has no Docker endpoint"))?;
        let tls_dir = config_dir.join("contexts/tls").join(entry.file_name()).join("docker");
        if endpoint.get("SkipTLSVerify").and_then(Value::as_bool) == Some(true) || tls_dir.exists()
        {
            // The CLI knows how to apply context-specific certificate material
            // and verification settings; do not silently connect without them.
            return Err(anyhow!("Docker context {context} requires CLI TLS configuration"));
        }
        return endpoint
            .get("Host")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(|host| Some(host.to_owned()))
            .ok_or_else(|| anyhow!("Docker context {context} has no Docker endpoint"));
    }
    Err(anyhow!("Docker context {context} was not found"))
}

fn docker_api_client() -> Result<DockerApiClient> {
    // Let the CLI apply Docker's TLS settings and certificate material.
    if ["DOCKER_API_VERSION", "DOCKER_TLS", "DOCKER_CERT_PATH"]
        .iter()
        .any(|name| env::var_os(name).is_some_and(|value| !value.is_empty()))
        || env::var_os("DOCKER_TLS_VERIFY").is_some()
    {
        return Err(anyhow!("Docker environment requires CLI connection configuration"));
    }
    let config_dir = env::var_os("DOCKER_CONFIG")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join(".docker")));
    let host = docker_api_host(
        env::var("DOCKER_HOST").ok().as_deref(),
        env::var("DOCKER_CONTEXT").ok().as_deref(),
        config_dir.as_deref(),
    )?;
    let client = match host {
        Some(host) => DockerApiClient::connect_with_host(&host),
        None => DockerApiClient::connect_with_socket_defaults(),
    }?;
    Ok(client)
}

/// Publish only a completed local-image extraction. Failed attempts stay inside
/// their temporary directories, including partial tar downloads and extracted layers.
fn publish_local_image(staging: &Path, out_dir: &Path) -> Result<()> {
    prepare_image_directory(out_dir)?;
    for entry in WalkDir::new(staging).min_depth(1) {
        let entry = entry?;
        let destination = out_dir.join(entry.path().strip_prefix(staging)?);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(destination)?;
        } else {
            if destination.exists() {
                std::fs::remove_file(&destination)?;
            }
            std::fs::rename(entry.path(), destination)?;
        }
    }
    Ok(())
}

fn prepare_image_directory(out_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(out_dir)?;
    if std::fs::read_dir(out_dir)?.next().is_some() {
        return Err(anyhow!("Image output directory is not empty: {}", out_dir.display()));
    }
    Ok(())
}

fn write_docker_api_export(
    mut reader: impl Read,
    tar_path: &Path,
    max_bytes: Option<u64>,
) -> Result<()> {
    let mut file = File::create(tar_path)?;
    let mut buf = vec![0u8; 64 * 1024];
    let result: Result<()> = (|| {
        let mut written = 0_u64;
        loop {
            let n = reader.read(&mut buf).context("exporting local Docker image")?;
            if n == 0 {
                break;
            }
            let next = written.checked_add(n as u64).context("Docker API export size overflow")?;
            if let Some(limit) = max_bytes
                && next > limit
            {
                return Err(DockerApiExportLimitExceeded(limit).into());
            }
            file.write_all(&buf[..n])?;
            written = next;
        }
        Ok(())
    })();
    // Finish pending file writes and close the archive on errors too, before
    // extraction or temporary-directory cleanup can run (especially on Windows).
    let flush = file.flush();
    drop(file);
    result?;
    flush?;
    Ok(())
}

pub struct Docker {
    resources: crate::limits::ResourceLimits,
    allow_internal_ips: bool,
}

impl Docker {
    #[cfg(test)]
    pub fn new() -> Self {
        Docker { resources: crate::limits::ResourceLimits::default(), allow_internal_ips: false }
    }

    fn try_save_local_image_via_api(
        &self,
        client: DockerApiClient,
        image: &str,
        out_dir: &Path,
        use_progress: bool,
    ) -> Result<()> {
        let client = client
            .with_timeout(Duration::from_secs(10))
            .negotiate_version()
            .context("negotiating Docker API version")?;
        let status = client.inspect_image(image).context("inspecting local Docker image")?;
        if status == http::StatusCode::NOT_FOUND {
            return Err(LocalImageAbsent.into());
        }
        if !status.is_success() {
            return Err(anyhow!("inspecting local Docker image returned HTTP {status}"));
        }

        let pb = progress_bar(use_progress);
        pb.set_message(format!("saving local {image} via Docker API"));
        let result = (|| {
            let tar_path = out_dir.join("local_image.tar");
            let client = client.with_timeout(Duration::from_secs(600));
            client.export_image_to_file(
                image,
                &tar_path,
                self.resources.limit(MAX_DOCKER_SINGLE_STREAM_DECOMPRESSED_BYTES),
            )?;
            let count = extract_saved_archive_layers(&tar_path, out_dir, &pb, self.resources)?;
            if count == 0 {
                return Err(anyhow!("Docker API export did not contain image layers"));
            }
            Ok(())
        })();
        pb.finish_with_message(if result.is_ok() {
            format!("saved {image}")
        } else {
            "Docker API export failed".to_owned()
        });
        result.context(LocalImageExportFailed)
    }

    fn try_save_local_image_with_fallback(
        &self,
        client: Result<DockerApiClient>,
        image: &str,
        out_dir: &Path,
        use_progress: bool,
        cli_save: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let parent = out_dir.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let staging = tempfile::Builder::new().prefix(".kingfisher-image-").tempdir_in(parent)?;
        let api_result = match client {
            Ok(client) => {
                self.try_save_local_image_via_api(client, image, staging.path(), use_progress)
            }
            Err(error) => Err(error),
        };
        let api_error = match api_result {
            Err(error)
                if error.is::<LocalImageAbsent>() || error.is::<DockerApiExportLimitExceeded>() =>
            {
                return Err(error);
            }
            Ok(()) => return publish_local_image(staging.path(), out_dir),
            Err(error) => {
                debug!("Docker API lookup/export failed for {image}: {error:#}; trying CLI");
                error
            }
        };
        drop(staging);

        let staging = tempfile::Builder::new().prefix(".kingfisher-image-").tempdir_in(parent)?;
        if let Err(error) = cli_save(staging.path()) {
            if api_error.is::<LocalImageExportFailed>() {
                return Err(api_error)
                    .context(format!("Docker CLI fallback also failed: {error:#}"));
            }
            // Registry-only scanning still works when neither Docker surface is installed.
            let no_socket = api_error.is::<DockerSocketNotFound>();
            let no_cli = error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound);
            if no_socket && no_cli {
                return Err(LocalImageAbsent.into());
            }
            return Err(error).context("Docker CLI lookup/export failed");
        }
        publish_local_image(staging.path(), out_dir)
    }

    fn try_save_local_image_via_cli(
        &self,
        image: &str,
        out_dir: &Path,
        use_progress: bool,
    ) -> Result<()> {
        let inspected = Command::new("docker")
            .args(["image", "inspect", "--", image])
            .output()
            .context("running docker image inspect")?;
        if !inspected.status.success() {
            let stderr = String::from_utf8_lossy(&inspected.stderr);
            if stderr
                .lines()
                .any(|line| line.starts_with("Error response from daemon: No such image:"))
            {
                return Err(LocalImageAbsent.into());
            }
            return Err(anyhow!("Docker image inspection failed: {}", stderr.trim()));
        }

        let pb = progress_bar(use_progress);
        pb.set_message(format!("saving local {image}"));

        std::fs::create_dir_all(out_dir)?;
        let tar_path = out_dir.join("local_image.tar");
        let status = Command::new("docker")
            .args(["image", "save", "-o"])
            .arg(&tar_path)
            .args(["--", image])
            .status()
            .with_context(|| "running docker save")?;
        if !status.success() {
            pb.finish_with_message("docker save failed");
            return Err(anyhow!("failed to save local image"));
        }

        extract_saved_archive_layers(&tar_path, out_dir, &pb, self.resources)?;

        pb.finish_with_message(format!("saved {image}"));
        Ok(())
    }

    pub fn save_archive_to_dir(
        &self,
        archive_path: &Path,
        out_dir: &Path,
        use_progress: bool,
    ) -> Result<()> {
        let pb = progress_bar(use_progress);
        pb.set_message(format!("extracting {}", archive_path.display()));

        std::fs::create_dir_all(out_dir)?;
        let layer_count = extract_saved_archive_layers(archive_path, out_dir, &pb, self.resources)?;
        if layer_count == 0 {
            pb.finish_with_message("no docker layers found");
            return Err(anyhow!(
                "archive {} did not contain Docker image layers",
                archive_path.display()
            ));
        }

        pb.finish_with_message(format!("extracted {}", archive_path.display()));
        Ok(())
    }

    pub fn save_image_to_dir(&self, image: &str, out_dir: &Path, use_progress: bool) -> Result<()> {
        match self.try_save_local_image_with_fallback(
            docker_api_client(),
            image,
            out_dir,
            use_progress,
            |staging| self.try_save_local_image_via_cli(image, staging, use_progress),
        ) {
            Ok(()) => return Ok(()),
            Err(error) if error.is::<LocalImageAbsent>() => {
                debug!("Image {image} is absent locally; trying OCI")
            }
            Err(error) => return Err(error).context(format!("saving local image {image}")),
        }
        let reference = OciReference::parse(image)
            .with_context(|| format!("invalid image reference {image}"))?;
        debug!("Pulling {image}");
        let pb = progress_bar(use_progress);
        pb.set_message(format!("pulling {image}"));
        let base_url = reference.api_base_url();
        let registry_origin = Url::parse(&base_url).context("parsing OCI registry base URL")?;
        let http = build_oci_http_client(&base_url, self.allow_internal_ips)?;
        let auth = registry_auth(&reference);
        let accepted = [
            IMAGE_LAYER_MEDIA_TYPE,
            IMAGE_LAYER_GZIP_MEDIA_TYPE,
            IMAGE_DOCKER_LAYER_TAR_MEDIA_TYPE,
            IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE,
        ];
        let deadline = Instant::now() + OCI_PULL_DEADLINE;
        let mut cached_bearer = None;
        let manifest_layers = oci_fetch_manifest_layers(
            &http,
            &base_url,
            &registry_origin,
            &reference,
            &auth,
            &accepted,
            &mut cached_bearer,
            self.allow_internal_ips,
            deadline,
        )?;
        pb.set_length(manifest_layers.len() as u64);
        pb.set_message("extracting layers");

        let staging_parent = out_dir.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(staging_parent)?;
        let mut staging_builder = tempfile::Builder::new();
        staging_builder.prefix(".kingfisher-oci-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            staging_builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let staging = staging_builder.tempdir_in(staging_parent)?;
        let mut layer_dir_builder = tempfile::Builder::new();
        layer_dir_builder.prefix(".kingfisher-oci-layers-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            layer_dir_builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let layer_dir = layer_dir_builder.tempdir_in(staging_parent)?;
        let mut remaining_download = MAX_DOCKER_SINGLE_STREAM_DECOMPRESSED_BYTES;
        let mut extraction_budget = DockerExtractionBudget::new(
            MAX_DOCKER_SINGLE_STREAM_DECOMPRESSED_BYTES,
            MAX_DOCKER_IMAGE_ENTRIES,
            self.resources,
        );

        for (idx, layer) in manifest_layers.into_iter().enumerate() {
            parse_oci_digest(&layer.digest).context("invalid OCI layer digest")?;
            let ext = match layer.media_type.as_str() {
                IMAGE_LAYER_GZIP_MEDIA_TYPE | IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE => "tar.gz",
                IMAGE_LAYER_MEDIA_TYPE | IMAGE_DOCKER_LAYER_TAR_MEDIA_TYPE => "tar",
                _ => {
                    return Err(anyhow!("unsupported OCI layer media type: {}", layer.media_type));
                }
            };
            let blob_url = format!("{base_url}/v2/{}/blobs/{}", reference.repository, layer.digest);
            let resp = oci_get_with_auth(
                &http,
                &blob_url,
                &registry_origin,
                None,
                &auth,
                &mut cached_bearer,
                self.allow_internal_ips,
                deadline,
            )
            .with_context(|| format!("downloading OCI layer {}", layer.digest))?;
            if !resp.status().is_success() {
                return Err(anyhow!(
                    "OCI layer download {} failed with HTTP {}",
                    layer.digest,
                    resp.status()
                ));
            }
            let tmp_path = layer_dir.path().join(format!("layer_{idx}.{ext}"));
            let downloaded = stream_oci_layer_to_file(
                resp,
                &tmp_path,
                &layer.digest,
                remaining_download,
                self.resources.unlimited,
                deadline,
            )
            .with_context(|| format!("streaming OCI layer {}", layer.digest))?;
            if !self.resources.unlimited {
                remaining_download = remaining_download.saturating_sub(downloaded);
            }
            let extract_res =
                extract_docker_filesystem(&tmp_path, staging.path(), &mut extraction_budget);
            let _ = std::fs::remove_file(&tmp_path);
            extract_res?;
            pb.inc(1);
        }
        publish_local_image(staging.path(), out_dir)?;
        pb.finish_with_message(format!("saved {image}"));
        Ok(())
    }
}

pub fn save_docker_images(
    images: &[String],
    clone_root: &Path,
    use_progress: bool,
    resources: crate::limits::ResourceLimits,
    allow_internal_ips: bool,
) -> Result<Vec<(PathBuf, String)>> {
    let docker = Docker { resources, allow_internal_ips };
    let mut dirs = Vec::new();

    for image in images {
        let dir_name = image_dir_name(image);
        std::fs::create_dir_all(clone_root)?;
        let out_dir = tempfile::Builder::new()
            .prefix(&format!("docker_{dir_name}-"))
            .tempdir_in(clone_root)?;
        docker
            .save_image_to_dir(image, out_dir.path(), use_progress)
            .with_context(|| format!("saving image {image}"))?;
        dirs.push((out_dir.keep(), image.clone()));
    }

    Ok(dirs)
}

pub fn save_docker_archives(
    archives: &[PathBuf],
    clone_root: &Path,
    use_progress: bool,
    resources: crate::limits::ResourceLimits,
) -> Result<Vec<(PathBuf, String)>> {
    let docker = Docker { resources, allow_internal_ips: false };
    let mut dirs = Vec::new();

    for archive in archives {
        let dir_name = archive_dir_name(archive);
        std::fs::create_dir_all(clone_root)?;
        let out_dir = tempfile::Builder::new()
            .prefix(&format!("docker_archive_{dir_name}-"))
            .tempdir_in(clone_root)?;
        let staging =
            tempfile::Builder::new().prefix(".kingfisher-image-").tempdir_in(clone_root)?;
        docker
            .save_archive_to_dir(archive, staging.path(), use_progress)
            .with_context(|| format!("extracting docker archive {}", archive.display()))?;
        publish_local_image(staging.path(), out_dir.path())?;
        dirs.push((out_dir.keep(), archive.display().to_string()));
    }

    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use tempfile::tempdir;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path_regex},
    };

    #[test]
    fn archive_directory_names_accept_windows_paths() -> Result<()> {
        let root = tempdir()?;
        for path in [r"C:\Users\runner\scan archives\image.tar", r"\\server\share\image.tar"] {
            let name = archive_dir_name(Path::new(path));
            assert!(!name.contains(['/', '\\', ':']));
            let output = tempfile::Builder::new()
                .prefix(&format!("docker_archive_{name}-"))
                .tempdir_in(root.path())?;
            assert_eq!(output.path().parent(), Some(root.path()));
        }
        Ok(())
    }

    #[test]
    fn docker_api_export_checks_byte_limit_before_writing() -> Result<()> {
        struct ChunkReader(std::collections::VecDeque<&'static [u8]>);
        impl Read for ChunkReader {
            fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
                let Some(chunk) = self.0.pop_front() else {
                    return Ok(0);
                };
                let n = chunk.len().min(dst.len());
                dst[..n].copy_from_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.0.push_front(&chunk[n..]);
                }
                Ok(n)
            }
        }
        for (unlimited, chunks, expected, exceeds_limit) in [
            (false, vec!["abc", "de"], "abcde", false),
            (false, vec!["abc", "de", "f", "not consumed"], "abcde", true),
            (true, vec!["abc", "de", "f"], "abcdef", false),
        ] {
            let dir = tempdir()?;
            let archive = dir.path().join("export.tar");
            let reader = ChunkReader(chunks.into_iter().map(str::as_bytes).collect());
            let resources = crate::limits::ResourceLimits { unlimited };
            let result = write_docker_api_export(reader, &archive, resources.limit(5));
            if exceeds_limit {
                assert!(result.unwrap_err().is::<DockerApiExportLimitExceeded>());
            } else {
                result?;
            }
            assert_eq!(std::fs::read(&archive)?, expected.as_bytes());
        }
        Ok(())
    }

    #[test]
    fn docker_api_export_limit_does_not_retry_through_cli() -> Result<()> {
        let dir = tempdir()?;
        let out = dir.path().join("out");
        let error = Docker::new()
            .try_save_local_image_with_fallback(
                Err(anyhow!(DockerApiExportLimitExceeded(5)).context(LocalImageExportFailed)),
                "local-test:latest",
                &out,
                false,
                |_| panic!("CLI export must not bypass the resource limit"),
            )
            .unwrap_err();
        assert!(error.is::<DockerApiExportLimitExceeded>());
        assert!(!out.exists());
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    fn append_bytes(tar: &mut tar::Builder<impl Write>, path: &str, data: &[u8]) -> Result<()> {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar.append_data(&mut hdr, path, data)?;
        Ok(())
    }

    fn build_layer_tar() -> Result<Vec<u8>> {
        let mut layer = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut layer);
            append_bytes(
                &mut tar,
                "app/secret.txt",
                // kingfisher:ignore (test fixture, not a real token)
                b"token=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\n",
            )?;
            tar.finish()?;
        }
        Ok(layer)
    }

    fn build_docker_archive(path: &Path, gzip: bool) -> Result<()> {
        let layer = build_layer_tar()?;
        let file = File::create(path)?;

        if gzip {
            let gz = GzEncoder::new(file, Compression::default());
            let mut tar = tar::Builder::new(gz);
            append_bytes(&mut tar, "manifest.json", br#"[{"Layers":["abc/layer.tar"]}]"#)?;
            append_bytes(&mut tar, "abc/layer.tar", &layer)?;
            tar.into_inner()?.finish()?;
        } else {
            let mut tar = tar::Builder::new(file);
            append_bytes(&mut tar, "manifest.json", br#"[{"Layers":["abc/layer.tar"]}]"#)?;
            append_bytes(&mut tar, "abc/layer.tar", &layer)?;
            tar.finish()?;
        }

        Ok(())
    }

    fn write_context(config_dir: &Path, name: &str, host: &str) -> Result<PathBuf> {
        let context_id = hex::encode(crypto_hash::sha256(name.as_bytes()));
        let metadata_dir = config_dir.join("contexts/meta").join(&context_id);
        std::fs::create_dir_all(&metadata_dir)?;
        std::fs::write(
            metadata_dir.join("meta.json"),
            serde_json::to_vec(&serde_json::json!({
                "Name": name,
                "Endpoints": {"docker": {"Host": host, "SkipTLSVerify": false}},
            }))?,
        )?;
        Ok(config_dir.join("contexts/tls").join(context_id).join("docker"))
    }

    #[test]
    fn docker_api_host_honors_context_and_host_precedence() -> Result<()> {
        let dir = tempdir()?;
        let configured_host = "tcp://configured.example:2375";
        let explicit_host = "tcp://explicit.example:2375";
        write_context(dir.path(), "desktop", configured_host)?;
        std::fs::write(dir.path().join("config.json"), br#"{"currentContext":"desktop"}"#)?;

        assert_eq!(
            docker_api_host(None, None, Some(dir.path()))?,
            Some(configured_host.to_owned()),
        );
        assert_eq!(
            docker_api_host(Some(explicit_host), None, Some(dir.path()))?,
            Some(explicit_host.to_owned()),
        );
        assert_eq!(
            docker_api_host(Some(explicit_host), Some("desktop"), Some(dir.path()))?,
            Some(explicit_host.to_owned()),
        );
        // A nonempty DOCKER_HOST selects the default context before DOCKER_CONTEXT.
        assert_eq!(
            docker_api_host(Some(explicit_host), Some("default"), Some(dir.path()))?,
            Some(explicit_host.to_owned())
        );
        assert_eq!(docker_api_host(None, None, None)?, None);
        assert_eq!(docker_api_host(Some(""), Some(""), None)?, None);
        Ok(())
    }

    #[test]
    fn docker_api_host_delegates_context_tls_to_cli() -> Result<()> {
        let dir = tempdir()?;
        let tls_dir = write_context(dir.path(), "remote", "tcp://remote.example:2376")?;
        std::fs::create_dir_all(&tls_dir)?;
        std::fs::write(tls_dir.join("ca.pem"), b"context CA certificate")?;
        let error = docker_api_host(None, Some("remote"), Some(dir.path())).unwrap_err();
        assert!(error.to_string().contains("CLI TLS configuration"));
        Ok(())
    }

    #[test]
    fn docker_api_host_does_not_ignore_missing_or_invalid_contexts() -> Result<()> {
        let dir = tempdir()?;
        std::fs::write(dir.path().join("config.json"), br#"{"currentContext":"missing"}"#)?;
        assert!(docker_api_host(None, None, Some(dir.path())).is_err());
        std::fs::write(dir.path().join("config.json"), b"invalid JSON")?;
        assert!(docker_api_host(None, None, Some(dir.path())).is_err());
        Ok(())
    }

    #[test]
    fn docker_api_host_rejects_malformed_endpoints() -> Result<()> {
        let dir = tempdir()?;
        let metadata_dir = dir.path().join("contexts/meta/corrupt");
        std::fs::create_dir_all(&metadata_dir)?;
        let malformed = [
            serde_json::json!(null),
            serde_json::json!("corrupt"),
            serde_json::json!(true),
            serde_json::json!(42),
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::json!({"Host": ""}),
            serde_json::json!({"Host": 42}),
        ];
        for value in malformed {
            for endpoints in [value.clone(), serde_json::json!({"docker": value})] {
                std::fs::write(
                    metadata_dir.join("meta.json"),
                    serde_json::to_vec(&serde_json::json!({
                        "Name": "corrupt", "Endpoints": endpoints,
                    }))?,
                )?;
                let error = docker_api_host(None, Some("corrupt"), Some(dir.path())).unwrap_err();
                assert!(
                    error.to_string().contains("has no Docker endpoint"),
                    "unexpected error for {endpoints}: {error:#}",
                );
            }
        }
        Ok(())
    }

    async fn mock_docker_api(
        inspect_status: u16,
        export: ResponseTemplate,
    ) -> Result<(MockServer, DockerApiClient)> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"^(/v[0-9.]+)?/version$"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"ApiVersion": "1.40"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^(/v[0-9.]+)?/images/local-test:latest/json$"))
            .respond_with(ResponseTemplate::new(inspect_status).set_body_json(serde_json::json!({
                "Id": "sha256:local-test", "message": "image not found",
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^(/v[0-9.]+)?/images/local-test:latest/get$"))
            .respond_with(export)
            .expect(u64::from(inspect_status == 200))
            .mount(&server)
            .await;
        let client = DockerApiClient::connect_with_host(&server.uri())?;
        Ok((server, client))
    }

    #[test]
    fn oci_reference_parsing_covers_docker_hub_custom_registries_and_digests() -> Result<()> {
        for image in ["docker.io/alpine", "index.docker.io/alpine"] {
            assert_eq!(OciReference::parse(image)?, OciReference::parse("alpine")?);
        }
        assert_eq!(
            OciReference::parse("127.0.0.10.example.org/app")?.api_base_url(),
            "https://127.0.0.10.example.org"
        );
        assert_eq!(
            OciReference::parse("alpine")?,
            OciReference {
                registry: "docker.io".into(),
                repository: "library/alpine".into(),
                reference: "latest".into(),
            }
        );
        assert_eq!(
            OciReference::parse("ghcr.io/org/app:v1.2")?,
            OciReference {
                registry: "ghcr.io".into(),
                repository: "org/app".into(),
                reference: "v1.2".into(),
            }
        );
        assert_eq!(
            OciReference::parse("localhost:5000/team/svc:1@sha256:deadbeef")?,
            OciReference {
                registry: "localhost:5000".into(),
                repository: "team/svc".into(),
                reference: "sha256:deadbeef".into(),
            }
        );
        assert!(OciReference::parse("").is_err());
        assert!(OciReference::parse("alpine:").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn oci_pull_handles_bearer_challenge_and_multi_arch_index() -> Result<()> {
        let server = MockServer::start().await;
        let layer_bytes = build_layer_tar()?;
        let layer_digest = format!("sha256:{}", hex::encode(crypto_hash::sha256(&layer_bytes)));
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "layers": [{"mediaType": IMAGE_LAYER_MEDIA_TYPE, "digest": layer_digest}]
        }))?;
        let manifest_digest = format!("sha256:{}", hex::encode(crypto_hash::sha256(&manifest)));

        Mock::given(method("GET"))
            .and(path_regex(r"^/v2/org/app/manifests/latest$"))
            .and(wiremock::matchers::header("authorization", "Bearer mock-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schemaVersion": 2,
                "manifests": [
                    {
                        "digest": manifest_digest,
                        "platform": {"os": "linux", "architecture": "amd64"}
                    },
                    {
                        "digest": "sha256:arm64manifest",
                        "platform": {"os": "linux", "architecture": "arm64"}
                    }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v2/org/app/manifests/latest$"))
            .respond_with(ResponseTemplate::new(401).insert_header(
                "www-authenticate",
                format!(
                    r#"Bearer realm="{}/token",service="registry.test",scope="repository:org/app:pull""#,
                    server.uri()
                ),
            ))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "mock-tok"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(wiremock::matchers::path(format!("/v2/org/app/manifests/{manifest_digest}")))
            .and(wiremock::matchers::header("authorization", "Bearer mock-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(manifest))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v2/org/app/blobs/sha256:"))
            .and(wiremock::matchers::header("authorization", "Bearer mock-tok"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(layer_bytes.clone()))
            .expect(1)
            .mount(&server)
            .await;

        let reference = OciReference::parse("ghcr.io/org/app:latest")?;
        let layers = oci_pull_layers(
            &http_client::Client::new(),
            &server.uri(),
            &reference,
            &RegistryAuth::Anonymous,
            &[IMAGE_LAYER_MEDIA_TYPE],
        )?;
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].data, layer_bytes);
        Ok(())
    }

    #[tokio::test]
    async fn oci_pull_rejects_incomplete_images_and_mismatched_content() -> Result<()> {
        let server = MockServer::start().await;
        let digest = format!("sha256:{}", hex::encode(crypto_hash::sha256(b"expected")));
        let layer = serde_json::json!({"mediaType": IMAGE_LAYER_MEDIA_TYPE, "digest": digest});
        let cases = [
            ("empty", serde_json::json!([]), "no layers"),
            (
                "mixed",
                serde_json::json!([layer, {"mediaType":"unsupported"}]),
                "unsupported OCI layer",
            ),
            ("changed", serde_json::json!([layer]), "digest mismatch"),
            (digest.as_str(), serde_json::json!([layer]), "digest mismatch"),
        ];
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(format!("/v2/org/app/blobs/{digest}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"unexpected"))
            .expect(1)
            .mount(&server)
            .await;
        for (tag, layers, reason) in cases {
            Mock::given(method("GET"))
                .and(wiremock::matchers::path(format!("/v2/org/app/manifests/{tag}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "schemaVersion": 2, "layers": layers,
                })))
                .expect(1)
                .mount(&server)
                .await;
            let separator = if tag.contains(':') { '@' } else { ':' };
            let reference = OciReference::parse(&format!("ghcr.io/org/app{separator}{tag}"))?;
            let error = oci_pull_layers(
                &http_client::Client::new(),
                &server.uri(),
                &reference,
                &RegistryAuth::Anonymous,
                &[IMAGE_LAYER_MEDIA_TYPE],
            )
            .err()
            .context("expected incomplete image to fail")?;
            assert!(format!("{error:#}").contains(reason), "{tag}: {error:#}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn local_image_absence_is_distinct_from_export_failure() -> Result<()> {
        let dir = tempdir()?;
        let (_server, client) = mock_docker_api(404, ResponseTemplate::new(500)).await?;
        let error = Docker::new()
            .try_save_local_image_with_fallback(
                Ok(client),
                "local-test:latest",
                &dir.path().join("out"),
                false,
                |_| panic!("confirmed absence needs no CLI export"),
            )
            .unwrap_err();
        assert!(error.is::<LocalImageAbsent>());
        let (_server, client) = mock_docker_api(200, ResponseTemplate::new(500)).await?;
        let error = Docker::new()
            .try_save_local_image_with_fallback(
                Ok(client),
                "local-test:latest",
                &dir.path().join("out"),
                false,
                |_| Err(LocalImageAbsent.into()),
            )
            .unwrap_err();
        assert!(error.is::<LocalImageExportFailed>());
        assert!(!error.is::<LocalImageAbsent>());
        Ok(())
    }

    #[test]
    fn publishing_local_image_preserves_existing_files() -> Result<()> {
        let dir = tempdir()?;
        let out = dir.path().join("out");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&out)?;
        std::fs::create_dir_all(&staging)?;
        std::fs::write(out.join("stale-secret.txt"), b"old")?;
        std::fs::write(staging.join("current.txt"), b"new")?;
        assert!(publish_local_image(&staging, &out).is_err());
        assert_eq!(std::fs::read(out.join("stale-secret.txt"))?, b"old");
        assert!(!out.join("current.txt").exists());
        assert_eq!(std::fs::read(staging.join("current.txt"))?, b"new");
        Ok(())
    }

    #[test]
    fn layer_named_files_are_preserved_as_scan_inputs() -> Result<()> {
        let dir = tempdir()?;
        let archive = dir.path().join("image.tar");
        let mut layer = tar::Builder::new(Vec::new());
        append_bytes(&mut layer, "abc/layer.tar", b"token=inside-layer")?;
        let mut outer = tar::Builder::new(File::create(&archive)?);
        append_bytes(&mut outer, "manifest.json", br#"[{"Layers":["abc/layer.tar"]}]"#)?;
        append_bytes(&mut outer, "abc/layer.tar", &layer.into_inner()?)?;
        append_bytes(&mut outer, "unrelated/layer.tar", b"token=outer-file")?;
        outer.finish()?;
        drop(outer);
        let out = dir.path().join("out");
        Docker::new().save_archive_to_dir(&archive, &out, false)?;
        assert_eq!(std::fs::read(out.join("abc/layer.tar"))?, b"token=inside-layer");
        assert_eq!(std::fs::read(out.join("unrelated/layer.tar"))?, b"token=outer-file");
        Ok(())
    }

    #[tokio::test]
    async fn local_image_api_success_does_not_invoke_cli() -> Result<()> {
        let dir = tempdir()?;
        let archive = dir.path().join("image.tar");
        build_docker_archive(&archive, false)?;
        let (_server, client) = mock_docker_api(
            200,
            ResponseTemplate::new(200).set_body_bytes(std::fs::read(&archive)?),
        )
        .await?;
        let out = dir.path().join("out");
        Docker::new().try_save_local_image_with_fallback(
            Ok(client),
            "local-test:latest",
            &out,
            false,
            |_| panic!("CLI must not be invoked after a successful API export"),
        )?;
        assert!(out.join("app/secret.txt").is_file());
        assert!(out.join("manifest.json").is_file());
        Ok(())
    }

    #[tokio::test]
    async fn local_image_api_failures_fall_back_to_cli() -> Result<()> {
        for inspect_status in [500, 200] {
            let dir = tempdir()?;
            let (_server, client) = mock_docker_api(
                inspect_status,
                ResponseTemplate::new(500)
                    .set_body_json(serde_json::json!({"message": "export failed"})),
            )
            .await?;
            let out = dir.path().join("out");
            let docker = Docker::new();
            let mut cli_called = false;
            docker.try_save_local_image_with_fallback(
                Ok(client),
                "local-test:latest",
                &out,
                false,
                |staging| {
                    cli_called = true;
                    let archive = staging.join("local_image.tar");
                    build_docker_archive(&archive, false)?;
                    docker.save_archive_to_dir(&archive, staging, false)
                },
            )?;
            assert!(cli_called);
            assert!(out.join("app/secret.txt").is_file());
        }
        Ok(())
    }

    #[tokio::test]
    async fn local_image_failed_api_extraction_does_not_contaminate_cli_result() -> Result<()> {
        let dir = tempdir()?;
        let mut broken_archive = tar::Builder::new(Vec::new());
        append_bytes(&mut broken_archive, "api-only.txt", b"failed API attempt")?;
        append_bytes(
            &mut broken_archive,
            "manifest.json",
            br#"[{"Layers":["missing/layer.tar"]}]"#,
        )?;
        let (_server, client) = mock_docker_api(
            200,
            ResponseTemplate::new(200).set_body_bytes(broken_archive.into_inner()?),
        )
        .await?;
        let out = dir.path().join("out");
        let docker = Docker::new();
        docker.try_save_local_image_with_fallback(
            Ok(client),
            "local-test:latest",
            &out,
            false,
            |staging| {
                assert_eq!(std::fs::read_dir(staging)?.count(), 0);
                let archive = staging.join("local_image.tar");
                build_docker_archive(&archive, false)?;
                docker.save_archive_to_dir(&archive, staging, false)
            },
        )?;
        assert!(out.join("app/secret.txt").is_file());
        assert!(!out.join("api-only.txt").exists());
        assert!(!std::fs::read_dir(dir.path())?.any(|entry| {
            entry.is_ok_and(|entry| {
                entry.file_name().to_string_lossy().starts_with(".kingfisher-image-")
            })
        }));
        Ok(())
    }

    #[test]
    fn oci_manifest_graph_enforces_depth_limit_iteratively() -> Result<()> {
        let dir = tempdir()?;
        let blobs = dir.path().join("blobs/sha256");
        std::fs::create_dir_all(&blobs)?;

        // Build a manifest chain deeper than MAX_OCI_MANIFEST_DEPTH (8).
        let mut child_digest = String::new();
        for level in (0..=(MAX_OCI_MANIFEST_DEPTH + 2)).rev() {
            let doc = if child_digest.is_empty() {
                serde_json::json!({ "layers": [] })
            } else {
                serde_json::json!({
                    "manifests": [{
                        "digest": child_digest,
                        "platform": { "os": "linux", "architecture": "amd64" }
                    }]
                })
            };
            let bytes = serde_json::to_vec(&doc)?;
            let hex_hash = hex::encode(crypto_hash::sha256(&bytes));
            if level == 0 {
                std::fs::write(dir.path().join("index.json"), &bytes)?;
            } else {
                std::fs::write(blobs.join(&hex_hash), &bytes)?;
                child_digest = format!("sha256:{hex_hash}");
            }
        }

        let mut layers = Vec::new();
        let mut seen = HashSet::new();
        let err = collect_oci_layout_layers(dir.path(), &mut layers, &mut seen).unwrap_err();
        assert!(format!("{err:#}").contains("maximum depth"), "unexpected error: {err:#}");
        Ok(())
    }

    #[test]
    fn docker_layer_extraction_fails_on_budget_truncation() -> Result<()> {
        let dir = tempdir()?;
        let layer_path = dir.path().join("layer.tar");
        {
            let mut tar = tar::Builder::new(File::create(&layer_path)?);
            append_bytes(&mut tar, "a.txt", b"0123456789")?;
            append_bytes(&mut tar, "b.txt", b"abcdefghij")?;
            tar.finish()?;
        }
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out)?;

        // Tight byte budget must fail strictly rather than silently dropping b.txt.
        let mut byte_budget =
            DockerExtractionBudget::new(12, 100, crate::limits::ResourceLimits::default());
        let err = extract_docker_filesystem(&layer_path, &out, &mut byte_budget).unwrap_err();
        assert!(
            format!("{err:#}").contains("max_bytes budget"),
            "unexpected byte budget error: {err:#}"
        );

        // Tight entry budget must fail strictly too.
        let mut entry_budget =
            DockerExtractionBudget::new(1024, 1, crate::limits::ResourceLimits::default());
        let err = extract_docker_filesystem(&layer_path, &out, &mut entry_budget).unwrap_err();
        assert!(
            format!("{err:#}").contains("max_entries budget"),
            "unexpected entry budget error: {err:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn oci_pull_blocks_ssrf_bearer_realm_and_redirect_targets() -> Result<()> {
        let server = MockServer::start().await;
        let http = build_oci_http_client(&server.uri(), false)?;

        // Case 1: Malicious WWW-Authenticate realm pointing to cloud metadata IP.
        Mock::given(method("GET"))
            .and(wiremock::matchers::path("/v2/org/app/manifests/ssrf-realm"))
            .respond_with(ResponseTemplate::new(401).insert_header(
                "WWW-Authenticate",
                r#"Bearer realm="http://169.254.169.254/latest/meta-data/",service="evil""#,
            ))
            .expect(1)
            .mount(&server)
            .await;
        let reference = OciReference::parse("ghcr.io/org/app:ssrf-realm")?;
        let err = oci_pull_layers(
            &http,
            &server.uri(),
            &reference,
            &RegistryAuth::Basic("user".into(), "pass".into()),
            &[IMAGE_LAYER_MEDIA_TYPE],
        )
        .err()
        .context("expected SSRF bearer realm to be rejected")?;
        assert!(
            format!("{err:#}").contains("refused") || format!("{err:#}").contains("blocked"),
            "unexpected error for SSRF realm: {err:#}"
        );

        // Case 2: Malicious 302 redirect pointing to internal IP.
        Mock::given(method("GET"))
            .and(wiremock::matchers::path("/v2/org/app/manifests/ssrf-redirect"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "https://169.254.169.254/latest/meta-data/"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let reference = OciReference::parse("ghcr.io/org/app:ssrf-redirect")?;
        let err = oci_pull_layers(
            &http,
            &server.uri(),
            &reference,
            &RegistryAuth::Anonymous,
            &[IMAGE_LAYER_MEDIA_TYPE],
        )
        .err()
        .context("expected SSRF redirect to be rejected")?;
        assert!(
            format!("{err:#}").contains("blocked internal/private IP"),
            "unexpected error for SSRF redirect: {err:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn oci_pull_enforces_download_byte_budget() -> Result<()> {
        let server = MockServer::start().await;
        let http = build_oci_http_client(&server.uri(), false)?;
        let blob = vec![b'A'; 64];
        let digest = format!("sha256:{}", hex::encode(crypto_hash::sha256(&blob)));
        Mock::given(method("GET"))
            .and(wiremock::matchers::path("/v2/org/app/manifests/oversized"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schemaVersion": 2,
                "layers": [{ "mediaType": IMAGE_LAYER_MEDIA_TYPE, "digest": digest }],
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(format!("/v2/org/app/blobs/{digest}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
            .expect(1)
            .mount(&server)
            .await;

        let reference = OciReference::parse("ghcr.io/org/app:oversized")?;
        let err = oci_pull_layers_with_limits(
            &http,
            &server.uri(),
            &reference,
            &RegistryAuth::Anonymous,
            &[IMAGE_LAYER_MEDIA_TYPE],
            false,
            16,
            Duration::from_secs(30),
        )
        .err()
        .context("expected oversized OCI layer to be rejected")?;
        assert!(
            format!("{err:#}").contains("exceeds maximum allowed size"),
            "unexpected budget error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn oci_realm_auth_is_scoped_to_trusted_origins_and_domains() -> Result<()> {
        let url = |s: &str| Url::parse(s).unwrap();

        // Same origin (including loopback HTTP in local tests) is allowed.
        assert!(should_send_realm_auth(
            &url("http://127.0.0.1:5000/token"),
            &url("http://127.0.0.1:5000"),
        ));
        assert!(should_send_realm_auth(&url("https://ghcr.io/token"), &url("https://ghcr.io"),));

        // Known cross-domain and shared organizational HTTPS pairs are allowed.
        assert!(should_send_realm_auth(
            &url("https://auth.docker.io/token"),
            &url("https://registry-1.docker.io"),
        ));
        assert!(should_send_realm_auth(
            &url("https://authn.nvidia.com/token"),
            &url("https://nvcr.io"),
        ));
        assert!(should_send_realm_auth(
            &url("https://sso.redhat.com/auth/realms/rhcc/protocol/redhat-docker-v2/auth"),
            &url("https://registry.redhat.io"),
        ));
        assert!(should_send_realm_auth(
            &url("https://gitlab.com/jwt/auth"),
            &url("https://registry.gitlab.com"),
        ));
        assert!(should_send_realm_auth(
            &url("https://auth.corp.example.com/token"),
            &url("https://registry.corp.example.com"),
        ));
        assert!(should_send_realm_auth(
            &url("https://auth.acme.co.uk/token"),
            &url("https://registry.acme.co.uk"),
        ));

        // Arbitrary cross-origin, multi-tenant, public-suffix, IP, and insecure pairs are rejected.
        assert!(!should_send_realm_auth(
            &url("https://attacker.evil.com/token"),
            &url("https://registry.example.com"),
        ));
        assert!(!should_send_realm_auth(
            &url("https://attacker.azurecr.io/oauth2/token"),
            &url("https://victim.azurecr.io"),
        ));
        assert!(!should_send_realm_auth(
            &url("https://attacker.co.uk/token"),
            &url("https://victim.co.uk"),
        ));
        assert!(!should_send_realm_auth(
            &url("https://198.51.100.2/token"),
            &url("https://198.51.100.1"),
        ));
        assert!(!should_send_realm_auth(
            &url("https://auth.example.com/token"),
            &url("http://registry.example.com"),
        ));
        assert!(!should_send_realm_auth(
            &url("http://auth.example.com/token"),
            &url("https://registry.example.com"),
        ));
        Ok(())
    }

    #[tokio::test]
    async fn docker_engine_version_response_is_size_bounded() -> Result<()> {
        let server = MockServer::start().await;
        let oversized = vec![b'x'; MAX_DOCKER_VERSION_BYTES + 1];
        Mock::given(method("GET"))
            .and(wiremock::matchers::path("/version"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(oversized))
            .expect(1)
            .mount(&server)
            .await;
        let err = DockerApiClient::connect_with_host(&server.uri())?
            .negotiate_version()
            .err()
            .context("expected oversized /version response to be rejected")?;
        assert!(
            format!("{err:#}").contains("exceeded maximum allowed size"),
            "unexpected /version error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn local_image_without_api_or_cli_leaves_no_partial_output() -> Result<()> {
        let dir = tempdir()?;
        let out = dir.path().join("out");
        let result = Docker::new().try_save_local_image_with_fallback(
            Err(anyhow!("daemon unavailable")),
            "local-test:latest",
            &out,
            false,
            |staging| {
                std::fs::write(staging.join("partial.tar"), b"partial CLI output")?;
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "docker CLI unavailable")
                    .into())
            },
        );
        assert!(format!("{:#}", result.unwrap_err()).contains("docker CLI unavailable"));
        assert!(!out.exists());
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    fn build_oci_layout_archive(path: &Path) -> Result<()> {
        let layer = build_layer_tar()?;
        let file = File::create(path)?;
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut layer_tar = tar::Builder::new(gz);
        append_bytes(
            &mut layer_tar,
            "app/secret.txt",
            // kingfisher:ignore (test fixture, not a real token)
            b"token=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\n",
        )?;
        let compressed_layer = layer_tar.into_inner()?.finish()?;

        let mut tar = tar::Builder::new(file);
        append_bytes(&mut tar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#)?;
        append_bytes(
            &mut tar,
            "manifest.json",
            br#"[{"Config":"blobs/sha256/config","Layers":["blobs/sha256/layer"]}]"#,
        )?;
        append_bytes(&mut tar, "blobs/sha256/config", br#"{}"#)?;
        append_bytes(&mut tar, "blobs/sha256/layer", &compressed_layer)?;
        append_bytes(&mut tar, "blobs/sha256/unused", &layer)?;
        tar.finish()?;
        Ok(())
    }

    fn build_pure_oci_archive(path: &Path) -> Result<()> {
        let file = File::create(path)?;
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut layer_tar = tar::Builder::new(gz);
        // The token is a scanner test fixture.
        let secret = b"token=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\n"; // kingfisher:ignore
        append_bytes(&mut layer_tar, "app/secret.txt", secret)?;
        let compressed_layer = layer_tar.into_inner()?.finish()?;

        let mut tar = tar::Builder::new(file);
        append_bytes(&mut tar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#)?;
        append_bytes(
            &mut tar,
            "index.json",
            br#"{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:manifest","platform":{"os":"linux","architecture":"amd64"}},{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:attestation","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest"}}]}"#,
        )?;
        append_bytes(
            &mut tar,
            "blobs/sha256/manifest",
            br#"{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:layer"}]}"#,
        )?;
        append_bytes(
            &mut tar,
            "blobs/sha256/attestation",
            br#"{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.in-toto+json","digest":"sha256:attestation-layer"}]}"#,
        )?;
        append_bytes(&mut tar, "blobs/sha256/layer", &compressed_layer)?;
        append_bytes(&mut tar, "blobs/sha256/attestation-layer", br#"{"predicate":{}}"#)?;
        tar.finish()?;
        Ok(())
    }

    #[test]
    fn save_archive_to_dir_extracts_docker_archive() -> Result<()> {
        let dir = tempdir()?;
        let archive = dir.path().join("image.tar");
        let out = dir.path().join("out");
        build_docker_archive(&archive, false)?;

        Docker::new().save_archive_to_dir(&archive, &out, false)?;

        assert!(out.join("app/secret.txt").exists());
        Ok(())
    }

    #[test]
    fn archive_scans_preserve_existing_and_previous_output_directories() -> Result<()> {
        let dir = tempdir()?;
        let archive = dir.path().join("image.tar");
        build_docker_archive(&archive, false)?;
        let clone_root = dir.path().join("scan output");
        let existing = clone_root.join(format!("docker_archive_{}", archive_dir_name(&archive)));
        std::fs::create_dir_all(&existing)?;
        std::fs::write(existing.join("caller.txt"), b"caller data")?;
        let resources = crate::limits::ResourceLimits::default();
        let first =
            save_docker_archives(std::slice::from_ref(&archive), &clone_root, false, resources)?;
        let second =
            save_docker_archives(std::slice::from_ref(&archive), &clone_root, false, resources)?;
        assert_ne!(first[0].0, second[0].0);
        for output in [first[0].0.as_path(), second[0].0.as_path()] {
            assert_ne!(output, existing);
            assert!(output.join("app/secret.txt").is_file());
        }
        assert_eq!(std::fs::read(existing.join("caller.txt"))?, b"caller data");
        Ok(())
    }

    #[test]
    fn save_archive_to_dir_extracts_gzipped_docker_archive() -> Result<()> {
        let dir = tempdir()?;
        let archive = dir.path().join("image.tar.gz");
        let out = dir.path().join("out");
        build_docker_archive(&archive, true)?;

        Docker::new().save_archive_to_dir(&archive, &out, false)?;

        assert!(out.join("app/secret.txt").exists());
        assert!(!out.join("image.decomp.tar").exists());
        Ok(())
    }

    #[test]
    fn save_archive_to_dir_extracts_oci_layout_archive() -> Result<()> {
        let dir = tempdir()?;
        let archive = dir.path().join("image.tar");
        let out = dir.path().join("out");
        build_oci_layout_archive(&archive)?;

        Docker::new().save_archive_to_dir(&archive, &out, false)?;

        assert!(out.join("app/secret.txt").exists());
        assert!(!out.join("blobs/sha256/layer").exists());
        Ok(())
    }

    #[test]
    fn save_archive_to_dir_extracts_pure_oci_archive() -> Result<()> {
        let dir = tempdir()?;
        let archive = dir.path().join("image.tar");
        let out = dir.path().join("out");
        build_pure_oci_archive(&archive)?;

        Docker::new().save_archive_to_dir(&archive, &out, false)?;

        assert!(out.join("app/secret.txt").exists());
        assert!(out.join("blobs/sha256/attestation-layer").exists());
        assert!(!out.join("blobs/sha256/layer").exists());
        Ok(())
    }
    #[test]
    fn docker_layout_restores_members_and_applies_duplicate_entries_in_order() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path().join("image!with delimiter");
        std::fs::create_dir_all(&root)?;
        let archive = root.join("image!backup.tar.gz");
        let out = root.join("output!directory");
        let mut layer = tar::Builder::new(Vec::new());
        append_bytes(&mut layer, "app/secret.txt", b"previous value")?;
        append_bytes(&mut layer, "app/secret.txt", b"current value")?;
        let layer_bytes = layer.into_inner()?;
        let gz = GzEncoder::new(File::create(&archive)?, Compression::default());
        let mut outer = tar::Builder::new(gz);
        append_bytes(&mut outer, "manifest.json", br#"[{"Layers":["abc/layer.tar"]}]"#)?;
        append_bytes(&mut outer, "abc/layer.tar", &layer_bytes)?;
        outer.into_inner()?.finish()?;

        Docker::new().save_archive_to_dir(&archive, &out, false)?;
        assert_eq!(std::fs::read(out.join("app/secret.txt"))?, b"current value");
        assert!(out.join("manifest.json").is_file());
        assert!(!out.join("abc/layer.tar").exists());
        assert!(!std::fs::read_dir(&out)?.any(|entry| entry.is_ok_and(|entry| {
            entry.file_name().to_string_lossy().starts_with(".kingfisher-docker-")
        })));
        Ok(())
    }

    #[test]
    fn parse_oci_digest_enforces_lowercase_algorithm_and_exact_hex_length() {
        let valid_256 = format!("sha256:{}", "a".repeat(64));
        assert_eq!(parse_oci_digest(&valid_256).unwrap(), ("sha256", "a".repeat(64).as_str()));
        let valid_512 = format!("sha512:{}", "0123456789abcdef".repeat(8));
        assert!(parse_oci_digest(&valid_512).is_ok());

        for bad in [
            "sha256:../../../etc/passwd",
            "sha256:short",
            &format!("sha256:{}", "A".repeat(64)),
            &format!("sha256:{}", "a".repeat(63)),
            &format!("sha256:{}", "a".repeat(65)),
            "md5:0123456789abcdef0123456789abcdef",
            "sha256:",
            "no-colon",
        ] {
            assert!(parse_oci_digest(bad).is_err(), "expected rejection for {bad:?}");
        }
    }
}

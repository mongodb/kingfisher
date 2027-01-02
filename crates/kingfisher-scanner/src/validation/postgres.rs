use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use kingfisher_core::hex;
use log::debug;
use percent_encoding::percent_decode_str;
use rustls::pki_types::ServerName;

use super::host_scheduler::{HostScheduler, TcpConnectError};
use super::http_client;
use super::http_validation::{
    PermanentDnsError, SSRF_BLOCKED_MESSAGE, SsrfBlockedError, resolve_host_addresses_sync,
};
use super::limits::effective_timeout;
use super::mongodb::{
    escape_scram_username, hmac_sha256, parse_scram_server_first_str, pbkdf2_hmac_sha256,
    verify_scram_server_final_str,
};
use super::raw::{DeadlineRef, DynStream, SyncStream, connect_rustls_stream, tls_client_config};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_POSTGRES_PORT: u16 = 5432;
const MAX_PG_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostgresSslMode {
    Disable,
    Prefer,
    Require,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostgresHost {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PostgresEndpoint {
    host: Option<PostgresHost>,
    hostaddr: Option<IpAddr>,
    port: u16,
}

#[derive(Default)]
struct ParsedHostSpec {
    host_slots: Vec<Option<PostgresHost>>,
    hostaddr_slots: Vec<Option<IpAddr>>,
    ports: Vec<u16>,
}

#[derive(Clone)]
pub struct PostgresConfig {
    hosts: Vec<PostgresHost>,
    hostaddrs: Vec<IpAddr>,
    ports: Vec<u16>,
    endpoints: Vec<PostgresEndpoint>,
    user: Option<String>,
    password: Option<String>,
    dbname: Option<String>,
    ssl_mode: PostgresSslMode,
    options: Option<String>,
    application_name: Option<String>,
}

impl std::fmt::Debug for PostgresConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresConfig").field("ssl_mode", &self.ssl_mode).finish_non_exhaustive()
    }
}

impl PostgresConfig {
    pub fn get_hosts(&self) -> &[PostgresHost] {
        &self.hosts
    }

    pub fn get_hostaddrs(&self) -> &[IpAddr] {
        &self.hostaddrs
    }

    pub fn get_ports(&self) -> &[u16] {
        &self.ports
    }

    pub fn get_dbname(&self) -> Option<&str> {
        self.dbname.as_deref()
    }

    pub fn get_ssl_mode(&self) -> PostgresSslMode {
        self.ssl_mode
    }

    pub fn ssl_mode(&mut self, mode: PostgresSslMode) {
        self.ssl_mode = mode;
    }
}

pub fn generate_postgres_cache_key(postgres_url: &str) -> String {
    format!("Postgres:{}", hex::encode(super::crypto_hash::sha1(postgres_url.as_bytes())))
}

pub fn parse_postgres_url(postgres_url: &str) -> Result<PostgresConfig> {
    parse_postgres_url_inner(postgres_url, true)
}

/// Structural PostgreSQL URI / libpq connection-string check for secret detection.
///
/// Unlike [`parse_postgres_url`], which stays strict on `tokio-postgres`-compatible
/// `sslmode` values (`disable`, `prefer`, `require`) and connection parameters before
/// live validation, detection accepts standard libpq `sslmode` values (such as
/// `verify-ca`, `verify-full`, `allow`, and case-insensitive variants) as well as
/// driver/ORM query options on URI-form strings so valid credentials are not suppressed.
pub fn looks_like_postgres_uri(postgres_url: &str) -> bool {
    parse_postgres_url_inner(postgres_url, false).is_ok()
}

fn parse_postgres_url_inner(
    postgres_url: &str,
    strict_driver_options: bool,
) -> Result<PostgresConfig> {
    let trimmed = postgres_url.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Postgres URL is empty"));
    }

    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower
        .starts_with("postgres://")
        .then(|| &trimmed["postgres://".len()..])
        .or_else(|| lower.starts_with("postgresql://").then(|| &trimmed["postgresql://".len()..]))
        .or_else(|| lower.starts_with("postgis://").then(|| &trimmed["postgis://".len()..]))
    {
        parse_postgres_uri(rest, strict_driver_options)
    } else {
        parse_libpq_kv(trimmed, strict_driver_options)
    }
}

fn parse_ssl_mode(val: &str, strict_driver_options: bool) -> Result<PostgresSslMode> {
    if strict_driver_options {
        return match val {
            "disable" => Ok(PostgresSslMode::Disable),
            "prefer" => Ok(PostgresSslMode::Prefer),
            "require" => Ok(PostgresSslMode::Require),
            other => Err(anyhow!("invalid Postgres sslmode: {other}")),
        };
    }

    match val.to_ascii_lowercase().as_str() {
        "disable" => Ok(PostgresSslMode::Disable),
        "allow" | "prefer" => Ok(PostgresSslMode::Prefer),
        "require" | "verify-ca" | "verify-full" => Ok(PostgresSslMode::Require),
        other => Err(anyhow!("invalid Postgres sslmode: {other}")),
    }
}

fn parse_host_entry(raw: &str) -> PostgresHost {
    #[cfg(unix)]
    if raw.starts_with('/') {
        return PostgresHost::Unix(PathBuf::from(raw));
    }
    PostgresHost::Tcp(raw.to_string())
}

fn finalize_endpoints(cfg: &mut PostgresConfig, spec: ParsedHostSpec) -> Result<()> {
    if !spec.host_slots.is_empty()
        && !spec.hostaddr_slots.is_empty()
        && spec.host_slots.len() != spec.hostaddr_slots.len()
    {
        return Err(anyhow!(
            "Postgres host count ({}) does not match hostaddr count ({})",
            spec.host_slots.len(),
            spec.hostaddr_slots.len()
        ));
    }

    let count = spec.host_slots.len().max(spec.hostaddr_slots.len());
    if count > 0 && spec.ports.len() > 1 && spec.ports.len() != count {
        return Err(anyhow!(
            "Postgres port count ({}) does not match host count ({count})",
            spec.ports.len()
        ));
    }

    let mut endpoints = Vec::with_capacity(count);
    for idx in 0..count {
        let host = spec.host_slots.get(idx).cloned().flatten();
        let hostaddr = spec.hostaddr_slots.get(idx).copied().flatten();
        let port = if spec.ports.len() == 1 {
            spec.ports[0]
        } else {
            spec.ports.get(idx).copied().unwrap_or(DEFAULT_POSTGRES_PORT)
        };
        endpoints.push(PostgresEndpoint { host, hostaddr, port });
    }

    cfg.hosts = spec.host_slots.into_iter().flatten().collect();
    cfg.hostaddrs = spec.hostaddr_slots.into_iter().flatten().collect();
    cfg.ports = spec.ports;
    cfg.endpoints = endpoints;
    Ok(())
}

fn parse_postgres_uri(rest: &str, strict_driver_options: bool) -> Result<PostgresConfig> {
    // Strip optional fragment.
    let without_frag = rest.split_once('#').map(|(a, _)| a).unwrap_or(rest);
    let (before_query, query) =
        without_frag.split_once('?').map(|(a, b)| (a, Some(b))).unwrap_or((without_frag, None));

    let (authority, path) =
        before_query.split_once('/').map(|(a, b)| (a, Some(b))).unwrap_or((before_query, None));

    let (userinfo, host_spec) = match authority.rfind('@') {
        Some(idx) => (Some(&authority[..idx]), &authority[idx + 1..]),
        None => (None, authority),
    };

    let mut cfg = PostgresConfig {
        hosts: Vec::new(),
        hostaddrs: Vec::new(),
        ports: Vec::new(),
        endpoints: Vec::new(),
        user: None,
        password: None,
        dbname: None,
        ssl_mode: PostgresSslMode::Prefer,
        options: None,
        application_name: None,
    };
    let mut spec = ParsedHostSpec::default();

    if let Some(ui) = userinfo {
        let (u, p) = match ui.split_once(':') {
            Some((u, p)) => (u, Some(p)),
            None => (ui, None),
        };
        if !u.is_empty() {
            cfg.user = Some(percent_decode_str(u).decode_utf8_lossy().into_owned());
        }
        if let Some(pass) = p {
            cfg.password = Some(percent_decode_str(pass).decode_utf8_lossy().into_owned());
        }
    }

    if !host_spec.is_empty() {
        let parts: Vec<&str> = host_spec.split(',').collect();
        if parts.len() == 1 {
            let (host_raw, port_opt) = split_host_port(parts[0])?;
            let decoded = percent_decode_str(host_raw).decode_utf8_lossy().into_owned();
            if !decoded.is_empty() {
                spec.host_slots.push(Some(parse_host_entry(&decoded)));
                spec.ports.push(port_opt.unwrap_or(DEFAULT_POSTGRES_PORT));
            } else if let Some(p) = port_opt {
                spec.ports.push(p);
            }
        } else {
            for part in parts {
                let (host_raw, port_opt) = split_host_port(part)?;
                let decoded = percent_decode_str(host_raw).decode_utf8_lossy().into_owned();
                if decoded.is_empty() {
                    spec.host_slots.push(None);
                } else {
                    spec.host_slots.push(Some(parse_host_entry(&decoded)));
                }
                spec.ports.push(port_opt.unwrap_or(DEFAULT_POSTGRES_PORT));
            }
        }
    }

    if let Some(db) = path
        && !db.is_empty()
    {
        cfg.dbname = Some(percent_decode_str(db).decode_utf8_lossy().into_owned());
    }

    if let Some(q) = query {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| anyhow!("invalid Postgres query parameter: {pair}"))?;
            let key = percent_decode_str(k).decode_utf8_lossy().into_owned();
            let val = percent_decode_str(v).decode_utf8_lossy().into_owned();
            apply_kv_param(&mut cfg, &mut spec, &key, &val, strict_driver_options, true)?;
        }
    }

    finalize_endpoints(&mut cfg, spec)?;
    Ok(cfg)
}

fn split_host_port(part: &str) -> Result<(&str, Option<u16>)> {
    if let Some(after_open) = part.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("unclosed IPv6 bracket in Postgres host: {part}"))?;
        let host = &after_open[..close];
        let rest = &after_open[close + 1..];
        if rest.is_empty() {
            Ok((host, None))
        } else if let Some(port_str) = rest.strip_prefix(':') {
            if port_str.is_empty() {
                Ok((host, None))
            } else {
                let port = port_str
                    .parse::<u16>()
                    .map_err(|_| anyhow!("invalid Postgres port: {port_str}"))?;
                Ok((host, Some(port)))
            }
        } else {
            Err(anyhow!("invalid trailing characters after IPv6 host: {part}"))
        }
    } else if let Some((host, port_str)) = part.rsplit_once(':') {
        if port_str.is_empty() {
            Ok((host, None))
        } else {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid Postgres port: {port_str}"))?;
            Ok((host, Some(port)))
        }
    } else {
        Ok((part, None))
    }
}

fn parse_libpq_kv(input: &str, strict_driver_options: bool) -> Result<PostgresConfig> {
    let mut cfg = PostgresConfig {
        hosts: Vec::new(),
        hostaddrs: Vec::new(),
        ports: Vec::new(),
        endpoints: Vec::new(),
        user: None,
        password: None,
        dbname: None,
        ssl_mode: PostgresSslMode::Prefer,
        options: None,
        application_name: None,
    };
    let mut spec = ParsedHostSpec::default();

    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut count = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &input[k_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if key.is_empty() || i >= bytes.len() || bytes[i] != b'=' {
            return Err(anyhow!("Failed to parse Postgres connection string"));
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'\'' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    let ch = input[i..].chars().next().ok_or_else(|| anyhow!("invalid UTF-8"))?;
                    s.push(ch);
                    i += ch.len_utf8();
                } else if bytes[i] == b'\'' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let ch = input[i..].chars().next().ok_or_else(|| anyhow!("invalid UTF-8"))?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(anyhow!("unterminated quote in Postgres connection string"));
            }
            s
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            input[v_start..i].to_string()
        };

        apply_kv_param(&mut cfg, &mut spec, key, &val, strict_driver_options, false)?;
        count += 1;
    }

    if count == 0 {
        return Err(anyhow!("Failed to parse Postgres URL: no parameters found"));
    }
    finalize_endpoints(&mut cfg, spec)?;
    Ok(cfg)
}

fn apply_kv_param(
    cfg: &mut PostgresConfig,
    spec: &mut ParsedHostSpec,
    key: &str,
    val: &str,
    strict_driver_options: bool,
    is_uri: bool,
) -> Result<()> {
    match key {
        "host" => {
            spec.host_slots.clear();
            if !val.is_empty() {
                for h in val.split(',') {
                    if h.is_empty() {
                        spec.host_slots.push(None);
                    } else {
                        spec.host_slots.push(Some(parse_host_entry(h)));
                    }
                }
            }
        }
        "hostaddr" => {
            spec.hostaddr_slots.clear();
            if !val.is_empty() {
                for a in val.split(',') {
                    if a.is_empty() {
                        spec.hostaddr_slots.push(None);
                    } else {
                        let ip = a
                            .parse::<IpAddr>()
                            .map_err(|_| anyhow!("invalid Postgres hostaddr IP address: {a}"))?;
                        spec.hostaddr_slots.push(Some(ip));
                    }
                }
            }
        }
        "port" => {
            spec.ports.clear();
            if !val.is_empty() {
                for p in val.split(',') {
                    if p.is_empty() {
                        spec.ports.push(DEFAULT_POSTGRES_PORT);
                    } else {
                        let port =
                            p.parse::<u16>().map_err(|_| anyhow!("invalid Postgres port: {p}"))?;
                        spec.ports.push(port);
                    }
                }
            }
        }
        "user" => cfg.user = Some(val.to_string()),
        "password" => cfg.password = Some(val.to_string()),
        "dbname" => cfg.dbname = Some(val.to_string()),
        "sslmode" => cfg.ssl_mode = parse_ssl_mode(val, strict_driver_options)?,
        "options" => cfg.options = Some(val.to_string()),
        "application_name" => cfg.application_name = Some(val.to_string()),
        // Recognized libpq parameters that do not affect validation semantics.
        "connect_timeout"
        | "target_session_attrs"
        | "channel_binding"
        | "sslrootcert"
        | "sslcert"
        | "sslkey"
        | "sslpassword"
        | "sslcompression"
        | "sslnegotiation"
        | "gssencmode"
        | "krbsrvname"
        | "service"
        | "passfile"
        | "keepalives"
        | "keepalives_idle"
        | "keepalives_interval"
        | "keepalives_count"
        | "tcp_user_timeout"
        | "load_balance_hosts"
        | "client_encoding"
        | "fallback_application_name" => {}
        _ if !strict_driver_options && is_uri => {}
        other => return Err(anyhow!("unknown Postgres connection parameter: {other}")),
    }
    Ok(())
}

/// Validate a Postgres connection URL.
pub async fn validate_postgres(
    postgres_url: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, Vec<String>)> {
    let postgres_url = postgres_url.to_string();
    http_client::spawn_blocking_future(move || {
        validate_postgres_sync(&postgres_url, lax_tls, allow_internal_ips)
    })
    .await
}

/// Synchronous counterpart to [`validate_postgres`].
#[doc(hidden)]
pub fn validate_postgres_sync(
    postgres_url: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, Vec<String>)> {
    validate_postgres_with_scheduler_sync(postgres_url, lax_tls, allow_internal_ips, None)
}

pub(crate) fn validate_postgres_with_scheduler_sync(
    postgres_url: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<(bool, Vec<String>)> {
    let cfg = parse_postgres_url(postgres_url)?;

    if has_any_local_host(&cfg) {
        debug!("Skipping Postgres validation: host is localhost/loopback or unix socket");
        return Ok((false, vec!["skipped localhost/loopback host".into()]));
    }

    // SSRF gate: resolve and pin every configured host *before* consulting the
    // host scheduler or dialing TCP so multi-host private targets are never
    // masked by an open circuit breaker and cannot rebind between check and dial.
    let targets = match resolve_config_hosts(&cfg, allow_internal_ips, host_scheduler) {
        Ok(targets) => targets,
        Err(ResolveConfigHostsError::SsrfBlocked(e)) => {
            debug!("Skipping Postgres validation: {e}");
            return Ok((false, vec![SSRF_BLOCKED_MESSAGE.into()]));
        }
        Err(ResolveConfigHostsError::Connect(e)) => return Err(e),
    };

    let original_mode = cfg.get_ssl_mode();

    check_postgres_db_connection(cfg, original_mode, lax_tls, &targets, host_scheduler)
}

struct ResolvedPgTarget {
    dial_host: String,
    tls_server_name: String,
    port: u16,
    addrs: Vec<SocketAddr>,
}

enum ResolveConfigHostsError {
    SsrfBlocked(String),
    Connect(anyhow::Error),
}

/// Run the shared SSRF gate over every host/port pair the driver would dial and
/// return pinned `SocketAddr` targets.
///
/// Fails closed: an empty host list, Unix socket target, or *any* host resolving
/// to a blocked IP refuses the entire URI.
fn resolve_config_hosts(
    cfg: &PostgresConfig,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> std::result::Result<Vec<ResolvedPgTarget>, ResolveConfigHostsError> {
    if cfg.endpoints.is_empty() {
        return Err(ResolveConfigHostsError::SsrfBlocked(
            "Postgres URL resolved to no hosts".to_string(),
        ));
    }

    let mut targets = Vec::with_capacity(cfg.endpoints.len());
    let mut first_dns_err: Option<anyhow::Error> = None;

    for endpoint in &cfg.endpoints {
        let port = endpoint.port;
        if let Some(ip) = endpoint.hostaddr {
            let dial_host = ip.to_string();
            let tls_server_name = match &endpoint.host {
                Some(PostgresHost::Tcp(h)) => h.clone(),
                _ => dial_host.clone(),
            };
            match resolve_host_addresses_sync(&dial_host, port, allow_internal_ips) {
                Ok(addrs) => {
                    targets.push(ResolvedPgTarget { dial_host, tls_server_name, port, addrs });
                }
                Err(e) if e.downcast_ref::<SsrfBlockedError>().is_some() => {
                    return Err(ResolveConfigHostsError::SsrfBlocked(e.to_string()));
                }
                Err(e) => {
                    if first_dns_err.is_none() {
                        first_dns_err = Some(anyhow!(
                            "Postgres hostaddr validation failed for {dial_host}:{port}: {e}"
                        ));
                    }
                }
            }
            continue;
        }

        match &endpoint.host {
            None => {
                return Err(ResolveConfigHostsError::SsrfBlocked(
                    "refusing default/local Postgres host entry".to_string(),
                ));
            }
            #[cfg(unix)]
            Some(PostgresHost::Unix(path)) => {
                return Err(ResolveConfigHostsError::SsrfBlocked(format!(
                    "refusing unix-socket Postgres target: {}",
                    path.display()
                )));
            }
            Some(PostgresHost::Tcp(host)) => {
                match resolve_host_addresses_sync(host, port, allow_internal_ips) {
                    Ok(addrs) => {
                        targets.push(ResolvedPgTarget {
                            dial_host: host.clone(),
                            tls_server_name: host.clone(),
                            port,
                            addrs,
                        });
                    }
                    Err(e) if e.downcast_ref::<SsrfBlockedError>().is_some() => {
                        return Err(ResolveConfigHostsError::SsrfBlocked(e.to_string()));
                    }
                    Err(e) if e.downcast_ref::<PermanentDnsError>().is_some() => {
                        if let Some(scheduler) = host_scheduler {
                            scheduler.record_host_port_connect_failure(host, port);
                        }
                        if first_dns_err.is_none() {
                            first_dns_err = Some(anyhow::Error::new(TcpConnectError(format!(
                                "Postgres DNS resolution failed for {host}:{port}: {e}"
                            ))));
                        }
                    }
                    Err(e) => {
                        if first_dns_err.is_none() {
                            first_dns_err = Some(anyhow!(
                                "Postgres DNS resolution failed for {host}:{port}: {e}"
                            ));
                        }
                    }
                }
            }
        }
    }

    if targets.is_empty() {
        return Err(ResolveConfigHostsError::Connect(
            first_dns_err.unwrap_or_else(|| anyhow!("Postgres DNS resolution failed")),
        ));
    }

    Ok(targets)
}

fn has_any_local_host(cfg: &PostgresConfig) -> bool {
    cfg.endpoints.iter().any(|endpoint| {
        if let Some(ip) = endpoint.hostaddr {
            return is_local_ip(ip);
        }
        match &endpoint.host {
            None => true,
            #[cfg(unix)]
            Some(PostgresHost::Unix(_)) => true,
            Some(PostgresHost::Tcp(s)) => is_local_tcp_host(s),
        }
    })
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_unicast_link_local(),
    }
}

fn is_local_tcp_host(s: &str) -> bool {
    let host = s.trim_matches(|c| c == '[' || c == ']');

    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_local_ip(ip);
    }

    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower.starts_with("localhost.")
        || lower == "localhost6"
        || lower.starts_with("localhost6.")
}

#[derive(Debug)]
struct PgTimeoutError;

impl std::fmt::Display for PgTimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Postgres operation timed out")
    }
}

impl std::error::Error for PgTimeoutError {}

fn is_pg_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.is::<PgTimeoutError>()
            || cause.downcast_ref::<std::io::Error>().is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                )
            })
    })
}

fn remaining_deadline(deadline: Option<Instant>) -> Result<Option<Duration>> {
    match deadline {
        Some(end) => {
            let rem = end.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(anyhow::Error::new(PgTimeoutError));
            }
            Ok(Some(rem))
        }
        None => Ok(None),
    }
}

/// Lightweight PostgreSQL v3 wire-protocol client used by validation and access-map.
#[doc(hidden)]
pub struct PostgresClient {
    stream: Option<DynStream>,
    /// Stored per-operation I/O timeout in milliseconds (0 = none).
    io_timeout_ms: AtomicU64,
}

impl PostgresClient {
    pub async fn connect(cfg: &PostgresConfig, lax_tls: bool) -> Result<Self> {
        let cfg = cfg.clone();
        http_client::spawn_blocking_future(move || Self::connect_sync(&cfg, lax_tls)).await
    }

    pub fn connect_sync(cfg: &PostgresConfig, lax_tls: bool) -> Result<Self> {
        Self::connect_with_state(cfg, lax_tls, None, None)
    }

    pub fn set_io_timeout(&self, timeout: Option<Duration>) {
        let ms =
            timeout.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)).unwrap_or(0);
        self.io_timeout_ms.store(ms, Ordering::Relaxed);
        if let Some(stream) = &self.stream {
            stream.set_io_timeout(timeout);
        }
    }

    fn current_io_deadline(&self) -> Option<Instant> {
        let ms = self.io_timeout_ms.load(Ordering::Relaxed);
        if ms == 0 {
            return None;
        }
        effective_timeout(Duration::from_millis(ms)).map(|d| Instant::now() + d)
    }

    fn connect_with_state(
        cfg: &PostgresConfig,
        lax_tls: bool,
        deadline: Option<Instant>,
        tcp_connected: Option<&AtomicBool>,
    ) -> Result<Self> {
        if cfg.endpoints.is_empty() {
            return Err(anyhow!("Postgres configuration contains no hosts"));
        }
        let mut last_err = None;

        for endpoint in &cfg.endpoints {
            let port = endpoint.port;
            if let Some(ip) = endpoint.hostaddr {
                let dial_host = ip.to_string();
                let tls_server_name = match &endpoint.host {
                    Some(PostgresHost::Tcp(h)) => h.as_str(),
                    _ => dial_host.as_str(),
                };
                let pinned = [SocketAddr::new(ip, port)];
                match Self::connect_host(
                    &dial_host,
                    tls_server_name,
                    port,
                    Some(&pinned),
                    cfg,
                    lax_tls,
                    deadline,
                    tcp_connected,
                ) {
                    Ok(client) => return Ok(client),
                    Err(e) => last_err = Some(e),
                }
                continue;
            }

            match &endpoint.host {
                None => {
                    last_err =
                        Some(anyhow!("empty Postgres host entry (local default not supported)"));
                }
                #[cfg(unix)]
                Some(PostgresHost::Unix(path)) => {
                    last_err = Some(anyhow!(
                        "Unix-socket Postgres connections are not supported: {}",
                        path.display()
                    ));
                }
                Some(PostgresHost::Tcp(host_str)) => {
                    match Self::connect_host(
                        host_str,
                        host_str,
                        port,
                        None,
                        cfg,
                        lax_tls,
                        deadline,
                        tcp_connected,
                    ) {
                        Ok(client) => return Ok(client),
                        Err(e) => last_err = Some(e),
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow!("Postgres connection failed")))
    }

    #[allow(clippy::too_many_arguments)]
    fn connect_host(
        dial_host: &str,
        tls_server_name: &str,
        port: u16,
        pinned_addrs: Option<&[SocketAddr]>,
        cfg: &PostgresConfig,
        lax_tls: bool,
        deadline: Option<Instant>,
        tcp_connected: Option<&AtomicBool>,
    ) -> Result<Self> {
        let resolved_owned;
        let addrs: &[SocketAddr] = match pinned_addrs {
            Some(addrs) => addrs,
            None => {
                resolved_owned = (dial_host, port)
                    .to_socket_addrs()
                    .map_err(|e| {
                        anyhow::Error::new(TcpConnectError(format!("TCP resolve failed: {e}")))
                    })?
                    .collect::<Vec<_>>();
                &resolved_owned
            }
        };
        let connect_budget = remaining_deadline(deadline)?;
        let mut tcp =
            http_client::connect_tcp_with_timeout(addrs, connect_budget).map_err(|e| {
                if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
                {
                    anyhow::Error::new(PgTimeoutError)
                } else {
                    anyhow::Error::new(TcpConnectError(format!("TCP connect failed: {e}")))
                }
            })?;
        if let Some(flag) = tcp_connected {
            flag.store(true, Ordering::Release);
        }
        tcp.set_io_timeout(remaining_deadline(deadline)?);

        let mut peer_cert_hash: Option<Vec<u8>> = None;
        let mut stream: DynStream = if cfg.ssl_mode != PostgresSslMode::Disable {
            // PostgreSQL SSLRequest: length 8, request code 80877103 (0x04d2162f).
            tcp.write_all(&[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F])
                .context("SSLRequest write failed")?;
            tcp.flush().context("SSLRequest flush failed")?;

            let mut reply = [0u8; 1];
            tcp.read_exact(&mut reply).context("SSLRequest response read failed")?;

            match reply[0] {
                b'S' => {
                    tcp.set_io_timeout(remaining_deadline(deadline)?);
                    let tls_cfg = tls_client_config(lax_tls)?;
                    let server_name = ServerName::try_from(tls_server_name.to_string())
                        .map_err(|_| anyhow!("invalid TLS server name: {tls_server_name}"))?;
                    let tls = connect_rustls_stream(tls_cfg, server_name, tcp, deadline)
                        .context("Postgres TLS handshake failed")?;
                    if let Some(cert) = tls.conn.peer_certificates().and_then(|c| c.first()) {
                        peer_cert_hash = tls_server_end_point_hash(cert.as_ref());
                    }
                    Box::new(tls)
                }
                b'N' => {
                    if cfg.ssl_mode == PostgresSslMode::Require {
                        return Err(anyhow!(
                            "Postgres SSL required, but server does not support SSL"
                        ));
                    }
                    Box::new(tcp)
                }
                other => {
                    return Err(anyhow!(
                        "unexpected SSLRequest reply byte from Postgres server: 0x{other:02x}"
                    ));
                }
            }
        } else {
            Box::new(tcp)
        };

        stream.set_io_timeout(remaining_deadline(deadline)?);

        // Build and send StartupMessage (protocol v3.0).
        let user = cfg.user.as_deref().unwrap_or("");
        let mut startup_body = Vec::with_capacity(64);
        startup_body.extend_from_slice(&0x0003_0000u32.to_be_bytes());
        push_kv(&mut startup_body, "user", user);
        if let Some(db) = cfg.dbname.as_deref()
            && !db.is_empty()
        {
            push_kv(&mut startup_body, "database", db);
        }
        if let Some(opts) = cfg.options.as_deref()
            && !opts.is_empty()
        {
            push_kv(&mut startup_body, "options", opts);
        }
        if let Some(app) = cfg.application_name.as_deref()
            && !app.is_empty()
        {
            push_kv(&mut startup_body, "application_name", app);
        }
        startup_body.push(0);

        let total_len = u32::try_from(4 + startup_body.len())
            .map_err(|_| anyhow!("StartupMessage too large"))?;
        {
            let mut bounded = DeadlineRef::new(&mut *stream, deadline);
            bounded.write_all(&total_len.to_be_bytes())?;
            bounded.write_all(&startup_body)?;
            bounded.flush()?;
        }

        let password = cfg.password.as_deref().unwrap_or("");

        // Authentication and startup exchange until ReadyForQuery ('Z').
        const MAX_PG_STARTUP_MESSAGES: usize = 1_024;
        let mut startup_messages = 0usize;
        loop {
            startup_messages += 1;
            if startup_messages > MAX_PG_STARTUP_MESSAGES {
                return Err(anyhow!(
                    "Postgres startup exceeded {MAX_PG_STARTUP_MESSAGES} message limit"
                ));
            }
            let mut bounded = DeadlineRef::new(&mut *stream, deadline);
            let (tag, body) = read_pg_message(&mut bounded)?;
            match tag {
                b'R' => {
                    if body.len() < 4 {
                        return Err(anyhow!("truncated Postgres Authentication message"));
                    }
                    let auth_type = u32::from_be_bytes(body[..4].try_into().expect("4 bytes"));
                    match auth_type {
                        0 => {} // AuthenticationOk
                        3 => {
                            // CleartextPassword
                            let mut payload = password.as_bytes().to_vec();
                            payload.push(0);
                            write_pg_message(&mut bounded, b'p', &payload)?;
                        }
                        5 => {
                            // MD5Password
                            if body.len() < 8 {
                                return Err(anyhow!("truncated Postgres MD5 salt"));
                            }
                            let salt = &body[4..8];
                            let inner_hex = hex::encode(super::crypto_hash::md5_parts(&[
                                password.as_bytes(),
                                user.as_bytes(),
                            ]));
                            let outer =
                                super::crypto_hash::md5_parts(&[inner_hex.as_bytes(), salt]);
                            let mut payload = format!("md5{}", hex::encode(outer)).into_bytes();
                            payload.push(0);
                            write_pg_message(&mut bounded, b'p', &payload)?;
                        }
                        10 => {
                            // SASL (SCRAM-SHA-256 / SCRAM-SHA-256-PLUS)
                            pg_auth_scram(
                                &mut bounded,
                                &body[4..],
                                user,
                                password,
                                peer_cert_hash.as_deref(),
                            )?;
                        }
                        other => {
                            return Err(anyhow!(
                                "unsupported Postgres authentication method: {other}"
                            ));
                        }
                    }
                }
                b'E' => return Err(parse_pg_error(&body)),
                b'Z' => {
                    return Ok(Self { stream: Some(stream), io_timeout_ms: AtomicU64::new(0) });
                }
                b'S' | b'K' | b'N' => {} // ParameterStatus, BackendKeyData, NoticeResponse
                _ => {}
            }
        }
    }

    pub async fn batch_execute(&mut self, sql: &str) -> Result<()> {
        let Some(stream) = self.stream.take() else {
            return Err(anyhow!("Postgres connection is closed or unavailable"));
        };
        let mut temp = Self {
            stream: Some(stream),
            io_timeout_ms: AtomicU64::new(self.io_timeout_ms.load(Ordering::Relaxed)),
        };
        let sql = sql.to_owned();
        let (temp, result) = http_client::spawn_blocking_future(move || {
            let result = temp.batch_execute_sync(&sql);
            (temp, result)
        })
        .await;
        self.stream = temp.stream;
        result
    }

    pub fn batch_execute_sync(&mut self, sql: &str) -> Result<()> {
        let _ = self.simple_query_sync(sql)?;
        Ok(())
    }

    pub async fn query(&mut self, sql: &str, params: &[&str]) -> Result<Vec<Vec<Option<String>>>> {
        let Some(stream) = self.stream.take() else {
            return Err(anyhow!("Postgres connection is closed or unavailable"));
        };
        let mut temp = Self {
            stream: Some(stream),
            io_timeout_ms: AtomicU64::new(self.io_timeout_ms.load(Ordering::Relaxed)),
        };
        let sql = sql.to_owned();
        let params: Vec<String> = params.iter().map(|s| (*s).to_owned()).collect();
        let (temp, result) = http_client::spawn_blocking_future(move || {
            let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
            let result = temp.query_sync(&sql, &param_refs);
            (temp, result)
        })
        .await;
        self.stream = temp.stream;
        result
    }

    pub fn query_sync(&mut self, sql: &str, params: &[&str]) -> Result<Vec<Vec<Option<String>>>> {
        if params.is_empty() {
            return self.simple_query_sync(sql);
        }
        self.extended_query_sync(sql, params)
    }

    pub async fn query_one(&mut self, sql: &str, params: &[&str]) -> Result<Vec<Option<String>>> {
        let mut rows = self.query(sql, params).await?;
        if rows.is_empty() {
            return Err(anyhow!("Postgres query returned no rows"));
        }
        Ok(rows.remove(0))
    }

    pub fn query_one_sync(&mut self, sql: &str, params: &[&str]) -> Result<Vec<Option<String>>> {
        let mut rows = self.query_sync(sql, params)?;
        if rows.is_empty() {
            return Err(anyhow!("Postgres query returned no rows"));
        }
        Ok(rows.remove(0))
    }

    fn simple_query_sync(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>> {
        let deadline = self.current_io_deadline();
        let stream = self
            .stream
            .as_deref_mut()
            .ok_or_else(|| anyhow!("Postgres connection is closed or unavailable"))?;
        let mut bounded = DeadlineRef::new(stream, deadline);
        let mut payload = sql.as_bytes().to_vec();
        payload.push(0);
        write_pg_message(&mut bounded, b'Q', &payload)?;
        read_query_results_from_stream(&mut bounded)
    }

    fn extended_query_sync(
        &mut self,
        sql: &str,
        params: &[&str],
    ) -> Result<Vec<Vec<Option<String>>>> {
        let deadline = self.current_io_deadline();
        let stream = self
            .stream
            .as_deref_mut()
            .ok_or_else(|| anyhow!("Postgres connection is closed or unavailable"))?;
        let mut bounded = DeadlineRef::new(stream, deadline);
        // Parse unnamed statement ""
        let mut parse = Vec::with_capacity(sql.len() + 4);
        parse.push(0); // statement name ""
        parse.extend_from_slice(sql.as_bytes());
        parse.push(0);
        parse.extend_from_slice(&0u16.to_be_bytes()); // let server infer parameter types
        write_pg_message_unflushed(&mut bounded, b'P', &parse)?;

        // Bind unnamed portal "" -> unnamed statement ""
        let mut bind = Vec::new();
        bind.push(0); // portal ""
        bind.push(0); // statement ""
        bind.extend_from_slice(&0u16.to_be_bytes()); // param format codes: default text
        let param_count =
            u16::try_from(params.len()).map_err(|_| anyhow!("too many Postgres parameters"))?;
        bind.extend_from_slice(&param_count.to_be_bytes());
        for p in params {
            let len =
                i32::try_from(p.len()).map_err(|_| anyhow!("Postgres parameter too large"))?;
            bind.extend_from_slice(&len.to_be_bytes());
            bind.extend_from_slice(p.as_bytes());
        }
        bind.extend_from_slice(&0u16.to_be_bytes()); // result format codes: default text
        write_pg_message_unflushed(&mut bounded, b'B', &bind)?;

        // Execute unnamed portal "" with unlimited rows (0)
        write_pg_message_unflushed(&mut bounded, b'E', &[0, 0, 0, 0, 0])?;

        // Sync
        write_pg_message(&mut bounded, b'S', &[])?;

        read_query_results_from_stream(&mut bounded)
    }

    pub async fn close(self) {
        http_client::spawn_blocking_future(move || self.close_sync()).await;
    }

    pub fn close_sync(mut self) {
        if let Some(mut stream) = self.stream.take() {
            stream.set_write_timeout_raw(Some(Duration::from_millis(100)));
            let _ = write_pg_message(&mut *stream, b'X', &[]);
            stream.shutdown_both();
        }
    }
}

fn read_query_results_from_stream<R: Read + ?Sized>(
    stream: &mut R,
) -> Result<Vec<Vec<Option<String>>>> {
    const MAX_PG_QUERY_ROWS: usize = 100_000;
    const MAX_PG_QUERY_BYTES: usize = 16 * 1024 * 1024;
    const MAX_PG_IGNORED_MESSAGES: usize = 1_024;

    let mut rows = Vec::new();
    let mut total_bytes = 0usize;
    let mut ignored_messages = 0usize;
    let mut err: Option<anyhow::Error> = None;

    loop {
        let (tag, body) = read_pg_message(stream)?;
        match tag {
            b'D' => {
                if rows.len() >= MAX_PG_QUERY_ROWS {
                    return Err(anyhow!(
                        "Postgres query result exceeded {MAX_PG_QUERY_ROWS} row limit"
                    ));
                }
                total_bytes = total_bytes.saturating_add(body.len());
                if total_bytes > MAX_PG_QUERY_BYTES {
                    return Err(anyhow!(
                        "Postgres query result exceeded {MAX_PG_QUERY_BYTES} byte limit"
                    ));
                }
                rows.push(parse_data_row(&body)?);
            }
            b'E' => {
                if err.is_none() {
                    err = Some(parse_pg_error(&body));
                }
            }
            b'Z' => break,
            _ => {
                ignored_messages += 1;
                if ignored_messages > MAX_PG_IGNORED_MESSAGES {
                    return Err(anyhow!(
                        "Postgres query exceeded {MAX_PG_IGNORED_MESSAGES} non-row message limit"
                    ));
                }
            }
        }
    }

    match err {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

/// Read a DER TLV element `(tag, content, rest)`.
fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len & 0x80 == 0 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | usize::from(b);
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Compute the RFC 5929 §4.1 `tls-server-end-point` channel binding digest for a
/// DER-encoded X.509 leaf certificate. Returns `None` if the certificate's
/// signature algorithm is unknown or does not define a channel-binding hash
/// (e.g. Ed25519), so the client will not advertise a mismatched `-PLUS` binding.
fn tls_server_end_point_hash(cert_der: &[u8]) -> Option<Vec<u8>> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, cert_body, _) = read_der_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    // Skip tbsCertificate
    let (_, _, rest) = read_der_tlv(cert_body)?;
    // Read signatureAlgorithm (AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL })
    let (alg_tag, alg_body, _) = read_der_tlv(rest)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid, params) = read_der_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return None;
    }

    // OID byte encodings (RFC 5929 §4.1: MD5 and SHA-1 map to SHA-256).
    const MD5_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
    const SHA1_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
    const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    const SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    const SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    const ECDSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
    const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    const ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];

    const HASH_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
    const HASH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const HASH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    const HASH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

    match oid {
        MD5_RSA | SHA1_RSA | SHA256_RSA | ECDSA_SHA1 | ECDSA_SHA256 => {
            Some(super::crypto_hash::sha256(cert_der).to_vec())
        }
        SHA384_RSA | ECDSA_SHA384 => Some(super::crypto_hash::sha384(cert_der).to_vec()),
        SHA512_RSA | ECDSA_SHA512 => Some(super::crypto_hash::sha512(cert_der).to_vec()),
        RSASSA_PSS => {
            // RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] AlgorithmIdentifier DEFAULT sha1 }
            let hash_oid = if params.is_empty() {
                HASH_SHA1
            } else {
                let (p_tag, p_body, _) = read_der_tlv(params)?;
                if p_tag != 0x30 {
                    return None;
                }
                if let Some((0xa0, ctx0, _)) = read_der_tlv(p_body) {
                    let (h_tag, h_body, _) = read_der_tlv(ctx0)?;
                    if h_tag != 0x30 {
                        return None;
                    }
                    let (ho_tag, ho, _) = read_der_tlv(h_body)?;
                    if ho_tag != 0x06 {
                        return None;
                    }
                    ho
                } else {
                    HASH_SHA1
                }
            };
            match hash_oid {
                HASH_SHA1 | HASH_SHA256 => Some(super::crypto_hash::sha256(cert_der).to_vec()),
                HASH_SHA384 => Some(super::crypto_hash::sha384(cert_der).to_vec()),
                HASH_SHA512 => Some(super::crypto_hash::sha512(cert_der).to_vec()),
                _ => None,
            }
        }
        _ => None,
    }
}

fn pg_auth_scram<S: Read + Write + ?Sized>(
    stream: &mut S,
    mechanisms_raw: &[u8],
    username: &str,
    password: &str,
    peer_cert_hash: Option<&[u8]>,
) -> Result<()> {
    let mut supports_plain = false;
    let mut supports_plus = false;
    for mech in mechanisms_raw.split(|&b| b == 0).filter(|m| !m.is_empty()) {
        if mech == b"SCRAM-SHA-256" {
            supports_plain = true;
        } else if mech == b"SCRAM-SHA-256-PLUS" {
            supports_plus = true;
        }
    }

    let (mechanism, gs2_header, cb_data) = if supports_plain {
        ("SCRAM-SHA-256", "n,,".to_string(), Vec::new())
    } else if supports_plus && let Some(cert_hash) = peer_cert_hash {
        ("SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,".to_string(), cert_hash.to_vec())
    } else {
        return Err(anyhow!("server does not offer supported SCRAM-SHA-256 mechanism"));
    };

    let mut nonce_bytes = [0u8; 24];
    super::crypto_hash::fill_random(&mut nonce_bytes);
    let client_nonce = B64.encode(nonce_bytes);
    let client_first_bare = format!("n={},r={}", escape_scram_username(username), client_nonce);
    let client_first = format!("{gs2_header}{client_first_bare}");

    // SASLInitialResponse ('p'): mechanism\0 | len: i32 | client_first
    let mut init_payload = Vec::with_capacity(mechanism.len() + 1 + 4 + client_first.len());
    init_payload.extend_from_slice(mechanism.as_bytes());
    init_payload.push(0);
    init_payload.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
    init_payload.extend_from_slice(client_first.as_bytes());
    write_pg_message(stream, b'p', &init_payload)?;

    // Expect AuthenticationSASLContinue (tag 'R', auth type 11).
    const MAX_PG_SCRAM_IGNORED_MESSAGES: usize = 64;
    let mut ignored = 0usize;
    let server_first = loop {
        let (tag, body) = read_pg_message(stream)?;
        match tag {
            b'E' => return Err(parse_pg_error(&body)),
            b'R' if body.len() >= 4
                && u32::from_be_bytes(body[..4].try_into().expect("4")) == 11 =>
            {
                break String::from_utf8(body[4..].to_vec())
                    .map_err(|_| anyhow!("invalid UTF-8 in Postgres SCRAM server-first"))?;
            }
            b'R' => return Err(anyhow!("unexpected Postgres auth message during SCRAM continue")),
            _ => {
                ignored += 1;
                if ignored > MAX_PG_SCRAM_IGNORED_MESSAGES {
                    return Err(anyhow!(
                        "Postgres SCRAM continue exceeded {MAX_PG_SCRAM_IGNORED_MESSAGES} non-auth message limit"
                    ));
                }
            }
        }
    };

    let (server_nonce, salt, iterations) = parse_scram_server_first_str(&server_first)?;
    if !server_nonce.starts_with(&client_nonce) {
        return Err(anyhow!("Postgres SCRAM server nonce does not extend client nonce"));
    }

    let mut cbind = gs2_header.into_bytes();
    cbind.extend_from_slice(&cb_data);
    let client_final_no_proof = format!("c={},r={server_nonce}", B64.encode(&cbind));
    let auth_message = format!("{client_first_bare},{server_first},{client_final_no_proof}");

    let prepared_password = pg_prepare_scram_password(password);
    let salted = pbkdf2_hmac_sha256(prepared_password.as_bytes(), &salt, iterations);
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key: [u8; 32] = super::crypto_hash::sha256(&client_key);
    let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let server_key = hmac_sha256(&salted, b"Server Key");
    let expected_server_sig = hmac_sha256(&server_key, auth_message.as_bytes());

    let client_final = format!("{client_final_no_proof},p={}", B64.encode(proof));
    write_pg_message(stream, b'p', client_final.as_bytes())?;

    // Expect AuthenticationSASLFinal (tag 'R', auth type 12).
    let mut ignored = 0usize;
    loop {
        let (tag, body) = read_pg_message(stream)?;
        match tag {
            b'E' => return Err(parse_pg_error(&body)),
            b'R' if body.len() >= 4
                && u32::from_be_bytes(body[..4].try_into().expect("4")) == 12 =>
            {
                let server_final = String::from_utf8(body[4..].to_vec())
                    .map_err(|_| anyhow!("invalid UTF-8 in Postgres SCRAM server-final"))?;
                verify_scram_server_final_str(&server_final, &expected_server_sig)?;
                return Ok(());
            }
            b'R' => return Err(anyhow!("unexpected Postgres auth message during SCRAM final")),
            _ => {
                ignored += 1;
                if ignored > MAX_PG_SCRAM_IGNORED_MESSAGES {
                    return Err(anyhow!(
                        "Postgres SCRAM final exceeded {MAX_PG_SCRAM_IGNORED_MESSAGES} non-auth message limit"
                    ));
                }
            }
        }
    }
}

fn pg_prepare_scram_password(password: &str) -> Cow<'_, str> {
    // PostgreSQL's pg_saslprep() rejects non-empty passwords that map to an
    // empty string (e.g. U+00AD soft hyphen) as SASLPREP_PROHIBITED, causing
    // libpq and the backend to fall back to the raw password bytes.
    match super::saslprep::saslprep(password) {
        Ok(prepared) if !password.is_empty() && prepared.is_empty() => Cow::Borrowed(password),
        Ok(prepared) => prepared,
        Err(_) => Cow::Borrowed(password),
    }
}

fn push_kv(buf: &mut Vec<u8>, k: &str, v: &str) {
    buf.extend_from_slice(k.as_bytes());
    buf.push(0);
    buf.extend_from_slice(v.as_bytes());
    buf.push(0);
}

fn write_pg_message_unflushed<W: Write + ?Sized>(
    stream: &mut W,
    tag: u8,
    body: &[u8],
) -> Result<()> {
    let len = u32::try_from(4 + body.len()).map_err(|_| anyhow!("Postgres message too large"))?;
    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header)?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    Ok(())
}

fn write_pg_message<W: Write + ?Sized>(stream: &mut W, tag: u8, body: &[u8]) -> Result<()> {
    write_pg_message_unflushed(stream, tag, body)?;
    stream.flush()?;
    Ok(())
}

fn read_pg_message<R: Read + ?Sized>(stream: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).context("Postgres read failed")?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !(4..=MAX_PG_MESSAGE_SIZE).contains(&len) {
        return Err(anyhow!("invalid Postgres message length: {len}"));
    }
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        stream.read_exact(&mut body).context("Postgres read body failed")?;
    }
    Ok((tag, body))
}

fn parse_pg_error(body: &[u8]) -> anyhow::Error {
    let mut severity = None;
    let mut code = None;
    let mut message = None;
    let mut detail = None;

    let mut i = 0usize;
    while i < body.len() {
        let field_type = body[i];
        i += 1;
        if field_type == 0 {
            break;
        }
        let end = body[i..].iter().position(|&b| b == 0).map(|p| i + p).unwrap_or(body.len());
        let val = String::from_utf8_lossy(&body[i..end]).into_owned();
        i = (end + 1).min(body.len());
        match field_type {
            b'S' | b'V' if severity.is_none() => severity = Some(val),
            b'C' => code = Some(val),
            b'M' => message = Some(val),
            b'D' => detail = Some(val),
            _ => {}
        }
    }

    let sev = severity.as_deref().unwrap_or("ERROR");
    let msg = message.as_deref().unwrap_or("unknown Postgres error");
    match (code, detail) {
        (Some(c), Some(d)) => anyhow!("db error: {sev} ({c}): {msg}: {d}"),
        (Some(c), None) => anyhow!("db error: {sev} ({c}): {msg}"),
        (None, Some(d)) => anyhow!("db error: {sev}: {msg}: {d}"),
        (None, None) => anyhow!("db error: {sev}: {msg}"),
    }
}

fn parse_data_row(body: &[u8]) -> Result<Vec<Option<String>>> {
    if body.len() < 2 {
        return Err(anyhow!("truncated Postgres DataRow"));
    }
    let col_count = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut cols = Vec::with_capacity(col_count);
    let mut pos = 2usize;
    for _ in 0..col_count {
        if pos + 4 > body.len() {
            return Err(anyhow!("truncated Postgres DataRow column length"));
        }
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().expect("4 bytes"));
        pos += 4;
        if len < 0 {
            cols.push(None);
        } else {
            let ulen = len as usize;
            if pos + ulen > body.len() {
                return Err(anyhow!("truncated Postgres DataRow column value"));
            }
            cols.push(Some(String::from_utf8_lossy(&body[pos..pos + ulen]).into_owned()));
            pos += ulen;
        }
    }
    Ok(cols)
}

/// Connects to Postgres using either plaintext or Rustls (`tls_client_config`).
#[doc(hidden)]
#[inline(never)]
pub async fn connect_client(cfg: PostgresConfig, lax_tls: bool) -> Result<PostgresClient> {
    PostgresClient::connect(&cfg, lax_tls).await
}

/// Synchronously connects to Postgres using either plaintext or Rustls.
#[doc(hidden)]
#[inline(never)]
pub fn connect_client_sync(cfg: PostgresConfig, lax_tls: bool) -> Result<PostgresClient> {
    PostgresClient::connect_sync(&cfg, lax_tls)
}

/// Resolves Postgres hosts with the configured SSRF policy and connects using
/// only the verified pinned socket addresses.
#[doc(hidden)]
#[inline(never)]
pub async fn connect_client_with_policy(
    cfg: PostgresConfig,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<PostgresClient> {
    http_client::spawn_blocking_future(move || {
        connect_client_with_policy_sync(cfg, lax_tls, allow_internal_ips, None)
    })
    .await
}

/// Synchronously resolves Postgres hosts with the configured SSRF policy and
/// connects using only the verified pinned socket addresses.
#[doc(hidden)]
#[inline(never)]
pub fn connect_client_with_policy_sync(
    cfg: PostgresConfig,
    lax_tls: bool,
    allow_internal_ips: bool,
    timeout: Option<Duration>,
) -> Result<PostgresClient> {
    let deadline = timeout.and_then(effective_timeout).map(|d| Instant::now() + d);
    let targets =
        resolve_config_hosts(&cfg, allow_internal_ips, None).map_err(|err| match err {
            ResolveConfigHostsError::SsrfBlocked(msg) => anyhow!("{SSRF_BLOCKED_MESSAGE}: {msg}"),
            ResolveConfigHostsError::Connect(e) => e,
        })?;

    let mut last_err = None;
    for target in &targets {
        match PostgresClient::connect_host(
            &target.dial_host,
            &target.tls_server_name,
            target.port,
            Some(&target.addrs),
            &cfg,
            lax_tls,
            deadline,
            None,
        ) {
            Ok(client) => return Ok(client),
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("Postgres configuration contains no reachable hosts")))
}

fn check_postgres_db_connection(
    cfg: PostgresConfig,
    original_mode: PostgresSslMode,
    lax_tls: bool,
    targets: &[ResolvedPgTarget],
    host_scheduler: Option<&HostScheduler>,
) -> Result<(bool, Vec<String>)> {
    let mut last_err: Option<anyhow::Error> = None;
    let mut last_skip_reason: Option<&'static str> = None;

    for target in targets {
        let _host_permit = match host_scheduler {
            Some(scheduler) => {
                match scheduler.acquire_host_port_if_healthy(&target.dial_host, target.port) {
                    Ok(permit) => permit,
                    Err(err) => {
                        last_skip_reason = Some(err.skip_reason());
                        continue;
                    }
                }
            }
            None => None,
        };

        let mut target_cfg = cfg.clone();
        for attempt in 0..=1 {
            let cfg_try = target_cfg.clone();
            let tcp_connected = AtomicBool::new(false);
            let deadline = effective_timeout(CONNECT_TIMEOUT).map(|d| Instant::now() + d);

            let res: Result<()> = (|| {
                let mut client = PostgresClient::connect_host(
                    &target.dial_host,
                    &target.tls_server_name,
                    target.port,
                    Some(target.addrs.as_slice()),
                    &cfg_try,
                    lax_tls,
                    deadline,
                    Some(&tcp_connected),
                )?;
                client.set_io_timeout(remaining_deadline(deadline)?);
                client.batch_execute_sync("SELECT 1")?;
                client.close_sync();
                Ok(())
            })();

            match res {
                Ok(()) => {
                    if let Some(scheduler) = host_scheduler {
                        scheduler.record_host_port_success(&target.dial_host, target.port);
                    }
                    return Ok((true, Vec::new()));
                }

                Err(e)
                    if attempt == 0
                        && server_requires_encryption(&e.to_string())
                        && original_mode == PostgresSslMode::Prefer
                        && target_cfg.get_ssl_mode() == PostgresSslMode::Disable =>
                {
                    debug!("Encryption required: {e}; retrying with SSL");
                    if let Some(scheduler) = host_scheduler {
                        scheduler.record_host_port_success(&target.dial_host, target.port);
                    }
                    target_cfg.ssl_mode(PostgresSslMode::Require);
                    continue;
                }

                Err(e) if missing_cluster_identifier(&e.to_string()) => {
                    debug!("Missing cluster identifier: {e}; treating as valid");
                    if let Some(scheduler) = host_scheduler {
                        scheduler.record_host_port_success(&target.dial_host, target.port);
                    }
                    return Ok((true, Vec::new()));
                }

                Err(e) if database_not_exists(&e, cfg.get_dbname().unwrap_or("postgres")) => {
                    if let Some(scheduler) = host_scheduler {
                        scheduler.record_host_port_success(&target.dial_host, target.port);
                    }
                    return Ok((true, Vec::new()));
                }

                Err(e) if is_pg_timeout(&e) => {
                    let msg = format!("Postgres connection timed out after {CONNECT_TIMEOUT:?}");
                    if !tcp_connected.load(Ordering::Acquire) {
                        if let Some(scheduler) = host_scheduler {
                            scheduler
                                .record_host_port_connect_failure(&target.dial_host, target.port);
                        }
                        last_err = Some(anyhow::Error::new(TcpConnectError(msg)));
                    } else {
                        last_err = Some(anyhow!("{msg}"));
                    }
                    break;
                }

                Err(e) => {
                    if e.chain().any(|c| c.is::<TcpConnectError>()) {
                        if let Some(scheduler) = host_scheduler {
                            scheduler
                                .record_host_port_connect_failure(&target.dial_host, target.port);
                        }
                        last_err = Some(anyhow::Error::new(TcpConnectError(format!(
                            "Postgres connection failed: {e}"
                        ))));
                    } else {
                        if let Some(scheduler) = host_scheduler
                            && is_postgres_protocol_reply(&e)
                        {
                            scheduler.record_host_port_success(&target.dial_host, target.port);
                        }
                        last_err = Some(anyhow!("Postgres connection failed: {e}"));
                    }
                    break;
                }
            }
        }
    }

    if let Some(err) = last_err {
        return Err(err);
    }
    if let Some(reason) = last_skip_reason {
        return Err(anyhow!("Database validation skipped: {reason}"));
    }
    Err(anyhow!("Postgres connection failed"))
}

fn is_postgres_protocol_reply(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("password authentication failed")
        || msg.contains("authentication failed")
        || msg.contains("server requires encryption")
}

fn database_not_exists(err: &anyhow::Error, db_name: &str) -> bool {
    let db = if db_name.is_empty() { "postgres" } else { db_name };
    err.to_string().contains(&format!("database \"{db}\" does not exist"))
}

fn server_requires_encryption(err_msg: &str) -> bool {
    err_msg.contains("server requires encryption")
}

fn missing_cluster_identifier(err_msg: &str) -> bool {
    err_msg.contains("missing cluster identifier")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn debug_omits_connection_secrets() {
        let parsed =
            parse_postgres_url("postgres://user:synthetic-secret@example.invalid/db").unwrap();
        assert!(!format!("{parsed:?}").contains("synthetic-secret"));
    }

    #[test]
    fn rejects_private_ipv4_host() {
        let (valid, meta) = validate_postgres_with_scheduler_sync(
            "postgres://user:pass@10.0.0.1:5432/app",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec![SSRF_BLOCKED_MESSAGE.to_string()]);
    }

    #[test]
    fn rejects_rfc1918_172_16_host() {
        let (valid, meta) = validate_postgres_with_scheduler_sync(
            "postgres://user:pass@172.17.0.1:5432/app",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec![SSRF_BLOCKED_MESSAGE.to_string()]);
    }

    #[test]
    fn rejects_when_any_host_in_a_multi_host_url_is_internal() {
        // The gate must consider every host, not just the first one.
        let (valid, meta) = validate_postgres_with_scheduler_sync(
            "postgres://user:pass@8.8.8.8:5432,192.168.1.5:5432/app",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec![SSRF_BLOCKED_MESSAGE.to_string()]);
    }

    #[test]
    fn still_skips_loopback_with_the_dedicated_message() {
        let (valid, meta) = validate_postgres_with_scheduler_sync(
            "postgres://user:pass@127.0.0.1:5432/app",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec!["skipped localhost/loopback host".to_string()]);
    }

    #[test]
    fn rejects_excessive_ignored_postgres_messages() {
        // Flood read_query_results_from_stream with NoticeResponse ('N') messages (length=4, empty body).
        let mut wire = Vec::new();
        for _ in 0..1_100 {
            wire.push(b'N');
            wire.extend_from_slice(&4u32.to_be_bytes());
        }
        let mut cursor = std::io::Cursor::new(wire);
        let err = read_query_results_from_stream(&mut cursor).unwrap_err();
        assert!(err.to_string().contains("non-row message limit"), "unexpected error: {err:#}");
    }

    #[test]
    fn parses_postgis_multihost_and_libpq_kv() {
        let cfg = parse_postgres_url(
            "postgis://u%3A1:p%40ss@[::1]:5433,db.example:5434/mydb?sslmode=require",
        )
        .unwrap();
        assert_eq!(cfg.user.as_deref(), Some("u:1"));
        assert_eq!(cfg.password.as_deref(), Some("p@ss"));
        assert_eq!(cfg.dbname.as_deref(), Some("mydb"));
        assert_eq!(cfg.get_ssl_mode(), PostgresSslMode::Require);
        assert_eq!(cfg.get_ports(), &[5433, 5434]);

        let kv = parse_postgres_url(
            "host=db.example port=5439 user='alice' password='a\\'b' dbname=prod sslmode=disable",
        )
        .unwrap();
        assert_eq!(kv.user.as_deref(), Some("alice"));
        assert_eq!(kv.password.as_deref(), Some("a'b"));
        assert_eq!(kv.dbname.as_deref(), Some("prod"));
        assert_eq!(kv.get_ssl_mode(), PostgresSslMode::Disable);
    }

    #[test]
    fn postgres_wire_scram_sha256_and_parameterized_query() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Read StartupMessage
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let startup_len = u32::from_be_bytes(len_buf) as usize;
            let mut startup = vec![0u8; startup_len - 4];
            sock.read_exact(&mut startup).unwrap();
            assert_eq!(&startup[..4], &0x0003_0000u32.to_be_bytes());

            // Offer SCRAM-SHA-256
            let mut sasl = Vec::new();
            sasl.extend_from_slice(&10u32.to_be_bytes());
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            write_pg_message(&mut sock, b'R', &sasl).unwrap();

            // Read SASLInitialResponse ('p')
            let (tag, init) = read_pg_message(&mut sock).unwrap();
            assert_eq!(tag, b'p');
            let nul = init.iter().position(|&b| b == 0).unwrap();
            assert_eq!(&init[..nul], b"SCRAM-SHA-256");
            let first_len = i32::from_be_bytes(init[nul + 1..nul + 5].try_into().unwrap()) as usize;
            let client_first = std::str::from_utf8(&init[nul + 5..nul + 5 + first_len]).unwrap();
            let client_first_bare = client_first.strip_prefix("n,,").unwrap();
            let client_nonce = client_first_bare.split("r=").nth(1).unwrap();

            let salt = b"pgsalt123456";
            let iterations = 4096u32;
            let server_nonce = format!("{client_nonce}srvnonce");
            let server_first = format!("r={server_nonce},s={},i={iterations}", B64.encode(salt));
            let mut cont = Vec::new();
            cont.extend_from_slice(&11u32.to_be_bytes());
            cont.extend_from_slice(server_first.as_bytes());
            write_pg_message(&mut sock, b'R', &cont).unwrap();

            // Read SASLResponse ('p') and verify client proof
            let (tag, cfinal_bytes) = read_pg_message(&mut sock).unwrap();
            assert_eq!(tag, b'p');
            let cfinal = std::str::from_utf8(&cfinal_bytes).unwrap();
            let (no_proof, proof_b64) = cfinal.rsplit_once(",p=").unwrap();
            let auth_msg = format!("{client_first_bare},{server_first},{no_proof}");
            let salted = pbkdf2_hmac_sha256(b"pgpass", salt, iterations);
            let client_key = hmac_sha256(&salted, b"Client Key");
            let stored_key: [u8; 32] = crate::validation::crypto_hash::sha256(&client_key);
            let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
            let mut expected_proof = [0u8; 32];
            for i in 0..32 {
                expected_proof[i] = client_key[i] ^ client_sig[i];
            }
            assert_eq!(B64.decode(proof_b64).unwrap(), expected_proof);

            // Send AuthenticationSASLFinal + AuthenticationOk + ReadyForQuery
            let server_key = hmac_sha256(&salted, b"Server Key");
            let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());
            let mut sfinal = Vec::new();
            sfinal.extend_from_slice(&12u32.to_be_bytes());
            sfinal.extend_from_slice(format!("v={}", B64.encode(server_sig)).as_bytes());
            write_pg_message(&mut sock, b'R', &sfinal).unwrap();
            write_pg_message(&mut sock, b'R', &0u32.to_be_bytes()).unwrap();
            write_pg_message(&mut sock, b'Z', b"I").unwrap();

            // Expect Parse, Bind, Execute, Sync for parameterized query
            let (t_p, _) = read_pg_message(&mut sock).unwrap();
            let (t_b, bind_body) = read_pg_message(&mut sock).unwrap();
            let (t_e, _) = read_pg_message(&mut sock).unwrap();
            let (t_s, _) = read_pg_message(&mut sock).unwrap();
            assert_eq!([t_p, t_b, t_e, t_s], [b'P', b'B', b'E', b'S']);
            assert!(bind_body.windows(5).any(|w| w == b"alice"));

            // Respond with DataRow ("t", NULL) + CommandComplete + ReadyForQuery
            let mut row = Vec::new();
            row.extend_from_slice(&2u16.to_be_bytes());
            row.extend_from_slice(&1i32.to_be_bytes());
            row.push(b't');
            row.extend_from_slice(&(-1i32).to_be_bytes());
            write_pg_message(&mut sock, b'D', &row).unwrap();
            write_pg_message(&mut sock, b'C', b"SELECT 1\0").unwrap();
            write_pg_message(&mut sock, b'Z', b"I").unwrap();

            // Expect Terminate ('X')
            let (t_x, _) = read_pg_message(&mut sock).unwrap();
            assert_eq!(t_x, b'X');
        });

        let cfg = parse_postgres_url(&format!(
            "postgres://alice:pgpass@127.0.0.1:{port}/app?sslmode=disable"
        ))
        .unwrap();
        let mut client = PostgresClient::connect_sync(&cfg, false).unwrap();
        let row = client
            .query_one_sync("SELECT rolsuper, NULL FROM pg_roles WHERE rolname = $1", &["alice"])
            .unwrap();
        assert_eq!(row, vec![Some("t".to_string()), None]);
        client.close_sync();
        server.join().unwrap();
    }

    #[test]
    fn hostaddr_overrides_dial_address_without_duplicating_targets() {
        let cfg = parse_postgres_url(
            "host=db.example.com hostaddr=127.0.0.1 user=alice password=secret dbname=app",
        )
        .unwrap();
        assert_eq!(cfg.endpoints.len(), 1);
        assert_eq!(cfg.get_hosts(), &[PostgresHost::Tcp("db.example.com".into())]);
        assert_eq!(cfg.get_hostaddrs(), &["127.0.0.1".parse::<IpAddr>().unwrap()]);
        assert!(has_any_local_host(&cfg));

        let uri = parse_postgres_url(
            "postgres://alice:secret@db.example.com:5433/app?hostaddr=198.51.100.10",
        )
        .unwrap();
        assert_eq!(uri.endpoints.len(), 1);
        assert_eq!(uri.endpoints[0].host, Some(PostgresHost::Tcp("db.example.com".into())));
        assert_eq!(uri.endpoints[0].hostaddr, Some("198.51.100.10".parse().unwrap()));
        assert_eq!(uri.endpoints[0].port, 5433);

        // Multi-host with empty slots keeps host/hostaddr index alignment.
        let mixed = parse_postgres_url(
            "host=db1.example.com,db2.example.com hostaddr=,198.51.100.20 port=5432,5433",
        )
        .unwrap();
        assert_eq!(mixed.endpoints.len(), 2);
        assert_eq!(mixed.endpoints[0].host, Some(PostgresHost::Tcp("db1.example.com".into())));
        assert_eq!(mixed.endpoints[0].hostaddr, None);
        assert_eq!(mixed.endpoints[0].port, 5432);
        assert_eq!(mixed.endpoints[1].host, Some(PostgresHost::Tcp("db2.example.com".into())));
        assert_eq!(mixed.endpoints[1].hostaddr, Some("198.51.100.20".parse().unwrap()));
        assert_eq!(mixed.endpoints[1].port, 5433);

        let reverse_mixed =
            parse_postgres_url("host=,db2.example.com hostaddr=198.51.100.10,").unwrap();
        assert_eq!(reverse_mixed.endpoints.len(), 2);
        assert_eq!(reverse_mixed.endpoints[0].host, None);
        assert_eq!(reverse_mixed.endpoints[0].hostaddr, Some("198.51.100.10".parse().unwrap()));
        assert_eq!(
            reverse_mixed.endpoints[1].host,
            Some(PostgresHost::Tcp("db2.example.com".into()))
        );
        assert_eq!(reverse_mixed.endpoints[1].hostaddr, None);

        // Mismatched counts and non-IP hostaddr must fail closed.
        assert!(
            parse_postgres_url("host=db1.example.com,db2.example.com hostaddr=198.51.100.10")
                .is_err()
        );
        assert!(
            parse_postgres_url("host=db1.example.com hostaddr=198.51.100.10,198.51.100.20")
                .is_err()
        );
        assert!(parse_postgres_url("host=db1.example.com hostaddr=not-an-ip").is_err());
        assert!(
            parse_postgres_url("host=db1.example.com,db2.example.com port=5432,5433,5434").is_err()
        );
    }

    #[test]
    fn hostaddr_enforces_loopback_and_ssrf_gates_without_resolving_host() {
        let (valid, meta) = validate_postgres_with_scheduler_sync(
            "host=db.example.invalid hostaddr=127.0.0.1 user=alice password=secret",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec!["skipped localhost/loopback host".to_string()]);

        let (valid, meta) = validate_postgres_with_scheduler_sync(
            "postgres://alice:secret@db.example.invalid/app?hostaddr=10.0.0.1",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec![SSRF_BLOCKED_MESSAGE.to_string()]);
    }

    #[test]
    fn sslmode_matches_tokio_postgres_accepted_values() {
        assert_eq!(
            parse_postgres_url("postgres://u:p@db.example.com/app?sslmode=disable")
                .unwrap()
                .get_ssl_mode(),
            PostgresSslMode::Disable
        );
        assert_eq!(
            parse_postgres_url("postgres://u:p@db.example.com/app?sslmode=prefer")
                .unwrap()
                .get_ssl_mode(),
            PostgresSslMode::Prefer
        );
        assert_eq!(
            parse_postgres_url("postgres://u:p@db.example.com/app?sslmode=require")
                .unwrap()
                .get_ssl_mode(),
            PostgresSslMode::Require
        );
        for rejected in ["allow", "verify-ca", "verify-full", "REQUIRE", "bogus"] {
            assert!(
                parse_postgres_url(&format!(
                    "postgres://u:p@db.example.com/app?sslmode={rejected}"
                ))
                .is_err(),
                "expected sslmode={rejected} to be rejected"
            );
        }

        // Detection must NOT suppress valid Postgres credentials carrying standard
        // libpq sslmode values, mixed-case variants, or ORM query parameters.
        for detectable in [
            "postgres://u:p@db.example.com/app?sslmode=verify-full",
            "postgres://u:p@db.example.com/app?sslmode=verify-ca",
            "postgres://u:p@db.example.com/app?sslmode=allow",
            "postgres://u:p@db.example.com/app?sslmode=REQUIRE",
            "postgres://u:p@db.example.com/app?sslmode=Verify-Full",
            "postgres://u:p@db.example.com/app?schema=public&sslmode=verify-full",
            "host=db.example.com user=u password=p dbname=app sslmode=verify-full",
        ] {
            assert!(
                looks_like_postgres_uri(detectable),
                "expected detection to keep valid Postgres credential: {detectable}"
            );
        }
        for invalid in [
            "postgres://u:p@db.example.com:70000/app",
            "postgres://u:p@db.example.com/app?sslmode=bogus",
            "foo=bar baz=qux",
        ] {
            assert!(
                !looks_like_postgres_uri(invalid),
                "expected detection to reject invalid Postgres URI: {invalid}"
            );
        }
    }

    #[test]
    fn pg_saslprep_falls_back_to_raw_password_when_mapped_empty() {
        assert_eq!(pg_prepare_scram_password("\u{00AD}").as_ref(), "\u{00AD}");
        assert_eq!(pg_prepare_scram_password("\u{00AD}\u{00AD}").as_ref(), "\u{00AD}\u{00AD}");
        assert_eq!(pg_prepare_scram_password("pg\u{00A0}pass").as_ref(), "pg pass");
        assert_eq!(pg_prepare_scram_password("bad\u{0007}pw").as_ref(), "bad\u{0007}pw");
        assert_eq!(pg_prepare_scram_password("").as_ref(), "");
    }

    #[test]
    fn parse_libpq_kv_handles_escaped_multibyte_utf8_and_rfc5929_hash_oids() {
        let cfg = parse_postgres_url("host=db.example.com user=alice password='a\\éb'").unwrap();
        assert_eq!(cfg.password.as_deref(), Some("aéb"));

        // Minimal synthetic X.509 DER with tbsCertificate (empty SEQUENCE) + signatureAlgorithm
        fn fake_cert_with_oid(oid: &[u8]) -> Vec<u8> {
            let mut alg = vec![0x06, oid.len() as u8];
            alg.extend_from_slice(oid);
            let mut alg_seq = vec![0x30, alg.len() as u8];
            alg_seq.extend_from_slice(&alg);
            let mut body = vec![0x30, 0x00]; // empty tbsCertificate
            body.extend_from_slice(&alg_seq);
            let mut cert = vec![0x30, body.len() as u8];
            cert.extend_from_slice(&body);
            cert
        }
        // sha256WithRSAEncryption -> 32 bytes
        let c256 = fake_cert_with_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]);
        assert_eq!(tls_server_end_point_hash(&c256).unwrap().len(), 32);
        // ecdsa-with-SHA384 -> 48 bytes
        let c384 = fake_cert_with_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);
        assert_eq!(tls_server_end_point_hash(&c384).unwrap().len(), 48);
        // sha512WithRSAEncryption -> 64 bytes
        let c512 = fake_cert_with_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]);
        assert_eq!(tls_server_end_point_hash(&c512).unwrap().len(), 64);
        // Ed25519 (1.3.101.112) -> None (do not advertise broken -PLUS binding)
        let ced = fake_cert_with_oid(&[0x2b, 0x65, 0x70]);
        assert!(tls_server_end_point_hash(&ced).is_none());
    }

    #[test]
    fn sslmode_require_never_downgrades_to_plaintext() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_srv = accept_count.clone();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            count_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut req = [0u8; 8];
            sock.read_exact(&mut req).unwrap();
            // Reject SSL ('N')
            sock.write_all(b"N").unwrap();
        });

        let cfg = parse_postgres_url(&format!(
            "postgres://alice:secret@127.0.0.1:{port}/app?sslmode=require"
        ))
        .unwrap();
        let targets = vec![ResolvedPgTarget {
            dial_host: "127.0.0.1".to_string(),
            tls_server_name: "127.0.0.1".to_string(),
            port,
            addrs: vec![SocketAddr::from(([127, 0, 0, 1], port))],
        }];
        let res =
            check_postgres_db_connection(cfg, PostgresSslMode::Require, false, &targets, None);
        assert!(res.is_err());
        server.join().unwrap();
        // Must have attempted only ONCE (no plaintext retry).
        assert_eq!(accept_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn hostaddr_dials_ip_directly_and_scram_applies_saslprep() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let startup_len = u32::from_be_bytes(len_buf) as usize;
            let mut startup = vec![0u8; startup_len - 4];
            sock.read_exact(&mut startup).unwrap();

            let mut sasl = Vec::new();
            sasl.extend_from_slice(&10u32.to_be_bytes());
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            write_pg_message(&mut sock, b'R', &sasl).unwrap();

            let (tag, init) = read_pg_message(&mut sock).unwrap();
            assert_eq!(tag, b'p');
            let nul = init.iter().position(|&b| b == 0).unwrap();
            let first_len = i32::from_be_bytes(init[nul + 1..nul + 5].try_into().unwrap()) as usize;
            let client_first = std::str::from_utf8(&init[nul + 5..nul + 5 + first_len]).unwrap();
            let client_first_bare = client_first.strip_prefix("n,,").unwrap();
            let client_nonce = client_first_bare.split("r=").nth(1).unwrap();

            let salt = b"pgprep123456";
            let iterations = 4096u32;
            let server_nonce = format!("{client_nonce}srv");
            let server_first = format!("r={server_nonce},s={},i={iterations}", B64.encode(salt));
            let mut cont = Vec::new();
            cont.extend_from_slice(&11u32.to_be_bytes());
            cont.extend_from_slice(server_first.as_bytes());
            write_pg_message(&mut sock, b'R', &cont).unwrap();

            let (tag, cfinal_bytes) = read_pg_message(&mut sock).unwrap();
            assert_eq!(tag, b'p');
            let cfinal = std::str::from_utf8(&cfinal_bytes).unwrap();
            let (no_proof, proof_b64) = cfinal.rsplit_once(",p=").unwrap();
            let auth_msg = format!("{client_first_bare},{server_first},{no_proof}");
            // Server derives key from SASLprep-normalized password ("pg pass" with ASCII space).
            let salted = pbkdf2_hmac_sha256(b"pg pass", salt, iterations);
            let client_key = hmac_sha256(&salted, b"Client Key");
            let stored_key: [u8; 32] = crate::validation::crypto_hash::sha256(&client_key);
            let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
            let mut expected_proof = [0u8; 32];
            for i in 0..32 {
                expected_proof[i] = client_key[i] ^ client_sig[i];
            }
            assert_eq!(B64.decode(proof_b64).unwrap(), expected_proof);

            let server_key = hmac_sha256(&salted, b"Server Key");
            let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());
            let mut sfinal = Vec::new();
            sfinal.extend_from_slice(&12u32.to_be_bytes());
            sfinal.extend_from_slice(format!("v={}", B64.encode(server_sig)).as_bytes());
            write_pg_message(&mut sock, b'R', &sfinal).unwrap();
            write_pg_message(&mut sock, b'R', &0u32.to_be_bytes()).unwrap();
            write_pg_message(&mut sock, b'Z', b"I").unwrap();

            let (t_x, _) = read_pg_message(&mut sock).unwrap();
            assert_eq!(t_x, b'X');
        });

        // Password uses NBSP (U+00A0), which SASLprep maps to ASCII space (0x20),
        // and host is unresolvable while hostaddr points to our local mock listener.
        let cfg = parse_postgres_url(&format!(
            "host=unresolvable.example.invalid hostaddr=127.0.0.1 port={port} user=alice password='pg\u{00A0}pass' dbname=app sslmode=disable"
        ))
        .unwrap();
        let client = PostgresClient::connect_sync(&cfg, false).unwrap();
        client.close_sync();
        server.join().unwrap();
    }

    #[test]
    fn postgres_ssrf_runs_before_circuit_breaker_and_nxdomain_is_not_ssrf() {
        let scheduler = HostScheduler::for_test(8, 1, Duration::from_secs(60));
        scheduler.record_host_port_connect_failure("8.8.8.8", 5432);
        assert!(!scheduler.check_host_port("8.8.8.8", 5432));

        // Even when the first host's circuit breaker is open, the multi-host SSRF
        // gate must still inspect the secondary private host and return SSRF blocked.
        let (valid, meta) = validate_postgres_with_scheduler_sync(
            "postgres://user:pass@8.8.8.8:5432,192.168.1.5:5432/app",
            false,
            false,
            Some(&scheduler),
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec![SSRF_BLOCKED_MESSAGE.to_string()]);

        // Unresolvable hostname (NXDOMAIN) must NOT be misclassified as SSRF blocked.
        let nx_host = "definitely-nonexistent-kf-pg-test.invalid";
        let nx_res = validate_postgres_with_scheduler_sync(
            &format!("postgres://user:pass@{nx_host}:5432/app"),
            false,
            true,
            Some(&scheduler),
        );
        assert!(nx_res.is_err(), "NXDOMAIN must return Err, not SSRF_BLOCKED_MESSAGE");
    }
}

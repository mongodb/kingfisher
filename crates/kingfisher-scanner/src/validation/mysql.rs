use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use aws_lc_rs::rsa::{OAEP_SHA1_MGF1SHA1, OaepPublicEncryptingKey, PublicEncryptingKey};
use kingfisher_core::{hex, url::Url};
use kingfisher_rules::crypto::pem;
use log::debug;
use percent_encoding::percent_decode_str;
use rustls::pki_types::ServerName;

use super::host_scheduler::{HostScheduler, TcpConnectError};
use super::http_client;
use super::http_validation::{
    PermanentDnsError, SSRF_BLOCKED_MESSAGE, SsrfBlockedError, resolve_host_addresses_sync,
};
use super::limits::effective_timeout;
use super::raw::{
    DeadlineRef, DynStream, SyncStream, connect_rustls_stream, tls_client_config_with_options,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PACKET_SIZE: usize = 16 * 1024 * 1024;
const DEFAULT_MYSQL_PORT: u16 = 3306;

// MySQL client/server capability flags (Protocol::HandshakeV10 / HandshakeResponse41).
const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_FOUND_ROWS: u32 = 0x0000_0002;
const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SSL: u32 = 0x0000_0800;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;
const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MysqlSslMode {
    Disabled,
    Preferred,
    Required,
    VerifyCa,
    VerifyIdentity,
}

#[derive(Clone)]
pub struct MysqlUrl {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: Option<String>,
    pub socket: Option<String>,
    pub ssl_mode: MysqlSslMode,
    pub built_in_roots: bool,
}

impl std::fmt::Debug for MysqlUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MysqlUrl")
            .field("ssl_mode", &self.ssl_mode)
            .field("built_in_roots", &self.built_in_roots)
            .finish_non_exhaustive()
    }
}

fn parse_mysql_bool(param: &str, value: &str) -> Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(anyhow!("Invalid boolean value for MySQL URL parameter '{param}': {value}")),
    }
}

fn is_unsupported_mysql_ssl_param(key: &str) -> bool {
    key.starts_with("ssl")
        || key.starts_with("tls")
        || matches!(
            key,
            "root_certs"
                | "root_cert_path"
                | "client_identity"
                | "client_cert"
                | "client_key"
                | "server-public-key-path"
                | "server_public_key_path"
                | "ca"
                | "cacert"
                | "capath"
                | "cert"
                | "key"
                | "cipher"
                | "crl"
                | "crlpath"
        )
}

/// Structural MySQL URI check for secret detection.
///
/// Unlike [`parse_mysql_url`], which fails closed on unsupported or conflicting
/// SSL/TLS query parameters before live validation, detection only verifies
/// structural URI validity so real credentials carrying parameters such as
/// `ssl-ca=...` or `tls-version=...` are still reported.
pub fn looks_like_mysql_uri(mysql_url: &str) -> bool {
    let trimmed = mysql_url.trim();
    if trimmed.is_empty() || !trimmed.to_ascii_lowercase().starts_with("mysql://") {
        return false;
    }

    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };

    let user = percent_decode_str(parsed.username()).decode_utf8_lossy();
    if user.is_empty() {
        return false;
    }

    let Some(raw_password) = parsed.password() else {
        return false;
    };
    if percent_decode_str(raw_password).decode_utf8_lossy().is_empty() {
        return false;
    }

    let host =
        parsed.host_str().map(|h| h.trim_matches(|c| c == '[' || c == ']')).unwrap_or_default();
    let has_socket =
        parsed.query_pairs().any(|(k, v)| k.eq_ignore_ascii_case("socket") && !v.is_empty());
    !host.is_empty() || has_socket
}

pub fn parse_mysql_url(mysql_url: &str) -> Result<MysqlUrl> {
    let trimmed = mysql_url.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("MySQL URL is empty"));
    }

    if !trimmed.to_ascii_lowercase().starts_with("mysql://") {
        return Err(anyhow!("MySQL URL must start with mysql://"));
    }

    let parsed = Url::parse(trimmed).map_err(|e| anyhow!("Failed to parse MySQL URL: {e}"))?;

    let user = percent_decode_str(parsed.username()).decode_utf8_lossy().into_owned();
    if user.is_empty() {
        return Err(anyhow!("MySQL URL is missing a username"));
    }

    let password = parsed
        .password()
        .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
        .unwrap_or_default();
    if password.is_empty() {
        return Err(anyhow!("MySQL URL is missing a password"));
    }

    let mut socket = None;
    let mut explicit_ssl_mode: Option<MysqlSslMode> = None;
    let mut require_ssl: Option<bool> = None;
    let mut verify_ca: Option<bool> = None;
    let mut verify_identity: Option<bool> = None;
    let mut built_in_roots: Option<bool> = None;

    for (k, v) in parsed.query_pairs() {
        let key_lower = k.to_ascii_lowercase();
        match key_lower.as_str() {
            "socket" if !v.is_empty() => socket = Some(v.into_owned()),
            "require_ssl" => require_ssl = Some(parse_mysql_bool("require_ssl", &v)?),
            "verify_ca" => verify_ca = Some(parse_mysql_bool("verify_ca", &v)?),
            "verify_identity" => {
                verify_identity = Some(parse_mysql_bool("verify_identity", &v)?);
            }
            "built_in_roots" => {
                built_in_roots = Some(parse_mysql_bool("built_in_roots", &v)?);
            }
            "ssl-mode" | "ssl_mode" | "sslmode" | "tls" => {
                explicit_ssl_mode = Some(match v.to_ascii_lowercase().as_str() {
                    "disabled" | "disable" | "false" | "0" | "none" => MysqlSslMode::Disabled,
                    "preferred" | "prefer" => MysqlSslMode::Preferred,
                    "required" | "require" | "true" | "1" => MysqlSslMode::Required,
                    "verify_ca" | "verify-ca" => MysqlSslMode::VerifyCa,
                    "verify_identity" | "verify-identity" | "verify_full" | "verify-full" => {
                        MysqlSslMode::VerifyIdentity
                    }
                    other => {
                        return Err(anyhow!("Unsupported MySQL SSL mode '{k}={other}'"));
                    }
                });
            }
            other if is_unsupported_mysql_ssl_param(other) => {
                return Err(anyhow!("Unsupported MySQL SSL/TLS URL parameter: {k}"));
            }
            _ => {}
        }
    }

    if verify_ca == Some(false) && verify_identity == Some(true) {
        return Err(anyhow!(
            "Conflicting MySQL SSL options: verify_identity=true requires verify_ca=true"
        ));
    }
    if require_ssl == Some(false) && (verify_ca == Some(true) || verify_identity == Some(true)) {
        return Err(anyhow!(
            "Conflicting MySQL SSL options: require_ssl=false conflicts with certificate verification"
        ));
    }

    let ssl_mode = match explicit_ssl_mode {
        Some(mode) => {
            if require_ssl == Some(false) && mode != MysqlSslMode::Disabled {
                return Err(anyhow!(
                    "Conflicting MySQL SSL options: require_ssl=false conflicts with ssl-mode"
                ));
            }
            if require_ssl == Some(true) && mode == MysqlSslMode::Disabled {
                return Err(anyhow!(
                    "Conflicting MySQL SSL options: require_ssl=true conflicts with ssl-mode=disabled"
                ));
            }
            match mode {
                MysqlSslMode::Disabled => {
                    if verify_ca == Some(true) || verify_identity == Some(true) {
                        return Err(anyhow!(
                            "Conflicting MySQL SSL options: ssl-mode=disabled conflicts with certificate verification"
                        ));
                    }
                    MysqlSslMode::Disabled
                }
                MysqlSslMode::Preferred => {
                    if verify_identity == Some(true) {
                        MysqlSslMode::VerifyIdentity
                    } else if verify_ca == Some(true) {
                        MysqlSslMode::VerifyCa
                    } else {
                        MysqlSslMode::Preferred
                    }
                }
                MysqlSslMode::Required => {
                    if verify_identity == Some(true) {
                        MysqlSslMode::VerifyIdentity
                    } else if verify_ca == Some(true) {
                        MysqlSslMode::VerifyCa
                    } else {
                        MysqlSslMode::Required
                    }
                }
                MysqlSslMode::VerifyCa => {
                    if verify_ca == Some(false) {
                        return Err(anyhow!(
                            "Conflicting MySQL SSL options: ssl-mode=verify_ca conflicts with verify_ca=false"
                        ));
                    }
                    if verify_identity == Some(true) {
                        MysqlSslMode::VerifyIdentity
                    } else {
                        MysqlSslMode::VerifyCa
                    }
                }
                MysqlSslMode::VerifyIdentity => {
                    if verify_ca == Some(false) || verify_identity == Some(false) {
                        return Err(anyhow!(
                            "Conflicting MySQL SSL options: ssl-mode=verify_identity conflicts with disabled verification"
                        ));
                    }
                    MysqlSslMode::VerifyIdentity
                }
            }
        }
        None => match require_ssl {
            // Match mysql_async semantics: require_ssl=true enables full CA + hostname
            // verification by default; verify_ca=false disables cert checks and
            // verify_identity=false disables hostname checks while keeping CA verification.
            Some(true) => {
                if verify_ca == Some(false) {
                    MysqlSslMode::Required
                } else if verify_identity == Some(false) {
                    MysqlSslMode::VerifyCa
                } else {
                    MysqlSslMode::VerifyIdentity
                }
            }
            Some(false) => MysqlSslMode::Disabled,
            None => {
                if verify_identity == Some(true) {
                    MysqlSslMode::VerifyIdentity
                } else if verify_ca == Some(true) {
                    MysqlSslMode::VerifyCa
                } else {
                    MysqlSslMode::Preferred
                }
            }
        },
    };
    let built_in_roots = built_in_roots.unwrap_or(true);

    let host = parsed
        .host_str()
        .map(|h| h.trim_matches(|c| c == '[' || c == ']').to_string())
        .unwrap_or_default();

    if host.is_empty() && socket.is_none() {
        return Err(anyhow!("MySQL URL is missing a host"));
    }

    let database = {
        let path = parsed.path().trim_start_matches('/');
        if path.is_empty() {
            None
        } else {
            Some(percent_decode_str(path).decode_utf8_lossy().into_owned())
        }
    };

    Ok(MysqlUrl {
        host,
        port: parsed.port().unwrap_or(DEFAULT_MYSQL_PORT),
        user,
        password,
        database,
        socket,
        ssl_mode,
        built_in_roots,
    })
}

pub fn generate_mysql_cache_key(mysql_url: &str) -> String {
    format!("MySQL:{}", hex::encode(super::crypto_hash::sha1(mysql_url.as_bytes())))
}

fn is_local_host(host: &str) -> bool {
    let host = host.trim_matches(|c| c == '[' || c == ']').trim();
    let lower = host.to_ascii_lowercase();

    if matches!(
        lower.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "localhost6"
            | "localhost6.localdomain6"
            | "ip6-localhost"
            | "ip6-loopback"
    ) {
        return true;
    }

    if matches!(lower.as_str(), "0.0.0.0" | "::") {
        return true;
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback() || ip.is_unspecified();
    }

    false
}

fn targets_localhost(opts: &MysqlUrl) -> bool {
    if opts.socket.is_some() {
        return true;
    }
    is_local_host(&opts.host)
}

#[derive(Debug)]
struct MysqlTimeoutError;

impl std::fmt::Display for MysqlTimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MySQL operation timed out")
    }
}

impl std::error::Error for MysqlTimeoutError {}

fn is_io_timeout(err: &std::io::Error) -> bool {
    matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

fn is_mysql_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.is::<MysqlTimeoutError>()
            || cause.downcast_ref::<std::io::Error>().is_some_and(is_io_timeout)
    })
}

fn remaining_deadline(deadline: Option<Instant>) -> Result<Option<Duration>> {
    match deadline {
        None => Ok(None),
        Some(dl) => {
            let now = Instant::now();
            if now >= dl {
                Err(anyhow::Error::new(MysqlTimeoutError))
            } else {
                Ok(Some((dl - now).max(Duration::from_millis(1))))
            }
        }
    }
}

/// Lightweight synchronous MySQL v10 wire-protocol client used by both validation and access-map.
#[doc(hidden)]
pub struct MysqlClient {
    stream: Option<DynStream>,
    seq: u8,
    caps: u32,
    io_timeout: Option<Duration>,
}

impl MysqlClient {
    pub async fn connect(opts: &MysqlUrl, lax_tls: bool) -> Result<Self> {
        let opts = opts.clone();
        http_client::spawn_blocking_future(move || Self::connect_sync(&opts, lax_tls)).await
    }

    pub fn connect_sync(opts: &MysqlUrl, lax_tls: bool) -> Result<Self> {
        Self::connect_with_state_sync(opts, lax_tls, None, None, None)
    }

    /// Resolves the target MySQL host under the SSRF policy and connects using
    /// only the pinned socket addresses.
    pub async fn connect_with_policy(
        opts: &MysqlUrl,
        lax_tls: bool,
        allow_internal_ips: bool,
    ) -> Result<Self> {
        let opts = opts.clone();
        http_client::spawn_blocking_future(move || {
            Self::connect_with_policy_sync(&opts, lax_tls, allow_internal_ips)
        })
        .await
    }

    /// Synchronous counterpart to [`Self::connect_with_policy`].
    pub fn connect_with_policy_sync(
        opts: &MysqlUrl,
        lax_tls: bool,
        allow_internal_ips: bool,
    ) -> Result<Self> {
        if opts.host.is_empty() {
            return Err(anyhow!("Unix-socket MySQL connections are not supported"));
        }
        let pinned_addrs = resolve_host_addresses_sync(&opts.host, opts.port, allow_internal_ips)
            .map_err(|e| {
            if e.downcast_ref::<SsrfBlockedError>().is_some() {
                anyhow!("{SSRF_BLOCKED_MESSAGE}: {e}")
            } else {
                anyhow!("MySQL DNS resolution failed: {e}")
            }
        })?;
        Self::connect_with_state_sync(opts, lax_tls, Some(&pinned_addrs), None, None)
    }

    /// Set read/write timeouts on the underlying socket.
    pub fn set_io_timeout(&mut self, timeout: Option<Duration>) {
        self.io_timeout = timeout;
        if let Some(stream) = &self.stream {
            stream.set_io_timeout(timeout);
        }
    }

    fn connect_with_state_sync(
        opts: &MysqlUrl,
        lax_tls: bool,
        pinned_addrs: Option<&[SocketAddr]>,
        tcp_connected: Option<&AtomicBool>,
        deadline: Option<Instant>,
    ) -> Result<Self> {
        if opts.host.is_empty() {
            return Err(anyhow!("Unix-socket MySQL connections are not supported"));
        }
        let resolved: Vec<SocketAddr>;
        let addrs: &[SocketAddr] = match pinned_addrs {
            Some(addrs) => addrs,
            None => {
                resolved = (opts.host.as_str(), opts.port)
                    .to_socket_addrs()
                    .map_err(|e| {
                        anyhow::Error::new(TcpConnectError(format!("TCP connect failed: {e}")))
                    })?
                    .collect();
                &resolved
            }
        };
        let tcp = http_client::connect_tcp_with_timeout(addrs, remaining_deadline(deadline)?)
            .map_err(|e| {
                if is_io_timeout(&e) {
                    anyhow::Error::new(MysqlTimeoutError)
                } else {
                    anyhow::Error::new(TcpConnectError(format!("TCP connect failed: {e}")))
                }
            })?;
        if let Some(flag) = tcp_connected {
            flag.store(true, Ordering::Release);
        }
        let _ = tcp.set_nodelay(true);
        Self::handshake_sync(tcp, opts, lax_tls, deadline)
    }

    fn handshake_sync(
        mut tcp: TcpStream,
        opts: &MysqlUrl,
        lax_tls: bool,
        deadline: Option<Instant>,
    ) -> Result<Self> {
        let (seq, greeting) = {
            let mut bounded = DeadlineRef::new(&mut tcp, deadline);
            read_packet(&mut bounded)?
        };
        let mut next_seq = seq.wrapping_add(1);

        let hs = parse_handshake_v10(&greeting)?;

        let mut client_caps = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | (hs.server_caps
                & (CLIENT_PLUGIN_AUTH
                    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
                    | CLIENT_DEPRECATE_EOF));
        if opts.database.is_some() {
            client_caps |= CLIENT_CONNECT_WITH_DB;
        }

        let use_tls = match opts.ssl_mode {
            MysqlSslMode::Disabled => false,
            MysqlSslMode::Preferred => (hs.server_caps & CLIENT_SSL) != 0,
            MysqlSslMode::Required | MysqlSslMode::VerifyCa | MysqlSslMode::VerifyIdentity => {
                if (hs.server_caps & CLIENT_SSL) == 0 {
                    return Err(anyhow!("MySQL server does not support TLS"));
                }
                true
            }
        };

        let mut stream: DynStream = if use_tls {
            client_caps |= CLIENT_SSL;
            let mut ssl_req = Vec::with_capacity(32);
            ssl_req.extend_from_slice(&client_caps.to_le_bytes());
            ssl_req.extend_from_slice(&(MAX_PACKET_SIZE as u32).to_le_bytes());
            ssl_req.push(45); // utf8mb4_0900_ai_ci / utf8mb4
            ssl_req.extend_from_slice(&[0u8; 23]);
            tcp.set_io_timeout(remaining_deadline(deadline)?);
            write_packet(&mut tcp, next_seq, &ssl_req)?;
            next_seq = next_seq.wrapping_add(1);

            // Honor the caller's strict/lax TLS policy; never weaken strict TLS for
            // PREFERRED/REQUIRED. VERIFY_CA verifies the CA chain without hostname identity;
            // all other strict TLS modes verify both CA chain and hostname identity.
            let verify_hostname = !matches!(opts.ssl_mode, MysqlSslMode::VerifyCa);
            let config =
                tls_client_config_with_options(lax_tls, verify_hostname, opts.built_in_roots)?;
            let server_name = ServerName::try_from(opts.host.clone())
                .map_err(|_| anyhow!("invalid TLS server name: {}", opts.host))?;
            tcp.set_io_timeout(remaining_deadline(deadline)?);
            let tls = connect_rustls_stream(config, server_name, tcp, deadline).map_err(|e| {
                if is_mysql_timeout(&e) {
                    anyhow::Error::new(MysqlTimeoutError)
                } else {
                    anyhow!("MySQL TLS handshake failed: {e}")
                }
            })?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        let mut plugin = if hs.plugin_name.is_empty() {
            "mysql_native_password".to_string()
        } else {
            hs.plugin_name
        };
        let mut scramble = hs.scramble;

        let auth_resp = compute_auth_response(&plugin, &opts.password, &scramble, use_tls)?;
        let mut resp = Vec::with_capacity(128);
        resp.extend_from_slice(&client_caps.to_le_bytes());
        resp.extend_from_slice(&(MAX_PACKET_SIZE as u32).to_le_bytes());
        resp.push(45); // utf8mb4
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(opts.user.as_bytes());
        resp.push(0);
        if (client_caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0 {
            write_lenenc_int(&mut resp, auth_resp.len() as u64);
            resp.extend_from_slice(&auth_resp);
        } else if (client_caps & CLIENT_SECURE_CONNECTION) != 0 {
            resp.push(u8::try_from(auth_resp.len()).unwrap_or(u8::MAX));
            resp.extend_from_slice(&auth_resp);
        } else {
            resp.extend_from_slice(&auth_resp);
            resp.push(0);
        }
        if let Some(db) = opts.database.as_deref() {
            resp.extend_from_slice(db.as_bytes());
            resp.push(0);
        }
        if (client_caps & CLIENT_PLUGIN_AUTH) != 0 {
            resp.extend_from_slice(plugin.as_bytes());
            resp.push(0);
        }

        {
            let mut bounded = DeadlineRef::new(&mut *stream, deadline);
            write_packet(&mut bounded, next_seq, &resp)?;
        }

        // Authentication exchange loop (bounded to avoid infinite challenge loops).
        for _ in 0..8 {
            let (srv_seq, pkt) = {
                let mut bounded = DeadlineRef::new(&mut *stream, deadline);
                read_packet(&mut bounded)?
            };
            next_seq = srv_seq.wrapping_add(1);
            if pkt.is_empty() {
                return Err(anyhow!("empty MySQL authentication packet"));
            }
            match pkt[0] {
                0x00 => {
                    return Ok(Self {
                        stream: Some(stream),
                        seq: 0,
                        caps: client_caps,
                        io_timeout: None,
                    });
                }
                0xFF => return Err(parse_err_packet(&pkt)),
                0xFE => {
                    // AuthSwitchRequest: 0xFE | plugin_name\0 | scramble[\0]
                    let rest = &pkt[1..];
                    let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                    plugin = String::from_utf8_lossy(&rest[..nul]).into_owned();
                    let raw_scramble = if nul < rest.len() { &rest[nul + 1..] } else { &[] };
                    scramble = raw_scramble.strip_suffix(&[0]).unwrap_or(raw_scramble).to_vec();
                    let switched =
                        compute_auth_response(&plugin, &opts.password, &scramble, use_tls)?;
                    let mut bounded = DeadlineRef::new(&mut *stream, deadline);
                    write_packet(&mut bounded, next_seq, &switched)?;
                }
                0x01 => {
                    // AuthMoreData (caching_sha2_password)
                    if pkt.len() < 2 {
                        return Err(anyhow!("truncated MySQL AuthMoreData packet"));
                    }
                    match pkt[1] {
                        0x03 => {
                            // Fast auth succeeded; next packet must be OK.
                            continue;
                        }
                        0x04 => {
                            // Full authentication required.
                            if use_tls {
                                let mut plain = opts.password.as_bytes().to_vec();
                                plain.push(0);
                                let mut bounded = DeadlineRef::new(&mut *stream, deadline);
                                write_packet(&mut bounded, next_seq, &plain)?;
                            } else {
                                // Request server's RSA public key (0x02).
                                let mut bounded = DeadlineRef::new(&mut *stream, deadline);
                                write_packet(&mut bounded, next_seq, &[0x02])?;
                                let (key_seq, key_pkt) = read_packet(&mut bounded)?;
                                next_seq = key_seq.wrapping_add(1);
                                if key_pkt.first() == Some(&0xFF) {
                                    return Err(parse_err_packet(&key_pkt));
                                }
                                if key_pkt.first() != Some(&0x01) {
                                    return Err(anyhow!(
                                        "unexpected MySQL public key packet header: {:?}",
                                        key_pkt.first()
                                    ));
                                }
                                let encrypted = encrypt_password_oaep(
                                    &key_pkt[1..],
                                    &opts.password,
                                    &scramble,
                                )?;
                                write_packet(&mut bounded, next_seq, &encrypted)?;
                            }
                        }
                        code => {
                            return Err(anyhow!(
                                "unsupported MySQL AuthMoreData status: 0x{code:02x}"
                            ));
                        }
                    }
                }
                tag => return Err(anyhow!("unexpected MySQL auth packet tag: 0x{tag:02x}")),
            }
        }

        Err(anyhow!("MySQL authentication did not complete"))
    }

    /// Execute a SQL query using `COM_QUERY` and return all text rows.
    pub async fn query_rows(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>> {
        let Some(stream) = self.stream.take() else {
            return Err(anyhow!("MySQL connection is closed or unavailable"));
        };
        let mut temp = Self {
            stream: Some(stream),
            seq: self.seq,
            caps: self.caps,
            io_timeout: self.io_timeout,
        };
        let sql = sql.to_owned();
        let (temp, result) = http_client::spawn_blocking_future(move || {
            let result = temp.query_rows_sync(&sql);
            (temp, result)
        })
        .await;
        self.stream = temp.stream;
        self.seq = temp.seq;
        result
    }

    /// Synchronous counterpart to [`Self::query_rows`].
    pub fn query_rows_sync(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>> {
        const MAX_MYSQL_COLUMNS: usize = 4_096;
        const MAX_MYSQL_QUERY_ROWS: usize = 100_000;
        const MAX_MYSQL_QUERY_BYTES: usize = 16 * 1024 * 1024;

        let deadline = self.io_timeout.and_then(effective_timeout).map(|d| Instant::now() + d);
        let stream = self
            .stream
            .as_deref_mut()
            .ok_or_else(|| anyhow!("MySQL connection is closed or unavailable"))?;
        let mut bounded = DeadlineRef::new(stream, deadline);

        self.seq = 0;
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(0x03); // COM_QUERY
        cmd.extend_from_slice(sql.as_bytes());
        write_packet(&mut bounded, self.seq, &cmd)?;

        let (_, first) = read_packet(&mut bounded)?;
        if first.is_empty() {
            return Err(anyhow!("empty MySQL query response"));
        }
        match first[0] {
            0x00 => return Ok(Vec::new()), // OK packet (no resultset)
            0xFF => return Err(parse_err_packet(&first)),
            _ => {}
        }

        let (col_count, _) = read_lenenc_int(&first)?;
        let col_count = usize::try_from(col_count)
            .map_err(|_| anyhow!("MySQL column count overflow: {col_count}"))?;
        if col_count > MAX_MYSQL_COLUMNS {
            return Err(anyhow!(
                "MySQL query result exceeded {MAX_MYSQL_COLUMNS} column limit ({col_count})"
            ));
        }

        let mut total_bytes = first.len();

        // Read column definitions under the same aggregate byte budget and deadline.
        for _ in 0..col_count {
            let (_, pkt) = read_packet(&mut bounded)?;
            if pkt.first() == Some(&0xFF) {
                return Err(parse_err_packet(&pkt));
            }
            total_bytes = total_bytes.saturating_add(pkt.len());
            if total_bytes > MAX_MYSQL_QUERY_BYTES {
                return Err(anyhow!(
                    "MySQL query result exceeded {MAX_MYSQL_QUERY_BYTES} byte limit"
                ));
            }
        }

        // Read intermediate EOF packet unless CLIENT_DEPRECATE_EOF was negotiated.
        if (self.caps & CLIENT_DEPRECATE_EOF) == 0 {
            let (_, eof) = read_packet(&mut bounded)?;
            if eof.first() == Some(&0xFF) {
                return Err(parse_err_packet(&eof));
            }
        }

        let mut rows = Vec::new();
        loop {
            let (_, pkt) = read_packet(&mut bounded)?;
            if pkt.is_empty() {
                return Err(anyhow!("empty MySQL row packet"));
            }
            if pkt[0] == 0xFF {
                return Err(parse_err_packet(&pkt));
            }
            if pkt[0] == 0xFE
                && (((self.caps & CLIENT_DEPRECATE_EOF) != 0 && pkt.len() < 0x00FF_FFFF)
                    || pkt.len() < 9)
            {
                break;
            }
            if rows.len() >= MAX_MYSQL_QUERY_ROWS {
                return Err(anyhow!(
                    "MySQL query result exceeded {MAX_MYSQL_QUERY_ROWS} row limit"
                ));
            }
            total_bytes = total_bytes.saturating_add(pkt.len());
            if total_bytes > MAX_MYSQL_QUERY_BYTES {
                return Err(anyhow!(
                    "MySQL query result exceeded {MAX_MYSQL_QUERY_BYTES} byte limit"
                ));
            }
            let mut row = Vec::with_capacity(col_count.min(64));
            let mut pos = 0usize;
            for _ in 0..col_count {
                if pos >= pkt.len() {
                    return Err(anyhow!("truncated MySQL row packet"));
                }
                if pkt[pos] == 0xFB {
                    row.push(None);
                    pos += 1;
                } else {
                    let (len, consumed) = read_lenenc_int(&pkt[pos..])?;
                    pos += consumed;
                    let len =
                        usize::try_from(len).map_err(|_| anyhow!("MySQL field length overflow"))?;
                    let end = pos
                        .checked_add(len)
                        .ok_or_else(|| anyhow!("MySQL field length overflow"))?;
                    if end > pkt.len() {
                        return Err(anyhow!("truncated MySQL field value"));
                    }
                    let val = String::from_utf8_lossy(&pkt[pos..end]).into_owned();
                    row.push(Some(val));
                    pos = end;
                }
            }
            rows.push(row);
        }

        Ok(rows)
    }

    pub async fn disconnect(self) -> Result<()> {
        http_client::spawn_blocking_future(move || self.disconnect_sync()).await
    }

    pub fn disconnect_sync(mut self) -> Result<()> {
        if let Some(mut stream) = self.stream.take() {
            stream.set_write_timeout_raw(Some(Duration::from_millis(100)));
            let _ = write_packet(&mut *stream, 0, &[0x01]); // COM_QUIT
            stream.shutdown_both();
        }
        Ok(())
    }
}

struct HandshakeV10 {
    server_caps: u32,
    scramble: Vec<u8>,
    plugin_name: String,
}

fn parse_handshake_v10(pkt: &[u8]) -> Result<HandshakeV10> {
    if pkt.is_empty() {
        return Err(anyhow!("empty MySQL handshake packet"));
    }
    if pkt[0] == 0xFF {
        return Err(parse_err_packet(pkt));
    }
    if pkt[0] != 10 {
        return Err(anyhow!("unsupported MySQL protocol version: {}", pkt[0]));
    }
    let rest = &pkt[1..];
    let ver_end =
        rest.iter().position(|&b| b == 0).ok_or_else(|| anyhow!("unterminated server version"))?;
    let mut pos = 1 + ver_end + 1; // past version\0
    if pos + 4 + 8 + 1 + 2 > pkt.len() {
        return Err(anyhow!("truncated MySQL HandshakeV10 packet"));
    }
    pos += 4; // connection_id
    let mut scramble = pkt[pos..pos + 8].to_vec();
    pos += 8 + 1; // auth_plugin_data_part_1 + filler
    let cap_lo = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]);
    pos += 2;

    let mut server_caps = u32::from(cap_lo);
    let mut plugin_name = String::new();

    if pos + 16 <= pkt.len() {
        pos += 1 + 2; // charset + status_flags
        let cap_hi = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]);
        server_caps |= u32::from(cap_hi) << 16;
        pos += 2;
        let auth_len = pkt[pos];
        pos += 1 + 10; // auth_plugin_data_len + 10 reserved bytes

        if (server_caps & CLIENT_SECURE_CONNECTION) != 0 && pos < pkt.len() {
            let part2_len = usize::from(auth_len).saturating_sub(8).max(13).min(pkt.len() - pos);
            let part2 = &pkt[pos..pos + part2_len];
            scramble.extend_from_slice(part2.strip_suffix(&[0]).unwrap_or(part2));
            pos += part2_len;
        }
        if (server_caps & CLIENT_PLUGIN_AUTH) != 0 && pos < pkt.len() {
            let tail = &pkt[pos..];
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            plugin_name = String::from_utf8_lossy(&tail[..end]).into_owned();
        }
    }

    Ok(HandshakeV10 { server_caps, scramble, plugin_name })
}

fn compute_auth_response(
    plugin: &str,
    password: &str,
    scramble: &[u8],
    use_tls: bool,
) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Ok(Vec::new());
    }
    match plugin {
        "mysql_native_password" => {
            let stage1 = super::crypto_hash::sha1(password.as_bytes());
            let stage2 = super::crypto_hash::sha1(&stage1);
            let mixed = super::crypto_hash::sha1_parts(&[scramble, &stage2]);
            Ok(stage1.iter().zip(mixed.iter()).map(|(a, b)| a ^ b).collect())
        }
        "caching_sha2_password" => {
            let stage1 = super::crypto_hash::sha256(password.as_bytes());
            let stage2 = super::crypto_hash::sha256(&stage1);
            let mixed = super::crypto_hash::sha256_parts(&[&stage2, scramble]);
            Ok(stage1.iter().zip(mixed.iter()).map(|(a, b)| a ^ b).collect())
        }
        "mysql_clear_password" => {
            if !use_tls {
                return Err(anyhow!(
                    "refusing mysql_clear_password authentication over unencrypted connection"
                ));
            }
            let mut out = password.as_bytes().to_vec();
            out.push(0);
            Ok(out)
        }
        other => Err(anyhow!("unsupported MySQL authentication plugin: {other}")),
    }
}

fn encrypt_password_oaep(pem_bytes: &[u8], password: &str, scramble: &[u8]) -> Result<Vec<u8>> {
    if scramble.is_empty() {
        return Err(anyhow!("empty MySQL scramble for RSA encryption"));
    }
    let mut xored = password.as_bytes().to_vec();
    xored.push(0);
    for (idx, byte) in xored.iter_mut().enumerate() {
        *byte ^= scramble[idx % scramble.len()];
    }
    let pem_obj = pem::parse(pem_bytes).map_err(|e| anyhow!("invalid MySQL RSA PEM key: {e}"))?;
    let pub_key = PublicEncryptingKey::from_der(pem_obj.contents())
        .map_err(|_| anyhow!("invalid MySQL RSA DER public key"))?;
    let key_bytes = pub_key.key_size_bytes();
    let oaep = OaepPublicEncryptingKey::new(pub_key)
        .map_err(|_| anyhow!("failed to initialize RSA-OAEP encrypting key"))?;
    let mut out = vec![0u8; key_bytes];
    let encrypted = oaep
        .encrypt(&OAEP_SHA1_MGF1SHA1, &xored, &mut out, None)
        .map_err(|_| anyhow!("MySQL RSA-OAEP encryption failed"))?;
    Ok(encrypted.to_vec())
}

fn parse_err_packet(pkt: &[u8]) -> anyhow::Error {
    if pkt.len() < 3 {
        return anyhow!("MySQL server returned malformed ERR packet");
    }
    let code = u16::from_le_bytes([pkt[1], pkt[2]]);
    let msg = if pkt.len() >= 9 && pkt[3] == b'#' {
        String::from_utf8_lossy(&pkt[9..]).into_owned()
    } else {
        String::from_utf8_lossy(&pkt[3..]).into_owned()
    };
    anyhow!("MySQL error {code}: {msg}")
}

fn read_packet<R: Read + ?Sized>(stream: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut payload = Vec::new();
    let mut last_seq;
    loop {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).map_err(|e| {
            if is_io_timeout(&e) {
                anyhow::Error::new(MysqlTimeoutError)
            } else {
                anyhow!("MySQL read failed: {e}")
            }
        })?;
        let len = (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
        last_seq = header[3];
        if payload.len().saturating_add(len) > MAX_PACKET_SIZE {
            return Err(anyhow!("MySQL packet exceeds maximum size ({MAX_PACKET_SIZE} bytes)"));
        }
        let start = payload.len();
        payload.resize(start + len, 0);
        if len > 0 {
            stream.read_exact(&mut payload[start..]).map_err(|e| {
                if is_io_timeout(&e) {
                    anyhow::Error::new(MysqlTimeoutError)
                } else {
                    anyhow!("MySQL read payload failed: {e}")
                }
            })?;
        }
        if len < 0xFF_FFFF {
            break;
        }
    }
    Ok((last_seq, payload))
}

fn write_packet<W: Write + ?Sized>(stream: &mut W, mut seq: u8, payload: &[u8]) -> Result<()> {
    let mut offset = 0usize;
    loop {
        let chunk_len = (payload.len() - offset).min(0xFF_FFFF);
        let header = [
            (chunk_len & 0xFF) as u8,
            ((chunk_len >> 8) & 0xFF) as u8,
            ((chunk_len >> 16) & 0xFF) as u8,
            seq,
        ];
        stream.write_all(&header).map_err(|e| {
            if is_io_timeout(&e) {
                anyhow::Error::new(MysqlTimeoutError)
            } else {
                anyhow!("MySQL write header failed: {e}")
            }
        })?;
        if chunk_len > 0 {
            stream.write_all(&payload[offset..offset + chunk_len]).map_err(|e| {
                if is_io_timeout(&e) {
                    anyhow::Error::new(MysqlTimeoutError)
                } else {
                    anyhow!("MySQL write payload failed: {e}")
                }
            })?;
        }
        offset += chunk_len;
        seq = seq.wrapping_add(1);
        if chunk_len < 0xFF_FFFF {
            break;
        }
    }
    stream.flush().map_err(|e| {
        if is_io_timeout(&e) {
            anyhow::Error::new(MysqlTimeoutError)
        } else {
            anyhow!("MySQL flush failed: {e}")
        }
    })?;
    Ok(())
}

fn write_lenenc_int(buf: &mut Vec<u8>, val: u64) {
    if val < 251 {
        buf.push(val as u8);
    } else if val < (1 << 16) {
        buf.push(0xFC);
        buf.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val < (1 << 24) {
        buf.push(0xFD);
        buf.push((val & 0xFF) as u8);
        buf.push(((val >> 8) & 0xFF) as u8);
        buf.push(((val >> 16) & 0xFF) as u8);
    } else {
        buf.push(0xFE);
        buf.extend_from_slice(&val.to_le_bytes());
    }
}

fn read_lenenc_int(buf: &[u8]) -> Result<(u64, usize)> {
    if buf.is_empty() {
        return Err(anyhow!("unexpected EOF reading MySQL lenenc integer"));
    }
    match buf[0] {
        b @ 0..=250 => Ok((u64::from(b), 1)),
        0xFC if buf.len() >= 3 => Ok((u64::from(u16::from_le_bytes([buf[1], buf[2]])), 3)),
        0xFD if buf.len() >= 4 => {
            Ok((u64::from(buf[1]) | (u64::from(buf[2]) << 8) | (u64::from(buf[3]) << 16), 4))
        }
        0xFE if buf.len() >= 9 => {
            Ok((u64::from_le_bytes(buf[1..9].try_into().expect("8 bytes")), 9))
        }
        other => Err(anyhow!("invalid MySQL lenenc integer prefix: 0x{other:02x}")),
    }
}

/// Validate a MySQL connection URL.
pub async fn validate_mysql(
    mysql_url: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, Vec<String>)> {
    let mysql_url = mysql_url.to_string();
    http_client::spawn_blocking_future(move || {
        validate_mysql_sync(&mysql_url, lax_tls, allow_internal_ips)
    })
    .await
}

/// Synchronous counterpart to [`validate_mysql`].
#[doc(hidden)]
pub fn validate_mysql_sync(
    mysql_url: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, Vec<String>)> {
    validate_mysql_with_scheduler_sync(mysql_url, lax_tls, allow_internal_ips, None)
}

pub(crate) fn validate_mysql_with_scheduler_sync(
    mysql_url: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<(bool, Vec<String>)> {
    let opts = parse_mysql_url(mysql_url)?;

    if targets_localhost(&opts) {
        debug!("Skipping MySQL validation: host is localhost/loopback or unix socket");
        return Ok((false, vec!["skipped localhost/loopback host".into()]));
    }

    // SSRF gate: resolve and pin the verified addresses *before* consulting
    // the host scheduler or dialing TCP so private targets are never masked by
    // an open circuit breaker and cannot rebind between DNS check and connect.
    let pinned_addrs = match resolve_host_addresses_sync(&opts.host, opts.port, allow_internal_ips)
    {
        Ok(addrs) => addrs,
        Err(e) if e.downcast_ref::<SsrfBlockedError>().is_some() => {
            debug!("Skipping MySQL validation: {e}");
            return Ok((false, vec![SSRF_BLOCKED_MESSAGE.into()]));
        }
        Err(e) if e.downcast_ref::<PermanentDnsError>().is_some() => {
            if let Some(scheduler) = host_scheduler {
                scheduler.record_host_port_connect_failure(&opts.host, opts.port);
            }
            return Err(anyhow::Error::new(TcpConnectError(format!(
                "MySQL DNS resolution failed: {e}"
            ))));
        }
        Err(e) => {
            return Err(anyhow!("MySQL DNS resolution failed: {e}"));
        }
    };

    let _host_permit = match host_scheduler {
        Some(scheduler) => match scheduler.acquire_host_port_if_healthy(&opts.host, opts.port) {
            Ok(permit) => permit,
            Err(err) => {
                return Err(anyhow!("Database validation skipped: {}", err.skip_reason()));
            }
        },
        None => None,
    };

    let host = opts.host.clone();
    let db_name = opts.database.clone().unwrap_or_else(|| "mysql".to_string());
    let user = opts.user.clone();

    let tcp_connected = AtomicBool::new(false);
    let deadline = effective_timeout(CONNECT_TIMEOUT).map(|d| Instant::now() + d);
    let res: Result<()> = (|| {
        let mut conn = MysqlClient::connect_with_state_sync(
            &opts,
            lax_tls,
            Some(pinned_addrs.as_slice()),
            Some(&tcp_connected),
            deadline,
        )?;
        conn.set_io_timeout(remaining_deadline(deadline)?);
        conn.query_rows_sync("SELECT 1")?;
        conn.disconnect_sync()?;
        Ok(())
    })();

    match res {
        Ok(()) => {
            if let Some(scheduler) = host_scheduler {
                scheduler.record_host_port_success(&opts.host, opts.port);
            }
            Ok((
                true,
                vec![format!("user={user}"), format!("host={host}"), format!("database={db_name}")],
            ))
        }
        Err(e) if is_mysql_timeout(&e) => {
            let msg = format!("MySQL connection timed out after {CONNECT_TIMEOUT:?}");
            if !tcp_connected.load(Ordering::Acquire) {
                if let Some(scheduler) = host_scheduler {
                    scheduler.record_host_port_connect_failure(&opts.host, opts.port);
                }
                Err(anyhow::Error::new(TcpConnectError(msg)))
            } else {
                Err(anyhow!("{msg}"))
            }
        }
        Err(e) => {
            if e.chain().any(|c| c.is::<TcpConnectError>()) {
                if let Some(scheduler) = host_scheduler {
                    scheduler.record_host_port_connect_failure(&opts.host, opts.port);
                }
                Err(anyhow::Error::new(TcpConnectError(format!("MySQL connection failed: {e}"))))
            } else {
                if let Some(scheduler) = host_scheduler
                    && is_mysql_protocol_reply(&e)
                {
                    scheduler.record_host_port_success(&opts.host, opts.port);
                }
                Err(anyhow!("MySQL connection failed: {e}"))
            }
        }
    }
}

fn is_mysql_protocol_reply(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("mysql error")
        || msg.contains("access denied")
        || msg.contains("authentication failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn rejects_excessive_mysql_column_count() {
        // Send a COM_QUERY reply declaring col_count = 0x0001_0000 (65536 > MAX_MYSQL_COLUMNS).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = read_packet(&mut sock).unwrap();
            // Length-encoded integer 65536 = 0xFD 0x00 0x00 0x01 (0xFE? wait: 0xFC=2B, 0xFD=3B)
            write_packet(&mut sock, 1, &[0xFD, 0x00, 0x00, 0x01]).unwrap();
        });
        let tcp = TcpStream::connect(addr).unwrap();
        let mut client = MysqlClient {
            stream: Some(Box::new(tcp)),
            seq: 0,
            caps: CLIENT_DEPRECATE_EOF,
            io_timeout: Some(Duration::from_secs(2)),
        };
        let err = client.query_rows_sync("SELECT 1").unwrap_err();
        assert!(err.to_string().contains("column limit"), "unexpected error: {err:#}");
        server.join().unwrap();
    }

    #[test]
    fn debug_omits_connection_secrets() {
        let parsed = parse_mysql_url("mysql://user:synthetic-secret@example.invalid/db").unwrap();
        assert!(!format!("{parsed:?}").contains("synthetic-secret"));
    }

    #[test]
    fn rejects_private_ipv4_host() {
        let (valid, meta) = validate_mysql_with_scheduler_sync(
            "mysql://user:pass@10.0.0.1:3306/app",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec![SSRF_BLOCKED_MESSAGE.to_string()]);
    }

    #[test]
    fn rejects_link_local_metadata_host() {
        let (valid, meta) = validate_mysql_with_scheduler_sync(
            "mysql://user:pass@169.254.169.254:3306/app",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec![SSRF_BLOCKED_MESSAGE.to_string()]);
    }

    #[test]
    fn rejects_ipv6_unique_local_host() {
        let (valid, meta) = validate_mysql_with_scheduler_sync(
            "mysql://user:pass@[fd00::1]:3306/app",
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
        let (valid, meta) = validate_mysql_with_scheduler_sync(
            "mysql://user:pass@127.0.0.1:3306/app",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec!["skipped localhost/loopback host".to_string()]);
    }

    fn build_handshake_packet(plugin: &str, scramble: &[u8; 20], caps: u32) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(10); // protocol v10
        p.extend_from_slice(b"8.0.36\0");
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&scramble[..8]);
        p.push(0); // filler
        p.extend_from_slice(&(caps as u16).to_le_bytes());
        p.push(45); // charset
        p.extend_from_slice(&0x0002u16.to_le_bytes()); // status
        p.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
        p.push(21); // auth_plugin_data_len
        p.extend_from_slice(&[0u8; 10]);
        p.extend_from_slice(&scramble[8..]);
        p.push(0);
        p.extend_from_slice(plugin.as_bytes());
        p.push(0);
        p
    }

    #[test]
    fn mysql_wire_caching_sha2_and_query_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let scramble = *b"0123456789abcdefghij";
        let expected_auth =
            compute_auth_response("caching_sha2_password", "s3cret", &scramble, false).unwrap();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let caps = CLIENT_PROTOCOL_41
                | CLIENT_SECURE_CONNECTION
                | CLIENT_PLUGIN_AUTH
                | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
                | CLIENT_DEPRECATE_EOF;
            let hs = build_handshake_packet("caching_sha2_password", &scramble, caps);
            write_packet(&mut sock, 0, &hs).unwrap();

            let (seq, resp) = read_packet(&mut sock).unwrap();
            assert_eq!(seq, 1);
            // Verify user & auth token appear in HandshakeResponse41
            assert!(resp[32..].starts_with(b"alice\0"));
            let auth_len_idx = 32 + b"alice\0".len();
            assert_eq!(resp[auth_len_idx] as usize, expected_auth.len());
            assert_eq!(
                &resp[auth_len_idx + 1..auth_len_idx + 1 + expected_auth.len()],
                expected_auth.as_slice()
            );

            // Fast-auth success (0x01, 0x03) followed by OK packet (0x00)
            write_packet(&mut sock, 2, &[0x01, 0x03]).unwrap();
            write_packet(&mut sock, 3, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]).unwrap();

            // Expect COM_QUERY "SHOW DATABASES"
            let (qseq, qpkt) = read_packet(&mut sock).unwrap();
            assert_eq!(qseq, 0);
            assert_eq!(qpkt[0], 0x03);
            assert_eq!(&qpkt[1..], b"SHOW DATABASES");

            // 1 column resultset with 2 rows ("app", NULL)
            write_packet(&mut sock, 1, &[0x01]).unwrap();
            write_packet(&mut sock, 2, &[0x03, b'd', b'e', b'f']).unwrap();
            write_packet(&mut sock, 3, &[0x03, b'a', b'p', b'p']).unwrap();
            write_packet(&mut sock, 4, &[0xFB]).unwrap();
            write_packet(&mut sock, 5, &[0xFE, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]).unwrap();

            let (_, quit) = read_packet(&mut sock).unwrap();
            assert_eq!(quit, &[0x01]);
        });

        let opts = parse_mysql_url(&format!("mysql://alice:s3cret@127.0.0.1:{port}/mydb")).unwrap();
        let mut client = MysqlClient::connect_sync(&opts, false).unwrap();
        let rows = client.query_rows_sync("SHOW DATABASES").unwrap();
        assert_eq!(rows, vec![vec![Some("app".to_string())], vec![None]]);
        client.disconnect_sync().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn mysql_wire_auth_switch_to_native_password() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let scramble1 = *b"aaaaaaaaaaaaaaaaaaaa";
        let scramble2 = *b"bbbbbbbbbbbbbbbbbbbb";
        let expected_native =
            compute_auth_response("mysql_native_password", "pass123", &scramble2, false).unwrap();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH;
            let hs = build_handshake_packet("caching_sha2_password", &scramble1, caps);
            write_packet(&mut sock, 0, &hs).unwrap();
            let _ = read_packet(&mut sock).unwrap();

            // Send AuthSwitchRequest to mysql_native_password with scramble2
            let mut sw = vec![0xFE];
            sw.extend_from_slice(b"mysql_native_password\0");
            sw.extend_from_slice(&scramble2);
            sw.push(0);
            write_packet(&mut sock, 2, &sw).unwrap();

            let (seq, switched) = read_packet(&mut sock).unwrap();
            assert_eq!(seq, 3);
            assert_eq!(switched, expected_native);
            write_packet(&mut sock, 4, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]).unwrap();
        });

        let opts = parse_mysql_url(&format!("mysql://bob:pass123@127.0.0.1:{port}/")).unwrap();
        let client = MysqlClient::connect_sync(&opts, false).unwrap();
        client.disconnect_sync().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn mysql_handles_large_deprecate_eof_ok_packet_and_rejects_clear_password_without_tls() {
        assert!(compute_auth_response("mysql_clear_password", "pw", b"1234", false).is_err());
        assert!(compute_auth_response("mysql_clear_password", "pw", b"1234", true).is_ok());

        let req = parse_mysql_url("mysql://u:p@db.example.com/db?require_ssl=true").unwrap();
        assert_eq!(req.ssl_mode, MysqlSslMode::VerifyIdentity);
        assert!(req.built_in_roots);

        let req_ca =
            parse_mysql_url("mysql://u:p@db.example.com/db?require_ssl=true&verify_identity=false")
                .unwrap();
        assert_eq!(req_ca.ssl_mode, MysqlSslMode::VerifyCa);

        let req_lax =
            parse_mysql_url("mysql://u:p@db.example.com/db?require_ssl=true&verify_ca=false")
                .unwrap();
        assert_eq!(req_lax.ssl_mode, MysqlSslMode::Required);

        let no_roots =
            parse_mysql_url("mysql://u:p@db.example.com/db?require_ssl=true&built_in_roots=false")
                .unwrap();
        assert_eq!(no_roots.ssl_mode, MysqlSslMode::VerifyIdentity);
        assert!(!no_roots.built_in_roots);

        let vca = parse_mysql_url("mysql://u:p@db.example.com/db?ssl-mode=verify_ca").unwrap();
        assert_eq!(vca.ssl_mode, MysqlSslMode::VerifyCa);
        let ver =
            parse_mysql_url("mysql://u:p@db.example.com/db?ssl-mode=verify_identity").unwrap();
        assert_eq!(ver.ssl_mode, MysqlSslMode::VerifyIdentity);

        // Fail closed on invalid SSL modes, invalid booleans, conflicting flags, and unsupported SSL params.
        for bad in [
            "mysql://u:p@db.example.com/db?ssl-mode=bogus",
            "mysql://u:p@db.example.com/db?require_ssl=maybe",
            "mysql://u:p@db.example.com/db?verify_ca=maybe",
            "mysql://u:p@db.example.com/db?verify_identity=maybe",
            "mysql://u:p@db.example.com/db?built_in_roots=maybe",
            "mysql://u:p@db.example.com/db?verify_ca=false&verify_identity=true",
            "mysql://u:p@db.example.com/db?require_ssl=false&verify_ca=true",
            "mysql://u:p@db.example.com/db?require_ssl=true&ssl-mode=disabled",
            "mysql://u:p@db.example.com/db?ssl-mode=verify_identity&verify_identity=false",
            "mysql://u:p@db.example.com/db?ssl-ca=/etc/ssl/ca.pem",
            "mysql://u:p@db.example.com/db?root_certs=/etc/ssl/ca.pem",
            "mysql://u:p@db.example.com/db?client_identity=/etc/ssl/client.p12",
            "mysql://u:p@db.example.com/db?tls-version=TLSv1.3",
        ] {
            assert!(parse_mysql_url(bad).is_err(), "expected MySQL URL to fail closed: {bad}");
        }

        // Structural detection must NOT suppress valid MySQL credentials carrying
        // unsupported SSL/TLS parameters, while still rejecting malformed URIs.
        for detectable in [
            "mysql://u:p@db.example.com/db?ssl-ca=/etc/ssl/ca.pem",
            "mysql://u:p@db.example.com/db?root_certs=/etc/ssl/ca.pem",
            "mysql://u:p@db.example.com/db?client_identity=/etc/ssl/client.p12",
            "mysql://u:p@db.example.com/db?tls-version=TLSv1.3",
            "mysql://u:p@db.example.com:3306/db?ssl-mode=VERIFY_IDENTITY&ssl-ca=/ca.pem",
        ] {
            assert!(
                looks_like_mysql_uri(detectable),
                "expected detection to keep valid MySQL credential: {detectable}"
            );
        }
        for invalid in [
            "mysql://u:p@db.example.com:70000/db",
            "mysql://u@db.example.com/db",
            "mysql://:p@db.example.com/db",
            "mysql://u:p@/db",
            "postgres://u:p@db.example.com/db",
        ] {
            assert!(
                !looks_like_mysql_uri(invalid),
                "expected detection to reject invalid MySQL URI: {invalid}"
            );
        }

        // Verify CLIENT_DEPRECATE_EOF OK packet >= 9 bytes (e.g. with session state info)
        // terminates query_rows cleanly instead of being misparsed as a data row.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let scramble = *b"0123456789abcdefghij";
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let caps = CLIENT_PROTOCOL_41
                | CLIENT_SECURE_CONNECTION
                | CLIENT_PLUGIN_AUTH
                | CLIENT_DEPRECATE_EOF;
            let hs = build_handshake_packet("mysql_native_password", &scramble, caps);
            write_packet(&mut sock, 0, &hs).unwrap();
            let _ = read_packet(&mut sock).unwrap();
            write_packet(&mut sock, 2, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]).unwrap();

            let _ = read_packet(&mut sock).unwrap();
            // 1 column resultset, 1 row, terminated by a 14-byte 0xFE OK packet
            write_packet(&mut sock, 1, &[0x01]).unwrap();
            write_packet(&mut sock, 2, &[0x03, b'd', b'e', b'f']).unwrap();
            write_packet(&mut sock, 3, &[0x02, b'o', b'k']).unwrap();
            write_packet(
                &mut sock,
                4,
                &[
                    0xFE, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x05, b's', b't', b'a', b't',
                    b'e',
                ],
            )
            .unwrap();
            let _ = read_packet(&mut sock).unwrap();
        });

        let opts = parse_mysql_url(&format!("mysql://u:p@127.0.0.1:{port}/db")).unwrap();
        let mut client = MysqlClient::connect_sync(&opts, false).unwrap();
        let rows = client.query_rows_sync("SELECT 1").unwrap();
        assert_eq!(rows, vec![vec![Some("ok".to_string())]]);
        client.disconnect_sync().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn mysql_ssrf_runs_before_circuit_breaker_and_nxdomain_is_not_ssrf() {
        let scheduler = HostScheduler::for_test(8, 1, Duration::from_secs(60));
        scheduler.record_host_port_connect_failure("10.0.0.1", 3306);
        assert!(!scheduler.check_host_port("10.0.0.1", 3306));

        let (valid, meta) = validate_mysql_with_scheduler_sync(
            "mysql://user:pass@10.0.0.1:3306/app",
            false,
            false,
            Some(&scheduler),
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(meta, vec![SSRF_BLOCKED_MESSAGE.to_string()]);

        // Unresolvable hostname (NXDOMAIN) must NOT be misclassified as SSRF blocked.
        let nx_host = "definitely-nonexistent-kf-mysql-test.invalid";
        let nx_res = validate_mysql_with_scheduler_sync(
            &format!("mysql://user:pass@{nx_host}:3306/app"),
            false,
            true,
            Some(&scheduler),
        );
        assert!(nx_res.is_err(), "NXDOMAIN must return Err, not SSRF_BLOCKED_MESSAGE");
    }
}

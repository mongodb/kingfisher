use std::{
    cmp::Reverse,
    collections::HashMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime},
};

use super::aws_types::Credentials;
use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use kingfisher_core::hex;
use log::debug;
use rustls::pki_types::ServerName;

use super::{
    aws::sign_aws_v4_headers,
    bson_lite::{BsonDoc, BsonValue},
    host_scheduler::{HostAcquireOutcome, HostPermit, HostScheduler},
    http_client,
    http_validation::{
        PermanentDnsError, SSRF_BLOCKED_MESSAGE, SsrfBlockedError, resolve_host_addresses_sync,
    },
    limits::effective_timeout,
    raw::{DynStream, SyncStream, connect_rustls_stream, tls_client_config},
};

const DEFAULT_MONGO_PORT: u16 = 27017;
const OP_MSG: i32 = 2013;
const MAX_WIRE_MESSAGE_BYTES: usize = 48 * 1024 * 1024;
const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;

const FAST_CONNECT_MS: u64 = 700;
const FAST_SELECT_MS: u64 = 300;
const SRV_PARSE_MS: u64 = 2_000;
const SRV_CONNECT_MS: u64 = 2_500;
const SRV_SELECT_MS: u64 = 2_500;

fn is_io_timeout(err: &std::io::Error) -> bool {
    matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

fn remaining_until(deadline: Option<Instant>) -> Option<Duration> {
    deadline.map(|dl| dl.saturating_duration_since(Instant::now()))
}

/// Options controlling how [`MongoClient::connect`] dials a MongoDB URI.
#[derive(Debug, Clone)]
pub struct MongoConnectOptions {
    /// Force TLS enabled with invalid certificate verification bypassed.
    pub force_lax_tls: bool,
    /// Per-host TCP/TLS connect deadline (`None` disables the timeout).
    pub connect_timeout: Option<Duration>,
    /// Per-command wire I/O deadline (`None` disables the timeout).
    pub io_timeout: Option<Duration>,
    /// DNS SRV/TXT lookup deadline for `mongodb+srv://` URIs (`None` disables).
    pub srv_timeout: Option<Duration>,
    /// Whether private/internal IP targets are permitted (bypassing the SSRF gate).
    pub allow_internal_ips: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MongoHost {
    Tcp { host: String, port: Option<u16> },
    Unix(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AuthMechanism {
    ScramSha256,
    ScramSha1,
    Plain,
    MongoDbAws,
}

#[derive(Clone)]
struct ParsedMongoUri {
    is_srv: bool,
    username: Option<String>,
    password: Option<String>,
    hosts: Vec<MongoHost>,
    default_db: Option<String>,
    auth_source: Option<String>,
    replica_set: Option<String>,
    load_balanced: Option<bool>,
    direct_connection: Option<bool>,
    auth_mechanism: Option<AuthMechanism>,
    auth_mechanism_properties: HashMap<String, String>,
    tls: Option<bool>,
    connect_timeout_ms: Option<u64>,
}

impl std::fmt::Debug for ParsedMongoUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedMongoUri").field("is_srv", &self.is_srv).finish_non_exhaustive()
    }
}

#[derive(Debug)]
enum MongoWireError {
    InvalidUri(String),
    SsrfBlocked(String),
    /// All target hosts were skipped because their dead-host circuit breakers are open.
    CircuitOpen(String),
    /// Pre-handshake TCP connect or DNS resolution timeout.
    ConnectTimeout(String),
    /// Post-connect command/wire I/O timeout.
    Timeout(String),
    /// Pre-handshake TCP connect or DNS resolution failure.
    Connect(String),
    /// TLS configuration or handshake failure (host was reachable over TCP).
    Tls(String),
    /// Post-connect wire I/O failure.
    WireIo(String),
    AuthOrCommand(String),
}

impl std::fmt::Display for MongoWireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUri(m)
            | Self::SsrfBlocked(m)
            | Self::CircuitOpen(m)
            | Self::ConnectTimeout(m)
            | Self::Timeout(m)
            | Self::Connect(m)
            | Self::Tls(m)
            | Self::WireIo(m)
            | Self::AuthOrCommand(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for MongoWireError {}

/// Lightweight synchronous MongoDB wire-protocol (`OP_MSG`) client supporting
/// `mongodb://`, `mongodb+srv://`, TLS, `SCRAM-SHA-256`, `SCRAM-SHA-1`,
/// `PLAIN`, and `MONGODB-AWS`.
pub struct MongoClient {
    stream: Option<DynStream>,
    next_request_id: i32,
    io_timeout: Option<Duration>,
    connected_target: (String, u16),
    _host_permit: Option<HostPermit>,
}

impl MongoClient {
    /// Parse a MongoDB URI, resolve SRV records if applicable, connect,
    /// complete the `hello` handshake, and authenticate.
    pub async fn connect(uri: &str, opts: MongoConnectOptions) -> Result<Self> {
        let uri = uri.to_string();
        http_client::spawn_blocking_future(move || Self::connect_sync(&uri, opts)).await
    }

    /// Synchronous counterpart to [`Self::connect`].
    pub fn connect_sync(uri: &str, opts: MongoConnectOptions) -> Result<Self> {
        Self::connect_inner(uri, opts, None).map_err(|e| anyhow!("{e}"))
    }

    fn connect_inner(
        uri: &str,
        opts: MongoConnectOptions,
        host_scheduler: Option<&HostScheduler>,
    ) -> std::result::Result<Self, MongoWireError> {
        let mut parsed = parse_mongo_uri(uri).map_err(MongoWireError::InvalidUri)?;

        if parsed.is_srv {
            let srv_host = match parsed.hosts.first() {
                Some(MongoHost::Tcp { host, .. }) => host.clone(),
                _ => {
                    return Err(MongoWireError::InvalidUri(
                        "mongodb+srv URI must specify a single hostname".to_string(),
                    ));
                }
            };
            if let Some(scheduler) = host_scheduler
                && !scheduler.check_host_port(&srv_host, DEFAULT_MONGO_PORT)
            {
                return Err(MongoWireError::CircuitOpen(
                    "MongoDB validation skipped: host circuit breaker is open".to_string(),
                ));
            }
            let srv_deadline =
                opts.srv_timeout.and_then(effective_timeout).map(|d| Instant::now() + d);
            let srv_result = resolve_mongodb_srv(&srv_host, srv_deadline);
            let (srv_hosts, txt_opts) = match srv_result {
                Ok(res) => res,
                Err(e @ (MongoWireError::Connect(_) | MongoWireError::ConnectTimeout(_))) => {
                    if let Some(scheduler) = host_scheduler {
                        scheduler.record_host_port_connect_failure(&srv_host, DEFAULT_MONGO_PORT);
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            parsed.hosts = srv_hosts;
            apply_srv_txt_options(&mut parsed, &txt_opts)?;
        }

        validate_effective_mongo_options(&parsed)?;

        let use_tls = if opts.force_lax_tls { true } else { parsed.tls.unwrap_or(parsed.is_srv) };
        let lax_tls = opts.force_lax_tls;
        let connect_timeout = match (opts.connect_timeout, parsed.connect_timeout_ms) {
            (Some(limit), Some(uri_ms)) if uri_ms > 0 => {
                Some(limit.min(Duration::from_millis(uri_ms)))
            }
            (limit, _) => limit,
        };
        let io_timeout = opts.io_timeout;

        // Resolve all seed hosts concurrently under the SSRF gate *after* SRV expansion
        // and *before* consulting the host scheduler, pinning the verified SocketAddrs.
        let targets = resolve_server_addresses(
            &parsed.hosts,
            opts.allow_internal_ips,
            connect_timeout,
            host_scheduler,
        )?;

        let (stream, connected_target, host_permit) =
            dial_any_target(&targets, use_tls, lax_tls, connect_timeout, host_scheduler)?;
        let mut client = Self {
            stream: Some(stream),
            next_request_id: 1,
            io_timeout,
            connected_target,
            _host_permit: host_permit,
        };
        if let Err(err) = client.handshake_and_auth(&parsed, use_tls) {
            if matches!(err, MongoWireError::AuthOrCommand(_))
                && let Some(scheduler) = host_scheduler
            {
                scheduler.record_host_port_success(
                    &client.connected_target.0,
                    client.connected_target.1,
                );
            }
            return Err(err);
        }
        Ok(client)
    }

    /// Execute a command document against `db_name` via `OP_MSG` and return
    /// the server reply document (failing if `ok != 1`).
    pub async fn run_command(&mut self, db_name: &str, command: BsonDoc) -> Result<BsonDoc> {
        let Some(stream) = self.stream.take() else {
            return Err(anyhow!("MongoDB connection is closed or unavailable"));
        };
        let mut temp = Self {
            stream: Some(stream),
            next_request_id: self.next_request_id,
            io_timeout: self.io_timeout,
            connected_target: self.connected_target.clone(),
            _host_permit: None,
        };
        let db_name = db_name.to_owned();
        let (temp, result) = http_client::spawn_blocking_future(move || {
            let result = temp.run_command_sync(&db_name, command);
            (temp, result)
        })
        .await;
        self.stream = temp.stream;
        self.next_request_id = temp.next_request_id;
        result
    }

    /// Synchronous counterpart to [`Self::run_command`].
    pub fn run_command_sync(&mut self, db_name: &str, command: BsonDoc) -> Result<BsonDoc> {
        self.run_command_inner(db_name, command).map_err(|e| anyhow!("{e}"))
    }

    fn run_command_inner(
        &mut self,
        db_name: &str,
        mut command: BsonDoc,
    ) -> std::result::Result<BsonDoc, MongoWireError> {
        if !command.contains_key("$db") {
            command.insert("$db", db_name);
        }
        let reply = self.send_op_msg(&command)?;
        check_command_ok(&reply)?;
        Ok(reply)
    }

    fn apply_io_deadline(
        &self,
        deadline: Option<Instant>,
    ) -> std::result::Result<(), MongoWireError> {
        let stream = self.stream.as_ref().ok_or_else(|| {
            MongoWireError::WireIo("MongoDB connection is closed or unavailable".to_string())
        })?;
        match deadline {
            None => {
                stream.set_io_timeout(None);
                Ok(())
            }
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    return Err(MongoWireError::Timeout("MongoDB command timed out".to_string()));
                }
                stream.set_io_timeout(Some((dl - now).max(Duration::from_millis(1))));
                Ok(())
            }
        }
    }

    fn send_op_msg(&mut self, doc: &BsonDoc) -> std::result::Result<BsonDoc, MongoWireError> {
        let bson_bytes = doc
            .to_bytes()
            .map_err(|e| MongoWireError::AuthOrCommand(format!("BSON encode failed: {e}")))?;

        let total_len = 16usize
            .checked_add(4)
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(bson_bytes.len()))
            .filter(|&n| n <= MAX_WIRE_MESSAGE_BYTES)
            .ok_or_else(|| MongoWireError::AuthOrCommand("OP_MSG payload too large".to_string()))?;

        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);

        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(&(total_len as i32).to_le_bytes());
        frame.extend_from_slice(&req_id.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes());
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&0u32.to_le_bytes()); // flagBits
        frame.push(0u8); // section kind 0 (body)
        frame.extend_from_slice(&bson_bytes);

        let deadline = self.io_timeout.and_then(effective_timeout).map(|d| Instant::now() + d);

        self.apply_io_deadline(deadline)?;
        self.stream
            .as_mut()
            .ok_or_else(|| {
                MongoWireError::WireIo("MongoDB connection is closed or unavailable".to_string())
            })?
            .write_all(&frame)
            .map_err(|e| {
                if is_io_timeout(&e) {
                    MongoWireError::Timeout("MongoDB command timed out".to_string())
                } else {
                    MongoWireError::WireIo(format!("OP_MSG write failed: {e}"))
                }
            })?;
        self.apply_io_deadline(deadline)?;
        self.stream
            .as_mut()
            .ok_or_else(|| {
                MongoWireError::WireIo("MongoDB connection is closed or unavailable".to_string())
            })?
            .flush()
            .map_err(|e| {
                if is_io_timeout(&e) {
                    MongoWireError::Timeout("MongoDB command timed out".to_string())
                } else {
                    MongoWireError::WireIo(format!("OP_MSG flush failed: {e}"))
                }
            })?;

        let mut header = [0u8; 16];
        self.apply_io_deadline(deadline)?;
        self.stream
            .as_mut()
            .ok_or_else(|| {
                MongoWireError::WireIo("MongoDB connection is closed or unavailable".to_string())
            })?
            .read_exact(&mut header)
            .map_err(|e| {
                if is_io_timeout(&e) {
                    MongoWireError::Timeout("MongoDB command timed out".to_string())
                } else {
                    MongoWireError::WireIo(format!("OP_MSG header read failed: {e}"))
                }
            })?;

        let msg_len = i32::from_le_bytes(header[0..4].try_into().unwrap());
        let op_code = i32::from_le_bytes(header[12..16].try_into().unwrap());
        if msg_len < 21 || (msg_len as usize) > MAX_WIRE_MESSAGE_BYTES {
            return Err(MongoWireError::AuthOrCommand(format!(
                "invalid MongoDB response length: {msg_len}"
            )));
        }
        if op_code != OP_MSG {
            return Err(MongoWireError::AuthOrCommand(format!(
                "unexpected MongoDB response opcode: {op_code}"
            )));
        }

        let body_len = (msg_len as usize) - 16;
        let mut body = vec![0u8; body_len];
        self.apply_io_deadline(deadline)?;
        self.stream
            .as_mut()
            .ok_or_else(|| {
                MongoWireError::WireIo("MongoDB connection is closed or unavailable".to_string())
            })?
            .read_exact(&mut body)
            .map_err(|e| {
                if is_io_timeout(&e) {
                    MongoWireError::Timeout("MongoDB command timed out".to_string())
                } else {
                    MongoWireError::WireIo(format!("OP_MSG body read failed: {e}"))
                }
            })?;

        // Skip 4-byte flagBits; first section must be kind 0 (single BSON doc).
        if body.len() < 10 || body[4] != 0 {
            return Err(MongoWireError::AuthOrCommand(
                "malformed OP_MSG response body".to_string(),
            ));
        }
        let doc_bytes = &body[5..];
        let doc_len = i32::from_le_bytes(doc_bytes[0..4].try_into().unwrap()) as usize;
        if doc_len < 5 || doc_len > doc_bytes.len() {
            return Err(MongoWireError::AuthOrCommand(
                "truncated BSON document in OP_MSG response".to_string(),
            ));
        }
        BsonDoc::from_bytes(&doc_bytes[..doc_len])
            .map_err(|e| MongoWireError::AuthOrCommand(format!("BSON decode failed: {e}")))
    }

    fn handshake_and_auth(
        &mut self,
        parsed: &ParsedMongoUri,
        use_tls: bool,
    ) -> std::result::Result<(), MongoWireError> {
        let auth_source = effective_auth_source(parsed);

        let mut driver = BsonDoc::new();
        driver.insert("name", "kingfisher");
        driver.insert("version", env!("CARGO_PKG_VERSION"));
        let mut os = BsonDoc::new();
        os.insert("type", std::env::consts::OS);
        let mut client_meta = BsonDoc::new();
        client_meta.insert("driver", driver);
        client_meta.insert("os", os);

        let mut hello = BsonDoc::new();
        hello.insert("hello", 1i32);
        hello.insert("client", client_meta);
        hello.insert("$db", "admin");
        if parsed.load_balanced == Some(true) {
            hello.insert("loadBalanced", true);
        }
        if parsed.auth_mechanism.is_none()
            && let Some(user) = parsed.username.as_deref()
        {
            hello.insert("saslSupportedMechs", format!("{auth_source}.{user}"));
        }

        let hello_reply = match self.send_op_msg(&hello) {
            Ok(doc) if is_ok_doc(&doc) => doc,
            Ok(doc) if doc.get_i32("code").ok() == Some(59) => {
                // Legacy MongoDB < 4.4 fallback: `isMaster`.
                let mut legacy = BsonDoc::new();
                legacy.insert("isMaster", 1i32);
                legacy.insert("$db", "admin");
                if parsed.auth_mechanism.is_none()
                    && let Some(user) = parsed.username.as_deref()
                {
                    legacy.insert("saslSupportedMechs", format!("{auth_source}.{user}"));
                }
                let reply = self.send_op_msg(&legacy)?;
                check_command_ok(&reply)?;
                reply
            }
            Ok(doc) => {
                check_command_ok(&doc)?;
                unreachable!()
            }
            Err(e) => return Err(e),
        };

        let mech = match &parsed.auth_mechanism {
            Some(m) => Some(m.clone()),
            None if parsed.username.is_some() => Some(select_scram_mechanism(&hello_reply)),
            None => None,
        };

        if let Some(mech) = mech {
            match mech {
                AuthMechanism::ScramSha256 => {
                    let user = parsed.username.as_deref().unwrap_or("");
                    let pass = parsed.password.as_deref().unwrap_or("");
                    self.auth_scram(&auth_source, user, pass, true)?;
                }
                AuthMechanism::ScramSha1 => {
                    let user = parsed.username.as_deref().unwrap_or("");
                    let pass = parsed.password.as_deref().unwrap_or("");
                    self.auth_scram(&auth_source, user, pass, false)?;
                }
                AuthMechanism::Plain => {
                    if !use_tls {
                        return Err(MongoWireError::Connect(
                            "refusing MongoDB PLAIN authentication over cleartext TCP".to_string(),
                        ));
                    }
                    let user = parsed.username.as_deref().unwrap_or("");
                    let pass = parsed.password.as_deref().unwrap_or("");
                    self.auth_plain(&auth_source, user, pass)?;
                }
                AuthMechanism::MongoDbAws => {
                    self.auth_mongodb_aws(parsed)?;
                }
            }
        }

        Ok(())
    }

    fn auth_plain(
        &mut self,
        auth_source: &str,
        username: &str,
        password: &str,
    ) -> std::result::Result<(), MongoWireError> {
        let mut payload = Vec::with_capacity(username.len() + password.len() + 2);
        payload.push(0);
        payload.extend_from_slice(username.as_bytes());
        payload.push(0);
        payload.extend_from_slice(password.as_bytes());

        let mut cmd = BsonDoc::new();
        cmd.insert("saslStart", 1i32);
        cmd.insert("mechanism", "PLAIN");
        cmd.insert("payload", BsonValue::Binary { subtype: 0, bytes: payload });
        cmd.insert("autoAuthorize", 1i32);
        cmd.insert("$db", auth_source);
        let reply = self.send_op_msg(&cmd)?;
        check_command_ok(&reply)
    }

    fn auth_scram(
        &mut self,
        auth_source: &str,
        username: &str,
        password: &str,
        sha256: bool,
    ) -> std::result::Result<(), MongoWireError> {
        let mechanism = if sha256 { "SCRAM-SHA-256" } else { "SCRAM-SHA-1" };

        let mut nonce_raw = [0u8; 24];
        super::crypto_hash::fill_random(&mut nonce_raw);
        let client_nonce = B64.encode(nonce_raw);

        let gs2_header = "n,,";
        let client_first_bare = format!("n={},r={}", escape_scram_username(username), client_nonce);
        let client_first = format!("{gs2_header}{client_first_bare}");

        let mut opts_doc = BsonDoc::new();
        opts_doc.insert("skipEmptyExchange", true);
        let mut start_cmd = BsonDoc::new();
        start_cmd.insert("saslStart", 1i32);
        start_cmd.insert("mechanism", mechanism);
        start_cmd
            .insert("payload", BsonValue::Binary { subtype: 0, bytes: client_first.into_bytes() });
        start_cmd.insert("autoAuthorize", 1i32);
        start_cmd.insert("options", opts_doc);
        start_cmd.insert("$db", auth_source);
        let start_reply = self.send_op_msg(&start_cmd)?;
        check_command_ok(&start_reply)?;

        let conv_id = start_reply
            .get("conversationId")
            .cloned()
            .ok_or_else(|| MongoWireError::AuthOrCommand("missing conversationId".to_string()))?;
        let server_first_bytes = extract_binary_payload(&start_reply)?;
        let server_first = String::from_utf8(server_first_bytes).map_err(|_| {
            MongoWireError::AuthOrCommand("invalid UTF-8 in SCRAM server-first".to_string())
        })?;

        let (server_nonce, salt, iterations) = parse_scram_server_first(&server_first)?;
        if !server_nonce.starts_with(&client_nonce) {
            return Err(MongoWireError::AuthOrCommand(
                "SCRAM server nonce does not extend client nonce".to_string(),
            ));
        }

        let client_final_no_proof = format!("c=biws,r={server_nonce}");
        let auth_message = format!("{client_first_bare},{server_first},{client_final_no_proof}");

        let (client_proof, expected_server_sig) = if sha256 {
            let salted = derive_scram_sha256_salted_password(password, &salt, iterations)?;
            let client_key = hmac_sha256(&salted, b"Client Key");
            let stored_key: [u8; 32] = super::crypto_hash::sha256(&client_key);
            let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
            let mut proof = [0u8; 32];
            for i in 0..32 {
                proof[i] = client_key[i] ^ client_sig[i];
            }
            let server_key = hmac_sha256(&salted, b"Server Key");
            let server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
            (proof.to_vec(), server_sig.to_vec())
        } else {
            let mongo_pass = hex::encode(super::crypto_hash::md5(
                format!("{username}:mongo:{password}").as_bytes(),
            ));
            let salted = pbkdf2_hmac_sha1(mongo_pass.as_bytes(), &salt, iterations);
            let client_key = hmac_sha1(&salted, b"Client Key");
            let stored_key: [u8; 20] = super::crypto_hash::sha1(&client_key);
            let client_sig = hmac_sha1(&stored_key, auth_message.as_bytes());
            let mut proof = [0u8; 20];
            for i in 0..20 {
                proof[i] = client_key[i] ^ client_sig[i];
            }
            let server_key = hmac_sha1(&salted, b"Server Key");
            let server_sig = hmac_sha1(&server_key, auth_message.as_bytes());
            (proof.to_vec(), server_sig.to_vec())
        };

        let client_final = format!("{client_final_no_proof},p={}", B64.encode(&client_proof));
        let mut cont_cmd = BsonDoc::new();
        cont_cmd.insert("saslContinue", 1i32);
        cont_cmd.insert("conversationId", conv_id.clone());
        cont_cmd
            .insert("payload", BsonValue::Binary { subtype: 0, bytes: client_final.into_bytes() });
        cont_cmd.insert("$db", auth_source);
        let mut cont_reply = self.send_op_msg(&cont_cmd)?;
        check_command_ok(&cont_reply)?;

        let server_final_bytes = extract_binary_payload(&cont_reply)?;
        let server_final = String::from_utf8(server_final_bytes).map_err(|_| {
            MongoWireError::AuthOrCommand("invalid UTF-8 in SCRAM server-final".to_string())
        })?;
        verify_scram_server_final(&server_final, &expected_server_sig)?;

        if !cont_reply.get_bool("done").unwrap_or(false) {
            let mut empty_cmd = BsonDoc::new();
            empty_cmd.insert("saslContinue", 1i32);
            empty_cmd.insert("conversationId", conv_id);
            empty_cmd.insert("payload", BsonValue::Binary { subtype: 0, bytes: Vec::new() });
            empty_cmd.insert("$db", auth_source);
            cont_reply = self.send_op_msg(&empty_cmd)?;
            check_command_ok(&cont_reply)?;
            if !cont_reply.get_bool("done").unwrap_or(false) {
                return Err(MongoWireError::AuthOrCommand(
                    "SCRAM conversation did not complete".to_string(),
                ));
            }
        }

        Ok(())
    }

    fn auth_mongodb_aws(
        &mut self,
        parsed: &ParsedMongoUri,
    ) -> std::result::Result<(), MongoWireError> {
        let access_key = parsed.username.clone().filter(|s| !s.is_empty()).ok_or_else(|| {
            MongoWireError::AuthOrCommand("MONGODB-AWS missing access key in URI".to_string())
        })?;
        let secret_key = parsed.password.clone().filter(|s| !s.is_empty()).ok_or_else(|| {
            MongoWireError::AuthOrCommand("MONGODB-AWS missing secret key in URI".to_string())
        })?;
        let session_token = parsed
            .auth_mechanism_properties
            .get("aws_session_token")
            .cloned()
            .filter(|s| !s.is_empty());

        let mut client_nonce = [0u8; 32];
        super::crypto_hash::fill_random(&mut client_nonce);

        let mut start_inner = BsonDoc::new();
        start_inner.insert("r", BsonValue::Binary { subtype: 0, bytes: client_nonce.to_vec() });
        start_inner.insert("p", 110i32);
        let start_payload = start_inner
            .to_bytes()
            .map_err(|e| MongoWireError::AuthOrCommand(format!("BSON encode failed: {e}")))?;

        let mut start_msg = BsonDoc::new();
        start_msg.insert("saslStart", 1i32);
        start_msg.insert("mechanism", "MONGODB-AWS");
        start_msg.insert("payload", BsonValue::Binary { subtype: 0, bytes: start_payload });
        start_msg.insert("$db", "$external");
        let start_reply = self.send_op_msg(&start_msg)?;
        check_command_ok(&start_reply)?;

        let conv_id = start_reply
            .get("conversationId")
            .cloned()
            .ok_or_else(|| MongoWireError::AuthOrCommand("missing conversationId".to_string()))?;
        let server_payload_bytes = extract_binary_payload(&start_reply)?;
        let server_doc = BsonDoc::from_bytes(&server_payload_bytes)
            .map_err(|e| MongoWireError::AuthOrCommand(format!("invalid MONGODB-AWS BSON: {e}")))?;
        let server_nonce = match server_doc.get("s") {
            Some(BsonValue::Binary { bytes, .. }) if bytes.len() == 64 => bytes,
            _ => {
                return Err(MongoWireError::AuthOrCommand(
                    "invalid MONGODB-AWS server nonce".to_string(),
                ));
            }
        };
        if server_nonce[..32] != client_nonce[..] {
            return Err(MongoWireError::AuthOrCommand(
                "MONGODB-AWS server nonce prefix mismatch".to_string(),
            ));
        }
        let sts_host = server_doc.get_str("h").map_err(|_| {
            MongoWireError::AuthOrCommand("missing MONGODB-AWS STS host".to_string())
        })?;
        if sts_host.is_empty() || sts_host.len() > 255 || sts_host.contains("..") {
            return Err(MongoWireError::AuthOrCommand("invalid MONGODB-AWS STS host".to_string()));
        }

        let signing_region = derive_sts_region(sts_host);
        let nonce_b64 = B64.encode(server_nonce);
        let body = b"Action=GetCallerIdentity&Version=2011-06-15";
        let creds = Credentials::new(access_key, secret_key, session_token.clone(), None, "mongo");

        let headers = [
            ("content-type", "application/x-www-form-urlencoded"),
            ("host", sts_host),
            ("x-mongodb-gs2-cb-flag", "n"),
            ("x-mongodb-server-nonce", nonce_b64.as_str()),
        ];
        let signed = sign_aws_v4_headers(
            "POST",
            &format!("https://{sts_host}/"),
            &headers,
            body,
            &creds,
            signing_region,
            "sts",
            SystemTime::now(),
            false,
        )
        .map_err(|e| MongoWireError::AuthOrCommand(format!("SigV4 sign failed: {e}")))?;

        let mut auth_header = None;
        let mut amz_date = None;
        for (k, v) in signed {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v);
            } else if k.eq_ignore_ascii_case("x-amz-date") {
                amz_date = Some(v);
            }
        }
        let (Some(a), Some(d)) = (auth_header, amz_date) else {
            return Err(MongoWireError::AuthOrCommand(
                "SigV4 signer omitted required headers".to_string(),
            ));
        };

        let mut client_doc = BsonDoc::new();
        client_doc.insert("a", a);
        client_doc.insert("d", d);
        if let Some(t) = session_token {
            client_doc.insert("t", t);
        }
        let cont_payload = client_doc
            .to_bytes()
            .map_err(|e| MongoWireError::AuthOrCommand(format!("BSON encode failed: {e}")))?;

        let mut cont_msg = BsonDoc::new();
        cont_msg.insert("saslContinue", 1i32);
        cont_msg.insert("conversationId", conv_id);
        cont_msg.insert("payload", BsonValue::Binary { subtype: 0, bytes: cont_payload });
        cont_msg.insert("$db", "$external");
        let cont_reply = self.send_op_msg(&cont_msg)?;
        check_command_ok(&cont_reply)
    }
}

#[derive(Clone)]
struct ResolvedTarget {
    host: String,
    port: u16,
    addrs: Vec<SocketAddr>,
}

fn dial_target(
    target: &ResolvedTarget,
    use_tls: bool,
    lax_tls: bool,
    deadline: Option<Instant>,
    tcp_connected: &AtomicBool,
) -> std::result::Result<DynStream, MongoWireError> {
    let connect_rem = match deadline {
        None => None,
        Some(dl) => {
            let now = Instant::now();
            if now >= dl {
                return Err(MongoWireError::ConnectTimeout(
                    "MongoDB connect timed out".to_string(),
                ));
            }
            Some((dl - now).max(Duration::from_millis(1)))
        }
    };
    let tcp = http_client::connect_tcp_with_timeout(target.addrs.as_slice(), connect_rem).map_err(
        |e| {
            if is_io_timeout(&e) {
                MongoWireError::ConnectTimeout("MongoDB connect timed out".to_string())
            } else {
                MongoWireError::Connect(format!("TCP connect failed: {e}"))
            }
        },
    )?;
    tcp_connected.store(true, Ordering::Release);
    let _ = tcp.set_nodelay(true);

    if use_tls {
        let tls_rem = match deadline {
            None => None,
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    return Err(MongoWireError::Tls("MongoDB TLS handshake timed out".to_string()));
                }
                Some((dl - now).max(Duration::from_millis(1)))
            }
        };
        tcp.set_io_timeout(tls_rem);
        let config = tls_client_config(lax_tls)
            .map_err(|e| MongoWireError::Tls(format!("TLS init failed: {e}")))?;
        let server_name = ServerName::try_from(target.host.clone())
            .map_err(|e| MongoWireError::Tls(format!("invalid TLS server name: {e}")))?;
        let tls = connect_rustls_stream(config, server_name, tcp, deadline).map_err(|e| {
            if e.downcast_ref::<std::io::Error>().is_some_and(is_io_timeout) {
                MongoWireError::Tls("MongoDB TLS handshake timed out".to_string())
            } else {
                MongoWireError::Tls(format!("TLS handshake failed: {e}"))
            }
        })?;
        Ok(Box::new(tls) as DynStream)
    } else {
        Ok(Box::new(tcp) as DynStream)
    }
}

type DialedMongoTarget = (DynStream, (String, u16), Option<HostPermit>);

fn dial_any_target(
    targets: &[ResolvedTarget],
    use_tls: bool,
    lax_tls: bool,
    connect_timeout: Option<Duration>,
    host_scheduler: Option<&HostScheduler>,
) -> std::result::Result<DialedMongoTarget, MongoWireError> {
    let deadline = connect_timeout.and_then(effective_timeout).map(|d| Instant::now() + d);

    if targets.len() == 1 {
        let target = &targets[0];
        let permit = match host_scheduler {
            Some(scheduler) => {
                match scheduler.acquire_host_port_if_healthy_until(
                    &target.host,
                    target.port,
                    deadline,
                ) {
                    HostAcquireOutcome::Acquired(permit) => permit,
                    HostAcquireOutcome::Skipped(err) => {
                        return Err(MongoWireError::CircuitOpen(format!(
                            "MongoDB validation skipped: {}",
                            err.skip_reason()
                        )));
                    }
                    HostAcquireOutcome::TimedOut => {
                        return Err(MongoWireError::ConnectTimeout(
                            "MongoDB connect timed out".to_string(),
                        ));
                    }
                }
            }
            None => None,
        };
        let tcp_connected = AtomicBool::new(false);
        return match dial_target(target, use_tls, lax_tls, deadline, &tcp_connected) {
            Ok(stream) => Ok((stream, (target.host.clone(), target.port), permit)),
            Err(e) => {
                debug!("MongoDB connect to {}:{} failed: {e}", target.host, target.port);
                if matches!(e, MongoWireError::Connect(_) | MongoWireError::ConnectTimeout(_))
                    && let Some(scheduler) = host_scheduler
                {
                    scheduler.record_host_port_connect_failure(&target.host, target.port);
                }
                Err(e)
            }
        };
    }

    // Acquire permits in canonical sorted (normalized_host, port) order so concurrent
    // multi-host URIs with reversed host lists cannot AB-BA deadlock, and bound waits
    // by `deadline`. Targets are already deduplicated by normalized (host, port).
    let mut acquire_order: Vec<usize> = (0..targets.len()).collect();
    acquire_order.sort_by(|&a, &b| {
        canonical_host_port_key(&targets[a].host, targets[a].port)
            .cmp(&canonical_host_port_key(&targets[b].host, targets[b].port))
    });

    let mut permits: Vec<Option<HostPermit>> = (0..targets.len()).map(|_| None).collect();
    let mut healthy_indices: Vec<usize> = Vec::with_capacity(targets.len());
    let mut skipped_by_breaker = 0usize;
    let mut last_skip_msg: Option<String> = None;

    for idx in acquire_order {
        let target = &targets[idx];
        match host_scheduler {
            Some(scheduler) => {
                match scheduler.acquire_host_port_if_healthy_until(
                    &target.host,
                    target.port,
                    deadline,
                ) {
                    HostAcquireOutcome::Acquired(permit) => {
                        permits[idx] = permit;
                        healthy_indices.push(idx);
                    }
                    HostAcquireOutcome::Skipped(err) => {
                        skipped_by_breaker += 1;
                        last_skip_msg =
                            Some(format!("MongoDB validation skipped: {}", err.skip_reason()));
                    }
                    HostAcquireOutcome::TimedOut => {
                        return Err(MongoWireError::ConnectTimeout(
                            "MongoDB connect timed out".to_string(),
                        ));
                    }
                }
            }
            None => {
                healthy_indices.push(idx);
            }
        }
    }

    if healthy_indices.is_empty() {
        return Err(MongoWireError::CircuitOpen(last_skip_msg.unwrap_or_else(|| {
            "MongoDB validation skipped: host circuit breaker is open".to_string()
        })));
    }

    let tcp_flags: Vec<Arc<AtomicBool>> =
        (0..targets.len()).map(|_| Arc::new(AtomicBool::new(false))).collect();
    let mut finished = vec![false; targets.len()];
    let (tx, rx) = mpsc::channel();

    for &idx in &healthy_indices {
        let target = targets[idx].clone();
        let flag = Arc::clone(&tcp_flags[idx]);
        let tx = tx.clone();
        std::thread::spawn(move || {
            let res = dial_target(&target, use_tls, lax_tls, deadline, &flag);
            let _ = tx.send((idx, res));
        });
    }
    drop(tx);

    let mut remaining = healthy_indices.len();
    let mut last_err: Option<MongoWireError> = None;
    let mut tls_err: Option<MongoWireError> = None;

    while remaining > 0 {
        let recv_res = match remaining_until(deadline) {
            Some(rem) if rem.is_zero() => Err(mpsc::RecvTimeoutError::Timeout),
            Some(rem) => rx.recv_timeout(rem),
            None => rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };
        match recv_res {
            Ok((idx, Ok(stream))) => {
                let target = &targets[idx];
                let permit = permits[idx].take();
                return Ok((stream, (target.host.clone(), target.port), permit));
            }
            Ok((idx, Err(e))) => {
                remaining -= 1;
                finished[idx] = true;
                let target = &targets[idx];
                debug!("MongoDB connect to {}:{} failed: {e}", target.host, target.port);
                if matches!(e, MongoWireError::Connect(_) | MongoWireError::ConnectTimeout(_))
                    && let Some(scheduler) = host_scheduler
                {
                    scheduler.record_host_port_connect_failure(&target.host, target.port);
                }
                if matches!(e, MongoWireError::Tls(_)) {
                    tls_err = Some(e);
                } else {
                    last_err = Some(e);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let any_tcp_connected =
                    healthy_indices.iter().any(|&i| tcp_flags[i].load(Ordering::Acquire));
                if let Some(scheduler) = host_scheduler {
                    for &idx in &healthy_indices {
                        if !finished[idx] && !tcp_flags[idx].load(Ordering::Acquire) {
                            scheduler.record_host_port_connect_failure(
                                &targets[idx].host,
                                targets[idx].port,
                            );
                        }
                    }
                }
                if any_tcp_connected {
                    return Err(MongoWireError::Tls("MongoDB TLS handshake timed out".to_string()));
                }
                return Err(MongoWireError::ConnectTimeout(
                    "MongoDB connect timed out".to_string(),
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    if tls_err.is_none() && last_err.is_none() && skipped_by_breaker == targets.len() {
        return Err(MongoWireError::CircuitOpen(last_skip_msg.unwrap_or_else(|| {
            "MongoDB validation skipped: host circuit breaker is open".to_string()
        })));
    }
    Err(tls_err
        .or(last_err)
        .unwrap_or_else(|| MongoWireError::Connect("no reachable MongoDB seed hosts".to_string())))
}

fn is_ok_doc(doc: &BsonDoc) -> bool {
    doc.get_f64("ok").map(|v| (v - 1.0).abs() < f64::EPSILON).unwrap_or(false)
        || doc.get_i32("ok").map(|v| v == 1).unwrap_or(false)
        || doc.get_i64("ok").map(|v| v == 1).unwrap_or(false)
}

fn check_command_ok(doc: &BsonDoc) -> std::result::Result<(), MongoWireError> {
    if is_ok_doc(doc) {
        return Ok(());
    }
    let errmsg = doc.get_str("errmsg").unwrap_or("MongoDB command failed");
    let code = doc.get_i32("code").ok();
    match code {
        Some(c) => Err(MongoWireError::AuthOrCommand(format!("MongoDB error {c}: {errmsg}"))),
        None => Err(MongoWireError::AuthOrCommand(errmsg.to_string())),
    }
}

fn extract_binary_payload(doc: &BsonDoc) -> std::result::Result<Vec<u8>, MongoWireError> {
    match doc.get("payload") {
        Some(BsonValue::Binary { bytes, .. }) => Ok(bytes.clone()),
        _ => Err(MongoWireError::AuthOrCommand("missing binary SASL payload".to_string())),
    }
}

fn effective_auth_source(parsed: &ParsedMongoUri) -> String {
    if let Some(src) = parsed.auth_source.as_deref()
        && !src.is_empty()
    {
        return src.to_string();
    }
    if matches!(parsed.auth_mechanism, Some(AuthMechanism::Plain | AuthMechanism::MongoDbAws)) {
        return "$external".to_string();
    }
    if let Some(db) = parsed.default_db.as_deref()
        && !db.is_empty()
    {
        return db.to_string();
    }
    "admin".to_string()
}

fn select_scram_mechanism(hello_reply: &BsonDoc) -> AuthMechanism {
    if let Ok(mechs) = hello_reply.get_array("saslSupportedMechs") {
        let mut supports_sha1 = false;
        for m in mechs {
            if let Some(s) = m.as_str() {
                if s.eq_ignore_ascii_case("SCRAM-SHA-256") {
                    return AuthMechanism::ScramSha256;
                }
                if s.eq_ignore_ascii_case("SCRAM-SHA-1") {
                    supports_sha1 = true;
                }
            }
        }
        if supports_sha1 {
            return AuthMechanism::ScramSha1;
        }
    }
    AuthMechanism::ScramSha256
}

pub(super) fn escape_scram_username(username: &str) -> String {
    let mut out = String::with_capacity(username.len());
    for ch in username.chars() {
        match ch {
            '=' => out.push_str("=3D"),
            ',' => out.push_str("=2C"),
            other => out.push(other),
        }
    }
    out
}

pub(super) fn parse_scram_server_first_str(msg: &str) -> Result<(String, Vec<u8>, u32)> {
    let mut r = None;
    let mut s = None;
    let mut i = None;
    for part in msg.split(',') {
        if let Some(val) = part.strip_prefix("r=") {
            r = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("s=") {
            s = Some(val);
        } else if let Some(val) = part.strip_prefix("i=") {
            i = Some(val);
        }
    }
    let nonce = r.ok_or_else(|| anyhow!("missing SCRAM nonce"))?;
    let salt_b64 = s.ok_or_else(|| anyhow!("missing SCRAM salt"))?;
    let salt = B64.decode(salt_b64).map_err(|_| anyhow!("invalid SCRAM salt base64"))?;
    let iterations: u32 = i
        .ok_or_else(|| anyhow!("missing SCRAM iterations"))?
        .parse()
        .map_err(|_| anyhow!("invalid SCRAM iterations"))?;
    if iterations == 0 || iterations > MAX_SCRAM_ITERATIONS {
        return Err(anyhow!("unsupported SCRAM iteration count: {iterations}"));
    }
    Ok((nonce, salt, iterations))
}

fn parse_scram_server_first(
    msg: &str,
) -> std::result::Result<(String, Vec<u8>, u32), MongoWireError> {
    parse_scram_server_first_str(msg).map_err(|e| MongoWireError::AuthOrCommand(e.to_string()))
}

pub(super) fn verify_scram_server_final_str(msg: &str, expected_sig: &[u8]) -> Result<()> {
    for part in msg.split(',') {
        if let Some(v) = part.strip_prefix("v=") {
            let decoded = B64.decode(v).map_err(|_| anyhow!("invalid SCRAM server signature"))?;
            if constant_time_eq(&decoded, expected_sig) {
                return Ok(());
            }
            return Err(anyhow!("SCRAM server signature verification failed"));
        } else if let Some(e) = part.strip_prefix("e=") {
            return Err(anyhow!("SCRAM server error: {e}"));
        }
    }
    Err(anyhow!("missing SCRAM server verifier"))
}

fn verify_scram_server_final(
    msg: &str,
    expected_sig: &[u8],
) -> std::result::Result<(), MongoWireError> {
    verify_scram_server_final_str(msg, expected_sig)
        .map_err(|e| MongoWireError::AuthOrCommand(e.to_string()))
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(super) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    super::crypto_hash::hmac_sha256(key, data)
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    super::crypto_hash::hmac_sha1(key, data)
}

fn derive_scram_sha256_salted_password(
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> std::result::Result<[u8; 32], MongoWireError> {
    let prepared = super::saslprep::saslprep(password).map_err(|e| {
        MongoWireError::AuthOrCommand(format!("SCRAM-SHA-256 password failed SASLprep: {e}"))
    })?;
    Ok(pbkdf2_hmac_sha256(prepared.as_bytes(), salt, iterations))
}

pub(super) fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, &src) in out.iter_mut().zip(u.iter()) {
            *dst ^= src;
        }
    }
    out
}

fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 20] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha1(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha1(password, &u);
        for (dst, &src) in out.iter_mut().zip(u.iter()) {
            *dst ^= src;
        }
    }
    out
}

fn derive_sts_region(host: &str) -> &str {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 3
        && parts[0].eq_ignore_ascii_case("sts")
        && !parts[1].eq_ignore_ascii_case("amazonaws")
    {
        parts[1]
    } else {
        "us-east-1"
    }
}

// ---------------------------------------------------------------------------
// MongoDB Connection String Parser
// ---------------------------------------------------------------------------

fn strict_percent_decode(input: &str) -> std::result::Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("incomplete percent-encoding".to_string());
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in percent-encoding".to_string())?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in percent-encoding".to_string())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 after percent-decoding".to_string())
}

fn parse_bool_option(key: &str, val: &str) -> std::result::Result<bool, String> {
    if val.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if val.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(format!("invalid boolean value for {key}: {val}"))
    }
}

fn parse_mongo_uri(uri: &str) -> std::result::Result<ParsedMongoUri, String> {
    let (is_srv, rest) = if let Some(r) = uri.strip_prefix("mongodb+srv://") {
        (true, r)
    } else if let Some(r) = uri.strip_prefix("mongodb://") {
        (false, r)
    } else {
        return Err("URI must start with mongodb:// or mongodb+srv://".to_string());
    };

    if rest.is_empty() || rest.chars().any(char::is_whitespace) {
        return Err("empty or whitespace-containing MongoDB URI".to_string());
    }

    let (authority, default_db, query) = match (rest.find('/'), rest.find('?')) {
        (Some(slash), Some(q)) if slash < q => {
            let auth = &rest[..slash];
            let db_raw = &rest[slash + 1..q];
            let db = if db_raw.is_empty() { None } else { Some(strict_percent_decode(db_raw)?) };
            (auth, db, Some(&rest[q + 1..]))
        }
        (Some(slash), None) => {
            let auth = &rest[..slash];
            let db_raw = &rest[slash + 1..];
            let db = if db_raw.is_empty() { None } else { Some(strict_percent_decode(db_raw)?) };
            (auth, db, None)
        }
        (_, Some(q)) => {
            // MongoDB spec rejects `?query` with no `/` before it when hosts exist?
            // Actually `mongodb://host?tls=true` is accepted by the official driver,
            // while `?` inside authority must still not appear in hostnames.
            (&rest[..q], None, Some(&rest[q + 1..]))
        }
        (None, None) => (rest, None, None),
    };

    if authority.is_empty() {
        return Err("missing host in MongoDB URI".to_string());
    }

    let (username, password, hostlist) = if let Some((userinfo, hosts)) = authority.split_once('@')
    {
        if hosts.contains('@') {
            return Err("unencoded '@' in MongoDB URI".to_string());
        }
        let (u_raw, p_raw) = match userinfo.split_once(':') {
            Some((u, p)) => {
                if p.contains(':') {
                    return Err("unencoded ':' in MongoDB password".to_string());
                }
                (u, Some(p))
            }
            None => (userinfo, None),
        };
        if u_raw.is_empty() {
            return Err("empty username before '@'".to_string());
        }
        let u = strict_percent_decode(u_raw)?;
        let p = match p_raw {
            Some(raw) => Some(strict_percent_decode(raw)?),
            None => None,
        };
        (Some(u), p, hosts)
    } else {
        (None, None, authority)
    };

    if hostlist.is_empty() {
        return Err("empty host list in MongoDB URI".to_string());
    }

    let mut hosts = Vec::new();
    for raw_host in hostlist.split(',') {
        if raw_host.is_empty() {
            return Err("empty host entry in MongoDB URI".to_string());
        }
        hosts.push(parse_mongo_host(raw_host, is_srv)?);
    }

    if is_srv {
        if hosts.len() != 1 {
            return Err("mongodb+srv URI must specify exactly one host".to_string());
        }
        match &hosts[0] {
            MongoHost::Tcp { host, port } => {
                if port.is_some() {
                    return Err("mongodb+srv URI must not specify a port".to_string());
                }
                if host.parse::<IpAddr>().is_ok() {
                    return Err("mongodb+srv URI cannot use an IP literal".to_string());
                }
                if host.starts_with('.') || host.ends_with('.') {
                    return Err("mongodb+srv hostname must be a valid domain name".to_string());
                }
            }
            MongoHost::Unix(_) => {
                return Err("mongodb+srv URI cannot use a Unix socket".to_string());
            }
        }
    }

    let mut auth_source = None;
    let mut replica_set = None;
    let mut load_balanced = None;
    let mut direct_connection = None;
    let mut auth_mechanism = None;
    let mut auth_mechanism_properties = HashMap::new();
    let mut tls = None;
    let mut connect_timeout_ms = None;

    if let Some(q) = query {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k_raw, v_raw) =
                pair.split_once('=').ok_or_else(|| format!("malformed query option: {pair}"))?;
            let key = strict_percent_decode(k_raw)?.to_ascii_lowercase();
            let val = strict_percent_decode(v_raw)?;
            match key.as_str() {
                "authsource" => auth_source = Some(val),
                "replicaset" => {
                    if !val.is_empty() {
                        replica_set = Some(val);
                    }
                }
                "loadbalanced" => load_balanced = Some(parse_bool_option("loadBalanced", &val)?),
                "directconnection" => {
                    direct_connection = Some(parse_bool_option("directConnection", &val)?);
                }
                "authmechanism" => {
                    auth_mechanism = Some(match val.to_ascii_uppercase().as_str() {
                        "SCRAM-SHA-256" => AuthMechanism::ScramSha256,
                        "SCRAM-SHA-1" => AuthMechanism::ScramSha1,
                        "PLAIN" => AuthMechanism::Plain,
                        "MONGODB-AWS" => AuthMechanism::MongoDbAws,
                        other => {
                            return Err(format!("unsupported authMechanism: {other}"));
                        }
                    });
                }
                "authmechanismproperties" => {
                    for prop in val.split(',') {
                        if let Some((pk, pv)) = prop.split_once(':') {
                            auth_mechanism_properties
                                .insert(pk.trim().to_ascii_lowercase(), pv.trim().to_string());
                        }
                    }
                }
                "tls" | "ssl" => tls = Some(parse_bool_option(&key, &val)?),
                "tlsallowinvalidcertificates" | "tlsinsecure" => {
                    let _ = parse_bool_option(&key, &val)?;
                }
                "connecttimeoutms" => {
                    connect_timeout_ms = Some(
                        val.parse::<u64>()
                            .map_err(|_| format!("invalid connectTimeoutMS: {val}"))?,
                    );
                }
                _ => {}
            }
        }
    }

    Ok(ParsedMongoUri {
        is_srv,
        username,
        password,
        hosts,
        default_db,
        auth_source,
        replica_set,
        load_balanced,
        direct_connection,
        auth_mechanism,
        auth_mechanism_properties,
        tls,
        connect_timeout_ms,
    })
}

fn parse_mongo_host(raw: &str, is_srv: bool) -> std::result::Result<MongoHost, String> {
    if raw.to_ascii_lowercase().contains("%2f") {
        let decoded = strict_percent_decode(raw)?;
        return Ok(MongoHost::Unix(decoded));
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let (addr_str, after) =
            rest.split_once(']').ok_or_else(|| "unclosed IPv6 bracket".to_string())?;
        addr_str
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("invalid IPv6 host literal: {addr_str}"))?;
        let port = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            Some(parse_port(p_str)?)
        } else {
            return Err(format!("unexpected trailing characters after IPv6 host: {after}"));
        };
        return Ok(MongoHost::Tcp { host: addr_str.to_string(), port });
    }

    let (host, port) = match raw.split_once(':') {
        Some((h, p_str)) => {
            if p_str.contains(':') {
                return Err("unbracketed IPv6 address or multiple colons in host".to_string());
            }
            if is_srv {
                return Err("mongodb+srv URI cannot include a port".to_string());
            }
            (h, Some(parse_port(p_str)?))
        }
        None => (raw, None),
    };

    if host.is_empty()
        || host.bytes().any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
    {
        return Err(format!("invalid MongoDB hostname: {host}"));
    }

    Ok(MongoHost::Tcp { host: host.to_string(), port })
}

fn parse_port(p_str: &str) -> std::result::Result<u16, String> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port: {p_str}"));
    }
    let port: u16 = p_str.parse().map_err(|_| format!("port out of range: {p_str}"))?;
    if port == 0 {
        return Err("port cannot be 0".to_string());
    }
    Ok(port)
}

// ---------------------------------------------------------------------------
// Minimal RFC 1035 / RFC 2782 Sync DNS SRV + TXT Resolver
// ---------------------------------------------------------------------------

const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_SRV: u16 = 33;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SrvRecord {
    priority: u16,
    weight: u16,
    port: u16,
    target: String,
}

fn resolve_mongodb_srv(
    hostname: &str,
    deadline: Option<Instant>,
) -> std::result::Result<(Vec<MongoHost>, HashMap<String, String>), MongoWireError> {
    let parent_domain = srv_parent_domain(hostname)
        .ok_or_else(|| MongoWireError::InvalidUri(format!("invalid SRV hostname: {hostname}")))?;
    let nameservers = system_nameservers();
    let srv_name = format!("_mongodb._tcp.{hostname}");
    let srv_packet = dns_query_any(&nameservers, &srv_name, DNS_TYPE_SRV, deadline)?;
    let mut records = parse_dns_srv_response(&srv_packet)?;

    if records.is_empty() {
        return Err(MongoWireError::Connect(format!(
            "DNS SRV lookup returned no hosts for {srv_name}"
        )));
    }

    for rec in &records {
        if !matches_parent_domain(&rec.target, parent_domain) {
            return Err(MongoWireError::InvalidUri(format!(
                "SRV target {} does not share parent domain {parent_domain}",
                rec.target
            )));
        }
    }

    kingfisher_core::sort_stable_by(&mut records, |a, b| {
        (a.priority, Reverse(a.weight)).cmp(&(b.priority, Reverse(b.weight)))
    });
    let hosts: Vec<MongoHost> = records
        .into_iter()
        .map(|r| MongoHost::Tcp { host: r.target, port: Some(r.port) })
        .collect();

    // TXT records are optional per MongoDB Initial DNS Seedlist Discovery spec:
    // NOERROR with 0 TXT records and NXDOMAIN (RCODE 3) mean "no TXT options",
    // while DNS failures, non-NXDOMAIN error responses, malformed TXT packets,
    // multiple TXT records, malformed pairs, unknown keys, and invalid option
    // values must fail closed.
    let txt_packet = dns_query_any(&nameservers, hostname, DNS_TYPE_TXT, deadline)?;
    let txt_strings = parse_dns_txt_response(&txt_packet)?;
    let txt_opts = parse_srv_txt_options(&txt_strings)?;

    Ok((hosts, txt_opts))
}

fn apply_srv_txt_options(
    parsed: &mut ParsedMongoUri,
    txt_opts: &HashMap<String, String>,
) -> std::result::Result<(), MongoWireError> {
    // Per MongoDB Initial DNS Seedlist Discovery spec, TXT options act only as
    // defaults when not explicitly set in the connection URI.
    if parsed.auth_source.is_none()
        && let Some(src) = txt_opts.get("authsource")
    {
        parsed.auth_source = Some(src.clone());
    }
    if parsed.replica_set.is_none()
        && let Some(rs) = txt_opts.get("replicaset")
    {
        parsed.replica_set = Some(rs.clone());
    }
    if parsed.load_balanced.is_none()
        && let Some(lb) = txt_opts.get("loadbalanced")
    {
        parsed.load_balanced =
            Some(parse_bool_option("loadBalanced", lb).map_err(MongoWireError::InvalidUri)?);
    }
    Ok(())
}

fn validate_effective_mongo_options(
    parsed: &ParsedMongoUri,
) -> std::result::Result<(), MongoWireError> {
    if parsed.load_balanced == Some(true) {
        if parsed.hosts.len() > 1 {
            return Err(MongoWireError::InvalidUri(
                "loadBalanced=true cannot be used with multiple hosts".to_string(),
            ));
        }
        if parsed.replica_set.is_some() {
            return Err(MongoWireError::InvalidUri(
                "loadBalanced=true cannot be combined with replicaSet".to_string(),
            ));
        }
        if parsed.direct_connection == Some(true) {
            return Err(MongoWireError::InvalidUri(
                "loadBalanced=true cannot be combined with directConnection=true".to_string(),
            ));
        }
    }
    Ok(())
}

fn parse_srv_txt_options(
    txt_strings: &[String],
) -> std::result::Result<HashMap<String, String>, MongoWireError> {
    if txt_strings.is_empty() {
        return Ok(HashMap::new());
    }
    if txt_strings.len() > 1 {
        return Err(MongoWireError::InvalidUri(
            "multiple TXT records returned for mongodb+srv hostname".to_string(),
        ));
    }

    let mut txt_opts = HashMap::new();
    for pair in txt_strings[0].split('&') {
        let (k_raw, v_raw) = pair.split_once('=').ok_or_else(|| {
            MongoWireError::InvalidUri(format!("malformed mongodb+srv TXT option: {pair}"))
        })?;
        if v_raw.contains('=') {
            return Err(MongoWireError::InvalidUri(format!(
                "malformed mongodb+srv TXT option: {pair}"
            )));
        }
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim().to_string();
        if key.is_empty() || val.is_empty() {
            return Err(MongoWireError::InvalidUri(format!(
                "malformed mongodb+srv TXT option: {pair}"
            )));
        }
        if txt_opts.contains_key(&key) {
            return Err(MongoWireError::InvalidUri(format!(
                "duplicate mongodb+srv TXT option: {k_raw}"
            )));
        }
        match key.as_str() {
            "authsource" | "replicaset" => {}
            "loadbalanced" => {
                parse_bool_option("loadBalanced", &val).map_err(MongoWireError::InvalidUri)?;
            }
            _ => {
                return Err(MongoWireError::InvalidUri(format!(
                    "unsupported mongodb+srv TXT option: {k_raw}"
                )));
            }
        }
        txt_opts.insert(key, val);
    }

    Ok(txt_opts)
}

fn srv_parent_domain(hostname: &str) -> Option<&str> {
    let trimmed = hostname.trim_end_matches('.');
    // Per MongoDB Initial DNS Seedlist Discovery specification, an SRV hostname must
    // contain at least three dot-separated labels so stripping the first label never
    // collapses the allowed parent domain to a top-level domain (e.g. `com`).
    let mut parts = trimmed.split('.');
    let first = parts.next()?;
    let second = parts.next()?;
    let third = parts.next()?;
    if first.is_empty() || second.is_empty() || third.is_empty() {
        return None;
    }
    let (_, parent) = trimmed.split_once('.')?;
    Some(parent)
}

fn matches_parent_domain(target: &str, parent_domain: &str) -> bool {
    let t = target.trim_end_matches('.').to_ascii_lowercase();
    let p = parent_domain.trim_end_matches('.').to_ascii_lowercase();
    t.len() > p.len() + 1 && t.ends_with(&p) && t.as_bytes()[t.len() - p.len() - 1] == b'.'
}

const SYSTEM_NAMESERVERS_TTL: Duration = Duration::from_secs(60);

type CachedNameservers = (Instant, Vec<SocketAddr>);

static SYSTEM_NAMESERVERS_CACHE: LazyLock<Mutex<Option<CachedNameservers>>> =
    LazyLock::new(|| Mutex::new(None));

fn system_nameservers() -> Vec<SocketAddr> {
    if let Ok(guard) = SYSTEM_NAMESERVERS_CACHE.lock()
        && let Some((cached_at, ref servers)) = *guard
        && cached_at.elapsed() < SYSTEM_NAMESERVERS_TTL
    {
        return servers.clone();
    }

    let servers = load_system_nameservers();

    if let Ok(mut guard) = SYSTEM_NAMESERVERS_CACHE.lock() {
        *guard = Some((Instant::now(), servers.clone()));
    }
    servers
}

fn fallback_nameservers() -> Vec<SocketAddr> {
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ]
}

fn load_system_nameservers() -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    #[cfg(unix)]
    if let Ok(contents) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let token = rest.split_whitespace().next().unwrap_or("");
                let token = token.split('%').next().unwrap_or(token);
                if let Ok(ip) = token.parse::<IpAddr>() {
                    let addr = SocketAddr::new(ip, 53);
                    if !servers.contains(&addr) {
                        servers.push(addr);
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    if let Ok(output) = std::process::Command::new("ipconfig").arg("/all").output() {
        let text = String::from_utf8_lossy(&output.stdout);
        servers.extend(parse_ipconfig_dns_servers(&text));
    }
    if servers.is_empty() {
        return fallback_nameservers();
    }
    servers
}

#[cfg(any(windows, test))]
fn parse_ipconfig_dns_servers(text: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    let mut in_dns = false;
    for line in text.lines() {
        if let Some((lhs, rhs)) = line.split_once(':')
            && !lhs.trim().is_empty()
            && lhs.to_ascii_uppercase().contains("DNS")
        {
            let token = rhs.trim().split('%').next().unwrap_or("");
            if let Ok(ip) = token.parse::<IpAddr>() {
                in_dns = true;
                let addr = SocketAddr::new(ip, 53);
                if !servers.contains(&addr) {
                    servers.push(addr);
                }
                continue;
            }
        }
        if in_dns {
            let trimmed = line.trim();
            if line.starts_with(char::is_whitespace) && !trimmed.is_empty() {
                let token = trimmed.split('%').next().unwrap_or("");
                if let Ok(ip) = token.parse::<IpAddr>() {
                    let addr = SocketAddr::new(ip, 53);
                    if !servers.contains(&addr) {
                        servers.push(addr);
                    }
                    continue;
                }
            }
            in_dns = false;
        }
    }
    servers
}

fn build_dns_query(
    tx_id: u16,
    name: &str,
    qtype: u16,
) -> std::result::Result<Vec<u8>, MongoWireError> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(MongoWireError::InvalidUri(format!("invalid DNS label in {name}")));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // root terminator
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(buf)
}

fn dns_query_any(
    nameservers: &[SocketAddr],
    name: &str,
    qtype: u16,
    deadline: Option<Instant>,
) -> std::result::Result<Vec<u8>, MongoWireError> {
    let tx_id: u16 = super::crypto_hash::random_u16();
    let query = build_dns_query(tx_id, name, qtype)?;
    let mut last_err = None;
    let base_ns_timeout = effective_timeout(Duration::from_secs(2));

    for &ns in nameservers {
        let per_ns_timeout = match (base_ns_timeout, deadline) {
            (Some(base), Some(dl)) => {
                let now = Instant::now();
                if now >= dl {
                    return Err(MongoWireError::ConnectTimeout(
                        "DNS SRV lookup timed out".to_string(),
                    ));
                }
                Some(base.min(dl - now).max(Duration::from_millis(1)))
            }
            (None, Some(dl)) => {
                let now = Instant::now();
                if now >= dl {
                    return Err(MongoWireError::ConnectTimeout(
                        "DNS SRV lookup timed out".to_string(),
                    ));
                }
                Some((dl - now).max(Duration::from_millis(1)))
            }
            (Some(base), None) => Some(base),
            (None, None) => None,
        };
        match dns_exchange(ns, &query, tx_id, per_ns_timeout) {
            Ok(resp) => return Ok(resp),
            Err(MongoWireError::ConnectTimeout(_)) => {
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    return Err(MongoWireError::ConnectTimeout(
                        "DNS SRV lookup timed out".to_string(),
                    ));
                }
                last_err = Some(MongoWireError::Connect(format!("DNS query to {ns} timed out")));
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| MongoWireError::Connect("DNS query failed".to_string())))
}

fn dns_exchange(
    nameserver: SocketAddr,
    query: &[u8],
    tx_id: u16,
    io_timeout: Option<Duration>,
) -> std::result::Result<Vec<u8>, MongoWireError> {
    let bind_addr: SocketAddr = match nameserver {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = UdpSocket::bind(bind_addr)
        .map_err(|e| MongoWireError::Connect(format!("DNS UDP bind failed: {e}")))?;
    let _ = sock.set_read_timeout(io_timeout);
    let _ = sock.set_write_timeout(io_timeout);
    // Connect the UDP socket to the queried nameserver so the kernel filters out
    // packets from any other source address.
    sock.connect(nameserver)
        .map_err(|e| MongoWireError::Connect(format!("DNS UDP connect failed: {e}")))?;
    sock.send(query).map_err(|e| {
        if is_io_timeout(&e) {
            MongoWireError::ConnectTimeout(format!("DNS query to {nameserver} timed out"))
        } else {
            MongoWireError::Connect(format!("DNS UDP send failed: {e}"))
        }
    })?;

    let mut resp = vec![0u8; 4096];
    let n = sock.recv(&mut resp).map_err(|e| {
        if is_io_timeout(&e) {
            MongoWireError::ConnectTimeout(format!("DNS query to {nameserver} timed out"))
        } else {
            MongoWireError::Connect(format!("DNS UDP recv failed: {e}"))
        }
    })?;
    resp.truncate(n);

    if resp.len() < 12 || u16::from_be_bytes([resp[0], resp[1]]) != tx_id {
        return Err(MongoWireError::Connect("invalid DNS response header".to_string()));
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x8000) == 0 {
        return Err(MongoWireError::Connect("DNS packet is not a response (QR=0)".to_string()));
    }
    if (flags & 0x0200) != 0 {
        // Truncated (TC=1): retry over TCP.
        return dns_exchange_tcp(nameserver, query, tx_id, io_timeout);
    }
    Ok(resp)
}

fn dns_exchange_tcp(
    nameserver: SocketAddr,
    query: &[u8],
    tx_id: u16,
    io_timeout: Option<Duration>,
) -> std::result::Result<Vec<u8>, MongoWireError> {
    let mut tcp =
        http_client::connect_tcp_with_timeout(&[nameserver], io_timeout).map_err(|e| {
            if is_io_timeout(&e) {
                MongoWireError::ConnectTimeout(format!("DNS TCP query to {nameserver} timed out"))
            } else {
                MongoWireError::Connect(format!("DNS TCP connect failed: {e}"))
            }
        })?;
    tcp.set_io_timeout(io_timeout);
    let len = u16::try_from(query.len())
        .map_err(|_| MongoWireError::Connect("DNS query too large".to_string()))?;
    tcp.write_all(&len.to_be_bytes()).map_err(|e| {
        if is_io_timeout(&e) {
            MongoWireError::ConnectTimeout(format!("DNS TCP query to {nameserver} timed out"))
        } else {
            MongoWireError::Connect(format!("DNS TCP write failed: {e}"))
        }
    })?;
    tcp.write_all(query).map_err(|e| {
        if is_io_timeout(&e) {
            MongoWireError::ConnectTimeout(format!("DNS TCP query to {nameserver} timed out"))
        } else {
            MongoWireError::Connect(format!("DNS TCP write failed: {e}"))
        }
    })?;

    let mut len_buf = [0u8; 2];
    tcp.read_exact(&mut len_buf).map_err(|e| {
        if is_io_timeout(&e) {
            MongoWireError::ConnectTimeout(format!("DNS TCP query to {nameserver} timed out"))
        } else {
            MongoWireError::Connect(format!("DNS TCP read failed: {e}"))
        }
    })?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; resp_len];
    tcp.read_exact(&mut resp).map_err(|e| {
        if is_io_timeout(&e) {
            MongoWireError::ConnectTimeout(format!("DNS TCP query to {nameserver} timed out"))
        } else {
            MongoWireError::Connect(format!("DNS TCP read failed: {e}"))
        }
    })?;
    if resp.len() < 12 || u16::from_be_bytes([resp[0], resp[1]]) != tx_id {
        return Err(MongoWireError::Connect("invalid DNS TCP response".to_string()));
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x8000) == 0 {
        return Err(MongoWireError::Connect("DNS TCP packet is not a response (QR=0)".to_string()));
    }
    Ok(resp)
}

fn read_dns_name(
    packet: &[u8],
    start: usize,
) -> std::result::Result<(String, usize), MongoWireError> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut next_after = start;
    let mut hops = 0u8;

    loop {
        if pos >= packet.len() {
            return Err(MongoWireError::Connect("truncated DNS name".to_string()));
        }
        let len = packet[pos];
        if len == 0 {
            if !jumped {
                next_after = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err(MongoWireError::Connect(
                    "truncated DNS compression pointer".to_string(),
                ));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if !jumped {
                next_after = pos + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 16 || ptr >= packet.len() {
                return Err(MongoWireError::Connect("invalid DNS compression pointer".to_string()));
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(MongoWireError::Connect("invalid DNS label length bits".to_string()));
        }
        let label_len = len as usize;
        if pos + 1 + label_len > packet.len() {
            return Err(MongoWireError::Connect("truncated DNS label".to_string()));
        }
        let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + label_len])
            .map_err(|_| MongoWireError::Connect("non-UTF8 DNS label".to_string()))?;
        labels.push(label.to_string());
        pos += 1 + label_len;
    }

    Ok((labels.join("."), next_after))
}

fn skip_dns_questions(packet: &[u8]) -> std::result::Result<(usize, u16), MongoWireError> {
    if packet.len() < 12 {
        return Err(MongoWireError::Connect("DNS packet shorter than header".to_string()));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(MongoWireError::Connect(format!("DNS query failed with RCODE {rcode}")));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut pos = 12;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(packet, pos)?;
        if next + 4 > packet.len() {
            return Err(MongoWireError::Connect("truncated DNS question".to_string()));
        }
        pos = next + 4;
    }
    Ok((pos, ancount))
}

fn parse_dns_srv_response(packet: &[u8]) -> std::result::Result<Vec<SrvRecord>, MongoWireError> {
    let (mut pos, ancount) = skip_dns_questions(packet)?;
    let mut records = Vec::new();
    for _ in 0..ancount {
        let (_, next) = read_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err(MongoWireError::Connect("truncated DNS answer header".to_string()));
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            return Err(MongoWireError::Connect("truncated DNS SRV rdata".to_string()));
        }
        if rtype == DNS_TYPE_SRV && rdlen >= 7 {
            let priority = u16::from_be_bytes([packet[rdata_start], packet[rdata_start + 1]]);
            let weight = u16::from_be_bytes([packet[rdata_start + 2], packet[rdata_start + 3]]);
            let port = u16::from_be_bytes([packet[rdata_start + 4], packet[rdata_start + 5]]);
            let (target, next_after) = read_dns_name(packet, rdata_start + 6)?;
            if next_after > rdata_end {
                return Err(MongoWireError::Connect(
                    "DNS SRV target exceeds rdata bounds".to_string(),
                ));
            }
            if !target.is_empty() && port > 0 {
                records.push(SrvRecord { priority, weight, port, target });
            }
        }
        pos = rdata_end;
    }
    Ok(records)
}

fn parse_dns_txt_response(packet: &[u8]) -> std::result::Result<Vec<String>, MongoWireError> {
    if packet.len() < 12 {
        return Err(MongoWireError::Connect("DNS packet shorter than header".to_string()));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000F;
    // NXDOMAIN (RCODE 3) on an optional TXT lookup means no TXT options are configured.
    if rcode == 3 {
        return Ok(Vec::new());
    }

    let (mut pos, ancount) = skip_dns_questions(packet)?;
    let mut records = Vec::new();
    for _ in 0..ancount {
        let (_, next) = read_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err(MongoWireError::Connect("truncated DNS answer header".to_string()));
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            return Err(MongoWireError::Connect("truncated DNS TXT rdata".to_string()));
        }
        if rtype == DNS_TYPE_TXT {
            let mut joined = String::new();
            let mut cursor = rdata_start;
            while cursor < rdata_end {
                let slen = packet[cursor] as usize;
                cursor += 1;
                if cursor + slen > rdata_end {
                    return Err(MongoWireError::Connect("truncated DNS TXT string".to_string()));
                }
                let piece = std::str::from_utf8(&packet[cursor..cursor + slen]).map_err(|_| {
                    MongoWireError::InvalidUri("non-UTF8 DNS TXT record".to_string())
                })?;
                joined.push_str(piece);
                cursor += slen;
            }
            records.push(joined);
        }
        pos = rdata_end;
    }
    Ok(records)
}

// ---------------------------------------------------------------------------
// Public Validator API
// ---------------------------------------------------------------------------

pub fn looks_like_mongodb_uri(uri: &str) -> bool {
    if !(uri.starts_with("mongodb://") || uri.starts_with("mongodb+srv://")) {
        return false;
    }
    parse_mongo_uri(uri).is_ok()
}

fn uri_targets_localhost(uri: &str) -> bool {
    let rest = uri
        .strip_prefix("mongodb://")
        .or_else(|| uri.strip_prefix("mongodb+srv://"))
        .unwrap_or(uri);

    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    let hostlist = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);

    for part in hostlist.split(',') {
        let mut host = part.trim();
        let host_lower = host.to_ascii_lowercase();
        if host_lower.starts_with("%2f") || host.starts_with('/') {
            return true;
        }

        if host.starts_with('[')
            && let Some(end) = host.find(']')
        {
            host = &host[1..end];
        } else if let Some(idx) = host.rfind(':')
            && host[idx + 1..].chars().all(|c| c.is_ascii_digit())
        {
            host = &host[..idx];
        }

        if is_local_host(host) {
            return true;
        }
    }

    false
}

fn is_local_host(h: &str) -> bool {
    let s = h.trim().trim_end_matches('.');
    let s_lower = s.to_ascii_lowercase();

    if matches!(
        s_lower.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "localhost6"
            | "localhost6.localdomain6"
            | "ip6-localhost"
            | "ip6-loopback"
    ) {
        return true;
    }

    if s_lower.as_str() == "0.0.0.0" || s_lower.as_str() == "::" {
        return true;
    }

    if let Ok(ip) = s.parse::<IpAddr>() {
        return ip.is_loopback() || ip.is_unspecified();
    }

    false
}

/// Validate a MongoDB URI using bounded parsing and direct `OP_MSG` connection attempts.
/// The enclosing network policy can disable these timeouts.
pub async fn validate_mongodb(
    uri: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, String)> {
    let uri = uri.to_string();
    http_client::spawn_blocking_future(move || {
        validate_mongodb_sync(&uri, lax_tls, allow_internal_ips)
    })
    .await
}

/// Synchronous counterpart to [`validate_mongodb`].
#[doc(hidden)]
pub fn validate_mongodb_sync(
    uri: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, String)> {
    validate_mongodb_with_scheduler_sync(uri, lax_tls, allow_internal_ips, None)
}

pub(crate) fn validate_mongodb_with_scheduler_sync(
    uri: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<(bool, String)> {
    if !looks_like_mongodb_uri(uri) {
        return Ok((false, "Invalid MongoDB URI".to_string()));
    }

    if uri_targets_localhost(uri) {
        return Ok((false, "Refusing to validate localhost/loopback MongoDB URIs.".to_string()));
    }

    let is_srv = uri.starts_with("mongodb+srv://");
    let no_timeouts = super::limits::NetworkLimits::current().no_timeouts;

    let (connect_timeout, io_timeout, srv_timeout) = if no_timeouts {
        (None, None, None)
    } else if is_srv {
        (
            Some(Duration::from_millis(SRV_CONNECT_MS)),
            Some(Duration::from_millis(SRV_SELECT_MS)),
            Some(Duration::from_millis(SRV_PARSE_MS)),
        )
    } else {
        (
            Some(Duration::from_millis(FAST_CONNECT_MS)),
            Some(Duration::from_millis(FAST_SELECT_MS)),
            None,
        )
    };

    let opts = MongoConnectOptions {
        force_lax_tls: lax_tls,
        connect_timeout,
        io_timeout,
        srv_timeout,
        allow_internal_ips,
    };

    let mut client = match MongoClient::connect_inner(uri, opts, host_scheduler) {
        Ok(c) => c,
        Err(MongoWireError::SsrfBlocked(e)) => {
            debug!("Skipping MongoDB validation: {e}");
            return Ok((false, SSRF_BLOCKED_MESSAGE.to_string()));
        }
        Err(MongoWireError::CircuitOpen(e)) => {
            return Ok((false, e));
        }
        Err(
            MongoWireError::Connect(_)
            | MongoWireError::ConnectTimeout(_)
            | MongoWireError::Tls(_)
            | MongoWireError::WireIo(_)
            | MongoWireError::Timeout(_),
        ) => {
            return Ok((false, "MongoDB connection failed: timeout exceeded".to_string()));
        }
        Err(MongoWireError::AuthOrCommand(_) | MongoWireError::InvalidUri(_)) => {
            return Ok((false, "MongoDB connection failed.".to_string()));
        }
    };

    let mut ping = BsonDoc::new();
    ping.insert("ping", 1i32);
    match client.run_command_inner("admin", ping) {
        Ok(_) => {
            if let Some(scheduler) = host_scheduler {
                scheduler.record_host_port_success(
                    &client.connected_target.0,
                    client.connected_target.1,
                );
            }
            Ok((true, "MongoDB connection is valid.".to_string()))
        }
        Err(MongoWireError::Timeout(_)) => {
            Ok((false, "MongoDB connection failed: timeout exceeded".to_string()))
        }
        Err(MongoWireError::AuthOrCommand(_)) => {
            if let Some(scheduler) = host_scheduler {
                scheduler.record_host_port_success(
                    &client.connected_target.0,
                    client.connected_target.1,
                );
            }
            Ok((false, "MongoDB connection failed.".to_string()))
        }
        Err(_) => Ok((false, "MongoDB connection failed.".to_string())),
    }
}

/// Resolve every seed host concurrently under the shared SSRF gate and return
/// pinned `SocketAddr` targets so dialing neither re-resolves DNS nor risks
/// DNS rebinding.
///
/// Fails closed: an empty seed list, a Unix-socket target, or *any* seed host
/// resolving to a blocked IP refuses the entire URI.
fn resolve_server_addresses(
    hosts: &[MongoHost],
    allow_internal_ips: bool,
    resolve_timeout: Option<Duration>,
    host_scheduler: Option<&HostScheduler>,
) -> std::result::Result<Vec<ResolvedTarget>, MongoWireError> {
    if hosts.is_empty() {
        return Err(MongoWireError::SsrfBlocked("MongoDB URI resolved to no hosts".to_string()));
    }

    let mut tcp_hosts = Vec::with_capacity(hosts.len());
    for address in hosts {
        match address {
            MongoHost::Tcp { host, port } => {
                tcp_hosts.push((host.as_str(), port.unwrap_or(DEFAULT_MONGO_PORT)));
            }
            MongoHost::Unix(path) => {
                return Err(MongoWireError::SsrfBlocked(format!(
                    "refusing non-TCP MongoDB target: {path}"
                )));
            }
        }
    }

    type ResolveResult =
        std::result::Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>>;
    let deadline = resolve_timeout.and_then(effective_timeout).map(|d| Instant::now() + d);
    let results: Vec<(String, u16, ResolveResult)> = if tcp_hosts.len() == 1
        && (deadline.is_none() || tcp_hosts[0].0.parse::<IpAddr>().is_ok())
    {
        let (host, port) = tcp_hosts[0];
        vec![(host.to_string(), port, resolve_host_addresses_sync(host, port, allow_internal_ips))]
    } else {
        let (tx, rx) = mpsc::channel();
        let total = tcp_hosts.len();
        for (idx, (host, port)) in tcp_hosts.into_iter().enumerate() {
            let host = host.to_string();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let res = resolve_host_addresses_sync(&host, port, allow_internal_ips);
                let _ = tx.send((idx, host, port, res));
            });
        }
        drop(tx);

        let mut collected: Vec<(usize, String, u16, ResolveResult)> = Vec::with_capacity(total);
        for _ in 0..total {
            let recv_res = match remaining_until(deadline) {
                Some(rem) if rem.is_zero() => Err(mpsc::RecvTimeoutError::Timeout),
                Some(rem) => rx.recv_timeout(rem),
                None => rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected),
            };
            match recv_res {
                Ok(item) => collected.push(item),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(MongoWireError::ConnectTimeout(
                        "MongoDB DNS resolution timed out".to_string(),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        kingfisher_core::sort_stable_by_key(&mut collected, |(idx, _, _, _)| *idx);
        collected.into_iter().map(|(_, host, port, res)| (host, port, res)).collect()
    };

    let mut targets = Vec::with_capacity(results.len());
    let mut seen_targets = std::collections::HashSet::with_capacity(results.len());
    let mut first_connect_err: Option<String> = None;
    for (host, port, res) in results {
        match res {
            Ok(addrs) => {
                if seen_targets.insert(canonical_host_port_key(&host, port)) {
                    targets.push(ResolvedTarget { host, port, addrs });
                }
            }
            Err(e) => {
                if e.downcast_ref::<SsrfBlockedError>().is_some() {
                    return Err(MongoWireError::SsrfBlocked(e.to_string()));
                }
                if e.downcast_ref::<PermanentDnsError>().is_some()
                    && let Some(scheduler) = host_scheduler
                {
                    scheduler.record_host_port_connect_failure(&host, port);
                }
                debug!("MongoDB DNS resolution for {host}:{port} failed: {e}");
                if first_connect_err.is_none() {
                    first_connect_err = Some(e.to_string());
                }
            }
        }
    }

    if targets.is_empty() {
        return Err(MongoWireError::Connect(
            first_connect_err.unwrap_or_else(|| "MongoDB host resolution failed".to_string()),
        ));
    }

    Ok(targets)
}

fn canonical_host_port_key(host: &str, port: u16) -> (String, u16) {
    let normalized = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (normalized, port)
}

/// Return a stable cache key for the given MongoDB URI.
pub fn generate_mongodb_cache_key(mongodb_uri: &str) -> String {
    format!("MongoDB:{}", hex::encode(super::crypto_hash::sha1(mongodb_uri.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn debug_omits_connection_secrets() {
        let parsed = parse_mongo_uri("mongodb://user:synthetic-secret@example.invalid/db").unwrap();
        assert!(!format!("{parsed:?}").contains("synthetic-secret"));
    }

    #[test]
    fn rejects_private_ipv4_host() {
        let (valid, msg) = validate_mongodb_with_scheduler_sync(
            "mongodb://user:pass@172.17.0.1:27017/admin",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(msg, SSRF_BLOCKED_MESSAGE);
    }

    #[test]
    fn rejects_link_local_metadata_host() {
        let (valid, msg) = validate_mongodb_with_scheduler_sync(
            "mongodb://user:pass@169.254.169.254:27017/admin",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(msg, SSRF_BLOCKED_MESSAGE);
    }

    #[test]
    fn rejects_when_any_host_in_the_seed_list_is_internal() {
        // The gate must consider every seed, not just the first one.
        let (valid, msg) = validate_mongodb_with_scheduler_sync(
            "mongodb://user:pass@8.8.8.8:27017,10.1.2.3:27017/admin",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(msg, SSRF_BLOCKED_MESSAGE);
    }

    #[test]
    fn rejects_ipv6_unique_local_host() {
        let (valid, msg) = validate_mongodb_with_scheduler_sync(
            "mongodb://user:pass@[fd00::1]:27017/admin",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(msg, SSRF_BLOCKED_MESSAGE);
    }

    #[test]
    fn still_refuses_loopback_with_the_dedicated_message() {
        let (valid, msg) = validate_mongodb_with_scheduler_sync(
            "mongodb://user:pass@127.0.0.1:27017/admin",
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(msg, "Refusing to validate localhost/loopback MongoDB URIs.");
    }

    #[test]
    fn parses_valid_and_rejects_invalid_mongo_uris() {
        assert!(looks_like_mongodb_uri("mongodb://usr:p4ssw0rd123@exmple.com:27017/db"));
        assert!(!looks_like_mongodb_uri("mongodb://usr:p4ssw0rd123@exmple.com:abc/db"));
        assert!(looks_like_mongodb_uri(
            "mongodb+srv://usr:p4ss@cluster0.abc.mongodb.net/app?authSource=admin"
        ));
        assert!(looks_like_mongodb_uri(
            "mongodb+srv://user:secretPassw0rd@host/?readConcernLevel=majority"
        ));
        assert!(!looks_like_mongodb_uri(
            "mongodb+srv://usr:p4ss@cluster0.abc.mongodb.net:27017/app"
        ));
        assert!(!looks_like_mongodb_uri("mongodb://user:p@ss@example.com:27017/admin"));
    }

    #[test]
    fn parses_dns_srv_and_txt_packets() {
        // Synthetic DNS response with 1 compressed SRV record:
        // question: _mongodb._tcp.cluster.example.com (offset 12)
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes()); // response, no error
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        // Question: _mongodb._tcp.cluster.example.com
        for lbl in ["_mongodb", "_tcp", "cluster", "example", "com"] {
            pkt.push(lbl.len() as u8);
            pkt.extend_from_slice(lbl.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&DNS_TYPE_SRV.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // Answer: ptr to offset 12
        pkt.extend_from_slice(&[0xC0, 12]);
        pkt.extend_from_slice(&DNS_TYPE_SRV.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        rdata.extend_from_slice(&5u16.to_be_bytes()); // weight
        rdata.extend_from_slice(&27017u16.to_be_bytes()); // port
        for lbl in ["shard0", "example", "com"] {
            rdata.push(lbl.len() as u8);
            rdata.extend_from_slice(lbl.as_bytes());
        }
        rdata.push(0);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        let srv = parse_dns_srv_response(&pkt).unwrap();
        assert_eq!(
            srv,
            vec![SrvRecord {
                priority: 0,
                weight: 5,
                port: 27017,
                target: "shard0.example.com".to_string(),
            }]
        );
        assert!(matches_parent_domain("shard0.example.com", "example.com"));
        assert!(!matches_parent_domain("evil.other.com", "example.com"));
    }

    fn read_mock_op_msg(stream: &mut TcpStream) -> (i32, BsonDoc) {
        let mut hdr = [0u8; 16];
        stream.read_exact(&mut hdr).unwrap();
        let len = i32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let req_id = i32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let op = i32::from_le_bytes(hdr[12..16].try_into().unwrap());
        assert_eq!(op, OP_MSG);
        let mut body = vec![0u8; len - 16];
        stream.read_exact(&mut body).unwrap();
        assert_eq!(body[4], 0);
        let doc = BsonDoc::from_bytes(&body[5..]).unwrap();
        (req_id, doc)
    }

    fn write_mock_op_msg(stream: &mut TcpStream, resp_to: i32, doc: &BsonDoc) {
        let bson_bytes = doc.to_bytes().unwrap();
        let total_len = (16 + 4 + 1 + bson_bytes.len()) as i32;
        let mut frame = Vec::new();
        frame.extend_from_slice(&total_len.to_le_bytes());
        frame.extend_from_slice(&99i32.to_le_bytes());
        frame.extend_from_slice(&resp_to.to_le_bytes());
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.push(0u8);
        frame.extend_from_slice(&bson_bytes);
        stream.write_all(&frame).unwrap();
    }

    #[test]
    fn op_msg_scram_sha256_roundtrip_and_command() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();

            // 1. hello
            let (req_id, hello) = read_mock_op_msg(&mut sock);
            assert_eq!(hello.get_i32("hello").unwrap(), 1);
            let mut hello_resp = BsonDoc::new();
            hello_resp.insert("ok", 1.0f64);
            hello_resp.insert("saslSupportedMechs", vec![BsonValue::from("SCRAM-SHA-256")]);
            write_mock_op_msg(&mut sock, req_id, &hello_resp);

            // 2. saslStart
            let (req_id, start) = read_mock_op_msg(&mut sock);
            assert_eq!(start.get_str("mechanism").unwrap(), "SCRAM-SHA-256");
            let client_first = String::from_utf8(extract_binary_payload(&start).unwrap()).unwrap();
            let client_first_bare = client_first.strip_prefix("n,,").unwrap();
            let client_nonce = client_first_bare.split("r=").nth(1).unwrap();
            let server_nonce = format!("{client_nonce}srvnonce");
            let salt = b"0123456789abcdef";
            let iterations = 4096u32;
            let server_first = format!("r={server_nonce},s={},i={iterations}", B64.encode(salt));
            let mut start_resp = BsonDoc::new();
            start_resp.insert("ok", 1.0f64);
            start_resp.insert("conversationId", 1i32);
            start_resp.insert("done", false);
            start_resp.insert(
                "payload",
                BsonValue::Binary { subtype: 0, bytes: server_first.as_bytes().to_vec() },
            );
            write_mock_op_msg(&mut sock, req_id, &start_resp);

            // 3. saslContinue
            let (req_id, cont) = read_mock_op_msg(&mut sock);
            let client_final = String::from_utf8(extract_binary_payload(&cont).unwrap()).unwrap();
            let (without_proof, proof_b64) = client_final.split_once(",p=").unwrap();
            let auth_msg = format!("{client_first_bare},{server_first},{without_proof}");
            let salted = pbkdf2_hmac_sha256(b"s3cr3t", salt, iterations);
            let client_key = hmac_sha256(&salted, b"Client Key");
            let stored_key: [u8; 32] = crate::validation::crypto_hash::sha256(&client_key);
            let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
            let mut expected_proof = [0u8; 32];
            for idx in 0..32 {
                expected_proof[idx] = client_key[idx] ^ client_sig[idx];
            }
            assert_eq!(B64.decode(proof_b64).unwrap(), expected_proof);

            let server_key = hmac_sha256(&salted, b"Server Key");
            let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());
            let server_final = format!("v={}", B64.encode(server_sig));
            let mut cont_resp = BsonDoc::new();
            cont_resp.insert("ok", 1.0f64);
            cont_resp.insert("conversationId", 1i32);
            cont_resp.insert("done", true);
            cont_resp.insert(
                "payload",
                BsonValue::Binary { subtype: 0, bytes: server_final.into_bytes() },
            );
            write_mock_op_msg(&mut sock, req_id, &cont_resp);

            // 4. ping
            let (req_id, ping) = read_mock_op_msg(&mut sock);
            assert_eq!(ping.get_i32("ping").unwrap(), 1);
            let mut ping_resp = BsonDoc::new();
            ping_resp.insert("ok", 1.0f64);
            write_mock_op_msg(&mut sock, req_id, &ping_resp);
        });

        let uri = format!("mongodb://alice:s3cr3t@127.0.0.1:{}/admin", addr.port());
        let mut client = MongoClient::connect_sync(
            &uri,
            MongoConnectOptions {
                force_lax_tls: false,
                connect_timeout: Some(Duration::from_secs(2)),
                io_timeout: Some(Duration::from_secs(2)),
                srv_timeout: None,
                allow_internal_ips: true,
            },
        )
        .unwrap();
        let mut ping_cmd = BsonDoc::new();
        ping_cmd.insert("ping", 1i32);
        let reply = client.run_command_sync("admin", ping_cmd).unwrap();
        assert!(is_ok_doc(&reply));
        server.join().unwrap();
    }

    #[test]
    fn localhost_and_srv_parent_domain_and_dns_validation_hardening() {
        assert!(uri_targets_localhost("mongodb://127.0.0.1?authSource=admin"));
        assert!(uri_targets_localhost("mongodb://user:pass@%2Ftmp%2Fmongodb-27017.sock/admin"));
        assert!(uri_targets_localhost("mongodb://user:pass@localhost?replicaSet=rs0"));
        assert!(!uri_targets_localhost("mongodb://user:pass@db.example.com?authSource=admin"));

        // 2-label host must not collapse to a TLD like "com".
        assert_eq!(srv_parent_domain("example.com"), None);
        assert_eq!(srv_parent_domain("cluster.example.com"), Some("example.com"));

        // Reserved label bits (0x40 / 0x80) must be rejected.
        assert!(read_dns_name(&[0x40, b'a', 0], 0).is_err());
        assert!(read_dns_name(&[0x80, b'a', 0], 0).is_err());
    }

    #[test]
    fn concurrent_multihost_dial_races_seeds_and_fails_over() {
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = live_listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = live_listener.accept().unwrap();
            let (req_id, hello) = read_mock_op_msg(&mut sock);
            assert_eq!(hello.get_i32("hello").unwrap(), 1);
            let mut hello_resp = BsonDoc::new();
            hello_resp.insert("ok", 1.0f64);
            write_mock_op_msg(&mut sock, req_id, &hello_resp);

            let (req_id, ping) = read_mock_op_msg(&mut sock);
            assert_eq!(ping.get_i32("ping").unwrap(), 1);
            let mut ping_resp = BsonDoc::new();
            ping_resp.insert("ok", 1.0f64);
            write_mock_op_msg(&mut sock, req_id, &ping_resp);
        });

        let uri = format!("mongodb://127.0.0.1:{closed_port},127.0.0.1:{live_port}/admin");
        let mut client = MongoClient::connect_sync(
            &uri,
            MongoConnectOptions {
                force_lax_tls: false,
                connect_timeout: Some(Duration::from_secs(2)),
                io_timeout: Some(Duration::from_secs(2)),
                srv_timeout: None,
                allow_internal_ips: true,
            },
        )
        .unwrap();
        let mut ping_cmd = BsonDoc::new();
        ping_cmd.insert("ping", 1i32);
        let reply = client.run_command_sync("admin", ping_cmd).unwrap();
        assert!(is_ok_doc(&reply));
        server.join().unwrap();

        let unix_err = resolve_server_addresses(
            &[MongoHost::Unix("/tmp/mongodb.sock".to_string())],
            false,
            Some(Duration::from_secs(1)),
            None,
        )
        .err()
        .expect("unix socket must be rejected");
        assert!(matches!(unix_err, MongoWireError::SsrfBlocked(_)));
    }

    #[test]
    fn mongodb_post_connect_tls_or_wire_failure_is_not_connect_failure() {
        // Windows retries TCP SYN to a closed loopback port for ~2s before
        // returning WSAECONNREFUSED, so allow enough time to observe `Connect`.
        let opts = MongoConnectOptions {
            force_lax_tls: false,
            connect_timeout: Some(Duration::from_secs(5)),
            io_timeout: Some(Duration::from_secs(5)),
            srv_timeout: None,
            allow_internal_ips: true,
        };

        // 1. Refused port is a pre-handshake Connect failure.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let refused_uri = format!("mongodb://127.0.0.1:{closed_port}/admin");
        let refused_err = MongoClient::connect_inner(&refused_uri, opts.clone(), None)
            .err()
            .expect("refused port must fail");
        assert!(
            matches!(refused_err, MongoWireError::Connect(_)),
            "expected Connect error, got {refused_err:?}"
        );

        // 2. TLS server failing after TCP accept must yield MongoWireError::Tls
        // (Neutral health), never Connect/ConnectTimeout.
        let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_port = tls_listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = tls_listener.accept().unwrap();
            let _ = sock.write_all(b"not-a-tls-record");
        });
        let tls_uri = format!("mongodb://127.0.0.1:{tls_port}/admin?tls=true");
        let tls_err = MongoClient::connect_inner(&tls_uri, opts, None)
            .err()
            .expect("invalid TLS response must fail");
        assert!(
            matches!(tls_err, MongoWireError::Tls(_)),
            "post-connect TLS failure must not be classified as Connect, got {tls_err:?}"
        );
        server.join().unwrap();
    }

    #[test]
    fn parse_ipconfig_dns_servers_handles_ipv6_and_localized_headers() {
        let sample = "\
Windows IP Configuration

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : corp.example.com
   DNS Servers . . . . . . . . . . . : fe80::1%12
                                       2001:4860:4860::8888
                                       1.1.1.1
   NetBIOS over Tcpip. . . . . . . . : Enabled

Ethernet adapter Deutsch:

   DNS-Server  . . . . . . . . . . . : 10.0.0.53
                                       2606:4700:4700::1111
   Primäres DNS-Suffix . . . . . . . : example.local
";
        let servers = parse_ipconfig_dns_servers(sample);
        assert_eq!(
            servers,
            vec![
                SocketAddr::new("fe80::1".parse().unwrap(), 53),
                SocketAddr::new("2001:4860:4860::8888".parse().unwrap(), 53),
                SocketAddr::new("1.1.1.1".parse().unwrap(), 53),
                SocketAddr::new("10.0.0.53".parse().unwrap(), 53),
                SocketAddr::new("2606:4700:4700::1111".parse().unwrap(), 53),
            ]
        );
    }

    #[test]
    fn mongodb_ssrf_runs_before_circuit_breaker() {
        let scheduler = HostScheduler::for_test(8, 1, Duration::from_secs(60));
        scheduler.record_host_port_connect_failure("10.0.0.1", 27017);
        assert!(!scheduler.check_host_port("10.0.0.1", 27017));

        let (valid, msg) = validate_mongodb_with_scheduler_sync(
            "mongodb://user:pass@10.0.0.1:27017/admin",
            false,
            false,
            Some(&scheduler),
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(msg, SSRF_BLOCKED_MESSAGE);
    }

    #[test]
    fn scram_sha256_applies_saslprep_normalization() {
        let salt = b"0123456789abcdef";
        // Non-ASCII space (U+00A0) -> ASCII space, soft hyphen (U+00AD) stripped, NFKC ligature.
        let non_ascii = derive_scram_sha256_salted_password("p\u{00A0}s\u{00AD}\u{FB01}", salt, 32)
            .expect("SASLprep should normalize valid Unicode passwords");
        let ascii = derive_scram_sha256_salted_password("p sfi", salt, 32).unwrap();
        assert_eq!(non_ascii, ascii);

        // Prohibited character (NUL) must fail SASLprep.
        assert!(derive_scram_sha256_salted_password("bad\u{0000}pw", salt, 32).is_err());
    }

    #[test]
    fn srv_txt_options_reject_malformed_unknown_and_invalid_values() {
        // Absent TXT is valid.
        assert!(parse_srv_txt_options(&[]).unwrap().is_empty());

        // Valid options parse case-insensitively.
        let parsed =
            parse_srv_txt_options(&["authSource=admin&replicaSet=rs0".to_string()]).unwrap();
        assert_eq!(parsed.get("authsource").map(String::as_str), Some("admin"));
        assert_eq!(parsed.get("replicaset").map(String::as_str), Some("rs0"));

        let lb = parse_srv_txt_options(&["loadBalanced=true".to_string()]).unwrap();
        assert_eq!(lb.get("loadbalanced").map(String::as_str), Some("true"));

        // Malformed pairs, unknown keys, duplicate keys, multiple records, invalid loadBalanced.
        for bad in [
            vec!["authSource".to_string()],
            vec!["authSource=admin&malformed".to_string()],
            vec!["authSource=".to_string()],
            vec!["=admin".to_string()],
            vec!["authSource=a=b".to_string()],
            vec!["authSource=admin&authSource=other".to_string()],
            vec!["unknownOption=1".to_string()],
            vec!["loadBalanced=yes".to_string()],
            vec!["authSource=admin".to_string(), "replicaSet=rs0".to_string()],
            vec!["".to_string()],
        ] {
            assert!(
                parse_srv_txt_options(&bad).is_err(),
                "expected TXT options {bad:?} to be rejected"
            );
        }

        // DNS TXT parser: NXDOMAIN (RCODE 3) yields empty Vec; SERVFAIL (RCODE 2) fails closed.
        let mut nxdomain = vec![0u8; 12];
        nxdomain[2] = 0x81;
        nxdomain[3] = 0x83; // RCODE=3
        assert!(parse_dns_txt_response(&nxdomain).unwrap().is_empty());

        let mut servfail = vec![0u8; 12];
        servfail[2] = 0x81;
        servfail[3] = 0x82; // RCODE=2
        assert!(parse_dns_txt_response(&servfail).is_err());
    }

    #[test]
    fn srv_uri_options_override_txt_defaults_before_effective_validation() {
        let two_hosts = vec![
            MongoHost::Tcp { host: "a.example.com".to_string(), port: Some(27017) },
            MongoHost::Tcp { host: "b.example.com".to_string(), port: Some(27017) },
        ];
        let one_host =
            vec![MongoHost::Tcp { host: "a.example.com".to_string(), port: Some(27017) }];

        // URI loadBalanced=false overrides TXT loadBalanced=true even with multiple SRV hosts
        // and replicaSet present in TXT.
        let txt_lb_and_rs =
            parse_srv_txt_options(&["loadBalanced=true&replicaSet=txtRs&authSource=txtDb".into()])
                .unwrap();
        let mut overridden = parse_mongo_uri(
            "mongodb+srv://u:p@cluster.example.com/?loadBalanced=false&replicaSet=uriRs&authSource=uriDb",
        )
        .unwrap();
        overridden.hosts = two_hosts.clone();
        apply_srv_txt_options(&mut overridden, &txt_lb_and_rs).unwrap();
        assert_eq!(overridden.load_balanced, Some(false));
        assert_eq!(overridden.replica_set.as_deref(), Some("uriRs"));
        assert_eq!(overridden.auth_source.as_deref(), Some("uriDb"));
        validate_effective_mongo_options(&overridden).unwrap();

        // When URI omits loadBalanced, TXT loadBalanced=true takes effect and rejects >1 host.
        let txt_lb_only = parse_srv_txt_options(&["loadBalanced=true".into()]).unwrap();
        let mut multi_host_lb = parse_mongo_uri("mongodb+srv://u:p@cluster.example.com/").unwrap();
        multi_host_lb.hosts = two_hosts.clone();
        apply_srv_txt_options(&mut multi_host_lb, &txt_lb_only).unwrap();
        assert!(validate_effective_mongo_options(&multi_host_lb).is_err());

        // TXT loadBalanced=true combined with URI replicaSet must fail effective validation.
        let mut uri_rs_conflict =
            parse_mongo_uri("mongodb+srv://u:p@cluster.example.com/?replicaSet=uriRs").unwrap();
        uri_rs_conflict.hosts = one_host.clone();
        apply_srv_txt_options(&mut uri_rs_conflict, &txt_lb_only).unwrap();
        assert!(validate_effective_mongo_options(&uri_rs_conflict).is_err());

        // URI loadBalanced=true combined with TXT replicaSet must also fail effective validation.
        let txt_rs_only = parse_srv_txt_options(&["replicaSet=txtRs".into()]).unwrap();
        let mut txt_rs_conflict =
            parse_mongo_uri("mongodb+srv://u:p@cluster.example.com/?loadBalanced=true").unwrap();
        txt_rs_conflict.hosts = one_host.clone();
        apply_srv_txt_options(&mut txt_rs_conflict, &txt_rs_only).unwrap();
        assert!(validate_effective_mongo_options(&txt_rs_conflict).is_err());

        // URI loadBalanced=true with directConnection=true must fail effective validation.
        let direct_conflict = parse_mongo_uri(
            "mongodb://u:p@a.example.com:27017/?loadBalanced=true&directConnection=true",
        )
        .unwrap();
        assert!(validate_effective_mongo_options(&direct_conflict).is_err());

        // Single host + loadBalanced=true without replicaSet/directConnection succeeds.
        let mut single_lb = parse_mongo_uri("mongodb+srv://u:p@cluster.example.com/").unwrap();
        single_lb.hosts = one_host;
        apply_srv_txt_options(&mut single_lb, &txt_lb_only).unwrap();
        validate_effective_mongo_options(&single_lb).unwrap();
    }
}

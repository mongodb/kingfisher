//! Provider-specific raw validators for secret formats that need custom protocol logic.

mod smtp;
pub(crate) use smtp::{
    is_parseable_uri as is_parseable_smtp_uri,
    validate_uri_with_scheduler_sync as validate_smtp_uri_with_scheduler_sync,
};

use super::http_client::{self, Client};
use super::limits::effective_timeout;
use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpStream},
    sync::{Arc, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use http::StatusCode;
use jiff::Timestamp;
use kingfisher_core::hex;
use kingfisher_core::url::Url;
#[cfg(test)]
use kingfisher_rules::liquid;
use kingfisher_rules::liquid::{Object, ValueView};
use percent_encoding::percent_decode_str;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::validation::http_validation::check_url_resolvable_sync;

pub struct RawValidationOutcome {
    pub valid: bool,
    pub status: StatusCode,
    pub body: String,
}

static INIT_PROVIDER: OnceLock<()> = OnceLock::new();
static LAX_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

fn ensure_crypto_provider() {
    INIT_PROVIDER.get_or_init(|| {
        let _ = CryptoProvider::install_default(aws_lc_rs::default_provider());
    });
}

#[derive(Debug)]
struct LaxCertVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for LaxCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Verifies server certificates against trusted roots (chain, EKU, validity,
/// path constraints, and signatures) while intentionally skipping hostname
/// identity checks. Used for MySQL `VERIFY_CA` / `verify_identity=false`.
#[derive(Debug)]
struct CaOnlyCertVerifier {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CaOnlyCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub fn required_vars(kind: &str) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    vars.insert("TOKEN".to_string());

    match kind {
        "azurebatch" => {
            vars.insert("BATCH_URL".to_string());
        }
        "gcs_hmac" => {
            vars.insert("GCS_ACCESS_ID".to_string());
        }
        "kraken" => {
            vars.insert("KRAKEN_API_KEY".to_string());
        }
        "smtp" => {
            vars.insert("SMTP_HOST".to_string());
            vars.insert("SMTP_USERNAME".to_string());
        }
        _ => {}
    }

    vars
}

pub async fn validate_raw(
    kind: &str,
    globals: &Object,
    client: &Client,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<RawValidationOutcome> {
    let kind = kind.to_string();
    let globals = globals.clone();
    let client = client.clone();
    http_client::spawn_blocking_future(move || {
        validate_raw_sync(&kind, &globals, &client, use_lax_tls, allow_internal_ips)
    })
    .await
}

/// Synchronous counterpart to [`validate_raw`].
#[doc(hidden)]
pub fn validate_raw_sync(
    kind: &str,
    globals: &Object,
    client: &Client,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<RawValidationOutcome> {
    validate_raw_with_scheduler_sync(kind, globals, client, use_lax_tls, allow_internal_ips, None)
}

#[derive(Debug)]
struct RawTcpConnectError(String);

impl std::fmt::Display for RawTcpConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RawTcpConnectError {}

fn raw_target_host_port(kind: &str, url: &Url) -> Option<(String, u16)> {
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let scheme = url.scheme().to_ascii_lowercase();
    let port = url.port().or_else(|| match (kind, scheme.as_str()) {
        ("ftp", "ftps") => Some(990),
        ("ftp", _) => Some(21),
        ("ldap", "ldaps") => Some(636),
        ("ldap", _) => Some(389),
        ("rabbitmq", "amqps") => Some(5671),
        ("rabbitmq", _) => Some(5672),
        ("redis", "rediss") => Some(6380),
        ("redis", _) => Some(6379),
        _ => url.port_or_known_default(),
    })?;
    Some((host, port))
}

pub(crate) fn validate_raw_with_scheduler_sync(
    kind: &str,
    globals: &Object,
    client: &Client,
    use_lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&super::host_scheduler::HostScheduler>,
) -> Result<RawValidationOutcome> {
    let target_url = raw_validation_target_url(kind, globals)?;
    let target_host_port = target_url.as_ref().and_then(|url| raw_target_host_port(kind, url));
    if let Some(url) = &target_url {
        let resolvable = check_url_resolvable_sync(url, allow_internal_ips);
        if let Err(e) = resolvable {
            if let (Some(scheduler), Some((host, port))) = (host_scheduler, &target_host_port)
                && e.downcast_ref::<super::http_validation::PermanentDnsError>().is_some()
            {
                scheduler.record_host_port_connect_failure(host, *port);
            }
            return Ok(RawValidationOutcome {
                valid: false,
                status: StatusCode::PRECONDITION_REQUIRED,
                body: format!(
                    "Validation skipped - raw validation target blocked or not resolvable: {e}"
                ),
            });
        }
        if let (Some(scheduler), Some((host, port))) = (host_scheduler, &target_host_port)
            && !scheduler.check_host_port(host, *port)
        {
            return Ok(RawValidationOutcome {
                valid: false,
                status: StatusCode::BAD_GATEWAY,
                body: "Validation skipped - host circuit breaker is open".to_string(),
            });
        }
    }

    let _host_permit = match (host_scheduler, &target_host_port) {
        (Some(scheduler), Some((host, port))) => {
            match scheduler.acquire_host_port_if_healthy(host, *port) {
                Ok(permit) => permit,
                Err(err) => {
                    return Ok(RawValidationOutcome {
                        valid: false,
                        status: StatusCode::BAD_GATEWAY,
                        body: format!("Validation skipped - {}", err.skip_reason()),
                    });
                }
            }
        }
        _ => None,
    };

    let outcome = match kind {
        "azurebatch" => validate_azure_batch(globals, client),
        "ftp" => validate_ftp(globals, use_lax_tls, allow_internal_ips),
        "gcp_adc" => validate_gcp_adc(globals, client),
        "gcp_api_key" => validate_gcp_api_key(globals, client, allow_internal_ips, host_scheduler),
        "gcs_hmac" => validate_gcs_hmac(globals, client),
        "kraken" => validate_kraken(globals, client),
        "ldap" => validate_ldap(globals, use_lax_tls, allow_internal_ips),
        "rabbitmq" => validate_rabbitmq(globals, use_lax_tls, allow_internal_ips),
        "redis" => validate_redis(globals, use_lax_tls, allow_internal_ips),
        "smtp" => {
            smtp::validate_components_sync(globals, use_lax_tls, allow_internal_ips, host_scheduler)
        }
        other => Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::NOT_IMPLEMENTED,
            body: format!("Raw validator `{other}` is not implemented."),
        }),
    };

    if let (Some(scheduler), Some((host, port))) = (host_scheduler, &target_host_port) {
        match &outcome {
            Ok(_) => scheduler.record_host_port_success(host, *port),
            Err(err) => {
                if let Some(req_err) =
                    err.chain().find_map(|cause| cause.downcast_ref::<http_client::Error>())
                {
                    if let Some(url) = &target_url {
                        scheduler.record_http_error(url, req_err);
                    }
                } else if err
                    .chain()
                    .any(|cause| cause.downcast_ref::<RawTcpConnectError>().is_some())
                {
                    scheduler.record_host_port_connect_failure(host, *port);
                }
            }
        }
    }

    outcome
}

fn raw_validation_target_url(kind: &str, globals: &Object) -> Result<Option<Url>> {
    match kind {
        "azurebatch" => string_var(globals, "BATCH_URL")
            .map(|s| Url::parse(&s).context("invalid BATCH_URL"))
            .transpose(),
        "gcp_adc" => {
            let token = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
            let value: serde_json::Value =
                serde_json::from_slice(token.as_bytes()).context("GCP ADC is not valid JSON")?;
            let endpoint = allowed_gcp_token_endpoint(value["token_uri"].as_str())?;
            Ok(Some(Url::parse(endpoint).expect("allowed GCP validation URL must parse")))
        }
        "gcs_hmac" => Ok(Some(
            Url::parse("https://storage.googleapis.com/")
                .expect("static GCS validation URL must parse"),
        )),
        "kraken" => Ok(Some(
            Url::parse("https://api.kraken.com/0/private/Balance")
                .expect("static Kraken validation URL must parse"),
        )),
        "ftp" | "ldap" | "rabbitmq" | "redis" => string_var(globals, "TOKEN")
            .map(|s| Url::parse(&s).context("invalid raw validation URI"))
            .transpose(),
        _ => Ok(None),
    }
}

fn string_var(globals: &Object, name: &str) -> Option<String> {
    globals.get(name).map(|v| v.to_kstr().to_string()).filter(|s| !s.is_empty())
}

fn decode_userinfo(input: &str) -> String {
    percent_decode_str(input).decode_utf8_lossy().to_string()
}

fn current_unix_millis() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_millis(0))
        .as_millis()
        .to_string()
}

fn rfc1123_now() -> String {
    kingfisher_core::time_fmt::format_http_gmt(Timestamp::now().as_second())
}

fn build_root_store() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(roots)
}

fn lax_provider() -> Arc<CryptoProvider> {
    LAX_PROVIDER.get_or_init(|| Arc::new(aws_lc_rs::default_provider())).clone()
}

static STRICT_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static STRICT_NO_ROOTS_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static CA_ONLY_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static CA_ONLY_NO_ROOTS_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static LAX_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

const RAW_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn tls_client_config(use_lax_tls: bool) -> Result<Arc<ClientConfig>> {
    tls_client_config_with_options(use_lax_tls, true, true)
}

pub(super) fn tls_client_config_with_options(
    use_lax_tls: bool,
    verify_hostname: bool,
    built_in_roots: bool,
) -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let cfg = if use_lax_tls {
        LAX_TLS_CONFIG.get_or_init(|| {
            Arc::new(
                ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(LaxCertVerifier(lax_provider())))
                    .with_no_client_auth(),
            )
        })
    } else if verify_hostname && built_in_roots {
        if let Some(cfg) = STRICT_TLS_CONFIG.get() {
            cfg
        } else {
            let roots = build_root_store()?;
            STRICT_TLS_CONFIG.get_or_init(|| {
                Arc::new(
                    ClientConfig::builder().with_root_certificates(roots).with_no_client_auth(),
                )
            })
        }
    } else if verify_hostname {
        STRICT_NO_ROOTS_TLS_CONFIG.get_or_init(|| {
            Arc::new(
                ClientConfig::builder()
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth(),
            )
        })
    } else if built_in_roots {
        if let Some(cfg) = CA_ONLY_TLS_CONFIG.get() {
            cfg
        } else {
            let roots = Arc::new(build_root_store()?);
            CA_ONLY_TLS_CONFIG.get_or_init(|| {
                Arc::new(
                    ClientConfig::builder()
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(CaOnlyCertVerifier {
                            roots,
                            provider: lax_provider(),
                        }))
                        .with_no_client_auth(),
                )
            })
        }
    } else {
        CA_ONLY_NO_ROOTS_TLS_CONFIG.get_or_init(|| {
            Arc::new(
                ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(CaOnlyCertVerifier {
                        roots: Arc::new(RootCertStore::empty()),
                        provider: lax_provider(),
                    }))
                    .with_no_client_auth(),
            )
        })
    };
    Ok(Arc::clone(cfg))
}

/// Re-arms a [`SyncStream`]'s socket I/O timeout against a cumulative wall-clock
/// deadline before every `read`/`write`/`flush` syscall so slow-drip servers
/// cannot stretch multi-read operations (`read_exact`, TLS handshakes, frame
/// loops) beyond the caller's budget.
pub(super) struct DeadlineIo<S> {
    inner: S,
    deadline: Option<Instant>,
}

impl<S: SyncStream> DeadlineIo<S> {
    pub(super) fn new(inner: S, deadline: Option<Instant>) -> Self {
        Self { inner, deadline }
    }

    fn arm(&self) -> std::io::Result<()> {
        arm_stream_deadline(&self.inner, self.deadline)
    }
}

impl<S: SyncStream> Read for DeadlineIo<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.inner.read(buf)
    }
}

impl<S: SyncStream> Write for DeadlineIo<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.arm()?;
        self.inner.flush()
    }
}

/// Borrowed counterpart to [`DeadlineIo`] for existing mutable stream references.
pub(super) struct DeadlineRef<'a, S: SyncStream + ?Sized> {
    inner: &'a mut S,
    deadline: Option<Instant>,
}

impl<'a, S: SyncStream + ?Sized> DeadlineRef<'a, S> {
    pub(super) fn new(inner: &'a mut S, deadline: Option<Instant>) -> Self {
        Self { inner, deadline }
    }

    fn arm(&self) -> std::io::Result<()> {
        arm_stream_deadline(self.inner, self.deadline)
    }
}

impl<S: SyncStream + ?Sized> Read for DeadlineRef<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.inner.read(buf)
    }
}

impl<S: SyncStream + ?Sized> Write for DeadlineRef<'_, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.arm()?;
        self.inner.flush()
    }
}

fn arm_stream_deadline<S: SyncStream + ?Sized>(
    stream: &S,
    deadline: Option<Instant>,
) -> std::io::Result<()> {
    let Some(dl) = deadline else {
        stream.set_io_timeout(None);
        return Ok(());
    };
    let now = Instant::now();
    if now >= dl {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "I/O operation exceeded wall-clock deadline",
        ));
    }
    let rem = (dl - now).max(Duration::from_millis(1));
    stream.set_io_timeout(Some(rem));
    Ok(())
}

pub(super) fn connect_rustls_stream<S: SyncStream>(
    cfg: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    mut io: S,
    deadline: Option<Instant>,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, S>> {
    let mut conn = rustls::ClientConnection::new(cfg, server_name)?;
    while conn.is_handshaking() {
        let mut bounded = DeadlineRef::new(&mut io, deadline);
        match conn.complete_io(&mut bounded) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(rustls::StreamOwned::new(conn, io))
}

pub(super) trait SyncStream: Read + Write + Send {
    fn set_io_timeout(&self, timeout: Option<Duration>);
    fn set_write_timeout_raw(&self, timeout: Option<Duration>);
    fn shutdown_both(&self);
}

impl SyncStream for TcpStream {
    fn set_io_timeout(&self, timeout: Option<Duration>) {
        let effective = timeout.and_then(effective_timeout);
        let _ = self.set_read_timeout(effective);
        let _ = self.set_write_timeout(effective);
    }

    fn set_write_timeout_raw(&self, timeout: Option<Duration>) {
        let _ = self.set_write_timeout(timeout);
    }

    fn shutdown_both(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

impl<S: SyncStream> SyncStream for rustls::StreamOwned<rustls::ClientConnection, S> {
    fn set_io_timeout(&self, timeout: Option<Duration>) {
        self.sock.set_io_timeout(timeout);
    }

    fn set_write_timeout_raw(&self, timeout: Option<Duration>) {
        self.sock.set_write_timeout_raw(timeout);
    }

    fn shutdown_both(&self) {
        self.sock.shutdown_both();
    }
}

impl SyncStream for Box<dyn SyncStream> {
    fn set_io_timeout(&self, timeout: Option<Duration>) {
        (**self).set_io_timeout(timeout);
    }

    fn set_write_timeout_raw(&self, timeout: Option<Duration>) {
        (**self).set_write_timeout_raw(timeout);
    }

    fn shutdown_both(&self) {
        (**self).shutdown_both();
    }
}

pub(super) type DynStream = Box<dyn SyncStream>;

pub(super) struct SyncBufStream<S: Read + Write>(BufReader<S>);

impl<S: Read + Write> SyncBufStream<S> {
    pub(super) fn new(inner: S) -> Self {
        Self(BufReader::new(inner))
    }

    pub(super) fn into_inner(self) -> S {
        self.0.into_inner()
    }

    pub(super) fn get_ref(&self) -> &S {
        self.0.get_ref()
    }
}

impl<S: Read + Write> Read for SyncBufStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl<S: Read + Write> BufRead for SyncBufStream<S> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.0.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.0.consume(amt);
    }
}

impl<S: Read + Write> Write for SyncBufStream<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.get_mut().write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.get_mut().flush()
    }
}

fn connect_tcp_raw(host: &str, port: u16, allow_internal_ips: bool) -> Result<TcpStream> {
    let pinned =
        super::http_validation::resolve_host_addresses_sync(host, port, allow_internal_ips)
            .map_err(|err| anyhow!("{err}"))?;
    let stream = http_client::connect_tcp_with_timeout(&pinned, Some(RAW_CONNECT_TIMEOUT))
        .map_err(|err| anyhow::Error::new(RawTcpConnectError(err.to_string())))?;
    stream.set_io_timeout(Some(Duration::from_secs(10)));
    Ok(stream)
}

fn connect_plain(host: &str, port: u16, allow_internal_ips: bool) -> Result<DynStream> {
    Ok(Box::new(connect_tcp_raw(host, port, allow_internal_ips)?))
}

fn connect_tls(
    host: &str,
    port: u16,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<DynStream> {
    let stream = connect_tcp_raw(host, port, allow_internal_ips)?;
    let deadline = effective_timeout(RAW_CONNECT_TIMEOUT).map(|d| Instant::now() + d);
    stream.set_io_timeout(Some(RAW_CONNECT_TIMEOUT));
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| anyhow!("invalid TLS host: {host}"))?;
    let tls = connect_rustls_stream(tls_client_config(use_lax_tls)?, server_name, stream, deadline)
        .context("TLS handshake failed")?;
    tls.set_io_timeout(Some(Duration::from_secs(10)));
    Ok(Box::new(tls))
}

fn connect_from_url(
    url: &Url,
    tls_default_port: u16,
    plain_default_port: u16,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<DynStream> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL is missing host"))?
        .trim_matches(|c| c == '[' || c == ']');
    let tls = matches!(url.scheme(), "ftps" | "amqps" | "rediss" | "ldaps");
    let port = url.port().unwrap_or(if tls { tls_default_port } else { plain_default_port });
    if tls {
        connect_tls(host, port, use_lax_tls, allow_internal_ips)
    } else {
        connect_plain(host, port, allow_internal_ips)
    }
}

fn validate_azure_batch(globals: &Object, client: &Client) -> Result<RawValidationOutcome> {
    let endpoint = string_var(globals, "BATCH_URL").ok_or_else(|| anyhow!("missing BATCH_URL"))?;
    let account_key = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let parsed = Url::parse(&endpoint).context("invalid BATCH_URL")?;
    let host = parsed.host_str().ok_or_else(|| anyhow!("BATCH_URL is missing host"))?;
    let account_name = host
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("failed to derive Batch account name from host"))?;

    let api_version = "2020-09-01.12.0";
    let url = format!("{endpoint}/applications?api-version={api_version}");
    let date = rfc1123_now();
    let string_to_sign = format!(
        "GET\n\n\n\n\napplication/json\n{}\n\n\n\n\n\n{}\napi-version:{}",
        date,
        format!("/{account_name}/applications").to_lowercase(),
        api_version
    );

    let key = B64.decode(account_key.as_bytes()).context("Azure Batch key is not valid base64")?;
    let signature = B64.encode(super::crypto_hash::hmac_sha256(&key, string_to_sign.as_bytes()));

    let resp = client
        .get(&url)
        .header("Content-Type", "application/json")
        .header("Date", &date)
        .header("Authorization", format!("SharedKey {account_name}:{signature}"))
        .send()
        .context("Azure Batch validation request failed")?;

    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    let valid = status == StatusCode::OK;

    Ok(RawValidationOutcome { valid, status, body })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GcpApiKeyProbeVerdict {
    Active,
    Inactive,
    Inconclusive,
}

fn classify_gcp_api_key_probe(status: StatusCode, body: &str) -> GcpApiKeyProbeVerdict {
    // Google documents that API restrictions are independent of the key string
    // and exposes API_KEY_INVALID separately from restriction failures. Keep
    // those cases distinct so a key that is live but unavailable to the probe
    // is not reported as inactive.
    //
    // References:
    // https://cloud.google.com/docs/authentication/api-keys
    // https://cloud.google.com/php/docs/reference/common-protos/latest/Api.ErrorReason
    if status == StatusCode::OK {
        return GcpApiKeyProbeVerdict::Active;
    }

    // Both the Identity Toolkit and Generative Language APIs use HTTP 400 for a
    // syntactically well-formed key that Google does not recognize. The Google
    // API error taxonomy identifies API_KEY_INVALID as the invalid-key reason.
    if status == StatusCode::BAD_REQUEST
        && (body.contains("API_KEY_INVALID")
            || body.contains("API key not valid")
            || body.contains("INVALID_ARGUMENT"))
    {
        return GcpApiKeyProbeVerdict::Inactive;
    }

    // Application and API restrictions are evaluated only after Google has
    // recognized the key. A 403 therefore proves liveness even though the
    // scanner's request is not authorized for this particular API or origin.
    if status == StatusCode::FORBIDDEN {
        return GcpApiKeyProbeVerdict::Active;
    }

    GcpApiKeyProbeVerdict::Inconclusive
}

#[derive(Debug, Clone, Copy)]
enum GcpApiKeyProbeAuth {
    QueryParameter,
    GeminiHeader,
}

fn build_gcp_api_key_probe_request(
    client: &Client,
    url: &str,
    token: &str,
    auth: GcpApiKeyProbeAuth,
) -> Result<http_client::Request> {
    let request = client.get(url);
    let request = match auth {
        GcpApiKeyProbeAuth::QueryParameter => request.query(&[("key", token)]),
        GcpApiKeyProbeAuth::GeminiHeader => request.header("x-goog-api-key", token),
    };
    request.build().context("failed to build GCP API-key validation request")
}

enum GcpApiKeyProbeOutcome {
    Response(StatusCode, String),
    Skipped(RawValidationOutcome),
}

fn run_gcp_api_key_probe(
    client: &Client,
    url_str: &str,
    token: &str,
    auth: GcpApiKeyProbeAuth,
    allow_internal_ips: bool,
    host_scheduler: Option<&super::host_scheduler::HostScheduler>,
) -> Result<GcpApiKeyProbeOutcome> {
    let url = Url::parse(url_str).context("invalid GCP API-key validation URL")?;
    if let Err(e) = check_url_resolvable_sync(&url, allow_internal_ips) {
        if let Some(scheduler) = host_scheduler
            && e.downcast_ref::<super::http_validation::PermanentDnsError>().is_some()
        {
            scheduler.record_connect_failure(&url);
        }
        return Ok(GcpApiKeyProbeOutcome::Skipped(RawValidationOutcome {
            valid: false,
            status: StatusCode::PRECONDITION_REQUIRED,
            body: format!(
                "Validation skipped - raw validation target blocked or not resolvable: {e}"
            ),
        }));
    }
    if let Some(scheduler) = host_scheduler
        && !scheduler.check_host(&url)
    {
        return Ok(GcpApiKeyProbeOutcome::Skipped(RawValidationOutcome {
            valid: false,
            status: StatusCode::BAD_GATEWAY,
            body: "Validation skipped - host circuit breaker is open".to_string(),
        }));
    }
    let _host_permit = match host_scheduler {
        Some(scheduler) => match scheduler.acquire_if_healthy(&url) {
            Ok(permit) => permit,
            Err(err) => {
                return Ok(GcpApiKeyProbeOutcome::Skipped(RawValidationOutcome {
                    valid: false,
                    status: StatusCode::BAD_GATEWAY,
                    body: format!("Validation skipped - {}", err.skip_reason()),
                }));
            }
        },
        None => None,
    };
    let response = match client
        .execute(build_gcp_api_key_probe_request(client, url_str, token, auth)?)
    {
        Ok(resp) => {
            if let Some(scheduler) = host_scheduler {
                scheduler.record_success(&url);
            }
            resp
        }
        Err(err) => {
            if let Some(scheduler) = host_scheduler {
                scheduler.record_http_error(&url, &err);
            }
            return Err(anyhow::Error::new(err).context("GCP API-key validation request failed"));
        }
    };
    let status = response.status();
    let body = response.text().unwrap_or_default();
    Ok(GcpApiKeyProbeOutcome::Response(status, body))
}

fn gcp_api_key_active_summary(
    service: &str,
    status: StatusCode,
    prior_probe: Option<(&str, StatusCode)>,
) -> String {
    let result = if status == StatusCode::OK { "accepted" } else { "recognized but restricted" };
    let mut summary =
        format!("Google API key is active. {service} {result} the key (HTTP {status}).");
    if let Some((prior_service, prior_status)) = prior_probe {
        summary.push_str(&format!(
            " The earlier {prior_service} probe was inconclusive (HTTP {prior_status})."
        ));
    }
    summary
}

fn gcp_api_key_inactive_summary(
    service: &str,
    status: StatusCode,
    prior_probe: Option<(&str, StatusCode)>,
) -> String {
    let mut summary = format!("Google rejected the API key as invalid ({service}: HTTP {status}).");
    if let Some((prior_service, prior_status)) = prior_probe {
        summary.push_str(&format!(
            " The earlier {prior_service} probe was inconclusive (HTTP {prior_status})."
        ));
    }
    summary
}

fn validate_gcp_api_key(
    globals: &Object,
    client: &Client,
    allow_internal_ips: bool,
    host_scheduler: Option<&super::host_scheduler::HostScheduler>,
) -> Result<RawValidationOutcome> {
    const PROJECT_CONFIG_URL: &str =
        "https://www.googleapis.com/identitytoolkit/v3/relyingparty/getProjectConfig";
    const GEMINI_MODELS_URL: &str = "https://generativelanguage.googleapis.com/v1beta/models";

    let token = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let (project_status, project_body) = match run_gcp_api_key_probe(
        client,
        PROJECT_CONFIG_URL,
        &token,
        GcpApiKeyProbeAuth::QueryParameter,
        allow_internal_ips,
        host_scheduler,
    )? {
        GcpApiKeyProbeOutcome::Response(status, body) => (status, body),
        GcpApiKeyProbeOutcome::Skipped(outcome) => return Ok(outcome),
    };
    match classify_gcp_api_key_probe(project_status, &project_body) {
        GcpApiKeyProbeVerdict::Active => {
            return Ok(RawValidationOutcome {
                valid: true,
                status: project_status,
                body: gcp_api_key_active_summary("Identity Toolkit", project_status, None),
            });
        }
        GcpApiKeyProbeVerdict::Inactive => {
            return Ok(RawValidationOutcome {
                valid: false,
                status: StatusCode::UNAUTHORIZED,
                body: gcp_api_key_inactive_summary("Identity Toolkit", project_status, None),
            });
        }
        GcpApiKeyProbeVerdict::Inconclusive => {}
    }

    // Fall back to a second read-only Google API. This covers transient or
    // endpoint-specific responses without treating arbitrary JSON as proof of
    // either liveness or revocation. The Generative Language API documents the
    // x-goog-api-key header; keep this probe out of the URL so the token is not
    // unnecessarily exposed in request-target logging.
    let (gemini_status, gemini_body) = match run_gcp_api_key_probe(
        client,
        GEMINI_MODELS_URL,
        &token,
        GcpApiKeyProbeAuth::GeminiHeader,
        allow_internal_ips,
        host_scheduler,
    )? {
        GcpApiKeyProbeOutcome::Response(status, body) => (status, body),
        GcpApiKeyProbeOutcome::Skipped(outcome) => return Ok(outcome),
    };
    match classify_gcp_api_key_probe(gemini_status, &gemini_body) {
        GcpApiKeyProbeVerdict::Active => Ok(RawValidationOutcome {
            valid: true,
            status: gemini_status,
            body: gcp_api_key_active_summary(
                "Generative Language API",
                gemini_status,
                Some(("Identity Toolkit", project_status)),
            ),
        }),
        GcpApiKeyProbeVerdict::Inactive => Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::UNAUTHORIZED,
            body: gcp_api_key_inactive_summary(
                "Generative Language API",
                gemini_status,
                Some(("Identity Toolkit", project_status)),
            ),
        }),
        GcpApiKeyProbeVerdict::Inconclusive => Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::BAD_GATEWAY,
            body: format!(
                "Google API-key validation was inconclusive (Identity Toolkit: HTTP {project_status}; Generative Language API: HTTP {gemini_status}).\nIdentity Toolkit response:\n{project_body}\n\nGenerative Language response:\n{gemini_body}"
            ),
        }),
    }
}

fn allowed_gcp_token_endpoint(value: Option<&str>) -> Result<&'static str> {
    match value.unwrap_or("https://oauth2.googleapis.com/token") {
        "https://oauth2.googleapis.com/token" => Ok("https://oauth2.googleapis.com/token"),
        "https://accounts.google.com/o/oauth2/token" => {
            Ok("https://accounts.google.com/o/oauth2/token")
        }
        other => Err(anyhow!("GCP token_uri is not an allowed Google OAuth endpoint: {other}")),
    }
}

fn validate_gcp_adc(globals: &Object, client: &Client) -> Result<RawValidationOutcome> {
    let token = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let value: serde_json::Value =
        serde_json::from_slice(token.as_bytes()).context("GCP ADC is not valid JSON")?;
    let client_id = value["client_id"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("GCP ADC is missing client_id"))?;
    let client_secret = value["client_secret"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("GCP ADC is missing client_secret"))?;
    let refresh_token = value["refresh_token"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("GCP ADC is missing refresh_token"))?;
    let endpoint = allowed_gcp_token_endpoint(value["token_uri"].as_str())?;

    let response = client
        .post(endpoint)
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("refresh_token", refresh_token),
        ])
        .send()
        .context("GCP ADC validation request failed")?;
    let remote_status = response.status();
    let body = response.text().unwrap_or_default();

    Ok(classify_gcp_adc_response(remote_status, &body))
}

fn classify_gcp_adc_response(remote_status: StatusCode, body: &str) -> RawValidationOutcome {
    if remote_status == StatusCode::OK {
        let valid = serde_json::from_slice::<serde_json::Value>(body.as_bytes())
            .ok()
            .and_then(|v| v["access_token"].as_str().map(|s| !s.is_empty()))
            .unwrap_or(false);
        return RawValidationOutcome {
            valid,
            status: if valid { StatusCode::OK } else { StatusCode::BAD_GATEWAY },
            // Never copy the freshly minted bearer token into a scan report.
            body: if valid {
                "Google OAuth accepted the GCP application default credentials.".to_string()
            } else {
                "Google OAuth returned HTTP 200 without an access_token.".to_string()
            },
        };
    }

    if matches!(remote_status, StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED) {
        return RawValidationOutcome {
            valid: false,
            status: StatusCode::UNAUTHORIZED,
            body: body.to_string(),
        };
    }

    RawValidationOutcome {
        valid: false,
        status: StatusCode::BAD_GATEWAY,
        body: format!("Unexpected Google OAuth response HTTP {remote_status}.\n{body}"),
    }
}

struct GcsSigV4Headers {
    amz_date: String,
    payload_hash: String,
    authorization: String,
}

fn hmac_sha256(key: &[u8], data: &str) -> Result<Vec<u8>> {
    Ok(super::crypto_hash::hmac_sha256(key, data.as_bytes()).to_vec())
}

fn gcs_sigv4_headers(access_id: &str, secret: &str, now: Timestamp) -> Result<GcsSigV4Headers> {
    const HOST: &str = "storage.googleapis.com";
    const REGION: &str = "auto";
    const SERVICE: &str = "s3";
    const SIGNED_HEADERS: &str = "host;x-amz-content-sha256;x-amz-date";

    let amz_date = kingfisher_core::time_fmt::format_amz_date(now.as_second());
    let date = kingfisher_core::time_fmt::format_ymd_compact(now.as_second());
    let payload_hash = hex::encode(super::crypto_hash::sha256(&[]));
    let canonical_headers =
        format!("host:{HOST}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let canonical_request =
        format!("GET\n/\n\n{canonical_headers}\n{SIGNED_HEADERS}\n{payload_hash}");
    let canonical_request_hash =
        hex::encode(super::crypto_hash::sha256(canonical_request.as_bytes()));
    let credential_scope = format!("{date}/{REGION}/{SERVICE}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let date_key = hmac_sha256(format!("AWS4{secret}").as_bytes(), &date)?;
    let region_key = hmac_sha256(&date_key, REGION)?;
    let service_key = hmac_sha256(&region_key, SERVICE)?;
    let signing_key = hmac_sha256(&service_key, "aws4_request")?;
    let signature = hex::encode(hmac_sha256(&signing_key, &string_to_sign)?);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_id}/{credential_scope}, SignedHeaders={SIGNED_HEADERS}, Signature={signature}"
    );

    Ok(GcsSigV4Headers { amz_date, payload_hash, authorization })
}

fn classify_gcs_hmac_response(status: StatusCode, body: &str) -> RawValidationOutcome {
    if status == StatusCode::OK {
        return RawValidationOutcome {
            valid: true,
            status,
            // A successful ListBuckets response contains bucket names. They
            // prove liveness but do not belong in the scanner's report body.
            body: "GCS accepted the HMAC credentials for ListBuckets.".to_string(),
        };
    }

    if body.contains("<Code>AccessDenied</Code>") {
        return RawValidationOutcome {
            valid: true,
            status,
            body: "GCS verified the HMAC signature but denied ListBuckets access.".to_string(),
        };
    }

    if body.contains("<Code>SignatureDoesNotMatch</Code>")
        || body.contains("<Code>InvalidAccessKeyId</Code>")
    {
        return RawValidationOutcome {
            valid: false,
            status: StatusCode::UNAUTHORIZED,
            body: body.to_string(),
        };
    }

    RawValidationOutcome {
        valid: false,
        status: StatusCode::BAD_GATEWAY,
        body: format!("Unexpected GCS HMAC validation response HTTP {status}.\n{body}"),
    }
}

fn validate_gcs_hmac(globals: &Object, client: &Client) -> Result<RawValidationOutcome> {
    let access_id =
        string_var(globals, "GCS_ACCESS_ID").ok_or_else(|| anyhow!("missing GCS_ACCESS_ID"))?;
    let secret = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let headers = gcs_sigv4_headers(&access_id, &secret, Timestamp::now())?;

    let response = client
        .get("https://storage.googleapis.com/")
        .header("X-Amz-Content-Sha256", headers.payload_hash)
        .header("X-Amz-Date", headers.amz_date)
        .header("Authorization", headers.authorization)
        .send()
        .context("GCS HMAC validation request failed")?;
    let status = response.status();
    let body = response.text().unwrap_or_default();
    Ok(classify_gcs_hmac_response(status, &body))
}

fn validate_ftp(
    globals: &Object,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<RawValidationOutcome> {
    let token = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let url = Url::parse(&token).context("invalid FTP URI")?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("FTP URI is missing host"))?
        .trim_matches(|c| c == '[' || c == ']');
    let username = decode_userinfo(url.username());
    let password =
        decode_userinfo(url.password().ok_or_else(|| anyhow!("FTP URI is missing password"))?);
    if username.contains(['\r', '\n']) || password.contains(['\r', '\n']) {
        return Err(anyhow!("FTP credentials contain forbidden control characters"));
    }
    let scheme = url.scheme().to_ascii_lowercase();

    let mut stream = if scheme == "ftp" {
        SyncBufStream::new(connect_plain(host, url.port().unwrap_or(21), allow_internal_ips)?)
    } else {
        let port = url.port().unwrap_or(990);
        if url.port().unwrap_or(990) == 990 {
            SyncBufStream::new(connect_tls(host, port, use_lax_tls, allow_internal_ips)?)
        } else {
            let tcp = connect_tcp_raw(host, port, allow_internal_ips)?;
            let mut plain = SyncBufStream::new(tcp);
            let _ = read_ftp_reply(&mut plain)?;
            plain.write_all(b"AUTH TLS\r\n")?;
            plain.flush()?;
            let (code, auth_body) = read_ftp_reply(&mut plain)?;
            if code != 234 {
                return Ok(RawValidationOutcome {
                    valid: false,
                    status: StatusCode::UNAUTHORIZED,
                    body: auth_body,
                });
            }
            let tcp = plain.into_inner();
            let deadline = effective_timeout(RAW_CONNECT_TIMEOUT).map(|d| Instant::now() + d);
            tcp.set_io_timeout(Some(RAW_CONNECT_TIMEOUT));
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|_| anyhow!("invalid TLS host: {host}"))?;
            let tls =
                connect_rustls_stream(tls_client_config(use_lax_tls)?, server_name, tcp, deadline)
                    .context("TLS handshake failed")?;
            tls.set_io_timeout(Some(Duration::from_secs(10)));
            SyncBufStream::new(Box::new(tls) as DynStream)
        }
    };

    let _ = read_ftp_reply(&mut stream)?;
    stream.write_all(format!("USER {username}\r\n").as_bytes())?;
    stream.flush()?;
    let (user_code, user_body) = read_ftp_reply(&mut stream)?;
    if user_code == 230 {
        return Ok(RawValidationOutcome { valid: true, status: StatusCode::OK, body: user_body });
    }
    if user_code != 331 {
        return Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::UNAUTHORIZED,
            body: user_body,
        });
    }

    stream.write_all(format!("PASS {password}\r\n").as_bytes())?;
    stream.flush()?;
    let (pass_code, pass_body) = read_ftp_reply(&mut stream)?;
    let _ = stream.write_all(b"QUIT\r\n");
    let _ = stream.flush();

    Ok(RawValidationOutcome {
        valid: pass_code == 230,
        status: if pass_code == 230 { StatusCode::OK } else { StatusCode::UNAUTHORIZED },
        body: pass_body,
    })
}

const MAX_RAW_LINE_BYTES: usize = 64 * 1024;
const MAX_FTP_REPLY_LINES: usize = 512;
const MAX_FTP_REPLY_BYTES: usize = 128 * 1024;

fn read_bounded_line<S>(
    stream: &mut SyncBufStream<S>,
    max_bytes: usize,
    timeout_msg: &'static str,
) -> Result<Option<String>>
where
    S: SyncStream,
{
    let mut buf = Vec::new();
    let deadline = effective_timeout(Duration::from_secs(10)).map(|d| Instant::now() + d);
    loop {
        if let Some(end) = deadline {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!(timeout_msg));
            }
            stream.get_ref().set_io_timeout(Some(remaining));
        } else {
            stream.get_ref().set_io_timeout(None);
        }
        let available = match stream.fill_buf() {
            Ok(avail) => avail,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(anyhow::Error::new(err).context(timeout_msg));
            }
            Err(err) => return Err(err.into()),
        };
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(anyhow!("line exceeded {max_bytes} byte limit"));
            }
            buf.extend_from_slice(&available[..take]);
            stream.consume(take);
            break;
        }
        let take = available.len();
        if buf.len().saturating_add(take) > max_bytes {
            return Err(anyhow!("line exceeded {max_bytes} byte limit"));
        }
        buf.extend_from_slice(available);
        stream.consume(take);
    }

    if buf.is_empty() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn read_ftp_reply<S>(stream: &mut SyncBufStream<S>) -> Result<(u16, String)>
where
    S: SyncStream,
{
    let mut body = String::new();
    let mut code_prefix: Option<[u8; 3]> = None;

    for _ in 0..MAX_FTP_REPLY_LINES {
        let Some(line) =
            read_bounded_line(stream, MAX_RAW_LINE_BYTES, "FTP server did not reply in time")?
        else {
            return Err(anyhow!("FTP server closed the connection"));
        };

        if body.len().saturating_add(line.len()) > MAX_FTP_REPLY_BYTES {
            return Err(anyhow!("FTP reply exceeded {MAX_FTP_REPLY_BYTES} byte limit"));
        }
        body.push_str(&line);
        let trimmed = line.trim_end_matches(['\r', '\n']).as_bytes();
        if trimmed.len() < 4 {
            continue;
        }

        let code_bytes: [u8; 3] = [trimmed[0], trimmed[1], trimmed[2]];
        if !code_bytes.iter().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let parsed_code = u16::from(code_bytes[0] - b'0') * 100
            + u16::from(code_bytes[1] - b'0') * 10
            + u16::from(code_bytes[2] - b'0');

        match trimmed[3] {
            b' ' => match code_prefix {
                None => return Ok((parsed_code, body)),
                Some(prefix) if prefix == code_bytes => return Ok((parsed_code, body)),
                Some(_) => {}
            },
            b'-' if code_prefix.is_none() => {
                code_prefix = Some(code_bytes);
            }
            _ => {}
        }
    }

    Err(anyhow!("FTP reply exceeded {MAX_FTP_REPLY_LINES} line limit"))
}

fn validate_kraken(globals: &Object, client: &Client) -> Result<RawValidationOutcome> {
    let api_key =
        string_var(globals, "KRAKEN_API_KEY").ok_or_else(|| anyhow!("missing KRAKEN_API_KEY"))?;
    let api_secret = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let secret = B64.decode(api_secret.as_bytes()).context("Kraken secret is not valid base64")?;

    let nonce = current_unix_millis();
    let body = format!("nonce={nonce}");
    let shasum = super::crypto_hash::sha256(format!("{nonce}{body}").as_bytes());

    let path = "/0/private/Balance";
    let mut payload = Vec::with_capacity(path.len() + shasum.len());
    payload.extend_from_slice(path.as_bytes());
    payload.extend_from_slice(&shasum);
    let signature = B64.encode(super::crypto_hash::hmac_sha512(&secret, &payload));

    let resp = client
        .post(format!("https://api.kraken.com{path}"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("API-Key", api_key)
        .header("API-Sign", signature)
        .body(body)
        .send()
        .context("Kraken validation request failed")?;

    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    let valid = status == StatusCode::OK && body.contains(r#""error":[]"#);

    Ok(RawValidationOutcome { valid, status, body })
}

fn ber_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        let slice = &bytes[first_nonzero..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
}

fn ber_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    ber_push_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

fn encode_ldap_simple_bind(message_id: u8, bind_dn: &str, password: &str) -> Vec<u8> {
    let mut bind_body = Vec::with_capacity(16 + bind_dn.len() + password.len());
    // version = 3 (INTEGER)
    bind_body.extend_from_slice(&[0x02, 0x01, 0x03]);
    // name = bind_dn (OCTET STRING)
    bind_body.extend_from_slice(&ber_tlv(0x04, bind_dn.as_bytes()));
    // authentication = simple [CONTEXT 0] PRIMITIVE OCTET STRING
    bind_body.extend_from_slice(&ber_tlv(0x80, password.as_bytes()));

    let bind_req = ber_tlv(0x60, &bind_body);
    let mut msg_body = Vec::with_capacity(3 + bind_req.len());
    msg_body.extend_from_slice(&[0x02, 0x01, message_id]);
    msg_body.extend_from_slice(&bind_req);
    ber_tlv(0x30, &msg_body)
}

fn decode_ber_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let &tag = input.first().ok_or_else(|| anyhow!("unexpected EOF in BER TLV"))?;
    let mut pos = 1usize;
    if (tag & 0x1f) == 0x1f {
        // High-tag-number form (unlikely in LDAP BindResponse, skip continuation bytes safely).
        loop {
            let b = *input.get(pos).ok_or_else(|| anyhow!("truncated BER high tag"))?;
            pos += 1;
            if (b & 0x80) == 0 {
                break;
            }
        }
    }
    let len_byte = *input.get(pos).ok_or_else(|| anyhow!("truncated BER length"))?;
    pos += 1;
    let len = if (len_byte & 0x80) == 0 {
        len_byte as usize
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 {
            return Err(anyhow!("unsupported BER length encoding: 0x{len_byte:02x}"));
        }
        let len_bytes =
            input.get(pos..pos + count).ok_or_else(|| anyhow!("truncated BER length"))?;
        pos += count;
        len_bytes.iter().fold(0usize, |acc, &b| (acc << 8) | b as usize)
    };
    let end = pos.checked_add(len).ok_or_else(|| anyhow!("BER length overflow"))?;
    let value = input.get(pos..end).ok_or_else(|| anyhow!("truncated BER value"))?;
    Ok((tag, value, &input[end..]))
}

fn decode_ber_int(bytes: &[u8]) -> Result<i64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(anyhow!("invalid BER integer length {}", bytes.len()));
    }
    let mut acc: i64 = if (bytes[0] & 0x80) != 0 { -1 } else { 0 };
    for &b in bytes {
        acc = (acc << 8) | (b as i64);
    }
    Ok(acc)
}

fn read_ldap_message<S: Read>(stream: &mut S) -> Result<Vec<u8>> {
    const MAX_LDAP_MESSAGE_BYTES: usize = 64 * 1024;
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).context("failed to read LDAP message header")?;
    if header[0] != 0x30 {
        return Err(anyhow!("unexpected LDAP message tag 0x{:02x}", header[0]));
    }
    let len = if (header[1] & 0x80) == 0 {
        header[1] as usize
    } else {
        let count = (header[1] & 0x7f) as usize;
        if count == 0 || count > 4 {
            return Err(anyhow!("unsupported LDAP message length byte 0x{:02x}", header[1]));
        }
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf[..count]).context("failed to read LDAP message length")?;
        len_buf[..count].iter().fold(0usize, |acc, &b| (acc << 8) | b as usize)
    };
    if len > MAX_LDAP_MESSAGE_BYTES {
        return Err(anyhow!("LDAP response exceeds maximum size ({len} bytes)"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).context("failed to read LDAP message body")?;
    Ok(body)
}

fn parse_ldap_bind_response(msg_body: &[u8]) -> Result<(i64, Option<(i64, String)>)> {
    let (id_tag, id_val, rest) = decode_ber_tlv(msg_body)?;
    if id_tag != 0x02 {
        return Err(anyhow!("expected INTEGER messageID, got tag 0x{id_tag:02x}"));
    }
    let msg_id = decode_ber_int(id_val)?;
    if msg_id == 0 {
        // Unsolicited notification (RFC 4511 §4.4); ignore and keep reading for messageID 1.
        return Ok((0, None));
    }
    let (op_tag, op_val, _) = decode_ber_tlv(rest)?;
    if op_tag != 0x61 {
        return Err(anyhow!("expected BindResponse (0x61), got tag 0x{op_tag:02x}"));
    }
    let (rc_tag, rc_val, rest) = decode_ber_tlv(op_val)?;
    if rc_tag != 0x0a {
        return Err(anyhow!("expected ENUMERATED resultCode (0x0a), got tag 0x{rc_tag:02x}"));
    }
    let result_code = decode_ber_int(rc_val)?;
    let (dn_tag, _, rest) = decode_ber_tlv(rest)?;
    if dn_tag != 0x04 {
        return Err(anyhow!("expected OCTET STRING matchedDN (0x04), got tag 0x{dn_tag:02x}"));
    }
    let (diag_tag, diag_val, _) = decode_ber_tlv(rest)?;
    if diag_tag != 0x04 {
        return Err(anyhow!(
            "expected OCTET STRING diagnosticMessage (0x04), got tag 0x{diag_tag:02x}"
        ));
    }
    let diagnostic = String::from_utf8_lossy(diag_val).into_owned();
    Ok((msg_id, Some((result_code, diagnostic))))
}

fn ldap_simple_bind_on_stream<S: SyncStream>(
    stream: &mut S,
    bind_dn: &str,
    password: &str,
) -> Result<(i64, String)> {
    let req = encode_ldap_simple_bind(1, bind_dn, password);
    let deadline = effective_timeout(Duration::from_secs(10)).map(|d| Instant::now() + d);
    let mut bounded = DeadlineRef::new(stream, deadline);
    bounded.write_all(&req).context("failed to write LDAP BindRequest")?;
    bounded.flush().context("failed to flush LDAP BindRequest")?;
    for _ in 0..4 {
        let msg_body = read_ldap_message(&mut bounded)?;
        let (msg_id, bind_resp) = parse_ldap_bind_response(&msg_body)?;
        if msg_id == 1
            && let Some(result) = bind_resp
        {
            return Ok(result);
        }
    }
    Err(anyhow!("LDAP server did not return BindResponse for messageID 1"))
}

fn validate_ldap(
    globals: &Object,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<RawValidationOutcome> {
    let token = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let url = Url::parse(&token).context("invalid LDAP URI")?;
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().ok_or_else(|| anyhow!("LDAP URI is missing host"))?;
    let port = url.port().unwrap_or(if scheme == "ldaps" { 636 } else { 389 });
    let bind_dn = if let Some(bind_dn) = string_var(globals, "LDAP_BIND_DN") {
        bind_dn
    } else {
        decode_userinfo(url.username())
    };
    let password = if let Some(password) = string_var(globals, "LDAP_PASSWORD") {
        password
    } else {
        decode_userinfo(url.password().ok_or_else(|| anyhow!("LDAP URI is missing password"))?)
    };

    let ldap_url = format!("{scheme}://{host}:{port}");
    let mut stream = connect_from_url(&url, 636, 389, use_lax_tls, allow_internal_ips)
        .with_context(|| format!("failed to connect to LDAP server {ldap_url}"))?;

    let bind_result = ldap_simple_bind_on_stream(&mut stream, &bind_dn, &password);
    // Best-effort RFC 4511 UnbindRequest (messageID = 2, [APPLICATION 2] NULL).
    let _ = stream.write_all(&[0x30, 0x05, 0x02, 0x01, 0x02, 0x42, 0x00]);
    stream.shutdown_both();

    match bind_result {
        Ok((0, _)) => Ok(RawValidationOutcome {
            valid: true,
            status: StatusCode::OK,
            body: "LDAP bind succeeded.".to_string(),
        }),
        Ok((result_code, diagnostic)) => {
            let body = if diagnostic.is_empty() {
                format!("LDAP bind failed (resultCode={result_code})")
            } else {
                format!("LDAP bind failed (resultCode={result_code}): {diagnostic}")
            };
            Ok(RawValidationOutcome { valid: false, status: StatusCode::UNAUTHORIZED, body })
        }
        Err(err) => Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::BAD_GATEWAY,
            body: err.to_string(),
        }),
    }
}

fn validate_rabbitmq(
    globals: &Object,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<RawValidationOutcome> {
    let token = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let url = Url::parse(&token).context("invalid AMQP URI")?;
    let _host = url.host_str().ok_or_else(|| anyhow!("AMQP URI is missing host"))?;
    let username = decode_userinfo(url.username());
    let password =
        decode_userinfo(url.password().ok_or_else(|| anyhow!("AMQP URI is missing password"))?);

    let mut stream = connect_from_url(&url, 5671, 5672, use_lax_tls, allow_internal_ips)?;
    let deadline = effective_timeout(Duration::from_secs(10)).map(|d| Instant::now() + d);
    {
        let mut bounded = DeadlineRef::new(&mut *stream, deadline);
        bounded
            .write_all(b"AMQP\x00\x00\x09\x01")
            .context("failed to write AMQP protocol header")?;
        bounded.flush().context("flush timed out")?;
    }

    let (_, _, start_payload) = read_amqp_frame(&mut stream, deadline)?;
    let (class_id, method_id) = amqp_method_ids(&start_payload)?;
    if class_id != 10 || method_id != 10 {
        return Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::BAD_GATEWAY,
            body: format!("unexpected AMQP frame {class_id}.{method_id}"),
        });
    }

    let start_ok = build_amqp_start_ok_frame(&username, &password);
    {
        let mut bounded = DeadlineRef::new(&mut *stream, deadline);
        bounded.write_all(&start_ok).context("failed to write AMQP start-ok frame")?;
        bounded.flush().context("flush timed out")?;
    }

    let (_, _, next_payload) = read_amqp_frame(&mut stream, deadline)?;
    let (class_id, method_id) = amqp_method_ids(&next_payload)?;
    let valid = class_id == 10 && method_id == 30;
    Ok(RawValidationOutcome {
        valid,
        status: if valid { StatusCode::OK } else { StatusCode::UNAUTHORIZED },
        body: format!("received AMQP method frame {class_id}.{method_id}"),
    })
}

fn build_amqp_start_ok_frame(username: &str, password: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&10u16.to_be_bytes());
    payload.extend_from_slice(&11u16.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes()); // empty client properties table

    payload.extend_from_slice(&(5u32).to_be_bytes());
    payload.extend_from_slice(b"PLAIN");

    let mut response = Vec::with_capacity(username.len() + password.len() + 2);
    response.push(0);
    response.extend_from_slice(username.as_bytes());
    response.push(0);
    response.extend_from_slice(password.as_bytes());
    payload.extend_from_slice(&(response.len() as u32).to_be_bytes());
    payload.extend_from_slice(&response);

    payload.extend_from_slice(&(5u32).to_be_bytes());
    payload.extend_from_slice(b"en_US");

    let mut frame = Vec::with_capacity(payload.len() + 8);
    frame.push(1); // method frame
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame.push(0xCE);
    frame
}

const MAX_AMQP_FRAME_SIZE: usize = 1024 * 1024;

fn read_amqp_frame(
    stream: &mut DynStream,
    deadline: Option<Instant>,
) -> Result<(u8, u16, Vec<u8>)> {
    let mut bounded = DeadlineRef::new(&mut **stream, deadline);
    let mut header = [0u8; 7];
    bounded.read_exact(&mut header).context("timed out while reading AMQP frame header")?;
    let frame_type = header[0];
    let channel = u16::from_be_bytes([header[1], header[2]]);
    let size = u32::from_be_bytes([header[3], header[4], header[5], header[6]]) as usize;
    if size > MAX_AMQP_FRAME_SIZE {
        return Err(anyhow!("AMQP frame size {size} exceeds limit ({MAX_AMQP_FRAME_SIZE} bytes)"));
    }
    let mut payload = vec![0u8; size];
    bounded.read_exact(&mut payload).context("timed out while reading AMQP frame payload")?;
    let mut end = [0u8; 1];
    bounded.read_exact(&mut end).context("timed out while reading AMQP frame terminator")?;
    if end[0] != 0xCE {
        return Err(anyhow!("invalid AMQP frame terminator"));
    }
    Ok((frame_type, channel, payload))
}

fn amqp_method_ids(payload: &[u8]) -> Result<(u16, u16)> {
    if payload.len() < 4 {
        return Err(anyhow!("AMQP payload too short"));
    }
    Ok((u16::from_be_bytes([payload[0], payload[1]]), u16::from_be_bytes([payload[2], payload[3]])))
}

fn validate_redis(
    globals: &Object,
    use_lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<RawValidationOutcome> {
    let token = string_var(globals, "TOKEN").ok_or_else(|| anyhow!("missing TOKEN"))?;
    let url = Url::parse(&token).context("invalid Redis URI")?;
    let username = if let Some(username) = string_var(globals, "USERNAME") {
        username
    } else if !url.username().is_empty() {
        decode_userinfo(url.username())
    } else {
        String::new()
    };
    let password = if let Some(password) = string_var(globals, "PASSWORD") {
        password
    } else {
        decode_userinfo(url.password().ok_or_else(|| anyhow!("Redis URI is missing password"))?)
    };

    let mut stream =
        SyncBufStream::new(connect_from_url(&url, 6380, 6379, use_lax_tls, allow_internal_ips)?);
    let auth_cmd = if username.is_empty() {
        format!("*2\r\n$4\r\nAUTH\r\n${}\r\n{}\r\n", password.len(), password)
    } else {
        format!(
            "*3\r\n$4\r\nAUTH\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
            username.len(),
            username,
            password.len(),
            password
        )
    };
    stream.write_all(auth_cmd.as_bytes())?;
    stream.flush()?;
    let auth_reply = read_resp_line(&mut stream)?;
    if !auth_reply.starts_with("+OK") {
        return Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::UNAUTHORIZED,
            body: auth_reply,
        });
    }

    stream.write_all(b"*1\r\n$4\r\nPING\r\n")?;
    stream.flush()?;
    let ping_reply = read_resp_line(&mut stream)?;
    Ok(RawValidationOutcome {
        valid: ping_reply.starts_with("+PONG"),
        status: if ping_reply.starts_with("+PONG") {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        },
        body: ping_reply,
    })
}

fn read_resp_line<S>(stream: &mut SyncBufStream<S>) -> Result<String>
where
    S: SyncStream,
{
    Ok(read_bounded_line(stream, MAX_RAW_LINE_BYTES, "Redis server did not reply in time")?
        .unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcp_api_key_probe_uses_the_authentication_form_for_each_api() {
        let client = Client::new();
        let token = "AIzaSy-example-token";

        let identity_request = build_gcp_api_key_probe_request(
            &client,
            "https://www.googleapis.com/identitytoolkit/v3/relyingparty/getProjectConfig",
            token,
            GcpApiKeyProbeAuth::QueryParameter,
        )
        .unwrap();
        assert_eq!(identity_request.url().query_pairs().next(), Some(("key".into(), token.into())));
        assert!(identity_request.headers().get("x-goog-api-key").is_none());

        let gemini_request = build_gcp_api_key_probe_request(
            &client,
            "https://generativelanguage.googleapis.com/v1beta/models",
            token,
            GcpApiKeyProbeAuth::GeminiHeader,
        )
        .unwrap();
        assert!(gemini_request.url().query().is_none());
        assert_eq!(
            gemini_request.headers().get("x-goog-api-key").and_then(|value| value.to_str().ok()),
            Some(token)
        );
    }

    #[test]
    fn gcp_api_key_probe_distinguishes_liveness_from_transport_failures() {
        assert_eq!(
            classify_gcp_api_key_probe(StatusCode::OK, r#"{"projectId":"example"}"#),
            GcpApiKeyProbeVerdict::Active
        );
        assert_eq!(
            classify_gcp_api_key_probe(StatusCode::BAD_REQUEST, r#"{"reason":"API_KEY_INVALID"}"#,),
            GcpApiKeyProbeVerdict::Inactive
        );
        assert_eq!(
            classify_gcp_api_key_probe(
                StatusCode::FORBIDDEN,
                r#"{"reason":"API_KEY_HTTP_REFERRER_BLOCKED"}"#,
            ),
            GcpApiKeyProbeVerdict::Active
        );
        for reason in ["API_KEY_SERVICE_BLOCKED", "PERMISSION_DENIED", "CONSUMER_SUSPENDED"] {
            assert_eq!(
                classify_gcp_api_key_probe(
                    StatusCode::FORBIDDEN,
                    &format!(r#"{{"reason":"{reason}"}}"#),
                ),
                GcpApiKeyProbeVerdict::Active
            );
        }
        assert_eq!(
            classify_gcp_api_key_probe(StatusCode::INTERNAL_SERVER_ERROR, "server error"),
            GcpApiKeyProbeVerdict::Inconclusive
        );
    }

    #[test]
    fn gcp_api_key_active_summary_leads_with_the_successful_probe() {
        assert_eq!(
            gcp_api_key_active_summary(
                "Generative Language API",
                StatusCode::OK,
                Some(("Identity Toolkit", StatusCode::UNAUTHORIZED)),
            ),
            "Google API key is active. Generative Language API accepted the key (HTTP 200 OK). The earlier Identity Toolkit probe was inconclusive (HTTP 401 Unauthorized)."
        );

        assert_eq!(
            gcp_api_key_active_summary("Generative Language API", StatusCode::FORBIDDEN, None,),
            "Google API key is active. Generative Language API recognized but restricted the key (HTTP 403 Forbidden)."
        );
    }

    #[test]
    fn gcp_adc_allows_only_google_token_endpoints() {
        assert_eq!(
            allowed_gcp_token_endpoint(None).unwrap(),
            "https://oauth2.googleapis.com/token"
        );
        assert_eq!(
            allowed_gcp_token_endpoint(Some("https://accounts.google.com/o/oauth2/token")).unwrap(),
            "https://accounts.google.com/o/oauth2/token"
        );
        assert!(
            allowed_gcp_token_endpoint(Some("https://attacker.example/token")).is_err(),
            "an ADC file must not redirect validation to an attacker-controlled token endpoint"
        );
    }

    #[test]
    fn gcp_adc_validation_does_not_report_the_minted_access_token() {
        let outcome = classify_gcp_adc_response(
            StatusCode::OK,
            r#"{"access_token":"ya29.fresh-bearer-token","token_type":"Bearer"}"#,
        );

        assert!(outcome.valid);
        assert_eq!(outcome.status, StatusCode::OK);
        assert!(!outcome.body.contains("ya29.fresh-bearer-token"));
    }

    #[test]
    fn ca_only_verifier_checks_ca_chain_without_requiring_hostname_match() {
        // Synthetic P-256 test CA and leaf certificates (SAN: good.example.test, valid 2026..2095).
        const TEST_CA_B64: &str = "MIIBoTCCAUegAwIBAgIUb9RswSpmYdkue6EuEvPgbbgtnG8wCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSS2luZ2Zpc2hlciBUZXN0IENBMCAXDTI2MTIyMDA2NTQzM1oYDzIwOTUwNjAxMDY1NDMzWjAdMRswGQYDVQQDDBJLaW5nZmlzaGVyIFRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ50bxRhzPn62wS/DTpkm32rfL44l+Ip8vSZrX734N71+68GgNz0cLqIoSXC48p/lfOwA9OpSfqoDFWtteCaWKQo2MwYTAdBgNVHQ4EFgQUfXCXGxzEXXClozgQNRB02RtDNj4wHwYDVR0jBBgwFoAUfXCXGxzEXXClozgQNRB02RtDNj4wDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwCgYIKoZIzj0EAwIDSAAwRQIgPK/S0xdzeohYGDcZn3WEEmof1ns/TlwQAk4Mwyb2q38CIQDYB1BHvVUaQWUygkdD1U5in1v6KJFp5A5kY5nDxp1CQg==";
        const TEST_LEAF_B64: &str = "MIIB0zCCAXigAwIBAgIUIBL2jFdT3gxhWMJuaPnlfdUAirkwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSS2luZ2Zpc2hlciBUZXN0IENBMCAXDTI2MTIyMDA2NTQzM1oYDzIwOTUwNjAxMDY1NDMzWjAcMRowGAYDVQQDDBFnb29kLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABN3iShy92rvvCe+XUDVJwg70UwKkBDZkNkxtBv0Un/YUrd2uX5krl+N3IYNLV3+6VQh3DvNlmACbYFS96uy240SjgZQwgZEwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHAYDVR0RBBUwE4IRZ29vZC5leGFtcGxlLnRlc3QwHQYDVR0OBBYEFNwgLoPZV+dGz0txIpip+EuhOha5MB8GA1UdIwQYMBaAFH1wlxscxF1wpaM4EDUQdNkbQzY+MAoGCCqGSM49BAMCA0kAMEYCIQCUt30llYi5l1SsADI8UaAHGoS0PuUt2oGD/O7yEgDfIQIhANQoFv2pugfyTDky7x55WRfP5VFW5wyNsgyK12fuYfzZ";
        const TEST_UNTRUSTED_B64: &str = "MIIBrTCCAVOgAwIBAgIUZ0tPfB8IEnOGgEsu8DPhhcDuoMwwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRZ29vZC5leGFtcGxlLnRlc3QwIBcNMjYxMjIwMDY1NDMzWhgPMjA5NTA2MDEwNjU0MzNaMBwxGjAYBgNVBAMMEWdvb2QuZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3eJKHL3au+8J75dQNUnCDvRTAqQENmQ2TG0G/RSf9hSt3a5fmSuX43chg0tXf7pVCHcO82WYAJtgVL3q7LbjRKNxMG8wHQYDVR0OBBYEFNwgLoPZV+dGz0txIpip+EuhOha5MB8GA1UdIwQYMBaAFNwgLoPZV+dGz0txIpip+EuhOha5MA8GA1UdEwEB/wQFMAMBAf8wHAYDVR0RBBUwE4IRZ29vZC5leGFtcGxlLnRlc3QwCgYIKoZIzj0EAwIDSAAwRQIgEialpy4bb7CQtoEyNMJ+ciK6erZc/g6vT9a3jUpe8CoCIQCO3JAYzhyuNZ3u2v3Ce00TGcYB7ZLxlk2001V5hNlhtw==";

        let ca_der = CertificateDer::from(B64.decode(TEST_CA_B64).unwrap());
        let leaf_der = CertificateDer::from(B64.decode(TEST_LEAF_B64).unwrap());
        let untrusted_der = CertificateDer::from(B64.decode(TEST_UNTRUSTED_B64).unwrap());

        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let roots = Arc::new(roots);
        let provider = lax_provider();
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
        let wrong_host = ServerName::try_from("other.example.test").unwrap();

        let ca_only =
            CaOnlyCertVerifier { roots: Arc::clone(&roots), provider: Arc::clone(&provider) };
        assert!(
            ca_only.verify_server_cert(&leaf_der, &[], &wrong_host, &[], now).is_ok(),
            "VERIFY_CA must accept a CA-signed certificate even when hostname differs"
        );
        assert!(
            ca_only.verify_server_cert(&untrusted_der, &[], &wrong_host, &[], now).is_err(),
            "VERIFY_CA must reject certificates not signed by a trusted CA"
        );

        let no_roots = CaOnlyCertVerifier {
            roots: Arc::new(RootCertStore::empty()),
            provider: Arc::clone(&provider),
        };
        assert!(
            no_roots.verify_server_cert(&leaf_der, &[], &wrong_host, &[], now).is_err(),
            "built_in_roots=false with no custom roots must reject certificates"
        );

        let strict = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .unwrap();
        assert!(
            strict.verify_server_cert(&leaf_der, &[], &wrong_host, &[], now).is_err(),
            "VERIFY_IDENTITY must reject mismatched hostnames"
        );
    }

    #[test]
    fn gcs_hmac_response_classification_matches_gcs_error_semantics() {
        let list_buckets = classify_gcs_hmac_response(
            StatusCode::OK,
            "<ListAllMyBucketsResult><Name>private-bucket</Name></ListAllMyBucketsResult>",
        );
        assert!(list_buckets.valid);
        assert!(!list_buckets.body.contains("private-bucket"));
        assert!(
            classify_gcs_hmac_response(
                StatusCode::FORBIDDEN,
                "<Error><Code>AccessDenied</Code></Error>",
            )
            .valid
        );

        let invalid = classify_gcs_hmac_response(
            StatusCode::FORBIDDEN,
            "<Error><Code>SignatureDoesNotMatch</Code></Error>",
        );
        assert!(!invalid.valid);
        assert_eq!(invalid.status, StatusCode::UNAUTHORIZED);

        let unknown = classify_gcs_hmac_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "<Error><Code>SlowDown</Code></Error>",
        );
        assert!(!unknown.valid);
        assert_eq!(unknown.status, StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn gcs_sigv4_headers_are_deterministic_and_scoped_to_gcs() {
        let now: Timestamp = "2025-11-07T18:17:14Z".parse().unwrap();
        let headers = gcs_sigv4_headers(
            "GOOG1EXAMPLEACCESSID",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            now,
        )
        .unwrap();

        assert_eq!(headers.amz_date, "20251107T181714Z");
        assert_eq!(
            headers.payload_hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(
            headers
                .authorization
                .contains("Credential=GOOG1EXAMPLEACCESSID/20251107/auto/s3/aws4_request")
        );
        assert!(
            headers.authorization.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date")
        );
    }

    #[test]
    fn gcs_hmac_raw_validator_requires_the_access_id_pair() {
        assert_eq!(
            required_vars("gcs_hmac"),
            BTreeSet::from(["GCS_ACCESS_ID".to_string(), "TOKEN".to_string()])
        );
    }

    fn build_mock_ldap_bind_response(msg_id: u8, result_code: u8, diagnostic: &str) -> Vec<u8> {
        let mut resp_body = Vec::new();
        resp_body.extend_from_slice(&[0x0a, 0x01, result_code]);
        resp_body.extend_from_slice(&ber_tlv(0x04, b""));
        resp_body.extend_from_slice(&ber_tlv(0x04, diagnostic.as_bytes()));
        let bind_resp = ber_tlv(0x61, &resp_body);
        let mut msg_body = vec![0x02, 0x01, msg_id];
        msg_body.extend_from_slice(&bind_resp);
        ber_tlv(0x30, &msg_body)
    }

    #[test]
    fn ldap_simple_bind_ber_roundtrip_success_and_invalid_creds() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let long_dn = format!("cn={},dc=example,dc=com", "a".repeat(160));
        let expected_dn = long_dn.clone();

        let server = std::thread::spawn(move || {
            for (expected_pass, rc, diag) in
                [("correct-secret", 0u8, ""), ("wrong-secret", 49u8, "Invalid credentials")]
            {
                let (mut sock, _) = listener.accept().unwrap();
                let body = read_ldap_message(&mut sock).unwrap();
                let (id_tag, id_val, rest) = decode_ber_tlv(&body).unwrap();
                assert_eq!(id_tag, 0x02);
                assert_eq!(decode_ber_int(id_val).unwrap(), 1);
                let (op_tag, op_val, _) = decode_ber_tlv(rest).unwrap();
                assert_eq!(op_tag, 0x60);
                let (ver_tag, ver_val, rest) = decode_ber_tlv(op_val).unwrap();
                assert_eq!(ver_tag, 0x02);
                assert_eq!(decode_ber_int(ver_val).unwrap(), 3);
                let (dn_tag, dn_val, rest) = decode_ber_tlv(rest).unwrap();
                assert_eq!(dn_tag, 0x04);
                assert_eq!(std::str::from_utf8(dn_val).unwrap(), expected_dn);
                let (auth_tag, auth_val, _) = decode_ber_tlv(rest).unwrap();
                assert_eq!(auth_tag, 0x80);
                assert_eq!(std::str::from_utf8(auth_val).unwrap(), expected_pass);

                let resp = build_mock_ldap_bind_response(1, rc, diag);
                sock.write_all(&resp).unwrap();
            }
        });

        let mut ok_globals = Object::new();
        ok_globals.insert(
            "TOKEN".into(),
            liquid::model::Value::scalar(format!("ldap://127.0.0.1:{}", addr.port())),
        );
        ok_globals.insert("LDAP_BIND_DN".into(), liquid::model::Value::scalar(long_dn.clone()));
        ok_globals.insert("LDAP_PASSWORD".into(), liquid::model::Value::scalar("correct-secret"));
        let ok_outcome = validate_ldap(&ok_globals, false, true).unwrap();
        assert!(ok_outcome.valid);
        assert_eq!(ok_outcome.status, StatusCode::OK);

        let mut bad_globals = Object::new();
        bad_globals.insert(
            "TOKEN".into(),
            liquid::model::Value::scalar(format!("ldap://127.0.0.1:{}", addr.port())),
        );
        bad_globals.insert("LDAP_BIND_DN".into(), liquid::model::Value::scalar(long_dn));
        bad_globals.insert("LDAP_PASSWORD".into(), liquid::model::Value::scalar("wrong-secret"));
        let bad_outcome = validate_ldap(&bad_globals, false, true).unwrap();
        assert!(!bad_outcome.valid);
        assert_eq!(bad_outcome.status, StatusCode::UNAUTHORIZED);
        assert!(bad_outcome.body.contains("Invalid credentials"));

        server.join().unwrap();
    }

    #[test]
    fn raw_target_host_port_uses_rediss_tls_default_port_and_defers_gcp_api_key() {
        let rediss_url = Url::parse("rediss://:pass@cache.example.test").unwrap();
        assert_eq!(
            raw_target_host_port("redis", &rediss_url),
            Some(("cache.example.test".to_string(), 6380))
        );
        let redis_url = Url::parse("redis://:pass@cache.example.test").unwrap();
        assert_eq!(
            raw_target_host_port("redis", &redis_url),
            Some(("cache.example.test".to_string(), 6379))
        );

        let globals = Object::new();
        assert!(raw_validation_target_url("gcp_api_key", &globals).unwrap().is_none());
    }

    #[test]
    fn ftp_rejects_crlf_injection_and_blocks_internal_ips() {
        let mut globals = Object::new();
        globals.insert(
            "TOKEN".into(),
            liquid::model::Value::scalar("ftp://user%0d%0aQUIT:pass@127.0.0.1:21"),
        );
        let Err(err) = validate_ftp(&globals, false, true) else {
            panic!("expected CRLF rejection");
        };
        assert!(err.to_string().contains("control characters"), "unexpected err: {err}");

        let mut internal_globals = Object::new();
        internal_globals
            .insert("TOKEN".into(), liquid::model::Value::scalar("ftp://user:pass@127.0.0.1:21"));
        let Err(err) = validate_ftp(&internal_globals, false, false) else {
            panic!("expected SSRF rejection");
        };
        assert!(err.to_string().contains("SSRF protection"), "unexpected err: {err}");
    }
}

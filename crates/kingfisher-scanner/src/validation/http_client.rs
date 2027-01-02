//! Pure-Rust synchronous HTTP/1.1 client, TLS configuration helpers, and async bridge.
//!
//! Backed by `ureq 3`, `rustls` (`aws-lc-rs`), `webpki-roots`, `flate2` (`zlib-rs`),
//! and `kingfisher_core::url::Url`.

use std::{
    fmt,
    future::Future,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    pin::Pin,
    str::FromStr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use flate2::read::{MultiGzDecoder, ZlibDecoder};
pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
pub use kingfisher_core::url::{Url, form_urlencoded};
use parking_lot::Mutex;
use serde::{Serialize, de::DeserializeOwned};
use ureq::{
    Agent,
    config::AutoHeaderValue,
    tls::{Certificate as UreqCertificate, RootCerts, TlsConfig, TlsProvider},
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver as UreqResolver},
        transport::{
            Buffers, ConnectProxyConnector, ConnectionDetails, Connector, DefaultConnector, Either,
            LazyBuffers, NextTimeout, ShutdownHandle, TcpConnector, Transport, TransportAdapter,
        },
    },
};

use super::{
    http_validation::{PermanentDnsError, error_contains_ssrf_block},
    limits::NetworkLimits,
};

// ---------------------------------------------------------------------------
// TLS helpers (shared across ureq, gRPC, MongoDB, MySQL, Postgres, SMTP, Raw)
// ---------------------------------------------------------------------------

/// Shared process-wide `rustls` crypto provider (`aws-lc-rs`).
pub fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

/// `rustls::ClientConfig` for direct TCP TLS with `h2` ALPN (gRPC).
pub fn build_rustls_h2_client_config(lax_tls: bool) -> Arc<rustls::ClientConfig> {
    let mut cfg = (*build_rustls_client_config_with_options(lax_tls, true)).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

/// `rustls::ClientConfig` for direct TCP TLS (Postgres, MongoDB, MySQL, SMTP, Raw).
pub fn build_rustls_client_config(lax_tls: bool) -> Arc<rustls::ClientConfig> {
    build_rustls_client_config_with_options(lax_tls, true)
}

/// `rustls::ClientConfig` with optional hostname verification control
/// (needed by MySQL `ssl-mode=verify_ca`).
pub fn build_rustls_client_config_with_options(
    lax_tls: bool,
    verify_hostname: bool,
) -> Arc<rustls::ClientConfig> {
    let provider = tls_crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("default TLS protocol versions");
    let config = if lax_tls {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerification))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if verify_hostname {
            builder.with_root_certificates(roots).with_no_client_auth()
        } else {
            let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .expect("valid WebPKI server verifier");
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(CaOnlyVerifier(webpki)))
                .with_no_client_auth()
        }
    };
    Arc::new(config)
}

#[derive(Debug)]
struct CaOnlyVerifier(Arc<rustls::client::WebPkiServerVerifier>);

impl rustls::client::danger::ServerCertVerifier for CaOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        match self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(v) => Ok(v),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct NoCertVerification;

impl rustls::client::danger::ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        tls_crypto_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// Connect a TCP stream to the first reachable address in `addrs` within `timeout`.
///
/// Honors `NetworkLimits::current().no_timeouts`.
pub fn connect_tcp_with_timeout(
    addrs: &[SocketAddr],
    timeout: Option<Duration>,
) -> io::Result<TcpStream> {
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "no socket addresses"));
    }
    let effective = timeout.filter(|d| !d.is_zero() && !NetworkLimits::current().no_timeouts);
    let deadline = effective.map(|d| Instant::now() + d);
    let mut last_err = None;
    for &addr in addrs {
        if super::limits::is_current_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "validation cancelled"));
        }
        let stream = match deadline {
            Some(end) => {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"));
                }
                TcpStream::connect_timeout(&addr, remaining)
            }
            None => TcpStream::connect(addr),
        };
        match stream {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                if let Some(signal) = super::limits::current_cancel_signal() {
                    if signal.is_cancelled() {
                        let _ = s.shutdown(std::net::Shutdown::Both);
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "validation cancelled",
                        ));
                    }
                    if let Ok(shutdown_copy) = s.try_clone()
                        && !signal.register_attempt_wakeup(move || {
                            let _ = shutdown_copy.shutdown(std::net::Shutdown::Both);
                        })
                    {
                        let _ = s.shutdown(std::net::Shutdown::Both);
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "validation cancelled",
                        ));
                    }
                }
                return Ok(s);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("TCP connect failed")))
}

// ---------------------------------------------------------------------------
// Zero-dependency async bridge for public SDK `pub async fn` wrappers
// ---------------------------------------------------------------------------

enum BlockingState<T> {
    Pending(Option<Waker>),
    Ready(std::thread::Result<T>),
}

/// Run synchronous blocking work on a dedicated OS thread and expose it as a
/// standard `Future` with zero async runtime dependencies.
///
/// Propagates `NetworkLimits::current()` into the worker thread.
#[doc(hidden)]
pub fn spawn_blocking_future<F, T>(work: F) -> impl Future<Output = T> + Send
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let limits = NetworkLimits::current();
    let deadline = super::limits::bounded_deadline(None);
    let state = Arc::new(Mutex::new(BlockingState::Pending(None)));
    let thread_state = Arc::clone(&state);
    std::thread::spawn(move || {
        super::limits::set_worker_deadline(deadline);
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || limits.sync_scope(work)));
        let waker = {
            let mut guard = thread_state.lock();
            let prev = std::mem::replace(&mut *guard, BlockingState::Ready(result));
            match prev {
                BlockingState::Pending(waker) => waker,
                BlockingState::Ready(_) => None,
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    });

    struct BlockingFuture<T> {
        state: Arc<Mutex<BlockingState<T>>>,
    }

    impl<T> Future for BlockingFuture<T> {
        type Output = T;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let mut guard = self.state.lock();
            match &mut *guard {
                BlockingState::Pending(slot) => {
                    *slot = Some(cx.waker().clone());
                    Poll::Pending
                }
                BlockingState::Ready(_) => {
                    let prev = std::mem::replace(&mut *guard, BlockingState::Pending(None));
                    match prev {
                        BlockingState::Ready(Ok(val)) => Poll::Ready(val),
                        BlockingState::Ready(Err(payload)) => std::panic::resume_unwind(payload),
                        BlockingState::Pending(_) => unreachable!(),
                    }
                }
            }
        }
    }

    BlockingFuture { state }
}

// ---------------------------------------------------------------------------
// DNS resolver abstraction
// ---------------------------------------------------------------------------

/// Custom DNS resolver hook for [`ClientBuilder::dns_resolver`].
pub trait DnsResolver: fmt::Debug + Send + Sync + 'static {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> std::result::Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>>;
}

#[derive(Debug)]
struct UreqDnsAdapter {
    inner: Arc<dyn DnsResolver>,
    default: DefaultResolver,
}

impl UreqResolver for UreqDnsAdapter {
    fn resolve(
        &self,
        uri: &http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        // Resolve an explicitly configured HTTP/HTTPS proxy through the system resolver
        // so local proxy endpoints (e.g. HTTP_PROXY=http://127.0.0.1:...) are not blocked
        // by target-host SSRF resolvers.
        if config.proxy().is_some_and(|proxy| proxy.uri() == uri) {
            return self.default.resolve(uri, config, timeout);
        }
        let host = uri.host().ok_or(ureq::Error::HostNotFound)?;
        let port = uri
            .port_u16()
            .unwrap_or_else(|| if uri.scheme_str() == Some("https") { 443 } else { 80 });
        match self.inner.resolve(host, port) {
            Ok(addrs) => {
                let mut out = self.empty();
                for addr in addrs.into_iter().take(16) {
                    out.push(addr);
                }
                if out.is_empty() {
                    return Err(ureq::Error::HostNotFound);
                }
                Ok(out)
            }
            Err(err) => Err(ureq::Error::Io(io::Error::other(err))),
        }
    }
}

// ---------------------------------------------------------------------------
// Redirect policy (compatible with reqwest::redirect::Policy)
// ---------------------------------------------------------------------------

pub mod redirect {
    use super::{StatusCode, Url};
    use std::sync::Arc;

    type CustomPolicyFn = dyn Fn(Attempt<'_>) -> Action + Send + Sync + 'static;

    #[derive(Clone)]
    pub struct Policy {
        pub(super) kind: PolicyKind,
    }

    #[derive(Clone)]
    pub(super) enum PolicyKind {
        None,
        Limited(usize),
        Custom(Arc<CustomPolicyFn>),
    }

    impl Policy {
        pub fn none() -> Self {
            Self { kind: PolicyKind::None }
        }

        pub fn limited(max: usize) -> Self {
            Self { kind: PolicyKind::Limited(max) }
        }

        pub fn custom<T>(policy: T) -> Self
        where
            T: Fn(Attempt<'_>) -> Action + Send + Sync + 'static,
        {
            Self { kind: PolicyKind::Custom(Arc::new(policy)) }
        }

        pub(super) fn redirect(&self, attempt: Attempt<'_>) -> Action {
            match &self.kind {
                PolicyKind::None => attempt.stop(),
                PolicyKind::Limited(max) => {
                    if attempt.previous.len() > *max {
                        attempt.error("too many redirects")
                    } else {
                        attempt.follow()
                    }
                }
                PolicyKind::Custom(f) => f(attempt),
            }
        }
    }

    impl Default for Policy {
        fn default() -> Self {
            Self::limited(10)
        }
    }

    impl std::fmt::Debug for Policy {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match &self.kind {
                PolicyKind::None => f.write_str("Policy::None"),
                PolicyKind::Limited(n) => f.debug_tuple("Policy::Limited").field(n).finish(),
                PolicyKind::Custom(_) => f.write_str("Policy::Custom(..)"),
            }
        }
    }

    pub struct Attempt<'a> {
        pub(super) status: StatusCode,
        pub(super) next: &'a Url,
        pub(super) previous: &'a [Url],
    }

    impl<'a> Attempt<'a> {
        pub fn status(&self) -> StatusCode {
            self.status
        }

        pub fn url(&self) -> &'a Url {
            self.next
        }

        pub fn previous(&self) -> &'a [Url] {
            self.previous
        }

        pub fn follow(self) -> Action {
            Action::Follow
        }

        pub fn stop(self) -> Action {
            Action::Stop
        }

        pub fn error<E: Into<Box<dyn std::error::Error + Send + Sync>>>(self, err: E) -> Action {
            Action::Error(err.into())
        }
    }

    pub enum Action {
        Follow,
        Stop,
        Error(Box<dyn std::error::Error + Send + Sync>),
    }
}

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum ErrorKind {
    Ureq(ureq::Error),
    Status(StatusCode),
    Redirect(String),
    Builder(String),
    Body(io::Error),
    Decode(String),
}

/// Error returned by [`Client`], [`RequestBuilder`], and [`Response`].
pub struct Error(Box<ErrorInner>);

struct ErrorInner {
    kind: ErrorKind,
    url: Option<Url>,
}

impl Error {
    fn new(kind: ErrorKind, url: Option<Url>) -> Self {
        Self(Box::new(ErrorInner { kind, url }))
    }

    fn from_ureq(err: ureq::Error, url: Option<Url>) -> Self {
        Self::new(ErrorKind::Ureq(err), url)
    }

    fn status_err(status: StatusCode, url: Url) -> Self {
        Self::new(ErrorKind::Status(status), Some(url))
    }

    fn redirect(msg: impl Into<String>, url: Option<Url>) -> Self {
        Self::new(ErrorKind::Redirect(msg.into()), url)
    }

    fn builder(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Builder(msg.into()), None)
    }

    fn body(err: io::Error, url: Option<Url>) -> Self {
        Self::new(ErrorKind::Body(err), url)
    }

    fn decode(msg: impl Into<String>, url: Option<Url>) -> Self {
        Self::new(ErrorKind::Decode(msg.into()), url)
    }

    pub fn url(&self) -> Option<&Url> {
        self.0.url.as_ref()
    }

    pub fn without_url(mut self) -> Self {
        self.0.url = None;
        self
    }

    pub fn status(&self) -> Option<StatusCode> {
        match &self.0.kind {
            ErrorKind::Status(s) => Some(*s),
            ErrorKind::Ureq(ureq::Error::StatusCode(code)) => StatusCode::from_u16(*code).ok(),
            _ => None,
        }
    }

    pub fn is_status(&self) -> bool {
        self.status().is_some()
    }

    pub fn is_timeout(&self) -> bool {
        match &self.0.kind {
            ErrorKind::Ureq(ureq::Error::Timeout(_)) => true,
            ErrorKind::Ureq(ureq::Error::Io(e)) | ErrorKind::Body(e) => {
                e.kind() == io::ErrorKind::TimedOut
            }
            _ => false,
        }
    }

    pub fn is_connect(&self) -> bool {
        match &self.0.kind {
            ErrorKind::Ureq(err) => match err {
                ureq::Error::HostNotFound
                | ureq::Error::ConnectionFailed
                | ureq::Error::Tls(_)
                | ureq::Error::Rustls(_)
                | ureq::Error::Pem(_)
                | ureq::Error::TlsRequired
                | ureq::Error::ConnectProxyFailed(_) => true,
                ureq::Error::Timeout(ureq::Timeout::Connect | ureq::Timeout::Resolve) => true,
                ureq::Error::Io(e) => {
                    if error_contains_ssrf_block(e)
                        || contains_permanent_dns_error(e)
                        || contains_rustls_error(e)
                    {
                        return true;
                    }
                    matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::NotConnected
                            | io::ErrorKind::AddrNotAvailable
                            | io::ErrorKind::AddrInUse
                            | io::ErrorKind::HostUnreachable
                            | io::ErrorKind::NetworkUnreachable
                            | io::ErrorKind::PermissionDenied
                    )
                }
                _ => false,
            },
            _ => false,
        }
    }

    pub fn is_redirect(&self) -> bool {
        matches!(
            &self.0.kind,
            ErrorKind::Redirect(_)
                | ErrorKind::Ureq(ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed)
        )
    }

    pub fn is_builder(&self) -> bool {
        matches!(
            &self.0.kind,
            ErrorKind::Builder(_)
                | ErrorKind::Ureq(
                    ureq::Error::BadUri(_) | ureq::Error::InvalidProxyUrl | ureq::Error::Http(_)
                )
        )
    }

    pub fn is_body(&self) -> bool {
        matches!(
            &self.0.kind,
            ErrorKind::Body(_)
                | ErrorKind::Ureq(ureq::Error::BodyExceedsLimit(_) | ureq::Error::Protocol(_))
        )
    }

    pub fn is_decode(&self) -> bool {
        matches!(&self.0.kind, ErrorKind::Decode(_))
    }

    pub fn is_request(&self) -> bool {
        matches!(&self.0.kind, ErrorKind::Ureq(_))
            && !self.is_status()
            && !self.is_redirect()
            && !self.is_builder()
    }
}

fn contains_permanent_dns_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if e.is::<PermanentDnsError>() {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<io::Error>()
            && let Some(inner) = io_err.get_ref()
            && inner.is::<PermanentDnsError>()
        {
            return true;
        }
        current = e.source();
    }
    false
}

fn contains_rustls_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if e.is::<rustls::Error>() {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<io::Error>()
            && let Some(inner) = io_err.get_ref()
            && inner.is::<rustls::Error>()
        {
            return true;
        }
        current = e.source();
    }
    false
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("http_client::Error").field("kind", &self.0.kind).finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Provider URLs can carry credentials in any component, even the host.
        // Keep them available through url() only.
        match &self.0.kind {
            ErrorKind::Ureq(err) => write!(f, "{err}"),
            ErrorKind::Status(status) => write!(f, "HTTP status error ({status})"),
            ErrorKind::Redirect(msg) => write!(f, "redirect error: {msg}"),
            ErrorKind::Builder(msg) => write!(f, "request builder error: {msg}"),
            ErrorKind::Body(err) => write!(f, "error reading response body: {err}"),
            ErrorKind::Decode(msg) => write!(f, "error decoding response body: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0.kind {
            ErrorKind::Ureq(ureq::Error::Io(err)) => {
                err.get_ref().map(|inner| inner as &(dyn std::error::Error + 'static)).or(Some(err))
            }
            ErrorKind::Ureq(err) => Some(err),
            ErrorKind::Body(err) => {
                err.get_ref().map(|inner| inner as &(dyn std::error::Error + 'static)).or(Some(err))
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Client & ClientBuilder
// ---------------------------------------------------------------------------

struct ClientInner {
    agent: Agent,
    redirect_policy: redirect::Policy,
    default_headers: HeaderMap,
    https_only: bool,
    default_timeout: Option<Duration>,
    gzip: bool,
    deflate: bool,
}

/// Pure-Rust synchronous HTTP client wrapping `ureq::Agent`.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("https_only", &self.inner.https_only)
            .field("redirect_policy", &self.inner.redirect_policy)
            .finish()
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        Self::builder().build().expect("default HTTP client configuration is valid")
    }

    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    pub fn request<U: IntoUrl>(&self, method: Method, url: U) -> RequestBuilder {
        RequestBuilder::new(self.clone(), method, url.into_url())
    }

    pub fn get<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::GET, url)
    }

    pub fn post<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::POST, url)
    }

    pub fn put<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PUT, url)
    }

    pub fn patch<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PATCH, url)
    }

    pub fn delete<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }

    pub fn head<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    pub fn execute_async(
        &self,
        request: Request,
    ) -> impl Future<Output = Result<Response, Error>> + Send {
        let client = self.clone();
        spawn_blocking_future(move || client.execute(request))
    }

    pub fn execute(&self, request: Request) -> Result<Response, Error> {
        let mut current_method = request.method;
        let mut current_url = request.url;
        let mut current_headers = self.inner.default_headers.clone();
        for name in request.headers.keys() {
            current_headers.remove(name);
        }
        for (name, value) in &request.headers {
            current_headers.append(name.clone(), value.clone());
        }
        let mut current_body = request.body;
        let effective_timeout =
            request.timeout.or(self.inner.default_timeout).filter(|d| !d.is_zero());
        let deadline = super::limits::bounded_deadline(
            effective_timeout.and_then(|duration| Instant::now().checked_add(duration)),
        );

        let mut previous_urls: Vec<Url> = Vec::new();

        loop {
            if self.inner.https_only && current_url.scheme() != "https" {
                let err = if previous_urls.is_empty() {
                    Error::builder(format!(
                        "URL scheme '{}' is disallowed by https_only",
                        current_url.scheme()
                    ))
                } else {
                    Error::redirect(
                        format!(
                            "redirect to non-HTTPS scheme '{}' blocked by https_only",
                            current_url.scheme()
                        ),
                        Some(current_url),
                    )
                };
                return Err(err);
            }

            let mut hop_headers = current_headers.clone();
            let request_uri = url_to_http_uri_and_auth(&current_url, &mut hop_headers)?;

            let remaining = match deadline {
                Some(end) => {
                    let rem = end.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(Error::from_ureq(
                            ureq::Error::Timeout(ureq::Timeout::Global),
                            Some(current_url),
                        ));
                    }
                    Some(rem)
                }
                None => None,
            };

            let raw_resp = self
                .send_single_hop(
                    &current_method,
                    request_uri,
                    &hop_headers,
                    current_body.as_deref(),
                    remaining,
                )
                .map_err(|e| Error::from_ureq(e, Some(current_url.clone())))?;

            let status = raw_resp.status();
            let is_redirect_status = matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308);

            if is_redirect_status
                && let Some(loc_val) = raw_resp.headers().get(header::LOCATION)
                && let Ok(loc_str) = loc_val.to_str()
                && let Ok(next_url) = current_url.join(loc_str.trim())
            {
                previous_urls.push(current_url);
                let attempt =
                    redirect::Attempt { status, next: &next_url, previous: &previous_urls };
                match self.inner.redirect_policy.redirect(attempt) {
                    redirect::Action::Stop => {
                        let current_url = previous_urls.pop().expect("pushed current_url");
                        return Ok(Response::from_ureq(
                            raw_resp,
                            current_url,
                            self.inner.gzip,
                            self.inner.deflate,
                        ));
                    }
                    redirect::Action::Error(err) => {
                        return Err(Error::redirect(err.to_string(), Some(next_url)));
                    }
                    redirect::Action::Follow => {
                        let current_url_ref = previous_urls.last().expect("pushed current_url");
                        let same_origin = current_url_ref.scheme() == next_url.scheme()
                            && current_url_ref.host_str() == next_url.host_str()
                            && current_url_ref.port_or_known_default()
                                == next_url.port_or_known_default();
                        if !same_origin {
                            current_headers.remove(header::AUTHORIZATION);
                            current_headers.remove(header::COOKIE);
                            current_headers.remove(header::PROXY_AUTHORIZATION);
                            current_headers.remove("private-token");
                        }
                        match status.as_u16() {
                            301 | 302 => {
                                if current_method == Method::POST {
                                    current_method = Method::GET;
                                    current_body = None;
                                    current_headers.remove(header::CONTENT_LENGTH);
                                    current_headers.remove(header::CONTENT_TYPE);
                                    current_headers.remove(header::TRANSFER_ENCODING);
                                }
                            }
                            303 => {
                                if current_method != Method::GET && current_method != Method::HEAD {
                                    current_method = Method::GET;
                                    current_body = None;
                                    current_headers.remove(header::CONTENT_LENGTH);
                                    current_headers.remove(header::CONTENT_TYPE);
                                    current_headers.remove(header::TRANSFER_ENCODING);
                                }
                            }
                            307 | 308 => {}
                            _ => {}
                        }
                        current_url = next_url;
                        continue;
                    }
                }
            }

            return Ok(Response::from_ureq(
                raw_resp,
                current_url,
                self.inner.gzip,
                self.inner.deflate,
            ));
        }
    }

    fn send_single_hop(
        &self,
        method: &Method,
        uri: http::Uri,
        headers: &HeaderMap,
        body: Option<&[u8]>,
        timeout: Option<Duration>,
    ) -> Result<http::Response<ureq::Body>, ureq::Error> {
        let mut req_builder = http::Request::builder().method(method.clone()).uri(uri);
        for (name, value) in headers {
            req_builder = req_builder.header(name, value);
        }

        let has_nonempty_body = body.is_some_and(|b| !b.is_empty());
        let method_normally_without_body = matches!(
            *method,
            Method::GET | Method::HEAD | Method::DELETE | Method::OPTIONS | Method::TRACE
        );

        // Use ureq's typed RequestBuilder when forcing a body on GET/DELETE/etc.
        if has_nonempty_body && method_normally_without_body {
            let body_bytes = body.unwrap_or_default();
            let req = req_builder.body(()).map_err(ureq::Error::Http)?;
            let uri_str = req.uri().to_string();
            let mut rb = match *method {
                Method::GET => self.inner.agent.get(&uri_str).force_send_body(),
                Method::DELETE => self.inner.agent.delete(&uri_str).force_send_body(),
                Method::OPTIONS => self.inner.agent.options(&uri_str).force_send_body(),
                Method::HEAD => self.inner.agent.head(&uri_str).force_send_body(),
                Method::TRACE => self.inner.agent.trace(&uri_str).force_send_body(),
                _ => unreachable!(),
            };
            for (name, value) in headers {
                rb = rb.header(name, value);
            }
            if let Some(t) = timeout {
                rb = rb.config().timeout_global(Some(t)).build();
            }
            return rb.send(body_bytes);
        }

        if let Some(bytes) = body
            && (!bytes.is_empty() || !method_normally_without_body)
        {
            let mut http_req = req_builder.body(bytes).map_err(ureq::Error::Http)?;
            if let Some(t) = timeout {
                http_req =
                    self.inner.agent.configure_request(http_req).timeout_global(Some(t)).build();
            }
            self.inner.agent.run(http_req)
        } else {
            let mut http_req =
                req_builder.body(ureq::SendBody::none()).map_err(ureq::Error::Http)?;
            if let Some(t) = timeout {
                http_req =
                    self.inner.agent.configure_request(http_req).timeout_global(Some(t)).build();
            }
            self.inner.agent.run(http_req)
        }
    }
}

fn url_to_http_uri_and_auth(url: &Url, headers: &mut HeaderMap) -> Result<http::Uri, Error> {
    let has_user = !url.username().is_empty() || url.password().is_some();
    if has_user && !headers.contains_key(header::AUTHORIZATION) {
        let user = percent_encoding::percent_decode_str(url.username()).decode_utf8_lossy();
        let pass = url
            .password()
            .map(|p| percent_encoding::percent_decode_str(p).decode_utf8_lossy())
            .unwrap_or_default();
        let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
        if let Ok(val) = HeaderValue::from_str(&format!("Basic {encoded}")) {
            headers.insert(header::AUTHORIZATION, val);
        }
    }

    let uri_str = if has_user {
        let mut stripped = url.clone();
        let _ = stripped.set_username("");
        let _ = stripped.set_password(None);
        stripped.as_str().to_string()
    } else {
        url.as_str().to_string()
    };

    // Strip any fragment (#...) since HTTP request targets never carry fragments.
    let without_fragment = uri_str.split('#').next().unwrap_or(&uri_str);
    http::Uri::from_str(without_fragment).map_err(|e| Error::builder(format!("invalid URI: {e}")))
}

/// DER-encoded X.509 certificate for custom TLS trust stores.
#[derive(Debug, Clone)]
pub struct Certificate(Vec<u8>);

impl Certificate {
    /// Wrap a DER-encoded certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        if der.is_empty() {
            return Err(Error::builder("empty DER certificate"));
        }
        Ok(Self(der.to_vec()))
    }

    /// Parse all `CERTIFICATE` PEM blocks from `pem`.
    pub fn from_pem_bundle(pem: &[u8]) -> Result<Vec<Self>, Error> {
        let text = std::str::from_utf8(pem).map_err(|e| {
            Error::builder(format!("PEM certificate bundle is not valid UTF-8: {e}"))
        })?;
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        let mut certs = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find(BEGIN) {
            let after_begin = &rest[start + BEGIN.len()..];
            let Some(end) = after_begin.find(END) else {
                return Err(Error::builder("unterminated PEM CERTIFICATE block"));
            };
            let b64: String =
                after_begin[..end].chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let der = BASE64_STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| Error::builder(format!("invalid base64 in PEM certificate: {e}")))?;
            if der.is_empty() {
                return Err(Error::builder("empty PEM CERTIFICATE block"));
            }
            certs.push(Self(der));
            rest = &after_begin[end + END.len()..];
        }
        Ok(certs)
    }

    pub fn into_der(self) -> Vec<u8> {
        self.0
    }
}

impl From<Certificate> for Vec<u8> {
    fn from(cert: Certificate) -> Self {
        cert.0
    }
}

/// Explicit HTTP/HTTPS proxy configuration.
#[derive(Debug, Clone)]
pub struct Proxy(ureq::Proxy);

impl Proxy {
    /// Route all HTTP and HTTPS requests through the given proxy URL.
    pub fn all(proxy_url: &str) -> Result<Self, Error> {
        let trimmed = proxy_url.trim();
        let scheme = trimmed.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
        if matches!(scheme.as_deref(), Some("socks" | "socks4" | "socks4a" | "socks5" | "socks5h"))
        {
            return Err(Error::builder(
                "SOCKS proxies are not supported; use an HTTP or HTTPS proxy URL",
            ));
        }
        let proxy = ureq::Proxy::new(trimmed).map_err(|e| Error::from_ureq(e, None))?;
        Ok(Self(proxy))
    }
}

/// Builder for [`Client`].
pub struct ClientBuilder {
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    redirect_policy: redirect::Policy,
    default_headers: HeaderMap,
    danger_accept_invalid_certs: bool,
    custom_root_certs_der: Option<Vec<Vec<u8>>>,
    merge_default_roots: bool,
    no_proxy: bool,
    explicit_proxy: Option<Proxy>,
    https_only: bool,
    tcp_nodelay: bool,
    gzip: bool,
    deflate: bool,
    pool_max_idle_per_host: Option<usize>,
    pool_idle_timeout: Option<Duration>,
    dns_resolver: Option<Arc<dyn DnsResolver>>,
    static_resolves: Vec<(String, SocketAddr)>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientBuilder {
    pub fn new() -> Self {
        Self {
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            redirect_policy: redirect::Policy::default(),
            default_headers: HeaderMap::new(),
            danger_accept_invalid_certs: false,
            custom_root_certs_der: None,
            merge_default_roots: false,
            no_proxy: false,
            explicit_proxy: None,
            https_only: false,
            tcp_nodelay: true,
            gzip: true,
            deflate: true,
            pool_max_idle_per_host: None,
            pool_idle_timeout: None,
            dns_resolver: None,
            static_resolves: Vec::new(),
        }
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    pub fn redirect(mut self, policy: redirect::Policy) -> Self {
        self.redirect_policy = policy;
        self
    }

    pub fn default_headers(mut self, headers: HeaderMap) -> Self {
        self.default_headers = headers;
        self
    }

    pub fn user_agent<V>(mut self, value: V) -> Self
    where
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        if let Ok(val) = value.try_into() {
            self.default_headers.insert(header::USER_AGENT, val);
        }
        self
    }

    pub fn danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.danger_accept_invalid_certs = accept;
        self
    }

    pub fn tls_danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.danger_accept_invalid_certs = accept;
        self
    }

    /// Trust only the provided DER-encoded root CA certificates.
    pub fn tls_certs_only<I, C>(mut self, certs_der: I) -> Self
    where
        I: IntoIterator<Item = C>,
        C: Into<Vec<u8>>,
    {
        self.custom_root_certs_der = Some(certs_der.into_iter().map(Into::into).collect());
        self.merge_default_roots = false;
        self
    }

    /// Trust the provided DER-encoded root CA certificates in addition to WebPKI roots.
    pub fn tls_certs_merge<I, C>(mut self, certs_der: I) -> Self
    where
        I: IntoIterator<Item = C>,
        C: Into<Vec<u8>>,
    {
        let certs: Vec<Vec<u8>> = certs_der.into_iter().map(Into::into).collect();
        if !certs.is_empty() {
            self.custom_root_certs_der.get_or_insert_with(Vec::new).extend(certs);
            self.merge_default_roots = true;
        }
        self
    }

    pub fn add_root_certificate(mut self, cert: Certificate) -> Self {
        if self.custom_root_certs_der.is_none() {
            self.merge_default_roots = true;
        }
        self.custom_root_certs_der.get_or_insert_with(Vec::new).push(cert.into_der());
        self
    }

    pub fn http1_title_case_headers(self) -> Self {
        self
    }

    pub fn proxy(mut self, proxy: Proxy) -> Self {
        self.explicit_proxy = Some(proxy);
        self
    }

    pub fn no_proxy(mut self) -> Self {
        self.no_proxy = true;
        self.explicit_proxy = None;
        self
    }

    pub fn https_only(mut self, enabled: bool) -> Self {
        self.https_only = enabled;
        self
    }

    pub fn http1_only(self) -> Self {
        // ureq is natively HTTP/1.1.
        self
    }

    pub fn tcp_nodelay(mut self, nodelay: bool) -> Self {
        self.tcp_nodelay = nodelay;
        self
    }

    pub fn gzip(mut self, enable: bool) -> Self {
        self.gzip = enable;
        self
    }

    pub fn deflate(mut self, enable: bool) -> Self {
        self.deflate = enable;
        self
    }

    pub fn pool_max_idle_per_host(mut self, max: usize) -> Self {
        self.pool_max_idle_per_host = Some(max);
        self
    }

    pub fn pool_idle_timeout<D: Into<Option<Duration>>>(mut self, timeout: D) -> Self {
        self.pool_idle_timeout = timeout.into();
        self
    }

    pub fn dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Override DNS resolution for a specific hostname.
    pub fn resolve(mut self, domain: &str, addr: SocketAddr) -> Self {
        self.static_resolves.push((domain.to_ascii_lowercase(), addr));
        self
    }

    pub fn build(self) -> Result<Client, Error> {
        let merged_rustls_config = if self.merge_default_roots
            && !self.danger_accept_invalid_certs
            && let Some(extra_der) = self.custom_root_certs_der.as_ref()
            && !extra_der.is_empty()
        {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for der in extra_der {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der.as_slice()).into_owned())
                    .map_err(|e| Error::builder(format!("invalid TLS root certificate: {e}")))?;
            }
            let cfg = rustls::ClientConfig::builder_with_provider(tls_crypto_provider())
                .with_safe_default_protocol_versions()
                .map_err(|e| Error::builder(format!("TLS protocol version error: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Some(Arc::new(cfg))
        } else {
            None
        };

        let root_certs = if merged_rustls_config.is_some() {
            RootCerts::WebPki
        } else if let Some(certs_der) = self.custom_root_certs_der {
            let owned: Vec<UreqCertificate<'static>> =
                certs_der.iter().map(|der| UreqCertificate::from_der(der).to_owned()).collect();
            RootCerts::new_with_certs(&owned)
        } else {
            RootCerts::WebPki
        };

        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(root_certs)
            .disable_verification(self.danger_accept_invalid_certs)
            .unversioned_rustls_crypto_provider(tls_crypto_provider())
            .build();

        let mut cfg = Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .https_only(self.https_only)
            .no_delay(self.tcp_nodelay)
            .allow_non_standard_methods(true)
            .user_agent(AutoHeaderValue::None)
            .accept(AutoHeaderValue::None)
            .accept_encoding(AutoHeaderValue::None);

        if self.no_proxy {
            cfg = cfg.proxy(None);
        } else if let Some(proxy) = self.explicit_proxy {
            cfg = cfg.proxy(Some(proxy.0));
        }
        if let Some(connect) = self.connect_timeout {
            cfg = cfg.timeout_connect(Some(connect));
        }
        if let Some(read) = self.read_timeout {
            cfg = cfg.timeout_per_read(Some(read));
        }
        if let Some(max_idle) = self.pool_max_idle_per_host {
            cfg = cfg.max_idle_connections_per_host(max_idle);
            if max_idle == 0 {
                cfg = cfg.max_idle_connections(0);
            }
        }
        if let Some(idle_timeout) = self.pool_idle_timeout {
            cfg = cfg.max_idle_age(idle_timeout);
        }

        let built_cfg = cfg.build();
        let make_agent = |resolver: Box<dyn UreqResolver>| -> Agent {
            if let Some(rustls_cfg) = merged_rustls_config {
                let connector = CancellableConnector(
                    ().chain(ConnectProxyConnector::default())
                        .chain(TcpConnector::default())
                        .chain(CustomRustlsConnector { config: rustls_cfg })
                        .chain(CoalescingConnector),
                );
                Agent::with_parts(built_cfg, connector, BoxedUreqResolver(resolver))
            } else {
                let connector =
                    CancellableConnector(DefaultConnector::default().chain(CoalescingConnector));
                Agent::with_parts(built_cfg, connector, BoxedUreqResolver(resolver))
            }
        };

        let agent = if !self.static_resolves.is_empty() {
            #[derive(Debug)]
            struct StaticOverrideResolver {
                overrides: Vec<(String, SocketAddr)>,
                fallback: Option<Arc<dyn DnsResolver>>,
                default: DefaultResolver,
            }
            impl UreqResolver for StaticOverrideResolver {
                fn resolve(
                    &self,
                    uri: &http::Uri,
                    config: &ureq::config::Config,
                    timeout: NextTimeout,
                ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
                    if config.proxy().is_some_and(|proxy| proxy.uri() == uri) {
                        return self.default.resolve(uri, config, timeout);
                    }
                    if let Some(host) = uri.host() {
                        let lower = host.to_ascii_lowercase();
                        let port = uri.port_u16().unwrap_or_else(|| {
                            if uri.scheme_str() == Some("https") { 443 } else { 80 }
                        });
                        let mut out = self.empty();
                        for (domain, addr) in &self.overrides {
                            if *domain == lower {
                                let resolved_port =
                                    if addr.port() == 0 { port } else { addr.port() };
                                if out.try_push(SocketAddr::new(addr.ip(), resolved_port)).is_err()
                                {
                                    break;
                                }
                            }
                        }
                        if !out.is_empty() {
                            return Ok(out);
                        }
                        if let Some(fb) = &self.fallback {
                            return match fb.resolve(host, port) {
                                Ok(addrs) => {
                                    for a in addrs.into_iter().take(16) {
                                        out.push(a);
                                    }
                                    if out.is_empty() {
                                        Err(ureq::Error::HostNotFound)
                                    } else {
                                        Ok(out)
                                    }
                                }
                                Err(err) => Err(ureq::Error::Io(io::Error::other(err))),
                            };
                        }
                    }
                    self.default.resolve(uri, config, timeout)
                }
            }
            make_agent(Box::new(StaticOverrideResolver {
                overrides: self.static_resolves,
                fallback: self.dns_resolver,
                default: DefaultResolver::default(),
            }))
        } else if let Some(resolver) = self.dns_resolver {
            make_agent(Box::new(UreqDnsAdapter {
                inner: resolver,
                default: DefaultResolver::default(),
            }))
        } else {
            make_agent(Box::<DefaultResolver>::default())
        };

        Ok(Client {
            inner: Arc::new(ClientInner {
                agent,
                redirect_policy: self.redirect_policy,
                default_headers: self.default_headers,
                https_only: self.https_only,
                default_timeout: self.timeout,
                gzip: self.gzip,
                deflate: self.deflate,
            }),
        })
    }
}

#[derive(Debug)]
struct BoxedUreqResolver(Box<dyn UreqResolver>);

impl UreqResolver for BoxedUreqResolver {
    fn resolve(
        &self,
        uri: &http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        if super::limits::is_current_cancelled() {
            return Err(cancelled_ureq_error());
        }
        let res = self.0.resolve(uri, config, timeout)?;
        if super::limits::is_current_cancelled() {
            return Err(cancelled_ureq_error());
        }
        Ok(res)
    }
}

#[derive(Debug)]
struct CustomRustlsConnector {
    config: Arc<rustls::ClientConfig>,
}

struct CustomRustlsTransport {
    buffers: LazyBuffers,
    stream: rustls::StreamOwned<rustls::ClientConnection, TransportAdapter>,
}

impl fmt::Debug for CustomRustlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomRustlsTransport").finish()
    }
}

impl Transport for CustomRustlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        self.stream.flush()?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

impl<In: Transport> Connector<In> for CustomRustlsConnector {
    type Out = Either<In, CustomRustlsTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Err(ureq::Error::Other(
                "CustomRustlsConnector requires a chained transport".into(),
            ));
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details
            .uri
            .host()
            .ok_or(ureq::Error::Tls("Missing host for TLS"))?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let server_name: rustls::pki_types::ServerName<'static> =
            rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|_| ureq::Error::Tls("Invalid TLS server name"))?;
        let mut conn = rustls::ClientConnection::new(Arc::clone(&self.config), server_name)
            .map_err(ureq::Error::from)?;
        let mut sock = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        sock.set_timeout(details.timeout);
        conn.complete_io(&mut sock)?;
        let stream = rustls::StreamOwned { conn, sock };
        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Either::B(CustomRustlsTransport { buffers, stream })))
    }
}

/// Coalescing threshold for small HTTP request headers + body writes.
///
/// `ureq` writes HTTP request headers and request body in separate `transmit_output`
/// calls on a `TCP_NODELAY` socket. When a server responds and closes the socket
/// without draining the request body (for example early 401/403 rejections or
/// handlers that ignore the body), the second write can land on a closing socket and
/// trigger a TCP RST / `WSAECONNABORTED` on Windows before the client reads the
/// buffered response. Buffering small writes until `await_input` / `maybe_await_input`
/// (or this threshold) transmits headers + body in a single underlying write.
const COALESCE_WRITE_THRESHOLD: usize = 16 * 1024;

#[derive(Debug, Default)]
struct CoalescingConnector;

struct CoalescingTransport<In> {
    inner: In,
    pending: Vec<u8>,
}

impl<In: fmt::Debug> fmt::Debug for CoalescingTransport<In> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoalescingTransport")
            .field("inner", &self.inner)
            .field("pending_len", &self.pending.len())
            .finish()
    }
}

impl<In: Transport> CoalescingTransport<In> {
    fn flush_pending(&mut self, timeout: NextTimeout) -> Result<(), ureq::Error> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let mut offset = 0;
        let res = (|| {
            while offset < self.pending.len() {
                let out = self.inner.buffers().output();
                let n = (self.pending.len() - offset).min(out.len());
                out[..n].copy_from_slice(&self.pending[offset..offset + n]);
                self.inner.transmit_output(n, timeout)?;
                offset += n;
            }
            Ok(())
        })();
        self.pending.clear();
        if self.pending.capacity() > COALESCE_WRITE_THRESHOLD * 2 {
            self.pending.shrink_to(COALESCE_WRITE_THRESHOLD);
        }
        res
    }
}

impl<In: Transport> Transport for CoalescingTransport<In> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        if amount == 0 {
            return Ok(());
        }
        if timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        if self.pending.is_empty() && amount >= COALESCE_WRITE_THRESHOLD {
            return self.inner.transmit_output(amount, timeout);
        }
        let out_cap = self.inner.buffers().output().len();
        let effective_limit = COALESCE_WRITE_THRESHOLD.min(out_cap);
        if self.pending.len().saturating_add(amount) <= effective_limit {
            self.pending.extend_from_slice(&self.inner.buffers().output()[..amount]);
            return Ok(());
        }
        self.pending.extend_from_slice(&self.inner.buffers().output()[..amount]);
        self.flush_pending(timeout)
    }

    fn maybe_await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.flush_pending(timeout)?;
        self.inner.maybe_await_input(timeout)
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.flush_pending(timeout)?;
        self.inner.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.pending.is_empty() && self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

impl<In: Transport> Connector<In> for CoalescingConnector {
    type Out = CoalescingTransport<In>;

    fn connect(
        &self,
        _details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(|inner| CoalescingTransport { inner, pending: Vec::new() }))
    }
}

fn cancelled_ureq_error() -> ureq::Error {
    ureq::Error::Io(io::Error::new(io::ErrorKind::Interrupted, "validation cancelled"))
}

fn shutdown_handles(handles: &Arc<Mutex<Vec<Weak<dyn ShutdownHandle>>>>) {
    let to_shutdown: Vec<_> = {
        let mut guard = handles.lock();
        std::mem::take(&mut *guard).into_iter().filter_map(|w| w.upgrade()).collect()
    };
    for handle in to_shutdown {
        handle.shutdown();
    }
}

fn register_cancel_shutdown<'a>(
    signal: Option<&'a Arc<super::limits::CancelSignal>>,
    handles: &Arc<Mutex<Vec<Weak<dyn ShutdownHandle>>>>,
    cancelled: &Arc<AtomicBool>,
) -> Result<Option<super::limits::CancelWaiterGuard<'a>>, ureq::Error> {
    let Some(signal) = signal else {
        return Ok(None);
    };
    let h = Arc::clone(handles);
    let c = Arc::clone(cancelled);
    match signal.register_wakeup(move || {
        c.store(true, Ordering::Release);
        shutdown_handles(&h);
    }) {
        Some(guard) => Ok(Some(guard)),
        None => {
            cancelled.store(true, Ordering::Release);
            shutdown_handles(handles);
            Err(cancelled_ureq_error())
        }
    }
}

fn with_cancel_guard<T>(
    handles: &Arc<Mutex<Vec<Weak<dyn ShutdownHandle>>>>,
    cancelled: &Arc<AtomicBool>,
    op: impl FnOnce() -> Result<T, ureq::Error>,
) -> Result<T, ureq::Error> {
    let signal = super::limits::current_cancel_signal();
    if cancelled.load(Ordering::Acquire) || signal.as_ref().is_some_and(|s| s.is_cancelled()) {
        cancelled.store(true, Ordering::Release);
        shutdown_handles(handles);
        return Err(cancelled_ureq_error());
    }
    let _guard = register_cancel_shutdown(signal.as_ref(), handles, cancelled)?;
    let res = op();
    if cancelled.load(Ordering::Acquire) || signal.as_ref().is_some_and(|s| s.is_cancelled()) {
        cancelled.store(true, Ordering::Release);
        shutdown_handles(handles);
        return Err(cancelled_ureq_error());
    }
    res
}

/// Wraps a `ureq` connector chain to capture each underlying socket's
/// `ShutdownHandle` and interrupt blocked handshakes or I/O immediately when
/// the active thread-local [`super::limits::CancelSignal`] fires.
#[derive(Debug)]
struct CancellableConnector<C>(C);

struct CancellableTransport<In> {
    inner: In,
    handles: Arc<Mutex<Vec<Weak<dyn ShutdownHandle>>>>,
    cancelled: Arc<AtomicBool>,
}

impl<In: fmt::Debug> fmt::Debug for CancellableTransport<In> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellableTransport")
            .field("inner", &self.inner)
            .field("cancelled", &self.cancelled.load(Ordering::Relaxed))
            .finish()
    }
}

impl<In: Transport> Transport for CancellableTransport<In> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        with_cancel_guard(&self.handles, &self.cancelled, || {
            self.inner.transmit_output(amount, timeout)
        })
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        with_cancel_guard(&self.handles, &self.cancelled, || self.inner.await_input(timeout))
    }

    fn maybe_await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        with_cancel_guard(&self.handles, &self.cancelled, || self.inner.maybe_await_input(timeout))
    }

    fn is_open(&mut self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

type ShutdownRegistrar =
    Arc<dyn Fn(Weak<dyn ShutdownHandle>) -> Result<(), ureq::Error> + Send + Sync>;

impl<In: Transport, C: Connector<In>> Connector<In> for CancellableConnector<C> {
    type Out = CancellableTransport<C::Out>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let signal = super::limits::current_cancel_signal();
        if signal.as_ref().is_some_and(|s| s.is_cancelled()) {
            return Err(cancelled_ureq_error());
        }
        let handles: Arc<Mutex<Vec<Weak<dyn ShutdownHandle>>>> = Arc::new(Mutex::new(Vec::new()));
        let cancelled = Arc::new(AtomicBool::new(false));
        let orig_register = Arc::clone(&details.register_shutdown);
        let reg_handles = Arc::clone(&handles);
        let reg_cancelled = Arc::clone(&cancelled);
        let register_shutdown: ShutdownRegistrar = Arc::new(move |handle| {
            (orig_register)(handle.clone())?;
            if reg_cancelled.load(Ordering::Acquire) {
                if let Some(h) = handle.upgrade() {
                    h.shutdown();
                }
                return Err(cancelled_ureq_error());
            }
            reg_handles.lock().push(handle);
            if reg_cancelled.load(Ordering::Acquire) {
                shutdown_handles(&reg_handles);
                return Err(cancelled_ureq_error());
            }
            Ok(())
        });

        let _guard = register_cancel_shutdown(signal.as_ref(), &handles, &cancelled)?;
        let wrapped = ConnectionDetails {
            uri: details.uri,
            addrs: details.addrs.clone(),
            config: details.config,
            request_level: details.request_level,
            resolver: details.resolver,
            now: details.now,
            timeout: details.timeout,
            current_time: Arc::clone(&details.current_time),
            run_connector: Arc::clone(&details.run_connector),
            register_shutdown,
        };
        let connected = self.0.connect(&wrapped, chained);
        if cancelled.load(Ordering::Acquire) || signal.as_ref().is_some_and(|s| s.is_cancelled()) {
            cancelled.store(true, Ordering::Release);
            shutdown_handles(&handles);
            return Err(cancelled_ureq_error());
        }
        Ok(connected?.map(|inner| CancellableTransport { inner, handles, cancelled }))
    }
}

// ---------------------------------------------------------------------------
// IntoUrl
// ---------------------------------------------------------------------------

pub trait IntoUrl {
    fn into_url(self) -> Result<Url, Error>;
}

impl IntoUrl for Url {
    fn into_url(self) -> Result<Url, Error> {
        Ok(self)
    }
}

impl IntoUrl for &Url {
    fn into_url(self) -> Result<Url, Error> {
        Ok(self.clone())
    }
}

impl IntoUrl for &str {
    fn into_url(self) -> Result<Url, Error> {
        Url::parse(self).map_err(|e| Error::builder(format!("invalid URL: {e}")))
    }
}

impl IntoUrl for String {
    fn into_url(self) -> Result<Url, Error> {
        self.as_str().into_url()
    }
}

impl IntoUrl for &String {
    fn into_url(self) -> Result<Url, Error> {
        self.as_str().into_url()
    }
}

// ---------------------------------------------------------------------------
// Request & RequestBuilder
// ---------------------------------------------------------------------------

/// A built HTTP request ready to execute with [`Client::execute`].
#[derive(Clone)]
pub struct Request {
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
    timeout: Option<Duration>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Request {
    pub fn new(method: Method, url: Url) -> Self {
        Self { method, url, headers: HeaderMap::new(), body: None, timeout: None }
    }

    pub fn method(&self) -> &Method {
        &self.method
    }

    pub fn method_mut(&mut self) -> &mut Method {
        &mut self.method
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn url_mut(&mut self) -> &mut Url {
        &mut self.url
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    pub fn body(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }

    pub fn body_mut(&mut self) -> &mut Option<Vec<u8>> {
        &mut self.body
    }

    pub fn timeout(&self) -> Option<&Duration> {
        self.timeout.as_ref()
    }

    pub fn timeout_mut(&mut self) -> &mut Option<Duration> {
        &mut self.timeout
    }

    pub fn try_clone(&self) -> Option<Self> {
        Some(self.clone())
    }
}

/// Fluent builder for an outbound HTTP request.
#[derive(Debug)]
pub struct RequestBuilder {
    client: Client,
    request: Result<Request, Error>,
}

impl RequestBuilder {
    fn new(client: Client, method: Method, url: Result<Url, Error>) -> Self {
        let request = url.map(|u| Request::new(method, u));
        Self { client, request }
    }

    pub fn header<K, V>(self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.header_resolved(
            HeaderName::try_from(key).map_err(Into::into),
            HeaderValue::try_from(value).map_err(Into::into),
        )
    }

    #[inline(never)]
    fn header_resolved(
        mut self,
        name: Result<HeaderName, http::Error>,
        value: Result<HeaderValue, http::Error>,
    ) -> Self {
        let mut error = None;
        if let Ok(req) = &mut self.request {
            match name {
                Ok(name) => match value {
                    Ok(val) => {
                        req.headers.append(name, val);
                    }
                    Err(e) => error = Some(Error::builder(e.to_string())),
                },
                Err(e) => error = Some(Error::builder(e.to_string())),
            }
        }
        if let Some(err) = error {
            self.request = Err(err);
        }
        self
    }

    pub fn headers(mut self, headers: HeaderMap) -> Self {
        if let Ok(req) = &mut self.request {
            let mut last_name: Option<HeaderName> = None;
            for (k, v) in headers {
                if let Some(name) = k {
                    req.headers.remove(&name);
                    req.headers.append(name.clone(), v);
                    last_name = Some(name);
                } else if let Some(name) = &last_name {
                    req.headers.append(name.clone(), v);
                }
            }
        }
        self
    }

    pub fn basic_auth<U, P>(self, username: U, password: Option<P>) -> Self
    where
        U: fmt::Display,
        P: fmt::Display,
    {
        let raw = match password {
            Some(p) => format!("{username}:{p}"),
            None => format!("{username}:"),
        };
        self.basic_auth_encoded(raw)
    }

    #[inline(never)]
    fn basic_auth_encoded(self, raw: String) -> Self {
        let encoded = BASE64_STANDARD.encode(raw);
        self.header(header::AUTHORIZATION, format!("Basic {encoded}"))
    }

    pub fn bearer_auth<T: fmt::Display>(self, token: T) -> Self {
        self.bearer_auth_str(token.to_string())
    }

    #[inline(never)]
    fn bearer_auth_str(self, token: String) -> Self {
        self.header(header::AUTHORIZATION, format!("Bearer {token}"))
    }

    pub fn body<T: Into<Vec<u8>>>(self, body: T) -> Self {
        self.body_bytes(body.into())
    }

    #[inline(never)]
    fn body_bytes(mut self, body: Vec<u8>) -> Self {
        if let Ok(req) = &mut self.request {
            req.body = Some(body);
        }
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        if let Ok(req) = &mut self.request {
            req.timeout = Some(timeout);
        }
        self
    }

    pub fn query<T: Serialize + ?Sized>(self, query: &T) -> Self {
        let encoded = if self.request.is_ok() {
            serde_urlencoded_lite::to_string(query)
        } else {
            return self;
        };
        self.apply_encoded_query(encoded)
    }

    #[inline(never)]
    fn apply_encoded_query(mut self, encoded: Result<String, String>) -> Self {
        let mut error = None;
        if let Ok(req) = &mut self.request {
            match encoded {
                Ok(encoded) => {
                    if !encoded.is_empty() {
                        let new_query = match req.url.query() {
                            Some(existing) if !existing.is_empty() => {
                                format!("{existing}&{encoded}")
                            }
                            _ => encoded,
                        };
                        req.url.set_query(Some(&new_query));
                    }
                }
                Err(msg) => error = Some(Error::builder(msg)),
            }
        }
        if let Some(err) = error {
            self.request = Err(err);
        }
        self
    }

    pub fn form<T: Serialize + ?Sized>(self, form: &T) -> Self {
        let encoded = if self.request.is_ok() {
            serde_urlencoded_lite::to_string(form)
        } else {
            return self;
        };
        self.apply_encoded_form(encoded)
    }

    #[inline(never)]
    fn apply_encoded_form(mut self, encoded: Result<String, String>) -> Self {
        let mut error = None;
        if let Ok(req) = &mut self.request {
            match encoded {
                Ok(encoded) => {
                    req.headers
                        .entry(header::CONTENT_TYPE)
                        .or_insert(HeaderValue::from_static("application/x-www-form-urlencoded"));
                    req.body = Some(encoded.into_bytes());
                }
                Err(msg) => error = Some(Error::builder(msg)),
            }
        }
        if let Some(err) = error {
            self.request = Err(err);
        }
        self
    }

    pub fn json<T: Serialize + ?Sized>(self, json: &T) -> Self {
        let encoded = if self.request.is_ok() {
            serde_json::to_vec(json)
        } else {
            return self;
        };
        self.apply_encoded_json(encoded)
    }

    #[inline(never)]
    fn apply_encoded_json(mut self, encoded: Result<Vec<u8>, serde_json::Error>) -> Self {
        let mut error = None;
        if let Ok(req) = &mut self.request {
            match encoded {
                Ok(bytes) => {
                    req.headers
                        .entry(header::CONTENT_TYPE)
                        .or_insert(HeaderValue::from_static("application/json"));
                    req.body = Some(bytes);
                }
                Err(e) => error = Some(Error::builder(format!("JSON serialization error: {e}"))),
            }
        }
        if let Some(err) = error {
            self.request = Err(err);
        }
        self
    }

    pub fn try_clone(&self) -> Option<Self> {
        self.request
            .as_ref()
            .ok()
            .map(|req| Self { client: self.client.clone(), request: Ok(req.clone()) })
    }

    pub fn build(self) -> Result<Request, Error> {
        self.request
    }

    pub fn build_split(self) -> (Client, Result<Request, Error>) {
        (self.client, self.request)
    }

    pub fn send(self) -> Result<Response, Error> {
        let req = self.request?;
        self.client.execute(req)
    }

    pub fn send_async(self) -> impl Future<Output = Result<Response, Error>> + Send {
        spawn_blocking_future(move || self.send())
    }
}

// ---------------------------------------------------------------------------
// Response (streaming body with transparent gzip/deflate decoding)
// ---------------------------------------------------------------------------

enum ResponseReader {
    Plain(Box<dyn Read + Send + 'static>),
    PendingGzip(Option<Box<dyn Read + Send + 'static>>),
    Gzip(Box<MultiGzDecoder<Box<dyn Read + Send + 'static>>>),
    PendingDeflate(Option<Box<dyn Read + Send + 'static>>),
    Deflate(Box<ZlibDecoder<Box<dyn Read + Send + 'static>>>),
}

fn read_first_byte(reader: &mut dyn Read) -> io::Result<Option<u8>> {
    let mut first = [0u8; 1];
    loop {
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(first[0])),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

impl Read for ResponseReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Plain(r) => r.read(buf),
            Self::Gzip(r) => r.read(buf),
            Self::Deflate(r) => r.read(buf),
            Self::PendingGzip(slot) => {
                let Some(mut inner) = slot.take() else {
                    return Ok(0);
                };
                match read_first_byte(inner.as_mut()) {
                    Ok(None) => Ok(0),
                    Ok(Some(first)) => {
                        let chained: Box<dyn Read + Send + 'static> =
                            Box::new(io::Cursor::new([first]).chain(inner));
                        *self = Self::Gzip(Box::new(MultiGzDecoder::new(chained)));
                        self.read(buf)
                    }
                    Err(err) => {
                        *slot = Some(inner);
                        Err(err)
                    }
                }
            }
            Self::PendingDeflate(slot) => {
                let Some(mut inner) = slot.take() else {
                    return Ok(0);
                };
                match read_first_byte(inner.as_mut()) {
                    Ok(None) => Ok(0),
                    Ok(Some(first)) => {
                        let chained: Box<dyn Read + Send + 'static> =
                            Box::new(io::Cursor::new([first]).chain(inner));
                        *self = Self::Deflate(Box::new(ZlibDecoder::new(chained)));
                        self.read(buf)
                    }
                    Err(err) => {
                        *slot = Some(inner);
                        Err(err)
                    }
                }
            }
        }
    }
}

/// Streaming HTTP response.
pub struct Response {
    status: StatusCode,
    headers: HeaderMap,
    url: Url,
    is_compressed: bool,
    reader: ResponseReader,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response").field("status", &self.status).finish_non_exhaustive()
    }
}

impl<T: Into<Vec<u8>>> From<http::Response<T>> for Response {
    fn from(raw: http::Response<T>) -> Self {
        let (parts, body) = raw.into_parts();
        let bytes: Vec<u8> = body.into();
        Self {
            status: parts.status,
            headers: parts.headers,
            url: Url::parse("http://no.url.provided.local/").expect("valid synthetic url"),
            is_compressed: false,
            reader: ResponseReader::Plain(Box::new(io::Cursor::new(bytes))),
        }
    }
}

impl Response {
    pub fn from_parts(status: StatusCode, headers: HeaderMap, url: Url, body: Vec<u8>) -> Self {
        Self {
            status,
            headers,
            url,
            is_compressed: false,
            reader: ResponseReader::Plain(Box::new(io::Cursor::new(body))),
        }
    }

    pub fn from_reader(
        status: StatusCode,
        headers: HeaderMap,
        url: Url,
        reader: impl Read + Send + 'static,
    ) -> Self {
        Self {
            status,
            headers,
            url,
            is_compressed: false,
            reader: ResponseReader::Plain(Box::new(reader)),
        }
    }

    fn from_ureq(raw: http::Response<ureq::Body>, url: Url, gzip: bool, deflate: bool) -> Self {
        let (parts, body) = raw.into_parts();
        let encoding = parts
            .headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase());

        let base_reader: Box<dyn Read + Send + 'static> = Box::new(body.into_reader());
        let (reader, is_compressed) = match encoding.as_deref() {
            Some("gzip") | Some("x-gzip") if gzip => {
                (ResponseReader::PendingGzip(Some(base_reader)), true)
            }
            Some("deflate") if deflate => (ResponseReader::PendingDeflate(Some(base_reader)), true),
            _ => (ResponseReader::Plain(base_reader), false),
        };

        Self { status: parts.status, headers: parts.headers, url, is_compressed, reader }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn content_length(&self) -> Option<u64> {
        if self.is_compressed {
            return None;
        }
        self.headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    }

    pub fn error_for_status(self) -> Result<Self, Error> {
        let status = self.status;
        if status.is_client_error() || status.is_server_error() {
            Err(Error::status_err(status, self.url))
        } else {
            Ok(self)
        }
    }

    pub fn error_for_status_ref(&self) -> Result<&Self, Error> {
        let status = self.status;
        if status.is_client_error() || status.is_server_error() {
            Err(Error::status_err(status, self.url.clone()))
        } else {
            Ok(self)
        }
    }

    /// Read the next chunk (up to 16 KiB) from the streaming body.
    pub fn chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match self.reader.read(&mut buf) {
                Ok(0) => return Ok(None),
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(Some(buf));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::body(e, Some(self.url.clone()))),
            }
        }
    }

    /// Asynchronously read the next chunk (up to 16 KiB) on a blocking worker thread so callers
    /// can wrap streaming reads in async timeouts without blocking the executor.
    pub async fn chunk_async(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut reader =
            std::mem::replace(&mut self.reader, ResponseReader::Plain(Box::new(io::empty())));
        let url = self.url.clone();
        let (reader, result) = spawn_blocking_future(move || {
            let mut buf = vec![0u8; 16 * 1024];
            let res = loop {
                match reader.read(&mut buf) {
                    Ok(0) => break Ok(None),
                    Ok(n) => {
                        buf.truncate(n);
                        break Ok(Some(buf));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => break Err(Error::body(e, Some(url.clone()))),
                }
            };
            (reader, res)
        })
        .await;
        self.reader = reader;
        result
    }

    /// Consume the response and return a streaming `Read` implementation.
    pub fn into_reader(self) -> Box<dyn Read + Send + 'static> {
        Box::new(self.reader)
    }

    /// Read up to `max_bytes` from the response body, stopping early once the cap is reached.
    pub fn read_limited(mut self, max_bytes: usize) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let mut limited = (&mut self.reader).take(max_bytes as u64);
        limited.read_to_end(&mut out).map_err(|e| Error::body(e, Some(self.url.clone())))?;
        Ok(out)
    }

    pub fn read_limited_async(
        self,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        spawn_blocking_future(move || self.read_limited(max_bytes))
    }

    /// Read the response body, returning a size-limit error if it exceeds `max_bytes`.
    pub fn read_limited_strict(mut self, max_bytes: usize) -> Result<Vec<u8>, Error> {
        if !self.is_compressed
            && let Some(len) = self.content_length()
            && len > max_bytes as u64
        {
            return Err(Error::body(
                io::Error::other(format!("response exceeded {max_bytes} byte size limit")),
                Some(self.url.clone()),
            ));
        }
        let mut out = Vec::new();
        let mut limited = (&mut self.reader).take((max_bytes as u64).saturating_add(1));
        limited.read_to_end(&mut out).map_err(|e| Error::body(e, Some(self.url.clone())))?;
        if out.len() > max_bytes {
            return Err(Error::body(
                io::Error::other(format!("response exceeded {max_bytes} byte size limit")),
                Some(self.url.clone()),
            ));
        }
        Ok(out)
    }

    pub fn read_limited_strict_async(
        self,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        spawn_blocking_future(move || self.read_limited_strict(max_bytes))
    }

    pub fn bytes(mut self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.reader.read_to_end(&mut out).map_err(|e| Error::body(e, Some(self.url.clone())))?;
        Ok(out)
    }

    pub fn bytes_async(self) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        spawn_blocking_future(move || self.bytes())
    }

    pub fn text(self) -> Result<String, Error> {
        let bytes = self.bytes()?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn text_async(self) -> impl Future<Output = Result<String, Error>> + Send {
        spawn_blocking_future(move || self.text())
    }

    pub fn json<T: DeserializeOwned>(self) -> Result<T, Error> {
        let url = self.url.clone();
        let bytes = self.bytes()?;
        serde_json::from_slice(&bytes).map_err(|e| Self::json_decode_err(e, url))
    }

    #[inline(never)]
    fn json_decode_err(e: serde_json::Error, url: Url) -> Error {
        // Serde's data errors can quote values from the provider response.
        Error::decode(
            format!("JSON decode error at line {} column {}", e.line(), e.column()),
            Some(url),
        )
    }

    pub fn json_async<T: DeserializeOwned + Send + 'static>(
        self,
    ) -> impl Future<Output = Result<T, Error>> + Send {
        spawn_blocking_future(move || self.json())
    }
}

// ---------------------------------------------------------------------------
// Compact `serde_urlencoded_lite` serializer (zero external crates)
// ---------------------------------------------------------------------------

mod serde_urlencoded_lite {
    use super::form_urlencoded;
    use serde::{
        Serialize,
        ser::{
            self, Impossible, SerializeMap, SerializeSeq, SerializeStruct, SerializeTuple,
            SerializeTupleStruct,
        },
    };
    use std::fmt;

    #[derive(Debug)]
    pub(super) struct SerError(String);

    impl fmt::Display for SerError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for SerError {}

    impl ser::Error for SerError {
        fn custom<T: fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    pub(super) fn to_string<T: Serialize + ?Sized>(value: &T) -> Result<String, String> {
        let mut out = form_urlencoded::Serializer::new(String::new());
        value.serialize(TopSerializer { out: &mut out }).map_err(|e| e.0)?;
        Ok(out.finish())
    }

    struct TopSerializer<'a> {
        out: &'a mut form_urlencoded::Serializer,
    }

    impl<'a> ser::Serializer for TopSerializer<'a> {
        type Ok = ();
        type Error = SerError;
        type SerializeSeq = PairSeqSerializer<'a>;
        type SerializeTuple = PairSeqSerializer<'a>;
        type SerializeTupleStruct = Impossible<(), SerError>;
        type SerializeTupleVariant = Impossible<(), SerError>;
        type SerializeMap = MapSerializer<'a>;
        type SerializeStruct = StructSerializer<'a>;
        type SerializeStructVariant = Impossible<(), SerError>;

        fn serialize_bool(self, _: bool) -> Result<(), SerError> {
            Err(SerError("top-level value must be a map, struct, or sequence of pairs".into()))
        }
        fn serialize_i8(self, _: i8) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_i16(self, _: i16) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_i32(self, _: i32) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_i64(self, _: i64) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_u8(self, _: u8) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_u16(self, _: u16) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_u32(self, _: u32) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_u64(self, _: u64) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_f32(self, _: f32) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_f64(self, _: f64) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_char(self, _: char) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_str(self, _: &str) -> Result<(), SerError> {
            Err(SerError("unsupported top-level scalar".into()))
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<(), SerError> {
            Err(SerError("unsupported top-level bytes".into()))
        }
        fn serialize_none(self) -> Result<(), SerError> {
            Ok(())
        }
        fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), SerError> {
            value.serialize(self)
        }
        fn serialize_unit(self) -> Result<(), SerError> {
            Ok(())
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<(), SerError> {
            Ok(())
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
        ) -> Result<(), SerError> {
            Err(SerError("unsupported top-level unit variant".into()))
        }
        fn serialize_newtype_struct<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            value: &T,
        ) -> Result<(), SerError> {
            value.serialize(self)
        }
        fn serialize_newtype_variant<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            value: &T,
        ) -> Result<(), SerError> {
            value.serialize(self)
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, SerError> {
            Ok(PairSeqSerializer { out: self.out })
        }
        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, SerError> {
            Ok(PairSeqSerializer { out: self.out })
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleStruct, SerError> {
            Err(SerError("unsupported tuple struct".into()))
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleVariant, SerError> {
            Err(SerError("unsupported tuple variant".into()))
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, SerError> {
            Ok(MapSerializer { out: self.out, key: None })
        }
        fn serialize_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStruct, SerError> {
            Ok(StructSerializer { out: self.out })
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStructVariant, SerError> {
            Err(SerError("unsupported struct variant".into()))
        }
    }

    struct PairSeqSerializer<'a> {
        out: &'a mut form_urlencoded::Serializer,
    }

    impl SerializeSeq for PairSeqSerializer<'_> {
        type Ok = ();
        type Error = SerError;

        fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
            value.serialize(PairSerializer { out: self.out })
        }

        fn end(self) -> Result<(), SerError> {
            Ok(())
        }
    }

    impl SerializeTuple for PairSeqSerializer<'_> {
        type Ok = ();
        type Error = SerError;

        fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
            value.serialize(PairSerializer { out: self.out })
        }

        fn end(self) -> Result<(), SerError> {
            Ok(())
        }
    }

    struct PairSerializer<'a> {
        out: &'a mut form_urlencoded::Serializer,
    }

    impl<'a> ser::Serializer for PairSerializer<'a> {
        type Ok = ();
        type Error = SerError;
        type SerializeSeq = Impossible<(), SerError>;
        type SerializeTuple = TuplePair<'a>;
        type SerializeTupleStruct = TuplePair<'a>;
        type SerializeTupleVariant = Impossible<(), SerError>;
        type SerializeMap = MapSerializer<'a>;
        type SerializeStruct = StructSerializer<'a>;
        type SerializeStructVariant = Impossible<(), SerError>;

        fn serialize_bool(self, _: bool) -> Result<(), SerError> {
            Err(SerError("sequence element must be a (key, value) pair".into()))
        }
        fn serialize_i8(self, _: i8) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_i16(self, _: i16) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_i32(self, _: i32) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_i64(self, _: i64) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_u8(self, _: u8) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_u16(self, _: u16) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_u32(self, _: u32) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_u64(self, _: u64) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_f32(self, _: f32) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_f64(self, _: f64) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_char(self, _: char) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_str(self, _: &str) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_none(self) -> Result<(), SerError> {
            Ok(())
        }
        fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), SerError> {
            value.serialize(self)
        }
        fn serialize_unit(self) -> Result<(), SerError> {
            Ok(())
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<(), SerError> {
            Ok(())
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
        ) -> Result<(), SerError> {
            Err(SerError("sequence element must be a pair".into()))
        }
        fn serialize_newtype_struct<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            value: &T,
        ) -> Result<(), SerError> {
            value.serialize(self)
        }
        fn serialize_newtype_variant<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            value: &T,
        ) -> Result<(), SerError> {
            value.serialize(self)
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, SerError> {
            Err(SerError("nested sequences are unsupported in urlencoded form/query".into()))
        }
        fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, SerError> {
            if len != 2 {
                return Err(SerError("tuple must have length 2".into()));
            }
            Ok(TuplePair { out: self.out, key: None })
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            len: usize,
        ) -> Result<Self::SerializeTupleStruct, SerError> {
            if len != 2 {
                return Err(SerError("tuple struct must have length 2".into()));
            }
            Ok(TuplePair { out: self.out, key: None })
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleVariant, SerError> {
            Err(SerError("unsupported tuple variant".into()))
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, SerError> {
            Ok(MapSerializer { out: self.out, key: None })
        }
        fn serialize_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStruct, SerError> {
            Ok(StructSerializer { out: self.out })
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStructVariant, SerError> {
            Err(SerError("unsupported struct variant".into()))
        }
    }

    struct TuplePair<'a> {
        out: &'a mut form_urlencoded::Serializer,
        key: Option<Option<String>>,
    }

    impl SerializeTuple for TuplePair<'_> {
        type Ok = ();
        type Error = SerError;

        fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
            if self.key.is_none() {
                self.key = Some(value.serialize(ScalarSerializer)?);
            } else if let Some(Some(k)) = self.key.take()
                && let Some(v) = value.serialize(ScalarSerializer)?
            {
                self.out.append_pair(&k, &v);
            }
            Ok(())
        }

        fn end(self) -> Result<(), SerError> {
            Ok(())
        }
    }

    impl SerializeTupleStruct for TuplePair<'_> {
        type Ok = ();
        type Error = SerError;

        fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
            SerializeTuple::serialize_element(self, value)
        }

        fn end(self) -> Result<(), SerError> {
            Ok(())
        }
    }

    struct MapSerializer<'a> {
        out: &'a mut form_urlencoded::Serializer,
        key: Option<String>,
    }

    impl SerializeMap for MapSerializer<'_> {
        type Ok = ();
        type Error = SerError;

        fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), SerError> {
            self.key = key.serialize(ScalarSerializer)?;
            Ok(())
        }

        fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), SerError> {
            if let Some(k) = self.key.take()
                && let Some(v) = value.serialize(ScalarSerializer)?
            {
                self.out.append_pair(&k, &v);
            }
            Ok(())
        }

        fn end(self) -> Result<(), SerError> {
            Ok(())
        }
    }

    struct StructSerializer<'a> {
        out: &'a mut form_urlencoded::Serializer,
    }

    impl SerializeStruct for StructSerializer<'_> {
        type Ok = ();
        type Error = SerError;

        fn serialize_field<T: Serialize + ?Sized>(
            &mut self,
            key: &'static str,
            value: &T,
        ) -> Result<(), SerError> {
            if let Some(v) = value.serialize(ScalarSerializer)? {
                self.out.append_pair(key, &v);
            }
            Ok(())
        }

        fn end(self) -> Result<(), SerError> {
            Ok(())
        }
    }

    struct ScalarSerializer;

    impl ser::Serializer for ScalarSerializer {
        type Ok = Option<String>;
        type Error = SerError;
        type SerializeSeq = Impossible<Option<String>, SerError>;
        type SerializeTuple = Impossible<Option<String>, SerError>;
        type SerializeTupleStruct = Impossible<Option<String>, SerError>;
        type SerializeTupleVariant = Impossible<Option<String>, SerError>;
        type SerializeMap = Impossible<Option<String>, SerError>;
        type SerializeStruct = Impossible<Option<String>, SerError>;
        type SerializeStructVariant = Impossible<Option<String>, SerError>;

        fn serialize_bool(self, v: bool) -> Result<Option<String>, SerError> {
            Ok(Some(if v { "true".into() } else { "false".into() }))
        }
        fn serialize_i8(self, v: i8) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_i16(self, v: i16) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_i32(self, v: i32) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_i64(self, v: i64) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_u8(self, v: u8) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_u16(self, v: u16) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_u32(self, v: u32) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_u64(self, v: u64) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_f32(self, v: f32) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_f64(self, v: f64) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_char(self, v: char) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_str(self, v: &str) -> Result<Option<String>, SerError> {
            Ok(Some(v.to_string()))
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<Option<String>, SerError> {
            Err(SerError("bytes unsupported in urlencoded value".into()))
        }
        fn serialize_none(self) -> Result<Option<String>, SerError> {
            Ok(None)
        }
        fn serialize_some<T: Serialize + ?Sized>(
            self,
            value: &T,
        ) -> Result<Option<String>, SerError> {
            value.serialize(self)
        }
        fn serialize_unit(self) -> Result<Option<String>, SerError> {
            Ok(None)
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<Option<String>, SerError> {
            Ok(None)
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            variant: &'static str,
        ) -> Result<Option<String>, SerError> {
            Ok(Some(variant.to_string()))
        }
        fn serialize_newtype_struct<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            value: &T,
        ) -> Result<Option<String>, SerError> {
            value.serialize(self)
        }
        fn serialize_newtype_variant<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            value: &T,
        ) -> Result<Option<String>, SerError> {
            value.serialize(self)
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, SerError> {
            Err(SerError("nested seq unsupported in urlencoded value".into()))
        }
        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, SerError> {
            Err(SerError("nested tuple unsupported in urlencoded value".into()))
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleStruct, SerError> {
            Err(SerError("nested tuple struct unsupported".into()))
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleVariant, SerError> {
            Err(SerError("nested tuple variant unsupported".into()))
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, SerError> {
            Err(SerError("nested map unsupported in urlencoded value".into()))
        }
        fn serialize_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStruct, SerError> {
            Err(SerError("nested struct unsupported in urlencoded value".into()))
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStructVariant, SerError> {
            Err(SerError("nested struct variant unsupported".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    #[test]
    fn add_root_certificate_preserves_default_webpki_roots() {
        let cert = Certificate::from_der(&[0x30, 0x00]).unwrap();
        let builder = Client::builder().add_root_certificate(cert.clone());
        assert!(
            builder.merge_default_roots,
            "add_root_certificate must keep default WebPKI roots enabled"
        );
        // Explicitly opting into custom-only roots first must not be overridden.
        let custom_only =
            Client::builder().tls_certs_only(vec![vec![0x30, 0x01]]).add_root_certificate(cert);
        assert!(
            !custom_only.merge_default_roots,
            "tls_certs_only followed by add_root_certificate must stay custom-only"
        );
    }

    #[test]
    fn diagnostics_omit_urls_headers_and_payloads() {
        let client = Client::builder().no_proxy().build().unwrap();
        let malformed = String::from("https://bad host/path?token=private-fixture");
        for error in [
            client.get(malformed.as_str()).build().unwrap_err(),
            client.get(&malformed).build().unwrap_err(),
            client.get(malformed).build().unwrap_err(),
        ] {
            let error = error.without_url();
            assert!(error.is_builder());
            assert!(!format!("{error}: {error:?}").contains("private-fixture"));
        }

        let url =
            Url::parse("https://example.invalid/private-fixture?key=private-fixture").unwrap();
        let builder = client.post(&url).bearer_auth("private-fixture").body("private-fixture");
        let debug = format!("{builder:?}");
        assert!(!debug.contains("private-fixture"));
        assert!(!debug.contains("body:"));

        let mut headers = HeaderMap::new();
        headers.insert(header::SET_COOKIE, HeaderValue::from_static("key=private-fixture"));
        let response = Response::from_parts(
            StatusCode::UNAUTHORIZED,
            headers,
            url.clone(),
            br#""private-fixture""#.to_vec(),
        );
        assert!(!format!("{response:?}").contains("private-fixture"));
        let status = response.error_for_status_ref().unwrap_err();
        assert_eq!(status.url(), Some(&url));
        let decode = response.json::<u32>().unwrap_err();
        for error in [status, decode] {
            assert!(!format!("{error}: {error:?}").contains("private-fixture"));
        }
    }

    #[tokio::test]
    async fn excess_static_addresses_do_not_overflow_the_resolver() {
        let listener =
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut builder = Client::builder().no_proxy().timeout(Duration::from_secs(5));
        for _ in 0..32 {
            builder = builder.resolve("test.invalid", addr);
        }
        let app =
            axum::Router::new().route("/", axum::routing::get(|| async { StatusCode::NO_CONTENT }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let response =
            builder.build().unwrap().get("http://test.invalid/").send_async().await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        server.abort();
    }

    #[test]
    fn expired_worker_cannot_start_another_http_request() {
        use super::super::limits::timeout_sync;
        let (release, wait) = std::sync::mpsc::channel();
        let (report, result) = std::sync::mpsc::channel();
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/action", listener.local_addr().unwrap());
        let client = Client::builder().no_proxy().timeout(Duration::from_secs(1)).build().unwrap();
        // The outer wait ends before a preparatory step finishes. A nested timeout
        // must not give the following action a fresh budget.
        let timed = timeout_sync(Duration::from_millis(20), move || {
            wait.recv().unwrap();
            let error = client.delete(url).send().unwrap_err();
            let nested = timeout_sync(Duration::from_secs(5), || ());
            report.send((error.is_timeout(), nested.is_err())).unwrap();
        });
        assert!(timed.is_err());
        release.send(()).unwrap();
        assert_eq!(result.recv_timeout(Duration::from_secs(10)).unwrap(), (true, true));
        assert_eq!(listener.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn response_reader_handles_empty_and_multi_member_gzip() {
        let mut empty_gz = ResponseReader::PendingGzip(Some(Box::new(io::empty())));
        let mut buf = Vec::new();
        empty_gz.read_to_end(&mut buf).expect("empty gzip body must not error");
        assert!(buf.is_empty());

        let mut empty_deflate = ResponseReader::PendingDeflate(Some(Box::new(io::empty())));
        empty_deflate.read_to_end(&mut buf).expect("empty deflate body must not error");
        assert!(buf.is_empty());

        let mut combined = Vec::new();
        for part in [b"hello ".as_slice(), b"world".as_slice()] {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(part).unwrap();
            combined.extend_from_slice(&enc.finish().unwrap());
        }
        let mut multi_gz = ResponseReader::PendingGzip(Some(Box::new(io::Cursor::new(combined))));
        multi_gz.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello world");
    }

    #[test]
    fn socks_proxy_returns_error_instead_of_panicking() {
        assert!(Proxy::all("socks5://127.0.0.1:1080").is_err());
        assert!(Proxy::all("socks5h://127.0.0.1:1080").is_err());
    }

    #[test]
    fn tls_cert_builder_preserves_certs_only_and_merges_additive_calls() {
        let builder = ClientBuilder::new()
            .tls_certs_only([vec![1u8]])
            .add_root_certificate(Certificate(vec![2u8]));
        assert!(!builder.merge_default_roots);
        assert_eq!(builder.custom_root_certs_der.as_ref().unwrap().len(), 2);

        let merged = ClientBuilder::new().tls_certs_merge([vec![1u8]]).tls_certs_merge([vec![2u8]]);
        assert!(merged.merge_default_roots);
        assert_eq!(merged.custom_root_certs_der.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn read_limited_strict_rejects_oversized_body() {
        let url = Url::parse("https://example.test/").unwrap();
        let ok =
            Response::from_parts(StatusCode::OK, HeaderMap::new(), url.clone(), b"1234".to_vec());
        assert_eq!(ok.read_limited_strict(4).unwrap(), b"1234");

        let too_big =
            Response::from_parts(StatusCode::OK, HeaderMap::new(), url, b"12345".to_vec());
        assert!(too_big.read_limited_strict(4).is_err());
    }

    #[test]
    fn redirect_attempt_previous_includes_initial_url() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 512];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req_buf.extend_from_slice(&chunk[..n]),
                }
            }
            let resp = "HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        });

        let seen_prev = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let seen_prev_cb = Arc::clone(&seen_prev);
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::custom(move |attempt| {
                *seen_prev_cb.lock() =
                    attempt.previous().iter().map(|u| u.as_str().to_string()).collect();
                attempt.stop()
            }))
            .build()
            .unwrap();
        let start_url = format!("http://{addr}/start");
        let resp = client.get(&start_url).send().unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(resp.url().as_str(), start_url);
        assert_eq!(*seen_prev.lock(), vec![start_url]);
        server.join().unwrap();
    }

    #[test]
    fn coalescing_transport_combines_headers_and_body_into_single_write() {
        #[derive(Debug)]
        struct RecordingTransport {
            buffers: LazyBuffers,
            writes: Vec<Vec<u8>>,
        }

        impl Transport for RecordingTransport {
            fn buffers(&mut self) -> &mut dyn Buffers {
                &mut self.buffers
            }

            fn transmit_output(
                &mut self,
                amount: usize,
                _timeout: NextTimeout,
            ) -> Result<(), ureq::Error> {
                self.writes.push(self.buffers.output()[..amount].to_vec());
                Ok(())
            }

            fn await_input(&mut self, _timeout: NextTimeout) -> Result<bool, ureq::Error> {
                Ok(false)
            }

            fn is_open(&mut self) -> bool {
                true
            }
        }

        let mut transport = CoalescingTransport {
            inner: RecordingTransport {
                buffers: LazyBuffers::new(1024, 32 * 1024),
                writes: Vec::new(),
            },
            pending: Vec::new(),
        };

        let headers = b"POST /token HTTP/1.1\r\nHost: example\r\nContent-Length: 11\r\n\r\n";
        let body = b"hello=world";

        transport.buffers().output()[..headers.len()].copy_from_slice(headers);
        transport.transmit_output(headers.len(), NextTimeout::default()).unwrap();
        assert!(transport.inner.writes.is_empty());
        assert!(!transport.is_open());

        transport.buffers().output()[..body.len()].copy_from_slice(body);
        transport.transmit_output(body.len(), NextTimeout::default()).unwrap();
        assert!(transport.inner.writes.is_empty());

        transport.maybe_await_input(NextTimeout::default()).unwrap();
        assert_eq!(transport.inner.writes.len(), 1);
        assert_eq!(transport.inner.writes[0], [headers.as_slice(), body.as_slice()].concat());
        assert!(transport.is_open());

        // Oversized writes flush pending + new bytes in order.
        let small = b"prefix-";
        let large = vec![b'x'; COALESCE_WRITE_THRESHOLD];
        transport.buffers().output()[..small.len()].copy_from_slice(small);
        transport.transmit_output(small.len(), NextTimeout::default()).unwrap();
        transport.buffers().output()[..large.len()].copy_from_slice(&large);
        transport.transmit_output(large.len(), NextTimeout::default()).unwrap();
        assert_eq!(transport.inner.writes.len(), 2);
        assert_eq!(transport.inner.writes[1], [small.as_slice(), large.as_slice()].concat());
    }

    #[test]
    fn post_succeeds_when_server_replies_without_reading_body() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let iterations = 20;
        let server = std::thread::spawn(move || {
            for _ in 0..iterations {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 64];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req_buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = r#"{"access_token":"tok","expires_in":300}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });

        let client = Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{addr}/token");
        for _ in 0..iterations {
            let resp = client
                .post(&url)
                .form(&[("grant_type", "client_credentials"), ("client_id", "abc")])
                .send()
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(resp.text().unwrap().contains("access_token"));
        }
        server.join().unwrap();
    }
}

//! SMTP AUTH only: never create a mail transaction or send message data.
use super::{
    B64, DynStream, RawValidationOutcome, SyncBufStream, SyncStream, connect_rustls_stream,
    string_var, tls_client_config,
};
use crate::validation::{
    host_scheduler::HostScheduler,
    http_client,
    http_validation::{PermanentDnsError, SsrfBlockedError, resolve_host_addresses_sync},
    limits::effective_timeout,
};
use anyhow::{Result, anyhow, ensure};
use base64::Engine;
use http::StatusCode;
use kingfisher_core::url::{Host, Url};
use kingfisher_rules::liquid::Object;
use percent_encoding::percent_decode_str;
use rustls::pki_types::ServerName;
use std::{
    io::{BufRead, Read, Write},
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

struct Credentials {
    target: Url,
    username: String,
    password: String,
}

fn check_credentials(credentials: &Credentials) -> Result<()> {
    ensure!(credentials.target.host().is_some(), "SMTP host is missing");
    ensure!(!credentials.username.is_empty(), "SMTP username is missing");
    ensure!(!credentials.password.is_empty(), "SMTP password is missing");
    ensure!(credentials.target.port() != Some(0), "Invalid SMTP port");
    ensure!(
        !credentials.username.contains('\0') && !credentials.password.contains('\0'),
        "SMTP credentials contain a NUL byte"
    );
    Ok(())
}

fn uri_credentials(uri: &str) -> Result<Credentials> {
    // Do not include parser errors or server replies in diagnostics: they can echo secrets.
    let mut target = Url::parse(uri).map_err(|_| anyhow!("Invalid SMTP credential URI"))?;
    ensure!(matches!(target.scheme(), "smtp" | "smtps"), "Unsupported SMTP URI scheme");
    let username = percent_decode_str(target.username())
        .decode_utf8()
        .map_err(|_| anyhow!("SMTP username is not UTF-8"))?
        .into_owned();
    let password = percent_decode_str(target.password().unwrap_or_default())
        .decode_utf8()
        .map_err(|_| anyhow!("SMTP password is not UTF-8"))?
        .into_owned();
    target.set_username("").map_err(|_| anyhow!("Invalid SMTP URI"))?;
    target.set_password(None).map_err(|_| anyhow!("Invalid SMTP URI"))?;
    let credentials = Credentials { target, username, password };
    check_credentials(&credentials)?;
    Ok(credentials)
}

pub(crate) fn is_parseable_uri(uri: &str) -> bool {
    uri_credentials(uri).is_ok()
}

pub(crate) fn validate_uri_with_scheduler_sync(
    uri: &str,
    use_lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<RawValidationOutcome> {
    validate(uri_credentials(uri)?, use_lax_tls, allow_internal_ips, host_scheduler)
}

pub(super) fn validate_components_sync(
    globals: &Object,
    use_lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<RawValidationOutcome> {
    let host = string_var(globals, "SMTP_HOST").ok_or_else(|| anyhow!("Missing SMTP_HOST"))?;
    let mut target = Url::parse("smtp://placeholder.invalid").expect("static URL");
    // set_host accepts a hostname or bracketed IPv6, without allowing a supplied URL,
    // userinfo, path, or port to change the intended server.
    ensure!(
        !host.contains(['/', '@', '?', '#', '\\']) && !host.chars().any(char::is_whitespace),
        "Invalid SMTP_HOST"
    );
    ensure!(
        !host.contains(':') || (host.starts_with('[') && host.ends_with(']')),
        "SMTP_HOST must not include a port"
    );
    target.set_host(Some(&host)).map_err(|_| anyhow!("Invalid SMTP_HOST"))?;
    if let Some(port) = string_var(globals, "SMTP_PORT") {
        let port: u16 = port.parse().map_err(|_| anyhow!("Invalid SMTP_PORT"))?;
        ensure!(port != 0, "Invalid SMTP_PORT");
        target.set_port(Some(port)).map_err(|_| anyhow!("Invalid SMTP_PORT"))?;
    }
    let credentials = Credentials {
        target,
        username: string_var(globals, "SMTP_USERNAME")
            .ok_or_else(|| anyhow!("Missing SMTP_USERNAME"))?,
        password: string_var(globals, "TOKEN").ok_or_else(|| anyhow!("Missing TOKEN"))?,
    };
    check_credentials(&credentials)?;
    validate(credentials, use_lax_tls, allow_internal_ips, host_scheduler)
}

fn ports(target: &Url) -> Vec<(u16, bool)> {
    if let Some(port) = target.port() {
        vec![(port, target.scheme() == "smtps" || port == 465)]
    } else if target.scheme() == "smtps" {
        vec![(465, true)]
    } else {
        vec![(587, false), (465, true), (25, false)]
    }
}

fn validate(
    credentials: Credentials,
    use_lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<RawValidationOutcome> {
    let host = match credentials.target.host().expect("checked SMTP host") {
        // URL display brackets IPv6; socket lookup and TLS server names need the bare address.
        Host::Ipv6(address) => address.to_string(),
        host => host.to_string(),
    };
    let probes = ports(&credentials.target);
    let addresses = match resolve_host_addresses_sync(&host, probes[0].0, allow_internal_ips) {
        Ok(addresses) => addresses,
        Err(error) => {
            if let Some(scheduler) = host_scheduler
                && error.downcast_ref::<PermanentDnsError>().is_some()
            {
                for (port, _) in &probes {
                    scheduler.record_host_port_connect_failure(&host, *port);
                }
            }
            let blocked = error.downcast_ref::<SsrfBlockedError>().is_some();
            return Ok(RawValidationOutcome {
                valid: false,
                status: if blocked {
                    StatusCode::PRECONDITION_REQUIRED
                } else {
                    StatusCode::BAD_GATEWAY
                },
                body: if blocked {
                    "SMTP validation skipped: target blocked".into()
                } else {
                    "SMTP authentication inconclusive: host resolution failed".into()
                },
            });
        }
    };
    if let Some(scheduler) = host_scheduler
        && probes.iter().all(|(port, _)| !scheduler.check_host_port(&host, *port))
    {
        return Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::BAD_GATEWAY,
            body: "SMTP authentication skipped: host circuit breaker is open".into(),
        });
    }
    // Leave time for all common ports within the engine's default ten-second deadline.
    // An explicit port gets a longer budget. The enclosing engine deadline still applies.
    let budget = Duration::from_secs(if probes.len() == 1 { 10 } else { 3 });
    probe(&host, &addresses, &credentials, probes, budget, use_lax_tls, host_scheduler)
}

#[derive(Debug)]
struct SmtpTcpConnectError(std::io::Error);

impl std::fmt::Display for SmtpTcpConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SMTP TCP connect failed: {}", self.0)
    }
}

impl std::error::Error for SmtpTcpConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn probe(
    host: &str,
    addresses: &[SocketAddr],
    credentials: &Credentials,
    probes: Vec<(u16, bool)>,
    budget: Duration,
    use_lax_tls: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<RawValidationOutcome> {
    let mut last_skip_reason: Option<&'static str> = None;
    let mut attempted = false;

    for (port, implicit_tls) in probes {
        let _host_permit = match host_scheduler {
            Some(scheduler) => match scheduler.acquire_host_port_if_healthy(host, port) {
                Ok(permit) => permit,
                Err(err) => {
                    last_skip_reason = Some(err.skip_reason());
                    continue;
                }
            },
            None => None,
        };
        attempted = true;
        // Reuse the checked DNS snapshot across all fallback ports. Only the port changes.
        let addresses: Vec<_> = addresses
            .iter()
            .copied()
            .map(|mut address| {
                address.set_port(port);
                address
            })
            .collect();
        let tcp_connected = AtomicBool::new(false);
        match authenticate(
            host,
            &addresses,
            implicit_tls,
            credentials,
            budget,
            use_lax_tls,
            &tcp_connected,
        ) {
            Ok(code) => {
                if let Some(scheduler) = host_scheduler {
                    scheduler.record_host_port_success(host, port);
                }
                // RFC 4954: only these AUTH replies establish acceptance or rejection.
                // Policy errors (534/538), temporary failures (454), and syntax/mechanism
                // errors are inconclusive. Stop after a definitive reply to avoid retries.
                if matches!(code, 235 | 535) {
                    return Ok(RawValidationOutcome {
                        valid: code == 235,
                        status: if code == 235 { StatusCode::OK } else { StatusCode::UNAUTHORIZED },
                        body: format!(
                            "SMTP authentication {} (SMTP {code}, port {port})",
                            if code == 235 { "accepted" } else { "rejected" }
                        ),
                    });
                }
            }
            Err(err) => {
                // Only count failures/timeouts as dead-host failures if TCP connect itself never
                // completed; slow TLS handshakes, greetpause banners, or AUTH tarpits mean
                // the host is reachable.
                if let Some(scheduler) = host_scheduler
                    && (err.downcast_ref::<SmtpTcpConnectError>().is_some()
                        || !tcp_connected.load(Ordering::Acquire))
                {
                    scheduler.record_host_port_connect_failure(host, port);
                }
            }
        }
    }
    if !attempted && let Some(reason) = last_skip_reason {
        return Ok(RawValidationOutcome {
            valid: false,
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: format!("SMTP validation skipped: {reason}"),
        });
    }
    Ok(RawValidationOutcome {
        valid: false,
        status: StatusCode::BAD_GATEWAY,
        body: "SMTP authentication inconclusive: connection, TLS, timeout, or AUTH failure".into(),
    })
}

struct Reply {
    code: u16,
    lines: Vec<String>,
}

fn apply_deadline(stream: &dyn SyncStream, deadline: Option<Instant>) -> Result<()> {
    if let Some(end) = deadline {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(anyhow!("SMTP operation timed out"));
        }
        stream.set_io_timeout(Some(remaining));
    } else {
        stream.set_io_timeout(None);
    }
    Ok(())
}

fn reply(stream: &mut SyncBufStream<DynStream>, deadline: Option<Instant>) -> Result<Reply> {
    let mut code = None;
    let mut lines = Vec::new();
    let mut total = 0;
    // Bound both an unterminated line and an endless multiline response, independently
    // of report-body limits. Retain replies only while interpreting this session.
    for _ in 0..64 {
        apply_deadline(stream.get_ref(), deadline)?;
        let mut line = String::new();
        let read = (&mut *stream).take(4097).read_line(&mut line)?;
        total += read;
        ensure!(read <= 4096 && total <= 16384, "SMTP response too large");
        ensure!(line.ends_with("\r\n"), "Malformed SMTP reply");
        let bytes = line.as_bytes();
        ensure!(
            bytes.len() >= 5 && bytes[..3].iter().all(u8::is_ascii_digit),
            "Malformed SMTP reply"
        );
        let current: u16 = line[..3].parse()?;
        ensure!(code.is_none_or(|code| code == current), "Inconsistent SMTP reply codes");
        code = Some(current);
        let separator = bytes[3];
        ensure!(matches!(separator, b' ' | b'-' | b'\r'), "Malformed SMTP reply");
        lines.push(line[4..].trim_end().to_ascii_uppercase());
        if separator != b'-' {
            return Ok(Reply { code: current, lines });
        }
    }
    Err(anyhow!("Too many SMTP response lines"))
}

fn command(
    stream: &mut SyncBufStream<DynStream>,
    command: &str,
    deadline: Option<Instant>,
) -> Result<Reply> {
    apply_deadline(stream.get_ref(), deadline)?;
    stream.write_all(command.as_bytes())?;
    stream.write_all(b"\r\n")?;
    stream.flush()?;
    reply(stream, deadline)
}

fn ehlo(stream: &mut SyncBufStream<DynStream>, deadline: Option<Instant>) -> Result<Reply> {
    let response = command(stream, "EHLO kingfisher.invalid", deadline)?;
    ensure!(response.code == 250, "SMTP EHLO failed");
    Ok(response)
}

fn authenticate(
    host: &str,
    addresses: &[SocketAddr],
    implicit_tls: bool,
    credentials: &Credentials,
    budget: Duration,
    use_lax_tls: bool,
    tcp_connected: &AtomicBool,
) -> Result<u16> {
    let deadline = effective_timeout(budget).map(|d| Instant::now() + d);
    // Connecting to socket addresses prevents a second DNS lookup. TLS still verifies the host.
    let tcp = http_client::connect_tcp_with_timeout(addresses, Some(budget))
        .map_err(SmtpTcpConnectError)?;
    tcp_connected.store(true, Ordering::Release);
    apply_deadline(&tcp, deadline)?;
    let socket: DynStream = if implicit_tls {
        let server_name = ServerName::try_from(host.to_string())?;
        Box::new(connect_rustls_stream(
            tls_client_config(use_lax_tls)?,
            server_name,
            tcp,
            deadline,
        )?)
    } else {
        Box::new(tcp)
    };
    let mut stream = SyncBufStream::new(socket);
    ensure!(reply(&mut stream, deadline)?.code == 220, "SMTP greeting failed");
    let mut capabilities = ehlo(&mut stream, deadline)?;
    if !implicit_tls {
        ensure!(
            capabilities.lines.iter().any(|line| line == "STARTTLS"),
            "SMTP STARTTLS unavailable"
        );
        ensure!(command(&mut stream, "STARTTLS", deadline)?.code == 220, "SMTP STARTTLS rejected");
        // Discard plaintext capabilities and buffered bytes at the TLS boundary.
        let inner = stream.into_inner();
        apply_deadline(&inner, deadline)?;
        let server_name = ServerName::try_from(host.to_string())?;
        let tls =
            connect_rustls_stream(tls_client_config(use_lax_tls)?, server_name, inner, deadline)?;
        stream = SyncBufStream::new(Box::new(tls));
        capabilities = ehlo(&mut stream, deadline)?;
    }
    let mechanisms: Vec<_> = capabilities
        .lines
        .iter()
        .filter_map(|line| line.strip_prefix("AUTH ").or_else(|| line.strip_prefix("AUTH=")))
        .flat_map(str::split_ascii_whitespace)
        .collect();
    let code = authenticate_mechanisms(&mut stream, &mechanisms, credentials, deadline)?;
    quit(&mut stream);
    Ok(code)
}

fn quit(stream: &mut SyncBufStream<DynStream>) {
    // Cleanup must remain bounded even when the validation deadline is disabled.
    // Do not read the reply: slow/closed QUIT handling cannot erase AUTH evidence.
    stream.get_ref().set_write_timeout_raw(Some(Duration::from_millis(100)));
    let _ = stream.write_all(b"QUIT\r\n").and_then(|()| stream.flush());
}

fn authenticate_mechanisms(
    stream: &mut SyncBufStream<DynStream>,
    mechanisms: &[&str],
    credentials: &Credentials,
    deadline: Option<Instant>,
) -> Result<u16> {
    if mechanisms.contains(&"PLAIN") {
        let response = command(stream, "AUTH PLAIN", deadline)?;
        if response.code == 334 {
            let payload =
                B64.encode(format!("\0{}\0{}", credentials.username, credentials.password));
            return Ok(command(stream, &payload, deadline)?.code);
        }
        // These replies reject the mechanism before any credentials were sent.
        if !matches!(response.code, 504 | 534) || !mechanisms.contains(&"LOGIN") {
            return Err(anyhow!("SMTP AUTH PLAIN challenge unavailable"));
        }
    }
    if !mechanisms.contains(&"LOGIN") {
        return Err(anyhow!("SMTP server offers no supported AUTH mechanism"));
    }
    let response = command(stream, "AUTH LOGIN", deadline)?;
    if response.code != 334 {
        return Err(anyhow!("SMTP AUTH LOGIN challenge unavailable"));
    }
    let response = command(stream, &B64.encode(&credentials.username), deadline)?;
    if response.code == 334 {
        Ok(command(stream, &B64.encode(&credentials.password), deadline)?.code)
    } else {
        ensure!(response.code != 235, "SMTP accepted AUTH without a password");
        Ok(response.code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;

    struct StalledWriteStream {
        raw_write_timeout: Mutex<Option<Duration>>,
    }

    impl Read for StalledWriteStream {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for StalledWriteStream {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            let timeout = *self.raw_write_timeout.lock().unwrap();
            let timeout =
                timeout.expect("SMTP cleanup must set a bounded write timeout even without limits");
            assert!(timeout <= Duration::from_millis(200));
            std::thread::sleep(timeout);
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "stalled write"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for StalledWriteStream {
        fn set_io_timeout(&self, _timeout: Option<Duration>) {}

        fn set_write_timeout_raw(&self, timeout: Option<Duration>) {
            *self.raw_write_timeout.lock().unwrap() = timeout;
        }

        fn shutdown_both(&self) {}
    }

    #[test]
    fn smtp_quit_stalled_write_is_bounded_without_validation_timeouts() {
        let mut stream =
            SyncBufStream::new(
                Box::new(StalledWriteStream { raw_write_timeout: Mutex::new(None) }) as DynStream,
            );
        let started = Instant::now();
        crate::validation::limits::NetworkLimits { no_timeouts: true, ..Default::default() }
            .sync_scope(|| quit(&mut stream));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "SMTP cleanup must not inherit an unlimited validation deadline"
        );
    }

    #[test]
    fn plain_mechanism_rejection_falls_back_to_advertised_login() {
        for code in [504, 534] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                let mut server = SyncBufStream::new(socket);
                for (expected, reply) in [
                    ("AUTH PLAIN".to_string(), format!("{code} mechanism unavailable")),
                    ("AUTH LOGIN".to_string(), "334 username".to_string()),
                    (B64.encode("user"), "334 password".to_string()),
                    (B64.encode("password"), "235 accepted".to_string()),
                ] {
                    let mut line = String::new();
                    server.read_line(&mut line).unwrap();
                    assert_eq!(line.trim_end(), expected);
                    server.write_all(format!("{reply}\r\n").as_bytes()).unwrap();
                    server.flush().unwrap();
                }
            });
            let client = TcpStream::connect(addr).unwrap();
            let mut stream = SyncBufStream::new(Box::new(client) as DynStream);
            let credentials = uri_credentials("smtps://user:password@example.com").unwrap();
            assert_eq!(
                authenticate_mechanisms(
                    &mut stream,
                    &["PLAIN", "LOGIN"],
                    &credentials,
                    Some(Instant::now() + Duration::from_secs(5)),
                )
                .unwrap(),
                235
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn smtp_ports_follow_explicit_configuration_and_secure_defaults() {
        for (uri, expected) in [
            ("smtp://u:p@example.com", vec![(587, false), (465, true), (25, false)]),
            ("smtps://u:p@example.com", vec![(465, true)]),
            ("smtp://u:p@example.com:465", vec![(465, true)]),
            ("smtps://u:p@example.com:2465", vec![(2465, true)]),
            ("smtp://u:p@example.com:2525", vec![(2525, false)]),
        ] {
            assert_eq!(ports(&uri_credentials(uri).unwrap().target), expected);
        }
        // kingfisher:ignore (test fixture, not a real credential)
        let credentials = uri_credentials("smtp://user%40example.com:p%3A%40ss@[::1]:587").unwrap();
        assert_eq!(credentials.username, "user@example.com");
        assert_eq!(credentials.password, "p:@ss");
        assert_eq!(credentials.target.host(), Some(Host::Ipv6(std::net::Ipv6Addr::LOCALHOST)));
        assert!(credentials.target.username().is_empty());
        assert!(credentials.target.password().is_none());
        assert!(!is_parseable_uri("smtp://:password@example.com"));
        assert!(!is_parseable_uri("smtp://user:p%00ss@example.com"));
    }

    #[test]
    fn smtp_fallback_reaches_later_ports_after_connection_failure_and_timeout() {
        let closed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let stalled = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stalled_port = stalled.local_addr().unwrap().port();
        let next = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let next_port = next.local_addr().unwrap().port();
        let task = std::thread::spawn(move || {
            let (socket, _) = next.accept().unwrap();
            let mut stream = SyncBufStream::new(socket);
            stream.write_all(b"220 fixture\r\n").unwrap();
            stream.flush().unwrap();
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            assert_eq!(line, "EHLO kingfisher.invalid\r\n");
            stream.write_all(b"250 No STARTTLS\r\n").unwrap();
            stream.flush().unwrap();
        });
        // The hostname is deliberately unresolvable: every fallback must use the DNS snapshot.
        let credentials = uri_credentials("smtp://u:p@unresolvable.invalid").unwrap();
        let result = probe(
            "unresolvable.invalid",
            &[SocketAddr::from(([127, 0, 0, 1], 587))],
            &credentials,
            vec![(closed_port, false), (stalled_port, false), (next_port, false)],
            Duration::from_millis(200),
            false,
            None,
        )
        .unwrap();
        assert_eq!(result.status, StatusCode::BAD_GATEWAY);
        task.join().unwrap();
        drop(stalled);
    }

    #[test]
    fn smtp_pins_connections_and_preserves_tls_server_name() {
        for implicit_tls in [false, true] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let task = std::thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                let mut stream = SyncBufStream::new(socket);
                if !implicit_tls {
                    stream.write_all(b"220 fixture\r\n").unwrap();
                    stream.flush().unwrap();
                    for (expected, response) in [
                        ("EHLO kingfisher.invalid\r\n", "250-STARTTLS\r\n250 AUTH PLAIN\r\n"),
                        ("STARTTLS\r\n", "220 Start TLS\r\n"),
                    ] {
                        let mut line = String::new();
                        stream.read_line(&mut line).unwrap();
                        assert_eq!(line, expected);
                        stream.write_all(response.as_bytes()).unwrap();
                        stream.flush().unwrap();
                    }
                }
                // Inspect ClientHello without completing TLS or submitting credentials.
                let mut acceptor = rustls::server::Acceptor::default();
                let mut buffer = [0; 4096];
                loop {
                    let read = stream.read(&mut buffer).unwrap();
                    assert!(read > 0, "connection closed before ClientHello");
                    acceptor.read_tls(&mut std::io::Cursor::new(&buffer[..read])).unwrap();
                    match acceptor.accept() {
                        Ok(Some(accepted)) => {
                            assert_eq!(
                                accepted.client_hello().server_name(),
                                Some("unresolvable.invalid")
                            );
                            break;
                        }
                        Ok(None) => {}
                        Err(_) => panic!("invalid ClientHello"),
                    }
                }
            });
            let credentials = uri_credentials("smtp://u:p@unresolvable.invalid").unwrap();
            let result = probe(
                "unresolvable.invalid",
                &[address],
                &credentials,
                vec![(address.port(), implicit_tls)],
                Duration::from_secs(5),
                true,
                None,
            )
            .unwrap();
            assert_eq!(result.status, StatusCode::BAD_GATEWAY);
            task.join().unwrap();
        }
    }

    #[test]
    fn smtp_blocks_internal_targets_before_connecting() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let uri = format!("smtp://user:password@{}", listener.local_addr().unwrap());
        let result = validate_uri_with_scheduler_sync(&uri, true, false, None).unwrap();
        assert_eq!(result.status, StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(result.body, "SMTP validation skipped: target blocked");
        assert!(!result.valid);
        assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn smtp_replies_are_bounded_and_require_consistent_codes() {
        for data in [
            "235-First\r\n535 Second\r\n".to_string(),
            "235xInvalid\r\n".to_string(),
            "235 Missing CRLF\n".to_string(),
            format!("235 {}\r\n", "x".repeat(4096)),
            "235-Still waiting\r\n".repeat(65),
        ] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let writer = std::thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let _ = sock.write_all(data.as_bytes());
            });
            let reader = TcpStream::connect(addr).unwrap();
            let mut stream = SyncBufStream::new(Box::new(reader) as DynStream);
            assert!(reply(&mut stream, Some(Instant::now() + Duration::from_secs(5))).is_err());
            let _ = writer.join();
        }
    }

    #[test]
    fn smtp_post_connect_timeout_does_not_trip_host_scheduler() {
        let stalled = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = stalled.local_addr().unwrap();
        // Hold accepted sockets open without sending a 220 banner so TCP connect
        // succeeds and the outer per-port timeout expires post-connect.
        let accept_task = std::thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..3 {
                if let Ok((sock, _)) = stalled.accept() {
                    held.push(sock);
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        });

        let scheduler = HostScheduler::new();
        let credentials = uri_credentials("smtp://u:p@stalled.invalid").unwrap();
        for _ in 0..3 {
            let outcome = probe(
                "stalled.invalid",
                &[addr],
                &credentials,
                vec![(addr.port(), false)],
                Duration::from_millis(60),
                false,
                Some(&scheduler),
            )
            .unwrap();
            assert_eq!(outcome.status, StatusCode::BAD_GATEWAY);
            assert!(
                scheduler.check_host_port("stalled.invalid", addr.port()),
                "post-connect SMTP timeouts must not trip the dead-host circuit breaker"
            );
        }
        accept_task.join().unwrap();
    }
}

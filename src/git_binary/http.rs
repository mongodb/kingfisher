//! Native smart-HTTP transport with operation-wide deadlines, strict TLS/CA
//! configuration, and credential-safe redirect handling.
use std::{
    io::{self, BufReader, Read},
    path::PathBuf,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use base64::Engine;
use gix::bstr::ByteSlice;
use kingfisher_core::url::Url;
use kingfisher_scanner::validation::http_client::{
    self, StatusCode,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION, PRAGMA},
};

use super::{FetchBudget, FetchBudgetReader, wire::Protocol};
use crate::git_auth::GitAuth;

pub(super) struct HttpBodyReader {
    inner: Box<dyn Read + Send + 'static>,
    has_deadline: bool,
    interrupt: Arc<AtomicBool>,
}

impl Read for HttpBodyReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let result = self.inner.read(out);
        if self.has_deadline && matches!(&result, Err(err) if err.kind() == io::ErrorKind::TimedOut)
        {
            self.interrupt.store(true, Ordering::Relaxed);
        }
        result
    }
}

const MAX_REDIRECTS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FollowRedirects {
    None,
    Initial,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthorityKey {
    scheme: String,
    host: String,
    port: u16,
}

impl AuthorityKey {
    fn from_url(url: &Url) -> Option<Self> {
        Some(Self {
            scheme: url.scheme().to_ascii_lowercase(),
            host: url.host_str()?.to_ascii_lowercase(),
            port: url.port_or_known_default().unwrap_or(0),
        })
    }
}

pub(super) struct Http {
    client: http_client::Client,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    follow_redirects: FollowRedirects,
    auth: GitAuth,
    deadline: Option<Instant>,
    interrupt: Arc<AtomicBool>,
    budget: Arc<FetchBudget>,
    effective_base_url: String,
    authorized: Option<(AuthorityKey, HeaderValue)>,
}

impl Http {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        repo: &gix::Repository,
        remote: &gix::Remote<'_>,
        url: &gix::Url,
        auth: GitAuth,
        ignore_certs: bool,
        deadline: Option<Instant>,
        interrupt: Arc<AtomicBool>,
        budget: Arc<FetchBudget>,
    ) -> Result<Self> {
        let config = repo.config_snapshot();
        let remote_proxy = remote.name().map(|name| format!("remote.{}.proxy", name.as_bstr()));
        let proxy = remote_proxy
            .as_deref()
            .and_then(|key| config.string(key))
            .or_else(|| config.string("http.proxy"))
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()?;

        // Explicit Git CA settings fail closed, including files with no certificates.
        // The generic OpenSSL variables are ignored by many Git builds, so stale
        // values there are skipped instead of breaking every HTTPS clone; the
        // platform verifier still applies.
        let git_ca_file = std::env::var_os("GIT_SSL_CAINFO").map(PathBuf::from).or_else(|| {
            config
                .string("http.sslCAInfo")
                .map(|value| PathBuf::from(value.to_str_lossy().as_ref()))
        });
        let (ca_file, ca_file_required) = match git_ca_file {
            Some(path) => (Some(path), true),
            None => (std::env::var_os("SSL_CERT_FILE").map(PathBuf::from), false),
        };
        let (ca_directory, ca_directory_required) = match std::env::var_os("GIT_SSL_CAPATH") {
            Some(paths) => (Some(paths), true),
            None => (std::env::var_os("SSL_CERT_DIR"), false),
        };
        let mut certificates = Vec::new();
        if let Some(path) = ca_file {
            let loaded = std::fs::read(&path)
                .with_context(|| format!("Failed to read Git TLS CA file {}", path.display()))
                .and_then(|bytes| {
                    let certs = http_client::Certificate::from_pem_bundle(&bytes)
                        .with_context(|| format!("Invalid Git TLS CA file {}", path.display()))?;
                    // A DER file or the wrong file parses as an empty PEM bundle.
                    ensure!(
                        !certs.is_empty(),
                        "Invalid Git TLS CA file {}: no PEM certificates found",
                        path.display()
                    );
                    Ok(certs)
                });
            match loaded {
                Ok(certs) => certificates.extend(certs),
                Err(error) if !ca_file_required => {
                    log::debug!("Ignoring SSL_CERT_FILE: {error:#}");
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(paths) = ca_directory {
            let mut loaded_from_directories = 0usize;
            for path in std::env::split_paths(&paths) {
                let entries = match std::fs::read_dir(&path) {
                    Ok(entries) => entries,
                    Err(error) if !ca_directory_required => {
                        log::debug!("Ignoring SSL_CERT_DIR entry {}: {error}", path.display());
                        continue;
                    }
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("Failed to read Git TLS CA directory {}", path.display())
                        });
                    }
                };
                for entry in entries {
                    // Like OpenSSL, skip unreadable entries instead of failing every fetch.
                    let path = match entry {
                        Ok(entry) => entry.path(),
                        Err(error) => {
                            log::debug!(
                                "Skipping unreadable TLS CA directory entry in {}: {error}",
                                path.display()
                            );
                            continue;
                        }
                    };
                    if path.is_file() {
                        // Hashed OpenSSL directories can also contain non-certificate files.
                        let Ok(bytes) = std::fs::read(&path) else { continue };
                        if let Ok(certs) = http_client::Certificate::from_pem_bundle(&bytes) {
                            loaded_from_directories += certs.len();
                            certificates.extend(certs);
                        }
                    }
                }
            }
            ensure!(
                !ca_directory_required || loaded_from_directories > 0,
                "Invalid Git TLS CA directory {}: no PEM certificates found",
                std::path::Path::new(&paths).display()
            );
        }

        // Explicit Git CA settings replace the default trust store, as they do for
        // OpenSSL-backed Git. Otherwise extra certificates add to the OS verifier.
        let certificates_only = ca_file_required || ca_directory_required;
        let ignore_certs = ignore_certs
            || config.boolean("http.sslVerify") == Some(false)
            || config.boolean("gitoxide.http.sslNoVerify") == Some(true)
            || std::env::var("GIT_SSL_NO_VERIFY").is_ok_and(|value| {
                !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false")
            });
        let user_agent = std::env::var("GIT_HTTP_USER_AGENT").ok().or_else(|| {
            config.string("http.userAgent").map(|value| value.to_str_lossy().into_owned())
        });
        let connect_timeout = config
            .integer("gitoxide.http.connectTimeout")
            .and_then(|value| u64::try_from(value).ok())
            .filter(|value| *value != 0)
            .map(std::time::Duration::from_millis);
        let http_version =
            config.string("http.version").map(|value| value.to_str_lossy().into_owned());

        let mut extra_headers = Vec::new();
        if let Some(headers) = config.strings("http.extraHeader") {
            for value in headers {
                let value = value.to_str()?.to_owned();
                if value.is_empty() {
                    extra_headers.clear();
                } else if let Some((name, val)) = value.split_once(':') {
                    let name = HeaderName::from_str(name.trim())
                        .with_context(|| format!("Invalid Git http.extraHeader name '{name}'"))?;
                    let val = HeaderValue::from_str(val.trim())
                        .with_context(|| "Invalid Git http.extraHeader value".to_string())?;
                    extra_headers.push((name, val));
                }
            }
        }
        let follow_redirects = match config.string("http.followRedirects").as_deref() {
            Some(value) if value.eq_ignore_ascii_case(b"false") => FollowRedirects::None,
            Some(value) if value.eq_ignore_ascii_case(b"true") => FollowRedirects::All,
            _ => FollowRedirects::Initial,
        };

        let mut builder = http_client::Client::builder()
            .http1_title_case_headers()
            .redirect(http_client::redirect::Policy::none())
            .tls_danger_accept_invalid_certs(ignore_certs);
        if let Some(timeout) = connect_timeout {
            builder = builder.connect_timeout(timeout);
        }
        if let Some(proxy) = &proxy {
            builder = if proxy.is_empty() {
                builder.no_proxy()
            } else {
                builder.proxy(http_client::Proxy::all(proxy).context("Invalid Git HTTP proxy")?)
            };
        }
        builder = builder.user_agent(user_agent.as_deref().unwrap_or("git/kingfisher"));
        if http_version.as_deref() == Some("HTTP/1.1") {
            builder = builder.http1_only();
        }
        builder = if certificates_only {
            builder.tls_certs_only(certificates)
        } else {
            builder.tls_certs_merge(certificates)
        };
        let client = builder.build().context("Failed to initialize Git HTTP client")?;
        let base_url = url.to_bstring().to_str()?.trim_end_matches('/').to_owned();
        Ok(Self {
            client,
            extra_headers,
            follow_redirects,
            auth,
            deadline,
            interrupt,
            budget,
            effective_base_url: base_url,
            authorized: None,
        })
    }

    fn remaining_timeout(&self) -> Result<Option<std::time::Duration>> {
        ensure!(!self.interrupt.load(Ordering::Relaxed), "Git HTTP operation interrupted");
        match self.deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                ensure!(!remaining.is_zero(), "Git HTTP operation timed out");
                Ok(Some(remaining))
            }
            None => Ok(None),
        }
    }

    fn apply_common_headers(
        &self,
        mut req: http_client::RequestBuilder,
        version: Protocol,
        auth_header: Option<&HeaderValue>,
    ) -> http_client::RequestBuilder {
        if version == Protocol::V2 {
            req = req.header("Git-Protocol", "version=2");
        }
        for (name, value) in &self.extra_headers {
            req = req.header(name, value);
        }
        if let Some(value) = auth_header {
            req = req.header(AUTHORIZATION, value);
        }
        req
    }

    fn encode_basic_auth(username: &str, password: &str) -> Result<HeaderValue> {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        HeaderValue::from_str(&format!("Basic {encoded}"))
            .context("Invalid Git HTTP Basic authorization header")
    }

    fn redirect_target(&mut self, current: &Url, location: &str) -> Result<Url> {
        let next = current.join(location).context("Invalid Git HTTP redirect Location URL")?;
        ensure!(
            matches!(next.scheme(), "http" | "https"),
            "Unsupported Git HTTP redirect scheme '{}'",
            next.scheme()
        );
        if AuthorityKey::from_url(&next) != AuthorityKey::from_url(current) {
            // http.extraHeader can carry arbitrary credentials. Drop them for
            // the rest of the fetch, including POSTs to the redirected base.
            self.extra_headers.clear();
            self.authorized = None;
        }
        Ok(next)
    }

    fn wrap_body(
        &self,
        response: http_client::Response,
    ) -> BufReader<FetchBudgetReader<HttpBodyReader>> {
        let reader = HttpBodyReader {
            inner: response.into_reader(),
            has_deadline: self.deadline.is_some(),
            interrupt: Arc::clone(&self.interrupt),
        };
        BufReader::new(FetchBudgetReader::new(reader, Arc::clone(&self.budget)))
    }

    fn send_with_deadline(
        &self,
        mut req: http_client::RequestBuilder,
        timeout: Option<std::time::Duration>,
        context: &'static str,
    ) -> Result<http_client::Response> {
        if let Some(timeout) = timeout {
            req = req.timeout(timeout);
        }
        match req.send() {
            Ok(response) => Ok(response),
            Err(err) => {
                // Socket timers (especially SO_RCVTIMEO on Windows) can fire a few milliseconds
                // before `Instant::now() >= deadline`; record the deadline expiry explicitly so
                // `Operation::finish` classifies it as `GitError::Timeout`.
                if timeout.is_some() && err.is_timeout() && !err.is_connect() {
                    self.interrupt.store(true, Ordering::Relaxed);
                }
                Err(err).context(context)
            }
        }
    }

    pub(super) fn get_info_refs(
        &mut self,
        version: Protocol,
    ) -> Result<BufReader<FetchBudgetReader<HttpBodyReader>>> {
        let mut current_url =
            Url::parse(&format!("{}/info/refs?service=git-upload-pack", self.effective_base_url))
                .context("Invalid Git HTTP repository URL")?;
        let allow_redirects = self.follow_redirects != FollowRedirects::None;
        let mut redirects = 0usize;
        let mut retried_auth = false;

        loop {
            let timeout = self.remaining_timeout()?;
            let current_authority = AuthorityKey::from_url(&current_url);
            let auth_header = self
                .authorized
                .as_ref()
                .filter(|(auth_key, _)| current_authority.as_ref() == Some(auth_key))
                .map(|(_, val)| val.clone());

            let mut req = self
                .client
                .get(current_url.clone())
                .header(ACCEPT, "application/x-git-upload-pack-advertisement")
                .header(PRAGMA, "no-cache");
            req = self.apply_common_headers(req, version, auth_header.as_ref());
            let response =
                self.send_with_deadline(req, timeout, "Git HTTP ref discovery request failed")?;
            let status = response.status();

            if status == StatusCode::UNAUTHORIZED
                && !retried_auth
                && let Some((user, pass)) = self.auth.credentials_for_url(current_url.as_str())
            {
                let header = Self::encode_basic_auth(user, pass)?;
                if let Some(key) = current_authority {
                    self.authorized = Some((key, header));
                }
                retried_auth = true;
                continue;
            }

            if status.is_redirection() {
                ensure!(allow_redirects, "Git HTTP redirect disabled ({status})");
                redirects += 1;
                ensure!(redirects <= MAX_REDIRECTS, "Too many Git HTTP redirects");
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .context("Git HTTP redirect missing Location header")?;
                current_url = self.redirect_target(&current_url, location)?;
                retried_auth = false;
                continue;
            }

            ensure!(status.is_success(), "Git HTTP ref discovery failed with status {status}");

            // Persist any redirected repository base URL for the subsequent upload-pack POST.
            let mut base = current_url.clone();
            base.set_query(None);
            base.set_fragment(None);
            let stripped = base
                .as_str()
                .trim_end_matches('/')
                .strip_suffix("/info/refs")
                .unwrap_or(base.as_str())
                .trim_end_matches('/');
            self.effective_base_url = stripped.to_owned();

            return Ok(self.wrap_body(response));
        }
    }

    pub(super) fn post_upload_pack(
        &mut self,
        version: Protocol,
        body: Vec<u8>,
    ) -> Result<BufReader<FetchBudgetReader<HttpBodyReader>>> {
        let mut current_url = Url::parse(&format!("{}/git-upload-pack", self.effective_base_url))
            .context("Invalid Git HTTP upload-pack URL")?;
        let allow_redirects = self.follow_redirects == FollowRedirects::All;
        let mut redirects = 0usize;
        let mut retried_auth = false;

        loop {
            let timeout = self.remaining_timeout()?;
            let current_authority = AuthorityKey::from_url(&current_url);
            let auth_header = self
                .authorized
                .as_ref()
                .filter(|(auth_key, _)| current_authority.as_ref() == Some(auth_key))
                .map(|(_, val)| val.clone());

            let mut req = self
                .client
                .post(current_url.clone())
                .header(CONTENT_TYPE, "application/x-git-upload-pack-request")
                .header(ACCEPT, "application/x-git-upload-pack-result")
                .body(body.clone());
            req = self.apply_common_headers(req, version, auth_header.as_ref());
            let response =
                self.send_with_deadline(req, timeout, "Git HTTP upload-pack request failed")?;
            let status = response.status();

            if status == StatusCode::UNAUTHORIZED
                && !retried_auth
                && let Some((user, pass)) = self.auth.credentials_for_url(current_url.as_str())
            {
                let header = Self::encode_basic_auth(user, pass)?;
                if let Some(key) = current_authority {
                    self.authorized = Some((key, header));
                }
                retried_auth = true;
                continue;
            }

            if status.is_redirection() {
                ensure!(allow_redirects, "Git HTTP upload-pack redirect disabled ({status})");
                redirects += 1;
                ensure!(redirects <= MAX_REDIRECTS, "Too many Git HTTP redirects");
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .context("Git HTTP redirect missing Location header")?;
                current_url = self.redirect_target(&current_url, location)?;
                retried_auth = false;
                continue;
            }

            ensure!(status.is_success(), "Git HTTP upload-pack failed with status {status}");
            return Ok(self.wrap_body(response));
        }
    }
}

//! Operator-configured OAuth2 authentication for fixed HTTP verification services.
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use kingfisher_rules::OAuth2Config;
use parking_lot::Mutex;

use super::{
    ValidationReason,
    http_client::{self, Client, HeaderName, HeaderValue, Url},
    http_validation::check_url_resolvable_sync,
    limits::{CancelSignal, ResourceTimeout, WaitAbort, run_with_timeout_and_cancel},
};

const DEFAULT_LIFETIME: u64 = 60;
const MAX_TOKEN_RESPONSE: usize = 64 * 1024;
const MAX_CACHED_CONFIGURATIONS: usize = 256;
type TokenEntries = HashMap<[u8; 32], TokenEntry>;

struct TokenEntry {
    slot: Arc<TokenSlot>,
    last_used: Instant,
}

/// In-memory tokens and failure backoff owned by one validation session.
/// Clones share state; credentials, tokens and provider errors never enter Debug or reports.
#[derive(Clone, Default)]
pub struct OAuth2TokenCache {
    entries: Arc<Mutex<TokenEntries>>,
    client: Arc<OnceLock<Client>>,
    client_no_timeouts: Arc<OnceLock<Client>>,
    internal_client: Arc<OnceLock<Client>>,
    internal_client_no_timeouts: Arc<OnceLock<Client>>,
    loopback_http_client: Arc<OnceLock<Client>>,
    loopback_http_client_no_timeouts: Arc<OnceLock<Client>>,
}

#[derive(Default)]
struct TokenState {
    in_flight: bool,
    token: Option<HeaderValue>,
    expires_at: Option<Instant>,
    retry_at: Option<Instant>,
    failures: u32,
}

struct TokenSlot {
    state: Mutex<TokenState>,
    condvar: parking_lot::Condvar,
}

impl Default for TokenSlot {
    fn default() -> Self {
        Self { state: Mutex::new(TokenState::default()), condvar: parking_lot::Condvar::new() }
    }
}

struct TokenSlotGuard<'a> {
    slot: &'a TokenSlot,
}

impl Drop for TokenSlotGuard<'_> {
    fn drop(&mut self) {
        self.slot.state.lock().in_flight = false;
        self.slot.condvar.notify_all();
    }
}

impl TokenSlot {
    fn acquire(
        self: &Arc<Self>,
        cancel: Option<&Arc<CancelSignal>>,
    ) -> Result<TokenSlotGuard<'_>, ValidationReason> {
        let _waiter = match cancel {
            Some(signal) => {
                let wake_slot = Arc::clone(self);
                match signal.register_wakeup(move || {
                    let _guard = wake_slot.state.lock();
                    wake_slot.condvar.notify_all();
                }) {
                    Some(guard) => Some(guard),
                    None => return Err(ValidationReason::RequestFailed),
                }
            }
            None => None,
        };
        let mut state = self.state.lock();
        while state.in_flight {
            if cancel.is_some_and(|c| c.is_cancelled()) {
                return Err(ValidationReason::RequestFailed);
            }
            self.condvar.wait(&mut state);
        }
        if cancel.is_some_and(|c| c.is_cancelled()) {
            return Err(ValidationReason::RequestFailed);
        }
        state.in_flight = true;
        Ok(TokenSlotGuard { slot: self })
    }
}

fn credential(
    value: &Option<String>,
    env: &Option<String>,
    required: bool,
) -> Result<Option<String>, ValidationReason> {
    let value = match (value, env) {
        (Some(value), None) => Some(value.clone()),
        (None, Some(name)) => {
            Some(std::env::var(name).map_err(|_| ValidationReason::InvalidConfiguration)?)
        }
        (None, None) if !required => None,
        _ => return Err(ValidationReason::InvalidConfiguration),
    };
    if value.as_ref().is_some_and(|v| v.is_empty() || v.contains("{{") || v == "[REDACTED]") {
        return Err(ValidationReason::InvalidConfiguration);
    }
    Ok(value)
}

/// OAuth credentials may only travel to explicit HTTPS origins. Loopback HTTP
/// is available for local verification services when internal IPs are permitted.
pub(crate) fn fixed_url(raw: &str, allow_internal_ips: bool) -> Result<Url, ValidationReason> {
    let url = Url::parse(raw).map_err(|_| ValidationReason::InvalidConfiguration)?;
    let loopback = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if url.host_str().is_none_or(|host| host.contains(['{', '}', '%']))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || (url.scheme() == "http" && loopback && allow_internal_ips))
    {
        return Err(ValidationReason::InvalidConfiguration);
    }
    Ok(url)
}

// Both token and verifier requests use strict TLS and no redirects. The HTTP
// exception is only for explicitly permitted loopback services (see fixed_url):
// never send their plaintext passwords or bearer tokens via an ambient proxy.
// HTTPS keeps the operator's ordinary environment proxy/NO_PROXY policy.
fn transport_builder(
    builder: http_client::ClientBuilder,
    loopback_http: bool,
    allow_internal_ips: bool,
) -> http_client::ClientBuilder {
    use super::limits::ResourceConnectTimeout;

    let mut builder = builder
        .redirect(http_client::redirect::Policy::none())
        .resource_connect_timeout(Duration::from_secs(5));
    if loopback_http {
        builder = builder.no_proxy();
    } else if !allow_internal_ips {
        builder = builder.dns_resolver(Arc::new(super::SsrfSafeResolver::new(false)));
    }
    builder
}

impl OAuth2TokenCache {
    fn transport(&self, url: &Url, allow_internal_ips: bool) -> Result<Client, ValidationReason> {
        // Callers have already checked fixed_url, so HTTP here is loopback-only.
        let loopback_http = url.scheme() == "http";
        let no_timeouts = super::limits::NetworkLimits::current().no_timeouts;
        let slot = match (loopback_http, allow_internal_ips, no_timeouts) {
            (true, _, true) => &self.loopback_http_client_no_timeouts,
            (true, _, false) => &self.loopback_http_client,
            (false, true, true) => &self.internal_client_no_timeouts,
            (false, true, false) => &self.internal_client,
            (false, false, true) => &self.client_no_timeouts,
            (false, false, false) => &self.client,
        };
        if slot.get().is_none() {
            let client = transport_builder(Client::builder(), loopback_http, allow_internal_ips)
                .build()
                .map_err(|_| ValidationReason::InvalidConfiguration)?;
            let _ = slot.set(client);
        }
        Ok(slot.get().expect("initialized OAuth2 transport").clone())
    }

    fn state(&self, key: [u8; 32]) -> Arc<TokenSlot> {
        let mut entries = self.entries.lock();
        let now = Instant::now();
        if entries.len() >= MAX_CACHED_CONFIGURATIONS && !entries.contains_key(&key) {
            // Reclaim expired idle entries before evicting a still-useful token or
            // cooldown. Never remove a state held by an exchange or its waiters:
            // doing so would permit a second exchange for the same credentials.
            entries.retain(|_, entry| {
                Arc::strong_count(&entry.slot) > 1
                    || entry.slot.state.try_lock().is_none_or(|state| {
                        state.in_flight
                            || state.expires_at.is_some_and(|until| now < until)
                            || state.retry_at.is_some_and(|until| now < until)
                    })
            });
            while entries.len() >= MAX_CACHED_CONFIGURATIONS {
                let oldest = entries
                    .iter()
                    .filter(|(_, entry)| Arc::strong_count(&entry.slot) == 1)
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(key, _)| *key);
                let Some(oldest) = oldest else {
                    // Active configurations may temporarily exceed the retention
                    // bound; a later insertion reclaims them once they are idle.
                    break;
                };
                entries.remove(&oldest);
            }
        }
        let entry = entries
            .entry(key)
            .or_insert_with(|| TokenEntry { slot: Arc::default(), last_used: now });
        entry.last_used = now;
        entry.slot.clone()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn header(
        &self,
        config: &OAuth2Config,
        verifier_template: &str,
        verifier: &Url,
        timeout: Duration,
        allow_internal_ips: bool,
        http_request_gate: Option<&dyn super::engine::HttpRequestGate>,
        cancel: Option<&Arc<CancelSignal>>,
    ) -> Result<(HeaderName, HeaderValue, Client), ValidationReason> {
        let configured = fixed_url(verifier_template, allow_internal_ips)?;
        if configured.origin() != verifier.origin() {
            return Err(ValidationReason::TargetBlocked);
        }
        let token_url = fixed_url(&config.token_endpoint, allow_internal_ips)?;
        let name = HeaderName::from_bytes(config.token_header.as_bytes())
            .map_err(|_| ValidationReason::InvalidConfiguration)?;
        if matches!(
            name.as_str(),
            "host"
                | "user-agent"
                | "accept"
                | "accept-language"
                | "accept-encoding"
                | "content-length"
                | "content-type"
                | "connection"
                | "transfer-encoding"
                | "cookie"
                | "proxy-authorization"
        ) {
            return Err(ValidationReason::InvalidConfiguration);
        }
        let ropc = &config.ropc;
        let username = credential(&ropc.username, &ropc.username_env, true)?.unwrap();
        let password = credential(&ropc.password, &ropc.password_env, true)?.unwrap();
        let client_secret = credential(&ropc.client_secret, &ropc.client_secret_env, false)?;
        if ropc.client_id.is_empty() || ropc.client_id.contains("{{") {
            return Err(ValidationReason::InvalidConfiguration);
        }
        let mut form = vec![
            ("grant_type", "password".to_string()),
            ("username", username),
            ("password", password),
            ("client_id", ropc.client_id.clone()),
        ];
        if let Some(secret) = client_secret {
            form.push(("client_secret", secret));
        }
        if let Some(scope) = &ropc.scope {
            form.push(("scope", scope.clone()));
        }

        let mut key_buf = Vec::with_capacity(256);
        let push_field = |buf: &mut Vec<u8>, bytes: &[u8]| {
            buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(bytes);
        };
        push_field(&mut key_buf, token_url.as_str().as_bytes());
        push_field(&mut key_buf, verifier.origin().ascii_serialization().as_bytes());
        push_field(&mut key_buf, config.token_header.as_bytes());
        key_buf.extend_from_slice(&(form.len() as u64).to_le_bytes());
        for (k, v) in &form {
            push_field(&mut key_buf, k.as_bytes());
            push_field(&mut key_buf, v.as_bytes());
        }
        key_buf.push(u8::from(allow_internal_ips));
        let key: [u8; 32] = super::crypto_hash::sha256(&key_buf);
        let slot = self.state(key);
        // Hold this slot through the exchange: siblings wait for its result, not
        // the provisional cooldown. Dropping a waiter cannot cancel its owner;
        // dropping the owner releases the slot and retains retry-storm protection.
        let _slot_guard = slot.acquire(cancel)?;
        // Select independently: a local token service may authenticate a remote
        // HTTPS verifier, or vice versa. Injected clients/use_lax_tls do not apply.
        let client = self.transport(verifier, allow_internal_ips)?;
        let token_client = self.transport(&token_url, allow_internal_ips)?;
        let backoff = {
            let mut state = slot.state.lock();
            let now = Instant::now();
            if state.expires_at.is_some_and(|until| now < until)
                && let Some(token) = &state.token
            {
                return Ok((name, token.clone(), client));
            }
            if state.retry_at.is_some_and(|until| now < until) {
                return Err(ValidationReason::RequestFailed);
            }
            // Set a cooldown before I/O so cancellation also cannot cause a retry storm.
            let backoff = Duration::from_secs(1 << state.failures.min(6));
            state.retry_at = Some(now + backoff);
            state.failures = state.failures.saturating_add(1);
            backoff
        };
        let started = Instant::now();
        check_url_resolvable_sync(&token_url, allow_internal_ips).map_err(|_| {
            slot.state.lock().retry_at = Some(Instant::now() + backoff);
            ValidationReason::TargetBlocked
        })?;
        if let Some(gate) = http_request_gate
            && !gate.wait_sync_until(None)
        {
            return Err(ValidationReason::DeadlineExceeded);
        }
        let exchanged = run_with_timeout_and_cancel(None, cancel, move || {
            let mut response =
                token_client.post(token_url).form(&form).resource_timeout(timeout).send().map_err(
                    |err| {
                        if super::error_contains_ssrf_block(&err) {
                            ValidationReason::TargetBlocked
                        } else {
                            ValidationReason::RequestFailed
                        }
                    },
                )?;
            if !response.status().is_success() {
                return Err(ValidationReason::RequestFailed);
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().map_err(|_| ValidationReason::RequestFailed)? {
                if body.len().saturating_add(chunk.len()) > MAX_TOKEN_RESPONSE {
                    return Err(ValidationReason::ResponseTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            let value: serde_json::Value =
                serde_json::from_slice(&body).map_err(|_| ValidationReason::RequestFailed)?;
            let obj = value.as_object().ok_or(ValidationReason::RequestFailed)?;
            let access_token = obj
                .get("access_token")
                .and_then(serde_json::Value::as_str)
                .ok_or(ValidationReason::RequestFailed)?;
            let token_type = obj
                .get("token_type")
                .and_then(serde_json::Value::as_str)
                .ok_or(ValidationReason::RequestFailed)?;
            let expires_in = match obj.get("expires_in") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => Some(v.as_u64().ok_or(ValidationReason::RequestFailed)?),
            };
            if !token_type.eq_ignore_ascii_case("bearer") || access_token.is_empty() {
                return Err(ValidationReason::RequestFailed);
            }
            let mut header = HeaderValue::from_str(&format!("Bearer {access_token}"))
                .map_err(|_| ValidationReason::RequestFailed)?;
            header.set_sensitive(true);
            let lifetime = expires_in.unwrap_or(DEFAULT_LIFETIME).min(86400);
            Ok((header, lifetime))
        });
        let (header, lifetime) = match exchanged {
            Ok(Ok(token)) => token,
            Ok(Err(reason)) => {
                slot.state.lock().retry_at = Some(Instant::now() + backoff);
                return Err(reason);
            }
            Err(WaitAbort::Cancelled) => {
                // Keep provisional retry_at intact and release _slot_guard immediately.
                return Err(ValidationReason::RequestFailed);
            }
            Err(WaitAbort::TimedOut) => {
                slot.state.lock().retry_at = Some(Instant::now() + backoff);
                return Err(ValidationReason::DeadlineExceeded);
            }
        };
        // Refresh a little early; measure from before the exchange, not after it.
        let mut state = slot.state.lock();
        state.expires_at =
            Some(started + Duration::from_secs(lifetime.saturating_sub((lifetime / 10).min(30))));
        state.token = Some(header.clone());
        state.retry_at = None;
        state.failures = 0;
        Ok((name, header, client))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_loopback_http_transport_bypasses_configured_proxies() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Server(tokio::task::JoinHandle<()>);
        impl Drop for Server {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        async fn serve(body: &'static str, hits: Arc<AtomicUsize>) -> (String, Server) {
            let app = axum::Router::new().fallback(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                async move { body }
            });
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            (url, Server(task))
        }

        let target_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let (target, _target) = serve("direct", target_hits.clone()).await;
        let (proxy, _proxy) = serve("proxied", proxy_hits.clone()).await;
        for loopback_http in [true, false] {
            // Inject a proxy rather than mutate process-wide environment variables.
            // The false branch is the HTTPS transport's ordinary proxy policy;
            // use an HTTP probe so this test does not need TLS certificates.
            let client = transport_builder(
                Client::builder().proxy(http_client::Proxy::all(&proxy).unwrap()),
                loopback_http,
                true,
            )
            .build()
            .unwrap();
            let target_url = target.clone();
            let body = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    client.get(&target_url).send().unwrap().text().unwrap()
                }),
            )
            .await
            .expect("transport probe must finish")
            .unwrap();
            assert_eq!(body, if loopback_http { "direct" } else { "proxied" });
        }
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
    }

    fn key(index: usize) -> [u8; 32] {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&(index as u64).to_be_bytes());
        key
    }

    fn full_cache() -> OAuth2TokenCache {
        let cache = OAuth2TokenCache::default();
        let now = Instant::now();
        for index in 0..MAX_CACHED_CONFIGURATIONS {
            cache.entries.lock().insert(
                key(index),
                TokenEntry {
                    slot: Arc::new(TokenSlot {
                        state: Mutex::new(TokenState {
                            token: Some(HeaderValue::from_static("Bearer test-token")),
                            expires_at: Some(now + Duration::from_secs(3600)),
                            ..Default::default()
                        }),
                        condvar: parking_lot::Condvar::new(),
                    }),
                    last_used: now + Duration::from_millis(index as u64),
                },
            );
        }
        cache
    }

    #[test]
    fn cache_pressure_reclaims_expired_entries_before_live_tokens_or_cooldowns() {
        let cache = full_cache();
        let entries = cache.entries.lock();
        entries[&key(1)].slot.state.lock().expires_at = Some(Instant::now());
        let mut cooldown = entries[&key(2)].slot.state.lock();
        cooldown.token = None;
        cooldown.expires_at = None;
        cooldown.retry_at = Some(Instant::now() + Duration::from_secs(60));
        drop(cooldown);
        drop(entries);

        let _new = cache.state(key(MAX_CACHED_CONFIGURATIONS));
        let entries = cache.entries.lock();
        assert_eq!(entries.len(), MAX_CACHED_CONFIGURATIONS);
        assert!(entries.contains_key(&key(0)), "oldest live token should survive");
        assert!(!entries.contains_key(&key(1)));
        assert!(entries.contains_key(&key(2)), "failure cooldown should survive");
    }

    #[test]
    fn cache_pressure_evicts_only_the_least_recently_used_idle_entry() {
        let cache = full_cache();
        let active = cache.state(key(0));
        cache.entries.lock().get_mut(&key(0)).unwrap().last_used =
            Instant::now() - Duration::from_secs(1);
        // An expired state still belongs to the in-flight exchange/waiters.
        active.state.lock().expires_at = None;
        let recently_used = cache.state(key(1));
        cache.entries.lock().get_mut(&key(1)).unwrap().last_used =
            Instant::now() + Duration::from_secs(60);
        drop(recently_used);

        let _new = cache.state(key(MAX_CACHED_CONFIGURATIONS));
        assert!(Arc::ptr_eq(&active, &cache.state(key(0))));
        let entries = cache.entries.lock();
        assert_eq!(entries.len(), MAX_CACHED_CONFIGURATIONS);
        assert!(entries.contains_key(&key(1)), "recently used entry should survive");
        assert!(!entries.contains_key(&key(2)), "oldest idle entry should be evicted");
        assert!(entries.contains_key(&key(3)), "do not clear unrelated live entries");
    }

    #[test]
    fn cache_pressure_preserves_all_active_states_and_later_reclaims_idle_overflow() {
        let cache = full_cache();
        let mut active = Vec::new();
        for index in 0..MAX_CACHED_CONFIGURATIONS {
            active.push(cache.state(key(index)));
        }
        let overflow = cache.state(key(MAX_CACHED_CONFIGURATIONS));
        assert_eq!(cache.entries.lock().len(), MAX_CACHED_CONFIGURATIONS + 1);
        for (index, state) in active.iter().enumerate() {
            assert!(Arc::ptr_eq(state, &cache.state(key(index))));
        }
        drop(active);
        let _new = cache.state(key(MAX_CACHED_CONFIGURATIONS + 1));
        assert_eq!(cache.entries.lock().len(), MAX_CACHED_CONFIGURATIONS);
        assert!(Arc::ptr_eq(&overflow, &cache.state(key(MAX_CACHED_CONFIGURATIONS))));
    }
}

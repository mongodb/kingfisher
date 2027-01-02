use std::collections::HashMap;
use std::error::Error as StdError;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use super::http_client::{self, Url};
use super::limits::{OwnedSyncSemaphorePermit, SyncSemaphore};

/// Default maximum concurrent validation requests targeting the same `(host, port)`.
pub const DEFAULT_PER_HOST_CONCURRENCY: usize = 8;

/// Consecutive transport-level connect failures before fast-failing a host.
const DEFAULT_DEAD_HOST_THRESHOLD: u8 = 3;

/// Cooldown window during which a tripped dead host fast-fails without retrying.
const DEFAULT_DEAD_HOST_COOLDOWN: Duration = Duration::from_secs(60);

/// Hard upper bound on tracked hosts to keep scan memory bounded.
const MAX_TRACKED_HOSTS: usize = 4096;

/// RAII permit bounding concurrent requests targeting one `(host, port)`.
#[derive(Debug)]
pub struct HostPermit {
    _permit: OwnedSyncSemaphorePermit,
}

/// Typed marker for pre-handshake TCP connect failures (connection refused,
/// unreachable, connect timeout). Used by database and raw validators so
/// `HostScheduler` only trips its dead-host circuit breaker on genuine
/// transport connect failures rather than TLS or post-connect timeouts.
#[derive(Debug)]
pub(crate) struct TcpConnectError(pub(crate) String);

impl std::fmt::Display for TcpConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TcpConnectError {}

#[derive(Debug, Clone, Copy)]
struct HostHealth {
    consecutive_failures: u8,
    tripped_until: Option<Instant>,
}

/// Scan- or batch-scoped per-host concurrency limiter and dead-host circuit breaker.
///
/// Created per CLI scan or SDK batch and dropped when validation ends so no
/// host health state leaks across independent scans or tests.
#[derive(Debug)]
pub struct HostScheduler {
    per_host_limit: usize,
    dead_host_threshold: u8,
    dead_host_cooldown: Duration,
    skip_loopback_breaker: bool,
    max_tracked_hosts: usize,
    semaphores: Mutex<HashMap<(String, u16), Arc<SyncSemaphore>>>,
    health: Mutex<HashMap<(String, u16), HostHealth>>,
}

impl Default for HostScheduler {
    fn default() -> Self {
        Self::new()
    }
}

/// Returned by [`HostScheduler::acquire_if_healthy`] and
/// [`HostScheduler::acquire_host_port_if_healthy`] when a concurrency permit
/// cannot be granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostAcquireError {
    /// The host's dead-host circuit breaker is open before or while waiting
    /// for a concurrency permit.
    Unhealthy,
    /// The bounded tracked-host semaphore table is saturated with active hosts
    /// and cannot enforce per-host throttling for a new host right now.
    LimitUnavailable,
}

impl HostAcquireError {
    /// Concise human-readable reason for skipping validation.
    pub(crate) fn skip_reason(self) -> &'static str {
        match self {
            Self::Unhealthy => "host circuit breaker is open",
            Self::LimitUnavailable => "per-host concurrency limiter capacity reached",
        }
    }
}

impl std::fmt::Display for HostAcquireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.skip_reason())
    }
}

impl StdError for HostAcquireError {}

/// Outcome of a bounded per-host permit acquisition attempt.
#[derive(Debug)]
pub enum HostAcquireOutcome {
    /// Permit acquired (or host key not applicable).
    Acquired(Option<HostPermit>),
    /// Host skipped due to open circuit breaker or saturated host table.
    Skipped(HostAcquireError),
    /// Deadline expired while waiting for a concurrency permit.
    TimedOut,
}

impl HostScheduler {
    /// Create a scheduler with production defaults.
    pub fn new() -> Self {
        Self::with_per_host_limit(DEFAULT_PER_HOST_CONCURRENCY)
    }

    /// Create a scheduler with an explicit per-host concurrency cap.
    pub fn with_per_host_limit(per_host_limit: usize) -> Self {
        Self {
            per_host_limit: per_host_limit.max(1),
            dead_host_threshold: DEFAULT_DEAD_HOST_THRESHOLD,
            dead_host_cooldown: DEFAULT_DEAD_HOST_COOLDOWN,
            skip_loopback_breaker: true,
            max_tracked_hosts: MAX_TRACKED_HOSTS,
            semaphores: Mutex::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        per_host_limit: usize,
        dead_host_threshold: u8,
        dead_host_cooldown: Duration,
    ) -> Self {
        Self::for_test_with_capacity(
            per_host_limit,
            dead_host_threshold,
            dead_host_cooldown,
            MAX_TRACKED_HOSTS,
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_capacity(
        per_host_limit: usize,
        dead_host_threshold: u8,
        dead_host_cooldown: Duration,
        max_tracked_hosts: usize,
    ) -> Self {
        Self {
            per_host_limit: per_host_limit.max(1),
            dead_host_threshold: dead_host_threshold.max(1),
            dead_host_cooldown,
            skip_loopback_breaker: false,
            max_tracked_hosts: max_tracked_hosts.max(1),
            semaphores: Mutex::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
        }
    }

    /// Return `true` if `url`'s host is allowed to be contacted, or `false` if
    /// its dead-host circuit breaker is currently open.
    pub fn check_host(&self, url: &Url) -> bool {
        let Some(key) = host_key(url) else {
            return true;
        };
        self.check_key(&key)
    }

    /// Return `true` if `(host, port)` is allowed to be contacted, or `false`
    /// if its dead-host circuit breaker is currently open.
    pub fn check_host_port(&self, host: &str, port: u16) -> bool {
        let Some(key) = host_key_from_parts(host, port) else {
            return true;
        };
        self.check_key(&key)
    }

    fn check_key(&self, key: &(String, u16)) -> bool {
        if self.skip_loopback_breaker && is_loopback_host(&key.0) {
            return true;
        }
        let now = Instant::now();
        let mut health = self.health.lock();
        let Some(state) = health.get_mut(key) else {
            return true;
        };
        match state.tripped_until {
            Some(until) if now < until => false,
            Some(_) => {
                // Cooldown elapsed: allow a fresh probe and reset streak.
                health.remove(key);
                true
            }
            None => true,
        }
    }

    /// Acquire a per-host concurrency permit for `url`.
    #[cfg(test)]
    pub fn acquire_host(&self, url: &Url) -> Result<Option<HostPermit>, HostAcquireError> {
        let Some(key) = host_key(url) else {
            return Ok(None);
        };
        self.acquire_key(key).map(Some)
    }

    #[cfg(test)]
    fn try_acquire_key_for(
        &self,
        key: (String, u16),
        timeout: Duration,
    ) -> Result<Option<HostPermit>, HostAcquireError> {
        let semaphore = self.get_or_insert_semaphore(key)?;
        Ok(semaphore
            .try_acquire_owned_until(Instant::now() + timeout)
            .map(|permit| HostPermit { _permit: permit }))
    }

    fn get_or_insert_semaphore(
        &self,
        key: (String, u16),
    ) -> Result<Arc<SyncSemaphore>, HostAcquireError> {
        let mut map = self.semaphores.lock();
        if let Some(sem) = map.get(&key) {
            return Ok(Arc::clone(sem));
        }
        if map.len() >= self.max_tracked_hosts {
            let limit = self.per_host_limit;
            map.retain(|_, sem| Arc::strong_count(sem) > 1 || sem.available_permits() < limit);
        }
        if map.len() >= self.max_tracked_hosts {
            return Err(HostAcquireError::LimitUnavailable);
        }
        let sem = Arc::new(SyncSemaphore::new(self.per_host_limit));
        map.insert(key, Arc::clone(&sem));
        Ok(sem)
    }

    fn acquire_key(&self, key: (String, u16)) -> Result<HostPermit, HostAcquireError> {
        let semaphore = self.get_or_insert_semaphore(key)?;
        Ok(HostPermit { _permit: semaphore.acquire_owned() })
    }

    /// Acquire a per-host concurrency permit if the host remains healthy both
    /// before and immediately after waiting in the queue.
    ///
    /// Returns `Err(HostAcquireError::Unhealthy)` when the dead-host breaker is
    /// tripped, or `Err(HostAcquireError::LimitUnavailable)` when the tracked
    /// host table is saturated with active hosts so throttling cannot be
    /// enforced for a new host.
    pub fn acquire_if_healthy(&self, url: &Url) -> Result<Option<HostPermit>, HostAcquireError> {
        let Some(key) = host_key(url) else {
            return Ok(None);
        };
        self.acquire_key_if_healthy(key).map(Some)
    }

    /// Acquire a per-host concurrency permit for `(host, port)` if it remains
    /// healthy both before and immediately after waiting in the queue.
    pub fn acquire_host_port_if_healthy(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Option<HostPermit>, HostAcquireError> {
        let Some(key) = host_key_from_parts(host, port) else {
            return Ok(None);
        };
        self.acquire_key_if_healthy(key).map(Some)
    }

    /// Acquire a per-host concurrency permit for `(host, port)` bounded by an
    /// optional `deadline`, checking health before and after waiting.
    pub fn acquire_host_port_if_healthy_until(
        &self,
        host: &str,
        port: u16,
        deadline: Option<Instant>,
    ) -> HostAcquireOutcome {
        let Some(key) = host_key_from_parts(host, port) else {
            return HostAcquireOutcome::Acquired(None);
        };
        if !self.check_key(&key) {
            return HostAcquireOutcome::Skipped(HostAcquireError::Unhealthy);
        }
        let semaphore = match self.get_or_insert_semaphore(key.clone()) {
            Ok(sem) => sem,
            Err(err) => return HostAcquireOutcome::Skipped(err),
        };
        let permit = match deadline {
            Some(deadline) => match semaphore.try_acquire_owned_until(deadline) {
                Some(permit) => HostPermit { _permit: permit },
                None => return HostAcquireOutcome::TimedOut,
            },
            None => HostPermit { _permit: semaphore.acquire_owned() },
        };
        if !self.check_key(&key) {
            drop(permit);
            return HostAcquireOutcome::Skipped(HostAcquireError::Unhealthy);
        }
        HostAcquireOutcome::Acquired(Some(permit))
    }

    fn acquire_key_if_healthy(&self, key: (String, u16)) -> Result<HostPermit, HostAcquireError> {
        if !self.check_key(&key) {
            return Err(HostAcquireError::Unhealthy);
        }
        let permit = self.acquire_key(key.clone())?;
        if !self.check_key(&key) {
            drop(permit);
            return Err(HostAcquireError::Unhealthy);
        }
        Ok(permit)
    }

    /// Record that the host responded (any HTTP status), clearing any failure streak.
    pub fn record_success(&self, url: &Url) {
        let Some(key) = host_key(url) else {
            return;
        };
        self.record_key_success(&key);
    }

    /// Record that `(host, port)` answered at the application/protocol level,
    /// clearing any consecutive connect-failure streak.
    pub fn record_host_port_success(&self, host: &str, port: u16) {
        let Some(key) = host_key_from_parts(host, port) else {
            return;
        };
        self.record_key_success(&key);
    }

    fn record_key_success(&self, key: &(String, u16)) {
        let mut health = self.health.lock();
        health.remove(key);
    }

    /// Record an HTTP client error. Only transport-level connect failures (never
    /// TLS certificate mismatches, SSRF blocks, or response read timeouts)
    /// count toward tripping the dead-host circuit breaker.
    pub fn record_http_error(&self, url: &Url, error: &http_client::Error) {
        if !is_transport_connect_failure(error) {
            return;
        }
        self.record_connect_failure(url);
    }

    /// Record a transport-level connect failure for `url`.
    pub(crate) fn record_connect_failure(&self, url: &Url) {
        let Some(key) = host_key(url) else {
            return;
        };
        self.record_key_connect_failure(key);
    }

    /// Record a transport-level connect failure for `(host, port)`.
    pub(crate) fn record_host_port_connect_failure(&self, host: &str, port: u16) {
        let Some(key) = host_key_from_parts(host, port) else {
            return;
        };
        self.record_key_connect_failure(key);
    }

    fn record_key_connect_failure(&self, key: (String, u16)) {
        if self.skip_loopback_breaker && is_loopback_host(&key.0) {
            return;
        }
        let now = Instant::now();
        let mut health = self.health.lock();
        if health.len() >= MAX_TRACKED_HOSTS && !health.contains_key(&key) {
            health.retain(|_, state| state.tripped_until.is_some_and(|until| now < until));
            if health.len() >= MAX_TRACKED_HOSTS {
                return;
            }
        }
        let entry = health
            .entry(key)
            .or_insert(HostHealth { consecutive_failures: 0, tripped_until: None });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= self.dead_host_threshold {
            entry.tripped_until = Some(now + self.dead_host_cooldown);
        }
    }
}

fn host_key(url: &Url) -> Option<(String, u16)> {
    let raw_host = url.host_str()?;
    let port = url.port_or_known_default().unwrap_or(if url.scheme() == "http" { 80 } else { 443 });
    host_key_from_parts(raw_host, port)
}

fn host_key_from_parts(raw_host: &str, port: u16) -> Option<(String, u16)> {
    let trimmed = raw_host.trim();
    let host = trimmed.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(trimmed);
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Returns `true` when `error`'s causal chain indicates a TLS/certificate
/// failure (skipping the outer `http_client::Error` display string, which embeds
/// the request URL and could falsely match hostnames containing `"ssl"`/`"tls"`).
pub(crate) fn is_tls_error(error: &http_client::Error) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = error.source();
    while let Some(err) = current {
        if err.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && inner.downcast_ref::<rustls::Error>().is_some()
        {
            return true;
        }
        let msg = err.to_string().to_ascii_lowercase();
        if msg.contains("certificate")
            || msg.contains("tls")
            || msg.contains("handshake")
            || msg.contains("ssl")
        {
            return true;
        }
        current = err.source();
    }
    false
}

/// Returns `true` for transport-level connect failures (connection refused,
/// unreachable host/network, connect timeout, DNS lookup failure), and `false`
/// for SSRF blocks, TLS/certificate errors, or post-connect read timeouts.
pub(crate) fn is_transport_connect_failure(error: &http_client::Error) -> bool {
    if super::http_validation::error_contains_ssrf_block(error) {
        return false;
    }
    if !error.is_connect() {
        return false;
    }
    !is_tls_error(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_transport_connect_failure_ignores_tls_keywords_in_url() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let client = http_client::Client::builder()
            .no_proxy()
            .resolve(
                "api-ssl.example.invalid",
                std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, closed_port)),
            )
            .build()
            .unwrap();
        let err = client
            .get(format!("http://api-ssl.example.invalid:{closed_port}/tls/certificate/handshake"))
            .send()
            .expect_err("connection to closed port must fail");
        assert!(
            is_transport_connect_failure(&err),
            "URL containing ssl/tls/certificate/handshake must not suppress transport connect classification: {err:?}"
        );
    }

    #[test]
    fn acquire_if_healthy_rejects_queued_waiters_after_breaker_trips() {
        let scheduler = Arc::new(HostScheduler::for_test(1, 2, Duration::from_secs(60)));
        let url = Url::parse("https://dead.example.invalid/check").unwrap();

        let p1 = scheduler.acquire_if_healthy(&url).unwrap().unwrap();
        let waiter_scheduler = Arc::clone(&scheduler);
        let waiter_url = url.clone();
        let waiter = std::thread::spawn(move || waiter_scheduler.acquire_if_healthy(&waiter_url));
        std::thread::sleep(Duration::from_millis(20));

        scheduler.record_connect_failure(&url);
        scheduler.record_connect_failure(&url);
        assert!(!scheduler.check_host(&url));
        drop(p1);

        let result = waiter.join().unwrap();
        assert!(result.is_err(), "queued waiter must fast-fail once breaker trips");
    }

    #[test]
    fn dead_host_breaker_trips_and_recovers_after_cooldown() {
        let scheduler = HostScheduler::for_test(4, 3, Duration::from_millis(50));
        let url = Url::parse("http://127.0.0.1:9999/verify").unwrap();

        assert!(scheduler.check_host(&url));
        scheduler.record_connect_failure(&url);
        assert!(scheduler.check_host(&url));
        scheduler.record_connect_failure(&url);
        assert!(scheduler.check_host(&url));
        scheduler.record_connect_failure(&url);
        assert!(!scheduler.check_host(&url), "3rd failure should trip breaker");

        std::thread::sleep(Duration::from_millis(60));
        assert!(scheduler.check_host(&url), "breaker should reset after cooldown");
    }

    #[test]
    fn success_resets_consecutive_failure_streak() {
        let scheduler = HostScheduler::for_test(4, 3, Duration::from_secs(60));
        let url = Url::parse("https://api.example.com/v1").unwrap();

        scheduler.record_connect_failure(&url);
        scheduler.record_connect_failure(&url);
        scheduler.record_success(&url);
        scheduler.record_connect_failure(&url);
        scheduler.record_connect_failure(&url);
        assert!(scheduler.check_host(&url), "success should have reset streak");
    }

    #[test]
    fn default_scheduler_does_not_trip_loopback() {
        let scheduler = HostScheduler::new();
        let url = Url::parse("http://127.0.0.1:12345/test").unwrap();

        for _ in 0..10 {
            scheduler.record_connect_failure(&url);
        }
        assert!(scheduler.check_host(&url));
    }

    #[test]
    fn per_host_semaphore_caps_concurrency() {
        let scheduler = Arc::new(HostScheduler::with_per_host_limit(2));
        let url = Url::parse("https://api.example.com/v1").unwrap();
        let key = host_key(&url).unwrap();

        let p1 = scheduler.acquire_host(&url).unwrap().unwrap();
        let p2 = scheduler.acquire_host(&url).unwrap().unwrap();
        assert!(
            scheduler
                .try_acquire_key_for(key.clone(), Duration::from_millis(30))
                .unwrap()
                .is_none(),
            "3rd concurrent acquisition for same host should wait"
        );
        // Distinct host is unaffected.
        let other = Url::parse("https://other.example.com/v1").unwrap();
        let _p_other = scheduler
            .try_acquire_key_for(host_key(&other).unwrap(), Duration::from_millis(30))
            .unwrap()
            .expect("distinct host should not block");
        drop(p1);
        let _p3 = scheduler
            .try_acquire_key_for(key, Duration::from_millis(30))
            .unwrap()
            .expect("releasing a permit should unblock waiter");
        drop(p2);
    }

    #[test]
    fn saturated_host_map_returns_limit_unavailable_instead_of_unbounded_none() {
        let scheduler = HostScheduler::for_test_with_capacity(2, 3, Duration::from_secs(60), 2);
        let url1 = Url::parse("https://host1.example.com/check").unwrap();
        let url2 = Url::parse("https://host2.example.com/check").unwrap();
        let url3 = Url::parse("https://host3.example.com/check").unwrap();

        let p1 = scheduler.acquire_if_healthy(&url1).unwrap().unwrap();
        let _p2 = scheduler.acquire_if_healthy(&url2).unwrap().unwrap();

        // New host must NOT receive Ok(None) while the table is saturated.
        assert_eq!(
            scheduler.acquire_if_healthy(&url3).unwrap_err(),
            HostAcquireError::LimitUnavailable
        );
        assert_eq!(
            scheduler.acquire_host_port_if_healthy("host3.example.com", 5432).unwrap_err(),
            HostAcquireError::LimitUnavailable
        );

        // Existing tracked host can still acquire a remaining permit.
        let _p1_second = scheduler.acquire_if_healthy(&url1).unwrap().unwrap();

        // Dropping all active permits for host1 makes its slot reclaimable on prune.
        drop(p1);
        drop(_p1_second);
        let _p3 = scheduler
            .acquire_if_healthy(&url3)
            .expect("idle entry should be pruned once permits drop")
            .expect("new host must receive a real permit");
    }

    #[test]
    fn host_port_api_normalizes_keys_and_isolates_ports() {
        let scheduler = Arc::new(HostScheduler::for_test(1, 2, Duration::from_secs(60)));

        // Different spellings of the same host+port share both permit and breaker state.
        let p1 =
            scheduler.acquire_host_port_if_healthy("DB.EXAMPLE.INVALID.", 5432).unwrap().unwrap();
        assert!(
            scheduler
                .try_acquire_key_for(
                    host_key_from_parts("db.example.invalid", 5432).unwrap(),
                    Duration::from_millis(30),
                )
                .unwrap()
                .is_none(),
            "same normalized (host, port) must share the per-host permit"
        );
        // Different port on the same host has its own permit and health state.
        let _p_other_port = scheduler
            .try_acquire_key_for(
                host_key_from_parts("db.example.invalid", 3306).unwrap(),
                Duration::from_millis(30),
            )
            .unwrap()
            .expect("distinct port must not share semaphore");

        scheduler.record_host_port_connect_failure("DB.EXAMPLE.INVALID.", 5432);
        scheduler.record_host_port_connect_failure("db.example.invalid", 5432);
        assert!(!scheduler.check_host_port("db.example.invalid", 5432));
        assert!(
            scheduler.check_host_port("db.example.invalid", 3306),
            "tripping port 5432 must not trip port 3306"
        );
        drop(p1);
        assert!(
            scheduler.acquire_host_port_if_healthy("db.example.invalid", 5432).is_err(),
            "tripped (host, port) must reject new acquisitions"
        );

        // IPv6 bracket normalization.
        scheduler.record_host_port_connect_failure("[2001:db8::1]", 27017);
        scheduler.record_host_port_connect_failure("2001:db8::1", 27017);
        assert!(!scheduler.check_host_port("2001:db8::1", 27017));
        scheduler.record_host_port_success("[2001:db8::1]", 27017);
        assert!(scheduler.check_host_port("2001:db8::1", 27017));
    }
}

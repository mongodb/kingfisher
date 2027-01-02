//! Shared execution for already-resolved rule inputs.
use super::http_client::{self, Client, HeaderMap, StatusCode, Url, header};
use super::http_validation::build_request_builder_with_budget;
use super::{ValidationReason, ValidationResult};
use super::{check_url_resolvable_sync, validate_response, with_request_template_globals};
use crate::ValidationOutcome;
use kingfisher_rules::{
    HttpValidation, ResponseMatcher, Rule, Validation,
    liquid::{self, Object, ValueView},
    liquid_filters::TemplateWorkBudget,
};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Application-owned admission control before each HTTP attempt, including retries.
pub trait HttpRequestGate: Send + Sync {
    fn wait(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>;

    /// Synchronous admission control used by synchronous validation entry points.
    #[doc(hidden)]
    fn wait_sync(&self) {
        super::limits::block_on(self.wait());
    }

    /// Synchronous admission control bounded by an optional deadline.
    /// Returns `false` if the deadline expired before admission was granted.
    #[doc(hidden)]
    fn wait_sync_until(&self, deadline: Option<Instant>) -> bool {
        match deadline {
            None => {
                self.wait_sync();
                true
            }
            Some(deadline) => {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return false;
                };
                super::limits::block_on(super::limits::timeout(remaining, self.wait())).is_ok()
            }
        }
    }
}

enum GateWorkerEvent {
    Gate(std::sync::mpsc::SyncSender<()>),
    Done(Box<ValidationResult>),
    Panicked(Box<dyn std::any::Any + Send>),
}

struct GateEventQueue {
    state: parking_lot::Mutex<(VecDeque<GateWorkerEvent>, Option<std::task::Waker>, bool)>,
    condvar: parking_lot::Condvar,
}

impl GateEventQueue {
    fn new() -> Self {
        Self {
            state: parking_lot::Mutex::new((VecDeque::new(), None, false)),
            condvar: parking_lot::Condvar::new(),
        }
    }

    fn close(&self) {
        let waker = {
            let mut state = self.state.lock();
            state.2 = true;
            // Drop any pending Gate reply senders immediately so blocked workers wake up.
            state.0.clear();
            self.condvar.notify_all();
            state.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn push(&self, event: GateWorkerEvent) -> bool {
        let waker = {
            let mut state = self.state.lock();
            if state.2 {
                return false;
            }
            state.0.push_back(event);
            self.condvar.notify_one();
            state.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }

    fn recv_until(&self, deadline: Option<Instant>) -> Option<GateWorkerEvent> {
        let mut state = self.state.lock();
        loop {
            if let Some(event) = state.0.pop_front() {
                return Some(event);
            }
            if state.2 {
                return None;
            }
            match deadline {
                Some(deadline) => {
                    if self.condvar.wait_until(&mut state, deadline).timed_out() {
                        return state.0.pop_front();
                    }
                }
                None => self.condvar.wait(&mut state),
            }
        }
    }

    fn recv_future(&self) -> impl std::future::Future<Output = GateWorkerEvent> + '_ {
        std::future::poll_fn(|cx| {
            let mut state = self.state.lock();
            if let Some(event) = state.0.pop_front() {
                std::task::Poll::Ready(event)
            } else {
                state.1 = Some(cx.waker().clone());
                std::task::Poll::Pending
            }
        })
    }
}

struct CloseQueueOnDrop<'a>(&'a GateEventQueue);

impl Drop for CloseQueueOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct ChannelGate(Arc<GateEventQueue>);

impl HttpRequestGate for ChannelGate {
    fn wait(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        self.wait_sync();
        Box::pin(std::future::ready(()))
    }

    fn wait_sync(&self) {
        let _ = self.wait_sync_until(None);
    }

    fn wait_sync_until(&self, deadline: Option<Instant>) -> bool {
        let remaining = match deadline {
            None => None,
            Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
                Some(rem) => Some(rem),
                None => return false,
            },
        };
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        if !self.0.push(GateWorkerEvent::Gate(reply_tx)) {
            return false;
        }
        match remaining {
            None => reply_rx.recv().is_ok(),
            Some(rem) => reply_rx.recv_timeout(rem).is_ok(),
        }
    }
}

struct OwnedEngineConfig {
    client: Client,
    credential_uri_client: Client,
    parser: liquid::Parser,
    timeout: Option<Duration>,
    retries: u32,
    http_fallbacks: bool,
    max_response_bytes: usize,
    allow_internal_ips: bool,
    use_lax_tls: bool,
    oauth2_tokens: super::OAuth2TokenCache,
    host_scheduler: Option<Arc<super::host_scheduler::HostScheduler>>,
    cancel: Option<Arc<super::limits::CancelSignal>>,
}

impl OwnedEngineConfig {
    fn as_engine<'a>(&'a self, gate: Option<&'a dyn HttpRequestGate>) -> ValidationEngine<'a> {
        ValidationEngine {
            client: &self.client,
            credential_uri_client: &self.credential_uri_client,
            parser: &self.parser,
            timeout: self.timeout,
            retries: self.retries,
            http_fallbacks: self.http_fallbacks,
            http_request_gate: gate,
            max_response_bytes: self.max_response_bytes,
            allow_internal_ips: self.allow_internal_ips,
            use_lax_tls: self.use_lax_tls,
            oauth2_tokens: self.oauth2_tokens.clone(),
            host_scheduler: self.host_scheduler.clone(),
            cancel: self.cancel.clone(),
        }
    }
}

/// Low-level execution for callers that already resolved a rule's input variables.
///
/// Most applications should use [`super::Validator`], which associates findings and
/// bounds concurrency. The CLI uses this same engine after its candidate selection.
/// No global cache or configuration is installed. Borrowed clients and parser can
/// be reused across calls. Clients must have redirects disabled.
pub struct ValidationEngine<'a> {
    client: &'a Client,
    credential_uri_client: &'a Client,
    parser: &'a liquid::Parser,
    timeout: Option<Duration>,
    retries: u32,
    http_fallbacks: bool,
    http_request_gate: Option<&'a dyn HttpRequestGate>,
    max_response_bytes: usize,
    allow_internal_ips: bool,
    use_lax_tls: bool,
    oauth2_tokens: super::OAuth2TokenCache,
    host_scheduler: Option<Arc<super::host_scheduler::HostScheduler>>,
    cancel: Option<Arc<super::limits::CancelSignal>>,
}
impl<'a> ValidationEngine<'a> {
    pub fn new(client: &'a Client, parser: &'a liquid::Parser) -> Self {
        Self {
            client,
            credential_uri_client: client,
            parser,
            timeout: Some(Duration::from_secs(10)),
            retries: 0,
            http_fallbacks: false,
            http_request_gate: None,
            max_response_bytes: 1 << 20,
            allow_internal_ips: false,
            use_lax_tls: false,
            oauth2_tokens: Default::default(),
            host_scheduler: None,
            cancel: None,
        }
    }
    /// Set a separate client for credential-bearing URI challenges.
    pub fn credential_uri_client(mut self, client: &'a Client) -> Self {
        self.credential_uri_client = client;
        self
    }
    /// Bound the entire execution, including retries and multi-step validators. Zero disables timeouts.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = (!timeout.is_zero()).then_some(timeout);
        self
    }
    /// Number of HTTP retries after the initial attempt. Defaults to zero.
    pub fn retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }
    /// Explicitly permit configured HTTP fallback environments. Defaults to false.
    pub fn http_fallbacks(mut self, enabled: bool) -> Self {
        self.http_fallbacks = enabled;
        self
    }

    /// Apply request-level rate limiting within the total validation deadline.
    pub fn http_request_gate(mut self, gate: Option<&'a dyn HttpRequestGate>) -> Self {
        self.http_request_gate = gate;
        self
    }

    /// Maximum YAML HTTP response bytes retained and matched. Defaults to 1 MiB; zero is unlimited.
    pub fn max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;
        self
    }
    /// Permit explicitly trusted private services. Defaults to false.
    pub fn allow_internal_ips(mut self, allow: bool) -> Self {
        self.allow_internal_ips = allow;
        self
    }
    /// TLS policy for typed database, JWT and Raw validators. HTTP follows the supplied client.
    pub fn use_lax_tls(mut self, allow: bool) -> Self {
        self.use_lax_tls = allow;
        self
    }

    /// Share OAuth2 token reuse and failure backoff across executions in one session.
    pub fn oauth2_token_cache(mut self, cache: super::OAuth2TokenCache) -> Self {
        self.oauth2_tokens = cache;
        self
    }

    /// Share per-host concurrency limits and dead-host circuit breaking across one batch/scan.
    pub(crate) fn with_host_scheduler(
        mut self,
        scheduler: Option<Arc<super::host_scheduler::HostScheduler>>,
    ) -> Self {
        self.host_scheduler = scheduler;
        self
    }

    #[cfg(feature = "__cli-internals")]
    #[doc(hidden)]
    pub fn host_scheduler(
        self,
        scheduler: Option<Arc<super::host_scheduler::HostScheduler>>,
    ) -> Self {
        self.with_host_scheduler(scheduler)
    }

    pub(crate) fn with_cancel(mut self, cancel: Option<Arc<super::limits::CancelSignal>>) -> Self {
        self.cancel = cancel;
        self
    }

    #[cfg(feature = "__cli-internals")]
    #[doc(hidden)]
    pub fn cancel(self, cancel: Option<Arc<super::limits::CancelSignal>>) -> Self {
        self.with_cancel(cancel)
    }

    fn with_attempt_cancel(&self, cancel: Arc<super::limits::CancelSignal>) -> Self {
        Self {
            client: self.client,
            credential_uri_client: self.credential_uri_client,
            parser: self.parser,
            timeout: self.timeout,
            retries: self.retries,
            http_fallbacks: self.http_fallbacks,
            http_request_gate: self.http_request_gate,
            max_response_bytes: self.max_response_bytes,
            allow_internal_ips: self.allow_internal_ips,
            use_lax_tls: self.use_lax_tls,
            oauth2_tokens: self.oauth2_tokens.clone(),
            host_scheduler: self.host_scheduler.clone(),
            cancel: Some(cancel),
        }
    }

    fn is_cancelled(&self) -> bool {
        super::limits::is_current_cancelled()
            || self.cancel.as_ref().is_some_and(|c| c.is_cancelled())
    }

    fn to_owned_config(
        &self,
        cancel: Option<Arc<super::limits::CancelSignal>>,
    ) -> OwnedEngineConfig {
        OwnedEngineConfig {
            client: self.client.clone(),
            credential_uri_client: self.credential_uri_client.clone(),
            parser: self.parser.clone(),
            timeout: self.timeout,
            retries: self.retries,
            http_fallbacks: self.http_fallbacks,
            max_response_bytes: self.max_response_bytes,
            allow_internal_ips: self.allow_internal_ips,
            use_lax_tls: self.use_lax_tls,
            oauth2_tokens: self.oauth2_tokens.clone(),
            host_scheduler: self.host_scheduler.clone(),
            cancel: cancel.or_else(|| self.cancel.clone()),
        }
    }

    fn preflight<'r>(
        &self,
        rule: &'r Rule,
        globals: &Object,
    ) -> Result<&'r Validation, Box<ValidationResult>> {
        let Some(validation) = &rule.syntax().validation else {
            return Err(Box::new(ValidationResult::outcome(ValidationOutcome::NotAttempted)));
        };
        if !rule.syntax().is_authoritative() {
            return Err(Box::new(
                ValidationResult::outcome(ValidationOutcome::NotAttempted)
                    .reason(ValidationReason::NonAuthoritative),
            ));
        }
        if matches!(validation, Validation::Assumed) {
            return Err(Box::new(ValidationResult::outcome(ValidationOutcome::Assumed)));
        }
        if globals.values().any(|v| v.as_scalar().is_some_and(|v| v.to_kstr() == "[REDACTED]")) {
            return Err(Box::new(ValidationResult::skipped(ValidationReason::RedactedInput)));
        }
        if rule
            .syntax()
            .depends_on_rule
            .iter()
            .flatten()
            .any(|dep| !dep.optional && text(globals, &dep.variable.to_uppercase()).is_empty())
        {
            return Err(Box::new(ValidationResult::skipped(ValidationReason::MissingDependency)));
        }
        Ok(validation)
    }

    fn network_limits(&self) -> super::limits::NetworkLimits {
        super::limits::NetworkLimits {
            no_timeouts: self.timeout.is_none(),
            unlimited_response: self.max_response_bytes == 0,
            unlimited_results: false,
        }
    }

    /// Execute validation synchronously on the current thread without spawning an outer
    /// timeout thread; callers enforcing their own deadline/cancellation pass `deadline`.
    pub(crate) fn validate_direct_sync(
        &self,
        rule: &Rule,
        globals: &Object,
        deadline: Option<Instant>,
    ) -> ValidationResult {
        let validation = match self.preflight(rule, globals) {
            Ok(validation) => validation,
            Err(result) => return *result,
        };
        self.network_limits().sync_scope(|| self.dispatch(rule, validation, globals, deadline))
    }

    /// Execute a rule using uppercase scalar variables, including `TOKEN`.
    ///
    /// Caller is responsible for associating components and selecting unambiguous
    /// inputs. Missing required components and redacted values are skipped.
    /// The returned response may contain credentials; its Debug output omits it.
    pub async fn validate(&self, rule: &Rule, globals: &Object) -> ValidationResult {
        if let Err(result) = self.preflight(rule, globals) {
            return *result;
        }
        let cancel = super::limits::CancelSignal::new();
        let _cancel_guard = super::limits::CancelOnDrop(Arc::clone(&cancel));
        let owned = self.to_owned_config(Some(cancel));
        let rule_owned = rule.clone();
        let globals_owned = globals.clone();
        let Some(gate) = self.http_request_gate else {
            return http_client::spawn_blocking_future(move || {
                owned.as_engine(None).validate_sync(&rule_owned, &globals_owned)
            })
            .await;
        };
        let policy = self.network_limits();
        let timeout = self.timeout.unwrap_or_default();
        let deadline = super::limits::bounded_deadline(
            self.timeout
                .filter(|timeout| !timeout.is_zero())
                .map(|timeout| Instant::now() + timeout),
        );
        let queue = Arc::new(GateEventQueue::new());
        let _close_queue = CloseQueueOnDrop(&queue);
        let worker_queue = Arc::clone(&queue);
        let worker_queue_panic = Arc::clone(&queue);
        let worker_cancel = owned.cancel.clone();
        std::thread::spawn(move || {
            super::limits::set_worker_deadline(deadline);
            let outcome = super::limits::with_cancel_scope(worker_cancel, || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let channel_gate = ChannelGate(Arc::clone(&worker_queue));
                    let result = owned.as_engine(Some(&channel_gate)).validate_direct_sync(
                        &rule_owned,
                        &globals_owned,
                        deadline,
                    );
                    (worker_queue, result)
                }))
            });
            match outcome {
                Ok((q, result)) => {
                    let _ = q.push(GateWorkerEvent::Done(Box::new(result)));
                }
                Err(payload) => {
                    let _ = worker_queue_panic.push(GateWorkerEvent::Panicked(payload));
                }
            }
        });
        policy
            .scope(super::limits::timeout(timeout, async {
                loop {
                    match queue.recv_future().await {
                        GateWorkerEvent::Done(result) => return *result,
                        GateWorkerEvent::Panicked(payload) => std::panic::resume_unwind(payload),
                        GateWorkerEvent::Gate(reply) => {
                            gate.wait().await;
                            let _ = reply.send(());
                        }
                    }
                }
            }))
            .await
            .unwrap_or_else(|_| ValidationResult::unavailable(ValidationReason::DeadlineExceeded))
    }

    /// Synchronous counterpart to [`Self::validate`].
    #[doc(hidden)]
    pub fn validate_sync(&self, rule: &Rule, globals: &Object) -> ValidationResult {
        let validation = match self.preflight(rule, globals) {
            Ok(validation) => validation,
            Err(result) => return *result,
        };
        let (attempt_cancel, _parent_guard) = match &self.cancel {
            Some(parent) => super::limits::CancelSignal::child_of(parent),
            None => (super::limits::CancelSignal::new_ephemeral(), None),
        };
        if attempt_cancel.is_cancelled() {
            return ValidationResult::unavailable(ValidationReason::RequestFailed);
        }
        let policy = self.network_limits();
        let timeout = self.timeout.unwrap_or_default();
        if timeout.is_zero() || policy.no_timeouts {
            let engine = self.with_attempt_cancel(Arc::clone(&attempt_cancel));
            return super::limits::with_cancel_scope(Some(attempt_cancel), || {
                policy.sync_scope(|| engine.dispatch(rule, validation, globals, None))
            });
        }
        let deadline = super::limits::bounded_deadline(Some(Instant::now() + timeout));
        let owned = self.to_owned_config(Some(Arc::clone(&attempt_cancel)));
        let rule_owned = rule.clone();
        let globals_owned = globals.clone();
        let parent_cancel = self.cancel.as_ref();
        let Some(gate) = self.http_request_gate else {
            return policy.sync_scope(|| {
                match super::limits::run_with_timeout_and_cancel_ext(
                    deadline,
                    Some(&attempt_cancel),
                    parent_cancel.is_some(),
                    move || {
                        let validation = rule_owned
                            .syntax()
                            .validation
                            .as_ref()
                            .expect("preflight verified validation");
                        owned.as_engine(None).dispatch(
                            &rule_owned,
                            validation,
                            &globals_owned,
                            deadline,
                        )
                    },
                ) {
                    Ok(result) => result,
                    Err(super::limits::WaitAbort::TimedOut) => {
                        attempt_cancel.cancel();
                        ValidationResult::unavailable(ValidationReason::DeadlineExceeded)
                    }
                    Err(super::limits::WaitAbort::Cancelled) => {
                        ValidationResult::unavailable(ValidationReason::RequestFailed)
                    }
                }
            });
        };
        let queue = Arc::new(GateEventQueue::new());
        let _close_queue = CloseQueueOnDrop(&queue);
        let close_on_cancel_queue = Arc::clone(&queue);
        let _cancel_queue_guard = attempt_cancel.register_wakeup(move || {
            close_on_cancel_queue.close();
        });
        if attempt_cancel.is_cancelled() {
            return ValidationResult::unavailable(ValidationReason::RequestFailed);
        }
        let worker_queue = Arc::clone(&queue);
        let worker_queue_panic = Arc::clone(&queue);
        let worker_cancel = Arc::clone(&attempt_cancel);
        let handle = std::thread::spawn(move || {
            super::limits::set_worker_deadline(deadline);
            let outcome = super::limits::with_cancel_scope(Some(worker_cancel), || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let channel_gate = ChannelGate(Arc::clone(&worker_queue));
                    let result = owned.as_engine(Some(&channel_gate)).validate_direct_sync(
                        &rule_owned,
                        &globals_owned,
                        deadline,
                    );
                    (worker_queue, result)
                }))
            });
            match outcome {
                Ok((q, result)) => {
                    let _ = q.push(GateWorkerEvent::Done(Box::new(result)));
                }
                Err(payload) => {
                    let _ = worker_queue_panic.push(GateWorkerEvent::Panicked(payload));
                }
            }
        });
        super::limits::with_cancel_scope(Some(Arc::clone(&attempt_cancel)), || {
            policy.sync_scope(|| {
                loop {
                    if attempt_cancel.is_cancelled() {
                        queue.close();
                        if parent_cancel.is_some() {
                            let _ = handle.join();
                        }
                        return ValidationResult::unavailable(ValidationReason::RequestFailed);
                    }
                    let Some(event) = queue.recv_until(deadline) else {
                        attempt_cancel.cancel();
                        queue.close();
                        if parent_cancel.is_some_and(|p| p.is_cancelled()) {
                            let _ = handle.join();
                            return ValidationResult::unavailable(ValidationReason::RequestFailed);
                        }
                        return ValidationResult::unavailable(ValidationReason::DeadlineExceeded);
                    };
                    match event {
                        GateWorkerEvent::Done(result) => {
                            let _ = handle.join();
                            return *result;
                        }
                        GateWorkerEvent::Panicked(payload) => {
                            let _ = handle.join();
                            std::panic::resume_unwind(payload);
                        }
                        GateWorkerEvent::Gate(reply) => {
                            if !gate.wait_sync_until(deadline) {
                                attempt_cancel.cancel();
                                queue.close();
                                if parent_cancel.is_some_and(|p| p.is_cancelled()) {
                                    let _ = handle.join();
                                    return ValidationResult::unavailable(
                                        ValidationReason::RequestFailed,
                                    );
                                }
                                return ValidationResult::unavailable(
                                    ValidationReason::DeadlineExceeded,
                                );
                            }
                            let _ = reply.send(());
                        }
                    }
                }
            })
        })
    }

    fn dispatch(
        &self,
        rule: &Rule,
        validation: &Validation,
        globals: &Object,
        deadline: Option<Instant>,
    ) -> ValidationResult {
        let _ = rule;
        match validation {
            Validation::Assumed => ValidationResult::outcome(ValidationOutcome::Assumed),
            Validation::Http(_) => self.http(rule, globals, deadline),
            Validation::Betterleaks(config) => {
                let mut globals = globals.clone();
                globals.insert(
                    "__BETTERLEAKS_RULE_ID".into(),
                    liquid::model::Value::scalar(rule.id().to_string()),
                );
                let captures: Vec<_> = globals
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_kstr().to_string(), 0, 0))
                    .collect();
                let (result, evidence) =
                    super::betterleaks::validate_with_evidence_and_scheduler_sync(
                        config,
                        &captures,
                        &globals,
                        self.client,
                        self.allow_internal_ips,
                        self.host_scheduler.clone(),
                        self.http_request_gate,
                    );
                let mut check = ValidationResult::outcome(result.outcome)
                    .status(result.status)
                    .body(result.body.clone());
                check.reason = result.reason;
                check.analysis_data = result.analysis_data;
                check.betterleaks_evidence = evidence;
                if result.reason == Some(ValidationReason::RequestFailed) {
                    check.response_body = "Betterleaks validation request failed".into();
                }
                check
            }
            Validation::Ethereum(kind) => {
                let result = super::ethereum::validate(*kind, &text(globals, "TOKEN"));
                ValidationResult::outcome(result.outcome).body(result.body)
            }
            Validation::Raw(kind) => {
                if super::raw_required_vars(kind).iter().any(|name| text(globals, name).is_empty())
                {
                    return ValidationResult::skipped(ValidationReason::MissingDependency);
                }
                match super::raw::validate_raw_with_scheduler_sync(
                    kind,
                    globals,
                    self.client,
                    self.use_lax_tls,
                    self.allow_internal_ips,
                    self.host_scheduler.as_deref(),
                ) {
                    Ok(result) if result.status == StatusCode::NOT_IMPLEMENTED => {
                        ValidationResult::skipped(ValidationReason::UnsupportedValidator)
                    }
                    Ok(result) => classify_status(result.valid, result.status).body(result.body),
                    Err(_) => ValidationResult::unavailable(ValidationReason::RequestFailed),
                }
            }
            Validation::AWS => {
                let akid = first_text(globals, &["AKID", "ACCESS_KEY_ID"]);
                let (secret, session) = aws_credential_shape(rule, globals);
                if akid.is_empty() || secret.is_empty() {
                    return ValidationResult::skipped(ValidationReason::MissingDependency);
                }
                let result = super::aws::validate_aws_credential_pair_sync(
                    &akid,
                    &secret,
                    session.as_deref(),
                );
                ValidationResult::outcome(result.outcome).status(result.status).body(result.message)
            }
            Validation::AzureStorage => {
                let account = first_text(globals, &["AZURENAME", "STORAGE_ACCOUNT"]);
                if account.is_empty() && !text(globals, "TOKEN").trim_start().starts_with('{') {
                    return ValidationResult::skipped(ValidationReason::MissingDependency);
                }
                let credentials = if text(globals, "TOKEN").trim_start().starts_with('{') {
                    text(globals, "TOKEN")
                } else {
                    serde_json::json!({"storage_account": account, "storage_key": text(globals, "TOKEN")}).to_string()
                };
                let cache = Arc::default();
                let result =
                    super::azure::validate_azure_storage_credentials_sync(&credentials, &cache);
                let key = super::azure::generate_azure_cache_key(&credentials);
                if let Some(entry) = cache.get(&key) {
                    return classify_status(entry.value().is_valid, entry.value().status)
                        .body(super::validation_body::as_str(&entry.value().body).to_string());
                }
                positive_only(result.map(|(valid, body)| {
                    (valid, super::validation_body::as_str(&body).to_string())
                }))
            }
            Validation::Coinbase => {
                let name = first_text(globals, &["CRED_NAME", "KEY_ID"]);
                if name.is_empty() {
                    return ValidationResult::skipped(ValidationReason::MissingDependency);
                }
                let token = text(globals, "TOKEN");
                let cache = Arc::default();
                let result = super::coinbase::validate_cdp_api_key_sync(
                    &name,
                    &token,
                    self.client,
                    self.parser,
                    &cache,
                );
                let key = super::coinbase::generate_coinbase_cache_key(&name, &token);
                if let Some(entry) = cache.get(&key) {
                    return classify_status(entry.value().is_valid, entry.value().status)
                        .body(super::validation_body::as_str(&entry.value().body).to_string());
                }
                positive_only(result.map(|(valid, body)| {
                    (valid, super::validation_body::as_str(&body).to_string())
                }))
            }
            Validation::GCP => match super::gcp::GcpValidator::global() {
                Ok(validator) => positive_only(
                    validator
                        .validate_gcp_credentials_sync(text(globals, "TOKEN").as_bytes())
                        .map(|(valid, body)| (valid, body.join("\n"))),
                ),
                Err(_) => ValidationResult::unavailable(ValidationReason::RequestFailed),
            },
            Validation::JWT => positive_only(super::jwt::validate_jwt_with_scheduler_sync(
                &text(globals, "TOKEN"),
                &super::jwt::ValidateOptions::default(),
                self.use_lax_tls,
                self.allow_internal_ips,
                self.host_scheduler.as_deref(),
            )),
            Validation::MongoDB | Validation::MySQL | Validation::Postgres | Validation::Jdbc => {
                self.database(validation, &text(globals, "TOKEN"))
            }
            Validation::CredentialUri => self.credential_uri(globals),
            Validation::Grpc(config) => self.grpc(config, globals),
        }
    }

    fn url(
        &self,
        template: &str,
        globals: &Object,
        budget: &mut TemplateWorkBudget,
    ) -> std::result::Result<Url, (Box<ValidationResult>, bool)> {
        let rendered =
            self.parser.parse(template).and_then(|t| budget.render(&t, globals)).map_err(|_| {
                (
                    Box::new(ValidationResult::unavailable(ValidationReason::InvalidConfiguration)),
                    true,
                )
            })?;
        let url = Url::parse(&rendered).map_err(|_| {
            (Box::new(ValidationResult::unavailable(ValidationReason::InvalidConfiguration)), true)
        })?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err((
                Box::new(ValidationResult::skipped(ValidationReason::TargetBlocked)),
                true,
            ));
        }
        check_url_resolvable_sync(&url, self.allow_internal_ips).map_err(|error| {
            let is_permanent_dns = error.is::<super::http_validation::PermanentDnsError>();
            if is_permanent_dns && let Some(scheduler) = &self.host_scheduler {
                scheduler.record_connect_failure(&url);
            }
            let fast_failed = error.is::<super::SsrfBlockedError>() || is_permanent_dns;
            (Box::new(resolution_failure(error.as_ref())), fast_failed)
        })?;
        Ok(url)
    }

    fn http(&self, rule: &Rule, globals: &Object, deadline: Option<Instant>) -> ValidationResult {
        let configurations = match rule.syntax().http_validations(self.http_fallbacks) {
            Ok(configurations) => configurations,
            Err(_) => return ValidationResult::unavailable(ValidationReason::InvalidConfiguration),
        };
        let mut inactive = None;
        let mut inconclusive = None;
        for (index, (id, config)) in configurations.iter().enumerate() {
            if self.is_cancelled() {
                return ValidationResult::unavailable(ValidationReason::RequestFailed);
            }
            if remaining_budget(deadline).is_none() {
                return ValidationResult::unavailable(ValidationReason::DeadlineExceeded);
            }
            if index > 0 {
                let mut values = std::collections::BTreeMap::new();
                for (name, value) in globals {
                    values.insert(name.to_string(), value.to_kstr().to_string());
                }
                let mut issues = Vec::new();
                super::preparation::validation(
                    self.parser,
                    Some(&Validation::Http(config.clone())),
                    &values,
                    &mut issues,
                );
                if !issues.is_empty() {
                    let result = inconclusive.get_or_insert_with(|| {
                        let missing = issues.iter().any(|issue| issue.code == "missing_variable");
                        ValidationResult::unavailable(if missing {
                            ValidationReason::MissingDependency
                        } else {
                            ValidationReason::InvalidConfiguration
                        })
                        .body(format!(
                            "HTTP fallback {} could not be checked: {}",
                            id.map_or_else(|| index.to_string(), str::to_owned),
                            issues
                                .iter()
                                .map(|issue| issue.variable.as_deref().unwrap_or(issue.code))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ))
                    });
                    result.input_diagnostics.extend(issues);
                    continue;
                }
            }
            let (result, deadline_exhausted) =
                self.http_endpoint(config, &config.request.url, globals, deadline);
            if result.outcome.is_verified_active() {
                // Retain the exact rendered URL of the accepted request.
                let mut result = result;
                if let Some((endpoint_index, count, _)) = &mut result.accepted_http_endpoint {
                    *endpoint_index = index;
                    *count = configurations.len();
                }
                result.accepted_http_fallback = id.map(str::to_owned);
                return result;
            }
            if deadline_exhausted {
                return result;
            }
            if result.outcome == ValidationOutcome::VerifiedInactive {
                inactive = Some(result);
            } else {
                inconclusive.get_or_insert(result);
            }
        }
        // A rejection from one environment cannot override an inconclusive check
        // from another environment that might still accept the credential.
        inconclusive.or(inactive).unwrap_or_else(|| {
            ValidationResult::unavailable(ValidationReason::InvalidConfiguration)
        })
    }

    fn http_endpoint(
        &self,
        config: &HttpValidation,
        url_template: &str,
        globals: &Object,
        deadline: Option<Instant>,
    ) -> (ValidationResult, bool) {
        for attempt in 0..=self.retries {
            if self.is_cancelled() {
                return (ValidationResult::unavailable(ValidationReason::RequestFailed), true);
            }
            let Some(request_timeout) = remaining_budget(deadline) else {
                return (ValidationResult::unavailable(ValidationReason::DeadlineExceeded), true);
            };
            // Rebuild multipart requests rather than cloning their non-cloneable stream.
            let (result, fast_failed, deadline_exhausted) =
                self.http_once(config, url_template, globals, request_timeout, deadline);
            if self.is_cancelled() {
                return (ValidationResult::unavailable(ValidationReason::RequestFailed), true);
            }
            if deadline_exhausted {
                return (result, true);
            }
            if fast_failed {
                return (result, false);
            }
            let retryable = matches!(
                result.reason,
                Some(ValidationReason::RequestFailed | ValidationReason::DeadlineExceeded)
            ) && (result.http_status.is_none()
                || matches!(result.http_status, Some(408 | 429 | 502 | 503 | 504)));
            if !retryable || attempt == self.retries {
                return (result, false);
            }
            let backoff = Duration::from_millis(500 * (1u64 << attempt.min(2)));
            if let Some(deadline) = deadline
                && deadline.saturating_duration_since(Instant::now()) <= backoff
            {
                return (ValidationResult::unavailable(ValidationReason::DeadlineExceeded), true);
            }
            if !super::limits::sleep_until_cancellable(Instant::now() + backoff) {
                return (ValidationResult::unavailable(ValidationReason::RequestFailed), true);
            }
        }
        unreachable!("the inclusive retry range always executes")
    }

    fn http_once(
        &self,
        config: &HttpValidation,
        url_template: &str,
        globals: &Object,
        request_timeout: Duration,
        deadline: Option<Instant>,
    ) -> (ValidationResult, bool, bool) {
        let request = &config.request;
        let matchers = request.response_matcher.as_deref().unwrap_or_default();
        if !has_evidence_matcher(matchers) {
            return (
                ValidationResult::unavailable(ValidationReason::InvalidConfiguration),
                false,
                false,
            );
        }
        // Reject finding-controlled origins before rendering or resolving their DNS.
        if config.auth.is_some()
            && let Err(reason) = super::oauth2::fixed_url(url_template, self.allow_internal_ips)
        {
            return (ValidationResult::unavailable(reason), false, false);
        }
        let globals = with_request_template_globals(globals);
        let mut budget = TemplateWorkBudget::default();
        let url = match self.url(url_template, &globals, &mut budget) {
            Ok(url) => url,
            Err((check, fast_failed)) => return (*check, fast_failed, false),
        };
        if let Some(scheduler) = &self.host_scheduler
            && !scheduler.check_host(&url)
        {
            return (ValidationResult::unavailable(ValidationReason::RequestFailed), true, false);
        }
        if let Some(auth) = &config.auth
            && request.headers.keys().any(|key| {
                key.trim().eq_ignore_ascii_case(&auth.oauth2.token_header)
                    || key.trim().eq_ignore_ascii_case("host")
            })
        {
            return (
                ValidationResult::unavailable(ValidationReason::InvalidConfiguration),
                false,
                false,
            );
        }
        let oauth2 = if let Some(auth) = &config.auth {
            match self.oauth2_tokens.header(
                &auth.oauth2,
                url_template,
                &url,
                request_timeout,
                self.allow_internal_ips,
                self.http_request_gate,
                self.cancel.as_ref(),
            ) {
                Ok(header) => Some(header),
                Err(reason) => {
                    let exhausted = deadline.is_some()
                        && (remaining_budget(deadline).is_none()
                            || (reason == ValidationReason::DeadlineExceeded
                                && request_timeout < Duration::from_secs(5)));
                    return (ValidationResult::unavailable(reason), false, exhausted);
                }
            }
        } else {
            None
        };
        let mut builder = match build_request_builder_with_budget(
            oauth2.as_ref().map(|(_, _, client)| client).unwrap_or(self.client),
            &request.method,
            &url,
            &request.headers,
            &request.body,
            request_timeout,
            self.parser,
            &globals,
            &mut budget,
        ) {
            Ok(builder) => builder,
            Err(_) => {
                return (
                    ValidationResult::unavailable(ValidationReason::InvalidConfiguration),
                    false,
                    false,
                );
            }
        };
        if let Some((name, value, _)) = &oauth2 {
            builder = builder.header(name.clone(), value.clone());
        }
        if let Some(multipart) = request.multipart.as_ref().or(config.multipart.as_ref()) {
            let mut rendered_parts = Vec::with_capacity(multipart.parts.len());
            for part in &multipart.parts {
                let content = match self
                    .parser
                    .parse(&part.content)
                    .and_then(|t| budget.render(&t, &globals))
                {
                    Ok(content) => content,
                    Err(_) => {
                        return (
                            ValidationResult::unavailable(ValidationReason::InvalidConfiguration),
                            false,
                            false,
                        );
                    }
                };
                let is_file = match part.part_type.as_str() {
                    "text" => false,
                    // File parts are inline template bytes, never paths read from the host.
                    "file" => true,
                    _ => {
                        return (
                            ValidationResult::unavailable(ValidationReason::InvalidConfiguration),
                            false,
                            false,
                        );
                    }
                };
                if let Some(content_type) = &part.content_type
                    && !is_valid_mime_type(content_type)
                {
                    return (
                        ValidationResult::unavailable(ValidationReason::InvalidConfiguration),
                        false,
                        false,
                    );
                }
                rendered_parts.push((
                    part.name.as_str(),
                    is_file,
                    part.content_type.as_deref(),
                    content,
                ));
            }
            let (content_type, body) = encode_multipart_form_data(&rendered_parts);
            builder = builder.header(header::CONTENT_TYPE, content_type).body(body);
        }
        if let Some(gate) = self.http_request_gate
            && !gate.wait_sync_until(deadline)
        {
            if self.is_cancelled() {
                return (
                    ValidationResult::unavailable(ValidationReason::RequestFailed),
                    true,
                    true,
                );
            }
            return (
                ValidationResult::unavailable(ValidationReason::DeadlineExceeded),
                false,
                false,
            );
        }
        let _host_permit = match &self.host_scheduler {
            Some(scheduler) => match scheduler.acquire_if_healthy(&url) {
                Ok(permit) => permit,
                Err(_) => {
                    return (
                        ValidationResult::unavailable(ValidationReason::RequestFailed),
                        true,
                        false,
                    );
                }
            },
            None => None,
        };
        enum FetchError {
            Send(Box<http_client::Error>),
            Redirected(StatusCode),
            TooLarge(StatusCode),
            Body(StatusCode, Box<http_client::Error>),
        }
        let max_response_bytes = self.max_response_bytes;
        let fetched = (|| -> Result<(StatusCode, HeaderMap, Vec<u8>), FetchError> {
            let mut response = builder.send().map_err(|err| FetchError::Send(Box::new(err)))?;
            let status = response.status();
            if response.url() != &url {
                return Err(FetchError::Redirected(status));
            }
            let headers = response.headers().clone();
            let mut body = Vec::new();
            loop {
                match response.chunk() {
                    Ok(Some(chunk)) => {
                        if max_response_bytes != 0
                            && body.len().saturating_add(chunk.len()) > max_response_bytes
                        {
                            return Err(FetchError::TooLarge(status));
                        }
                        body.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(error) => return Err(FetchError::Body(status, Box::new(error))),
                }
            }
            Ok((status, headers, body))
        })();
        let (status, headers, body) = match fetched {
            Ok(ok) => {
                if let Some(scheduler) = &self.host_scheduler {
                    scheduler.record_success(&url);
                }
                ok
            }
            Err(FetchError::Send(error)) => {
                if self.is_cancelled() {
                    return (
                        ValidationResult::unavailable(ValidationReason::RequestFailed),
                        true,
                        true,
                    );
                }
                let tripped = if let Some(scheduler) = &self.host_scheduler {
                    scheduler.record_http_error(&url, &error);
                    !scheduler.check_host(&url)
                } else {
                    false
                };
                let non_retryable = super::http_validation::is_non_retryable_http_error(&error);
                let exhausted = deadline.is_some()
                    && (remaining_budget(deadline).is_none()
                        || (error.is_timeout() && !error.is_connect()));
                return (request_failure(&error), tripped || non_retryable, exhausted);
            }
            Err(FetchError::Redirected(status)) => {
                if let Some(scheduler) = &self.host_scheduler {
                    scheduler.record_success(&url);
                }
                return (
                    ValidationResult::unavailable(ValidationReason::ResponseMismatch)
                        .status(status),
                    false,
                    false,
                );
            }
            Err(FetchError::TooLarge(status)) => {
                if let Some(scheduler) = &self.host_scheduler {
                    scheduler.record_success(&url);
                }
                return (
                    ValidationResult::unavailable(ValidationReason::ResponseTooLarge)
                        .status(status),
                    false,
                    false,
                );
            }
            Err(FetchError::Body(status, error)) => {
                if self.is_cancelled() {
                    return (
                        ValidationResult::unavailable(ValidationReason::RequestFailed),
                        true,
                        true,
                    );
                }
                if let Some(scheduler) = &self.host_scheduler {
                    scheduler.record_success(&url);
                }
                let exhausted = deadline.is_some()
                    && (remaining_budget(deadline).is_none() || error.is_timeout());
                return (request_failure(&error).status(status), false, exhausted);
            }
        };
        let mut body = String::from_utf8_lossy(&body).into_owned();
        let valid = validate_response(matchers, &body, &status, &headers, request.response_is_html);
        if let Some((_, value, _)) = &oauth2
            && let Ok(value) = value.to_str()
        {
            body = body.replace(value, "[REDACTED]");
            if let Some(token) = value.strip_prefix("Bearer ") {
                body = body.replace(token, "[REDACTED]");
            }
        }
        let mut result = classify_status(valid, status).body(body);
        if result.outcome.is_verified_active() {
            result.accepted_http_endpoint = Some((0, 1 + request.fallback_urls.len(), url));
        }
        (result, false, false)
    }

    fn database(&self, validation: &Validation, uri: &str) -> ValidationResult {
        // Each database validator runs localhost and SSRF checks *before*
        // consulting the host scheduler so private/loopback targets are never
        // masked by an open circuit breaker and multi-host URIs track health
        // per actually-dialed `(host, port)`.
        let scheduler = self.host_scheduler.as_deref();
        let result = match validation {
            Validation::MongoDB => super::mongodb::validate_mongodb_with_scheduler_sync(
                uri,
                self.use_lax_tls,
                self.allow_internal_ips,
                scheduler,
            ),
            Validation::MySQL => super::mysql::validate_mysql_with_scheduler_sync(
                uri,
                self.use_lax_tls,
                self.allow_internal_ips,
                scheduler,
            )
            .map(|(valid, body)| (valid, body.join("\n"))),
            Validation::Postgres => super::postgres::validate_postgres_with_scheduler_sync(
                uri,
                self.use_lax_tls,
                self.allow_internal_ips,
                scheduler,
            )
            .map(|(valid, body)| (valid, body.join("\n"))),
            Validation::Jdbc => {
                return match super::jdbc::validate_jdbc_with_scheduler_sync(
                    uri,
                    self.use_lax_tls,
                    self.allow_internal_ips,
                    scheduler,
                ) {
                    Ok(result) => classify_status(result.valid, result.status).body(result.message),
                    Err(_) => ValidationResult::unavailable(ValidationReason::RequestFailed),
                };
            }
            _ => unreachable!(),
        };
        // Legacy boolean helpers also return false for connectivity failures.
        // Never promote those ambiguous failures to authoritative rejection.
        positive_only(result)
    }

    fn credential_uri(&self, globals: &Object) -> ValidationResult {
        use super::credential_uri::{
            CredentialUriTarget, classify_credential_uri, smtp_credential_uri,
        };
        let uri = first_text(globals, &["URI", "TOKEN"]);
        let scheme = text(globals, "SCHEME");
        let scheme_hint = (!scheme.is_empty()).then_some(scheme.as_str());
        if let Some(uri) = smtp_credential_uri(&uri, scheme_hint) {
            return match super::raw::validate_smtp_uri_with_scheduler_sync(
                &uri,
                self.use_lax_tls,
                self.allow_internal_ips,
                self.host_scheduler.as_deref(),
            ) {
                Ok(result) => classify_status(result.valid, result.status).body(result.body),
                Err(_) => ValidationResult::unavailable(ValidationReason::RequestFailed),
            };
        }
        let target = classify_credential_uri(&uri, scheme_hint);
        match target {
            CredentialUriTarget::Http(uri) => {
                if uri.starts_with("http:") {
                    return ValidationResult::unavailable(ValidationReason::InvalidConfiguration)
                        .body("HTTP credential URI validation requires HTTPS".into());
                }
                match super::credential_uri::validate_http_credential_uri_with_scheduler_sync(
                    &uri,
                    self.credential_uri_client,
                    self.timeout.unwrap_or_default(),
                    self.retries,
                    self.allow_internal_ips,
                    self.host_scheduler.as_deref(),
                ) {
                    Ok((valid, status, body)) => classify_status(valid, status).body(body),
                    Err(_) => ValidationResult::unavailable(ValidationReason::RequestFailed),
                }
            }
            CredentialUriTarget::Unsupported(_) => {
                ValidationResult::outcome(ValidationOutcome::NotAttempted)
                    .reason(ValidationReason::UnsupportedValidator)
            }
            CredentialUriTarget::MongoDB(uri) => self.database(&Validation::MongoDB, &uri),
            CredentialUriTarget::MySQL(uri) => self.database(&Validation::MySQL, &uri),
            CredentialUriTarget::Postgres(uri) => self.database(&Validation::Postgres, &uri),
            CredentialUriTarget::Jdbc(uri) => self.database(&Validation::Jdbc, &uri),
        }
    }

    fn grpc(
        &self,
        config: &kingfisher_rules::GrpcValidation,
        globals: &Object,
    ) -> ValidationResult {
        let request = &config.request;
        let matchers = request.response_matcher.as_deref().unwrap_or_default();
        if !has_evidence_matcher(matchers) {
            return ValidationResult::unavailable(ValidationReason::InvalidConfiguration);
        }
        let globals = with_request_template_globals(globals);
        let mut budget = TemplateWorkBudget::default();
        let url = match self.url(&request.url, &globals, &mut budget) {
            Ok(url) => url,
            Err((check, _)) => return *check,
        };
        let _host_permit = match &self.host_scheduler {
            Some(scheduler) => match scheduler.acquire_if_healthy(&url) {
                Ok(permit) => permit,
                Err(err) => {
                    return ValidationResult::unavailable(ValidationReason::RequestFailed)
                        .body(format!("gRPC validation skipped: {}", err.skip_reason()));
                }
            },
            None => None,
        };
        let (headers, body) = match super::grpc::render_request(
            &request.headers,
            &request.body,
            self.parser,
            &globals,
            &mut budget,
        ) {
            Ok(request) => request,
            Err(error) => {
                log::debug!("Failed to prepare gRPC request error={}", error);
                return ValidationResult::unavailable(ValidationReason::InvalidConfiguration)
                    .body("Failed to render gRPC request".into());
            }
        };
        match super::grpc::grpc_unary_call_with_policy_sync(
            &url,
            headers,
            body,
            self.timeout.unwrap_or_default(),
            self.allow_internal_ips,
        ) {
            Ok(response) => {
                if let Some(scheduler) = &self.host_scheduler {
                    scheduler.record_success(&url);
                }
                let grpc_status =
                    response.headers.get("grpc-status").and_then(|v| v.to_str().ok()).unwrap_or("");
                let valid = grpc_status == "0"
                    && validate_response(
                        matchers,
                        &format!("grpc-status={grpc_status}"),
                        &response.http_status,
                        &response.headers,
                        false,
                    );
                let check = if valid {
                    ValidationResult::outcome(ValidationOutcome::VerifiedActive)
                        .status(response.http_status)
                } else if grpc_status == "16" {
                    ValidationResult::outcome(ValidationOutcome::VerifiedInactive)
                        .status(response.http_status)
                } else {
                    ValidationResult::unavailable(ValidationReason::ResponseMismatch)
                        .status(response.http_status)
                };
                check.body(format!("grpc-status={grpc_status}"))
            }
            Err(err) => {
                if let Some(scheduler) = &self.host_scheduler {
                    let msg = err.to_string();
                    if msg.contains("connecting to gRPC host")
                        || msg.contains("connect to gRPC host")
                    {
                        scheduler.record_connect_failure(&url);
                    }
                }
                ValidationResult::unavailable(ValidationReason::RequestFailed)
                    .body("gRPC validation failed".into())
            }
        }
    }
}

fn remaining_budget(deadline: Option<Instant>) -> Option<Duration> {
    match deadline {
        None => Some(Duration::ZERO),
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            (!remaining.is_zero()).then_some(remaining)
        }
    }
}

pub(crate) fn text(globals: &Object, name: &str) -> String {
    globals
        .get(name)
        .and_then(|v| v.as_scalar())
        .map(|v| v.to_kstr().to_string())
        .unwrap_or_default()
}

fn classify_status(valid: bool, status: StatusCode) -> ValidationResult {
    if status.is_server_error() || matches!(status.as_u16(), 408 | 429) {
        ValidationResult::unavailable(ValidationReason::RequestFailed).status(status)
    } else if valid {
        ValidationResult::outcome(ValidationOutcome::VerifiedActive).status(status)
    } else if status == StatusCode::UNAUTHORIZED {
        ValidationResult::outcome(ValidationOutcome::VerifiedInactive).status(status)
    } else if status == StatusCode::PRECONDITION_REQUIRED {
        ValidationResult::skipped(ValidationReason::TargetBlocked).status(status)
    } else {
        ValidationResult::unavailable(ValidationReason::ResponseMismatch).status(status)
    }
}

fn positive_only(result: anyhow::Result<(bool, String)>) -> ValidationResult {
    match result {
        Ok((true, body)) => ValidationResult::outcome(ValidationOutcome::VerifiedActive).body(body),
        Ok((false, body)) => {
            ValidationResult::unavailable(ValidationReason::ResponseMismatch).body(body)
        }
        Err(_) => ValidationResult::unavailable(ValidationReason::RequestFailed),
    }
}

fn has_evidence_matcher(matchers: &[ResponseMatcher]) -> bool {
    matchers.iter().any(|matcher| match matcher {
        ResponseMatcher::WordMatch { words, .. } => !words.is_empty(),
        ResponseMatcher::StatusMatch { status, .. } => !status.is_empty(),
        ResponseMatcher::HeaderMatch { expected, .. } => !expected.is_empty(),
        _ => false,
    })
}

fn request_failure(error: &http_client::Error) -> ValidationResult {
    if super::http_validation::error_contains_ssrf_block(error) {
        return ValidationResult::skipped(ValidationReason::TargetBlocked);
    }
    ValidationResult::unavailable(if error.is_timeout() {
        ValidationReason::DeadlineExceeded
    } else {
        ValidationReason::RequestFailed
    })
}

fn resolution_failure(error: &(dyn std::error::Error + 'static)) -> ValidationResult {
    if error.is::<super::SsrfBlockedError>() {
        ValidationResult::skipped(ValidationReason::TargetBlocked)
    } else {
        ValidationResult::unavailable(ValidationReason::RequestFailed)
    }
}

fn first_text(globals: &Object, names: &[&str]) -> String {
    names.iter().map(|name| text(globals, name)).find(|value| !value.is_empty()).unwrap_or_default()
}

fn aws_credential_shape(rule: &Rule, globals: &Object) -> (String, Option<String>) {
    let token = text(globals, "TOKEN");
    if is_aws_session_token_rule(rule) {
        (text(globals, "AWS_SECRET_ACCESS_KEY"), Some(token))
    } else {
        let session = text(globals, "AWS_SESSION_TOKEN");
        (token, (!session.is_empty()).then_some(session))
    }
}

/// Whether TOKEN represents a session token rather than the AWS secret key.
pub fn is_aws_session_token_rule(rule: &Rule) -> bool {
    rule.id() == "kingfisher.aws.4"
        || rule
            .syntax()
            .depends_on_rule
            .iter()
            .flatten()
            .any(|dep| dep.variable.eq_ignore_ascii_case("AWS_SECRET_ACCESS_KEY"))
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_mime_type(input: &str) -> bool {
    if input.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let mut sections = input.split(';');
    let Some(essence) = sections.next().map(str::trim) else {
        return false;
    };
    let Some((ty, subty)) = essence.split_once('/') else {
        return false;
    };
    if !is_http_token(ty) || !is_http_token(subty) {
        return false;
    }
    for param in sections {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let Some((name, val)) = param.split_once('=') else {
            return false;
        };
        if !is_http_token(name.trim()) {
            return false;
        }
        let val = val.trim();
        if val.starts_with('"') {
            if val.len() < 2 || !val.ends_with('"') {
                return false;
            }
        } else if !is_http_token(val) {
            return false;
        }
    }
    true
}

fn escape_multipart_param(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            '"' => out.push_str("%22"),
            _ => out.push(ch),
        }
    }
    out
}

fn encode_multipart_form_data(parts: &[(&str, bool, Option<&str>, String)]) -> (String, Vec<u8>) {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    let mut boundary = format!("----kingfisher-{:016x}", hasher.finish());
    let mut suffix = 0u32;
    while parts.iter().any(|(_, _, _, content)| content.contains(&boundary)) {
        suffix = suffix.wrapping_add(1);
        boundary.push_str(&format!("{suffix:x}"));
    }

    let mut body = Vec::new();
    for (name, is_file, content_type, content) in parts {
        let escaped = escape_multipart_param(name);
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        body.extend_from_slice(escaped.as_bytes());
        body.push(b'"');
        if *is_file {
            body.extend_from_slice(b"; filename=\"");
            body.extend_from_slice(escaped.as_bytes());
            body.push(b'"');
        }
        body.extend_from_slice(b"\r\n");
        if let Some(ct) = content_type {
            body.extend_from_slice(b"Content-Type: ");
            body.extend_from_slice(ct.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(content.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(b"--\r\n");

    (format!("multipart/form-data; boundary={boundary}"), body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_encoder_validates_mime_and_escapes_headers() {
        assert!(is_valid_mime_type("application/json"));
        assert!(is_valid_mime_type("text/plain; charset=utf-8"));
        assert!(is_valid_mime_type("application/vnd.api+json; version=\"1\""));
        assert!(!is_valid_mime_type("not-a-mime"));
        assert!(!is_valid_mime_type("text/plain\r\nX-Injected: 1"));
        assert!(!is_valid_mime_type("text/"));

        let (ct, body) = encode_multipart_form_data(&[
            ("a\"b\r\n", false, None, "val".into()),
            ("upload.txt", true, Some("text/plain"), "hello".into()),
        ]);
        assert!(ct.starts_with("multipart/form-data; boundary=----kingfisher-"));
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("name=\"a%22b%0D%0A\"\r\n\r\nval\r\n"));
        assert!(text.contains(
            "name=\"upload.txt\"; filename=\"upload.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
        ));
    }

    #[tokio::test]
    async fn yaml_http_crypto_budget_spans_all_fields_and_resets_on_retry() {
        use axum::{Router, routing::post};
        use std::{
            net::Ipv4Addr,
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let app = Router::new().route(
            "/validate",
            post(move || {
                let status = if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    StatusCode::TOO_MANY_REQUESTS
                } else {
                    StatusCode::OK
                };
                async move { status }
            }),
        );
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = format!("http://{}/validate", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::builder().no_proxy().build().unwrap();
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let engine = ValidationEngine::new(&client, &parser).allow_internal_ips(true).retries(1);

        // Each field spends just over one third of the total budget and emits no extra text.
        let work = "{% for i in (1..1700) %}{% assign ignored = 'a' | sha512 %}{% endfor %}";
        for omit in ["none", "url", "headers", "body"] {
            let with_work = |field| if field == omit { "" } else { work };
            let mut rule =
                kingfisher_rules::RuleSyntax::new("custom.crypto", "Crypto test", "(token)");
            rule.validation = Some(
                serde_json::from_value(serde_json::json!({
                    "type": "Http", "content": {"request": {
                        "method": "POST",
                        "url": format!("{target}{}", with_work("url")),
                        "headers": {"x-proof": format!("proof{}", with_work("headers"))},
                        "body": format!("body{}", with_work("body")),
                        "response_matcher": [{"type":"StatusMatch","status":[200]}]
                    }}
                }))
                .unwrap(),
            );
            let result = engine.validate(&Rule::new(rule), &Object::new()).await;
            if omit == "none" {
                assert_eq!(result.reason, Some(ValidationReason::InvalidConfiguration));
                assert_eq!(calls.load(Ordering::SeqCst), 0);
            } else {
                assert_eq!(result.outcome, ValidationOutcome::VerifiedActive, "{omit}: {result:?}");
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        server.abort();
    }

    #[test]
    fn resolution_failures_distinguish_network_errors_from_policy_blocks() {
        let network = std::io::Error::other("resolver unavailable");
        assert_eq!(resolution_failure(&network).outcome, ValidationOutcome::Unavailable);
        let blocked = super::super::SsrfBlockedError("private address".into());
        assert_eq!(resolution_failure(&blocked).outcome, ValidationOutcome::Skipped);
    }

    #[tokio::test]
    async fn connect_time_ssrf_resolver_block_maps_to_target_blocked() {
        let client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(super::super::SsrfSafeResolver::new(false)))
            .build()
            .unwrap();
        let err = client
            .get("http://localhost:9/rebind")
            .send_async()
            .await
            .expect_err("connect-time SSRF resolver must refuse localhost");
        let result = request_failure(&err);
        assert_eq!(result.outcome, ValidationOutcome::Skipped);
        assert_eq!(result.reason, Some(ValidationReason::TargetBlocked));
    }

    #[test]
    fn fallback_does_not_probe_secondary_after_primary_exhausts_shared_deadline() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ExpireOnAdmission(AtomicUsize);

        impl HttpRequestGate for ExpireOnAdmission {
            fn wait(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
                Box::pin(async {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    // Expire the inherited HTTP budget just before sending. The engine
                    // still has time to retry or fall back if it mishandles the timeout.
                    super::super::limits::set_worker_deadline(Some(Instant::now()));
                })
            }
        }

        let gate = ExpireOnAdmission(AtomicUsize::new(0));
        let timeout = Duration::from_secs(30);
        // Mirror direct_revoke's client setup where Client::timeout matches engine timeout.
        let client = Client::builder().no_proxy().timeout(timeout).build().unwrap();
        let parser =
            kingfisher_rules::register_liquid_filters(liquid::ParserBuilder::with_stdlib())
                .build()
                .unwrap();
        let mut rule =
            kingfisher_rules::RuleSyntax::new("custom.deadline", "Deadline test", "(token)");
        rule.validation = Some(
            serde_json::from_value(serde_json::json!({
                "type": "Http",
                "content": {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1/primary",
                        "fallback_urls": ["http://127.0.0.1/secondary"],
                        "response_matcher": [{"type": "StatusMatch", "status": [200]}]
                    }
                }
            }))
            .unwrap(),
        );
        let rule = Rule::new(rule);
        let engine = ValidationEngine::new(&client, &parser)
            .http_fallbacks(true)
            .http_request_gate(Some(&gate))
            .allow_internal_ips(true)
            .timeout(timeout)
            .retries(1);

        // Isolate the thread-local deadline and join the worker before checking attempts.
        let result = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    engine.validate_direct_sync(
                        &rule,
                        &Object::new(),
                        Some(Instant::now() + timeout),
                    )
                })
                .join()
                .unwrap()
        });
        assert_eq!(result.outcome, ValidationOutcome::Unavailable);
        assert_eq!(result.reason, Some(ValidationReason::DeadlineExceeded));
        assert_eq!(gate.0.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod aws_tests {
    use super::*;
    use kingfisher_rules::liquid::model::Value;
    #[test]
    fn static_and_session_rules_bind_their_own_credential_shape() {
        let static_rule =
            Rule::new(kingfisher_rules::RuleSyntax::new("acme.static", "Static", "(token)"));
        let session_rule =
            Rule::new(kingfisher_rules::RuleSyntax::new("kingfisher.aws.4", "Session", "(token)"));
        let mut globals = Object::from_iter([
            ("TOKEN".into(), Value::scalar("primary")),
            ("AWS_SECRET_ACCESS_KEY".into(), Value::scalar("supporting-secret")),
        ]);
        assert_eq!(aws_credential_shape(&static_rule, &globals), ("primary".into(), None));
        assert_eq!(
            aws_credential_shape(&session_rule, &globals),
            ("supporting-secret".into(), Some("primary".into()))
        );
        globals.insert("AWS_SESSION_TOKEN".into(), Value::scalar("optional-session"));
        assert_eq!(
            aws_credential_shape(&static_rule, &globals),
            ("primary".into(), Some("optional-session".into()))
        );
        assert_eq!(
            aws_credential_shape(&session_rule, &globals),
            ("supporting-secret".into(), Some("primary".into()))
        );
    }
}

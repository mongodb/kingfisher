//! Lightweight pure-Rust AWS SDK configuration, credential, HTTP, endpoint, and error carrier
//! types replacing `aws-types`, `aws-credential-types`, `aws-smithy-runtime-api`, and
//! `aws-smithy-types`.

use std::{
    any::{Any, TypeId},
    borrow::Cow,
    collections::HashMap,
    error::Error as StdError,
    fmt,
    sync::Arc,
    time::{Duration, SystemTime},
};

pub use http::StatusCode;

/// Type-erased thread-safe error used across internal AWS protocol clients.
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// AWS region identifier (e.g. `"us-east-1"`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Region(Cow<'static, str>);

impl Region {
    pub fn new(region: impl Into<Cow<'static, str>>) -> Self {
        Self(region.into())
    }

    pub const fn from_static(region: &'static str) -> Self {
        Self(Cow::Borrowed(region))
    }
}

impl AsRef<str> for Region {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_ref())
    }
}

/// AWS 12-digit account ID attribute attached to credentials.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountId(String);

impl AccountId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for AccountId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for AccountId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// AWS SigV4 credentials.
#[derive(Clone)]
pub struct Credentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    expiry: Option<SystemTime>,
    provider_name: &'static str,
    account_id: Option<AccountId>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("provider_name", &self.provider_name)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"** redacted **")
            .field("session_token", &self.session_token.as_ref().map(|_| "** redacted **"))
            .field("expiry", &self.expiry)
            .field("account_id", &self.account_id)
            .finish()
    }
}

impl Credentials {
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
        expiry: Option<SystemTime>,
        provider_name: &'static str,
    ) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token,
            expiry,
            provider_name,
            account_id: None,
        }
    }

    pub fn builder() -> CredentialsBuilder {
        CredentialsBuilder::default()
    }

    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    pub fn secret_access_key(&self) -> &str {
        &self.secret_access_key
    }

    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }

    pub fn expiry(&self) -> Option<SystemTime> {
        self.expiry
    }

    pub fn provider_name(&self) -> &'static str {
        self.provider_name
    }

    pub fn account_id(&self) -> Option<&AccountId> {
        self.account_id.as_ref()
    }
}

#[derive(Default)]
pub struct CredentialsBuilder {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    expiry: Option<SystemTime>,
    provider_name: &'static str,
    account_id: Option<AccountId>,
}

impl CredentialsBuilder {
    pub fn access_key_id(mut self, value: impl Into<String>) -> Self {
        self.access_key_id = value.into();
        self
    }

    pub fn secret_access_key(mut self, value: impl Into<String>) -> Self {
        self.secret_access_key = value.into();
        self
    }

    pub fn session_token(mut self, value: impl Into<String>) -> Self {
        self.session_token = Some(value.into());
        self
    }

    pub fn set_session_token(mut self, value: Option<String>) -> Self {
        self.session_token = value;
        self
    }

    pub fn expiry(mut self, value: SystemTime) -> Self {
        self.expiry = Some(value);
        self
    }

    pub fn set_expiry(mut self, value: Option<SystemTime>) -> Self {
        self.expiry = value;
        self
    }

    pub fn provider_name(mut self, value: &'static str) -> Self {
        self.provider_name = value;
        self
    }

    pub fn account_id(mut self, value: impl Into<AccountId>) -> Self {
        self.account_id = Some(value.into());
        self
    }

    pub fn build(self) -> Credentials {
        Credentials {
            access_key_id: self.access_key_id,
            secret_access_key: self.secret_access_key,
            session_token: self.session_token,
            expiry: self.expiry,
            provider_name: self.provider_name,
            account_id: self.account_id,
        }
    }
}

/// Error returned while resolving AWS credentials.
#[derive(Debug)]
pub struct CredentialsError {
    message: String,
    source: Option<BoxError>,
}

impl CredentialsError {
    pub fn provider_error(source: impl Into<BoxError>) -> Self {
        let source = source.into();
        let message = source.to_string();
        Self { message, source: Some(source) }
    }

    pub fn not_loaded(message: impl Into<String>) -> Self {
        Self { message: message.into(), source: None }
    }

    pub fn unhandled(source: impl Into<BoxError>) -> Self {
        Self::provider_error(source)
    }
}

impl fmt::Display for CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for CredentialsError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source.as_deref().map(|err| err as &(dyn StdError + 'static))
    }
}

/// Provider of AWS [`Credentials`].
pub trait ProvideCredentials: Send + Sync + fmt::Debug {
    fn provide_credentials(&self) -> Result<Credentials, CredentialsError>;
}

impl ProvideCredentials for Credentials {
    fn provide_credentials(&self) -> Result<Credentials, CredentialsError> {
        Ok(self.clone())
    }
}

/// Shared, cheaply cloneable AWS credentials provider.
#[derive(Clone, Debug)]
pub struct SharedCredentialsProvider(Arc<dyn ProvideCredentials>);

impl SharedCredentialsProvider {
    pub fn new<P>(provider: P) -> Self
    where
        P: ProvideCredentials + 'static,
    {
        Self(Arc::new(provider))
    }
}

impl ProvideCredentials for SharedCredentialsProvider {
    fn provide_credentials(&self) -> Result<Credentials, CredentialsError> {
        self.0.provide_credentials()
    }
}

/// Bearer token value (retained for config compatibility tests).
#[derive(Clone, Debug)]
pub struct Token {
    token: String,
    expiry: Option<SystemTime>,
}

impl Token {
    pub fn new(token: impl Into<String>, expiry: Option<SystemTime>) -> Self {
        Self { token: token.into(), expiry }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn expiry(&self) -> Option<SystemTime> {
        self.expiry
    }
}

#[derive(Clone, Debug)]
pub struct SharedTokenProvider(Arc<Token>);

impl SharedTokenProvider {
    pub fn new(token: Token) -> Self {
        Self(Arc::new(token))
    }

    pub fn token(&self) -> &Token {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BehaviorVersion;

impl BehaviorVersion {
    pub fn latest() -> Self {
        Self
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StalledStreamProtectionConfig;

impl StalledStreamProtectionConfig {
    pub fn disabled() -> Self {
        Self
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Origin {
    ClientConfig,
    SharedConfig,
    SharedEnvironmentVariable,
    #[default]
    Unknown,
}

impl Origin {
    pub fn client_config() -> Self {
        Self::ClientConfig
    }

    pub fn shared_config() -> Self {
        Self::SharedConfig
    }

    pub fn shared_environment_variable() -> Self {
        Self::SharedEnvironmentVariable
    }

    pub fn is_client_config(self) -> bool {
        matches!(self, Self::ClientConfig | Self::SharedConfig)
    }
}

/// Lookup key for service-specific configuration overrides (e.g. `AWS_ENDPOINT_URL_S3`).
#[derive(Clone, Copy, Debug)]
pub struct ServiceConfigKey<'a> {
    service_id: &'a str,
    env: &'a str,
    profile: &'a str,
}

impl<'a> ServiceConfigKey<'a> {
    pub fn builder() -> ServiceConfigKeyBuilder<'a> {
        ServiceConfigKeyBuilder::default()
    }

    pub fn service_id(&self) -> &'a str {
        self.service_id
    }

    pub fn env(&self) -> &'a str {
        self.env
    }

    pub fn profile(&self) -> &'a str {
        self.profile
    }
}

#[derive(Default)]
pub struct ServiceConfigKeyBuilder<'a> {
    service_id: Option<&'a str>,
    env: Option<&'a str>,
    profile: Option<&'a str>,
}

impl<'a> ServiceConfigKeyBuilder<'a> {
    pub fn service_id(mut self, value: &'a str) -> Self {
        self.service_id = Some(value);
        self
    }

    pub fn env(mut self, value: &'a str) -> Self {
        self.env = Some(value);
        self
    }

    pub fn profile(mut self, value: &'a str) -> Self {
        self.profile = Some(value);
        self
    }

    pub fn build(self) -> Result<ServiceConfigKey<'a>, &'static str> {
        Ok(ServiceConfigKey {
            service_id: self.service_id.ok_or("missing service_id")?,
            env: self.env.ok_or("missing env")?,
            profile: self.profile.ok_or("missing profile")?,
        })
    }
}

/// Service-specific configuration loader attached to [`SdkConfig`].
pub trait LoadServiceConfig: Send + Sync + fmt::Debug {
    fn load_config(&self, key: ServiceConfigKey<'_>) -> Option<String>;
}

/// Account-ID-based endpoint routing mode (DynamoDB).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccountIdEndpointMode {
    #[default]
    Preferred,
    Disabled,
    Required,
}

/// Retry policy for AWS requests.
#[derive(Clone, Debug)]
pub struct RetryConfig {
    max_attempts: u32,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl RetryConfig {
    pub fn standard() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(20),
        }
    }

    pub fn adaptive() -> Self {
        Self::standard()
    }

    pub fn disabled() -> Self {
        Self { max_attempts: 1, initial_backoff: Duration::ZERO, max_backoff: Duration::ZERO }
    }

    pub fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    pub fn with_initial_backoff(mut self, initial_backoff: Duration) -> Self {
        self.initial_backoff = initial_backoff;
        self
    }

    pub fn with_max_backoff(mut self, max_backoff: Duration) -> Self {
        self.max_backoff = max_backoff;
        self
    }

    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    pub fn initial_backoff(&self) -> Duration {
        self.initial_backoff
    }

    pub fn max_backoff(&self) -> Duration {
        self.max_backoff
    }
}

/// Timeout policy for AWS requests.
#[derive(Clone, Debug, Default)]
pub struct TimeoutConfig {
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    operation_timeout: Option<Duration>,
    operation_attempt_timeout: Option<Duration>,
}

impl TimeoutConfig {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn builder() -> TimeoutConfigBuilder {
        TimeoutConfigBuilder::default()
    }

    pub fn connect_timeout(&self) -> Option<Duration> {
        self.connect_timeout
    }

    pub fn read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }

    pub fn operation_timeout(&self) -> Option<Duration> {
        self.operation_timeout
    }

    pub fn operation_attempt_timeout(&self) -> Option<Duration> {
        self.operation_attempt_timeout
    }
}

#[derive(Default)]
pub struct TimeoutConfigBuilder {
    inner: TimeoutConfig,
}

impl TimeoutConfigBuilder {
    pub fn connect_timeout(mut self, value: Duration) -> Self {
        self.inner.connect_timeout = Some(value);
        self
    }

    pub fn read_timeout(mut self, value: Duration) -> Self {
        self.inner.read_timeout = Some(value);
        self
    }

    pub fn operation_timeout(mut self, value: Duration) -> Self {
        self.inner.operation_timeout = Some(value);
        self
    }

    pub fn operation_attempt_timeout(mut self, value: Duration) -> Self {
        self.inner.operation_attempt_timeout = Some(value);
        self
    }

    pub fn build(self) -> TimeoutConfig {
        self.inner
    }
}

/// Clock source used for SigV4 signing timestamps.
pub trait TimeSource: Send + Sync + fmt::Debug {
    fn now(&self) -> SystemTime;
}

#[derive(Clone, Debug)]
pub struct SharedTimeSource(Arc<dyn TimeSource>);

impl SharedTimeSource {
    pub fn new<T: TimeSource + 'static>(source: T) -> Self {
        Self(Arc::new(source))
    }

    pub fn now(&self) -> SystemTime {
        self.0.now()
    }
}

/// Buffered HTTP body used by internal AWS clients.
#[derive(Clone, Debug, Default)]
pub struct SdkBody(Vec<u8>);

impl SdkBody {
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn bytes(&self) -> Option<&[u8]> {
        Some(&self.0)
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl From<Vec<u8>> for SdkBody {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl From<String> for SdkBody {
    fn from(value: String) -> Self {
        Self(value.into_bytes())
    }
}

impl From<&'static str> for SdkBody {
    fn from(value: &'static str) -> Self {
        Self(value.as_bytes().to_vec())
    }
}

impl From<&'static [u8]> for SdkBody {
    fn from(value: &'static [u8]) -> Self {
        Self(value.to_vec())
    }
}

/// Case-insensitive HTTP header multimap.
#[derive(Clone, Debug, Default)]
pub struct Headers(Vec<(String, String)>);

impl Headers {
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        self.0.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        self.0.push((name, value.into()));
    }

    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push((name.into(), value.into()));
    }
}

/// HTTP request carrier.
#[derive(Clone, Debug)]
pub struct HttpRequest {
    method: String,
    uri: String,
    headers: Headers,
    body: SdkBody,
}

impl HttpRequest {
    pub fn new(body: SdkBody) -> Self {
        Self { method: "GET".to_owned(), uri: "/".to_owned(), headers: Headers::default(), body }
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn uri(&self) -> &str {
        &self.uri
    }

    pub fn headers(&self) -> &Headers {
        &self.headers
    }

    pub fn headers_mut(&mut self) -> &mut Headers {
        &mut self.headers
    }

    pub fn body(&self) -> &SdkBody {
        &self.body
    }

    pub fn body_mut(&mut self) -> &mut SdkBody {
        &mut self.body
    }

    pub fn into_body(self) -> SdkBody {
        self.body
    }
}

impl TryFrom<http::Request<SdkBody>> for HttpRequest {
    type Error = BoxError;

    fn try_from(req: http::Request<SdkBody>) -> Result<Self, Self::Error> {
        let (parts, body) = req.into_parts();
        let mut headers = Headers::default();
        for (name, value) in &parts.headers {
            let val = value
                .to_str()
                .map_err(|err| BoxError::from(format!("non-UTF8 header `{name}`: {err}")))?;
            headers.append(name.as_str().to_owned(), val.to_owned());
        }
        Ok(Self {
            method: parts.method.as_str().to_owned(),
            uri: parts.uri.to_string(),
            headers,
            body,
        })
    }
}

/// HTTP response carrier.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    status: StatusCode,
    headers: Headers,
    body: SdkBody,
}

impl HttpResponse {
    pub fn new(status: StatusCode, body: SdkBody) -> Self {
        Self { status, headers: Headers::default(), body }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn headers(&self) -> &Headers {
        &self.headers
    }

    pub fn headers_mut(&mut self) -> &mut Headers {
        &mut self.headers
    }

    pub fn body(&self) -> &SdkBody {
        &self.body
    }

    pub fn body_mut(&mut self) -> &mut SdkBody {
        &mut self.body
    }

    pub fn into_body(self) -> SdkBody {
        self.body
    }

    pub fn map(self, f: impl FnOnce(SdkBody) -> SdkBody) -> Self {
        Self { status: self.status, headers: self.headers, body: f(self.body) }
    }
}

/// Retry classification for errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    TransientError,
    ThrottlingError,
    ClientError,
    ServerError,
    Unhandled,
}

pub trait ProvideErrorKind {
    fn retryable_error_kind(&self) -> Option<ErrorKind>;
    fn code(&self) -> Option<&str> {
        None
    }
}

/// Transport error returned by an [`HttpConnector`].
#[derive(Debug)]
pub struct ConnectorError {
    kind: ConnectorErrorKind,
    source: BoxError,
    never_connected: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectorErrorKind {
    User,
    Timeout,
    Io,
    Other,
}

impl ConnectorError {
    pub fn user(source: BoxError) -> Self {
        Self { kind: ConnectorErrorKind::User, source, never_connected: false }
    }

    pub fn timeout(source: BoxError) -> Self {
        Self { kind: ConnectorErrorKind::Timeout, source, never_connected: false }
    }

    pub fn io(source: BoxError) -> Self {
        Self { kind: ConnectorErrorKind::Io, source, never_connected: false }
    }

    pub fn other(source: BoxError, _error_kind: Option<ErrorKind>) -> Self {
        Self { kind: ConnectorErrorKind::Other, source, never_connected: false }
    }

    pub fn never_connected(mut self) -> Self {
        self.never_connected = true;
        self
    }

    pub fn is_timeout(&self) -> bool {
        self.kind == ConnectorErrorKind::Timeout
    }

    pub fn is_io(&self) -> bool {
        self.kind == ConnectorErrorKind::Io
    }

    pub fn is_user(&self) -> bool {
        self.kind == ConnectorErrorKind::User
    }

    pub fn is_other(&self) -> bool {
        self.kind == ConnectorErrorKind::Other
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.source)
    }
}

impl StdError for ConnectorError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.source.as_ref())
    }
}

/// Settings passed when acquiring an [`HttpConnector`].
#[derive(Clone, Debug, Default)]
pub struct HttpConnectorSettings {
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
}

impl HttpConnectorSettings {
    pub fn builder() -> HttpConnectorSettingsBuilder {
        HttpConnectorSettingsBuilder::default()
    }

    pub fn connect_timeout(&self) -> Option<Duration> {
        self.connect_timeout
    }

    pub fn read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }
}

#[derive(Default)]
pub struct HttpConnectorSettingsBuilder {
    inner: HttpConnectorSettings,
}

impl HttpConnectorSettingsBuilder {
    pub fn connect_timeout(mut self, value: Duration) -> Self {
        self.inner.connect_timeout = Some(value);
        self
    }

    pub fn set_connect_timeout(&mut self, value: Option<Duration>) -> &mut Self {
        self.inner.connect_timeout = value;
        self
    }

    pub fn read_timeout(mut self, value: Duration) -> Self {
        self.inner.read_timeout = Some(value);
        self
    }

    pub fn set_read_timeout(&mut self, value: Option<Duration>) -> &mut Self {
        self.inner.read_timeout = value;
        self
    }

    pub fn build(self) -> HttpConnectorSettings {
        self.inner
    }
}

/// Placeholder runtime components passed to [`HttpClient::http_connector`].
#[derive(Clone, Debug, Default)]
pub struct RuntimeComponents;

/// Placeholder configuration bag passed to error parsers.
#[derive(Debug, Default)]
pub struct ConfigBag;

impl ConfigBag {
    pub fn base() -> Self {
        Self
    }
}

/// Synchronous HTTP transport used by AWS protocol clients and test stubs.
pub trait HttpConnector: Send + Sync + fmt::Debug {
    fn call(&self, request: HttpRequest) -> Result<HttpResponse, ConnectorError>;
}

#[derive(Clone, Debug)]
pub struct SharedHttpConnector(Arc<dyn HttpConnector>);

impl SharedHttpConnector {
    pub fn new<C: HttpConnector + 'static>(connector: C) -> Self {
        Self(Arc::new(connector))
    }

    pub fn call(&self, request: HttpRequest) -> Result<HttpResponse, ConnectorError> {
        self.0.call(request)
    }
}

impl HttpConnector for SharedHttpConnector {
    fn call(&self, request: HttpRequest) -> Result<HttpResponse, ConnectorError> {
        self.0.call(request)
    }
}

/// Factory for [`SharedHttpConnector`].
pub trait HttpClient: Send + Sync + fmt::Debug {
    fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        components: &RuntimeComponents,
    ) -> SharedHttpConnector;
}

#[derive(Clone, Debug)]
pub struct SharedHttpClient(Arc<dyn HttpClient>);

impl SharedHttpClient {
    pub fn new<C: HttpClient + 'static>(client: C) -> Self {
        Self(Arc::new(client))
    }

    pub fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        self.0.http_connector(settings, components)
    }
}

struct FnHttpClient<F>(F);

impl<F> fmt::Debug for FnHttpClient<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FnHttpClient(..)")
    }
}

impl<F> HttpClient for FnHttpClient<F>
where
    F: Fn(&HttpConnectorSettings, &RuntimeComponents) -> SharedHttpConnector
        + Send
        + Sync
        + 'static,
{
    fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        (self.0)(settings, components)
    }
}

pub fn http_client_fn<F>(f: F) -> SharedHttpClient
where
    F: Fn(&HttpConnectorSettings, &RuntimeComponents) -> SharedHttpConnector
        + Send
        + Sync
        + 'static,
{
    SharedHttpClient::new(FnHttpClient(f))
}

/// Dynamic document value used for endpoint properties (`authSchemes`, `metricValues`).
#[derive(Clone, Debug, PartialEq)]
pub enum Document {
    Null,
    Bool(bool),
    String(String),
    Array(Vec<Document>),
    Object(HashMap<String, Document>),
}

impl Document {
    pub fn as_string(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

impl From<&str> for Document {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for Document {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<bool> for Document {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<Vec<Document>> for Document {
    fn from(value: Vec<Document>) -> Self {
        Self::Array(value)
    }
}

impl From<HashMap<String, Document>> for Document {
    fn from(value: HashMap<String, Document>) -> Self {
        Self::Object(value)
    }
}

/// Builder for an endpoint auth-scheme document entry (e.g. `sigv4`).
#[derive(Clone, Debug, PartialEq)]
pub struct EndpointAuthScheme {
    name: String,
    map: HashMap<String, Document>,
}

impl EndpointAuthScheme {
    pub fn with_capacity(name: &str, capacity: usize) -> Self {
        let mut map = HashMap::with_capacity(capacity + 1);
        map.insert("name".to_owned(), Document::from(name));
        Self { name: name.to_owned(), map }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn get(&self, key: &str) -> Option<&Document> {
        self.map.get(key)
    }

    pub fn put(mut self, name: impl Into<String>, value: impl Into<Document>) -> Self {
        self.map.insert(name.into(), value.into());
        self
    }

    pub fn property(self, name: impl Into<String>, value: impl Into<Document>) -> Self {
        self.put(name, value)
    }

    pub fn build(self) -> Document {
        Document::Object(self.map)
    }
}

impl From<EndpointAuthScheme> for Document {
    fn from(value: EndpointAuthScheme) -> Self {
        value.build()
    }
}

/// Resolved service endpoint URL, optional headers, and signing properties.
#[derive(Clone, Debug, PartialEq)]
pub struct Endpoint {
    url: String,
    headers: HashMap<String, Vec<String>>,
    properties: HashMap<String, Document>,
    auth_schemes: Vec<EndpointAuthScheme>,
}

impl Endpoint {
    pub fn builder() -> EndpointBuilder {
        EndpointBuilder::default()
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn headers(&self) -> impl Iterator<Item = (&str, impl Iterator<Item = &str>)> {
        self.headers.iter().map(|(k, vals)| (k.as_str(), vals.iter().map(String::as_str)))
    }

    pub fn properties(&self) -> &HashMap<String, Document> {
        &self.properties
    }

    pub fn auth_schemes(&self) -> &[EndpointAuthScheme] {
        &self.auth_schemes
    }
}

#[derive(Default)]
pub struct EndpointBuilder {
    url: String,
    headers: HashMap<String, Vec<String>>,
    properties: HashMap<String, Document>,
    auth_schemes: Vec<EndpointAuthScheme>,
}

impl EndpointBuilder {
    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.entry(name.into()).or_default().push(value.into());
        self
    }

    pub fn property(mut self, name: impl Into<String>, value: impl Into<Document>) -> Self {
        self.properties.insert(name.into(), value.into());
        self
    }

    pub fn auth_scheme(mut self, scheme: EndpointAuthScheme) -> Self {
        let doc = scheme.clone().build();
        self.auth_schemes.push(scheme);
        match self.properties.entry("authSchemes".to_owned()) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if let Document::Array(arr) = entry.get_mut() {
                    arr.push(doc);
                } else {
                    entry.insert(Document::Array(vec![doc]));
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Document::Array(vec![doc]));
            }
        }
        self
    }

    pub fn build(self) -> Endpoint {
        Endpoint {
            url: self.url,
            headers: self.headers,
            properties: self.properties,
            auth_schemes: self.auth_schemes,
        }
    }
}

/// Error returned while resolving an AWS service endpoint.
#[derive(Clone, Debug)]
pub struct ResolveEndpointError(String);

impl ResolveEndpointError {
    pub fn message(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ResolveEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for ResolveEndpointError {}

/// Type-erased property map used by [`Identity`] and [`EndpointResolverParams`].
#[derive(Default)]
struct PropertyMap(HashMap<TypeId, Box<dyn Any + Send + Sync>>);

impl fmt::Debug for PropertyMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PropertyMap").field("len", &self.0.len()).finish()
    }
}

impl PropertyMap {
    fn set<T: Send + Sync + 'static>(&mut self, value: T) {
        self.0.insert(TypeId::of::<T>(), Box::new(value));
    }

    fn get<T: 'static>(&self) -> Option<&T> {
        self.0.get(&TypeId::of::<T>()).and_then(|v| v.downcast_ref::<T>())
    }

    fn get_mut<T: 'static>(&mut self) -> Option<&mut T> {
        self.0.get_mut(&TypeId::of::<T>()).and_then(|v| v.downcast_mut::<T>())
    }
}

/// Identity carrier passed to endpoint resolvers (e.g. DynamoDB account-ID routing).
#[derive(Debug)]
pub struct Identity {
    data: Option<Box<dyn Any + Send + Sync>>,
    properties: PropertyMap,
}

impl Identity {
    pub fn new<T: Send + Sync + 'static>(data: T, _expiration: Option<SystemTime>) -> Self {
        Self { data: Some(Box::new(data)), properties: PropertyMap::default() }
    }

    pub fn builder() -> IdentityBuilder {
        IdentityBuilder::default()
    }

    pub fn data<T: 'static>(&self) -> Option<&T> {
        self.data.as_deref().and_then(|d| d.downcast_ref::<T>())
    }

    pub fn property<T: 'static>(&self) -> Option<&T> {
        self.properties.get::<T>()
    }
}

#[derive(Default)]
pub struct IdentityBuilder {
    data: Option<Box<dyn Any + Send + Sync>>,
    properties: PropertyMap,
}

impl IdentityBuilder {
    pub fn data<T: Send + Sync + 'static>(mut self, data: T) -> Self {
        self.data = Some(Box::new(data));
        self
    }

    pub fn set_property<T: Send + Sync + 'static>(&mut self, value: T) -> &mut Self {
        self.properties.set(value);
        self
    }

    pub fn build(self) -> Result<Identity, BoxError> {
        Ok(Identity { data: self.data, properties: self.properties })
    }
}

/// Parameters bag passed to [`ResolveEndpoint`].
#[derive(Debug, Default)]
pub struct EndpointResolverParams {
    properties: PropertyMap,
}

impl EndpointResolverParams {
    pub fn new<T: Send + Sync + 'static>(_params: T) -> Self {
        Self { properties: PropertyMap::default() }
    }

    pub fn get_property<T: 'static>(&self) -> Option<&T> {
        self.properties.get::<T>()
    }

    pub fn get_property_mut<T: 'static>(&mut self) -> Option<&mut T> {
        self.properties.get_mut::<T>()
    }

    pub fn set_property<T: Send + Sync + 'static>(&mut self, value: T) {
        self.properties.set(value);
    }
}

/// Service endpoint resolver.
pub trait ResolveEndpoint: Send + Sync + fmt::Debug {
    fn finalize_params(&self, _params: &mut EndpointResolverParams) -> Result<(), BoxError> {
        Ok(())
    }

    fn resolve_endpoint(&self, params: &EndpointResolverParams) -> Result<Endpoint, BoxError>;
}

#[derive(Clone, Debug)]
pub struct SharedEndpointResolver(Arc<dyn ResolveEndpoint>);

impl SharedEndpointResolver {
    pub fn new<R: ResolveEndpoint + 'static>(resolver: R) -> Self {
        Self(Arc::new(resolver))
    }

    pub fn finalize_params(&self, params: &mut EndpointResolverParams) -> Result<(), BoxError> {
        self.0.finalize_params(params)
    }

    pub fn resolve_endpoint(&self, params: &EndpointResolverParams) -> Result<Endpoint, BoxError> {
        self.0.resolve_endpoint(params)
    }
}

/// Metadata parsed from an AWS service error response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrorMetadata {
    code: Option<String>,
    message: Option<String>,
    extras: HashMap<String, String>,
}

impl ErrorMetadata {
    pub fn builder() -> ErrorMetadataBuilder {
        ErrorMetadataBuilder::default()
    }

    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    pub fn extra(&self, key: &str) -> Option<&str> {
        self.extras.get(key).map(String::as_str)
    }
}

impl fmt::Display for ErrorMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.code(), self.message()) {
            (Some(code), Some(message)) => write!(f, "{code}: {message}"),
            (Some(code), None) => f.write_str(code),
            (None, Some(message)) => f.write_str(message),
            (None, None) => f.write_str("unhandled AWS service error"),
        }
    }
}

impl StdError for ErrorMetadata {}

#[derive(Clone, Debug, Default)]
pub struct ErrorMetadataBuilder {
    code: Option<String>,
    message: Option<String>,
    extras: HashMap<String, String>,
}

impl ErrorMetadataBuilder {
    pub fn code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    pub fn set_code(&mut self, code: Option<String>) -> &mut Self {
        self.code = code;
        self
    }

    pub fn message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    pub fn set_message(&mut self, message: Option<String>) -> &mut Self {
        self.message = message;
        self
    }

    pub fn custom(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extras.insert(key.into(), value.into());
        self
    }

    pub fn build(self) -> ErrorMetadata {
        ErrorMetadata { code: self.code, message: self.message, extras: self.extras }
    }
}

pub trait ProvideErrorMetadata {
    fn meta(&self) -> &ErrorMetadata;

    fn code(&self) -> Option<&str> {
        self.meta().code()
    }

    fn message(&self) -> Option<&str> {
        self.meta().message()
    }
}

pub const AWS_REQUEST_ID_KEY: &str = "aws_request_id";

pub trait RequestId {
    fn request_id(&self) -> Option<&str>;
}

impl<T: ProvideErrorMetadata + ?Sized> RequestId for T {
    fn request_id(&self) -> Option<&str> {
        self.meta().extra(AWS_REQUEST_ID_KEY)
    }
}

pub fn apply_request_id(
    mut builder: ErrorMetadataBuilder,
    headers: &Headers,
) -> ErrorMetadataBuilder {
    if !builder.extras.contains_key(AWS_REQUEST_ID_KEY)
        && let Some(id) =
            headers.get("x-amzn-requestid").or_else(|| headers.get("x-amz-request-id"))
    {
        builder = builder.custom(AWS_REQUEST_ID_KEY, id.to_owned());
    }
    builder
}

/// Request-builder validation error.
#[derive(Clone, Debug)]
pub struct BuildError {
    field: &'static str,
    details: String,
}

impl BuildError {
    pub fn missing_field(field: &'static str, details: impl Into<String>) -> Self {
        Self { field, details: details.into() }
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "missing field `{}`: {}", self.field, self.details)
    }
}

impl StdError for BuildError {}

/// Operation-level SDK error mirroring `aws_smithy_runtime_api::client::result::SdkError`.
#[derive(Debug)]
pub enum SdkError<E, R = HttpResponse> {
    ConstructionFailure(BoxError),
    TimeoutError(BoxError),
    DispatchFailure(ConnectorError),
    ResponseError { err: BoxError, raw: R },
    ServiceError { err: E, raw: R },
}

impl<E, R> SdkError<E, R> {
    pub fn construction_failure(err: impl Into<BoxError>) -> Self {
        Self::ConstructionFailure(err.into())
    }

    pub fn dispatch_failure(err: ConnectorError) -> Self {
        Self::DispatchFailure(err)
    }

    pub fn response_error(err: impl Into<BoxError>, raw: R) -> Self {
        Self::ResponseError { err: err.into(), raw }
    }

    pub fn service_error(err: E, raw: R) -> Self {
        Self::ServiceError { err, raw }
    }

    pub fn as_service_error(&self) -> Option<&E> {
        match self {
            Self::ServiceError { err, .. } => Some(err),
            _ => None,
        }
    }

    pub fn into_service_error(self) -> E {
        match self {
            Self::ServiceError { err, .. } => err,
            _ => panic!("called `SdkError::into_service_error()` on a non-service error"),
        }
    }

    pub fn raw_response(&self) -> Option<&R> {
        match self {
            Self::ResponseError { raw, .. } | Self::ServiceError { raw, .. } => Some(raw),
            _ => None,
        }
    }
}

impl<E: fmt::Display, R> fmt::Display for SdkError<E, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConstructionFailure(err) => write!(f, "failed to construct request: {err}"),
            Self::TimeoutError(err) => write!(f, "request timed out: {err}"),
            Self::DispatchFailure(err) => write!(f, "dispatch failure: {err}"),
            Self::ResponseError { err, .. } => write!(f, "response error: {err}"),
            Self::ServiceError { err, .. } => write!(f, "service error: {err}"),
        }
    }
}

impl<E: StdError + 'static, R: fmt::Debug> StdError for SdkError<E, R> {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::ConstructionFailure(err)
            | Self::TimeoutError(err)
            | Self::ResponseError { err, .. } => Some(err.as_ref()),
            Self::DispatchFailure(err) => Some(err),
            Self::ServiceError { err, .. } => Some(err),
        }
    }
}

impl<E: ProvideErrorMetadata, R> ProvideErrorMetadata for SdkError<E, R> {
    fn meta(&self) -> &ErrorMetadata {
        match self {
            Self::ServiceError { err, .. } => err.meta(),
            _ => {
                static EMPTY: std::sync::OnceLock<ErrorMetadata> = std::sync::OnceLock::new();
                EMPTY.get_or_init(ErrorMetadata::default)
            }
        }
    }
}

/// Shared AWS client configuration carrying region, credentials, endpoints, HTTP client,
/// retry policy, and timeout settings.
#[derive(Clone, Debug, Default)]
pub struct SdkConfig {
    region: Option<Region>,
    credentials_provider: Option<SharedCredentialsProvider>,
    token_provider: Option<SharedTokenProvider>,
    endpoint_url: Option<String>,
    origins: HashMap<String, Origin>,
    service_config: Option<Arc<dyn LoadServiceConfig>>,
    use_fips: Option<bool>,
    use_dual_stack: Option<bool>,
    account_id_endpoint_mode: Option<AccountIdEndpointMode>,
    http_client: Option<SharedHttpClient>,
    retry_config: Option<RetryConfig>,
    timeout_config: Option<TimeoutConfig>,
    time_source: Option<SharedTimeSource>,
    behavior_version: Option<BehaviorVersion>,
    stalled_stream_protection: Option<StalledStreamProtectionConfig>,
}

impl SdkConfig {
    pub fn builder() -> SdkConfigBuilder {
        SdkConfigBuilder::default()
    }

    pub fn to_builder(&self) -> SdkConfigBuilder {
        self.clone().into_builder()
    }

    pub fn into_builder(self) -> SdkConfigBuilder {
        SdkConfigBuilder { inner: self }
    }

    pub fn region(&self) -> Option<&Region> {
        self.region.as_ref()
    }

    pub fn credentials_provider(&self) -> Option<SharedCredentialsProvider> {
        self.credentials_provider.clone()
    }

    pub fn endpoint_url(&self) -> Option<&str> {
        self.endpoint_url.as_deref()
    }

    pub fn get_origin(&self, name: &str) -> Origin {
        self.origins.get(name).copied().unwrap_or(Origin::Unknown)
    }

    pub fn service_config(&self) -> Option<&dyn LoadServiceConfig> {
        self.service_config.as_deref()
    }

    pub fn use_fips(&self) -> Option<bool> {
        self.use_fips
    }

    pub fn use_dual_stack(&self) -> Option<bool> {
        self.use_dual_stack
    }

    pub fn account_id_endpoint_mode(&self) -> Option<&AccountIdEndpointMode> {
        self.account_id_endpoint_mode.as_ref()
    }

    pub fn http_client(&self) -> Option<SharedHttpClient> {
        self.http_client.clone()
    }

    pub fn retry_config(&self) -> Option<&RetryConfig> {
        self.retry_config.as_ref()
    }

    pub fn timeout_config(&self) -> Option<&TimeoutConfig> {
        self.timeout_config.as_ref()
    }

    pub fn time_source(&self) -> Option<SharedTimeSource> {
        self.time_source.clone()
    }
}

#[derive(Default)]
pub struct SdkConfigBuilder {
    inner: SdkConfig,
}

impl SdkConfigBuilder {
    pub fn region(mut self, region: impl Into<Option<Region>>) -> Self {
        self.inner.region = region.into();
        self
    }

    pub fn set_region(&mut self, region: Option<Region>) -> &mut Self {
        self.inner.region = region;
        self
    }

    pub fn credentials_provider(mut self, provider: SharedCredentialsProvider) -> Self {
        self.inner.credentials_provider = Some(provider);
        self
    }

    pub fn set_credentials_provider(
        &mut self,
        provider: Option<SharedCredentialsProvider>,
    ) -> &mut Self {
        self.inner.credentials_provider = provider;
        self
    }

    pub fn token_provider(mut self, provider: SharedTokenProvider) -> Self {
        self.inner.token_provider = Some(provider);
        self
    }

    pub fn endpoint_url(mut self, url: impl Into<String>) -> Self {
        self.inner.endpoint_url = Some(url.into());
        self
    }

    pub fn set_endpoint_url(&mut self, url: Option<String>) -> &mut Self {
        self.inner.endpoint_url = url;
        self
    }

    pub fn insert_origin(&mut self, key: impl Into<String>, origin: Origin) -> &mut Self {
        self.inner.origins.insert(key.into(), origin);
        self
    }

    pub fn service_config<C: LoadServiceConfig + 'static>(mut self, config: C) -> Self {
        self.inner.service_config = Some(Arc::new(config));
        self
    }

    pub fn use_fips(mut self, use_fips: bool) -> Self {
        self.inner.use_fips = Some(use_fips);
        self
    }

    pub fn set_use_fips(&mut self, use_fips: Option<bool>) -> &mut Self {
        self.inner.use_fips = use_fips;
        self
    }

    pub fn use_dual_stack(mut self, use_dual_stack: bool) -> Self {
        self.inner.use_dual_stack = Some(use_dual_stack);
        self
    }

    pub fn set_use_dual_stack(&mut self, use_dual_stack: Option<bool>) -> &mut Self {
        self.inner.use_dual_stack = use_dual_stack;
        self
    }

    pub fn account_id_endpoint_mode(mut self, mode: AccountIdEndpointMode) -> Self {
        self.inner.account_id_endpoint_mode = Some(mode);
        self
    }

    pub fn set_account_id_endpoint_mode(
        &mut self,
        mode: Option<AccountIdEndpointMode>,
    ) -> &mut Self {
        self.inner.account_id_endpoint_mode = mode;
        self
    }

    pub fn http_client(mut self, client: SharedHttpClient) -> Self {
        self.inner.http_client = Some(client);
        self
    }

    pub fn retry_config(mut self, config: RetryConfig) -> Self {
        self.inner.retry_config = Some(config);
        self
    }

    pub fn timeout_config(mut self, config: TimeoutConfig) -> Self {
        self.inner.timeout_config = Some(config);
        self
    }

    pub fn time_source(mut self, source: SharedTimeSource) -> Self {
        self.inner.time_source = Some(source);
        self
    }

    pub fn behavior_version(mut self, version: BehaviorVersion) -> Self {
        self.inner.behavior_version = Some(version);
        self
    }

    pub fn stalled_stream_protection(mut self, config: StalledStreamProtectionConfig) -> Self {
        self.inner.stalled_stream_protection = Some(config);
        self
    }

    pub fn build(self) -> SdkConfig {
        self.inner
    }
}

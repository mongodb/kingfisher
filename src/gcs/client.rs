//! Only the read-only Storage JSON API operations and Google OAuth2/ADC token
//! acquisition used by the scanner.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::Engine;
use futures::Stream;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use kingfisher_scanner::validation::limits::{NetworkLimits, ResourceConnectTimeout};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{RequestBuilder, Response, StatusCode, header::AUTHORIZATION};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::Mutex;

const SCOPES: [&str; 2] = [
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/devstorage.full_control",
];
const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_TOKEN_ERROR_BYTES: usize = 4 * 1024;
const PATH_ESCAPE: &AsciiSet =
    &NON_ALPHANUMERIC.remove(b'*').remove(b'-').remove(b'.').remove(b'_');

#[derive(Clone, Deserialize)]
pub struct CredentialsFile {
    #[serde(rename = "type")]
    pub cred_type: String,
    pub client_email: Option<String>,
    pub private_key: Option<String>,
    pub private_key_id: Option<String>,
    pub token_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub refresh_token: Option<String>,
    pub service_account_impersonation_url: Option<String>,
    pub source_credentials: Option<Box<CredentialsFile>>,
}

impl std::fmt::Debug for CredentialsFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialsFile")
            .field("cred_type", &self.cred_type)
            .finish_non_exhaustive()
    }
}

impl CredentialsFile {
    pub async fn new_from_file(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let raw = tokio::fs::read_to_string(path.as_ref())
            .await
            .map_err(|e| AuthError::Io(e.to_string()))?;
        Self::new_from_str(&raw)
    }

    pub fn new_from_str(raw: &str) -> Result<Self, AuthError> {
        serde_json::from_slice(raw.as_bytes())
            .map_err(|e| AuthError::InvalidCredentials(e.to_string()))
    }

    fn from_adc_env_or_file() -> Result<Option<Self>, AuthError> {
        if let Ok(raw) = std::env::var("GOOGLE_APPLICATION_CREDENTIALS_JSON")
            && !raw.trim().is_empty()
        {
            if let Ok(parsed) = Self::new_from_str(&raw) {
                return Ok(Some(parsed));
            }
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(raw.trim())
                && let Ok(text) = String::from_utf8(decoded)
            {
                return Self::new_from_str(&text).map(Some);
            }
            return Err(AuthError::InvalidCredentials(
                "GOOGLE_APPLICATION_CREDENTIALS_JSON is neither valid JSON nor base64 JSON".into(),
            ));
        }

        if let Ok(path) = std::env::var("GOOGLE_APPLICATION_CREDENTIALS")
            && !path.trim().is_empty()
        {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| AuthError::Io(format!("failed to read {path}: {e}")))?;
            return Self::new_from_str(&raw).map(Some);
        }

        if let Some(default_path) = default_adc_path()
            && default_path.is_file()
        {
            let raw = std::fs::read_to_string(&default_path).map_err(|e| {
                AuthError::Io(format!("failed to read {}: {e}", default_path.display()))
            })?;
            return Self::new_from_str(&raw).map(Some);
        }

        Ok(None)
    }
}

fn default_adc_path() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("APPDATA")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .map(|dir| dir.join("gcloud").join("application_default_credentials.json"))
    } else {
        std::env::var_os("HOME").map(PathBuf::from).map(|home| {
            home.join(".config").join("gcloud").join("application_default_credentials.json")
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("failed to read GCS credentials: {0}")]
    Io(String),
    #[error("invalid GCS credentials: {0}")]
    InvalidCredentials(String),
    #[error("unsupported GCS credentials type: {0}")]
    UnsupportedType(String),
    #[error("failed to sign GCS service account JWT: {0}")]
    Jwt(String),
    #[error("GCS token request failed: {0}")]
    Http(String),
}

#[derive(Clone)]
enum TokenStrategy {
    ServiceAccount {
        client_email: String,
        private_key_pem: String,
        private_key_id: Option<String>,
        token_uri: String,
        scopes: Vec<String>,
    },
    AuthorizedUser {
        client_id: String,
        client_secret: String,
        refresh_token: String,
        token_uri: String,
    },
    ImpersonatedServiceAccount {
        source: Box<TokenStrategy>,
        impersonation_url: String,
        scopes: Vec<String>,
    },
    MetadataServer {
        scopes: Vec<String>,
    },
}

impl TokenStrategy {
    fn from_credentials(creds: CredentialsFile, scopes: &[&str]) -> Result<Self, AuthError> {
        let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
        match creds.cred_type.as_str() {
            "service_account" => {
                let client_email = creds.client_email.ok_or_else(|| {
                    AuthError::InvalidCredentials("missing service_account client_email".into())
                })?;
                let private_key_pem = creds.private_key.ok_or_else(|| {
                    AuthError::InvalidCredentials("missing service_account private_key".into())
                })?;
                let token_uri = creds.token_uri.unwrap_or_else(|| DEFAULT_TOKEN_URI.to_string());
                Ok(Self::ServiceAccount {
                    client_email,
                    private_key_pem,
                    private_key_id: creds.private_key_id,
                    token_uri,
                    scopes,
                })
            }
            "authorized_user" => {
                let client_id = creds.client_id.ok_or_else(|| {
                    AuthError::InvalidCredentials("missing authorized_user client_id".into())
                })?;
                let client_secret = creds.client_secret.ok_or_else(|| {
                    AuthError::InvalidCredentials("missing authorized_user client_secret".into())
                })?;
                let refresh_token = creds.refresh_token.ok_or_else(|| {
                    AuthError::InvalidCredentials("missing authorized_user refresh_token".into())
                })?;
                let token_uri = creds.token_uri.unwrap_or_else(|| DEFAULT_TOKEN_URI.to_string());
                Ok(Self::AuthorizedUser { client_id, client_secret, refresh_token, token_uri })
            }
            "impersonated_service_account" => {
                let impersonation_url =
                    creds.service_account_impersonation_url.ok_or_else(|| {
                        AuthError::InvalidCredentials(
                            "missing service_account_impersonation_url".into(),
                        )
                    })?;
                let source_creds = creds.source_credentials.ok_or_else(|| {
                    AuthError::InvalidCredentials(
                        "missing source_credentials for impersonated_service_account".into(),
                    )
                })?;
                let source = Box::new(Self::from_credentials(
                    *source_creds,
                    &["https://www.googleapis.com/auth/cloud-platform"],
                )?);
                Ok(Self::ImpersonatedServiceAccount { source, impersonation_url, scopes })
            }
            other => Err(AuthError::UnsupportedType(other.to_string())),
        }
    }

    fn cache_auth_scope(&self) -> String {
        match self {
            Self::ServiceAccount {
                client_email,
                private_key_pem,
                private_key_id,
                token_uri,
                ..
            } => crate::object_cache::auth_scope_fingerprint(
                "gcs-sa",
                &[
                    client_email.as_bytes(),
                    private_key_id.as_deref().unwrap_or("").as_bytes(),
                    token_uri.as_bytes(),
                    private_key_pem.as_bytes(),
                ],
            ),
            Self::AuthorizedUser { client_id, refresh_token, token_uri, .. } => {
                crate::object_cache::auth_scope_fingerprint(
                    "gcs-user",
                    &[client_id.as_bytes(), refresh_token.as_bytes(), token_uri.as_bytes()],
                )
            }
            Self::ImpersonatedServiceAccount { source, impersonation_url, .. } => {
                let source_scope = source.cache_auth_scope();
                crate::object_cache::auth_scope_fingerprint(
                    "gcs-impersonated",
                    &[impersonation_url.as_bytes(), source_scope.as_bytes()],
                )
            }
            Self::MetadataServer { .. } => {
                let host = std::env::var("GCE_METADATA_HOST")
                    .unwrap_or_else(|_| "metadata.google.internal".to_string());
                crate::object_cache::auth_scope_fingerprint("gcs-metadata", &[host.as_bytes()])
            }
        }
    }

    fn fetch<'a>(
        &'a self,
        http: &'a reqwest::Client,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<CachedToken, AuthError>> + Send + 'a>,
    > {
        Box::pin(async move {
            match self {
                Self::ServiceAccount {
                    client_email,
                    private_key_pem,
                    private_key_id,
                    token_uri,
                    scopes,
                } => {
                    // Ensure AWS-LC crypto provider is installed before signing even if no
                    // TLS/JWT subsystem has run yet.
                    let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
                    let now =
                        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                    let mut header = Header::new(Algorithm::RS256);
                    header.kid = private_key_id.clone();

                    #[derive(Serialize)]
                    struct JwtClaims<'a> {
                        iss: &'a str,
                        scope: String,
                        aud: &'a str,
                        iat: u64,
                        exp: u64,
                    }

                    let claims = JwtClaims {
                        iss: client_email,
                        scope: scopes.join(" "),
                        aud: token_uri,
                        iat: now,
                        exp: now + 3600,
                    };
                    let key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
                        .map_err(|e| AuthError::Jwt(e.to_string()))?;
                    let assertion = jsonwebtoken::encode(&header, &claims, &key)
                        .map_err(|e| AuthError::Jwt(e.to_string()))?;

                    let resp = http
                        .post(token_uri)
                        .form(&[
                            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                            ("assertion", assertion.as_str()),
                        ])
                        .send()
                        .await
                        .map_err(|e| AuthError::Http(e.to_string()))?;
                    parse_oauth_token_response(resp).await
                }
                Self::AuthorizedUser { client_id, client_secret, refresh_token, token_uri } => {
                    #[derive(Serialize)]
                    struct RefreshRequest<'a> {
                        client_id: &'a str,
                        client_secret: &'a str,
                        grant_type: &'static str,
                        refresh_token: &'a str,
                    }

                    let resp = http
                        .post(token_uri)
                        .json(&RefreshRequest {
                            client_id,
                            client_secret,
                            grant_type: "refresh_token",
                            refresh_token,
                        })
                        .send()
                        .await
                        .map_err(|e| AuthError::Http(e.to_string()))?;
                    parse_oauth_token_response(resp).await
                }
                Self::ImpersonatedServiceAccount { source, impersonation_url, scopes } => {
                    let source_token = source.fetch(http).await?;
                    #[derive(Serialize)]
                    struct ImpersonateRequest<'a> {
                        scope: &'a [String],
                    }
                    #[derive(Deserialize)]
                    #[serde(rename_all = "camelCase")]
                    struct ImpersonateResponse {
                        access_token: String,
                    }
                    let resp = http
                        .post(impersonation_url)
                        .header(AUTHORIZATION, source_token.header_value)
                        .json(&ImpersonateRequest { scope: scopes })
                        .send()
                        .await
                        .map_err(|e| AuthError::Http(e.to_string()))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let body = read_bounded_error_text(resp, MAX_TOKEN_ERROR_BYTES).await;
                        return Err(AuthError::Http(format!("HTTP {status}: {body}")));
                    }
                    let body = read_bounded_bytes(resp, MAX_TOKEN_RESPONSE_BYTES).await?;
                    let parsed: ImpersonateResponse = serde_json::from_slice(&body)
                        .map_err(|e| AuthError::Http(e.to_string()))?;
                    Ok(CachedToken {
                        header_value: format!("Bearer {}", parsed.access_token),
                        refresh_at: Instant::now() + Duration::from_secs(3000),
                    })
                }
                Self::MetadataServer { scopes } => {
                    let host = std::env::var("GCE_METADATA_HOST")
                        .unwrap_or_else(|_| "metadata.google.internal".to_string());
                    let url = format!(
                        "http://{host}/computeMetadata/v1/instance/service-accounts/default/token"
                    );
                    let resp = http
                        .get(&url)
                        .query(&[("scopes", scopes.join(","))])
                        .header("Metadata-Flavor", "Google")
                        .timeout(Duration::from_secs(2))
                        .send()
                        .await
                        .map_err(|e| AuthError::Http(e.to_string()))?;
                    parse_oauth_token_response(resp).await
                }
            }
        })
    }
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

async fn read_bounded_bytes(mut resp: Response, max_bytes: usize) -> Result<Vec<u8>, AuthError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(AuthError::Http(format!(
            "token response body ({len} bytes) exceeds {max_bytes}-byte limit"
        )));
    }
    let cap = resp.content_length().map(|l| (l as usize).min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    while let Some(chunk) = resp.chunk().await.map_err(|e| AuthError::Http(e.to_string()))? {
        if chunk.len() > max_bytes.saturating_sub(buf.len()) {
            return Err(AuthError::Http(format!(
                "token response body exceeds {max_bytes}-byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_bounded_error_text(mut resp: Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn parse_oauth_token_response(resp: Response) -> Result<CachedToken, AuthError> {
    let status = resp.status();
    if !status.is_success() {
        let body = read_bounded_error_text(resp, MAX_TOKEN_ERROR_BYTES).await;
        return Err(AuthError::Http(format!("HTTP {status}: {body}")));
    }
    let body = read_bounded_bytes(resp, MAX_TOKEN_RESPONSE_BYTES).await?;
    let parsed: OAuthTokenResponse =
        serde_json::from_slice(&body).map_err(|e| AuthError::Http(e.to_string()))?;
    let token_type = parsed.token_type.as_deref().filter(|s| !s.is_empty()).unwrap_or("Bearer");
    let expires_in = parsed.expires_in.unwrap_or(3600);
    let ttl = Duration::from_secs(expires_in).saturating_sub(TOKEN_REFRESH_MARGIN);
    Ok(CachedToken {
        header_value: format!("{token_type} {}", parsed.access_token),
        refresh_at: Instant::now() + ttl,
    })
}

#[derive(Clone)]
struct CachedToken {
    header_value: String,
    refresh_at: Instant,
}

#[derive(Clone)]
pub struct TokenProvider {
    http: reqwest::Client,
    strategy: Arc<TokenStrategy>,
    cached: Arc<Mutex<CachedToken>>,
}

impl TokenProvider {
    pub async fn new_default() -> Result<Self, AuthError> {
        let strategy = match CredentialsFile::from_adc_env_or_file()? {
            Some(creds) => TokenStrategy::from_credentials(creds, &SCOPES)?,
            None => TokenStrategy::MetadataServer {
                scopes: SCOPES.iter().map(|s| (*s).to_string()).collect(),
            },
        };
        Self::from_strategy(strategy).await
    }

    pub async fn new_with_credentials(credentials: CredentialsFile) -> Result<Self, AuthError> {
        let strategy = TokenStrategy::from_credentials(credentials, &SCOPES)?;
        Self::from_strategy(strategy).await
    }

    async fn from_strategy(strategy: TokenStrategy) -> Result<Self, AuthError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .resource_connect_timeout(Duration::from_secs(15));
        if !NetworkLimits::current().no_timeouts {
            builder = builder.read_timeout(Duration::from_secs(30));
        }
        let http = builder.build().map_err(|e| AuthError::Http(e.to_string()))?;
        let initial = strategy.fetch(&http).await?;
        Ok(Self { http, strategy: Arc::new(strategy), cached: Arc::new(Mutex::new(initial)) })
    }

    pub async fn token(&self) -> Result<String, AuthError> {
        let mut guard = self.cached.lock().await;
        if Instant::now() < guard.refresh_at {
            return Ok(guard.header_value.clone());
        }
        let fresh = self.strategy.fetch(&self.http).await?;
        let header = fresh.header_value.clone();
        *guard = fresh;
        Ok(header)
    }

    pub(super) fn cache_auth_scope(&self) -> String {
        self.strategy.cache_auth_scope()
    }
}

pub(super) struct ClientConfig {
    pub(super) storage_endpoint: String,
    pub(super) token_provider: Option<TokenProvider>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self { storage_endpoint: "https://storage.googleapis.com".into(), token_provider: None }
    }
}

impl ClientConfig {
    pub(super) fn anonymous(mut self) -> Self {
        self.token_provider = None;
        self
    }

    pub(super) async fn with_auth(mut self) -> Result<Self, AuthError> {
        self.token_provider = Some(TokenProvider::new_default().await?);
        Ok(self)
    }

    pub(super) async fn with_credentials(
        mut self,
        credentials: CredentialsFile,
    ) -> Result<Self, AuthError> {
        self.token_provider = Some(TokenProvider::new_with_credentials(credentials).await?);
        Ok(self)
    }
}

pub(super) struct Client {
    http: reqwest::Client,
    endpoint: String,
    token_provider: Option<TokenProvider>,
}

impl Client {
    pub(super) fn new(config: ClientConfig) -> Self {
        let mut builder =
            reqwest::Client::builder().resource_connect_timeout(Duration::from_secs(30));
        if !NetworkLimits::current().no_timeouts {
            builder = builder.read_timeout(Duration::from_secs(60));
        }
        let http = builder.build().unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            endpoint: format!("{}/storage/v1", config.storage_endpoint.trim_end_matches('/')),
            token_provider: config.token_provider,
        }
    }

    pub(super) fn cache_auth_scope(&self) -> String {
        self.token_provider
            .as_ref()
            .map(TokenProvider::cache_auth_scope)
            .unwrap_or_else(|| "anonymous".to_owned())
    }

    pub(super) fn cache_source(&self, bucket: &str) -> String {
        if self.endpoint == "https://storage.googleapis.com/storage/v1" {
            format!("gs://{bucket}")
        } else {
            format!("{}|gs://{bucket}", self.endpoint)
        }
    }

    fn objects_url(&self, bucket: &str, object: Option<&str>) -> String {
        let mut url =
            format!("{}/b/{}/o", self.endpoint, utf8_percent_encode(bucket, PATH_ESCAPE),);
        if let Some(object) = object {
            url.push('/');
            url.push_str(&utf8_percent_encode(object, PATH_ESCAPE).to_string());
        }
        url
    }

    async fn send(&self, builder: RequestBuilder) -> Result<Response, Error> {
        let mut builder = builder
            .header("X-Goog-Api-Client", "rust")
            .header(reqwest::header::USER_AGENT, concat!("kingfisher/", env!("CARGO_PKG_VERSION")));
        if let Some(provider) = &self.token_provider {
            let token = provider.token().await.map_err(Error::Auth)?;
            builder = builder.header(AUTHORIZATION, token);
        }
        let response = builder.send().await?;
        let error = match response.error_for_status_ref() {
            Ok(_) => return Ok(response),
            Err(error) => error,
        };
        let status = response.status();
        match response.json::<ErrorResponse>().await {
            Ok(body) => Err(Error::Response { status, message: body.error.message }),
            Err(_) => Err(Error::HttpClient(error)),
        }
    }

    pub(super) async fn list_objects(
        &self,
        request: &ListObjectsRequest,
    ) -> Result<ListObjectsResponse, Error> {
        let builder = self.http.get(self.objects_url(&request.bucket, None)).query(request);
        Ok(self.send(builder).await?.json().await?)
    }

    pub(super) async fn get_object(&self, request: &GetObjectRequest) -> Result<Object, Error> {
        let builder =
            self.http.get(self.objects_url(&request.bucket, Some(&request.object))).query(request);
        Ok(self.send(builder).await?.json().await?)
    }

    pub(super) async fn download_streamed_object(
        &self,
        request: &GetObjectRequest,
    ) -> Result<impl Stream<Item = Result<bytes::Bytes, reqwest::Error>> + use<>, Error> {
        let builder = self
            .http
            .get(self.objects_url(&request.bucket, Some(&request.object)))
            .query(&[("alt", "media")])
            .query(request);
        Ok(self.send(builder).await?.bytes_stream())
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct Object {
    pub(super) name: String,
    #[serde(deserialize_with = "from_i64_string")]
    pub(super) generation: i64,
    #[serde(default, deserialize_with = "from_i64_string")]
    pub(super) size: i64,
    #[serde(default)]
    pub(super) etag: String,
    #[serde(default, deserialize_with = "from_opt_rfc3339")]
    pub(super) updated: Option<jiff::Timestamp>,
}

fn from_i64_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
    String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
}

fn from_opt_rfc3339<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<jiff::Timestamp>, D::Error> {
    let Some(raw) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    raw.parse::<jiff::Timestamp>().map(Some).map_err(serde::de::Error::custom)
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListObjectsRequest {
    #[serde(skip_serializing)]
    pub(super) bucket: String,
    pub(super) prefix: Option<String>,
    pub(super) page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListObjectsResponse {
    pub(super) items: Option<Vec<Object>>,
    pub(super) next_page_token: Option<String>,
}

#[derive(Default, Serialize)]
pub(super) struct GetObjectRequest {
    #[serde(skip_serializing)]
    pub(super) bucket: String,
    #[serde(skip_serializing)]
    pub(super) object: String,
    pub(super) generation: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error(transparent)]
    HttpClient(#[from] reqwest::Error),
    #[error("{message} (GCS HTTP {status})")]
    Response { status: StatusCode, message: String },
    #[error("GCS token source failed: {0}")]
    Auth(#[from] AuthError),
}

impl Error {
    pub(super) fn status(&self) -> Option<StatusCode> {
        match self {
            Self::HttpClient(error) => error.status(),
            Self::Response { status, .. } => Some(*status),
            Self::Auth(_) => None,
        }
    }
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: ErrorMessage,
}

#[derive(Deserialize)]
struct ErrorMessage {
    message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    fn authorized_user_creds(token_uri: String) -> CredentialsFile {
        CredentialsFile {
            cred_type: "authorized_user".to_string(),
            client_email: None,
            private_key: None,
            private_key_id: None,
            token_uri: Some(token_uri),
            client_id: Some("synthetic-client-id".to_string()),
            client_secret: Some("synthetic-client-secret".to_string()),
            refresh_token: Some("synthetic-refresh-token".to_string()),
            service_account_impersonation_url: None,
            source_credentials: None,
        }
    }

    #[tokio::test]
    async fn token_provider_does_not_follow_redirects() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/redirected", server.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/redirected"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"access_token":"leaked","expires_in":3600}"#),
            )
            .expect(0)
            .mount(&server)
            .await;

        let err = TokenProvider::new_with_credentials(authorized_user_creds(format!(
            "{}/token",
            server.uri()
        )))
        .await
        .err()
        .expect("307 redirect must fail instead of replaying credentials");
        assert!(err.to_string().contains("307"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn token_provider_rejects_oversized_oauth_and_impersonation_responses() {
        let server = MockServer::start().await;
        let oversized =
            format!(r#"{{"access_token":"{}"}}"#, "a".repeat(MAX_TOKEN_RESPONSE_BYTES + 128));
        Mock::given(method("POST"))
            .and(path("/oversized-token"))
            .respond_with(ResponseTemplate::new(200).set_body_string(oversized.clone()))
            .mount(&server)
            .await;

        let err = TokenProvider::new_with_credentials(authorized_user_creds(format!(
            "{}/oversized-token",
            server.uri()
        )))
        .await
        .err()
        .expect("oversized OAuth response must be rejected");
        assert!(err.to_string().contains("exceeds"), "unexpected error: {err}");

        Mock::given(method("POST"))
            .and(path("/source-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"access_token":"src-tok","expires_in":3600}"#),
            )
            .mount(&server)
            .await;
        let oversized_impersonate =
            format!(r#"{{"accessToken":"{}"}}"#, "b".repeat(MAX_TOKEN_RESPONSE_BYTES + 128));
        Mock::given(method("POST"))
            .and(path("/impersonate"))
            .respond_with(ResponseTemplate::new(200).set_body_string(oversized_impersonate))
            .mount(&server)
            .await;

        let imp_creds = CredentialsFile {
            cred_type: "impersonated_service_account".to_string(),
            client_email: None,
            private_key: None,
            private_key_id: None,
            token_uri: None,
            client_id: None,
            client_secret: None,
            refresh_token: None,
            service_account_impersonation_url: Some(format!("{}/impersonate", server.uri())),
            source_credentials: Some(Box::new(authorized_user_creds(format!(
                "{}/source-token",
                server.uri()
            )))),
        };
        let err = TokenProvider::new_with_credentials(imp_creds)
            .await
            .err()
            .expect("oversized impersonation response must be rejected");
        assert!(err.to_string().contains("exceeds"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn token_provider_rejects_oversized_chunked_response_and_bounds_error_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;
                if idx == 0 {
                    // Chunked 200 without Content-Length exceeding MAX_TOKEN_RESPONSE_BYTES
                    let body = format!(
                        r#"{{"access_token":"{}"}}"#,
                        "c".repeat(MAX_TOKEN_RESPONSE_BYTES + 256)
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    // Oversized 500 error body must be bounded to MAX_TOKEN_ERROR_BYTES
                    let body = "E".repeat(MAX_TOKEN_ERROR_BYTES * 4);
                    let resp = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            }
        });

        let err_chunked = TokenProvider::new_with_credentials(authorized_user_creds(format!(
            "http://{addr}/chunked"
        )))
        .await
        .err()
        .expect("oversized chunked token response must be rejected");
        assert!(err_chunked.to_string().contains("exceeds"), "unexpected error: {err_chunked}");

        let err_500 = TokenProvider::new_with_credentials(authorized_user_creds(format!(
            "http://{addr}/error"
        )))
        .await
        .err()
        .expect("500 response must fail");
        let msg = err_500.to_string();
        assert!(msg.contains("HTTP 500"), "unexpected error: {msg}");
        assert!(
            msg.len() <= MAX_TOKEN_ERROR_BYTES + 128,
            "error body was not bounded: {} bytes",
            msg.len()
        );
        server_task.await.unwrap();
    }
}

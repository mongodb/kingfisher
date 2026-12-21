//! Lightweight AWS SDK configuration and credential chain loader.
//!
//! Resolves AWS regions, service-specific endpoint overrides, profiles (`~/.aws/config` and
//! `~/.aws/credentials`), environment variables, `credential_process`, STS `AssumeRole`,
//! Web Identity (`AssumeRoleWithWebIdentity`), IAM Identity Center / SSO, ECS container
//! credentials, and EC2 IMDSv2 without pulling `aws-config`, `aws-sdk-sts`, `aws-sdk-sso*`,
//! or `aws-smithy-http-client`.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use aws_credential_types::{
    Credentials,
    provider::{
        ProvideCredentials, SharedCredentialsProvider, error::CredentialsError,
        future::ProvideCredentials as ProvideCredentialsFuture,
    },
};
use aws_smithy_runtime_api::client::{
    behavior_version::BehaviorVersion, stalled_stream_protection::StalledStreamProtectionConfig,
};
use aws_smithy_types::{retry::RetryConfig, timeout::TimeoutConfig};
use aws_types::{
    SdkConfig,
    region::Region,
    service_config::{LoadServiceConfig, ServiceConfigKey},
};
use http::{
    Method,
    header::{CONTENT_TYPE, HeaderName, HeaderValue, USER_AGENT},
};
use kingfisher_scanner::validation::{
    GLOBAL_USER_AGENT,
    aws::{shared_smithy_http_client, sign_aws_v4_headers},
    limits::NetworkLimits,
};
use quick_xml::{Reader, events::Event};
use serde::Deserialize;
use sha1::{Digest, Sha1};
use tokio::sync::Mutex;

const DEFAULT_REGION: &str = "us-east-1";
const REFRESH_BUFFER: Duration = Duration::from_secs(300);

/// Options controlling how [`load_aws_sdk_config`] resolves credentials, region, and timeouts.
#[derive(Debug, Default, Clone)]
pub struct AwsLoadOptions {
    /// Explicit AWS profile name (e.g. from `--profile` or `--aws-profile`).
    pub profile: Option<String>,
    /// When true, resolve credentials strictly from the named profile and never
    /// consult environment variables, container metadata, or EC2 IMDS.
    pub profile_only: bool,
    /// Explicit AWS region override.
    pub region: Option<String>,
    /// Explicit static credentials override.
    pub credentials: Option<Credentials>,
    /// When true, leave credentials unset (anonymous access).
    pub anonymous: bool,
    /// When true, prefer the profile's `region` before environment variables when `region` is None.
    pub prefer_profile_region: bool,
    /// Disable SDK request/stream timeouts.
    pub no_timeouts: bool,
}

#[derive(Default, Clone)]
struct AwsIniFiles {
    profiles: HashMap<String, HashMap<String, String>>,
    sso_sessions: HashMap<String, HashMap<String, String>>,
    services: HashMap<String, HashMap<String, HashMap<String, String>>>,
}

// Provider Debug output can include the shared config as well as the credentials file.
impl std::fmt::Debug for AwsIniFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsIniFiles").finish_non_exhaustive()
    }
}

fn strip_aws_ini_comment(line: &str, comments_need_whitespace: bool) -> &str {
    // Matches AWS SDK shared-config parsing (`aws-runtime`):
    // section headers allow `#`/`;` comments anywhere after the header, while property lines
    // treat `#`/`;` as inline comments only when preceded by whitespace so `#`/`;` characters
    // embedded in secrets or URLs are preserved.
    let line = line.trim();
    let mut prev_char_whitespace = false;
    let mut comment_idx = None;
    for (idx, ch) in line.char_indices() {
        if matches!(ch, '#' | ';') && (prev_char_whitespace || !comments_need_whitespace) {
            comment_idx = Some(idx);
            break;
        }
        prev_char_whitespace = ch.is_whitespace();
    }
    comment_idx.map(|idx| &line[..idx]).unwrap_or(line).trim()
}

impl AwsIniFiles {
    fn load() -> Self {
        let mut files = Self::default();
        if let Some(config_path) = aws_config_file_path()
            && let Ok(content) = std::fs::read_to_string(&config_path)
        {
            files.parse_config_str(&content);
        }
        if let Some(creds_path) = aws_credentials_file_path()
            && let Ok(content) = std::fs::read_to_string(&creds_path)
        {
            files.parse_credentials_str(&content);
        }
        files
    }

    fn parse_config_str(&mut self, content: &str) {
        enum Section {
            None,
            Profile(String),
            SsoSession(String),
            Services(String),
        }

        let mut section = Section::None;
        let mut nested_service: Option<String> = None;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') {
                nested_service = None;
                let header_line = strip_aws_ini_comment(trimmed, false);
                section = if let Some(raw_header) =
                    header_line.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                {
                    let header = raw_header.trim();
                    if header == "default" {
                        Section::Profile("default".to_string())
                    } else if let Some(rest) = header.strip_prefix("profile")
                        && rest.chars().next().is_some_and(char::is_whitespace)
                    {
                        let name = rest.trim();
                        if name.is_empty() {
                            Section::None
                        } else {
                            Section::Profile(name.to_string())
                        }
                    } else if let Some(rest) = header.strip_prefix("sso-session")
                        && rest.chars().next().is_some_and(char::is_whitespace)
                    {
                        let name = rest.trim();
                        if name.is_empty() {
                            Section::None
                        } else {
                            Section::SsoSession(name.to_string())
                        }
                    } else if let Some(rest) = header.strip_prefix("services")
                        && rest.chars().next().is_some_and(char::is_whitespace)
                    {
                        let name = rest.trim();
                        if name.is_empty() {
                            Section::None
                        } else {
                            Section::Services(name.to_string())
                        }
                    } else {
                        Section::None
                    }
                } else {
                    Section::None
                };
                continue;
            }

            let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
            let prop_line = strip_aws_ini_comment(trimmed, true);
            let Some((raw_k, raw_v)) = prop_line.split_once('=') else {
                continue;
            };
            let key = raw_k.trim().to_ascii_lowercase();
            let val = raw_v.trim().to_string();

            match &section {
                Section::Profile(name) => {
                    if !is_indented {
                        self.profiles.entry(name.clone()).or_default().insert(key, val);
                    }
                }
                Section::SsoSession(name) => {
                    if !is_indented {
                        self.sso_sessions.entry(name.clone()).or_default().insert(key, val);
                    }
                }
                Section::Services(section_name) => {
                    if !is_indented && val.is_empty() {
                        nested_service = Some(normalize_service_profile_key(&key));
                    } else if is_indented && let Some(svc) = nested_service.as_ref() {
                        self.services
                            .entry(section_name.clone())
                            .or_default()
                            .entry(svc.clone())
                            .or_default()
                            .insert(key, val);
                    }
                }
                Section::None => {}
            }
        }
    }

    fn parse_credentials_str(&mut self, content: &str) {
        let mut current_profile: Option<String> = None;
        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') {
                let header_line = strip_aws_ini_comment(trimmed, false);
                current_profile = header_line
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_string);
                continue;
            }
            let prop_line = strip_aws_ini_comment(trimmed, true);
            if let Some(profile) = current_profile.as_ref()
                && let Some((raw_k, raw_v)) = prop_line.split_once('=')
            {
                let key = raw_k.trim().to_ascii_lowercase();
                let val = raw_v.trim().to_string();
                // Credentials file keys take precedence over config file keys for static secrets.
                self.profiles.entry(profile.clone()).or_default().insert(key, val);
            }
        }
    }

    fn profile(&self, name: &str) -> Option<&HashMap<String, String>> {
        self.profiles.get(name)
    }

    fn service_value(&self, profile_name: &str, service_id: &str, key: &str) -> Option<String> {
        let services_section = self.profile(profile_name)?.get("services")?;
        let svc_key = normalize_service_profile_key(service_id);
        self.services.get(services_section)?.get(&svc_key)?.get(&key.to_ascii_lowercase()).cloned()
    }
}

fn home_dir() -> Option<PathBuf> {
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.is_empty()
    {
        return Some(PathBuf::from(profile));
    }
    if let (Ok(drive), Ok(path)) = (std::env::var("HOMEDRIVE"), std::env::var("HOMEPATH"))
        && (!drive.is_empty() || !path.is_empty())
    {
        return Some(PathBuf::from(format!("{drive}{path}")));
    }
    None
}

fn aws_config_file_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("AWS_CONFIG_FILE")
        && !p.trim().is_empty()
    {
        return Some(PathBuf::from(p));
    }
    home_dir().map(|h| h.join(".aws").join("config"))
}

fn aws_credentials_file_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("AWS_SHARED_CREDENTIALS_FILE")
        && !p.trim().is_empty()
    {
        return Some(PathBuf::from(p));
    }
    home_dir().map(|h| h.join(".aws").join("credentials"))
}

fn normalize_service_env_suffix(service_id: &str) -> String {
    service_id
        .chars()
        .map(|c| match c {
            ' ' | '-' => '_',
            other => other.to_ascii_uppercase(),
        })
        .collect()
}

fn normalize_service_profile_key(service_id: &str) -> String {
    service_id
        .trim()
        .chars()
        .map(|c| match c {
            ' ' | '-' => '_',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

#[derive(Debug)]
struct EnvAndProfileServiceConfig {
    profile_name: String,
    ini: Arc<AwsIniFiles>,
}

impl LoadServiceConfig for EnvAndProfileServiceConfig {
    fn load_config(&self, key: ServiceConfigKey<'_>) -> Option<String> {
        let env_key = format!("{}_{}", key.env(), normalize_service_env_suffix(key.service_id()));
        if let Some(val) = env_nonempty(&env_key) {
            return Some(val);
        }
        self.ini.service_value(&self.profile_name, key.service_id(), key.profile())
    }
}

fn active_profile_name(explicit: Option<&str>) -> String {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_nonempty("AWS_PROFILE"))
        .or_else(|| env_nonempty("AWS_DEFAULT_PROFILE"))
        .unwrap_or_else(|| "default".to_string())
}

fn resolve_region(opts: &AwsLoadOptions, profile_name: &str, ini: &AwsIniFiles) -> String {
    if let Some(r) = opts.region.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return r.to_string();
    }
    let profile_region = ini
        .profile(profile_name)
        .and_then(|p| p.get("region"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_region = env_nonempty("AWS_REGION").or_else(|| env_nonempty("AWS_DEFAULT_REGION"));

    if opts.prefer_profile_region {
        profile_region.or(env_region).unwrap_or_else(|| DEFAULT_REGION.to_string())
    } else {
        env_region.or(profile_region).unwrap_or_else(|| DEFAULT_REGION.to_string())
    }
}

fn resolve_endpoint_url(profile_name: &str, ini: &AwsIniFiles) -> Option<String> {
    env_nonempty("AWS_ENDPOINT_URL").or_else(|| {
        ini.profile(profile_name)
            .and_then(|p| p.get("endpoint_url"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    })
}

fn resolve_bool_setting(
    env_key: &str,
    profile_key: &str,
    profile_name: &str,
    ini: &AwsIniFiles,
) -> Option<bool> {
    env_nonempty(env_key).and_then(|v| parse_bool(&v)).or_else(|| {
        ini.profile(profile_name).and_then(|p| p.get(profile_key)).and_then(|v| parse_bool(v))
    })
}

fn aws_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("failed to build AWS auth reqwest client")
}

/// Loads an [`SdkConfig`] using the standard AWS configuration and credential chain.
pub async fn load_aws_sdk_config(opts: AwsLoadOptions) -> SdkConfig {
    let ini = Arc::new(AwsIniFiles::load());
    let profile_name = active_profile_name(opts.profile.as_deref());
    let region = resolve_region(&opts, &profile_name, &ini);
    let endpoint_url = resolve_endpoint_url(&profile_name, &ini);
    let use_fips =
        resolve_bool_setting("AWS_USE_FIPS_ENDPOINT", "use_fips_endpoint", &profile_name, &ini);
    let use_dual_stack = resolve_bool_setting(
        "AWS_USE_DUALSTACK_ENDPOINT",
        "use_dualstack_endpoint",
        &profile_name,
        &ini,
    );
    let no_timeouts = opts.no_timeouts || NetworkLimits::current().no_timeouts;

    let mut builder = SdkConfig::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new(region.clone()))
        .http_client(shared_smithy_http_client())
        .retry_config(RetryConfig::adaptive().with_max_attempts(3))
        .service_config(EnvAndProfileServiceConfig {
            profile_name: profile_name.clone(),
            ini: Arc::clone(&ini),
        });

    if let Some(url) = endpoint_url.clone() {
        builder = builder.endpoint_url(url);
    }
    if let Some(fips) = use_fips {
        builder = builder.use_fips(fips);
    }
    if let Some(ds) = use_dual_stack {
        builder = builder.use_dual_stack(ds);
    }
    if no_timeouts {
        builder = builder
            .timeout_config(TimeoutConfig::disabled())
            .stalled_stream_protection(StalledStreamProtectionConfig::disabled());
    }

    if !opts.anonymous {
        let provider = if let Some(creds) = opts.credentials {
            SharedCredentialsProvider::new(creds)
        } else {
            SharedCredentialsProvider::new(CachedCredentialsProvider::new(
                AwsCredentialChainProvider {
                    ini,
                    profile_name,
                    profile_only: opts.profile_only,
                    region,
                    endpoint_url,
                    use_fips: use_fips.unwrap_or(false),
                    use_dual_stack: use_dual_stack.unwrap_or(false),
                },
            ))
        };
        builder = builder.credentials_provider(provider);
    }

    builder.build()
}

/// Returns a caching STS `AssumeRole` credentials provider backed by `base_config`.
pub fn assume_role_credentials_provider(
    base_config: &SdkConfig,
    role_arn: String,
    session_name: String,
    external_id: Option<String>,
) -> SharedCredentialsProvider {
    let region = base_config
        .region()
        .map(|r| r.as_ref().to_owned())
        .unwrap_or_else(|| DEFAULT_REGION.into());
    let sts_endpoint = base_config
        .service_config()
        .and_then(|sc| {
            sc.load_config(
                ServiceConfigKey::builder()
                    .service_id("STS")
                    .env("AWS_ENDPOINT_URL")
                    .profile("endpoint_url")
                    .build()
                    .expect("valid STS service config key"),
            )
        })
        .or_else(|| base_config.endpoint_url().map(str::to_string));

    SharedCredentialsProvider::new(CachedCredentialsProvider::new(StsAssumeRoleProvider {
        base_provider: base_config.credentials_provider(),
        role_arn,
        session_name,
        external_id,
        region,
        sts_endpoint,
        use_fips: base_config.use_fips().unwrap_or(false),
        use_dual_stack: base_config.use_dual_stack().unwrap_or(false),
    }))
}

#[derive(Debug)]
struct CachedCredentialsProvider<P> {
    inner: P,
    cached: Mutex<Option<Credentials>>,
}

impl<P> CachedCredentialsProvider<P> {
    fn new(inner: P) -> Self {
        Self { inner, cached: Mutex::new(None) }
    }
}

fn credentials_still_fresh(creds: &Credentials) -> bool {
    match creds.expiry() {
        None => true,
        Some(exp) => SystemTime::now() + REFRESH_BUFFER < exp,
    }
}

impl<P: ProvideCredentials + 'static> ProvideCredentials for CachedCredentialsProvider<P> {
    fn provide_credentials<'a>(&'a self) -> ProvideCredentialsFuture<'a>
    where
        Self: 'a,
    {
        ProvideCredentialsFuture::new(async move {
            let mut guard = self.cached.lock().await;
            if let Some(creds) = guard.as_ref()
                && credentials_still_fresh(creds)
            {
                return Ok(creds.clone());
            }
            let fresh = self.inner.provide_credentials().await?;
            *guard = Some(fresh.clone());
            Ok(fresh)
        })
    }
}

struct StsAssumeRoleProvider {
    base_provider: Option<SharedCredentialsProvider>,
    role_arn: String,
    session_name: String,
    external_id: Option<String>,
    region: String,
    sts_endpoint: Option<String>,
    use_fips: bool,
    use_dual_stack: bool,
}

impl std::fmt::Debug for StsAssumeRoleProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StsAssumeRoleProvider")
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

impl ProvideCredentials for StsAssumeRoleProvider {
    fn provide_credentials<'a>(&'a self) -> ProvideCredentialsFuture<'a>
    where
        Self: 'a,
    {
        ProvideCredentialsFuture::new(async move {
            let base_provider = self.base_provider.as_ref().ok_or_else(|| {
                CredentialsError::not_loaded("no base credentials for AssumeRole")
            })?;
            let base_creds = base_provider.provide_credentials().await?;
            let endpoint = match self.sts_endpoint.clone() {
                Some(ep) => ep,
                None => default_sts_endpoint(&self.region, self.use_fips, self.use_dual_stack)
                    .map_err(|e| CredentialsError::provider_error(e.to_string()))?,
            };
            sts_assume_role(
                &endpoint,
                &self.region,
                base_creds,
                &self.role_arn,
                &self.session_name,
                self.external_id.as_deref(),
            )
            .await
            .map_err(|e| CredentialsError::provider_error(e.to_string()))
        })
    }
}

#[derive(Debug)]
struct AwsCredentialChainProvider {
    ini: Arc<AwsIniFiles>,
    profile_name: String,
    profile_only: bool,
    region: String,
    endpoint_url: Option<String>,
    use_fips: bool,
    use_dual_stack: bool,
}

impl ProvideCredentials for AwsCredentialChainProvider {
    fn provide_credentials<'a>(&'a self) -> ProvideCredentialsFuture<'a>
    where
        Self: 'a,
    {
        ProvideCredentialsFuture::new(async move {
            self.provide_credentials_with_sources(env_credentials(), env_web_identity()).await
        })
    }
}

fn env_web_identity() -> Option<(String, String, String)> {
    let token_file = env_nonempty("AWS_WEB_IDENTITY_TOKEN_FILE")?;
    let role_arn = env_nonempty("AWS_ROLE_ARN")?;
    let session_name = env_nonempty("AWS_ROLE_SESSION_NAME")
        .unwrap_or_else(|| "kingfisher-web-identity".to_string());
    Some((token_file, role_arn, session_name))
}

impl AwsCredentialChainProvider {
    async fn provide_credentials_with_sources(
        &self,
        env_creds: Option<Credentials>,
        web_identity: Option<(String, String, String)>,
    ) -> std::result::Result<Credentials, CredentialsError> {
        if self.profile_only {
            return match self.resolve_profile(&self.profile_name, 0).await {
                Ok(Some(creds)) => Ok(creds),
                Ok(None) => Err(CredentialsError::provider_error(format!(
                    "AWS profile {:?} has no credential configuration",
                    self.profile_name
                ))),
                Err(err) => Err(CredentialsError::provider_error(err.to_string())),
            };
        }

        // 1. Environment variables.
        if let Some(creds) = env_creds {
            return Ok(creds);
        }

        // 2. Profile (~/.aws/credentials and ~/.aws/config).
        // Matches aws-config's DefaultCredentialsChain order:
        // Environment -> Profile -> WebIdentityToken -> ECS -> IMDSv2.
        if self.ini.profile(&self.profile_name).is_some() {
            match self.resolve_profile(&self.profile_name, 0).await {
                Ok(Some(creds)) => return Ok(creds),
                // Matches aws-config: a profile with only non-credential config (e.g. `region`)
                // yields `CredentialsNotLoaded` and falls through to WebIdentity/ECS/IMDS,
                // whether the profile is `default` or a named profile.
                Ok(None) => {}
                Err(err) => {
                    return Err(CredentialsError::provider_error(err.to_string()));
                }
            }
        }

        // 3. Environment Web Identity (EKS IRSA / OIDC).
        if let Some((token_file, role_arn, session_name)) = web_identity {
            let endpoint = self
                .sts_endpoint(&self.profile_name, &self.region)
                .map_err(|e| CredentialsError::provider_error(e.to_string()))?;
            return sts_assume_role_with_web_identity(
                &endpoint,
                &token_file,
                &role_arn,
                &session_name,
            )
            .await
            .map_err(|e| CredentialsError::provider_error(e.to_string()));
        }

        // 4. ECS container credentials.
        if let Some(creds_result) = try_ecs_credentials().await {
            return creds_result.map_err(|e| CredentialsError::provider_error(e.to_string()));
        }

        // 5. EC2 IMDSv2.
        if !imds_disabled()
            && let Ok(creds) = fetch_imds_credentials().await
        {
            return Ok(creds);
        }

        Err(CredentialsError::not_loaded(
            "no AWS credentials found in environment, profile, container, or EC2 metadata",
        ))
    }
}

impl AwsCredentialChainProvider {
    fn sts_endpoint(&self, profile_name: &str, region: &str) -> Result<String> {
        if let Some(ep) = env_nonempty("AWS_ENDPOINT_URL_STS")
            .or_else(|| self.ini.service_value(profile_name, "STS", "endpoint_url"))
            .or_else(|| self.endpoint_url.clone())
        {
            return Ok(ep);
        }
        default_sts_endpoint(region, self.use_fips, self.use_dual_stack)
    }

    fn resolve_profile<'a>(
        &'a self,
        profile_name: &'a str,
        depth: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<Credentials>>> + Send + 'a>>
    {
        self.resolve_profile_inner(profile_name, depth, true)
    }

    fn resolve_profile_inner<'a>(
        &'a self,
        profile_name: &'a str,
        depth: usize,
        allow_role_arn: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<Credentials>>> + Send + 'a>>
    {
        Box::pin(async move {
            if depth > 8 {
                return Err(anyhow!("AWS profile assume-role chain exceeded maximum depth"));
            }
            let profile = self
                .ini
                .profile(profile_name)
                .ok_or_else(|| anyhow!("AWS profile {profile_name:?} not found"))?;

            // `role_arn` takes precedence over static credentials in the same merged profile
            // (matching AWS SDK/CLI when `[default]` has keys in `~/.aws/credentials` and
            // `role_arn` + `source_profile = default` in `~/.aws/config`).
            if allow_role_arn
                && let Some(role_arn) =
                    profile.get("role_arn").map(|s| s.trim()).filter(|s| !s.is_empty())
            {
                let session_name = profile
                    .get("role_session_name")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "kingfisher-session".to_string());
                let effective_region = profile
                    .get("region")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&self.region);
                let endpoint = self.sts_endpoint(profile_name, effective_region)?;

                if let Some(token_file) = profile
                    .get("web_identity_token_file")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    return sts_assume_role_with_web_identity(
                        &endpoint,
                        token_file,
                        role_arn,
                        &session_name,
                    )
                    .await
                    .map(Some);
                }

                let base_creds = if let Some(src_profile) =
                    profile.get("source_profile").map(|s| s.trim()).filter(|s| !s.is_empty())
                {
                    // A self-referencing `source_profile` resolves the non-`role_arn` credentials
                    // (e.g. static keys, credential_process, or SSO) from the same profile.
                    self.resolve_profile_inner(src_profile, depth + 1, src_profile != profile_name)
                        .await?
                        .ok_or_else(|| {
                            anyhow!(
                                "AWS source_profile {src_profile:?} referenced by {profile_name:?} has no credential configuration"
                            )
                        })?
                } else if let Some(src) =
                    profile.get("credential_source").map(|s| s.trim()).filter(|s| !s.is_empty())
                {
                    match src {
                        "Environment" => env_credentials().ok_or_else(|| {
                            anyhow!("credential_source=Environment but AWS env credentials missing")
                        })?,
                        "EcsContainer" => try_ecs_credentials().await.ok_or_else(|| {
                            anyhow!("ECS container credentials env vars not set")
                        })??,
                        "Ec2InstanceMetadata" => fetch_imds_credentials().await?,
                        other => {
                            return Err(anyhow!("unsupported AWS credential_source {other:?}"));
                        }
                    }
                } else {
                    return Err(anyhow!(
                        "AWS profile {profile_name:?} specifies role_arn without source_profile, credential_source, or web_identity_token_file"
                    ));
                };

                let external_id =
                    profile.get("external_id").map(|s| s.trim()).filter(|s| !s.is_empty());
                return sts_assume_role(
                    &endpoint,
                    effective_region,
                    base_creds,
                    role_arn,
                    &session_name,
                    external_id,
                )
                .await
                .map(Some);
            }

            if allow_role_arn
                && profile
                    .get("web_identity_token_file")
                    .map(|s| s.trim())
                    .is_some_and(|s| !s.is_empty())
            {
                return Err(anyhow!(
                    "AWS profile {profile_name:?} specifies web_identity_token_file without role_arn"
                ));
            }

            // Static access keys in profile.
            let access_key =
                profile.get("aws_access_key_id").map(|s| s.trim()).filter(|s| !s.is_empty());
            let secret_key =
                profile.get("aws_secret_access_key").map(|s| s.trim()).filter(|s| !s.is_empty());
            match (access_key, secret_key) {
                (Some(ak), Some(sk)) => {
                    let token = profile
                        .get("aws_session_token")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    return Ok(Some(Credentials::new(ak, sk, token, None, "kingfisher-profile")));
                }
                (Some(_), None) => {
                    return Err(anyhow!(
                        "AWS profile {profile_name:?} defines aws_access_key_id without aws_secret_access_key"
                    ));
                }
                (None, Some(_)) => {
                    return Err(anyhow!(
                        "AWS profile {profile_name:?} defines aws_secret_access_key without aws_access_key_id"
                    ));
                }
                (None, None) => {}
            }

            // `credential_process`.
            if let Some(cmd) =
                profile.get("credential_process").map(|s| s.trim()).filter(|s| !s.is_empty())
            {
                return run_credential_process(cmd).await.map(Some);
            }

            // AWS IAM Identity Center / SSO (`sso_account_id` + `sso_role_name`).
            if let (Some(account_id), Some(role_name)) = (
                profile.get("sso_account_id").map(|s| s.trim()).filter(|s| !s.is_empty()),
                profile.get("sso_role_name").map(|s| s.trim()).filter(|s| !s.is_empty()),
            ) {
                let sso_session_name =
                    profile.get("sso_session").map(|s| s.trim()).filter(|s| !s.is_empty());
                let sso_session = sso_session_name.and_then(|n| self.ini.sso_sessions.get(n));
                let sso_region = profile
                    .get("sso_region")
                    .or_else(|| sso_session.and_then(|s| s.get("sso_region")))
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!("AWS SSO profile {profile_name:?} missing sso_region")
                    })?;
                let sso_start_url = profile
                    .get("sso_start_url")
                    .or_else(|| sso_session.and_then(|s| s.get("sso_start_url")))
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!("AWS SSO profile {profile_name:?} missing sso_start_url")
                    })?;

                return fetch_sso_credentials(
                    sso_region,
                    sso_start_url,
                    sso_session_name,
                    account_id,
                    role_name,
                    None,
                )
                .await
                .map(Some);
            }

            Ok(None)
        })
    }
}

fn env_credentials() -> Option<Credentials> {
    let access_key = env_nonempty("AWS_ACCESS_KEY_ID")?;
    let secret_key = env_nonempty("AWS_SECRET_ACCESS_KEY")?;
    let session_token = env_nonempty("AWS_SESSION_TOKEN");
    Some(Credentials::new(access_key, secret_key, session_token, None, "kingfisher-env"))
}

fn imds_disabled() -> bool {
    env_nonempty("AWS_EC2_METADATA_DISABLED").and_then(|v| parse_bool(&v)).unwrap_or(false)
}

fn validate_aws_region(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_REGION.to_string());
    }
    if trimmed.len() > 64
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(anyhow!(
            "invalid AWS region {trimmed:?}: must be a DNS-safe AWS region identifier"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn default_sts_endpoint(region: &str, use_fips: bool, use_dual_stack: bool) -> Result<String> {
    let region = validate_aws_region(region)?;
    let fips = if use_fips { "-fips" } else { "" };
    let endpoint = if region.starts_with("cn-") {
        if use_dual_stack {
            format!("https://sts{fips}.{region}.api.amazonwebservices.com.cn")
        } else {
            format!("https://sts{fips}.{region}.amazonaws.com.cn")
        }
    } else if region.starts_with("eusc-") {
        format!("https://sts{fips}.{region}.amazonaws.eu")
    } else if region.starts_with("us-iso-") {
        format!("https://sts{fips}.{region}.c2s.ic.gov")
    } else if region.starts_with("us-isob-") {
        format!("https://sts{fips}.{region}.sc2s.sgov.gov")
    } else if region.starts_with("eu-isoe-") {
        format!("https://sts{fips}.{region}.cloud.adc-e.uk")
    } else if region.starts_with("us-isof-") {
        format!("https://sts{fips}.{region}.csp.hci.ic.gov")
    } else if use_dual_stack {
        format!("https://sts{fips}.{region}.api.aws")
    } else {
        format!("https://sts{fips}.{region}.amazonaws.com")
    };
    Ok(endpoint)
}

fn parse_rfc3339_system_time(raw: &str) -> Option<SystemTime> {
    let ts: jiff::Timestamp = raw.trim().parse().ok()?;
    let secs = ts.as_second();
    let nanos = ts.subsec_nanosecond();
    if secs >= 0 { Some(UNIX_EPOCH + Duration::new(secs as u64, nanos as u32)) } else { None }
}

fn parse_sts_credentials_xml(xml: &[u8], provider_name: &'static str) -> Result<Credentials> {
    let text = String::from_utf8_lossy(xml);
    let mut reader = Reader::from_str(&text);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut access_key_id = None;
    let mut secret_access_key = None;
    let mut session_token = None;
    let mut expiration = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let target = match e.local_name().as_ref() {
                    "AccessKeyId" if access_key_id.is_none() => Some(&mut access_key_id),
                    "SecretAccessKey" if secret_access_key.is_none() => {
                        Some(&mut secret_access_key)
                    }
                    "SessionToken" if session_token.is_none() => Some(&mut session_token),
                    "Expiration" if expiration.is_none() => Some(&mut expiration),
                    _ => None,
                };
                if let Some(slot) = target
                    && let Ok(val) = reader.read_text(e.name())
                {
                    let val = val.into_inner();
                    if !val.is_empty() {
                        *slot = Some(val.into_owned());
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }

    let ak = access_key_id.ok_or_else(|| anyhow!("STS response missing AccessKeyId"))?;
    let sk = secret_access_key.ok_or_else(|| anyhow!("STS response missing SecretAccessKey"))?;
    let exp = expiration.as_deref().and_then(parse_rfc3339_system_time);
    Ok(Credentials::new(ak, sk, session_token, exp, provider_name))
}

async fn sts_assume_role(
    endpoint: &str,
    signing_region: &str,
    base_creds: Credentials,
    role_arn: &str,
    session_name: &str,
    external_id: Option<&str>,
) -> Result<Credentials> {
    let body_bytes = {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("Action", "AssumeRole")
            .append_pair("Version", "2011-06-15")
            .append_pair("RoleArn", role_arn)
            .append_pair("RoleSessionName", session_name);
        if let Some(ext) = external_id {
            form.append_pair("ExternalId", ext);
        }
        form.finish().into_bytes()
    };

    let url = endpoint.parse::<http::Uri>().context("invalid STS endpoint URL")?;
    let user_agent = HeaderValue::from_str(GLOBAL_USER_AGENT.as_str())?;
    let mut req = http::Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(USER_AGENT, user_agent)
        .body(body_bytes.clone())?;

    let signable_headers = req
        .headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)))
        .collect::<Vec<_>>();
    let signed = sign_aws_v4_headers(
        req.method().as_str(),
        &req.uri().to_string(),
        &signable_headers,
        &body_bytes,
        &base_creds,
        signing_region,
        "sts",
        SystemTime::now(),
        false,
    )?;
    for (name, value) in signed {
        req.headers_mut()
            .insert(HeaderName::from_bytes(name.as_bytes())?, HeaderValue::from_str(&value)?);
    }

    let client = aws_http_client();
    let mut rb = client.post(endpoint).timeout(Duration::from_secs(15)).body(body_bytes);
    for (k, v) in req.headers() {
        if k.as_str().eq_ignore_ascii_case("host") {
            continue;
        }
        if let Ok(val) = v.to_str() {
            rb = rb.header(k.as_str(), val);
        }
    }
    let resp = rb.send().await.context("STS AssumeRole request failed")?;
    let status = resp.status();
    let bytes = resp.bytes().await.context("failed to read STS AssumeRole response")?;
    if !status.is_success() {
        return Err(anyhow!(
            "STS AssumeRole failed with HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        ));
    }
    parse_sts_credentials_xml(&bytes, "kingfisher-sts-assume-role")
}

async fn sts_assume_role_with_web_identity(
    endpoint: &str,
    token_file: &str,
    role_arn: &str,
    session_name: &str,
) -> Result<Credentials> {
    let token = tokio::fs::read_to_string(token_file)
        .await
        .with_context(|| format!("failed to read web identity token file {token_file:?}"))?;
    let body = {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("Action", "AssumeRoleWithWebIdentity")
            .append_pair("Version", "2011-06-15")
            .append_pair("RoleArn", role_arn)
            .append_pair("RoleSessionName", session_name)
            .append_pair("WebIdentityToken", token.trim());
        form.finish()
    };

    let resp = aws_http_client()
        .post(endpoint)
        .timeout(Duration::from_secs(15))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(USER_AGENT, GLOBAL_USER_AGENT.as_str())
        .body(body)
        .send()
        .await
        .context("STS AssumeRoleWithWebIdentity request failed")?;
    let status = resp.status();
    let bytes =
        resp.bytes().await.context("failed to read STS AssumeRoleWithWebIdentity response")?;
    if !status.is_success() {
        return Err(anyhow!(
            "STS AssumeRoleWithWebIdentity failed with HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        ));
    }
    parse_sts_credentials_xml(&bytes, "kingfisher-web-identity")
}

#[derive(Deserialize)]
struct JsonCredentialsPayload {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "SessionToken", alias = "Token")]
    session_token: Option<String>,
    #[serde(rename = "Expiration")]
    expiration: Option<String>,
}

async fn run_credential_process(cmd_line: &str) -> Result<Credentials> {
    let argv = shlex::split(cmd_line)
        .ok_or_else(|| anyhow!("failed to parse AWS credential_process command"))?;
    let (program, args) =
        argv.split_first().ok_or_else(|| anyhow!("empty AWS credential_process command"))?;
    let program_owned = program.clone();
    let args_owned = args.to_vec();
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(&program_owned).args(&args_owned).output()
        }),
    )
    .await
    .context("AWS credential_process timed out")?
    .context("AWS credential_process task failed")?
    .with_context(|| format!("failed to execute AWS credential_process {program:?}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "AWS credential_process exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }
    let payload: JsonCredentialsPayload =
        serde_json::from_slice(&output.stdout).context("invalid AWS credential_process JSON")?;
    let expiry = payload.expiration.as_deref().and_then(parse_rfc3339_system_time);
    Ok(Credentials::new(
        payload.access_key_id,
        payload.secret_access_key,
        payload.session_token,
        expiry,
        "kingfisher-credential-process",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SsoCacheToken {
    access_token: String,
    expires_at: Option<String>,
    start_url: Option<String>,
    refresh_token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SsoOidcTokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SsoFederationResponse {
    role_credentials: SsoRoleCredentials,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SsoRoleCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    expiration: Option<u64>,
}

fn read_sso_cache_token(
    cache_dir: &Path,
    sso_start_url: &str,
    sso_session_name: Option<&str>,
) -> Result<(PathBuf, serde_json::Value, SsoCacheToken)> {
    let key = sso_session_name.unwrap_or(sso_start_url);
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    let primary_path = cache_dir.join(format!("{}.json", hex::encode(hasher.finalize())));
    if let Ok(bytes) = std::fs::read(&primary_path)
        && let Ok(raw) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Ok(token) = serde_json::from_value::<SsoCacheToken>(raw.clone())
    {
        return Ok((primary_path, raw, token));
    }

    if let Ok(entries) = std::fs::read_dir(cache_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path)
                && let Ok(raw) = serde_json::from_slice::<serde_json::Value>(&bytes)
                && let Ok(token) = serde_json::from_value::<SsoCacheToken>(raw.clone())
                && token.start_url.as_deref() == Some(sso_start_url)
            {
                return Ok((path, raw, token));
            }
        }
    }

    Err(anyhow!("no cached AWS SSO token found in {} (run `aws sso login`)", cache_dir.display()))
}

fn persist_sso_cache_token(path: &Path, raw: &serde_json::Value) -> Result<()> {
    let encoded = serde_json::to_vec(raw).context("failed to serialize refreshed AWS SSO cache")?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("sso-cache"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).with_context(|| {
            format!("failed to create temp SSO cache file {}", tmp_path.display())
        })?;
        file.write_all(&encoded)?;
        file.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

async fn fetch_sso_credentials(
    sso_region: &str,
    sso_start_url: &str,
    sso_session_name: Option<&str>,
    account_id: &str,
    role_name: &str,
    override_base_url: Option<(&str, &Path)>,
) -> Result<Credentials> {
    let default_cache_dir;
    let (portal_base, oidc_base, cache_dir) = if let Some((base, dir)) = override_base_url {
        (base.to_string(), base.to_string(), dir)
    } else {
        let trimmed_region = sso_region.trim();
        anyhow::ensure!(!trimmed_region.is_empty(), "AWS SSO region must not be empty");
        let validated_region = validate_aws_region(trimmed_region)?;
        default_cache_dir = home_dir()
            .ok_or_else(|| anyhow!("cannot determine home directory for AWS SSO cache"))?
            .join(".aws")
            .join("sso")
            .join("cache");
        (
            format!("https://portal.sso.{validated_region}.amazonaws.com"),
            format!("https://oidc.{validated_region}.amazonaws.com"),
            default_cache_dir.as_path(),
        )
    };

    let (cache_path, mut raw_cache, cached) =
        read_sso_cache_token(cache_dir, sso_start_url, sso_session_name)?;
    let mut access_token = cached.access_token;

    let is_expired = cached
        .expires_at
        .as_deref()
        .and_then(parse_rfc3339_system_time)
        .is_some_and(|exp| SystemTime::now() >= exp);

    if is_expired
        && let (Some(refresh_token), Some(client_id), Some(client_secret)) =
            (cached.refresh_token, cached.client_id, cached.client_secret)
    {
        let resp = aws_http_client()
            .post(format!("{oidc_base}/token"))
            .timeout(Duration::from_secs(15))
            .header(USER_AGENT, GLOBAL_USER_AGENT.as_str())
            .json(&serde_json::json!({
                "clientId": client_id,
                "clientSecret": client_secret,
                "grantType": "refresh_token",
                "refreshToken": refresh_token,
            }))
            .send()
            .await
            .context("AWS SSO OIDC refresh request failed")?;
        let status = resp.status();
        let bytes = resp.bytes().await.context("failed to read AWS SSO OIDC refresh response")?;
        if !status.is_success() {
            return Err(anyhow!(
                "AWS SSO OIDC token refresh failed with HTTP {} (run `aws sso login`): {}",
                status.as_u16(),
                String::from_utf8_lossy(&bytes)
            ));
        }
        let refreshed: SsoOidcTokenResponse =
            serde_json::from_slice(&bytes).context("invalid AWS SSO OIDC refresh response")?;
        access_token = refreshed.access_token.clone();

        if let Some(obj) = raw_cache.as_object_mut() {
            obj.insert("accessToken".into(), serde_json::Value::String(refreshed.access_token));
            if let Some(new_refresh) = refreshed.refresh_token {
                obj.insert("refreshToken".into(), serde_json::Value::String(new_refresh));
            }
            if let Some(expires_in) = refreshed.expires_in
                && let Ok(ts) =
                    jiff::Timestamp::try_from(SystemTime::now() + Duration::from_secs(expires_in))
            {
                obj.insert(
                    "expiresAt".into(),
                    serde_json::Value::String(ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()),
                );
            }
            if let Err(err) = persist_sso_cache_token(&cache_path, &raw_cache) {
                tracing::debug!(
                    "Failed to persist refreshed AWS SSO cache to {}: {err:#}",
                    cache_path.display()
                );
            }
        }
    }

    let url = format!("{portal_base}/federation/credentials");
    let resp = aws_http_client()
        .get(&url)
        .query(&[("role_name", role_name), ("account_id", account_id)])
        .header("x-amz-sso_bearer_token", access_token)
        .header(USER_AGENT, GLOBAL_USER_AGENT.as_str())
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .context("AWS SSO GetRoleCredentials request failed")?;
    let status = resp.status();
    let bytes = resp.bytes().await.context("failed to read AWS SSO response")?;
    if !status.is_success() {
        return Err(anyhow!(
            "AWS SSO GetRoleCredentials failed with HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        ));
    }
    let payload: SsoFederationResponse =
        serde_json::from_slice(&bytes).context("invalid AWS SSO credentials JSON")?;
    let expiry =
        payload.role_credentials.expiration.map(|ms| UNIX_EPOCH + Duration::from_millis(ms));
    Ok(Credentials::new(
        payload.role_credentials.access_key_id,
        payload.role_credentials.secret_access_key,
        payload.role_credentials.session_token,
        expiry,
        "kingfisher-sso",
    ))
}

async fn try_ecs_credentials() -> Option<Result<Credentials>> {
    let url = if let Some(rel) = env_nonempty("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
        let rel = if rel.starts_with('/') { rel } else { format!("/{rel}") };
        format!("http://169.254.170.2{rel}")
    } else {
        env_nonempty("AWS_CONTAINER_CREDENTIALS_FULL_URI")?
    };

    Some(fetch_ecs_credentials(&url).await)
}

async fn fetch_ecs_credentials(url: &str) -> Result<Credentials> {
    let auth_token =
        if let Some(token_file) = env_nonempty("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
            Some(
                tokio::fs::read_to_string(&token_file)
                    .await
                    .with_context(|| format!("failed to read {token_file:?}"))?
                    .trim()
                    .to_string(),
            )
        } else {
            env_nonempty("AWS_CONTAINER_AUTHORIZATION_TOKEN")
        };

    let mut req = aws_http_client()
        .get(url)
        .timeout(Duration::from_secs(5))
        .header(USER_AGENT, GLOBAL_USER_AGENT.as_str());
    if let Some(token) = auth_token {
        req = req.header(http::header::AUTHORIZATION, token);
    }
    let resp = req.send().await.context("ECS container credentials request failed")?;
    let status = resp.status();
    let bytes = resp.bytes().await.context("failed to read ECS credentials response")?;
    if !status.is_success() {
        return Err(anyhow!("ECS container credentials returned HTTP {}", status.as_u16()));
    }
    let payload: JsonCredentialsPayload =
        serde_json::from_slice(&bytes).context("invalid ECS container credentials JSON")?;
    let expiry = payload.expiration.as_deref().and_then(parse_rfc3339_system_time);
    Ok(Credentials::new(
        payload.access_key_id,
        payload.secret_access_key,
        payload.session_token,
        expiry,
        "kingfisher-ecs",
    ))
}

async fn fetch_imds_credentials() -> Result<Credentials> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(2))
        .no_proxy()
        .build()?;

    let token = client
        .put("http://169.254.169.254/latest/api/token")
        .header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;

    let role_list = client
        .get("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
        .header("X-aws-ec2-metadata-token", &token)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let role = role_list
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| anyhow!("no IAM role attached to EC2 instance metadata"))?;

    let bytes = client
        .get(format!("http://169.254.169.254/latest/meta-data/iam/security-credentials/{role}"))
        .header("X-aws-ec2-metadata-token", &token)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let payload: JsonCredentialsPayload =
        serde_json::from_slice(&bytes).context("invalid IMDS credentials JSON")?;
    let expiry = payload.expiration.as_deref().and_then(parse_rfc3339_system_time);
    Ok(Credentials::new(
        payload.access_key_id,
        payload.secret_access_key,
        payload.session_token,
        expiry,
        "kingfisher-imds",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param},
    };

    #[test]
    fn debug_omits_profile_credentials() {
        let mut ini = AwsIniFiles::default();
        ini.parse_credentials_str("[default]\naws_secret_access_key = synthetic-secret\n");
        assert_eq!(ini.profiles["default"]["aws_secret_access_key"], "synthetic-secret");
        assert!(!format!("{ini:?}").contains("synthetic-secret"));
    }

    #[test]
    fn parses_aws_config_profiles_sso_and_nested_services() {
        let mut ini = AwsIniFiles::default();
        ini.parse_config_str(
            "\
[default]
region = us-west-2
services = local-dev

[profile corp]
region = eu-west-1
sso_session = my-sso
sso_account_id = 123456789012
sso_role_name = ReadOnly

[sso-session my-sso]
sso_start_url = https://example.awsapps.com/start
sso_region = us-east-1

[services local-dev]
s3 =
  endpoint_url = http://localhost:4566
route_53 =
  endpoint_url = http://localhost:4567
",
        );
        ini.parse_credentials_str(
            "\
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY#notacomment
",
        );

        assert_eq!(ini.profile("default").unwrap()["region"], "us-west-2");
        assert_eq!(
            ini.profile("default").unwrap()["aws_secret_access_key"],
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY#notacomment"
        );
        assert_eq!(
            ini.service_value("default", "S3", "endpoint_url").as_deref(),
            Some("http://localhost:4566")
        );
        assert_eq!(
            ini.service_value("default", "Route 53", "endpoint_url").as_deref(),
            Some("http://localhost:4567")
        );
        assert_eq!(
            ini.sso_sessions.get("my-sso").unwrap()["sso_start_url"],
            "https://example.awsapps.com/start"
        );
    }

    #[test]
    fn parses_inline_comments_in_aws_config_and_credentials() {
        let mut ini = AwsIniFiles::default();
        ini.parse_config_str(
            "\
[default] # prod
region = us-east-1 # prod
services = local-dev ; local services

[profile ci] ; staging
region = us-west-2 ; west

[profile adj]#adjacent comment
region = eu-central-1

[profile semi];adjacent semicolon
region = ap-south-1

[sso-session corp] # sso
sso_start_url = https://example.awsapps.com/start#frag # trailing comment
sso_region = us-east-1 ; sso region

[services local-dev] # local
s3 = # s3 overrides
  endpoint_url = http://localhost:4566 ; localstack
",
        );
        ini.parse_credentials_str(
            "\
[default] # prod creds
aws_access_key_id = AKIAIOSFODNN7EXAMPLE # key comment
aws_secret_access_key = secret#notcomment ; trailing comment
aws_session_token = tok;notcomment # trailing hash

[ci];adjacent
aws_access_key_id = AKIACIEXAMPLE1234567 ; ci key
aws_secret_access_key = ciSecret#stillpartofsecret
",
        );

        assert_eq!(ini.profile("default").unwrap()["region"], "us-east-1");
        assert_eq!(ini.profile("default").unwrap()["aws_access_key_id"], "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(ini.profile("default").unwrap()["aws_secret_access_key"], "secret#notcomment");
        assert_eq!(ini.profile("default").unwrap()["aws_session_token"], "tok;notcomment");
        assert_eq!(ini.profile("ci").unwrap()["region"], "us-west-2");
        assert_eq!(ini.profile("ci").unwrap()["aws_access_key_id"], "AKIACIEXAMPLE1234567");
        assert_eq!(
            ini.profile("ci").unwrap()["aws_secret_access_key"],
            "ciSecret#stillpartofsecret"
        );
        assert_eq!(ini.profile("adj").unwrap()["region"], "eu-central-1");
        assert_eq!(ini.profile("semi").unwrap()["region"], "ap-south-1");
        assert_eq!(
            ini.sso_sessions.get("corp").unwrap()["sso_start_url"],
            "https://example.awsapps.com/start#frag"
        );
        assert_eq!(ini.sso_sessions.get("corp").unwrap()["sso_region"], "us-east-1");
        assert_eq!(
            ini.service_value("default", "S3", "endpoint_url").as_deref(),
            Some("http://localhost:4566")
        );
    }

    #[tokio::test]
    async fn sts_assume_role_signs_and_parses_temporary_credentials() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                  <AssumeRoleResult>
                    <Credentials>
                      <AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>
                      <SecretAccessKey>assumedSecretKeyValue12345678901234567890</SecretAccessKey>
                      <SessionToken>assumed-session-token</SessionToken>
                      <Expiration>2099-01-01T00:00:00Z</Expiration>
                    </Credentials>
                  </AssumeRoleResult>
                </AssumeRoleResponse>"#,
            ))
            .expect(1)
            .mount(&server)
            .await;

        let base_config = SdkConfig::builder()
            .region(Region::new("us-east-1"))
            .endpoint_url(server.uri())
            .credentials_provider(SharedCredentialsProvider::new(Credentials::new(
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                None,
                None,
                "test",
            )))
            .build();
        let provider = assume_role_credentials_provider(
            &base_config,
            "arn:aws:iam::123456789012:role/test".into(),
            "kingfisher".into(),
            Some("ext-123".into()),
        );
        let creds = provider.provide_credentials().await.unwrap();
        assert_eq!(creds.access_key_id(), "ASIAIOSFODNN7EXAMPLE");
        assert_eq!(creds.session_token(), Some("assumed-session-token"));
        assert!(creds.expiry().is_some());

        // Second call hits cache (mock expects exactly 1 request).
        let cached = provider.provide_credentials().await.unwrap();
        assert_eq!(cached.access_key_id(), "ASIAIOSFODNN7EXAMPLE");
    }

    #[tokio::test]
    async fn sso_fetches_role_credentials_from_cached_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/federation/credentials"))
            .and(query_param("role_name", "ReadOnly"))
            .and(query_param("account_id", "123456789012"))
            .and(header("x-amz-sso_bearer_token", "cached-bearer"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"roleCredentials":{"accessKeyId":"ASIASSOEXAMPLE123456","secretAccessKey":"ssoSecretKeyValue12345678901234567890123","sessionToken":"sso-token","expiration":4070908800000}}"#,
            ))
            .expect(1)
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let start_url = "https://example.awsapps.com/start";
        let mut hasher = Sha1::new();
        hasher.update(start_url.as_bytes());
        let cache_file = dir.path().join(format!("{}.json", hex::encode(hasher.finalize())));
        std::fs::write(
            &cache_file,
            format!(
                r#"{{"startUrl":"{start_url}","accessToken":"cached-bearer","expiresAt":"2099-01-01T00:00:00Z"}}"#
            ),
        )
        .unwrap();

        let creds = fetch_sso_credentials(
            "us-east-1",
            start_url,
            None,
            "123456789012",
            "ReadOnly",
            Some((&server.uri(), dir.path())),
        )
        .await
        .unwrap();
        assert_eq!(creds.access_key_id(), "ASIASSOEXAMPLE123456");
        assert_eq!(creds.session_token(), Some("sso-token"));
        assert!(creds.expiry().is_some());
    }

    #[tokio::test]
    async fn profile_role_arn_beats_static_keys_handles_self_source_profile_and_aligns_sts_region()
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                  <AssumeRoleResult>
                    <Credentials>
                      <AccessKeyId>ASIAASSUMEDSELF12345</AccessKeyId>
                      <SecretAccessKey>assumedSecretKeyValue12345678901234567890</SecretAccessKey>
                      <SessionToken>self-assumed-token</SessionToken>
                      <Expiration>2099-01-01T00:00:00Z</Expiration>
                    </Credentials>
                  </AssumeRoleResult>
                </AssumeRoleResponse>"#,
            ))
            .expect(1)
            .mount(&server)
            .await;

        let mut ini = AwsIniFiles::default();
        ini.parse_config_str(
            "\
[default]
region = eu-west-1
role_arn = arn:aws:iam::123456789012:role/Admin
source_profile = default
",
        );
        ini.parse_credentials_str(
            "\
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
",
        );

        let ini = Arc::new(ini);
        let unoverridden = AwsCredentialChainProvider {
            ini: Arc::clone(&ini),
            profile_name: "default".into(),
            region: "us-east-1".into(),
            endpoint_url: None,
            use_fips: false,
            use_dual_stack: false,
            profile_only: true,
        };
        // Endpoint region must follow the profile's region (`eu-west-1`), matching SigV4 scope.
        assert_eq!(
            unoverridden.sts_endpoint("default", "eu-west-1").unwrap(),
            "https://sts.eu-west-1.amazonaws.com"
        );
        for malicious in [
            "us-east-1.attacker.example#",
            "us-east-1@attacker.example",
            "us-east-1/evil",
            "us-east-1?evil=1",
            "-us-east-1",
        ] {
            assert!(
                unoverridden.sts_endpoint("default", malicious).is_err(),
                "expected malicious region {malicious:?} to be rejected"
            );
        }

        let provider = AwsCredentialChainProvider {
            ini,
            profile_name: "default".into(),
            region: "us-east-1".into(),
            endpoint_url: Some(server.uri()),
            use_fips: false,
            use_dual_stack: false,
            profile_only: true,
        };

        let creds = provider.provide_credentials().await.unwrap();
        assert_eq!(creds.access_key_id(), "ASIAASSUMEDSELF12345");
        let reqs = server.received_requests().await.unwrap();
        let auth = reqs[0].headers.get("authorization").unwrap().to_str().unwrap();
        assert!(auth.contains("/eu-west-1/sts/aws4_request"), "unexpected SigV4 scope: {auth}");
    }

    #[tokio::test]
    async fn sso_oidc_refresh_persists_rotated_tokens_and_surfaces_refresh_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"accessToken":"fresh-bearer","refreshToken":"rotated-refresh","expiresIn":3600}"#,
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/federation/credentials"))
            .and(header("x-amz-sso_bearer_token", "fresh-bearer"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"roleCredentials":{"accessKeyId":"ASIAREFRESHED1234567","secretAccessKey":"ssoSecretKeyValue12345678901234567890123","sessionToken":"refreshed-tok"}}"#,
            ))
            .expect(1)
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let start_url = "https://example.awsapps.com/start";
        let mut hasher = Sha1::new();
        hasher.update(start_url.as_bytes());
        let cache_file = dir.path().join(format!("{}.json", hex::encode(hasher.finalize())));
        std::fs::write(
            &cache_file,
            format!(
                r#"{{"startUrl":"{start_url}","accessToken":"expired-bearer","expiresAt":"2000-01-01T00:00:00Z","refreshToken":"old-refresh","clientId":"cid","clientSecret":"csec"}}"#
            ),
        )
        .unwrap();

        let creds = fetch_sso_credentials(
            "us-east-1",
            start_url,
            None,
            "123456789012",
            "ReadOnly",
            Some((&server.uri(), dir.path())),
        )
        .await
        .unwrap();
        assert_eq!(creds.access_key_id(), "ASIAREFRESHED1234567");

        let persisted: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&cache_file).unwrap()).unwrap();
        assert_eq!(persisted["accessToken"], "fresh-bearer");
        assert_eq!(persisted["refreshToken"], "rotated-refresh");
        assert_ne!(persisted["expiresAt"], "2000-01-01T00:00:00Z");

        // Non-2xx OIDC refresh must surface an error instead of reusing the expired access token.
        let err_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(400).set_body_string(r#"{"error":"invalid_grant"}"#),
            )
            .expect(1)
            .mount(&err_server)
            .await;
        std::fs::write(
            &cache_file,
            format!(
                r#"{{"startUrl":"{start_url}","accessToken":"expired-bearer","expiresAt":"2000-01-01T00:00:00Z","refreshToken":"bad-refresh","clientId":"cid","clientSecret":"csec"}}"#
            ),
        )
        .unwrap();
        let err = fetch_sso_credentials(
            "us-east-1",
            start_url,
            None,
            "123456789012",
            "ReadOnly",
            Some((&err_server.uri(), dir.path())),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("OIDC token refresh failed with HTTP 400"), "{err}");
    }

    #[tokio::test]
    async fn explicit_profile_respects_env_credentials_unless_profile_only() {
        let mut ini = AwsIniFiles::default();
        ini.parse_credentials_str(
            "\
[test]
aws_access_key_id = AKIAPROFILEKEY123456
aws_secret_access_key = profileSecretKeyValue1234567890123456789
",
        );
        let ini = Arc::new(ini);
        let env_creds = Credentials::new(
            "AKIAENVKEY1234567890",
            "envSecretKeyValue12345678901234567890123",
            None,
            None,
            "env",
        );

        // Default chain (profile_only = false): env credentials take precedence over explicit profile.
        let standard = AwsCredentialChainProvider {
            ini: Arc::clone(&ini),
            profile_name: "test".into(),
            profile_only: false,
            region: "us-east-1".into(),
            endpoint_url: None,
            use_fips: false,
            use_dual_stack: false,
        };
        let resolved =
            standard.provide_credentials_with_sources(Some(env_creds.clone()), None).await.unwrap();
        assert_eq!(resolved.access_key_id(), "AKIAENVKEY1234567890");

        // Without env credentials, the named profile is used and beats ambient web identity.
        let web_identity_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                  <AssumeRoleWithWebIdentityResult>
                    <Credentials>
                      <AccessKeyId>ASIAWEBIDENTITY12345</AccessKeyId>
                      <SecretAccessKey>webIdentitySecretValue123456789012345678</SecretAccessKey>
                      <SessionToken>web-id-token</SessionToken>
                      <Expiration>2099-01-01T00:00:00Z</Expiration>
                    </Credentials>
                  </AssumeRoleWithWebIdentityResult>
                </AssumeRoleWithWebIdentityResponse>"#,
            ))
            .mount(&web_identity_server)
            .await;
        let token_dir = tempfile::tempdir().unwrap();
        let token_file = token_dir.path().join("token");
        std::fs::write(&token_file, "synthetic-oidc-jwt").unwrap();
        let ambient_web_identity = Some((
            token_file.to_string_lossy().into_owned(),
            "arn:aws:iam::123456789012:role/AmbientIrsa".to_string(),
            "ambient-session".to_string(),
        ));

        let standard_with_sts = AwsCredentialChainProvider {
            ini: Arc::clone(&ini),
            profile_name: "test".into(),
            profile_only: false,
            region: "us-east-1".into(),
            endpoint_url: Some(web_identity_server.uri()),
            use_fips: false,
            use_dual_stack: false,
        };
        let from_profile = standard_with_sts
            .provide_credentials_with_sources(None, ambient_web_identity.clone())
            .await
            .unwrap();
        assert_eq!(from_profile.access_key_id(), "AKIAPROFILEKEY123456");
        assert!(
            web_identity_server.received_requests().await.unwrap().is_empty(),
            "profile should take precedence over ambient web identity"
        );

        // A default or named profile with only non-credential config (e.g. region) falls through
        // to ambient web identity when `profile_only = false`, matching `aws-config`.
        let mut region_only_ini = AwsIniFiles::default();
        region_only_ini.parse_config_str(
            "\
[default]
region = us-east-1

[profile ci]
region = us-west-2

[profile bad-chain]
role_arn = arn:aws:iam::123456789012:role/Admin
source_profile = ci
",
        );
        let region_only_ini = Arc::new(region_only_ini);

        let default_region_only = AwsCredentialChainProvider {
            ini: Arc::clone(&region_only_ini),
            profile_name: "default".into(),
            profile_only: false,
            region: "us-east-1".into(),
            endpoint_url: Some(web_identity_server.uri()),
            use_fips: false,
            use_dual_stack: false,
        };
        let from_web_identity = default_region_only
            .provide_credentials_with_sources(None, ambient_web_identity.clone())
            .await
            .unwrap();
        assert_eq!(from_web_identity.access_key_id(), "ASIAWEBIDENTITY12345");

        let named_region_only = AwsCredentialChainProvider {
            ini: Arc::clone(&region_only_ini),
            profile_name: "ci".into(),
            profile_only: false,
            region: "us-west-2".into(),
            endpoint_url: Some(web_identity_server.uri()),
            use_fips: false,
            use_dual_stack: false,
        };
        let from_named_web_identity = named_region_only
            .provide_credentials_with_sources(None, ambient_web_identity.clone())
            .await
            .unwrap();
        assert_eq!(from_named_web_identity.access_key_id(), "ASIAWEBIDENTITY12345");

        // With `profile_only = true`, a region-only profile must still fail rather than fall back.
        let pinned_region_only = AwsCredentialChainProvider {
            ini: Arc::clone(&region_only_ini),
            profile_name: "ci".into(),
            profile_only: true,
            region: "us-west-2".into(),
            endpoint_url: Some(web_identity_server.uri()),
            use_fips: false,
            use_dual_stack: false,
        };
        assert!(
            pinned_region_only
                .provide_credentials_with_sources(None, ambient_web_identity.clone())
                .await
                .is_err()
        );

        // A role-assuming profile whose `source_profile` lacks credentials must fail instead of
        // falling through to ambient web identity.
        let broken_chain = AwsCredentialChainProvider {
            ini: region_only_ini,
            profile_name: "bad-chain".into(),
            profile_only: false,
            region: "us-west-2".into(),
            endpoint_url: Some(web_identity_server.uri()),
            use_fips: false,
            use_dual_stack: false,
        };
        assert!(
            broken_chain
                .provide_credentials_with_sources(None, ambient_web_identity)
                .await
                .is_err()
        );

        // Explicit opt-in (profile_only = true, e.g. revoke --aws-profile): profile ignores ambient env.
        let pinned = AwsCredentialChainProvider {
            ini,
            profile_name: "test".into(),
            profile_only: true,
            region: "us-east-1".into(),
            endpoint_url: None,
            use_fips: false,
            use_dual_stack: false,
        };
        let resolved_pinned =
            pinned.provide_credentials_with_sources(Some(env_creds), None).await.unwrap();
        assert_eq!(resolved_pinned.access_key_id(), "AKIAPROFILEKEY123456");

        // Default AwsLoadOptions keeps profile_only false so standard callers follow SDK precedence.
        assert!(!AwsLoadOptions::default().profile_only);
    }

    #[tokio::test]
    async fn fetch_sso_credentials_rejects_invalid_sso_region() {
        let err = fetch_sso_credentials(
            "us-east-1.attacker.example#",
            "https://example.awsapps.com/start",
            None,
            "123456789012",
            "ReadOnly",
            None,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("invalid AWS region"),
            "expected invalid region error, got: {err}"
        );
    }
}

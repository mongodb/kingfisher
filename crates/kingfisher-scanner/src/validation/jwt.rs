use super::host_scheduler::HostScheduler;
use super::http_client::{self, Client, Url, redirect::Policy};
use super::http_validation::{
    PermanentDnsError, SsrfBlockedError, SsrfSafeResolver, check_url_resolvable_sync,
    error_contains_ssrf_block,
};
use super::limits::{NetworkLimits, ResourceTimeout};
use anyhow::{Result, anyhow};
use aws_lc_rs::{
    digest::{self as aws_digest, SHA256, SHA384, SHA512},
    rand as aws_rand, signature as aws_sig,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use kingfisher_core::json_de::{self, Obj};
use kingfisher_rules::crypto::pem;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Supported JWS signing algorithms for JWT validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    HS256,
    HS384,
    HS512,
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

impl Algorithm {
    fn from_name(name: &str) -> Result<Self> {
        match name {
            "HS256" => Ok(Self::HS256),
            "HS384" => Ok(Self::HS384),
            "HS512" => Ok(Self::HS512),
            "RS256" => Ok(Self::RS256),
            "RS384" => Ok(Self::RS384),
            "RS512" => Ok(Self::RS512),
            "PS256" => Ok(Self::PS256),
            "PS384" => Ok(Self::PS384),
            "PS512" => Ok(Self::PS512),
            "ES256" => Ok(Self::ES256),
            "ES384" => Ok(Self::ES384),
            "EdDSA" => Ok(Self::EdDSA),
            other => Err(anyhow!("unknown variant `{other}`")),
        }
    }
}

impl<'de> Deserialize<'de> for Algorithm {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_name(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFamily {
    Hmac,
    Rsa,
    Ec,
    Ed,
}

impl Algorithm {
    fn family(self) -> KeyFamily {
        match self {
            Self::HS256 | Self::HS384 | Self::HS512 => KeyFamily::Hmac,
            Self::RS256 | Self::RS384 | Self::RS512 | Self::PS256 | Self::PS384 | Self::PS512 => {
                KeyFamily::Rsa
            }
            Self::ES256 | Self::ES384 => KeyFamily::Ec,
            Self::EdDSA => KeyFamily::Ed,
        }
    }
}

/// Public verification key for JWT signature validation.
#[derive(Clone, Debug)]
pub struct DecodingKey {
    family: KeyFamily,
    kind: DecodingKeyKind,
}

#[derive(Clone, Debug)]
enum DecodingKeyKind {
    SecretOrDer(Vec<u8>),
    RsaModulusExponent { n: Vec<u8>, e: Vec<u8> },
}

impl DecodingKey {
    /// Construct an HMAC verification key from raw secret bytes.
    pub fn from_secret(secret: &[u8]) -> Result<Self> {
        if secret.is_empty() {
            return Err(anyhow!("empty HMAC secret"));
        }
        Ok(Self { family: KeyFamily::Hmac, kind: DecodingKeyKind::SecretOrDer(secret.to_vec()) })
    }

    /// Construct an RSA verification key from a PKCS#1 or SPKI PEM document.
    pub fn from_rsa_pem(pem_bytes: &[u8]) -> Result<Self> {
        let parsed =
            pem::parse(pem_bytes).map_err(|e| anyhow!("invalid RSA public key PEM: {e}"))?;
        let pkcs1 = extract_rsa_pkcs1_der(parsed.contents())?;
        Ok(Self { family: KeyFamily::Rsa, kind: DecodingKeyKind::SecretOrDer(pkcs1.to_vec()) })
    }

    /// Construct an RSA verification key from PKCS#1 or SPKI DER bytes.
    pub fn from_rsa_der(der: &[u8]) -> Self {
        Self { family: KeyFamily::Rsa, kind: DecodingKeyKind::SecretOrDer(der.to_vec()) }
    }

    /// Construct an RSA verification key from raw big-endian modulus and exponent bytes.
    pub fn from_rsa_raw_components(n: &[u8], e: &[u8]) -> Self {
        Self {
            family: KeyFamily::Rsa,
            kind: DecodingKeyKind::RsaModulusExponent { n: n.to_vec(), e: e.to_vec() },
        }
    }

    /// Construct an RSA verification key from base64url-encoded modulus and exponent components.
    pub fn from_rsa_components(n_b64: &str, e_b64: &str) -> Result<Self> {
        let n = URL_SAFE_NO_PAD.decode(n_b64).map_err(|e| anyhow!("invalid RSA JWK n: {e}"))?;
        let e = URL_SAFE_NO_PAD.decode(e_b64).map_err(|e| anyhow!("invalid RSA JWK e: {e}"))?;
        Ok(Self::from_rsa_raw_components(&n, &e))
    }

    /// Construct an ECDSA verification key from a PEM-encoded SPKI public key.
    pub fn from_ec_pem(pem_bytes: &[u8]) -> Result<Self> {
        let parsed =
            pem::parse(pem_bytes).map_err(|e| anyhow!("invalid EC public key PEM: {e}"))?;
        let point = extract_spki_bit_string(parsed.contents())
            .ok_or_else(|| anyhow!("invalid EC SPKI public key"))?;
        Ok(Self { family: KeyFamily::Ec, kind: DecodingKeyKind::SecretOrDer(point.to_vec()) })
    }

    /// Construct an ECDSA verification key from DER-encoded SPKI or uncompressed SEC1 bytes.
    pub fn from_ec_der(der: &[u8]) -> Self {
        Self { family: KeyFamily::Ec, kind: DecodingKeyKind::SecretOrDer(der.to_vec()) }
    }

    /// Construct an Ed25519 verification key from a PEM-encoded SPKI public key.
    pub fn from_ed_pem(pem_bytes: &[u8]) -> Result<Self> {
        let parsed =
            pem::parse(pem_bytes).map_err(|e| anyhow!("invalid EdDSA public key PEM: {e}"))?;
        let pk = extract_spki_bit_string(parsed.contents())
            .ok_or_else(|| anyhow!("invalid EdDSA SPKI public key"))?;
        Ok(Self { family: KeyFamily::Ed, kind: DecodingKeyKind::SecretOrDer(pk.to_vec()) })
    }

    /// Construct an Ed25519 verification key from DER-encoded SPKI or raw 32-byte key bytes.
    pub fn from_ed_der(der: &[u8]) -> Self {
        Self { family: KeyFamily::Ed, kind: DecodingKeyKind::SecretOrDer(der.to_vec()) }
    }

    fn from_jwk(jwk: &Jwk) -> Result<Self> {
        match jwk.kty.as_str() {
            "RSA" => {
                let n = jwk.n.as_deref().ok_or_else(|| anyhow!("RSA JWK missing n"))?;
                let e = jwk.e.as_deref().ok_or_else(|| anyhow!("RSA JWK missing e"))?;
                Self::from_rsa_components(n, e)
            }
            "EC" => {
                let crv = jwk.crv.as_deref().ok_or_else(|| anyhow!("EC JWK missing crv"))?;
                let coord_len = match crv {
                    "P-256" => 32,
                    "P-384" => 48,
                    other => return Err(anyhow!("unsupported EC curve: {other}")),
                };
                let x = URL_SAFE_NO_PAD
                    .decode(jwk.x.as_deref().ok_or_else(|| anyhow!("EC JWK missing x"))?)
                    .map_err(|e| anyhow!("invalid EC JWK x: {e}"))?;
                let y = URL_SAFE_NO_PAD
                    .decode(jwk.y.as_deref().ok_or_else(|| anyhow!("EC JWK missing y"))?)
                    .map_err(|e| anyhow!("invalid EC JWK y: {e}"))?;
                if x.len() > coord_len || y.len() > coord_len {
                    return Err(anyhow!("EC JWK coordinate exceeds {coord_len} bytes"));
                }
                let mut point = vec![0u8; 1 + 2 * coord_len];
                point[0] = 0x04;
                point[1 + (coord_len - x.len())..1 + coord_len].copy_from_slice(&x);
                point[1 + coord_len + (coord_len - y.len())..].copy_from_slice(&y);
                Ok(Self { family: KeyFamily::Ec, kind: DecodingKeyKind::SecretOrDer(point) })
            }
            "OKP" => {
                let crv = jwk.crv.as_deref().ok_or_else(|| anyhow!("OKP JWK missing crv"))?;
                if crv != "Ed25519" {
                    return Err(anyhow!("unsupported OKP curve: {crv}"));
                }
                let x = URL_SAFE_NO_PAD
                    .decode(jwk.x.as_deref().ok_or_else(|| anyhow!("OKP JWK missing x"))?)
                    .map_err(|e| anyhow!("invalid OKP JWK x: {e}"))?;
                if x.len() != 32 {
                    return Err(anyhow!("invalid Ed25519 public key length: {}", x.len()));
                }
                Ok(Self { family: KeyFamily::Ed, kind: DecodingKeyKind::SecretOrDer(x) })
            }
            other => Err(anyhow!("unsupported JWK key type: {other}")),
        }
    }
}

#[derive(Debug)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Debug)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

impl Jwk {
    fn from_value(v: serde_json::Value) -> Result<Self> {
        let mut obj = Obj::from_value(v)?;
        Ok(Self {
            kty: obj.req_str("kty")?,
            kid: obj.opt_str("kid")?,
            crv: obj.opt_str("crv")?,
            n: obj.opt_str("n")?,
            e: obj.opt_str("e")?,
            x: obj.opt_str("x")?,
            y: obj.opt_str("y")?,
        })
    }
}

impl JwkSet {
    fn from_value(v: serde_json::Value) -> Result<Self> {
        let mut obj = Obj::from_value(v)?;
        let raw_keys = obj.req_array("keys")?;
        let keys = raw_keys.into_iter().map(Jwk::from_value).collect::<Result<Vec<_>>>()?;
        Ok(Self { keys })
    }
}

/// RSA private key wrapper for signing RS256 JWT assertions without `jsonwebtoken/use_pem`.
pub struct RsaSigningKey(aws_sig::RsaKeyPair);

impl RsaSigningKey {
    /// Parse an RSA private key from a PKCS#1 (`BEGIN RSA PRIVATE KEY`) or PKCS#8
    /// (`BEGIN PRIVATE KEY`) PEM document.
    pub fn from_pem(pem_bytes: &[u8]) -> Result<Self> {
        let parsed = pem::parse(pem_bytes).map_err(|e| anyhow!("invalid PEM private key: {e}"))?;
        let key_pair = match parsed.tag() {
            "RSA PRIVATE KEY" => aws_sig::RsaKeyPair::from_der(parsed.contents()),
            "PRIVATE KEY" => aws_sig::RsaKeyPair::from_pkcs8(parsed.contents()),
            _ => aws_sig::RsaKeyPair::from_pkcs8(parsed.contents())
                .or_else(|_| aws_sig::RsaKeyPair::from_der(parsed.contents())),
        }
        .map_err(|e| anyhow!("invalid RSA private key: {e}"))?;
        Ok(Self(key_pair))
    }

    /// Sign a JSON-serializable claims payload as an RS256 JWT with an optional `kid` header.
    pub fn sign_rs256<T: Serialize>(&self, kid: Option<&str>, claims: &T) -> Result<String> {
        let claims_json = serde_json::to_vec(claims)?;
        self.sign_rs256_claims_json(kid, &claims_json)
    }

    #[inline(never)]
    fn sign_rs256_claims_json(&self, kid: Option<&str>, claims_json: &[u8]) -> Result<String> {
        let header_json = match kid {
            Some(kid) => {
                format!(r#"{{"alg":"RS256","typ":"JWT","kid":{}}}"#, serde_json::to_string(kid)?)
            }
            None => r#"{"alg":"RS256","typ":"JWT"}"#.to_string(),
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json);
        let signing_input = format!("{header_b64}.{claims_b64}");

        let rng = aws_rand::SystemRandom::new();
        let mut sig = vec![0u8; self.0.public_modulus_len()];
        self.0
            .sign(&aws_sig::RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
            .map_err(|_| anyhow!("failed to sign RS256 JWT"))?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        Ok(format!("{signing_input}.{sig_b64}"))
    }
}

const JWT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const JWT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_JWT_METADATA_BYTES: usize = 1024 * 1024;

fn read_bounded_json_response(
    mut response: http_client::Response,
    label: &str,
) -> Result<serde_json::Value> {
    if let Some(len) = response.content_length()
        && len > MAX_JWT_METADATA_BYTES as u64
    {
        return Err(anyhow!("{label} response exceeded {MAX_JWT_METADATA_BYTES} byte limit"));
    }
    let mut body = Vec::new();
    while let Some(chunk) =
        response.chunk().map_err(|e| anyhow!("failed reading {label} body: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_JWT_METADATA_BYTES {
            return Err(anyhow!("{label} response exceeded {MAX_JWT_METADATA_BYTES} byte limit"));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|e| anyhow!("invalid {label} JSON: {e}"))
}

fn get_client(lax_tls: bool, allow_internal_ips: bool) -> &'static Client {
    static CLIENTS: [OnceLock<Client>; 8] = [
        OnceLock::new(),
        OnceLock::new(),
        OnceLock::new(),
        OnceLock::new(),
        OnceLock::new(),
        OnceLock::new(),
        OnceLock::new(),
        OnceLock::new(),
    ];

    let no_timeouts = NetworkLimits::current().no_timeouts;
    let idx = (usize::from(no_timeouts) << 2)
        | (usize::from(lax_tls) << 1)
        | usize::from(allow_internal_ips);
    CLIENTS[idx].get_or_init(|| {
        let mut builder = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .danger_accept_invalid_certs(lax_tls)
            .dns_resolver(Arc::new(SsrfSafeResolver::new(allow_internal_ips)));
        if !no_timeouts {
            builder = builder.connect_timeout(JWT_CONNECT_TIMEOUT);
        }
        builder.build().expect("failed to build JWT validation client")
    })
}

pub fn ensure_crypto_provider() {}

#[derive(Debug)]
enum Aud {
    Str(String),
    Arr(Vec<String>),
}

impl Aud {
    fn from_value(v: serde_json::Value) -> Result<Self> {
        match v {
            serde_json::Value::String(s) => Ok(Self::Str(s)),
            serde_json::Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(json_de::as_string(item, "aud")?);
                }
                Ok(Self::Arr(out))
            }
            _ => Err(anyhow!("expected string or string array for `aud`")),
        }
    }
}

#[derive(Debug)]
struct Claims {
    exp: Option<i64>,
    nbf: Option<i64>,
    iss: Option<String>,
    aud: Option<Aud>,
}

impl Claims {
    fn from_slice(bytes: &[u8]) -> Result<Self> {
        let mut obj = Obj::from_slice(bytes)?;
        let aud = match obj.take("aud") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(Aud::from_value(v)?),
        };
        Ok(Self {
            exp: obj.opt_i64("exp")?,
            nbf: obj.opt_i64("nbf")?,
            iss: obj.opt_str("iss")?,
            aud,
        })
    }
}

#[derive(Clone, Default)]
pub struct ValidateOptions {
    /// If true, accept unsigned tokens (`alg: "none"`) as long as temporal checks pass.
    pub allow_alg_none: bool,
    /// If provided and `iss` is absent, use this key to cryptographically verify the token.
    pub fallback_decoding_key: Option<DecodingKey>,
}

/// Backwards-compatible entry point with secure defaults.
pub async fn validate_jwt(
    token: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, String)> {
    let token = token.to_owned();
    http_client::spawn_blocking_future(move || {
        validate_jwt_sync(&token, lax_tls, allow_internal_ips)
    })
    .await
}

/// Synchronous counterpart to [`validate_jwt`].
#[doc(hidden)]
pub fn validate_jwt_sync(
    token: &str,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, String)> {
    validate_jwt_with_sync(
        token,
        &ValidateOptions { allow_alg_none: false, fallback_decoding_key: None },
        lax_tls,
        allow_internal_ips,
    )
}

/// Strict validator with policy control.
pub async fn validate_jwt_with(
    token: &str,
    opts: &ValidateOptions,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, String)> {
    let token = token.to_owned();
    let opts = opts.clone();
    http_client::spawn_blocking_future(move || {
        validate_jwt_with_sync(&token, &opts, lax_tls, allow_internal_ips)
    })
    .await
}

/// Synchronous counterpart to [`validate_jwt_with`].
#[doc(hidden)]
pub fn validate_jwt_with_sync(
    token: &str,
    opts: &ValidateOptions,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, String)> {
    validate_jwt_with_scheduler_sync(token, opts, lax_tls, allow_internal_ips, None)
}

pub(crate) fn validate_jwt_with_scheduler_sync(
    token: &str,
    opts: &ValidateOptions,
    lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<(bool, String)> {
    ensure_crypto_provider();

    let client = get_client(lax_tls, allow_internal_ips);
    let claims = {
        let payload_b64 = token.split('.').nth(1).ok_or_else(|| anyhow!("invalid JWT format"))?;
        let payload_json = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| anyhow!("invalid base64 in payload: {e}"))?;
        Claims::from_slice(&payload_json).map_err(|e| anyhow!("invalid JSON claims: {e}"))?
    };

    let now = Timestamp::now().as_second();
    if let Some(nbf) = claims.nbf
        && now < nbf
    {
        return Ok((false, format!("Token not valid before {nbf}")));
    }
    if let Some(exp) = claims.exp
        && now >= exp
    {
        return Ok((false, format!("Token expired at {exp}")));
    }

    let header_b64 = token.split('.').next().ok_or_else(|| anyhow!("invalid JWT format"))?;
    let header_json =
        URL_SAFE_NO_PAD.decode(header_b64).map_err(|e| anyhow!("invalid base64 in header: {e}"))?;
    let header_val: serde_json::Value =
        serde_json::from_slice(&header_json).map_err(|e| anyhow!("invalid header json: {e}"))?;
    let alg_str = header_val.get("alg").and_then(|v| v.as_str()).unwrap_or("");

    if alg_str.eq_ignore_ascii_case("none") {
        if opts.allow_alg_none {
            return Ok((
                true,
                format!(
                    "JWT valid (alg: none, iss: {}, aud: {:?})",
                    claims.iss.clone().unwrap_or_default(),
                    extract_aud_strings(&claims),
                ),
            ));
        } else {
            return Ok((false, "unsigned JWT (alg: none) not allowed".into()));
        }
    }

    let (alg, kid) = parse_header_alg_and_kid(&header_val)?;

    if matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
        return Ok((false, format!("HMAC-signed JWTs are not validated ({alg:?})")));
    }

    let issuer = claims.iss.clone().unwrap_or_default();
    let aud_strings = extract_aud_strings(&claims);

    if issuer.trim().is_empty() {
        if let Some(decoding_key) = opts.fallback_decoding_key.as_ref() {
            verify_signature(token, alg, decoding_key, &aud_strings)
                .map_err(|e| anyhow!("signature verification (fallback key) failed: {e}"))?;

            return Ok((
                true,
                format!("JWT valid via fallback key (alg: {:?}, aud: {:?})", alg, aud_strings),
            ));
        } else {
            return Ok((
                false,
                "issuer (iss) required or a fallback verification key must be provided".into(),
            ));
        }
    }

    let Some(kid) = kid else {
        return Ok((false, "no kid in header".into()));
    };

    let issuer_url = normalize_issuer_url(&issuer)?;
    let config_url_str =
        format!("{}/.well-known/openid-configuration", issuer_url.as_str().trim_end_matches('/'));
    let config_url =
        Url::parse(&config_url_str).map_err(|e| anyhow!("invalid discovery URL: {e}"))?;
    if let Err(e) = check_url_resolvable_sync(&config_url, allow_internal_ips) {
        if e.downcast_ref::<SsrfBlockedError>().is_some() {
            return Ok((false, "issuer resolves to non-public or reserved IP".to_string()));
        }
        if let Some(scheduler) = host_scheduler
            && e.downcast_ref::<PermanentDnsError>().is_some()
        {
            scheduler.record_connect_failure(&config_url);
        }
        return Err(anyhow!("issuer discovery unresolvable: {e}"));
    }
    let cfg_resp = {
        let _host_permit = match host_scheduler {
            Some(scheduler) => match scheduler.acquire_if_healthy(&config_url) {
                Ok(permit) => permit,
                Err(err) => {
                    return Err(anyhow!("issuer discovery skipped: {}", err.skip_reason()));
                }
            },
            None => None,
        };
        match client.get(config_url.clone()).resource_timeout(JWT_REQUEST_TIMEOUT).send() {
            Ok(resp) => {
                if let Some(scheduler) = host_scheduler {
                    scheduler.record_success(&config_url);
                }
                resp
            }
            Err(e) if error_contains_ssrf_block(&e) => {
                return Ok((false, "issuer resolves to non-public or reserved IP".to_string()));
            }
            Err(e) => {
                if let Some(scheduler) = host_scheduler {
                    scheduler.record_http_error(&config_url, &e);
                }
                return Err(anyhow!("issuer discovery failed: {e}"));
            }
        }
    };

    if !cfg_resp.status().is_success() {
        return Ok((false, format!("issuer discovery failed: {}", cfg_resp.status())));
    }

    let cfg_json: serde_json::Value = read_bounded_json_response(cfg_resp, "discovery")?;

    let jwks_uri = cfg_json
        .get("jwks_uri")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("jwks_uri missing"))?;

    let url = Url::parse(jwks_uri).map_err(|e| anyhow!("invalid jwks_uri: {e}"))?;
    if url.scheme() != "https" {
        return Ok((false, "jwks_uri must use https".to_string()));
    }

    let iss_host = issuer_url.host_str().unwrap_or_default().to_ascii_lowercase();
    let jwks_host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if jwks_host != iss_host {
        return Ok((
            false,
            format!("jwks_uri host ({jwks_host}) must match issuer host ({iss_host})"),
        ));
    }

    if let Err(e) = check_url_resolvable_sync(&url, allow_internal_ips) {
        if e.downcast_ref::<SsrfBlockedError>().is_some() {
            return Ok((false, "jwks_uri resolves to non-public or reserved IP".to_string()));
        }
        if let Some(scheduler) = host_scheduler
            && e.downcast_ref::<PermanentDnsError>().is_some()
        {
            scheduler.record_connect_failure(&url);
        }
        return Err(anyhow!("jwks uri unresolvable: {e}"));
    }

    let jwks_resp = {
        let _host_permit = match host_scheduler {
            Some(scheduler) => match scheduler.acquire_if_healthy(&url) {
                Ok(permit) => permit,
                Err(err) => return Err(anyhow!("jwks fetch skipped: {}", err.skip_reason())),
            },
            None => None,
        };
        match client.get(url.clone()).resource_timeout(JWT_REQUEST_TIMEOUT).send() {
            Ok(resp) => {
                if let Some(scheduler) = host_scheduler {
                    scheduler.record_success(&url);
                }
                resp
            }
            Err(e) if error_contains_ssrf_block(&e) => {
                return Ok((false, "jwks_uri resolves to non-public or reserved IP".to_string()));
            }
            Err(e) => {
                if let Some(scheduler) = host_scheduler {
                    scheduler.record_http_error(&url, &e);
                }
                return Err(anyhow!("jwks fetch failed: {e}"));
            }
        }
    };
    if !jwks_resp.status().is_success() {
        return Ok((false, format!("jwks fetch failed: {}", jwks_resp.status())));
    }

    let jwks_json = read_bounded_json_response(jwks_resp, "jwks")?;
    let jwk_set = JwkSet::from_value(jwks_json).map_err(|e| anyhow!("invalid jwks JSON: {e}"))?;

    let jwk = jwk_set
        .keys
        .iter()
        .find(|k| k.kid.as_deref() == Some(&kid))
        .ok_or_else(|| anyhow!("kid not found in jwks"))?;

    let decoding_key = DecodingKey::from_jwk(jwk).map_err(|e| anyhow!("invalid jwk: {e}"))?;

    verify_signature(token, alg, &decoding_key, &aud_strings)
        .map_err(|e| anyhow!("signature verification failed: {e}"))?;

    Ok((true, format!("JWT valid (alg: {:?}, iss: {issuer}, aud: {:?})", alg, aud_strings)))
}

fn parse_header_alg_and_kid(header_val: &serde_json::Value) -> Result<(Algorithm, Option<String>)> {
    let obj =
        header_val.as_object().ok_or_else(|| anyhow!("decode header: expected JSON object"))?;
    let alg_str = obj
        .get("alg")
        .ok_or_else(|| anyhow!("decode header: missing alg"))?
        .as_str()
        .ok_or_else(|| anyhow!("decode header: unsupported alg: expected string"))?;
    let alg = Algorithm::from_name(alg_str)
        .map_err(|e| anyhow!("decode header: unsupported alg: {e}"))?;
    let kid = match obj.get("kid") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(anyhow!("decode header: invalid kid")),
    };
    Ok((alg, kid))
}

fn validate_header_extensions(header_val: &serde_json::Value) -> Result<()> {
    let obj = header_val.as_object().ok_or_else(|| anyhow!("invalid JWT header"))?;
    if let Some(b64) = obj.get("b64")
        && b64.as_bool() != Some(true)
    {
        return Err(anyhow!("invalid or unsupported JWT b64 header"));
    }
    if let Some(crit) = obj.get("crit") {
        let Some(items) = crit.as_array() else {
            return Err(anyhow!("invalid JWT crit header"));
        };
        if items.is_empty() {
            return Err(anyhow!("empty JWT crit header"));
        }
        let mut seen = HashSet::with_capacity(items.len());
        for item in items {
            let Some(name) = item.as_str() else {
                return Err(anyhow!("non-string JWT crit entry"));
            };
            if !seen.insert(name) {
                return Err(anyhow!("duplicate JWT crit entry: {name}"));
            }
            if name != "b64" || !obj.contains_key(name) {
                return Err(anyhow!("unsupported or missing critical JWT header: {name}"));
            }
        }
    }
    Ok(())
}

/// Verify JWS header extensions, cryptographic signature (via AWS-LC for standard keys,
/// with local legacy RSA verification for sub-2048-bit credentials), and claims policy.
fn verify_signature(
    token: &str,
    alg: Algorithm,
    key: &DecodingKey,
    expected_aud: &[String],
) -> Result<()> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(anyhow!("invalid JWT format"));
    };

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| anyhow!("invalid JWT header base64: {e}"))?;
    let header_val: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| anyhow!("invalid JWT header JSON: {e}"))?;
    validate_header_extensions(&header_val)?;

    if key.family != alg.family() {
        return Err(anyhow!("key family mismatch for {alg:?}"));
    }

    let message = &token.as_bytes()[..header_b64.len() + 1 + payload_b64.len()];
    let signature = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| anyhow!("invalid JWT signature base64: {e}"))?;

    match alg {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512 => verify_rsa_signature(alg, key, message, &signature)?,
        Algorithm::ES256 | Algorithm::ES384 => verify_ec_signature(alg, key, message, &signature)?,
        Algorithm::EdDSA => verify_ed_signature(key, message, &signature)?,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => {
            return Err(anyhow!("HMAC-signed JWTs are not validated ({alg:?})"));
        }
    }

    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| anyhow!("invalid JWT payload base64: {e}"))?;
    let payload_obj = Obj::from_slice(&payload)?;
    // The entry-point Claims parser already rejects floating-point and out-of-i64
    // timestamps; unsigned parsing here retains the required-exp presence rule.
    if !payload_obj.0.get("exp").is_some_and(|v| v.as_u64().is_some()) {
        return Err(anyhow!("missing required claim: exp"));
    }
    let accepted = match (payload_obj.0.get("aud"), expected_aud.is_empty()) {
        (None | Some(serde_json::Value::Null), _) => true,
        (Some(serde_json::Value::String(aud)), false) => expected_aud.contains(aud),
        (Some(serde_json::Value::Array(items)), false) => {
            let mut matched = false;
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(anyhow!("invalid claim format: aud"));
                };
                if expected_aud.iter().any(|e| e == s) {
                    matched = true;
                }
            }
            matched
        }
        (Some(serde_json::Value::String(_)), true) => false,
        (Some(serde_json::Value::Array(items)), true) => {
            if items.iter().any(|item| !item.is_string()) {
                return Err(anyhow!("invalid claim format: aud"));
            }
            false
        }
        (Some(_), _) => return Err(anyhow!("invalid claim format: aud")),
    };
    if !accepted {
        return Err(anyhow!("invalid audience"));
    }
    Ok(())
}

fn verify_rsa_signature(
    alg: Algorithm,
    key: &DecodingKey,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let owned_der;
    let (pkcs1_der, n, e): (&[u8], &[u8], &[u8]) = match &key.kind {
        DecodingKeyKind::SecretOrDer(der) => {
            let pkcs1 = extract_rsa_pkcs1_der(der)?;
            let (n, e) = parse_rsa_public_key_der(pkcs1)?;
            (pkcs1, n, e)
        }
        DecodingKeyKind::RsaModulusExponent { n, e } => {
            let n = &n[n.iter().position(|b| *b != 0).unwrap_or(n.len())..];
            let e = &e[e.iter().position(|b| *b != 0).unwrap_or(e.len())..];
            if n.is_empty() || e.is_empty() {
                return Err(anyhow!("invalid RSA modulus or exponent"));
            }
            owned_der = encode_rsa_pkcs1_der(n, e);
            (&owned_der, n, e)
        }
    };

    let aws_alg: &'static dyn aws_sig::VerificationAlgorithm = match alg {
        Algorithm::RS256 => &aws_sig::RSA_PKCS1_2048_8192_SHA256,
        Algorithm::RS384 => &aws_sig::RSA_PKCS1_2048_8192_SHA384,
        Algorithm::RS512 => &aws_sig::RSA_PKCS1_2048_8192_SHA512,
        Algorithm::PS256 => &aws_sig::RSA_PSS_2048_8192_SHA256,
        Algorithm::PS384 => &aws_sig::RSA_PSS_2048_8192_SHA384,
        Algorithm::PS512 => &aws_sig::RSA_PSS_2048_8192_SHA512,
        _ => return Err(anyhow!("not an RSA algorithm")),
    };

    if aws_sig::UnparsedPublicKey::new(aws_alg, pkcs1_der).verify(message, signature).is_ok() {
        return Ok(());
    }

    // AWS-LC enforces a 2048-bit minimum; verify legacy/weak RSA keys locally so
    // secret scanning still recognizes active <2048-bit credentials.
    let n = &n[n.iter().position(|b| *b != 0).unwrap_or(n.len())..];
    let e = &e[e.iter().position(|b| *b != 0).unwrap_or(e.len())..];
    if verify_weak_rsa_signature(alg, n, e, message, signature) {
        return Ok(());
    }
    Err(anyhow!("InvalidSignature"))
}

fn verify_ec_signature(
    alg: Algorithm,
    key: &DecodingKey,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let DecodingKeyKind::SecretOrDer(raw) = &key.kind else {
        return Err(anyhow!("invalid EC key representation"));
    };
    let point = extract_spki_bit_string(raw).unwrap_or(raw.as_slice());
    let aws_alg: &'static dyn aws_sig::VerificationAlgorithm = match alg {
        Algorithm::ES256 => &aws_sig::ECDSA_P256_SHA256_FIXED,
        Algorithm::ES384 => &aws_sig::ECDSA_P384_SHA384_FIXED,
        _ => return Err(anyhow!("not an EC algorithm")),
    };
    aws_sig::UnparsedPublicKey::new(aws_alg, point)
        .verify(message, signature)
        .map_err(|_| anyhow!("InvalidSignature"))
}

fn verify_ed_signature(key: &DecodingKey, message: &[u8], signature: &[u8]) -> Result<()> {
    let DecodingKeyKind::SecretOrDer(raw) = &key.kind else {
        return Err(anyhow!("invalid EdDSA key representation"));
    };
    let pk = extract_spki_bit_string(raw).unwrap_or(raw.as_slice());
    aws_sig::UnparsedPublicKey::new(&aws_sig::ED25519, pk)
        .verify(message, signature)
        .map_err(|_| anyhow!("InvalidSignature"))
}

fn extract_spki_bit_string(der: &[u8]) -> Option<&[u8]> {
    let mut outer = der;
    let (tag, mut seq) = read_der_tlv(&mut outer)?;
    if tag != 0x30 || !outer.is_empty() {
        return None;
    }
    let (alg_tag, _) = read_der_tlv(&mut seq)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bit_tag, bit_body) = read_der_tlv(&mut seq)?;
    if bit_tag != 0x03 || !seq.is_empty() || bit_body.is_empty() || bit_body[0] != 0 {
        return None;
    }
    Some(&bit_body[1..])
}

fn extract_rsa_pkcs1_der(der: &[u8]) -> Result<&[u8]> {
    if parse_rsa_public_key_der(der).is_ok() {
        return Ok(der);
    }
    if let Some(inner) = extract_spki_bit_string(der)
        && parse_rsa_public_key_der(inner).is_ok()
    {
        return Ok(inner);
    }
    Err(anyhow!("invalid RSA public key DER"))
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn push_der_positive_uint(out: &mut Vec<u8>, bytes: &[u8]) {
    let needs_pad = bytes.first().is_some_and(|b| (b & 0x80) != 0);
    out.push(0x02);
    push_der_len(out, bytes.len() + usize::from(needs_pad));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(bytes);
}

fn encode_rsa_pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut seq = Vec::with_capacity(n.len() + e.len() + 16);
    push_der_positive_uint(&mut seq, n);
    push_der_positive_uint(&mut seq, e);
    let mut out = Vec::with_capacity(seq.len() + 8);
    out.push(0x30);
    push_der_len(&mut out, seq.len());
    out.extend_from_slice(&seq);
    out
}

fn extract_aud_strings(claims: &Claims) -> Vec<String> {
    match &claims.aud {
        Some(Aud::Str(s)) => vec![s.clone()],
        Some(Aud::Arr(v)) => v.clone(),
        None => vec![],
    }
}

fn normalize_issuer_url(issuer: &str) -> Result<Url> {
    let trimmed = issuer.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("invalid iss: empty issuer"));
    }

    if let Ok(url) = Url::parse(trimmed)
        && url.host_str().is_some()
    {
        return Ok(url);
    }

    if !trimmed.contains("://") {
        let with_https = format!("https://{trimmed}");
        let url = Url::parse(&with_https).map_err(|e| anyhow!("invalid iss: {e}"))?;
        if url.host_str().is_some() {
            return Ok(url);
        }
    }

    Err(anyhow!("invalid iss: missing host"))
}

const MAX_RSA_MODULUS_BYTES: usize = 512; // 4096 bits

const PKCS1_SHA256_PREFIX: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const PKCS1_SHA384_PREFIX: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const PKCS1_SHA512_PREFIX: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn verify_weak_rsa_signature(
    alg: Algorithm,
    n: &[u8],
    e: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    // Bound work before allocating big integers; enforce standard odd modulus / exponent checks.
    if n.is_empty() || e.is_empty() || n.len() > MAX_RSA_MODULUS_BYTES || e.len() > 8 {
        return false;
    }
    if (n[n.len() - 1] & 1) == 0 || (n.len() == 1 && n[0] <= 1) {
        return false;
    }
    let mut exp = 0u64;
    for &b in e {
        exp = (exp << 8) | u64::from(b);
    }
    if exp < 3 || (exp & 1) == 0 {
        return false;
    }

    let k = n.len();
    if signature.len() != k || signature >= n {
        return false;
    }

    let modulus = BigUint::from_be_bytes(n);
    let sig_int = BigUint::from_be_bytes(signature);
    let em = sig_int.modpow(exp, &modulus).to_be_bytes_padded(k);
    let mod_bits = (k - 1) * 8 + (8 - n[0].leading_zeros() as usize);

    match alg {
        Algorithm::RS256 => {
            verify_pkcs1v15(&em, PKCS1_SHA256_PREFIX, aws_digest::digest(&SHA256, message).as_ref())
        }
        Algorithm::RS384 => {
            verify_pkcs1v15(&em, PKCS1_SHA384_PREFIX, aws_digest::digest(&SHA384, message).as_ref())
        }
        Algorithm::RS512 => {
            verify_pkcs1v15(&em, PKCS1_SHA512_PREFIX, aws_digest::digest(&SHA512, message).as_ref())
        }
        Algorithm::PS256 => verify_pss(&SHA256, &em, mod_bits, message),
        Algorithm::PS384 => verify_pss(&SHA384, &em, mod_bits, message),
        Algorithm::PS512 => verify_pss(&SHA512, &em, mod_bits, message),
        _ => false,
    }
}

fn read_der_tlv<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, mut rest) = rest.split_first()?;
    let len = if len_byte < 0x80 {
        len_byte as usize
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (len_bytes, after) = rest.split_at(count);
        if len_bytes[0] == 0 {
            return None;
        }
        let mut v = 0usize;
        for &b in len_bytes {
            v = (v << 8) | usize::from(b);
        }
        if v < 0x80 {
            return None;
        }
        rest = after;
        v
    };
    if rest.len() < len {
        return None;
    }
    let (body, after) = rest.split_at(len);
    *input = after;
    Some((tag, body))
}

fn read_der_positive_uint<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (tag, bytes) = read_der_tlv(input)?;
    if tag != 0x02 || bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
        return None;
    }
    Some(if bytes.len() > 1 && bytes[0] == 0x00 { &bytes[1..] } else { bytes })
}

fn parse_rsa_public_key_der(der: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut outer = der;
    let (tag, mut seq) = read_der_tlv(&mut outer).ok_or_else(|| anyhow!("invalid RSA DER"))?;
    if tag != 0x30 || !outer.is_empty() {
        return Err(anyhow!("invalid RSA public key SEQUENCE"));
    }
    let n = read_der_positive_uint(&mut seq).ok_or_else(|| anyhow!("invalid RSA modulus"))?;
    let e = read_der_positive_uint(&mut seq).ok_or_else(|| anyhow!("invalid RSA exponent"))?;
    if !seq.is_empty() {
        return Err(anyhow!("trailing bytes in RSA public key"));
    }
    Ok((n, e))
}

fn verify_pkcs1v15(em: &[u8], prefix: &[u8], digest: &[u8]) -> bool {
    let k = em.len();
    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 {
        return false;
    }
    let mut expected = Vec::with_capacity(k);
    expected.push(0x00);
    expected.push(0x01);
    expected.resize(k - t_len - 1, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(prefix);
    expected.extend_from_slice(digest);
    ct_eq(em, &expected)
}

fn verify_pss(
    alg: &'static aws_digest::Algorithm,
    em: &[u8],
    mod_bits: usize,
    message: &[u8],
) -> bool {
    if mod_bits < 2 {
        return false;
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let em_slice = if em_len < em.len() {
        if em[0] != 0 {
            return false;
        }
        &em[em.len() - em_len..]
    } else {
        em
    };

    let m_hash = aws_digest::digest(alg, message);
    let h_len = m_hash.as_ref().len();
    if em_len < 2 * h_len + 2 || em_slice[em_len - 1] != 0xbc {
        return false;
    }

    let db_len = em_len - h_len - 1;
    let masked_db = &em_slice[..db_len];
    let h = &em_slice[db_len..em_len - 1];
    let top_mask = 0xffu8 >> (8 * em_len - em_bits);
    if masked_db[0] & !top_mask != 0 {
        return false;
    }

    let mut db = mgf1(alg, h, db_len);
    for (d, m) in db.iter_mut().zip(masked_db) {
        *d ^= *m;
    }
    db[0] &= top_mask;

    let ps_len = db_len - h_len - 1;
    if !db[..ps_len].iter().all(|&b| b == 0) || db[ps_len] != 0x01 {
        return false;
    }
    let salt = &db[ps_len + 1..];

    let mut hasher = aws_digest::Context::new(alg);
    hasher.update(&[0u8; 8]);
    hasher.update(m_hash.as_ref());
    hasher.update(salt);
    let h_prime = hasher.finish();
    ct_eq(h, h_prime.as_ref())
}

fn mgf1(alg: &'static aws_digest::Algorithm, seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 0u32;
    while out.len() < out_len {
        let mut hasher = aws_digest::Context::new(alg);
        hasher.update(seed);
        hasher.update(&counter.to_be_bytes());
        let block = hasher.finish();
        let take = (out_len - out.len()).min(block.as_ref().len());
        out.extend_from_slice(&block.as_ref()[..take]);
        counter = counter.wrapping_add(1);
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone)]
struct BigUint {
    // Little-endian base-2^32 limbs, with no trailing zero limbs.
    limbs: Vec<u32>,
}

impl BigUint {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(4));
        let mut i = bytes.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut word = 0u32;
            for &b in &bytes[start..i] {
                word = (word << 8) | u32::from(b);
            }
            limbs.push(word);
            i = start;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn to_be_bytes_padded(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (idx, &limb) in self.limbs.iter().enumerate() {
            let be = limb.to_be_bytes();
            for (j, &byte) in be.iter().enumerate() {
                let byte_from_lsb = idx * 4 + (3 - j);
                if byte_from_lsb < len {
                    out[len - 1 - byte_from_lsb] = byte;
                }
            }
        }
        out
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn bit(&self, idx: usize) -> u32 {
        (self.limbs[idx / 32] >> (idx % 32)) & 1
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        self.limbs.len().cmp(&other.limbs.len()).then_with(|| {
            for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                let ord = a.cmp(&b);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            std::cmp::Ordering::Equal
        })
    }

    fn shl1_add_bit(&mut self, bit: u32) {
        let mut carry = bit;
        for limb in &mut self.limbs {
            let next = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn sub_assign(&mut self, rhs: &Self) {
        let mut borrow = 0u64;
        for i in 0..self.limbs.len() {
            let a = u64::from(self.limbs[i]);
            let b = u64::from(rhs.limbs.get(i).copied().unwrap_or(0)) + borrow;
            if a >= b {
                self.limbs[i] = (a - b) as u32;
                borrow = 0;
            } else {
                self.limbs[i] = ((1u64 << 32) + a - b) as u32;
                borrow = 1;
            }
        }
        self.trim();
    }

    fn mul(&self, other: &Self) -> Self {
        if self.limbs.is_empty() || other.limbs.is_empty() {
            return Self { limbs: Vec::new() };
        }
        let mut limbs = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let acc = u64::from(a) * u64::from(b) + u64::from(limbs[i + j]) + carry;
                limbs[i + j] = acc as u32;
                carry = acc >> 32;
            }
            limbs[i + other.limbs.len()] = carry as u32;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn rem(&self, modulus: &Self) -> Self {
        if self.cmp_val(modulus) == std::cmp::Ordering::Less {
            return self.clone();
        }
        let mut r = Self { limbs: Vec::with_capacity(modulus.limbs.len() + 1) };
        for bit_idx in (0..self.bit_len()).rev() {
            r.shl1_add_bit(self.bit(bit_idx));
            if r.cmp_val(modulus) != std::cmp::Ordering::Less {
                r.sub_assign(modulus);
            }
        }
        r
    }

    fn modpow(&self, mut exp: u64, modulus: &Self) -> Self {
        let mut result = Self { limbs: vec![1] };
        let mut base = self.rem(modulus);
        while exp > 0 {
            if (exp & 1) != 0 {
                result = result.mul(&base).rem(modulus);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.mul(&base).rem(modulus);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_discovery_ssrf_runs_before_circuit_breaker() {
        let scheduler = HostScheduler::for_test(8, 1, Duration::from_secs(60));
        let discovery = Url::parse("https://10.0.0.1/.well-known/openid-configuration").unwrap();
        scheduler.record_connect_failure(&discovery);
        assert!(!scheduler.check_host(&discovery));

        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(r#"{"iss":"https://10.0.0.1","exp":4102444800}"#);
        let sig = URL_SAFE_NO_PAD.encode(b"sig");
        let token = format!("{header}.{payload}.{sig}");

        let (valid, msg) = validate_jwt_with_scheduler_sync(
            &token,
            &ValidateOptions::default(),
            false,
            false,
            Some(&scheduler),
        )
        .unwrap();
        assert!(!valid);
        assert_eq!(msg, "issuer resolves to non-public or reserved IP");
    }
}

use super::host_scheduler::HostScheduler;
use super::http_validation::{
    PermanentDnsError, SsrfBlockedError, SsrfSafeResolver, check_url_resolvable,
    error_contains_ssrf_block,
};
use super::limits::{NetworkLimits, ResourceTimeout};
use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use jsonwebtoken::{
    Algorithm, AlgorithmFamily, DecodingKey, DecodingKeyKind, Validation as JwtValidation, decode,
    decode_header,
    errors::{Error as JwtError, ErrorKind},
    jwk::JwkSet,
};
use pkcs1::RsaPublicKeyRef;
use pkcs8::der::Decode;
use reqwest::{Client, Url, redirect::Policy};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::sync::{Arc, Once, OnceLock};
use std::time::Duration;

const JWT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const JWT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_JWT_METADATA_BYTES: usize = 1024 * 1024;

async fn read_bounded_json_response<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
    label: &str,
) -> Result<T> {
    if let Some(len) = response.content_length()
        && len > MAX_JWT_METADATA_BYTES as u64
    {
        return Err(anyhow!("{label} response exceeded {MAX_JWT_METADATA_BYTES} byte limit"));
    }
    let mut body = Vec::new();
    while let Some(chunk) =
        response.chunk().await.map_err(|e| anyhow!("failed reading {label} body: {e}"))?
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

static JWT_CRYPTO_PROVIDER: Once = Once::new();

pub fn ensure_crypto_provider() {
    JWT_CRYPTO_PROVIDER.call_once(|| {
        let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
    });
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Aud {
    Str(String),
    Arr(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct Claims {
    exp: Option<i64>,
    nbf: Option<i64>,
    iss: Option<String>,
    aud: Option<Aud>,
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
    validate_jwt_with_scheduler(
        token,
        &ValidateOptions { allow_alg_none: false, fallback_decoding_key: None },
        lax_tls,
        allow_internal_ips,
        None,
    )
    .await
}

/// Strict validator with policy control.
pub async fn validate_jwt_with(
    token: &str,
    opts: &ValidateOptions,
    lax_tls: bool,
    allow_internal_ips: bool,
) -> Result<(bool, String)> {
    validate_jwt_with_scheduler(token, opts, lax_tls, allow_internal_ips, None).await
}

pub(crate) async fn validate_jwt_with_scheduler(
    token: &str,
    opts: &ValidateOptions,
    lax_tls: bool,
    allow_internal_ips: bool,
    host_scheduler: Option<&HostScheduler>,
) -> Result<(bool, String)> {
    ensure_crypto_provider();

    let client = get_client(lax_tls, allow_internal_ips);
    let claims: Claims = {
        let payload_b64 = token.split('.').nth(1).ok_or_else(|| anyhow!("invalid JWT format"))?;
        let payload_json = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| anyhow!("invalid base64 in payload: {e}"))?;
        serde_json::from_slice(&payload_json).map_err(|e| anyhow!("invalid JSON claims: {e}"))?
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

    let header = decode_header(token).map_err(|e| anyhow!("decode header: {e}"))?;
    let alg = header.alg;

    if matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
        return Ok((false, format!("HMAC-signed JWTs are not validated ({alg:?})")));
    }

    let issuer = claims.iss.clone().unwrap_or_default();
    let aud_strings = extract_aud_strings(&claims);

    if issuer.trim().is_empty() {
        if let Some(decoding_key) = opts.fallback_decoding_key.as_ref() {
            let mut validation = JwtValidation::new(alg);
            if !aud_strings.is_empty() {
                validation.set_audience(&aud_strings);
            }
            validation.validate_exp = false;
            validation.validate_nbf = false;

            verify_signature(token, decoding_key, &validation)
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

    let Some(kid) = header.kid.clone() else {
        return Ok((false, "no kid in header".into()));
    };

    let issuer_url = normalize_issuer_url(&issuer)?;
    let config_url_str =
        format!("{}/.well-known/openid-configuration", issuer_url.as_str().trim_end_matches('/'));
    let config_url =
        Url::parse(&config_url_str).map_err(|e| anyhow!("invalid discovery URL: {e}"))?;
    if let Err(e) = check_url_resolvable(&config_url, allow_internal_ips).await {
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
            Some(scheduler) => match scheduler.acquire_if_healthy(&config_url).await {
                Ok(permit) => permit,
                Err(err) => {
                    return Err(anyhow!("issuer discovery skipped: {}", err.skip_reason()));
                }
            },
            None => None,
        };
        match client.get(config_url.clone()).resource_timeout(JWT_REQUEST_TIMEOUT).send().await {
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
                    scheduler.record_reqwest_error(&config_url, &e);
                }
                return Err(anyhow!("issuer discovery failed: {e}"));
            }
        }
    };

    if !cfg_resp.status().is_success() {
        return Ok((false, format!("issuer discovery failed: {}", cfg_resp.status())));
    }

    let cfg_json: serde_json::Value = read_bounded_json_response(cfg_resp, "discovery").await?;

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

    if let Err(e) = check_url_resolvable(&url, allow_internal_ips).await {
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
            Some(scheduler) => match scheduler.acquire_if_healthy(&url).await {
                Ok(permit) => permit,
                Err(err) => return Err(anyhow!("jwks fetch skipped: {}", err.skip_reason())),
            },
            None => None,
        };
        match client.get(url.clone()).resource_timeout(JWT_REQUEST_TIMEOUT).send().await {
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
                    scheduler.record_reqwest_error(&url, &e);
                }
                return Err(anyhow!("jwks fetch failed: {e}"));
            }
        }
    };
    if !jwks_resp.status().is_success() {
        return Ok((false, format!("jwks fetch failed: {}", jwks_resp.status())));
    }

    let jwk_set: JwkSet = read_bounded_json_response(jwks_resp, "jwks").await?;

    let jwk = jwk_set
        .keys
        .iter()
        .find(|k| k.common.key_id.as_deref() == Some(&kid))
        .ok_or_else(|| anyhow!("kid not found in jwks"))?;

    let decoding_key = DecodingKey::from_jwk(jwk).map_err(|e| anyhow!("invalid jwk: {e}"))?;
    let mut validation = JwtValidation::new(header.alg);
    if !aud_strings.is_empty() {
        validation.set_audience(&aud_strings);
    }
    validation.validate_exp = false;
    validation.validate_nbf = false;

    verify_signature(token, &decoding_key, &validation)
        .map_err(|e| anyhow!("signature verification failed: {e}"))?;

    Ok((true, format!("JWT valid (alg: {:?}, iss: {issuer}, aud: {:?})", alg, aud_strings)))
}

/// Keep the normal provider for all supported signatures. Secret scanning must
/// also recognize existing weak RSA credentials, not just keys suitable for new
/// signing: AWS-LC's JWT verifier requires 2048 bits for all six RSA algorithms.
/// Verify those signatures locally with current RSA, without changing a global
/// provider that another component or embedding application may already use.
fn verify_signature(token: &str, key: &DecodingKey, validation: &JwtValidation) -> Result<()> {
    let error = match decode::<Claims>(token, key, validation) {
        Ok(_) => return Ok(()),
        Err(error) => error,
    };
    // jsonwebtoken 12 checks the header's critical extensions before verifying
    // signatures. Only retry InvalidSignature: invalid b64/crit headers must
    // retain the normal provider's rejection and never enter compatibility.
    if error.kind() != &ErrorKind::InvalidSignature || key.family() != AlgorithmFamily::Rsa {
        return Err(error.into());
    }

    let alg = decode_header(token)?.alg;
    if alg.family() != AlgorithmFamily::Rsa
        || validation.algorithms != [alg]
        // jsonwebtoken 12 has no public per-call provider or claims-only
        // validator. The compatibility path below preserves exactly the policy
        // constructed at both call sites; fail closed if that policy changes.
        || validation.validate_exp
        || validation.validate_nbf
        || validation.iss.is_some()
        || validation.sub.is_some()
        || validation.required_spec_claims.len() != 1
        || !validation.required_spec_claims.contains("exp")
    {
        return Err(error.into());
    }

    let (n, e);
    let parsed;
    match key.kind() {
        DecodingKeyKind::SecretOrDer(der) => {
            // Parse components explicitly: PublicKey's default DER constructor
            // disallows sub-1024-bit keys that the old verifier accepted.
            parsed = RsaPublicKeyRef::from_der(der)?;
            n = parsed.modulus.as_bytes();
            e = parsed.public_exponent.as_bytes();
        }
        DecodingKeyKind::RsaModulusExponent { n: modulus, e: exponent } => {
            n = modulus.as_slice();
            e = exponent.as_slice();
        }
    }
    // Raw JWK components may be zero-padded; bounds apply to their values,
    // matching the old verifier rather than rejecting otherwise equivalent keys.
    let n = &n[n.iter().position(|byte| *byte != 0).unwrap_or(n.len())..];
    let e = &e[e.iter().position(|byte| *byte != 0).unwrap_or(e.len())..];
    let (message, signature) =
        token.rsplit_once('.').ok_or_else(|| anyhow!("invalid JWT format"))?;
    let signature = URL_SAFE_NO_PAD.decode(signature)?;
    if !verify_weak_rsa_signature(alg, n, e, message.as_bytes(), &signature) {
        return Err(JwtError::from(ErrorKind::InvalidSignature).into());
    }

    // Only reached after cryptographic verification with the header's exact
    // algorithm and an RSA-family key. Time checks already ran on these same
    // claims at entry; retain jsonwebtoken's required unsigned exp and audience
    // validation (including rejection of an empty audience array without an
    // expected audience). Reproduce its permissive deserialization from the
    // original bytes: invalid scalar sub is ignored, but malformed objects and
    // arrays may leave input unconsumed and must still fail parsing. Preserve
    // field order too, since serde also accepts positional JSON arrays.
    let payload = token.split('.').nth(1).ok_or_else(|| anyhow!("invalid JWT format"))?;
    let payload = URL_SAFE_NO_PAD.decode(payload)?;
    let claims: ClaimsForValidation = serde_json::from_slice(&payload).map_err(JwtError::from)?;
    if !matches!(claims.exp, LenientClaim::Parsed(_)) {
        return Err(JwtError::from(ErrorKind::MissingRequiredClaim("exp".into())).into());
    }
    if validation.validate_aud {
        let accepted = match (&claims.aud, &validation.aud) {
            (LenientClaim::FailedToParse, _) => {
                return Err(JwtError::from(ErrorKind::InvalidClaimFormat("aud".into())).into());
            }
            (LenientClaim::NotPresent, _) => true,
            (LenientClaim::Parsed(_), None) => false,
            (LenientClaim::Parsed(Aud::Str(aud)), Some(expected)) => expected.contains(aud),
            (LenientClaim::Parsed(Aud::Arr(audiences)), Some(expected)) => {
                audiences.iter().any(|aud| expected.contains(aud))
            }
        };
        if !accepted {
            return Err(JwtError::from(ErrorKind::InvalidAudience).into());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct ClaimsForValidation {
    // The entry-point Claims parser already rejects floating-point and out-of-i64
    // timestamps; unsigned parsing here retains the required-exp presence rule.
    #[serde(default)]
    exp: LenientClaim<u64>,
    #[serde(rename = "nbf", default)]
    _nbf: LenientClaim<u64>,
    #[serde(rename = "sub")]
    _sub: LenientClaim<String>,
    #[serde(rename = "iss")]
    _iss: LenientClaim<Aud>,
    aud: LenientClaim<Aud>,
}

#[derive(Default)]
enum LenientClaim<T> {
    Parsed(T),
    FailedToParse,
    #[default]
    NotPresent,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for LenientClaim<T> {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        // Match jsonwebtoken 12's TryParse<T>, including the distinction between
        // malformed and absent claims. IgnoredAny would widen acceptance by
        // consuming input that the normal parser leaves unconsumed.
        Ok(match Option::<T>::deserialize(deserializer) {
            Ok(Some(value)) => Self::Parsed(value),
            Ok(None) => Self::NotPresent,
            Err(_) => Self::FailedToParse,
        })
    }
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
            verify_pkcs1v15(&em, PKCS1_SHA256_PREFIX, Sha256::digest(message).as_slice())
        }
        Algorithm::RS384 => {
            verify_pkcs1v15(&em, PKCS1_SHA384_PREFIX, Sha384::digest(message).as_slice())
        }
        Algorithm::RS512 => {
            verify_pkcs1v15(&em, PKCS1_SHA512_PREFIX, Sha512::digest(message).as_slice())
        }
        Algorithm::PS256 => verify_pss::<Sha256>(&em, mod_bits, message),
        Algorithm::PS384 => verify_pss::<Sha384>(&em, mod_bits, message),
        Algorithm::PS512 => verify_pss::<Sha512>(&em, mod_bits, message),
        _ => false,
    }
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

fn verify_pss<D: Digest>(em: &[u8], mod_bits: usize, message: &[u8]) -> bool {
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

    let m_hash = D::digest(message);
    let h_len = m_hash.len();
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

    let mut db = mgf1::<D>(h, db_len);
    for (d, m) in db.iter_mut().zip(masked_db) {
        *d ^= *m;
    }
    db[0] &= top_mask;

    let ps_len = db_len - h_len - 1;
    if !db[..ps_len].iter().all(|&b| b == 0) || db[ps_len] != 0x01 {
        return false;
    }
    let salt = &db[ps_len + 1..];

    let mut hasher = D::new();
    hasher.update([0u8; 8]);
    hasher.update(&m_hash);
    hasher.update(salt);
    let h_prime = hasher.finalize();
    ct_eq(h, h_prime.as_slice())
}

fn mgf1<D: Digest>(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 0u32;
    while out.len() < out_len {
        let mut hasher = D::new();
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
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

    #[tokio::test]
    async fn jwt_discovery_ssrf_runs_before_circuit_breaker() {
        let scheduler = HostScheduler::for_test(8, 1, Duration::from_secs(60));
        let discovery = Url::parse("https://10.0.0.1/.well-known/openid-configuration").unwrap();
        scheduler.record_connect_failure(&discovery);
        assert!(!scheduler.check_host(&discovery));

        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(r#"{"iss":"https://10.0.0.1","exp":4102444800}"#);
        let sig = URL_SAFE_NO_PAD.encode(b"sig");
        let token = format!("{header}.{payload}.{sig}");

        let (valid, msg) = validate_jwt_with_scheduler(
            &token,
            &ValidateOptions::default(),
            false,
            false,
            Some(&scheduler),
        )
        .await
        .unwrap();
        assert!(!valid);
        assert_eq!(msg, "issuer resolves to non-public or reserved IP");
    }
}

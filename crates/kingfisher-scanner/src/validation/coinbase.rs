use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Result, anyhow};
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use kingfisher_core::hex;
use kingfisher_rules::{crypto::pem, liquid};
use zeroize::Zeroizing;

use super::crypto_hash::{fill_random, sha1_parts};
use super::http_client::{self, Client, StatusCode, Url};
use super::http_validation as httpvalidation;
use super::{
    Cache, CachedResponse, VALIDATION_CACHE_SECONDS, ValidationResponseBody, validation_body,
};

pub fn generate_coinbase_cache_key(cred_name: &str, private_key: &str) -> String {
    let digest = sha1_parts(&[cred_name.as_bytes(), b"\0", private_key.as_bytes()]);
    format!("COINBASE:{}", hex::encode(digest))
}

pub fn validate_cdp_api_key_sync(
    cred_name: &str,
    private_key_pem: &str,
    client: &Client,
    parser: &liquid::Parser,
    cache: &Cache,
) -> Result<(bool, ValidationResponseBody)> {
    let cache_key = generate_coinbase_cache_key(cred_name, private_key_pem);
    if let Some(entry) = cache.get(&cache_key) {
        let c = entry.value();
        if c.timestamp.elapsed() < Duration::from_secs(VALIDATION_CACHE_SECONDS) {
            return Ok((c.is_valid, c.body.clone()));
        }
    }

    let jwt = build_jwt("GET", "api.coinbase.com", "/v2/user", cred_name, private_key_pem)?;

    let url = Url::parse("https://api.coinbase.com/v2/user")?;
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_string(), format!("Bearer {}", jwt));
    let rb = httpvalidation::build_request_builder(
        client,
        "GET",
        &url,
        &headers,
        &None,
        Duration::from_secs(10),
        parser,
        &liquid::Object::new(),
    )
    .map_err(|e| anyhow!(e))?;
    let resp = httpvalidation::retry_request_sync(
        rb,
        1,
        Duration::from_millis(500),
        Duration::from_secs(2),
    )?;

    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    let ok = status == StatusCode::OK;
    let msg = validation_body::from_string(body);

    cache.insert(cache_key, CachedResponse::new(msg.clone(), status, ok));

    Ok((ok, msg))
}

pub async fn validate_cdp_api_key(
    cred_name: &str,
    private_key_pem: &str,
    client: &Client,
    parser: &liquid::Parser,
    cache: &Cache,
) -> Result<(bool, ValidationResponseBody)> {
    let cache_key = generate_coinbase_cache_key(cred_name, private_key_pem);
    if let Some(entry) = cache.get(&cache_key) {
        let c = entry.value();
        if c.timestamp.elapsed() < Duration::from_secs(VALIDATION_CACHE_SECONDS) {
            return Ok((c.is_valid, c.body.clone()));
        }
    }

    let jwt = build_jwt("GET", "api.coinbase.com", "/v2/user", cred_name, private_key_pem)?;

    let url = Url::parse("https://api.coinbase.com/v2/user")?;
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_string(), format!("Bearer {}", jwt));
    let rb = httpvalidation::build_request_builder(
        client,
        "GET",
        &url,
        &headers,
        &None,
        Duration::from_secs(10),
        parser,
        &liquid::Object::new(),
    )
    .map_err(|e| anyhow!(e))?;

    let (status, body) = http_client::spawn_blocking_future(move || {
        let resp = httpvalidation::retry_request_sync(
            rb,
            1,
            Duration::from_millis(500),
            Duration::from_secs(2),
        )?;
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        Ok::<_, anyhow::Error>((status, body))
    })
    .await?;

    let ok = status == StatusCode::OK;
    let msg = validation_body::from_string(body);

    cache.insert(cache_key, CachedResponse::new(msg.clone(), status, ok));

    Ok((ok, msg))
}

/// DER `AlgorithmIdentifier` for `id-ecPublicKey` (1.2.840.10045.2.1) + `prime256v1` (1.2.840.10045.3.1.7).
const P256_ALG_ID_DER: &[u8] = &[
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07,
];

fn append_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        let bytes = (len as u32).to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(3);
        out.push(0x80 | ((4 - start) as u8));
        out.extend_from_slice(&bytes[start..]);
    }
}

fn append_der_tlv(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    append_der_len(out, body.len());
    out.extend_from_slice(body);
}

fn read_der_tlv<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
    let start = *input;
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
    let consumed = start.len() - after.len();
    *input = after;
    Some((tag, body, &start[..consumed]))
}

fn encode_pkcs8_v1_p256(sec1: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut inner = Zeroizing::new(Vec::with_capacity(3 + P256_ALG_ID_DER.len() + 5 + sec1.len()));
    inner.extend_from_slice(&[0x02, 0x01, 0x00]); // version = v1(0)
    inner.extend_from_slice(P256_ALG_ID_DER);
    append_der_tlv(&mut inner, 0x04, sec1);
    let mut out = Zeroizing::new(Vec::with_capacity(5 + inner.len()));
    append_der_tlv(&mut out, 0x30, &inner);
    out
}

fn p256_key_from_sec1(der: &[u8]) -> Option<EcdsaKeyPair> {
    // The generic AWS-LC DER importer auto-detects PKCS#8 too. Put only the supplied
    // SEC1 bytes inside a strict PKCS#8 wrapper so a mislabeled container is rejected.
    let normalized = encode_pkcs8_v1_p256(der);
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, normalized.as_slice()).ok()
}

fn p256_key_from_pkcs8(der: &[u8]) -> Option<EcdsaKeyPair> {
    let mut outer = der;
    let (tag, mut body, _) = read_der_tlv(&mut outer)?;
    if tag != 0x30 || !outer.is_empty() {
        return None;
    }
    let (ver_tag, ver_bytes, _) = read_der_tlv(&mut body)?;
    if ver_tag != 0x02 || ver_bytes.len() != 1 || ver_bytes[0] > 1 {
        return None;
    }
    let version = ver_bytes[0];

    let (alg_tag, _, alg_tlv) = read_der_tlv(&mut body)?;
    if alg_tag != 0x30 || alg_tlv != P256_ALG_ID_DER {
        return None;
    }

    let (pk_tag, sec1_bytes, _) = read_der_tlv(&mut body)?;
    if pk_tag != 0x04 {
        return None;
    }

    if let Some(&0xa0) = body.first() {
        let _ = read_der_tlv(&mut body)?;
    }

    let mut has_public_key = false;
    if let Some(&0x81) = body.first() {
        let (_, bits, _) = read_der_tlv(&mut body)?;
        let (&unused, payload) = bits.split_first()?;
        if unused > 7 || (payload.is_empty() && unused != 0) {
            return None;
        }
        if let Some(&last) = payload.last()
            && unused > 0
            && (last & ((1u8 << unused) - 1)) != 0
        {
            return None;
        }
        has_public_key = true;
    }

    if !body.is_empty() || version != u8::from(has_public_key) {
        return None;
    }

    // AWS-LC's EC importer only accepts PKCS#8 v1, so normalize the validated
    // v1/v2 wrapper using the inner SEC1 key (ignoring any outer public key).
    p256_key_from_sec1(sec1_bytes)
}

fn build_jwt(
    method: &str,
    host: &str,
    endpoint: &str,
    key_name: &str,
    pem: &str,
) -> Result<String> {
    let pem =
        pem.replace("\r\n", "\n").replace("\\r\\n", "\n").replace("\\n", "\n").replace("\r", "\n");

    let mut nonce = [0u8; 16];
    fill_random(&mut nonce);

    // Reuse the workspace's existing crypto provider for both supported key
    // families. Keep SEC1/PKCS8 PEM labels and the P-256 curve restriction.
    let ecdsa_key = pem::parse(pem.as_bytes()).ok().and_then(|pem| match pem.tag() {
        "EC PRIVATE KEY" => p256_key_from_sec1(pem.contents()),
        "PRIVATE KEY" => p256_key_from_pkcs8(pem.contents()),
        _ => None,
    });
    match ecdsa_key {
        Some(signing_key) => {
            let header = serde_json::json!({
                "typ": "JWT",
                "alg": "ES256",
                "kid": key_name,
                "nonce": hex::encode(nonce),
            });
            let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string());

            let now = Timestamp::now().as_second();
            let claims = serde_json::json!({
                "sub": key_name,
                "iss": "cdp",
                "nbf": now,
                "exp": now + 120,
                "uri": format!("{} {}{}", method, host, endpoint),
            });
            let claims_b64 = URL_SAFE_NO_PAD.encode(claims.to_string());

            let signing_input = format!("{header_b64}.{claims_b64}");
            let sig = signing_key
                .sign(&SystemRandom::new(), signing_input.as_bytes())
                .map_err(|_| anyhow!("failed to sign Coinbase JWT"))?;
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

            Ok(format!("{signing_input}.{sig_b64}"))
        }
        _ => {
            let key_bytes = base64::engine::general_purpose::STANDARD
                .decode(pem.as_bytes())
                .map_err(|e| anyhow!("invalid base64 key: {e}"))?;
            let signing_key = match key_bytes.len() {
                32 => Ed25519KeyPair::from_seed_unchecked(&key_bytes),
                // Coinbase's 64-byte form is seed || public key. Do not silently
                // ignore a corrupted or mismatched public half.
                64 => Ed25519KeyPair::from_seed_and_public_key(&key_bytes[..32], &key_bytes[32..]),
                _ => return Err(anyhow!("invalid Ed25519 key length")),
            }
            .map_err(|e| anyhow!("invalid Ed25519 key: {e}"))?;

            let header = serde_json::json!({
                "typ": "JWT",
                "alg": "EdDSA",
                "kid": key_name,
                "nonce": hex::encode(nonce),
            });
            let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string());

            let now = Timestamp::now().as_second();
            let claims = serde_json::json!({
                "sub": key_name,
                "iss": "cdp",
                "nbf": now,
                "exp": now + 120,
                "uri": format!("{} {}{}", method, host, endpoint),
            });
            let claims_b64 = URL_SAFE_NO_PAD.encode(claims.to_string());

            let signing_input = format!("{header_b64}.{claims_b64}");
            let sig = signing_key.sign(signing_input.as_bytes());
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
            Ok(format!("{signing_input}.{sig_b64}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        encoding::AsDer,
        signature::{
            self, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair,
            Ed25519KeyPair, KeyPair, UnparsedPublicKey,
        },
    };

    use super::*;

    const KEY_NAME: &str = "organizations/test/apiKeys/fixture";

    fn encode_pkcs8_raw(
        version: u8,
        alg_tlv: &[u8],
        private_key: &[u8],
        outer_public_key: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x02, 0x01, version]);
        body.extend_from_slice(alg_tlv);
        append_der_tlv(&mut body, 0x04, private_key);
        if let Some(pub_key) = outer_public_key {
            let mut bits = Vec::with_capacity(1 + pub_key.len());
            bits.push(0x00);
            bits.extend_from_slice(pub_key);
            append_der_tlv(&mut body, 0x81, &bits);
        }
        let mut out = Vec::new();
        append_der_tlv(&mut out, 0x30, &body);
        out
    }

    fn parse_pkcs8_parts(der: &[u8]) -> (u8, Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
        let mut outer = der;
        let (tag, mut body, _) = read_der_tlv(&mut outer).unwrap();
        assert_eq!(tag, 0x30);
        assert!(outer.is_empty());
        let (ver_tag, ver, _) = read_der_tlv(&mut body).unwrap();
        assert_eq!(ver_tag, 0x02);
        let (alg_tag, _, alg_tlv) = read_der_tlv(&mut body).unwrap();
        assert_eq!(alg_tag, 0x30);
        let (pk_tag, pk, _) = read_der_tlv(&mut body).unwrap();
        assert_eq!(pk_tag, 0x04);
        let pub_key = if let Some(&0x81) = body.first() {
            let (_, bits, _) = read_der_tlv(&mut body).unwrap();
            Some(bits[1..].to_vec())
        } else {
            None
        };
        (ver[0], alg_tlv.to_vec(), pk.to_vec(), pub_key)
    }

    fn assert_jwt_contract(token: &str, algorithm: &str) -> (String, Vec<u8>) {
        let parts: Vec<_> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["alg"], algorithm);
        assert_eq!(header["kid"], KEY_NAME);
        let nonce = header["nonce"].as_str().unwrap();
        assert_eq!(nonce.len(), 32);
        assert!(nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["sub"], KEY_NAME);
        assert_eq!(claims["iss"], "cdp");
        assert_eq!(claims["uri"], "GET api.coinbase.com/v2/user");
        let nbf = claims["nbf"].as_i64().unwrap();
        assert_eq!(claims["exp"].as_i64().unwrap() - nbf, 120);
        assert!((Timestamp::now().as_second() - nbf).abs() <= 10);
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(signature.len(), 64, "JWT signatures must use fixed-width r||s/Ed25519");
        (format!("{}.{}", parts[0], parts[1]), signature)
    }

    fn p256_fixture() -> EcdsaKeyPair {
        // Public NIST P-256 generator and scalar one; test material only.
        let mut private = [0u8; 32];
        private[31] = 1;
        let public = hex::decode(concat!(
            "04",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        ))
        .unwrap();
        EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &private,
            &public,
        )
        .unwrap()
    }

    fn pkcs8_v2_fixture(key: &EcdsaKeyPair, outer_public_key: &[u8]) -> Vec<u8> {
        let pkcs8 = key.to_pkcs8v1().unwrap();
        let (_, alg, pk, _) = parse_pkcs8_parts(pkcs8.as_ref());
        let encoded = encode_pkcs8_raw(1, &alg, &pk, Some(outer_public_key));
        assert_eq!(parse_pkcs8_parts(&encoded).0, 1);
        encoded
    }

    #[test]
    fn coinbase_es256_preserves_sec1_pkcs8_and_newline_formats() {
        let key = p256_fixture();
        let sec1 = key.private_key().as_der().unwrap();
        let pkcs8 = key.to_pkcs8v1().unwrap();
        let pkcs8_v2 = pkcs8_v2_fixture(&key, key.public_key().as_ref());
        for pem in [
            pem::encode(&pem::Pem::new("EC PRIVATE KEY", sec1.as_ref())),
            pem::encode(&pem::Pem::new("PRIVATE KEY", pkcs8.as_ref())),
            pem::encode(&pem::Pem::new("PRIVATE KEY", pkcs8_v2)),
        ] {
            for value in [
                pem.clone(),
                pem.replace("\r\n", "\n"),
                pem.replace("\r\n", "\\n"),
                pem.replace("\r\n", "\\r\\n"),
                pem.replace("\r\n", "\r"),
            ] {
                let token =
                    build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &value).unwrap();
                let (message, signature) = assert_jwt_contract(&token, "ES256");
                let verifier =
                    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.public_key().as_ref());
                verifier.verify(message.as_bytes(), &signature).unwrap();
                assert!(verifier.verify(b"changed message", &signature).is_err());
            }
        }
    }

    #[test]
    fn coinbase_pkcs8_v2_preserves_ignored_outer_public_key() {
        let key = p256_fixture();
        let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        // Legacy p256 used only the inner SEC1 key, not the redundant outer bit
        // string: even a mismatched point or a non-point byte string was ignored.
        for outer_public in [other.public_key().as_ref(), &[0u8]] {
            let encoded = pkcs8_v2_fixture(&key, outer_public);
            let pem = pem::encode(&pem::Pem::new("PRIVATE KEY", encoded));
            let token = build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &pem).unwrap();
            let (message, signature) = assert_jwt_contract(&token, "ES256");
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.public_key().as_ref())
                .verify(message.as_bytes(), &signature)
                .unwrap();
            assert!(
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, other.public_key().as_ref())
                    .verify(message.as_bytes(), &signature)
                    .is_err()
            );
        }
    }

    #[test]
    fn coinbase_pkcs8_versions_reject_wrong_key_family_and_invalid_inner_key() {
        // DER OIDs for rsaEncryption (1.2.840.113549.1.1.1), ecPublicKey, secp384r1 (1.3.132.0.34),
        // and prime256v1.
        const RSA_OID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        const EC_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        const P256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        const P384_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        const DER_NULL: &[u8] = &[0x05, 0x00];
        let alg_seq = |parts: &[&[u8]]| {
            let body: Vec<u8> = parts.iter().copied().flatten().copied().collect();
            let mut out = Vec::new();
            append_der_tlv(&mut out, 0x30, &body);
            out
        };

        let key = p256_fixture();
        let pkcs8_v1 = key.to_pkcs8v1().unwrap();
        let pkcs8_v2 = pkcs8_v2_fixture(&key, key.public_key().as_ref());
        for encoded in [pkcs8_v1.as_ref(), pkcs8_v2.as_slice()] {
            let (ver, alg, pk, pub_key) = parse_pkcs8_parts(encoded);
            let pub_ref = pub_key.as_deref();
            for (case, der) in [
                (
                    "wrong algorithm",
                    encode_pkcs8_raw(ver, &alg_seq(&[RSA_OID, P256_OID]), &pk, pub_ref),
                ),
                ("wrong curve", encode_pkcs8_raw(ver, &alg_seq(&[EC_OID, P384_OID]), &pk, pub_ref)),
                ("missing curve", encode_pkcs8_raw(ver, &alg_seq(&[EC_OID]), &pk, pub_ref)),
                ("null curve", encode_pkcs8_raw(ver, &alg_seq(&[EC_OID, DER_NULL]), &pk, pub_ref)),
                ("invalid inner key", encode_pkcs8_raw(ver, &alg, b"not an ECPrivateKey", pub_ref)),
                (
                    "nested PKCS#8 instead of SEC1",
                    encode_pkcs8_raw(ver, &alg, pkcs8_v1.as_ref(), pub_ref),
                ),
            ] {
                let pem = pem::encode(&pem::Pem::new("PRIVATE KEY", der));
                assert!(
                    build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &pem).is_err(),
                    "accepted {case}"
                );
            }
        }
        let p384 = EcdsaKeyPair::generate(&signature::ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let encoded = pkcs8_v2_fixture(&p384, p384.public_key().as_ref());
        let pem = pem::encode(&pem::Pem::new("PRIVATE KEY", encoded));
        assert!(build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &pem).is_err());
    }

    #[test]
    fn coinbase_pkcs8_rejects_malformed_versions_public_key_and_der() {
        let key = p256_fixture();
        let pkcs8_v1 = key.to_pkcs8v1().unwrap();
        let pkcs8_v2 = pkcs8_v2_fixture(&key, key.public_key().as_ref());
        let v1_version = pkcs8_v1.as_ref().windows(3).position(|b| b == [2, 1, 0]).unwrap();
        let v2_version = pkcs8_v2.windows(3).position(|b| b == [2, 1, 1]).unwrap();
        let mut v2_without_public = pkcs8_v1.as_ref().to_vec();
        v2_without_public[v1_version + 2] = 1;
        let mut v1_with_public = pkcs8_v2.clone();
        v1_with_public[v2_version + 2] = 0;
        let mut unsupported_version = pkcs8_v2.clone();
        unsupported_version[v2_version + 2] = 2;
        let mut invalid_bit_string = pkcs8_v2.clone();
        let unused_bits = invalid_bit_string.len() - key.public_key().as_ref().len() - 1;
        assert_eq!(invalid_bit_string[unused_bits], 0);
        invalid_bit_string[unused_bits] = 8;
        let mut trailing_data = pkcs8_v2.clone();
        trailing_data.push(0);
        for (case, encoded) in [
            ("v2 without public key", v2_without_public),
            ("v1 with public key", v1_with_public),
            ("unsupported version", unsupported_version),
            ("invalid public BIT STRING", invalid_bit_string),
            ("truncated public key", pkcs8_v2[..pkcs8_v2.len() - 1].to_vec()),
            ("trailing DER data", trailing_data),
        ] {
            let pem = pem::encode(&pem::Pem::new("PRIVATE KEY", encoded));
            assert!(
                build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &pem).is_err(),
                "accepted {case}"
            );
        }
    }

    #[test]
    fn coinbase_eddsa_preserves_seed_and_verified_keypair_formats() {
        // RFC 8032 section 7.1 first test vector (public test key).
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut keypair = seed.clone();
        keypair.extend_from_slice(key.public_key().as_ref());
        for bytes in [&seed, &keypair] {
            let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
            let token =
                build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &encoded).unwrap();
            let (message, signature) = assert_jwt_contract(&token, "EdDSA");
            let verifier = UnparsedPublicKey::new(&signature::ED25519, key.public_key().as_ref());
            verifier.verify(message.as_bytes(), &signature).unwrap();
            assert!(verifier.verify(b"changed message", &signature).is_err());
        }
        keypair[63] ^= 1;
        let inconsistent = base64::engine::general_purpose::STANDARD.encode(keypair);
        assert!(build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &inconsistent).is_err());
    }

    #[test]
    fn coinbase_rejects_invalid_lengths_wrong_curve_and_mislabeled_pem() {
        for length in [0, 31, 33, 63, 65] {
            let encoded = base64::engine::general_purpose::STANDARD.encode(vec![1u8; length]);
            assert!(build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &encoded).is_err());
        }
        let key = EcdsaKeyPair::generate(&signature::ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let key = key.to_pkcs8v1().unwrap();
        let wrong_curve = pem::encode(&pem::Pem::new("PRIVATE KEY", key.as_ref()));
        let key = p256_fixture();
        let pkcs8_v1 = key.to_pkcs8v1().unwrap();
        let wrong_label = pem::encode(&pem::Pem::new("PUBLIC KEY", pkcs8_v1.as_ref()));
        for value in [wrong_curve.as_str(), wrong_label.as_str(), "not base64!"] {
            assert!(build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, value).is_err());
        }
        let pkcs8_v2 = pkcs8_v2_fixture(&key, key.public_key().as_ref());
        let sec1 = key.private_key().as_der().unwrap();
        for (case, label, der) in [
            ("PKCS#8 v1", "EC PRIVATE KEY", pkcs8_v1.as_ref()),
            ("PKCS#8 v2", "EC PRIVATE KEY", pkcs8_v2.as_slice()),
            ("SEC1", "PRIVATE KEY", sec1.as_ref()),
        ] {
            let pem = pem::encode(&pem::Pem::new(label, der));
            assert!(
                build_jwt("GET", "api.coinbase.com", "/v2/user", KEY_NAME, &pem).is_err(),
                "accepted {case} with incorrect {label} label"
            );
        }
    }
}

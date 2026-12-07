//! Short-form legacy CASK checksums, following Microsoft Security Utilities (MIT).
//!
//! Wire format: <https://github.com/microsoft/security-utilities/blob/72d0f960e74c9ac2c5f4e5e802b9f3e292a5b8ab/src/Microsoft.Security.Utilities.Core/LegacyCommonAnnotatedSecurityKey.cs#L38-L68>
//! Marvin32: <https://github.com/microsoft/security-utilities/blob/72d0f960e74c9ac2c5f4e5e802b9f3e292a5b8ab/src/security_utilities_rust/src/microsoft_security_utilities_core/marvin.rs#L35-L97>

use base64::{Engine, engine::general_purpose::STANDARD};
use liquid_core::{
    Error as LiquidError, Filter, FilterReflection, ParseFilter, Result, Runtime, Value, ValueView,
};
use zeroize::Zeroizing;

use super::encode_base62;

const ENCODED_BODY_LEN: usize = 80;
const DECODED_BODY_LEN: usize = 60;
const ENCODED_CHECKSUM_LEN: usize = 4;

static_filter!(
    /// Check the embedded checksum of an 84-character legacy Microsoft CASK value.
    MicrosoftCaskChecksumValidFilter, "microsoft_cask_checksum_valid",
    |input: &dyn ValueView| -> bool { checksum_valid(input.to_kstr().as_bytes()) }
);

fn checksum_valid(candidate: &[u8]) -> bool {
    if candidate.len() != ENCODED_BODY_LEN + ENCODED_CHECKSUM_LEN {
        return false;
    }
    let (body, observed) = candidate.split_at(ENCODED_BODY_LEN);
    let mut decoded = Zeroizing::new([0; DECODED_BODY_LEN]);
    if STANDARD.decode_slice(body, &mut *decoded).ok() != Some(DECODED_BODY_LEN) {
        return false;
    }

    let digest = marvin32(&decoded).to_le_bytes();
    let leading_zeros = digest.iter().take_while(|&&byte| byte == 0).count().min(digest.len() - 1);
    let (padding, digits) = observed.split_at(leading_zeros);
    let base62 = encode_base62(u64::from(u32::from_be_bytes(digest)));
    if padding.iter().all(|&byte| byte == b'0') && base62.as_bytes().starts_with(digits) {
        return true;
    }

    let mut base64 = [0; ENCODED_CHECKSUM_LEN];
    STANDARD.encode_slice(&digest[..3], &mut base64).is_ok() && observed == base64
}

fn marvin32(body: &[u8; DECODED_BODY_LEN]) -> u32 {
    // Microsoft IdentifiableSecrets derives the version-two seed from `Default0`.
    let seed = u64::from_be_bytes(*b"Default0");
    let mut low = seed as u32;
    let mut high = (seed >> 32) as u32;
    let (words, _) = body.as_chunks();
    for word in words {
        (low, high) = mix(low.wrapping_add(u32::from_le_bytes(*word)), high);
    }
    // The fixed-size body ends at a word boundary. Marvin appends the 0x80 marker.
    (low, high) = mix(low.wrapping_add(0x80), high);
    (low, high) = mix(low, high);
    low ^ high
}

fn mix(low: u32, high: u32) -> (u32, u32) {
    let high = high ^ low;
    let low = low.rotate_left(20).wrapping_add(high);
    let high = high.rotate_left(9) ^ low;
    let low = low.rotate_left(27).wrapping_add(high);
    (low, high.rotate_left(19))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Checksums computed over synthetic bodies with the pinned Microsoft Rust implementation.
    const BASE62: &str =
        "VKd29fPT2Xk2PgU0vN9qYJJ7eyul1nvf22YK0rie8PBu8r2wIIzlJQQJ99CLFSgzeR8dVDNqAAABACOG3gS2";
    const BASE64: &str =
        "VKd29fPT2Xk2PgU0vN9qYJJ7eyul1nvf22YK0rie8PBu8r2wIIzlJQQJ99CLFSgzeR8dVDNqAAABACOGyTTq";
    const BASE62_LEADING_ZERO: &str =
        "gOkvqJL9Ej16VLCiGd8h1aDiwaK6icESty0ujr20a28YVbj377F6JQQJ99CFA3mF8Hn4r8QAAAABACOG0w2O";
    const BASE64_SLASH: &str =
        "jSegTEo9TY5dglYUjk6FEI6ySgwiVLXAaptahk14aIrUO9yaZMBYJQQJ99CFA3mF8Hn4r8QAAAABACOG/8en";

    #[test]
    fn verifies_both_encodings() {
        for candidate in [BASE62, BASE64, BASE62_LEADING_ZERO, BASE64_SLASH] {
            assert!(checksum_valid(candidate.as_bytes()));
        }
    }

    #[test]
    fn rejects_invalid_sizes_encoding_and_mutations() {
        let mut body_mutation = BASE62.as_bytes().to_vec();
        body_mutation[0] = b'W';
        let mut checksum_mutation = BASE62.as_bytes().to_vec();
        checksum_mutation[83] = b'3';
        let invalid_base64 = BASE62.replacen('V', "!", 1);
        let long_form = format!("{BASE62}AA==");
        for candidate in [
            &BASE62.as_bytes()[1..],
            long_form.as_bytes(),
            invalid_base64.as_bytes(),
            &body_mutation,
            &checksum_mutation,
        ] {
            assert!(!checksum_valid(candidate));
        }
    }

    #[test]
    fn renders_boolean_for_checksum_templates() {
        let parser = super::super::register_checksum_filters(liquid::ParserBuilder::with_stdlib())
            .build()
            .unwrap();
        let template = parser
            .parse(concat!(
                "{% if MATCH.size == 32 %}true{% else %}",
                "{{ MATCH | microsoft_cask_checksum_valid }}{% endif %}"
            ))
            .unwrap();
        for (candidate, expected) in [
            (BASE62, "true"),
            (BASE64, "true"),
            ("ed316b7a2e94c756a40f8d519fc80b62", "true"),
            ("bad", "false"),
        ] {
            assert_eq!(
                template.render(&liquid::object!({ "MATCH": candidate })).unwrap(),
                expected
            );
        }
    }
}

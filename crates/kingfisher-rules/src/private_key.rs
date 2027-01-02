//! Bounded, offline structure checks, not cryptographic or live key validation.
//!
//! Reject only demonstrably malformed complete containers. Unknown labels/algorithms,
//! encrypted payloads, and candidates beyond our work budget remain findings. Never
//! log parser errors: both the original text and decoded bytes can contain secrets.

use std::{borrow::Cow, net::IpAddr, sync::LazyLock};

use aws_lc_rs::{
    agreement,
    signature::{self, KeyPair},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use zeroize::Zeroizing;

/// Minimal strict ASN.1 DER reader for offline private-key structure checks.
///
/// Mirrors the DER grammar checks previously delegated to `der`/`pkcs1`/`pkcs8`
/// without pulling in the RustCrypto ASN.1 crate family.
mod asn1 {
    pub(super) const TAG_BOOLEAN: u8 = 0x01;
    pub(super) const TAG_INTEGER: u8 = 0x02;
    pub(super) const TAG_BIT_STRING: u8 = 0x03;
    pub(super) const TAG_OCTET_STRING: u8 = 0x04;
    pub(super) const TAG_NULL: u8 = 0x05;
    pub(super) const TAG_OID: u8 = 0x06;
    pub(super) const TAG_UTF8_STRING: u8 = 0x0c;
    pub(super) const TAG_PRINTABLE_STRING: u8 = 0x13;
    pub(super) const TAG_TELETEX_STRING: u8 = 0x14;
    pub(super) const TAG_IA5_STRING: u8 = 0x16;
    pub(super) const TAG_UTC_TIME: u8 = 0x17;
    pub(super) const TAG_GENERALIZED_TIME: u8 = 0x18;
    pub(super) const TAG_UNIVERSAL_STRING: u8 = 0x1c;
    pub(super) const TAG_BMP_STRING: u8 = 0x1e;
    pub(super) const TAG_SEQUENCE: u8 = 0x30;
    pub(super) const TAG_SET: u8 = 0x31;
    pub(super) const TAG_CTX_CONSTRUCTED_0: u8 = 0xa0;
    pub(super) const TAG_CTX_CONSTRUCTED_1: u8 = 0xa1;
    pub(super) const TAG_CTX_CONSTRUCTED_3: u8 = 0xa3;
    pub(super) const TAG_CTX_PRIMITIVE_1: u8 = 0x81;
    pub(super) const TAG_CTX_PRIMITIVE_2: u8 = 0x82;
    pub(super) const TAG_CTX_PRIMITIVE_6: u8 = 0x86;
    pub(super) const TAG_CTX_PRIMITIVE_7: u8 = 0x87;

    #[derive(Clone, Copy)]
    pub(super) struct AnyRef<'a> {
        pub(super) tag: u8,
        pub(super) value: &'a [u8],
    }

    #[derive(Clone, Copy)]
    pub(super) struct AlgorithmIdentifier<'a> {
        pub(super) oid: &'a [u8],
        pub(super) parameters: Option<AnyRef<'a>>,
    }

    pub(super) struct DerReader<'a>(&'a [u8]);

    impl<'a> DerReader<'a> {
        pub(super) fn new(bytes: &'a [u8]) -> Self {
            Self(bytes)
        }

        pub(super) fn is_finished(&self) -> bool {
            self.0.is_empty()
        }

        pub(super) fn peek_tag(&self) -> Result<u8, ()> {
            self.0.first().copied().ok_or(())
        }

        pub(super) fn next_any(&mut self) -> Result<AnyRef<'a>, ()> {
            let tag = *self.0.first().ok_or(())?;
            if tag == 0 || (tag & 0x1f) == 0x1f {
                return Err(());
            }
            // Enforce universal primitive/constructed rules matching `der::Tag`.
            if (tag & 0xc0) == 0 {
                let num = tag & 0x1f;
                let constructed = (tag & 0x20) != 0;
                if matches!(num, 1..=6) && constructed {
                    return Err(());
                }
                if matches!(num, 16 | 17) && !constructed {
                    return Err(());
                }
            }
            let len_byte = *self.0.get(1).ok_or(())?;
            let (offset, len) = if len_byte < 0x80 {
                (2usize, usize::from(len_byte))
            } else if len_byte == 0x80 {
                // Indefinite length is BER-only, never valid DER.
                return Err(());
            } else {
                let count = usize::from(len_byte & 0x7f);
                if count > std::mem::size_of::<usize>() {
                    return Err(());
                }
                let len_bytes = self.0.get(2..2 + count).ok_or(())?;
                if len_bytes[0] == 0 {
                    return Err(());
                }
                let mut len = 0usize;
                for &b in len_bytes {
                    len = len.checked_mul(256).ok_or(())?.checked_add(usize::from(b)).ok_or(())?;
                }
                if len < 128 {
                    return Err(());
                }
                (2 + count, len)
            };
            let end = offset.checked_add(len).ok_or(())?;
            let value = self.0.get(offset..end).ok_or(())?;
            self.0 = &self.0[end..];
            Ok(AnyRef { tag, value })
        }

        pub(super) fn read_uint(&mut self) -> Result<&'a [u8], ()> {
            let any = self.next_any()?;
            if any.tag != TAG_INTEGER || !validate_uint(any.value) {
                return Err(());
            }
            Ok(any.value)
        }

        pub(super) fn read_u8(&mut self) -> Result<u8, ()> {
            let bytes = self.read_uint()?;
            match bytes {
                [b] => Ok(*b),
                [0, b] if *b >= 0x80 => Ok(*b),
                _ => Err(()),
            }
        }

        pub(super) fn read_octet_string(&mut self) -> Result<&'a [u8], ()> {
            let any = self.next_any()?;
            if any.tag != TAG_OCTET_STRING {
                return Err(());
            }
            Ok(any.value)
        }

        pub(super) fn read_bit_string(&mut self) -> Result<&'a [u8], ()> {
            let any = self.next_any()?;
            if any.tag != TAG_BIT_STRING || !validate_bit_string(any.value) {
                return Err(());
            }
            Ok(any.value)
        }

        pub(super) fn read_oid(&mut self) -> Result<&'a [u8], ()> {
            let any = self.next_any()?;
            if any.tag != TAG_OID || !validate_oid(any.value) {
                return Err(());
            }
            Ok(any.value)
        }

        pub(super) fn read_algorithm_identifier(&mut self) -> Result<AlgorithmIdentifier<'a>, ()> {
            self.next_any()?.sequence(|r| {
                let oid = r.read_oid()?;
                let parameters = if r.is_finished() { None } else { Some(r.next_any()?) };
                Ok(AlgorithmIdentifier { oid, parameters })
            })
        }
    }

    impl<'a> AnyRef<'a> {
        pub(super) fn from_der(bytes: &'a [u8]) -> Result<Self, ()> {
            let mut reader = DerReader::new(bytes);
            let any = reader.next_any()?;
            if !reader.is_finished() {
                return Err(());
            }
            Ok(any)
        }

        pub(super) fn is_constructed(self) -> bool {
            (self.tag & 0x20) != 0
        }

        pub(super) fn value(self) -> &'a [u8] {
            self.value
        }

        pub(super) fn sequence<T>(
            self,
            f: impl FnOnce(&mut DerReader<'a>) -> Result<T, ()>,
        ) -> Result<T, ()> {
            if self.tag != TAG_SEQUENCE {
                return Err(());
            }
            let mut reader = DerReader::new(self.value);
            let out = f(&mut reader)?;
            if !reader.is_finished() {
                return Err(());
            }
            Ok(out)
        }
    }

    pub(super) fn validate_boolean(bytes: &[u8]) -> bool {
        matches!(bytes, [0x00] | [0xff])
    }

    pub(super) fn validate_int(bytes: &[u8]) -> bool {
        match bytes {
            [] => false,
            [_] => true,
            [0x00, next, ..] => (next & 0x80) != 0,
            [0xff, next, ..] => (next & 0x80) == 0,
            _ => true,
        }
    }

    pub(super) fn validate_uint(bytes: &[u8]) -> bool {
        validate_int(bytes) && (bytes[0] & 0x80) == 0
    }

    pub(super) fn validate_bit_string(bytes: &[u8]) -> bool {
        let Some((&unused, rest)) = bytes.split_first() else {
            return false;
        };
        if unused > 7 {
            return false;
        }
        match rest.last() {
            None => unused == 0,
            Some(&last) => unused == 0 || (last & ((1u8 << unused) - 1)) == 0,
        }
    }

    fn next_base128(bytes: &mut &[u8]) -> Option<u64> {
        let first = *bytes.first()?;
        // Minimal DER base-128 encoding forbids a leading 0x80 byte.
        if first == 0x80 {
            return None;
        }
        let mut acc = 0u64;
        for (idx, &b) in bytes.iter().enumerate() {
            if acc > (u64::MAX >> 7) {
                return None;
            }
            acc = (acc << 7) | u64::from(b & 0x7f);
            if (b & 0x80) == 0 {
                *bytes = &bytes[idx + 1..];
                return Some(acc);
            }
        }
        None
    }

    pub(super) fn validate_oid(mut bytes: &[u8]) -> bool {
        if next_base128(&mut bytes).is_none() {
            return false;
        }
        while !bytes.is_empty() {
            if next_base128(&mut bytes).is_none() {
                return false;
            }
        }
        true
    }

    pub(super) fn oid_eq(mut bytes: &[u8], dotted: &str) -> bool {
        let Some(first) = next_base128(&mut bytes) else {
            return false;
        };
        let (a0, a1) = if first < 40 {
            (0, first)
        } else if first < 80 {
            (1, first - 40)
        } else {
            (2, first - 80)
        };
        let mut parts = dotted.split('.');
        if parts.next().and_then(|s| s.parse::<u64>().ok()) != Some(a0) {
            return false;
        }
        if parts.next().and_then(|s| s.parse::<u64>().ok()) != Some(a1) {
            return false;
        }
        while !bytes.is_empty() {
            let Some(arc) = next_base128(&mut bytes) else {
                return false;
            };
            if parts.next().and_then(|s| s.parse::<u64>().ok()) != Some(arc) {
                return false;
            }
        }
        parts.next().is_none()
    }
}

use asn1::{
    AlgorithmIdentifier, AnyRef, DerReader, TAG_BIT_STRING, TAG_BMP_STRING, TAG_BOOLEAN,
    TAG_CTX_CONSTRUCTED_0, TAG_CTX_CONSTRUCTED_1, TAG_CTX_CONSTRUCTED_3, TAG_CTX_PRIMITIVE_1,
    TAG_CTX_PRIMITIVE_2, TAG_CTX_PRIMITIVE_6, TAG_CTX_PRIMITIVE_7, TAG_GENERALIZED_TIME,
    TAG_IA5_STRING, TAG_INTEGER, TAG_NULL, TAG_OCTET_STRING, TAG_OID, TAG_PRINTABLE_STRING,
    TAG_SEQUENCE, TAG_SET, TAG_TELETEX_STRING, TAG_UNIVERSAL_STRING, TAG_UTC_TIME, TAG_UTF8_STRING,
    oid_eq, validate_bit_string, validate_boolean, validate_int, validate_oid, validate_uint,
};

const MAX_CANDIDATE_BYTES: usize = 1024 * 1024;
const MAX_CERT_BYTES: usize = 64 * 1024;
const MAX_CERTS_PER_BLOB: usize = 32;
const MAX_CERT_SCAN_HALF_WINDOW: usize = 128 * 1024;

static DASHES: LazyLock<memchr::memmem::Finder<'static>> =
    LazyLock::new(|| memchr::memmem::Finder::new(b"-----"));

// Remove adjacent, concatenated or array string-literal boundaries, never
// arbitrary punctuation. No source code is evaluated.
static STRING_JOIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""\s*(?:[+,]\s*)?"|'\s*(?:[+,]\s*)?'"#).unwrap());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyLabel {
    PrivateKey,
    EncryptedPrivateKey,
    Rsa,
    Ec,
    Dsa,
    OpenSsh,
    Pgp,
    Other,
}

impl KeyLabel {
    #[inline]
    fn from_str(label: &str) -> Self {
        if label.eq_ignore_ascii_case("PRIVATE KEY") {
            Self::PrivateKey
        } else if label.eq_ignore_ascii_case("RSA PRIVATE KEY") {
            Self::Rsa
        } else if label.eq_ignore_ascii_case("EC PRIVATE KEY") {
            Self::Ec
        } else if label.eq_ignore_ascii_case("ENCRYPTED PRIVATE KEY") {
            Self::EncryptedPrivateKey
        } else if label.eq_ignore_ascii_case("OPENSSH PRIVATE KEY") {
            Self::OpenSsh
        } else if label.eq_ignore_ascii_case("PGP PRIVATE KEY BLOCK") {
            Self::Pgp
        } else if label.eq_ignore_ascii_case("DSA PRIVATE KEY") {
            Self::Dsa
        } else {
            Self::Other
        }
    }

    #[inline]
    fn is_asn1(self) -> bool {
        matches!(
            self,
            Self::PrivateKey | Self::EncryptedPrivateKey | Self::Rsa | Self::Ec | Self::Dsa
        )
    }

    #[inline]
    fn is_traditional(self) -> bool {
        matches!(self, Self::Rsa | Self::Ec | Self::Dsa)
    }
}

#[derive(Debug, Clone, Copy)]
struct PemEnvelope<'a> {
    full: &'a str,
    start: usize,
    end: usize,
    label: &'a str,
    body: &'a str,
    body_offset: usize,
    end_label: &'a str,
}

#[inline]
fn is_pem_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-')
}

#[inline]
fn ends_with_private_key_label(label: &[u8]) -> bool {
    (label.len() >= 11 && label[label.len() - 11..].eq_ignore_ascii_case(b"private key"))
        || (label.len() >= 17
            && label[label.len() - 17..].eq_ignore_ascii_case(b"private key block"))
}

/// Zero-allocation SIMD scanner matching `(?i-u)-----BEGIN [A-Z0-9 _-]*PRIVATE KEY(?: BLOCK)?-----`
/// (when `is_begin == true`) or the corresponding `END` marker (when `is_begin == false`).
/// Returns `(marker_start, label_start, label_end, marker_end)`.
fn find_private_key_marker(
    bytes: &[u8],
    from: usize,
    is_begin: bool,
) -> Option<(usize, usize, usize, usize)> {
    let prefix: &[u8] = if is_begin { b"BEGIN " } else { b"END " };
    let mut cursor = from;
    while let Some(rel) = DASHES.find(&bytes[cursor..]) {
        let mut end_dashes = cursor + rel + 5;
        while bytes.get(end_dashes) == Some(&b'-') {
            end_dashes += 1;
        }
        let marker_start = end_dashes - 5;
        let label_start = end_dashes + prefix.len();
        if !bytes
            .get(end_dashes..label_start)
            .is_some_and(|slice| slice.eq_ignore_ascii_case(prefix))
        {
            cursor = end_dashes;
            continue;
        }
        let mut scan_end = label_start;
        while scan_end < bytes.len() && is_pem_label_byte(bytes[scan_end]) {
            scan_end += 1;
        }
        let mut search = label_start;
        while let Some(d_rel) = DASHES.find(&bytes[search..scan_end]) {
            let d = search + d_rel;
            if ends_with_private_key_label(&bytes[label_start..d]) {
                return Some((marker_start, label_start, d, d + 5));
            }
            search = d + 5;
        }
        cursor = scan_end;
    }
    None
}

struct KeyEnvelopeIter<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> KeyEnvelopeIter<'a> {
    #[inline]
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }
}

impl<'a> Iterator for KeyEnvelopeIter<'a> {
    type Item = PemEnvelope<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.input.as_bytes();
        let (begin_start, label_start, label_end, body_start) =
            find_private_key_marker(bytes, self.pos, true)?;
        let (body_end, end_label_start, end_label_end, full_end) =
            find_private_key_marker(bytes, body_start, false)?;
        self.pos = full_end;
        Some(PemEnvelope {
            full: &self.input[begin_start..full_end],
            start: begin_start,
            end: full_end,
            label: &self.input[label_start..label_end],
            body: &self.input[body_start..body_end],
            body_offset: body_start - begin_start,
            end_label: &self.input[end_label_start..end_label_end],
        })
    }
}

/// Zero-allocation SIMD scanner matching `(?i-u)-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----`
/// (or the corresponding `END` marker). Returns `(marker_start, label_start, label_end, marker_end)`.
fn find_cert_marker(
    bytes: &[u8],
    from: usize,
    is_begin: bool,
) -> Option<(usize, usize, usize, usize)> {
    let prefix: &[u8] = if is_begin { b"BEGIN " } else { b"END " };
    let mut cursor = from;
    while let Some(rel) = DASHES.find(&bytes[cursor..]) {
        let mut end_dashes = cursor + rel + 5;
        while bytes.get(end_dashes) == Some(&b'-') {
            end_dashes += 1;
        }
        let marker_start = end_dashes - 5;
        let label_start = end_dashes + prefix.len();
        if !bytes
            .get(end_dashes..label_start)
            .is_some_and(|slice| slice.eq_ignore_ascii_case(prefix))
        {
            cursor = end_dashes;
            continue;
        }
        let rest = &bytes[label_start..];
        let label_len = if rest.len() >= 16 && rest[..16].eq_ignore_ascii_case(b"CERTIFICATE-----")
        {
            Some(11)
        } else if rest.len() >= 21 && rest[..21].eq_ignore_ascii_case(b"X509 CERTIFICATE-----") {
            Some(16)
        } else if rest.len() >= 24 && rest[..24].eq_ignore_ascii_case(b"TRUSTED CERTIFICATE-----") {
            Some(19)
        } else {
            None
        };
        if let Some(len) = label_len {
            let label_end = label_start + len;
            return Some((marker_start, label_start, label_end, label_end + 5));
        }
        cursor = label_start;
    }
    None
}

struct CertEnvelopeIter<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> CertEnvelopeIter<'a> {
    #[inline]
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }
}

impl<'a> Iterator for CertEnvelopeIter<'a> {
    type Item = PemEnvelope<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.input.as_bytes();
        let (mut begin_start, mut label_start, mut label_end, mut body_start) =
            find_cert_marker(bytes, self.pos, true)?;
        let (body_end, end_label_start, end_label_end, full_end) =
            find_cert_marker(bytes, body_start, false)?;
        // Advance past any stray `BEGIN ... CERTIFICATE` markers inside the body so a
        // comment or truncated header cannot swallow a valid certificate that follows.
        let mut inner_pos = body_start;
        while let Some((b_start, l_start, l_end, b_body)) =
            find_cert_marker(&bytes[..body_end], inner_pos, true)
        {
            begin_start = b_start;
            label_start = l_start;
            label_end = l_end;
            body_start = b_body;
            inner_pos = b_body;
        }
        self.pos = full_end;
        Some(PemEnvelope {
            full: &self.input[begin_start..full_end],
            start: begin_start,
            end: full_end,
            label: &self.input[label_start..label_end],
            body: &self.input[body_start..body_end],
            body_offset: body_start - begin_start,
            end_label: &self.input[end_label_start..end_label_end],
        })
    }
}

pub(crate) fn is_malformed(candidate: &str) -> bool {
    is_malformed_inner(candidate, true)
}

fn is_malformed_inner(candidate: &str, repair_line_prefixes: bool) -> bool {
    if candidate.len() > MAX_CANDIDATE_BYTES {
        return false;
    }
    // The detector can span adjacent envelopes. Reject only when every complete
    // container is malformed and nothing but whitespace separates them. A real
    // key, partial leak, or unknown source representation keeps the candidate.
    let mut end = 0;
    let mut found = false;
    for env in KeyEnvelopeIter::new(candidate) {
        if !candidate[end..env.start].trim().is_empty() || !malformed_container(&env) {
            return false;
        }
        if repair_line_prefixes && prefixed_lines_keep_material(&env) {
            return false;
        }
        end = env.end;
        found = true;
    }
    found && candidate[end..].trim().is_empty()
}

fn prefixed_lines_keep_material(env: &PemEnvelope<'_>) -> bool {
    let body = normalize(env.body);
    let lines: Vec<_> = body.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    let numbered = !lines.is_empty() && lines.iter().all(|line| strip_line_number(line).is_some());
    if !numbered {
        // '+' is also a source-code concatenation operator. Only repair an armor
        // payload; never reinterpret an already-recognized runtime-reference stub.
        if armor_body(&body, KeyLabel::from_str(env.label)).is_none()
            || !lines.iter().any(|line| line.starts_with('+'))
            || !lines.iter().any(|line| !line.starts_with('+'))
        {
            return false;
        }
    }
    let mut repaired = Zeroizing::new(format!("-----BEGIN {}-----\n", env.label));
    for line in lines {
        let line = if numbered {
            strip_line_number(line).expect("checked numbered line")
        } else {
            line.strip_prefix('+').unwrap_or(line)
        };
        repaired.push_str(line);
        repaired.push('\n');
    }
    repaired.push_str(&format!("-----END {}-----", env.end_label));
    // At most one repair attempt: a literal '+' can itself be Base64 material.
    // Never strip repeatedly or turn this source repair into unbounded recursion.
    !is_malformed_inner(&repaired, false)
}

fn strip_line_number(line: &str) -> Option<&str> {
    // cat -n/editor gutters separate the number from the payload with whitespace.
    // The final body line may contain only the number immediately before END.
    let rest = line.trim_start_matches(|c: char| c.is_ascii_digit());
    (rest.len() < line.len() && (rest.is_empty() || rest.starts_with(char::is_whitespace)))
        .then(|| rest.trim_start())
}

fn malformed_container(env: &PemEnvelope<'_>) -> bool {
    if find_private_key_marker(env.body.as_bytes(), 0, true).is_some() {
        // A stub or outer source wrapper must not consume a later real key's
        // END marker and make its different label look like malformed material.
        // Non-key PEM markers such as CERTIFICATE do not exempt a bogus body.
        return malformed_nested_container(env);
    }
    if !env.label.eq_ignore_ascii_case(env.end_label) {
        return true;
    }
    let label = KeyLabel::from_str(env.label);
    let body = normalize(env.body);
    let Some((encoded, encrypted, checksum)) = armor_body(&body, label) else {
        // Known ASN.1 wrappers need not be clean armor, but must contain a
        // plausible encoded header. Do not identify placeholders or identifiers.
        return !has_plausible_payload(&body, label);
    };
    let Ok(decoded) = STANDARD.decode(encoded.as_bytes()).map(Zeroizing::new) else {
        // Invalid padding alone can occur in a damaged real key. For known
        // unencrypted ASN.1 containers, however, fewer than four Base64 bytes
        // cannot encode even a minimal DER SEQUENCE, an intact first quartet
        // that does not begin a SEQUENCE proves that this armor is not a key,
        // and a long repeating filler motif in undecodable Base64 marks a
        // synthetic fixture stub.
        // Supported source-line prefixes are rechecked before discarding it.
        return !encrypted
            && label.is_asn1()
            && (encoded.as_bytes().get(..4).is_none_or(|prefix| {
                STANDARD
                    .decode(prefix)
                    .map(Zeroizing::new)
                    .is_ok_and(|prefix| prefix.first().is_some_and(|byte| *byte != 0x30))
            }) || has_repeated_filler_run(encoded.as_bytes()));
    };
    if decoded.is_empty() || checksum.is_some_and(|checksum| crc24(&decoded) != checksum) {
        return true;
    }
    if encrypted {
        // Traditional PEM encryption has no inspectable DER until decrypted.
        return false;
    }
    if label.is_asn1() {
        match der_structure(&decoded, 0) {
            // Excessive nesting is a work-limit outcome, not proof of invalidity.
            None => return false,
            Some(false) => {
                // PKCS#8 permits BER, and common key consumers accept its indefinite
                // and non-minimal definite lengths. DER-only decoders cannot establish
                // that those keys are malformed. Retain bounded, complete BER framing
                // rather than attempting to normalize or cryptographically validate it.
                return !(decoded.first() == Some(&0x30) && non_der_ber(&decoded));
            }
            Some(true) => {}
        }
    }
    // A misleading PEM label does not make otherwise valid key material
    // harmless. Some tools label PKCS#8 keys as RSA/EC/DSA private keys.
    // Try the label's expected container first to avoid wasted DER passes.
    let valid = match label {
        KeyLabel::PrivateKey => {
            pkcs8_key(&decoded)
                || rsa_key(&decoded)
                || ec_key(&decoded)
                || encrypted_pkcs8(&decoded)
                || dsa_key(&decoded)
        }
        KeyLabel::EncryptedPrivateKey => {
            encrypted_pkcs8(&decoded)
                || pkcs8_key(&decoded)
                || rsa_key(&decoded)
                || ec_key(&decoded)
                || dsa_key(&decoded)
        }
        KeyLabel::Rsa => {
            rsa_key(&decoded)
                || pkcs8_key(&decoded)
                || encrypted_pkcs8(&decoded)
                || ec_key(&decoded)
                || dsa_key(&decoded)
        }
        KeyLabel::Ec => {
            ec_key(&decoded)
                || pkcs8_key(&decoded)
                || encrypted_pkcs8(&decoded)
                || rsa_key(&decoded)
                || dsa_key(&decoded)
        }
        KeyLabel::Dsa => {
            dsa_key(&decoded)
                || pkcs8_key(&decoded)
                || encrypted_pkcs8(&decoded)
                || rsa_key(&decoded)
                || ec_key(&decoded)
        }
        KeyLabel::OpenSsh => openssh_key(&decoded),
        KeyLabel::Pgp => pgp_key(&decoded),
        KeyLabel::Other => true,
    };
    !valid
}

fn has_plausible_payload(body: &str, label: KeyLabel) -> bool {
    if matches!(label, KeyLabel::OpenSsh | KeyLabel::Pgp) {
        // Non-armor OpenSSH/OpenPGP wrappers still need at least one Base64
        // quartet to distinguish wrapped key material from punctuation or regex
        // stubs such as `....` or `.*' \ r'`.
        return has_base64_quartet(body);
    }
    if !label.is_asn1() {
        // Unknown encodings are not required to be ASN.1 SEQUENCEs.
        return true;
    }
    if label.is_traditional() {
        let is_encryption_header =
            |line: &str| line.starts_with("Proc-Type:") || line.starts_with("DEK-Info:");
        let lines = body.lines().map(str::trim).filter(|line| !line.is_empty());
        if lines.clone().any(is_encryption_header) {
            // Encryption metadata makes malformed ciphertext ambiguous. An explicit
            // omission in place of the entire payload has no ciphertext to check.
            let mut payload = lines.skip_while(|line| is_encryption_header(line));
            return !matches!(payload.next(), Some("..." | "[...]" | "…" | "[…]"))
                || payload.next().is_some();
        }
    }
    // All supported ASN.1 private-key containers start with SEQUENCE (0x30),
    // encoded as M[A-P] followed by two Base64 characters. Look for that header
    // inside source wrappers, including whitespace-wrapped/chunked material.
    // This single byte pass allocates nothing and never parses source code.
    // A plausible partial payload stays a finding; clean armor is fully parsed
    // by the existing bounded container checks instead of a key-size heuristic.
    let mut checked_until = 0;
    body.match_indices('M').any(|(start, _)| {
        // Any later header inside a rejected run has the same terminating
        // delimiter and a shorter payload. Do not rescan long wrapped runs.
        if start < checked_until {
            return false;
        }
        // An ASN.1 Base64 token cannot start mid-identifier (e.g. EXAMPLE_PRIVATE_KEY).
        if start > 0 {
            let prev = body.as_bytes()[start - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                return false;
            }
        }
        let rest = &body.as_bytes()[start + 1..];
        let mut iter = rest.iter().enumerate().filter(|(_, byte)| !byte.is_ascii_whitespace());
        if !matches!(iter.next(), Some((_, b'A'..=b'P'))) {
            return false;
        }
        let mut run_len = 2usize;
        let mut next_non_b64 = None;
        for (idx, &byte) in iter {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/') {
                run_len += 1;
            } else {
                next_non_b64 = Some((idx, byte));
                break;
            }
        }
        checked_until = next_non_b64.map_or(body.len(), |(idx, _)| start + 1 + idx);
        if run_len < 4 {
            return false;
        }
        if let Some((idx, byte)) = next_non_b64 {
            // Standard PEM Base64 never contains '_'; a trailing underscore marks
            // an identifier such as MOCK_PRIVATE_KEY rather than encoded bytes.
            if byte == b'_' {
                return false;
            }
            // Reject short ASN.1 header stubs followed immediately by an ellipsis
            // (e.g. `MIIE...`, `MIIE...EXAMPLE...KEY`), while retaining longer
            // truncated real keys.
            if run_len <= 8 {
                let tail = &rest[idx..];
                if tail.starts_with(b"...") || tail.starts_with("…".as_bytes()) {
                    return false;
                }
            }
        }
        true
    })
}

fn has_base64_quartet(body: &str) -> bool {
    let mut run = 0usize;
    for byte in body.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/') {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else if !byte.is_ascii_whitespace() {
            run = 0;
        }
    }
    false
}

enum NormalizedBody<'a> {
    Borrowed(&'a str),
    Owned(Zeroizing<String>),
}

impl std::ops::Deref for NormalizedBody<'_> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }
}

fn normalize(body: &str) -> NormalizedBody<'_> {
    let has_escape_or_quote = memchr::memchr3(b'\\', b'"', b'\'', body.as_bytes()).is_some();
    let first_non_ws = body.trim_start().as_bytes().first().copied();
    let may_have_line_prefix =
        matches!(first_non_ws, Some(b'/' | b'#' | b'*' | b'>' | b'+' | b';'));
    if !has_escape_or_quote && !may_have_line_prefix {
        return NormalizedBody::Borrowed(body);
    }
    // Handle JSON/source escaped newlines (including an extra serialization layer)
    // without evaluating source or indiscriminately removing backslashes.
    let mut body = Zeroizing::new(body.to_string());
    for _ in 0..2 {
        if !body.contains('\\') {
            break;
        }
        for (escaped, literal) in
            [("\\\\", "\\"), ("\\r", "\r"), ("\\n", "\n"), ("\\t", "\t"), ("\\/", "/")]
        {
            if body.contains(escaped) {
                body = Zeroizing::new(body.replace(escaped, literal));
            }
        }
    }
    if (body.contains('"') || body.contains('\''))
        && let Cow::Owned(joined) = STRING_JOIN.replace_all(&body, "")
    {
        body = Zeroizing::new(joined);
    }
    // The match begins at BEGIN, after any line prefix, and ends before the
    // END line's suffix. Strip only a prefix shared by every nonempty body
    // line, including the prefix left immediately before END.
    if matches!(body.trim_start().as_bytes().first(), Some(b'/' | b'#' | b'*' | b'>' | b'+' | b';'))
    {
        for prefix in ["//", "#", "*", ">", "+", ";"] {
            let mut lines = body.lines().map(str::trim).filter(|line| !line.is_empty()).peekable();
            if lines.peek().is_some() && lines.clone().all(|line| line.starts_with(prefix)) {
                body = Zeroizing::new(
                    lines.map(|line| &line[prefix.len()..]).collect::<Vec<_>>().join("\n"),
                );
                break;
            }
        }
    }
    NormalizedBody::Owned(body)
}

type ArmorBody = (Zeroizing<String>, bool, Option<u32>);

fn armor_body(body: &str, label: KeyLabel) -> Option<ArmorBody> {
    let pgp = label == KeyLabel::Pgp;
    let traditional = label.is_traditional();
    let opaque = label == KeyLabel::Other;
    let mut encoded = Zeroizing::new(String::with_capacity(body.len()));
    let mut proc_type = false;
    let mut dek_info = false;
    let mut checksum = None;
    for line in body.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if encoded.is_empty() && line.contains(':') {
            let (name, value) = line.split_once(':')?;
            if pgp || opaque {
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
                    return None;
                }
            } else if traditional && name == "Proc-Type" && !proc_type {
                if value.trim() != "4,ENCRYPTED" {
                    return None;
                }
                proc_type = true;
            } else if traditional && name == "DEK-Info" && !dek_info {
                let (cipher, iv) = value.trim().split_once(',')?;
                if cipher.is_empty()
                    || iv.is_empty()
                    || iv.len() % 2 != 0
                    || !iv.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return None;
                }
                dek_info = true;
            } else {
                // Unknown armor metadata does not change the decoded key. Keep
                // accepting well-formed headers from non-OpenSSL tooling, but
                // do not let duplicate encryption headers bypass their checks.
                if matches!(name, "Proc-Type" | "DEK-Info")
                    || name.is_empty()
                    || !name.bytes().all(|b| b.is_ascii_graphic())
                {
                    return None;
                }
            }
        } else if pgp && line.starts_with('=') {
            if checksum.is_some() || encoded.is_empty() {
                return None;
            }
            let bytes = STANDARD.decode(&line[1..]).ok()?;
            let [a, b, c] = bytes.as_slice() else { return None };
            checksum = Some(u32::from_be_bytes([0, *a, *b, *c]));
        } else {
            if checksum.is_some() {
                return None;
            }
            let line_bytes = line.as_bytes();
            if line_bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                encoded.push_str(line);
            } else {
                for &byte in line_bytes {
                    if byte.is_ascii_whitespace() {
                        continue;
                    }
                    if !byte.is_ascii_alphanumeric() && !matches!(byte, b'+' | b'/' | b'=') {
                        return None;
                    }
                    encoded.push(char::from(byte));
                }
            }
        }
    }
    if proc_type != dek_info {
        return None;
    }
    Some((encoded, proc_type, checksum))
}

fn rsa_key(bytes: &[u8]) -> bool {
    // Syntax only: no primality tests, big-integer arithmetic, or minimum key size.
    // RFC 8017 Appendix A.1.2 RSAPrivateKey.
    AnyRef::from_der(bytes)
        .and_then(|value| {
            value.sequence(|reader| {
                let version = reader.read_u8()?;
                if version > 1 {
                    return Err(());
                }
                for _ in 0..8 {
                    reader.read_uint()?;
                }
                if version == 1 {
                    reader.next_any()?.sequence(|infos| {
                        if infos.is_finished() {
                            return Err(());
                        }
                        while !infos.is_finished() {
                            infos.next_any()?.sequence(|info| {
                                for _ in 0..3 {
                                    info.read_uint()?;
                                }
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })
        })
        .is_ok()
}

fn non_der_ber(bytes: &[u8]) -> bool {
    // Algorithm-specific PKCS#8 material can be an INTEGER (DSA) or OCTET
    // STRING (RFC 8410), not just an RSA/EC SEQUENCE. Constructed OCTET STRINGs
    // are BER-only even when their lengths use the shortest definite form.
    if !matches!(bytes.first(), Some(0x02 | 0x04 | 0x24 | 0x30)) {
        return false;
    }
    let mut non_der = false;
    let mut work_limit = false;
    let length = ber_value_length(bytes, 0, &mut non_der, &mut work_limit);
    work_limit || non_der && length == Some(bytes.len())
}

// Framing only, linear in the bounded candidate size, with the same depth cap
// as the DER walk. Primitive indefinite lengths and misplaced EOC markers are
// invalid; a depth-limit outcome is unknown, never grounds for suppression.
fn ber_value_length(
    bytes: &[u8],
    depth: usize,
    non_der: &mut bool,
    work_limit: &mut bool,
) -> Option<usize> {
    if depth > 24 {
        *work_limit = true;
        return None;
    }
    let tag = *bytes.first()?;
    if tag == 0 {
        return None;
    }
    if tag == 0x24 {
        *non_der = true;
    }
    let mut offset = 1usize;
    if tag & 0x1f == 0x1f {
        loop {
            let byte = *bytes.get(offset)?;
            offset += 1;
            if byte & 0x80 == 0 {
                break;
            }
        }
    }
    let length = *bytes.get(offset)?;
    offset += 1;
    if length == 0x80 {
        if tag & 0x20 == 0 {
            return None;
        }
        *non_der = true;
        loop {
            if bytes.get(offset..offset.checked_add(2)?) == Some(&[0, 0]) {
                return offset.checked_add(2);
            }
            offset = offset.checked_add(ber_value_length(
                bytes.get(offset..)?,
                depth + 1,
                non_der,
                work_limit,
            )?)?;
        }
    }
    let length = if length & 0x80 == 0 {
        usize::from(length)
    } else {
        let count = usize::from(length & 0x7f);
        if count > std::mem::size_of::<usize>() {
            return None;
        }
        let length_bytes = bytes.get(offset..offset.checked_add(count)?)?;
        let length = length_bytes.iter().try_fold(0usize, |length, byte| {
            length.checked_mul(256)?.checked_add(usize::from(*byte))
        })?;
        if length < 128 || length_bytes.first() == Some(&0) {
            *non_der = true;
        }
        offset += count;
        length
    };
    let end = offset.checked_add(length)?;
    bytes.get(..end)?;
    if tag & 0x20 != 0 {
        while offset < end {
            offset = offset.checked_add(ber_value_length(
                &bytes[offset..end],
                depth + 1,
                non_der,
                work_limit,
            )?)?;
        }
    }
    Some(end)
}

fn der_structure(bytes: &[u8], depth: usize) -> Option<bool> {
    let Ok(value) = AnyRef::from_der(bytes) else { return Some(false) };
    der_value(value, depth)
}

fn der_value(value: AnyRef<'_>, depth: usize) -> Option<bool> {
    if depth > 24 {
        return None;
    }
    if value.is_constructed() {
        let mut reader = DerReader::new(value.value());
        while !reader.is_finished() {
            let Ok(child) = reader.next_any() else { return Some(false) };
            if !der_value(child, depth + 1)? {
                return Some(false);
            }
        }
        return Some(true);
    }
    Some(match value.tag {
        TAG_INTEGER => validate_int(value.value()),
        TAG_BIT_STRING => validate_bit_string(value.value()),
        TAG_OID => validate_oid(value.value()),
        TAG_BOOLEAN => validate_boolean(value.value()),
        TAG_NULL => value.value().is_empty(),
        _ => true,
    })
}

fn pkcs8_key(bytes: &[u8]) -> bool {
    let Ok((algorithm, private_key)) = AnyRef::from_der(bytes).and_then(|value| {
        value.sequence(|reader| {
            let version = reader.read_u8()?;
            if version > 1 {
                return Err(());
            }
            let algorithm = reader.read_algorithm_identifier()?;
            let private_key = reader.read_octet_string()?;
            if !reader.is_finished() && reader.peek_tag()? == TAG_CTX_CONSTRUCTED_0 {
                reader.next_any()?;
            }
            let has_public_key =
                if !reader.is_finished() && reader.peek_tag()? == TAG_CTX_PRIMITIVE_1 {
                    let public = reader.next_any()?;
                    if !validate_bit_string(public.value()) {
                        return Err(());
                    }
                    true
                } else {
                    false
                };
            if version != u8::from(has_public_key) {
                return Err(());
            }
            Ok((algorithm, private_key))
        })
    }) else {
        return false;
    };
    if private_key.is_empty() {
        return false;
    }
    // Parsing the outer OCTET STRING alone would accept arbitrary text as a key.
    // Inspect known algorithms' inner encodings, but preserve future algorithms.
    let oid = algorithm.oid;
    let valid_der = if oid_eq(oid, "1.2.840.113549.1.1.1")
        || oid_eq(oid, "1.2.840.113549.1.1.7")
        || oid_eq(oid, "1.2.840.113549.1.1.10")
    {
        rsa_key(private_key)
    } else if oid_eq(oid, "1.2.840.10045.2.1") {
        algorithm.parameters.is_none_or(|value| ec_parameters(value).is_ok()) && ec_key(private_key)
    } else if oid_eq(oid, "1.2.840.10040.4.1") {
        algorithm.parameters.is_none_or(|value| {
            value
                .sequence(|reader| {
                    for _ in 0..3 {
                        reader.read_uint()?;
                    }
                    Ok(())
                })
                .is_ok()
        }) && AnyRef::from_der(private_key)
            .is_ok_and(|v| v.tag == TAG_INTEGER && validate_uint(v.value()))
    } else if oid_eq(oid, "1.3.101.110")
        || oid_eq(oid, "1.3.101.111")
        || oid_eq(oid, "1.3.101.112")
        || oid_eq(oid, "1.3.101.113")
    {
        let size = if oid_eq(oid, "1.3.101.111") {
            56 // X448
        } else if oid_eq(oid, "1.3.101.113") {
            57 // Ed448
        } else {
            32 // X25519 / Ed25519
        };
        AnyRef::from_der(private_key)
            .is_ok_and(|v| v.tag == TAG_OCTET_STRING && v.value().len() == size)
    } else {
        true
    };
    valid_der || non_der_ber(private_key)
}

fn encrypted_pkcs8(bytes: &[u8]) -> bool {
    // Generic AlgorithmIdentifier rather than a cipher allowlist: unsupported
    // PBES/KDF schemes are still secrets. Never decrypt or run a password KDF.
    AnyRef::from_der(bytes)
        .and_then(|value| {
            value.sequence(|reader| {
                let algorithm = reader.read_algorithm_identifier()?;
                if oid_eq(algorithm.oid, "1.2.840.113549.1.5.13") {
                    // PBES2 contains two AlgorithmIdentifiers, not arbitrary DER.
                    algorithm.parameters.ok_or(())?.sequence(|reader| {
                        let kdf = reader.read_algorithm_identifier()?;
                        kdf_parameters(kdf)?;
                        reader.read_algorithm_identifier()?;
                        Ok(())
                    })?;
                }
                let ciphertext = reader.read_octet_string()?;
                if ciphertext.is_empty() {
                    return Err(());
                }
                Ok(())
            })
        })
        .is_ok()
}

fn kdf_parameters(algorithm: AlgorithmIdentifier<'_>) -> Result<(), ()> {
    let pbkdf2 = oid_eq(algorithm.oid, "1.2.840.113549.1.5.12");
    let scrypt = oid_eq(algorithm.oid, "1.3.6.1.4.1.11591.4.11");
    if !pbkdf2 && !scrypt {
        return Ok(());
    }
    algorithm.parameters.ok_or(())?.sequence(|reader| {
        if pbkdf2 && reader.peek_tag()? == TAG_SEQUENCE {
            reader.read_algorithm_identifier()?; // otherSource salt
        } else {
            reader.read_octet_string()?; // specified salt
        }
        // Decode counts only: no work is proportional to attacker-supplied values.
        for _ in 0..if scrypt { 3 } else { 1 } {
            reader.read_uint()?;
        }
        if !reader.is_finished() && reader.peek_tag()? == TAG_INTEGER {
            reader.read_uint()?; // optional key length
        }
        if pbkdf2 && !reader.is_finished() {
            reader.read_algorithm_identifier()?; // optional PRF
        }
        Ok(())
    })
}

fn ec_key(bytes: &[u8]) -> bool {
    // Read SEC1 without a curve allowlist, including explicit EC parameters.
    match der_structure(bytes, 0) {
        None => return true,
        Some(false) => return false,
        Some(true) => {}
    }
    AnyRef::from_der(bytes)
        .and_then(|value| {
            value.sequence(|reader| {
                if reader.read_u8()? != 1 || reader.read_octet_string()?.is_empty() {
                    return Err(());
                }
                if !reader.is_finished() && reader.peek_tag()? == TAG_CTX_CONSTRUCTED_0 {
                    let parameters = reader.next_any()?;
                    let value = AnyRef::from_der(parameters.value())?;
                    ec_parameters(value)?;
                }
                if !reader.is_finished() {
                    let public = reader.next_any()?;
                    if public.tag != TAG_CTX_CONSTRUCTED_1 {
                        return Err(());
                    }
                    let bits = AnyRef::from_der(public.value())?;
                    if bits.tag != TAG_BIT_STRING || !validate_bit_string(bits.value()) {
                        return Err(());
                    }
                }
                Ok(())
            })
        })
        .is_ok()
}

fn ec_parameters(value: AnyRef<'_>) -> Result<(), ()> {
    match value.tag {
        TAG_OID if validate_oid(value.value()) => Ok(()),
        TAG_NULL if value.value().is_empty() => Ok(()),
        TAG_SEQUENCE => explicit_ec_parameters(value),
        _ => Err(()),
    }
}

fn explicit_ec_parameters(value: AnyRef<'_>) -> Result<(), ()> {
    value.sequence(|reader| {
        if !matches!(reader.read_u8()?, 1..=3) {
            return Err(());
        }
        // FieldID: an OID plus its parameters. Unknown finite-field types remain
        // opaque; prime fields must at least contain a DER unsigned integer.
        let field = reader.read_algorithm_identifier()?;
        let parameters = field.parameters.ok_or(())?;
        if oid_eq(field.oid, "1.2.840.10045.1.1")
            && (parameters.tag != TAG_INTEGER || !validate_uint(parameters.value()))
        {
            return Err(());
        }
        reader.next_any()?.sequence(|reader| {
            reader.read_octet_string()?; // curve coefficient a
            reader.read_octet_string()?; // curve coefficient b
            if !reader.is_finished() {
                reader.read_bit_string()?;
            } // optional seed
            Ok(())
        })?;
        if reader.read_octet_string()?.is_empty() {
            // base point
            return Err(());
        }
        reader.read_uint()?; // order
        if !reader.is_finished() && reader.peek_tag()? == TAG_INTEGER {
            reader.read_uint()?; // optional cofactor
        }
        if !reader.is_finished() {
            reader.read_algorithm_identifier()?; // optional hash
        }
        Ok(())
    })
}

fn dsa_key(bytes: &[u8]) -> bool {
    AnyRef::from_der(bytes)
        .and_then(|value| {
            value.sequence(|reader| {
                if reader.read_u8()? != 0 {
                    return Err(());
                }
                for _ in 0..5 {
                    reader.read_uint()?;
                } // p, q, g, y, x
                Ok(())
            })
        })
        .is_ok()
}

/// Length-prefixed SSH fields. All reads are checked, including attacker-chosen sizes.
struct SshReader<'a>(&'a [u8]);

impl<'a> SshReader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(value)
    }

    fn uint(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.uint()?).ok()?;
        self.take(len)
    }
}

fn openssh_key(bytes: &[u8]) -> bool {
    openssh_fields(bytes).is_some()
}

fn openssh_fields(bytes: &[u8]) -> Option<()> {
    let mut reader = SshReader(bytes.strip_prefix(b"openssh-key-v1\0")?);
    let cipher = reader.string()?;
    let kdf = reader.string()?;
    let options = reader.string()?;
    if cipher.is_empty() || kdf.is_empty() {
        return None;
    }
    let count = usize::try_from(reader.uint()?).ok()?;
    if count == 0 || count > reader.0.len() / 4 {
        return None;
    }
    let mut algorithms = Vec::new();
    for _ in 0..count {
        let public = reader.string()?;
        let mut public = SshReader(public);
        let algorithm = public.string()?;
        if algorithm.is_empty() || public.0.is_empty() {
            return None;
        }
        let fields = match algorithm {
            b"ssh-rsa" => Some(2),
            b"ssh-dss" => Some(4),
            b"ssh-ed25519" => Some(1),
            name if name.starts_with(b"ecdsa-sha2-") => Some(2),
            _ => None,
        };
        if let Some(fields) = fields {
            for _ in 0..fields {
                let value = public.string()?;
                if value.is_empty() || (algorithm == b"ssh-ed25519" && value.len() != 32) {
                    return None;
                }
            }
            if !public.0.is_empty() {
                return None;
            }
        }
        algorithms.push(algorithm);
    }
    let private = reader.string()?;
    if private.is_empty() {
        return None;
    }
    if cipher != b"none" {
        // Encrypted SSH records cannot be inspected without the passphrase. KDF
        // and cipher names are deliberately not restricted to today's algorithms.
        if kdf == b"none" || options.is_empty() {
            return None;
        }
        if kdf == b"bcrypt" {
            let mut options = SshReader(options);
            if options.string()?.is_empty() || options.uint()? == 0 || !options.0.is_empty() {
                return None;
            }
        }
        // AEAD authentication tags follow the ciphertext string, outside it.
        let tag_len = match cipher {
            b"aes128-gcm@openssh.com"
            | b"aes256-gcm@openssh.com"
            | b"chacha20-poly1305@openssh.com" => Some(16),
            b"aes128-ctr" | b"aes192-ctr" | b"aes256-ctr" | b"aes128-cbc" | b"aes192-cbc"
            | b"aes256-cbc" | b"3des-cbc" => Some(0),
            _ => None,
        };
        return tag_len.is_none_or(|len| reader.0.len() == len).then_some(());
    }
    if kdf != b"none" || !options.is_empty() || !reader.0.is_empty() || private.len() % 8 != 0 {
        return None;
    }
    let mut private = SshReader(private);
    if private.uint()? != private.uint()? {
        return None;
    }
    for public_algorithm in algorithms {
        let algorithm = private.string()?;
        if algorithm != public_algorithm {
            return None;
        }
        let fields = match algorithm {
            b"ssh-rsa" => 6, // n, e, d, iqmp, p, q
            b"ssh-dss" => 5, // p, q, g, y, x
            b"ssh-ed25519" => 2,
            name if name.starts_with(b"ecdsa-sha2-") => 3, // curve, point, scalar
            // Hardware-backed and future formats are opaque, not invalid.
            _ => return (!algorithm.is_empty() && !private.0.is_empty()).then_some(()),
        };
        for field in 0..fields {
            let value = private.string()?;
            if value.is_empty()
                || (algorithm == b"ssh-ed25519" && value.len() != if field == 0 { 32 } else { 64 })
            {
                return None;
            }
        }
        private.string()?; // comment, allowed to be empty
    }
    // PuTTYgen permits up to 16 padding bytes even for unencrypted OpenSSH keys.
    if private.0.len() > 16 || !private.0.iter().enumerate().all(|(i, b)| usize::from(*b) == i + 1)
    {
        return None;
    }
    Some(())
}

fn crc24(bytes: &[u8]) -> u32 {
    let mut crc = 0xb704ce;
    for byte in bytes {
        crc ^= u32::from(*byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x1000000 != 0 {
                crc ^= 0x1864cfb;
            }
        }
    }
    crc & 0xffffff
}

#[derive(Default)]
struct PgpUidCollector {
    uids: Vec<String>,
    uninspectable: bool,
}

fn pgp_key(bytes: &[u8]) -> bool {
    pgp_packets_collect(bytes, None).is_some()
}

fn pgp_packets_collect(mut bytes: &[u8], mut user_ids: Option<&mut PgpUidCollector>) -> Option<()> {
    let mut secret = false;
    while !bytes.is_empty() {
        let header = *bytes.first()?;
        bytes = &bytes[1..];
        if header & 0x80 == 0 {
            return None;
        }
        let tag = if header & 0x40 != 0 { header & 0x3f } else { (header >> 2) & 0xf };
        let mut packet = Zeroizing::new(Vec::new());
        if header & 0x40 != 0 {
            loop {
                let length = *bytes.first()?;
                bytes = &bytes[1..];
                let (len, partial) = match length {
                    0..=191 => (usize::from(length), false),
                    192..=223 => {
                        let next = *bytes.first()?;
                        bytes = &bytes[1..];
                        (((usize::from(length) - 192) << 8) + usize::from(next) + 192, false)
                    }
                    224..=254 => (1_usize.checked_shl(u32::from(length & 0x1f))?, true),
                    255 => {
                        let mut reader = SshReader(bytes);
                        let len = usize::try_from(reader.uint()?).ok()?;
                        bytes = reader.0;
                        (len, false)
                    }
                };
                let (chunk, rest) = bytes.split_at_checked(len)?;
                packet.extend_from_slice(chunk);
                bytes = rest;
                if !partial {
                    break;
                }
            }
        } else {
            let size = match header & 3 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => 0,
            };
            let len = if size == 0 {
                bytes.len()
            } else {
                let (length, rest) = bytes.split_at_checked(size)?;
                bytes = rest;
                length
                    .iter()
                    .try_fold(0_usize, |n, b| n.checked_mul(256)?.checked_add(usize::from(*b)))?
            };
            let (chunk, rest) = bytes.split_at_checked(len)?;
            packet.extend_from_slice(chunk);
            bytes = rest;
        }
        if matches!(tag, 5 | 7) {
            if !pgp_secret_packet(&packet) {
                return None;
            }
            secret = true;
        } else if tag == 13
            && let Some(collector) = user_ids.as_deref_mut()
        {
            if collector.uids.len() >= 16 {
                collector.uninspectable = true;
            } else if let Ok(uid) = std::str::from_utf8(&packet) {
                collector.uids.push(uid.to_string());
            } else {
                collector.uninspectable = true;
            }
        }
    }
    secret.then_some(())
}

fn pgp_secret_packet(packet: &[u8]) -> bool {
    pgp_secret_fields(packet).is_some()
}

fn pgp_secret_fields(packet: &[u8]) -> Option<()> {
    let mut reader = SshReader(packet);
    let version = *reader.take(1)?.first()?;
    reader.take(4)?; // creation timestamp
    if matches!(version, 2 | 3) {
        reader.take(2)?;
    } // legacy validity period
    let algorithm = *reader.take(1)?.first()?;
    if !matches!(version, 2..=4) {
        // Newer versions carry different public/secret-field length encodings.
        return (!reader.0.is_empty()).then_some(());
    }
    let (public_mpis, secret_mpis) = match algorithm {
        1..=3 => (2, 4),   // RSA
        16 | 20 => (3, 1), // ElGamal
        17 => (4, 1),      // DSA
        18 | 19 | 22 => {
            // ECDH, ECDSA, legacy EdDSA
            let size = usize::from(*reader.take(1)?.first()?);
            if size == 0 {
                return None;
            }
            reader.take(size)?; // curve OID (not restricted to supported curves)
            (1, 1)
        }
        _ => return (!reader.0.is_empty()).then_some(()),
    };
    for _ in 0..public_mpis {
        pgp_mpi(&mut reader)?;
    }
    if algorithm == 18 {
        let size = usize::from(*reader.take(1)?.first()?);
        if size == 0 {
            return None;
        }
        reader.take(size)?; // ECDH KDF parameters
    }
    let usage = *reader.take(1)?.first()?;
    if usage != 0 {
        // S2K/cipher fields and ciphertext: do not decrypt or run any KDF.
        return (!reader.0.is_empty()).then_some(());
    }
    let secret_bytes = reader.0;
    for _ in 0..secret_mpis {
        pgp_mpi(&mut reader)?;
    }
    let consumed = secret_bytes.len() - reader.0.len();
    let checksum = u16::from_be_bytes(reader.take(2)?.try_into().ok()?);
    let expected =
        secret_bytes[..consumed].iter().fold(0_u16, |sum, b| sum.wrapping_add(u16::from(*b)));
    (reader.0.is_empty() && checksum == expected).then_some(())
}

fn pgp_mpi(reader: &mut SshReader<'_>) -> Option<()> {
    let bits = u16::from_be_bytes(reader.take(2)?.try_into().ok()?);
    // Keep the declared octet boundary, but do not require a canonical leading
    // bit count. Readers can accept the same key integers despite that padding.
    // Packet framing and the unencrypted secret checksum are still checked.
    reader.take(usize::from(bits).div_ceil(8))?;
    Some(())
}

fn malformed_nested_container(env: &PemEnvelope<'_>) -> bool {
    let body = env.body;
    let body_bytes = body.as_bytes();
    let mut inner_starts = Vec::new();
    let mut cursor = 0;
    while let Some((start, _, _, end)) = find_private_key_marker(body_bytes, cursor, true) {
        inner_starts.push(start);
        if inner_starts.len() > 8 {
            // Work-limit bailout on pathological repeated BEGIN markers.
            return false;
        }
        cursor = end;
    }
    // Check inner BEGIN..END envelopes from innermost outward: a valid inner
    // key must never be discarded because an outer stub consumed its END.
    for &start in inner_starts.iter().rev() {
        let inner = &env.full[env.body_offset + start..];
        if !is_malformed_inner(inner, true) {
            return false;
        }
    }
    // Retain when the outer prefix before the first inner BEGIN holds clean
    // armor for an encrypted or DER-starting key fragment (e.g. a truncated
    // key followed by a second stub block), while rejecting documentation prose
    // spanning two placeholder blocks.
    let first_inner = inner_starts[0];
    let outer_label = KeyLabel::from_str(env.label);
    let outer_body = normalize(&body[..first_inner]);
    if let Some((encoded, encrypted, _)) = armor_body(&outer_body, outer_label) {
        if encrypted {
            return false;
        }
        if encoded.len() >= 16 {
            if !outer_label.is_asn1() {
                return false;
            }
            if let Some(prefix) = encoded.as_bytes().get(..4)
                && STANDARD
                    .decode(prefix)
                    .map(Zeroizing::new)
                    .is_ok_and(|bytes| bytes.first() == Some(&0x30))
                && !has_repeated_filler_run(encoded.as_bytes())
            {
                return false;
            }
        }
    }
    true
}

/// Detect synthetic Base64 filler such as `"Yd8".repeat(13)` inside an
/// unencrypted ASN.1 container whose Base64 already failed decoding.
fn has_repeated_filler_run(bytes: &[u8]) -> bool {
    const MIN_RUN: usize = 24;
    if bytes.len() < MIN_RUN {
        return false;
    }
    for period in 1..=4 {
        let mut matched = 0usize;
        for i in period..bytes.len() {
            if bytes[i] == bytes[i - period] {
                matched += 1;
                if matched + period >= MIN_RUN && matched + period >= period * 8 {
                    return true;
                }
            } else {
                matched = 0;
            }
        }
    }
    false
}

#[inline]
pub(crate) fn contains_cert_marker_bytes(bytes: &[u8]) -> bool {
    let mut pos = 0;
    while let Some(rel) = DASHES.find(&bytes[pos..]) {
        let hit = pos + rel;
        if hit >= 11 && bytes[hit - 11..hit].eq_ignore_ascii_case(b"certificate") {
            return true;
        }
        let mut end = hit + 5;
        while bytes.get(end) == Some(&b'-') {
            end += 1;
        }
        pos = end;
    }
    false
}

#[inline]
fn contains_cert_marker(s: &str) -> bool {
    contains_cert_marker_bytes(s.as_bytes())
}

/// Returns `true` when every complete private-key container in `secret` is
/// verifiably a synthetic/test fixture based solely on embedded cryptographic
/// metadata:
/// - OpenPGP keys whose embedded User ID packets are all RFC 2606/6761
///   example/test domains (fail-closed if any UID is non-UTF-8 or more than
///   `MAX_PGP_UID_PACKETS` UID packets are present); or
/// - Private keys cryptographically paired (exact SPKI public-key match,
///   deriving Ed25519/X25519/P-256/P-384/P-521 public keys when omitted from
///   unencrypted PKCS#8 or SEC1 containers) with inline X.509 certificate(s)
///   in `fragment_raw` where EVERY matching certificate binds no real
///   public/internal domain, URI, email, or non-loopback/non-doc IP and is
///   either OpenSSL's default `Internet Widgits Pty Ltd`, a self-signed
///   loopback/RFC 2606 cert, or issued by an explicit test/dummy CA.
pub(crate) fn is_test_private_key(secret: &str, fragment_raw: &str) -> bool {
    is_test_private_key_inner(secret, fragment_raw, false)
}

/// Bounded raw-byte-window variant of [`is_test_private_key`] that avoids
/// UTF-8 converting `blob_bytes` when no inline certificate marker exists
/// within `±128 KiB` of `match_span` (and converts only that window when one does).
#[cfg_attr(not(any(test, feature = "__scanner-internals")), allow(dead_code))]
pub fn is_test_private_key_in_bytes(
    secret: &str,
    blob_bytes: &[u8],
    match_span: std::ops::Range<usize>,
) -> bool {
    if secret.len() > MAX_CANDIDATE_BYTES {
        return false;
    }
    let mut needs_certs = false;
    let mut end = 0;
    let mut found = false;
    for env in KeyEnvelopeIter::new(secret) {
        if !secret[end..env.start].trim().is_empty() {
            return false;
        }
        if find_private_key_marker(env.body.as_bytes(), 0, true).is_some()
            || !env.label.eq_ignore_ascii_case(env.end_label)
        {
            return false;
        }
        let label = KeyLabel::from_str(env.label);
        if label == KeyLabel::Pgp {
            if !is_test_pgp_container(env.body) {
                return false;
            }
        } else if label.is_asn1() {
            needs_certs = true;
        } else {
            return false;
        }
        end = env.end;
        found = true;
    }
    if !found || !secret[end..].trim().is_empty() {
        return false;
    }
    if !needs_certs {
        return true;
    }
    let window = bounded_cert_window(blob_bytes, match_span);
    if !contains_cert_marker_bytes(window) {
        return false;
    }
    let window_str = String::from_utf8_lossy(window);
    is_test_private_key_inner(secret, &window_str, true)
}

#[inline]
fn bounded_cert_window(blob_bytes: &[u8], match_span: std::ops::Range<usize>) -> &[u8] {
    let clamped_start = match_span.start.min(blob_bytes.len());
    let clamped_end = match_span.end.clamp(clamped_start, blob_bytes.len());
    let start = clamped_start.saturating_sub(MAX_CERT_SCAN_HALF_WINDOW);
    let end = clamped_end.saturating_add(MAX_CERT_SCAN_HALF_WINDOW).min(blob_bytes.len());
    &blob_bytes[start..end]
}

fn is_test_private_key_inner(secret: &str, fragment_raw: &str, pre_windowed: bool) -> bool {
    if secret.len() > MAX_CANDIDATE_BYTES {
        return false;
    }
    let cacheable_window = pre_windowed || fragment_raw.len() <= MAX_CERT_SCAN_HALF_WINDOW * 2;
    let small_has_cert = !cacheable_window || contains_cert_marker(fragment_raw);
    let mut end = 0;
    let mut found = false;
    let mut cached_certs: Option<Option<Vec<X509CertInfo>>> = None;

    for env in KeyEnvelopeIter::new(secret) {
        if !secret[end..env.start].trim().is_empty() {
            return false;
        }
        if find_private_key_marker(env.body.as_bytes(), 0, true).is_some()
            || !env.label.eq_ignore_ascii_case(env.end_label)
        {
            return false;
        }
        let label = KeyLabel::from_str(env.label);
        let is_test = if label == KeyLabel::Pgp {
            is_test_pgp_container(env.body)
        } else if small_has_cert && label.is_asn1() {
            let Some(fp) = extract_private_key_public_key(&env, label) else {
                return false;
            };
            let certs_opt = if cacheable_window {
                cached_certs
                    .get_or_insert_with(|| {
                        if pre_windowed {
                            extract_inline_certs_from_slice(fragment_raw)
                        } else {
                            extract_inline_certs(fragment_raw, env.full)
                        }
                    })
                    .as_deref()
            } else {
                None
            };
            let owned_certs =
                if cacheable_window { None } else { extract_inline_certs(fragment_raw, env.full) };
            let Some(certs) = (if cacheable_window { certs_opt } else { owned_certs.as_deref() })
            else {
                return false;
            };
            if certs.is_empty() {
                false
            } else {
                let mut matched_any = false;
                let mut all_test = true;
                for cert in certs {
                    if cert.public_key.as_ref() == Some(&fp) {
                        matched_any = true;
                        if !is_test_cert(cert) {
                            all_test = false;
                            break;
                        }
                    }
                }
                matched_any && all_test
            }
        } else {
            false
        };
        if !is_test {
            return false;
        }
        end = env.end;
        found = true;
    }
    found && secret[end..].trim().is_empty()
}

/// Returns `true` when every complete private-key container in `secret` is
/// cryptographically paired with one or more inline X.509 certificates in
/// `fragment_raw` AND every matching certificate has a `notAfter` timestamp
/// strictly earlier than `now_unix`.
#[cfg_attr(not(any(test, feature = "__scanner-internals")), allow(dead_code))]
pub fn is_expired_cert_private_key(secret: &str, fragment_raw: &str, now_unix: i64) -> bool {
    is_expired_cert_private_key_inner(secret, fragment_raw, now_unix, false)
}

/// Bounded raw-byte-window variant of [`is_expired_cert_private_key`] that skips
/// UTF-8 conversion completely when no inline certificate marker exists within
/// `±128 KiB` of `match_span`.
#[cfg_attr(not(any(test, feature = "__scanner-internals")), allow(dead_code))]
pub fn is_expired_cert_private_key_in_bytes(
    secret: &str,
    blob_bytes: &[u8],
    match_span: std::ops::Range<usize>,
    now_unix: i64,
) -> bool {
    if secret.len() > MAX_CANDIDATE_BYTES {
        return false;
    }
    let window = bounded_cert_window(blob_bytes, match_span);
    if !contains_cert_marker_bytes(window) {
        return false;
    }
    let window_str = String::from_utf8_lossy(window);
    is_expired_cert_private_key_inner(secret, &window_str, now_unix, true)
}

#[cfg_attr(not(any(test, feature = "__scanner-internals")), allow(dead_code))]
fn is_expired_cert_private_key_inner(
    secret: &str,
    fragment_raw: &str,
    now_unix: i64,
    pre_windowed: bool,
) -> bool {
    if secret.len() > MAX_CANDIDATE_BYTES {
        return false;
    }
    let cacheable_window = pre_windowed || fragment_raw.len() <= MAX_CERT_SCAN_HALF_WINDOW * 2;
    if cacheable_window && !contains_cert_marker(fragment_raw) {
        return false;
    }
    let mut end = 0;
    let mut found = false;
    let mut cached_certs: Option<Option<Vec<X509CertInfo>>> = None;

    for env in KeyEnvelopeIter::new(secret) {
        if !secret[end..env.start].trim().is_empty() {
            return false;
        }
        if find_private_key_marker(env.body.as_bytes(), 0, true).is_some()
            || !env.label.eq_ignore_ascii_case(env.end_label)
        {
            return false;
        }
        let label = KeyLabel::from_str(env.label);
        if !label.is_asn1() {
            return false;
        }
        let Some(fp) = extract_private_key_public_key(&env, label) else {
            return false;
        };
        let certs_opt = if cacheable_window {
            cached_certs
                .get_or_insert_with(|| {
                    if pre_windowed {
                        extract_inline_certs_from_slice(fragment_raw)
                    } else {
                        extract_inline_certs(fragment_raw, env.full)
                    }
                })
                .as_deref()
        } else {
            None
        };
        let owned_certs =
            if cacheable_window { None } else { extract_inline_certs(fragment_raw, env.full) };
        let Some(certs) = (if cacheable_window { certs_opt } else { owned_certs.as_deref() })
        else {
            return false;
        };
        if certs.is_empty() {
            return false;
        }
        let mut matched_any = false;
        let mut all_expired = true;
        for cert in certs {
            if cert.public_key.as_ref() == Some(&fp) {
                matched_any = true;
                if !cert.not_after_unix.is_some_and(|not_after| not_after < now_unix) {
                    all_expired = false;
                    break;
                }
            }
        }
        if !(matched_any && all_expired) {
            return false;
        }
        end = env.end;
        found = true;
    }
    found && secret[end..].trim().is_empty()
}

fn is_test_pgp_container(raw_body: &str) -> bool {
    let body = normalize(raw_body);
    let Some((encoded, _, checksum)) = armor_body(&body, KeyLabel::Pgp) else {
        return false;
    };
    let Ok(decoded) = STANDARD.decode(encoded.as_bytes()).map(Zeroizing::new) else {
        return false;
    };
    if decoded.is_empty() || checksum.is_some_and(|c| crc24(&decoded) != c) {
        return false;
    }
    let mut collector = PgpUidCollector::default();
    if pgp_packets_collect(&decoded, Some(&mut collector)).is_none()
        || collector.uninspectable
        || collector.uids.is_empty()
    {
        return false;
    }
    collector.uids.iter().all(|uid| extract_email_domain(uid).is_some_and(is_reserved_test_domain))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PublicKeyFingerprint {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Raw(Vec<u8>),
    Dsa { y: Vec<u8> },
}

#[derive(Default)]
struct X509NameAttrs {
    cn: Vec<String>,
    o: Vec<String>,
    ou: Vec<String>,
    l: Vec<String>,
    emails: Vec<String>,
    has_uninspectable_identity: bool,
}

struct X509CertInfo {
    issuer_raw: Vec<u8>,
    subject_raw: Vec<u8>,
    issuer: X509NameAttrs,
    subject: X509NameAttrs,
    #[cfg_attr(not(any(test, feature = "__scanner-internals")), allow(dead_code))]
    not_after_unix: Option<i64>,
    public_key: Option<PublicKeyFingerprint>,
    san_dns: Vec<String>,
    san_ips: Vec<Vec<u8>>,
    san_emails: Vec<String>,
    san_uris: Vec<String>,
    has_uninspectable_san: bool,
}

impl X509CertInfo {
    fn is_self_signed(&self) -> bool {
        !self.issuer_raw.is_empty() && self.issuer_raw == self.subject_raw
    }
}

fn strip_leading_zero(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0]).unwrap_or(bytes)
}

fn strip_bit_string_unused(bytes: &[u8]) -> Option<&[u8]> {
    let (&unused, rest) = bytes.split_first()?;
    (unused == 0 && !rest.is_empty()).then_some(rest)
}

fn extract_private_key_public_key(
    env: &PemEnvelope<'_>,
    label: KeyLabel,
) -> Option<PublicKeyFingerprint> {
    if !label.is_asn1() {
        return None;
    }
    let body = normalize(env.body);
    let (encoded, encrypted, _) = armor_body(&body, label)?;
    let decoded = STANDARD.decode(encoded.as_bytes()).map(Zeroizing::new).ok()?;
    if decoded.is_empty() || encrypted {
        return None;
    }
    // Encrypted PKCS#8 begins with `SEQUENCE { AlgorithmIdentifier (SEQUENCE), ... }`
    // while every unencrypted key below begins with `SEQUENCE { INTEGER, ... }`, so
    // an encrypted PKCS#8 container can never match any of these extractors.
    match label {
        KeyLabel::Rsa => extract_rsa_public_key(&decoded)
            .or_else(|| extract_pkcs8_public_key(&decoded))
            .or_else(|| extract_sec1_ec_public_key(&decoded, None))
            .or_else(|| extract_dsa_public_key(&decoded)),
        KeyLabel::Ec => extract_sec1_ec_public_key(&decoded, None)
            .or_else(|| extract_pkcs8_public_key(&decoded))
            .or_else(|| extract_rsa_public_key(&decoded))
            .or_else(|| extract_dsa_public_key(&decoded)),
        KeyLabel::Dsa => extract_dsa_public_key(&decoded)
            .or_else(|| extract_pkcs8_public_key(&decoded))
            .or_else(|| extract_rsa_public_key(&decoded))
            .or_else(|| extract_sec1_ec_public_key(&decoded, None)),
        KeyLabel::PrivateKey | KeyLabel::EncryptedPrivateKey => extract_pkcs8_public_key(&decoded)
            .or_else(|| extract_rsa_public_key(&decoded))
            .or_else(|| extract_sec1_ec_public_key(&decoded, None))
            .or_else(|| extract_dsa_public_key(&decoded)),
        _ => None,
    }
}

fn extract_rsa_public_key(bytes: &[u8]) -> Option<PublicKeyFingerprint> {
    AnyRef::from_der(bytes)
        .and_then(|value| {
            value.sequence(|reader| {
                let version = reader.read_u8()?;
                if version > 1 {
                    return Err(());
                }
                let n = strip_leading_zero(reader.read_uint()?).to_vec();
                let e = strip_leading_zero(reader.read_uint()?).to_vec();
                for _ in 0..6 {
                    reader.read_uint()?;
                }
                if version == 1 {
                    reader.next_any()?;
                }
                Ok(PublicKeyFingerprint::Rsa { n, e })
            })
        })
        .ok()
}

fn derive_ec_public_key(curve_oid: &[u8], scalar: &[u8]) -> Option<PublicKeyFingerprint> {
    let (alg, expected_len) = if oid_eq(curve_oid, "1.2.840.10045.3.1.7") {
        (&agreement::ECDH_P256, 32)
    } else if oid_eq(curve_oid, "1.3.132.0.34") {
        (&agreement::ECDH_P384, 48)
    } else if oid_eq(curve_oid, "1.3.132.0.35") {
        (&agreement::ECDH_P521, 66)
    } else {
        return None;
    };
    if scalar.is_empty() || scalar.len() > expected_len {
        return None;
    }
    let mut padded = Zeroizing::new(vec![0u8; expected_len]);
    padded[expected_len - scalar.len()..].copy_from_slice(scalar);
    let private_key = agreement::PrivateKey::from_private_key(alg, &padded).ok()?;
    let public_key = private_key.compute_public_key().ok()?;
    Some(PublicKeyFingerprint::Raw(public_key.as_ref().to_vec()))
}

fn extract_sec1_ec_public_key(
    bytes: &[u8],
    outer_curve_oid: Option<&[u8]>,
) -> Option<PublicKeyFingerprint> {
    AnyRef::from_der(bytes)
        .and_then(|value| {
            value.sequence(|reader| {
                if reader.read_u8()? != 1 {
                    return Err(());
                }
                let scalar = reader.read_octet_string()?;
                if scalar.is_empty() {
                    return Err(());
                }
                let mut inner_curve_oid = None;
                if !reader.is_finished() && reader.peek_tag()? == TAG_CTX_CONSTRUCTED_0 {
                    let params = reader.next_any()?;
                    if let Ok(oid_any) = AnyRef::from_der(params.value())
                        && oid_any.tag == TAG_OID
                        && validate_oid(oid_any.value())
                    {
                        inner_curve_oid = Some(oid_any.value());
                    }
                }
                if !reader.is_finished() && reader.peek_tag()? == TAG_CTX_CONSTRUCTED_1 {
                    let public = reader.next_any()?;
                    let bits = AnyRef::from_der(public.value())?;
                    if bits.tag == TAG_BIT_STRING
                        && validate_bit_string(bits.value())
                        && let Some(raw) = strip_bit_string_unused(bits.value())
                    {
                        return Ok(PublicKeyFingerprint::Raw(raw.to_vec()));
                    }
                }
                let curve_oid = inner_curve_oid.or(outer_curve_oid).ok_or(())?;
                derive_ec_public_key(curve_oid, scalar).ok_or(())
            })
        })
        .ok()
}

fn extract_dsa_public_key(bytes: &[u8]) -> Option<PublicKeyFingerprint> {
    AnyRef::from_der(bytes)
        .and_then(|value| {
            value.sequence(|reader| {
                if reader.read_u8()? != 0 {
                    return Err(());
                }
                for _ in 0..3 {
                    reader.read_uint()?;
                } // p, q, g
                let y = strip_leading_zero(reader.read_uint()?).to_vec();
                reader.read_uint()?; // x
                Ok(PublicKeyFingerprint::Dsa { y })
            })
        })
        .ok()
}

fn extract_pkcs8_public_key(bytes: &[u8]) -> Option<PublicKeyFingerprint> {
    AnyRef::from_der(bytes)
        .and_then(|value| {
            value.sequence(|reader| {
                let version = reader.read_u8()?;
                if version > 1 {
                    return Err(());
                }
                let algorithm = reader.read_algorithm_identifier()?;
                let private_key = reader.read_octet_string()?;
                if !reader.is_finished() && reader.peek_tag()? == TAG_CTX_CONSTRUCTED_0 {
                    reader.next_any()?;
                }
                let outer_pub =
                    if !reader.is_finished() && reader.peek_tag()? == TAG_CTX_PRIMITIVE_1 {
                        let public = reader.next_any()?;
                        if validate_bit_string(public.value()) {
                            strip_bit_string_unused(public.value()).map(<[u8]>::to_vec)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                let oid = algorithm.oid;
                if oid_eq(oid, "1.2.840.113549.1.1.1")
                    || oid_eq(oid, "1.2.840.113549.1.1.7")
                    || oid_eq(oid, "1.2.840.113549.1.1.10")
                {
                    return extract_rsa_public_key(private_key).ok_or(());
                }
                if oid_eq(oid, "1.2.840.10045.2.1") {
                    if let Some(raw) = outer_pub {
                        return Ok(PublicKeyFingerprint::Raw(raw));
                    }
                    let outer_curve_oid = algorithm.parameters.and_then(|p| {
                        (p.tag == TAG_OID && validate_oid(p.value())).then_some(p.value())
                    });
                    return extract_sec1_ec_public_key(private_key, outer_curve_oid).ok_or(());
                }
                if oid_eq(oid, "1.3.101.112") {
                    if let Some(raw) = outer_pub {
                        return Ok(PublicKeyFingerprint::Raw(raw));
                    }
                    let kp = signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(bytes)
                        .map_err(|_| ())?;
                    return Ok(PublicKeyFingerprint::Raw(kp.public_key().as_ref().to_vec()));
                }
                if oid_eq(oid, "1.3.101.110") {
                    if let Some(raw) = outer_pub {
                        return Ok(PublicKeyFingerprint::Raw(raw));
                    }
                    let seed_any = AnyRef::from_der(private_key)?;
                    if seed_any.tag != TAG_OCTET_STRING || seed_any.value().len() != 32 {
                        return Err(());
                    }
                    let key = agreement::PrivateKey::from_private_key(
                        &agreement::X25519,
                        seed_any.value(),
                    )
                    .map_err(|_| ())?;
                    let pub_key = key.compute_public_key().map_err(|_| ())?;
                    return Ok(PublicKeyFingerprint::Raw(pub_key.as_ref().to_vec()));
                }
                if (oid_eq(oid, "1.3.101.111") || oid_eq(oid, "1.3.101.113"))
                    && let Some(raw) = outer_pub
                {
                    return Ok(PublicKeyFingerprint::Raw(raw));
                }
                Err(())
            })
        })
        .ok()
}

fn extract_inline_certs(fragment_raw: &str, key_container: &str) -> Option<Vec<X509CertInfo>> {
    let scan_slice = if fragment_raw.len() <= MAX_CERT_SCAN_HALF_WINDOW * 2 {
        fragment_raw
    } else if let Some(offset) =
        memchr::memmem::find(fragment_raw.as_bytes(), key_container.as_bytes())
    {
        let mut start = offset.saturating_sub(MAX_CERT_SCAN_HALF_WINDOW);
        while start > 0 && !fragment_raw.is_char_boundary(start) {
            start -= 1;
        }
        let mut end =
            (offset + key_container.len() + MAX_CERT_SCAN_HALF_WINDOW).min(fragment_raw.len());
        while end < fragment_raw.len() && !fragment_raw.is_char_boundary(end) {
            end += 1;
        }
        &fragment_raw[start..end]
    } else {
        let mut end = (MAX_CERT_SCAN_HALF_WINDOW * 2).min(fragment_raw.len());
        while end > 0 && !fragment_raw.is_char_boundary(end) {
            end -= 1;
        }
        &fragment_raw[..end]
    };

    extract_inline_certs_from_slice(scan_slice)
}

fn extract_inline_certs_from_slice(scan_slice: &str) -> Option<Vec<X509CertInfo>> {
    if !contains_cert_marker(scan_slice) {
        return Some(Vec::new());
    }

    let mut certs = Vec::new();
    for env in CertEnvelopeIter::new(scan_slice) {
        if !env.label.eq_ignore_ascii_case(env.end_label) {
            continue;
        }
        let raw_body = env.body;
        if raw_body.len() > MAX_CERT_BYTES {
            continue;
        }
        let body = normalize(raw_body);
        let mut encoded = String::with_capacity(body.len());
        let mut valid_b64 = true;
        for line in body.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let line_bytes = line.as_bytes();
            if line_bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                encoded.push_str(line);
            } else {
                for &byte in line_bytes {
                    if byte.is_ascii_whitespace() {
                        continue;
                    }
                    if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=') {
                        encoded.push(char::from(byte));
                    } else {
                        valid_b64 = false;
                        break;
                    }
                }
                if !valid_b64 {
                    break;
                }
            }
        }
        if !valid_b64 || encoded.is_empty() {
            continue;
        }
        let Ok(der) = STANDARD.decode(encoded.as_bytes()) else {
            continue;
        };
        let allow_trusted_aux = env.label.eq_ignore_ascii_case("TRUSTED CERTIFICATE");
        if let Some(info) = parse_x509_cert(&der, allow_trusted_aux) {
            // Fail closed if a bundle exceeds the per-blob cap so a renewed or
            // production certificate beyond the cap can never be missed.
            if certs.len() >= MAX_CERTS_PER_BLOB {
                return None;
            }
            certs.push(info);
        }
    }
    Some(certs)
}

fn parse_x509_cert(der: &[u8], allow_trusted_aux: bool) -> Option<X509CertInfo> {
    let mut top = DerReader::new(der);
    let cert = top.next_any().ok()?;
    if allow_trusted_aux && !top.is_finished() {
        let aux = top.next_any().ok()?;
        if aux.tag != TAG_SEQUENCE {
            return None;
        }
    }
    if !top.is_finished() {
        return None;
    }
    cert.sequence(|reader| {
        let tbs = reader.next_any()?;
        let _sig_alg = reader.read_algorithm_identifier()?;
        let _sig_val = reader.read_bit_string()?;
        tbs.sequence(|tbs_reader| {
            // Optional version [0] EXPLICIT
            if !tbs_reader.is_finished() && tbs_reader.peek_tag()? == TAG_CTX_CONSTRUCTED_0 {
                tbs_reader.next_any()?;
            }
            // serialNumber
            tbs_reader.next_any()?;
            // signature AlgorithmIdentifier
            tbs_reader.read_algorithm_identifier()?;
            // issuer Name
            let issuer_any = tbs_reader.next_any()?;
            if issuer_any.tag != TAG_SEQUENCE {
                return Err(());
            }
            let issuer_raw = issuer_any.value().to_vec();
            let issuer = parse_x509_name(issuer_any.value());
            // validity SEQUENCE { notBefore, notAfter }
            let not_after_unix = tbs_reader.next_any()?.sequence(|val_reader| {
                let _not_before = val_reader.next_any()?;
                let not_after = val_reader.next_any()?;
                Ok(parse_x509_time(not_after))
            })?;
            // subject Name
            let subject_any = tbs_reader.next_any()?;
            if subject_any.tag != TAG_SEQUENCE {
                return Err(());
            }
            let subject_raw = subject_any.value().to_vec();
            let subject = parse_x509_name(subject_any.value());
            // subjectPublicKeyInfo
            let spki_any = tbs_reader.next_any()?;
            let public_key = parse_x509_spki(spki_any);
            // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
            let mut san_dns = Vec::new();
            let mut san_ips = Vec::new();
            let mut san_emails = Vec::new();
            let mut san_uris = Vec::new();
            let mut has_uninspectable_san = false;
            while !tbs_reader.is_finished() {
                let item = tbs_reader.next_any()?;
                if item.tag == TAG_CTX_CONSTRUCTED_3 {
                    parse_x509_extensions(
                        item.value(),
                        &mut san_dns,
                        &mut san_ips,
                        &mut san_emails,
                        &mut san_uris,
                        &mut has_uninspectable_san,
                    );
                }
            }
            Ok(X509CertInfo {
                issuer_raw,
                subject_raw,
                issuer,
                subject,
                not_after_unix,
                public_key,
                san_dns,
                san_ips,
                san_emails,
                san_uris,
                has_uninspectable_san,
            })
        })
    })
    .ok()
}

fn parse_x509_name(name_seq_value: &[u8]) -> X509NameAttrs {
    let mut attrs = X509NameAttrs::default();
    let mut rdns = DerReader::new(name_seq_value);
    while !rdns.is_finished() {
        let Ok(rdn) = rdns.next_any() else {
            attrs.has_uninspectable_identity = true;
            break;
        };
        if rdn.tag != TAG_SET {
            attrs.has_uninspectable_identity = true;
            continue;
        }
        let mut set_reader = DerReader::new(rdn.value());
        while !set_reader.is_finished() {
            let Ok(atv) = set_reader.next_any() else {
                attrs.has_uninspectable_identity = true;
                break;
            };
            let parsed = atv.sequence(|r| {
                let oid = r.read_oid()?;
                let val_any = r.next_any()?;
                if let Some(text) = decode_asn1_string(val_any) {
                    if oid_eq(oid, "2.5.4.3") {
                        attrs.cn.push(text);
                    } else if oid_eq(oid, "2.5.4.10") {
                        attrs.o.push(text);
                    } else if oid_eq(oid, "2.5.4.11") {
                        attrs.ou.push(text);
                    } else if oid_eq(oid, "2.5.4.7") {
                        attrs.l.push(text);
                    } else if oid_eq(oid, "1.2.840.113549.1.9.1") {
                        attrs.emails.push(text);
                    }
                } else if oid_eq(oid, "2.5.4.3") || oid_eq(oid, "1.2.840.113549.1.9.1") {
                    attrs.has_uninspectable_identity = true;
                }
                Ok(())
            });
            if parsed.is_err() {
                attrs.has_uninspectable_identity = true;
            }
        }
    }
    attrs
}

fn decode_asn1_string(any: AnyRef<'_>) -> Option<String> {
    match any.tag {
        TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING => {
            std::str::from_utf8(any.value()).ok().map(str::to_string)
        }
        TAG_TELETEX_STRING => Some(any.value().iter().map(|&b| char::from(b)).collect()),
        TAG_UNIVERSAL_STRING => {
            let (chunks, rem) = any.value().as_chunks::<4>();
            if !rem.is_empty() {
                return None;
            }
            chunks.iter().map(|&c| char::from_u32(u32::from_be_bytes(c))).collect()
        }
        TAG_BMP_STRING => {
            let (chunks, rem) = any.value().as_chunks::<2>();
            if !rem.is_empty() {
                return None;
            }
            let units = chunks.iter().map(|&c| u16::from_be_bytes(c));
            char::decode_utf16(units).collect::<Result<String, _>>().ok()
        }
        _ => None,
    }
}

fn parse_x509_spki(spki_any: AnyRef<'_>) -> Option<PublicKeyFingerprint> {
    spki_any
        .sequence(|reader| {
            let alg = reader.read_algorithm_identifier()?;
            let spk = reader.read_bit_string()?;
            let raw = strip_bit_string_unused(spk).ok_or(())?;
            let oid = alg.oid;
            if oid_eq(oid, "1.2.840.113549.1.1.1")
                || oid_eq(oid, "1.2.840.113549.1.1.7")
                || oid_eq(oid, "1.2.840.113549.1.1.10")
            {
                return AnyRef::from_der(raw)?.sequence(|rsa| {
                    let n = strip_leading_zero(rsa.read_uint()?).to_vec();
                    let e = strip_leading_zero(rsa.read_uint()?).to_vec();
                    Ok(PublicKeyFingerprint::Rsa { n, e })
                });
            }
            if oid_eq(oid, "1.2.840.10045.2.1")
                || oid_eq(oid, "1.3.101.110")
                || oid_eq(oid, "1.3.101.111")
                || oid_eq(oid, "1.3.101.112")
                || oid_eq(oid, "1.3.101.113")
            {
                return Ok(PublicKeyFingerprint::Raw(raw.to_vec()));
            }
            if oid_eq(oid, "1.2.840.10040.4.1") {
                let y_any = AnyRef::from_der(raw)?;
                if y_any.tag == TAG_INTEGER && validate_uint(y_any.value()) {
                    return Ok(PublicKeyFingerprint::Dsa {
                        y: strip_leading_zero(y_any.value()).to_vec(),
                    });
                }
            }
            Err(())
        })
        .ok()
}

fn parse_x509_extensions(
    ext_wrapper: &[u8],
    san_dns: &mut Vec<String>,
    san_ips: &mut Vec<Vec<u8>>,
    san_emails: &mut Vec<String>,
    san_uris: &mut Vec<String>,
    has_uninspectable_san: &mut bool,
) {
    let Ok(ext_seq) = AnyRef::from_der(ext_wrapper) else {
        *has_uninspectable_san = true;
        return;
    };
    if ext_seq
        .sequence(|reader| {
            while !reader.is_finished() {
                let ext = reader.next_any()?;
                ext.sequence(|r| {
                    let oid = r.read_oid()?;
                    if !r.is_finished() && r.peek_tag()? == TAG_BOOLEAN {
                        r.next_any()?;
                    }
                    let extn_value = r.read_octet_string()?;
                    if oid_eq(oid, "2.5.29.17") {
                        let parsed = AnyRef::from_der(extn_value).and_then(|san_seq| {
                            san_seq.sequence(|names| {
                                while !names.is_finished() {
                                    let gn = names.next_any()?;
                                    match gn.tag {
                                        TAG_CTX_PRIMITIVE_2 => {
                                            if let Ok(s) = std::str::from_utf8(gn.value()) {
                                                san_dns.push(s.to_string());
                                            } else {
                                                *has_uninspectable_san = true;
                                            }
                                        }
                                        TAG_CTX_PRIMITIVE_7 => {
                                            san_ips.push(gn.value().to_vec());
                                        }
                                        TAG_CTX_PRIMITIVE_1 => {
                                            if let Ok(s) = std::str::from_utf8(gn.value()) {
                                                san_emails.push(s.to_string());
                                            } else {
                                                *has_uninspectable_san = true;
                                            }
                                        }
                                        TAG_CTX_PRIMITIVE_6 => {
                                            if let Ok(s) = std::str::from_utf8(gn.value()) {
                                                san_uris.push(s.to_string());
                                            } else {
                                                *has_uninspectable_san = true;
                                            }
                                        }
                                        _ => {
                                            *has_uninspectable_san = true;
                                        }
                                    }
                                }
                                Ok(())
                            })
                        });
                        if parsed.is_err() {
                            *has_uninspectable_san = true;
                        }
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
        .is_err()
    {
        *has_uninspectable_san = true;
    }
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}

fn parse_x509_time(any: AnyRef<'_>) -> Option<i64> {
    let b = any.value();
    let (year, rest) = match any.tag {
        TAG_UTC_TIME => {
            if b.len() != 13 || b[12] != b'Z' {
                return None;
            }
            let yy = parse_ascii_digits(&b[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &b[2..12])
        }
        TAG_GENERALIZED_TIME => {
            if b.len() < 15 || *b.last()? != b'Z' {
                return None;
            }
            let year = parse_ascii_digits(&b[0..4])?;
            let tail = &b[14..b.len() - 1];
            if !tail.is_empty()
                && (!tail.starts_with(b".")
                    || tail.len() < 2
                    || !tail[1..].iter().all(u8::is_ascii_digit))
            {
                return None;
            }
            (year, &b[4..14])
        }
        _ => return None,
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let min = parse_ascii_digits(&rest[6..8])?;
    let sec = parse_ascii_digits(&rest[8..10])?;
    civil_to_unix(year, month, day, hour, min, sec)
}

fn civil_to_unix(year: u32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || day == 0 || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

fn extract_email_domain(text: &str) -> Option<&str> {
    // Prefer RFC 5322 `<local@domain>` inside OpenPGP User IDs, falling back
    // to a bare `local@domain` email address.
    let candidate = if let Some(start) = text.rfind('<')
        && let Some(end) = text[start + 1..].find('>')
    {
        text[start + 1..start + 1 + end].trim()
    } else {
        text.trim()
    };
    let (local, domain) = candidate.rsplit_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains(char::is_whitespace) {
        return None;
    }
    Some(domain)
}

fn normalize_host(raw: &str) -> String {
    let mut host = raw.trim().to_ascii_lowercase();
    if let Some(stripped) = host.strip_prefix("*.") {
        host = stripped.to_string();
    }
    while let Some(stripped) = host.strip_suffix('.') {
        host = stripped.to_string();
    }
    host
}

fn is_reserved_test_domain(raw: &str) -> bool {
    let host = normalize_host(raw);
    if host.is_empty() {
        return false;
    }
    matches!(
        host.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "example.com"
            | "example.org"
            | "example.net"
            | "example"
            | "test"
            | "invalid"
    ) || host.ends_with(".localhost")
        || host.ends_with(".example.com")
        || host.ends_with(".example.org")
        || host.ends_with(".example.net")
        || host.ends_with(".example")
        || host.ends_with(".test")
        || host.ends_with(".invalid")
}

fn parse_ip_addr_str(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(trimmed);
    stripped.parse::<IpAddr>().ok()
}

fn is_loopback_or_doc_ip_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            a == 127
                || (a, b, c) == (192, 0, 2)
                || (a, b, c) == (198, 51, 100)
                || (a, b, c) == (203, 0, 113)
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            v6.is_loopback() || matches!(o, [0x20, 0x01, 0x0d, 0xb8, ..])
        }
    }
}

fn is_loopback_or_doc_ip_str(host: &str) -> bool {
    parse_ip_addr_str(host).is_some_and(is_loopback_or_doc_ip_addr)
}

fn is_loopback_or_doc_ip(ip: &[u8]) -> bool {
    match ip {
        [127, _, _, _] | [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => true,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] => true,
        [0x20, 0x01, 0x0d, 0xb8, ..] if ip.len() == 16 => true,
        _ => false,
    }
}

fn uri_authority_host(uri: &str) -> Option<&str> {
    let (_, rest) = uri.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(after_open) = hostport.strip_prefix('[') {
        let (inside, tail) = after_open.split_once(']')?;
        if !tail.is_empty()
            && !tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        inside
    } else if let Some((h, port)) = hostport.rsplit_once(':')
        && !h.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        h
    } else {
        hostport
    };
    (!host.is_empty()).then_some(host)
}

fn looks_like_domain_name(raw: &str) -> bool {
    let host = normalize_host(raw);
    if !host.contains('.') || host.contains(char::is_whitespace) || host.contains('@') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|l| {
            l.is_empty() || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return false;
    }
    let tld = labels[labels.len() - 1];
    (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.len() >= 6
            && tld.starts_with("xn--")
            && tld[4..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn has_real_public_identity(cert: &X509CertInfo) -> bool {
    if cert.has_uninspectable_san || cert.subject.has_uninspectable_identity {
        return true;
    }
    if cert
        .san_dns
        .iter()
        .any(|dns| !is_reserved_test_domain(dns) && !is_loopback_or_doc_ip_str(dns))
    {
        return true;
    }
    if cert.san_ips.iter().any(|ip| !is_loopback_or_doc_ip(ip)) {
        return true;
    }
    if cert.san_uris.iter().any(|uri| {
        !uri_authority_host(uri)
            .is_some_and(|host| is_reserved_test_domain(host) || is_loopback_or_doc_ip_str(host))
    }) {
        return true;
    }
    for email in cert.subject.emails.iter().chain(cert.san_emails.iter()) {
        if !extract_email_domain(email).is_some_and(is_reserved_test_domain) {
            return true;
        }
    }
    for cn in &cert.subject.cn {
        if let Some(ip) = parse_ip_addr_str(cn) {
            if !is_loopback_or_doc_ip_addr(ip) {
                return true;
            }
            continue;
        }
        if let Some(domain) = extract_email_domain(cn) {
            if !is_reserved_test_domain(domain) {
                return true;
            }
            continue;
        }
        if looks_like_domain_name(cn) && !is_reserved_test_domain(cn) {
            return true;
        }
    }
    false
}

fn contains_word_phrase(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(needle) {
        let start = offset + pos;
        let end = start + needle.len();
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn has_explicit_test_ca_marker(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("testcertificate") || lower.contains("rubygemstest") {
        return true;
    }
    let mut normalized = String::with_capacity(lower.len());
    let mut prev_space = true;
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            normalized.push(ch);
            prev_space = false;
        } else if !prev_space {
            normalized.push(' ');
            prev_space = true;
        }
    }
    let normalized = normalized.trim_end();
    [
        "test ca",
        "testing ca",
        "test root",
        "test authority",
        "test cert",
        "test certificate",
        "dummy ca",
        "fake ca",
        "mock ca",
        "sample ca",
        "example ca",
        "kernel test",
        "kernel rollover test",
        "kernel split horizon test",
        "tools testing",
    ]
    .iter()
    .any(|phrase| contains_word_phrase(normalized, phrase))
}

fn is_test_cert(cert: &X509CertInfo) -> bool {
    // Hard guardrail: any certificate binding a real/public-looking domain,
    // non-reserved email, or non-loopback IP is NEVER auto-suppressed.
    if has_real_public_identity(cert) {
        return false;
    }
    // 1. OpenSSL default dummy `openssl.cnf` organization.
    if cert
        .subject
        .o
        .iter()
        .chain(cert.issuer.o.iter())
        .any(|o| o.trim().eq_ignore_ascii_case("internet widgits pty ltd"))
    {
        return true;
    }
    // 2. Self-signed certificate explicitly bound to loopback or RFC 2606/6761.
    if cert.is_self_signed() {
        let has_explicit_test_binding = cert.san_dns.iter().any(|d| is_reserved_test_domain(d))
            || cert.san_ips.iter().any(|ip| is_loopback_or_doc_ip(ip))
            || cert.subject.cn.iter().any(|cn| {
                is_reserved_test_domain(cn) || is_loopback_or_doc_ip_str(&normalize_host(cn))
            })
            || cert
                .subject
                .emails
                .iter()
                .chain(cert.san_emails.iter())
                .any(|e| extract_email_domain(e).is_some_and(is_reserved_test_domain));
        if has_explicit_test_binding {
            return true;
        }
    }
    // 3. Explicit test/dummy CA in Issuer DN.
    if cert
        .issuer
        .emails
        .iter()
        .any(|e| extract_email_domain(e).is_some_and(is_reserved_test_domain))
    {
        return true;
    }
    cert.issuer
        .cn
        .iter()
        .chain(cert.issuer.o.iter())
        .chain(cert.issuer.ou.iter())
        .chain(cert.issuer.l.iter())
        .any(|field| has_explicit_test_ca_marker(field))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    struct ObjectIdentifier(Vec<u8>);

    impl ObjectIdentifier {
        fn new_unwrap(dotted: &str) -> Self {
            fn push_base128(out: &mut Vec<u8>, mut value: u64) {
                let mut buf = [0u8; 10];
                let mut len = 0;
                buf[0] = (value & 0x7f) as u8;
                value >>= 7;
                len += 1;
                while value > 0 {
                    buf[len] = ((value & 0x7f) as u8) | 0x80;
                    value >>= 7;
                    len += 1;
                }
                for &b in buf[..len].iter().rev() {
                    out.push(b);
                }
            }

            let arcs: Vec<u64> = dotted.split('.').map(|s| s.parse().unwrap()).collect();
            assert!(arcs.len() >= 2);
            let mut body = Vec::new();
            push_base128(&mut body, arcs[0] * 40 + arcs[1]);
            for &arc in &arcs[2..] {
                push_base128(&mut body, arc);
            }
            Self(body)
        }

        fn to_der(&self) -> Result<Vec<u8>, ()> {
            Ok(tlv(TAG_OID, &self.0))
        }
    }

    // Deliberately synthetic containers, not usable private keys. These tests
    // establish encoding/structure, not mathematical validity or active access.
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag];
        if value.len() < 128 {
            bytes.push(value.len() as u8);
        } else if value.len() <= 255 {
            bytes.extend_from_slice(&[0x81, value.len() as u8]);
        } else {
            bytes.extend_from_slice(&[0x82, (value.len() >> 8) as u8, value.len() as u8]);
        }
        bytes.extend_from_slice(value);
        bytes
    }

    fn sequence(fields: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &fields.concat())
    }

    fn integer(value: u8) -> Vec<u8> {
        tlv(2, &[value])
    }

    fn rsa(multi: bool) -> Vec<u8> {
        let mut fields = vec![integer(u8::from(multi))];
        fields.extend((1..=8).map(integer));
        if multi {
            fields.push(sequence(&[sequence(&[integer(9), integer(10), integer(11)])]));
        }
        sequence(&fields)
    }

    fn ec(parameters: Option<Vec<u8>>, public: bool) -> Vec<u8> {
        let mut fields = vec![integer(1), tlv(4, &[0x35; 32])];
        if let Some(parameters) = parameters {
            fields.push(tlv(0xa0, &parameters));
        }
        if public {
            fields.push(tlv(0xa1, &tlv(3, &[0, 4, 1, 2, 3])));
        }
        sequence(&fields)
    }

    fn pkcs8(oid: &str, inner: &[u8]) -> Vec<u8> {
        sequence(&[
            integer(0),
            sequence(&[ObjectIdentifier::new_unwrap(oid).to_der().unwrap()]),
            tlv(4, inner),
        ])
    }

    fn pem(label: &str, bytes: &[u8]) -> String {
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----", STANDARD.encode(bytes))
    }

    #[test]
    fn rejects_source_without_encoded_material_and_decoded_garbage() {
        let java = r#"-----BEGIN PRIVATE KEY-----", "begin key marker"),
            Pair.of(expectedKeyString, "private key pem"),
            Pair.of("-----END PRIVATE KEY-----"#;
        // PEM markers around source code are not evidence of embedded key bytes.
        assert!(is_malformed(java));
        for label in [
            "PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "DSA PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ] {
            assert!(is_malformed(&pem(label, &[b'x'; 200])), "{label}");
            assert!(is_malformed(&pem(label, &[])), "{label}");
        }
        assert!(is_malformed(
            "-----BEGIN PRIVATE KEY-----\nPRIVATE_KEY\n-----END PRIVATE KEY-----"
        ));
        assert!(is_malformed("-----BEGIN PRIVATE KEY-----\nYWJjZA=\n-----END PRIVATE KEY-----"));
        assert!(!is_malformed("-----BEGIN PRIVATE KEY-----\nMAMCAQA\n-----END PRIVATE KEY-----"));
        assert!(is_malformed(
            "-----BEGIN RSA PRIVATE KEY-----\nYWJjZA==\n-----END EC PRIVATE KEY-----"
        ));
    }

    #[test]
    fn rejects_overlong_asn1_oid_arcs_above_64_bits() {
        // 11-byte base-128 arc overflows u64 and must be rejected instead of silently truncating.
        let mut overlong = vec![0x81; 10];
        overlong.push(0x01);
        assert!(!validate_oid(&overlong));
    }

    #[test]
    fn rejects_redacted_keys_and_java_marker_removal_without_hiding_material() {
        let encoded = STANDARD.encode(pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        let key = pem("PRIVATE KEY", &pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        for body in [
            r"\n<redacted>\n",
            r"\\n<REDACTED>\\n",
            "\n  <redacted>\n",
            r#"", "")
                .replace(""#,
            r#"", "" ) . replace ( ""#,
            r#"", replacement).replace(""#,
            r#"", "").unknown(""#,
        ] {
            let candidate = format!("-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----");
            assert!(is_malformed(&candidate), "{candidate}");
            assert!(is_malformed(&candidate.replace('\n', "\r\n")));
            assert!(!is_malformed(&format!("{candidate}\n{key}")));
        }

        for body in [
            format!("\n<redacted>\n{encoded}\n"),
            format!(r#"", "{encoded}").replace(""#),
            format!(r#"", "").replace("{encoded}").replace(""#),
            format!(r#"\n" + "<redacted>" + "{encoded}\n"#),
        ] {
            let candidate = format!("-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----");
            assert!(!is_malformed(&candidate), "{candidate}");
        }
    }

    #[test]
    fn rejects_ini_test_bodies_with_invalid_base64_and_impossible_der_prefixes() {
        let short = "foo\nbar\nfoobar\nbarfoo";
        let numbered = (1..=96)
            .map(|index| {
                let suffix = ["foo", "bar", "foobar", "barfoo"][(index - 1) % 4];
                format!("   {index}{suffix}\n")
            })
            .collect::<String>();
        for body in [short, numbered.as_str()] {
            let candidate =
                format!("-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----");
            assert!(is_malformed(&candidate));
            assert!(is_malformed(&candidate.replace('\n', "\r\n")));
        }
        // The same damaged representation can contain encrypted material or a
        // future encoding, neither of which is ruled out by the DER prefix.
        for label in ["FUTURE PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"] {
            assert!(!is_malformed(&format!(
                "-----BEGIN {label}-----\n{short}\n-----END {label}-----"
            )));
        }
        let encrypted = format!(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF\n\n{short}\n-----END RSA PRIVATE KEY-----"
        );
        assert!(!is_malformed(&encrypted));
    }

    #[test]
    fn numbered_lines_do_not_hide_private_key_material() {
        let encoded = STANDARD.encode(pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        for width in [8, 64] {
            let lines: Vec<_> = encoded
                .as_bytes()
                .chunks(width)
                .map(|line| std::str::from_utf8(line).unwrap())
                .collect();
            for separator in [" ", "\t"] {
                let body = lines
                    .iter()
                    .enumerate()
                    .map(|(index, line)| format!("{:6}{separator}{line}\n", index + 2))
                    .collect::<String>();
                for end_prefix in [String::new(), format!("{:6}{separator}", lines.len() + 2)] {
                    let candidate = format!(
                        "-----BEGIN PRIVATE KEY-----\n{body}{end_prefix}-----END PRIVATE KEY-----"
                    );
                    assert!(!is_malformed(&candidate), "{candidate}");
                    assert!(!is_malformed(&candidate.replace('\n', "\r\n")));
                }
            }
        }
    }

    #[test]
    fn numbered_lines_still_reject_malformed_payloads() {
        for separator in [" ", "\t"] {
            let candidate = format!(
                "-----BEGIN RSA PRIVATE KEY-----\n     2{separator}foo\n     3{separator}bar\n     4{separator}-----END RSA PRIVATE KEY-----"
            );
            assert!(is_malformed(&candidate));
            assert!(is_malformed(&candidate.replace('\n', "\r\n")));
        }
    }

    #[test]
    fn pem_wrappers_around_runtime_references_are_not_embedded_keys() {
        for body in [
            r#"\n" + privateKeyEncoded + "\n"#,
            r#"\\n"
                + privateKeyEncoded
                + "\\n"
                + ""#,
            r#"\n" + credentials.privateKeyEncoded + "\n"#,
            r#"\n" + firstPart + secondPart + "\n"#,
            r"\n' + private_key_encoded + '\n",
            r#"\n" + $privateKey + "\n"#,
            r#"\n" + loadKey() + "\n"#,
            r#"\n" + /* unknown source representation */ key + "\n"#,
            r#"\n" + key + "\n'"#,
        ] {
            let candidate = format!("-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----");
            assert!(is_malformed(&candidate), "{candidate}");
            assert!(is_malformed(&candidate.replace('\n', "\r\n")));
        }

        let encoded = STANDARD.encode(pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        for body in [
            format!(r#"\n{encoded}" + suffix + "\n"#),
            format!(r#"\n" + prefix + "{encoded}\n"#),
            format!(r#"\n" + prefix + "{encoded}" + suffix + "\n"#),
            format!(r#"\n" + "{encoded}" + "\n"#),
        ] {
            let candidate = format!("-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----");
            assert!(!is_malformed(&candidate), "{candidate}");
        }
    }

    #[test]
    fn source_without_a_payload_is_rejected_but_mixed_material_is_retained() {
        for body in [
            "${PRIVATE_KEY}",
            "${PRIVATE_KEY_CONTENTS}",
            "${PRIVATE_KEY_…}",
            "<YOUR_PRIVATE_KEY_HERE>",
            "<YOUR_PRIVATE_KEY_HERE...>",
            "<YOUR_PRIVATE_KEY_HERE…>",
        ] {
            for newline in ["\n", "\r\n", "\\n"] {
                let candidate = format!(
                    "-----BEGIN PRIVATE KEY-----{newline}{body}{newline}-----END PRIVATE KEY-----"
                );
                assert!(is_malformed(&candidate), "{body}");
            }
            // Unknown wrappers can still contain a real serialized key. Never
            // discard one just because a placeholder also appears in the body.
            let encoded = STANDARD.encode(pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
            for mixed in [format!("{body}\n{encoded}"), format!("{encoded}\n{body}")] {
                assert!(!is_malformed(&format!(
                    "-----BEGIN PRIVATE KEY-----\n{mixed}\n-----END PRIVATE KEY-----"
                )));
            }
        }
    }

    #[test]
    fn source_payload_check_uses_encoding_structure_without_a_minimum_key_size() {
        for label in [
            "PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "DSA PRIVATE KEY",
        ] {
            for body in [
                "<<payload deliberately unavailable>>".to_string(),
                "[CENSORED]".to_string(),
                r#"" + fetch_key_at_runtime() + ""#.to_string(),
                format!(r#"" + {} + ""#, "notEncodedKeyMaterial".repeat(64)),
                format!(r#"" + "{}" + ""#, STANDARD.encode([b'x'; 200])),
            ] {
                assert!(
                    is_malformed(&format!(
                        "-----BEGIN {label}-----\n{body}\n-----END {label}-----"
                    )),
                    "{label}: {body}"
                );
            }
        }

        // Valid encodings can be shorter than Ed25519 PKCS#8's 64 Base64 bytes.
        // Retain short SEC1, PKCS#1, DSA and future-algorithm PKCS#8 material.
        for bytes in [
            sequence(&[integer(1), tlv(4, &[1])]),
            rsa(false),
            sequence(&(0..=5).map(integer).collect::<Vec<_>>()),
            pkcs8("1.3.6.1.4.1.55555.1", &[1]),
        ] {
            let encoded = STANDARD.encode(bytes);
            assert!(encoded.len() < 64);
            for split in 1..4 {
                for join in ["\" + \"", "\", \""] {
                    let body = format!("\"{}{}{}\"", &encoded[..split], join, &encoded[split..]);
                    assert!(
                        !is_malformed(&format!(
                            "-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"
                        )),
                        "{body}"
                    );
                }
            }
        }
        assert!(has_plausible_payload("M \t\r\nC 4 C", KeyLabel::PrivateKey));
        assert!(!has_plausible_payload("M?C4C", KeyLabel::PrivateKey));
    }

    #[test]
    fn wrapped_identifier_runs_do_not_hide_a_following_payload() {
        let mut wrapped = "MA ".repeat(16_384);
        wrapped.push_str("_KEY");
        assert!(!has_plausible_payload(&wrapped, KeyLabel::PrivateKey));
        wrapped.push_str(" 'MIIEabcdef...'");
        assert!(has_plausible_payload(&wrapped, KeyLabel::PrivateKey));
    }

    #[test]
    fn rejects_short_tokens_identifier_stubs_ellipsis_headers_and_nested_certs() {
        // Short non-quartet armor cannot encode a minimal ASN.1 SEQUENCE.
        for candidate in [
            "-----BEGIN RSA PRIVATE KEY-----\nxxx\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----",
            // Mid-word `MPLE` / snake_case `MOCK_` are identifiers, not Base64 headers.
            "-----BEGIN PRIVATE KEY-----\nEXAMPLE_PRIVATE_KEY\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nMOCK_PRIVATE_KEY\n-----END PRIVATE KEY-----",
            // Abbreviated ASN.1 header stubs followed by an ellipsis.
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIE...\n-----END ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nMIIE...EXAMPLE...KEY\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nMIIE…\n-----END PRIVATE KEY-----",
            // Punctuation/regex stubs inside PGP and OpenSSH markers.
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n....\n-----END PGP PRIVATE KEY BLOCK-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----.*' \\\n        r'-----END PGP PRIVATE KEY BLOCK-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----",
            // Non-key PEM markers like CERTIFICATE do not exempt a bogus body.
            "-----BEGIN PRIVATE KEY-----\n2fcb195768c39e9a94cec2c2e32c59c0\n-----BEGIN CERTIFICATE-----\nfcb195768c39e9a94==\n-----END PRIVATE KEY-----",
        ] {
            assert!(is_malformed(candidate), "should reject: {candidate}");
        }

        // Longer truncated real keys and real key + certificate blocks remain findings.
        let encoded = STANDARD.encode(pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        assert!(!is_malformed(&format!(
            "-----BEGIN PRIVATE KEY-----\n{}...\n-----END PRIVATE KEY-----",
            &encoded[..24]
        )));
        assert!(!is_malformed(&format!(
            "-----BEGIN PRIVATE KEY-----\n{encoded}\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----"
        )));
        // Source-wrapped PGP material with Base64 runs remains a finding.
        assert!(!is_malformed(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\"lQOYBF123456\" + \"ABCDEF\"\n-----END PGP PRIVATE KEY BLOCK-----"
        ));
    }

    #[test]
    fn checks_pkcs1_including_multiprime_and_pkcs8_inner_keys() {
        for multi in [false, true] {
            let key = rsa(multi);
            assert!(!is_malformed(&pem("RSA PRIVATE KEY", &key)));
            for oid in ["1.2.840.113549.1.1.1", "1.2.840.113549.1.1.7", "1.2.840.113549.1.1.10"] {
                assert!(!is_malformed(&pem("PRIVATE KEY", &pkcs8(oid, &key))));
                assert!(is_malformed(&pem("PRIVATE KEY", &pkcs8(oid, b"not an RSA key"))));
            }
            let mut trailing = key.clone();
            trailing.push(0);
            assert!(is_malformed(&pem("RSA PRIVATE KEY", &trailing)));
            assert!(is_malformed(&pem("RSA PRIVATE KEY", &key[..key.len() - 1])));
        }
        assert!(is_malformed(&pem("RSA PRIVATE KEY", &sequence(&[integer(0), integer(1)]))));
    }

    #[test]
    fn ber_encoded_keys_are_not_rejected_by_der_only_checks() {
        for (label, key) in [
            ("RSA PRIVATE KEY", rsa(false)),
            ("PRIVATE KEY", pkcs8("1.3.101.112", &tlv(4, &[0x35; 32]))),
        ] {
            let body = AnyRef::from_der(&key).unwrap().value().to_vec();
            assert!(body.len() < 128);
            let indefinite = [vec![0x30, 0x80], body.clone(), vec![0, 0]].concat();
            let long_length = [vec![0x30, 0x82, 0, body.len() as u8], body].concat();
            for ber in [indefinite, long_length] {
                assert!(non_der_ber(&ber));
                assert!(!is_malformed(&pem(label, &ber)), "{label}");
                if label == "RSA PRIVATE KEY" {
                    assert!(!is_malformed(&pem(
                        "PRIVATE KEY",
                        &pkcs8("1.2.840.113549.1.1.1", &ber)
                    )));
                }
                assert!(is_malformed(&pem(label, &ber[..ber.len() - 1])));
            }
        }
        let algorithm = [
            vec![0x30, 0x80],
            ObjectIdentifier::new_unwrap("1.3.101.112").to_der().unwrap(),
            vec![0, 0],
        ]
        .concat();
        let nested = sequence(&[integer(0), algorithm, tlv(4, &tlv(4, &[0x35; 32]))]);
        assert!(!is_malformed(&pem("PRIVATE KEY", &nested)));
        // An indefinite-length primitive is not valid BER framing.
        assert!(!non_der_ber(&[0x30, 0x80, 4, 0x80, 0, 0, 0, 0]));
    }

    #[test]
    fn rfc8410_private_octets_accept_ber_lengths_and_constructed_strings() {
        for (oid, len) in
            [("1.3.101.110", 32), ("1.3.101.111", 56), ("1.3.101.112", 32), ("1.3.101.113", 57)]
        {
            let scalar = vec![0x35; len];
            let chunks = [tlv(4, &scalar[..16]), tlv(4, &scalar[16..])].concat();
            for inner in [
                [vec![4, 0x81, len as u8], scalar.clone()].concat(),
                tlv(0x24, &chunks),
                [vec![0x24, 0x80], chunks, vec![0, 0]].concat(),
            ] {
                assert!(non_der_ber(&inner), "{oid}");
                let key = pkcs8(oid, &inner);
                assert!(!is_malformed(&pem("PRIVATE KEY", &key)), "{oid}");
                assert!(!is_malformed(&pem("RSA PRIVATE KEY", &key)), "{oid}");
                assert!(is_malformed(&pem("PRIVATE KEY", &pkcs8(oid, &inner[..inner.len() - 1]))));
            }
        }
    }

    #[test]
    fn checks_sec1_and_dsa_without_a_curve_allowlist() {
        let curve = ObjectIdentifier::new_unwrap("1.3.132.0.10").to_der().unwrap();
        let explicit = sequence(&[
            integer(1),
            sequence(&[
                ObjectIdentifier::new_unwrap("1.2.840.10045.1.1").to_der().unwrap(),
                integer(23),
            ]),
            sequence(&[tlv(4, &[1]), tlv(4, &[2])]),
            tlv(4, &[4, 3, 5]),
            integer(7),
            integer(1),
        ]);
        for parameters in [None, Some(curve), Some(explicit), Some(vec![5, 0])] {
            for public in [false, true] {
                let key = ec(parameters.clone(), public);
                assert!(!is_malformed(&pem("EC PRIVATE KEY", &key)));
                assert!(!is_malformed(&pem("PRIVATE KEY", &pkcs8("1.2.840.10045.2.1", &key))));
            }
        }
        let dsa =
            sequence(&[integer(0), integer(1), integer(2), integer(3), integer(4), integer(5)]);
        assert!(!is_malformed(&pem("DSA PRIVATE KEY", &dsa)));
        assert!(!is_malformed(&pem("PRIVATE KEY", &pkcs8("1.2.840.10040.4.1", &integer(5)))));
        for (label, bytes) in [
            ("EC PRIVATE KEY", sequence(&[integer(0), tlv(4, &[1; 32])])),
            ("EC PRIVATE KEY", sequence(&[integer(1), tlv(4, &[])])),
            ("EC PRIVATE KEY", sequence(&[integer(1), tlv(4, &[1; 32]), tlv(0xa1, &integer(0))])),
            ("EC PRIVATE KEY", ec(Some(sequence(&[integer(1), integer(2)])), false)),
            ("DSA PRIVATE KEY", sequence(&[integer(0), integer(1)])),
        ] {
            assert!(is_malformed(&pem(label, &bytes)), "{label}");
        }
    }

    #[test]
    fn checks_rfc8410_nested_octets_and_preserves_unknown_algorithms() {
        for (oid, len) in
            [("1.3.101.110", 32), ("1.3.101.111", 56), ("1.3.101.112", 32), ("1.3.101.113", 57)]
        {
            assert!(!is_malformed(&pem("PRIVATE KEY", &pkcs8(oid, &tlv(4, &vec![0x35; len])))));
            for inner in [
                vec![0x35; len],
                tlv(4, &vec![0x35; len - 1]),
                tlv(4, &vec![0x35; len + 1]),
                tlv(4, &[]),
            ] {
                assert!(is_malformed(&pem("PRIVATE KEY", &pkcs8(oid, &inner))), "{oid}");
            }
        }
        assert!(!is_malformed(&pem("PRIVATE KEY", &pkcs8("1.3.6.1.4.1.55555.1", &[0x35; 48]))));
        assert!(is_malformed(&pem("PRIVATE KEY", &pkcs8("1.3.6.1.4.1.55555.1", &[]))));
        assert!(!is_malformed(&pem("FUTURE PRIVATE KEY", b"opaque future key encoding")));
    }

    #[test]
    fn checks_der_lengths_tags_versions_and_nested_parameters() {
        let oid = ObjectIdentifier::new_unwrap("1.3.101.112").to_der().unwrap();
        let inner = tlv(4, &tlv(4, &[0x35; 32]));
        for fields in [
            vec![integer(2), sequence(std::slice::from_ref(&oid)), inner.clone()],
            vec![integer(0), integer(1), inner.clone()],
            vec![integer(0), sequence(&[oid.clone(), vec![5, 1, 0]]), inner.clone()],
            vec![integer(0), sequence(&[oid.clone(), vec![0x30, 2, 4, 5]]), inner.clone()],
            vec![integer(0), sequence(std::slice::from_ref(&oid)), tlv(3, &[0, 1, 2, 3])],
        ] {
            assert!(is_malformed(&pem("PRIVATE KEY", &sequence(&fields))));
        }
        // RFC5958 OneAsymmetricKey with an optional public key and attributes.
        let public = tlv(0x81, &[vec![0], vec![0x47; 32]].concat());
        let key = sequence(&[
            integer(1),
            sequence(std::slice::from_ref(&oid)),
            inner.clone(),
            tlv(0xa0, &[]),
            public,
        ]);
        assert!(!is_malformed(&pem("PRIVATE KEY", &key)));
        let wrong_version = sequence(&[integer(1), sequence(&[oid]), inner]);
        assert!(is_malformed(&pem("PRIVATE KEY", &wrong_version)));
        // Well-formed but deeply nested future parameters hit the work budget.
        let mut nested = integer(0);
        for _ in 0..30 {
            nested = sequence(&[nested]);
        }
        let algorithm = sequence(&[
            ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1").to_der().unwrap(),
            nested,
        ]);
        assert!(!is_malformed(&pem(
            "PRIVATE KEY",
            &sequence(&[integer(0), algorithm, tlv(4, &[1])])
        )));
    }

    #[test]
    fn retains_encrypted_pkcs8_and_traditional_pem_without_decryption() {
        let kdf = sequence(&[
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12").to_der().unwrap(),
            sequence(&[tlv(4, &[0x35; 16]), integer(10)]),
        ]);
        let cipher = sequence(&[
            ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42").to_der().unwrap(),
            tlv(4, &[0x47; 16]),
        ]);
        let algorithm = sequence(&[
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13").to_der().unwrap(),
            sequence(&[kdf.clone(), cipher.clone()]),
        ]);
        assert!(!is_malformed(&pem(
            "ENCRYPTED PRIVATE KEY",
            &sequence(&[algorithm.clone(), tlv(4, &[0x35; 64])])
        )));
        assert!(is_malformed(&pem(
            "ENCRYPTED PRIVATE KEY",
            &sequence(&[algorithm.clone(), tlv(4, &[])])
        )));
        assert!(is_malformed(&pem("ENCRYPTED PRIVATE KEY", &sequence(&[algorithm]))));
        for parameters in
            [sequence(&[integer(1)]), sequence(&[kdf]), sequence(&[integer(1), cipher])]
        {
            let algorithm = sequence(&[
                ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13").to_der().unwrap(),
                parameters,
            ]);
            assert!(is_malformed(&pem(
                "ENCRYPTED PRIVATE KEY",
                &sequence(&[algorithm, tlv(4, &[0x35; 64])])
            )));
        }
        // Unsupported encryption/KDF schemes are not evidence of invalidity.
        let unknown = sequence(&[
            ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1").to_der().unwrap(),
            integer(1),
        ]);
        assert!(!is_malformed(&pem(
            "ENCRYPTED PRIVATE KEY",
            &sequence(&[unknown, tlv(4, &[0x35; 64])])
        )));
        for label in ["RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"] {
            let encrypted = pem(label, &[0x35; 64]).replacen(
                '\n',
                "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF\n\n",
                1,
            );
            assert!(!is_malformed(&encrypted));
            assert!(!is_malformed(&encrypted.replace("Proc-Type: 4,ENCRYPTED\n", "")));
            assert!(!is_malformed(&encrypted.replace("0123456789ABCDEF", "not an IV")));
        }
    }

    #[test]
    fn rejects_traditional_encrypted_pem_with_only_an_ellipsis_payload() {
        for label in ["RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"] {
            for ellipsis in ["...", "[...]", "…", "[…]"] {
                let pem = format!(
                    "-----BEGIN {label}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,8FBC260D17A943E255E1402DD7F39A21\n\n{ellipsis}\n-----END {label}-----"
                );
                assert!(is_malformed(&pem));
                assert!(is_malformed(&pem.replace('\n', "\n * ")));
                assert!(!is_malformed(&pem.replace(ellipsis, &format!("AQIDBA==\n{ellipsis}"))));
                assert!(!is_malformed(&pem.replace(ellipsis, &format!("{ellipsis}\nAQIDBA=="))));
            }
        }
    }

    #[test]
    fn unknown_armor_metadata_does_not_invalidate_der_keys() {
        let encryption = sequence(&[
            sequence(&[ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1").to_der().unwrap()]),
            tlv(4, &[0x35; 64]),
        ]);
        for (label, bytes) in [
            ("PRIVATE KEY", pkcs8("1.2.840.113549.1.1.1", &rsa(false))),
            ("ENCRYPTED PRIVATE KEY", encryption),
            ("RSA PRIVATE KEY", rsa(false)),
            ("EC PRIVATE KEY", ec(None, false)),
            ("DSA PRIVATE KEY", sequence(&(0..=5).map(integer).collect::<Vec<_>>())),
        ] {
            let key = pem(label, &bytes);
            assert!(!is_malformed(&key), "{label}");
            let with_comment = key.replacen('\n', "\nComment: generated by another tool\n\n", 1);
            assert!(!is_malformed(&with_comment), "{label}");
        }
    }

    #[test]
    fn checks_common_kdf_parameter_schemas_without_executing_them() {
        for (oid, parameters) in [
            ("1.2.840.113549.1.5.12", sequence(&[tlv(4, &[0x35; 8]), integer(10)])),
            (
                "1.2.840.113549.1.5.12",
                sequence(&[
                    tlv(4, &[0x35; 8]),
                    integer(10),
                    integer(32),
                    sequence(&[
                        ObjectIdentifier::new_unwrap("1.2.840.113549.2.9").to_der().unwrap(),
                        vec![5, 0],
                    ]),
                ]),
            ),
            (
                "1.3.6.1.4.1.11591.4.11",
                sequence(&[tlv(4, &[0x35; 8]), integer(16), integer(8), integer(1), integer(32)]),
            ),
        ] {
            let oid_bytes = ObjectIdentifier::new_unwrap(oid);
            let algorithm = AlgorithmIdentifier {
                oid: &oid_bytes.0,
                parameters: Some(AnyRef::from_der(&parameters).unwrap()),
            };
            assert!(kdf_parameters(algorithm).is_ok());
            let bad = sequence(&[tlv(4, &[0x35; 8])]);
            assert!(
                kdf_parameters(AlgorithmIdentifier {
                    parameters: Some(AnyRef::from_der(&bad).unwrap()),
                    ..algorithm
                })
                .is_err()
            );
        }
    }

    #[test]
    fn source_representations_and_line_wrapping_do_not_lose_keys() {
        let key = pem("PRIVATE KEY", &pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        let lowercase_labels = key
            .replace("BEGIN PRIVATE KEY", "begin private key")
            .replace("END PRIVATE KEY", "end private key");
        for representation in [
            key.clone(),
            key.replace('\n', "\r\n"),
            key.replace('\n', "\\n"),
            key.replace('\n', "\\r\\n"),
            key.replace('\n', "\\\\n"),
            key.replace('\n', "\\n\" +\n    \""),
            key.replace('\n', "\\n\"\n    \""),
            key.replace('\n', "\\n' +\n    '"),
            key.replace('\n', "\n# "),
            key.replace('\n', "\n// "),
            key.replace('\n', "\n * "),
            key.replace('\n', "\n> "),
            key.replace('\n', "\n+"),
            key.replace('\n', "\n; "),
            key.replace('\n', "\",\n\""),
            key.replace('\n', "&#xA;"),
            key.replace('\n', "\\n\" + b\""),
            lowercase_labels,
        ] {
            assert!(!is_malformed(&representation));
        }
        let encoded = STANDARD.encode(pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        let wrapped = encoded
            .as_bytes()
            .chunks(8)
            .map(|s| std::str::from_utf8(s).unwrap())
            .collect::<Vec<_>>()
            .join(" \t\r\n");
        assert!(!is_malformed(&format!(
            "-----BEGIN PRIVATE KEY-----\n{wrapped}\n-----END PRIVATE KEY-----"
        )));
        assert!(!is_malformed("-----BEGIN PRIVATE KEY-----\npartial leak"));
        assert!(!is_malformed(&format!(
            "-----BEGIN PRIVATE KEY-----{}-----END PRIVATE KEY-----",
            "x".repeat(MAX_CANDIDATE_BYTES)
        )));
    }

    #[test]
    fn stub_markers_and_partial_diff_prefixes_do_not_hide_keys() {
        let key = pem("PRIVATE KEY", &pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        for label in ["RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            assert!(!is_malformed(&format!("-----BEGIN {label}-----\n{key}")));
        }
        let encoded = STANDARD.encode(pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])));
        let lines: Vec<_> =
            encoded.as_bytes().chunks(8).map(|line| std::str::from_utf8(line).unwrap()).collect();
        for changed in [vec![0], vec![0, 1, 2, 3], vec![0, 2, 4, 6], vec![4, 5, 6, 7]] {
            let body =
                lines
                    .iter()
                    .enumerate()
                    .map(|(index, line)| {
                        if changed.contains(&index) { format!("+{line}") } else { line.to_string() }
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
            let candidate =
                format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----");
            if changed.len() == 4 {
                // Four added '+' characters still form valid Base64, but its
                // decoded container fails. This must exercise the repair path.
                assert!(malformed_container(&KeyEnvelopeIter::new(&candidate).next().unwrap()));
            }
            assert!(!is_malformed(&candidate));
        }
    }

    #[test]
    fn der_key_material_survives_misleading_pem_labels() {
        for bytes in [
            rsa(false),
            pkcs8("1.2.840.113549.1.1.1", &rsa(false)),
            ec(None, false),
            sequence(&(0..=5).map(integer).collect::<Vec<_>>()),
        ] {
            for label in [
                "PRIVATE KEY",
                "ENCRYPTED PRIVATE KEY",
                "RSA PRIVATE KEY",
                "EC PRIVATE KEY",
                "DSA PRIVATE KEY",
            ] {
                assert!(!is_malformed(&pem(label, &bytes)), "{label}");
            }
        }
    }

    #[test]
    fn adjacent_placeholders_are_filtered_without_hiding_any_real_or_partial_key() {
        let placeholder = "-----BEGIN PRIVATE KEY-----\nPRIVATE_KEY\n-----END PRIVATE KEY-----";
        assert!(is_malformed(&format!("{placeholder}\n{placeholder}")));
        let key = pem("RSA PRIVATE KEY", &rsa(false));
        assert!(!is_malformed(&format!("{placeholder}\n{key}")));
        assert!(!is_malformed(&format!("{key}\n{placeholder}")));
        assert!(!is_malformed(&format!("{placeholder}\n-----BEGIN PRIVATE KEY-----\npartial")));
    }

    fn ssh_string(bytes: &[u8]) -> Vec<u8> {
        [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
    }

    fn ssh_container(
        cipher: &[u8],
        kdf: &[u8],
        options: &[u8],
        public: &[u8],
        private: &[u8],
    ) -> Vec<u8> {
        [
            b"openssh-key-v1\0".to_vec(),
            ssh_string(cipher),
            ssh_string(kdf),
            ssh_string(options),
            1_u32.to_be_bytes().to_vec(),
            ssh_string(public),
            ssh_string(private),
        ]
        .concat()
    }

    fn ssh_public(algorithm: &[u8], fields: &[Vec<u8>]) -> Vec<u8> {
        [ssh_string(algorithm), fields.iter().flat_map(|f| ssh_string(f)).collect()].concat()
    }

    fn ssh_private(algorithm: &[u8], fields: &[Vec<u8>]) -> Vec<u8> {
        let mut private = [
            0x12345678_u32.to_be_bytes().repeat(2),
            ssh_public(algorithm, fields),
            ssh_string(b"synthetic"),
        ]
        .concat();
        let padding = (8 - private.len() % 8) % 8;
        private.extend((1..=padding).map(|n| n as u8));
        private
    }

    #[test]
    fn checks_openssh_records_checkints_field_sizes_padding_and_aead() {
        for (algorithm, public_fields, private_fields) in [
            (&b"ssh-ed25519"[..], vec![vec![0x35; 32]], vec![vec![0x35; 32], vec![0x47; 64]]),
            (
                b"ssh-rsa",
                vec![vec![3], vec![5]],
                vec![vec![5], vec![3], vec![7], vec![11], vec![13], vec![17]],
            ),
            (b"ssh-dss", vec![vec![3]; 4], vec![vec![3]; 5]),
            (
                b"ecdsa-sha2-nistp256",
                vec![b"nistp256".to_vec(), vec![4; 65]],
                vec![b"nistp256".to_vec(), vec![4; 65], vec![0x35; 32]],
            ),
        ] {
            let public = ssh_public(algorithm, &public_fields);
            let private = ssh_private(algorithm, &private_fields);
            let container = ssh_container(b"none", b"none", b"", &public, &private);
            assert!(!is_malformed(&pem("OPENSSH PRIVATE KEY", &container)));
            let mut bad = private.clone();
            bad[0] ^= 1;
            assert!(is_malformed(&pem(
                "OPENSSH PRIVATE KEY",
                &ssh_container(b"none", b"none", b"", &public, &bad)
            )));
            let mut bad = private.clone();
            bad.extend([0; 8]);
            assert!(is_malformed(&pem(
                "OPENSSH PRIVATE KEY",
                &ssh_container(b"none", b"none", b"", &public, &bad)
            )));
            assert!(is_malformed(&pem("OPENSSH PRIVATE KEY", &container[..container.len() - 1])));
            let options = [ssh_string(&[0x35; 16]), 16_u32.to_be_bytes().to_vec()].concat();
            assert!(!is_malformed(&pem(
                "OPENSSH PRIVATE KEY",
                &ssh_container(b"aes256-ctr", b"bcrypt", &options, &public, &[0x35; 64])
            )));
            let mut aead =
                ssh_container(b"aes256-gcm@openssh.com", b"bcrypt", &options, &public, &[0x35; 64]);
            assert!(is_malformed(&pem("OPENSSH PRIVATE KEY", &aead)));
            aead.extend([0x47; 16]);
            assert!(!is_malformed(&pem("OPENSSH PRIVATE KEY", &aead)));
        }
        let public = ssh_public(b"ssh-ed25519", &[vec![0x35; 32]]);
        let private = ssh_private(b"ssh-ed25519", &[vec![0x35; 32], vec![0x47; 63]]);
        assert!(is_malformed(&pem(
            "OPENSSH PRIVATE KEY",
            &ssh_container(b"none", b"none", b"", &public, &private)
        )));
        let public = ssh_public(b"sk-future@openssh.com", &[vec![0x35; 32]]);
        let private = ssh_private(b"sk-future@openssh.com", &[vec![0x47; 64]]);
        assert!(!is_malformed(&pem(
            "OPENSSH PRIVATE KEY",
            &ssh_container(b"none", b"none", b"", &public, &private)
        )));
    }

    fn pgp_secret() -> Vec<u8> {
        let mut packet = vec![4, 0, 0, 0, 0, 1]; // v4 RSA
        packet.extend([0, 2, 3].repeat(2)); // public MPIs
        packet.push(0); // unencrypted
        let secret = [0, 2, 3].repeat(4);
        let checksum = secret.iter().map(|b| u16::from(*b)).sum::<u16>();
        packet.extend(secret);
        packet.extend(checksum.to_be_bytes());
        packet
    }

    #[test]
    fn checks_openpgp_packet_framing_secret_material_and_armor_checksum() {
        let packet = pgp_secret();
        let new = [&[0xc5, packet.len() as u8][..], &packet].concat();
        let old = [&[0x94, packet.len() as u8][..], &packet].concat();
        let partial =
            [&[0xc5, 0xe4][..], &packet[..16], &[(packet.len() - 16) as u8], &packet[16..]]
                .concat();
        for bytes in [new.clone(), old, partial] {
            let armored = pem("PGP PRIVATE KEY BLOCK", &bytes);
            assert!(!is_malformed(&armored));
            let checksum = crc24(&bytes).to_be_bytes();
            let checksummed = armored.replace(
                "\n-----END",
                &format!("\n={}\n-----END", STANDARD.encode(&checksum[1..])),
            );
            assert!(!is_malformed(&checksummed));
            assert!(is_malformed(&checksummed.replace(&STANDARD.encode(&checksum[1..]), "AAAA")));
            let header = armored.replacen(
                '\n',
                "\nVersion: synthetic fixture\nComment: not a real key\n\n",
                1,
            );
            assert!(!is_malformed(&header));
        }
        let mut bad_secret = new.clone();
        *bad_secret.last_mut().unwrap() ^= 1;
        for bytes in [
            new[..new.len() - 1].to_vec(),
            vec![0xc5, 0xff, 0xff, 0xff, 0xff, 0xff],
            bad_secret,
            [&[0xc6, packet.len() as u8][..], &packet].concat(),
            vec![0xc5, 8, 4, 0, 0, 0, 0, 1, 0, 8],
        ] {
            assert!(is_malformed(&pem("PGP PRIVATE KEY BLOCK", &bytes)));
        }
        assert!(!is_malformed(&pem("PGP PRIVATE KEY BLOCK", &[0xc5, 8, 6, 0, 0, 0, 0, 99, 1, 2])));
        assert_eq!(crc24(b"123456789"), 0x21cf02);
    }

    #[test]
    fn pgp_mpi_bit_padding_is_not_proof_that_key_material_is_invalid() {
        for bits in [1, 8] {
            let mut packet = pgp_secret();
            for offset in [7, 10, 14, 17, 20, 23] {
                packet[offset] = bits;
            }
            let checksum: u16 = packet[13..25].iter().map(|byte| u16::from(*byte)).sum();
            packet[25..].copy_from_slice(&checksum.to_be_bytes());
            let bytes = [vec![0xc5, packet.len() as u8], packet].concat();
            assert!(!is_malformed(&pem("PGP PRIVATE KEY BLOCK", &bytes)));
        }
        let mut truncated = pgp_secret();
        truncated[6..8].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(is_malformed(&pem(
            "PGP PRIVATE KEY BLOCK",
            &[vec![0xc5, truncated.len() as u8], truncated,].concat()
        )));
    }

    #[test]
    fn retains_legacy_and_encrypted_pgp_algorithms_and_secret_subkeys() {
        for algorithm in [1, 2, 3, 16, 17, 18, 19, 20, 22] {
            let public_mpis = match algorithm {
                1..=3 => 2,
                16 | 20 => 3,
                17 => 4,
                _ => 1,
            };
            let mut packet = vec![4, 0, 0, 0, 0, algorithm];
            if matches!(algorithm, 18 | 19 | 22) {
                packet.extend([3, 0x2b, 6, 1]);
            } // synthetic curve OID
            packet.extend([0, 2, 3].repeat(public_mpis));
            if algorithm == 18 {
                packet.extend([3, 1, 8, 9]);
            } // ECDH KDF
            packet.extend([254, 9, 3, 8]); // opaque encrypted secret fields
            for tag in [5, 7] {
                let bytes = [&[0xc0 | tag, packet.len() as u8][..], &packet].concat();
                assert!(!is_malformed(&pem("PGP PRIVATE KEY BLOCK", &bytes)));
            }
        }
        for version in [2, 3] {
            let mut packet = pgp_secret();
            packet[0] = version;
            packet.splice(5..5, [0, 0]); // v2/v3 validity period
            assert!(!is_malformed(&pem(
                "PGP PRIVATE KEY BLOCK",
                &[vec![0x94, packet.len() as u8], packet].concat()
            )));
        }
    }

    fn der_string(tag: u8, s: &str) -> Vec<u8> {
        tlv(tag, s.as_bytes())
    }

    fn rdn(oid: &str, value: &str) -> Vec<u8> {
        tlv(
            0x31,
            &sequence(&[
                ObjectIdentifier::new_unwrap(oid).to_der().unwrap(),
                der_string(0x0c, value),
            ]),
        )
    }

    fn rsa_spki(n: u8, e: u8) -> Vec<u8> {
        let rsa_pub = sequence(&[integer(n), integer(e)]);
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(&rsa_pub);
        sequence(&[
            sequence(&[ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1").to_der().unwrap()]),
            tlv(3, &bit_string),
        ])
    }

    fn ec_spki(pub_bytes: &[u8]) -> Vec<u8> {
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(pub_bytes);
        sequence(&[
            sequence(&[
                ObjectIdentifier::new_unwrap("1.2.840.10045.2.1").to_der().unwrap(),
                ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7").to_der().unwrap(),
            ]),
            tlv(3, &bit_string),
        ])
    }

    fn build_x509_cert(
        subject_rdns: &[(&str, &str)],
        not_before: (&str, u8),
        not_after: (&str, u8),
        spki: Vec<u8>,
        san_dns: &[&str],
        san_ips: &[&[u8]],
        is_ca: bool,
    ) -> Vec<u8> {
        let subject = sequence(&subject_rdns.iter().map(|(o, v)| rdn(o, v)).collect::<Vec<_>>());
        let validity = sequence(&[
            der_string(not_before.1, not_before.0),
            der_string(not_after.1, not_after.0),
        ]);
        let mut exts = Vec::new();
        if !san_dns.is_empty() || !san_ips.is_empty() {
            let mut names = Vec::new();
            for dns in san_dns {
                names.push(tlv(0x82, dns.as_bytes()));
            }
            for ip in san_ips {
                names.push(tlv(0x87, ip));
            }
            exts.push(sequence(&[
                ObjectIdentifier::new_unwrap("2.5.29.17").to_der().unwrap(),
                tlv(4, &sequence(&names)),
            ]));
        }
        if is_ca {
            exts.push(sequence(&[
                ObjectIdentifier::new_unwrap("2.5.29.19").to_der().unwrap(),
                tlv(4, &sequence(&[vec![0x01, 0x01, 0xff]])),
            ]));
        }
        let mut tbs_fields = vec![
            tlv(0xa0, &integer(2)),
            integer(1),
            sequence(&[ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11").to_der().unwrap()]),
            subject.clone(),
            validity,
            subject,
            spki,
        ];
        if !exts.is_empty() {
            tbs_fields.push(tlv(0xa3, &sequence(&exts)));
        }
        let tbs = sequence(&tbs_fields);
        sequence(&[
            tbs,
            sequence(&[ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11").to_der().unwrap()]),
            tlv(3, &[0, 0xde, 0xad, 0xbe, 0xef]),
        ])
    }

    #[test]
    fn rejects_nested_begin_prose_and_periodic_filler_without_hiding_real_keys() {
        // Markdown prose spanning a truncated BEGIN header and a following placeholder PEM.
        let doc_prose = "-----BEGIN RSA PRIVATE KEY-----\n\
Copy your private key here and save it.\n\
Then verify the output:\n\
-----BEGIN RSA PRIVATE KEY-----\n\
PRIVATE_KEY\n\
-----END RSA PRIVATE KEY-----";
        assert!(is_malformed(doc_prose));

        // Nested BEGIN prose where the inner PEM IS a valid key must still be retained.
        let real_key = pem("RSA PRIVATE KEY", &rsa(false));
        let doc_with_real_inner = format!("-----BEGIN RSA PRIVATE KEY-----\nExample:\n{real_key}");
        assert!(!is_malformed(&doc_with_real_inner));

        // Periodic repeated-motif filler body (e.g. `Yd8` repeated 13 times, undecodable length).
        let filler = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
            "Yd8".repeat(13)
        );
        assert!(is_malformed(&filler));

        // Non-periodic truncated real prefix remains retained.
        let encoded = STANDARD.encode(rsa(false));
        assert!(!is_malformed(&format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}...\n-----END RSA PRIVATE KEY-----",
            &encoded[..24]
        )));
    }

    #[test]
    fn test_private_key_detects_openpgp_rfc2606_uids_and_keeps_real_domains() {
        let packet = pgp_secret();
        let make_pgp = |uids: &[&str]| {
            let mut bytes = [&[0xc5, packet.len() as u8][..], &packet].concat();
            for uid in uids {
                bytes.push(0xc0 | 13);
                bytes.push(uid.len() as u8);
                bytes.extend_from_slice(uid.as_bytes());
            }
            pem("PGP PRIVATE KEY BLOCK", &bytes)
        };

        let sample = make_pgp(&["Alice Example <alice@example.com>"]);
        assert!(!is_malformed(&sample));
        assert!(is_test_private_key(&sample, &sample));

        let real = make_pgp(&["Release Signing <release@acme-corp.io>"]);
        assert!(!is_malformed(&real));
        assert!(!is_test_private_key(&real, &real));

        // Mixed example + real domain UIDs must be retained.
        let mixed = make_pgp(&["Alice <alice@example.com>", "Prod Signer <ops@acme-corp.io>"]);
        assert!(!is_test_private_key(&mixed, &mixed));
    }

    #[test]
    fn test_private_key_pairs_x509_certs_and_protects_real_public_identities() {
        let rsa_pem = pem("RSA PRIVATE KEY", &rsa(false));
        let ec_pem = pem("EC PRIVATE KEY", &ec(None, true));

        // Matching RSA key + OpenSSL default dummy organization -> filtered as test key.
        let dummy_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                rsa_spki(1, 2),
                &["localhost"],
                &[&[127, 0, 0, 1]],
                false,
            ),
        );
        let bundle = format!("{rsa_pem}\n{dummy_cert}\n");
        assert!(is_test_private_key(&rsa_pem, &bundle));

        // Matching EC key + RFC 2606 `.test` SAN -> filtered as test key.
        let ec_test_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "service.test")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                ec_spki(&[4, 1, 2, 3]),
                &["api.example.com"],
                &[],
                false,
            ),
        );
        let ec_bundle = format!("{ec_pem}\n{ec_test_cert}\n");
        assert!(is_test_private_key(&ec_pem, &ec_bundle));

        // Real public domain or public IP alongside test metadata -> MUST NOT be filtered.
        let real_domain_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "prod.acme.com")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                rsa_spki(1, 2),
                &["prod.acme.com"],
                &[],
                false,
            ),
        );
        assert!(!is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{real_domain_cert}\n")));

        let public_ip_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                rsa_spki(1, 2),
                &[],
                &[&[8, 8, 8, 8]],
                false,
            ),
        );
        assert!(!is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{public_ip_cert}\n")));

        // Mismatched public key in the certificate -> MUST NOT be filtered.
        let mismatched_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                rsa_spki(9, 2),
                &["localhost"],
                &[],
                false,
            ),
        );
        assert!(!is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{mismatched_cert}\n")));

        // Encrypted traditional PEM keys fail closed even inside a pure key+cert bundle.
        let encrypted_rsa = pem("RSA PRIVATE KEY", &[0x35; 64]).replacen(
            '\n',
            "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF\n\n",
            1,
        );
        assert!(!is_test_private_key(&encrypted_rsa, &format!("{encrypted_rsa}\n{dummy_cert}\n")));
        assert!(!is_test_private_key(
            &encrypted_rsa,
            &format!("const KEY = `\n{encrypted_rsa}`;\nconst CERT = `\n{dummy_cert}`;\n")
        ));

        // Multi-cert bundle containing a test cert AND a production cert for the
        // same key MUST NOT be suppressed.
        let prod_same_key_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "prod.acme.com")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                rsa_spki(1, 2),
                &["prod.acme.com"],
                &[],
                false,
            ),
        );
        assert!(!is_test_private_key(
            &rsa_pem,
            &format!("{rsa_pem}\n{dummy_cert}\n{prod_same_key_cert}\n")
        ));

        // Lowercase PEM markers and OpenSSL TRUSTED CERTIFICATE with trailing CertAux.
        let lowercase_cert = dummy_cert
            .replace("BEGIN CERTIFICATE", "begin certificate")
            .replace("END CERTIFICATE", "end certificate");
        assert!(is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{lowercase_cert}\n")));

        let mut trusted_der = build_x509_cert(
            &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
            ("200101000000Z", 0x17),
            ("300101000000Z", 0x17),
            rsa_spki(1, 2),
            &["localhost"],
            &[],
            false,
        );
        // Append an OpenSSL CertAux SEQUENCE { alias UTF8String "test-aux" }.
        trusted_der.extend_from_slice(&sequence(&[der_string(0x0c, "test-aux")]));
        let trusted_cert = pem("TRUSTED CERTIFICATE", &trusted_der);
        assert!(is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{trusted_cert}\n")));
    }

    #[test]
    fn test_private_key_derives_ed25519_x25519_and_ec_public_keys_when_omitted() {
        // PKCS#8 v0 Ed25519 (no [1] publicKey) -> derive public key and pair strictly.
        let ed_seed = [0x11u8; 32];
        let ed_pkcs8 = pkcs8("1.3.101.112", &tlv(4, &ed_seed));
        let ed_pem = pem("PRIVATE KEY", &ed_pkcs8);
        let ed_pub = signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&ed_pkcs8)
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec();
        let make_raw_spki = |oid: &str, pub_bytes: &[u8]| {
            let mut bits = vec![0u8];
            bits.extend_from_slice(pub_bytes);
            sequence(&[
                sequence(&[ObjectIdentifier::new_unwrap(oid).to_der().unwrap()]),
                tlv(3, &bits),
            ])
        };
        let ed_cert_match = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                make_raw_spki("1.3.101.112", &ed_pub),
                &["localhost"],
                &[],
                false,
            ),
        );
        let mut wrong_ed_pub = ed_pub.clone();
        wrong_ed_pub[0] ^= 0xff;
        let ed_cert_mismatch = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                make_raw_spki("1.3.101.112", &wrong_ed_pub),
                &["localhost"],
                &[],
                false,
            ),
        );
        assert!(is_test_private_key(&ed_pem, &format!("{ed_pem}\n{ed_cert_match}\n")));
        assert!(!is_test_private_key(&ed_pem, &format!("{ed_pem}\n{ed_cert_mismatch}\n")));

        // PKCS#8 v0 X25519 (no [1] publicKey) -> derive public key and pair strictly.
        let x_seed = [0x22u8; 32];
        let x_pkcs8 = pkcs8("1.3.101.110", &tlv(4, &x_seed));
        let x_pem = pem("PRIVATE KEY", &x_pkcs8);
        let x_pub = agreement::PrivateKey::from_private_key(&agreement::X25519, &x_seed)
            .unwrap()
            .compute_public_key()
            .unwrap()
            .as_ref()
            .to_vec();
        let x_cert_match = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                make_raw_spki("1.3.101.110", &x_pub),
                &["localhost"],
                &[],
                false,
            ),
        );
        assert!(is_test_private_key(&x_pem, &format!("{x_pem}\n{x_cert_match}\n")));

        // SEC1 P-256 EC key without [1] publicKey -> derive public key and pair strictly.
        let p256_scalar = [0x35u8; 32];
        let p256_oid = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7").to_der().unwrap();
        let sec1_no_pub = ec(Some(p256_oid.clone()), false);
        let sec1_pem = pem("EC PRIVATE KEY", &sec1_no_pub);
        let p256_pub = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, &p256_scalar)
            .unwrap()
            .compute_public_key()
            .unwrap()
            .as_ref()
            .to_vec();
        let ec_cert_match = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                ec_spki(&p256_pub),
                &["localhost"],
                &[],
                false,
            ),
        );
        let ec_cert_mismatch = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                ec_spki(&[4, 9, 9, 9]),
                &["localhost"],
                &[],
                false,
            ),
        );
        assert!(is_test_private_key(&sec1_pem, &format!("{sec1_pem}\n{ec_cert_match}\n")));
        assert!(!is_test_private_key(&sec1_pem, &format!("{sec1_pem}\n{ec_cert_mismatch}\n")));

        // PKCS#8 P-256 EC key with curve OID on outer AlgorithmIdentifier and no embedded pubkey.
        let pkcs8_ec_der = sequence(&[
            integer(0),
            sequence(&[
                ObjectIdentifier::new_unwrap("1.2.840.10045.2.1").to_der().unwrap(),
                p256_oid,
            ]),
            tlv(4, &ec(None, false)),
        ]);
        let pkcs8_ec_pem = pem("PRIVATE KEY", &pkcs8_ec_der);
        assert!(is_test_private_key(&pkcs8_ec_pem, &format!("{pkcs8_ec_pem}\n{ec_cert_match}\n")));
        assert!(!is_test_private_key(
            &pkcs8_ec_pem,
            &format!("{pkcs8_ec_pem}\n{ec_cert_mismatch}\n")
        ));
    }

    #[test]
    fn test_private_key_guardrails_retain_non_reserved_identities_and_uninspectable_sans() {
        let rsa_pem = pem("RSA PRIVATE KEY", &rsa(false));

        // Non-loopback IP in CN, real email in CN, Punycode CN, `.local` CN/SAN,
        // and single-label SAN must NEVER be suppressed.
        for (cn, san_dns) in [
            ("203.0.114.10", &[][..]),
            ("10.0.1.50", &[][..]),
            ("ops@acme.com", &[][..]),
            ("app.xn--p1ai", &[][..]),
            ("payments.prod.svc.cluster.local", &[][..]),
            ("localhost", &["payments.prod.svc.cluster.local"][..]),
            ("localhost", &["vault"][..]),
        ] {
            let cert = pem(
                "CERTIFICATE",
                &build_x509_cert(
                    &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", cn)],
                    ("200101000000Z", 0x17),
                    ("300101000000Z", 0x17),
                    rsa_spki(1, 2),
                    san_dns,
                    &[],
                    false,
                ),
            );
            assert!(
                !is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{cert}\n")),
                "expected retention for cn={cn:?} san_dns={san_dns:?}"
            );
        }

        // SAN URI with real domain or URN, and SAN otherName (0xa0), must be retained;
        // SAN URI pointing to RFC 2606 example.com is allowed.
        let build_cert_with_raw_san = |san_entries: Vec<Vec<u8>>| {
            let subject = sequence(&[
                rdn("2.5.4.10", "Internet Widgits Pty Ltd"),
                rdn("2.5.4.3", "localhost"),
            ]);
            let validity =
                sequence(&[der_string(0x17, "200101000000Z"), der_string(0x17, "300101000000Z")]);
            let san_ext = sequence(&[
                ObjectIdentifier::new_unwrap("2.5.29.17").to_der().unwrap(),
                tlv(4, &sequence(&san_entries)),
            ]);
            let tbs = sequence(&[
                tlv(0xa0, &integer(2)),
                integer(1),
                sequence(&[ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11")
                    .to_der()
                    .unwrap()]),
                subject.clone(),
                validity,
                subject,
                rsa_spki(1, 2),
                tlv(0xa3, &sequence(&[san_ext])),
            ]);
            pem(
                "CERTIFICATE",
                &sequence(&[
                    tbs,
                    sequence(&[ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11")
                        .to_der()
                        .unwrap()]),
                    tlv(3, &[0, 0xde, 0xad, 0xbe, 0xef]),
                ]),
            )
        };

        let spiffe_prod =
            build_cert_with_raw_san(vec![tlv(0x86, b"spiffe://prod.acme.com/ns/default/sa/api")]);
        assert!(!is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{spiffe_prod}\n")));

        let other_name_san = build_cert_with_raw_san(vec![tlv(
            0xa0,
            &sequence(&[
                ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.20.2.3").to_der().unwrap(),
                tlv(0xa0, &der_string(0x0c, "admin@corp.acme.com")),
            ]),
        )]);
        assert!(!is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{other_name_san}\n")));

        let example_uri_san =
            build_cert_with_raw_san(vec![tlv(0x86, b"https://service.example.com/api")]);
        assert!(is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{example_uri_san}\n")));

        // OpenPGP: spoofed Comment header, >16th real UID, and non-UTF-8 UID fail closed.
        let packet = pgp_secret();
        let make_raw_pgp = |uids: &[&[u8]]| {
            let mut bytes = [&[0xc5, packet.len() as u8][..], &packet].concat();
            for uid in uids {
                bytes.push(0xc0 | 13);
                bytes.push(uid.len() as u8);
                bytes.extend_from_slice(uid);
            }
            pem("PGP PRIVATE KEY BLOCK", &bytes)
        };
        let spoofed_comment = make_raw_pgp(&[b"Ops <ops@acme-corp.io>"]).replacen(
            '\n',
            "\nComment: draft-bre-openpgp-samples\n\n",
            1,
        );
        assert!(!is_test_private_key(&spoofed_comment, &spoofed_comment));

        let mut many_uids: Vec<&[u8]> = vec![b"Alice <alice@example.com>"; 16];
        many_uids.push(b"Prod <ops@acme-corp.io>");
        let pgp_17 = make_raw_pgp(&many_uids);
        assert!(!is_test_private_key(&pgp_17, &pgp_17));

        let pgp_non_utf8 =
            make_raw_pgp(&[b"Alice <alice@example.com>", b"Prod \xff <ops@acme.io>"]);
        assert!(!is_test_private_key(&pgp_non_utf8, &pgp_non_utf8));
    }

    #[test]
    fn expired_cert_private_key_checks_validity_and_pairing() {
        let rsa_pem = pem("RSA PRIVATE KEY", &rsa(false));
        let now_2026 = civil_to_unix(2026, 6, 1, 0, 0, 0).unwrap();

        // Expired UTCTime (2024-01-01) with matching key -> true.
        let expired_utc = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "service.internal")],
                ("200101000000Z", 0x17),
                ("240101000000Z", 0x17),
                rsa_spki(1, 2),
                &[],
                &[],
                false,
            ),
        );
        assert!(is_expired_cert_private_key(
            &rsa_pem,
            &format!("{rsa_pem}\n{expired_utc}\n"),
            now_2026
        ));

        // Expired GeneralizedTime (2025-12-31) with matching key -> true.
        let expired_gen = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "service.internal")],
                ("20200101000000Z", 0x18),
                ("20251231235959Z", 0x18),
                rsa_spki(1, 2),
                &[],
                &[],
                false,
            ),
        );
        assert!(is_expired_cert_private_key(
            &rsa_pem,
            &format!("{rsa_pem}\n{expired_gen}\n"),
            now_2026
        ));

        // Active cert (2030-01-01) -> false.
        let active_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "service.internal")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                rsa_spki(1, 2),
                &[],
                &[],
                false,
            ),
        );
        assert!(!is_expired_cert_private_key(
            &rsa_pem,
            &format!("{rsa_pem}\n{active_cert}\n"),
            now_2026
        ));

        // Expired cert whose public key does NOT match -> false.
        let expired_mismatch = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "service.internal")],
                ("200101000000Z", 0x17),
                ("240101000000Z", 0x17),
                rsa_spki(7, 2),
                &[],
                &[],
                false,
            ),
        );
        assert!(!is_expired_cert_private_key(
            &rsa_pem,
            &format!("{rsa_pem}\n{expired_mismatch}\n"),
            now_2026
        ));

        // Multi-cert bundle containing BOTH an expired cert and a renewed active
        // cert for the same key -> MUST NOT be skipped.
        assert!(!is_expired_cert_private_key(
            &rsa_pem,
            &format!("{rsa_pem}\n{expired_utc}\n{active_cert}\n"),
            now_2026
        ));

        // Bundle exceeding MAX_CERTS_PER_BLOB fails closed even if the first 32
        // certs are expired, so a 33rd renewed cert can never be missed.
        let mut oversized = format!("{rsa_pem}\n");
        for _ in 0..MAX_CERTS_PER_BLOB {
            oversized.push_str(&expired_utc);
            oversized.push('\n');
        }
        oversized.push_str(&active_cert);
        assert!(!is_expired_cert_private_key(&rsa_pem, &oversized, now_2026));
    }

    #[test]
    fn raw_byte_window_helpers_match_string_helpers_and_skip_non_cert_blobs() {
        let rsa_der = sequence(&[
            integer(0),
            integer(9),
            integer(17),
            integer(3),
            integer(4),
            integer(5),
            integer(6),
            integer(7),
            integer(8),
        ]);
        let rsa_pem = pem("RSA PRIVATE KEY", &rsa_der);
        let spki = rsa_spki(9, 17);
        let test_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("220101000000Z", 0x17),
                spki,
                &[],
                &[],
                false,
            ),
        );
        let now_2026 = 1_767_225_600i64;

        // Invalid UTF-8 padding outside the PEM key must not prevent matching when
        // a paired cert is within ±128 KiB, and a key with no cert returns false
        // without needing UTF-8 conversion.
        let mut no_cert_blob = vec![0xFFu8; 64];
        let key_start = no_cert_blob.len();
        no_cert_blob.extend_from_slice(rsa_pem.as_bytes());
        let key_end = no_cert_blob.len();
        no_cert_blob.extend_from_slice(&[0xFEu8; 64]);
        assert!(!is_test_private_key_in_bytes(&rsa_pem, &no_cert_blob, key_start..key_end));
        assert!(!is_expired_cert_private_key_in_bytes(
            &rsa_pem,
            &no_cert_blob,
            key_start..key_end,
            now_2026,
        ));

        let mut paired_blob = no_cert_blob;
        paired_blob.push(b'\n');
        paired_blob.extend_from_slice(test_cert.as_bytes());
        assert!(is_test_private_key_in_bytes(&rsa_pem, &paired_blob, key_start..key_end));
        assert!(is_expired_cert_private_key_in_bytes(
            &rsa_pem,
            &paired_blob,
            key_start..key_end,
            now_2026,
        ));

        // Out-of-bounds and inverted match spans must clamp safely without panicking.
        let huge = paired_blob.len() + MAX_CERT_SCAN_HALF_WINDOW * 4;
        assert!(is_test_private_key_in_bytes(&rsa_pem, &paired_blob, huge..huge + 10));
        let inverted = std::ops::Range { start: 500_000, end: 10 };
        assert!(!is_test_private_key_in_bytes(&rsa_pem, &[], inverted.clone()));
        assert!(!is_expired_cert_private_key_in_bytes(&rsa_pem, &[], inverted, now_2026));
    }

    #[test]
    fn cert_iter_x509_fail_closed_and_linear_marker_scan() {
        let rsa_pem = pem("RSA PRIVATE KEY", &rsa(false));
        let now_2026 = civil_to_unix(2026, 6, 1, 0, 0, 0).unwrap();

        // 1. Repeated `-----BEGIN ` without `PRIVATE KEY` must scan linearly without hanging.
        let repeated = "-----BEGIN ".repeat(20_000);
        let pathological =
            format!("-----BEGIN PRIVATE KEY-----\n{repeated}\n-----END PRIVATE KEY-----");
        assert!(is_malformed(&pathological));

        // 2. A stray `-----BEGIN CERTIFICATE-----` comment before a real/renewed cert
        //    must NOT swallow that cert and suppress the key.
        let test_expired = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.10", "Internet Widgits Pty Ltd"), ("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("240101000000Z", 0x17),
                rsa_spki(1, 2),
                &["localhost"],
                &[],
                false,
            ),
        );
        let prod_active = pem(
            "TRUSTED CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "prod.acme.com")],
                ("200101000000Z", 0x17),
                ("300101000000Z", 0x17),
                rsa_spki(1, 2),
                &["prod.acme.com"],
                &[],
                false,
            ),
        );
        let bundle_with_stray = format!(
            "{rsa_pem}\n{test_expired}\n# stray marker: -----BEGIN CERTIFICATE-----\n{prod_active}\n"
        );
        assert!(!is_test_private_key(&rsa_pem, &bundle_with_stray));
        assert!(!is_expired_cert_private_key(&rsa_pem, &bundle_with_stray, now_2026));

        // 3. UniversalString-encoded production CN is decoded and fails closed;
        //    undecodable CN and malformed extensions also fail closed.
        let make_custom_cert = |subject_seq: Vec<u8>, exts_seq: Option<Vec<u8>>| {
            let issuer = sequence(&[rdn("2.5.4.10", "Internet Widgits Pty Ltd")]);
            let validity =
                sequence(&[der_string(0x17, "200101000000Z"), der_string(0x17, "300101000000Z")]);
            let mut tbs_fields = vec![
                tlv(0xa0, &integer(2)),
                integer(1),
                sequence(&[ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11")
                    .to_der()
                    .unwrap()]),
                issuer,
                validity,
                subject_seq,
                rsa_spki(1, 2),
            ];
            if let Some(exts) = exts_seq {
                tbs_fields.push(tlv(0xa3, &exts));
            }
            let tbs = sequence(&tbs_fields);
            pem(
                "CERTIFICATE",
                &sequence(&[
                    tbs,
                    sequence(&[ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11")
                        .to_der()
                        .unwrap()]),
                    tlv(3, &[0, 0xde, 0xad, 0xbe, 0xef]),
                ]),
            )
        };

        let utf32_prod: Vec<u8> =
            "prod.acme.com".chars().flat_map(|c| (c as u32).to_be_bytes()).collect();
        let universal_cn_subject = sequence(&[tlv(
            0x31,
            &sequence(&[
                ObjectIdentifier::new_unwrap("2.5.4.3").to_der().unwrap(),
                tlv(0x1c, &utf32_prod),
            ]),
        )]);
        let universal_cert = make_custom_cert(universal_cn_subject, None);
        assert!(!is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{universal_cert}\n")));

        // Invalid UTF-8 in Subject CN must fail closed rather than suppressing the key.
        let invalid_cn_subject = sequence(&[tlv(
            0x31,
            &sequence(&[
                ObjectIdentifier::new_unwrap("2.5.4.3").to_der().unwrap(),
                tlv(0x0c, b"prod\xff.acme.com"),
            ]),
        )]);
        let invalid_cn_cert = make_custom_cert(invalid_cn_subject, None);
        assert!(!is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{invalid_cn_cert}\n")));

        // Malformed extension SEQUENCE must set has_uninspectable_san and fail closed.
        let localhost_subject = sequence(&[rdn("2.5.4.3", "localhost")]);
        let malformed_ext = sequence(&[sequence(&[
            ObjectIdentifier::new_unwrap("2.5.29.17").to_der().unwrap(),
            tlv(0x02, &[1]), // INTEGER instead of OCTET STRING extnValue
        ])]);
        let malformed_ext_cert = make_custom_cert(localhost_subject, Some(malformed_ext));
        assert!(!is_test_private_key(&rsa_pem, &format!("{rsa_pem}\n{malformed_ext_cert}\n")));
    }

    #[test]
    #[ignore = "manual candidate-only microbenchmark; run with --release --ignored --nocapture"]
    fn structural_filter_microbenchmark() {
        use std::{hint::black_box, time::Instant};

        let mut rsa_fields = vec![integer(0)];
        rsa_fields.extend((0..8).map(|_| tlv(2, &[0x35; 256])));
        let rsa_2k = pem("RSA PRIVATE KEY", &sequence(&rsa_fields));
        let cases = [
            ("Ed25519 PKCS8", pem("PRIVATE KEY", &pkcs8("1.3.101.112", &tlv(4, &[0x35; 32])))),
            ("RSA-shaped 2 KiB DER", rsa_2k.clone()),
            ("Java placeholder", "-----BEGIN PRIVATE KEY-----\", \"begin key marker\"), Pair.of(expectedKeyString, \"private key pem\"), Pair.of(\"-----END PRIVATE KEY-----".to_string()),
        ];
        for (name, candidate) in cases {
            black_box(is_malformed(&candidate));
            let start = Instant::now();
            for _ in 0..20_000 {
                black_box(is_malformed(black_box(&candidate)));
            }
            eprintln!(
                "is_malformed [{name}]: {:.2} microseconds/candidate",
                start.elapsed().as_secs_f64() * 1_000_000.0 / 20_000.0
            );
        }

        // Benchmark testPrivateKey and expired-cert checks on a standalone RSA key (no cert)
        // and on an RSA key paired with an inline test/expired cert.
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(&sequence(&[tlv(2, &[0x35; 256]), tlv(2, &[0x35; 256])]));
        let spki = sequence(&[
            sequence(&[ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1").to_der().unwrap()]),
            tlv(3, &bit_string),
        ]);
        let paired_cert = pem(
            "CERTIFICATE",
            &build_x509_cert(
                &[("2.5.4.3", "localhost")],
                ("200101000000Z", 0x17),
                ("220101000000Z", 0x17),
                spki,
                &[],
                &[],
                false,
            ),
        );
        let paired_bundle = format!("{rsa_2k}\n{paired_cert}");
        let now_2026 = 1_767_225_600i64;

        let start = Instant::now();
        for _ in 0..20_000 {
            black_box(is_test_private_key_in_bytes(
                black_box(&rsa_2k),
                black_box(rsa_2k.as_bytes()),
                0..rsa_2k.len(),
            ));
        }
        eprintln!(
            "is_test_private_key_in_bytes [standalone RSA]: {:.2} microseconds/candidate",
            start.elapsed().as_secs_f64() * 1_000_000.0 / 20_000.0
        );

        let start = Instant::now();
        for _ in 0..20_000 {
            black_box(is_test_private_key_in_bytes(
                black_box(&rsa_2k),
                black_box(paired_bundle.as_bytes()),
                0..rsa_2k.len(),
            ));
        }
        eprintln!(
            "is_test_private_key_in_bytes [paired RSA+cert]: {:.2} microseconds/candidate",
            start.elapsed().as_secs_f64() * 1_000_000.0 / 20_000.0
        );

        let start = Instant::now();
        for _ in 0..20_000 {
            black_box(is_expired_cert_private_key_in_bytes(
                black_box(&rsa_2k),
                black_box(rsa_2k.as_bytes()),
                0..rsa_2k.len(),
                now_2026,
            ));
        }
        eprintln!(
            "is_expired_cert_private_key_in_bytes [standalone RSA]: {:.2} microseconds/candidate",
            start.elapsed().as_secs_f64() * 1_000_000.0 / 20_000.0
        );
    }

    proptest! {
        #[test]
        fn arbitrary_decoded_data_does_not_panic(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
            for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"] {
                let _ = is_malformed(&pem(label, &bytes));
            }
        }
    }
}

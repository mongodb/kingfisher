//! Collection of small Liquid filters that make HTTP validations & API-signing templates easy

mod crypto;
mod microsoft_cask;

pub use crypto::{TemplateWorkBudget, template_uses_crypto_filters};

use base64::{Engine, engine::general_purpose};
use crc32fast::Hasher;
use hmac::{Hmac, KeyInit, Mac};
use liquid_core::{
    Error as LiquidError, Expression, Filter, FilterReflection, ParseFilter, Result, Runtime,
    Value, ValueView, parser::ParameterReflection,
};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rand::{RngExt, distr::Alphanumeric};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) fn parse_positional_args(
    mut args: liquid_core::parser::FilterArguments<'_>,
    filter: &str,
    min: usize,
    max: usize,
) -> Result<Vec<Expression>> {
    if let Some((kw, _)) = args.keyword.next() {
        return Err(LiquidError::with_msg(format!("{filter}: unexpected keyword argument `{kw}`")));
    }
    let collected: Vec<Expression> = args.positional.collect();
    if collected.len() < min {
        return Err(LiquidError::with_msg(format!("{filter}: missing required argument")));
    }
    if collected.len() > max {
        return Err(LiquidError::with_msg(format!("{filter}: too many arguments")));
    }
    Ok(collected)
}

pub(super) fn eval_str_arg(expr: &Expression, runtime: &dyn Runtime) -> Result<String> {
    Ok(expr.evaluate(runtime)?.to_kstr().into_string())
}

pub(super) fn eval_opt_str_arg(
    expr: Option<&Expression>,
    runtime: &dyn Runtime,
) -> Result<Option<String>> {
    match expr {
        Some(expr) => Ok(Some(eval_str_arg(expr, runtime)?)),
        None => Ok(None),
    }
}

pub(super) fn eval_int_arg(expr: &Expression, runtime: &dyn Runtime, filter: &str) -> Result<i64> {
    let val = expr.evaluate(runtime)?;
    val.as_scalar()
        .and_then(|s| s.to_integer())
        .ok_or_else(|| LiquidError::with_msg(format!("{filter}: invalid integer argument")))
}

fn eval_opt_usize_arg(
    expr: Option<&Expression>,
    runtime: &dyn Runtime,
    filter: &str,
) -> Result<Option<usize>> {
    match expr {
        Some(expr) => {
            let int = eval_int_arg(expr, runtime, filter)?;
            Ok(Some(if int < 0 { 0 } else { int as usize }))
        }
        None => Ok(None),
    }
}

fn utc_now_parts() -> (i64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

/// Howard Hinnant's civil-from-days algorithm for UTC timestamps without `time`.
fn utc_civil_components(secs: i64) -> (i32, u8, u8, u8, u8, u8, usize) {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    let year = (y + i64::from(m <= 2)) as i32;
    let dow = (days + 4).rem_euclid(7) as usize; // 1970-01-01 was Thursday (4)
    (
        year,
        m,
        d,
        (secs_of_day / 3_600) as u8,
        ((secs_of_day % 3_600) / 60) as u8,
        (secs_of_day % 60) as u8,
        dow,
    )
}

fn input_to_u64(input: &dyn ValueView) -> u64 {
    input
        .as_scalar()
        .and_then(|scalar| {
            if let Some(int) = scalar.to_integer() {
                Some(if int < 0 { 0 } else { int as u64 })
            } else if let Some(float) = scalar.to_float() {
                Some(if float.is_sign_negative() { 0 } else { float.floor() as u64 })
            } else if let Some(boolean) = scalar.to_bool() {
                Some(u64::from(boolean))
            } else {
                scalar.to_kstr().parse::<u64>().ok()
            }
        })
        .or_else(|| input.to_kstr().parse::<u64>().ok())
        .unwrap_or(0)
}

fn encode_radix(mut value: u64, alphabet: &[u8]) -> String {
    if value == 0 {
        return "0".to_string();
    }
    let radix = alphabet.len() as u64;
    let mut buf = Vec::new();
    while value > 0 {
        buf.push(alphabet[(value % radix) as usize] as char);
        value /= radix;
    }
    buf.iter().rev().collect()
}

fn encode_base62(value: u64) -> String {
    encode_radix(value, b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
}

fn encode_base36(value: u64) -> String {
    encode_radix(value, b"0123456789abcdefghijklmnopqrstuvwxyz")
}

/// Hard ceiling for user-controlled output lengths in Liquid template filters to prevent
/// excessive memory allocation when evaluating untrusted custom rules.
const MAX_FILTER_OUTPUT_LEN: usize = 4096;

fn validate_filter_output_len(len: usize, filter: &str) -> Result<usize, LiquidError> {
    if len > MAX_FILTER_OUTPUT_LEN {
        return Err(LiquidError::with_msg(format!(
            "{filter} length {len} exceeds maximum allowed ({MAX_FILTER_OUTPUT_LEN})"
        )));
    }
    Ok(len)
}

fn pad_left_zeros(s: String, width: usize) -> String {
    if width <= s.len() {
        return s;
    }
    let mut padded = String::with_capacity(width);
    for _ in 0..(width - s.len()) {
        padded.push('0');
    }
    padded.push_str(&s);
    padded
}

fn encode_rfc4648_base32_padded(input: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut output = String::new();
    let mut pending = 0u16;
    let mut bits = 0u32;
    for &byte in input {
        pending = (pending << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(char::from(ALPHABET[usize::from((pending >> bits) & 31)]));
        }
        pending &= (1u16 << bits) - 1;
    }
    if bits != 0 {
        output.push(char::from(ALPHABET[usize::from(pending << (5 - bits))]));
    }
    while !output.len().is_multiple_of(8) {
        output.push('=');
    }
    output
}

fn sign_rs256(message: &[u8], key_pem: &[u8], filter: &str) -> Result<String> {
    use aws_lc_rs::{rand::SystemRandom, signature};

    // Never include parser errors or key material in template diagnostics.
    let pem = pem::parse(key_pem)
        .map_err(|_| LiquidError::with_msg(format!("{filter}: invalid private key PEM")))?;
    let pkcs8 = match pem.tag() {
        "PRIVATE KEY" => true,
        "RSA PRIVATE KEY" => false,
        _ => {
            return Err(LiquidError::with_msg(format!(
                "{filter}: expected an unencrypted PKCS#1 or PKCS#8 RSA private key"
            )));
        }
    };
    let der = Zeroizing::new(pem.into_contents());
    let key = if pkcs8 {
        signature::RsaKeyPair::from_pkcs8(&der)
    } else {
        signature::RsaKeyPair::from_der(&der)
    }
    .map_err(|_| LiquidError::with_msg(format!("{filter}: invalid RSA private key")))?;
    let mut signature = vec![0; key.public_modulus_len()];
    key.sign(&signature::RSA_PKCS1_SHA256, &SystemRandom::new(), message, &mut signature)
        .map_err(|_| LiquidError::with_msg(format!("{filter}: signing failed")))?;
    Ok(general_purpose::URL_SAFE_NO_PAD.encode(signature))
}

fn luhn_valid(input: &str) -> bool {
    let mut count = 0usize;
    let mut sum = 0u32;
    for byte in input.bytes().rev() {
        if matches!(byte, b' ' | b'-') {
            continue;
        }
        if !byte.is_ascii_digit() {
            return false;
        }
        let mut digit = u32::from(byte - b'0');
        if count % 2 == 1 {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        sum = (sum + digit) % 10;
        count += 1;
    }
    count >= 2 && sum == 0
}

fn iban_valid(input: &str) -> bool {
    let mut normalized = [0u8; 34];
    let mut len = 0;
    for byte in input.bytes().filter(|&byte| byte != b' ') {
        if len == normalized.len() || !byte.is_ascii_alphanumeric() {
            return false;
        }
        normalized[len] = byte.to_ascii_uppercase();
        len += 1;
    }
    if len < 5
        || !normalized[..2].iter().all(u8::is_ascii_uppercase)
        || !normalized[2..4].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let check_digits = (normalized[2] - b'0') * 10 + normalized[3] - b'0';
    if !(2..=98).contains(&check_digits) {
        return false;
    }
    let mut remainder = 0u32;
    for &byte in normalized[4..len].iter().chain(&normalized[..4]) {
        remainder = if byte.is_ascii_digit() {
            (remainder * 10 + u32::from(byte - b'0')) % 97
        } else {
            (remainder * 100 + u32::from(byte - b'A' + 10)) % 97
        };
    }
    remainder == 1
}

fn bip39_valid(input: &str) -> bool {
    crate::bip39::is_valid_english_mnemonic(input)
}

fn crc32_of(input: &dyn ValueView) -> u32 {
    let mut hasher = Hasher::new();
    hasher.update(input.to_kstr().as_bytes());
    hasher.finalize()
}

const PARAMS_REPLACE: &[ParameterReflection] = &[
    ParameterReflection {
        name: "from",
        description: "The substring to search for.",
        is_optional: false,
    },
    ParameterReflection {
        name: "to",
        description: "The string to replace it with.",
        is_optional: false,
    },
];
const PARAMS_CHARS: &[ParameterReflection] = &[ParameterReflection {
    name: "chars",
    description: "Characters to remove from the start of the input.",
    is_optional: false,
}];
const PARAMS_KEY: &[ParameterReflection] =
    &[ParameterReflection { name: "key", description: "Key", is_optional: false }];
const PARAMS_OPT_LEN: &[ParameterReflection] = &[ParameterReflection {
    name: "len",
    description: "Optional output length",
    is_optional: true,
}];

#[derive(Debug, Clone, Copy)]
enum BuiltinKind {
    Replace,
    LstripChars,
    HmacSha256,
    HmacSha256B64Key,
    HmacSha1,
    HmacSha384,
    HmacSha384Hex,
    RandomString,
    Suffix,
    Prefix,
    B64Enc,
    B64Dec,
    Newline,
    Bip39Valid,
    LuhnValid,
    IbanValid,
    Sha256,
    Sha256B32,
    Crc32,
    Crc32Dec,
    Crc32Hex,
    Crc32LeB64,
    Base62,
    Base36,
    B64UrlEnc,
    B64UrlDec,
    JwtHeader,
    RsaSha256,
    JwtSign,
    UrlEncode,
    JsonEscape,
    UnixTimestamp,
    UnixTimestampMs,
    IsoTimestampNoFrac,
    IsoTimestamp,
    Rfc1123Date,
    Uuid,
    MicrosoftCaskChecksumValid,
}

impl BuiltinKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::LstripChars => "lstrip_chars",
            Self::HmacSha256 => "hmac_sha256",
            Self::HmacSha256B64Key => "hmac_sha256_b64key",
            Self::HmacSha1 => "hmac_sha1",
            Self::HmacSha384 => "hmac_sha384",
            Self::HmacSha384Hex => "hmac_sha384_hex",
            Self::RandomString => "random_string",
            Self::Suffix => "suffix",
            Self::Prefix => "prefix",
            Self::B64Enc => "b64enc",
            Self::B64Dec => "b64dec",
            Self::Newline => "newline",
            Self::Bip39Valid => "bip39_valid",
            Self::LuhnValid => "luhn_valid",
            Self::IbanValid => "iban_valid",
            Self::Sha256 => "sha256",
            Self::Sha256B32 => "sha256_b32",
            Self::Crc32 => "crc32",
            Self::Crc32Dec => "crc32_dec",
            Self::Crc32Hex => "crc32_hex",
            Self::Crc32LeB64 => "crc32_le_b64",
            Self::Base62 => "base62",
            Self::Base36 => "base36",
            Self::B64UrlEnc => "b64url_enc",
            Self::B64UrlDec => "b64url_dec",
            Self::JwtHeader => "jwt_header",
            Self::RsaSha256 => "rsa_sha256",
            Self::JwtSign => "jwt_sign",
            Self::UrlEncode => "url_encode",
            Self::JsonEscape => "json_escape",
            Self::UnixTimestamp => "unix_timestamp",
            Self::UnixTimestampMs => "unix_timestamp_ms",
            Self::IsoTimestampNoFrac => "iso_timestamp_no_frac",
            Self::IsoTimestamp => "iso_timestamp",
            Self::Rfc1123Date => "rfc1123_date",
            Self::Uuid => "uuid",
            Self::MicrosoftCaskChecksumValid => "microsoft_cask_checksum_valid",
        }
    }

    const fn arity(self) -> (usize, usize) {
        match self {
            Self::Replace => (2, 2),
            Self::LstripChars
            | Self::HmacSha256
            | Self::HmacSha256B64Key
            | Self::HmacSha1
            | Self::HmacSha384
            | Self::HmacSha384Hex
            | Self::RsaSha256
            | Self::JwtSign => (1, 1),
            Self::RandomString
            | Self::Suffix
            | Self::Prefix
            | Self::Sha256B32
            | Self::Crc32Dec
            | Self::Crc32Hex
            | Self::Crc32LeB64
            | Self::Base62
            | Self::Base36 => (0, 1),
            _ => (0, 0),
        }
    }

    const fn params(self) -> &'static [ParameterReflection] {
        match self {
            Self::Replace => PARAMS_REPLACE,
            Self::LstripChars => PARAMS_CHARS,
            Self::HmacSha256
            | Self::HmacSha256B64Key
            | Self::HmacSha1
            | Self::HmacSha384
            | Self::HmacSha384Hex
            | Self::RsaSha256
            | Self::JwtSign => PARAMS_KEY,
            Self::RandomString
            | Self::Suffix
            | Self::Prefix
            | Self::Sha256B32
            | Self::Crc32Dec
            | Self::Crc32Hex
            | Self::Crc32LeB64
            | Self::Base62
            | Self::Base36 => PARAMS_OPT_LEN,
            _ => &[],
        }
    }
}

#[derive(Clone)]
struct BuiltinFilterParser(BuiltinKind);

impl FilterReflection for BuiltinFilterParser {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn description(&self) -> &str {
        self.0.name()
    }

    fn positional_parameters(&self) -> &'static [ParameterReflection] {
        self.0.params()
    }

    fn keyword_parameters(&self) -> &'static [ParameterReflection] {
        &[]
    }
}

impl ParseFilter for BuiltinFilterParser {
    fn parse(&self, args: liquid_core::parser::FilterArguments<'_>) -> Result<Box<dyn Filter>> {
        let (min, max) = self.0.arity();
        let parsed = parse_positional_args(args, self.0.name(), min, max)?;
        Ok(Box::new(BuiltinFilter { kind: self.0, args: parsed }))
    }

    fn reflection(&self) -> &dyn FilterReflection {
        self
    }
}

#[derive(Debug)]
struct BuiltinFilter {
    kind: BuiltinKind,
    args: Vec<Expression>,
}

impl std::fmt::Display for BuiltinFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind.name())
    }
}

impl Filter for BuiltinFilter {
    fn evaluate(&self, input: &dyn ValueView, runtime: &dyn Runtime) -> Result<Value> {
        let filter = self.kind.name();
        match self.kind {
            BuiltinKind::Replace => {
                let from = eval_str_arg(&self.args[0], runtime)?;
                let to = eval_str_arg(&self.args[1], runtime)?;
                Ok(Value::scalar(input.to_kstr().replace(&from, &to)))
            }
            BuiltinKind::LstripChars => {
                let chars = eval_str_arg(&self.args[0], runtime)?;
                let input_str = input.to_kstr();
                Ok(Value::scalar(input_str.trim_start_matches(|c| chars.contains(c)).to_string()))
            }
            BuiltinKind::HmacSha256 => {
                let key = eval_str_arg(&self.args[0], runtime)?;
                let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
                mac.update(input.to_kstr().as_bytes());
                Ok(Value::scalar(general_purpose::STANDARD.encode(mac.finalize().into_bytes())))
            }
            BuiltinKind::HmacSha256B64Key => {
                let key_b64 = eval_str_arg(&self.args[0], runtime)?;
                let key_bytes =
                    general_purpose::STANDARD.decode(key_b64.as_bytes()).map_err(|e| {
                        LiquidError::with_msg(format!(
                            "hmac_sha256_b64key: invalid base64 key: {e}"
                        ))
                    })?;
                let mut mac = Hmac::<Sha256>::new_from_slice(&key_bytes)
                    .map_err(|e| LiquidError::with_msg(format!("hmac_sha256_b64key: {e}")))?;
                mac.update(input.to_kstr().as_bytes());
                Ok(Value::scalar(general_purpose::STANDARD.encode(mac.finalize().into_bytes())))
            }
            BuiltinKind::HmacSha1 => {
                let key = eval_str_arg(&self.args[0], runtime)?;
                let mut mac = Hmac::<Sha1>::new_from_slice(key.as_bytes()).unwrap();
                mac.update(input.to_kstr().as_bytes());
                Ok(Value::scalar(general_purpose::STANDARD.encode(mac.finalize().into_bytes())))
            }
            BuiltinKind::HmacSha384 | BuiltinKind::HmacSha384Hex => {
                let key = eval_str_arg(&self.args[0], runtime)?;
                let mut mac = Hmac::<Sha384>::new_from_slice(key.as_bytes()).unwrap();
                mac.update(input.to_kstr().as_bytes());
                let bytes = mac.finalize().into_bytes();
                let out = if matches!(self.kind, BuiltinKind::HmacSha384) {
                    general_purpose::STANDARD.encode(bytes)
                } else {
                    hex::encode(bytes)
                };
                Ok(Value::scalar(out))
            }
            BuiltinKind::RandomString => {
                let n = eval_opt_usize_arg(self.args.first(), runtime, filter)?
                    .or_else(|| input.to_kstr().parse().ok())
                    .unwrap_or(32);
                let n = validate_filter_output_len(n, filter)?;
                let value: String =
                    rand::rng().sample_iter(&Alphanumeric).take(n).map(char::from).collect();
                Ok(Value::scalar(value))
            }
            BuiltinKind::Suffix | BuiltinKind::Prefix => {
                let text = input.to_kstr();
                let requested = eval_opt_usize_arg(self.args.first(), runtime, filter)?
                    .unwrap_or_else(|| text.len());
                if requested == 0 {
                    return Ok(Value::scalar(String::new()));
                }
                let mut chars: Vec<char> = text.chars().collect();
                let keep = requested.min(chars.len());
                if matches!(self.kind, BuiltinKind::Suffix) {
                    chars.drain(0..chars.len().saturating_sub(keep));
                } else {
                    chars.truncate(keep);
                }
                Ok(Value::scalar(chars.into_iter().collect::<String>()))
            }
            BuiltinKind::B64Enc => {
                Ok(Value::scalar(general_purpose::STANDARD.encode(input.to_kstr().as_bytes())))
            }
            BuiltinKind::B64Dec => {
                let input_str = input.to_kstr();
                match general_purpose::STANDARD.decode(input_str.as_bytes()) {
                    Ok(bytes) => Ok(Value::scalar(String::from_utf8_lossy(&bytes).to_string())),
                    Err(e) => Err(LiquidError::with_msg(e.to_string())),
                }
            }
            BuiltinKind::Newline => Ok(Value::scalar("\n")),
            BuiltinKind::Bip39Valid => Ok(Value::scalar(bip39_valid(&input.to_kstr()))),
            BuiltinKind::LuhnValid => Ok(Value::scalar(luhn_valid(&input.to_kstr()))),
            BuiltinKind::IbanValid => Ok(Value::scalar(iban_valid(&input.to_kstr()))),
            BuiltinKind::MicrosoftCaskChecksumValid => {
                Ok(Value::scalar(microsoft_cask::checksum_valid(input.to_kstr().as_bytes())))
            }
            BuiltinKind::Sha256 => {
                Ok(Value::scalar(hex::encode(Sha256::digest(input.to_kstr().as_bytes()))))
            }
            BuiltinKind::Sha256B32 => {
                let len = eval_opt_usize_arg(self.args.first(), runtime, filter)?
                    .map(|len| validate_filter_output_len(len, filter))
                    .transpose()?;
                let mut encoded =
                    encode_rfc4648_base32_padded(&Sha256::digest(input.to_kstr().as_bytes()));
                if let Some(len) = len {
                    match encoded.len().cmp(&len) {
                        std::cmp::Ordering::Greater => encoded.truncate(len),
                        std::cmp::Ordering::Less => {
                            for _ in 0..(len - encoded.len()) {
                                encoded.push('=');
                            }
                        }
                        std::cmp::Ordering::Equal => {}
                    }
                }
                Ok(Value::scalar(encoded))
            }
            BuiltinKind::Crc32 => Ok(Value::scalar(i64::from(crc32_of(input)))),
            BuiltinKind::Crc32Dec => {
                let checksum = u128::from(crc32_of(input));
                let digits = eval_opt_usize_arg(self.args.first(), runtime, filter)?.unwrap_or(0);
                if digits == 0 {
                    return Ok(Value::scalar(checksum.to_string()));
                }
                let clamped = digits.min(38);
                let truncated = checksum % 10u128.pow(clamped as u32);
                Ok(Value::scalar(pad_left_zeros(truncated.to_string(), clamped)))
            }
            BuiltinKind::Crc32Hex => {
                let hex = format!("{:08x}", crc32_of(input));
                let digits = eval_opt_usize_arg(self.args.first(), runtime, filter)?.unwrap_or(0);
                if digits == 0 {
                    return Ok(Value::scalar(hex));
                }
                let clamped = digits.min(32);
                let out = if clamped > hex.len() {
                    pad_left_zeros(hex, clamped)
                } else {
                    hex[hex.len() - clamped..].to_string()
                };
                Ok(Value::scalar(out))
            }
            BuiltinKind::Crc32LeB64 => {
                let encoded = general_purpose::STANDARD.encode(crc32_of(input).to_le_bytes());
                let out = match eval_opt_usize_arg(self.args.first(), runtime, filter)? {
                    Some(len) => encoded.chars().take(len).collect(),
                    None => encoded,
                };
                Ok(Value::scalar(out))
            }
            BuiltinKind::Base62 | BuiltinKind::Base36 => {
                let val = input_to_u64(input);
                let encoded = if matches!(self.kind, BuiltinKind::Base62) {
                    encode_base62(val)
                } else {
                    encode_base36(val)
                };
                let out = match eval_opt_usize_arg(self.args.first(), runtime, filter)? {
                    Some(width) => {
                        let width = validate_filter_output_len(width, filter)?;
                        pad_left_zeros(encoded, width)
                    }
                    None => encoded,
                };
                Ok(Value::scalar(out))
            }
            BuiltinKind::B64UrlEnc => Ok(Value::scalar(
                general_purpose::URL_SAFE_NO_PAD.encode(input.to_kstr().as_bytes()),
            )),
            BuiltinKind::B64UrlDec => {
                let input_str = input.to_kstr();
                general_purpose::URL_SAFE_NO_PAD
                    .decode(input_str.as_bytes())
                    .or_else(|_| general_purpose::URL_SAFE.decode(input_str.as_bytes()))
                    .map(|bytes| Value::scalar(String::from_utf8_lossy(&bytes).to_string()))
                    .map_err(|e| LiquidError::with_msg(format!("b64url_dec: {e}")))
            }
            BuiltinKind::JwtHeader => {
                let alg = input.to_kstr();
                let json = serde_json::json!({ "typ": "JWT", "alg": alg });
                Ok(Value::scalar(general_purpose::URL_SAFE_NO_PAD.encode(json.to_string())))
            }
            BuiltinKind::RsaSha256 => {
                let key = eval_str_arg(&self.args[0], runtime)?;
                Ok(Value::scalar(sign_rs256(
                    input.to_kstr().as_bytes(),
                    key.as_bytes(),
                    "rsa_sha256",
                )?))
            }
            BuiltinKind::JwtSign => {
                let key = eval_str_arg(&self.args[0], runtime)?;
                let claims = input.to_kstr();
                let value: serde_json::Value =
                    serde_json::from_slice(claims.as_bytes()).map_err(|_| {
                        LiquidError::with_msg("jwt_sign: expected a JSON claims object")
                    })?;
                if !value.is_object() {
                    return Err(LiquidError::with_msg("jwt_sign: expected a JSON claims object"));
                }
                let header =
                    general_purpose::URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"RS256"}"#);
                let payload = general_purpose::URL_SAFE_NO_PAD.encode(claims.as_bytes());
                let message = format!("{header}.{payload}");
                let signature = sign_rs256(message.as_bytes(), key.as_bytes(), "jwt_sign")?;
                Ok(Value::scalar(format!("{message}.{signature}")))
            }
            BuiltinKind::UrlEncode => Ok(Value::scalar(
                utf8_percent_encode(&input.to_kstr(), NON_ALPHANUMERIC).to_string(),
            )),
            BuiltinKind::JsonEscape => Ok(Value::scalar(
                serde_json::to_string(&input.to_kstr().to_string()).unwrap_or_default(),
            )),
            BuiltinKind::UnixTimestamp => Ok(Value::scalar(utc_now_parts().0)),
            BuiltinKind::UnixTimestampMs => {
                let (secs, nanos) = utc_now_parts();
                Ok(Value::scalar(secs * 1_000 + i64::from(nanos / 1_000_000)))
            }
            BuiltinKind::IsoTimestampNoFrac => {
                let (secs, _) = utc_now_parts();
                let (y, m, d, hh, mm, ss, _) = utc_civil_components(secs);
                Ok(Value::scalar(format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")))
            }
            BuiltinKind::IsoTimestamp => {
                let (secs, nanos) = utc_now_parts();
                let (y, m, d, hh, mm, ss, _) = utc_civil_components(secs);
                Ok(Value::scalar(format!(
                    "{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{nanos:09}Z"
                )))
            }
            BuiltinKind::Rfc1123Date => {
                const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                const MONTHS: [&str; 12] = [
                    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                    "Dec",
                ];
                let (secs, _) = utc_now_parts();
                let (y, m, d, hh, mm, ss, dow) = utc_civil_components(secs);
                Ok(Value::scalar(format!(
                    "{}, {d:02} {} {y:04} {hh:02}:{mm:02}:{ss:02} GMT",
                    DAYS[dow],
                    MONTHS[usize::from(m - 1)],
                )))
            }
            BuiltinKind::Uuid => Ok(Value::scalar(Uuid::new_v4().to_string())),
        }
    }
}

macro_rules! pub_filter_parser {
    ($($(#[$meta:meta])* $name:ident => $kind:ident),+ $(,)?) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Default)]
            pub struct $name;

            impl FilterReflection for $name {
                fn name(&self) -> &str { BuiltinKind::$kind.name() }
                fn description(&self) -> &str { BuiltinKind::$kind.name() }
                fn positional_parameters(&self) -> &'static [ParameterReflection] {
                    BuiltinKind::$kind.params()
                }
                fn keyword_parameters(&self) -> &'static [ParameterReflection] { &[] }
            }

            impl ParseFilter for $name {
                fn parse(
                    &self,
                    args: liquid_core::parser::FilterArguments<'_>,
                ) -> Result<Box<dyn Filter>> {
                    BuiltinFilterParser(BuiltinKind::$kind).parse(args)
                }

                fn reflection(&self) -> &dyn FilterReflection {
                    self
                }
            }
        )+
    };
}

macro_rules! pub_zero_arg_filter {
    ($($(#[$meta:meta])* $name:ident => $kind:ident),+ $(,)?) => {
        pub_filter_parser!($($(#[$meta])* $name => $kind),+);
        $(
            impl std::fmt::Display for $name {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str(BuiltinKind::$kind.name())
                }
            }

            impl Filter for $name {
                fn evaluate(&self, input: &dyn ValueView, runtime: &dyn Runtime) -> Result<Value> {
                    BuiltinFilter { kind: BuiltinKind::$kind, args: Vec::new() }
                        .evaluate(input, runtime)
                }
            }
        )+
    };
}

pub_filter_parser!(
    Replace => Replace,
    LstripChars => LstripChars,
    HmacSha256 => HmacSha256,
    HmacSha256B64Key => HmacSha256B64Key,
    HmacSha1 => HmacSha1,
    HmacSha384 => HmacSha384,
    HmacSha384Hex => HmacSha384Hex,
    RandomStringFilter => RandomString,
    SuffixFilter => Suffix,
    PrefixFilter => Prefix,
    Sha256B32Filter => Sha256B32,
    Crc32DecFilter => Crc32Dec,
    Crc32HexFilter => Crc32Hex,
    Crc32LeB64Filter => Crc32LeB64,
    Base62Filter => Base62,
    Base36Filter => Base36,
    RsaSha256 => RsaSha256,
    JwtSign => JwtSign,
);

pub_zero_arg_filter!(
    B64EncFilter => B64Enc,
    B64DecFilter => B64Dec,
    /// Returns a single newline character.
    NewlineFilter => Newline,
    /// Return whether the input is a checksum-valid English BIP-39 mnemonic.
    Bip39ValidFilter => Bip39Valid,
    /// Check the Luhn checksum of at least two ASCII digits, ignoring spaces and hyphens.
    LuhnValidFilter => LuhnValid,
    /// Check generic IBAN structure and MOD-97 checksum, ignoring ASCII spaces and case.
    IbanValidFilter => IbanValid,
    /// SHA-256 hex digest.
    Sha256Filter => Sha256,
    /// Compute the CRC32 of the input and return it as a decimal number.
    Crc32Filter => Crc32,
    /// Base64 URL-safe (no '=' padding).
    B64UrlEncFilter => B64UrlEnc,
    B64UrlDecFilter => B64UrlDec,
    /// Generate a minimal JWT header for the given alg.
    JwtHeaderFilter => JwtHeader,
    /// Percent-encode for a URL.
    UrlEncodeFilter => UrlEncode,
    /// Escape string for JSON contexts.
    JsonEscapeFilter => JsonEscape,
    /// Current Unix epoch seconds.
    UnixTimestampFilter => UnixTimestamp,
    /// Current Unix epoch milliseconds.
    UnixTimestampMsFilter => UnixTimestampMs,
    /// Current ISO-8601 timestamp (UTC) with no fractional seconds.
    IsoTimestampNoFracFilter => IsoTimestampNoFrac,
    /// Current ISO-8601 timestamp (UTC).
    IsoTimestampFilter => IsoTimestamp,
    /// Current RFC-1123 timestamp in GMT.
    Rfc1123DateFilter => Rfc1123Date,
    /// Generate random UUID-v4.
    UuidFilter => Uuid,
);

const ALL_BUILTIN_KINDS: &[BuiltinKind] = &[
    BuiltinKind::Replace,
    BuiltinKind::B64UrlEnc,
    BuiltinKind::B64UrlDec,
    BuiltinKind::Sha256,
    BuiltinKind::Sha256B32,
    BuiltinKind::UrlEncode,
    BuiltinKind::JsonEscape,
    BuiltinKind::UnixTimestamp,
    BuiltinKind::UnixTimestampMs,
    BuiltinKind::IsoTimestamp,
    BuiltinKind::IsoTimestampNoFrac,
    BuiltinKind::Rfc1123Date,
    BuiltinKind::Uuid,
    BuiltinKind::MicrosoftCaskChecksumValid,
    BuiltinKind::Bip39Valid,
    BuiltinKind::LuhnValid,
    BuiltinKind::IbanValid,
    BuiltinKind::JwtHeader,
    BuiltinKind::RsaSha256,
    BuiltinKind::JwtSign,
    BuiltinKind::B64Enc,
    BuiltinKind::B64Dec,
    BuiltinKind::Newline,
    BuiltinKind::RandomString,
    BuiltinKind::Suffix,
    BuiltinKind::Prefix,
    BuiltinKind::LstripChars,
    BuiltinKind::Crc32,
    BuiltinKind::Crc32Dec,
    BuiltinKind::Crc32Hex,
    BuiltinKind::Crc32LeB64,
    BuiltinKind::Base62,
    BuiltinKind::Base36,
    BuiltinKind::HmacSha256,
    BuiltinKind::HmacSha256B64Key,
    BuiltinKind::HmacSha1,
    BuiltinKind::HmacSha384,
    BuiltinKind::HmacSha384Hex,
];

/// Register every Kingfisher filter, including the cryptographic adapters used by
/// validation and revocation templates.
pub fn register_all(builder: liquid::ParserBuilder) -> liquid::ParserBuilder {
    crypto::register_all(register_checksum_filters(builder))
}

/// Preserve legacy checksum filters and add the inexpensive SHA-2 and HMAC helpers.
pub(crate) fn register_checksum_filters(
    mut builder: liquid::ParserBuilder,
) -> liquid::ParserBuilder {
    for &kind in ALL_BUILTIN_KINDS {
        builder = builder.filter(BuiltinFilterParser(kind));
    }
    for &kind in crypto::CHECKSUM_CRYPTO_FILTERS {
        builder = builder.filter(crypto::CryptoFilterParser(kind));
    }
    builder
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose;
    use hmac::{Hmac, KeyInit, Mac};
    use liquid::{ParserBuilder, object};
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    use regex::Regex;
    use sha1::Sha1;
    use sha2::{Digest, Sha256, Sha384};

    use super::*;

    fn parser() -> liquid::Parser {
        // Build a Liquid parser with stdlib + all custom filters
        register_all(ParserBuilder::with_stdlib()).build().unwrap()
    }

    fn render(src: &str) -> String {
        parser().parse(src).unwrap().render(&object!({})).unwrap()
    }

    #[test]
    fn luhn_valid_checks_digits_and_separator_handling() {
        for input in ["4111111111111111", "4111 1111-1111 1111", "79927398713", "18"] {
            assert_eq!(render(&format!("{{{{ {input:?} | luhn_valid }}}}")), "true");
        }
        for input in [
            "",
            " - ",
            "0",
            "4111111111111112",
            "79927398714",
            "4a11111111111111",
            "４１１１１１１１１１１１１１１１",
            "4111\t111111111111",
        ] {
            // Pass control characters as globals rather than interpolating string literals.
            let template = parser().parse("{{ input | luhn_valid }}").unwrap();
            assert_eq!(template.render(&object!({"input": input})).unwrap(), "false");
        }
        assert_eq!(
            render(
                r#"{% assign valid = "4111111111111112" | luhn_valid %}{% if valid %}yes{% else %}no{% endif %}"#
            ),
            "no"
        );
    }

    #[test]
    fn iban_valid_checks_structure_case_spaces_and_mod97() {
        for input in [
            "GB82WEST12345698765432",
            "gb82 west 1234 5698 7654 32",
            "DE89370400440532013000",
            "NO9386011117947",
            "FR1420041010050500013M02606",
        ] {
            assert_eq!(render(&format!("{{{{ {input:?} | iban_valid }}}}")), "true");
        }
        for input in [
            "",
            "GB82",
            "GB82WEST12345698765433",
            "G182WEST12345698765432",
            "GBXXWEST12345698765432",
            "GB82-WEST12345698765432",
            "GB82WÉST12345698765432",
            "GB82\tWEST12345698765432",
            "GB82WEST12345698765432000000000000000",
        ] {
            let template = parser().parse("{{ input | iban_valid }}").unwrap();
            assert_eq!(template.render(&object!({"input": input})).unwrap(), "false");
        }
        // The filter checks generic structure/checksum, without a country registry.
        assert_eq!(
            render(
                r#"{% assign valid = "GB82WEST12345698765432" | iban_valid %}{% if valid %}yes{% else %}no{% endif %}"#
            ),
            "yes"
        );
    }

    // -------------------------------------------------------------------------
    // Simple one-liner helpers
    // -------------------------------------------------------------------------
    #[test]
    fn b64enc_filter() {
        assert_eq!(render(r#"{{ "hello" | b64enc }}"#), "aGVsbG8=");
    }

    #[test]
    fn b64dec_filter() {
        assert_eq!(render(r#"{{ "aGVsbG8=" | b64dec }}"#), "hello");
    }

    #[test]
    fn sha256_filter() {
        let expect = hex::encode(Sha256::digest(b"hello"));
        assert_eq!(render(r#"{{ "hello" | sha256 }}"#), expect);
    }

    #[test]
    fn base32_padded_encoding_matches_rfc4648_vectors_and_binary_boundaries() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "MY======"),
            (b"fo", "MZXQ===="),
            (b"foo", "MZXW6==="),
            (b"foob", "MZXW6YQ="),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI======"),
            (&[0x00], "AA======"),
            (&[0xff], "74======"),
            (&[0x00, 0xff], "AD7Q===="),
            (&[0x00, 0xff, 0x80], "AD7YA==="),
            (&[0x00, 0xff, 0x80, 0x00], "AD7YAAA="),
            (&[0x00, 0xff, 0x80, 0x00, 0x7f], "AD7YAAD7"),
            (&[0x00, 0xff, 0x80, 0x00, 0x7f, 0x01], "AD7YAAD7AE======"),
        ];
        for &(input, expected) in vectors {
            assert_eq!(encode_rfc4648_base32_padded(input), expected, "input {input:?}");
        }
        assert_eq!(encode_rfc4648_base32_padded(&[0xff; 5 * 1024]), "7".repeat(8 * 1024));
    }

    #[test]
    fn sha256_b32_filter_preserves_empty_binary_and_exact_length_output() {
        // Fixed expectations were independently encoded from SHA-256 digests.
        for (input, expected) in [
            ("", "4OYMIQUY7QOBJGX36TEJS35ZEQT24QPEMSNZGTFESWMRW6CSXBKQ===="),
            ("\0é中😀", "P3BQOWNK6LTMUGRILGMYBNIT5TIC7EIP7PY4OTEBFS6NJYZHIFCA===="),
        ] {
            let globals = object!({"input": input});
            let parser = parser();
            let template = parser.parse("{{ input | sha256_b32 }}").unwrap();
            assert_eq!(template.render(&globals).unwrap(), expected);
            for length in [0, 1, 4, 51, 52, 53, 55, 56, 57, 60] {
                let source = format!("{{{{ input | sha256_b32: {length} }}}}");
                let rendered = parser.parse(&source).unwrap().render(&globals).unwrap();
                let exact =
                    format!("{expected:=<length$}").chars().take(length).collect::<String>();
                assert_eq!(rendered, exact, "requested output length {length}");
            }
        }
    }

    #[test]
    fn sha256_b32_filter() {
        let expect = "FTZE3OS7WCRQ4JXIHMVMLOPCTYNRMHS4D6TUEXTTAQZWFE4LTASA====";
        assert_eq!(render(r#"{{ "hello" | sha256_b32 }}"#), expect);
        // truncate
        assert_eq!(render(r#"{{ "hello" | sha256_b32: 4 }}"#), &expect[..4]);
        // pad
        let padded = render(r#"{{ "hello" | sha256_b32: 60 }}"#);
        assert!(padded.ends_with("===="));
        assert_eq!(padded.len(), 60);
    }

    #[test]
    fn suffix_filter() {
        assert_eq!(render(r#"{{ "abcdef" | suffix: 3 }}"#), "def");
        assert_eq!(render(r#"{{ "short" | suffix: 10 }}"#), "short");
        assert_eq!(render(r#"{{ "value" | suffix: 0 }}"#), "");
    }

    #[test]
    fn prefix_filter() {
        assert_eq!(render(r#"{{ "abcdef" | prefix: 3 }}"#), "abc");
        assert_eq!(render(r#"{{ "short" | prefix: 10 }}"#), "short");
        assert_eq!(render(r#"{{ "value" | prefix: 0 }}"#), "");
    }

    #[test]
    fn crc32_and_base62_filters() {
        assert_eq!(render(r#"{{ "hello" | crc32 }}"#), "907060870");
        assert_eq!(render(r#"{{ "hello" | crc32 | base62 }}"#), "zNvy2");
        assert_eq!(render(r#"{{ "hello" | crc32 | base62: 6 }}"#), "0zNvy2");
    }

    #[test]
    fn base36_filter() {
        assert_eq!(render(r#"{{ 123456 | base36 }}"#), "2n9c");
        assert_eq!(render(r#"{{ 123456 | base36: 6 }}"#), "002n9c");
    }

    #[test]
    fn crc32_dec_filter() {
        assert_eq!(render(r#"{{ "hello" | crc32_dec }}"#), "907060870");
        assert_eq!(render(r#"{{ "hello" | crc32_dec: 6 }}"#), "060870");
    }

    #[test]
    fn crc32_hex_filter() {
        assert_eq!(render(r#"{{ "hello" | crc32_hex }}"#), "3610a686");
        assert_eq!(render(r#"{{ "hello" | crc32_hex: 4 }}"#), "a686");
        assert_eq!(render(r#"{{ "hello" | crc32_hex: 10 }}"#), "003610a686");
    }

    #[test]
    fn crc32_le_b64_filter() {
        assert_eq!(render(r#"{{ "hello" | crc32_le_b64 }}"#), "hqYQNg==");
        assert_eq!(render(r#"{{ "hello" | crc32_le_b64: 6 }}"#), "hqYQNg");
    }

    #[test]
    fn hmac_sha1_filter() {
        let key = b"key1";
        let data = b"data";
        let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
        mac.update(data);
        let expect = general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        assert_eq!(render(r#"{{ "data" | hmac_sha1: "key1" }}"#), expect);
    }

    #[test]
    fn b64url_enc_filter() {
        assert_eq!(
            render(r#"{{ "++??" | b64url_enc }}"#),
            general_purpose::URL_SAFE_NO_PAD.encode("++??")
        );
    }

    #[test]
    fn b64url_dec_filter() {
        let encoded = general_purpose::URL_SAFE_NO_PAD.encode("++??");
        assert_eq!(render(&format!("{{{{ \"{encoded}\" | b64url_dec }}}}")), "++??");
        // Also works with padding
        let padded = general_purpose::URL_SAFE.encode("hello");
        assert_eq!(render(&format!("{{{{ \"{padded}\" | b64url_dec }}}}")), "hello");
    }

    #[test]
    fn url_encode_filter() {
        assert_eq!(
            render(r#"{{ "hello world!" | url_encode }}"#),
            utf8_percent_encode("hello world!", NON_ALPHANUMERIC).to_string()
        );
    }

    #[test]
    fn json_escape_filter() {
        assert_eq!(render(r#"{{ '"hi"' | json_escape }}"#), r#""\"hi\"""#);
    }

    // -------------------------------------------------------------------------
    // JWT header
    // -------------------------------------------------------------------------
    #[test]
    fn jwt_header_filter() {
        let result = render(r#"{{ "HS256" | jwt_header }}"#);
        let decoded = general_purpose::URL_SAFE_NO_PAD.decode(&result).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(json["typ"], "JWT");
        assert_eq!(json["alg"], "HS256");
    }

    fn rsa_test_key() -> &'static rsa::PrivateKey {
        static KEY: std::sync::OnceLock<rsa::PrivateKey> = std::sync::OnceLock::new();
        KEY.get_or_init(|| rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap())
    }

    #[test]
    fn jwt_sign_builds_a_verifiable_jwt_and_preserves_claims() {
        use rsa::{
            pkcs1::{EncodeRsaPrivateKey, LineEnding},
            pkcs8::EncodePrivateKey,
            signature::Verifier,
        };

        let key = rsa_test_key();
        let verifier = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key.to_public_key());
        let template = parser().parse("Bearer {{ CLAIMS | jwt_sign: TOKEN }}").unwrap();
        let claims = r#" {"iss":"12345","iat":1,"exp":601,"custom":{"roles":["reader"]}} "#;
        for line_ending in [LineEnding::LF, LineEnding::CRLF] {
            for pem in
                [key.to_pkcs1_pem(line_ending).unwrap(), key.to_pkcs8_pem(line_ending).unwrap()]
            {
                let rendered =
                    template.render(&object!({ "TOKEN": pem.as_str(), "CLAIMS": claims })).unwrap();
                let token = rendered.strip_prefix("Bearer ").unwrap();
                let parts: Vec<_> = token.split('.').collect();
                assert_eq!(parts.len(), 3);
                let decode = |part| general_purpose::URL_SAFE_NO_PAD.decode(part).unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&decode(parts[0])).unwrap(),
                    serde_json::json!({"typ": "JWT", "alg": "RS256"})
                );
                assert_eq!(decode(parts[1]), claims.as_bytes());
                let signature =
                    rsa::pkcs1v15::Signature::try_from(decode(parts[2]).as_slice()).unwrap();
                let message = format!("{}.{}", parts[0], parts[1]);
                verifier.verify(message.as_bytes(), &signature).unwrap();
                assert!(verifier.verify(b"changed.payload", &signature).is_err());
            }
        }
    }

    #[test]
    fn jwt_sign_rejects_invalid_claims_without_disclosing_the_signing_key() {
        let template = parser().parse("{{ CLAIMS | jwt_sign: TOKEN }}").unwrap();
        let marker = "sensitive-claims-or-key-marker";
        for claims in ["not-json", "[]", "null", "true", "123", r#""string""#] {
            let error = template
                .render(&object!({"CLAIMS": claims, "TOKEN": marker}))
                .unwrap_err()
                .to_string();
            assert!(error.contains("jwt_sign: expected a JSON claims object"));
            assert!(!error.contains(marker));
        }
        for key in [
            marker.to_string(),
            pem::encode(&pem::Pem::new("PRIVATE KEY", marker)),
            pem::encode(&pem::Pem::new("ENCRYPTED PRIVATE KEY", marker)),
        ] {
            let error =
                template.render(&object!({"CLAIMS": "{}", "TOKEN": key})).unwrap_err().to_string();
            assert!(error.contains("jwt_sign:"));
            assert!(!error.contains(marker));
            assert!(!error.contains(&general_purpose::STANDARD.encode(marker)));
        }
    }

    #[test]
    fn rsa_sha256_signs_rs256_jwt_with_pkcs1_and_pkcs8_pem() {
        use rsa::{
            pkcs1::{EncodeRsaPrivateKey, LineEnding},
            pkcs8::EncodePrivateKey,
            signature::Verifier,
        };

        let key = rsa_test_key();
        let verifier = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key.to_public_key());
        let template = parser()
            .parse(
                r#"{%- assign now = "" | unix_timestamp -%}
                {%- assign iat = now | minus: 60 -%}
                {%- assign exp = now | plus: 540 -%}
                {%- capture payload -%}{"iss":{{ APP_ID | json_escape }},"iat":{{ iat }},"exp":{{ exp }}}{%- endcapture -%}
                {%- assign header = "RS256" | jwt_header -%}
                {%- assign payload = payload | b64url_enc -%}
                {%- assign signing_input = header | append: "." | append: payload -%}
                Bearer {{ signing_input }}.{{ signing_input | rsa_sha256: TOKEN }}"#,
            )
            .unwrap();

        for line_ending in [LineEnding::LF, LineEnding::CRLF] {
            for pem in
                [key.to_pkcs1_pem(line_ending).unwrap(), key.to_pkcs8_pem(line_ending).unwrap()]
            {
                let globals = object!({ "TOKEN": pem.as_str(), "APP_ID": "12345" });
                let before = utc_now_parts().0;
                let rendered = template.render(&globals).unwrap();
                let token = rendered.strip_prefix("Bearer ").unwrap();
                let (message, signature) = token.rsplit_once('.').unwrap();
                assert!(signature.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)));
                let signature = general_purpose::URL_SAFE_NO_PAD.decode(signature).unwrap();
                assert_eq!(signature.len(), 256);
                let signature = rsa::pkcs1v15::Signature::try_from(signature.as_slice()).unwrap();
                // Verify with a separate crypto implementation and reject changed claims.
                verifier.verify(message.as_bytes(), &signature).unwrap();
                assert!(verifier.verify(b"changed.payload", &signature).is_err());

                let (header, payload) = message.split_once('.').unwrap();
                let decode = |value: &str| -> serde_json::Value {
                    serde_json::from_slice(&general_purpose::URL_SAFE_NO_PAD.decode(value).unwrap())
                        .unwrap()
                };
                assert_eq!(decode(header), serde_json::json!({"typ": "JWT", "alg": "RS256"}));
                let claims = decode(payload);
                assert_eq!(claims["iss"], "12345");
                let iat = claims["iat"].as_i64().unwrap();
                assert!(iat >= before - 60);
                assert!(iat <= utc_now_parts().0 - 60);
                assert_eq!(claims["exp"].as_i64().unwrap() - iat, 600);
            }
        }
    }

    #[test]
    fn rsa_sha256_rejects_invalid_keys_without_disclosing_key_material() {
        let template = parser().parse(r#"{{ "header.payload" | rsa_sha256: TOKEN }}"#).unwrap();
        let marker = "sensitive-key-marker";
        for key in [
            String::new(),
            marker.to_string(),
            format!("-----BEGIN PRIVATE KEY-----\n{marker}\n-----END PRIVATE KEY-----"),
            pem::encode(&pem::Pem::new("PRIVATE KEY", marker)),
            pem::encode(&pem::Pem::new("RSA PRIVATE KEY", marker)),
            pem::encode(&pem::Pem::new("ENCRYPTED PRIVATE KEY", marker)),
            pem::encode(&pem::Pem::new("PUBLIC KEY", marker)),
        ] {
            let error = template.render(&object!({ "TOKEN": key })).unwrap_err().to_string();
            assert!(error.contains("rsa_sha256:"));
            assert!(!error.contains(marker));
            assert!(!error.contains(&general_purpose::STANDARD.encode(marker)));
        }

        // A well-formed non-RSA PKCS#8 key is also rejected.
        use aws_lc_rs::signature::Ed25519KeyPair;
        let ed25519 =
            Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let pem = pem::encode(&pem::Pem::new("PRIVATE KEY", ed25519.as_ref()));
        let error = template.render(&object!({ "TOKEN": pem })).unwrap_err().to_string();
        assert!(error.contains("rsa_sha256: invalid RSA private key"));
    }

    // -------------------------------------------------------------------------
    // HMAC helpers
    // -------------------------------------------------------------------------
    #[test]
    fn hmac_sha256_filter() {
        let key = b"secret";
        let data = b"hi!";
        // expected value
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(data);
        let expect = general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        assert_eq!(render(r#"{{ "hi!" | hmac_sha256: "secret" }}"#), expect);
    }

    #[test]
    fn hmac_sha256_b64key_filter() {
        // Key is base64-encoded; the filter must decode it to raw bytes before HMAC.
        let raw_key: &[u8] = &[0x00, 0x80, 0xFF, 0x42, 0xDE, 0xAD, 0xBE, 0xEF];
        let b64_key = general_purpose::STANDARD.encode(raw_key);

        let data = b"hello azure";
        let mut mac = Hmac::<Sha256>::new_from_slice(raw_key).unwrap();
        mac.update(data);
        let expect = general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        let template = format!(r#"{{{{ "hello azure" | hmac_sha256_b64key: "{b64_key}" }}}}"#);
        assert_eq!(render(&template), expect);
    }

    #[test]
    fn hmac_sha384_filter() {
        let key = b"topsecret";
        let data = b"payload";
        let mut mac = Hmac::<Sha384>::new_from_slice(key).unwrap();
        mac.update(data);
        let expect = general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        assert_eq!(render(r#"{{ "payload" | hmac_sha384: "topsecret" }}"#), expect);
    }

    #[test]
    fn hmac_sha384_hex_filter() {
        use std::fmt::Write as _;

        let key = b"topsecret";
        let data = b"payload";
        let mut mac = Hmac::<Sha384>::new_from_slice(key).unwrap();
        mac.update(data);

        let bytes = mac.finalize().into_bytes();
        let mut expect = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(&mut expect, "{byte:02x}");
        }

        assert_eq!(render(r#"{{ "payload" | hmac_sha384_hex: "topsecret" }}"#), expect);
    }

    // -------------------------------------------------------------------------
    // Random string
    // -------------------------------------------------------------------------
    #[test]
    fn random_string_filter_default_len() {
        let out = render(r#"{{ "" | random_string }}"#);
        assert_eq!(out.len(), 32);
        assert!(out.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn random_string_filter_custom_len() {
        let out = render(r#"{{ 10 | random_string }}"#);
        assert_eq!(out.len(), 10);
    }

    #[test]
    fn filters_reject_excessive_output_lengths() {
        let p = parser();
        for tmpl in [
            r#"{{ "" | random_string: 1000000000 }}"#,
            r#"{{ "1000000000" | random_string }}"#,
            r#"{{ "hello" | sha256_b32: 1000000000 }}"#,
            r#"{{ 42 | base62: 1000000000 }}"#,
            r#"{{ 42 | base36: 1000000000 }}"#,
        ] {
            let parsed = p.parse(tmpl).unwrap();
            let err = parsed.render(&object!({})).unwrap_err().to_string();
            assert!(
                err.contains("exceeds maximum allowed"),
                "expected length cap error for {tmpl}, got: {err}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Time helpers
    // -------------------------------------------------------------------------
    #[test]
    fn unix_timestamp_filter_is_nowish() {
        let tmpl_val: i64 = render(r#"{{ "" | unix_timestamp }}"#).parse().unwrap();
        let now = utc_now_parts().0;
        assert!((now - tmpl_val).abs() < 5, "timestamp differs by >5 s");
    }

    #[test]
    fn unix_timestamp_ms_filter_is_nowish() {
        let tmpl_val: i64 = render(r#"{{ "" | unix_timestamp_ms }}"#).parse().unwrap();
        let (secs, nanos) = utc_now_parts();
        let now = secs * 1_000 + i64::from(nanos / 1_000_000);
        assert!((now - tmpl_val).abs() < 5_000, "timestamp differs by >5 s");
    }

    #[test]
    fn iso_timestamp_filter_parses() {
        let out = render(r#"{{ "" | iso_timestamp }}"#);
        let iso_re = Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$").unwrap();
        assert!(iso_re.is_match(&out), "unexpected ISO-8601 timestamp: {out}");
    }

    // -------------------------------------------------------------------------
    // UUID
    // -------------------------------------------------------------------------
    #[test]
    fn uuid_filter_format() {
        let uuid_re =
            Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
                .unwrap();
        let v = render(r#"{{ "" | uuid }}"#);
        assert!(uuid_re.is_match(&v));
    }

    #[test]
    fn bip39_valid_filter_accepts_standard_lengths_and_whitespace() {
        for phrase in [
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon address",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon admit",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
        ] {
            assert_eq!(render(&format!(r#"{{{{ {phrase:?} | bip39_valid }}}}"#)), "true");
        }

        let spaced = "abandon  abandon\tabandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert_eq!(render(&format!(r#"{{{{ "{spaced}" | bip39_valid }}}}"#)), "true");
    }

    #[test]
    fn bip39_valid_filter_rejects_bad_checksum_and_oversized_input() {
        assert_eq!(
            render(
                r#"{{ "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon" | bip39_valid }}"#
            ),
            "false"
        );
        let oversized = "abandon ".repeat(81);
        assert_eq!(render(&format!(r#"{{{{ {oversized:?} | bip39_valid }}}}"#)), "false");
    }

    #[test]
    fn bip39_valid_filter_is_boolean_in_conditionals() {
        assert_eq!(
            render(
                r#"{% assign valid = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" | bip39_valid %}{% if valid %}valid{% else %}invalid{% endif %}"#
            ),
            "valid"
        );
        assert_eq!(
            render(
                r#"{% assign valid = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon" | bip39_valid %}{% if valid %}valid{% else %}invalid{% endif %}"#
            ),
            "invalid"
        );
    }

    #[test]
    fn rfc1123_date_filter_format() {
        let out = render(r#"{{ "" | rfc1123_date }}"#);
        assert!(out.ends_with(" GMT"), "unexpected RFC-1123 date: {out}");
        let re = Regex::new(
            r"^(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat), \d{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$",
        )
        .unwrap();
        assert!(re.is_match(&out), "unexpected RFC-1123 date: {out}");
    }
    // -------------------------------------------------------------------------
    // Replace filter
    // -------------------------------------------------------------------------
    #[test]
    fn replace_filter() {
        assert_eq!(render(r#"{{ "hello world" | replace: "world", "mars" }}"#), "hello mars");
    }

    #[test]
    fn lstrip_chars_single() {
        assert_eq!(render(r#"{{ "000abc" | lstrip_chars: "0" }}"#), "abc");
    }

    #[test]
    fn lstrip_chars_multiple_chars() {
        assert_eq!(render(r#"{{ "-=--token" | lstrip_chars: "-=" }}"#), "token");
    }

    // -------------------------------------------------------------------------
    // iso_timestamp_no_frac filter
    // -------------------------------------------------------------------------
    #[test]
    fn iso_timestamp_no_frac_filter() {
        let ts = render(r#"{{ "" | iso_timestamp_no_frac }}"#);
        assert!(!ts.contains('.'), "timestamp should not include fractional seconds: {ts}");
        let iso_re = Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$").unwrap();
        assert!(iso_re.is_match(&ts), "unexpected ISO-8601 timestamp: {ts}");
    }
}

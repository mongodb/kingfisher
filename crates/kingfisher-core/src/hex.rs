//! Minimal zero-dependency hexadecimal encoding and decoding.

use std::fmt;

/// Error returned when decoding a hexadecimal string fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FromHexError {
    /// Input had an odd number of bytes.
    OddLength,
    /// Input contained a non-hexadecimal character at `index`.
    InvalidHexCharacter { c: char, index: usize },
    /// Input length did not match the expected fixed buffer size.
    InvalidStringLength,
}

impl fmt::Display for FromHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OddLength => f.write_str("Odd number of digits"),
            Self::InvalidHexCharacter { c, index } => {
                write!(f, "Invalid character {c:?} at position {index}")
            }
            Self::InvalidStringLength => f.write_str("Invalid string length"),
        }
    }
}

impl std::error::Error for FromHexError {}

#[inline]
fn val(b: u8, index: usize) -> Result<u8, FromHexError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(FromHexError::InvalidHexCharacter { c: b as char, index }),
    }
}

/// Encodes `bytes` as a lowercase hexadecimal `String`.
#[inline]
pub fn encode<T: AsRef<[u8]>>(bytes: T) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let src = bytes.as_ref();
    let mut out = Vec::with_capacity(src.len() * 2);
    for &b in src {
        out.push(TABLE[(b >> 4) as usize]);
        out.push(TABLE[(b & 0x0f) as usize]);
    }
    // SAFETY: `TABLE` contains only ASCII bytes.
    unsafe { String::from_utf8_unchecked(out) }
}

/// Encodes `bytes` as an uppercase hexadecimal `String`.
#[inline]
pub fn encode_upper<T: AsRef<[u8]>>(bytes: T) -> String {
    const TABLE: &[u8; 16] = b"0123456789ABCDEF";
    let src = bytes.as_ref();
    let mut out = Vec::with_capacity(src.len() * 2);
    for &b in src {
        out.push(TABLE[(b >> 4) as usize]);
        out.push(TABLE[(b & 0x0f) as usize]);
    }
    // SAFETY: `TABLE` contains only ASCII bytes.
    unsafe { String::from_utf8_unchecked(out) }
}

/// Decodes a hexadecimal string or byte slice into bytes.
#[inline]
pub fn decode<T: AsRef<[u8]>>(input: T) -> Result<Vec<u8>, FromHexError> {
    let bytes = input.as_ref();
    if bytes.len() % 2 != 0 {
        return Err(FromHexError::OddLength);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = val(bytes[i], i)?;
        let lo = val(bytes[i + 1], i + 1)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

/// Decodes a hexadecimal string into an exact-length output buffer.
#[inline]
pub fn decode_to_slice<T: AsRef<[u8]>>(input: T, out: &mut [u8]) -> Result<(), FromHexError> {
    let bytes = input.as_ref();
    if bytes.len() % 2 != 0 {
        return Err(FromHexError::OddLength);
    }
    if bytes.len() / 2 != out.len() {
        return Err(FromHexError::InvalidStringLength);
    }
    for (slot, chunk) in out.iter_mut().enumerate() {
        let i = slot * 2;
        let hi = val(bytes[i], i)?;
        let lo = val(bytes[i + 1], i + 1)?;
        *chunk = (hi << 4) | lo;
    }
    Ok(())
}

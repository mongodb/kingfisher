//! Minimal hash, HMAC, and OS-CSPRNG helpers backed by `aws-lc-rs` plus pure-Rust MD5.

use aws_lc_rs::{
    digest::{self, Context, SHA1_FOR_LEGACY_USE_ONLY, SHA256, SHA384, SHA512},
    hmac::{self, HMAC_SHA1_FOR_LEGACY_USE_ONLY, HMAC_SHA256, HMAC_SHA384, HMAC_SHA512},
    rand::{SecureRandom, SystemRandom},
};

pub fn sha1(data: &[u8]) -> [u8; 20] {
    digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().try_into().unwrap()
}

pub fn sha1_parts(parts: &[&[u8]]) -> [u8; 20] {
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    for p in parts {
        ctx.update(p);
    }
    ctx.finish().as_ref().try_into().unwrap()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    digest::digest(&SHA256, data).as_ref().try_into().unwrap()
}

pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    for p in parts {
        ctx.update(p);
    }
    ctx.finish().as_ref().try_into().unwrap()
}

pub fn sha384(data: &[u8]) -> [u8; 48] {
    digest::digest(&SHA384, data).as_ref().try_into().unwrap()
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    digest::digest(&SHA512, data).as_ref().try_into().unwrap()
}

#[cfg(feature = "__cli-internals")]
pub struct Sha256Hasher(Context);

#[cfg(feature = "__cli-internals")]
impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "__cli-internals")]
impl Sha256Hasher {
    pub fn new() -> Self {
        Self(Context::new(&SHA256))
    }
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    pub fn finalize(self) -> [u8; 32] {
        self.0.finish().as_ref().try_into().unwrap()
    }
}

#[cfg(feature = "__cli-internals")]
pub struct Sha384Hasher(Context);

#[cfg(feature = "__cli-internals")]
impl Default for Sha384Hasher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "__cli-internals")]
impl Sha384Hasher {
    pub fn new() -> Self {
        Self(Context::new(&SHA384))
    }
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    pub fn finalize(self) -> [u8; 48] {
        self.0.finish().as_ref().try_into().unwrap()
    }
}

#[cfg(feature = "__cli-internals")]
pub struct Sha512Hasher(Context);

#[cfg(feature = "__cli-internals")]
impl Default for Sha512Hasher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "__cli-internals")]
impl Sha512Hasher {
    pub fn new() -> Self {
        Self(Context::new(&SHA512))
    }
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    pub fn finalize(self) -> [u8; 64] {
        self.0.finish().as_ref().try_into().unwrap()
    }
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let k = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    hmac::sign(&k, data).as_ref().try_into().unwrap()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().try_into().unwrap()
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let k = hmac::Key::new(HMAC_SHA384, key);
    hmac::sign(&k, data).as_ref().try_into().unwrap()
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let k = hmac::Key::new(HMAC_SHA512, key);
    hmac::sign(&k, data).as_ref().try_into().unwrap()
}

pub fn fill_random(dest: &mut [u8]) {
    SystemRandom::new().fill(dest).expect("OS CSPRNG unavailable");
}

pub fn random_u16() -> u16 {
    let mut buf = [0u8; 2];
    fill_random(&mut buf);
    u16::from_le_bytes(buf)
}

pub fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    fill_random(&mut buf);
    u64::from_le_bytes(buf)
}

/// Uniform random `u64` in the inclusive range `min..=max`.
pub fn random_range_u64(min: u64, max: u64) -> u64 {
    if min >= max {
        return min;
    }
    let span = max - min;
    if span == u64::MAX {
        return random_u64();
    }
    let count = span + 1;
    let zone = u64::MAX - (u64::MAX % count);
    loop {
        let v = random_u64();
        if v < zone {
            return min + (v % count);
        }
    }
}

/// Pure-Rust RFC 1321 MD5 digest (used only for legacy database/expression protocols).
pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

    let process_block = |state: &mut [u32; 4], block: &[u8; 64]| {
        let mut m = [0u32; 16];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*chunk);
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]).rotate_left(S[i]),
            );
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    };

    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        process_block(&mut state, block);
    }

    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        process_block(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_le_bytes());
    process_block(&mut state, &tail);

    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

pub(crate) fn md5_parts(parts: &[&[u8]]) -> [u8; 16] {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut buf = Vec::with_capacity(total);
    for p in parts {
        buf.extend_from_slice(p);
    }
    md5(&buf)
}

#[cfg(test)]
mod tests {
    use kingfisher_core::hex;

    use super::*;

    #[test]
    fn md5_rfc1321_vectors() {
        let cases = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            ("abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(hex::encode(md5(input.as_bytes())), expected, "input={input:?}");
        }
    }
}

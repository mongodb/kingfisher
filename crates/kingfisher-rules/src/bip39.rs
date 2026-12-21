//! Compact English BIP-39 mnemonic validation and PBKDF2-HMAC-SHA512 seed derivation.
//!
//! Uses a gzip-compressed canonical English wordlist (lazy-decompressed on first use)
//! alongside the workspace's existing `sha2` and `aws-lc-rs` crates, avoiding the
//! separate `bip39` + `bitcoin_hashes` dependency stack.

use std::{io::Read, num::NonZeroU32, sync::OnceLock};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Upper bound matching the maximum length of a valid 24-word English BIP-39 phrase with
/// generous surrounding/inter-word whitespace.
pub const MAX_MNEMONIC_BYTES: usize = 640;

const WORD_COUNT: usize = 2048;
const MAX_WORDS: usize = 24;
const PBKDF2_ITERATIONS: u32 = 2048;

static ENGLISH_WORDLIST_GZ: &[u8] = include_bytes!("../data/bip39-english.txt.gz");

struct WordList {
    packed: String,
    offsets: Vec<u16>,
}

impl WordList {
    fn load() -> &'static Self {
        static CACHE: OnceLock<WordList> = OnceLock::new();
        CACHE.get_or_init(|| {
            let mut decoder = GzDecoder::new(ENGLISH_WORDLIST_GZ);
            let mut raw = String::with_capacity(13_200);
            decoder.read_to_string(&mut raw).expect("embedded BIP-39 English wordlist is valid gz");

            let mut packed = String::with_capacity(11_100);
            let mut offsets = Vec::with_capacity(WORD_COUNT + 1);
            offsets.push(0);
            for line in raw.lines() {
                packed.push_str(line);
                offsets.push(u16::try_from(packed.len()).expect("BIP-39 wordlist fits in u16"));
            }
            debug_assert_eq!(offsets.len(), WORD_COUNT + 1);
            Self { packed, offsets }
        })
    }

    #[inline]
    fn word(&self, idx: usize) -> &str {
        let start = usize::from(self.offsets[idx]);
        let end = usize::from(self.offsets[idx + 1]);
        &self.packed[start..end]
    }

    fn find(&self, candidate: &str) -> Option<u16> {
        let mut lo = 0usize;
        let mut hi = WORD_COUNT;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.word(mid).cmp(candidate) {
                std::cmp::Ordering::Equal => return Some(mid as u16),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }
}

fn parse_english_indices(input: &str) -> Option<(Zeroizing<[u16; MAX_WORDS]>, usize)> {
    if input.len() > MAX_MNEMONIC_BYTES {
        return None;
    }

    let list = WordList::load();
    let mut indices = Zeroizing::new([0u16; MAX_WORDS]);
    let mut count = 0usize;

    for word in input.split_whitespace() {
        if count == MAX_WORDS {
            return None;
        }
        indices[count] = list.find(word)?;
        count += 1;
    }

    if !(12..=MAX_WORDS).contains(&count) || !count.is_multiple_of(3) {
        return None;
    }

    let mut packed = Zeroizing::new([0u8; 33]);
    let mut bit_pos = 0usize;
    for &idx in &indices[..count] {
        for shift in (0..11).rev() {
            if ((idx >> shift) & 1) != 0 {
                packed[bit_pos / 8] |= 1 << (7 - (bit_pos % 8));
            }
            bit_pos += 1;
        }
    }

    let checksum_bits = count / 3;
    let entropy_bytes = checksum_bits * 4;
    let digest = Sha256::digest(&packed[..entropy_bytes]);
    let mask = 0xFFu8 << (8 - checksum_bits);
    if (packed[entropy_bytes] & mask) != (digest[0] & mask) {
        return None;
    }

    Some((indices, count))
}

/// Returns `true` only if `input` is a checksum-valid 12/15/18/21/24-word English BIP-39
/// mnemonic. Temporary index and entropy buffers are wiped on drop.
pub fn is_valid_english_mnemonic(input: &str) -> bool {
    parse_english_indices(input).is_some()
}

/// Validates an English BIP-39 mnemonic and derives its 64-byte seed using PBKDF2-HMAC-SHA512
/// (2048 rounds) with the given passphrase.
pub fn english_mnemonic_to_seed(input: &str, passphrase: &str) -> Option<Zeroizing<[u8; 64]>> {
    let (indices, count) = parse_english_indices(input)?;
    let list = WordList::load();

    let mut normalized = Zeroizing::new(String::with_capacity(count * 9));
    for (i, &idx) in indices[..count].iter().enumerate() {
        if i > 0 {
            normalized.push(' ');
        }
        normalized.push_str(list.word(usize::from(idx)));
    }

    let mut salt = Zeroizing::new(String::with_capacity(8 + passphrase.len()));
    salt.push_str("mnemonic");
    salt.push_str(passphrase);

    let mut seed = Zeroizing::new([0u8; 64]);
    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512,
        NonZeroU32::new(PBKDF2_ITERATIONS).expect("non-zero PBKDF2 iterations"),
        salt.as_bytes(),
        normalized.as_bytes(),
        seed.as_mut(),
    );

    Some(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_known_bip39_vectors_and_rejects_bad_checksums() {
        // Official BIP-39 test vector (12 words, all-zero entropy)
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(is_valid_english_mnemonic(phrase));

        // Official BIP-39 seed for empty passphrase ("")
        let seed = english_mnemonic_to_seed(phrase, "").expect("valid mnemonic");
        assert_eq!(
            hex::encode(seed.as_slice()),
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        );

        // Official BIP-39 seed for passphrase "TREZOR"
        let seed_trezor = english_mnemonic_to_seed(phrase, "TREZOR").expect("valid mnemonic");
        assert_eq!(
            hex::encode(seed_trezor.as_slice()),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );

        // Bad checksum
        assert!(!is_valid_english_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
        ));
        // Wrong word count
        assert!(!is_valid_english_mnemonic("abandon abandon abandon about"));
        // Unknown word
        assert!(!is_valid_english_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword"
        ));
    }
}

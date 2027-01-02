//! Compact storage and zero-fancy-regex implementation for the cl100k_base tokenizer
//! used by Betterleaks filters.
//!
//! Keeps exact cl100k merge ranks and splitting semantics while avoiding `tiktoken-rs`
//! and `fancy-regex` at runtime. Exhaustive rank and Unicode proptest parity checks
//! against `tiktoken-rs` run in unit tests.

use std::{io::Read, sync::LazyLock};

use anyhow::{Context, Result, ensure};
use kingfisher_core::fx_hash::FxHashMap;
use lzma_rust2::XzReader;
#[cfg(test)]
use regex::Regex;

#[path = "../build_support/tokenizer_data.rs"]
mod data;

const VOCABULARY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cl100k-base.bin.xz"));

// Code points where Rust's `char::is_alphabetic` (`Alphabetic` property) is true but
// Unicode General Category `Letter` (`\p{L}`, matching `tiktoken-rs` / `regex-syntax`
// Unicode 16.0) is false (`Other_Alphabetic`, `Nl`, and Unicode 17.0/18.0 additions).
#[rustfmt::skip]
const ALPHABETIC_NON_LETTER: &[(u32, u32)] = &[
    (0x0345, 0x0345), (0x0363, 0x036F), (0x0558, 0x0558), (0x058B, 0x058C),
    (0x05B0, 0x05BD), (0x05BF, 0x05BF), (0x05C1, 0x05C2), (0x05C4, 0x05C5),
    (0x05C7, 0x05C9), (0x0610, 0x061A), (0x064B, 0x0657), (0x0659, 0x065F),
    (0x0670, 0x0670), (0x06D6, 0x06DC), (0x06E1, 0x06E4), (0x06E7, 0x06E8),
    (0x06ED, 0x06ED), (0x0711, 0x0711), (0x0730, 0x073F), (0x07A6, 0x07B0),
    (0x0816, 0x0817), (0x081B, 0x0823), (0x0825, 0x0827), (0x0829, 0x082C),
    (0x088F, 0x088F), (0x0897, 0x0897), (0x08D4, 0x08DF), (0x08E3, 0x08E9),
    (0x08F0, 0x0903), (0x093A, 0x093B), (0x093E, 0x094C), (0x094E, 0x094F),
    (0x0955, 0x0957), (0x0962, 0x0963), (0x0981, 0x0983), (0x09BE, 0x09C4),
    (0x09C7, 0x09C8), (0x09CB, 0x09CC), (0x09D7, 0x09D7), (0x09E2, 0x09E3),
    (0x0A01, 0x0A03), (0x0A3E, 0x0A42), (0x0A47, 0x0A48), (0x0A4B, 0x0A4C),
    (0x0A51, 0x0A51), (0x0A70, 0x0A71), (0x0A75, 0x0A75), (0x0A81, 0x0A83),
    (0x0ABE, 0x0AC5), (0x0AC7, 0x0AC9), (0x0ACB, 0x0ACC), (0x0AE2, 0x0AE3),
    (0x0AFA, 0x0AFC), (0x0B01, 0x0B03), (0x0B3E, 0x0B44), (0x0B47, 0x0B48),
    (0x0B4B, 0x0B4C), (0x0B56, 0x0B57), (0x0B62, 0x0B63), (0x0B82, 0x0B82),
    (0x0BBE, 0x0BC2), (0x0BC6, 0x0BC8), (0x0BCA, 0x0BCC), (0x0BD7, 0x0BD7),
    (0x0C00, 0x0C04), (0x0C3E, 0x0C44), (0x0C46, 0x0C48), (0x0C4A, 0x0C4C),
    (0x0C55, 0x0C56), (0x0C5C, 0x0C5C), (0x0C62, 0x0C63), (0x0C81, 0x0C83),
    (0x0CBE, 0x0CC4), (0x0CC6, 0x0CC8), (0x0CCA, 0x0CCC), (0x0CD5, 0x0CD6),
    (0x0CDC, 0x0CDC), (0x0CE2, 0x0CE3), (0x0CF3, 0x0CF3), (0x0D00, 0x0D03),
    (0x0D3E, 0x0D44), (0x0D46, 0x0D48), (0x0D4A, 0x0D4C), (0x0D57, 0x0D57),
    (0x0D62, 0x0D63), (0x0D81, 0x0D83), (0x0DCF, 0x0DD4), (0x0DD6, 0x0DD6),
    (0x0DD8, 0x0DDF), (0x0DF2, 0x0DF3), (0x0E31, 0x0E31), (0x0E34, 0x0E3A),
    (0x0E4D, 0x0E4D), (0x0EB1, 0x0EB1), (0x0EB4, 0x0EB9), (0x0EBB, 0x0EBC),
    (0x0ECD, 0x0ECD), (0x0F71, 0x0F83), (0x0F8D, 0x0F97), (0x0F99, 0x0FBC),
    (0x102B, 0x1036), (0x1038, 0x1038), (0x103B, 0x103E), (0x1056, 0x1059),
    (0x105E, 0x1060), (0x1062, 0x1064), (0x1067, 0x106D), (0x1071, 0x1074),
    (0x1082, 0x108D), (0x108F, 0x108F), (0x109A, 0x109D), (0x16EE, 0x16F0),
    (0x1712, 0x1713), (0x1732, 0x1733), (0x1752, 0x1753), (0x1772, 0x1773),
    (0x17B6, 0x17C8), (0x1885, 0x1886), (0x18A9, 0x18A9), (0x1920, 0x192B),
    (0x1930, 0x1938), (0x1A17, 0x1A1B), (0x1A55, 0x1A5E), (0x1A61, 0x1A74),
    (0x1ABF, 0x1AC0), (0x1ACC, 0x1ACE), (0x1B00, 0x1B04), (0x1B35, 0x1B43),
    (0x1B80, 0x1B82), (0x1BA1, 0x1BA9), (0x1BAC, 0x1BAD), (0x1BE7, 0x1BF1),
    (0x1C24, 0x1C36), (0x1DD3, 0x1DF4), (0x208F, 0x208F), (0x209D, 0x209F),
    (0x2160, 0x2182), (0x2185, 0x2188), (0x24B6, 0x24E9), (0x2DE0, 0x2DFF),
    (0x3007, 0x3007), (0x3021, 0x3029), (0x3038, 0x303A), (0xA674, 0xA67B),
    (0xA69E, 0xA69F), (0xA6E6, 0xA6EF), (0xA7CE, 0xA7CF), (0xA7D2, 0xA7D2),
    (0xA7D4, 0xA7D4), (0xA7DD, 0xA7DD), (0xA7E2, 0xA7E2), (0xA7F1, 0xA7F1),
    (0xA802, 0xA802), (0xA80B, 0xA80B), (0xA823, 0xA827), (0xA880, 0xA881),
    (0xA8B4, 0xA8C3), (0xA8C5, 0xA8C5), (0xA8FF, 0xA8FF), (0xA926, 0xA92A),
    (0xA947, 0xA952), (0xA980, 0xA983), (0xA9B4, 0xA9BF), (0xA9E5, 0xA9E5),
    (0xAA29, 0xAA36), (0xAA43, 0xAA43), (0xAA4C, 0xAA4D), (0xAA7B, 0xAA7D),
    (0xAAB0, 0xAAB0), (0xAAB2, 0xAAB4), (0xAAB7, 0xAAB8), (0xAABE, 0xAABE),
    (0xAAEB, 0xAAEF), (0xAAF5, 0xAAF5), (0xAB6C, 0xAB6D), (0xABE3, 0xABEA),
    (0xFB1E, 0xFB1E), (0x10140, 0x10174), (0x10341, 0x10341), (0x1034A, 0x1034A),
    (0x10376, 0x1037A), (0x103D1, 0x103D5), (0x107BB, 0x107BF), (0x10940, 0x10959),
    (0x10A01, 0x10A03), (0x10A05, 0x10A06), (0x10A0C, 0x10A0F), (0x10D24, 0x10D27),
    (0x10D69, 0x10D69), (0x10EAB, 0x10EAC), (0x10EC5, 0x10EC7), (0x10ECB, 0x10ECD),
    (0x10ED9, 0x10EEE), (0x10EF3, 0x10EF3), (0x10EF5, 0x10EF5), (0x10EF7, 0x10EF8),
    (0x10EFA, 0x10EFC), (0x11000, 0x11002), (0x11038, 0x11045), (0x11073, 0x11074),
    (0x11080, 0x11082), (0x110B0, 0x110B8), (0x110C2, 0x110C2), (0x11100, 0x11102),
    (0x11127, 0x11132), (0x11145, 0x11146), (0x11180, 0x11182), (0x111B3, 0x111BF),
    (0x111CE, 0x111CF), (0x1122C, 0x11234), (0x11237, 0x11237), (0x1123E, 0x1123E),
    (0x11241, 0x11241), (0x112DF, 0x112E8), (0x11300, 0x11303), (0x1133E, 0x11344),
    (0x11347, 0x11348), (0x1134B, 0x1134C), (0x11357, 0x11357), (0x11362, 0x11363),
    (0x113B8, 0x113C0), (0x113C2, 0x113C2), (0x113C5, 0x113C5), (0x113C7, 0x113CA),
    (0x113CC, 0x113CD), (0x11435, 0x11441), (0x11443, 0x11445), (0x114B0, 0x114C1),
    (0x115AF, 0x115B5), (0x115B8, 0x115BE), (0x115DC, 0x115DD), (0x11630, 0x1163E),
    (0x11640, 0x11640), (0x116AB, 0x116B5), (0x1171D, 0x1172A), (0x1182C, 0x11838),
    (0x11930, 0x11935), (0x11937, 0x11938), (0x1193B, 0x1193C), (0x11940, 0x11940),
    (0x11942, 0x11942), (0x119D1, 0x119D7), (0x119DA, 0x119DF), (0x119E4, 0x119E4),
    (0x11A01, 0x11A0A), (0x11A35, 0x11A39), (0x11A3B, 0x11A3E), (0x11A51, 0x11A5B),
    (0x11A8A, 0x11A97), (0x11B0A, 0x11B0A), (0x11B60, 0x11B67), (0x11C2F, 0x11C36),
    (0x11C38, 0x11C3E), (0x11C92, 0x11CA7), (0x11CA9, 0x11CB6), (0x11D31, 0x11D36),
    (0x11D3A, 0x11D3A), (0x11D3C, 0x11D3D), (0x11D3F, 0x11D41), (0x11D43, 0x11D43),
    (0x11D47, 0x11D47), (0x11D8A, 0x11D8E), (0x11D90, 0x11D91), (0x11D93, 0x11D96),
    (0x11DB0, 0x11DDB), (0x11DF0, 0x11DF1), (0x11EF3, 0x11EF6), (0x11F00, 0x11F01),
    (0x11F03, 0x11F03), (0x11F34, 0x11F3A), (0x11F3E, 0x11F40), (0x12400, 0x1246F),
    (0x12475, 0x1247F), (0x12550, 0x12686), (0x1611E, 0x1612E), (0x16EA0, 0x16EB8),
    (0x16EBB, 0x16ED3), (0x16F4F, 0x16F4F), (0x16F51, 0x16F87), (0x16F8F, 0x16F92),
    (0x16FF0, 0x16FF6), (0x187F8, 0x187FF), (0x18CD6, 0x18CDA), (0x18D09, 0x18D20),
    (0x18D80, 0x18DF2), (0x18E00, 0x19191), (0x191A0, 0x191D2), (0x1B123, 0x1B128),
    (0x1B168, 0x1B168), (0x1BC9E, 0x1BC9E), (0x1D6A6, 0x1D6A6), (0x1DF1F, 0x1DF24),
    (0x1DF2B, 0x1DF81), (0x1DF90, 0x1DF96), (0x1DFCD, 0x1E006), (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021), (0x1E023, 0x1E024), (0x1E026, 0x1E02A), (0x1E08F, 0x1E08F),
    (0x1E6C0, 0x1E6DE), (0x1E6E0, 0x1E6F5), (0x1E6FE, 0x1E6FF), (0x1E947, 0x1E947),
    (0x1F130, 0x1F149), (0x1F150, 0x1F169), (0x1F170, 0x1F189), (0x2B73A, 0x2B73F),
    (0x2B81E, 0x2B81E), (0x2CEA2, 0x2CEAD), (0x323B0, 0x33479), (0x3D000, 0x3FC3F),
];

#[inline]
fn is_unicode_letter(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphabetic();
    }
    if !c.is_alphabetic() {
        return false;
    }
    let cp = c as u32;
    ALPHABETIC_NON_LETTER
        .binary_search_by(|&(start, end)| {
            if cp < start {
                std::cmp::Ordering::Greater
            } else if cp > end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_err()
}

#[inline]
fn is_unicode_number(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    c.is_numeric()
        && !matches!(
            c,
            '\u{11DE0}'..='\u{11DE9}'
                | '\u{1246F}'
                | '\u{12475}'..='\u{1247F}'
                | '\u{12550}'..='\u{12686}'
                | '\u{16FF4}'..='\u{16FF6}'
        )
}

#[inline]
fn is_punct_like(c: char) -> bool {
    !c.is_whitespace() && !is_unicode_letter(c) && !is_unicode_number(c)
}

pub(crate) struct Cl100kTokenizer {
    encoder: FxHashMap<Vec<u8>, u32>,
    #[cfg(test)]
    decoder: Vec<Vec<u8>>,
    #[cfg(test)]
    special_tokens: FxHashMap<&'static str, u32>,
    #[cfg(test)]
    special_regex: Regex,
}

impl Cl100kTokenizer {
    pub(crate) fn encode_ordinary(&self, text: &str) -> Vec<u32> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < text.len() {
            let end = next_piece_end(text, pos);
            let piece = &text.as_bytes()[pos..end];
            if let Some(&rank) = self.encoder.get(piece) {
                out.push(rank);
            } else {
                byte_pair_encode(piece, &self.encoder, &mut out);
            }
            pos = end;
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn decode_bytes(&self, tokens: &[u32]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for &tok in tokens {
            let bytes = self
                .decoder
                .get(tok as usize)
                .ok_or_else(|| anyhow::anyhow!("unknown token rank {tok}"))?;
            out.extend_from_slice(bytes);
        }
        Ok(out)
    }

    #[cfg(test)]
    fn encode_with_special_tokens(&self, text: &str) -> Vec<u32> {
        let mut out = Vec::new();
        let mut start = 0;
        for m in self.special_regex.find_iter(text) {
            if m.start() > start {
                out.extend(self.encode_ordinary(&text[start..m.start()]));
            }
            out.push(self.special_tokens[m.as_str()]);
            start = m.end();
        }
        if start < text.len() {
            out.extend(self.encode_ordinary(&text[start..]));
        }
        out
    }
}

fn byte_pair_encode(piece: &[u8], ranks: &FxHashMap<Vec<u8>, u32>, out: &mut Vec<u32>) {
    if piece.len() < 2 {
        if let Some(&rank) = ranks.get(piece) {
            out.push(rank);
        }
        return;
    }
    // Linear searches and Vec::remove are cheap for ordinary short candidates, but
    // quadratic on a long uninterrupted run of letters, punctuation or whitespace.
    if piece.len() >= 100 {
        return encode_long_piece(piece, ranks, out);
    }

    // Track `(byte_start, merge_rank_of_pair_starting_at_this_part)` plus sentinel.
    let mut parts: Vec<(usize, u32)> = Vec::with_capacity(piece.len() + 1);
    let mut min_rank = (u32::MAX, usize::MAX);
    for i in 0..piece.len() - 1 {
        let rank = ranks.get(&piece[i..i + 2]).copied().unwrap_or(u32::MAX);
        if rank < min_rank.0 {
            min_rank = (rank, i);
        }
        parts.push((i, rank));
    }
    parts.push((piece.len() - 1, u32::MAX));
    parts.push((piece.len(), u32::MAX));

    let pair_rank = |parts: &[(usize, u32)], i: usize| -> u32 {
        if i + 3 < parts.len() {
            ranks.get(&piece[parts[i].0..parts[i + 3].0]).copied().unwrap_or(u32::MAX)
        } else {
            u32::MAX
        }
    };

    while min_rank.0 != u32::MAX {
        let i = min_rank.1;
        if i > 0 {
            parts[i - 1].1 = pair_rank(&parts, i - 1);
        }
        parts[i].1 = pair_rank(&parts, i);
        parts.remove(i + 1);

        min_rank = (u32::MAX, usize::MAX);
        for (idx, &(_, rank)) in parts[..parts.len() - 1].iter().enumerate() {
            if rank < min_rank.0 {
                min_rank = (rank, idx);
            }
        }
    }

    for w in parts.windows(2) {
        out.push(ranks[&piece[w[0].0..w[1].0]]);
    }
}

fn encode_long_piece(piece: &[u8], ranks: &FxHashMap<Vec<u8>, u32>, out: &mut Vec<u32>) {
    use std::{cmp::Reverse, collections::BinaryHeap};

    // Keep token starts at their original byte offsets. A merge only changes the
    // pairs on either side, and equal ranks always merge from left to right.
    let mut links: Vec<_> = (0..piece.len()).map(|i| (i.saturating_sub(1), i + 1)).collect();
    let mut pending: BinaryHeap<_> = piece
        .windows(2)
        .enumerate()
        .filter_map(|(i, pair)| ranks.get(pair).map(|&rank| Reverse((rank, i))))
        .collect();

    while let Some(Reverse((rank, start))) = pending.pop() {
        let (prev, mid) = links[start];
        if mid == 0 || mid == piece.len() {
            continue;
        }
        let end = links[mid].1;
        // A neighboring merge may have replaced either member of this pair.
        if ranks.get(&piece[start..end]) != Some(&rank) {
            continue;
        }
        links[mid].1 = 0;
        links[start].1 = end;
        if end < piece.len() {
            links[end].0 = start;
            if let Some(&rank) = ranks.get(&piece[start..links[end].1]) {
                pending.push(Reverse((rank, start)));
            }
        }
        if start > 0
            && let Some(&rank) = ranks.get(&piece[prev..end])
        {
            pending.push(Reverse((rank, prev)));
        }
    }
    let mut start = 0;
    while start < piece.len() {
        let end = links[start].1;
        out.push(ranks[&piece[start..end]]);
        start = end;
    }
}

pub(crate) fn cl100k_base_singleton() -> &'static Cl100kTokenizer {
    static TOKENIZER: LazyLock<Cl100kTokenizer> =
        LazyLock::new(|| load(VOCABULARY).expect("embedded cl100k vocabulary must be valid"));
    &TOKENIZER
}

fn decode_tiered_ranks(reader: &mut impl Read, count: usize) -> Result<Vec<u32>> {
    let mut tiers = vec![0u8; count.div_ceil(4)];
    reader.read_exact(&mut tiers).context("truncated cl100k rank tiers")?;

    let mut lo = vec![0u8; count];
    reader.read_exact(&mut lo).context("truncated cl100k rank low bytes")?;

    let mut count_t1 = 0usize;
    let mut count_t2 = 0usize;
    let mut count_t3 = 0usize;
    for i in 0..count {
        match (tiers[i >> 2] >> ((i & 3) * 2)) & 0x03 {
            0 => {}
            1 => count_t1 += 1,
            2 => count_t2 += 1,
            3 => count_t3 += 1,
            _ => unreachable!(),
        }
    }

    let mut t1_hi = vec![0u8; count_t1.div_ceil(2)];
    reader.read_exact(&mut t1_hi).context("truncated cl100k tier-1 ranks")?;
    let mut t2_hi = vec![0u8; count_t2];
    reader.read_exact(&mut t2_hi).context("truncated cl100k tier-2 ranks")?;
    let mut t3_hi = vec![0u8; count_t3];
    reader.read_exact(&mut t3_hi).context("truncated cl100k tier-3 ranks")?;

    let mut out = Vec::with_capacity(count);
    let mut i1 = 0usize;
    let mut i2 = 0usize;
    let mut i3 = 0usize;
    for (i, &low) in lo.iter().enumerate() {
        let tier = (tiers[i >> 2] >> ((i & 3) * 2)) & 0x03;
        let low = u32::from(low);
        let rank = match tier {
            0 => low,
            1 => {
                let nibble =
                    if (i1 & 1) == 0 { t1_hi[i1 >> 1] & 0x0f } else { t1_hi[i1 >> 1] >> 4 };
                i1 += 1;
                (u32::from(nibble) << 8) | low
            }
            2 => {
                let hi = u32::from(t2_hi[i2]);
                i2 += 1;
                (hi << 8) | low
            }
            3 => {
                let hi = u32::from(t3_hi[i3]);
                i3 += 1;
                65_536 + ((hi << 8) | low)
            }
            _ => unreachable!(),
        };
        out.push(rank);
    }
    Ok(out)
}

fn load(mut compressed: &[u8]) -> Result<Cl100kTokenizer> {
    let mut reader = XzReader::new(&mut compressed as &mut dyn Read, true);
    let mut magic = [0; data::MAGIC.len()];
    reader.read_exact(&mut magic).context("truncated cl100k header")?;
    ensure!(magic == data::MAGIC, "invalid cl100k header");
    let mut count = [0; 4];
    reader.read_exact(&mut count).context("truncated cl100k rank count")?;
    ensure!(u32::from_le_bytes(count) == data::MERGEABLE_RANKS, "invalid cl100k rank count");

    let base_count = data::BASE_RANKS as usize;
    let merge_count = (data::MERGEABLE_RANKS - data::BASE_RANKS) as usize;
    let mut base_bytes = [0u8; data::BASE_RANKS as usize];
    reader.read_exact(&mut base_bytes).context("truncated cl100k base tokens")?;
    let lefts = decode_tiered_ranks(&mut reader, merge_count)?;
    let rights = decode_tiered_ranks(&mut reader, merge_count)?;
    let mut trailing = [0];
    ensure!(reader.read(&mut trailing)? == 0, "trailing cl100k data");

    let mut tokens: Vec<Vec<u8>> = Vec::with_capacity(data::MERGEABLE_RANKS as usize);
    tokens.extend(base_bytes.into_iter().map(|byte| vec![byte]));
    for (offset, (&left, &right)) in lefts.iter().zip(rights.iter()).enumerate() {
        let rank = base_count + offset;
        ensure!(
            (left as usize) < rank && (right as usize) < rank,
            "out-of-range cl100k merge pair ({left}, {right}) at rank {rank}"
        );
        let a = &tokens[left as usize];
        let b = &tokens[right as usize];
        let mut token = Vec::with_capacity(a.len() + b.len());
        token.extend_from_slice(a);
        token.extend_from_slice(b);
        tokens.push(token);
    }

    // The production encoder can take ownership of the reconstructed bytes.
    // Only the parity tests also need a rank-indexed decoder.
    drop((lefts, rights));
    #[cfg(test)]
    let decoder = tokens.clone();
    let mut encoder = FxHashMap::with_capacity_and_hasher(tokens.len(), Default::default());
    for (rank, token) in tokens.into_iter().enumerate() {
        ensure!(encoder.insert(token, rank as u32).is_none(), "duplicate cl100k token");
    }

    #[cfg(test)]
    let (special_tokens, special_regex) = {
        use tiktoken_rs::{ENDOFPROMPT, ENDOFTEXT, FIM_MIDDLE, FIM_PREFIX, FIM_SUFFIX};
        let entries = [
            (ENDOFTEXT, 100257),
            (FIM_PREFIX, 100258),
            (FIM_MIDDLE, 100259),
            (FIM_SUFFIX, 100260),
            (ENDOFPROMPT, 100276),
        ];
        let pattern =
            entries.iter().map(|(tok, _)| regex::escape(tok)).collect::<Vec<_>>().join("|");
        let map = entries.into_iter().collect();
        (map, Regex::new(&pattern).context("compile cl100k special regex")?)
    };

    Ok(Cl100kTokenizer {
        encoder,
        #[cfg(test)]
        decoder,
        #[cfg(test)]
        special_tokens,
        #[cfg(test)]
        special_regex,
    })
}

/// Direct UTF-8 implementation of cl100k_base's splitting pattern:
/// `'(?i:[sdmt]|ll|ve|re)|[^\r\n\p{L}\p{N}]?+\p{L}++|\p{N}{1,3}+| ?[^\s\p{L}\p{N}]++[\r\n]*+|\s++$|\s*[\r\n]|\s+(?!\S)|\s`
fn next_piece_end(text: &str, pos: usize) -> usize {
    let rest = &text[pos..];
    let bytes = rest.as_bytes();

    // Branch 1: `(?i-u:'(?:[sdmt]|ll|ve|re))`
    if bytes[0] == b'\'' {
        if bytes.len() >= 2 && matches!(bytes[1].to_ascii_lowercase(), b's' | b'd' | b'm' | b't') {
            return pos + 2;
        }
        if bytes.len() >= 3
            && matches!(
                (bytes[1].to_ascii_lowercase(), bytes[2].to_ascii_lowercase()),
                (b'l', b'l') | (b'v', b'e') | (b'r', b'e')
            )
        {
            return pos + 3;
        }
    }

    let mut chars = rest.chars();
    let c0 = chars.next().expect("pos < text.len()");
    let len0 = c0.len_utf8();

    // Branch 2: `[^\r\n\p{L}\p{N}]?\p{L}+`
    if is_unicode_letter(c0) {
        let mut end = pos + len0;
        for c in chars {
            if !is_unicode_letter(c) {
                break;
            }
            end += c.len_utf8();
        }
        return end;
    }
    if c0 != '\r' && c0 != '\n' && !is_unicode_number(c0) {
        let mut next_chars = chars.clone();
        if let Some(c1) = next_chars.next()
            && is_unicode_letter(c1)
        {
            let mut end = pos + len0 + c1.len_utf8();
            for c in next_chars {
                if !is_unicode_letter(c) {
                    break;
                }
                end += c.len_utf8();
            }
            return end;
        }
    }

    // Branch 3: `\p{N}{1,3}`
    if is_unicode_number(c0) {
        let mut end = pos + len0;
        for c in chars.take(2) {
            if !is_unicode_number(c) {
                break;
            }
            end += c.len_utf8();
        }
        return end;
    }

    // Branch 4: ` ?[^\s\p{L}\p{N}]+[\r\n]*`
    let punct_start = if is_punct_like(c0) {
        Some((pos + len0, chars.clone()))
    } else if c0 == ' ' {
        let mut next_chars = chars.clone();
        match next_chars.next() {
            Some(c1) if is_punct_like(c1) => Some((pos + len0 + c1.len_utf8(), next_chars)),
            _ => None,
        }
    } else {
        None
    };
    if let Some((mut end, tail)) = punct_start {
        for c in tail {
            if !is_punct_like(c) {
                break;
            }
            end += c.len_utf8();
        }
        while end < text.len() && matches!(text.as_bytes()[end], b'\r' | b'\n') {
            end += 1;
        }
        return end;
    }

    // Branch 5: `\s++$|\s*[\r\n]|\s+(?!\S)|\s`
    let mut end = pos + len0;
    for c in chars {
        if !c.is_whitespace() {
            break;
        }
        end += c.len_utf8();
    }
    // `\s++$`
    if end == text.len() {
        return end;
    }
    let matched = &text[pos..end];
    // `\s*[\r\n]`
    if let Some(rel_rn) = matched.rfind(['\r', '\n']) {
        return pos + rel_rn + 1;
    }
    // `\s+(?!\S)` vs `\s`: split before the last whitespace char if >= 2 chars.
    let last_char_len = matched.chars().next_back().map_or(0, char::len_utf8);
    let before_last = end - last_char_len;
    if before_last > pos { before_last } else { end }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use lzma_rust2::{XzOptions, XzWriter};
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn every_merge_rank_and_token_matches_upstream() {
        let compact = cl100k_base_singleton();
        let upstream = tiktoken_rs::cl100k_base_singleton();
        for rank in 0..data::MERGEABLE_RANKS {
            let expected = upstream.decode_bytes(&[rank]).unwrap();
            assert_eq!(compact.decode_bytes(&[rank]).unwrap(), expected, "rank {rank}");
            let text = String::from_utf8_lossy(&expected);
            assert_eq!(
                compact.encode_ordinary(&text),
                upstream.encode_ordinary(&text),
                "rank {rank}"
            );
        }
    }

    #[test]
    fn special_tokens_and_split_boundaries_match_upstream() {
        let compact = cl100k_base_singleton();
        let upstream = tiktoken_rs::cl100k_base_singleton();
        for text in [
            "",
            " ",
            "\r\n",
            "hello world",
            "we're I'LL they've can't",
            "foo123456789\r\n  bar\t \n",
            "日本語 中文 한국어 🦆 café e\u{301}",
            "<|endoftext|><|fim_prefix|><|fim_middle|><|fim_suffix|><|endofprompt|>",
        ] {
            assert_eq!(compact.encode_ordinary(text), upstream.encode_ordinary(text));
            assert_eq!(
                compact.encode_with_special_tokens(text),
                upstream.encode_with_special_tokens(text)
            );
        }
    }

    #[test]
    fn long_unbroken_pieces_match_upstream() {
        let compact = cl100k_base_singleton();
        let upstream = tiktoken_rs::cl100k_base_singleton();
        for unit in ["a", "aaab", "qZyKpRwTjVbNcDfGhL", "東京", " ", "!-!"] {
            for repeats in [99, 100, 101, 4096] {
                let input = unit.repeat(repeats);
                assert_eq!(compact.encode_ordinary(&input), upstream.encode_ordinary(&input));
            }
        }
    }

    proptest! {
        #[test]
        fn unicode_tokenization_matches_upstream(text in ".{0,256}") {
            prop_assert_eq!(
                cl100k_base_singleton().encode_ordinary(&text),
                tiktoken_rs::cl100k_base_singleton().encode_ordinary(&text)
            );
        }
    }

    #[test]
    fn malformed_vocabulary_is_rejected() {
        for length in [0, 1, 10, VOCABULARY.len() - 1] {
            assert!(load(&VOCABULARY[..length]).is_err());
        }
        for data in [
            b"wrong header".to_vec(),
            [data::MAGIC, &0_u32.to_le_bytes()].concat(),
            [data::MAGIC, &data::MERGEABLE_RANKS.to_le_bytes(), &[0]].concat(),
        ] {
            let mut encoder = XzWriter::new(Vec::new(), XzOptions::with_preset(1)).unwrap();
            encoder.write_all(&data).unwrap();
            assert!(load(&encoder.finish().unwrap()).is_err());
        }
    }
}

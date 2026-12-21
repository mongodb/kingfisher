//! Compact storage and zero-fancy-regex implementation for the cl100k_base tokenizer
//! used by Betterleaks filters.
//!
//! Keeps exact cl100k merge ranks and splitting semantics while avoiding `tiktoken-rs`
//! and `fancy-regex` at runtime. Exhaustive rank and Unicode proptest parity checks
//! against `tiktoken-rs` run in unit tests.

use std::{io::Read, sync::LazyLock};

use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use regex::Regex;
use rustc_hash::FxHashMap;

#[path = "../build_support/tokenizer_data.rs"]
mod data;

const VOCABULARY: &[u8] = include_bytes!("../data/cl100k-base.bin.gz");

// Equivalent to cl100k's splitting pattern without possessive quantifiers or lookahead:
// `'(?i:[sdmt]|ll|ve|re)|[^\r\n\p{L}\p{N}]?+\p{L}++|\p{N}{1,3}+| ?[^\s\p{L}\p{N}]++[\r\n]*+|\s++$|\s*[\r\n]|\s+(?!\S)|\s`
// The four whitespace branches (`\s++$|\s*[\r\n]|\s+(?!\S)|\s`) are disjoint from the
// first four branches and handled directly on each `\s+` match in `split_next`.
const SPLIT_PATTERN: &str =
    r"(?i:'(?:[sdmt]|ll|ve|re))|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s+";

pub(crate) struct Cl100kTokenizer {
    encoder: FxHashMap<Vec<u8>, u32>,
    splitter: Regex,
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
            let end = self.next_piece_end(text, pos);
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

    fn next_piece_end(&self, text: &str, pos: usize) -> usize {
        let m = self
            .splitter
            .find_at(text, pos)
            .expect("cl100k splitter covers every valid UTF-8 character");
        debug_assert_eq!(m.start(), pos);
        let end = m.end();
        let matched = m.as_str();
        // Branches 1..4 always contain at least one non-whitespace character; only
        // branch 5 (`\s+`) produces an all-whitespace match.
        if !matched.chars().all(char::is_whitespace) {
            return end;
        }
        // `\s++$`
        if end == text.len() {
            return end;
        }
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

fn load(compressed: &[u8]) -> Result<Cl100kTokenizer> {
    let mut reader = GzDecoder::new(compressed);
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

    let splitter = Regex::new(SPLIT_PATTERN).context("compile cl100k splitter")?;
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
        splitter,
        #[cfg(test)]
        decoder,
        #[cfg(test)]
        special_tokens,
        #[cfg(test)]
        special_regex,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::{Compression, write::GzEncoder};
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
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&data).unwrap();
            assert!(load(&encoder.finish().unwrap()).is_err());
        }
    }
}

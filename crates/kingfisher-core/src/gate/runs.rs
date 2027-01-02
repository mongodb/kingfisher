//! SIMD byte-run classifier for hex runs, Base64/token word runs, and
//! maximal Base64 candidate extraction.
//!
//! Bit zero represents the earliest byte in each 32-byte vector. Only
//! uninterrupted runs long enough for the rule prefilter are retained.

use super::{BLOCK, Block};
use wide::u8x32;

#[inline(always)]
fn masks(data: &[u8; 32]) -> (u32, u32) {
    let bytes = u8x32::from_array(*data);
    let digit = (bytes - u8x32::splat(b'0')).simd_lt(u8x32::splat(10));
    let lower = (bytes | u8x32::splat(32)) - u8x32::splat(b'a');
    let hex = digit | lower.simd_lt(u8x32::splat(6));
    let word = digit
        | lower.simd_lt(u8x32::splat(26))
        | bytes.simd_eq(u8x32::splat(b'_'))
        | bytes.simd_eq(u8x32::splat(b'+'))
        | bytes.simd_eq(u8x32::splat(b'/'))
        | bytes.simd_eq(u8x32::splat(b'-'));
    (hex.to_bitmask(), word.to_bitmask())
}

#[inline(always)]
fn word_mask(data: &[u8; 32]) -> u32 {
    let bytes = u8x32::from_array(*data);
    let digit = (bytes - u8x32::splat(b'0')).simd_lt(u8x32::splat(10));
    let lower = (bytes | u8x32::splat(32)) - u8x32::splat(b'a');
    let word = digit
        | lower.simd_lt(u8x32::splat(26))
        | bytes.simd_eq(u8x32::splat(b'_'))
        | bytes.simd_eq(u8x32::splat(b'+'))
        | bytes.simd_eq(u8x32::splat(b'/'))
        | bytes.simd_eq(u8x32::splat(b'-'));
    word.to_bitmask()
}

/// Mark blocks where at least 24 consecutive word bytes end. Keep the
/// preceding mask so runs split across vectors or blocks are included.
pub(super) fn mark_long_words(data: &[u8], blocks: &mut [bool]) {
    let mut previous = 0;
    for (i, chunk) in data.chunks(32).enumerate() {
        let mut tail;
        let bytes = if let Ok(full) = chunk.try_into() {
            full
        } else {
            tail = [0; 32];
            tail[..chunk.len()].copy_from_slice(chunk);
            &tail
        };
        let current = u64::from(word_mask(bytes));
        let window = (current << 32) | previous;
        let two = window & (window << 1);
        let four = two & (two << 2);
        let eight = four & (four << 4);
        if (eight & (eight << 8) & (eight << 16)) >> 32 != 0 {
            blocks[i * 32 / BLOCK] = true;
        }
        previous = current;
    }
}

/// Concrete iterator over maximal Base64 candidate runs.
///
/// Kept non-generic so its SIMD loop compiles once inside `kingfisher-core`
/// at `opt-level = 3` instead of being monomorphized into size-optimized callers.
pub struct EncodedRanges<'a> {
    data: &'a [u8],
    chunks: &'a [[u8; 32]],
    rest: &'a [u8],
    chunk_idx: usize,
    carry: usize,
    pending_hi: Option<(usize, u16)>,
    done_tail: bool,
}

impl<'a> EncodedRanges<'a> {
    #[inline]
    fn finish_half(&mut self, half_base: usize, bits: u16) -> Option<std::ops::Range<usize>> {
        if bits == u16::MAX {
            self.carry += 16;
            return None;
        }
        let start = half_base - self.carry;
        let end = half_base + bits.trailing_ones() as usize;
        self.carry = bits.leading_ones() as usize;
        if end - start < 30 {
            return None;
        }
        // Consume at most two padding bytes, including across chunks.
        let pad = self.data[end..].iter().take(2).take_while(|&&b| b == b'=').count();
        Some(start..end + pad)
    }
}

impl Iterator for EncodedRanges<'_> {
    type Item = std::ops::Range<usize>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some((half_base, hi)) = self.pending_hi.take()
            && let Some(range) = self.finish_half(half_base, hi)
        {
            return Some(range);
        }
        while self.chunk_idx < self.chunks.len() {
            let chunk = &self.chunks[self.chunk_idx];
            let base = self.chunk_idx * 32;
            self.chunk_idx += 1;
            let bits = word_mask(chunk);
            if bits == u32::MAX {
                self.carry += 32;
                continue;
            }
            if bits == 0 && self.carry < 30 {
                self.carry = 0;
                continue;
            }
            let lo = bits as u16;
            let hi = (bits >> 16) as u16;
            if let Some(range) = self.finish_half(base, lo) {
                self.pending_hi = Some((base + 16, hi));
                return Some(range);
            }
            if let Some(range) = self.finish_half(base + 16, hi) {
                return Some(range);
            }
        }
        if !self.done_tail {
            self.done_tail = true;
            let base = self.chunks.len() * 32;
            let mut last = [0u8; 32];
            last[..self.rest.len()].copy_from_slice(self.rest);
            let bits = word_mask(&last);
            let lo = bits as u16;
            let hi = (bits >> 16) as u16;
            if let Some(range) = self.finish_half(base, lo) {
                self.pending_hi = Some((base + 16, hi));
                return Some(range);
            }
            if let Some(range) = self.finish_half(base + 16, hi) {
                return Some(range);
            }
        }
        None
    }
}

/// Maximal runs of the union of standard and URL-safe Base64 alphabets
/// (at least 30 alphabet bytes plus up to 2 trailing `=` padding bytes).
///
/// Scans with the same 32-byte SIMD masks as the gate. A 30-byte run cannot
/// fit inside a 16-byte half, so only the carry and the two edge lengths matter.
/// One padded final mask closes any run ending on a vector boundary.
#[inline]
pub fn encoded_ranges(data: &[u8]) -> EncodedRanges<'_> {
    let (chunks, rest) = data.as_chunks::<32>();
    EncodedRanges { data, chunks, rest, chunk_idx: 0, carry: 0, pending_hi: None, done_tail: false }
}

#[inline(always)]
fn step<const HEX: bool>(
    mask: u64,
    base: usize,
    tail: &mut usize,
    emit: &mut impl FnMut(usize, usize, bool),
) {
    if mask == u64::MAX {
        *tail += 64;
        return;
    }
    let min = if HEX { 8 } else { 14 };
    let prefix = mask.trailing_ones() as usize;
    if *tail + prefix >= min {
        emit(base - *tail, base + prefix, HEX);
    }
    *tail = mask.leading_ones() as usize;
    // Remove both edge runs. For interior runs, intersect shifted masks
    // to find the starts of all sequences of at least 8 or 14 set bits.
    let inner = mask & (u64::MAX << prefix) & (u64::MAX >> *tail);
    let two = inner & (inner >> 1);
    let four = two & (two >> 2);
    let eight = four & (four >> 4);
    let mut starts = if HEX { eight } else { eight & (eight >> 6) };
    while starts != 0 {
        let offset = starts.trailing_zeros() as usize;
        let stop = offset + (inner >> offset).trailing_ones() as usize;
        emit(base + offset, base + stop, HEX);
        // The highest bit of inner is always zero, so stop is below 64.
        starts &= u64::MAX << stop;
    }
}

#[inline(always)]
pub(super) fn collect(data: &[u8], mut emit: impl FnMut(usize, usize, bool)) {
    let mut hex = 0usize;
    let mut word = 0usize;
    let mut base = 0usize;
    for chunk in data.chunks(64) {
        let mut tail;
        let buf: &[u8; 64] = if let Ok(full) = chunk.try_into() {
            full
        } else {
            tail = [0; 64];
            tail[..chunk.len()].copy_from_slice(chunk);
            &tail
        };
        let [first, last] = buf.as_chunks::<32>().0 else { unreachable!() };
        let (h0, w0) = masks(first);
        let (h1, w1) = masks(last);
        step::<true>(h0 as u64 | ((h1 as u64) << 32), base, &mut hex, &mut emit);
        step::<false>(w0 as u64 | ((w1 as u64) << 32), base, &mut word, &mut emit);
        base += 64;
    }
    if hex >= 8 {
        emit(base - hex, base, true);
    }
    if word >= 14 {
        emit(base - word, base, false);
    }
}

// Only the end of a run within each block can set that block's maximum.
#[inline(always)]
pub(super) fn record(stats: &mut [Block], start: usize, stop: usize, hex: bool) {
    let mut at = start;
    while at < stop {
        let block = &mut stats[at / BLOCK];
        at = stop.min((at / BLOCK + 1) * BLOCK);
        // Store exactly the range of lengths the planner can query.
        const { assert!(super::RUN_LIMIT <= u8::MAX as usize) };
        let n = (at - start).min(super::RUN_LIMIT) as u8;
        if hex && n >= 8 {
            block.hex = block.hex.max(n);
        }
        if !hex && n >= 14 {
            block.word = block.word.max(n);
        }
    }
}

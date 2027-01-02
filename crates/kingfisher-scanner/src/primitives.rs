//! Shared matching primitives for secret detection.
//!
//! These functions are used by both the high-level `Scanner` API and the
//! binary crate's `Matcher`. Having a single canonical implementation
//! eliminates duplicated logic across the codebase.

use std::{
    collections::BTreeMap,
    hash::{Hash, Hasher},
    ops::ControlFlow,
};

#[cfg(feature = "validation")]
use crate::validation::credential_uri::{
    is_parseable_credential_uri, is_parseable_mongodb_uri, is_parseable_mysql_uri,
    is_parseable_postgres_uri,
};
use base64::{Engine, engine::general_purpose};
use kingfisher_core::OffsetSpan;
use kingfisher_core::fx_hash::{FxHashMap, FxHasher};
#[cfg(feature = "validation")]
use kingfisher_rules::Validation;
use kingfisher_rules::{
    MetaMatcher, RuleScratch,
    gate::{EncodingBlocks, Search},
    meta_matcher::Scratch as MetaScratch,
    rule::{
        MetaPatternRequirementContext, PatternRequirementContext, PatternValidationResult, Rule,
    },
};
use log::debug;
use regex_automata::{Span as MetaSpan, util::captures::Captures as MetaCaptures};
use xxhash_rust::xxh3::xxh3_64;

// -------------------------------------------------------------------------------------------------
// Pattern requirements check
// -------------------------------------------------------------------------------------------------

/// Check character minimums, ignored substrings, and offline checksums for a confirmed match.
///
/// A single unnamed capture uses the selected secret; named or multiple captures use
/// the full match. Checksum templates also receive the full match and named captures.
/// Set `respect_ignore_if_contains` to false to bypass only substring exclusions.
pub fn check_pattern_requirements(
    rule: &Rule,
    re: &regex::bytes::Regex,
    captures: &regex::bytes::Captures,
    full_bytes: &[u8],
    secret_bytes: &[u8],
    respect_ignore_if_contains: bool,
) -> bool {
    if rule.pattern_requirements().is_none() {
        return true;
    }

    let context = PatternRequirementContext { regex: re, captures, full_match: full_bytes };

    // Decide which bytes to validate:
    // - If there are multiple capture groups OR any named captures -> use full match
    // - Otherwise -> use secret_bytes (the actual secret)
    let use_full_match = {
        let has_named_captures = re.capture_names().any(|n| n.is_some());
        let capture_count = captures.len(); // includes group 0
        has_named_captures || capture_count > 2
    };

    let validation_bytes = if use_full_match { full_bytes } else { secret_bytes };

    log_pattern_validation_result(
        rule,
        rule.validate_pattern_requirements(
            validation_bytes,
            Some(context),
            respect_ignore_if_contains,
        ),
    )
}

/// Meta-regex counterpart to [`check_pattern_requirements`].
pub fn check_pattern_requirements_meta(
    rule: &Rule,
    matcher: &MetaMatcher,
    captures: &MetaCaptures,
    haystack: &[u8],
    full_bytes: &[u8],
    secret_bytes: &[u8],
    respect_ignore_if_contains: bool,
) -> bool {
    if rule.pattern_requirements().is_none() {
        return true;
    }

    let context =
        MetaPatternRequirementContext { matcher, captures, haystack, full_match: full_bytes };

    let use_full_match = matcher.has_named_captures() || matcher.captures_len() > 2;
    let validation_bytes = if use_full_match { full_bytes } else { secret_bytes };

    log_pattern_validation_result(
        rule,
        rule.validate_pattern_requirements_meta(
            validation_bytes,
            Some(context),
            respect_ignore_if_contains,
        ),
    )
}

#[inline]
fn log_pattern_validation_result(rule: &Rule, result: PatternValidationResult) -> bool {
    match result {
        PatternValidationResult::Passed => true,
        PatternValidationResult::Failed => {
            debug!(
                "Skipping match that does not meet character requirements for rule {}",
                rule.id()
            );
            false
        }
        PatternValidationResult::FailedChecksum { actual_len, expected_len } => {
            debug!(
                "Skipping match for rule {} due to checksum mismatch (actual_len={}, expected_len={})",
                rule.id(),
                actual_len,
                expected_len
            );
            false
        }
        PatternValidationResult::IgnoredBySubstring { matched_term } => {
            debug!(
                "Skipping match for rule {} because it contains ignored term {matched_term}",
                rule.id()
            );
            false
        }
    }
}

// -------------------------------------------------------------------------------------------------
// URI validation
// -------------------------------------------------------------------------------------------------

/// Returns `true` if the match passes URI validation (for database rules), `false` if it should
/// be skipped.
#[cfg(feature = "validation")]
pub fn check_uri_validation(
    rule: &Rule,
    re: &regex::bytes::Regex,
    captures: &regex::bytes::Captures,
    matching_input_bytes: &[u8],
) -> bool {
    check_uri_validation_with_lookup(rule, matching_input_bytes, |expected| {
        re.capture_names().enumerate().find_map(|(index, name)| {
            name.filter(|name| name.eq_ignore_ascii_case(expected))
                .and_then(|_| captures.get(index))
                .map(|m| m.as_bytes())
        })
    })
}

/// Meta-regex counterpart to [`check_uri_validation`].
#[cfg(feature = "validation")]
pub fn check_uri_validation_meta(
    rule: &Rule,
    matcher: &MetaMatcher,
    captures: &MetaCaptures,
    haystack: &[u8],
    matching_input_bytes: &[u8],
) -> bool {
    check_uri_validation_with_lookup(rule, matching_input_bytes, |expected| {
        matcher.capture_names().enumerate().find_map(|(index, name)| {
            name.filter(|name| name.eq_ignore_ascii_case(expected))
                .and_then(|_| captures.get_group(index))
                .map(|span| &haystack[span.range()])
        })
    })
}

#[cfg(feature = "validation")]
fn check_uri_validation_with_lookup<'a>(
    rule: &Rule,
    matching_input_bytes: &'a [u8],
    named_capture: impl Fn(&str) -> Option<&'a [u8]>,
) -> bool {
    let Some(validation) = rule.syntax.validation.as_ref() else {
        return true;
    };

    match validation {
        Validation::MongoDB => {
            let Ok(uri) = std::str::from_utf8(matching_input_bytes) else {
                debug!("Skipping match for rule {} due to non-UTF8 MongoDB URI", rule.id());
                return false;
            };
            if !is_parseable_mongodb_uri(uri) {
                debug!("Skipping match for rule {} due to invalid MongoDB URI", rule.id());
                return false;
            }
        }
        Validation::Postgres => {
            let Ok(uri) = std::str::from_utf8(matching_input_bytes) else {
                debug!("Skipping match for rule {} due to non-UTF8 Postgres URI", rule.id());
                return false;
            };
            if !is_parseable_postgres_uri(uri) {
                debug!("Skipping match for rule {} due to invalid Postgres URI", rule.id());
                return false;
            }
        }
        Validation::MySQL => {
            let Ok(uri) = std::str::from_utf8(matching_input_bytes) else {
                debug!("Skipping match for rule {} due to non-UTF8 MySQL URI", rule.id());
                return false;
            };
            if !is_parseable_mysql_uri(uri) {
                debug!("Skipping match for rule {} due to invalid MySQL URI", rule.id());
                return false;
            }
        }
        Validation::CredentialUri => {
            let uri_bytes = named_capture("URI").unwrap_or(matching_input_bytes);
            let (Ok(uri), scheme) = (
                std::str::from_utf8(uri_bytes),
                named_capture("SCHEME").and_then(|bytes| std::str::from_utf8(bytes).ok()),
            ) else {
                debug!("Skipping match for rule {} due to a non-UTF8 credential URI", rule.id());
                return false;
            };
            if !is_parseable_credential_uri(uri, scheme) {
                debug!("Skipping match for rule {} due to an invalid credential URI", rule.id());
                return false;
            }
        }
        _ => {}
    }
    true
}

// -------------------------------------------------------------------------------------------------
// Gate + MetaMatcher confirmation loop
// -------------------------------------------------------------------------------------------------

/// Iterate confirmed matches for one rule across the gate's candidate regions.
///
/// Preserves full-haystack look-around context, suppresses matches truncated at
/// non-EOF window boundaries, and rewinds past non-alphanumeric trailing
/// delimiters so immediately adjacent tokens sharing a delimiter (e.g. `\n`)
/// both match.
pub(crate) enum MatchBuf<'a> {
    Pooled { caps: MetaCaptures, scratch: MetaScratch<'a> },
    Local(&'a mut RuleScratch),
}

impl<'a> MatchBuf<'a> {
    #[inline]
    pub(crate) fn pooled(matcher: &'a MetaMatcher, compact_scratch: bool) -> Self {
        Self::Pooled { caps: matcher.captures(), scratch: matcher.scratch(compact_scratch) }
    }

    #[inline]
    pub(crate) fn local(scratch: &'a mut RuleScratch) -> Self {
        Self::Local(scratch)
    }

    #[inline]
    fn search(
        &mut self,
        matcher: &MetaMatcher,
        data: &[u8],
        range: std::ops::Range<usize>,
        anchored: bool,
    ) -> bool {
        match self {
            Self::Pooled { caps, scratch } => {
                matcher.search_range_using(data, range, anchored, caps, scratch)
            }
            Self::Local(scratch) => {
                matcher.search_range_with_rule_scratch(data, range, anchored, scratch)
            }
        }
    }

    #[inline]
    fn captures(&self) -> &MetaCaptures {
        match self {
            Self::Pooled { caps, .. } => caps,
            Self::Local(scratch) => scratch.captures(),
        }
    }
}

pub fn for_each_gate_match<E>(
    matcher: &MetaMatcher,
    data: &[u8],
    search: Search,
    betterleaks_secret_group: Option<usize>,
    compact_scratch: bool,
    control: &crate::ScanControl,
    on_match: impl FnMut(&MetaCaptures, MetaSpan, MetaSpan) -> Result<ControlFlow<()>, E>,
) -> Result<(), E>
where
    E: From<crate::ScanAborted>,
{
    let mut buf = MatchBuf::pooled(matcher, compact_scratch);
    for_each_gate_match_buf(
        matcher,
        data,
        search,
        betterleaks_secret_group,
        control,
        &mut buf,
        on_match,
    )
}

/// Iterate confirmed matches using a caller-owned [`MatchBuf`], avoiding
/// shared pool locking and per-call capture allocations in hot worker loops.
pub(crate) fn for_each_gate_match_buf<E>(
    matcher: &MetaMatcher,
    data: &[u8],
    search: Search,
    betterleaks_secret_group: Option<usize>,
    control: &crate::ScanControl,
    buf: &mut MatchBuf<'_>,
    mut on_match: impl FnMut(&MetaCaptures, MetaSpan, MetaSpan) -> Result<ControlFlow<()>, E>,
) -> Result<(), E>
where
    E: From<crate::ScanAborted>,
{
    match search {
        Search::Starts(starts) => for_each_gate_starts_buf(
            matcher,
            data,
            &starts,
            0,
            betterleaks_secret_group,
            control,
            buf,
            on_match,
        ),
        Search::Windows(windows) => {
            let mut next = 0usize;
            for range in windows {
                if for_each_gate_window_buf(
                    matcher,
                    data,
                    range,
                    &mut next,
                    betterleaks_secret_group,
                    control,
                    buf,
                    &mut on_match,
                )?
                .is_break()
                {
                    return Ok(());
                }
            }
            Ok(())
        }
    }
}

/// Confirm anchored candidate start offsets (shifted by `offset_base`) against
/// `data` using a reusable [`MatchBuf`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn for_each_gate_starts_buf<E>(
    matcher: &MetaMatcher,
    data: &[u8],
    starts: &[usize],
    offset_base: usize,
    betterleaks_secret_group: Option<usize>,
    control: &crate::ScanControl,
    buf: &mut MatchBuf<'_>,
    mut on_match: impl FnMut(&MetaCaptures, MetaSpan, MetaSpan) -> Result<ControlFlow<()>, E>,
) -> Result<(), E>
where
    E: From<crate::ScanAborted>,
{
    let mut next = 0usize;
    for &raw_at in starts {
        control.check()?;
        let at = raw_at - offset_base;
        if at < next {
            continue;
        }
        if !buf.search(matcher, data, at..data.len(), true) {
            continue;
        }
        let caps = buf.captures();
        let full = caps.get_group(0).expect("regex captures include group zero");
        if full.is_empty() {
            next = (full.end + 1).max(at + 1);
            continue;
        }
        let secret = find_secret_capture_meta(matcher, caps, betterleaks_secret_group);
        next = next_search_offset(data, full, secret, at);
        if on_match(caps, full, secret)?.is_break() {
            break;
        }
    }
    Ok(())
}

/// Confirm unanchored matches within a single window `range` against `data`
/// using a reusable [`MatchBuf`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn for_each_gate_window_buf<E>(
    matcher: &MetaMatcher,
    data: &[u8],
    range: std::ops::Range<usize>,
    next: &mut usize,
    betterleaks_secret_group: Option<usize>,
    control: &crate::ScanControl,
    buf: &mut MatchBuf<'_>,
    mut on_match: impl FnMut(&MetaCaptures, MetaSpan, MetaSpan) -> Result<ControlFlow<()>, E>,
) -> Result<ControlFlow<()>, E>
where
    E: From<crate::ScanAborted>,
{
    if range.end <= *next {
        return Ok(ControlFlow::Continue(()));
    }
    let mut at = range.start.max(*next);
    while at <= range.end {
        control.check()?;
        if !buf.search(matcher, data, at..range.end, false) {
            break;
        }
        let caps = buf.captures();
        let full = caps.get_group(0).expect("regex captures include group zero");
        if full.end == range.end && range.end < data.len() {
            break;
        }
        if full.is_empty() {
            at = full.end + 1;
            if at > range.end {
                break;
            }
            continue;
        }
        let secret = find_secret_capture_meta(matcher, caps, betterleaks_secret_group);
        at = next_search_offset(data, full, secret, at);
        *next = (*next).max(at);
        if on_match(caps, full, secret)?.is_break() {
            return Ok(ControlFlow::Break(()));
        }
    }
    Ok(ControlFlow::Continue(()))
}

#[inline]
fn next_search_offset(data: &[u8], full: MetaSpan, secret: MetaSpan, at: usize) -> usize {
    if secret.end > full.start
        && secret.end < full.end
        && data[secret.end..full.end].iter().all(|b| !b.is_ascii_alphanumeric())
    {
        secret.end.max(at + 1)
    } else {
        full.end.max(at + 1)
    }
}

// -------------------------------------------------------------------------------------------------
// Base64 detection
// -------------------------------------------------------------------------------------------------

/// Decoded Base64 data with position information.
#[derive(Debug, Clone)]
pub struct DecodedData {
    pub decoded: Vec<u8>,
    pub pos_start: usize,
    pub pos_end: usize,
}

#[inline]
pub fn is_base64_byte(b: u8) -> bool {
    // Accepts both standard base64 ('+', '/') and URL-safe base64 ('-', '_') characters.
    // This classification runs for every input byte. A small lookup avoids
    // repeating several range checks in the scanner's hottest byte loop.
    static ALPHABET: [bool; 256] = {
        let mut alphabet = [false; 256];
        let mut i = 0;
        while i < alphabet.len() {
            alphabet[i] = matches!(
                i as u8,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'-' | b'_'
            );
            i += 1;
        }
        alphabet
    };
    ALPHABET[usize::from(b)]
}

/// Finds standalone Base64-encoded strings in the input and returns decoded data
/// with byte-offset positions.
pub fn get_base64_strings(input: &[u8]) -> Vec<DecodedData> {
    get_base64_strings_with_control(input, &crate::ScanControl::default())
        .expect("unlimited scan cannot be cancelled")
}

/// Finds standalone Base64-encoded strings using 256-byte SIMD block summaries
/// from [`kingfisher_rules::gate::Gate::scan_regions`], skipping regions that
/// cannot contain a Base64 run.
pub fn get_base64_strings_in_blocks(input: &[u8], blocks: &EncodingBlocks) -> Vec<DecodedData> {
    get_base64_strings_in_blocks_with_control(input, blocks, &crate::ScanControl::default())
        .expect("unlimited scan cannot be cancelled")
}

pub(crate) fn get_base64_strings_with_control(
    input: &[u8],
    control: &crate::ScanControl,
) -> Result<Vec<DecodedData>, crate::ScanAborted> {
    if control.is_limited() {
        get_base64_strings_slice::<true>(input, 0, control, &mut Vec::new())
    } else {
        get_base64_strings_slice::<false>(input, 0, control, &mut Vec::new())
    }
}

pub(crate) fn get_base64_strings_in_blocks_with_control(
    input: &[u8],
    blocks: &EncodingBlocks,
    control: &crate::ScanControl,
) -> Result<Vec<DecodedData>, crate::ScanAborted> {
    if !blocks.may_have_base64(input.len()) {
        control.check()?;
        return Ok(Vec::new());
    }
    let mut results = Vec::new();
    let limited = control.is_limited();
    for window in blocks.windows(input.len()) {
        control.check()?;
        let slice = &input[window.clone()];
        if limited {
            decode_base64_slice::<true>(slice, window.start, control, &mut results)?;
        } else {
            decode_base64_slice::<false>(slice, window.start, control, &mut results)?;
        }
    }
    Ok(results)
}

fn get_base64_strings_slice<const CHECK: bool>(
    input: &[u8],
    base_offset: usize,
    control: &crate::ScanControl,
    results: &mut Vec<DecodedData>,
) -> Result<Vec<DecodedData>, crate::ScanAborted> {
    decode_base64_slice::<CHECK>(input, base_offset, control, results)?;
    Ok(std::mem::take(results))
}

fn decode_base64_slice<const CHECK: bool>(
    input: &[u8],
    base_offset: usize,
    control: &crate::ScanControl,
    results: &mut Vec<DecodedData>,
) -> Result<(), crate::ScanAborted> {
    let mut buf = Vec::new();
    let _ = visit_base64_candidates::<CHECK>(input, control, |start, end| {
        let base64_slice = &input[start..end];
        // Ordinary identifiers usually decode to non-ASCII bytes immediately.
        // Check a bounded prefix before trying any allocating decoders.
        if !base64_quartets_can_decode_to_ascii(&base64_slice[..MIN_BASE64_LENGTH]) {
            return ControlFlow::Continue(());
        }
        buf.clear();
        if decode_base64_into(base64_slice, &mut buf) && buf.is_ascii() {
            results.push(DecodedData {
                decoded: std::mem::take(&mut buf),
                pos_start: base_offset + start,
                pos_end: base_offset + end,
            });
        }
        ControlFlow::Continue(())
    })?;
    Ok(())
}

/// Per-block cap on Base64 decoding when resource limits are enabled (1 MiB, matching Finch).
#[cfg(feature = "__cli-internals")]
pub const MAX_BASE64_BLOCK_BYTES: usize = 1 << 20;

/// Streams valid ASCII Base64 payloads within gate-identified encoding blocks
/// using a caller-owned reusable decode buffer to avoid per-candidate allocations.
#[cfg(feature = "__cli-internals")]
pub fn visit_decoded_base64_in_blocks(
    input: &[u8],
    blocks: &EncodingBlocks,
    max_block_bytes: Option<usize>,
    buf: &mut Vec<u8>,
    visit: impl FnMut(usize, usize, &[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    visit_decoded_base64_in_blocks_inner(input, blocks, max_block_bytes, buf, visit)
}

pub(crate) fn visit_decoded_base64_in_blocks_inner(
    input: &[u8],
    blocks: &EncodingBlocks,
    max_block_bytes: Option<usize>,
    buf: &mut Vec<u8>,
    mut visit: impl FnMut(usize, usize, &[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    if !blocks.may_have_base64(input.len()) {
        return ControlFlow::Continue(());
    }
    for window in blocks.windows(input.len()) {
        let slice = &input[window.clone()];
        for range in kingfisher_rules::gate::encoded_ranges(slice) {
            let len = range.end - range.start;
            if len < MIN_BASE64_LENGTH
                || !len.is_multiple_of(4)
                || max_block_bytes.is_some_and(|cap| len > cap)
            {
                continue;
            }
            let block = &slice[range.clone()];
            if !base64_quartets_can_decode_to_ascii(&block[..MIN_BASE64_LENGTH]) {
                continue;
            }
            buf.clear();
            if decode_base64_into(block, buf)
                && buf.is_ascii()
                && visit(window.start + range.start, window.start + range.end, buf).is_break()
            {
                return ControlFlow::Break(());
            }
        }
    }
    ControlFlow::Continue(())
}

#[inline]
fn decode_base64_into(block: &[u8], buf: &mut Vec<u8>) -> bool {
    // A URL-specific symbol rules out standard Base64; mixed alphabets are invalid
    // in both. Select once to avoid decoding rejected inputs multiple times.
    let url = memchr::memchr2(b'-', b'_', block).is_some();
    #[cfg(any(target_arch = "x86_64", all(target_arch = "aarch64", target_feature = "neon")))]
    if block.len() >= 64 {
        use std::sync::LazyLock;

        use base64::engine::{Simd, general_purpose::PAD};
        static STD: LazyLock<Simd> = LazyLock::new(|| Simd::standard(PAD));
        static URL: LazyLock<Simd> = LazyLock::new(|| Simd::url_safe(PAD));
        let engine = if url { &*URL } else { &*STD };
        return engine.decode_vec(block, buf).is_ok();
    }
    let engine = if url { &general_purpose::URL_SAFE } else { &general_purpose::STANDARD };
    engine.decode_vec(block, buf).is_ok()
}

pub const MIN_BASE64_LENGTH: usize = 32;
#[cfg(test)]
const MAX_BASE64_PADDING: usize = 2;
#[cfg(test)]
const MIN_BASE64_ALPHABET_LENGTH: usize = MIN_BASE64_LENGTH - MAX_BASE64_PADDING;
const BASE64_CHECK_INTERVAL: usize = 64 * 1024;

fn visit_base64_candidates<const CHECK: bool>(
    input: &[u8],
    control: &crate::ScanControl,
    mut visit: impl FnMut(usize, usize) -> ControlFlow<()>,
) -> Result<ControlFlow<()>, crate::ScanAborted> {
    if !CHECK {
        for range in kingfisher_rules::gate::encoded_ranges(input) {
            let len = range.end - range.start;
            if len >= MIN_BASE64_LENGTH
                && len.is_multiple_of(4)
                && visit(range.start, range.end).is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
        return Ok(ControlFlow::Continue(()));
    }

    let mut pos = 0;
    while pos < input.len() {
        control.check()?;
        let mut chunk_end = input.len().min(pos.saturating_add(BASE64_CHECK_INTERVAL));
        if chunk_end < input.len() {
            // Never split inside an active Base64 run or its trailing padding.
            let mut next_check = chunk_end.saturating_add(BASE64_CHECK_INTERVAL);
            while chunk_end < input.len()
                && (is_base64_byte(input[chunk_end]) || input[chunk_end] == b'=')
            {
                chunk_end += 1;
                if chunk_end >= next_check {
                    control.check()?;
                    next_check = chunk_end.saturating_add(BASE64_CHECK_INTERVAL);
                }
            }
        }
        for range in kingfisher_rules::gate::encoded_ranges(&input[pos..chunk_end]) {
            let len = range.end - range.start;
            if len >= MIN_BASE64_LENGTH && len.is_multiple_of(4) {
                control.check()?;
                if visit(pos + range.start, pos + range.end).is_break() {
                    return Ok(ControlFlow::Break(()));
                }
            }
        }
        pos = chunk_end;
    }

    control.check()?;
    Ok(ControlFlow::Continue(()))
}

/// Conservatively detects an ASCII Base64 candidate without allocating decoded bytes.
#[cfg(feature = "__cli-internals")]
pub fn has_ascii_base64_candidate(input: &[u8]) -> bool {
    visit_base64_candidates::<false>(input, &crate::ScanControl::default(), |start, end| {
        if base64_quartets_can_decode_to_ascii(&input[start..end]) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .expect("unlimited scan cannot be cancelled")
    .is_break()
}

fn base64_quartets_can_decode_to_ascii(bytes: &[u8]) -> bool {
    // Check the high bit of each produced byte. For a padded tail, only
    // check bytes the decoder would emit. Alphabet and padding validity are
    // still the decoder's responsibility.
    bytes.as_chunks::<4>().0.iter().all(|quartet| {
        base64_sextet(quartet[0]) < 32
            && (quartet[2] == b'=' || base64_sextet(quartet[1]) & 8 == 0)
            && (quartet[3] == b'=' || base64_sextet(quartet[2]) & 2 == 0)
    })
}

fn base64_sextet(byte: u8) -> u8 {
    match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => 0,
    }
}

// -------------------------------------------------------------------------------------------------
// Match deduplication
// -------------------------------------------------------------------------------------------------

/// Computes a deduplication key for a match based on content, rule ID, and span.
#[inline]
pub fn compute_match_key(content: &[u8], rule_id: &[u8], start: usize, end: usize) -> u64 {
    let mut hasher = FxHasher::default();
    // Hash each component directly without allocation
    content.hash(&mut hasher);
    rule_id.hash(&mut hasher);
    start.hash(&mut hasher);
    end.hash(&mut hasher);
    hasher.finish()
}

/// Inserts a span into a sorted list of spans, handling containment.
///
/// Returns `false` if the span is already contained in an existing span
/// (i.e., it's redundant and should be skipped).
#[inline]
pub fn insert_span(spans: &mut Vec<OffsetSpan>, span: OffsetSpan) -> bool {
    let mut idx = spans.binary_search_by(|s| s.start.cmp(&span.start)).unwrap_or_else(|i| i);
    if idx > 0 {
        if spans[idx - 1].fully_contains(&span) {
            return false;
        }
        if span.fully_contains(&spans[idx - 1]) {
            spans.remove(idx - 1);
            idx -= 1;
        }
    }
    if idx < spans.len() {
        if spans[idx].fully_contains(&span) {
            return false;
        }
        if span.fully_contains(&spans[idx]) {
            spans.remove(idx);
        }
    }
    spans.insert(idx, span);
    true
}

/// Ordered containment tracker for deduplicating overlapping match spans per rule.
#[derive(Debug, Default)]
pub struct MatchSpans(BTreeMap<usize, usize>);

impl MatchSpans {
    /// Whether a recorded full match covers this candidate endpoint.
    pub fn contains_end(&self, end: usize) -> bool {
        self.0.range(..end).next_back().is_some_and(|(_, previous_end)| end <= *previous_end)
    }

    /// Record a span unless already contained. Each removed span is removed once;
    /// insertion and predecessor searches do not shift an ever-growing vector.
    pub fn insert(&mut self, span: OffsetSpan) -> bool {
        if self.0.range(..=span.start).next_back().is_some_and(|(_, end)| *end >= span.end) {
            return false;
        }
        while let Some((&start, &end)) = self.0.range(span.start..).next() {
            if end > span.end {
                break;
            }
            self.0.remove(&start);
        }
        self.0.insert(span.start, span.end);
        true
    }
}

/// Records a match span using the legacy sorted-vector containment tracker.
#[inline]
pub fn record_match(
    map: &mut FxHashMap<usize, Vec<OffsetSpan>>,
    rule_id: usize,
    span: OffsetSpan,
) -> bool {
    insert_span(map.entry(rule_id).or_default(), span)
}

/// Records a match using ordered containment tracking on the scanner's hot path.
#[cfg(feature = "context")]
#[inline]
pub(crate) fn record_indexed_match(
    map: &mut FxHashMap<usize, MatchSpans>,
    rule_id: usize,
    span: OffsetSpan,
) -> bool {
    map.entry(rule_id).or_default().insert(span)
}

// -------------------------------------------------------------------------------------------------
// Finding fingerprint
// -------------------------------------------------------------------------------------------------

/// Computes a stable fingerprint for a finding based on its value, location, and origin.
pub fn compute_finding_fingerprint(
    finding_value: &str,
    file_or_commit: &str,
    offset_start: u64,
    offset_end: u64,
) -> u64 {
    // Combine all into a byte buffer and hash it directly:
    let mut buf = Vec::with_capacity(
        finding_value.len() + file_or_commit.len() + 2 * std::mem::size_of::<u64>(),
    );
    buf.extend_from_slice(finding_value.as_bytes());
    buf.extend_from_slice(file_or_commit.as_bytes());
    buf.extend_from_slice(&offset_start.to_le_bytes());
    buf.extend_from_slice(&offset_end.to_le_bytes());

    xxh3_64(&buf)
}

// -------------------------------------------------------------------------------------------------
// Secret capture selection
// -------------------------------------------------------------------------------------------------

/// Selects the "secret" capture from the regex match using the priority:
/// 1. Named capture called TOKEN (case-insensitive)
/// 2. First matched named capture
/// 3. First positional capture (group 1)
/// 4. Full match (group 0)
pub fn find_secret_capture<'a>(
    re: &regex::bytes::Regex,
    captures: &regex::bytes::Captures<'a>,
) -> regex::bytes::Match<'a> {
    // 1. Prefer a named capture called TOKEN (case-insensitive).
    if let Some(token_cap) = re.capture_names().enumerate().find_map(|(i, name_opt)| {
        name_opt.filter(|name| name.eq_ignore_ascii_case("TOKEN")).and_then(|_| captures.get(i))
    }) {
        return token_cap;
    }

    // 2. Otherwise, prefer the first *matched* named capture.
    if let Some(named_cap) = re
        .capture_names()
        .enumerate()
        .find_map(|(i, name_opt)| name_opt.and_then(|_| captures.get(i)))
    {
        return named_cap;
    }

    // 3. Otherwise, fall back to the first positional capture (group 1).
    if let Some(pos_cap) = captures.get(1) {
        return pos_cap;
    }

    // 4. Finally, fall back to the full match (group 0).
    captures.get(0).unwrap()
}

/// Select a capture using Betterleaks' `secretGroup` semantics when supplied.
///
/// Betterleaks treats an omitted/zero `secretGroup` as the first non-empty positional capture.
/// A positive value selects that exact capture. `None` uses the capture-selection behavior of the
/// Kingfisher rule format, implemented by [`find_secret_capture`].
pub fn find_secret_capture_with_group<'a>(
    re: &regex::bytes::Regex,
    captures: &regex::bytes::Captures<'a>,
    betterleaks_secret_group: Option<usize>,
) -> regex::bytes::Match<'a> {
    let Some(secret_group) = betterleaks_secret_group else {
        return find_secret_capture(re, captures);
    };

    if secret_group > 0 {
        return captures.get(secret_group).unwrap_or_else(|| captures.get(0).unwrap());
    }

    (1..captures.len())
        .filter_map(|index| captures.get(index))
        .find(|capture| !capture.as_bytes().is_empty())
        .unwrap_or_else(|| captures.get(0).unwrap())
}

/// Meta-regex counterpart to [`find_secret_capture_with_group`].
pub fn find_secret_capture_meta(
    matcher: &MetaMatcher,
    captures: &MetaCaptures,
    betterleaks_secret_group: Option<usize>,
) -> MetaSpan {
    let full = captures.get_group(0).expect("regex captures include group zero");
    if let Some(secret_group) = betterleaks_secret_group {
        if secret_group > 0 {
            return captures.get_group(secret_group).unwrap_or(full);
        }
        return (1..matcher.captures_len())
            .filter_map(|index| captures.get_group(index))
            .find(|span| !span.is_empty())
            .unwrap_or(full);
    }

    if matcher.has_named_captures() {
        if let Some(token_cap) = matcher.capture_names().enumerate().find_map(|(i, name_opt)| {
            name_opt
                .filter(|name| name.eq_ignore_ascii_case("TOKEN"))
                .and_then(|_| captures.get_group(i))
        }) {
            return token_cap;
        }
        if let Some(named_cap) = matcher
            .capture_names()
            .enumerate()
            .find_map(|(i, name_opt)| name_opt.and_then(|_| captures.get_group(i)))
        {
            return named_cap;
        }
    }

    captures.get_group(1).unwrap_or(full)
}

/// Extract named capture groups from a `regex_automata` meta match.
pub fn named_captures_meta(
    matcher: &MetaMatcher,
    captures: &MetaCaptures,
    haystack: &[u8],
) -> BTreeMap<String, String> {
    if !matcher.has_named_captures() {
        return BTreeMap::new();
    }
    let mut map = BTreeMap::new();
    for (index, name) in matcher.capture_names().enumerate() {
        if let (Some(name), Some(span)) = (name, captures.get_group(index)) {
            map.insert(name.to_owned(), String::from_utf8_lossy(&haystack[span.range()]).into());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_alphabet_accepts_only_standard_and_url_safe_bytes() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_";
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(is_base64_byte(byte), alphabet.contains(&byte), "byte {byte}");
        }
    }

    #[test]
    fn base64_detection_preserves_alphabets_padding_and_offsets() {
        let payload = b"???>>>a sufficiently long ASCII payload with more than 64 encoded bytes!";
        for engine in [general_purpose::STANDARD, general_purpose::URL_SAFE] {
            let encoded = engine.encode(payload);
            assert!(encoded.len() >= 64);
            let input = format!("\"{encoded}\"\n");
            let decoded = get_base64_strings(input.as_bytes());
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].decoded, payload);
            assert_eq!(decoded[0].pos_start, 1);
            assert_eq!(decoded[0].pos_end, 1 + encoded.len());

            for index in [0, 1, 2, 24] {
                let mut binary = *payload;
                binary[index] = 0xff;
                let encoded = engine.encode(binary);
                assert!(get_base64_strings(encoded.as_bytes()).is_empty());
            }
        }
        assert!(get_base64_strings(&[0xff; 64]).is_empty());
        assert!(get_base64_strings(b"short").is_empty());
    }

    #[test]
    fn base64_short_run_skip_preserves_minimum_length_tokens_at_all_alignments() {
        let payloads: [&[u8]; 3] = [&[b'a'; 22], &[b'b'; 23], &[b'c'; 24]];
        let tokens = payloads.map(|payload| general_purpose::STANDARD.encode(payload));
        for alignment in 0..MIN_BASE64_ALPHABET_LENGTH {
            let mut input = b"short words ".repeat(10);
            input.extend(std::iter::repeat_n(b'!', alignment));
            // Exercise the dense fallback and then return to lookahead.
            let mut spans = Vec::new();
            for token in tokens.iter().cycle().take(40) {
                let start = input.len();
                input.extend_from_slice(token.as_bytes());
                spans.push(start..input.len());
                input.extend_from_slice(b"\xff=");
            }
            input.extend_from_slice(&[b'a'; MIN_BASE64_ALPHABET_LENGTH - 1]);
            input.extend_from_slice(b"==");
            input.extend_from_slice(tokens[0].as_bytes());
            spans.push(input.len() - tokens[0].len()..input.len());

            let decoded = get_base64_strings(&input);
            assert_eq!(decoded.len(), spans.len());
            for (item, span) in decoded.iter().zip(spans) {
                assert_eq!(item.pos_start..item.pos_end, span.clone());
                assert_eq!(
                    general_purpose::STANDARD.encode(&item.decoded).as_bytes(),
                    &input[span]
                );
            }
        }
    }

    #[test]
    fn base64_in_encoding_blocks_matches_full_scan_across_block_boundaries() {
        let db = kingfisher_rules::RulesDatabase::from_rule_collection(
            kingfisher_rules::get_builtin_rules(None).unwrap(),
        )
        .unwrap();
        let payloads: [&[u8]; 3] = [&[b'a'; 22], &[b'b'; 23], &[b'c'; 24]];
        let tokens = payloads.map(|payload| general_purpose::STANDARD.encode(payload));
        for boundary_offset in [220usize, 224, 225, 226, 227, 254, 255, 256, 257] {
            for token in &tokens {
                let mut input = vec![b' '; 600];
                input[boundary_offset..boundary_offset + token.len()]
                    .copy_from_slice(token.as_bytes());
                let (_, blocks) = db.gate().scan_regions(&input, |_| true);
                let via_blocks = get_base64_strings_in_blocks(&input, &blocks);
                let full = get_base64_strings(&input);
                assert_eq!(via_blocks.len(), full.len(), "offset={boundary_offset}");
                for (a, b) in via_blocks.iter().zip(&full) {
                    assert_eq!(
                        (a.pos_start, a.pos_end, &a.decoded),
                        (b.pos_start, b.pos_end, &b.decoded)
                    );
                }
            }
        }
    }

    #[cfg(feature = "__cli-internals")]
    #[test]
    fn visit_decoded_base64_in_blocks_streams_matching_payloads_and_supports_early_break() {
        let db = kingfisher_rules::RulesDatabase::from_rule_collection(
            kingfisher_rules::get_builtin_rules(None).unwrap(),
        )
        .unwrap();
        let first =
            general_purpose::STANDARD.encode(b"first-secret-payload-over-32-chars-0123456789");
        let second =
            general_purpose::URL_SAFE.encode(b"second-secret-payload-with-url-safe-bytes-~~~~~~");
        let input = format!("prefix {first} middle {second} suffix");
        let (_, blocks) = db.gate().scan_regions(input.as_bytes(), |_| true);

        let mut buf = Vec::new();
        let mut seen = Vec::new();
        let flow = visit_decoded_base64_in_blocks(
            input.as_bytes(),
            &blocks,
            Some(MAX_BASE64_BLOCK_BYTES),
            &mut buf,
            |s, e, bytes| {
                assert_eq!(&input.as_bytes()[s..e].len(), &(e - s));
                seen.push((s, e, bytes.to_vec()));
                ControlFlow::Continue(())
            },
        );
        assert!(flow.is_continue());
        let first_start = input.find(&first).unwrap();
        let second_start = input.find(&second).unwrap();
        assert_eq!(
            seen,
            vec![
                (
                    first_start,
                    first_start + first.len(),
                    b"first-secret-payload-over-32-chars-0123456789".to_vec()
                ),
                (
                    second_start,
                    second_start + second.len(),
                    b"second-secret-payload-with-url-safe-bytes-~~~~~~".to_vec()
                ),
            ]
        );

        let mut count = 0;
        let flow = visit_decoded_base64_in_blocks(
            input.as_bytes(),
            &blocks,
            Some(MAX_BASE64_BLOCK_BYTES),
            &mut buf,
            |_, _, _| {
                count += 1;
                ControlFlow::Break(())
            },
        );
        assert!(flow.is_break());
        assert_eq!(count, 1);
    }

    #[test]
    fn base64_short_run_skip_checks_cancellation_before_a_later_candidate() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let checks = AtomicUsize::new(0);
        let control = crate::ScanControl::default().with_check_observer(move |_| {
            if checks.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(())
            } else {
                Err(crate::ScanAborted::Cancelled)
            }
        });
        let mut input = vec![b' '; 2 * BASE64_CHECK_INTERVAL];
        input.extend_from_slice(&[b'Y'; MIN_BASE64_LENGTH]);
        let result = visit_base64_candidates::<true>(&input, &control, |_, _| {
            panic!("visited a candidate after cancellation")
        });
        assert_eq!(result, Err(crate::ScanAborted::Cancelled));
    }

    #[test]
    fn betterleaks_default_uses_first_non_empty_capture() {
        let regex = regex::bytes::Regex::new(r"(?:(?P<first>a)|b)(?P<second>c)").unwrap();
        let captures = regex.captures(b"bc").unwrap();
        assert_eq!(find_secret_capture_with_group(&regex, &captures, Some(0)).as_bytes(), b"c");

        let meta = MetaMatcher::new(r"(?:(?P<first>a)|b)(?P<second>c)").unwrap();
        let mut meta_caps = meta.captures();
        assert!(meta.search(b"bc", 0, false, &mut meta_caps));
        let span = find_secret_capture_meta(&meta, &meta_caps, Some(0));
        assert_eq!(&b"bc"[span.range()], b"c");
    }

    #[test]
    fn betterleaks_explicit_group_ignores_capture_names() {
        let regex = regex::bytes::Regex::new(r"(?P<named>a)(b)").unwrap();
        let captures = regex.captures(b"ab").unwrap();
        assert_eq!(find_secret_capture_with_group(&regex, &captures, Some(2)).as_bytes(), b"b");

        let meta = MetaMatcher::new(r"(?P<named>a)(b)").unwrap();
        let mut meta_caps = meta.captures();
        assert!(meta.search(b"ab", 0, false, &mut meta_caps));
        let span = find_secret_capture_meta(&meta, &meta_caps, Some(2));
        assert_eq!(&b"ab"[span.range()], b"b");
    }
}

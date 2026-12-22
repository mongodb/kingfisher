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
#[cfg(feature = "validation")]
use kingfisher_rules::Validation;
use kingfisher_rules::rule::{PatternRequirementContext, PatternValidationResult, Rule};
use rustc_hash::{FxHashMap, FxHasher};
use tracing::debug;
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
    let Some(char_reqs) = rule.pattern_requirements() else {
        return true;
    };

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

    match char_reqs.validate(validation_bytes, Some(context), respect_ignore_if_contains) {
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
            let named_capture = |expected: &str| {
                re.capture_names().enumerate().find_map(|(index, name)| {
                    name.filter(|name| name.eq_ignore_ascii_case(expected))
                        .and_then(|_| captures.get(index))
                })
            };
            let uri_bytes = named_capture("URI")
                .map(|capture| capture.as_bytes())
                .unwrap_or(matching_input_bytes);
            let (Ok(uri), scheme) = (
                std::str::from_utf8(uri_bytes),
                named_capture("SCHEME")
                    .and_then(|capture| std::str::from_utf8(capture.as_bytes()).ok()),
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

pub(crate) fn get_base64_strings_with_control(
    input: &[u8],
    control: &crate::ScanControl,
) -> Result<Vec<DecodedData>, crate::ScanAborted> {
    if control.is_limited() {
        get_base64_strings_impl::<true>(input, control)
    } else {
        get_base64_strings_impl::<false>(input, control)
    }
}

fn get_base64_strings_impl<const CHECK: bool>(
    input: &[u8],
    control: &crate::ScanControl,
) -> Result<Vec<DecodedData>, crate::ScanAborted> {
    let mut results = Vec::new();
    let _ = visit_base64_candidates::<CHECK>(input, control, |start, end| {
        let base64_slice = &input[start..end];
        // Ordinary identifiers usually decode to non-ASCII bytes immediately.
        // Check a bounded prefix before trying any allocating decoders.
        if !base64_quartets_can_decode_to_ascii(&base64_slice[..MIN_BASE64_LENGTH]) {
            return ControlFlow::Continue(());
        }
        let decoded = general_purpose::STANDARD
            .decode(base64_slice)
            .or_else(|_| general_purpose::URL_SAFE.decode(base64_slice))
            .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(base64_slice));

        if let Ok(decoded) = decoded
            && decoded.is_ascii()
        {
            results.push(DecodedData { decoded, pos_start: start, pos_end: end });
        }
        ControlFlow::Continue(())
    })?;
    Ok(results)
}

const MIN_BASE64_LENGTH: usize = 32;
const MAX_BASE64_PADDING: usize = 2;
const MIN_BASE64_ALPHABET_LENGTH: usize = MIN_BASE64_LENGTH - MAX_BASE64_PADDING;
const BASE64_CHECK_INTERVAL: usize = 64 * 1024;

#[inline]
fn base64_probe_delimiter(window: &[u8; MIN_BASE64_ALPHABET_LENGTH]) -> Option<usize> {
    // The last byte is often already a delimiter, especially in binary data.
    let last = window.len() - 1;
    if !is_base64_byte(window[last]) {
        return Some(last);
    }

    // Check eight bytes at once for non-ASCII or bytes below '+' (the smallest
    // Base64 byte). After clearing the high bits, adding this per-byte bias
    // sets each high bit at '+' without carrying into adjacent bytes.
    const HIGH_BITS: u64 = u64::from_le_bytes([0x80; 8]);
    const BELOW_ALPHABET: u64 = u64::from_le_bytes([0x80 - b'+'; 8]);
    let start = last - size_of::<u64>();
    let word = u64::from_le_bytes(window[start..last].try_into().unwrap());
    let threshold = (word & !HIGH_BITS) + BELOW_ALPHABET;
    let delimiters = (word | !threshold) & HIGH_BITS;
    if delimiters != 0 {
        // The probe can skip through any delimiter. If there is another one
        // later in the window, the next probe will account for it.
        return Some(last - 1 - delimiters.leading_zeros() as usize / 8);
    }
    window[..last].iter().rposition(|&byte| !is_base64_byte(byte))
}

fn visit_base64_candidates<const CHECK: bool>(
    input: &[u8],
    control: &crate::ScanControl,
    mut visit: impl FnMut(usize, usize) -> ControlFlow<()>,
) -> Result<ControlFlow<()>, crate::ScanAborted> {
    let mut i = 0;
    let mut dense_until = 0;
    let mut last_long_run: Option<usize> = None;
    'runs: while i < input.len() {
        if CHECK {
            control.check()?;
        }
        let start;
        if i >= dense_until {
            let mut next_check = i.saturating_add(BASE64_CHECK_INTERVAL);
            // Each candidate needs at least 30 consecutive alphabet bytes before
            // padding. A delimiter in the next 30 bytes rules out every start
            // through that delimiter and gives us a new run boundary.
            loop {
                let Some(window) = input[i..].first_chunk() else {
                    break 'runs;
                };
                let Some(delimiter) = base64_probe_delimiter(window) else {
                    break;
                };
                i += delimiter + 1;
                if CHECK && i >= next_check {
                    control.check()?;
                    next_check = i.saturating_add(BASE64_CHECK_INTERVAL);
                }
            }
            start = i;
            // Closely spaced long runs make lookahead more expensive than the
            // ordinary forward walk. Resume probing after a kilobyte.
            if last_long_run.is_some_and(|prior| i - prior <= 128) {
                dense_until = i.saturating_add(1024);
            }
            last_long_run = Some(i);
            i += MIN_BASE64_ALPHABET_LENGTH;
        } else {
            while i < input.len() && !is_base64_byte(input[i]) {
                if CHECK && i.is_multiple_of(BASE64_CHECK_INTERVAL) {
                    control.check()?;
                }
                i += 1;
            }
            start = i;
        }
        while i < input.len() && is_base64_byte(input[i]) {
            if CHECK && i.is_multiple_of(BASE64_CHECK_INTERVAL) {
                control.check()?;
            }
            i += 1;
        }

        let alphabet_end = i;
        while i - alphabet_end < MAX_BASE64_PADDING && input.get(i) == Some(&b'=') {
            i += 1;
        }
        let len = i - start;
        if len >= MIN_BASE64_LENGTH && len.is_multiple_of(4) && visit(start, i).is_break() {
            return Ok(ControlFlow::Break(()));
        }
    }

    if CHECK {
        control.check()?;
    }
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

/// Lazily index repeated candidate endpoints for one rule and input range.
/// Sparse candidates retain bounded regex confirmation. An index is built after at least
/// sixteen endpoints, once their combined initial window lengths reach the indexed byte count.
#[derive(Debug, Default)]
pub struct CandidateMatchCache {
    candidates: usize,
    index: Option<CandidateMatchIndex>,
}

const MAX_UTF8_CHAR_LEN: usize = 4;

#[inline]
fn find_newline(haystack: &[u8]) -> Option<usize> {
    #[cfg(feature = "context")]
    {
        memchr::memchr(b'\n', haystack)
    }
    #[cfg(not(feature = "context"))]
    {
        haystack.iter().position(|&b| b == b'\n')
    }
}

#[inline]
fn rfind_newline(haystack: &[u8]) -> Option<usize> {
    #[cfg(feature = "context")]
    {
        memchr::memrchr(b'\n', haystack)
    }
    #[cfg(not(feature = "context"))]
    {
        haystack.iter().rposition(|&b| b == b'\n')
    }
}

/// Compute a tight initial left bound for bounded confirmation when the rule cannot cross a
/// newline (`confirmation_line_restart_safe`) and its Betterleaks filter does not inspect
/// `finding.fragment_raw` or fragment-relative offsets.
///
/// The returned offset points *at* the preceding `\n` byte (not `\n + 1`) so `haystack[0] == b'\n'`
/// preserves `(?m)^`, `\b`, `\B`, and `\A` semantics while keeping column-0 matches at
/// `full_capture.start() >= 1` (never rejected by the `start > 0 && full_capture.start() == 0`
/// boundary check).
#[inline]
pub(crate) fn confirmation_line_floor(
    rules_db: &kingfisher_rules::RulesDatabase,
    rule_id: usize,
    bytes: &[u8],
    default_start: usize,
    scan_end: usize,
) -> usize {
    if !rules_db.confirmation_line_restart_safe(rule_id)
        || rules_db.betterleaks_filter_uses_fragment_raw(rule_id)
        || scan_end <= default_start + 1
    {
        return default_start;
    }
    let search_end = scan_end - 1;
    match rfind_newline(&bytes[default_start..search_end]) {
        Some(rel) => default_start + rel,
        None => default_start,
    }
}

/// Build confirmation captures for a bounded candidate window, evaluating right-hand
/// boundary assertions (`\b`, `\B`, `$`, `\z`, `(?m:$)`, `(?Rm:$)`) against the full
/// untruncated `source_bytes` before iterating whenever
/// `rules_db.needs_bounded_right_context(rule_id, scan_end, source_bytes.len())` is true.
///
/// Returns `(captures, capture_haystack, capture_offset)` where byte ranges inside
/// `captures` index directly into `capture_haystack` and start at `capture_offset` within
/// `source_bytes`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn bounded_confirmation_captures_with_control<'r, 'h>(
    rules_db: &'r kingfisher_rules::RulesDatabase,
    rule_id: usize,
    re: &'r regex::bytes::Regex,
    candidate_index: Option<&CandidateMatchIndex>,
    source_bytes: &'h [u8],
    scan_start: usize,
    scan_end: usize,
    control: &crate::ScanControl,
) -> Result<(crate::confirmation::IndexedCaptures<'r, 'h>, &'h [u8], usize), crate::ScanAborted> {
    bounded_confirmation_captures_impl(
        rules_db,
        rule_id,
        re,
        candidate_index,
        source_bytes,
        scan_start,
        scan_end,
        control,
        #[cfg(test)]
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn bounded_confirmation_captures_impl<'r, 'h>(
    rules_db: &'r kingfisher_rules::RulesDatabase,
    rule_id: usize,
    re: &'r regex::bytes::Regex,
    candidate_index: Option<&CandidateMatchIndex>,
    source_bytes: &'h [u8],
    scan_start: usize,
    scan_end: usize,
    control: &crate::ScanControl,
    #[cfg(test)] mut meta_steps: Option<&mut usize>,
) -> Result<(crate::confirmation::IndexedCaptures<'r, 'h>, &'h [u8], usize), crate::ScanAborted> {
    let haystack = &source_bytes[scan_start..scan_end];
    if rules_db.needs_bounded_right_context(rule_id, scan_end, source_bytes.len()) {
        let mut pos = scan_start;
        let mut meta_available = true;
        let mut lifted = false;
        while pos <= scan_end {
            control.check()?;
            if let Some(index) = candidate_index
                && let Some(captures) =
                    index.resolve_aligned_right_context(re, source_bytes, scan_start, pos, scan_end)
            {
                return Ok((crate::confirmation::IndexedCaptures::one(captures), source_bytes, 0));
            }
            if !lifted
                && pos < scan_end
                && let Some(index) = candidate_index
                && let Some(jumped) = index.advance_shifted_right_context(
                    rules_db,
                    rule_id,
                    re,
                    source_bytes,
                    pos,
                    scan_end,
                    control,
                    #[cfg(test)]
                    meta_steps.as_deref_mut(),
                )?
            {
                lifted = true;
                pos = jumped;
                continue;
            }
            #[cfg(test)]
            if let Some(steps) = meta_steps.as_deref_mut() {
                *steps += 1;
            }
            let Some(found) =
                rules_db.next_bounded_right_context_match(rule_id, source_bytes, pos, scan_end)
            else {
                meta_available = false;
                break;
            };
            let Some((found_start, found_end)) = found else {
                return Ok((crate::confirmation::IndexedCaptures::one(None), source_bytes, 0));
            };
            // A match exists in `pos..scan_end`, so `re.find_at(source_bytes, pos)` starts at
            // `<= found_start` and returns the true full-buffer leftmost-first match, preventing
            // a longer straddling match from exposing a phantom sub-match inside it.
            let (actual_start, actual_end) = re
                .find_at(source_bytes, pos)
                .map_or((found_start, found_end), |m| (m.start(), m.end()));
            if actual_end == scan_end {
                if scan_start > 0 && actual_start == scan_start {
                    return Ok((crate::confirmation::IndexedCaptures::one(None), source_bytes, 0));
                }
                let captures = re.captures_at(source_bytes, actual_start).filter(|captures| {
                    captures
                        .get(0)
                        .is_some_and(|full| full.start() == actual_start && full.end() == scan_end)
                });
                return Ok((crate::confirmation::IndexedCaptures::one(captures), source_bytes, 0));
            }
            if actual_end > scan_end {
                return Ok((crate::confirmation::IndexedCaptures::one(None), source_bytes, 0));
            }
            let next = actual_end.saturating_add(usize::from(actual_start == actual_end));
            if next <= pos {
                break;
            }
            pos = next;
        }
        if meta_available {
            return Ok((crate::confirmation::IndexedCaptures::one(None), source_bytes, 0));
        }
    }

    let captures = if let Some(index) = candidate_index {
        index.captures_with_control(
            re,
            if rules_db.confirmation_prefix_stable(rule_id) {
                None
            } else {
                rules_db.endpoint_regex(rule_id)
            },
            haystack,
            scan_start,
            control,
        )?
    } else {
        crate::confirmation::IndexedCaptures::replay(re, haystack, rules_db.replay_regex(rule_id))
    };
    Ok((captures, haystack, scan_start))
}

/// Return whether a failed exact candidate confirmation needs a wider search window.
///
/// A finite match bound alone cannot certify failure: moving the window's left edge can
/// change the non-overlapping iterator's alignment. Stop only when the original regex cannot
/// select the endpoint from any overlapping start within the certified consuming bound.
/// Callers must pass the full untruncated `source_bytes` and window bounds `window_start..window_end`,
/// and only confirm captures ending at `window_end` (as in Scanner and the CLI's filter_match).
/// Retain `MAX_UTF8_CHAR_LEN` bytes of left context for Unicode boundaries; shorter windows and
/// unavailable certificates retain the original widening fallback. Initialize `endpoint_match`
/// to `None` for each candidate. Once the context is complete, its verdict remains valid while
/// widening that candidate's window, so repeated rounds reuse it without further regex searches.
#[inline]
pub(crate) fn confirmation_needs_wider_window(
    rules_db: &kingfisher_rules::RulesDatabase,
    rule_id: usize,
    confirmed: bool,
    source_bytes: &[u8],
    window_start: usize,
    window_end: usize,
    endpoint_match: &mut Option<bool>,
) -> bool {
    if confirmed || window_start == 0 {
        return false;
    }
    let haystack = &source_bytes[window_start..window_end];
    if rules_db.confirmation_line_restart_safe(rule_id)
        && haystack.len() > 1
        && find_newline(&haystack[..haystack.len() - 1]).is_some()
    {
        return false;
    }
    let Some(maximum) = rules_db.confirmation_match_maximum_len(rule_id) else {
        return true;
    };
    bounded_endpoint_can_match(
        rules_db,
        rule_id,
        maximum,
        source_bytes,
        window_start,
        window_end,
        endpoint_match,
    )
}

fn bounded_endpoint_can_match(
    rules_db: &kingfisher_rules::RulesDatabase,
    rule_id: usize,
    maximum: usize,
    source_bytes: &[u8],
    window_start: usize,
    window_end: usize,
    endpoint_match: &mut Option<bool>,
) -> bool {
    let haystack = &source_bytes[window_start..window_end];
    if haystack.len() <= maximum.saturating_add(MAX_UTF8_CHAR_LEN) {
        return true;
    }
    if rules_db.needs_bounded_right_context(rule_id, window_end, source_bytes.len()) {
        return *endpoint_match.get_or_insert_with(|| {
            if let Some(can_match) = rules_db.confirmation_endpoint_can_match_in_context(
                rule_id,
                source_bytes,
                window_end - maximum,
                window_end,
            ) {
                return can_match;
            }
            let regex = &rules_db.anchored_regexes()[rule_id];
            let mut position = haystack.len() - maximum;
            while let Some(found) = regex.find_at(haystack, position) {
                if found.end() == haystack.len() {
                    return true;
                }
                position = found.start() + 1;
            }
            false
        });
    }
    bounded_endpoint_can_match_regex(
        &rules_db.anchored_regexes()[rule_id],
        maximum,
        haystack,
        endpoint_match,
    )
}

fn bounded_endpoint_can_match_regex(
    regex: &regex::bytes::Regex,
    maximum: usize,
    haystack: &[u8],
    endpoint_match: &mut Option<bool>,
) -> bool {
    if haystack.len() <= maximum.saturating_add(MAX_UTF8_CHAR_LEN) {
        return true;
    }
    *endpoint_match.get_or_insert_with(|| {
        let mut position = haystack.len() - maximum;
        while let Some(found) = regex.find_at(haystack, position) {
            if found.end() == haystack.len() {
                return true;
            }
            // An earlier match can hide a later overlapping one in captures_iter. Advancing
            // past its start, rather than its end, checks every possible iterator alignment.
            position = found.start() + 1;
        }
        false
    })
}

impl CandidateMatchCache {
    /// Consider one new endpoint, invoking `build` only when indexing is justified.
    pub fn get_or_insert_with(
        &mut self,
        indexed_bytes: usize,
        window_bytes: usize,
        build: impl FnOnce() -> CandidateMatchIndex,
    ) -> Option<&CandidateMatchIndex> {
        self.get_or_try_insert_with(indexed_bytes, window_bytes, || {
            Ok::<_, std::convert::Infallible>(build())
        })
        .expect("infallible index builder")
    }

    pub(crate) fn get_or_try_insert_with<E>(
        &mut self,
        indexed_bytes: usize,
        window_bytes: usize,
        build: impl FnOnce() -> Result<CandidateMatchIndex, E>,
    ) -> Result<Option<&CandidateMatchIndex>, E> {
        self.candidates = self.candidates.saturating_add(1);
        if self.index.is_none()
            && self.candidates >= 16
            && self.candidates.saturating_mul(window_bytes) >= indexed_bytes
        {
            self.index = Some(build()?);
        }
        Ok(self.index.as_ref())
    }
}

/// Boundary provenance for indexed regex spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexBoundaryContext {
    /// Spans were indexed on `&input[range]` (artificial BOF/EOF at `range` edges).
    Sliced,
    /// Spans were indexed on `0..input.len()`, where sliced and full-source boundaries match.
    FullBuffer,
    /// Spans cover `range` using full-source boundary context (`Input::new(input)` spans).
    SegmentFullContext,
}

/// Original leftmost, non-overlapping regex matches, indexed once per rule and input range.
/// Candidate windows normally share these boundaries. A window that changes the
/// first match (for example by cutting through one) uses the original iterator.
#[derive(Debug)]
pub struct CandidateMatchIndex {
    spans: Vec<OffsetSpan>,
    range: std::ops::Range<usize>,
    boundary_context: IndexBoundaryContext,
    maximum_len: Option<usize>,
    endpoint_maximum_len: Option<usize>,
    prefix_stable: bool,
    line_restart_position: Option<parking_lot::Mutex<(usize, usize)>>,
    chains: parking_lot::Mutex<FxHashMap<(usize, u32), usize>>,
    context_chains: parking_lot::Mutex<FxHashMap<(usize, u32), usize>>,
}

impl CandidateMatchIndex {
    /// Index a regex with its original match boundaries.
    /// Generic regexes retain full searches because builder flags cannot be recovered.
    pub fn new(regex: &regex::bytes::Regex, input: &[u8]) -> Self {
        Self::new_in_range(regex, input, 0..input.len())
    }

    /// Index only `range`, keeping offsets relative to the complete input.
    /// Confirmation windows outside this range retain the original regex search.
    ///
    /// Panics if `range` is not a valid slice of `input`.
    pub fn new_in_range(
        regex: &regex::bytes::Regex,
        input: &[u8],
        range: std::ops::Range<usize>,
    ) -> Self {
        Self::new_in_range_with_maximum_len(regex, input, range, None, None, false, false)
    }

    /// Index a rule regex with a precomputed safe confirmation-tail bound.
    /// `maximum_len` must account for all builder flags and EOF-sensitive alternatives,
    /// and the regex must never match an empty string. `endpoint_maximum_len` must
    /// bound the complete consuming match (not just a delimiter-terminated suffix);
    /// use `None` for arbitrary regexes. `prefix_stable` must come from the rule
    /// builder's certified HIR metadata, never an arbitrary Regex's pattern text.
    /// `line_restart_safe` certifies that a match cannot consume bytes after a newline.
    /// Rule callers obtain these certificates from `RulesDatabase`.
    pub(crate) fn new_in_range_with_maximum_len(
        regex: &regex::bytes::Regex,
        input: &[u8],
        range: std::ops::Range<usize>,
        maximum_len: Option<usize>,
        endpoint_maximum_len: Option<usize>,
        prefix_stable: bool,
        line_restart_safe: bool,
    ) -> Self {
        let spans = regex
            .find_iter(&input[range.clone()])
            .map(|m| OffsetSpan { start: range.start + m.start(), end: range.start + m.end() })
            .collect();
        let boundary_context = if range.start == 0 && range.end == input.len() {
            IndexBoundaryContext::FullBuffer
        } else {
            IndexBoundaryContext::Sliced
        };
        Self::from_spans(
            spans,
            range,
            boundary_context,
            maximum_len,
            endpoint_maximum_len,
            prefix_stable,
            line_restart_safe,
        )
    }

    /// Build a segment-local index for a rule, preserving full-source boundary context for
    /// `ExactSuperset` right-boundary-assertion rules so >8 MiB segmented CLI scans still get
    /// O(log N) indexed lookups while keeping index memory bounded to `range`.
    #[cfg(any(test, feature = "__cli-internals"))]
    pub(crate) fn new_in_range_with_context(
        rules_db: &kingfisher_rules::RulesDatabase,
        rule_id: usize,
        input: &[u8],
        range: std::ops::Range<usize>,
    ) -> Self {
        assert!(
            range.start <= range.end && range.end <= input.len(),
            "range {range:?} out of bounds for input of length {}",
            input.len()
        );
        let regex = &rules_db.anchored_regexes()[rule_id];
        let maximum_len = rules_db.confirmation_maximum_len(rule_id);
        let endpoint_maximum_len = rules_db.confirmation_match_maximum_len(rule_id);
        let prefix_stable = rules_db.confirmation_prefix_stable(rule_id);
        let line_restart_safe = rules_db.confirmation_line_restart_safe(rule_id);
        if (range.start == 0 && range.end == input.len())
            || !(rules_db.uses_exact_superset(rule_id)
                && rules_db.confirmation_has_right_boundary_assertion(rule_id))
        {
            return Self::new_in_range_with_maximum_len(
                regex,
                input,
                range,
                maximum_len,
                endpoint_maximum_len,
                prefix_stable,
                line_restart_safe,
            );
        }

        let mut spans = Vec::new();
        let mut pos = range.start;
        while pos <= range.end {
            let Some(found) =
                rules_db.next_bounded_right_context_match(rule_id, input, pos, range.end)
            else {
                return Self::new_in_range_with_maximum_len(
                    regex,
                    input,
                    range,
                    maximum_len,
                    endpoint_maximum_len,
                    prefix_stable,
                    line_restart_safe,
                );
            };
            let Some((found_start, found_end)) = found else {
                break;
            };
            // When `endpoint_maximum_len` certifies that no match starting at `<= found_start`
            // can extend past `range.end`, `meta.find(pos..range.end)` already matches
            // `regex.find_at(input, pos)`. Only verify straddling matches near `range.end` or
            // for unbounded rules.
            let (actual_start, actual_end) = if endpoint_maximum_len
                .and_then(|max_len| found_start.checked_add(max_len))
                .is_some_and(|max_possible_end| max_possible_end <= range.end)
            {
                (found_start, found_end)
            } else {
                regex.find_at(input, pos).map_or((found_start, found_end), |m| (m.start(), m.end()))
            };
            spans.push(OffsetSpan { start: actual_start, end: actual_end });
            if actual_end > range.end {
                break;
            }
            let Some(next) = actual_end.checked_add(usize::from(actual_start == actual_end)) else {
                break;
            };
            if next <= pos {
                break;
            }
            pos = next;
        }

        Self::from_spans(
            spans,
            range,
            IndexBoundaryContext::SegmentFullContext,
            maximum_len,
            endpoint_maximum_len,
            prefix_stable,
            line_restart_safe,
        )
    }

    pub(crate) fn with_control(
        regex: &regex::bytes::Regex,
        input: &[u8],
        control: &crate::ScanControl,
        maximum_len: Option<usize>,
        endpoint_maximum_len: Option<usize>,
        prefix_stable: bool,
        line_restart_safe: bool,
    ) -> Result<Self, crate::ScanAborted> {
        if !control.is_limited() {
            return Ok(Self::new_in_range_with_maximum_len(
                regex,
                input,
                0..input.len(),
                maximum_len,
                endpoint_maximum_len,
                prefix_stable,
                line_restart_safe,
            ));
        }
        let mut spans = Vec::new();
        for found in regex.find_iter(input) {
            control.check()?;
            spans.push(OffsetSpan { start: found.start(), end: found.end() });
        }
        control.check()?;
        Ok(Self::from_spans(
            spans,
            0..input.len(),
            IndexBoundaryContext::FullBuffer,
            maximum_len,
            endpoint_maximum_len,
            prefix_stable,
            line_restart_safe,
        ))
    }

    fn from_spans(
        spans: Vec<OffsetSpan>,
        range: std::ops::Range<usize>,
        boundary_context: IndexBoundaryContext,
        maximum_len: Option<usize>,
        endpoint_maximum_len: Option<usize>,
        prefix_stable: bool,
        line_restart_safe: bool,
    ) -> Self {
        let line_restart_position = (line_restart_safe
            && !prefix_stable
            && maximum_len.is_none()
            && endpoint_maximum_len.is_none())
        .then(|| parking_lot::Mutex::new((range.start, 0)));
        Self {
            spans,
            range,
            boundary_context,
            maximum_len,
            endpoint_maximum_len,
            prefix_stable,
            line_restart_position,
            chains: parking_lot::Mutex::new(FxHashMap::default()),
            context_chains: parking_lot::Mutex::new(FxHashMap::default()),
        }
    }

    #[inline]
    fn has_full_source_context(&self) -> bool {
        matches!(
            self.boundary_context,
            IndexBoundaryContext::FullBuffer | IndexBoundaryContext::SegmentFullContext
        )
    }

    /// Whether starting a full-context leftmost-first search at `pos` is aligned with
    /// `self.spans`, i.e. `pos` does not cut strictly through an indexed match.
    #[inline]
    fn is_aligned_at(&self, pos: usize) -> bool {
        let first = self.spans.partition_point(|span| span.start < pos);
        first == 0 || self.spans[first - 1].end <= pos
    }

    /// O(log N) lookup for a full-context bounded match ending at `scan_end` once `pos` is
    /// aligned with `self.spans` (built with full-source boundary context covering
    /// `scan_start..=scan_end`).
    ///
    /// Returns `Some(captures)` when definitively resolved (including `Some(None)` when no
    /// full-context match ends at `scan_end`, or when `span.start == scan_start > 0` requires
    /// leftward window widening); returns `None` only when `self` lacks full-source context
    /// for `scan_start..=scan_end` or `pos` cuts through an indexed match.
    pub(crate) fn resolve_aligned_right_context<'h>(
        &self,
        regex: &regex::bytes::Regex,
        source_bytes: &'h [u8],
        scan_start: usize,
        pos: usize,
        scan_end: usize,
    ) -> Option<Option<regex::bytes::Captures<'h>>> {
        if !self.has_full_source_context()
            || scan_start < self.range.start
            || pos < self.range.start
            || scan_end > self.range.end
            || !self.is_aligned_at(pos)
        {
            return None;
        }
        let idx = self.spans.partition_point(|span| span.end < scan_end);
        let Some(span) = self.spans.get(idx) else {
            return Some(None);
        };
        if span.end != scan_end || span.start < pos {
            return Some(None);
        }
        if scan_start > 0 && span.start == scan_start {
            return Some(None);
        }
        let captures = regex.captures_at(source_bytes, span.start).filter(|captures| {
            captures.get(0).is_some_and(|full| full.start() == span.start && full.end() == scan_end)
        });
        Some(captures)
    }

    /// Advances an unaligned full-context sequence from `start_pos` up to `scan_end - 1`
    /// (stopping early if it resynchronizes with `self.spans`) using cached binary-lifting
    /// transitions so shifted touching-match chains stay O(log N) per candidate.
    #[allow(clippy::too_many_arguments)]
    fn advance_shifted_right_context(
        &self,
        rules_db: &kingfisher_rules::RulesDatabase,
        rule_id: usize,
        regex: &regex::bytes::Regex,
        source_bytes: &[u8],
        start_pos: usize,
        scan_end: usize,
        control: &crate::ScanControl,
        #[cfg(test)] mut meta_steps: Option<&mut usize>,
    ) -> Result<Option<usize>, crate::ScanAborted> {
        if !self.has_full_source_context()
            || start_pos < self.range.start
            || scan_end > self.range.end
            || start_pos >= scan_end
        {
            return Ok(None);
        }
        let limit = scan_end.saturating_sub(1);
        if start_pos >= limit {
            return Ok(None);
        }
        let mut chains = self.context_chains.lock();
        let mut boundary = start_pos;
        if self.is_aligned_at(boundary) {
            return Ok(None);
        }
        // Phase 1: double step size until we reach alignment or exceed `limit`.
        let mut furthest: Option<(u32, usize)> = None;
        for level in 0..usize::BITS {
            let Some(end) = self.context_chain_jump(
                &mut chains,
                rules_db,
                rule_id,
                regex,
                source_bytes,
                boundary,
                level,
                limit,
                scan_end,
                control,
                #[cfg(test)]
                meta_steps.as_deref_mut(),
            )?
            else {
                break;
            };
            furthest = Some((level, end));
            if self.is_aligned_at(end) {
                return Ok(Some(end));
            }
        }
        let Some((top_level, end)) = furthest else {
            return Ok(None);
        };
        boundary = end;
        // Phase 2: step down strictly smaller powers of two so each failing boundary is
        // never re-probed across repeated levels.
        for level in (0..top_level).rev() {
            if self.is_aligned_at(boundary) {
                break;
            }
            if let Some(next_end) = self.context_chain_jump(
                &mut chains,
                rules_db,
                rule_id,
                regex,
                source_bytes,
                boundary,
                level,
                limit,
                scan_end,
                control,
                #[cfg(test)]
                meta_steps.as_deref_mut(),
            )? {
                boundary = next_end;
            }
        }
        Ok((boundary > start_pos).then_some(boundary))
    }

    #[allow(clippy::too_many_arguments)]
    fn context_chain_jump(
        &self,
        chains: &mut FxHashMap<(usize, u32), usize>,
        rules_db: &kingfisher_rules::RulesDatabase,
        rule_id: usize,
        regex: &regex::bytes::Regex,
        source_bytes: &[u8],
        boundary: usize,
        level: u32,
        limit: usize,
        scan_end: usize,
        control: &crate::ScanControl,
        #[cfg(test)] meta_steps: Option<&mut usize>,
    ) -> Result<Option<usize>, crate::ScanAborted> {
        control.check()?;
        if let Some(&end) = chains.get(&(boundary, level)) {
            return Ok((end <= limit).then_some(end));
        }
        let end =
            if level == 0 {
                if self.is_aligned_at(boundary) {
                    let next_idx = self.spans.partition_point(|span| span.start < boundary);
                    return Ok(self
                        .spans
                        .get(next_idx)
                        .map(|span| span.end)
                        .filter(|&end| end > boundary && end <= limit));
                }
                #[cfg(test)]
                if let Some(steps) = meta_steps {
                    *steps += 1;
                }
                let Some(Some((found_start, found_end))) = rules_db
                    .next_bounded_right_context_match(rule_id, source_bytes, boundary, scan_end)
                else {
                    return Ok(None);
                };
                let (actual_start, actual_end) = regex
                    .find_at(source_bytes, boundary)
                    .map_or((found_start, found_end), |m| (m.start(), m.end()));
                if actual_start == actual_end || actual_end <= boundary {
                    return Ok(None);
                }
                chains.insert((boundary, 0), actual_end);
                return Ok((actual_end <= limit).then_some(actual_end));
            } else {
                #[cfg(test)]
                let mut meta_steps = meta_steps;
                let Some(middle) = self.context_chain_jump(
                    chains,
                    rules_db,
                    rule_id,
                    regex,
                    source_bytes,
                    boundary,
                    level - 1,
                    limit,
                    scan_end,
                    control,
                    #[cfg(test)]
                    meta_steps.as_deref_mut(),
                )?
                else {
                    return Ok(None);
                };
                if self.is_aligned_at(middle) {
                    return Ok(None);
                }
                let Some(end) = self.context_chain_jump(
                    chains,
                    rules_db,
                    rule_id,
                    regex,
                    source_bytes,
                    middle,
                    level - 1,
                    limit,
                    scan_end,
                    control,
                    #[cfg(test)]
                    meta_steps,
                )?
                else {
                    return Ok(None);
                };
                end
            };
        chains.insert((boundary, level), end);
        Ok(Some(end))
    }

    // Keys use absolute offsets for one regex and input. Callers reuse a jump
    // only after resynchronizing the window's leftmost sequence, and only when
    // its end is inside safe_end, where changing EOF cannot alter the match.
    // Cache complete jumps only: an incomplete EOF tail may grow in another
    // confirmation window. Shifted leftmost sequences (e.g. delimiter-consuming
    // URL patterns) share these transitions instead of rescanning every window.
    #[allow(clippy::too_many_arguments)]
    fn chain_jump(
        &self,
        chains: &mut FxHashMap<(usize, u32), usize>,
        regex: &regex::bytes::Regex,
        haystack: &[u8],
        start: usize,
        boundary: usize,
        level: u32,
        limit: usize,
        control: &crate::ScanControl,
    ) -> Result<Option<usize>, crate::ScanAborted> {
        control.check()?;
        if let Some(&end) = chains.get(&(boundary, level)) {
            return Ok((end <= limit).then_some(end));
        }
        let end = if level == 0 {
            if let Ok(index) = self.spans.binary_search_by_key(&boundary, |span| span.end) {
                return Ok(self
                    .spans
                    .get(index + 1)
                    .map(|span| span.end)
                    .filter(|&end| end <= limit));
            }
            let Some(found) = regex.find_at(haystack, boundary - start) else {
                return Ok(None);
            };
            start + found.end()
        } else {
            let Some(middle) = self.chain_jump(
                chains,
                regex,
                haystack,
                start,
                boundary,
                level - 1,
                limit,
                control,
            )?
            else {
                return Ok(None);
            };
            let Some(end) =
                self.chain_jump(chains, regex, haystack, start, middle, level - 1, limit, control)?
            else {
                return Ok(None);
            };
            end
        };
        if end <= boundary || end > limit {
            return Ok(None);
        }
        chains.insert((boundary, level), end);
        Ok(Some(end))
    }

    pub fn captures<'r, 'h>(
        &self,
        regex: &'r regex::bytes::Regex,
        endpoint_regex: Option<&regex::bytes::Regex>,
        haystack: &'h [u8],
        start: usize,
    ) -> ConfirmationCaptures<'r, 'h> {
        self.captures_with_control(
            regex,
            endpoint_regex,
            haystack,
            start,
            &crate::ScanControl::default(),
        )
        .expect("unlimited scan cannot be cancelled")
        .into_legacy()
    }

    pub(crate) fn captures_with_control<'r, 'h>(
        &self,
        regex: &'r regex::bytes::Regex,
        endpoint_regex: Option<&regex::bytes::Regex>,
        haystack: &'h [u8],
        start: usize,
        control: &crate::ScanControl,
    ) -> Result<crate::confirmation::IndexedCaptures<'r, 'h>, crate::ScanAborted> {
        control.check()?;
        let end = start + haystack.len();
        if self.boundary_context == IndexBoundaryContext::SegmentFullContext
            || start < self.range.start
            || end > self.range.end
        {
            return Ok(crate::confirmation::IndexedCaptures::search(regex, haystack));
        }
        let first = self.spans.partition_point(|span| span.start < start);
        let prefix_aligned = self.prefix_stable
            && (first == 0
                || self.spans[first - 1].end <= start
                || regex.find(haystack).is_some_and(|m| {
                    self.spans.get(first).is_some_and(|span| {
                        span.start == start + m.start() && span.end == start + m.end()
                    })
                }));
        if let Ok(index) = self.spans.binary_search_by_key(&end, |span| span.end) {
            let span = self.spans[index];
            if span.start >= start {
                if let Some(position) = &self.line_restart_position {
                    let mut position = position.lock();
                    // Cache only a cursor and its latest newline. Ordered candidates inspect
                    // each byte once; out-of-order windows search their own prefix safely.
                    let cursor =
                        if position.0 <= span.start { position.0.max(start) } else { start };
                    let mut line_start = if cursor == start { 0 } else { position.1 };
                    let mut stop = span.start - start;
                    while stop > cursor - start {
                        control.check()?;
                        let begin = (stop.saturating_sub(64 * 1024)).max(cursor - start);
                        if let Some(newline) =
                            haystack[begin..stop].iter().rposition(|b| *b == b'\n')
                        {
                            line_start = start + begin + newline + 1;
                            break;
                        }
                        stop = begin;
                    }
                    control.check()?;
                    if span.start >= position.0 {
                        *position = (span.start, line_start);
                    }
                    if line_start > start {
                        return Ok(crate::confirmation::IndexedCaptures::from_position(
                            regex,
                            haystack,
                            line_start - start,
                        ));
                    }
                }
                // Verify the window's first match agrees with the index before skipping
                // earlier captures. EOF-sensitive alternatives can change selection
                // even when the window starts at zero.
                let aligned = prefix_aligned
                    || !self.prefix_stable
                        && regex.find(haystack).is_some_and(|m| {
                            self.spans.get(first).is_some_and(|span| {
                                span.start == start + m.start() && span.end == start + m.end()
                            })
                        });
                // End anchoring can change lazy/alternative selection. Use it only
                // as a guard: if it prefers an earlier start than the original index,
                // retain the original iterator rather than merging separate matches.
                // A finite consuming bound rules out all earlier starts. Keep the original
                // haystack for find_at so ^ and word boundaries still see their original context.
                let endpoint_start = self
                    .endpoint_maximum_len
                    .map_or(0, |length| haystack.len().saturating_sub(length));
                // Assertion-free consuming expressions preserve every indexed
                // leftmost choice through an existing match endpoint when the
                // suffix is removed. Once the first match is aligned, confirm
                // that endpoint with the original regex directly. End anchoring
                // a lazy span would instead launch a wide PikeVM search seeking
                // an earlier start, then discard that work and search the tail.
                let endpoint_agrees = self.prefix_stable
                    || aligned
                        && endpoint_regex
                            .and_then(|re| re.find_at(haystack, endpoint_start))
                            .is_some_and(|m| {
                                m.start() == span.start - start && m.end() == haystack.len()
                            });
                if aligned && endpoint_agrees {
                    let captures = regex.captures_at(haystack, span.start - start);
                    if captures.as_ref().is_some_and(|captures| {
                        let full = captures.get(0).unwrap();
                        full.start() == span.start - start && full.end() == haystack.len()
                    }) {
                        return Ok(crate::confirmation::IndexedCaptures::one(captures));
                    }
                }
            }
        }
        if prefix_aligned {
            // With no assertions, removing a suffix cannot introduce an earlier
            // consuming success or change a winning path that still fits. Starting
            // in an unmatched gap also preserves the indexed sequence; starting
            // inside a match needs the explicit first-match alignment above.
            // Resume after its last complete match before this endpoint. The first
            // match crossing EOF may shorten or fail, so search it with the original
            // regex and window instead of scanning a maximum-length tail again.
            let tail = self.spans.partition_point(|span| span.end < end);
            if tail > first {
                return Ok(crate::confirmation::IndexedCaptures::from_position(
                    regex,
                    haystack,
                    self.spans[tail - 1].end - start,
                ));
            }
        }
        if let Some(maximum_len) = self.maximum_len {
            // Matches starting more than maximum_len bytes before EOF cannot change
            // when the confirmation window ends earlier than the indexed input. Leave
            // four extra bytes for Unicode word-boundary assertions. Resynchronize the window's
            // leftmost iterator with an original match before jumping to that safe tail.
            let safe_end = end.saturating_sub(maximum_len.saturating_add(MAX_UTF8_CHAR_LEN));
            let tail = self.spans.partition_point(|span| span.end <= safe_end);
            if let Some(first) =
                regex.find(haystack).filter(|found| start + found.end() <= safe_end)
            {
                let first_end = start + first.end();
                let boundary = if self
                    .spans
                    .binary_search_by_key(&first_end, |span| span.end)
                    .is_ok_and(|i| self.spans[i].start == start + first.start())
                    && tail > 0
                {
                    self.spans[tail - 1].end
                } else {
                    let mut chains = self.chains.lock();
                    let mut boundary = first_end;
                    loop {
                        let mut furthest = None;
                        for level in 0..usize::BITS {
                            let Some(end) = self.chain_jump(
                                &mut chains,
                                regex,
                                haystack,
                                start,
                                boundary,
                                level,
                                safe_end,
                                control,
                            )?
                            else {
                                break;
                            };
                            furthest = Some(end);
                        }
                        let Some(end) = furthest else { break };
                        boundary = end;
                    }
                    boundary
                };
                return Ok(crate::confirmation::IndexedCaptures::from_position(
                    regex,
                    haystack,
                    boundary - start,
                ));
            }
        }
        Ok(crate::confirmation::IndexedCaptures::search(regex, haystack))
    }
}

/// One indexed confirmation or a full regex search.
pub enum ConfirmationCaptures<'r, 'h> {
    One(Option<regex::bytes::Captures<'h>>),
    Search(regex::bytes::CaptureMatches<'r, 'h>),
}

impl<'h> Iterator for ConfirmationCaptures<'_, 'h> {
    type Item = regex::bytes::Captures<'h>;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::One(captures) => captures.take(),
            Self::Search(captures) => captures.next(),
        }
    }
}

/// Maximal match spans ordered by start. Ends also increase, so a predecessor
/// lookup answers containment without walking all previous matches.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_failed_confirmation_does_not_widen_past_a_complete_window() {
        use kingfisher_rules::{Rule, RuleSyntax, RulesDatabase};

        let db = RulesDatabase::from_rules(vec![
            Rule::new(RuleSyntax::new("acme.bounded", "Bounded", r"([a-z]{79})")),
            Rule::new(RuleSyntax::new("acme.unbounded", "Unbounded", r"([a-z]+)")),
        ])
        .unwrap();
        let bytes = vec![b' '; 8192];
        assert!(!confirmation_needs_wider_window(&db, 0, false, &bytes, 4096, 8192, &mut None));
        assert!(confirmation_needs_wider_window(&db, 0, false, &bytes, 4096, 4096 + 79, &mut None));
        assert!(confirmation_needs_wider_window(&db, 0, false, &bytes, 4096, 4096 + 83, &mut None));
        assert!(!confirmation_needs_wider_window(
            &db,
            0,
            false,
            &bytes,
            4096,
            4096 + 84,
            &mut None
        ));
        assert!(confirmation_needs_wider_window(&db, 1, false, &bytes, 4096, 8192, &mut None));
        assert!(!confirmation_needs_wider_window(&db, 1, true, &bytes, 4096, 8192, &mut None));
        assert!(!confirmation_needs_wider_window(&db, 1, false, &bytes, 0, 4096, &mut None));
        let mut endpoint_match = Some(true);
        assert!(!confirmation_needs_wider_window(
            &db,
            0,
            true,
            &bytes,
            4096,
            8192,
            &mut endpoint_match
        ));
        assert!(!confirmation_needs_wider_window(
            &db,
            0,
            false,
            &bytes,
            0,
            4096,
            &mut endpoint_match
        ));
    }

    #[test]
    fn bounded_endpoint_match_preserves_widening_for_shifted_iterators() {
        use kingfisher_rules::{Rule, RuleSyntax, RulesDatabase};

        let db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.fixed-width",
            "Fixed-width run",
            r"([a-z]{3})",
        ))])
        .unwrap();
        let input = "abc".repeat(1380);
        let start = input.len() - 4096;
        let haystack = &input.as_bytes()[start..];
        assert!(db.anchored_regexes()[0].find_iter(haystack).all(|m| m.end() != haystack.len()));
        assert!(confirmation_needs_wider_window(
            &db,
            0,
            false,
            input.as_bytes(),
            start,
            input.len(),
            &mut None
        ));
    }

    #[test]
    fn bounded_endpoint_search_checks_overlapping_starts() {
        use kingfisher_rules::{Rule, RuleSyntax, RulesDatabase};

        let db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.overlapping",
            "Overlapping alternatives",
            r"(abc|bcd|LONG_TOKEN)",
        ))])
        .unwrap();
        let input = format!("{}abcd", " ".repeat(8192));
        let tail = input.len() - db.confirmation_match_maximum_len(0).unwrap();
        assert!(
            db.anchored_regexes()[0].find_at(input.as_bytes(), tail).unwrap().end() < input.len()
        );
        // The first choice is `abc`; starting one byte later selects `bcd` at EOF.
        assert!(confirmation_needs_wider_window(
            &db,
            0,
            false,
            input.as_bytes(),
            4096,
            input.len(),
            &mut None
        ));
    }

    #[test]
    fn bounded_cutoff_preserves_original_alternative_and_lazy_choices() {
        use kingfisher_rules::{Rule, RuleSyntax, RulesDatabase};

        for pattern in [r"(abc|abcdef)", r"(abc[a-z]{0,3}?)"] {
            let db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
                "acme.short-choice",
                "Earlier consuming choice",
                pattern,
            ))])
            .unwrap();
            let input = format!("{}abcdef", " ".repeat(8192));
            // End anchoring can force a longer alternative or lazy match that the
            // original regex would never select, regardless of the window's left edge.
            assert!(db.endpoint_regex(0).unwrap().is_match(&input.as_bytes()[4096..]));
            assert!(!confirmation_needs_wider_window(
                &db,
                0,
                false,
                input.as_bytes(),
                4096,
                input.len(),
                &mut None
            ));
        }
    }

    #[test]
    fn bounded_endpoint_in_context_does_not_widen_on_artificial_eof() {
        use kingfisher_rules::{Rule, RuleSyntax, RulesDatabase};

        let db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.multiline-word-boundary",
            "Multiline word boundary",
            r"provider=(?:([a-z0-9]{16})\b|\nx|(?:a?a?a?a?a?a?a?a?a?a?){0,400}o)",
        ))])
        .unwrap();
        assert!(db.uses_exact_superset(0));
        assert!(!db.confirmation_line_restart_safe(0));
        assert!(db.confirmation_has_right_boundary_assertion(0));
        let input = format!("{}provider=z3d5f7h9j2l4n6qox", " ".repeat(8192));
        let scan_end = input.len() - 1;
        // Truncating at `scan_end` would let `\b` succeed artificially, but full-context
        // endpoint verification sees the trailing `'x'` and avoids widening.
        assert!(!confirmation_needs_wider_window(
            &db,
            0,
            false,
            input.as_bytes(),
            4096,
            scan_end,
            &mut None
        ));
    }

    #[test]
    fn bounded_right_context_index_avoids_quadratic_rescan_on_dense_same_line_and_shifted_chains() {
        use kingfisher_rules::{Rule, RuleSyntax, RulesDatabase};

        let heavy_alt = "(?:a?a?a?a?a?a?a?a?a?a?){0,400}";
        let control = crate::ScanControl::default();

        // 1. Dense same-line input within 64 KiB: every candidate has `scan_start == 0` and
        // preceding matches inside `0..scan_end`, yet resolves in O(log N) with zero meta steps.
        let db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.dense-same-line",
            "Dense same-line \\B",
            format!(r"provider=(?:([a-z0-9]{{16}})\B|{heavy_alt}o)"),
        ))])
        .unwrap();
        assert!(db.uses_exact_superset(0));
        assert!(db.confirmation_has_right_boundary_assertion(0));
        let re = &db.anchored_regexes()[0];

        let unit = "provider=z3d5f7h9j2l4n6qox ";
        let unit_len = unit.len();
        let match_len = "provider=z3d5f7h9j2l4n6qo".len();
        let same_line_55k = unit.repeat(2048);
        let bytes_55k = same_line_55k.as_bytes();
        let index_55k = CandidateMatchIndex::new(re, bytes_55k);
        let mut steps_55k = 0usize;
        for i in 0..2048 {
            let scan_end = i * unit_len + match_len;
            let (mut caps, _, _) = bounded_confirmation_captures_impl(
                &db,
                0,
                re,
                Some(&index_55k),
                bytes_55k,
                0,
                scan_end,
                &control,
                Some(&mut steps_55k),
            )
            .unwrap();
            let full = caps.next().and_then(|c| c.get(0)).expect("expected match");
            assert_eq!(full.start(), i * unit_len);
            assert_eq!(full.end(), scan_end);
        }
        assert_eq!(
            steps_55k, 0,
            "aligned same-line indexed lookups should perform zero meta scans"
        );

        // Leftward widening is preserved when `scan_start > 0` equals `span.start`.
        let second_start = unit_len;
        let second_end = unit_len + match_len;
        let mut widen_steps = 0usize;
        let (mut caps, _, _) = bounded_confirmation_captures_impl(
            &db,
            0,
            re,
            Some(&index_55k),
            bytes_55k,
            second_start,
            second_end,
            &control,
            Some(&mut widen_steps),
        )
        .unwrap();
        assert!(caps.next().is_none(), "span starting at scan_start > 0 must trigger widening");
        assert_eq!(widen_steps, 0);

        // 2. Dense same-line input > 64 KiB: `scan_start` cuts through earlier spans, so each
        // unaligned window resynchronizes on its first match (<= 1 meta step per candidate).
        let count_81k = 3000usize;
        let same_line_81k = unit.repeat(count_81k);
        let bytes_81k = same_line_81k.as_bytes();
        let index_81k = CandidateMatchIndex::new(re, bytes_81k);
        let mut steps_81k = 0usize;
        let mut shifted_windows = 0usize;
        for i in 0..count_81k {
            let scan_end = i * unit_len + match_len;
            let scan_start = scan_end.saturating_sub(65_536);
            if scan_start > 0 {
                shifted_windows += 1;
            }
            let (mut caps, _, _) = bounded_confirmation_captures_impl(
                &db,
                0,
                re,
                Some(&index_81k),
                bytes_81k,
                scan_start,
                scan_end,
                &control,
                Some(&mut steps_81k),
            )
            .unwrap();
            let full = caps.next().and_then(|c| c.get(0)).expect("expected >64 KiB match");
            assert_eq!(full.start(), i * unit_len);
            assert_eq!(full.end(), scan_end);
        }
        assert!(shifted_windows > 500, "test must exercise >64 KiB shifted windows");
        assert!(
            steps_81k <= shifted_windows,
            "expected <= 1 resync meta step per shifted window ({shifted_windows}), got {steps_81k}"
        );

        // 3. Permanently shifted touching-match chain > 64 KiB: binary lifting over
        // `context_chains` keeps repeated shifted windows amortized O(log N) instead of O(N^2).
        let touching_db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.touching-chain",
            "Touching \\B chain",
            format!(r"(?:([a-z0-9]{{16}})\B|!{heavy_alt}o)"),
        ))])
        .unwrap();
        assert!(touching_db.uses_exact_superset(0));
        assert!(touching_db.confirmation_has_right_boundary_assertion(0));
        let touching_re = &touching_db.anchored_regexes()[0];

        let mut touching_bytes = vec![b'z'; 80_000];
        touching_bytes.push(b'!');
        let touching_index = CandidateMatchIndex::new(touching_re, &touching_bytes);
        let mut touching_steps = 0usize;
        for k in 0..200usize {
            let scan_end = 65_552 + k * 16;
            // `scan_start % 16 == 1`, staying permanently shifted relative to `0, 16, 32, ...`.
            let scan_start = scan_end - 65_535;
            let (mut caps, _, _) = bounded_confirmation_captures_impl(
                &touching_db,
                0,
                touching_re,
                Some(&touching_index),
                &touching_bytes,
                scan_start,
                scan_end,
                &control,
                Some(&mut touching_steps),
            )
            .unwrap();
            // Shifted sequence ends at `scan_start + 16 * 4095 = scan_end - 15` (not `scan_end`).
            assert!(caps.next().is_none());

            // One byte earlier (`scan_end - 15`) DOES hit the shifted sequence endpoint.
            let hit_end = scan_end - 15;
            let (mut hit_caps, _, _) = bounded_confirmation_captures_impl(
                &touching_db,
                0,
                touching_re,
                Some(&touching_index),
                &touching_bytes,
                scan_start,
                hit_end,
                &control,
                Some(&mut touching_steps),
            )
            .unwrap();
            let hit =
                hit_caps.next().and_then(|c| c.get(0)).expect("expected shifted endpoint hit");
            assert_eq!(hit.start(), hit_end - 16);
            assert_eq!(hit.end(), hit_end);
        }
        assert!(
            touching_steps < 6_000,
            "binary-lifted shifted chains should stay O(N) total, got {touching_steps} steps"
        );

        // 4. A longer full-buffer match starting earlier must shadow phantom sub-matches
        // inside `pos..scan_end` for both indexed and unindexed confirmation.
        let shadow_db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.shadowed-submatch",
            "Shadowed sub-match",
            format!(r"(?:aaabbbbbbbbb|bb\B|{heavy_alt}o)"),
        ))])
        .unwrap();
        assert!(shadow_db.uses_exact_superset(0));
        assert!(shadow_db.confirmation_has_right_boundary_assertion(0));
        let shadow_re = &shadow_db.anchored_regexes()[0];
        let shadow_bytes = b"aaabbbbbbbbbX";
        let shadow_index = CandidateMatchIndex::new(shadow_re, shadow_bytes);
        for index in [None, Some(&shadow_index)] {
            let (mut phantom, _, _) = bounded_confirmation_captures_with_control(
                &shadow_db,
                0,
                shadow_re,
                index,
                shadow_bytes,
                0,
                5,
                &control,
            )
            .unwrap();
            assert!(
                phantom.next().is_none(),
                "straddling match 0..12 must shadow phantom sub-match 3..5"
            );

            let (mut full_caps, _, _) = bounded_confirmation_captures_with_control(
                &shadow_db,
                0,
                shadow_re,
                index,
                shadow_bytes,
                0,
                12,
                &control,
            )
            .unwrap();
            let full = full_caps.next().and_then(|c| c.get(0)).expect("expected 0..12 match");
            assert_eq!(full.start(), 0);
            assert_eq!(full.end(), 12);
        }
    }

    #[test]
    fn segment_local_right_context_index_supports_full_source_boundaries_and_avoids_rescan() {
        use kingfisher_rules::{Rule, RuleSyntax, RulesDatabase};

        let heavy_alt = "(?:a?a?a?a?a?a?a?a?a?a?){0,400}";
        let control = crate::ScanControl::default();

        // 1. Dense same-line run inside a strict segment subrange (`range.start > 0` and
        // `range.end < input.len()`): resolves aligned candidates with zero meta steps, preserves
        // leftward widening when `scan_start == span.start`, and falls back when widened before
        // `range.start`.
        let non_wb_db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.segment-non-wb",
            "Segment \\B",
            format!(r"provider=(?:([a-z0-9]{{16}})\B|{heavy_alt}o)"),
        ))])
        .unwrap();
        assert!(non_wb_db.uses_exact_superset(0));
        assert!(non_wb_db.confirmation_has_right_boundary_assertion(0));
        let non_wb_re = &non_wb_db.anchored_regexes()[0];

        let unit = "provider=z3d5f7h9j2l4n6qox ";
        let unit_len = unit.len();
        let match_len = "provider=z3d5f7h9j2l4n6qo".len();
        let prefix = "prefix_pad_";
        let suffix = "tail_pad";
        let mut buf = String::from(prefix);
        let seg_start = buf.len();
        for _ in 0..512 {
            buf.push_str(unit);
        }
        // Place a match whose endpoint lands exactly at `seg_end`, with its trailing word char
        // `'x'` just past `seg_end` inside the full buffer.
        let boundary_match_start = buf.len();
        buf.push_str("provider=z3d5f7h9j2l4n6qo");
        let seg_end = buf.len();
        buf.push('x');
        buf.push_str(suffix);
        let bytes = buf.as_bytes();

        let seg_index = CandidateMatchIndex::new_in_range_with_context(
            &non_wb_db,
            0,
            bytes,
            seg_start..seg_end,
        );
        assert!(seg_index.has_full_source_context());

        let mut steps = 0usize;
        for i in 1..512 {
            let scan_end = seg_start + i * unit_len + match_len;
            let (mut caps, _, _) = bounded_confirmation_captures_impl(
                &non_wb_db,
                0,
                non_wb_re,
                Some(&seg_index),
                bytes,
                seg_start,
                scan_end,
                &control,
                Some(&mut steps),
            )
            .unwrap();
            let full = caps.next().and_then(|c| c.get(0)).expect("expected segment match");
            assert_eq!(full.start(), seg_start + i * unit_len);
            assert_eq!(full.end(), scan_end);
        }
        // Endpoint at `seg_end` relies on the trailing `'x'` at `bytes[seg_end]` past the segment.
        let (mut end_caps, _, _) = bounded_confirmation_captures_impl(
            &non_wb_db,
            0,
            non_wb_re,
            Some(&seg_index),
            bytes,
            seg_start,
            seg_end,
            &control,
            Some(&mut steps),
        )
        .unwrap();
        let end_full = end_caps.next().and_then(|c| c.get(0)).expect("expected match at seg_end");
        assert_eq!(end_full.start(), boundary_match_start);
        assert_eq!(end_full.end(), seg_end);
        assert_eq!(steps, 0, "segment-local full-context index should need zero meta steps");

        // `scan_start == seg_start == span.start > 0` triggers leftward widening; widening to
        // `scan_start < seg_start` falls back cleanly and confirms the first match.
        let first_end = seg_start + match_len;
        let (mut widen_caps, _, _) = bounded_confirmation_captures_impl(
            &non_wb_db,
            0,
            non_wb_re,
            Some(&seg_index),
            bytes,
            seg_start,
            first_end,
            &control,
            None,
        )
        .unwrap();
        assert!(widen_caps.next().is_none());
        let (mut widened_caps, _, _) = bounded_confirmation_captures_impl(
            &non_wb_db,
            0,
            non_wb_re,
            Some(&seg_index),
            bytes,
            0,
            first_end,
            &control,
            None,
        )
        .unwrap();
        let widened_full = widened_caps.next().and_then(|c| c.get(0)).expect("widened match");
        assert_eq!(widened_full.start(), seg_start);
        assert_eq!(widened_full.end(), first_end);

        // Legacy sliced `CandidateMatchIndex::new_in_range` must NOT claim full-source context.
        let sliced_index = CandidateMatchIndex::new_in_range(non_wb_re, bytes, seg_start..seg_end);
        assert!(!sliced_index.has_full_source_context());
        let (mut fallback_caps, _, _) = bounded_confirmation_captures_impl(
            &non_wb_db,
            0,
            non_wb_re,
            Some(&sliced_index),
            bytes,
            seg_start,
            seg_end,
            &control,
            None,
        )
        .unwrap();
        let fallback_full =
            fallback_caps.next().and_then(|c| c.get(0)).expect("fallback must still find seg_end");
        assert_eq!(fallback_full.start(), boundary_match_start);
        assert_eq!(fallback_full.end(), seg_end);

        // 2. Artificial BOF/EOF at `range.start` and `range.end` must NOT fabricate `\b` matches.
        let wb_db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.segment-wb",
            "Segment \\b",
            format!(r"\bprovider=(?:([a-z0-9]{{16}})\b|{heavy_alt}o)"),
        ))])
        .unwrap();
        assert!(wb_db.uses_exact_superset(0));
        assert!(wb_db.confirmation_has_right_boundary_assertion(0));
        let wb_re = &wb_db.anchored_regexes()[0];

        // Leading `'x'` breaks `\b` at `range.start`; trailing `'x'` breaks `\b` at `range.end`.
        let wb_input = b"xprovider=z3d5f7h9j2l4n6qo provider=z3d5f7h9j2l4n6qox";
        let wb_range = 1..(wb_input.len() - 1);
        // Confirm a naive sliced index WOULD fabricate both matches on `&wb_input[wb_range]`.
        assert_eq!(wb_re.find_iter(&wb_input[wb_range.clone()]).count(), 2);
        let wb_seg_index =
            CandidateMatchIndex::new_in_range_with_context(&wb_db, 0, wb_input, wb_range.clone());
        assert!(wb_seg_index.spans.is_empty(), "full-context segment index must reject both");
        for scan_end in [1 + match_len, wb_range.end] {
            let mut wb_steps = 0usize;
            let (mut caps, _, _) = bounded_confirmation_captures_impl(
                &wb_db,
                0,
                wb_re,
                Some(&wb_seg_index),
                wb_input,
                wb_range.start,
                scan_end,
                &control,
                Some(&mut wb_steps),
            )
            .unwrap();
            assert!(caps.next().is_none(), "artificial boundary at {scan_end} must not match");
            assert_eq!(wb_steps, 0);
        }

        // 3. A match starting inside `range` and straddling past `range.end` shadows phantom
        // sub-matches inside `range`.
        let shadow_db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.segment-shadow",
            "Segment shadow",
            format!(r"(?:aaabbbbbbbbb|bb\B|{heavy_alt}o)"),
        ))])
        .unwrap();
        let shadow_re = &shadow_db.anchored_regexes()[0];
        let shadow_input = b"!!aaabbbbbbbbbX";
        let shadow_seg_index =
            CandidateMatchIndex::new_in_range_with_context(&shadow_db, 0, shadow_input, 2..10);
        let mut shadow_steps = 0usize;
        let (mut phantom, _, _) = bounded_confirmation_captures_impl(
            &shadow_db,
            0,
            shadow_re,
            Some(&shadow_seg_index),
            shadow_input,
            2,
            7,
            &control,
            Some(&mut shadow_steps),
        )
        .unwrap();
        assert!(phantom.next().is_none(), "straddling 2..14 match must shadow 5..7 sub-match");
        assert_eq!(shadow_steps, 0);

        // 4. Shifted touching-match chain inside a strict subrange stays O(N) via `context_chains`.
        let touching_db = RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
            "acme.segment-touching-chain",
            "Segment touching \\B chain",
            format!(r"(?:([a-z0-9]{{16}})\B|!{heavy_alt}o)"),
        ))])
        .unwrap();
        let touching_re = &touching_db.anchored_regexes()[0];
        let mut touching_bytes = vec![b' '; 100];
        let t_seg_start = touching_bytes.len();
        touching_bytes.extend(std::iter::repeat_n(b'z', 80_000));
        let t_seg_end = touching_bytes.len();
        touching_bytes.extend_from_slice(b"!tail");
        let touching_seg_index = CandidateMatchIndex::new_in_range_with_context(
            &touching_db,
            0,
            &touching_bytes,
            t_seg_start..t_seg_end,
        );
        let mut touching_steps = 0usize;
        for k in 0..200usize {
            let scan_end = t_seg_start + 65_552 + k * 16;
            let scan_start = scan_end - 65_535;
            let (mut caps, _, _) = bounded_confirmation_captures_impl(
                &touching_db,
                0,
                touching_re,
                Some(&touching_seg_index),
                &touching_bytes,
                scan_start,
                scan_end,
                &control,
                Some(&mut touching_steps),
            )
            .unwrap();
            assert!(caps.next().is_none());

            let hit_end = scan_end - 15;
            let (mut hit_caps, _, _) = bounded_confirmation_captures_impl(
                &touching_db,
                0,
                touching_re,
                Some(&touching_seg_index),
                &touching_bytes,
                scan_start,
                hit_end,
                &control,
                Some(&mut touching_steps),
            )
            .unwrap();
            let hit = hit_caps.next().and_then(|c| c.get(0)).expect("expected shifted hit");
            assert_eq!(hit.start(), hit_end - 16);
            assert_eq!(hit.end(), hit_end);
        }
        assert!(
            touching_steps < 6_000,
            "segment-local shifted chains should stay O(N) total, got {touching_steps} steps"
        );
    }

    #[test]
    fn bounded_endpoint_cache_waits_for_complete_unicode_context() {
        // Test the confirmation regex directly: Vectorscan does not accept Rust's
        // inline Unicode flag, but the window helper must preserve its assertion context.
        let regex = regex::bytes::Regex::new(r"(?u:\B)(abc)").unwrap();
        let maximum = 3;
        // Both preceding characters occupy four bytes, but only the Deseret letter
        // is a word character. Cutting through it changes the Unicode assertion.
        for (preceding, expected) in [('\u{10400}', true), ('🦀', false)] {
            let input = format!("prefix x{preceding}abc");
            let bytes = input.as_bytes();
            let mut endpoint_match = None;
            let short_start = bytes.len() - 7;
            assert!(!regex.is_match(&bytes[short_start + 1..]));
            assert_eq!(regex.is_match(&bytes[short_start..]), expected);
            for start in [short_start + 1, short_start] {
                assert!(bounded_endpoint_can_match_regex(
                    &regex,
                    maximum,
                    &bytes[start..],
                    &mut endpoint_match,
                ));
                assert_eq!(endpoint_match, None);
            }

            let complete_start = short_start - 1;
            assert_eq!(
                bounded_endpoint_can_match_regex(
                    &regex,
                    maximum,
                    &bytes[complete_start..],
                    &mut endpoint_match,
                ),
                expected
            );
            assert_eq!(endpoint_match, Some(expected));
            assert_eq!(
                bounded_endpoint_can_match_regex(&regex, maximum, &bytes[1..], &mut endpoint_match),
                expected
            );
        }
    }

    #[test]
    fn sparse_candidates_do_not_build_an_index() {
        for input_len in [32, 8 * 1024 * 1024, 256 * 1024 * 1024] {
            let mut cache = CandidateMatchCache::default();
            for _ in 0..3 {
                assert!(
                    cache
                        .get_or_insert_with(input_len, 4096, || {
                            panic!("sparse confirmation must not scan the indexed input")
                        })
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn repeated_candidates_build_once_and_preserve_confirmation() {
        let regex = regex::bytes::Regex::new(r"(token_[a-z]{2})").unwrap();
        let endpoint = regex::bytes::Regex::new(r"(token_[a-z]{2})\z").unwrap();
        let input = b"token_ab token_cd\n".repeat(2500);
        let builds = std::cell::Cell::new(0);
        let mut cache = CandidateMatchCache::default();
        let mut unindexed = 0;
        for found in regex.find_iter(&input) {
            let end = found.end();
            let start = end.saturating_sub(4096);
            let haystack = &input[start..end];
            let index = cache.get_or_insert_with(input.len(), 4096, || {
                builds.set(builds.get() + 1);
                CandidateMatchIndex::new(&regex, &input)
            });
            let captures = if let Some(index) = index {
                index.captures(&regex, Some(&endpoint), haystack, start)
            } else {
                unindexed += 1;
                ConfirmationCaptures::Search(regex.captures_iter(haystack))
            };
            let confirmed: Vec<_> = captures
                .filter_map(|captures| {
                    let full = captures.get(0).unwrap();
                    (full.end() == haystack.len() && (start == 0 || full.start() > 0))
                        .then_some((start + full.start(), start + full.end()))
                })
                .collect();
            assert_eq!(confirmed, vec![(found.start(), found.end())]);
        }
        assert!(unindexed >= 3);
        assert_eq!(builds.get(), 1);
    }

    #[test]
    fn candidate_index_build_errors_are_propagated_without_caching() {
        let mut cache = CandidateMatchCache::default();
        let mut attempted = false;
        for _ in 0..100 {
            let result = cache.get_or_try_insert_with(1, 4096, || Err("scan cancelled"));
            if let Err(error) = result {
                assert_eq!(error, "scan cancelled");
                attempted = true;
                break;
            }
        }
        assert!(attempted);
        assert!(cache.index.is_none());
    }

    #[test]
    fn indexed_confirmation_agrees_with_original_window_searches() {
        for (pattern, input) in [
            (r"(ab)|(bc)", "abc abc abc"),
            (r"(ar)|(bar$)", "bar!"),
            (r"(z)|(ar)|(bar$)", "zbar!"),
            (r"(z)|(ar)|(b[a-z]+$)", "zbzar!"),
            (r"(a+?)(a*)", "aaa aaa"),
            (r"(?s)BEGIN(.*?)END", "BEGIN one END gap BEGIN two END"),
            (r"(?m)^(token_[a-z]{2})$", "token_ab\ntoken_cd\ntrailing"),
            (r"\b([a-z]{1,4})\b", "one two three four"),
            (r"([a-z]{1,3})", "alphabet words"),
        ] {
            let regex = regex::bytes::Regex::new(pattern).unwrap();
            let bytes = input.as_bytes();
            let indexes = [
                CandidateMatchIndex::new(&regex, bytes),
                CandidateMatchIndex::new_in_range(
                    &regex,
                    bytes,
                    bytes.len() / 3..bytes.len() * 2 / 3,
                ),
                CandidateMatchIndex::new_in_range(&regex, bytes, bytes.len() / 2..bytes.len()),
            ];
            let endpoint = regex::bytes::Regex::new(&format!(r"(?:{pattern})\z")).unwrap();
            for start in 0..bytes.len() {
                for end in start + 1..=bytes.len() {
                    let haystack = &bytes[start..end];
                    let accepted = |captures: regex::bytes::Captures<'_>| {
                        let full = captures.get(0).unwrap();
                        if full.end() != haystack.len() || (start > 0 && full.start() == 0) {
                            return None;
                        }
                        Some(
                            captures
                                .iter()
                                .map(|capture| capture.map(|m| (m.start(), m.end())))
                                .collect::<Vec<_>>(),
                        )
                    };
                    let original: Vec<_> =
                        regex.captures_iter(haystack).filter_map(accepted).collect();
                    for index in &indexes {
                        let indexed: Vec<_> = index
                            .captures(&regex, Some(&endpoint), haystack, start)
                            .filter_map(accepted)
                            .collect();
                        assert_eq!(
                            indexed, original,
                            "pattern={pattern} range={:?} window={start}..{end}",
                            index.range
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn arbitrary_builder_flags_do_not_certify_prefix_reuse() {
        // ignore_whitespace is absent from Regex::as_str(). Parsing this source
        // with default flags sees a character class and misses the real EOF
        // assertion. Public constructors must not infer a certificate from it.
        let regex = regex::bytes::RegexBuilder::new("#[\n(z)|(ar)|(bar$)#]\n")
            .ignore_whitespace(true)
            .build()
            .unwrap();
        let input = b"zbar!";
        let index = CandidateMatchIndex::new(&regex, input);
        assert!(!index.prefix_stable);
        let captures: Vec<_> = index
            .captures_with_control(&regex, None, &input[..4], 0, &crate::ScanControl::default())
            .unwrap()
            .filter(|captures| captures.get(0).unwrap().end() == 4)
            .collect();
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].get(0).unwrap().as_bytes(), b"bar");
        assert!(captures[0].get(2).is_none());
        assert_eq!(captures[0].get(3).unwrap().as_bytes(), b"bar");
    }

    #[test]
    fn prefix_stable_partial_endpoints_resume_after_complete_matches() {
        let rule = kingfisher_rules::RuleSyntax::new(
            "acme.lazy",
            "Lazy span",
            r"BEGIN(?P<TOKEN>.{1,32}?)END[0-9]{2,4}",
        );
        let db =
            kingfisher_rules::RulesDatabase::from_rules(vec![kingfisher_rules::Rule::new(rule)])
                .unwrap();
        let regex = &db.anchored_regexes()[0];
        let input = "BEGIN payload END1234 gap ".repeat(1_000);
        let bytes = input.as_bytes();
        let index = CandidateMatchIndex::new_in_range_with_maximum_len(
            regex,
            bytes,
            0..bytes.len(),
            db.confirmation_maximum_len(0),
            db.confirmation_match_maximum_len(0),
            db.confirmation_prefix_stable(0),
            db.confirmation_line_restart_safe(0),
        );
        assert!(index.prefix_stable);
        // EOF shortens the greedy numeric suffix without altering any complete
        // preceding match. The resumed search must preserve the named lazy capture.
        let end = index.spans.last().unwrap().end - 1;
        for start in [0, index.spans[4].end + 1] {
            let window = &bytes[start..end];
            let captures = index
                .captures_with_control(regex, None, window, start, &crate::ScanControl::default())
                .unwrap();
            assert_eq!(
                captures.search_position(),
                Some(index.spans[index.spans.len() - 2].end - start)
            );
            let actual: Vec<_> = captures
                .map(|captures| {
                    (
                        captures.get(0).unwrap().as_bytes(),
                        captures.name("TOKEN").unwrap().as_bytes(),
                    )
                })
                .collect();
            let expected: Vec<_> = regex
                .captures_iter(window)
                .filter(|captures| captures.get(0).unwrap().end() == window.len())
                .map(|captures| {
                    (
                        captures.get(0).unwrap().as_bytes(),
                        captures.name("TOKEN").unwrap().as_bytes(),
                    )
                })
                .collect();
            assert_eq!(actual, expected);
            assert_eq!(actual, vec![(&b"BEGIN payload END123"[..], &b" payload "[..])]);
        }
    }

    #[test]
    fn dense_tail_confirmation_preserves_eof_alternatives_and_boundary_captures() {
        for (pattern, input) in [
            (r"(z)|(ar)|(bar$)", "zbar! ".repeat(30)),
            (r"(z)|(ar)|(b[a-z]+$)", "zbzar! ".repeat(30)),
            (r"([a-z-]+\.online\.tableau\.com)\b", "acme-team.online.tableau.com\n".repeat(30)),
            (r"(?i)([a-z-]+\.online\.tableau\.com)\b", "acme-team.online.tableau.com\n".repeat(30)),
            (r"(ab)|(bc)", "abc ".repeat(30)),
            (r"(aa)", "aaaaaaaaaaaaaaaaaaaa ".repeat(20)),
            (r"(a+?)(a*)", "aaa ".repeat(30)),
            (r"a[^z]+z|(b)", "abbbz abbb ".repeat(30)),
            (r"(?m)^(token_[a-z]{2})$", "token_ab\ntoken_cd\n".repeat(30)),
            (r"(?s)BEGIN(.*?)END", "BEGIN one END gap BEGIN two END\n".repeat(20)),
            (r"(?s)BEGIN(?P<TOKEN>.{1,32}?)END", "BEGIN one END gap BEGIN two END\n".repeat(20)),
            (r"(é+)\b", "éé aa ééé ".repeat(30)),
            (
                r#"(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+auth0\.com)(?:\\?['"\x60]|[\s;]|\\[nr]|$)"#,
                "one.two.auth0.com\nthree.auth0.com;\n".repeat(8),
            ),
            (
                r"\b([a-zA-Z0-9_-]+-[a-zA-Z0-9_-]+-PRD-[a-f0-9]{8,12}-[a-f0-9]{8,12})",
                "Alpha-One-PRD-1234abcd-5678efab\nBeta-Two-PRD-abcdef12-12345678\n".repeat(8),
            ),
            (r"(?m)^([a-z.]+)(?:\n|$)", "one.token\ntwo.token\n".repeat(8)),
            (r"()|a", "a ".repeat(30)),
        ] {
            let rule = kingfisher_rules::RuleSyntax::new("acme.oracle", "Oracle", pattern);
            let regex = rule.as_regex().unwrap();
            let endpoint = rule.as_endpoint_regex().unwrap();
            let (maximum_len, endpoint_maximum_len, prefix_stable, line_restart_safe) =
                if pattern == r"()|a" {
                    (None, None, false, false)
                } else {
                    let db = kingfisher_rules::RulesDatabase::from_rules(vec![
                        kingfisher_rules::Rule::new(rule),
                    ])
                    .unwrap();
                    (
                        db.confirmation_maximum_len(0),
                        db.confirmation_match_maximum_len(0),
                        db.confirmation_prefix_stable(0),
                        db.confirmation_line_restart_safe(0),
                    )
                };
            let bytes = input.as_bytes();
            let index = CandidateMatchIndex::new_in_range_with_maximum_len(
                &regex,
                bytes,
                0..bytes.len(),
                maximum_len,
                endpoint_maximum_len,
                prefix_stable,
                line_restart_safe,
            );
            for start in (0..20).chain([bytes.len() / 3, bytes.len() / 2, bytes.len() - 1]) {
                for end in (start + 1)..=bytes.len() {
                    let haystack = &bytes[start..end];
                    let accepted = |captures: regex::bytes::Captures<'_>| {
                        let full = captures.get(0).unwrap();
                        (full.end() == haystack.len() && (start == 0 || full.start() > 0)).then(
                            || {
                                captures
                                    .iter()
                                    .map(|capture| capture.map(|m| (m.start(), m.end())))
                                    .collect::<Vec<_>>()
                            },
                        )
                    };
                    let expected: Vec<_> =
                        regex.captures_iter(haystack).filter_map(accepted).collect();
                    let actual: Vec<_> = index
                        .captures_with_control(
                            &regex,
                            Some(&endpoint),
                            haystack,
                            start,
                            &crate::ScanControl::default(),
                        )
                        .unwrap()
                        .filter_map(accepted)
                        .collect();
                    assert_eq!(actual, expected, "pattern={pattern} window={start}..{end}");
                }
            }
        }
    }

    #[test]
    fn dense_unbounded_asserted_endpoints_restart_after_the_last_line_boundary() {
        for (pattern, line) in [
            (
                r#"(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+auth0\.com)(?:\\?['"\x60]|[\s;]|\\[nr]|$)"#,
                "one.two.auth0.com\n",
            ),
            (
                r"\b([a-zA-Z0-9_-]+-[a-zA-Z0-9_-]+-PRD-[a-f0-9]{8,12}-[a-f0-9]{8,12})",
                "Alpha-One-PRD-1234abcd-5678efab\n",
            ),
        ] {
            let rule = kingfisher_rules::RuleSyntax::new("acme.dense", "Dense", pattern);
            let endpoint = rule.as_endpoint_regex().unwrap();
            let db =
                kingfisher_rules::RulesDatabase::from_rules(vec![kingfisher_rules::Rule::new(
                    rule,
                )])
                .unwrap();
            assert!(!db.confirmation_prefix_stable(0));
            assert_eq!(db.confirmation_maximum_len(0), None);
            assert_eq!(db.confirmation_match_maximum_len(0), None);
            assert!(db.confirmation_line_restart_safe(0));
            let regex = &db.anchored_regexes()[0];
            let input = format!("ignored prefix\n{}", line.repeat(5_000));
            let bytes = input.as_bytes();
            let range_start = "ignored prefix\n".len();
            let index = CandidateMatchIndex::new_in_range_with_maximum_len(
                regex,
                bytes,
                range_start..bytes.len(),
                None,
                None,
                false,
                true,
            );
            let target = index.spans.len() - 1;
            let end = index.spans[target].end;
            let start = index.spans[target - 100].end;
            let haystack = &bytes[start..end];
            let captures = index
                .captures_with_control(
                    regex,
                    Some(&endpoint),
                    haystack,
                    start,
                    &crate::ScanControl::default(),
                )
                .unwrap();
            let position = captures.search_position().expect("dense endpoint should resume");
            assert!(position >= index.spans[target - 1].end - start, "pattern={pattern}");
            assert!(haystack.len() - position <= line.len(), "pattern={pattern}");
            let actual: Vec<_> =
                captures.map(|captures| captures.get(0).unwrap().range()).collect();
            let expected: Vec<_> = regex
                .captures_iter(haystack)
                .filter(|captures| captures.get(0).unwrap().end() == haystack.len())
                .map(|captures| captures.get(0).unwrap().range())
                .collect();
            assert_eq!(actual, expected, "pattern={pattern}");
        }
    }

    #[test]
    fn line_restart_index_records_absent_newlines_once() {
        let rule = kingfisher_rules::RuleSyntax::new(
            "acme.dense",
            "Dense",
            r"\b([a-zA-Z0-9_-]+-[a-zA-Z0-9_-]+-PRD-[a-f0-9]{8,12}-[a-f0-9]{8,12})",
        );
        let regex = rule.as_regex().unwrap();
        let endpoint = rule.as_endpoint_regex().unwrap();
        let input = "Alpha-One-PRD-1234abcd-5678efab ".repeat(500);
        let bytes = input.as_bytes();
        let index = CandidateMatchIndex::new_in_range_with_maximum_len(
            &regex,
            bytes,
            0..bytes.len(),
            None,
            None,
            false,
            true,
        );
        let target = index.spans.len() - 1;
        let start = index.spans[target - 20].end;
        let end = index.spans[target].end;
        let haystack = &bytes[start..end];
        let expected: Vec<_> = regex
            .captures_iter(haystack)
            .filter(|captures| captures.get(0).unwrap().end() == haystack.len())
            .map(|captures| captures.get(0).unwrap().range())
            .collect();
        let actual: Vec<_> = index
            .captures_with_control(
                &regex,
                Some(&endpoint),
                haystack,
                start,
                &crate::ScanControl::default(),
            )
            .unwrap()
            .map(|captures| captures.get(0).unwrap().range())
            .collect();
        assert_eq!(actual, expected);
        // An earlier window after a later one must not mistake the previous
        // window start for a newline in this newline-free input.
        for start in [0, index.spans[target - 100].start + 1, 0] {
            let haystack = &bytes[start..end];
            let actual: Vec<_> = index
                .captures_with_control(
                    &regex,
                    Some(&endpoint),
                    haystack,
                    start,
                    &crate::ScanControl::default(),
                )
                .unwrap()
                .filter(|captures| captures.get(0).unwrap().end() == haystack.len())
                .map(|captures| captures.get(0).unwrap().range())
                .collect();
            let expected: Vec<_> = regex
                .captures_iter(haystack)
                .filter(|captures| captures.get(0).unwrap().end() == haystack.len())
                .map(|captures| captures.get(0).unwrap().range())
                .collect();
            assert_eq!(actual, expected);
            assert_eq!(index.line_restart_position.as_ref().unwrap().lock().1, 0);
        }
    }

    #[test]
    fn shifted_dense_match_sequences_reuse_cached_jumps() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<CandidateMatchIndex>();
        let regex =
            regex::bytes::Regex::new(r"(?:^|[^a-z-])([a-z-]{1,63}\.jfrog\.io)(?:$|[^a-z-])")
                .unwrap();
        let input = "acme-team.jfrog.io\n".repeat(10_000);
        let index = CandidateMatchIndex::new_in_range_with_maximum_len(
            &regex,
            input.as_bytes(),
            0..input.len(),
            Some(100),
            Some(100),
            false,
            false,
        );
        for end in [input.len(), input.len() - 18, input.len() - 36] {
            let captures = index
                .captures_with_control(
                    &regex,
                    None,
                    &input.as_bytes()[12..end],
                    12,
                    &crate::ScanControl::default(),
                )
                .unwrap();
            assert!(captures.search_position().is_some());
            let _ = captures.count();
        }
        let jumps = index.chains.lock().len();
        for _ in 0..10 {
            let _ = index
                .captures_with_control(
                    &regex,
                    None,
                    &input.as_bytes()[12..],
                    12,
                    &crate::ScanControl::default(),
                )
                .unwrap()
                .count();
        }
        assert_eq!(index.chains.lock().len(), jumps);
    }

    #[test]
    fn rejected_dense_endpoints_search_only_the_confirmed_tail() {
        let regex = regex::bytes::Regex::new(r"(token_[a-z]{2})").unwrap();
        let input = "token_ab ".repeat(10_000);
        let index = CandidateMatchIndex::new_in_range_with_maximum_len(
            &regex,
            input.as_bytes(),
            0..input.len(),
            Some(8),
            Some(8),
            false,
            false,
        );
        let haystack = &input.as_bytes()[..input.len() - 3];
        let captures = index
            .captures_with_control(&regex, None, haystack, 0, &crate::ScanControl::default())
            .unwrap();
        let Some(position) = captures.search_position() else {
            panic!("dense rejected endpoints must reuse a synchronized boundary");
        };
        assert!(haystack.len() - position <= 20);
        assert_eq!(captures.count(), 0);
    }

    #[test]
    fn ranged_candidate_index_bounds_dense_match_storage() {
        let regex = regex::bytes::Regex::new("a").unwrap();
        let bytes = vec![b'a'; 1024 * 1024];
        let range = 512 * 1024..512 * 1024 + 64;
        let index = CandidateMatchIndex::new_in_range(&regex, &bytes, range.clone());
        assert_eq!(index.spans.len(), range.len());
        assert_eq!(index.spans.first().unwrap().start, range.start);
        assert_eq!(index.spans.last().unwrap().end, range.end);
    }

    #[test]
    fn ordered_spans_agree_with_a_containment_oracle() {
        let mut spans = MatchSpans::default();
        let mut oracle: Vec<OffsetSpan> = Vec::new();
        let mut state = 532_u64;
        for _ in 0..2000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let start = (state >> 32) as usize % 200;
            let end = start + (state as usize % 30);
            let span = OffsetSpan { start, end };
            let expected = !oracle.iter().any(|old| old.fully_contains(&span));
            assert_eq!(spans.insert(span), expected);
            if expected {
                oracle.retain(|old| !span.fully_contains(old));
                oracle.push(span);
            }
            for endpoint in 0..230 {
                assert_eq!(
                    spans.contains_end(endpoint),
                    oracle.iter().any(|old| old.start < endpoint && endpoint <= old.end)
                );
            }
        }
    }

    #[test]
    fn base64_alphabet_accepts_only_standard_and_url_safe_bytes() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_";
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(is_base64_byte(byte), alphabet.contains(&byte), "byte {byte}");
        }
    }

    #[test]
    fn base64_delimiter_probe_classifies_all_bytes_at_each_window_position() {
        for index in 0..MIN_BASE64_ALPHABET_LENGTH {
            let mut window = [b'A'; MIN_BASE64_ALPHABET_LENGTH];
            for byte in u8::MIN..=u8::MAX {
                window[index] = byte;
                assert_eq!(
                    base64_probe_delimiter(&window),
                    (!is_base64_byte(byte)).then_some(index)
                );
            }
        }
    }

    #[test]
    fn base64_detection_preserves_alphabets_padding_and_offsets() {
        let payload = b"???>>>a sufficiently long ASCII payload";
        for engine in [general_purpose::STANDARD, general_purpose::URL_SAFE] {
            let encoded = engine.encode(payload);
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
    }

    #[test]
    fn betterleaks_explicit_group_ignores_capture_names() {
        let regex = regex::bytes::Regex::new(r"(?P<named>a)(b)").unwrap();
        let captures = regex.captures(b"ab").unwrap();

        assert_eq!(find_secret_capture_with_group(&regex, &captures, Some(2)).as_bytes(), b"b");
    }

    #[test]
    fn confirmation_line_floor_preserves_preceding_newline_and_respects_fragment_raw() {
        let plain =
            kingfisher_rules::RuleSyntax::new("acme.line", "Line", r"(?m)^secret_([a-z0-9]{8})");
        let mut with_frag =
            kingfisher_rules::RuleSyntax::new("acme.frag", "Frag", r"secret_([a-z0-9]{8})");
        with_frag.betterleaks_filter = Some(kingfisher_rules::BetterleaksExpr::Binary {
            operator: "==".into(),
            left: Box::new(kingfisher_rules::BetterleaksExpr::Member {
                node: Box::new(kingfisher_rules::BetterleaksExpr::Identifier {
                    value: "finding".into(),
                }),
                property: Box::new(kingfisher_rules::BetterleaksExpr::String {
                    value: "fragment_raw".into(),
                }),
                optional: false,
                method: false,
            }),
            right: Box::new(kingfisher_rules::BetterleaksExpr::String { value: "skip".into() }),
        });
        let db = kingfisher_rules::RulesDatabase::from_rules(vec![
            kingfisher_rules::Rule::new(plain),
            kingfisher_rules::Rule::new(with_frag),
        ])
        .unwrap();
        let plain_idx = db.rules().iter().position(|r| r.id() == "acme.line").unwrap();
        let frag_idx = db.rules().iter().position(|r| r.id() == "acme.frag").unwrap();

        let input = b"line one\nsecret_abcd1234\n";
        let end = b"line one\nsecret_abcd1234".len();
        // Returns the offset of `\n` (index 8) so column-0 matches start at index 1 in haystack.
        assert_eq!(confirmation_line_floor(&db, plain_idx, input, 0, end), 8);
        // Trailing newline right at scan_end - 1 still anchors on the previous newline.
        assert_eq!(confirmation_line_floor(&db, plain_idx, input, 0, input.len()), 8);
        // Rules inspecting fragment_raw keep default_start unchanged.
        assert_eq!(confirmation_line_floor(&db, frag_idx, input, 0, end), 0);

        // Newline inside haystack prevents unnecessary widening for line-restart-safe rules.
        let mut endpoint_match = None;
        assert!(!confirmation_needs_wider_window(
            &db,
            plain_idx,
            false,
            input,
            8,
            end,
            &mut endpoint_match,
        ));
    }
}

#[cfg(test)]
mod control_regressions {
    use super::*;
    use crate::{CancellationToken, ScanAborted, ScanControl};

    #[test]
    fn dense_indexes_do_not_preallocate_duplicate_chain_entries() {
        let input = b"a ".repeat(10_000);
        for pattern in ["(a)", "(a+)"] {
            let regex = regex::bytes::Regex::new(pattern).unwrap();
            let index = CandidateMatchIndex::new(&regex, &input);
            assert_eq!(index.spans.len(), 10_000);
            assert!(index.chains.lock().is_empty());
        }
    }

    #[test]
    fn arbitrary_builder_flags_keep_original_confirmation_semantics() {
        let regex =
            regex::bytes::RegexBuilder::new("(k{32})").case_insensitive(true).build().unwrap();
        let input = "K".repeat(200);
        let bytes = input.as_bytes();
        let index = CandidateMatchIndex::new(&regex, bytes);
        assert_eq!(index.maximum_len, None);
        for start in [0, 3, 63, 159] {
            for end in (start + 1)..=bytes.len() {
                let window = &bytes[start..end];
                let accepted = |captures: regex::bytes::Captures<'_>| {
                    let full = captures.get(0).unwrap();
                    (full.end() == window.len()).then_some((full.start(), full.end()))
                };
                let expected: Vec<_> = regex.captures_iter(window).filter_map(accepted).collect();
                let actual: Vec<_> =
                    index.captures(&regex, None, window, start).filter_map(accepted).collect();
                assert_eq!(actual, expected, "window={start}..{end}");
            }
        }
    }

    #[test]
    fn chain_walks_and_tail_iteration_observe_interruption() {
        let regex = regex::bytes::Regex::new("(aa)").unwrap();
        let input = b"a".repeat(20_000);
        let index = CandidateMatchIndex::new_in_range_with_maximum_len(
            &regex,
            &input,
            0..input.len(),
            Some(2),
            Some(2),
            false,
            false,
        );
        let checks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = std::sync::Arc::clone(&checks);
        let budget = ScanControl::default().with_check_observer(move |_| {
            if observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 10 {
                Err(ScanAborted::TimedOut)
            } else {
                Ok(())
            }
        });
        assert_eq!(
            index.chain_jump(
                &mut index.chains.lock(),
                &regex,
                &input,
                0,
                1,
                8,
                input.len() - 6,
                &budget
            ),
            Err(ScanAborted::TimedOut)
        );
        assert!(checks.load(std::sync::atomic::Ordering::SeqCst) > 10);
        let token = CancellationToken::default();
        let control = ScanControl::default().with_cancellation(token.clone());
        token.cancel();
        assert_eq!(
            index.chain_jump(
                &mut index.chains.lock(),
                &regex,
                &input,
                0,
                1,
                8,
                input.len() - 6,
                &control
            ),
            Err(ScanAborted::Cancelled)
        );
        let mut captures = crate::confirmation::IndexedCaptures::from_position(&regex, &input, 1);
        assert!(matches!(captures.next_with_control(&control), Err(ScanAborted::Cancelled)));
        let expired = ScanControl::default().with_deadline(std::time::Instant::now());
        assert!(matches!(captures.next_with_control(&expired), Err(ScanAborted::TimedOut)));
        assert!(matches!(
            index.captures_with_control(&regex, None, &input, 1, &expired),
            Err(ScanAborted::TimedOut)
        ));
    }
}

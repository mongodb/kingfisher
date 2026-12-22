mod base64_decode;
mod candidate_context;
mod captures;
mod conversion;
mod dedup;
mod filter;
mod fingerprint;

// Re-export public API
pub use base64_decode::{DecodedData, get_base64_strings};
pub use captures::{Group, Groups, SerializableCapture, SerializableCaptures};
pub(crate) use conversion::compute_utf16_columns;
pub use conversion::{Match, MatcherStats, OwnedBlobMatch};
pub use filter::{rule_matches_example, rule_matches_example_ignoring_substrings};
pub use fingerprint::compute_finding_fingerprint;

use std::{
    ops::Range,
    sync::{Arc, Mutex},
};

use anyhow::Result;
use http::StatusCode;
use kingfisher_core::ValidationOutcome;
use rustc_hash::{FxHashMap, FxHashSet};
use tracing::debug;

use crate::{
    blob::{Blob, BlobId, BlobIdMap},
    inline_ignore::{InlineIgnoreConfig, InlineIgnoreIndex},
    location::OffsetSpan,
    origin::OriginSet,
    parser,
    parser::Language,
    rule_profiling::{ConcurrentRuleProfiler, RuleStats},
    rules::rule::Rule,
    rules_database::RulesDatabase,
    scanner_pool::ScannerPool,
    validation_body::ValidationResponseBody,
};
use kingfisher_scanner::primitives::{MatchSpans, find_secret_capture_with_group};

pub(crate) use self::filter::prepass_confirm_any_visible;
use self::{base64_decode::get_base64_strings as get_b64_strings, filter::filter_match};

// The Git content gate must scan exactly the same segments to avoid false negatives.
pub(crate) const MAX_CHUNK_SIZE: usize = 8 * 1024 * 1024; // 8 MiB per scan segment
pub(crate) const CHUNK_OVERLAP: usize = 64 * 1024; // 64 KiB overlap to catch boundary matches
const CHUNK_RIGHT_CONTEXT: usize = 4; // One UTF-8 code point or a newline plus another byte.
const RAW_MATCH_LOOKBACK: usize = 4 * 1024; // Initial exact-confirmation suffix.
const BASE64_SCAN_LIMIT: usize = 64 * 1024 * 1024; // skip expensive Base64 pass on huge blobs
// Bound structural context checks on large generated/minified content.
const CONTEXT_VERIFIER_MAX_LIMIT: usize = 2 * 1024 * 1024; // verify code context on blobs <= 2 MiB
const CONTEXT_VERIFIER_MIN_LIMIT: usize = 0; // allow context verification starting at 0 bytes

/// Cut the input into overlapping segments with right context for native regex assertions.
pub(crate) fn scan_ranges(input_len: usize) -> impl DoubleEndedIterator<Item = Range<usize>> {
    let step = MAX_CHUNK_SIZE - CHUNK_OVERLAP;
    let additional_chunks = input_len.saturating_sub(MAX_CHUNK_SIZE).div_ceil(step);
    let chunk_count = usize::from(input_len != 0) + additional_chunks;
    (0..chunk_count).map(move |chunk| {
        let start = chunk * step;
        start..start.saturating_add(MAX_CHUNK_SIZE + CHUNK_RIGHT_CONTEXT).min(input_len)
    })
}

#[inline]
fn should_attempt_context_verification(blob_len: usize) -> bool {
    (CONTEXT_VERIFIER_MIN_LIMIT..=CONTEXT_VERIFIER_MAX_LIMIT).contains(&blob_len)
}

// -------------------------------------------------------------------------------------------------
// RawMatch
// -------------------------------------------------------------------------------------------------
/// A raw match, as recorded by a callback to Vectorscan.
///
/// Candidate endpoints are buffered per scan segment for exact regex confirmation.
/// Block mode does not provide a reliable start offset; exact confirmation finds it.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub(crate) struct RawMatch {
    pub(crate) rule_id: u32,
    pub(crate) end_idx: u64,
}

/// Per-chunk Vectorscan raw match cap enforced unless `--no-limits` is active.
const MAX_RAW_MATCHES_PER_CHUNK: usize = 65_536;
/// Per-blob confirmed match cap enforced unless `--no-limits` is active.
const MAX_CONFIRMED_MATCHES_PER_BLOB: usize = 10_000;
/// Full-content dedup threshold matching `BlobId::new`'s 2 * 64 KiB boundary.
const BLOB_ID_TRUNCATION_THRESHOLD: usize = 128 * 1024;

pub(super) struct BlobSource<'s> {
    pub(super) filename: std::borrow::Cow<'s, str>,
    pub(super) attributes: Option<std::collections::BTreeMap<String, String>>,
    pub(super) betterleaks_prefiltered: bool,
}

/// Checks shared by all endpoints for a rule in one raw blob, including overlapping chunks.
struct RuleSourceChecks {
    path_matches: bool,
    keyword_match: Option<bool>,
}

/// Scan-local settings shared by raw and decoded matches.
#[derive(Clone)]
struct MatchFilters {
    inline_ignores: InlineIgnoreConfig,
    respect_ignore_if_contains: bool,
    use_builtin_safe_list: bool,
    user_safe_list: crate::safe_list::UserSafeList,
    include_hidden_findings: bool,
}

impl MatchFilters {
    fn new(inline_ignores: InlineIgnoreConfig, respect_ignore_if_contains: bool) -> Self {
        Self {
            inline_ignores,
            respect_ignore_if_contains,
            use_builtin_safe_list: true,
            user_safe_list: crate::safe_list::UserSafeList::default(),
            include_hidden_findings: false,
        }
    }
}

// -------------------------------------------------------------------------------------------------
// BlobMatch
// -------------------------------------------------------------------------------------------------
/// A `BlobMatch` is the result type from `Matcher::scan_blob`.
///
/// It is mostly made up of references and small data.
/// For a representation that is more friendly for human consumption, see
/// `Match`.
pub struct BlobMatch<'a> {
    /// The rule that was matched
    pub rule: Arc<Rule>,

    /// The blob that was matched
    pub blob_id: &'a BlobId,

    /// The matching input in `blob.input`
    pub matching_input: &'a [u8],

    /// The location of the matching input in `blob.input`
    pub matching_input_offset_span: OffsetSpan,

    /// Full regex-match span used for Betterleaks component proximity.
    pub association_offset_span: OffsetSpan,

    /// The capture groups from the match
    pub captures: SerializableCaptures,

    pub validation_response_body: ValidationResponseBody,
    pub validation_response_status: StatusCode,

    pub validation_success: bool,
    pub validation_outcome: ValidationOutcome,
    pub calculated_entropy: f32,
    pub is_base64: bool,
    pub dependent_captures: std::collections::BTreeMap<String, String>,
    pub ambiguous_dependencies: std::collections::BTreeMap<String, usize>,
    pub dependency_candidates: std::collections::BTreeMap<String, Vec<String>>,
}

// -------------------------------------------------------------------------------------------------
// Matcher
// -------------------------------------------------------------------------------------------------
/// A `Matcher` is able to scan inputs for matches from rules in a
/// `RulesDatabase`.
///
/// If doing multi-threaded scanning, use a separate `Matcher` for each thread.
#[derive(Clone)]
pub struct Matcher<'a> {
    resources: crate::limits::ResourceLimits,
    /// Thread-local pool that hands out a &mut BlockScanner
    scanner_pool: std::sync::Arc<crate::scanner_pool::ScannerPool>,

    /// The rules database used for matching
    rules_db: &'a RulesDatabase,

    /// Local statistics for this `Matcher`
    local_stats: MatcherStats,

    /// Global statistics, updated with the local statistics when this
    /// `Matcher` is dropped
    global_stats: Option<&'a Mutex<MatcherStats>>,

    /// The set of blobs that have been seen
    seen_blobs: &'a BlobIdMap<bool>,

    /// Reused storage for raw matches from Vectorscan
    raw_matches_scratch: Vec<RawMatch>,

    /// Rule profiler for measuring performance of individual rules
    profiler: Option<Arc<ConcurrentRuleProfiler>>,

    filters: MatchFilters,

    /// Metadata acquisition is driven by the loaded expressions, computed once per worker.
    source_attribute_keys: std::collections::BTreeSet<String>,
    /// True when loaded expressions reference at most the implicit `path` attribute,
    /// allowing per-blob `BTreeMap` attribute allocation to be skipped completely.
    path_only_source_attributes: bool,
    /// True when any active rule or prefilter depends on source path or attributes,
    /// requiring match-set-aware dedup keys so later paths with extra matches are not dropped.
    source_dependent_matching: bool,
}

/// This `Drop` implementation updates the `global_stats` with the local stats
impl<'a> Drop for Matcher<'a> {
    fn drop(&mut self) {
        if let Some(global_stats) = self.global_stats {
            let mut global_stats = global_stats.lock().unwrap();
            global_stats.update(&self.local_stats);
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum NativeScan {
    Required,
    PrepassNegative,
    PrepassRawMatches(Vec<RawMatch>),
}

pub enum ScanResult<'a> {
    /// Accepted observations are retained for progress, but must not be stored again.
    SeenWithMatches(Vec<BlobMatch<'a>>),
    SeenSansMatches,
    New(Vec<BlobMatch<'a>>),
}

impl<'a> Matcher<'a> {
    pub fn get_profiling_report(&self) -> Option<Vec<RuleStats>> {
        self.profiler.as_ref().map(|p| p.generate_report())
    }
}

impl<'a> Matcher<'a> {
    pub fn with_resource_limits(mut self, resources: crate::limits::ResourceLimits) -> Self {
        self.resources = resources;
        self
    }

    pub(crate) fn with_builtin_safe_list(mut self, enabled: bool) -> Self {
        self.filters.use_builtin_safe_list = enabled;
        self
    }

    pub(crate) fn with_user_safe_list(
        mut self,
        user_safe_list: crate::safe_list::UserSafeList,
    ) -> Self {
        self.filters.user_safe_list = user_safe_list;
        self
    }

    pub(crate) fn with_hidden_findings(mut self, enabled: bool) -> Self {
        self.filters.include_hidden_findings = enabled;
        self
    }

    /// Create a new `Matcher` from the given `RulesDatabase`.
    ///
    /// If `global_stats` is provided, it will be updated with the local stats
    /// from this `Matcher` when it is dropped.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rules_db: &'a RulesDatabase,
        scanner_pool: Arc<ScannerPool>,
        seen_blobs: &'a BlobIdMap<bool>,
        global_stats: Option<&'a Mutex<MatcherStats>>,
        enable_profiling: bool,
        shared_profiler: Option<Arc<ConcurrentRuleProfiler>>,
        extra_ignore_directives: &[String],
        disable_inline_ignores: bool,
        respect_ignore_if_contains: bool,
    ) -> Result<Self> {
        let profiler = shared_profiler.or_else(|| {
            if enable_profiling { Some(Arc::new(ConcurrentRuleProfiler::new())) } else { None }
        });
        let source_attribute_keys = rules_db.source_attribute_keys();
        let path_only_source_attributes = source_attribute_keys.iter().all(|key| key == "path");
        let source_dependent_matching = rules_db.betterleaks_prefilter().is_some()
            || rules_db.has_path_only_rules()
            || rules_db
                .rules()
                .iter()
                .any(|rule| rule.syntax().path.is_some() || rule.betterleaks_filter().is_some());
        let inline_ignores = if disable_inline_ignores {
            InlineIgnoreConfig::disabled()
        } else {
            InlineIgnoreConfig::new(extra_ignore_directives)
        };
        Ok(Matcher {
            resources: crate::limits::ResourceLimits::default(),
            scanner_pool,
            rules_db,
            local_stats: MatcherStats::default(),
            global_stats,
            seen_blobs,
            raw_matches_scratch: Vec::new(),
            profiler,
            filters: MatchFilters::new(inline_ignores, respect_ignore_if_contains),
            source_attribute_keys,
            path_only_source_attributes,
            source_dependent_matching,
        })
    }

    /// Exact replay gates are safe on a complete buffer. For segmented inputs, retain
    /// the original broad gates: an unbounded match can exceed the chunk overlap.
    fn scan_native_chunk(&mut self, bytes: &[u8], base: u64, segmented: bool) -> Result<()> {
        // Vectorscan treats each block as a complete input, including `$` before a
        // final newline. Only retain exact endpoints with real right context or at
        // the actual end of the blob. The next segment covers the extra bytes.
        let candidate_end = bytes.len().min(MAX_CHUNK_SIZE) as u64;
        let mut seen_prefilter_lo = [0u64; 16];
        let mut seen_prefilter_hi: Option<FxHashSet<usize>> = None;
        let mut truncated = false;
        self.scanner_pool.try_with(|scanner| {
            scanner.scan(bytes, |rule_id, _from, to, _flags| {
                let index = rule_id as usize;
                if index < self.rules_db.num_rules() && to <= candidate_end {
                    let is_prefilter = self.rules_db.uses_vectorscan_prefilter(index);
                    if segmented && is_prefilter {
                        return kingfisher_vectorscan::Scan::Continue;
                    }
                    if is_prefilter {
                        if index < 1024 {
                            let word = &mut seen_prefilter_lo[index >> 6];
                            let mask = 1u64 << (index & 63);
                            if (*word & mask) != 0 {
                                return kingfisher_vectorscan::Scan::Continue;
                            }
                            *word |= mask;
                        } else if !seen_prefilter_hi.get_or_insert_default().insert(index) {
                            return kingfisher_vectorscan::Scan::Continue;
                        }
                    } else if self
                        .raw_matches_scratch
                        .last()
                        .is_some_and(|prev| prev.rule_id == rule_id && prev.end_idx == to + base)
                    {
                        return kingfisher_vectorscan::Scan::Continue;
                    }
                    if self
                        .resources
                        .reached(self.raw_matches_scratch.len(), MAX_RAW_MATCHES_PER_CHUNK)
                    {
                        truncated = true;
                        return kingfisher_vectorscan::Scan::Terminate;
                    }
                    self.raw_matches_scratch.push(RawMatch { rule_id, end_idx: to + base });
                }
                kingfisher_vectorscan::Scan::Continue
            })
        })??;
        if segmented && !truncated {
            if let Some(pool) = self.rules_db.chunked_prefilter_scanners() {
                pool.try_with(|scanner| {
                    scanner.scan(bytes, |rule_id, _from, to, _flags| {
                        let index = rule_id as usize;
                        if index < 1024 {
                            let word = &mut seen_prefilter_lo[index >> 6];
                            let mask = 1u64 << (index & 63);
                            if (*word & mask) != 0 {
                                return kingfisher_vectorscan::Scan::Continue;
                            }
                            *word |= mask;
                        } else if !seen_prefilter_hi.get_or_insert_default().insert(index) {
                            return kingfisher_vectorscan::Scan::Continue;
                        }
                        if self
                            .resources
                            .reached(self.raw_matches_scratch.len(), MAX_RAW_MATCHES_PER_CHUNK)
                        {
                            truncated = true;
                            return kingfisher_vectorscan::Scan::Terminate;
                        }
                        self.raw_matches_scratch.push(RawMatch { rule_id, end_idx: to + base });
                        kingfisher_vectorscan::Scan::Continue
                    })
                })??;
            } else {
                // A broad gate compilation failure must not suppress Rust replay.
                for index in 0..self.rules_db.num_rules() {
                    if self.rules_db.uses_vectorscan_prefilter(index) {
                        if self
                            .resources
                            .reached(self.raw_matches_scratch.len(), MAX_RAW_MATCHES_PER_CHUNK)
                        {
                            truncated = true;
                            break;
                        }
                        self.raw_matches_scratch.push(RawMatch {
                            rule_id: index.try_into().expect("rule count fits in u32"),
                            end_idx: base,
                        });
                    }
                }
            }
        }
        if truncated {
            tracing::warn!(
                limit = MAX_RAW_MATCHES_PER_CHUNK,
                chunk_offset = base,
                "Raw Vectorscan match cap reached for chunk; truncating further raw candidates (use --no-limits to disable)"
            );
        }
        Ok(())
    }

    #[cfg(test)]
    fn scan_bytes_raw(&mut self, input: &[u8], _filename: &str) -> Result<()> {
        // Remember previous peak automatically
        let prev_capacity = self.raw_matches_scratch.capacity();
        self.raw_matches_scratch.clear();
        self.raw_matches_scratch.reserve(prev_capacity.max(64));

        let segmented = input.len() > MAX_CHUNK_SIZE;
        for range in scan_ranges(input.len()) {
            let base = range.start as u64;
            self.scan_native_chunk(&input[range], base, segmented)?;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_and_process_raw_matches<'b>(
        &mut self,
        blob: &'b Blob,
        sources: &[BlobSource<'_>],
        redact: bool,
        matches: &mut Vec<BlobMatch<'b>>,
        match_rule_indices: &mut Vec<usize>,
        betterleaks_path_prefiltered: bool,
        inline_ignore_index: &std::sync::OnceLock<InlineIgnoreIndex>,
        prepass_raw_matches: Option<Vec<RawMatch>>,
        deferred_raw_matches: &mut Vec<RawMatch>,
        no_base64: bool,
        max_matches: Option<usize>,
        match_cap_warned: &mut bool,
    ) -> Result<()>
    where
        'a: 'b,
    {
        let input = blob.bytes();
        if input.is_empty() || max_matches.is_some_and(|limit| matches.len() >= limit) {
            return Ok(());
        }
        // Deduplicate across overlapping segments, then release the indexes
        // before decoding Base64 or verifying markup.
        let mut previous_matches = FxHashMap::default();
        let mut seen_matches = FxHashSet::default();
        let segmented = input.len() > MAX_CHUNK_SIZE;
        if !segmented {
            if let Some(raw_matches) = prepass_raw_matches {
                self.raw_matches_scratch = raw_matches;
            } else {
                self.raw_matches_scratch.clear();
                self.scan_native_chunk(input, 0, false)?;
            }
            if self.raw_matches_scratch.is_empty() {
                return Ok(());
            }
            let present_raw_rules = if self
                .raw_matches_scratch
                .iter()
                .any(|m| self.rules_db.has_required_windowed_dependencies(m.rule_id as usize))
                && (no_base64
                    || self.resources.exceeds(input.len(), BASE64_SCAN_LIMIT)
                    || !kingfisher_scanner::primitives::has_ascii_base64_candidate(input))
            {
                let mut set = FxHashSet::default();
                set.extend(self.raw_matches_scratch.iter().map(|m| m.rule_id as usize));
                Some(set)
            } else {
                None
            };
            let mut seen_raw_match_ends: FxHashSet<(usize, usize)> = FxHashSet::default();
            let mut source_checks = FxHashMap::default();
            let mut previous_full_matches: FxHashMap<usize, MatchSpans> = FxHashMap::default();
            let mut filter_caches = filter::BetterleaksFilterCaches::default();
            let mut candidate_indexes = FxHashMap::default();
            self.process_raw_matches(
                blob,
                sources,
                redact,
                matches,
                &mut previous_matches,
                &mut seen_matches,
                match_rule_indices,
                betterleaks_path_prefiltered,
                inline_ignore_index,
                &mut seen_raw_match_ends,
                &mut source_checks,
                &mut previous_full_matches,
                &mut candidate_indexes,
                0..input.len(),
                &mut filter_caches,
                (!self.filters.include_hidden_findings).then_some(deferred_raw_matches),
                present_raw_rules.as_ref(),
                max_matches,
                match_cap_warned,
            );
            return Ok(());
        }

        let mut seen_raw_match_ends: FxHashSet<(usize, usize)> = FxHashSet::default();
        let mut source_checks = FxHashMap::default();
        let mut previous_full_matches: FxHashMap<usize, MatchSpans> = FxHashMap::default();
        let mut filter_caches = filter::BetterleaksFilterCaches::default();

        // Process overlapping segments in reverse to preserve raw match order.
        for range in scan_ranges(input.len()).rev() {
            if max_matches.is_some_and(|limit| matches.len() >= limit) {
                break;
            }
            self.raw_matches_scratch.clear();
            let base = range.start as u64;
            let index_range = range.start.saturating_sub(RAW_MATCH_LOOKBACK)..range.end;
            self.scan_native_chunk(&input[range], base, true)?;
            if self.raw_matches_scratch.is_empty() {
                continue;
            }
            // Index only this segment and the initial confirmation lookback. Drop the indexes
            // after processing it so dense inputs cannot accumulate whole-blob regex spans.
            let mut candidate_indexes = FxHashMap::default();
            self.process_raw_matches(
                blob,
                sources,
                redact,
                matches,
                &mut previous_matches,
                &mut seen_matches,
                match_rule_indices,
                betterleaks_path_prefiltered,
                inline_ignore_index,
                &mut seen_raw_match_ends,
                &mut source_checks,
                &mut previous_full_matches,
                &mut candidate_indexes,
                index_range,
                &mut filter_caches,
                None,
                None,
                max_matches,
                match_cap_warned,
            );
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn process_raw_matches<'b>(
        &self,
        blob: &'b Blob,
        sources: &[BlobSource<'_>],
        redact: bool,
        matches: &mut Vec<BlobMatch<'b>>,
        previous_matches: &mut FxHashMap<usize, MatchSpans>,
        seen_matches: &mut FxHashSet<u64>,
        match_rule_indices: &mut Vec<usize>,
        betterleaks_path_prefiltered: bool,
        inline_ignore_index: &std::sync::OnceLock<InlineIgnoreIndex>,
        seen_raw_match_ends: &mut FxHashSet<(usize, usize)>,
        source_checks: &mut FxHashMap<usize, RuleSourceChecks>,
        previous_full_matches: &mut FxHashMap<usize, MatchSpans>,
        candidate_indexes: &mut FxHashMap<
            usize,
            kingfisher_scanner::primitives::CandidateMatchCache,
        >,
        index_range: Range<usize>,
        filter_caches: &mut filter::BetterleaksFilterCaches<'b>,
        mut deferred_raw_matches: Option<&mut Vec<RawMatch>>,
        present_raw_rules: Option<&FxHashSet<usize>>,
        max_matches: Option<usize>,
        match_cap_warned: &mut bool,
    ) where
        'a: 'b,
    {
        let rules_db = self.rules_db;
        for &RawMatch { rule_id, end_idx } in self.raw_matches_scratch.iter().rev() {
            if let Some(limit) = max_matches
                && matches.len() >= limit
            {
                if !*match_cap_warned {
                    *match_cap_warned = true;
                    tracing::warn!(
                        limit,
                        "Confirmed match cap reached for blob; truncating further matches (use --no-limits to disable)"
                    );
                }
                break;
            }
            let rule_id_usize: usize = rule_id as usize;
            if betterleaks_path_prefiltered && rules_db.is_betterleaks_rule(rule_id_usize) {
                continue;
            }
            if let Some(deferred) = deferred_raw_matches.as_deref_mut()
                && rules_db.is_deferred_hidden_helper(rule_id_usize)
            {
                deferred.push(RawMatch { rule_id, end_idx });
                continue;
            }
            if let Some(present) = present_raw_rules
                && rules_db.has_unsatisfied_required_windowed_dependency(rule_id_usize, |dep| {
                    present.contains(&dep)
                })
            {
                continue;
            }
            let rule = &rules_db.rules()[rule_id_usize];
            let re = &rules_db.anchored_regexes()[rule_id_usize];
            let end_idx_usize = end_idx as usize;
            let bounded_confirmation = !rules_db.uses_vectorscan_prefilter(rule_id_usize);
            let (mut scan_start, scan_end) = if !bounded_confirmation {
                // Vectorscan PREFILTER guarantees candidate coverage but not exact end offsets.
                // Confirm the rule once against the complete blob after its first candidate.
                (0, blob.len())
            } else {
                if !seen_raw_match_ends.insert((rule_id_usize, end_idx_usize)) {
                    continue;
                }
                if previous_full_matches
                    .get(&rule_id_usize)
                    .is_some_and(|spans| spans.contains_end(end_idx_usize))
                {
                    continue;
                }
                let default_start = end_idx_usize.saturating_sub(RAW_MATCH_LOOKBACK);
                let line_start = kingfisher_scanner::__cli_internals::confirmation_line_floor(
                    rules_db,
                    rule_id_usize,
                    blob.bytes(),
                    default_start,
                    end_idx_usize,
                );
                (line_start, end_idx_usize)
            };
            let is_betterleaks = rules_db.is_betterleaks_rule(rule_id_usize);
            let checks = match source_checks.entry(rule_id_usize) {
                // Prefilter rules replay the complete blob on the first hit only.
                std::collections::hash_map::Entry::Occupied(_) if !bounded_confirmation => continue,
                entry => entry.or_insert_with(|| RuleSourceChecks {
                    path_matches: sources.iter().any(|source| {
                        (!is_betterleaks || !source.betterleaks_prefiltered)
                            && rule.matches_path(&source.filename)
                    }),
                    keyword_match: None,
                }),
            };
            if !checks.path_matches {
                continue;
            }
            let before_len = matches.len();
            let candidate_index = if !bounded_confirmation {
                None
            } else {
                candidate_indexes.entry(rule_id_usize).or_default().get_or_insert_with(
                    index_range.len(),
                    scan_end - scan_start,
                    || {
                        kingfisher_scanner::__cli_internals::candidate_index(
                            rules_db,
                            rule_id_usize,
                            blob.bytes(),
                            index_range.clone(),
                        )
                    },
                )
            };
            let mut endpoint_match = None;
            loop {
                if max_matches.is_some_and(|limit| matches.len() >= limit) {
                    break;
                }
                let haystack = &blob.bytes()[scan_start..scan_end];
                if !rules_db.confirmation_guard_matches(rule_id_usize, haystack) {
                    if bounded_confirmation
                        && rules_db
                            .confirmation_match_maximum_len(rule_id_usize)
                            .is_some_and(|max_len| haystack.len() >= max_len)
                    {
                        endpoint_match = Some(false);
                    }
                    if !kingfisher_scanner::__cli_internals::confirmation_needs_wider_window(
                        rules_db,
                        rule_id_usize,
                        false,
                        blob.bytes(),
                        scan_start,
                        scan_end,
                        &mut endpoint_match,
                    ) {
                        break;
                    }
                    let lookback = (scan_end - scan_start).max(1);
                    let widened = scan_end.saturating_sub(lookback.saturating_mul(2));
                    scan_start = kingfisher_scanner::__cli_internals::confirmation_line_floor(
                        rules_db,
                        rule_id_usize,
                        blob.bytes(),
                        widened,
                        scan_end,
                    );
                    continue;
                }
                let confirmed = filter_match(
                    rules_db,
                    blob,
                    rule,
                    re,
                    scan_start,
                    scan_end,
                    matches,
                    // The one-shot whole-blob replay cannot revisit rejected spans.
                    bounded_confirmation.then_some(&mut *previous_full_matches),
                    previous_matches,
                    rule_id_usize,
                    seen_matches,
                    &mut checks.keyword_match,
                    None,
                    false,
                    redact,
                    sources,
                    self.profiler.as_ref(),
                    &self.filters,
                    inline_ignore_index,
                    bounded_confirmation,
                    candidate_index,
                    max_matches,
                    filter_caches,
                );
                if !kingfisher_scanner::__cli_internals::confirmation_needs_wider_window(
                    rules_db,
                    rule_id_usize,
                    confirmed,
                    blob.bytes(),
                    scan_start,
                    scan_end,
                    &mut endpoint_match,
                ) {
                    break;
                }

                // Ordinary candidates keep the bounded confirmation path. Only a failed exact
                // scan that may exceed the window or recover a different iterator alignment
                // widens toward the start of the blob.
                let lookback = (scan_end - scan_start).max(1);
                let widened = scan_end.saturating_sub(lookback.saturating_mul(2));
                scan_start = kingfisher_scanner::__cli_internals::confirmation_line_floor(
                    rules_db,
                    rule_id_usize,
                    blob.bytes(),
                    widened,
                    scan_end,
                );
            }
            match_rule_indices
                .extend(std::iter::repeat_n(rule_id_usize, matches.len() - before_len));
        }
    }

    pub fn scan_blob<'b>(
        &mut self,
        blob: &'b Blob,
        origin: &OriginSet,
        lang: Option<String>,
        redact: bool,
        no_dedup: bool,
        no_base64: bool,
    ) -> Result<ScanResult<'b>>
    where
        'a: 'b,
    {
        self.scan_blob_with_language_hint(
            blob,
            None,
            origin,
            || lang.as_deref(),
            redact,
            no_dedup,
            no_base64,
            NativeScan::Required,
        )
    }

    #[expect(clippy::too_many_arguments)]
    pub(crate) fn scan_blob_with_language_hint<'b, 'hint>(
        &mut self,
        blob: &'b Blob,
        blob_id_override: Option<&'b BlobId>,
        origin: &OriginSet,
        language_hint: impl FnOnce() -> Option<&'hint str>,
        redact: bool,
        no_dedup: bool,
        no_base64: bool,
        native_scan: NativeScan,
    ) -> Result<ScanResult<'b>>
    where
        'a: 'b,
    {
        let inline_ignore_index = std::sync::OnceLock::new();
        // Update local stats
        self.local_stats.blobs_seen += 1;
        self.local_stats.bytes_seen += blob.bytes().len() as u64;

        // Preserve every distinct origin path/attribute set for multi-origin blobs so a
        // path-restricted rule or Betterleaks filter satisfied by a later origin is never
        // masked by an earlier origin's path.
        let mut sources: smallvec::SmallVec<[BlobSource<'_>; 1]> = smallvec::SmallVec::new();
        if self.path_only_source_attributes {
            for item in origin.iter() {
                let Some(candidate) = item.blob_path() else {
                    continue;
                };
                let candidate = candidate.to_string_lossy();
                if sources.iter().any(|existing| existing.filename == candidate) {
                    continue;
                }
                let prefiltered = self.rules_db.is_path_prefiltered(&candidate)?;
                sources.push(BlobSource {
                    filename: candidate,
                    attributes: None,
                    betterleaks_prefiltered: prefiltered,
                });
            }
        } else {
            for item in origin.iter() {
                let Some(candidate) = item.blob_path() else {
                    continue;
                };
                let candidate = candidate.to_string_lossy();
                let attributes =
                    filter::source_attributes(item, &candidate, &self.source_attribute_keys);
                if sources.iter().any(|existing| {
                    existing.filename == candidate
                        && existing.attributes.as_ref() == Some(&attributes)
                }) {
                    continue;
                }
                let prefiltered = self.rules_db.is_source_prefiltered(&candidate, &attributes)?;
                sources.push(BlobSource {
                    filename: candidate,
                    attributes: Some(attributes),
                    betterleaks_prefiltered: prefiltered,
                });
            }
        }
        if sources.is_empty() {
            let filename = "unknown_file";
            if self.path_only_source_attributes {
                let prefiltered = self.rules_db.is_path_prefiltered(filename)?;
                sources.push(BlobSource {
                    filename: filename.into(),
                    attributes: None,
                    betterleaks_prefiltered: prefiltered,
                });
            } else {
                let attributes = filter::source_attributes(
                    origin.first(),
                    filename,
                    &self.source_attribute_keys,
                );
                let prefiltered = self.rules_db.is_source_prefiltered(filename, &attributes)?;
                sources.push(BlobSource {
                    filename: filename.into(),
                    attributes: Some(attributes),
                    betterleaks_prefiltered: prefiltered,
                });
            }
        }
        let betterleaks_path_prefiltered =
            sources.iter().all(|source| source.betterleaks_prefiltered);
        if betterleaks_path_prefiltered && !self.rules_db.has_non_betterleaks_rules() {
            return Ok(ScanResult::New(Vec::new()));
        }
        self.local_stats.blobs_scanned += 1;
        self.local_stats.bytes_scanned += blob.bytes().len() as u64;
        crate::scan_progress::scanned(blob.bytes().len() as u64);
        let mut match_rule_indices: Vec<usize> = Vec::new();
        let max_matches = self.resources.limit(MAX_CONFIRMED_MATCHES_PER_BLOB);
        let mut match_cap_warned = false;

        let mut matches = Vec::new();
        if self.rules_db.has_path_only_rules() {
            let mut seen_path_only_rules: FxHashSet<usize> = FxHashSet::default();
            for source in &sources {
                if max_matches.is_some_and(|limit| matches.len() >= limit) {
                    break;
                }
                for (rule_index, rule) in self.rules_db.path_only_rules_for_source(
                    &source.filename,
                    source.attributes.as_ref(),
                    blob.bytes(),
                )? {
                    if !seen_path_only_rules.insert(rule_index) {
                        continue;
                    }
                    if max_matches.is_some_and(|limit| matches.len() >= limit) {
                        break;
                    }
                    matches.push(BlobMatch {
                        rule,
                        blob_id: blob_id_override.unwrap_or_else(|| blob.id_ref()),
                        matching_input: &[],
                        matching_input_offset_span: OffsetSpan { start: 0, end: 0 },
                        association_offset_span: OffsetSpan { start: 0, end: 0 },
                        captures: SerializableCaptures {
                            captures: smallvec::smallvec![SerializableCapture {
                                name: Some(crate::util::intern("TOKEN")),
                                match_number: 0,
                                start: 0,
                                end: 0,
                                value: "".into(),
                            }],
                        },
                        validation_response_body: None,
                        validation_response_status: StatusCode::CONTINUE,
                        validation_success: false,
                        validation_outcome: ValidationOutcome::NotAttempted,
                        calculated_entropy: 0.0,
                        is_base64: false,
                        dependent_captures: Default::default(),
                        ambiguous_dependencies: Default::default(),
                        dependency_candidates: Default::default(),
                    });
                    match_rule_indices.push(rule_index);
                }
            }
        }
        let mut deferred_raw_matches: Vec<RawMatch> = Vec::new();
        match native_scan {
            NativeScan::Required => {
                self.scan_and_process_raw_matches(
                    blob,
                    &sources,
                    redact,
                    &mut matches,
                    &mut match_rule_indices,
                    betterleaks_path_prefiltered,
                    &inline_ignore_index,
                    None,
                    &mut deferred_raw_matches,
                    no_base64,
                    max_matches,
                    &mut match_cap_warned,
                )?;
            }
            NativeScan::PrepassRawMatches(raw_matches) => {
                self.scan_and_process_raw_matches(
                    blob,
                    &sources,
                    redact,
                    &mut matches,
                    &mut match_rule_indices,
                    betterleaks_path_prefiltered,
                    &inline_ignore_index,
                    Some(raw_matches),
                    &mut deferred_raw_matches,
                    no_base64,
                    max_matches,
                    &mut match_cap_warned,
                )?;
            }
            NativeScan::PrepassNegative => {}
        }

        // Collect decoded buffers only after raw confirmation and filtering finish.
        // The raw stage's local caches have been dropped when that call returns.
        let b64_items = if no_base64
            || max_matches.is_some_and(|limit| matches.len() >= limit)
            || self.resources.exceeds(blob.len(), BASE64_SCAN_LIMIT)
        {
            Vec::new()
        } else {
            get_b64_strings(blob.bytes())
        };
        if matches.is_empty() && b64_items.is_empty() {
            return Ok(ScanResult::New(Vec::new()));
        }

        let mut deferred_b64_items: Vec<(DecodedData, Vec<usize>)> = Vec::new();
        if !no_base64 && !b64_items.is_empty() {
            let rules_db = self.rules_db;
            // If the blob contains standalone Base64 blobs, decode and scan them as well
            const MAX_B64_DEPTH: usize = 2; // decode at most two levels deep
            let mut b64_stack: Vec<(DecodedData, usize)> =
                b64_items.into_iter().map(|d| (d, 0)).collect();
            while let Some((item, depth)) = b64_stack.pop() {
                if let Some(limit) = max_matches
                    && matches.len() >= limit
                {
                    if !match_cap_warned {
                        match_cap_warned = true;
                        tracing::warn!(
                            limit,
                            "Confirmed match cap reached for blob; truncating further matches (use --no-limits to disable)"
                        );
                    }
                    break;
                }
                // Synthetic decoded offsets are local to this buffer, including
                // siblings that share one outer encoded source span.
                let mut previous_matches = FxHashMap::default();
                let mut seen_matches = FxHashSet::default();
                let mut candidate_rule_ids = Vec::new();
                let mut seen_candidate_rules = FxHashSet::default();
                let mut filter_caches = filter::BetterleaksFilterCaches::default();
                self.scanner_pool.try_with(|scanner| {
                    scanner.scan(&item.decoded, |rule_id, _from, _to, _flags| {
                        let rule_id = rule_id as usize;
                        if rule_id < rules_db.num_rules() && seen_candidate_rules.insert(rule_id) {
                            candidate_rule_ids.push(rule_id);
                        }
                        kingfisher_vectorscan::Scan::Continue
                    })
                })??;
                let mut deferred_rule_ids = Vec::new();
                for rule_id_usize in candidate_rule_ids {
                    if max_matches.is_some_and(|limit| matches.len() >= limit) {
                        break;
                    }
                    let is_betterleaks = rules_db.is_betterleaks_rule(rule_id_usize);
                    if betterleaks_path_prefiltered && is_betterleaks {
                        continue;
                    }
                    if !self.filters.include_hidden_findings
                        && rules_db.is_deferred_hidden_helper(rule_id_usize)
                    {
                        deferred_rule_ids.push(rule_id_usize);
                        continue;
                    }
                    let rule = &rules_db.rules()[rule_id_usize];
                    if !sources.iter().any(|source| {
                        (!is_betterleaks || !source.betterleaks_prefiltered)
                            && rule.matches_path(&source.filename)
                    }) {
                        continue;
                    }
                    let re = &rules_db.anchored_regexes()[rule_id_usize];
                    let before_len = matches.len();
                    // Association offsets use decoded positions relative to the
                    // outer encoded start, including nested decodes. Keep this
                    // convention aligned with the embedding scanner; it does not
                    // map decoded byte positions back into the encoded source.
                    filter_match(
                        rules_db,
                        blob,
                        rule,
                        re,
                        item.pos_start,
                        item.pos_end,
                        &mut matches,
                        None,
                        &mut previous_matches,
                        rule_id_usize,
                        &mut seen_matches,
                        // Decoded siblings have independent keyword contexts.
                        &mut None,
                        Some(item.decoded.as_slice()),
                        true,
                        redact,
                        &sources,
                        self.profiler.as_ref(),
                        &self.filters,
                        &inline_ignore_index,
                        false,
                        None,
                        max_matches,
                        &mut filter_caches,
                    );
                    match_rule_indices
                        .extend(std::iter::repeat_n(rule_id_usize, matches.len() - before_len));
                }
                if !self.resources.reached(depth + 1, MAX_B64_DEPTH) {
                    for nested in get_b64_strings(item.decoded.as_slice()) {
                        b64_stack.push((
                            DecodedData {
                                decoded: nested.decoded,
                                pos_start: item.pos_start,
                                pos_end: item.pos_end,
                            },
                            depth + 1,
                        ));
                    }
                }
                if !deferred_rule_ids.is_empty() {
                    deferred_b64_items.push((item, deferred_rule_ids));
                }
            }
        }

        // Only confirm hidden dependency helpers when at least one matched rule in this
        // blob transitively depends on them.
        if !match_rule_indices.is_empty()
            && (!deferred_raw_matches.is_empty() || !deferred_b64_items.is_empty())
        {
            let mut needed_helpers: FxHashSet<usize> = FxHashSet::default();
            for &rule_id in &match_rule_indices {
                needed_helpers
                    .extend(self.rules_db.transitive_hidden_dependencies(rule_id).iter().copied());
            }
            if !needed_helpers.is_empty() {
                if !deferred_raw_matches.is_empty() {
                    self.raw_matches_scratch.clear();
                    self.raw_matches_scratch.extend(
                        deferred_raw_matches
                            .into_iter()
                            .rev()
                            .filter(|m| needed_helpers.contains(&(m.rule_id as usize))),
                    );
                    if !self.raw_matches_scratch.is_empty() {
                        let mut previous_matches = FxHashMap::default();
                        let mut seen_matches = FxHashSet::default();
                        let mut seen_raw_match_ends = FxHashSet::default();
                        let mut source_checks = FxHashMap::default();
                        let mut previous_full_matches = FxHashMap::default();
                        let mut candidate_indexes = FxHashMap::default();
                        let mut filter_caches = filter::BetterleaksFilterCaches::default();
                        self.process_raw_matches(
                            blob,
                            &sources,
                            redact,
                            &mut matches,
                            &mut previous_matches,
                            &mut seen_matches,
                            &mut match_rule_indices,
                            betterleaks_path_prefiltered,
                            &inline_ignore_index,
                            &mut seen_raw_match_ends,
                            &mut source_checks,
                            &mut previous_full_matches,
                            &mut candidate_indexes,
                            0..blob.len(),
                            &mut filter_caches,
                            None,
                            None,
                            max_matches,
                            &mut match_cap_warned,
                        );
                    }
                }
                if !deferred_b64_items.is_empty() {
                    let rules_db = self.rules_db;
                    for (item, rule_ids) in deferred_b64_items {
                        if max_matches.is_some_and(|limit| matches.len() >= limit) {
                            break;
                        }
                        let mut previous_matches = FxHashMap::default();
                        let mut seen_matches = FxHashSet::default();
                        let mut filter_caches = filter::BetterleaksFilterCaches::default();
                        for rule_id_usize in rule_ids {
                            if max_matches.is_some_and(|limit| matches.len() >= limit) {
                                break;
                            }
                            if !needed_helpers.contains(&rule_id_usize) {
                                continue;
                            }
                            let is_betterleaks = rules_db.is_betterleaks_rule(rule_id_usize);
                            let rule = &rules_db.rules()[rule_id_usize];
                            if !sources.iter().any(|source| {
                                (!is_betterleaks || !source.betterleaks_prefiltered)
                                    && rule.matches_path(&source.filename)
                            }) {
                                continue;
                            }
                            let re = &rules_db.anchored_regexes()[rule_id_usize];
                            let before_len = matches.len();
                            filter_match(
                                rules_db,
                                blob,
                                rule,
                                re,
                                item.pos_start,
                                item.pos_end,
                                &mut matches,
                                None,
                                &mut previous_matches,
                                rule_id_usize,
                                &mut seen_matches,
                                &mut None,
                                Some(item.decoded.as_slice()),
                                true,
                                redact,
                                &sources,
                                self.profiler.as_ref(),
                                &self.filters,
                                &inline_ignore_index,
                                false,
                                None,
                                max_matches,
                                &mut filter_caches,
                            );
                            match_rule_indices.extend(std::iter::repeat_n(
                                rule_id_usize,
                                matches.len() - before_len,
                            ));
                        }
                    }
                }
            }
        }

        maybe_apply_markup_context_gate(
            self.rules_db,
            blob,
            language_hint,
            &mut matches,
            &match_rule_indices,
        );
        drop(match_rule_indices);
        associate_betterleaks_components(blob.bytes(), &mut matches, self.resources);
        suppress_credential_uri_fallbacks(&mut matches);
        if matches.len() > 1 && matches.iter().any(|finding| finding.rule.syntax().specificity != 0)
        {
            let lines = kingfisher_scanner::__cli_internals::LineIndex::new(blob.bytes());
            // Most specificity comparisons, including the generic fallback, have no component
            // window. Do not retain a whole-blob line table unless a dependency actually needs it.
            let line_starts = std::cell::OnceCell::new();
            let keep = kingfisher_scanner::__cli_internals::specificity_keep(
                matches.iter().map(|finding| {
                    (
                        finding.rule.as_ref(),
                        lines
                            .bounds(
                                finding.matching_input_offset_span.start,
                                finding.matching_input_offset_span.end,
                            )
                            .0,
                        finding
                            .captures
                            .captures
                            .first()
                            .map_or(finding.matching_input, |capture| {
                                capture.raw_value().as_bytes()
                            }),
                    )
                }),
                |primary, component, dependency| {
                    component_is_within(
                        blob.bytes(),
                        line_starts.get_or_init(|| {
                            use bstr::ByteSlice;
                            std::iter::once(0)
                                .chain(blob.bytes().find_iter(b"\n").map(|offset| offset + 1))
                                .collect::<Vec<_>>()
                        }),
                        matches[primary].association_offset_span,
                        matches[component].association_offset_span,
                        dependency.within.as_deref().unwrap_or("0"),
                    )
                },
                &kingfisher_scanner::ScanControl::default(),
            )
            .unwrap_or_else(|_| {
                kingfisher_scanner::__cli_internals::SpecificityOutcome {
                    keep: vec![true; matches.len()],
                    suppress_reporting: vec![false; matches.len()],
                }
            });
            let mut hidden_rules = FxHashMap::default();
            let mut index = 0;
            matches.retain_mut(|finding| {
                if keep.keep[index] && keep.suppress_reporting[index] && finding.rule.visible() {
                    let identity = Arc::as_ptr(&finding.rule) as usize;
                    finding.rule = Arc::clone(hidden_rules.entry(identity).or_insert_with(|| {
                        let mut hidden = finding.rule.as_ref().clone();
                        hidden.suppress_runtime_reporting();
                        Arc::new(hidden)
                    }));
                }
                let retain = keep.keep[index];
                index += 1;
                retain
            });
        }
        deduplicate_imported_catalog_matches(&mut matches);

        if let Some(override_id) = blob_id_override {
            for finding in &mut matches {
                finding.blob_id = override_id;
            }
        }

        // Finalize
        if !no_dedup && !matches.is_empty() {
            let content_blob_id = blob_id_override.copied().unwrap_or_else(|| {
                if blob.len() > BLOB_ID_TRUNCATION_THRESHOLD {
                    BlobId::compute_from_bytes(blob.bytes())
                } else {
                    blob.id()
                }
            });
            let dedup_key = if self.source_dependent_matching {
                compute_match_set_dedup_key(&content_blob_id, &matches)
            } else {
                content_blob_id
            };
            if let Some(had_matches) = self.seen_blobs.insert(dedup_key, true) {
                return Ok(if had_matches {
                    ScanResult::SeenWithMatches(matches)
                } else {
                    ScanResult::SeenSansMatches
                });
            }
        }

        // --- opportunistic capacity cap ---------------------------------
        if self.raw_matches_scratch.capacity() > self.raw_matches_scratch.len() * 4 {
            // Release excess scratch capacity before the next blob; shrinking can reallocate.
            self.raw_matches_scratch.shrink_to_fit();
        }

        Ok(ScanResult::New(matches))
    }
}

fn compute_match_set_dedup_key(content_blob_id: &BlobId, matches: &[BlobMatch<'_>]) -> BlobId {
    let mut keys: Vec<(&str, usize, usize, bool, usize)> = matches
        .iter()
        .enumerate()
        .map(|(idx, m)| {
            (
                m.rule.id(),
                m.matching_input_offset_span.start,
                m.matching_input_offset_span.end,
                m.is_base64,
                idx,
            )
        })
        .collect();
    keys.sort_unstable_by(|a, b| (a.0, a.1, a.2, a.3).cmp(&(b.0, b.1, b.2, b.3)));
    let mut buf = Vec::with_capacity(20 + matches.len() * 32);
    buf.extend_from_slice(content_blob_id.as_bytes());
    for (rule_id, start, end, is_base64, idx) in keys {
        buf.extend_from_slice(&(rule_id.len() as u64).to_le_bytes());
        buf.extend_from_slice(rule_id.as_bytes());
        buf.extend_from_slice(&(start as u64).to_le_bytes());
        buf.extend_from_slice(&(end as u64).to_le_bytes());
        buf.push(u8::from(is_base64));
        let deps = &matches[idx].dependent_captures;
        buf.extend_from_slice(&(deps.len() as u64).to_le_bytes());
        for (k, v) in deps {
            buf.extend_from_slice(&(k.len() as u64).to_le_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&(v.len() as u64).to_le_bytes());
            buf.extend_from_slice(v.as_bytes());
        }
    }
    BlobId::compute_from_bytes(&buf)
}

fn suppress_credential_uri_fallbacks(matches: &mut Vec<BlobMatch<'_>>) {
    // Avoid materializing the shared overlap check's spans and secrets for unrelated rules.
    if matches.len() < 2
        || !matches.iter().any(|finding| {
            matches!(
                finding.rule.syntax().validation,
                Some(crate::rules::Validation::CredentialUri)
            )
        })
    {
        return;
    }
    let keep = kingfisher_scanner::__cli_internals::credential_uri_keep(
        matches.iter().map(|finding| {
            let secret = if finding.is_base64 {
                finding
                    .captures
                    .captures
                    .first()
                    .map_or(finding.matching_input, |capture| capture.raw_value().as_bytes())
            } else {
                finding.matching_input
            };
            (finding.rule.as_ref(), finding.association_offset_span, secret)
        }),
        &kingfisher_scanner::ScanControl::default(),
    )
    .expect("unlimited scan cannot be cancelled");
    let mut index = 0;
    matches.retain(|_| {
        let retain = keep[index];
        index += 1;
        retain
    });
}

fn deduplicate_imported_catalog_matches(matches: &mut Vec<BlobMatch<'_>>) {
    // Only visible, cross-catalog pairs can compete. Most blobs have no Veles hits,
    // so skip building an index and rank queues for every Betterleaks span.
    let has_catalog = |prefix: &str| {
        matches.iter().any(|entry| entry.rule.visible() && entry.rule.id().starts_with(prefix))
    };
    if matches.len() < 2 || !has_catalog("veles.") || !has_catalog("betterleaks.") {
        return;
    }
    let keep = kingfisher_scanner::__cli_internals::catalog_keep(
        matches.iter().map(|finding| (finding.rule.as_ref(), finding.matching_input_offset_span)),
        &kingfisher_scanner::ScanControl::default(),
    )
    .expect("unlimited scan cannot be cancelled");
    let mut index = 0;
    matches.retain(|_| {
        let retain = keep[index];
        index += 1;
        retain
    });
}

#[cfg(test)]
use kingfisher_scanner::__cli_internals::component_candidate_range;
use kingfisher_scanner::__cli_internals::{
    component_candidate_range_with_window, component_is_within, component_is_within_window,
    parse_component_window,
};

fn associate_betterleaks_components<'a>(
    bytes: &[u8],
    matches: &mut Vec<BlobMatch<'a>>,
    resources: crate::limits::ResourceLimits,
) {
    if !matches.iter().any(|finding| !finding.rule.syntax().depends_on_rule.is_empty()) {
        return;
    }
    let mut line_starts = vec![0];
    {
        use bstr::ByteSlice;
        line_starts.extend(bytes.find_iter(b"\n").map(|index| index + 1));
    }

    let mut candidate_index =
        kingfisher_scanner::__cli_internals::RuleMatchIndex::new(matches.iter().enumerate().map(
            |(index, finding)| (finding.rule.id(), finding.association_offset_span.start, index),
        ));
    let dependency_counts: Vec<_> = matches
        .iter()
        .map(|finding| {
            finding
                .rule
                .syntax()
                .depends_on_rule
                .iter()
                .flatten()
                .filter(|dependency| !dependency.optional && dependency.within.is_some())
                .count()
        })
        .collect();
    let keep = kingfisher_scanner::__cli_internals::dependency_keep(
        &dependency_counts,
        &mut candidate_index,
        |candidate_index, primary_index, dependency_index| {
            let primary = &matches[primary_index];
            let dependency = primary
                .rule
                .syntax()
                .depends_on_rule
                .iter()
                .flatten()
                .filter(|dependency| !dependency.optional && dependency.within.is_some())
                .nth(dependency_index)
                .expect("required dependency index is valid");
            let within = dependency.within.as_deref().expect("required dependency has a window");
            let window = parse_component_window(within);
            Ok(candidate_index
                .candidates(
                    &dependency.rule_id,
                    window.map_or(0..0, |window| {
                        component_candidate_range_with_window(
                            bytes.len(),
                            &line_starts,
                            primary.association_offset_span,
                            window,
                        )
                    }),
                )
                .find_map(|&(_, index)| {
                    let candidate = &matches[index];
                    (candidate.rule.id() == dependency.rule_id
                        && window.is_some_and(|window| {
                            component_is_within_window(
                                bytes.len(),
                                &line_starts,
                                primary.association_offset_span,
                                candidate.association_offset_span,
                                window,
                            )
                        }))
                    .then_some(index)
                }))
        },
        |candidate_index, index| {
            let finding = &matches[index];
            candidate_index.remove(finding.rule.id(), finding.association_offset_span.start, index);
        },
        &kingfisher_scanner::ScanControl::default(),
    )
    .expect("unlimited scan cannot be cancelled");

    let scopes = if matches
        .iter()
        .any(|m| m.rule.syntax().depends_on_rule.iter().flatten().any(|d| d.verify_candidates))
    {
        candidate_context::scopes(bytes, matches.iter().map(|m| m.matching_input_offset_span.start))
    } else {
        Default::default()
    };
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct ComponentValue {
        secret: String,
        captures: std::collections::BTreeMap<String, String>,
    }
    let mut capture_names = FxHashMap::default();
    let mut component_values = FxHashMap::default();
    let mut component_value = |index: usize, structured: bool| {
        component_values
            .entry((index, structured))
            .or_insert_with(|| {
                let candidate = &matches[index];
                let mut value = ComponentValue {
                    secret: candidate.captures.captures.first().map_or_else(
                        || String::from_utf8_lossy(candidate.matching_input).into_owned(),
                        |capture| capture.raw_value().to_string(),
                    ),
                    captures: Default::default(),
                };
                if !structured {
                    return value;
                }
                let names = capture_names.entry(candidate.rule.id()).or_insert_with(|| {
                    candidate
                        .rule
                        .syntax()
                        .as_anchored_regex()
                        .map(|regex| {
                            regex
                                .capture_names()
                                .flatten()
                                .map(str::to_owned)
                                .collect::<std::collections::BTreeSet<_>>()
                        })
                        .unwrap_or_default()
                });
                value.captures = candidate
                    .captures
                    .captures
                    .iter()
                    .filter_map(|capture| {
                        capture
                            .name
                            .filter(|name| names.contains(*name))
                            .map(|name| (name.to_owned(), capture.raw_value().to_owned()))
                    })
                    .collect();
                value
            })
            .clone()
    };
    let mut global_values =
        FxHashMap::<(&str, bool), std::collections::BTreeSet<ComponentValue>>::default();
    let mut candidates = vec![std::collections::BTreeMap::new(); matches.len()];
    let mut associated = vec![std::collections::BTreeMap::new(); matches.len()];
    let mut associated_components = vec![std::collections::BTreeMap::new(); matches.len()];
    let mut component_candidates = vec![std::collections::BTreeMap::new(); matches.len()];
    let mut ambiguous = vec![std::collections::BTreeMap::new(); matches.len()];
    for (primary_index, primary) in matches.iter().enumerate().filter(|(index, _)| keep[*index]) {
        let structured = matches!(
            primary.rule.syntax().validation,
            Some(crate::rules::Validation::Betterleaks(_))
        ) || matches!(
            primary.rule.syntax().revocation,
            Some(crate::rules::Revocation::Betterleaks(_))
        );
        let supports_candidates =
            primary.rule.syntax().depends_on_rule.iter().flatten().any(|dep| dep.verify_candidates)
                && crate::validation::candidates::supported(primary.rule.syntax());
        for dependency in primary.rule.syntax().depends_on_rule.iter().flatten() {
            let mut values = std::collections::BTreeSet::new();
            let mut ranked = std::collections::BTreeMap::new();
            let try_candidates = supports_candidates
                && crate::validation::candidates::eligible_dependency(
                    primary.rule.syntax(),
                    dependency,
                );
            if !try_candidates
                && dependency
                    .within
                    .as_deref()
                    .is_none_or(|within| within.trim().is_empty() || within.trim() == "0")
            {
                let values =
                    global_values.entry((&dependency.rule_id, structured)).or_insert_with(|| {
                        candidate_index
                            .candidates(&dependency.rule_id, 0..usize::MAX)
                            .filter(|&&(_, index)| keep[index])
                            .map(|&(_, index)| component_value(index, structured))
                            .collect()
                    });
                let variable = dependency.variable.to_uppercase();
                if values.len() > 1 {
                    ambiguous[primary_index].insert(variable, values.len());
                } else if let Some(value) = values.first() {
                    associated[primary_index].insert(variable, value.secret.clone());
                    if structured {
                        associated_components[primary_index].insert(
                            dependency.rule_id.clone(),
                            serde_json::json!({"secret":value.secret,"captures":value.captures}),
                        );
                    }
                }
                continue;
            }
            let family = try_candidates
                .then(|| {
                    candidate_context::assignment_family(bytes, primary.matching_input_offset_span)
                })
                .flatten();
            let window = parse_component_window(dependency.within.as_deref().unwrap_or(""));
            for &(_, index) in candidate_index.candidates(
                &dependency.rule_id,
                window.map_or(0..0, |window| {
                    component_candidate_range_with_window(
                        bytes.len(),
                        &line_starts,
                        primary.association_offset_span,
                        window,
                    )
                }),
            ) {
                let candidate = &matches[index];
                if keep[index]
                    && candidate.rule.id() == dependency.rule_id
                    && window.is_some_and(|window| {
                        component_is_within_window(
                            bytes.len(),
                            &line_starts,
                            primary.association_offset_span,
                            candidate.association_offset_span,
                            window,
                        )
                    })
                {
                    let value = component_value(index, structured);
                    if try_candidates {
                        let matching_name = family.as_ref().is_some_and(|name| {
                            candidate_context::assignment_family(
                                bytes,
                                candidate.matching_input_offset_span,
                            )
                            .as_ref()
                                == Some(name)
                        });
                        let scope = scopes
                            .get(&primary.matching_input_offset_span.start)
                            .copied()
                            .unwrap_or_default();
                        let same_scope = scope != 0
                            && scopes.get(&candidate.matching_input_offset_span.start)
                                == Some(&scope);
                        let distance = primary
                            .matching_input_offset_span
                            .start
                            .abs_diff(candidate.matching_input_offset_span.start);
                        let rank = (!matching_name, !same_scope, distance);
                        ranked
                            .entry(value.clone())
                            .and_modify(|old| *old = std::cmp::min(*old, rank))
                            .or_insert(rank);
                    }
                    values.insert(value);
                }
            }
            let variable = dependency.variable.to_uppercase();
            if values.len() > 1 {
                if try_candidates {
                    let mut ranked: Vec<_> =
                        ranked.into_iter().map(|(value, rank)| (rank, value)).collect();
                    ranked.sort();
                    if !resources.unlimited {
                        ranked.truncate(crate::validation::candidates::MAX_COMBINATIONS);
                    }
                    if structured {
                        let mut snapshots = std::collections::BTreeMap::new();
                        let mut identifiers = Vec::new();
                        for (index, (_, value)) in ranked.into_iter().enumerate() {
                            let identifier = index.to_string();
                            snapshots.insert(
                                identifier.clone(),
                                serde_json::json!({
                                    "rule_id":dependency.rule_id, "secret":value.secret,
                                    "captures":value.captures,
                                }),
                            );
                            identifiers.push(identifier);
                        }
                        component_candidates[primary_index].insert(variable.clone(), snapshots);
                        candidates[primary_index].insert(variable.clone(), identifiers);
                    } else {
                        candidates[primary_index].insert(
                            variable.clone(),
                            ranked.into_iter().map(|(_, value)| value.secret).collect(),
                        );
                    }
                }
                ambiguous[primary_index].insert(variable, values.len());
            } else if let Some(value) = values.into_iter().next() {
                associated[primary_index].insert(variable, value.secret.clone());
                if structured {
                    associated_components[primary_index].insert(
                        dependency.rule_id.clone(),
                        serde_json::json!({"secret":value.secret,"captures":value.captures}),
                    );
                }
            }
        }
    }

    let mut index = 0;
    matches.retain_mut(|finding| {
        finding.dependent_captures.append(&mut associated[index]);
        if !associated_components[index].is_empty() {
            finding.dependent_captures.insert(
                "__BETTERLEAKS_COMPONENTS".into(),
                serde_json::to_string(&associated_components[index])
                    .expect("component strings serialize"),
            );
        }
        if !component_candidates[index].is_empty() {
            finding.dependent_captures.insert(
                "__BETTERLEAKS_COMPONENT_CANDIDATES".into(),
                serde_json::to_string(&component_candidates[index])
                    .expect("component strings serialize"),
            );
        }
        finding.ambiguous_dependencies.append(&mut ambiguous[index]);
        finding.dependency_candidates.append(&mut candidates[index]);
        let retain = keep[index];
        index += 1;
        retain
    });
}

/// Apply parser-based context verification only for HTML and CSS blobs.
///
/// HTML and CSS are the one regime where regex can't easily express
/// "this capture is in a real value position" — attribute values, CSS
/// property values, and nested script/style content need structural
/// understanding. For every other language (and for blobs without a
/// language hint, e.g. logs, binaries), this function is a no-op.
///
/// Self-identifying rules (matched by literal shape — `GHP_`, `AIzaSy`,
/// `xox[pbarose]`, PEM envelopes, Slack webhook URLs, etc.) bypass the
/// gate even in HTML/CSS so plain-prose leaks are still caught.
///
/// The gate is subtractive only when the parser actually runs and rejects
/// a match. If the parser is unavailable (too-large blob, parser error),
/// all matches are kept — never silently dropped.
fn maybe_apply_markup_context_gate<'a, 'hint>(
    rules_db: &RulesDatabase,
    blob: &'a Blob,
    language_hint: impl FnOnce() -> Option<&'hint str>,
    matches: &mut Vec<BlobMatch<'a>>,
    match_rule_indices: &[usize],
) {
    if matches.is_empty() {
        return;
    }
    if !should_attempt_context_verification(blob.len()) {
        return;
    }
    let Some(hint) = language_hint() else {
        return;
    };
    let language = match Language::from_hint(hint) {
        Some(lang @ (Language::Html | Language::Css)) => lang,
        _ => return,
    };

    // Each (rule, value) needs a single confirmation, regardless of how often it
    // occurs. Borrow the input bytes instead of allocating a list of occurrence
    // indices for every distinct value.
    let mut remaining: FxHashMap<usize, FxHashSet<&[u8]>> = FxHashMap::default();
    for (item, &rule_idx) in matches.iter().zip(match_rule_indices) {
        // Markup parsers normalize invalid UTF-8 and cannot verify these bytes.
        if !item.is_base64
            && !rules_db.is_rule_self_identifying(rule_idx)
            && std::str::from_utf8(item.matching_input).is_ok()
        {
            remaining.entry(rule_idx).or_default().insert(item.matching_input);
        }
    }
    if remaining.is_empty() {
        return;
    }

    let verification = parser::stream_context_candidates(blob.bytes(), &language, |text| {
        remaining.retain(|rule_idx, secrets| {
            let Some(rule) = rules_db.get_rule(*rule_idx) else {
                return false;
            };
            let re = &rules_db.anchored_regexes()[*rule_idx];
            for captures in re.captures_iter(text.as_bytes()) {
                let secret =
                    find_secret_capture_with_group(re, &captures, rule.betterleaks_secret_group());
                secrets.remove(secret.as_bytes());
                if secrets.is_empty() {
                    break;
                }
            }
            !secrets.is_empty()
        });
        !remaining.is_empty()
    });

    if let Err(e) = verification {
        debug!("HTML/CSS context verification unavailable: {e}");
        return;
    }

    if remaining.is_empty() {
        return;
    }

    let mut rules = match_rule_indices.iter();
    matches.retain(|item| {
        // Advance even for decoded matches, which can share a value with an
        // unconfirmed raw match but must always bypass markup verification.
        let unconfirmed = rules.next().and_then(|index| remaining.get(index));
        item.is_base64 || !unconfirmed.is_some_and(|values| values.contains(item.matching_input))
    });
    // A large comment block can leave just a few findings. Avoid carrying
    // the entire candidate allocation through the rest of the scan.
    if matches.capacity() >= 1024 && matches.len() < matches.capacity() / 4 {
        matches.shrink_to_fit();
    }
}

// -------------------------------------------------------------------------------------------------
// test
// -------------------------------------------------------------------------------------------------
#[cfg(test)]
mod test {
    use std::{collections::BTreeMap, path::PathBuf};

    // ---------------------------------------------------------------------
    // proptest: raw-match dedup + entropy gate
    // ---------------------------------------------------------------------
    use proptest::prelude::*;

    use super::*;
    use crate::{
        blob::{Blob, BlobIdMap},
        entropy::calculate_shannon_entropy,
        origin::{Origin, OriginSet},
        rules::rule::{
            Confidence, DependsOnRule, HttpRequest, HttpValidation, PatternRequirements,
            RuleSyntax, Validation,
        },
    };

    type TestFinding = (String, Confidence, Option<String>, bool);

    fn scan_test_rules(rules: Vec<Rule>, input: &[u8]) -> Result<Vec<TestFinding>> {
        scan_test_rules_with_base64(rules, input, false)
    }

    fn scan_test_rules_with_base64(
        rules: Vec<Rule>,
        input: &[u8],
        decode_base64: bool,
    ) -> Result<Vec<TestFinding>> {
        let rules_db = RulesDatabase::from_rules(rules)?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let blob = Blob::from_bytes(input.to_vec());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("compatibility.txt")));
        let ScanResult::New(matches) =
            matcher.scan_blob(&blob, &origin, None, false, true, !decode_base64)?
        else {
            panic!("deduplication is disabled");
        };
        Ok(matches
            .iter()
            .map(|finding| {
                (
                    finding.rule.id().to_string(),
                    finding.rule.confidence(),
                    finding.dependent_captures.get("COMPONENT").cloned(),
                    finding.rule.visible(),
                )
            })
            .collect())
    }

    fn scan_owned_test_rules(rules: Vec<Rule>, input: &[u8]) -> Result<Vec<OwnedBlobMatch>> {
        let rules_db = RulesDatabase::from_rules(rules)?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let blob = Blob::from_bytes(input.to_vec());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("components.txt")));
        let ScanResult::New(matches) =
            matcher.scan_blob(&blob, &origin, None, false, true, true)?
        else {
            panic!("deduplication is disabled");
        };
        Ok(matches.into_iter().map(OwnedBlobMatch::from_blob_match).collect())
    }

    #[test]
    fn betterleaks_component_snapshots_preserve_named_captures_and_distinct_identities()
    -> Result<()> {
        let helper = compatibility_rule(
            "custom.helper",
            r"(?P<ClientId>client_[a-z0-9]{8}):(?P<Realm>[a-z]+)",
            Confidence::High,
            None,
            vec![],
            false,
        );
        for within in [None, Some("3L")] {
            for (structured, verify_candidates) in [(true, false), (true, true), (false, false)] {
                let mut syntax = compatibility_rule(
                    "custom.primary",
                    r"(?P<PrimaryKey>PRIMARY_[A-Z0-9]{8})",
                    Confidence::High,
                    None,
                    vec![DependsOnRule {
                        rule_id: "custom.helper".into(),
                        variable: "COMPONENT".into(),
                        within: within.map(str::to_owned),
                        optional: false,
                        verify_candidates,
                    }],
                    true,
                )
                .syntax()
                .clone();
                if structured {
                    syntax.validation = Some(serde_json::from_value(serde_json::json!({
                        "type":"Betterleaks", "content":{
                            "expression":"http.get(\"https://example.invalid/check\").status == 200",
                            "components":{"helper":"COMPONENT"}
                        }
                    }))?);
                }
                let rules = vec![helper.clone(), Rule::new(syntax.clone())];
                let results = scan_owned_test_rules(
                    rules.clone(),
                    b"PRIMARY_ABCDEFGH client_abcd1234:east client_abcd1234:east",
                )?;
                let primary = results.iter().find(|m| m.rule.id() == "custom.primary").unwrap();
                assert!(primary.ambiguous_dependencies.is_empty());
                assert_eq!(primary.dependent_captures["COMPONENT"], "client_abcd1234");
                if structured {
                    let context: serde_json::Value = serde_json::from_str(
                        &primary.dependent_captures["__BETTERLEAKS_COMPONENTS"],
                    )?;
                    assert_eq!(
                        context["custom.helper"]["captures"],
                        serde_json::json!({
                            "ClientId":"client_abcd1234", "Realm":"east"
                        })
                    );
                    let mut globals = liquid::Object::new();
                    crate::validation::populate_betterleaks_globals(primary, &mut globals);
                    assert_eq!(
                        serde_json::to_value(&globals["__BETTERLEAKS_FINDING_CAPTURES"])?,
                        serde_json::json!({"PrimaryKey":"PRIMARY_ABCDEFGH"})
                    );
                    assert!(
                        serde_json::to_value(&globals["__BETTERLEAKS_COMPONENTS"])?.is_object()
                    );
                }
                let results = scan_owned_test_rules(
                    rules,
                    b"PRIMARY_ABCDEFGH client_abcd1234:east client_abcd1234:west",
                )?;
                let primary = results.iter().find(|m| m.rule.id() == "custom.primary").unwrap();
                if structured {
                    assert_eq!(primary.ambiguous_dependencies["COMPONENT"], 2);
                    assert!(!primary.dependent_captures.contains_key("COMPONENT"));
                    if verify_candidates {
                        assert_eq!(primary.dependency_candidates["COMPONENT"].len(), 2);
                        assert!(crate::validation::candidates::ready(primary));
                        let context: serde_json::Value = serde_json::from_str(
                            &primary.dependent_captures["__BETTERLEAKS_COMPONENT_CANDIDATES"],
                        )?;
                        assert_eq!(context["COMPONENT"].as_object().unwrap().len(), 2);
                    }
                } else {
                    assert!(primary.ambiguous_dependencies.is_empty());
                    assert_eq!(primary.dependent_captures["COMPONENT"], "client_abcd1234");
                }
            }
        }
        Ok(())
    }

    fn compatibility_rule(
        id: &str,
        pattern: &str,
        confidence: Confidence,
        filter: Option<crate::rules::BetterleaksExpr>,
        dependencies: Vec<DependsOnRule>,
        visible: bool,
    ) -> Rule {
        Rule::new(RuleSyntax {
            id: id.into(),
            name: id.into(),
            pattern: pattern.into(),
            confidence,
            min_entropy: 0.0,
            visible,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None,
            revocation: None,
            depends_on_rule: dependencies.into_iter().map(Some).collect(),
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: filter,
            betterleaks_secret_group: Some(1),
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        })
    }

    #[test]
    fn only_visible_cross_catalog_matches_compete_at_a_shared_span() -> Result<()> {
        let rule = |id, visible| {
            compatibility_rule(id, r"(demo_[a-z0-9]{16})", Confidence::High, None, vec![], visible)
        };
        let ids = |rules| -> Result<Vec<String>> {
            let mut ids: Vec<_> = scan_test_rules(rules, b"demo_abcd1234efgh5678")?
                .into_iter()
                .map(|(id, ..)| id)
                .collect();
            ids.sort_unstable();
            Ok(ids)
        };
        let first = rule("betterleaks.first", true);
        let second = rule("betterleaks.second", true);
        let hidden = rule("veles.hidden", false);
        let mut other = rule("veles.other", true);
        assert_eq!(
            ids(vec![first.clone(), second, hidden])?,
            ["betterleaks.first", "betterleaks.second", "veles.hidden"]
        );
        assert_eq!(ids(vec![first.clone(), other.clone()])?, ["betterleaks.first"]);
        other.syntax.validation = Some(Validation::Assumed);
        assert_eq!(ids(vec![first, other])?, ["veles.other"]);
        Ok(())
    }

    #[test]
    fn sdk_detection_policy_agrees_with_cli_windows_uri_suppression_and_base64() -> Result<()> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use kingfisher_scanner::{Scanner, context::DetectionOptions};
        let helper = compatibility_rule(
            "acme.helper",
            r"(HELP_[a-z0-9]{8})",
            Confidence::High,
            None,
            vec![],
            false,
        );
        let make_primary = |pattern: &str, within: &str| {
            compatibility_rule(
                "acme.primary",
                pattern,
                Confidence::High,
                None,
                vec![DependsOnRule {
                    rule_id: "acme.helper".into(),
                    variable: "COMPONENT".into(),
                    within: Some(within.into()),
                    optional: false,
                    verify_candidates: false,
                }],
                true,
            )
        };
        let uri = "https://u8q3n:p7v9c2k4m1@api.q7r9v3.net";
        let mut fallback = compatibility_rule(
            "betterleaks.uri-fallback",
            r"(https://[a-z0-9]+:[a-z0-9]+@api\.q7r9v3\.net)",
            Confidence::High,
            None,
            vec![],
            true,
        );
        fallback.syntax.validation = Some(Validation::CredentialUri);
        let specific = compatibility_rule(
            "betterleaks.specific",
            r"SERVICE (https://[a-z0-9]+:[a-z0-9]+@api\.q7r9v3\.net)",
            Confidence::High,
            None,
            vec![],
            true,
        );
        let token = compatibility_rule(
            "acme.token",
            r"(demo_[a-z0-9]{16})",
            Confidence::High,
            None,
            vec![],
            true,
        );
        let double = STANDARD.encode(STANDARD.encode(b"token=demo_abcd1234efgh5678"));
        let cases = vec![
            (
                vec![helper.clone(), make_primary(r"PREFIX_x{48}(PRIMARY_[a-z0-9]{8})", "16C")],
                format!("HELP_efgh5678 PREFIX_{}PRIMARY_abcd1234", "x".repeat(48)).into_bytes(),
            ),
            (
                vec![helper.clone(), make_primary(r"(PRIMARY_[a-z0-9]{8})\n", "1L")],
                b"PRIMARY_abcd1234\nHELP_efgh5678".to_vec(),
            ),
            (
                vec![helper.clone(), make_primary(r"(PRIMARY_[a-z0-9]{8})", "-2L")],
                b"HELP_efgh5678\nPRIMARY_abcd1234".to_vec(),
            ),
            (
                vec![helper, make_primary(r"(PRIMARY_[a-z0-9]{8})", "+2L")],
                b"HELP_efgh5678\nPRIMARY_abcd1234".to_vec(),
            ),
            (vec![fallback.clone(), specific.clone()], format!("SERVICE {uri}").into_bytes()),
            (vec![fallback, specific], STANDARD.encode(format!("SERVICE {uri}")).into_bytes()),
            (vec![token.clone()], double.into_bytes()),
            (
                vec![token.clone()],
                STANDARD.encode(b"demo_abcd1234efgh5678 demo_abcd1234efgh5678").into_bytes(),
            ),
            (
                vec![token.clone()],
                STANDARD
                    .encode(format!(
                        "{} {}",
                        STANDARD.encode("token=demo_abcd1234efgh5678"),
                        STANDARD.encode("token=demo_1234abcd5678efgh"),
                    ))
                    .into_bytes(),
            ),
            (
                vec![token],
                STANDARD
                    .encode(format!(
                        "{} {}",
                        STANDARD.encode("token=demo_abcd1234efgh5678"),
                        STANDARD.encode("token=demo_abcd1234efgh5678"),
                    ))
                    .into_bytes(),
            ),
            (
                vec![compatibility_rule(
                    "acme.hex",
                    r"([0-9a-f]{32})",
                    Confidence::High,
                    None,
                    vec![],
                    true,
                )],
                (0..5001)
                    .scan(0x739b_u64, |state, _| {
                        *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                        Some(b"0123456789abcdef"[(*state >> 60) as usize])
                    })
                    .collect(),
            ),
        ];
        for (rules, input) in cases {
            let rules_db = Arc::new(RulesDatabase::from_rules(rules)?);
            let seen = BlobIdMap::new();
            let pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
            let mut matcher =
                Matcher::new(&rules_db, pool, &seen, None, false, None, &[], false, true)?;
            let blob = Blob::from_bytes(input);
            let origin = OriginSet::from(Origin::from_file(PathBuf::from("parity.txt")));
            let ScanResult::New(matches) =
                matcher.scan_blob(&blob, &origin, None, false, true, false)?
            else {
                panic!("dedup disabled")
            };
            let mut cli: Vec<_> = matches
                .iter()
                .map(|m| {
                    (
                        m.rule.id().to_owned(),
                        m.captures.captures.first().unwrap().raw_value().to_owned(),
                        m.is_base64,
                        (!m.is_base64).then_some((
                            m.matching_input_offset_span.start,
                            m.matching_input_offset_span.end,
                        )),
                    )
                })
                .collect();
            let scanner = Scanner::new(Arc::clone(&rules_db));
            let options = DetectionOptions { markup_context: false, ..Default::default() };
            let mut sdk: Vec<_> = scanner
                .scan_blob_at_path_with_options(&blob, "parity.txt", &options)?
                .into_iter()
                .map(|f| {
                    let span = (!f.is_base64_encoded)
                        .then_some((f.location.start_offset, f.location.end_offset));
                    (f.rule_id, f.secret, f.is_base64_encoded, span)
                })
                .collect();
            cli.sort();
            sdk.sort();
            assert_eq!(sdk, cli, "input length {}", blob.len());
        }
        Ok(())
    }

    fn set_confidence_filter(confidence: &str) -> crate::rules::BetterleaksExpr {
        crate::rules::BetterleaksExpr::Sequence {
            nodes: vec![
                crate::rules::BetterleaksExpr::Call {
                    callee: Box::new(crate::rules::BetterleaksExpr::Identifier {
                        value: "setConfidence".into(),
                    }),
                    arguments: vec![crate::rules::BetterleaksExpr::String {
                        value: confidence.into(),
                    }],
                },
                crate::rules::BetterleaksExpr::Bool { value: false },
            ],
        }
    }

    #[test]
    fn legacy_confidence_calls_cannot_promote_or_demote_raw_or_decoded_findings() -> Result<()> {
        let mut promoted = compatibility_rule(
            "betterleaks.promoted",
            r"(PROMOTE_[A-Z0-9]{12})",
            Confidence::Low,
            Some(set_confidence_filter("high")),
            vec![],
            true,
        );
        promoted.set_runtime_confidence_filter(Confidence::Medium, false);
        let mut demoted = compatibility_rule(
            "betterleaks.demoted",
            r"(DEMOTE_[A-Z0-9]{12})",
            Confidence::High,
            Some(set_confidence_filter("low")),
            vec![],
            true,
        );
        demoted.set_runtime_confidence_filter(Confidence::Medium, false);

        use base64::{Engine, engine::general_purpose::STANDARD};
        let input = b"PROMOTE_123456ABCDEF DEMOTE_123456ABCDEF";
        let encoded = STANDARD.encode(input);
        assert!(!get_base64_strings(encoded.as_bytes()).is_empty());
        for bytes in [input.as_slice(), encoded.as_bytes()] {
            let findings =
                scan_test_rules_with_base64(vec![promoted.clone(), demoted.clone()], bytes, true)?;
            assert_eq!(
                findings,
                [("betterleaks.demoted".to_string(), Confidence::High, None, true)]
            );
        }
        Ok(())
    }

    #[test]
    fn static_confidence_findings_share_the_original_rule() -> Result<()> {
        let mut rule = compatibility_rule(
            "custom.static-confidence",
            r"(TOKEN_[A-Z0-9]{12})",
            Confidence::High,
            Some(set_confidence_filter("low")),
            vec![],
            true,
        );
        rule.set_runtime_confidence_filter(Confidence::Medium, false);
        let findings = scan_owned_test_rules(vec![rule], b"TOKEN_123456ABCDEF TOKEN_ABCDEF123456")?;
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|finding| finding.rule.confidence() == Confidence::High));
        assert!(Arc::ptr_eq(&findings[0].rule, &findings[1].rule));
        Ok(())
    }

    #[test]
    fn below_threshold_helpers_stay_hidden_and_available_for_association() -> Result<()> {
        let mut helper = compatibility_rule(
            "custom.helper",
            r"(HELPER_[A-Z0-9]{12})",
            Confidence::Low,
            Some(set_confidence_filter("high")),
            vec![],
            true,
        );
        helper.set_runtime_confidence_filter(Confidence::High, true);
        let mut primary = compatibility_rule(
            "custom.primary",
            r"(PRIMARY_[A-Z0-9]{12})",
            Confidence::High,
            Some(set_confidence_filter("low")),
            vec![DependsOnRule {
                rule_id: "custom.helper".into(),
                verify_candidates: false,
                variable: "COMPONENT".into(),
                optional: false,
                within: Some("1L".into()),
            }],
            true,
        );
        primary.set_runtime_confidence_filter(Confidence::High, false);
        let input = b"HELPER_123456ABCDEF PRIMARY_123456ABCDEF HELPER_123456ABCDEF";
        let findings = scan_owned_test_rules(vec![helper, primary], input)?;
        let helpers: Vec<_> =
            findings.iter().filter(|finding| finding.rule.id() == "custom.helper").collect();
        assert_eq!(helpers.len(), 2);
        assert!(helpers.iter().all(|finding| {
            !finding.rule.visible() && finding.rule.confidence() == Confidence::Low
        }));
        assert!(Arc::ptr_eq(&helpers[0].rule, &helpers[1].rule));
        let primary =
            findings.iter().find(|finding| finding.rule.id() == "custom.primary").unwrap();
        assert_eq!(primary.rule.confidence(), Confidence::High);
        assert!(primary.rule.visible());
        assert!(primary.dependent_captures.contains_key("COMPONENT"));
        Ok(())
    }

    #[test]
    fn specificity_suppression_reuses_hidden_component_rules() -> Result<()> {
        let helper = compatibility_rule(
            "custom.component",
            r"(TOKEN_[A-Z0-9]{12})",
            Confidence::Medium,
            None,
            vec![],
            true,
        );
        let primary = compatibility_rule(
            "custom.primary",
            r"(PRIMARY_[A-Z0-9]{12})",
            Confidence::High,
            None,
            vec![DependsOnRule {
                rule_id: "custom.component".into(),
                verify_candidates: false,
                variable: "COMPONENT".into(),
                optional: false,
                within: Some("1L".into()),
            }],
            true,
        );
        let mut specific = compatibility_rule(
            "custom.specific",
            r"(WRAP_TOKEN_[A-Z0-9]{12})",
            Confidence::High,
            None,
            vec![],
            true,
        );
        specific.syntax.specificity = 10;
        let findings = scan_owned_test_rules(
            vec![helper, primary, specific],
            b"PRIMARY_123456ABCDEF WRAP_TOKEN_123456ABCDEF WRAP_TOKEN_ABCDEF123456",
        )?;
        let helpers: Vec<_> =
            findings.iter().filter(|finding| finding.rule.id() == "custom.component").collect();
        assert_eq!(helpers.len(), 2);
        assert!(helpers.iter().all(|finding| {
            !finding.rule.visible() && finding.rule.confidence() == Confidence::Medium
        }));
        assert!(Arc::ptr_eq(&helpers[0].rule, &helpers[1].rule));
        assert!(
            findings
                .iter()
                .any(|finding| { finding.rule.id() == "custom.primary" && finding.rule.visible() })
        );
        Ok(())
    }

    #[test]
    fn secret_prefix_preserves_line_context_and_captures_for_raw_and_base64() -> Result<()> {
        use crate::rules::BetterleaksExpr as Expr;
        use base64::{Engine, engine::general_purpose::STANDARD};
        use kingfisher_rules::betterleaks_filter::BetterleaksFilterPrefix;

        let contains = |field: &str, term: &str| Expr::Call {
            callee: Box::new(Expr::Identifier { value: "containsAny".into() }),
            arguments: vec![
                Expr::Member {
                    node: Box::new(Expr::Identifier { value: "finding".into() }),
                    property: Box::new(Expr::String { value: field.into() }),
                    optional: false,
                    method: false,
                },
                Expr::Array { nodes: vec![Expr::String { value: term.into() }] },
            ],
        };
        let rule = compatibility_rule(
            "acme.prefix-context",
            r"(?P<secret>token_[a-z]+)",
            Confidence::Medium,
            Some(Expr::Binary {
                operator: "||".into(),
                left: Box::new(contains("secret", "discard")),
                right: Box::new(contains("line", "BLOCK")),
            }),
            vec![],
            true,
        );
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let expression = rules_db.rules()[0].betterleaks_filter().unwrap();
        assert!(matches!(
            rules_db.evaluate_betterleaks_filter_prefix(expression, "token_discard")?,
            Some(BetterleaksFilterPrefix::Complete(outcome)) if outcome.discard
        ));
        assert!(matches!(
            rules_db.evaluate_betterleaks_filter_prefix(expression, "token_keepme")?,
            Some(BetterleaksFilterPrefix::Remainder(_))
        ));

        let raw = b"\xff token_discard\r\nBLOCK token_ignoreme\r\nSAFE token_keepme\r\n";
        // Base64 discovery intentionally accepts ASCII decoded buffers only.
        let encoded = STANDARD.encode(&raw[1..]);
        for (input, decoded) in [(raw.as_slice(), false), (encoded.as_bytes(), true)] {
            let seen = BlobIdMap::new();
            let scanner_pool =
                Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
            let mut matcher =
                Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
            let blob = Blob::from_bytes(input.to_vec());
            let origin = OriginSet::from(Origin::from_file(PathBuf::from("prefix-context.txt")));
            let ScanResult::New(found) =
                matcher.scan_blob(&blob, &origin, None, false, true, !decoded)?
            else {
                panic!("deduplication is disabled");
            };
            assert_eq!(found.len(), 1, "decoded={decoded}");
            let finding = &found[0];
            assert_eq!(finding.rule.confidence(), Confidence::Medium);
            assert_eq!(finding.is_base64, decoded);
            let captures: Vec<_> = finding
                .captures
                .captures
                .iter()
                .map(|capture| (capture.name, capture.match_number, capture.raw_value()))
                .collect();
            assert_eq!(
                captures,
                [(Some("TOKEN"), 1, "token_keepme"), (Some("secret"), 1, "token_keepme"),]
            );
        }
        Ok(())
    }

    #[test]
    fn dense_line_filters_preserve_secret_results_for_raw_and_decoded_bytes() -> Result<()> {
        use crate::rules::BetterleaksExpr as Expr;
        use base64::{Engine, engine::general_purpose::STANDARD};

        let filter = |field: &str, pattern: &str| Expr::Call {
            callee: Box::new(Expr::Identifier { value: "matchesAny".into() }),
            arguments: vec![
                Expr::Member {
                    node: Box::new(Expr::Identifier { value: "finding".into() }),
                    property: Box::new(Expr::String { value: field.into() }),
                    optional: false,
                    method: false,
                },
                Expr::Array { nodes: vec![Expr::String { value: pattern.into() }] },
            ],
        };
        let rule = compatibility_rule(
            "acme.filtered",
            r"(demo_[a-z0-9]{16})",
            Confidence::High,
            Some(Expr::Binary {
                operator: "||".into(),
                left: Box::new(filter("line", "IGNORE-LINE")),
                right: Box::new(filter("secret", "^demo_a9c300000020f7d2$")),
            }),
            vec![],
            true,
        );
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let secrets: Vec<_> = (0..128).map(|index| format!("demo_a9c3{index:08x}f7d2")).collect();
        let mut bytes = b"\xff ".to_vec();
        bytes.extend(secrets[..64].join(" ").as_bytes());
        bytes.extend(b"\r\n\xff IGNORE-LINE ");
        bytes.extend(secrets[64..].join(" ").as_bytes());
        // The Base64 pass intentionally accepts only ASCII decoded payloads.
        let decoded: Vec<_> =
            bytes.iter().map(|&byte| if byte.is_ascii() { byte } else { b' ' }).collect();

        for (input, base64) in [(bytes, false), (STANDARD.encode(decoded).into_bytes(), true)] {
            let seen = BlobIdMap::new();
            let scanner_pool =
                Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
            let mut matcher =
                Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
            let blob = Blob::from_bytes(input);
            let origin = OriginSet::from(Origin::from_file(PathBuf::from("dense.txt")));
            let ScanResult::New(found) =
                matcher.scan_blob(&blob, &origin, None, false, true, false)?
            else {
                panic!("deduplication is disabled");
            };
            let mut values: Vec<_> = found
                .iter()
                .map(|finding| {
                    assert_eq!(finding.is_base64, base64);
                    finding.captures.captures.first().unwrap().raw_value().to_owned()
                })
                .collect();
            values.sort();
            let expected: Vec<_> = secrets[..64]
                .iter()
                .filter(|secret| *secret != "demo_a9c300000020f7d2")
                .cloned()
                .collect();
            assert_eq!(values, expected, "base64={base64}");
        }
        Ok(())
    }

    #[test]
    fn required_betterleaks_components_enforce_line_and_byte_windows() -> Result<()> {
        let helper = compatibility_rule(
            "betterleaks.component",
            r"(COMP_[A-Z0-9]{8})",
            Confidence::Medium,
            None,
            vec![],
            false,
        );
        let primary = compatibility_rule(
            "betterleaks.primary",
            r"(PRIMARY_[A-Z0-9]{8})",
            Confidence::High,
            None,
            vec![DependsOnRule {
                rule_id: "betterleaks.component".into(),
                verify_candidates: false,
                variable: "COMPONENT".into(),
                optional: false,
                within: Some("5L".into()),
            }],
            true,
        );

        let near = scan_test_rules(
            vec![helper.clone(), primary.clone()],
            b"COMP_FAR00000\none\ntwo\nthree\nfour\nPRIMARY_ABCDEFGH\nCOMP_NEAR0000",
        )?;
        assert!(near.iter().any(|(id, _, associated, _)| {
            id == "betterleaks.primary" && associated.as_deref() == Some("COMP_NEAR0000")
        }));
        assert!(
            near.iter().any(|(id, _, _, visible)| { id == "betterleaks.component" && !visible })
        );

        let far = scan_test_rules(
            vec![helper.clone(), primary],
            b"COMP_12345678\none\ntwo\nthree\nfour\nPRIMARY_ABCDEFGH",
        )?;
        assert!(!far.iter().any(|(id, _, _, _)| id == "betterleaks.primary"));

        let byte_primary = compatibility_rule(
            "betterleaks.byte-primary",
            r"(BYTEPRIMARY_[A-Z0-9]{8})",
            Confidence::High,
            None,
            vec![DependsOnRule {
                rule_id: "betterleaks.component".into(),
                verify_candidates: false,
                variable: "COMPONENT".into(),
                optional: false,
                within: Some("8C".into()),
            }],
            true,
        );
        let near = scan_test_rules(
            vec![helper.clone(), byte_primary.clone()],
            b"BYTEPRIMARY_ABCDEFGH COMP_12345678",
        )?;
        assert!(near.iter().any(|(id, _, associated, _)| {
            id == "betterleaks.byte-primary" && associated.as_deref() == Some("COMP_12345678")
        }));
        let far = scan_test_rules(
            vec![helper, byte_primary],
            b"BYTEPRIMARY_ABCDEFGH -------- COMP_12345678",
        )?;
        assert!(!far.iter().any(|(id, _, _, _)| id == "betterleaks.byte-primary"));
        Ok(())
    }

    #[test]
    fn dense_component_windows_and_global_values_preserve_association() -> Result<()> {
        for within in
            [Some("1L"), Some("+1L"), Some("-1L"), Some("16C"), Some("1L,16C"), Some("0"), None]
        {
            let helper = compatibility_rule(
                "acme.helper",
                r"(HELP_[a-z0-9]{8})",
                Confidence::High,
                None,
                vec![],
                false,
            );
            let primary = compatibility_rule(
                "acme.primary",
                r"(PRIMARY_[a-z0-9]{8})",
                Confidence::High,
                None,
                vec![DependsOnRule {
                    rule_id: "acme.helper".into(),
                    variable: "COMPONENT".into(),
                    within: within.map(str::to_owned),
                    optional: false,
                    verify_candidates: false,
                }],
                true,
            );
            let input = "PRIMARY_abcd1234 HELP_efgh5678\n".repeat(2500);
            let findings = scan_test_rules(vec![primary, helper], input.as_bytes())?;
            assert_eq!(findings.len(), 5000, "{within:?}");
            assert!(
                findings
                    .iter()
                    .filter(|(id, _, _, _)| id == "acme.primary")
                    .all(|(_, _, value, _)| value.as_deref() == Some("HELP_efgh5678")),
                "{within:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn component_candidate_ranges_cover_exact_window_semantics() {
        let bytes = b"first\nsecond\nthird\nfourth\n";
        let lines = [0, 6, 13, 19, 26];
        for within in ["", "0", "1L", "2L", "+2L", "-2L", "2C", "+3C", "1L,2C", "2L,3C", "invalid"]
        {
            for start in 0..bytes.len() {
                let primary = OffsetSpan { start, end: (start + 4).min(bytes.len()) };
                let range = component_candidate_range(bytes.len(), &lines, primary, Some(within));
                for candidate in 0..=bytes.len() {
                    let component = OffsetSpan { start: candidate, end: candidate };
                    if component_is_within(bytes, &lines, primary, component, within) {
                        assert!(range.contains(&candidate), "{within} {primary:?} {candidate}");
                    }
                }
            }
        }
    }

    #[test]
    fn aws_access_key_is_retained_when_used_by_a_session_token() -> Result<()> {
        let access_key = compatibility_rule(
            "betterleaks.aws-access-token",
            r"(ASIA[A-Z0-9]{16})",
            Confidence::High,
            None,
            vec![],
            true,
        );
        let secret_key = compatibility_rule(
            "betterleaks.aws-secret-access-key",
            r"(SECRET_[A-Z0-9]{8})",
            Confidence::High,
            None,
            vec![],
            false,
        );
        let session_token = compatibility_rule(
            "betterleaks.aws-session-token",
            r"(AWS_SESSION_TOKEN=[A-Za-z0-9]{16})",
            Confidence::Medium,
            None,
            vec![
                DependsOnRule {
                    rule_id: "betterleaks.aws-access-token".into(),
                    verify_candidates: false,
                    variable: "AKID".into(),
                    optional: false,
                    within: Some("5L".into()),
                },
                DependsOnRule {
                    rule_id: "betterleaks.aws-secret-access-key".into(),
                    verify_candidates: false,
                    variable: "AWS_SECRET_ACCESS_KEY".into(),
                    optional: false,
                    within: Some("5L".into()),
                },
            ],
            true,
        );

        let temporary = scan_test_rules(
            vec![access_key.clone(), secret_key, session_token.clone()],
            b"AWS_ACCESS_KEY_ID=ASIA4XXC3LMYUK5SL77P\nAWS_SECRET_ACCESS_KEY=SECRET_A1B2C3D4\nAWS_SESSION_TOKEN=Ab9xQ7mN2kLp4RsT",
        )?;
        assert_eq!(
            temporary.iter().filter(|(id, ..)| id == "betterleaks.aws-access-token").count(),
            1,
            "temporary findings: {temporary:?}"
        );
        assert!(
            temporary
                .iter()
                .any(|(id, _, _, visible)| { id == "betterleaks.aws-session-token" && *visible }),
            "temporary findings: {temporary:?}"
        );

        let static_key =
            scan_test_rules(vec![access_key], b"AWS_ACCESS_KEY_ID=ASIA4XXC3LMYUK5SL77P")?;
        assert!(
            static_key
                .iter()
                .any(|(id, _, _, visible)| { id == "betterleaks.aws-access-token" && *visible })
        );
        Ok(())
    }

    #[test]
    fn old_yaml_dependency_without_within_does_not_suppress_primary() -> Result<()> {
        let primary = compatibility_rule(
            "custom.legacy-primary",
            r"(LEGACY_[A-Z0-9]{8})",
            Confidence::High,
            None,
            vec![DependsOnRule {
                rule_id: "custom.missing".into(),
                verify_candidates: false,
                variable: "COMPONENT".into(),
                optional: false,
                within: None,
            }],
            true,
        );
        let findings = scan_test_rules(vec![primary], b"LEGACY_12345678")?;
        assert_eq!(findings.len(), 1);
        Ok(())
    }

    proptest! {
        #[test]
        fn prop_no_dupes_and_entropy(
            // random ASCII up to 300 bytes
            mut noise in proptest::collection::vec(any::<u8>().prop_filter("ascii", |b| b.is_ascii()), 0..300),
            // 0-4 random insertion points
            inserts in proptest::collection::vec(0usize..300, 0..5)
        ) {
            // Constant high-entropy secret token that matches the rule below
            const TOKEN: &[u8] = b"secret_abcd1234";

            // Splice the token at the requested offsets
            for &idx in &inserts {
                let pos = idx.min(noise.len());
                noise.splice(pos..pos, TOKEN.iter().copied());
            }

            // ── build a single test rule ──────────────────────────────────
            use crate::rules::rule::{RuleSyntax, Validation, Confidence};

            let rule = Rule::new(RuleSyntax {
                id: "prop.secret".into(),
                name: "prop secret".into(),
                pattern: "secret_[a-z]{4}[0-9]{4}".into(),
                confidence: Confidence::Low,
                min_entropy: 3.0,
                visible: true,
                examples: vec![],
                negative_examples: vec![],
                references: vec![],
                validation: None::<Validation>,          // no HTTP validation needed
                revocation: None,
                depends_on_rule: vec![],
                pattern_requirements: None,
                tls_mode: None,
                path: None,
                betterleaks_filter: None,
                betterleaks_secret_group: None,
                specificity: 0,                tags: Vec::new(), keywords: Vec::new(),                betterleaks_path_only: false,
                authoritative: true,
                vectorscan_compatible: true,
                fallbacks: Vec::new(),
            });

            let rules_db  = RulesDatabase::from_rules(vec![rule]).unwrap();
            let seen      = BlobIdMap::new();
            let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
            let mut m     = Matcher::new(
                &rules_db,
                scanner_pool,
                &seen,
                None,
                false,
                None,
                &[],
                false,
                true,
            )
            .unwrap();

            // ── run the scan ──────────────────────────────────────────────
            m.scan_bytes_raw(&noise, "buf").unwrap();

            // ── property 1: dedup – each (rule,end) is unique ──────

            let mut coords = FxHashSet::default();
            for RawMatch{rule_id, end_idx} in &m.raw_matches_scratch {
                assert!(
                    coords.insert((*rule_id, *end_idx)),
                    "duplicate raw-match detected for coords ({rule_id},{end_idx})"
                );

                // ── property 2: entropy gate held ────────────────────────
                // This fixed-width test pattern lets us recover its start from the end.
                let end = *end_idx as usize;
                let slice = &noise[end - TOKEN.len() .. end];
                let ent   = calculate_shannon_entropy(slice);
                assert!(ent > 3.0, "entropy {ent} ≤ min_entropy, gate failed");
            }
        }
    }

    #[test]
    pub fn test_simple() -> Result<()> {
        let rules = vec![Rule::new(RuleSyntax {
            id: "test.1".to_string(),
            name: "test".to_string(),
            pattern: "test".to_string(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 1.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: Some(Validation::Http(HttpValidation {
                auth: None,
                request: HttpRequest {
                    method: "GET".to_string(),
                    url: "https://example.com".to_string(),
                    fallback_urls: Vec::new(),
                    headers: BTreeMap::new(),
                    body: None,
                    response_matcher: Some(vec![]),
                    multipart: None,
                    response_is_html: false,
                },
                multipart: None,
            })),
            revocation: None,
            depends_on_rule: vec![
                Some(DependsOnRule {
                    rule_id: "d8f3c34b-015f-4cd6-b411-b1366493104c".to_string(),
                    verify_candidates: false,
                    variable: "email".to_string(),
                    optional: false,
                    within: None,
                }),
                Some(DependsOnRule {
                    rule_id: "8910f364-7718-4a27-a435-d2da13e6ba9e".to_string(),
                    verify_candidates: false,
                    variable: "domain".to_string(),
                    optional: false,
                    within: None,
                }),
            ],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        })];
        let rules_db = RulesDatabase::from_rules(rules)?;
        let input = "some test data for vectorscan";
        let seen_blobs: BlobIdMap<bool> = BlobIdMap::new();
        let enable_rule_profiling = true;
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher = Matcher::new(
            &rules_db,
            scanner_pool,
            &seen_blobs,
            None,
            enable_rule_profiling,
            None, // Pass the shared profiler
            &[],
            false,
            true,
        )?;
        matcher.scan_bytes_raw(input.as_bytes(), "fname")?;
        assert_eq!(matcher.raw_matches_scratch, vec![RawMatch { rule_id: 0, end_idx: 9 },]);
        Ok(())
    }

    #[test]
    fn test_pattern_requirements_ignore_if_contains_filters_matches() -> Result<()> {
        let rules = vec![Rule::new(RuleSyntax {
            id: "test.exclude".to_string(),
            name: "exclude words".to_string(),
            pattern: "(?P<token>prefix[A-Za-z]+)".to_string(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: Some(PatternRequirements {
                min_digits: None,
                min_uppercase: None,
                min_lowercase: None,
                min_special_chars: None,
                special_chars: None,
                ignore_if_contains: Some(vec!["TEST".to_string()]),
                checksum: None,
            }),
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        })];

        let rules_db = RulesDatabase::from_rules(rules)?;
        let input = b"prefixgood prefixtest";
        let seen_blobs: BlobIdMap<bool> = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher = Matcher::new(
            &rules_db,
            scanner_pool,
            &seen_blobs,
            None,
            false,
            None,
            &[],
            false,
            true,
        )?;

        let blob = Blob::from_bytes(input.to_vec());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("exclude.txt")));

        let matches = match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => matches,
            ScanResult::SeenWithMatches(_) => {
                panic!(
                    "unexpected scan result: blob should not be considered previously seen with matches"
                )
            }
            ScanResult::SeenSansMatches => {
                panic!(
                    "unexpected scan result: blob should not be considered previously seen without matches"
                )
            }
        };

        assert_eq!(matches.len(), 1, "ignore_if_contains should drop filtered matches");
        assert_eq!(
            matches[0].matching_input, b"prefixgood",
            "remaining match should be the non-excluded token",
        );

        Ok(())
    }

    #[test]
    fn test_pattern_requirements_ignore_if_contains_can_be_disabled_in_matcher() -> Result<()> {
        let rules = vec![Rule::new(RuleSyntax {
            id: "test.exclude".to_string(),
            name: "exclude words".to_string(),
            pattern: "(?P<token>prefix[A-Za-z]+)".to_string(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: Some(PatternRequirements {
                min_digits: None,
                min_uppercase: None,
                min_lowercase: None,
                min_special_chars: None,
                special_chars: None,
                ignore_if_contains: Some(vec!["TEST".to_string()]),
                checksum: None,
            }),
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        })];

        let rules_db = RulesDatabase::from_rules(rules)?;
        let input = b"prefixgood prefixtest";
        let seen_blobs: BlobIdMap<bool> = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher = Matcher::new(
            &rules_db,
            scanner_pool,
            &seen_blobs,
            None,
            false,
            None,
            &[],
            false,
            false,
        )?;

        let blob = Blob::from_bytes(input.to_vec());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("exclude-disabled.txt")));

        let matches = match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => matches,
            ScanResult::SeenWithMatches(_) => {
                panic!(
                    "unexpected scan result: blob should not be considered previously seen with matches"
                )
            }
            ScanResult::SeenSansMatches => {
                panic!(
                    "unexpected scan result: blob should not be considered previously seen without matches"
                )
            }
        };

        assert_eq!(matches.len(), 2, "disabling ignore_if_contains should keep all matches");
        Ok(())
    }

    // ---------------------------------------------------------------------
    // additional deterministic unit-tests
    // ---------------------------------------------------------------------

    #[test]
    fn betterleaks_path_rules_receive_the_complete_source_path() -> Result<()> {
        let rule = Rule::new(RuleSyntax {
            id: "custom.path-aware".into(),
            name: "path-aware test".into(),
            pattern: r"(secret_[a-z0-9]{8})".into(),
            path: Some(r"(?:^|/)src/nested/config\.txt$".into()),
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
            confidence: Confidence::High,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
        });
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen_blobs = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher = Matcher::new(
            &rules_db,
            scanner_pool,
            &seen_blobs,
            None,
            false,
            None,
            &[],
            false,
            true,
        )?;
        let blob = Blob::from_bytes(b"secret_abcd1234\n".repeat(1000));
        for (path, expected) in [
            ("other/config.txt", 0),
            ("src/nested/config.txt", 1000),
            ("other/config.txt", 0),
            ("src/nested/config.txt", 1000),
        ] {
            let origin = OriginSet::from(Origin::from_file(PathBuf::from(path)));
            let ScanResult::New(matches) =
                matcher.scan_blob(&blob, &origin, None, false, true, true)?
            else {
                panic!("deduplication is disabled");
            };
            assert_eq!(matches.len(), expected, "{path}");
        }
        Ok(())
    }

    #[test]
    fn betterleaks_source_prefilter_only_gates_betterleaks_rules() -> Result<()> {
        let prefilter = crate::defaults::get_builtin_rules(None)?.betterleaks_prefilter;
        let rule = |id: &str, pattern: &str| {
            Rule::new(RuleSyntax {
                id: id.into(),
                name: format!("Rule {id}"),
                pattern: pattern.into(),
                path: None,
                betterleaks_filter: None,
                betterleaks_secret_group: None,
                specificity: 0,
                tags: Vec::new(),
                betterleaks_path_only: false,
                keywords: Vec::new(),
                authoritative: true,
                vectorscan_compatible: true,
                fallbacks: Vec::new(),
                confidence: Confidence::High,
                min_entropy: 0.0,
                visible: true,
                examples: vec![],
                negative_examples: vec![],
                references: vec![],
                validation: None,
                revocation: None,
                depends_on_rule: vec![],
                pattern_requirements: None,
                tls_mode: None,
            })
        };
        let rules_db = RulesDatabase::from_rules_with_betterleaks_prefilter(
            vec![
                rule("betterleaks.path-prefilter-test", r"(betterleaks_[A-Za-z0-9]{16})"),
                rule("custom.path-prefilter-test", r"(toml_[A-Za-z0-9]{16})"),
                rule("private.path-prefilter-test", r"(yaml_[A-Za-z0-9]{16})"),
                rule("veles.test/pathprefilter", r"(veles_[A-Za-z0-9]{16})"),
            ],
            prefilter,
        )?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let blob = Blob::from_bytes(
            b"betterleaks_Q7mZ2pL9xR4vN8kT\ntoml_Q7mZ2pL9xR4vN8kT\n\
yaml_Q7mZ2pL9xR4vN8kT\nveles_Q7mZ2pL9xR4vN8kT"
                .to_vec(),
        );

        let source = OriginSet::from(Origin::from_file(PathBuf::from("src/config.rs")));
        let ScanResult::New(source_matches) =
            matcher.scan_blob(&blob, &source, None, false, true, true)?
        else {
            panic!("fresh blob should return a new scan result");
        };
        assert_eq!(source_matches.len(), 4);

        let excluded =
            OriginSet::from(Origin::from_file(PathBuf::from("node_modules/package/README.md")));
        let ScanResult::New(excluded_matches) =
            matcher.scan_blob(&blob, &excluded, None, false, true, true)?
        else {
            panic!("deduplication is disabled");
        };
        let mut excluded_ids =
            excluded_matches.iter().map(|item| item.rule.id()).collect::<Vec<_>>();
        excluded_ids.sort_unstable();
        assert_eq!(
            excluded_ids,
            vec![
                "custom.path-prefilter-test",
                "private.path-prefilter-test",
                "veles.test/pathprefilter",
            ]
        );
        Ok(())
    }

    #[test]
    fn betterleaks_source_attributes_reach_prefilters_and_raw_and_decoded_finding_filters()
    -> Result<()> {
        use crate::rules::BetterleaksExpr as Expr;
        use base64::{Engine, engine::general_purpose::STANDARD};
        let attribute_eq = |key: &str, value: &str| Expr::Binary {
            operator: "==".into(),
            left: Box::new(Expr::Member {
                node: Box::new(Expr::Identifier { value: "attributes".into() }),
                property: Box::new(Expr::String { value: key.into() }),
                optional: false,
                method: false,
            }),
            right: Box::new(Expr::String { value: value.into() }),
        };
        let rule = compatibility_rule(
            "betterleaks.metadata",
            r"(demo_[a-z0-9]{16})",
            Confidence::High,
            Some(attribute_eq("git.message", "ignore finding")),
            vec![],
            true,
        );
        let rules_db = RulesDatabase::from_rules_with_betterleaks_prefilter(
            vec![rule],
            Some(attribute_eq("git.author_email", "skip@example.com")),
        )?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let source = |author: &str, message: &str| {
            Origin::from_extended(serde_json::json!({
                "path":"src/config.txt", "attributes":{"git.author_email":author,"git.message":message}
            }))
        };
        let raw = b"configuration: demo_abcd1234efgh5678 # source metadata fixture";
        for input in [raw.to_vec(), STANDARD.encode(raw).into_bytes()] {
            let blob = Blob::from_bytes(input);
            for (origins, expected) in [
                (OriginSet::single(source("skip@example.com", "keep")), 0),
                (OriginSet::single(source("human@example.com", "ignore finding")), 0),
                (OriginSet::single(source("human@example.com", "keep")), 1),
                (
                    OriginSet::new(
                        source("skip@example.com", "ignore finding"),
                        vec![source("human@example.com", "keep")],
                    ),
                    1,
                ),
            ] {
                let ScanResult::New(matches) =
                    matcher.scan_blob(&blob, &origins, None, false, true, false)?
                else {
                    panic!("deduplication is disabled");
                };
                assert_eq!(matches.len(), expected);
            }
        }
        Ok(())
    }

    /// `get_base64_strings` should recognise a well-formed token, decode it,
    /// and report correct byte-offsets.
    #[test]
    fn test_get_base64_strings_basic() {
        let base64_payload = b"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        let mut raw = b"foo ".to_vec();
        raw.extend_from_slice(base64_payload);
        raw.extend_from_slice(b" bar");
        // decodes to "0123456789abcdef0123456789abcdef"
        let hits = get_base64_strings(&raw);
        assert_eq!(hits.len(), 1);
        let item = &hits[0];
        assert_eq!(std::str::from_utf8(&item.decoded).unwrap(), "0123456789abcdef0123456789abcdef");
        // "foo␠" is 4 bytes, so the start offset is 4
        assert_eq!((item.pos_start, item.pos_end), (4, 4 + base64_payload.len()));
    }

    #[test]
    fn deferred_base64_preserves_raw_first_order_and_decode_policy() -> Result<()> {
        use base64::{Engine, engine::general_purpose::STANDARD};

        use crate::git_candidates::{GitContentCandidate, GitContentFilter};

        let rule = compatibility_rule(
            "acme.deferred-base64",
            r"(DEFER_[A-Z0-9]{16})",
            Confidence::High,
            None,
            vec![],
            true,
        );
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let prepass =
            GitContentFilter::new(Arc::clone(&scanner_pool), 1, true, false, Default::default());
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("deferred-base64.txt")));

        let raw = "DEFER_A1B2C3D4E5F6G7H8";
        let first = "DEFER_Q1R2S3T4U5V6W7X8";
        let last = "DEFER_Z9Y8X7W6V5U4T3S2";
        let encoded_first = STANDARD.encode(first);
        let encoded_last = STANDARD.encode(last);
        let nested = STANDARD.encode(encoded_first.as_bytes());
        let mixed = format!("{encoded_first}\n{raw}\n{encoded_last}\n");

        for (input, no_base64, expected) in [
            (raw.to_owned(), false, vec![(raw, false)]),
            (encoded_first.clone(), false, vec![(first, true)]),
            (nested, false, vec![(first, true)]),
            (mixed.clone(), false, vec![(raw, false), (last, true), (first, true)]),
            (mixed, true, vec![(raw, false)]),
            (encoded_first, true, vec![]),
            (STANDARD.encode(format!("\u{00e9}{first}")), false, vec![]),
            ("nothing here".to_string(), false, vec![]),
        ] {
            let blob = Blob::from_bytes(input.into_bytes());
            let ScanResult::New(findings) =
                matcher.scan_blob(&blob, &origin, None, false, true, no_base64)?
            else {
                panic!("deduplication is disabled");
            };
            let actual: Vec<_> = findings
                .iter()
                .map(|finding| (finding.captures.captures[0].raw_value(), finding.is_base64))
                .collect();
            assert_eq!(actual, expected, "no_base64={no_base64}, input={:?}", blob.bytes());
            if !no_base64 && prepass.classify(blob.bytes())? == GitContentCandidate::Base64Only {
                let ScanResult::New(reused) = matcher.scan_blob_with_language_hint(
                    &blob,
                    None,
                    &origin,
                    || None,
                    false,
                    true,
                    no_base64,
                    NativeScan::PrepassNegative,
                )?
                else {
                    panic!("deduplication is disabled");
                };
                let actual: Vec<_> = reused
                    .iter()
                    .map(|finding| (finding.captures.captures[0].raw_value(), finding.is_base64))
                    .collect();
                assert_eq!(actual, expected, "input={:?}", blob.bytes());
            }
        }
        Ok(())
    }

    /// `compute_finding_fingerprint` must be stable (same input => same output)
    /// and sensitive to any input component.
    #[test]
    fn test_finding_fingerprint_stability_and_uniqueness() {
        let a = compute_finding_fingerprint("secret", "fileA", 0, 6);
        let b = compute_finding_fingerprint("secret", "fileA", 0, 6);
        assert_eq!(a, b, "fingerprint should be deterministic");

        // changing any parameter should perturb the hash
        let c = compute_finding_fingerprint("secret", "fileA", 1, 7); // offsets differ
        let d = compute_finding_fingerprint("secret", "fileB", 0, 6); // file id differs
        let e = compute_finding_fingerprint("different", "fileA", 0, 6); // content differs
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_ne!(a, e);
    }

    /// The (private) `compute_match_key` helper is the linchpin of the raw-dedup
    /// path.  It should return identical keys for identical inputs and different
    /// keys as soon as *anything* changes.
    #[test]
    fn test_compute_match_key_uniqueness() {
        use super::dedup::compute_match_key;

        let k1 = compute_match_key(b"abc", b"rule-1", 0, 3);
        let k2 = compute_match_key(b"abc", b"rule-1", 0, 3);
        assert_eq!(k1, k2);

        // mutate each component in turn
        let diff_content = compute_match_key(b"abcd", b"rule-1", 0, 4);
        let diff_rule = compute_match_key(b"abc", b"rule-2", 0, 3);
        let diff_span = compute_match_key(b"abc", b"rule-1", 1, 4);
        assert_ne!(k1, diff_content);
        assert_ne!(k1, diff_rule);
        assert_ne!(k1, diff_span);
    }

    /// Running `scan_bytes_raw` twice over the *same* input should never record
    /// duplicate entries in `raw_matches_scratch`.
    #[test]
    fn test_scan_bytes_raw_no_duplicate_raw_matches() -> Result<()> {
        // simple rule: literal "dup"
        let rule = Rule::new(RuleSyntax {
            id: "dup.check".into(),
            name: "dup".into(),
            pattern: "dup".into(),
            confidence: crate::rules::rule::Confidence::Low,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut m =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let buf = b"dup dup"; // two literal hits, same rule

        // first scan
        m.scan_bytes_raw(buf, "buf1")?;
        let first_len = m.raw_matches_scratch.len();

        // second scan over the same buffer
        m.scan_bytes_raw(buf, "buf1")?;
        let second_len = m.raw_matches_scratch.len();

        // we should still only have two unique raw matches recorded
        assert_eq!(first_len, 2);
        assert_eq!(second_len, 2);
        Ok(())
    }

    #[test]
    fn scan_ranges_include_right_context_in_both_directions() {
        let step = MAX_CHUNK_SIZE - CHUNK_OVERLAP;
        let cases: &[(usize, &[(usize, usize)])] = &[
            (0, &[]),
            (1, &[(0, 1)]),
            (MAX_CHUNK_SIZE, &[(0, MAX_CHUNK_SIZE)]),
            (MAX_CHUNK_SIZE + 1, &[(0, MAX_CHUNK_SIZE + 1), (step, MAX_CHUNK_SIZE + 1)]),
            (
                MAX_CHUNK_SIZE + step,
                &[(0, MAX_CHUNK_SIZE + CHUNK_RIGHT_CONTEXT), (step, MAX_CHUNK_SIZE + step)],
            ),
            (
                MAX_CHUNK_SIZE + step + 1,
                &[
                    (0, MAX_CHUNK_SIZE + CHUNK_RIGHT_CONTEXT),
                    (step, MAX_CHUNK_SIZE + step + 1),
                    (2 * step, MAX_CHUNK_SIZE + step + 1),
                ],
            ),
        ];
        for &(length, expected) in cases {
            let expected = expected.iter().map(|&(start, end)| start..end);
            assert!(scan_ranges(length).eq(expected.clone()));
            assert!(scan_ranges(length).rev().eq(expected.rev()));
        }
    }

    #[test]
    fn prefilter_replay_skips_rejected_span_history_and_preserves_chunk_offsets() -> Result<()> {
        let mut builtins = crate::defaults::get_builtin_rules(Some(Confidence::Low))?;
        let generic = Rule::new(
            builtins.rules.remove("betterleaks.generic-api-key").expect("bundled generic"),
        );
        let exact = compatibility_rule(
            "acme.exact",
            r"(EXACT_[A-Za-z0-9]{12})",
            Confidence::High,
            None,
            vec![],
            true,
        );
        let rules_db = RulesDatabase::from_rules(vec![generic, exact])?;
        assert!(rules_db.uses_vectorscan_prefilter(0));
        assert!(!rules_db.uses_vectorscan_prefilter(1));
        let seen = BlobIdMap::new();
        let pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, pool, &seen, None, false, None, &[], false, true)?;
        let positions = [64, MAX_CHUNK_SIZE - 16, MAX_CHUNK_SIZE + CHUNK_OVERLAP + 128];
        let line = b"api_key = \"v7Qm2Rk9Px4Tz8Nc6Bw3Dj5H\"\nEXACT_A1b2C3d4E5f6\n";
        let mut input = vec![b'\n'; positions[2] + line.len()];
        for start in positions {
            input[start..start + line.len()].copy_from_slice(line);
        }
        input.extend_from_slice(b"api_key = \"short\"\n");
        input.extend_from_slice(&b"api_key = \"aaaaaaaaaaaaaaaaaaaaaaaa\"\n".repeat(128));
        let blob = Blob::from_bytes(input);
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("prefilter-chunks.txt")));
        matcher.scan_bytes_raw(blob.bytes(), "prefilter-chunks.txt")?;
        let mut matches = Vec::new();
        let mut previous_full_matches = FxHashMap::default();
        let sources = [BlobSource {
            filename: std::borrow::Cow::Borrowed("prefilter-chunks.txt"),
            attributes: None,
            betterleaks_prefiltered: false,
        }];
        let mut match_cap_warned = false;
        matcher.process_raw_matches(
            &blob,
            &sources,
            false,
            &mut matches,
            &mut FxHashMap::default(),
            &mut FxHashSet::default(),
            &mut Vec::new(),
            false,
            &std::sync::OnceLock::new(),
            &mut FxHashSet::default(),
            &mut FxHashMap::default(),
            &mut previous_full_matches,
            &mut FxHashMap::default(),
            0..blob.len(),
            &mut filter::BetterleaksFilterCaches::default(),
            None,
            None,
            None,
            &mut match_cap_warned,
        );
        assert!(!previous_full_matches.contains_key(&0), "one-shot replay needs no span history");
        assert!(previous_full_matches.contains_key(&1), "exact endpoints retain span history");
        assert_eq!(matches.len(), 6, "three generic secrets and every exact hit");
        let expected: Vec<_> =
            positions.iter().map(|start| start + b"api_key = \"".len()).collect();
        let mut starts: Vec<_> = matches
            .iter()
            .filter(|finding| finding.rule.id() == "betterleaks.generic-api-key")
            .map(|finding| finding.matching_input_offset_span.start)
            .collect();
        starts.sort_unstable();
        assert_eq!(starts, expected);

        // The real segmented path must neither replay overlap hits nor retain the
        // one-shot rule set when reusing the matcher for the next blob.
        for _ in 0..2 {
            let ScanResult::New(found) =
                matcher.scan_blob(&blob, &origin, None, false, true, true)?
            else {
                panic!("deduplication is disabled");
            };
            assert_eq!(found.len(), 6);
            let mut starts: Vec<_> = found
                .iter()
                .filter(|finding| finding.rule.id() == "betterleaks.generic-api-key")
                .map(|finding| finding.matching_input_offset_span.start)
                .collect();
            starts.sort_unstable();
            assert_eq!(starts, expected);
        }
        Ok(())
    }

    #[test]
    fn oversized_generic_gate_keeps_matches_longer_than_chunk_overlap() -> Result<()> {
        let mut builtins = crate::defaults::get_builtin_rules(Some(Confidence::Low))?;
        let mut generic =
            builtins.rules.remove("betterleaks.generic-api-key").expect("bundled generic");
        // Isolate candidate completeness from the independent finding filters.
        generic.betterleaks_filter = None;
        generic.min_entropy = 0.0;
        let rules_db = RulesDatabase::from_rules(vec![Rule::new(generic)])?;
        assert!(rules_db.uses_vectorscan_prefilter(0));
        let seen = BlobIdMap::new();
        let pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, pool, &seen, None, false, None, &[], false, true)?;

        let mut bytes = vec![b'\n'; MAX_CHUNK_SIZE - CHUNK_OVERLAP - 128];
        bytes.extend_from_slice(b"api_key = ");
        bytes.extend(std::iter::repeat_n(b' ', CHUNK_OVERLAP + 512));
        let secret_start = bytes.len() + 1;
        let secret = b"v7Qm2Rk9Px4Tz8Nc6Bw3Dj5H";
        bytes.push(b'"');
        bytes.extend_from_slice(secret);
        bytes.extend_from_slice(b"\"\n");
        let blob = Blob::from_bytes(bytes);
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("long-generic.txt")));
        let ScanResult::New(found) = matcher.scan_blob(&blob, &origin, None, false, false, true)?
        else {
            panic!("fresh blob should return new matches");
        };
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].matching_input, secret);
        assert_eq!(found[0].matching_input_offset_span.start, secret_start);
        Ok(())
    }

    #[test]
    fn scan_blob_finds_matches_across_chunk_boundary() -> Result<()> {
        const TOKEN: &[u8] = b"chunk_boundary_token_7f3a9c";

        let rule = Rule::new(RuleSyntax {
            id: "chunk.boundary".into(),
            name: "chunk boundary".into(),
            pattern: String::from_utf8(TOKEN.to_vec()).unwrap(),
            confidence: crate::rules::rule::Confidence::Low,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let boundary_start = MAX_CHUNK_SIZE - TOKEN.len() / 2;
        let later_start = MAX_CHUNK_SIZE + CHUNK_OVERLAP + 128;
        let mut bytes = vec![b'x'; later_start + TOKEN.len() + 1];
        bytes[boundary_start..boundary_start + TOKEN.len()].copy_from_slice(TOKEN);
        bytes[later_start..later_start + TOKEN.len()].copy_from_slice(TOKEN);

        let blob = Blob::from_bytes(bytes);
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("chunk-boundary.txt")));
        let found = match matcher.scan_blob(&blob, &origin, None, false, false, true)? {
            ScanResult::New(found) => found,
            other => panic!(
                "expected new scan result, got {}",
                match other {
                    ScanResult::SeenWithMatches(_) => "seen with matches",
                    ScanResult::SeenSansMatches => "seen without matches",
                    ScanResult::New(_) => unreachable!(),
                }
            ),
        };

        let mut starts: Vec<_> = found.iter().map(|m| m.matching_input_offset_span.start).collect();
        starts.sort_unstable();
        assert_eq!(starts, vec![boundary_start, later_start]);
        Ok(())
    }

    #[test]
    fn scan_blob_respects_end_anchor_across_chunk_boundary() -> Result<()> {
        const HASH: &[u8; 64] = b"90c797c0324b5ed886d2996bf55edcae8c9506c6aa8eb8bcbe578e53fcf937e5";
        const EOF_KEY: &[u8; 56] = b"08be44e8615342401e2f211f504449f5b38ce50fb1b7f6211a56d807";

        let rule = compatibility_rule(
            "acme.hex-key",
            r"(?:^|[^0-9a-fA-F])([0-9a-f]{56})(?:$|[^0-9a-fA-F])",
            Confidence::High,
            None,
            vec![],
            true,
        );
        for boundary in [MAX_CHUNK_SIZE, MAX_CHUNK_SIZE + CHUNK_RIGHT_CONTEXT] {
            let mut input = vec![b' '; boundary - EOF_KEY.len()];
            input.extend_from_slice(HASH);
            input.push(b'\n');
            assert!(
                scan_owned_test_rules(vec![rule.clone()], &input)?.is_empty(),
                "the scan boundary at {boundary} ends inside a 64-character hash"
            );
        }

        let key_start = MAX_CHUNK_SIZE - EOF_KEY.len();
        let mut input = vec![b' '; key_start];
        input.extend_from_slice(&HASH[..EOF_KEY.len()]);
        input.extend_from_slice(b" \nkey: ");
        let eof_key_start = input.len();
        input.extend_from_slice(EOF_KEY);
        let mut spans: Vec<_> = scan_owned_test_rules(vec![rule], &input)?
            .into_iter()
            .map(|finding| finding.matching_input_offset_span)
            .collect();
        spans.sort_unstable_by_key(|span| span.start);
        assert_eq!(
            spans,
            [
                OffsetSpan::from_range(key_start..MAX_CHUNK_SIZE),
                OffsetSpan::from_range(eof_key_start..input.len()),
            ],
            "a real delimiter at a chunk boundary and the true EOF both end a key"
        );
        Ok(())
    }

    #[test]
    fn bounded_fixed_width_run_retains_cli_tail() -> Result<()> {
        let rule = compatibility_rule(
            "acme.fixed-width",
            r"([a-z]{3})",
            Confidence::High,
            None,
            vec![],
            true,
        );
        // The initial 4 KiB suffix shifts the non-overlapping capture sequence.
        let input = "abc".repeat(1380);
        let findings = scan_test_rules(vec![rule], input.as_bytes())?;
        assert_eq!(findings.len(), 1380);
        Ok(())
    }

    #[test]
    fn scan_blob_confirms_exact_matches_longer_than_initial_lookback() -> Result<()> {
        let token_rule = Rule::new(RuleSyntax {
            id: "betterleaks.1password-service-account-token-test".into(),
            name: "1Password service account token".into(),
            pattern: r"ops_eyJ[A-Za-z0-9+/]{250,}={0,3}".into(),
            confidence: Confidence::High,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: Some(0),
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });
        let private_key_rule = Rule::new(RuleSyntax {
            id: "test.long-private-key".into(),
            name: "Long private key".into(),
            pattern: r"(-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/\n]+\n-----END PRIVATE KEY-----)"
                .into(),
            confidence: Confidence::High,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });
        let rules_db = RulesDatabase::from_rules(vec![token_rule, private_key_rule])?;
        assert!(!rules_db.uses_vectorscan_prefilter(0));
        assert!(!rules_db.uses_vectorscan_prefilter(1));

        const ALPHABET: &[u8] = b"A1b2C3d4E5f6G7h8I9j0K+L/MnOpQrStUvWxYz";
        let mut token = b"ops_eyJ".to_vec();
        token.extend(ALPHABET.iter().copied().cycle().take(6 * 1024));

        let key_body: Vec<u8> = ALPHABET
            .iter()
            .copied()
            .chain(std::iter::once(b'\n'))
            .cycle()
            .take(70 * 1024)
            .collect();
        let mut private_key = b"-----BEGIN PRIVATE KEY-----\n".to_vec();
        private_key.extend_from_slice(&key_body);
        private_key.extend_from_slice(b"\n-----END PRIVATE KEY-----");

        let mut input = token.clone();
        input.push(b' ');
        input.extend_from_slice(&private_key);
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("long-secrets.txt")));
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        // In the second case the key needs a wider confirmation window than the segment index.
        for padding in [0, MAX_CHUNK_SIZE - CHUNK_OVERLAP + 128] {
            let mut bytes = vec![b' '; padding];
            bytes.extend_from_slice(&input);
            let blob = Blob::from_bytes(bytes);
            let ScanResult::New(matches) =
                matcher.scan_blob(&blob, &origin, None, false, false, true)?
            else {
                panic!("fresh blob should return new matches");
            };
            assert_eq!(matches.len(), 2, "padding={padding}");
            assert!(matches.iter().any(|matched| matched.matching_input == token));
            assert!(matches.iter().any(|matched| matched.matching_input == private_key));
        }
        Ok(())
    }

    #[test]
    fn inline_comment_skips_match() -> Result<()> {
        let rule = Rule::new(RuleSyntax {
            id: "inline.ignore".into(),
            name: "inline".into(),
            pattern: "secret_token".into(),
            confidence: crate::rules::rule::Confidence::Low,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let blob = Blob::from_bytes(b"let key = \"secret_token\" # kingfisher:ignore".to_vec());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("inline.txt")));

        match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => assert!(matches.is_empty()),
            _ => panic!("unexpected scan result"),
        }

        Ok(())
    }

    #[test]
    fn inline_comment_after_multiline_secret_skips_match() -> Result<()> {
        let rule = Rule::new(RuleSyntax {
            id: "inline.multiline".into(),
            name: "inline multiline".into(),
            pattern: "line1\\s+line2".into(),
            confidence: crate::rules::rule::Confidence::Low,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let blob = Blob::from_bytes(
            br#"let data = """
line1
line2
"""
# kingfisher:ignore
"#
            .to_vec(),
        );
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("multiline.txt")));

        match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => assert!(matches.is_empty()),
            _ => panic!("unexpected scan result"),
        }

        Ok(())
    }

    #[test]
    fn compat_flag_controls_external_directives() -> Result<()> {
        let rule = Rule::new(RuleSyntax {
            id: "inline.compat".into(),
            name: "inline compat".into(),
            pattern: "supersecret123".into(),
            confidence: crate::rules::rule::Confidence::Low,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });
        let rules_db = RulesDatabase::from_rules(vec![rule])?;

        let blob = Blob::from_bytes(b"token = \"supersecret123\" # gitleaks:allow".to_vec());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("compat.txt")));

        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let matches_without_compat =
            match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
                ScanResult::New(matches) => matches.len(),
                _ => panic!("unexpected scan result"),
            };
        assert_eq!(matches_without_compat, 1, "directive should be ignored without compat flag");

        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let extra = vec![String::from("gitleaks:allow")];
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &extra, false, true)?;
        match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => assert!(matches.is_empty()),
            _ => panic!("unexpected scan result"),
        }

        Ok(())
    }

    #[test]
    fn serializes_captures_in_numeric_order() {
        use regex::bytes::Regex;

        let re =
            Regex::new(r"(?xi)\b(ghp_(?P<body>[A-Z0-9]{3})(?P<checksum>[A-Z0-9]{2}))").unwrap();
        let caps = re.captures(b"ghp_ABC12").expect("expected captures");

        let serialized = SerializableCaptures::from_captures(&caps, b"", &re);
        let entries: Vec<(Option<&str>, i32, &str)> = serialized
            .captures
            .iter()
            .map(|cap| (cap.name, cap.match_number, cap.raw_value()))
            .collect();

        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0], (None, 1, "ghp_ABC12"));
        assert_eq!(entries[1], (Some("body"), 2, "ABC"));
        assert_eq!(entries[2], (Some("checksum"), 3, "12"));
    }

    #[test]
    fn serializes_betterleaks_secret_without_losing_named_capture() {
        use regex::bytes::Regex;

        let re = Regex::new(r"(?:(?P<optional>a)|b)(?P<secret>c)").unwrap();
        let caps = re.captures(b"bc").expect("expected captures");
        let serialized =
            SerializableCaptures::from_captures_with_secret_group(&caps, b"bc", &re, Some(0));
        let entries: Vec<(Option<&str>, i32, &str)> = serialized
            .captures
            .iter()
            .map(|cap| (cap.name, cap.match_number, cap.raw_value()))
            .collect();

        assert_eq!(entries[0], (Some("TOKEN"), 2, "c"));
        assert_eq!(entries[1], (Some("secret"), 2, "c"));
    }

    #[test]
    fn parser_second_pass_keeps_verified_contextual_match() -> Result<()> {
        let token = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234";
        let rule = Rule::new(RuleSyntax {
            id: "custom.auth0.secret".into(),
            name: "auth0 secret".into(),
            pattern: "(?xi)\\bauth0(?:.|[\\n\\r]){0,16}?(?:secret|token)(?:.|[\\n\\r]){0,64}?\\b([a-z0-9_-]{64,})\\b".into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,            tags: Vec::new(), keywords: Vec::new(),            betterleaks_path_only: false,
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let mut content = "x".repeat(1200);
        content.push_str(&format!("\nauth0_client_secret = \"{token}\"\n"));
        let blob = Blob::from_bytes(content.into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("verified.py")));

        let found = match matcher.scan_blob(
            &blob,
            &origin,
            Some("python".to_string()),
            false,
            false,
            false,
        )? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(found.len(), 1);
        Ok(())
    }

    #[test]
    fn parser_second_pass_suppresses_unverified_contextual_match() -> Result<()> {
        let token = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234";
        let rule = Rule::new(RuleSyntax {
            id: "custom.auth0.secret".into(),
            name: "auth0 secret".into(),
            pattern: "(?xi)\\bauth0(?:.|[\\n\\r]){0,16}?(?:secret|token)(?:.|[\\n\\r]){0,64}?\\b([a-z0-9_-]{64,})\\b".into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,            tags: Vec::new(), keywords: Vec::new(),            betterleaks_path_only: false,
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let mut content = "x".repeat(1200);
        content.push_str(&format!("\n# auth0 secret {token}\n"));
        let blob = Blob::from_bytes(content.into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("comment.py")));

        let found = match matcher.scan_blob(
            &blob,
            &origin,
            Some("python".to_string()),
            false,
            false,
            false,
        )? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(
            found.len(),
            1,
            "raw regex matches should remain findings without classifier gating"
        );
        Ok(())
    }

    #[test]
    fn strict_context_rule_survives_without_classifier_gating() -> Result<()> {
        let token = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234";
        let rule = Rule::new(RuleSyntax {
            id: "custom.auth0.secret".into(),
            name: "auth0 secret".into(),
            pattern: "(?xi)\\bauth0(?:.|[\\n\\r]){0,16}?(?:secret|token)(?:.|[\\n\\r]){0,64}?\\b([a-z0-9_-]{64,})\\b".into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,            tags: Vec::new(), keywords: Vec::new(),            betterleaks_path_only: false,
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let content = format!("auth0 token {token}");
        let blob = Blob::from_bytes(content.into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("small.txt")));

        let found = match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(
            found.len(),
            1,
            "strict contextual rules should still be reported without classifier gating"
        );
        Ok(())
    }

    #[test]
    fn assignment_style_context_rule_survives_when_context_verification_is_unavailable()
    -> Result<()> {
        let token = "xcexacEQFtULkSTDCXejdWy5ew8NyU9QJoip5a97TE7A";
        let rule = Rule::new(RuleSyntax {
            id: "custom.livekit.secret".into(),
            name: "livekit api secret".into(),
            pattern: "(?xi)\\b(?:LIVEKIT_API_SECRET|livekit_api_secret|livekit[-_]?secret|livekitSecret)\\s*[:=]\\s*['\"]?([A-Za-z0-9]{43,44})['\"]?\\b".into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,            tags: Vec::new(), keywords: Vec::new(),            betterleaks_path_only: false,
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let blob = Blob::from_bytes(format!("LIVEKIT_API_SECRET={token}").into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("secrets.log")));

        let found = match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(
            found.len(),
            1,
            "assignment-style contextual rules should still scan raw text without classifier gating"
        );
        Ok(())
    }

    #[test]
    fn depends_on_assignment_style_rule_survives_when_context_verification_is_unavailable()
    -> Result<()> {
        use crate::rules::rule::DependsOnRule;

        let token = "xcexacEQFtULkSTDCXejdWy5ew8NyU9QJoip5a97TE7A";
        let rule = Rule::new(RuleSyntax {
            id: "custom.livekit.secret".into(),
            name: "livekit api secret".into(),
            pattern: "(?xi)\\b(?:LIVEKIT_API_SECRET|livekit_api_secret|livekit[-_]?secret|livekitSecret)\\s*[:=]\\s*['\"]?([A-Za-z0-9]{43,44})['\"]?\\b".into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![Some(DependsOnRule {
                rule_id: "custom.livekit.url".into(),
                verify_candidates: false,
                variable: "API_KEY".into(),
                optional: false,
                within: None,
            })],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,            tags: Vec::new(), keywords: Vec::new(),            betterleaks_path_only: false,
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let blob = Blob::from_bytes(format!("LIVEKIT_API_SECRET={token}").into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("secrets.log")));

        let found = match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(
            found.len(),
            1,
            "depends_on assignment-style rules should still scan raw text without classifier gating"
        );
        Ok(())
    }

    #[test]
    fn self_identifying_rule_remains_hyperscan_only() -> Result<()> {
        let token = "CCIPAT_FERZRjTN451xnDCy1y9gWn_79fb6ca4d0e5f833612eee17de397a9dca0a9e9f";
        let rule = Rule::new(RuleSyntax {
            id: "custom.circleci.token".into(),
            name: "circleci pat".into(),
            pattern: "(?x)\\b(CCIPAT_[A-Za-z0-9]{22}_[a-z0-9]{40})\\b".into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let blob = Blob::from_bytes(format!("token={token}").into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("circleci.txt")));

        let found = match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(found.len(), 1, "self-identifying tokens should remain raw-pass findings");
        Ok(())
    }

    #[test]
    fn exact_superset_bounded_confirmation_preserves_right_boundary_assertions_in_cli() -> Result<()>
    {
        let heavy_alt = "(?:a?a?a?a?a?a?a?a?a?a?){0,400}";
        let make_db = |pattern: String| -> Result<RulesDatabase> {
            let mut syntax =
                RuleSyntax::new("acme.cli-superset-boundary", "CLI superset boundary", pattern);
            syntax.min_entropy = 0.0;
            let db = RulesDatabase::from_rules(vec![Rule::new(syntax)])?;
            assert!(
                !db.uses_vectorscan_prefilter(0),
                "single-line over-budget rule should compile via ExactSuperset, not ReplayGate"
            );
            Ok(db)
        };

        // 1. Word boundary `\b` through both scan_blob (filter_match) and prepass_confirm_any_visible.
        let wb_db = make_db(format!(r"provider=(?:([a-z0-9]{{16}})\b|{heavy_alt}o)"))?;
        let wb_pool = Arc::new(ScannerPool::new(Arc::new(wb_db.vectorscan_db().clone())));
        let seen = BlobIdMap::new();
        let mut wb_matcher =
            Matcher::new(&wb_db, wb_pool.clone(), &seen, None, false, None, &[], false, true)?;
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("superset.txt")));

        let prepass_for = |db: &RulesDatabase, input: &[u8]| -> bool {
            let mut raw = Vec::new();
            let mut scanner = kingfisher_vectorscan::BlockScanner::new(db.vectorscan_db()).unwrap();
            scanner
                .scan(input, |id, _, to, _| {
                    raw.push(RawMatch { rule_id: id, end_idx: to });
                    kingfisher_vectorscan::Scan::Continue
                })
                .unwrap();
            assert!(!raw.is_empty(), "ExactSuperset gate should fire on test input");
            prepass_confirm_any_visible(
                db,
                input,
                &raw,
                false,
                &crate::safe_list::UserSafeList::default(),
                true,
                || false,
            )
        };

        let false_input = b"provider=z3d5f7h9j2l4n6qox";
        let false_blob = Blob::from_bytes(false_input.to_vec());
        let ScanResult::New(false_matches) =
            wb_matcher.scan_blob(&false_blob, &origin, None, false, true, true)?
        else {
            panic!("dedup disabled");
        };
        assert!(false_matches.is_empty());
        assert!(!prepass_for(&wb_db, false_input));

        for valid in [b"provider=z3d5f7h9j2l4n6qo ".as_slice(), b"provider=z3d5f7h9j2l4n6qo"] {
            let valid_blob = Blob::from_bytes(valid.to_vec());
            let ScanResult::New(matches) =
                wb_matcher.scan_blob(&valid_blob, &origin, None, false, true, true)?
            else {
                panic!("dedup disabled");
            };
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].matching_input, b"z3d5f7h9j2l4n6qo");
            assert!(prepass_for(&wb_db, valid));
        }

        // 2. Same-span dual-branch recapture preserves exact named captures and offsets in CLI.
        let alt_db = make_db(format!(
            r"provider=(?:(?P<bounded>[a-z0-9]{{16}})\b|(?P<fallback>[a-z0-9]{{16}})|{heavy_alt}o)"
        ))?;
        let alt_pool = Arc::new(ScannerPool::new(Arc::new(alt_db.vectorscan_db().clone())));
        let mut alt_matcher =
            Matcher::new(&alt_db, alt_pool, &seen, None, false, None, &[], false, true)?;
        let alt_input = b"xxprovider=z3d5f7h9j2l4n6qox";
        let alt_blob = Blob::from_bytes(alt_input.to_vec());
        let ScanResult::New(alt_matches) =
            alt_matcher.scan_blob(&alt_blob, &origin, None, false, true, true)?
        else {
            panic!("dedup disabled");
        };
        assert_eq!(alt_matches.len(), 1);
        assert_eq!(alt_matches[0].matching_input, b"z3d5f7h9j2l4n6qo");
        assert_eq!(alt_matches[0].matching_input_offset_span.start, "xxprovider=".len());
        assert_eq!(
            alt_matches[0].matching_input_offset_span.end,
            "xxprovider=z3d5f7h9j2l4n6qo".len()
        );
        assert!(
            alt_matches[0].captures.captures.iter().any(|c| c.name == Some("fallback")),
            "recapture should select fallback named capture"
        );
        assert!(
            !alt_matches[0].captures.captures.iter().any(|c| c.name == Some("bounded")),
            "recapture must not keep artificial-EOF bounded capture"
        );

        // 3. Positive trailing `\B` must be discovered in both CLI `scan_blob` (`filter_match`)
        // and CLI `prepass_confirm_any_visible` (including when `CandidateMatchIndex` triggers).
        let non_wb_db = make_db(format!(r"provider=(?:([a-z0-9]{{16}})\B|{heavy_alt}o)"))?;
        let non_wb_pool = Arc::new(ScannerPool::new(Arc::new(non_wb_db.vectorscan_db().clone())));
        let mut non_wb_matcher =
            Matcher::new(&non_wb_db, non_wb_pool, &seen, None, false, None, &[], false, true)?;

        let non_wb_valid = b"provider=z3d5f7h9j2l4n6qox";
        let non_wb_valid_blob = Blob::from_bytes(non_wb_valid.to_vec());
        let ScanResult::New(non_wb_matches) =
            non_wb_matcher.scan_blob(&non_wb_valid_blob, &origin, None, false, true, true)?
        else {
            panic!("dedup disabled");
        };
        assert_eq!(non_wb_matches.len(), 1);
        assert_eq!(non_wb_matches[0].matching_input, b"z3d5f7h9j2l4n6qo");
        assert!(prepass_for(&non_wb_db, non_wb_valid));

        for invalid in [b"provider=z3d5f7h9j2l4n6qo!".as_slice(), b"provider=z3d5f7h9j2l4n6qo"] {
            let invalid_blob = Blob::from_bytes(invalid.to_vec());
            let ScanResult::New(matches) =
                non_wb_matcher.scan_blob(&invalid_blob, &origin, None, false, true, true)?
            else {
                panic!("dedup disabled");
            };
            assert!(matches.is_empty(), "invalid \\B input {invalid:?} should not match");
            assert!(!prepass_for(&non_wb_db, invalid));
        }

        let dense_non_wb = "provider=z3d5f7h9j2l4n6qox\n".repeat(24);
        let dense_non_wb_blob = Blob::from_bytes(dense_non_wb.as_bytes().to_vec());
        let ScanResult::New(dense_matches) =
            non_wb_matcher.scan_blob(&dense_non_wb_blob, &origin, None, false, true, true)?
        else {
            panic!("dedup disabled");
        };
        assert_eq!(dense_matches.len(), 24);
        assert!(prepass_for(&non_wb_db, dense_non_wb.as_bytes()));

        // Dense same-line input both below and above the 64 KiB lookback exercises aligned
        // O(log N) lookup and mid-span resynchronization in CLI confirmation too.
        for count in [2048usize, 3000usize] {
            let dense_same_line = "provider=z3d5f7h9j2l4n6qox ".repeat(count);
            let dense_blob = Blob::from_bytes(dense_same_line.as_bytes().to_vec());
            let ScanResult::New(matches) =
                non_wb_matcher.scan_blob(&dense_blob, &origin, None, false, true, true)?
            else {
                panic!("dedup disabled");
            };
            assert_eq!(matches.len(), count);
            assert!(prepass_for(&non_wb_db, dense_same_line.as_bytes()));
        }

        // >8 MiB segmented CLI scan: exercises segment-local full-source-context indexes on both
        // Segment 0 (`range.end < input.len()`) and Segment 1 (`range.start > 0`), a match
        // straddling `MAX_CHUNK_SIZE`, and a non-matching `\B` token at true EOF.
        let unit = b"provider=z3d5f7h9j2l4n6qox ";
        let seg0_count = 2500usize;
        let seg1_count = 300usize;
        let mut big = Vec::with_capacity(MAX_CHUNK_SIZE + 512 * 1024);
        for _ in 0..seg0_count {
            big.extend_from_slice(unit);
        }
        let boundary_token = b"provider=z3d5f7h9j2l4n6qox";
        let boundary_start = MAX_CHUNK_SIZE - (boundary_token.len() / 2);
        big.resize(boundary_start, b' ');
        big.extend_from_slice(boundary_token);
        big.push(b' ');
        big.resize(MAX_CHUNK_SIZE + 256 * 1024, b' ');
        for _ in 0..seg1_count {
            big.extend_from_slice(unit);
        }
        // True EOF without a trailing word character must NOT satisfy `\B`.
        big.extend_from_slice(b"provider=z3d5f7h9j2l4n6qo");
        assert!(big.len() > MAX_CHUNK_SIZE);
        let big_blob = Blob::from_bytes(big);
        let ScanResult::New(big_matches) =
            non_wb_matcher.scan_blob(&big_blob, &origin, None, false, true, true)?
        else {
            panic!("dedup disabled");
        };
        assert_eq!(big_matches.len(), seg0_count + 1 + seg1_count);
        Ok(())
    }

    #[test]
    fn terminal_repetition_rule_does_not_exhaust_chunk_hit_cap_or_hide_later_findings() -> Result<()>
    {
        let mut terminal = RuleSyntax::new(
            "acme.terminal-repetition",
            "Terminal repetition rule",
            r"provider=([a-z0-9]{16})(?:a?a?a?a?a?a?a?a?a?a?){0,400}",
        );
        terminal.min_entropy = 0.0;
        let mut unrelated = RuleSyntax::new(
            "acme.later-unrelated",
            "Later unrelated secret",
            r"later_key=([a-z0-9]{16})",
        );
        unrelated.min_entropy = 0.0;

        let rules_db = RulesDatabase::from_rules(vec![Rule::new(terminal), Rule::new(unrelated)])?;
        assert!(
            rules_db.uses_vectorscan_prefilter(0),
            "terminal repetition without a mandatory selective suffix must route through SINGLEMATCH ReplayGate"
        );

        let mut payload = b"provider=z3d5f7h9j2l4n6qo".to_vec();
        payload.extend(std::iter::repeat_n(b'!', MAX_RAW_MATCHES_PER_CHUNK));
        payload.extend_from_slice(b"\nlater_key=k8m2p4r6t9v3w5y7\n");

        let seen = BlobIdMap::new();
        let pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, pool, &seen, None, false, None, &[], false, true)?;
        let blob = Blob::from_bytes(payload);
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("hit-cap.txt")));

        let ScanResult::New(matches) =
            matcher.scan_blob(&blob, &origin, None, false, true, true)?
        else {
            panic!("dedup disabled");
        };
        let mut ids_and_secrets: Vec<_> = matches
            .iter()
            .map(|m| {
                (m.rule.id().to_string(), String::from_utf8_lossy(m.matching_input).into_owned())
            })
            .collect();
        ids_and_secrets.sort();
        assert_eq!(
            ids_and_secrets,
            vec![
                ("acme.later-unrelated".to_string(), "k8m2p4r6t9v3w5y7".to_string()),
                ("acme.terminal-repetition".to_string(), "z3d5f7h9j2l4n6qo".to_string()),
            ]
        );
        Ok(())
    }

    #[test]
    fn self_identifying_charclass_prefix_rule_remains_hyperscan_only() -> Result<()> {
        let token = "xoxb-730191371696-1413868247813-IG7Z6nYevC2hdviE3aJhb5kY";
        let rule = Rule::new(RuleSyntax {
            id: "custom.slack.token".into(),
            name: "slack token".into(),
            pattern:
                "(?xi)\\b(xox[pbarose][-0-9]{0,3}-[0-9a-z]{6,15}-[0-9a-z]{6,15}-[-0-9a-z]{6,66})\\b"
                    .into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });

        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let blob = Blob::from_bytes(format!("token={token}").into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("slack.txt")));

        let found = match matcher.scan_blob(&blob, &origin, None, false, false, false)? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(
            found.len(),
            1,
            "self-identifying token families should still be reported without classifier gating"
        );
        Ok(())
    }

    fn generic_auth0_rule() -> Rule {
        Rule::new(RuleSyntax {
            id: "custom.auth0.secret".into(),
            name: "auth0 secret".into(),
            pattern: "(?xi)\\bauth0(?:.|[\\n\\r]){0,16}?(?:secret|token)(?:.|[\\n\\r]){0,64}?\\b([a-z0-9_-]{64,})\\b".into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,            tags: Vec::new(), keywords: Vec::new(),            betterleaks_path_only: false,
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        })
    }

    #[test]
    fn html_gate_preserves_non_utf8_secret() -> Result<()> {
        let rule = Rule::new(RuleSyntax::new("acme.context", "Context", r"(demo_[^\x22]{4})"));
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let blob = Blob::from_bytes(b"<input password=\"demo_abc\xff\">".to_vec());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("page.html")));
        let ScanResult::New(found) =
            matcher.scan_blob(&blob, &origin, Some("html".to_string()), false, false, false)?
        else {
            panic!("unexpected scan result");
        };
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].matching_input, b"demo_abc\xff");
        Ok(())
    }

    #[test]
    fn markup_gate_handles_dense_distinct_values_and_duplicate_occurrences() -> Result<()> {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let rule = compatibility_rule(
            "acme.context",
            r"(?:password|secret)=(demo_[a-z0-9]{16})",
            Confidence::High,
            None,
            vec![],
            true,
        );
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        assert!(!rules_db.is_rule_self_identifying(0));
        let secrets: Vec<_> = (0..1024).map(|index| format!("demo_a9c3{index:08x}f7d2")).collect();
        let values = secrets.iter().map(|secret| format!("password={secret}")).collect::<Vec<_>>();
        let values = format!("{} password={}", values.join(" "), secrets[0]);
        let excluded = "demo_q8r2m6v4c9x7z3k5";
        let encoded = STANDARD.encode(format!("password={excluded}"));

        for (language, body) in [
            ("html", format!(r#"<input data-config="{values}"><!-- password={excluded} -->"#)),
            ("css", format!(r#".sample {{ content: "{values}"; }} /* password={excluded} */"#)),
        ] {
            let seen = BlobIdMap::new();
            let scanner_pool =
                Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
            let mut matcher =
                Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
            // A decoded copy of the rejected comment value must survive independently.
            let blob = Blob::from_bytes(format!("{body}\n{encoded}\n").into_bytes());
            let origin =
                OriginSet::from(Origin::from_file(PathBuf::from(format!("dense.{language}"))));
            let ScanResult::New(found) =
                matcher.scan_blob(&blob, &origin, Some(language.into()), false, true, false)?
            else {
                panic!("deduplication is disabled");
            };
            assert_eq!(found.len(), secrets.len() + 2, "{language}");
            assert_eq!(
                found
                    .iter()
                    .filter(|finding| finding.matching_input == secrets[0].as_bytes())
                    .count(),
                2,
                "{language}"
            );
            let mut copies = found.iter().filter(|item| {
                item.captures.captures.first().is_some_and(|token| token.raw_value() == excluded)
            });
            assert!(copies.next().is_some_and(|item| item.is_base64), "{language}");
            assert!(copies.next().is_none(), "{language}");
        }
        Ok(())
    }

    #[test]
    fn html_gate_drops_generic_contextual_match_outside_value_position() -> Result<()> {
        let token = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234";
        let rules_db = RulesDatabase::from_rules(vec![generic_auth0_rule()])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let body = format!("<html><body><!-- auth0 secret {token} --></body></html>");
        let blob = Blob::from_bytes(body.into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("page.html")));

        let found = match matcher.scan_blob(
            &blob,
            &origin,
            Some("html".to_string()),
            false,
            false,
            false,
        )? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert!(
            found.is_empty(),
            "HTML gate should drop generic contextual hits that sit outside any value position"
        );
        Ok(())
    }

    #[test]
    fn html_gate_keeps_generic_contextual_match_inside_script_assignment() -> Result<()> {
        let token = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234";
        let rules_db = RulesDatabase::from_rules(vec![generic_auth0_rule()])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let body = format!(
            "<html><body><script>const auth0_client_secret = \"{token}\";</script></body></html>"
        );
        let blob = Blob::from_bytes(body.into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("app.html")));

        let found = match matcher.scan_blob(
            &blob,
            &origin,
            Some("html".to_string()),
            false,
            false,
            false,
        )? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(
            found.len(),
            1,
            "HTML gate should keep generic contextual hits that appear inside a script assignment"
        );
        Ok(())
    }

    #[test]
    fn html_gate_does_not_affect_self_identifying_rule_in_prose() -> Result<()> {
        let rule = Rule::new(RuleSyntax {
            id: "custom.google.token".into(),
            name: "google api key".into(),
            pattern: "(?xi)\\b(AIzaSy[A-Za-z0-9_-]{33})".into(),
            confidence: crate::rules::rule::Confidence::Medium,
            min_entropy: 0.0,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None::<Validation>,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let body = "<html><body><p>Key: AIzaSyBUPHAjZl3n8Eza66ka6B78iVyPteC5MgM</p></body></html>"
            .to_string();
        let blob = Blob::from_bytes(body.into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("docs.html")));

        let found = match matcher.scan_blob(
            &blob,
            &origin,
            Some("html".to_string()),
            false,
            false,
            false,
        )? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(
            found.len(),
            1,
            "self-identifying rules must bypass the HTML gate so prose leaks still fire"
        );
        Ok(())
    }

    #[test]
    fn html_gate_does_not_trigger_for_other_languages() -> Result<()> {
        let token = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234";
        let rules_db = RulesDatabase::from_rules(vec![generic_auth0_rule()])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let body = format!("# auth0 secret {token}");
        let blob = Blob::from_bytes(body.into_bytes());
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("notes.py")));

        let found = match matcher.scan_blob(
            &blob,
            &origin,
            Some("python".to_string()),
            false,
            false,
            false,
        )? {
            ScanResult::New(matches) => matches,
            _ => panic!("unexpected scan result"),
        };
        assert_eq!(
            found.len(),
            1,
            "non-HTML/CSS blobs must bypass the gate even when parser hint is available"
        );
        Ok(())
    }

    #[test]
    fn large_blobs_with_identical_64k_ends_and_distinct_middles_do_not_collide_in_dedup()
    -> Result<()> {
        let rule = Rule::new(RuleSyntax::new("acme.large", "Large", r"(acme_[A-Z0-9]{8})"));
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;

        let pad = vec![b'x'; 70 * 1024];
        let mut bytes_a = Vec::with_capacity(pad.len() * 2 + 64);
        bytes_a.extend_from_slice(&pad);
        bytes_a.extend_from_slice(b"\nsecret = acme_A1B2C3D4\n");
        bytes_a.extend_from_slice(&pad);

        let mut bytes_b = Vec::with_capacity(pad.len() * 2 + 64);
        bytes_b.extend_from_slice(&pad);
        bytes_b.extend_from_slice(b"\nsecret = acme_Z9Y8X7W6\n");
        bytes_b.extend_from_slice(&pad);

        let blob_a = Blob::from_bytes(bytes_a);
        let blob_b = Blob::from_bytes(bytes_b);
        assert_eq!(blob_a.id(), blob_b.id(), "partial BlobId intentionally matches");

        let origin_a = OriginSet::from(Origin::from_file(PathBuf::from("a.txt")));
        let origin_b = OriginSet::from(Origin::from_file(PathBuf::from("b.txt")));
        assert!(matches!(
            matcher.scan_blob(&blob_a, &origin_a, None, false, false, true)?,
            ScanResult::New(found) if found.len() == 1
        ));
        assert!(matches!(
            matcher.scan_blob(&blob_b, &origin_b, None, false, false, true)?,
            ScanResult::New(found) if found.len() == 1
        ));
        assert_eq!(seen.len(), 2);
        Ok(())
    }

    #[test]
    fn identical_bytes_with_additional_path_restricted_match_are_not_suppressed_by_dedup()
    -> Result<()> {
        let generic = RuleSyntax::new("acme.generic", "Generic", r"(acme_[A-Z0-9]{8})");
        let mut env_only = RuleSyntax::new("acme.env-only", "Env only", r"(acme_[A-Z0-9]{8})");
        env_only.path = Some(r"\.env$".to_string());
        let rules_db = RulesDatabase::from_rules(vec![Rule::new(generic), Rule::new(env_only)])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let blob = Blob::from_bytes(b"prefix acme_Q7M2V8L4 suffix".to_vec());

        assert!(matches!(
            matcher.scan_blob(
                &blob,
                &OriginSet::from(Origin::from_file(PathBuf::from("a.txt"))),
                None,
                false,
                false,
                true,
            )?,
            ScanResult::New(found) if found.len() == 1
        ));
        assert!(matches!(
            matcher.scan_blob(
                &blob,
                &OriginSet::from(Origin::from_file(PathBuf::from("b.env"))),
                None,
                false,
                false,
                true,
            )?,
            ScanResult::New(found) if found.len() == 2
        ));
        assert!(matches!(
            matcher.scan_blob(
                &blob,
                &OriginSet::from(Origin::from_file(PathBuf::from("c.env"))),
                None,
                false,
                false,
                true,
            )?,
            ScanResult::SeenWithMatches(found) if found.len() == 2
        ));
        Ok(())
    }

    #[test]
    fn multi_origin_blob_evaluates_path_rules_against_later_origins() -> Result<()> {
        let mut env_only = RuleSyntax::new("acme.env-only", "Env only", r"(acme_[A-Z0-9]{8})");
        env_only.path = Some(r"\.env$".to_string());
        let rules_db = RulesDatabase::from_rules(vec![Rule::new(env_only)])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut matcher =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?;
        let blob = Blob::from_bytes(b"prefix acme_Q7M2V8L4 suffix".to_vec());
        let origins = OriginSet::new(
            Origin::from_file(PathBuf::from("README.md")),
            vec![Origin::from_file(PathBuf::from("secrets.env"))],
        );

        assert!(matches!(
            matcher.scan_blob(&blob, &origins, None, false, false, true)?,
            ScanResult::New(found) if found.len() == 1
        ));
        Ok(())
    }

    #[test]
    fn per_blob_confirmed_match_cap_bounds_dense_blobs_unless_no_limits() -> Result<()> {
        let rule = Rule::new(RuleSyntax::new("acme.dense", "Dense", r"(acme_[A-Z0-9]{8})"));
        let rules_db = RulesDatabase::from_rules(vec![rule])?;
        let seen = BlobIdMap::new();
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let mut payload = Vec::with_capacity(11_000 * 16);
        for idx in 0..10_500u32 {
            use std::io::Write;
            writeln!(payload, "acme_{idx:08X}").unwrap();
        }
        let blob = Blob::from_bytes(payload);
        let origin = OriginSet::from(Origin::from_file(PathBuf::from("dense.txt")));

        let mut capped = Matcher::new(
            &rules_db,
            scanner_pool.clone(),
            &seen,
            None,
            false,
            None,
            &[],
            false,
            true,
        )?;
        let ScanResult::New(found_capped) =
            capped.scan_blob(&blob, &origin, None, false, true, true)?
        else {
            panic!("expected New");
        };
        assert_eq!(found_capped.len(), MAX_CONFIRMED_MATCHES_PER_BLOB);

        let mut unlimited =
            Matcher::new(&rules_db, scanner_pool, &seen, None, false, None, &[], false, true)?
                .with_resource_limits(crate::limits::ResourceLimits { unlimited: true });
        let ScanResult::New(found_unlimited) =
            unlimited.scan_blob(&blob, &origin, None, false, true, true)?
        else {
            panic!("expected New");
        };
        assert_eq!(found_unlimited.len(), 10_500);
        Ok(())
    }
}

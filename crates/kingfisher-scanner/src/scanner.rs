//! High-level scanner API.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use kingfisher_core::{Blob, BlobId, LocationMapping, OffsetSpan, calculate_shannon_entropy};
use kingfisher_rules::{
    RulesDatabase,
    betterleaks_filter::{
        BetterleaksFilterContext, BetterleaksFilterFragment, BetterleaksFilterLineCache,
        BetterleaksFilterPrefix,
    },
};
use parking_lot::RwLock;
use rustc_hash::{FxHashMap, FxHashSet};
use tracing::debug;

use crate::ScanControl;
use crate::finding::{Finding, FindingLocation};
use crate::primitives;
use crate::scanner_pool::ScannerPool;

// Preserve the SDK's historical window alignment, including fixed-width runs.
// Dense rules use the candidate index to skip earlier matches. Failed confirmation
// doubles this window below, so this is not a limit on match length.
const RAW_MATCH_LOOKBACK: usize = 64 * 1024;

pub(crate) struct ScanFinding {
    pub finding: Finding,
    pub association_span: OffsetSpan,
    pub secret_span: OffsetSpan,
    #[cfg(feature = "context")]
    pub rule_index: usize,
    // Secret spans from different decoded buffers use unrelated synthetic coordinates.
    // Zero identifies raw input; every decoded buffer receives its own scope.
    pub buffer_id: usize,
}

impl std::ops::Deref for ScanFinding {
    type Target = Finding;
    fn deref(&self) -> &Finding {
        &self.finding
    }
}
impl std::ops::DerefMut for ScanFinding {
    fn deref_mut(&mut self) -> &mut Finding {
        &mut self.finding
    }
}

/// Configuration options for the scanner.
#[derive(Debug, Clone)]
pub struct ScannerConfig {
    /// Whether to decode and scan Base64 content.
    pub enable_base64_decoding: bool,

    /// Suppress repeated successful findings for the same content and source path.
    /// Disabled by default. Concurrent calls may both report a first occurrence.
    pub enable_dedup: bool,

    /// Override the minimum entropy threshold for all rules.
    pub min_entropy_override: Option<f32>,

    /// Replace returned secrets and all capture values with `[REDACTED]`.
    pub redact_secrets: bool,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            enable_base64_decoding: true,
            enable_dedup: false,
            min_entropy_override: None,
            redact_secrets: false,
        }
    }
}

/// A high-level scanner for detecting secrets in content.
///
/// The `Scanner` provides a clean API for scanning bytes, files, or blobs
/// for secrets using compiled rules.
///
/// # Thread Safety
///
/// The `Scanner` is thread-safe and can be shared across threads using `Arc`.
/// Each scanning operation is independent and uses thread-local resources.
///
/// Compile rules once with [`RulesDatabase::from_rule_collection`] and reuse this
/// scanner. See the crate-level examples for complete, executable usage.
pub struct Scanner {
    rules_db: Arc<RulesDatabase>,
    scanner_pool: Arc<ScannerPool>,
    config: ScannerConfig,
    seen_blobs: RwLock<FxHashSet<(BlobId, String, String)>>,
}

impl Scanner {
    /// Creates a new scanner with the given rules database.
    pub fn new(rules_db: Arc<RulesDatabase>) -> Self {
        Self::with_config(rules_db, ScannerConfig::default())
    }

    /// Creates a new scanner with custom configuration.
    pub fn with_config(rules_db: Arc<RulesDatabase>, config: ScannerConfig) -> Self {
        let scanner_pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        Self { rules_db, scanner_pool, config, seen_blobs: RwLock::new(FxHashSet::default()) }
    }

    /// Scans a byte slice for secrets.
    ///
    /// Borrows the input unless UTF-16/32 decoding requires an owned UTF-8 buffer.
    /// Returns scan and filter errors instead of treating them as an empty result.
    ///
    /// # Errors
    ///
    /// Returns native matching, regex confirmation, and rule-filter errors.
    /// An error is never converted into an empty successful scan.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use kingfisher_scanner::Scanner;
    /// # use std::sync::Arc;
    /// # fn example(scanner: &Scanner) -> anyhow::Result<()> {
    /// let content = b"password = 'super_secret_password_12345'";
    /// let findings = scanner.scan_bytes(content)?;
    /// for finding in findings {
    ///     println!("Found {} at line {}", finding.rule_name, finding.line());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn scan_bytes(&self, bytes: &[u8]) -> Result<Vec<Finding>> {
        let blob = Blob::from_borrowed(bytes);
        self.scan_blob_at_path(&blob, "")
    }

    /// Scans a file for secrets.
    ///
    /// Non-empty files are memory-mapped; empty files use owned bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or if matching, regex
    /// confirmation, or a rule filter fails.
    pub fn scan_file<P: AsRef<Path>>(&self, path: P) -> Result<Vec<Finding>> {
        let blob = Blob::from_file(&path)?;
        self.scan_blob_at_path(&blob, &path.as_ref().to_string_lossy())
    }

    /// Scans a blob for secrets.
    ///
    /// This is the core scanning method. Use this when you have a pre-existing
    /// `Blob` instance.
    ///
    /// # Errors
    ///
    /// Returns matching, regex confirmation, and rule-filter errors, as with
    /// [`Self::scan_bytes`].
    pub fn scan_blob(&self, blob: &Blob) -> Result<Vec<Finding>> {
        self.scan_blob_at_path(blob, "")
    }

    /// Scan a blob while supplying the source path used by path-aware rules and filters.
    ///
    /// # Errors
    ///
    /// Returns matching, regex confirmation, and rule-filter errors, including
    /// errors evaluating the source-path prefilter.
    pub fn scan_blob_at_path(&self, blob: &Blob, path: &str) -> Result<Vec<Finding>> {
        self.scan_blob_at_path_with_control(blob, path, &ScanControl::default())
    }

    /// Scan bytes with a cooperative deadline and/or cancellation signal.
    /// Returns an error on interruption, never partial findings.
    ///
    /// # Errors
    ///
    /// Returns the errors documented by [`Self::scan_bytes`], or an error
    /// containing [`crate::ScanAborted`] when cancelled or past its deadline.
    pub fn scan_bytes_with_control(
        &self,
        bytes: &[u8],
        control: &ScanControl,
    ) -> Result<Vec<Finding>> {
        control.check()?;
        let blob = Blob::from_borrowed(bytes);
        self.scan_blob_at_path_with_control(&blob, "", control)
    }

    /// Read and scan a file with per-call controls. File reads are not preemptible.
    ///
    /// # Errors
    ///
    /// Returns the errors documented by [`Self::scan_file`], or an error
    /// containing [`crate::ScanAborted`] when cancelled or past its deadline.
    pub fn scan_file_with_control<P: AsRef<Path>>(
        &self,
        path: P,
        control: &ScanControl,
    ) -> Result<Vec<Finding>> {
        control.check()?;
        let blob = Blob::from_file(&path)?;
        self.scan_blob_at_path_with_control(&blob, &path.as_ref().to_string_lossy(), control)
    }

    /// Scan a blob and logical source path with per-call controls.
    ///
    /// # Errors
    ///
    /// Returns the errors documented by [`Self::scan_blob_at_path`], or an error
    /// containing [`crate::ScanAborted`] when cancelled or past its deadline.
    /// Interrupted calls return no partial findings and do not commit deduplication.
    pub fn scan_blob_at_path_with_control(
        &self,
        blob: &Blob,
        path: &str,
        control: &ScanControl,
    ) -> Result<Vec<Finding>> {
        self.scan_blob_impl(
            blob,
            path,
            control,
            false,
            #[cfg(feature = "context")]
            None,
            None,
            None,
        )
    }

    /// Scan with caller-supplied Betterleaks source attributes, including `path`,
    /// `git.sha`, or `git.author_name`. Attributes affect source prefilters and
    /// finding filters; scanning remains offline. Deduplication includes them.
    pub fn scan_blob_with_attributes(
        &self,
        blob: &Blob,
        attributes: &BTreeMap<String, String>,
    ) -> Result<Vec<Finding>> {
        self.scan_blob_with_attributes_and_control(blob, attributes, &ScanControl::default())
    }

    /// Scan source attributes under cooperative cancellation/deadline controls.
    /// Interrupted calls return no partial findings and do not commit deduplication.
    pub fn scan_blob_with_attributes_and_control(
        &self,
        blob: &Blob,
        attributes: &BTreeMap<String, String>,
        control: &ScanControl,
    ) -> Result<Vec<Finding>> {
        self.scan_blob_impl(
            blob,
            attributes.get("path").map_or("", String::as_str),
            control,
            false,
            #[cfg(feature = "context")]
            None,
            None,
            Some(attributes),
        )
    }

    /// Scan with opt-in CLI detection policies and unlimited execution controls.
    /// See [`Self::scan_blob_at_path_with_options_and_control`] for interruption and dedup semantics.
    #[cfg(feature = "context")]
    pub fn scan_blob_at_path_with_options(
        &self,
        blob: &Blob,
        path: &str,
        options: &crate::context::DetectionOptions,
    ) -> Result<Vec<Finding>> {
        self.scan_blob_at_path_with_options_and_control(
            blob,
            path,
            options,
            &ScanControl::default(),
        )
    }

    /// Scan with opt-in CLI matching, Base64 and context policies under cooperative controls.
    /// The dedup key contains the blob ID and path, but not `options`.
    /// Use a separate scanner for each policy when enabling deduplication.
    /// Interrupted calls return no partial findings and commit no dedup state.
    ///
    /// # Errors
    /// Returns matching/filtering errors, or a [`crate::ScanAborted`] on interruption.
    #[cfg(feature = "context")]
    pub fn scan_blob_at_path_with_options_and_control(
        &self,
        blob: &Blob,
        path: &str,
        options: &crate::context::DetectionOptions,
        control: &ScanControl,
    ) -> Result<Vec<Finding>> {
        self.scan_blob_impl(blob, path, control, false, Some(options), None, None)
    }

    /// Detect candidates for offline credential preparation, retaining primaries
    /// with missing supporting components and overlapping catalog rules. Other detection filters still apply.
    /// These are unvalidated candidates, not ordinary reportable scan findings.
    /// Preparation neither reads nor writes the scanner's cross-call deduplication state.
    ///
    /// # Errors
    /// Returns normal scan/filter errors or [`crate::ScanAborted`]; no partial findings.
    #[cfg(feature = "validation")]
    pub fn scan_blob_for_preparation_with_control(
        &self,
        blob: &Blob,
        path: &str,
        control: &ScanControl,
    ) -> Result<Vec<Finding>> {
        self.scan_blob_impl(
            blob,
            path,
            control,
            true,
            #[cfg(feature = "context")]
            None,
            None,
            None,
        )
    }

    /// Prepare candidates with explicit detection policies, without changing dedup state.
    ///
    /// # Errors
    /// Returns normal scan/filter errors or [`crate::ScanAborted`]; no partial findings.
    #[cfg(all(feature = "validation", feature = "context"))]
    pub fn scan_blob_for_preparation_with_options_and_control(
        &self,
        blob: &Blob,
        path: &str,
        options: &crate::context::DetectionOptions,
        control: &ScanControl,
    ) -> Result<Vec<Finding>> {
        self.scan_blob_impl(blob, path, control, true, Some(options), None, None)
    }

    /// Scan while retaining compact full-match context for precise dependency windows
    /// and candidate ranking. No input payload or credential values are retained in context.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::scan_blob_at_path`].
    pub fn scan_blob_with_context(&self, blob: &Blob, path: &str) -> Result<crate::ScanOutput> {
        self.scan_blob_with_context_and_control(
            blob,
            path,
            &ScanControl::default(),
            false,
            #[cfg(feature = "context")]
            None,
        )
    }

    /// Native integration entrypoint; prefer `scan_blob_with_context` for normal scans.
    /// Explicit detection options use the same component policy as ordinary scans.
    /// Without options, component windows use full matches isolated by decoded buffer.
    #[doc(hidden)]
    pub fn scan_blob_with_context_and_control(
        &self,
        blob: &Blob,
        path: &str,
        control: &ScanControl,
        retain_unresolved: bool,
        #[cfg(feature = "context")] options: Option<&crate::context::DetectionOptions>,
    ) -> Result<crate::ScanOutput> {
        let mut context = crate::ScanContext::new(&self.rules_db);
        let findings = self.scan_blob_impl(
            blob,
            path,
            control,
            retain_unresolved,
            #[cfg(feature = "context")]
            options,
            Some(&mut context),
            None,
        )?;
        Ok(crate::ScanOutput { findings, context: Arc::new(context) })
    }

    /// Native integration entrypoint combining source metadata, detection policy,
    /// cancellation and the full-match context retained for credential assembly.
    #[doc(hidden)]
    pub fn scan_blob_with_context_and_attributes_and_control(
        &self,
        blob: &Blob,
        attributes: &BTreeMap<String, String>,
        control: &ScanControl,
        retain_unresolved: bool,
        #[cfg(feature = "context")] options: Option<&crate::context::DetectionOptions>,
    ) -> Result<crate::ScanOutput> {
        let mut context = crate::ScanContext::new(&self.rules_db);
        let findings = self.scan_blob_impl(
            blob,
            attributes.get("path").map_or("", String::as_str),
            control,
            retain_unresolved,
            #[cfg(feature = "context")]
            options,
            Some(&mut context),
            Some(attributes),
        )?;
        Ok(crate::ScanOutput { findings, context: Arc::new(context) })
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_blob_impl(
        &self,
        blob: &Blob,
        path: &str,
        control: &ScanControl,
        retain_unresolved: bool,
        #[cfg(feature = "context")] options: Option<&crate::context::DetectionOptions>,
        mut match_context: Option<&mut crate::ScanContext>,
        source_attributes: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<Finding>> {
        #[cfg(feature = "context")]
        let cli_match_semantics = options.is_some_and(|options| options.cli_match_semantics);
        #[cfg(not(feature = "context"))]
        let cli_match_semantics = false;
        let lookback = if cli_match_semantics { 4 * 1024 } else { RAW_MATCH_LOOKBACK };
        control.check()?;
        let attribute_key = if self.config.enable_dedup {
            source_attributes.map(serde_json::to_string).transpose()?.unwrap_or_default()
        } else {
            String::new()
        };
        // Check for dedup using full-content digest so equal-length >128 KiB
        // blobs that share identical 64 KiB ends cannot collide.
        let dedup_blob_id = if self.config.enable_dedup && !retain_unresolved {
            let id = if blob.bytes().len() <= 128 * 1024 {
                blob.id()
            } else {
                BlobId::compute_from_bytes(blob.bytes())
            };
            if self.seen_blobs.read().contains(&(id, path.to_owned(), attribute_key.clone())) {
                return Ok(Vec::new());
            }
            Some(id)
        } else {
            None
        };

        let bytes = blob.bytes();
        let path_only_rules =
            self.rules_db.path_only_rules_for_source(path, source_attributes, bytes)?;
        if bytes.is_empty() && path_only_rules.is_empty() {
            return Ok(Vec::new());
        }
        let betterleaks_path_prefiltered = match source_attributes {
            Some(attributes) => self.rules_db.is_source_prefiltered(path, attributes)?,
            None => self.rules_db.is_path_prefiltered(path)?,
        };
        if betterleaks_path_prefiltered && !self.rules_db.has_non_betterleaks_rules() {
            return Ok(Vec::new());
        }

        control.check()?;
        // Run Vectorscan to find candidate matches
        let mut raw_matches = Vec::new();
        let scan_result = self.scanner_pool.try_with(|scanner| {
            scanner.scan(bytes, |rule_id, from, to, _flags| {
                if control.check().is_err() {
                    return kingfisher_vectorscan::Scan::Terminate;
                }
                if (rule_id as usize) < self.rules_db.num_rules() {
                    raw_matches.push((rule_id as usize, from as usize, to as usize));
                }
                kingfisher_vectorscan::Scan::Continue
            })
        });
        control.check()?;
        scan_result??;
        // Early exit if no matches
        if raw_matches.is_empty()
            && path_only_rules.is_empty()
            && !self.config.enable_base64_decoding
        {
            return Ok(Vec::new());
        }

        // Lazily compute location mapping only when a finding actually needs line/column info.
        let loc_mapping: std::cell::OnceCell<LocationMapping> = std::cell::OnceCell::new();

        // Process matches through regex
        let mut findings: Vec<_> = path_only_rules
            .into_iter()
            .map(|(_rule_index, rule)| ScanFinding {
                finding: Finding {
                    rule_id: rule.id().to_owned(),
                    rule_name: rule.name().to_owned(),
                    confidence: rule.confidence(),
                    rule,
                    secret: String::new(),
                    location: FindingLocation::new(0, 0, 0, 0, 0, 0),
                    entropy: 0.0,
                    fingerprint: primitives::compute_finding_fingerprint(
                        path,
                        &blob.id().to_string(),
                        0,
                        0,
                    ),
                    captures: HashMap::new(),
                    is_base64_encoded: false,
                    blob_id: blob.id(),
                },
                association_span: OffsetSpan { start: 0, end: 0 },
                secret_span: OffsetSpan { start: 0, end: 0 },
                #[cfg(feature = "context")]
                rule_index: _rule_index,
                buffer_id: 0,
            })
            .collect();
        let mut seen_matches: FxHashSet<u64> = FxHashSet::default();
        let mut seen_raw_match_ends: FxHashSet<(usize, usize)> = FxHashSet::default();
        let mut seen_prefilter_rules: FxHashSet<usize> = FxHashSet::default();
        let mut previous_full_spans: FxHashMap<usize, primitives::MatchSpans> =
            FxHashMap::default();

        let mut candidate_indexes: FxHashMap<usize, primitives::CandidateMatchCache> =
            FxHashMap::default();
        let fragment_raw = std::cell::OnceCell::new();
        let filter_fragment = std::cell::OnceCell::new();
        let line_index = std::cell::OnceCell::new();
        let mut filter_lines = FxHashMap::default();
        let mut filter_line_cache = BetterleaksFilterLineCache::default();
        for (rule_id, _start, end) in raw_matches.into_iter().rev() {
            control.check()?;
            if betterleaks_path_prefiltered && self.rules_db.is_betterleaks_rule(rule_id) {
                continue;
            }
            let rule = match self.rules_db.get_rule(rule_id) {
                Some(r) => r,
                None => continue,
            };
            if rule.syntax().betterleaks_path_only
                || (!rule.is_runtime_dependency_helper()
                    && !rule.confidence().is_at_least(&rule.runtime_minimum_confidence()))
            {
                continue;
            }
            if !rule.matches_path(path) {
                continue;
            }

            let Some(confirmation_regex) = self.rules_db.anchored_regexes().get(rule_id) else {
                continue;
            };

            // Block-mode Vectorscan reports `from` as 0 unless SOM is enabled.
            let (mut scan_start, scan_end) = if self.rules_db.uses_vectorscan_prefilter(rule_id) {
                if !seen_prefilter_rules.insert(rule_id) {
                    continue;
                }
                (0, bytes.len())
            } else {
                if !seen_raw_match_ends.insert((rule_id, end)) {
                    continue;
                }
                if previous_full_spans.get(&rule_id).is_some_and(|spans| spans.contains_end(end)) {
                    continue;
                }
                let default_start = end.saturating_sub(lookback);
                let line_start = primitives::confirmation_line_floor(
                    &self.rules_db,
                    rule_id,
                    bytes,
                    default_start,
                    end,
                );
                (line_start, end)
            };
            let bounded_confirmation = !self.rules_db.uses_vectorscan_prefilter(rule_id);
            let candidate_index = if bounded_confirmation {
                candidate_indexes.entry(rule_id).or_default().get_or_try_insert_with(
                    bytes.len(),
                    scan_end - scan_start,
                    || {
                        primitives::CandidateMatchIndex::with_control(
                            confirmation_regex,
                            bytes,
                            control,
                            self.rules_db.confirmation_maximum_len(rule_id),
                            self.rules_db.confirmation_match_maximum_len(rule_id),
                            self.rules_db.confirmation_prefix_stable(rule_id),
                            self.rules_db.confirmation_line_restart_safe(rule_id),
                        )
                    },
                )?
            } else {
                None
            };
            let mut endpoint_match = None;
            loop {
                control.check()?;
                let haystack = &bytes[scan_start..scan_end];
                let mut confirmed = false;

                if !self.rules_db.confirmation_guard_matches(rule_id, haystack) {
                    if bounded_confirmation
                        && self
                            .rules_db
                            .confirmation_match_maximum_len(rule_id)
                            .is_some_and(|max_len| haystack.len() >= max_len)
                    {
                        endpoint_match = Some(false);
                    }
                    if !primitives::confirmation_needs_wider_window(
                        &self.rules_db,
                        rule_id,
                        false,
                        bytes,
                        scan_start,
                        scan_end,
                        &mut endpoint_match,
                    ) {
                        break;
                    }
                    let lookback = (scan_end - scan_start).max(1);
                    let widened = scan_end.saturating_sub(lookback.saturating_mul(2));
                    scan_start = primitives::confirmation_line_floor(
                        &self.rules_db,
                        rule_id,
                        bytes,
                        widened,
                        scan_end,
                    );
                    continue;
                }

                let (mut captures, capture_offset) = if bounded_confirmation {
                    let (captures, _, offset) =
                        primitives::bounded_confirmation_captures_with_control(
                            &self.rules_db,
                            rule_id,
                            confirmation_regex,
                            candidate_index,
                            bytes,
                            scan_start,
                            scan_end,
                            control,
                        )?;
                    (captures, offset)
                } else if let Some(index) = candidate_index {
                    (
                        index.captures_with_control(
                            confirmation_regex,
                            if self.rules_db.confirmation_prefix_stable(rule_id) {
                                None
                            } else {
                                self.rules_db.endpoint_regex(rule_id)
                            },
                            haystack,
                            scan_start,
                            control,
                        )?,
                        scan_start,
                    )
                } else {
                    (
                        crate::confirmation::IndexedCaptures::replay(
                            confirmation_regex,
                            haystack,
                            self.rules_db.replay_regex(rule_id),
                        ),
                        scan_start,
                    )
                };
                while let Some(captures) = captures.next_with_control(control)? {
                    control.check()?;
                    let full_capture = captures.get(0).unwrap();
                    let match_start = capture_offset + full_capture.start();
                    let match_end = capture_offset + full_capture.end();
                    // confirmation_needs_wider_window relies on rejecting interior matches.
                    if bounded_confirmation
                        && ((scan_start > 0 && match_start == scan_start) || match_end != scan_end)
                    {
                        continue;
                    }
                    confirmed = true;
                    let full_capture_span = OffsetSpan::from_range(match_start..match_end);
                    // Whole-blob PREFILTER confirmation runs once per rule, so rejected
                    // spans cannot be replayed and need no full-span history.
                    if bounded_confirmation
                        && !primitives::record_indexed_match(
                            &mut previous_full_spans,
                            rule_id,
                            full_capture_span,
                        )
                    {
                        continue;
                    }

                    // A keyword rejection filters a confirmed match; it must not
                    // widen the confirmation window or rescan earlier matches.
                    if !rule.matches_keywords(full_capture.as_bytes())
                        && !rule.matches_keywords(bytes)
                    {
                        continue;
                    }

                    // Get the primary secret value
                    let secret_capture = primitives::find_secret_capture_with_group(
                        confirmation_regex,
                        &captures,
                        rule.betterleaks_secret_group(),
                    );
                    let secret_bytes = secret_capture.as_bytes();

                    // Check entropy
                    let min_entropy =
                        self.config.min_entropy_override.unwrap_or(rule.min_entropy());
                    let entropy = calculate_shannon_entropy(secret_bytes);
                    if entropy <= min_entropy {
                        debug!("Skipping low entropy match: {:.2} <= {:.2}", entropy, min_entropy);
                        continue;
                    }

                    if !primitives::check_pattern_requirements(
                        &rule,
                        confirmation_regex,
                        &captures,
                        full_capture.as_bytes(),
                        secret_bytes,
                        true,
                    ) {
                        continue;
                    }

                    #[cfg(feature = "validation")]
                    if !primitives::check_uri_validation(
                        &rule,
                        confirmation_regex,
                        &captures,
                        secret_bytes,
                    ) {
                        continue;
                    }

                    let mut capture_map = None;
                    let filter_outcome = if let Some(expression) = rule.betterleaks_filter() {
                        Some('filter: {
                            let secret = String::from_utf8_lossy(secret_bytes);
                            let expression = match self
                                .rules_db
                                .evaluate_betterleaks_filter_prefix(expression, &secret)?
                            {
                                Some(BetterleaksFilterPrefix::Complete(outcome)) => {
                                    break 'filter outcome;
                                }
                                Some(BetterleaksFilterPrefix::Remainder(expression)) => expression,
                                None => expression,
                            };
                            let full_match = String::from_utf8_lossy(full_capture.as_bytes());
                            let fragment_raw =
                                fragment_raw.get_or_init(|| String::from_utf8_lossy(bytes));
                            let match_start_idx = capture_offset + full_capture.start();
                            let match_end_idx = capture_offset + full_capture.end();
                            let (match_line_start_idx, match_line_end_idx) = line_index
                                .get_or_init(|| crate::line_index::LineIndex::new(bytes))
                                .bounds(match_start_idx, match_end_idx);
                            let line = filter_line(
                                bytes,
                                match fragment_raw {
                                    std::borrow::Cow::Borrowed(text) => Some(*text),
                                    _ => None,
                                },
                                (match_line_start_idx, match_line_end_idx),
                                line_index.get().unwrap(),
                                &mut filter_lines,
                            );
                            let context = BetterleaksFilterContext {
                                attributes: source_attributes,
                                path,
                                secret: &secret,
                                full_match: &full_match,
                                line: &line,
                                fragment_raw,
                                match_start_idx,
                                match_end_idx,
                                match_line_start_idx,
                                match_line_end_idx,
                                rule_id: rule.id(),
                                description: rule.name(),
                                captures: named_captures(confirmation_regex, &captures),
                            };
                            let outcome = self.rules_db.evaluate_betterleaks_filter_with_caches(
                                expression,
                                &context,
                                match_line_start_idx..match_line_end_idx,
                                &mut filter_line_cache,
                                filter_fragment
                                    .get_or_init(|| BetterleaksFilterFragment::new(fragment_raw)),
                            )?;
                            capture_map = Some(context.captures);
                            outcome
                        })
                    } else {
                        None
                    };
                    if filter_outcome.is_some_and(|outcome| outcome.discard) {
                        continue;
                    }

                    // Compute match key for dedup
                    let offset_start = capture_offset + secret_capture.start();
                    let offset_end = capture_offset + secret_capture.end();
                    let match_key = primitives::compute_match_key(
                        secret_bytes,
                        rule.id().as_bytes(),
                        offset_start,
                        offset_end,
                    );
                    if !seen_matches.insert(match_key) {
                        continue;
                    }

                    // Build the finding
                    let offset_span = OffsetSpan::from_range(offset_start..offset_end);
                    let source_span = loc_mapping
                        .get_or_init(|| LocationMapping::new(bytes))
                        .get_source_span(&offset_span);

                    let secret = String::from_utf8_lossy(secret_bytes).to_string();

                    let fingerprint = primitives::compute_finding_fingerprint(
                        &secret,
                        &blob.id().to_string(),
                        offset_span.start as u64,
                        offset_span.end as u64,
                    );

                    findings.push(ScanFinding {
                        finding: Finding {
                            rule: Arc::clone(&rule),
                            rule_id: rule.id().to_string(),
                            rule_name: rule.name().to_string(),
                            secret,
                            location: FindingLocation::new(
                                offset_span.start,
                                offset_span.end,
                                source_span.start.line,
                                source_span.start.column,
                                source_span.end.line,
                                source_span.end.column,
                            ),
                            confidence: rule.confidence(),
                            entropy,
                            fingerprint,
                            captures: capture_map
                                .unwrap_or_else(|| named_captures(confirmation_regex, &captures))
                                .into_iter()
                                .collect::<HashMap<_, _>>(),
                            is_base64_encoded: false,
                            blob_id: blob.id(),
                        },
                        association_span: full_capture_span,
                        secret_span: offset_span,
                        #[cfg(feature = "context")]
                        rule_index: rule_id,
                        buffer_id: 0,
                    });
                }

                if !primitives::confirmation_needs_wider_window(
                    &self.rules_db,
                    rule_id,
                    confirmed,
                    bytes,
                    scan_start,
                    scan_end,
                    &mut endpoint_match,
                ) {
                    break;
                }

                // Keep the bounded fast path for ordinary candidates and widen only when exact
                // confirmation may exceed it or recover a different iterator alignment.
                let lookback = (scan_end - scan_start).max(1);
                let widened = scan_end.saturating_sub(lookback.saturating_mul(2));
                scan_start = primitives::confirmation_line_floor(
                    &self.rules_db,
                    rule_id,
                    bytes,
                    widened,
                    scan_end,
                );
            }
        }

        if let Some(context) = match_context.as_deref_mut() {
            context.record(bytes, &mut findings, 0, control)?;
        }

        // Scan Base64-encoded content
        if self.config.enable_base64_decoding {
            let b64_findings = self.scan_base64_content(
                blob,
                path,
                betterleaks_path_prefiltered,
                &loc_mapping,
                &mut seen_matches,
                control,
                #[cfg(feature = "context")]
                options,
                match_context.as_deref_mut(),
                source_attributes,
            )?;
            findings.extend(b64_findings);
        }

        control.check()?;
        if findings.is_empty() {
            return Ok(Vec::new());
        }

        #[cfg(feature = "context")]
        if let Some(options) = options {
            crate::context::filter_findings(
                &self.rules_db,
                blob,
                path,
                &mut findings,
                options,
                control,
            )?;
        }
        if !retain_unresolved {
            let component_context = match_context.as_deref();
            // Retaining metadata must not override an explicit detection policy.
            // Keep the no-options context API's full-match/buffer-local contract.
            #[cfg(feature = "context")]
            let component_context = component_context.filter(|_| options.is_none());
            if let Some(context) = component_context {
                enforce_context_components(&mut findings, context, control)?;
            } else {
                enforce_betterleaks_components(&mut findings, bytes, cli_match_semantics, control)?;
            }
        }
        if cli_match_semantics {
            let keep = crate::postprocess::credential_uri_keep(
                findings.iter().map(|f| (f.rule.as_ref(), f.association_span, f.secret.as_bytes())),
                control,
            )?;
            let mut index = 0;
            findings.retain(|_| {
                let retain = keep[index];
                index += 1;
                retain
            });
        }
        control.check()?;
        if !retain_unresolved {
            // Ordinary specificity comparisons need no component line table. Build it only if
            // the CLI-compatible dependency callback actually evaluates a component window.
            let line_starts_for_specificity = std::cell::OnceCell::new();
            let specificity_context = match_context.as_deref();
            #[cfg(feature = "context")]
            let specificity_context = specificity_context.filter(|_| options.is_none());
            let keep = crate::postprocess::specificity_keep(
                findings.iter().map(|f| (f.rule.as_ref(), f.location.line, f.secret.as_bytes())),
                |primary, component, dependency| {
                    let primary = &findings[primary];
                    let component = &findings[component];
                    if let Some(context) = specificity_context
                        && let (Some(primary), Some(component)) =
                            (context.get(primary), context.get(component))
                    {
                        return primary.buffer == component.buffer
                            && FindingWindow::parse(
                                &primary.location,
                                dependency.within.as_deref().unwrap_or("0"),
                            )
                            .contains_location(&component.location);
                    }
                    if cli_match_semantics {
                        crate::postprocess::parse_component_window(
                            dependency.within.as_deref().unwrap_or("0"),
                        )
                        .is_some_and(|window| {
                            crate::postprocess::component_is_within_window(
                                bytes.len(),
                                line_starts_for_specificity.get_or_init(|| {
                                    use bstr::ByteSlice;
                                    std::iter::once(0)
                                        .chain(bytes.find_iter(b"\n").map(|offset| offset + 1))
                                        .collect::<Vec<_>>()
                                }),
                                primary.association_span,
                                component.association_span,
                                window,
                            )
                        })
                    } else {
                        FindingWindow::parse(
                            &primary.location,
                            dependency.within.as_deref().unwrap_or("0"),
                        )
                        .contains(component)
                    }
                },
                control,
            )?;
            let mut hidden_rules = FxHashMap::default();
            let mut index = 0;
            findings.retain_mut(|finding| {
                if keep.keep[index] && keep.suppress_reporting[index] && finding.rule.visible() {
                    let old_rule = Arc::as_ptr(&finding.rule) as usize;
                    finding.finding.rule =
                        Arc::clone(hidden_rules.entry(old_rule).or_insert_with(|| {
                            let mut hidden = finding.rule.as_ref().clone();
                            hidden.suppress_runtime_reporting();
                            Arc::new(hidden)
                        }));
                    if let Some(context) = match_context.as_deref_mut() {
                        context.remap_rule_identity(finding, old_rule);
                    }
                }
                let retain = keep.keep[index];
                index += 1;
                retain
            });
            deduplicate_imported_catalog_findings(&mut findings, cli_match_semantics, control)?;
        }
        control.check()?;

        // Redact only after dependency matching and fingerprint calculation.
        if self.config.redact_secrets {
            for finding in &mut findings {
                control.check()?;
                finding.secret = "[REDACTED]".to_owned();
                for value in finding.captures.values_mut() {
                    *value = "[REDACTED]".to_owned();
                }
            }
        }
        control.check()?;
        // Mark blob as seen for dedup
        if let Some(dedup_id) = dedup_blob_id
            && !findings.is_empty()
        {
            self.seen_blobs.write().insert((dedup_id, path.to_owned(), attribute_key));
        }

        Ok(findings.into_iter().map(|matched| matched.finding).collect())
    }

    /// Resets the deduplication state.
    ///
    /// Call this to clear the seen blobs cache if you want to rescan
    /// previously scanned content. Scans already in flight can still commit entries
    /// after the reset; wait for them to finish before resetting for a fresh batch.
    pub fn reset_dedup(&self) {
        self.seen_blobs.write().clear();
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_base64_content<'b>(
        &self,
        blob: &'b Blob<'_>,
        path: &str,
        betterleaks_path_prefiltered: bool,
        loc_mapping: &std::cell::OnceCell<LocationMapping<'b>>,
        seen_matches: &mut FxHashSet<u64>,
        control: &ScanControl,
        #[cfg(feature = "context")] options: Option<&crate::context::DetectionOptions>,
        mut match_context: Option<&mut crate::ScanContext>,
        source_attributes: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<ScanFinding>> {
        let mut findings = Vec::new();
        let bytes = blob.bytes();
        #[cfg(feature = "context")]
        let cli_match_semantics = options.is_some_and(|o| o.cli_match_semantics);
        #[cfg(not(feature = "context"))]
        let cli_match_semantics = false;

        #[cfg(feature = "context")]
        let (max_depth, max_input_bytes) =
            options.map_or((1, None), |o| (o.base64_max_depth, o.base64_max_input_bytes));
        #[cfg(not(feature = "context"))]
        let (max_depth, max_input_bytes) = (1, None::<usize>);
        if max_depth == 0 || max_input_bytes.is_some_and(|limit| bytes.len() > limit) {
            return Ok(findings);
        }
        let mut b64_items: Vec<_> = primitives::get_base64_strings_with_control(bytes, control)?
            .into_iter()
            .map(|item| (item, 1))
            .collect();
        // Preserve legacy first-layer order; CLI-compatible scans use a stack for nested decoding.
        if max_depth == 1 {
            b64_items.reverse();
        }
        let mut buffer_id = 0;
        while let Some((item, depth)) = b64_items.pop() {
            control.check()?;
            buffer_id += 1;
            let buffer_start = findings.len();
            // CLI spans belong to this decoded buffer. Legacy scans retain their
            // historical source-span deduplication across first-layer buffers.
            let mut decoded_seen_matches = FxHashSet::default();
            let seen_matches =
                if cli_match_semantics { &mut decoded_seen_matches } else { &mut *seen_matches };
            let fragment_raw = std::cell::OnceCell::new();
            let filter_fragment = std::cell::OnceCell::new();
            let line_index = std::cell::OnceCell::new();
            let mut filter_lines = FxHashMap::default();
            let mut filter_line_cache = BetterleaksFilterLineCache::default();
            let mut candidate_rule_ids = Vec::new();
            let mut seen_candidate_rules = FxHashSet::default();
            let scan_result = self.scanner_pool.try_with(|scanner| {
                scanner.scan(&item.decoded, |rule_id, _from, _to, _flags| {
                    if control.check().is_err() {
                        return kingfisher_vectorscan::Scan::Terminate;
                    }
                    let rule_id = rule_id as usize;
                    if rule_id < self.rules_db.num_rules() && seen_candidate_rules.insert(rule_id) {
                        candidate_rule_ids.push(rule_id);
                    }
                    kingfisher_vectorscan::Scan::Continue
                })
            });
            control.check()?;
            scan_result??;
            for rule_id in candidate_rule_ids {
                control.check()?;
                if betterleaks_path_prefiltered && self.rules_db.is_betterleaks_rule(rule_id) {
                    continue;
                }
                let Some(rule) = self.rules_db.get_rule(rule_id) else {
                    continue;
                };
                if rule.syntax().betterleaks_path_only
                    || (!rule.is_runtime_dependency_helper()
                        && !rule.confidence().is_at_least(&rule.runtime_minimum_confidence()))
                {
                    continue;
                }
                if !rule.matches_path(path) {
                    continue;
                }
                let regex = &self.rules_db.anchored_regexes()[rule_id];

                for captures in regex.captures_iter(&item.decoded) {
                    control.check()?;
                    let full_capture = captures.get(0).expect("regex captures include group zero");
                    if !rule.matches_keywords(full_capture.as_bytes())
                        && !rule.matches_keywords(&item.decoded)
                    {
                        continue;
                    }
                    let secret_capture = primitives::find_secret_capture_with_group(
                        regex,
                        &captures,
                        rule.betterleaks_secret_group(),
                    );
                    let secret_bytes = secret_capture.as_bytes();

                    let min_entropy =
                        self.config.min_entropy_override.unwrap_or(rule.min_entropy());
                    let entropy = calculate_shannon_entropy(secret_bytes);
                    if entropy <= min_entropy {
                        continue;
                    }

                    if !primitives::check_pattern_requirements(
                        &rule,
                        regex,
                        &captures,
                        full_capture.as_bytes(),
                        secret_bytes,
                        true,
                    ) {
                        continue;
                    }

                    #[cfg(feature = "validation")]
                    if !primitives::check_uri_validation(&rule, regex, &captures, secret_bytes) {
                        continue;
                    }

                    let mut capture_map = None;
                    let filter_outcome = if let Some(expression) = rule.betterleaks_filter() {
                        Some('filter: {
                            let secret = String::from_utf8_lossy(secret_bytes);
                            let expression = match self
                                .rules_db
                                .evaluate_betterleaks_filter_prefix(expression, &secret)?
                            {
                                Some(BetterleaksFilterPrefix::Complete(outcome)) => {
                                    break 'filter outcome;
                                }
                                Some(BetterleaksFilterPrefix::Remainder(expression)) => expression,
                                None => expression,
                            };
                            let full_match = String::from_utf8_lossy(full_capture.as_bytes());
                            let fragment_raw =
                                fragment_raw.get_or_init(|| String::from_utf8_lossy(&item.decoded));
                            let (match_line_start_idx, match_line_end_idx) = line_index
                                .get_or_init(|| crate::line_index::LineIndex::new(&item.decoded))
                                .bounds(full_capture.start(), full_capture.end());
                            let line = filter_line(
                                &item.decoded,
                                match fragment_raw {
                                    std::borrow::Cow::Borrowed(text) => Some(*text),
                                    _ => None,
                                },
                                (match_line_start_idx, match_line_end_idx),
                                line_index.get().unwrap(),
                                &mut filter_lines,
                            );
                            let context = BetterleaksFilterContext {
                                attributes: source_attributes,
                                path,
                                secret: &secret,
                                full_match: &full_match,
                                line: &line,
                                fragment_raw,
                                match_start_idx: full_capture.start(),
                                match_end_idx: full_capture.end(),
                                match_line_start_idx,
                                match_line_end_idx,
                                rule_id: rule.id(),
                                description: rule.name(),
                                captures: named_captures(regex, &captures),
                            };
                            let outcome = self.rules_db.evaluate_betterleaks_filter_with_caches(
                                expression,
                                &context,
                                match_line_start_idx..match_line_end_idx,
                                &mut filter_line_cache,
                                filter_fragment
                                    .get_or_init(|| BetterleaksFilterFragment::new(fragment_raw)),
                            )?;
                            capture_map = Some(context.captures);
                            outcome
                        })
                    } else {
                        None
                    };
                    if filter_outcome.is_some_and(|outcome| outcome.discard) {
                        continue;
                    }

                    // CLI-compatible association coordinates translate decoded
                    // offsets from the outer encoded start, at every depth.
                    // They are synthetic, not byte positions in the source.
                    // Public locations always cover the outer encoded span.
                    let key_span = if cli_match_semantics {
                        OffsetSpan::from_range(
                            (item.pos_start + secret_capture.start())
                                ..(item.pos_start + secret_capture.end()),
                        )
                    } else {
                        OffsetSpan::from_range(item.pos_start..item.pos_end)
                    };
                    let match_key = primitives::compute_match_key(
                        secret_bytes,
                        rule.id().as_bytes(),
                        key_span.start,
                        key_span.end,
                    );
                    if !seen_matches.insert(match_key) {
                        continue;
                    }

                    let offset_span = OffsetSpan::from_range(item.pos_start..item.pos_end);
                    let source_span = loc_mapping
                        .get_or_init(|| LocationMapping::new(bytes))
                        .get_source_span(&offset_span);

                    let secret = String::from_utf8_lossy(secret_bytes).to_string();

                    let fingerprint = primitives::compute_finding_fingerprint(
                        &secret,
                        &blob.id().to_string(),
                        offset_span.start as u64,
                        offset_span.end as u64,
                    );

                    findings.push(ScanFinding {
                        finding: Finding {
                            rule: Arc::clone(&rule),
                            rule_id: rule.id().to_string(),
                            rule_name: rule.name().to_string(),
                            secret,
                            location: FindingLocation::new(
                                offset_span.start,
                                offset_span.end,
                                source_span.start.line,
                                source_span.start.column,
                                source_span.end.line,
                                source_span.end.column,
                            ),
                            confidence: rule.confidence(),
                            entropy,
                            fingerprint,
                            captures: capture_map
                                .unwrap_or_else(|| named_captures(regex, &captures))
                                .into_iter()
                                .collect::<HashMap<_, _>>(),
                            is_base64_encoded: true,
                            blob_id: blob.id(),
                        },
                        association_span: OffsetSpan::from_range(
                            (item.pos_start + full_capture.start())
                                ..(item.pos_start + full_capture.end()),
                        ),
                        secret_span: OffsetSpan::from_range(
                            (item.pos_start + secret_capture.start())
                                ..(item.pos_start + secret_capture.end()),
                        ),
                        #[cfg(feature = "context")]
                        rule_index: rule_id,
                        buffer_id,
                    });
                }
            }
            if let Some(context) = match_context.as_deref_mut() {
                context.record(
                    &item.decoded,
                    &mut findings[buffer_start..],
                    item.pos_start,
                    control,
                )?;
            }
            if depth < max_depth {
                for nested in primitives::get_base64_strings_with_control(&item.decoded, control)? {
                    b64_items.push((
                        primitives::DecodedData {
                            decoded: nested.decoded,
                            pos_start: item.pos_start,
                            pos_end: item.pos_end,
                        },
                        depth + 1,
                    ));
                }
            }
        }

        Ok(findings)
    }
}

fn deduplicate_imported_catalog_findings(
    findings: &mut Vec<ScanFinding>,
    cli_match_semantics: bool,
    control: &ScanControl,
) -> Result<()> {
    let keep = crate::postprocess::catalog_keep(
        findings.iter().map(|finding| {
            (
                finding.rule.as_ref(),
                if cli_match_semantics {
                    finding.secret_span
                } else {
                    OffsetSpan::from_range(
                        finding.location.start_offset..finding.location.end_offset,
                    )
                },
            )
        }),
        control,
    )?;
    let mut index = 0;
    findings.retain(|_| {
        let retain = keep[index];
        index += 1;
        retain
    });
    Ok(())
}

fn enforce_context_components(
    findings: &mut Vec<ScanFinding>,
    context: &crate::ScanContext,
    control: &ScanControl,
) -> Result<()> {
    let dependencies = |primary: &ScanFinding| {
        primary
            .rule
            .syntax()
            .depends_on_rule
            .iter()
            .flatten()
            .filter(|dep| !dep.optional && dep.within.is_some())
            .count()
    };
    let counts: Vec<_> = findings.iter().map(dependencies).collect();
    if counts.iter().all(|&count| count == 0) {
        return Ok(());
    }
    type Entries<'a> = Vec<(&'a str, usize, usize)>;
    let mut buffers: BTreeMap<usize, (Entries<'_>, Entries<'_>)> = BTreeMap::new();
    for (index, finding) in findings.iter().enumerate() {
        control.check()?;
        let Some(metadata) = context.get(finding) else {
            continue;
        };
        let (offsets, lines) = buffers.entry(metadata.buffer).or_default();
        offsets.push((&finding.rule_id, metadata.location.start_offset, index));
        lines.push((&finding.rule_id, metadata.location.line, index));
    }
    let mut buffers: BTreeMap<_, _> = buffers
        .into_iter()
        .map(|(buffer, (offsets, lines))| {
            (
                buffer,
                (
                    crate::postprocess::RuleMatchIndex::new(offsets),
                    crate::postprocess::RuleMatchIndex::new(lines),
                ),
            )
        })
        .collect();
    let keep = crate::components::dependency_keep(
        &counts,
        &mut buffers,
        |buffers, primary_index, dependency_index| {
            let primary = &findings[primary_index];
            let dependency = primary
                .rule
                .syntax()
                .depends_on_rule
                .iter()
                .flatten()
                .filter(|dep| !dep.optional && dep.within.is_some())
                .nth(dependency_index)
                .unwrap();
            let metadata = context.get(primary).unwrap();
            let window =
                FindingWindow::parse(&metadata.location, dependency.within.as_deref().unwrap());
            let (offsets, lines) = &buffers[&metadata.buffer];
            let (index, range) = match &window {
                FindingWindow::Offsets(range) => (offsets, range.clone()),
                FindingWindow::Lines(range, _) => (lines, range.clone()),
                FindingWindow::Any => (offsets, 0..usize::MAX),
                FindingWindow::Invalid => return Ok(None),
            };
            for &(_, candidate) in index.candidates(&dependency.rule_id, range) {
                control.check()?;
                if window.contains_location(&context.get(&findings[candidate]).unwrap().location) {
                    return Ok(Some(candidate));
                }
            }
            Ok(None)
        },
        |buffers, index| {
            let finding = &findings[index];
            let metadata = context.get(finding).unwrap();
            let (offsets, lines) = buffers.get_mut(&metadata.buffer).unwrap();
            offsets.remove(&finding.rule_id, metadata.location.start_offset, index);
            lines.remove(&finding.rule_id, metadata.location.line, index);
        },
        control,
    )?;
    let mut index = 0;
    findings.retain(|_| {
        let retained = keep[index];
        index += 1;
        retained
    });
    Ok(())
}

fn enforce_betterleaks_components(
    findings: &mut Vec<ScanFinding>,
    bytes: &[u8],
    cli_match_semantics: bool,
    control: &ScanControl,
) -> Result<()> {
    if !findings.iter().any(|finding| {
        finding
            .rule
            .syntax()
            .depends_on_rule
            .iter()
            .flatten()
            .any(|dependency| !dependency.optional && dependency.within.is_some())
    }) {
        return Ok(());
    }
    let mut line_starts = vec![0];
    for (chunk, data) in bytes.chunks(64 * 1024).enumerate() {
        use bstr::ByteSlice;
        control.check()?;
        line_starts.extend(data.find_iter(b"\n").map(|offset| chunk * 64 * 1024 + offset + 1));
    }
    let association_start = |f: &ScanFinding| {
        if cli_match_semantics { f.association_span.start } else { f.location.start_offset }
    };
    let offsets = crate::postprocess::RuleMatchIndex::new(
        findings
            .iter()
            .enumerate()
            .map(|(index, finding)| (finding.rule_id.as_str(), association_start(finding), index)),
    );
    let lines = crate::postprocess::RuleMatchIndex::new(
        findings
            .iter()
            .enumerate()
            .map(|(index, finding)| (finding.rule_id.as_str(), finding.location.line, index)),
    );
    fn dependencies(
        primary: &ScanFinding,
    ) -> impl Iterator<Item = &kingfisher_rules::DependsOnRule> {
        primary
            .rule
            .syntax()
            .depends_on_rule
            .iter()
            .flatten()
            .filter(|dependency| !dependency.optional && dependency.within.is_some())
    }
    let counts: Vec<_> = findings.iter().map(|primary| dependencies(primary).count()).collect();
    let keep = crate::components::dependency_keep(
        &counts,
        &mut (offsets, lines),
        |(offsets, lines), primary_index, dependency_index| {
            let primary = &findings[primary_index];
            let dependency = dependencies(primary).nth(dependency_index).unwrap();
            let within = dependency.within.as_deref().unwrap();
            let window = FindingWindow::parse(&primary.location, within);
            let component_window = crate::postprocess::parse_component_window(within);
            let (index, range) = if cli_match_semantics {
                (
                    offsets,
                    component_window.map_or(0..0, |window| {
                        crate::postprocess::component_candidate_range_with_window(
                            bytes.len(),
                            &line_starts,
                            primary.association_span,
                            window,
                        )
                    }),
                )
            } else {
                match &window {
                    FindingWindow::Offsets(range) => (offsets, range.clone()),
                    FindingWindow::Lines(range, Some(columns))
                        if range.end.min(line_starts.len().saturating_add(1))
                            == range.start.max(1).saturating_add(1) =>
                    {
                        let start = line_starts[range.start.max(1) - 1];
                        (
                            offsets,
                            start.saturating_add(columns.start)..start.saturating_add(columns.end),
                        )
                    }
                    FindingWindow::Lines(range, _) => (lines, range.clone()),
                    FindingWindow::Any => (offsets, 0..usize::MAX),
                    FindingWindow::Invalid => (offsets, 0..0),
                }
            };
            for &(_, candidate_index) in index.candidates(&dependency.rule_id, range) {
                control.check()?;
                let candidate = &findings[candidate_index];
                if if cli_match_semantics {
                    component_window.is_some_and(|window| {
                        crate::postprocess::component_is_within_window(
                            bytes.len(),
                            &line_starts,
                            primary.association_span,
                            candidate.association_span,
                            window,
                        )
                    })
                } else {
                    window.contains(candidate)
                } {
                    return Ok(Some(candidate_index));
                }
            }
            Ok(None)
        },
        |(offsets, lines), primary_index| {
            let primary = &findings[primary_index];
            offsets.remove(&primary.rule_id, association_start(primary), primary_index);
            lines.remove(&primary.rule_id, primary.location.line, primary_index);
        },
        control,
    )?;

    let mut index = 0;
    findings.retain(|_| {
        let retain = keep[index];
        index += 1;
        retain
    });
    Ok(())
}

enum FindingWindow {
    Any,
    Invalid,
    Offsets(std::ops::Range<usize>),
    Lines(std::ops::Range<usize>, Option<std::ops::Range<usize>>),
}

impl FindingWindow {
    fn parse(primary: &FindingLocation, within: &str) -> Self {
        let within = within.trim();
        if within.is_empty() || within == "0" {
            return Self::Any;
        }

        let mut cols_before = 0;
        let mut cols_after = 0;
        let mut lines_before = None;
        let mut lines_after = None;
        for token in within.split(',').map(str::trim) {
            let (direction, amount_and_unit) = match token.as_bytes().first() {
                Some(b'+' | b'-') => (token.as_bytes()[0], &token[1..]),
                _ => (b' ', token),
            };
            let is_lines = amount_and_unit.ends_with(['L', 'l']);
            let amount =
                amount_and_unit.strip_suffix(['L', 'l', 'C', 'c']).unwrap_or(amount_and_unit);
            let Ok(mut amount) = amount.parse::<usize>() else {
                return Self::Invalid;
            };
            if is_lines {
                amount = amount.saturating_sub(1);
                if direction != b'+' {
                    lines_before = Some(lines_before.unwrap_or(0).max(amount));
                }
                if direction != b'-' {
                    lines_after = Some(lines_after.unwrap_or(0).max(amount));
                }
            } else {
                if direction != b'+' {
                    cols_before = cols_before.max(amount);
                }
                if direction != b'-' {
                    cols_after = cols_after.max(amount);
                }
            }
        }

        if lines_before.is_none() && lines_after.is_none() {
            return Self::Offsets(
                primary.start_offset.saturating_sub(cols_before)
                    ..primary.end_offset.saturating_add(cols_after),
            );
        }
        let columns = (primary.line == primary.end_line && (cols_before > 0 || cols_after > 0))
            .then(|| {
                primary.column.saturating_sub(cols_before)
                    ..primary.end_column.saturating_add(cols_after)
            });
        Self::Lines(
            primary.line.saturating_sub(lines_before.unwrap_or_default())
                ..primary
                    .end_line
                    .saturating_add(lines_after.unwrap_or_default())
                    .saturating_add(1),
            columns,
        )
    }

    fn contains(&self, component: &Finding) -> bool {
        self.contains_location(&component.location)
    }

    fn contains_location(&self, component: &FindingLocation) -> bool {
        match self {
            Self::Any => true,
            Self::Invalid => false,
            Self::Offsets(range) => range.contains(&component.start_offset),
            Self::Lines(lines, columns) => {
                lines.contains(&component.line)
                    && columns.as_ref().is_none_or(|range| range.contains(&component.column))
            }
        }
    }
}

#[cfg(feature = "validation")]
pub(crate) fn finding_is_within(primary: &Finding, component: &Finding, within: &str) -> bool {
    locations_are_within(&primary.location, &component.location, within)
}

#[cfg(feature = "validation")]
pub(crate) fn locations_are_within(
    primary: &FindingLocation,
    component: &FindingLocation,
    within: &str,
) -> bool {
    let window = FindingWindow::parse(primary, within);
    window.contains_location(component)
}

fn named_captures(
    regex: &regex::bytes::Regex,
    captures: &regex::bytes::Captures<'_>,
) -> BTreeMap<String, String> {
    regex
        .capture_names()
        .flatten()
        .filter_map(|name| {
            captures.name(name).map(|capture| {
                (name.to_string(), String::from_utf8_lossy(capture.as_bytes()).into_owned())
            })
        })
        .collect()
}

// Valid UTF-8 fragments let line filters borrow without revalidating each long line.
// For lossy input, cache only complete individual lines: their total storage is bounded
// by the input, even when many multiline matches overlap.
fn filter_line<'a>(
    bytes: &[u8],
    fragment: Option<&'a str>,
    (start, end): (usize, usize),
    line_index: &crate::line_index::LineIndex<'_>,
    cache: &'a mut FxHashMap<(usize, usize), String>,
) -> std::borrow::Cow<'a, str> {
    if let Some(text) = fragment {
        return std::borrow::Cow::Borrowed(&text[start..end]);
    }
    let line = &bytes[start..end];
    if line_index.is_single_line(start, end) {
        std::borrow::Cow::Borrowed(
            cache
                .entry((start, end))
                .or_insert_with(|| String::from_utf8_lossy(line).into_owned())
                .as_str(),
        )
    } else {
        std::borrow::Cow::Owned(String::from_utf8_lossy(line).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kingfisher_rules::{BetterleaksExpr, Confidence, Rule, RuleSyntax, get_builtin_rules};

    fn create_test_scanner_with_engine(vectorscan_compatible: bool) -> Scanner {
        let rules = vec![Rule::new(RuleSyntax {
            id: "test.secret".to_string(),
            name: "Test Secret".to_string(),
            pattern: r"secret_[a-z]{4}[0-9]{4}".to_string(),
            min_entropy: 2.0,
            confidence: Confidence::Medium,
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
            vectorscan_compatible,
            fallbacks: Vec::new(),
        })];

        let rules_db = Arc::new(RulesDatabase::from_rules(rules).unwrap());
        Scanner::new(rules_db)
    }

    fn create_test_scanner() -> Scanner {
        create_test_scanner_with_engine(true)
    }

    #[cfg(feature = "context")]
    #[test]
    fn interruption_during_context_never_returns_partial_findings_or_commits_dedup() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let rules = Arc::new(
            RulesDatabase::from_rules(vec![Rule::new(RuleSyntax::new(
                "acme.context",
                "Context",
                r"(demo_[a-z0-9]{16})",
            ))])
            .unwrap(),
        );
        for (reason, markup) in [crate::ScanAborted::Cancelled, crate::ScanAborted::TimedOut]
            .into_iter()
            .flat_map(|reason| [(reason, false), (reason, true)])
        {
            let scanner = Scanner::with_config(
                Arc::clone(&rules),
                ScannerConfig {
                    enable_dedup: true,
                    enable_base64_decoding: false,
                    ..Default::default()
                },
            );
            let checks = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&checks);
            let control = ScanControl::default().with_check_observer(move |location| {
                if location.file().replace('\\', "/").ends_with("context/mod.rs")
                    && observed.fetch_add(1, Ordering::SeqCst) >= 1
                {
                    return Err(reason);
                }
                Ok(())
            });
            let blob = Blob::from_bytes(if markup {
                br#"<input password="demo_abcd1234efgh5678"><input password="demo_ijkl9012mnop3456"><input password="demo_qrst7890uvwx1234">"#.to_vec()
            } else {
                b"demo_abcd1234efgh5678\ndemo_ijkl9012mnop3456\ndemo_qrst7890uvwx1234".to_vec()
            });
            let options = crate::context::DetectionOptions {
                inline_ignores: !markup,
                cli_match_semantics: !markup,
                markup_context: markup,
                language: markup.then(|| "html".into()),
                ..Default::default()
            };
            let error = scanner
                .scan_blob_at_path_with_options_and_control(&blob, "config.env", &options, &control)
                .unwrap_err();
            assert_eq!(error.downcast_ref::<crate::ScanAborted>(), Some(&reason));
            assert!(checks.load(Ordering::SeqCst) >= 2);
            assert_eq!(
                scanner
                    .scan_blob_at_path_with_options(&blob, "config.env", &options)
                    .unwrap()
                    .len(),
                3
            );
            assert!(
                scanner
                    .scan_blob_at_path_with_options(&blob, "config.env", &options)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn test_scan_bytes_no_match() {
        let scanner = create_test_scanner();
        let findings = scanner.scan_bytes(b"nothing secret here").unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn test_scan_bytes_multiple_matches() {
        let scanner = create_test_scanner();
        let findings =
            scanner.scan_bytes(b"first secret_aaaa1111 and second secret_bbbb2222").unwrap();
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn static_confidence_preserves_original_rules_and_raw_decoded_offsets() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use kingfisher_rules::BetterleaksExpr as Expr;

        let set_confidence = |confidence: &str| Expr::Call {
            callee: Box::new(Expr::Identifier { value: "setConfidence".into() }),
            arguments: vec![Expr::String { value: confidence.into() }],
        };
        let input =
            b"UPHIGH_123456ABCDEF UPMED_123456ABCDEF UPHIGH_ABCDEF123456 UPMED_ABCDEF123456";
        let encoded = STANDARD.encode(input);
        for configured in [Confidence::Low, Confidence::High] {
            let mut syntax = RuleSyntax::new(
                "custom.static-confidence",
                "Static confidence fixture",
                r"(UP(?:HIGH|MED)_[A-Z0-9]{12})",
            );
            syntax.confidence = configured;
            syntax.betterleaks_filter = Some(Expr::Sequence {
                nodes: vec![
                    Expr::Conditional {
                        cond: Box::new(Expr::Call {
                            callee: Box::new(Expr::Identifier { value: "matchesAny".into() }),
                            arguments: vec![
                                Expr::Member {
                                    node: Box::new(Expr::Identifier { value: "finding".into() }),
                                    property: Box::new(Expr::String { value: "secret".into() }),
                                    optional: false,
                                    method: false,
                                },
                                Expr::Array {
                                    nodes: vec![Expr::String { value: "^UPHIGH_".into() }],
                                },
                            ],
                        }),
                        exp1: Box::new(set_confidence("high")),
                        exp2: Box::new(set_confidence("low")),
                    },
                    Expr::Bool { value: false },
                ],
            });
            let mut rule = Rule::new(syntax);
            rule.set_runtime_confidence_filter(Confidence::Medium, false);
            let database = Arc::new(RulesDatabase::from_rules(vec![rule]).unwrap());
            let original = database.get_rule(0).unwrap();
            let scanner = Scanner::with_config(
                database,
                ScannerConfig { enable_dedup: false, ..Default::default() },
            );
            for bytes in [input.as_slice(), encoded.as_bytes(), input.as_slice()] {
                let findings = scanner.scan_bytes(bytes).unwrap();
                if configured == Confidence::Low {
                    assert!(findings.is_empty(), "legacy setters cannot bypass static selection");
                    continue;
                }
                assert_eq!(findings.len(), 4);
                let decoded = bytes == encoded.as_bytes();
                for finding in findings {
                    assert_eq!(finding.confidence, configured);
                    assert_eq!(finding.rule.confidence(), configured);
                    assert!(Arc::ptr_eq(&original, &finding.rule));
                    assert_eq!(finding.is_base64_encoded, decoded);
                    if decoded {
                        assert_eq!(finding.location.start_offset, 0);
                        assert_eq!(finding.location.end_offset, encoded.len());
                    } else {
                        assert_eq!(
                            &bytes[finding.location.start_offset..finding.location.end_offset],
                            finding.secret.as_bytes()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn specificity_suppression_preserves_shared_hidden_rules_and_scan_context() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use kingfisher_rules::DependsOnRule;

        let mut helper = RuleSyntax::new("custom.component", "Component", r"(TOKEN_[A-Z0-9]{12})");
        helper.confidence = Confidence::Medium;
        let mut primary = RuleSyntax::new("custom.primary", "Primary", r"(PRIMARY_[A-Z0-9]{12})");
        primary.confidence = Confidence::High;
        primary.depends_on_rule = vec![Some(DependsOnRule {
            rule_id: "custom.component".into(),
            verify_candidates: false,
            variable: "COMPONENT".into(),
            optional: false,
            within: Some("1L".into()),
        })];
        let mut specific =
            RuleSyntax::new("custom.specific", "Specific", r"(WRAP_TOKEN_[A-Z0-9]{12})");
        specific.specificity = 10;
        let database = Arc::new(
            RulesDatabase::from_rules(vec![
                Rule::new(helper),
                Rule::new(primary),
                Rule::new(specific),
            ])
            .unwrap(),
        );
        let original_helper = database.get_rule(0).unwrap();
        let scanner = Scanner::with_config(
            database,
            ScannerConfig { enable_dedup: false, ..Default::default() },
        );
        let input = b"PRIMARY_123456ABCDEF WRAP_TOKEN_123456ABCDEF WRAP_TOKEN_ABCDEF123456";
        let encoded = STANDARD.encode(input);
        for bytes in [input.as_slice(), encoded.as_bytes()] {
            let output = scanner
                .scan_blob_with_context(&Blob::from_bytes(bytes.to_vec()), "components.txt")
                .unwrap();
            let helpers: Vec<_> = output
                .findings
                .iter()
                .filter(|finding| finding.rule_id == "custom.component")
                .collect();
            assert_eq!(helpers.len(), 2);
            for finding in &helpers {
                assert!(!finding.rule.visible());
                assert!(!finding.rule.syntax().visible);
                assert_eq!(finding.confidence, Confidence::Medium);
                assert_eq!(finding.rule.confidence(), Confidence::Medium);
                assert!(
                    output.context.get(finding).is_some(),
                    "suppression must remap context identity"
                );
                assert!(!Arc::ptr_eq(&original_helper, &finding.rule));
            }
            if bytes == input.as_slice() {
                assert!(Arc::ptr_eq(&helpers[0].rule, &helpers[1].rule));
            }
            assert!(output.findings.iter().any(|finding| {
                finding.rule_id == "custom.primary"
                    && finding.rule.visible()
                    && output.context.get(finding).is_some()
            }));
            assert!(original_helper.visible(), "suppression must not mutate the configured rule");
        }
    }

    #[test]
    fn fallback_prefilter_replay_keeps_all_exact_confirmations_and_scanner_reuse() {
        let mut builtins = get_builtin_rules(Some(Confidence::Low)).unwrap();
        let generic = Rule::new(
            builtins.rules.remove("betterleaks.generic-api-key").expect("bundled generic"),
        );
        let exact =
            Rule::new(RuleSyntax::new("acme.exact", "Exact fixture", r"(EXACT_[A-Za-z0-9]{12})"));
        let database = Arc::new(RulesDatabase::from_rules(vec![generic, exact]).unwrap());
        assert!(database.uses_vectorscan_prefilter(0));
        assert!(!database.uses_vectorscan_prefilter(1));
        let scanner = Scanner::with_config(
            database,
            ScannerConfig {
                enable_dedup: false,
                enable_base64_decoding: false,
                ..Default::default()
            },
        );
        let line = b"api_key = \"v7Qm2Rk9Px4Tz8Nc6Bw3Dj5H\"\nEXACT_A1b2C3d4E5f6\n";
        let mut input = line.repeat(128);
        input.extend_from_slice(b"api_key = \"short\"\n");
        input.extend_from_slice(&b"api_key = \"aaaaaaaaaaaaaaaaaaaaaaaa\"\n".repeat(128));
        for _ in 0..2 {
            let found = scanner.scan_bytes(&input).unwrap();
            assert_eq!(found.len(), 256);
            let mut generic_starts: Vec<_> = found
                .iter()
                .filter(|finding| finding.rule_id == "betterleaks.generic-api-key")
                .map(|finding| finding.location.start_offset)
                .collect();
            generic_starts.sort_unstable();
            assert_eq!(
                generic_starts,
                (0..128)
                    .map(|index| index * line.len() + b"api_key = \"".len())
                    .collect::<Vec<_>>(),
            );
            assert_eq!(found.iter().filter(|finding| finding.rule_id == "acme.exact").count(), 128);
        }
    }

    #[test]
    fn test_scan_bytes_uses_vectorscan_for_base64_candidates() {
        let scanner = create_test_scanner();
        let findings = scanner.scan_bytes(b"c2VjcmV0X2FiY2QxMjM0c2VjcmV0X2FiY2QxMjM0").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].secret, "secret_abcd1234");
        assert!(findings[0].is_base64_encoded);
    }

    #[test]
    fn scans_utf16_and_utf32_with_or_without_bom() {
        let scanner = create_test_scanner();
        let source = b"my secret_abcd1234 is here";
        let cases = [
            (encode_utf16(source, true, true), "UTF-16 LE BOM"),
            (encode_utf16(source, false, true), "UTF-16 BE BOM"),
            (encode_utf16(source, true, false), "UTF-16 LE"),
            (encode_utf16(source, false, false), "UTF-16 BE"),
            (encode_utf32(source, true, true), "UTF-32 LE BOM"),
            (encode_utf32(source, false, true), "UTF-32 BE BOM"),
            (encode_utf32(source, true, false), "UTF-32 LE"),
            (encode_utf32(source, false, false), "UTF-32 BE"),
        ];
        for (encoded, name) in cases {
            let findings = scanner.scan_bytes(&encoded).unwrap();
            assert_eq!(findings.len(), 1, "{name} should be scanned");
            assert_eq!(findings[0].secret, "secret_abcd1234", "{name}");
        }
    }

    fn encode_utf16(input: &[u8], little_endian: bool, bom: bool) -> Vec<u8> {
        let mut output = Vec::new();
        if bom {
            output.extend_from_slice(if little_endian { &[0xff, 0xfe] } else { &[0xfe, 0xff] });
        }
        for &byte in input {
            let encoded = if little_endian {
                (byte as u16).to_le_bytes()
            } else {
                (byte as u16).to_be_bytes()
            };
            output.extend_from_slice(&encoded);
        }
        output
    }

    fn encode_utf32(input: &[u8], little_endian: bool, bom: bool) -> Vec<u8> {
        let mut output = Vec::new();
        if bom {
            output.extend_from_slice(if little_endian {
                &[0xff, 0xfe, 0, 0]
            } else {
                &[0, 0, 0xfe, 0xff]
            });
        }
        for &byte in input {
            let encoded = if little_endian {
                (byte as u32).to_le_bytes()
            } else {
                (byte as u32).to_be_bytes()
            };
            output.extend_from_slice(&encoded);
        }
        output
    }

    #[test]
    fn legacy_engine_hint_does_not_bypass_vectorscan() {
        let scanner = create_test_scanner_with_engine(false);
        let findings = scanner.scan_bytes(b"my secret_abcd1234 is here").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].secret, "secret_abcd1234");
    }

    #[test]
    fn betterleaks_filters_receive_source_paths() {
        let mut builtins = get_builtin_rules(None).unwrap();
        let prefilter = builtins.betterleaks_prefilter.clone();
        let syntax = builtins
            .rules
            .remove("betterleaks.github-pat")
            .expect("Betterleaks GitHub PAT rule should be embedded");
        let database = Arc::new(
            RulesDatabase::from_rules_with_betterleaks_prefilter(
                vec![Rule::new(syntax)],
                prefilter,
            )
            .unwrap(),
        );
        let token = b"token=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";

        let source_scanner = Scanner::new(database.clone());
        let source = Blob::from_bytes(token.to_vec());
        assert_eq!(source_scanner.scan_blob_at_path(&source, "src/config.rs").unwrap().len(), 1);

        let fixture_scanner = Scanner::new(database);
        let fixture = Blob::from_bytes(token.to_vec());
        assert!(
            fixture_scanner
                .scan_blob_at_path(&fixture, "node_modules/@octokit/auth-token/README.md")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn betterleaks_source_prefilter_only_gates_betterleaks_rules() {
        let mut builtins = get_builtin_rules(None).unwrap();
        let prefilter = builtins.betterleaks_prefilter.clone();
        let builtin = Rule::new(
            builtins.rules.remove("betterleaks.github-pat").expect("Betterleaks rule should exist"),
        );
        let rule = |id: &str, name: &str, pattern: &str| {
            Rule::new(RuleSyntax {
                id: id.to_string(),
                name: name.to_string(),
                pattern: pattern.to_string(),
                min_entropy: 0.0,
                confidence: Confidence::Medium,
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
            })
        };
        let custom_toml = rule(
            "custom.path-prefilter.1",
            "Custom TOML path-prefilter rule",
            r"(toml_[A-Za-z0-9]{16})",
        );
        let custom_yaml = rule(
            "private.path-prefilter.1",
            "Custom YAML path-prefilter rule",
            r"(yaml_[A-Za-z0-9]{16})",
        );
        let veles = rule(
            "veles.test/pathprefilter",
            "Veles path-prefilter rule",
            r"(veles_[A-Za-z0-9]{16})",
        );
        let database = Arc::new(
            RulesDatabase::from_rules_with_betterleaks_prefilter(
                vec![builtin, custom_toml, custom_yaml, veles],
                prefilter,
            )
            .unwrap(),
        );
        let content = Blob::from_bytes(
            b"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\n\
toml_AbCdEfGhIjKlMnOp\nyaml_AbCdEfGhIjKlMnOp\nveles_AbCdEfGhIjKlMnOp"
                .to_vec(),
        );

        let source_scanner = Scanner::new(database.clone());
        let source_findings = source_scanner.scan_blob_at_path(&content, "src/config.rs").unwrap();
        assert_eq!(source_findings.len(), 4);

        let fixture_scanner = Scanner::new(database);
        let mut fixture_ids =
            fixture_scanner.scan_blob_at_path(&content, "node_modules/package/README.md").unwrap();
        fixture_ids.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
        assert_eq!(
            fixture_ids.iter().map(|finding| finding.rule_id.as_str()).collect::<Vec<_>>(),
            vec!["custom.path-prefilter.1", "private.path-prefilter.1", "veles.test/pathprefilter",]
        );
    }

    #[test]
    fn betterleaks_secret_group_controls_high_level_finding_secret() {
        let rule = Rule::new(RuleSyntax {
            id: "betterleaks.capture-selection".to_string(),
            name: "Betterleaks capture selection".to_string(),
            pattern: r"(prefix_([A-Za-z0-9]{16}))".to_string(),
            min_entropy: 0.0,
            confidence: Confidence::High,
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
            betterleaks_secret_group: Some(2),
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });
        assert!(rule.syntax().as_regex().unwrap().is_match(b"prefix_AbCdEfGhIjKlMnOp"));
        let scanner = Scanner::new(Arc::new(RulesDatabase::from_rules(vec![rule]).unwrap()));
        let findings = scanner.scan_bytes(b"prefix_AbCdEfGhIjKlMnOp").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].secret, "AbCdEfGhIjKlMnOp");
    }

    #[test]
    fn confirms_exact_matches_longer_than_initial_lookback() {
        let make_rule = |id: &str, name: &str, pattern: &str, secret_group| {
            Rule::new(RuleSyntax {
                id: id.into(),
                name: name.into(),
                pattern: pattern.into(),
                min_entropy: 0.0,
                confidence: Confidence::High,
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
                betterleaks_secret_group: secret_group,
                specificity: 0,
                tags: Vec::new(),
                betterleaks_path_only: false,
                keywords: Vec::new(),
                authoritative: true,
                vectorscan_compatible: true,
                fallbacks: Vec::new(),
            })
        };
        let rules_db = Arc::new(
            RulesDatabase::from_rules(vec![
                make_rule(
                    "betterleaks.1password-service-account-token-test",
                    "1Password service account token",
                    r"ops_eyJ[A-Za-z0-9+/]{250,}={0,3}",
                    Some(0),
                ),
                make_rule(
                    "test.long-private-key",
                    "Long private key",
                    r"(-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/\n]+\n-----END PRIVATE KEY-----)",
                    None,
                ),
            ])
            .unwrap(),
        );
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

        let scanner = Scanner::with_config(
            rules_db,
            ScannerConfig { enable_base64_decoding: false, ..ScannerConfig::default() },
        );
        let findings = scanner.scan_bytes(&input).unwrap();

        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|finding| finding.secret.as_bytes() == token));
        assert!(findings.iter().any(|finding| finding.secret.as_bytes() == private_key));
    }

    #[test]
    fn betterleaks_finding_filters_discard_candidates_before_reporting() {
        let filter = BetterleaksExpr::Call {
            callee: Box::new(BetterleaksExpr::Identifier { value: "matchesAny".to_string() }),
            arguments: vec![
                BetterleaksExpr::Member {
                    node: Box::new(BetterleaksExpr::Identifier { value: "finding".to_string() }),
                    property: Box::new(BetterleaksExpr::String { value: "secret".to_string() }),
                    optional: false,
                    method: false,
                },
                BetterleaksExpr::Array {
                    nodes: vec![BetterleaksExpr::String { value: "discard".to_string() }],
                },
            ],
        };
        let rule = Rule::new(RuleSyntax {
            id: "betterleaks.filter-test".to_string(),
            name: "Betterleaks finding filter".to_string(),
            pattern: r"(token_[a-z]{6,32})".to_string(),
            min_entropy: 0.0,
            confidence: Confidence::High,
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
            betterleaks_filter: Some(filter),
            betterleaks_secret_group: Some(1),
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        });
        let scanner = Scanner::new(Arc::new(RulesDatabase::from_rules(vec![rule]).unwrap()));
        let findings = scanner.scan_bytes(b"token_discard token_keepme").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].secret, "token_keepme");
    }

    #[test]
    fn secret_prefix_keeps_source_context_and_named_captures_for_raw_and_decoded_findings() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let contains = |field: &str, term: &str| BetterleaksExpr::Call {
            callee: Box::new(BetterleaksExpr::Identifier { value: "containsAny".into() }),
            arguments: vec![
                BetterleaksExpr::Member {
                    node: Box::new(BetterleaksExpr::Identifier { value: "finding".into() }),
                    property: Box::new(BetterleaksExpr::String { value: field.into() }),
                    optional: false,
                    method: false,
                },
                BetterleaksExpr::Array {
                    nodes: vec![BetterleaksExpr::String { value: term.into() }],
                },
            ],
        };
        let mut syntax = RuleSyntax::new(
            "acme.prefix-context",
            "Prefix context test",
            r"(?P<token>token_[a-z]+)",
        );
        syntax.min_entropy = 0.0;
        syntax.confidence = Confidence::Medium;
        syntax.betterleaks_secret_group = Some(1);
        syntax.betterleaks_filter = Some(BetterleaksExpr::Binary {
            operator: "||".into(),
            left: Box::new(contains("secret", "discard")),
            right: Box::new(contains("line", "BLOCK")),
        });
        let database = Arc::new(RulesDatabase::from_rules(vec![Rule::new(syntax)]).unwrap());
        let expression = database.rules()[0].betterleaks_filter().unwrap();
        assert!(matches!(
            database.evaluate_betterleaks_filter_prefix(expression, "token_discard").unwrap(),
            Some(BetterleaksFilterPrefix::Complete(outcome)) if outcome.discard
        ));
        assert!(matches!(
            database.evaluate_betterleaks_filter_prefix(expression, "token_keepme").unwrap(),
            Some(BetterleaksFilterPrefix::Remainder(_))
        ));
        let scanner = Scanner::with_config(
            database,
            ScannerConfig { enable_dedup: false, ..Default::default() },
        );
        let raw = b"\xff token_discard\nBLOCK token_ignoreme\nSAFE token_keepme\n";
        // Base64 discovery intentionally accepts ASCII decoded buffers only.
        let encoded = STANDARD.encode(&raw[1..]);
        for (bytes, decoded) in [(raw.as_slice(), false), (encoded.as_bytes(), true)] {
            let findings = scanner.scan_bytes(bytes).unwrap();
            assert_eq!(findings.len(), 1, "decoded={decoded}");
            let finding = &findings[0];
            assert_eq!(finding.secret, "token_keepme");
            assert_eq!(finding.captures["token"], "token_keepme");
            assert_eq!(finding.confidence, Confidence::Medium);
            assert_eq!(finding.is_base64_encoded, decoded);
            if !decoded {
                let start = raw
                    .windows(b"token_keepme".len())
                    .position(|window| window == b"token_keepme")
                    .unwrap();
                assert_eq!(finding.location.start_offset, start);
                assert_eq!(finding.location.end_offset, start + b"token_keepme".len());
            } else {
                assert_eq!(finding.location.start_offset, 0);
                assert_eq!(finding.location.end_offset, encoded.len());
            }
        }
    }

    #[test]
    fn private_key_structure_filter_runs_offline_for_raw_and_base64_findings() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let mut rules = get_builtin_rules(None).unwrap();
        let rule = Rule::new(rules.rules.remove("betterleaks.private-key").unwrap());
        let scanner = Scanner::new(Arc::new(RulesDatabase::from_rules(vec![rule]).unwrap()));
        let java = r#"-----BEGIN PRIVATE KEY-----", "begin key marker"),
            Pair.of(expectedKeyString, "private key pem"),
            Pair.of("-----END PRIVATE KEY-----"#;
        let runtime_key = r#"-----BEGIN PRIVATE KEY-----\\n"
            + privateKeyEncoded
            + "\\n"
            + "-----END PRIVATE KEY-----"#;
        let redacted = r"-----BEGIN PRIVATE KEY-----\n<redacted>\n-----END PRIVATE KEY-----";
        let marker_removal = r#"-----BEGIN PRIVATE KEY-----", "")
            .replace("-----END PRIVATE KEY-----"#;
        // Synthetic RFC8410 container, not a live key. No Validator is constructed.
        let key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n-----END PRIVATE KEY-----";
        // DER outer container with a BER long-form length on the inner Ed25519
        // OCTET STRING. The detector must retain it, not just the parser helper.
        let ber = [
            vec![0x30, 0x2f, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x23, 4, 0x81, 0x20],
            (1..=32).collect::<Vec<u8>>(),
        ]
        .concat();
        let ber_key = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            STANDARD.encode(ber)
        );
        let partial_body = key
            .lines()
            .nth(1)
            .unwrap()
            .as_bytes()
            .chunks(8)
            .enumerate()
            .map(|(index, line)| {
                format!(
                    "{}{}",
                    if index % 2 == 0 { "+" } else { "" },
                    std::str::from_utf8(line).unwrap()
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let partial_diff =
            format!("-----BEGIN PRIVATE KEY-----\n{partial_body}\n-----END PRIVATE KEY-----");
        let malformed = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            STANDARD.encode([b'x'; 200])
        );
        for input in [
            malformed.clone(),
            STANDARD.encode(&malformed),
            runtime_key.to_string(),
            STANDARD.encode(runtime_key),
            redacted.to_string(),
            STANDARD.encode(redacted),
            marker_removal.to_string(),
            STANDARD.encode(marker_removal),
            java.to_string(),
            STANDARD.encode(java),
        ] {
            assert!(scanner.scan_bytes(input.as_bytes()).unwrap().is_empty());
        }
        // Source wrappers containing encoded key bytes, including partial or
        // unfamiliar representations, must retain the finding.
        for input in [
            key.to_string(),
            ber_key.clone(),
            STANDARD.encode(ber_key),
            partial_diff.clone(),
            STANDARD.encode(partial_diff),
            format!("-----BEGIN RSA PRIVATE KEY-----\n{key}"),
            key.replace('\n', "\\n"),
            STANDARD.encode(key),
            key.replace('\n', "\n# "),
            key.replace('\n', "\n+"),
            key.replace('\n', "\n * "),
            key.replace('\n', "\n> "),
            key.replace('\n', "\",\n\""),
            key.replace('\n', "&#xA;"),
            key.replace('\n', "\\n\" + b\""),
            key.replace("PRIVATE KEY", "RSA PRIVATE KEY"),
        ] {
            let findings = scanner.scan_bytes(input.as_bytes()).unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].rule_id, "betterleaks.private-key");
        }
    }

    #[test]
    fn betterleaks_capability_filter_suppresses_stripe_test_tokens() {
        let mut rules = get_builtin_rules(None).unwrap();
        let stripe = Rule::new(
            rules
                .rules
                .remove("betterleaks.stripe-access-token")
                .expect("Betterleaks catalog should contain Stripe access tokens"),
        );
        let database = Arc::new(RulesDatabase::from_rules(vec![stripe]).unwrap());
        let scanner = Scanner::new(database);

        let findings = scanner.scan_bytes(
            b"live=sk_live_51H8mHnGp6qGv7Kc9l1DdS3uVpjkz9gDf2QpPnPO2xZTfWnyQbB3hH9WZQwJfBQEZl7IuK2\n\
test=sk_test_2MaYVU9EhTxxRKdvOPGiykzM",
        ).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].secret,
            "sk_live_51H8mHnGp6qGv7Kc9l1DdS3uVpjkz9gDf2QpPnPO2xZTfWnyQbB3hH9WZQwJfBQEZl7IuK2"
        );
    }

    #[test]
    fn veles_bitwarden_import_reports_the_client_secret() {
        let mut rules = get_builtin_rules(None).unwrap();
        let rule = Rule::new(
            rules
                .rules
                .remove("veles.secrets/bitwardenoauth2access")
                .expect("pinned Veles catalog should contain Bitwarden OAuth2 credentials"),
        );
        assert!(rule.syntax().matches_path("/home/demo/Bitwarden CLI/data.json"));
        assert!(rule.syntax().as_regex().unwrap().is_match(
            br#"{"user_12345678-1234-1234-1234-123456789012_token_apiKeyClientSecret": "Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU"}"#,
        ));
        let scanner = Scanner::new(Arc::new(RulesDatabase::from_rules(vec![rule]).unwrap()));
        let blob = Blob::from_bytes(
            br#"{"user_12345678-1234-1234-1234-123456789012_token_apiKeyClientSecret": "Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU"}"#
                .to_vec(),
        );
        let findings =
            scanner.scan_blob_at_path(&blob, "/home/demo/Bitwarden CLI/data.json").unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].secret, "Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU");
    }

    #[test]
    fn dedup_distinguishes_large_blobs_sharing_identical_64k_ends() {
        let mut rule_syntax = RuleSyntax::new("acme.secret", "Secret", r"(secret_[a-z0-9]{8})");
        rule_syntax.min_entropy = 0.0;
        let db = Arc::new(RulesDatabase::from_rules(vec![Rule::new(rule_syntax)]).unwrap());
        let scanner = Scanner::with_config(
            db,
            ScannerConfig {
                enable_dedup: true,
                enable_base64_decoding: false,
                ..Default::default()
            },
        );

        let pad = vec![b'A'; 64 * 1024];
        let mut first = Vec::with_capacity(128 * 1024 + 32);
        first.extend_from_slice(&pad);
        first.extend_from_slice(b" secret_1111aaaa ");
        first.extend_from_slice(&pad);

        let mut second = Vec::with_capacity(128 * 1024 + 32);
        second.extend_from_slice(&pad);
        second.extend_from_slice(b" secret_2222bbbb ");
        second.extend_from_slice(&pad);

        let blob1 = Blob::from_bytes(first);
        let blob2 = Blob::from_bytes(second);
        // Sampled BlobId collides on >128 KiB blobs with matching first/last 64 KiB.
        assert_eq!(blob1.id(), blob2.id());

        let f1 = scanner.scan_blob_at_path(&blob1, "same/path.txt").unwrap();
        assert_eq!(f1.len(), 1);
        assert_eq!(f1[0].secret, "secret_1111aaaa");

        // Second blob has different middle bytes and must NOT be deduplicated away.
        let f2 = scanner.scan_blob_at_path(&blob2, "same/path.txt").unwrap();
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].secret, "secret_2222bbbb");

        // Rescanning the exact same first blob at the same path IS deduplicated.
        let f1_repeat = scanner.scan_blob_at_path(&blob1, "same/path.txt").unwrap();
        assert!(f1_repeat.is_empty());
    }

    #[test]
    fn exact_superset_bounded_confirmation_preserves_right_boundary_assertions() {
        let heavy_alt = "(?:a?a?a?a?a?a?a?a?a?a?){0,400}";
        let build_scanner = |pattern: String| {
            let mut syntax =
                RuleSyntax::new("acme.superset-boundary", "Superset boundary", pattern);
            syntax.min_entropy = 0.0;
            let db = Arc::new(RulesDatabase::from_rules(vec![Rule::new(syntax)]).unwrap());
            assert!(
                db.uses_exact_superset(0) && !db.uses_vectorscan_prefilter(0),
                "single-line over-budget rule should compile via ExactSuperset, not ReplayGate"
            );
            Scanner::with_config(
                db,
                ScannerConfig {
                    enable_dedup: false,
                    enable_base64_decoding: false,
                    ..Default::default()
                },
            )
        };

        // 1. Word boundary `\b`: rejects interior continuation, accepts delimiter and true EOF.
        let wb_scanner = build_scanner(format!(r"provider=(?:([a-z0-9]{{16}})\b|{heavy_alt}o)"));
        assert!(wb_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qox").unwrap().is_empty());
        let padded_false = format!("{}provider=z3d5f7h9j2l4n6qox", "x ".repeat(3000));
        assert!(wb_scanner.scan_bytes(padded_false.as_bytes()).unwrap().is_empty());
        for valid in [b"provider=z3d5f7h9j2l4n6qo ".as_slice(), b"provider=z3d5f7h9j2l4n6qo"] {
            let findings = wb_scanner.scan_bytes(valid).unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].secret, "z3d5f7h9j2l4n6qo");
        }

        // 2. End-of-text `$`: rejects non-EOF continuations, accepts true EOF.
        let eof_scanner = build_scanner(format!(r"provider=(?:([a-z0-9]{{16}})$|{heavy_alt}o)"));
        assert!(eof_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qox").unwrap().is_empty());
        assert!(eof_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qo\n").unwrap().is_empty());
        let eof_findings = eof_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qo").unwrap();
        assert_eq!(eof_findings.len(), 1);
        assert_eq!(eof_findings[0].secret, "z3d5f7h9j2l4n6qo");

        // 3. Multiline `(?m:$)`: rejects mid-token continuation, accepts newline terminator.
        let ml_scanner =
            build_scanner(format!(r"provider=(?:([a-z0-9]{{16}})(?m:$)|{heavy_alt}o)"));
        assert!(ml_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qox").unwrap().is_empty());
        let ml_findings = ml_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qo\nnext").unwrap();
        assert_eq!(ml_findings.len(), 1);
        assert_eq!(ml_findings[0].secret, "z3d5f7h9j2l4n6qo");

        // 4. Same-span alternate capture groups recapture against full context.
        let alt_scanner = build_scanner(format!(
            r"provider=(?:(?P<bounded>[a-z0-9]{{16}})\b|(?P<fallback>[a-z0-9]{{16}})|{heavy_alt}o)"
        ));
        let alt_findings = alt_scanner.scan_bytes(b"xxprovider=z3d5f7h9j2l4n6qox").unwrap();
        assert_eq!(alt_findings.len(), 1);
        assert_eq!(alt_findings[0].secret, "z3d5f7h9j2l4n6qo");
        assert!(!alt_findings[0].captures.contains_key("bounded"));
        assert_eq!(alt_findings[0].captures["fallback"], "z3d5f7h9j2l4n6qo");
        assert_eq!(alt_findings[0].location.start_offset, "xxprovider=".len());
        assert_eq!(alt_findings[0].location.end_offset, "xxprovider=z3d5f7h9j2l4n6qo".len());

        // 5. Full-buffer context must not introduce a new artificial EOF slightly past scan_end.
        let no_fake_eof_scanner = build_scanner(format!(
            r"provider=(?:(?P<eof_tok>[a-z0-9]{{16}})x$|(?P<tok>[a-z0-9]{{16}})|{heavy_alt}o)"
        ));
        let findings = no_fake_eof_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qoxz").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].secret, "z3d5f7h9j2l4n6qo");

        // 6. An artificial-EOF branch must not shadow a valid later-start match at the same end.
        let shadowed_scanner = build_scanner(format!(
            r"(?:(?P<eof>[a-z0-9]{{16}})x$|(?P<later>[a-z0-9]{{15}})x|{heavy_alt}o)"
        ));
        let shadowed = shadowed_scanner.scan_bytes(b"z3d5f7h9j2l4n6qoxz").unwrap();
        assert_eq!(shadowed.len(), 1);
        assert_eq!(shadowed[0].secret, "3d5f7h9j2l4n6qo");
        assert!(!shadowed[0].captures.contains_key("eof"));
        assert_eq!(shadowed[0].captures["later"], "3d5f7h9j2l4n6qo");
        assert_eq!(shadowed[0].location.start_offset, 1);
        assert_eq!(shadowed[0].location.end_offset, 16);

        // 7. Positive trailing `\B` must still be discovered when sliced confirmation at
        // artificial EOF would fail `\B` before the trailing word character, including on
        // dense inputs that build `CandidateMatchIndex`.
        let non_wb_scanner =
            build_scanner(format!(r"provider=(?:([a-z0-9]{{16}})\B|{heavy_alt}o)"));
        let non_wb_valid = non_wb_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qox").unwrap();
        assert_eq!(non_wb_valid.len(), 1);
        assert_eq!(non_wb_valid[0].secret, "z3d5f7h9j2l4n6qo");
        assert_eq!(non_wb_valid[0].location.start_offset, "provider=".len());
        assert_eq!(non_wb_valid[0].location.end_offset, "provider=z3d5f7h9j2l4n6qo".len());
        assert!(non_wb_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qo!").unwrap().is_empty());
        assert!(non_wb_scanner.scan_bytes(b"provider=z3d5f7h9j2l4n6qo").unwrap().is_empty());

        let dense_non_wb = "provider=z3d5f7h9j2l4n6qox\n".repeat(24);
        let dense_findings = non_wb_scanner.scan_bytes(dense_non_wb.as_bytes()).unwrap();
        assert_eq!(dense_findings.len(), 24);
        assert!(dense_findings.iter().all(|finding| finding.secret == "z3d5f7h9j2l4n6qo"));

        // Dense same-line input both below and above the 64 KiB lookback exercises aligned
        // O(log N) lookup and mid-span resynchronization without quadratic rescanning.
        for count in [2048usize, 3000usize] {
            let dense_same_line = "provider=z3d5f7h9j2l4n6qox ".repeat(count);
            let same_line_findings = non_wb_scanner.scan_bytes(dense_same_line.as_bytes()).unwrap();
            assert_eq!(same_line_findings.len(), count);
            assert!(same_line_findings.iter().all(|finding| finding.secret == "z3d5f7h9j2l4n6qo"));
        }
    }
}

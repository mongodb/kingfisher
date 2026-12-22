use std::{collections::BTreeMap, sync::Arc};

use http::StatusCode;
use regex::bytes::Regex;
use rustc_hash::{FxHashMap, FxHashSet};
use tracing::debug;

use crate::{
    blob::Blob,
    entropy::calculate_shannon_entropy,
    inline_ignore::{InlineIgnoreConfig, InlineIgnoreIndex},
    location::OffsetSpan,
    rule_profiling::{ConcurrentRuleProfiler, RuleTimer},
    rules::rule::{Rule, Validation},
    safe_list::{UserSafeList, is_safe_match_reason, is_user_match},
};

use super::{
    BlobMatch, BlobSource, MatchFilters, RAW_MATCH_LOOKBACK, RawMatch,
    captures::SerializableCaptures,
    dedup::{compute_match_key, record_match},
};

// Re-use the canonical secret capture selection from kingfisher-scanner.
use kingfisher_rules::{
    RulesDatabase,
    betterleaks_filter::{
        BetterleaksFilterContext, BetterleaksFilterFragment, BetterleaksFilterLineCache,
        BetterleaksFilterPrefix,
    },
};
use kingfisher_scanner::primitives::{
    MatchSpans, check_pattern_requirements, check_uri_validation, find_secret_capture_with_group,
};

#[derive(Default)]
pub(crate) struct BetterleaksFilterCaches<'s> {
    line_cache: BetterleaksFilterLineCache,
    line_index: std::cell::OnceCell<kingfisher_scanner::__cli_internals::LineIndex<'s>>,
    fragment_raw: std::cell::OnceCell<std::borrow::Cow<'s, str>>,
    line_text: FxHashMap<(usize, usize), std::borrow::Cow<'s, str>>,
}

/// Check an example with the same capture selection and content filters used during scanning.
///
/// Examples have no source path or companion findings, so path restrictions, source prefilters,
/// inline ignore directives, and dependency resolution are intentionally not applied. No live
/// validation is performed. Any surviving match is enough, even if earlier matches are filtered.
pub fn rule_matches_example(rules_db: &RulesDatabase, rule_index: usize, example: &[u8]) -> bool {
    rule_matches_example_with_substring_filter(rules_db, rule_index, example, true)
}

/// Recheck a rejected example with only `ignore_if_contains` disabled.
///
/// The rules-check compatibility warning must not bypass entropy, safe-list,
/// checksum, URI, or rule filters. All other example-check semantics are unchanged.
#[doc(hidden)]
pub fn rule_matches_example_ignoring_substrings(
    rules_db: &RulesDatabase,
    rule_index: usize,
    example: &[u8],
) -> bool {
    rule_matches_example_with_substring_filter(rules_db, rule_index, example, false)
}

fn rule_matches_example_with_substring_filter(
    rules_db: &RulesDatabase,
    rule_index: usize,
    example: &[u8],
    respect_ignore_if_contains: bool,
) -> bool {
    let blob = Blob::from_bytes(example.to_vec());
    let mut matches = Vec::new();
    let sources = [BlobSource {
        filename: std::borrow::Cow::Borrowed(""),
        attributes: None,
        betterleaks_prefiltered: false,
    }];
    filter_match(
        rules_db,
        &blob,
        &rules_db.rules()[rule_index],
        &rules_db.anchored_regexes()[rule_index],
        0,
        example.len(),
        &mut matches,
        None,
        &mut FxHashMap::default(),
        rule_index,
        &mut FxHashSet::default(),
        &mut None,
        None,
        false,
        false,
        &sources,
        None,
        &MatchFilters::new(InlineIgnoreConfig::disabled(), respect_ignore_if_contains),
        &std::sync::OnceLock::new(),
        false,
        None,
        None,
        &mut BetterleaksFilterCaches::default(),
    );
    !matches.is_empty()
}

// -------------------------------------------------------------------------------------------------
// Entropy and safe-list check
// -------------------------------------------------------------------------------------------------

/// Returns `Some(entropy)` if the match passes entropy and safe-list checks,
/// `None` if it should be skipped.
fn check_entropy_and_safelist(
    entropy_bytes: &[u8],
    full_bytes: &[u8],
    min_entropy: f32,
    use_builtin_safe_list: bool,
    user_safe_list: &UserSafeList,
) -> Option<f32> {
    let calculated_entropy = calculate_shannon_entropy(entropy_bytes);
    if calculated_entropy <= min_entropy {
        debug!("Skipping match: entropy {} <= min_entropy {}", calculated_entropy, min_entropy);
        None
    } else if use_builtin_safe_list && let Some(reason) = is_safe_match_reason(entropy_bytes) {
        debug!("Skipping match: safe-list match - {reason}");
        None
    } else if user_safe_list.is_match(entropy_bytes, full_bytes)
        || is_user_match(entropy_bytes, full_bytes)
    {
        debug!("Skipping match: user safe-list match");
        None
    } else {
        Some(calculated_entropy)
    }
}

// -------------------------------------------------------------------------------------------------
// filter_match — main entry point
// -------------------------------------------------------------------------------------------------

/// Source metadata available without fetching content or changing the caller's repository.
pub(super) fn source_attributes(
    origin: &crate::origin::Origin,
    path: &str,
    requested: &std::collections::BTreeSet<String>,
) -> BTreeMap<String, String> {
    use crate::origin::Origin;
    let needs = |name: &str| requested.contains(name) || requested.contains("*");
    let mut attributes = BTreeMap::from([("path".into(), path.to_owned())]);
    match origin {
        Origin::File(file) => {
            if needs("resource") {
                attributes.insert("resource".into(), "fs.content".into());
            }
            if needs("fs.first_fragment") {
                attributes.insert("fs.first_fragment".into(), "true".into());
            }
            if needs("fs.symlink")
                && std::fs::symlink_metadata(file.path.as_ref())
                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
            {
                attributes.insert("fs.symlink".into(), path.to_owned());
            }
        }
        Origin::GitRepo(git) => {
            if needs("resource") {
                attributes.insert("resource".into(), "git.blob".into());
            }
            if let Some(commit) = &git.first_commit {
                let metadata = &commit.commit_metadata;
                if needs("git.sha") {
                    attributes.insert("git.sha".into(), metadata.commit_id.to_hex().to_string());
                }
                if needs("git.author_name")
                    && let Some(name) = &metadata.author_name
                {
                    attributes.insert("git.author_name".into(), name.to_string());
                }
                if needs("git.author_email")
                    && let Some(email) = &metadata.author_email
                {
                    attributes.insert("git.author_email".into(), email.to_string());
                }
                // The attribution snapshot retains no message or author timestamp.
                // Read the referenced local commit; unavailable metadata stays absent.
                let needs_commit = needs("git.message")
                    || needs("git.date")
                    || (needs("git.author_name") && metadata.author_name.is_none())
                    || (needs("git.author_email") && metadata.author_email.is_none());
                if needs_commit
                    && let Ok(repo) = gix::open(git.repo_path.as_ref())
                    && let Ok(commit) = repo.find_commit(metadata.commit_id)
                {
                    if needs("git.message")
                        && let Ok(message) = commit.message_raw()
                    {
                        attributes.insert(
                            "git.message".into(),
                            String::from_utf8_lossy(message.as_ref()).into_owned(),
                        );
                    }
                    if let Ok(author) = commit.author() {
                        if needs("git.author_name") {
                            attributes.insert(
                                "git.author_name".into(),
                                String::from_utf8_lossy(author.name.as_ref()).into_owned(),
                            );
                        }
                        if needs("git.author_email") {
                            attributes.insert(
                                "git.author_email".into(),
                                String::from_utf8_lossy(author.email.as_ref()).into_owned(),
                            );
                        }
                        if needs("git.date")
                            && let Ok(time) = gix::date::parse(author.time, None)
                            && let Ok(date) = jiff::Timestamp::from_second(time.seconds)
                        {
                            attributes
                                .insert("git.date".into(), crate::util::format_rfc3339_secs(date));
                        }
                    }
                }
            }
            if (needs("git.remote_url") || needs("git.platform"))
                && let Ok(remote) = crate::origin::get_repo_url(git.repo_path.as_ref())
            {
                if needs("git.remote_url") {
                    attributes.insert("git.remote_url".into(), remote.to_string());
                }
                if needs("git.platform")
                    && let Ok(url) = url::Url::parse(&remote)
                {
                    let platform = match url.host_str().unwrap_or_default() {
                        "github.com" => "github",
                        "gitlab.com" => "gitlab",
                        "bitbucket.org" => "bitbucket",
                        "dev.azure.com" => "azuredevops",
                        host if host.ends_with(".visualstudio.com") => "azuredevops",
                        _ => "unknown",
                    };
                    attributes.insert("git.platform".into(), platform.into());
                }
            }
        }
        Origin::Extended(extended) => {
            if let Some(values) =
                extended.0.get("attributes").and_then(serde_json::Value::as_object)
            {
                attributes.extend(values.iter().filter_map(|(key, value)| {
                    value.as_str().map(|value| (key.clone(), value.to_owned()))
                }));
                attributes.insert("path".into(), path.to_owned());
            }
        }
    }
    attributes
}

/// Callers check the source path before confirmation. Examples intentionally skip that gate.
/// Cache only the fallback search, scoped to this rule and the complete raw or decoded buffer.
#[expect(clippy::too_many_arguments)]
pub(super) fn filter_match<'b, 's>(
    rules_db: &RulesDatabase,
    blob: &'b Blob,
    rule: &Arc<Rule>,
    re: &Regex,
    start: usize,
    end: usize,
    matches: &mut Vec<BlobMatch<'b>>,
    full_matches: Option<&mut FxHashMap<usize, MatchSpans>>,
    previous_matches: &mut FxHashMap<usize, MatchSpans>,
    rule_id: usize,
    seen_matches: &mut FxHashSet<u64>,
    source_keyword_match: &mut Option<bool>,
    ts_match: Option<&'s [u8]>,
    is_base64: bool,
    _redact: bool,
    sources: &[BlobSource<'_>],
    profiler: Option<&Arc<ConcurrentRuleProfiler>>,
    filters: &MatchFilters,
    inline_ignore_index: &std::sync::OnceLock<InlineIgnoreIndex>,
    bounded_confirmation: bool,
    candidate_index: Option<&kingfisher_scanner::primitives::CandidateMatchIndex>,
    max_matches: Option<usize>,
    filter_caches: &mut BetterleaksFilterCaches<'s>,
) -> bool
where
    'b: 's,
{
    if rule.syntax().betterleaks_path_only
        || (!rule.is_runtime_dependency_helper()
            && !rule.confidence().is_at_least(&rule.runtime_minimum_confidence()))
    {
        return false;
    }
    if max_matches.is_some_and(|limit| matches.len() >= limit) {
        return false;
    }

    let primary_filename = sources.first().map_or("", |source| source.filename.as_ref());
    let mut timer = profiler
        .map(|p| RuleTimer::new(p, rule.id(), rule.name(), &rule.syntax.pattern, primary_filename));
    let mut full_matches = full_matches;

    let initial_len = matches.len();

    let blob_bytes = blob.bytes();
    let default_slice = &blob_bytes[start..end];
    let haystack = ts_match.unwrap_or(default_slice);
    let source_bytes: &'s [u8] = ts_match.unwrap_or(blob_bytes);
    let source_offset = if ts_match.is_some() { 0 } else { start };
    let filter_fragment = std::cell::OnceCell::new();
    let mut confirmed = false;

    let captures = if let Some(index) = candidate_index {
        kingfisher_scanner::__cli_internals::confirm(
            index,
            re,
            if rules_db.confirmation_prefix_stable(rule_id) {
                None
            } else {
                rules_db.endpoint_regex(rule_id)
            },
            haystack,
            start,
        )
    } else {
        kingfisher_scanner::__cli_internals::IndexedCaptures::replay(
            re,
            haystack,
            rules_db.replay_regex(rule_id),
        )
    };
    for captures in captures {
        if max_matches.is_some_and(|limit| matches.len() >= limit) {
            break;
        }
        let full_capture = captures.get(0).unwrap();
        // confirmation_needs_wider_window relies on rejecting interior matches.
        if bounded_confirmation
            && ((start > 0 && full_capture.start() == 0) || full_capture.end() != haystack.len())
        {
            continue;
        }
        let (captures, capture_haystack, capture_offset) = if bounded_confirmation
            && ts_match.is_none()
            && end < blob_bytes.len()
        {
            let Some(verified) = kingfisher_scanner::__cli_internals::verify_bounded_right_context(
                rules_db, rule_id, re, blob_bytes, start, end, captures,
            ) else {
                continue;
            };
            verified
        } else {
            (captures, haystack, start)
        };
        let full_capture = captures.get(0).unwrap();
        confirmed = true;
        let full_capture_offset_span = OffsetSpan::from_range(
            (capture_offset + full_capture.start())..(capture_offset + full_capture.end()),
        );
        if let Some(full_matches) = full_matches.as_deref_mut()
            && !record_match(full_matches, rule_id, full_capture_offset_span)
        {
            continue;
        }
        let matching_input_for_entropy =
            find_secret_capture_with_group(re, &captures, rule.betterleaks_secret_group());

        let min_entropy = rule.min_entropy();
        let entropy_bytes = matching_input_for_entropy.as_bytes();
        let full_bytes = full_capture.as_bytes();
        // A capture can end inside a UTF-8 character. Its lossy keyword match may
        // succeed even when the whole buffer fails, so always retain the local check.
        if !rule.matches_keywords(full_bytes)
            && !*source_keyword_match
                .get_or_insert_with(|| rule.matches_keywords(ts_match.unwrap_or(blob_bytes)))
        {
            continue;
        }

        // Check entropy and safe-listing
        let Some(calculated_entropy) = check_entropy_and_safelist(
            entropy_bytes,
            full_bytes,
            min_entropy,
            filters.use_builtin_safe_list,
            &filters.user_safe_list,
        ) else {
            continue;
        };

        // Check pattern requirements
        if !check_pattern_requirements(
            rule,
            re,
            &captures,
            full_bytes,
            entropy_bytes,
            filters.respect_ignore_if_contains,
        ) {
            continue;
        }

        let is_betterleaks_rule = rules_db.is_betterleaks_rule(rule_id);
        let filter_discarded = rule.betterleaks_filter().is_some_and(|expression| {
            let secret = String::from_utf8_lossy(entropy_bytes);
            let expression = match rules_db.evaluate_betterleaks_filter_prefix(expression, &secret)
            {
                Ok(Some(BetterleaksFilterPrefix::Complete(outcome))) => return outcome.discard,
                Ok(Some(BetterleaksFilterPrefix::Remainder(expression))) => expression,
                Ok(None) => expression,
                Err(error) => {
                    debug!(rule_id = rule.id(), %error, "Betterleaks filter evaluation failed");
                    return false;
                }
            };
            let match_start_idx = if ts_match.is_some() { source_offset } else { capture_offset }
                + full_capture.start();
            let match_end_idx = if ts_match.is_some() { source_offset } else { capture_offset }
                + full_capture.end();
            let line_index = filter_caches
                .line_index
                .get_or_init(|| kingfisher_scanner::__cli_internals::LineIndex::new(source_bytes));
            let (match_line_start_idx, match_line_end_idx) =
                line_index.bounds(match_start_idx, match_end_idx);
            let fragment_raw =
                filter_caches.fragment_raw.get_or_init(|| String::from_utf8_lossy(source_bytes));
            let uncached_line;
            let line = if let std::borrow::Cow::Borrowed(text) = fragment_raw {
                &text[match_line_start_idx..match_line_end_idx]
            } else if line_index.is_single_line(match_line_start_idx, match_line_end_idx) {
                // Cache disjoint lines only: malformed UTF-8 may allocate an
                // owned conversion, and overlapping multiline spans must not
                // accumulate copies of the whole source buffer.
                let converted = filter_caches
                    .line_text
                    .entry((match_line_start_idx, match_line_end_idx))
                    .or_insert_with(|| {
                        String::from_utf8_lossy(
                            &source_bytes[match_line_start_idx..match_line_end_idx],
                        )
                    });
                &**converted
            } else {
                uncached_line = String::from_utf8_lossy(
                    &source_bytes[match_line_start_idx..match_line_end_idx],
                );
                uncached_line.as_ref()
            };
            let captures = re
                .capture_names()
                .flatten()
                .filter_map(|name| {
                    captures.name(name).map(|capture| {
                        (name.to_string(), String::from_utf8_lossy(capture.as_bytes()).into_owned())
                    })
                })
                .collect::<BTreeMap<_, _>>();
            let full_match = String::from_utf8_lossy(full_bytes);
            let fragment =
                filter_fragment.get_or_init(|| BetterleaksFilterFragment::new(fragment_raw));
            let mut evaluated_any = false;
            let mut discarded_all = true;
            for (source_idx, source) in sources.iter().enumerate() {
                if is_betterleaks_rule && source.betterleaks_prefiltered {
                    continue;
                }
                if sources.len() > 1 && !rule.matches_path(&source.filename) {
                    continue;
                }
                evaluated_any = true;
                let context = BetterleaksFilterContext {
                    path: source.filename.as_ref(),
                    attributes: source.attributes.as_ref(),
                    secret: &secret,
                    full_match: &full_match,
                    line,
                    fragment_raw,
                    match_start_idx,
                    match_end_idx,
                    match_line_start_idx,
                    match_line_end_idx,
                    rule_id: rule.id(),
                    description: rule.name(),
                    captures: captures.clone(),
                };
                let mut fallback_line_cache;
                let line_cache = if source_idx == 0 {
                    &mut filter_caches.line_cache
                } else {
                    fallback_line_cache = BetterleaksFilterLineCache::default();
                    &mut fallback_line_cache
                };
                match rules_db.evaluate_betterleaks_filter_with_caches(
                    expression,
                    &context,
                    match_line_start_idx..match_line_end_idx,
                    line_cache,
                    fragment,
                ) {
                    Ok(outcome) if outcome.discard => {}
                    Ok(_) => {
                        discarded_all = false;
                        break;
                    }
                    Err(error) => {
                        debug!(rule_id = rule.id(), %error, "Betterleaks filter evaluation failed");
                        discarded_all = false;
                        break;
                    }
                }
            }
            evaluated_any && discarded_all
        });
        if filter_discarded {
            continue;
        }

        // Use the `matching_input_for_entropy` as the span/key for the finding.
        let matching_input = matching_input_for_entropy;

        let matching_input_offset_span = OffsetSpan::from_range(
            (capture_offset + matching_input.start())..(capture_offset + matching_input.end()),
        );

        // Check inline ignore directives
        if filters.inline_ignores.should_ignore_cached(
            blob_bytes,
            &matching_input_offset_span,
            inline_ignore_index,
        ) {
            debug!("Skipping match due to inline ignore directive");
            continue;
        }

        // Check URI validation (MongoDB, Postgres, MySQL, and dynamic credential URIs)
        if !check_uri_validation(rule, re, &captures, matching_input.as_bytes()) {
            continue;
        }

        // Deduplication
        let match_key = compute_match_key(
            matching_input.as_bytes(),
            rule.id().as_bytes(),
            matching_input_offset_span.start,
            matching_input_offset_span.end,
        );
        if !seen_matches.insert(match_key) {
            continue;
        }
        if !record_match(previous_matches, rule_id, matching_input_offset_span) {
            continue;
        }
        let only_matching_input =
            &blob.bytes()[matching_input_offset_span.start..matching_input_offset_span.end];

        // Pass the *full* capture object to from_captures
        let groups = SerializableCaptures::from_captures_with_secret_group(
            &captures,
            capture_haystack,
            re,
            rule.betterleaks_secret_group(),
        );

        matches.push(BlobMatch {
            rule: Arc::clone(rule),
            blob_id: blob.id_ref(),
            matching_input: only_matching_input,
            matching_input_offset_span,
            association_offset_span: full_capture_offset_span,
            captures: groups,
            validation_response_body: None,
            validation_response_status: StatusCode::from_u16(0).unwrap_or(StatusCode::CONTINUE),
            validation_success: false,
            validation_outcome: match rule.syntax().validation.as_ref() {
                Some(Validation::Assumed) => kingfisher_core::ValidationOutcome::Assumed,
                _ => kingfisher_core::ValidationOutcome::NotAttempted,
            },
            calculated_entropy,
            is_base64,
            dependent_captures: std::collections::BTreeMap::new(),
            ambiguous_dependencies: Default::default(),
            dependency_candidates: Default::default(),
        });
    }
    if let Some(t) = timer.take() {
        let new_count = (matches.len() - initial_len) as u64;
        t.end(new_count > 0, new_count, 0);
    }
    confirmed
}

/// Conservative path-independent prepass confirmation for raw Vectorscan hits on a single-chunk blob.
///
/// Runs only checks that cannot depend on path, source attributes, inline ignores, or markup
/// context. Returns `true` as soon as any non-deferred rule produces a candidate match that passes
/// regex confirmation, keywords, entropy/safelist, pattern requirements, path-independent
/// Betterleaks filters, and URI validation.
pub(crate) fn prepass_confirm_any_visible(
    rules_db: &RulesDatabase,
    bytes: &[u8],
    raw_matches: &[RawMatch],
    use_builtin_safe_list: bool,
    user_safe_list: &UserSafeList,
    respect_ignore_if_contains: bool,
    may_have_base64: impl FnOnce() -> bool,
) -> bool {
    if bytes.is_empty() || raw_matches.is_empty() {
        return false;
    }

    let present_raw_rules = if raw_matches
        .iter()
        .any(|m| rules_db.has_required_windowed_dependencies(m.rule_id as usize))
        && !may_have_base64()
    {
        let mut set = FxHashSet::default();
        set.extend(raw_matches.iter().map(|m| m.rule_id as usize));
        Some(set)
    } else {
        None
    };

    let mut seen_raw_match_ends: FxHashSet<(usize, usize)> = FxHashSet::default();
    let mut keyword_checks: FxHashMap<usize, Option<bool>> = FxHashMap::default();
    let mut previous_full_matches: FxHashMap<usize, MatchSpans> = FxHashMap::default();
    let mut candidate_indexes: FxHashMap<
        usize,
        kingfisher_scanner::primitives::CandidateMatchCache,
    > = FxHashMap::default();
    let mut filter_line_cache =
        kingfisher_rules::betterleaks_filter::BetterleaksFilterLineCache::default();
    let line_index = std::cell::OnceCell::new();
    let fragment_raw = std::cell::OnceCell::new();
    let filter_fragment = std::cell::OnceCell::new();
    let mut line_text: FxHashMap<(usize, usize), std::borrow::Cow<'_, str>> = FxHashMap::default();

    for &RawMatch { rule_id, end_idx } in raw_matches.iter().rev() {
        let rule_id_usize = rule_id as usize;
        if rule_id_usize >= rules_db.num_rules()
            || rules_db.is_deferred_hidden_helper(rule_id_usize)
        {
            continue;
        }
        if let Some(present) = &present_raw_rules
            && rules_db.has_unsatisfied_required_windowed_dependency(rule_id_usize, |dep| {
                present.contains(&dep)
            })
        {
            continue;
        }
        let rule = &rules_db.rules()[rule_id_usize];
        if rule.syntax().betterleaks_path_only {
            return true;
        }
        if !rule.is_runtime_dependency_helper()
            && !rule.confidence().is_at_least(&rule.runtime_minimum_confidence())
        {
            continue;
        }

        let re = &rules_db.anchored_regexes()[rule_id_usize];
        let end_idx_usize = end_idx as usize;
        let bounded_confirmation = !rules_db.uses_vectorscan_prefilter(rule_id_usize);
        let (mut scan_start, scan_end) = if !bounded_confirmation {
            (0, bytes.len())
        } else {
            if end_idx_usize > bytes.len()
                || !seen_raw_match_ends.insert((rule_id_usize, end_idx_usize))
            {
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
                bytes,
                default_start,
                end_idx_usize,
            );
            (line_start, end_idx_usize)
        };

        let source_keyword_match = match keyword_checks.entry(rule_id_usize) {
            std::collections::hash_map::Entry::Occupied(_) if !bounded_confirmation => continue,
            entry => entry.or_insert(None),
        };

        let candidate_index = if !bounded_confirmation {
            None
        } else {
            candidate_indexes.entry(rule_id_usize).or_default().get_or_insert_with(
                bytes.len(),
                scan_end - scan_start,
                || {
                    kingfisher_scanner::__cli_internals::candidate_index(
                        rules_db,
                        rule_id_usize,
                        bytes,
                        0..bytes.len(),
                    )
                },
            )
        };

        let mut endpoint_match = None;
        loop {
            let haystack = &bytes[scan_start..scan_end];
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
                    bytes,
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
                    bytes,
                    widened,
                    scan_end,
                );
                continue;
            }
            let mut confirmed = false;
            let captures = if let Some(index) = candidate_index {
                kingfisher_scanner::__cli_internals::confirm(
                    index,
                    re,
                    if rules_db.confirmation_prefix_stable(rule_id_usize) {
                        None
                    } else {
                        rules_db.endpoint_regex(rule_id_usize)
                    },
                    haystack,
                    scan_start,
                )
            } else {
                kingfisher_scanner::__cli_internals::IndexedCaptures::replay(
                    re,
                    haystack,
                    rules_db.replay_regex(rule_id_usize),
                )
            };

            for captures in captures {
                let full_capture = captures.get(0).unwrap();
                if bounded_confirmation
                    && ((scan_start > 0 && full_capture.start() == 0)
                        || full_capture.end() != haystack.len())
                {
                    continue;
                }
                let (captures, capture_offset) = if bounded_confirmation && scan_end < bytes.len() {
                    let Some((verified, _, offset)) =
                        kingfisher_scanner::__cli_internals::verify_bounded_right_context(
                            rules_db,
                            rule_id_usize,
                            re,
                            bytes,
                            scan_start,
                            scan_end,
                            captures,
                        )
                    else {
                        continue;
                    };
                    (verified, offset)
                } else {
                    (captures, scan_start)
                };
                let full_capture = captures.get(0).unwrap();
                confirmed = true;
                if bounded_confirmation {
                    let full_capture_offset_span = OffsetSpan::from_range(
                        (capture_offset + full_capture.start())
                            ..(capture_offset + full_capture.end()),
                    );
                    if !record_match(
                        &mut previous_full_matches,
                        rule_id_usize,
                        full_capture_offset_span,
                    ) {
                        continue;
                    }
                }
                let matching_input =
                    find_secret_capture_with_group(re, &captures, rule.betterleaks_secret_group());
                let entropy_bytes = matching_input.as_bytes();
                let full_bytes = full_capture.as_bytes();

                if !rule.matches_keywords(full_bytes)
                    && !*source_keyword_match.get_or_insert_with(|| rule.matches_keywords(bytes))
                {
                    continue;
                }
                if check_entropy_and_safelist(
                    entropy_bytes,
                    full_bytes,
                    rule.min_entropy(),
                    use_builtin_safe_list,
                    user_safe_list,
                )
                .is_none()
                {
                    continue;
                }
                if !check_pattern_requirements(
                    rule,
                    re,
                    &captures,
                    full_bytes,
                    entropy_bytes,
                    respect_ignore_if_contains,
                ) {
                    continue;
                }
                if let Some(expression) = rule.betterleaks_filter() {
                    let secret = String::from_utf8_lossy(entropy_bytes);
                    let remainder =
                        match rules_db.evaluate_betterleaks_filter_prefix(expression, &secret) {
                            Ok(Some(BetterleaksFilterPrefix::Complete(outcome))) => {
                                if outcome.discard {
                                    continue;
                                }
                                None
                            }
                            Ok(Some(BetterleaksFilterPrefix::Remainder(rem))) => Some(rem),
                            Ok(None) => Some(expression),
                            Err(_) => None,
                        };
                    if let Some(remainder) = remainder {
                        let match_start_idx = capture_offset + full_capture.start();
                        let match_end_idx = capture_offset + full_capture.end();
                        let line_index = line_index.get_or_init(|| {
                            kingfisher_scanner::__cli_internals::LineIndex::new(bytes)
                        });
                        let (match_line_start_idx, match_line_end_idx) =
                            line_index.bounds(match_start_idx, match_end_idx);
                        let fragment_raw =
                            fragment_raw.get_or_init(|| String::from_utf8_lossy(bytes));
                        let uncached_line;
                        let line = if let std::borrow::Cow::Borrowed(text) = fragment_raw {
                            &text[match_line_start_idx..match_line_end_idx]
                        } else if line_index
                            .is_single_line(match_line_start_idx, match_line_end_idx)
                        {
                            let converted = line_text
                                .entry((match_line_start_idx, match_line_end_idx))
                                .or_insert_with(|| {
                                    String::from_utf8_lossy(
                                        &bytes[match_line_start_idx..match_line_end_idx],
                                    )
                                });
                            &**converted
                        } else {
                            uncached_line = String::from_utf8_lossy(
                                &bytes[match_line_start_idx..match_line_end_idx],
                            );
                            uncached_line.as_ref()
                        };
                        let named_captures = re
                            .capture_names()
                            .flatten()
                            .filter_map(|name| {
                                captures.name(name).map(|capture| {
                                    (
                                        name.to_string(),
                                        String::from_utf8_lossy(capture.as_bytes()).into_owned(),
                                    )
                                })
                            })
                            .collect::<BTreeMap<_, _>>();
                        let full_match = String::from_utf8_lossy(full_bytes);
                        let context = BetterleaksFilterContext {
                            path: "",
                            attributes: None,
                            secret: &secret,
                            full_match: &full_match,
                            line,
                            fragment_raw,
                            match_start_idx,
                            match_end_idx,
                            match_line_start_idx,
                            match_line_end_idx,
                            rule_id: rule.id(),
                            description: rule.name(),
                            captures: named_captures,
                        };
                        if let Ok(true) = rules_db
                            .evaluate_betterleaks_filter_path_independent_with_caches(
                                remainder,
                                &context,
                                match_line_start_idx..match_line_end_idx,
                                &mut filter_line_cache,
                                filter_fragment
                                    .get_or_init(|| BetterleaksFilterFragment::new(fragment_raw)),
                            )
                        {
                            continue;
                        }
                    }
                }
                if !check_uri_validation(rule, re, &captures, entropy_bytes) {
                    continue;
                }
                return true;
            }

            if !kingfisher_scanner::__cli_internals::confirmation_needs_wider_window(
                rules_db,
                rule_id_usize,
                confirmed,
                bytes,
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
                bytes,
                widened,
                scan_end,
            );
        }
    }

    false
}

#[cfg(test)]
mod keyword_fallback_contract_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{git_commit_metadata::CommitMetadata, origin::Origin};

    #[test]
    fn git_source_attributes_use_the_original_author_date_and_local_commit_message() {
        let directory = tempfile::tempdir().unwrap();
        let run_git = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .current_dir(directory.path())
                .args(["-c", "user.name=Original Author", "-c", "user.email=original@example.com"])
                .args(args)
                .env("GIT_AUTHOR_DATE", "2026-01-02T03:04:05+00:00")
                .env("GIT_COMMITTER_DATE", "2026-05-06T07:08:09+00:00")
                .output()
                .unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        };
        run_git(&["init", "--quiet"]);
        std::fs::write(directory.path().join("config.txt"), b"fixture").unwrap();
        run_git(&["add", "config.txt"]);
        run_git(&["commit", "--quiet", "--no-gpg-sign", "-m", "Original commit message"]);
        run_git(&["remote", "add", "origin", "https://github.com/example/project.git"]);
        let repository = gix::open(directory.path()).unwrap();
        let commit_id = repository.head_id().unwrap().detach();
        let origin = Origin::from_git_repo_with_first_commit(
            Arc::new(directory.path().to_path_buf()),
            Arc::new(CommitMetadata {
                commit_id,
                author_name: None,
                author_email: None,
                committer_name: "Different Committer".into(),
                committer_email: "committer@example.com".into(),
                committer_timestamp: gix::date::Time::new(0, 0),
            }),
            "config.txt".into(),
        );
        let attributes = source_attributes(
            &origin,
            "config.txt",
            &std::collections::BTreeSet::from(["*".into()]),
        );
        assert_eq!(attributes["path"], "config.txt");
        assert_eq!(attributes["git.sha"], commit_id.to_hex().to_string());
        assert_eq!(attributes["git.author_name"], "Original Author");
        assert_eq!(attributes["git.author_email"], "original@example.com");
        assert_eq!(attributes["git.date"], "2026-01-02T03:04:05Z");
        assert_eq!(attributes["git.message"], "Original commit message\n");
        assert_eq!(attributes["git.remote_url"], "https://github.com/example/project.git");
        assert_eq!(attributes["git.platform"], "github");
        let path_only = source_attributes(
            &origin,
            "config.txt",
            &std::collections::BTreeSet::from(["path".into()]),
        );
        assert_eq!(path_only, BTreeMap::from([("path".into(), "config.txt".into())]));
    }

    #[test]
    fn source_attributes_preserve_explicit_metadata_and_the_actual_logical_path() {
        let origin = Origin::from_extended(serde_json::json!({"path":"logical.txt","attributes":{
            "path":"incorrect.txt","fs.symlink":"link.txt","git.message":"fixture","numeric":42
        }}));
        let attributes = source_attributes(
            &origin,
            "logical.txt",
            &std::collections::BTreeSet::from(["*".into()]),
        );
        assert_eq!(attributes["path"], "logical.txt");
        assert_eq!(attributes["fs.symlink"], "link.txt");
        assert!(!attributes.contains_key("numeric"));
    }

    #[test]
    fn bounded_confirmation_betterleaks_filter_sees_full_line_past_match_end() {
        let make_filter = |target: &str, field: &str| kingfisher_rules::BetterleaksExpr::Call {
            callee: Box::new(kingfisher_rules::BetterleaksExpr::Identifier {
                value: "matchesAny".into(),
            }),
            arguments: vec![
                kingfisher_rules::BetterleaksExpr::Member {
                    node: Box::new(kingfisher_rules::BetterleaksExpr::Identifier {
                        value: target.into(),
                    }),
                    property: Box::new(kingfisher_rules::BetterleaksExpr::String {
                        value: field.into(),
                    }),
                    optional: false,
                    method: false,
                },
                kingfisher_rules::BetterleaksExpr::Array {
                    nodes: vec![kingfisher_rules::BetterleaksExpr::String {
                        value: "tok_[a-z0-9]{10}SUPPRESS".into(),
                    }],
                },
            ],
        };

        let mut syntax = kingfisher_rules::RuleSyntax::new(
            "test.bounded-trailing-line-filter",
            "Bounded trailing line filter",
            r"(tok_[a-z0-9]{10})",
        );
        syntax.min_entropy = 0.0;
        syntax.betterleaks_secret_group = Some(1);
        syntax.betterleaks_filter = Some(make_filter("finding", "line"));
        let rules_db = RulesDatabase::from_rules(vec![Rule::new(syntax.clone())]).unwrap();
        let compiled_rule = &rules_db.rules()[0];
        let re = &rules_db.anchored_regexes()[0];

        let suppressed = b"value = tok_a1b2c3d4e5SUPPRESS\n";
        let kept = b"value = tok_a1b2c3d4e5KEEP\n";
        let end = b"value = tok_a1b2c3d4e5".len();
        let raw_matches = [RawMatch { rule_id: 0, end_idx: end as u64 }];

        let run = |bytes: &[u8]| {
            let blob = Blob::from_bytes(bytes.to_vec());
            let mut matches = Vec::new();
            let mut previous_matches = FxHashMap::default();
            let mut seen_matches = FxHashSet::default();
            let mut source_keyword_match = None;
            let mut caches = BetterleaksFilterCaches::default();
            let filters = MatchFilters::new(InlineIgnoreConfig::default(), true);
            let sources = [BlobSource {
                filename: std::borrow::Cow::Borrowed("fixture.txt"),
                attributes: None,
                betterleaks_prefiltered: false,
            }];
            filter_match(
                &rules_db,
                &blob,
                compiled_rule,
                re,
                0,
                end,
                &mut matches,
                None,
                &mut previous_matches,
                0,
                &mut seen_matches,
                &mut source_keyword_match,
                None,
                false,
                false,
                &sources,
                None,
                &filters,
                &std::sync::OnceLock::new(),
                true,
                None,
                None,
                &mut caches,
            );
            matches.len()
        };

        let empty_safe_list = UserSafeList::default();
        assert_eq!(run(suppressed), 0, "filter must see trailing line characters past match end");
        assert_eq!(run(kept), 1, "unmatched trailing line text must still emit finding");
        assert!(!prepass_confirm_any_visible(
            &rules_db,
            suppressed,
            &raw_matches,
            false,
            &empty_safe_list,
            true,
            || { false }
        ));
        assert!(prepass_confirm_any_visible(
            &rules_db,
            kept,
            &raw_matches,
            false,
            &empty_safe_list,
            true,
            || false
        ));

        syntax.betterleaks_filter = Some(make_filter("finding", "fragment_raw"));
        let fragment_db = RulesDatabase::from_rules(vec![Rule::new(syntax)]).unwrap();
        assert!(!prepass_confirm_any_visible(
            &fragment_db,
            suppressed,
            &raw_matches,
            false,
            &empty_safe_list,
            true,
            || false
        ));
        assert!(prepass_confirm_any_visible(
            &fragment_db,
            kept,
            &raw_matches,
            false,
            &empty_safe_list,
            true,
            || { false }
        ));
    }
}

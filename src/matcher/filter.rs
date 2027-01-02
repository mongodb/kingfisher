use std::{collections::BTreeMap, ops::ControlFlow, sync::Arc};

use http::StatusCode;
use kingfisher_core::fx_hash::{FxHashMap, FxHashSet};
use log::debug;

use crate::{
    blob::Blob,
    entropy::calculate_shannon_entropy,
    inline_ignore::{InlineIgnoreConfig, InlineIgnoreIndex},
    location::OffsetSpan,
    rule_profiling::{ConcurrentRuleProfiler, RuleTimer},
    rules::rule::{Rule, Validation},
    safe_list::{UserSafeList, is_safe_match, is_user_match},
};

use super::{
    BlobMatch, BlobSource, MatchFilters,
    captures::SerializableCaptures,
    dedup::{compute_match_key, record_match},
};

// Re-use the canonical secret capture selection and meta-matching primitives from kingfisher-scanner.
use kingfisher_rules::{
    MetaMatcher, RulesDatabase,
    betterleaks_filter::{
        BetterleaksFilterContext, BetterleaksFilterFragment, BetterleaksFilterLineCache,
        BetterleaksFilterPrefix,
    },
    gate::Search,
};
use kingfisher_scanner::{
    ScanControl,
    primitives::{
        MatchSpans, check_pattern_requirements_meta, check_uri_validation_meta,
        for_each_gate_match, named_captures_meta,
    },
};

#[derive(Default)]
pub(crate) struct BetterleaksFilterCaches<'s> {
    line_cache: BetterleaksFilterLineCache,
    line_index: std::cell::OnceCell<kingfisher_scanner::__cli_internals::LineIndex<'s>>,
    fragment_raw: std::cell::OnceCell<std::borrow::Cow<'s, str>>,
    last_single_line: Option<(usize, usize, std::borrow::Cow<'s, str>)>,
    line_bound_misses: u8,
}

impl<'s> BetterleaksFilterCaches<'s> {
    /// Compute line bounds and text for `start..end` without building a full-blob
    /// `LineIndex` or converting the full blob to UTF-8 unless needed.
    #[inline]
    fn line_bounds_and_text(
        &mut self,
        source_bytes: &'s [u8],
        start: usize,
        end: usize,
        uses_fragment_raw: bool,
    ) -> (usize, usize, Option<std::borrow::Cow<'s, str>>) {
        let clamped_start = start.min(source_bytes.len());
        let clamped_end = end.min(source_bytes.len());

        // Single-line fast path: if `(ls, le)` contains no '\n', every sub-span within it
        // shares the exact same line bounds and converted line text (O(1) on minified lines).
        if let Some((ls, le, _)) = &self.last_single_line
            && clamped_start >= *ls
            && clamped_end <= *le
        {
            return (*ls, *le, None);
        }

        let (ls, le) = if let Some(idx) = self.line_index.get() {
            idx.bounds(clamped_start, clamped_end)
        } else if source_bytes.len() > 16 * 1024 && self.line_bound_misses >= 8 {
            let idx = self
                .line_index
                .get_or_init(|| kingfisher_scanner::__cli_internals::LineIndex::new(source_bytes));
            idx.bounds(clamped_start, clamped_end)
        } else {
            self.line_bound_misses = self.line_bound_misses.saturating_add(1);
            let ls = memchr::memrchr(b'\n', &source_bytes[..clamped_start]).map_or(0, |i| i + 1);
            let le = memchr::memchr(b'\n', &source_bytes[clamped_end..])
                .map_or(source_bytes.len(), |i| clamped_end + i);
            (ls, le)
        };

        if uses_fragment_raw {
            let frag = self.fragment_raw.get_or_init(|| String::from_utf8_lossy(source_bytes));
            if let std::borrow::Cow::Borrowed(text) = frag {
                return (ls, le, Some(std::borrow::Cow::Borrowed(&text[ls..le])));
            }
        }

        let is_single_line = memchr::memchr(b'\n', &source_bytes[ls..le]).is_none();
        let converted = String::from_utf8_lossy(&source_bytes[ls..le]);
        if is_single_line {
            self.last_single_line = Some((ls, le, converted));
            (ls, le, None)
        } else {
            (ls, le, Some(converted))
        }
    }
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
    let Ok(matcher) = rules_db.matcher(rule_index) else {
        return false;
    };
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
        matcher,
        #[allow(clippy::single_range_in_vec_init)]
        Search::Windows(vec![0..example.len()]),
        &mut matches,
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
        None,
        &mut BetterleaksFilterCaches::default(),
    );
    !matches.is_empty()
}

// -------------------------------------------------------------------------------------------------
// Entropy and safe-list check
// -------------------------------------------------------------------------------------------------

/// Returns `Some(Some(entropy))` when entropy was computed and passed,
/// `Some(None)` when `min_entropy <= 0.0` passed without computing full Shannon entropy
/// (deferring exact calculation until the match survives all filters), or `None` if skipped.
fn check_entropy_and_safelist(
    entropy_bytes: &[u8],
    full_bytes: &[u8],
    min_entropy: f32,
    use_builtin_safe_list: bool,
    user_safe_list: &UserSafeList,
) -> Option<Option<f32>> {
    let calculated_entropy = if min_entropy < 0.0 {
        None
    } else if min_entropy == 0.0 {
        if entropy_bytes.is_empty() || entropy_bytes.iter().all(|&b| b == entropy_bytes[0]) {
            debug!("Skipping match: entropy 0 <= min_entropy {}", min_entropy);
            return None;
        }
        None
    } else {
        let e = calculate_shannon_entropy(entropy_bytes);
        if e <= min_entropy {
            debug!("Skipping match: entropy {} <= min_entropy {}", e, min_entropy);
            return None;
        }
        Some(e)
    };
    if use_builtin_safe_list && is_safe_match(entropy_bytes) {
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
    let mut attributes = BTreeMap::new();
    attributes.insert("path".into(), path.to_owned());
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
                            && let Some(seconds) = author
                                .time
                                .split_ascii_whitespace()
                                .next()
                                .and_then(|s| s.parse::<i64>().ok())
                            && let Ok(date) = jiff::Timestamp::from_second(seconds)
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
                    && let Ok(url) = kingfisher_core::url::Url::parse(&remote)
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
#[expect(clippy::too_many_arguments)]
pub(super) fn filter_match<'b, 's>(
    rules_db: &RulesDatabase,
    blob: &'b Blob,
    rule: &Arc<Rule>,
    matcher: &MetaMatcher,
    search: Search,
    matches: &mut Vec<BlobMatch<'b>>,
    previous_matches: &mut FxHashMap<usize, MatchSpans>,
    rule_id: usize,
    seen_matches: &mut FxHashSet<u64>,
    source_keyword_match: &mut Option<bool>,
    decoded_override: Option<(&'s [u8], usize)>,
    is_base64: bool,
    _redact: bool,
    sources: &[BlobSource<'_>],
    profiler: Option<&Arc<ConcurrentRuleProfiler>>,
    filters: &MatchFilters,
    inline_ignore_index: &std::sync::OnceLock<InlineIgnoreIndex>,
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

    let initial_len = matches.len();
    let blob_bytes = blob.bytes();
    let (source_bytes, capture_offset): (&'s [u8], usize) = match decoded_override {
        Some((decoded, outer_start)) => (decoded, outer_start),
        None => (blob_bytes, 0),
    };
    let mut confirmed = false;
    let unlimited = ScanControl::default();

    let _ = for_each_gate_match(
        matcher,
        source_bytes,
        search,
        rule.betterleaks_secret_group(),
        false,
        &unlimited,
        |captures,
         full_span,
         secret_span|
         -> Result<ControlFlow<()>, kingfisher_scanner::ScanAborted> {
            if max_matches.is_some_and(|limit| matches.len() >= limit) {
                return Ok(ControlFlow::Break(()));
            }
            confirmed = true;
            let full_bytes = &source_bytes[full_span.range()];
            let entropy_bytes = &source_bytes[secret_span.range()];
            let full_capture_offset_span = OffsetSpan::from_range(
                (capture_offset + full_span.start)..(capture_offset + full_span.end),
            );

            // A capture can end inside a UTF-8 character. Its lossy keyword match may
            // succeed even when the whole buffer fails, so retain the local check unless
            // the whole buffer already matched (e.g., enforced by Gate::scan).
            if *source_keyword_match != Some(true)
                && !rule.matches_keywords(full_bytes)
                && !*source_keyword_match.get_or_insert_with(|| rule.matches_keywords(source_bytes))
            {
                return Ok(ControlFlow::Continue(()));
            }

            // Check entropy and safe-listing
            let Some(calculated_entropy) = check_entropy_and_safelist(
                entropy_bytes,
                full_bytes,
                rule.min_entropy(),
                filters.use_builtin_safe_list,
                &filters.user_safe_list,
            ) else {
                return Ok(ControlFlow::Continue(()));
            };

            // Check pattern requirements
            if !check_pattern_requirements_meta(
                rule,
                matcher,
                captures,
                source_bytes,
                full_bytes,
                entropy_bytes,
                filters.respect_ignore_if_contains,
            ) {
                return Ok(ControlFlow::Continue(()));
            }

            let is_betterleaks_rule = rules_db.is_betterleaks_rule(rule_id);
            let filter_discarded = rule.betterleaks_filter().is_some_and(|expression| {
                let secret = String::from_utf8_lossy(entropy_bytes);
                let full_match = if full_span == secret_span {
                    std::borrow::Cow::Borrowed(secret.as_ref())
                } else {
                    String::from_utf8_lossy(full_bytes)
                };
                let expression = match rules_db.evaluate_betterleaks_filter_prefix_with_match(
                    expression,
                    &secret,
                    &full_match,
                ) {
                    Ok(Some(BetterleaksFilterPrefix::Complete(outcome))) => {
                        return outcome.discard;
                    }
                    Ok(Some(BetterleaksFilterPrefix::Remainder(expression))) => expression,
                    Ok(None) => expression,
                    Err(error) => {
                        debug!(
                            "Betterleaks filter evaluation failed rule_id={} error={}",
                            rule.id(),
                            error
                        );
                        return false;
                    }
                };
                let match_start_idx = full_span.start;
                let match_end_idx = full_span.end;
                if rules_db.is_direct_test_private_key_expr(expression) {
                    let total_sources = sources.len();
                    let any_applicable = sources.iter().any(|source| {
                        !(is_betterleaks_rule && source.betterleaks_prefiltered)
                            && (total_sources <= 1 || rule.matches_path(&source.filename))
                    });
                    return any_applicable
                        && kingfisher_scanner::__cli_internals::is_test_private_key_in_bytes(
                            &secret,
                            source_bytes,
                            match_start_idx..match_end_idx,
                        );
                }
                let uses_fragment_raw = rules_db.betterleaks_filter_uses_fragment_raw(rule_id);
                let uses_line = rules_db.betterleaks_filter_uses_line(rule_id);
                let uses_attributes = rules_db.betterleaks_filter_uses_attributes(rule_id);
                let (match_line_start_idx, match_line_end_idx, direct_line) =
                    if uses_line || uses_fragment_raw {
                        filter_caches.line_bounds_and_text(
                            source_bytes,
                            match_start_idx,
                            match_end_idx,
                            uses_fragment_raw,
                        )
                    } else {
                        (0, 0, Some(std::borrow::Cow::Borrowed("")))
                    };
                let line: &str = match &direct_line {
                    Some(text) => text.as_ref(),
                    None => filter_caches
                        .last_single_line
                        .as_ref()
                        .map_or("", |(_, _, text)| text.as_ref()),
                };
                let fragment_raw: &str = if uses_fragment_raw {
                    filter_caches
                        .fragment_raw
                        .get_or_init(|| String::from_utf8_lossy(source_bytes))
                        .as_ref()
                } else {
                    ""
                };
                let fragment = BetterleaksFilterFragment::new(fragment_raw);
                let uses_captures = rules_db.betterleaks_filter_uses_captures(rule_id);
                let lazy_captures_cell = std::cell::OnceCell::new();
                let lazy_captures_fn = || named_captures_meta(matcher, captures, source_bytes);
                let mut evaluated_any = false;
                let mut discarded_all = true;
                let total_sources = sources.len();
                for (source_idx, source) in sources.iter().enumerate() {
                    if is_betterleaks_rule && source.betterleaks_prefiltered {
                        continue;
                    }
                    if total_sources > 1 && !rule.matches_path(&source.filename) {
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
                        captures: BTreeMap::new(),
                    };
                    let mut fallback_line_cache;
                    let line_cache = if source_idx == 0 {
                        &mut filter_caches.line_cache
                    } else {
                        fallback_line_cache = BetterleaksFilterLineCache::default();
                        &mut fallback_line_cache
                    };
                    let eval_result = if uses_captures {
                        rules_db.evaluate_betterleaks_filter_with_caches_and_lazy_captures(
                            expression,
                            &context,
                            match_line_start_idx..match_line_end_idx,
                            line_cache,
                            &fragment,
                            &lazy_captures_cell,
                            &lazy_captures_fn,
                        )
                    } else {
                        rules_db.evaluate_betterleaks_filter_with_caches(
                            expression,
                            &context,
                            match_line_start_idx..match_line_end_idx,
                            line_cache,
                            &fragment,
                        )
                    };
                    match eval_result {
                        Ok(outcome) if outcome.discard => {
                            if !uses_attributes {
                                break;
                            }
                        }
                        Ok(_) => {
                            discarded_all = false;
                            break;
                        }
                        Err(error) => {
                            debug!(
                                "Betterleaks filter evaluation failed rule_id={} error={}",
                                rule.id(),
                                error
                            );
                            discarded_all = false;
                            break;
                        }
                    }
                }
                evaluated_any && discarded_all
            });
            if filter_discarded {
                return Ok(ControlFlow::Continue(()));
            }
            if filters.ignore_expired_certs && rule.id() == "betterleaks.private-key" {
                let secret = String::from_utf8_lossy(entropy_bytes);
                if kingfisher_scanner::__cli_internals::is_expired_cert_private_key_in_bytes(
                    &secret,
                    source_bytes,
                    full_span.start..full_span.end,
                    filters.scan_started_unix,
                ) {
                    return Ok(ControlFlow::Continue(()));
                }
            }

            let matching_input_offset_span = OffsetSpan::from_range(
                (capture_offset + secret_span.start)..(capture_offset + secret_span.end),
            );

            // Check inline ignore directives
            if filters.inline_ignores.should_ignore_cached(
                blob_bytes,
                &matching_input_offset_span,
                inline_ignore_index,
            ) {
                debug!("Skipping match due to inline ignore directive");
                return Ok(ControlFlow::Continue(()));
            }

            // Check URI validation (MongoDB, Postgres, MySQL, and dynamic credential URIs)
            if !check_uri_validation_meta(rule, matcher, captures, source_bytes, entropy_bytes) {
                return Ok(ControlFlow::Continue(()));
            }

            // Deduplication
            let match_key = compute_match_key(
                entropy_bytes,
                rule.id().as_bytes(),
                matching_input_offset_span.start,
                matching_input_offset_span.end,
            );
            if !seen_matches.insert(match_key) {
                return Ok(ControlFlow::Continue(()));
            }
            if !record_match(previous_matches, rule_id, matching_input_offset_span) {
                return Ok(ControlFlow::Continue(()));
            }
            let only_matching_input =
                &blob.bytes()[matching_input_offset_span.start..matching_input_offset_span.end];

            let groups = SerializableCaptures::from_meta_captures_with_secret_group(
                captures,
                source_bytes,
                matcher,
                rule.betterleaks_secret_group(),
            );
            let calculated_entropy =
                calculated_entropy.unwrap_or_else(|| calculate_shannon_entropy(entropy_bytes));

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
            Ok(ControlFlow::Continue(()))
        },
    );

    if let Some(t) = timer.take() {
        let new_count = (matches.len() - initial_len) as u64;
        t.end(new_count > 0, new_count, 0);
    }
    confirmed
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
        let matcher = rules_db.matcher(0).unwrap();

        let suppressed = b"value = tok_a1b2c3d4e5SUPPRESS\n";
        let kept = b"value = tok_a1b2c3d4e5KEEP\n";
        let regions = |bytes: &[u8]| rules_db.gate().scan_regions(bytes, |_| true).0;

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
            let (_, search) = regions(bytes).into_iter().next().unwrap();
            filter_match(
                &rules_db,
                &blob,
                compiled_rule,
                matcher,
                search,
                &mut matches,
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
                None,
                &mut caches,
            );
            matches.len()
        };

        assert_eq!(run(suppressed), 0, "filter must see trailing line characters past match end");
        assert_eq!(run(kept), 1, "unmatched trailing line text must still emit finding");
    }
}

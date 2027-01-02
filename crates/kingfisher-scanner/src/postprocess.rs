//! Internal indexes shared by the embedding scanner and CLI matcher.
use std::{collections::VecDeque, ops::Range};

use bstr::ByteSlice;
use kingfisher_core::OffsetSpan;
use kingfisher_core::fx_hash::{FxHashMap, FxHashSet};
use kingfisher_rules::Rule;

use crate::{ScanAborted, ScanControl};

/// Betterleaks specificity precedence: on the same source line, a higher-ranked
/// credential suppresses a different rule whose selected value it contains.
/// Equal ranks preserve both findings. The default rank has no additional cost
/// beyond collecting the entries.
pub struct SpecificityOutcome {
    pub keep: Vec<bool>,
    /// Suppressed visible components stay available for validation but must not be reported.
    pub suppress_reporting: Vec<bool>,
}

const MAX_SPECIFICITY_EDGES: usize = 200_000;
const MAX_SPECIFICITY_CHECKS: usize = 2_000_000;

pub fn specificity_keep<'a>(
    entries: impl IntoIterator<Item = (&'a Rule, usize, &'a [u8])>,
    mut component_attached: impl FnMut(usize, usize, &kingfisher_rules::DependsOnRule) -> bool,
    control: &ScanControl,
) -> Result<SpecificityOutcome, ScanAborted> {
    let entries: Vec<_> = entries.into_iter().collect();
    let keep = vec![true; entries.len()];
    let suppress_reporting = vec![false; entries.len()];
    if entries.iter().all(|(rule, _, _)| rule.syntax().specificity == 0) {
        return Ok(SpecificityOutcome { keep, suppress_reporting });
    }

    let mut lines: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
    for (index, (_, line, _)) in entries.iter().enumerate() {
        control.check()?;
        lines.entry(*line).or_default().push(index);
    }
    for indexes in lines.values_mut() {
        kingfisher_core::sort_stable_by(indexes, |&a, &b| {
            entries[b]
                .0
                .syntax()
                .specificity
                .cmp(&entries[a].0.syntax().specificity)
                .then(a.cmp(&b))
        });
    }

    // First find same-line candidate suppression pairs under a strict work cap.
    // Most inputs produce no same-line specificity pairs and can return
    // immediately without expanding dependency graphs.
    let mut direct_suppressors: Vec<Vec<usize>> = vec![Vec::new(); entries.len()];
    let mut active_suppressors = FxHashSet::default();
    let mut relevant_seed_rules = FxHashSet::default();
    let mut checks = 0usize;
    let mut edges = 0usize;
    for indexes in lines.values() {
        for (position, &index) in indexes.iter().enumerate() {
            control.check()?;
            let (rule, _, secret) = entries[index];
            if secret.is_empty() || !rule.visible() {
                continue;
            }
            for &higher in &indexes[..position] {
                control.check()?;
                let (other, _, value) = entries[higher];
                if other.syntax().specificity <= rule.syntax().specificity {
                    break;
                }
                checks = checks.saturating_add(1);
                if checks > MAX_SPECIFICITY_CHECKS {
                    return Ok(SpecificityOutcome { keep, suppress_reporting });
                }
                if other.id() == rule.id() || value.find(secret).is_none() {
                    continue;
                }
                edges = edges.saturating_add(1);
                if edges > MAX_SPECIFICITY_EDGES {
                    return Ok(SpecificityOutcome { keep, suppress_reporting });
                }
                direct_suppressors[index].push(higher);
                active_suppressors.insert(higher);
                relevant_seed_rules.insert(other.id());
                relevant_seed_rules.insert(rule.id());
            }
        }
    }
    if active_suppressors.is_empty() {
        return Ok(SpecificityOutcome { keep, suppress_reporting });
    }

    // Determine which rules can reach either an active suppressor or a
    // threatened finding via `depends_on_rule` so unrelated dependencies are
    // never expanded.
    let mut parent_rules: FxHashMap<&str, Vec<&str>> = FxHashMap::default();
    let mut seen_rule_ids = FxHashSet::default();
    for (rule, _, _) in &entries {
        if seen_rule_ids.insert(rule.id()) {
            for dependency in rule.syntax().depends_on_rule.iter().flatten() {
                parent_rules.entry(dependency.rule_id.as_str()).or_default().push(rule.id());
            }
        }
    }
    let mut relevant_rules = relevant_seed_rules.clone();
    let mut rule_queue: VecDeque<&str> = relevant_seed_rules.into_iter().collect();
    let mut needs_dependency_graph = false;
    while let Some(rule_id) = rule_queue.pop_front() {
        if let Some(parents) = parent_rules.get(rule_id) {
            needs_dependency_graph = true;
            for &parent in parents {
                if relevant_rules.insert(parent) {
                    rule_queue.push_back(parent);
                }
            }
        }
    }

    // `skipReport` helpers have no standalone precedence. They participate only as
    // components attached to an accepted visible primary, including dependency chains.
    let mut owners = vec![Vec::new(); entries.len()];
    let mut primaries = VecDeque::new();
    if needs_dependency_graph {
        let mut by_rule: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        for (index, (rule, _, _)) in entries.iter().enumerate() {
            if relevant_rules.contains(rule.id()) {
                by_rule.entry(rule.id()).or_default().push(index);
            }
        }
        let mut components = vec![Vec::new(); entries.len()];
        for (primary, (rule, _, _)) in entries.iter().enumerate() {
            control.check()?;
            if !relevant_rules.contains(rule.id()) {
                continue;
            }
            for dependency in rule.syntax().depends_on_rule.iter().flatten() {
                if !relevant_rules.contains(dependency.rule_id.as_str()) {
                    continue;
                }
                for &component in by_rule.get(dependency.rule_id.as_str()).into_iter().flatten() {
                    control.check()?;
                    checks = checks.saturating_add(1);
                    if checks > MAX_SPECIFICITY_CHECKS {
                        return Ok(SpecificityOutcome { keep, suppress_reporting });
                    }
                    if component_attached(primary, component, dependency) {
                        edges = edges.saturating_add(1);
                        if edges > MAX_SPECIFICITY_EDGES {
                            return Ok(SpecificityOutcome { keep, suppress_reporting });
                        }
                        components[primary].push(component);
                    }
                }
            }
        }
        // Retain every visible ancestor, not just the immediate parent: shared
        // helpers can have several owners, and dependencies can themselves chain.
        let mut visited = vec![usize::MAX; entries.len()];
        for (owner, (rule, _, _)) in entries.iter().enumerate() {
            if !rule.visible() || components[owner].is_empty() {
                continue;
            }
            visited[owner] = owner;
            primaries.push_back(owner);
            while let Some(primary) = primaries.pop_front() {
                control.check()?;
                for &component in &components[primary] {
                    if visited[component] != owner {
                        visited[component] = owner;
                        edges = edges.saturating_add(1);
                        if edges > MAX_SPECIFICITY_EDGES {
                            return Ok(SpecificityOutcome { keep, suppress_reporting });
                        }
                        owners[component].push(owner);
                        primaries.push_back(component);
                    }
                }
            }
        }
    }

    // Express every suppression in terms of a surviving visible finding. A
    // helper contributes its owners, never itself, and cannot suppress any of
    // its visible ancestors. Deduplicate owners shared by several helpers.
    let mut dependents = vec![Vec::new(); entries.len()];
    let mut remaining = vec![0usize; entries.len()];
    let mut causes = FxHashSet::default();
    for (index, suppressors) in direct_suppressors.iter().enumerate() {
        if suppressors.is_empty() {
            continue;
        }
        control.check()?;
        causes.clear();
        for &higher in suppressors {
            let (other, _, _) = entries[higher];
            if other.visible() {
                causes.insert(higher);
            }
            if !owners[higher].contains(&index) {
                causes.extend(owners[higher].iter().copied());
            }
        }
        remaining[index] = causes.len();
        for &cause in &causes {
            edges = edges.saturating_add(1);
            if edges > MAX_SPECIFICITY_EDGES {
                return Ok(SpecificityOutcome { keep, suppress_reporting });
            }
            dependents[cause].push(index);
        }
    }

    // Resolve owners before their dependents, regardless of helper rank or
    // source-line order. A dead owner cannot suppress through a helper; an
    // owner restored by that fact can still supply its own helpers.
    let mut reported = vec![None; entries.len()];
    for (index, (rule, _, _)) in entries.iter().enumerate() {
        if rule.visible() && remaining[index] == 0 {
            reported[index] = Some(true);
            primaries.push_back(index);
        }
    }
    while let Some(primary) = primaries.pop_front() {
        control.check()?;
        let survives = reported[primary].expect("only resolved visible findings are queued");
        for &dependent in &dependents[primary] {
            control.check()?;
            if reported[dependent].is_some() {
                continue;
            }
            if survives {
                reported[dependent] = Some(false);
                primaries.push_back(dependent);
            } else {
                remaining[dependent] -= 1;
                if remaining[dependent] == 0 {
                    reported[dependent] = Some(true);
                    primaries.push_back(dependent);
                }
            }
        }
    }
    let mut keep = keep;
    let mut suppress_reporting = suppress_reporting;
    for (index, report) in reported.into_iter().enumerate() {
        // Cyclic helper precedence has no safe winner: preserve visible evidence
        // rather than lose credentials or choose based on traversal order.
        if report == Some(false) {
            if owners[index].is_empty() {
                keep[index] = false;
            } else {
                // Components must remain available for credential preparation.
                suppress_reporting[index] = true;
            }
        }
    }
    Ok(SpecificityOutcome { keep, suppress_reporting })
}

/// Preserve ordered cross-catalog elimination, comparing only identical spans.
/// Each rank queue is consumed once, including many matches at one Base64 span.
pub fn catalog_keep<'a>(
    entries: impl IntoIterator<Item = (&'a Rule, OffsetSpan)>,
    control: &ScanControl,
) -> Result<Vec<bool>, ScanAborted> {
    let mut groups: FxHashMap<OffsetSpan, Vec<(usize, usize)>> = FxHashMap::default();
    let mut keep = Vec::new();
    for (rule, span) in entries {
        control.check()?;
        let index = keep.len();
        keep.push(true);
        let catalog = if rule.id().starts_with("betterleaks.") {
            1
        } else if rule.id().starts_with("veles.") {
            0
        } else {
            continue;
        };
        if rule.visible() {
            let rank = usize::from(rule.syntax().validation.is_some()) * 2 + catalog;
            groups.entry(span).or_default().push((index, rank));
        }
    }
    for group in groups.values() {
        let mut ranks: [VecDeque<usize>; 4] = std::array::from_fn(|_| VecDeque::new());
        for &(index, rank) in group {
            ranks[rank].push_back(index);
        }
        for &(left, rank) in group {
            control.check()?;
            if !keep[left] {
                continue;
            }
            // Remove processed/deleted entries lazily from every rank queue.
            for queue in &mut ranks {
                while queue.front().is_some_and(|&i| i <= left || !keep[i]) {
                    queue.pop_front();
                }
            }
            let opposing = [1 - rank % 2, 3 - rank % 2];
            let first_better = opposing
                .iter()
                .filter(|&&r| r > rank)
                .filter_map(|&r| ranks[r].front().copied())
                .min();
            for r in opposing {
                if r > rank {
                    continue;
                }
                while ranks[r].front().is_some_and(|&i| first_better.is_none_or(|stop| i < stop)) {
                    control.check()?;
                    keep[ranks[r].pop_front().unwrap()] = false;
                }
            }
            if first_better.is_some() {
                keep[left] = false;
            }
        }
    }
    Ok(keep)
}

#[derive(Default)]
struct RulePositions {
    entries: Vec<(usize, usize)>,
    removed: Vec<bool>,
}

/// Candidate positions sorted separately by rule and coordinate.
#[derive(Default)]
pub struct RuleMatchIndex<'a> {
    positions: FxHashMap<&'a str, RulePositions>,
}

impl<'a> RuleMatchIndex<'a> {
    pub fn new(entries: impl IntoIterator<Item = (&'a str, usize, usize)>) -> Self {
        let mut index = Self::default();
        for (rule, position, finding) in entries {
            index.positions.entry(rule).or_default().entries.push((position, finding));
        }
        for positions in index.positions.values_mut() {
            kingfisher_core::sort_dedup(&mut positions.entries);
        }
        index
    }

    pub fn candidates(
        &self,
        rule: &str,
        range: Range<usize>,
    ) -> impl Iterator<Item = &(usize, usize)> {
        let end = range.end.max(range.start);
        self.positions.get(rule).into_iter().flat_map(move |positions| {
            let start_idx = positions.entries.partition_point(|&(pos, _)| pos < range.start);
            let end_idx =
                positions.entries[start_idx..].partition_point(|&(pos, _)| pos < end) + start_idx;
            (start_idx..end_idx).filter_map(move |idx| {
                if positions.removed.get(idx).copied().unwrap_or(false) {
                    None
                } else {
                    Some(&positions.entries[idx])
                }
            })
        })
    }

    pub fn remove(&mut self, rule: &str, position: usize, finding: usize) {
        if let Some(positions) = self.positions.get_mut(rule)
            && let Ok(idx) = positions.entries.binary_search(&(position, finding))
        {
            if positions.removed.is_empty() {
                positions.removed.resize(positions.entries.len(), false);
            }
            positions.removed[idx] = true;
        }
    }
}

/// Static interval tree for credential-URI overlap checks.
pub struct OverlapIndex {
    spans: Vec<(OffsetSpan, usize)>,
    max_end: Vec<usize>,
    leaves: usize,
    uniform_rule: Vec<usize>,
}

impl OverlapIndex {
    #[cfg(any(test, feature = "__cli-internals"))]
    pub fn new(entries: impl IntoIterator<Item = (OffsetSpan, usize)>) -> Self {
        let mut spans: Vec<_> = entries.into_iter().collect();
        kingfisher_core::sort_stable_by(&mut spans, |a, b| (a.0.start, a.1).cmp(&(b.0.start, b.1)));
        Self::from_sorted_spans(spans)
    }

    fn from_sorted_spans(spans: Vec<(OffsetSpan, usize)>) -> Self {
        let leaves = spans.len().max(1).next_power_of_two();
        let mut max_end = vec![0; leaves * 2];
        for (index, (span, _)) in spans.iter().enumerate() {
            max_end[leaves + index] = span.end;
        }
        for index in (1..leaves).rev() {
            max_end[index] = max_end[index * 2].max(max_end[index * 2 + 1]);
        }
        Self { spans, max_end, leaves, uniform_rule: Vec::new() }
    }

    fn with_rules(entries: impl IntoIterator<Item = (OffsetSpan, usize)>, rules: &[usize]) -> Self {
        let mut spans: Vec<_> = entries.into_iter().collect();
        // Decoded findings share their encoded span. Keep their rules together so queries can
        // skip whole groups of same-rule findings, which cannot suppress a URI fallback.
        kingfisher_core::sort_stable_by(&mut spans, |a, b| {
            (a.0.start, rules[a.1], a.1).cmp(&(b.0.start, rules[b.1], b.1))
        });
        let mut index = Self::from_sorted_spans(spans);
        index.uniform_rule = vec![usize::MAX; index.leaves * 2];
        for (position, (_, finding)) in index.spans.iter().enumerate() {
            index.uniform_rule[index.leaves + position] = rules[*finding];
        }
        for node in (1..index.leaves).rev() {
            let left = index.uniform_rule[node * 2];
            let right = index.uniform_rule[node * 2 + 1];
            if left == right {
                index.uniform_rule[node] = left;
            }
        }
        index
    }

    fn any_overlapping_excluding(
        &self,
        span: OffsetSpan,
        rule: usize,
        control: &ScanControl,
        mut predicate: impl FnMut(usize) -> bool,
    ) -> Result<bool, ScanAborted> {
        self.visit_excluding(1, (0, self.leaves), span, rule, control, &mut predicate)
    }

    fn visit_excluding(
        &self,
        node: usize,
        (start, end): (usize, usize),
        span: OffsetSpan,
        rule: usize,
        control: &ScanControl,
        predicate: &mut impl FnMut(usize) -> bool,
    ) -> Result<bool, ScanAborted> {
        control.check()?;
        if self.max_end[node] <= span.start
            || self.spans.get(start).is_none_or(|(entry, _)| entry.start >= span.end)
            || self.uniform_rule[node] == rule
        {
            return Ok(false);
        }
        if end - start == 1 {
            return Ok(predicate(self.spans[start].1));
        }
        let middle = start + (end - start) / 2;
        Ok(self.visit_excluding(node * 2, (start, middle), span, rule, control, predicate)?
            || self.visit_excluding(node * 2 + 1, (middle, end), span, rule, control, predicate)?)
    }

    #[cfg(any(test, feature = "__cli-internals"))]
    pub fn overlapping(&self, span: OffsetSpan) -> Vec<usize> {
        let mut found = Vec::new();
        self.visit(1, 0, self.leaves, span, &mut found);
        found
    }

    #[cfg(any(test, feature = "__cli-internals"))]
    fn visit(
        &self,
        node: usize,
        start: usize,
        end: usize,
        span: OffsetSpan,
        found: &mut Vec<usize>,
    ) {
        if self.max_end[node] <= span.start
            || self.spans.get(start).is_none_or(|(entry, _)| entry.start >= span.end)
        {
            return;
        }
        if end - start == 1 {
            found.push(self.spans[start].1);
            return;
        }
        let middle = start + (end - start) / 2;
        self.visit(node * 2, start, middle, span, found);
        self.visit(node * 2 + 1, middle, end, span, found);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;
    use kingfisher_rules::{RuleSyntax, Validation};

    #[test]
    fn catalog_index_agrees_with_ordered_all_pairs_oracle() {
        let mut seed = 537_u64;
        for _ in 0..2000 {
            let mut entries = Vec::new();
            for index in 0..32 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let catalog = ["veles", "betterleaks", "acme"][(seed >> 32) as usize % 3];
                let mut rule = RuleSyntax::new(format!("{catalog}.{index}"), "Token", "(token)");
                rule.visible = !seed.is_multiple_of(5);
                rule.validation = (seed & 8 != 0).then_some(Validation::CredentialUri);
                entries.push((
                    Rule::new(rule),
                    OffsetSpan { start: (seed as usize % 3) * 10, end: 40 },
                ));
            }
            let mut expected = vec![true; entries.len()];
            let rank = |rule: &Rule| {
                (rule.syntax().validation.is_some(), rule.id().starts_with("betterleaks."))
            };
            let catalog = |rule: &Rule| rule.id().split('.').next().unwrap().to_owned();
            for left in 0..entries.len() {
                if !expected[left]
                    || !entries[left].0.visible()
                    || catalog(&entries[left].0) == "acme"
                {
                    continue;
                }
                for right in left + 1..entries.len() {
                    if !expected[right]
                        || !entries[right].0.visible()
                        || entries[left].1 != entries[right].1
                        || catalog(&entries[right].0) == "acme"
                        || catalog(&entries[left].0) == catalog(&entries[right].0)
                    {
                        continue;
                    }
                    if rank(&entries[right].0) > rank(&entries[left].0) {
                        expected[left] = false;
                        break;
                    }
                    expected[right] = false;
                }
            }
            assert_eq!(
                catalog_keep(
                    entries.iter().map(|(rule, span)| (rule, *span)),
                    &ScanControl::default()
                )
                .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn dense_component_index_limits_work_to_the_requested_rule_and_window() {
        let mut index = RuleMatchIndex::new(
            (0..10_000).flat_map(|i| [("component", i * 10, i), ("other", i * 10, i)]),
        );
        assert_eq!(
            index.candidates("component", 50_000..50_011).copied().collect::<Vec<_>>(),
            vec![(50_000, 5000), (50_010, 5001)]
        );
        assert!(index.candidates("missing", 0..usize::MAX).next().is_none());
        assert!(index.candidates("component", 42..42).next().is_none());
        index.remove("component", 50_000, 5000);
        assert_eq!(
            index.candidates("component", 50_000..50_011).copied().collect::<Vec<_>>(),
            vec![(50_010, 5001)]
        );
    }

    #[test]
    fn dense_single_line_component_windows_apply_column_bounds_before_lookup() {
        let index = RuleMatchIndex::new((0..10_000).map(|i| ("component", i * 10, i)));
        let primary = OffsetSpan { start: 50_000, end: 50_005 };
        for within in ["1L,+20C", "1000L,+20C"] {
            let range = component_candidate_range(100_000, &[0], primary, Some(within));
            assert_eq!(range, 50_000..50_025);
            assert_eq!(
                index.candidates("component", range).copied().collect::<Vec<_>>(),
                vec![(50_000, 5000), (50_010, 5001), (50_020, 5002)]
            );
        }
    }

    #[test]
    fn component_candidate_ranges_preserve_column_windows_at_eof_and_crlf() {
        let saturating_columns = format!("1L,{0}C", usize::MAX);
        for bytes in [b"first-line".as_slice(), b"first\r\nsecond\r\n", b"first\r\nsecond"] {
            let mut line_starts = vec![0];
            line_starts.extend(
                bytes.iter().enumerate().filter(|(_, byte)| **byte == b'\n').map(|(i, _)| i + 1),
            );
            let index = RuleMatchIndex::new((0..=bytes.len()).map(|i| ("component", i, i)));
            for primary_start in 0..=bytes.len() {
                let primary = OffsetSpan {
                    start: primary_start,
                    end: primary_start.saturating_add(2).min(bytes.len()),
                };
                for within in [
                    "1L,+3C",
                    "100L,+3C",
                    "1L,-3C",
                    "1L,0C",
                    "2L,3C",
                    "+2L,-3C",
                    "-2L,3C",
                    saturating_columns.as_str(),
                ] {
                    let within_bounds = |start| {
                        component_is_within(
                            bytes,
                            &line_starts,
                            primary,
                            OffsetSpan { start, end: start },
                            within,
                        )
                    };
                    let expected: Vec<_> =
                        (0..=bytes.len()).filter(|&i| within_bounds(i)).collect();
                    let range =
                        component_candidate_range(bytes.len(), &line_starts, primary, Some(within));
                    let actual: Vec<_> = index
                        .candidates("component", range)
                        .map(|&(start, _)| start)
                        .filter(|&start| within_bounds(start))
                        .collect();
                    assert_eq!(actual, expected, "primary {primary:?}, within {within}");
                }
            }
        }
    }

    #[test]
    fn overlap_index_includes_long_enclosing_spans_and_excludes_touching_edges() {
        let spans: Vec<_> = (0..1000)
            .map(|i| (OffsetSpan { start: i * 10, end: i * 10 + 7 }, i))
            .chain([(OffsetSpan { start: 0, end: 10_000 }, 1000)])
            .collect();
        let index = OverlapIndex::new(spans.iter().copied());
        for start in 0..10_000 {
            let query = OffsetSpan { start, end: start + 3 };
            let mut expected: Vec<_> = spans
                .iter()
                .filter(|(span, _)| span.start < query.end && query.start < span.end)
                .map(|(_, index)| *index)
                .collect();
            let mut actual = index.overlapping(query);
            expected.sort_unstable();
            actual.sort_unstable();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn credential_uri_index_agrees_with_all_pairs_oracle() {
        let rules: Vec<_> = [
            ("betterleaks.uri-one", true, true),
            ("betterleaks.uri-two", true, true),
            ("betterleaks.provider", true, false),
            ("veles.provider", true, false),
            ("custom.uri", true, true),
            ("betterleaks.invisible", false, true),
        ]
        .map(|(id, visible, uri)| {
            let mut rule = RuleSyntax::new(id, "Token", "(token)");
            rule.visible = visible;
            rule.validation = uri.then_some(Validation::CredentialUri);
            Rule::new(rule)
        })
        .into();
        let values: &[&[u8]] =
            &[b"", b"password", b"prefix-password-suffix", b"different", b"\xff"];
        let eligible = |rule: &Rule| rule.visible() && rule.id().starts_with("betterleaks.");
        let mut seed = 537_u64;
        for _ in 0..1000 {
            let mut entries = Vec::new();
            for _ in 0..32 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let rule = &rules[(seed >> 32) as usize % rules.len()];
                let start = seed as usize % 40;
                let end = start + (seed >> 16) as usize % 20 + 1;
                entries.push((
                    rule,
                    OffsetSpan { start, end },
                    values[(seed >> 48) as usize % values.len()],
                ));
            }
            let expected: Vec<_> = entries
                .iter()
                .map(|&(rule, span, secret)| {
                    !eligible(rule)
                        || !matches!(rule.syntax().validation, Some(Validation::CredentialUri))
                        || secret.is_empty()
                        || !entries.iter().any(|&(other, other_span, value)| {
                            eligible(other)
                                && rule.id() != other.id()
                                && span.start < other_span.end
                                && other_span.start < span.end
                                && value.windows(secret.len()).any(|window| window == secret)
                        })
                })
                .collect();
            assert_eq!(credential_uri_keep(entries, &ScanControl::default()).unwrap(), expected);
        }
    }

    #[test]
    fn dense_decoded_credential_uris_skip_same_rule_overlaps() {
        let mut generic = RuleSyntax::new("betterleaks.uri", "Credential URI", "(token)");
        generic.validation = Some(Validation::CredentialUri);
        let generic = Rule::new(generic);
        let specific = Rule::new(RuleSyntax::new("betterleaks.provider", "Provider", "(token)"));
        let passwords: Vec<_> = (0..4096).map(|index| format!("password_{index:06}")).collect();
        let span = OffsetSpan { start: 0, end: 100_000 };

        for include_specific in [false, true] {
            let mut entries: Vec<_> =
                passwords.iter().map(|password| (&generic, span, password.as_bytes())).collect();
            if include_specific {
                entries.push((&specific, span, passwords[123].as_bytes()));
            }
            let budget = entries.len() * 40;
            let checks = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&checks);
            let control = ScanControl::default().with_check_observer(move |_| {
                if observed.fetch_add(1, Ordering::Relaxed) < budget {
                    Ok(())
                } else {
                    Err(ScanAborted::Cancelled)
                }
            });
            let keep = credential_uri_keep(entries, &control)
                .expect("same-span decoded findings must stay within a linear work budget");
            for (index, retain) in keep.into_iter().enumerate() {
                assert_eq!(retain, !(include_specific && index == 123));
            }
            assert!(checks.load(Ordering::Relaxed) <= budget);
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct ComponentWindow {
    cols_before: usize,
    cols_after: usize,
    lines_before: usize,
    lines_after: usize,
    has_lines: bool,
    unbounded: bool,
}

pub fn parse_component_window(value: &str) -> Option<ComponentWindow> {
    let value = value.trim();
    if value.is_empty() || value == "0" {
        return Some(ComponentWindow { unbounded: true, ..ComponentWindow::default() });
    }

    let mut window = ComponentWindow::default();
    for token in value.split(',').map(str::trim) {
        let (direction, amount_and_unit) = match token.as_bytes().first() {
            Some(b'+' | b'-') => (token.as_bytes()[0], &token[1..]),
            _ => (b' ', token),
        };
        let (amount, is_lines) = match amount_and_unit.as_bytes().last() {
            Some(b'L' | b'l') => (&amount_and_unit[..amount_and_unit.len() - 1], true),
            Some(b'C' | b'c') => (&amount_and_unit[..amount_and_unit.len() - 1], false),
            _ => (amount_and_unit, false),
        };
        let mut amount = amount.parse::<usize>().ok()?;
        if is_lines {
            amount = amount.saturating_sub(1);
            window.has_lines = true;
            if direction != b'+' {
                window.lines_before = window.lines_before.max(amount);
            }
            if direction != b'-' {
                window.lines_after = window.lines_after.max(amount);
            }
        } else {
            if direction != b'+' {
                window.cols_before = window.cols_before.max(amount);
            }
            if direction != b'-' {
                window.cols_after = window.cols_after.max(amount);
            }
        }
    }
    Some(window)
}

#[cfg(any(test, feature = "__cli-internals"))]
pub fn component_is_within(
    bytes: &[u8],
    line_starts: &[usize],
    primary: OffsetSpan,
    component: OffsetSpan,
    within: &str,
) -> bool {
    let Some(window) = parse_component_window(within) else {
        return false;
    };
    component_is_within_window(bytes.len(), line_starts, primary, component, window)
}

pub fn component_is_within_window(
    byte_len: usize,
    line_starts: &[usize],
    primary: OffsetSpan,
    component: OffsetSpan,
    window: ComponentWindow,
) -> bool {
    if window.unbounded {
        return true;
    }

    if !window.has_lines {
        return component.start >= primary.start.saturating_sub(window.cols_before)
            && component.start < primary.end.saturating_add(window.cols_after).min(byte_len);
    }

    let line =
        |offset: usize| line_starts.partition_point(|start| *start <= offset).saturating_sub(1);
    let primary_start_line = line(primary.start);
    let primary_end_line = line(primary.end);
    let component_line = line(component.start);
    if component_line < primary_start_line.saturating_sub(window.lines_before)
        || component_line > primary_end_line.saturating_add(window.lines_after)
    {
        return false;
    }
    if primary_start_line == primary_end_line && (window.cols_before > 0 || window.cols_after > 0) {
        let column = |offset: usize| {
            let line = line(offset);
            offset.saturating_sub(line_starts.get(line).copied().unwrap_or_default())
        };
        let component_column = column(component.start);
        return component_column >= column(primary.start).saturating_sub(window.cols_before)
            && component_column < column(primary.end).saturating_add(window.cols_after);
    }
    true
}

#[cfg(any(test, feature = "__cli-internals"))]
pub fn component_candidate_range(
    byte_len: usize,
    line_starts: &[usize],
    primary: OffsetSpan,
    within: Option<&str>,
) -> std::ops::Range<usize> {
    let Some(window) = parse_component_window(within.unwrap_or("")) else { return 0..0 };
    component_candidate_range_with_window(byte_len, line_starts, primary, window)
}

pub fn component_candidate_range_with_window(
    byte_len: usize,
    line_starts: &[usize],
    primary: OffsetSpan,
    window: ComponentWindow,
) -> std::ops::Range<usize> {
    if window.unbounded {
        return 0..usize::MAX;
    }
    if !window.has_lines {
        return primary.start.saturating_sub(window.cols_before)
            ..primary.end.saturating_add(window.cols_after).min(byte_len);
    }
    let line = |offset| line_starts.partition_point(|start| *start <= offset).saturating_sub(1);
    let primary_start_line = line(primary.start);
    let primary_end_line = line(primary.end);
    let first = primary_start_line.saturating_sub(window.lines_before);
    let after = primary_end_line.saturating_add(window.lines_after).saturating_add(1);
    let mut start = line_starts.get(first).copied().unwrap_or(byte_len);
    let mut end = line_starts.get(after).copied().unwrap_or_else(|| byte_len.saturating_add(1));
    // On a single actual input line, the column restriction is also a contiguous byte range.
    // Apply it before enumerating candidates, including oversized line windows at the edges.
    if primary_start_line == primary_end_line
        && (window.cols_before > 0 || window.cols_after > 0)
        && after.min(line_starts.len()) == first.saturating_add(1)
    {
        start = start.max(primary.start.saturating_sub(window.cols_before));
        end = end.min(primary.end.saturating_add(window.cols_after));
    }
    start..end
}

/// Eliminate visible Betterleaks credential-URI fallbacks covered by another visible rule.
/// Operates on full-match spans and selected secret bytes before redaction.
pub fn credential_uri_keep<'a>(
    entries: impl IntoIterator<Item = (&'a Rule, OffsetSpan, &'a [u8])>,
    control: &ScanControl,
) -> Result<Vec<bool>, ScanAborted> {
    use kingfisher_rules::Validation;
    let entries: Vec<_> = entries.into_iter().collect();
    let eligible = |rule: &Rule| rule.visible() && rule.id().starts_with("betterleaks.");
    let mut keep = vec![true; entries.len()];
    if !entries
        .iter()
        .any(|(rule, _, _)| matches!(rule.syntax().validation, Some(Validation::CredentialUri)))
    {
        return Ok(keep);
    }
    let mut rule_ids = FxHashMap::default();
    let mut rules = Vec::with_capacity(entries.len());
    for &(rule, _, _) in &entries {
        control.check()?;
        let next = rule_ids.len();
        rules.push(*rule_ids.entry(rule.id()).or_insert(next));
    }
    let overlaps = OverlapIndex::with_rules(
        entries
            .iter()
            .enumerate()
            .filter(|(_, (rule, _, _))| eligible(rule))
            .map(|(i, (_, span, _))| (*span, i)),
        &rules,
    );
    for (index, &(rule, span, secret)) in entries.iter().enumerate() {
        control.check()?;
        if !eligible(rule)
            || !matches!(rule.syntax().validation, Some(Validation::CredentialUri))
            || secret.is_empty()
        {
            continue;
        }
        keep[index] =
            !overlaps.any_overlapping_excluding(span, rules[index], control, |candidate| {
                entries[candidate].2.find(secret).is_some()
            })?;
    }
    Ok(keep)
}

#[cfg(test)]
mod specificity_budget_tests {
    use super::*;
    use kingfisher_rules::{Confidence, DependsOnRule, RuleSyntax};

    #[test]
    fn specificity_keep_bounds_quadratic_dependency_graphs() {
        let mut primary_syntax = RuleSyntax::new("acme.primary", "Primary", r"(prim_[a-z0-9]+)");
        primary_syntax.specificity = 2;
        primary_syntax.confidence = Confidence::Medium;
        primary_syntax.depends_on_rule = vec![Some(DependsOnRule {
            rule_id: "acme.helper".to_string(),
            variable: "HELPER".to_string(),
            optional: false,
            within: Some("0".to_string()),
            verify_candidates: false,
        })];
        let mut helper_syntax = RuleSyntax::new("acme.helper", "Helper", r"(help_[a-z0-9]+)");
        helper_syntax.specificity = 2;
        helper_syntax.visible = false;
        let mut low_syntax = RuleSyntax::new("acme.low", "Low", r"(help_[a-z0-9]+)");
        low_syntax.specificity = 0;

        let primary = Rule::new(primary_syntax);
        let helper = Rule::new(helper_syntax);
        let low = Rule::new(low_syntax);

        // 1,000 primaries x 1,000 helpers = 1,000,000 pairs (> MAX_SPECIFICITY_EDGES).
        let mut entries: Vec<(&Rule, usize, &[u8])> = Vec::with_capacity(2_001);
        for i in 0..1_000 {
            entries.push((&primary, i, b"prim_token"));
        }
        for i in 0..1_000 {
            entries.push((&helper, 1_000 + i, b"help_secret_1234"));
        }
        entries.push((&low, 1_000, b"help_secret"));

        let mut predicate_calls = 0usize;
        let outcome = specificity_keep(
            entries,
            |_, _, _| {
                predicate_calls += 1;
                true
            },
            &ScanControl::default(),
        )
        .unwrap();

        assert!(predicate_calls <= MAX_SPECIFICITY_EDGES + 1);
        // Budget exhaustion fails safe by preserving all findings rather than dropping secrets.
        assert!(outcome.keep.iter().all(|&k| k));
    }
}

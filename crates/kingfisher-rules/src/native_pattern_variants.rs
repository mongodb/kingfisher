//! Selective boolean gates for native patterns that are too large to compile.
//!
//! Distributing an alternation through its enclosing concatenations and groups preserves
//! the union language, but not necessarily capture numbering or match selection. These
//! variants are only native boolean gates; the original Rust regex must still confirm
//! captures over the original input. In particular, never distribute inside a repetition:
//! `(a|b){2}` includes `ab` and `ba`, unlike the union of `a{2}` and `b{2}`.

use regex_syntax::ast::{
    Alternation, Ast, ClassAsciiKind, ClassBracketed, ClassPerl, ClassPerlKind, ClassSet,
    ClassSetItem, ClassSetUnion, Concat, Flag, Flags, FlagsItemKind, Group, GroupKind, Literal,
    LiteralKind, Repetition, RepetitionKind, RepetitionOp, RepetitionRange, Span,
    SpecialLiteralKind, parse::Parser,
};

/// Minimum expanded AST cost of an alternation branch before compacting it into a
/// necessary-token gate.
const COMPACT_BRANCH_COST_THRESHOLD: usize = 1_000;
/// Minimum raw AST node count of an alternation branch before compacting it.
const COMPACT_BRANCH_NODE_THRESHOLD: usize = 300;
/// Minimum expanded AST cost of a whole pattern before proactively widening nested
/// bounded repetitions before the first native compile attempt.
const PROACTIVE_WIDEN_COST_THRESHOLD: usize = 2_500;
/// Minimum raw AST node count of a nullable, newline-free nested repetition before
/// simplifying it to `[^\n]*` in an endpoint-preserving native superset.
const SINGLE_LINE_SIMPLIFY_MIN_NODES: usize = 20;
/// Minimum number of characters in a literal run to treat it as a keyword atom.
const MIN_KEYWORD_LITERAL_LEN: usize = 3;
/// Maximum number of deduplicated alternatives allowed in a merged necessary atom.
const MAX_MERGED_ATOM_ALTERNATIVES: usize = 12;
/// Maximum expanded AST cost allowed for a single merged necessary atom.
const MAX_MERGED_ATOM_COST: usize = 96;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ProactiveNativePattern {
    /// Endpoint-preserving superset (`L(original) ⊆ L(pattern)` with identical match end
    /// offsets). Compiles with `Flag::default()` and keeps bounded confirmation
    /// (`uses_vectorscan_prefilter = false`) without whole-buffer replay or chunked
    /// prefilter scans.
    ExactSuperset(String),
    /// Selective necessary gate requiring one whole-buffer Rust-regex replay on first hit.
    ReplayGate(String),
}

/// Proactively build a smaller native Vectorscan pattern for expressions whose structure
/// would either fail native compilation or dominate database build time.
///
/// The returned pattern always satisfies `L(original) ⊆ L(native)`:
/// 1. Prefer endpoint-preserving single-line simplification (`ExactSuperset`), which
///    replaces high-cost nullable, assertion-free, newline-free nested repetitions with
///    `[^\n]*` while keeping line-count bounds, keyword anchors, delimiters, and the
///    exact secret capture + trailing boundary intact.
/// 2. If the pattern still exceeds proactive cost thresholds (for example multi-line
///    bounded repetitions like `generic-api-key`), compact massive alternation branches or
///    widen nested bounded repetitions into a `ReplayGate`.
///
/// Return `None` for patterns that are cheap enough to compile directly.
pub(super) fn proactive_native_pattern(pattern: &str) -> Option<ProactiveNativePattern> {
    let mut root = Parser::new().parse(pattern).ok()?;
    let needs_proactive = ast_cost(&root) >= PROACTIVE_WIDEN_COST_THRESHOLD
        || has_expensive_alternation_branch(&root);
    if !needs_proactive {
        return None;
    }

    let mut simplified = root.clone();
    let mut simplify_flags = SimplifyFlags::default();
    if simplify_single_line_subtrees(&mut simplified, &mut simplify_flags, false)
        && ast_cost(&simplified) < PROACTIVE_WIDEN_COST_THRESHOLD
        && !has_expensive_alternation_branch(&simplified)
    {
        return Some(ProactiveNativePattern::ExactSuperset(simplified.to_string()));
    }

    let compacted = compact_expensive_branches_root(&mut root);
    let widened = if ast_cost(&root) >= PROACTIVE_WIDEN_COST_THRESHOLD {
        widen_repetitions(&mut root)
    } else {
        false
    };
    (compacted || widened).then(|| ProactiveNativePattern::ReplayGate(root.to_string()))
}

/// Derive a compact necessary prefix gate for `chunked_prefilter_scanners()` on patterns
/// whose expensive branches were compacted by [`proactive_native_pattern`].
///
/// On segmented inputs (`> MAX_CHUNK_SIZE`), a multi-line match can span more than the
/// chunk overlap. Extracting a short required keyword atom common to all branches keeps
/// lazy chunked prefilter compilation fast while guaranteeing that at least one chunk
/// triggers whole-buffer Rust replay. Patterns that were only widened (such as
/// `generic-api-key`) return `None` so they retain their original `HS_FLAG_PREFILTER`
/// chunked fallback.
pub(super) fn chunked_prefilter_pattern(pattern: &str) -> Option<String> {
    let mut root = Parser::new().parse(pattern).ok()?;
    if !compact_expensive_branches_root(&mut root) {
        return None;
    }
    let mut normalized = Parser::new().parse(pattern).ok()?;
    normalize_flags(&mut normalized);
    let seq = necessary_seq(&normalized);
    let keyword = seq.into_iter().find(|atom| atom.is_keyword)?;
    Some(keyword.ast.to_string())
}

/// Remove finite upper bounds from costly nested repetitions to obtain a necessary gate.
///
/// A bounded repeat containing another repeat can make native state expansion very large.
/// Replacing `{min,max}` with `{min,}` only adds strings; minima, scopes, assertions, and
/// greediness are unchanged. Preserve small bounds (at most two) and exact counts: widening
/// them saves little expansion but can admit many more false candidates. These are boolean
/// gates only; original Rust captures and rejection filters still decide every finding.
/// Unlike alternation distribution, this transformation is safe inside repetitions too.
/// Return `None` when parsing fails or no eligible bound changes.
pub(super) fn widen_nested_repetitions(pattern: &str) -> Option<String> {
    let mut root = Parser::new().parse(pattern).ok()?;
    widen_repetitions(&mut root).then(|| root.to_string())
}

fn widen_repetitions(ast: &mut Ast) -> bool {
    match ast {
        Ast::Repetition(repetition) => {
            let mut changed = false;
            if let RepetitionKind::Range(RepetitionRange::Bounded(min, max)) = repetition.op.kind
                && max >= 3
                && max > min
                && contains_repetition(&repetition.ast)
            {
                repetition.op.kind = RepetitionKind::Range(RepetitionRange::AtLeast(min));
                changed = true;
            }
            // Visit every child even when this node already changed.
            widen_repetitions(&mut repetition.ast) | changed
        }
        Ast::Group(group) => widen_repetitions(&mut group.ast),
        Ast::Alternation(alternation) => alternation
            .asts
            .iter_mut()
            .fold(false, |changed, child| widen_repetitions(child) | changed),
        Ast::Concat(concat) => {
            concat.asts.iter_mut().fold(false, |changed, child| widen_repetitions(child) | changed)
        }
        _ => false,
    }
}

/// Split one alternation outside all repetitions into at most `max_alternatives` patterns.
///
/// Every result is a clone of the whole root, with just one alternative selected at the
/// same AST location. Original enclosing groups, scoped flags, assertions and unrelated
/// branches remain intact. Only alternations containing a repetition are eligible:
/// splitting cheap literal/class alternatives rarely reduces native compilation cost.
/// Return `None` for an unsupported pattern or when no eligible alternation fits the cap.
/// Standalone flag setters are supported only as consecutive leading nodes of a root
/// concatenation; scoped flag groups are supported everywhere.
pub(super) fn split_pattern(pattern: &str, max_alternatives: usize) -> Option<Vec<String>> {
    if max_alternatives < 2 {
        return None;
    }
    let root = Parser::new().parse(pattern).ok()?;
    if !supported_standalone_flags(&root) {
        return None;
    }

    let mut candidate = None;
    select_alternation(&root, max_alternatives, &mut Vec::new(), &mut candidate);
    let candidate = candidate?;
    Some(
        candidate
            .alternation
            .asts
            .iter()
            .map(|branch| {
                let mut variant = root.clone();
                replace_alternation(&mut variant, &candidate.path, branch.clone());
                variant.to_string()
            })
            .collect(),
    )
}

fn supported_standalone_flags(root: &Ast) -> bool {
    if let Ast::Concat(concat) = root {
        concat
            .asts
            .iter()
            .skip_while(|node| matches!(node, Ast::Flags(_)))
            .all(|node| !contains_standalone_flags(node))
    } else {
        !contains_standalone_flags(root)
    }
}

fn contains_standalone_flags(ast: &Ast) -> bool {
    match ast {
        Ast::Flags(_) => true,
        Ast::Group(group) => contains_standalone_flags(&group.ast),
        // Validate flags inside repetitions too, without making their alternations
        // eligible for distribution. A scoped flag group is not an Ast::Flags node.
        Ast::Repetition(repetition) => contains_standalone_flags(&repetition.ast),
        Ast::Alternation(alternation) => alternation.asts.iter().any(contains_standalone_flags),
        Ast::Concat(concat) => concat.asts.iter().any(contains_standalone_flags),
        _ => false,
    }
}

struct Candidate<'a> {
    path: Vec<usize>,
    alternation: &'a Alternation,
    estimated_saving: usize,
}

impl Candidate<'_> {
    fn improves(&self, previous: &Self) -> bool {
        // Prefer the estimated reduction of the largest resulting pattern per added
        // native expression. Compare ratios exactly, without floating-point rounding
        // or usize overflow. Keep preorder for otherwise identical candidates.
        let added = self.alternation.asts.len() - 1;
        let previous_added = previous.alternation.asts.len() - 1;
        let saving = self.estimated_saving as u128 * previous_added as u128;
        let previous_saving = previous.estimated_saving as u128 * added as u128;
        saving > previous_saving || (saving == previous_saving && added < previous_added)
    }
}

fn select_alternation<'a>(
    ast: &'a Ast,
    max_alternatives: usize,
    path: &mut Vec<usize>,
    best: &mut Option<Candidate<'a>>,
) {
    let children = match ast {
        Ast::Group(group) => {
            path.push(0);
            select_alternation(&group.ast, max_alternatives, path, best);
            path.pop();
            return;
        }
        Ast::Alternation(alternation) => {
            if (2..=max_alternatives).contains(&alternation.asts.len()) && contains_repetition(ast)
            {
                let candidate = Candidate {
                    path: path.clone(),
                    alternation,
                    estimated_saving: estimated_saving(alternation),
                };
                if best.as_ref().is_none_or(|previous| candidate.improves(previous)) {
                    *best = Some(candidate);
                }
            }
            &alternation.asts
        }
        Ast::Concat(concat) => &concat.asts,
        // Even optional or exactly-once repetitions are deliberately not traversed.
        Ast::Repetition(_) => return,
        _ => return,
    };
    for (index, child) in children.iter().enumerate() {
        path.push(index);
        select_alternation(child, max_alternatives, path, best);
        path.pop();
    }
}

fn contains_repetition(ast: &Ast) -> bool {
    match ast {
        Ast::Repetition(_) => true,
        Ast::Group(group) => contains_repetition(&group.ast),
        Ast::Alternation(alternation) => alternation.asts.iter().any(contains_repetition),
        Ast::Concat(concat) => concat.asts.iter().any(contains_repetition),
        _ => false,
    }
}

fn ast_cost(ast: &Ast) -> usize {
    match ast {
        Ast::Group(group) => ast_cost(&group.ast),
        Ast::Alternation(alternation) => {
            alternation.asts.iter().fold(0usize, |cost, child| cost.saturating_add(ast_cost(child)))
        }
        Ast::Concat(concat) => {
            concat.asts.iter().fold(0usize, |cost, child| cost.saturating_add(ast_cost(child)))
        }
        Ast::Repetition(repetition) => {
            let multiplier = match repetition.op.kind {
                RepetitionKind::ZeroOrOne => 1,
                RepetitionKind::ZeroOrMore | RepetitionKind::OneOrMore => 2,
                RepetitionKind::Range(RepetitionRange::Exactly(max))
                | RepetitionKind::Range(RepetitionRange::Bounded(_, max)) => max,
                RepetitionKind::Range(RepetitionRange::AtLeast(min)) => min.max(2),
            };
            ast_cost(&repetition.ast).saturating_mul(multiplier as usize)
        }
        _ => 1,
    }
}

fn estimated_saving(alternation: &Alternation) -> usize {
    // Sum all branch costs except one largest branch. Unlike saturating the total
    // before subtracting the maximum, this preserves small savings beside a branch
    // whose own expanded cost already saturated.
    let mut largest = 0;
    let mut saving = 0usize;
    for branch in &alternation.asts {
        let cost = ast_cost(branch);
        if cost > largest {
            saving = saving.saturating_add(largest);
            largest = cost;
        } else {
            saving = saving.saturating_add(cost);
        }
    }
    saving
}

fn replace_alternation(ast: &mut Ast, path: &[usize], branch: Ast) {
    if let Some((&index, remaining)) = path.split_first() {
        let child = match ast {
            Ast::Group(group) => {
                debug_assert_eq!(index, 0);
                group.ast.as_mut()
            }
            Ast::Alternation(alternation) => &mut alternation.asts[index],
            Ast::Concat(concat) => &mut concat.asts[index],
            _ => unreachable!("selected alternation paths never enter repetitions or leaves"),
        };
        replace_alternation(child, remaining, branch);
    } else {
        debug_assert!(matches!(ast, Ast::Alternation(_)));
        let span = *ast.span();
        // Preserve the original parent group, if any. An extra noncapturing group
        // also makes the replacement safe at the root or directly inside a concat:
        // Ast's printer does not insert precedence-preserving groups on its own.
        *ast = Ast::group(Group {
            span,
            kind: GroupKind::NonCapturing(Flags { span, items: Vec::new() }),
            ast: Box::new(branch),
        });
    }
}

#[derive(Clone, Debug)]
struct NecessaryAtom {
    ast: Ast,
    is_keyword: bool,
    is_delimiter: bool,
}

fn compact_expensive_branches_root(root: &mut Ast) -> bool {
    if !has_expensive_alternation_branch(root) {
        return false;
    }
    let mut candidate = root.clone();
    normalize_flags(&mut candidate);
    if compact_expensive_branches(&mut candidate, true, true) {
        *root = candidate;
        true
    } else {
        false
    }
}

fn has_expensive_alternation_branch(ast: &Ast) -> bool {
    match ast {
        Ast::Alternation(alt) => alt
            .asts
            .iter()
            .any(|branch| is_expensive_branch(branch) || has_expensive_alternation_branch(branch)),
        Ast::Concat(concat) => concat.asts.iter().any(has_expensive_alternation_branch),
        Ast::Group(group) => has_expensive_alternation_branch(&group.ast),
        Ast::Repetition(rep) => has_expensive_alternation_branch(&rep.ast),
        Ast::Empty(_)
        | Ast::Flags(_)
        | Ast::Literal(_)
        | Ast::Dot(_)
        | Ast::Assertion(_)
        | Ast::ClassUnicode(_)
        | Ast::ClassPerl(_)
        | Ast::ClassBracketed(_) => false,
    }
}

fn is_expensive_branch(ast: &Ast) -> bool {
    ast_cost(ast) >= COMPACT_BRANCH_COST_THRESHOLD
        && ast_node_count(ast) >= COMPACT_BRANCH_NODE_THRESHOLD
}

fn ast_node_count(ast: &Ast) -> usize {
    match ast {
        Ast::Empty(_)
        | Ast::Flags(_)
        | Ast::Literal(_)
        | Ast::Dot(_)
        | Ast::Assertion(_)
        | Ast::ClassUnicode(_)
        | Ast::ClassPerl(_) => 1,
        Ast::ClassBracketed(class) => 1usize.saturating_add(class_set_node_count(&class.kind)),
        Ast::Repetition(rep) => 1usize.saturating_add(ast_node_count(&rep.ast)),
        Ast::Group(group) => 1usize.saturating_add(ast_node_count(&group.ast)),
        Ast::Alternation(alt) => {
            alt.asts.iter().fold(1usize, |acc, child| acc.saturating_add(ast_node_count(child)))
        }
        Ast::Concat(concat) => {
            concat.asts.iter().fold(1usize, |acc, child| acc.saturating_add(ast_node_count(child)))
        }
    }
}

fn class_set_node_count(set: &ClassSet) -> usize {
    match set {
        ClassSet::Item(item) => class_set_item_node_count(item),
        ClassSet::BinaryOp(op) => 1usize
            .saturating_add(class_set_node_count(&op.lhs))
            .saturating_add(class_set_node_count(&op.rhs)),
    }
}

fn class_set_item_node_count(item: &ClassSetItem) -> usize {
    match item {
        ClassSetItem::Empty(_)
        | ClassSetItem::Literal(_)
        | ClassSetItem::Range(_)
        | ClassSetItem::Ascii(_)
        | ClassSetItem::Unicode(_)
        | ClassSetItem::Perl(_) => 1,
        ClassSetItem::Bracketed(class) => 1usize.saturating_add(class_set_node_count(&class.kind)),
        ClassSetItem::Union(union) => union
            .items
            .iter()
            .fold(1usize, |acc, child| acc.saturating_add(class_set_item_node_count(child))),
    }
}

fn contains_unicode_flag(ast: &Ast) -> bool {
    let has_u = |flags: &Flags| {
        flags.items.iter().any(|item| {
            matches!(
                item.kind,
                regex_syntax::ast::FlagsItemKind::Flag(regex_syntax::ast::Flag::Unicode)
            )
        })
    };
    match ast {
        Ast::Flags(set) => has_u(&set.flags),
        Ast::Group(group) => {
            matches!(&group.kind, GroupKind::NonCapturing(flags) if has_u(flags))
                || contains_unicode_flag(&group.ast)
        }
        Ast::Repetition(rep) => contains_unicode_flag(&rep.ast),
        Ast::Alternation(alt) => alt.asts.iter().any(contains_unicode_flag),
        Ast::Concat(concat) => concat.asts.iter().any(contains_unicode_flag),
        Ast::Empty(_)
        | Ast::Literal(_)
        | Ast::Dot(_)
        | Ast::Assertion(_)
        | Ast::ClassUnicode(_)
        | Ast::ClassPerl(_)
        | Ast::ClassBracketed(_) => false,
    }
}

/// Convert standalone inline flag directives (`(?i)rest`) into scoped non-capturing groups
/// (`(?i:rest)`) so every AST subtree carries its own self-contained flag scope.
///
/// Standalone flag directives in `regex-syntax` apply to the remainder of their enclosing
/// `Ast::Group` (or pattern root), including subsequent `Ast::Alternation` branches, and do
/// not escape past `Ast::Group` boundaries.
fn normalize_flags(ast: &mut Ast) {
    let _ = normalize_flags_inner(ast);
}

fn normalize_flags_inner(ast: &mut Ast) -> Vec<Flags> {
    match ast {
        Ast::Flags(set) => {
            let flags = set.flags.clone();
            *ast = Ast::empty(set.span);
            vec![flags]
        }
        Ast::Group(group) => {
            let _ = normalize_flags_inner(&mut group.ast);
            Vec::new()
        }
        Ast::Repetition(rep) => {
            let _ = normalize_flags_inner(&mut rep.ast);
            Vec::new()
        }
        Ast::Alternation(alt) => {
            let mut active: Vec<Flags> = Vec::new();
            for branch in &mut alt.asts {
                let branch_escaped = normalize_flags_inner(branch);
                if !active.is_empty() && !matches!(branch, Ast::Empty(_)) {
                    let placeholder = Ast::empty(*branch.span());
                    let mut wrapped = std::mem::replace(branch, placeholder);
                    for flags in active.iter().rev() {
                        wrapped = wrap_with_flags(wrapped, flags);
                    }
                    *branch = wrapped;
                }
                active.extend(branch_escaped);
            }
            active
        }
        Ast::Concat(concat) => {
            let span = concat.span;
            let items = std::mem::take(&mut concat.asts);
            let mut normalized = Vec::new();
            let mut escaped = Vec::new();
            let mut iter = items.into_iter();
            while let Some(mut item) = iter.next() {
                let item_escaped = if let Ast::Flags(ref set) = item {
                    vec![set.flags.clone()]
                } else {
                    let inner = normalize_flags_inner(&mut item);
                    normalized.push(item);
                    inner
                };
                if !item_escaped.is_empty() {
                    escaped.extend(item_escaped.iter().cloned());
                    let rest: Vec<Ast> = iter.collect();
                    if !rest.is_empty() {
                        let mut rest_ast = if rest.len() == 1 {
                            rest.into_iter().next().unwrap()
                        } else {
                            Ast::concat(Concat { span, asts: rest })
                        };
                        let rest_escaped = normalize_flags_inner(&mut rest_ast);
                        if !matches!(rest_ast, Ast::Empty(_)) {
                            for flags in item_escaped.into_iter().rev() {
                                rest_ast = wrap_with_flags(rest_ast, &flags);
                            }
                            normalized.push(rest_ast);
                        }
                        escaped.extend(rest_escaped);
                    }
                    break;
                }
            }
            match normalized.len() {
                0 => *ast = Ast::empty(span),
                1 => *ast = normalized.into_iter().next().unwrap(),
                _ => concat.asts = normalized,
            }
            escaped
        }
        Ast::Empty(_)
        | Ast::Literal(_)
        | Ast::Dot(_)
        | Ast::Assertion(_)
        | Ast::ClassUnicode(_)
        | Ast::ClassPerl(_)
        | Ast::ClassBracketed(_) => Vec::new(),
    }
}

fn compact_expensive_branches(ast: &mut Ast, leading: bool, trailing: bool) -> bool {
    match ast {
        Ast::Alternation(alt) => {
            let mut changed = false;
            for branch in &mut alt.asts {
                if is_expensive_branch(branch) && !contains_unicode_flag(branch) {
                    let seq = necessary_seq(branch);
                    let has_keyword = seq.iter().any(|atom| atom.is_keyword);
                    if seq.len() >= 2 && has_keyword {
                        let skeleton = build_skeleton_ast(&seq, leading, trailing, *branch.span());
                        let old_cost = ast_cost(branch);
                        let new_cost = ast_cost(&skeleton);
                        let old_nodes = ast_node_count(branch);
                        let new_nodes = ast_node_count(&skeleton);
                        if new_cost.saturating_mul(4) <= old_cost
                            && new_nodes.saturating_mul(4) <= old_nodes
                        {
                            *branch = skeleton;
                            changed = true;
                            continue;
                        }
                    }
                }
                if compact_expensive_branches(branch, leading, trailing) {
                    changed = true;
                }
            }
            changed
        }
        Ast::Concat(concat) => {
            let len = concat.asts.len();
            let mut changed = false;
            for (idx, child) in concat.asts.iter_mut().enumerate() {
                let child_leading = leading && idx == 0;
                let child_trailing = trailing && idx + 1 == len;
                if compact_expensive_branches(child, child_leading, child_trailing) {
                    changed = true;
                }
            }
            changed
        }
        Ast::Group(group) => compact_expensive_branches(&mut group.ast, leading, trailing),
        Ast::Repetition(rep) => compact_expensive_branches(&mut rep.ast, false, false),
        Ast::Empty(_)
        | Ast::Flags(_)
        | Ast::Literal(_)
        | Ast::Dot(_)
        | Ast::Assertion(_)
        | Ast::ClassUnicode(_)
        | Ast::ClassPerl(_)
        | Ast::ClassBracketed(_) => false,
    }
}

#[derive(Clone, Copy, Debug)]
struct SimplifyFlags {
    dot_matches_new_line: bool,
    unicode: bool,
}

impl Default for SimplifyFlags {
    fn default() -> Self {
        Self { dot_matches_new_line: false, unicode: true }
    }
}

fn simplify_single_line_subtrees(
    ast: &mut Ast,
    flags: &mut SimplifyFlags,
    has_mandatory_suffix: bool,
) -> bool {
    match ast {
        Ast::Flags(set) => {
            *flags = apply_simplify_flags(&set.flags, *flags);
            false
        }
        Ast::Repetition(rep) => {
            // Simplifying a terminal repetition with no mandatory selective suffix turns
            // it into a trailing `[^\n]*`, which emits a native endpoint at every byte on
            // the line and can exhaust the CLI per-chunk raw match cap. Require a
            // mandatory selective suffix so terminal widening routes through ReplayGate.
            if has_mandatory_suffix
                && flags.unicode
                && is_nullable_repetition(&rep.op.kind)
                && contains_repetition(&rep.ast)
                && ast_node_count(&rep.ast) + 1 >= SINGLE_LINE_SIMPLIFY_MIN_NODES
                && !contains_unicode_flag(&rep.ast)
                && is_newline_free_and_assertion_free(&rep.ast, flags.dot_matches_new_line)
            {
                let span = rep.span;
                *ast = non_newline_star(span);
                return true;
            }
            // Do not simplify inside a terminal large/unbounded repetition, which could
            // otherwise repeat its own inner suffix across an entire chunk.
            if !has_mandatory_suffix && !is_small_bounded_repetition(&rep.op.kind) {
                return false;
            }
            let mut inner_flags = *flags;
            simplify_single_line_subtrees(&mut rep.ast, &mut inner_flags, has_mandatory_suffix)
        }
        Ast::Group(group) => {
            let mut group_flags = match &group.kind {
                GroupKind::NonCapturing(group_flags) => apply_simplify_flags(group_flags, *flags),
                _ => *flags,
            };
            simplify_single_line_subtrees(&mut group.ast, &mut group_flags, has_mandatory_suffix)
        }
        Ast::Alternation(alt) => {
            let mut changed = false;
            for branch in &mut alt.asts {
                if simplify_single_line_subtrees(branch, flags, has_mandatory_suffix) {
                    changed = true;
                }
            }
            changed
        }
        Ast::Concat(concat) => {
            let initial = *flags;
            let len = concat.asts.len();
            let mut suffix_selective = vec![has_mandatory_suffix; len];
            let mut seen_selective = has_mandatory_suffix;
            for i in (0..len).rev() {
                suffix_selective[i] = seen_selective;
                if !seen_selective && has_mandatory_selective_suffix(&concat.asts[i]) {
                    seen_selective = true;
                }
            }
            let mut changed = false;
            for (child, child_has_suffix) in concat.asts.iter_mut().zip(suffix_selective) {
                if simplify_single_line_subtrees(child, flags, child_has_suffix) {
                    changed = true;
                }
            }
            if changed {
                collapse_adjacent_nullable_non_newline(&mut concat.asts, initial);
            }
            changed
        }
        Ast::Empty(_)
        | Ast::Literal(_)
        | Ast::Dot(_)
        | Ast::Assertion(_)
        | Ast::ClassUnicode(_)
        | Ast::ClassPerl(_)
        | Ast::ClassBracketed(_) => false,
    }
}

fn is_small_bounded_repetition(kind: &RepetitionKind) -> bool {
    matches!(
        kind,
        RepetitionKind::ZeroOrOne
            | RepetitionKind::Range(RepetitionRange::Exactly(0..=2))
            | RepetitionKind::Range(RepetitionRange::Bounded(_, 0..=2))
    )
}

/// Returns true iff every match of `ast` must consume at least one selective character
/// (not a wildcard like `.`, `[^\n]`, `\S`, `[ -~]`, or a zero-width assertion).
fn has_mandatory_selective_suffix(ast: &Ast) -> bool {
    match ast {
        Ast::Literal(_) => true,
        Ast::ClassPerl(perl) => !perl.negated,
        Ast::ClassBracketed(class) => is_selective_class_bracketed(class),
        Ast::Group(group) => has_mandatory_selective_suffix(&group.ast),
        Ast::Repetition(rep) => {
            !is_nullable_repetition(&rep.op.kind) && has_mandatory_selective_suffix(&rep.ast)
        }
        Ast::Concat(concat) => concat.asts.iter().any(has_mandatory_selective_suffix),
        Ast::Alternation(alt) => {
            !alt.asts.is_empty() && alt.asts.iter().all(has_mandatory_selective_suffix)
        }
        Ast::Empty(_) | Ast::Flags(_) | Ast::Dot(_) | Ast::Assertion(_) | Ast::ClassUnicode(_) => {
            false
        }
    }
}

fn is_selective_class_bracketed(class: &ClassBracketed) -> bool {
    if class.negated {
        return false;
    }
    class_set_max_ascii_cardinality(&class.kind).is_some_and(|count| count > 0 && count <= 72)
}

fn class_set_max_ascii_cardinality(set: &ClassSet) -> Option<usize> {
    match set {
        ClassSet::Item(item) => class_set_item_max_ascii_cardinality(item),
        ClassSet::BinaryOp(_) => None,
    }
}

fn class_set_item_max_ascii_cardinality(item: &ClassSetItem) -> Option<usize> {
    match item {
        ClassSetItem::Empty(_) => Some(0),
        ClassSetItem::Literal(_) => Some(1),
        ClassSetItem::Range(range) => {
            let start = range.start.c as u32;
            let end = range.end.c as u32;
            (end >= start).then(|| (end - start + 1) as usize)
        }
        ClassSetItem::Ascii(ascii) => {
            if ascii.negated {
                return None;
            }
            match ascii.kind {
                ClassAsciiKind::Blank => Some(2),
                ClassAsciiKind::Space => Some(6),
                ClassAsciiKind::Digit => Some(10),
                ClassAsciiKind::Xdigit => Some(22),
                ClassAsciiKind::Lower | ClassAsciiKind::Upper => Some(26),
                ClassAsciiKind::Punct => Some(32),
                ClassAsciiKind::Alpha => Some(52),
                ClassAsciiKind::Alnum => Some(62),
                ClassAsciiKind::Word => Some(63),
                ClassAsciiKind::Graph
                | ClassAsciiKind::Print
                | ClassAsciiKind::Ascii
                | ClassAsciiKind::Cntrl => None,
            }
        }
        ClassSetItem::Perl(perl) => {
            if perl.negated {
                return None;
            }
            match perl.kind {
                ClassPerlKind::Space => Some(6),
                ClassPerlKind::Digit => Some(10),
                ClassPerlKind::Word => Some(63),
            }
        }
        ClassSetItem::Unicode(_) => None,
        ClassSetItem::Bracketed(class) => {
            if class.negated {
                None
            } else {
                class_set_max_ascii_cardinality(&class.kind)
            }
        }
        ClassSetItem::Union(union) => {
            let mut total = 0usize;
            for child in &union.items {
                total = total.saturating_add(class_set_item_max_ascii_cardinality(child)?);
            }
            Some(total)
        }
    }
}

fn collapse_adjacent_nullable_non_newline(asts: &mut Vec<Ast>, initial_flags: SimplifyFlags) {
    let mut node_flags = Vec::with_capacity(asts.len());
    let mut current = initial_flags;
    for node in asts.iter() {
        node_flags.push(current);
        if let Ast::Flags(set) = node {
            current = apply_simplify_flags(&set.flags, current);
        }
    }

    let mut out: Vec<(Ast, SimplifyFlags)> = Vec::with_capacity(asts.len());
    for (node, flags) in std::mem::take(asts).into_iter().zip(node_flags) {
        let absorbable = flags.unicode
            && !contains_unicode_flag(&node)
            && is_nullable(&node)
            && is_newline_free_and_assertion_free(&node, flags.dot_matches_new_line);
        if flags.unicode && is_non_newline_star(&node) {
            while let Some((prev, prev_flags)) = out.last() {
                if prev_flags.unicode
                    && !contains_unicode_flag(prev)
                    && is_nullable(prev)
                    && is_newline_free_and_assertion_free(prev, prev_flags.dot_matches_new_line)
                {
                    out.pop();
                } else {
                    break;
                }
            }
            out.push((node, flags));
        } else if absorbable
            && out
                .last()
                .is_some_and(|(prev, prev_flags)| prev_flags.unicode && is_non_newline_star(prev))
        {
            continue;
        } else {
            out.push((node, flags));
        }
    }
    *asts = out.into_iter().map(|(node, _)| node).collect();
}

fn non_newline_star(span: Span) -> Ast {
    let nl = Literal { span, kind: LiteralKind::Special(SpecialLiteralKind::LineFeed), c: '\n' };
    let class =
        ClassBracketed { span, negated: true, kind: ClassSet::Item(ClassSetItem::Literal(nl)) };
    Ast::repetition(Repetition {
        span,
        op: RepetitionOp { span, kind: RepetitionKind::ZeroOrMore },
        greedy: true,
        ast: Box::new(Ast::class_bracketed(class)),
    })
}

fn is_non_newline_star(ast: &Ast) -> bool {
    let Ast::Repetition(rep) = ast else {
        return false;
    };
    if !matches!(rep.op.kind, RepetitionKind::ZeroOrMore) {
        return false;
    }
    let Ast::ClassBracketed(class) = rep.ast.as_ref() else {
        return false;
    };
    class.negated
        && matches!(&class.kind, ClassSet::Item(ClassSetItem::Literal(lit)) if lit.c == '\n')
}

fn apply_simplify_flags(flags: &Flags, mut current: SimplifyFlags) -> SimplifyFlags {
    let mut negated = false;
    for item in &flags.items {
        match item.kind {
            FlagsItemKind::Negation => negated = true,
            FlagsItemKind::Flag(Flag::DotMatchesNewLine) => {
                current.dot_matches_new_line = !negated;
            }
            FlagsItemKind::Flag(Flag::Unicode) => {
                current.unicode = !negated;
            }
            FlagsItemKind::Flag(_) => {}
        }
    }
    current
}

fn is_nullable_repetition(kind: &RepetitionKind) -> bool {
    matches!(
        kind,
        RepetitionKind::ZeroOrOne
            | RepetitionKind::ZeroOrMore
            | RepetitionKind::Range(
                RepetitionRange::Exactly(0)
                    | RepetitionRange::AtLeast(0)
                    | RepetitionRange::Bounded(0, _)
            )
    )
}

fn is_nullable(ast: &Ast) -> bool {
    match ast {
        Ast::Empty(_) => true,
        Ast::Repetition(rep) => is_nullable_repetition(&rep.op.kind) || is_nullable(&rep.ast),
        Ast::Group(group) => is_nullable(&group.ast),
        Ast::Concat(concat) => concat.asts.iter().all(is_nullable),
        Ast::Alternation(alt) => alt.asts.iter().any(is_nullable),
        Ast::Flags(_)
        | Ast::Literal(_)
        | Ast::Dot(_)
        | Ast::Assertion(_)
        | Ast::ClassUnicode(_)
        | Ast::ClassPerl(_)
        | Ast::ClassBracketed(_) => false,
    }
}

fn is_newline_free_and_assertion_free(ast: &Ast, dot_matches_new_line: bool) -> bool {
    match ast {
        Ast::Empty(_) => true,
        Ast::Flags(_) | Ast::Assertion(_) | Ast::ClassUnicode(_) => false,
        Ast::Literal(lit) => lit.c != '\n',
        Ast::Dot(_) => !dot_matches_new_line,
        Ast::ClassPerl(perl) => perl_class_never_matches_newline(perl),
        Ast::ClassBracketed(class) => {
            if class.negated {
                class_set_always_includes_newline(&class.kind)
            } else {
                class_set_never_matches_newline(&class.kind)
            }
        }
        Ast::Group(group) => {
            let next_dot = match &group.kind {
                GroupKind::NonCapturing(flags) => {
                    apply_simplify_flags(
                        flags,
                        SimplifyFlags { dot_matches_new_line, unicode: true },
                    )
                    .dot_matches_new_line
                }
                _ => dot_matches_new_line,
            };
            is_newline_free_and_assertion_free(&group.ast, next_dot)
        }
        Ast::Repetition(rep) => is_newline_free_and_assertion_free(&rep.ast, dot_matches_new_line),
        Ast::Alternation(alt) => {
            alt.asts.iter().all(|b| is_newline_free_and_assertion_free(b, dot_matches_new_line))
        }
        Ast::Concat(concat) => {
            concat.asts.iter().all(|c| is_newline_free_and_assertion_free(c, dot_matches_new_line))
        }
    }
}

fn perl_class_never_matches_newline(perl: &ClassPerl) -> bool {
    match perl.kind {
        ClassPerlKind::Digit | ClassPerlKind::Word => !perl.negated,
        ClassPerlKind::Space => perl.negated,
    }
}

fn perl_class_includes_newline(perl: &ClassPerl) -> bool {
    !perl_class_never_matches_newline(perl)
}

fn class_set_never_matches_newline(set: &ClassSet) -> bool {
    match set {
        ClassSet::Item(item) => class_set_item_never_matches_newline(item),
        ClassSet::BinaryOp(_) => false,
    }
}

fn class_set_item_never_matches_newline(item: &ClassSetItem) -> bool {
    match item {
        ClassSetItem::Empty(_) => true,
        ClassSetItem::Literal(lit) => lit.c != '\n',
        ClassSetItem::Range(range) => !(range.start.c <= '\n' && '\n' <= range.end.c),
        ClassSetItem::Ascii(ascii) => {
            !ascii.negated
                && !matches!(
                    ascii.kind,
                    ClassAsciiKind::Space | ClassAsciiKind::Cntrl | ClassAsciiKind::Ascii
                )
        }
        ClassSetItem::Perl(perl) => perl_class_never_matches_newline(perl),
        ClassSetItem::Unicode(_) => false,
        ClassSetItem::Bracketed(class) => {
            if class.negated {
                class_set_always_includes_newline(&class.kind)
            } else {
                class_set_never_matches_newline(&class.kind)
            }
        }
        ClassSetItem::Union(union) => union.items.iter().all(class_set_item_never_matches_newline),
    }
}

fn class_set_always_includes_newline(set: &ClassSet) -> bool {
    match set {
        ClassSet::Item(item) => class_set_item_includes_newline(item),
        ClassSet::BinaryOp(_) => false,
    }
}

fn class_set_item_includes_newline(item: &ClassSetItem) -> bool {
    match item {
        ClassSetItem::Literal(lit) => lit.c == '\n',
        ClassSetItem::Range(range) => range.start.c <= '\n' && '\n' <= range.end.c,
        ClassSetItem::Ascii(ascii) => {
            !ascii.negated
                && matches!(
                    ascii.kind,
                    ClassAsciiKind::Space | ClassAsciiKind::Cntrl | ClassAsciiKind::Ascii
                )
        }
        ClassSetItem::Perl(perl) => perl_class_includes_newline(perl),
        ClassSetItem::Bracketed(class) => {
            !class.negated && class_set_always_includes_newline(&class.kind)
        }
        ClassSetItem::Union(union) => union.items.iter().any(class_set_item_includes_newline),
        ClassSetItem::Empty(_) | ClassSetItem::Unicode(_) => false,
    }
}

fn build_skeleton_ast(seq: &[NecessaryAtom], leading: bool, trailing: bool, span: Span) -> Ast {
    let mut parts = Vec::with_capacity(seq.len() * 2 + 1);
    if !leading {
        parts.push(any_bytes_lazy_star(span));
    }
    for (idx, atom) in seq.iter().enumerate() {
        if idx > 0 {
            parts.push(any_bytes_lazy_star(span));
        }
        parts.push(atom.ast.clone());
    }
    if !trailing {
        parts.push(any_bytes_lazy_star(span));
    }
    if parts.len() == 1 {
        parts.into_iter().next().unwrap()
    } else {
        Ast::concat(Concat { span, asts: parts })
    }
}

fn any_bytes_lazy_star(span: Span) -> Ast {
    let class = ClassBracketed {
        span,
        negated: false,
        kind: ClassSet::Item(ClassSetItem::Union(ClassSetUnion {
            span,
            items: vec![
                ClassSetItem::Perl(ClassPerl { span, kind: ClassPerlKind::Space, negated: false }),
                ClassSetItem::Perl(ClassPerl { span, kind: ClassPerlKind::Space, negated: true }),
            ],
        })),
    };
    Ast::repetition(Repetition {
        span,
        op: RepetitionOp { span, kind: RepetitionKind::ZeroOrMore },
        greedy: false,
        ast: Box::new(Ast::class_bracketed(class)),
    })
}

fn delimiter_union_ast(span: Span) -> Ast {
    let colon =
        regex_syntax::ast::Literal { span, kind: regex_syntax::ast::LiteralKind::Verbatim, c: ':' };
    let equals =
        regex_syntax::ast::Literal { span, kind: regex_syntax::ast::LiteralKind::Verbatim, c: '=' };
    Ast::class_bracketed(ClassBracketed {
        span,
        negated: false,
        kind: ClassSet::Item(ClassSetItem::Union(ClassSetUnion {
            span,
            items: vec![ClassSetItem::Literal(colon), ClassSetItem::Literal(equals)],
        })),
    })
}

fn is_pure_delimiter_class(class: &ClassBracketed) -> bool {
    if class.negated {
        return false;
    }
    match &class.kind {
        ClassSet::Item(ClassSetItem::Literal(lit)) => matches!(lit.c, ':' | '='),
        ClassSet::Item(ClassSetItem::Union(union)) => {
            !union.items.is_empty()
                && union.items.iter().all(
                    |item| matches!(item, ClassSetItem::Literal(lit) if matches!(lit.c, ':' | '=')),
                )
        }
        _ => false,
    }
}

fn flush_literal_run(run: &mut Vec<regex_syntax::ast::Literal>, out: &mut Vec<NecessaryAtom>) {
    if run.is_empty() {
        return;
    }
    let taken = std::mem::take(run);
    let span = taken[0].span;
    if taken.len() >= MIN_KEYWORD_LITERAL_LEN
        && taken.iter().any(|lit| lit.c.is_ascii_alphanumeric())
    {
        let ast = Ast::concat(Concat { span, asts: taken.into_iter().map(Ast::literal).collect() });
        out.push(NecessaryAtom { ast, is_keyword: true, is_delimiter: false });
    } else if let Some(delim) = taken.into_iter().find(|lit| matches!(lit.c, ':' | '=')) {
        out.push(NecessaryAtom { ast: Ast::literal(delim), is_keyword: false, is_delimiter: true });
    }
}

/// Extract an ordered sequence of provably required atoms from `ast` such that every string
/// matched by `ast` contains these atoms in order (`L(ast) ⊆ L([\s\S]*? a_1 [\s\S]*? ...)`).
fn necessary_seq(ast: &Ast) -> Vec<NecessaryAtom> {
    match ast {
        Ast::Literal(lit) if matches!(lit.c, ':' | '=') => {
            vec![NecessaryAtom {
                ast: Ast::literal(lit.as_ref().clone()),
                is_keyword: false,
                is_delimiter: true,
            }]
        }
        Ast::ClassBracketed(class) if is_pure_delimiter_class(class) => {
            vec![NecessaryAtom {
                ast: Ast::class_bracketed(class.as_ref().clone()),
                is_keyword: false,
                is_delimiter: true,
            }]
        }
        Ast::Repetition(rep) => {
            let min_count = match rep.op.kind {
                RepetitionKind::ZeroOrOne | RepetitionKind::ZeroOrMore => 0,
                RepetitionKind::OneOrMore => 1,
                RepetitionKind::Range(
                    RepetitionRange::Exactly(min)
                    | RepetitionRange::AtLeast(min)
                    | RepetitionRange::Bounded(min, _),
                ) => min,
            };
            if min_count == 0 { Vec::new() } else { necessary_seq(&rep.ast) }
        }
        Ast::Group(group) => {
            let mut inner = necessary_seq(&group.ast);
            if let GroupKind::NonCapturing(flags) = &group.kind
                && !flags.items.is_empty()
            {
                for atom in &mut inner {
                    if atom.is_delimiter {
                        continue;
                    }
                    atom.ast = wrap_with_flags(atom.ast.clone(), flags);
                }
            }
            inner
        }
        Ast::Concat(concat) => {
            let mut out = Vec::new();
            let mut literal_run = Vec::new();
            for child in &concat.asts {
                if let Ast::Literal(lit) = child {
                    literal_run.push(lit.as_ref().clone());
                } else {
                    flush_literal_run(&mut literal_run, &mut out);
                    out.extend(necessary_seq(child));
                }
            }
            flush_literal_run(&mut literal_run, &mut out);
            out
        }
        Ast::Alternation(alt) => {
            if alt.asts.is_empty() {
                return Vec::new();
            }
            let mut branch_seqs = Vec::with_capacity(alt.asts.len());
            for branch in &alt.asts {
                let seq = necessary_seq(branch);
                if seq.is_empty() {
                    return Vec::new();
                }
                branch_seqs.push(seq);
            }
            combine_alternation_seqs(branch_seqs, alt.span)
        }
        Ast::Empty(_)
        | Ast::Flags(_)
        | Ast::Literal(_)
        | Ast::Dot(_)
        | Ast::Assertion(_)
        | Ast::ClassUnicode(_)
        | Ast::ClassPerl(_)
        | Ast::ClassBracketed(_) => Vec::new(),
    }
}

fn wrap_with_flags(ast: Ast, flags: &Flags) -> Ast {
    if let Ast::Group(group) = &ast
        && let GroupKind::NonCapturing(inner_flags) = &group.kind
        && inner_flags.items == flags.items
    {
        return ast;
    }
    Ast::group(Group {
        span: *ast.span(),
        kind: GroupKind::NonCapturing(flags.clone()),
        ast: Box::new(ast),
    })
}

fn combine_alternation_seqs(
    mut branch_seqs: Vec<Vec<NecessaryAtom>>,
    span: Span,
) -> Vec<NecessaryAtom> {
    if branch_seqs.is_empty() {
        return Vec::new();
    }
    if branch_seqs.len() == 1 {
        return branch_seqs.into_iter().next().unwrap();
    }

    // Peel off a common trailing atom (e.g. `[:=]` or identical trailing keyword) when every
    // branch still retains at least one preceding atom.
    let mut trailing_atoms = Vec::new();
    while branch_seqs.iter().all(|seq| seq.len() >= 2) {
        let last_all_delimiters = branch_seqs.iter().all(|seq| seq.last().unwrap().is_delimiter);
        let first_last_key = branch_seqs[0].last().unwrap().ast.to_string();
        let all_same = branch_seqs[1..]
            .iter()
            .all(|seq| seq.last().unwrap().ast.to_string() == first_last_key);
        if all_same {
            let atom = branch_seqs[0].pop().unwrap();
            for seq in &mut branch_seqs[1..] {
                seq.pop();
            }
            trailing_atoms.push(atom);
        } else if last_all_delimiters {
            for seq in &mut branch_seqs {
                seq.pop();
            }
            trailing_atoms.push(NecessaryAtom {
                ast: delimiter_union_ast(span),
                is_keyword: false,
                is_delimiter: true,
            });
        } else {
            break;
        }
    }
    trailing_atoms.reverse();

    // If a common keyword atom appears in every branch, keep it as a required anchor and
    // combine whatever follows it in all branches.
    let mut result = if let Some(anchor) = find_common_keyword(&branch_seqs) {
        let anchor_key = anchor.ast.to_string();
        let suffixes: Vec<Vec<NecessaryAtom>> = branch_seqs
            .iter()
            .map(|seq| {
                let pos = seq.iter().position(|atom| atom.ast.to_string() == anchor_key).unwrap();
                seq[pos + 1..].to_vec()
            })
            .collect();
        let mut combined = vec![anchor];
        if suffixes.iter().all(|suffix| !suffix.is_empty()) {
            combined.extend(combine_alternation_seqs(suffixes, span));
        }
        combined
    } else {
        merge_single_atoms_across_branches(&branch_seqs, span)
    };

    if result.is_empty() {
        trailing_atoms
    } else {
        result.extend(trailing_atoms);
        result
    }
}

fn find_common_keyword(branch_seqs: &[Vec<NecessaryAtom>]) -> Option<NecessaryAtom> {
    let first = branch_seqs.first()?;
    for atom in first {
        if !atom.is_keyword {
            continue;
        }
        let key = atom.ast.to_string();
        if branch_seqs[1..].iter().all(|seq| {
            seq.iter().any(|candidate| candidate.is_keyword && candidate.ast.to_string() == key)
        }) {
            return Some(atom.clone());
        }
    }
    None
}

fn merge_single_atoms_across_branches(
    branch_seqs: &[Vec<NecessaryAtom>],
    span: Span,
) -> Vec<NecessaryAtom> {
    // Seed known keyword alternatives from single-atom branches so multi-atom branches can
    // reuse an already-present keyword (e.g., `[secret, value]` reuses `secret` from
    // `key|token|secret`).
    let mut known_alt_keys = std::collections::BTreeSet::new();
    for seq in branch_seqs {
        if seq.len() == 1 && seq[0].is_keyword {
            for alt in flatten_atom_alternatives(&seq[0].ast) {
                known_alt_keys.insert(alt.to_string());
            }
        }
    }

    let mut chosen = Vec::with_capacity(branch_seqs.len());
    for seq in branch_seqs {
        let picked = if seq.len() == 1 {
            &seq[0]
        } else {
            seq.iter()
                .find(|atom| {
                    atom.is_keyword
                        && flatten_atom_alternatives(&atom.ast)
                            .iter()
                            .all(|alt| known_alt_keys.contains(&alt.to_string()))
                })
                .or_else(|| seq.iter().find(|atom| atom.is_keyword))
                .unwrap_or(&seq[0])
        };
        chosen.push(picked);
    }

    if chosen.iter().all(|atom| atom.is_delimiter) {
        let first_key = chosen[0].ast.to_string();
        let ast = if chosen[1..].iter().all(|atom| atom.ast.to_string() == first_key) {
            chosen[0].ast.clone()
        } else {
            delimiter_union_ast(span)
        };
        return vec![NecessaryAtom { ast, is_keyword: false, is_delimiter: true }];
    }

    let all_keywords = chosen.iter().all(|atom| atom.is_keyword);

    // If every chosen atom shares the exact same outer flag group (e.g. `(?i:...)`), unwrap
    // it once, deduplicate the inner alternatives, and re-wrap the merged alternation.
    let shared_flags = common_outer_flags(&chosen);
    let mut deduped = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for atom in &chosen {
        let inner = if shared_flags.is_some() { unwrap_outer_flags(&atom.ast) } else { &atom.ast };
        for alt in flatten_atom_alternatives(inner) {
            let key = alt.to_string();
            if seen.insert(key) {
                deduped.push(alt);
            }
        }
    }

    if deduped.is_empty() || deduped.len() > MAX_MERGED_ATOM_ALTERNATIVES {
        return Vec::new();
    }

    let merged_inner = if deduped.len() == 1 {
        deduped.into_iter().next().unwrap()
    } else {
        Ast::alternation(Alternation { span, asts: deduped })
    };

    let merged_ast = match shared_flags {
        Some(flags) => wrap_with_flags(merged_inner, &flags),
        None => match merged_inner {
            Ast::Alternation(_) => Ast::group(Group {
                span,
                kind: GroupKind::NonCapturing(Flags { span, items: Vec::new() }),
                ast: Box::new(merged_inner),
            }),
            other => other,
        },
    };

    if ast_cost(&merged_ast) > MAX_MERGED_ATOM_COST {
        return Vec::new();
    }

    vec![NecessaryAtom { ast: merged_ast, is_keyword: all_keywords, is_delimiter: false }]
}

fn common_outer_flags(atoms: &[&NecessaryAtom]) -> Option<Flags> {
    let first = match &atoms.first()?.ast {
        Ast::Group(group) => match &group.kind {
            GroupKind::NonCapturing(flags) if !flags.items.is_empty() => flags,
            _ => return None,
        },
        _ => return None,
    };
    let all_match = atoms[1..].iter().all(|atom| {
        matches!(
            &atom.ast,
            Ast::Group(group)
                if matches!(&group.kind, GroupKind::NonCapturing(flags) if flags.items == first.items)
        )
    });
    all_match.then(|| first.clone())
}

fn unwrap_outer_flags(ast: &Ast) -> &Ast {
    match ast {
        Ast::Group(group) if matches!(&group.kind, GroupKind::NonCapturing(_)) => &group.ast,
        other => other,
    }
}

fn flatten_atom_alternatives(ast: &Ast) -> Vec<Ast> {
    match ast {
        Ast::Group(group) => match &group.kind {
            GroupKind::NonCapturing(flags) if flags.items.is_empty() => {
                flatten_atom_alternatives(&group.ast)
            }
            GroupKind::NonCapturing(flags) => flatten_atom_alternatives(&group.ast)
                .into_iter()
                .map(|child| wrap_with_flags(child, flags))
                .collect(),
            _ => vec![ast.clone()],
        },
        Ast::Alternation(alt) => alt.asts.iter().flat_map(flatten_atom_alternatives).collect(),
        _ => vec![ast.clone()],
    }
}

#[cfg(test)]
mod tests {
    use regex::bytes::Regex;

    use super::{
        Parser, ProactiveNativePattern, ast_cost, chunked_prefilter_pattern, necessary_seq,
        normalize_flags, proactive_native_pattern, split_pattern, widen_nested_repetitions,
    };

    fn assert_union(pattern: &str, cap: usize, samples: &[(&[u8], bool)]) -> Vec<String> {
        let variants = split_pattern(pattern, cap).expect("pattern has an eligible alternation");
        assert!((2..=cap).contains(&variants.len()));
        let original = Regex::new(pattern).unwrap();
        let compiled: Vec<_> =
            variants.iter().map(|variant| Regex::new(variant).unwrap()).collect();
        for &(input, expected) in samples {
            assert_eq!(original.is_match(input), expected, "original {pattern:?} on {input:?}");
            assert_eq!(
                compiled.iter().any(|variant| variant.is_match(input)),
                expected,
                "variants {variants:?} of {pattern:?} on {input:?}",
            );
        }
        variants
    }

    #[test]
    fn whole_root_variants_preserve_context_captures_and_unrelated_branches() {
        assert_union(
            r"\Apre(?:(?:left|right)-(?P<key>[a-z]+)|standalone)post\z",
            4,
            &[
                (b"preleft-keypost", true),
                (b"preright-keypost", true),
                (b"prestandalonepost", true),
                (b"preleftright-keypost", false),
                (b"prestandalone-keypost", false),
                (b"left-keypost", false),
                (b"preleft-key", false),
            ],
        );
        assert_union(
            r"\Aab{1}\z|\Ac\d\z",
            2,
            &[(b"ab", true), (b"c7", true), (b"c", false), (b"xab", false), (b"abc7", false)],
        );
        let variants = assert_union(
            r"\A(?:(?P<key>a{4}|b{4})x|c)\z",
            2,
            &[(b"aaaax", true), (b"bbbbx", true), (b"c", true), (b"aabbx", false), (b"cx", false)],
        );
        // The expensive nested alternation wins; every root clone retains the other arm.
        assert!(variants.iter().all(|variant| Regex::new(variant).unwrap().is_match(b"c")));
    }

    #[test]
    fn leading_and_scoped_flags_keep_their_original_scopes() {
        assert_union(
            r"(?i)(?m)^prefix(?-i:Ab{1}|Cd)-(?s:x.y)$",
            2,
            &[
                (b"PREFIXAb-x\ny", true),
                (b"prefixCd-x_y", true),
                (b"before\nPREFIXAb-x_y\nafter", true),
                (b"PREFIXab-x\ny", false),
                (b"prefixcd-x_y", false),
            ],
        );
        assert_union(
            r"(?x) \A (?: f o o{1} | b a r ) \x20 \# \z # trailing comment",
            2,
            &[(b"foo #", true), (b"bar #", true), (b"foo#", false), (b"FOO #", false)],
        );
        assert_union(
            r"\A(?i:é{1}|Ω)(?P<end>!)\z",
            2,
            &[("É!".as_bytes(), true), ("ω!".as_bytes(), true), (b"e!", false)],
        );
    }

    #[test]
    fn unsupported_standalone_flags_refuse_the_entire_transformation() {
        for pattern in [
            r"a(?i)(b+|c)",
            r"(?i)a+|b",
            r"(?i)(?:a(?-i)b+|c)",
            r"(?:a+|b(?i)c)",
            r"(?:(a|b)(?i)c)+x(?:d+|e)",
        ] {
            assert!(split_pattern(pattern, 16).is_none(), "{pattern}");
        }
    }

    #[test]
    fn never_distribute_under_any_repetition() {
        for pattern in [
            r"(?:a+|b)+",
            r"(?:a+|b)*",
            r"(?:a+|b)?",
            r"(?:a+|b)??",
            r"(?:a+|b){1}",
            r"(?:a+|b){2}",
            r"(?:a+|b){0,0}",
            r"(?i)(?:a+|b){1,2}",
        ] {
            assert!(split_pattern(pattern, 16).is_none(), "{pattern}");
        }
        assert_union(
            r"\A(?:a|b){2}(?:X{1}|Y)\z",
            2,
            &[
                (b"aaX", true),
                (b"abX", true),
                (b"baY", true),
                (b"bbY", true),
                (b"aX", false),
                (b"abZ", false),
                (b"abcX", false),
            ],
        );
        assert_union(
            r"\A(?:(?:a|b){2}|z)c\z",
            2,
            &[
                (b"aac", true),
                (b"abc", true),
                (b"bac", true),
                (b"bbc", true),
                (b"zc", true),
                (b"ac", false),
                (b"zzc", false),
            ],
        );
    }

    #[test]
    fn preserve_empty_branches_anchors_and_invalid_utf8_byte_captures() {
        assert_union(
            r"\A(?:|ab{1}|a)\z",
            3,
            &[(b"", true), (b"a", true), (b"ab", true), (b"b", false), (b"aa", false)],
        );
        assert_union(r"a{1}||b", 3, &[(b"", true), (b"a", true), (b"anything", true)]);
        assert_union(
            r"\A(?-u:(?P<byte>\xFF{1}|\xFE))(?P<tail>[a-z]+)\z",
            2,
            &[
                (b"\xffkey", true),
                (b"\xfekey", true),
                (b"\xff\xfe", false),
                (b"\xfdkey", false),
                (b"\xc3\xbfkey", false),
                (b"key", false),
                (b"\xffKEY", false),
            ],
        );
        assert_union(
            r"(key{1}|token)=(?P<secret>[A-Za-z0-9]{10})",
            2,
            &[(b"\xffkey=abc123ABCD\xfe", true), (b"\xffother=abc123ABCD\xfe", false)],
        );
    }

    #[test]
    fn caps_invalid_patterns_and_cheap_alternations_return_none() {
        for cap in [0, 1, 2] {
            assert!(split_pattern("a+|b|c", cap).is_none());
        }
        for pattern in [
            "(",
            "[",
            "",
            "plain",
            r"\|",
            "[a|b]",
            "a{3,2}",
            "a|b",
            "[a-z]|[0-9]",
            "(foo|bar)(x|y)",
        ] {
            assert!(split_pattern(pattern, 16).is_none(), "{pattern:?}");
        }
        let variants = assert_union(
            r"\A(a{1}|b|c)(x{1}|y)\z",
            2,
            &[(b"ax", true), (b"by", true), (b"cy", true), (b"az", false), (b"dy", false)],
        );
        assert_eq!(variants.len(), 2);
        assert!(variants.iter().all(|variant| variant.contains("(a{1}|b|c)")));
    }

    #[test]
    fn widening_preserves_minima_scopes_greediness_and_small_wrappers() {
        for (pattern, expected) in [
            (r"(?:a+){1,5}?", r"(?:a+){1,}?"),
            (r"(?i)(?-i:(?:a+|B){2,5}?)[0-9]{4}", r"(?i)(?-i:(?:a+|B){2,}?)[0-9]{4}"),
            (r"(?:(?:a+){0,4}|(?:b+){1,5}){0,2}", r"(?:(?:a+){0,}|(?:b+){1,}){0,2}"),
            (r"(?:(?:a+){1,4}b?){2,5}(?:c*){0,3}x{1,8}", r"(?:(?:a+){1,}b?){2,}(?:c*){0,}x{1,8}"),
        ] {
            let widened = widen_nested_repetitions(pattern).unwrap();
            assert_eq!(widened, expected);
            assert!(widen_nested_repetitions(&widened).is_none(), "must terminate: {pattern}");
        }
        let original = Regex::new(r"\A(?:aB+){3,5}X\z").unwrap();
        let gate = Regex::new(&widen_nested_repetitions(original.as_str()).unwrap()).unwrap();
        for count in 0..=8 {
            let input = format!("{}X", "aB".repeat(count));
            assert_eq!(original.is_match(input.as_bytes()), (3..=5).contains(&count));
            assert_eq!(gate.is_match(input.as_bytes()), count >= 3);
        }
    }

    #[test]
    fn widening_refuses_unhelpful_bounds_and_invalid_patterns() {
        for pattern in [
            "(",
            "[",
            "",
            "plain",
            r"(?:a+){0,2}",
            r"(?:a+){3}",
            r"(?:a+){3,3}",
            r"(?:a+){0,}",
            r"[ab]{3,9}",
            r"(a|b){0,4}",
            r"(?:a+)?",
            r"(?:a+)*",
        ] {
            assert!(widen_nested_repetitions(pattern).is_none(), "{pattern}");
        }
    }

    #[test]
    fn exhaustive_widened_gates_cannot_lose_original_matches() {
        let mut inputs = vec![Vec::new()];
        let mut frontier = vec![Vec::new()];
        for _ in 0..6 {
            let mut next = Vec::new();
            for prefix in &frontier {
                for &byte in b"abA\xff\n" {
                    let mut input = prefix.clone();
                    input.push(byte);
                    next.push(input);
                }
            }
            inputs.extend(next.iter().cloned());
            frontier = next;
        }
        for pattern in [
            r"\A(?:a?b){1,3}\z",
            r"\A(?:a?b){2,3}\z",
            r"\A(?:(?:a?){0,3}|(?:b+){1,4}){0,2}\z",
            r"(?i)\A(?-i:(?:a+|A){1,3}?)b\z",
            r"(?m)^(?:a?b){1,3}$",
            r"(?s)\A(?:.b?){1,3}\z",
            r"\A(?-u:(?:\xFF?b){1,3})\z",
            r"\A(?:(?:a+){0,3}b?){1,4}\z",
            r"\A(?:a?b){0,3}?\z|\A(?:b?a){1,4}\z",
        ] {
            let original = Regex::new(pattern).unwrap();
            let gate_pattern = widen_nested_repetitions(pattern).unwrap();
            let gate = Regex::new(&gate_pattern).unwrap();
            for input in &inputs {
                assert!(
                    !original.is_match(input) || gate.is_match(input),
                    "gate {gate_pattern:?} lost {pattern:?} on {input:?}",
                );
            }
        }
    }

    #[test]
    fn rank_by_expanded_saving_per_added_branch_and_split_only_once() {
        // Source length favors the first alternation, but expanded cost favors the second.
        let variants =
            split_pattern("(aaaaaaaaaa{1}|bbbbbbbbbb{1})(x{30}|y{30}|z{30})", 3).unwrap();
        assert_eq!(variants.len(), 3);
        assert!(variants.iter().all(|variant| variant.contains("(aaaaaaaaaa{1}|bbbbbbbbbb{1})")));
        let variants = split_pattern("(a{30}|b{30})(x{2}|y{2}|z{2})", 3).unwrap();
        assert_eq!(variants.len(), 2);
        assert!(variants.iter().all(|variant| variant.contains("(x{2}|y{2}|z{2})")));
        let variants = split_pattern("(x{3}|y{3}|z{3})(a{3}|b{3})", 3).unwrap();
        assert_eq!(variants.len(), 2);
        assert!(variants.iter().all(|variant| variant.contains("(x{3}|y{3}|z{3})")));

        let variants = assert_union(
            r"\A(a{1}|b)(c{1}|d)\z",
            4,
            &[(b"ac", true), (b"ad", true), (b"bc", true), (b"bd", true), (b"abcd", false)],
        );
        assert_eq!(variants.len(), 2);
        assert!(variants.iter().all(|variant| variant.contains("(c{1}|d)")));
    }

    #[test]
    fn expanded_costs_saturate_without_losing_small_savings() {
        for (pattern, expected) in [
            ("a", 1),
            ("(ab)", 2),
            ("a|bc", 3),
            ("a?", 1),
            ("a*", 2),
            ("a+", 2),
            ("a{0}", 0),
            ("a{2,5}", 5),
            ("a{0,}", 2),
            ("a{3,}", 3),
        ] {
            assert_eq!(ast_cost(&Parser::new().parse(pattern).unwrap()), expected, "{pattern}");
        }
        let enormous = r"(?:(?:a{4294967295}){4294967295}){4294967295}";
        assert_eq!(ast_cost(&Parser::new().parse(enormous).unwrap()), usize::MAX);
        let pattern = format!("({enormous}|b{{5}})(x{{4}}|y{{4}})");
        let variants = split_pattern(&pattern, usize::MAX).unwrap();
        assert_eq!(variants.len(), 2);
        assert!(variants.iter().all(|variant| variant.contains("(x{4}|y{4})")));
    }

    #[test]
    fn exhaustive_small_inputs_match_the_original_boolean_union() {
        let mut inputs = vec![Vec::new()];
        let mut frontier = vec![Vec::new()];
        for _ in 0..4 {
            let mut next = Vec::new();
            for prefix in &frontier {
                for &byte in b"abABc\xff" {
                    let mut input = prefix.clone();
                    input.push(byte);
                    next.push(input);
                }
            }
            inputs.extend(next.iter().cloned());
            frontier = next;
        }
        for pattern in [
            r"\A(?:a{1}|b)(?:a|b)\z",
            r"\A(?:(?:a|b)+|c)b?\z",
            r"\A(?:a?|b)c\z",
            r"\A(?:a(?:b{1}|c)|c)\z",
            r"\A(?:a|(?:b{1}|c))\z",
            r"\A(?:a{1}||b)\z",
            r"(?i)\A(?:a{1}|b)c?\z",
            r"\A(?i:a{1}|b)c\z",
            r"\A(?:a|bc){1,2}(?:a{1}|c)\z",
        ] {
            let original = Regex::new(pattern).unwrap();
            let variants = split_pattern(pattern, 4).unwrap();
            let variants: Vec<_> =
                variants.iter().map(|variant| Regex::new(variant).unwrap()).collect();
            for input in &inputs {
                assert_eq!(
                    original.is_match(input),
                    variants.iter().any(|variant| variant.is_match(input)),
                    "{pattern:?} on {input:?}",
                );
            }
        }
    }

    #[test]
    fn proactive_gate_compacts_expensive_multiline_branches_and_preserves_flags() {
        let noise =
            "(?:[a-z0-9_]{0,10}[:=](?:'[^']{0,20}'|\"[^\"]{0,20}\"|[a-z0-9]{0,20})\\s*){0,8}?";
        let bloat = noise.repeat(8);
        let pattern = format!(
            "(?i)(?:(?:myprov(?:_api)?_key\\s*[:=]\\s*)|(?:myprov\\s*[:=]\\s*{bloat}(?:key|token|secret)\\s*[:=]\\s*|name\\s*[:=]\\s*myprov\\s*{bloat}value\\s*[:=]\\s*))([a-z0-9]{{20}})"
        );
        let ProactiveNativePattern::ReplayGate(gate) =
            proactive_native_pattern(&pattern).expect("expensive branch should compact")
        else {
            panic!("expected ReplayGate for multi-line bloat fixture");
        };
        let orig_re = Regex::new(&pattern).unwrap();
        let gate_re = Regex::new(&gate).unwrap();
        for positive in [
            b"myprov_api_key = abcdefghij0123456789".as_slice(),
            b"MYPROV:\n  x=1\n  token: abcdefghij0123456789",
            b"name: myprov\n  x=1\n  value = abcdefghij0123456789",
        ] {
            assert!(orig_re.is_match(positive), "original should match {positive:?}");
            assert!(gate_re.is_match(positive), "gate {gate} lost {positive:?}");
        }
        for negative in [
            b"myprov is a service without assignment or secret".as_slice(),
            b"myprov mentioned here and abcdefghij0123456789 elsewhere without delimiter",
            b"other: abcdefghij0123456789",
        ] {
            assert!(!orig_re.is_match(negative));
            assert!(!gate_re.is_match(negative), "gate {gate} should reject {negative:?}");
        }
        let chunked =
            chunked_prefilter_pattern(&pattern).expect("compacted rule yields chunked gate");
        let chunked_re = Regex::new(&chunked).unwrap();
        assert!(chunked_re.is_match(b"MYPROV"));
        assert!(!chunked_re.is_match(b"unrelated"));
    }

    #[test]
    fn proactive_gate_preserves_nested_case_sensitive_flag_scopes() {
        let noise =
            "(?:[a-z0-9_]{0,10}[:=](?:'[^']{0,20}'|\"[^\"]{0,20}\"|[a-z0-9]{0,20})\\s*){0,8}?";
        let bloat = noise.repeat(8);
        let pattern = format!(
            "(?i)(?:(?-i:CaseTok|CASETOK)_key=|(?-i:CaseTok|CASETOK):\\s*{bloat}(?:key|secret):)([a-z0-9]{{16}})"
        );
        let ProactiveNativePattern::ReplayGate(gate) =
            proactive_native_pattern(&pattern).expect("expensive branch should compact")
        else {
            panic!("expected ReplayGate for multi-line bloat fixture");
        };
        let orig_re = Regex::new(&pattern).unwrap();
        let gate_re = Regex::new(&gate).unwrap();
        for positive in [
            b"CaseTok_key=abcdef0123456789".as_slice(),
            b"CaseTok:\n  secret:abcdef0123456789",
            b"CASETOK:\n  KEY:abcdef0123456789",
        ] {
            assert!(orig_re.is_match(positive));
            assert!(gate_re.is_match(positive), "gate {gate} lost {positive:?}");
        }
        assert!(!gate_re.is_match(b"casetok:\n  secret:abcdef0123456789"));
    }

    #[test]
    fn necessary_seq_is_sound_on_exhaustive_small_inputs() {
        let mut inputs = vec![Vec::new()];
        let mut frontier = vec![Vec::new()];
        for _ in 0..4 {
            let mut next = Vec::new();
            for prefix in &frontier {
                for &byte in b"abc:=ABC" {
                    let mut input = prefix.clone();
                    input.push(byte);
                    next.push(input);
                }
            }
            inputs.extend(next.iter().cloned());
            frontier = next;
        }
        for pattern in [
            r"abc[:=]?",
            r"(?i)abc(?:x|y)*[:=]",
            r"(?i)(?:abc|ab)[:=]",
            r"(?i)(?:abc:=|abc=)",
            r"(?i)(?:abc(?:foo|bar):=|(?:baz)abc:=)",
            r"(?i)(?-i:abc|ABC)[:=]",
        ] {
            let orig = Regex::new(pattern).unwrap();
            let mut ast = Parser::new().parse(pattern).unwrap();
            normalize_flags(&mut ast);
            let seq = necessary_seq(&ast);
            if seq.is_empty() {
                continue;
            }
            let skeleton = super::build_skeleton_ast(&seq, true, true, *ast.span()).to_string();
            let gate = Regex::new(&skeleton).unwrap();
            for input in &inputs {
                assert!(
                    !orig.is_match(input) || gate.is_match(input),
                    "necessary_seq gate {skeleton:?} lost {pattern:?} on {input:?}",
                );
            }
        }
    }

    #[test]
    fn proactive_exact_superset_simplifies_single_line_balanced_lines_and_keeps_bounds() {
        let balanced = concat!(
            r#"(?:[^\n()\]}"'`]|"[^"\n]{0,50}"|'[^'\n]{0,50}'|`[^`\n]{0,50}`|"#,
            r#"\([^()\n]{0,50}\)|\{[^{}\n]{0,50}\}|[^\n()\]}"'`]\[[^\[\]\n]{0,50}\])*?"#,
        );
        // Mirror the Betterleaks multi-line branch structure (brace/TOML + YAML loops) so its
        // pre-simplification AST cost crosses `PROACTIVE_WIDEN_COST_THRESHOLD` and drops below
        // threshold once single-line balanced/YAML subtrees simplify to `[^\n]*`.
        let pattern = format!(
            concat!(
                r#"(?i)(?:myprov_key=|"#,
                r#"(?:(?:myprov\{{|\[myprov\]\r?\n)"#,
                r#"(?:{balanced}\(?\r?\n){{0,8}}?(?:{balanced}(?:[^\w\n"'`()\]}}.-]|dict\())??|"#,
                r#"(?m:^)[ \t]*["']?myprov[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n"#,
                r#"(?:[ \t]+(?:[^\n:#]*:(?:[ \t]+[^\n]*)?|#[^\n]*)\r?\n){{0,8}}?[ \t]+)"#,
                r#"(?:(?:self|this|config|client|auth|settings|options)\.)*"#,
                r#"(?:{balanced}(?:key|token|secret|apikey|api_key|access_key))"#,
                r#"[ \t]*[:=][ \t]*["']?)"#,
                r#"([a-z0-9]{{16}})(?:\s|$)"#,
            ),
            balanced = balanced,
        );
        let orig_re = Regex::new(&pattern).expect("fixture pattern must be valid regex");
        let ProactiveNativePattern::ExactSuperset(simplified) =
            proactive_native_pattern(&pattern).expect("balanced line matcher must simplify")
        else {
            panic!("expected ExactSuperset for single-line balanced matcher");
        };
        assert!(
            !simplified.contains(r"[\s\S]*?"),
            "ExactSuperset must not introduce unbounded cross-line wildcards: {simplified}"
        );
        let sup_re = Regex::new(&simplified).unwrap();

        let within_bound = b"myprov{\n  a=\"1\"\n  b='2'\n  c=(3)\n  key: abcdef0123456789\n}";
        let orig_m = orig_re.find(within_bound).expect("original should match");
        let sup_m = sup_re.find(within_bound).expect("ExactSuperset should match");
        assert_eq!(orig_m.end(), sup_m.end(), "ExactSuperset must preserve match end offset");

        let yaml_within = b"myprov:\n  region: us-east-1\n  token: abcdef0123456789\n";
        let yaml_orig = orig_re.find(yaml_within).expect("original YAML should match");
        let yaml_sup = sup_re.find(yaml_within).expect("ExactSuperset YAML should match");
        assert_eq!(yaml_orig.end(), yaml_sup.end());

        let beyond_bound = b"myprov{\n1\n2\n3\n4\n5\n6\n7\n8\n9\n  key: abcdef0123456789\n}";
        assert!(!orig_re.is_match(beyond_bound));
        assert!(
            !sup_re.is_match(beyond_bound),
            "ExactSuperset must preserve the 8-line bound: {simplified}"
        );

        // `(?s)` allows `.` to match newlines and must never be simplified to `[^\n]*`.
        for dotall in [
            r"(?s)(?:foo(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*.)*bar",
            r"(?s)foo|qux(?:(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*|.)*baz",
            r"(?:(?s)foo|qux(?:(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*|.)*baz)",
            r"foo(?s)|qux(?:(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*|.)*baz",
            r"(?s)|qux(?:(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*|.)*baz",
        ] {
            let mut ast = Parser::new().parse(dotall).unwrap();
            let mut flags = super::SimplifyFlags::default();
            assert!(
                !super::simplify_single_line_subtrees(&mut ast, &mut flags, false),
                "dot-matches-newline repetition in {dotall} must not simplify to [^\\n]*"
            );
        }

        // `(?s)` in an earlier alternation branch must also prevent adjacent `.*` absorption.
        let dotall_adjacent =
            r"(?s)foo|qux.*(?:foo(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*)*baz";
        let mut ast = Parser::new().parse(dotall_adjacent).unwrap();
        let mut flags = super::SimplifyFlags::default();
        assert!(super::simplify_single_line_subtrees(&mut ast, &mut flags, false));
        let sup_re = Regex::new(&ast.to_string()).unwrap();
        assert!(
            sup_re.is_match(b"qux\nbaz"),
            "adjacent .* under (?s) across alternation must preserve newline matches: {ast}"
        );

        // Assertions inside a repetition must not be erased.
        let with_assertion = r"(?:foo(?:\b|a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s)*)*bar";
        let mut ast = Parser::new().parse(with_assertion).unwrap();
        let mut flags = super::SimplifyFlags::default();
        assert!(
            !super::simplify_single_line_subtrees(&mut ast, &mut flags, false),
            "assertion-bearing repetition must not simplify to [^\\n]*"
        );

        // Unicode-disabled (`(?-u)`) subtrees must not be simplified to UTF-8 `[^\n]*`,
        // including when `(?-u)` appears in an earlier alternation branch.
        for non_unicode in [
            r"(?-u)(?:foo(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*)*bar",
            r"(?-u)foo|bar(?:foo(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*)*baz",
            r"foo(?-u)|bar(?:foo(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*)*baz",
        ] {
            let mut ast = Parser::new().parse(non_unicode).unwrap();
            let mut flags = super::SimplifyFlags::default();
            assert!(
                !super::simplify_single_line_subtrees(&mut ast, &mut flags, false),
                "unicode-disabled repetition in {non_unicode} must not simplify to [^\\n]*"
            );
        }

        // Group-scoped `(?s)` must not leak out of the enclosing group into later outer branches.
        let scoped_dotall = r"(?:(?s)foo|bar(?:(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*|.)*baz)|qux(?:foo(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t)*)*end";
        let mut ast = Parser::new().parse(scoped_dotall).unwrap();
        let mut flags = super::SimplifyFlags::default();
        assert!(
            super::simplify_single_line_subtrees(&mut ast, &mut flags, false),
            "outer branch after group-scoped (?s) should still simplify"
        );
        let scoped_re = Regex::new(&ast.to_string()).unwrap();
        assert!(scoped_re.is_match(b"bar\nbaz"));
        assert!(scoped_re.is_match(b"quxfooabbbend"));

        // Terminal repetitions or repetitions followed only by unselective/optional/assertion
        // suffixes must not simplify into `[^\n]*` ExactSupersets; they must route to ReplayGate.
        for terminal in [
            r"provider=([a-z0-9]{16})(?:a?a?a?a?a?a?a?a?a?a?){0,400}",
            r"provider=([a-z0-9]{16})(?:a?a?a?a?a?a?a?a?a?a?){0,400}\b",
            r"provider=([a-z0-9]{16})(?:a?a?a?a?a?a?a?a?a?a?){0,400}o?",
            r"provider=([a-z0-9]{16})(?:a?a?a?a?a?a?a?a?a?a?){0,400}.",
            r"provider=([a-z0-9]{16})(?:a?a?a?a?a?a?a?a?a?a?){0,400}\S+",
            r"provider=([a-z0-9]{16})(?:a?a?a?a?a?a?a?a?a?a?){0,400}[^\n]",
            r"provider=([a-z0-9]{16})(?:a?a?a?a?a?a?a?a?a?a?){0,400}[ -~]",
            r"provider=([a-z0-9]{16})(?:(?:a?a?a?a?a?a?a?a?a?a?){0,400}o)*",
        ] {
            let result = proactive_native_pattern(terminal);
            assert!(
                matches!(result, Some(ProactiveNativePattern::ReplayGate(_))),
                "terminal or unselective-suffix pattern {terminal} must route to ReplayGate, got {result:?}"
            );
        }

        // A mandatory selective suffix still qualifies for ExactSuperset.
        let selective_suffix = r"provider=(?:([a-z0-9]{16})\B|(?:a?a?a?a?a?a?a?a?a?a?){0,400}o)";
        assert!(
            matches!(
                proactive_native_pattern(selective_suffix),
                Some(ProactiveNativePattern::ExactSuperset(_))
            ),
            "mandatory selective suffix should keep ExactSuperset"
        );
    }

    #[test]
    fn normalize_flags_propagates_standalone_flags_across_alternations() {
        let noise =
            "(?:[a-z0-9_]{0,10}[:=](?:'[^']{0,20}'|\"[^\"]{0,20}\"|[a-z0-9]{0,20})\\s*){0,8}?";
        let bloat = noise.repeat(8);

        // Leading, trailing, and bare standalone `(?i)` must apply to later alternation branches.
        for pattern in [
            format!("(?i)foo_key=|myprov:\\s*{bloat}(?:key|secret):([a-z0-9]{{16}})"),
            format!("foo_key=(?i)|myprov:\\s*{bloat}(?:key|secret):([a-z0-9]{{16}})"),
            format!("(?:(?i)foo_key=|myprov:\\s*{bloat}(?:key|secret):([a-z0-9]{{16}}))"),
        ] {
            let ProactiveNativePattern::ReplayGate(gate) =
                proactive_native_pattern(&pattern).expect("expensive branch should compact")
            else {
                panic!("expected ReplayGate for {pattern}");
            };
            let orig_re = Regex::new(&pattern).unwrap();
            let gate_re = Regex::new(&gate).unwrap();
            let upper = b"MYPROV:\n  SECRET:abcdef0123456789";
            assert!(orig_re.is_match(upper));
            assert!(gate_re.is_match(upper), "gate {gate} lost {upper:?} for {pattern}");
            let chunked = chunked_prefilter_pattern(&pattern).expect("should emit chunked gate");
            let chunked_re = Regex::new(&chunked).unwrap();
            assert!(chunked_re.is_match(upper), "chunked {chunked} lost {upper:?}");
        }

        // Bare `(?i)|...` must still propagate `(?i)` to the following branch.
        let mut bare_alt = Parser::new().parse(r"(?i)|bar").unwrap();
        normalize_flags(&mut bare_alt);
        let bare_re = Regex::new(&bare_alt.to_string()).unwrap();
        assert!(bare_re.is_match(b"BAR"));
        assert!(bare_re.is_match(b""));

        // `(?-x)` in branch 0 inside outer `(?x)` must stay active for branch 1's literal space.
        let extended =
            format!("(?x)(?:(?-x)foo bar|myprov key:\\s*{bloat}(?:key|secret):([a-z0-9]{{16}}))");
        let ProactiveNativePattern::ReplayGate(gate) =
            proactive_native_pattern(&extended).expect("extended pattern should compact")
        else {
            panic!("expected ReplayGate for extended fixture");
        };
        let orig_re = Regex::new(&extended).unwrap();
        let gate_re = Regex::new(&gate).unwrap();
        let spaced = b"myprov key:\n  secret:abcdef0123456789";
        assert!(orig_re.is_match(spaced));
        assert!(gate_re.is_match(spaced), "gate {gate} lost literal space under (?-x)");
        assert!(
            !gate_re.is_match(b"myprovkey:\n  secret:abcdef0123456789"),
            "gate {gate} should preserve literal space under (?-x)"
        );
        let chunked = chunked_prefilter_pattern(&extended).expect("should emit chunked gate");
        let chunked_re = Regex::new(&chunked).unwrap();
        assert!(chunked_re.is_match(spaced), "chunked {chunked} lost literal space");

        // Later flag negation in branch 1 must override earlier flags for branch 2, and group
        // boundaries must prevent flags from escaping outward.
        let mut override_ast = Parser::new().parse(r"(?:(?i)a|(?-i)b|c)|d").unwrap();
        normalize_flags(&mut override_ast);
        let override_re = Regex::new(&override_ast.to_string()).unwrap();
        assert!(override_re.is_match(b"A"));
        assert!(!override_re.is_match(b"B"));
        assert!(override_re.is_match(b"b"));
        assert!(!override_re.is_match(b"C"));
        assert!(override_re.is_match(b"c"));
        assert!(!override_re.is_match(b"D"));
        assert!(override_re.is_match(b"d"));
    }

    #[test]
    fn proactive_gates_for_all_builtin_rules_preserve_examples_and_compile_cleanly() {
        let builtins = crate::defaults::get_builtin_rules(Some(crate::Confidence::Low)).unwrap();
        let mut exact_superset_count = 0usize;
        let mut replay_gate_count = 0usize;
        for (id, rule) in &builtins.rules {
            if rule.betterleaks_path_only {
                continue;
            }
            let pattern = &rule.pattern;
            if let Some(proactive) = proactive_native_pattern(pattern) {
                let (native, is_exact_superset) = match &proactive {
                    ProactiveNativePattern::ExactSuperset(p) => {
                        exact_superset_count += 1;
                        (p.as_str(), true)
                    }
                    ProactiveNativePattern::ReplayGate(p) => {
                        replay_gate_count += 1;
                        (p.as_str(), false)
                    }
                };
                let gate_re = regex::bytes::RegexBuilder::new(native)
                    .size_limit(100 * 1024 * 1024)
                    .build()
                    .unwrap_or_else(|err| panic!("invalid gate for {id}: {native} ({err})"));
                let orig_re = rule.as_regex().unwrap();
                for example in &rule.examples {
                    if let Some(orig_match) = orig_re.find(example.as_bytes()) {
                        assert!(
                            gate_re.is_match(example.as_bytes()),
                            "proactive pattern for {id} missed example {example:?}\nnative: {native}"
                        );
                        if is_exact_superset {
                            // Verify exact match end offset is preserved on the slice ending at
                            // `orig_match.end()` (as Vectorscan reports all end offsets).
                            let prefix = &example.as_bytes()[..orig_match.end()];
                            let has_exact_end =
                                gate_re.find_iter(prefix).any(|m| m.end() == orig_match.end())
                                    || gate_re
                                        .find_at(prefix, orig_match.start())
                                        .is_some_and(|m| m.end() == orig_match.end());
                            assert!(
                                has_exact_end,
                                "ExactSuperset for {id} shifted match endpoint on {example:?}\nnative: {native}"
                            );
                        }
                    }
                }
            }
        }
        assert!(
            exact_superset_count >= 120,
            "expected multi-line built-in rules to use ExactSuperset, got {exact_superset_count}"
        );
        assert_eq!(
            replay_gate_count, 1,
            "expected only generic-api-key to need ReplayGate, got {replay_gate_count}"
        );
        let generic = &builtins.rules["betterleaks.generic-api-key"].pattern;
        assert_eq!(
            proactive_native_pattern(generic),
            widen_nested_repetitions(generic).map(ProactiveNativePattern::ReplayGate)
        );
        assert!(chunked_prefilter_pattern(generic).is_none());
    }
}

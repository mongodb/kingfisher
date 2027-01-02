//! Pure-Rust HIR literal/run/prefix prefilter gate.
//!
//! Replaces Vectorscan with a 6-lane parallel ASCII-case-insensitive
//! Aho-Corasick DFA (with an optional 4 MiB dense 16-bit transition table),
//! SIMD 32-byte hex/word run block summaries, and exact prefix/window pruning.
//! A rule with no user keywords may only be skipped when a required literal or
//! character run is absent; under alternation every branch must provide a key.

mod probe;

use std::sync::Arc;

use regex_syntax::hir::{Class, Hir, HirKind};

use crate::rule::Rule;

pub use kingfisher_core::gate::{
    BLOCK, EncodedRanges, EncodingBlocks, Gate, Keys, Limits, Plan, Prefix, RUN_LIMIT, Search,
    WordEnd, encoded_ranges, padded_token, token,
};
pub use probe::Probe;

fn fixed(h: &Hir) -> Option<Vec<u8>> {
    match h.kind() {
        HirKind::Literal(l) => Some(l.0.to_ascii_lowercase()),
        HirKind::Class(Class::Bytes(c)) => {
            let first = c.ranges().first()?.start().to_ascii_lowercase();
            c.ranges()
                .iter()
                .all(|r| r.start() == r.end() && r.start().to_ascii_lowercase() == first)
                .then_some(vec![first])
        }
        _ => None,
    }
}

fn score(v: &Keys) -> usize {
    v.iter().map(Vec::len).min().unwrap_or(0)
}

fn normalize_keys(mut keys: Keys) -> Keys {
    crate::sort_dedup(&mut keys);
    // Drop any key that contains a shorter key already in the disjunction,
    // since matching the longer literal implies matching the shorter one.
    let mut compact: Keys = Vec::with_capacity(keys.len());
    for k in keys {
        if !compact.iter().any(|short| memchr::memmem::find(&k, short).is_some()) {
            compact.retain(|existing| memchr::memmem::find(existing, &k).is_none());
            compact.push(k);
        }
    }
    crate::sort_stable(&mut compact);
    compact
}

fn keys_disjoint(a: &Keys, b: &Keys) -> bool {
    !a.iter().any(|x| {
        b.iter()
            .any(|y| memchr::memmem::find(x, y).is_some() || memchr::memmem::find(y, x).is_some())
    })
}

/// Extract a conjunction of required literal disjunctions from `h`.
///
/// Every returned `Keys` group `G` satisfies the invariant: every byte string
/// matched by `h` (ASCII-lowercased) contains at least one literal in `G`.
fn required_groups(h: &Hir) -> Vec<Keys> {
    const MAX_GROUPS: usize = 16;
    const MAX_UNION_KEYS: usize = 16;
    if let Some(k) = fixed(h) {
        return if k.len() >= 2 { vec![vec![k]] } else { Vec::new() };
    }
    match h.kind() {
        HirKind::Capture(c) => required_groups(&c.sub),
        HirKind::Repetition(r) if r.min > 0 => required_groups(&r.sub),
        HirKind::Concat(parts) => {
            let mut out: Vec<Keys> = Vec::new();
            let mut run = Vec::new();
            let push_group = |out: &mut Vec<Keys>, g: Keys| {
                if g.is_empty() || out.contains(&g) {
                    return;
                }
                if out.len() < MAX_GROUPS {
                    out.push(g);
                }
            };
            for p in parts {
                if let Some(k) = fixed(p) {
                    run.extend(k);
                    continue;
                }
                if run.len() >= 2 {
                    push_group(&mut out, vec![std::mem::take(&mut run)]);
                } else {
                    run.clear();
                }
                for g in required_groups(p) {
                    push_group(&mut out, g);
                }
            }
            if run.len() >= 2 {
                push_group(&mut out, vec![run]);
            }
            out
        }
        HirKind::Alternation(parts) => {
            if parts.is_empty() {
                return Vec::new();
            }
            let mut branch_groups = Vec::with_capacity(parts.len());
            for p in parts {
                let g = required_groups(p);
                if g.is_empty() {
                    return Vec::new();
                }
                branch_groups.push(g);
            }
            let mut out: Vec<Keys> = Vec::new();
            for seed in &branch_groups[0] {
                let mut acc = normalize_keys(seed.clone());
                let mut ok = !acc.is_empty() && acc.len() <= MAX_UNION_KEYS && score(&acc) >= 2;
                if ok {
                    for bg in &branch_groups[1..] {
                        let mut best: Option<(bool, usize, usize, Keys)> = None;
                        for g in bg {
                            let mut combined = acc.clone();
                            combined.extend(g.iter().cloned());
                            let u = normalize_keys(combined);
                            let sc = score(&u);
                            if sc < 2 || u.len() > MAX_UNION_KEYS {
                                continue;
                            }
                            let unchanged = u == acc;
                            let cand = (unchanged, sc, usize::MAX - u.len(), u);
                            if best
                                .as_ref()
                                .is_none_or(|b| (cand.0, cand.1, cand.2) > (b.0, b.1, b.2))
                            {
                                best = Some(cand);
                                if unchanged {
                                    break;
                                }
                            }
                        }
                        if let Some((_, _, _, u)) = best {
                            acc = u;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && !out.contains(&acc) {
                    out.push(acc);
                    if out.len() >= MAX_GROUPS {
                        break;
                    }
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn pick_co_anchors(groups: &[Keys], anchors: &Keys, keywords: &Keys) -> Keys {
    let anchors_overlap_kw = !keywords.is_empty() && !keys_disjoint(anchors, keywords);
    let mut best: Option<(bool, usize, usize, Keys)> = None;
    for g in groups {
        if g.is_empty() || g.len() > 8 || score(g) < 3 {
            continue;
        }
        if !keys_disjoint(g, anchors) {
            continue;
        }
        let fresh_vs_keywords =
            anchors_overlap_kw && (keywords.is_empty() || keys_disjoint(g, keywords));
        let cand = (fresh_vs_keywords, score(g), usize::MAX - g.len(), g.clone());
        if best.as_ref().is_none_or(|b| (cand.0, cand.1, cand.2) > (b.0, b.1, b.2)) {
            best = Some(cand);
        }
    }
    best.map(|(_, _, _, g)| g).unwrap_or_default()
}

fn required(h: &Hir) -> Option<Keys> {
    if let Some(k) = fixed(h) {
        return Some(vec![k]);
    }
    match h.kind() {
        HirKind::Capture(c) => required(&c.sub),
        HirKind::Repetition(r) if r.min > 0 => required(&r.sub),
        HirKind::Alternation(parts) => {
            let mut keys = vec![];
            for p in parts {
                keys.extend(required(p)?);
                if keys.len() > 64 {
                    return None;
                }
            }
            Some(keys)
        }
        HirKind::Concat(parts) => {
            let mut best = vec![];
            let mut run = vec![];
            for p in parts {
                if let Some(k) = fixed(p) {
                    run.extend(k);
                    continue;
                }
                if run.len() > score(&best) {
                    best = vec![std::mem::take(&mut run)]
                } else {
                    run.clear()
                }
                if let Some(k) = required(p)
                    && score(&k) >= score(&best)
                    // A mandatory literal is often more selective than
                    // several alternative suffixes (e.g. service names).
                    && !(best.len() == 1 && score(&best) >= 5 && k.len() > 1)
                {
                    best = k
                }
            }
            if run.len() > score(&best) {
                best = vec![run]
            }
            (!best.is_empty()).then_some(best)
        }
        _ => None,
    }
}

// A literal that occurs in every alternative is often more selective than
// the union of independently chosen literals (for example auth + value).
fn requires(h: &Hir, key: &[u8]) -> bool {
    if let Some(bytes) = fixed(h) {
        return memchr::memmem::find(&bytes, key).is_some();
    }
    match h.kind() {
        HirKind::Capture(c) => requires(&c.sub, key),
        HirKind::Repetition(r) => r.min > 0 && requires(&r.sub, key),
        HirKind::Alternation(parts) => parts.iter().all(|p| requires(p, key)),
        HirKind::Concat(parts) => {
            let mut run = Vec::new();
            for p in parts {
                if let Some(k) = fixed(p) {
                    run.extend(k);
                } else {
                    if memchr::memmem::find(&run, key).is_some() || requires(p, key) {
                        return true;
                    }
                    run.clear();
                }
            }
            memchr::memmem::find(&run, key).is_some()
        }
        _ => false,
    }
}

// The ASCII bytes that can follow a fixed prefix. Nullable pieces also
// admit the following piece. Leave non-ASCII and end-of-input to regex.
fn successors(parts: &[Hir], tail: u128) -> u128 {
    fn first(h: &Hir) -> u128 {
        match h.kind() {
            HirKind::Literal(l) => {
                l.0.first().and_then(|&c| 1u128.checked_shl(u32::from(c))).unwrap_or(u128::MAX)
            }
            HirKind::Class(Class::Bytes(c)) => c
                .ranges()
                .iter()
                .flat_map(|r| r.start()..=r.end().min(127))
                .fold(0, |bits, b| bits | (1u128 << b)),
            HirKind::Class(_) => u128::MAX,
            HirKind::Capture(c) => first(&c.sub),
            HirKind::Repetition(r) => first(&r.sub),
            HirKind::Alternation(a) => a.iter().fold(0, |bits, h| bits | first(h)),
            HirKind::Concat(a) => successors(a, 0),
            HirKind::Empty | HirKind::Look(_) => 0,
        }
    }
    let mut bits = 0;
    for part in parts {
        bits |= first(part);
        if part.properties().minimum_len().is_some_and(|n| n > 0) {
            return bits;
        }
    }
    bits | tail
}

// Extract a mandatory leading word after up to one arbitrary byte. Preserve
// the start range even for optional delimiters and avoid expanding classes.
fn leading(h: &Hir, pre: Prefix) -> Option<Vec<(Vec<u8>, Prefix)>> {
    if let Some(k) = fixed(h) {
        return Some(vec![(k, pre)]);
    }
    match h.kind() {
        HirKind::Capture(c) => leading(&c.sub, pre),
        HirKind::Repetition(r) if r.min > 0 => {
            leading(&r.sub, Prefix { after: u128::MAX, run: 0, ..pre })
        }
        HirKind::Alternation(parts) => {
            let mut out = Vec::new();
            for part in parts {
                out.extend(leading(part, pre)?);
                if out.len() > 16 {
                    return None;
                }
            }
            Some(out)
        }
        HirKind::Concat(parts) => {
            let mut pos = pre;
            for (idx, part) in parts.iter().enumerate() {
                if let Some(mut keys) = leading(
                    part,
                    Prefix { after: successors(&parts[idx + 1..], pre.after), run: 0, ..pos },
                ) {
                    // A suffix can be appended only when the extracted prefix
                    // reaches the end of this part in every alternative.
                    if keys.iter().all(|(k, p)| {
                        p.min == pos.min
                            && p.max == pos.max
                            && Some(k.len()) == part.properties().minimum_len()
                            && Some(k.len()) == part.properties().maximum_len()
                    }) {
                        let mut end = idx + 1;
                        for suffix in parts[idx + 1..].iter().map_while(fixed) {
                            end += 1;
                            for (key, _) in &mut keys {
                                key.extend(&suffix);
                            }
                        }
                        let next = successors(&parts[end..], pre.after);
                        let length = parts.get(end).map_or(0, |h| match run(h, token) {
                            (n, true) => n.min(RUN_LIMIT),
                            _ => 0,
                        });
                        for (_, p) in &mut keys {
                            p.after = next;
                            p.run = length;
                        }
                    }
                    // regex-syntax often factors out a shared first byte in
                    // alternatives. Recover it to index whole leading words.
                    if part.properties().maximum_len() == Some(1)
                        && keys.iter().all(|(k, _)| k.len() == 1)
                        && let Some(next) = parts.get(idx + 1)
                        && let Some(rest) = leading(
                            next,
                            Prefix {
                                after: successors(&parts[idx + 2..], pre.after),
                                run: 0,
                                ..pos
                            },
                        )
                        && rest.iter().all(|(_, p)| p.min == pos.min && p.max == pos.max)
                        && keys.len() * rest.len() <= 16
                    {
                        return Some(
                            keys.iter()
                                .flat_map(|(k, _)| {
                                    rest.iter().map(move |(tail, pre)| {
                                        let mut combined = k.clone();
                                        combined.extend_from_slice(tail);
                                        (combined, *pre)
                                    })
                                })
                                .collect(),
                        );
                    }
                    return Some(keys);
                }
                pos.min = pos.min.checked_add(part.properties().minimum_len()?)?;
                pos.max = pos.max.checked_add(part.properties().maximum_len()?)?;
                if pos.max > 1 {
                    return None;
                }
            }
            None
        }
        _ => None,
    }
}

fn byte_bound(h: &Hir, byte: u8) -> Option<usize> {
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => Some(0),
        HirKind::Literal(l) => Some(memchr::memchr_iter(byte, &l.0).count()),
        HirKind::Class(Class::Bytes(c)) => {
            Some(usize::from(c.ranges().iter().any(|r| r.start() <= byte && byte <= r.end())))
        }
        HirKind::Class(_) => Some(1),
        HirKind::Capture(c) => byte_bound(&c.sub, byte),
        HirKind::Repetition(r) => match byte_bound(&r.sub, byte)? {
            0 => Some(0),
            n => n.checked_mul(r.max? as usize),
        },
        HirKind::Alternation(a) => a.iter().try_fold(0, |n, p| Some(n.max(byte_bound(p, byte)?))),
        HirKind::Concat(a) => a.iter().try_fold(0usize, |n, p| n.checked_add(byte_bound(p, byte)?)),
    }
}

// Minimum guaranteed uninterrupted run of allowed characters. The second
// component is true if *every* byte in the entire sub-expression qualifies.
fn run(h: &Hir, allowed: fn(u8) -> bool) -> (usize, bool) {
    match h.kind() {
        HirKind::Literal(l) if l.0.iter().copied().all(allowed) => (l.0.len(), true),
        HirKind::Class(Class::Bytes(c))
            if c.ranges().iter().all(|r| (r.start()..=r.end()).all(allowed)) =>
        {
            (1, true)
        }
        HirKind::Capture(c) => run(&c.sub, allowed),
        HirKind::Repetition(r) => {
            let (n, all) = run(&r.sub, allowed);
            (
                if all {
                    n.saturating_mul(r.min as usize)
                } else if r.min > 0 {
                    n
                } else {
                    0
                },
                all,
            )
        }
        HirKind::Alternation(a) => a
            .iter()
            .map(|p| run(p, allowed))
            .fold((usize::MAX, true), |(n, a), (m, b)| (n.min(m), a && b)),
        HirKind::Concat(a) => {
            let (mut best, mut current, mut whole) = (0, 0usize, true);
            for p in a {
                let (m, all) = run(p, allowed);
                if all {
                    current = current.saturating_add(m)
                } else {
                    current = 0;
                    whole = false;
                }
                best = best.max(m).max(current);
            }
            (best, whole)
        }
        _ => (0, false),
    }
}

// Look for a required long word immediately followed by fixed punctuation.
// Even a regex with an unbounded prefix cannot match without that suffix.
fn word_end(h: &Hir) -> Option<WordEnd> {
    match h.kind() {
        HirKind::Capture(c) => word_end(&c.sub),
        HirKind::Repetition(r) if r.min > 0 => word_end(&r.sub),
        HirKind::Concat(parts) => {
            for (i, pair) in parts.windows(2).enumerate() {
                if let (n, true) = run(&pair[0], token)
                    && n >= 16
                    && let Some(suffix) = fixed(&pair[1])
                    && suffix.first().is_some_and(|&b| b.is_ascii_punctuation() && !token(b))
                {
                    let following = match parts.get(i + 2).map(|h| run(h, token)) {
                        Some((len, true)) => len,
                        _ => 0,
                    };
                    return Some(WordEnd {
                        len: n,
                        hex: run(&pair[0], |b| b.is_ascii_hexdigit()).1,
                        suffix,
                        following,
                    });
                }
            }
            parts.iter().find_map(word_end)
        }
        _ => None,
    }
}

// If the literal is unavoidable, bound its position relative to the start.
// Repetitions only need the first iteration. Unbounded leading text makes
// a test inconclusive, and in that case no candidate is eliminated.
fn required_position(h: &Hir, byte: u8) -> Option<(usize, usize)> {
    match h.kind() {
        HirKind::Literal(l) => l.0.iter().position(|&b| b == byte).map(|i| (i, i)),
        HirKind::Capture(c) => required_position(&c.sub, byte),
        HirKind::Repetition(r) if r.min > 0 => required_position(&r.sub, byte),
        HirKind::Concat(list) => {
            let (mut lo, mut hi) = (0usize, 0usize);
            for child in list {
                if let Some((a, b)) = required_position(child, byte) {
                    return Some((lo.checked_add(a)?, hi.checked_add(b)?));
                }
                lo = lo.checked_add(child.properties().minimum_len()?)?;
                hi = hi.checked_add(child.properties().maximum_len()?)?;
            }
            None
        }
        HirKind::Alternation(list) => {
            let (mut lo, mut hi) = (usize::MAX, 0);
            for child in list {
                let (a, b) = required_position(child, byte)?;
                lo = lo.min(a);
                hi = hi.max(b);
            }
            (lo <= hi).then_some((lo, hi))
        }
        _ => None,
    }
}

// Collect only punctuation present on every branch.
fn punctuation(h: &Hir) -> u128 {
    match h.kind() {
        HirKind::Literal(l) => {
            l.0.iter().copied().filter(u8::is_ascii_punctuation).fold(0, |m, c| m | (1u128 << c))
        }
        HirKind::Capture(c) => punctuation(&c.sub),
        HirKind::Repetition(r) if r.min > 0 => punctuation(&r.sub),
        HirKind::Alternation(parts) => {
            parts.iter().map(punctuation).reduce(|a, b| a & b).unwrap_or(0)
        }
        HirKind::Concat(parts) => parts.iter().map(punctuation).fold(0, |a, b| a | b),
        _ => 0,
    }
}

fn offsets(h: &Hir, prefix: Prefix, keys: &Keys) -> Option<Vec<(Vec<u8>, Prefix)>> {
    if let Some(k) = fixed(h) {
        return keys.contains(&k).then_some(vec![(k, prefix)]);
    }
    match h.kind() {
        HirKind::Capture(c) => offsets(&c.sub, prefix, keys),
        HirKind::Repetition(r) if r.min > 0 => offsets(&r.sub, prefix, keys),
        HirKind::Alternation(parts) => {
            let mut all = vec![];
            for p in parts {
                all.extend(offsets(p, prefix, keys)?);
                if all.len() > 64 {
                    return None;
                }
            }
            Some(all)
        }
        HirKind::Concat(parts) => {
            let mut pre = prefix;
            let mut iter = parts.iter().peekable();
            while let Some(part) = iter.next() {
                if let Some(mut k) = fixed(part) {
                    while let Some(v) = iter.peek().and_then(|p| fixed(p)) {
                        k.extend(v);
                        iter.next();
                    }
                    if keys.contains(&k) {
                        return Some(vec![(k, pre)]);
                    }
                    if pre.max == 0 && k.first().is_some_and(u8::is_ascii_punctuation) {
                        pre.first = Some(k[0]);
                    }
                    pre.min = pre.min.checked_add(k.len())?;
                    pre.max = pre.max.checked_add(k.len())?;
                } else {
                    if let Some(found) = offsets(part, pre, keys) {
                        return Some(found);
                    }
                    pre.min = pre.min.checked_add(part.properties().minimum_len()?)?;
                    pre.max = pre.max.checked_add(part.properties().maximum_len()?)?;
                }
                if pre.max > 128 || (pre.first.is_none() && pre.max - pre.min > 1) {
                    return None;
                }
            }
            None
        }
        _ => None,
    }
}

/// Plan per-rule literal, prefix, punctuation, span, and character-run limits.
pub fn plan(rules: &[Arc<Rule>]) -> Plan {
    let hirs: Vec<Option<Hir>> = rules
        .iter()
        .map(|r| {
            if r.syntax().betterleaks_path_only {
                return None;
            }
            let pattern = r.syntax().uncommented_pattern();
            if pattern.is_empty() {
                return None;
            }
            regex_syntax::ParserBuilder::new()
                .utf8(false)
                .unicode(false)
                .build()
                .parse(&pattern)
                .ok()
        })
        .collect();
    plan_with_hirs(rules, &hirs)
}

/// Plan per-rule limits for one rule using a pre-parsed HIR.
pub(crate) fn plan_one(rule: &Rule, hir: Option<&Hir>) -> Limits {
    let mut plan = Limits::default();
    if rule.syntax().betterleaks_path_only {
        plan.disabled = true;
        return plan;
    }
    let pattern = rule.syntax().uncommented_pattern();
    if pattern.is_empty() {
        plan.disabled = true;
        return plan;
    }
    // Only gate keywords in the ASCII-case-insensitive DFA when every
    // keyword is non-empty ASCII; non-ASCII keywords fall back to
    // Rule::matches_keywords during confirmation.
    let kws = &rule.syntax().keywords;
    if !kws.is_empty() && kws.iter().all(|s| !s.is_empty() && s.is_ascii()) {
        plan.keywords = kws.iter().map(|k| k.as_bytes().to_ascii_lowercase()).collect();
    }
    if let Some(h) = hir {
        plan.anchors = required(h).filter(|v| score(v) >= 2).unwrap_or_default();
        let mask = punctuation(h);
        plan.required_bytes = (0..128u8).filter(|c| mask & (1u128 << c) != 0).collect();
        crate::sort_dedup(&mut plan.anchors);
        plan.bytes = h.properties().maximum_len().filter(|&n| n <= 8192);
        plan.lines = byte_bound(h, b'\n').filter(|&n| n <= 64);
        plan.hex = run(h, |b| b.is_ascii_hexdigit()).0.min(RUN_LIMIT);
        plan.word = run(h, token).0.min(RUN_LIMIT);
        if plan.word >= 16 {
            plan.word_end = word_end(h);
        }
        if plan.keywords.len() == 1
            && plan.keywords[0].len() >= 4
            && plan.anchors.len() > 1
            && plan.anchors.contains(&plan.keywords[0])
            && requires(h, &plan.keywords[0])
        {
            plan.anchors = plan.keywords.clone();
        }
        let start = Prefix { min: 0, max: 0, first: None, after: u128::MAX, run: 0 };
        if !plan.anchors.is_empty() && plan.word < 14 && plan.hex < 8 {
            plan.prefixes = offsets(h, start, &plan.anchors).unwrap_or_default();
        }
        if plan.prefixes.is_empty()
            && let Some(head) = leading(h, start)
            && !head.is_empty()
            // Preserve selective alternatives when a shared protocol
            // prefix would replace a longer, mandatory hostname.
            && (plan.lines.is_none()
                || plan.anchors.len() <= 1
                || head.iter().map(|(k, _)| k.len()).max()
                    >= plan.anchors.iter().map(Vec::len).max())
            && head.iter().all(|(k, pre)| {
                (k.len() >= 3
                    && (k.len() >= score(&plan.anchors)
                        || (plan.bytes.is_none() && plan.lines.is_none())))
                    || (k.len() >= 2
                        && plan.anchors.len() > 1
                        && (plan.bytes.is_some_and(|b| b > 1024) || pre.run >= 16))
            })
        {
            plan.anchors = head.iter().map(|(k, _)| k.clone()).collect();
            crate::sort_dedup(&mut plan.anchors);
            plan.prefixes = head;
        }
        if plan.prefixes.is_empty() {
            let groups = required_groups(h);
            if !plan.anchors.is_empty() {
                plan.anchors = normalize_keys(plan.anchors);
            }
            for g in &groups {
                let sc = score(g);
                if sc >= 2
                    && (sc > score(&plan.anchors)
                        || (sc == score(&plan.anchors) && g.len() < plan.anchors.len()))
                {
                    plan.anchors = g.clone();
                }
            }
            if !plan.anchors.is_empty() {
                plan.co_anchors = pick_co_anchors(&groups, &plan.anchors, &plan.keywords);
            }
        }
        if !plan.prefixes.is_empty() && plan.bytes.is_none() {
            for &b in &plan.required_bytes {
                if let Some((lo, hi)) = required_position(h, b)
                    && hi <= 512
                {
                    plan.required_positions.push((b, lo, hi + 1));
                }
            }
        }
        if !plan.prefixes.is_empty() && plan.bytes.is_some_and(|max| max <= 256) && plan.word < 14 {
            let n = run(h, padded_token).0;
            if n >= 16 {
                plan.padded = n;
            }
        }
    }
    plan
}

/// Plan per-rule limits using pre-parsed HIRs so callers validating rule regex
/// syntax do not parse every rule twice at startup.
pub(crate) fn plan_with_hirs(rules: &[Arc<Rule>], hirs: &[Option<Hir>]) -> Plan {
    debug_assert_eq!(rules.len(), hirs.len());
    rules.iter().zip(hirs.iter()).map(|(r, hir)| plan_one(r, hir.as_ref())).collect()
}

#[cfg(test)]
mod bounds_tests {
    use std::ops::Range;

    use super::*;

    #[test]
    fn bounds_ascending_matches_bounds_for_multiline_and_single_line_inputs() {
        let mut mixed = vec![b'a'; BLOCK * 10 + 17];
        for pos in [BLOCK - 1, BLOCK * 2 + 5, BLOCK * 5, BLOCK * 8 + 100] {
            mixed[pos] = b'\n';
        }
        let single_line = vec![b'x'; BLOCK * 12 + 3];

        for data in [&mixed, &single_line] {
            let num_blocks = data.len().div_ceil(BLOCK);
            for (bytes, lines) in [
                (None, None),
                (None, Some(0)),
                (None, Some(1)),
                (None, Some(2)),
                (Some(64), Some(1)),
                (Some(512), None),
            ] {
                let p = Limits {
                    disabled: false,
                    keywords: Keys::default(),
                    required_bytes: Vec::new(),
                    required_positions: Vec::new(),
                    word_end: None,
                    padded: 0,
                    anchors: Keys::default(),
                    co_anchors: Keys::default(),
                    prefixes: Vec::new(),
                    bytes,
                    lines,
                    hex: 0,
                    word: 0,
                };
                let mut prev = None;
                let mut prev_expected: Option<Range<usize>> = None;
                for block in 0..num_blocks {
                    let expected = Gate::bounds(&p, data, block);
                    let (actual, same) = Gate::bounds_ascending(&p, data, block, &mut prev);
                    assert_eq!(actual, expected, "block={block} bytes={bytes:?} lines={lines:?}");
                    assert_eq!(same, prev_expected.as_ref() == Some(&expected));
                    prev_expected = Some(expected);
                }
            }
        }
    }

    #[test]
    fn co_anchors_prune_absent_or_distant_conjunctive_literals() {
        let pattern = r"(?i)(?:[a-z_]*(?:zoom)[_.-]?(?:client_secret|app_secret|client_credential)[ \t]*=[ \t]*([a-z0-9]{16})|[a-z_]*(?:zoom)(?:[^\n]*\n){0,2}[^\n]*(?:secret|credential)[ \t]*=[ \t]*([a-z0-9]{16}))";
        let hir = regex_syntax::ParserBuilder::new()
            .utf8(false)
            .unicode(false)
            .build()
            .parse(pattern)
            .unwrap();
        let groups = required_groups(&hir);
        assert!(groups.iter().any(|g| g == &vec![b"zoom".to_vec()]), "groups={groups:?}");
        assert!(
            groups.iter().any(|g| g == &vec![b"credential".to_vec(), b"secret".to_vec()]),
            "groups={groups:?}"
        );
        let co = pick_co_anchors(&groups, &vec![b"zoom".to_vec()], &vec![b"zoom".to_vec()]);
        assert_eq!(co, vec![b"credential".to_vec(), b"secret".to_vec()]);

        let mut syntax = crate::rule::RuleSyntax::new("test.zoom", "test zoom", pattern);
        syntax.keywords = vec!["zoom".into()];
        let rule = Arc::new(crate::rule::Rule::new(syntax));
        let limits = plan(std::slice::from_ref(&rule));
        assert!(!limits[0].co_anchors.is_empty());
        let gate = Gate::build(limits).unwrap();

        // Missing co-anchor ("secret"/"credential"): rejected at blob level.
        let css = b"body { zoom: 1; background: abcdefgh1234567890; }\n";
        assert!(gate.scan_regions(css, |_| true).0.is_empty());

        // Anchor and co-anchor far apart (> 2 lines & > 1 block): pruned at window level.
        let mut far = b"body { zoom: 1; }\n".to_vec();
        for _ in 0..40 {
            far.extend_from_slice(b"filler line without matching literals 0123456789abcdef\n");
        }
        far.extend_from_slice(b"other_secret = abcdefgh12345678\n");
        assert!(gate.scan_regions(&far, |_| true).0.is_empty());

        // Anchor and co-anchor within 2 lines (even across a 256-byte block boundary): kept.
        let mut near = vec![b' '; BLOCK - 10];
        near.extend_from_slice(b"zoom\n");
        near.extend_from_slice(b"  client_credential = abcdefgh12345678\n");
        let (regions, _) = gate.scan_regions(&near, |_| true);
        assert_eq!(regions.len(), 1);
    }

    #[test]
    fn word_end_prunes_anchored_rules_missing_terminal_suffix() {
        let pattern =
            r"(?i)\b(?:AccountKey|(?:storage[_.-]*)?key)\b(?s:.{0,24}?)([A-Za-z0-9+/]{86}==)";
        let mut syntax = crate::rule::RuleSyntax::new("test.azure", "test azure", pattern);
        syntax.keywords = vec!["storage".into()];
        let rule = Arc::new(crate::rule::Rule::new(syntax));
        let limits = plan(std::slice::from_ref(&rule));
        assert!(limits[0].word_end.is_some());
        let gate = Gate::build(limits).unwrap();

        let no_eq = format!("storage key = {}\n", "A".repeat(88));
        assert!(gate.scan_regions(no_eq.as_bytes(), |_| true).0.is_empty());

        let with_eq = format!("storage key = {}==\n", "A".repeat(86));
        assert_eq!(gate.scan_regions(with_eq.as_bytes(), |_| true).0.len(), 1);
    }

    #[test]
    fn builtin_catalog_uses_dense_dfa_and_extracts_oauth_co_anchors() {
        let rules: Vec<Arc<Rule>> = crate::get_builtin_rules(None)
            .unwrap()
            .into_iter()
            .map(|s| Arc::new(Rule::new(s)))
            .collect();
        let limits = plan(&rules);
        let gate = Gate::build(limits.clone()).unwrap();
        let (patterns, dense_states, _always) = gate.debug_stats();
        assert!(
            dense_states.is_some(),
            "built-in catalog dense DFA overflowed ROWS ({patterns} patterns)"
        );
        for id in [
            "betterleaks.linkedin-client-secret",
            "betterleaks.zoom-client-secret",
            "betterleaks.twitter-api-secret",
            "betterleaks.twitter-oauth2-client-secret",
            "betterleaks.lob-api-key",
            "kingfisher.modal-oauth-client-secret",
            "kingfisher.modal-oauth-refresh-token",
        ] {
            let idx = rules.iter().position(|r| r.id() == id).expect(id);
            assert!(
                !limits[idx].co_anchors.is_empty(),
                "expected co_anchors for {id}, got anchors={:?}",
                limits[idx]
                    .anchors
                    .iter()
                    .map(|k| String::from_utf8_lossy(k).into_owned())
                    .collect::<Vec<_>>()
            );
        }
        let az_idx =
            rules.iter().position(|r| r.id() == "betterleaks.azure-storage-account-key").unwrap();
        assert!(limits[az_idx].word_end.is_some());
    }
}

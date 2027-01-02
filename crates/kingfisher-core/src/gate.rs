//! Runtime pure-Rust SIMD + 6-lane Aho-Corasick prefilter gate.
//!
//! Lives in `kingfisher-core` so its hot byte-scanning loops compile at
//! `opt-level = 3` while cold rule loaders and HIR regex planning remain at
//! `opt-level = "z"` in `kingfisher-rules`.

mod runs;

use std::ops::Range;

use aho_corasick::{
    Anchored,
    automaton::{Automaton, StateID},
    dfa::DFA,
};

pub use runs::{EncodedRanges, encoded_ranges};

#[doc(hidden)]
pub const RUN_LIMIT: usize = 128;
#[doc(hidden)]
pub const BLOCK: usize = 256;

#[doc(hidden)]
pub type Keys = Vec<Vec<u8>>;

#[doc(hidden)]
pub type Plan = Vec<Limits>;

#[doc(hidden)]
#[inline(always)]
pub const fn token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'_' | b'-')
}

// A class such as [a-zA-Z0-9/+=] can include padding anywhere.
// Probe from the right edge. A separator rules out every possible
// length-n interval that starts before or at it in the current window.
#[doc(hidden)]
#[inline(always)]
pub fn padded_token(c: u8) -> bool {
    c == b'=' || token(c)
}

#[inline(always)]
fn has_padded_run(mut data: &[u8], n: usize) -> bool {
    while let Some(window) = data.get(..n) {
        let Some(pos) = window.iter().rposition(|&c| !padded_token(c)) else {
            return true;
        };
        data = &data[pos + 1..];
    }
    false
}

#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct Prefix {
    pub min: usize,
    pub max: usize,
    pub first: Option<u8>,
    pub after: u128,
    // Guaranteed contiguous token bytes immediately after the prefix.
    pub run: usize,
}

#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct WordEnd {
    pub len: usize,
    pub hex: bool,
    pub suffix: Vec<u8>,
    pub following: usize,
}

impl WordEnd {
    pub fn possible(&self, data: &[u8]) -> bool {
        let Some(tail) = data.get(self.len..) else {
            return false;
        };
        memchr::memchr_iter(self.suffix[0], tail).any(|idx| {
            let rest = &tail[idx..];
            rest.get(..self.suffix.len()).is_some_and(|s| s.eq_ignore_ascii_case(&self.suffix))
                && rest[self.suffix.len()..]
                    .get(..self.following)
                    .is_some_and(|s| s.iter().all(|&b| token(b)))
                && data[idx..idx + self.len]
                    .iter()
                    .rev()
                    .all(|&b| if self.hex { b.is_ascii_hexdigit() } else { token(b) })
        })
    }
}

#[doc(hidden)]
#[derive(Default, Clone, Debug)]
pub struct Limits {
    pub disabled: bool,
    pub keywords: Keys,
    pub required_bytes: Vec<u8>,
    pub required_positions: Vec<(u8, usize, usize)>,
    pub word_end: Option<WordEnd>,
    pub padded: usize,
    pub anchors: Keys,
    pub co_anchors: Keys,
    pub prefixes: Vec<(Vec<u8>, Prefix)>,
    // If neither upper bound is known, the search is over the entire file.
    pub bytes: Option<usize>,
    pub lines: Option<usize>,
    pub hex: usize,
    pub word: usize,
}

/// Candidate regions emitted by [`Gate`] for a single rule index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Search {
    /// Non-overlapping half-open windows in which to search unanchored.
    Windows(Vec<Range<usize>>),
    /// Sorted unique byte offsets at which to attempt an anchored match.
    Starts(Vec<usize>),
}

impl Search {
    /// Approximate heap allocation in bytes for budget accounting.
    pub fn heap_bytes(&self) -> usize {
        match self {
            Self::Windows(windows) => windows.capacity() * size_of::<Range<usize>>(),
            Self::Starts(starts) => starts.capacity() * size_of::<usize>(),
        }
    }

    pub fn shrink_to_fit(&mut self) {
        match self {
            Self::Windows(windows) => windows.shrink_to_fit(),
            Self::Starts(starts) => starts.shrink_to_fit(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Block {
    hex: u8,
    word: u8,
    // Punctuation immediately after a maximal word or hex run. Colliding
    // low bits only keep extra candidates. WordEnd verifies exact bytes.
    terminal: [u8; 2],
}

/// 256-byte SIMD run summaries collected during [`Gate::scan_regions`], reused
/// to locate candidate Base64 windows without re-scanning the full input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EncodingBlocks(Vec<Block>);

impl EncodingBlocks {
    /// Approximate heap allocation in bytes for budget accounting.
    pub fn heap_bytes(&self) -> usize {
        self.0.capacity() * size_of::<Block>()
    }

    pub fn shrink_to_fit(&mut self) {
        self.0.shrink_to_fit();
    }

    /// Yield disjoint byte ranges that could contain a Base64 run (≥ 30
    /// alphabet bytes plus up to 2 `=` padding bytes).
    pub fn windows(&self, len: usize) -> impl Iterator<Item = Range<usize>> {
        let mut i = 0usize;
        std::iter::from_fn(move || {
            if self.0.is_empty() && i == 0 {
                // A literal-only rule set may never request run statistics.
                i = 1;
                return (len >= 30).then_some(0..len);
            }
            while self.0.get(i).is_some_and(|b| b.word < 30) {
                i += 1;
            }
            if i >= self.0.len() {
                return None;
            }
            // Any longer carry would already have qualified the previous
            // block. All continuation blocks qualify until the run ends.
            let start = (i * BLOCK).saturating_sub(29);
            while self.0.get(i).is_some_and(|b| b.word >= 30) {
                i += 1;
            }
            // Include both possible padding bytes. Windows remain disjoint
            // because a skipped block is larger than the two margins.
            Some(start..len.min(i * BLOCK + 2))
        })
    }

    /// Quick check whether any 256-byte block could contain a Base64 run.
    pub fn may_have_base64(&self, len: usize) -> bool {
        if len < 30 {
            return false;
        }
        if self.0.is_empty() {
            return true;
        }
        self.0.iter().any(|b| b.word >= 30)
    }
}

fn block_stats_into(
    data: &[u8],
    stats: &mut Vec<Block>,
    mut word: Option<&mut dyn FnMut(usize, usize)>,
) {
    stats.clear();
    stats.resize(data.len().div_ceil(BLOCK), Block::default());
    runs::collect(data, |start, stop, hex| {
        if !hex && let Some(on_word) = word.as_deref_mut() {
            on_word(start, stop);
        }
        if stop - start >= 16
            && let Some(&b) = data.get(stop)
            && b.is_ascii_punctuation()
            && !token(b)
        {
            stats[(stop - 1) / BLOCK].terminal[hex as usize] |= 1 << (b % 8);
        }
        runs::record(stats, start, stop, hex)
    });
}

// A catalog has hundreds of rules, while a small file typically touches
// only a handful. Keep offset buffers on the scanning thread and clear only
// those touched by this input. No source bytes or rule references survive.
#[derive(Default)]
struct Scratch {
    indices: Vec<usize>,
    seen: Vec<u8>,
    anchors: Vec<Vec<usize>>,
    co_anchors: Vec<Vec<usize>>,
    dense: Vec<bool>,
    co_dense: Vec<bool>,
    keys: Vec<usize>,
    positions: Vec<Vec<usize>>,
    blocks: Vec<Block>,
    pending: [Vec<(u16, usize)>; 5],
}

thread_local! {
    static SCRATCH: std::cell::Cell<Option<Box<Scratch>>> = const { std::cell::Cell::new(None) };
}

impl Scratch {
    fn prepare(&mut self, rules: usize, literals: usize) {
        if self.seen.len() < rules {
            self.seen.resize(rules, 0);
            self.anchors.resize_with(rules, Vec::new);
            self.co_anchors.resize_with(rules, Vec::new);
            self.dense.resize(rules, false);
            self.co_dense.resize(rules, false);
        }
        if self.positions.len() < literals {
            self.positions.resize_with(literals, Vec::new);
        }
    }

    fn recycle(mut self: Box<Self>) {
        // Don't pin a large custom catalog or pathological offset lists
        // between calls in a long-lived SDK thread.
        if self.seen.len() > 4096 || self.positions.len() > 8192 {
            return;
        }
        for i in self.indices.drain(..) {
            self.seen[i] = 0;
            self.dense[i] = false;
            self.co_dense[i] = false;
            Self::clear(&mut self.anchors[i]);
            Self::clear(&mut self.co_anchors[i]);
        }
        for key in self.keys.drain(..) {
            Self::clear(&mut self.positions[key]);
        }
        if self.blocks.capacity() > 4096 {
            self.blocks = Vec::new();
        } else {
            self.blocks.clear();
        }
        for lane in &mut self.pending {
            if lane.capacity() > 128 {
                *lane = Vec::new();
            } else {
                lane.clear();
            }
        }
        SCRATCH.set(Some(self));
    }

    fn clear(offsets: &mut Vec<usize>) {
        if offsets.capacity() > 128 {
            *offsets = Vec::new();
        } else {
            offsets.clear();
        }
    }
}

// For medium-sized dictionaries, encode a DFA transition and its match
// flag in one 16-bit load. Row zero is the start state. A row is indexed
// directly by the input byte, including non-ASCII bytes. Only the original
// automaton knows which (possibly overlapping) patterns a state reports.
const ROWS: usize = 8192;
const MATCH: u16 = 1 << 15;

struct Dense {
    rows: Box<[[u16; 256]]>,
    states: Vec<StateID>,
}

impl Dense {
    // For buffered log lines we only need a bit per block, in any order.
    // Interleave independent slices without retaining a list of matches.
    // Starting each lane with the preceding max_literal_len - 1 bytes
    // preserves matches that begin in one slice and end in another.
    fn mark_blocks(&self, data: &[u8], warm: usize, blocks: &mut [bool]) {
        let rows = &self.rows;
        let mask = rows.len() - 1;
        let step = |state: u16, byte: u8| rows[state as usize & mask][byte as usize];
        let prime = |end: usize| data[end.saturating_sub(warm)..end].iter().copied().fold(0, step);
        let width = data.len() / 5;
        let (a, rest) = data.split_at(width);
        let (b, rest) = rest.split_at(width);
        let (c, rest) = rest.split_at(width);
        let (d, e) = rest.split_at(width);
        let mut sa = 0;
        let mut sb = prime(width);
        let mut sc = prime(width * 2);
        let mut sd = prime(width * 3);
        let mut se = prime(width * 4);
        for i in 0..width {
            sa = step(sa, a[i]);
            sb = step(sb, b[i]);
            sc = step(sc, c[i]);
            sd = step(sd, d[i]);
            se = step(se, e[i]);
            if (sa | sb | sc | sd | se) >= MATCH {
                for (lane, state) in [sa, sb, sc, sd, se].into_iter().enumerate() {
                    if state >= MATCH {
                        blocks[(lane * width + i) / BLOCK] = true;
                    }
                }
            }
        }
        for (i, &byte) in e.iter().enumerate().skip(width) {
            se = step(se, byte);
            if se >= MATCH {
                blocks[(4 * width + i) / BLOCK] = true;
            }
        }
    }

    fn make(ac: &DFA) -> Option<Self> {
        // Avoid a large table for tiny SDK rule sets. Fall back to the
        // original DFA if the reachable states do not fit. State IDs can
        // be sparse, so bound the temporary mapping independently.
        if ac.patterns_len() < 32 || ac.patterns_len() > ROWS {
            return None;
        }
        let start = ac.start_state(Anchored::No).ok()?;
        let mut states = vec![start];
        if start.as_usize() > ROWS * 256 {
            return None;
        }
        let mut ids = vec![u16::MAX; start.as_usize() + 1];
        ids[start.as_usize()] = 0;
        let mut rows: Vec<[u16; 256]> = vec![[0; 256]];
        let mut index = 0;
        while index < states.len() {
            let state = states[index];
            for byte in 0..=255 {
                let target = ac.next_state(Anchored::No, state, byte);
                let i = target.as_usize();
                if i >= ids.len() {
                    if i > ROWS * 256 {
                        return None;
                    }
                    ids.resize(i + 1, u16::MAX);
                }
                if ids[i] == u16::MAX {
                    if states.len() == ROWS {
                        return None;
                    }
                    ids[i] = states.len() as u16 | if ac.is_match(target) { MATCH } else { 0 };
                    states.push(target);
                    rows.push([0; 256]);
                }
                rows[index][byte as usize] = ids[i];
            }
            index += 1;
        }
        let table_len = states.len().next_power_of_two().min(ROWS);
        rows.resize(table_len, [0; 256]);
        Some(Self { rows: rows.into_boxed_slice(), states })
    }
}

/// Multi-rule prefilter gate that narrows each input buffer to exact candidate
/// rule start positions or bounded search windows.
pub struct Gate {
    dense: Option<Dense>,
    ac: DFA,
    // Each entry is `(rule_index, role_flags)` where:
    // bit 0 (1) = keyword, bit 1 (2) = anchor, bit 2 (4) = co_anchor.
    owners: Vec<Vec<(usize, u8)>>,
    starts: Vec<Vec<(usize, Prefix)>>,
    always: Vec<usize>,
    limits: Plan,
}

impl Gate {
    /// Build a gate for the subset of rules where `keep(rule_index)` is true,
    /// preserving original rule indices in returned regions.
    pub fn build_filtered(plan: &Plan, keep: impl Fn(usize) -> bool) -> anyhow::Result<Self> {
        let filtered: Plan = plan
            .iter()
            .enumerate()
            .map(|(i, p)| {
                if p.disabled || !keep(i) {
                    Limits { disabled: true, ..Limits::default() }
                } else {
                    p.clone()
                }
            })
            .collect();
        Self::build(filtered)
    }

    /// Build a gate from a precomputed [`Plan`].
    pub fn build(mut limits: Plan) -> anyhow::Result<Self> {
        // Very short literals flood the automaton with offsets. If the rule
        // already needs a longer keyword plus a token run, use that run as
        // the location bound (or promote co_anchors if present). This only
        // broadens the set of regex searches.
        for p in &mut limits {
            if !p.disabled
                && !p.keywords.is_empty()
                && p.word >= 14
                && p.anchors.iter().any(|a| a.len() <= 2)
                && p.keywords.iter().all(|a| a.len() >= 4)
            {
                p.anchors.clear();
                p.prefixes.clear();
                if !p.co_anchors.is_empty() {
                    std::mem::swap(&mut p.anchors, &mut p.co_anchors);
                }
            }
        }
        let mut map = crate::fx_hash::FxHashMap::<Vec<u8>, Vec<(usize, u8)>>::default();
        let mut always = vec![];
        let mut add_owner = |key: &Vec<u8>, rule: usize, flag: u8| {
            let list = map.entry(key.clone()).or_default();
            if let Some(entry) = list.iter_mut().find(|(r, _)| *r == rule) {
                entry.1 |= flag;
            } else {
                list.push((rule, flag));
            }
        };
        for (i, p) in limits.iter().enumerate() {
            if p.disabled {
                continue;
            }
            if p.keywords.is_empty() && p.anchors.is_empty() && p.co_anchors.is_empty() {
                always.push(i);
            }
            for key in &p.keywords {
                add_owner(key, i, 1);
            }
            for key in &p.anchors {
                add_owner(key, i, 2);
            }
            for key in &p.co_anchors {
                add_owner(key, i, 4);
            }
        }
        type NeedleEntry = (Vec<u8>, Vec<(usize, u8)>);
        let mut entries: Vec<NeedleEntry> = map.into_iter().collect();
        crate::sort_stable_by(&mut entries, |a, b| a.0.cmp(&b.0));
        let mut starts = vec![Vec::new(); entries.len()];
        let mut ids: crate::fx_hash::FxHashMap<&[u8], usize> =
            crate::fx_hash::FxHashMap::with_capacity_and_hasher(entries.len(), Default::default());
        for (i, (k, _)) in entries.iter().enumerate() {
            ids.insert(k.as_slice(), i);
        }
        for (i, p) in limits.iter().enumerate() {
            if p.disabled {
                continue;
            }
            for (key, pre) in &p.prefixes {
                starts[ids[key.as_slice()]].push((i, *pre));
            }
        }
        let ac = DFA::builder()
            .ascii_case_insensitive(true)
            .build(entries.iter().map(|(k, _)| k.as_slice()))?;
        let dense = Dense::make(&ac);
        Ok(Self {
            starts,
            ac,
            dense,
            owners: entries.into_iter().map(|(_, v)| v).collect(),
            always,
            limits,
        })
    }

    #[doc(hidden)]
    pub fn limits(&self) -> &Plan {
        &self.limits
    }

    #[doc(hidden)]
    pub fn debug_stats(&self) -> (usize, Option<usize>, usize) {
        (self.ac.patterns_len(), self.dense.as_ref().map(|d| d.states.len()), self.always.len())
    }

    // A match containing a required literal (or the last byte of a required
    // character run) must fall within this byte or newline radius. Padding at
    // the end allows the actual following byte to decide end assertions.
    #[doc(hidden)]
    #[inline(always)]
    pub fn bounds(p: &Limits, data: &[u8], block: usize) -> Range<usize> {
        let start = block * BLOCK;
        let end = data.len().min(start + BLOCK);
        let mut lo = 0;
        let mut hi = data.len();
        if let Some(n) = p.bytes {
            lo = start.saturating_sub(n);
            hi = hi.min(end + n + 1);
        }
        if let Some(lines) = p.lines
            && (p.bytes.is_none() || lines < 4)
        {
            lo =
                memchr::memrchr_iter(b'\n', &data[lo..start]).nth(lines).map_or(lo, |i| lo + i + 1);
            hi = memchr::memchr_iter(b'\n', &data[end..hi]).nth(lines).map_or(hi, |i| end + i + 1);
        }
        lo..hi
    }

    // Exact incremental variant of `Self::bounds` for strictly ascending blocks.
    // On multi-megabyte single-line blobs (e.g. minified JS or baseline fixtures),
    // consecutive blocks share the same newline bounds; checking only the gap
    // since the previous block keeps total newline scanning O(data.len()) instead
    // of O(data.len()^2).
    #[doc(hidden)]
    #[inline(always)]
    pub fn bounds_ascending(
        p: &Limits,
        data: &[u8],
        block: usize,
        prev: &mut Option<(usize, usize, Range<usize>)>,
    ) -> (Range<usize>, bool) {
        let start = block * BLOCK;
        let end = data.len().min(start + BLOCK);
        if p.bytes.is_none()
            && let Some(lines) = p.lines
            && let Some((prev_start, prev_end, prev_range)) = prev.as_ref()
            && *prev_start <= start
            && *prev_end <= end
        {
            let lo = if memchr::memchr(b'\n', &data[*prev_start..start]).is_none() {
                prev_range.start
            } else {
                memchr::memrchr_iter(b'\n', &data[..start]).nth(lines).map_or(0, |i| i + 1)
            };
            let hi = if memchr::memchr(b'\n', &data[*prev_end..end]).is_none() {
                prev_range.end
            } else {
                memchr::memchr_iter(b'\n', &data[end..])
                    .nth(lines)
                    .map_or(data.len(), |i| end + i + 1)
            };
            let range = lo..hi;
            let same = range == *prev_range;
            *prev = Some((start, end, range.clone()));
            return (range, same);
        }
        let range = Self::bounds(p, data, block);
        let same = prev.as_ref().is_some_and(|(_, _, r)| *r == range);
        *prev = Some((start, end, range.clone()));
        (range, same)
    }

    fn literals(
        &self,
        data: &[u8],
        pending: &mut [Vec<(u16, usize)>; 5],
        mut emit: impl FnMut(usize, usize),
    ) {
        let ac = &self.ac;
        if ac.patterns_len() == 0 {
            return;
        }
        let initial = ac.start_state(Anchored::No).expect("unanchored DFA");
        let warm = ac.max_pattern_len().saturating_sub(1);
        let mut matched = |state, end| {
            for j in 0..ac.match_len(state) {
                let id = ac.match_pattern(state, j);
                emit(id.as_usize(), end - ac.pattern_len(id));
            }
        };
        if let Some(dense) = &self.dense {
            let mask = dense.rows.len() - 1;
            Self::walk_dense(data, warm, &dense.rows, pending, |s, end| {
                matched(dense.states[s as usize & mask], end)
            });
        } else {
            Self::walk(
                data,
                warm,
                initial,
                |s, b| ac.next_state(Anchored::No, s, b),
                |s| ac.is_match(s),
                matched,
            );
        }
    }

    fn walk_dense(
        data: &[u8],
        warm: usize,
        rows: &[[u16; 256]],
        pending: &mut [Vec<(u16, usize)>; 5],
        mut matched: impl FnMut(u16, usize),
    ) {
        if rows.is_empty() {
            return;
        }
        let mask = rows.len() - 1;
        for lane in pending.iter_mut() {
            lane.clear();
        }
        let mut pos: usize = 0;
        let mut left = 0u16;
        let prime = |at: usize| {
            data[at.saturating_sub(warm)..at]
                .iter()
                .fold(0u16, |s, &b| rows[s as usize & mask][b as usize])
        };
        while data.len() - pos >= 6 * warm.max(256) {
            let width = ((data.len() - pos) / 6).min(16384);
            if width < warm {
                break;
            }
            let (a, rest) = data[pos..].split_at(width);
            let (b, rest) = rest.split_at(width);
            let (c, rest) = rest.split_at(width);
            let (d, rest) = rest.split_at(width);
            let (e, rest) = rest.split_at(width);
            let f = &rest[..width];
            let mut s1 = prime(pos + width);
            let mut s2 = prime(pos + width * 2);
            let mut s3 = prime(pos + width * 3);
            let mut s4 = prime(pos + width * 4);
            let mut s5 = prime(pos + width * 5);
            for i in 0..width {
                left = rows[left as usize & mask][a[i] as usize];
                s1 = rows[s1 as usize & mask][b[i] as usize];
                s2 = rows[s2 as usize & mask][c[i] as usize];
                s3 = rows[s3 as usize & mask][d[i] as usize];
                s4 = rows[s4 as usize & mask][e[i] as usize];
                s5 = rows[s5 as usize & mask][f[i] as usize];
                if (left | s1 | s2 | s3 | s4 | s5) >= MATCH {
                    let end = pos + i + 1;
                    if left >= MATCH {
                        matched(left, end);
                    }
                    if s1 >= MATCH {
                        pending[0].push((s1, end + width));
                    }
                    if s2 >= MATCH {
                        pending[1].push((s2, end + 2 * width));
                    }
                    if s3 >= MATCH {
                        pending[2].push((s3, end + 3 * width));
                    }
                    if s4 >= MATCH {
                        pending[3].push((s4, end + 4 * width));
                    }
                    if s5 >= MATCH {
                        pending[4].push((s5, end + 5 * width));
                    }
                }
            }
            for matches in pending.iter_mut() {
                for (s, end) in matches.drain(..) {
                    matched(s, end);
                }
            }
            left = s5;
            pos += 6 * width;
        }
        for (i, &b) in data[pos..].iter().enumerate() {
            left = rows[left as usize & mask][b as usize];
            if left >= MATCH {
                matched(left, pos + i + 1);
            }
        }
    }

    fn walk<T: Copy>(
        data: &[u8],
        warm: usize,
        initial: T,
        step: impl Fn(T, u8) -> T,
        is_match: impl Fn(T) -> bool,
        mut matched: impl FnMut(T, usize),
    ) {
        // Independent DFA states allow overlapping dependent table lookups.
        // Prime each lane with the preceding suffix and assign each match to
        // the lane containing its last byte. Defer states, not individual
        // matches, so even overlapping literals use at most one slot per byte.
        let mut pending: [Vec<_>; 5] = Default::default();
        let mut pos: usize = 0;
        let mut left = initial;
        let prime =
            |at: usize| data[at.saturating_sub(warm)..at].iter().fold(initial, |s, &b| step(s, b));
        while data.len() - pos >= 6 * warm.max(256) {
            let width = ((data.len() - pos) / 6).min(16384);
            if width < warm {
                break;
            }
            let (a, rest) = data[pos..].split_at(width);
            let (b, rest) = rest.split_at(width);
            let (c, rest) = rest.split_at(width);
            let (d, rest) = rest.split_at(width);
            let (e, rest) = rest.split_at(width);
            let f = &rest[..width];
            let mut s1 = prime(pos + width);
            let mut s2 = prime(pos + width * 2);
            let mut s3 = prime(pos + width * 3);
            let mut s4 = prime(pos + width * 4);
            let mut s5 = prime(pos + width * 5);
            for i in 0..width {
                left = step(left, a[i]);
                s1 = step(s1, b[i]);
                s2 = step(s2, c[i]);
                s3 = step(s3, d[i]);
                s4 = step(s4, e[i]);
                s5 = step(s5, f[i]);
                let end = pos + i + 1;
                if is_match(left) {
                    matched(left, end);
                }
                if is_match(s1) {
                    pending[0].push((s1, end + width));
                }
                if is_match(s2) {
                    pending[1].push((s2, end + 2 * width));
                }
                if is_match(s3) {
                    pending[2].push((s3, end + 3 * width));
                }
                if is_match(s4) {
                    pending[3].push((s4, end + 4 * width));
                }
                if is_match(s5) {
                    pending[4].push((s5, end + 5 * width));
                }
            }
            for matches in &mut pending {
                for (s, end) in matches.drain(..) {
                    matched(s, end);
                }
            }
            left = s5;
            pos += 6 * width;
        }
        for (i, &b) in data[pos..].iter().enumerate() {
            left = step(left, b);
            if is_match(left) {
                matched(left, pos + i + 1);
            }
        }
    }

    /// Scan `data` for all rules matching `allowed(rule_index)`, returning
    /// candidate regions and 256-byte Base64/token run summaries.
    pub fn scan_regions(
        &self,
        data: &[u8],
        allowed: impl Fn(usize) -> bool,
    ) -> (Vec<(usize, Search)>, EncodingBlocks) {
        let mut out = Vec::new();
        let blocks = self.scan_regions_into(data, allowed, &mut out);
        (out, blocks)
    }

    /// Scan `data` into a caller-reused output vector, returning 256-byte
    /// Base64/token run summaries.
    pub fn scan_regions_into(
        &self,
        data: &[u8],
        allowed: impl Fn(usize) -> bool,
        out: &mut Vec<(usize, Search)>,
    ) -> EncodingBlocks {
        let (_, blocks) = self.regions_using(data, &allowed, out, true, None);
        EncodingBlocks(blocks)
    }

    /// Scan `data` into a caller-reused output vector without taking run blocks.
    pub fn regions_where_into(
        &self,
        data: &[u8],
        allowed: impl Fn(usize) -> bool,
        out: &mut Vec<(usize, Search)>,
    ) {
        self.regions_using(data, &allowed, out, false, None);
    }

    /// Mark blocks containing a possible witness for a line-local redaction.
    /// A line can be copied only if *all* its blocks are clear. A literal hit
    /// suffices even if it crosses a newline. Rules without literals require
    /// a token or hex run, or force the caller to check every line. LF and CR
    /// break both kinds of run, so batching cannot hide a line-local hit.
    #[doc(hidden)]
    pub fn mark_redaction_blocks(&self, data: &[u8], blocks: &mut [bool]) {
        assert!(blocks.len() >= data.len().div_ceil(BLOCK));
        // The fast run check covers 24 or more word bytes (including
        // hex) and thus Base64 candidates, which need at least 30. If
        // any literal-free rule needs less, check every record normally.
        if self.always.iter().any(|&i| {
            let p = &self.limits[i];
            p.word.max(p.hex) < 24
        }) {
            blocks.fill(true);
            return;
        }
        blocks.fill(false);
        // Hit order and pattern IDs don't matter here. Mark the last
        // matched byte immediately, without retaining any offsets.
        if let Some(dense) = &self.dense {
            let warm = self.ac.max_pattern_len().saturating_sub(1);
            dense.mark_blocks(data, warm, blocks);
        } else if self.ac.patterns_len() != 0 {
            // Sparse/custom catalogs don't have dense rows. A scalar walk
            // avoids buffering ordered hits even for a one-byte keyword.
            let mut state = self.ac.start_state(Anchored::No).expect("unanchored DFA");
            for (at, &byte) in data.iter().enumerate() {
                state = self.ac.next_state(Anchored::No, state, byte);
                if self.ac.is_match(state) {
                    blocks[at / BLOCK] = true;
                }
            }
        }
        runs::mark_long_words(data, blocks);
    }

    /// Scan `data` for redaction, returning the tight span covering all possible
    /// Base64 runs (or `0..data.len()` if run stats were not needed).
    pub fn redaction_regions_into(
        &self,
        data: &[u8],
        allowed: impl Fn(usize) -> bool,
        out: &mut Vec<(usize, Search)>,
    ) -> Range<usize> {
        let mut window = 0..0;
        let mut track = |start: usize, stop: usize| {
            if stop - start >= 30 {
                if window.end == 0 {
                    window.start = start;
                }
                window.end = (stop + 2).min(data.len());
            }
        };
        let (measured, _) = self.regions_using(data, &allowed, out, false, Some(&mut track));
        if measured { window } else { 0..data.len() }
    }

    fn regions_using(
        &self,
        data: &[u8],
        allowed: &dyn Fn(usize) -> bool,
        out: &mut Vec<(usize, Search)>,
        take_blocks: bool,
        mut on_word: Option<&mut dyn FnMut(usize, usize)>,
    ) -> (bool, Vec<Block>) {
        out.clear();
        if data.is_empty() {
            return (false, Vec::new());
        }
        // Taking the workspace instead of holding a TLS borrow also permits
        // a nested scan to use its own scratch space.
        let mut scratch = SCRATCH.take().unwrap_or_default();
        scratch.prepare(self.limits.len(), self.owners.len());
        let Scratch {
            indices,
            seen,
            anchors,
            co_anchors,
            dense,
            co_dense,
            keys,
            positions,
            blocks,
            pending,
        } = &mut *scratch;
        indices.extend_from_slice(&self.always);
        // Bound the space occupied by common literals. With too many
        // offsets fall back to character runs or a complete scan.
        const MAX_OFFSETS: usize = 8192;
        let record = |key: usize, at: usize| {
            let pos = &mut positions[key];
            if pos.is_empty() {
                keys.push(key);
                for &(i, flag) in &self.owners[key] {
                    if seen[i] == 0 {
                        indices.push(i);
                    }
                    seen[i] |= flag;
                }
            }
            if pos.len() > MAX_OFFSETS {
                return;
            }
            if !self.starts[key].is_empty() {
                pos.push(at);
            } else if pos.last() != Some(&(at / BLOCK)) {
                pos.push(at / BLOCK);
            }
        };
        let mut measured = false;
        self.literals(data, pending, record);
        // A keyword can be much more common than the character run
        // required by its regex. Discard impossible rules before collecting,
        // sorting or extending their candidate offsets. A run spanning a
        // boundary contributes its full (saturated) length in its last block.
        const ACTIVE: u8 = 8;
        let mut maximum = None;
        for &i in indices.iter() {
            let p = &self.limits[i];
            if p.disabled
                || (!p.keywords.is_empty() && seen[i] & 1 == 0)
                || (!p.anchors.is_empty() && seen[i] & 2 == 0)
                || (!p.co_anchors.is_empty() && seen[i] & 4 == 0)
                || !allowed(i)
            {
                continue;
            }
            if p.hex >= 8 || p.word >= 14 {
                let max = maximum.get_or_insert_with(|| {
                    if !measured {
                        block_stats_into(data, blocks, on_word.take());
                        measured = true;
                    }
                    blocks.iter().fold(Block::default(), |m, b| Block {
                        terminal: [m.terminal[0] | b.terminal[0], m.terminal[1] | b.terminal[1]],
                        hex: m.hex.max(b.hex),
                        word: m.word.max(b.word),
                    })
                });
                if (p.hex >= 8 && usize::from(max.hex) < p.hex)
                    || (p.word >= 14 && usize::from(max.word) < p.word)
                    || p.word_end.as_ref().is_some_and(|e| {
                        max.terminal[e.hex as usize] & (1 << (e.suffix[0] % 8)) == 0
                    })
                {
                    continue;
                }
            }
            seen[i] |= ACTIVE;
        }
        let active = |i: usize| seen[i] & ACTIVE != 0;
        for &key in keys.iter() {
            let positions = &positions[key];
            if positions.len() > MAX_OFFSETS {
                for &(id, flag) in &self.owners[key] {
                    if flag & 2 != 0 {
                        dense[id] = true;
                    }
                    if flag & 4 != 0 {
                        co_dense[id] = true;
                    }
                }
                continue;
            }
            for &(i, pre) in &self.starts[key] {
                if !active(i) {
                    continue;
                }
                for &at in positions {
                    if anchors[i].len() > MAX_OFFSETS {
                        dense[i] = true;
                        break;
                    }
                    if at < pre.min {
                        continue;
                    }
                    if pre.after != u128::MAX
                        && let Some(&b) =
                            data.get(at + self.ac.pattern_len(aho_corasick::PatternID::must(key)))
                        && b.is_ascii()
                        && pre.after & (1u128 << b) == 0
                    {
                        continue;
                    }
                    if pre.run >= 16 {
                        let start = at + self.ac.pattern_len(aho_corasick::PatternID::must(key));
                        if !data
                            .get(start..start + pre.run)
                            .is_some_and(|v| v.iter().all(|&b| token(b)))
                        {
                            continue;
                        }
                    }
                    let lo = at.saturating_sub(pre.max);
                    let hi = at - pre.min;
                    if let Some(byte) = pre.first {
                        anchors[i]
                            .extend(memchr::memchr_iter(byte, &data[lo..=hi]).map(|n| lo + n));
                    } else {
                        anchors[i].extend(lo..=hi);
                    }
                }
            }
            for &(i, flag) in &self.owners[key] {
                if flag & (2 | 4) == 0 || !active(i) || !self.limits[i].prefixes.is_empty() {
                    continue;
                }
                let push_blocks = |dst: &mut Vec<usize>| {
                    if self.starts[key].is_empty() {
                        dst.extend_from_slice(positions);
                    } else {
                        for &at in positions {
                            if dst.last() != Some(&(at / BLOCK)) {
                                dst.push(at / BLOCK);
                            }
                        }
                    }
                };
                if flag & 2 != 0 {
                    push_blocks(&mut anchors[i]);
                }
                if flag & 4 != 0 {
                    push_blocks(&mut co_anchors[i]);
                }
            }
        }
        for &i in indices.iter() {
            let p = &self.limits[i];
            if !active(i) {
                continue;
            }
            let stats = if (p.hex >= 8 || p.word >= 14) && measured {
                Some(blocks.as_slice())
            } else {
                None
            };
            let qualifies = |b: &Block| {
                if let Some(e) = &p.word_end {
                    let run_ok = if e.hex {
                        usize::from(b.hex) >= e.len.min(RUN_LIMIT)
                    } else {
                        usize::from(b.word) >= e.len.min(RUN_LIMIT)
                    };
                    return run_ok && b.terminal[e.hex as usize] & (1 << (e.suffix[0] % 8)) != 0;
                }
                if p.hex >= 8 { usize::from(b.hex) >= p.hex } else { usize::from(b.word) >= p.word }
            };
            if !dense[i] && !p.prefixes.is_empty() {
                // Prefix hits are possible starts, not proof of a complete
                // match. A mandatory run must end in a block touched by the
                // match. Use the same necessary conditions as window scans.
                let starts = &mut anchors[i];
                if let Some(max) = p.bytes {
                    starts.retain(|&at| {
                        let end = data.len().min(at.saturating_add(max));
                        (p.padded == 0 || has_padded_run(&data[at..end], p.padded))
                            && stats.is_none_or(|v| {
                                v[at / BLOCK..end.div_ceil(BLOCK)].iter().any(qualifies)
                            })
                            && p.required_bytes
                                .iter()
                                .all(|&b| memchr::memchr(b, &data[at..end]).is_some())
                    });
                } else if !p.required_positions.is_empty() {
                    starts.retain(|&at| {
                        p.required_positions.iter().all(|&(b, lo, hi)| {
                            data.get(at + lo..data.len().min(at + hi))
                                .is_some_and(|v| memchr::memchr(b, v).is_some())
                        })
                    });
                } else if p.required_bytes.iter().any(|&b| memchr::memchr(b, data).is_none()) {
                    continue;
                } else if let Some(lines) = p.lines.filter(|&n| n <= 4)
                    && !p.required_bytes.is_empty()
                {
                    // A newline bound can also narrow punctuation checks
                    // for unbounded byte lengths. Limit work per prefix on
                    // very long lines. An inconclusive probe keeps the start.
                    starts.retain(|&at| {
                        let probe = &data[at..data.len().min(at.saturating_add(512))];
                        let end = match memchr::memchr_iter(b'\n', probe).nth(lines) {
                            Some(end) => end,
                            None if at + probe.len() == data.len() => probe.len(),
                            None => return true,
                        };
                        p.required_bytes.iter().all(|&b| memchr::memchr(b, &probe[..end]).is_some())
                    });
                }
                if !starts.is_empty() {
                    starts.sort_unstable();
                    starts.dedup();
                    out.push((i, Search::Starts(std::mem::take(starts))));
                }
                continue;
            }
            let mut windows: Vec<Range<usize>> = vec![];
            let mut add = |range: Range<usize>| {
                if windows.last().is_some_and(|w| w.end >= range.end && w.start <= range.start) {
                    return;
                }
                if p.word_end.as_ref().is_some_and(|end| !end.possible(&data[range.clone()])) {
                    return;
                }
                if p.required_bytes
                    .iter()
                    .any(|&b| memchr::memchr(b, &data[range.clone()]).is_none())
                {
                    return;
                }
                if let Some(last) = windows.last_mut()
                    && last.end >= range.start
                {
                    last.end = last.end.max(range.end);
                } else {
                    windows.push(range);
                }
            };
            let mut prev_bounds: Option<(usize, usize, Range<usize>)> = None;
            if p.bytes.is_none() && p.lines.is_none() {
                add(0..data.len());
            } else {
                if !p.anchors.is_empty() && !dense[i] && p.anchors.len() > 1 {
                    anchors[i].sort_unstable();
                    anchors[i].dedup();
                }
                if !p.co_anchors.is_empty() && !co_dense[i] && p.co_anchors.len() > 1 {
                    co_anchors[i].sort_unstable();
                    co_anchors[i].dedup();
                }
                let a_blocks =
                    (!p.anchors.is_empty() && !dense[i]).then_some(anchors[i].as_slice());
                let b_blocks =
                    (!p.co_anchors.is_empty() && !co_dense[i]).then_some(co_anchors[i].as_slice());
                let (primary, secondary) = match (a_blocks, b_blocks) {
                    (Some(a), Some(b)) if a.len() <= b.len() => (Some(a), Some(b)),
                    (Some(a), Some(b)) => (Some(b), Some(a)),
                    (Some(a), None) => (Some(a), None),
                    (None, Some(b)) => (Some(b), None),
                    (None, None) => (None, None),
                };
                if let Some(blocks) = primary {
                    // If anchors are frequent and runs are rare, expand from
                    // the run instead. Every required literal set and run must
                    // lie inside the same match window.
                    let mut sec_iter = secondary.map(|s| s.iter().copied().peekable());
                    if let Some(stats) = stats
                        && blocks.len() >= 8
                        && blocks.len() >= stats.len() / 128
                        && stats.iter().filter(|b| qualifies(b)).take(blocks.len() / 2).count()
                            < blocks.len() / 2
                    {
                        let mut iter = blocks.iter().copied().peekable();
                        for (j, _) in stats.iter().enumerate().filter(|(_, b)| qualifies(b)) {
                            let (span, same) = Self::bounds_ascending(p, data, j, &mut prev_bounds);
                            if same {
                                continue;
                            }
                            while iter.next_if(|&n| n < span.start / BLOCK).is_some() {}
                            let Some(&next) = iter.peek() else { break };
                            if next * BLOCK >= span.end {
                                continue;
                            }
                            if let Some(s_iter) = sec_iter.as_mut() {
                                while s_iter.next_if(|&n| n < span.start / BLOCK).is_some() {}
                                let Some(&s_next) = s_iter.peek() else { break };
                                if s_next * BLOCK >= span.end {
                                    continue;
                                }
                            }
                            add(span);
                        }
                    } else {
                        for &block in blocks {
                            let (span, same) =
                                Self::bounds_ascending(p, data, block, &mut prev_bounds);
                            if same {
                                continue;
                            }
                            if let Some(s_iter) = sec_iter.as_mut() {
                                while s_iter.next_if(|&n| n < span.start / BLOCK).is_some() {}
                                let Some(&s_next) = s_iter.peek() else { break };
                                if s_next * BLOCK >= span.end {
                                    continue;
                                }
                            }
                            if let Some(stats) = stats
                                && !stats[span.start / BLOCK..span.end.div_ceil(BLOCK)]
                                    .iter()
                                    .any(qualifies)
                            {
                                continue;
                            }
                            add(span);
                        }
                    }
                } else if let Some(stats) = stats {
                    for (j, b) in stats.iter().enumerate() {
                        if qualifies(b) {
                            let (span, same) = Self::bounds_ascending(p, data, j, &mut prev_bounds);
                            if !same {
                                add(span);
                            }
                        }
                    }
                } else {
                    add(0..data.len());
                }
            }
            if !windows.is_empty() {
                out.push((i, Search::Windows(windows)));
            }
        }
        let taken = if take_blocks && measured { std::mem::take(blocks) } else { Vec::new() };
        scratch.recycle();
        (measured, taken)
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    #[test]
    fn buffered_hits_cover_every_lane_vector_and_block_boundary() {
        let gate = Gate::build(vec![
            Limits {
                keywords: (0..40).map(|n| format!("key{n:02}").into_bytes()).collect(),
                ..Limits::default()
            },
            Limits { word: 24, ..Limits::default() },
        ])
        .unwrap();
        assert!(gate.dense.is_some());
        let mut input = [b'.'; BLOCK * 10 + 7];
        let mut blocks = [false; 11];
        gate.mark_redaction_blocks(&input, &mut blocks);
        assert!(!blocks.contains(&true));
        // A single mark in a block touched by the record is sufficient.
        for witness in [&b"KEY39"[..], &[b'x'; 24], &[b'+'; 30]] {
            for start in 0..=input.len() - witness.len() {
                let end = start + witness.len();
                input[start..end].copy_from_slice(witness);
                gate.mark_redaction_blocks(&input, &mut blocks);
                assert!(blocks[start / BLOCK..=(end - 1) / BLOCK].contains(&true), "{start}");
                input[start..end].fill(b'.');
            }
        }
    }
}

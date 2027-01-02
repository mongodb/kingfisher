//! Streaming negative-proof probe for large opaque files.
//!
//! A negative result (`Ok(true)`) proves no rule can match anywhere in the
//! file without loading the entire file into memory. Any candidate,
//! incomplete overlap, or possible transcoding returns `Ok(false)` to fall
//! back to normal full-buffer matching.

use std::{collections::HashMap, io::Read, ops::Range, sync::OnceLock};

use regex_automata::{Input, hybrid::dfa, nfa::thompson, util::syntax};

use super::*;
use crate::rules_database::RulesDatabase;

const WINDOW: usize = 1 << 20;
const OVERLAP: usize = 128 << 10;

fn automaton(pattern: &str) -> Option<dfa::DFA> {
    dfa::DFA::builder()
        .syntax(syntax::Config::new().utf8(false).unicode(false))
        .thompson(thompson::Config::new().utf8(false).nfa_size_limit(Some(32 << 20)))
        .build(pattern)
        .ok()
}

// An exact ASCII prefix can start a very long match. Try only its first
// 64 bytes, stopping at a match, dead state or engine error. A dead state
// before any match rules out *every* continuation.
fn dead(dfa: &dfa::DFA, cache: &mut dfa::Cache, bytes: &[u8], at: usize) -> bool {
    let input = Input::new(bytes).span(at..bytes.len()).anchored(regex_automata::Anchored::Yes);
    let Ok(mut s) = dfa.start_state_forward(cache, &input) else {
        return false;
    };
    let chunk = &bytes[at..bytes.len().min(at + 64)];
    for &byte in chunk {
        let Ok(next) = dfa.next_state(cache, s, byte) else {
            return false;
        };
        if next.is_dead() {
            return true;
        }
        if next.is_match() || next.is_quit() {
            return false;
        }
        s = next;
    }
    false
}

/// Streaming window probe derived from a [`Gate`].
pub struct Probe {
    starts: Vec<OnceLock<Option<dfa::DFA>>>,
    gate: Gate,
    global: Vec<bool>,
}

impl Probe {
    pub(crate) fn new(gate: &Gate, rules: &[Arc<Rule>]) -> Option<Self> {
        let mut limits = gate.limits().clone();
        let mut global = Vec::with_capacity(rules.len());
        for (p, r) in limits.iter_mut().zip(rules) {
            // Keywords may be in a different window. Only use mandatory
            // literals, which cannot move outside the match.
            p.keywords.clear();
            if p.disabled {
                global.push(false);
                continue;
            }
            if p.anchors.iter().any(|a| !a.is_ascii() || a.len() > OVERLAP / 2) {
                return None;
            }
            p.required_positions.clear();
            if p.prefixes.iter().any(|(_, pre)| pre.max != 0) {
                p.prefixes.clear();
            }
            if p.word_end.as_ref().is_some_and(|end| !end.suffix.is_ascii()) {
                p.word_end = None;
            }
            let pattern = r.syntax().uncommented_pattern();
            let unbounded = p.bytes.is_none()
                && p.lines.is_none()
                && regex_syntax::ParserBuilder::new()
                    .utf8(false)
                    .unicode(false)
                    .build()
                    .parse(&pattern)
                    .ok()
                    .and_then(|h| byte_bound(&h, 0))
                    .is_none_or(|bound| bound > 64);
            global.push(unbounded);
            if unbounded {
                for (_, pre) in &mut p.prefixes {
                    pre.run = 0;
                }
                *p = Limits {
                    anchors: std::mem::take(&mut p.anchors),
                    prefixes: std::mem::take(&mut p.prefixes),
                    ..Default::default()
                };
            }
        }
        Some(Self {
            gate: Gate::build(limits).ok()?,
            starts: (0..rules.len()).map(|_| OnceLock::new()).collect(),
            global,
        })
    }

    /// Stream `len` bytes from `reader` (whose initial `prefix` was already read)
    /// in overlapping 1 MiB windows. Returns `Ok(true)` only when every window is
    /// provably free of matches and Base64 candidates.
    pub fn absent(
        &self,
        mut reader: impl Read,
        prefix: &[u8],
        len: usize,
        mut decode: impl FnMut(&[u8], EncodingBlocks) -> anyhow::Result<bool>,
        rules_db: &RulesDatabase,
        path: &str,
    ) -> anyhow::Result<bool> {
        debug_assert!(prefix.len() <= WINDOW && prefix.len() <= len);
        let betterleaks_prefiltered = rules_db.is_path_prefiltered(path).unwrap_or(false);
        if betterleaks_prefiltered && !rules_db.has_non_betterleaks_rules() {
            return Ok(true);
        }
        let rule_allowed = |rule_id: usize| {
            if betterleaks_prefiltered && rules_db.is_betterleaks_rule(rule_id) {
                return false;
            }
            if rules_db.rule_has_path_regex(rule_id) {
                return rules_db.rule_matches_path(rule_id, path);
            }
            true
        };
        // Path-only or empty-pattern rules are disabled in the content gate and
        // never appear in `regions`; bail out before claiming absence if any
        // such rule applies to `path`.
        if rules_db.rules().iter().enumerate().any(|(i, rule)| {
            (rule.syntax().betterleaks_path_only || rule.syntax().uncommented_pattern().is_empty())
                && rule_allowed(i)
        }) {
            return Ok(false);
        }

        let mut data = vec![0u8; WINDOW];
        data[..prefix.len()].copy_from_slice(prefix);
        let mut start = 0usize;
        let mut kept = prefix.len();
        let mut zeros = 0usize;
        let mut states: HashMap<usize, dfa::Cache> = HashMap::new();
        loop {
            let n = WINDOW.min(len - start);
            reader.read_exact(&mut data[kept..n])?;
            let block = &data[..n];
            zeros += memchr::memchr_iter(0, &block[if start == 0 { 0 } else { kept }..]).count();
            if n + start < len {
                // Leave context for zero-width assertions on either side of a
                // match that touches a window boundary.
                let join = &block[n - OVERLAP + 16..n - 16];
                for byte in [0, b'\n'] {
                    if memchr::memchr_iter(byte, join).nth(64).is_none() {
                        return Ok(false);
                    }
                }
            }
            let (regions, blocks) = self.gate.scan_regions(block, rule_allowed);
            if decode(block, blocks)? {
                return Ok(false);
            }
            for (i, search) in regions {
                let Some(rule) = rules_db.rules().get(i) else {
                    continue;
                };
                if rule.syntax().betterleaks_path_only || rule.syntax().pattern.is_empty() {
                    return Ok(false);
                }
                if self.global[i] && matches!(search, Search::Windows(_)) {
                    return Ok(false);
                }
                let Ok(re) = rules_db.matcher(i) else {
                    return Ok(false);
                };
                let mut caps = re.captures();
                let mut scratch = re.scratch(true);
                let mut possible = |span: Range<usize>| {
                    let expanded = span.start.saturating_sub(8)..n.min(span.end + 8);
                    re.search_range_using(block, expanded, false, &mut caps, &mut scratch)
                };
                let found = match search {
                    Search::Starts(positions) => positions.into_iter().any(|at| {
                        if let Some(dfa) = self.starts[i]
                            .get_or_init(|| automaton(&rule.syntax().uncommented_pattern()))
                            .as_ref()
                        {
                            let dfa_cache = states.entry(i).or_insert_with(|| dfa.create_cache());
                            if dead(dfa, dfa_cache, block, at) {
                                return false;
                            }
                        }
                        self.global[i]
                            || possible(Gate::bounds(&self.gate.limits()[i], block, at / BLOCK))
                    }),
                    Search::Windows(windows) => windows.into_iter().any(possible),
                };
                if found {
                    return Ok(false);
                }
            }
            if start + n == len {
                // BOMs are excluded by the caller; unmarked UTF-16/UTF-32 text
                // requires >= 60% zero bytes across half the input length.
                let units = len / 2;
                let padded_zeros = units / 5 * 3 + (units % 5 * 3).div_ceil(5);
                let wide = len.is_multiple_of(2) && zeros >= padded_zeros;
                return Ok(!wide && reader.read(&mut [0])? == 0);
            }
            data.copy_within(n - OVERLAP..n, 0);
            kept = OVERLAP;
            start += n - kept;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::RuleSyntax;

    fn test_db() -> RulesDatabase {
        let syntax =
            RuleSyntax::new("probe.test.1", "Probe Test Secret", r"\bPRBT_[A-Za-z0-9]{16}\b");
        RulesDatabase::from_rules(vec![Rule::new(syntax)]).expect("compile test rules")
    }

    fn opaque_bytes(len: usize) -> Vec<u8> {
        let mut bytes = vec![0xff; len];
        for chunk in bytes.as_chunks_mut::<128>().0 {
            chunk[0] = 0;
            chunk[1] = b'\n';
        }
        bytes
    }

    #[test]
    fn probe_proves_clean_and_detects_tail_boundary_and_wide_inputs() {
        let db = test_db();
        let probe = db.probe().expect("probe built");
        let prefix_len = 64 << 10;

        // Exact WINDOW size and multi-window size both prove absent cleanly.
        for len in [WINDOW, WINDOW * 2 + 11] {
            let bytes = opaque_bytes(len);
            let absent = probe
                .absent(
                    Cursor::new(&bytes[prefix_len..]),
                    &bytes[..prefix_len],
                    bytes.len(),
                    |_, _| Ok(false),
                    &db,
                    "pack.idx",
                )
                .unwrap();
            assert!(absent, "expected clean input of len {len} to prove absent");
        }

        // Match near the very tail (last 100 bytes) must not be missed.
        let secret = b" PRBT_0123456789abcdef ";
        let mut tail_hit = opaque_bytes(WINDOW * 2 + 11);
        let tail_pos = tail_hit.len() - 60;
        tail_hit[tail_pos..tail_pos + secret.len()].copy_from_slice(secret);
        let absent = probe
            .absent(
                Cursor::new(&tail_hit[prefix_len..]),
                &tail_hit[..prefix_len],
                tail_hit.len(),
                |_, _| Ok(false),
                &db,
                "pack.idx",
            )
            .unwrap();
        assert!(!absent, "expected tail match to fail negative proof");

        // Match crossing WINDOW boundary must not be missed.
        let mut boundary_hit = opaque_bytes(WINDOW * 2 + 11);
        let cross_pos = WINDOW - 10;
        boundary_hit[cross_pos..cross_pos + secret.len()].copy_from_slice(secret);
        let absent = probe
            .absent(
                Cursor::new(&boundary_hit[prefix_len..]),
                &boundary_hit[..prefix_len],
                boundary_hit.len(),
                |_, _| Ok(false),
                &db,
                "pack.idx",
            )
            .unwrap();
        assert!(!absent, "expected window-boundary match to fail negative proof");

        // Unmarked wide UTF-16-like zero density must fall back (Ok(false)).
        let mut wide = vec![0u8; WINDOW + 64];
        for (idx, chunk) in wide.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            chunk[0] = if idx % 64 == 0 { b'\n' } else { b'a' };
            chunk[1] = 0;
        }
        let absent = probe
            .absent(
                Cursor::new(&wide[prefix_len..]),
                &wide[..prefix_len],
                wide.len(),
                |_, _| Ok(false),
                &db,
                "wide.bin",
            )
            .unwrap();
        assert!(!absent, "expected unmarked wide text to fall back");
    }
}

//! Lazy `regex-automata` meta-regex matcher with a bounded idle cache pool.
//!
//! Each rule compiles its confirmation automaton only on first candidate hit,
//! and worker threads reuse a small bounded pool of `meta::Cache` instances
//! rather than retaining one DFA cache per rule per thread.

use std::ops::Range;
use std::sync::Mutex;

use anyhow::Result;
use regex_automata::{
    Anchored, Input, PatternID, meta,
    util::{captures::Captures, syntax},
};
use smallvec::SmallVec;

type Idle = Mutex<SmallVec<[Box<meta::Cache>; 2]>>;

/// Compiled confirmation regex for a single rule, with pooled scratch caches.
pub struct MetaMatcher {
    regex: meta::Regex,
    idle: Idle,
    has_named_captures: bool,
    captures_len: usize,
}

/// Borrowed `meta::Cache` returned to the pool (within its memory budget) on drop.
pub struct Scratch<'a> {
    idle: &'a Idle,
    compact: bool,
    cache: Option<Box<meta::Cache>>,
}

/// Worker-owned reusable `(meta::Cache, Captures)` pair for lock-free repeated
/// confirmation against a single [`MetaMatcher`].
pub struct RuleScratch {
    cache: Box<meta::Cache>,
    caps: Captures,
}

impl RuleScratch {
    /// Approximate heap bytes held by the underlying regex cache.
    #[inline]
    pub fn memory_usage(&self) -> usize {
        self.cache.memory_usage()
    }

    /// Captures populated by the most recent matching search.
    #[inline]
    pub fn captures(&self) -> &Captures {
        &self.caps
    }
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        let Some(cache) = self.cache.take() else {
            return;
        };
        // Leave the active engine budget alone so large patterns still get a full
        // hybrid DFA during matching, then drop oversized caches when compact.
        if !self.compact || cache.memory_usage() <= (128 << 10) {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let limit = if self.compact {
                1
            } else if cache.memory_usage() < (128 << 10) {
                8
            } else {
                2
            };
            if idle.len() < limit {
                idle.push(cache);
            }
        }
    }
}

impl MetaMatcher {
    /// Compile a byte-mode (`unicode(false)`, `utf8(false)`) meta regex.
    pub fn new(pattern: &str) -> Result<Self> {
        let regex = meta::Regex::builder()
            .syntax(syntax::Config::new().utf8(false).unicode(false))
            .configure(
                meta::Regex::config()
                    .utf8_empty(false)
                    .nfa_size_limit(Some(32 << 20))
                    .hybrid_cache_capacity(2 << 20),
            )
            .build(pattern)?;
        let has_named_captures =
            regex.group_info().pattern_names(PatternID::ZERO).any(|name| name.is_some());
        let captures_len = regex.captures_len();
        Ok(Self { regex, idle: Mutex::new(SmallVec::new()), has_named_captures, captures_len })
    }

    #[inline]
    pub fn capture_names(&self) -> impl Iterator<Item = Option<&str>> {
        self.regex.group_info().pattern_names(PatternID::ZERO)
    }

    #[inline]
    pub fn has_named_captures(&self) -> bool {
        self.has_named_captures
    }

    #[inline]
    pub fn captures_len(&self) -> usize {
        self.captures_len
    }

    #[inline]
    pub fn captures(&self) -> Captures {
        self.regex.create_captures()
    }

    #[inline]
    pub fn scratch(&self, compact: bool) -> Scratch<'_> {
        let cache = {
            let reusable = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop();
            reusable.unwrap_or_else(|| Box::new(self.regex.create_cache()))
        };
        Scratch { compact, idle: &self.idle, cache: Some(cache) }
    }

    /// Allocate a worker-local `(meta::Cache, Captures)` pair that avoids
    /// shared pool locking across repeated calls on the same worker thread.
    #[inline]
    pub fn rule_scratch(&self) -> RuleScratch {
        RuleScratch {
            cache: Box::new(self.regex.create_cache()),
            caps: self.regex.create_captures(),
        }
    }

    #[inline]
    pub fn search(&self, data: &[u8], at: usize, anchored: bool, caps: &mut Captures) -> bool {
        self.search_range_using(data, at..data.len(), anchored, caps, &mut self.scratch(false))
    }

    /// Search `data` within `range` while preserving look-around context across
    /// the full `data` buffer.
    #[inline]
    pub fn search_range_using(
        &self,
        data: &[u8],
        range: Range<usize>,
        anchored: bool,
        caps: &mut Captures,
        scratch: &mut Scratch<'_>,
    ) -> bool {
        let cache = scratch.cache.as_deref_mut().expect("cache returned only at drop");
        self.search_range_with_cache(data, range, anchored, caps, cache)
    }

    /// Search `data` within `range` using a worker-owned [`RuleScratch`] with
    /// zero mutex synchronization or per-call capture allocation.
    #[inline]
    pub fn search_range_with_rule_scratch(
        &self,
        data: &[u8],
        range: Range<usize>,
        anchored: bool,
        scratch: &mut RuleScratch,
    ) -> bool {
        self.search_range_with_cache(data, range, anchored, &mut scratch.caps, &mut scratch.cache)
    }

    #[inline]
    fn search_range_with_cache(
        &self,
        data: &[u8],
        range: Range<usize>,
        anchored: bool,
        caps: &mut Captures,
        cache: &mut meta::Cache,
    ) -> bool {
        if range.start > range.end || range.end > data.len() {
            return false;
        }
        let input = Input::new(data).span(range).anchored(if anchored {
            Anchored::Yes
        } else {
            Anchored::No
        });
        self.regex.search_captures_with(cache, &input, caps);
        caps.is_match()
    }
}

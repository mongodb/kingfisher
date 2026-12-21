//! Shared, sharded GreedyDual-Size Git pack delta-base cache with single-flight coalescing.
//!
//! `gix` normally allocates an independent thread-local plain-LRU pack cache on every
//! `Repository` handle, dividing the memory budget across workers and dropping warm delta bases
//! between scan phases. This module provides a single shared `Arc<SharedPackCache>` that:
//!
//! - Shares one bounded memory budget across all worker threads and across prepass, tree summary,
//!   metadata traversal, and final blob loading.
//! - Uses a single hash table per shard (one probe per lookup) with isolated small (`< 32 KiB`,
//!   50%) and large (`>= 32 KiB`, 50%) eviction tiers so large shallow blobs never evict small
//!   trees, commits, or hot delta bases.
//! - Uses GreedyDual-Size eviction weighted by delta reconstruction work per byte (derived from
//!   delta chain depth and object kind), with O(1) lazy priority updates on hits and zero atomic
//!   refcount overhead on the hot `DecodeEntry` path.
//! - Provides panic-safe single-flight coalescing (`SingleFlight<K, V>`) for callers that own the
//!   decode scope.

use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    hash::Hash,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use gix::{Repository, object::Kind, odb::pack::cache::DecodeEntry};
use parking_lot::{Condvar, Mutex};
use rustc_hash::FxHashMap;
use tracing::debug;

/// Default shared pack-cache budget across all threads for a Git repository scan.
/// Includes a bounded oversize tier (up to 32 MiB) for large delta bases (1–24 MiB) that cannot
/// fit inside individual 2–3 MiB shards, while keeping small/medium shards compact.
pub(crate) const SHARED_PACK_CACHE_BUDGET_BYTES: usize = 80 * 1024 * 1024;
const OVERSIZE_MIN_BUDGET_BYTES: usize = 8 * 1024 * 1024;
const MAX_OVERSIZE_TIER_BYTES: usize = 32 * 1024 * 1024;
const MAX_OVERSIZE_ENTRY_BYTES: usize = 24 * 1024 * 1024;
const SMALL_OBJECT_THRESHOLD: usize = 32 * 1024;
const MIN_SHARDS: usize = 16;
const MAX_SHARDS: usize = 64;
const TARGET_SHARD_BYTES: usize = 2 * 1024 * 1024;
/// Fixed per-entry accounting overhead covering `GdsEntry`, `PackEntryKey`,
/// `FxHashMap` bucket metadata, `BinaryHeap` item, and allocator framing so the
/// cache's true resident memory stays bounded by `budget_bytes`.
const GDS_ENTRY_OVERHEAD: usize = 128;
const SMALL_BUDGET_UNIFIED_THRESHOLD: usize = 64 * 1024;
const CLOCK_RESCALE_THRESHOLD: f64 = 1e12;
const BASE_INFLATE_WORK: f64 = 16.0;
const DELTA_HOP_WORK: f64 = 4.0;
const MAX_TRACKED_DELTA_HOPS: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PackEntryKey {
    pub(crate) pack_id: u32,
    pub(crate) offset: u64,
}

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct CachedPackEntry {
    pub(crate) data: Arc<[u8]>,
    pub(crate) kind: Kind,
    pub(crate) compressed_size: usize,
    pub(crate) work: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeapItem {
    priority_bits: u64,
    key: PackEntryKey,
    generation: u32,
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority_bits
            .cmp(&other.priority_bits)
            .then_with(|| self.key.pack_id.cmp(&other.key.pack_id))
            .then_with(|| self.key.offset.cmp(&other.key.offset))
            .then_with(|| self.generation.cmp(&other.generation))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct GdsEntry {
    data: Box<[u8]>,
    priority: f64,
    compressed_size: u32,
    work: f32,
    work_per_byte: f32,
    generation: u32,
    kind: Kind,
    is_small: bool,
}

#[inline]
fn accounted_entry_bytes(payload_len: usize) -> usize {
    payload_len.saturating_add(GDS_ENTRY_OVERHEAD)
}

struct TierState {
    heap: BinaryHeap<Reverse<HeapItem>>,
    clock: f64,
    used_bytes: usize,
    max_bytes: usize,
    count: usize,
}

impl TierState {
    fn new(max_bytes: usize) -> Self {
        Self { heap: BinaryHeap::new(), clock: 0.0, used_bytes: 0, max_bytes, count: 0 }
    }

    #[inline]
    fn max_entry_bytes(&self) -> usize {
        if self.max_bytes >= 512 * 1024 {
            self.max_bytes / 2
        } else {
            self.max_bytes.saturating_sub(1)
        }
    }
}

struct PackCacheShard {
    entries: FxHashMap<PackEntryKey, GdsEntry>,
    small: TierState,
    large: TierState,
    total_max_bytes: usize,
    unified: bool,
    next_generation: u32,
}

impl PackCacheShard {
    fn new(total_max_bytes: usize, large_max_bytes: usize, unified: bool) -> Self {
        Self {
            entries: FxHashMap::default(),
            small: TierState::new(total_max_bytes),
            large: TierState::new(large_max_bytes),
            total_max_bytes,
            unified,
            next_generation: 0,
        }
    }

    #[inline]
    fn total_used_bytes(&self) -> usize {
        self.small.used_bytes.saturating_add(self.large.used_bytes)
    }

    #[inline]
    fn max_entry_bytes(&self, len: usize) -> usize {
        if self.unified || len < SMALL_OBJECT_THRESHOLD {
            self.small.max_entry_bytes()
        } else {
            self.large.max_entry_bytes()
        }
    }

    fn clear(&mut self) {
        self.entries = FxHashMap::default();
        self.small.heap = BinaryHeap::new();
        self.small.clock = 0.0;
        self.small.used_bytes = 0;
        self.small.count = 0;
        self.large.heap = BinaryHeap::new();
        self.large.clock = 0.0;
        self.large.used_bytes = 0;
        self.large.count = 0;
        self.next_generation = 0;
    }

    fn evict_one_from_tier(&mut self, is_small: bool) -> bool {
        let tier = if is_small { &mut self.small } else { &mut self.large };
        while let Some(Reverse(item)) = tier.heap.pop() {
            let Some(entry) = self.entries.get(&item.key) else {
                continue;
            };
            if entry.generation != item.generation || entry.is_small != is_small {
                continue;
            }
            let current_bits = entry.priority.to_bits();
            if current_bits > item.priority_bits {
                tier.heap.push(Reverse(HeapItem {
                    priority_bits: current_bits,
                    key: item.key,
                    generation: entry.generation,
                }));
                continue;
            }
            let evicted = self.entries.remove(&item.key).expect("checked present");
            tier.used_bytes =
                tier.used_bytes.saturating_sub(accounted_entry_bytes(evicted.data.len()));
            tier.count = tier.count.saturating_sub(1);
            if evicted.priority > tier.clock {
                tier.clock = evicted.priority;
            }
            return true;
        }
        false
    }

    fn get_into(&mut self, key: PackEntryKey, out: &mut Vec<u8>) -> Option<(Kind, usize, f64)> {
        let entry = self.entries.get_mut(&key)?;
        let clock = if entry.is_small { self.small.clock } else { self.large.clock };
        entry.priority = clamp_finite(clock + f64::from(entry.work_per_byte));
        out.clear();
        out.extend_from_slice(&entry.data);
        Some((entry.kind, entry.compressed_size as usize, f64::from(entry.work)))
    }

    #[cfg(test)]
    fn get_cloned(&mut self, key: PackEntryKey) -> Option<CachedPackEntry> {
        let entry = self.entries.get_mut(&key)?;
        let clock = if entry.is_small { self.small.clock } else { self.large.clock };
        entry.priority = clamp_finite(clock + f64::from(entry.work_per_byte));
        Some(CachedPackEntry {
            data: Arc::from(&*entry.data),
            kind: entry.kind,
            compressed_size: entry.compressed_size as usize,
            work: f64::from(entry.work),
        })
    }

    fn put(
        &mut self,
        key: PackEntryKey,
        data: &[u8],
        kind: Kind,
        compressed_size: usize,
        work: f64,
    ) -> u64 {
        let len = data.len();
        let accounted = accounted_entry_bytes(len);
        let is_small = self.unified || len < SMALL_OBJECT_THRESHOLD;
        let max_bytes = if is_small { self.small.max_bytes } else { self.large.max_bytes };
        let max_entry =
            if is_small { self.small.max_entry_bytes() } else { self.large.max_entry_bytes() };
        if max_bytes == 0 || accounted > max_entry {
            return 0;
        }

        let kind_weight = match kind {
            Kind::Tree | Kind::Commit => 2.0,
            Kind::Tag => 1.5,
            Kind::Blob => 1.0,
        };
        let work = if work.is_finite() && work > 1.0 { work } else { 1.0 };
        let work_per_byte = clamp_finite((work * kind_weight) / (len.max(1) as f64));

        if let Some(existing) = self.entries.remove(&key) {
            let old_tier = if existing.is_small { &mut self.small } else { &mut self.large };
            old_tier.used_bytes =
                old_tier.used_bytes.saturating_sub(accounted_entry_bytes(existing.data.len()));
            old_tier.count = old_tier.count.saturating_sub(1);
        }

        let mut evictions = 0u64;
        // Enforce the large-object cap first so large blobs cannot starve small delta bases/trees.
        if !is_small {
            while self.large.used_bytes.saturating_add(accounted) > self.large.max_bytes {
                if !self.evict_one_from_tier(false) {
                    break;
                }
                evictions += 1;
            }
            if self.large.used_bytes.saturating_add(accounted) > self.large.max_bytes {
                return evictions;
            }
        }
        // Enforce the shared shard budget: small objects can expand into unused large-tier
        // headroom (e.g. during tree/commit metadata scans) and yield it back up to the large cap.
        while self.total_used_bytes().saturating_add(accounted) > self.total_max_bytes {
            let evicted = if self.small.count > 0 {
                self.evict_one_from_tier(true)
            } else {
                self.evict_one_from_tier(false)
            };
            if !evicted {
                break;
            }
            evictions += 1;
        }

        if self.total_used_bytes().saturating_add(accounted) > self.total_max_bytes {
            return evictions;
        }

        let tier_clock = if is_small { self.small.clock } else { self.large.clock };
        if tier_clock > CLOCK_RESCALE_THRESHOLD {
            self.rescale_tier_clock(is_small);
        }

        let tier = if is_small { &mut self.small } else { &mut self.large };
        let priority = clamp_finite(tier.clock + work_per_byte);
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        self.entries.insert(
            key,
            GdsEntry {
                data: Box::from(data),
                priority,
                compressed_size: u32::try_from(compressed_size).unwrap_or(u32::MAX),
                work: work as f32,
                work_per_byte: work_per_byte as f32,
                generation,
                kind,
                is_small,
            },
        );
        tier.heap.push(Reverse(HeapItem { priority_bits: priority.to_bits(), key, generation }));
        tier.used_bytes = tier.used_bytes.saturating_add(accounted);
        tier.count = tier.count.saturating_add(1);

        if tier.heap.len() > tier.count.saturating_mul(2).max(64) {
            self.rebuild_tier_heap(is_small);
        }

        evictions
    }

    fn rescale_tier_clock(&mut self, is_small: bool) {
        let base = if is_small { self.small.clock } else { self.large.clock };
        for entry in self.entries.values_mut() {
            if entry.is_small == is_small {
                entry.priority = clamp_finite((entry.priority - base).max(0.0));
            }
        }
        if is_small {
            self.small.clock = 0.0;
        } else {
            self.large.clock = 0.0;
        }
        self.rebuild_tier_heap(is_small);
    }

    fn rebuild_tier_heap(&mut self, is_small: bool) {
        let tier = if is_small { &mut self.small } else { &mut self.large };
        tier.heap.clear();
        tier.heap.reserve(tier.count);
        for (&key, entry) in &self.entries {
            if entry.is_small == is_small {
                tier.heap.push(Reverse(HeapItem {
                    priority_bits: entry.priority.to_bits(),
                    key,
                    generation: entry.generation,
                }));
            }
        }
    }
}

#[inline]
fn clamp_finite(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 { value } else { 0.0 }
}

#[inline]
fn key_hash(key: PackEntryKey) -> u64 {
    let mut x = key.offset ^ (u64::from(key.pack_id).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PackCacheStats {
    pub(crate) hits: u64,
    pub(crate) misses: u64,
    pub(crate) puts: u64,
    pub(crate) evictions: u64,
}

/// Panic-safe single-flight coalescer ensuring concurrent callers requesting the same key
/// execute the loader once and share the result.
pub(crate) struct SingleFlight<K, V> {
    inflight: Mutex<FxHashMap<K, Arc<Flight<V>>>>,
    coalesced: AtomicU64,
}

struct Flight<V> {
    state: Mutex<FlightState<V>>,
    condvar: Condvar,
}

enum FlightState<V> {
    Running,
    Done(V),
    Failed,
}

struct FlightGuard<'a, K: Eq + Hash + Clone, V> {
    owner: &'a SingleFlight<K, V>,
    key: K,
    flight: Arc<Flight<V>>,
    completed: bool,
}

impl<K: Eq + Hash + Clone, V> Drop for FlightGuard<'_, K, V> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        {
            let mut inflight = self.owner.inflight.lock();
            if inflight.get(&self.key).is_some_and(|cur| Arc::ptr_eq(cur, &self.flight)) {
                inflight.remove(&self.key);
            }
        }
        *self.flight.state.lock() = FlightState::Failed;
        self.flight.condvar.notify_all();
    }
}

impl<K: Eq + Hash + Clone, V: Clone> Default for SingleFlight<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + Hash + Clone, V: Clone> SingleFlight<K, V> {
    pub(crate) fn new() -> Self {
        Self { inflight: Mutex::new(FxHashMap::default()), coalesced: AtomicU64::new(0) }
    }

    pub(crate) fn coalesced_count(&self) -> u64 {
        self.coalesced.load(Ordering::Relaxed)
    }

    /// Runs `loader` at most once among concurrent callers with the same `key`.
    /// If the leader fails or panics, waiting callers safely retry `loader` themselves.
    pub(crate) fn do_flight<E>(
        &self,
        key: K,
        mut loader: impl FnMut() -> Result<V, E>,
    ) -> Result<V, E> {
        loop {
            let existing = {
                let mut inflight = self.inflight.lock();
                if let Some(flight) = inflight.get(&key) {
                    Some(Arc::clone(flight))
                } else {
                    let flight = Arc::new(Flight {
                        state: Mutex::new(FlightState::Running),
                        condvar: Condvar::new(),
                    });
                    inflight.insert(key.clone(), Arc::clone(&flight));
                    let mut guard = FlightGuard { owner: self, key, flight, completed: false };
                    drop(inflight);

                    let result = loader()?;
                    {
                        let mut inflight = self.inflight.lock();
                        if inflight
                            .get(&guard.key)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &guard.flight))
                        {
                            inflight.remove(&guard.key);
                        }
                    }
                    *guard.flight.state.lock() = FlightState::Done(result.clone());
                    guard.completed = true;
                    guard.flight.condvar.notify_all();
                    return Ok(result);
                }
            };

            if let Some(flight) = existing {
                let mut state = flight.state.lock();
                while matches!(*state, FlightState::Running) {
                    flight.condvar.wait(&mut state);
                }
                match &*state {
                    FlightState::Done(value) => {
                        self.coalesced.fetch_add(1, Ordering::Relaxed);
                        return Ok(value.clone());
                    }
                    FlightState::Failed => {
                        // Leader errored or panicked; retry as a fresh candidate.
                        continue;
                    }
                    FlightState::Running => unreachable!(),
                }
            }
        }
    }
}

#[inline]
fn key_bloom_mask(key: PackEntryKey) -> u64 {
    let h = key_hash(key);
    (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63))
}

struct OversizeEntry {
    key: PackEntryKey,
    data: Vec<u8>,
    priority: f64,
    compressed_size: u32,
    work: f32,
    work_per_byte: f32,
    kind: Kind,
}

impl OversizeEntry {
    #[inline]
    fn accounted_bytes(&self) -> usize {
        accounted_entry_bytes(self.data.capacity().max(self.data.len()))
    }
}

/// Bounded GDS tier for large delta bases (e.g. 1–24 MiB) that exceed per-shard limits.
///
/// Recycles evicted `Vec<u8>` allocations in place whenever a replacement fits within 2× of the
/// evicted buffer's capacity, eliminating repeated multi-megabyte `malloc`/`free` churn on
/// sequential versions of large tracked files.
struct OversizeTier {
    entries: Vec<OversizeEntry>,
    clock: f64,
    used_bytes: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
}

impl OversizeTier {
    fn new(max_bytes: usize) -> Self {
        let max_entry_bytes =
            if max_bytes == 0 { 0 } else { ((max_bytes * 3) / 4).min(MAX_OVERSIZE_ENTRY_BYTES) };
        Self { entries: Vec::new(), clock: 0.0, used_bytes: 0, max_bytes, max_entry_bytes }
    }

    fn bloom_mask(&self) -> u64 {
        self.entries.iter().fold(0u64, |acc, e| acc | key_bloom_mask(e.key))
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.clock = 0.0;
        self.used_bytes = 0;
    }

    fn get_into(&mut self, key: PackEntryKey, out: &mut Vec<u8>) -> Option<(Kind, usize, f64)> {
        let entry = self.entries.iter_mut().find(|e| e.key == key)?;
        entry.priority = clamp_finite(self.clock + f64::from(entry.work_per_byte));
        out.clear();
        out.extend_from_slice(&entry.data);
        Some((entry.kind, entry.compressed_size as usize, f64::from(entry.work)))
    }

    #[cfg(test)]
    fn get_cloned(&mut self, key: PackEntryKey) -> Option<CachedPackEntry> {
        let entry = self.entries.iter_mut().find(|e| e.key == key)?;
        entry.priority = clamp_finite(self.clock + f64::from(entry.work_per_byte));
        Some(CachedPackEntry {
            data: Arc::from(entry.data.as_slice()),
            kind: entry.kind,
            compressed_size: entry.compressed_size as usize,
            work: f64::from(entry.work),
        })
    }

    fn put(
        &mut self,
        key: PackEntryKey,
        data: &[u8],
        kind: Kind,
        compressed_size: usize,
        work: f64,
    ) -> (u64, u64) {
        let min_needed = accounted_entry_bytes(data.len());
        if self.max_bytes == 0 || min_needed > self.max_entry_bytes || min_needed > self.max_bytes {
            return (0, self.bloom_mask());
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.key == key) {
            existing.priority = clamp_finite(self.clock + f64::from(existing.work_per_byte));
            return (0, self.bloom_mask());
        }

        let kind_weight = match kind {
            Kind::Tree | Kind::Commit => 2.0,
            _ => 1.0,
        };
        let work_per_byte = clamp_finite((work * kind_weight) / (data.len().max(1) as f64));
        let mut evictions = 0u64;
        let mut recycled: Option<Vec<u8>> = None;

        while self.used_bytes.saturating_add(min_needed) > self.max_bytes
            && !self.entries.is_empty()
        {
            let Some((victim_idx, _)) = self.entries.iter().enumerate().min_by(|(_, a), (_, b)| {
                a.priority
                    .to_bits()
                    .cmp(&b.priority.to_bits())
                    .then_with(|| a.key.pack_id.cmp(&b.key.pack_id))
                    .then_with(|| a.key.offset.cmp(&b.key.offset))
            }) else {
                break;
            };
            let victim = self.entries.swap_remove(victim_idx);
            self.used_bytes = self.used_bytes.saturating_sub(victim.accounted_bytes());
            if victim.priority.is_finite() && victim.priority > self.clock {
                self.clock = victim.priority;
            }
            evictions += 1;

            let cap = victim.data.capacity();
            if cap >= data.len()
                && cap <= data.len().saturating_mul(2)
                && accounted_entry_bytes(cap) <= self.max_bytes
                && recycled.as_ref().is_none_or(|cur| cap < cur.capacity())
            {
                recycled = Some(victim.data);
            }
        }

        if self.clock > CLOCK_RESCALE_THRESHOLD {
            let shift = self.clock;
            self.clock = 0.0;
            for entry in &mut self.entries {
                entry.priority = (entry.priority - shift).max(0.0);
            }
        }

        let buf = match recycled {
            Some(mut buf)
                if self.used_bytes.saturating_add(accounted_entry_bytes(buf.capacity()))
                    <= self.max_bytes =>
            {
                buf.clear();
                buf.extend_from_slice(data);
                buf
            }
            _ => {
                let mut buf = Vec::with_capacity(data.len());
                buf.extend_from_slice(data);
                buf
            }
        };

        let entry = OversizeEntry {
            key,
            data: buf,
            priority: clamp_finite(self.clock + work_per_byte),
            compressed_size: compressed_size.min(u32::MAX as usize) as u32,
            work: work as f32,
            work_per_byte: work_per_byte as f32,
            kind,
        };
        self.used_bytes = self.used_bytes.saturating_add(entry.accounted_bytes());
        self.entries.push(entry);
        (evictions, self.bloom_mask())
    }
}

/// Shared sharded GreedyDual-Size pack delta-base cache.
pub(crate) struct SharedPackCache {
    shards: Vec<Mutex<PackCacheShard>>,
    oversize: Mutex<OversizeTier>,
    oversize_bloom: AtomicU64,
    #[cfg(test)]
    flights: SingleFlight<PackEntryKey, CachedPackEntry>,
    budget_bytes: usize,
    max_small_entry_bytes: usize,
    max_large_entry_bytes: usize,
    oversize_max_entry_bytes: usize,
    hits: AtomicU64,
    misses: AtomicU64,
    puts: AtomicU64,
    evictions: AtomicU64,
}

impl SharedPackCache {
    /// Creates a new shared cache with the given total byte budget.
    pub(crate) fn new(budget_bytes: usize) -> Self {
        let oversize_budget = if budget_bytes >= OVERSIZE_MIN_BUDGET_BYTES {
            (budget_bytes / 5)
                .saturating_mul(2)
                .saturating_add(((budget_bytes % 5) * 2) / 5)
                .min(MAX_OVERSIZE_TIER_BYTES)
        } else {
            0
        };
        let sharded_budget = budget_bytes.saturating_sub(oversize_budget);
        let unified = sharded_budget < SMALL_BUDGET_UNIFIED_THRESHOLD;
        let shards: Vec<_> = if unified {
            vec![Mutex::new(PackCacheShard::new(sharded_budget, 0, true))]
        } else {
            let desired_shards =
                (sharded_budget / TARGET_SHARD_BYTES).clamp(MIN_SHARDS, MAX_SHARDS);
            let num_shards = desired_shards.next_power_of_two().min(MAX_SHARDS);
            let num_shards = if num_shards > desired_shards { num_shards / 2 } else { num_shards };
            let num_shards = num_shards.max(MIN_SHARDS);
            let per_shard = sharded_budget / num_shards;
            let large_per_shard =
                per_shard.saturating_sub((per_shard / 2).max(SMALL_OBJECT_THRESHOLD));
            (0..num_shards)
                .map(|_| Mutex::new(PackCacheShard::new(per_shard, large_per_shard, false)))
                .collect()
        };
        let (max_small_entry_bytes, max_large_entry_bytes) = {
            let shard = shards[0].lock();
            (shard.max_entry_bytes(0), shard.max_entry_bytes(SMALL_OBJECT_THRESHOLD))
        };
        let oversize = OversizeTier::new(oversize_budget);
        let oversize_max_entry_bytes = oversize.max_entry_bytes;
        Self {
            shards,
            oversize: Mutex::new(oversize),
            oversize_bloom: AtomicU64::new(0),
            #[cfg(test)]
            flights: SingleFlight::new(),
            budget_bytes,
            max_small_entry_bytes,
            max_large_entry_bytes,
            oversize_max_entry_bytes,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    /// Upper bound for repository-supplied `core.deltaBaseCacheLimit` so untrusted
    /// `.git/config` files cannot force multi-GiB pack cache allocations.
    pub(crate) const MAX_REPO_PACK_CACHE_BUDGET_BYTES: usize = 256 * 1024 * 1024;

    /// Resolves the shared pack cache for `repo`, honoring trusted `core.deltaBaseCacheLimit`
    /// clamped to [`Self::MAX_REPO_PACK_CACHE_BUDGET_BYTES`].
    /// Returns `None` when the repository explicitly disables pack caching (`0`).
    pub(crate) fn for_repo(repo: &Repository) -> Option<Arc<Self>> {
        let config = repo.config_snapshot();
        if let Some(explicit) = config
            .plumbing()
            .integer_filter("core.deltaBaseCacheLimit", gix::config::section::is_trusted)
            .ok()
            .flatten()
            .and_then(|bytes| usize::try_from(bytes).ok())
        {
            if explicit == 0 {
                return None;
            }
            let clamped = explicit.min(Self::MAX_REPO_PACK_CACHE_BUDGET_BYTES);
            return Some(Arc::new(Self::new(clamped)));
        }
        Some(Arc::new(Self::new(SHARED_PACK_CACHE_BUDGET_BYTES)))
    }

    #[inline]
    fn shard_for(&self, key: PackEntryKey) -> &Mutex<PackCacheShard> {
        if self.shards.len() == 1 {
            &self.shards[0]
        } else {
            &self.shards[(key_hash(key) as usize) & (self.shards.len() - 1)]
        }
    }

    #[inline]
    fn accepts_len(&self, len: usize) -> bool {
        let limit = if self.shards.len() == 1 || len < SMALL_OBJECT_THRESHOLD {
            self.max_small_entry_bytes
        } else {
            self.max_large_entry_bytes
        };
        accounted_entry_bytes(len) <= limit
    }

    /// Releases all cached payloads and shard tables/heaps back to the allocator.
    /// Useful at phase boundaries (e.g. after metadata traversal completes before blob loading)
    /// so dead trees and commits do not remain resident during unrelated phases.
    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            shard.lock().clear();
        }
        let mut oversize = self.oversize.lock();
        oversize.clear();
        self.oversize_bloom.store(0, Ordering::Release);
    }

    pub(crate) fn get_into(
        &self,
        pack_id: u32,
        offset: u64,
        out: &mut Vec<u8>,
    ) -> Option<(Kind, usize, f64)> {
        let key = PackEntryKey { pack_id, offset };
        let mut hit = self.shard_for(key).lock().get_into(key, out);
        if hit.is_none() {
            let mask = key_bloom_mask(key);
            if (self.oversize_bloom.load(Ordering::Acquire) & mask) == mask {
                hit = self.oversize.lock().get_into(key, out);
            }
        }
        if hit.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    #[cfg(test)]
    pub(crate) fn get(&self, pack_id: u32, offset: u64) -> Option<CachedPackEntry> {
        let key = PackEntryKey { pack_id, offset };
        let mut hit = self.shard_for(key).lock().get_cloned(key);
        if hit.is_none() {
            let mask = key_bloom_mask(key);
            if (self.oversize_bloom.load(Ordering::Acquire) & mask) == mask {
                hit = self.oversize.lock().get_cloned(key);
            }
        }
        if hit.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    pub(crate) fn put_with_work(
        &self,
        pack_id: u32,
        offset: u64,
        data: &[u8],
        kind: Kind,
        compressed_size: usize,
        work: f64,
    ) {
        let key = PackEntryKey { pack_id, offset };
        let evictions = if self.accepts_len(data.len()) {
            self.shard_for(key).lock().put(key, data, kind, compressed_size, work)
        } else if self.oversize_max_entry_bytes > 0
            && accounted_entry_bytes(data.len()) <= self.oversize_max_entry_bytes
        {
            let mut oversize = self.oversize.lock();
            let (evictions, bloom) = oversize.put(key, data, kind, compressed_size, work);
            self.oversize_bloom.store(bloom, Ordering::Release);
            evictions
        } else {
            return;
        };
        self.puts.fetch_add(1, Ordering::Relaxed);
        if evictions > 0 {
            self.evictions.fetch_add(evictions, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    pub(crate) fn get_or_load_pack_entry<E>(
        &self,
        pack_id: u32,
        offset: u64,
        mut loader: impl FnMut() -> Result<CachedPackEntry, E>,
    ) -> Result<CachedPackEntry, E> {
        if let Some(hit) = self.get(pack_id, offset) {
            return Ok(hit);
        }
        let key = PackEntryKey { pack_id, offset };
        self.flights.do_flight(key, || {
            if let Some(hit) = self.get(pack_id, offset) {
                return Ok(hit);
            }
            let loaded = loader()?;
            self.put_with_work(
                pack_id,
                offset,
                &loaded.data,
                loaded.kind,
                loaded.compressed_size,
                loaded.work,
            );
            Ok(loaded)
        })
    }

    pub(crate) fn stats(&self) -> PackCacheStats {
        PackCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn log_stats(&self, phase: &str) {
        let stats = self.stats();
        let total = stats.hits.saturating_add(stats.misses);
        let hit_rate = if total > 0 { (stats.hits as f64 / total as f64) * 100.0 } else { 0.0 };
        debug!(
            phase,
            budget_bytes = self.budget_bytes,
            hits = stats.hits,
            misses = stats.misses,
            hit_rate_pct = format_args!("{hit_rate:.1}"),
            puts = stats.puts,
            evictions = stats.evictions,
            "Shared Git pack cache statistics"
        );
    }
}

/// Thread-local `gix` `DecodeEntry` handle backed by a shared `Arc<SharedPackCache>`.
///
/// Tracks consecutive `get()` misses along a single `gix-pack` delta resolution chain so the
/// ensuing `put()` weights GreedyDual-Size priority by the actual delta reconstruction work.
pub(crate) struct SharedPackCacheHandle {
    shared: Arc<SharedPackCache>,
    pending_pack_id: u32,
    pending_misses: u32,
    ancestor_work: f64,
}

impl SharedPackCacheHandle {
    pub(crate) fn new(shared: Arc<SharedPackCache>) -> Self {
        Self { shared, pending_pack_id: 0, pending_misses: 0, ancestor_work: 0.0 }
    }
}

impl DecodeEntry for SharedPackCacheHandle {
    fn put(&mut self, pack_id: u32, offset: u64, data: &[u8], kind: Kind, compressed_size: usize) {
        let work = if self.pending_misses > 0 && self.pending_pack_id == pack_id {
            let hops = f64::from(self.pending_misses) * DELTA_HOP_WORK;
            if self.ancestor_work > 0.0 {
                self.ancestor_work + hops
            } else {
                BASE_INFLATE_WORK + hops
            }
        } else {
            BASE_INFLATE_WORK
        };
        self.pending_misses = 0;
        self.ancestor_work = 0.0;
        self.shared.put_with_work(pack_id, offset, data, kind, compressed_size, work);
    }

    fn get(&mut self, pack_id: u32, offset: u64, out: &mut Vec<u8>) -> Option<(Kind, usize)> {
        if self.pending_misses > 0 && self.pending_pack_id != pack_id {
            self.pending_misses = 0;
            self.ancestor_work = 0.0;
        }
        match self.shared.get_into(pack_id, offset, out) {
            Some((kind, compressed_size, work)) => {
                if self.pending_misses == 0 {
                    self.ancestor_work = 0.0;
                } else {
                    self.ancestor_work = work;
                }
                Some((kind, compressed_size))
            }
            None => {
                self.pending_pack_id = pack_id;
                self.pending_misses =
                    self.pending_misses.saturating_add(1).min(MAX_TRACKED_DELTA_HOPS);
                None
            }
        }
    }
}

/// Attaches `shared` to a thread-local `gix::Repository` handle.
pub(crate) fn install_shared_pack_cache(repo: &mut Repository, shared: &Arc<SharedPackCache>) {
    let cache = Arc::clone(shared);
    repo.objects.set_pack_cache(move || Box::new(SharedPackCacheHandle::new(Arc::clone(&cache))));
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc, Barrier,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    use gix::{object::Kind, odb::pack::cache::DecodeEntry};

    use super::{
        CachedPackEntry, SMALL_OBJECT_THRESHOLD, SharedPackCache, SharedPackCacheHandle,
        SingleFlight,
    };

    #[test]
    fn greedy_dual_size_retains_expensive_small_entries_over_cheap_large_entries() {
        // Unified single-shard budget of 10 KiB.
        let cache = Arc::new(SharedPackCache::new(10 * 1024));
        // Insert a small, expensive deep-delta base (1 KiB, work = 120).
        cache.put_with_work(1, 10, &vec![b'a'; 1024], Kind::Blob, 200, 120.0);
        // Insert a large, cheap shallow blob (4 KiB, work = 16).
        cache.put_with_work(1, 20, &vec![b'b'; 4 * 1024], Kind::Blob, 2000, 16.0);
        // Insert another large cheap blob (4 KiB, work = 16). Total = 9 KiB <= 10 KiB.
        cache.put_with_work(1, 30, &vec![b'c'; 4 * 1024], Kind::Blob, 2000, 16.0);

        // Now insert a 3 KiB entry: must evict one of the cheap 4 KiB entries, NOT the deep 1 KiB base.
        cache.put_with_work(1, 40, &vec![b'd'; 3 * 1024], Kind::Blob, 1500, 20.0);

        assert!(cache.get(1, 10).is_some(), "high work/byte base must survive eviction");
        assert!(cache.get(1, 40).is_some(), "newly inserted entry must be cached");
        assert!(
            cache.get(1, 20).is_none() || cache.get(1, 30).is_none(),
            "at least one cheap large entry should have been evicted"
        );
    }

    #[test]
    fn small_tier_expands_into_unused_large_headroom_and_yields_back_to_large_cap() {
        // 4 MiB total across 16 shards -> 256 KiB per shard, large cap 128 KiB per shard.
        let cache = Arc::new(SharedPackCache::new(4 * 1024 * 1024));
        let payload = vec![b't'; 16 * 1024];
        // Insert 192 small 16 KiB entries (~3 MiB total = 75% of budget, exceeding 50%).
        for i in 0..192u64 {
            cache.put_with_work(1, i + 1, &payload, Kind::Tree, 1000, 32.0);
        }
        let surviving = (0..192u64).filter(|i| cache.get(1, i + 1).is_some()).count();
        assert!(
            surviving > 140,
            "small tier should expand past 50% when large tier is empty (surviving={surviving})"
        );
        // Now insert large 64 KiB blobs; large tier can claim up to its 50% cap while leaving
        // small entries with at least 50% of total cache capacity.
        let large = vec![b'x'; SMALL_OBJECT_THRESHOLD];
        for i in 0..64u64 {
            cache.put_with_work(2, 10_000 + i, &large, Kind::Blob, 4000, 16.0);
        }
        let surviving_after = (0..192u64).filter(|i| cache.get(1, i + 1).is_some()).count();
        assert!(
            surviving_after >= 64,
            "large blobs must not push small tier below its 50% share (surviving={surviving_after})"
        );
    }

    #[test]
    fn small_and_large_tiers_isolate_small_metadata_from_large_blobs() {
        // Total budget >= 64 KiB enables isolated small (<32 KiB) and large (>=32 KiB) tiers.
        let cache = Arc::new(SharedPackCache::new(4 * 1024 * 1024));
        cache.put_with_work(1, 1, &vec![b't'; 512], Kind::Tree, 100, 32.0);
        // Flood the large tier with many 64 KiB blobs.
        let large_blob = vec![b'x'; SMALL_OBJECT_THRESHOLD * 2];
        for i in 0..128u64 {
            cache.put_with_work(1, 10_000 + i, &large_blob, Kind::Blob, 10_000, 16.0);
        }
        let tree = cache.get(1, 1).expect("small tree must not be evicted by large blobs");
        assert_eq!(tree.kind, Kind::Tree);
        assert_eq!(tree.data.len(), 512);
    }

    #[test]
    fn handle_tracks_delta_chain_work_and_shares_across_threads() {
        let shared = Arc::new(SharedPackCache::new(1024 * 1024));
        let mut h1 = SharedPackCacheHandle::new(Arc::clone(&shared));
        let mut h2 = SharedPackCacheHandle::new(Arc::clone(&shared));
        let mut out = Vec::new();

        // Simulate a 5-hop delta miss chain on worker 1 before put().
        for step in 0..5u64 {
            assert_eq!(h1.get(7, 1000 - step * 100, &mut out), None);
        }
        h1.put(7, 1000, b"resolved-delta-payload", Kind::Blob, 42);

        // Worker 2 immediately hits the shared cache without decoding.
        assert_eq!(h2.get(7, 1000, &mut out), Some((Kind::Blob, 42)));
        assert_eq!(out, b"resolved-delta-payload");

        // Verify the recorded work reflects base inflate + 5 delta hops.
        let entry = shared.get(7, 1000).expect("shared entry");
        assert!(entry.work >= 36.0, "expected base + 5 hops work, got {}", entry.work);
    }

    #[test]
    fn single_flight_coalesces_concurrent_pack_entry_decodes() {
        let cache = Arc::new(SharedPackCache::new(1024 * 1024));
        let threads = 8;
        let barrier = Arc::new(Barrier::new(threads));
        let calls = Arc::new(AtomicUsize::new(0));

        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                let calls = Arc::clone(&calls);
                thread::spawn(move || {
                    barrier.wait();
                    cache
                        .get_or_load_pack_entry(3, 4096, || -> Result<CachedPackEntry, ()> {
                            calls.fetch_add(1, Ordering::SeqCst);
                            thread::sleep(std::time::Duration::from_millis(20));
                            Ok(CachedPackEntry {
                                data: Arc::from(&b"coalesced"[..]),
                                kind: Kind::Blob,
                                compressed_size: 9,
                                work: 48.0,
                            })
                        })
                        .expect("load succeeds")
                })
            })
            .collect();

        for h in handles {
            let entry = h.join().expect("thread finished");
            assert_eq!(&*entry.data, b"coalesced");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "loader must run exactly once");
    }

    #[test]
    fn single_flight_recovers_cleanly_when_leader_panics() {
        let sf: Arc<SingleFlight<u64, u64>> = Arc::new(SingleFlight::new());
        let started = Arc::new(Barrier::new(2));

        let sf1 = Arc::clone(&sf);
        let started1 = Arc::clone(&started);
        let leader = thread::spawn(move || {
            let _ = sf1.do_flight(99, || -> Result<u64, ()> {
                started1.wait();
                thread::sleep(std::time::Duration::from_millis(15));
                panic!("simulated leader panic");
            });
        });

        started.wait();
        let recovered =
            sf.do_flight(99, || -> Result<u64, ()> { Ok(1234) }).expect("waiter retries");
        assert_eq!(recovered, 1234);
        assert!(leader.join().is_err());
    }

    #[test]
    fn clear_releases_cached_entries_and_accounts_per_entry_overhead() {
        let cache = SharedPackCache::new(4096);
        // Tiny entries still count fixed per-entry overhead so thousands of 1-byte entries
        // cannot grow memory past the configured budget.
        for i in 0..200u64 {
            cache.put_with_work(1, i + 1, b"x", Kind::Blob, 1, 16.0);
        }
        let retained = (0..200u64).filter(|&i| cache.get(1, i + 1).is_some()).count();
        assert!(
            retained <= 4096 / super::GDS_ENTRY_OVERHEAD,
            "overhead accounting must cap tiny entries (retained={retained})"
        );
        assert!(retained > 0);

        cache.clear();
        let after_clear = (0..200u64).filter(|&i| cache.get(1, i + 1).is_some()).count();
        assert_eq!(after_clear, 0, "clear must drop all cached entries");
    }

    #[test]
    fn oversize_tier_caches_large_bases_recycles_buffers_and_respects_budget() {
        // 8 MiB budget -> 3.2 MiB oversize tier (~2.4 MiB max single entry), 4.8 MiB sharded.
        let cache = SharedPackCache::new(8 * 1024 * 1024);
        assert!(cache.oversize_max_entry_bytes >= 2 * 1024 * 1024);

        let payload_a = vec![b'A'; 1_500_000];
        let payload_b = vec![b'B'; 1_500_000];
        let payload_c = vec![b'C'; 1_450_000];

        cache.put_with_work(1, 100, &payload_a, Kind::Blob, 50_000, 64.0);
        cache.put_with_work(1, 200, &payload_b, Kind::Blob, 50_000, 64.0);

        // Both fit inside 3.2 MiB oversize tier and serve hits via get_into.
        let mut out = Vec::new();
        assert!(cache.get_into(1, 100, &mut out).is_some());
        assert_eq!(out.len(), payload_a.len());
        assert_eq!(out[0], b'A');
        assert!(cache.get_into(1, 200, &mut out).is_some());
        assert_eq!(out[0], b'B');

        // Record heap pointer of an existing entry before inserting a 3rd entry that evicts one.
        let ptrs_before: Vec<usize> =
            cache.oversize.lock().entries.iter().map(|e| e.data.as_ptr() as usize).collect();

        // Inserting payload_c evicts the lower-priority entry and recycles its Vec<u8> in place.
        cache.put_with_work(1, 300, &payload_c, Kind::Blob, 48_000, 128.0);
        let oversize = cache.oversize.lock();
        assert!(oversize.used_bytes <= oversize.max_bytes);
        let ptr_c = oversize
            .entries
            .iter()
            .find(|e| e.key == super::PackEntryKey { pack_id: 1, offset: 300 })
            .expect("entry C cached")
            .data
            .as_ptr() as usize;
        drop(oversize);
        assert!(
            ptrs_before.contains(&ptr_c),
            "expected entry C to reuse evicted Vec<u8> allocation in place"
        );

        assert!(cache.get_into(1, 300, &mut out).is_some());
        assert_eq!(out.len(), payload_c.len());
        assert_eq!(out[0], b'C');

        cache.clear();
        assert_eq!(cache.oversize_bloom.load(Ordering::Acquire), 0);
        assert!(cache.get_into(1, 300, &mut out).is_none());
    }

    #[test]
    fn for_repo_clamps_excessive_delta_base_cache_limit_and_honors_zero() {
        let dir = tempfile::tempdir().unwrap();
        let repo_huge = gix::init_bare(dir.path().join("huge")).unwrap();
        std::fs::write(repo_huge.git_dir().join("config"), "[core]\n\tdeltaBaseCacheLimit = 16g\n")
            .unwrap();
        let opened_huge = gix::open_opts(
            repo_huge.git_dir(),
            gix::open::Options::isolated().open_path_as_is(true),
        )
        .unwrap();
        let cache = SharedPackCache::for_repo(&opened_huge).expect("cache enabled");
        assert_eq!(
            cache.budget_bytes,
            SharedPackCache::MAX_REPO_PACK_CACHE_BUDGET_BYTES,
            "excessive core.deltaBaseCacheLimit must be clamped"
        );

        let repo_zero = gix::init_bare(dir.path().join("zero")).unwrap();
        std::fs::write(repo_zero.git_dir().join("config"), "[core]\n\tdeltaBaseCacheLimit = 0\n")
            .unwrap();
        let opened_zero = gix::open_opts(
            repo_zero.git_dir(),
            gix::open::Options::isolated().open_path_as_is(true),
        )
        .unwrap();
        assert!(SharedPackCache::for_repo(&opened_zero).is_none());
    }
}

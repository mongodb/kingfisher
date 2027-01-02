//! Pack-ordered Git history planning and bounded-memory blob decoding.
//!
//! Decodes commits, trees, and blobs directly from Git packfiles in pack-offset
//! order using bounded local and shared delta-base caches, falling back to
//! `gix`'s replacement-aware object store for loose objects, thin packs, and
//! alternate object stores.

use std::{
    collections::VecDeque,
    fs,
    hash::BuildHasher,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

use anyhow::{Result, bail};
use bstr::{BStr, BString, ByteSlice};
use gix::{
    ObjectId, Repository, ThreadSafeRepository,
    hashtable::{hash::Builder as OidHashBuilder, hash_table::HashTable},
    object::Kind,
    odb::pack::{data, index},
};
use globset::GlobSet;
use kingfisher_core::fx_hash::FxHashMap;

/// Sentinel `pack` index indicating a loose or fallback object not served by a local pack.
pub(crate) const LOOSE_PACK: u32 = u32::MAX;
/// Sentinel `commit` or `path` index for unreferenced/dangling blobs or metadata-less ODB scans.
pub(crate) const NO_INDEX: u32 = u32::MAX;

const LOCAL_BASE_CAP_BYTES: usize = 9 << 20;
const LOCAL_BASE_MAX_ENTRIES: usize = 128;
const SHARED_SHARDS: usize = 8;
const SHARED_SHARD_CAP_BYTES: usize = 6 << 20;
const SHARED_BASE_MIN_BYTES: u64 = 32 << 10;
const MAX_DELTA_CHAIN: usize = 512;
const PACK_ALLOC_LIMIT_BYTES: usize = 128 << 20;
const TREE_BATCH_SIZE: usize = 1024;
const TREE_REFRESH_INTERVAL: usize = 128 * TREE_BATCH_SIZE;
const BLOB_REGION_BYTES: u64 = 16 << 20;
const BLOB_BATCH_SIZE: usize = 768;

/// Immutable pack metadata retained after dropping `.idx` and `.pack` mmaps.
pub(crate) struct PackSource {
    path: PathBuf,
    hash: gix::hash::Kind,
    checksum: ObjectId,
    len: usize,
    id: u32,
}

impl PackSource {
    /// Reopen and verify the pack and its index. Returns `None` if a concurrent
    /// repack replaced or removed the file, letting callers fall back to `gix`.
    pub(crate) fn reopen(&self) -> Option<Pack> {
        let mut file = data::File::at(&self.path, self.hash).ok()?;
        if file.data_len() != self.len || file.checksum() != self.checksum {
            return None;
        }
        file.id = self.id;
        file.alloc_limit_bytes = Some(PACK_ALLOC_LIMIT_BYTES);
        let index = index::File::at(self.path.with_extension("idx"), self.hash).ok()?;
        if index.pack_checksum() != self.checksum || index.num_objects() != file.num_objects() {
            return None;
        }
        Some(Pack { file, index })
    }
}

pub(crate) struct Pack {
    pub(crate) file: data::File,
    pub(crate) index: index::File,
}

#[derive(Default)]
pub(crate) struct Packs {
    files: Vec<Pack>,
    /// Maps each packed OID to `(pack_index, row_in_index)`.
    /// Index files already hold the full OIDs and 64-bit pack offsets.
    locations: HashTable<(u32, u32)>,
}

/// Translate MSYS2/Cygwin POSIX drive paths (`/c/...`, `/cygdrive/c/...`) into
/// native Windows drive paths (`C:/...`) so shared clones created by MSYS2 Git
/// resolve their alternate pack directories on Windows.
#[cfg(any(windows, test))]
fn msys_posix_to_windows_path(raw: &str) -> Option<PathBuf> {
    let after_root = raw.strip_prefix("/cygdrive/").or_else(|| raw.strip_prefix('/'))?;
    let bytes = after_root.as_bytes();
    if !bytes.is_empty() && bytes[0].is_ascii_alphabetic() && (bytes.len() == 1 || bytes[1] == b'/')
    {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let tail = if bytes.len() > 1 { &after_root[1..] } else { "/" };
        return Some(PathBuf::from(format!("{drive}:{tail}")));
    }
    None
}

fn resolve_alternate_dir(base_dir: &Path, alt_path: &Path) -> Option<PathBuf> {
    let direct =
        if alt_path.is_absolute() { alt_path.to_path_buf() } else { base_dir.join(alt_path) };
    if direct.is_dir() {
        return Some(direct);
    }
    #[cfg(windows)]
    {
        let trimmed = alt_path.to_str().map(|s| s.trim_end_matches('\r'));
        if let Some(raw) = trimmed {
            if raw.len() != alt_path.to_str().map_or(0, str::len) {
                let path = Path::new(raw);
                let candidate =
                    if path.is_absolute() { path.to_path_buf() } else { base_dir.join(path) };
                if candidate.is_dir() {
                    return Some(candidate);
                }
            }
            if let Some(win_path) = msys_posix_to_windows_path(raw)
                && win_path.is_dir()
            {
                return Some(win_path);
            }
        }
    }
    None
}

/// Return the primary Git object directory plus any alternates discovered
/// recursively via `info/alternates` (deduplicated, cycle-safe).
pub(crate) fn object_dirs(primary: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = kingfisher_core::fx_hash::FxHashSet::default();
    let mut queue = VecDeque::new();
    queue.push_back(primary.to_path_buf());
    while let Some(dir) = queue.pop_front() {
        let canonical = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !seen.insert(canonical) {
            continue;
        }
        let alt_file = dir.join("info").join("alternates");
        if let Ok(contents) = fs::read(&alt_file) {
            let parsed = gix::odb::alternate::parse(&contents).unwrap_or_else(|_| {
                String::from_utf8_lossy(&contents)
                    .lines()
                    .filter_map(|raw_line| {
                        let line = raw_line.trim();
                        if line.is_empty() || line.starts_with('#') {
                            return None;
                        }
                        let unquoted = line
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                            .unwrap_or(line);
                        Some(PathBuf::from(unquoted))
                    })
                    .collect()
            });
            for alt_path in parsed {
                if let Some(resolved) = resolve_alternate_dir(&dir, &alt_path) {
                    queue.push_back(resolved);
                }
            }
        }
        dirs.push(dir);
    }
    dirs
}

impl Packs {
    pub(crate) fn open(shared: &ThreadSafeRepository, repo: &Repository) -> Result<Self> {
        let mut packs = Self::default();
        if repo.objects.store_ref().replacements().next().is_some() {
            return Ok(packs);
        }
        let kind = repo.object_hash();
        let mut idx_paths: Vec<PathBuf> = Vec::new();
        for obj_dir in object_dirs(shared.objects_dir()) {
            let Ok(entries) = fs::read_dir(obj_dir.join("pack")) else {
                continue;
            };
            let mut dir_idxs: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|ext| ext == "idx"))
                .collect();
            kingfisher_core::sort_stable(&mut dir_idxs);
            idx_paths.extend(dir_idxs);
        }
        if idx_paths.is_empty() {
            return Ok(packs);
        }

        for path in idx_paths {
            let Ok(index) = index::File::at(&path, kind) else {
                continue;
            };
            let pack_path = path.with_extension("pack");
            let Ok(mut file) = data::File::at(&pack_path, kind) else {
                continue;
            };
            if file.num_objects() != index.num_objects() || index.pack_checksum() != file.checksum()
            {
                continue;
            }
            let pack_id = packs.files.len() as u32;
            file.id = pack_id;
            file.alloc_limit_bytes = Some(PACK_ALLOC_LIMIT_BYTES);
            packs.files.push(Pack { file, index });
        }

        let total: usize = packs.files.iter().map(|p| p.index.num_objects() as usize).sum();
        packs.locations.reserve(total, |&(pack, row)| {
            OidHashBuilder.hash_one(packs.files[pack as usize].index.oid_at_index(row))
        });

        for (pack_idx, pack) in packs.files.iter().enumerate() {
            let pack_id = pack_idx as u32;
            for row in 0..pack.index.num_objects() {
                let oid = pack.index.oid_at_index(row);
                let hash = OidHashBuilder.hash_one(oid);
                if packs
                    .locations
                    .find(hash, |&(p, r)| packs.files[p as usize].index.oid_at_index(r) == oid)
                    .is_none()
                {
                    packs.locations.insert_unique(hash, (pack_id, row), |&(p, r)| {
                        OidHashBuilder.hash_one(packs.files[p as usize].index.oid_at_index(r))
                    });
                }
            }
        }
        Ok(packs)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub(crate) fn num_objects_per_pack(&self) -> Vec<u32> {
        self.files.iter().map(|p| p.index.num_objects()).collect()
    }

    pub(crate) fn oid_and_offset(&self, pack: u32, row: u32) -> (ObjectId, u64) {
        let idx = &self.files[pack as usize].index;
        (idx.oid_at_index(row).to_owned(), idx.pack_offset_at_index(row))
    }

    /// Look up `(pack_id, row_in_index, pack_offset)` for `id`.
    #[inline]
    pub(crate) fn lookup(&self, id: &ObjectId) -> Option<(u32, u32, u64)> {
        let hash = OidHashBuilder.hash_one(id.as_ref());
        let &(pack, row) = self
            .locations
            .find(hash, |&(p, r)| self.files[p as usize].index.oid_at_index(r) == id.as_ref())?;
        let offset = self.files[pack as usize].index.pack_offset_at_index(row);
        Some((pack, row, offset))
    }

    #[inline]
    pub(crate) fn location(&self, id: &ObjectId) -> (u32, u64) {
        match self.lookup(id) {
            Some((pack, _, offset)) => (pack, offset),
            None => (LOOSE_PACK, 0),
        }
    }

    /// Resolve the object kind of a pack entry by chasing only delta headers
    /// without inflating any payload, following `RefDelta` bases across packs.
    pub(crate) fn resolve_kind(&self, mut pack_idx: u32, mut offset: u64) -> Option<Kind> {
        use data::entry::Header;
        let mut visited: Vec<(u32, u64)> = Vec::new();
        for step in 0..MAX_DELTA_CHAIN {
            let pack = self.files.get(pack_idx as usize)?;
            let entry = pack.file.entry(offset).ok()?;
            match entry.header {
                Header::Commit => return Some(Kind::Commit),
                Header::Tree => return Some(Kind::Tree),
                Header::Blob => return Some(Kind::Blob),
                Header::Tag => return Some(Kind::Tag),
                Header::OfsDelta { base_distance } => {
                    let next_offset = entry.checked_base_pack_offset(base_distance)?;
                    if next_offset == offset {
                        return None;
                    }
                    if step >= 8 {
                        if visited.contains(&(pack_idx, next_offset)) {
                            return None;
                        }
                        visited.push((pack_idx, offset));
                    }
                    offset = next_offset;
                }
                Header::RefDelta { base_id } => {
                    let (next_pack, next_offset) = if let Some(row) = pack.index.lookup(base_id) {
                        (pack_idx, pack.index.pack_offset_at_index(row))
                    } else {
                        let (other_pack, _, other_offset) = self.lookup(&base_id)?;
                        (other_pack, other_offset)
                    };
                    if (next_pack, next_offset) == (pack_idx, offset)
                        || visited.contains(&(next_pack, next_offset))
                    {
                        return None;
                    }
                    visited.push((pack_idx, offset));
                    pack_idx = next_pack;
                    offset = next_offset;
                }
            }
        }
        None
    }

    /// Reopen pack data mappings to release accumulated clean page-cache pages
    /// after walking a large tree frontier.
    pub(crate) fn refresh(&mut self) {
        for pack in &mut self.files {
            if let Ok(mut file) = data::File::at(pack.file.path(), pack.file.object_hash())
                && file.data_len() == pack.file.data_len()
                && file.checksum() == pack.file.checksum()
            {
                file.id = pack.file.id;
                file.alloc_limit_bytes = pack.file.alloc_limit_bytes;
                pack.file = file;
            }
        }
    }

    /// Release all `.idx` and `.pack` memory mappings before blob scanning begins.
    pub(crate) fn into_sources(self) -> Vec<PackSource> {
        self.files
            .into_iter()
            .map(|p| PackSource {
                path: p.file.path().to_path_buf(),
                hash: p.file.object_hash(),
                checksum: p.file.checksum(),
                len: p.file.data_len(),
                id: p.file.id,
            })
            .collect()
    }
}

/// Compact 1-bit-per-object tracker for packed objects (~62 KiB for 500k objects).
pub(crate) struct PackVisited {
    counts: Vec<u32>,
    words: Vec<Vec<u64>>,
}

impl PackVisited {
    pub(crate) fn new(counts: Vec<u32>) -> Self {
        let words = counts.iter().map(|&n| vec![0u64; (n as usize).div_ceil(64)]).collect();
        Self { counts, words }
    }

    #[inline]
    pub(crate) fn mark(&mut self, pack: u32, row: u32) {
        if let Some(pack_words) = self.words.get_mut(pack as usize) {
            let word = (row as usize) / 64;
            let bit = (row as usize) % 64;
            if let Some(slot) = pack_words.get_mut(word) {
                *slot |= 1u64 << bit;
            }
        }
    }

    #[inline]
    pub(crate) fn is_visited(&self, pack: u32, row: u32) -> bool {
        let Some(pack_words) = self.words.get(pack as usize) else {
            return false;
        };
        let word = (row as usize) / 64;
        let bit = (row as usize) % 64;
        pack_words.get(word).is_some_and(|&w| (w & (1u64 << bit)) != 0)
    }

    pub(crate) fn unvisited(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.words.iter().enumerate().flat_map(|(pack_idx, pack_words)| {
            let total = self.counts[pack_idx] as usize;
            let pack_id = pack_idx as u32;
            pack_words.iter().enumerate().flat_map(move |(word_idx, &word)| {
                let base = word_idx * 64;
                let remaining = total.saturating_sub(base).min(64);
                let mask = if remaining == 64 { u64::MAX } else { (1u64 << remaining) - 1 };
                let mut unset = (!word) & mask;
                std::iter::from_fn(move || {
                    if unset == 0 {
                        return None;
                    }
                    let bit = unset.trailing_zeros() as usize;
                    unset &= unset - 1;
                    Some((pack_id, (base + bit) as u32))
                })
            })
        })
    }
}

pub(crate) struct BoundedPackCache {
    inner: gix::odb::pack::cache::lru::MemoryCappedHashmap,
    max_entry: usize,
}

impl BoundedPackCache {
    pub(crate) fn new(cap: usize, max_entry: usize) -> Self {
        Self {
            inner: gix::odb::pack::cache::lru::MemoryCappedHashmap::new(cap),
            max_entry: max_entry.min(cap),
        }
    }
}

impl gix::odb::pack::cache::DecodeEntry for BoundedPackCache {
    fn get(&mut self, p: u32, off: u64, out: &mut Vec<u8>) -> Option<(Kind, usize)> {
        self.inner.get(p, off, out)
    }

    fn put(&mut self, p: u32, off: u64, bytes: &[u8], kind: Kind, size: usize) {
        if bytes.len() <= self.max_entry {
            self.inner.put(p, off, bytes, kind, size);
        }
    }
}

type BaseKey = (u32, u64);

#[derive(Default)]
struct BaseCacheShard {
    map: FxHashMap<BaseKey, Arc<Vec<u8>>>,
    order: VecDeque<BaseKey>,
    bytes: usize,
}

/// 8-way sharded bounded cache for undeltified delta bases shared across workers.
struct SharedBases {
    kind: Kind,
    shards: [Mutex<BaseCacheShard>; SHARED_SHARDS],
}

impl SharedBases {
    fn new(kind: Kind) -> Self {
        Self { kind, shards: Default::default() }
    }

    #[inline]
    fn shard(&self, key: BaseKey) -> &Mutex<BaseCacheShard> {
        &self.shards[(key.1 as usize) % SHARED_SHARDS]
    }

    fn get(&self, key: BaseKey) -> Option<Arc<Vec<u8>>> {
        self.shard(key).lock().unwrap().map.get(&key).cloned()
    }

    fn put(&self, key: BaseKey, bytes: &Arc<Vec<u8>>) {
        let cap = bytes.capacity();
        if cap > SHARED_SHARD_CAP_BYTES {
            return;
        }
        let data = Arc::clone(bytes);
        let mut cache = self.shard(key).lock().unwrap();
        if cache.map.contains_key(&key) {
            return;
        }
        while cache.bytes + cap > SHARED_SHARD_CAP_BYTES {
            let Some(evicted) = cache.order.pop_front() else {
                break;
            };
            if let Some(old) = cache.map.remove(&evicted) {
                cache.bytes = cache.bytes.saturating_sub(old.capacity());
            }
        }
        cache.order.push_back(key);
        cache.bytes += cap;
        cache.map.insert(key, data);
    }
}

#[derive(Default)]
struct LocalBases {
    pack: Option<(u32, Kind)>,
    objects: VecDeque<(u64, Arc<Vec<u8>>)>,
    used: usize,
    chain: Vec<(u64, data::Entry)>,
    delta: Vec<u8>,
    scratch: Vec<u8>,
}

/// Result of attempting to decode a packed blob within the local budget.
pub(crate) enum BlobDecode<'a> {
    Ready(&'a [u8]),
    TooLarge,
    NeedsFallback,
}

enum LocalLoad {
    Ready(usize),
    TooLarge,
    NeedsFallback,
}

impl LocalBases {
    fn remember(&mut self, offset: u64, buf: Arc<Vec<u8>>) {
        self.used += buf.capacity();
        self.objects.push_back((offset, buf));
        while self.objects.len() > LOCAL_BASE_MAX_ENTRIES
            || (self.used > LOCAL_BASE_CAP_BYTES && self.objects.len() > 1)
        {
            let (_, evicted) = self.objects.pop_front().unwrap();
            self.used = self.used.saturating_sub(evicted.capacity());
            if let Ok(mut buf) = Arc::try_unwrap(evicted) {
                buf.clear();
                self.scratch = buf;
            }
        }
    }

    fn load(
        &mut self,
        shared: &SharedBases,
        pack: &Pack,
        mut offset: u64,
        inflate: &mut gix::zlib::Inflate,
        max_size: Option<u64>,
    ) -> LocalLoad {
        use data::entry::Header;
        let file = &pack.file;
        if self.pack != Some((file.id, shared.kind)) {
            self.pack = Some((file.id, shared.kind));
            self.objects.clear();
            self.used = 0;
        }
        self.chain.clear();
        let limit_usize = max_size.and_then(|n| usize::try_from(n).ok()).unwrap_or(usize::MAX);
        let cap = limit_usize.min(LOCAL_BASE_CAP_BYTES);

        let mut base = loop {
            if let Some(i) = self.objects.iter().rposition(|(k, _)| *k == offset) {
                break i;
            }
            let Ok(entry) = file.entry(offset) else {
                return LocalLoad::NeedsFallback;
            };
            if self.chain.len() >= MAX_DELTA_CHAIN {
                return LocalLoad::NeedsFallback;
            }
            let parent = match &entry.header {
                header if header.as_kind() == Some(shared.kind) => {
                    if self.chain.is_empty()
                        && max_size.is_some_and(|m| entry.decompressed_size > m)
                    {
                        return LocalLoad::TooLarge;
                    }
                    if entry.decompressed_size > cap as u64 {
                        return LocalLoad::NeedsFallback;
                    }
                    let key = (file.id, offset);
                    let share =
                        !self.chain.is_empty() && entry.decompressed_size >= SHARED_BASE_MIN_BYTES;
                    if share && let Some(bytes) = shared.get(key) {
                        self.remember(offset, bytes);
                        break self.objects.len() - 1;
                    }
                    let mut buf =
                        if share { Vec::new() } else { std::mem::take(&mut self.scratch) };
                    let len = entry.decompressed_size as usize;
                    if buf.try_reserve_exact(len).is_err() {
                        return LocalLoad::NeedsFallback;
                    }
                    buf.resize(len, 0);
                    if file.decompress_entry(&entry, inflate, &mut buf).is_err() {
                        return LocalLoad::NeedsFallback;
                    }
                    let buf = Arc::new(buf);
                    if share {
                        shared.put(key, &buf);
                    }
                    self.remember(offset, buf);
                    break self.objects.len() - 1;
                }
                Header::OfsDelta { base_distance } => {
                    if entry.decompressed_size > cap as u64 {
                        return LocalLoad::NeedsFallback;
                    }
                    let Some(base_off) = entry.checked_base_pack_offset(*base_distance) else {
                        return LocalLoad::NeedsFallback;
                    };
                    base_off
                }
                Header::RefDelta { base_id } => {
                    if entry.decompressed_size > cap as u64 {
                        return LocalLoad::NeedsFallback;
                    }
                    let Some(row) = pack.index.lookup(base_id) else {
                        return LocalLoad::NeedsFallback;
                    };
                    pack.index.pack_offset_at_index(row)
                }
                _ => return LocalLoad::NeedsFallback,
            };
            self.chain.push((offset, entry));
            offset = parent;
        };

        while let Some((off, entry)) = self.chain.pop() {
            let is_final = self.chain.is_empty();
            let delta_len = entry.decompressed_size as usize;
            if self.delta.capacity() < delta_len
                && self.delta.try_reserve_exact(delta_len - self.delta.len()).is_err()
            {
                return LocalLoad::NeedsFallback;
            }
            self.delta.resize(delta_len, 0);
            if file.decompress_entry(&entry, inflate, &mut self.delta).is_err() {
                return LocalLoad::NeedsFallback;
            }
            let mut out = std::mem::take(&mut self.scratch);
            match expand(&self.objects[base].1, &self.delta, cap, max_size, is_final, &mut out) {
                ExpandResult::Ok => {}
                ExpandResult::TooLarge => return LocalLoad::TooLarge,
                ExpandResult::Fallback => return LocalLoad::NeedsFallback,
            }
            self.remember(off, Arc::new(out));
            base = self.objects.len() - 1;
        }

        if max_size.is_some_and(|m| self.objects[base].1.len() as u64 > m) {
            return LocalLoad::TooLarge;
        }
        LocalLoad::Ready(base)
    }
}

enum ExpandResult {
    Ok,
    TooLarge,
    Fallback,
}

/// Apply a Git delta instruction stream (`base` -> `out`).
/// Rejects malformed or oversized deltas cleanly so callers can skip or retry through `gix`.
fn expand(
    base: &[u8],
    mut input: &[u8],
    cap: usize,
    max_size: Option<u64>,
    is_final: bool,
    out: &mut Vec<u8>,
) -> ExpandResult {
    fn read_varint(bytes: &mut &[u8]) -> Option<usize> {
        let mut n = 0usize;
        for shift in (0..28).step_by(7) {
            let byte = bytes.split_off_first().copied()?;
            n |= usize::from(byte & 127) << shift;
            if byte < 128 {
                return Some(n);
            }
        }
        None
    }

    let Some(expected_base) = read_varint(&mut input) else {
        return ExpandResult::Fallback;
    };
    if expected_base != base.len() {
        return ExpandResult::Fallback;
    }
    let Some(len) = read_varint(&mut input) else {
        return ExpandResult::Fallback;
    };
    if is_final && max_size.is_some_and(|m| len as u64 > m) {
        return ExpandResult::TooLarge;
    }
    if len > cap {
        return ExpandResult::Fallback;
    }
    out.clear();
    if out.try_reserve_exact(len).is_err() {
        return ExpandResult::Fallback;
    }
    while let Some(&cmd) = input.split_off_first() {
        let chunk = if cmd >= 128 {
            let mut field = |bit: u8| -> Option<usize> {
                if cmd & bit == 0 { Some(0) } else { Some(usize::from(*input.split_off_first()?)) }
            };
            let (Some(b0), Some(b1), Some(b2), Some(b3)) = (field(1), field(2), field(4), field(8))
            else {
                return ExpandResult::Fallback;
            };
            let (Some(s0), Some(s1), Some(s2)) = (field(16), field(32), field(64)) else {
                return ExpandResult::Fallback;
            };
            let start = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
            let n = s0 | (s1 << 8) | (s2 << 16);
            let copy_len = if n == 0 { 65536 } else { n };
            let Some(slice) = base.get(start..).and_then(|rest| rest.get(..copy_len)) else {
                return ExpandResult::Fallback;
            };
            slice
        } else {
            if cmd == 0 {
                return ExpandResult::Fallback;
            }
            let Some(slice) = input.split_off(..usize::from(cmd)) else {
                return ExpandResult::Fallback;
            };
            slice
        };
        if chunk.len() > len - out.len() {
            return ExpandResult::Fallback;
        }
        out.extend_from_slice(chunk);
    }
    if out.len() == len { ExpandResult::Ok } else { ExpandResult::Fallback }
}

pub(crate) struct Decoder {
    bases: LocalBases,
    buf: Vec<u8>,
    cache: BoundedPackCache,
    inflate: gix::zlib::Inflate,
}

impl Decoder {
    pub(crate) fn new() -> Self {
        Self {
            bases: LocalBases::default(),
            buf: Vec::new(),
            cache: BoundedPackCache::new(4 << 20, 2 << 20),
            inflate: gix::zlib::Inflate::default(),
        }
    }

    /// Many revisions of a wide tree can point directly to one undeltified
    /// base. Share that base across planning workers, just as for blobs.
    fn read_tree(&mut self, packs: &Packs, shared: &SharedBases, id: &ObjectId) -> Option<&[u8]> {
        let (pack_id, offset) = packs.location(id);
        self.read_tree_at(packs, shared, pack_id, offset)
    }

    fn read_tree_at(
        &mut self,
        packs: &Packs,
        shared: &SharedBases,
        pack_id: u32,
        offset: u64,
    ) -> Option<&[u8]> {
        self.drop_large_buf();
        let pack = packs.files.get(pack_id as usize)?;
        if let LocalLoad::Ready(idx) =
            self.bases.load(shared, pack, offset, &mut self.inflate, None)
        {
            return Some(&self.bases.objects[idx].1);
        }
        match self.decode_at(pack, offset, Kind::Tree, None) {
            BlobDecode::Ready(data) => Some(data),
            BlobDecode::TooLarge | BlobDecode::NeedsFallback => None,
        }
    }

    pub(crate) fn read_object(
        &mut self,
        packs: &Packs,
        id: &ObjectId,
        kind: Kind,
        max_size: Option<u64>,
    ) -> Option<&[u8]> {
        let (pack_id, offset) = packs.location(id);
        let pack = packs.files.get(pack_id as usize)?;
        match self.decode_at(pack, offset, kind, max_size) {
            BlobDecode::Ready(data) => Some(data),
            BlobDecode::TooLarge | BlobDecode::NeedsFallback => None,
        }
    }

    fn decode_blob(
        &mut self,
        shared: &SharedBases,
        pack: &Pack,
        offset: u64,
        max_size: Option<u64>,
    ) -> BlobDecode<'_> {
        self.drop_large_buf();
        if self.bases.scratch.capacity() > 2 << 20 {
            self.bases.scratch = Vec::new();
        }
        if self.bases.delta.capacity() > 2 << 20 {
            self.bases.delta = Vec::new();
        }
        match self.bases.load(shared, pack, offset, &mut self.inflate, max_size) {
            LocalLoad::Ready(idx) => BlobDecode::Ready(&self.bases.objects[idx].1),
            LocalLoad::TooLarge => BlobDecode::TooLarge,
            LocalLoad::NeedsFallback => BlobDecode::NeedsFallback,
        }
    }

    pub(crate) fn decode_at(
        &mut self,
        pack: &Pack,
        offset: u64,
        want_kind: Kind,
        max_size: Option<u64>,
    ) -> BlobDecode<'_> {
        self.drop_large_buf();
        let file = &pack.file;
        let Ok(entry) = file.entry(offset) else {
            return BlobDecode::NeedsFallback;
        };
        let base = |id: &gix::hash::oid| {
            let idx = pack.index.lookup(id)?;
            file.entry(pack.index.pack_offset_at_index(idx)).ok()
        };
        if !entry.header.is_delta() && max_size.is_some_and(|m| entry.decompressed_size > m) {
            return BlobDecode::TooLarge;
        }
        if entry.header.is_delta()
            && let Some(limit) = max_size
        {
            match file.decode_header(entry.clone(), &mut self.inflate, &|id| {
                Ok(base(id).map(data::decode::header::ResolvedBase::InPack))
            }) {
                Ok(hdr) if hdr.object_size > limit => return BlobDecode::TooLarge,
                Ok(_) => {}
                Err(_) => return BlobDecode::NeedsFallback,
            }
        }
        let Ok(result) = file.decode_entry(
            entry,
            &mut self.buf,
            &mut self.inflate,
            &|id, _| Ok(base(id).map(data::decode::entry::ResolvedBase::InPack)),
            &mut self.cache,
        ) else {
            return BlobDecode::NeedsFallback;
        };
        if result.kind != want_kind {
            return BlobDecode::NeedsFallback;
        }
        if max_size.is_some_and(|m| self.buf.len() as u64 > m) {
            return BlobDecode::TooLarge;
        }
        BlobDecode::Ready(&self.buf)
    }

    pub(crate) fn drop_large_buf(&mut self) {
        if self.buf.capacity() > 2 << 20 {
            self.buf = Vec::new();
        }
    }
}

/// Append-only tree path table preserving raw Git bytes.
pub(crate) struct PathTable {
    paths: Vec<BString>,
}

impl PathTable {
    pub(crate) fn new() -> Self {
        Self { paths: vec![BString::new(Vec::new())] }
    }

    #[inline]
    pub(crate) fn push_raw(&mut self, full: BString) -> u32 {
        let id = self.paths.len() as u32;
        self.paths.push(full);
        id
    }

    #[inline]
    pub(crate) fn get(&self, id: u32) -> &BStr {
        self.paths[id as usize].as_bstr()
    }

    pub(crate) fn into_paths(self) -> Vec<BString> {
        self.paths
    }
}

/// One unique Git blob scheduled for pack-ordered scanning.
pub(crate) struct PlannedBlob {
    pub(crate) id: ObjectId,
    pub(crate) pack: u32,
    pub(crate) offset: u64,
    pub(crate) commit: u32,
    pub(crate) path: u32,
    pub(crate) extra_start: u32,
    pub(crate) extra_len: u32,
}

pub(crate) struct RawBlob {
    pub(crate) id: ObjectId,
    pub(crate) pack: u32,
    pub(crate) offset: u64,
    pub(crate) commit: u32,
    pub(crate) path: u32,
    pub(crate) seq: usize,
}

struct TreeTask {
    path: u32,
    id: ObjectId,
    node: usize,
}

#[derive(Default)]
struct TreeNode {
    child: Option<NonZeroUsize>,
    sibling: Option<NonZeroUsize>,
    first: usize,
    end: usize,
}

struct DecodedTreeEntry {
    tree_idx: usize,
    is_tree: bool,
    name: BString,
    pack: u32,
    row: u32,
    offset: u64,
    id: ObjectId,
}

struct ExcludedTreeEntry {
    is_tree: bool,
    pack: u32,
    row: u32,
    offset: u64,
    id: ObjectId,
}

#[inline]
pub(crate) fn path_is_excluded(path: &BStr, exclude_globset: Option<&GlobSet>) -> bool {
    let Some(gs) = exclude_globset else {
        return false;
    };
    match path.to_path() {
        Ok(p) => gs.is_match(p),
        Err(_) => false,
    }
}

#[inline]
fn tree_path_is_excluded(path: &BStr, exclude_globset: Option<&GlobSet>) -> bool {
    if path_is_excluded(path, exclude_globset) {
        return true;
    }
    let Some(gs) = exclude_globset else {
        return false;
    };
    let mut with_slash = Vec::with_capacity(path.len() + 1);
    with_slash.extend_from_slice(path);
    with_slash.push(b'/');
    match with_slash.as_bstr().to_path() {
        Ok(p) => gs.is_match(p),
        Err(_) => false,
    }
}

/// Revisions of a wide directory often differ by just a few entries. Keep one
/// previous tree per batch and index runs of whole entries by their first OID.
/// The OID is only a hint: aliases, modes, names and all following entries must
/// match byte for byte before we can reuse the earlier visit at this path.
#[derive(Default)]
struct WideTreeCache {
    path: Option<u32>,
    bytes: Vec<u8>,
    blocks: gix::hashtable::HashMap<ObjectId, std::ops::Range<usize>>,
    next: gix::hashtable::HashMap<ObjectId, std::ops::Range<usize>>,
}

impl WideTreeCache {
    fn visit(
        &mut self,
        path: u32,
        data: &[u8],
        hash: gix::hash::Kind,
        mut emit: impl FnMut(gix::objs::tree::EntryRef<'_>),
    ) -> Result<()> {
        let mut entries = gix::objs::TreeRefIter::from_bytes(data, hash);
        // Small trees don't amortize indexing. Bound retained bytes per worker.
        if !((128 << 10)..=(4 << 20)).contains(&data.len()) {
            for entry in entries {
                emit(entry?);
            }
            return Ok(());
        }

        const BLOCK: usize = 2048;
        let same_path = self.path == Some(path);
        self.next.clear();
        let mut first = None;
        let mut start = 0;
        loop {
            let remaining = entries.remaining_bytes();
            let Some(entry) = entries.next() else { break };
            let entry = entry?;
            if same_path
                && let Some(range) = self.blocks.get(entry.oid)
                && let Some(rest) = remaining.strip_prefix(&self.bytes[range.clone()])
            {
                // Preserve block boundaries across insertions and deletions.
                let end = data.len() - rest.len();
                self.next.insert(entry.oid.to_owned(), data.len() - remaining.len()..end);
                entries = gix::objs::TreeRefIter::from_bytes(rest, hash);
                start = end;
                first = None;
                continue;
            }

            let oid = *first.get_or_insert(entry.oid);
            emit(entry);
            let end = data.len() - entries.remaining_bytes().len();
            if end - start >= BLOCK {
                self.next.insert(oid.to_owned(), start..end);
                first = None;
                start = end;
            }
        }
        self.path = Some(path);
        self.bytes.clear();
        self.bytes.reserve_exact(data.len());
        self.bytes.extend_from_slice(data);
        std::mem::swap(&mut self.blocks, &mut self.next);
        Ok(())
    }
}

fn decode_tree_batch(
    repo: &Repository,
    packs: &Packs,
    decoder: &mut Decoder,
    bases: &SharedBases,
    trees: &[TreeTask],
    track_visited: bool,
) -> Result<Vec<DecodedTreeEntry>> {
    let mut wide = WideTreeCache::default();
    let mut recent = gix::hashtable::HashMap::<ObjectId, usize>::default();
    let mut out: Vec<DecodedTreeEntry> = Vec::new();
    for (i, t) in trees.iter().enumerate() {
        let fallback;
        let data = if let Some(data) = decoder.read_tree(packs, bases, &t.id) {
            data
        } else {
            fallback = repo.find_tree(t.id)?;
            &fallback.data
        };
        wide.visit(t.path, data, repo.object_hash(), |entry| {
            let is_tree = entry.mode.is_tree();
            if !is_tree && !entry.mode.is_blob_or_symlink() {
                return;
            }
            let id = entry.oid.to_owned();
            if let Some(&prev_idx) = recent.get(&id) {
                let prev = &out[prev_idx];
                if prev.is_tree == is_tree
                    && trees[prev.tree_idx].path == t.path
                    && prev.name.as_slice() == entry.filename.as_bytes()
                {
                    return;
                }
            }
            recent.insert(id, out.len());
            let (pack, row, offset) = if is_tree && !track_visited {
                (LOOSE_PACK, 0, 0)
            } else {
                match packs.lookup(&id) {
                    Some((p, r, o)) => (p, r, o),
                    None => (LOOSE_PACK, 0, 0),
                }
            };
            out.push(DecodedTreeEntry {
                tree_idx: i,
                is_tree,
                name: entry.filename.to_owned(),
                pack,
                row,
                offset,
                id,
            });
        })?;
    }
    Ok(out)
}

fn decode_excluded_tree_batch(
    repo: &Repository,
    packs: &Packs,
    decoder: &mut Decoder,
    bases: &SharedBases,
    trees: &[(u32, u64, ObjectId)],
) -> Vec<ExcludedTreeEntry> {
    let mut wide = WideTreeCache::default();
    let mut recent = gix::hashtable::HashSet::default();
    let mut out = Vec::new();
    for &(pack_id, offset, tree_id) in trees {
        let fallback;
        let data = if let Some(data) = decoder.read_tree_at(packs, bases, pack_id, offset) {
            data
        } else if let Ok(t) = repo.find_tree(tree_id) {
            fallback = t;
            &fallback.data
        } else {
            continue;
        };
        let _ = wide.visit(0, data, repo.object_hash(), |entry| {
            let is_tree = entry.mode.is_tree();
            if !is_tree && !entry.mode.is_blob_or_symlink() {
                return;
            }
            let id = entry.oid.to_owned();
            if !recent.insert(id) {
                return;
            }
            let (pack, row, offset) = match packs.lookup(&id) {
                Some((p, r, o)) => (p, r, o),
                None => (LOOSE_PACK, 0, 0),
            };
            out.push(ExcludedTreeEntry { is_tree, pack, row, offset, id });
        });
    }
    out
}

/// Run `f` across at most `jobs` scoped worker threads over an iterator of work items,
/// preserving item order in the returned `Vec<T>`.
pub(crate) fn parallel<T: Send, W, I: Iterator + Send>(
    jobs: usize,
    work: I,
    init: impl Fn() -> W + Sync,
    f: impl Fn(&mut W, I::Item) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    let jobs = jobs.max(1);
    let n = work.size_hint().1.unwrap_or(jobs);
    let thread_count = jobs.min(n).max(1);
    if thread_count == 1 {
        let mut worker = init();
        let mut values = Vec::new();
        for item in work {
            values.push(f(&mut worker, item)?);
        }
        return Ok(values);
    }
    let next = Mutex::new(work.enumerate());
    std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(thread_count);
        for _ in 0..thread_count {
            let (next, init, f) = (&next, &init, &f);
            threads.push(std::thread::Builder::new().spawn_scoped(
                scope,
                move || -> Result<_> {
                    let mut worker = init();
                    let mut values = Vec::new();
                    loop {
                        let Some((i, item)) = next.lock().unwrap().next() else {
                            break;
                        };
                        values.push((i, f(&mut worker, item)?));
                    }
                    Ok(values)
                },
            )?);
        }
        let mut values: Vec<Option<T>> = Vec::new();
        for t in threads {
            for (i, v) in t.join().map_err(|_| anyhow::anyhow!("git history worker panicked"))?? {
                if i >= values.len() {
                    values.resize_with(i + 1, || None);
                }
                values[i] = Some(v);
            }
        }
        Ok(values.into_iter().flatten().collect())
    })
}

/// Walk root trees in parallel by depth while preserving exact deterministic
/// commit-introduction order (`seq`). When `pack_visited` is `Some`, every
/// referenced tree/blob (even excluded ones) is marked so dangling-object
/// detection remains exact.
#[expect(clippy::too_many_arguments)]
pub(crate) fn plan_trees(
    shared: &ThreadSafeRepository,
    packs: &mut Packs,
    roots: &[(u32, ObjectId)],
    jobs: usize,
    paths: &mut PathTable,
    mut pack_visited: Option<&mut PackVisited>,
    mut seen_loose: Option<&mut gix::hashtable::HashSet>,
    seen_root_trees: &mut gix::hashtable::HashSet,
    excluded_trees_seen: &mut gix::hashtable::HashSet,
    exclude_globset: Option<&GlobSet>,
    select_path: Option<&(dyn Fn(&str) -> bool + Sync)>,
    repo_path: &Path,
    deadline: Option<Instant>,
    seq_base: &mut usize,
    out_blobs: &mut Vec<RawBlob>,
) -> Result<()> {
    let track_visited = pack_visited.is_some();
    let tree_bases = SharedBases::new(Kind::Tree);
    let jobs = jobs.max(1);
    let mut nodes: Vec<TreeNode> = Vec::with_capacity(roots.len() + 1);
    let mut node_ancestry: Vec<(usize, ObjectId)> = Vec::with_capacity(roots.len() + 1);
    let mut frontier: Vec<TreeTask> = Vec::new();
    let mut root_nodes: Vec<(u32, usize)> = Vec::with_capacity(roots.len());

    for &(commit_idx, tree_id) in roots {
        if let Some(pv) = pack_visited.as_deref_mut() {
            if let Some((p, r, _)) = packs.lookup(&tree_id) {
                pv.mark(p, r);
            } else if let Some(sl) = seen_loose.as_deref_mut() {
                sl.insert(tree_id);
            }
        }
        if !seen_root_trees.insert(tree_id) {
            continue;
        }
        let node_idx = nodes.len();
        nodes.push(TreeNode::default());
        node_ancestry.push((node_idx, tree_id));
        root_nodes.push((commit_idx, node_idx));
        frontier.push(TreeTask { path: 0, id: tree_id, node: node_idx });
    }

    let mut level_blobs: Vec<(u32, u32, u64, ObjectId)> = Vec::new();
    let mut excluded_tree_queue: Vec<(u32, u64, ObjectId)> = Vec::new();
    let mut decoded_since_refresh = 0usize;
    const MAX_TREE_DEPTH: usize = 4_096;
    let mut depth = 0usize;
    let oid_hash = |(id, path): &(ObjectId, u32)| {
        OidHashBuilder.hash_one(id) ^ u64::from(*path).wrapping_mul(0x9e37_79b9_7f4a_7c15)
    };

    while !frontier.is_empty() {
        depth += 1;
        if depth > MAX_TREE_DEPTH {
            bail!(
                "git tree nesting depth exceeded {MAX_TREE_DEPTH} for repo {}",
                repo_path.display()
            );
        }
        if deadline.is_some_and(|d| Instant::now() > d) {
            bail!("git tree traversal timed out for repo {}", repo_path.display());
        }

        let mut next_frontier: Vec<TreeTask> = Vec::new();
        // The root is one group; at each subsequent depth the `(path, node)` sort
        // below makes all revisions of one parent directory consecutive, so per-dir
        // `names` and `seen` stay tiny and never grow to O(total repo history).
        let mut names: FxHashMap<(BString, bool), Option<u32>> = FxHashMap::default();
        let mut seen: HashTable<(ObjectId, u32)> = HashTable::new();
        let mut previous_path: Option<u32> = None;

        for window in frontier.chunks(96 * TREE_BATCH_SIZE) {
            if deadline.is_some_and(|d| Instant::now() > d) {
                bail!("git tree traversal timed out for repo {}", repo_path.display());
            }
            if decoded_since_refresh.saturating_add(window.len()) > TREE_REFRESH_INTERVAL {
                packs.refresh();
                decoded_since_refresh = 0;
            }
            decoded_since_refresh += window.len();

            // Decode concurrently across workers while publishing batches in strict
            // order so coordinator merging overlaps with remaining worker decodes.
            let (tasks, replies): (Vec<_>, Vec<_>) = window
                .chunks(TREE_BATCH_SIZE)
                .map(|chunk| {
                    let (tx, rx) = std::sync::mpsc::channel();
                    ((chunk, tx), (chunk, rx))
                })
                .unzip();
            let work = Mutex::new(tasks.into_iter());
            let packs_ref = &*packs;
            let bases = &tree_bases;
            std::thread::scope(|scope| -> Result<()> {
                let worker_count = replies.len().min(jobs);
                for _ in 0..worker_count {
                    let work = &work;
                    std::thread::Builder::new().spawn_scoped(scope, move || {
                        let mut r = shared.to_thread_local();
                        r.set_freelist(None);
                        let mut dec = Decoder::new();
                        loop {
                            let Some((chunk, tx)) = work.lock().unwrap().next() else {
                                break;
                            };
                            if tx
                                .send(decode_tree_batch(
                                    &r,
                                    packs_ref,
                                    &mut dec,
                                    bases,
                                    chunk,
                                    track_visited,
                                ))
                                .is_err()
                            {
                                break;
                            }
                        }
                    })?;
                }

                for (chunk, rx) in replies {
                    let entries = rx
                        .recv()
                        .map_err(|_| anyhow::anyhow!("git tree worker channel closed"))??;
                    for entry in entries {
                        let parent_task = &chunk[entry.tree_idx];
                        let already_visited = if let Some(pv) = pack_visited.as_deref_mut() {
                            if entry.pack != LOOSE_PACK {
                                let prev = pv.is_visited(entry.pack, entry.row);
                                pv.mark(entry.pack, entry.row);
                                prev
                            } else if let Some(sl) = seen_loose.as_deref_mut() {
                                !sl.insert(entry.id)
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if previous_path.replace(parent_task.path) != Some(parent_task.path) {
                            if seen.capacity() > 256 {
                                seen = HashTable::new();
                            } else {
                                seen.clear();
                            }
                            if names.capacity() > 256 {
                                names = FxHashMap::default();
                            } else {
                                names.clear();
                            }
                        }

                        let path_opt = match names.entry((entry.name, entry.is_tree)) {
                            std::collections::hash_map::Entry::Occupied(occ) => *occ.get(),
                            std::collections::hash_map::Entry::Vacant(vac) => {
                                let name = vac.key().0.as_bstr();
                                let parent_bytes = paths.get(parent_task.path);
                                let mut full = Vec::with_capacity(
                                    parent_bytes.len()
                                        + usize::from(!parent_bytes.is_empty())
                                        + name.len(),
                                );
                                if !parent_bytes.is_empty() {
                                    full.extend_from_slice(parent_bytes);
                                    full.push(b'/');
                                }
                                full.extend_from_slice(name);
                                let full_bstr = full.as_bstr();
                                let keep = if entry.is_tree {
                                    !tree_path_is_excluded(full_bstr, exclude_globset)
                                } else {
                                    !path_is_excluded(full_bstr, exclude_globset)
                                        && select_path
                                            .is_none_or(|accept| accept(&full_bstr.to_str_lossy()))
                                };
                                let val = keep.then(|| paths.push_raw(BString::from(full)));
                                vac.insert(val);
                                val
                            }
                        };

                        let Some(path_id) = path_opt else {
                            if entry.is_tree
                                && track_visited
                                && !already_visited
                                && (entry.pack != LOOSE_PACK
                                    || excluded_trees_seen.insert(entry.id))
                            {
                                excluded_tree_queue.push((entry.pack, entry.offset, entry.id));
                            }
                            continue;
                        };

                        let key = (entry.id, path_id);
                        match seen.entry(oid_hash(&key), |k| *k == key, oid_hash) {
                            gix::hashtable::hash_table::Entry::Occupied(_) => continue,
                            gix::hashtable::hash_table::Entry::Vacant(v) => {
                                v.insert(key);
                            }
                        }

                        if entry.is_tree {
                            let mut cur = parent_task.node;
                            loop {
                                let (parent_idx, ancestor_oid) = node_ancestry[cur];
                                if ancestor_oid == entry.id {
                                    bail!(
                                        "cyclic git tree detected at {} in repo {}",
                                        entry.id,
                                        repo_path.display()
                                    );
                                }
                                if parent_idx == cur {
                                    break;
                                }
                                cur = parent_idx;
                            }
                            let child_node = nodes.len();
                            let sibling = nodes[parent_task.node].child.replace(
                                NonZeroUsize::new(child_node)
                                    .expect("child node index always follows its parent"),
                            );
                            nodes.push(TreeNode { sibling, ..Default::default() });
                            node_ancestry.push((parent_task.node, entry.id));
                            next_frontier.push(TreeTask {
                                path: path_id,
                                id: entry.id,
                                node: child_node,
                            });
                        } else {
                            let node = &mut nodes[parent_task.node];
                            let blob_idx = level_blobs.len();
                            if node.first == node.end {
                                node.first = blob_idx;
                            }
                            node.end = blob_idx + 1;
                            level_blobs.push((path_id, entry.pack, entry.offset, entry.id));
                        }
                    }
                }
                Ok(())
            })?;
        }

        // Group repeated directory revisions together in strictly ascending `node`
        // (postorder commit) order so unchanged entries are elided while the
        // earliest introducing commit retains ownership. Every `node` is unique.
        next_frontier.sort_unstable_by_key(|t| (t.path, t.node));
        frontier = next_frontier;
    }

    // Reconstruct exact forward pre-order DFS sequence per commit and release
    // the tree-node tables before walking excluded subtrees so both phases do
    // not overlap at peak RSS.
    let mut stack = Vec::new();
    for (commit_idx, root_node) in root_nodes {
        stack.push(root_node);
        while let Some(node_idx) = stack.pop() {
            let node = &nodes[node_idx];
            for &(path, pack, offset, id) in &level_blobs[node.first..node.end] {
                let seq = *seq_base;
                *seq_base += 1;
                out_blobs.push(RawBlob { id, pack, offset, commit: commit_idx, path, seq });
            }
            let mut c = node.child;
            while let Some(child_idx) = c {
                let idx = child_idx.get();
                stack.push(idx);
                c = nodes[idx].sibling;
            }
        }
    }
    drop(stack);
    drop(nodes);
    drop(node_ancestry);
    drop(level_blobs);

    // Walk any excluded subtrees in parallel pack-offset batches (deduplicated
    // by OID alone via `pack_visited` / `seen_loose`) to mark their descendant
    // blobs as referenced so they are never treated as dangling.
    if let Some(pv) = pack_visited
        && !excluded_tree_queue.is_empty()
    {
        if decoded_since_refresh > 0 {
            packs.refresh();
            decoded_since_refresh = 0;
        }
        let mut excluded_depth = 0usize;
        while !excluded_tree_queue.is_empty() {
            excluded_depth += 1;
            if excluded_depth > MAX_TREE_DEPTH {
                bail!(
                    "git excluded-tree nesting depth exceeded {MAX_TREE_DEPTH} for repo {}",
                    repo_path.display()
                );
            }
            if deadline.is_some_and(|d| Instant::now() > d) {
                bail!("git excluded-tree walk timed out for repo {}", repo_path.display());
            }
            excluded_tree_queue.sort_unstable_by_key(|&(p, off, _)| (p, off));
            let mut next_excluded: Vec<(u32, u64, ObjectId)> = Vec::new();
            for window in excluded_tree_queue.chunks(96 * TREE_BATCH_SIZE) {
                if deadline.is_some_and(|d| Instant::now() > d) {
                    bail!("git excluded-tree walk timed out for repo {}", repo_path.display());
                }
                if decoded_since_refresh.saturating_add(window.len()) > TREE_REFRESH_INTERVAL {
                    packs.refresh();
                    decoded_since_refresh = 0;
                }
                decoded_since_refresh += window.len();

                let (tasks, replies): (Vec<_>, Vec<_>) = window
                    .chunks(TREE_BATCH_SIZE)
                    .map(|chunk| {
                        let (tx, rx) = std::sync::mpsc::channel();
                        ((chunk, tx), rx)
                    })
                    .unzip();
                let work = Mutex::new(tasks.into_iter());
                let packs_ref = &*packs;
                let bases = &tree_bases;
                std::thread::scope(|scope| -> Result<()> {
                    let worker_count = replies.len().min(jobs);
                    for _ in 0..worker_count {
                        let work = &work;
                        std::thread::Builder::new().spawn_scoped(scope, move || {
                            let mut r = shared.to_thread_local();
                            r.set_freelist(None);
                            let mut dec = Decoder::new();
                            loop {
                                let Some((chunk, tx)) = work.lock().unwrap().next() else {
                                    break;
                                };
                                if tx
                                    .send(decode_excluded_tree_batch(
                                        &r, packs_ref, &mut dec, bases, chunk,
                                    ))
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        })?;
                    }
                    for rx in replies {
                        let entries = rx.recv().map_err(|_| {
                            anyhow::anyhow!("git excluded-tree worker channel closed")
                        })?;
                        for entry in entries {
                            let already_visited = if entry.pack != LOOSE_PACK {
                                let prev = pv.is_visited(entry.pack, entry.row);
                                pv.mark(entry.pack, entry.row);
                                prev
                            } else if let Some(sl) = seen_loose.as_deref_mut() {
                                !sl.insert(entry.id)
                            } else {
                                !excluded_trees_seen.insert(entry.id)
                            };
                            if entry.is_tree && !already_visited {
                                next_excluded.push((entry.pack, entry.offset, entry.id));
                            }
                        }
                    }
                    Ok(())
                })?;
            }
            excluded_tree_queue = next_excluded;
        }
    }
    drop(tree_bases);
    Ok(())
}

/// Sort raw planned blobs into pack-offset order and collapse duplicate `ObjectId`s
/// so every unique blob is decoded and scanned once while keeping all distinct
/// introducing paths (earliest commit first).
pub(crate) fn finalize_blobs(
    mut raw: Vec<RawBlob>,
    paths: &[BString],
    dedup_paths_by_bytes: bool,
) -> (Vec<PlannedBlob>, Vec<(u32, u32)>) {
    raw.sort_unstable_by(|a, b| {
        (a.pack, a.offset, a.id, a.seq).cmp(&(b.pack, b.offset, b.id, b.seq))
    });

    let same_path = |a: u32, b: u32| -> bool {
        if a == b {
            return true;
        }
        dedup_paths_by_bytes
            && a != NO_INDEX
            && b != NO_INDEX
            && paths[a as usize] == paths[b as usize]
    };

    let mut planned = Vec::with_capacity(raw.len());
    let mut extra = Vec::new();

    let mut i = 0;
    while i < raw.len() {
        let first = &raw[i];
        let mut j = i + 1;
        while j < raw.len() && raw[j].id == first.id {
            j += 1;
        }
        let extra_start = extra.len() as u32;
        if j - i > 1 {
            // `raw[i..j]` is sorted by ascending `seq` (earliest commit first).
            // Retain every distinct path introduction for this blob OID so path
            // filters, allowlists, and `--no-dedup` see all non-duplicate paths.
            for item in &raw[i + 1..j] {
                if !same_path(item.path, first.path)
                    && !extra[extra_start as usize..].iter().any(|&(_, p)| same_path(p, item.path))
                {
                    extra.push((item.commit, item.path));
                }
            }
        }
        let extra_len = (extra.len() as u32) - extra_start;
        planned.push(PlannedBlob {
            id: first.id,
            pack: first.pack,
            offset: first.offset,
            commit: first.commit,
            path: first.path,
            extra_start,
            extra_len,
        });
        i = j;
    }

    (planned, extra)
}

/// Yield pack-offset batches (16 MiB regions split into chunks of at most
/// `BLOB_BATCH_SIZE` blobs, scaled down for small blob lists so all `jobs`
/// workers stay busy), opening each pack mapping lazily only when its first
/// batch is dispatched.
pub(crate) fn batches<'a>(
    blobs: &'a [PlannedBlob],
    sources: &'a [PackSource],
    jobs: usize,
) -> impl Iterator<Item = (Option<Arc<Pack>>, &'a [PlannedBlob])> + 'a {
    let chunk_size = (blobs.len() / (jobs.max(1) * 4)).clamp(1, BLOB_BATCH_SIZE);
    let mut regions: Vec<&'a [PlannedBlob]> = blobs
        .chunk_by(|a, b| {
            a.pack == b.pack && a.offset / BLOB_REGION_BYTES == b.offset / BLOB_REGION_BYTES
        })
        .collect();
    // Dispatch sparse regions (which may hold large objects) early so the
    // 2-slot large-blob scheduler drains alongside regular batches.
    crate::util::sort_stable_by(&mut regions, |a, b| {
        (a.len() / 2048, a[0].pack, a[0].offset).cmp(&(b.len() / 2048, b[0].pack, b[0].offset))
    });
    regions.into_iter().flat_map(move |region| {
        let pack_idx = region[0].pack;
        let file = (pack_idx != LOOSE_PACK)
            .then(|| sources.get(pack_idx as usize).and_then(PackSource::reopen))
            .flatten()
            .map(Arc::new);
        region.chunks(chunk_size).map(move |chunk| (file.clone(), chunk))
    })
}

#[derive(Default)]
struct LargeSlots<'a> {
    active: usize,
    waiting: VecDeque<&'a PlannedBlob>,
}

/// Bounds concurrent large (> 9 MiB) or fallback pack inflations to 2 across all
/// worker threads without blocking ordinary small-blob batches.
pub(crate) struct Scheduler<'a, 'p> {
    slots: Mutex<LargeSlots<'a>>,
    bases: SharedBases,
    max_size: Option<u64>,
    sources: &'p [PackSource],
}

impl<'a, 'p> Scheduler<'a, 'p> {
    pub(crate) fn new(max_size: Option<u64>, sources: &'p [PackSource]) -> Self {
        Self {
            slots: Mutex::new(LargeSlots::default()),
            bases: SharedBases::new(Kind::Blob),
            max_size,
            sources,
        }
    }

    /// Process a batch of blobs, invoking `run(blob, Some(bytes))` for pack-decoded
    /// blobs or `run(blob, None)` when the caller should fall back to `gix` (loose
    /// objects, external delta bases, or replaced packs). Oversized blobs strictly
    /// exceeding `max_size` are skipped without inflating.
    pub(crate) fn process(
        &self,
        decoder: &mut Decoder,
        pack: Option<&Pack>,
        batch: &'a [PlannedBlob],
        mut run: impl FnMut(&'a PlannedBlob, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        for blob in batch {
            let Some(file) = pack else {
                run(blob, None)?;
                continue;
            };
            match decoder.decode_blob(&self.bases, file, blob.offset, self.max_size) {
                BlobDecode::Ready(data) => {
                    run(blob, Some(data))?;
                    continue;
                }
                BlobDecode::TooLarge => continue,
                BlobDecode::NeedsFallback => {}
            }

            {
                let mut queue = self.slots.lock().unwrap();
                if queue.active >= 2 {
                    queue.waiting.push_back(blob);
                    continue;
                }
                queue.active += 1;
            }

            let mut run_fallback = |target: &'a PlannedBlob, p: Option<&Pack>| -> Result<()> {
                let res = match p
                    .map(|p| decoder.decode_at(p, target.offset, Kind::Blob, self.max_size))
                {
                    Some(BlobDecode::Ready(data)) => run(target, Some(data)),
                    Some(BlobDecode::TooLarge) => Ok(()),
                    Some(BlobDecode::NeedsFallback) | None => run(target, None),
                };
                decoder.drop_large_buf();
                res
            };

            let first_res = run_fallback(blob, Some(file));
            if let Err(err) = first_res {
                let mut queue = self.slots.lock().unwrap();
                queue.active = queue.active.saturating_sub(1);
                return Err(err);
            }

            loop {
                let next = {
                    let mut queue = self.slots.lock().unwrap();
                    let Some(next) = queue.waiting.pop_front() else {
                        queue.active = queue.active.saturating_sub(1);
                        break;
                    };
                    next
                };
                let reopened = (next.pack != LOOSE_PACK && next.pack != file.file.id)
                    .then(|| self.sources.get(next.pack as usize).and_then(PackSource::reopen))
                    .flatten();
                let target_pack =
                    if next.pack == file.file.id { Some(file) } else { reopened.as_ref() };
                if let Err(err) = run_fallback(next, target_pack) {
                    let mut queue = self.slots.lock().unwrap();
                    queue.active = queue.active.saturating_sub(1);
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_tree_reuses_only_identical_entries_at_the_same_path() {
        check_wide_tree(gix::hash::Kind::Sha1);
        check_wide_tree(gix::hash::Kind::Sha256);
    }

    fn check_wide_tree(hash: gix::hash::Kind) {
        let mut data = Vec::new();
        for i in 0..4096u32 {
            data.extend_from_slice(format!("100644 file-{i:04}\0").as_bytes());
            data.extend_from_slice(&i.to_le_bytes());
            data.resize(data.len() + hash.len_in_bytes() - 4, 0);
        }

        let mut cache = WideTreeCache::default();
        let mut count = 0;
        cache.visit(1, &data, hash, |_| count += 1).unwrap();
        assert_eq!(count, 4096);

        // Insert a second name for an existing blob, change an OID and a mode,
        // then delete an entry. Both shifts must allow later blocks to resync.
        let width = data.len() / 4096;
        data.drain(3000 * width..3001 * width);
        data[2000 * width..2000 * width + 6].copy_from_slice(b"100755");
        data[1001 * width - 1] = 42;
        let mut alias = data[..width].to_vec();
        alias[7..11].copy_from_slice(b"copy");
        data.splice(0..0, alias);
        let mut names = Vec::new();
        cache.visit(1, &data, hash, |e| names.push(e.filename.to_owned())).unwrap();
        assert!(names.len() < 512, "unchanged blocks should be skipped");
        for name in ["copy-0000", "file-1000", "file-2000"] {
            assert!(names.iter().any(|n| n == name), "missed {name}");
        }

        let mut other = 0;
        cache.visit(2, &data, hash, |_| other += 1).unwrap();
        assert_eq!(other, 4096);
        data.pop();
        assert!(cache.visit(2, &data, hash, |_| {}).is_err());
    }

    #[test]
    fn packed_tree_and_blob_cache_hits_require_the_requested_kind() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let repo = gix::init(dir.path())?;
        let blob = repo.write_blob(b"example")?.detach();
        let mut tree = repo.empty_tree().edit()?;
        crate::git_test_fixture::insert(&mut tree, "example", blob, 0o100644)?;
        let tree = tree.write()?.detach();
        crate::git_test_fixture::pack(&repo, &[blob, tree])?;

        let shared = ThreadSafeRepository::open(dir.path())?;
        let packs = Packs::open(&shared, &shared.to_thread_local())?;
        let trees = SharedBases::new(Kind::Tree);
        let blobs = SharedBases::new(Kind::Blob);
        let mut decoder = Decoder::new();
        let (pack, offset) = packs.location(&tree);
        let raw = repo.find_tree(tree)?;
        assert_eq!(decoder.read_tree(&packs, &trees, &tree), Some(raw.data.as_slice()));
        assert!(matches!(
            decoder.decode_blob(&blobs, &packs.files[pack as usize], offset, None),
            BlobDecode::NeedsFallback
        ));
        let (pack, offset) = packs.location(&blob);
        assert!(matches!(
            decoder.decode_blob(&blobs, &packs.files[pack as usize], offset, None),
            BlobDecode::Ready(b"example")
        ));
        assert!(decoder.read_tree(&packs, &trees, &blob).is_none());
        Ok(())
    }

    #[test]
    fn git_delta_copy_insert_and_implicit_length() {
        let mut out = vec![b'?'; 500];
        let delta = [6, 7, 0x91, 2, 3, 2, b'!', b'?', 0x90, 2];
        assert!(matches!(expand(b"abcdef", &delta, 7, None, true, &mut out), ExpandResult::Ok));
        assert_eq!(out, b"cde!?ab");

        let base = vec![b'x'; 65536];
        assert!(matches!(
            expand(&base, &[128, 128, 4, 128, 128, 4, 128], base.len(), None, true, &mut out),
            ExpandResult::Ok
        ));
        assert_eq!(out, base);
    }

    #[test]
    fn invalid_or_oversized_deltas_rejected() {
        for delta in [
            &[2, 3, 0x90, 3][..],        // base length mismatch
            &[3, 4, 0x90, 3, 1, 1],      // larger than local cap
            &[3, 1, 0],                  // reserved opcode
            &[3, 3, 0x91, 2, 3],         // copy past end
            &[3, 2, 2, b'x'],            // truncated insert
            &[3, 2, 1, b'x'],            // short output
            &[3, 1, 2, b'x', b'y'],      // excess output
            &[3, 3, 0x91, 1],            // missing COPY size
            &[3, 128, 128, 128, 128, 0], // overlong varint
        ] {
            assert!(!matches!(
                expand(b"abc", delta, 3, None, true, &mut Vec::new()),
                ExpandResult::Ok
            ));
        }
        // Final delta exceeding max_size reports TooLarge directly.
        assert!(matches!(
            expand(b"abc", &[3, 4, 0x90, 3, 1, b'd'], 1024, Some(3), true, &mut Vec::new()),
            ExpandResult::TooLarge
        ));
    }

    #[test]
    fn pack_visited_tracks_unvisited_bits() {
        let mut visited = PackVisited::new(vec![5, 70]);
        visited.mark(0, 1);
        visited.mark(0, 3);
        visited.mark(1, 0);
        visited.mark(1, 69);
        let unvisited: Vec<_> = visited.unvisited().collect();
        assert_eq!(unvisited[..3], [(0, 0), (0, 2), (0, 4)]);
        assert_eq!(unvisited.len(), 3 + 68);
        assert_eq!(*unvisited.last().unwrap(), (1, 68));
    }

    #[test]
    fn object_dirs_follows_alternates_and_guards_cycles() {
        let dir = tempfile::tempdir().unwrap();
        let primary = dir.path().join("primary/objects");
        let alt = dir.path().join("alt/objects");
        std::fs::create_dir_all(primary.join("info")).unwrap();
        std::fs::create_dir_all(alt.join("info")).unwrap();
        std::fs::write(primary.join("info/alternates"), "../../alt/objects\n").unwrap();
        std::fs::write(alt.join("info/alternates"), format!("{}\n", primary.display())).unwrap();

        let dirs = object_dirs(&primary);
        assert_eq!(dirs.len(), 2, "expected primary + alt without cycle duplication: {dirs:?}");
        assert_eq!(
            std::fs::canonicalize(&dirs[0]).unwrap(),
            std::fs::canonicalize(&primary).unwrap()
        );
        assert_eq!(std::fs::canonicalize(&dirs[1]).unwrap(), std::fs::canonicalize(&alt).unwrap());
    }

    #[test]
    fn msys_posix_to_windows_path_translates_drive_prefixes_only() {
        assert_eq!(
            msys_posix_to_windows_path("/c/Users/dev/origin/.git/objects"),
            Some(PathBuf::from("C:/Users/dev/origin/.git/objects"))
        );
        assert_eq!(
            msys_posix_to_windows_path("/cygdrive/d/repos/alt/objects"),
            Some(PathBuf::from("D:/repos/alt/objects"))
        );
        assert_eq!(msys_posix_to_windows_path("/c"), Some(PathBuf::from("C:/")));
        assert_eq!(msys_posix_to_windows_path("/tmp/not-a-drive"), None);
        assert_eq!(msys_posix_to_windows_path("C:/already/windows"), None);
        assert_eq!(msys_posix_to_windows_path("../../relative/objects"), None);
    }

    #[test]
    fn packs_open_reads_shared_clone_alternate_packs() {
        let dir = tempfile::tempdir().unwrap();
        let origin = dir.path().join("origin");
        let shared = dir.path().join("shared");

        let git = |cwd: &std::path::Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(dir.path(), &["init", origin.to_str().unwrap()]);
        std::fs::write(origin.join("secret.txt"), "hello alternate pack\n").unwrap();
        git(&origin, &["add", "secret.txt"]);
        git(&origin, &["commit", "-m", "init"]);
        git(&origin, &["gc", "--aggressive"]);
        let blob_id =
            ObjectId::from_hex(git(&origin, &["rev-parse", "HEAD:secret.txt"]).as_bytes()).unwrap();

        git(dir.path(), &["clone", "--shared", origin.to_str().unwrap(), shared.to_str().unwrap()]);
        let shared_repo = ThreadSafeRepository::open(&shared).unwrap();
        let repo = shared_repo.to_thread_local();
        let packs = Packs::open(&shared_repo, &repo).unwrap();
        let (p, _row, off) =
            packs.lookup(&blob_id).expect("shared clone must resolve blob from alternate pack");
        assert_eq!(packs.resolve_kind(p, off), Some(Kind::Blob));
    }

    #[test]
    fn plan_trees_marks_nested_excluded_subtrees_visited_without_leaking_dangling_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo");

        let git = |cwd: &std::path::Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        git(dir.path(), &["init", repo_dir.to_str().unwrap()]);
        std::fs::create_dir_all(repo_dir.join("tests").join("nested").join("deep")).unwrap();
        std::fs::create_dir_all(repo_dir.join("src")).unwrap();
        std::fs::write(
            repo_dir.join("tests").join("nested").join("deep").join("only_in_tests.txt"),
            "excluded nested fixture blob\n",
        )
        .unwrap();
        std::fs::write(
            repo_dir.join("tests").join("nested").join("shared.txt"),
            "shared across tests and src\n",
        )
        .unwrap();
        std::fs::write(repo_dir.join("src").join("shared.txt"), "shared across tests and src\n")
            .unwrap();
        std::fs::write(repo_dir.join("src").join("main.rs"), "fn main() {}\n").unwrap();
        git(&repo_dir, &["add", "."]);
        git(&repo_dir, &["commit", "-m", "init"]);
        git(&repo_dir, &["gc", "--aggressive"]);

        let tree_id =
            ObjectId::from_hex(git(&repo_dir, &["show", "-s", "--format=%T", "HEAD"]).as_bytes())
                .unwrap();
        let excluded_blob_id = ObjectId::from_hex(
            git(&repo_dir, &["rev-parse", "HEAD:tests/nested/deep/only_in_tests.txt"]).as_bytes(),
        )
        .unwrap();
        let shared_blob_id =
            ObjectId::from_hex(git(&repo_dir, &["rev-parse", "HEAD:src/shared.txt"]).as_bytes())
                .unwrap();
        let main_blob_id =
            ObjectId::from_hex(git(&repo_dir, &["rev-parse", "HEAD:src/main.rs"]).as_bytes())
                .unwrap();

        let shared_repo = ThreadSafeRepository::open(&repo_dir).unwrap();
        let repo = shared_repo.to_thread_local();
        let mut packs = Packs::open(&shared_repo, &repo).unwrap();
        let mut visited = PackVisited::new(packs.num_objects_per_pack());
        let mut seen_loose = gix::hashtable::HashSet::default();
        let mut seen_root_trees = gix::hashtable::HashSet::default();
        let mut excluded_trees_seen = gix::hashtable::HashSet::default();
        let mut paths = PathTable::new();
        let mut seq_base = 0usize;
        let mut out_blobs = Vec::new();

        let mut builder = globset::GlobSetBuilder::new();
        builder.add(globset::Glob::new("**/tests/**").unwrap());
        builder.add(globset::Glob::new("tests/**").unwrap());
        let exclude = builder.build().unwrap();

        plan_trees(
            &shared_repo,
            &mut packs,
            &[(0, tree_id)],
            2,
            &mut paths,
            Some(&mut visited),
            Some(&mut seen_loose),
            &mut seen_root_trees,
            &mut excluded_trees_seen,
            Some(&exclude),
            None,
            &repo_dir,
            None,
            &mut seq_base,
            &mut out_blobs,
        )
        .unwrap();

        let planned_ids: std::collections::HashSet<ObjectId> =
            out_blobs.iter().map(|b| b.id).collect();
        assert!(
            !planned_ids.contains(&excluded_blob_id),
            "excluded nested test blob must not be scheduled for scanning"
        );
        assert!(
            planned_ids.contains(&shared_blob_id),
            "blob shared between excluded tests/ and included src/ must still be scheduled"
        );
        assert!(planned_ids.contains(&main_blob_id));

        let (p, row, _) = packs
            .lookup(&excluded_blob_id)
            .expect("excluded nested test blob must exist in packfile");
        assert!(
            visited.is_visited(p, row),
            "excluded nested test blob must be marked visited so it is not rescanned as dangling"
        );
    }
}

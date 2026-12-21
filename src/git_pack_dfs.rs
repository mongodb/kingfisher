//! Top-down Git packfile delta-tree DFS and lazy piece-table delta reconstruction for the
//! ODB content prepass.
//!
//! `gix-pack` resolves delta objects bottom-up on demand and never caches undeltified base
//! objects or intermediate delta hops. During a whole-ODB content prepass, that forces millions
//! of redundant base inflations and intermediate delta applications.
//!
//! This module walks each packfile's `OfsDelta` / in-pack `RefDelta` dependency forest top-down:
//! - Pack headers are read in ascending offset order without inflating payloads.
//! - Non-blob subtrees (commits, trees, tags) and subtrees with no remaining scannable blobs are
//!   pruned before decompression.
//! - Each base blob and each delta stream is inflated at most once per pack.
//! - Tail-child ping-pong reuses buffers across linear delta chains (2 buffers total for a
//!   50-deep chain).
//! - Large skipped intermediate ancestors (`>= 256 KiB` with `<= 64 KiB` deltas) use a lazy
//!   piece-table (`DeltaPiece` spans referencing immutable slabs, modeled on Betterleaks'
//!   `internal/gitpack/spans.go`) to avoid copying multi-megabyte intermediate buffers.
//! - Any loose object, replaced OID (`refs/replace/`), oversized object, corrupt/truncated entry,
//!   or unresolved external base is left unmarked so the existing `gix` path handles it with zero
//!   coverage loss.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use anyhow::{Result, bail};
use gix::{
    ObjectId,
    odb::pack::{data::entry::Header, index},
    prelude::FindExt,
    zlib::Inflate,
};
use parking_lot::Mutex;
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use smallvec::SmallVec;
use tracing::debug;

use crate::{
    git_candidates::{GitBlobHandoff, GitContentCandidate, GitContentFilter},
    git_pack_cache::{SharedPackCache, SingleFlight},
    input::scan_repo_from_sync_with_cache,
};

const NONE: u32 = u32::MAX;
const BLOB_IDX_MASK: u32 = 0x7fff_ffff;
const NEEDS_WORK_BIT: u32 = 0x8000_0000;
const MAX_PREPASS_BLOB_BYTES: u64 = 4 * 1024 * 1024;
/// Upper bound on intermediate base objects reconstructed inside pack DFS.
/// Larger bases fall back to the existing `gix` path to keep peak worker RSS bounded.
const MAX_DFS_INTERMEDIATE_BYTES: usize = 16 * 1024 * 1024;
const LAZY_PIECE_MIN_BASE_BYTES: usize = 256 * 1024;
const LAZY_PIECE_MAX_DELTA_BYTES: usize = 64 * 1024;
const MAX_LAZY_PIECES: usize = 2048;
const MAX_POOLED_BUF_BYTES: usize = 512 * 1024;
const MAX_POOLED_BUFS_PER_WORKER: usize = 4;
/// Minimum remaining subtree byte weight (in KiB) to fan out multi-child branches across Rayon.
const PARALLEL_FORK_MIN_KIB: u32 = 512;
/// Minimum blob size and subtree byte weight to pipeline `filter.classify()` onto Rayon while
/// continuing down a heavy linear delta chain.
const PARALLEL_CLASSIFY_MIN_BYTES: usize = 32 * 1024;
const PARALLEL_CLASSIFY_SUBTREE_MIN_KIB: u32 = 512;
/// Global memory cap for in-flight buffers queued on async classify / spawned branch tasks.
const MAX_INFLIGHT_ASYNC_BYTES: usize = 48 * 1024 * 1024;
/// Maximum recursive parallel fan-out depth before staying in the iterative stack loop.
const MAX_PARALLEL_FORK_DEPTH: usize = 32;
/// Maximum resident payload bytes held across frames of a single serial DFS stack.
const MAX_DFS_STACK_BYTES: usize = 64 * 1024 * 1024;
/// Global cap on non-tail DFS stack and parallel-fork parent payloads across all workers.
const MAX_TOTAL_DFS_STACK_BYTES: usize = 128 * 1024 * 1024;
/// Maximum frame depth on a single serial DFS stack (bounds lazy piece-table branches too).
const MAX_DFS_STACK_DEPTH: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum NodeState {
    Unknown = 0,
    Blob = 1,
    Other = 2,
    ExternalRefDelta = 3,
    Invalid = 4,
    Visiting = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaError {
    TruncatedHeader,
    HeaderOverflow,
    BaseSizeMismatch,
    ResultTooLarge,
    TruncatedCommand,
    InvalidCommandZero,
    CopyOutOfBounds,
    InsertOutOfBounds,
    ResultSizeMismatch,
}

/// Borrowed span inside an immutable byte slab for lazy delta reconstruction.
#[derive(Clone)]
struct DeltaPiece {
    /// Exclusive end offset of this piece in the reconstructed object.
    end: usize,
    slab: Arc<Vec<u8>>,
    start: usize,
    len: usize,
}

/// Object representation carried on the DFS stack.
enum DfsPayload {
    Flat(Vec<u8>),
    Shared(Arc<Vec<u8>>),
    Pieces { pieces: Vec<DeltaPiece>, len: usize },
}

impl DfsPayload {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Flat(v) => v.len(),
            Self::Shared(s) => s.len(),
            Self::Pieces { len, .. } => *len,
        }
    }

    /// Conservative estimate of unique heap bytes retained by this payload on a DFS stack.
    #[inline]
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Flat(v) => v.len(),
            Self::Shared(s) => s.len(),
            Self::Pieces { pieces, .. } => pieces
                .len()
                .saturating_mul(std::mem::size_of::<DeltaPiece>())
                .saturating_add(LAZY_PIECE_MAX_DELTA_BYTES),
        }
    }

    fn apply_delta_to_flat(
        &self,
        instructions: &[u8],
        result_size: usize,
        out: &mut Vec<u8>,
    ) -> std::result::Result<(), DeltaError> {
        out.clear();
        out.reserve(result_size);
        match self {
            Self::Flat(base) => apply_delta_flat(base, instructions, result_size, out),
            Self::Shared(base) => apply_delta_flat(base, instructions, result_size, out),
            Self::Pieces { pieces, len } => {
                apply_delta_from_pieces(pieces, *len, instructions, result_size, out)
            }
        }
    }

    /// Applies a small delta lazily over a large base, producing a new `Pieces` payload without
    /// copying unchanged base ranges. Returns `Ok(None)` if the piece count exceeds
    /// `MAX_LAZY_PIECES`, signaling the caller to materialize directly into a flat buffer.
    fn apply_delta_lazy(
        &mut self,
        delta_bytes: &[u8],
        instructions_offset: usize,
        result_size: usize,
    ) -> std::result::Result<Option<Self>, DeltaError> {
        let base_len = self.len();
        let source_pieces: Vec<DeltaPiece> = match self {
            Self::Flat(buf) => {
                let slab: Arc<Vec<u8>> = Arc::new(std::mem::take(buf));
                *self = Self::Shared(Arc::clone(&slab));
                vec![DeltaPiece { end: base_len, slab, start: 0, len: base_len }]
            }
            Self::Shared(slab) => {
                vec![DeltaPiece { end: base_len, slab: Arc::clone(slab), start: 0, len: base_len }]
            }
            Self::Pieces { pieces, .. } => pieces.clone(),
        };

        let delta_slab: Arc<Vec<u8>> = Arc::new(delta_bytes[instructions_offset..].to_vec());
        let instructions = delta_slab.as_slice();
        let mut out_pieces: Vec<DeltaPiece> = Vec::with_capacity(source_pieces.len().min(64) + 8);
        let mut out_len = 0usize;
        let mut i = 0usize;

        while let Some(&cmd) = instructions.get(i) {
            i += 1;
            if cmd & 0x80 != 0 {
                let (ofs, size) = decode_copy_cmd(cmd, instructions, &mut i)?;
                let end = ofs.checked_add(size).ok_or(DeltaError::CopyOutOfBounds)?;
                if end > base_len {
                    return Err(DeltaError::CopyOutOfBounds);
                }
                if !visit_pieces(&source_pieces, ofs, size, |slab, start, len| {
                    if out_pieces.len() >= MAX_LAZY_PIECES {
                        return false;
                    }
                    out_len += len;
                    out_pieces.push(DeltaPiece {
                        end: out_len,
                        slab: Arc::clone(slab),
                        start,
                        len,
                    });
                    true
                }) {
                    return Ok(None);
                }
            } else if cmd == 0 {
                return Err(DeltaError::InvalidCommandZero);
            } else {
                let len = usize::from(cmd);
                let end = i.checked_add(len).ok_or(DeltaError::InsertOutOfBounds)?;
                if end > instructions.len() {
                    return Err(DeltaError::InsertOutOfBounds);
                }
                if out_pieces.len() >= MAX_LAZY_PIECES {
                    return Ok(None);
                }
                out_len += len;
                out_pieces.push(DeltaPiece {
                    end: out_len,
                    slab: Arc::clone(&delta_slab),
                    start: i,
                    len,
                });
                i = end;
            }
        }

        if out_len != result_size {
            return Err(DeltaError::ResultSizeMismatch);
        }

        Ok(Some(Self::Pieces { pieces: out_pieces, len: out_len }))
    }
}

#[inline]
fn decode_delta_header_size(data: &[u8]) -> std::result::Result<(usize, usize), DeltaError> {
    let mut shift = 0u32;
    let mut size = 0u64;
    for (idx, &byte) in data.iter().enumerate() {
        // Only one payload bit of the tenth byte fits. A shift of 63
        // otherwise silently discards the remaining bits.
        if shift >= u64::BITS || (shift == 63 && byte > 1) {
            return Err(DeltaError::HeaderOverflow);
        }
        size |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            let size = usize::try_from(size).map_err(|_| DeltaError::HeaderOverflow)?;
            return Ok((size, idx + 1));
        }
    }
    Err(DeltaError::TruncatedHeader)
}

#[inline]
fn parse_delta_header(
    delta: &[u8],
    expected_base_len: usize,
    max_result_len: usize,
) -> std::result::Result<(usize, usize), DeltaError> {
    let (base_size, c1) = decode_delta_header_size(delta)?;
    if base_size != expected_base_len {
        return Err(DeltaError::BaseSizeMismatch);
    }
    let (result_size, c2) = decode_delta_header_size(&delta[c1..])?;
    if result_size > max_result_len {
        return Err(DeltaError::ResultTooLarge);
    }
    Ok((result_size, c1 + c2))
}

#[inline]
fn decode_copy_cmd(
    cmd: u8,
    data: &[u8],
    i: &mut usize,
) -> std::result::Result<(usize, usize), DeltaError> {
    let mut ofs = 0u32;
    let mut size = 0u32;
    if cmd & 0x01 != 0 {
        ofs = u32::from(*data.get(*i).ok_or(DeltaError::TruncatedCommand)?);
        *i += 1;
    }
    if cmd & 0x02 != 0 {
        ofs |= u32::from(*data.get(*i).ok_or(DeltaError::TruncatedCommand)?) << 8;
        *i += 1;
    }
    if cmd & 0x04 != 0 {
        ofs |= u32::from(*data.get(*i).ok_or(DeltaError::TruncatedCommand)?) << 16;
        *i += 1;
    }
    if cmd & 0x08 != 0 {
        ofs |= u32::from(*data.get(*i).ok_or(DeltaError::TruncatedCommand)?) << 24;
        *i += 1;
    }
    if cmd & 0x10 != 0 {
        size = u32::from(*data.get(*i).ok_or(DeltaError::TruncatedCommand)?);
        *i += 1;
    }
    if cmd & 0x20 != 0 {
        size |= u32::from(*data.get(*i).ok_or(DeltaError::TruncatedCommand)?) << 8;
        *i += 1;
    }
    if cmd & 0x40 != 0 {
        size |= u32::from(*data.get(*i).ok_or(DeltaError::TruncatedCommand)?) << 16;
        *i += 1;
    }
    if size == 0 {
        size = 0x10000;
    }
    Ok((ofs as usize, size as usize))
}

fn apply_delta_flat(
    base: &[u8],
    instructions: &[u8],
    result_size: usize,
    out: &mut Vec<u8>,
) -> std::result::Result<(), DeltaError> {
    let mut i = 0usize;
    while let Some(&cmd) = instructions.get(i) {
        i += 1;
        let slice = if cmd & 0x80 != 0 {
            let (ofs, size) = decode_copy_cmd(cmd, instructions, &mut i)?;
            let end = ofs.checked_add(size).ok_or(DeltaError::CopyOutOfBounds)?;
            base.get(ofs..end).ok_or(DeltaError::CopyOutOfBounds)?
        } else if cmd == 0 {
            return Err(DeltaError::InvalidCommandZero);
        } else {
            let end = i.checked_add(usize::from(cmd)).ok_or(DeltaError::InsertOutOfBounds)?;
            let lit = instructions.get(i..end).ok_or(DeltaError::InsertOutOfBounds)?;
            i = end;
            lit
        };
        if out.len().saturating_add(slice.len()) > result_size {
            return Err(DeltaError::ResultSizeMismatch);
        }
        out.extend_from_slice(slice);
    }
    if out.len() != result_size {
        return Err(DeltaError::ResultSizeMismatch);
    }
    Ok(())
}

fn visit_pieces(
    pieces: &[DeltaPiece],
    mut offset: usize,
    mut remaining: usize,
    mut visit: impl FnMut(&Arc<Vec<u8>>, usize, usize) -> bool,
) -> bool {
    let mut idx = pieces.partition_point(|p| p.end <= offset);
    while remaining > 0 {
        let piece = &pieces[idx];
        let piece_start = piece.end - piece.len;
        let rel = offset - piece_start;
        let take = remaining.min(piece.len - rel);
        if !visit(&piece.slab, piece.start + rel, take) {
            return false;
        }
        offset += take;
        remaining -= take;
        idx += 1;
    }
    true
}

fn apply_delta_from_pieces(
    pieces: &[DeltaPiece],
    base_len: usize,
    instructions: &[u8],
    result_size: usize,
    out: &mut Vec<u8>,
) -> std::result::Result<(), DeltaError> {
    let mut i = 0usize;
    while let Some(&cmd) = instructions.get(i) {
        i += 1;
        if cmd & 0x80 != 0 {
            let (ofs, size) = decode_copy_cmd(cmd, instructions, &mut i)?;
            let end = ofs.checked_add(size).ok_or(DeltaError::CopyOutOfBounds)?;
            if end > base_len {
                return Err(DeltaError::CopyOutOfBounds);
            }
            if out.len().saturating_add(size) > result_size {
                return Err(DeltaError::ResultSizeMismatch);
            }
            visit_pieces(pieces, ofs, size, |slab, start, len| {
                out.extend_from_slice(&slab[start..start + len]);
                true
            });
        } else if cmd == 0 {
            return Err(DeltaError::InvalidCommandZero);
        } else {
            let end = i.checked_add(usize::from(cmd)).ok_or(DeltaError::InsertOutOfBounds)?;
            let lit = instructions.get(i..end).ok_or(DeltaError::InsertOutOfBounds)?;
            i = end;
            if out.len().saturating_add(lit.len()) > result_size {
                return Err(DeltaError::ResultSizeMismatch);
            }
            out.extend_from_slice(lit);
        }
    }
    if out.len() != result_size {
        return Err(DeltaError::ResultSizeMismatch);
    }
    Ok(())
}

struct DfsNode {
    pack_offset: u64,
    /// Low 31 bits: index into `RepositoryIndex::blobs`, or `BLOB_IDX_MASK` when none.
    /// High bit (`NEEDS_WORK_BIT`): set when this node requires content classification.
    blob_idx_and_flags: u32,
    first_child: u32,
    next_sibling: u32,
    subtree_kib: u32,
}

impl DfsNode {
    #[inline]
    fn blob_idx(&self) -> Option<usize> {
        let idx = self.blob_idx_and_flags & BLOB_IDX_MASK;
        (idx != BLOB_IDX_MASK).then_some(idx as usize)
    }

    #[inline]
    fn needs_work(&self) -> bool {
        (self.blob_idx_and_flags & NEEDS_WORK_BIT) != 0
    }
}

struct PackForest {
    pack: gix::odb::pack::data::File,
    /// Compacted to active nodes (`subtree_has_work == true`) only.
    nodes: Vec<DfsNode>,
    blob_roots: Vec<u32>,
    external_ref_roots: Vec<(u32, ObjectId)>,
}

struct WorkerState {
    inflate: Inflate,
    delta_buf: Vec<u8>,
    buf_pool: Vec<Vec<u8>>,
    local_repo: Option<gix::Repository>,
    scratch: Vec<u8>,
}

impl WorkerState {
    fn new() -> Self {
        Self {
            inflate: Inflate::default(),
            delta_buf: Vec::new(),
            buf_pool: Vec::with_capacity(MAX_POOLED_BUFS_PER_WORKER),
            local_repo: None,
            scratch: Vec::new(),
        }
    }

    /// Takes a buffer for `apply_delta` (cleared) or `decompress_node_entry` (may retain initialized
    /// length to avoid redundant zero-filling before zlib overwrites `&mut out[..size]`).
    #[inline]
    fn take_raw_buf(&mut self, min_cap: usize) -> Vec<u8> {
        if let Some(mut buf) = self.buf_pool.pop() {
            if buf.capacity() < min_cap {
                buf.reserve(min_cap - buf.len());
            }
            buf
        } else {
            Vec::with_capacity(min_cap)
        }
    }

    #[inline]
    fn take_buf(&mut self, min_cap: usize) -> Vec<u8> {
        let mut buf = self.take_raw_buf(min_cap);
        buf.clear();
        buf
    }

    #[inline]
    fn recycle_buf(&mut self, buf: Vec<u8>) {
        if buf.capacity() <= MAX_POOLED_BUF_BYTES
            && self.buf_pool.len() < MAX_POOLED_BUFS_PER_WORKER
        {
            self.buf_pool.push(buf);
        }
    }

    #[inline]
    fn trim_delta_buf(&mut self) {
        if self.delta_buf.capacity() > MAX_POOLED_BUF_BYTES {
            self.delta_buf = Vec::new();
        }
    }

    #[inline]
    fn trim_scratch(&mut self) {
        self.trim_delta_buf();
        if self.scratch.capacity() > MAX_POOLED_BUF_BYTES {
            self.scratch = Vec::new();
        }
    }

    #[inline]
    fn recycle_payload(&mut self, payload: DfsPayload) {
        match payload {
            DfsPayload::Flat(buf) => self.recycle_buf(buf),
            DfsPayload::Shared(arc) => {
                if let Ok(buf) = Arc::try_unwrap(arc) {
                    self.recycle_buf(buf);
                }
            }
            DfsPayload::Pieces { .. } => {}
        }
    }
}

/// Re-entrancy-safe pool of `WorkerState`s. Unlike `ThreadLocal<RefCell<_>>`, acquiring a worker
/// only across synchronous spans (never across `rayon::par_iter` / `scope` join points) avoids
/// double-borrow panics when Rayon steals work onto a thread waiting in a parallel fork.
struct WorkerPool {
    states: Mutex<Vec<WorkerState>>,
}

impl WorkerPool {
    fn new() -> Self {
        Self { states: Mutex::new(Vec::new()) }
    }

    #[inline]
    fn acquire(&self) -> WorkerGuard<'_> {
        let state = self.states.lock().pop().unwrap_or_else(WorkerState::new);
        WorkerGuard { pool: self, state: Some(state) }
    }
}

struct WorkerGuard<'a> {
    pool: &'a WorkerPool,
    state: Option<WorkerState>,
}

impl std::ops::Deref for WorkerGuard<'_> {
    type Target = WorkerState;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.state.as_ref().expect("worker guard present")
    }
}

impl std::ops::DerefMut for WorkerGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.state.as_mut().expect("worker guard present")
    }
}

impl Drop for WorkerGuard<'_> {
    fn drop(&mut self) {
        if let Some(mut state) = self.state.take() {
            state.trim_scratch();
            self.pool.states.lock().push(state);
        }
    }
}

struct StackFrame {
    payload: DfsPayload,
    next_child: u32,
    accounted_bytes: usize,
    reserved_bytes: usize,
}

struct StackBytesGuard<'a> {
    ctx: &'a WalkCtx<'a>,
    bytes: usize,
}

impl Drop for StackBytesGuard<'_> {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.ctx.release_stack_bytes(self.bytes);
        }
    }
}

struct DfsStack<'a> {
    ctx: &'a WalkCtx<'a>,
    frames: Vec<StackFrame>,
    bytes: usize,
}

impl<'a> DfsStack<'a> {
    fn new(ctx: &'a WalkCtx<'a>, payload: DfsPayload, first_child: u32) -> Self {
        let root_bytes = payload.retained_bytes();
        let mut frames = Vec::with_capacity(16);
        frames.push(StackFrame {
            payload,
            next_child: first_child,
            accounted_bytes: root_bytes,
            reserved_bytes: 0,
        });
        Self { ctx, frames, bytes: root_bytes }
    }

    #[inline]
    fn len(&self) -> usize {
        self.frames.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    #[inline]
    fn last_mut(&mut self) -> Option<&mut StackFrame> {
        self.frames.last_mut()
    }

    #[inline]
    fn can_push_bytes(&self, bytes: usize) -> bool {
        self.frames.len() < MAX_DFS_STACK_DEPTH
            && self.bytes.saturating_add(bytes) <= MAX_DFS_STACK_BYTES
            && self.ctx.can_reserve_stack_bytes(bytes)
    }

    fn try_push(
        &mut self,
        payload: DfsPayload,
        next_child: u32,
    ) -> std::result::Result<(), DfsPayload> {
        let frame_bytes = payload.retained_bytes();
        if self.frames.len() >= MAX_DFS_STACK_DEPTH
            || self.bytes.saturating_add(frame_bytes) > MAX_DFS_STACK_BYTES
            || !self.ctx.try_reserve_stack_bytes(frame_bytes)
        {
            return Err(payload);
        }
        self.bytes = self.bytes.saturating_add(frame_bytes);
        self.frames.push(StackFrame {
            payload,
            next_child,
            accounted_bytes: frame_bytes,
            reserved_bytes: frame_bytes,
        });
        Ok(())
    }

    fn replace_top(
        &mut self,
        payload: DfsPayload,
        next_child: u32,
    ) -> std::result::Result<DfsPayload, DfsPayload> {
        let is_non_root = self.frames.len() > 1;
        let top = self.frames.last_mut().expect("stack non-empty");
        let new_bytes = payload.retained_bytes();
        let old_accounted = top.accounted_bytes;
        let old_reserved = top.reserved_bytes;
        let next_stack_bytes = self.bytes.saturating_sub(old_accounted).saturating_add(new_bytes);
        if is_non_root {
            if next_stack_bytes > MAX_DFS_STACK_BYTES {
                return Err(payload);
            }
            if new_bytes > old_reserved {
                if !self.ctx.try_reserve_stack_bytes(new_bytes - old_reserved) {
                    return Err(payload);
                }
            } else if new_bytes < old_reserved {
                self.ctx.release_stack_bytes(old_reserved - new_bytes);
            }
            top.reserved_bytes = new_bytes;
        }
        self.bytes = next_stack_bytes;
        top.accounted_bytes = new_bytes;
        top.next_child = next_child;
        Ok(std::mem::replace(&mut top.payload, payload))
    }

    fn pop(&mut self) -> Option<StackFrame> {
        let frame = self.frames.pop()?;
        self.bytes = self.bytes.saturating_sub(frame.accounted_bytes);
        if frame.reserved_bytes > 0 {
            self.ctx.release_stack_bytes(frame.reserved_bytes);
        }
        Some(frame)
    }
}

impl Drop for DfsStack<'_> {
    fn drop(&mut self) {
        for frame in &self.frames {
            if frame.reserved_bytes > 0 {
                self.ctx.release_stack_bytes(frame.reserved_bytes);
            }
        }
    }
}

struct WalkCtx<'a> {
    blob_delta_bands: &'a [u8],
    filter: &'a GitContentFilter<'a>,
    handoff: &'a GitBlobHandoff<'a>,
    processed: &'a [AtomicBool],
    selected: &'a [AtomicBool],
    base64_only: &'a AtomicUsize,
    workers: &'a WorkerPool,
    inflight_async_bytes: &'a AtomicUsize,
    retained_stack_bytes: &'a AtomicUsize,
    forks_count: AtomicUsize,
    async_spawns: AtomicUsize,
    async_misses: AtomicUsize,
    classify_ns: AtomicU64,
    first_err: &'a Mutex<Option<anyhow::Error>>,
    cancelled: &'a AtomicBool,
    deadline: Option<Instant>,
    repo_path: &'a Path,
}

impl WalkCtx<'_> {
    #[inline]
    fn check_active(&self) -> Result<()> {
        if self.cancelled.load(Ordering::Relaxed) {
            bail!("Git content candidate prepass aborted");
        }
        check_deadline(self.deadline, self.repo_path)
    }

    fn record_error(&self, err: anyhow::Error) {
        self.cancelled.store(true, Ordering::Release);
        let mut slot = self.first_err.lock();
        if slot.is_none() {
            *slot = Some(err);
        }
    }

    #[inline]
    fn try_reserve_async_bytes(&self, bytes: usize) -> bool {
        let ok = self
            .inflight_async_bytes
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                cur.checked_add(bytes).filter(|&next| next <= MAX_INFLIGHT_ASYNC_BYTES)
            })
            .is_ok();
        if !ok {
            self.async_misses.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    #[inline]
    fn release_async_bytes(&self, bytes: usize) {
        self.inflight_async_bytes.fetch_sub(bytes, Ordering::Release);
    }

    #[inline]
    fn can_reserve_stack_bytes(&self, bytes: usize) -> bool {
        self.retained_stack_bytes
            .load(Ordering::Relaxed)
            .checked_add(bytes)
            .is_some_and(|next| next <= MAX_TOTAL_DFS_STACK_BYTES)
    }

    #[inline]
    fn try_reserve_stack_bytes(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        self.retained_stack_bytes
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                cur.checked_add(bytes).filter(|&next| next <= MAX_TOTAL_DFS_STACK_BYTES)
            })
            .is_ok()
    }

    #[inline]
    fn release_stack_bytes(&self, bytes: usize) {
        if bytes > 0 {
            self.retained_stack_bytes.fetch_sub(bytes, Ordering::Release);
        }
    }
}

#[derive(Default)]
pub(crate) struct PackDfsSummary {
    pub(crate) packs_scanned: usize,
    pub(crate) blobs_processed: usize,
}

fn check_deadline(deadline: Option<Instant>, repo_path: &Path) -> Result<()> {
    if let Some(deadline) = deadline
        && Instant::now() >= deadline
    {
        bail!("Git content candidate prepass timed out for {}", repo_path.display());
    }
    Ok(())
}

/// Discovers all `(idx_path, pack_path)` pairs visible to `repo` (including alternates), ordered
/// largest pack first, along with any OIDs overridden by `refs/replace/`.
fn discover_packs(
    repo: &gix::ThreadSafeRepository,
) -> (Vec<(PathBuf, PathBuf)>, FxHashSet<ObjectId>, gix::hash::Kind) {
    let local = repo.to_thread_local();
    let store = local.objects.store_ref();
    let object_hash = store.object_hash();
    let replaced: FxHashSet<ObjectId> = store.replacements().map(|(orig, _)| orig).collect();

    let mut object_dirs = vec![store.path().to_path_buf()];
    if let Ok(alternates) = store.alternate_db_paths() {
        object_dirs.extend(alternates);
    }

    let mut seen_packs: FxHashSet<PathBuf> = FxHashSet::default();
    let mut packs: Vec<(u64, PathBuf, PathBuf)> = Vec::new();
    for objects_dir in object_dirs {
        let pack_dir = objects_dir.join("pack");
        let Ok(read_dir) = std::fs::read_dir(&pack_dir) else {
            continue;
        };
        for entry in read_dir.flatten() {
            let idx_path = entry.path();
            if idx_path.extension().and_then(|e| e.to_str()) != Some("idx") {
                continue;
            }
            let pack_path = idx_path.with_extension("pack");
            let Ok(meta) = std::fs::metadata(&pack_path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let canonical = std::fs::canonicalize(&pack_path).unwrap_or_else(|_| pack_path.clone());
            if seen_packs.insert(canonical) {
                packs.push((meta.len(), idx_path, pack_path));
            }
        }
    }
    packs.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let pairs = packs.into_iter().map(|(_, idx, pack)| (idx, pack)).collect();
    (pairs, replaced, object_hash)
}

#[allow(clippy::too_many_arguments)]
fn build_pack_forest<F>(
    idx_path: &Path,
    pack_path: &Path,
    object_hash: gix::hash::Kind,
    replaced_oids: &FxHashSet<ObjectId>,
    blob_lookup: &F,
    blob_sizes: &[u64],
    filter: &GitContentFilter<'_>,
    seen_in_forest: &[AtomicBool],
    deadline: Option<Instant>,
    repo_path: &Path,
) -> Result<Option<PackForest>>
where
    F: Fn(&gix::oid) -> Option<usize> + Sync,
{
    let Ok(idx) = index::File::at(idx_path, object_hash) else {
        return Ok(None);
    };
    let Ok(pack) = gix::odb::pack::data::File::at(pack_path, object_hash) else {
        return Ok(None);
    };
    let n = idx.num_objects() as usize;
    if n == 0 {
        return Ok(None);
    }

    check_deadline(deadline, repo_path)?;

    let mut sorted_entries: Vec<(u64, u32)> =
        (0..n as u32).map(|idx_entry| (idx.pack_offset_at_index(idx_entry), idx_entry)).collect();
    sorted_entries.par_sort_unstable_by_key(|&(offset, _)| offset);

    // Decode pack headers in ascending pack offset order (sequential page-cache access, zero zlib).
    // Keep RawHeader at 8 bytes (instead of embedding Option<ObjectId> for 32 bytes/object) and
    // record rare ExternalRefDelta bases in a side vector.
    struct RawHeader {
        parent: u32,
        state: NodeState,
    }
    let external_bases: Mutex<Vec<(u32, ObjectId)>> = Mutex::new(Vec::new());

    let mut raw_headers: Vec<RawHeader> = sorted_entries
        .par_iter()
        .enumerate()
        .with_min_len(256)
        .map(|(node_id, &(offset, _))| {
            let Ok(entry) = pack.entry(offset) else {
                return RawHeader { state: NodeState::Invalid, parent: NONE };
            };
            match entry.header {
                Header::Blob => RawHeader { state: NodeState::Blob, parent: NONE },
                Header::Commit | Header::Tree | Header::Tag => {
                    RawHeader { state: NodeState::Other, parent: NONE }
                }
                Header::OfsDelta { base_distance } => {
                    if let Some(base_off) = Header::verified_base_pack_offset(offset, base_distance)
                        && let Ok(p) =
                            sorted_entries[..node_id].binary_search_by_key(&base_off, |&(o, _)| o)
                    {
                        RawHeader { state: NodeState::Unknown, parent: p as u32 }
                    } else {
                        RawHeader { state: NodeState::Invalid, parent: NONE }
                    }
                }
                Header::RefDelta { base_id } => {
                    if let Some(base_idx_entry) = idx.lookup(base_id) {
                        let base_off = idx.pack_offset_at_index(base_idx_entry);
                        if let Ok(p) = sorted_entries.binary_search_by_key(&base_off, |&(o, _)| o)
                            && p != node_id
                        {
                            return RawHeader { state: NodeState::Unknown, parent: p as u32 };
                        }
                    }
                    external_bases.lock().push((node_id as u32, base_id));
                    RawHeader { state: NodeState::ExternalRefDelta, parent: NONE }
                }
            }
        })
        .collect();

    check_deadline(deadline, repo_path)?;

    // Propagate root object kind through all delta chains in place with cycle protection.
    let mut path_scratch: Vec<usize> = Vec::with_capacity(64);
    for u in 0..n {
        if raw_headers[u].state != NodeState::Unknown {
            continue;
        }
        let p = raw_headers[u].parent as usize;
        if p < u && raw_headers[p].state != NodeState::Unknown {
            raw_headers[u].state = raw_headers[p].state;
            continue;
        }
        path_scratch.clear();
        let mut cur = u;
        let resolved = loop {
            match raw_headers[cur].state {
                NodeState::Unknown => {
                    raw_headers[cur].state = NodeState::Visiting;
                    path_scratch.push(cur);
                    let next = raw_headers[cur].parent;
                    if next == NONE {
                        break NodeState::Invalid;
                    }
                    cur = next as usize;
                }
                NodeState::Visiting => break NodeState::Invalid,
                known => break known,
            }
        };
        for &node in &path_scratch {
            raw_headers[node].state = resolved;
        }
    }
    drop(path_scratch);

    // Map only Blob and ExternalRefDelta nodes to RepositoryIndex blob indices in parallel.
    let mapped: Vec<u32> = (0..n)
        .into_par_iter()
        .with_min_len(256)
        .map(|u| {
            if !matches!(raw_headers[u].state, NodeState::Blob | NodeState::ExternalRefDelta) {
                return BLOB_IDX_MASK;
            }
            let oid = idx.oid_at_index(sorted_entries[u].1);
            if !replaced_oids.is_empty() && replaced_oids.contains(oid) {
                return BLOB_IDX_MASK;
            }
            let Some(bi) = blob_lookup(oid) else {
                return BLOB_IDX_MASK;
            };
            if bi >= BLOB_IDX_MASK as usize {
                return BLOB_IDX_MASK;
            }
            let size = blob_sizes[bi];
            let needs_work = !filter.exceeds_max_blob_size(size)
                && size <= MAX_PREPASS_BLOB_BYTES
                && !seen_in_forest[bi].swap(true, Ordering::AcqRel);
            (bi as u32) | if needs_work { NEEDS_WORK_BIT } else { 0 }
        })
        .collect();
    drop(idx);

    check_deadline(deadline, repo_path)?;

    // Mark active subtrees (ancestors of every node needing classification) and assign dense
    // compacted indices `0..active_count` in ascending pack-offset order so inactive commits,
    // trees, tags, and pruned blobs are omitted from `PackForest`.
    let mut remap: Vec<u32> = vec![NONE; n];
    for u in 0..n {
        if (mapped[u] & NEEDS_WORK_BIT) == 0 || remap[u] != NONE {
            continue;
        }
        let mut cur = u;
        while remap[cur] == NONE {
            remap[cur] = 0;
            let p = raw_headers[cur].parent;
            if p == NONE {
                break;
            }
            cur = p as usize;
        }
    }
    let mut active_count = 0usize;
    for slot in &mut remap {
        if *slot != NONE {
            *slot = active_count as u32;
            active_count += 1;
        }
    }
    if active_count == 0 {
        return Ok(None);
    }

    let mut nodes: Vec<DfsNode> = Vec::with_capacity(active_count);
    let mut compact_parents: Vec<u32> = Vec::with_capacity(active_count);
    let mut blob_roots: Vec<u32> = Vec::new();
    for u in 0..n {
        let new_u = remap[u];
        if new_u == NONE {
            continue;
        }
        let parent = raw_headers[u].parent;
        let compact_parent = if parent == NONE {
            if raw_headers[u].state == NodeState::Blob {
                blob_roots.push(new_u);
            }
            NONE
        } else {
            remap[parent as usize]
        };
        nodes.push(DfsNode {
            pack_offset: sorted_entries[u].0,
            blob_idx_and_flags: mapped[u],
            first_child: NONE,
            next_sibling: NONE,
            subtree_kib: 0,
        });
        compact_parents.push(compact_parent);
    }
    let mut external_bases = external_bases.into_inner();
    external_bases.sort_unstable_by_key(|&(u, _)| u);
    let mut external_ref_roots: Vec<(u32, ObjectId)> = Vec::new();
    for (u, base_id) in external_bases {
        let u_idx = u as usize;
        let new_u = remap[u_idx];
        if new_u != NONE
            && raw_headers[u_idx].parent == NONE
            && raw_headers[u_idx].state == NodeState::ExternalRefDelta
        {
            external_ref_roots.push((new_u, base_id));
        }
    }
    drop(sorted_entries);
    drop(raw_headers);
    drop(mapped);
    drop(remap);

    // Build intrusive parent->children sibling lists for the compacted active forest,
    // and track active child counts to compute exact bottom-up subtree byte weights.
    let mut in_degree: Vec<u32> = vec![0; active_count];
    for u in (0..active_count).rev() {
        let p = compact_parents[u];
        if p != NONE {
            let p_idx = p as usize;
            nodes[u].next_sibling = nodes[p_idx].first_child;
            nodes[p_idx].first_child = u as u32;
            in_degree[p_idx] += 1;
        }
    }

    // Compute exact remaining work (in KiB) under every active node via iterative post-order.
    let mut leaf_queue: Vec<u32> = Vec::new();
    for (u, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            leaf_queue.push(u as u32);
        }
    }
    while let Some(u_u32) = leaf_queue.pop() {
        let u = u_u32 as usize;
        let own_kib = if nodes[u].needs_work()
            && let Some(bi) = nodes[u].blob_idx()
        {
            let size = blob_sizes[bi];
            size.div_ceil(1024).clamp(1, u64::from(u32::MAX)) as u32
        } else {
            0
        };
        let total_kib = nodes[u].subtree_kib.saturating_add(own_kib);
        nodes[u].subtree_kib = total_kib;
        let p = compact_parents[u];
        if p != NONE {
            let p_idx = p as usize;
            nodes[p_idx].subtree_kib = nodes[p_idx].subtree_kib.saturating_add(total_kib);
            in_degree[p_idx] -= 1;
            if in_degree[p_idx] == 0 {
                leaf_queue.push(p);
            }
        }
    }
    drop(compact_parents);
    drop(in_degree);
    drop(leaf_queue);

    Ok(Some(PackForest { pack, nodes, blob_roots, external_ref_roots }))
}

#[inline]
fn decompress_node_entry(
    pack: &gix::odb::pack::data::File,
    pack_offset: u64,
    inflate: &mut Inflate,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Option<()> {
    let entry = pack.entry(pack_offset).ok()?;
    let size = usize::try_from(entry.decompressed_size).ok()?;
    if size > max_bytes {
        return None;
    }
    // Avoid zero-filling already-initialized pooled bytes before zlib overwrites `&mut out[..size]`.
    if out.len() < size {
        out.resize(size, 0);
    }
    pack.decompress_entry(&entry, inflate, &mut out[..size]).ok()?;
    out.truncate(size);
    Some(())
}

#[allow(clippy::too_many_arguments)]
fn classify_and_record(
    blob_idx: usize,
    delta_band: u8,
    bytes: &[u8],
    filter: &GitContentFilter<'_>,
    handoff: &GitBlobHandoff<'_>,
    processed: &[AtomicBool],
    selected: &[AtomicBool],
    base64_only: &AtomicUsize,
    classify_ns: &AtomicU64,
    clean_blobs: &mut u64,
    clean_bytes: &mut u64,
) -> Result<()> {
    if processed[blob_idx].load(Ordering::Relaxed) {
        return Ok(());
    }
    let t0 = Instant::now();
    let candidate = filter.classify(bytes)?;
    classify_ns.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
    if processed[blob_idx].swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    if candidate != GitContentCandidate::Clean {
        if candidate == GitContentCandidate::Base64Only {
            base64_only.fetch_add(1, Ordering::Relaxed);
        }
        selected[blob_idx].store(true, Ordering::Relaxed);
        handoff.offer(blob_idx, delta_band, bytes, candidate);
    } else {
        *clean_blobs += 1;
        *clean_bytes += bytes.len() as u64;
    }
    Ok(())
}

#[inline]
fn has_multiple_children(nodes: &[DfsNode], node_idx: usize) -> bool {
    let first = nodes[node_idx].first_child;
    first != NONE && nodes[first as usize].next_sibling != NONE
}

#[inline]
fn should_fork_parallel(
    forest: &PackForest,
    ctx: &WalkCtx<'_>,
    node_idx: usize,
    fork_depth: usize,
    parent_bytes: usize,
) -> bool {
    fork_depth < MAX_PARALLEL_FORK_DEPTH
        && forest.nodes[node_idx].subtree_kib >= PARALLEL_FORK_MIN_KIB
        && has_multiple_children(&forest.nodes, node_idx)
        && ctx.can_reserve_stack_bytes(parent_bytes)
}

fn spawn_async_classify<'scope>(
    scope: &rayon::Scope<'scope>,
    ctx: &'scope WalkCtx<'scope>,
    blob_idx: usize,
    bytes: Arc<Vec<u8>>,
    reserved_bytes: usize,
) {
    ctx.async_spawns.fetch_add(1, Ordering::Relaxed);
    scope.spawn(move |_| {
        struct ReleaseGuard<'a> {
            ctx: &'a WalkCtx<'a>,
            bytes: usize,
        }
        impl Drop for ReleaseGuard<'_> {
            fn drop(&mut self) {
                self.ctx.release_async_bytes(self.bytes);
            }
        }
        let _guard = ReleaseGuard { ctx, bytes: reserved_bytes };
        if ctx.cancelled.load(Ordering::Relaxed) {
            return;
        }
        if let Err(err) = ctx.check_active() {
            ctx.record_error(err);
            return;
        }
        let mut clean_blobs = 0u64;
        let mut clean_bytes = 0u64;
        if let Err(err) = classify_and_record(
            blob_idx,
            ctx.blob_delta_bands[blob_idx],
            &bytes,
            ctx.filter,
            ctx.handoff,
            ctx.processed,
            ctx.selected,
            ctx.base64_only,
            &ctx.classify_ns,
            &mut clean_blobs,
            &mut clean_bytes,
        ) {
            ctx.record_error(err);
            return;
        }
        if clean_blobs > 0 {
            ctx.filter.record_clean(clean_blobs, clean_bytes);
        }
    });
}

fn walk_child_from_shared_parent<'scope>(
    scope: &rayon::Scope<'scope>,
    forest: &'scope PackForest,
    ctx: &'scope WalkCtx<'scope>,
    parent_payload: &DfsPayload,
    child_idx: usize,
    fork_depth: usize,
) -> Result<()> {
    ctx.check_active()?;
    let child = &forest.nodes[child_idx];

    let mut worker = ctx.workers.acquire();
    let worker_ref = &mut *worker;
    if decompress_node_entry(
        &forest.pack,
        child.pack_offset,
        &mut worker_ref.inflate,
        &mut worker_ref.delta_buf,
        MAX_DFS_INTERMEDIATE_BYTES,
    )
    .is_none()
    {
        return Ok(());
    }

    let Ok((result_size, instr_offset)) =
        parse_delta_header(&worker_ref.delta_buf, parent_payload.len(), MAX_DFS_INTERMEDIATE_BYTES)
    else {
        return Ok(());
    };

    let mut out = worker_ref.take_buf(result_size);
    let apply_ok = parent_payload
        .apply_delta_to_flat(&worker_ref.delta_buf[instr_offset..], result_size, &mut out)
        .is_ok();
    worker_ref.trim_delta_buf();
    if !apply_ok {
        worker_ref.recycle_buf(out);
        return Ok(());
    }

    let mut clean_blobs = 0u64;
    let mut clean_bytes = 0u64;
    if child.first_child == NONE {
        if child.needs_work()
            && let Some(bi) = child.blob_idx()
        {
            classify_and_record(
                bi,
                ctx.blob_delta_bands[bi],
                &out,
                ctx.filter,
                ctx.handoff,
                ctx.processed,
                ctx.selected,
                ctx.base64_only,
                &ctx.classify_ns,
                &mut clean_blobs,
                &mut clean_bytes,
            )?;
        }
        worker_ref.recycle_buf(out);
        drop(worker);
        if clean_blobs > 0 {
            ctx.filter.record_clean(clean_blobs, clean_bytes);
        }
        return Ok(());
    }

    let child_payload = if child.needs_work()
        && let Some(bi) = child.blob_idx()
    {
        if result_size >= PARALLEL_CLASSIFY_MIN_BYTES
            && child.subtree_kib >= PARALLEL_CLASSIFY_SUBTREE_MIN_KIB
            && ctx.try_reserve_async_bytes(result_size)
        {
            let shared = Arc::new(out);
            spawn_async_classify(scope, ctx, bi, Arc::clone(&shared), result_size);
            DfsPayload::Shared(shared)
        } else {
            classify_and_record(
                bi,
                ctx.blob_delta_bands[bi],
                &out,
                ctx.filter,
                ctx.handoff,
                ctx.processed,
                ctx.selected,
                ctx.base64_only,
                &ctx.classify_ns,
                &mut clean_blobs,
                &mut clean_bytes,
            )?;
            DfsPayload::Flat(out)
        }
    } else {
        DfsPayload::Flat(out)
    };

    drop(worker);
    if clean_blobs > 0 {
        ctx.filter.record_clean(clean_blobs, clean_bytes);
    }

    walk_node_children(scope, forest, ctx, child_idx, child_payload, fork_depth)
}

fn fork_children_parallel<'scope>(
    scope: &rayon::Scope<'scope>,
    forest: &'scope PackForest,
    ctx: &'scope WalkCtx<'scope>,
    parent_idx: usize,
    parent_payload: DfsPayload,
    fork_depth: usize,
) -> Result<()> {
    let parent_bytes = parent_payload.retained_bytes();
    if fork_depth > MAX_PARALLEL_FORK_DEPTH || !ctx.try_reserve_stack_bytes(parent_bytes) {
        return walk_node_children(
            scope,
            forest,
            ctx,
            parent_idx,
            parent_payload,
            MAX_PARALLEL_FORK_DEPTH,
        );
    }
    let _parent_guard = StackBytesGuard { ctx, bytes: parent_bytes };

    ctx.forks_count.fetch_add(1, Ordering::Relaxed);
    let mut children: SmallVec<[u32; 8]> = SmallVec::new();
    let mut cur = forest.nodes[parent_idx].first_child;
    while cur != NONE {
        let node = &forest.nodes[cur as usize];
        children.push(cur);
        cur = node.next_sibling;
    }
    if children.is_empty() {
        let mut worker = ctx.workers.acquire();
        worker.recycle_payload(parent_payload);
        return Ok(());
    }
    if children.len() > 2 {
        children.sort_unstable_by(|&a, &b| {
            forest.nodes[b as usize].subtree_kib.cmp(&forest.nodes[a as usize].subtree_kib)
        });
    }

    let shared_parent = Arc::new(parent_payload);
    children.par_iter().with_min_len(1).try_for_each(|&child_id| -> Result<()> {
        walk_child_from_shared_parent(
            scope,
            forest,
            ctx,
            &shared_parent,
            child_id as usize,
            fork_depth,
        )
    })
}

fn walk_node_children<'scope>(
    scope: &rayon::Scope<'scope>,
    forest: &'scope PackForest,
    ctx: &'scope WalkCtx<'scope>,
    mut node_idx: usize,
    mut payload: DfsPayload,
    fork_depth: usize,
) -> Result<()> {
    loop {
        let first_child = forest.nodes[node_idx].first_child;
        if first_child == NONE {
            let mut worker = ctx.workers.acquire();
            worker.recycle_payload(payload);
            return Ok(());
        }

        // Wide heavy branch: share parent payload zero-copy and fan out children across Rayon.
        if should_fork_parallel(forest, ctx, node_idx, fork_depth, payload.retained_bytes()) {
            return fork_children_parallel(
                scope,
                forest,
                ctx,
                node_idx,
                payload,
                fork_depth.saturating_add(1),
            );
        }

        // Serial fast-path with tail-child ping-pong, lazy piece-table for skipped large bases,
        // async linear-chain classify offload, and dynamic handoff to parallel fan-out if a deep
        // descendant hits a wide heavy branch.
        let mut handoff_fork: Option<(usize, DfsPayload)> = None;
        let mut clean_blobs = 0u64;
        let mut clean_bytes = 0u64;
        {
            let mut worker = ctx.workers.acquire();
            let worker_ref = &mut *worker;
            let mut stack = DfsStack::new(ctx, payload, first_child);
            let mut visited_since_check = 0u32;

            while !stack.is_empty() {
                let stack_depth = stack.len();
                let top = stack.last_mut().expect("stack non-empty");
                let child_id = top.next_child;
                if child_id == NONE {
                    let finished = stack.pop().expect("stack non-empty");
                    worker_ref.recycle_payload(finished.payload);
                    continue;
                }
                let child_idx = child_id as usize;
                let child = &forest.nodes[child_idx];
                top.next_child = child.next_sibling;
                let is_last_child = top.next_child == NONE;

                visited_since_check += 1;
                if visited_since_check >= 64 {
                    visited_since_check = 0;
                    ctx.check_active()?;
                }

                if decompress_node_entry(
                    &forest.pack,
                    child.pack_offset,
                    &mut worker_ref.inflate,
                    &mut worker_ref.delta_buf,
                    MAX_DFS_INTERMEDIATE_BYTES,
                )
                .is_none()
                {
                    worker_ref.trim_delta_buf();
                    continue;
                }

                let Ok((result_size, instr_offset)) = parse_delta_header(
                    &worker_ref.delta_buf,
                    top.payload.len(),
                    MAX_DFS_INTERMEDIATE_BYTES,
                ) else {
                    worker_ref.trim_delta_buf();
                    continue;
                };

                let child_has_children = child.first_child != NONE;
                if !child_has_children {
                    let mut out = worker_ref.take_buf(result_size);
                    let apply_ok = top
                        .payload
                        .apply_delta_to_flat(
                            &worker_ref.delta_buf[instr_offset..],
                            result_size,
                            &mut out,
                        )
                        .is_ok();
                    worker_ref.trim_delta_buf();
                    if apply_ok
                        && child.needs_work()
                        && let Some(bi) = child.blob_idx()
                    {
                        classify_and_record(
                            bi,
                            ctx.blob_delta_bands[bi],
                            &out,
                            ctx.filter,
                            ctx.handoff,
                            ctx.processed,
                            ctx.selected,
                            ctx.base64_only,
                            &ctx.classify_ns,
                            &mut clean_blobs,
                            &mut clean_bytes,
                        )?;
                    }
                    worker_ref.recycle_buf(out);
                    continue;
                }

                let can_try_lazy = !child.needs_work()
                    && top.payload.len() >= LAZY_PIECE_MIN_BASE_BYTES
                    && worker_ref.delta_buf.len() <= LAZY_PIECE_MAX_DELTA_BYTES;
                // Avoid materializing a large flat non-tail interior frame that would exceed
                // the live DFS stack byte budget; unprocessed descendants fall back to `gix`.
                if !is_last_child && !can_try_lazy && !stack.can_push_bytes(result_size) {
                    worker_ref.trim_delta_buf();
                    continue;
                }

                // Interior node: use lazy piece-table spans when skipped and base is large.
                let top = stack.last_mut().expect("stack non-empty");
                let child_payload = if can_try_lazy
                    && let Ok(Some(lazy_payload)) = top.payload.apply_delta_lazy(
                        &worker_ref.delta_buf,
                        instr_offset,
                        result_size,
                    ) {
                    worker_ref.trim_delta_buf();
                    lazy_payload
                } else {
                    if !is_last_child && !stack.can_push_bytes(result_size) {
                        worker_ref.trim_delta_buf();
                        continue;
                    }
                    let top = stack.last_mut().expect("stack non-empty");
                    let mut out = worker_ref.take_buf(result_size);
                    let apply_ok = top
                        .payload
                        .apply_delta_to_flat(
                            &worker_ref.delta_buf[instr_offset..],
                            result_size,
                            &mut out,
                        )
                        .is_ok();
                    worker_ref.trim_delta_buf();
                    if !apply_ok {
                        worker_ref.recycle_buf(out);
                        continue;
                    }

                    if child.needs_work()
                        && let Some(bi) = child.blob_idx()
                    {
                        if result_size >= PARALLEL_CLASSIFY_MIN_BYTES
                            && child.subtree_kib >= PARALLEL_CLASSIFY_SUBTREE_MIN_KIB
                            && ctx.try_reserve_async_bytes(result_size)
                        {
                            let shared = Arc::new(out);
                            spawn_async_classify(scope, ctx, bi, Arc::clone(&shared), result_size);
                            DfsPayload::Shared(shared)
                        } else {
                            classify_and_record(
                                bi,
                                ctx.blob_delta_bands[bi],
                                &out,
                                ctx.filter,
                                ctx.handoff,
                                ctx.processed,
                                ctx.selected,
                                ctx.base64_only,
                                &ctx.classify_ns,
                                &mut clean_blobs,
                                &mut clean_bytes,
                            )?;
                            DfsPayload::Flat(out)
                        }
                    } else {
                        DfsPayload::Flat(out)
                    }
                };

                // If a descendant opens up a wide heavy subtree, hand off cleanly to parallel
                // fan-out without holding our WorkerGuard across a Rayon join.
                if should_fork_parallel(
                    forest,
                    ctx,
                    child_idx,
                    fork_depth,
                    child_payload.retained_bytes(),
                ) {
                    if is_last_child && stack_depth == 1 {
                        let finished = stack.pop().expect("stack non-empty");
                        worker_ref.recycle_payload(finished.payload);
                        handoff_fork = Some((child_idx, child_payload));
                        break;
                    }
                    let payload_bytes = child_payload.len();
                    if ctx.try_reserve_async_bytes(payload_bytes) {
                        let next_fork_depth = fork_depth.saturating_add(1);
                        scope.spawn(move |s| {
                            struct ReleaseGuard<'a> {
                                ctx: &'a WalkCtx<'a>,
                                bytes: usize,
                            }
                            impl Drop for ReleaseGuard<'_> {
                                fn drop(&mut self) {
                                    self.ctx.release_async_bytes(self.bytes);
                                }
                            }
                            let _guard = ReleaseGuard { ctx, bytes: payload_bytes };
                            if let Err(err) = fork_children_parallel(
                                s,
                                forest,
                                ctx,
                                child_idx,
                                child_payload,
                                next_fork_depth,
                            ) {
                                ctx.record_error(err);
                            }
                        });
                        continue;
                    }
                }

                // Tail-child ping-pong: when the parent has no remaining siblings, replace the top
                // stack frame in place so linear delta chains use O(1) stack depth and 2 buffers.
                if is_last_child {
                    match stack.replace_top(child_payload, child.first_child) {
                        Ok(old) => worker_ref.recycle_payload(old),
                        Err(rejected) => worker_ref.recycle_payload(rejected),
                    }
                } else if let Err(rejected) = stack.try_push(child_payload, child.first_child) {
                    worker_ref.recycle_payload(rejected);
                }
            }
        }
        if clean_blobs > 0 {
            ctx.filter.record_clean(clean_blobs, clean_bytes);
        }

        if let Some((next_idx, next_payload)) = handoff_fork {
            node_idx = next_idx;
            payload = next_payload;
            continue;
        }
        return Ok(());
    }
}

fn walk_blob_root<'scope>(
    scope: &rayon::Scope<'scope>,
    forest: &'scope PackForest,
    ctx: &'scope WalkCtx<'scope>,
    root_idx: usize,
) -> Result<()> {
    ctx.check_active()?;
    let root = &forest.nodes[root_idx];

    let mut root_buf;
    {
        let mut worker = ctx.workers.acquire();
        let worker_ref = &mut *worker;
        root_buf = worker_ref.take_raw_buf(0);
        if decompress_node_entry(
            &forest.pack,
            root.pack_offset,
            &mut worker_ref.inflate,
            &mut root_buf,
            MAX_DFS_INTERMEDIATE_BYTES,
        )
        .is_none()
        {
            worker_ref.recycle_buf(root_buf);
            return Ok(());
        }
    }

    let root_len = root_buf.len();
    let mut clean_blobs = 0u64;
    let mut clean_bytes = 0u64;
    let root_payload = if root.needs_work()
        && let Some(bi) = root.blob_idx()
    {
        if root.first_child != NONE
            && root_len >= PARALLEL_CLASSIFY_MIN_BYTES
            && root.subtree_kib >= PARALLEL_CLASSIFY_SUBTREE_MIN_KIB
            && ctx.try_reserve_async_bytes(root_len)
        {
            let shared = Arc::new(root_buf);
            spawn_async_classify(scope, ctx, bi, Arc::clone(&shared), root_len);
            DfsPayload::Shared(shared)
        } else {
            classify_and_record(
                bi,
                ctx.blob_delta_bands[bi],
                &root_buf,
                ctx.filter,
                ctx.handoff,
                ctx.processed,
                ctx.selected,
                ctx.base64_only,
                &ctx.classify_ns,
                &mut clean_blobs,
                &mut clean_bytes,
            )?;
            DfsPayload::Flat(root_buf)
        }
    } else if !root.needs_work()
        && root.first_child != NONE
        && root_len >= LAZY_PIECE_MIN_BASE_BYTES
    {
        DfsPayload::Shared(Arc::new(root_buf))
    } else {
        DfsPayload::Flat(root_buf)
    };

    if clean_blobs > 0 {
        ctx.filter.record_clean(clean_blobs, clean_bytes);
    }

    walk_node_children(scope, forest, ctx, root_idx, root_payload, 0)
}

/// Runs top-down packfile delta-tree DFS across all packs in `repo`, updating `processed`,
/// `selected`, `base64_only`, `handoff`, and `filter`'s clean counters.
///
/// Any blob not marked in `processed` on return must be handled by the caller's `gix` fallback.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_pack_delta_dfs_prepass<F>(
    repo: &gix::ThreadSafeRepository,
    pack_cache: Option<&Arc<SharedPackCache>>,
    blob_lookup: &F,
    blob_sizes: &[u64],
    blob_delta_bands: &[u8],
    filter: &GitContentFilter<'_>,
    handoff: &GitBlobHandoff<'_>,
    processed: &[AtomicBool],
    selected: &[AtomicBool],
    base64_only: &AtomicUsize,
    deadline: Option<Instant>,
    repo_path: &Path,
) -> Result<PackDfsSummary>
where
    F: Fn(&gix::oid) -> Option<usize> + Sync,
{
    let started = Instant::now();
    let (packs, replaced_oids, object_hash) = discover_packs(repo);
    if packs.is_empty() {
        return Ok(PackDfsSummary::default());
    }

    // Build all pack forests upfront (largest pack first) while deduplicating blobs across packs,
    // then schedule every delta tree across all packs in one LPT-ordered work-stealing pass with
    // zero pack-to-pack barriers.
    let build_started = Instant::now();
    let seen_in_forest: Vec<AtomicBool> = (0..processed.len())
        .map(|i| AtomicBool::new(processed[i].load(Ordering::Relaxed)))
        .collect();
    let mut forests: Vec<PackForest> = Vec::with_capacity(packs.len());
    for (idx_path, pack_path) in &packs {
        check_deadline(deadline, repo_path)?;
        if let Some(forest) = build_pack_forest(
            idx_path,
            pack_path,
            object_hash,
            &replaced_oids,
            blob_lookup,
            blob_sizes,
            filter,
            &seen_in_forest,
            deadline,
            repo_path,
        )? {
            forests.push(forest);
        }
    }
    drop(seen_in_forest);
    let build_secs = build_started.elapsed().as_secs_f64();
    let packs_scanned = forests.len();
    if forests.is_empty() {
        return Ok(PackDfsSummary::default());
    }

    let mut all_blob_roots: Vec<(u32, u32, u32)> = Vec::new();
    let mut all_ext_roots: Vec<(u32, u32, ObjectId, u32)> = Vec::new();
    for (pack_idx, forest) in forests.iter().enumerate() {
        let pack_u32 = pack_idx as u32;
        all_blob_roots.extend(
            forest
                .blob_roots
                .iter()
                .map(|&root_u32| (pack_u32, root_u32, forest.nodes[root_u32 as usize].subtree_kib)),
        );
        all_ext_roots.extend(forest.external_ref_roots.iter().map(|&(root_u32, base_id)| {
            (pack_u32, root_u32, base_id, forest.nodes[root_u32 as usize].subtree_kib)
        }));
    }
    // Longest-Processing-Time-First ordering so the largest delta trees start immediately at t=0.
    all_blob_roots.par_sort_unstable_by(|a, b| b.2.cmp(&a.2));
    all_ext_roots.par_sort_unstable_by(|a, b| b.3.cmp(&a.3));

    let workers = WorkerPool::new();
    let inflight_async_bytes = AtomicUsize::new(0);
    let retained_stack_bytes = AtomicUsize::new(0);
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    let cancelled = AtomicBool::new(false);
    let ctx = WalkCtx {
        blob_delta_bands,
        filter,
        handoff,
        processed,
        selected,
        base64_only,
        workers: &workers,
        inflight_async_bytes: &inflight_async_bytes,
        retained_stack_bytes: &retained_stack_bytes,
        forks_count: AtomicUsize::new(0),
        async_spawns: AtomicUsize::new(0),
        async_misses: AtomicUsize::new(0),
        classify_ns: AtomicU64::new(0),
        first_err: &first_err,
        cancelled: &cancelled,
        deadline,
        repo_path,
    };

    // Share simultaneous reads, then release each base. Retaining all unique
    // external bases until the end would bypass the shared pack cache budget.
    let external_base_flights: SingleFlight<ObjectId, Option<Arc<[u8]>>> = SingleFlight::new();

    let heavy_end = all_blob_roots.partition_point(|r| r.2 >= 64);
    let next_heavy = AtomicUsize::new(0);
    let next_light = AtomicUsize::new(heavy_end);
    let max_root_us = AtomicU64::new(0);
    let max_root_kib = AtomicU64::new(0);
    let num_workers = rayon::current_num_threads().max(1);

    let walk_started = Instant::now();
    let walk_res: Result<()> = rayon::scope(|scope| {
        let blob_roots_ref = &all_blob_roots;
        let forests_ref = &forests;
        let ctx_ref = &ctx;
        let next_heavy_ref = &next_heavy;
        let next_light_ref = &next_light;
        let max_root_us_ref = &max_root_us;
        let max_root_kib_ref = &max_root_kib;

        for _ in 0..num_workers {
            scope.spawn(move |s| {
                // Pull heavy roots one-by-one in exact LPT order (largest trees start at t=0
                // across all cores instead of getting bunched in Rayon's leftmost slice split).
                loop {
                    if ctx_ref.cancelled.load(Ordering::Relaxed) {
                        return;
                    }
                    let idx = next_heavy_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= heavy_end {
                        break;
                    }
                    let (pack_u32, root_u32, subtree_kib) = blob_roots_ref[idx];
                    let t0 = Instant::now();
                    if let Err(err) = walk_blob_root(
                        s,
                        &forests_ref[pack_u32 as usize],
                        ctx_ref,
                        root_u32 as usize,
                    ) {
                        ctx_ref.record_error(err);
                        return;
                    }
                    let elapsed_us = t0.elapsed().as_micros() as u64;
                    if elapsed_us > max_root_us_ref.fetch_max(elapsed_us, Ordering::Relaxed) {
                        max_root_kib_ref.store(u64::from(subtree_kib), Ordering::Relaxed);
                    }
                }
                // Pull light roots (< 64 KiB) in batches of 64 to avoid atomic contention.
                loop {
                    if ctx_ref.cancelled.load(Ordering::Relaxed) {
                        return;
                    }
                    let start = next_light_ref.fetch_add(64, Ordering::Relaxed);
                    if start >= blob_roots_ref.len() {
                        break;
                    }
                    let end = (start + 64).min(blob_roots_ref.len());
                    for &(pack_u32, root_u32, _) in &blob_roots_ref[start..end] {
                        if let Err(err) = walk_blob_root(
                            s,
                            &forests_ref[pack_u32 as usize],
                            ctx_ref,
                            root_u32 as usize,
                        ) {
                            ctx_ref.record_error(err);
                            return;
                        }
                    }
                }
            });
        }

        if !all_ext_roots.is_empty() {
            all_ext_roots.par_iter().with_min_len(1).try_for_each(
                |&(pack_u32, root_u32, base_id, _)| -> Result<()> {
                    ctx.check_active()?;
                    let forest = &forests[pack_u32 as usize];
                    let root_idx = root_u32 as usize;
                    let root = &forest.nodes[root_idx];

                    let base_bytes =
                        external_base_flights.do_flight(base_id, || -> Result<_> {
                            let mut worker = ctx.workers.acquire();
                            let worker_ref = &mut *worker;
                            let local_repo = worker_ref.local_repo.get_or_insert_with(|| {
                                let mut r = scan_repo_from_sync_with_cache(repo, pack_cache);
                                // Packfile REF_DELTA bases refer to the raw unreplaced object
                                // bytes, never refs/replace/ substitutes.
                                r.objects.ignore_replacements = true;
                                r
                            });
                            let Ok(header) = local_repo.find_header(base_id) else {
                                return Ok(None);
                            };
                            if header.size() > MAX_DFS_INTERMEDIATE_BYTES as u64 {
                                return Ok(None);
                            }
                            let resolved = match local_repo
                                .objects
                                .find_blob(&base_id, &mut worker_ref.scratch)
                            {
                                Ok(blob) if blob.data.len() <= MAX_DFS_INTERMEDIATE_BYTES => {
                                    Some(Arc::<[u8]>::from(blob.data))
                                }
                                _ => None,
                            };
                            Ok(resolved)
                        })?;

                    let Some(base_bytes) = base_bytes else {
                        return Ok(());
                    };

                    let root_buf = {
                        let mut worker = ctx.workers.acquire();
                        let worker_ref = &mut *worker;
                        if decompress_node_entry(
                            &forest.pack,
                            root.pack_offset,
                            &mut worker_ref.inflate,
                            &mut worker_ref.delta_buf,
                            MAX_DFS_INTERMEDIATE_BYTES,
                        )
                        .is_none()
                        {
                            return Ok(());
                        }
                        let Ok((result_size, instr_offset)) = parse_delta_header(
                            &worker_ref.delta_buf,
                            base_bytes.len(),
                            MAX_DFS_INTERMEDIATE_BYTES,
                        ) else {
                            return Ok(());
                        };
                        let mut buf = worker_ref.take_buf(result_size);
                        if apply_delta_flat(
                            &base_bytes,
                            &worker_ref.delta_buf[instr_offset..],
                            result_size,
                            &mut buf,
                        )
                        .is_err()
                        {
                            worker_ref.recycle_buf(buf);
                            return Ok(());
                        }
                        buf
                    };

                    let mut clean_blobs = 0u64;
                    let mut clean_bytes = 0u64;
                    if root.needs_work()
                        && let Some(bi) = root.blob_idx()
                    {
                        classify_and_record(
                            bi,
                            ctx.blob_delta_bands[bi],
                            &root_buf,
                            ctx.filter,
                            ctx.handoff,
                            ctx.processed,
                            ctx.selected,
                            ctx.base64_only,
                            &ctx.classify_ns,
                            &mut clean_blobs,
                            &mut clean_bytes,
                        )?;
                    }
                    if clean_blobs > 0 {
                        ctx.filter.record_clean(clean_blobs, clean_bytes);
                    }

                    walk_node_children(scope, forest, &ctx, root_idx, DfsPayload::Flat(root_buf), 0)
                },
            )?;
        }

        Ok(())
    });

    let forks = ctx.forks_count.load(Ordering::Relaxed);
    let async_spawns = ctx.async_spawns.load(Ordering::Relaxed);
    let async_misses = ctx.async_misses.load(Ordering::Relaxed);
    let classify_cpu_secs = ctx.classify_ns.load(Ordering::Relaxed) as f64 / 1e9;
    if let Some(err) = first_err.into_inner() {
        return Err(err);
    }
    walk_res?;

    let walk_secs = walk_started.elapsed().as_secs_f64();
    let blobs_processed = processed.iter().filter(|flag| flag.load(Ordering::Relaxed)).count();
    let top_root_kib = all_blob_roots.first().map_or(0, |r| r.2);
    debug!(
        packs = packs_scanned,
        roots = all_blob_roots.len(),
        heavy_roots = heavy_end,
        top_root_kib,
        ext_roots = all_ext_roots.len(),
        blobs_processed,
        total_blobs = processed.len(),
        external_coalesced = external_base_flights.coalesced_count(),
        forks,
        async_spawns,
        async_misses,
        classify_cpu_secs = format_args!("{classify_cpu_secs:.3}"),
        max_root_secs = format_args!("{:.3}", max_root_us.load(Ordering::Relaxed) as f64 / 1e6),
        max_root_kib = max_root_kib.load(Ordering::Relaxed),
        build_secs = format_args!("{build_secs:.3}"),
        walk_secs = format_args!("{walk_secs:.3}"),
        elapsed_secs = format_args!("{:.3}", started.elapsed().as_secs_f64()),
        "Git pack delta-tree DFS prepass completed"
    );

    Ok(PackDfsSummary { packs_scanned, blobs_processed })
}

#[cfg(test)]
mod tests {
    use std::{process::Command, sync::Arc};

    use super::{
        BLOB_IDX_MASK, DeltaError, DfsNode, DfsPayload, MAX_DFS_INTERMEDIATE_BYTES,
        MAX_POOLED_BUF_BYTES, NEEDS_WORK_BIT, NONE, WorkerPool, apply_delta_flat,
        parse_delta_header,
    };

    #[test]
    fn dfs_node_bitpacking_and_worker_scratch_trim() {
        assert_eq!(std::mem::size_of::<DfsNode>(), 24);
        let work_node = DfsNode {
            pack_offset: 128,
            blob_idx_and_flags: 42 | NEEDS_WORK_BIT,
            first_child: NONE,
            next_sibling: NONE,
            subtree_kib: 16,
        };
        assert_eq!(work_node.blob_idx(), Some(42));
        assert!(work_node.needs_work());

        let skipped_node = DfsNode {
            pack_offset: 256,
            blob_idx_and_flags: BLOB_IDX_MASK,
            first_child: NONE,
            next_sibling: NONE,
            subtree_kib: 0,
        };
        assert_eq!(skipped_node.blob_idx(), None);
        assert!(!skipped_node.needs_work());

        let pool = WorkerPool::new();
        {
            let mut worker = pool.acquire();
            worker.delta_buf = Vec::with_capacity(MAX_POOLED_BUF_BYTES * 2);
            worker.scratch = Vec::with_capacity(MAX_POOLED_BUF_BYTES * 2);
        }
        let worker = pool.acquire();
        assert!(worker.delta_buf.capacity() <= MAX_POOLED_BUF_BYTES);
        assert!(worker.scratch.capacity() <= MAX_POOLED_BUF_BYTES);
    }

    fn encode_varint(mut n: usize, out: &mut Vec<u8>) {
        loop {
            let mut b = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                b |= 0x80;
            }
            out.push(b);
            if n == 0 {
                break;
            }
        }
    }

    fn encode_copy(ofs: usize, size: usize, out: &mut Vec<u8>) {
        let mut cmd = 0x80u8;
        let mut extra = Vec::new();
        if ofs & 0xff != 0 {
            cmd |= 0x01;
            extra.push((ofs & 0xff) as u8);
        }
        if (ofs >> 8) & 0xff != 0 {
            cmd |= 0x02;
            extra.push(((ofs >> 8) & 0xff) as u8);
        }
        if (ofs >> 16) & 0xff != 0 {
            cmd |= 0x04;
            extra.push(((ofs >> 16) & 0xff) as u8);
        }
        if (ofs >> 24) & 0xff != 0 {
            cmd |= 0x08;
            extra.push(((ofs >> 24) & 0xff) as u8);
        }
        let encoded_size = if size == 0x10000 { 0 } else { size };
        if encoded_size & 0xff != 0 {
            cmd |= 0x10;
            extra.push((encoded_size & 0xff) as u8);
        }
        if (encoded_size >> 8) & 0xff != 0 {
            cmd |= 0x20;
            extra.push(((encoded_size >> 8) & 0xff) as u8);
        }
        if (encoded_size >> 16) & 0xff != 0 {
            cmd |= 0x40;
            extra.push(((encoded_size >> 16) & 0xff) as u8);
        }
        out.push(cmd);
        out.extend_from_slice(&extra);
    }

    #[test]
    fn delta_apply_handles_insert_copy_and_64k_zero_size() {
        let mut base = vec![0u8; 70_000];
        for (i, b) in base.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let expected_len = 65_536 + 5 + 100;
        let mut delta = Vec::new();
        encode_varint(base.len(), &mut delta);
        encode_varint(expected_len, &mut delta);
        encode_copy(100, 0x10000, &mut delta);
        delta.push(5);
        delta.extend_from_slice(b"HELLO");
        encode_copy(69_900, 100, &mut delta);

        let (result_size, offset) =
            parse_delta_header(&delta, base.len(), MAX_DFS_INTERMEDIATE_BYTES).unwrap();
        assert_eq!(result_size, expected_len);

        let mut out = Vec::new();
        apply_delta_flat(&base, &delta[offset..], result_size, &mut out).unwrap();

        let mut expected = Vec::with_capacity(expected_len);
        expected.extend_from_slice(&base[100..100 + 65_536]);
        expected.extend_from_slice(b"HELLO");
        expected.extend_from_slice(&base[69_900..70_000]);
        assert_eq!(out, expected);
    }

    #[test]
    fn delta_apply_rejects_corrupt_commands_and_size_mismatches() {
        let base = b"abcdef";
        let mut oversized = vec![0x80; 9];
        oversized.push(2);
        assert_eq!(
            parse_delta_header(&oversized, 0, MAX_DFS_INTERMEDIATE_BYTES),
            Err(DeltaError::HeaderOverflow)
        );
        // Invalid command 0.
        let mut out = Vec::new();
        assert_eq!(apply_delta_flat(base, &[0], 1, &mut out), Err(DeltaError::InvalidCommandZero));
        // Base size mismatch.
        let mut delta = Vec::new();
        encode_varint(999, &mut delta);
        encode_varint(6, &mut delta);
        assert_eq!(
            parse_delta_header(&delta, base.len(), MAX_DFS_INTERMEDIATE_BYTES),
            Err(DeltaError::BaseSizeMismatch)
        );
        // Copy out of bounds.
        let mut instr = Vec::new();
        encode_copy(4, 10, &mut instr);
        assert_eq!(apply_delta_flat(base, &instr, 10, &mut out), Err(DeltaError::CopyOutOfBounds));
    }

    #[test]
    fn lazy_piece_table_matches_flat_across_multi_hop_delta_chain() {
        let base: Vec<u8> = (0..1000u32).map(|i| (i % 97) as u8).collect();

        // Hop 1: replace middle bytes [200..210) with "HOP_ONE_!!"
        let mut d1 = Vec::new();
        encode_varint(base.len(), &mut d1);
        encode_varint(base.len(), &mut d1);
        encode_copy(0, 200, &mut d1);
        d1.push(10);
        d1.extend_from_slice(b"HOP_ONE_!!");
        encode_copy(210, 790, &mut d1);

        // Hop 2: replace bytes [195..215) spanning 3 pieces in hop 1 with "SPAN_ACROSS_PIECES!!"
        let mut d2 = Vec::new();
        encode_varint(base.len(), &mut d2);
        encode_varint(base.len(), &mut d2);
        encode_copy(0, 195, &mut d2);
        d2.push(20);
        d2.extend_from_slice(b"SPAN_ACROSS_PIECES!!");
        encode_copy(215, 785, &mut d2);

        // Hop 3: copy across the modified region and append a suffix.
        let mut d3 = Vec::new();
        encode_varint(base.len(), &mut d3);
        encode_varint(base.len() + 6, &mut d3);
        encode_copy(0, 1000, &mut d3);
        d3.push(6);
        d3.extend_from_slice(b"_TAIL!");

        // Reference flat reconstruction.
        let (s1, o1) = parse_delta_header(&d1, base.len(), MAX_DFS_INTERMEDIATE_BYTES).unwrap();
        let mut v1 = Vec::new();
        apply_delta_flat(&base, &d1[o1..], s1, &mut v1).unwrap();
        let (s2, o2) = parse_delta_header(&d2, v1.len(), MAX_DFS_INTERMEDIATE_BYTES).unwrap();
        let mut v2 = Vec::new();
        apply_delta_flat(&v1, &d2[o2..], s2, &mut v2).unwrap();
        let (s3, o3) = parse_delta_header(&d3, v2.len(), MAX_DFS_INTERMEDIATE_BYTES).unwrap();
        let mut expected = Vec::new();
        apply_delta_flat(&v2, &d3[o3..], s3, &mut expected).unwrap();

        // Lazy piece-table reconstruction for hops 1 and 2, materialized on hop 3.
        let mut p0 = DfsPayload::Shared(Arc::new(base));
        let mut p1 = p0.apply_delta_lazy(&d1, o1, s1).unwrap().expect("hop 1 stays lazy");
        let p2 = p1.apply_delta_lazy(&d2, o2, s2).unwrap().expect("hop 2 stays lazy");
        assert!(matches!(p2, DfsPayload::Pieces { .. }));
        let mut actual = Vec::new();
        p2.apply_delta_to_flat(&d3[o3..], s3, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn pack_dfs_prepass_scans_deep_delta_pack_and_loose_objects() {
        let dir = tempfile::tempdir().unwrap();
        let run_git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .expect("git must be installed");
            assert!(status.success(), "git {args:?} failed");
        };

        run_git(&["init", "-q"]);
        // Create 12 revisions of a ~8 KiB file so `git gc --aggressive` builds a deep OfsDelta chain,
        // embedding a secret in an intermediate revision and another in a later loose commit.
        let mut body = "ordinary_prefix_line_for_delta_compression\n".repeat(180);
        for rev in 0..12 {
            if rev == 5 {
                body.push_str("packed_secret_token_0123456789abcdef\n");
            } else {
                body.push_str(&format!("revision_line_{rev}_000000000000000000\n"));
            }
            std::fs::write(dir.path().join("history.txt"), &body).unwrap();
            run_git(&["add", "history.txt"]);
            run_git(&["commit", "-q", "-m", &format!("rev {rev}")]);
        }
        // Pack everything into an OfsDelta packfile.
        run_git(&["gc", "--aggressive", "--quiet"]);

        // Add one loose commit after gc so both packed DFS and loose gix fallback run together.
        std::fs::write(dir.path().join("loose.txt"), "loose_secret_token_fedcba9876543210\n")
            .unwrap();
        run_git(&["add", "loose.txt"]);
        run_git(&["commit", "-q", "-m", "loose commit"]);

        let repo = gix::open(dir.path()).unwrap().into_sync();
        let mut index =
            crate::git_metadata_graph::RepositoryIndex::new_with_deadline(&repo, None, dir.path())
                .expect("index builds");
        let total_blobs = index.num_blobs();
        assert!(total_blobs >= 13, "expected packed + loose blobs, got {total_blobs}");

        let db =
            kingfisher_vectorscan::BlockDatabase::new(vec![kingfisher_vectorscan::Pattern::new(
                b"(?:packed|loose)_secret_token_[0-9a-f]{16}".to_vec(),
                kingfisher_vectorscan::Flag::default(),
                Some(0),
            )])
            .unwrap();
        let scanners = Arc::new(crate::scanner_pool::ScannerPool::new(Arc::new(db)));
        let filter = crate::git_candidates::GitContentFilter::new(
            scanners,
            1,
            false,
            false,
            crate::limits::ResourceLimits::default(),
        );

        let pack_cache = crate::git_pack_cache::SharedPackCache::for_repo(&repo.to_thread_local());
        let handoff = index
            .retain_content_candidates(&repo, pack_cache.as_ref(), &filter, None, dir.path())
            .expect("prepass succeeds");

        // rev 5..11 are 7 packed blobs containing `packed_secret_token` + 1 loose blob = 8 blobs.
        assert_eq!(index.num_blobs(), 8, "expected 7 packed + 1 loose matching blobs");
        assert_eq!(handoff.retained_blobs.len(), 8);
    }

    #[test]
    fn dfs_stack_enforces_byte_budget_and_releases_on_drop() {
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

        use super::{
            DfsStack, MAX_DFS_STACK_BYTES, MAX_PARALLEL_FORK_DEPTH, MAX_TOTAL_DFS_STACK_BYTES,
            WalkCtx,
        };

        let db =
            kingfisher_vectorscan::BlockDatabase::new(vec![kingfisher_vectorscan::Pattern::new(
                b"secret_[0-9]+".to_vec(),
                kingfisher_vectorscan::Flag::default(),
                Some(0),
            )])
            .unwrap();
        let scanners = Arc::new(crate::scanner_pool::ScannerPool::new(Arc::new(db)));
        let filter = crate::git_candidates::GitContentFilter::new(
            scanners,
            1,
            false,
            false,
            crate::limits::ResourceLimits::default(),
        );
        let handoff = filter.blob_handoff();
        let workers = WorkerPool::new();
        let inflight = AtomicUsize::new(0);
        let retained = AtomicUsize::new(0);
        let first_err = parking_lot::Mutex::new(None);
        let cancelled = AtomicBool::new(false);
        let base64_only = AtomicUsize::new(0);
        let ctx = WalkCtx {
            blob_delta_bands: &[],
            filter: &filter,
            handoff: &handoff,
            processed: &[],
            selected: &[],
            base64_only: &base64_only,
            workers: &workers,
            inflight_async_bytes: &inflight,
            retained_stack_bytes: &retained,
            forks_count: AtomicUsize::new(0),
            async_spawns: AtomicUsize::new(0),
            async_misses: AtomicUsize::new(0),
            classify_ns: AtomicU64::new(0),
            first_err: &first_err,
            cancelled: &cancelled,
            deadline: None,
            repo_path: std::path::Path::new("."),
        };

        let chunk = 16 * 1024 * 1024;
        assert_eq!(MAX_DFS_STACK_BYTES, 4 * chunk);
        const {
            assert!(MAX_TOTAL_DFS_STACK_BYTES >= MAX_DFS_STACK_BYTES);
            assert!(MAX_PARALLEL_FORK_DEPTH >= 16);
        }

        {
            let mut stack = DfsStack::new(&ctx, DfsPayload::Flat(vec![0u8; chunk]), 1);
            assert!(stack.try_push(DfsPayload::Flat(vec![0u8; chunk]), 2).is_ok());
            assert!(stack.try_push(DfsPayload::Flat(vec![0u8; chunk]), 3).is_ok());
            assert!(stack.try_push(DfsPayload::Flat(vec![0u8; chunk]), 4).is_ok());
            assert_eq!(retained.load(Ordering::Relaxed), 3 * chunk);
            // Fifth 16 MiB frame would exceed MAX_DFS_STACK_BYTES (64 MiB) and must be rejected.
            assert!(stack.try_push(DfsPayload::Flat(vec![0u8; chunk]), 5).is_err());
            assert_eq!(retained.load(Ordering::Relaxed), 3 * chunk);

            // A zero-byte non-root frame growing via replace_top must still respect the cap
            // and update the global retained_stack_bytes reservation.
            let small_chunk = 8 * 1024 * 1024;
            let mut zero_stack = DfsStack::new(&ctx, DfsPayload::Flat(vec![0u8; small_chunk]), 10);
            assert!(zero_stack.try_push(DfsPayload::Flat(Vec::new()), 11).is_ok());
            assert_eq!(retained.load(Ordering::Relaxed), 3 * chunk);
            assert!(zero_stack.replace_top(DfsPayload::Flat(vec![0u8; small_chunk]), 12).is_ok());
            assert_eq!(retained.load(Ordering::Relaxed), 3 * chunk + small_chunk);
            assert!(
                zero_stack
                    .replace_top(DfsPayload::Flat(vec![0u8; MAX_DFS_STACK_BYTES]), 13)
                    .is_err()
            );
            assert_eq!(retained.load(Ordering::Relaxed), 3 * chunk + small_chunk);
        }
        // Dropping the stack releases all global reservations cleanly.
        assert_eq!(retained.load(Ordering::Relaxed), 0);
    }
}

//! Compact Git index (v2/v3/v4 + split-index) and single-revision helpers.
//!
//! Replaces `gix-index` and `gix-revision` in the release CLI binary while
//! preserving full compatibility with Git's on-disk index and revision formats.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bstr::ByteSlice;
use gix::objs::tree::EntryKind;
use gix::prelude::FindExt;

pub(crate) const MODE_DIR: u32 = 0o040000;
pub(crate) const MODE_FILE: u32 = 0o100644;
pub(crate) const MODE_FILE_EXECUTABLE: u32 = 0o100755;
pub(crate) const MODE_SYMLINK: u32 = 0o120000;
pub(crate) const MODE_COMMIT: u32 = 0o160000;

#[derive(Clone, Debug)]
pub(crate) struct GitIndexEntry {
    pub(crate) path: Vec<u8>,
    pub(crate) id: gix::ObjectId,
    pub(crate) mode: u32,
    pub(crate) stage: u8,
}

impl GitIndexEntry {
    pub(crate) fn tree_entry_kind(&self) -> Option<EntryKind> {
        match self.mode {
            MODE_FILE => Some(EntryKind::Blob),
            MODE_FILE_EXECUTABLE => Some(EntryKind::BlobExecutable),
            MODE_SYMLINK => Some(EntryKind::Link),
            MODE_COMMIT => Some(EntryKind::Commit),
            MODE_DIR => Some(EntryKind::Tree),
            _ => None,
        }
    }
}

/// Reads a Git index file (v2, v3, v4, and split-index `link` extensions).
/// Returns an empty list if the index file does not exist.
pub(crate) fn read_index(path: &Path, hash_kind: gix::hash::Kind) -> Result<Vec<GitIndexEntry>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("Failed to read {}", path.display())),
    };
    parse_index_bytes(&bytes, path, hash_kind, true)
}

fn parse_index_bytes(
    bytes: &[u8],
    path: &Path,
    hash_kind: gix::hash::Kind,
    allow_split: bool,
) -> Result<Vec<GitIndexEntry>> {
    let hash_len = hash_kind.len_in_bytes();
    ensure!(bytes.len() >= 12 + hash_len, "Git index is truncated");
    ensure!(&bytes[..4] == b"DIRC", "Git index has invalid signature");
    let version = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    ensure!((2..=4).contains(&version), "Unsupported Git index version {version}");
    let num_entries = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;

    let body_end = bytes.len() - hash_len;
    // Git writes a null object ID instead of a checksum with index.skipHash.
    let checksum = &bytes[body_end..];
    if checksum.iter().any(|&b| b != 0) {
        let mut hasher = gix::hash::hasher(hash_kind);
        hasher.update(&bytes[..body_end]);
        let actual = hasher.try_finalize()?;
        ensure!(actual.as_slice() == checksum, "Git index checksum mismatch");
    }

    let mut entries = Vec::with_capacity(num_entries.min(65_536));
    let mut pos = 12usize;
    let mut prev_path: Vec<u8> = Vec::new();
    for _ in 0..num_entries {
        let entry_start = pos;
        let fixed_len = 42 + hash_len;
        ensure!(pos + fixed_len <= body_end, "Git index entry is truncated");
        let mode = u32::from_be_bytes(bytes[pos + 24..pos + 28].try_into().unwrap());
        let id = gix::ObjectId::try_from(&bytes[pos + 40..pos + 40 + hash_len])?;
        let flags =
            u16::from_be_bytes(bytes[pos + 40 + hash_len..pos + 42 + hash_len].try_into().unwrap());
        let stage = ((flags >> 12) & 0x3) as u8;
        let name_len = (flags & 0x0fff) as usize;
        pos += fixed_len;

        if version >= 3 && (flags & 0x4000) != 0 {
            ensure!(pos + 2 <= body_end, "Git index extended flags truncated");
            pos += 2;
        }

        let entry_path = if version == 4 {
            let (strip_len, next_pos) = decode_git_varint(bytes, pos, body_end)?;
            pos = next_pos;
            let nul = bytes[pos..body_end]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| anyhow!("Unterminated v4 index entry path"))?;
            let keep = prev_path
                .len()
                .checked_sub(strip_len)
                .ok_or_else(|| anyhow!("Invalid v4 index prefix strip length"))?;
            let mut full = Vec::with_capacity(keep + nul);
            full.extend_from_slice(&prev_path[..keep]);
            full.extend_from_slice(&bytes[pos..pos + nul]);
            pos += nul + 1;
            full
        } else {
            let nul = if name_len < 0x0fff {
                ensure!(
                    pos + name_len < body_end && bytes[pos + name_len] == 0,
                    "Git index entry path length mismatch"
                );
                name_len
            } else {
                bytes[pos..body_end]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or_else(|| anyhow!("Unterminated index entry path"))?
            };
            let full = bytes[pos..pos + nul].to_vec();
            let entry_len = (pos + nul + 1) - entry_start;
            pos = entry_start + ((entry_len + 7) & !7);
            ensure!(pos <= body_end, "Git index entry padding exceeds file");
            full
        };
        prev_path.clear();
        prev_path.extend_from_slice(&entry_path);
        entries.push(GitIndexEntry { path: entry_path, id, mode, stage });
    }

    // Parse optional extensions (only `link` split-index affects entry contents).
    let mut split_merged = false;
    while pos + 8 <= body_end {
        let sig = &bytes[pos..pos + 4];
        let ext_len = u32::from_be_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        let ext_end =
            pos.checked_add(ext_len).ok_or_else(|| anyhow!("Git index extension truncated"))?;
        ensure!(ext_end <= body_end, "Git index extension truncated");
        let ext = &bytes[pos..ext_end];
        pos = ext_end;
        if sig == b"link" && allow_split {
            ensure!(ext.len() >= hash_len, "Git split-index extension truncated");
            let shared_id = gix::ObjectId::try_from(&ext[..hash_len])?;
            if !shared_id.is_null() {
                let shared_path = path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!("sharedindex.{}", shared_id.to_hex()));
                let shared_bytes = std::fs::read(&shared_path).with_context(|| {
                    format!("Failed to read shared index {}", shared_path.display())
                })?;
                let shared = parse_index_bytes(&shared_bytes, &shared_path, hash_kind, false)?;
                let max_bits = shared.len();
                let (deleted, after_del) = decode_ewah_bitmap(&ext[hash_len..], max_bits)?;
                let (replaced, _) = decode_ewah_bitmap(&ext[hash_len + after_del..], max_bits)?;
                let mut local_iter = entries.into_iter();
                let mut merged = Vec::with_capacity(shared.len());
                for (idx, shared_entry) in shared.into_iter().enumerate() {
                    let is_replaced = replaced.get(idx).copied().unwrap_or(false);
                    let is_deleted = deleted.get(idx).copied().unwrap_or(false);
                    if is_replaced {
                        let mut replacement = local_iter.next().ok_or_else(|| {
                            anyhow!("Split index missing replacement entry at {idx}")
                        })?;
                        if replacement.path.is_empty() {
                            replacement.path = shared_entry.path;
                        }
                        if !is_deleted {
                            merged.push(replacement);
                        }
                    } else if !is_deleted {
                        merged.push(shared_entry);
                    }
                }
                merged.extend(local_iter);
                crate::util::sort_stable_by(&mut merged, |a, b| {
                    a.path.cmp(&b.path).then(a.stage.cmp(&b.stage))
                });
                entries = merged;
                split_merged = true;
            }
        }
    }

    if !split_merged {
        // Verify entries are strictly ordered by (path, stage).
        for pair in entries.windows(2) {
            let ord = pair[0].path.cmp(&pair[1].path).then(pair[0].stage.cmp(&pair[1].stage));
            ensure!(ord.is_lt(), "Invalid Git index entry ordering");
        }
    }
    Ok(entries)
}

fn decode_git_varint(bytes: &[u8], mut pos: usize, end: usize) -> Result<(usize, usize)> {
    ensure!(pos < end, "Truncated varint in v4 Git index");
    let mut b = bytes[pos];
    pos += 1;
    let mut val = (b & 0x7f) as usize;
    while (b & 0x80) != 0 {
        ensure!(pos < end, "Truncated varint in v4 Git index");
        b = bytes[pos];
        pos += 1;
        val = val
            .checked_add(1)
            .and_then(|v| v.checked_shl(7))
            .map(|v| v | ((b & 0x7f) as usize))
            .ok_or_else(|| anyhow!("Overflow in v4 Git index varint"))?;
    }
    Ok((val, pos))
}

/// Decodes a Git EWAH-compressed bitmap bounded to `max_bits`, returning `(bits, bytes_consumed)`.
fn decode_ewah_bitmap(data: &[u8], max_bits: usize) -> Result<(Vec<bool>, usize)> {
    if data.is_empty() {
        return Ok((Vec::new(), 0));
    }
    ensure!(data.len() >= 8, "Truncated EWAH bitmap header");
    let bit_len = u32::from_be_bytes(data[0..4].try_into().unwrap()) as usize;
    ensure!(
        bit_len <= max_bits,
        "EWAH bitmap bit length ({bit_len}) exceeds shared index length ({max_bits})"
    );
    let word_count = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
    let words_end = 8usize
        .checked_add(word_count.checked_mul(8).ok_or_else(|| anyhow!("EWAH bitmap too large"))?)
        .ok_or_else(|| anyhow!("EWAH bitmap too large"))?;
    let total_end = words_end.checked_add(4).ok_or_else(|| anyhow!("EWAH bitmap too large"))?;
    ensure!(total_end <= data.len(), "Truncated EWAH bitmap body");

    let mut bits = Vec::with_capacity(bit_len.min(65_536));
    let mut idx = 0usize;
    while idx < word_count {
        let rlw = u64::from_be_bytes(data[8 + idx * 8..16 + idx * 8].try_into().unwrap());
        idx += 1;
        let run_bit = (rlw & 1) != 0;
        let run_words = ((rlw >> 1) & 0xffff_ffff) as usize;
        let lit_words = (rlw >> 33) as usize;
        let run_bits = run_words.saturating_mul(64).min(bit_len.saturating_sub(bits.len()));
        bits.resize(bits.len() + run_bits, run_bit);
        let lit_end = idx
            .checked_add(lit_words)
            .ok_or_else(|| anyhow!("EWAH literal words exceed bitmap"))?;
        ensure!(lit_end <= word_count, "EWAH literal words exceed bitmap");
        for _ in 0..lit_words {
            let word = u64::from_be_bytes(data[8 + idx * 8..16 + idx * 8].try_into().unwrap());
            idx += 1;
            for bit in 0..64 {
                if bits.len() >= bit_len {
                    break;
                }
                bits.push(((word >> bit) & 1) != 0);
            }
        }
    }
    bits.truncate(bit_len);
    Ok((bits, total_end))
}

/// Finds an unconflicted (`stage == 0`) index entry by normalized Unix path bytes.
pub(crate) fn find_unconflicted<'a>(
    entries: &'a [GitIndexEntry],
    path: &[u8],
) -> Option<&'a GitIndexEntry> {
    entries
        .binary_search_by(|entry| entry.path.as_slice().cmp(path).then(entry.stage.cmp(&0)))
        .ok()
        .map(|idx| &entries[idx])
}

/// Recursively collects all leaf entries of a Git tree in sorted index order.
pub(crate) fn collect_tree_entries(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
) -> Result<Vec<GitIndexEntry>> {
    const MAX_TREE_DEPTH: usize = 4_096;
    enum WalkOp {
        Enter { prefix: Vec<u8>, id: gix::ObjectId, depth: usize },
        Exit(gix::ObjectId),
    }

    let mut out = Vec::new();
    let mut stack: Vec<WalkOp> = vec![WalkOp::Enter { prefix: Vec::new(), id: tree_id, depth: 0 }];
    let mut ancestors = gix::hashtable::HashSet::default();
    let mut buf = Vec::new();
    while let Some(op) = stack.pop() {
        let (prefix, id, depth) = match op {
            WalkOp::Exit(id) => {
                ancestors.remove(&id);
                continue;
            }
            WalkOp::Enter { prefix, id, depth } => (prefix, id, depth),
        };
        ensure!(
            depth <= MAX_TREE_DEPTH,
            "Git tree nesting depth exceeded {MAX_TREE_DEPTH} (possible cyclic tree)"
        );
        ensure!(ancestors.insert(id), "Cyclic Git tree detected at {id}");
        stack.push(WalkOp::Exit(id));

        let tree = repo.objects.find_tree_iter(&id, &mut buf)?;
        let mut subtrees = Vec::new();
        for entry in tree {
            let entry = entry?;
            let mut path = Vec::with_capacity(
                prefix.len() + usize::from(!prefix.is_empty()) + entry.filename.len(),
            );
            if !prefix.is_empty() {
                path.extend_from_slice(&prefix);
                path.push(b'/');
            }
            path.extend_from_slice(entry.filename.as_bytes());
            let oid = entry.oid.to_owned();
            match entry.mode.kind() {
                EntryKind::Tree => subtrees.push((path, oid)),
                EntryKind::Blob => {
                    out.push(GitIndexEntry { path, id: oid, mode: MODE_FILE, stage: 0 });
                }
                EntryKind::BlobExecutable => {
                    out.push(GitIndexEntry { path, id: oid, mode: MODE_FILE_EXECUTABLE, stage: 0 });
                }
                EntryKind::Link => {
                    out.push(GitIndexEntry { path, id: oid, mode: MODE_SYMLINK, stage: 0 });
                }
                EntryKind::Commit => {
                    out.push(GitIndexEntry { path, id: oid, mode: MODE_COMMIT, stage: 0 });
                }
            }
        }
        // Push subtrees in reverse so DFS visits them in tree order.
        for (sub_path, sub_oid) in subtrees.into_iter().rev() {
            stack.push(WalkOp::Enter { prefix: sub_path, id: sub_oid, depth: depth + 1 });
        }
    }
    crate::util::sort_stable_by(&mut out, |a, b| a.path.cmp(&b.path).then(a.stage.cmp(&b.stage)));
    Ok(out)
}

/// Writes a valid Git v2 index file with trailing object-hash checksum.
pub(crate) fn write_index_v2(
    path: &Path,
    hash_kind: gix::hash::Kind,
    entries: &[GitIndexEntry],
) -> Result<()> {
    let hash_len = hash_kind.len_in_bytes();
    let mut out = Vec::with_capacity(12 + entries.len() * (48 + hash_len) + hash_len);
    out.extend_from_slice(b"DIRC");
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for entry in entries {
        let entry_start = out.len();
        out.extend_from_slice(&[0u8; 24]);
        out.extend_from_slice(&entry.mode.to_be_bytes());
        out.extend_from_slice(&[0u8; 12]);
        out.extend_from_slice(entry.id.as_slice());
        let name_len = entry.path.len().min(0x0fff) as u16;
        let flags = name_len | ((u16::from(entry.stage & 0x3)) << 12);
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&entry.path);
        out.push(0);
        let entry_len = out.len() - entry_start;
        let pad = (8 - (entry_len & 7)) & 7;
        out.resize(out.len() + pad, 0);
    }
    let mut hasher = gix::hash::hasher(hash_kind);
    hasher.update(&out);
    let digest = hasher.try_finalize()?;
    out.extend_from_slice(digest.as_slice());
    std::fs::write(path, &out)
        .with_context(|| format!("Failed to write Git index {}", path.display()))
}

/// Resolves a single Git revision spec (refs, `HEAD`, full/short hex OIDs,
/// `~[N]`, `^[N]`, and `^{type}` peel suffixes). Rejects range specs (`..`).
pub(crate) fn resolve_rev_single<'repo>(
    repo: &'repo gix::Repository,
    spec: &str,
) -> Result<gix::Id<'repo>> {
    let spec = spec.trim();
    ensure!(!spec.is_empty(), "Empty revision specification");
    ensure!(!spec.contains(".."), "Revision range is not a single object: '{spec}'");

    let split_at = spec.find(['~', '^']).unwrap_or(spec.len());
    let (base, mut rest) = spec.split_at(split_at);
    ensure!(!base.is_empty(), "Missing base reference in '{spec}'");

    let mut current = resolve_base(repo, base)?;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('~') {
            let digits_end = after.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(after.len());
            let count: usize = if digits_end == 0 {
                1
            } else {
                after[..digits_end].parse().context("Invalid '~' count in revision")?
            };
            rest = &after[digits_end..];
            let mut commit = current.object()?.peel_to_commit()?;
            for _ in 0..count {
                let parent = commit
                    .parent_ids()
                    .next()
                    .ok_or_else(|| anyhow!("Commit {} has no parent for '{spec}'", commit.id))?;
                commit = parent.object()?.peel_to_commit()?;
            }
            current = commit.id();
        } else if let Some(after) = rest.strip_prefix("^{") {
            let close =
                after.find('}').ok_or_else(|| anyhow!("Unclosed '^{{' peel in '{spec}'"))?;
            let target = &after[..close];
            rest = &after[close + 1..];
            current = match target {
                "" => current.object()?.peel_tags_to_end()?.id(),
                "commit" => current.object()?.peel_to_commit()?.id(),
                "tree" => current.object()?.peel_to_tree()?.id(),
                "blob" => {
                    let obj = current.object()?.peel_tags_to_end()?;
                    ensure!(obj.kind == gix::object::Kind::Blob, "Object {} is not a blob", obj.id);
                    obj.id()
                }
                "tag" => {
                    let obj = current.object()?;
                    ensure!(obj.kind == gix::object::Kind::Tag, "Object {} is not a tag", obj.id);
                    obj.id()
                }
                "object" => current,
                other => bail!("Unsupported revision peel '^{{{other}}}' in '{spec}'"),
            };
        } else if let Some(after) = rest.strip_prefix('^') {
            let digits_end = after.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(after.len());
            let parent_idx: usize = if digits_end == 0 {
                1
            } else {
                after[..digits_end].parse().context("Invalid '^' parent index in revision")?
            };
            rest = &after[digits_end..];
            let commit = current.object()?.peel_to_commit()?;
            if parent_idx == 0 {
                current = commit.id();
            } else {
                current = commit.parent_ids().nth(parent_idx - 1).ok_or_else(|| {
                    anyhow!("Commit {} has no parent #{parent_idx} for '{spec}'", commit.id)
                })?;
            }
        } else {
            bail!("Invalid revision syntax in '{spec}'");
        }
    }
    Ok(current)
}

fn resolve_base<'repo>(repo: &'repo gix::Repository, base: &str) -> Result<gix::Id<'repo>> {
    if base == "HEAD" {
        return repo.head_id().context("Failed to resolve HEAD");
    }
    if let Some(mut reference) = repo.try_find_reference(base)? {
        // Resolve symbolic refs (e.g. origin/HEAD) without peeling annotated
        // tags. A subsequent ^{tag} suffix still needs the tag object.
        return Ok(reference.follow_to_object()?);
    }
    let hex_len = repo.object_hash().len_in_hex();
    if base.len() == hex_len
        && base.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(oid) = gix::ObjectId::from_hex(base.as_bytes())
        && repo.has_object(oid)
    {
        return Ok(repo.find_object(oid)?.id());
    }
    if (4..hex_len).contains(&base.len())
        && base.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(prefix) = gix::hash::Prefix::from_hex(base)
        && let Some(Ok(oid)) = repo.objects.lookup_prefix(prefix, None)?
    {
        return Ok(repo.find_object(oid)?.id());
    }
    bail!("Reference '{base}' not found")
}

/// Compute tree-to-tree changes (additions, modifications, deletions) without loading an index.
pub(crate) fn tree_changes(
    repo: &gix::Repository,
    current: &gix::Tree<'_>,
    base: Option<&gix::Tree<'_>>,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<gix::diff::tree::recorder::Change>> {
    use gix::diff::tree::{
        Visit,
        visit::{Action, Change},
    };

    let check_deadline = || -> Result<()> {
        if let Some(limit) = deadline
            && std::time::Instant::now() >= limit
        {
            bail!("git diff exceeded scan deadline");
        }
        Ok(())
    };

    check_deadline()?;
    let empty = repo.empty_tree();
    let previous = base.unwrap_or(&empty);
    if current.id == previous.id {
        return Ok(Vec::new());
    }

    struct Delegate<'a, F> {
        path: gix::diff::tree::Recorder,
        output: Vec<gix::diff::tree::recorder::Change>,
        check_deadline: &'a F,
        error: Option<anyhow::Error>,
    }

    impl<F: Fn() -> Result<()>> Visit for Delegate<'_, F> {
        fn pop_front_tracked_path_and_set_current(&mut self) {
            self.path.pop_front_tracked_path_and_set_current();
        }
        fn push_back_tracked_path_component(&mut self, component: &bstr::BStr) {
            self.path.push_back_tracked_path_component(component);
        }
        fn push_path_component(&mut self, component: &bstr::BStr) {
            self.path.push_path_component(component);
        }
        fn pop_path_component(&mut self) {
            self.path.pop_path_component();
        }
        fn visit(&mut self, change: Change) -> Action {
            if let Err(err) = (self.check_deadline)() {
                self.error = Some(err);
                return Action::Break(());
            }
            let record = match change {
                Change::Addition { entry_mode, oid, relation } => {
                    gix::diff::tree::recorder::Change::Addition {
                        entry_mode,
                        oid,
                        relation,
                        path: self.path.path_clone(),
                    }
                }
                Change::Deletion { entry_mode, oid, relation } => {
                    gix::diff::tree::recorder::Change::Deletion {
                        entry_mode,
                        oid,
                        relation,
                        path: self.path.path_clone(),
                    }
                }
                Change::Modification { previous_entry_mode, previous_oid, entry_mode, oid } => {
                    gix::diff::tree::recorder::Change::Modification {
                        previous_entry_mode,
                        previous_oid,
                        entry_mode,
                        oid,
                        path: self.path.path_clone(),
                    }
                }
            };
            self.output.push(record);
            Action::Continue(())
        }
    }

    let mut state = gix::diff::tree::State::default();
    let mut delegate = Delegate {
        path: Default::default(),
        output: Vec::new(),
        check_deadline: &check_deadline,
        error: None,
    };
    let outcome = gix::diff::tree(
        gix::objs::TreeRefIter::from_bytes(&previous.data, previous.id.kind()),
        gix::objs::TreeRefIter::from_bytes(&current.data, current.id.kind()),
        &mut state,
        &repo.objects,
        &mut delegate,
    );
    if let Some(error) = delegate.error {
        return Err(error);
    }
    outcome?;
    check_deadline()?;
    Ok(delegate.output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_ewah_bitmap_rejects_unbounded_bit_len() {
        // 20-byte EWAH payload declaring bit_len = u32::MAX with 1 run word.
        let mut data = Vec::new();
        data.extend_from_slice(&u32::MAX.to_be_bytes()); // bit_len
        data.extend_from_slice(&1u32.to_be_bytes()); // word_count = 1
        data.extend_from_slice(&(0xffff_ffffu64 << 1).to_be_bytes()); // huge run
        data.extend_from_slice(&0u32.to_be_bytes()); // rlw_pos
        let err = decode_ewah_bitmap(&data, 16).unwrap_err();
        assert!(err.to_string().contains("exceeds shared index length"), "unexpected: {err:#}");
    }
}

//! Full Git history planning and lazy commit-metadata resolution.
//!
//! Replaces the legacy eager `RepositoryIndex` / `GitMetadataGraph` pipeline with a
//! pack-ordered commit/tree planner, 1-bit-per-object dangling-object tracking, and
//! lock-free lazy `CommitMetadata` decoding for candidate blobs only.

use std::{
    fs,
    path::Path,
    sync::{Arc, OnceLock},
    time::Instant,
};

use anyhow::{Result, bail};
use bstr::{BStr, BString, ByteSlice};
use gix::{
    ObjectId, Repository, ThreadSafeRepository,
    date::{Time, parse as parse_time},
    object::Kind,
};
use globset::GlobSet;
use kingfisher_core::fx_hash::FxHashSet;
use log::debug;
use smallvec::SmallVec;

use crate::{
    git_commit_metadata::{CommitMetadata, intern_git_identity},
    origin::{Origin, OriginSet},
    scanner::git_packed::{
        Decoder, LOOSE_PACK, NO_INDEX, PackSource, PackVisited, Packs, PathTable, PlannedBlob,
        RawBlob, finalize_blobs, plan_trees,
    },
};

/// Completed Git history plan ready for pack-ordered streaming blob scans.
/// All planning `.idx` / `.pack` mmaps are already released.
pub(crate) struct GitHistoryPlan {
    pub(crate) commits: Vec<ObjectId>,
    pub(crate) reachable_commit_count: Option<u64>,
    pub(crate) paths: Vec<BString>,
    pub(crate) blobs: Vec<PlannedBlob>,
    pub(crate) extra_appearances: Vec<(u32, u32)>,
    pub(crate) sources: Vec<PackSource>,
}

impl GitHistoryPlan {
    /// Iterate over all `(commit_idx, path_idx)` appearances of `blob`.
    /// An empty iterator indicates a dangling/unreferenced or metadata-less blob.
    pub(crate) fn appearances<'a>(
        &'a self,
        blob: &'a PlannedBlob,
    ) -> impl Iterator<Item = (u32, u32)> + 'a {
        let primary = (blob.commit != NO_INDEX).then_some((blob.commit, blob.path));
        let start = blob.extra_start as usize;
        let end = start + blob.extra_len as usize;
        let extras = self.extra_appearances[start..end].iter().copied();
        primary.into_iter().chain(extras)
    }

    /// Return the first repo-relative path associated with `blob`, if any.
    #[inline]
    pub(crate) fn first_path(&self, blob: &PlannedBlob) -> Option<&BStr> {
        (blob.path != NO_INDEX).then(|| self.paths[blob.path as usize].as_bstr())
    }
}

/// Single-threaded commit-walk state prepared ahead of parallel tree planning.
pub(crate) enum PreparedGitWalk {
    OdbOnly {
        shared: ThreadSafeRepository,
        plan: GitHistoryPlan,
    },
    Walked {
        shared: ThreadSafeRepository,
        packs: Packs,
        pack_visited: Option<PackVisited>,
        seen_loose: Option<gix::hashtable::HashSet>,
        shallow_boundary: gix::hashtable::HashSet,
        seen_commits: gix::hashtable::HashSet,
        commits: Vec<ObjectId>,
        reachable_commit_count: u64,
        roots: Vec<(u32, ObjectId)>,
    },
}

/// Run the single-threaded prefix of full-history planning (`Packs::open`, ref tips,
/// and commit ancestry walk, or the ODB-only fast path). Safe to run on a background
/// thread while the Rayon pool scans the working tree.
pub(crate) fn prepare_walk(
    repo_path: &Path,
    shared: ThreadSafeRepository,
    odb_only: bool,
    only_tip: Option<ObjectId>,
    deadline: Option<Instant>,
) -> Result<PreparedGitWalk> {
    let mut repo = shared.to_thread_local();
    repo.set_freelist(None);

    let packs = Packs::open(&shared, &repo)?;

    // Ultra-fast ODB-only mode: no branch restriction, no commit metadata, no excludes,
    // and no path selection.
    if odb_only && only_tip.is_none() {
        let plan = plan_odb_blobs_only(&shared, &repo, packs, repo_path, deadline)?;
        return Ok(PreparedGitWalk::OdbOnly { shared, plan });
    }

    let mut decoder = Decoder::new();
    let track_visited = only_tip.is_none();
    let mut pack_visited = track_visited.then(|| PackVisited::new(packs.num_objects_per_pack()));
    let mut seen_loose: Option<gix::hashtable::HashSet> =
        track_visited.then(gix::hashtable::HashSet::default);

    let shallow_boundary: gix::hashtable::HashSet =
        repo.shallow_commits()?.map(|ids| ids.iter().copied().collect()).unwrap_or_default();

    let tips = match only_tip {
        Some(tip) => vec![tip],
        None => collect_tips(&repo, &packs, &mut decoder, repo_path, deadline)?,
    };

    let mut seen_commits = gix::hashtable::HashSet::default();
    let mut commits: Vec<ObjectId> = Vec::new();
    let mut roots: Vec<(u32, ObjectId)> = Vec::new();
    walk_ancestors(
        &repo,
        &packs,
        &mut decoder,
        &tips,
        &shallow_boundary,
        &mut seen_commits,
        pack_visited.as_mut(),
        seen_loose.as_mut(),
        &mut commits,
        &mut roots,
        repo_path,
        deadline,
    )?;
    let reachable_commit_count = commits.len() as u64;

    Ok(PreparedGitWalk::Walked {
        shared,
        packs,
        pack_visited,
        seen_loose,
        shallow_boundary,
        seen_commits,
        commits,
        reachable_commit_count,
        roots,
    })
}

/// Complete parallel tree planning, dangling-object discovery, and blob ordering
/// from a prepared commit walk.
pub(crate) fn finish_plan(
    repo_path: &Path,
    prepared: PreparedGitWalk,
    jobs: usize,
    exclude_globset: Option<&GlobSet>,
    select_path: Option<&(dyn Fn(&str) -> bool + Sync)>,
    allow_pathless_blobs: bool,
    deadline: Option<Instant>,
) -> Result<(ThreadSafeRepository, GitHistoryPlan)> {
    let (
        shared,
        mut packs,
        mut pack_visited,
        mut seen_loose,
        shallow_boundary,
        mut seen_commits,
        mut commits,
        reachable_commit_count,
        roots,
    ) = match prepared {
        PreparedGitWalk::OdbOnly { shared, plan } => return Ok((shared, plan)),
        PreparedGitWalk::Walked {
            shared,
            packs,
            pack_visited,
            seen_loose,
            shallow_boundary,
            seen_commits,
            commits,
            reachable_commit_count,
            roots,
        } => (
            shared,
            packs,
            pack_visited,
            seen_loose,
            shallow_boundary,
            seen_commits,
            commits,
            reachable_commit_count,
            roots,
        ),
    };

    let mut repo = shared.to_thread_local();
    repo.set_freelist(None);
    let mut decoder = Decoder::new();

    let mut paths = PathTable::new();
    let mut seen_root_trees = gix::hashtable::HashSet::default();
    let mut excluded_trees_seen = gix::hashtable::HashSet::default();
    let mut raw_blobs = Vec::new();
    let mut seq_base = 0usize;
    let mut dangling_tree_pass_ran = false;

    if !roots.is_empty() {
        plan_trees(
            &shared,
            &mut packs,
            &roots,
            jobs,
            &mut paths,
            pack_visited.as_mut(),
            seen_loose.as_mut(),
            &mut seen_root_trees,
            &mut excluded_trees_seen,
            exclude_globset,
            select_path,
            repo_path,
            deadline,
            &mut seq_base,
            &mut raw_blobs,
        )?;
    }

    // Discover dangling commits and genuinely unreferenced blobs (e.g. amended/reset
    // commits or `git hash-object -w` objects) using the 1-bit-per-object bitset.
    // Skip when scanning a single branch tip's reachable history (`--branch <ref>`).
    if let (Some(pack_visited), Some(seen_loose)) = (pack_visited.as_mut(), seen_loose.as_mut()) {
        let mut dangling_commits = Vec::new();
        let mut dangling_packed_blobs: Vec<(u32, u32, u64, ObjectId)> = Vec::new();
        let mut dangling_loose_blobs: Vec<ObjectId> = Vec::new();

        for (pack_idx, row) in pack_visited.unvisited() {
            if deadline.is_some_and(|d| Instant::now() > d) {
                bail!("git dangling-object scan timed out for repo {}", repo_path.display());
            }
            let (oid, offset) = packs.oid_and_offset(pack_idx, row);
            if packs.lookup(&oid).is_some_and(|(p, r, _)| (p, r) != (pack_idx, row)) {
                continue;
            }
            let kind = packs
                .resolve_kind(pack_idx, offset)
                .or_else(|| repo.find_header(oid).ok().map(|h| h.kind()));
            match kind {
                Some(Kind::Commit) => dangling_commits.push(oid),
                Some(Kind::Blob) => dangling_packed_blobs.push((pack_idx, row, offset, oid)),
                _ => {}
            }
        }

        let mut visit_unindexed = |oid: ObjectId| -> Result<()> {
            if deadline.is_some_and(|d| Instant::now() > d) {
                bail!("git dangling-object scan timed out for repo {}", repo_path.display());
            }
            if seen_loose.contains(&oid) || packs.lookup(&oid).is_some() {
                return Ok(());
            }
            let Ok(hdr) = repo.find_header(oid) else {
                return Ok(());
            };
            match hdr.kind() {
                Kind::Commit => dangling_commits.push(oid),
                Kind::Blob if allow_pathless_blobs => dangling_loose_blobs.push(oid),
                _ => {}
            }
            Ok(())
        };
        if repo.objects.store_ref().replacements().next().is_some() {
            // Replacement refs disable direct pack access. Stream the entire
            // object store, retaining only dangling candidates for deduplication.
            for oid in repo.objects.iter()? {
                visit_unindexed(oid?)?;
            }
            kingfisher_core::sort_dedup(&mut dangling_loose_blobs);
        } else {
            for oid in collect_loose_objects(shared.objects_dir(), repo.object_hash()) {
                visit_unindexed(oid)?;
            }
        }

        if !dangling_commits.is_empty() {
            kingfisher_core::sort_dedup(&mut dangling_commits);
            let mut dangling_roots = Vec::new();
            walk_ancestors(
                &repo,
                &packs,
                &mut decoder,
                &dangling_commits,
                &shallow_boundary,
                &mut seen_commits,
                Some(pack_visited),
                Some(seen_loose),
                &mut commits,
                &mut dangling_roots,
                repo_path,
                deadline,
            )?;
            if !dangling_roots.is_empty() {
                dangling_tree_pass_ran = true;
                plan_trees(
                    &shared,
                    &mut packs,
                    &dangling_roots,
                    jobs,
                    &mut paths,
                    Some(pack_visited),
                    Some(seen_loose),
                    &mut seen_root_trees,
                    &mut excluded_trees_seen,
                    exclude_globset,
                    select_path,
                    repo_path,
                    deadline,
                    &mut seq_base,
                    &mut raw_blobs,
                )?;
            }
        }

        // Any blob still unvisited after walking both reachable and dangling commits
        // is genuinely unreferenced by any tree.
        if allow_pathless_blobs {
            for (pack_idx, row, offset, oid) in dangling_packed_blobs {
                let already_visited = pack_visited.is_visited(pack_idx, row)
                    || packs.lookup(&oid).is_some_and(|(p, r, _)| pack_visited.is_visited(p, r));
                if !already_visited {
                    pack_visited.mark(pack_idx, row);
                    let seq = seq_base;
                    seq_base += 1;
                    raw_blobs.push(RawBlob {
                        id: oid,
                        pack: pack_idx,
                        offset,
                        commit: NO_INDEX,
                        path: NO_INDEX,
                        seq,
                    });
                }
            }
            for oid in dangling_loose_blobs {
                if !seen_loose.contains(&oid) {
                    let seq = seq_base;
                    seq_base += 1;
                    raw_blobs.push(RawBlob {
                        id: oid,
                        pack: LOOSE_PACK,
                        offset: 0,
                        commit: NO_INDEX,
                        path: NO_INDEX,
                        seq,
                    });
                }
            }
        }
    }

    let paths = paths.into_paths();
    let (blobs, extra_appearances) = finalize_blobs(raw_blobs, &paths, dangling_tree_pass_ran);
    let sources = packs.into_sources();
    Ok((
        shared,
        GitHistoryPlan {
            commits,
            reachable_commit_count: Some(reachable_commit_count),
            paths,
            blobs,
            extra_appearances,
            sources,
        },
    ))
}

/// Plan a full Git history scan (all reachable refs plus dangling commits/blobs, or
/// only commits reachable from `only_tip` when `Some`).
#[expect(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn plan_full_history(
    repo_path: &Path,
    repository: Repository,
    jobs: usize,
    collect_git_metadata: bool,
    exclude_globset: Option<&GlobSet>,
    select_path: Option<&(dyn Fn(&str) -> bool + Sync)>,
    allow_pathless_blobs: bool,
    only_tip: Option<ObjectId>,
    deadline: Option<Instant>,
) -> Result<(ThreadSafeRepository, GitHistoryPlan)> {
    let odb_only = only_tip.is_none()
        && !collect_git_metadata
        && exclude_globset.is_none()
        && select_path.is_none();
    let prepared = prepare_walk(repo_path, repository.into_sync(), odb_only, only_tip, deadline)?;
    finish_plan(
        repo_path,
        prepared,
        jobs,
        exclude_globset,
        select_path,
        allow_pathless_blobs,
        deadline,
    )
}

fn plan_odb_blobs_only(
    shared: &ThreadSafeRepository,
    repo: &Repository,
    packs: Packs,
    repo_path: &Path,
    deadline: Option<Instant>,
) -> Result<GitHistoryPlan> {
    let mut raw = Vec::new();
    let mut seq = 0usize;

    let counts = packs.num_objects_per_pack();
    for (pack_idx, &count) in counts.iter().enumerate() {
        let pack_id = pack_idx as u32;
        for row in 0..count {
            if row & 4095 == 0 && deadline.is_some_and(|d| Instant::now() > d) {
                bail!("git ODB enumeration timed out for repo {}", repo_path.display());
            }
            let (oid, offset) = packs.oid_and_offset(pack_id, row);
            if packs.lookup(&oid).is_some_and(|(p, r, _)| (p, r) != (pack_id, row)) {
                continue;
            }
            let is_blob = match packs.resolve_kind(pack_id, offset) {
                Some(kind) => kind == Kind::Blob,
                None => repo.find_header(oid).is_ok_and(|h| h.kind() == Kind::Blob),
            };
            if is_blob {
                raw.push(RawBlob {
                    id: oid,
                    pack: pack_id,
                    offset,
                    commit: NO_INDEX,
                    path: NO_INDEX,
                    seq,
                });
                seq += 1;
            }
        }
    }

    // Include loose objects (and alternate/replaced objects when packs were skipped).
    if packs.is_empty() {
        if let Ok(iter) = repo.objects.iter() {
            for oid_res in iter {
                if seq & 1023 == 0 && deadline.is_some_and(|d| Instant::now() > d) {
                    bail!("git ODB enumeration timed out for repo {}", repo_path.display());
                }
                let Ok(oid) = oid_res else {
                    continue;
                };
                if repo.find_header(oid).is_ok_and(|h| h.kind() == Kind::Blob) {
                    raw.push(RawBlob {
                        id: oid,
                        pack: LOOSE_PACK,
                        offset: 0,
                        commit: NO_INDEX,
                        path: NO_INDEX,
                        seq,
                    });
                    seq += 1;
                }
            }
        }
    } else {
        for oid in collect_loose_objects(shared.objects_dir(), repo.object_hash()) {
            if seq & 1023 == 0 && deadline.is_some_and(|d| Instant::now() > d) {
                bail!("git ODB enumeration timed out for repo {}", repo_path.display());
            }
            if packs.lookup(&oid).is_some() {
                continue;
            }
            if repo.find_header(oid).is_ok_and(|h| h.kind() == Kind::Blob) {
                raw.push(RawBlob {
                    id: oid,
                    pack: LOOSE_PACK,
                    offset: 0,
                    commit: NO_INDEX,
                    path: NO_INDEX,
                    seq,
                });
                seq += 1;
            }
        }
    }

    let (blobs, extra_appearances) = finalize_blobs(raw, &[], false);
    let sources = packs.into_sources();
    Ok(GitHistoryPlan {
        commits: Vec::new(),
        reachable_commit_count: None,
        paths: Vec::new(),
        blobs,
        extra_appearances,
        sources,
    })
}

fn collect_tips(
    repo: &Repository,
    packs: &Packs,
    decoder: &mut Decoder,
    repo_path: &Path,
    deadline: Option<Instant>,
) -> Result<Vec<ObjectId>> {
    let mut tips = Vec::new();
    let mut seen = FxHashSet::default();

    let mut push_peeled = |mut id: ObjectId| {
        for _ in 0..64 {
            // Check pack first to avoid gix object allocation on common commit/tag refs.
            if let Some((pack_idx, row, offset)) = packs.lookup(&id) {
                match packs.resolve_kind(pack_idx, offset) {
                    Some(Kind::Commit) => {
                        if seen.insert(id) {
                            tips.push(id);
                        }
                        return;
                    }
                    Some(Kind::Tag) => {
                        if let Some(raw) = decoder.read_object(packs, &id, Kind::Tag, None)
                            && let Some(target) = parse_tag_target(raw)
                        {
                            let _ = row;
                            id = target;
                            continue;
                        }
                    }
                    Some(_) => return,
                    None => {}
                }
            }
            let Ok(obj) = repo.find_object(id) else {
                return;
            };
            match obj.kind {
                Kind::Commit => {
                    if seen.insert(id) {
                        tips.push(id);
                    }
                    return;
                }
                Kind::Tag => {
                    let Some(target) = parse_tag_target(&obj.data) else {
                        return;
                    };
                    id = target;
                }
                _ => return,
            }
        }
    };

    if let Ok(head) = repo.head()
        && let Some(id) = head.id()
    {
        push_peeled(id.detach());
    }

    if let Ok(refs) = repo.references()
        && let Ok(all) = refs.all()
    {
        for r in all.flatten() {
            if deadline.is_some_and(|d| Instant::now() > d) {
                bail!("git ref enumeration timed out for repo {}", repo_path.display());
            }
            if let Some(id) = r.target().try_id() {
                push_peeled(id.to_owned());
            }
        }
    }

    Ok(tips)
}

#[expect(clippy::too_many_arguments)]
fn walk_ancestors(
    repo: &Repository,
    packs: &Packs,
    decoder: &mut Decoder,
    tips: &[ObjectId],
    shallow_boundary: &gix::hashtable::HashSet,
    seen_commits: &mut gix::hashtable::HashSet,
    mut pack_visited: Option<&mut PackVisited>,
    mut seen_loose: Option<&mut gix::hashtable::HashSet>,
    commits: &mut Vec<ObjectId>,
    roots: &mut Vec<(u32, ObjectId)>,
    repo_path: &Path,
    deadline: Option<Instant>,
) -> Result<()> {
    enum Step {
        Visit(ObjectId),
        Emit(ObjectId, ObjectId),
    }

    let mut stack: Vec<Step> = tips.iter().rev().copied().map(Step::Visit).collect();
    let mut visited_count = 0usize;

    while let Some(step) = stack.pop() {
        match step {
            Step::Visit(id) => {
                if !seen_commits.insert(id) {
                    continue;
                }
                visited_count += 1;
                if visited_count & 1023 == 0 && deadline.is_some_and(|d| Instant::now() > d) {
                    bail!("git commit walk timed out for repo {}", repo_path.display());
                }
                if let Some(pv) = pack_visited.as_deref_mut() {
                    if let Some((pack_idx, row, _)) = packs.lookup(&id) {
                        pv.mark(pack_idx, row);
                    } else if let Some(sl) = seen_loose.as_deref_mut() {
                        sl.insert(id);
                    }
                }

                let links = if let Some(raw) = decoder.read_object(packs, &id, Kind::Commit, None) {
                    parse_commit_links(raw)
                } else {
                    match repo.find_commit(id) {
                        Ok(c) => parse_commit_links(&c.data),
                        Err(err) => {
                            debug!("Skipping unreadable commit {id}: {err}");
                            None
                        }
                    }
                };
                let Some((tree_id, parents)) = links else {
                    // A single-ref walk has no subsequent ODB pass to recover
                    // missed blobs. Only a declared shallow boundary can end
                    // its history early.
                    if pack_visited.is_none() {
                        bail!("Cannot read Git commit {id} in {}", repo_path.display());
                    }
                    continue;
                };
                stack.push(Step::Emit(id, tree_id));
                if !shallow_boundary.contains(&id) {
                    for parent in parents.into_iter().rev() {
                        if !seen_commits.contains(&parent) {
                            stack.push(Step::Visit(parent));
                        }
                    }
                }
            }
            Step::Emit(commit_id, tree_id) => {
                let commit_idx = commits.len() as u32;
                commits.push(commit_id);
                roots.push((commit_idx, tree_id));
            }
        }
    }
    Ok(())
}

/// Extract `(tree_oid, parents)` directly from raw Git commit header bytes.
fn parse_commit_links(raw: &[u8]) -> Option<(ObjectId, SmallVec<[ObjectId; 2]>)> {
    let mut tree: Option<ObjectId> = None;
    let mut parents = SmallVec::<[ObjectId; 2]>::new();

    for line in raw.split(|&b| b == b'\n') {
        if line.is_empty() {
            break;
        }
        if let Some(hex) = line.strip_prefix(b"tree ") {
            tree = ObjectId::from_hex(hex).ok();
        } else if let Some(hex) = line.strip_prefix(b"parent ") {
            if let Ok(oid) = ObjectId::from_hex(hex) {
                parents.push(oid);
            }
        } else if tree.is_some() {
            // `tree` and `parent` headers always precede `author`/`committer`.
            break;
        }
    }
    Some((tree?, parents))
}

fn parse_tag_target(raw: &[u8]) -> Option<ObjectId> {
    for line in raw.split(|&b| b == b'\n') {
        if line.is_empty() {
            break;
        }
        if let Some(hex) = line.strip_prefix(b"object ") {
            return ObjectId::from_hex(hex).ok();
        }
    }
    None
}

fn collect_loose_objects(objects_dir: &Path, hash_kind: gix::hash::Kind) -> Vec<ObjectId> {
    let hex_len = hash_kind.len_in_hex();
    let suffix_len = hex_len.saturating_sub(2);
    let mut out = Vec::new();
    let mut seen = FxHashSet::default();
    let mut hex = vec![0u8; hex_len];
    for dir in super::git_packed::object_dirs(objects_dir) {
        let Ok(top) = fs::read_dir(&dir) else {
            continue;
        };
        for dir_entry in top.flatten() {
            let name = dir_entry.file_name();
            let Some(prefix) = name.to_str() else {
                continue;
            };
            if prefix.len() != 2 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let Ok(sub) = fs::read_dir(dir_entry.path()) else {
                continue;
            };
            hex[0..2].copy_from_slice(prefix.as_bytes());
            for obj_entry in sub.flatten() {
                let fname = obj_entry.file_name();
                let Some(rest) = fname.to_str() else {
                    continue;
                };
                if rest.len() != suffix_len || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                hex[2..].copy_from_slice(rest.as_bytes());
                if let Ok(oid) = ObjectId::from_hex(&hex)
                    && seen.insert(oid)
                {
                    out.push(oid);
                }
            }
        }
    }
    out
}

/// Lazily decode and cache `CommitMetadata` for a commit index (only called for
/// candidate blobs or containers that need `OriginSet`).
pub(crate) fn resolve_commit_metadata(
    plan: &GitHistoryPlan,
    cache: &[OnceLock<Arc<CommitMetadata>>],
    commit_idx: u32,
    repo: &Repository,
    collect_git_metadata: bool,
) -> Arc<CommitMetadata> {
    let cell = &cache[commit_idx as usize];
    Arc::clone(cell.get_or_init(|| {
        let commit_id = plan.commits[commit_idx as usize];
        if !collect_git_metadata {
            return Arc::new(CommitMetadata {
                commit_id,
                author_name: None,
                author_email: None,
                committer_name: intern_git_identity(""),
                committer_email: intern_git_identity(""),
                committer_timestamp: Time::new(0, 0),
            });
        }
        match repo.find_commit(commit_id) {
            Ok(commit) => {
                let author = commit.author().ok();
                let committer = commit.committer().ok();
                Arc::new(CommitMetadata {
                    commit_id,
                    author_name: author.as_ref().map(|a| {
                        intern_git_identity(String::from_utf8_lossy(a.name.as_ref()).as_ref())
                    }),
                    author_email: author.as_ref().map(|a| {
                        intern_git_identity(String::from_utf8_lossy(a.email.as_ref()).as_ref())
                    }),
                    committer_name: committer
                        .as_ref()
                        .map(|c| {
                            intern_git_identity(String::from_utf8_lossy(c.name.as_ref()).as_ref())
                        })
                        .unwrap_or_else(|| intern_git_identity("")),
                    committer_email: committer
                        .as_ref()
                        .map(|c| {
                            intern_git_identity(String::from_utf8_lossy(c.email.as_ref()).as_ref())
                        })
                        .unwrap_or_else(|| intern_git_identity("")),
                    committer_timestamp: committer
                        .as_ref()
                        .map(|c| parse_sig_time(c.time))
                        .unwrap_or_else(|| Time::new(0, 0)),
                })
            }
            Err(err) => {
                debug!("Failed to decode commit metadata for {commit_id}: {err}");
                Arc::new(CommitMetadata {
                    commit_id,
                    author_name: None,
                    author_email: None,
                    committer_name: intern_git_identity(""),
                    committer_email: intern_git_identity(""),
                    committer_timestamp: Time::new(0, 0),
                })
            }
        }
    }))
}

fn parse_sig_time(raw: &str) -> Time {
    parse_time(raw, None).unwrap_or_else(|_| Time::new(0, 0))
}

/// Construct an `OriginSet` for a planned Git blob using lazy `CommitMetadata` lookup.
pub(crate) fn build_origin_set(
    repo_path: &Arc<std::path::PathBuf>,
    plan: &GitHistoryPlan,
    commit_cache: &[OnceLock<Arc<CommitMetadata>>],
    blob: &PlannedBlob,
    repo: &Repository,
    collect_git_metadata: bool,
) -> OriginSet {
    OriginSet::try_from_iter(plan.appearances(blob).map(|(commit_idx, path_idx)| {
        let cm =
            resolve_commit_metadata(plan, commit_cache, commit_idx, repo, collect_git_metadata);
        let path = plan.paths[path_idx as usize].to_str_lossy().into_owned();
        Origin::from_git_repo_with_first_commit(Arc::clone(repo_path), cm, path)
    }))
    .unwrap_or_else(|| Origin::from_git_repo(Arc::clone(repo_path)).into())
}

/// Construct an `OriginSet` for an extracted archive/PDF/HPROF entry inside a Git blob.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_archive_entry_origin_set(
    repo_path: &Arc<std::path::PathBuf>,
    plan: &GitHistoryPlan,
    commit_cache: &[OnceLock<Arc<CommitMetadata>>],
    blob: &PlannedBlob,
    repo: &Repository,
    collect_git_metadata: bool,
    entry_suffix: Option<&str>,
    entry_logical: &str,
) -> OriginSet {
    OriginSet::try_from_iter(plan.appearances(blob).map(|(commit_idx, path_idx)| {
        let cm =
            resolve_commit_metadata(plan, commit_cache, commit_idx, repo, collect_git_metadata);
        let base_path = plan.paths[path_idx as usize].to_str_lossy();
        let logical = entry_suffix
            .map(|suffix| format!("{base_path}{suffix}"))
            .unwrap_or_else(|| entry_logical.to_owned());
        Origin::from_git_repo_with_first_commit(Arc::clone(repo_path), cm, logical)
    }))
    .unwrap_or_else(|| Origin::from_git_repo(Arc::clone(repo_path)).into())
}

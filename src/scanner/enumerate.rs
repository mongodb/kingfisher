use crate::limits::ResourceLimits;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::{File, OpenOptions},
    io::{Cursor, ErrorKind, Read, Seek},
    marker::PhantomData,
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant as StdInstant, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use bstr::{BString, ByteSlice};
use gix::{Repository as GixRepo, diff::tree::recorder::Change, object::tree::EntryKind};
use kingfisher_scanner::archive::{
    ScanArchive, ScanArchiveData, ScanArchiveMember,
    scan_tar::{scan_tar, scan_tar_bytes},
    scan_zip::scan_zip,
};
use kingfisher_scanner::extraction::{
    ExtractionLimitExceeded, hprof,
    pdf::{
        extract_pdf_text_from_bytes_with_budget, extract_pdf_text_from_bytes_with_control,
        extract_pdf_text_from_bytes_with_limits, extract_pdf_text_with_limits, has_pdf_magic,
    },
};
use log::{debug, error, warn};
use regex::Regex;

use smallvec::smallvec;

use crate::{
    DirectoryResult, EnumeratorFileResult, FileResult, FoundInput, GitDiffConfig,
    binary::is_binary,
    blob::{Blob, BlobAppearance, BlobId, BlobIdMap},
    cli::commands::{github::GitHistoryMode, scan},
    decompress::{
        CompressedContent, MAX_INMEM_ZIP_ARCHIVE_BYTES, ZIP_BASED_FORMATS,
        decompress_file_to_temp_with_limits, extract_zip_archive_in_memory_with_limits,
        looks_like_zip,
    },
    findings_store,
    git_commit_metadata::{CommitMetadata, intern_git_identity},
    input::scan_repo_from_sync,
    matcher::{Match, Matcher, MatcherStats},
    open_git_repo_with_options,
    origin::{Origin, OriginSet},
    pyc::extract_pyc_strings_with_limits_status,
    rule_profiling::ConcurrentRuleProfiler,
    rules_database::RulesDatabase,
    scanner::{
        git_history, git_packed,
        processing::{BlobProcessor, ProcessedBlob},
        storage::{create_datastore_channel, spawn_datastore_writer_thread},
        util::{is_compressed_content, is_compressed_file, is_pyc_file, is_sqlite_file},
    },
    sqlite::extract_sqlite_contents_with_limits_status,
};

/// Lightweight Git blob metadata used by bounded branch/diff/staged scans.
#[derive(Debug)]
struct GitBlobMetadata {
    blob_oid: gix::ObjectId,
    indexed_size: Option<std::num::NonZeroU64>,
    first_seen: smallvec::SmallVec<[BlobAppearance; 1]>,
}

/// Bounded Git branch/diff/staged enumeration result.
struct GitRepoResult {
    repository: GixRepo,
    path: PathBuf,
    blobs: Vec<GitBlobMetadata>,
}

// The optional selection path preserves archive-member or PDF-container selection.
// Literal `!` characters in ordinary source paths are never archive delimiters.
type LoadedBlob<'a> = (OriginSet, Blob<'a>, Option<String>, LoadedBlobContext);
type LoadedGitBlobs<'a> = Box<dyn Iterator<Item = LoadedBlob<'a>> + Send + 'a>;

// Keep a PDF's representations in one scan job. Raw matches establish the
// canonical location before extracted pages can report the same occurrence.
#[derive(Debug, Default)]
struct LoadedBlobContext {
    pages: Vec<(String, Vec<u8>)>,
    control: kingfisher_scanner::ScanControl,
    // Share the repository's once-only timeout diagnostic with in-flight pages.
    timeout_reported: Option<Arc<AtomicBool>>,
}

/// Per-worker small decode buffer retention cap for branch/diff and loose-object Git reads.
const MAX_SMALL_GIT_DECODE_CAP: usize = 4 * 1024 * 1024;

fn check_pdf_control(
    control: &kingfisher_scanner::ScanControl,
    timeout_reported: Option<&AtomicBool>,
) -> Result<()> {
    control.check().map_err(|error| {
        if timeout_reported.is_some_and(|flag| flag.swap(true, Ordering::Relaxed)) {
            anyhow!("__timeout_silenced__")
        } else {
            error.into()
        }
    })
}

fn pdf_page_origin(origin: &OriginSet, name: &str) -> OriginSet {
    OriginSet::try_from_iter(origin.iter().map(|source| match source {
        Origin::File(file) => {
            Origin::from_file(PathBuf::from(format!("{}!{name}", file.path.display())))
        }
        Origin::GitRepo(repo) => match &repo.first_commit {
            Some(commit) => Origin::from_git_repo_with_first_commit(
                Arc::clone(&repo.repo_path),
                Arc::clone(&commit.commit_metadata),
                format!("{}!{name}", commit.blob_path),
            ),
            None => source.clone(),
        },
        Origin::Extended(_) => source.clone(),
    }))
    .expect("a PDF retains its container origins")
}

fn pdf_match_key(finding: &Match) -> [u8; 32] {
    super::processing::pdf_match_key(
        finding.rule.id(),
        &finding.groups,
        &finding.dependent_captures,
        &finding.ambiguous_dependencies,
        &finding.dependency_candidates,
    )
}

fn keep_pdf_match(raw_matches: &mut HashMap<[u8; 32], usize>, key: [u8; 32]) -> bool {
    if let Some(count) = raw_matches.get_mut(&key)
        && *count > 0
    {
        *count -= 1;
        false
    } else {
        true
    }
}

// Canonical Windows inputs use verbatim prefixes, while current_dir and walker
// paths can use ordinary DOS/UNC prefixes for the same location. Compare those
// prefix components equivalently without resolving symlinks or changing origins.
fn strip_selection_prefix<'a>(path: &'a Path, prefix: &Path) -> Option<&'a Path> {
    #[cfg(windows)]
    use std::path::{Component, Prefix};

    let mut components = path.components();
    for expected in prefix.components() {
        let actual = components.next()?;
        #[cfg(not(windows))]
        let matches = actual == expected;
        #[cfg(windows)]
        let matches = match (actual, expected) {
            (Component::Prefix(actual), Component::Prefix(expected)) => {
                match (actual.kind(), expected.kind()) {
                    (
                        Prefix::Disk(a) | Prefix::VerbatimDisk(a),
                        Prefix::Disk(b) | Prefix::VerbatimDisk(b),
                    ) => a == b,
                    (
                        Prefix::UNC(a_server, a_share) | Prefix::VerbatimUNC(a_server, a_share),
                        Prefix::UNC(b_server, b_share) | Prefix::VerbatimUNC(b_server, b_share),
                    ) => a_server == b_server && a_share == b_share,
                    _ => actual == expected,
                }
            }
            _ => actual == expected,
        };
        if !matches {
            return None;
        }
    }
    Some(components.as_path())
}

fn matches_selected_file(
    selection: &crate::path_selection::PathSelection,
    path: &Path,
    roots: &[PathBuf],
    base: &Path,
) -> bool {
    let absolute = if path.is_absolute() { path.to_owned() } else { base.join(path) };
    let relative = roots
        .iter()
        .filter_map(|root| {
            strip_selection_prefix(&absolute, root)
                .map(|relative| (root.components().count(), relative))
        })
        .max_by_key(|(depth, _)| *depth)
        .map(|(_, relative)| relative)
        .unwrap_or_else(|| strip_selection_prefix(&absolute, base).unwrap_or(path));
    selection.matches(&relative.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/"))
}

type GitWalkRequest = (PathBuf, gix::ThreadSafeRepository, Option<gix::ObjectId>);
type PrewalkedGitRepo = (PathBuf, Instant, Option<Instant>, Result<git_history::PreparedGitWalk>);

enum PendingGitRepo {
    Prewalked(PathBuf),
    Pending(PathBuf, Box<gix::ThreadSafeRepository>, Option<gix::ObjectId>),
}

impl PendingGitRepo {
    fn path(&self) -> &Path {
        match self {
            Self::Prewalked(path) | Self::Pending(path, _, _) => path,
        }
    }
}

struct EnumeratorConfig<'a> {
    path_selection: crate::path_selection::PathSelection,
    selection_roots: Vec<PathBuf>,
    selection_base: PathBuf,
    #[cfg(windows)]
    explicit_paths: HashSet<&'a Path>,
    enumerate_git_history: bool,
    collect_git_metadata: bool,
    repo_scan_timeout: Option<Duration>,
    exclude_globset: Option<Arc<globset::GlobSet>>,
    git_diff: Option<GitDiffConfig>,
    /// Start bounded history walks from all refs when no branch was explicitly selected.
    history_all_refs: bool,
    history_time_range: Option<(i64, i64)>,
    /// Whether archive blobs encountered during git scanning should be
    /// transparently extracted before pattern matching.
    extract_archives: bool,
    /// Maximum number of archive layers to extract while scanning git blobs.
    extraction_depth: Option<usize>,
    resources: ResourceLimits,
    /// Maximum size of a filesystem file or Git blob, from `--max-file-size`.
    max_blob_size: Option<u64>,
    /// Full-history Git repositories collected during filesystem enumeration
    /// and scanned afterwards with the pack-ordered engine.
    full_git_repos: &'a Mutex<Vec<PendingGitRepo>>,
    /// One-shot channel handing the first discovered full-history Git repository
    /// to a background thread so `prepare_walk` overlaps the working-tree scan.
    first_git_walk_tx: Option<&'a Mutex<Option<crossbeam_channel::Sender<GitWalkRequest>>>>,
}

impl EnumeratorConfig<'_> {
    fn queue_full_git_repo(
        &self,
        path: PathBuf,
        repository: GixRepo,
        only_tip: Option<gix::ObjectId>,
    ) {
        let shared = repository.into_sync();
        if let Some(slot) = self.first_git_walk_tx
            && let Some(tx) = slot.lock().unwrap().take()
        {
            match tx.send((path.clone(), shared, only_tip)) {
                Ok(()) => {
                    self.full_git_repos.lock().unwrap().push(PendingGitRepo::Prewalked(path));
                    return;
                }
                Err(crossbeam_channel::SendError((path, shared, only_tip))) => {
                    self.full_git_repos.lock().unwrap().push(PendingGitRepo::Pending(
                        path,
                        Box::new(shared),
                        only_tip,
                    ));
                    return;
                }
            }
        }
        self.full_git_repos.lock().unwrap().push(PendingGitRepo::Pending(
            path,
            Box::new(shared),
            only_tip,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
pub fn enumerate_filesystem_inputs(
    args: &scan::ScanArgs,
    datastore: Arc<Mutex<findings_store::FindingsStore>>,
    input_roots: &[PathBuf],
    discovered_repos: &[PathBuf],
    _progress_enabled: bool,
    rules_db: &RulesDatabase,
    enable_profiling: bool,
    shared_profiler: Arc<ConcurrentRuleProfiler>,
    matcher_stats: &Mutex<MatcherStats>,
    pre_commit_files: Option<&[PathBuf]>,
    streaming_validator: Option<super::validation::StreamingValidationSender>,
    mut audit_commit_count: Option<&mut Option<u64>>,
) -> Result<bool> {
    let repo_scan_timeout = args.repository_timeout();
    let selection_base = if args.content_filtering_args.path_selection.is_empty() {
        PathBuf::new()
    } else {
        std::env::current_dir()
            .context("Cannot resolve the working directory for path selection")?
    };

    let branch_root_enabled = args.input_specifier_args.branch_root
        || args.input_specifier_args.branch_root_commit.is_some();

    let wants_git_diff = args.input_specifier_args.staged
        || args.input_specifier_args.since_commit.is_some()
        || args.input_specifier_args.since_hours.is_some()
        || args.input_specifier_args.branch.is_some()
        || branch_root_enabled;

    let diff_config = if wants_git_diff {
        let branch_arg = args.input_specifier_args.branch.clone();
        let branch_root_commit = args.input_specifier_args.branch_root_commit.clone();
        let (branch_ref, branch_root) = if branch_root_enabled {
            if let Some(explicit_root) = branch_root_commit {
                (branch_arg.clone().unwrap_or_else(|| "HEAD".to_string()), Some(explicit_root))
            } else {
                ("HEAD".to_string(), branch_arg.clone())
            }
        } else {
            (branch_arg.clone().unwrap_or_else(|| "HEAD".to_string()), None)
        };

        Some(GitDiffConfig {
            since_ref: args.input_specifier_args.since_commit.clone(),
            branch_ref,
            branch_root,
            staged: args.input_specifier_args.staged,
        })
    } else {
        None
    };

    let _scanning_progress = crate::scan_progress::scanning();
    if input_roots.is_empty() {
        return Err(
            anyhow!("No inputs provided").context("Failed to initialize filesystem enumerator")
        );
    }

    let max_blob_size = args.content_filtering_args.max_file_size_bytes();
    let modified_after = args.content_filtering_args.modified_after_system_time();
    let extract_archives = !args.content_filtering_args.no_extract_archives;
    let extraction_depth = args.content_filtering_args.archive_depth();
    let resources = args.content_filtering_args.resource_limits();
    let effective_excludes = args.content_filtering_args.effective_exclude_patterns();
    let exclude_globset = crate::build_exclude_globset(&effective_excludes)?;
    let use_fast_fs_walk = pre_commit_files.is_none() && diff_config.is_none();
    let (enum_thread, input_recv) = if use_fast_fs_walk {
        (None, None)
    } else {
        let pre_commit_selection = pre_commit_files.map(|files| {
            let limits = SelectedFileLimits {
                max_file_size: max_blob_size,
                modified_after,
                extract_archives,
                extraction_depth,
                resources,
            };
            (files.to_vec(), limits)
        });
        let excludes_for_thread = exclude_globset.clone();
        let channel_size = std::cmp::max(args.num_jobs * 128, 1024);

        let (input_send, input_recv) = crossbeam_channel::bounded(channel_size);
        let diff_config_for_thread = diff_config.clone();
        let roots_for_thread = input_roots.to_vec();
        let input_enumerator_thread = std::thread::Builder::new()
            .name("input_enumerator".to_string())
            .spawn(move || -> Result<_> {
                if let Some((files, limits)) = pre_commit_selection {
                    let root = roots_for_thread.first().context("Missing pre-commit scan root")?;
                    enumerate_pre_commit_files(
                        root,
                        &files,
                        excludes_for_thread.as_deref(),
                        limits,
                        &input_send,
                    )?;
                } else if diff_config_for_thread.is_some() {
                    for root in roots_for_thread {
                        input_send
                            .send(FoundInput::Directory(DirectoryResult { path: root }))
                            .context("Failed to queue repository for scanning")?;
                    }
                }
                Ok(())
            })
            .context("Failed to enumerate filesystem inputs")?;
        (Some(input_enumerator_thread), Some(input_recv))
    };

    let user_safe_list =
        crate::safe_list::UserSafeList::from_patterns(&args.skip_regex, &args.skip_word)?;
    let full_git_repos: Mutex<Vec<PendingGitRepo>> = Mutex::new(Vec::new());
    let enumerate_git_history = match args.input_specifier_args.git_history {
        GitHistoryMode::Full => true,
        GitHistoryMode::None => false,
    };
    let collect_git_metadata = args.input_specifier_args.commit_metadata
        || !args.content_filtering_args.path_selection.is_empty();
    let (first_git_walk_tx_slot, git_walk_thread) = if enumerate_git_history {
        let (tx, rx) = crossbeam_channel::bounded::<GitWalkRequest>(1);
        let use_odb_only = !collect_git_metadata
            && exclude_globset.is_none()
            && args.content_filtering_args.path_selection.is_empty();
        let walk_timeout = repo_scan_timeout;
        let handle = std::thread::Builder::new()
            .name("git-history-walk".into())
            .spawn(move || -> Option<PrewalkedGitRepo> {
                let (repo_path, shared_repo, only_tip) = rx.recv().ok()?;
                let t_start = Instant::now();
                let deadline = walk_timeout.and_then(|t| t_start.checked_add(t));
                let prepared = git_history::prepare_walk(
                    &repo_path,
                    shared_repo,
                    use_odb_only && only_tip.is_none(),
                    only_tip,
                    deadline,
                );
                Some((repo_path, t_start, deadline, prepared))
            })
            .expect("failed to spawn git-history-walk thread");
        (Some(Mutex::new(Some(tx))), Some(handle))
    } else {
        (None, None)
    };
    let enum_cfg = EnumeratorConfig {
        path_selection: args.content_filtering_args.path_selection.clone(),
        selection_roots: input_roots
            .iter()
            .chain(discovered_repos)
            .map(|path| if path.is_absolute() { path.clone() } else { selection_base.join(path) })
            // Explicit file inputs are selected by their cwd-relative path, not just their leaf.
            .filter(|path| !path.is_file())
            .collect(),
        selection_base,
        #[cfg(windows)]
        explicit_paths: if pre_commit_files.is_none() {
            input_roots.iter().map(PathBuf::as_path).collect()
        } else {
            HashSet::new()
        },
        enumerate_git_history,
        collect_git_metadata,
        repo_scan_timeout,
        exclude_globset: exclude_globset.clone(),
        git_diff: diff_config.clone(),
        history_all_refs: (args.input_specifier_args.since_commit.is_some()
            || args.input_specifier_args.since_hours.is_some())
            && args.input_specifier_args.branch.is_none(),
        history_time_range: args.input_specifier_args.resolved_history_time_range(),
        extract_archives,
        extraction_depth,
        resources,
        max_blob_size,
        full_git_repos: &full_git_repos,
        first_git_walk_tx: first_git_walk_tx_slot.as_ref(),
    };
    let (send_ds, recv_ds) = create_datastore_channel(args.num_jobs);
    let datastore_writer_thread =
        spawn_datastore_writer_thread(datastore, recv_ds, !args.no_dedup, streaming_validator)?;

    let t1 = Instant::now();
    let had_errors = Arc::new(AtomicBool::new(false));
    let num_blob_processors = Mutex::new(0u64);
    let seen_blobs = BlobIdMap::new();

    let matcher = Matcher::new(
        rules_db,
        &seen_blobs,
        Some(matcher_stats),
        enable_profiling,
        if enable_profiling { Some(shared_profiler) } else { None },
        &args.extra_ignore_comments,
        args.no_inline_ignore,
        !args.no_ignore_if_contains,
    )?
    .with_builtin_safe_list(!args.no_safe_list)
    .with_ignore_expired_certs(args.ignore_expired_certs)
    .with_user_safe_list(user_safe_list)
    .with_hidden_findings(args.include_hidden_findings)
    .with_resource_limits(args.content_filtering_args.resource_limits());
    let blob_processor_init_time = Mutex::new(t1.elapsed());
    let make_blob_processor = || -> BlobProcessor {
        let t1 = Instant::now();
        *num_blob_processors.lock().unwrap() += 1;
        {
            let mut init_time = blob_processor_init_time.lock().unwrap();
            *init_time += t1.elapsed();
        }
        BlobProcessor { matcher: matcher.clone() }
    };
    let had_errors_for_enumeration = Arc::clone(&had_errors);
    let had_errors_for_processing = Arc::clone(&had_errors);
    let selection_roots = enum_cfg.selection_roots.clone();
    let selection_base = enum_cfg.selection_base.clone();
    let scan_res: Result<()> = if let Some(input_recv) = input_recv {
        let send_ds_fs = send_ds.clone();
        let num_workers = args.num_jobs.max(1);
        let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
        let failed = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..num_workers {
                let input_recv = &input_recv;
                let enum_cfg = &enum_cfg;
                let had_errors_for_enumeration = &had_errors_for_enumeration;
                let had_errors_for_processing = &had_errors_for_processing;
                let selection_roots = &selection_roots;
                let selection_base = &selection_base;
                let send_ds_fs = &send_ds_fs;
                let make_blob_processor = &make_blob_processor;
                let first_err = &first_err;
                let failed = &failed;
                scope.spawn(move || {
                    let mut processor: Option<BlobProcessor<'_>> = None;
                    while !failed.load(Ordering::Relaxed) {
                        let Ok(input) = input_recv.recv() else {
                            break;
                        };
                        let found_iter = match (enum_cfg, input).into_blob_iter() {
                            Err(e) => {
                                had_errors_for_enumeration.store(true, Ordering::Relaxed);
                                error!("Error enumerating input: {e:#}");
                                continue;
                            }
                            Ok(Some(blob_iter)) => blob_iter,
                            Ok(None) => continue,
                        };
                        let handle_entry = |proc_ref: &mut BlobProcessor<'_>,
                                            entry: Result<LoadedBlob<'_>>|
                         -> Result<()> {
                            let (origin, blob, archive_member, context) = match entry {
                                Err(e) => {
                                    had_errors_for_processing.store(true, Ordering::Relaxed);
                                    error!("Error loading input: {e:#}");
                                    return Ok(());
                                }
                                Ok(entry) => entry,
                            };
                            process_loaded_entry(
                                proc_ref,
                                origin,
                                blob,
                                None,
                                archive_member,
                                context,
                                None,
                                args,
                                selection_roots,
                                selection_base,
                                send_ds_fs,
                                had_errors_for_processing,
                            )
                            .map(|_| ())
                        };
                        let res = match found_iter {
                            FoundInputIter::File(file_iter) => {
                                let proc_ref = processor.get_or_insert_with(make_blob_processor);
                                file_iter.try_for_each_seq(|entry| handle_entry(proc_ref, entry))
                            }
                            other => other.try_for_each_par(
                                num_workers,
                                make_blob_processor,
                                |proc_inner, entry| handle_entry(proc_inner, entry),
                            ),
                        };
                        if let Err(err) = res {
                            failed.store(true, Ordering::Relaxed);
                            let mut slot = first_err.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(err);
                            }
                            break;
                        }
                    }
                });
            }
        });
        match first_err.into_inner().unwrap() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    } else {
        let grouped_root_excludes: Vec<PathBuf> = if args.input_specifier_args.scan_nested_repos {
            discovered_repos
                .iter()
                .filter(|repo| {
                    input_roots.iter().any(|root| repo.starts_with(root))
                        && !input_roots.contains(repo)
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        scan_directory_roots_fast(
            input_roots,
            &grouped_root_excludes,
            modified_after,
            args,
            &enum_cfg,
            rules_db,
            &make_blob_processor,
            &send_ds,
            &had_errors_for_processing,
        )
    };

    if let Some(slot) = first_git_walk_tx_slot.as_ref() {
        let _ = slot.lock().unwrap().take();
    }
    let mut prewalked_repo = git_walk_thread.and_then(|handle| handle.join().unwrap());

    let mut repos_to_scan = std::mem::take(&mut *full_git_repos.lock().unwrap());
    crate::util::sort_stable_by(&mut repos_to_scan, |a, b| a.path().cmp(b.path()));
    let primary_audit_root = (audit_commit_count.is_some() && input_roots.len() == 1)
        .then(|| std::fs::canonicalize(&input_roots[0]).unwrap_or_else(|_| input_roots[0].clone()));
    let mut git_scan_res: Result<()> = Ok(());
    if scan_res.is_ok() {
        let track_clean_blobs = repos_to_scan.len() > 1;
        let mut clean_git_blobs: kingfisher_core::fx_hash::FxHashMap<(gix::ObjectId, u64), u64> =
            kingfisher_core::fx_hash::FxHashMap::default();
        for pending in repos_to_scan {
            let matches_primary = primary_audit_root.as_ref().is_some_and(|root| {
                let p = pending.path();
                let candidate = if p.file_name() == Some(std::ffi::OsStr::new(".git")) {
                    p.parent().unwrap_or(p)
                } else {
                    p
                };
                std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf())
                    == *root
            });
            let commit_count_slot =
                if matches_primary { audit_commit_count.as_deref_mut() } else { None };
            let res = match pending {
                PendingGitRepo::Prewalked(repo_path) => match prewalked_repo.take() {
                    Some((_, t_start, deadline, prepared)) => scan_full_git_repository(
                        repo_path,
                        t_start,
                        deadline,
                        prepared,
                        args,
                        &enum_cfg,
                        rules_db,
                        &make_blob_processor,
                        &send_ds,
                        &had_errors,
                        track_clean_blobs,
                        &mut clean_git_blobs,
                        commit_count_slot,
                    ),
                    None => continue,
                },
                PendingGitRepo::Pending(repo_path, shared_repo, only_tip) => {
                    let t_start = Instant::now();
                    let deadline = enum_cfg.repo_scan_timeout.and_then(|t| t_start.checked_add(t));
                    let odb_only = only_tip.is_none()
                        && !enum_cfg.collect_git_metadata
                        && enum_cfg.exclude_globset.is_none()
                        && enum_cfg.path_selection.is_empty();
                    let prepared = git_history::prepare_walk(
                        &repo_path,
                        *shared_repo,
                        odb_only,
                        only_tip,
                        deadline,
                    );
                    scan_full_git_repository(
                        repo_path,
                        t_start,
                        deadline,
                        prepared,
                        args,
                        &enum_cfg,
                        rules_db,
                        &make_blob_processor,
                        &send_ds,
                        &had_errors,
                        track_clean_blobs,
                        &mut clean_git_blobs,
                        commit_count_slot,
                    )
                }
            };
            if let Err(e) = res {
                had_errors.store(true, Ordering::Relaxed);
                error!("Error scanning Git repository: {e:#}");
                git_scan_res = Err(e);
            }
        }
    }
    drop(send_ds);

    let enum_res = match enum_thread {
        Some(handle) => handle.join().unwrap().context("Failed to enumerate inputs"),
        None => Ok(()),
    };
    let writer_res =
        datastore_writer_thread.join().unwrap().context("Failed to save results to the datastore");
    enum_res?;
    writer_res?;
    scan_res.context("Failed to scan inputs")?;
    if let Err(e) = git_scan_res {
        debug!("Full Git repository scan finished with errors: {e:#}");
    }
    let had_errors = had_errors.load(Ordering::Relaxed);
    if had_errors && pre_commit_files.is_some() {
        bail!("Could not scan all files selected by pre-commit");
    }
    Ok(had_errors)
}

#[inline]
fn select_scan_gate(
    rules_db: &RulesDatabase,
    include_hidden_findings: bool,
    all_paths_prefiltered: bool,
) -> &kingfisher_rules::gate::Gate {
    if include_hidden_findings {
        rules_db.gate()
    } else if all_paths_prefiltered {
        rules_db.non_betterleaks_visible_gate()
    } else {
        rules_db.visible_gate()
    }
}

enum GitGatePrecheck {
    SkipAllPrefiltered,
    CleanBlob,
    Candidate(Vec<(usize, kingfisher_rules::gate::Search)>, kingfisher_rules::gate::EncodingBlocks),
}

#[allow(clippy::too_many_arguments)]
fn precheck_git_paths_gate(
    rules_db: &RulesDatabase,
    args: &scan::ScanArgs,
    resources: ResourceLimits,
    paths: &[(std::borrow::Cow<'_, str>, bool)],
    apply_prefilter: bool,
    unknown_file_prefiltered: bool,
    blob_bytes: &[u8],
    b64_bufs: &mut Vec<Vec<u8>>,
) -> GitGatePrecheck {
    let all_prefiltered = if apply_prefilter {
        if paths.is_empty() { unknown_file_prefiltered } else { paths.iter().all(|(_, pf)| *pf) }
    } else {
        false
    };
    let has_non_bl = if args.include_hidden_findings {
        rules_db.has_non_betterleaks_rules()
    } else {
        rules_db.has_non_betterleaks_visible_rules()
    };
    if all_prefiltered && !has_non_bl {
        return GitGatePrecheck::SkipAllPrefiltered;
    }
    let rule_allowed = |rule_id: usize| {
        let is_betterleaks = rules_db.is_betterleaks_rule(rule_id);
        if all_prefiltered && is_betterleaks {
            return false;
        }
        if rules_db.rule_has_path_regex(rule_id) {
            if paths.is_empty() {
                return (!is_betterleaks || !unknown_file_prefiltered)
                    && rules_db.rule_matches_path(rule_id, "unknown_file");
            }
            return paths.iter().any(|(path, pf)| {
                (!is_betterleaks || !*pf) && rules_db.rule_matches_path(rule_id, path)
            });
        }
        true
    };
    let scan_gate = select_scan_gate(rules_db, args.include_hidden_findings, all_prefiltered);
    let (regions, encoding_blocks) = scan_gate.scan_regions(blob_bytes, rule_allowed);
    if regions.is_empty() {
        let may_have_b64 = !args.no_base64
            && !resources.exceeds(blob_bytes.len(), crate::matcher::BASE64_SCAN_LIMIT)
            && encoding_blocks.may_have_base64(blob_bytes.len());
        let has_b64 = may_have_b64
            && has_base64_gate_candidate(
                scan_gate,
                blob_bytes,
                &encoding_blocks,
                resources,
                &rule_allowed,
                b64_bufs,
                0,
            );
        if !has_b64 {
            return GitGatePrecheck::CleanBlob;
        }
    }
    GitGatePrecheck::Candidate(regions, encoding_blocks)
}

#[inline(never)]
fn dispatch_processed_blob(
    processed: Result<Option<ProcessedBlob>>,
    send_ds: &crossbeam_channel::Sender<findings_store::FindingsStoreMessage>,
    had_errors: &AtomicBool,
    error_context: &'static str,
    warn_on_error: bool,
) -> Result<bool> {
    match processed {
        Ok(None) => Ok(false),
        Ok(Some(ProcessedBlob {
            message: (origin_set, blob_metadata, vec_of_matches),
            duplicate,
            duplicate_observations,
        })) => {
            if duplicate {
                crate::scan_progress::found(
                    duplicate_observations.into_iter().map(|(visible, _)| visible),
                    origin_set.len() as u64,
                );
            } else {
                if crate::scan_progress::enabled() {
                    crate::scan_progress::found(
                        vec_of_matches.iter().map(|(_, finding)| finding.visible),
                        origin_set.len() as u64,
                    );
                }
                let origin_set = Arc::new(origin_set);
                let blob_metadata = Arc::new(blob_metadata);
                for (_, single_match) in vec_of_matches {
                    send_ds.send((origin_set.clone(), blob_metadata.clone(), single_match))?;
                }
            }
            Ok(true)
        }
        Err(err) => {
            had_errors.store(true, Ordering::Relaxed);
            if warn_on_error {
                error!("{error_context}: {err:#}");
            } else {
                debug!("{error_context}: {err:#}");
            }
            Ok(true)
        }
    }
}

fn has_base64_gate_candidate(
    gate: &kingfisher_rules::gate::Gate,
    input: &[u8],
    encoding_blocks: &kingfisher_rules::gate::EncodingBlocks,
    resources: ResourceLimits,
    rule_allowed: &dyn Fn(usize) -> bool,
    bufs: &mut Vec<Vec<u8>>,
    depth: usize,
) -> bool {
    if !encoding_blocks.may_have_base64(input.len()) {
        return false;
    }
    if bufs.len() <= depth {
        bufs.resize_with(depth + 1, Vec::new);
    }
    let mut buf = std::mem::take(&mut bufs[depth]);
    let max_block_bytes = resources.limit(kingfisher_scanner::primitives::MAX_BASE64_BLOCK_BYTES);
    let mut leaf_regions = Vec::new();
    let found = kingfisher_scanner::primitives::visit_decoded_base64_in_blocks(
        input,
        encoding_blocks,
        max_block_bytes,
        &mut buf,
        |_start, _end, decoded| {
            let can_recurse = !resources.reached(depth + 1, 2)
                && decoded.len() >= kingfisher_scanner::primitives::MIN_BASE64_LENGTH;
            if can_recurse {
                let (b64_regions, b64_blocks) = gate.scan_regions(decoded, rule_allowed);
                if !b64_regions.is_empty() {
                    return std::ops::ControlFlow::Break(());
                }
                if b64_blocks.may_have_base64(decoded.len())
                    && has_base64_gate_candidate(
                        gate,
                        decoded,
                        &b64_blocks,
                        resources,
                        rule_allowed,
                        bufs,
                        depth + 1,
                    )
                {
                    return std::ops::ControlFlow::Break(());
                }
            } else {
                gate.regions_where_into(decoded, rule_allowed, &mut leaf_regions);
                if !leaf_regions.is_empty() {
                    return std::ops::ControlFlow::Break(());
                }
            }
            std::ops::ControlFlow::Continue(())
        },
    )
    .is_break();
    if buf.capacity() > 256 << 10 {
        buf = Vec::new();
    } else {
        buf.clear();
    }
    bufs[depth] = buf;
    found
}

const FAST_FS_PROBE_BYTES: u64 = 64 << 10;
const FAST_FS_INLINE_MAX_BYTES: u64 = 2 << 20;
const FAST_FS_OPAQUE_STREAM_MIN_BYTES: u64 = 1 << 20;
const FAST_FS_KEEP_BUF_CAP: usize = 128 << 10;
const DIR_FILE_BATCH_SIZE: usize = 64;

/// Return true when a large file's initial probe bytes identify it as an opaque
/// binary stream (such as a Git `.pack`/`.idx`/`.rev`) that cannot trigger any
/// archive/document extractor or BOM-directed Unicode transcoding.
fn is_opaque_binary(path: &Path, prefix: &[u8]) -> bool {
    prefix.iter().take(1024).any(|&b| b == 0)
        && memchr::memchr_iter(b'\n', prefix).nth(64).is_some()
        && !matches!(
            prefix,
            [0xff, 0xfe, ..]
                | [0xfe, 0xff, ..]
                | [0, 0, 0xfe, 0xff, ..]
                | [31, 139, ..]
                | [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..]
                | [0x28, 0xb5, 0x2f, 0xfd, ..]
        )
        && ![
            b"PK".as_slice(),
            b"SQLite format 3\0",
            b"%PDF-",
            b"JAVA ",
            b"\xfd7zXZ\0",
            b"7z\xbc\xaf\x27\x1c",
            b"BZh",
            &[4, 34, 77, 24],
        ]
        .iter()
        .any(|s| prefix.starts_with(s))
        && prefix.get(257..262) != Some(b"ustar")
        && !is_compressed_file(path)
        && !is_sqlite_file(path)
        && !is_pyc_file(path)
}

enum DirWalkJob {
    Walk(PathBuf, Option<Arc<PathBuf>>, crossbeam_channel::Sender<DirWalkJob>),
    File(PathBuf, bool),
    FileBatch(Vec<PathBuf>),
    Packs(Arc<Mutex<Vec<(u64, PathBuf)>>>),
}

#[allow(clippy::too_many_arguments)]
fn scan_directory_roots_fast<'a>(
    input_roots: &[PathBuf],
    grouped_root_excludes: &[PathBuf],
    modified_after: Option<std::time::SystemTime>,
    args: &scan::ScanArgs,
    enum_cfg: &EnumeratorConfig<'_>,
    rules_db: &RulesDatabase,
    make_blob_processor: &(impl Fn() -> BlobProcessor<'a> + Sync),
    send_ds: &crossbeam_channel::Sender<findings_store::FindingsStoreMessage>,
    had_errors: &Arc<AtomicBool>,
) -> Result<()> {
    let is_excluded = |path: &Path| -> bool {
        if let Some(gs) = enum_cfg.exclude_globset.as_deref()
            && gs.is_match(path)
        {
            debug!("Skipping {} due to --exclude", path.display());
            return true;
        }
        if grouped_root_excludes.iter().any(|repo| path.starts_with(repo)) {
            debug!("Skipping {} during grouped filesystem scan", path.display());
            return true;
        }
        false
    };

    let (tx, rx) = crossbeam_channel::unbounded::<DirWalkJob>();
    for root in input_roots {
        if is_excluded(root) {
            continue;
        }
        let md =
            if cfg!(windows) { std::fs::metadata(root) } else { std::fs::symlink_metadata(root) };
        let md = match md {
            Ok(md) => md,
            Err(e) => {
                debug!("Skipping {}: {e}", root.display());
                continue;
            }
        };
        let ft = md.file_type();
        if ft.is_dir() {
            let _ = tx.send(DirWalkJob::Walk(root.clone(), None, tx.clone()));
        } else if ft.is_file() {
            if let Some(cutoff) = modified_after
                && let Ok(mtime) = md.modified()
                && mtime <= cutoff
            {
                debug!(
                    "Skipping {}: modified at or before --modified-after cutoff",
                    root.display()
                );
                continue;
            }
            if enum_cfg.max_blob_size.is_some_and(|max| md.len() > max) {
                debug!("Skipping {}: size {} too big", root.display(), md.len());
                continue;
            }
            let _ = tx.send(DirWalkJob::File(root.clone(), true));
        }
    }
    drop(tx);

    let jobs = args.num_jobs.max(1);
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(jobs);
        for _ in 0..jobs {
            let rx = rx.clone();
            let send_ds = send_ds.clone();
            let had_errors = Arc::clone(had_errors);
            handles.push(std::thread::Builder::new().name("fs-scan".into()).spawn_scoped(
                scope,
                move || -> Result<()> {
                    let mut processor = make_blob_processor();
                    let mut buf: Vec<u8> = Vec::new();
                    let mut b64_bufs: Vec<Vec<u8>> = Vec::new();
                    let mut subdirs: Vec<PathBuf> = Vec::new();
                    let mut files: Vec<PathBuf> = Vec::new();
                    let mut pack_files: Vec<(u64, PathBuf)> = Vec::new();

                    let can_fast_skip_fs = !rules_db.has_path_only_rules()
                        && processor.matcher.path_only_source_attributes()
                        && args.content_filtering_args.path_selection.is_empty();

                    let scan_file = |processor: &mut BlobProcessor<'a>,
                                         buf: &mut Vec<u8>,
                                         b64_bufs: &mut Vec<Vec<u8>>,
                                         path: PathBuf,
                                         is_explicit_root: bool|
                     -> Result<()> {
                        let selected = enum_cfg.path_selection.is_empty()
                            || matches_selected_file(
                                &enum_cfg.path_selection,
                                &path,
                                &enum_cfg.selection_roots,
                                &enum_cfg.selection_base,
                            );
                        if !selected && !enum_cfg.extract_archives {
                            return Ok(());
                        }
                        let mode = FileOpenMode::NoFollow;
                        #[cfg(windows)]
                        let mode = if is_explicit_root {
                            FileOpenMode::ExplicitWindowsPath
                        } else {
                            mode
                        };
                        #[cfg(not(windows))]
                        let _ = is_explicit_root;

                        let archive_by_ext = is_compressed_file(&path);
                        let is_special_ext = enum_cfg.extract_archives
                            && (archive_by_ext || is_sqlite_file(&path) || is_pyc_file(&path));

                        if !is_special_ext {
                            if buf.capacity() > FAST_FS_KEEP_BUF_CAP {
                                *buf = Vec::new();
                            } else {
                                buf.clear();
                            }
                            let mut file = match open_scan_file(&path, mode) {
                                Ok(f) => f,
                                Err(_) if !selected => return Ok(()),
                                Err(e) => {
                                    had_errors.store(true, Ordering::Relaxed);
                                    error!(
                                        "Error enumerating input: Failed to load blob from {}: {e:#}",
                                        path.display()
                                    );
                                    return Ok(());
                                }
                            };
                            let probe = enum_cfg
                                .max_blob_size
                                .map_or(FAST_FS_PROBE_BYTES, |m| {
                                    m.saturating_add(1).min(FAST_FS_PROBE_BYTES)
                                });
                            if let Err(e) =
                                std::io::Read::by_ref(&mut file).take(probe).read_to_end(buf)
                            {
                                had_errors.store(true, Ordering::Relaxed);
                                error!(
                                    "Error loading input: Failed to load blob from {}: {e:#}",
                                    path.display()
                                );
                                return Ok(());
                            }
                            let mut full_read = (buf.len() as u64) < probe;
                            if !full_read {
                                let md = match file.metadata() {
                                    Ok(md) => md,
                                    Err(e) => {
                                        had_errors.store(true, Ordering::Relaxed);
                                        error!(
                                            "Error loading input: Failed to load blob from {}: {e:#}",
                                            path.display()
                                        );
                                        return Ok(());
                                    }
                                };
                                let len = md.len();
                                if !md.is_file()
                                    || enum_cfg.max_blob_size.is_some_and(|max| len > max)
                                {
                                    debug!(
                                        "Skipping {}: not a regular file or size {len} too big",
                                        path.display()
                                    );
                                    return Ok(());
                                }
                                let magic_container = enum_cfg.extract_archives
                                    && (looks_like_zip(buf)
                                        || has_pdf_magic(buf)
                                        || buf.starts_with(b"JAVA "));
                                // Stream large opaque binary files (e.g. Git .pack/.idx/.rev)
                                // in 1 MiB windows so clean files never mmap hundreds of MiB.
                                if len >= FAST_FS_OPAQUE_STREAM_MIN_BYTES
                                    && can_fast_skip_fs
                                    && selected
                                    && !args.content_filtering_args.no_binary
                                    && is_opaque_binary(&path, buf)
                                    && let Ok(len_usize) = usize::try_from(len)
                                    && let Some(streaming_probe) = if args.include_hidden_findings {
                                        rules_db.probe()
                                    } else {
                                        rules_db.visible_probe()
                                    }
                                {
                                    let path_str = path.to_string_lossy();
                                    let betterleaks_prefiltered = rules_db
                                        .is_path_prefiltered(&path_str)
                                        .unwrap_or(false);
                                    let rule_allowed = |rule_id: usize| {
                                        if betterleaks_prefiltered
                                            && rules_db.is_betterleaks_rule(rule_id)
                                        {
                                            return false;
                                        }
                                        if rules_db.rule_has_path_regex(rule_id) {
                                            return rules_db
                                                .rule_matches_path(rule_id, &path_str);
                                        }
                                        true
                                    };
                                    let b64_gate = select_scan_gate(
                                        rules_db,
                                        args.include_hidden_findings,
                                        betterleaks_prefiltered,
                                    );
                                    let decode = |bytes: &[u8],
                                                  blocks: kingfisher_rules::gate::EncodingBlocks|
                                     -> Result<bool> {
                                        if args.no_base64
                                            || enum_cfg.resources.exceeds(
                                                len_usize,
                                                crate::matcher::BASE64_SCAN_LIMIT,
                                            )
                                            || !blocks.may_have_base64(bytes.len())
                                        {
                                            return Ok(false);
                                        }
                                        Ok(has_base64_gate_candidate(
                                            b64_gate,
                                            bytes,
                                            &blocks,
                                            enum_cfg.resources,
                                            &rule_allowed,
                                            b64_bufs,
                                            0,
                                        ))
                                    };
                                    if matches!(
                                        streaming_probe.absent(
                                            &mut file,
                                            buf,
                                            len_usize,
                                            decode,
                                            rules_db,
                                            &path_str,
                                        ),
                                        Ok(true)
                                    ) {
                                        processor.matcher.record_clean_blob(len);
                                        return Ok(());
                                    }
                                    // Fall through to FileResult::into_blob_iter on any candidate
                                    // or inconclusive window so full matching stays exact.
                                } else if !magic_container && len <= FAST_FS_INLINE_MAX_BYTES {
                                    let max_read = enum_cfg
                                        .max_blob_size
                                        .map_or(FAST_FS_INLINE_MAX_BYTES, |m| {
                                            m.min(FAST_FS_INLINE_MAX_BYTES)
                                        })
                                        .saturating_add(1);
                                    let rem = max_read.saturating_sub(buf.len() as u64);
                                    let target_cap = (len as usize).saturating_sub(buf.len());
                                    let _ = buf.try_reserve(target_cap);
                                    if let Err(e) =
                                        std::io::Read::by_ref(&mut file).take(rem).read_to_end(buf)
                                    {
                                        had_errors.store(true, Ordering::Relaxed);
                                        error!(
                                            "Error loading input: Failed to load blob from {}: {e:#}",
                                            path.display()
                                        );
                                        return Ok(());
                                    }
                                    if enum_cfg
                                        .max_blob_size
                                        .is_some_and(|max| (buf.len() as u64) > max)
                                    {
                                        return Ok(());
                                    }
                                    if (buf.len() as u64) <= FAST_FS_INLINE_MAX_BYTES {
                                        full_read = true;
                                    }
                                }
                            }

                            if full_read {
                                if enum_cfg
                                    .max_blob_size
                                    .is_some_and(|max| (buf.len() as u64) > max)
                                {
                                    return Ok(());
                                }
                                let is_container = enum_cfg.extract_archives
                                    && (looks_like_zip(buf)
                                        || has_pdf_magic(buf)
                                        || (buf.starts_with(b"JAVA ")
                                            && hprof::has_hprof_magic(buf)));
                                if !is_container {
                                    if !selected {
                                        return Ok(());
                                    }
                                    let blob = Blob::from_borrowed(buf);
                                    let filters = &args.content_filtering_args;
                                    if filters.no_extract_archives || filters.no_binary {
                                        let is_arch = is_compressed_content(&path, blob.bytes());
                                        let skip_kind = if is_arch {
                                            filters.no_extract_archives.then_some("archive")
                                        } else if filters.no_binary && is_binary(blob.bytes()) {
                                            Some("binary blob")
                                        } else {
                                            None
                                        };
                                        if let Some(kind) = skip_kind {
                                            debug!("Skipping {kind}: {}", path.display());
                                            return Ok(());
                                        }
                                    }
                                    let precomputed_gate = if can_fast_skip_fs {
                                        let path_str = path.to_string_lossy();
                                        let betterleaks_prefiltered = rules_db
                                            .is_path_prefiltered(&path_str)
                                            .unwrap_or(false);
                                        let has_non_bl = if args.include_hidden_findings {
                                            rules_db.has_non_betterleaks_rules()
                                        } else {
                                            rules_db.has_non_betterleaks_visible_rules()
                                        };
                                        if betterleaks_prefiltered && !has_non_bl {
                                            return Ok(());
                                        }
                                        let rule_allowed = |rule_id: usize| {
                                            let is_betterleaks =
                                                rules_db.is_betterleaks_rule(rule_id);
                                            if betterleaks_prefiltered && is_betterleaks {
                                                return false;
                                            }
                                            if rules_db.rule_has_path_regex(rule_id) {
                                                return rules_db
                                                    .rule_matches_path(rule_id, &path_str);
                                            }
                                            true
                                        };
                                        let scan_gate = select_scan_gate(
                                            rules_db,
                                            args.include_hidden_findings,
                                            betterleaks_prefiltered,
                                        );
                                        let (regions, encoding_blocks) =
                                            scan_gate.scan_regions(blob.bytes(), rule_allowed);
                                        if regions.is_empty() {
                                            let may_have_b64 = !args.no_base64
                                                && !enum_cfg.resources.exceeds(
                                                    blob.len(),
                                                    crate::matcher::BASE64_SCAN_LIMIT,
                                                )
                                                && encoding_blocks.may_have_base64(blob.len());
                                            let has_b64 = may_have_b64
                                                && has_base64_gate_candidate(
                                                    scan_gate,
                                                    blob.bytes(),
                                                    &encoding_blocks,
                                                    enum_cfg.resources,
                                                    &rule_allowed,
                                                    b64_bufs,
                                                    0,
                                                );
                                            if !has_b64 {
                                                processor
                                                    .matcher
                                                    .record_clean_blob(blob.len() as u64);
                                                return Ok(());
                                            }
                                        }
                                        Some((regions, encoding_blocks))
                                    } else {
                                        None
                                    };
                                    let origin = OriginSet::new(Origin::from_file(path), vec![]);
                                    process_loaded_entry(
                                        processor,
                                        origin,
                                        blob,
                                        None,
                                        None,
                                        LoadedBlobContext::default(),
                                        precomputed_gate,
                                        args,
                                        &enum_cfg.selection_roots,
                                        &enum_cfg.selection_base,
                                        &send_ds,
                                        &had_errors,
                                    )?;
                                    return Ok(());
                                }
                            }
                            drop(file);
                        }

                        // Fallback for archives, PDFs, SQLite, .pyc, .hprof, and files > 2 MiB.
                        if let Some(cutoff) = modified_after
                            && let Ok(md) = std::fs::metadata(&path)
                            && let Ok(mtime) = md.modified()
                            && mtime <= cutoff
                        {
                            return Ok(());
                        }
                        let file_result = FileResult {
                            path,
                            num_bytes: 0,
                            extract_archives: enum_cfg.extract_archives,
                            extraction_depth: enum_cfg.extraction_depth,
                            resources: enum_cfg.resources,
                        };
                        let blob_iter = match file_result.into_blob_iter(
                            enum_cfg.max_blob_size,
                            selected,
                            mode,
                        ) {
                            Ok(Some(iter)) => iter,
                            Ok(None) => return Ok(()),
                            Err(e) => {
                                had_errors.store(true, Ordering::Relaxed);
                                error!("Error enumerating input: {e:#}");
                                return Ok(());
                            }
                        };
                        let send_ds_inner = send_ds.clone();
                        let had_errors_inner = Arc::clone(&had_errors);
                        blob_iter.try_for_each_seq(|entry| {
                            let (origin, blob, archive_member, context) = match entry {
                                Ok(entry) => entry,
                                Err(e) => {
                                    had_errors_inner.store(true, Ordering::Relaxed);
                                    error!("Error loading input: {e:#}");
                                    return Ok(());
                                }
                            };
                            process_loaded_entry(
                                processor,
                                origin,
                                blob,
                                None,
                                archive_member,
                                context,
                                None,
                                args,
                                &enum_cfg.selection_roots,
                                &enum_cfg.selection_base,
                                &send_ds_inner,
                                &had_errors_inner,
                            )
                            .map(|_| ())
                        })
                    };

                    for job in rx {
                        match job {
                            DirWalkJob::File(path, is_explicit_root) => {
                                scan_file(
                                    &mut processor,
                                    &mut buf,
                                    &mut b64_bufs,
                                    path,
                                    is_explicit_root,
                                )?;
                            }
                            DirWalkJob::FileBatch(batch) => {
                                for path in batch {
                                    scan_file(
                                        &mut processor,
                                        &mut buf,
                                        &mut b64_bufs,
                                        path,
                                        false,
                                    )?;
                                }
                            }
                            DirWalkJob::Packs(paths) => loop {
                                let Some((_, path)) = paths.lock().unwrap().pop() else {
                                    break;
                                };
                                scan_file(&mut processor, &mut buf, &mut b64_bufs, path, false)?;
                            },
                            DirWalkJob::Walk(dir, inherited_skip_objects, send) => {
                                let entries = match std::fs::read_dir(&dir) {
                                    Ok(rd) => rd,
                                    Err(e) => {
                                        debug!("Skipping {}: {e}", dir.display());
                                        continue;
                                    }
                                };
                                subdirs.clear();
                                files.clear();
                                pack_files.clear();
                                let is_packs_dir = dir.ends_with("objects/pack");
                                let mut maybe_git = false;

                                for entry in entries {
                                    let entry = match entry {
                                        Ok(e) => e,
                                        Err(e) => {
                                            debug!("Skipping entry in {}: {e}", dir.display());
                                            continue;
                                        }
                                    };
                                    let kind = match entry.file_type() {
                                        Ok(k) => k,
                                        Err(e) => {
                                            debug!("Skipping entry in {}: {e}", dir.display());
                                            continue;
                                        }
                                    };
                                    if !kind.is_dir() && !kind.is_file() {
                                        continue;
                                    }
                                    let name = entry.file_name();
                                    if enum_cfg.enumerate_git_history
                                        && (name == ".git" || name == "HEAD")
                                    {
                                        maybe_git = true;
                                    }
                                    let path = entry.path();
                                    if is_excluded(&path) {
                                        continue;
                                    }
                                    if kind.is_dir() {
                                        subdirs.push(path);
                                    } else {
                                        let mut file_len = None;
                                        if let Some(cutoff) = modified_after {
                                            let md = match entry.metadata() {
                                                Ok(md) => md,
                                                Err(e) => {
                                                    debug!("Skipping {}: {e}", path.display());
                                                    continue;
                                                }
                                            };
                                            if let Ok(mtime) = md.modified()
                                                && mtime <= cutoff
                                            {
                                                debug!(
                                                    "Skipping {}: modified at or before --modified-after cutoff",
                                                    path.display()
                                                );
                                                continue;
                                            }
                                            if enum_cfg
                                                .max_blob_size
                                                .is_some_and(|max| md.len() > max)
                                            {
                                                debug!(
                                                    "Skipping {}: size {} too big",
                                                    path.display(),
                                                    md.len()
                                                );
                                                continue;
                                            }
                                            file_len = Some(md.len());
                                        }
                                        if is_packs_dir {
                                            let len = file_len.unwrap_or_else(|| {
                                                entry.metadata().map_or(0, |m| m.len())
                                            });
                                            pack_files.push((len, path));
                                        } else {
                                            files.push(path);
                                        }
                                    }
                                }

                                let mut skip_objects = inherited_skip_objects;
                                if enum_cfg.enumerate_git_history && maybe_git {
                                    match open_git_repo_with_options(&dir, true) {
                                        Ok(Some(repo)) => {
                                            let objs =
                                                repo.objects.store_ref().path().to_path_buf();
                                            enum_cfg.queue_full_git_repo(dir.clone(), repo, None);
                                            skip_objects = Some(Arc::new(objs));
                                        }
                                        Ok(None) => {}
                                        Err(e) => {
                                            had_errors.store(true, Ordering::Relaxed);
                                            error!("Error enumerating input: {e:#}");
                                        }
                                    }
                                }

                                for sub in subdirs.drain(..) {
                                    if let Some(ref objs) = skip_objects
                                        && sub == **objs
                                    {
                                        continue;
                                    }
                                    let child_skip = skip_objects.as_ref().and_then(|objs| {
                                        objs.starts_with(&sub).then(|| Arc::clone(objs))
                                    });
                                    let _ = send.send(DirWalkJob::Walk(
                                        sub,
                                        child_skip,
                                        send.clone(),
                                    ));
                                }

                                if !pack_files.is_empty() {
                                    kingfisher_core::sort_stable_by_key(&mut pack_files, |(len, _)| *len);
                                    let readers = pack_files.len().min(3);
                                    let pending = Arc::new(Mutex::new(std::mem::take(&mut pack_files)));
                                    for _ in 0..readers {
                                        let _ = send.send(DirWalkJob::Packs(Arc::clone(&pending)));
                                    }
                                }

                                while files.len() > DIR_FILE_BATCH_SIZE {
                                    let split_at = files.len() - DIR_FILE_BATCH_SIZE;
                                    let batch = files.split_off(split_at);
                                    let _ = send.send(DirWalkJob::FileBatch(batch));
                                }

                                for path in files.drain(..) {
                                    scan_file(
                                        &mut processor,
                                        &mut buf,
                                        &mut b64_bufs,
                                        path,
                                        false,
                                    )?;
                                }
                            }
                        }
                    }
                    Ok(())
                },
            )?);
        }
        for handle in handles {
            handle.join().map_err(|_| anyhow!("filesystem scan worker panicked"))??;
        }
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
fn process_loaded_entry(
    processor: &mut BlobProcessor<'_>,
    origin: OriginSet,
    blob: Blob<'_>,
    blob_id_override: Option<&BlobId>,
    archive_member: Option<String>,
    context: LoadedBlobContext,
    mut precomputed_gate: Option<(
        Vec<(usize, kingfisher_rules::gate::Search)>,
        kingfisher_rules::gate::EncodingBlocks,
    )>,
    args: &scan::ScanArgs,
    selection_roots: &[PathBuf],
    selection_base: &Path,
    send_ds: &crossbeam_channel::Sender<findings_store::FindingsStoreMessage>,
    had_errors: &AtomicBool,
) -> Result<bool> {
    let mut had_any_match_or_error = false;
    let LoadedBlobContext { pages, control, timeout_reported } = context;
    let is_pdf = !pages.is_empty();
    let page_origin = is_pdf.then(|| origin.clone());
    let page_selection = if is_pdf {
        archive_member.clone().or_else(|| {
            let source = origin.first();
            let path = source.blob_path()?;
            let path = if matches!(source, Origin::File(_)) {
                std::path::absolute(path).ok()?
            } else {
                path.to_path_buf()
            };
            Some(path.to_string_lossy().into_owned())
        })
    } else {
        None
    };
    let pages = pages.into_iter().map(|(name, bytes)| {
        (
            false,
            pdf_page_origin(page_origin.as_ref().unwrap(), &name),
            Blob::from_bytes(bytes),
            page_selection.clone(),
        )
    });
    let mut raw_matches = HashMap::<[u8; 32], usize>::new();
    // Progress counts occurrences, including duplicate pages, independently
    // of storage suppression. Duplicate blobs must never consume the latter.
    let mut raw_observations = HashMap::<[u8; 32], usize>::new();
    for (is_raw, mut origin, blob, archive_member) in
        std::iter::once((true, origin, blob, archive_member)).chain(pages)
    {
        if let Err(error) = check_pdf_control(&control, timeout_reported.as_deref()) {
            had_errors.store(true, Ordering::Relaxed);
            if error.to_string() != "__timeout_silenced__" {
                error!("Error loading PDF content: {error:#}");
            }
            break;
        }
        if !args.content_filtering_args.path_selection.is_empty() {
            let selection = &args.content_filtering_args.path_selection;
            let selected = origin
                .iter()
                .filter(|source| {
                    if let Some(member) = &archive_member {
                        if Path::new(member).is_absolute() && matches!(source, Origin::File(_)) {
                            return matches_selected_file(
                                selection,
                                Path::new(member),
                                selection_roots,
                                selection_base,
                            );
                        }
                        return selection.matches(member);
                    }
                    match source {
                        Origin::File(file) => matches_selected_file(
                            selection,
                            &file.path,
                            selection_roots,
                            selection_base,
                        ),
                        _ => selection.matches(
                            &source
                                .blob_path()
                                .map(|path| path.to_string_lossy())
                                .unwrap_or_default(),
                        ),
                    }
                })
                .cloned();
            let Some(selected) = OriginSet::try_from_iter(selected) else { continue };
            origin = selected;
        }
        let filters = &args.content_filtering_args;
        if filters.no_extract_archives || filters.no_binary {
            // Recognize archives by extension or ZIP magic across input modes.
            // Only non-archive inputs are subject to --no-binary.
            let path = origin.first().blob_path();
            let is_archive = path.is_some_and(|path| is_compressed_content(path, blob.bytes()));
            let skip_kind = if is_archive {
                filters.no_extract_archives.then_some("archive")
            } else if filters.no_binary && is_binary(blob.bytes()) {
                Some("binary blob")
            } else {
                None
            };
            if let Some(kind) = skip_kind {
                let path = path
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| blob.temp_id().to_string());
                debug!("Skipping {kind}: {path}");
                continue;
            }
        }
        let effective_gate = if is_raw { precomputed_gate.take() } else { None };
        let effective_override = if is_raw { blob_id_override } else { None };
        match processor.run_with_gate(
            origin,
            &blob,
            effective_override,
            // Raw PDF matches are also needed for representation-level
            // suppression when an identical blob was scanned elsewhere.
            args.no_dedup || is_pdf && is_raw,
            args.redact,
            args.no_base64,
            args.turbo,
            effective_gate,
        ) {
            Ok(None) => {
                // nothing to record
            }
            Ok(Some(ProcessedBlob {
                message: (origin_set, blob_metadata, mut vec_of_matches),
                duplicate,
                duplicate_observations,
            })) => {
                had_any_match_or_error = true;
                if duplicate {
                    crate::scan_progress::found(
                        duplicate_observations.into_iter().filter_map(|(visible, key)| {
                            (!is_pdf || !visible || keep_pdf_match(&mut raw_observations, key))
                                .then_some(visible)
                        }),
                        origin_set.len() as u64,
                    );
                    continue;
                }
                // Count progress before storage suppression, with its own PDF
                // counts so duplicate pages cannot affect report contents.
                if crate::scan_progress::enabled() {
                    crate::scan_progress::found(
                        vec_of_matches.iter().filter_map(|(_, finding)| {
                            (!is_pdf
                                || is_raw
                                || !finding.visible
                                || keep_pdf_match(&mut raw_observations, pdf_match_key(finding)))
                            .then_some(finding.visible)
                        }),
                        origin_set.len() as u64,
                    );
                }
                if is_pdf {
                    if is_raw {
                        for (_, finding) in &vec_of_matches {
                            if finding.visible {
                                *raw_matches.entry(pdf_match_key(finding)).or_default() += 1;
                            }
                        }
                        if crate::scan_progress::enabled() {
                            raw_observations.clone_from(&raw_matches);
                        }
                    } else {
                        vec_of_matches.retain(|(_, finding)| {
                            !finding.visible
                                || keep_pdf_match(&mut raw_matches, pdf_match_key(finding))
                        });
                    }
                }
                let origin_set = Arc::new(origin_set);
                let blob_metadata = Arc::new(blob_metadata);

                for (_, single_match) in vec_of_matches {
                    send_ds.send((origin_set.clone(), blob_metadata.clone(), single_match))?;
                }
            }
            Err(e) => {
                had_any_match_or_error = true;
                had_errors.store(true, Ordering::Relaxed);
                debug!("Error scanning input: {e:#}");
            }
        }
    }
    Ok(had_any_match_or_error)
}

fn planned_paths_hash(
    paths: &[bstr::BString],
    extra: &[(u32, u32)],
    planned: &git_packed::PlannedBlob,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = kingfisher_core::fx_hash::FxHasher::default();
    if planned.extra_len == 0 {
        if planned.path != git_packed::NO_INDEX {
            paths[planned.path as usize].as_slice().hash(&mut hasher);
        }
        return hasher.finish();
    }
    let mut unique: smallvec::SmallVec<[&[u8]; 4]> = smallvec::SmallVec::new();
    if planned.path != git_packed::NO_INDEX {
        unique.push(paths[planned.path as usize].as_slice());
    }
    let start = planned.extra_start as usize;
    let end = start + planned.extra_len as usize;
    for &(_, p_idx) in &extra[start..end] {
        unique.push(paths[p_idx as usize].as_slice());
    }
    kingfisher_core::sort_stable(&mut unique);
    unique.dedup();
    for p in unique {
        p.hash(&mut hasher);
        0xffu8.hash(&mut hasher);
    }
    hasher.finish()
}

#[allow(clippy::too_many_arguments)]
fn scan_full_git_repository<'a>(
    repo_path: PathBuf,
    t_start: Instant,
    deadline: Option<Instant>,
    prepared: Result<git_history::PreparedGitWalk>,
    args: &scan::ScanArgs,
    enum_cfg: &EnumeratorConfig<'_>,
    rules_db: &'a RulesDatabase,
    make_blob_processor: &(dyn Fn() -> BlobProcessor<'a> + Sync),
    send_ds: &crossbeam_channel::Sender<findings_store::FindingsStoreMessage>,
    had_errors: &AtomicBool,
    track_clean_blobs: bool,
    clean_git_blobs: &mut kingfisher_core::fx_hash::FxHashMap<(gix::ObjectId, u64), u64>,
    audit_commit_count: Option<&mut Option<u64>>,
) -> Result<()> {
    debug!("Found Git repository at {}", repo_path.display());
    let timeout_reported = Arc::new(AtomicBool::new(false));
    let path_selection = &enum_cfg.path_selection;
    let extract_archives = enum_cfg.extract_archives;
    let select_fn = |p: &str| {
        path_selection.matches(p) || (extract_archives && is_compressed_file(Path::new(p)))
    };
    let select_opt: Option<&(dyn Fn(&str) -> bool + Sync)> =
        (!path_selection.is_empty()).then_some(&select_fn as &(dyn Fn(&str) -> bool + Sync));
    let allow_pathless_blobs = path_selection.is_empty() || path_selection.matches("");

    let (shared_repo, plan) = git_history::finish_plan(
        &repo_path,
        prepared?,
        args.num_jobs,
        enum_cfg.exclude_globset.as_deref(),
        select_opt,
        allow_pathless_blobs,
        deadline,
    )?;

    if let Some(slot) = audit_commit_count
        && slot.is_none()
    {
        *slot = plan.reachable_commit_count;
    }

    debug!(
        "Planned Git repo at {} ({} commits, {} unique blobs, {} paths) in {:.2}s",
        repo_path.display(),
        plan.commits.len(),
        plan.blobs.len(),
        plan.paths.len(),
        t_start.elapsed().as_secs_f64()
    );

    if plan.blobs.is_empty() {
        return Ok(());
    }

    let max_blob_size = enum_cfg.max_blob_size;
    let extraction_depth = enum_cfg.extraction_depth;
    let resources = enum_cfg.resources;
    let collect_git_metadata = enum_cfg.collect_git_metadata;
    let path_only_fast_skip =
        !rules_db.has_path_only_rules() && args.content_filtering_args.path_selection.is_empty();

    // Skip blobs already proven clean by an earlier repository (e.g., linked
    // worktrees sharing the same pack files) with the exact same path set and
    // scan configuration before inflating a single byte from disk.
    let mut plan = plan;
    if !clean_git_blobs.is_empty() {
        let mut skip_processor: Option<BlobProcessor<'_>> = None;
        let paths = &plan.paths;
        let extra = &plan.extra_appearances;
        plan.blobs.retain(|planned| {
            let key = (planned.id, planned_paths_hash(paths, extra, planned));
            let Some(&clean_len) = clean_git_blobs.get(&key) else {
                return true;
            };
            skip_processor
                .get_or_insert_with(make_blob_processor)
                .matcher
                .record_clean_blob(clean_len);
            false
        });
    }

    if plan.blobs.is_empty() {
        return Ok(());
    }

    let repo_path_arc = Arc::new(repo_path);
    let path_is_archive: Vec<bool> = plan
        .paths
        .iter()
        .map(|p| is_compressed_file(Path::new(p.to_str_lossy().as_ref())))
        .collect();
    let has_betterleaks_prefilter = rules_db.betterleaks_prefilter().is_some();
    let path_betterleaks_prefiltered: Vec<bool> = if has_betterleaks_prefilter {
        par_map_slice(&plan.paths, args.num_jobs, |p| {
            rules_db.is_path_prefiltered(&p.to_str_lossy()).unwrap_or(false)
        })
    } else {
        Vec::new()
    };
    let unknown_file_prefiltered = if has_betterleaks_prefilter {
        rules_db.is_path_prefiltered("unknown_file").unwrap_or(false)
    } else {
        false
    };
    let commit_cache: Vec<OnceLock<Arc<CommitMetadata>>> =
        (0..plan.commits.len()).map(|_| OnceLock::new()).collect();
    let scheduler = git_packed::Scheduler::new(enum_cfg.max_blob_size, &plan.sources);
    let batches = git_packed::batches(&plan.blobs, &plan.sources, args.num_jobs);
    let newly_clean: Mutex<Vec<((gix::ObjectId, u64), u64)>> = Mutex::new(Vec::new());

    struct WorkerState<'a> {
        repo: GixRepo,
        decoder: git_packed::Decoder,
        processor: BlobProcessor<'a>,
        fallback_buf: Vec<u8>,
        b64_bufs: Vec<Vec<u8>>,
        local_clean: Vec<((gix::ObjectId, u64), u64)>,
    }

    let scan_bytes = |repo: &GixRepo,
                      processor: &mut BlobProcessor<'_>,
                      b64_bufs: &mut Vec<Vec<u8>>,
                      local_clean: &mut Vec<((gix::ObjectId, u64), u64)>,
                      planned: &git_packed::PlannedBlob,
                      bytes: &[u8]|
     -> Result<()> {
        if deadline.is_some_and(|d| StdInstant::now() > d) {
            if timeout_reported.swap(true, Ordering::Relaxed) {
                return Ok(());
            }
            bail!("blob-read timeout (repo: {})", repo_path_arc.display());
        }
        if max_blob_size.is_some_and(|limit| (bytes.len() as u64) > limit) {
            return Ok(());
        }

        let is_pdf = has_pdf_magic(bytes);
        let is_hprof = hprof::has_hprof_magic(bytes);

        if extract_archives && (extraction_depth != Some(0) || is_pdf || is_hprof) {
            let archive_path = plan
                .appearances(planned)
                .find(|&(_, path_idx)| is_pdf || is_hprof || path_is_archive[path_idx as usize])
                .map(|(_, path_idx)| plan.paths[path_idx as usize].to_str_lossy())
                .or_else(|| {
                    if looks_like_zip(bytes) {
                        plan.first_path(planned).map(|p| p.to_str_lossy())
                    } else {
                        None
                    }
                });

            if let Some(archive_path) = archive_path {
                let archive_path = archive_path.into_owned();
                let control = deadline.map_or_else(kingfisher_scanner::ScanControl::default, |d| {
                    kingfisher_scanner::ScanControl::default().with_deadline(d)
                });
                let entries = lazy_expand_entry(
                    archive_path.clone(),
                    bytes.to_vec(),
                    extraction_depth,
                    resources,
                    control,
                );
                let mut archive_had_match = false;
                let mut archive_scanned_bytes = 0u64;
                for (entry_logical, entry_bytes, member, mut pages) in entries {
                    if let Err(err) =
                        check_repo_deadline(deadline, &repo_path_arc, "git content extraction")
                    {
                        if timeout_reported.swap(true, Ordering::Relaxed) {
                            return Ok(());
                        }
                        return Err(err);
                    }
                    pages.timeout_reported = Some(Arc::clone(&timeout_reported));
                    archive_scanned_bytes =
                        archive_scanned_bytes.saturating_add(entry_bytes.len() as u64);
                    let filters = &args.content_filtering_args;
                    let can_lazy_archive_entry = pages.pages.is_empty()
                        && path_only_fast_skip
                        && processor.matcher.path_only_source_attributes()
                        && filters.path_selection.is_empty()
                        && !filters.no_binary
                        && !filters.no_extract_archives;
                    if can_lazy_archive_entry {
                        let is_raw_entry = entry_logical == archive_path;
                        let entry_suffix = (!is_raw_entry)
                            .then(|| archive_entry_suffix(&entry_logical, &archive_path))
                            .flatten();
                        let mut entry_paths: smallvec::SmallVec<
                            [(std::borrow::Cow<'_, str>, bool); 2],
                        > = smallvec::SmallVec::new();
                        let mut seen_path_indices: smallvec::SmallVec<[u32; 2]> =
                            smallvec::SmallVec::new();
                        for (_, path_idx) in plan.appearances(planned) {
                            if path_idx == git_packed::NO_INDEX
                                || seen_path_indices.contains(&path_idx)
                            {
                                continue;
                            }
                            seen_path_indices.push(path_idx);
                            if is_raw_entry {
                                let p = plan.paths[path_idx as usize].to_str_lossy();
                                let prefiltered = has_betterleaks_prefilter
                                    && path_betterleaks_prefiltered[path_idx as usize];
                                entry_paths.push((p, prefiltered));
                            } else {
                                let base = plan.paths[path_idx as usize].to_str_lossy();
                                let logical: std::borrow::Cow<'_, str> = match entry_suffix {
                                    Some(suffix) if base.as_ref() != archive_path => {
                                        std::borrow::Cow::Owned(format!("{base}{suffix}"))
                                    }
                                    _ => std::borrow::Cow::Borrowed(entry_logical.as_str()),
                                };
                                let prefiltered = has_betterleaks_prefilter
                                    && rules_db.is_path_prefiltered(&logical).unwrap_or(false);
                                entry_paths.push((logical, prefiltered));
                            }
                        }
                        let entry_blob = if is_raw_entry {
                            Blob::new(BlobId::from(&planned.id), entry_bytes)
                        } else {
                            Blob::from_bytes(entry_bytes)
                        };
                        let (regions, encoding_blocks) = match precheck_git_paths_gate(
                            rules_db,
                            args,
                            resources,
                            &entry_paths,
                            has_betterleaks_prefilter,
                            unknown_file_prefiltered,
                            entry_blob.bytes(),
                            b64_bufs,
                        ) {
                            GitGatePrecheck::SkipAllPrefiltered => continue,
                            GitGatePrecheck::CleanBlob => {
                                processor.matcher.record_clean_blob(entry_blob.len() as u64);
                                continue;
                            }
                            GitGatePrecheck::Candidate(regions, encoding_blocks) => {
                                (regions, encoding_blocks)
                            }
                        };
                        let processed = processor.run_with_gate_lazy_origin(
                            &entry_paths,
                            || {
                                if is_raw_entry {
                                    git_history::build_origin_set(
                                        &repo_path_arc,
                                        &plan,
                                        &commit_cache,
                                        planned,
                                        repo,
                                        collect_git_metadata,
                                    )
                                } else {
                                    git_history::build_archive_entry_origin_set(
                                        &repo_path_arc,
                                        &plan,
                                        &commit_cache,
                                        planned,
                                        repo,
                                        collect_git_metadata,
                                        entry_suffix,
                                        &entry_logical,
                                    )
                                }
                            },
                            &entry_blob,
                            None,
                            args.no_dedup,
                            args.redact,
                            args.no_base64,
                            args.turbo,
                            Some((regions, encoding_blocks)),
                        );
                        if dispatch_processed_blob(
                            processed,
                            send_ds,
                            had_errors,
                            "Error scanning archive entry",
                            true,
                        )? {
                            archive_had_match = true;
                        }
                        continue;
                    }
                    let (origin, blob, selection_path) = if entry_logical == archive_path {
                        let origin = git_history::build_origin_set(
                            &repo_path_arc,
                            &plan,
                            &commit_cache,
                            planned,
                            repo,
                            collect_git_metadata,
                        );
                        (origin, Blob::new(BlobId::from(&planned.id), entry_bytes), None)
                    } else {
                        let entry_suffix = archive_entry_suffix(&entry_logical, &archive_path);
                        let origin = git_history::build_archive_entry_origin_set(
                            &repo_path_arc,
                            &plan,
                            &commit_cache,
                            planned,
                            repo,
                            collect_git_metadata,
                            entry_suffix,
                            &entry_logical,
                        );
                        let selection_path =
                            member.or_else(|| (is_pdf || is_hprof).then(|| archive_path.clone()));
                        (origin, Blob::from_bytes(entry_bytes), selection_path)
                    };
                    if process_loaded_entry(
                        processor,
                        origin,
                        blob,
                        None,
                        selection_path,
                        pages,
                        None,
                        args,
                        &enum_cfg.selection_roots,
                        &enum_cfg.selection_base,
                        send_ds,
                        had_errors,
                    )? {
                        archive_had_match = true;
                    }
                }
                if !archive_had_match
                    && track_clean_blobs
                    && processor.matcher.path_only_source_attributes()
                {
                    let p_hash = planned_paths_hash(&plan.paths, &plan.extra_appearances, planned);
                    local_clean.push(((planned.id, p_hash), archive_scanned_bytes));
                }
                return Ok(());
            }
        }

        let blob = Blob::from_borrowed_with_id(BlobId::from(&planned.id), bytes);
        let filters = &args.content_filtering_args;
        if filters.no_extract_archives || filters.no_binary {
            let first_path = plan.first_path(planned).map(|p| p.to_str_lossy());
            let is_archive = first_path
                .as_deref()
                .is_some_and(|p| is_compressed_content(Path::new(p), blob.bytes()));
            let skip_kind = if is_archive {
                filters.no_extract_archives.then_some("archive")
            } else if filters.no_binary && is_binary(blob.bytes()) {
                Some("binary blob")
            } else {
                None
            };
            if let Some(kind) = skip_kind {
                debug!(
                    "Skipping {kind}: {}",
                    first_path.as_deref().unwrap_or(&planned.id.to_string())
                );
                return Ok(());
            }
        }

        let path_only_attrs = processor.matcher.path_only_source_attributes();
        let can_fast_skip = path_only_fast_skip
            && (path_only_attrs
                || rules_db.has_non_betterleaks_rules()
                || !has_betterleaks_prefilter);
        let apply_prefilter = path_only_attrs && has_betterleaks_prefilter;
        let lazy_origin = path_only_attrs && args.content_filtering_args.path_selection.is_empty();
        let mut blob_paths: smallvec::SmallVec<[(std::borrow::Cow<'_, str>, bool); 2]> =
            smallvec::SmallVec::new();
        if can_fast_skip || lazy_origin {
            let mut seen_path_indices: smallvec::SmallVec<[u32; 2]> = smallvec::SmallVec::new();
            for (_, path_idx) in plan.appearances(planned) {
                if path_idx != git_packed::NO_INDEX && !seen_path_indices.contains(&path_idx) {
                    seen_path_indices.push(path_idx);
                    let prefiltered =
                        apply_prefilter && path_betterleaks_prefiltered[path_idx as usize];
                    blob_paths.push((plan.paths[path_idx as usize].to_str_lossy(), prefiltered));
                }
            }
        }
        let precomputed_gate = if can_fast_skip {
            match precheck_git_paths_gate(
                rules_db,
                args,
                resources,
                &blob_paths,
                apply_prefilter,
                unknown_file_prefiltered,
                blob.bytes(),
                b64_bufs,
            ) {
                GitGatePrecheck::SkipAllPrefiltered => return Ok(()),
                GitGatePrecheck::CleanBlob => {
                    processor.matcher.record_clean_blob(blob.len() as u64);
                    if track_clean_blobs
                        && path_only_attrs
                        && !is_pdf
                        && !is_hprof
                        && !looks_like_zip(bytes)
                    {
                        let p_hash =
                            planned_paths_hash(&plan.paths, &plan.extra_appearances, planned);
                        local_clean.push(((planned.id, p_hash), blob.len() as u64));
                    }
                    return Ok(());
                }
                GitGatePrecheck::Candidate(regions, encoding_blocks) => {
                    Some((regions, encoding_blocks))
                }
            }
        } else {
            None
        };

        let git_blob_id = BlobId::from(&planned.id);
        let blob_len = blob.len() as u64;
        let had_match = if lazy_origin {
            let processed = processor.run_with_gate_lazy_origin(
                &blob_paths,
                || {
                    git_history::build_origin_set(
                        &repo_path_arc,
                        &plan,
                        &commit_cache,
                        planned,
                        repo,
                        collect_git_metadata,
                    )
                },
                &blob,
                Some(&git_blob_id),
                args.no_dedup,
                args.redact,
                args.no_base64,
                args.turbo,
                precomputed_gate,
            );
            dispatch_processed_blob(processed, send_ds, had_errors, "Error scanning input", false)?
        } else {
            let origin = git_history::build_origin_set(
                &repo_path_arc,
                &plan,
                &commit_cache,
                planned,
                repo,
                collect_git_metadata,
            );
            process_loaded_entry(
                processor,
                origin,
                blob,
                Some(&git_blob_id),
                None,
                LoadedBlobContext::default(),
                precomputed_gate,
                args,
                &enum_cfg.selection_roots,
                &enum_cfg.selection_base,
                send_ds,
                had_errors,
            )?
        };
        if !had_match
            && track_clean_blobs
            && processor.matcher.path_only_source_attributes()
            && !is_pdf
            && !is_hprof
            && !looks_like_zip(bytes)
        {
            let p_hash = planned_paths_hash(&plan.paths, &plan.extra_appearances, planned);
            local_clean.push(((planned.id, p_hash), blob_len));
        }
        Ok(())
    };

    git_packed::parallel(
        args.num_jobs,
        batches,
        || {
            let mut repo = shared_repo.to_thread_local();
            repo.objects.unset_pack_cache();
            repo.set_freelist(None);
            WorkerState {
                repo,
                decoder: git_packed::Decoder::new(),
                processor: make_blob_processor(),
                fallback_buf: Vec::new(),
                b64_bufs: Vec::new(),
                local_clean: Vec::new(),
            }
        },
        |state, (pack, blobs)| {
            let batch_res = scheduler.process(
                &mut state.decoder,
                pack.as_deref(),
                blobs,
                |planned, decoded| {
                    let used_fallback = decoded.is_none();
                    let bytes: &[u8] = if let Some(bytes) = decoded {
                        bytes
                    } else {
                        if deadline.is_some_and(|d| StdInstant::now() > d) {
                            if timeout_reported.swap(true, Ordering::Relaxed) {
                                return Ok(());
                            }
                            bail!("blob-read timeout (repo: {})", repo_path_arc.display());
                        }
                        if let Some(limit) = max_blob_size
                            && state.repo.find_header(planned.id)?.size() > limit
                        {
                            debug!("Skipping Git blob larger than the maximum file size blob={} limit={} repo={}", planned.id, limit, repo_path_arc.display());
                            return Ok(());
                        }
                        use gix::prelude::FindExt;
                        state.fallback_buf.clear();
                        let kind =
                            state.repo.objects.find(&planned.id, &mut state.fallback_buf)?.kind;
                        if kind != gix::object::Kind::Blob {
                            bail!("expected Git blob for {}, got {kind:?}", planned.id);
                        }
                        &state.fallback_buf
                    };
                    let res = scan_bytes(
                        &state.repo,
                        &mut state.processor,
                        &mut state.b64_bufs,
                        &mut state.local_clean,
                        planned,
                        bytes,
                    );
                    if used_fallback && state.fallback_buf.capacity() > MAX_SMALL_GIT_DECODE_CAP {
                        state.fallback_buf = Vec::new();
                    }
                    res
                },
            );
            if !state.local_clean.is_empty() {
                newly_clean.lock().unwrap().append(&mut state.local_clean);
            }
            batch_res
        },
    )?;

    if track_clean_blobs {
        for (key, len) in newly_clean.into_inner().unwrap() {
            clean_git_blobs.insert(key, len);
        }
    }

    debug!(
        "Scanned Git repo at {} in {:.2}s",
        repo_path_arc.display(),
        t_start.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Content limits shared by every file a pre-commit runner selects.
#[derive(Clone, Copy)]
struct SelectedFileLimits {
    max_file_size: Option<u64>,
    modified_after: Option<std::time::SystemTime>,
    extract_archives: bool,
    extraction_depth: Option<usize>,
    resources: ResourceLimits,
}

fn enumerate_pre_commit_files(
    root: &Path,
    files: &[PathBuf],
    excludes: Option<&globset::GlobSet>,
    limits: SelectedFileLimits,
    output: &crate::input::Output,
) -> Result<()> {
    let SelectedFileLimits {
        max_file_size,
        modified_after,
        extract_archives,
        extraction_depth,
        resources,
    } = limits;
    inspect_pre_commit_files(root, files, excludes, |relative, metadata| {
        if let Some(cutoff) = modified_after {
            match metadata.modified() {
                Ok(mtime) if mtime <= cutoff => {
                    debug!("Skipping {} due to --modified-after", root.join(relative).display());
                    return Ok(());
                }
                Ok(_) => {}
                Err(e) => {
                    debug!(
                        "Could not read modification time for {}: {e}",
                        root.join(relative).display()
                    );
                }
            }
        }
        if max_file_size.is_some_and(|max| metadata.len() > max) {
            debug!("Skipping {} due to --max-file-size", root.join(relative).display());
            return Ok(());
        }
        output.send(FoundInput::File(FileResult {
            // The runner invokes us from the root. Use its relative path for
            // rule expressions and findings, as Git scans do.
            path: relative.to_owned(),
            num_bytes: metadata.len(),
            extract_archives,
            extraction_depth,
            resources,
        }))?;
        Ok(())
    })
}

pub(super) fn inspect_pre_commit_files(
    root: &Path,
    files: &[PathBuf],
    excludes: Option<&globset::GlobSet>,
    mut visit: impl FnMut(&Path, std::fs::Metadata) -> Result<()>,
) -> Result<()> {
    let canonical_root = root.canonicalize().context("Failed to resolve pre-commit scan root")?;
    for relative in files {
        let path = root.join(relative);
        if excludes.is_some_and(|gs| {
            relative
                .ancestors()
                .take_while(|ancestor| !ancestor.as_os_str().is_empty())
                .any(|ancestor| gs.is_match(ancestor) || gs.is_match(root.join(ancestor)))
        }) {
            debug!("Skipping {} due to --exclude", path.display());
            continue;
        }
        let metadata = path
            .symlink_metadata()
            .with_context(|| format!("Failed to inspect pre-commit file {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            // Git records a symlink as its target path, and a selected target is scanned on its
            // own. Following the link could also read content outside the repository.
            debug!("Skipping symlink {} selected by pre-commit", path.display());
            continue;
        }
        if !metadata.is_file() {
            bail!("Pre-commit file must be a regular file: {}", path.display());
        }
        let canonical_path = path
            .canonicalize()
            .with_context(|| format!("Failed to resolve pre-commit file {}", path.display()))?;
        if !canonical_path.starts_with(&canonical_root) {
            bail!("Pre-commit file is outside the working directory: {}", path.display());
        }
        visit(relative, metadata)?;
    }
    Ok(())
}

/// Maps a slice in parallel across up to `num_jobs` scoped threads when large enough to benefit.
fn par_map_slice<T: Sync, U: Send>(
    items: &[T],
    num_jobs: usize,
    f: impl Fn(&T) -> U + Sync,
) -> Vec<U> {
    let workers = num_jobs.max(1).min(items.len());
    if workers <= 1 || items.len() < 256 {
        return items.iter().map(f).collect();
    }
    let chunk_size = items.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for chunk in items.chunks(chunk_size) {
            let f = &f;
            handles.push(scope.spawn(move || chunk.iter().map(f).collect::<Vec<U>>()));
        }
        let mut out = Vec::with_capacity(items.len());
        for handle in handles {
            out.extend(handle.join().expect("par_map_slice worker panicked"));
        }
        out
    })
}

/// Implements sequential or parallel blob streaming for either a single blob or a list of blobs.
struct FileResultIter<'a> {
    iter_kind: FileResultIterKind,
    _marker: PhantomData<&'a ()>,
}

impl<'a> FileResultIter<'a> {
    fn try_for_each_seq<F>(self, mut f: F) -> Result<()>
    where
        F: FnMut(Result<LoadedBlob<'a>>) -> Result<()>,
    {
        match self.iter_kind {
            FileResultIterKind::Single(maybe_one) => {
                if let Some((origin, blob)) = maybe_one {
                    f(Ok((origin, blob, None, LoadedBlobContext::default())))?;
                }
                Ok(())
            }
            FileResultIterKind::Archive(items) => {
                for item in items {
                    f(Ok(item))?;
                }
                Ok(())
            }
            FileResultIterKind::Stream(items) => {
                for item in items {
                    f(Ok(item))?;
                }
                Ok(())
            }
        }
    }
}

impl<'a> BlobStream<'a> for FileResultIter<'a> {
    fn try_for_each_par<S, I, F>(self, num_threads: usize, init: &I, f: F) -> Result<()>
    where
        I: Fn() -> S + Sync,
        F: Fn(&mut S, Result<LoadedBlob<'a>>) -> Result<()> + Sync,
    {
        match self.iter_kind {
            FileResultIterKind::Single(maybe_one) => {
                if let Some((origin, blob)) = maybe_one {
                    let mut state = init();
                    f(&mut state, Ok((origin, blob, None, LoadedBlobContext::default())))?;
                }
                Ok(())
            }
            FileResultIterKind::Archive(items) => {
                let workers = num_threads.max(1).min(items.len());
                if workers <= 1 {
                    let mut state = init();
                    for item in items {
                        f(&mut state, Ok(item))?;
                    }
                    return Ok(());
                }
                let queue = Mutex::new(items.into_iter());
                let failed = AtomicBool::new(false);
                let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
                std::thread::scope(|scope| {
                    for _ in 0..workers {
                        let queue = &queue;
                        let failed = &failed;
                        let first_err = &first_err;
                        let f = &f;
                        scope.spawn(move || {
                            let mut state = init();
                            while !failed.load(Ordering::Relaxed) {
                                let Some(item) = queue.lock().unwrap().next() else {
                                    break;
                                };
                                if let Err(err) = f(&mut state, Ok(item)) {
                                    failed.store(true, Ordering::Relaxed);
                                    let mut slot = first_err.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(err);
                                    }
                                    break;
                                }
                            }
                        });
                    }
                });
                match first_err.into_inner().unwrap() {
                    Some(err) => Err(err),
                    None => Ok(()),
                }
            }
            // Extraction advances one member at a time across a bounded channel
            // without queueing more extracted members than workers can consume.
            FileResultIterKind::Stream(items) => {
                let workers = num_threads.max(1);
                if workers <= 1 {
                    let mut state = init();
                    for item in items {
                        f(&mut state, Ok(item))?;
                    }
                    return Ok(());
                }
                let (tx, rx) = crossbeam_channel::bounded(workers * 2);
                let failed = AtomicBool::new(false);
                let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
                std::thread::scope(|scope| {
                    for _ in 0..workers {
                        let rx = rx.clone();
                        let failed = &failed;
                        let first_err = &first_err;
                        let f = &f;
                        scope.spawn(move || {
                            let mut state = init();
                            for item in rx {
                                if failed.load(Ordering::Relaxed) {
                                    break;
                                }
                                if let Err(err) = f(&mut state, Ok(item)) {
                                    failed.store(true, Ordering::Relaxed);
                                    let mut slot = first_err.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(err);
                                    }
                                    break;
                                }
                            }
                        });
                    }
                    drop(rx);
                    for item in items {
                        if failed.load(Ordering::Relaxed) || tx.send(item).is_err() {
                            break;
                        }
                    }
                    drop(tx);
                });
                match first_err.into_inner().unwrap() {
                    Some(err) => Err(err),
                    None => Ok(()),
                }
            }
        }
    }
}

/// Peek a file's leading bytes to detect a ZIP container whose name carries no
/// recognized archive extension (e.g. a Terraform `tf.plan`). Callers check the
/// cheap [`is_compressed_file`] extension test first; this reads at most four
/// bytes. A short read or I/O error is treated as "not an archive" so the
/// caller falls back to its normal read path.
fn file_header_looks_like_zip(path: &Path) -> bool {
    use std::io::Read;

    let mut header = [0u8; 4];
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    // A file shorter than the signature cannot be a ZIP, so a partial read is
    // simply "not an archive".
    if file.read_exact(&mut header).is_err() {
        return false;
    }
    looks_like_zip(&header)
}

fn file_looks_like_pdf(path: &Path) -> bool {
    let mut header = [0u8; 5];
    std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut header)).is_ok()
        && has_pdf_magic(&header)
}

fn file_looks_like_hprof(path: &Path) -> bool {
    let mut header = [0u8; 32];
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(n) = file.read(&mut header) else {
        return false;
    };
    hprof::has_hprof_magic(&header[..n])
}

fn read_prefix<'a>(reader: &mut impl Read, header: &'a mut [u8; 5]) -> &'a [u8] {
    let mut len = 0;
    while len < header.len() {
        match reader.read(&mut header[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    &header[..len]
}

const SMALL_FILE_BUFFER_LIMIT: u64 = 16 * 1024;

fn read_small_file(file: &mut (impl Read + Seek), size: usize) -> std::io::Result<Option<Vec<u8>>> {
    // Request one extra byte so an observed growth can go through the general
    // loader while the buffer stays bounded, even when a read stops at the
    // reported size before EOF.
    let mut bytes = vec![0; size + 1];
    let mut filled = 0;
    while filled < bytes.len() {
        match file.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if filled > size {
        file.rewind()?;
        return Ok(None);
    }
    bytes.truncate(filled);
    Ok(Some(bytes))
}

#[derive(Clone, Copy)]
enum FileOpenMode {
    NoFollow,
    #[cfg(windows)]
    ExplicitWindowsPath,
}

fn open_scan_file(path: &Path, mode: FileOpenMode) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    match mode {
        FileOpenMode::NoFollow => {
            // A queued regular file could have been replaced before we opened it.
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
        }
        #[cfg(windows)]
        FileOpenMode::ExplicitWindowsPath => {} // Direct inputs have always used the target.
    }
    options.open(path)
}

impl FileResult {
    #[inline(never)]
    fn into_blob_iter<'a>(
        self,
        max_file_size: Option<u64>,
        selected: bool,
        mode: FileOpenMode,
    ) -> Result<Option<FileResultIter<'a>>> {
        let extraction_enabled = self.extract_archives;
        let max_extraction_depth = self.extraction_depth;
        let resources = self.resources;

        if !selected && !extraction_enabled {
            return Ok(None);
        }
        let archive_by_extension = !selected && is_compressed_file(&self.path);
        let load_error = || format!("Failed to load blob from {}", self.path.display());
        let mut file = match open_scan_file(&self.path, mode) {
            Err(_) if !selected && !archive_by_extension => return Ok(None),
            result => result.with_context(load_error)?,
        };
        let metadata = file.metadata().with_context(load_error)?;
        let mut file_size = metadata.len();
        if !metadata.is_file() || max_file_size.is_some_and(|max| file_size > max) {
            debug!(
                "Skipping {}: not a regular file or size {file_size} too big",
                self.path.display()
            );
            return Ok(None);
        }

        // A path outside the selection only needs a short ZIP probe unless its
        // extension already opts it into archive processing.
        let mut buffered = if (selected || archive_by_extension)
            && (1..=SMALL_FILE_BUFFER_LIMIT).contains(&file_size)
        {
            let buffered =
                read_small_file(&mut file, file_size as usize).with_context(load_error)?;
            if buffered.is_none() {
                file_size = file.metadata().with_context(load_error)?.len();
                if max_file_size.is_some_and(|max| file_size > max) {
                    return Ok(None);
                }
            }
            buffered
        } else {
            None
        };

        // Check magic on raw bytes before Blob normalizes text encodings.
        let mut header = [0; 5];
        let prefix = if !extraction_enabled {
            &[]
        } else if let Some(bytes) = &buffered {
            let len = bytes.len().min(header.len());
            header[..len].copy_from_slice(&bytes[..len]);
            &header[..len]
        } else {
            read_prefix(&mut file, &mut header)
        };
        if !selected && !archive_by_extension && !looks_like_zip(prefix) {
            return Ok(None);
        }

        if extraction_enabled && is_sqlite_file(&self.path) {
            return match extract_sqlite_contents_with_limits_status(&self.path, resources) {
                Ok((tables, _)) if tables.is_empty() => {
                    debug!("No tables found in SQLite database: {}", self.path.display());
                    self.raw_blob_iter(file, prefix, file_size, buffered).map(Some)
                }
                Ok((tables, complete)) => {
                    let mut items: Vec<_> = tables
                        .into_iter()
                        .map(|(logical_name, data)| {
                            let full_path = self.path.join(logical_name);
                            let origin = OriginSet::new(Origin::from_file(full_path), vec![]);
                            (origin, Blob::from_bytes(data), None, LoadedBlobContext::default())
                        })
                        .collect();
                    if !complete {
                        // Partial extraction (skipped/corrupt tables or truncated WAL): also scan
                        // raw file bytes so decoy tables cannot mask secrets in failed tables.
                        let raw_origin =
                            OriginSet::new(Origin::from_file(self.path.clone()), vec![]);
                        items.push((
                            raw_origin,
                            self.raw_blob(file, prefix, file_size, buffered)?,
                            None,
                            LoadedBlobContext::default(),
                        ));
                    }
                    Ok(Some(FileResultIter {
                        iter_kind: FileResultIterKind::Archive(items),
                        _marker: PhantomData,
                    }))
                }
                Err(e) => {
                    debug!("Failed to extract SQLite database {}: {e:#}", self.path.display());
                    self.raw_blob_iter(file, prefix, file_size, buffered).map(Some)
                }
            };
        }
        if extraction_enabled && is_pyc_file(&self.path) {
            return match extract_pyc_strings_with_limits_status(&self.path, resources) {
                Ok((strings, _)) if strings.is_empty() => {
                    debug!("No strings found in .pyc file: {}", self.path.display());
                    self.raw_blob_iter(file, prefix, file_size, buffered).map(Some)
                }
                Ok((strings, true)) => {
                    let origin = OriginSet::new(Origin::from_file(self.path.clone()), vec![]);
                    let blob = Blob::from_bytes(strings);
                    Ok(Some(FileResultIter {
                        iter_kind: FileResultIterKind::Single(Some((origin, blob))),
                        _marker: PhantomData,
                    }))
                }
                Ok((strings, false)) => {
                    // Partial parse or trailing unparsed bytes after the marshal payload: emit
                    // extracted strings and also scan raw bytes so polyglot payloads are not hidden.
                    let origin = OriginSet::new(Origin::from_file(self.path.clone()), vec![]);
                    let raw_origin = OriginSet::new(Origin::from_file(self.path.clone()), vec![]);
                    let items = vec![
                        (origin, Blob::from_bytes(strings), None, LoadedBlobContext::default()),
                        (
                            raw_origin,
                            self.raw_blob(file, prefix, file_size, buffered)?,
                            None,
                            LoadedBlobContext::default(),
                        ),
                    ];
                    Ok(Some(FileResultIter {
                        iter_kind: FileResultIterKind::Archive(items),
                        _marker: PhantomData,
                    }))
                }
                Err(e) => {
                    debug!("Failed to extract .pyc file {}: {e:#}", self.path.display());
                    self.raw_blob_iter(file, prefix, file_size, buffered).map(Some)
                }
            };
        }

        if extraction_enabled && prefix == b"JAVA " {
            let is_hprof = buffered.as_deref().is_none_or(hprof::has_hprof_magic);
            if is_hprof {
                let entries = match &buffered {
                    Some(bytes) => extract_hprof_from_bytes(bytes, resources, &self.path),
                    None => extract_hprof_from_file(&file, resources, &self.path),
                };
                if !entries.is_empty() {
                    let raw = self.raw_blob(file, prefix, file_size, buffered)?;
                    return Ok(Some(hprof_file_iter(&self.path, raw, entries)));
                }
            }
        }

        if has_pdf_magic(prefix) {
            let pages = match &buffered {
                Some(bytes) => extract_pdf_text_from_bytes_with_limits(bytes, resources),
                None => extract_pdf_text_with_limits(&self.path, resources),
            };
            match pages {
                Ok(pages) if !pages.is_empty() => {
                    // Page text augments raw coverage; metadata, links and
                    // attachments need not appear in the extracted text.
                    let origin = OriginSet::new(Origin::from_file(self.path.clone()), vec![]);
                    let items = vec![(
                        origin,
                        self.raw_blob(file, prefix, file_size, buffered)?,
                        None,
                        LoadedBlobContext { pages, ..Default::default() },
                    )];
                    return Ok(Some(FileResultIter {
                        iter_kind: FileResultIterKind::Archive(items),
                        _marker: PhantomData,
                    }));
                }
                Ok(_) => {}
                Err(_) => {
                    debug!(
                        "PDF text extraction failed or exceeded limits; scanning raw bytes path={}",
                        self.path.display()
                    );
                }
            }
        } else if extraction_enabled
            && (archive_by_extension || is_compressed_file(&self.path) || looks_like_zip(prefix))
        {
            match stream_file_archive(
                &mut file,
                &self.path,
                prefix,
                file_size,
                resources,
                &mut buffered,
            ) {
                Ok(Some((archive, shared_budget))) => {
                    return match archive {
                        ScanArchive::Original => {
                            if buffered.is_none() {
                                file.rewind()?;
                            }
                            self.raw_blob_iter(file, &[], file_size, buffered).map(Some)
                        }
                        ScanArchive::Raw(mut data) => {
                            let mut header = [0; 5];
                            let prefix = match &mut data {
                                ScanArchiveData::Bytes(bytes) => {
                                    read_prefix(&mut bytes.as_slice(), &mut header)
                                }
                                ScanArchiveData::Mapped(mapped) => {
                                    read_prefix(&mut &mapped[..], &mut header)
                                }
                                ScanArchiveData::File(file) => read_prefix(file, &mut header),
                            };
                            let hprof = if prefix == b"JAVA " {
                                match &data {
                                    ScanArchiveData::Bytes(bytes) => {
                                        extract_hprof_from_bytes(bytes, resources, &self.path)
                                    }
                                    ScanArchiveData::Mapped(mapped) => {
                                        extract_hprof_from_bytes(mapped, resources, &self.path)
                                    }
                                    ScanArchiveData::File(file) => {
                                        extract_hprof_from_file(file, resources, &self.path)
                                    }
                                }
                            } else {
                                Vec::new()
                            };
                            let raw = match data {
                                ScanArchiveData::Bytes(bytes) => Blob::from_bytes(bytes),
                                ScanArchiveData::File(file) => Blob::from_open_file(file, prefix)?,
                                ScanArchiveData::Mapped(mapped) => Blob::from_memory_map(mapped),
                            };
                            Ok(Some(self.finish_raw_with_hprof(raw, hprof)))
                        }
                        ScanArchive::Members(entries) => {
                            if max_extraction_depth == Some(0) {
                                return Ok(None);
                            }
                            Ok(Some(FileResultIter {
                                iter_kind: FileResultIterKind::Stream(streamed_archive_blobs(
                                    entries,
                                    max_extraction_depth.map(|depth| depth - 1),
                                    resources,
                                    self.path.to_string_lossy().into_owned(),
                                    shared_budget,
                                )),
                                _marker: PhantomData,
                            }))
                        }
                    };
                }
                Ok(None) => {}
                Err(e) => debug!("Streaming archive {} failed: {e:#}", self.path.display()),
            }
            match decompress_file_to_temp_with_limits(&self.path, resources) {
                Ok((content, _temp_dir)) => match content {
                    // Single-file decompression fully in memory.
                    CompressedContent::Raw(data) => {
                        let entries = if hprof::has_hprof_magic(&data) {
                            extract_hprof_from_bytes(&data, resources, &self.path)
                        } else {
                            Vec::new()
                        };
                        return Ok(Some(
                            self.finish_raw_with_hprof(Blob::from_bytes(data), entries),
                        ));
                    }

                    // Single-file decompression streamed to a file.
                    CompressedContent::RawFile(path) => {
                        let entries = match File::open(&path) {
                            Ok(mut file) => {
                                let mut header = [0; 5];
                                if read_prefix(&mut file, &mut header) == b"JAVA " {
                                    extract_hprof_from_file(&file, resources, &self.path)
                                } else {
                                    Vec::new()
                                }
                            }
                            Err(_) => Vec::new(),
                        };
                        return Ok(Some(
                            self.finish_raw_with_hprof(Blob::from_file(&path)?, entries),
                        ));
                    }

                    // Multi‑file archive (in‑memory).
                    CompressedContent::Archive(files) => {
                        if max_extraction_depth == Some(0) {
                            debug!(
                                "Skipping nested archive (max depth reached): {}",
                                self.path.display()
                            );
                            return Ok(None);
                        }
                        let items = recursively_expand_archive_entries(
                            files,
                            max_extraction_depth.map(|depth| depth.saturating_sub(1)),
                            resources,
                            Some(self.path.to_string_lossy().into_owned()),
                        )?
                        .into_iter()
                        .map(|(filename, data, member, pages)| {
                            let origin =
                                OriginSet::new(Origin::from_file(PathBuf::from(filename)), vec![]);
                            (origin, Blob::from_bytes(data), member, pages)
                        })
                        .collect();
                        return Ok(Some(FileResultIter {
                            iter_kind: FileResultIterKind::Archive(items),
                            _marker: PhantomData,
                        }));
                    }

                    // Multi‑file archive (files on disk).
                    CompressedContent::ArchiveFiles(entries) => {
                        if max_extraction_depth == Some(0) {
                            debug!(
                                "Skipping nested archive (max depth reached): {}",
                                self.path.display()
                            );
                            return Ok(None);
                        }
                        // Read each extracted file from disk and create a Blob. Archive entries
                        // that contain another archive are flattened before they reach the
                        // matcher; ordinary entries stay file-backed to avoid an extra copy.
                        let mut items = Vec::new();
                        for (filename, disk_path) in entries {
                            if (file_looks_like_pdf(&disk_path)
                                || file_looks_like_hprof(&disk_path)
                                || max_extraction_depth.is_none_or(|depth| depth > 1)
                                    && (is_compressed_file(Path::new(&filename))
                                        || file_header_looks_like_zip(&disk_path)))
                                && let Ok(data) = std::fs::read(&disk_path)
                            {
                                let nested = recursively_expand_archive_entries(
                                    vec![(filename.clone(), data)],
                                    max_extraction_depth.map(|depth| depth - 1),
                                    resources,
                                    Some(self.path.to_string_lossy().into_owned()),
                                )?;
                                // A successful nested extraction replaces the archive entry
                                // with its contents. Invalid or empty archives are returned as
                                // the original entry by the helper and remain scanable below.
                                if nested.len() != 1
                                    || nested[0].0 != filename
                                    || !nested[0].3.pages.is_empty()
                                {
                                    for (logical, data, member, pages) in nested {
                                        let origin = OriginSet::new(
                                            Origin::from_file(PathBuf::from(logical)),
                                            vec![],
                                        );
                                        items.push((origin, Blob::from_bytes(data), member, pages));
                                    }
                                    continue;
                                }
                            }
                            let blob = match Blob::from_file(&disk_path) {
                                Ok(b) => b,
                                Err(e) => {
                                    debug!(
                                        "Failed to mmap extracted file {}: {}",
                                        disk_path.display(),
                                        e
                                    );
                                    continue; // skip unreadable / unmappable file
                                }
                            };
                            let member = member_path(&filename, &self.path.to_string_lossy());
                            let full_path = PathBuf::from(filename);
                            let nested_origin =
                                OriginSet::new(Origin::from_file(full_path), vec![]);

                            items.push((nested_origin, blob, member, LoadedBlobContext::default()));
                        }
                        return Ok(Some(FileResultIter {
                            iter_kind: FileResultIterKind::Archive(items),
                            _marker: PhantomData,
                        }));
                    }
                },
                Err(e) => {
                    debug!("Failed to decompress {}: {}", self.path.display(), e);
                }
            }
        }
        self.raw_blob_iter(file, prefix, file_size, buffered).map(Some)
    }
}

impl FileResult {
    fn raw_blob_iter(
        &self,
        file: File,
        prefix: &[u8],
        file_size: u64,
        buffered: Option<Vec<u8>>,
    ) -> Result<FileResultIter<'static>> {
        Ok(self.single_blob_iter(self.raw_blob(file, prefix, file_size, buffered)?))
    }

    fn raw_blob(
        &self,
        file: File,
        prefix: &[u8],
        file_size: u64,
        buffered: Option<Vec<u8>>,
    ) -> Result<Blob<'static>> {
        if let Some(bytes) = buffered {
            return Ok(Blob::from_bytes(bytes));
        }
        Blob::from_open_file_with_size(file, prefix, file_size)
            .with_context(|| format!("Failed to load blob from {}", self.path.display()))
    }

    fn single_blob_iter(&self, blob: Blob<'static>) -> FileResultIter<'static> {
        let origin = OriginSet::new(Origin::from_file(self.path.clone()), vec![]);
        FileResultIter {
            iter_kind: FileResultIterKind::Single(Some((origin, blob))),
            _marker: PhantomData,
        }
    }

    fn finish_raw_with_hprof(
        &self,
        raw: Blob<'static>,
        entries: Vec<(String, Vec<u8>)>,
    ) -> FileResultIter<'static> {
        if entries.is_empty() {
            self.single_blob_iter(raw)
        } else {
            hprof_file_iter(&self.path, raw, entries)
        }
    }
}

#[inline(never)]
fn extract_hprof_from_bytes(
    bytes: &[u8],
    resources: ResourceLimits,
    path: &Path,
) -> Vec<(String, Vec<u8>)> {
    hprof_entries(
        &mut |pattern| hprof::extract_hprof(bytes, pattern, resources, &Default::default()),
        &path.display(),
    )
}

#[inline(never)]
fn extract_hprof_from_file(
    file: &File,
    resources: ResourceLimits,
    path: &Path,
) -> Vec<(String, Vec<u8>)> {
    hprof_entries(
        &mut |pattern| hprof::extract_hprof_file(file, pattern, resources, &Default::default()),
        &path.display(),
    )
}

type OwnedArchiveEntry = (String, Vec<u8>);

fn stream_file_archive(
    file: &mut File,
    path: &Path,
    prefix: &[u8],
    file_size: u64,
    resources: ResourceLimits,
    buffered: &mut Option<Vec<u8>>,
) -> Result<Option<(ScanArchive, bool)>> {
    if file_size == 0
        || path.components().enumerate().any(|(index, part)| {
            matches!(part, Component::ParentDir)
                || index > 0 && matches!(part, Component::Prefix(_))
        })
    {
        return Ok(None);
    }
    let extension = path.extension().and_then(|ext| ext.to_str()).map(str::to_ascii_lowercase);
    let extension = extension.as_deref().unwrap_or_default();
    let named_zip = ZIP_BASED_FORMATS.contains(&extension);
    // Keep the legacy extension dispatch when a recognized non-ZIP format
    // happens to have ZIP signature bytes.
    let magic_zip = looks_like_zip(prefix)
        && !matches!(
            extension,
            "tar"
                | "gz"
                | "gzip"
                | "tgz"
                | "bz2"
                | "bzip2"
                | "xz"
                | "zlib"
                | "asar"
                | "hwp"
                | "egg"
        );
    if named_zip || magic_zip {
        let small_sniffed_zip = !named_zip && file_size <= MAX_INMEM_ZIP_ARCHIVE_BYTES as u64;
        let archive = if let Some(bytes) = buffered.take() {
            let bytes = Arc::new(bytes);
            let reader = Cursor::new(SharedArchive(Arc::clone(&bytes)));
            let archive = scan_zip(reader, path, file_size, !named_zip, resources);
            if !matches!(&archive, Ok(ScanArchive::Members(_))) {
                *buffered = Some(Arc::unwrap_or_clone(bytes));
            }
            archive
        } else {
            scan_zip(file.try_clone()?, path, file_size, !named_zip, resources)
        };
        return archive.map(|archive| Some((archive, small_sniffed_zip)));
    }
    scan_tar(file, path, resources).map(|archive| archive.map(|archive| (archive, false)))
}

const HPROF_FIELD_PATTERN_ENV: &str = "KF_HPROF_FIELD_PATTERN";

fn hprof_field_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    PATTERN
        .get_or_init(|| {
            let value = std::env::var(HPROF_FIELD_PATTERN_ENV).ok().filter(|v| !v.is_empty())?;
            regex::RegexBuilder::new(&format!("(?i){value}")).unicode(false).build()
                .inspect_err(|error| {
                    warn!(
                        "Ignoring {HPROF_FIELD_PATTERN_ENV}, which is not a valid regular expression: {error}"
                    );
                })
                .ok()
        })
        .as_ref()
        .unwrap_or_else(hprof::default_field_pattern)
}

type HprofExtractor<'a> = &'a mut dyn FnMut(&Regex) -> Result<Vec<(String, Vec<u8>)>>;

#[inline(never)]
fn hprof_entries(
    extract: HprofExtractor<'_>,
    path: &dyn std::fmt::Display,
) -> Vec<(String, Vec<u8>)> {
    match extract(hprof_field_pattern()) {
        Ok(entries) => entries,
        Err(error) if error.is::<kingfisher_scanner::ScanAborted>() => Vec::new(),
        Err(error) if error.is::<ExtractionLimitExceeded>() => {
            warn!(
                "Heap dump {path} exceeds an extraction limit, only its raw bytes are scanned \
                 (--no-limits lifts the limits): {error:#}"
            );
            Vec::new()
        }
        Err(error) => {
            debug!("Heap dump {path} was not extracted: {error:#}");
            Vec::new()
        }
    }
}

fn hprof_file_iter(
    path: &Path,
    raw: Blob<'static>,
    entries: Vec<(String, Vec<u8>)>,
) -> FileResultIter<'static> {
    let mut items = vec![(
        OriginSet::new(Origin::from_file(path.to_path_buf()), vec![]),
        raw,
        None,
        LoadedBlobContext::default(),
    )];
    // The generated text is a representation of the heap dump. Apply file
    // filters to the original path, just as for extracted PDF pages.
    let selection_path = std::path::absolute(path).ok().map(|p| p.to_string_lossy().into_owned());
    for (extracted, bytes) in entries {
        let logical = PathBuf::from(format!("{}!{extracted}", path.display()));
        items.push((
            OriginSet::new(Origin::from_file(logical), vec![]),
            Blob::from_bytes(bytes),
            selection_path.clone(),
            LoadedBlobContext::default(),
        ));
    }
    FileResultIter { iter_kind: FileResultIterKind::Archive(items), _marker: PhantomData }
}

fn scan_archive_bytes(data: ScanArchiveData) -> std::io::Result<Vec<u8>> {
    match data {
        ScanArchiveData::Bytes(bytes) => Ok(bytes),
        ScanArchiveData::Mapped(mapped) => Ok(mapped.to_vec()),
        ScanArchiveData::File(mut file) => {
            file.rewind()?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok(bytes)
        }
    }
}

type StreamedArchiveBlobs = Box<dyn Iterator<Item = LoadedBlob<'static>> + Send>;

fn streamed_archive_blobs(
    entries: Box<dyn Iterator<Item = ScanArchiveMember> + Send>,
    depth: Option<usize>,
    resources: ResourceLimits,
    parent: String,
    shared_budget: bool,
) -> StreamedArchiveBlobs {
    let load = |(name, bytes, member, pages): ExpandedArchiveEntry| {
        let origin = OriginSet::new(Origin::from_file(PathBuf::from(name)), vec![]);
        (origin, Blob::from_bytes(bytes), member, pages)
    };
    if shared_budget {
        let entries = entries.filter_map(|entry| match scan_archive_bytes(entry.data) {
            Ok(bytes) => Some((entry.name, bytes)),
            Err(e) => {
                debug!("Failed to load archive member {}: {e}", entry.name);
                None
            }
        });
        return Box::new(
            lazy_expand_entries(Box::new(entries), depth, resources, Some(parent)).map(load),
        );
    }

    Box::new(entries.flat_map(
        move |ScanArchiveMember { name, mut data }| -> StreamedArchiveBlobs {
            let mut header = [0; 5];
            let prefix = match &mut data {
                ScanArchiveData::Bytes(bytes) => read_prefix(&mut bytes.as_slice(), &mut header),
                ScanArchiveData::Mapped(mapped) => read_prefix(&mut &mapped[..], &mut header),
                ScanArchiveData::File(file) => read_prefix(file, &mut header),
            };
            if has_pdf_magic(prefix)
                || depth != Some(0)
                    && (is_compressed_file(Path::new(&name)) || looks_like_zip(prefix))
            {
                match scan_archive_bytes(data) {
                    Ok(bytes) => {
                        return Box::new(
                            lazy_expand_entries(
                                Box::new(std::iter::once((name, bytes))),
                                depth,
                                resources,
                                Some(parent.clone()),
                            )
                            .map(load),
                        );
                    }
                    Err(e) => {
                        debug!("Failed to load archive member {name}: {e}");
                        return Box::new(std::iter::empty());
                    }
                }
            }
            let hprof = if prefix == b"JAVA " {
                hprof_entries(
                    &mut |pattern| match &data {
                        ScanArchiveData::Bytes(bytes) => {
                            hprof::extract_hprof(bytes, pattern, resources, &Default::default())
                        }
                        ScanArchiveData::Mapped(mapped) => {
                            hprof::extract_hprof(mapped, pattern, resources, &Default::default())
                        }
                        ScanArchiveData::File(file) => {
                            hprof::extract_hprof_file(file, pattern, resources, &Default::default())
                        }
                    },
                    &name,
                )
            } else {
                Vec::new()
            };
            let blob = match data {
                ScanArchiveData::Bytes(bytes) => Ok(Blob::from_bytes(bytes)),
                ScanArchiveData::File(file) => Blob::from_open_file(file, prefix),
                ScanArchiveData::Mapped(mapped) => Ok(Blob::from_memory_map(mapped)),
            };
            match blob {
                Ok(blob) => {
                    let member = member_path(&name, &parent);
                    let origin = OriginSet::new(Origin::from_file(PathBuf::from(&name)), vec![]);
                    let mut items = vec![(origin, blob, member, LoadedBlobContext::default())];
                    for (extracted, bytes) in hprof {
                        let logical = format!("{name}!{extracted}");
                        let member = member_path(&name, &parent);
                        let origin =
                            OriginSet::new(Origin::from_file(PathBuf::from(logical)), vec![]);
                        items.push((
                            origin,
                            Blob::from_bytes(bytes),
                            member,
                            LoadedBlobContext::default(),
                        ));
                    }
                    Box::new(items.into_iter())
                }
                Err(e) => {
                    debug!("Failed to load archive member {name}: {e}");
                    Box::new(std::iter::empty())
                }
            }
        },
    ))
}

// Bound the bytes retained while expanding one archive tree. The individual extractors enforce
// their own per-entry limits; this cap also covers the final fan-out from each archive layer.
const MAX_RECURSIVE_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

struct SharedArchive(Arc<Vec<u8>>);
impl AsRef<[u8]> for SharedArchive {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

type ArchiveEntries = Box<dyn Iterator<Item = OwnedArchiveEntry> + Send>;
type ProvenancedArchiveEntry = (String, Vec<u8>, Option<String>);
type ProvenancedArchiveEntries = Box<dyn Iterator<Item = ProvenancedArchiveEntry> + Send>;
type ExpandedArchiveEntry = (String, Vec<u8>, Option<String>, LoadedBlobContext);
type ExpandedArchiveEntries = Box<dyn Iterator<Item = ExpandedArchiveEntry> + Send>;

fn member_path(logical: &str, parent: &str) -> Option<String> {
    logical
        .strip_prefix(parent)?
        .strip_prefix('!')
        .map(|member| member.trim_start_matches('/').to_owned())
}

fn lazy_expand_entries(
    entries: ArchiveEntries,
    remaining_depth: Option<usize>,
    resources: ResourceLimits,
    parent: Option<String>,
) -> ExpandedArchiveEntries {
    expand_entries(entries, remaining_depth, resources, true, parent, Default::default())
}

fn expand_entries(
    entries: ArchiveEntries,
    remaining_depth: Option<usize>,
    resources: ResourceLimits,
    apply_budget: bool,
    parent: Option<String>,
    control: kingfisher_scanner::ScanControl,
) -> ExpandedArchiveEntries {
    expand_entries_with_pdf_budget(
        entries,
        remaining_depth,
        resources,
        apply_budget,
        parent,
        control,
        MAX_RECURSIVE_ARCHIVE_BYTES as usize,
    )
}

// The explicit PDF budget also lets regression tests exercise the >half-budget
// boundary through a real archive without allocating a 129 MiB fixture.
fn expand_entries_with_pdf_budget(
    entries: ArchiveEntries,
    remaining_depth: Option<usize>,
    resources: ResourceLimits,
    apply_budget: bool,
    parent: Option<String>,
    control: kingfisher_scanner::ScanControl,
    pdf_budget: usize,
) -> ExpandedArchiveEntries {
    let entries = expand_entries_with(
        entries,
        remaining_depth,
        resources,
        apply_budget,
        parent,
        move |logical, shared| {
            if looks_like_zip(&shared) && shared.len() <= MAX_INMEM_ZIP_ARCHIVE_BYTES {
                crate::decompress::zip_entries(
                    std::io::Cursor::new(SharedArchive(shared)),
                    logical.to_string(),
                    resources,
                )
                .map(|entries| Box::new(entries) as ArchiveEntries)
            } else {
                extract_archive_bytes(logical, &shared, resources)
            }
        },
    );
    // PDF and HPROF are leaf content transforms, not another archive level. Extract them
    // even when the surrounding archive has reached its configured depth.
    let mut entries = entries;
    let mut pending: VecDeque<ExpandedArchiveEntry> = VecDeque::new();
    let mut total = 0usize;
    Box::new(std::iter::from_fn(move || {
        if let Some(item) = pending.pop_front() {
            return Some(item);
        }
        let (logical, mut data, member) = entries.next()?;
        let remaining = pdf_budget.saturating_sub(total);
        let archive_entry = apply_budget || member.is_some();
        // Include extracted text in the same archive-tree budget as later
        // siblings. A failed, unexpanded Git input still keeps its raw bytes.
        if archive_entry {
            if resources.reached(total as u64, pdf_budget as u64) {
                return None;
            }
            if resources.exceeds(data.len() as u64, remaining as u64) {
                data.truncate(remaining);
            }
        }
        if has_pdf_magic(&data) {
            let extracted = if archive_entry {
                extract_archive_pdf_pages(&data, remaining, resources, &control)
            } else if resources.unlimited {
                extract_pdf_text_from_bytes_with_control(&data, resources, &control)
            } else {
                // A standalone Git PDF is not an archive tree. As for a file
                // on disk, its input and page-output caps are independent.
                extract_pdf_text_from_bytes_with_budget(&data, pdf_budget, &control)
            };
            match extracted {
                Ok(pages) if !pages.is_empty() => {
                    total = total.saturating_add(data.len());
                    for (_, bytes) in &pages {
                        total = total.saturating_add(bytes.len());
                    }
                    return Some((
                        logical,
                        data,
                        member,
                        LoadedBlobContext { pages, control: control.clone(), ..Default::default() },
                    ));
                }
                Ok(_) => {}
                // The Git iterator boundary propagates aborts; do not misreport
                // an expired repository deadline as a malformed PDF.
                Err(error) if error.is::<kingfisher_scanner::ScanAborted>() => {}
                Err(_) => {
                    debug!(
                        "PDF text extraction failed or exceeded limits; scanning raw bytes path={}",
                        logical
                    )
                }
            }
        } else if hprof::has_hprof_magic(&data) {
            let extracted = hprof_entries(
                &mut |pattern| hprof::extract_hprof(&data, pattern, resources, &control),
                &logical,
            );
            total = total.saturating_add(data.len());
            for (name, mut bytes) in extracted {
                if archive_entry {
                    if resources.reached(total as u64, pdf_budget as u64) {
                        break;
                    }
                    let left = pdf_budget.saturating_sub(total);
                    if resources.exceeds(bytes.len() as u64, left as u64) {
                        bytes.truncate(left);
                    }
                }
                total = total.saturating_add(bytes.len());
                let entry_logical = format!("{logical}!{name}");
                pending.push_back((
                    entry_logical,
                    bytes,
                    member.clone(),
                    LoadedBlobContext::default(),
                ));
            }
            return Some((logical, data, member, LoadedBlobContext::default()));
        }
        total = total.saturating_add(data.len());
        Some((logical, data, member, LoadedBlobContext::default()))
    }))
}

fn extract_archive_pdf_pages(
    data: &[u8],
    remaining: usize,
    resources: ResourceLimits,
    control: &kingfisher_scanner::ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    if resources.unlimited {
        return extract_pdf_text_from_bytes_with_control(data, resources, control);
    }
    // The extractor checks its input and decoded-work caps separately. Do not
    // subtract the input before passing that cap, which halves the input limit.
    let pages = extract_pdf_text_from_bytes_with_budget(data, remaining, control)?;
    let mut output_remaining = remaining.saturating_sub(data.len());
    for (_, bytes) in &pages {
        if bytes.len() > output_remaining {
            return Err(kingfisher_scanner::extraction::ExtractionLimitExceeded::Bytes.into());
        }
        output_remaining -= bytes.len();
    }
    Ok(pages)
}

fn expand_entries_with(
    entries: ArchiveEntries,
    remaining_depth: Option<usize>,
    resources: ResourceLimits,
    mut apply_budget: bool,
    parent: Option<String>,
    mut extract: impl FnMut(&str, Arc<Vec<u8>>) -> Result<ArchiveEntries> + Send + 'static,
) -> ProvenancedArchiveEntries {
    // Track only active ancestors: identical sibling archives must still be
    // scanned at each logical path. Cycles are not additional nesting depth.
    let mut ancestors = std::collections::HashSet::new();
    let mut stack = vec![(entries, remaining_depth, None, parent)];
    let mut total = 0u64;
    Box::new(std::iter::from_fn(move || {
        while !apply_budget || !resources.reached(total, MAX_RECURSIVE_ARCHIVE_BYTES) {
            let (entries, depth, _, parent) = stack.last_mut()?;
            let Some((logical, mut data)) = entries.next() else {
                if let Some((_, _, Some(hash), _)) = stack.pop() {
                    ancestors.remove(&hash);
                }
                continue;
            };
            let depth = *depth;
            let member = parent.as_deref().and_then(|parent| member_path(&logical, parent));
            if depth != Some(0) {
                let hash = blake3::hash(&data);
                if !ancestors.contains(&hash) {
                    let shared = Arc::new(data);
                    match extract(&logical, Arc::clone(&shared)) {
                        Ok(mut nested) => {
                            if let Some(first) = nested.next() {
                                apply_budget = true;
                                ancestors.insert(hash);
                                stack.push((
                                    Box::new(std::iter::once(first).chain(nested)),
                                    depth.map(|d| d - 1),
                                    Some(hash),
                                    Some(logical),
                                ));
                                continue;
                            }
                        }
                        Err(error) => debug!("Failed to expand archive {logical}: {error:#}"),
                    }
                    data = Arc::unwrap_or_clone(shared);
                } else {
                    debug!("Archive cycle at {logical}; scanning raw content without expanding");
                }
            }
            let remaining = MAX_RECURSIVE_ARCHIVE_BYTES.saturating_sub(total);
            if apply_budget {
                data.truncate(resources.cap(data.len() as u64, remaining) as usize);
            }
            total = total.saturating_add(data.len() as u64);
            return Some((logical, data, member));
        }
        None
    }))
}

fn lazy_expand_entry(
    logical: String,
    data: Vec<u8>,
    remaining_depth: Option<usize>,
    resources: ResourceLimits,
    control: kingfisher_scanner::ScanControl,
) -> ExpandedArchiveEntries {
    // Failed extraction preserves the entire raw input, as in bounded mode.
    expand_entries(
        Box::new(std::iter::once((logical, data))),
        remaining_depth,
        resources,
        false,
        None,
        control,
    )
}

fn archive_staged_name(logical: &str) -> String {
    // Each archive has a private staging directory. Only the codec suffix needs
    // to survive on disk. Attachment names can exceed filesystem limits or use
    // reserved device names, and are preserved separately for reporting.
    let Some((stem, ext)) =
        logical.rsplit_once('.').filter(|_| is_compressed_file(Path::new(logical)))
    else {
        return "archive".into();
    };
    let tar = stem.rsplit_once('.').is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("tar"));
    let base = if tar { "archive.tar" } else { "archive" };
    format!("{base}.{}", ext.to_lowercase())
}

fn archive_staging_tempdir() -> std::io::Result<tempfile::TempDir> {
    let builder = tempfile::Builder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = builder;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
        builder
    };
    builder.tempdir()
}

fn remap_archive_member(logical: &str, extracted: String) -> String {
    match extracted.split_once('!') {
        Some((_, entry)) => format!("{logical}!{entry}"),
        None => format!("{logical}!{extracted}"),
    }
}

/// Fast magic-byte pre-check for archive extensions with mandatory file headers,
/// avoiding temporary-directory staging on extension-matched plaintext blobs
/// (such as Tcl `.msg` message catalogs).
fn has_expected_archive_magic(path: &Path, data: &[u8]) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return true;
    };
    if ext.eq_ignore_ascii_case("msg") || ext.eq_ignore_ascii_case("hwp") {
        // OLE2 / Compound File Binary header required by `cfb::CompoundFile::open`.
        data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    } else if ext.eq_ignore_ascii_case("gz")
        || ext.eq_ignore_ascii_case("gzip")
        || ext.eq_ignore_ascii_case("tgz")
    {
        data.starts_with(&[0x1F, 0x8B])
    } else if ext.eq_ignore_ascii_case("bz2") || ext.eq_ignore_ascii_case("bzip2") {
        data.starts_with(b"BZ")
    } else if ext.eq_ignore_ascii_case("xz") {
        data.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
    } else if ext.eq_ignore_ascii_case("egg") {
        // EGG extraction returns raw bytes directly; no staging needed.
        false
    } else {
        true
    }
}

/// Extract one archive layer from bytes, returning paths rooted at `logical`.
/// An empty iterator lets the caller scan the original entry as raw content.
fn extract_archive_bytes(
    logical: &str,
    data: &[u8],
    resources: ResourceLimits,
) -> Result<ArchiveEntries> {
    let path = Path::new(logical);
    let is_zip_body = looks_like_zip(data);
    if !is_compressed_file(path) && !is_zip_body {
        return Ok(Box::new(std::iter::empty()));
    }

    let zip_based_ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .filter(|ext| ZIP_BASED_FORMATS.iter().any(|z| z == ext));

    // ZIP blobs are common in git repositories and are already resident in memory. Avoid a
    // staging round-trip unless the archive is too large for the bounded in-memory extractor.
    if zip_based_ext.is_some() || is_zip_body {
        if !is_zip_body {
            return Ok(Box::new(std::iter::empty()));
        }
        if data.len() <= MAX_INMEM_ZIP_ARCHIVE_BYTES {
            return match extract_zip_archive_in_memory_with_limits(data, logical, resources) {
                Ok(entries) => Ok(Box::new(entries.into_iter())),
                Err(e) => {
                    debug!(
                        "in-memory zip extract failed for {logical}: {e:#}; falling back to raw scan"
                    );
                    Ok(Box::new(std::iter::empty()))
                }
            };
        }
        debug!(
            "{logical} is {} bytes (> {} MB cap); falling back to disk streaming extractor",
            data.len(),
            MAX_INMEM_ZIP_ARCHIVE_BYTES / (1024 * 1024)
        );
    }

    if !is_zip_body && !has_expected_archive_magic(path, data) {
        return Ok(Box::new(std::iter::empty()));
    }

    let staged_name = archive_staged_name(logical);
    if !is_zip_body {
        match scan_tar_bytes(data, Path::new(&staged_name), resources) {
            Ok(Some(ScanArchive::Members(mut members))) => {
                let logical = logical.to_owned();
                let mut total = 0u64;
                return Ok(Box::new(std::iter::from_fn(move || {
                    while !resources.reached(total, MAX_RECURSIVE_ARCHIVE_BYTES) {
                        let member = members.next()?;
                        match scan_archive_bytes(member.data) {
                            Ok(mut bytes) => {
                                let remaining = MAX_RECURSIVE_ARCHIVE_BYTES.saturating_sub(total);
                                bytes.truncate(resources.cap(bytes.len() as u64, remaining) as usize);
                                total = total.saturating_add(bytes.len() as u64);
                                return Some((remap_archive_member(&logical, member.name), bytes));
                            }
                            Err(error) => debug!(
                                "Failed to read extracted TAR member {}: {error}",
                                member.name
                            ),
                        }
                    }
                    None
                })));
            }
            Ok(Some(ScanArchive::Raw(raw_data))) => match scan_archive_bytes(raw_data) {
                Ok(mut bytes) => {
                    if resources.exceeds(bytes.len() as u64, MAX_RECURSIVE_ARCHIVE_BYTES) {
                        bytes.truncate(MAX_RECURSIVE_ARCHIVE_BYTES as usize);
                    }
                    return Ok(Box::new(std::iter::once((format!("{logical}!content"), bytes))));
                }
                Err(error) => debug!("Failed to read raw TAR fallback {logical}: {error}"),
            },
            // The staged path preserves plain-TAR raw fallback and !content
            // handling when streaming declines the archive.
            Ok(_) => {}
            Err(error) => debug!("Failed to extract resident TAR {logical}: {error:#}"),
        }
    }

    let entries = extract_staged_archive_bytes(logical, &staged_name, data, resources)?;
    Ok(Box::new(entries.into_iter()))
}

fn extract_staged_archive_bytes(
    logical: &str,
    staged_name: &str,
    data: &[u8],
    resources: ResourceLimits,
) -> Result<Vec<OwnedArchiveEntry>> {
    let staging =
        archive_staging_tempdir().context("Failed to create staging tempdir for archive")?;
    let staged_path = staging.path().join(staged_name);
    std::fs::write(&staged_path, data)
        .with_context(|| format!("Failed to stage archive to {}", staged_path.display()))?;

    let (content, _temp_dir) = match decompress_file_to_temp_with_limits(&staged_path, resources) {
        Ok(content) => content,
        Err(e) => {
            debug!(
                "decompress_file_to_temp_with_limits({}, resources) failed: {e:#}",
                staged_path.display()
            );
            return Ok(Vec::new());
        }
    };

    let mut total = 0u64;
    let mut entries = Vec::new();

    match content {
        CompressedContent::Archive(files) => {
            for (entry_logical, bytes) in files {
                push_archive_bytes(
                    &mut entries,
                    &mut total,
                    remap_archive_member(logical, entry_logical),
                    bytes,
                    resources,
                );
                if resources.reached(total, MAX_RECURSIVE_ARCHIVE_BYTES) {
                    break;
                }
            }
        }
        CompressedContent::ArchiveFiles(files) => {
            for (entry_logical, disk_path) in files {
                if resources.reached(total, MAX_RECURSIVE_ARCHIVE_BYTES) {
                    break;
                }
                let remaining = MAX_RECURSIVE_ARCHIVE_BYTES.saturating_sub(total);
                let entry_len = match std::fs::metadata(&disk_path) {
                    Ok(metadata) => metadata.len(),
                    Err(e) => {
                        debug!("Failed to stat extracted entry {}: {e}", disk_path.display());
                        continue;
                    }
                };
                let mut file = match std::fs::File::open(&disk_path) {
                    Ok(file) => file,
                    Err(e) => {
                        debug!("Failed to open extracted entry {}: {e}", disk_path.display());
                        continue;
                    }
                };
                let mut bytes = Vec::new();
                if let Err(e) =
                    resources.read_to_end_limited(&mut file, entry_len.min(remaining), &mut bytes)
                {
                    debug!("Failed to read extracted entry {}: {e}", disk_path.display());
                    continue;
                }
                push_archive_bytes(
                    &mut entries,
                    &mut total,
                    remap_archive_member(logical, entry_logical),
                    bytes,
                    resources,
                );
            }
        }
        CompressedContent::Raw(mut bytes) => {
            if resources.exceeds(bytes.len() as u64, MAX_RECURSIVE_ARCHIVE_BYTES) {
                bytes.truncate(MAX_RECURSIVE_ARCHIVE_BYTES as usize);
            }
            push_archive_bytes(
                &mut entries,
                &mut total,
                format!("{logical}!content"),
                bytes,
                resources,
            );
        }
        CompressedContent::RawFile(path) => {
            let payload_len = match std::fs::metadata(&path) {
                Ok(metadata) => metadata.len(),
                Err(e) => {
                    debug!("Failed to stat decompressed payload {}: {e}", path.display());
                    return Ok(Vec::new());
                }
            };
            let mut file = match std::fs::File::open(&path) {
                Ok(file) => file,
                Err(e) => {
                    debug!("Failed to open decompressed payload {}: {e}", path.display());
                    return Ok(Vec::new());
                }
            };
            let mut bytes = Vec::new();
            if let Err(e) = resources.read_to_end_limited(
                &mut file,
                payload_len.min(MAX_RECURSIVE_ARCHIVE_BYTES),
                &mut bytes,
            ) {
                debug!("Failed to read decompressed payload {}: {e}", path.display());
                return Ok(Vec::new());
            }
            push_archive_bytes(
                &mut entries,
                &mut total,
                format!("{logical}!content"),
                bytes,
                resources,
            );
        }
    }

    Ok(entries)
}

fn push_archive_bytes(
    entries: &mut Vec<OwnedArchiveEntry>,
    total: &mut u64,
    logical: String,
    mut bytes: Vec<u8>,
    resources: ResourceLimits,
) -> bool {
    let remaining = MAX_RECURSIVE_ARCHIVE_BYTES.saturating_sub(*total);
    if resources.reached(*total, MAX_RECURSIVE_ARCHIVE_BYTES) {
        return false;
    }
    if resources.exceeds(bytes.len() as u64, remaining) {
        bytes.truncate(remaining as usize);
    }
    *total += bytes.len() as u64;
    entries.push((logical, bytes));
    true
}

fn recursively_expand_archive_entries(
    entries: impl IntoIterator<Item = OwnedArchiveEntry>,
    remaining_depth: Option<usize>,
    resources: ResourceLimits,
    parent: Option<String>,
) -> Result<Vec<ExpandedArchiveEntry>> {
    let entries: Vec<_> = entries.into_iter().collect();
    Ok(lazy_expand_entries(Box::new(entries.into_iter()), remaining_depth, resources, parent)
        .collect())
}

fn archive_entry_suffix<'a>(entry_logical: &'a str, archive_path: &str) -> Option<&'a str> {
    entry_logical.strip_prefix(archive_path).filter(|suffix| suffix.starts_with('!')).or_else(
        || entry_logical.split_once('!').map(|(archive, _)| &entry_logical[archive.len()..]),
    )
}

struct GitRepoResultIter<'a> {
    path_selection: crate::path_selection::PathSelection,
    inner: GitRepoResult,
    deadline: Option<std::time::Instant>,
    /// Extract recognized archive paths and content-sniffed ZIPs before scanning,
    /// subject to depth/resource limits. When false, scan the raw container bytes.
    extract_archives: bool,
    /// Maximum number of archive layers to extract from each git blob.
    extraction_depth: Option<usize>,
    resources: ResourceLimits,
    /// Skip git blobs larger than this many bytes, as `--max-file-size` does for files.
    max_blob_size: Option<u64>,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl GitRepoResult {
    fn into_blob_iter<'a>(
        self,
        cfg: &EnumeratorConfig<'_>,
        deadline: Option<Instant>,
    ) -> GitRepoResultIter<'a> {
        GitRepoResultIter {
            path_selection: cfg.path_selection.clone(),
            inner: self,
            deadline,
            extract_archives: cfg.extract_archives,
            extraction_depth: cfg.extraction_depth,
            resources: cfg.resources,
            max_blob_size: cfg.max_blob_size,
            _marker: std::marker::PhantomData,
        }
    }
}

impl<'a> BlobStream<'a> for GitRepoResultIter<'a> {
    fn try_for_each_par<S, I, F>(self, num_threads: usize, init: &I, f: F) -> Result<()>
    where
        I: Fn() -> S + Sync,
        F: Fn(&mut S, Result<LoadedBlob<'a>>) -> Result<()> + Sync,
    {
        let repo_path = Arc::new(self.inner.path.clone());
        let deadline = self.deadline;
        let flag = Arc::new(AtomicBool::new(false)); // first-timeout gate
        let extract_archives = self.extract_archives;
        let extraction_depth = self.extraction_depth;
        let resources = self.resources;
        let path_selection = self.path_selection;
        let max_blob_size = self.max_blob_size;

        let load_blob = {
            let repo_path = Arc::clone(&repo_path);
            let flag = Arc::clone(&flag);

            move |repo: &GixRepo,
                  scratch: &mut Vec<u8>,
                  mut md: GitBlobMetadata|
                  -> Result<LoadedGitBlobs<'a>> {
                if !path_selection.is_empty() {
                    let had_paths = !md.first_seen.is_empty();
                    md.first_seen.retain(|appearance| {
                        path_selection.matches(&appearance.path.to_str_lossy())
                            || (extract_archives
                                && is_compressed_file(Path::new(
                                    appearance.path.to_str_lossy().as_ref(),
                                )))
                    });
                    if md.first_seen.is_empty() && (had_paths || !path_selection.matches("")) {
                        if !had_paths {
                            debug!(
                                "Skipping Git blob without path metadata because its path or extension cannot be selected blob={} repo={}",
                                md.blob_oid,
                                repo_path.display()
                            );
                        }
                        return Ok(Box::new(std::iter::empty()));
                    }
                }
                if deadline.is_some_and(|deadline| StdInstant::now() > deadline) {
                    if flag.swap(true, Ordering::Relaxed) {
                        bail!("__timeout_silenced__");
                    }
                    bail!("blob-read timeout (repo: {})", repo_path.display());
                }

                let blob_id = md.blob_oid;
                let expected_size = match md.indexed_size {
                    Some(size) => Some(size.get()),
                    None if max_blob_size.is_some() => Some(repo.find_header(blob_id)?.size()),
                    None => None,
                };
                if let (Some(size), Some(limit)) = (expected_size, max_blob_size)
                    && size > limit
                {
                    debug!(
                        "Skipping Git blob larger than the maximum file size blob={} size={} limit={} repo={}",
                        blob_id,
                        size,
                        limit,
                        repo_path.display()
                    );
                    return Ok(Box::new(std::iter::empty()));
                }

                let data = {
                    use gix::prelude::FindExt;
                    scratch.clear();
                    let kind = repo.objects.find(&blob_id, scratch)?.kind;
                    if kind != gix::object::Kind::Blob {
                        bail!("expected Git blob for {blob_id}, got {kind:?}");
                    }
                    if scratch.capacity() > MAX_SMALL_GIT_DECODE_CAP {
                        std::mem::take(scratch)
                    } else {
                        scratch.to_vec()
                    }
                };
                let is_pdf = has_pdf_magic(&data);
                let is_hprof = hprof::has_hprof_magic(&data);

                if extract_archives && (extraction_depth != Some(0) || is_pdf || is_hprof) {
                    let archive_path = md
                        .first_seen
                        .iter()
                        .map(|e| String::from_utf8_lossy(&e.path))
                        .find(|p| is_pdf || is_hprof || is_compressed_file(Path::new(p.as_ref())))
                        .or_else(|| {
                            if looks_like_zip(&data) {
                                md.first_seen.first().map(|e| String::from_utf8_lossy(&e.path))
                            } else {
                                None
                            }
                        });

                    if let Some(archive_path) = archive_path {
                        let archive_path = archive_path.into_owned();
                        let entries = lazy_expand_entry(
                            archive_path.clone(),
                            data,
                            extraction_depth,
                            resources,
                            deadline.map_or_else(
                                kingfisher_scanner::ScanControl::default,
                                |deadline| {
                                    kingfisher_scanner::ScanControl::default()
                                        .with_deadline(deadline)
                                },
                            ),
                        );
                        let repo_path = Arc::clone(&repo_path);
                        let timeout_reported = Arc::clone(&flag);
                        return Ok(Box::new(entries.map(
                            move |(entry_logical, entry_bytes, member, mut pages)| {
                                pages.timeout_reported = Some(Arc::clone(&timeout_reported));
                                if entry_logical == archive_path {
                                    let origin =
                                        OriginSet::try_from_iter(md.first_seen.iter().map(|e| {
                                            Origin::from_git_repo_with_first_commit(
                                                Arc::clone(&repo_path),
                                                Arc::clone(&e.commit_metadata),
                                                String::from_utf8_lossy(&e.path).to_string(),
                                            )
                                        }))
                                        .unwrap_or_else(
                                            || Origin::from_git_repo(Arc::clone(&repo_path)).into(),
                                        );
                                    return (
                                        origin,
                                        Blob::new(BlobId::from(&blob_id), entry_bytes),
                                        None,
                                        pages,
                                    );
                                }
                                let entry_suffix =
                                    archive_entry_suffix(&entry_logical, &archive_path);
                                let origin =
                                    OriginSet::try_from_iter(md.first_seen.iter().map(|e| {
                                        let path = String::from_utf8_lossy(&e.path);
                                        let logical = entry_suffix
                                            .map(|suffix| format!("{path}{suffix}"))
                                            .unwrap_or_else(|| entry_logical.clone());
                                        Origin::from_git_repo_with_first_commit(
                                            Arc::clone(&repo_path),
                                            Arc::clone(&e.commit_metadata),
                                            logical,
                                        )
                                    }))
                                    .unwrap_or_else(|| {
                                        Origin::from_git_repo(Arc::clone(&repo_path)).into()
                                    });
                                let selection_path = member
                                    .or_else(|| (is_pdf || is_hprof).then(|| archive_path.clone()));
                                (origin, Blob::from_bytes(entry_bytes), selection_path, pages)
                            },
                        )));
                    }
                }

                let origin = OriginSet::try_from_iter(md.first_seen.iter().map(|e| {
                    Origin::from_git_repo_with_first_commit(
                        Arc::clone(&repo_path),
                        Arc::clone(&e.commit_metadata),
                        String::from_utf8_lossy(&e.path).to_string(),
                    )
                }))
                .unwrap_or_else(|| Origin::from_git_repo(Arc::clone(&repo_path)).into());

                let blob = Blob::new(BlobId::from(&blob_id), data);
                Ok(Box::new(std::iter::once((origin, blob, None, LoadedBlobContext::default()))))
            }
        };

        let timeout_filter = |res: &Result<LoadedBlob<'a>>| -> bool {
            !matches!(res, Err(e) if e.to_string() == "__timeout_silenced__")
        };

        let fan_out = |res: Result<LoadedGitBlobs<'a>>|
         -> Box<dyn Iterator<Item = Result<LoadedBlob<'a>>> + Send + 'a> {
            match res {
                Ok(v) => {
                    let repo_path = Arc::clone(&repo_path);
                    let flag = Arc::clone(&flag);
                    Box::new(v.map(move |blob| {
                        if let Err(error) =
                            check_repo_deadline(deadline, &repo_path, "git content extraction")
                        {
                            if flag.swap(true, Ordering::Relaxed) {
                                bail!("__timeout_silenced__");
                            }
                            return Err(error);
                        }
                        Ok(blob)
                    }))
                }
                Err(e) => Box::new(std::iter::once(Err(e))),
            }
        };

        let blobs = self.inner.blobs;
        if blobs.is_empty() {
            return Ok(());
        }
        let jobs = num_threads.max(1).min(blobs.len());
        if jobs <= 1 {
            let repo = self.inner.repository;
            let mut decode_buf = Vec::new();
            let mut state = init();
            for md in blobs {
                for item in fan_out(load_blob(&repo, &mut decode_buf, md)).filter(&timeout_filter) {
                    f(&mut state, item)?;
                }
            }
            return Ok(());
        }

        let repo_sync = Arc::new(self.inner.repository.into_sync());
        let chunk_size = (blobs.len() / jobs.saturating_mul(4)).clamp(16, 256);
        let queue = Mutex::new(blobs.into_iter());
        let failed = AtomicBool::new(false);
        let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);

        std::thread::scope(|scope| {
            for _ in 0..jobs {
                let rs = Arc::clone(&repo_sync);
                let queue = &queue;
                let failed = &failed;
                let first_err = &first_err;
                let load_blob = &load_blob;
                let fan_out = &fan_out;
                let timeout_filter = &timeout_filter;
                let f = &f;
                scope.spawn(move || {
                    let repo = scan_repo_from_sync(&rs);
                    let mut decode_buf = Vec::new();
                    let mut state = init();
                    let mut batch = Vec::with_capacity(chunk_size);
                    while !failed.load(Ordering::Relaxed) {
                        batch.clear();
                        {
                            let mut guard = queue.lock().unwrap();
                            batch.extend(guard.by_ref().take(chunk_size));
                        }
                        if batch.is_empty() {
                            break;
                        }
                        for md in batch.drain(..) {
                            if failed.load(Ordering::Relaxed) {
                                return;
                            }
                            for item in fan_out(load_blob(&repo, &mut decode_buf, md))
                                .filter(timeout_filter)
                            {
                                if let Err(err) = f(&mut state, item) {
                                    failed.store(true, Ordering::Relaxed);
                                    let mut slot = first_err.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(err);
                                    }
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        match first_err.into_inner().unwrap() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

struct EnumeratorFileIter<'a> {
    path_selection: crate::path_selection::PathSelection,
    inner: EnumeratorFileResult,
    reader: std::io::BufReader<std::fs::File>,
    _marker: PhantomData<&'a ()>,
}

impl ParallelBlobIterator for EnumeratorFileResult {
    type Iter<'a> = EnumeratorFileIter<'a>;

    fn into_blob_iter<'a>(self) -> Result<Option<Self::Iter<'a>>> {
        let file = std::fs::File::open(&self.path)?;
        let reader = std::io::BufReader::new(file);
        Ok(Some(EnumeratorFileIter {
            path_selection: Default::default(),
            inner: self,
            reader,
            _marker: PhantomData,
        }))
    }
}
#[allow(clippy::large_enum_variant)]
enum FoundInputIter<'a> {
    File(FileResultIter<'a>),
    GitRepo(GitRepoResultIter<'a>),
    EnumeratorFile(EnumeratorFileIter<'a>),
}

// Split JSONL sequentially, then deserialize and load each entry in parallel.

impl<'a> BlobStream<'a> for EnumeratorFileIter<'a> {
    fn try_for_each_par<S, I, F>(self, num_threads: usize, init: &I, f: F) -> Result<()>
    where
        I: Fn() -> S + Sync,
        F: Fn(&mut S, Result<LoadedBlob<'a>>) -> Result<()> + Sync,
    {
        use std::io::BufRead;
        let path = &self.inner.path;
        let path_selection = &self.path_selection;
        let parse_line = move |line_num: usize, line: String| -> Option<Result<LoadedBlob<'a>>> {
            let parsed: Result<LoadedBlob<'a>> = (|| {
                let e = EnumeratorBlobResult::from_slice(line.as_bytes()).with_context(|| {
                    format!("Error in enumerator {}:{line_num}", path.display())
                })?;
                let origin = OriginSet::new(Origin::from_extended(e.origin), Vec::new());
                let blob = Blob::from_bytes(e.content.as_bytes().to_owned());
                Ok((origin, blob, None, LoadedBlobContext::default()))
            })();
            match &parsed {
                Err(_) => Some(parsed),
                Ok((origin, _, _, _)) => {
                    if path_selection.is_empty()
                        || path_selection.matches(
                            &origin
                                .first()
                                .blob_path()
                                .map(|p| p.to_string_lossy())
                                .unwrap_or_default(),
                        )
                    {
                        Some(parsed)
                    } else {
                        None
                    }
                }
            }
        };

        let jobs = num_threads.max(1);
        if jobs <= 1 {
            let mut state = init();
            for (line_num, line) in (1usize..).zip(self.reader.lines()) {
                let Ok(line) = line else { continue };
                if let Some(entry) = parse_line(line_num, line) {
                    f(&mut state, entry)?;
                }
            }
            return Ok(());
        }

        let (tx, rx) = crossbeam_channel::bounded::<(usize, String)>(jobs * 64);
        let failed = AtomicBool::new(false);
        let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..jobs {
                let rx = rx.clone();
                let failed = &failed;
                let first_err = &first_err;
                let parse_line = &parse_line;
                let f = &f;
                scope.spawn(move || {
                    let mut state = init();
                    for (line_num, line) in rx {
                        if failed.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Some(entry) = parse_line(line_num, line)
                            && let Err(err) = f(&mut state, entry)
                        {
                            failed.store(true, Ordering::Relaxed);
                            let mut slot = first_err.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(err);
                            }
                            break;
                        }
                    }
                });
            }
            drop(rx);
            for (line_num, line) in (1usize..).zip(self.reader.lines()) {
                if failed.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(line) = line else { continue };
                if tx.send((line_num, line)).is_err() {
                    break;
                }
            }
            drop(tx);
        });
        match first_err.into_inner().unwrap() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

trait BlobStream<'a>: Sized {
    fn try_for_each_par<S, I, F>(self, num_threads: usize, init: &I, f: F) -> Result<()>
    where
        I: Fn() -> S + Sync,
        F: Fn(&mut S, Result<LoadedBlob<'a>>) -> Result<()> + Sync;

    #[cfg(test)]
    fn collect_all(self) -> Vec<Result<LoadedBlob<'a>>> {
        let out = Mutex::new(Vec::new());
        let _ = self.try_for_each_par(crate::util::current_scan_threads(), &|| (), |_, item| {
            out.lock().unwrap().push(item);
            Ok(())
        });
        out.into_inner().unwrap()
    }
}

trait ParallelBlobIterator {
    /// The concrete blob stream returned by `into_blob_iter`.
    /// It is generic over the lifetime `'a` that the produced `Blob<'a>` carries.
    type Iter<'a>: BlobStream<'a> + 'a
    where
        Self: 'a;
    /// Convert the input into an *optional* blob stream of `(Origin, Blob)` tuples.
    fn into_blob_iter<'a>(self) -> Result<Option<Self::Iter<'a>>>
    where
        Self: 'a;
}

impl<'a> BlobStream<'a> for FoundInputIter<'a> {
    fn try_for_each_par<S, I, F>(self, num_threads: usize, init: &I, f: F) -> Result<()>
    where
        I: Fn() -> S + Sync,
        F: Fn(&mut S, Result<LoadedBlob<'a>>) -> Result<()> + Sync,
    {
        match self {
            FoundInputIter::File(i) => i.try_for_each_par(num_threads, init, f),
            FoundInputIter::GitRepo(i) => i.try_for_each_par(num_threads, init, f),
            FoundInputIter::EnumeratorFile(i) => i.try_for_each_par(num_threads, init, f),
        }
    }
}
impl<'cfg> ParallelBlobIterator for (&'cfg EnumeratorConfig<'_>, FoundInput) {
    type Iter<'a>
        = FoundInputIter<'a>
    where
        Self: 'a;

    fn into_blob_iter<'a>(self) -> Result<Option<Self::Iter<'a>>>
    where
        'cfg: 'a,
    {
        use std::time::Instant;

        let (cfg, input) = self;

        match input {
            // ───────────── regular file ─────────────
            FoundInput::File(i) => {
                let selected = cfg.path_selection.is_empty()
                    || matches_selected_file(
                        &cfg.path_selection,
                        &i.path,
                        &cfg.selection_roots,
                        &cfg.selection_base,
                    );
                let mode = FileOpenMode::NoFollow;
                #[cfg(windows)]
                let mode = if cfg.explicit_paths.contains(i.path.as_path()) {
                    FileOpenMode::ExplicitWindowsPath
                } else {
                    mode
                };
                Ok(i.into_blob_iter(cfg.max_blob_size, selected, mode)?.map(FoundInputIter::File))
            }

            // ───────────── directory (possible Git repo) ─────────────
            FoundInput::Directory(i) => {
                let path = &i.path;
                let open_path_as_is = cfg.git_diff.is_none();

                if open_path_as_is && !cfg.enumerate_git_history {
                    return Ok(None);
                }

                // Try to open a Git repository at that path
                let repository = match open_git_repo_with_options(path, open_path_as_is)? {
                    Some(r) => r,
                    None => return Ok(None),
                };

                // Full-history scans run after the filesystem pass on the dedicated
                // pack-ordered engine so every CPU core decodes sequential pack regions
                // without Rayon thread contention.
                let Some(diff_cfg) = cfg.git_diff.clone() else {
                    cfg.queue_full_git_repo(path.to_owned(), repository, None);
                    return Ok(None);
                };

                // Pure `--branch <ref>` full-history scans (no `--since-commit`,
                // `--since-hours`, `--staged`, or `--branch-root`) also use the
                // pack-ordered engine, bounded to commits reachable from `<ref>`.
                if cfg.enumerate_git_history
                    && !diff_cfg.staged
                    && diff_cfg.branch_root.is_none()
                    && diff_cfg.since_ref.is_none()
                    && cfg.history_time_range.is_none()
                    && !cfg.history_all_refs
                {
                    let tip = resolve_diff_ref(&repository, path, &diff_cfg.branch_ref)
                        .with_context(|| {
                            format!(
                                "Failed to resolve --branch '{}' in repository {}",
                                diff_cfg.branch_ref,
                                path.display()
                            )
                        })?
                        .object()?
                        .peel_to_commit()?
                        .id;
                    cfg.queue_full_git_repo(path.to_owned(), repository, Some(tip));
                    return Ok(None);
                }

                debug!("Found Git repository at {}", path.display());
                let t_start = Instant::now();
                let collect_git_metadata = cfg.collect_git_metadata;
                let timeout = cfg.repo_scan_timeout;
                let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));

                let git_result = if cfg.enumerate_git_history
                    && !diff_cfg.staged
                    && diff_cfg.branch_root.is_none()
                {
                    enumerate_git_branch_history(
                        path,
                        repository,
                        (!cfg.history_all_refs).then_some(diff_cfg.branch_ref.as_str()),
                        diff_cfg.since_ref.as_deref(),
                        cfg.history_time_range,
                        cfg.exclude_globset.clone(),
                        collect_git_metadata,
                        deadline,
                    )
                } else {
                    enumerate_git_diff_repo(
                        path,
                        repository,
                        diff_cfg,
                        cfg.exclude_globset.clone(),
                        collect_git_metadata,
                        deadline,
                    )
                };

                match git_result {
                    Err(e) => {
                        debug!("Failed to enumerate Git repo at {}: {e}", path.display());
                        Err(e)
                    }
                    Ok(repo_result) => {
                        debug!(
                            "Enumerated Git repo at {} in {:.2}s",
                            path.display(),
                            t_start.elapsed().as_secs_f64()
                        );

                        Ok(Some(FoundInputIter::GitRepo(repo_result.into_blob_iter(cfg, deadline))))
                    }
                }
            }

            // ───────────── pre-enumerated JSON file list ─────────────
            FoundInput::EnumeratorFile(i) => Ok(i.into_blob_iter()?.map(|mut iter| {
                iter.path_selection = cfg.path_selection.clone();
                FoundInputIter::EnumeratorFile(iter)
            })),
        }
    }
}

/// Collect each reachable commit once, treating shallow commits as roots only on
/// their own edges. The gix revision walker suppresses shallow parents globally,
/// which can hide ancestry still reachable through another tip or merge parent.
fn collect_git_history(
    repository: &gix::Repository,
    tips: impl IntoIterator<Item = gix::ObjectId>,
    excluded: &HashSet<gix::ObjectId>,
    path: &Path,
    deadline: Option<Instant>,
) -> Result<Vec<(gix::ObjectId, Option<gix::ObjectId>)>> {
    let mut commits = Vec::new();
    let shallow = repository.shallow_commits()?.filter(|ids| !ids.is_empty());
    let mut pending: Vec<_> = tips.into_iter().collect();
    let mut seen = HashSet::new();
    while let Some(id) = pending.pop() {
        check_repo_deadline(deadline, path, "git history traversal")?;
        if excluded.contains(&id) || !seen.insert(id) {
            continue;
        }
        let commit = repository.find_commit(id)?;
        let parents: Vec<_> =
            if shallow.as_deref().is_some_and(|ids| ids.binary_search(&id).is_ok()) {
                Vec::new()
            } else {
                commit.parent_ids().map(|parent| parent.detach()).collect()
            };
        commits.push((id, parents.first().copied()));
        pending.extend(parents);
    }
    Ok(commits)
}

/// Collect added or modified blob metadata between `base_tree_id` (or empty tree)
/// and `head_commit`'s tree.
#[allow(clippy::too_many_arguments)]
fn collect_diff_blobs_for_commit(
    path: &Path,
    repository: &gix::Repository,
    head_commit: &gix::Commit<'_>,
    base_tree_id: Option<gix::ObjectId>,
    diff_label: &str,
    exclude_globset: Option<&globset::GlobSet>,
    collect_commit_metadata: bool,
    deadline: Option<Instant>,
) -> Result<Vec<GitBlobMetadata>> {
    check_repo_deadline(deadline, path, "git diff computation")?;
    let head_tree = head_commit
        .tree()
        .with_context(|| format!("Failed to read tree for commit {}", head_commit.id))?;
    if Some(head_tree.id) == base_tree_id {
        return Ok(Vec::new());
    }
    let base_tree = match base_tree_id {
        Some(tree_id) => Some(
            repository
                .find_tree(tree_id)
                .with_context(|| format!("Failed to read base tree {tree_id}"))?,
        ),
        None => None,
    };

    // Only tree entry IDs and paths are needed. The high-level diff helper builds
    // an index-backed attribute cache on every call (rebuilding HEAD's index in
    // bare clones) and performs unnecessary rename similarity checks. A rename
    // is equally useful here as a deletion plus an addition at its new path.
    let changes =
        crate::git_index::tree_changes(repository, &head_tree, base_tree.as_ref(), deadline)
            .with_context(|| format!("Failed to compute diff for {diff_label}"))?;

    if changes.is_empty() {
        return Ok(Vec::new());
    }

    let mut commit_metadata: Option<Arc<CommitMetadata>> = None;
    let mut blobs = Vec::new();
    for change in changes {
        check_repo_deadline(deadline, path, "git diff change enumeration")?;
        let (entry_mode, id, location) = match change {
            Change::Addition { entry_mode, oid, path, .. }
            | Change::Modification { entry_mode, oid, path, .. } => (entry_mode, oid, path),
            Change::Deletion { .. } => continue,
        };

        match entry_mode.kind() {
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {}
            _ => continue,
        }

        let relative_path_str = String::from_utf8_lossy(location.as_ref()).into_owned();
        let relative_path = Path::new(&relative_path_str);
        if let Some(gs) = exclude_globset
            && (gs.is_match(relative_path) || gs.is_match(path.join(relative_path)))
        {
            debug!(
                "Skipping {} due to --exclude while diffing {}",
                relative_path.display(),
                path.display()
            );
            continue;
        }

        let cm = match &commit_metadata {
            Some(cm) => Arc::clone(cm),
            None => {
                let built = if collect_commit_metadata {
                    let committer = head_commit
                        .committer()
                        .with_context(|| format!("Failed to read committer for {diff_label}"))?
                        .trim();
                    let timestamp = committer.time().unwrap_or_else(|_| gix::date::Time::new(0, 0));
                    let author = head_commit.author().ok();
                    Arc::new(CommitMetadata {
                        commit_id: head_commit.id,
                        author_name: author
                            .as_ref()
                            .map(|author| intern_git_identity(author.name.to_str_lossy().as_ref())),
                        author_email: author.as_ref().map(|author| {
                            intern_git_identity(author.email.to_str_lossy().as_ref())
                        }),
                        committer_name: intern_git_identity(committer.name.to_str_lossy().as_ref()),
                        committer_email: intern_git_identity(
                            committer.email.to_str_lossy().as_ref(),
                        ),
                        committer_timestamp: timestamp,
                    })
                } else {
                    Arc::new(CommitMetadata {
                        commit_id: head_commit.id,
                        author_name: None,
                        author_email: None,
                        committer_name: intern_git_identity(""),
                        committer_email: intern_git_identity(""),
                        committer_timestamp: gix::date::Time::new(0, 0),
                    })
                };
                commit_metadata = Some(Arc::clone(&built));
                built
            }
        };

        let appearance = BlobAppearance { commit_metadata: cm, path: location };
        blobs.push(GitBlobMetadata {
            blob_oid: id,
            indexed_size: None,
            first_seen: smallvec![appearance],
        });
    }

    Ok(blobs)
}

/// Scan commits reachable from the selected ref (or all refs and HEAD), including merge parents,
/// excluding the optional baseline and its ancestry.
/// Diffing each commit against its first parent avoids enumerating unchanged trees.
#[allow(clippy::too_many_arguments)]
fn enumerate_git_branch_history(
    path: &Path,
    repository: gix::Repository,
    branch_ref: Option<&str>,
    since_ref: Option<&str>,
    time_range: Option<(i64, i64)>,
    exclude_globset: Option<Arc<globset::GlobSet>>,
    collect_commit_metadata: bool,
    deadline: Option<Instant>,
) -> Result<GitRepoResult> {
    check_repo_deadline(deadline, path, "git branch history setup")?;

    let mut tips = Vec::new();
    if let Some(branch_ref) = branch_ref {
        let tip = resolve_diff_ref(&repository, path, branch_ref).with_context(|| {
            format!("Failed to resolve --branch '{branch_ref}' in repository {}", path.display())
        })?;
        tips.push(tip.object()?.peel_to_commit()?.id);
    } else {
        for reference in repository.references()?.all()? {
            check_repo_deadline(deadline, path, "git history ref collection")?;
            let mut reference = reference?;
            let object = reference
                .peel_to_id()
                .with_context(|| {
                    format!(
                        "Failed to peel history ref {:?} in {}",
                        reference.name(),
                        path.display()
                    )
                })?
                .object()?;
            // Tags may point to trees or blobs, which have no commit history.
            if object.kind == gix::object::Kind::Commit {
                tips.push(object.id);
            }
        }
        check_repo_deadline(deadline, path, "git history HEAD collection")?;
        // HEAD can be detached, or unborn even when other refs have history.
        if let Some(head) = repository.head()?.try_into_peeled_id()? {
            tips.push(head.object()?.peel_to_commit()?.id);
        }
        kingfisher_core::sort_dedup(&mut tips);
    }
    // Exclude the baseline and all its ancestors, including shared merge ancestry.
    // Walk explicitly so every step observes the repository timeout; timestamps
    // cannot safely define a commit range (clocks may be skewed).
    let mut excluded = HashSet::new();
    if let Some(since_ref) = since_ref {
        let base = resolve_diff_ref(&repository, path, since_ref).with_context(|| {
            format!(
                "Failed to resolve --since-commit '{since_ref}' in repository {}",
                path.display()
            )
        })?;
        let base = base.object()?.peel_to_commit()?.id;
        excluded = collect_git_history(&repository, [base], &excluded, path, deadline)?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
    }
    let commits = collect_git_history(&repository, tips, &excluded, path, deadline)?;
    let reachable: HashSet<_> = commits.iter().map(|(id, _)| *id).collect();
    let mut commit_trees: HashMap<gix::ObjectId, gix::ObjectId> =
        HashMap::with_capacity(commits.len());
    let mut blobs: HashMap<gix::ObjectId, GitBlobMetadata> = HashMap::new();
    for (commit, parent) in commits {
        check_repo_deadline(deadline, path, "git branch history enumeration")?;
        let head_commit = repository.find_commit(commit).with_context(|| {
            format!(
                "While enumerating commit {commit} in history of '{}'",
                branch_ref.unwrap_or("all refs and HEAD")
            )
        })?;
        let head_tree_id = head_commit.tree_id()?.detach();
        commit_trees.insert(commit, head_tree_id);

        // Filter after traversing: older descendants can have newer ancestors.
        // Keep all reachable parents above so older parent trees still bound diffs.
        if let Some((start, end)) = time_range {
            let timestamp = head_commit.time()?.seconds;
            if timestamp < start || timestamp > end {
                continue;
            }
        }

        // Shallow boundaries have no available parent tree: scan their full tree.
        let base_tree_id = match parent.filter(|id| reachable.contains(id) || excluded.contains(id))
        {
            Some(parent_id) => {
                if let Some(&tree_id) = commit_trees.get(&parent_id) {
                    Some(tree_id)
                } else {
                    let parent_commit = repository.find_commit(parent_id)?;
                    let tree_id = parent_commit.tree_id()?.detach();
                    commit_trees.insert(parent_id, tree_id);
                    Some(tree_id)
                }
            }
            None => None,
        };

        let commit_blobs = collect_diff_blobs_for_commit(
            path,
            &repository,
            &head_commit,
            base_tree_id,
            &commit.to_string(),
            exclude_globset.as_deref(),
            collect_commit_metadata,
            deadline,
        )
        .with_context(|| {
            format!(
                "While enumerating commit {commit} in history of '{}'",
                branch_ref.unwrap_or("all refs and HEAD")
            )
        })?;

        for blob in commit_blobs {
            check_repo_deadline(deadline, path, "git branch blob assembly")?;
            match blobs.entry(blob.blob_oid) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    entry.get_mut().first_seen.extend(blob.first_seen);
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(blob);
                }
            }
        }
    }
    let mut blobs: Vec<_> = blobs.into_values().collect();
    // Hash iteration and revision-walk order must not determine enumeration order.
    for blob in &mut blobs {
        check_repo_deadline(deadline, path, "git branch blob ordering")?;
        crate::util::sort_stable_by(&mut blob.first_seen, |a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.commit_metadata.commit_id.cmp(&b.commit_metadata.commit_id))
        });
    }
    crate::util::sort_stable_by(&mut blobs, |a, b| a.blob_oid.cmp(&b.blob_oid));
    check_repo_deadline(deadline, path, "git branch blob ordering")?;
    Ok(GitRepoResult { repository, path: path.to_owned(), blobs })
}

fn enumerate_git_diff_repo(
    path: &Path,
    repository: gix::Repository,
    diff_cfg: GitDiffConfig,
    exclude_globset: Option<Arc<globset::GlobSet>>,
    collect_commit_metadata: bool,
    deadline: Option<Instant>,
) -> Result<GitRepoResult> {
    check_repo_deadline(deadline, path, "git diff setup")?;

    let GitDiffConfig { since_ref, branch_ref, branch_root, staged } = diff_cfg;

    let (branch_ref, since_ref, branch_root) = if staged {
        if branch_root.is_some() {
            bail!("--staged cannot be combined with --branch-root options");
        }

        let base_ref = match since_ref {
            Some(explicit) => Some(explicit),
            None => detect_staged_base_ref(&repository)?,
        };
        let parent = if branch_ref == "HEAD" && repository.head()?.is_unborn() {
            None
        } else {
            Some(resolve_diff_ref(&repository, path, &branch_ref)?.object()?.peel_to_commit()?.id)
        };
        let staged_commit = synthesize_staged_commit(&repository, path, parent, deadline)?;

        (staged_commit, base_ref, None)
    } else {
        (branch_ref, since_ref, branch_root)
    };

    let blobs = {
        check_repo_deadline(deadline, path, "git diff ref resolution")?;
        let head_id = resolve_diff_ref(&repository, path, &branch_ref).with_context(|| {
            format!("Failed to resolve --branch '{}' in repository {}", branch_ref, path.display())
        })?;

        check_repo_deadline(deadline, path, "git diff commit loading")?;
        let head_commit = head_id
            .object()
            .with_context(|| format!("Failed to load commit {} for diffing", head_id.to_hex()))?
            .try_into_commit()
            .with_context(|| format!("Referenced object {} is not a commit", head_id.to_hex()))?;

        let mut base_tree_id = None;

        if let Some(ref since_ref_value) = since_ref {
            check_repo_deadline(deadline, path, "git diff base resolution")?;
            let base_id =
                resolve_diff_ref(&repository, path, since_ref_value).with_context(|| {
                    format!(
                        "Failed to resolve --since-commit '{}' in repository {}",
                        since_ref_value,
                        path.display()
                    )
                })?;

            let commit = base_id
                .object()
                .with_context(|| format!("Failed to load commit {} for diffing", base_id.to_hex()))?
                .try_into_commit()
                .with_context(|| {
                    format!("Referenced object {} is not a commit", base_id.to_hex())
                })?;
            base_tree_id = Some(
                commit
                    .tree_id()
                    .with_context(|| {
                        format!("Failed to read tree for commit {}", base_id.to_hex())
                    })?
                    .detach(),
            );
        } else if let Some(ref branch_root_value) = branch_root {
            check_repo_deadline(deadline, path, "git diff branch-root resolution")?;
            let root_id =
                resolve_diff_ref(&repository, path, branch_root_value).with_context(|| {
                    format!(
                        "Failed to resolve --branch-root '{}' in repository {}",
                        branch_root_value,
                        path.display()
                    )
                })?;

            let root_commit = root_id
                .object()
                .with_context(|| format!("Failed to load commit {} for diffing", root_id.to_hex()))?
                .try_into_commit()
                .with_context(|| {
                    format!("Referenced object {} is not a commit", root_id.to_hex())
                })?;

            let mut parent_ids = root_commit.parent_ids();
            if let Some(parent_id) = parent_ids.next() {
                let parent_commit = parent_id
                    .object()
                    .with_context(|| {
                        format!("Failed to load parent commit {} for diffing", parent_id.to_hex())
                    })?
                    .try_into_commit()
                    .with_context(|| {
                        format!("Referenced object {} is not a commit", parent_id.to_hex())
                    })?;
                base_tree_id = Some(
                    parent_commit
                        .tree_id()
                        .with_context(|| {
                            format!("Failed to read tree for commit {}", parent_id.to_hex())
                        })?
                        .detach(),
                );
            }
        }

        let diff_label = match &since_ref {
            Some(since_ref_value) => format!("'{since_ref_value}'..'{branch_ref}'"),
            None => format!("'{branch_ref}'"),
        };
        collect_diff_blobs_for_commit(
            path,
            &repository,
            &head_commit,
            base_tree_id,
            &diff_label,
            exclude_globset.as_deref(),
            collect_commit_metadata,
            deadline,
        )?
    };

    Ok(GitRepoResult { repository, path: path.to_owned(), blobs })
}

fn check_repo_deadline(deadline: Option<Instant>, path: &Path, phase: &str) -> Result<()> {
    if deadline.is_some_and(|deadline| Instant::now() > deadline) {
        bail!("{phase} timed out for repo {}", path.display());
    }
    Ok(())
}

fn synthesize_staged_commit(
    repository: &gix::Repository,
    path: &Path,
    parent: Option<gix::ObjectId>,
    deadline: Option<Instant>,
) -> Result<String> {
    check_repo_deadline(deadline, path, "staged index loading")?;
    // Like `git -C <path> write-tree`, honor an alternate index without changing
    // the process environment or falling back to HEAD when the index is absent.
    let index_path = std::env::var_os("GIT_INDEX_FILE")
        .map(|index| path.join(index))
        .unwrap_or_else(|| repository.index_path());
    let index = crate::git_index::read_index(&index_path, repository.object_hash())
        .context("Failed to read staged index")?;

    // Plumbing editing preserves Git's byte paths, including index-only names
    // that cannot be checked out on this platform. No worktree data or filters
    // are used: the index already holds the canonical staged blob objects.
    let mut tree = repository.empty_tree().edit()?.detach();
    for entry in &index {
        check_repo_deadline(deadline, path, "staged index snapshot")?;
        if entry.stage != 0 {
            bail!("Cannot snapshot staged index with unmerged entries");
        }
        let kind = entry.tree_entry_kind().context("Invalid mode in staged index")?;
        let entry_path = entry.path.as_slice();
        if kind != gix::objs::tree::EntryKind::Commit && !repository.has_object(entry.id) {
            bail!("Missing object {} for staged index entry {:?}", entry.id, entry_path.as_bstr());
        }
        // Sparse-index directories use a trailing slash, but tree paths do not.
        let entry_path = entry_path.strip_suffix(b"/").unwrap_or(entry_path);
        tree.upsert(
            entry_path.split(|byte| *byte == b'/').map(|component| component.as_bstr()),
            kind,
            entry.id,
        )
        .context("Failed to construct staged tree")?;
    }
    let staged_tree = tree.write(|tree| -> Result<gix::ObjectId> {
        check_repo_deadline(deadline, path, "staged tree writing")?;
        Ok(repository.write_object(tree)?.detach())
    })?;

    // Read the same user/config/environment identity as commit-tree, without
    // enabling gix's optional Git-installation-config executable discovery.
    // A scanner also works on machines without a configured commit identity.
    let identity_repo =
        gix::open_opts(repository.git_dir(), gix::open::Options::default().open_path_as_is(true))
            .context("Failed to read staged snapshot identity")?;
    let fallback = || gix::actor::Signature {
        name: "Kingfisher".into(),
        email: "kingfisher@localhost".into(),
        time: gix::date::Time::now_local_or_utc(),
    };
    let author = identity_repo
        .author()
        .transpose()?
        .map(|signature| signature.to_owned())
        .transpose()?
        .unwrap_or_else(fallback);
    let committer = identity_repo
        .committer()
        .transpose()?
        .map(|signature| signature.to_owned())
        .transpose()?
        .unwrap_or_else(fallback);
    let commit = gix::objs::Commit {
        tree: staged_tree,
        parents: parent.into_iter().collect(),
        author,
        committer,
        encoding: None,
        message: "kingfisher staged snapshot\n".into(),
        extra_headers: Default::default(),
    };
    check_repo_deadline(deadline, path, "staged commit writing")?;
    Ok(repository.write_object(&commit)?.to_string())
}

fn detect_staged_base_ref(repository: &gix::Repository) -> Result<Option<String>> {
    let head = repository.head().context("Failed to read HEAD for staged scan")?;
    // An unborn HEAD has neither a diff base nor a synthetic-commit parent.
    // The existing diff pipeline compares it with the repository's empty tree.
    Ok(head.id().map(|id| id.to_string()))
}

fn resolve_diff_ref<'repo>(
    repository: &'repo gix::Repository,
    path: &Path,
    reference: &str,
) -> Result<gix::Id<'repo>> {
    let mut candidates = reference_candidates(reference);
    if candidates.is_empty() {
        candidates.push(reference.to_string());
    }

    let mut last_err: Option<anyhow::Error> = None;
    for candidate in &candidates {
        match crate::git_index::resolve_rev_single(repository, candidate) {
            Ok(id) => return Ok(id),
            Err(err) => last_err = Some(err),
        }
    }

    let attempted = candidates.join(", ");
    let err = last_err.unwrap_or_else(|| {
        anyhow!("Reference resolution failed for '{}' without a more specific error", reference)
    });
    Err(err).with_context(|| {
        if attempted.is_empty() {
            format!("Failed to resolve reference '{}' in repository {}", reference, path.display())
        } else {
            format!(
                "Failed to resolve reference '{}' in repository {} (tried: {})",
                reference,
                path.display(),
                attempted
            )
        }
    })
}

pub(crate) fn reference_candidates(reference: &str) -> Vec<String> {
    fn push_unique(vec: &mut Vec<String>, candidate: String) {
        if !vec.iter().any(|existing| existing == &candidate) {
            vec.push(candidate);
        }
    }

    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut candidates = Vec::new();
    push_unique(&mut candidates, trimmed.to_string());

    if trimmed.eq_ignore_ascii_case("HEAD") {
        return candidates;
    }

    if trimmed.starts_with("refs/") {
        return candidates;
    }

    push_unique(&mut candidates, format!("refs/heads/{trimmed}"));
    push_unique(&mut candidates, format!("refs/tags/{trimmed}"));

    if let Some((remote, rest)) = trimmed.split_once('/') {
        if remote == "origin" {
            if !rest.is_empty() {
                push_unique(&mut candidates, format!("refs/remotes/{remote}/{rest}"));
            }
        } else if !rest.is_empty() {
            push_unique(&mut candidates, format!("refs/remotes/origin/{trimmed}"));
            push_unique(&mut candidates, format!("refs/remotes/{remote}/{rest}"));
        }
    } else {
        push_unique(&mut candidates, format!("origin/{trimmed}"));
        push_unique(&mut candidates, format!("refs/remotes/origin/{trimmed}"));
    }

    candidates
}

/// Single files need no archive-member selection metadata; archive entries carry
/// paths established during extraction. Keep the ordinary path allocation-free.
enum FileResultIterKind {
    Single(Option<(OriginSet, Blob<'static>)>),
    Archive(Vec<LoadedBlob<'static>>),
    Stream(StreamedArchiveBlobs),
}

pub enum Content {
    Base64(BString),
    Utf8(String),
}

impl Content {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Content::Base64(s) => s.as_slice(),
            Content::Utf8(s) => s.as_bytes(),
        }
    }

    fn from_obj(obj: &mut kingfisher_core::json_de::Obj) -> Result<Self> {
        let has_b64 = obj.0.contains_key("content_base64");
        let has_utf8 = obj.0.contains_key("content");
        match (has_b64, has_utf8) {
            (true, false) => {
                let encoded = obj.req_str("content_base64")?;
                let decoded = STANDARD.decode(&encoded)?;
                Ok(Content::Base64(decoded.into()))
            }
            (false, true) => Ok(Content::Utf8(obj.req_str("content")?)),
            (true, true) => bail!("duplicate content fields: both `content` and `content_base64`"),
            (false, false) => bail!("missing `content` or `content_base64` field"),
        }
    }
}

impl<'de> serde::Deserialize<'de> for Content {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(deserializer)?;
        let mut obj =
            kingfisher_core::json_de::Obj::from_value(v).map_err(serde::de::Error::custom)?;
        if obj.0.len() != 1 {
            return Err(serde::de::Error::custom(
                "expected single-key object with `content` or `content_base64`",
            ));
        }
        Self::from_obj(&mut obj).map_err(serde::de::Error::custom)
    }
}

// -------------------------------------------------------------------------------------------------
/// An entry deserialized from an extensible enumerator
struct EnumeratorBlobResult {
    pub content: Content,
    pub origin: serde_json::Value,
}

impl EnumeratorBlobResult {
    fn from_slice(bytes: &[u8]) -> Result<Self> {
        let mut obj = kingfisher_core::json_de::Obj::from_slice(bytes)?;
        let content = Content::from_obj(&mut obj)?;
        let origin = obj.req_val("origin")?;
        Ok(Self { content, origin })
    }
}

#[cfg(test)]
mod tests {
    use crate::git_test_fixture as fixture;

    use std::{fs, io::Write};
    use std::{
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };

    use super::{
        BlobStream, FileResult, GitDiffConfig, enumerate_git_branch_history,
        enumerate_git_diff_repo, lazy_expand_entry, reference_candidates,
    };
    use anyhow::Result;
    use bstr::ByteSlice;
    use gix::{open::Options, open_opts};
    use rusqlite::Connection;
    use tempfile::tempdir;
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    #[test]
    fn selected_file_paths_preserve_bangs_and_explicit_file_directories() {
        let base = std::env::current_dir().unwrap();
        let selection = crate::path_selection::PathSelection {
            include_prefixes: vec!["configs/".into()],
            ..Default::default()
        };
        for path in [Path::new("configs/key.env"), Path::new("configs/key!literal.env")] {
            assert!(super::matches_selected_file(&selection, path, &[], &base));
            assert!(super::matches_selected_file(&selection, &base.join(path), &[], &base));
        }
        assert!(!super::matches_selected_file(
            &selection,
            Path::new("outside!configs/key.env"),
            &[],
            &base
        ));
        let literal = crate::path_selection::PathSelection {
            include_prefixes: vec!["configs/key!".into()],
            ..Default::default()
        };
        assert!(super::matches_selected_file(
            &literal,
            Path::new("configs/key!literal.env"),
            &[],
            &base
        ));
    }

    #[cfg(windows)]
    #[test]
    fn selected_file_paths_accept_mixed_windows_prefixes() {
        let selection = crate::path_selection::PathSelection {
            include_prefixes: vec!["configs/".into()],
            exclude_prefixes: vec!["configs/generated/".into()],
            ..Default::default()
        };
        for (ordinary, verbatim) in [
            (Path::new(r"C:\work"), Path::new(r"\\?\C:\work")),
            (Path::new(r"\\server\share\work"), Path::new(r"\\?\UNC\server\share\work")),
        ] {
            for base in [ordinary, verbatim] {
                for root in [ordinary, verbatim] {
                    for path_root in [ordinary, verbatim] {
                        assert_eq!(
                            super::strip_selection_prefix(path_root, base),
                            Some(Path::new(""))
                        );
                        for roots in [Vec::new(), vec![root.to_path_buf()]] {
                            for (relative, expected) in [
                                ("configs/key.env", true),
                                ("configs/key!literal.env", true),
                                ("configs/秘密.env", true),
                                ("configs/generated/key.env", false),
                                ("outside/key.env", false),
                            ] {
                                let path = path_root.join(relative);
                                assert_eq!(
                                    super::matches_selected_file(&selection, &path, &roots, base),
                                    expected,
                                    "path={path:?}, roots={roots:?}, base={base:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
        // Prefix equivalence must not blur drive, share, or directory boundaries.
        for (path, prefix) in [
            (r"\\?\D:\work\configs\key.env", r"C:\work"),
            (r"\\?\UNC\server\other\work\configs\key.env", r"\\server\share\work"),
            (r"\\?\UNC\other\share\work\configs\key.env", r"\\server\share\work"),
            (r"\\?\C:\work-other\configs\key.env", r"C:\work"),
        ] {
            assert!(super::strip_selection_prefix(Path::new(path), Path::new(prefix)).is_none());
        }
    }

    #[test]
    fn archive_member_selection_uses_extraction_boundaries_not_literal_bangs() -> Result<()> {
        let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file("configs/key!literal.env", SimpleFileOptions::default())?;
        zip.write_all(b"archive member content")?;
        let bytes = zip.finish()?.into_inner();
        let entries: Vec<_> = lazy_expand_entry(
            "archive!literal.zip".into(),
            bytes,
            Some(2),
            crate::limits::ResourceLimits::default(),
            Default::default(),
        )
        .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "archive!literal.zip!configs/key!literal.env");
        assert_eq!(entries[0].2.as_deref(), Some("configs/key!literal.env"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owned_archive_staging_excludes_group_and_other_access() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let staging = super::archive_staging_tempdir()?;
        std::fs::write(staging.path().join("payload.tar"), b"synthetic archive")?;
        assert_eq!(staging.path().metadata()?.permissions().mode() & 0o077, 0);
        Ok(())
    }

    #[test]
    fn reference_candidates_for_plain_branch() {
        assert_eq!(
            reference_candidates("main"),
            vec![
                "main".to_string(),
                "refs/heads/main".to_string(),
                "refs/tags/main".to_string(),
                "origin/main".to_string(),
                "refs/remotes/origin/main".to_string(),
            ]
        );
    }

    #[test]
    fn reference_candidates_for_remote_branch() {
        assert_eq!(
            reference_candidates("origin/feature"),
            vec![
                "origin/feature".to_string(),
                "refs/heads/origin/feature".to_string(),
                "refs/tags/origin/feature".to_string(),
                "refs/remotes/origin/feature".to_string(),
            ]
        );
    }

    #[test]
    fn reference_candidates_for_branch_with_path() {
        assert_eq!(
            reference_candidates("feature/foo"),
            vec![
                "feature/foo".to_string(),
                "refs/heads/feature/foo".to_string(),
                "refs/tags/feature/foo".to_string(),
                "refs/remotes/origin/feature/foo".to_string(),
                "refs/remotes/feature/foo".to_string(),
            ]
        );
    }

    #[test]
    fn reference_candidates_for_explicit_ref() {
        assert_eq!(reference_candidates("refs/heads/main"), vec!["refs/heads/main".to_string()]);
    }

    #[test]
    fn reference_candidates_for_head_symbol() {
        assert_eq!(reference_candidates("HEAD"), vec!["HEAD".to_string()]);
    }

    #[test]
    fn resolves_symbolic_remote_head_and_its_parents() -> Result<()> {
        use gix::refs::{Target, transaction::PreviousValue};

        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        let signature = fixture::signature("tester", "tester@example.com");
        let tree = repo.empty_tree().edit()?.write()?.detach();
        let base = fixture::commit(&repo, None, &signature, &signature, "base", &tree, &[])?;
        let remote = "refs/remotes/origin/main";
        let tip =
            fixture::commit(&repo, Some(remote), &signature, &signature, "tip", &tree, &[&base])?;
        fixture::reference(
            &repo,
            "refs/remotes/origin/HEAD",
            Target::Symbolic(remote.try_into()?),
            PreviousValue::Any,
            "remote HEAD",
        )?;
        for (spec, expected) in [("origin/HEAD", tip), ("refs/remotes/origin/HEAD~1", base)] {
            assert_eq!(super::resolve_diff_ref(&repo, temp.path(), spec)?.detach(), expected);
        }
        Ok(())
    }

    fn staged_index(
        repo: &gix::Repository,
        entries: &[(&[u8], gix::ObjectId, gix::index::entry::Mode, gix::index::entry::Flags)],
    ) -> Result<()> {
        let mut index = gix::index::File::from_state(
            gix::index::State::new(repo.object_hash()),
            repo.index_path(),
        );
        for (path, id, mode, flags) in entries {
            index.dangerously_push_entry(Default::default(), *id, *flags, *mode, path.as_bstr());
        }
        index.sort_entries();
        index.write(Default::default(), Default::default())?;
        Ok(())
    }

    fn staged_diff(
        repo: &gix::Repository,
        since_ref: Option<String>,
        exclude: Option<globset::GlobSet>,
    ) -> Result<super::GitRepoResult> {
        enumerate_git_diff_repo(
            repo.workdir().unwrap(),
            open_opts(repo.git_dir(), Options::isolated().open_path_as_is(true))?,
            GitDiffConfig { since_ref, branch_ref: "HEAD".into(), branch_root: None, staged: true },
            exclude.map(std::sync::Arc::new),
            true,
            Some(Instant::now() + Duration::from_secs(60)),
        )
    }

    #[test]
    fn staged_diff_accepts_skipped_checksum_and_rejects_mismatches() -> Result<()> {
        use gix::index::entry::{Flags, Mode};

        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        let blob = repo.write_blob(b"staged content")?.detach();
        staged_index(&repo, &[(b"pending.txt", blob, Mode::FILE, Flags::empty())])?;
        let mut bytes = fs::read(repo.index_path())?;
        let checksum = bytes.len() - repo.object_hash().len_in_bytes();
        bytes[checksum] ^= 1;
        fs::write(repo.index_path(), &bytes)?;
        assert!(staged_diff(&repo, None, None).is_err());

        // Git with index.skipHash=true writes an all-zero trailer.
        bytes[checksum..].fill(0);
        fs::write(repo.index_path(), &bytes)?;
        let result = staged_diff(&repo, None, None)?;
        assert_eq!(result.blobs.len(), 1);
        assert_eq!(result.blobs[0].blob_oid, blob);
        assert_eq!(fs::read(repo.index_path())?, bytes);
        Ok(())
    }

    #[test]
    fn staged_diff_reads_index_changes_and_preserves_raw_paths() -> Result<()> {
        use gix::index::entry::{Flags, Mode};

        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        fixture::config(&repo, "user.name", "tester")?;
        fixture::config(&repo, "user.email", "tester@example.com")?;
        let signature = fixture::signature("tester", "tester@example.com");
        let original = repo.write_blob(b"original staged content")?.detach();
        let modified = repo.write_blob(b"modified staged content")?.detach();
        let binary = repo.write_blob(b"\0binary staged content\xff\r\n")?.detach();
        let link = repo.write_blob(b"relative-target")?.detach();
        let mut tree = repo.empty_tree().edit()?;
        for name in ["modified.txt", "deleted.txt", "old-name.txt", "unchanged.txt"] {
            fixture::insert(&mut tree, name, original, 0o100644)?;
        }
        let tree = tree.write()?.detach();
        let head =
            fixture::commit(&repo, Some("HEAD"), &signature, &signature, "base", &tree, &[])?;
        // Index-only names need not be representable by the host filesystem.
        let unusual = b"nested/-spaces \t\n\"!\xff.bin";
        staged_index(
            &repo,
            &[
                (b"modified.txt", modified, Mode::FILE_EXECUTABLE, Flags::empty()),
                (b"renamed.txt", original, Mode::FILE, Flags::empty()),
                (b"unchanged.txt", original, Mode::FILE, Flags::empty()),
                (unusual, binary, Mode::FILE, Flags::empty()),
                (b"link", link, Mode::SYMLINK, Flags::empty()),
                (b"submodule", head, Mode::COMMIT, Flags::empty()),
                (b"intent.txt", repo.write_blob(b"")?.detach(), Mode::FILE, Flags::INTENT_TO_ADD),
            ],
        )?;
        // A modified or absent worktree must never replace the indexed object data.
        fs::write(temp.path().join("modified.txt"), b"unstaged worktree content")?;
        fs::write(temp.path().join("unchanged.txt"), b"unstaged changes only")?;
        let before = repo.open_index()?;
        let result = staged_diff(&repo, None, None)?;
        let blobs = result.blobs;
        let mut actual = std::collections::BTreeMap::new();
        for blob in &blobs {
            let path = blob.first_seen[0].path.clone();
            let id = gix::ObjectId::from_bytes_or_panic(blob.blob_oid.as_slice());
            actual.insert(path, result.repository.find_object(id)?.data.clone());
            let metadata = &blob.first_seen[0].commit_metadata;
            assert_eq!(metadata.author_name.as_deref(), Some("tester"));
            assert_eq!(metadata.committer_email.as_ref(), "tester@example.com");
            let commit = result.repository.find_commit(metadata.commit_id)?;
            assert_eq!(commit.parent_ids().next().unwrap().detach(), head);
            assert_eq!(commit.message_raw()?.as_bytes(), b"kingfisher staged snapshot\n");
        }
        assert_eq!(
            actual,
            std::collections::BTreeMap::from([
                (bstr::BString::from("modified.txt"), b"modified staged content".to_vec()),
                (bstr::BString::from("renamed.txt"), b"original staged content".to_vec()),
                (
                    bstr::BString::from(unusual.as_slice()),
                    b"\0binary staged content\xff\r\n".to_vec()
                ),
                (bstr::BString::from("link"), b"relative-target".to_vec()),
                (bstr::BString::from("intent.txt"), Vec::new()),
            ])
        );
        assert_eq!(repo.head_id()?.detach(), head, "staged scan must not advance HEAD");
        // write-tree may add a cache-tree extension, but it must not change entries.
        let after = repo.open_index()?;
        assert_eq!(before.entries().len(), after.entries().len());
        for (before_entry, after_entry) in before.entries().iter().zip(after.entries()) {
            assert_eq!(before_entry.path(&before), after_entry.path(&after));
            assert_eq!(before_entry.id, after_entry.id);
            assert_eq!(before_entry.mode, after_entry.mode);
            assert_eq!(before_entry.flags, after_entry.flags);
        }
        let mut exclusions = globset::GlobSetBuilder::new();
        exclusions.add(globset::Glob::new("nested/**")?);
        exclusions.add(globset::Glob::new("renamed.txt")?);
        let filtered = staged_diff(&repo, None, Some(exclusions.build()?))?;
        let blobs = filtered.blobs;
        assert_eq!(blobs.len(), 3);
        assert!(blobs.iter().all(|blob| {
            ["modified.txt", "link", "intent.txt"]
                .contains(&blob.first_seen[0].path.to_str_lossy().as_ref())
        }));
        Ok(())
    }

    #[test]
    fn staged_diff_explicit_base_and_unmerged_index() -> Result<()> {
        use gix::index::entry::{Flags, Mode, Stage};

        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        let signature = fixture::signature("tester", "tester@example.com");
        let empty = repo.empty_tree().edit()?.write()?.detach();
        let root =
            fixture::commit(&repo, Some("HEAD"), &signature, &signature, "root", &empty, &[])?;
        let blob = repo.write_blob(b"already committed content")?.detach();
        let mut tree = repo.empty_tree().edit()?;
        fixture::insert(&mut tree, "committed.txt", blob, 0o100644)?;
        let tree = tree.write()?.detach();
        let head =
            fixture::commit(&repo, Some("HEAD"), &signature, &signature, "head", &tree, &[&root])?;
        staged_index(&repo, &[(b"committed.txt", blob, Mode::FILE, Flags::empty())])?;
        let default = staged_diff(&repo, None, None)?;
        let blobs = default.blobs;
        assert!(blobs.is_empty(), "unchanged index is empty relative to HEAD");
        let explicit = staged_diff(&repo, Some(root.to_string()), None)?;
        let blobs = explicit.blobs;
        assert_eq!(blobs.len(), 1, "--since-commit remains the staged comparison base");
        staged_index(
            &repo,
            &[(b"conflicted.txt", blob, Mode::FILE, Flags::from_stage(Stage::Ours))],
        )?;
        let index_before = fs::read(repo.index_path())?;
        let mut exclude_all = globset::GlobSetBuilder::new();
        exclude_all.add(globset::Glob::new("**")?);
        assert!(
            staged_diff(&repo, None, Some(exclude_all.build()?)).is_err(),
            "an unmerged index must fail even if paths are excluded"
        );
        assert_eq!(fs::read(repo.index_path())?, index_before);
        assert_eq!(repo.head_id()?.detach(), head);
        Ok(())
    }

    #[test]
    fn staged_diff_unborn_sparse_index_and_missing_objects() -> Result<()> {
        use gix::index::entry::{Flags, Mode};

        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        let empty = staged_diff(&repo, None, None)?;
        let blobs = empty.blobs;
        assert!(blobs.is_empty());
        assert!(!repo.index_path().exists());
        assert!(repo.head()?.is_unborn());

        let blob = repo.write_blob(b"sparse staged content")?.detach();
        let mut subtree = repo.empty_tree().edit()?;
        fixture::insert(&mut subtree, "secret.txt", blob, 0o100644)?;
        let subtree = subtree.write()?.detach();
        staged_index(&repo, &[(b"sparse/", subtree, Mode::DIR, Flags::SKIP_WORKTREE)])?;
        // Reopening recognizes the sparse mode; writing adds its required sdir extension.
        let mut sparse = repo.open_index()?;
        assert!(sparse.is_sparse());
        sparse.write(Default::default(), Default::default())?;
        let before = fs::read(repo.index_path())?;
        let result = staged_diff(&repo, None, None)?;
        let blobs = result.blobs;
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].first_seen[0].path.as_bytes(), b"sparse/secret.txt");
        let commit =
            result.repository.find_commit(blobs[0].first_seen[0].commit_metadata.commit_id)?;
        assert_eq!(commit.parent_ids().count(), 0);
        assert_eq!(fs::read(repo.index_path())?, before);
        assert!(repo.head()?.is_unborn());
        assert!(staged_diff(&repo, Some("not-a-reference".into()), None).is_err());

        let missing = gix::ObjectId::from_hex(b"1111111111111111111111111111111111111111")?;
        staged_index(&repo, &[(b"missing.txt", missing, Mode::FILE, Flags::empty())])?;
        assert!(staged_diff(&repo, None, None).is_err(), "missing staged objects must fail");
        Ok(())
    }

    #[test]
    fn staged_diff_reads_split_index_without_modifying_either_file() -> Result<()> {
        use gix::index::entry::{Flags, Mode};

        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        let blob = repo.write_blob(b"shared staged content")?.detach();
        staged_index(&repo, &[(b"shared.txt", blob, Mode::FILE, Flags::empty())])?;
        let shared = repo.open_index()?;
        let checksum = shared.checksum().unwrap();
        let shared_path = repo.git_dir().join(format!("sharedindex.{checksum}"));
        let shared_bytes = fs::read(repo.index_path())?;
        fs::write(&shared_path, &shared_bytes)?;

        // An empty split index links all shared entries, with empty delete and
        // replace EWAH bitmaps (bit length, one zero word, and RLW position).
        let mut link = checksum.as_slice().to_vec();
        for _ in 0..2 {
            link.extend_from_slice(&0u32.to_be_bytes());
            link.extend_from_slice(&1u32.to_be_bytes());
            link.extend_from_slice(&0u64.to_be_bytes());
            link.extend_from_slice(&0u32.to_be_bytes());
        }
        let mut split = b"DIRC".to_vec();
        split.extend_from_slice(&2u32.to_be_bytes());
        split.extend_from_slice(&0u32.to_be_bytes());
        split.extend_from_slice(b"link");
        split.extend_from_slice(&(link.len() as u32).to_be_bytes());
        split.extend_from_slice(&link);
        let mut hash = gix::hash::hasher(repo.object_hash());
        hash.update(&split);
        split.extend_from_slice(hash.try_finalize()?.as_slice());
        fs::write(repo.index_path(), &split)?;
        let result = staged_diff(&repo, None, None)?;
        let blobs = result.blobs;
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].first_seen[0].path.as_bytes(), b"shared.txt");
        assert_eq!(fs::read(repo.index_path())?, split);
        assert_eq!(fs::read(shared_path)?, shared_bytes);
        Ok(())
    }

    #[test]
    fn repository_deadlines_apply_to_history_and_snapshot_with_unlimited_content() -> Result<()> {
        use crate::cli::{CommandLineArgs, commands::scan::ScanOperation, global::Command};

        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        fs::write(temp.path().join("secret.txt"), "fixture-secret")?;
        let mut index = fixture::index(&repo)?;
        fixture::stage(&repo, &mut index, Path::new("secret.txt"))?;
        let tree = fixture::write_tree(&repo, &index)?;
        let signature = fixture::signature("tester", "tester@example.com");
        fixture::commit(&repo, Some("HEAD"), &signature, &signature, "fixture", &tree, &[])?;

        for content in [false, true] {
            for timeouts in [false, true] {
                let mut options = vec!["kingfisher", "scan", ".", "--git-repo-timeout=1"];
                if content {
                    options.push("--no-limits");
                }
                if timeouts {
                    options.push("--no-timeouts");
                }
                let Command::Scan(command) = CommandLineArgs::try_parse_from(options)?.command
                else {
                    panic!()
                };
                let ScanOperation::Scan(args) = command.into_operation()? else { panic!() };
                // Exercise an elapsed budget without relying on repository size or CPU speed.
                let deadline =
                    args.repository_timeout().map(|_| Instant::now() - Duration::from_secs(1));
                let open = || -> Result<gix::Repository> {
                    Ok(open_opts(repo.git_dir(), Options::isolated().open_path_as_is(true))?)
                };
                let history = enumerate_git_branch_history(
                    temp.path(),
                    open()?,
                    Some("HEAD"),
                    None,
                    None,
                    None,
                    true,
                    deadline,
                );
                let snapshot = enumerate_git_diff_repo(
                    temp.path(),
                    open()?,
                    GitDiffConfig {
                        since_ref: None,
                        branch_ref: "HEAD".into(),
                        branch_root: None,
                        staged: false,
                    },
                    None,
                    false,
                    deadline,
                );
                for result in [history, snapshot] {
                    if timeouts {
                        let blobs = result?.blobs;
                        assert_eq!(blobs.len(), 1);
                        assert_eq!(blobs[0].first_seen[0].path.to_str_lossy(), "secret.txt");
                    } else {
                        let error = result
                            .err()
                            .expect("an expired repository budget must stop enumeration");
                        assert!(error.to_string().contains("timed out"), "{error}");
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn enumerate_git_diff_repo_branch_without_since_scans_head_tree() -> Result<()> {
        let temp = tempdir()?;
        let repo_path = temp.path().join("repo");
        let repo = gix::init(&repo_path)?;
        let signature = fixture::signature("tester", "tester@exmple.com");

        let tracked_file = repo_path.join("secret.txt");
        fs::create_dir_all(tracked_file.parent().unwrap())?;
        fs::write(&tracked_file, b"super-secret")?;

        let mut index = fixture::index(&repo)?;
        fixture::stage(&repo, &mut index, Path::new("secret.txt"))?;
        let tree_id = fixture::write_tree(&repo, &index)?;
        let tree = tree_id;
        let commit_id =
            fixture::commit(&repo, Some("HEAD"), &signature, &signature, "initial", &tree, &[])?;
        let commit = commit_id;
        fixture::reference(
            &repo,
            &format!("refs/heads/{}", "featurefake"),
            commit,
            gix::refs::transaction::PreviousValue::Any,
            "branch",
        )?;

        let git_dir = repo_path.join(".git");
        let gix_repo = open_opts(&git_dir, Options::isolated().open_path_as_is(true))?;
        let result = enumerate_git_diff_repo(
            &repo_path,
            gix_repo,
            GitDiffConfig {
                since_ref: None,
                branch_ref: "featurefake".to_string(),
                branch_root: None,
                staged: false,
            },
            None,
            false,
            Some(Instant::now() + Duration::from_secs(60)),
        )?;

        let blobs = result.blobs;
        assert_eq!(blobs.len(), 1, "expected the full branch tree to be enumerated");
        let blob = &blobs[0];
        assert_eq!(blob.first_seen.len(), 1);
        let appearance_path = blob.first_seen[0].path.to_str_lossy();
        assert_eq!(appearance_path, "secret.txt");

        Ok(())
    }

    #[test]
    fn branch_history_deduplicates_reintroduced_blobs_and_preserves_appearances() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        let signature = fixture::signature("tester", "tester@example.com");
        let mut index = fixture::index(&repo)?;
        for (path, content) in
            [("a.txt", "first historical secret"), ("b.txt", "second historical secret")]
        {
            fs::write(temp.path().join(path), content)?;
            fixture::stage(&repo, &mut index, Path::new(path))?;
        }
        let tree = fixture::write_tree(&repo, &index)?;
        let root_id =
            fixture::commit(&repo, None, &signature, &signature, "introduce", &tree, &[])?;
        let root = root_id;
        index.remove_entries(|_, _, _| true);
        let empty_tree = fixture::write_tree(&repo, &index)?;
        let deleted_id =
            fixture::commit(&repo, None, &signature, &signature, "delete", &empty_tree, &[&root])?;
        let deleted = deleted_id;
        let tip_id = fixture::commit(
            &repo,
            Some("HEAD"),
            &signature,
            &signature,
            "restore",
            &tree,
            &[&deleted],
        )?;

        let result = enumerate_git_branch_history(
            temp.path(),
            open_opts(repo.git_dir(), Options::isolated().open_path_as_is(true))?,
            Some("HEAD"),
            None,
            None,
            None,
            true,
            Some(Instant::now() + Duration::from_secs(60)),
        )?;
        let blobs = result.blobs;
        assert_eq!(blobs.len(), 2, "each blob must be scanned only once");
        assert!(blobs[0].blob_oid < blobs[1].blob_oid, "blob order must be deterministic");
        let mut expected_commits = vec![root_id.to_string(), tip_id.to_string()];
        expected_commits.sort();
        for blob in blobs {
            let commits: Vec<_> = blob
                .first_seen
                .iter()
                .map(|appearance| appearance.commit_metadata.commit_id.to_string())
                .collect();
            assert_eq!(commits, expected_commits, "preserve both introductions in stable order");
            let path = blob.first_seen[0].path.to_str_lossy();
            assert!(path == "a.txt" || path == "b.txt");
            assert!(
                blob.first_seen.iter().all(|appearance| appearance.path.to_str_lossy() == path)
            );
        }
        Ok(())
    }

    #[test]
    fn timed_history_uses_committer_dates_without_pruning_older_descendants() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init_bare(temp.path())?;
        let start = 1_700_000_000;
        let end = start + 3600;
        let signature = |seconds| gix::actor::Signature {
            time: gix::date::Time::new(seconds, 0),
            ..fixture::signature("tester", "tester@example.com")
        };
        let old = signature(start - 1);
        let lower = signature(start);
        let upper = signature(end);
        let future = signature(end + 1);
        let mut builder = repo.empty_tree().edit()?;
        let baseline_blob = repo.write_blob(b"unchanged old secret").map(gix::Id::detach)?;
        fixture::insert(&mut builder, "baseline.txt", baseline_blob, 0o100644)?;
        let baseline_tree = builder.write()?.detach();
        let root_id = fixture::commit(
            &repo,
            None,
            &upper,
            &old,
            "old commit with recent author",
            &baseline_tree,
            &[],
        )?;
        let root = root_id;
        let recent_blob = repo.write_blob(b"recent temporary secret").map(gix::Id::detach)?;
        fixture::insert(&mut builder, "recent.txt", recent_blob, 0o100644)?;
        let recent_tree = builder.write()?.detach();
        let recent_id = fixture::commit(
            &repo,
            None,
            &old,
            &lower,
            "recent commit with old author",
            &recent_tree,
            &[&root],
        )?;
        let recent = recent_id;
        // An older child must not prune its newer ancestor; it removes the secret.
        fixture::commit(
            &repo,
            Some("refs/heads/main"),
            &upper,
            &old,
            "older child",
            &baseline_tree,
            &[&recent],
        )?;
        fixture::set_head(&repo, "refs/heads/main")?;
        let mut builder = repo.edit_tree(baseline_tree)?;
        let remote_blob = repo.write_blob(b"remote secret at upper bound").map(gix::Id::detach)?;
        fixture::insert(&mut builder, "remote.txt", remote_blob, 0o100644)?;
        let remote_tree = builder.write()?.detach();
        let remote_id =
            fixture::commit(&repo, None, &old, &upper, "at upper bound", &remote_tree, &[&root])?;
        let remote = remote_id;
        fixture::insert(
            &mut builder,
            "future.txt",
            repo.write_blob(b"future secret outside window").map(gix::Id::detach)?,
            0o100644,
        )?;
        let future_tree = builder.write()?.detach();
        fixture::commit(
            &repo,
            Some("refs/remotes/origin/feature"),
            &upper,
            &future,
            "future child",
            &future_tree,
            &[&remote],
        )?;

        for metadata in [true, false] {
            for branch in [None, Some("main")] {
                let result = enumerate_git_branch_history(
                    temp.path(),
                    open_opts(repo.git_dir(), Options::isolated().open_path_as_is(true))?,
                    branch,
                    None,
                    Some((start, end)),
                    None,
                    metadata,
                    Some(Instant::now() + Duration::from_secs(60)),
                )?;
                let blobs = result.blobs;
                let mut actual: Vec<_> =
                    blobs.iter().map(|blob| blob.blob_oid.to_string()).collect();
                let mut expected = vec![recent_blob.to_string()];
                if branch.is_none() {
                    expected.push(remote_blob.to_string());
                }
                actual.sort();
                expected.sort();
                assert_eq!(
                    actual, expected,
                    "old unchanged content and future commits must be excluded"
                );
                if metadata {
                    assert!(blobs.iter().flat_map(|blob| &blob.first_seen).all(|appearance| {
                        let id = appearance.commit_metadata.commit_id;
                        id == recent_id || id == remote_id
                    }));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn all_ref_history_preserves_unique_appearances_and_shallow_tips() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init_bare(temp.path())?;
        let sig = fixture::signature("tester", "tester@example.com");
        let empty_tree = repo.empty_tree().edit()?.write()?.detach();
        let base_id =
            fixture::commit(&repo, Some("refs/heads/main"), &sig, &sig, "base", &empty_tree, &[])?;
        let base = base_id;
        let mut builder = repo.empty_tree().edit()?;
        let shared_blob = repo.write_blob(b"shared historical secret").map(gix::Id::detach)?;
        fixture::insert(&mut builder, "shared.txt", shared_blob, 0o100644)?;
        let shared_tree = builder.write()?.detach();
        let shared_id = fixture::commit(&repo, None, &sig, &sig, "shared", &shared_tree, &[&base])?;
        let shared = shared_id;
        let mut expected = vec![shared_id.to_string()];
        for (name, reference) in [
            ("local", Some("refs/heads/feature")),
            ("remote", Some("refs/remotes/origin/feature")),
            ("tag", None),
            ("detached", None),
        ] {
            let mut builder = repo.edit_tree(shared_tree)?;
            fixture::insert(
                &mut builder,
                name,
                repo.write_blob(format!("secret for {name}").as_bytes()).map(gix::Id::detach)?,
                0o100644,
            )?;
            let tree = builder.write()?.detach();
            let id = fixture::commit(&repo, reference, &sig, &sig, name, &tree, &[&shared])?;
            expected.push(id.to_string());
            match name {
                "tag" => {
                    fixture::tag(&repo, "release", id, &sig, "release")?;
                }
                "detached" => fixture::detach_head(&repo, id)?,
                _ => {}
            }
        }
        // Symbolic/duplicate tips must not repeat appearances. Non-commit tags are harmless.
        fixture::reference(
            &repo,
            "refs/remotes/origin/HEAD",
            gix::refs::Target::Symbolic("refs/remotes/origin/feature".try_into()?),
            gix::refs::transaction::PreviousValue::Any,
            "test",
        )?;
        fixture::tag(&repo, "tree", empty_tree, &sig, "tree tag")?;
        fixture::reference(
            &repo,
            "refs/tags/blob",
            shared_blob,
            gix::refs::transaction::PreviousValue::Any,
            "blob tag",
        )?;
        // A separate shallow tip inherits a blob from its unavailable parent.
        let shallow_id = fixture::commit(
            &repo,
            Some("refs/heads/shallow"),
            &sig,
            &sig,
            "shallow",
            &shared_tree,
            &[&shared],
        )?;
        fs::write(repo.git_dir().join("shallow"), format!("{shallow_id}\n"))?;
        expected.push(shallow_id.to_string());
        expected.sort();

        // Unborn HEAD must not prevent scanning the remaining refs either.
        for unborn in [false, true] {
            if unborn {
                fixture::set_head(&repo, "refs/heads/unborn")?;
            }
            let result = enumerate_git_branch_history(
                temp.path(),
                open_opts(repo.git_dir(), Options::isolated().open_path_as_is(true))?,
                None,
                Some(&base_id.to_string()),
                None,
                None,
                true,
                Some(Instant::now() + Duration::from_secs(60)),
            )?;
            let blobs = result.blobs;
            assert_eq!(blobs.len(), if unborn { 4 } else { 5 });
            let shared_blob = blobs
                .iter()
                .find(|blob| blob.blob_oid.as_slice() == shared_blob.as_bytes())
                .unwrap();
            let mut appearances: Vec<_> = shared_blob
                .first_seen
                .iter()
                .map(|a| a.commit_metadata.commit_id.to_string())
                .collect();
            appearances.sort();
            let mut expected_shared = vec![shared_id.to_string(), shallow_id.to_string()];
            expected_shared.sort();
            assert_eq!(appearances, expected_shared, "shared ancestry must be visited once");
            let mut actual: Vec<_> = blobs
                .iter()
                .flat_map(|b| b.first_seen.iter().map(|a| a.commit_metadata.commit_id.to_string()))
                .collect();
            actual.sort();
            actual.dedup();
            if unborn {
                assert_eq!(actual.len(), expected.len() - 1);
            } else {
                assert_eq!(actual, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn bare_branch_scan_ignores_index_and_preserves_changed_paths() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init_bare(temp.path())?;
        let signature = fixture::signature("tester", "tester@example.com");
        let shared = repo
            .write_blob(b"secret moved and copied without changing content")
            .map(gix::Id::detach)?;
        let old = repo.write_blob(b"old secret in modified file").map(gix::Id::detach)?;
        let new = repo.write_blob(b"new secret in modified file").map(gix::Id::detach)?;
        let deleted = repo.write_blob(b"deleted historical secret").map(gix::Id::detach)?;
        let excluded = repo.write_blob(b"excluded secret").map(gix::Id::detach)?;
        let mut nested = repo.empty_tree().edit()?;
        fixture::insert(&mut nested, "secret.txt", shared, 0o100644)?;
        let nested = nested.write()?.detach();
        let mut builder = repo.empty_tree().edit()?;
        fixture::insert(&mut builder, "old-dir", nested, 0o040000)?;
        fixture::insert(&mut builder, "modified.txt", old, 0o100644)?;
        fixture::insert(&mut builder, "deleted.txt", deleted, 0o100644)?;
        let root_tree = builder.write()?.detach();
        let root_id =
            fixture::commit(&repo, None, &signature, &signature, "root", &root_tree, &[])?;
        let root = root_id;
        builder.remove("old-dir")?;
        builder.remove("deleted.txt")?;
        fixture::insert(&mut builder, "new-dir", nested, 0o040000)?;
        fixture::insert(&mut builder, "copy.txt", shared, 0o100644)?;
        fixture::insert(&mut builder, "modified.txt", new, 0o100644)?;
        fixture::insert(&mut builder, "excluded.txt", excluded, 0o100644)?;
        let tip_tree = builder.write()?.detach();
        let tip_id = fixture::commit(
            &repo,
            Some("HEAD"),
            &signature,
            &signature,
            "tip",
            &tip_tree,
            &[&root],
        )?;
        // User diff preferences must not trigger similarity checks or index loading.
        fixture::config(&repo, "diff.renames", "copies")?;
        let mut excludes = globset::GlobSetBuilder::new();
        excludes.add(globset::Glob::new("excluded.txt")?);
        let excludes = std::sync::Arc::new(excludes.build()?);

        for corrupt_index in [false, true] {
            let index_path = repo.git_dir().join("index");
            if corrupt_index {
                fs::write(&index_path, b"deliberately invalid index")?;
            } else {
                assert!(!index_path.exists());
            }
            let open = || {
                open_opts(repo.git_dir(), Options::isolated().open_path_as_is(true))
                    .map_err(anyhow::Error::from)
            };
            let result = enumerate_git_diff_repo(
                temp.path(),
                open()?,
                GitDiffConfig {
                    since_ref: Some(root_id.to_string()),
                    branch_ref: tip_id.to_string(),
                    branch_root: None,
                    staged: false,
                },
                Some(excludes.clone()),
                true,
                Some(Instant::now() + Duration::from_secs(60)),
            )?;
            let blobs = result.blobs;
            let mut paths: Vec<_> = blobs
                .iter()
                .map(|blob| blob.first_seen[0].path.to_str_lossy().into_owned())
                .collect();
            paths.sort();
            assert_eq!(paths, ["copy.txt", "modified.txt", "new-dir/secret.txt"]);
            assert!(blobs.iter().all(|blob| blob.blob_oid.as_slice() != old.as_bytes()));

            let result = enumerate_git_branch_history(
                temp.path(),
                open()?,
                Some("HEAD"),
                None,
                None,
                Some(excludes.clone()),
                true,
                Some(Instant::now() + Duration::from_secs(60)),
            )?;
            let blobs = result.blobs;
            assert_eq!(blobs.len(), 4, "include modified and deleted historical blobs");
            let shared_blob =
                blobs.iter().find(|blob| blob.blob_oid.as_slice() == shared.as_bytes()).unwrap();
            let paths: Vec<_> = shared_blob
                .first_seen
                .iter()
                .map(|appearance| appearance.path.to_str_lossy().into_owned())
                .collect();
            assert_eq!(paths, ["copy.txt", "new-dir/secret.txt", "old-dir/secret.txt"]);
            if corrupt_index {
                assert_eq!(fs::read(index_path)?, b"deliberately invalid index");
            } else {
                assert!(!index_path.exists(), "scanning must not create an index");
            }
        }
        Ok(())
    }

    #[test]
    fn branch_history_scans_annotated_tag_at_shallow_boundary() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        let signature = fixture::signature("tester", "tester@example.com");
        fs::write(temp.path().join("secret.txt"), "a secret inherited from missing history")?;
        let mut index = fixture::index(&repo)?;
        fixture::stage(&repo, &mut index, Path::new("secret.txt"))?;
        let tree = fixture::write_tree(&repo, &index)?;
        let root_id = fixture::commit(&repo, None, &signature, &signature, "root", &tree, &[])?;
        let root = root_id;
        let tip_id =
            fixture::commit(&repo, Some("HEAD"), &signature, &signature, "tip", &tree, &[&root])?;
        let tip = tip_id;
        fixture::tag(&repo, "release", tip, &signature, "annotated tag")?;
        fs::write(repo.git_dir().join("shallow"), format!("{tip_id}\n"))?;

        let result = enumerate_git_branch_history(
            temp.path(),
            open_opts(repo.git_dir(), Options::isolated().open_path_as_is(true))?,
            Some("release"),
            None,
            None,
            None,
            true,
            Some(Instant::now() + Duration::from_secs(60)),
        )?;
        let blobs = result.blobs;
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].first_seen.len(), 1);
        assert_eq!(
            blobs[0].first_seen[0].commit_metadata.commit_id.to_string(),
            tip_id.to_string()
        );
        assert_eq!(blobs[0].first_seen[0].path.to_str_lossy(), "secret.txt");
        Ok(())
    }

    #[test]
    fn archive_entry_suffix_preserves_entry_component() {
        assert_eq!(
            super::archive_entry_suffix("dir/archive.zip!nested/secret.txt", "dir/archive.zip"),
            Some("!nested/secret.txt")
        );
        assert_eq!(
            super::archive_entry_suffix("archive.zip!nested/secret.txt", "other/archive.zip"),
            Some("!nested/secret.txt")
        );
    }

    #[test]
    fn archive_cycles_stop_but_identical_siblings_are_expanded() {
        for unlimited in [false, true] {
            let entries = vec![("first".into(), vec![1]), ("second".into(), vec![1])];
            let mut extractions = 0;
            let expanded: Vec<_> = super::expand_entries_with(
                Box::new(entries.into_iter()),
                None,
                crate::limits::ResourceLimits { unlimited },
                false,
                None,
                move |logical, data| {
                    extractions += 1;
                    assert!(extractions <= 4, "archive cycle was expanded again");
                    // A -> B -> A models a cycle without relying on a specific
                    // archive codec's ability to encode a quine.
                    let next = if data[0] == 1 { 2 } else { 1 };
                    Ok(Box::new(std::iter::once((format!("{logical}!child"), vec![next]))))
                },
            )
            .take(3)
            .collect();
            assert_eq!(
                expanded,
                vec![
                    ("first!child!child".into(), vec![1], Some("child".into())),
                    ("second!child!child".into(), vec![1], Some("child".into())),
                ]
            );
        }
    }

    #[test]
    fn lazy_archive_fallback_preserves_unreadable_and_empty_inputs() -> Result<()> {
        let empty_zip = ZipWriter::new(std::io::Cursor::new(Vec::new())).finish()?.into_inner();
        for bytes in [
            b"PK\x03\x04broken archive with raw content".to_vec(),
            b"plain content".to_vec(),
            empty_zip,
        ] {
            let entries = lazy_expand_entry(
                "fixture.zip".into(),
                bytes.clone(),
                Some(2),
                crate::limits::ResourceLimits::default(),
                Default::default(),
            )
            .map(|(logical, bytes, member, pages)| {
                assert!(pages.pages.is_empty());
                (logical, bytes, member)
            })
            .collect::<Vec<_>>();
            assert_eq!(entries, vec![("fixture.zip".into(), bytes, None)]);
        }
        Ok(())
    }

    #[test]
    fn git_pdf_expansion_uses_the_repository_control() -> Result<()> {
        use kingfisher_scanner::ScanControl;
        let hex: String =
            include_str!("../../crates/kingfisher-scanner/src/extraction/testdata/pages.pdf.hex")
                .split_whitespace()
                .collect();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
            .collect();
        let deadline = Instant::now();
        let control = ScanControl::default().with_deadline(deadline);
        for unlimited in [false, true] {
            let entries: Vec<_> = lazy_expand_entry(
                "fixture.pdf".into(),
                bytes.clone(),
                Some(1),
                crate::limits::ResourceLimits { unlimited },
                control.clone(),
            )
            .map(|(logical, bytes, member, pages)| {
                assert!(pages.pages.is_empty());
                (logical, bytes, member)
            })
            .collect();
            // The intermediate iterator preserves raw data; the Git fan-out boundary
            // checks its deadline and returns an error rather than scanning this data.
            assert_eq!(entries, vec![("fixture.pdf".into(), bytes.clone(), None)]);
        }
        assert!(
            super::check_repo_deadline(Some(deadline), Path::new("repo"), "git content extraction")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn archive_pdf_input_is_not_charged_twice_against_the_byte_limit() -> Result<()> {
        let hex: String =
            include_str!("../../crates/kingfisher-scanner/src/extraction/testdata/pages.pdf.hex")
                .split_whitespace()
                .collect();
        let bytes = kingfisher_core::hex::decode(&hex)?;
        let control = kingfisher_scanner::ScanControl::default();
        let resources = crate::limits::ResourceLimits::default();
        let expected = super::extract_pdf_text_from_bytes_with_budget(&bytes, 4096, &control)?;
        let output_size: usize = expected.iter().map(|(_, text)| text.len()).sum();
        let budget = bytes.len() + output_size;
        assert!(bytes.len() > budget / 2);
        assert_eq!(
            super::extract_archive_pdf_pages(&bytes, budget, resources, &control)?,
            expected
        );
        assert!(
            super::extract_archive_pdf_pages(&bytes, budget - 1, resources, &control)
                .unwrap_err()
                .is::<kingfisher_scanner::extraction::ExtractionLimitExceeded>()
        );
        Ok(())
    }

    #[test]
    fn archive_pdf_expansion_keeps_members_larger_than_half_the_tree_budget() -> Result<()> {
        let hex: String =
            include_str!("../../crates/kingfisher-scanner/src/extraction/testdata/pages.pdf.hex")
                .split_whitespace()
                .collect();
        let bytes = kingfisher_core::hex::decode(&hex)?;
        let control = kingfisher_scanner::ScanControl::default();
        let expected = super::extract_pdf_text_from_bytes_with_budget(&bytes, 4096, &control)?;
        let output_size: usize = expected.iter().map(|(_, text)| text.len()).sum();
        let budget = bytes.len() + output_size;
        assert!(bytes.len() > budget / 2);
        let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file("document.pdf", SimpleFileOptions::default())?;
        zip.write_all(&bytes)?;
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        tar.append_data(&mut header, "document.pdf", bytes.as_slice())?;
        // Exercise archive enumeration with the 128/256 MiB PDF budget
        // boundary scaled down to a tiny fixture.
        for (label, archive) in
            [("outer.zip", zip.finish()?.into_inner()), ("outer.tar", tar.into_inner()?)]
        {
            let mut entries = super::expand_entries_with_pdf_budget(
                Box::new(std::iter::once((label.into(), archive))),
                Some(1),
                crate::limits::ResourceLimits::default(),
                false,
                None,
                control.clone(),
                budget,
            );
            let (logical, raw, member, pages) = entries.next().unwrap();
            assert_eq!(logical, format!("{label}!document.pdf"));
            assert_eq!(member.as_deref(), Some("document.pdf"));
            assert_eq!(raw, bytes);
            assert_eq!(pages.pages, expected);
            assert!(entries.next().is_none());
        }
        Ok(())
    }

    #[test]
    fn standalone_git_pdf_has_independent_input_and_output_budgets() -> Result<()> {
        let hex: String =
            include_str!("../../crates/kingfisher-scanner/src/extraction/testdata/pages.pdf.hex")
                .split_whitespace()
                .collect();
        let bytes = kingfisher_core::hex::decode(&hex)?;
        let control = kingfisher_scanner::ScanControl::default();
        let budget = bytes.len();
        let expected = super::extract_pdf_text_from_bytes_with_budget(&bytes, budget, &control)?;
        let mut entries = super::expand_entries_with_pdf_budget(
            Box::new(std::iter::once(("document.pdf".into(), bytes))),
            Some(1),
            crate::limits::ResourceLimits::default(),
            false,
            None,
            control,
            budget,
        );
        let (_, _, member, pages) = entries.next().unwrap();
        assert_eq!(member, None);
        assert_eq!(pages.pages, expected);
        assert!(entries.next().is_none());
        Ok(())
    }

    #[test]
    fn concurrent_pdf_deadlines_claim_only_one_repository_diagnostic() {
        let flag = std::sync::atomic::AtomicBool::new(false);
        let control = kingfisher_scanner::ScanControl::default().with_deadline(Instant::now());
        let barrier = std::sync::Barrier::new(16);
        let errors: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        super::check_pdf_control(&control, Some(&flag)).unwrap_err()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(
            errors.iter().filter(|error| error.is::<kingfisher_scanner::ScanAborted>()).count(),
            1
        );
        assert_eq!(
            errors.iter().filter(|error| error.to_string() == "__timeout_silenced__").count(),
            15
        );
    }

    #[test]
    fn git_blob_loader_preserves_git_blob_id_for_large_blobs() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init_bare(temp.path())?;
        // Use a > 128 KiB blob so BlobId::new (first/last 64 KiB sample) differs from Git's OID.
        let mut payload = vec![b'x'; 200 * 1024];
        payload[100 * 1024] = b'Z';
        let oid = repo.write_blob(&payload)?.detach();
        let expected_id = super::BlobId::from(&oid);
        assert_ne!(
            super::BlobId::new(&payload),
            expected_id,
            "large blob must distinguish Git OID from sampled BlobId::new"
        );

        let blobs = vec![super::GitBlobMetadata {
            blob_oid: oid,
            indexed_size: std::num::NonZeroU64::new(payload.len() as u64),
            first_seen: Default::default(),
        }];
        let iter = super::GitRepoResultIter {
            inner: super::GitRepoResult { path: temp.path().to_owned(), repository: repo, blobs },
            path_selection: Default::default(),
            deadline: None,
            extract_archives: false,
            extraction_depth: None,
            resources: Default::default(),
            max_blob_size: Some(payload.len() as u64),
            _marker: std::marker::PhantomData,
        };
        let loaded: Vec<_> = iter.collect_all().into_iter().collect::<Result<_>>()?;
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].1.id(), expected_id);
        assert_eq!(loaded[0].1.bytes(), payload.as_slice());
        Ok(())
    }

    #[test]
    fn full_history_includes_packed_orphans_with_replace_refs() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init_bare(temp.path())?;
        let original = repo.write_blob(b"original")?.detach();
        let replacement = repo.write_blob(b"replacement")?.detach();
        fixture::reference(
            &repo,
            &format!("refs/replace/{original}"),
            replacement,
            gix::refs::transaction::PreviousValue::Any,
            "replace",
        )?;
        let orphan = repo.write_blob(b"packed dangling blob")?.detach();
        fixture::pack(&repo, &[orphan])?;
        let hex = orphan.to_string();
        fs::remove_file(repo.git_dir().join("objects").join(&hex[..2]).join(&hex[2..]))?;
        drop(repo);

        let repo = open_opts(temp.path(), Options::isolated().open_path_as_is(true))?;
        assert!(repo.objects.store_ref().replacements().next().is_some());
        let (_, plan) = super::git_history::plan_full_history(
            temp.path(),
            repo,
            2,
            true,
            None,
            None,
            true,
            None,
            None,
        )?;
        assert_eq!(plan.blobs.iter().filter(|b| b.id == orphan).count(), 1);
        Ok(())
    }

    #[test]
    fn branch_history_rejects_missing_parents_unless_shallow() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init_bare(temp.path())?;
        let signature = fixture::signature("tester", "tester@example.com");
        let missing = gix::ObjectId::from_hex(b"1111111111111111111111111111111111111111")?;
        let tree = repo.empty_tree().edit()?.write()?.detach();
        let tip = fixture::commit(
            &repo,
            Some("HEAD"),
            &signature,
            &signature,
            "tip",
            &tree,
            &[&missing],
        )?;
        let plan = || -> Result<_> {
            let repo = open_opts(temp.path(), Options::isolated().open_path_as_is(true))?;
            super::git_history::plan_full_history(
                temp.path(),
                repo,
                2,
                true,
                None,
                None,
                true,
                Some(tip),
                None,
            )
        };
        assert!(plan().is_err(), "an unreadable ancestor must not produce a clean scan");
        fs::write(repo.shallow_file()?, format!("{tip}\n"))?;
        assert_eq!(plan()?.1.commits, [tip]);
        Ok(())
    }

    #[test]
    fn plan_full_history_tracks_reachable_dangling_and_excluded_blobs() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        fixture::config(&repo, "user.name", "tester")?;
        fixture::config(&repo, "user.email", "tester@example.com")?;
        let sig = fixture::signature("tester", "tester@example.com");

        let reachable_oid = repo.write_blob(b"reachable-content")?.detach();
        let excluded_oid = repo.write_blob(b"excluded-content")?.detach();
        let dangling_blob_oid = repo.write_blob(b"dangling-loose-blob")?.detach();
        let dangling_commit_blob_oid = repo.write_blob(b"dangling-commit-blob")?.detach();

        let mut tree1 = repo.empty_tree().edit()?;
        fixture::insert(&mut tree1, "src/app.rs", reachable_oid, 0o100644)?;
        fixture::insert(&mut tree1, "ignored/secret.txt", excluded_oid, 0o100644)?;
        let tree1 = tree1.write()?.detach();
        let c1 = fixture::commit(&repo, Some("HEAD"), &sig, &sig, "first", &tree1, &[])?;

        // Copy reachable blob to a second path in a later commit.
        let mut tree2 = repo.empty_tree().edit()?;
        fixture::insert(&mut tree2, "src/app.rs", reachable_oid, 0o100644)?;
        fixture::insert(&mut tree2, "src/copy.rs", reachable_oid, 0o100644)?;
        fixture::insert(&mut tree2, "ignored/secret.txt", excluded_oid, 0o100644)?;
        let tree2 = tree2.write()?.detach();
        let _c2 = fixture::commit(&repo, Some("HEAD"), &sig, &sig, "second", &tree2, &[&c1])?;

        // Write an unreferenced commit with its own blob.
        let mut dtree = repo.empty_tree().edit()?;
        fixture::insert(&mut dtree, "orphan.txt", dangling_commit_blob_oid, 0o100644)?;
        let dtree = dtree.write()?.detach();
        let _dc = fixture::commit(&repo, None, &sig, &sig, "dangling", &dtree, &[])?;

        let mut excludes = globset::GlobSetBuilder::new();
        excludes.add(globset::Glob::new("ignored/**")?);
        let excludes = excludes.build()?;

        let (_, plan) = super::git_history::plan_full_history(
            temp.path(),
            open_opts(repo.git_dir(), Options::isolated().open_path_as_is(true))?,
            2,
            true,
            Some(&excludes),
            None,
            true,
            None,
            None,
        )?;

        let oids: std::collections::HashSet<_> = plan.blobs.iter().map(|b| b.id).collect();
        assert!(oids.contains(&reachable_oid), "reachable blob must be planned");
        assert!(oids.contains(&dangling_commit_blob_oid), "dangling commit blob must be planned");
        assert!(oids.contains(&dangling_blob_oid), "dangling loose blob must be planned");
        assert!(!oids.contains(&excluded_oid), "excluded tree blob must not leak as dangling");

        let reachable = plan.blobs.iter().find(|b| b.id == reachable_oid).unwrap();
        let paths: Vec<_> = plan
            .appearances(reachable)
            .map(|(_, p)| plan.paths[p as usize].to_str_lossy().into_owned())
            .collect();
        assert_eq!(paths, vec!["src/app.rs", "src/copy.rs"]);
        Ok(())
    }

    #[test]
    fn git_blob_archive_extraction_preserves_repo_relative_paths() -> Result<()> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut cursor);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);
            zip.start_file("nested/secret.txt", options)?;
            zip.write_all(b"token=not-a-real-secret")?;
            zip.finish()?;
        }

        let entries = lazy_expand_entry(
            "dir/payload.zip".into(),
            cursor.into_inner(),
            Some(1),
            crate::limits::ResourceLimits::default(),
            Default::default(),
        )
        .collect::<Vec<_>>();

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "dir/payload.zip!nested/secret.txt");
        assert_eq!(entries[0].1, b"token=not-a-real-secret");
        assert_eq!(entries[0].2.as_deref(), Some("nested/secret.txt"));
        Ok(())
    }

    #[test]
    fn staged_archives_preserve_long_attachment_names_only_in_logical_paths() -> Result<()> {
        use flate2::{Compression, write::GzEncoder};

        let name = format!("outer.msg!attachments/{}.gz", "x".repeat(260));
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(b"nested content")?;
        let compressed = encoder.finish()?;
        let members: Vec<_> =
            super::extract_archive_bytes(&name, &compressed, Default::default())?.collect();
        assert_eq!(members, [(format!("{name}!content"), b"nested content".to_vec())]);
        assert_eq!(super::archive_staged_name("mail.msg!attachments/CON.MSG"), "archive.msg");
        assert_eq!(super::archive_staged_name("mail.msg!attachments/a.TAR.GZ"), "archive.tar.gz");
        Ok(())
    }

    #[test]
    fn resident_tar_matches_staged_members_and_fallbacks() -> Result<()> {
        use flate2::{Compression, write::GzEncoder};

        fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(bytes)?;
            Ok(encoder.finish()?)
        }

        let mut archive = tar::Builder::new(Vec::new());
        for bytes in [b"first".as_slice(), b"second".as_slice()] {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(bytes.len() as u64);
            archive.append_data(&mut header, "nested/entry!literal.txt", bytes)?;
        }
        let archive = archive.into_inner()?;
        let mut invalid_path_archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        let invalid_path = b"file-with-directory-separator/";
        header.as_old_mut().name[..invalid_path.len()].copy_from_slice(invalid_path);
        header.set_mode(0o644);
        header.set_size(1);
        header.set_cksum();
        invalid_path_archive.append(&header, b"x".as_slice())?;
        let invalid_path_archive = invalid_path_archive.into_inner()?;
        let resources = crate::limits::ResourceLimits::default();
        for (case, data) in [
            ("duplicates", archive.as_slice()),
            ("truncated first member", &archive[..513]),
            ("truncated second member", &archive[..1537]),
            ("invalid header", b"incomplete TAR header".as_slice()),
            ("invalid file path", invalid_path_archive.as_slice()),
            ("empty archive", &[0; 1024]),
        ] {
            let compressed = gzip(data)?;
            for (logical, data) in [
                ("outer.zip!nested/input.tar", data),
                ("outer.zip!nested/input.tar.gz", compressed.as_slice()),
            ] {
                let actual: Vec<_> =
                    super::extract_archive_bytes(logical, data, resources)?.collect();
                let expected = super::extract_staged_archive_bytes(
                    logical,
                    &super::archive_staged_name(logical),
                    data,
                    resources,
                )?;
                assert_eq!(actual, expected, "{case} in {logical}");
                if case == "duplicates" {
                    assert_eq!(actual.len(), 2);
                    for (entry, contents) in actual.iter().zip([b"first".as_slice(), b"second"]) {
                        assert_eq!(entry.0, format!("{logical}!nested/entry!literal.txt"));
                        assert_eq!(entry.1, contents);
                    }
                }
            }
        }

        let mut corrupt = gzip(&archive)?;
        let checksum = corrupt.len() - 8;
        corrupt[checksum] ^= 1;
        let entries: Vec<_> = lazy_expand_entry(
            "input.tgz".into(),
            corrupt.clone(),
            Some(2),
            resources,
            Default::default(),
        )
        .map(|(path, bytes, member, _)| (path, bytes, member))
        .collect();
        assert_eq!(entries, [("input.tgz".into(), corrupt, None)]);
        Ok(())
    }

    #[test]
    fn git_blob_nested_archive_extraction_respects_depth() -> Result<()> {
        let mut inner_cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut inner_cursor);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);
            zip.start_file("nested/secret.txt", options)?;
            zip.write_all(b"nested archive content")?;
            zip.finish()?;
        }
        let inner_bytes = inner_cursor.into_inner();

        let mut outer_cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut outer_cursor);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);
            zip.start_file("inner.zip", options)?;
            zip.write_all(&inner_bytes)?;
            zip.finish()?;
        }
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(inner_bytes.len() as u64);
        tar.append_data(&mut header, "inner.zip", inner_bytes.as_slice())?;
        for (label, archive) in
            [("dir/outer.zip", outer_cursor.into_inner()), ("dir/outer.tar", tar.into_inner()?)]
        {
            let shallow = lazy_expand_entry(
                label.into(),
                archive.clone(),
                Some(1),
                crate::limits::ResourceLimits::default(),
                Default::default(),
            )
            .collect::<Vec<_>>();
            assert_eq!(shallow.len(), 1);
            assert_eq!(shallow[0].0, format!("{label}!inner.zip"));
            assert_eq!(shallow[0].1, inner_bytes);

            let deep = lazy_expand_entry(
                label.into(),
                archive,
                Some(2),
                crate::limits::ResourceLimits::default(),
                Default::default(),
            )
            .collect::<Vec<_>>();
            assert_eq!(deep.len(), 1);
            assert_eq!(deep[0].0, format!("{label}!inner.zip!nested/secret.txt"));
            assert_eq!(deep[0].1, b"nested archive content");
            assert_eq!(deep[0].2.as_deref(), Some("nested/secret.txt"));
        }

        Ok(())
    }

    fn collect_file_bytes(file: FileResult) -> Result<Vec<(std::path::PathBuf, Vec<u8>)>> {
        let iter = file
            .into_blob_iter(None, true, super::FileOpenMode::NoFollow)?
            .expect("file result should yield a blob");
        iter.collect_all()
            .into_iter()
            .map(|item| {
                let (origin, blob, _, _) = item?;
                let path = origin
                    .first()
                    .full_path()
                    .expect("file origin should preserve the filesystem path");
                Ok((path, blob.bytes().to_vec()))
            })
            .collect()
    }

    #[test]
    fn raw_file_scan_preserves_the_probed_prefix() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("ordinary.txt");
        for data in [&b""[..], b"a", b"abcd", b"abcde", b"prefix followed by content"] {
            fs::write(&path, data)?;
            let blobs = collect_file_bytes(FileResult {
                path: path.clone(),
                num_bytes: data.len() as u64,
                extract_archives: true,
                extraction_depth: Some(2),
                resources: crate::limits::ResourceLimits::default(),
            })?;
            assert_eq!(blobs, [(path.clone(), data.to_vec())]);
        }
        Ok(())
    }

    #[test]
    fn buffered_utf16_file_keeps_the_original_blob_id() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("document.txt");
        let bytes = [0xff, 0xfe, b'a', 0, b'b', 0, b'c', 0];
        fs::write(&path, bytes)?;
        let file = FileResult {
            path,
            num_bytes: 0,
            extract_archives: true,
            extraction_depth: Some(2),
            resources: crate::limits::ResourceLimits::default(),
        };
        let iter =
            file.into_blob_iter(None, true, super::FileOpenMode::NoFollow)?.expect("buffered file");
        let loaded = iter.collect_all();
        let (_, blob, _, _) = loaded[0].as_ref().unwrap();
        assert_eq!(blob.bytes(), b"abc");
        assert_eq!(blob.id(), super::BlobId::new(&bytes));
        Ok(())
    }

    #[test]
    fn buffered_read_rewinds_when_the_file_grows_past_its_reported_size() -> Result<()> {
        use std::io::{self, Cursor, Read, Seek, SeekFrom};

        struct ShortReads(Cursor<&'static [u8]>);

        impl Read for ShortReads {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let len = buffer.len().min(2);
                self.0.read(&mut buffer[..len])
            }
        }

        impl Seek for ShortReads {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.0.seek(pos)
            }
        }

        let mut reader = ShortReads(Cursor::new(b"grown"));
        assert!(super::read_small_file(&mut reader, 4)?.is_none());
        assert_eq!(reader.stream_position()?, 0);
        Ok(())
    }

    #[test]
    fn file_scan_checks_opened_size_before_extracting_zip_by_magic() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("payload");
        let mut zip = ZipWriter::new(fs::File::create(&path)?);
        zip.start_file("selected.txt", SimpleFileOptions::default())?;
        zip.write_all(b"archive member")?;
        let length = zip.finish()?.metadata()?.len();
        let queued = || FileResult {
            path: path.clone(),
            num_bytes: 0,
            extract_archives: true,
            extraction_depth: Some(2),
            resources: crate::limits::ResourceLimits::default(),
        };

        for selected in [false, true] {
            assert!(
                queued()
                    .into_blob_iter(Some(length - 1), selected, super::FileOpenMode::NoFollow)?
                    .is_none()
            );
            let blobs = queued()
                .into_blob_iter(Some(length), selected, super::FileOpenMode::NoFollow)?
                .expect("ZIP by magic");
            let blobs = blobs.collect_all();
            assert_eq!(blobs.len(), 1);
            assert_eq!(blobs[0].as_ref().unwrap().1.bytes(), b"archive member");
        }
        Ok(())
    }

    #[test]
    fn sqlite_extension_falls_back_to_raw_bytes_when_extraction_fails() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("not-a-database.db");
        let expected = b"ghp_not_really_sqlite_but_should_still_scan".to_vec();
        fs::write(&path, &expected)?;

        let blobs = collect_file_bytes(FileResult {
            path: path.clone(),
            num_bytes: expected.len() as u64,
            extract_archives: true,
            extraction_depth: Some(2),
            resources: crate::limits::ResourceLimits::default(),
        })?;

        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].0, path);
        assert_eq!(blobs[0].1, expected);
        Ok(())
    }

    #[test]
    fn nested_archive_entries_are_extracted_to_configured_depth() -> Result<()> {
        let dir = tempdir()?;
        let outer_path = dir.path().join("outer.zip");

        let mut inner_cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut inner_cursor);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);
            zip.start_file("nested/secret.txt", options)?;
            zip.write_all(b"nested archive content")?;
            zip.finish()?;
        }
        let inner_bytes = inner_cursor.into_inner();

        {
            let file = fs::File::create(&outer_path)?;
            let mut zip = ZipWriter::new(file);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);
            zip.start_file("inner.zip", options)?;
            zip.write_all(&inner_bytes)?;
            zip.finish()?;
        }

        let shallow = collect_file_bytes(FileResult {
            path: outer_path.clone(),
            num_bytes: fs::metadata(&outer_path)?.len(),
            extract_archives: true,
            extraction_depth: Some(1),
            resources: crate::limits::ResourceLimits::default(),
        })?;
        assert_eq!(shallow.len(), 1);
        assert_eq!(shallow[0].0, PathBuf::from(format!("{}!inner.zip", outer_path.display())));
        assert_eq!(shallow[0].1, inner_bytes);

        let deep = collect_file_bytes(FileResult {
            path: outer_path.clone(),
            num_bytes: fs::metadata(&outer_path)?.len(),
            extract_archives: true,
            extraction_depth: Some(2),
            resources: crate::limits::ResourceLimits::default(),
        })?;
        assert_eq!(deep.len(), 1);
        assert_eq!(
            deep[0].0,
            PathBuf::from(format!("{}!inner.zip!nested/secret.txt", outer_path.display()))
        );
        assert_eq!(deep[0].1, b"nested archive content");

        Ok(())
    }

    #[test]
    fn compressed_archives_fall_back_to_raw_bytes_when_extraction_fails() -> Result<()> {
        let dir = tempdir()?;

        for (name, expected) in [
            ("broken.zip", b"not-a-real-zip".to_vec()),
            ("broken.asar", b"not-a-real-asar".to_vec()),
        ] {
            let path = dir.path().join(name);
            fs::write(&path, &expected)?;

            let blobs = collect_file_bytes(FileResult {
                path: path.clone(),
                num_bytes: expected.len() as u64,
                extract_archives: true,
                extraction_depth: Some(2),
                resources: crate::limits::ResourceLimits::default(),
            })?;

            assert_eq!(blobs.len(), 1, "{} should fall back to raw bytes", name);
            assert_eq!(blobs[0].0, path);
            assert_eq!(blobs[0].1, expected);
        }

        Ok(())
    }

    #[test]
    fn pyc_without_extractable_strings_falls_back_to_raw_bytes() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("empty.pyc");
        let mut expected = vec![0x55, 0x0D, b'\r', b'\n'];
        expected.extend_from_slice(&[0; 12]);
        fs::write(&path, &expected)?;

        let blobs = collect_file_bytes(FileResult {
            path: path.clone(),
            num_bytes: expected.len() as u64,
            extract_archives: true,
            extraction_depth: Some(2),
            resources: crate::limits::ResourceLimits::default(),
        })?;

        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].0, path);
        assert_eq!(blobs[0].1, expected);
        Ok(())
    }

    #[test]
    fn sqlite_with_no_user_tables_falls_back_to_raw_bytes() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("empty.db");
        Connection::open(&path)?;
        let expected = fs::read(&path)?;

        let blobs = collect_file_bytes(FileResult {
            path: path.clone(),
            num_bytes: expected.len() as u64,
            extract_archives: true,
            extraction_depth: Some(2),
            resources: crate::limits::ResourceLimits::default(),
        })?;

        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].0, path);
        assert_eq!(blobs[0].1, expected);
        Ok(())
    }
}

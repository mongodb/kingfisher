//! Filesystem enumeration and Git repository opening for application scans.

use std::{
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use anyhow::{Context, Result, bail};
use crossbeam_channel::Sender;
pub use gix::{self, Repository, ThreadSafeRepository};
use gix::{open::Options, open_opts};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use log::debug;

use crate::{cli, limits, scanner::git_packed::BoundedPackCache};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitignoreMatch {
    None,
    Ignore,
    Whitelist,
}

impl GitignoreMatch {
    #[inline]
    pub fn is_ignore(self) -> bool {
        matches!(self, Self::Ignore)
    }

    #[inline]
    pub fn is_whitelist(self) -> bool {
        matches!(self, Self::Whitelist)
    }

    #[inline]
    pub fn is_none(self) -> bool {
        matches!(self, Self::None)
    }
}

#[derive(Clone)]
struct GitignoreRuleSpec {
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

/// Builder for a compiled `.gitignore`-compatible rule matcher backed by `globset`.
#[derive(Clone)]
pub struct GitignoreBuilder {
    root: PathBuf,
    rules: Vec<GitignoreRuleSpec>,
}

impl GitignoreBuilder {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self { root: root.as_ref().to_path_buf(), rules: Vec::new() }
    }

    pub fn add(&mut self, path: impl AsRef<Path>) -> Option<anyhow::Error> {
        let path = path.as_ref();
        let contents = match fs::read_to_string(path)
            .with_context(|| format!("failed to read ignore file {}", path.display()))
        {
            Ok(c) => c,
            Err(err) => return Some(err),
        };
        for line in contents.lines() {
            if let Err(err) = self.add_line(Some(path.to_path_buf()), line) {
                return Some(err);
            }
        }
        None
    }

    pub fn add_line(&mut self, _from: Option<PathBuf>, line: &str) -> Result<&mut Self> {
        let line = line.strip_suffix('\r').unwrap_or(line);
        // Strip unescaped trailing spaces while keeping `\ ` escapes intact.
        let mut end = line.len();
        let bytes = line.as_bytes();
        while end > 0 && bytes[end - 1] == b' ' {
            let mut backslashes = 0usize;
            let mut idx = end - 1;
            while idx > 0 && bytes[idx - 1] == b'\\' {
                backslashes += 1;
                idx -= 1;
            }
            if backslashes % 2 == 1 {
                break;
            }
            end -= 1;
        }
        let line = &line[..end];
        if line.is_empty() || line.starts_with('#') {
            return Ok(self);
        }

        let (negated, rest) = if let Some(stripped) = line.strip_prefix('!') {
            (true, stripped)
        } else if let Some(stripped) = line.strip_prefix("\\#").or_else(|| line.strip_prefix("\\!"))
        {
            let prefix = &line[1..2];
            // Handled below via unescaping.
            let _ = (prefix, stripped);
            (false, line)
        } else {
            (false, line)
        };

        // Unescape `\#`, `\!`, and `\ `.
        let mut cleaned = String::with_capacity(rest.len());
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\\'
                && let Some(&next) = chars.peek()
                && matches!(next, '#' | '!' | ' ')
            {
                cleaned.push(next);
                chars.next();
                continue;
            }
            cleaned.push(ch);
        }

        if cleaned.is_empty() {
            return Ok(self);
        }

        let (dir_only, pat) = match cleaned.strip_suffix('/') {
            Some(stripped) => (true, stripped),
            None => (false, cleaned.as_str()),
        };
        if pat.is_empty() {
            return Ok(self);
        }

        let anchored = pat.contains('/');
        let pat = pat.strip_prefix('/').unwrap_or(pat);
        if pat.is_empty() {
            return Ok(self);
        }

        // Validate glob syntax eagerly so `add`/`add_line` reports invalid patterns.
        GlobBuilder::new(pat).literal_separator(true).build()?;

        self.rules.push(GitignoreRuleSpec {
            pattern: pat.to_string(),
            negated,
            dir_only,
            anchored,
        });
        Ok(self)
    }

    pub fn build(&self) -> Result<Gitignore> {
        let mut builder = GlobSetBuilder::new();
        let mut meta = Vec::with_capacity(self.rules.len() * 2);
        let empty_root = self.root.as_os_str().is_empty();
        for (rule_order, rule) in self.rules.iter().enumerate() {
            let primary = GlobBuilder::new(&rule.pattern).literal_separator(true).build()?;
            builder.add(primary);
            meta.push((rule_order, rule.negated, rule.dir_only));

            if !rule.anchored || empty_root {
                let nested_pat = format!("**/{}", rule.pattern);
                let nested = GlobBuilder::new(&nested_pat).literal_separator(true).build()?;
                builder.add(nested);
                meta.push((rule_order, rule.negated, rule.dir_only));
            }
        }
        Ok(Gitignore { root: self.root.clone(), globset: builder.build()?, meta })
    }
}

/// Compiled `.gitignore`-compatible matcher.
#[derive(Clone)]
pub struct Gitignore {
    root: PathBuf,
    globset: GlobSet,
    meta: Vec<(usize, bool, bool)>,
}

impl Gitignore {
    pub fn matched(&self, path: impl AsRef<Path>, is_dir: bool) -> GitignoreMatch {
        if self.meta.is_empty() {
            return GitignoreMatch::None;
        }
        let path = path.as_ref();
        let stripped = if !self.root.as_os_str().is_empty() {
            path.strip_prefix(&self.root).unwrap_or(path)
        } else {
            path
        };
        let raw = stripped.to_string_lossy();
        let normalized = if cfg!(windows) && raw.contains('\\') {
            std::borrow::Cow::Owned(raw.replace('\\', "/"))
        } else {
            raw
        };
        let candidate = normalized.trim_start_matches('/');
        let matches = self.globset.matches(candidate);
        let mut best: Option<(usize, bool)> = None;
        for idx in matches {
            let (order, negated, dir_only) = self.meta[idx];
            if dir_only && !is_dir {
                continue;
            }
            if best.is_none_or(|(best_order, _)| order >= best_order) {
                best = Some((order, negated));
            }
        }
        match best {
            None => GitignoreMatch::None,
            Some((_, true)) => GitignoreMatch::Whitelist,
            Some((_, false)) => GitignoreMatch::Ignore,
        }
    }
}

/// Directory entry yielded to `FilesystemEnumerator::filter_entry`.
#[derive(Debug, Clone)]
pub struct DirEntry {
    path: PathBuf,
    depth: usize,
    file_type: Option<fs::FileType>,
    follow_links: bool,
}

impl DirEntry {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file_name(&self) -> &OsStr {
        self.path.file_name().unwrap_or_else(|| self.path.as_os_str())
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn file_type(&self) -> Option<fs::FileType> {
        self.file_type
    }

    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        if self.follow_links { fs::metadata(&self.path) } else { fs::symlink_metadata(&self.path) }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkState {
    Continue,
    Skip,
    Quit,
}

const DEFAULT_GIX_PACK_CACHE_BYTES: usize = 96 * 1024 * 1024;
const MIN_GIX_PACK_CACHE_BYTES: usize = 16 * 1024 * 1024;
const TOTAL_GIX_PACK_CACHE_BUDGET_BYTES: usize = 256 * 1024 * 1024;
const MAX_REPO_PACK_CACHE_BUDGET_BYTES: usize = 512 * 1024 * 1024;
const DEFAULT_GIX_PACK_CACHE_KEY: &str = "gitoxide.core.deltaBaseCacheLimit";

pub(crate) fn gix_pack_cache_bytes_for_threads(num_threads: usize) -> usize {
    (TOTAL_GIX_PACK_CACHE_BUDGET_BYTES / num_threads.max(1))
        .clamp(MIN_GIX_PACK_CACHE_BYTES, DEFAULT_GIX_PACK_CACHE_BYTES)
}

fn configure_default_pack_cache(repo: &mut Repository) {
    let config = repo.config_snapshot();
    // Honor the same trusted core setting that gix used at open, including
    // zero to disable the cache, while clamping hostile multi-GiB values.
    if let Some(explicit) = config
        .plumbing()
        .integer_filter("core.deltaBaseCacheLimit", gix::config::section::is_trusted)
        .ok()
        .flatten()
        .and_then(|bytes| usize::try_from(bytes).ok())
    {
        if explicit > 0 {
            let clamped = explicit.min(MAX_REPO_PACK_CACHE_BUDGET_BYTES);
            repo.objects.set_pack_cache(move || {
                Box::new(BoundedPackCache::new(clamped, clamped.saturating_sub(1)))
            });
        }
        return;
    }
    let Some(limit) = config
        .plumbing()
        .integer_filter(DEFAULT_GIX_PACK_CACHE_KEY, |meta| meta.source == gix::config::Source::Api)
        .ok()
        .flatten()
        .and_then(|bytes| usize::try_from(bytes).ok())
        .filter(|&bytes| bytes != 0)
    else {
        return;
    };
    repo.objects
        .set_pack_cache(move || Box::new(BoundedPackCache::new(limit, limit.saturating_sub(1))));
}

pub(crate) fn scan_repo_from_sync(repo: &ThreadSafeRepository) -> Repository {
    let mut repo = repo.to_thread_local();
    configure_default_pack_cache(&mut repo);
    repo
}

#[derive(Clone)]
pub struct GitDiffConfig {
    pub since_ref: Option<String>,
    pub branch_ref: String,
    pub branch_root: Option<String>,
    pub staged: bool,
}

pub enum FoundInput {
    File(FileResult),
    Directory(DirectoryResult),
    EnumeratorFile(EnumeratorFileResult),
}

pub struct FileResult {
    pub path: PathBuf,
    pub num_bytes: u64,
    pub extract_archives: bool,
    pub extraction_depth: Option<usize>,
    pub resources: limits::ResourceLimits,
}

pub struct EnumeratorFileResult {
    pub path: PathBuf,
}

pub struct DirectoryResult {
    pub path: PathBuf,
}

pub type Output = Sender<FoundInput>;

struct Visitor<'t> {
    max_file_size: Option<u64>,
    modified_after: Option<SystemTime>,
    defer_file_size: bool,
    extract_archives: bool,
    extraction_depth: Option<usize>,
    resources: limits::ResourceLimits,
    output: &'t Output,
}

impl<'t> Visitor<'t> {
    #[inline]
    fn file_too_big(&self, size: u64) -> bool {
        match self.max_file_size {
            Some(max_size) => size > max_size,
            None => false,
        }
    }

    fn found_file(&self, r: FileResult) {
        let _ = self.output.send(FoundInput::File(r));
    }

    fn found_directory(&self, r: DirectoryResult) {
        let _ = self.output.send(FoundInput::Directory(r));
    }

    fn visit(&mut self, result: Result<DirEntry, io::Error>) -> WalkState {
        let entry = match result {
            Ok(e) => e,
            Err(e) => {
                debug!("Skipping entry: {e}");
                return WalkState::Continue;
            }
        };

        let path = entry.path();
        // On Unix the walker reports an explicitly named symlink's target type but its
        // metadata describes the link. Preserve the eager walk's treatment of root links.
        let defer_file_size = self.defer_file_size && (cfg!(windows) || entry.depth() > 0);
        let (file_type, num_bytes, modified) = match entry.file_type() {
            // Directories and symlinks never need eager metadata when size checks are deferred,
            // and files can defer size validation to open time unless --modified-after is set.
            Some(file_type)
                if defer_file_size && (!file_type.is_file() || self.modified_after.is_none()) =>
            {
                (file_type, 0, None)
            }
            _ => {
                // Direct Windows inputs follow root links, matching `ExplicitWindowsPath`.
                let metadata = if cfg!(windows) && self.defer_file_size && entry.depth() == 0 {
                    fs::metadata(path)
                } else {
                    entry.metadata()
                };
                match metadata {
                    Ok(md) => {
                        let modified = self.modified_after.and_then(|_| match md.modified() {
                            Ok(ts) => Some(ts),
                            Err(e) => {
                                debug!(
                                    "Could not read modification time for {}: {e}",
                                    path.display()
                                );
                                None
                            }
                        });
                        (md.file_type(), md.len(), modified)
                    }
                    Err(e) => {
                        debug!("Skipping {}: {e}", path.display());
                        return WalkState::Continue;
                    }
                }
            }
        };

        if file_type.is_file() {
            if let (Some(cutoff), Some(mtime)) = (self.modified_after, modified)
                && mtime <= cutoff
            {
                debug!(
                    "Skipping {}: modified at or before --modified-after cutoff",
                    path.display()
                );
            } else if self.file_too_big(num_bytes) {
                debug!("Skipping {}: size {num_bytes} too big", path.display());
            } else {
                self.found_file(FileResult {
                    path: path.to_owned(),
                    num_bytes,
                    extract_archives: self.extract_archives,
                    extraction_depth: self.extraction_depth,
                    resources: self.resources,
                });
            }
        } else if file_type.is_dir() {
            self.found_directory(DirectoryResult { path: path.to_owned() });
        } else if file_type.is_symlink() {
            // Ignored; if follow_symlinks was set, we'd see the pointed-to entry instead.
        } else {
            debug!("Unhandled type for {}", path.display());
        }

        WalkState::Continue
    }
}

type EntryFilter = Arc<dyn Fn(&DirEntry) -> bool + Send + Sync>;

pub struct FilesystemEnumerator {
    roots: Vec<PathBuf>,
    threads: usize,
    follow_links: bool,
    filter: Option<EntryFilter>,
    gitignore_builder: GitignoreBuilder,
    has_ignores: bool,
    max_file_size: Option<u64>,
    modified_after: Option<SystemTime>,
    collect_git_metadata: bool,
    enumerate_git_history: bool,
    extract_archives: bool,
    extraction_depth: Option<usize>,
    resources: limits::ResourceLimits,
    no_dedup: bool,
    exclude_globset: Option<Arc<GlobSet>>,
}

impl FilesystemEnumerator {
    pub const DEFAULT_ENUMERATE_GIT_HISTORY: bool = true;
    pub const DEFAULT_FOLLOW_LINKS: bool = false;
    pub const DEFAULT_MAX_FILESIZE: u64 = 100 * 1024 * 1024;

    pub fn new<T: AsRef<Path>>(inputs: &[T], args: &cli::commands::scan::ScanArgs) -> Result<Self> {
        if inputs.is_empty() {
            bail!("No inputs provided");
        }
        let roots = inputs.iter().map(|p| p.as_ref().to_path_buf()).collect();

        let max_file_size = args.content_filtering_args.max_file_size_bytes();
        let modified_after = args.content_filtering_args.modified_after_system_time();

        Ok(Self {
            roots,
            threads: 0,
            follow_links: Self::DEFAULT_FOLLOW_LINKS,
            filter: None,
            gitignore_builder: GitignoreBuilder::new(""),
            has_ignores: false,
            max_file_size,
            modified_after,
            collect_git_metadata: args.input_specifier_args.commit_metadata,
            enumerate_git_history: Self::DEFAULT_ENUMERATE_GIT_HISTORY,
            extract_archives: !args.content_filtering_args.no_extract_archives,
            extraction_depth: args.content_filtering_args.archive_depth(),
            resources: args.content_filtering_args.resource_limits(),
            no_dedup: args.no_dedup,
            exclude_globset: None,
        })
    }

    pub fn no_dedup(&mut self, no_dedup: bool) -> &mut Self {
        self.no_dedup = no_dedup;
        self
    }

    pub fn threads(&mut self, threads: usize) -> &mut Self {
        self.threads = threads;
        self
    }

    pub fn add_ignore<T: AsRef<Path>>(&mut self, path: T) -> Result<&mut Self> {
        let path = path.as_ref();
        if let Some(e) = self.gitignore_builder.add(path) {
            return Err(e);
        }
        self.has_ignores = true;
        Ok(self)
    }

    pub fn follow_links(&mut self, follow_links: bool) -> &mut Self {
        self.follow_links = follow_links;
        self
    }

    pub fn max_filesize(&mut self, max_filesize: Option<u64>) -> &mut Self {
        self.max_file_size = max_filesize;
        self
    }

    pub fn modified_after(&mut self, modified_after: Option<SystemTime>) -> &mut Self {
        self.modified_after = modified_after;
        self
    }

    pub fn collect_git_metadata(&mut self, collect: bool) -> &mut Self {
        self.collect_git_metadata = collect;
        self
    }

    pub fn enumerate_git_history(&mut self, enumerate: bool) -> &mut Self {
        self.enumerate_git_history = enumerate;
        self
    }

    pub fn filter_entry<P>(&mut self, filter: P) -> &mut Self
    where
        P: Fn(&DirEntry) -> bool + Send + Sync + 'static,
    {
        self.filter = Some(Arc::new(filter));
        self
    }

    pub fn set_exclude_patterns(&mut self, patterns: &[String]) -> Result<&mut Self> {
        let globset = build_exclude_globset(patterns)?;
        Ok(self.set_exclude_globset(globset))
    }

    pub(crate) fn set_exclude_globset(&mut self, globset: Option<Arc<GlobSet>>) -> &mut Self {
        let Some(globset) = globset else {
            return self;
        };
        self.exclude_globset = Some(globset.clone());
        self.filter_entry(move |entry| {
            let path = entry.path();
            let matches = globset.is_match(path);
            if matches {
                debug!("Skipping {} due to --exclude", path.display());
            }
            !matches
        });
        self
    }

    /// Prune repository subtrees from a grouped filesystem root while keeping
    /// the existing `--exclude` predicate active.
    pub fn set_repository_excludes(&mut self, repositories: Vec<PathBuf>) -> &mut Self {
        let exclude_globset = self.exclude_globset.clone();
        self.filter_entry(move |entry| {
            let path = entry.path();
            let excluded = exclude_globset.as_ref().is_some_and(|globset| globset.is_match(path))
                || repositories.iter().any(|repository| path.starts_with(repository));
            if excluded {
                debug!("Skipping {} during grouped filesystem scan", path.display());
            }
            !excluded
        });
        self
    }

    pub fn exclude_globset(&self) -> Option<Arc<GlobSet>> {
        self.exclude_globset.clone()
    }

    pub fn gitignore(&self) -> Result<Gitignore> {
        self.gitignore_builder.build()
    }

    pub fn run(&self, output: Output) -> Result<()> {
        self.run_with_visitor(output, false)
    }

    // The CLI validates each file when it opens it. The public `run` method
    // populates `FileResult::num_bytes` for callers that enumerate without loading.
    #[cfg(test)]
    pub(crate) fn run_with_deferred_file_size(&self, output: Output) -> Result<()> {
        self.run_with_visitor(output, true)
    }

    fn run_with_visitor(&self, output: Output, defer_file_size: bool) -> Result<()> {
        struct WalkJob {
            dir: PathBuf,
            depth: usize,
            ancestors: Arc<Vec<PathBuf>>,
            send: Sender<WalkJob>,
        }

        let gitignore = if self.has_ignores { Some(self.gitignore_builder.build()?) } else { None };
        let filter = self.filter.as_ref();
        let follow_links = self.follow_links;
        let num_threads =
            if self.threads == 0 { crate::util::current_scan_threads() } else { self.threads }
                .max(1);

        let make_visitor = || Visitor {
            max_file_size: self.max_file_size,
            modified_after: self.modified_after,
            defer_file_size,
            extract_archives: self.extract_archives,
            extraction_depth: self.extraction_depth,
            resources: self.resources,
            output: &output,
        };

        let (tx, rx) = crossbeam_channel::unbounded::<WalkJob>();
        let mut root_visitor = make_visitor();

        for root in &self.roots {
            let root_md = if follow_links || (cfg!(windows) && defer_file_size) {
                fs::metadata(root)
            } else {
                fs::symlink_metadata(root)
            };
            let md = match root_md {
                Ok(md) => md,
                Err(err) => {
                    root_visitor.visit(Err(err));
                    continue;
                }
            };
            let file_type = md.file_type();
            let entry =
                DirEntry { path: root.clone(), depth: 0, file_type: Some(file_type), follow_links };
            if let Some(f) = filter
                && !f(&entry)
            {
                continue;
            }
            let is_dir = file_type.is_dir();
            root_visitor.visit(Ok(entry));
            if is_dir {
                let ancestors = if follow_links {
                    let mut v = Vec::with_capacity(1);
                    if let Ok(canon) = fs::canonicalize(root) {
                        v.push(canon);
                    }
                    Arc::new(v)
                } else {
                    Arc::new(Vec::new())
                };
                let _ =
                    tx.send(WalkJob { dir: root.clone(), depth: 1, ancestors, send: tx.clone() });
            }
        }
        drop(tx);

        let process_dir = |visitor: &mut Visitor<'_>, job: WalkJob| {
            let read_dir = match fs::read_dir(&job.dir) {
                Ok(rd) => rd,
                Err(err) => {
                    visitor.visit(Err(err));
                    return;
                }
            };
            for item in read_dir {
                let raw = match item {
                    Ok(e) => e,
                    Err(err) => {
                        visitor.visit(Err(err));
                        continue;
                    }
                };
                let path = raw.path();
                let raw_ft = raw.file_type().ok();
                let effective_ft = if follow_links && raw_ft.is_none_or(|ft| ft.is_symlink()) {
                    match fs::metadata(&path) {
                        Ok(md) => Some(md.file_type()),
                        Err(err) => {
                            visitor.visit(Err(err));
                            continue;
                        }
                    }
                } else {
                    raw_ft
                };
                let is_dir = effective_ft.is_some_and(|ft| ft.is_dir());

                if let Some(gi) = &gitignore
                    && gi.matched(&path, is_dir).is_ignore()
                {
                    continue;
                }

                let entry = DirEntry {
                    path: path.clone(),
                    depth: job.depth,
                    file_type: effective_ft,
                    follow_links,
                };
                if let Some(f) = filter
                    && !f(&entry)
                {
                    continue;
                }

                visitor.visit(Ok(entry));

                if is_dir {
                    let next_ancestors = if follow_links {
                        match fs::canonicalize(&path) {
                            Ok(canon) => {
                                if job.ancestors.iter().any(|a| a == &canon) {
                                    debug!("Skipping symlink cycle at {}", path.display());
                                    continue;
                                }
                                let mut next = Vec::with_capacity(job.ancestors.len() + 1);
                                next.extend(job.ancestors.iter().cloned());
                                next.push(canon);
                                Arc::new(next)
                            }
                            Err(err) => {
                                debug!(
                                    "Could not canonicalize followed directory {}: {err}",
                                    path.display()
                                );
                                Arc::clone(&job.ancestors)
                            }
                        }
                    } else {
                        Arc::clone(&job.ancestors)
                    };
                    let _ = job.send.send(WalkJob {
                        dir: path,
                        depth: job.depth + 1,
                        ancestors: next_ancestors,
                        send: job.send.clone(),
                    });
                }
            }
        };

        if num_threads <= 1 {
            for job in rx {
                process_dir(&mut root_visitor, job);
            }
        } else {
            std::thread::scope(|scope| {
                for _ in 0..num_threads {
                    let rx = rx.clone();
                    scope.spawn(move || {
                        let mut visitor = make_visitor();
                        for job in rx {
                            process_dir(&mut visitor, job);
                        }
                    });
                }
                drop(rx);
            });
        }

        Ok(())
    }
}

/// Builds the `--exclude` match set shared by the filesystem walker and any
/// pre-scan traversal, so both skip exactly the same trees.
///
/// Returns `None` when no patterns are configured. Literal patterns (no glob
/// characters) also exclude a directory of that name anywhere in the tree, so
/// `--exclude=.git` skips the entire `.git` directory subtree no matter where
/// it appears.
pub(crate) fn build_exclude_globset(
    patterns: &[String],
) -> Result<Option<std::sync::Arc<globset::GlobSet>>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = if pat.contains("**/") {
            GlobBuilder::new(pat).literal_separator(true).build()?
        } else {
            Glob::new(pat)?
        };
        builder.add(glob);
        if !pat.contains('*') && !pat.contains('?') && !pat.contains('[') {
            let base = pat.trim_end_matches('/');
            builder.add(GlobBuilder::new(&format!("**/{}", base)).literal_separator(true).build()?);
            builder
                .add(GlobBuilder::new(&format!("**/{}/**", base)).literal_separator(true).build()?);
        }
    }
    Ok(Some(std::sync::Arc::new(builder.build()?)))
}

/// Opens the given Git repository if it exists, returning None if not.
pub fn open_git_repo(path: &Path) -> Result<Option<Repository>> {
    open_git_repo_with_options(path, true)
}

/// Opens the given Git repository with explicit control over the
/// `open_path_as_is` option, returning None if not.
pub fn open_git_repo_with_options(
    path: &Path,
    open_path_as_is: bool,
) -> Result<Option<Repository>> {
    // gix creates one delta-base cache for every thread-local repository handle. Keep the
    // aggregate cache footprint bounded as scan parallelism grows instead of multiplying its
    // 96 MiB default by every Rayon worker.
    let pack_cache_bytes = gix_pack_cache_bytes_for_threads(crate::util::current_scan_threads());
    let pack_cache_override = format!("{DEFAULT_GIX_PACK_CACHE_KEY}={pack_cache_bytes}");
    let opts = Options::isolated()
        .config_overrides([pack_cache_override])
        .open_path_as_is(open_path_as_is);
    match open_opts(path, opts) {
        // gix 0.90 wraps discovery failures in an outer NotFound classification.
        // A candidate's unreadable HEAD can carry PermissionDenied underneath;
        // this still means discovery did not identify a repository (as before
        // the upgrade). Do not apply that fallback to configuration/open errors
        // or to explicit corruption, even when they contain a NotFound cause.
        Err(err) if is_non_repository_discovery_error(&err) => Ok(None),
        Err(err) => Err(err.into()),
        Ok(mut repo) => {
            configure_default_pack_cache(&mut repo);
            Ok(Some(repo))
        }
    }
}

fn is_non_repository_discovery_error(error: &gix::Error) -> bool {
    error.classify().next().is_some_and(|class| class.class() == gix::error::Class::NotFound)
        && matches!(
            error.dominant_class(),
            Some(gix::error::Class::NotFound | gix::error::Class::PermissionDenied)
        )
}

#[cfg(test)]
mod removal_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn gix_pack_cache_uses_a_bounded_process_budget() {
        assert_eq!(gix_pack_cache_bytes_for_threads(1), DEFAULT_GIX_PACK_CACHE_BYTES);
        assert_eq!(gix_pack_cache_bytes_for_threads(4), 64 * 1024 * 1024);
        assert_eq!(gix_pack_cache_bytes_for_threads(16), MIN_GIX_PACK_CACHE_BYTES);
        assert_eq!(gix_pack_cache_bytes_for_threads(32), MIN_GIX_PACK_CACHE_BYTES);
        assert_eq!(gix_pack_cache_bytes_for_threads(128), MIN_GIX_PACK_CACHE_BYTES);
    }

    #[test]
    fn scan_pack_cache_keeps_recent_small_entries_without_copying_oversize_entries() {
        use gix::{object::Kind, odb::pack::cache::DecodeEntry};
        let limit = 1024;
        let mut cache = BoundedPackCache::new(limit, limit - 1);
        for offset in 0..100 {
            cache.put(1, offset, &[1, 2], Kind::Blob, 3);
        }
        cache.put(1, 100, &[0; 1024], Kind::Blob, 3);
        let mut out = Vec::new();
        assert_eq!(cache.get(1, 100, &mut out), None);
        assert_eq!(cache.get(1, 0, &mut out), Some((Kind::Blob, 3)));
        assert_eq!(out, [1, 2]);
        assert_eq!(cache.get(2, 0, &mut out), None);
    }

    #[test]
    fn scan_pack_cache_respects_explicit_repository_limits() -> Result<()> {
        for (limit, enabled) in [(0, false), (8 * 1024, true)] {
            let temp = tempdir()?;
            let repo = gix::init_bare(temp.path())?;
            let config_path = repo.git_dir().join("config");
            drop(repo);
            let mut config = std::fs::read_to_string(&config_path)?;
            config.push_str(&format!("\n[core]\n\tdeltaBaseCacheLimit = {limit}\n"));
            std::fs::write(config_path, config)?;
            let repo = open_git_repo(temp.path())?.expect("bare repository");
            assert_eq!(repo.objects.has_pack_cache(), enabled);
            let worker_repo = scan_repo_from_sync(&repo.into_sync());
            assert_eq!(worker_repo.objects.has_pack_cache(), enabled);
        }
        Ok(())
    }

    #[test]
    fn open_git_repo_returns_none_for_non_repositories() -> Result<()> {
        let temp = tempdir()?;

        assert!(open_git_repo(temp.path())?.is_none());
        assert!(open_git_repo(&temp.path().join("missing"))?.is_none());

        Ok(())
    }

    #[test]
    fn discovery_permission_errors_are_skipped_but_open_errors_are_not() {
        use gix::error::{ErrorExt, message};
        let denied =
            || gix::Error::from_error(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        // Reproduce gix's discovery wrapper without relying on filesystem modes
        // (which are ineffective for root and behave differently on Windows).
        let discovery = denied().and_raise(message("not a repository").not_found());
        assert!(is_non_repository_discovery_error(&discovery));
        assert!(!is_non_repository_discovery_error(&denied()));
        let corruption = gix::Error::from(message("corrupt repository").corrupted())
            .and_raise(message("not a repository").not_found());
        assert!(!is_non_repository_discovery_error(&corruption));
    }

    #[test]
    fn open_git_repo_skips_unreadable_head_candidates() -> Result<()> {
        let temp = tempdir()?;
        // A directory cannot be read as a loose HEAD reference on any platform.
        // Unlike chmod-based fixtures this remains effective when run as root.
        std::fs::create_dir(temp.path().join("HEAD"))?;
        for as_is in [true, false] {
            assert!(open_git_repo_with_options(temp.path(), as_is)?.is_none());
        }
        Ok(())
    }

    #[test]
    fn open_git_repo_preserves_configuration_errors() -> Result<()> {
        let temp = tempdir()?;
        let repo = gix::init(temp.path())?;
        let git_dir = repo.git_dir().to_path_buf();
        drop(repo);
        for config in ["[invalid\n", "[core]\n bare = false\n worktree =\n"] {
            std::fs::write(git_dir.join("config"), config)?;
            assert!(open_git_repo(&git_dir).is_err());
        }

        Ok(())
    }

    #[test]
    fn open_git_repo_accepts_worktree_root() -> Result<()> {
        let temp = tempdir()?;
        let repo_path = temp.path().join("repo");
        gix::init(&repo_path)?;

        assert!(open_git_repo(&repo_path.join(".git"))?.is_some());

        Ok(())
    }

    #[test]
    fn filesystem_enumerator_filters_files_by_modified_after() -> Result<()> {
        use std::time::Duration;

        let temp = tempdir()?;
        let root = temp.path();
        let nested_dir = root.join("nested").join("deep");
        std::fs::create_dir_all(&nested_dir)?;

        let cutoff = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let older_time = cutoff - Duration::from_secs(60);
        let newer_time = cutoff + Duration::from_secs(60);

        let old_file = root.join("old.txt");
        let exact_file = root.join("exact.txt");
        let new_file = root.join("new.txt");
        let nested_new_file = nested_dir.join("deep_new.txt");
        let nested_old_file = nested_dir.join("deep_old.txt");

        for (path, mtime) in [
            (&old_file, older_time),
            (&exact_file, cutoff),
            (&new_file, newer_time),
            (&nested_new_file, newer_time),
            (&nested_old_file, older_time),
        ] {
            let file = std::fs::File::create(path)?;
            file.set_modified(mtime)?;
        }

        // Parse a default ScanArgs targeting `root` with `--modified-after`.
        let cmd = crate::cli::CommandLineArgs::try_parse_from([
            "kingfisher",
            "scan",
            root.to_str().unwrap(),
            "--git-history",
            "none",
            "--modified-after",
            "1700000000",
        ])?;
        let crate::cli::global::Command::Scan(scan_cmd) = cmd.command else { panic!() };
        let crate::cli::commands::scan::ScanOperation::Scan(args) = scan_cmd.into_operation()?
        else {
            panic!()
        };

        for deferred in [false, true] {
            let mut enumerator = FilesystemEnumerator::new(&[root], &args)?;
            enumerator.threads(2);
            let (tx, rx) = crossbeam_channel::unbounded();
            if deferred {
                enumerator.run_with_deferred_file_size(tx)?;
            } else {
                enumerator.run(tx)?;
            }
            let mut found_files: Vec<PathBuf> = rx
                .into_iter()
                .filter_map(|item| match item {
                    FoundInput::File(file) => Some(file.path),
                    _ => None,
                })
                .collect();
            found_files.sort();

            let mut expected = vec![nested_new_file.clone(), new_file.clone()];
            expected.sort();
            assert_eq!(
                found_files, expected,
                "deferred={deferred}: only files strictly newer than cutoff should be emitted"
            );
        }

        Ok(())
    }
}

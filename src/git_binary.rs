//! Native repository acquisition. The module name is retained for API compatibility;
//! no operation needs a local Git executable or credential helper. SSH uses the
//! system SSH client; all Git protocol, object and reference work remains native.
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use gix::{
    ObjectId,
    bstr::{BString, ByteSlice},
    refs::{
        Target,
        transaction::{PreviousValue, RefEdit},
    },
    remote::{Direction, fetch::Tags},
};
use kingfisher_core::url::Url;
use log::debug;

use crate::{git_auth::GitAuth, git_url::GitUrl};

mod http;
mod local;
mod ssh;
mod wire;

const DEFAULT_GIT_CLONE_TIMEOUT_SECS: u64 = 1200;
const DEFAULT_GIT_UPDATE_TIMEOUT_SECS: u64 = 600;
/// Default streaming byte cap per remote Git fetch/clone (10 GiB).
/// Override with `KF_GIT_MAX_FETCH_BYTES` (`0` disables the limit).
const DEFAULT_GIT_MAX_FETCH_BYTES: u64 = 10 * 1024 * 1024 * 1024;

fn timeout_from_env(var: &str, default_secs: u64) -> Duration {
    std::env::var(var)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(default_secs))
}

fn fetch_limit_from_env() -> Option<u64> {
    match std::env::var("KF_GIT_MAX_FETCH_BYTES")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
    {
        Some(0) => None,
        Some(limit) => Some(limit),
        None => Some(DEFAULT_GIT_MAX_FETCH_BYTES),
    }
}

pub(crate) struct FetchBudget {
    max_bytes: Option<u64>,
    read_bytes: AtomicU64,
    exceeded: AtomicBool,
    interrupt: Arc<AtomicBool>,
}

impl FetchBudget {
    fn new(max_bytes: Option<u64>, interrupt: Arc<AtomicBool>) -> Self {
        Self {
            max_bytes,
            read_bytes: AtomicU64::new(0),
            exceeded: AtomicBool::new(false),
            interrupt,
        }
    }

    fn record_read(&self, count: usize) -> io::Result<()> {
        let Some(limit) = self.max_bytes else {
            return Ok(());
        };
        if count == 0 {
            return Ok(());
        }
        let total =
            self.read_bytes.fetch_add(count as u64, Ordering::Relaxed).saturating_add(count as u64);
        if total > limit {
            self.exceeded.store(true, Ordering::Relaxed);
            self.interrupt.store(true, Ordering::Relaxed);
            return Err(io::Error::other(format!(
                "Git fetch exceeded maximum byte budget ({limit} bytes)"
            )));
        }
        Ok(())
    }

    fn is_exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Relaxed)
    }
}

pub(crate) struct FetchBudgetReader<R> {
    inner: R,
    budget: Arc<FetchBudget>,
}

impl<R> FetchBudgetReader<R> {
    pub(crate) fn new(inner: R, budget: Arc<FetchBudget>) -> Self {
        Self { inner, budget }
    }
}

impl<R: io::Read> io::Read for FetchBudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.budget.is_exceeded() {
            let limit = self.budget.max_bytes.unwrap_or(0);
            return Err(io::Error::other(format!(
                "Git fetch exceeded maximum byte budget ({limit} bytes)"
            )));
        }
        let read = self.inner.read(buf)?;
        self.budget.record_read(read)?;
        Ok(read)
    }
}

impl<R: io::BufRead> io::BufRead for FetchBudgetReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.budget.is_exceeded() {
            let limit = self.budget.max_bytes.unwrap_or(0);
            return Err(io::Error::other(format!(
                "Git fetch exceeded maximum byte budget ({limit} bytes)"
            )));
        }
        let buf = self.inner.fill_buf()?;
        if let Some(limit) = self.budget.max_bytes {
            let already = self.budget.read_bytes.load(Ordering::Relaxed);
            if already >= limit && !buf.is_empty() {
                self.budget.exceeded.store(true, Ordering::Relaxed);
                self.budget.interrupt.store(true, Ordering::Relaxed);
                return Err(io::Error::other(format!(
                    "Git fetch exceeded maximum byte budget ({limit} bytes)"
                )));
            }
            let remaining = usize::try_from(limit - already).unwrap_or(usize::MAX);
            if buf.len() > remaining {
                return Ok(&buf[..remaining]);
            }
        }
        Ok(buf)
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
        let _ = self.budget.record_read(amt);
    }
}

/// Exact HTTPS authorities each provider's in-memory credentials may target.
#[derive(Debug, Clone, Default)]
pub struct ProviderHosts {
    pub github: Vec<String>,
    pub gitlab: Vec<String>,
    pub gitea: Vec<String>,
    pub bitbucket: Vec<String>,
    pub azure: Vec<String>,
    pub huggingface: Vec<String>,
}

impl ProviderHosts {
    pub fn saas_defaults() -> Self {
        Self {
            github: vec!["github.com".into()],
            gitlab: vec!["gitlab.com".into()],
            gitea: vec!["gitea.com".into()],
            bitbucket: vec!["bitbucket.org".into()],
            azure: vec!["dev.azure.com".into()],
            huggingface: vec!["huggingface.co".into()],
        }
    }

    pub fn add(list: &mut Vec<String>, host: &str) {
        let host = host.trim().to_ascii_lowercase();
        if !host.is_empty() && !list.contains(&host) {
            list.push(host);
        }
    }

    pub fn is_github_url(&self, repo_url: &GitUrl) -> bool {
        let Ok(url) = Url::parse(repo_url.as_str()) else {
            return false;
        };
        // Provider tokens (including minted GitHub App tokens) are only usable over
        // HTTP(S); an ssh:// URL must not trigger token setup it can never use.
        if !matches!(url.scheme(), "https" | "http") {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let authority = match url.port() {
            Some(port) => format!("{}:{port}", host.to_ascii_lowercase()),
            None => host.to_ascii_lowercase(),
        };
        self.github.iter().any(|trusted| trusted.eq_ignore_ascii_case(&authority))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("Git operation failed: {0:#}")]
    Operation(#[from] anyhow::Error),
    #[error("Git operation timed out after {secs} seconds")]
    Timeout { secs: u64 },
    #[error("Git fetch exceeded maximum byte limit ({max_bytes} bytes)")]
    FetchLimitExceeded { max_bytes: u64 },
}

/// Native clone/fetch with noninteractive, authority-scoped authentication.
pub struct Git {
    auth: GitAuth,
    no_timeouts: bool,
    no_fetch_limit: bool,
    ignore_certs: bool,
}

impl Default for Git {
    fn default() -> Self {
        Self::new(false)
    }
}

impl Git {
    pub fn new(ignore_certs: bool) -> Self {
        Self::with_provider_hosts(ignore_certs, &ProviderHosts::saas_defaults())
    }

    pub fn with_provider_hosts(ignore_certs: bool, provider_hosts: &ProviderHosts) -> Self {
        Self {
            auth: GitAuth::from_env(provider_hosts),
            no_timeouts: false,
            no_fetch_limit: false,
            ignore_certs,
        }
    }

    /// Explicit GitHub App credentials replace, rather than fall back to, the environment token.
    pub fn with_provider_hosts_and_github_token(
        ignore_certs: bool,
        provider_hosts: &ProviderHosts,
        github_token: Option<String>,
    ) -> Self {
        Self {
            auth: GitAuth::with_github_token(provider_hosts, github_token),
            no_timeouts: false,
            no_fetch_limit: false,
            ignore_certs,
        }
    }

    pub fn without_timeouts(mut self, disabled: bool) -> Self {
        self.no_timeouts = disabled;
        self
    }

    pub fn without_fetch_limit(mut self, disabled: bool) -> Self {
        self.no_fetch_limit = disabled;
        self
    }

    pub fn create_fresh_clone(
        &self,
        repo_url: &GitUrl,
        output_dir: &Path,
        clone_mode: CloneMode,
    ) -> Result<(), GitError> {
        self.clone(repo_url, output_dir, clone_mode, None)
    }

    /// Bare, full-history clone of one branch or tag, without automatically following tags.
    pub fn create_branch_clone(
        &self,
        repo_url: &GitUrl,
        output_dir: &Path,
        branch: &str,
    ) -> Result<(), GitError> {
        self.clone(repo_url, output_dir, CloneMode::Bare, Some(branch))
    }

    fn clone(
        &self,
        repo_url: &GitUrl,
        output_dir: &Path,
        mode: CloneMode,
        branch: Option<&str>,
    ) -> Result<(), GitError> {
        let operation = Operation::new(
            timeout_from_env("KF_GIT_CLONE_TIMEOUT_SECS", DEFAULT_GIT_CLONE_TIMEOUT_SECS),
            self.no_timeouts,
            if self.no_fetch_limit { None } else { fetch_limit_from_env() },
        );
        let mut cleanup = None;
        let result = (|| -> Result<()> {
            let bare = !matches!(mode, CloneMode::Checkout);
            let absolute = std::path::absolute(output_dir)?;
            ensure!(absolute.parent().is_some(), "Cannot clone into a filesystem root");
            if let Ok(metadata) = std::fs::symlink_metadata(&absolute) {
                ensure!(
                    !metadata.file_type().is_symlink(),
                    "Clone destination must not be a symlink"
                );
                ensure!(
                    absolute.canonicalize()?.parent().is_some(),
                    "Cannot clone into a filesystem root"
                );
            }
            operation.check()?;
            std::fs::create_dir_all(absolute.parent().context("Clone destination has no parent")?)
                .context("Failed to create clone parent directories")?;
            operation.check()?;
            let mut repo = init_empty_repository(&absolute, bare)?;
            // Only arm cleanup after init has verified an empty destination. Resolve
            // the actual target once; never delete a caller's preexisting repository.
            cleanup = Some(CloneDestination::new(&absolute)?);
            let mut specs = vec!["+refs/*:refs/remotes/origin/*".to_owned()];
            if let Some(branch) = branch {
                let name = format!("refs/heads/{branch}");
                let _: gix::refs::FullName = name.as_str().try_into()?;
                specs = vec![format!("+{name}:{name}")];
            } else if matches!(mode, CloneMode::Mirror) {
                specs.push("+refs/*:refs/*".into());
            } else if matches!(mode, CloneMode::Checkout) {
                specs.push("+refs/heads/*:refs/remotes/origin/*".into());
            }
            let mut remote = repo
                .remote_at(repo_url.as_str())?
                .with_refspecs(specs.iter().map(String::as_str), Direction::Fetch)?;
            if branch.is_some() {
                remote = remote.with_fetch_tags(Tags::None);
            }
            let mut config = repo.config_file_mut(repo.common_dir().join("config"))?;
            remote.save_as_to("origin", &mut config)?;
            if matches!(mode, CloneMode::Mirror) {
                config.set_raw_value("remote.origin.mirror", "true")?;
            }
            config.commit()?;
            repo.reload()?;
            // Network fetch writes reflogs for worktree clones. Unlike Git,
            // gix requires an explicit identity; install a memory-only fallback
            // without changing the user's configured name or repository config.
            repo.committer_or_set_fallback("Kingfisher", "kingfisher@localhost")?;

            let remote = repo.find_remote("origin")?;
            let mut extra = Vec::new();
            if branch.is_none() {
                if matches!(mode, CloneMode::Bare) {
                    extra.push(parse_refspec("+refs/heads/*:refs/heads/*")?);
                }
                if !matches!(mode, CloneMode::Mirror) {
                    extra.push(parse_refspec("refs/tags/*:refs/tags/*")?);
                }
            }
            let head = self.fetch(&repo, &remote, &extra, &operation, true)?;
            operation.check()?;
            let head = if let Some(branch) = branch {
                let name = format!("refs/heads/{branch}");
                if let Some(reference) = repo.try_find_reference(name.as_str())? {
                    RemoteHead { target: Some(name.into()), id: Some(reference.id().detach()) }
                } else {
                    let id = repo
                        .find_reference(format!("refs/tags/{branch}").as_str())
                        .with_context(|| format!("Remote branch or tag '{branch}' was not found"))?
                        .peel_to_commit()?
                        .id;
                    RemoteHead { target: None, id: Some(id) }
                }
            } else {
                head
            };
            set_initial_head(&repo, &head, mode)?;
            if matches!(mode, CloneMode::Checkout) {
                checkout(&repo, &operation.interrupt)?;
            }
            operation.check()?;
            Ok(())
        })();
        let result = operation.finish(result);
        if result.is_ok()
            && let Some(cleanup) = cleanup.as_mut()
        {
            cleanup.keep = true;
        }
        result
    }

    /// Fetch and prune every configured remote; leave the user's HEAD and worktree untouched.
    pub fn update_clone(&self, repo_url: &GitUrl, output_dir: &Path) -> Result<(), GitError> {
        let operation = Operation::new(
            timeout_from_env("KF_GIT_UPDATE_TIMEOUT_SECS", DEFAULT_GIT_UPDATE_TIMEOUT_SECS),
            self.no_timeouts,
            if self.no_fetch_limit { None } else { fetch_limit_from_env() },
        );
        let result = (|| -> Result<()> {
            let mut repo = gix::open_opts(output_dir, open_options())
                .context("Failed to open clone for update")?;
            scrub_legacy_remote_credentials(&mut repo)?;
            if let Some(existing_origin) = repo.config_snapshot().string("remote.origin.url") {
                let existing = existing_origin.to_str_lossy();
                ensure!(
                    remote_urls_match(existing.as_ref(), repo_url.as_str()),
                    "Existing clone remote origin '{}' does not match requested repository '{}'",
                    existing,
                    repo_url
                );
            }
            repo.committer_or_set_fallback("Kingfisher", "kingfisher@localhost")?;
            let names = repo.remote_names();
            for name in names {
                operation.check()?;
                let skip = gix::config::KeyRef {
                    section_name: "remote",
                    subsection_name: Some(name.as_bstr()),
                    value_name: "skipDefaultUpdate",
                };
                if repo.config_snapshot().boolean(skip) == Some(true) {
                    continue;
                }
                let remote = repo.find_remote(name.as_bstr())?;
                self.fetch(&repo, &remote, &[], &operation, false)
                    .with_context(|| format!("Failed to fetch remote {name}"))?;
            }
            operation.check()
        })();
        operation.finish(result)
    }

    fn fetch(
        &self,
        repo: &gix::Repository,
        remote: &gix::Remote<'_>,
        extra: &[gix::refspec::RefSpec],
        operation: &Operation,
        initial: bool,
    ) -> Result<RemoteHead> {
        operation.check()?;
        let (mut url, version) = sanitized_url_and_version(repo, remote)?;
        // HTTP credentials never enter URLs, including URL rewrites. An SSH
        // username is routing information and must be retained (e.g. git@host).
        if matches!(url.scheme, gix::url::Scheme::Http | gix::url::Scheme::Https) {
            url.set_user(None);
            url.set_password(None);
        }
        if url.scheme == gix::url::Scheme::Ssh {
            let (mut conn, process) = ssh::connect(
                repo,
                url,
                version,
                operation.deadline,
                Arc::clone(&operation.interrupt),
                Arc::clone(&operation.budget),
            )?;
            let mut transport =
                wire::Transport::Stream { reader: &mut conn.reader, writer: &mut conn.writer };
            return self
                .receive(repo, remote, &mut transport, version, extra, initial, operation)
                .map_err(|error| process.explain(error));
        }
        if url.scheme == gix::url::Scheme::File {
            let path = gix::path::from_bstr(url.path.as_bstr())?;
            let source = gix::open_opts(path.as_ref(), open_options())
                .context("Failed to open local clone source")?;
            let selected = narrow_clone_ref(remote, initial);
            if let Some(name) = selected
                && let Some(short) = name.strip_prefix(b"refs/heads/")
                && source.try_find_reference(name)?.is_none()
            {
                let mut tag = BString::from("refs/tags/");
                tag.extend_from_slice(short);
                ensure!(
                    source.try_find_reference(tag.as_bstr())?.is_some(),
                    "Remote branch or tag '{short}' was not found",
                    short = short.as_bstr(),
                );
                drop(source);
                return self.fetch_tag_clone(repo, remote, tag.as_bstr(), extra, operation);
            }
            let source_head = source.head()?;
            let head = RemoteHead {
                target: source_head.referent_name().map(|name| name.as_bstr().to_owned()),
                id: source_head.id().map(|id| id.detach()),
            };
            let mut specs = remote.refspecs(Direction::Fetch).to_vec();
            specs.extend_from_slice(extra);
            if initial && selected.is_none() && head.id.is_some() {
                specs.push(parse_refspec("HEAD")?);
            }
            // Follow only new reachable tags on update. Existing local tags must
            // not be rewritten merely because a remote moved one.
            if remote.fetch_tags() != Tags::None {
                specs.extend(local::auto_follow_tag_specs(
                    &source,
                    repo,
                    &specs,
                    remote.fetch_tags() == Tags::All,
                    &operation.interrupt,
                )?);
            }
            drop(source_head);
            drop(source);
            local::fetch(path.as_ref(), repo, &specs, &operation.interrupt)?;
            return Ok(head);
        }
        ensure!(
            matches!(url.scheme, gix::url::Scheme::Http | gix::url::Scheme::Https),
            "Only HTTP(S), SSH and filesystem Git transports are supported"
        );
        let mut backend = http::Http::new(
            repo,
            remote,
            &url,
            self.auth.clone(),
            self.ignore_certs,
            operation.deadline,
            Arc::clone(&operation.interrupt),
            Arc::clone(&operation.budget),
        )?;
        let mut transport = wire::Transport::Http(&mut backend);
        self.receive(repo, remote, &mut transport, version, extra, initial, operation)
    }

    fn fetch_tag_clone(
        &self,
        repo: &gix::Repository,
        remote: &gix::Remote<'_>,
        tag: &gix::bstr::BStr,
        extra: &[gix::refspec::RefSpec],
        operation: &Operation,
    ) -> Result<RemoteHead> {
        let mut spec = BString::from("+");
        spec.extend_from_slice(tag);
        spec.push(b':');
        spec.extend_from_slice(tag);
        let mut remote = remote.clone();
        remote.replace_refspecs([spec], Direction::Fetch)?;
        let head = self.fetch(repo, &remote, extra, operation, true)?;
        // Updates stay just as narrow as branch clones, retaining the selected
        // tag instead of the nonexistent branch previously written by Git's wrapper.
        let mut config = repo.config_file_mut(repo.common_dir().join("config"))?;
        remote.save_as_to("origin", &mut config)?;
        config.commit()?;
        Ok(head)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn receive(
        &self,
        repo: &gix::Repository,
        remote: &gix::Remote<'_>,
        transport: &mut wire::Transport<'_>,
        version: wire::Protocol,
        extra: &[gix::refspec::RefSpec],
        initial: bool,
        operation: &Operation,
    ) -> Result<RemoteHead> {
        let selected = narrow_clone_ref(remote, initial);
        let handshake = wire::handshake(transport, version, &operation.interrupt)?;
        if let Some(name) = selected
            && let Some(short) = name.strip_prefix(b"refs/heads/")
            && !handshake.has_ref(name)
        {
            let mut tag = BString::from("refs/tags/");
            tag.extend_from_slice(short);
            ensure!(
                handshake.has_ref(tag.as_bstr()),
                "Remote branch or tag '{short}' was not found",
                short = short.as_bstr(),
            );
            // Preparation only advertises refs. Close any stateful stream and reconnect
            // with the exact tag selection before importing any objects or updating refs.
            wire::close_without_fetch(transport);
            return self.fetch_tag_clone(repo, remote, tag.as_bstr(), extra, operation);
        }
        let head = wire::fetch_from_handshake(
            repo,
            remote,
            transport,
            &handshake,
            extra,
            initial,
            initial && selected.is_none(),
            &operation.interrupt,
        )?;
        operation.check()?;
        Ok(head)
    }
}

fn sanitized_url_and_version(
    repo: &gix::Repository,
    remote: &gix::Remote<'_>,
) -> Result<(gix::Url, wire::Protocol)> {
    let version = wire::Protocol::from_config(repo)?;
    let url = remote
        .url(Direction::Fetch)
        .context("The fetch url was missing - cannot establish a connection")?
        .to_owned();
    let config = repo.config_snapshot();
    let scheme_name = url.scheme.as_str();
    let policy = config
        .string(&format!("protocol.{scheme_name}.allow"))
        .or_else(|| config.string("protocol.allow"));
    let allowed = match policy.as_deref() {
        Some(value) if value.eq_ignore_ascii_case(b"always") => true,
        Some(value) if value.eq_ignore_ascii_case(b"never") => false,
        Some(value) if value.eq_ignore_ascii_case(b"user") => true,
        _ => matches!(
            url.scheme,
            gix::url::Scheme::Http
                | gix::url::Scheme::Https
                | gix::url::Scheme::Ssh
                | gix::url::Scheme::File
                | gix::url::Scheme::Git
        ),
    };
    ensure!(allowed, "Protocol {:?} is denied per configuration", url.scheme);
    Ok((url, version))
}

/// Only initial single-ref clones use an exact source-to-itself mapping. Tags
/// also count after branch-name resolution, so neither selection fetches HEAD.
fn narrow_clone_ref<'a>(remote: &'a gix::Remote<'_>, initial: bool) -> Option<&'a gix::bstr::BStr> {
    if !initial {
        return None;
    }
    let [spec] = remote.refspecs(Direction::Fetch) else {
        return None;
    };
    use gix::refspec::{Instruction, instruction::Fetch};
    match spec.to_ref().instruction() {
        Instruction::Fetch(Fetch::AndUpdate { src, dst, .. })
            if src == dst
                && !src.contains(&b'*')
                && (src.starts_with(b"refs/heads/") || src.starts_with(b"refs/tags/")) =>
        {
            Some(src)
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
pub enum CloneMode {
    Bare,
    Mirror,
    Checkout,
}

impl CloneMode {
    /// Historical command-line spelling, retained for callers describing clone modes.
    pub fn arg(&self) -> Option<&str> {
        match self {
            Self::Bare => Some("--bare"),
            Self::Mirror => Some("--mirror"),
            Self::Checkout => None,
        }
    }
}

fn open_options() -> gix::open::Options {
    gix::open::Options::default().permissions(open_permissions())
}

fn open_permissions() -> gix::open::Permissions {
    let mut permissions = gix::open::Permissions::default();
    permissions.config =
        gix::open::permissions::Config { env: true, ..gix::open::permissions::Config::isolated() };
    permissions.attributes = gix::open::permissions::Attributes::isolated();
    // Ignore repository-local GIT_WORK_TREE/GIT_INDEX_FILE/object-store
    // overrides while acquiring repositories; explicit config rewrites still work.
    permissions.env.git_prefix = gix::sec::Permission::Deny;
    permissions.env.objects = gix::sec::Permission::Deny;
    permissions.env.ssh_prefix = gix::sec::Permission::Deny;
    permissions
}

fn parse_refspec(spec: &str) -> Result<gix::refspec::RefSpec> {
    Ok(gix::refspec::parse(spec.as_bytes().as_bstr(), gix::refspec::parse::Operation::Fetch)?
        .to_owned())
}

#[derive(Default)]
struct RemoteHead {
    target: Option<BString>,
    id: Option<ObjectId>,
}

fn set_initial_head(repo: &gix::Repository, head: &RemoteHead, mode: CloneMode) -> Result<()> {
    let Some(target) = head.target.as_ref() else {
        if let Some(id) = head.id {
            edit_refs(
                repo,
                vec![RefEdit::update(
                    "HEAD".try_into()?,
                    Target::Object(id),
                    PreviousValue::Any,
                    "clone: detached HEAD",
                )],
            )?;
        }
        return Ok(());
    };
    let target: gix::refs::FullName = target.as_bstr().try_into()?;
    let mut edits = Vec::new();
    if let Some(id) = head.id {
        edits.push(RefEdit::update(
            target.clone(),
            Target::Object(id),
            PreviousValue::Any,
            "clone: remote HEAD",
        ));
    }
    edits.push(RefEdit::update(
        "HEAD".try_into()?,
        Target::Symbolic(target.clone()),
        PreviousValue::Any,
        "clone: remote HEAD",
    ));
    if matches!(mode, CloneMode::Checkout) && head.id.is_some() {
        let short = target
            .as_bstr()
            .strip_prefix(b"refs/heads/")
            .context("Remote HEAD is not a branch")?
            .as_bstr();
        let tracking: gix::refs::FullName =
            BString::from(format!("refs/remotes/origin/{short}")).try_into()?;
        edits.push(RefEdit::update(
            "refs/remotes/origin/HEAD".try_into()?,
            Target::Symbolic(tracking),
            PreviousValue::Any,
            "clone: remote HEAD",
        ));
        let mut config = repo.config_file_mut(repo.common_dir().join("config"))?;
        config.set_raw_value(&format!("branch.{short}.remote"), "origin")?;
        config.set_raw_value(&format!("branch.{short}.merge"), target.as_bstr())?;
        config.commit()?;
    }
    edit_refs(repo, edits)
}

fn edit_refs(repo: &gix::Repository, edits: Vec<RefEdit>) -> Result<()> {
    let identity = gix::actor::Signature {
        name: "Kingfisher".into(),
        email: "kingfisher@localhost".into(),
        time: gix::date::Time::now_local_or_utc(),
    };
    repo.edit_references_as(
        edits,
        Some(identity.to_ref(&mut gix::date::parse::TimeBuf::default())),
    )?;
    Ok(())
}

fn checkout(repo: &gix::Repository, interrupt: &AtomicBool) -> Result<()> {
    let Some(id) = repo.head()?.try_peel_to_id()? else {
        return Ok(());
    };
    let tree = id.object()?.peel_to_tree()?.id;
    let entries = crate::git_index::collect_tree_entries(repo, tree)?;
    let workdir = repo.workdir().context("Clone has no working tree")?;
    let mut collisions = 0usize;

    for entry in &entries {
        ensure!(!interrupt.load(Ordering::Relaxed), "Git checkout interrupted");
        let mode = entry.mode;
        if !matches!(
            mode,
            crate::git_index::MODE_FILE
                | crate::git_index::MODE_FILE_EXECUTABLE
                | crate::git_index::MODE_SYMLINK
        ) {
            continue;
        }
        let rel_path = gix::path::from_bstr(entry.path.as_bstr())?;
        if rel_path.is_absolute()
            || rel_path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                ) || matches!(c, std::path::Component::Normal(name) if is_unsafe_checkout_component(name))
            })
        {
            anyhow::bail!("Git checkout refused unsafe path: {}", rel_path.display());
        }
        // Walk and create parent directories one component at a time so a
        // previously checked-out symlink or file at an ancestor path cannot
        // redirect writes outside the working tree.
        let mut cur = workdir.to_path_buf();
        let mut ancestor_collided = false;
        let components: Vec<_> = rel_path.components().collect();
        for comp in &components[..components.len().saturating_sub(1)] {
            cur.push(comp);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => {
                    collisions += 1;
                    ancestor_collided = true;
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir(&cur)?;
                }
                Err(err) => return Err(err.into()),
            }
        }
        if ancestor_collided {
            continue;
        }
        let dest = workdir.join(rel_path.as_ref());

        let blob = repo.find_blob(entry.id)?;
        if mode == crate::git_index::MODE_SYMLINK {
            let target = gix::path::from_bstr(blob.data.as_bstr())?;
            let link_result = checkout_symlink(target.as_ref(), &dest);
            match link_result {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    collisions += 1;
                }
                Err(err) => return Err(err.into()),
            }
            continue;
        }

        match std::fs::OpenOptions::new().write(true).create_new(true).open(&dest) {
            Ok(mut file) => {
                use std::io::Write as _;
                file.write_all(&blob.data)?;
                #[cfg(unix)]
                if mode == crate::git_index::MODE_FILE_EXECUTABLE {
                    use std::os::unix::fs::PermissionsExt as _;
                    let mut perms = file.metadata()?.permissions();
                    perms.set_mode(perms.mode() | 0o111);
                    file.set_permissions(perms)?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                collisions += 1;
            }
            Err(err) => return Err(err.into()),
        }
    }

    // Like `git clone`, keep the checkout when paths differ only by case on a
    // case-insensitive filesystem; one of the colliding paths is still scanned.
    if collisions > 0 {
        debug!("Git checkout skipped {} path(s) colliding on this filesystem", collisions);
    }
    ensure!(!interrupt.load(Ordering::Relaxed), "Git checkout interrupted");
    crate::git_index::write_index_v2(&repo.index_path(), repo.object_hash(), &entries)?;
    Ok(())
}

fn is_hfs_ignorable(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// Reject `.git` and NTFS / HFS+ filesystem aliases that resolve to `.git`
/// (trailing dots/spaces, Windows 8.3 `GIT~<digits>` short names, HFS+ default-ignorable
/// Unicode code points, and embedded NUL or directory separators).
fn is_unsafe_checkout_component(name: &std::ffi::OsStr) -> bool {
    let raw = name.to_string_lossy();
    if raw.contains(['\0', '/', '\\']) {
        return true;
    }
    let normalized: String = raw.chars().filter(|&ch| !is_hfs_ignorable(ch)).collect();
    let trimmed = normalized.trim_end_matches(['.', ' ']);
    if trimmed.eq_ignore_ascii_case(".git") {
        return true;
    }
    // Windows NTFS 8.3 short-name alias for `.git` (e.g. `GIT~1`, `git~1234`, `git~1.`).
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("git~")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn checkout_symlink(target: &Path, dest: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, dest)
    }
    #[cfg(windows)]
    {
        // On Windows without Developer Mode, symlink creation fails with ERROR_PRIVILEGE_NOT_HELD;
        // match Git's `core.symlinks = false` fallback by writing the link target as a plain file.
        match std::os::windows::fs::symlink_file(target, dest) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(err),
            Err(_) => {
                use std::io::Write as _;
                let mut file =
                    std::fs::OpenOptions::new().write(true).create_new(true).open(dest)?;
                file.write_all(target.to_string_lossy().as_bytes())
            }
        }
    }
}

/// Remove credentials embedded by older Bitbucket clones before opening any remote.
fn scrub_legacy_remote_credentials(repo: &mut gix::Repository) -> Result<()> {
    let mut config = repo.config_file_mut(repo.common_dir().join("config"))?;
    let ids = config
        .sections_and_ids_by_name("remote")
        .map(|sections| sections.map(|(_, id)| id).collect::<Vec<_>>())
        .unwrap_or_default();
    let mut changed = false;
    for id in ids {
        let mut section = config.section_mut_by_id(id).expect("existing remote section");
        for key in ["url", "pushurl"] {
            let values =
                section.values(key).into_iter().map(|value| value.to_owned()).collect::<Vec<_>>();
            let mut clean = Vec::new();
            let mut scrubbed = false;
            for value in values {
                let mut value = value.to_vec();
                if let Ok(text) = std::str::from_utf8(&value)
                    && let Ok(mut url) = Url::parse(text)
                    && matches!(url.scheme(), "http" | "https")
                    && (!url.username().is_empty() || url.password().is_some())
                {
                    url.set_password(None).ok();
                    url.set_username("").ok();
                    value = url.to_string().into_bytes();
                    scrubbed = true;
                }
                clean.push(value);
            }
            if scrubbed {
                while section.remove(key).is_some() {}
                for value in clean {
                    section.push(key, value.as_bstr())?;
                }
                changed = true;
            }
        }
    }
    if changed {
        config.commit()?;
        repo.reload()?;
    }
    Ok(())
}

fn remote_urls_match(existing: &str, expected: &str) -> bool {
    if existing == expected {
        return true;
    }
    match (Url::parse(existing), Url::parse(expected)) {
        (Ok(a), Ok(b)) => a.as_str() == b.as_str(),
        _ => false,
    }
}

/// Cancellation is per operation, not global. Dropping the operation wakes and
/// joins its deadline thread, including after successful fast clones.
struct Operation {
    interrupt: Arc<AtomicBool>,
    budget: Arc<FetchBudget>,
    deadline: Option<Instant>,
    secs: u64,
    cancel: Option<mpsc::Sender<()>>,
    timer: Option<JoinHandle<()>>,
}

impl Operation {
    fn new(timeout: Duration, disabled: bool, max_fetch_bytes: Option<u64>) -> Self {
        let interrupt = Arc::new(AtomicBool::new(false));
        let budget = Arc::new(FetchBudget::new(max_fetch_bytes, Arc::clone(&interrupt)));
        let deadline = (!disabled && !timeout.is_zero())
            .then(|| Instant::now().checked_add(timeout))
            .flatten();
        let (cancel, timer) = if deadline.is_some() {
            let (sender, receiver) = mpsc::channel();
            let interrupt = Arc::clone(&interrupt);
            let timer = std::thread::spawn(move || {
                if matches!(receiver.recv_timeout(timeout), Err(mpsc::RecvTimeoutError::Timeout)) {
                    interrupt.store(true, Ordering::Relaxed);
                }
            });
            (Some(sender), Some(timer))
        } else {
            (None, None)
        };
        Self { interrupt, budget, deadline, secs: timeout.as_secs(), cancel, timer }
    }

    fn expired(&self) -> bool {
        self.interrupt.load(Ordering::Relaxed)
            || self.deadline.is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn check(&self) -> Result<()> {
        ensure!(
            !self.budget.is_exceeded(),
            "Git fetch exceeded maximum byte limit ({} bytes)",
            self.budget.max_bytes.unwrap_or(0)
        );
        ensure!(!self.expired(), "Git operation deadline exceeded");
        Ok(())
    }

    fn finish(&self, result: Result<()>) -> Result<(), GitError> {
        if self.budget.is_exceeded() {
            Err(GitError::FetchLimitExceeded { max_bytes: self.budget.max_bytes.unwrap_or(0) })
        } else if self.expired() {
            Err(GitError::Timeout { secs: self.secs })
        } else {
            result.map_err(GitError::Operation)
        }
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        if let Some(sender) = self.cancel.take() {
            let _ = sender.send(());
        }
        if let Some(timer) = self.timer.take() {
            let _ = timer.join();
        }
    }
}

/// Initialize an empty bare or worktree Git repository directly without calling
/// `gix::create`, avoiding embedding Git's sample hook scripts in the binary.
fn init_empty_repository(path: &Path, bare: bool) -> Result<gix::Repository> {
    if path.exists() {
        ensure!(
            path.is_dir(),
            "Refusing to initialize non-directory path '{}' as a Git repository",
            path.display()
        );
        ensure!(
            std::fs::read_dir(path)?.next().is_none(),
            "Refusing to initialize non-empty directory '{}' as a Git repository",
            path.display()
        );
    } else {
        std::fs::create_dir(path)
            .with_context(|| format!("Failed to create repository directory {}", path.display()))?;
    }

    let git_dir = if bare { path.to_path_buf() } else { path.join(".git") };
    for rel in ["objects/info", "objects/pack", "refs/heads", "refs/tags", "info"] {
        std::fs::create_dir_all(git_dir.join(rel))?;
    }
    std::fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n")?;

    let mut config = String::from("[core]\n\trepositoryformatversion = 0\n");
    config.push_str(if cfg!(unix) { "\tfilemode = true\n" } else { "\tfilemode = false\n" });
    config.push_str(if bare {
        "\tbare = true\n"
    } else {
        "\tbare = false\n\tlogallrefupdates = true\n"
    });
    if cfg!(any(target_os = "macos", windows)) {
        config.push_str("\tignorecase = true\n");
    }
    if cfg!(target_os = "macos") {
        config.push_str("\tprecomposeunicode = true\n");
    }
    std::fs::write(git_dir.join("config"), config.as_bytes())?;

    Ok(gix::ThreadSafeRepository::open_opts(path, open_options())?.to_thread_local())
}

struct CloneDestination {
    path: PathBuf,
    keep: bool,
}
impl CloneDestination {
    fn new(path: &Path) -> Result<Self> {
        let path = path.canonicalize()?;
        ensure!(path.is_absolute() && path.parent().is_some(), "Unsafe clone cleanup path");
        Ok(Self { path, keep: false })
    }
}
impl Drop for CloneDestination {
    fn drop(&mut self) {
        if !self.keep
            && let Err(error) = std::fs::remove_dir_all(&self.path)
        {
            debug!("Failed to clean incomplete clone {}: {error}", self.path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkout_rejects_dotgit_ntfs_and_hfs_aliases() {
        for bad in [
            ".git",
            ".GIT",
            ".git.",
            ".git ",
            ".git. ",
            "GIT~1",
            "git~1234",
            "GIT~1.",
            ".g\u{200C}it",
            ".git\u{FEFF}",
            "sub\\evil",
        ] {
            assert!(
                is_unsafe_checkout_component(std::ffi::OsStr::new(bad)),
                "expected unsafe component for {bad:?}"
            );
        }
        for ok in [".gitignore", ".github", "git", "git~backup", "normal.txt"] {
            assert!(
                !is_unsafe_checkout_component(std::ffi::OsStr::new(ok)),
                "expected safe component for {ok:?}"
            );
        }
    }

    #[test]
    fn provider_hosts_are_normalized_and_github_matching_is_exact() {
        let mut hosts = ProviderHosts::default();
        ProviderHosts::add(&mut hosts.github, " GITHUB.EXAMPLE:8443 ");
        ProviderHosts::add(&mut hosts.github, "github.example:8443");
        assert_eq!(hosts.github, ["github.example:8443"]);
        assert!(hosts.is_github_url(&"https://github.example:8443/org/repo".parse().unwrap()));
        for url in ["https://github.example/org/repo", "https://github.example.evil:8443/org/repo"]
        {
            assert!(!hosts.is_github_url(&url.parse().unwrap()));
        }
        // Tokens cannot authenticate SSH, so ssh:// never triggers GitHub token setup.
        let ssh: GitUrl = "ssh://git@github.example:8443/org/repo".parse().unwrap();
        assert!(!hosts.is_github_url(&ssh));
    }

    #[test]
    fn native_options_never_probe_a_git_installation_or_load_global_config() {
        let permissions = open_permissions();
        assert!(!permissions.config.git_binary);
        assert!(!permissions.attributes.git_binary);
        assert!(!permissions.config.system);
        assert!(!permissions.config.user);
        assert!(!permissions.config.git);
        assert!(permissions.config.env);
        assert!(!permissions.env.git_prefix.is_allowed());
        assert!(!permissions.env.objects.is_allowed());
    }

    #[test]
    fn zero_and_disabled_deadlines_do_not_start_timer_threads() {
        let zero = Operation::new(Duration::ZERO, false, None);
        let disabled = Operation::new(Duration::from_secs(1), true, None);
        for operation in [zero, disabled] {
            assert!(operation.timer.is_none());
            assert!(operation.deadline.is_none());
            operation.check().unwrap();
        }
    }

    #[test]
    fn dropping_successful_operation_cancels_and_joins_timer_immediately() {
        let start = Instant::now();
        drop(Operation::new(Duration::from_secs(600), false, None));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn fetch_budget_aborts_and_reports_limit_exceeded() {
        use std::io::Read;
        let op = Operation::new(Duration::from_secs(60), false, Some(16));
        let mut reader =
            FetchBudgetReader::new(&b"0123456789abcdef_overflow"[..], Arc::clone(&op.budget));
        let mut buf = [0u8; 32];
        let err = reader.read(&mut buf).unwrap_err();
        assert!(err.to_string().contains("maximum byte budget"));
        assert!(op.budget.is_exceeded());
        assert!(op.interrupt.load(Ordering::Relaxed));
        assert!(matches!(
            op.finish(Err(anyhow::anyhow!("io error"))),
            Err(GitError::FetchLimitExceeded { max_bytes: 16 })
        ));
    }

    #[test]
    fn remote_urls_match_canonicalizes_http_and_rejects_mismatches() {
        assert!(remote_urls_match(
            "HTTPS://GitHub.com:443/org/repo.git",
            "https://github.com/org/repo.git"
        ));
        assert!(!remote_urls_match(
            "https://github.com/org/repo-a.git",
            "https://github.com/org/repo-b.git"
        ));
        assert!(remote_urls_match("git@github.com:org/repo.git", "git@github.com:org/repo.git"));
        assert!(!remote_urls_match(
            "git@github.com:org/repo-a.git",
            "git@github.com:org/repo-b.git"
        ));
    }
}

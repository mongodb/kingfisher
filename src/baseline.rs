use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use bstr::ByteSlice;
use jiff::Timestamp;
use kingfisher_core::url::Url;
use log::debug;
use serde_json::Value;
use smallvec::{SmallVec, smallvec};

use crate::{
    blob::Blob,
    findings_store::FindingsStore,
    location::OffsetSpan,
    matcher::Match,
    origin::{Origin, OriginSet, get_repo_url},
};

const BASELINE_VERSION: u32 = 2;
const FINGERPRINT_ALGORITHM: &str = "kingfisher-v1";

type FingerprintForms = SmallVec<[u64; 2]>;

/// A baseline file. Files without `version` are the legacy v1 format.
///
/// Version 2 scopes findings to a canonical repository identifier. The legacy
/// `ExactFindings` field remains readable so existing files continue to work.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaselineFile {
    pub version: Option<u32>,

    pub fingerprint_algorithm: Option<String>,

    pub repositories: Vec<RepositoryBaseline>,

    pub exact_findings: ExactFindings,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepositoryBaseline {
    pub id: String,

    pub findings: Vec<RepositoryBaselineFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryBaselineFinding {
    pub path: String,
    pub fingerprint: String,
    pub rule_id: String,
    pub line: usize,
    pub first_seen_at: String,
    pub last_updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExactFindings {
    pub matches: Vec<BaselineFinding>,
}

impl ExactFindings {
    fn is_empty(&self) -> bool {
        self.matches.is_empty()
    }
}

/// A finding in the unversioned v1 baseline format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineFinding {
    pub filepath: String,
    pub fingerprint: String,
    pub linenum: usize,
    pub lastupdated: String,
}

fn value_usize_req(v: &Value, key: &str) -> Result<usize> {
    crate::util::json_val::u64_opt(v, key)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| anyhow!("missing integer field `{key}`"))
}

impl BaselineFile {
    fn from_value(v: &Value) -> Result<Self> {
        let Some(obj) = v.as_object() else {
            bail!("expected baseline YAML mapping");
        };
        let version = match obj.get("version") {
            None | Some(Value::Null) => None,
            Some(val) => Some(
                val.as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| anyhow!("invalid `version`"))?,
            ),
        };
        let fingerprint_algorithm = match obj.get("fingerprint_algorithm") {
            None | Some(Value::Null) => None,
            Some(val) => Some(
                val.as_str().ok_or_else(|| anyhow!("invalid `fingerprint_algorithm`"))?.to_owned(),
            ),
        };
        let mut repositories = Vec::new();
        if let Some(repos_val) = obj.get("repositories")
            && !repos_val.is_null()
        {
            let arr = repos_val.as_array().ok_or_else(|| anyhow!("invalid `repositories`"))?;
            for repo_val in arr {
                let id = crate::util::json_val::str_req(repo_val, "id")?;
                let mut findings = Vec::new();
                if let Some(f_val) = repo_val.get("findings")
                    && !f_val.is_null()
                {
                    let f_arr = f_val.as_array().ok_or_else(|| anyhow!("invalid `findings`"))?;
                    for item in f_arr {
                        findings.push(RepositoryBaselineFinding {
                            path: crate::util::json_val::str_req(item, "path")?,
                            fingerprint: crate::util::json_val::str_req(item, "fingerprint")?,
                            rule_id: crate::util::json_val::str_req(item, "rule_id")?,
                            line: value_usize_req(item, "line")?,
                            first_seen_at: crate::util::json_val::str_req(item, "first_seen_at")?,
                            last_updated_at: crate::util::json_val::str_req(
                                item,
                                "last_updated_at",
                            )?,
                        });
                    }
                }
                repositories.push(RepositoryBaseline { id, findings });
            }
        }
        let mut exact_matches = Vec::new();
        if let Some(ef_val) = obj.get("ExactFindings")
            && !ef_val.is_null()
        {
            let ef_obj = ef_val.as_object().ok_or_else(|| anyhow!("invalid `ExactFindings`"))?;
            if let Some(m_val) = ef_obj.get("matches")
                && !m_val.is_null()
            {
                let m_arr = m_val.as_array().ok_or_else(|| anyhow!("invalid `matches`"))?;
                for item in m_arr {
                    exact_matches.push(BaselineFinding {
                        filepath: crate::util::json_val::str_req(item, "filepath")?,
                        fingerprint: crate::util::json_val::str_req(item, "fingerprint")?,
                        linenum: value_usize_req(item, "linenum")?,
                        lastupdated: crate::util::json_val::str_req(item, "lastupdated")?,
                    });
                }
            }
        }
        Ok(Self {
            version,
            fingerprint_algorithm,
            repositories,
            exact_findings: ExactFindings { matches: exact_matches },
        })
    }

    fn to_value(&self) -> Value {
        let mut map = serde_json::Map::new();
        if let Some(version) = self.version {
            map.insert("version".into(), Value::from(version));
        }
        if let Some(ref alg) = self.fingerprint_algorithm {
            map.insert("fingerprint_algorithm".into(), Value::String(alg.clone()));
        }
        if !self.repositories.is_empty() {
            let repos = self
                .repositories
                .iter()
                .map(|r| {
                    let findings = r
                        .findings
                        .iter()
                        .map(|f| {
                            serde_json::json!({
                                "path": f.path,
                                "fingerprint": f.fingerprint,
                                "rule_id": f.rule_id,
                                "line": f.line,
                                "first_seen_at": f.first_seen_at,
                                "last_updated_at": f.last_updated_at,
                            })
                        })
                        .collect::<Vec<_>>();
                    serde_json::json!({ "id": r.id, "findings": findings })
                })
                .collect::<Vec<_>>();
            map.insert("repositories".into(), Value::Array(repos));
        }
        if !self.exact_findings.is_empty() {
            let matches = self
                .exact_findings
                .matches
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "filepath": m.filepath,
                        "fingerprint": m.fingerprint,
                        "linenum": m.linenum,
                        "lastupdated": m.lastupdated,
                    })
                })
                .collect::<Vec<_>>();
            map.insert("ExactFindings".into(), serde_json::json!({ "matches": matches }));
        }
        Value::Object(map)
    }
}

pub fn load_baseline(path: &Path) -> Result<BaselineFile> {
    let data = fs::read(path).context("read baseline file")?;
    let baseline = crate::cli_yaml::parse_with(&data, |json| {
        let value = crate::util::json_val::parse_slice(json)?;
        BaselineFile::from_value(&value)
    })
    .context("parse baseline yaml")?;
    validate_baseline(&baseline)?;
    Ok(baseline)
}

fn validate_baseline(baseline: &BaselineFile) -> Result<()> {
    if let Some(version) = baseline.version
        && version != BASELINE_VERSION
    {
        bail!("unsupported baseline version {version}; this Kingfisher supports version 2");
    }

    if baseline.version == Some(BASELINE_VERSION) {
        match baseline.fingerprint_algorithm.as_deref() {
            Some(FINGERPRINT_ALGORITHM) => {}
            Some(algorithm) => bail!(
                "unsupported baseline fingerprint algorithm {algorithm:?}; expected {FINGERPRINT_ALGORITHM:?}"
            ),
            None => bail!(
                "baseline version 2 is missing fingerprint_algorithm; expected {FINGERPRINT_ALGORITHM:?}"
            ),
        }
    }

    Ok(())
}

/// Parse a baseline fingerprint string into its canonical u64 form(s).
///
/// Accepts either the decimal form users see in scan output (JSON/pretty/SARIF)
/// or the 16-char zero-padded hex form previously written by `--manage-baseline`.
/// Returns 0–2 canonical u64 interpretations: ambiguous 16-digit all-digit
/// strings — which could be either a decimal fingerprint or a legacy hex
/// fingerprint whose value happens to contain no `a-f` — yield both so either
/// form matches.
fn parse_fingerprint(s: &str) -> FingerprintForms {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        return match u64::from_str_radix(rest, 16) {
            Ok(v) => smallvec![v],
            Err(_) => SmallVec::new(),
        };
    }
    if trimmed.len() == 16 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        if trimmed.chars().any(|c| c.is_ascii_alphabetic()) {
            return match u64::from_str_radix(trimmed, 16) {
                Ok(v) => smallvec![v],
                Err(_) => SmallVec::new(),
            };
        }
        let mut out: FingerprintForms = SmallVec::new();
        if let Ok(v) = trimmed.parse::<u64>() {
            out.push(v);
        }
        if let Ok(v) = u64::from_str_radix(trimmed, 16)
            && !out.contains(&v)
        {
            out.push(v);
        }
        return out;
    }
    match trimmed.parse::<u64>() {
        Ok(v) => smallvec![v],
        Err(_) => SmallVec::new(),
    }
}

/// Atomically writes a baseline in the same directory as its destination.
pub fn save_baseline(path: &Path, baseline: &BaselineFile) -> Result<()> {
    validate_baseline(baseline)?;
    let value = baseline.to_value();
    let data = crate::cli_yaml::to_yaml_string(&value);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent).context("create temporary baseline")?;
    temp.write_all(data.as_bytes()).context("write temporary baseline")?;
    temp.as_file_mut().sync_all().context("sync temporary baseline")?;
    temp.persist(path)
        .map_err(|err| err.error)
        .with_context(|| format!("replace baseline file {}", path.display()))?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FindingContext {
    repository_id: String,
    path: String,
}

#[derive(Debug, Clone)]
struct ScanScope {
    root: PathBuf,
    repository_id: String,
}

struct ScopeResolver {
    scopes: Vec<ScanScope>,
    repo_links: HashMap<PathBuf, String>,
}

impl ScopeResolver {
    fn new(store: &FindingsStore, roots: &[PathBuf]) -> Self {
        let mut repo_links = HashMap::new();
        for (path, url) in store.repo_links() {
            repo_links.insert(path.clone(), url.clone());
        }
        let mut scopes: Vec<_> = roots
            .iter()
            .map(|root| ScanScope {
                root: root.clone(),
                repository_id: repository_id_for_root(root, &repo_links),
            })
            .collect();
        // Prefer the narrowest matching root when roots are nested.
        crate::util::sort_stable_by(&mut scopes, |a, b| {
            b.root
                .components()
                .count()
                .cmp(&a.root.components().count())
                .then_with(|| a.root.cmp(&b.root))
        });
        scopes.dedup_by(|a, b| a.root == b.root);
        Self { scopes, repo_links }
    }

    fn scanned_repository_ids(&self) -> HashSet<String> {
        self.scopes.iter().map(|scope| scope.repository_id.clone()).collect()
    }

    fn all_contexts(
        &self,
        origins: &OriginSet,
        worktree_root: Option<&Path>,
    ) -> Vec<FindingContext> {
        let mut unique = HashSet::<(String, String)>::new();
        for origin in origins.iter() {
            if let Some(context) = self.context_for_origin(origin, worktree_root) {
                unique.insert((context.repository_id, context.path));
            }
        }

        if unique.is_empty()
            && let Some(scope) = self.scopes.first()
        {
            unique.insert((scope.repository_id.clone(), String::new()));
        }

        let mut contexts: Vec<_> = unique
            .into_iter()
            .map(|(repository_id, path)| FindingContext { repository_id, path })
            .collect();
        crate::util::sort_stable_by(&mut contexts, |a, b| {
            a.repository_id.cmp(&b.repository_id).then_with(|| a.path.cmp(&b.path))
        });
        contexts
    }

    fn context_for_origin(
        &self,
        origin: &Origin,
        worktree_root: Option<&Path>,
    ) -> Option<FindingContext> {
        match origin {
            Origin::GitRepo(git) => {
                let repository_id = repository_id_for_root(&git.repo_path, &self.repo_links);
                let path = git
                    .first_commit
                    .as_ref()
                    .map(|commit| normalize_path(Path::new(&commit.blob_path)))
                    .unwrap_or_default();
                Some(FindingContext { repository_id, path })
            }
            Origin::File(file) => match worktree_root {
                Some(root) if file.path.is_relative() => {
                    self.context_for_path(&root.join(file.path.as_path()))
                }
                _ => self.context_for_path(&file.path),
            },
            Origin::Extended(extended) => {
                extended.path().and_then(|path| self.context_for_path(path))
            }
        }
    }

    fn context_for_path(&self, path: &Path) -> Option<FindingContext> {
        if let Some(scope) = self.scopes.iter().find(|scope| path.starts_with(&scope.root)) {
            let relative = path.strip_prefix(&scope.root).unwrap_or(path);
            let relative = if relative.as_os_str().is_empty() {
                path.file_name().map(PathBuf::from).unwrap_or_default()
            } else {
                relative.to_path_buf()
            };
            return Some(FindingContext {
                repository_id: scope.repository_id.clone(),
                path: normalize_path(&relative),
            });
        }

        Some(FindingContext {
            repository_id: local_repository_id(path.parent().unwrap_or(path)),
            path: path
                .file_name()
                .map(PathBuf::from)
                .map_or_else(String::new, |p| normalize_path(&p)),
        })
    }
}

fn normalize_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn repository_id_for_root(root: &Path, repo_links: &HashMap<PathBuf, String>) -> String {
    if let Some(remote) = repo_links.get(root)
        && let Some(id) = canonical_remote_repository_id(remote)
    {
        return id;
    }
    if let Ok(remote) = get_repo_url(root)
        && let Some(id) = canonical_remote_repository_id(&remote)
    {
        return id;
    }
    local_repository_id(root)
}

fn local_repository_id(root: &Path) -> String {
    let normalized = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    format!("local://{}", normalize_path(&normalized))
}

fn canonical_remote_repository_id(raw: &str) -> Option<String> {
    let normalized = if let Some(rest) = raw.strip_prefix("git@") {
        let (host, path) = rest.split_once(':')?;
        format!("https://{host}/{path}")
    } else {
        raw.to_string()
    };
    let url = Url::parse(&normalized).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let authority = url.port().map_or(host.clone(), |port| format!("{host}:{port}"));
    let mut path = url.path().trim_matches('/').to_string();
    if let Some(without_git) = path.strip_suffix(".git") {
        path = without_git.to_string();
    }
    if path.is_empty() {
        Some(format!("git://{authority}"))
    } else {
        Some(format!("git://{authority}/{path}"))
    }
}

fn legacy_fingerprints(baseline: &BaselineFile) -> HashSet<u64> {
    baseline
        .exact_findings
        .matches
        .iter()
        .flat_map(|finding| parse_fingerprint(&finding.fingerprint))
        .collect()
}

fn repository_finding_keys(
    baseline: &BaselineFile,
) -> HashMap<&str, HashSet<(u64, &str, &str, usize)>> {
    let mut by_repo = HashMap::new();
    for repository in &baseline.repositories {
        let entries = repository
            .findings
            .iter()
            .flat_map(|finding| {
                parse_fingerprint(&finding.fingerprint).into_iter().map(|fingerprint| {
                    (fingerprint, finding.path.as_str(), finding.rule_id.as_str(), finding.line)
                })
            })
            .collect();
        by_repo.insert(repository.id.as_str(), entries);
    }
    by_repo
}

struct StagedBaselineFile {
    blob: Blob<'static>,
    line_starts: Vec<usize>,
}

impl StagedBaselineFile {
    fn load(
        repo: &gix::Repository,
        index: &[crate::git_index::GitIndexEntry],
        path: &Path,
        checkout_size: usize,
    ) -> Option<Self> {
        let path = gix::path::into_bstr(path).ok()?;
        let path = gix::path::to_unix_separators_on_windows(path);
        let entry = crate::git_index::find_unconflicted(index, path.as_ref())?;
        if !matches!(
            entry.mode,
            crate::git_index::MODE_FILE | crate::git_index::MODE_FILE_EXECUTABLE
        ) || repo.find_header(entry.id).ok()?.size() > checkout_size as u64
        {
            return None;
        }
        let mut object = repo.find_blob(entry.id).ok()?;
        let blob = Blob::new(entry.id.into(), std::mem::take(&mut object.data));
        let line_starts = std::iter::once(0)
            .chain(blob.bytes().find_iter(b"\n").map(|offset| offset + 1))
            .collect();
        Some(Self { blob, line_starts })
    }

    fn fingerprint(&self, finding: &Match) -> Option<u64> {
        // Line endings can shift byte offsets while leaving the captured bytes at
        // the same line and column. Require the exact capture in the index before
        // using its offset, so a checkout-only finding remains visible.
        let span = finding.location.source_span()?;
        if span.start_line != span.end_line || finding.is_base64 {
            return None;
        }
        let line = (span.start_line as usize).checked_sub(1)?;
        let line_start = *self.line_starts.get(line)?;
        let line_end = self.line_starts.get(line + 1).copied().unwrap_or(self.blob.len());
        let start = line_start + span.start_column as usize;
        let end = line_start + span.end_column as usize + 1;
        if end > line_end
            || self.blob.bytes().get(start..end)? != finding.fingerprint_value().as_bytes()
        {
            return None;
        }
        Some(finding.fingerprint_for_origin_at("git", OffsetSpan { start, end }))
    }
}

fn open_baseline_index(
    root: &Path,
) -> Option<(gix::Repository, Vec<crate::git_index::GitIndexEntry>)> {
    let repo = crate::input::open_git_repo_with_options(root, false).ok()??;
    let index_path = std::env::var_os("GIT_INDEX_FILE")
        .map(|index| root.join(index))
        .unwrap_or_else(|| repo.index_path());
    let index = crate::git_index::read_index(&index_path, repo.object_hash()).ok()?;
    Some((repo, index))
}

/// Applies an already-loaded baseline without writing it.
///
/// Legacy v1 fingerprints are global. Version 2 findings are suppressed only
/// when every repository represented by the finding contains that fingerprint.
pub fn apply_loaded_baseline(
    store: &mut FindingsStore,
    baseline: &BaselineFile,
    roots: &[PathBuf],
) -> Result<()> {
    apply_loaded_baseline_for_scan(store, baseline, roots, false)
}

pub(crate) fn apply_loaded_baseline_for_scan(
    store: &mut FindingsStore,
    baseline: &BaselineFile,
    roots: &[PathBuf],
    pre_commit_files: bool,
) -> Result<()> {
    validate_baseline(baseline)?;
    let legacy_known = legacy_fingerprints(baseline);
    let repository_known = repository_finding_keys(baseline);
    if legacy_known.is_empty() && repository_known.is_empty() {
        return Ok(());
    }
    let resolver = ScopeResolver::new(store, roots);
    let worktree_root = if pre_commit_files { roots.first().map(PathBuf::as_path) } else { None };
    let staged_index = std::cell::OnceCell::new();
    let mut staged_file: Option<(Arc<PathBuf>, Option<StagedBaselineFile>)> = None;

    for arc_msg in store.get_matches_mut() {
        if !arc_msg.2.visible {
            continue;
        }
        let (origins, blob, finding) = Arc::make_mut(arc_msg);
        let fingerprint = finding.finding_fingerprint;
        let finding_rule_id = finding.rule.id();
        let finding_line = finding.location.resolved_source_span().start.line;
        // The old staged hook records Git origins. The file hook records checkout
        // origins, while still accepting baselines created by the staged hook.
        let git_fingerprint = (pre_commit_files && matches!(origins.first(), Origin::File(_)))
            .then(|| finding.fingerprint_for_origin("git"));
        let contexts = resolver.all_contexts(origins, worktree_root);
        let baseline_contains = |fingerprints: &[u64]| {
            fingerprints.iter().any(|id| legacy_known.contains(id))
                || (!contexts.is_empty()
                    && contexts.iter().all(|context| {
                        repository_known.get(context.repository_id.as_str()).is_some_and(|known| {
                            fingerprints.iter().any(|&id| {
                                known.contains(&(
                                    id,
                                    context.path.as_str(),
                                    finding_rule_id,
                                    finding_line,
                                ))
                            })
                        })
                    }))
        };
        let mut fingerprints: SmallVec<[u64; 3]> = smallvec![fingerprint];
        fingerprints.extend(git_fingerprint);
        let mut known = baseline_contains(&fingerprints);
        if !known
            && let Some(root) = worktree_root
            && let Origin::File(file) = origins.first()
            && let Some((repo, index)) = staged_index.get_or_init(|| open_baseline_index(root))
        {
            if staged_file.as_ref().is_none_or(|(path, _)| path != &file.path) {
                let loaded = StagedBaselineFile::load(repo, index, &file.path, blob.num_bytes);
                staged_file = Some((Arc::clone(&file.path), loaded));
            }
            if let Some(id) =
                staged_file.as_ref().and_then(|(_, staged)| staged.as_ref()?.fingerprint(finding))
            {
                fingerprints.push(id);
                known = baseline_contains(&fingerprints);
            }
        }
        if known {
            debug!("Skipping finding due to baseline (fingerprint {fingerprint})");
            finding.visible = false;
        }
    }
    Ok(())
}

/// Builds a v2 baseline from the successfully scanned roots.
///
/// Existing v2 repositories outside `roots` are preserved. Repositories in
/// `roots` are replaced with exactly the reportable findings encountered in
/// this scan (hidden helper rules with `visible: false` are omitted by
/// default). Legacy entries are migrated to repository-scoped entries for the
/// current scan and removed from the resulting file.
pub fn build_managed_baseline(
    store: &FindingsStore,
    baseline: &BaselineFile,
    roots: &[PathBuf],
) -> Result<BaselineFile> {
    build_managed_baseline_with_options(store, baseline, roots, false)
}

/// Builds a v2 baseline from the successfully scanned roots, optionally
/// including hidden helper-rule matches when `include_hidden_findings` is set.
pub fn build_managed_baseline_with_options(
    store: &FindingsStore,
    baseline: &BaselineFile,
    roots: &[PathBuf],
    include_hidden_findings: bool,
) -> Result<BaselineFile> {
    validate_baseline(baseline)?;
    let resolver = ScopeResolver::new(store, roots);
    let mut scanned = resolver.scanned_repository_ids();
    type ObservationKey = (String, String, String, usize, u64);
    let mut observations = HashMap::<ObservationKey, RepositoryBaselineFinding>::new();
    let now = crate::util::format_rfc3339_utc_offset(Timestamp::now());

    let mut existing = HashMap::<ObservationKey, RepositoryBaselineFinding>::new();
    for repository in &baseline.repositories {
        for finding in &repository.findings {
            for fingerprint in parse_fingerprint(&finding.fingerprint) {
                existing
                    .entry((
                        repository.id.clone(),
                        finding.path.clone(),
                        finding.rule_id.clone(),
                        finding.line,
                        fingerprint,
                    ))
                    .or_insert_with(|| finding.clone());
            }
        }
    }

    for message in store.get_matches() {
        let (origins, _blob, finding) = message.as_ref();
        let include_in_baseline = include_hidden_findings || finding.rule.visible();
        let rule_id = finding.rule.id().to_string();
        let line = finding.location.resolved_source_span().start.line;
        for context in resolver.all_contexts(origins, None) {
            scanned.insert(context.repository_id.clone());
            if !include_in_baseline {
                continue;
            }
            let key = (
                context.repository_id,
                context.path.clone(),
                rule_id.clone(),
                line,
                finding.finding_fingerprint,
            );
            let candidate = RepositoryBaselineFinding {
                path: context.path,
                fingerprint: finding.finding_fingerprint.to_string(),
                rule_id: rule_id.clone(),
                line,
                first_seen_at: now.clone(),
                last_updated_at: now.clone(),
            };

            observations.entry(key.clone()).or_insert(candidate);

            if let Some(previous) = existing.get(&key)
                && let Some(current) = observations.get_mut(&key)
            {
                current.first_seen_at = previous.first_seen_at.clone();
                current.last_updated_at = previous.last_updated_at.clone();
            }
        }
    }

    let mut repositories = HashMap::<String, Vec<RepositoryBaselineFinding>>::new();
    for repository in &baseline.repositories {
        if !scanned.contains(&repository.id) {
            repositories.insert(repository.id.clone(), repository.findings.clone());
        }
    }
    for ((repository_id, _, _, _, _), finding) in observations {
        repositories.entry(repository_id).or_default().push(finding);
    }

    let mut repositories: Vec<_> = repositories
        .into_iter()
        .filter_map(|(id, mut findings)| {
            crate::util::sort_stable_by(&mut findings, |a, b| {
                a.path
                    .cmp(&b.path)
                    .then_with(|| a.line.cmp(&b.line))
                    .then_with(|| a.rule_id.cmp(&b.rule_id))
                    .then_with(|| a.fingerprint.cmp(&b.fingerprint))
            });
            findings.dedup_by(|a, b| {
                a.path == b.path
                    && a.line == b.line
                    && a.rule_id == b.rule_id
                    && a.fingerprint == b.fingerprint
            });
            (!findings.is_empty()).then_some(RepositoryBaseline { id, findings })
        })
        .collect();
    crate::util::sort_stable_by(&mut repositories, |a, b| a.id.cmp(&b.id));

    Ok(BaselineFile {
        version: Some(BASELINE_VERSION),
        fingerprint_algorithm: Some(FINGERPRINT_ALGORITHM.to_string()),
        repositories,
        exact_findings: ExactFindings::default(),
    })
}

/// Backward-compatible convenience API used by library callers and tests.
/// Scanner orchestration uses `apply_loaded_baseline` and
/// `build_managed_baseline` separately so parallel workers never write.
pub fn apply_baseline(
    store: &mut FindingsStore,
    baseline_path: &Path,
    manage: bool,
    roots: &[PathBuf],
) -> Result<()> {
    let baseline = if baseline_path.exists() {
        load_baseline(baseline_path)?
    } else {
        BaselineFile::default()
    };
    apply_loaded_baseline(store, &baseline, roots)?;
    if manage {
        let updated = build_managed_baseline(store, &baseline, roots)?;
        if updated != baseline || !baseline_path.exists() {
            save_baseline(baseline_path, &updated)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blob::{BlobId, BlobMetadata},
        location::{Location, OffsetSpan, SourcePoint, SourceSpan},
        matcher::{Match, SerializableCapture, SerializableCaptures},
        origin::{Origin, OriginSet},
        rules::rule::{Confidence, Rule, RuleSyntax},
    };
    use anyhow::Result;
    use smallvec::SmallVec;
    use std::{path::Path, sync::Arc};
    use tempfile::TempDir;

    #[test]
    fn unquoted_yaml_strings_keep_legacy_fingerprint_spelling() -> Result<()> {
        let dir = TempDir::new()?;
        let path = dir.path().join("baseline.yml");
        fs::write(
            &path,
            r#"
ExactFindings:
  matches:
    - filepath: 123
      fingerprint: 0x1234567890123456
      linenum: 1
      lastupdated: 2026-01-01
version: 2
fingerprint_algorithm: kingfisher-v1
repositories:
  - id: 42
    findings:
      - path: 456
        fingerprint: 1234567890123456
        rule_id: 1234
        line: 5
        first_seen_at: 2026-01-01
        last_updated_at: 2026-01-01
"#,
        )?;
        let baseline = load_baseline(&path)?;
        assert_eq!(baseline.exact_findings.matches[0].fingerprint, "0x1234567890123456");
        assert_eq!(baseline.repositories[0].findings[0].fingerprint, "1234567890123456");
        assert_eq!(baseline.repositories[0].id, "42");
        Ok(())
    }

    fn test_rule() -> Arc<Rule> {
        Arc::new(Rule::new(RuleSyntax {
            name: "test".to_string(),
            id: "test.rule".to_string(),
            pattern: "test".to_string(),
            min_entropy: 0.0,
            confidence: Confidence::Low,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        }))
    }

    fn empty_captures() -> SerializableCaptures {
        SerializableCaptures { captures: SmallVec::<[SerializableCapture; 2]>::new() }
    }

    fn make_store_with_match(fingerprint: u64, file_path: &Path) -> FindingsStore {
        let mut store = FindingsStore::new(PathBuf::from("."));
        let rule = test_rule();
        let match_item = Match {
            location: Location::with_source_span(
                OffsetSpan { start: 0, end: 1 },
                Some(SourceSpan {
                    start: SourcePoint { line: 1, column: 0 },
                    end: SourcePoint { line: 1, column: 1 },
                }),
            ),
            groups: empty_captures(),
            blob_id: BlobId::default(),
            finding_fingerprint: fingerprint,
            rule: Arc::clone(&rule),
            validation_response_body: None,
            validation_response_status: 0,
            validation_success: false,
            validation_outcome: kingfisher_core::ValidationOutcome::NotAttempted,
            calculated_entropy: 0.0,
            visible: true,
            is_base64: false,
            dependent_captures: std::collections::BTreeMap::new(),
            ambiguous_dependencies: Default::default(),
            dependency_candidates: Default::default(),
            utf16_columns: None,
        };

        let origin = OriginSet::from(Origin::from_file(file_path.to_path_buf()));
        let blob_meta = Arc::new(BlobMetadata {
            id: BlobId::default(),
            num_bytes: 0,
            mime_essence: None,
            language: None,
        });

        let entry = Arc::new((Arc::new(origin), blob_meta, match_item));
        store.get_matches_mut().push(entry);
        store
    }

    fn legacy_path(root: &Path, file: &Path) -> String {
        let mut expected = PathBuf::from(root.file_name().unwrap());
        if let Ok(stripped) = file.strip_prefix(root) {
            expected = expected.join(stripped);
        }
        normalize_path(&expected)
    }

    fn repository_id(remote: &str) -> String {
        canonical_remote_repository_id(remote).unwrap()
    }

    #[test]
    fn apply_baseline_writes_v2_and_filters_existing_fingerprints() -> Result<()> {
        let tmp = TempDir::new()?;
        let roots = [tmp.path().to_path_buf()];
        let secret_file = tmp.path().join("secret.txt");
        fs::write(&secret_file, "dummy")?;
        let baseline_path = tmp.path().join("baseline.yaml");
        let fingerprint = 0x1234_u64;

        let mut store = make_store_with_match(fingerprint, &secret_file);
        store.register_repo_link(roots[0].clone(), "https://example.com/team/repo.git".into());
        apply_baseline(&mut store, &baseline_path, true, &roots)?;

        let baseline = load_baseline(&baseline_path)?;
        assert_eq!(baseline.version, Some(BASELINE_VERSION));
        assert!(baseline.exact_findings.matches.is_empty());
        assert_eq!(baseline.repositories.len(), 1);
        assert_eq!(baseline.repositories[0].id, "git://example.com/team/repo");
        let entry = &baseline.repositories[0].findings[0];
        assert_eq!(entry.fingerprint, fingerprint.to_string());
        assert_eq!(entry.path, "secret.txt");

        let (_, _, recorded) = store.get_matches()[0].as_ref();
        assert!(recorded.visible);

        let mut follow_up = make_store_with_match(fingerprint, &secret_file);
        follow_up.register_repo_link(roots[0].clone(), "https://example.com/team/repo.git".into());
        apply_baseline(&mut follow_up, &baseline_path, false, &roots)?;
        assert!(!follow_up.get_matches()[0].as_ref().2.visible);
        Ok(())
    }

    #[test]
    fn repository_scoping_does_not_suppress_another_repository() -> Result<()> {
        let tmp = TempDir::new()?;
        let root_a = tmp.path().join("a");
        let root_b = tmp.path().join("b");
        fs::create_dir_all(&root_a)?;
        fs::create_dir_all(&root_b)?;
        let fingerprint = 42;
        let baseline = BaselineFile {
            version: Some(BASELINE_VERSION),
            fingerprint_algorithm: Some(FINGERPRINT_ALGORITHM.into()),
            repositories: vec![RepositoryBaseline {
                id: repository_id("https://example.com/team/a.git"),
                findings: vec![RepositoryBaselineFinding {
                    path: "secret.txt".into(),
                    fingerprint: fingerprint.to_string(),
                    rule_id: "test.rule".into(),
                    line: 1,
                    first_seen_at: "now".into(),
                    last_updated_at: "now".into(),
                }],
            }],
            exact_findings: ExactFindings::default(),
        };

        let mut store_a = make_store_with_match(fingerprint, &root_a.join("secret.txt"));
        store_a.register_repo_link(root_a.clone(), "https://example.com/team/a.git".into());
        apply_loaded_baseline(&mut store_a, &baseline, std::slice::from_ref(&root_a))?;
        assert!(!store_a.get_matches()[0].as_ref().2.visible);

        let mut store_b = make_store_with_match(fingerprint, &root_b.join("secret.txt"));
        store_b.register_repo_link(root_b.clone(), "https://example.com/team/b.git".into());
        apply_loaded_baseline(&mut store_b, &baseline, std::slice::from_ref(&root_b))?;
        assert!(store_b.get_matches()[0].as_ref().2.visible);
        Ok(())
    }

    #[test]
    fn managed_update_preserves_unscanned_repositories() -> Result<()> {
        let tmp = TempDir::new()?;
        let root_a = tmp.path().join("a");
        fs::create_dir_all(&root_a)?;
        let mut store = make_store_with_match(1, &root_a.join("new.txt"));
        store.register_repo_link(root_a.clone(), "https://example.com/team/a.git".into());
        let untouched = RepositoryBaseline {
            id: repository_id("https://example.com/team/b.git"),
            findings: vec![RepositoryBaselineFinding {
                path: "old.txt".into(),
                fingerprint: "2".into(),
                rule_id: "test.rule".into(),
                line: 1,
                first_seen_at: "then".into(),
                last_updated_at: "then".into(),
            }],
        };
        let baseline = BaselineFile {
            version: Some(BASELINE_VERSION),
            fingerprint_algorithm: Some(FINGERPRINT_ALGORITHM.into()),
            repositories: vec![untouched.clone()],
            exact_findings: ExactFindings::default(),
        };

        let updated = build_managed_baseline(&store, &baseline, std::slice::from_ref(&root_a))?;
        assert!(updated.repositories.contains(&untouched));
        assert!(updated.repositories.iter().any(|repo| {
            repo.id == repository_id("https://example.com/team/a.git")
                && repo.findings.iter().any(|finding| finding.fingerprint == "1")
        }));
        Ok(())
    }

    #[test]
    fn managed_update_groups_same_fingerprint_by_repository() -> Result<()> {
        let tmp = TempDir::new()?;
        let root_a = tmp.path().join("a");
        let root_b = tmp.path().join("b");
        fs::create_dir_all(&root_a)?;
        fs::create_dir_all(&root_b)?;
        let fingerprint = 7;

        let mut store = make_store_with_match(fingerprint, &root_a.join("secret.txt"));
        let store_b = make_store_with_match(fingerprint, &root_b.join("secret.txt"));
        store.get_matches_mut().extend(store_b.get_matches().iter().cloned());
        store.register_repo_link(root_a.clone(), "https://example.com/team/a.git".into());
        store.register_repo_link(root_b.clone(), "https://example.com/team/b.git".into());

        let roots = [root_a, root_b];
        let updated = build_managed_baseline(&store, &BaselineFile::default(), &roots)?;
        assert_eq!(updated.repositories.len(), 2);
        assert!(updated.repositories.iter().all(|repository| {
            repository.findings.len() == 1 && repository.findings[0].fingerprint == "7"
        }));
        assert_ne!(updated.repositories[0].id, updated.repositories[1].id);
        Ok(())
    }

    #[test]
    fn managing_legacy_baseline_migrates_to_v2() -> Result<()> {
        let tmp = TempDir::new()?;
        let root = tmp.path().to_path_buf();
        let file = root.join("secret.txt");
        let fingerprint = 99;
        let mut store = make_store_with_match(fingerprint, &file);
        store.register_repo_link(root.clone(), "https://example.com/team/repo.git".into());
        let legacy = BaselineFile {
            exact_findings: ExactFindings {
                matches: vec![BaselineFinding {
                    filepath: legacy_path(&root, &file),
                    fingerprint: fingerprint.to_string(),
                    linenum: 1,
                    lastupdated: "then".into(),
                }],
            },
            ..BaselineFile::default()
        };

        apply_loaded_baseline(&mut store, &legacy, std::slice::from_ref(&root))?;
        assert!(!store.get_matches()[0].as_ref().2.visible);
        let migrated = build_managed_baseline(&store, &legacy, std::slice::from_ref(&root))?;
        assert_eq!(migrated.version, Some(BASELINE_VERSION));
        assert!(migrated.exact_findings.matches.is_empty());
        assert_eq!(migrated.repositories[0].findings[0].fingerprint, "99");
        Ok(())
    }

    #[test]
    fn managing_baseline_is_idempotent() -> Result<()> {
        let tmp = TempDir::new()?;
        let roots = [tmp.path().to_path_buf()];
        let secret_file = tmp.path().join("secret.txt");
        fs::write(&secret_file, "dummy")?;
        let baseline_path = tmp.path().join("baseline.yaml");
        let fingerprint = 0xfeed_beef_dade_f00d_u64;

        let mut initial = make_store_with_match(fingerprint, &secret_file);
        apply_baseline(&mut initial, &baseline_path, true, &roots)?;
        let baseline_before = fs::read_to_string(&baseline_path)?;

        let mut rerun = make_store_with_match(fingerprint, &secret_file);
        apply_baseline(&mut rerun, &baseline_path, true, &roots)?;
        let baseline_after = fs::read_to_string(&baseline_path)?;
        assert_eq!(baseline_before, baseline_after);
        assert!(!rerun.get_matches()[0].as_ref().2.visible);
        Ok(())
    }

    #[test]
    fn parse_fingerprint_accepts_all_forms() {
        let value: u64 = 0xfeed_beef_dade_f00d;
        assert_eq!(parse_fingerprint(&format!("{:016x}", value)).as_slice(), &[value]);
        assert_eq!(parse_fingerprint(&format!("0x{:016x}", value)).as_slice(), &[value]);
        assert_eq!(parse_fingerprint(&format!("0X{:X}", value)).as_slice(), &[value]);
        assert_eq!(parse_fingerprint(&value.to_string()).as_slice(), &[value]);
        assert_eq!(parse_fingerprint("  42  ").as_slice(), &[42]);
        assert_eq!(parse_fingerprint("0").as_slice(), &[0]);
        assert!(parse_fingerprint("").is_empty());
        assert!(parse_fingerprint("notahex").is_empty());
    }

    #[test]
    fn parse_fingerprint_all_digit_16_chars_is_ambiguous() {
        let value = "1234567890123456";
        let parsed = parse_fingerprint(value);
        assert!(parsed.contains(&1234567890123456_u64));
        assert!(parsed.contains(&u64::from_str_radix(value, 16).unwrap()));
    }

    #[test]
    fn legacy_decimal_and_hex_fingerprints_still_match() -> Result<()> {
        let tmp = TempDir::new()?;
        let root = tmp.path().to_path_buf();
        let file = root.join("secret.txt");
        let decimal = 0xfeed_beef_dade_f00d_u64;
        let hex = 0x1a2b_3c4d_5e6f_7890_u64;

        for fingerprint in [decimal.to_string(), format!("{hex:016x}")] {
            let value = parse_fingerprint(&fingerprint)[0];
            let legacy = BaselineFile {
                exact_findings: ExactFindings {
                    matches: vec![BaselineFinding {
                        filepath: legacy_path(&root, &file),
                        fingerprint,
                        linenum: 1,
                        lastupdated: "then".into(),
                    }],
                },
                ..BaselineFile::default()
            };
            let mut store = make_store_with_match(value, &file);
            apply_loaded_baseline(&mut store, &legacy, std::slice::from_ref(&root))?;
            assert!(!store.get_matches()[0].as_ref().2.visible);
        }
        Ok(())
    }

    #[test]
    fn canonical_repository_ids_ignore_transport_and_git_suffix() {
        assert_eq!(
            canonical_remote_repository_id("https://Example.COM/team/repo.git"),
            Some("git://example.com/team/repo".into())
        );
        assert_eq!(
            canonical_remote_repository_id("git@example.com:team/repo.git"),
            Some("git://example.com/team/repo".into())
        );
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let baseline = BaselineFile { version: Some(3), ..BaselineFile::default() };
        assert!(validate_baseline(&baseline).is_err());
    }

    #[test]
    fn version_two_requires_supported_fingerprint_algorithm() {
        let missing = BaselineFile { version: Some(2), ..BaselineFile::default() };
        assert!(validate_baseline(&missing).is_err());

        let unknown = BaselineFile {
            version: Some(2),
            fingerprint_algorithm: Some("kingfisher-v99".into()),
            ..BaselineFile::default()
        };
        assert!(validate_baseline(&unknown).is_err());
    }

    #[test]
    fn v2_baseline_binds_suppression_to_path_rule_and_line() -> Result<()> {
        let tmp = TempDir::new()?;
        let root = tmp.path().to_path_buf();
        let fingerprint = 0x55aa_u64;
        let baseline = BaselineFile {
            version: Some(BASELINE_VERSION),
            fingerprint_algorithm: Some(FINGERPRINT_ALGORITHM.into()),
            repositories: vec![RepositoryBaseline {
                id: repository_id("https://example.com/team/repo.git"),
                findings: vec![RepositoryBaselineFinding {
                    path: "legacy.txt".into(),
                    fingerprint: fingerprint.to_string(),
                    rule_id: "test.rule".into(),
                    line: 1,
                    first_seen_at: "now".into(),
                    last_updated_at: "now".into(),
                }],
            }],
            exact_findings: ExactFindings::default(),
        };

        // Different path with the same fingerprint & rule must remain visible.
        let mut diff_path = make_store_with_match(fingerprint, &root.join("prod.env"));
        diff_path.register_repo_link(root.clone(), "https://example.com/team/repo.git".into());
        apply_loaded_baseline(&mut diff_path, &baseline, std::slice::from_ref(&root))?;
        assert!(diff_path.get_matches()[0].as_ref().2.visible);

        // Same path and fingerprint under a different rule must remain visible.
        let mut diff_rule = make_store_with_match(fingerprint, &root.join("legacy.txt"));
        diff_rule.register_repo_link(root.clone(), "https://example.com/team/repo.git".into());
        let mut alt_syntax = test_rule().syntax().clone();
        alt_syntax.id = "other.rule".into();
        Arc::make_mut(&mut diff_rule.get_matches_mut()[0]).2.rule = Arc::new(Rule::new(alt_syntax));
        apply_loaded_baseline(&mut diff_rule, &baseline, std::slice::from_ref(&root))?;
        assert!(diff_rule.get_matches()[0].as_ref().2.visible);

        // Exact (repository, path, rule_id, line, fingerprint) match is suppressed.
        let mut exact = make_store_with_match(fingerprint, &root.join("legacy.txt"));
        exact.register_repo_link(root.clone(), "https://example.com/team/repo.git".into());
        apply_loaded_baseline(&mut exact, &baseline, std::slice::from_ref(&root))?;
        assert!(!exact.get_matches()[0].as_ref().2.visible);
        Ok(())
    }

    fn make_match_for_rule(
        rule: Arc<Rule>,
        fingerprint: u64,
        file_path: &Path,
        visible: bool,
    ) -> crate::findings_store::FindingsStoreMessage {
        let origin = OriginSet::single(Origin::from_file(file_path.to_path_buf()));
        let blob = BlobMetadata {
            id: BlobId::new(b"blob"),
            num_bytes: 16,
            mime_essence: None,
            language: None,
        };
        let m = Match {
            location: Location::with_source_span(
                OffsetSpan::from_range(0..4),
                Some(SourceSpan {
                    start: SourcePoint { line: 1, column: 1 },
                    end: SourcePoint { line: 1, column: 5 },
                }),
            ),
            groups: SerializableCaptures {
                captures: smallvec![SerializableCapture {
                    name: None,
                    match_number: 0,
                    start: 0,
                    end: 4,
                    value: Arc::from("abcd"),
                }],
            },
            blob_id: blob.id,
            finding_fingerprint: fingerprint,
            rule,
            validation_response_body: None,
            validation_response_status: 0,
            validation_success: false,
            validation_outcome: kingfisher_core::ValidationOutcome::NotAttempted,
            calculated_entropy: 3.5,
            visible,
            is_base64: false,
            dependent_captures: Default::default(),
            ambiguous_dependencies: Default::default(),
            dependency_candidates: Default::default(),
            utf16_columns: None,
        };
        (Arc::new(origin), Arc::new(blob), m)
    }

    #[test]
    fn managed_baseline_omits_hidden_helper_matches_by_default_and_preserves_baselined_visible()
    -> Result<()> {
        let tmp = TempDir::new()?;
        let root = tmp.path().to_path_buf();
        let mut visible_syntax = test_rule().syntax().clone();
        visible_syntax.id = "custom.visible".into();
        visible_syntax.visible = true;
        let visible_rule = Arc::new(Rule::new(visible_syntax));

        let mut helper_syntax = test_rule().syntax().clone();
        helper_syntax.id = "custom.helper".into();
        helper_syntax.visible = false;
        let helper_rule = Arc::new(Rule::new(helper_syntax));

        let mut store = FindingsStore::new(root.clone());
        store.record(
            vec![
                make_match_for_rule(
                    Arc::clone(&visible_rule),
                    0x1111_u64,
                    &root.join("secret.txt"),
                    true,
                ),
                make_match_for_rule(
                    Arc::clone(&helper_rule),
                    0x2222_u64,
                    &root.join("storage.txt"),
                    false,
                ),
            ],
            false,
        );

        let managed =
            build_managed_baseline(&store, &BaselineFile::default(), std::slice::from_ref(&root))?;
        assert_eq!(managed.repositories.len(), 1);
        assert_eq!(managed.repositories[0].findings.len(), 1);
        assert_eq!(managed.repositories[0].findings[0].rule_id, "custom.visible");

        // Re-running after apply_loaded_baseline suppresses the visible match must
        // preserve the visible finding while continuing to omit the hidden helper.
        apply_loaded_baseline(&mut store, &managed, std::slice::from_ref(&root))?;
        assert!(!store.get_matches()[0].as_ref().2.visible);
        assert!(!store.get_matches()[1].as_ref().2.visible);

        let rerun = build_managed_baseline(&store, &managed, std::slice::from_ref(&root))?;
        assert_eq!(rerun, managed);

        // Opting into hidden findings explicitly includes the helper rule.
        let with_hidden = build_managed_baseline_with_options(
            &store,
            &BaselineFile::default(),
            std::slice::from_ref(&root),
            true,
        )?;
        assert_eq!(with_hidden.repositories.len(), 1);
        assert_eq!(with_hidden.repositories[0].findings.len(), 2);
        assert!(with_hidden.repositories[0].findings.iter().any(|f| f.rule_id == "custom.helper"));
        Ok(())
    }

    #[test]
    fn managed_baseline_prunes_stale_hidden_helper_entries_when_only_helpers_match() -> Result<()> {
        let tmp = TempDir::new()?;
        let root = tmp.path().to_path_buf();
        let mut helper_syntax = test_rule().syntax().clone();
        helper_syntax.id = "custom.helper".into();
        helper_syntax.visible = false;
        let helper_rule = Arc::new(Rule::new(helper_syntax));

        let stale = BaselineFile {
            version: Some(BASELINE_VERSION),
            fingerprint_algorithm: Some(FINGERPRINT_ALGORITHM.into()),
            repositories: vec![RepositoryBaseline {
                id: local_repository_id(&root),
                findings: vec![RepositoryBaselineFinding {
                    path: "storage.txt".into(),
                    fingerprint: 0x2222_u64.to_string(),
                    rule_id: "custom.helper".into(),
                    line: 1,
                    first_seen_at: "2026-01-01T00:00:00Z".into(),
                    last_updated_at: "2026-01-01T00:00:00Z".into(),
                }],
            }],
            exact_findings: ExactFindings::default(),
        };

        let mut store = FindingsStore::new(root.clone());
        store.record(
            vec![make_match_for_rule(helper_rule, 0x2222_u64, &root.join("storage.txt"), false)],
            false,
        );

        let updated = build_managed_baseline(&store, &stale, std::slice::from_ref(&root))?;
        assert!(
            updated.repositories.is_empty(),
            "stale hidden helper entry should be pruned, got {:?}",
            updated.repositories
        );
        Ok(())
    }
}

use std::{
    hash::{Hash, Hasher},
    path::PathBuf,
    str::FromStr,
    sync::Arc,
};

use anyhow::{Context, Result};

mod spill;
use kingfisher_core::fx_hash::{FxHashMap, FxHashSet, FxHasher};

use crate::{
    access_map::ScanAccessMapResult,
    blob::{BlobId, BlobMetadata},
    finding_data,
    git_url::GitUrl,
    location::OffsetSpan,
    matcher::Match,
    origin::{Origin, OriginSet},
    rules::rule::Rule,
    scan_audit::ScanAuditManifest,
    util::intern,
};

// share with Arc so every blob/origin is materialised once
pub type FindingsStoreMessage = (Arc<OriginSet>, Arc<BlobMetadata>, Match);

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct MatchIdInt(i64);
impl FromStr for MatchIdInt {
    type Err = std::num::ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<i64>().map(MatchIdInt)
    }
}

fn origin_fp(os: &OriginSet) -> u64 {
    let mut h = FxHasher::default();
    // OriginSet is iterable – hash each contained Origin
    for o in os.iter() {
        o.hash(&mut h);
    }
    h.finish()
}

fn origin_sets_equal(a: &OriginSet, b: &OriginSet) -> bool {
    a.len() == b.len() && a.iter().eq(b.iter())
}

fn update_dedup_field(hasher: &mut blake3::Hasher, tag: u8, bytes: &[u8]) {
    hasher.update(&[tag]);
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

#[inline(never)]
pub(crate) fn update_dependency_maps_hash(
    hasher: &mut blake3::Hasher,
    dependent_captures: &std::collections::BTreeMap<String, String>,
    ambiguous_dependencies: &std::collections::BTreeMap<String, usize>,
    dependency_candidates: &std::collections::BTreeMap<String, Vec<String>>,
) {
    hasher.update(b"D");
    hasher.update(&(dependent_captures.len() as u64).to_le_bytes());
    for (k, v) in dependent_captures {
        update_dedup_field(hasher, b'k', k.as_bytes());
        update_dedup_field(hasher, b'v', v.as_bytes());
    }
    hasher.update(&(ambiguous_dependencies.len() as u64).to_le_bytes());
    for (k, count) in ambiguous_dependencies {
        update_dedup_field(hasher, b'a', k.as_bytes());
        hasher.update(&(*count as u64).to_le_bytes());
    }
    hasher.update(&(dependency_candidates.len() as u64).to_le_bytes());
    for (k, vals) in dependency_candidates {
        update_dedup_field(hasher, b'c', k.as_bytes());
        hasher.update(&(vals.len() as u64).to_le_bytes());
        for val in vals {
            update_dedup_field(hasher, b'i', val.as_bytes());
        }
    }
}

fn dedup_origin_kind(origin: &OriginSet) -> &'static str {
    if origin.iter().any(|o| matches!(o, Origin::Extended(_))) { "ext" } else { "file_git" }
}

fn repo_identity_url(url: &str) -> &str {
    let url = url.trim_end_matches('/');
    url.strip_suffix(".git").unwrap_or(url)
}

pub struct FindingsStore {
    spill: Option<spill::FindingsSpill>,
    rules: Vec<Arc<Rule>>,
    matches: Vec<Arc<FindingsStoreMessage>>,
    index_map: FxHashMap<(BlobId, OffsetSpan), usize>,
    blobs: FxHashSet<BlobId>,
    clone_dir: PathBuf,
    atlassian_dir: Option<PathBuf>,
    // Deduplicate with full cryptographic digests, without retaining another
    // copy of each secret. Storage is fixed-size per unique finding.
    dedup_exact: FxHashSet<[u8; 32]>,
    blob_scoped_dependency_rule_ids: FxHashSet<String>,
    blob_meta: FxHashMap<BlobId, Arc<BlobMetadata>>,
    origin_meta: FxHashMap<u64, Vec<Arc<OriginSet>>>,
    docker_images: FxHashMap<PathBuf, String>,
    slack_links: FxHashMap<PathBuf, String>,
    teams_links: FxHashMap<PathBuf, String>,
    // A complete download can contain one link per page, version and attachment.
    // Share it with the per-root reporter without copying the entire map.
    confluence_links: Arc<FxHashMap<PathBuf, String>>,
    // Where the Jira site is opened in a browser, when it differs from the API address.
    jira_site_url: Option<String>,
    postman_links: FxHashMap<PathBuf, String>,
    s3_buckets: FxHashMap<PathBuf, String>,
    repo_links: FxHashMap<PathBuf, String>,
    // Provider-issued IDs are scoped to a repository URL, never to a blob or commit.
    repo_ids: FxHashMap<String, crate::git_host::RepositoryId>,
    access_map_results: Vec<ScanAccessMapResult>,
    scan_audit: Option<ScanAuditManifest>,
}

impl FindingsStore {
    pub fn new(clone_dir: PathBuf) -> Self {
        Self {
            spill: None,
            rules: Vec::new(),
            matches: Vec::new(),
            blobs: FxHashSet::default(),
            index_map: FxHashMap::default(),
            blob_meta: FxHashMap::default(),
            origin_meta: FxHashMap::default(),
            clone_dir,
            atlassian_dir: None,
            dedup_exact: FxHashSet::default(),
            blob_scoped_dependency_rule_ids: FxHashSet::default(),
            docker_images: FxHashMap::default(),
            slack_links: FxHashMap::default(),
            teams_links: FxHashMap::default(),
            confluence_links: Arc::default(),
            jira_site_url: None,
            postman_links: FxHashMap::default(),
            s3_buckets: FxHashMap::default(),
            repo_links: FxHashMap::default(),
            repo_ids: FxHashMap::default(),
            access_map_results: Vec::new(),
            scan_audit: None,
        }
    }

    /// Opt-in storage for findings accumulated between repository scans. Working
    /// sets for validation, deduplication, and reporting are restored explicitly.
    pub fn enable_spilling(&mut self) -> Result<()> {
        if self.spill.is_none() {
            match spill::FindingsSpill::new() {
                Ok(file) => self.spill = Some(file),
                Err(error) if spill::is_storage_full(&error) => {
                    log::warn!(
                        "Temporary storage is full; --disk-offload is disabled for this scan. Continuing in memory; memory use may increase."
                    );
                }
                Err(error) => {
                    return Err(error.context("Failed to create temporary findings storage"));
                }
            }
        }
        Ok(())
    }

    pub fn spill_pending(&mut self) -> Result<()> {
        let Some(spill) = &mut self.spill else {
            return Ok(());
        };
        if self.matches.is_empty() {
            return Ok(());
        }
        if matches!(
            spill.append(&self.matches).context("Failed to store accumulated findings on disk")?,
            spill::AppendOutcome::StorageFull
        ) {
            log::warn!(
                "Temporary storage is full; restoring accumulated findings to memory and disabling --disk-offload for the remainder of this scan. Memory use may increase."
            );
            self.restore_spilled_with_cleanup(false).context(
                "Temporary storage filled up and findings could not be restored to memory",
            )?;
            self.spill = None;
            return Ok(());
        }
        self.matches = Vec::new();
        self.index_map = FxHashMap::default();
        self.blob_meta = FxHashMap::default();
        self.origin_meta = FxHashMap::default();
        // Keep digest and blob sets so later repositories retain global dedup semantics.
        Ok(())
    }

    pub fn restore_spilled(&mut self) -> Result<()> {
        self.restore_spilled_with_cleanup(true)
    }

    fn restore_spilled_with_cleanup(&mut self, truncate: bool) -> Result<()> {
        let Some(spill) = &mut self.spill else {
            return Ok(());
        };
        if spill.is_empty() {
            return Ok(());
        }
        // Build a replacement working set in batches, pooling metadata as it is
        // read. On any read error both the original spill and pending rows survive.
        let mut restored = Self::new(self.clone_dir.clone());
        spill
            .read_batches(&self.rules, |batch| {
                restored.record(batch, false);
            })
            .context("Failed to restore accumulated findings")?;
        if truncate {
            spill.clear()?;
        }
        let pending = std::mem::take(&mut self.matches);
        for message in pending {
            restored.record(vec![Arc::unwrap_or_clone(message)], false);
        }
        self.matches = restored.matches;
        self.index_map = restored.index_map;
        self.blob_meta = restored.blob_meta;
        self.origin_meta = restored.origin_meta;
        Ok(())
    }

    fn assert_restored(&self) {
        assert!(
            self.spill.as_ref().is_none_or(spill::FindingsSpill::is_empty),
            "restore spilled findings before reading or modifying the working set"
        );
    }

    pub fn update_matches_in_place(&mut self, updated_matches: Vec<Arc<FindingsStoreMessage>>) {
        self.assert_restored();
        for updated_match in updated_matches {
            let (_, _, updated) = &*updated_match;
            // Construct the same key used in record()
            let key = (updated.blob_id, updated.location.offset_span);
            // If we have an existing match, update it in-place
            if let Some(&idx) = self.index_map.get(&key) {
                // Get the Arc in self.matches at position idx
                let arc_in_store = &mut self.matches[idx];
                // Arc::make_mut lets us mutate the inner tuple as long as this Arc is not shared
                let (_, _, existing) = Arc::make_mut(arc_in_store);
                existing.validation_success = updated.validation_success;
                existing.validation_response_status = updated.validation_response_status;
                existing.validation_outcome = updated.validation_outcome;
                existing.validation_response_body = updated.validation_response_body.clone();
            }
        }
    }

    /// Replaces all stored matches with the new deduplicated matches.
    /// It also rebuilds the index map and the blobs set accordingly.
    pub fn replace_matches(&mut self, new_matches: Vec<Arc<FindingsStoreMessage>>) {
        self.assert_restored();
        self.matches = new_matches;
        self.index_map.clear();
        self.blobs.clear();
        for (i, message) in self.matches.iter().enumerate() {
            let blob_id = message.1.id;
            let offset_span = message.2.location.offset_span;
            self.index_map.insert((blob_id, offset_span), i);
            self.blobs.insert(blob_id);
        }
    }

    pub fn get_rules(&self) -> Result<Vec<Arc<Rule>>> {
        Ok(self.rules.clone())
    }

    pub fn get_matches(&self) -> &[Arc<FindingsStoreMessage>] {
        self.assert_restored();
        &self.matches
    }

    pub fn get_matches_mut(&mut self) -> &mut Vec<Arc<FindingsStoreMessage>> {
        self.assert_restored();
        &mut self.matches
    }

    pub(crate) fn set_access_map_results(&mut self, results: Vec<ScanAccessMapResult>) {
        self.access_map_results = results;
    }

    pub(crate) fn access_map_results(&self) -> &[ScanAccessMapResult] {
        &self.access_map_results
    }

    pub fn set_scan_audit(&mut self, audit: ScanAuditManifest) {
        self.scan_audit = Some(audit);
    }

    pub fn scan_audit(&self) -> Option<&ScanAuditManifest> {
        self.scan_audit.as_ref()
    }

    pub fn record_rules(&mut self, rules: &[Arc<Rule>]) {
        // Clear existing data and extend in place
        self.rules.clear();
        self.rules.extend_from_slice(rules);
        self.blob_scoped_dependency_rule_ids.clear();
        for rule in rules {
            for dependency in rule.syntax().depends_on_rule.iter().flatten() {
                let Some(dependency_rule) =
                    rules.iter().find(|candidate| candidate.id() == dependency.rule_id)
                else {
                    continue;
                };

                // Helper rules must remain available for each blob so a nearby credential can
                // use them during validation. Visible findings, however, retain the normal
                // global content deduplication; making them blob-scoped turns one historical
                // secret into a finding for every revision that contains it.
                if !dependency_rule.syntax().visible {
                    self.blob_scoped_dependency_rule_ids.insert(dependency.rule_id.to_uppercase());
                }
            }
        }
    }

    /// Insert a batch of findings.  
    /// Returns the number of *new blobs* discovered in this batch.
    ///
    /// * `dedup == true` -- full cryptographic digests suppress duplicate findings.
    /// * Side-tables reuse metadata Arcs by blob ID and origin-set hash, avoiding
    ///   repeated copies of shared metadata.
    pub fn record(&mut self, batch: Vec<FindingsStoreMessage>, dedup: bool) -> usize {
        let mut added = 0;

        for (origin, blob_md, m) in batch {
            /*───────────────────────────────────────────────────────────────┐
            │ 1. Optional duplicate filter                                  │
            └───────────────────────────────────────────────────────────────*/
            if dedup {
                // Prefer the full unnamed match (index 0). Fall back to a named TOKEN capture
                // before using whatever capture is available.
                let snippet = m
                    .groups
                    .captures
                    .iter()
                    .find(|c| c.name.is_none() && c.match_number == 0)
                    .map(|c| c.raw_value())
                    .or_else(|| {
                        m.groups
                            .captures
                            .iter()
                            .find(|c| matches!(c.name, Some("TOKEN")))
                            .map(|c| c.raw_value())
                    })
                    .or_else(|| m.groups.captures.first().map(|c| c.raw_value()))
                    .unwrap_or("");

                let origin_kind = dedup_origin_kind(&origin);

                let rule_id = m.rule.id().to_uppercase();
                let mut hasher = blake3::Hasher::new();
                update_dedup_field(&mut hasher, b'r', rule_id.as_bytes());
                update_dedup_field(&mut hasher, b'k', origin_kind.as_bytes());
                update_dedup_field(&mut hasher, b's', snippet.as_bytes());
                if self.blob_scoped_dependency_rule_ids.contains(&rule_id) {
                    update_dedup_field(&mut hasher, b'b', blob_md.id.hex().as_bytes());
                }
                // Association is resolved before storage: keep distinct validation contexts,
                // including a bare occurrence followed by a fully paired occurrence.
                if !m.rule.syntax().depends_on_rule.is_empty() {
                    update_dependency_maps_hash(
                        &mut hasher,
                        &m.dependent_captures,
                        &m.ambiguous_dependencies,
                        &m.dependency_candidates,
                    );
                }
                if let Some(scope) = self.repository_dedup_scope(&origin) {
                    update_dedup_field(&mut hasher, b'p', scope.as_bytes());
                }
                let digest = *hasher.finalize().as_bytes();

                if !self.dedup_exact.insert(digest) {
                    continue; // duplicate confirmed by its cryptographic digest
                }
            }

            /*───────────────────────────────────────────────────────────────┐
            │ 2.  Intern / pool the heavy structs                           │
            └───────────────────────────────────────────────────────────────*/
            // one Arc<BlobMetadata> per BlobId
            let blob_arc =
                self.blob_meta.entry(blob_md.id).or_insert_with(|| blob_md.clone()).clone();

            // one Arc<OriginSet> per equal OriginSet (verify equality on hash bucket hit)
            let fp = origin_fp(&origin);
            let bucket = self.origin_meta.entry(fp).or_default();
            let origin_arc = if let Some(existing) =
                bucket.iter().find(|existing| origin_sets_equal(existing, &origin))
            {
                Arc::clone(existing)
            } else {
                bucket.push(Arc::clone(&origin));
                origin
            };

            /*───────────────────────────────────────────────────────────────┐
            │ 3.  Core bookkeeping                                          │
            └───────────────────────────────────────────────────────────────*/
            if self.blobs.insert(blob_arc.id) {
                added += 1; // first time we see this blob
            }

            let msg = Arc::new((origin_arc, blob_arc, m));
            self.matches.push(msg);

            let idx = self.matches.len() - 1;
            let blob_id = self.matches[idx].1.id;
            let offset_span = self.matches[idx].2.location.offset_span;
            self.index_map.insert((blob_id, offset_span), idx);
        }

        added
    }

    pub fn get_num_matches(&self) -> usize {
        self.assert_restored();
        // only count visible matches
        self.matches
            .iter()
            .filter(|msg| {
                let (_, _, match_item) = msg.as_ref();
                match_item.visible
            })
            .count()
    }

    pub fn get_summary(&self, include_hidden_findings: bool) -> FxHashMap<&'static str, usize> {
        self.assert_restored();
        self.matches
            .iter()
            .filter(|msg| {
                let (_, _, match_item) = &***msg;
                include_hidden_findings || match_item.visible
            })
            .fold(FxHashMap::default(), |mut acc, msg| {
                let (_, _, m) = &**msg;
                *acc.entry(intern(m.rule.name())).or_insert(0) += 1;
                acc
            })
    }

    pub fn clone_destination(&self, repo_url: &GitUrl) -> PathBuf {
        let raw = repo_url.as_str();
        // Keep the directory name compact (<= 49 chars) so nested Git paths such as
        // objects/pack/pack-<40-hex>.pack stay safely within Windows MAX_PATH (260).
        let hash = blake3::hash(raw.as_bytes()).to_hex();
        let short_hash = &hash.as_str()[..32];
        let mut slug = String::with_capacity(16);
        let mut prev_underscore = false;
        for ch in raw.chars() {
            if slug.len() >= 16 {
                break;
            }
            if ch.is_ascii_alphanumeric() || ch == '-' {
                slug.push(ch);
                prev_underscore = false;
            } else if !prev_underscore && !slug.is_empty() {
                slug.push('_');
                prev_underscore = true;
            }
        }
        let slug = slug.trim_matches(['_', '-']);
        let dir_name = if slug.is_empty() {
            format!("repo-{short_hash}")
        } else {
            format!("{slug}-{short_hash}")
        };
        self.clone_dir.join(dir_name)
    }

    /// Return the directory used to store cloned repositories and other
    /// temporary artifacts.
    pub fn clone_root(&self) -> PathBuf {
        self.clone_dir.clone()
    }

    /// Keep concurrent and successive downloads separate in a persistent clone directory.
    /// The CLI already gives each scan its own private root without --git-clone-dir.
    pub(crate) fn isolate_atlassian_downloads(&mut self) -> Result<()> {
        std::fs::create_dir_all(&self.clone_dir)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix("atlassian-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let dir =
            builder.tempdir_in(&self.clone_dir).context("Creating Atlassian scan directory")?;
        self.atlassian_dir = Some(dir.keep());
        Ok(())
    }

    pub(crate) fn atlassian_root(&self) -> &std::path::Path {
        self.atlassian_dir.as_deref().unwrap_or(&self.clone_dir)
    }

    pub fn register_docker_image(&mut self, dir: PathBuf, image: String) {
        self.docker_images.insert(dir, image);
    }

    pub fn docker_images(&self) -> &FxHashMap<PathBuf, String> {
        &self.docker_images
    }

    pub fn register_slack_message(&mut self, path: PathBuf, permalink: String) {
        self.slack_links.insert(path, permalink);
    }

    pub fn slack_links(&self) -> &FxHashMap<PathBuf, String> {
        &self.slack_links
    }

    pub fn register_teams_message(&mut self, path: PathBuf, url: String) {
        self.teams_links.insert(path, url);
    }

    pub fn teams_links(&self) -> &FxHashMap<PathBuf, String> {
        &self.teams_links
    }

    pub fn register_confluence_page(&mut self, path: PathBuf, link: String) {
        Arc::make_mut(&mut self.confluence_links).insert(path, link);
    }

    pub fn confluence_links(&self) -> &FxHashMap<PathBuf, String> {
        &self.confluence_links
    }

    pub fn set_jira_site_url(&mut self, url: String) {
        self.jira_site_url = Some(url);
    }

    pub fn jira_site_url(&self) -> Option<&str> {
        self.jira_site_url.as_deref()
    }

    pub fn register_postman_resource(&mut self, path: PathBuf, link: String) {
        self.postman_links.insert(path, link);
    }

    pub fn postman_links(&self) -> &FxHashMap<PathBuf, String> {
        &self.postman_links
    }

    pub fn register_repo_link(&mut self, path: PathBuf, link: String) {
        self.repo_links.insert(path, link);
    }

    pub fn repo_links(&self) -> &FxHashMap<PathBuf, String> {
        &self.repo_links
    }

    pub(crate) fn register_repo_id(
        &mut self,
        url: &str,
        id: impl Into<crate::git_host::RepositoryId>,
    ) {
        self.repo_ids.insert(repo_identity_url(url).to_owned(), id.into());
    }

    pub(crate) fn repo_id(&self, url: &str) -> Option<crate::git_host::RepositoryId> {
        self.repo_ids.get(repo_identity_url(url)).cloned()
    }

    /// Identical secrets in distinct provider repositories must retain both IDs.
    /// Preserve existing content deduplication when no repository ID is known.
    pub(crate) fn repository_dedup_scope(&self, origins: &OriginSet) -> Option<String> {
        origins.iter().find_map(|origin| {
            let Origin::GitRepo(repo) = origin else { return None };
            let link = self.repo_links.get(repo.repo_path.as_ref())?;
            let id = self.repo_id(link)?;
            let url = kingfisher_core::url::Url::parse(link).ok()?;
            let host = match (url.host_str(), url.port()) {
                (Some(h), Some(p)) => format!("{h}:{p}"),
                (Some(h), None) => h.to_string(),
                (None, _) => String::new(),
            };
            Some(serde_json::json!([host, id]).to_string())
        })
    }

    /// Carry repository metadata into a per-repository reporting store.
    pub(crate) fn copy_repo_metadata_from(&mut self, other: &Self, root: &std::path::Path) {
        self.atlassian_dir.clone_from(&other.atlassian_dir);
        self.jira_site_url.clone_from(&other.jira_site_url);
        if !other.confluence_links.is_empty()
            && root == other.atlassian_root().join("confluence_pages")
        {
            self.confluence_links.clone_from(&other.confluence_links);
        }
        if let Some(link) = other.repo_links.get(root) {
            self.register_repo_link(root.to_path_buf(), link.clone());
            if let Some(id) = other.repo_id(link) {
                self.register_repo_id(link, id);
            }
        }
    }

    pub fn register_s3_bucket(&mut self, dir: PathBuf, bucket: String) {
        self.s3_buckets.insert(dir, bucket);
    }

    pub fn s3_buckets(&self) -> &FxHashMap<PathBuf, String> {
        &self.s3_buckets
    }

    pub fn merge_from(&mut self, other: &FindingsStore, dedup: bool) {
        if let Some(audit) = other.scan_audit() {
            self.scan_audit = Some(audit.clone());
        }
        for (dir, link) in other.repo_links() {
            self.repo_links.entry(dir.clone()).or_insert_with(|| link.clone());
        }
        for (url, id) in &other.repo_ids {
            self.repo_ids.entry(url.clone()).or_insert_with(|| id.clone());
        }

        for (dir, bucket) in other.s3_buckets() {
            self.s3_buckets.entry(dir.clone()).or_insert_with(|| bucket.clone());
        }

        for (dir, image) in other.docker_images() {
            self.docker_images.entry(dir.clone()).or_insert_with(|| image.clone());
        }

        for (dir, link) in other.slack_links() {
            self.slack_links.entry(dir.clone()).or_insert_with(|| link.clone());
        }

        for (dir, link) in other.teams_links() {
            self.teams_links.entry(dir.clone()).or_insert_with(|| link.clone());
        }

        if !other.confluence_links.is_empty()
            && !Arc::ptr_eq(&self.confluence_links, &other.confluence_links)
        {
            let links = Arc::make_mut(&mut self.confluence_links);
            for (dir, link) in other.confluence_links() {
                links.entry(dir.clone()).or_insert_with(|| link.clone());
            }
        }

        if self.atlassian_dir.is_none() {
            self.atlassian_dir.clone_from(&other.atlassian_dir);
        }
        if self.jira_site_url.is_none() {
            self.jira_site_url = other.jira_site_url().map(str::to_owned);
        }

        for (dir, link) in other.postman_links() {
            self.postman_links.entry(dir.clone()).or_insert_with(|| link.clone());
        }

        for chunk in other.get_matches().chunks(1024) {
            let batch = chunk
                .iter()
                .map(|msg| {
                    let (origin, blob_md, m) = msg.as_ref();
                    (Arc::clone(origin), Arc::clone(blob_md), m.clone())
                })
                .collect();
            self.record(batch, dedup);
        }
    }

    pub fn get_finding_data_iter(
        &self,
    ) -> impl Iterator<Item = finding_data::FindingMetadata> + '_ {
        self.assert_restored();
        self.matches.iter().map(|msg| {
            let (_, _, match_item) = &**msg;
            finding_data::FindingMetadata {
                rule_name: match_item.rule.name().to_string(),
                num_matches: 1,
                comment: None,
                visible: match_item.visible,
                finding_id: match_item.finding_id(),
                rule_finding_fingerprint: match_item.rule.finding_sha1_fingerprint().to_string(),
                rule_text_id: match_item.rule.id().to_string(),
            }
        })
    }

    pub fn get_finding_metadata(
        &self,
        metadata: &finding_data::FindingMetadata,
        _max_matches: Option<usize>,
    ) -> Result<Vec<finding_data::FindingDataEntry>> {
        self.assert_restored();
        self.matches
            .iter()
            .filter(|msg| {
                let (_, _, match_item) = msg.as_ref();
                match_item.rule.name() == metadata.rule_name
            })
            .map(|msg| {
                let (origin, blob_metadata, match_item) = &**msg;
                Ok(finding_data::FindingDataEntry {
                    origin: (**origin).clone(),
                    blob_metadata: (**blob_metadata).clone(),
                    match_val: match_item.clone(),
                    match_id: MatchIdInt::from_str(&match_item.finding_id())?,
                    match_comment: None,
                    visible: match_item.visible,
                    match_confidence: match_item.rule.confidence(),
                    validation_response_body: match_item.validation_response_body.clone(),
                    validation_response_status: match_item.validation_response_status,
                    validation_success: match_item.validation_success,
                    validation_outcome: match_item.validation_outcome,
                })
            })
            .collect()
    }

    /// Return an iterator that yields `chunk_size` matches at a time.
    /// Clones the `Arc` wrappers only – zero extra allocation for Match bodies.
    pub fn cursor(
        &self,
        chunk_size: usize,
    ) -> impl Iterator<Item = Vec<std::sync::Arc<FindingsStoreMessage>>> + '_ {
        self.assert_restored();
        self.matches.chunks(chunk_size).map(|slice| slice.to_vec()) // keep Arc pointers
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::FindingsStore;
    use crate::rules::rule::{DependsOnRule, Rule, RuleSyntax};

    #[test]
    fn isolated_atlassian_downloads_preserve_links_and_other_clone_paths() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let mut first = FindingsStore::new(temp.path().to_owned());
        let mut second = FindingsStore::new(temp.path().to_owned());
        first.isolate_atlassian_downloads()?;
        second.isolate_atlassian_downloads()?;
        assert_ne!(first.atlassian_root(), second.atlassian_root());
        assert_eq!(first.clone_root(), temp.path());

        let root = first.atlassian_root().join("confluence_pages");
        let page = root.join("0-42.json");
        let link = "https://site.example/wiki/42";
        first.register_confluence_page(page.clone(), link.into());
        let mut streamed = FindingsStore::new(first.clone_root());
        streamed.copy_repo_metadata_from(&first, &root);
        assert_eq!(streamed.atlassian_root(), first.atlassian_root());
        assert_eq!(streamed.confluence_links().get(&page).map(String::as_str), Some(link));
        first.merge_from(&streamed, false);
        assert!(Arc::ptr_eq(&first.confluence_links, &streamed.confluence_links));
        Ok(())
    }

    #[test]
    fn clone_destination_is_injective_and_single_component() {
        use std::path::Component;
        let root = std::path::PathBuf::from("clones");
        let store = FindingsStore::new(root.clone());
        let a: crate::git_url::GitUrl = "https://example.com/a/b.git".parse().unwrap();
        let b: crate::git_url::GitUrl = "https://example.com/a_b.git".parse().unwrap();
        let win: crate::git_url::GitUrl =
            "git@example.com:org/C:relative/repo\\nested/CON.git".parse().unwrap();

        let dest_a = store.clone_destination(&a);
        let dest_b = store.clone_destination(&b);
        let dest_win = store.clone_destination(&win);

        assert_ne!(dest_a, dest_b);
        for dest in [&dest_a, &dest_b, &dest_win] {
            let rel = dest.strip_prefix(&root).unwrap();
            let mut comps = rel.components();
            assert!(matches!(comps.next(), Some(Component::Normal(_))));
            assert!(comps.next().is_none());
            let name = rel.to_str().unwrap();
            assert!(!name.contains(['/', '\\', ':']));
            assert!(name.len() <= 49, "clone dir name too long for Windows MAX_PATH: {name}");
        }
    }

    #[test]
    fn repository_ids_survive_per_repo_reporting_and_merge() {
        let mut shared = FindingsStore::new(std::env::temp_dir());
        let root = shared.clone_root().join("source");
        let fork_root = shared.clone_root().join("fork");
        let source = "https://github.com/acme/source.git";
        let fork = "https://github.com/alice/fork.git";
        shared.register_repo_link(root.clone(), source.to_owned());
        shared.register_repo_link(fork_root.clone(), fork.to_owned());
        shared.register_repo_id(source, 123456789);
        shared.register_repo_id(fork, 987654321);

        let mut per_repo = FindingsStore::new(shared.clone_root());
        per_repo.copy_repo_metadata_from(&shared, &root);
        assert_eq!(per_repo.repo_id("https://github.com/acme/source"), Some(123456789.into()));
        assert_eq!(per_repo.repo_id(fork), None);
        assert_eq!(per_repo.repo_links().get(&root).map(String::as_str), Some(source));

        let mut merged = FindingsStore::new(shared.clone_root());
        merged.merge_from(&per_repo, false);
        assert_eq!(merged.repo_id(source), Some(123456789.into()));
        assert_eq!(merged.repo_id(fork), None);

        // A renamed repository retains its provider-issued ID; a fork does not.
        merged.register_repo_id("https://github.com/acme/renamed.git", 123456789);
        merged.merge_from(&shared, false);
        assert_eq!(merged.repo_id("https://github.com/acme/renamed.git"), Some(123456789.into()));
        assert_eq!(merged.repo_id(fork), Some(987654321.into()));
    }

    fn rule(id: &str, visible: bool, depends_on_rule: Vec<Option<DependsOnRule>>) -> Arc<Rule> {
        Arc::new(Rule::new(RuleSyntax {
            name: id.to_owned(),
            id: id.to_owned(),
            pattern: String::new(),
            min_entropy: 0.0,
            confidence: Default::default(),
            visible,
            examples: Vec::new(),
            negative_examples: Vec::new(),
            references: Vec::new(),
            validation: None,
            revocation: None,
            depends_on_rule,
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

    #[test]
    fn visible_dependency_rules_keep_global_content_deduplication() {
        let helper = rule("custom.test.helper", false, Vec::new());
        let visible_secret = rule("custom.test.secret", true, Vec::new());
        let consumer = rule(
            "custom.test.consumer",
            true,
            vec![
                Some(DependsOnRule {
                    rule_id: helper.id().to_owned(),
                    verify_candidates: false,
                    variable: "HELPER".to_owned(),
                    optional: false,
                    within: None,
                }),
                Some(DependsOnRule {
                    rule_id: visible_secret.id().to_owned(),
                    verify_candidates: false,
                    variable: "SECRET".to_owned(),
                    optional: false,
                    within: None,
                }),
            ],
        );

        let mut store = FindingsStore::new(std::env::temp_dir());
        store.record_rules(&[helper, visible_secret, consumer]);

        assert!(store.blob_scoped_dependency_rule_ids.contains("CUSTOM.TEST.HELPER"));
        assert!(!store.blob_scoped_dependency_rule_ids.contains("CUSTOM.TEST.SECRET"));
    }

    fn spill_message(rule: Arc<Rule>, token: &str, offset: usize) -> super::FindingsStoreMessage {
        use crate::{
            blob::{BlobId, BlobMetadata},
            location::{Location, OffsetSpan},
            matcher::{Match, SerializableCapture, SerializableCaptures},
            origin::{Origin, OriginSet},
        };
        let id = BlobId::new(token.as_bytes());
        (
            Arc::new(OriginSet::single(Origin::from_file("fixture.txt".into()))),
            Arc::new(BlobMetadata {
                id,
                num_bytes: token.len(),
                mime_essence: Some("text/plain".into()),
                language: None,
            }),
            Match {
                rule,
                blob_id: id,
                location: Location {
                    offset_span: OffsetSpan { start: offset, end: offset + token.len() },
                    source_span: None,
                },
                groups: SerializableCaptures {
                    captures: smallvec::smallvec![SerializableCapture {
                        name: Some("TOKEN"),
                        match_number: 0,
                        start: offset,
                        end: offset + token.len(),
                        value: token.into()
                    }],
                },
                finding_fingerprint: 123,
                validation_response_body: Some("response body".into()),
                validation_response_status: 200,
                validation_success: true,
                validation_outcome: kingfisher_core::ValidationOutcome::VerifiedActive,
                calculated_entropy: 4.5,
                visible: true,
                is_base64: true,
                dependent_captures: [("HOST".into(), "fixture.invalid".into())].into(),
                ambiguous_dependencies: [("USER".into(), 2)].into(),
                dependency_candidates: [("USER".into(), vec!["first".into(), "second".into()])]
                    .into(),
                utf16_columns: None,
            },
        )
    }

    #[test]
    fn spill_round_trip_releases_payloads_and_preserves_dedup_and_validation() -> anyhow::Result<()>
    {
        let rule = rule("custom.spill", true, Vec::new());
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.record_rules(&[Arc::clone(&rule)]);
        store.enable_spilling()?;
        let message = spill_message(Arc::clone(&rule), "private-test-token", 3);
        let value = Arc::downgrade(&message.2.groups.captures[0].value);
        store.record(vec![message], true);
        store.spill_pending()?;
        assert!(store.matches.is_empty());
        assert!(value.upgrade().is_none(), "spilling must actually release captured values");
        // Same credential in a later repository stays deduplicated across spill boundaries.
        store.record(vec![spill_message(Arc::clone(&rule), "private-test-token", 9)], true);
        assert!(store.matches.is_empty());
        store.record(vec![spill_message(Arc::clone(&rule), "second-test-token", 20)], true);
        store.spill_pending()?;
        store.restore_spilled()?;
        assert_eq!(store.get_matches().len(), 2);
        let restored = &store.get_matches()[0].2;
        assert_eq!(restored.groups.captures[0].raw_value(), "private-test-token");
        assert_eq!(restored.location.offset_span.start, 3);
        assert!(restored.location.source_span.is_none());
        assert_eq!(restored.finding_fingerprint, 123);
        assert_eq!(restored.validation_response_body.as_deref(), Some("response body"));
        assert_eq!(restored.validation_outcome, kingfisher_core::ValidationOutcome::VerifiedActive);
        assert_eq!(restored.validation_response_status, 200);
        assert!(restored.validation_success && restored.is_base64);
        assert_eq!(restored.dependent_captures["HOST"], "fixture.invalid");
        assert_eq!(restored.ambiguous_dependencies["USER"], 2);
        assert_eq!(restored.dependency_candidates["USER"], ["first", "second"]);
        assert!(Arc::ptr_eq(&restored.rule, &rule));
        store.restore_spilled()?;
        assert_eq!(store.get_matches().len(), 2, "restoring twice must not duplicate findings");
        Ok(())
    }

    #[test]
    fn spill_preserves_git_commit_context_and_rebuilds_metadata_sharing() -> anyhow::Result<()> {
        let rule = rule("private.spill.git", true, Vec::new());
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.record_rules(&[Arc::clone(&rule)]);
        store.enable_spilling()?;
        let mut message = spill_message(Arc::clone(&rule), "git-test-token", 7);
        message.0 = Arc::new(crate::origin::OriginSet::single(
            crate::origin::Origin::from_git_repo_with_first_commit(
                Arc::new("repository".into()),
                Arc::new(crate::git_commit_metadata::CommitMetadata {
                    commit_id: gix::ObjectId::from_hex(
                        b"0123456789abcdef0123456789abcdef01234567",
                    )?,
                    author_name: Some("Original Author".into()),
                    author_email: Some("original@example.invalid".into()),
                    committer_name: "Fixture Author".into(),
                    committer_email: "fixture@example.invalid".into(),
                    committer_timestamp: gix::date::Time::new(1_700_000_000, -25_200),
                }),
                "nested/credential.txt".into(),
            ),
        ));
        let expected_origin = serde_json::to_value(&message.0)?;
        store.record(vec![message.clone(), message], false);
        store.spill_pending()?;
        store.restore_spilled()?;
        let messages = store.get_matches();
        assert_eq!(messages.len(), 2);
        assert_eq!(serde_json::to_value(&messages[0].0)?, expected_origin);
        assert!(Arc::ptr_eq(&messages[0].0, &messages[1].0));
        assert!(Arc::ptr_eq(&messages[0].1, &messages[1].1));
        Ok(())
    }

    #[test]
    fn failed_spill_restore_keeps_the_original_records() -> anyhow::Result<()> {
        let rule = rule("custom.spill", true, Vec::new());
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.enable_spilling()?;
        store.record(vec![spill_message(Arc::clone(&rule), "test-token", 0)], false);
        store.spill_pending()?;
        assert!(store.restore_spilled().is_err());
        store.record_rules(&[rule]);
        store.restore_spilled()?;
        assert_eq!(store.get_matches().len(), 1);
        Ok(())
    }
    #[test]
    fn disk_full_restores_completed_batches_and_keeps_pending_findings() -> anyhow::Result<()> {
        for dedup in [false, true] {
            for bytes_before_failure in [0, 16, 10_000] {
                let rule = rule("custom.disk-full", true, Vec::new());
                let mut store = FindingsStore::new(std::env::temp_dir());
                store.record_rules(&[Arc::clone(&rule)]);
                store.enable_spilling()?;
                for index in 0..1025 {
                    store.record(
                        vec![spill_message(Arc::clone(&rule), &format!("saved-{index}"), index)],
                        dedup,
                    );
                }
                store.spill_pending()?;
                let token = "pending-value-".repeat(2000);
                store.record(vec![spill_message(Arc::clone(&rule), &token, 2000)], dedup);
                store.spill.as_mut().unwrap().write_failure =
                    Some((bytes_before_failure, std::io::ErrorKind::StorageFull));
                store.spill_pending()?;
                assert!(store.spill.is_none(), "disk writes must stay disabled after fallback");
                assert_eq!(store.get_matches().len(), 1026);
                assert_eq!(store.get_matches()[0].2.groups.captures[0].raw_value(), "saved-0");
                assert_eq!(store.get_matches()[1025].2.groups.captures[0].raw_value(), token);
                assert_eq!(store.get_matches()[0].2.dependent_captures["HOST"], "fixture.invalid");
                assert!(store.get_matches()[0].2.validation_success);
                store.record(vec![spill_message(Arc::clone(&rule), "saved-0", 3000)], dedup);
                store.spill_pending()?;
                store.restore_spilled()?;
                assert_eq!(store.get_matches().len(), if dedup { 1026 } else { 1027 });
            }
        }
        Ok(())
    }

    #[test]
    fn disk_full_on_first_write_keeps_findings_in_memory() -> anyhow::Result<()> {
        let rule = rule("custom.disk-full", true, Vec::new());
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.record_rules(&[Arc::clone(&rule)]);
        store.enable_spilling()?;
        store.record(vec![spill_message(rule, "pending-token", 0)], false);
        store.spill.as_mut().unwrap().write_failure = Some((16, std::io::ErrorKind::StorageFull));
        store.spill_pending()?;
        assert!(store.spill.is_none());
        assert_eq!(store.get_matches()[0].2.groups.captures[0].raw_value(), "pending-token");
        Ok(())
    }

    #[test]
    fn other_disk_errors_fail_without_losing_findings() -> anyhow::Result<()> {
        let rule = rule("custom.disk-error", true, Vec::new());
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.record_rules(&[Arc::clone(&rule)]);
        store.enable_spilling()?;
        store.record(vec![spill_message(Arc::clone(&rule), "saved-token", 0)], false);
        store.spill_pending()?;
        store.record(vec![spill_message(rule, "pending-token", 10)], false);
        store.spill.as_mut().unwrap().write_failure =
            Some((16, std::io::ErrorKind::PermissionDenied));
        assert!(store.spill_pending().is_err());
        assert!(store.spill.is_some());
        store.restore_spilled()?;
        assert_eq!(store.get_matches().len(), 2);
        Ok(())
    }

    #[test]
    fn disk_full_with_failed_restore_does_not_discard_the_file_or_pending_findings()
    -> anyhow::Result<()> {
        let rule = rule("custom.disk-full", true, Vec::new());
        let mut store = FindingsStore::new(std::env::temp_dir());
        store.enable_spilling()?;
        store.record(vec![spill_message(Arc::clone(&rule), "saved-token", 0)], false);
        store.spill_pending()?;
        store.record(vec![spill_message(Arc::clone(&rule), "pending-token", 10)], false);
        store.spill.as_mut().unwrap().write_failure = Some((16, std::io::ErrorKind::StorageFull));
        // Missing rule prevents decoding: fallback must fail instead of continuing with partial data.
        assert!(store.spill_pending().is_err());
        assert!(store.spill.is_some());
        assert_eq!(store.matches.len(), 1);
        store.record_rules(&[rule]);
        store.restore_spilled()?;
        assert_eq!(store.get_matches().len(), 2);
        Ok(())
    }

    #[test]
    fn origin_pool_distinguishes_different_origins_sharing_a_hash_bucket() {
        let rule = rule("custom.origin-collision", true, Vec::new());
        let mut store = FindingsStore::new(std::env::temp_dir());
        let origin_a = Arc::new(super::OriginSet::single(super::Origin::from_file("a.txt".into())));
        let origin_b = Arc::new(super::OriginSet::single(super::Origin::from_file("b.txt".into())));

        // Pre-seed origin_b's hash bucket with origin_a to simulate a 64-bit FxHasher collision.
        let fp_b = super::origin_fp(&origin_b);
        store.origin_meta.entry(fp_b).or_default().push(Arc::clone(&origin_a));

        let mut msg_b = spill_message(Arc::clone(&rule), "token-b", 0);
        msg_b.0 = Arc::clone(&origin_b);
        store.record(vec![msg_b], false);

        assert_eq!(store.get_matches().len(), 1);
        assert!(super::origin_sets_equal(&store.get_matches()[0].0, &origin_b));
        assert!(!super::origin_sets_equal(&store.get_matches()[0].0, &origin_a));
    }

    #[test]
    fn dedup_keys_do_not_collide_across_pipe_and_repository_delimiters() {
        let rule = rule("custom.delim", true, Vec::new());
        let mut store = FindingsStore::new(std::env::temp_dir());
        let repo_root = super::PathBuf::from("/tmp/repo-a");
        store.register_repo_link(repo_root.clone(), "https://example.test/org/repo".into());

        // Finding 1: outside any repo, secret literally contains "|repository:https://example.test/org/repo".
        let msg_a =
            spill_message(Arc::clone(&rule), "tok|repository:https://example.test/org/repo", 0);
        // Finding 2: inside the repo, secret is "tok".
        let mut msg_b = spill_message(Arc::clone(&rule), "tok", 0);
        msg_b.0 =
            Arc::new(super::OriginSet::single(super::Origin::from_git_repo(Arc::new(repo_root))));

        store.record(vec![msg_a, msg_b], true);
        assert_eq!(store.get_matches().len(), 2);
    }

    #[test]
    fn spill_preserves_runtime_hidden_rule_visibility_for_managed_baselines() -> anyhow::Result<()>
    {
        let root = tempfile::tempdir()?;
        let shared_rule = rule("custom.specificity", true, Vec::new());
        let mut suppressed_rule = shared_rule.as_ref().clone();
        suppressed_rule.suppress_runtime_reporting();
        let suppressed_rule = Arc::new(suppressed_rule);
        assert!(!suppressed_rule.visible());

        let mut store = FindingsStore::new(root.path().to_path_buf());
        store.record_rules(&[Arc::clone(&shared_rule)]);
        store.enable_spilling()?;

        let mut msg = spill_message(suppressed_rule, "suppressed-token", 0);
        msg.0 = Arc::new(super::OriginSet::single(super::Origin::from_file(
            root.path().join("suppressed.txt"),
        )));
        msg.2.visible = false;
        store.record(vec![msg], false);
        store.spill_pending()?;
        store.restore_spilled()?;

        assert_eq!(store.get_matches().len(), 1);
        assert!(!store.get_matches()[0].2.rule.visible());
        assert!(!store.get_matches()[0].2.visible);

        let managed = crate::baseline::build_managed_baseline(
            &store,
            &crate::baseline::BaselineFile::default(),
            &[root.path().to_path_buf()],
        )?;
        assert!(managed.repositories.is_empty());
        Ok(())
    }
}

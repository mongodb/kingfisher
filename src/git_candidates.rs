//! A conservative, path-independent gate for full-history Git metadata collection.
//!
//! A negative result must be safe before paths, context, and component resolution are
//! available. Positives always go through the ordinary extraction and matching pipeline.

use std::{
    cell::RefCell,
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use anyhow::Result;
use kingfisher_rules::{RulesDatabase, scanner_pool::ScannerPool as RulesScannerPool};
use kingfisher_scanner::{
    archive::{ASAR_MAX_HEADER_BYTES, looks_like_asar},
    primitives::has_ascii_base64_candidate,
};
use parking_lot::Mutex;

use crate::{
    decompress::looks_like_zip,
    limits::ResourceLimits,
    matcher::{MAX_CHUNK_SIZE, NativeScan, RawMatch, prepass_confirm_any_visible, scan_ranges},
    scanner_pool::ScannerPool,
};
const BASE64_SCAN_LIMIT: usize = 64 * 1024 * 1024;
const MAX_RETAINED_BLOB_BYTES: usize = 128 * 1024 * 1024;
const MAX_RETAINED_SCAN_META_BYTES: usize = 32 * 1024 * 1024;
const MAX_RETAINED_RAW_MATCHES: usize = 4096;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum GitContentCandidate {
    Clean,
    NeedsScan,
    // The raw native scan completed with no candidates. Base64 still needs scanning.
    Base64Only,
    // The single-chunk raw native scan already produced these Vectorscan hits.
    NeedsScanWithRaw(Vec<RawMatch>),
}

pub(crate) struct RetainedGitBlob {
    data: Vec<u8>,
    native_scan: NativeScan,
    retained_bytes: Arc<AtomicUsize>,
    reserved: usize,
}

impl RetainedGitBlob {
    fn reservation_size(len: usize, raw_matches: usize) -> usize {
        // Budget the payload plus the entry's allocation, retained raw hits, and temporary OID storage.
        const ENTRY_OVERHEAD: usize = 3 * size_of::<(gix::ObjectId, Arc<RetainedGitBlob>)>()
            + size_of::<RetainedGitBlob>()
            + 2 * size_of::<usize>();
        len.saturating_add(raw_matches.saturating_mul(size_of::<RawMatch>()))
            .saturating_add(ENTRY_OVERHEAD)
    }

    fn try_reserve_budget(reserved: usize, retained_bytes: &AtomicUsize, limit: usize) -> bool {
        retained_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(reserved).filter(|&total| total <= limit)
            })
            .is_ok()
    }

    #[cfg(test)]
    fn reserve(
        len: usize,
        native_scan: NativeScan,
        retained_bytes: &Arc<AtomicUsize>,
        limit: usize,
    ) -> Option<Self> {
        let raw_matches = match &native_scan {
            NativeScan::PrepassRawMatches(raw) => raw.capacity(),
            NativeScan::Required | NativeScan::PrepassNegative => 0,
        };
        let reserved = Self::reservation_size(len, raw_matches);
        if !Self::try_reserve_budget(reserved, retained_bytes, limit) {
            return None;
        }
        Some(Self {
            data: Vec::new(),
            native_scan,
            retained_bytes: Arc::clone(retained_bytes),
            reserved,
        })
    }

    fn copy_payload(mut self, data: &[u8]) -> Arc<Self> {
        // Keep the worker's scratch allocation for subsequent delta decoding.
        self.data = data.to_vec();
        Arc::new(self)
    }

    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    pub(crate) fn native_negative(&self) -> bool {
        matches!(self.native_scan, NativeScan::PrepassNegative)
    }

    pub(crate) fn has_prepass_raw_matches(&self) -> bool {
        matches!(self.native_scan, NativeScan::PrepassRawMatches(_))
    }

    pub(crate) fn into_data(blob: Arc<Self>) -> Option<(Vec<u8>, NativeScan)> {
        // Ordinarily the final loader owns the only reference. If the metadata
        // was cloned, fall back to the object database and discard the proof.
        Arc::into_inner(blob).map(|mut blob| {
            (
                std::mem::take(&mut blob.data),
                std::mem::replace(&mut blob.native_scan, NativeScan::Required),
            )
        })
    }
}

impl Drop for RetainedGitBlob {
    fn drop(&mut self) {
        drop(std::mem::take(&mut self.data));
        self.native_scan = NativeScan::Required;
        self.retained_bytes.fetch_sub(self.reserved, Ordering::Relaxed);
    }
}

pub(crate) struct GitHandoffResult {
    pub(crate) retained_blobs: Vec<(gix::ObjectId, Arc<RetainedGitBlob>)>,
    pub(crate) prepass_scans: Vec<(gix::ObjectId, Arc<NativeScan>)>,
}

pub(crate) struct GitBlobHandoff<'a> {
    retained_bytes: &'a Arc<AtomicUsize>,
    limit: usize,
    entries: Mutex<BTreeMap<(u32, usize), Arc<RetainedGitBlob>>>,
    scan_only: Mutex<Vec<(usize, Arc<NativeScan>)>>,
    scan_only_bytes: AtomicUsize,
}

#[inline]
fn handoff_priority(delta_band: u8, len: usize) -> u32 {
    // Weight handoff retention by delta reconstruction work per byte so a handful of
    // multi-megabyte blobs cannot evict tens of thousands of small/medium retained blobs.
    let work = (u64::from(delta_band) + 1) * 16_384;
    let denom = (len as u64).max(256);
    ((work * 1024) / denom).min(u64::from(u32::MAX)) as u32
}

impl GitBlobHandoff<'_> {
    fn save_scan_only(&self, index: usize, native_scan: NativeScan) {
        // Both vectors coexist during handoff. Even a negative proof retains an
        // Arc allocation and a slot in each vector. Missing proofs get rescanned.
        const ENTRY_BYTES: usize = size_of::<(usize, Arc<NativeScan>)>()
            + size_of::<(gix::ObjectId, Arc<NativeScan>)>()
            + size_of::<NativeScan>()
            + 2 * size_of::<usize>();
        let raw_bytes = match &native_scan {
            NativeScan::Required => return,
            NativeScan::PrepassNegative => 0,
            NativeScan::PrepassRawMatches(raw) => raw.capacity() * size_of::<RawMatch>(),
        };
        if RetainedGitBlob::try_reserve_budget(
            ENTRY_BYTES + raw_bytes,
            &self.scan_only_bytes,
            MAX_RETAINED_SCAN_META_BYTES,
        ) {
            self.scan_only.lock().push((index, Arc::new(native_scan)));
        }
    }

    pub(crate) fn offer(
        &self,
        index: usize,
        delta_band: u8,
        data: &[u8],
        candidate: GitContentCandidate,
    ) {
        let (native_scan, raw_matches_capacity) = match candidate {
            GitContentCandidate::Base64Only => (NativeScan::PrepassNegative, 0),
            GitContentCandidate::NeedsScanWithRaw(raw) => {
                let capacity = raw.capacity();
                (NativeScan::PrepassRawMatches(raw), capacity)
            }
            GitContentCandidate::NeedsScan | GitContentCandidate::Clean => {
                (NativeScan::Required, 0)
            }
        };
        let reserved = RetainedGitBlob::reservation_size(data.len(), raw_matches_capacity);
        if reserved > self.limit {
            self.save_scan_only(index, native_scan);
            return;
        }
        let priority = handoff_priority(delta_band, data.len());
        let mut evicted_scans: Vec<(usize, NativeScan)> = Vec::new();
        let admitted = {
            let mut entries = self.entries.lock();
            loop {
                if RetainedGitBlob::try_reserve_budget(reserved, self.retained_bytes, self.limit) {
                    break true;
                }
                // Other repositories share the byte budget, but only this repository's
                // entries are eligible for replacement. A missed handoff still gets read.
                let Some(entry) = entries.first_entry() else {
                    break false;
                };
                if entry.key().0 >= priority {
                    break false;
                }
                let ((_, evicted_idx), evicted_blob) = entry.remove_entry();
                if let Some((_, evicted_scan)) = RetainedGitBlob::into_data(evicted_blob)
                    && evicted_scan != NativeScan::Required
                {
                    evicted_scans.push((evicted_idx, evicted_scan));
                }
            }
        };
        for (evicted_idx, evicted_scan) in evicted_scans {
            self.save_scan_only(evicted_idx, evicted_scan);
        }
        if !admitted {
            self.save_scan_only(index, native_scan);
            return;
        }
        // The budget includes this pending entry while the worker copies its payload.
        let reservation = RetainedGitBlob {
            data: Vec::new(),
            native_scan,
            retained_bytes: Arc::clone(self.retained_bytes),
            reserved,
        };
        let retained = reservation.copy_payload(data);
        self.entries.lock().insert((priority, index), retained);
    }

    pub(crate) fn into_handoff(self, ids: &[gix::ObjectId]) -> GitHandoffResult {
        let mut entries: Vec<_> =
            self.entries.into_inner().into_iter().map(|((_, index), blob)| (index, blob)).collect();
        entries.sort_unstable_by_key(|(index, _)| *index);
        let retained_blobs = entries.into_iter().map(|(index, blob)| (ids[index], blob)).collect();
        let mut scan_only = self.scan_only.into_inner();
        scan_only.sort_unstable_by_key(|(index, _)| *index);
        let prepass_scans = scan_only.into_iter().map(|(index, scan)| (ids[index], scan)).collect();
        GitHandoffResult { retained_blobs, prepass_scans }
    }
}

type ChunkedPrefilters<'a> = Box<dyn Fn() -> Option<Arc<RulesScannerPool>> + Send + Sync + 'a>;

pub(crate) struct GitContentFilter<'a> {
    scanners: Arc<ScannerPool>,
    chunked_prefilters: Option<ChunkedPrefilters<'a>>,
    rules_db: Option<&'a RulesDatabase>,
    use_builtin_safe_list: bool,
    user_safe_list: crate::safe_list::UserSafeList,
    respect_ignore_if_contains: bool,
    num_rules: usize,
    base64: bool,
    archives: bool,
    pdf: bool,
    resources: ResourceLimits,
    max_blob_size: Option<u64>,
    clean_blobs: AtomicU64,
    clean_bytes: AtomicU64,
    retained_unicode: AtomicU64,
    retained_archive: AtomicU64,
    retained_pdf: AtomicU64,
    retained_raw_confirmed: AtomicU64,
    retained_base64_only: AtomicU64,
    retained_deferred_b64: AtomicU64,
    retained_raw_unconfirmed: AtomicU64,
    // Concurrent repository prepasses in this scan share the same budget.
    retained_bytes: Arc<AtomicUsize>,
}

impl<'a> GitContentFilter<'a> {
    pub(crate) fn new(
        scanners: Arc<ScannerPool>,
        num_rules: usize,
        base64: bool,
        archives: bool,
        resources: ResourceLimits,
    ) -> Self {
        Self {
            scanners,
            chunked_prefilters: None,
            rules_db: None,
            use_builtin_safe_list: true,
            user_safe_list: crate::safe_list::UserSafeList::default(),
            respect_ignore_if_contains: true,
            num_rules,
            base64,
            archives,
            pdf: archives,
            resources,
            max_blob_size: None,
            clean_blobs: AtomicU64::new(0),
            clean_bytes: AtomicU64::new(0),
            retained_unicode: AtomicU64::new(0),
            retained_archive: AtomicU64::new(0),
            retained_pdf: AtomicU64::new(0),
            retained_raw_confirmed: AtomicU64::new(0),
            retained_base64_only: AtomicU64::new(0),
            retained_deferred_b64: AtomicU64::new(0),
            retained_raw_unconfirmed: AtomicU64::new(0),
            retained_bytes: Arc::default(),
        }
    }

    pub(crate) fn with_rules(
        mut self,
        rules_db: &'a RulesDatabase,
        use_builtin_safe_list: bool,
        respect_ignore_if_contains: bool,
    ) -> Self {
        self.rules_db = Some(rules_db);
        self.use_builtin_safe_list = use_builtin_safe_list;
        self.respect_ignore_if_contains = respect_ignore_if_contains;
        self
    }

    pub(crate) fn with_user_safe_list(
        mut self,
        user_safe_list: crate::safe_list::UserSafeList,
    ) -> Self {
        self.user_safe_list = user_safe_list;
        self
    }

    pub(crate) fn with_chunked_prefilters(
        mut self,
        scanners: impl Fn() -> Option<Arc<RulesScannerPool>> + Send + Sync + 'a,
    ) -> Self {
        self.chunked_prefilters = Some(Box::new(scanners));
        self
    }

    pub(crate) fn with_max_blob_size(mut self, max_blob_size: Option<u64>) -> Self {
        self.max_blob_size = max_blob_size;
        self
    }

    pub(crate) fn with_archive_depth(mut self, depth: Option<usize>) -> Self {
        // PDF text is a leaf transform even when archive expansion is disabled by depth.
        self.archives &= depth != Some(0);
        self
    }

    pub(crate) fn exceeds_max_blob_size(&self, size: u64) -> bool {
        self.max_blob_size.is_some_and(|limit| size > limit)
    }

    #[cfg(test)]
    pub(crate) fn retain_blob(&self, data: &[u8]) -> Option<Arc<RetainedGitBlob>> {
        let native_scan = match self.classify(data).ok()? {
            GitContentCandidate::Base64Only => NativeScan::PrepassNegative,
            GitContentCandidate::NeedsScanWithRaw(raw) => NativeScan::PrepassRawMatches(raw),
            GitContentCandidate::NeedsScan | GitContentCandidate::Clean => NativeScan::Required,
        };
        Some(
            RetainedGitBlob::reserve(
                data.len(),
                native_scan,
                &self.retained_bytes,
                MAX_RETAINED_BLOB_BYTES,
            )?
            .copy_payload(data),
        )
    }

    pub(crate) fn blob_handoff(&self) -> GitBlobHandoff<'_> {
        GitBlobHandoff {
            retained_bytes: &self.retained_bytes,
            limit: MAX_RETAINED_BLOB_BYTES,
            entries: Mutex::default(),
            scan_only: Mutex::default(),
            scan_only_bytes: AtomicUsize::new(0),
        }
    }

    pub(crate) fn record_clean(&self, blobs: u64, bytes: u64) {
        self.clean_blobs.fetch_add(blobs, Ordering::Relaxed);
        self.clean_bytes.fetch_add(bytes, Ordering::Relaxed);
        crate::scan_progress::scanned(bytes);
    }

    pub(crate) fn clean_stats(&self) -> crate::matcher::MatcherStats {
        let blobs = self.clean_blobs.load(Ordering::Relaxed);
        let bytes = self.clean_bytes.load(Ordering::Relaxed);
        crate::matcher::MatcherStats {
            blobs_seen: blobs,
            blobs_scanned: blobs,
            bytes_seen: bytes,
            bytes_scanned: bytes,
        }
    }

    #[cfg(test)]
    fn may_match(&self, bytes: &[u8]) -> Result<bool> {
        Ok(self.classify(bytes)? != GitContentCandidate::Clean)
    }

    pub(crate) fn log_retention_breakdown(&self) {
        tracing::debug!(
            unicode = self.retained_unicode.load(Ordering::Relaxed),
            archive = self.retained_archive.load(Ordering::Relaxed),
            pdf = self.retained_pdf.load(Ordering::Relaxed),
            raw_confirmed = self.retained_raw_confirmed.load(Ordering::Relaxed),
            base64_only = self.retained_base64_only.load(Ordering::Relaxed),
            deferred_b64 = self.retained_deferred_b64.load(Ordering::Relaxed),
            raw_unconfirmed = self.retained_raw_unconfirmed.load(Ordering::Relaxed),
            "Git prepass retention breakdown"
        );
    }

    pub(crate) fn classify(&self, bytes: &[u8]) -> Result<GitContentCandidate> {
        use GitContentCandidate::{Base64Only, Clean, NeedsScan, NeedsScanWithRaw};
        // Blob normalizes UTF-16/32 before matching. Retain every possible decoded
        // input, but do not mistake every image containing a NUL for Unicode text.
        if possible_unicode(bytes) {
            self.retained_unicode.fetch_add(1, Ordering::Relaxed);
            return Ok(NeedsScan);
        }
        if self.archives && possible_archive(bytes, self.resources) {
            self.retained_archive.fetch_add(1, Ordering::Relaxed);
            return Ok(NeedsScan);
        }
        if self.pdf && kingfisher_scanner::extraction::pdf::has_pdf_magic(bytes) {
            self.retained_pdf.fetch_add(1, Ordering::Relaxed);
            return Ok(NeedsScan);
        }

        // Single-chunk blobs with a rules database can run path-independent confirmation
        // directly in the prepass and hand off the exact Vectorscan hits to Phase 4.
        if bytes.len() <= MAX_CHUNK_SIZE
            && let Some(rules_db) = self.rules_db
        {
            let candidate_end = bytes.len() as u64;
            let mut raw_matches: Vec<RawMatch> = Vec::new();
            let mut overflow = false;
            let mut has_non_deferred = false;
            let mut has_deferred = false;
            if !bytes.is_empty() {
                // Vectorscan prefilter rules replay the whole blob once; deduplicate repeated
                // prefilter hits directly in the callback using a stack bitset so noisy blobs do
                // not blow MAX_RETAINED_RAW_MATCHES or the scan-only metadata budget.
                let mut seen_prefilter_lo = [0u64; 16];
                let mut seen_prefilter_hi: Option<rustc_hash::FxHashSet<usize>> = None;
                self.scanners.try_with(|scanner| {
                    scanner.scan(bytes, |rule_id, _from, to, _flags| {
                        let index = rule_id as usize;
                        if index < self.num_rules && to <= candidate_end {
                            if rules_db.uses_vectorscan_prefilter(index) {
                                if index < 1024 {
                                    let word = &mut seen_prefilter_lo[index >> 6];
                                    let mask = 1u64 << (index & 63);
                                    if (*word & mask) != 0 {
                                        return kingfisher_vectorscan::Scan::Continue;
                                    }
                                    *word |= mask;
                                } else if !seen_prefilter_hi.get_or_insert_default().insert(index) {
                                    return kingfisher_vectorscan::Scan::Continue;
                                }
                            } else if raw_matches
                                .last()
                                .is_some_and(|prev| prev.rule_id == rule_id && prev.end_idx == to)
                            {
                                return kingfisher_vectorscan::Scan::Continue;
                            }
                            if raw_matches.len() == MAX_RETAINED_RAW_MATCHES {
                                overflow = true;
                                return kingfisher_vectorscan::Scan::Terminate;
                            }
                            if rules_db.is_deferred_hidden_helper(index) {
                                has_deferred = true;
                            } else {
                                has_non_deferred = true;
                            }
                            raw_matches.push(RawMatch { rule_id, end_idx: to });
                        }
                        kingfisher_vectorscan::Scan::Continue
                    })
                })??;
                // A partial proof is unusable. Defer noisy blobs to the full
                // matcher instead of collecting unbounded hits in the prepass.
                if overflow {
                    return Ok(NeedsScan);
                }
            }

            let mut may_have_base64: Option<bool> = None;
            let check_base64 = |cache: &mut Option<bool>| {
                *cache.get_or_insert_with(|| {
                    self.base64
                        && !self.resources.exceeds(bytes.len(), BASE64_SCAN_LIMIT)
                        && has_ascii_base64_candidate(bytes)
                })
            };

            if has_non_deferred
                && prepass_confirm_any_visible(
                    rules_db,
                    bytes,
                    &raw_matches,
                    self.use_builtin_safe_list,
                    &self.user_safe_list,
                    self.respect_ignore_if_contains,
                    || check_base64(&mut may_have_base64),
                )
            {
                self.retained_raw_confirmed.fetch_add(1, Ordering::Relaxed);
                raw_matches.shrink_to_fit();
                return Ok(NeedsScanWithRaw(raw_matches));
            }

            if !check_base64(&mut may_have_base64) {
                return Ok(Clean);
            }
            if has_deferred {
                self.retained_deferred_b64.fetch_add(1, Ordering::Relaxed);
                if has_non_deferred {
                    raw_matches.retain(|m| rules_db.is_deferred_hidden_helper(m.rule_id as usize));
                }
                raw_matches.shrink_to_fit();
                return Ok(NeedsScanWithRaw(raw_matches));
            }
            self.retained_base64_only.fetch_add(1, Ordering::Relaxed);
            return Ok(Base64Only);
        }

        // Exact whole-language gates can miss long matches crossing the chunk overlap.
        // Keep the former broad gates for those inputs, including conservative retention
        // if their auxiliary native database could not be compiled.
        let chunked_prefilters = if bytes.len() > MAX_CHUNK_SIZE
            && let Some(chunked_prefilters) = &self.chunked_prefilters
        {
            let Some(scanners) = chunked_prefilters() else {
                return Ok(NeedsScan);
            };
            Some(scanners)
        } else {
            None
        };

        for range in scan_ranges(bytes.len()) {
            let chunk = &bytes[range];
            let mut found = false;
            self.scanners.try_with(|scanner| {
                scanner.scan(chunk, |rule, _, _, _| {
                    if (rule as usize) < self.num_rules {
                        found = true;
                        kingfisher_vectorscan::Scan::Terminate
                    } else {
                        kingfisher_vectorscan::Scan::Continue
                    }
                })
            })??;
            if found {
                return Ok(NeedsScan);
            }
            if let Some(scanners) = &chunked_prefilters {
                scanners.try_with(|scanner| {
                    scanner.scan(chunk, |rule, _, _, _| {
                        if (rule as usize) < self.num_rules {
                            found = true;
                            kingfisher_vectorscan::Scan::Terminate
                        } else {
                            kingfisher_vectorscan::Scan::Continue
                        }
                    })
                })??;
                if found {
                    return Ok(NeedsScan);
                }
            }
        }

        if !self.base64
            || self.resources.exceeds(bytes.len(), BASE64_SCAN_LIMIT)
            || !has_ascii_base64_candidate(bytes)
        {
            return Ok(Clean);
        }
        // The final matcher uses the same native database for one segment.
        // Leave segmented matching to the normal path with its own fallback.
        Ok(if bytes.len() <= MAX_CHUNK_SIZE { Base64Only } else { NeedsScan })
    }
}

fn possible_unicode(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xff, 0xfe])
        || bytes.starts_with(&[0xfe, 0xff])
        || bytes.starts_with(&[0, 0, 0xfe, 0xff])
    {
        return true;
    }
    if bytes.len() < 8 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    // Any BOM-less UTF-16 guess needs >=60% zeros in one of two equal byte lanes;
    // UTF-32 needs even more. Thus >=30% zeros overall is a necessary condition.
    // Use memchr's SIMD count rather than enumerating individual padding bytes.
    let units = bytes.len() / 2;
    let required = units / 5 * 3 + (units % 5 * 3).div_ceil(5);
    memchr::memchr_iter(0, bytes).count() >= required
}

fn looks_like_zlib(bytes: &[u8]) -> bool {
    if bytes.len() < 3
        || bytes[0] & 0x0f != 8
        || bytes[0] >> 4 > 7
        // ZlibDecoder does not supply a preset dictionary, so FDICT=1 cannot decode.
        || bytes[1] & 0x20 != 0
        || !u16::from_be_bytes([bytes[0], bytes[1]]).is_multiple_of(31)
    {
        return false;
    }
    thread_local! {
        static ZLIB_PROBE: RefCell<flate2::Decompress> = RefCell::new(flate2::Decompress::new(true));
    }
    ZLIB_PROBE.with(|probe| {
        let mut decompress = probe.borrow_mut();
        decompress.reset(true);
        let mut out = [0u8; 64];
        let sample = &bytes[..bytes.len().min(512)];
        match decompress.decompress(sample, &mut out, flate2::FlushDecompress::None) {
            Ok(flate2::Status::Ok | flate2::Status::BufError) => true,
            Ok(flate2::Status::StreamEnd) => decompress.total_out() > 0,
            Err(_) => false,
        }
    })
}

fn looks_like_tar(bytes: &[u8]) -> bool {
    let Some(block) = bytes.get(..512) else {
        return false;
    };
    let header = tar::Header::from_byte_slice(block);
    // A valid octal field contains a digit. Avoid constructing parse errors
    // for ordinary source text, while retaining the parser's full syntax.
    if !header.as_old().cksum.iter().any(|byte| matches!(byte, b'0'..=b'7')) {
        return false;
    }
    let Ok(expected) = header.cksum() else {
        return false;
    };
    let (unsigned, signed) = block.iter().enumerate().fold((0u32, 0i32), |(u, s), (i, &b)| {
        let b = if (148..156).contains(&i) { b' ' } else { b };
        (u + u32::from(b), s + i32::from(b as i8))
    });
    expected == unsigned || expected == signed as u32
}

fn possible_archive(bytes: &[u8], resources: ResourceLimits) -> bool {
    // Retain supported extractable formats, not arbitrary binary media assets.
    // Keep this gate in sync with extract_archive_bytes and the archive decompressors.
    looks_like_zip(bytes)
        || bytes.starts_with(&[0x1f, 0x8b])
        || bytes.starts_with(b"BZh")
        || bytes.starts_with(b"\xfd7zXZ\0")
        || bytes.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        || looks_like_zlib(bytes)
        || looks_like_tar(bytes)
        || looks_like_asar(bytes, resources.limit(ASAR_MAX_HEADER_BYTES))
}

#[cfg(test)]
mod tests {
    use kingfisher_vectorscan::{BlockDatabase, Flag, Pattern};

    use super::*;
    use crate::matcher::CHUNK_OVERLAP;

    fn filter(base64: bool, archives: bool) -> GitContentFilter<'static> {
        let db = BlockDatabase::new(vec![Pattern::new(
            b"candidate_secret_[a-z0-9]{16}".to_vec(),
            Flag::default(),
            Some(0),
        )])
        .unwrap();
        GitContentFilter::new(
            Arc::new(ScannerPool::new(Arc::new(db))),
            1,
            base64,
            archives,
            ResourceLimits::default(),
        )
    }

    #[test]
    fn retained_git_blob_budget_releases_on_consume_or_drop() {
        let budget = Arc::new(AtomicUsize::new(0));
        let data = b"synthetic retained Git content";
        let blob = RetainedGitBlob::reserve(data.len(), NativeScan::PrepassNegative, &budget, 1024)
            .unwrap()
            .copy_payload(data);
        let limit = budget.load(Ordering::Relaxed);
        assert!(
            RetainedGitBlob::reserve(data.len(), NativeScan::Required, &budget, limit).is_none()
        );

        let shared = Arc::clone(&blob);
        assert!(RetainedGitBlob::into_data(blob).is_none());
        assert_eq!(budget.load(Ordering::Relaxed), limit);
        assert_eq!(
            RetainedGitBlob::into_data(shared).unwrap(),
            (data.to_vec(), NativeScan::PrepassNegative)
        );
        assert_eq!(budget.load(Ordering::Relaxed), 0);

        drop(RetainedGitBlob::reserve(data.len(), NativeScan::Required, &budget, limit).unwrap());
        assert_eq!(budget.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn handoff_prefers_higher_delta_depth_and_restores_object_order() {
        let budget = Arc::new(AtomicUsize::new(0));
        let limit = 2 * RetainedGitBlob::reservation_size(12, 0);
        let handoff = GitBlobHandoff {
            retained_bytes: &budget,
            limit,
            entries: Mutex::default(),
            scan_only: Mutex::default(),
            scan_only_bytes: AtomicUsize::new(0),
        };
        use GitContentCandidate::{Base64Only, NeedsScan};
        handoff.offer(3, 1, b"first object", NeedsScan);
        handoff.offer(0, 0, b"cheap object", NeedsScan);
        handoff.offer(2, 1, b"third object", Base64Only);
        handoff.offer(1, 2, b"costly entry", Base64Only);
        handoff.offer(4, 3, &[0; 1024], Base64Only);
        assert_eq!(budget.load(Ordering::Relaxed), limit);
        let ids = [0, 1, 2, 3, 4].map(|i| gix::ObjectId::Sha1([i; 20]));
        let result = handoff.into_handoff(&ids);
        let retained: Vec<_> = result
            .retained_blobs
            .into_iter()
            .map(|(oid, blob)| (oid, RetainedGitBlob::into_data(blob).unwrap()))
            .collect();
        assert_eq!(
            retained,
            [
                (ids[1], (b"costly entry".to_vec(), NativeScan::PrepassNegative)),
                (ids[3], (b"first object".to_vec(), NativeScan::Required))
            ]
        );
        // Rejected/oversize entries with NativeScan proofs preserve scan metadata.
        let scan_only: Vec<_> =
            result.prepass_scans.into_iter().map(|(oid, scan)| (oid, (*scan).clone())).collect();
        assert_eq!(
            scan_only,
            [(ids[2], NativeScan::PrepassNegative), (ids[4], NativeScan::PrepassNegative)]
        );
        assert_eq!(budget.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn scan_only_handoff_charges_negative_proofs_and_allocated_match_capacity() {
        let filter = filter(true, false);
        let handoff = filter.blob_handoff();
        handoff.scan_only_bytes.store(MAX_RETAINED_SCAN_META_BYTES - 1024, Ordering::Relaxed);
        let mut hits = Vec::with_capacity(1024);
        hits.push(RawMatch { rule_id: 0, end_idx: 1 });
        handoff.save_scan_only(0, NativeScan::PrepassRawMatches(hits));
        assert!(handoff.scan_only.lock().is_empty());
        handoff.save_scan_only(1, NativeScan::PrepassNegative);
        assert_eq!(handoff.scan_only.lock().len(), 1);
        handoff.scan_only_bytes.store(MAX_RETAINED_SCAN_META_BYTES, Ordering::Relaxed);
        handoff.save_scan_only(2, NativeScan::PrepassNegative);
        assert_eq!(handoff.scan_only.lock().len(), 1);
    }

    #[test]
    fn failed_handoff_still_saves_proofs_of_evicted_entries() {
        let filter = filter(true, false);
        let mut handoff = filter.blob_handoff();
        handoff.limit = 2 * RetainedGitBlob::reservation_size(12, 0);
        handoff.offer(0, 0, b"cheap object", GitContentCandidate::Base64Only);
        handoff.offer(1, 4, b"costly entry", GitContentCandidate::Base64Only);
        // The new entry outranks the first but still cannot fit alongside the second.
        handoff.offer(2, 1, b"slightly larger", GitContentCandidate::Base64Only);
        let ids = [0, 1, 2].map(|i| gix::ObjectId::Sha1([i; 20]));
        let result = handoff.into_handoff(&ids);
        assert_eq!(result.retained_blobs.len(), 1);
        assert_eq!(result.retained_blobs[0].0, ids[1]);
        assert_eq!(
            result.prepass_scans.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [ids[0], ids[2]]
        );
    }

    #[test]
    fn gate_keeps_raw_matches_without_path_or_context_filters() {
        let filter = filter(false, false);
        assert!(filter.may_match(b"candidate_secret_0123456789abcdef").unwrap());
        assert!(!filter.may_match(b"ordinary source text without a matching token").unwrap());
    }

    #[test]
    fn gate_keeps_encoding_and_archive_candidates() {
        use std::io::Write;
        let filter = filter(false, true);
        let mut valid_zlib =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        valid_zlib.write_all(b"synthetic compressed payload").unwrap();
        let valid_zlib = valid_zlib.finish().unwrap();

        let mut valid_asar = Vec::new();
        let json = br#"{"files":{}}"#;
        valid_asar.extend_from_slice(&4u32.to_le_bytes());
        valid_asar.extend_from_slice(&((json.len() + 8) as u32).to_le_bytes());
        valid_asar.extend_from_slice(&((json.len() + 4) as u32).to_le_bytes());
        valid_asar.extend_from_slice(&(json.len() as u32).to_le_bytes());
        valid_asar.extend_from_slice(json);

        for input in [
            &b"\xff\xfeAA"[..],
            &b"a\0b\0c\0d\0"[..],
            &b"PK\x03\x04 possible ZIP"[..],
            &b"BZh compressed content"[..],
            valid_zlib.as_slice(),
            valid_asar.as_slice(),
            &b"\x1f\x8b compressed content"[..],
        ] {
            assert!(filter.may_match(input).unwrap());
        }
        let mut legacy_tar = tar::Header::new_old();
        legacy_tar.set_path("secret.txt").unwrap();
        legacy_tar.set_size(0);
        legacy_tar.set_cksum();
        assert!(filter.may_match(legacy_tar.as_bytes()).unwrap());

        // Reject bogus zlib, tar, and ASAR false positives.
        assert!(!filter.may_match(b"x^not actually a valid deflate stream!!").unwrap());
        let mut bogus_tar = vec![b' '; 512];
        bogus_tar[148..156].copy_from_slice(b"0001234 ");
        assert!(!filter.may_match(&bogus_tar).unwrap());
        let mut bogus_asar = vec![0xab; 64];
        bogus_asar[12..16].copy_from_slice(&12u32.to_le_bytes());
        assert!(!filter.may_match(&bogus_asar).unwrap());
    }

    #[test]
    fn prepass_rules_reject_hidden_helper_only_and_low_entropy_hits() -> Result<()> {
        use kingfisher_rules::rule::{Rule, RuleSyntax};
        let primary_syntax: RuleSyntax = yaml_serde::from_str(
            r#"
name: Test Primary
id: test.primary
pattern: 'PRIMARY_KEY_([A-Za-z0-9]{20})'
min_entropy: 3.5
depends_on_rule:
  - rule_id: test.helper
    variable: HELPER
"#,
        )?;
        let helper_syntax: RuleSyntax = yaml_serde::from_str(
            r#"
name: Test Helper
id: test.helper
pattern: 'HELPER_VAL_([a-z0-9]{8})'
visible: false
"#,
        )?;
        let rules_db =
            RulesDatabase::from_rules(vec![Rule::new(primary_syntax), Rule::new(helper_syntax)])?;
        let pool = Arc::new(ScannerPool::new(Arc::new(rules_db.vectorscan_db().clone())));
        let filter = GitContentFilter::new(
            pool,
            rules_db.num_rules(),
            false,
            false,
            ResourceLimits::default(),
        )
        .with_rules(&rules_db, true, true);

        // Hidden dependency helper alone cannot yield a finding.
        assert_eq!(filter.classify(b"HELPER_VAL_abcd1234")?, GitContentCandidate::Clean);
        // Low-entropy primary hit fails path-independent confirmation.
        assert_eq!(
            filter.classify(b"PRIMARY_KEY_aaaaaaaaaaaaaaaaaaaa")?,
            GitContentCandidate::Clean
        );
        // High-entropy primary hit is retained with its prepass Vectorscan hits.
        assert!(matches!(
            filter.classify(b"PRIMARY_KEY_aB3dE6gH9jK2mN5pQ8rS")?,
            GitContentCandidate::NeedsScanWithRaw(raw) if !raw.is_empty()
        ));
        // A noisy blob may contain a useful match after the handoff cap.
        let mut noisy = b"HELPER_VAL_abcd1234\n".repeat(MAX_RETAINED_RAW_MATCHES + 1);
        noisy.extend_from_slice(b"PRIMARY_KEY_aB3dE6gH9jK2mN5pQ8rS");
        assert_eq!(filter.classify(&noisy)?, GitContentCandidate::NeedsScan);
        Ok(())
    }

    #[test]
    fn gate_keeps_pdf_candidates_without_expanding_archive_layers() -> Result<()> {
        let pdf = b"%PDF-1.7 synthetic content without a raw match";
        let zip = b"PK\x03\x04 synthetic content without a raw match";
        let depth_zero = filter(false, true).with_archive_depth(Some(0));
        assert!(depth_zero.may_match(pdf)?);
        assert!(!depth_zero.may_match(zip)?);
        assert!(!filter(false, false).with_archive_depth(Some(0)).may_match(pdf)?);
        Ok(())
    }

    #[test]
    fn base64_gate_is_a_superset_of_the_normal_decoder() {
        use base64::{Engine, engine::general_purpose};

        for engine in [general_purpose::STANDARD, general_purpose::URL_SAFE_NO_PAD] {
            for len in 0..128 {
                let encoded = engine.encode(vec![b'a'; len]);
                for input in [encoded.clone(), format!("value=\"{encoded}\";\n")] {
                    if !crate::matcher::get_base64_strings(input.as_bytes()).is_empty() {
                        assert!(has_ascii_base64_candidate(input.as_bytes()));
                    }
                }
            }
        }
        let bytes = b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4";
        let with_base64 = filter(true, false);
        assert_eq!(with_base64.classify(bytes).unwrap(), GitContentCandidate::Base64Only);
        let mut mixed = bytes.to_vec();
        mixed.extend_from_slice(b"\ncandidate_secret_0123456789abcdef");
        assert_eq!(with_base64.classify(&mixed).unwrap(), GitContentCandidate::NeedsScan);
        assert_eq!(filter(false, false).classify(bytes).unwrap(), GitContentCandidate::Clean);
    }

    #[test]
    fn gate_matches_across_normal_scan_segment_boundaries() {
        let mut bytes = vec![b' '; MAX_CHUNK_SIZE + 100];
        let secret = b"candidate_secret_0123456789abcdef";
        let start = MAX_CHUNK_SIZE - 10;
        bytes[start..start + secret.len()].copy_from_slice(secret);
        assert!(filter(false, false).may_match(&bytes).unwrap());
    }

    #[test]
    fn chunked_prefilter_keeps_matches_longer_than_the_segment_overlap() {
        let pattern = b"long_gate_start[ ]+long_gate_end";
        let exact =
            BlockDatabase::new(vec![Pattern::new(pattern.to_vec(), Flag::SINGLEMATCH, Some(0))])
                .unwrap();
        let filter = GitContentFilter::new(
            Arc::new(ScannerPool::new(Arc::new(exact))),
            1,
            false,
            false,
            ResourceLimits::default(),
        );
        let mut bytes = vec![b'.'; MAX_CHUNK_SIZE + 64];
        let start = MAX_CHUNK_SIZE - CHUNK_OVERLAP - 1;
        let prefix = b"long_gate_start";
        let suffix = b"long_gate_end";
        let suffix_start = bytes.len() - suffix.len();
        bytes[start..start + prefix.len()].copy_from_slice(prefix);
        bytes[start + prefix.len()..suffix_start].fill(b' ');
        bytes[suffix_start..].copy_from_slice(suffix);
        assert!(
            regex::bytes::Regex::new(std::str::from_utf8(pattern).unwrap())
                .unwrap()
                .is_match(&bytes)
        );
        // Neither original chunk contains the complete exact-language match.
        assert!(!filter.may_match(&bytes).unwrap());

        // Model a broad necessary-condition gate by its retained literal prefix.
        let broad = BlockDatabase::new(vec![Pattern::new(
            prefix.to_vec(),
            Flag::PREFILTER | Flag::SINGLEMATCH,
            Some(0),
        )])
        .unwrap();
        let broad = Arc::new(RulesScannerPool::new(Arc::new(broad)));
        let filter = filter.with_chunked_prefilters(move || Some(Arc::clone(&broad)));
        assert!(filter.may_match(&bytes).unwrap());
        assert!(!filter.may_match(b"long_gate_start but no valid ending").unwrap());
    }

    #[test]
    fn missing_chunked_prefilters_conservatively_keep_only_large_inputs() {
        let initialized = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let scanner_initialized = Arc::clone(&initialized);
        let filter = filter(false, false).with_chunked_prefilters(move || {
            scanner_initialized.store(true, Ordering::Relaxed);
            None
        });
        assert!(!filter.may_match(b"ordinary text").unwrap());
        assert!(!initialized.load(Ordering::Relaxed));
        assert!(filter.may_match(&vec![b'.'; MAX_CHUNK_SIZE + 1]).unwrap());
        assert!(initialized.load(Ordering::Relaxed));
    }

    #[test]
    fn unicode_gate_covers_normal_blob_decoding_including_sparse_bom_padding() {
        use crate::blob::{Blob, BlobId};

        let mut inputs = Vec::new();
        for text in [
            "candidate_secret_0123456789abcdef".to_string(),
            format!("{}candidate_secret_0123456789abcdef", "\u{10400}".repeat(100)),
            format!("{}candidate_secret_0123456789abcdef", "\u{4141}".repeat(100)),
        ] {
            for bom in [false, true] {
                for little_endian in [false, true] {
                    inputs.push(
                        bom.then_some(0xfeff)
                            .into_iter()
                            .chain(text.encode_utf16())
                            .flat_map(|unit| {
                                if little_endian { unit.to_le_bytes() } else { unit.to_be_bytes() }
                            })
                            .collect::<Vec<_>>(),
                    );
                    inputs.push(
                        bom.then_some(0xfeff)
                            .into_iter()
                            .chain(text.chars().map(u32::from))
                            .flat_map(|unit| {
                                if little_endian { unit.to_le_bytes() } else { unit.to_be_bytes() }
                            })
                            .collect::<Vec<_>>(),
                    );
                }
            }
        }
        // Exercise the normal decoder's integer rounding at short lane lengths.
        for len in [8, 10, 12] {
            for mask in 0..1 << len {
                inputs.push(
                    (0..len).map(|bit| if mask & (1 << bit) == 0 { b'A' } else { 0 }).collect(),
                );
            }
        }
        for bytes in inputs {
            let normalized = Blob::new(BlobId::default(), bytes.clone());
            if normalized.bytes() != bytes.as_slice() {
                assert!(possible_unicode(&bytes));
            }
        }
    }

    #[test]
    fn gate_rejects_nonmatching_binary_media_and_non_ascii_base64() {
        let filter = filter(true, true);
        let mut jpeg = vec![0x80; 1024];
        jpeg[..4].copy_from_slice(b"\xff\xd8\xff\xe0");
        jpeg[100] = 0;
        assert!(!filter.may_match(&jpeg).unwrap());
        jpeg.extend_from_slice(b"candidate_secret_0123456789abcdef");
        assert!(filter.may_match(&jpeg).unwrap());
        assert!(!has_ascii_base64_candidate(b"0123456789abcdef0123456789abcdef01234567"));
    }

    #[test]
    fn base64_ascii_gate_matches_decoded_high_bits_without_allocating() {
        use base64::{Engine, engine::general_purpose};

        for engine in [general_purpose::STANDARD, general_purpose::URL_SAFE_NO_PAD] {
            for first in 0..=255_u8 {
                for second in [0, 31, 63, 127, 128, 255] {
                    for len in [31, 32, 33] {
                        let mut payload = vec![b'a'; len];
                        payload[0] = first;
                        payload[1] = second;
                        let encoded = engine.encode(&payload);
                        let normal = crate::matcher::get_base64_strings(encoded.as_bytes());
                        if !normal.is_empty() {
                            assert!(has_ascii_base64_candidate(encoded.as_bytes()));
                        }
                        if encoded.len().is_multiple_of(4) {
                            assert_eq!(
                                has_ascii_base64_candidate(encoded.as_bytes()),
                                payload.is_ascii()
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn asar_gate_does_not_assume_the_reader_validates_magic() {
        // The reader ignores bytes 0..4 and 8..12 while validating header_size at 4..8,
        // json_size at 12..16, and a JSON object header. A permissive prepass must match that.
        let mut bytes = vec![0x80; 16];
        bytes[4..8].copy_from_slice(&10_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(b"{}");
        assert!(possible_archive(&bytes, ResourceLimits::default()));
    }

    #[test]
    fn archive_gate_keeps_generated_extractable_formats() -> Result<()> {
        use std::io::{Cursor, Write};

        use flate2::{
            Compression,
            write::{GzEncoder, ZlibEncoder},
        };

        let secret = b"candidate_secret_0123456789abcdef";
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(secret)?;
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib.write_all(secret)?;
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &secret[..], &mut xz)?;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("secret.txt", zip::write::SimpleFileOptions::default())?;
        zip.write_all(secret)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(secret.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        let mut tar = tar::Builder::new(Vec::new());
        tar.append_data(&mut header, "secret.txt", &secret[..])?;
        let filter = filter(false, true);
        for archive in
            [gzip.finish()?, zlib.finish()?, xz, zip.finish()?.into_inner(), tar.into_inner()?]
        {
            assert!(possible_archive(&archive, ResourceLimits::default()));
            assert!(filter.may_match(&archive)?);
        }
        Ok(())
    }
}

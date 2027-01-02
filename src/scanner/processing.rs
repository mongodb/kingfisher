use std::{cell::OnceCell, collections::BTreeMap, time::Instant};

use anyhow::Result;
use log::trace;

use kingfisher_rules::gate::{EncodingBlocks, Search};

use crate::{
    blob::{Blob, BlobMetadata},
    content_type::ContentInspector,
    location::LocationMapping,
    matcher::{Match, Matcher, ScanResult, SerializableCaptures},
    origin::{Origin, OriginSet},
    scanner::repos::DatastoreMessage,
};

const LOCATION_LIMIT_BYTES: usize = 256 * 1024 * 1024;

/// Lightweight magic-byte MIME classifier replacing `tree_magic_mini` (+ `nom 8`).
fn detect_mime_essence(bytes: &[u8]) -> &'static str {
    if bytes.is_empty() {
        return "inode/x-empty";
    }
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if bytes.starts_with(b"\xff\xd8\xff") {
        return "image/jpeg";
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    if bytes.starts_with(b"BM")
        && bytes.len() >= 18
        && bytes[6..10] == [0, 0, 0, 0]
        && matches!(
            u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]),
            12 | 40 | 52 | 56 | 64 | 108 | 124
        )
    {
        return "image/bmp";
    }
    if bytes.starts_with(b"\x1f\x8b") {
        return "application/gzip";
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return "application/zip";
    }
    if bytes.starts_with(b"BZh") {
        return "application/x-bzip2";
    }
    if bytes.starts_with(b"\xfd7zXZ\x00") {
        return "application/x-xz";
    }
    if bytes.starts_with(b"\x28\xb5\x2f\xfd") {
        return "application/zstd";
    }
    if bytes.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return "application/x-7z-compressed";
    }
    if bytes.starts_with(b"Rar!\x1a\x07") {
        return "application/vnd.rar";
    }
    if bytes.len() >= 265 && &bytes[257..262] == b"ustar" {
        return "application/x-tar";
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return "application/vnd.sqlite3";
    }
    if bytes.starts_with(b"\x7fELF") {
        return "application/x-executable";
    }
    if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        // Java classes and universal Mach-O binaries share the magic. A
        // class has a major version >= 45 where a fat header has the low
        // half of its (normally small) architecture count.
        return if bytes.len() >= 8 && u16::from_be_bytes([bytes[6], bytes[7]]) >= 45 {
            "application/java-vm"
        } else {
            "application/x-mach-binary"
        };
    }
    if bytes.starts_with(b"\xca\xfe\xba\xbf")
        || bytes.starts_with(b"\xcf\xfa\xed\xfe")
        || bytes.starts_with(b"\xce\xfa\xed\xfe")
        || bytes.starts_with(b"\xfe\xed\xfa\xcf")
        || bytes.starts_with(b"\xfe\xed\xfa\xce")
    {
        return "application/x-mach-binary";
    }
    if bytes.starts_with(b"\x00asm") {
        return "application/wasm";
    }
    if bytes.starts_with(b"MZ") && bytes.len() >= 64 {
        let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if bytes.get(pe_off..pe_off.saturating_add(4)) == Some(b"PE\0\0") {
            return "application/vnd.microsoft.portable-executable";
        }
    }

    // Strip optional UTF-8 BOM and leading ASCII whitespace for text-based formats.
    let trimmed = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let trimmed =
        trimmed.iter().position(|b| !b.is_ascii_whitespace()).map(|i| &trimmed[i..]).unwrap_or(&[]);

    if trimmed.starts_with(b"<?xml") {
        return "application/xml";
    }
    if trimmed.len() >= 5
        && (trimmed[..5].eq_ignore_ascii_case(b"<html")
            || trimmed.len() >= 14 && trimmed[..14].eq_ignore_ascii_case(b"<!doctype html"))
    {
        return "text/html";
    }
    if trimmed.starts_with(b"<svg") {
        return "image/svg+xml";
    }
    if trimmed.starts_with(b"#!") {
        return "text/x-shellscript";
    }
    if looks_like_json_start(trimmed) && is_likely_text(&bytes[..bytes.len().min(8192)]) {
        return "application/json";
    }
    if is_likely_text(&bytes[..bytes.len().min(8192)]) {
        return "text/plain";
    }
    "application/octet-stream"
}

fn looks_like_json_start(trimmed: &[u8]) -> bool {
    let Some((&first, rest)) = trimmed.split_first() else {
        return false;
    };
    let next =
        rest.iter().position(|b| !b.is_ascii_whitespace()).map(|i| &rest[i..]).unwrap_or(&[]);
    match first {
        b'{' => matches!(next.first(), Some(b'"' | b'}')),
        b'[' => match next.first() {
            Some(b'"' | b'{' | b'[' | b']' | b'-' | b'0'..=b'9') => true,
            Some(b't') => next.starts_with(b"true"),
            Some(b'f') => next.starts_with(b"false"),
            Some(b'n') => next.starts_with(b"null"),
            _ => false,
        },
        _ => false,
    }
}

fn is_likely_text(sample: &[u8]) -> bool {
    if sample.contains(&0) {
        return false;
    }
    let mut non_text = 0usize;
    for &b in sample {
        if b < 0x09 || (0x0e..0x20).contains(&b) || b == 0x7f {
            non_text += 1;
        }
    }
    non_text * 10 <= sample.len()
}

/// A matcher along with parameters that remain constant during a single
/// `scan` run
pub struct BlobProcessor<'a> {
    pub matcher: Matcher<'a>,
}

/// Accepted observations and the unchanged storage-dedup decision are kept separate.
pub struct ProcessedBlob {
    pub message: DatastoreMessage,
    pub duplicate: bool,
    /// Lightweight observations only; duplicate blobs never require location mapping
    /// or cloning their captures/dependency context into report matches.
    pub duplicate_observations: Vec<(bool, [u8; 32])>,
}

impl ProcessedBlob {
    pub fn count_observations(&self) {
        let origins = self.message.0.len() as u64;
        if self.duplicate {
            crate::scan_progress::found(
                self.duplicate_observations.iter().map(|(v, _)| *v),
                origins,
            );
        } else {
            crate::scan_progress::found(self.message.2.iter().map(|(_, m)| m.visible), origins);
        }
    }

    pub fn into_message(mut self) -> DatastoreMessage {
        if self.duplicate {
            self.message.2.clear();
        }
        self.message
    }
}

impl<'a> BlobProcessor<'a> {
    pub fn run(
        &mut self,
        origin: OriginSet,
        blob: Blob,
        no_dedup: bool,
        redact: bool,
        no_base64: bool,
        fast_mode: bool,
    ) -> Result<Option<ProcessedBlob>> {
        self.run_with_gate(origin, &blob, None, no_dedup, redact, no_base64, fast_mode, None)
    }

    #[expect(clippy::too_many_arguments)]
    pub(crate) fn run_with_gate(
        &mut self,
        origin: OriginSet,
        blob: &Blob<'_>,
        blob_id_override: Option<&crate::blob::BlobId>,
        no_dedup: bool,
        redact: bool,
        no_base64: bool,
        fast_mode: bool,
        precomputed_gate: Option<(Vec<(usize, Search)>, EncodingBlocks)>,
    ) -> Result<Option<ProcessedBlob>> {
        let t1 = log::log_enabled!(log::Level::Trace).then(Instant::now);
        let guess_language = |origin: &OriginSet| {
            if fast_mode {
                return None;
            }
            origin
                .iter()
                .find_map(|p| p.blob_path())
                .and_then(|path| ContentInspector::default().guess_language(path, blob.bytes()))
        };
        let language = OnceCell::new();
        let res = self.matcher.scan_blob_with_language_hint(
            blob,
            blob_id_override,
            &origin,
            || language.get_or_init(|| guess_language(&origin)).as_deref(),
            redact,
            no_dedup,
            no_base64,
            precomputed_gate,
        )?;
        Self::finish_scan_result(
            res,
            || origin,
            blob,
            blob_id_override,
            fast_mode,
            language,
            guess_language,
            t1,
        )
    }

    /// Scan a blob using only borrowed paths (with precomputed Betterleaks
    /// prefilter flags) and invoke `build_origin` lazily only when the blob
    /// produces matches (or is a duplicate of a matched blob).
    /// Requires `self.matcher.path_only_source_attributes() == true`.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn run_with_gate_lazy_origin(
        &mut self,
        paths: &[(std::borrow::Cow<'_, str>, bool)],
        build_origin: impl FnOnce() -> OriginSet,
        blob: &Blob<'_>,
        blob_id_override: Option<&crate::blob::BlobId>,
        no_dedup: bool,
        redact: bool,
        no_base64: bool,
        fast_mode: bool,
        precomputed_gate: Option<(Vec<(usize, Search)>, EncodingBlocks)>,
    ) -> Result<Option<ProcessedBlob>> {
        let t1 = log::log_enabled!(log::Level::Trace).then(Instant::now);
        let guess_language = || {
            if fast_mode {
                return None;
            }
            paths.first().and_then(|(path, _)| {
                ContentInspector::default()
                    .guess_language(std::path::Path::new(path.as_ref()), blob.bytes())
            })
        };
        let language = OnceCell::new();
        let res = self.matcher.scan_blob_with_paths(
            blob,
            blob_id_override,
            paths,
            || language.get_or_init(guess_language).as_deref(),
            redact,
            no_dedup,
            no_base64,
            precomputed_gate,
        )?;
        Self::finish_scan_result(
            res,
            build_origin,
            blob,
            blob_id_override,
            fast_mode,
            language,
            |_| guess_language(),
            t1,
        )
    }

    #[expect(clippy::too_many_arguments)]
    fn finish_scan_result<'b>(
        res: ScanResult<'b>,
        build_origin: impl FnOnce() -> OriginSet,
        blob: &Blob<'_>,
        blob_id_override: Option<&crate::blob::BlobId>,
        fast_mode: bool,
        language: OnceCell<Option<String>>,
        guess_language: impl FnOnce(&OriginSet) -> Option<String>,
        t1: Option<Instant>,
    ) -> Result<Option<ProcessedBlob>> {
        let matches = match res {
            // blob already seen, but with no matches; nothing to do!
            ScanResult::SeenSansMatches => {
                if let Some(t1) = t1 {
                    trace!("({}us) blob already scanned with no matches", t1.elapsed().as_micros());
                }
                return Ok(None);
            }

            // Keep accepted observations for live counts without recording duplicates.
            ScanResult::SeenWithMatches(matches) => {
                if let Some(t1) = t1 {
                    trace!("({}us) blob already scanned with matches", t1.elapsed().as_micros());
                }
                let duplicate_observations = if crate::scan_progress::enabled() {
                    matches
                        .iter()
                        .map(|m| {
                            (
                                m.rule.visible(),
                                pdf_match_key(
                                    m.rule.id(),
                                    &m.captures,
                                    &m.dependent_captures,
                                    &m.ambiguous_dependencies,
                                    &m.dependency_candidates,
                                ),
                            )
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let metadata = BlobMetadata {
                    id: blob_id_override.copied().unwrap_or_else(|| blob.id()),
                    num_bytes: blob.len(),
                    mime_essence: None,
                    language: None,
                };
                return Ok(Some(ProcessedBlob {
                    message: (build_origin(), metadata, Vec::new()),
                    duplicate: true,
                    duplicate_observations,
                }));
            }

            // blob has not been seen; need to record blob metadata, origin, and matches
            ScanResult::New(matches) => {
                if let Some(t1) = t1 {
                    trace!(
                        "({}us) blob newly scanned; {} matches",
                        t1.elapsed().as_micros(),
                        matches.len()
                    );
                }
                matches
            }
        };
        // If there are no matches, we can bail out here and avoid recording anything.
        // UNLESS the `--blob-metadata=all` mode was specified; then we need to record
        // the origin for _all_ seen blobs.
        if matches.is_empty() {
            return Ok(None);
        }
        let origin = build_origin();
        let metadata = BlobMetadata {
            id: blob_id_override.copied().unwrap_or_else(|| blob.id()),
            num_bytes: blob.len(),
            mime_essence: (!fast_mode).then(|| detect_mime_essence(blob.bytes()).to_string()),
            language: language.into_inner().unwrap_or_else(|| guess_language(&origin)),
        };

        let mut origin_type = "unknown";
        for origin_entry in origin.iter() {
            let type_str = match origin_entry {
                Origin::GitRepo(_) => "git",
                Origin::File(_) => "file",
                Origin::Extended(_) => "ext",
            };
            if origin_type == "unknown" {
                origin_type = type_str;
                break;
            }
        }

        let bytes = blob.bytes();
        let loc_mapping = if bytes.len() <= LOCATION_LIMIT_BYTES {
            Some(LocationMapping::new(bytes))
        } else {
            None
        };
        let converted_matches: Vec<(Option<f64>, Match)> = matches
            .into_iter()
            .map(|m| {
                let mut converted_match =
                    Match::from_blob_match(loc_mapping.as_ref(), m, origin_type);
                if loc_mapping.is_some()
                    && let Some(source_span) = converted_match.location.source_span()
                {
                    converted_match.utf16_columns = crate::matcher::compute_utf16_columns(
                        bytes,
                        converted_match.location.offset_span,
                        &source_span.to_source_span(),
                    );
                }
                (None, converted_match)
            })
            .collect();
        Ok(Some(ProcessedBlob {
            message: (origin, metadata, converted_matches),
            duplicate: false,
            duplicate_observations: Vec::new(),
        }))
    }
}

/// Ignore representation-local offsets, but preserve all raw credential inputs and
/// dependency context when suppressing duplicate raw/PDF-text representations.
pub(super) fn pdf_match_key(
    rule_id: &str,
    groups: &SerializableCaptures,
    dependent_captures: &BTreeMap<String, String>,
    ambiguous_dependencies: &BTreeMap<String, usize>,
    dependency_candidates: &BTreeMap<String, Vec<String>>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let push_bytes = |h: &mut blake3::Hasher, bytes: &[u8]| {
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    };
    push_bytes(&mut hasher, rule_id.as_bytes());
    hasher.update(&(groups.captures.len() as u64).to_le_bytes());
    for capture in &groups.captures {
        match capture.name {
            Some(name) => {
                hasher.update(&[1]);
                push_bytes(&mut hasher, name.as_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&(capture.match_number as u64).to_le_bytes());
        push_bytes(&mut hasher, capture.raw_value().as_bytes());
    }
    crate::findings_store::update_dependency_maps_hash(
        &mut hasher,
        dependent_captures,
        ambiguous_dependencies,
        dependency_candidates,
    );
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::detect_mime_essence;

    #[test]
    fn detect_mime_essence_distinguishes_java_and_universal_mach_o() {
        assert_eq!(detect_mime_essence(b"\xca\xfe\xba\xbe\0\0\0\x3d"), "application/java-vm");
        assert_eq!(detect_mime_essence(b"\xca\xfe\xba\xbe\0\0\0\x02"), "application/x-mach-binary");
        assert_eq!(detect_mime_essence(b"\xca\xfe\xba\xbf\0\0\0\x02"), "application/x-mach-binary");
    }

    #[test]
    fn detect_mime_essence_avoids_text_false_positives() {
        // INI / TOML files starting with `[section]` must not be classified as JSON.
        assert_eq!(detect_mime_essence(b"[default]\naws_access_key_id = AKIA...\n"), "text/plain");
        assert_eq!(detect_mime_essence(b"[package]\nname = \"foo\"\n"), "text/plain");
        assert_eq!(detect_mime_essence(b"[network]\nport = 8080\n"), "text/plain");
        // Plain text starting with BM or MZ must not be classified as BMP or PE.
        assert_eq!(detect_mime_essence(b"BM_API_KEY=secret_value_1234567890\n"), "text/plain");
        let mz_text = format!("MZ_SECRET_KEY={}\n", "a".repeat(80));
        assert_eq!(detect_mime_essence(mz_text.as_bytes()), "text/plain");
        // Valid JSON still detected.
        assert_eq!(detect_mime_essence(b"{\"token\": \"abc\"}"), "application/json");
        assert_eq!(detect_mime_essence(b"[1, 2, 3]"), "application/json");
        assert_eq!(detect_mime_essence(b"[true, false, null]"), "application/json");
        // Valid BMP header (reserved=0, DIB header size=40) still detected.
        let mut bmp = vec![0u8; 54];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(detect_mime_essence(&bmp), "image/bmp");
        // Valid PE header (MZ + e_lfanew pointing to PE\0\0) still detected.
        let mut pe = vec![0u8; 128];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        assert_eq!(detect_mime_essence(&pe), "application/vnd.microsoft.portable-executable");
    }
}

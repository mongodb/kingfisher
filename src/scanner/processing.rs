use std::{cell::OnceCell, collections::BTreeMap};

use anyhow::Result;
use tokio::time::Instant;
use tracing::{debug_span, trace};

use crate::{
    blob::{Blob, BlobMetadata},
    content_type::ContentInspector,
    location::LocationMapping,
    matcher::{Match, Matcher, NativeScan, ScanResult, SerializableCaptures},
    origin::{Origin, OriginSet},
    scanner::repos::DatastoreMessage,
};

const LOCATION_LIMIT_BYTES: usize = 256 * 1024 * 1024;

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
        self.run_with_native_prepass(
            origin,
            blob,
            no_dedup,
            redact,
            no_base64,
            fast_mode,
            NativeScan::Required,
        )
    }

    #[expect(clippy::too_many_arguments)]
    pub(crate) fn run_with_native_prepass(
        &mut self,
        origin: OriginSet,
        blob: Blob,
        no_dedup: bool,
        redact: bool,
        no_base64: bool,
        fast_mode: bool,
        native_scan: NativeScan,
    ) -> Result<Option<ProcessedBlob>> {
        let _span = debug_span!("matcher", temp_id = blob.temp_id()).entered();
        let t1 = tracing::enabled!(tracing::Level::TRACE).then(Instant::now);
        let guess_language = || {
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
            &blob,
            &origin,
            || language.get_or_init(guess_language).as_deref(),
            redact,
            no_dedup,
            no_base64,
            native_scan,
        )?;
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
                    id: blob.id(),
                    num_bytes: blob.len(),
                    mime_essence: None,
                    language: None,
                };
                return Ok(Some(ProcessedBlob {
                    message: (origin, metadata, Vec::new()),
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
        let metadata = BlobMetadata {
            id: blob.id(),
            num_bytes: blob.len(),
            mime_essence: (!fast_mode).then(|| tree_magic_mini::from_u8(blob.bytes()).to_string()),
            language: language.into_inner().unwrap_or_else(guess_language),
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
    let captures: Vec<_> = groups
        .captures
        .iter()
        .map(|capture| (capture.name, capture.match_number, capture.raw_value()))
        .collect();
    let key = serde_json::to_vec(&(
        rule_id,
        captures,
        dependent_captures,
        ambiguous_dependencies,
        dependency_candidates,
    ))
    .expect("PDF finding inputs serialize");
    *blake3::hash(&key).as_bytes()
}

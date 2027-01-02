//! Private, temporary storage for completed repository findings. This is deliberately
//! independent of report serialization: redaction must never alter validator inputs.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use kingfisher_core::{CommitMetadata, ValidationOutcome, fx_hash::FxHashMap};

use super::FindingsStoreMessage;
use crate::{
    blob::{BlobId, BlobMetadata},
    location::{CompactSourceSpan, Location, OffsetSpan},
    matcher::{Match, SerializableCapture, SerializableCaptures},
    origin::{CommitOrigin, ExtendedOrigin, FileOrigin, GitRepoOrigin, Origin, OriginSet},
    rules::rule::Rule,
    util::intern,
};

pub(super) struct FindingsSpill {
    file: File,
    count: usize,
    #[cfg(test)]
    pub(super) write_failure: Option<(usize, std::io::ErrorKind)>,
}

pub(super) enum AppendOutcome {
    Written,
    StorageFull,
}

pub(super) fn is_storage_full(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::StorageFull)
}

fn write_records(writer: &mut dyn Write, messages: &[Arc<FindingsStoreMessage>]) -> Result<()> {
    let mut writer = BufWriter::new(writer);
    for message in messages {
        write_message(&mut writer, message)?;
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
struct FailingWriter<'a> {
    file: &'a mut File,
    remaining: usize,
    kind: std::io::ErrorKind,
}

#[cfg(test)]
impl Write for FailingWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Err(self.kind.into());
        }
        let written = self.file.write(&bytes[..bytes.len().min(self.remaining)])?;
        self.remaining -= written;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl FindingsSpill {
    pub(super) fn new() -> Result<Self> {
        // tempfile creates a private file and removes it automatically, including on errors.
        Ok(Self {
            file: tempfile::tempfile()?,
            count: 0,
            #[cfg(test)]
            write_failure: None,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub(super) fn append(
        &mut self,
        messages: &[Arc<FindingsStoreMessage>],
    ) -> Result<AppendOutcome> {
        let offset = self.file.seek(SeekFrom::End(0))?;
        #[cfg(not(test))]
        let result = write_records(&mut self.file, messages);
        #[cfg(test)]
        let result = match self.write_failure.take() {
            Some((remaining, kind)) => {
                let mut failing = FailingWriter { file: &mut self.file, remaining, kind };
                write_records(&mut failing, messages)
            }
            None => write_records(&mut self.file, messages),
        };
        if let Err(error) = result {
            // Restore the last complete batch before permitting any in-memory fallback.
            // A rollback failure is fatal: the file may contain a partial record.
            self.file.set_len(offset).context("Failed to roll back temporary findings storage")?;
            if is_storage_full(&error) {
                return Ok(AppendOutcome::StorageFull);
            }
            return Err(error);
        }
        self.count += messages.len();
        Ok(AppendOutcome::Written)
    }

    pub(super) fn read_batches(
        &mut self,
        rules: &[Arc<Rule>],
        mut consume: impl FnMut(Vec<FindingsStoreMessage>),
    ) -> Result<()> {
        self.file.rewind()?;
        let rules_by_id = rules.iter().map(|rule| (rule.id(), rule)).collect();
        let mut hidden_rules = FxHashMap::default();
        let mut reader = BufReader::new(&mut self.file);
        let mut batch = Vec::with_capacity(1024);
        let mut count = 0;
        while count < self.count {
            let msg = read_message(&mut reader, &rules_by_id, &mut hidden_rules)?;
            batch.push(msg);
            count += 1;
            if batch.len() == 1024 {
                consume(std::mem::replace(&mut batch, Vec::with_capacity(1024)));
            }
        }
        let mut trailing = [0u8; 1];
        anyhow::ensure!(reader.read(&mut trailing)? == 0, "Unexpected trailing spill data");
        if !batch.is_empty() {
            consume(batch);
        }
        Ok(())
    }

    pub(super) fn clear(&mut self) -> Result<()> {
        self.file.rewind()?;
        self.file.set_len(0)?;
        self.count = 0;
        Ok(())
    }
}

fn write_u8(w: &mut dyn Write, v: u8) -> std::io::Result<()> {
    w.write_all(&[v])
}

fn write_bool(w: &mut dyn Write, v: bool) -> std::io::Result<()> {
    write_u8(w, u8::from(v))
}

fn write_u16(w: &mut dyn Write, v: u16) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_u32(w: &mut dyn Write, v: u32) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_i32(w: &mut dyn Write, v: i32) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_u64(w: &mut dyn Write, v: u64) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_i64(w: &mut dyn Write, v: i64) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_bytes(w: &mut dyn Write, bytes: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "spill field too large")
    })?;
    write_u32(w, len)?;
    w.write_all(bytes)
}

fn write_str(w: &mut dyn Write, s: &str) -> std::io::Result<()> {
    write_bytes(w, s.as_bytes())
}

fn write_opt_str(w: &mut dyn Write, s: Option<&str>) -> std::io::Result<()> {
    match s {
        Some(s) => {
            write_u8(w, 1)?;
            write_str(w, s)
        }
        None => write_u8(w, 0),
    }
}

fn write_path(w: &mut dyn Write, p: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        write_bytes(w, p.as_os_str().as_bytes())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        let units: Vec<u16> = p.as_os_str().encode_wide().collect();
        let mut bytes = Vec::with_capacity(units.len() * 2);
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        write_bytes(w, &bytes)
    }
    #[cfg(not(any(unix, windows)))]
    {
        write_str(w, &p.to_string_lossy())
    }
}

fn read_path(r: &mut dyn Read) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let bytes = read_bytes(r)?;
        Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt as _;
        let bytes = read_bytes(r)?;
        anyhow::ensure!(bytes.len() % 2 == 0, "Invalid UTF-16 path length in spill");
        let units: Vec<u16> =
            bytes.chunks_exact(2).map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]])).collect();
        Ok(PathBuf::from(std::ffi::OsString::from_wide(&units)))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(PathBuf::from(read_string(r)?))
    }
}

fn write_outcome(w: &mut dyn Write, outcome: ValidationOutcome) -> std::io::Result<()> {
    let tag = match outcome {
        ValidationOutcome::VerifiedActive => 0,
        ValidationOutcome::Assumed => 1,
        ValidationOutcome::LocallyDerived => 2,
        ValidationOutcome::InvalidMaterial => 3,
        ValidationOutcome::VerifiedInactive => 4,
        ValidationOutcome::Unavailable => 5,
        ValidationOutcome::Skipped => 6,
        ValidationOutcome::NotAttempted => 7,
    };
    write_u8(w, tag)
}

fn write_origin(w: &mut dyn Write, origin: &Origin) -> Result<()> {
    match origin {
        Origin::File(f) => {
            write_u8(w, 0)?;
            write_path(w, &f.path)?;
        }
        Origin::GitRepo(g) => {
            write_u8(w, 1)?;
            write_path(w, &g.repo_path)?;
            match &g.first_commit {
                None => write_u8(w, 0)?,
                Some(c) => {
                    write_u8(w, 1)?;
                    write_str(w, &c.blob_path)?;
                    let cm = &c.commit_metadata;
                    write_bytes(w, cm.commit_id.as_bytes())?;
                    write_opt_str(w, cm.author_name.as_deref())?;
                    write_opt_str(w, cm.author_email.as_deref())?;
                    write_str(w, &cm.committer_name)?;
                    write_str(w, &cm.committer_email)?;
                    write_i64(w, cm.committer_timestamp.seconds)?;
                    write_i32(w, cm.committer_timestamp.offset)?;
                }
            }
        }
        Origin::Extended(e) => {
            write_u8(w, 2)?;
            let json = serde_json::to_vec(&e.0).map_err(std::io::Error::from)?;
            write_bytes(w, &json)?;
        }
    }
    Ok(())
}

fn write_message(w: &mut dyn Write, message: &FindingsStoreMessage) -> Result<()> {
    let (origins, blob, m) = message;
    write_u32(w, u32::try_from(origins.len())?)?;
    for origin in origins.iter() {
        write_origin(w, origin)?;
    }
    w.write_all(blob.id.as_bytes())?;
    write_u64(w, blob.num_bytes as u64)?;
    write_opt_str(w, blob.mime_essence.as_deref())?;
    write_opt_str(w, blob.language.as_deref())?;
    write_str(w, m.rule.id())?;
    write_bool(w, m.rule.visible())?;
    w.write_all(m.blob_id.as_bytes())?;
    write_u64(w, m.location.offset_span.start as u64)?;
    write_u64(w, m.location.offset_span.end as u64)?;
    match m.location.source_span {
        None => write_u8(w, 0)?,
        Some(span) => {
            write_u8(w, 1)?;
            write_u32(w, span.start_line)?;
            write_u32(w, span.start_column)?;
            write_u32(w, span.end_line)?;
            write_u32(w, span.end_column)?;
        }
    }
    write_u32(w, u32::try_from(m.groups.captures.len())?)?;
    for c in &m.groups.captures {
        write_opt_str(w, c.name)?;
        write_i32(w, c.match_number)?;
        write_u64(w, c.start as u64)?;
        write_u64(w, c.end as u64)?;
        write_str(w, c.raw_value())?;
    }
    write_u64(w, m.finding_fingerprint)?;
    write_str(w, crate::validation_body::as_str(&m.validation_response_body))?;
    write_u16(w, m.validation_response_status)?;
    write_bool(w, m.validation_success)?;
    write_outcome(w, m.validation_outcome)?;
    write_u32(w, m.calculated_entropy.to_bits())?;
    write_bool(w, m.visible)?;
    write_bool(w, m.is_base64)?;
    write_u32(w, u32::try_from(m.dependent_captures.len())?)?;
    for (k, v) in &m.dependent_captures {
        write_str(w, k)?;
        write_str(w, v)?;
    }
    write_u32(w, u32::try_from(m.ambiguous_dependencies.len())?)?;
    for (k, &v) in &m.ambiguous_dependencies {
        write_str(w, k)?;
        write_u64(w, v as u64)?;
    }
    write_u32(w, u32::try_from(m.dependency_candidates.len())?)?;
    for (k, vals) in &m.dependency_candidates {
        write_str(w, k)?;
        write_u32(w, u32::try_from(vals.len())?)?;
        for v in vals {
            write_str(w, v)?;
        }
    }
    match m.utf16_columns {
        None => write_u8(w, 0)?,
        Some((s, e)) => {
            write_u8(w, 1)?;
            write_u32(w, s)?;
            write_u32(w, e)?;
        }
    }
    Ok(())
}

fn read_u8(r: &mut dyn Read) -> std::io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_bool(r: &mut dyn Read) -> Result<bool> {
    match read_u8(r)? {
        0 => Ok(false),
        1 => Ok(true),
        other => bail!("Invalid bool tag in spill: {other}"),
    }
}

fn read_u16(r: &mut dyn Read) -> std::io::Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32(r: &mut dyn Read) -> std::io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_i32(r: &mut dyn Read) -> std::io::Result<i32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

fn read_u64(r: &mut dyn Read) -> std::io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_i64(r: &mut dyn Read) -> std::io::Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

fn read_bytes(r: &mut dyn Read) -> Result<Vec<u8>> {
    let len = usize::try_from(read_u32(r)?)?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_string(r: &mut dyn Read) -> Result<String> {
    Ok(String::from_utf8(read_bytes(r)?)?)
}

fn read_opt_string(r: &mut dyn Read) -> Result<Option<String>> {
    match read_u8(r)? {
        0 => Ok(None),
        1 => Ok(Some(read_string(r)?)),
        other => bail!("Invalid option tag in spill: {other}"),
    }
}

fn read_blob_id(r: &mut dyn Read) -> std::io::Result<BlobId> {
    let mut b = [0u8; 20];
    r.read_exact(&mut b)?;
    Ok(BlobId::from_bytes(b))
}

fn read_outcome(r: &mut dyn Read) -> Result<ValidationOutcome> {
    match read_u8(r)? {
        0 => Ok(ValidationOutcome::VerifiedActive),
        1 => Ok(ValidationOutcome::Assumed),
        2 => Ok(ValidationOutcome::LocallyDerived),
        3 => Ok(ValidationOutcome::InvalidMaterial),
        4 => Ok(ValidationOutcome::VerifiedInactive),
        5 => Ok(ValidationOutcome::Unavailable),
        6 => Ok(ValidationOutcome::Skipped),
        7 => Ok(ValidationOutcome::NotAttempted),
        other => bail!("Invalid ValidationOutcome tag in spill: {other}"),
    }
}

fn read_origin(r: &mut dyn Read) -> Result<Origin> {
    match read_u8(r)? {
        0 => Ok(Origin::File(FileOrigin::new(read_path(r)?))),
        1 => {
            let repo_path = Arc::new(read_path(r)?);
            let first_commit = match read_u8(r)? {
                0 => None,
                1 => {
                    let blob_path = read_string(r)?;
                    let oid_bytes = read_bytes(r)?;
                    let commit_id = gix::ObjectId::try_from(oid_bytes.as_slice())
                        .map_err(|e| anyhow!("Invalid commit id in spill: {e}"))?;
                    let author_name = read_opt_string(r)?.map(Arc::<str>::from);
                    let author_email = read_opt_string(r)?.map(Arc::<str>::from);
                    let committer_name = Arc::<str>::from(read_string(r)?);
                    let committer_email = Arc::<str>::from(read_string(r)?);
                    let seconds = read_i64(r)?;
                    let offset = read_i32(r)?;
                    let commit_metadata = Arc::new(CommitMetadata {
                        commit_id,
                        author_name,
                        author_email,
                        committer_name,
                        committer_email,
                        committer_timestamp: gix::date::Time::new(seconds, offset),
                    });
                    Some(CommitOrigin { commit_metadata, blob_path })
                }
                other => bail!("Invalid commit option tag in spill: {other}"),
            };
            Ok(Origin::GitRepo(GitRepoOrigin { repo_path, first_commit }))
        }
        2 => {
            let json = read_bytes(r)?;
            let value: serde_json::Value = serde_json::from_slice(&json)?;
            Ok(Origin::Extended(ExtendedOrigin(value)))
        }
        other => bail!("Invalid origin tag in spill: {other}"),
    }
}

fn read_message(
    r: &mut dyn Read,
    rules: &FxHashMap<&str, &Arc<Rule>>,
    hidden_rules: &mut FxHashMap<String, Arc<Rule>>,
) -> Result<FindingsStoreMessage> {
    let origin_count = usize::try_from(read_u32(r)?)?;
    let mut origin_vec = Vec::with_capacity(origin_count);
    for _ in 0..origin_count {
        origin_vec.push(read_origin(r)?);
    }
    let origins = OriginSet::try_from_iter(origin_vec)
        .ok_or_else(|| anyhow!("Spilled finding has no origin"))?;
    let blob = BlobMetadata {
        id: read_blob_id(r)?,
        num_bytes: usize::try_from(read_u64(r)?)?,
        mime_essence: read_opt_string(r)?,
        language: read_opt_string(r)?,
    };
    let rule_id = read_string(r)?;
    let rule_visible = read_bool(r)?;
    let rule = rules
        .get(rule_id.as_str())
        .copied()
        .ok_or_else(|| anyhow!("Spilled finding references unknown rule {rule_id}"))?;
    let rule = if !rule_visible && rule.visible() {
        Arc::clone(hidden_rules.entry(rule_id).or_insert_with(|| {
            let mut hidden = rule.as_ref().clone();
            hidden.suppress_runtime_reporting();
            Arc::new(hidden)
        }))
    } else {
        Arc::clone(rule)
    };
    let match_blob_id = read_blob_id(r)?;
    let offset_span =
        OffsetSpan { start: usize::try_from(read_u64(r)?)?, end: usize::try_from(read_u64(r)?)? };
    let source_span = match read_u8(r)? {
        0 => None,
        1 => Some(CompactSourceSpan {
            start_line: read_u32(r)?,
            start_column: read_u32(r)?,
            end_line: read_u32(r)?,
            end_column: read_u32(r)?,
        }),
        other => bail!("Invalid source_span tag in spill: {other}"),
    };
    let cap_count = usize::try_from(read_u32(r)?)?;
    let mut captures = smallvec::SmallVec::with_capacity(cap_count);
    for _ in 0..cap_count {
        let name = read_opt_string(r)?.as_deref().map(intern);
        let match_number = read_i32(r)?;
        let start = usize::try_from(read_u64(r)?)?;
        let end = usize::try_from(read_u64(r)?)?;
        let value = read_string(r)?.into();
        captures.push(SerializableCapture { name, match_number, start, end, value });
    }
    let finding_fingerprint = read_u64(r)?;
    let validation_response_body = crate::validation_body::from_string(read_string(r)?);
    let validation_response_status = read_u16(r)?;
    let validation_success = read_bool(r)?;
    let validation_outcome = read_outcome(r)?;
    let calculated_entropy = f32::from_bits(read_u32(r)?);
    let visible = read_bool(r)?;
    let is_base64 = read_bool(r)?;
    let dep_count = usize::try_from(read_u32(r)?)?;
    let mut dependent_captures = BTreeMap::new();
    for _ in 0..dep_count {
        dependent_captures.insert(read_string(r)?, read_string(r)?);
    }
    let amb_count = usize::try_from(read_u32(r)?)?;
    let mut ambiguous_dependencies = BTreeMap::new();
    for _ in 0..amb_count {
        ambiguous_dependencies.insert(read_string(r)?, usize::try_from(read_u64(r)?)?);
    }
    let cand_count = usize::try_from(read_u32(r)?)?;
    let mut dependency_candidates = BTreeMap::new();
    for _ in 0..cand_count {
        let key = read_string(r)?;
        let n = usize::try_from(read_u32(r)?)?;
        let mut vals = Vec::with_capacity(n);
        for _ in 0..n {
            vals.push(read_string(r)?);
        }
        dependency_candidates.insert(key, vals);
    }
    let utf16_columns = match read_u8(r)? {
        0 => None,
        1 => Some((read_u32(r)?, read_u32(r)?)),
        other => bail!("Invalid utf16_columns tag in spill: {other}"),
    };
    let m = Match {
        rule,
        blob_id: match_blob_id,
        location: Location { offset_span, source_span },
        groups: SerializableCaptures { captures },
        finding_fingerprint,
        validation_response_body,
        validation_response_status,
        validation_success,
        validation_outcome,
        calculated_entropy,
        visible,
        is_base64,
        dependent_captures,
        ambiguous_dependencies,
        dependency_candidates,
        utf16_columns,
    };
    Ok((Arc::new(origins), Arc::new(blob), m))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;

    #[test]
    fn spill_path_roundtrips_non_utf8_unix_paths() {
        let raw = OsString::from_vec(b"/tmp/bad-\xff-\xfe-file.txt".to_vec());
        let path = PathBuf::from(raw);
        let mut buf = Vec::new();
        write_path(&mut buf, &path).unwrap();
        let mut cursor = std::io::Cursor::new(buf);
        let decoded = read_path(&mut cursor).unwrap();
        assert_eq!(decoded, path);
    }
}

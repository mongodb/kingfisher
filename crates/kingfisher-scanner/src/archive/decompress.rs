use crate::{
    ScanControl,
    archive::{ReadSeek, limits::ResourceLimits, ole2::CompoundFile},
};
use std::{
    cell::Cell,
    collections::HashSet,
    fs,
    io::{BufReader, Read, Write},
    path::{Component, Path, PathBuf},
};

use anyhow::Result;
use bzip2_rs::DecoderReader;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use kingfisher_rules::crypto::uuid_v4;
use lzma_rust2::XzReader;
use memmap2::Mmap;
use tar::Archive;
use tempfile::TempDir;
use zip::ZipArchive;

fn archive_tempdir() -> std::io::Result<TempDir> {
    let builder = tempfile::Builder::new();
    // Decoded members can contain credentials, regardless of their source mode.
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = builder;
        builder.permissions(fs::Permissions::from_mode(0o700));
        builder
    };
    builder.tempdir()
}

/// Formats that are basically a ZIP container.
pub const ZIP_BASED_FORMATS: &[&str] = &[
    "zip", "zipx", "jar", "war", "ear", "aar", "apk", "aab", "ipa", "jmod", "jhm", "jnlp", "nupkg",
    "vsix", "xap", "docx", "xlsx", "pptx", "odt", "ods", "odp", "odg", "odf", "epub", "gadget",
    "kmz", "widget", "xpi", "sketch", "pages", "key", "numbers", "hwpx",
];

/// Strict budgets for a single expansion layer. Nested callers pass the remaining
/// root budgets to each layer. Unsafe file paths fail strict extraction rather
/// than silently reporting partial coverage.
struct ArchiveBudget<'a> {
    bytes: u64,
    entries: usize,
    control: &'a ScanControl,
    inspected: Cell<usize>,
}

#[derive(Debug, thiserror::Error)]
#[error("archive exceeds max_bytes budget")]
struct ArchiveByteLimitExceeded;

impl ArchiveBudget<'_> {
    fn check_entry(&self, index: usize) -> Result<()> {
        self.control.check()?;
        if index >= self.entries {
            anyhow::bail!("archive exceeds max_entries budget");
        }
        self.inspected.set(self.inspected.get().saturating_add(1));
        Ok(())
    }

    fn read(&self, mut reader: impl Read, remaining: u64) -> Result<Vec<u8>> {
        self.read_dyn(&mut reader, remaining)
    }

    #[inline(never)]
    fn read_dyn(&self, reader: &mut dyn Read, remaining: u64) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        let mut buffer = [0u8; 32 * 1024];
        loop {
            self.control.check()?;
            // Probe at most one byte beyond the budget; never allocate that tail.
            let allowed = remaining.saturating_sub(output.len() as u64);
            let amount =
                buffer.len().min(allowed.saturating_add(1).min(usize::MAX as u64) as usize);
            let count = reader.read(&mut buffer[..amount])?;
            if count == 0 {
                return Ok(output);
            }
            if count as u64 > allowed {
                return Err(ArchiveByteLimitExceeded.into());
            }
            output.extend_from_slice(&buffer[..count]);
        }
    }
}

/// Expand an in-memory ZIP without staging credential-bearing bytes on disk.
/// Output and inspected-entry budgets are enforced while decoding, and errors
/// discard all members rather than returning partial coverage.
#[allow(clippy::type_complexity)]
pub fn extract_zip_archive_in_memory_with_budget(
    data: &[u8],
    archive_label: &str,
    max_bytes: u64,
    max_entries: usize,
    control: &ScanControl,
) -> Result<(Vec<(String, Vec<u8>)>, usize)> {
    let budget =
        ArchiveBudget { bytes: max_bytes, entries: max_entries, control, inspected: Cell::new(0) };
    let reader: Box<dyn ReadSeek + Send + '_> = Box::new(std::io::Cursor::new(data));
    let mut zip = ZipArchive::new(reader)?;
    let mut entries = Vec::new();
    let mut total = 0u64;
    for index in 0..zip.len() {
        budget.check_entry(index)?;
        let mut file = zip.by_index(index)?;
        if !file.is_file() {
            continue;
        }
        let file_name = file.name();
        let normalized_name = file_name.replace('\\', "/");
        if !is_safe_extract_path(Path::new(&normalized_name)) {
            anyhow::bail!("archive contains an unsafe ZIP member path");
        }
        let name = format!("{archive_label}!{normalized_name}");
        let remaining = max_bytes.saturating_sub(total);
        if file.size() > remaining {
            anyhow::bail!("archive exceeds max_bytes budget");
        }
        let bytes = budget.read(&mut file, remaining)?;
        total += bytes.len() as u64;
        entries.push((name, bytes));
    }
    control.check()?;
    Ok((entries, budget.inspected.get()))
}

fn is_tar_wrapped_compression(path: &Path) -> bool {
    let filename = match path.file_name().and_then(|s| s.to_str()) {
        Some(name) => name.to_ascii_lowercase(),
        None => return false,
    };

    filename.ends_with(".tgz")
        || filename.ends_with(".tar.gz")
        || filename.ends_with(".tar.gzip")
        || filename.ends_with(".tar.bz2")
        || filename.ends_with(".tar.bzip2")
        || filename.ends_with(".tar.xz")
}

#[derive(Debug)]
pub enum CompressedContent {
    /// Decompressed content fully in memory.
    Raw(Vec<u8>),
    /// Decompressed content streamed to a file on disk.
    RawFile(PathBuf),
    /// Archive entries fully in memory (original approach).
    Archive(Vec<(String, Vec<u8>)>),
    /// Archive entries each extracted to a file on disk (streaming approach).
    ArchiveFiles(Vec<(String, PathBuf)>),
}

pub fn is_safe_extract_path(path: &Path) -> bool {
    if path.is_absolute() {
        return false;
    }

    for comp in path.components() {
        match comp {
            // Never allow parent-directory escapes
            Component::ParentDir => return false,

            // Archive entry names must always be relative to the extraction root.
            Component::Prefix(_) | Component::RootDir => return false,

            Component::Normal(os) => {
                let Some(name) = os.to_str() else {
                    return false;
                };
                if !is_safe_extract_component(name) {
                    return false;
                }
            }

            Component::CurDir => {}
        }
    }
    true
}

fn is_safe_extract_component(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') || name.contains('/') || name.contains('\\') {
        return false;
    }
    // Reject Windows drive-relative / colon-prefixed components (e.g. `C:foo` or `dir/C:foo`)
    // on Windows while preserving native Unix relative-filename semantics on POSIX hosts.
    #[cfg(windows)]
    {
        let bytes = name.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return false;
        }
    }
    // Windows strips trailing ASCII dots and spaces during path resolution, so
    // components like ".. ", "...", or ". " can normalize into parent/current
    // directory traversal or empty segments after literal Component checks.
    let trimmed = name.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return false;
    }
    let stem = trimmed.split(['.', ':']).next().unwrap_or(trimmed);
    !is_windows_reserved_device_name(stem)
}

fn is_windows_reserved_device_name(stem: &str) -> bool {
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
        || stem.eq_ignore_ascii_case("CONIN$")
        || stem.eq_ignore_ascii_case("CONOUT$")
    {
        return true;
    }
    let bytes = stem.as_bytes();
    if bytes.len() == 4 {
        let prefix = &stem[..3];
        if bytes[3].is_ascii_digit()
            && (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
        {
            return true;
        }
    }
    false
}

fn has_parent_or_embedded_prefix(path: &Path) -> bool {
    for (idx, comp) in path.components().enumerate() {
        match comp {
            Component::ParentDir => return true,
            Component::Prefix(_) if idx > 0 => return true,
            _ => {}
        }
    }
    false
}

fn is_zip_format(ext: &str) -> bool {
    ZIP_BASED_FORMATS.iter().any(|z| z == &ext)
}

/* ───────────────────────────────────────────────────────────────
helpers for streaming archives
───────────────────────────────────────────────────────────── */
/// Maximum number of TAR entries inspected from one archive. This bounds work
/// and output-file creation for archives containing huge numbers of tiny files.
pub const MAX_TAR_ARCHIVE_ENTRIES: usize = 10_000;

/// Maximum uncompressed size accepted for one TAR file entry.
pub const MAX_TAR_ENTRY_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Aggregate uncompressed TAR output allowed for one archive. Together with
/// per-entry and entry-count limits, this bounds extracted output per archive
/// when resource limits are enabled.
pub const MAX_TAR_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy)]
struct TarExtractionLimits {
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
}

const TAR_EXTRACTION_LIMITS: TarExtractionLimits = TarExtractionLimits {
    max_entries: MAX_TAR_ARCHIVE_ENTRIES,
    max_entry_bytes: MAX_TAR_ENTRY_DECOMPRESSED_BYTES,
    max_total_bytes: MAX_TAR_DECOMPRESSED_BYTES,
};

#[cfg(test)]
fn handle_tar_archive_streaming(
    file: &mut fs::File,
    archive_path: &Path,
    base_dir: &Path,
    resources: ResourceLimits,
) -> Result<CompressedContent> {
    handle_tar_archive_streaming_with_limits(
        file,
        archive_path,
        base_dir,
        TAR_EXTRACTION_LIMITS,
        resources,
        false,
        None,
    )
    .map(|(content, _, _)| content)
}

fn handle_tar_archive_streaming_with_limits(
    file: &mut fs::File,
    archive_path: &Path,
    base_dir: &Path,
    mut limits: TarExtractionLimits,
    resources: ResourceLimits,
    fail_on_truncation: bool,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<(CompressedContent, u64, usize)> {
    let strict = fail_on_truncation || budget.is_some();
    if let Some(budget) = budget {
        limits.max_entries = limits.max_entries.min(budget.entries);
        limits.max_entry_bytes = limits.max_entry_bytes.min(budget.bytes);
        limits.max_total_bytes = limits.max_total_bytes.min(budget.bytes);
    }
    let mut file = file;
    let mut archive = Archive::new(&mut file as &mut dyn Read);
    let mut entries_on_disk = Vec::new();
    let mut total_decompressed = 0u64;
    let mut entries_inspected = 0usize;
    let mut truncated = false;

    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(e) => {
            if strict {
                return Err(e.into());
            }
            log::debug!("failed to open tar archive {}: {}", archive_path.display(), e);
            return Ok((CompressedContent::RawFile(archive_path.to_owned()), 0, 0));
        }
    };

    for (index, entry) in entries.enumerate() {
        entries_inspected = index + 1;
        if let Some(budget) = budget {
            budget.check_entry(index)?;
        }
        if resources.reached(index, limits.max_entries) {
            if strict {
                anyhow::bail!("archive exceeds max_entries budget");
            }
            log::debug!(
                "tar archive {} exceeded {} entry cap; truncating",
                archive_path.display(),
                limits.max_entries
            );
            truncated = true;
            break;
        }
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                if strict {
                    return Err(e.into());
                }
                log::debug!("tar archive {} ended early: {}", archive_path.display(), e);
                truncated = true;
                break;
            }
        };
        if entry.header().entry_type().is_file() {
            let path_in_tar = match entry.path() {
                Ok(path) => path.to_string_lossy().to_string(),
                Err(e) => {
                    if strict {
                        return Err(e.into());
                    }
                    log::debug!(
                        "failed to read tar entry path in {}: {}",
                        archive_path.display(),
                        e
                    );
                    truncated = true;
                    break;
                }
            };
            if !is_safe_extract_path(Path::new(&path_in_tar)) {
                if strict {
                    anyhow::bail!("archive contains an unsafe TAR member path");
                }
                log::debug!("unsafe tar path: {path_in_tar}");
                continue;
            }

            let expected_size = entry.size();
            if resources.exceeds(expected_size, limits.max_entry_bytes) {
                if strict {
                    anyhow::bail!("archive exceeds max_bytes budget");
                }
                log::debug!(
                    "tar entry {} in {} exceeds {} byte per-entry cap; skipping",
                    path_in_tar,
                    archive_path.display(),
                    limits.max_entry_bytes
                );
                truncated = true;
                continue;
            }

            let remaining = limits.max_total_bytes.saturating_sub(total_decompressed);
            if resources.exceeds(expected_size, remaining) {
                if strict {
                    anyhow::bail!("archive exceeds max_bytes budget");
                }
                log::debug!(
                    "tar archive {} exceeded {} byte aggregate cap; truncating",
                    archive_path.display(),
                    limits.max_total_bytes
                );
                truncated = true;
                break;
            }

            let logical_path = format!("{}!{}", archive_path.display(), path_in_tar);

            // Logical names can repeat. Each occurrence needs independent storage
            // until consumers have read it; retain the filename for nested codecs.
            let out_path = base_dir.join(format!("tar-entry-{index}")).join(&path_in_tar);
            if let Some(parent) = out_path.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                if strict {
                    return Err(e.into());
                }
                log::debug!("failed to create directory {}: {}", parent.display(), e);
                continue;
            }
            match fs::File::create(&out_path) {
                Ok(mut out_file) => {
                    // Keep the read bounded even if a malformed entry stream
                    // does not honor the size advertised in its TAR header.
                    let mut limited = (&mut entry).take(expected_size);
                    let copied = match copy_controlled(&mut limited, &mut out_file, budget) {
                        Ok(n) => n,
                        Err(e) => {
                            log::debug!("failed to extract {}: {}", out_path.display(), e);
                            // Drop the handle before removing so the partial
                            // file is deletable on Windows, then discard it so
                            // it doesn't accumulate in the temp extraction dir.
                            drop(out_file);
                            let _ = fs::remove_file(&out_path);
                            if strict {
                                return Err(e);
                            }
                            truncated = true;
                            break;
                        }
                    };
                    if copied != expected_size {
                        log::debug!(
                            "tar entry {} in {} was truncated after {copied} of {expected_size} bytes",
                            path_in_tar,
                            archive_path.display()
                        );
                        drop(out_file);
                        let _ = fs::remove_file(&out_path);
                        if strict {
                            anyhow::bail!("truncated TAR member {path_in_tar}");
                        }
                        truncated = true;
                        break;
                    }
                    total_decompressed += copied;
                    entries_on_disk.push((logical_path, out_path));
                }
                Err(e) => {
                    if strict {
                        return Err(e.into());
                    }
                    log::debug!("failed to create file {}: {}", out_path.display(), e);
                    continue;
                }
            }
        }
    }

    if truncated && entries_on_disk.is_empty() {
        log::debug!(
            "tar archive {} was truncated before any entry completed; falling back to raw scan",
            archive_path.display()
        );
        return Ok((CompressedContent::RawFile(archive_path.to_owned()), 0, entries_inspected));
    }

    Ok((CompressedContent::ArchiveFiles(entries_on_disk), total_decompressed, entries_inspected))
}

/// Extract every file entry in a ZIP-based archive directly from a byte
/// slice, without touching the filesystem. Intended for the git-blob
/// scan path where blobs already sit in memory and writing them out to a
/// temp file just to read them back imposes substantial overhead in
/// monorepos with many committed `.jar`/`.zip`/`.apk` artifacts.
///
/// `archive_label` is used to construct logical entry paths of the form
/// `<archive_label>!<entry_name>`, matching the convention used by the
/// streaming-to-disk path.
///
/// The same per-entry decompressed-size cap as the streaming-to-disk
/// extractor is enforced so that ZIP bombs cannot allocate unbounded
/// memory.
/// Maximum compressed archive size that the in-memory ZIP extractor will
/// accept. Larger archives fall back to the disk-streaming path so that we
/// never hold both the archive bytes AND every decompressed entry in RAM
/// simultaneously. The threshold is intentionally generous — most committed
/// `.jar`/`.zip`/`.apk` artifacts in real repos are well under 64 MB.
pub const MAX_INMEM_ZIP_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;

/// Aggregate cap on total decompressed bytes the in-memory ZIP extractor
/// will accumulate per archive when resource limits are enabled. This limits
/// decoded output; compressed inputs and other worker allocations contribute
/// additional memory. It applies independently of the per-entry cap.
pub const MAX_INMEM_ZIP_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

pub fn extract_zip_archive_in_memory_with_limits(
    data: &[u8],
    archive_label: &str,
    resources: ResourceLimits,
) -> Result<Vec<(String, Vec<u8>)>> {
    if resources.exceeds(data.len(), MAX_INMEM_ZIP_ARCHIVE_BYTES) {
        anyhow::bail!(
            "zip archive {archive_label} is {} bytes, exceeding {} byte in-memory cap",
            data.len(),
            MAX_INMEM_ZIP_ARCHIVE_BYTES
        );
    }

    Ok(zip_entries(std::io::Cursor::new(data), archive_label.to_owned(), resources)?.collect())
}

/// Decode one ZIP entry at a time. The iterator owns its reader, so a caller can
/// scan and release each entry before allocating the next decompressed buffer.
pub fn zip_entries<'a, R: std::io::Read + std::io::Seek + Send + 'a>(
    reader: R,
    archive_label: String,
    resources: ResourceLimits,
) -> Result<impl Iterator<Item = (String, Vec<u8>)> + 'a> {
    zip_entries_with_budget(reader, archive_label, resources, MAX_INMEM_ZIP_DECOMPRESSED_BYTES)
}

/// Maximum number of ZIP central-directory entries inspected from one archive
/// when resource limits are enabled.
pub const MAX_ZIP_ARCHIVE_ENTRIES: usize = MAX_TAR_ARCHIVE_ENTRIES;

fn zip_entries_with_budget<'a, R: Read + std::io::Seek + Send + 'a>(
    reader: R,
    archive_label: String,
    resources: ResourceLimits,
    budget: u64,
) -> Result<impl Iterator<Item = (String, Vec<u8>)> + 'a> {
    zip_entries_with_budget_dyn(Box::new(reader), archive_label, resources, budget)
}

#[inline(never)]
fn zip_entries_with_budget_dyn<'a>(
    reader: Box<dyn ReadSeek + Send + 'a>,
    archive_label: String,
    resources: ResourceLimits,
    budget: u64,
) -> Result<impl Iterator<Item = (String, Vec<u8>)> + 'a> {
    let mut zip = ZipArchive::new(reader)?;
    let entry_limit =
        if resources.unlimited { zip.len() } else { zip.len().min(MAX_ZIP_ARCHIVE_ENTRIES) };
    let mut index = 0;
    let mut total = 0u64;
    Ok(std::iter::from_fn(move || {
        while index < entry_limit && !resources.reached(total, budget) {
            let i = index;
            index += 1;
            let mut file = match zip.by_index(i) {
                Ok(file) => file,
                Err(e) => {
                    log::debug!("zip entry {i} read failed: {e}");
                    continue;
                }
            };
            if !file.is_file() {
                continue;
            }
            let file_name = file.name().replace('\\', "/");
            if !is_safe_extract_path(Path::new(&file_name)) {
                continue;
            }
            let logical = format!("{archive_label}!{file_name}");
            let remaining =
                resources.limit(budget).map_or(u64::MAX, |limit| limit.saturating_sub(total));
            let mut bytes = Vec::new();
            if let Err(e) = resources.read_to_end_limited(&mut file, remaining, &mut bytes) {
                log::debug!("failed to decompress zip entry {logical}: {e}");
                continue;
            }
            total = total.saturating_add(bytes.len() as u64);
            return Some((logical, bytes));
        }
        None
    }))
}

/// Return true if `data` begins with a standard ZIP signature. Used both to
/// short-circuit extraction of blobs whose extension matches a ZIP-based format
/// but whose contents are not a real ZIP, and to detect ZIP containers that
/// carry no recognized archive extension (e.g. a Terraform `tf.plan`).
pub fn looks_like_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
}

#[inline(never)]
fn copy_controlled(
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<u64> {
    let mut total = 0u64;
    let mut buffer = [0u8; 32 * 1024];
    loop {
        if let Some(budget) = budget {
            budget.control.check()?;
        }
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(total);
        }
        writer.write_all(&buffer[..count])?;
        total += count as u64;
    }
}

fn handle_zip_archive_streaming(
    file: &mut fs::File,
    archive_path: &Path,
    base_dir: &Path,
    resources: ResourceLimits,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<CompressedContent> {
    // Per-entry cap on decompressed bytes: bounds CPU/disk cost of zip bombs
    // by refusing to read more than this much from any single entry.
    // nosemgrep: this is the defensive cap — do not flag for missing-limit rules.
    const MAX_ZIP_ENTRY_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

    let reader: Box<dyn ReadSeek + Send + '_> = Box::new(file);
    let mut zip = ZipArchive::new(reader)?;
    let mut entries_on_disk = Vec::new();
    let mut total_decompressed: u64 = 0;

    let aggregate_cap = budget.map_or(MAX_INMEM_ZIP_DECOMPRESSED_BYTES, |b| {
        b.bytes.min(MAX_INMEM_ZIP_DECOMPRESSED_BYTES)
    });
    for i in 0..zip.len() {
        if let Some(budget) = budget {
            budget.check_entry(i)?;
        } else if !resources.unlimited && i >= MAX_ZIP_ARCHIVE_ENTRIES {
            log::debug!(
                "zip archive {} exceeded {} entry cap ({} total entries); truncating",
                archive_path.display(),
                MAX_ZIP_ARCHIVE_ENTRIES,
                zip.len()
            );
            break;
        }
        if budget.is_none() && resources.reached(total_decompressed, aggregate_cap) {
            log::debug!(
                "zip archive {} exceeded {} byte aggregate cap at entry {i}/{}; truncating",
                archive_path.display(),
                MAX_INMEM_ZIP_DECOMPRESSED_BYTES,
                zip.len()
            );
            break;
        }

        let mut zipped_file = zip.by_index(i)?;
        if zipped_file.is_file() {
            let name_in_zip = zipped_file.name().replace('\\', "/");
            if !is_safe_extract_path(Path::new(&name_in_zip)) {
                if budget.is_some() {
                    anyhow::bail!("archive contains an unsafe ZIP member path");
                }
                log::debug!("unsafe zip path: {name_in_zip}");
                continue;
            }
            let logical_path = format!("{}!{}", archive_path.display(), name_in_zip);
            let remaining = aggregate_cap.saturating_sub(total_decompressed);
            let entry_cap = remaining.min(MAX_ZIP_ENTRY_DECOMPRESSED_BYTES);
            if budget.is_some() && zipped_file.size() > entry_cap {
                return Err(ArchiveByteLimitExceeded.into());
            }

            // Duplicate names must retain separate bytes until callers read them.
            let out_path = base_dir.join(format!("zip-entry-{i}")).join(&name_in_zip);
            if let Some(parent) = out_path.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                if budget.is_some() {
                    return Err(e.into());
                }
                log::debug!("failed to create directory {}: {}", parent.display(), e);
                continue;
            }
            match fs::File::create(&out_path) {
                Ok(mut out_file) => {
                    let mut limited =
                        resources.reader(&mut zipped_file as &mut dyn Read, entry_cap);
                    let copied = match copy_controlled(&mut limited, &mut out_file, budget) {
                        Ok(n) => n,
                        Err(e) => {
                            log::debug!("failed to extract {}: {}", out_path.display(), e);
                            drop(out_file);
                            let _ = fs::remove_file(&out_path);
                            if budget.is_some() {
                                return Err(e);
                            }
                            continue;
                        }
                    };
                    if budget.is_some() {
                        let mut probe = [0u8; 1];
                        let probe = zipped_file.read(&mut probe);
                        if !matches!(probe, Ok(0)) {
                            drop(out_file);
                            let _ = fs::remove_file(&out_path);
                            probe?;
                            return Err(ArchiveByteLimitExceeded.into());
                        }
                    }
                    total_decompressed += copied;
                    if !resources.unlimited
                        && copied == entry_cap
                        && entry_cap == MAX_ZIP_ENTRY_DECOMPRESSED_BYTES
                    {
                        log::debug!(
                            "zip entry {} exceeded {} byte cap; truncating",
                            out_path.display(),
                            MAX_ZIP_ENTRY_DECOMPRESSED_BYTES
                        );
                    }
                    entries_on_disk.push((logical_path, out_path));
                    if budget.is_none() && resources.reached(total_decompressed, aggregate_cap) {
                        log::debug!(
                            "zip archive {} reached {} byte aggregate cap; truncating remaining entries",
                            archive_path.display(),
                            MAX_INMEM_ZIP_DECOMPRESSED_BYTES
                        );
                        break;
                    }
                }
                Err(e) => {
                    if budget.is_some() {
                        return Err(e.into());
                    }
                    log::debug!("failed to create file {}: {}", out_path.display(), e);
                    continue;
                }
            }
        }
    }
    Ok(CompressedContent::ArchiveFiles(entries_on_disk))
}

/// Extract in-memory ZIP `buffer` via the disk-streaming extractor.
///
/// Used for content-sniffed ZIPs that exceed `MAX_INMEM_ZIP_ARCHIVE_BYTES`, so
/// they take the streaming path (no total-input cap) rather than the in-memory
/// extractor. `label_path` is used only to label entries (`label_path!entry`),
/// keeping report paths consistent with the in-memory branch. Entries are
/// written under `base_dir`.
fn extract_zip_bytes_via_streaming(
    buffer: &[u8],
    label_path: &Path,
    base_dir: &Path,
    resources: ResourceLimits,
) -> Result<CompressedContent> {
    let staged = base_dir.join(format!("{}.zip", uuid_v4()));
    let mut out = safe_create_for_write(&staged, false)?;
    out.write_all(buffer)?;
    drop(out);

    let mut file = safe_open_for_read(&staged)?;
    handle_zip_archive_streaming(&mut file, label_path, base_dir, resources, None)
}

/// Extract streams from an HWP (Hancom Word Processor) file.
///
/// HWP 5.x uses the Microsoft Compound File Binary (OLE2/CFBF) container.
/// Body streams (e.g. `BodyText/Section*`) are typically raw DEFLATE
/// without a zlib header, others may be zlib-framed, and metadata
/// streams are plaintext UTF-16/ASCII. We try DEFLATE then zlib, and
/// fall back to the raw bytes so the scanner always sees content.
fn handle_hwp_archive_in_memory(
    path: &Path,
    archive_path: &Path,
    resources: ResourceLimits,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<CompressedContent> {
    // Per-stream caps to defend against malformed or hostile HWP containers
    // (huge CFB streams or deflate bombs). Raw bytes are bounded by the size
    // of the stream on disk; decoded output is capped independently so a
    // small compressed payload can't fan out to gigabytes.
    // nosemgrep: this is the defensive cap we want — do not flag for
    // "magic number" or missing-limit rules, it *is* the limit.
    const MAX_HWP_RAW_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_HWP_DECODED_BYTES: u64 = 512 * 1024 * 1024;
    const MAX_HWP_AGGREGATE_DECODED_BYTES: u64 = MAX_INMEM_ZIP_DECOMPRESSED_BYTES;
    const MAX_HWP_ENTRIES: usize = MAX_TAR_ARCHIVE_ENTRIES;

    let file = safe_open_for_read(path)?;
    let mut cf = CompoundFile::open(file)?;
    let mut stream_entries = Vec::new();
    for entry in cf.walk().filter(|e| e.is_stream()) {
        if let Some(budget) = budget {
            budget.check_entry(stream_entries.len())?;
        } else if !resources.unlimited && stream_entries.len() >= MAX_HWP_ENTRIES {
            log::debug!(
                "hwp archive {} exceeded {} stream entry cap; truncating",
                archive_path.display(),
                MAX_HWP_ENTRIES
            );
            break;
        }
        stream_entries.push((entry.path().to_path_buf(), entry.dir_idx()));
    }

    let mut out = Vec::with_capacity(stream_entries.len());
    let mut total = 0u64;
    for (sp, dir_idx) in stream_entries {
        if let Some(budget) = budget {
            budget.control.check()?;
        } else if resources.reached(total, MAX_HWP_AGGREGATE_DECODED_BYTES) {
            log::debug!(
                "hwp archive {} reached {} byte aggregate cap; truncating remaining streams",
                archive_path.display(),
                MAX_HWP_AGGREGATE_DECODED_BYTES
            );
            break;
        }
        let non_budget_remaining = resources
            .limit(MAX_HWP_AGGREGATE_DECODED_BYTES)
            .map_or(MAX_HWP_DECODED_BYTES, |cap| cap.saturating_sub(total));
        let mut raw = Vec::new();
        match cf.open_stream_by_index(dir_idx) {
            Ok(mut s) => {
                if let Some(budget) = budget {
                    raw = budget
                        .read(s, MAX_HWP_RAW_BYTES.min(budget.bytes.saturating_sub(total)))?;
                } else {
                    let raw_cap = MAX_HWP_RAW_BYTES.min(non_budget_remaining);
                    if let Err(e) = resources.read_to_end_limited(&mut s, raw_cap, &mut raw) {
                        log::debug!("failed to read hwp stream {}: {}", sp.display(), e);
                        continue;
                    }
                }
            }
            Err(e) => {
                log::debug!("failed to open hwp stream {}: {}", sp.display(), e);
                continue;
            }
        }

        let try_decode = |decoder: &mut dyn Read, decode_cap: u64| -> Option<Vec<u8>> {
            let mut buf = Vec::new();
            match resources.read_to_end_limited(decoder, decode_cap, &mut buf) {
                Ok(_) if !buf.is_empty() => Some(buf),
                _ => None,
            }
        };

        let decoded = if let Some(budget) = budget {
            let remaining = budget.bytes.saturating_sub(total).min(MAX_HWP_DECODED_BYTES);
            // A failed codec may be a plaintext stream. Budget/control failures
            // must survive fallback; only invalid codec data falls back to raw.
            let decoded = budget.read(DeflateDecoder::new(&raw[..]), remaining);
            budget.control.check()?;
            match decoded {
                Ok(bytes) if !bytes.is_empty() => bytes,
                Err(err) if err.is::<ArchiveByteLimitExceeded>() => return Err(err),
                _ => {
                    let decoded = budget.read(ZlibDecoder::new(&raw[..]), remaining);
                    budget.control.check()?;
                    match decoded {
                        Ok(bytes) if !bytes.is_empty() => bytes,
                        Err(err) if err.is::<ArchiveByteLimitExceeded>() => {
                            return Err(err);
                        }
                        _ => raw,
                    }
                }
            }
        } else if raw.is_empty() {
            raw
        } else {
            let decode_cap = MAX_HWP_DECODED_BYTES.min(non_budget_remaining);
            let mut deflate_dec = DeflateDecoder::new(&raw[..]);
            if let Some(buf) = try_decode(&mut deflate_dec, decode_cap) {
                buf
            } else {
                let mut zlib_dec = ZlibDecoder::new(&raw[..]);
                try_decode(&mut zlib_dec, decode_cap).unwrap_or(raw)
            }
        };

        let logical = format!("{}!{}", archive_path.display(), sp.display());
        total += decoded.len() as u64;
        out.push((logical, decoded));
    }
    Ok(CompressedContent::Archive(out))
}

/// Split a MAPI property stream name (`__substg1.0_<id><type>`) into its
/// upper-cased property id and type, e.g. `("1000", "001F")` for the body.
fn msg_property(name: &str) -> Option<(String, String)> {
    let rest = name.strip_prefix("__substg1.0_")?;
    let (head, index) = match rest.split_once('-') {
        Some((head, index)) => (head, Some(index)),
        None => (rest, None),
    };
    if head.len() != 8 || !head.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if index.is_some_and(|i| i.is_empty() || !i.bytes().all(|b| b.is_ascii_hexdigit())) {
        return None;
    }
    let (id, ty) = head.split_at(4);
    let mut ty = ty.to_ascii_uppercase();
    // Each value of a multi-valued property sits in its own `-<index>` stream.
    if index.is_some() && ty.starts_with('1') {
        ty.replace_range(0..1, "0");
    }
    Some((id.to_ascii_uppercase(), ty))
}

/// Decode an Outlook string property to UTF-8: type `001F` is UTF-16LE (which a
/// raw byte scan cannot match), type `001E` is an 8-bit string kept as is.
fn decode_msg_text(mut raw: Vec<u8>, unicode: bool, remaining: u64) -> Result<Vec<u8>> {
    if !unicode {
        while raw.last() == Some(&0) {
            raw.pop();
        }
        return Ok(raw);
    }
    // UTF-8 can expand beyond the byte cap used to read the source stream.
    // Decode incrementally so the oversized output is never allocated.
    let mut units = raw.as_chunks::<2>().0;
    while let Some(rest) = units.strip_suffix(&[[0, 0]]) {
        units = rest;
    }
    let mut text = String::with_capacity(units.len());
    for ch in char::decode_utf16(units.iter().copied().map(u16::from_le_bytes)) {
        let ch = ch.unwrap_or(char::REPLACEMENT_CHARACTER);
        if (text.len() + ch.len_utf8()) as u64 > remaining {
            return Err(ArchiveByteLimitExceeded.into());
        }
        text.push(ch);
    }
    Ok(text.into_bytes())
}

fn msg_attachment_entry_name(name: Option<&str>, index: usize) -> String {
    let base = name
        .map(|name| name.rsplit(['/', '\\']).next().unwrap_or(name))
        .map(|name| name.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty() && name != "." && name != "..");
    format!("attachments/{}", base.unwrap_or_else(|| format!("attachment-{index}")))
}

/// Extract text and attachments from an Outlook message (`.msg`).
///
/// A `.msg` is a Microsoft Compound File whose MAPI properties live in
/// `__substg1.0_<id><type>` streams. Strings are normally stored as UTF-16LE,
/// so a raw scan misses credentials in them. All string properties (subject,
/// body, headers, recipients, embedded messages) are decoded into one
/// `message.txt` entry, and each attachment's data is returned as
/// `attachments/<file name>` so that archives and documents inside are
/// expanded in turn. Other binary properties (HTML body, compressed RTF) and
/// streams that are not MAPI properties are returned together as
/// `properties.bin`, so nothing a raw scan sees is lost. Files that are not
/// valid compound files return an error so the caller scans the raw bytes.
fn handle_msg_archive_in_memory(
    path: &Path,
    archive_path: &Path,
    resources: ResourceLimits,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<CompressedContent> {
    // Defensive per-stream caps, in the same spirit as the HWP handler.
    const MAX_MSG_STREAM_BYTES: u64 = 128 * 1024 * 1024;
    const MAX_MSG_NAME_BYTES: u64 = 64 * 1024;

    let file = safe_open_for_read(path)?;
    let mut cf = CompoundFile::open(file)?;
    let mut streams = Vec::new();
    for entry in cf.walk().filter(|e| e.is_stream()) {
        if let Some(budget) = budget {
            budget.check_entry(streams.len())?;
        }
        streams.push((entry.path().to_path_buf(), entry.dir_idx()));
    }

    let mut read_stream = |sp: &Path, dir_idx: usize, remaining: u64| -> Result<Option<Vec<u8>>> {
        let mut stream = match cf.open_stream_by_index(dir_idx) {
            Ok(stream) => stream,
            Err(e) if budget.is_some() => return Err(e.into()),
            Err(e) => {
                log::debug!("failed to open msg stream {}: {}", sp.display(), e);
                return Ok(None);
            }
        };
        if let Some(budget) = budget {
            return budget.read(stream, MAX_MSG_STREAM_BYTES.min(remaining)).map(Some);
        }
        let mut raw = Vec::new();
        match resources.read_to_end_limited(&mut stream, MAX_MSG_STREAM_BYTES, &mut raw) {
            Ok(_) => Ok(Some(raw)),
            Err(e) => {
                log::debug!("failed to read msg stream {}: {}", sp.display(), e);
                Ok(None)
            }
        }
    };
    let stream_name = |sp: &Path| sp.file_name().and_then(|n| n.to_str()).map(str::to_owned);
    let in_attachment = |sp: &Path| {
        sp.parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("__attach_version1.0_"))
    };

    // Attachment data can precede its name. Collect both in the same pass so
    // filename properties are read and decoded under the same aggregate budget.
    let mut attachment_names: std::collections::HashMap<&Path, (usize, String)> =
        std::collections::HashMap::new();
    let mut attachments = Vec::new();
    let mut message = Vec::new();
    let mut properties = Vec::new();
    let mut remaining = budget.map_or(u64::MAX, |b| b.bytes);
    for (index, (sp, dir_idx)) in streams.iter().enumerate() {
        let sp = sp.as_path();
        if let Some(budget) = budget {
            budget.control.check()?;
        }
        // Streams that are not MAPI properties (property tables, embedded OLE objects) go to
        // `properties.bin` as they are.
        let (id, ty) = stream_name(sp)
            .as_deref()
            .and_then(msg_property)
            .unwrap_or_else(|| (String::new(), "0102".to_owned()));
        let is_attachment_data = id == "3701" && ty == "0102" && in_attachment(sp);
        let is_text = ty == "001F" || ty == "001E";
        if !is_attachment_data && !is_text && ty != "0102" {
            continue;
        }
        let Some(raw) = read_stream(sp, *dir_idx, remaining)? else { continue };
        if raw.is_empty() {
            continue;
        }
        if is_attachment_data {
            remaining -= raw.len() as u64;
            attachments.push((index, sp, raw));
            continue;
        }
        let (destination, data) = if is_text {
            let text = decode_msg_text(raw, ty == "001F", remaining)?;
            if text.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            // Prefer the long filename, then the short name, then the display name.
            if in_attachment(sp)
                && let Some(storage) = sp.parent()
                && let Some(rank) = ["3707", "3704", "3001"].into_iter().position(|key| key == id)
                && !resources.exceeds(text.len() as u64, MAX_MSG_NAME_BYTES)
                && attachment_names.get(storage).is_none_or(|(current, _)| rank < *current)
            {
                let name = String::from_utf8_lossy(&text);
                if !name.trim().is_empty() {
                    attachment_names.insert(storage, (rank, name.into_owned()));
                }
            }
            (&mut message, text)
        } else {
            (&mut properties, raw)
        };
        const SEPARATOR: &[u8] = b"\n\n";
        remaining = remaining
            .checked_sub((data.len() + SEPARATOR.len()) as u64)
            .ok_or(ArchiveByteLimitExceeded)?;
        destination.extend_from_slice(&data);
        destination.extend_from_slice(SEPARATOR);
    }

    let mut out = Vec::new();
    let mut used_names = HashSet::new();
    for (index, sp, raw) in attachments {
        let archive = archive_path.display();
        let name = sp
            .parent()
            .and_then(|storage| attachment_names.get(storage))
            .map(|(_, name)| name.as_str());
        let mut entry = msg_attachment_entry_name(name, index);
        if !used_names.insert(entry.clone()) {
            entry = format!("attachments/{index}-{}", &entry["attachments/".len()..]);
            used_names.insert(entry.clone());
        }
        out.push((format!("{archive}!{entry}"), raw));
    }
    if !properties.is_empty() {
        out.insert(0, (format!("{}!properties.bin", archive_path.display()), properties));
    }
    if !message.is_empty() {
        out.insert(0, (format!("{}!message.txt", archive_path.display()), message));
    }
    Ok(CompressedContent::Archive(out))
}

fn handle_asar_archive_in_memory(
    buffer: &[u8],
    archive_path: &Path,
    resources: ResourceLimits,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<CompressedContent> {
    // ASAR members are stored uncompressed and never overlap in a well-formed
    // archive, so their sizes cannot sum past the payload that follows the index.
    // Charging against that length bounds aliased offsets (one payload range listed
    // many times) without truncating legitimate archives of any size.
    // An invalid layout is reported by the index reader, which checks the declared
    // header size against its cap first.
    let payload_len = super::asar::payload_len(buffer).unwrap_or(0);
    handle_asar_archive_with_total_cap(buffer, archive_path, resources, budget, payload_len as u64)
}

/// Reports whether any two non-empty members share payload bytes. Members are
/// slices of `buffer`, so their offsets are recovered from the slice addresses.
fn asar_members_overlap(buffer: &[u8], members: &[(PathBuf, &[u8])]) -> bool {
    let base = buffer.as_ptr() as usize;
    let mut ranges: Vec<(usize, usize)> = members
        .iter()
        .map(|(_, data)| *data)
        .filter(|data| !data.is_empty())
        .map(|data| {
            let start = data.as_ptr() as usize - base;
            (start, start + data.len())
        })
        .collect();
    kingfisher_core::sort_stable(&mut ranges);
    ranges.windows(2).any(|pair| pair[1].0 < pair[0].1)
}

fn handle_asar_archive_with_total_cap(
    buffer: &[u8],
    archive_path: &Path,
    resources: ResourceLimits,
    budget: Option<&ArchiveBudget<'_>>,
    payload_byte_cap: u64,
) -> Result<CompressedContent> {
    // Per-entry cap: ASAR files have an index listing arbitrary sizes, and
    // a malformed or hostile archive could claim a single multi-GB entry.
    // We cap each entry independently even though the outer buffer is
    // already size-limited, to avoid ever copying a giant slice.
    // nosemgrep: this is the defensive cap — do not flag for missing-limit rules.
    const MAX_ASAR_ENTRY_BYTES: usize = 512 * 1024 * 1024;

    let files = super::asar::files(
        buffer,
        budget.map(|budget| budget.control),
        budget.map(|budget| budget.entries),
        resources.limit(super::asar::MAX_HEADER_BYTES),
        resources.limit(super::asar::MAX_INDEX_ENTRIES),
        resources.limit(super::asar::MAX_INDEX_PATH_BYTES),
    )?;
    // Overlap is a format-validity check, not a resource limit, so strict
    // extraction rejects it even under `--no-limits`, however small the overlap.
    if budget.is_some() && asar_members_overlap(buffer, &files) {
        anyhow::bail!("ASAR members share payload bytes (overlapping member offsets)");
    }
    // Best-effort extraction charges members against the payload size instead, so
    // aliases can never expand past the archive's own bytes.
    let format_cap = payload_byte_cap;
    let aggregate_cap = budget.map_or(format_cap, |budget| format_cap.min(budget.bytes));
    let mut contents = Vec::new();
    let mut total = 0u64;
    let mut skipped_overlap = false;
    for (index, (path_in_asar, data)) in files.iter().enumerate() {
        if let Some(budget) = budget {
            budget.check_entry(index)?;
        }
        let inner_path = path_in_asar.to_string_lossy().replace('\\', "/");
        if !is_safe_extract_path(Path::new(&inner_path)) {
            if budget.is_some() {
                anyhow::bail!("archive contains an unsafe ASAR member path");
            }
            log::debug!("unsafe asar path: {inner_path}");
            continue;
        }

        let logical_path = format!("{}!{}", archive_path.display(), inner_path);
        let remaining = aggregate_cap.saturating_sub(total);
        if budget.is_some() && data.len() as u64 > remaining {
            anyhow::bail!("archive exceeds max_bytes budget");
        }
        let entry_cap = resources.limit(MAX_ASAR_ENTRY_BYTES).unwrap_or(usize::MAX);
        if budget.is_none() && data.len().min(entry_cap) as u64 > remaining {
            // Skip the whole member rather than copying part of it: a partial copy
            // can split a secret so it is neither reported nor cleanly skipped.
            skipped_overlap = true;
            continue;
        }
        let take = data.len().min(entry_cap);
        if budget.is_some() && take < data.len() {
            anyhow::bail!("archive exceeds max_bytes budget");
        }
        total += take as u64;
        if take < data.len() {
            log::debug!("asar entry {} exceeded {} byte cap; truncating", inner_path, entry_cap);
        }
        contents.push((logical_path, data[..take].to_vec()));
    }
    if skipped_overlap {
        log::debug!(
            "asar archive {} members exceed the archive size (overlapping member offsets); \
             skipped members that did not fit",
            archive_path.display()
        );
    }
    Ok(CompressedContent::Archive(contents))
}

fn materialize_in_memory_archive_entries(
    files: &[(String, Vec<u8>)],
    base_dir: &Path,
) -> Result<()> {
    for (name, data) in files {
        let rel = name.split_once('!').map(|(_, sub)| sub).unwrap_or(name.as_str());
        let normalized_rel = rel.replace('\\', "/");
        let rel_path = Path::new(&normalized_rel);
        if !is_safe_extract_path(rel_path) {
            log::debug!("unsafe archive path: {normalized_rel}");
            continue;
        }

        let p = base_dir.join(rel_path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, data)?;
    }
    Ok(())
}

/// Validate and open a file for reading, checking for path traversal attacks.
fn safe_open_for_read(path: &Path) -> Result<fs::File> {
    if has_parent_or_embedded_prefix(path) {
        anyhow::bail!("unsafe input path during decompression: {}", path.display());
    }
    Ok(fs::File::open(path)?)
}

/// Validate and create a file for writing, checking for path traversal attacks.
fn safe_create_for_write(path: &Path, owned_temporary: bool) -> Result<fs::File> {
    if has_parent_or_embedded_prefix(path) {
        anyhow::bail!("unsafe output path during decompression: {}", path.display());
    }
    #[cfg(unix)]
    if owned_temporary {
        use std::os::unix::fs::OpenOptionsExt;
        // The no-base path belongs to this operation. Never follow or overwrite
        // a preexisting object, and restrict access before writing any bytes.
        return Ok(fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?);
    }
    #[cfg(not(unix))]
    let _ = owned_temporary;
    // Caller-supplied output paths retain their existing creation/truncation modes.
    Ok(fs::File::create(path)?)
}

/// Hard cap on the number of bytes a single-stream decompressor
/// (gzip/bzip2/xz/zlib) will write to disk for one input. Mirrors the per-entry
/// decompressed cap enforced by the ZIP extractors so a small "compression
/// bomb" cannot expand without limit and exhaust the scanner's temporary
/// filesystem. Output past the cap is dropped and a truncation warning logged.
// nosemgrep: this is the defensive cap — do not flag for missing-limit rules.
pub const MAX_SINGLE_STREAM_DECOMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Sentinel IO error returned by `CappedWriter` in best-effort mode so the
/// underlying decoder stops immediately at the cap instead of decompressing
/// gigabytes of discarded tail bytes to EOF.
#[derive(Debug)]
struct StreamCapReached;

impl std::fmt::Display for StreamCapReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("decompressed stream reached output cap")
    }
}

impl std::error::Error for StreamCapReached {}

fn io_error_is_stream_cap(err: &std::io::Error) -> bool {
    err.get_ref().is_some_and(|inner| inner.is::<StreamCapReached>())
}

/// `Write` adaptor that stops decoding once `remaining` bytes have been written.
///
/// Bounds single-stream decompressors so a high-ratio compression bomb neither
/// fills the disk nor keeps burning CPU after the cap is reached. In
/// best-effort mode, the first byte past the cap stops decoding via
/// `StreamCapReached` while retaining the capped prefix; with
/// `fail_on_truncation`, the first byte past the cap returns a strict error.
struct CappedWriter<W: Write> {
    inner: W,
    remaining: Option<u64>,
    truncated: bool,
    fail_on_truncation: bool,
    control: Option<ScanControl>,
}

impl<W: Write> CappedWriter<W> {
    fn new(inner: W, cap: u64) -> Self {
        Self {
            inner,
            remaining: Some(cap),
            truncated: false,
            fail_on_truncation: false,
            control: None,
        }
    }

    fn truncated(&self) -> bool {
        self.truncated
    }
}

impl<W: Write> Write for CappedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(control) = &self.control {
            control.check().map_err(std::io::Error::other)?;
        }
        let allowed = self
            .remaining
            .map_or(buf.len(), |remaining| (buf.len() as u64).min(remaining) as usize);
        if allowed > 0 {
            self.inner.write_all(&buf[..allowed])?;
            if let Some(remaining) = &mut self.remaining {
                *remaining -= allowed as u64;
            }
        }
        if allowed < buf.len() {
            self.truncated = true;
            if self.fail_on_truncation {
                return Err(std::io::Error::other("decompressed stream exceeds max_bytes budget"));
            }
            return Err(std::io::Error::other(StreamCapReached));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn stream_to_file_capped<R: Read>(
    mut decoder: R,
    out_path: &Path,
    owned_temporary: bool,
    cap: u64,
    resources: ResourceLimits,
    fail_on_truncation: bool,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<CompressedContent> {
    stream_to_file_capped_dyn(
        &mut decoder,
        out_path,
        owned_temporary,
        cap,
        resources,
        fail_on_truncation,
        budget,
    )
}

#[inline(never)]
fn stream_to_file_capped_dyn(
    decoder: &mut dyn Read,
    out_path: &Path,
    owned_temporary: bool,
    cap: u64,
    resources: ResourceLimits,
    fail_on_truncation: bool,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<CompressedContent> {
    let out_file = safe_create_for_write(out_path, owned_temporary)?;
    let mut capped = CappedWriter::new(out_file, cap);
    capped.remaining = resources.limit(cap);
    capped.fail_on_truncation = fail_on_truncation;
    capped.control = budget.map(|budget| budget.control.clone());
    match copy_controlled(decoder, &mut capped, budget) {
        Ok(_) => {}
        Err(err)
            if !fail_on_truncation
                && err.downcast_ref::<std::io::Error>().is_some_and(io_error_is_stream_cap) => {}
        Err(err) => return Err(err),
    }
    capped.flush()?;
    if capped.truncated() {
        log::debug!(
            "decompressed stream written to {} exceeded {cap} byte cap; truncating",
            out_path.display()
        );
    }
    Ok(CompressedContent::RawFile(out_path.to_owned()))
}

/* ───────────────────────────────────────────────────────────────
one *step* of decompression
───────────────────────────────────────────────────────────── */
fn decompress_once_with_single_stream_cap(
    path: &Path,
    base_dir: Option<&Path>,
    single_stream_cap: u64,
    resources: ResourceLimits,
    fail_on_truncation: bool,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<CompressedContent> {
    if let Some(budget) = budget {
        budget.control.check()?;
    }
    let extension = path.extension().and_then(|ext| ext.to_str()).map(|s| s.to_ascii_lowercase());

    let mut file = safe_open_for_read(path)?;

    if let Some(ext) = extension.as_deref() {
        match ext {
            "asar" => {
                let mmap = unsafe { Mmap::map(&file)? };
                return handle_asar_archive_in_memory(&mmap, path, resources, budget);
            }
            "hwp" => {
                return handle_hwp_archive_in_memory(path, path, resources, budget);
            }
            "msg" => {
                return handle_msg_archive_in_memory(path, path, resources, budget);
            }
            "egg" => {
                // EGG extraction is not implemented here; retain the raw bytes
                // so any plaintext content is still scanned.
                let mut buffer = Vec::new();
                file.read_to_end(&mut buffer)?;
                return Ok(CompressedContent::Raw(buffer));
            }
            "tar" => {
                if let Some(base) = base_dir {
                    return handle_tar_archive_streaming_with_limits(
                        &mut file,
                        path,
                        base,
                        TAR_EXTRACTION_LIMITS,
                        resources,
                        fail_on_truncation,
                        budget,
                    )
                    .map(|(content, _, _)| content);
                } else {
                    let temp = archive_tempdir()?;
                    let (content, _, _) = handle_tar_archive_streaming_with_limits(
                        &mut file,
                        path,
                        temp.path(),
                        TAR_EXTRACTION_LIMITS,
                        resources,
                        fail_on_truncation,
                        budget,
                    )?;
                    return archive_files_to_memory(content);
                }
            }
            _ if is_zip_format(ext) => {
                if let Some(base) = base_dir {
                    return handle_zip_archive_streaming(&mut file, path, base, resources, budget);
                } else {
                    let temp = archive_tempdir()?;
                    let content = handle_zip_archive_streaming(
                        &mut file,
                        path,
                        temp.path(),
                        resources,
                        budget,
                    )?;
                    return archive_files_to_memory(content);
                }
            }
            "gz" | "gzip" | "tgz" => {
                let out_path = make_output_path(path, base_dir, "decomp.tar");
                let mut reader = BufReader::new(safe_open_for_read(path)?);
                let decoder =
                    flate2::bufread::GzDecoder::new(&mut reader as &mut dyn std::io::BufRead);
                return stream_to_file_capped(
                    decoder,
                    &out_path,
                    base_dir.is_none(),
                    single_stream_cap,
                    resources,
                    fail_on_truncation,
                    budget,
                );
            }
            "bz2" | "bzip2" => {
                let out_path = make_output_path(path, base_dir, "decomp.tar");
                let mut reader = BufReader::new(safe_open_for_read(path)?);
                let decoder = DecoderReader::new(&mut reader as &mut dyn Read);
                return stream_to_file_capped(
                    decoder,
                    &out_path,
                    base_dir.is_none(),
                    single_stream_cap,
                    resources,
                    fail_on_truncation,
                    budget,
                );
            }
            "xz" => {
                let out_path = make_output_path(path, base_dir, "decomp.tar");
                let mut reader = BufReader::new(safe_open_for_read(path)?);
                let decoder = XzReader::new(&mut reader as &mut dyn Read, true);
                return stream_to_file_capped(
                    decoder,
                    &out_path,
                    base_dir.is_none(),
                    single_stream_cap,
                    resources,
                    fail_on_truncation,
                    budget,
                );
            }
            "zlib" => {
                let out_path = make_output_path(path, base_dir, "decomp.tar");
                let mut reader = BufReader::new(safe_open_for_read(path)?);
                let decoder =
                    flate2::bufread::ZlibDecoder::new(&mut reader as &mut dyn std::io::BufRead);
                return stream_to_file_capped(
                    decoder,
                    &out_path,
                    base_dir.is_none(),
                    single_stream_cap,
                    resources,
                    fail_on_truncation,
                    budget,
                );
            }
            _ => {}
        }
    }

    // Unknown extension: read the bytes, then content-sniff. A file whose name
    // carries no archive extension may still be a ZIP (e.g. a `tfplan`). The
    // already-read buffer feeds the bounded in-memory extractor directly.
    if let (Some(budget), Some(base)) = (budget, base_dir) {
        let mut header = [0u8; 4];
        let count = file.read(&mut header)?;
        if looks_like_zip(&header[..count]) {
            let mut file = safe_open_for_read(path)?;
            return handle_zip_archive_streaming(&mut file, path, base, resources, Some(budget));
        }
        let file = safe_open_for_read(path)?;
        return Ok(CompressedContent::Raw(budget.read(file, budget.bytes)?));
    }
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)?;

    if looks_like_zip(&buffer) {
        let archive_label = path.display().to_string();
        if buffer.len() <= MAX_INMEM_ZIP_ARCHIVE_BYTES {
            match extract_zip_archive_in_memory_with_limits(&buffer, &archive_label, resources) {
                // Only treat it as an archive if it yielded entries; an empty or
                // unreadable result falls through to scanning the raw bytes.
                Ok(entries) if !entries.is_empty() => {
                    return Ok(CompressedContent::Archive(entries));
                }
                Ok(_) => {}
                Err(e) => {
                    log::debug!(
                        "content-sniffed zip extract failed for {archive_label}: {e:#}; scanning raw bytes"
                    );
                }
            }
        } else if let Some(base) = base_dir {
            // Larger than the in-memory cap: stage the bytes and use the
            // streaming extractor (no total-input cap) instead of dropping to a
            // raw scan of the compressed bytes. Only viable when the caller owns
            // a base dir the extracted files can live in; otherwise fall through
            // to scanning the raw bytes.
            match extract_zip_bytes_via_streaming(&buffer, path, base, resources) {
                Ok(content) => return Ok(content),
                Err(e) => {
                    log::debug!(
                        "content-sniffed streaming zip extract failed for {archive_label}: {e:#}; scanning raw bytes"
                    );
                }
            }
        }
    }

    Ok(CompressedContent::Raw(buffer))
}

// An unowned archive staging directory is dropped on return. Read its members
// before that happens; callers needing disk-backed output can retain a TempDir
// through decompress_file_to_temp_with_limits instead.
fn archive_files_to_memory(content: CompressedContent) -> Result<CompressedContent> {
    match content {
        CompressedContent::ArchiveFiles(entries) => Ok(CompressedContent::Archive(
            entries
                .into_iter()
                .map(|(name, path)| Ok((name, fs::read(path)?)))
                .collect::<Result<_>>()?,
        )),
        other => Ok(other),
    }
}

/* ───────────────────────────────────────────────────────────────
public entry point – keeps peeling layers
───────────────────────────────────────────────────────────── */
pub fn decompress_file_with_limits(
    path: &Path,
    base_dir: Option<&Path>,
    resources: ResourceLimits,
) -> Result<CompressedContent> {
    decompress_file_with_single_stream_cap_and_limits(
        path,
        base_dir,
        MAX_SINGLE_STREAM_DECOMPRESSED_BYTES,
        resources,
    )
}

pub fn decompress_file_with_single_stream_cap_and_limits(
    path: &Path,
    base_dir: Option<&Path>,
    single_stream_cap: u64,
    resources: ResourceLimits,
) -> Result<CompressedContent> {
    decompress_file_with_stream_cap_policy(
        path,
        base_dir,
        single_stream_cap,
        resources,
        false,
        None,
    )
}

/// Expand an archive, failing as soon as a single compressed stream exceeds its cap.
///
/// Unlike the best-effort entry point, this propagates cap exhaustion before a
/// partially decoded TAR can be parsed into an apparently successful subset.
/// Independent per-format extraction limits still apply; `resources.unlimited`
/// disables the stream cap as well.
pub fn decompress_file_with_strict_single_stream_cap_and_limits(
    path: &Path,
    base_dir: Option<&Path>,
    single_stream_cap: u64,
    resources: ResourceLimits,
) -> Result<CompressedContent> {
    decompress_file_with_stream_cap_policy(path, base_dir, single_stream_cap, resources, true, None)
}

/// Result of strict TAR/compressed-TAR extraction with accounting.
#[derive(Debug)]
pub struct StrictTarExtraction {
    /// Fully extracted entries staged on disk inside `base_dir`.
    pub content: CompressedContent,
    /// Total file payload bytes extracted from the TAR archive.
    pub extracted_bytes: u64,
    /// Total TAR entries inspected (including directories and non-file headers).
    pub extracted_entries: usize,
}

/// Strictly extract a TAR or single-stream-compressed TAR archive (e.g. `.tar`,
/// `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`) into `base_dir`.
///
/// Fails immediately on any compressed-stream cap, per-entry size cap, aggregate
/// byte cap, entry-count cap, truncated/corrupt TAR member, or unsafe member path
/// instead of silently truncating. `resources.unlimited` disables byte/entry caps.
pub fn decompress_tar_strict_with_limits(
    path: &Path,
    base_dir: &Path,
    max_total_bytes: u64,
    max_entry_bytes: u64,
    max_entries: usize,
    resources: ResourceLimits,
) -> Result<StrictTarExtraction> {
    let mut current_path: &Path = path;
    let owned_buf: Option<PathBuf>;

    if is_tar_wrapped_compression(current_path) {
        let decompressed = decompress_once_with_single_stream_cap(
            current_path,
            Some(base_dir),
            max_total_bytes,
            resources,
            true,
            None,
        )?;
        match decompressed {
            CompressedContent::RawFile(p) => {
                owned_buf = Some(p);
                current_path = owned_buf.as_ref().unwrap();
            }
            _ => {
                anyhow::bail!(
                    "expected compressed TAR stream for {}, got non-stream archive output",
                    path.display()
                );
            }
        }
    }

    let ext = current_path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase());
    if ext.as_deref() != Some("tar") {
        anyhow::bail!("unsupported TAR archive format for {}", path.display());
    }

    let mut file = safe_open_for_read(current_path)?;
    let limits = TarExtractionLimits { max_entries, max_entry_bytes, max_total_bytes };
    let (content, extracted_bytes, extracted_entries) = handle_tar_archive_streaming_with_limits(
        &mut file,
        current_path,
        base_dir,
        limits,
        resources,
        true,
        None,
    )?;
    Ok(StrictTarExtraction { content, extracted_bytes, extracted_entries })
}

/// Expand with caller budgets enforced during extraction. Counts every inspected
/// entry and bounds decompressed bytes before disk writes or output allocation.
/// The caller owns `base_dir`, so temporary plaintext stays in its chosen storage.
#[derive(Debug)]
pub struct ArchiveExpansion {
    /// Fully decoded entries or a stream within the caller-provided directory.
    pub content: CompressedContent,
    /// Entries inspected. TAR/ZIP count directories too; ASAR counts indexed files
    /// and HWP/MSG count streams. Unsafe TAR/ZIP/ASAR file paths fail strict extraction.
    pub inspected_entries: usize,
}

/// Expand with strict limits and return entry usage for nested root accounting.
pub fn decompress_file_with_budget(
    path: &Path,
    base_dir: &Path,
    max_bytes: u64,
    max_entries: usize,
    control: &ScanControl,
) -> Result<ArchiveExpansion> {
    let budget =
        ArchiveBudget { bytes: max_bytes, entries: max_entries, control, inspected: Cell::new(0) };
    let result = decompress_file_with_stream_cap_policy(
        path,
        Some(base_dir),
        max_bytes,
        ResourceLimits::default(),
        true,
        Some(&budget),
    );
    // IO wrappers may have translated an interruption into an IO error. Keep the
    // public control category consistent at the boundary.
    control.check()?;
    let content = result?;
    let inspected_entries =
        if matches!(content, CompressedContent::Raw(_) | CompressedContent::RawFile(_)) {
            budget.check_entry(0)?;
            budget.inspected.get()
        } else {
            budget.inspected.get()
        };
    Ok(ArchiveExpansion { content, inspected_entries })
}

fn decompress_file_with_stream_cap_policy(
    path: &Path,
    base_dir: Option<&Path>,
    single_stream_cap: u64,
    resources: ResourceLimits,
    fail_on_truncation: bool,
    budget: Option<&ArchiveBudget<'_>>,
) -> Result<CompressedContent> {
    let mut current_path: &Path = path;
    let mut owned_buf: Option<PathBuf>;

    loop {
        let should_extract_tar = is_tar_wrapped_compression(current_path);
        let content = decompress_once_with_single_stream_cap(
            current_path,
            base_dir,
            single_stream_cap,
            resources,
            fail_on_truncation,
            budget,
        )?;

        // If the step produced a single on-disk file that is itself a .tar,
        // recurse on that file.
        if let CompressedContent::RawFile(ref p) = content
            && should_extract_tar
        {
            owned_buf = Some(p.clone()); // own the path
            current_path = owned_buf.as_ref().unwrap();
            continue;
        }
        return Ok(content);
    }
}

fn make_output_path(path: &Path, base: Option<&Path>, extension: &str) -> PathBuf {
    if let Some(b) = base {
        let stem = path.file_stem().unwrap_or_default();
        b.join(stem).with_extension(extension)
    } else {
        std::env::temp_dir().join(format!(
            "kingfisher-{}-{}-{}",
            std::process::id(),
            uuid_v4(),
            extension
        ))
    }
}

/// Expand using an owned temporary directory, removed when its `TempDir` is dropped.
/// Unix directories are created with mode 0700 (subject to the umask); Windows
/// inherits the temporary parent's DACL. Use a protected temporary parent.
pub fn decompress_file_to_temp_with_limits(
    path: &Path,
    resources: ResourceLimits,
) -> Result<(CompressedContent, TempDir)> {
    let temp_dir = archive_tempdir()?;
    let mut content = decompress_file_with_limits(path, Some(temp_dir.path()), resources)?;

    let mut prefix_for_replace = None;
    if let Some(stem) = path.file_stem() {
        let candidate = temp_dir.path().join(stem).with_extension("decomp.tar");
        prefix_for_replace = Some(candidate);
    }

    if let CompressedContent::Archive(ref mut files) = content {
        if let Some(prefix) = &prefix_for_replace {
            let prefix_str = prefix.display().to_string();
            for (name, _) in files.iter_mut() {
                if let Some(rest) = name.strip_prefix(&prefix_str)
                    && let Some((_, suffix)) = rest.split_once('!')
                {
                    *name = format!("{}!{}", path.display(), suffix);
                }
            }
        }
        // MSG members already carry their contents in memory. Keep arbitrary
        // attachment names as logical paths only, including names that are too
        // long or otherwise invalid on the host filesystem.
        if !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("msg")) {
            materialize_in_memory_archive_entries(files, temp_dir.path())?;
        }
    } else if let CompressedContent::ArchiveFiles(ref mut entries) = content
        && let Some(prefix) = &prefix_for_replace
    {
        let prefix_str = prefix.display().to_string();
        for (name, _) in entries.iter_mut() {
            if let Some(rest) = name.strip_prefix(&prefix_str)
                && let Some((_, suffix)) = rest.split_once('!')
            {
                *name = format!("{}!{}", path.display(), suffix);
            }
        }
    }
    Ok((content, temp_dir))
}

/// Expand into the supplied directory or system temporary storage.
/// Without `base`, standalone decoded files use Unix mode 0600 and require
/// caller cleanup. Supplied output directories retain caller-selected permissions.
pub fn decompress_file(path: &Path, base: Option<&Path>) -> Result<CompressedContent> {
    decompress_file_with_limits(path, base, ResourceLimits::default())
}
pub fn decompress_file_with_single_stream_cap(
    path: &Path,
    base: Option<&Path>,
    cap: u64,
) -> Result<CompressedContent> {
    decompress_file_with_single_stream_cap_and_limits(path, base, cap, ResourceLimits::default())
}
pub fn decompress_file_to_temp(path: &Path) -> Result<(CompressedContent, TempDir)> {
    decompress_file_to_temp_with_limits(path, ResourceLimits::default())
}
pub fn extract_zip_archive_in_memory(data: &[u8], label: &str) -> Result<Vec<(String, Vec<u8>)>> {
    extract_zip_archive_in_memory_with_limits(data, label, ResourceLimits::default())
}
#[cfg(test)]
mod tests {
    use std::{
        fs::{self, File},
        io::Write,
        path::Path,
    };

    use flate2::{Compression, write::GzEncoder};
    use tar::Builder;
    use tempfile::tempdir;
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    use super::{
        CompressedContent, decompress_file_to_temp, materialize_in_memory_archive_entries,
    };

    fn decompress_once(path: &Path, base_dir: Option<&Path>) -> anyhow::Result<CompressedContent> {
        super::decompress_once_with_single_stream_cap(
            path,
            base_dir,
            super::MAX_SINGLE_STREAM_DECOMPRESSED_BYTES,
            crate::archive::limits::ResourceLimits::default(),
            false,
            None,
        )
    }

    fn write_tar(path: &Path, entries: &[(&str, &[u8])]) -> anyhow::Result<()> {
        let file = File::create(path)?;
        let mut tar = Builder::new(file);
        for (name, contents) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, name, *contents)?;
        }
        tar.finish()?;
        Ok(())
    }

    #[test]
    fn zip_names_preserve_unicode_and_cp437_across_extraction_paths() -> anyhow::Result<()> {
        for name in ["café.txt", "caf_.txt"] {
            let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
            for member in [name, "later.txt"] {
                zip.start_file(member, SimpleFileOptions::default())?;
                zip.write_all(b"synthetic secret")?;
            }
            let mut bytes = zip.finish()?.into_inner();
            if name.is_ascii() {
                // Use a CP437 é in both filename headers, without changing their length.
                let positions: Vec<_> = bytes
                    .windows(name.len())
                    .enumerate()
                    .filter_map(|(index, window)| (window == name.as_bytes()).then_some(index))
                    .collect();
                assert_eq!(positions.len(), 2);
                for index in positions {
                    bytes[index + 3] = 0x82;
                }
            }
            let control = crate::ScanControl::default();
            let (entries, inspected) = super::extract_zip_archive_in_memory_with_budget(
                &bytes,
                "archive.zip",
                1024,
                10,
                &control,
            )?;
            assert_eq!(inspected, 2);
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0], ("archive.zip!café.txt".into(), b"synthetic secret".to_vec()));
            assert_eq!(entries[1].0, "archive.zip!later.txt");
            let streamed: Vec<_> = super::zip_entries(
                std::io::Cursor::new(&bytes),
                "archive.zip".into(),
                Default::default(),
            )?
            .collect();
            assert_eq!(streamed, entries);

            let input = tempdir()?;
            let path = input.path().join("archive.zip");
            fs::write(&path, bytes)?;
            let output = tempdir()?;
            let CompressedContent::ArchiveFiles(files) = super::handle_zip_archive_streaming(
                &mut File::open(&path)?,
                &path,
                output.path(),
                Default::default(),
                None,
            )?
            else {
                panic!("expected disk-staged ZIP members");
            };
            assert_eq!(files.len(), 2);
            assert!(files[0].0.ends_with("!café.txt"));
            assert_eq!(fs::read(&files[0].1)?, b"synthetic secret");
            assert!(!output.path().join("escape.txt").exists());
        }
        Ok(())
    }

    #[test]
    fn corrupt_zip_members_are_removed_and_strict_errors_propagate() -> anyhow::Result<()> {
        let input = tempdir()?;
        let path = input.path().join("corrupt.zip");
        let cursor = std::io::Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(cursor);
        zip.start_file(
            "config.txt",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )?;
        zip.write_all(b"synthetic secret")?;
        let mut bytes = zip.finish()?.into_inner();
        let offset = bytes
            .windows(b"synthetic secret".len())
            .position(|b| b == b"synthetic secret")
            .unwrap();
        bytes[offset] ^= 1; // Keep the stored CRC unchanged.
        fs::write(&path, bytes)?;
        for strict in [false, true] {
            let output = tempdir()?;
            let control = crate::ScanControl::default();
            let budget = super::ArchiveBudget {
                bytes: 1024,
                entries: 10,
                control: &control,
                inspected: std::cell::Cell::new(0),
            };
            let result = super::handle_zip_archive_streaming(
                &mut File::open(&path)?,
                &path,
                output.path(),
                Default::default(),
                strict.then_some(&budget),
            );
            assert!(!output.path().join("zip-entry-0/config.txt").exists());
            if strict {
                assert!(result.is_err());
            } else {
                let CompressedContent::ArchiveFiles(entries) = result? else {
                    panic!("expected files")
                };
                assert!(entries.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn strict_truncated_tar_removes_partial_member_and_fails() -> anyhow::Result<()> {
        let input = tempdir()?;
        let path = input.path().join("truncated.tar");
        write_tar(&path, &[("config.txt", b"synthetic secret")])?;
        File::options().write(true).open(&path)?.set_len(514)?;
        let output = tempdir()?;
        assert!(
            super::decompress_file_with_budget(&path, output.path(), 1024, 10, &Default::default())
                .is_err()
        );
        assert!(!output.path().join("tar-entry-0/config.txt").exists());
        Ok(())
    }

    #[test]
    fn strict_tar_rejects_corrupt_headers_after_complete_members() -> anyhow::Result<()> {
        let input = tempdir()?;
        let path = input.path().join("corrupt.tar");
        write_tar(&path, &[("first.txt", b"complete"), ("second.txt", b"hidden")])?;
        let mut bytes = fs::read(&path)?;
        // The second header follows the first header and its padded data block.
        bytes[1024] ^= 1; // Deliberately invalidate its checksum.
        fs::write(&path, bytes)?;
        let output = tempdir()?;
        let result =
            super::decompress_file_with_budget(&path, output.path(), 1024, 10, &Default::default());
        assert!(result.is_err(), "strict extraction must not report partial coverage");
        // Preserve the CLI's best-effort recovery of complete members.
        let CompressedContent::ArchiveFiles(entries) = decompress_once(&path, Some(output.path()))?
        else {
            panic!("expected complete members from best-effort extraction");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(fs::read(&entries[0].1)?, b"complete");
        Ok(())
    }

    #[test]
    fn strict_tar_and_zip_reject_unsafe_members_without_partial_coverage() -> anyhow::Result<()> {
        let input = tempdir()?;
        let output = tempdir()?;
        let control = crate::ScanControl::default();
        let tar_path = input.path().join("unsafe.tar");
        let mut tar = Builder::new(File::create(&tar_path)?);
        for name in ["safe.txt", "../outside.txt"] {
            let mut header = tar::Header::new_gnu();
            header.set_size(6);
            header.set_mode(0o600);
            // Bypass the writer's path validation to model an untrusted archive.
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            header.set_cksum();
            tar.append(&header, &b"secret"[..])?;
        }
        tar.finish()?;
        drop(tar);
        let zip_path = input.path().join("unsafe.zip");
        let mut zip = zip::ZipWriter::new(File::create(&zip_path)?);
        for name in ["safe.txt", "../outside.txt"] {
            zip.start_file(name, zip::write::SimpleFileOptions::default())?;
            zip.write_all(b"secret")?;
        }
        zip.finish()?;
        for path in [&tar_path, &zip_path] {
            let error = super::decompress_file_with_budget(path, output.path(), 1024, 10, &control)
                .unwrap_err();
            assert!(error.to_string().contains("unsafe"), "{error:#}");
            let CompressedContent::ArchiveFiles(entries) =
                decompress_once(path, Some(output.path()))?
            else {
                panic!("expected best-effort extraction to preserve the safe member");
            };
            assert_eq!(entries.len(), 1);
            assert_eq!(fs::read(&entries[0].1)?, b"secret");
        }
        let bytes = fs::read(zip_path)?;
        let error = super::extract_zip_archive_in_memory_with_budget(
            &bytes,
            "unsafe.zip",
            1024,
            10,
            &control,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unsafe"), "{error:#}");
        Ok(())
    }

    #[test]
    fn strict_archives_propagate_staging_errors() -> anyhow::Result<()> {
        for format in ["tar", "zip"] {
            for failure in ["directory", "file"] {
                let input = tempdir()?;
                let path = input.path().join(format!("payload.{format}"));
                let entries: &[(&str, &[u8])] =
                    &[("first.txt", b"complete"), ("second.txt", b"hidden")];
                if format == "tar" {
                    write_tar(&path, entries)?;
                } else {
                    let mut zip = ZipWriter::new(File::create(&path)?);
                    for (name, bytes) in entries {
                        zip.start_file(*name, SimpleFileOptions::default())?;
                        zip.write_all(bytes)?;
                    }
                    zip.finish()?;
                }
                let output = tempdir()?;
                let parent = output.path().join(format!("{format}-entry-1"));
                if failure == "directory" {
                    fs::write(&parent, b"not a directory")?;
                } else {
                    fs::create_dir(&parent)?;
                    fs::create_dir(parent.join("second.txt"))?;
                }
                let result = super::decompress_file_with_budget(
                    &path,
                    output.path(),
                    1024,
                    10,
                    &Default::default(),
                );
                assert!(
                    result.is_err(),
                    "strict {format} extraction must propagate {failure} errors"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn archives_without_an_output_directory_return_live_bytes() -> anyhow::Result<()> {
        let input = tempdir()?;
        let tar_path = input.path().join("payload.tar");
        write_tar(&tar_path, &[("config.txt", b"synthetic secret")])?;
        let zip_path = input.path().join("payload.zip");
        let mut zip = zip::ZipWriter::new(File::create(&zip_path)?);
        zip.start_file("config.txt", zip::write::SimpleFileOptions::default())?;
        zip.write_all(b"synthetic secret")?;
        zip.finish()?;
        for path in [&tar_path, &zip_path] {
            let CompressedContent::Archive(entries) = super::decompress_file(path, None)? else {
                panic!("expected in-memory members")
            };
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].1, b"synthetic secret");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owned_archive_staging_excludes_group_and_other_access() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let input = tempdir()?;
        let archive = input.path().join("payload.tar");
        write_tar(&archive, &[("config.txt", b"synthetic credential")])?;
        let (content, staging) = decompress_file_to_temp(&archive)?;
        assert_eq!(staging.path().metadata()?.permissions().mode() & 0o077, 0);
        let CompressedContent::ArchiveFiles(entries) = content else {
            panic!("expected disk-staged TAR members");
        };
        assert_eq!(entries.len(), 1);
        assert!(entries[0].1.starts_with(staging.path()));
        assert_eq!(fs::read(&entries[0].1)?, b"synthetic credential");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owned_stream_output_excludes_group_and_other_access() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let input = tempdir()?;
        let archive = input.path().join("payload.gz");
        let mut writer = GzEncoder::new(File::create(&archive)?, Compression::default());
        writer.write_all(b"synthetic credential")?;
        writer.finish()?;
        let CompressedContent::RawFile(path) = super::decompress_file(&archive, None)? else {
            panic!("expected standalone decoded file");
        };
        assert_eq!(path.metadata()?.permissions().mode() & 0o077, 0);
        assert_eq!(fs::read(&path)?, b"synthetic credential");
        // Standalone RawFile cleanup remains the caller's responsibility.
        fs::remove_file(path)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owned_output_refuses_collisions_and_caller_output_retains_mode() -> anyhow::Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = tempdir()?;
        let path = root.path().join("existing");
        fs::write(&path, b"original")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
        let error = super::safe_create_for_write(&path, true).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        let link = root.path().join("link");
        symlink(&path, &link)?;
        assert!(super::safe_create_for_write(&link, true).is_err());
        assert_eq!(fs::read(&path)?, b"original");
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o640);

        let mut output = super::safe_create_for_write(&path, false)?;
        output.write_all(b"decoded")?;
        drop(output);
        assert_eq!(fs::read(&path)?, b"decoded");
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o640);
        Ok(())
    }

    #[test]
    fn tar_streaming_preserves_duplicate_members() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let archive_path = dir.path().join("payload.tar");
        write_tar(&archive_path, &[("config.txt", b"secret"), ("config.txt", b"clean")])?;
        let extraction_dir = tempdir()?;
        let content = super::handle_tar_archive_streaming(
            &mut File::open(&archive_path)?,
            &archive_path,
            extraction_dir.path(),
            crate::archive::limits::ResourceLimits::default(),
        )?;
        let CompressedContent::ArchiveFiles(entries) = content else {
            panic!("expected extracted TAR members");
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, entries[1].0);
        assert_ne!(entries[0].1, entries[1].1);
        assert_eq!(fs::read(&entries[0].1)?, b"secret");
        assert_eq!(fs::read(&entries[1].1)?, b"clean");
        Ok(())
    }

    #[test]
    fn strict_stream_cap_rejects_partial_tar_before_member_extraction() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let archive_path = dir.path().join("payload.tar.gz");
        let mut tar =
            Builder::new(GzEncoder::new(File::create(&archive_path)?, Compression::default()));
        for (name, bytes) in [("first.txt", b"secret".as_slice()), ("second.txt", &[b'x'; 3000])] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, name, bytes)?;
        }
        tar.into_inner()?.finish()?;
        let extraction_dir = tempdir()?;
        let error = super::decompress_file_with_strict_single_stream_cap_and_limits(
            &archive_path,
            Some(extraction_dir.path()),
            1536,
            crate::archive::limits::ResourceLimits::default(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("max_bytes budget"));
        // Best-effort callers keep their existing ability to recover complete entries.
        let content = super::decompress_file_with_single_stream_cap_and_limits(
            &archive_path,
            Some(extraction_dir.path()),
            1536,
            crate::archive::limits::ResourceLimits::default(),
        )?;
        let CompressedContent::ArchiveFiles(entries) = content else {
            panic!("expected complete entries from the best-effort path");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(fs::read(&entries[0].1)?, b"secret");
        Ok(())
    }

    #[test]
    fn tar_streaming_skips_entries_over_the_per_entry_cap() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let archive_path = dir.path().join("payload.tar");
        write_tar(
            &archive_path,
            &[("small.txt", b"tiny"), ("too-large.txt", b"oversized"), ("after.txt", b"kept")],
        )?;

        let extraction_dir = tempdir()?;
        let mut archive_file = File::open(&archive_path)?;
        let (content, _, _) = super::handle_tar_archive_streaming_with_limits(
            &mut archive_file,
            &archive_path,
            extraction_dir.path(),
            super::TarExtractionLimits { max_entries: 10, max_entry_bytes: 8, max_total_bytes: 16 },
            crate::archive::limits::ResourceLimits::default(),
            false,
            None,
        )?;

        let CompressedContent::ArchiveFiles(entries) = content else {
            panic!("expected TAR entries to be extracted");
        };
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|(logical, _)| logical.ends_with("!small.txt")));
        assert!(entries.iter().any(|(logical, _)| logical.ends_with("!after.txt")));
        assert!(!entries.iter().any(|(logical, _)| logical.ends_with("!too-large.txt")));
        assert!(!extraction_dir.path().join("too-large.txt").exists());

        Ok(())
    }

    #[test]
    fn tar_streaming_stops_at_aggregate_and_entry_count_caps() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let archive_path = dir.path().join("payload.tar");
        write_tar(
            &archive_path,
            &[("first.txt", b"1234"), ("second.txt", b"5678"), ("third.txt", b"9012")],
        )?;

        let aggregate_dir = tempdir()?;
        let mut aggregate_file = File::open(&archive_path)?;
        let (aggregate_content, _, _) = super::handle_tar_archive_streaming_with_limits(
            &mut aggregate_file,
            &archive_path,
            aggregate_dir.path(),
            super::TarExtractionLimits { max_entries: 10, max_entry_bytes: 8, max_total_bytes: 6 },
            crate::archive::limits::ResourceLimits::default(),
            false,
            None,
        )?;
        let CompressedContent::ArchiveFiles(aggregate_entries) = aggregate_content else {
            panic!("expected TAR entries to be extracted");
        };
        assert_eq!(aggregate_entries.len(), 1);
        assert!(aggregate_entries[0].0.ends_with("!first.txt"));

        let count_dir = tempdir()?;
        let mut count_file = File::open(&archive_path)?;
        let (count_content, _, _) = super::handle_tar_archive_streaming_with_limits(
            &mut count_file,
            &archive_path,
            count_dir.path(),
            super::TarExtractionLimits { max_entries: 1, max_entry_bytes: 8, max_total_bytes: 16 },
            crate::archive::limits::ResourceLimits::default(),
            false,
            None,
        )?;
        let CompressedContent::ArchiveFiles(count_entries) = count_content else {
            panic!("expected TAR entries to be extracted");
        };
        assert_eq!(count_entries.len(), 1);
        assert!(count_entries[0].0.ends_with("!first.txt"));

        Ok(())
    }

    /// A ZIP body written under a name with no recognized archive extension
    /// (mirroring a Terraform `tf.plan`) must still be extracted via content
    /// sniffing rather than scanned as opaque bytes.
    #[test]
    fn decompress_sniffs_zip_without_archive_extension() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let plan = dir.path().join("tf.plan");
        let github_pat = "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"; // this is not a real secret

        {
            let f = File::create(&plan)?;
            let mut zip = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zip.start_file("tfstate", opts)?;
            zip.write_all(format!("token={github_pat}\n").as_bytes())?;
            zip.finish()?;
        }

        match decompress_once(&plan, Some(dir.path()))? {
            CompressedContent::Archive(entries) => {
                let found = entries.iter().any(|(logical, bytes)| {
                    logical.ends_with("!tfstate")
                        && std::str::from_utf8(bytes).is_ok_and(|s| s.contains(github_pat))
                });
                assert!(found, "expected tfstate entry with secret, got {entries:?}");
            }
            other => panic!("expected Archive from content-sniffed zip, got {other:?}"),
        }

        Ok(())
    }

    /// A non-ZIP file with an unrecognized extension must be returned verbatim
    /// as raw bytes — content sniffing must not alter non-archive handling.
    #[test]
    fn decompress_leaves_non_zip_unknown_extension_as_raw() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let plan = dir.path().join("notes.plan");
        let body = b"plain text plan, definitely not a zip\n";
        std::fs::write(&plan, body)?;

        match decompress_once(&plan, Some(dir.path()))? {
            CompressedContent::Raw(bytes) => assert_eq!(bytes, body),
            other => panic!("expected Raw for non-zip file, got {other:?}"),
        }

        Ok(())
    }

    /// A valid but empty ZIP begins with a ZIP signature yet extracts to zero
    /// entries; it must fall back to raw bytes rather than being dropped.
    #[test]
    fn decompress_empty_zip_falls_back_to_raw() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let plan = dir.path().join("empty.plan");

        let mut bytes = Vec::new();
        {
            let w = ZipWriter::new(std::io::Cursor::new(&mut bytes));
            w.finish()?;
        }
        std::fs::write(&plan, &bytes)?;

        match decompress_once(&plan, Some(dir.path()))? {
            CompressedContent::Raw(raw) => assert_eq!(raw, bytes),
            other => panic!("expected Raw for empty zip, got {other:?}"),
        }

        Ok(())
    }

    /// The streaming route for large content-sniffed ZIPs (exercised here with a
    /// small ZIP to avoid a >64 MB fixture) must extract entries to disk and
    /// label them `label_path!entry`, matching the in-memory branch.
    #[test]
    fn streaming_zip_bytes_extracts_and_labels_by_path() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let github_pat = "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"; // this is not a real secret

        let mut bytes = Vec::new();
        {
            let mut zip = ZipWriter::new(std::io::Cursor::new(&mut bytes));
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zip.start_file("tfstate", opts)?;
            zip.write_all(format!("token={github_pat}\n").as_bytes())?;
            zip.finish()?;
        }

        // The label path is logical only; it need not exist on disk.
        let label = Path::new("tf.plan");
        match super::extract_zip_bytes_via_streaming(
            &bytes,
            label,
            dir.path(),
            crate::archive::limits::ResourceLimits::default(),
        )? {
            CompressedContent::ArchiveFiles(entries) => {
                let (_, on_disk) = entries
                    .iter()
                    .find(|(logical, _)| logical == "tf.plan!tfstate")
                    .expect("expected tf.plan!tfstate entry");
                let txt = std::fs::read_to_string(on_disk)?;
                assert!(txt.contains(github_pat));
            }
            other => panic!("expected ArchiveFiles from streaming extract, got {other:?}"),
        }

        Ok(())
    }

    /// 1) Fully unpack:
    ///    - 1st decompress `.gz` -- get a `.tar` file
    ///
    ///    - 2nd decompress that `.tar` -- get ArchiveFiles
    #[test]
    fn smoke_decompress_tar_gz_archive() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let tar_gz = dir.path().join("payload.tar.gz");
        let github_pat = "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"; // this is not a real secret

        // build payload.tar.gz containing secret.txt
        {
            let f = File::create(&tar_gz)?;
            let gz = GzEncoder::new(f, Compression::default());
            let mut tar = Builder::new(gz);

            let data = format!("token={github_pat}\n");
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "secret.txt", data.as_bytes())?;

            // finish archive + gzip stream
            tar.into_inner()?.finish()?;
        }

        // 1) peel off .gz -- RawFile(tar_path)
        let tmp = tempdir()?;
        let layer1 = decompress_once(&tar_gz, Some(tmp.path()))?;
        let tar_path = match layer1 {
            CompressedContent::RawFile(p) => p,
            other => panic!("expected RawFile on first pass, got {:?}", other),
        };

        // 2) unpack the .tar -- ArchiveFiles
        let content = decompress_once(&tar_path, Some(tmp.path()))?;
        if let CompressedContent::ArchiveFiles(files) = content {
            // find secret.txt
            let mut found = false;
            for (logical, path) in files {
                if logical.ends_with("!secret.txt") {
                    let txt = std::fs::read_to_string(&path)?;
                    assert!(txt.contains(github_pat));
                    found = true;
                }
            }
            assert!(found, "did not find secret.txt in ArchiveFiles");
        } else {
            panic!("expected ArchiveFiles on second pass, got {:?}", content);
        }

        Ok(())
    }

    #[test]
    fn smoke_decompress_tgz_archive() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let tgz = dir.path().join("payload.tgz");
        let github_pat = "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"; // this is not a real secret

        {
            let f = File::create(&tgz)?;
            let gz = GzEncoder::new(f, Compression::default());
            let mut tar = Builder::new(gz);

            let data = format!("token={github_pat}\n");
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "secret.txt", data.as_bytes())?;

            tar.into_inner()?.finish()?;
        }

        let (content, _tmp) = decompress_file_to_temp(&tgz)?;
        if let CompressedContent::ArchiveFiles(files) = content {
            let mut found = false;
            for (logical, path) in files {
                if logical.ends_with("payload.tgz!secret.txt") {
                    let txt = std::fs::read_to_string(&path)?;
                    assert!(txt.contains(github_pat));
                    found = true;
                }
            }
            assert!(found, "did not find secret.txt in tgz ArchiveFiles");
        } else {
            panic!("expected ArchiveFiles for tgz archive, got {:?}", content);
        }

        Ok(())
    }

    #[test]
    fn smoke_decompress_truncated_tgz_archive_keeps_partial_entries() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let tgz = dir.path().join("payload.tgz");
        let github_pat = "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"; // this is not a real secret

        {
            let f = File::create(&tgz)?;
            let gz = GzEncoder::new(f, Compression::default());
            let mut tar = Builder::new(gz);

            let first = format!("token={github_pat}\n");
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(first.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "first.txt", first.as_bytes())?;

            let second = vec![b'B'; 4096];
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(second.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "second.txt", second.as_slice())?;

            tar.into_inner()?.finish()?;
        }

        let tmp = tempdir()?;
        let content = super::decompress_file_with_single_stream_cap(&tgz, Some(tmp.path()), 1536)?;
        if let CompressedContent::ArchiveFiles(files) = content {
            let mut found = false;
            for (logical, path) in files {
                if logical.ends_with("!first.txt") {
                    let txt = std::fs::read_to_string(&path)?;
                    assert!(txt.contains(github_pat));
                    found = true;
                }
            }
            assert!(found, "did not recover first.txt from truncated archive");
        } else {
            panic!("expected ArchiveFiles for truncated tgz, got {:?}", content);
        }

        Ok(())
    }

    #[test]
    fn smoke_decompress_truncated_tgz_archive_falls_back_to_raw_when_no_entry_completes()
    -> anyhow::Result<()> {
        let dir = tempdir()?;
        let tgz = dir.path().join("payload.tgz");

        {
            let f = File::create(&tgz)?;
            let gz = GzEncoder::new(f, Compression::default());
            let mut tar = Builder::new(gz);

            let first = vec![b'A'; 2048];
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(first.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "secret.txt", first.as_slice())?;

            tar.into_inner()?.finish()?;
        }

        let tmp = tempdir()?;
        let content = super::decompress_file_with_single_stream_cap(&tgz, Some(tmp.path()), 600)?;
        match content {
            CompressedContent::RawFile(path) => {
                let data = std::fs::read(&path)?;
                let as_str = String::from_utf8_lossy(&data);
                assert!(
                    as_str.contains("secret.txt") || data.windows(5).any(|w| w == b"ustar"),
                    "raw fallback should preserve tar bytes"
                );
            }
            other => panic!("expected RawFile for heavily truncated tgz, got {:?}", other),
        }

        Ok(())
    }

    /// 2) No-extract flag: just peel the `.gz` layer into a standalone temporary file, and verify
    ///    you get back a RawFile, whose contents are the tar archive itself.
    #[test]
    fn smoke_decompress_without_extract_archives() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let tar_gz = dir.path().join("payload.tar.gz");
        let github_pat = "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";

        // ── build payload.tar.gz containing secret.txt ──────────────────────────────
        {
            let f = File::create(&tar_gz)?;
            let gz = GzEncoder::new(f, Compression::default());
            let mut tar = Builder::new(gz);

            let data = format!("token={github_pat}\n");
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "secret.txt", data.as_bytes())?;

            // finish archive + gzip stream
            tar.into_inner()?.finish()?;
        }

        // peel only the .gz -- get a RawFile, but do NOT unpack tar
        let content = decompress_once(&tar_gz, None)?;
        match content {
            CompressedContent::RawFile(path) => {
                // ensure the file exists and contains the tar header or our secret name
                let data = std::fs::read(&path)?;
                let as_str = String::from_utf8_lossy(&data);
                assert!(
                    as_str.contains("secret.txt") || data.windows(5).any(|w| w == b"ustar"),
                    "raw file isn’t a tar archive"
                );
            }
            other => panic!("expected RawFile, got {:?}", other),
        }

        Ok(())
    }

    #[test]
    fn smoke_decompress_zip_archive() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let zip_path = dir.path().join("payload.zip");
        let github_pat = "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"; // this is not a real secret

        {
            let file = File::create(&zip_path)?;
            let mut zip = ZipWriter::new(file);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);

            zip.start_file("nested/secret.txt", options)?;
            zip.write_all(format!("token={github_pat}\n").as_bytes())?;
            zip.finish()?;
        }

        let tmp = tempdir()?;
        let content = decompress_once(&zip_path, Some(tmp.path()))?;
        if let CompressedContent::ArchiveFiles(files) = content {
            let mut found = false;
            for (logical, path) in files {
                if logical.ends_with("!nested/secret.txt") {
                    let txt = std::fs::read_to_string(&path)?;
                    assert!(txt.contains(github_pat));
                    found = true;
                }
            }
            assert!(found, "did not find nested/secret.txt in ArchiveFiles");
        } else {
            panic!("expected ArchiveFiles for zip archive, got {:?}", content);
        }

        Ok(())
    }

    #[test]
    fn materialize_in_memory_archive_entries_skips_unsafe_paths() -> anyhow::Result<()> {
        let sandbox = tempdir()?;
        let extract_root = sandbox.path().join("extract");
        std::fs::create_dir(&extract_root)?;

        let outside_parent = sandbox.path().join("outside-parent.txt");
        let outside_absolute = sandbox.path().join("outside-absolute.txt");
        let entries = vec![
            ("archive.asar!nested/safe.txt".to_string(), b"safe".to_vec()),
            ("archive.asar!../outside-parent.txt".to_string(), b"bad".to_vec()),
            (format!("archive.asar!{}", outside_absolute.display()), b"bad".to_vec()),
        ];

        materialize_in_memory_archive_entries(&entries, &extract_root)?;

        assert_eq!(std::fs::read(extract_root.join("nested/safe.txt"))?, b"safe");
        assert!(!outside_parent.exists());
        assert!(!outside_absolute.exists());
        Ok(())
    }

    /// ASAR stores a JSON string in a Chromium Pickle, followed by uncompressed
    /// file bytes. Keep fixtures independent of the reader and any archive writer.
    fn asar_fixture(header: serde_json::Value, payload: &[u8]) -> Vec<u8> {
        let json = serde_json::to_vec(&header).unwrap();
        let aligned = (json.len() + 3) & !3;
        let mut archive = Vec::new();
        for word in [4, (aligned + 8) as u32, (aligned + 4) as u32, json.len() as u32] {
            archive.extend_from_slice(&word.to_le_bytes());
        }
        archive.extend_from_slice(&json);
        archive.resize(16 + aligned, 0);
        archive.extend_from_slice(payload);
        archive
    }

    fn asar_entries(
        archive: &[u8],
        budget: Option<&super::ArchiveBudget<'_>>,
    ) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
        let CompressedContent::Archive(entries) = super::handle_asar_archive_in_memory(
            archive,
            Path::new("fixture.asar"),
            super::ResourceLimits::default(),
            budget,
        )?
        else {
            anyhow::bail!("expected in-memory ASAR members");
        };
        Ok(entries)
    }

    #[test]
    fn asar_overlapping_offsets_obey_aggregate_cap_and_user_budget() -> anyhow::Result<()> {
        // Three aliases of only four payload bytes must be charged three times.
        let archive = asar_fixture(
            serde_json::json!({"files": {
                "a": {"size": 4, "offset": "0"},
                "b": {"size": 4, "offset": "0"},
                "c": {"size": 4, "offset": "0"}
            }}),
            b"data",
        );
        let expand = |resources, budget: Option<&super::ArchiveBudget<'_>>| {
            super::handle_asar_archive_with_total_cap(
                &archive,
                Path::new("fixture.asar"),
                resources,
                budget,
                6,
            )
        };
        // Best effort keeps whole members only: "b" and "c" do not fit in the
        // remaining two bytes and are skipped, never sliced.
        let CompressedContent::Archive(entries) = expand(super::ResourceLimits::default(), None)?
        else {
            panic!("expected ASAR members");
        };
        assert_eq!(entries, vec![("fixture.asar!a".to_string(), b"data".to_vec())]);
        // --no-limits disables resource caps, not format validation: aliases are
        // still charged against the archive size.
        let CompressedContent::Archive(unlimited) =
            expand(super::ResourceLimits { unlimited: true }, None)?
        else {
            panic!("expected ASAR members");
        };
        assert_eq!(unlimited, entries);
        let control = crate::ScanControl::default();
        for bytes in [3, 6, 12, u64::MAX] {
            let budget = super::ArchiveBudget {
                bytes,
                entries: 3,
                control: &control,
                inspected: std::cell::Cell::new(0),
            };
            // Strict extraction rejects any overlap, whatever the byte budget.
            for resources in
                [super::ResourceLimits::default(), super::ResourceLimits { unlimited: true }]
            {
                let error = expand(resources, Some(&budget)).unwrap_err();
                assert!(
                    error.to_string().contains("overlapping member offsets"),
                    "{bytes}: {error:#}"
                );
            }
        }
        // Through the real entry point the cap is the 4-byte payload, not the
        // archive (which also holds the JSON index).
        assert_eq!(asar_entries(&archive, None)?, entries);
        let budget = super::ArchiveBudget {
            bytes: 12,
            entries: 3,
            control: &control,
            inspected: std::cell::Cell::new(0),
        };
        let error = asar_entries(&archive, Some(&budget)).unwrap_err();
        assert!(error.to_string().contains("overlapping member offsets"), "{error:#}");
        Ok(())
    }

    #[test]
    fn asar_partial_overlap_is_detected_and_adjacent_members_are_not() -> anyhow::Result<()> {
        let control = crate::ScanControl::default();
        let budget = || super::ArchiveBudget {
            bytes: u64::MAX,
            entries: 8,
            control: &control,
            inspected: std::cell::Cell::new(0),
        };
        let overlapping = asar_fixture(
            serde_json::json!({"files": {
                "a": {"size": 4, "offset": "0"},
                "b": {"size": 4, "offset": "3"},
                "empty": {"size": 0, "offset": "0"}
            }}),
            b"abcdefgh",
        );
        assert!(asar_entries(&overlapping, Some(&budget())).is_err());
        let adjacent = asar_fixture(
            serde_json::json!({"files": {
                "a": {"size": 4, "offset": "0"},
                "b": {"size": 4, "offset": "4"},
                "empty": {"size": 0, "offset": "4"}
            }}),
            b"abcdefgh",
        );
        assert_eq!(asar_entries(&adjacent, Some(&budget()))?.len(), 3);
        Ok(())
    }

    #[test]
    fn asar_byte_cap_is_the_archive_size_not_a_fixed_total() -> anyhow::Result<()> {
        // Non-overlapping members always fit within the archive, so a well-formed
        // archive is extracted completely, in default and strict modes alike.
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let files: serde_json::Map<String, serde_json::Value> = (0..4)
            .map(|i| {
                (
                    format!("part-{i}"),
                    serde_json::json!({"size": 1024, "offset": (i * 1024).to_string()}),
                )
            })
            .collect();
        let archive = asar_fixture(serde_json::json!({"files": files}), &payload);
        let entries = asar_entries(&archive, None)?;
        assert_eq!(entries.iter().map(|(_, bytes)| bytes.len()).sum::<usize>(), payload.len());
        let control = crate::ScanControl::default();
        let budget = super::ArchiveBudget {
            bytes: payload.len() as u64,
            entries: 4,
            control: &control,
            inspected: std::cell::Cell::new(0),
        };
        assert_eq!(asar_entries(&archive, Some(&budget))?, entries);

        // Aliasing the whole payload eight times is charged against the archive
        // size: default mode stops there, and strict mode reports the overlap.
        let files: serde_json::Map<String, serde_json::Value> = (0..8)
            .map(|i| (format!("alias-{i}"), serde_json::json!({"size": 4096, "offset": "0"})))
            .collect();
        let archive = asar_fixture(serde_json::json!({"files": files}), &payload);
        assert!(8 * payload.len() > archive.len());
        let entries = asar_entries(&archive, None)?;
        assert_eq!(entries.len(), 1, "only one whole alias fits in the payload");
        assert_eq!(entries.iter().map(|(_, bytes)| bytes.len()).sum::<usize>(), payload.len());
        let budget = super::ArchiveBudget {
            bytes: u64::MAX,
            entries: 8,
            control: &control,
            inspected: std::cell::Cell::new(0),
        };
        let error = asar_entries(&archive, Some(&budget)).unwrap_err();
        assert!(error.to_string().contains("overlapping member offsets"), "{error:#}");
        Ok(())
    }

    #[test]
    fn asar_guards_headers_and_index_before_materializing_values() {
        // Reject the declared oversized header before even slicing or parsing it.
        let mut archive = asar_fixture(serde_json::json!({"files": {}}), b"");
        archive[4..8]
            .copy_from_slice(&((super::super::asar::MAX_HEADER_BYTES + 1) as u32).to_le_bytes());
        let error = asar_entries(&archive, None).unwrap_err();
        assert!(error.to_string().contains("header byte cap"));

        let archive = asar_fixture(
            serde_json::json!({"files": {
                "a": {"size": 0, "offset": "0"},
                "b": {"size": 0, "offset": "0"}
            }}),
            b"",
        );
        let error =
            super::super::asar::files(&archive, None, Some(1), None, None, None).unwrap_err();
        assert!(format!("{error:#}").contains("max_entries budget"));
        let error =
            super::super::asar::files(&archive, None, None, None, Some(1), None).unwrap_err();
        assert!(format!("{error:#}").contains("index entry cap"));
        assert_eq!(
            super::super::asar::files(&archive, None, Some(2), None, Some(2), None).unwrap().len(),
            2
        );
        let header_size = archive.len() - 8;
        assert!(
            super::super::asar::files(&archive, None, None, Some(header_size), None, None).is_ok()
        );
        assert!(
            super::super::asar::files(&archive, None, None, Some(header_size - 1), None, None)
                .is_err()
        );
        // Malform the second member. A Value-first implementation would report
        // JSON syntax, whereas the streaming guard must stop at its name first.
        let mut malformed = archive.clone();
        let second = malformed.windows(4).position(|bytes| bytes == b"\"b\":").unwrap() + 4;
        malformed[second] = b'?';
        let error =
            super::super::asar::files(&malformed, None, None, None, Some(1), None).unwrap_err();
        assert!(format!("{error:#}").contains("index entry cap"));
        let mut malformed = archive.clone();
        let second_size =
            malformed.windows(7).rposition(|bytes| bytes == b"\"size\":").unwrap() + 7;
        malformed[second_size] = b'?';
        let error =
            super::super::asar::files(&malformed, None, Some(1), None, None, None).unwrap_err();
        assert!(format!("{error:#}").contains("max_entries budget"));

        // Empty directories and links consume index memory even though they are
        // not file entries and do not consume strict output/entry budgets.
        let archive = asar_fixture(
            serde_json::json!({"files": {
                "a": {"files": {}}, "b": {"link": "a"}
            }}),
            b"",
        );
        assert!(super::super::asar::files(&archive, None, Some(0), None, Some(1), None).is_err());
        assert!(
            super::super::asar::files(&archive, None, Some(0), None, Some(2), None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn asar_index_path_cap_counts_repeated_directory_prefixes() {
        let prefix = "x".repeat(256);
        let archive = asar_fixture(
            serde_json::json!({"files": {(prefix.clone()): {"files": {
                "a": {"size": 0, "offset": "0"},
                "b": {"size": 0, "offset": "0"}
            }}}}),
            b"",
        );
        // The compact header contains the prefix once, but the index retains it
        // once for the directory and again for each empty child file.
        let path_bytes = prefix.len() + 2 * (prefix.len() + 2);
        let index = |cap| super::super::asar::files(&archive, None, Some(2), None, Some(3), cap);
        assert_eq!(index(Some(path_bytes)).unwrap().len(), 2);
        let error = index(Some(path_bytes - 1)).unwrap_err();
        assert!(error.to_string().contains("index path byte cap"));
        assert_eq!(
            index(super::ResourceLimits { unlimited: true }.limit(path_bytes - 1)).unwrap().len(),
            2
        );
        assert_eq!(asar_entries(&archive, None).unwrap().len(), 2);
    }

    #[test]
    fn asar_index_path_cap_counts_directories_before_empty_files() {
        let prefix = "x".repeat(256);
        let archive = asar_fixture(
            serde_json::json!({"files": {(prefix.clone()): {"files": {
                "nested": {"files": {"empty": {"size": 0, "offset": "0"}}}
            }}}}),
            b"",
        );
        let nested_bytes = prefix.len() + 1 + "nested".len();
        let file_bytes = nested_bytes + 1 + "empty".len();
        let path_bytes = prefix.len() + nested_bytes + file_bytes;
        let index = |cap| super::super::asar::files(&archive, None, Some(1), None, Some(3), cap);
        // Even a one-entry, zero-payload archive can amplify long prefixes on the
        // directory stack. A file-only charge would wrongly accept this cap.
        let error = index(Some(file_bytes)).unwrap_err();
        assert!(error.to_string().contains("index path byte cap"));
        let files = index(Some(path_bytes)).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files.iter().all(|(_, bytes)| bytes.is_empty()));
    }

    #[test]
    fn asar_default_index_cap_rejects_wide_empty_indexes() {
        let files: serde_json::Map<String, serde_json::Value> = (0
            ..=super::super::asar::MAX_INDEX_ENTRIES)
            .map(|i| (format!("empty-{i}"), serde_json::json!({"files": {}})))
            .collect();
        let archive = asar_fixture(serde_json::json!({"files": files}), b"");
        let error = asar_entries(&archive, None).unwrap_err();
        assert!(format!("{error:#}").contains("index entry cap"));
        let content = super::handle_asar_archive_in_memory(
            &archive,
            Path::new("fixture.asar"),
            super::ResourceLimits { unlimited: true },
            None,
        )
        .unwrap();
        assert!(matches!(content, CompressedContent::Archive(entries) if entries.is_empty()));
    }

    #[test]
    fn asar_reads_fixed_electron_pickle_with_integrity_metadata() -> anyhow::Result<()> {
        // Independently framed standard ASAR bytes, not an asar_fixture roundtrip:
        // size Pickle = 4, header Pickle = 520, JSON = 509 bytes + 3 padding bytes.
        // The SHA256 metadata describes "abc"; Kingfisher reads bytes, not hashes.
        let archive = [
            b"\x04\x00\x00\x00\x08\x02\x00\x00\x04\x02\x00\x00\xfd\x01\x00\x00".as_slice(),
            concat!(
                r#"{"files":{"z.txt":{"size":1,"offset":"0"},"nested":{"files":{"données.js":{"size":3,"#,
                r#""offset":"1","executable":true,"integrity":{"algorithm":"SHA256","hash":"#,
                r#""ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","blockSize":4194304,"blocks":["#,
                r#""ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"]}},"empty.txt":{"size":0,"offset":"4"}}},"#,
                r#""native":{"unpacked":true,"files":{"external.node":{"size":4096,"unpacked":true}}},"#,
                r#""alias":{"link":"nested/données.js"},"empty-dir":{"files":{}}}}"#,
            )
            .as_bytes(),
            b"\0\0\0zabc".as_slice(),
        ]
        .concat();
        assert_eq!(archive.len(), 532);
        // Index order, payload order and member order are deliberately different.
        assert_eq!(
            asar_entries(&archive, None)?,
            vec![
                ("fixture.asar!native/external.node".to_string(), Vec::new()),
                ("fixture.asar!nested/données.js".to_string(), b"abc".to_vec()),
                ("fixture.asar!nested/empty.txt".to_string(), Vec::new()),
                ("fixture.asar!z.txt".to_string(), b"z".to_vec()),
            ]
        );
        Ok(())
    }

    #[test]
    fn asar_index_keeps_only_scan_fields_with_value_semantics() -> anyhow::Result<()> {
        // Large or oddly typed metadata is skipped rather than materialized.
        let archive = asar_fixture(
            serde_json::json!({"files": {
                "a.txt": {"size": 2, "offset": "0", "x": [{}],
                          "integrity": {"blocks": vec![0u8; 50_000]}}
            }}),
            b"ok",
        );
        assert_eq!(
            asar_entries(&archive, None)?,
            vec![("fixture.asar!a.txt".into(), b"ok".to_vec())]
        );

        // Duplicate keys keep serde_json::Value semantics: the last value wins.
        // Frame raw JSON here because serde_json::Value would fold duplicates.
        let raw = concat!(
            r#"{"files":{"c.txt":{"size":1,"offset":"0","size":2},"#,
            r#""c.txt":{"size":1,"offset":"1"}}}"#
        );
        let aligned = (raw.len() + 3) & !3;
        let mut archive = Vec::new();
        for word in [4, (aligned + 8) as u32, (aligned + 4) as u32, raw.len() as u32] {
            archive.extend_from_slice(&word.to_le_bytes());
        }
        archive.extend_from_slice(raw.as_bytes());
        archive.resize(16 + aligned, 0);
        archive.extend_from_slice(b"ok");
        assert_eq!(
            asar_entries(&archive, None)?,
            vec![("fixture.asar!c.txt".into(), b"k".to_vec())]
        );

        // A non-integer size is neither a file nor a link, so the index is invalid.
        let invalid = asar_fixture(
            serde_json::json!({"files": {"b.txt": {"size": "1", "offset": "0"}}}),
            b"ok",
        );
        assert!(asar_entries(&invalid, None).is_err());
        Ok(())
    }

    #[test]
    fn asar_never_reads_adjacent_unpacked_files_or_follows_links() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("fixture.asar");
        let unpacked = path.with_extension("asar.unpacked");
        std::fs::create_dir(&unpacked)?;
        for name in ["unpacked.txt", "legacy-unpacked.txt", "packed.txt"] {
            std::fs::write(unpacked.join(name), b"external credential bytes")?;
        }
        let archive = asar_fixture(
            serde_json::json!({"files": {
                // Offset takes precedence over unpacked, matching asar 0.3.0.
                "packed.txt": {"size": 6, "offset": "0", "unpacked": true},
                "unpacked.txt": {"size": 25, "unpacked": true},
                "legacy-unpacked.txt": {"size": 25, "unpacked": false},
                "alias.txt": {"link": "packed.txt"},
                "external-link.txt": {"link": "../outside.txt"}
            }}),
            b"packed",
        );
        std::fs::write(&path, archive)?;
        let (CompressedContent::Archive(entries), _tmp) = decompress_file_to_temp(&path)? else {
            anyhow::bail!("expected in-memory ASAR members");
        };
        let members: std::collections::BTreeMap<_, _> = entries
            .into_iter()
            .map(|(name, bytes)| (name.rsplit_once('!').unwrap().1.to_string(), bytes))
            .collect();
        assert_eq!(members.len(), 3);
        assert_eq!(members["packed.txt"], b"packed");
        assert!(members["unpacked.txt"].is_empty());
        assert!(members["legacy-unpacked.txt"].is_empty());
        Ok(())
    }

    #[test]
    fn asar_rejects_absolute_unc_and_backslash_parent_members() -> anyhow::Result<()> {
        for name in [
            "/absolute/secret.txt",
            r"\rooted\secret.txt",
            "//server/share/secret.txt",
            r"\\server\share\secret.txt",
            r"\\?\C:\secret.txt",
            "../escape.txt",
            r"..\escape.txt",
            r"safe\..\escape.txt",
        ] {
            let archive = asar_fixture(
                serde_json::json!({"files": {
                    "safe.txt": {"size": 4, "offset": "0"},
                    (name): {"size": 3, "offset": "4"}
                }}),
                b"safebad",
            );
            assert_eq!(
                asar_entries(&archive, None)?,
                vec![("fixture.asar!safe.txt".to_string(), b"safe".to_vec())],
                "best-effort extraction accepted {name:?}"
            );
            let control = crate::ScanControl::default();
            let budget = super::ArchiveBudget {
                bytes: 7,
                entries: 2,
                control: &control,
                inspected: std::cell::Cell::new(0),
            };
            let error = asar_entries(&archive, Some(&budget)).unwrap_err();
            assert!(error.to_string().contains("unsafe ASAR"), "{name:?}: {error:#}");
        }
        Ok(())
    }

    #[test]
    fn asar_drive_prefixes_keep_native_platform_safety_semantics() -> anyhow::Result<()> {
        for name in [r"C:\secret.txt", "C:/secret.txt", "C:secret.txt"] {
            let archive = asar_fixture(
                serde_json::json!({"files": {(name): {"size": 1, "offset": "0"}}}),
                b"x",
            );
            let control = crate::ScanControl::default();
            let budget = super::ArchiveBudget {
                bytes: 1,
                entries: 1,
                control: &control,
                inspected: std::cell::Cell::new(0),
            };
            // Windows drive prefixes must never escape the extraction root.
            // On Unix, a colon is a literal relative filename, as in the old reader.
            if cfg!(windows) {
                assert!(asar_entries(&archive, None)?.is_empty(), "{name:?}");
                assert!(asar_entries(&archive, Some(&budget)).is_err(), "{name:?}");
            } else {
                let expected =
                    vec![(format!("fixture.asar!{}", name.replace('\\', "/")), vec![b'x'])];
                assert_eq!(asar_entries(&archive, None)?, expected);
                assert_eq!(asar_entries(&archive, Some(&budget))?, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn asar_zero_budgets_count_only_file_members_and_actual_bytes() -> anyhow::Result<()> {
        let control = crate::ScanControl::default();
        for (header, entries, succeeds, count) in [
            (serde_json::json!({"files": {}}), 0, true, 0),
            (
                serde_json::json!({"files": {"dir": {"files": {}}, "alias": {"link": "missing"}}}),
                0,
                true,
                0,
            ),
            (serde_json::json!({"files": {"empty": {"size": 0, "offset": "0"}}}), 1, true, 1),
            (serde_json::json!({"files": {"empty": {"size": 0, "offset": "0"}}}), 0, false, 0),
            (
                serde_json::json!({"files": {"external": {"size": 1024, "unpacked": true}}}),
                1,
                true,
                1,
            ),
        ] {
            let archive = asar_fixture(header, b"");
            let budget = super::ArchiveBudget {
                bytes: 0,
                entries,
                control: &control,
                inspected: std::cell::Cell::new(0),
            };
            let result = asar_entries(&archive, Some(&budget));
            assert_eq!(result.is_ok(), succeeds, "{result:?}");
            if let Ok(members) = result {
                assert_eq!(members.len(), count);
                assert!(members.iter().all(|(_, bytes)| bytes.is_empty()));
                assert_eq!(budget.inspected.get(), count);
            }
        }
        Ok(())
    }

    #[test]
    fn asar_rejects_malformed_member_shapes_and_locations() {
        for header in [
            serde_json::json!(null),
            serde_json::json!({"files": []}),
            serde_json::json!({"files": {"bad": {}}}),
            serde_json::json!({"files": {"bad": {"size": -1, "offset": "0"}}}),
            serde_json::json!({"files": {"bad": {"size": "1", "offset": "0"}}}),
            serde_json::json!({"files": {"bad": {"size": 1, "offset": 0}}}),
            serde_json::json!({"files": {"bad": {"size": 1, "offset": "-1"}}}),
            serde_json::json!({"files": {"bad": {"size": 1, "offset": "18446744073709551616"}}}),
            serde_json::json!({"files": {"bad": {"size": 1, "unpacked": "true"}}}),
        ] {
            assert!(asar_entries(&asar_fixture(header, b"x"), None).is_err());
        }
        let mut invalid_json = asar_fixture(serde_json::json!({"files": {}}), b"");
        invalid_json[16] = b'[';
        assert!(asar_entries(&invalid_json, None).is_err());
    }

    #[test]
    fn asar_cancellation_interrupts_wide_index_traversal_without_partial_members() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let files: serde_json::Map<_, _> = (0..1024)
            .map(|index| {
                (format!("member-{index:04}"), serde_json::json!({"size": 1, "offset": "0"}))
            })
            .collect();
        let archive = asar_fixture(serde_json::json!({"files": files}), b"x");
        let token = crate::CancellationToken::default();
        let cancel = token.clone();
        let checks = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&checks);
        let control = crate::ScanControl::default()
            .with_cancellation(token.clone())
            .with_check_observer(move |location| {
                if Path::new(location.file()).file_name() == Some(std::ffi::OsStr::new("asar.rs"))
                    && observed.fetch_add(1, Ordering::Relaxed) + 1 == 12
                {
                    cancel.cancel();
                }
                Ok(())
            });
        let budget = super::ArchiveBudget {
            bytes: 1024,
            entries: 1024,
            control: &control,
            inspected: std::cell::Cell::new(0),
        };
        let error = asar_entries(&archive, Some(&budget)).unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::ScanAborted>(),
            Some(&crate::ScanAborted::Cancelled)
        );
        assert!(token.is_cancelled());
        assert_eq!(checks.load(Ordering::Relaxed), 12);
        // Cancellation occurred in the index walk, before member-copy iteration.
        assert_eq!(budget.inspected.get(), 0);
    }

    #[test]
    fn asar_preserves_nested_empty_unpacked_and_link_behavior() -> anyhow::Result<()> {
        let archive = asar_fixture(
            serde_json::json!({"files": {
                "nested": {"files": {
                    "secret.txt": {"size": 6, "offset": "2", "executable": true},
                    "empty.txt": {"size": 0, "offset": "8"},
                    "données.txt": {"size": 2, "offset": "0"}
                }},
                "back\\slash.txt": {"size": 2, "offset": "8"},
                "external.txt": {"size": 100, "unpacked": true},
                "alias.txt": {"link": "nested/secret.txt", "files": null},
                "empty-dir": {"files": {}}
            }}),
            b"xxsecretyy",
        );
        let CompressedContent::Archive(entries) = super::handle_asar_archive_in_memory(
            &archive,
            Path::new("fixture.asar"),
            super::ResourceLimits::default(),
            None,
        )?
        else {
            panic!("expected in-memory ASAR members");
        };
        let entries: std::collections::BTreeMap<_, _> = entries.into_iter().collect();
        assert_eq!(entries.len(), 5);
        assert_eq!(entries["fixture.asar!nested/secret.txt"], b"secret");
        assert_eq!(entries["fixture.asar!nested/données.txt"], b"xx");
        assert_eq!(entries["fixture.asar!back/slash.txt"], b"yy");
        assert!(entries["fixture.asar!nested/empty.txt"].is_empty());
        // Unpacked files remain empty: extraction must never read adjacent files
        // or follow links outside the supplied archive bytes.
        assert!(entries["fixture.asar!external.txt"].is_empty());
        assert!(!entries.contains_key("fixture.asar!alias.txt"));
        Ok(())
    }

    #[test]
    fn asar_strict_byte_entry_and_control_budgets() -> anyhow::Result<()> {
        let archive = asar_fixture(
            serde_json::json!({"files": {
                "a.txt": {"size": 3, "offset": "0"},
                "b.txt": {"size": 3, "offset": "3"}
            }}),
            b"secret",
        );
        let control = crate::ScanControl::default();
        let extract = |bytes, entries, control: &crate::ScanControl| {
            let budget = super::ArchiveBudget {
                bytes,
                entries,
                control,
                inspected: std::cell::Cell::new(0),
            };
            let result = super::handle_asar_archive_in_memory(
                &archive,
                Path::new("fixture.asar"),
                super::ResourceLimits::default(),
                Some(&budget),
            );
            result.map(|content| (content, budget.inspected.get()))
        };
        let (_, inspected) = extract(6, 2, &control)?;
        assert_eq!(inspected, 2);
        assert!(extract(5, 2, &control).unwrap_err().to_string().contains("max_bytes"));
        assert!(extract(6, 1, &control).unwrap_err().to_string().contains("max_entries"));
        let expired = control.with_deadline(std::time::Instant::now());
        assert!(extract(6, 2, &expired).is_err());
        Ok(())
    }

    #[test]
    fn asar_rejects_truncated_headers_and_members() {
        let archive = asar_fixture(
            serde_json::json!({"files": {"secret.txt": {"size": 6, "offset": "0"}}}),
            b"secret",
        );
        for length in [0, 7, 15, 18, archive.len() - 1] {
            assert!(
                super::handle_asar_archive_in_memory(
                    &archive[..length],
                    Path::new("fixture.asar"),
                    super::ResourceLimits::default(),
                    None,
                )
                .is_err(),
                "accepted truncated ASAR of {length} bytes"
            );
        }
    }

    #[test]
    fn asar_rejects_overflowing_offsets_and_overlapping_headers() {
        for (offset, size) in [(usize::MAX.to_string(), 1), ("1".to_string(), usize::MAX)] {
            let archive = asar_fixture(
                serde_json::json!({"files": {"secret.txt": {"size": size, "offset": offset}}}),
                b"secret",
            );
            assert!(
                super::handle_asar_archive_in_memory(
                    &archive,
                    Path::new("fixture.asar"),
                    super::ResourceLimits::default(),
                    None,
                )
                .is_err()
            );
        }
        let mut archive = asar_fixture(serde_json::json!({"files": {}}), b"");
        archive[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            super::handle_asar_archive_in_memory(
                &archive,
                Path::new("fixture.asar"),
                super::ResourceLimits::default(),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn asar_rejects_excessively_deep_headers() {
        let mut json = "{\"files\":{\"nested\":".repeat(200);
        json.push_str("{\"files\":{}}");
        json.push_str(&"}}".repeat(200));
        let aligned = (json.len() + 3) & !3;
        let mut archive = Vec::new();
        for word in [4, (aligned + 8) as u32, (aligned + 4) as u32, json.len() as u32] {
            archive.extend_from_slice(&word.to_le_bytes());
        }
        archive.extend_from_slice(json.as_bytes());
        archive.resize(16 + aligned, 0);
        assert!(
            super::handle_asar_archive_in_memory(
                &archive,
                Path::new("fixture.asar"),
                super::ResourceLimits::default(),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn decompress_asar_skips_parent_dir_entries_only_in_best_effort_mode() -> anyhow::Result<()> {
        let archive = asar_fixture(
            serde_json::json!({"files": {
                "safe.txt": {"size": 4, "offset": "0"},
                "..": {"files": {"..": {"files": {
                    "escape.txt": {"size": 3, "offset": "4"}
                }}}}
            }}),
            b"safebad",
        );

        let dir = tempdir()?;
        let asar_path = dir.path().join("malicious.asar");
        std::fs::write(&asar_path, archive)?;

        let (content, _tmp) = decompress_file_to_temp(&asar_path)?;
        let CompressedContent::Archive(entries) = content else {
            panic!("expected Archive for asar");
        };

        assert_eq!(entries.len(), 1);
        assert!(
            entries
                .iter()
                .any(|(name, data)| name.ends_with("!safe.txt") && data.as_slice() == b"safe")
        );
        assert!(!entries.iter().any(|(name, _)| name.contains("..")));

        let output = tempdir()?;
        let error = super::decompress_file_with_budget(
            &asar_path,
            output.path(),
            1024,
            10,
            &crate::ScanControl::default(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("unsafe ASAR"), "{error:#}");
        assert_eq!(std::fs::read_dir(output.path())?.count(), 0);
        Ok(())
    }

    /// 3) Nested archive: outer.tar.gz  ──▶  outer.tar  (contains inner.tar.gz) └──▶  inner.tar.gz
    ///    ──▶  inner.tar  (contains secret.txt)
    #[test]
    fn smoke_decompress_nested_tar_gz_archives() -> anyhow::Result<()> {
        use std::{fs::File, io::Read, path::PathBuf};

        use flate2::{Compression, write::GzEncoder};
        use tar::Builder;
        use tempfile::tempdir;

        use super::CompressedContent;

        let tmp = tempdir()?;

        /* ── build INNER tar.gz ──────────────────────────────────────────────── */
        let inner_tgz = tmp.path().join("inner.tar.gz");
        {
            let f = File::create(&inner_tgz)?;
            let gz = GzEncoder::new(f, Compression::default());
            let mut tar = Builder::new(gz);

            let data = b"nested_secret=shh\n";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "secret.txt", &data[..])?;

            tar.into_inner()?.finish()?;
        }

        /* ── read inner archive into memory so we can embed it ──────────────── */
        let mut inner_bytes = Vec::new();
        File::open(&inner_tgz)?.read_to_end(&mut inner_bytes)?;

        /* ── build OUTER tar.gz that contains the inner .tar.gz ─────────────── */
        let outer_tgz = tmp.path().join("outer.tar.gz");
        {
            let f = File::create(&outer_tgz)?;
            let gz = GzEncoder::new(f, Compression::default());
            let mut tar = Builder::new(gz);

            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(inner_bytes.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "inner.tar.gz", inner_bytes.as_slice())?;

            tar.into_inner()?.finish()?;
        }

        /* ── Layer 1: gunzip outer.tar.gz ───────────────────────────────────── */
        let scratch = tempdir()?; // where intermediate layers land
        let tar_path = match decompress_once(&outer_tgz, Some(scratch.path()))? {
            CompressedContent::RawFile(p) => p,
            other => panic!("expected RawFile after gunzip, got {:?}", other),
        };

        /* ── Layer 2: untar outer.tar  -> find inner.tar.gz on disk ─────────── */
        let inner_on_disk: PathBuf = match decompress_once(&tar_path, Some(scratch.path()))? {
            CompressedContent::ArchiveFiles(files) => files
                .into_iter()
                .find(|(logical, _)| logical.ends_with("!inner.tar.gz"))
                .map(|(_, p)| p)
                .expect("inner.tar.gz not found in outer archive"),
            other => panic!("expected ArchiveFiles after untar, got {:?}", other),
        };

        /* ── Layer 3: gunzip inner.tar.gz ───────────────────────────────────── */
        let inner_tar = match decompress_once(&inner_on_disk, Some(scratch.path()))? {
            CompressedContent::RawFile(p) => p,
            other => panic!("expected RawFile after gunzip inner, got {:?}", other),
        };

        /* ── Layer 4: untar inner.tar  -> secret.txt should be present ──────── */
        match decompress_once(&inner_tar, Some(scratch.path()))? {
            CompressedContent::ArchiveFiles(files) => {
                let mut found = false;
                for (logical, path) in files {
                    if logical.ends_with("!secret.txt") {
                        let txt = std::fs::read_to_string(&path)?;
                        assert!(txt.contains("nested_secret=shh"), "secret.txt content corrupted");
                        found = true;
                    }
                }
                assert!(found, "secret.txt not extracted from nested archive");
            }
            other => panic!("expected ArchiveFiles after untar inner, got {:?}", other),
        }

        Ok(())
    }

    #[test]
    fn smoke_decompress_apk_archive() -> anyhow::Result<()> {
        // APKs are ZIP containers. We expect Kingfisher to recognize the .apk
        // extension and extract its entries so embedded secrets get scanned.
        let dir = tempdir()?;
        let apk_path = dir.path().join("aws_leak.apk");
        let aws_key = "AKIAIOSFODNN7EXAMPLE"; // canonical AWS sample, not real

        {
            let file = File::create(&apk_path)?;
            let mut zip = ZipWriter::new(file);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);

            zip.start_file("res/values/strings.xml", options)?;
            zip.write_all(
                format!(
                    "<?xml version=\"1.0\"?><resources><string name=\"aws\">{aws_key}</string></resources>"
                )
                .as_bytes(),
            )?;
            zip.finish()?;
        }

        let tmp = tempdir()?;
        let content = decompress_once(&apk_path, Some(tmp.path()))?;
        if let CompressedContent::ArchiveFiles(files) = content {
            let mut found = false;
            for (logical, path) in files {
                if logical.ends_with("!res/values/strings.xml") {
                    let txt = std::fs::read_to_string(&path)?;
                    assert!(txt.contains(aws_key));
                    found = true;
                }
            }
            assert!(found, "did not find res/values/strings.xml in apk ArchiveFiles");
        } else {
            panic!("expected ArchiveFiles for apk archive, got {:?}", content);
        }

        Ok(())
    }

    #[test]
    fn smoke_decompress_hwpx_archive() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let hwpx_path = dir.path().join("document.hwpx");
        let github_pat = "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"; // this is not a real secret

        {
            let file = File::create(&hwpx_path)?;
            let mut zip = ZipWriter::new(file);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);

            zip.start_file("Contents/section0.xml", options)?;
            zip.write_all(
                format!("<?xml version=\"1.0\"?><doc>token={github_pat}</doc>").as_bytes(),
            )?;
            zip.finish()?;
        }

        let tmp = tempdir()?;
        let content = decompress_once(&hwpx_path, Some(tmp.path()))?;
        if let CompressedContent::ArchiveFiles(files) = content {
            let mut found = false;
            for (logical, path) in files {
                if logical.ends_with("!Contents/section0.xml") {
                    let txt = std::fs::read_to_string(&path)?;
                    assert!(txt.contains(github_pat));
                    found = true;
                }
            }
            assert!(found, "did not find Contents/section0.xml in hwpx ArchiveFiles");
        } else {
            panic!("expected ArchiveFiles for hwpx archive, got {:?}", content);
        }

        Ok(())
    }

    #[test]
    fn smoke_decompress_hwp_archive() -> anyhow::Result<()> {
        use cfb::CompoundFile;
        use flate2::{Compression, write::ZlibEncoder};

        let dir = tempdir()?;
        let hwp_path = dir.path().join("document.hwp");
        let github_pat = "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"; // this is not a real secret

        // Build a minimal CFB with two streams: one plaintext, one zlib-framed.
        {
            let file = File::create(&hwp_path)?;
            let mut cf = CompoundFile::create(file)?;
            cf.create_storage("/BodyText")?;

            let mut s_plain = cf.create_stream("/DocInfo")?;
            s_plain.write_all(format!("metadata token={github_pat}").as_bytes())?;
            drop(s_plain);

            let mut zencoder = ZlibEncoder::new(Vec::new(), Compression::default());
            zencoder.write_all(format!("body token={github_pat}").as_bytes())?;
            let zbytes = zencoder.finish()?;
            let mut s_body = cf.create_stream("/BodyText/Section0")?;
            s_body.write_all(&zbytes)?;
            drop(s_body);

            cf.flush()?;
        }

        let content = decompress_once(&hwp_path, None)?;
        if let CompressedContent::Archive(entries) = content {
            let mut saw_plain = false;
            let mut saw_body = false;
            for (logical, bytes) in &entries {
                let as_str = String::from_utf8_lossy(bytes);
                if logical.contains("DocInfo") && as_str.contains(github_pat) {
                    saw_plain = true;
                }
                if logical.contains("Section0") && as_str.contains(github_pat) {
                    saw_body = true;
                }
            }
            assert!(saw_plain, "plaintext DocInfo stream missing or not decoded");
            assert!(saw_body, "zlib-framed BodyText/Section0 stream missing or not decoded");
        } else {
            panic!("expected Archive for hwp, got {:?}", content);
        }

        Ok(())
    }

    #[test]
    fn decompress_msg_decodes_utf16_text_and_attachments() -> anyhow::Result<()> {
        use cfb::CompoundFile;

        fn utf16(text: &str) -> Vec<u8> {
            text.encode_utf16().flat_map(u16::to_le_bytes).collect()
        }

        let dir = tempdir()?;
        let msg_path = dir.path().join("mail.msg");
        let body_secret = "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"; // this is not a real secret
        let subject_secret = "subject-secret-1234567890"; // this is not a real secret
        let attachment_secret = "attachment-secret-0987654321"; // this is not a real secret

        {
            let file = File::create(&msg_path)?;
            let mut cf = CompoundFile::create(file)?;
            let mut body = cf.create_stream("/__substg1.0_1000001F")?;
            body.write_all(&utf16(&format!("Hi, my token is {body_secret}\u{e9}\u{0}")))?;
            drop(body);
            let mut subject = cf.create_stream("/__substg1.0_0037001E")?;
            subject.write_all(format!("pw {subject_secret}\0").as_bytes())?;
            drop(subject);
            let mut rtf = cf.create_stream("/__substg1.0_10090102")?;
            rtf.write_all(format!("{{\\rtf1 rtf-secret-5555555555 {body_secret}}}").as_bytes())?;
            drop(rtf);
            let mut keywords = cf.create_stream("/__substg1.0_8005101F-00000000")?;
            keywords.write_all(&utf16("keyword-secret-4444444444"))?;
            drop(keywords);
            let mut lengths = cf.create_stream("/__substg1.0_8005101F")?;
            lengths.write_all(&utf16("ZQ"))?;
            drop(lengths);
            let mut other = cf.create_stream("/Workbook")?;
            other.write_all(b"ole-secret-3333333333")?;
            drop(other);
            cf.create_storage("/__attach_version1.0_#00000000")?;
            let mut name =
                cf.create_stream("/__attach_version1.0_#00000000/__substg1.0_3707001F")?;
            name.write_all(&utf16("..\\notes.txt"))?;
            drop(name);
            let mut data =
                cf.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102")?;
            data.write_all(format!("password={attachment_secret}").as_bytes())?;
            drop(data);
            cf.flush()?;
        }

        let CompressedContent::Archive(entries) = decompress_once(&msg_path, None)? else {
            panic!("expected Archive for msg");
        };
        let find = |suffix: &str| {
            entries
                .iter()
                .find(|(logical, _)| logical.ends_with(suffix))
                .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
        };
        let message = find("!message.txt").expect("message.txt entry");
        assert!(message.contains(body_secret), "UTF-16 body not decoded: {message:?}");
        assert!(message.contains(subject_secret), "8-bit subject missing: {message:?}");
        let attachment = find("!attachments/notes.txt").expect("attachment named after its file");
        assert_eq!(attachment, format!("password={attachment_secret}"));
        let rtf = find("!properties.bin").expect("binary properties kept as is");
        assert!(rtf.contains("rtf-secret-5555555555"));
        assert!(rtf.contains("ole-secret-3333333333"), "non-property stream kept");
        assert!(message.contains("keyword-secret-4444444444"), "multi-valued string missing");
        assert!(!message.contains("ZQ"), "multi-valued length array must not be decoded as text");
        Ok(())
    }

    #[test]
    fn strict_msg_budget_counts_decoded_bytes_separators_and_attachments() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("mail.msg");
        let expand = |limit| {
            super::decompress_file_with_budget(&path, dir.path(), limit, 4, &Default::default())
        };
        for (stream, raw, expected) in [
            ("1000001F", "文文文文".encode_utf16().flat_map(u16::to_le_bytes).collect(), 14),
            ("0037001E", vec![b'A'], 3),
            ("10090102", vec![0xFF], 3),
        ] {
            {
                let mut cf = cfb::CompoundFile::create(File::create(&path)?)?;
                cf.create_stream(format!("/__substg1.0_{stream}"))?.write_all(&raw)?;
                cf.flush()?;
            }
            for limit in [raw.len() as u64, expected - 1] {
                assert!(expand(limit).unwrap_err().is::<super::ArchiveByteLimitExceeded>());
            }
            let expanded = expand(expected)?;
            assert_eq!(expanded.inspected_entries, 1);
            let CompressedContent::Archive(entries) = expanded.content else {
                panic!("expected in-memory MSG");
            };
            assert_eq!(entries[0].1.len() as u64, expected);
        }

        {
            let mut cf = cfb::CompoundFile::create(File::create(&path)?)?;
            cf.create_stream("/__substg1.0_0037001E")?.write_all(b"A")?;
            cf.create_stream("/__substg1.0_10090102")?.write_all(b"B")?;
            cf.create_storage("/__attach_version1.0_#00000000")?;
            cf.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102")?
                .write_all(b"file")?;
            cf.flush()?;
        }
        assert!(expand(9).unwrap_err().is::<super::ArchiveByteLimitExceeded>());
        let expanded = expand(10)?;
        assert_eq!(expanded.inspected_entries, 3);
        let CompressedContent::Archive(entries) = expanded.content else {
            panic!("expected in-memory MSG");
        };
        assert_eq!(entries.iter().map(|(_, bytes)| bytes.len()).sum::<usize>(), 10);
        Ok(())
    }

    #[test]
    fn msg_long_attachment_names_do_not_prevent_body_extraction() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("mail.MSG");
        let name = format!("{}.txt", "x".repeat(260));
        {
            let mut cf = cfb::CompoundFile::create(File::create(&path)?)?;
            let body: Vec<_> = "message body".encode_utf16().flat_map(u16::to_le_bytes).collect();
            cf.create_stream("/__substg1.0_1000001F")?.write_all(&body)?;
            cf.create_storage("/__attach_version1.0_#00000000")?;
            cf.create_stream("/__attach_version1.0_#00000000/__substg1.0_3707001E")?
                .write_all(name.as_bytes())?;
            cf.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102")?
                .write_all(b"file")?;
            cf.flush()?;
        }
        let (CompressedContent::Archive(entries), staging) = decompress_file_to_temp(&path)? else {
            panic!("expected in-memory MSG");
        };
        assert!(entries.iter().any(|(logical, bytes)| {
            logical.ends_with("!message.txt")
                && String::from_utf8_lossy(bytes).contains("message body")
        }));
        let suffix = format!("!attachments/{name}");
        assert!(
            entries.iter().any(|(logical, bytes)| logical.ends_with(&suffix) && bytes == b"file")
        );
        assert!(fs::read_dir(staging.path())?.next().is_none());
        Ok(())
    }

    #[test]
    fn decompress_msg_rejects_non_compound_file() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("plain.msg");
        std::fs::write(&path, "just text, token=abc")?;
        assert!(decompress_once(&path, None).is_err());
        Ok(())
    }

    #[test]
    fn smoke_decompress_egg_raw() -> anyhow::Result<()> {
        let dir = tempdir()?;
        let egg_path = dir.path().join("archive.egg");
        let github_pat = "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"; // this is not a real secret

        {
            let mut f = File::create(&egg_path)?;
            f.write_all(format!("EGG-pretend-header\ntoken={github_pat}\n").as_bytes())?;
        }

        let content = decompress_once(&egg_path, None)?;
        match content {
            CompressedContent::Raw(bytes) => {
                let as_str = String::from_utf8_lossy(&bytes);
                assert!(
                    as_str.contains(github_pat),
                    "raw egg bytes did not contain the embedded pat"
                );
            }
            other => panic!("expected Raw for egg, got {:?}", other),
        }

        Ok(())
    }

    #[test]
    fn capped_writer_stops_decoding_past_cap() {
        use std::io::Write;

        use super::{CappedWriter, io_error_is_stream_cap};

        let mut sink = Vec::new();
        let mut capped = CappedWriter::new(&mut sink, 40);
        // Stop the decoder at the cap while retaining the exact prefix.
        let err = capped.write(&[0u8; 100]).unwrap_err();
        assert!(io_error_is_stream_cap(&err), "unexpected error: {err}");
        assert!(capped.truncated());
        capped.flush().unwrap();
        assert_eq!(sink.len(), 40);

        let mut sink = Vec::new();
        let mut capped = CappedWriter::new(&mut sink, 40);
        assert_eq!(capped.write(&[0u8; 10]).unwrap(), 10);
        assert!(!capped.truncated());
        assert_eq!(sink.len(), 10);
    }

    #[test]
    fn stream_to_file_capped_stops_reading_decoder_at_cap() -> anyhow::Result<()> {
        use std::io::Read;

        use super::{CompressedContent, stream_to_file_capped};

        struct CountingZeroReader {
            read_bytes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Read for CountingZeroReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(b'A');
                self.read_bytes.fetch_add(buf.len(), std::sync::atomic::Ordering::Relaxed);
                Ok(buf.len())
            }
        }

        let dir = tempdir()?;
        let out_path = dir.path().join("out.bin");
        let read_bytes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader = CountingZeroReader { read_bytes: std::sync::Arc::clone(&read_bytes) };

        let content = stream_to_file_capped(
            reader,
            &out_path,
            false,
            128,
            crate::archive::limits::ResourceLimits::default(),
            false,
            None,
        )?;
        match content {
            CompressedContent::RawFile(p) => {
                assert_eq!(std::fs::metadata(&p)?.len(), 128);
            }
            other => panic!("expected RawFile, got {other:?}"),
        }
        // Only a single read chunk (32 KiB) should have been pulled from the infinite stream.
        assert!(read_bytes.load(std::sync::atomic::Ordering::Relaxed) <= 64 * 1024);
        Ok(())
    }

    #[test]
    fn is_safe_extract_path_rejects_windows_normalized_traversal_and_devices() {
        use super::is_safe_extract_path;

        assert!(is_safe_extract_path(Path::new("dir/file.txt")));
        assert!(is_safe_extract_path(Path::new(".env")));
        assert!(is_safe_extract_path(Path::new("dir/.hidden.yml")));
        for bad in [
            ".. /evil.txt",
            "dir/.. /evil.txt",
            ".../evil.txt",
            ". /evil.txt",
            "   /evil.txt",
            "dir/.. ./evil.txt",
            "CON",
            "CON:stream",
            "CONIN$",
            "CONOUT$",
            "dir/nul.txt",
            "COM0",
            "COM1.log",
            "LPT0.txt",
            "LPT9",
            "a\\..\\b",
        ] {
            assert!(!is_safe_extract_path(Path::new(bad)), "should reject {bad:?}");
        }
        if cfg!(windows) {
            assert!(!is_safe_extract_path(Path::new("C:foo.txt")));
        }
    }

    #[test]
    fn zip_extraction_normalizes_windows_backslashes_and_still_rejects_traversal()
    -> anyhow::Result<()> {
        let mut buf = Vec::new();
        {
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("config\\secrets.env", opts)?;
            zip.write_all(b"TOKEN=synthetic_value")?;
            zip.finish()?;
        }
        let entries = super::extract_zip_archive_in_memory(&buf, "test.zip")?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "test.zip!config/secrets.env");
        assert_eq!(entries[0].1, b"TOKEN=synthetic_value");

        let mut bad_buf = Vec::new();
        {
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut bad_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("a\\..\\evil.txt", opts)?;
            zip.write_all(b"nope")?;
            zip.finish()?;
        }
        assert!(super::extract_zip_archive_in_memory(&bad_buf, "bad.zip")?.is_empty());
        Ok(())
    }

    #[test]
    fn stream_to_file_capped_truncates_oversized_stream() -> anyhow::Result<()> {
        use std::io::Cursor;

        use super::{CompressedContent, stream_to_file_capped};

        let dir = tempdir()?;
        let out_path = dir.path().join("out.bin");

        // A "decompressed" stream far larger than the cap: only `cap` bytes
        // should ever reach disk, mirroring a small compression bomb.
        let payload = vec![b'A'; 8192];
        let content = stream_to_file_capped(
            Cursor::new(payload),
            &out_path,
            false,
            128,
            crate::archive::limits::ResourceLimits::default(),
            false,
            None,
        )?;

        match content {
            CompressedContent::RawFile(p) => {
                let written = std::fs::metadata(&p)?.len();
                assert_eq!(written, 128, "output must be capped at the byte budget");
            }
            other => panic!("expected RawFile, got {other:?}"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    use std::{
        io::{Cursor, Read, Seek, SeekFrom, Write},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    struct CountReads {
        inner: Cursor<Vec<u8>>,
        read: Arc<AtomicUsize>,
    }
    impl Read for CountReads {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let size = self.inner.read(buffer)?;
            self.read.fetch_add(size, Ordering::Relaxed);
            Ok(size)
        }
    }
    impl Seek for CountReads {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(position)
        }
    }

    #[test]
    fn zip_entries_read_only_the_consumed_payload() -> Result<()> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let payload = vec![b'x'; 1024 * 1024];
        for index in 0..8 {
            zip.start_file(
                format!("entry-{index}.txt"),
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )?;
            zip.write_all(&payload)?;
        }
        let data = zip.finish()?.into_inner();
        let read = Arc::new(AtomicUsize::new(0));
        let mut entries = zip_entries(
            CountReads { inner: Cursor::new(data), read: Arc::clone(&read) },
            "archive.zip".into(),
            crate::archive::limits::ResourceLimits::default(),
        )?;
        let (logical, first) = entries.next().expect("first entry");
        assert_eq!(logical, "archive.zip!entry-0.txt");
        assert_eq!(first, payload);
        assert!(
            read.load(Ordering::Relaxed) < 2 * payload.len(),
            "later payloads must remain unread"
        );
        assert_eq!(entries.count(), 7);
        Ok(())
    }
}

#[cfg(test)]
mod unlimited_tests {
    use super::*;
    use std::io::{Cursor, Write};
    use tempfile::tempdir;

    #[test]
    fn unlimited_zip_keeps_content_beyond_aggregate_budget() -> Result<()> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("first.txt", zip::write::SimpleFileOptions::default())?;
        zip.write_all(b"padding")?;
        zip.start_file("secret.txt", zip::write::SimpleFileOptions::default())?;
        zip.write_all(b"secret beyond the budget")?;
        let bytes = zip.finish()?.into_inner();
        let bounded: Vec<_> = zip_entries_with_budget(
            Cursor::new(&bytes),
            "archive.zip".into(),
            ResourceLimits::default(),
            7,
        )?
        .collect();
        assert_eq!(bounded.len(), 1);
        let unlimited: Vec<_> = zip_entries_with_budget(
            Cursor::new(&bytes),
            "archive.zip".into(),
            ResourceLimits { unlimited: true },
            7,
        )?
        .collect();
        assert_eq!(unlimited.len(), 2);
        assert_eq!(unlimited[1].1, b"secret beyond the budget");
        Ok(())
    }

    #[test]
    fn unlimited_tar_ignores_entry_count_size_and_total_budgets() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("archive.tar");
        let mut tar = tar::Builder::new(fs::File::create(&path)?);
        for name in ["first.txt", "secret.txt"] {
            let bytes = b"secret beyond the budget";
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, name, &bytes[..])?;
        }
        tar.finish()?;
        drop(tar);
        let limits = TarExtractionLimits { max_entries: 1, max_entry_bytes: 1, max_total_bytes: 1 };
        let (bounded, _, _) = handle_tar_archive_streaming_with_limits(
            &mut fs::File::open(&path)?,
            &path,
            dir.path(),
            limits,
            ResourceLimits::default(),
            false,
            None,
        )?;
        assert!(matches!(bounded, CompressedContent::RawFile(_)));
        assert!(!dir.path().join("secret.txt").exists());
        let (CompressedContent::ArchiveFiles(unlimited), _, _) =
            handle_tar_archive_streaming_with_limits(
                &mut fs::File::open(&path)?,
                &path,
                dir.path(),
                limits,
                ResourceLimits { unlimited: true },
                false,
                None,
            )?
        else {
            panic!("expected entries")
        };
        assert_eq!(unlimited.len(), 2);
        assert_eq!(fs::read(&unlimited[1].1)?, b"secret beyond the budget");
        Ok(())
    }

    #[test]
    fn unlimited_single_stream_keeps_tail() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("decoded");
        let bytes = b"padding secret beyond the budget";
        stream_to_file_capped(
            Cursor::new(bytes),
            &path,
            false,
            7,
            ResourceLimits::default(),
            false,
            None,
        )?;
        assert_eq!(fs::read(&path)?, b"padding");
        stream_to_file_capped(
            Cursor::new(bytes),
            &path,
            false,
            7,
            ResourceLimits { unlimited: true },
            false,
            None,
        )?;
        assert_eq!(fs::read(&path)?, bytes);
        Ok(())
    }
}

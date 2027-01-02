use std::{
    collections::HashSet,
    io::{self, BufReader, Read, Seek},
    path::{Path, PathBuf},
};

use anyhow::{Result, bail};
use zip::ZipArchive;

use super::{
    HPROF_MAGIC, ReadSeek, ScanArchive, ScanArchiveBuffer, ScanArchiveMember,
    decompress::{
        MAX_INMEM_ZIP_ARCHIVE_BYTES, MAX_INMEM_ZIP_DECOMPRESSED_BYTES, MAX_ZIP_ARCHIVE_ENTRIES,
        is_safe_extract_path,
    },
    limits::ResourceLimits,
};

/// A Java heap dump member is read up to this size even when it exceeds the aggregate budget,
/// and the dumps of one archive share the second limit. They spill to a temporary file.
const MAX_HPROF_MEMBER_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_HPROF_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Read until `buffer` is full or the reader ends; returns the bytes read.
#[inline(never)]
fn peek(reader: &mut dyn Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..])? {
            0 => break,
            count => filled += count,
        }
    }
    Ok(filled)
}

/// Read ZIP members from a seekable source. The iterator retains only the current
/// member's storage and uses the same decoded-byte budget as CLI extraction.
#[doc(hidden)]
pub fn scan_zip<R: Read + Seek + Send + 'static>(
    reader: R,
    path: &Path,
    file_size: u64,
    magic_only: bool,
    resources: ResourceLimits,
) -> Result<ScanArchive> {
    scan_zip_with_budget_dyn(
        Box::new(BufReader::new(reader)),
        path,
        file_size,
        magic_only,
        resources,
        MAX_INMEM_ZIP_DECOMPRESSED_BYTES,
    )
}

#[cfg(test)]
pub(crate) fn scan_zip_with_budget<R: Read + Seek + Send + 'static>(
    reader: R,
    path: &Path,
    file_size: u64,
    magic_only: bool,
    resources: ResourceLimits,
    max_decompressed_bytes: u64,
) -> Result<ScanArchive> {
    scan_zip_with_budget_dyn(
        Box::new(BufReader::new(reader)),
        path,
        file_size,
        magic_only,
        resources,
        max_decompressed_bytes,
    )
}

#[inline(never)]
fn scan_zip_with_budget_dyn(
    reader: Box<dyn ReadSeek + Send>,
    path: &Path,
    file_size: u64,
    magic_only: bool,
    resources: ResourceLimits,
    max_decompressed_bytes: u64,
) -> Result<ScanArchive> {
    let small_sniffed = magic_only && file_size <= MAX_INMEM_ZIP_ARCHIVE_BYTES as u64;
    let label = path.display().to_string();
    let mut zip = ZipArchive::new(reader)?;
    let entry_limit =
        if resources.unlimited { zip.len() } else { zip.len().min(MAX_ZIP_ARCHIVE_ENTRIES) };
    preflight(&mut zip, &label, small_sniffed, entry_limit)?;

    let mut index = 0;
    let mut total = 0u64;
    let mut hprof_total = 0u64;
    let mut members = std::iter::from_fn(move || {
        while index < entry_limit
            && (!resources.reached(total, max_decompressed_bytes)
                || !resources.reached(hprof_total, MAX_HPROF_TOTAL_BYTES))
        {
            let i = index;
            index += 1;
            let mut entry = match zip.by_index(i) {
                Ok(entry) => entry,
                Err(error) => {
                    log::debug!(
                        "ZIP entry open failed archive={} entry={} error={}",
                        label,
                        i,
                        error
                    );
                    continue;
                }
            };
            if !entry.is_file() {
                continue;
            }
            let raw_name = entry.name();
            let normalized = raw_name.replace('\\', "/");
            let name = if is_safe_extract_path(Path::new(&normalized)) {
                normalized
            } else {
                log::debug!("Unsafe ZIP member path archive={} member={}", label, raw_name);
                continue;
            };
            let remaining = resources
                .limit(max_decompressed_bytes)
                .map_or(u64::MAX, |limit| limit.saturating_sub(total));
            let mut prefix = [0u8; HPROF_MAGIC.len()];
            let peeked = match peek(&mut entry, &mut prefix) {
                Ok(peeked) => peeked,
                Err(error) => {
                    log::debug!(
                        "ZIP member decoding failed archive={} member={} error={}",
                        label,
                        name,
                        error
                    );
                    continue;
                }
            };
            let hprof_room = resources
                .limit(MAX_HPROF_TOTAL_BYTES)
                .map_or(u64::MAX, |limit| limit.saturating_sub(hprof_total));
            let is_hprof = &prefix[..peeked] == HPROF_MAGIC && hprof_room > 0;
            if !is_hprof && resources.reached(total, max_decompressed_bytes) {
                continue;
            }
            let limit = if is_hprof {
                resources.limit(MAX_HPROF_MEMBER_BYTES.min(hprof_room)).unwrap_or(u64::MAX)
            } else {
                remaining
            };
            let mut output = ScanArchiveBuffer::default();
            let mut chained = (&prefix[..peeked]).chain(&mut entry);
            let mut source = resources.reader(&mut chained as &mut dyn Read, limit);
            let decoded = io::copy(&mut source, &mut output)
                .and_then(|count| output.finish().map(|data| (count, data)));
            match decoded {
                Ok((count, data)) => {
                    // A heap dump is parsed rather than scanned as text and must not use up the
                    // budget of the members that follow it.
                    if is_hprof {
                        hprof_total = hprof_total.saturating_add(count);
                    } else {
                        total = total.saturating_add(count);
                    }
                    return Some(ScanArchiveMember { name: format!("{label}!{name}"), data });
                }
                Err(error) => {
                    log::debug!(
                        "ZIP member decoding failed archive={} member={} error={}",
                        label,
                        name,
                        error
                    );
                }
            }
        }
        None
    });

    // The content-sniffed, small-file path used the raw file when it found no
    // readable members. A named ZIP with zero members remains an empty archive.
    if small_sniffed {
        return Ok(match members.next() {
            Some(first) => ScanArchive::Members(Box::new(std::iter::once(first).chain(members))),
            None => ScanArchive::Original,
        });
    }
    Ok(ScanArchive::Members(Box::new(members)))
}

#[inline(never)]
fn preflight(
    zip: &mut ZipArchive<Box<dyn ReadSeek + Send>>,
    label: &str,
    small_sniffed: bool,
    entry_limit: usize,
) -> Result<()> {
    let mut staged_files = HashSet::new();
    let mut staged_dirs = HashSet::new();
    for index in 0..entry_limit {
        // The disk extractor opens each local header before yielding any work to
        // the matcher. Validate the same headers before streaming members so a
        // malformed archive can still be retried with legacy fallback semantics.
        // The seekable ZIP reader drops this entry without decoding its payload.
        let entry = match zip.by_index(index) {
            Ok(entry) => entry,
            Err(_) if small_sniffed => continue,
            Err(error) => return Err(error.into()),
        };
        if !entry.is_file() {
            continue;
        }
        let name = entry.name().replace('\\', "/");
        let path = Path::new(&name);
        if !is_safe_extract_path(path) {
            continue;
        }

        if small_sniffed {
            // The old in-memory extractor materialized its output as a batch.
            // Replay through that path when staging could fail due to a
            // file/directory collision or an invalid destination.
            let logical = format!("{label}!{name}");
            let rel = logical.split_once('!').map_or(logical.as_str(), |(_, name)| name);
            let normalized = rel.replace('\\', "/");
            let path = Path::new(&normalized);
            if !is_safe_extract_path(path) {
                continue;
            }
            if !can_be_file_path(path) {
                bail!("ZIP member needs legacy path handling");
            }
            // Case-insensitive filesystems can alias names. If there is a
            // possible collision, let the legacy path apply the host rules.
            let key = PathBuf::from(normalized.to_lowercase());
            if staged_dirs.contains(&key) {
                bail!("ZIP contents need legacy path collision handling");
            }
            for parent in key.ancestors().skip(1) {
                if staged_files.contains(parent) {
                    bail!("ZIP contents need legacy path collision handling");
                }
                staged_dirs.insert(parent.to_owned());
            }
            staged_files.insert(key);
        } else if !can_be_file_path(path) {
            bail!("ZIP member needs legacy path handling");
        }
    }
    Ok(())
}

/// Streaming ZIP and TAR readers keep names as labels even when bytes spill
/// to an anonymous file. A long component must not force extraction to disk
/// under that same name, where it may exceed the filesystem's limit.
pub(super) fn can_be_file_path(path: &Path) -> bool {
    #[cfg(windows)]
    for component in path.components() {
        let component = component.as_os_str().as_encoded_bytes();
        if component.ends_with(b".")
            || component.ends_with(b" ")
            || component.iter().any(|&b| b < 32 || b"<>:\"|?*".contains(&b))
            || is_windows_device_name(component)
        {
            return false;
        }
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    path.file_name().is_some() && !bytes.contains(&0) && !bytes.ends_with(b"/.")
}

#[cfg(windows)]
fn is_windows_device_name(name: &[u8]) -> bool {
    let base = name.split(|&byte| byte == b'.').next().unwrap_or(name);
    [b"CON".as_slice(), b"PRN", b"AUX", b"NUL", b"CONIN$", b"CONOUT$"]
        .iter()
        .any(|reserved| base.eq_ignore_ascii_case(reserved))
        || (base.len() == 4
            && base[3].is_ascii_digit()
            && (base[..3].eq_ignore_ascii_case(b"COM") || base[..3].eq_ignore_ascii_case(b"LPT")))
}

#[cfg(test)]
mod tests {
    use std::{
        fs::File,
        io::{SeekFrom, Write},
    };

    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    use super::*;
    use crate::archive::ScanArchiveData;

    fn zip_with_entries(entries: &[(&str, &[u8])]) -> Result<File> {
        let mut zip = ZipWriter::new(tempfile::tempfile()?);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, data) in entries {
            zip.start_file(*name, options)?;
            zip.write_all(data)?;
        }
        Ok(zip.finish()?)
    }

    #[test]
    fn scans_members_from_the_original_zip_and_ignores_bad_crc() -> Result<()> {
        let mut file = zip_with_entries(&[
            ("before.txt", b"good before"),
            ("broken.txt", b"data with a stale CRC"),
            ("after.txt", b"good after"),
        ])?;
        let mut zip = ZipArchive::new(file.try_clone()?)?;
        let data_start = zip.by_index(1)?.data_start();
        drop(zip);
        file.seek(SeekFrom::Start(data_start))?;
        file.write_all(b"D")?;
        let size = file.metadata()?.len();

        let ScanArchive::Members(members) =
            scan_zip(file, Path::new("sample.zip"), size, false, ResourceLimits::default())?
        else {
            panic!("expected ZIP members");
        };
        let members: Vec<_> = members
            .map(|member| match member.data {
                ScanArchiveData::Bytes(bytes) => (member.name, bytes),
                _ => panic!("small member spilled to disk"),
            })
            .collect();
        assert_eq!(
            members,
            [
                ("sample.zip!before.txt".to_owned(), b"good before".to_vec()),
                ("sample.zip!after.txt".to_owned(), b"good after".to_vec()),
            ]
        );
        Ok(())
    }

    #[test]
    fn long_message_names_stay_in_the_zip_stream() -> Result<()> {
        let name = format!("mail/{}.msg", "x".repeat(260));
        for (label, sniffed) in [("mail.zip", false), ("mail.bin", true)] {
            let file = zip_with_entries(&[(&name, b"message")])?;
            let size = file.metadata()?.len();
            let ScanArchive::Members(mut members) =
                scan_zip(file, Path::new(label), size, sniffed, ResourceLimits::default())?
            else {
                panic!("expected streamed ZIP members");
            };
            let member = members.next().expect("message");
            assert_eq!(member.name, format!("{label}!{name}"));
            assert!(matches!(member.data, ScanArchiveData::Bytes(bytes) if bytes == b"message"));
        }
        Ok(())
    }

    #[test]
    fn empty_content_sniffed_zip_preserves_raw_scan() -> Result<()> {
        let file = zip_with_entries(&[])?;
        let size = file.metadata()?.len();
        assert!(matches!(
            scan_zip(file, Path::new("empty.plan"), size, true, ResourceLimits::default())?,
            ScanArchive::Original,
        ));
        Ok(())
    }

    #[test]
    fn small_content_sniffed_zip_detects_legacy_path_collisions() -> Result<()> {
        let file = zip_with_entries(&[("entry", b"first"), ("entry/config", b"second")])?;
        let size = file.metadata()?.len();
        assert!(
            scan_zip(file, Path::new("mixed.plan"), size, true, ResourceLimits::default()).is_err()
        );
        Ok(())
    }

    #[test]
    fn scan_zip_enforces_aggregate_limit_when_bounded_and_yields_all_when_unlimited() -> Result<()>
    {
        let entries = [
            ("one.txt", b"0123456789".as_slice()),
            ("two.txt", b"abcdefghij".as_slice()),
            ("three.txt", b"klmnopqrst".as_slice()),
        ];

        let bounded_file = zip_with_entries(&entries)?;
        let bounded_size = bounded_file.metadata()?.len();
        let ScanArchive::Members(bounded_members) = scan_zip_with_budget(
            bounded_file,
            Path::new("bounded.zip"),
            bounded_size,
            false,
            ResourceLimits { unlimited: false },
            15,
        )?
        else {
            panic!("expected ZIP members");
        };
        let bounded: Vec<_> = bounded_members
            .map(|member| match member.data {
                ScanArchiveData::Bytes(bytes) => (member.name, bytes),
                _ => panic!("small member spilled to disk"),
            })
            .collect();
        assert_eq!(
            bounded,
            [
                ("bounded.zip!one.txt".to_owned(), b"0123456789".to_vec()),
                ("bounded.zip!two.txt".to_owned(), b"abcde".to_vec()),
            ]
        );

        let unlimited_file = zip_with_entries(&entries)?;
        let unlimited_size = unlimited_file.metadata()?.len();
        let ScanArchive::Members(unlimited_members) = scan_zip_with_budget(
            unlimited_file,
            Path::new("unlimited.zip"),
            unlimited_size,
            false,
            ResourceLimits { unlimited: true },
            15,
        )?
        else {
            panic!("expected ZIP members");
        };
        let unlimited: Vec<_> = unlimited_members
            .map(|member| match member.data {
                ScanArchiveData::Bytes(bytes) => (member.name, bytes),
                _ => panic!("small member spilled to disk"),
            })
            .collect();
        assert_eq!(
            unlimited,
            [
                ("unlimited.zip!one.txt".to_owned(), b"0123456789".to_vec()),
                ("unlimited.zip!two.txt".to_owned(), b"abcdefghij".to_vec()),
                ("unlimited.zip!three.txt".to_owned(), b"klmnopqrst".to_vec()),
            ]
        );
        Ok(())
    }

    #[test]
    fn a_heap_dump_member_is_read_in_full_and_does_not_spend_the_archive_budget() -> Result<()> {
        let mut dump = HPROF_MAGIC.to_vec();
        dump.extend_from_slice(&[b'x'; 100]);
        let after = b"after-the-dump";
        let file = zip_with_entries(&[("heap-dump.dmp", &dump), ("config.properties", after)])?;
        let size = file.metadata()?.len();
        let ScanArchive::Members(members) = scan_zip_with_budget(
            file,
            Path::new("support.zip"),
            size,
            false,
            ResourceLimits::default(),
            20,
        )?
        else {
            panic!("expected ZIP members");
        };
        let members: Vec<_> = members
            .map(|member| match member.data {
                ScanArchiveData::Bytes(bytes) => (member.name, bytes),
                _ => panic!("small member spilled to disk"),
            })
            .collect();
        assert_eq!(
            members,
            [
                ("support.zip!heap-dump.dmp".to_owned(), dump),
                ("support.zip!config.properties".to_owned(), after.to_vec()),
            ]
        );
        Ok(())
    }

    #[test]
    fn a_heap_dump_member_after_exhausted_ordinary_budget_is_still_extracted() -> Result<()> {
        let mut dump = HPROF_MAGIC.to_vec();
        dump.extend_from_slice(&[b'y'; 80]);
        let file = zip_with_entries(&[
            ("large-log.txt", &[b'L'; 40]),
            ("skipped-log.txt", b"should-be-skipped"),
            ("later-heap.dmp", &dump),
        ])?;
        let size = file.metadata()?.len();
        let ScanArchive::Members(members) = scan_zip_with_budget(
            file,
            Path::new("bundle.zip"),
            size,
            false,
            ResourceLimits::default(),
            20,
        )?
        else {
            panic!("expected ZIP members");
        };
        let members: Vec<_> = members
            .map(|member| match member.data {
                ScanArchiveData::Bytes(bytes) => (member.name, bytes),
                _ => panic!("small member spilled to disk"),
            })
            .collect();
        assert_eq!(
            members,
            [
                ("bundle.zip!large-log.txt".to_owned(), vec![b'L'; 20]),
                ("bundle.zip!later-heap.dmp".to_owned(), dump),
            ]
        );
        Ok(())
    }
}

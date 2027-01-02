use std::{
    cell::RefCell,
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
};

use anyhow::{Context, Result};
use bzip2_rs::DecoderReader;
use flate2::bufread::GzDecoder;
use lzma_rust2::XzReader;
use tar::Archive;

use super::{
    ScanArchive, ScanArchiveBuffer, ScanArchiveData, ScanArchiveMember,
    decompress::{
        MAX_TAR_ARCHIVE_ENTRIES, MAX_TAR_DECOMPRESSED_BYTES, MAX_TAR_ENTRY_DECOMPRESSED_BYTES,
        is_safe_extract_path,
    },
    limits::ResourceLimits,
    scan_zip::can_be_file_path,
};

const MAX_MEMBER_MEMORY: usize = 1024 * 1024;
const MAX_RETAINED_MEMORY: usize = 16 * 1024 * 1024;
// Compressed TAR streams hold at most MAX_TAR_DECOMPRESSED_BYTES of file
// payloads plus headers/padding for up to MAX_TAR_ARCHIVE_ENTRIES entries.
const MAX_COMPRESSED_TAR_STREAM_BYTES: u64 = MAX_TAR_DECOMPRESSED_BYTES + 16 * 1024 * 1024;

enum TarCompression {
    Plain,
    Gzip,
    Bzip2,
    Xz,
}

impl TarCompression {
    fn for_path(path: &Path) -> Option<Self> {
        let extension = path.extension()?.to_str()?;
        if extension.eq_ignore_ascii_case("tar") {
            return Some(Self::Plain);
        }
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();
        if name.ends_with(".tgz") || name.ends_with(".tar.gz") || name.ends_with(".tar.gzip") {
            Some(Self::Gzip)
        } else if name.ends_with(".tar.bz2") || name.ends_with(".tar.bzip2") {
            Some(Self::Bzip2)
        } else if name.ends_with(".tar.xz") {
            Some(Self::Xz)
        } else {
            None
        }
    }
}

/// Parse a TAR directly from the opened input or its compression decoder.
/// `None` lets the caller use the existing extractor when streaming cannot
/// preserve its fallback or path handling.
#[doc(hidden)]
pub fn scan_tar(
    file: &mut File,
    path: &Path,
    resources: ResourceLimits,
) -> Result<Option<ScanArchive>> {
    let Some(compression) = TarCompression::for_path(path) else {
        return Ok(None);
    };
    file.rewind()?;
    // TAR reads headers and small members separately. Buffer the opened file
    // once, before the parser or decoder consumes the input.
    let mut buffered = BufReader::new(file);
    scan_tar_reader(&mut buffered, path, compression, resources)
}

/// Parse a resident TAR or compressed TAR without writing the input to a file.
#[doc(hidden)]
pub fn scan_tar_bytes(
    mut data: &[u8],
    path: &Path,
    resources: ResourceLimits,
) -> Result<Option<ScanArchive>> {
    let Some(compression) = TarCompression::for_path(path) else {
        return Ok(None);
    };
    if !can_be_file_path(path) {
        return Ok(None);
    }
    scan_tar_reader(&mut data, path, compression, resources)
}

fn scan_tar_reader(
    reader: &mut (dyn BufRead + Send),
    path: &Path,
    compression: TarCompression,
    resources: ResourceLimits,
) -> Result<Option<ScanArchive>> {
    match compression {
        TarCompression::Plain => scan_members(reader, path, resources, &RefCell::new(None))
            .map(|res| res.map(|(archive, _)| archive)),
        TarCompression::Gzip => {
            let mut decoder = GzDecoder::new(reader as &mut dyn BufRead);
            scan_wrapped(&mut decoder, path, resources)
        }
        TarCompression::Bzip2 => {
            let mut decoder = DecoderReader::new(reader as &mut dyn Read);
            scan_wrapped(&mut decoder, path, resources)
        }
        TarCompression::Xz => {
            let mut decoder = XzReader::new(reader as &mut dyn Read, true);
            scan_wrapped(&mut decoder, path, resources)
        }
    }
}

fn scan_wrapped(
    decoder: &mut dyn Read,
    path: &Path,
    resources: ResourceLimits,
) -> Result<Option<ScanArchive>> {
    scan_wrapped_with_cap(decoder, path, resources, MAX_COMPRESSED_TAR_STREAM_BYTES)
}

fn scan_wrapped_with_cap(
    decoder: &mut dyn Read,
    path: &Path,
    resources: ResourceLimits,
    max_stream_bytes: u64,
) -> Result<Option<ScanArchive>> {
    let raw = RefCell::new(Some(ScanArchiveBuffer::sparse()));
    let mut input = CaptureReader {
        inner: resources.reader(&mut *decoder, max_stream_bytes),
        raw: &raw,
        bytes_read: 0,
        error: None,
    };
    let members = scan_members(&mut input, path, resources, &raw)?;
    if let Some(error) = input.error.take() {
        return Err(error.into());
    }
    let Some((members, limit_exceeded)) = members else {
        return Ok(None);
    };
    let completed = match members {
        ScanArchive::Original => {
            // Retain the full capped stream when the TAR parser fails before
            // finding a complete member. A raw scan needs these exact bytes.
            io::copy(&mut input, &mut io::sink())?;
            let captured = raw.borrow_mut().take().expect("raw TAR fallback is still retained");
            Some(ScanArchive::Raw(captured.finish()?))
        }
        outcome => Some(outcome),
    };
    let bytes_read = input.bytes_read;
    drop(input);

    // When a valid TAR member exceeded extraction limits we stopped early on
    // purpose; do not decompress multi-GiB skipped payloads just to reach EOF.
    if !limit_exceeded {
        // Drain any trailing padding/checksum bytes within the remaining
        // decompression budget so a high-ratio compressed tail cannot burn CPU
        // past the configured cap.
        if let Some(cap) = resources.limit(max_stream_bytes) {
            let remaining = cap.saturating_sub(bytes_read);
            let mut bounded = decoder.take(remaining.saturating_add(1));
            let drained = io::copy(&mut bounded, &mut io::sink())?;
            if drained > remaining {
                anyhow::bail!(
                    "compressed TAR stream {} exceeded {cap} byte decompression budget",
                    path.display()
                );
            }
        } else {
            io::copy(decoder, &mut io::sink())?;
        }
    }
    Ok(completed)
}

struct CaptureReader<'a, R> {
    inner: R,
    raw: &'a RefCell<Option<ScanArchiveBuffer>>,
    bytes_read: u64,
    error: Option<io::Error>,
}

impl<R: Read> Read for CaptureReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let result = self.inner.read(buffer).and_then(|size| {
            self.bytes_read = self.bytes_read.saturating_add(size as u64);
            if let Some(raw) = self.raw.borrow_mut().as_mut() {
                raw.write_all(&buffer[..size])?;
            }
            Ok(size)
        });
        if let Err(error) = &result
            && error.kind() != io::ErrorKind::Interrupted
        {
            // The TAR parser treats errors as a truncated archive; a decoder
            // error must still trigger the original compressed-file fallback.
            self.error = Some(io::Error::new(error.kind(), error.to_string()));
        }
        result
    }
}

enum TarMemberData {
    Bytes(Vec<u8>),
    Spilled { offset: u64, len: usize },
}

#[derive(Debug)]
enum TarMemberError {
    Read(io::Error),
    Spill(io::Error),
}

fn copy_tar_member(
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    mut remaining: usize,
) -> Result<(), TarMemberError> {
    let mut buffer = [0; 32 * 1024];
    while remaining != 0 {
        let len = remaining.min(buffer.len());
        reader.read_exact(&mut buffer[..len]).map_err(TarMemberError::Read)?;
        writer.write_all(&buffer[..len]).map_err(TarMemberError::Spill)?;
        remaining -= len;
    }
    Ok(())
}

fn scan_members(
    reader: &mut dyn Read,
    path: &Path,
    resources: ResourceLimits,
    raw: &RefCell<Option<ScanArchiveBuffer>>,
) -> Result<Option<(ScanArchive, bool)>> {
    let mut archive = Archive::new(reader);
    let mut members = Vec::new();
    let mut retained_memory = 0usize;
    let mut spill = None;
    let mut spill_len = 0u64;
    let mut total = 0u64;
    let mut truncated = false;
    let mut limit_exceeded = false;

    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(error) => {
            log::debug!("Failed to open TAR archive path={} error={}", path.display(), error);
            return Ok(Some((ScanArchive::Original, false)));
        }
    };
    for (index, entry) in entries.enumerate() {
        if resources.reached(index, MAX_TAR_ARCHIVE_ENTRIES) {
            raw.borrow_mut().take();
            truncated = true;
            limit_exceeded = true;
            break;
        }
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                log::debug!("TAR archive ended early path={} error={}", path.display(), error);
                truncated = true;
                break;
            }
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = match entry.path() {
            Ok(name) => name.to_string_lossy().into_owned(),
            Err(error) => {
                log::debug!(
                    "Failed to read TAR member name path={} error={}",
                    path.display(),
                    error
                );
                truncated = true;
                break;
            }
        };
        let member_path = Path::new(&name);
        if !is_safe_extract_path(member_path) {
            log::debug!("Skipping unsafe TAR member path path={} member={}", path.display(), name);
            continue;
        }
        if !can_be_file_path(member_path)
            || name.strip_suffix('.').unwrap_or(&name).ends_with(std::path::is_separator)
        {
            return Ok(None);
        }

        let size = entry.size();
        if resources.exceeds(size, MAX_TAR_ENTRY_DECOMPRESSED_BYTES)
            || resources.exceeds(size, MAX_TAR_DECOMPRESSED_BYTES.saturating_sub(total))
        {
            // A valid TAR member exceeds the extraction budget. Release any raw
            // fallback buffer and stop reading immediately so oversized
            // compressed entries are neither streamed to skip nor re-expanded.
            raw.borrow_mut().take();
            truncated = true;
            limit_exceeded = true;
            break;
        }

        // Stop retaining the raw stream once a member is eligible. On an
        // incomplete first member, retry through the existing extractor to
        // preserve raw fallback without spooling successful TARs.
        let released_raw = raw.borrow_mut().take().is_some();
        let memory = MAX_RETAINED_MEMORY.saturating_sub(retained_memory).min(MAX_MEMBER_MEMORY);
        let len = usize::try_from(size).context("TAR member is too large to address")?;
        let result = if len <= memory {
            let mut bytes = vec![0; len];
            entry
                .read_exact(&mut bytes)
                .map(|()| TarMemberData::Bytes(bytes))
                .map_err(TarMemberError::Read)
        } else {
            let file = match &mut spill {
                Some(file) => file,
                None => spill.insert(tempfile::tempfile().context("Failed to create TAR spill")?),
            };
            copy_tar_member(&mut entry, file, len)
                .map(|()| TarMemberData::Spilled { offset: spill_len, len })
        };
        let data = match result {
            Ok(data) => data,
            Err(TarMemberError::Spill(error)) => {
                return Err(error).with_context(|| format!("Failed to spill TAR member {name}"));
            }
            Err(TarMemberError::Read(error)) => {
                log::debug!(
                    "Failed to read TAR member path={} member={} error={}",
                    path.display(),
                    name,
                    error
                );
                if released_raw {
                    return Ok(None);
                }
                truncated = true;
                break;
            }
        };
        match &data {
            TarMemberData::Bytes(bytes) => retained_memory += bytes.capacity(),
            TarMemberData::Spilled { .. } => spill_len += size,
        }
        members.push((format!("{}!{name}", path.display()), data));
        total = total.saturating_add(size);
    }

    if truncated && !limit_exceeded && members.is_empty() {
        return Ok(Some((ScanArchive::Original, false)));
    }
    let members = members.into_iter().filter_map(move |(name, data)| {
        let data = match data {
            TarMemberData::Bytes(bytes) => ScanArchiveData::Bytes(bytes),
            TarMemberData::Spilled { offset, len } => {
                let file = spill.as_mut().expect("spilled TAR members share a temporary file");
                // The private spool is never modified after parsing. Every
                // range refers to a complete write and can be mapped on demand.
                let mapped =
                    unsafe { memmap2::MmapOptions::new().offset(offset).len(len).map(&*file) };
                match mapped {
                    Ok(mapped) => ScanArchiveData::Mapped(mapped),
                    Err(error) => {
                        log::debug!(
                            "Failed to map spilled TAR member member={} error={}",
                            name,
                            error
                        );
                        let mut bytes = vec![0; len];
                        if let Err(error) = file
                            .seek(SeekFrom::Start(offset))
                            .and_then(|_| file.read_exact(&mut bytes))
                        {
                            log::debug!(
                                "Failed to read spilled TAR member member={} error={}",
                                name,
                                error
                            );
                            return None;
                        }
                        ScanArchiveData::Bytes(bytes)
                    }
                }
            }
        };
        Some(ScanArchiveMember { name, data })
    });
    Ok(Some((ScanArchive::Members(Box::new(members)), limit_exceeded)))
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Cursor, Read, Seek, Write},
        path::Path,
    };

    use flate2::{Compression, write::GzEncoder};

    use super::{
        MAX_MEMBER_MEMORY, MAX_RETAINED_MEMORY, ScanArchive, ScanArchiveData, TarMemberError,
        copy_tar_member, scan_tar, scan_tar_bytes,
    };

    // Bzip2-compressed USTAR with the same repeated member names and payloads as
    // archive_bytes(). The bzip2 dependency provides decoding only.
    const BZIP2_REPEATED_MEMBERS: &[u8] = &[
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x8e, 0x77, 0x6d, 0xc5, 0x00,
        0x00, 0x90, 0xfb, 0x80, 0xc9, 0x80, 0x00, 0x40, 0x40, 0x01, 0xf7, 0x00, 0x40, 0x00, 0x6f,
        0x21, 0x9e, 0x60, 0x08, 0x48, 0x20, 0x00, 0x72, 0x12, 0x94, 0x01, 0xea, 0x00, 0x00, 0x69,
        0xa7, 0x94, 0x0a, 0x94, 0x44, 0x0f, 0x50, 0xd3, 0x46, 0x80, 0xd0, 0x0f, 0xde, 0x56, 0x2a,
        0xad, 0x01, 0xce, 0xf9, 0x22, 0x30, 0xe1, 0x9a, 0xad, 0x65, 0xdc, 0x76, 0xac, 0xd4, 0x88,
        0xa0, 0xa4, 0xf8, 0xd8, 0xc1, 0x79, 0x2f, 0x50, 0x8c, 0x95, 0x45, 0x5c, 0x93, 0x2d, 0xcb,
        0x2b, 0x8b, 0x4a, 0x62, 0xed, 0x9d, 0x1e, 0xae, 0x75, 0x4e, 0x34, 0x23, 0xd3, 0xa9, 0x18,
        0x9f, 0x5a, 0x2c, 0x18, 0xa8, 0x73, 0x14, 0x30, 0x18, 0x71, 0x4a, 0xcd, 0x04, 0x40, 0xfc,
        0x5d, 0xc9, 0x14, 0xe1, 0x42, 0x42, 0x39, 0xdd, 0xb7, 0x14,
    ];

    fn archive_bytes() -> anyhow::Result<Vec<u8>> {
        let mut archive = tar::Builder::new(Vec::new());
        for bytes in [b"first".as_slice(), b"second".as_slice()] {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(bytes.len() as u64);
            archive.append_data(&mut header, "nested/entry.txt", bytes)?;
        }
        Ok(archive.into_inner()?)
    }

    fn gzip(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes)?;
        Ok(encoder.finish()?)
    }

    #[test]
    fn compressed_tar_drain_respects_decompression_budget() -> anyhow::Result<()> {
        let mut tar_with_tail = archive_bytes()?;
        // Append 64 KiB of trailing zeros past the valid TAR end-of-archive blocks.
        tar_with_tail.resize(tar_with_tail.len() + 64 * 1024, 0);
        let compressed = gzip(&tar_with_tail)?;
        let mut decoder = flate2::read::GzDecoder::new(Cursor::new(compressed));
        let err = match super::scan_wrapped_with_cap(
            &mut decoder,
            Path::new("bomb.tar.gz"),
            Default::default(),
            8 * 1024,
        ) {
            Err(err) => err,
            Ok(_) => panic!("expected decompression budget error"),
        };
        assert!(err.to_string().contains("decompression budget"), "{err}");
        Ok(())
    }

    #[test]
    fn long_message_names_stay_in_the_tar_stream() -> anyhow::Result<()> {
        let name = format!("mail/{}.msg", "x".repeat(260));
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        let payload = b"message";
        header.set_size(payload.len() as u64);
        archive.append_data(&mut header, &name, payload.as_slice())?;
        let data = archive.into_inner()?;
        let Some(ScanArchive::Members(mut members)) =
            scan_tar_bytes(&data, Path::new("mail.tar"), Default::default())?
        else {
            panic!("expected streamed TAR members");
        };
        let member = members.next().expect("message");
        assert_eq!(member.name, format!("mail.tar!{name}"));
        assert!(matches!(member.data, ScanArchiveData::Bytes(bytes) if bytes == payload));
        Ok(())
    }

    #[test]
    fn scans_repeated_tar_members_as_distinct_occurrences() -> anyhow::Result<()> {
        let archive = archive_bytes()?;
        let mut xz_enc =
            lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(1))?;
        xz_enc.write_all(&archive)?;
        let xz = xz_enc.finish()?;
        for (label, bytes) in [
            ("input.tgz", gzip(&archive)?),
            ("input.tar.bz2", BZIP2_REPEATED_MEMBERS.to_vec()),
            ("input.tar.xz", xz),
            ("input.tar", archive),
        ] {
            let mut file = tempfile::tempfile()?;
            file.write_all(&bytes)?;
            let path = Path::new(label);
            for archive in [
                scan_tar(&mut file, path, Default::default())?,
                scan_tar_bytes(&bytes, path, Default::default())?,
            ] {
                let Some(ScanArchive::Members(members)) = archive else {
                    panic!("expected TAR members");
                };
                let members: Vec<_> = members.collect();
                assert_eq!(members.len(), 2);
                for (member, expected) in
                    members.iter().zip([b"first".as_slice(), b"second".as_slice()])
                {
                    assert_eq!(member.name, format!("{label}!nested/entry.txt"));
                    let ScanArchiveData::Bytes(bytes) = &member.data else {
                        panic!("small TAR member should stay in memory");
                    };
                    assert_eq!(bytes, expected);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn declining_xz_member_unblocks_decoder_before_join() -> anyhow::Result<()> {
        // A regular file named "." requires the fallback extractor. Give the
        // decoder more data than the pipe can hold after we decline its header.
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        let payload = vec![0; 2 * 1024 * 1024];
        header.set_size(payload.len() as u64);
        archive.append_data(&mut header, ".", payload.as_slice())?;
        let mut xz_enc =
            lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(1))?;
        xz_enc.write_all(&archive.into_inner()?)?;
        let xz = xz_enc.finish()?;

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = scan_tar_bytes(&xz, Path::new("input.tar.xz"), Default::default());
            let _ = tx.send(result.map(|archive| archive.is_none()));
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(10))??);
        worker.join().unwrap();
        Ok(())
    }

    #[test]
    fn malformed_tar_header_preserves_the_raw_decoded_byte_stream() -> anyhow::Result<()> {
        let malformed = b"an incomplete TAR header";
        let compressed = gzip(malformed)?;
        let path = Path::new("input.tgz");
        let mut file = tempfile::tempfile()?;
        file.write_all(&compressed)?;
        for archive in [
            scan_tar(&mut file, path, Default::default())?,
            scan_tar_bytes(&compressed, path, Default::default())?,
        ] {
            let Some(ScanArchive::Raw(ScanArchiveData::Bytes(raw))) = archive else {
                panic!("expected exact raw fallback for malformed TAR");
            };
            assert_eq!(raw, malformed);
        }
        Ok(())
    }

    #[test]
    fn malformed_plain_tar_preserves_the_original_file_fallback() -> anyhow::Result<()> {
        let malformed = b"an incomplete TAR header";
        let path = Path::new("input.tar");
        let mut file = tempfile::tempfile()?;
        file.write_all(malformed)?;
        assert!(matches!(
            scan_tar(&mut file, path, Default::default())?,
            Some(ScanArchive::Original)
        ));
        assert!(matches!(
            scan_tar_bytes(malformed, path, Default::default())?,
            Some(ScanArchive::Original)
        ));
        file.rewind()?;
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)?;
        assert_eq!(raw, malformed);
        Ok(())
    }

    #[test]
    fn shared_spill_yields_more_than_32_members_with_exact_contents() -> anyhow::Result<()> {
        let mut encoder = GzEncoder::new(tempfile::tempfile()?, Compression::fast());
        let mut archive = tar::Builder::new(&mut encoder);
        let large = vec![b'a'; MAX_MEMBER_MEMORY];
        let in_memory = MAX_RETAINED_MEMORY / MAX_MEMBER_MEMORY;
        for index in 0..in_memory + 1 {
            let mut header = tar::Header::new_gnu();
            header.set_size(large.len() as u64);
            archive.append_data(&mut header, format!("large-{index}.txt"), large.as_slice())?;
        }
        for index in 0..40 {
            let mut header = tar::Header::new_gnu();
            let contents = [index as u8, b'!', b'\n'];
            header.set_size(contents.len() as u64);
            archive.append_data(&mut header, format!("small-{index}.txt"), contents.as_slice())?;
        }
        archive.finish()?;
        drop(archive);

        let mut file = encoder.finish()?;
        let Some(ScanArchive::Members(members)) =
            scan_tar(&mut file, Path::new("spilled.tgz"), Default::default())?
        else {
            panic!("expected streaming TAR extraction to handle the whole archive");
        };
        let members: Vec<_> = members.collect();
        assert_eq!(members.len(), in_memory + 1 + 40);
        let ScanArchiveData::Mapped(mapped) = &members[in_memory].data else {
            panic!("expected a spilled large member");
        };
        assert_eq!(mapped[..], large);
        for (index, member) in members[in_memory + 1..].iter().enumerate() {
            assert_eq!(member.name, format!("spilled.tgz!small-{index}.txt"));
            let ScanArchiveData::Mapped(mapped) = &member.data else {
                panic!("expected a spilled small member");
            };
            assert_eq!(mapped[..], [index as u8, b'!', b'\n']);
        }
        Ok(())
    }

    #[test]
    fn distinguishes_tar_spill_errors_from_incomplete_input() {
        struct FailedSpill;

        impl Write for FailedSpill {
            fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::StorageFull, "spill write failed"))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        assert!(matches!(
            copy_tar_member(&mut &b"tar"[..], &mut FailedSpill, 3),
            Err(TarMemberError::Spill(error)) if error.kind() == io::ErrorKind::StorageFull
        ));
        assert!(matches!(
            copy_tar_member(&mut &b"ta"[..], &mut FailedSpill, 3),
            Err(TarMemberError::Read(error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[test]
    fn invalid_gzip_trailer_discards_completed_tar_members() -> anyhow::Result<()> {
        let mut compressed = gzip(&archive_bytes()?)?;
        let checksum = compressed.len() - 8;
        compressed[checksum] ^= 1;
        let mut file = tempfile::tempfile()?;
        file.write_all(&compressed)?;
        let path = Path::new("input.tgz");
        assert!(scan_tar(&mut file, path, Default::default()).is_err());
        assert!(scan_tar_bytes(&compressed, path, Default::default()).is_err());
        Ok(())
    }

    #[test]
    fn oversized_tar_member_stops_immediately_without_raw_fallback() -> anyhow::Result<()> {
        // Craft a valid 512-byte USTAR header advertising a 2 GiB member
        // (matching Helm corrupted_chart.tgz) followed by only 4 KiB of zeros.
        // Bounded scanning must stop on the header without reading the body or
        // returning a raw fallback stream.
        let mut header = tar::Header::new_ustar();
        header.set_path("test/Chart.yaml")?;
        header.set_mode(0o644);
        header.set_size(2 * 1024 * 1024 * 1024 - 1);
        header.set_cksum();
        let mut raw_tar = Vec::with_capacity(512 + 4096);
        raw_tar.extend_from_slice(header.as_bytes());
        raw_tar.resize(512 + 4096, 0);

        let compressed = gzip(&raw_tar)?;
        let path = Path::new("corrupted_chart.tgz");
        let mut file = tempfile::tempfile()?;
        file.write_all(&compressed)?;
        for archive in [
            scan_tar(&mut file, path, Default::default())?,
            scan_tar_bytes(&compressed, path, Default::default())?,
        ] {
            let Some(ScanArchive::Members(members)) = archive else {
                panic!("expected bounded empty member stream, not raw fallback");
            };
            assert_eq!(members.count(), 0);
        }
        Ok(())
    }
}

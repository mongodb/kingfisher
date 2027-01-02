use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::ExtractionLimitExceeded;
use crate::{ScanControl, archive::limits::ResourceLimits};
use log::debug;

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_HEADER_LEN: usize = 100;
const WAL_HEADER_LEN: usize = 32;
const WAL_FRAME_HEADER_LEN: usize = 24;
const WAL_MAGIC_LE: u32 = 0x377f_0682;
const WAL_MAGIC_BE: u32 = 0x377f_0683;
const WAL_FORMAT_VERSION: u32 = 3_007_000;

const PAGE_TYPE_INDEX_INTERIOR: u8 = 0x02;
const PAGE_TYPE_TABLE_INTERIOR: u8 = 0x05;
const PAGE_TYPE_INDEX_LEAF: u8 = 0x0a;
const PAGE_TYPE_TABLE_LEAF: u8 = 0x0d;

const MAX_ROWS_PER_TABLE: usize = 100_000;
const MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
const MAX_COLUMNS: usize = 2000;
const MAX_BTREE_DEPTH: usize = 128;
const MAX_SCHEMA_TABLES: usize = 65_536;
const MAX_WAL_FRAMES: usize = 65_536;
const CHUNK_BYTES: usize = 4096;

/// Extract all user tables from a SQLite database as SQL text.
///
/// Returns a vec of `(logical_name, sql_text)` pairs, one per table.
/// Each entry contains the CREATE TABLE statement followed by INSERT
/// statements with explicit column names so that keyword-based secret
/// detectors can match column names like "api_key" near their values.
pub fn extract_sqlite_contents_with_limits(
    path: &Path,
    resources: ResourceLimits,
) -> Result<Vec<(String, Vec<u8>)>> {
    extract_sqlite_contents_with_limits_status(path, resources).map(|(tables, _)| tables)
}

/// An extracted SQLite table name paired with its serialized row contents.
pub type SqliteTableDump = (String, Vec<u8>);

/// Extract all user tables from a SQLite database together with whether
/// extraction completed without skipping tables or truncating due to errors/limits.
///
/// When the returned boolean is `false`, callers should also scan the raw file
/// bytes so decoy tables cannot mask secrets in corrupt or truncated tables.
pub fn extract_sqlite_contents_with_limits_status(
    path: &Path,
    resources: ResourceLimits,
) -> Result<(Vec<SqliteTableDump>, bool)> {
    extract_sqlite(path, resources, MAX_TOTAL_BYTES, false, &ScanControl::default()).inspect_err(
        |err| {
            debug!("Failed to extract SQLite database {}: {err:#}", path.display());
        },
    )
}

/// Dump a database with a strict aggregate output budget and cooperative control.
/// Budget exhaustion and interruption return errors, never a partial table set.
/// Databases are parsed read-only without executing SQL, triggers, views, or virtual tables.
pub fn extract_sqlite_contents_with_budget(
    path: &Path,
    max_bytes: usize,
    control: &ScanControl,
) -> Result<Vec<SqliteTableDump>> {
    let result = extract_sqlite(
        path,
        ResourceLimits::default(),
        max_bytes.min(MAX_TOTAL_BYTES),
        true,
        control,
    )
    .map(|(tables, _)| tables);
    control.check()?;
    result
}

pub fn extract_sqlite_contents(path: &Path) -> Result<Vec<SqliteTableDump>> {
    extract_sqlite_contents_with_limits(path, ResourceLimits::default())
}

fn extract_sqlite(
    path: &Path,
    resources: ResourceLimits,
    max_bytes: usize,
    strict_budget: bool,
    control: &ScanControl,
) -> Result<(Vec<SqliteTableDump>, bool)> {
    control.check()?;
    let max_wal_bytes = resources.limit(max_bytes).map(|b| b as u64);
    let mut db = SqliteDb::open_with_policy(path, max_wal_bytes, strict_budget, control)
        .with_context(|| format!("Failed to open SQLite database: {}", path.display()))?;
    if db.is_empty {
        return Ok((Vec::new(), true));
    }

    let (tables, schema_incomplete) = list_user_tables_with_control_status(
        &mut db,
        resources.limit(max_bytes),
        strict_budget,
        control,
    )?;
    let mut complete = !db.wal_incomplete && !schema_incomplete;
    let mut results = Vec::new();
    let mut total_bytes = 0usize;
    for table in tables {
        control.check()?;
        if resources.reached(total_bytes, max_bytes) {
            if strict_budget {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            debug!(
                "SQLite extraction hit total size limit, skipping remaining tables in {}",
                path.display()
            );
            complete = false;
            break;
        }
        match dump_table_with_control(
            &mut db,
            &table.name,
            &table.sql,
            table.rootpage,
            max_bytes.saturating_sub(total_bytes),
            resources,
            strict_budget,
            control,
        ) {
            Ok((sql_text, table_incomplete)) => {
                if table_incomplete {
                    complete = false;
                }
                total_bytes += sql_text.len();
                results.push((format!("{}.sql", table.name), sql_text.into_bytes()));
            }
            Err(err) => {
                if err.downcast_ref::<crate::ScanAborted>().is_some() {
                    return Err(err);
                }
                control.check()?;
                if strict_budget {
                    return Err(err);
                }
                complete = false;
                debug!("Skipping SQLite table '{}' from {}: {err:#}", table.name, path.display());
            }
        }
    }
    control.check()?;
    Ok((results, complete))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

#[derive(Debug)]
struct SchemaTable {
    name: String,
    rootpage: u32,
    sql: String,
}

struct SqliteDb {
    file: File,
    wal_file: Option<File>,
    wal_pages: HashMap<u32, u64>,
    wal_incomplete: bool,
    is_empty: bool,
    page_size: usize,
    usable_size: usize,
    total_pages: u32,
    encoding: TextEncoding,
}

impl SqliteDb {
    #[cfg(test)]
    fn open(path: &Path, control: &ScanControl) -> Result<Self> {
        Self::open_with_policy(path, Some(MAX_TOTAL_BYTES as u64), false, control)
    }

    fn open_with_policy(
        path: &Path,
        max_wal_bytes: Option<u64>,
        strict_budget: bool,
        control: &ScanControl,
    ) -> Result<Self> {
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len == 0 {
            return Ok(Self {
                file,
                wal_file: None,
                wal_pages: HashMap::new(),
                wal_incomplete: false,
                is_empty: true,
                page_size: 4096,
                usable_size: 4096,
                total_pages: 0,
                encoding: TextEncoding::Utf8,
            });
        }
        if file_len < SQLITE_HEADER_LEN as u64 {
            bail!("file too small to be a SQLite 3 database ({file_len} bytes)");
        }

        let mut hdr = [0u8; SQLITE_HEADER_LEN];
        file.read_exact(&mut hdr)?;
        if &hdr[..16] != SQLITE_HEADER_MAGIC {
            bail!("invalid SQLite 3 header magic");
        }

        let raw_page_size = u16::from_be_bytes([hdr[16], hdr[17]]);
        let page_size = if raw_page_size == 1 {
            65536usize
        } else {
            let ps = usize::from(raw_page_size);
            if !(512..=32768).contains(&ps) || !ps.is_power_of_two() {
                bail!("invalid SQLite page size: {ps}");
            }
            ps
        };

        let reserved = usize::from(hdr[20]);
        let usable_size = page_size
            .checked_sub(reserved)
            .filter(|&u| u >= 480)
            .ok_or_else(|| anyhow::anyhow!("invalid SQLite usable page size"))?;

        if hdr[21] != 64 || hdr[22] != 32 || hdr[23] != 32 {
            bail!("invalid SQLite payload fraction constants");
        }

        if file_len < page_size as u64 {
            bail!(
                "truncated SQLite database: file shorter than page size ({file_len} < {page_size})"
            );
        }

        let file_pages = u32::try_from(file_len / page_size as u64).unwrap_or(u32::MAX);
        let (mut wal_file, wal_pages, wal_db_size, wal_incomplete) =
            match load_wal_overlay(path, page_size, max_wal_bytes, strict_budget, control) {
                Ok(overlay) => overlay,
                Err(err)
                    if err.is::<crate::ScanAborted>()
                        || (strict_budget && err.is::<ExtractionLimitExceeded>()) =>
                {
                    return Err(err);
                }
                Err(err) => {
                    debug!("Ignoring SQLite WAL overlay for {}: {err:#}", path.display());
                    (None, HashMap::new(), 0, true)
                }
            };

        // The main header can still have encoding zero if the first schema
        // transaction has committed but has not been checkpointed yet.
        if let (Some(wal), Some(&offset)) = (wal_file.as_mut(), wal_pages.get(&1)) {
            wal.seek(SeekFrom::Start(offset))?;
            wal.read_exact(&mut hdr)?;
        }
        let encoding = match u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]) {
            0 | 1 => TextEncoding::Utf8,
            2 => TextEncoding::Utf16Le,
            3 => TextEncoding::Utf16Be,
            other => bail!("unsupported SQLite text encoding: {other}"),
        };
        let total_pages = if wal_db_size == 0 { file_pages } else { wal_db_size };
        if total_pages == 0 {
            bail!("SQLite database has zero pages");
        }

        Ok(Self {
            file,
            wal_file,
            wal_pages,
            wal_incomplete,
            is_empty: false,
            page_size,
            usable_size,
            total_pages,
            encoding,
        })
    }

    fn read_page(&mut self, pgno: u32, buf: &mut Vec<u8>) -> Result<()> {
        if pgno == 0 || pgno > self.total_pages {
            bail!("SQLite page number {pgno} out of range (total pages: {})", self.total_pages);
        }
        buf.resize(self.page_size, 0);
        if let (Some(wal), Some(&offset)) = (self.wal_file.as_mut(), self.wal_pages.get(&pgno)) {
            wal.seek(SeekFrom::Start(offset))?;
            wal.read_exact(buf)?;
            return Ok(());
        }
        let offset = u64::from(pgno - 1)
            .checked_mul(self.page_size as u64)
            .ok_or_else(|| anyhow::anyhow!("SQLite page offset overflow"))?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)?;
        Ok(())
    }
}

fn wal_sidecar_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

fn wal_checksum(data: &[u8], initial: (u32, u32), big_endian: bool) -> (u32, u32) {
    let (mut s0, mut s1) = initial;
    for chunk in data.as_chunks::<8>().0 {
        let (x0, x1) = if big_endian {
            (
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        } else {
            (
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

fn open_regular_wal_no_symlink(wal_path: &Path) -> Option<(File, u64)> {
    let lmeta = std::fs::symlink_metadata(wal_path).ok()?;
    if !lmeta.file_type().is_file() {
        // Reject symlinks, FIFOs, sockets, device nodes, and directories so a
        // repository-controlled `<db>-wal` sidecar cannot read files outside the scan root.
        return None;
    }
    let wal = File::open(wal_path).ok()?;
    let fmeta = wal.metadata().ok()?;
    if !fmeta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return None;
        }
    }
    Some((wal, fmeta.len()))
}

type WalOverlay = (Option<File>, HashMap<u32, u64>, u32, bool);

fn load_wal_overlay(
    db_path: &Path,
    expected_page_size: usize,
    max_wal_bytes: Option<u64>,
    strict_budget: bool,
    control: &ScanControl,
) -> Result<WalOverlay> {
    let wal_path = wal_sidecar_path(db_path);
    let Some((mut wal, wal_len)) = open_regular_wal_no_symlink(&wal_path) else {
        return Ok((None, HashMap::new(), 0, false));
    };
    if wal_len < WAL_HEADER_LEN as u64 {
        return Ok((None, HashMap::new(), 0, false));
    }

    let mut hdr = [0u8; WAL_HEADER_LEN];
    wal.read_exact(&mut hdr)?;
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let big_endian = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        _ => return Ok((None, HashMap::new(), 0, false)),
    };
    let format_version = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let wal_page_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if format_version != WAL_FORMAT_VERSION || wal_page_size != expected_page_size {
        return Ok((None, HashMap::new(), 0, false));
    }
    let salt1 = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let salt2 = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let expected_ck = (
        u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]),
        u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]),
    );
    let mut running_ck = wal_checksum(&hdr[..24], (0, 0), big_endian);
    if running_ck != expected_ck {
        return Ok((None, HashMap::new(), 0, false));
    }

    let frame_size = (WAL_FRAME_HEADER_LEN + expected_page_size) as u64;
    let mut offset = WAL_HEADER_LEN as u64;
    let mut committed = HashMap::new();
    let mut pending: Vec<(u32, u64)> = Vec::new();
    let mut db_size = 0u32;
    let mut frame_hdr = [0u8; WAL_FRAME_HEADER_LEN];
    let mut page_buf = vec![0u8; expected_page_size];
    let mut frames_read = 0usize;
    let mut wal_incomplete = false;
    let effective_wal_limit = max_wal_bytes.map(|cap| cap.min(wal_len)).unwrap_or(wal_len);
    if max_wal_bytes.is_some_and(|cap| wal_len > cap) {
        if strict_budget {
            return Err(ExtractionLimitExceeded::Bytes.into());
        }
        wal_incomplete = true;
    }

    while offset.saturating_add(frame_size) <= effective_wal_limit {
        control.check()?;
        if frames_read >= MAX_WAL_FRAMES {
            if strict_budget {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            wal_incomplete = true;
            break;
        }
        frames_read += 1;
        if wal.read_exact(&mut frame_hdr).is_err() || wal.read_exact(&mut page_buf).is_err() {
            wal_incomplete = true;
            break;
        }
        let pgno = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        let commit_db_size =
            u32::from_be_bytes([frame_hdr[4], frame_hdr[5], frame_hdr[6], frame_hdr[7]]);
        let f_salt1 =
            u32::from_be_bytes([frame_hdr[8], frame_hdr[9], frame_hdr[10], frame_hdr[11]]);
        let f_salt2 =
            u32::from_be_bytes([frame_hdr[12], frame_hdr[13], frame_hdr[14], frame_hdr[15]]);
        if pgno == 0 || f_salt1 != salt1 || f_salt2 != salt2 {
            break;
        }
        let f_ck = (
            u32::from_be_bytes([frame_hdr[16], frame_hdr[17], frame_hdr[18], frame_hdr[19]]),
            u32::from_be_bytes([frame_hdr[20], frame_hdr[21], frame_hdr[22], frame_hdr[23]]),
        );
        let ck = wal_checksum(&frame_hdr[..8], running_ck, big_endian);
        let ck = wal_checksum(&page_buf, ck, big_endian);
        if ck != f_ck {
            break;
        }
        running_ck = ck;
        let data_offset = offset + WAL_FRAME_HEADER_LEN as u64;
        pending.push((pgno, data_offset));
        if commit_db_size > 0 {
            db_size = commit_db_size;
            for (p, off) in pending.drain(..) {
                committed.insert(p, off);
            }
        }
        offset += frame_size;
    }

    if committed.is_empty() {
        Ok((None, committed, 0, wal_incomplete))
    } else {
        Ok((Some(wal), committed, db_size, wal_incomplete))
    }
}

fn read_varint(buf: &[u8]) -> Result<(u64, usize)> {
    let mut val = 0u64;
    for (i, &byte) in buf.iter().take(9).enumerate() {
        if i == 8 {
            val = (val << 8) | u64::from(byte);
            return Ok((val, 9));
        }
        val = (val << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok((val, i + 1));
        }
    }
    bail!("truncated SQLite varint");
}

fn local_payload_size(payload_len: usize, usable_size: usize, is_table_leaf: bool) -> usize {
    let u = usable_size;
    let x = if is_table_leaf { u - 35 } else { ((u - 12) * 64 / 255) - 23 };
    if payload_len <= x {
        return payload_len;
    }
    let m = ((u - 12) * 32 / 255) - 23;
    let k = m + ((payload_len - m) % (u - 4));
    if k <= x { k } else { m }
}

fn serial_type_len(st: u64) -> Result<usize> {
    match st {
        0 | 8 | 9 => Ok(0),
        1 => Ok(1),
        2 => Ok(2),
        3 => Ok(3),
        4 => Ok(4),
        5 => Ok(6),
        6 | 7 => Ok(8),
        10 | 11 => bail!("reserved SQLite serial type {st}"),
        n if n >= 12 => {
            let len = if n % 2 == 0 { (n - 12) / 2 } else { (n - 13) / 2 };
            usize::try_from(len).map_err(|_| anyhow::anyhow!("SQLite field length overflow"))
        }
        _ => unreachable!(),
    }
}

struct CellPayload<'a> {
    inline: &'a [u8],
    total_len: usize,
    first_overflow: u32,
}

struct PayloadCursor<'a> {
    inline: &'a [u8],
    total_len: usize,
    first_overflow: u32,
    usable_size: usize,
    pos: usize,
    ovf_chain: Vec<u32>,
    ovf_visited: HashSet<u32>,
    cached_ovf_idx: Option<usize>,
    cached_ovf_buf: Vec<u8>,
}

impl<'a> PayloadCursor<'a> {
    fn new(payload: CellPayload<'a>, usable_size: usize) -> Self {
        Self {
            inline: payload.inline,
            total_len: payload.total_len,
            first_overflow: payload.first_overflow,
            usable_size,
            pos: 0,
            ovf_chain: Vec::new(),
            ovf_visited: HashSet::new(),
            cached_ovf_idx: None,
            cached_ovf_buf: Vec::new(),
        }
    }

    fn seek(&mut self, offset: usize) -> Result<()> {
        if offset > self.total_len {
            bail!("SQLite payload seek out of bounds ({offset} > {})", self.total_len);
        }
        self.pos = offset;
        Ok(())
    }

    fn load_overflow_index(
        &mut self,
        db: &mut SqliteDb,
        target_idx: usize,
        control: &ScanControl,
    ) -> Result<()> {
        if self.cached_ovf_idx == Some(target_idx) {
            return Ok(());
        }
        if target_idx < self.ovf_chain.len() {
            control.check()?;
            let pgno = self.ovf_chain[target_idx];
            db.read_page(pgno, &mut self.cached_ovf_buf)?;
            self.cached_ovf_idx = Some(target_idx);
            return Ok(());
        }

        let mut next_pgno = if self.ovf_chain.is_empty() {
            self.first_overflow
        } else {
            let last_idx = self.ovf_chain.len() - 1;
            if self.cached_ovf_idx != Some(last_idx) {
                control.check()?;
                let last_pgno = self.ovf_chain[last_idx];
                db.read_page(last_pgno, &mut self.cached_ovf_buf)?;
                self.cached_ovf_idx = Some(last_idx);
            }
            u32::from_be_bytes([
                self.cached_ovf_buf[0],
                self.cached_ovf_buf[1],
                self.cached_ovf_buf[2],
                self.cached_ovf_buf[3],
            ])
        };

        while self.ovf_chain.len() <= target_idx {
            control.check()?;
            if next_pgno == 0 {
                bail!("truncated SQLite overflow page chain");
            }
            if !self.ovf_visited.insert(next_pgno) {
                bail!("cyclic SQLite overflow page {next_pgno}");
            }
            db.read_page(next_pgno, &mut self.cached_ovf_buf)?;
            let idx = self.ovf_chain.len();
            self.ovf_chain.push(next_pgno);
            self.cached_ovf_idx = Some(idx);
            next_pgno = u32::from_be_bytes([
                self.cached_ovf_buf[0],
                self.cached_ovf_buf[1],
                self.cached_ovf_buf[2],
                self.cached_ovf_buf[3],
            ]);
        }
        Ok(())
    }

    fn read_chunk(
        &mut self,
        db: &mut SqliteDb,
        dst: &mut [u8],
        control: &ScanControl,
    ) -> Result<usize> {
        let remaining = self.total_len.saturating_sub(self.pos);
        if remaining == 0 || dst.is_empty() {
            return Ok(0);
        }
        let want = dst.len().min(remaining);
        let mut written = 0usize;
        while written < want {
            if self.pos < self.inline.len() {
                let avail = (self.inline.len() - self.pos).min(want - written);
                dst[written..written + avail]
                    .copy_from_slice(&self.inline[self.pos..self.pos + avail]);
                self.pos += avail;
                written += avail;
            } else {
                let ovf_chunk = self.usable_size - 4;
                let rel = self.pos - self.inline.len();
                let ovf_idx = rel / ovf_chunk;
                let ovf_off = rel % ovf_chunk;
                self.load_overflow_index(db, ovf_idx, control)?;
                let avail = (ovf_chunk - ovf_off).min(want - written);
                let src_start = 4 + ovf_off;
                dst[written..written + avail]
                    .copy_from_slice(&self.cached_ovf_buf[src_start..src_start + avail]);
                self.pos += avail;
                written += avail;
            }
        }
        Ok(written)
    }

    fn read_exact(
        &mut self,
        db: &mut SqliteDb,
        dst: &mut [u8],
        control: &ScanControl,
    ) -> Result<()> {
        let n = self.read_chunk(db, dst, control)?;
        if n != dst.len() {
            bail!("unexpected end of SQLite record payload");
        }
        Ok(())
    }

    fn read_varint(&mut self, db: &mut SqliteDb, control: &ScanControl) -> Result<(u64, usize)> {
        let mut val = 0u64;
        let mut byte = [0u8; 1];
        for i in 0..9 {
            self.read_exact(db, &mut byte, control)?;
            let b = byte[0];
            if i == 8 {
                val = (val << 8) | u64::from(b);
                return Ok((val, 9));
            }
            val = (val << 7) | u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                return Ok((val, i + 1));
            }
        }
        unreachable!()
    }
}

struct ParsedRecordHeader {
    serial_types: Vec<u64>,
    field_offsets: Vec<usize>,
}

fn parse_record_header(
    cursor: &mut PayloadCursor<'_>,
    db: &mut SqliteDb,
    max_columns: Option<usize>,
    control: &ScanControl,
) -> Result<ParsedRecordHeader> {
    cursor.seek(0)?;
    let (header_size_u64, mut header_read) = cursor.read_varint(db, control)?;
    let header_size = usize::try_from(header_size_u64)
        .map_err(|_| anyhow::anyhow!("SQLite record header size overflow"))?;
    if header_size < header_read || header_size > cursor.total_len {
        bail!("invalid SQLite record header size {header_size}");
    }

    let mut serial_types = Vec::new();
    let mut field_offsets = Vec::new();
    let mut data_offset = header_size;

    while header_read < header_size {
        let (st, n) = cursor.read_varint(db, control)?;
        header_read += n;
        if header_read > header_size {
            bail!("SQLite record header varint crosses header boundary");
        }
        if max_columns.is_some_and(|limit| serial_types.len() >= limit) {
            bail!("SQLite record exceeds maximum column count ({})", max_columns.unwrap());
        }
        let len = serial_type_len(st)?;
        let next_offset = data_offset
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("SQLite record payload length overflow"))?;
        if next_offset > cursor.total_len {
            bail!("SQLite record field extends past payload end");
        }
        serial_types.push(st);
        field_offsets.push(data_offset);
        data_offset = next_offset;
    }

    Ok(ParsedRecordHeader { serial_types, field_offsets })
}

fn decode_integer_field(
    cursor: &mut PayloadCursor<'_>,
    db: &mut SqliteDb,
    serial_type: u64,
    offset: usize,
    control: &ScanControl,
) -> Result<i64> {
    match serial_type {
        8 => Ok(0),
        9 => Ok(1),
        1..=6 => {
            cursor.seek(offset)?;
            let len = serial_type_len(serial_type)?;
            let mut buf = [0u8; 8];
            cursor.read_exact(db, &mut buf[..len], control)?;
            Ok(match serial_type {
                1 => i64::from(buf[0] as i8),
                2 => i64::from(i16::from_be_bytes([buf[0], buf[1]])),
                3 => {
                    let raw =
                        (u32::from(buf[0]) << 16) | (u32::from(buf[1]) << 8) | u32::from(buf[2]);
                    let signed = if raw & 0x0080_0000 != 0 {
                        (raw | 0xff00_0000) as i32
                    } else {
                        raw as i32
                    };
                    i64::from(signed)
                }
                4 => i64::from(i32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])),
                5 => {
                    let mut raw = 0u64;
                    for &b in &buf[..6] {
                        raw = (raw << 8) | u64::from(b);
                    }
                    if raw & 0x0000_8000_0000_0000 != 0 {
                        (raw | 0xffff_0000_0000_0000) as i64
                    } else {
                        raw as i64
                    }
                }
                6 => i64::from_be_bytes(buf),
                _ => unreachable!(),
            })
        }
        other => bail!("expected integer serial type, got {other}"),
    }
}

fn decode_text_field_bounded(
    cursor: &mut PayloadCursor<'_>,
    db: &mut SqliteDb,
    serial_type: u64,
    offset: usize,
    max_raw_bytes: Option<usize>,
    control: &ScanControl,
) -> Result<String> {
    if serial_type < 13 || serial_type.is_multiple_of(2) {
        bail!("expected TEXT serial type, got {serial_type}");
    }
    let len = serial_type_len(serial_type)?;
    if max_raw_bytes.is_some_and(|limit| len > limit) {
        return Err(ExtractionLimitExceeded::Bytes.into());
    }
    if len > cursor.total_len.saturating_sub(offset) {
        bail!("SQLite text field length ({len}) exceeds remaining record payload");
    }
    cursor.seek(offset)?;
    // Grow incrementally as bytes are verified from disk so crafted varints
    // cannot force a large upfront allocation on small or truncated databases.
    let mut raw = Vec::with_capacity(len.min(64 * 1024));
    let mut chunk = [0u8; CHUNK_BYTES];
    let mut read = 0usize;
    while read < len {
        control.check()?;
        let want = CHUNK_BYTES.min(len - read);
        cursor.read_exact(db, &mut chunk[..want], control)?;
        raw.extend_from_slice(&chunk[..want]);
        read += want;
    }
    Ok(match db.encoding {
        TextEncoding::Utf8 => String::from_utf8_lossy(&raw).into_owned(),
        TextEncoding::Utf16Le => decode_utf16_bytes(&raw, false),
        TextEncoding::Utf16Be => decode_utf16_bytes(&raw, true),
    })
}

fn decode_utf16_bytes(bytes: &[u8], big_endian: bool) -> String {
    let units =
        bytes.as_chunks::<2>().0.iter().map(|pair| {
            if big_endian { u16::from_be_bytes(*pair) } else { u16::from_le_bytes(*pair) }
        });
    let mut s: String = char::decode_utf16(units).map(|r| r.unwrap_or('\u{fffd}')).collect();
    if bytes.len() % 2 == 1 {
        s.push('\u{fffd}');
    }
    s
}

enum TraverseControl {
    Continue,
    Stop,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BTreeKind {
    Table,
    Index,
}

fn traverse_btree<F>(
    db: &mut SqliteDb,
    root_page: u32,
    expected_kind: BTreeKind,
    control: &ScanControl,
    visitor: &mut F,
) -> Result<()>
where
    F: FnMut(&mut SqliteDb, Option<i64>, CellPayload<'_>) -> Result<TraverseControl>,
{
    let mut visited = HashSet::new();
    traverse_btree_page(db, root_page, expected_kind, 0, &mut visited, control, visitor)?;
    Ok(())
}

fn traverse_btree_page<F>(
    db: &mut SqliteDb,
    pgno: u32,
    expected_kind: BTreeKind,
    depth: usize,
    visited: &mut HashSet<u32>,
    control: &ScanControl,
    visitor: &mut F,
) -> Result<TraverseControl>
where
    F: FnMut(&mut SqliteDb, Option<i64>, CellPayload<'_>) -> Result<TraverseControl>,
{
    control.check()?;
    if depth >= MAX_BTREE_DEPTH {
        bail!("SQLite B-tree exceeds maximum depth ({MAX_BTREE_DEPTH})");
    }
    if !visited.insert(pgno) {
        bail!("cyclic SQLite B-tree page {pgno}");
    }

    let mut page = Vec::new();
    db.read_page(pgno, &mut page)?;
    let usable = db.usable_size;
    let hdr_off = if pgno == 1 { SQLITE_HEADER_LEN } else { 0 };
    if hdr_off + 8 > usable {
        bail!("SQLite B-tree page {pgno} header out of bounds");
    }

    let page_type = page[hdr_off];
    let is_interior = match (expected_kind, page_type) {
        (BTreeKind::Table, PAGE_TYPE_TABLE_INTERIOR) => true,
        (BTreeKind::Table, PAGE_TYPE_TABLE_LEAF) => false,
        (BTreeKind::Index, PAGE_TYPE_INDEX_INTERIOR) => true,
        (BTreeKind::Index, PAGE_TYPE_INDEX_LEAF) => false,
        (_, other) => bail!("unexpected SQLite B-tree page type 0x{other:02x} on page {pgno}"),
    };

    let hdr_len = if is_interior { 12 } else { 8 };
    if hdr_off + hdr_len > usable {
        bail!("SQLite B-tree page {pgno} interior header out of bounds");
    }

    let cell_count = usize::from(u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]));
    let ptrs_start = hdr_off + hdr_len;
    let ptrs_end = ptrs_start
        .checked_add(cell_count * 2)
        .filter(|&end| end <= usable)
        .ok_or_else(|| anyhow::anyhow!("SQLite cell pointer array out of bounds on page {pgno}"))?;
    let mut seen_cells = HashSet::with_capacity(cell_count.min(256));

    match page_type {
        PAGE_TYPE_TABLE_INTERIOR => {
            for i in 0..cell_count {
                control.check()?;
                let ptr_off = ptrs_start + i * 2;
                let cell_off = usize::from(u16::from_be_bytes([page[ptr_off], page[ptr_off + 1]]));
                if cell_off < ptrs_end || cell_off + 4 > usable {
                    bail!("invalid SQLite interior table cell offset {cell_off} on page {pgno}");
                }
                if !seen_cells.insert(cell_off) {
                    bail!("duplicate SQLite cell offset {cell_off} on page {pgno}");
                }
                let child_pgno = u32::from_be_bytes([
                    page[cell_off],
                    page[cell_off + 1],
                    page[cell_off + 2],
                    page[cell_off + 3],
                ]);
                if matches!(
                    traverse_btree_page(
                        db,
                        child_pgno,
                        expected_kind,
                        depth + 1,
                        visited,
                        control,
                        visitor,
                    )?,
                    TraverseControl::Stop
                ) {
                    return Ok(TraverseControl::Stop);
                }
            }
            let right_child = u32::from_be_bytes([
                page[hdr_off + 8],
                page[hdr_off + 9],
                page[hdr_off + 10],
                page[hdr_off + 11],
            ]);
            traverse_btree_page(
                db,
                right_child,
                expected_kind,
                depth + 1,
                visited,
                control,
                visitor,
            )
        }
        PAGE_TYPE_TABLE_LEAF => {
            for i in 0..cell_count {
                control.check()?;
                let ptr_off = ptrs_start + i * 2;
                let cell_off = usize::from(u16::from_be_bytes([page[ptr_off], page[ptr_off + 1]]));
                if cell_off < ptrs_end || cell_off >= usable {
                    bail!("invalid SQLite leaf table cell offset {cell_off} on page {pgno}");
                }
                if !seen_cells.insert(cell_off) {
                    bail!("duplicate SQLite cell offset {cell_off} on page {pgno}");
                }
                let (payload_len_u64, n1) = read_varint(&page[cell_off..usable])?;
                let payload_len = usize::try_from(payload_len_u64)
                    .map_err(|_| anyhow::anyhow!("SQLite cell payload length overflow"))?;
                let rowid_off = cell_off + n1;
                if rowid_off >= usable {
                    bail!("truncated SQLite leaf table cell on page {pgno}");
                }
                let (rowid_u64, n2) = read_varint(&page[rowid_off..usable])?;
                let payload_start = rowid_off + n2;
                let local_len = local_payload_size(payload_len, usable, true);
                let payload_end =
                    payload_start.checked_add(local_len).filter(|&end| end <= usable).ok_or_else(
                        || anyhow::anyhow!("SQLite leaf table cell payload exceeds page {pgno}"),
                    )?;
                let first_overflow = if payload_len > local_len {
                    if payload_end + 4 > usable {
                        bail!(
                            "SQLite leaf table cell overflow pointer out of bounds on page {pgno}"
                        );
                    }
                    u32::from_be_bytes([
                        page[payload_end],
                        page[payload_end + 1],
                        page[payload_end + 2],
                        page[payload_end + 3],
                    ])
                } else {
                    0
                };
                let cell = CellPayload {
                    inline: &page[payload_start..payload_end],
                    total_len: payload_len,
                    first_overflow,
                };
                if matches!(visitor(db, Some(rowid_u64 as i64), cell)?, TraverseControl::Stop) {
                    return Ok(TraverseControl::Stop);
                }
            }
            Ok(TraverseControl::Continue)
        }
        PAGE_TYPE_INDEX_INTERIOR => {
            for i in 0..cell_count {
                control.check()?;
                let ptr_off = ptrs_start + i * 2;
                let cell_off = usize::from(u16::from_be_bytes([page[ptr_off], page[ptr_off + 1]]));
                if cell_off < ptrs_end || cell_off + 4 >= usable {
                    bail!("invalid SQLite interior index cell offset {cell_off} on page {pgno}");
                }
                if !seen_cells.insert(cell_off) {
                    bail!("duplicate SQLite cell offset {cell_off} on page {pgno}");
                }
                let child_pgno = u32::from_be_bytes([
                    page[cell_off],
                    page[cell_off + 1],
                    page[cell_off + 2],
                    page[cell_off + 3],
                ]);
                if matches!(
                    traverse_btree_page(
                        db,
                        child_pgno,
                        expected_kind,
                        depth + 1,
                        visited,
                        control,
                        visitor,
                    )?,
                    TraverseControl::Stop
                ) {
                    return Ok(TraverseControl::Stop);
                }
                let (payload_len_u64, n1) = read_varint(&page[cell_off + 4..usable])?;
                let payload_len = usize::try_from(payload_len_u64)
                    .map_err(|_| anyhow::anyhow!("SQLite index cell payload length overflow"))?;
                let payload_start = cell_off + 4 + n1;
                let local_len = local_payload_size(payload_len, usable, false);
                let payload_end = payload_start
                    .checked_add(local_len)
                    .filter(|&end| end <= usable)
                    .ok_or_else(|| {
                        anyhow::anyhow!("SQLite interior index cell payload exceeds page {pgno}")
                    })?;
                let first_overflow = if payload_len > local_len {
                    if payload_end + 4 > usable {
                        bail!(
                            "SQLite interior index cell overflow pointer out of bounds on page {pgno}"
                        );
                    }
                    u32::from_be_bytes([
                        page[payload_end],
                        page[payload_end + 1],
                        page[payload_end + 2],
                        page[payload_end + 3],
                    ])
                } else {
                    0
                };
                let cell = CellPayload {
                    inline: &page[payload_start..payload_end],
                    total_len: payload_len,
                    first_overflow,
                };
                if matches!(visitor(db, None, cell)?, TraverseControl::Stop) {
                    return Ok(TraverseControl::Stop);
                }
            }
            let right_child = u32::from_be_bytes([
                page[hdr_off + 8],
                page[hdr_off + 9],
                page[hdr_off + 10],
                page[hdr_off + 11],
            ]);
            traverse_btree_page(
                db,
                right_child,
                expected_kind,
                depth + 1,
                visited,
                control,
                visitor,
            )
        }
        PAGE_TYPE_INDEX_LEAF => {
            for i in 0..cell_count {
                control.check()?;
                let ptr_off = ptrs_start + i * 2;
                let cell_off = usize::from(u16::from_be_bytes([page[ptr_off], page[ptr_off + 1]]));
                if cell_off < ptrs_end || cell_off >= usable {
                    bail!("invalid SQLite leaf index cell offset {cell_off} on page {pgno}");
                }
                if !seen_cells.insert(cell_off) {
                    bail!("duplicate SQLite cell offset {cell_off} on page {pgno}");
                }
                let (payload_len_u64, n1) = read_varint(&page[cell_off..usable])?;
                let payload_len = usize::try_from(payload_len_u64)
                    .map_err(|_| anyhow::anyhow!("SQLite index leaf payload length overflow"))?;
                let payload_start = cell_off + n1;
                let local_len = local_payload_size(payload_len, usable, false);
                let payload_end =
                    payload_start.checked_add(local_len).filter(|&end| end <= usable).ok_or_else(
                        || anyhow::anyhow!("SQLite leaf index cell payload exceeds page {pgno}"),
                    )?;
                let first_overflow = if payload_len > local_len {
                    if payload_end + 4 > usable {
                        bail!(
                            "SQLite leaf index cell overflow pointer out of bounds on page {pgno}"
                        );
                    }
                    u32::from_be_bytes([
                        page[payload_end],
                        page[payload_end + 1],
                        page[payload_end + 2],
                        page[payload_end + 3],
                    ])
                } else {
                    0
                };
                let cell = CellPayload {
                    inline: &page[payload_start..payload_end],
                    total_len: payload_len,
                    first_overflow,
                };
                if matches!(visitor(db, None, cell)?, TraverseControl::Stop) {
                    return Ok(TraverseControl::Stop);
                }
            }
            Ok(TraverseControl::Continue)
        }
        _ => unreachable!(),
    }
}

/// List all user tables (excluding sqlite_* internal tables) along with
/// their root page number and CREATE TABLE SQL, ordered by name.
#[cfg(test)]
fn list_user_tables_with_control(
    db: &mut SqliteDb,
    max_bytes: Option<usize>,
    strict_budget: bool,
    control: &ScanControl,
) -> Result<Vec<SchemaTable>> {
    list_user_tables_with_control_status(db, max_bytes, strict_budget, control)
        .map(|(tables, _)| tables)
}

fn list_user_tables_with_control_status(
    db: &mut SqliteDb,
    max_bytes: Option<usize>,
    strict_budget: bool,
    control: &ScanControl,
) -> Result<(Vec<SchemaTable>, bool)> {
    let mut raw_tables: Vec<SchemaTable> = Vec::new();
    let mut raw_total = 0usize;
    let mut name_cutoff: Option<String> = None;
    let mut incomplete = false;
    let mut seen_tables = 0usize;
    let max_tables = max_bytes
        .map_or(MAX_SCHEMA_TABLES, |lim| MAX_SCHEMA_TABLES.min(lim.saturating_div(64).max(64)));
    let soft_cap = max_bytes.map(|limit| limit.saturating_mul(2).max(64 * 1024));
    let max_field_raw = max_bytes.map(|m| m.saturating_mul(2).saturating_add(4096));
    let usable_size = db.usable_size;

    traverse_btree(db, 1, BTreeKind::Table, control, &mut |db, _rowid, payload| {
        control.check()?;
        let mut cursor = PayloadCursor::new(payload, usable_size);
        let hdr = parse_record_header(&mut cursor, db, Some(MAX_COLUMNS), control)?;
        if hdr.serial_types.len() < 5 {
            return Ok(TraverseControl::Continue);
        }
        // sqlite_schema columns: (type, name, tbl_name, rootpage, sql)
        let obj_type = match hdr.serial_types[0] {
            st if st >= 13 && st % 2 == 1 => decode_text_field_bounded(
                &mut cursor,
                db,
                st,
                hdr.field_offsets[0],
                Some(64),
                control,
            )?,
            _ => return Ok(TraverseControl::Continue),
        };
        if obj_type != "table" {
            return Ok(TraverseControl::Continue);
        }

        let name = match hdr.serial_types[1] {
            st if st >= 13 && st % 2 == 1 => decode_text_field_bounded(
                &mut cursor,
                db,
                st,
                hdr.field_offsets[1],
                max_field_raw,
                control,
            )?,
            _ => return Ok(TraverseControl::Continue),
        };
        if name.as_bytes().get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"sqlite_")) {
            return Ok(TraverseControl::Continue);
        }
        if !strict_budget && name_cutoff.as_deref().is_some_and(|cutoff| name.as_str() >= cutoff) {
            incomplete = true;
            return Ok(TraverseControl::Continue);
        }

        let rootpage_i64 = match hdr.serial_types[3] {
            0 => 0,
            st @ (1..=6 | 8 | 9) => {
                decode_integer_field(&mut cursor, db, st, hdr.field_offsets[3], control)?
            }
            _ => 0,
        };
        let rootpage = u32::try_from(rootpage_i64).unwrap_or(0);

        let sql = match hdr.serial_types[4] {
            st if st >= 13 && st % 2 == 1 => decode_text_field_bounded(
                &mut cursor,
                db,
                st,
                hdr.field_offsets[4],
                max_field_raw,
                control,
            )?,
            _ => return Ok(TraverseControl::Continue),
        };

        seen_tables += 1;
        if seen_tables > max_tables {
            if strict_budget {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            incomplete = true;
            return Ok(TraverseControl::Stop);
        }

        let entry_bytes = name.len().saturating_add(sql.len());
        raw_total = raw_total.saturating_add(entry_bytes);
        if strict_budget && max_bytes.is_some_and(|limit| raw_total > limit) {
            return Err(ExtractionLimitExceeded::Bytes.into());
        }
        raw_tables.push(SchemaTable { name, rootpage, sql });

        if !strict_budget
            && let (Some(limit), Some(cap)) = (max_bytes, soft_cap)
            && raw_total > cap
        {
            kingfisher_core::sort_stable_by(&mut raw_tables, |a, b| a.name.cmp(&b.name));
            let mut kept_total = 0usize;
            let mut keep_len = raw_tables.len();
            for (idx, t) in raw_tables.iter().enumerate() {
                let next = kept_total.saturating_add(t.name.len()).saturating_add(t.sql.len());
                if next > limit {
                    keep_len = idx;
                    incomplete = true;
                    if name_cutoff.as_deref().is_none_or(|c| t.name.as_str() < c) {
                        name_cutoff = Some(t.name.clone());
                    }
                    break;
                }
                kept_total = next;
            }
            raw_tables.truncate(keep_len);
            raw_total = kept_total;
        }
        Ok(TraverseControl::Continue)
    })?;

    kingfisher_core::sort_stable_by(&mut raw_tables, |a, b| a.name.cmp(&b.name));

    let mut tables = Vec::with_capacity(raw_tables.len());
    let mut total = 0usize;
    for table in raw_tables {
        control.check()?;
        total = total.saturating_add(table.name.len()).saturating_add(table.sql.len());
        if max_bytes.is_some_and(|limit| total > limit) {
            if strict_budget {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            debug!(
                "SQLite schema listing exceeds max_bytes budget; skipping table '{}' and remaining tables",
                table.name
            );
            incomplete = true;
            break;
        }
        tables.push(table);
    }
    Ok((tables, incomplete))
}

#[derive(Debug, Clone)]
struct ColumnDef {
    name: String,
    default_sql: String,
}

#[derive(Debug)]
struct TableSchema {
    columns: Vec<ColumnDef>,
    without_rowid: bool,
    rowid_alias_col: Option<usize>,
    /// Maps declared column index -> physical slot index in the B-tree record.
    declared_to_record_slot: Vec<usize>,
}

#[derive(Debug, Clone)]
enum SqlToken {
    Ident { text: String, quoted: bool },
    StringLit(String),
    LParen,
    RParen,
    Comma,
    Other(String),
}

impl SqlToken {
    fn is_keyword(&self, kw: &str) -> bool {
        matches!(self, SqlToken::Ident { text, quoted: false } if text.eq_ignore_ascii_case(kw))
    }

    fn as_ident_text(&self) -> Option<&str> {
        match self {
            SqlToken::Ident { text, .. } | SqlToken::StringLit(text) => Some(text.as_str()),
            _ => None,
        }
    }
}

fn tokenize_sql(sql: &str) -> Vec<SqlToken> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment --
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment /* ... */
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        match b {
            b'(' => {
                tokens.push(SqlToken::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(SqlToken::RParen);
                i += 1;
            }
            b',' => {
                tokens.push(SqlToken::Comma);
                i += 1;
            }
            b'"' | b'`' => {
                let quote = b;
                i += 1;
                let mut text = String::new();
                while i < bytes.len() {
                    if bytes[i] == quote {
                        if i + 1 < bytes.len() && bytes[i + 1] == quote {
                            text.push(quote as char);
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        let ch = sql[i..].chars().next().unwrap();
                        text.push(ch);
                        i += ch.len_utf8();
                    }
                }
                tokens.push(SqlToken::Ident { text, quoted: true });
            }
            b'[' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                tokens.push(SqlToken::Ident { text: sql[start..i].to_string(), quoted: true });
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'\'' => {
                i += 1;
                let mut text = String::new();
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                            text.push('\'');
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        let ch = sql[i..].chars().next().unwrap();
                        text.push(ch);
                        i += ch.len_utf8();
                    }
                }
                tokens.push(SqlToken::StringLit(text));
            }
            b'x' | b'X' if i + 1 < bytes.len() && bytes[i + 1] == b'\'' => {
                let start = i;
                i += 2;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                tokens.push(SqlToken::Other(sql[start..i].to_string()));
            }
            _ if b.is_ascii_alphabetic() || b == b'_' || !b.is_ascii() => {
                let start = i;
                while i < bytes.len() {
                    let ch = sql[i..].chars().next().unwrap();
                    if ch.is_alphanumeric() || ch == '_' || ch == '$' || !ch.is_ascii() {
                        i += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                tokens.push(SqlToken::Ident { text: sql[start..i].to_string(), quoted: false });
            }
            _ if b.is_ascii_digit() || b == b'.' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                    if (bytes[i] == b'e' || bytes[i] == b'E')
                        && i + 1 < bytes.len()
                        && (bytes[i + 1] == b'+' || bytes[i + 1] == b'-')
                    {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                tokens.push(SqlToken::Other(sql[start..i].to_string()));
            }
            _ => {
                let ch = sql[i..].chars().next().unwrap();
                tokens.push(SqlToken::Other(ch.to_string()));
                i += ch.len_utf8();
            }
        }
    }
    tokens
}

fn is_column_constraint_start(tok: &SqlToken) -> bool {
    const KEYWORDS: &[&str] = &[
        "CONSTRAINT",
        "PRIMARY",
        "NOT",
        "NULL",
        "UNIQUE",
        "CHECK",
        "DEFAULT",
        "COLLATE",
        "REFERENCES",
        "GENERATED",
        "AS",
    ];
    KEYWORDS.iter().any(|kw| tok.is_keyword(kw))
}

fn is_table_constraint_start(tok: &SqlToken) -> bool {
    const KEYWORDS: &[&str] = &["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"];
    KEYWORDS.iter().any(|kw| tok.is_keyword(kw))
}

// ALTER TABLE ADD COLUMN leaves older records shorter than the schema. Read
// literal defaults, including parenthesized ones, without evaluating SQL.
fn literal_default(tokens: &[SqlToken]) -> Option<(String, usize)> {
    let depth = tokens.iter().take_while(|t| matches!(t, SqlToken::LParen)).count();
    let mut consumed = depth + 1;
    let value = match tokens.get(depth)? {
        t if t.is_keyword("NULL") => "NULL".to_owned(),
        t if t.is_keyword("TRUE") => "1".to_owned(),
        t if t.is_keyword("FALSE") => "0".to_owned(),
        SqlToken::StringLit(s) | SqlToken::Ident { text: s, quoted: true } => {
            format!("'{}'", s.replace('\'', "''"))
        }
        SqlToken::Other(sign) if sign == "-" || sign == "+" => {
            let SqlToken::Other(num) = tokens.get(consumed)? else { return None };
            consumed += 1;
            format!("{sign}{num}")
        }
        SqlToken::Other(lit) => lit.clone(),
        _ => return None,
    };
    if !tokens.get(consumed..consumed + depth)?.iter().all(|t| matches!(t, SqlToken::RParen)) {
        return None;
    }
    Some((value, consumed + depth))
}

fn parse_table_schema(create_sql: &str, max_columns: Option<usize>) -> Result<TableSchema> {
    let tokens = tokenize_sql(create_sql);
    let Some(open_idx) = tokens.iter().position(|t| matches!(t, SqlToken::LParen)) else {
        return Ok(TableSchema {
            columns: Vec::new(),
            without_rowid: false,
            rowid_alias_col: None,
            declared_to_record_slot: Vec::new(),
        });
    };

    // Find matching closing RParen for the column/constraint list.
    let mut depth = 0usize;
    let mut close_idx = None;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok {
            SqlToken::LParen => depth += 1,
            SqlToken::RParen => {
                depth -= 1;
                if depth == 0 {
                    close_idx = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close_idx) = close_idx else {
        bail!("unclosed CREATE TABLE column list");
    };

    // Check trailing table options (e.g. WITHOUT ROWID, STRICT).
    let trailing = &tokens[close_idx + 1..];
    let without_rowid =
        trailing.windows(2).any(|w| w[0].is_keyword("WITHOUT") && w[1].is_keyword("ROWID"));

    // Split items inside (...) at depth 0.
    let inner = &tokens[open_idx + 1..close_idx];
    let mut items: Vec<&[SqlToken]> = Vec::new();
    let mut item_start = 0usize;
    let mut paren_depth = 0usize;
    for (i, tok) in inner.iter().enumerate() {
        match tok {
            SqlToken::LParen => paren_depth += 1,
            SqlToken::RParen => paren_depth = paren_depth.saturating_sub(1),
            SqlToken::Comma if paren_depth == 0 => {
                items.push(&inner[item_start..i]);
                item_start = i + 1;
            }
            _ => {}
        }
    }
    if item_start < inner.len() {
        items.push(&inner[item_start..]);
    }

    struct RawColumn {
        name: String,
        is_exact_integer: bool,
        inline_pk: bool,
        inline_pk_desc: bool,
        is_virtual: bool,
        default_sql: String,
    }

    let mut raw_cols: Vec<RawColumn> = Vec::new();
    let mut table_pk_cols: Vec<String> = Vec::new();

    for item in items {
        if item.is_empty() {
            continue;
        }
        if is_table_constraint_start(&item[0]) {
            // Look for PRIMARY KEY (col1 [ASC|DESC], ...)
            let mut j = 0usize;
            while j + 2 < item.len() {
                if item[j].is_keyword("PRIMARY") && item[j + 1].is_keyword("KEY") {
                    if let Some(pk_open) =
                        item[j + 2..].iter().position(|t| matches!(t, SqlToken::LParen))
                    {
                        let start = j + 2 + pk_open + 1;
                        let mut d = 1usize;
                        let mut k = start;
                        let mut cur_col = None;
                        while k < item.len() && d > 0 {
                            match &item[k] {
                                SqlToken::LParen => d += 1,
                                SqlToken::RParen => {
                                    d -= 1;
                                    if d == 0 {
                                        if let Some(c) = cur_col.take() {
                                            table_pk_cols.push(c);
                                        }
                                        break;
                                    }
                                }
                                SqlToken::Comma if d == 1 => {
                                    if let Some(c) = cur_col.take() {
                                        table_pk_cols.push(c);
                                    }
                                }
                                tok if d == 1 && cur_col.is_none() => {
                                    cur_col = tok.as_ident_text().map(str::to_owned);
                                }
                                _ => {}
                            }
                            k += 1;
                        }
                    }
                    break;
                }
                j += 1;
            }
            continue;
        }

        let Some(col_name) = item[0].as_ident_text() else {
            continue;
        };

        // Parse declared type tokens before column constraints.
        let mut idx = 1usize;
        let mut type_tokens: Vec<&str> = Vec::new();
        let mut type_had_parens = false;
        while idx < item.len() && !is_column_constraint_start(&item[idx]) {
            match &item[idx] {
                SqlToken::LParen => {
                    type_had_parens = true;
                    let mut d = 1usize;
                    idx += 1;
                    while idx < item.len() && d > 0 {
                        match item[idx] {
                            SqlToken::LParen => d += 1,
                            SqlToken::RParen => d -= 1,
                            _ => {}
                        }
                        idx += 1;
                    }
                    break;
                }
                SqlToken::Ident { text, .. } | SqlToken::StringLit(text) => {
                    type_tokens.push(text.as_str());
                    idx += 1;
                }
                _ => {
                    idx += 1;
                }
            }
        }
        let is_exact_integer = !type_had_parens
            && type_tokens.len() == 1
            && type_tokens[0].eq_ignore_ascii_case("INTEGER");

        // Scan column constraints at depth 0.
        let mut inline_pk = false;
        let mut inline_pk_desc = false;
        let mut is_generated = false;
        let mut is_stored = false;
        let mut default_sql = "NULL".to_string();

        let mut d = 0usize;
        while idx < item.len() {
            match &item[idx] {
                SqlToken::LParen => {
                    d += 1;
                    idx += 1;
                }
                SqlToken::RParen => {
                    d = d.saturating_sub(1);
                    idx += 1;
                }
                tok if d == 0 => {
                    if tok.is_keyword("PRIMARY")
                        && idx + 1 < item.len()
                        && item[idx + 1].is_keyword("KEY")
                    {
                        inline_pk = true;
                        if idx + 2 < item.len() && item[idx + 2].is_keyword("DESC") {
                            inline_pk_desc = true;
                        }
                        idx += 2;
                    } else if tok.is_keyword("AS")
                        && matches!(item.get(idx + 1), Some(SqlToken::LParen))
                    {
                        // GENERATED can itself be a constraint name. Only AS
                        // followed by an expression marks a generated column.
                        is_generated = true;
                        idx += 1;
                    } else if is_generated && tok.is_keyword("STORED") {
                        is_stored = true;
                        idx += 1;
                    } else if is_generated && tok.is_keyword("VIRTUAL") {
                        is_stored = false;
                        idx += 1;
                    } else if tok.is_keyword("DEFAULT")
                        && let Some((literal, count)) = literal_default(&item[idx + 1..])
                    {
                        default_sql = literal;
                        idx += 1 + count;
                    } else {
                        idx += 1;
                    }
                }
                _ => {
                    idx += 1;
                }
            }
        }

        raw_cols.push(RawColumn {
            name: col_name.to_string(),
            is_exact_integer,
            inline_pk,
            inline_pk_desc,
            is_virtual: is_generated && !is_stored,
            default_sql,
        });
    }

    // Drop VIRTUAL generated columns (they are not stored in the B-tree record).
    let stored_cols: Vec<RawColumn> = raw_cols.into_iter().filter(|c| !c.is_virtual).collect();
    if max_columns.is_some_and(|limit| stored_cols.len() > limit) {
        bail!("SQLite table exceeds maximum column count ({})", max_columns.unwrap());
    }

    // Determine rowid alias column for ordinary rowid tables.
    let mut rowid_alias_col = None;
    if !without_rowid {
        let inline_pks: Vec<usize> =
            stored_cols.iter().enumerate().filter_map(|(i, c)| c.inline_pk.then_some(i)).collect();
        if inline_pks.len() == 1 && table_pk_cols.is_empty() {
            let i = inline_pks[0];
            if stored_cols[i].is_exact_integer && !stored_cols[i].inline_pk_desc {
                rowid_alias_col = Some(i);
            }
        } else if inline_pks.is_empty() && table_pk_cols.len() == 1 {
            // SQLite's DESC exception only applies to an inline INTEGER
            // PRIMARY KEY DESC. A table-level PRIMARY KEY (id DESC) aliases rowid.
            let pk_name = &table_pk_cols[0];
            if let Some((i, col)) =
                stored_cols.iter().enumerate().find(|(_, c)| c.name.eq_ignore_ascii_case(pk_name))
                && col.is_exact_integer
            {
                rowid_alias_col = Some(i);
            }
        }
    }

    // Build declared_col_idx -> record_slot mapping.
    // Normal rowid tables store fields in declared order; WITHOUT ROWID tables
    // store PRIMARY KEY columns first (in PK order), followed by remaining columns.
    let col_count = stored_cols.len();
    let declared_to_record_slot = if !without_rowid {
        (0..col_count).collect()
    } else {
        let mut record_order: Vec<usize> = Vec::with_capacity(col_count);
        let mut seen = vec![false; col_count];
        if !table_pk_cols.is_empty() {
            for pk_name in &table_pk_cols {
                if let Some(i) =
                    stored_cols.iter().position(|c| c.name.eq_ignore_ascii_case(pk_name))
                    && !seen[i]
                {
                    seen[i] = true;
                    record_order.push(i);
                }
            }
        } else {
            for (i, col) in stored_cols.iter().enumerate() {
                if col.inline_pk && !seen[i] {
                    seen[i] = true;
                    record_order.push(i);
                }
            }
        }
        for (i, is_seen) in seen.iter().enumerate() {
            if !is_seen {
                record_order.push(i);
            }
        }
        let mut inverse = vec![0usize; col_count];
        for (slot, &decl_idx) in record_order.iter().enumerate() {
            inverse[decl_idx] = slot;
        }
        inverse
    };

    let columns = stored_cols
        .into_iter()
        .map(|c| ColumnDef { name: c.name, default_sql: c.default_sql })
        .collect();

    Ok(TableSchema { columns, without_rowid, rowid_alias_col, declared_to_record_slot })
}

/// Dump a single table as SQL text: the CREATE statement followed by
/// INSERT INTO statements with named columns.
#[cfg(test)]
fn dump_table(
    db: &mut SqliteDb,
    table_name: &str,
    create_sql: &str,
    rootpage: u32,
    remaining_budget: usize,
    resources: ResourceLimits,
) -> Result<String> {
    dump_table_with_control(
        db,
        table_name,
        create_sql,
        rootpage,
        remaining_budget,
        resources,
        false,
        &ScanControl::default(),
    )
    .map(|(sql, _)| sql)
}

#[allow(clippy::too_many_arguments)]
fn dump_table_with_control(
    db: &mut SqliteDb,
    table_name: &str,
    create_sql: &str,
    rootpage: u32,
    remaining_budget: usize,
    resources: ResourceLimits,
    strict_budget: bool,
    control: &ScanControl,
) -> Result<(String, bool)> {
    control.check()?;
    let mut out = String::with_capacity(remaining_budget.min(4096));
    let create_statement = format!("{create_sql};\n");
    if !push_with_budget(&mut out, &create_statement, remaining_budget, resources) {
        if strict_budget {
            return Err(ExtractionLimitExceeded::Bytes.into());
        }
        bail!(
            "CREATE TABLE statement for '{table_name}' exceeds remaining size budget ({remaining_budget} bytes)"
        );
    }

    if rootpage == 0 {
        // Virtual table stubs have rootpage 0; their backing shadow tables are
        // extracted directly as ordinary tables without executing virtual table modules.
        return Ok((out, false));
    }

    let max_columns = if resources.unlimited { None } else { Some(MAX_COLUMNS) };
    let schema = parse_table_schema(create_sql, max_columns)?;
    if schema.columns.is_empty() {
        return Ok((out, false));
    }

    let columns_fragment = schema
        .columns
        .iter()
        .map(|c| sqlite_quoted_identifier(&c.name))
        .collect::<Vec<_>>()
        .join(",");
    let quoted_table_name = sqlite_quoted_identifier(table_name);
    let col_count = schema.columns.len();
    let btree_kind = if schema.without_rowid { BTreeKind::Index } else { BTreeKind::Table };
    let usable_size = db.usable_size;

    let mut rows_emitted: usize = 0;
    let mut truncated = false;

    traverse_btree(db, rootpage, btree_kind, control, &mut |db, rowid, payload| {
        control.check()?;
        if resources.reached(rows_emitted, MAX_ROWS_PER_TABLE) {
            if strict_budget {
                return Err(ExtractionLimitExceeded::Rows.into());
            }
            truncated = true;
            let marker = format!("-- (truncated after {MAX_ROWS_PER_TABLE} rows)\n");
            let _ = push_with_budget(&mut out, &marker, remaining_budget, resources);
            return Ok(TraverseControl::Stop);
        }
        if resources.reached(out.len(), remaining_budget) {
            if strict_budget {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            truncated = true;
            return Ok(TraverseControl::Stop);
        }

        let mut cursor = PayloadCursor::new(payload, usable_size);
        let record = parse_record_header(&mut cursor, db, max_columns, control)?;

        // Formatting is bounded while values are streamed from inline + overflow
        // pages; a large BLOB cannot build a multi-gigabyte temporary SQL row.
        let mut row_sql = BoundedSql {
            text: String::new(),
            remaining: resources.limit(remaining_budget.saturating_sub(out.len())),
        };
        let formatted = (|| -> Result<()> {
            write!(row_sql, "INSERT INTO {quoted_table_name} ({columns_fragment}) VALUES (")?;

            for i in 0..col_count {
                if i > 0 {
                    write!(row_sql, ",")?;
                }
                let slot = schema.declared_to_record_slot[i];
                if slot >= record.serial_types.len() {
                    if schema.rowid_alias_col == Some(i)
                        && let Some(id) = rowid
                    {
                        write!(row_sql, "{id}")?;
                        continue;
                    }
                    row_sql.write_str(&schema.columns[i].default_sql)?;
                    continue;
                }
                let st = record.serial_types[slot];
                if st == 0
                    && schema.rowid_alias_col == Some(i)
                    && let Some(id) = rowid
                {
                    write!(row_sql, "{id}")?;
                    continue;
                }
                write_record_field(
                    &mut row_sql,
                    &mut cursor,
                    db,
                    st,
                    record.field_offsets[slot],
                    control,
                )?;
            }

            writeln!(row_sql, ");")?;
            Ok(())
        })();

        if let Err(err) = formatted {
            if err.downcast_ref::<crate::ScanAborted>().is_some() {
                return Err(err);
            }
            control.check()?;
            let is_budget_overflow = err.downcast_ref::<std::fmt::Error>().is_some();
            if strict_budget {
                if is_budget_overflow {
                    return Err(ExtractionLimitExceeded::Bytes.into());
                }
                return Err(err);
            }
            truncated = true;
            if is_budget_overflow {
                let _ = push_with_budget(
                    &mut out,
                    "-- (truncated: size limit reached)\n",
                    remaining_budget,
                    resources,
                );
            } else {
                debug!("Stopping SQLite table '{table_name}' dump on corrupt row: {err:#}");
            }
            return Ok(TraverseControl::Stop);
        }

        if !push_with_budget(&mut out, &row_sql.text, remaining_budget, resources) {
            if strict_budget {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            truncated = true;
            let marker = "-- (truncated: size limit reached)\n";
            let _ = push_with_budget(&mut out, marker, remaining_budget, resources);
            return Ok(TraverseControl::Stop);
        }
        rows_emitted += 1;
        Ok(TraverseControl::Continue)
    })?;

    Ok((out, truncated))
}

fn push_with_budget(
    out: &mut String,
    fragment: &str,
    remaining_budget: usize,
    resources: ResourceLimits,
) -> bool {
    if resources.exceeds(out.len().saturating_add(fragment.len()), remaining_budget) {
        return false;
    }
    out.push_str(fragment);
    true
}

fn sqlite_quoted_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

struct BoundedSql {
    text: String,
    remaining: Option<usize>,
}

impl FmtWrite for BoundedSql {
    fn write_str(&mut self, fragment: &str) -> std::fmt::Result {
        if let Some(remaining) = &mut self.remaining {
            if fragment.len() > *remaining {
                return Err(std::fmt::Error);
            }
            *remaining -= fragment.len();
        }
        self.text.push_str(fragment);
        Ok(())
    }
}

fn write_escaped_utf8_str(out: &mut impl FmtWrite, text: &str) -> std::fmt::Result {
    for part in text.split_inclusive('\'') {
        out.write_str(part)?;
        if part.ends_with('\'') {
            out.write_char('\'')?;
        }
    }
    Ok(())
}

fn write_record_field(
    out: &mut impl FmtWrite,
    cursor: &mut PayloadCursor<'_>,
    db: &mut SqliteDb,
    serial_type: u64,
    offset: usize,
    control: &ScanControl,
) -> Result<()> {
    control.check()?;
    match serial_type {
        0 => {
            write!(out, "NULL")?;
            Ok(())
        }
        1..=6 | 8 | 9 => {
            let val = decode_integer_field(cursor, db, serial_type, offset, control)?;
            write!(out, "{val}")?;
            Ok(())
        }
        7 => {
            cursor.seek(offset)?;
            let mut buf = [0u8; 8];
            cursor.read_exact(db, &mut buf, control)?;
            let f = f64::from_be_bytes(buf);
            write!(out, "{f}")?;
            Ok(())
        }
        st if st >= 12 && st % 2 == 0 => {
            // BLOB
            let len = serial_type_len(st)?;
            cursor.seek(offset)?;
            write_streamed_blob(out, cursor, db, len, control)
        }
        st if st >= 13 && st % 2 == 1 => {
            // TEXT
            let len = serial_type_len(st)?;
            cursor.seek(offset)?;
            match db.encoding {
                TextEncoding::Utf8 => write_streamed_utf8_text(out, cursor, db, len, control),
                TextEncoding::Utf16Le => {
                    write_streamed_utf16_text(out, cursor, db, len, false, control)
                }
                TextEncoding::Utf16Be => {
                    write_streamed_utf16_text(out, cursor, db, len, true, control)
                }
            }
        }
        other => bail!("unsupported SQLite serial type {other}"),
    }
}

fn write_streamed_blob(
    out: &mut impl FmtWrite,
    cursor: &mut PayloadCursor<'_>,
    db: &mut SqliteDb,
    mut remaining: usize,
    control: &ScanControl,
) -> Result<()> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut raw = [0u8; CHUNK_BYTES];
    let mut encoded = [0u8; CHUNK_BYTES * 2];
    write!(out, "X'")?;
    while remaining > 0 {
        control.check()?;
        let take = remaining.min(CHUNK_BYTES);
        cursor.read_exact(db, &mut raw[..take], control)?;
        remaining -= take;
        let (pairs, _) = encoded.as_chunks_mut::<2>();
        for (&byte, pair) in raw[..take].iter().zip(pairs.iter_mut()) {
            pair[0] = HEX[(byte >> 4) as usize];
            pair[1] = HEX[(byte & 0x0f) as usize];
        }
        out.write_str(std::str::from_utf8(&encoded[..take * 2]).expect("hex digits are ASCII"))?;
    }
    control.check()?;
    write!(out, "'")?;
    Ok(())
}

fn write_streamed_utf8_text(
    out: &mut impl FmtWrite,
    cursor: &mut PayloadCursor<'_>,
    db: &mut SqliteDb,
    mut remaining: usize,
    control: &ScanControl,
) -> Result<()> {
    let mut buf = [0u8; CHUNK_BYTES + 4];
    let mut carry_len = 0usize;
    write!(out, "'")?;
    while remaining > 0 || carry_len > 0 {
        control.check()?;
        let take = remaining.min(CHUNK_BYTES);
        if take > 0 {
            cursor.read_exact(db, &mut buf[carry_len..carry_len + take], control)?;
            remaining -= take;
        }
        let filled = carry_len + take;
        let is_eof = remaining == 0;
        let mut next_carry_len = 0usize;
        let mut next_carry = [0u8; 4];

        let slice = &buf[..filled];
        let mut iter = slice.utf8_chunks().peekable();
        while let Some(chunk) = iter.next() {
            let valid = chunk.valid();
            if !valid.is_empty() {
                write_escaped_utf8_str(out, valid)?;
            }
            let invalid = chunk.invalid();
            if !invalid.is_empty() {
                // If this invalid tail is at the end of the buffer and more
                // bytes follow, it may be a multi-byte UTF-8 sequence split
                // across the chunk boundary.
                if !is_eof && iter.peek().is_none() && invalid.len() <= 3 {
                    next_carry[..invalid.len()].copy_from_slice(invalid);
                    next_carry_len = invalid.len();
                } else {
                    out.write_char('\u{fffd}')?;
                }
            }
        }
        buf[..next_carry_len].copy_from_slice(&next_carry[..next_carry_len]);
        carry_len = next_carry_len;
    }
    control.check()?;
    write!(out, "'")?;
    Ok(())
}

fn write_streamed_utf16_text(
    out: &mut impl FmtWrite,
    cursor: &mut PayloadCursor<'_>,
    db: &mut SqliteDb,
    mut remaining: usize,
    big_endian: bool,
    control: &ScanControl,
) -> Result<()> {
    let mut raw = [0u8; CHUNK_BYTES];
    let mut pending_high: Option<u16> = None;
    let mut pending_byte: Option<u8> = None;
    let mut utf8_buf = [0u8; 4];
    write!(out, "'")?;

    while remaining > 0 {
        control.check()?;
        let take = remaining.min(CHUNK_BYTES);
        cursor.read_exact(db, &mut raw[..take], control)?;
        remaining -= take;

        let mut i = 0usize;
        let mut units = Vec::with_capacity(take / 2 + 2);
        if let Some(hi) = pending_high.take() {
            units.push(hi);
        }
        if let Some(first) = pending_byte.take() {
            let u = if big_endian {
                u16::from_be_bytes([first, raw[0]])
            } else {
                u16::from_le_bytes([first, raw[0]])
            };
            units.push(u);
            i = 1;
        }
        while i + 1 < take {
            let u = if big_endian {
                u16::from_be_bytes([raw[i], raw[i + 1]])
            } else {
                u16::from_le_bytes([raw[i], raw[i + 1]])
            };
            units.push(u);
            i += 2;
        }
        if i < take {
            pending_byte = Some(raw[i]);
        }
        // Carry a trailing high surrogate if more bytes remain.
        if remaining > 0
            && let Some(&last) = units.last()
            && (0xD800..=0xDBFF).contains(&last)
        {
            pending_high = units.pop();
        }
        for decoded in char::decode_utf16(units) {
            let ch = decoded.unwrap_or('\u{fffd}');
            if ch == '\'' {
                out.write_str("''")?;
            } else {
                out.write_str(ch.encode_utf8(&mut utf8_buf))?;
            }
        }
    }
    if pending_high.is_some() {
        out.write_char('\u{fffd}')?;
    }
    if pending_byte.is_some() {
        out.write_char('\u{fffd}')?;
    }
    control.check()?;
    write!(out, "'")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tempfile::NamedTempFile;

    fn create_test_db() -> (NamedTempFile, std::path::PathBuf) {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE user_info (id INTEGER PRIMARY KEY, username TEXT, api_key TEXT);
             INSERT INTO user_info VALUES (1, 'alice', 'ghp_abc123def456ghi789jkl012mno345pqr678');
             INSERT INTO user_info VALUES (2, 'bob', 'AKIAIOSFODNN7EXAMPLE');
             CREATE TABLE config (key TEXT, value TEXT);
             INSERT INTO config VALUES ('db_password', 's3cret!passw0rd');",
        )
        .unwrap();
        (tmp, path)
    }

    #[test]
    fn extracts_all_tables() {
        let (_tmp, path) = create_test_db();
        let results = extract_sqlite_contents(&path).unwrap();
        assert_eq!(results.len(), 2);

        let names: Vec<&str> = results.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"config.sql"));
        assert!(names.contains(&"user_info.sql"));
    }

    #[test]
    fn output_contains_column_names_and_values() {
        let (_tmp, path) = create_test_db();
        let results = extract_sqlite_contents(&path).unwrap();

        let user_info = results.iter().find(|(n, _)| n == "user_info.sql").unwrap();
        let sql = String::from_utf8_lossy(&user_info.1);

        assert!(sql.contains("CREATE TABLE"));
        assert!(sql.contains("\"api_key\""));
        assert!(sql.contains("ghp_abc123def456ghi789jkl012mno345pqr678"));
        assert!(sql.contains("INSERT INTO"));
    }

    #[test]
    fn handles_empty_database() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE empty_table (id INTEGER);").unwrap();

        let results = extract_sqlite_contents(&path).unwrap();
        assert_eq!(results.len(), 1);
        let sql = String::from_utf8_lossy(&results[0].1);
        assert!(sql.contains("CREATE TABLE"));
        assert!(!sql.contains("INSERT INTO"));
    }

    #[test]
    fn handles_nonexistent_file() {
        let result = extract_sqlite_contents(Path::new("/nonexistent/database.db"));
        assert!(result.is_err());
    }

    #[test]
    fn handles_special_characters_in_values() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT);
             INSERT INTO t VALUES (1, 'it''s a test');
             INSERT INTO t VALUES (2, NULL);",
        )
        .unwrap();

        let results = extract_sqlite_contents(&path).unwrap();
        let sql = String::from_utf8_lossy(&results[0].1);
        assert!(sql.contains("'it''s a test'"));
        assert!(sql.contains("NULL"));
    }

    #[test]
    fn escapes_quoted_table_names_in_generated_sql() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE \"odd\"\"name\" (id INTEGER PRIMARY KEY, val TEXT);
             INSERT INTO \"odd\"\"name\" VALUES (1, 'secret');",
        )
        .unwrap();

        let results = extract_sqlite_contents(&path).unwrap();
        let sql = String::from_utf8_lossy(&results[0].1);

        assert!(sql.contains("INSERT INTO \"odd\"\"name\""));
        assert!(sql.contains("\"val\""));
        assert!(sql.contains("'secret'"));
    }

    #[test]
    fn respects_remaining_budget_before_writing_create_statement() {
        let (_tmp, path) = create_test_db();
        let control = ScanControl::default();
        let mut db = SqliteDb::open(&path, &control).unwrap();
        let tables = list_user_tables_with_control(&mut db, None, false, &control).unwrap();
        let table = tables.into_iter().find(|t| t.name == "user_info").unwrap();

        let err = dump_table(
            &mut db,
            &table.name,
            &table.sql,
            table.rootpage,
            8,
            ResourceLimits::default(),
        )
        .unwrap_err();

        assert!(err.to_string().contains("exceeds remaining size budget"));
    }

    #[test]
    fn does_not_exceed_budget_when_row_is_too_large() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path).unwrap();
        let large_value = "x".repeat(512);
        conn.execute_batch(&format!(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT);
             INSERT INTO t VALUES (1, '{large_value}');"
        ))
        .unwrap();
        drop(conn);

        let control = ScanControl::default();
        let mut db = SqliteDb::open(&path, &control).unwrap();
        let tables = list_user_tables_with_control(&mut db, None, false, &control).unwrap();
        let table = &tables[0];

        let sql = dump_table(
            &mut db,
            &table.name,
            &table.sql,
            table.rootpage,
            96,
            ResourceLimits::default(),
        )
        .unwrap();

        assert!(sql.len() <= 96);
        assert!(!sql.contains(&large_value));
    }

    #[test]
    fn reads_all_serial_types_and_overflow_payloads() -> Result<()> {
        let tmp = NamedTempFile::new()?;
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "CREATE TABLE types (
                id INTEGER PRIMARY KEY,
                i0 INT, i1 INT, i8 INT, i16 INT, i24 INT, i32 INT, i48 INT, i64 INT,
                neg24 INT, neg48 INT, neg64 INT,
                flt REAL,
                txt TEXT,
                blb BLOB,
                nil TEXT
             );",
        )?;
        // Multi-byte UTF-8 text spanning multiple 4096-byte overflow pages.
        let long_text = format!("{}'secret_tail'", "€🙂".repeat(2500));
        let long_blob: Vec<u8> = (0u8..=255).cycle().take(12_000).collect();
        conn.execute(
            "INSERT INTO types VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, NULL)",
            rusqlite::params![
                42i64,
                0i64,
                1i64,
                127i64,
                32_000i64,
                8_000_000i64,
                2_000_000_000i64,
                140_000_000_000_000i64,
                i64::MAX,
                -8_000_000i64,
                -140_000_000_000_000i64,
                i64::MIN,
                3.5f64,
                &long_text,
                &long_blob,
            ],
        )?;
        drop(conn);

        let results = extract_sqlite_contents(&path)?;
        let sql = String::from_utf8(results[0].1.clone())?;
        assert!(sql.contains("VALUES (42,0,1,127,32000,8000000,2000000000,140000000000000,9223372036854775807,-8000000,-140000000000000,-9223372036854775808,3.5,"));
        assert!(sql.contains(&format!("'{}'", long_text.replace('\'', "''"))));
        assert!(sql.contains("X'0001020304050607"));
        assert!(sql.contains(",NULL);"));
        Ok(())
    }

    #[test]
    fn reads_without_rowid_reordered_primary_keys_and_multi_level_btrees() -> Result<()> {
        let tmp = NamedTempFile::new()?;
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA page_size = 512;
             CREATE TABLE kv (
                 payload TEXT,
                 k2 TEXT,
                 extra INT,
                 k1 INT,
                 PRIMARY KEY (k1, k2)
             ) WITHOUT ROWID;
             CREATE TABLE wide_tree (id INTEGER PRIMARY KEY, secret TEXT);",
        )?;
        {
            let mut stmt = conn.prepare("INSERT INTO kv VALUES (?1, ?2, ?3, ?4)")?;
            for i in 0..120 {
                stmt.execute(rusqlite::params![
                    format!("tok_{i}"),
                    format!("sub_{i:03}"),
                    i * 10,
                    i
                ])?;
            }
            let mut stmt2 = conn.prepare("INSERT INTO wide_tree VALUES (?1, ?2)")?;
            for i in 1..=400 {
                stmt2.execute(rusqlite::params![i, format!("ghp_secret_{i:04}")])?;
            }
        }
        drop(conn);

        let results = extract_sqlite_contents(&path)?;
        let kv = String::from_utf8(results.iter().find(|(n, _)| n == "kv.sql").unwrap().1.clone())?;
        assert!(kv.contains("INSERT INTO \"kv\" (\"payload\",\"k2\",\"extra\",\"k1\") VALUES ('tok_0','sub_000',0,0);"));
        assert!(kv.contains("INSERT INTO \"kv\" (\"payload\",\"k2\",\"extra\",\"k1\") VALUES ('tok_119','sub_119',1190,119);"));

        let wide = String::from_utf8(
            results.iter().find(|(n, _)| n == "wide_tree.sql").unwrap().1.clone(),
        )?;
        assert!(wide.contains("VALUES (1,'ghp_secret_0001');"));
        assert!(wide.contains("VALUES (400,'ghp_secret_0400');"));
        Ok(())
    }

    #[test]
    fn reads_utf16_encodings_alter_table_defaults_and_wal_overlay() -> Result<()> {
        for enc in ["UTF-16le", "UTF-16be"] {
            let tmp = NamedTempFile::new()?;
            let path = tmp.path().to_path_buf();
            let conn = Connection::open(&path)?;
            conn.execute_batch(&format!(
                "PRAGMA encoding = '{enc}';
                 CREATE TABLE creds (id INTEGER PRIMARY KEY, note TEXT);
                 INSERT INTO creds VALUES (1, 'hello ''€🙂'' world');
                 ALTER TABLE creds ADD COLUMN added TEXT DEFAULT 'fallback_val';"
            ))?;
            drop(conn);

            let results = extract_sqlite_contents(&path)?;
            let sql = String::from_utf8(results[0].1.clone())?;
            assert!(
                sql.contains("VALUES (1,'hello ''€🙂'' world','fallback_val');"),
                "encoding {enc} output: {sql}"
            );
        }

        // Uncheckpointed WAL transaction while writer connection remains open.
        let dir = tempfile::tempdir()?;
        let wal_db = dir.path().join("wal.db");
        let conn = Connection::open(&wal_db)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE secrets (id INTEGER PRIMARY KEY, token TEXT);
             INSERT INTO secrets VALUES (1, 'committed_in_wal_only');",
        )?;
        let results = extract_sqlite_contents(&wal_db)?;
        let sql = String::from_utf8(results[0].1.clone())?;
        assert!(sql.contains("committed_in_wal_only"), "WAL output: {sql}");
        drop(conn);
        Ok(())
    }

    #[test]
    fn reads_encoding_from_uncheckpointed_wal_header() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("new.db");
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA encoding = 'UTF-16le';
             PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE settings (name TEXT);
             INSERT INTO settings VALUES ('hello €');",
        )?;
        let tables = extract_sqlite_contents(&path)?;
        assert_eq!(tables.len(), 1);
        assert!(std::str::from_utf8(&tables[0].1)?.contains("VALUES ('hello €');"));
        drop(conn);
        Ok(())
    }

    #[test]
    fn preserves_stored_column_slots_and_descending_primary_keys() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("columns.db");
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "CREATE TABLE settings (
                id INTEGER,
                label TEXT CONSTRAINT generated UNIQUE,
                virtual_label AS (label || '!'),
                stored_label TEXT GENERATED ALWAYS AS (label || '?') STORED,
                note TEXT,
                PRIMARY KEY (id DESC)
             );
             INSERT INTO settings VALUES (42, 'demo', 'example text');
             ALTER TABLE settings ADD COLUMN extra TEXT DEFAULT ('old');
             CREATE TABLE inline_pk (id INTEGER PRIMARY KEY DESC, note TEXT);
             INSERT INTO inline_pk VALUES (NULL, 'another row');",
        )?;
        drop(conn);
        let tables = extract_sqlite_contents(&path)?;
        assert_eq!(tables.len(), 2);
        let inline = std::str::from_utf8(&tables[0].1)?;
        assert!(inline.contains("VALUES (NULL,'another row');"), "{inline}");
        let settings = std::str::from_utf8(&tables[1].1)?;
        assert!(
            settings.contains("VALUES (42,'demo','demo?','example text','old');"),
            "{settings}"
        );
        Ok(())
    }

    #[test]
    fn handles_page_size_65536_and_rejects_cyclic_btree() -> Result<()> {
        let tmp = NamedTempFile::new()?;
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA page_size = 65536;
             CREATE TABLE big (id INTEGER PRIMARY KEY, v TEXT);
             INSERT INTO big VALUES (7, 'max_page_secret');",
        )?;
        drop(conn);

        let results = extract_sqlite_contents(&path)?;
        let sql = String::from_utf8(results[0].1.clone())?;
        assert!(sql.contains("VALUES (7,'max_page_secret');"));

        // Craft a corrupt DB whose page 1 interior cell points back to page 1.
        let mut corrupt = vec![0u8; 4096];
        corrupt[..16].copy_from_slice(SQLITE_HEADER_MAGIC);
        corrupt[16..18].copy_from_slice(&4096u16.to_be_bytes());
        corrupt[21] = 64;
        corrupt[22] = 32;
        corrupt[23] = 32;
        corrupt[56..60].copy_from_slice(&1u32.to_be_bytes());
        // Interior table page header at offset 100 with rightmost child = page 1.
        corrupt[100] = PAGE_TYPE_TABLE_INTERIOR;
        corrupt[108..112].copy_from_slice(&1u32.to_be_bytes());
        let bad = NamedTempFile::new()?;
        std::fs::write(bad.path(), &corrupt)?;
        assert!(extract_sqlite_contents(bad.path()).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod unlimited_tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn unlimited_content_does_not_wait_forever_for_database_locks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("locked.db");
        let locked = Connection::open(&path)?;
        locked.execute_batch(
            "CREATE TABLE secrets (token TEXT);
             INSERT INTO secrets VALUES ('committed_secret');
             BEGIN EXCLUSIVE;",
        )?;
        let (sender, receiver) = std::sync::mpsc::channel();
        let (started_sender, started_receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_sender.send(()).unwrap();
            sender
                .send(extract_sqlite_contents_with_limits(
                    &path,
                    ResourceLimits { unlimited: true },
                ))
                .unwrap();
        });
        let watchdog = std::time::Duration::from_secs(10);
        let observed =
            started_receiver.recv_timeout(watchdog).and_then(|()| receiver.recv_timeout(watchdog));
        drop(locked);
        worker.join().unwrap();
        assert!(observed.is_ok(), "pure-Rust extraction must never hang on SQLite locks");
        // On Unix, read-only byte access succeeds immediately without blocking;
        // on Windows, mandatory exclusive locks may return an immediate I/O error.
        if let Ok(tables) = observed.unwrap() {
            let sql = String::from_utf8_lossy(&tables[0].1);
            assert!(sql.contains("committed_secret"));
        }
        Ok(())
    }

    #[test]
    fn unlimited_sqlite_dump_keeps_rows_beyond_byte_budget() -> Result<()> {
        let tmp = tempfile::NamedTempFile::new()?;
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "CREATE TABLE secrets (token TEXT); INSERT INTO secrets VALUES ('secret beyond budget');",
        )?;
        drop(conn);

        let control = ScanControl::default();
        let mut db = SqliteDb::open(&path, &control)?;
        let tables = list_user_tables_with_control(&mut db, None, false, &control)?;
        let table = &tables[0];

        let bounded = dump_table(
            &mut db,
            &table.name,
            &table.sql,
            table.rootpage,
            table.sql.len() + 2,
            ResourceLimits::default(),
        )?;
        assert!(!bounded.contains("secret beyond budget"));
        let unlimited = dump_table(
            &mut db,
            &table.name,
            &table.sql,
            table.rootpage,
            table.sql.len() + 2,
            ResourceLimits { unlimited: true },
        )?;
        assert!(unlimited.contains("secret beyond budget"));
        Ok(())
    }
}

#[cfg(test)]
mod controlled_tests {
    use super::*;
    use crate::ScanAborted;
    use rusqlite::Connection;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn schema_listing_is_bounded_in_both_extraction_modes() -> Result<()> {
        let tmp = tempfile::NamedTempFile::new()?;
        let path = tmp.path().to_path_buf();
        let conn = Connection::open(&path)?;
        conn.execute_batch("CREATE TABLE a (secret TEXT); CREATE TABLE b (secret TEXT);")?;
        drop(conn);

        let control = ScanControl::default();
        let mut db = SqliteDb::open(&path, &control)?;
        let first_size = "a".len() + "CREATE TABLE a (secret TEXT)".len();
        let tables = list_user_tables_with_control(&mut db, Some(first_size), false, &control)?;
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].name, "a");
        let error =
            list_user_tables_with_control(&mut db, Some(first_size), true, &control).unwrap_err();
        assert!(error.is::<ExtractionLimitExceeded>());
        Ok(())
    }

    #[test]
    fn strict_budget_stops_before_building_an_oversized_blob_row() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("database.sqlite");
        let conn = Connection::open(&path)?;
        conn.execute_batch("CREATE TABLE t (token BLOB); INSERT INTO t VALUES (zeroblob(4096));")?;
        drop(conn);
        let error =
            extract_sqlite_contents_with_budget(&path, 512, &ScanControl::default()).unwrap_err();
        assert!(error.downcast_ref::<ExtractionLimitExceeded>().is_some());
        Ok(())
    }

    #[test]
    fn interrupted_dump_keeps_control_error_and_returns_no_table_subset() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("database.sqlite");
        let conn = Connection::open(&path)?;
        conn.execute_batch("CREATE TABLE t (token TEXT); WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1000) INSERT INTO t SELECT 'synthetic' FROM n;")?;
        drop(conn);
        let checks = Arc::new(AtomicUsize::new(0));
        let observer = Arc::clone(&checks);
        let control = ScanControl::default().with_check_observer(move |_| {
            if observer.fetch_add(1, Ordering::Relaxed) >= 20 {
                Err(ScanAborted::TimedOut)
            } else {
                Ok(())
            }
        });
        let error = extract_sqlite_contents_with_budget(&path, 256 * 1024, &control).unwrap_err();
        assert_eq!(error.downcast_ref::<ScanAborted>(), Some(&ScanAborted::TimedOut));
        assert!(checks.load(Ordering::Relaxed) >= 20);
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum SqliteValueRef<'a> {
        Text(&'a [u8]),
        Blob(&'a [u8]),
    }

    // A wholly inline record isolates the production formatter's polling
    // and output budgets from any overflow-page I/O or control checks.
    fn write_sqlite_value(
        out: &mut impl FmtWrite,
        value: SqliteValueRef<'_>,
        control: &ScanControl,
    ) -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let mut db = SqliteDb::open(file.path(), &ScanControl::default())?;
        let (inline, base) = match value {
            SqliteValueRef::Text(bytes) => (bytes, 13),
            SqliteValueRef::Blob(bytes) => (bytes, 12),
        };
        let serial_type = base + 2 * inline.len() as u64;
        let payload = CellPayload { inline, total_len: inline.len(), first_overflow: 0 };
        let mut cursor = PayloadCursor::new(payload, db.usable_size);
        write_record_field(out, &mut cursor, &mut db, serial_type, 0, control)
    }

    #[test]
    fn value_formatting_preserves_hex_and_utf8_quoting_across_chunks() -> Result<()> {
        let control = ScanControl::default();
        let bytes = [0x00, 0x7f, 0x80, 0xff].repeat(4097);
        let mut sql = String::new();
        write_sqlite_value(&mut sql, SqliteValueRef::Blob(&bytes), &control)?;
        assert_eq!(sql, format!("X'{}'", "007F80FF".repeat(4097)));
        let text = format!("{}'quoted'", "🙂€".repeat(4097));
        sql.clear();
        write_sqlite_value(&mut sql, SqliteValueRef::Text(text.as_bytes()), &control)?;
        assert_eq!(sql, format!("'{}'", text.replace('\'', "''")));
        sql.clear();
        let invalid = b"\xff\xed\xa0\x80\xc2'valid";
        write_sqlite_value(&mut sql, SqliteValueRef::Text(invalid), &control)?;
        assert_eq!(sql, format!("'{}'", String::from_utf8_lossy(invalid).replace('\'', "''")));
        Ok(())
    }

    #[test]
    fn long_value_formatting_polls_deadlines_before_output_budget_failure() {
        let bytes = vec![b'x'; 32 * 1024];
        for value in [SqliteValueRef::Blob(&bytes), SqliteValueRef::Text(&bytes)] {
            let checks = Arc::new(AtomicUsize::new(0));
            let observer = Arc::clone(&checks);
            let control = ScanControl::default().with_check_observer(move |_| {
                if observer.fetch_add(1, Ordering::Relaxed) >= 2 {
                    Err(ScanAborted::TimedOut)
                } else {
                    Ok(())
                }
            });
            // Fit exactly one chunk and its opening delimiter. The next chunk
            // has both an expired deadline and no output budget: preserve the
            // deadline category and leave the rest of the value unformatted.
            let limit = if matches!(value, SqliteValueRef::Blob(_)) { 8194 } else { 4097 };
            let mut out = BoundedSql { text: String::new(), remaining: Some(limit) };
            let error = write_sqlite_value(&mut out, value, &control).unwrap_err();
            assert_eq!(error.downcast_ref::<ScanAborted>(), Some(&ScanAborted::TimedOut));
            assert_eq!(out.text.len(), limit);
        }
    }

    #[test]
    fn cancelled_value_formatting_checks_control_before_allocating_output() {
        let token = crate::CancellationToken::default();
        token.cancel();
        let control = ScanControl::default().with_cancellation(token);
        let mut out = BoundedSql { text: String::new(), remaining: Some(0) };
        let error =
            write_sqlite_value(&mut out, SqliteValueRef::Blob(b"value"), &control).unwrap_err();
        assert_eq!(error.downcast_ref::<ScanAborted>(), Some(&ScanAborted::Cancelled));
        assert!(out.text.is_empty());
    }

    #[test]
    fn tokenize_sql_handles_non_ascii_punctuation_without_looping_and_multibyte_table_names() {
        let tokens = tokenize_sql("CREATE TABLE \"secreté\" (price€ TEXT, note—val TEXT, 💰 TEXT)");
        assert!(!tokens.is_empty());

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let conn = Connection::open(tmp.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE \"secreté\" (id INTEGER PRIMARY KEY, \"price€\" TEXT);
             INSERT INTO \"secreté\" VALUES (1, 'val');
             CREATE TABLE \"é_short\" (k TEXT);
             INSERT INTO \"é_short\" VALUES ('ok');",
        )
        .unwrap();
        drop(conn);
        let results = extract_sqlite_contents(tmp.path()).expect("extract multibyte tables");
        let combined: String =
            results.iter().map(|(_, data)| String::from_utf8_lossy(data).into_owned()).collect();
        assert!(combined.contains("'val'"));
        assert!(combined.contains("'ok'"));
    }

    #[test]
    fn decode_text_field_rejects_length_exceeding_payload_before_allocating() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let mut db = SqliteDb::open(file.path(), &ScanControl::default())?;
        let inline = b"short";
        let payload = CellPayload { inline, total_len: inline.len(), first_overflow: 0 };
        let mut cursor = PayloadCursor::new(payload, db.usable_size);
        // Serial type claims 100 MiB TEXT on a 5-byte payload.
        let huge_serial_type = 13 + 2 * (100 * 1024 * 1024u64);
        let err = decode_text_field_bounded(
            &mut cursor,
            &mut db,
            huge_serial_type,
            0,
            None,
            &ScanControl::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds remaining record payload"), "got: {err:#}");
        Ok(())
    }

    #[test]
    fn schema_listing_bounds_table_count_under_small_byte_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("many_tables.sqlite");
        let conn = Connection::open(&path)?;
        let mut batch = String::new();
        for i in 0..80 {
            use std::fmt::Write;
            let _ = writeln!(batch, "CREATE TABLE t{i:03} (k TEXT);");
        }
        conn.execute_batch(&batch)?;
        drop(conn);

        let control = ScanControl::default();
        let mut db = SqliteDb::open(&path, &control)?;
        // With budget = 1024 bytes, max_tables = (1024 / 64).max(64) = 64 < 80 tables.
        let err =
            list_user_tables_with_control_status(&mut db, Some(1024), true, &control).unwrap_err();
        assert!(err.is::<ExtractionLimitExceeded>());
        let (tables, incomplete) =
            list_user_tables_with_control_status(&mut db, Some(1024), false, &control)?;
        assert!(incomplete);
        assert!(tables.len() < 80);
        Ok(())
    }

    #[test]
    fn partial_table_failure_reports_incomplete_status() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("partial.sqlite");
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "CREATE TABLE a_ok (k TEXT);
             INSERT INTO a_ok VALUES ('decoy');
             CREATE TABLE b_corrupt (k TEXT);
             INSERT INTO b_corrupt VALUES ('REAL_SECRET_VALUE');",
        )?;
        drop(conn);

        // Corrupt the root page of b_corrupt (page 3) with an invalid btree page type.
        let mut raw = std::fs::read(&path)?;
        let page_size = u16::from_be_bytes([raw[16], raw[17]]) as usize;
        let page3_off = page_size * 2;
        assert!(raw.len() > page3_off);
        raw[page3_off] = 0xFF;
        std::fs::write(&path, &raw)?;

        let (tables, complete) =
            extract_sqlite_contents_with_limits_status(&path, ResourceLimits::default())?;
        assert_eq!(tables.len(), 1, "expected valid decoy table to extract");
        assert!(!complete, "corrupt second table must mark extraction incomplete");
        Ok(())
    }

    #[test]
    fn wal_overlay_respects_budget_and_ignores_symlink_sidecar() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("wal_test.sqlite");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE secrets (k TEXT);
             INSERT INTO secrets VALUES ('wal_secret_value_12345');",
        )?;
        let wal_path = wal_sidecar_path(&db_path);
        let wal_bytes = std::fs::read(&wal_path)?;
        assert!(wal_bytes.len() > WAL_HEADER_LEN);
        drop(conn);

        // Re-write the uncheckpointed WAL file after closing connection.
        std::fs::write(&wal_path, &wal_bytes)?;

        // Budget smaller than WAL file triggers ExtractionLimitExceeded in strict mode.
        let err =
            extract_sqlite_contents_with_budget(&db_path, 64, &ScanControl::default()).unwrap_err();
        assert!(err.is::<ExtractionLimitExceeded>(), "got: {err:#}");

        // Symlink WAL sidecar pointing outside must be ignored rather than followed.
        #[cfg(unix)]
        {
            let outside_dir = tempfile::tempdir()?;
            let external_wal = outside_dir.path().join("external.wal");
            std::fs::write(&external_wal, &wal_bytes)?;
            std::fs::remove_file(&wal_path)?;
            std::os::unix::fs::symlink(&external_wal, &wal_path)?;

            let control = ScanControl::default();
            let (wal_file, wal_pages, _, _) =
                load_wal_overlay(&db_path, 4096, Some(MAX_TOTAL_BYTES as u64), false, &control)?;
            assert!(wal_file.is_none());
            assert!(wal_pages.is_empty());
        }
        Ok(())
    }
}

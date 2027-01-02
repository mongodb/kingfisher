//! Minimal read-only MS-CFB (OLE2 Compound File Binary, v3 & v4) reader.
//!
//! Supports walking storages/streams and lazily reading regular and mini
//! streams via [`std::io::Read`] with cycle and bounds guards.

use std::{
    io::{self, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
};

use kingfisher_core::fx_hash::{FxHashMap, FxHashSet};

const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const MAX_REG_SECT: u32 = 0xFFFF_FFFA;
const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const FREE_SECT: u32 = 0xFFFF_FFFF;
const NO_STREAM: u32 = 0xFFFF_FFFF;

const OBJ_STORAGE: u8 = 1;
const OBJ_STREAM: u8 = 2;
const OBJ_ROOT: u8 = 5;

const INLINE_DIFAT_COUNT: usize = 109;
const DIR_ENTRY_SIZE: usize = 128;
const MAX_CFB_TREE_DEPTH: usize = 128;
const MAX_CFB_ENTRIES: usize = 65_536;
const MAX_CFB_PATH_BYTES: usize = 8 * 1024 * 1024;

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[derive(Clone, Debug)]
struct DirEntry {
    name: String,
    obj_type: u8,
    left_sibling: u32,
    right_sibling: u32,
    child_id: u32,
    start_sector: u32,
    stream_size: u64,
}

/// Entry yielded by [`CompoundFile::walk`].
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    path: PathBuf,
    is_stream: bool,
    dir_idx: usize,
}

impl Entry {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn is_stream(&self) -> bool {
        self.is_stream
    }

    pub(crate) fn dir_idx(&self) -> usize {
        self.dir_idx
    }
}

/// Read-only OLE2 / Compound File Binary container.
pub(crate) struct CompoundFile<F> {
    inner: F,
    file_len: u64,
    sector_size: usize,
    mini_sector_size: usize,
    mini_stream_cutoff: u64,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini_stream_sectors: Vec<u32>,
    mini_stream_len: u64,
    dirs: Vec<DirEntry>,
    entries: Vec<Entry>,
    stream_index: FxHashMap<PathBuf, usize>,
}

impl<F: Read + Seek> CompoundFile<F> {
    pub(crate) fn open(mut inner: F) -> io::Result<Self> {
        let file_len = inner.seek(SeekFrom::End(0))?;
        if file_len < 512 {
            return Err(invalid_data("CFB file shorter than 512-byte header"));
        }
        inner.seek(SeekFrom::Start(0))?;
        let mut hdr = [0u8; 512];
        inner.read_exact(&mut hdr)?;

        if hdr[0..8] != MAGIC {
            return Err(invalid_data("invalid CFB signature"));
        }
        let major_version = u16::from_le_bytes([hdr[26], hdr[27]]);
        if major_version != 3 && major_version != 4 {
            return Err(invalid_data("unsupported CFB major version"));
        }
        let byte_order = u16::from_le_bytes([hdr[28], hdr[29]]);
        if byte_order != 0xFFFE {
            return Err(invalid_data("unsupported CFB byte order"));
        }
        let sector_shift = u16::from_le_bytes([hdr[30], hdr[31]]);
        let expected_shift = if major_version == 3 { 9 } else { 12 };
        if sector_shift != expected_shift {
            return Err(invalid_data("invalid CFB sector shift for version"));
        }
        let sector_size = 1usize << sector_shift;
        if file_len < sector_size as u64 {
            return Err(invalid_data("CFB file shorter than header sector"));
        }
        let mini_sector_shift = u16::from_le_bytes([hdr[32], hdr[33]]);
        if mini_sector_shift == 0 || mini_sector_shift >= sector_shift {
            return Err(invalid_data("invalid CFB mini-sector shift"));
        }
        let mini_sector_size = 1usize << mini_sector_shift;

        let num_fat_sectors = read_u32_le(&hdr, 44);
        let first_dir_sector = read_u32_le(&hdr, 48);
        let mini_stream_cutoff = u64::from(read_u32_le(&hdr, 56));
        let first_mini_fat_sector = read_u32_le(&hdr, 60);
        let num_mini_fat_sectors = read_u32_le(&hdr, 64);
        let first_difat_sector = read_u32_le(&hdr, 68);
        let num_difat_sectors = read_u32_le(&hdr, 72);

        let max_file_sectors =
            file_len.saturating_sub(sector_size as u64).div_ceil(sector_size as u64) as usize;
        if num_fat_sectors as usize > max_file_sectors {
            return Err(invalid_data("CFB FAT sector count exceeds file size"));
        }

        // 1. Collect FAT sector numbers from inline DIFAT + DIFAT chain.
        let mut fat_sectors = Vec::with_capacity((num_fat_sectors as usize).min(1024));
        for i in 0..INLINE_DIFAT_COUNT {
            if fat_sectors.len() >= num_fat_sectors as usize {
                break;
            }
            let sect = read_u32_le(&hdr, 76 + i * 4);
            if sect <= MAX_REG_SECT {
                fat_sectors.push(sect);
            }
        }

        if fat_sectors.len() < num_fat_sectors as usize && first_difat_sector <= MAX_REG_SECT {
            let entries_per_difat = sector_size / 4 - 1;
            let mut cur = first_difat_sector;
            let mut seen = FxHashSet::default();
            let mut buf = vec![0u8; sector_size];
            let max_difat = (num_difat_sectors as usize).min(max_file_sectors);
            for _ in 0..max_difat {
                if cur > MAX_REG_SECT || !seen.insert(cur) {
                    break;
                }
                read_sector(&mut inner, file_len, sector_size, cur, &mut buf)?;
                for i in 0..entries_per_difat {
                    if fat_sectors.len() >= num_fat_sectors as usize {
                        break;
                    }
                    let sect = read_u32_le(&buf, i * 4);
                    if sect <= MAX_REG_SECT {
                        fat_sectors.push(sect);
                    }
                }
                if fat_sectors.len() >= num_fat_sectors as usize {
                    break;
                }
                cur = read_u32_le(&buf, entries_per_difat * 4);
            }
        }

        // 2. Read FAT table.
        let entries_per_sector = sector_size / 4;
        let mut fat = Vec::with_capacity(fat_sectors.len().saturating_mul(entries_per_sector));
        let mut sector_buf = vec![0u8; sector_size];
        for &sect in &fat_sectors {
            read_sector(&mut inner, file_len, sector_size, sect, &mut sector_buf)?;
            for chunk in sector_buf.as_chunks::<4>().0 {
                fat.push(u32::from_le_bytes(*chunk));
            }
        }

        // 3. Read directory chain.
        let dir_sectors = collect_chain(&fat, first_dir_sector, max_file_sectors)?;
        if dir_sectors.is_empty() {
            return Err(invalid_data("CFB has no directory sectors"));
        }
        let mut dirs = Vec::with_capacity(dir_sectors.len() * (sector_size / DIR_ENTRY_SIZE));
        for sect in dir_sectors {
            read_sector(&mut inner, file_len, sector_size, sect, &mut sector_buf)?;
            for raw in sector_buf.as_chunks::<DIR_ENTRY_SIZE>().0 {
                dirs.push(parse_dir_entry(raw, major_version));
            }
        }
        if dirs.is_empty() || dirs[0].obj_type != OBJ_ROOT {
            return Err(invalid_data("CFB missing root directory entry"));
        }

        // 4. Read Mini-FAT and mini-stream backing sectors.
        let mini_fat_sectors = if first_mini_fat_sector <= MAX_REG_SECT && num_mini_fat_sectors > 0
        {
            let cap = (num_mini_fat_sectors as usize).min(max_file_sectors);
            collect_chain(&fat, first_mini_fat_sector, cap)?
        } else {
            Vec::new()
        };
        let mut mini_fat =
            Vec::with_capacity(mini_fat_sectors.len().saturating_mul(entries_per_sector));
        for sect in mini_fat_sectors {
            read_sector(&mut inner, file_len, sector_size, sect, &mut sector_buf)?;
            for chunk in sector_buf.as_chunks::<4>().0 {
                mini_fat.push(u32::from_le_bytes(*chunk));
            }
        }

        let mini_stream_len = dirs[0].stream_size;
        let mini_stream_sectors = if dirs[0].start_sector <= MAX_REG_SECT && mini_stream_len > 0 {
            collect_chain(&fat, dirs[0].start_sector, max_file_sectors)?
        } else {
            Vec::new()
        };

        // 5. Walk directory tree once to collect paths and stream lookup map.
        let mut entries = Vec::new();
        let mut stream_index = FxHashMap::default();
        let mut visited = vec![false; dirs.len()];
        visited[0] = true;
        walk_tree(
            &dirs,
            dirs[0].child_id,
            Path::new("/"),
            &mut visited,
            &mut entries,
            &mut stream_index,
        )?;

        Ok(Self {
            inner,
            file_len,
            sector_size,
            mini_sector_size,
            mini_stream_cutoff,
            fat,
            mini_fat,
            mini_stream_sectors,
            mini_stream_len,
            dirs,
            entries,
            stream_index,
        })
    }

    pub(crate) fn walk(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter()
    }

    #[allow(dead_code)]
    pub(crate) fn open_stream(&mut self, path: &Path) -> io::Result<StreamReader<'_, F>> {
        let &idx = self
            .stream_index
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "CFB stream not found"))?;
        self.open_stream_by_index(idx)
    }

    pub(crate) fn open_stream_by_index(
        &mut self,
        dir_idx: usize,
    ) -> io::Result<StreamReader<'_, F>> {
        let dir = self
            .dirs
            .get(dir_idx)
            .filter(|d| d.obj_type == OBJ_STREAM)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "CFB stream not found"))?;
        let remaining = dir.stream_size;
        let is_mini = remaining > 0 && remaining < self.mini_stream_cutoff;
        let current_sector = if remaining == 0 { END_OF_CHAIN } else { dir.start_sector };
        let mut visited_sectors = FxHashSet::default();
        if remaining > 0 && current_sector <= MAX_REG_SECT {
            visited_sectors.insert(current_sector);
        }
        Ok(StreamReader {
            cf: self,
            is_mini,
            current_sector,
            offset_in_unit: 0,
            remaining,
            visited_sectors,
        })
    }
}

/// Lazy [`Read`] adapter over a single CFB regular or mini stream.
pub(crate) struct StreamReader<'a, F> {
    cf: &'a mut CompoundFile<F>,
    is_mini: bool,
    current_sector: u32,
    offset_in_unit: usize,
    remaining: u64,
    visited_sectors: FxHashSet<u32>,
}

impl<F: Read + Seek> Read for StreamReader<'_, F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || out.is_empty() {
            return Ok(0);
        }
        if self.current_sector > MAX_REG_SECT {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "CFB stream chain ended before stream_size",
            ));
        }

        let unit_size = if self.is_mini { self.cf.mini_sector_size } else { self.cf.sector_size };
        let avail_in_unit = unit_size - self.offset_in_unit;
        let rem_usize = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        let to_read = out.len().min(avail_in_unit).min(rem_usize);

        let file_offset = if self.is_mini {
            let mini_pos = (self.current_sector as u64)
                .checked_mul(self.cf.mini_sector_size as u64)
                .and_then(|p| p.checked_add(self.offset_in_unit as u64))
                .ok_or_else(|| invalid_data("CFB mini-stream offset overflow"))?;
            if mini_pos.saturating_add(to_read as u64) > self.cf.mini_stream_len {
                return Err(invalid_data("CFB mini-stream read exceeds root mini-stream size"));
            }
            let reg_idx = (mini_pos / self.cf.sector_size as u64) as usize;
            let reg_off = mini_pos % self.cf.sector_size as u64;
            let &reg_sect = self
                .cf
                .mini_stream_sectors
                .get(reg_idx)
                .ok_or_else(|| invalid_data("CFB mini-stream sector out of bounds"))?;
            sector_offset(reg_sect, self.cf.sector_size)?
                .checked_add(reg_off)
                .ok_or_else(|| invalid_data("CFB file offset overflow"))?
        } else {
            sector_offset(self.current_sector, self.cf.sector_size)?
                .checked_add(self.offset_in_unit as u64)
                .ok_or_else(|| invalid_data("CFB file offset overflow"))?
        };

        if file_offset.saturating_add(to_read as u64) > self.cf.file_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "CFB stream read past end of file",
            ));
        }

        self.cf.inner.seek(SeekFrom::Start(file_offset))?;
        self.cf.inner.read_exact(&mut out[..to_read])?;

        self.remaining -= to_read as u64;
        self.offset_in_unit += to_read;
        if self.offset_in_unit == unit_size {
            self.offset_in_unit = 0;
            if self.remaining > 0 {
                let table = if self.is_mini { &self.cf.mini_fat } else { &self.cf.fat };
                let next = *table
                    .get(self.current_sector as usize)
                    .ok_or_else(|| invalid_data("CFB FAT index out of bounds"))?;
                if next <= MAX_REG_SECT && !self.visited_sectors.insert(next) {
                    return Err(invalid_data("CFB FAT cycle detected"));
                }
                self.current_sector = next;
            }
        }
        Ok(to_read)
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn sector_offset(sect: u32, sector_size: usize) -> io::Result<u64> {
    (u64::from(sect) + 1)
        .checked_mul(sector_size as u64)
        .ok_or_else(|| invalid_data("CFB sector offset overflow"))
}

fn read_sector<F: Read + Seek>(
    inner: &mut F,
    file_len: u64,
    sector_size: usize,
    sect: u32,
    buf: &mut [u8],
) -> io::Result<()> {
    let off = sector_offset(sect, sector_size)?;
    if off >= file_len {
        return Err(invalid_data("CFB sector offset past end of file"));
    }
    let avail = (file_len - off).min(sector_size as u64) as usize;
    inner.seek(SeekFrom::Start(off))?;
    inner.read_exact(&mut buf[..avail])?;
    if avail < sector_size {
        buf[avail..].fill(0);
    }
    Ok(())
}

fn collect_chain(fat: &[u32], start: u32, max_len: usize) -> io::Result<Vec<u32>> {
    let mut out = Vec::new();
    let mut cur = start;
    let limit = max_len.min(fat.len());
    let mut seen = vec![false; fat.len()];
    while cur <= MAX_REG_SECT {
        let idx = cur as usize;
        if idx >= fat.len() || out.len() >= limit {
            return Err(invalid_data("CFB sector chain out of bounds or cyclic"));
        }
        if seen[idx] {
            return Err(invalid_data("CFB sector chain cycle detected"));
        }
        seen[idx] = true;
        out.push(cur);
        cur = fat[idx];
    }
    if cur != END_OF_CHAIN && cur != FREE_SECT {
        return Err(invalid_data("CFB sector chain terminated with invalid marker"));
    }
    Ok(out)
}

fn parse_dir_entry(raw: &[u8], major_version: u16) -> DirEntry {
    let name_len = (u16::from_le_bytes([raw[64], raw[65]]) as usize).min(64);
    let mut units = Vec::with_capacity(name_len / 2);
    for pair in raw[..name_len].as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(*pair));
    }
    while units.last() == Some(&0) {
        units.pop();
    }
    let name: String =
        char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)).collect();
    let obj_type = raw[66];
    let left_sibling = read_u32_le(raw, 68);
    let right_sibling = read_u32_le(raw, 72);
    let child_id = read_u32_le(raw, 76);
    let start_sector = read_u32_le(raw, 116);
    let raw_size = u64::from_le_bytes([
        raw[120], raw[121], raw[122], raw[123], raw[124], raw[125], raw[126], raw[127],
    ]);
    let stream_size = if major_version == 3 { raw_size & 0xFFFF_FFFF } else { raw_size };
    DirEntry { name, obj_type, left_sibling, right_sibling, child_id, start_sector, stream_size }
}

fn walk_tree(
    dirs: &[DirEntry],
    root_child: u32,
    parent_path: &Path,
    visited: &mut [bool],
    entries: &mut Vec<Entry>,
    stream_index: &mut FxHashMap<PathBuf, usize>,
) -> io::Result<()> {
    if root_child == NO_STREAM {
        return Ok(());
    }
    let mut total_path_bytes = 0usize;
    let mut stack: Vec<(u32, PathBuf, usize)> = vec![(root_child, parent_path.to_path_buf(), 1)];
    while let Some((id, parent, depth)) = stack.pop() {
        let idx = id as usize;
        if id == NO_STREAM || idx >= dirs.len() || visited[idx] {
            continue;
        }
        visited[idx] = true;
        let entry = &dirs[idx];

        if entry.right_sibling != NO_STREAM {
            stack.push((entry.right_sibling, parent.clone(), depth));
        }
        if entry.left_sibling != NO_STREAM {
            stack.push((entry.left_sibling, parent.clone(), depth));
        }

        if !is_safe_cfb_name(&entry.name) {
            continue;
        }
        if depth > MAX_CFB_TREE_DEPTH {
            return Err(invalid_data("CFB directory nesting depth exceeds limit"));
        }
        if entries.len() >= MAX_CFB_ENTRIES {
            return Err(invalid_data("CFB directory entry count exceeds limit"));
        }
        let path = parent.join(&entry.name);
        total_path_bytes = total_path_bytes.saturating_add(path.as_os_str().len());
        if total_path_bytes > MAX_CFB_PATH_BYTES {
            return Err(invalid_data("CFB cumulative path bytes exceed limit"));
        }
        match entry.obj_type {
            OBJ_STORAGE => {
                entries.push(Entry { path: path.clone(), is_stream: false, dir_idx: idx });
                if entry.child_id != NO_STREAM {
                    stack.push((entry.child_id, path, depth + 1));
                }
            }
            OBJ_STREAM => {
                stream_index.entry(path.clone()).or_insert(idx);
                entries.push(Entry { path, is_stream: true, dir_idx: idx });
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_safe_cfb_name(name: &str) -> bool {
    if name.is_empty() || name.contains(['/', '\\', '\0']) {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};

    use super::*;

    #[test]
    fn reads_mini_regular_and_v4_streams() -> io::Result<()> {
        for version in [cfb::Version::V3, cfb::Version::V4] {
            let mut cursor = Cursor::new(Vec::new());
            let big_payload: Vec<u8> = (0..12_345).map(|i| (i % 251) as u8).collect();
            {
                let mut cf = cfb::CompoundFile::create_with_version(version, &mut cursor)?;
                cf.create_storage("/Nested")?;
                cf.create_stream("/Mini")?.write_all(b"hello mini")?;
                cf.create_stream("/Empty")?.write_all(b"")?;
                cf.create_stream("/Nested/Big")?.write_all(&big_payload)?;
                cf.flush()?;
            }
            cursor.set_position(0);
            let mut reader = CompoundFile::open(cursor)?;
            let streams: Vec<PathBuf> =
                reader.walk().filter(|e| e.is_stream()).map(|e| e.path().to_path_buf()).collect();
            assert_eq!(streams.len(), 3);

            let mut mini = Vec::new();
            reader.open_stream(Path::new("/Mini"))?.read_to_end(&mut mini)?;
            assert_eq!(mini, b"hello mini");

            let mut empty = Vec::new();
            reader.open_stream(Path::new("/Empty"))?.read_to_end(&mut empty)?;
            assert!(empty.is_empty());

            // Read big stream with small buffer chunks to exercise sector transitions.
            let mut big = Vec::new();
            let mut s = reader.open_stream(Path::new("/Nested/Big"))?;
            let mut buf = [0u8; 313];
            loop {
                let n = s.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                big.extend_from_slice(&buf[..n]);
            }
            assert_eq!(big, big_payload);
        }
        Ok(())
    }

    #[test]
    fn rejects_unsafe_cfb_entry_names_and_fat_cycles() -> io::Result<()> {
        assert!(!is_safe_cfb_name(".."));
        assert!(!is_safe_cfb_name("."));
        assert!(!is_safe_cfb_name("a/b"));
        assert!(!is_safe_cfb_name("a\\b"));
        assert!(!is_safe_cfb_name(""));
        assert!(is_safe_cfb_name("Workbook"));

        let mut cursor = Cursor::new(Vec::new());
        let big_payload = vec![b'A'; 8_192];
        {
            let mut cf = cfb::CompoundFile::create_with_version(cfb::Version::V3, &mut cursor)?;
            cf.create_stream("/Big")?.write_all(&big_payload)?;
            cf.flush()?;
        }
        cursor.set_position(0);
        let mut reader = CompoundFile::open(cursor)?;
        // Corrupt the stream's first FAT entry into a self-cycle.
        let dir_idx = *reader.stream_index.get(Path::new("/Big")).expect("Big stream");
        let start = reader.dirs[dir_idx].start_sector as usize;
        reader.fat[start] = start as u32;
        let mut out = Vec::new();
        let err = reader.open_stream(Path::new("/Big"))?.read_to_end(&mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        Ok(())
    }

    #[test]
    fn rejects_excessive_cfb_directory_depth_and_preserves_duplicate_stream_indices() {
        // Build a synthetic directory table deeper than MAX_CFB_TREE_DEPTH.
        let depth = MAX_CFB_TREE_DEPTH + 2;
        let mut dirs = Vec::with_capacity(depth + 1);
        dirs.push(DirEntry {
            name: "Root Entry".into(),
            obj_type: OBJ_ROOT,
            left_sibling: NO_STREAM,
            right_sibling: NO_STREAM,
            child_id: 1,
            start_sector: END_OF_CHAIN,
            stream_size: 0,
        });
        for i in 1..=depth {
            dirs.push(DirEntry {
                name: format!("S{i:03}"),
                obj_type: OBJ_STORAGE,
                left_sibling: NO_STREAM,
                right_sibling: NO_STREAM,
                child_id: if i < depth { (i + 1) as u32 } else { NO_STREAM },
                start_sector: END_OF_CHAIN,
                stream_size: 0,
            });
        }
        let mut visited = vec![false; dirs.len()];
        let mut entries = Vec::new();
        let mut stream_index = FxHashMap::default();
        let err = walk_tree(
            &dirs,
            dirs[0].child_id,
            Path::new("/"),
            &mut visited,
            &mut entries,
            &mut stream_index,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Two sibling streams with the same path must both yield distinct dir_idx entries.
        let dup_dirs = vec![
            DirEntry {
                name: "Root Entry".into(),
                obj_type: OBJ_ROOT,
                left_sibling: NO_STREAM,
                right_sibling: NO_STREAM,
                child_id: 1,
                start_sector: END_OF_CHAIN,
                stream_size: 0,
            },
            DirEntry {
                name: "Same".into(),
                obj_type: OBJ_STREAM,
                left_sibling: NO_STREAM,
                right_sibling: 2,
                child_id: NO_STREAM,
                start_sector: 0,
                stream_size: 4,
            },
            DirEntry {
                name: "Same".into(),
                obj_type: OBJ_STREAM,
                left_sibling: NO_STREAM,
                right_sibling: NO_STREAM,
                child_id: NO_STREAM,
                start_sector: 1,
                stream_size: 4,
            },
        ];
        let mut visited = vec![false; dup_dirs.len()];
        let mut entries = Vec::new();
        let mut stream_index = FxHashMap::default();
        walk_tree(
            &dup_dirs,
            dup_dirs[0].child_id,
            Path::new("/"),
            &mut visited,
            &mut entries,
            &mut stream_index,
        )
        .unwrap();
        let idxs: Vec<usize> =
            entries.iter().filter(|e| e.is_stream()).map(Entry::dir_idx).collect();
        assert_eq!(idxs, vec![1, 2]);
    }
}

//! Offline, pure-Rust, read-only PDF page text extraction, without rendering,
//! OCR, or executing PDF actions.
//!
//! Bounds input size, xref/object-stream decompression, per-page stream/font
//! work, page count, and aggregate UTF-8 output.
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    fs::File,
    io::Read,
    path::Path,
    rc::Rc,
};

use anyhow::{Result, bail};
use flate2::read::ZlibDecoder;

use super::ExtractionLimitExceeded;
use crate::{ScanControl, archive::limits::ResourceLimits};

const MAX_BYTES: usize = 256 * 1024 * 1024;
const MAX_STREAM_BYTES: usize = 32 * 1024 * 1024;
const MAX_PAGES: usize = 10_000;
const MAX_PAGE_TREE_VISITS: usize = MAX_PAGES * 8;
const MAX_PARSE_DEPTH: usize = 64;
const MAX_XREF_HOPS: usize = 64;
const MAX_XREF_ENTRIES: usize = 250_000;
const MAX_OBJSTM_ENTRIES: usize = 65_536;
const MAX_TOTAL_OBJSTM_ENTRIES: usize = 250_000;
const MAX_STREAM_FILTERS: usize = 16;
const MAX_STARTXREF_CANDIDATES: usize = 1_024;
const MAX_CMAP_TOKENS: usize = 262_144;
const MAX_CMAP_CODESPACES: usize = 1_024;
const MAX_CMAP_ENTRIES: usize = 65_536;
const MAX_TREE_DEPTH: usize = 256;
const MAX_REF_DEPTH: usize = 32;

/// A PDF exceeded the page-work cap. Callers must not silently fall back to raw
/// content when a strict extraction budget is exhausted.
#[derive(Debug, thiserror::Error)]
#[error("PDF extraction exceeds page limit")]
pub struct PdfPageLimitExceeded;

/// Recognize PDF data by its header, independently of the filename extension.
#[must_use]
pub fn has_pdf_magic(data: &[u8]) -> bool {
    data.starts_with(b"%PDF-")
}

/// Extract a file into `(page-N.txt, UTF-8 text)` pairs with CLI resource policy.
/// Empty pages are omitted. Errors never return a partial page set.
pub fn extract_pdf_text_with_limits(
    path: &Path,
    resources: ResourceLimits,
) -> Result<Vec<(String, Vec<u8>)>> {
    let mut bytes = Vec::new();
    resources.reader(File::open(path)?, MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    extract_pdf_text_from_bytes_with_limits(&bytes, resources)
}

/// Extract resident PDF bytes under CLI resource policy.
pub fn extract_pdf_text_from_bytes_with_limits(
    data: &[u8],
    resources: ResourceLimits,
) -> Result<Vec<(String, Vec<u8>)>> {
    extract_pdf_text_from_bytes_with_control(data, resources, &ScanControl::default())
}

/// Extract resident PDF bytes with resource policy and cooperative execution control.
/// Unlike the convenience wrapper, this preserves a caller's operation deadline.
pub fn extract_pdf_text_from_bytes_with_control(
    data: &[u8],
    resources: ResourceLimits,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    extract_pdf(data, resources.limit(MAX_BYTES), control, false)
}

/// Extract PDF text with separate input/output byte caps and cooperative control.
///
/// XRef/object-stream loading and page/font stream decoding each enforce
/// bounded aggregate decompression work (`max_bytes`, with each stream also
/// capped at `min(max_bytes, 32 MiB)`), charging shared streams on each page
/// that uses them. At most 10,000 pages are inspected, and aggregate UTF-8
/// output is capped at `max_bytes`. Limits fail rather than truncate or return
/// partial pages. Encrypted PDFs are rejected; image-only pages produce no text
/// (no OCR). Undecodable streams are skipped unless strict mode is requested;
/// memory-limit errors still fail extraction. Embedded files, annotations, and
/// text inside Form XObjects are not extracted. Finding offsets refer to each
/// extracted page, not the original PDF bytes.
pub fn extract_pdf_text_from_bytes_with_budget(
    data: &[u8],
    max_bytes: usize,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    extract_pdf(data, Some(max_bytes), control, false)
}

/// Extract with the same budgets as [`extract_pdf_text_from_bytes_with_budget`],
/// but fail on reported page/font stream decoding errors instead of skipping them.
/// No partial page set is returned. Unsupported features such as OCR, embedded
/// files and Form XObjects remain outside the extraction scope in either mode.
pub fn extract_pdf_text_from_bytes_with_budget_strict(
    data: &[u8],
    max_bytes: usize,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    extract_pdf(data, Some(max_bytes), control, true)
}

type ObjectId = (u32, u16);
type Dict = Vec<(Vec<u8>, PdfObj)>;
type PageEntry = (usize, ObjectId, Option<Rc<Dict>>);

#[derive(Debug, Clone)]
enum PdfObj {
    Null,
    Bool,
    Int(i64),
    Real(f64),
    Name(Vec<u8>),
    Str(Vec<u8>),
    Array(Vec<PdfObj>),
    Dict(Dict),
    Ref(ObjectId),
    Stream { dict: Dict, raw_range: (usize, usize) },
}

impl PdfObj {
    fn as_dict(&self) -> Option<&Dict> {
        match self {
            PdfObj::Dict(d) | PdfObj::Stream { dict: d, .. } => Some(d),
            _ => None,
        }
    }

    fn as_name(&self) -> Option<&[u8]> {
        match self {
            PdfObj::Name(n) => Some(n),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            PdfObj::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            PdfObj::Int(n) => Some(*n as f64),
            PdfObj::Real(f) => Some(*f),
            _ => None,
        }
    }

    fn as_ref(&self) -> Option<ObjectId> {
        match self {
            PdfObj::Ref(id) => Some(*id),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[PdfObj]> {
        match self {
            PdfObj::Array(a) => Some(a),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&[u8]> {
        match self {
            PdfObj::Str(s) => Some(s),
            _ => None,
        }
    }
}

fn dict_get<'a>(dict: &'a Dict, key: &[u8]) -> Option<&'a PdfObj> {
    // Later keys override earlier duplicates per PDF conventions.
    dict.iter().rev().find(|(k, _)| k.as_slice() == key).map(|(_, v)| v)
}

#[derive(Debug, Clone, Copy)]
enum XRefEntry {
    Free,
    Uncompressed { offset: usize, generation: u16 },
    Compressed { objstm: u32 },
}

#[derive(Debug)]
enum StreamErr {
    Limit,
    Decode,
    Unsupported,
}

fn invalid_pdf() -> anyhow::Error {
    anyhow::anyhow!("invalid or unsupported PDF")
}

#[inline]
fn is_ws(b: u8) -> bool {
    matches!(b, 0x00 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

#[inline]
fn is_delim(b: u8) -> bool {
    matches!(b, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct Lexer<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos: pos.min(data.len()) }
    }

    fn skip_ws_and_comments(&mut self) {
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            if is_ws(b) {
                self.pos += 1;
            } else if b == b'%' {
                self.pos += 1;
                while self.pos < self.data.len()
                    && self.data[self.pos] != b'\n'
                    && self.data[self.pos] != b'\r'
                {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn starts_with(&self, s: &[u8]) -> bool {
        self.data[self.pos..].starts_with(s)
    }

    fn read_word(&mut self) -> &'a [u8] {
        let start = self.pos;
        while self.pos < self.data.len()
            && !is_ws(self.data[self.pos])
            && !is_delim(self.data[self.pos])
        {
            self.pos += 1;
        }
        &self.data[start..self.pos]
    }

    fn read_name(&mut self) -> Result<Vec<u8>> {
        if self.peek() != Some(b'/') {
            return Err(invalid_pdf());
        }
        self.pos += 1;
        let mut out = Vec::new();
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            if is_ws(b) || is_delim(b) {
                break;
            }
            if b == b'#'
                && self.pos + 2 < self.data.len()
                && let (Some(hi), Some(lo)) =
                    (hex_val(self.data[self.pos + 1]), hex_val(self.data[self.pos + 2]))
            {
                out.push((hi << 4) | lo);
                self.pos += 3;
                continue;
            }
            out.push(b);
            self.pos += 1;
        }
        Ok(out)
    }

    fn read_literal_string(&mut self) -> Result<Vec<u8>> {
        if self.peek() != Some(b'(') {
            return Err(invalid_pdf());
        }
        self.pos += 1;
        let mut out = Vec::new();
        let mut depth = 1usize;
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            match b {
                b'(' => {
                    depth += 1;
                    out.push(b'(');
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(out);
                    }
                    out.push(b')');
                }
                b'\\' => {
                    if self.pos >= self.data.len() {
                        return Err(invalid_pdf());
                    }
                    let esc = self.data[self.pos];
                    self.pos += 1;
                    match esc {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'(' | b')' | b'\\' => out.push(esc),
                        b'\r' => {
                            if self.peek() == Some(b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut val = (esc - b'0') as u16;
                            for _ in 0..2 {
                                if let Some(d) = self.peek().filter(|c| (b'0'..=b'7').contains(c)) {
                                    val = (val << 3) | (d - b'0') as u16;
                                    self.pos += 1;
                                } else {
                                    break;
                                }
                            }
                            out.push((val & 0xFF) as u8);
                        }
                        other => out.push(other),
                    }
                }
                b'\r' => {
                    if self.peek() == Some(b'\n') {
                        self.pos += 1;
                    }
                    out.push(b'\n');
                }
                _ => out.push(b),
            }
        }
        Err(invalid_pdf())
    }

    fn read_hex_string(&mut self) -> Result<Vec<u8>> {
        if self.peek() != Some(b'<') {
            return Err(invalid_pdf());
        }
        self.pos += 1;
        let mut out = Vec::new();
        let mut hi: Option<u8> = None;
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            if b == b'>' {
                if let Some(h) = hi {
                    out.push(h << 4);
                }
                return Ok(out);
            }
            if is_ws(b) {
                continue;
            }
            let v = hex_val(b).ok_or_else(invalid_pdf)?;
            if let Some(h) = hi.take() {
                out.push((h << 4) | v);
            } else {
                hi = Some(v);
            }
        }
        Err(invalid_pdf())
    }

    fn parse_object(&mut self, depth: usize, allow_ref: bool) -> Result<PdfObj> {
        if depth > MAX_PARSE_DEPTH {
            return Err(invalid_pdf());
        }
        self.skip_ws_and_comments();
        let b = self.peek().ok_or_else(invalid_pdf)?;
        match b {
            b'/' => Ok(PdfObj::Name(self.read_name()?)),
            b'(' => Ok(PdfObj::Str(self.read_literal_string()?)),
            b'<' => {
                if self.starts_with(b"<<") {
                    self.pos += 2;
                    let mut dict = Vec::new();
                    loop {
                        self.skip_ws_and_comments();
                        if self.starts_with(b">>") {
                            self.pos += 2;
                            return Ok(PdfObj::Dict(dict));
                        }
                        let key = self.read_name()?;
                        let val = self.parse_object(depth + 1, allow_ref)?;
                        dict.push((key, val));
                    }
                } else {
                    Ok(PdfObj::Str(self.read_hex_string()?))
                }
            }
            b'[' => {
                self.pos += 1;
                let mut arr = Vec::new();
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(PdfObj::Array(arr));
                    }
                    arr.push(self.parse_object(depth + 1, allow_ref)?);
                }
            }
            _ => {
                let word = self.read_word();
                if word.is_empty() {
                    return Err(invalid_pdf());
                }
                match word {
                    b"true" | b"false" => Ok(PdfObj::Bool),
                    b"null" => Ok(PdfObj::Null),
                    _ => {
                        let s = std::str::from_utf8(word).map_err(|_| invalid_pdf())?;
                        if let Ok(n) = s.parse::<i64>() {
                            if allow_ref && n >= 0 && n <= u32::MAX as i64 {
                                let saved = self.pos;
                                self.skip_ws_and_comments();
                                let w2 = self.read_word();
                                if let Ok(g_str) = std::str::from_utf8(w2)
                                    && let Ok(g) = g_str.parse::<u16>()
                                {
                                    self.skip_ws_and_comments();
                                    let w3 = self.read_word();
                                    if w3 == b"R" {
                                        return Ok(PdfObj::Ref((n as u32, g)));
                                    }
                                }
                                self.pos = saved;
                            }
                            Ok(PdfObj::Int(n))
                        } else if let Ok(f) = s.parse::<f64>()
                            && f.is_finite()
                        {
                            Ok(PdfObj::Real(f))
                        } else {
                            Err(invalid_pdf())
                        }
                    }
                }
            }
        }
    }
}

/// Pure-Rust, read-only PDF document index over an immutable byte slice.
struct PdfDoc<'a> {
    data: &'a [u8],
    xref: HashMap<u32, XRefEntry>,
    total_xref_entries: usize,
    max_xref_entries: usize,
    trailer: Dict,
    obj_cache: HashMap<ObjectId, PdfObj>,
    objstm_cache: HashMap<u32, HashMap<u32, PdfObj>>,
    total_objstm_entries: usize,
    endstream_positions: Option<Vec<usize>>,
    loading_objects: HashSet<ObjectId>,
    loading_objstms: HashSet<u32>,
    load_depth: usize,
    remaining_load_work: Option<usize>,
}

impl<'a> PdfDoc<'a> {
    fn parse(data: &'a [u8], max_bytes: Option<usize>, control: &ScanControl) -> Result<Self> {
        let startxref = find_startxref(data, control)?.ok_or_else(|| {
            tracing::debug!("Object load error: missing startxref");
            invalid_pdf()
        })?;
        let max_xref_entries =
            max_bytes.map_or(MAX_XREF_ENTRIES, |max| MAX_XREF_ENTRIES.min((max / 16).max(4096)));
        let mut doc = Self {
            data,
            xref: HashMap::new(),
            total_xref_entries: 0,
            max_xref_entries,
            trailer: Vec::new(),
            obj_cache: HashMap::new(),
            objstm_cache: HashMap::new(),
            total_objstm_entries: 0,
            endstream_positions: None,
            loading_objects: HashSet::new(),
            loading_objstms: HashSet::new(),
            load_depth: 0,
            remaining_load_work: max_bytes,
        };
        let mut visited_offsets = HashSet::new();
        let mut next_offset = Some(startxref);
        let mut primary_trailer_set = false;
        while let Some(offset) = next_offset {
            control.check()?;
            if visited_offsets.len() >= MAX_XREF_HOPS || !visited_offsets.insert(offset) {
                return Err(invalid_pdf());
            }
            if offset >= data.len() {
                return Err(invalid_pdf());
            }
            let mut section_xref = HashMap::new();
            let trailer_dict = doc.load_xref_section(offset, &mut section_xref, control)?;
            // Hybrid-reference PDFs store compressed objects in /XRefStm alongside classic xref;
            // within the same revision, /XRefStm overrides missing or Free entries (ISO 32000-1 §7.5.8.4).
            if let Some(xref_stm) = dict_get(&trailer_dict, b"XRefStm").and_then(PdfObj::as_int)
                && xref_stm >= 0
                && (xref_stm as usize) < data.len()
                && visited_offsets.insert(xref_stm as usize)
            {
                let _ =
                    doc.load_xref_stream(xref_stm as usize, &mut section_xref, true, control)?;
            }
            for (obj_num, entry) in section_xref {
                doc.xref.entry(obj_num).or_insert(entry);
            }
            let prev = dict_get(&trailer_dict, b"Prev")
                .and_then(PdfObj::as_int)
                .and_then(|v| usize::try_from(v).ok());
            if !primary_trailer_set {
                doc.trailer = trailer_dict;
                primary_trailer_set = true;
            } else {
                // Inherit missing trailer entries (e.g., /Root, /Encrypt) from older trailers.
                for (k, v) in trailer_dict {
                    if dict_get(&doc.trailer, &k).is_none() {
                        doc.trailer.push((k, v));
                    }
                }
            }
            next_offset = prev;
        }
        if !primary_trailer_set || doc.xref.is_empty() {
            return Err(invalid_pdf());
        }
        Ok(doc)
    }

    fn is_encrypted(&self) -> bool {
        dict_get(&self.trailer, b"Encrypt").is_some_and(|v| !matches!(v, PdfObj::Null))
    }

    fn find_endstream_from(&mut self, stream_start: usize) -> Option<usize> {
        let positions = self.endstream_positions.get_or_insert_with(|| {
            let needle = b"endstream";
            let mut out = Vec::new();
            let mut offset = 0usize;
            while offset + needle.len() <= self.data.len() {
                let Some(rel) = find_bytes(&self.data[offset..], needle) else {
                    break;
                };
                let pos = offset + rel;
                out.push(pos);
                offset = pos + needle.len();
            }
            out
        });
        let idx = positions.partition_point(|&pos| pos < stream_start);
        positions.get(idx).copied()
    }

    fn load_xref_section(
        &mut self,
        offset: usize,
        target_xref: &mut HashMap<u32, XRefEntry>,
        control: &ScanControl,
    ) -> Result<Dict> {
        let mut lex = Lexer::new(self.data, offset);
        lex.skip_ws_and_comments();
        if lex.starts_with(b"xref")
            && lex.data.get(lex.pos + 4).is_none_or(|&b| is_ws(b) || b == b'%')
        {
            lex.pos += 4;
            loop {
                control.check()?;
                lex.skip_ws_and_comments();
                if lex.starts_with(b"trailer")
                    && lex.data.get(lex.pos + 7).is_none_or(|&b| is_ws(b) || is_delim(b))
                {
                    lex.pos += 7;
                    break;
                }
                let first_w = lex.read_word();
                let first: u32 = std::str::from_utf8(first_w)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(invalid_pdf)?;
                lex.skip_ws_and_comments();
                let count_w = lex.read_word();
                let count: u32 = std::str::from_utf8(count_w)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(invalid_pdf)?;
                if (count as usize) > self.max_xref_entries.saturating_sub(self.total_xref_entries)
                {
                    return Err(ExtractionLimitExceeded::Bytes.into());
                }
                for i in 0..count {
                    if i & 0x3FF == 0 {
                        control.check()?;
                    }
                    lex.skip_ws_and_comments();
                    let off_w = lex.read_word();
                    let entry_off: usize = std::str::from_utf8(off_w)
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(invalid_pdf)?;
                    lex.skip_ws_and_comments();
                    let gen_w = lex.read_word();
                    let entry_gen: u16 = std::str::from_utf8(gen_w)
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(invalid_pdf)?;
                    lex.skip_ws_and_comments();
                    let flag_w = lex.read_word();
                    let obj_num = first.checked_add(i).ok_or_else(invalid_pdf)?;
                    let entry = match flag_w {
                        b"n" => {
                            XRefEntry::Uncompressed { offset: entry_off, generation: entry_gen }
                        }
                        b"f" => XRefEntry::Free,
                        _ => return Err(invalid_pdf()),
                    };
                    self.total_xref_entries += 1;
                    target_xref.entry(obj_num).or_insert(entry);
                }
            }
            match lex.parse_object(0, true)? {
                PdfObj::Dict(d) => Ok(d),
                _ => Err(invalid_pdf()),
            }
        } else {
            self.load_xref_stream(offset, target_xref, false, control)
        }
    }

    fn load_xref_stream(
        &mut self,
        offset: usize,
        target_xref: &mut HashMap<u32, XRefEntry>,
        override_free: bool,
        control: &ScanControl,
    ) -> Result<Dict> {
        let (_, obj) = self.parse_indirect_at(offset, None)?;
        let (dict, raw_range) = match obj {
            PdfObj::Stream { dict, raw_range } => (dict, raw_range),
            _ => return Err(invalid_pdf()),
        };
        if dict_get(&dict, b"Type").and_then(PdfObj::as_name) != Some(b"XRef") {
            return Err(invalid_pdf());
        }
        let decoded = decompress_stream(self.data, &dict, raw_range, &mut self.remaining_load_work)
            .map_err(|e| match e {
                StreamErr::Limit => ExtractionLimitExceeded::Bytes.into(),
                StreamErr::Decode | StreamErr::Unsupported => invalid_pdf(),
            })?;

        let w_arr = dict_get(&dict, b"W").and_then(PdfObj::as_array).ok_or_else(invalid_pdf)?;
        if w_arr.len() != 3 {
            return Err(invalid_pdf());
        }
        let mut w = [0usize; 3];
        for (i, item) in w_arr.iter().enumerate() {
            let v = item.as_int().ok_or_else(invalid_pdf)?;
            if !(0..=8).contains(&v) {
                return Err(invalid_pdf());
            }
            w[i] = v as usize;
        }
        let entry_size = w[0] + w[1] + w[2];
        if entry_size == 0 {
            return Err(invalid_pdf());
        }
        let size = dict_get(&dict, b"Size")
            .and_then(PdfObj::as_int)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(invalid_pdf)?;
        let ranges: Vec<(u32, u32)> = if let Some(idx) =
            dict_get(&dict, b"Index").and_then(PdfObj::as_array)
        {
            if !idx.len().is_multiple_of(2) {
                return Err(invalid_pdf());
            }
            let mut r = Vec::with_capacity(idx.len() / 2);
            for pair in idx.as_chunks::<2>().0 {
                let first =
                    pair[0].as_int().and_then(|v| u32::try_from(v).ok()).ok_or_else(invalid_pdf)?;
                let count =
                    pair[1].as_int().and_then(|v| u32::try_from(v).ok()).ok_or_else(invalid_pdf)?;
                r.push((first, count));
            }
            r
        } else {
            vec![(0, size)]
        };

        let mut cursor = 0usize;
        for (first, count) in ranges {
            if (count as usize) > self.max_xref_entries.saturating_sub(self.total_xref_entries) {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            for i in 0..count {
                if i & 0x3FF == 0 {
                    control.check()?;
                }
                if cursor + entry_size > decoded.len() {
                    return Err(invalid_pdf());
                }
                let f0 = if w[0] == 0 { 1 } else { read_be_u64(&decoded[cursor..cursor + w[0]]) };
                let f1 = read_be_u64(&decoded[cursor + w[0]..cursor + w[0] + w[1]]);
                let f2 = read_be_u64(&decoded[cursor + w[0] + w[1]..cursor + entry_size]);
                cursor += entry_size;
                self.total_xref_entries += 1;
                let obj_num = first.checked_add(i).ok_or_else(invalid_pdf)?;
                let entry = match f0 {
                    0 => XRefEntry::Free,
                    1 => XRefEntry::Uncompressed {
                        offset: usize::try_from(f1).map_err(|_| invalid_pdf())?,
                        generation: u16::try_from(f2).unwrap_or(0),
                    },
                    2 => XRefEntry::Compressed {
                        objstm: u32::try_from(f1).map_err(|_| invalid_pdf())?,
                    },
                    _ => continue,
                };
                match target_xref.entry(obj_num) {
                    Entry::Vacant(v) => {
                        v.insert(entry);
                    }
                    Entry::Occupied(mut o)
                        if override_free && matches!(o.get(), XRefEntry::Free) =>
                    {
                        o.insert(entry);
                    }
                    Entry::Occupied(_) => {}
                }
            }
        }
        Ok(dict)
    }

    fn parse_indirect_at(
        &mut self,
        offset: usize,
        expected: Option<ObjectId>,
    ) -> Result<(ObjectId, PdfObj)> {
        if self.load_depth >= MAX_REF_DEPTH {
            return Err(invalid_pdf());
        }
        if offset >= self.data.len() {
            if let Some(id) = expected {
                tracing::debug!(
                    "Object load error for {} {} at out-of-range offset {}",
                    id.0,
                    id.1,
                    offset
                );
            }
            return Err(invalid_pdf());
        }
        let mut lex = Lexer::new(self.data, offset);
        lex.skip_ws_and_comments();
        let num_w = lex.read_word();
        let obj_num: u32 = match std::str::from_utf8(num_w).ok().and_then(|s| s.parse().ok()) {
            Some(n) => n,
            None => {
                if let Some(id) = expected {
                    tracing::debug!(
                        "Object load error for {} {} at offset {}: invalid object number",
                        id.0,
                        id.1,
                        offset
                    );
                }
                return Err(invalid_pdf());
            }
        };
        lex.skip_ws_and_comments();
        let gen_w = lex.read_word();
        let generation: u16 = match std::str::from_utf8(gen_w).ok().and_then(|s| s.parse().ok()) {
            Some(g) => g,
            None => {
                if let Some(id) = expected {
                    tracing::debug!(
                        "Object load error for {} {} at offset {}: invalid generation",
                        id.0,
                        id.1,
                        offset
                    );
                }
                return Err(invalid_pdf());
            }
        };
        lex.skip_ws_and_comments();
        if lex.read_word() != b"obj" {
            if let Some(id) = expected {
                tracing::debug!(
                    "Object load error for {} {} at offset {}: missing obj keyword",
                    id.0,
                    id.1,
                    offset
                );
            }
            return Err(invalid_pdf());
        }
        if let Some(exp) = expected
            && (obj_num, generation) != exp
        {
            tracing::debug!(
                "Object load error for {} {} at offset {}: found {} {}",
                exp.0,
                exp.1,
                offset,
                obj_num,
                generation
            );
            return Err(invalid_pdf());
        }
        let obj_id = (obj_num, generation);
        if !self.loading_objects.insert(obj_id) {
            return Err(invalid_pdf());
        }
        self.load_depth += 1;
        let result = (|| -> Result<(ObjectId, PdfObj)> {
            let obj = lex.parse_object(0, true)?;
            lex.skip_ws_and_comments();
            if matches!(obj, PdfObj::Dict(_))
                && lex.starts_with(b"stream")
                && lex.data.get(lex.pos + 6).is_some_and(|&b| b == b'\r' || b == b'\n')
            {
                let PdfObj::Dict(dict) = obj else { unreachable!() };
                lex.pos += 6;
                if lex.peek() == Some(b'\r') {
                    lex.pos += 1;
                    if lex.peek() == Some(b'\n') {
                        lex.pos += 1;
                    }
                } else if lex.peek() == Some(b'\n') {
                    lex.pos += 1;
                }
                let stream_start = lex.pos;
                let declared_len = match dict_get(&dict, b"Length") {
                    Some(PdfObj::Int(n)) if *n >= 0 => usize::try_from(*n).ok(),
                    Some(PdfObj::Ref(len_id)) => {
                        let len_id = *len_id;
                        if !self.loading_objects.contains(&len_id) {
                            match self.get_object(len_id) {
                                Ok(obj) => obj.as_int().and_then(|n| usize::try_from(n).ok()),
                                Err(err) if err.is::<ExtractionLimitExceeded>() => return Err(err),
                                Err(_) => None,
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                let stream_end = if let Some(len) = declared_len
                    && stream_start.checked_add(len).is_some_and(|e| e <= self.data.len())
                {
                    stream_start + len
                } else if let Some(mut end) = self.find_endstream_from(stream_start) {
                    if end >= stream_start + 2 && &self.data[end - 2..end] == b"\r\n" {
                        end -= 2;
                    } else if end > stream_start
                        && (self.data[end - 1] == b'\n' || self.data[end - 1] == b'\r')
                    {
                        end -= 1;
                    }
                    end
                } else {
                    return Err(invalid_pdf());
                };
                return Ok((
                    obj_id,
                    PdfObj::Stream { dict, raw_range: (stream_start, stream_end) },
                ));
            }
            Ok((obj_id, obj))
        })();
        self.load_depth -= 1;
        self.loading_objects.remove(&obj_id);
        result
    }

    fn load_objstm(&mut self, objstm_num: u32) -> Result<()> {
        if self.objstm_cache.contains_key(&objstm_num) {
            return Ok(());
        }
        // Prevent recursive ObjStm reference cycles.
        if !self.loading_objstms.insert(objstm_num) {
            return Err(invalid_pdf());
        }
        let result = (|| -> Result<()> {
            let Some(XRefEntry::Uncompressed { offset, generation }) =
                self.xref.get(&objstm_num).copied()
            else {
                return Err(invalid_pdf());
            };
            let (_, obj) = self.parse_indirect_at(offset, Some((objstm_num, generation)))?;
            let (dict, raw_range) = match obj {
                PdfObj::Stream { dict, raw_range } => (dict, raw_range),
                _ => return Err(invalid_pdf()),
            };
            if dict_get(&dict, b"Type").and_then(PdfObj::as_name) != Some(b"ObjStm") {
                return Err(invalid_pdf());
            }
            let n = dict_get(&dict, b"N")
                .and_then(PdfObj::as_int)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(invalid_pdf)?;
            if n > MAX_OBJSTM_ENTRIES
                || n > MAX_TOTAL_OBJSTM_ENTRIES.saturating_sub(self.total_objstm_entries)
            {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            let first = dict_get(&dict, b"First")
                .and_then(PdfObj::as_int)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(invalid_pdf)?;
            let decoded =
                decompress_stream(self.data, &dict, raw_range, &mut self.remaining_load_work)
                    .map_err(|e| match e {
                        StreamErr::Limit => ExtractionLimitExceeded::Bytes.into(),
                        StreamErr::Decode | StreamErr::Unsupported => invalid_pdf(),
                    })?;
            // Each header pair requires at least two decimal tokens and two separators (~4 bytes).
            if first > decoded.len() || (n > 0 && n > first.saturating_div(3).saturating_add(1)) {
                return Err(invalid_pdf());
            }
            let mut header_lex = Lexer::new(&decoded[..first], 0);
            let mut offsets = Vec::with_capacity(n.min(4096));
            for _ in 0..n {
                header_lex.skip_ws_and_comments();
                let num_w = header_lex.read_word();
                let obj_num: u32 = std::str::from_utf8(num_w)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(invalid_pdf)?;
                header_lex.skip_ws_and_comments();
                let off_w = header_lex.read_word();
                let rel_off: usize = std::str::from_utf8(off_w)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(invalid_pdf)?;
                offsets.push((obj_num, rel_off));
            }
            let mut objects = HashMap::with_capacity(offsets.len());
            for (obj_num, rel_off) in offsets {
                let abs = first.checked_add(rel_off).ok_or_else(invalid_pdf)?;
                if abs >= decoded.len() {
                    return Err(invalid_pdf());
                }
                let mut body_lex = Lexer::new(&decoded, abs);
                if let Ok(parsed) = body_lex.parse_object(0, true) {
                    objects.insert(obj_num, parsed);
                }
            }
            self.total_objstm_entries = self.total_objstm_entries.saturating_add(objects.len());
            self.objstm_cache.insert(objstm_num, objects);
            Ok(())
        })();
        self.loading_objstms.remove(&objstm_num);
        result
    }

    fn get_object(&mut self, id: ObjectId) -> Result<PdfObj> {
        if let Some(cached) = self.obj_cache.get(&id) {
            return Ok(cached.clone());
        }
        let Some(entry) = self.xref.get(&id.0).copied() else {
            return Ok(PdfObj::Null);
        };
        let obj = match entry {
            XRefEntry::Free => PdfObj::Null,
            XRefEntry::Uncompressed { offset, generation } => {
                if generation != id.1 {
                    return Ok(PdfObj::Null);
                }
                let (_, parsed) = self.parse_indirect_at(offset, Some(id))?;
                parsed
            }
            XRefEntry::Compressed { objstm } => {
                if id.1 != 0 {
                    return Ok(PdfObj::Null);
                }
                self.load_objstm(objstm)?;
                self.objstm_cache
                    .get(&objstm)
                    .and_then(|m| m.get(&id.0))
                    .cloned()
                    .unwrap_or(PdfObj::Null)
            }
        };
        self.obj_cache.insert(id, obj.clone());
        Ok(obj)
    }

    fn deref(&mut self, mut obj: PdfObj) -> Result<(Option<ObjectId>, PdfObj)> {
        let mut last_id = None;
        for _ in 0..MAX_REF_DEPTH {
            match obj {
                PdfObj::Ref(id) => {
                    last_id = Some(id);
                    obj = self.get_object(id)?;
                }
                other => return Ok((last_id, other)),
            }
        }
        Err(invalid_pdf())
    }

    fn catalog(&mut self) -> Result<Dict> {
        let root = dict_get(&self.trailer, b"Root").cloned().ok_or_else(invalid_pdf)?;
        let (_, obj) = self.deref(root)?;
        match obj {
            PdfObj::Dict(d) => Ok(d),
            _ => Err(invalid_pdf()),
        }
    }

    fn collect_pages(
        &mut self,
        max_bytes: Option<usize>,
        control: &ScanControl,
    ) -> Result<Vec<PageEntry>> {
        let catalog = self.catalog()?;
        let Some(pages_entry) = dict_get(&catalog, b"Pages").cloned() else {
            return Ok(Vec::new());
        };
        let Some(root_id) = pages_entry.as_ref() else {
            // Direct /Pages dictionary without indirect Kids tree remains empty.
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut seen_pages = HashSet::new();
        let mut active_path = HashSet::new();
        let mut total_leaves = 0usize;
        let mut total_visits = 0usize;
        self.walk_page_tree(
            root_id,
            None,
            0,
            max_bytes,
            control,
            &mut active_path,
            &mut seen_pages,
            &mut total_leaves,
            &mut total_visits,
            &mut out,
        )?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_page_tree(
        &mut self,
        node_id: ObjectId,
        inherited_resources: Option<Rc<Dict>>,
        depth: usize,
        max_bytes: Option<usize>,
        control: &ScanControl,
        active_path: &mut HashSet<ObjectId>,
        seen_pages: &mut HashSet<ObjectId>,
        total_leaves: &mut usize,
        total_visits: &mut usize,
        out: &mut Vec<PageEntry>,
    ) -> Result<()> {
        control.check()?;
        *total_visits += 1;
        if *total_visits > MAX_PAGE_TREE_VISITS {
            return Err(PdfPageLimitExceeded.into());
        }
        if depth >= MAX_TREE_DEPTH || !active_path.insert(node_id) {
            return Err(invalid_pdf());
        }
        let obj = self.get_object(node_id)?;
        let dict = match obj {
            PdfObj::Dict(d) => d,
            _ => {
                active_path.remove(&node_id);
                return Err(invalid_pdf());
            }
        };
        let effective_resources = match dict_get(&dict, b"Resources").cloned() {
            Some(res_obj) => match self.deref(res_obj)?.1 {
                PdfObj::Dict(d) => Some(Rc::new(d)),
                _ => inherited_resources,
            },
            None => inherited_resources,
        };
        let node_type = dict_get(&dict, b"Type").and_then(PdfObj::as_name);
        if node_type == Some(b"Pages") || dict_get(&dict, b"Kids").is_some() {
            if let Some(kids_obj) = dict_get(&dict, b"Kids").cloned() {
                let (_, kids_resolved) = self.deref(kids_obj)?;
                if let PdfObj::Array(kids) = kids_resolved {
                    for kid in kids {
                        if let Some(kid_id) = kid.as_ref() {
                            self.walk_page_tree(
                                kid_id,
                                effective_resources.clone(),
                                depth + 1,
                                max_bytes,
                                control,
                                active_path,
                                seen_pages,
                                total_leaves,
                                total_visits,
                                out,
                            )?;
                        }
                    }
                }
            }
        } else if node_type == Some(b"Page") {
            let page_index = *total_leaves;
            *total_leaves += 1;
            if max_bytes.is_some() && page_index >= MAX_PAGES {
                active_path.remove(&node_id);
                return Err(PdfPageLimitExceeded.into());
            }
            if seen_pages.insert(node_id) {
                out.push((page_index + 1, node_id, effective_resources));
            }
        }
        active_path.remove(&node_id);
        Ok(())
    }

    fn decode_stream_obj(
        &mut self,
        mut dict: Dict,
        raw_range: (usize, usize),
        remaining_work: &mut Option<usize>,
    ) -> std::result::Result<Vec<u8>, StreamErr> {
        // Page and font streams can store their filter and parameters, or
        // individual entries of the filter arrays, as indirect references.
        let mut resolve = |value: &mut PdfObj| {
            if let PdfObj::Ref(id) = value {
                *value = self
                    .deref(PdfObj::Ref(*id))
                    .map_err(|err| {
                        if err.is::<ExtractionLimitExceeded>() {
                            StreamErr::Limit
                        } else {
                            StreamErr::Decode
                        }
                    })?
                    .1;
            }
            Ok(())
        };
        for (key, value) in &mut dict {
            if key == b"Filter" || key == b"DecodeParms" {
                resolve(value)?;
                if let PdfObj::Array(items) = value {
                    for item in items {
                        resolve(item)?;
                    }
                }
            }
        }
        decompress_stream(self.data, &dict, raw_range, remaining_work)
    }
}

fn find_startxref(data: &[u8], control: &ScanControl) -> Result<Option<usize>> {
    let tail_start = data.len().saturating_sub(65_536);
    let tail = &data[tail_start..];
    let needle = b"startxref";
    let mut pos = tail.len();
    let mut attempts = 0usize;
    while pos >= needle.len() {
        control.check()?;
        if attempts >= MAX_STARTXREF_CANDIDATES {
            break;
        }
        let Some(idx) = rfind_bytes(&tail[..pos], needle) else {
            break;
        };
        attempts += 1;
        let abs = tail_start + idx + needle.len();
        // ISO 32000-1 §7.5.5: `startxref` must be separated from the decimal byte offset by
        // whitespace (or a PDF comment). Checking the immediate byte rejects concatenated tokens
        // like `startxrefstartxref...` in O(1), and bounding the forward scan avoids O(N^2) work.
        if data.get(abs).is_some_and(|&b| is_ws(b) || b == b'%') {
            let scan_end = (abs + 256).min(data.len());
            let mut lex = Lexer::new(&data[..scan_end], abs);
            lex.skip_ws_and_comments();
            let start = lex.pos;
            while lex.pos < scan_end && data[lex.pos].is_ascii_digit() && lex.pos - start <= 20 {
                lex.pos += 1;
            }
            let valid_delim =
                lex.pos > start && data.get(lex.pos).is_none_or(|&b| is_ws(b) || is_delim(b));
            if valid_delim
                && let Ok(s) = std::str::from_utf8(&data[start..lex.pos])
                && let Ok(offset) = s.parse::<usize>()
            {
                return Ok(Some(offset));
            }
        }
        pos = idx;
    }
    Ok(None)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn read_be_u64(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | b as u64;
    }
    v
}

// ── Stream Filters & Predictors ──────────────────────────────────────────────

fn debit_stream_work(
    remaining_work: &mut Option<usize>,
    amount: usize,
) -> std::result::Result<(), StreamErr> {
    if let Some(bytes) = remaining_work {
        match bytes.checked_sub(amount) {
            Some(rem) => *bytes = rem,
            None => {
                *bytes = 0;
                return Err(StreamErr::Limit);
            }
        }
    }
    Ok(())
}

fn decompress_stream(
    full_data: &[u8],
    dict: &Dict,
    raw_range: (usize, usize),
    remaining_work: &mut Option<usize>,
) -> std::result::Result<Vec<u8>, StreamErr> {
    let (start, end) = raw_range;
    if start > end || end > full_data.len() {
        return Err(StreamErr::Decode);
    }
    let raw = &full_data[start..end];
    let filters: &[PdfObj] = match dict_get(dict, b"Filter") {
        None | Some(PdfObj::Null) => &[],
        Some(name @ PdfObj::Name(_)) => std::slice::from_ref(name),
        Some(PdfObj::Array(arr)) => arr,
        _ => return Err(StreamErr::Decode),
    };
    if filters.len() > MAX_STREAM_FILTERS {
        return Err(StreamErr::Limit);
    }
    if filters.is_empty() {
        let limit = remaining_work.map_or(usize::MAX, |bytes| bytes.min(MAX_STREAM_BYTES));
        if raw.len() > limit {
            return Err(StreamErr::Limit);
        }
        debit_stream_work(remaining_work, raw.len())?;
        return Ok(raw.to_vec());
    }
    let parms_obj = dict_get(dict, b"DecodeParms");
    let mut current = Cow::Borrowed(raw);
    for (idx, filter) in filters.iter().enumerate() {
        let limit = remaining_work.map_or(usize::MAX, |bytes| bytes.min(MAX_STREAM_BYTES));
        let parm_dict: Option<&Dict> = match parms_obj {
            Some(PdfObj::Dict(d)) if idx == 0 => Some(d),
            Some(PdfObj::Array(arr)) => arr.get(idx).and_then(PdfObj::as_dict),
            _ => None,
        };
        let mut produced = Vec::new();
        let mut inflated_len = 0usize;
        let step_result = match filter.as_name().ok_or(StreamErr::Decode)? {
            b"FlateDecode" | b"Fl" => {
                decode_flate(&current, limit, &mut produced, &mut inflated_len)
                    .and_then(|()| apply_predictor(std::mem::take(&mut produced), parm_dict, limit))
            }
            b"LZWDecode" | b"LZW" => {
                let early_change = parm_dict
                    .and_then(|d| dict_get(d, b"EarlyChange"))
                    .and_then(PdfObj::as_int)
                    .unwrap_or(1)
                    != 0;
                decode_lzw(&current, early_change, limit, &mut produced).and_then(|()| {
                    inflated_len = produced.len();
                    apply_predictor(std::mem::take(&mut produced), parm_dict, limit)
                })
            }
            b"ASCIIHexDecode" | b"AHx" => decode_ascii_hex(&current, limit, &mut produced)
                .map(|()| std::mem::take(&mut produced)),
            b"ASCII85Decode" | b"A85" => decode_ascii85(&current, limit, &mut produced)
                .map(|()| std::mem::take(&mut produced)),
            b"RunLengthDecode" | b"RL" => decode_run_length(&current, limit, &mut produced)
                .map(|()| std::mem::take(&mut produced)),
            b"Crypt" => {
                let is_identity = parm_dict
                    .and_then(|d| dict_get(d, b"Name"))
                    .and_then(PdfObj::as_name)
                    .is_none_or(|n| n == b"Identity");
                if !is_identity {
                    return Err(StreamErr::Unsupported);
                }
                if current.len() > limit {
                    return Err(StreamErr::Limit);
                }
                debit_stream_work(remaining_work, current.len().max(1))?;
                continue;
            }
            _ => return Err(StreamErr::Unsupported),
        };
        match step_result {
            Ok(decoded) => {
                debit_stream_work(remaining_work, decoded.len().max(inflated_len))?;
                current = Cow::Owned(decoded);
            }
            Err(err) => {
                // Charge bytes produced before failure so corrupted high-ratio streams cannot
                // repeat full MAX_STREAM_BYTES decodes across pages without exhausting the budget.
                let spent = produced.len().max(inflated_len).max(1);
                debit_stream_work(remaining_work, spent)?;
                return Err(err);
            }
        }
    }
    Ok(current.into_owned())
}

fn decode_flate(
    input: &[u8],
    limit: usize,
    out: &mut Vec<u8>,
    inflated_bytes: &mut usize,
) -> std::result::Result<(), StreamErr> {
    let mut decoder = ZlibDecoder::new(input);
    let take_cap = (limit as u64).saturating_add(1);
    let read_res = (&mut decoder).take(take_cap).read_to_end(out);
    *inflated_bytes = usize::try_from(decoder.total_out()).unwrap_or(usize::MAX);
    read_res.map_err(|_| StreamErr::Decode)?;
    if out.len() > limit {
        return Err(StreamErr::Limit);
    }
    Ok(())
}

fn decode_ascii_hex(
    input: &[u8],
    limit: usize,
    out: &mut Vec<u8>,
) -> std::result::Result<(), StreamErr> {
    let mut hi: Option<u8> = None;
    for &b in input {
        if b == b'>' {
            break;
        }
        if is_ws(b) {
            continue;
        }
        let v = hex_val(b).ok_or(StreamErr::Decode)?;
        if let Some(h) = hi.take() {
            if out.len() >= limit {
                return Err(StreamErr::Limit);
            }
            out.push((h << 4) | v);
        } else {
            hi = Some(v);
        }
    }
    if let Some(h) = hi {
        if out.len() >= limit {
            return Err(StreamErr::Limit);
        }
        out.push(h << 4);
    }
    Ok(())
}

fn decode_ascii85(
    input: &[u8],
    limit: usize,
    out: &mut Vec<u8>,
) -> std::result::Result<(), StreamErr> {
    let mut group = [0u32; 5];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        let b = input[i];
        i += 1;
        if is_ws(b) {
            continue;
        }
        if b == b'~' {
            if input.get(i) == Some(&b'>') {
                break;
            }
            return Err(StreamErr::Decode);
        }
        if b == b'z' {
            if count != 0 {
                return Err(StreamErr::Decode);
            }
            if out.len() + 4 > limit {
                return Err(StreamErr::Limit);
            }
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        if !(b'!'..=b'u').contains(&b) {
            return Err(StreamErr::Decode);
        }
        group[count] = (b - b'!') as u32;
        count += 1;
        if count == 5 {
            let val = group.iter().try_fold(0u64, |acc, &d| Some(acc * 85 + d as u64)).unwrap();
            let v = u32::try_from(val).map_err(|_| StreamErr::Decode)?;
            if out.len() + 4 > limit {
                return Err(StreamErr::Limit);
            }
            out.extend_from_slice(&v.to_be_bytes());
            count = 0;
        }
    }
    if count == 1 {
        return Err(StreamErr::Decode);
    }
    if count > 1 {
        for slot in &mut group[count..] {
            *slot = 84;
        }
        let val = group.iter().fold(0u64, |acc, &d| acc * 85 + d as u64);
        let v = u32::try_from(val).map_err(|_| StreamErr::Decode)?;
        let bytes = v.to_be_bytes();
        let emit = count - 1;
        if out.len() + emit > limit {
            return Err(StreamErr::Limit);
        }
        out.extend_from_slice(&bytes[..emit]);
    }
    Ok(())
}

fn decode_run_length(
    input: &[u8],
    limit: usize,
    out: &mut Vec<u8>,
) -> std::result::Result<(), StreamErr> {
    let mut i = 0usize;
    while i < input.len() {
        let len = input[i];
        i += 1;
        if len == 128 {
            break;
        } else if len < 128 {
            let n = len as usize + 1;
            if i + n > input.len() {
                return Err(StreamErr::Decode);
            }
            if out.len() + n > limit {
                return Err(StreamErr::Limit);
            }
            out.extend_from_slice(&input[i..i + n]);
            i += n;
        } else {
            let n = 257 - len as usize;
            let val = *input.get(i).ok_or(StreamErr::Decode)?;
            i += 1;
            if out.len() + n > limit {
                return Err(StreamErr::Limit);
            }
            out.resize(out.len() + n, val);
        }
    }
    Ok(())
}

/// Pure-Rust PDF LZW decoder (ISO 32000-1 §7.4.4, MSB-first, 9..12-bit codes).
fn decode_lzw(
    input: &[u8],
    early_change: bool,
    limit: usize,
    out: &mut Vec<u8>,
) -> std::result::Result<(), StreamErr> {
    const CLEAR: u16 = 256;
    const EOD: u16 = 257;
    const MAX_TABLE: usize = 4096;

    let mut bit_buf: u32 = 0;
    let mut bits_avail: u8 = 0;
    let mut byte_pos = 0usize;

    let read_code =
        |width: u8, bit_buf: &mut u32, bits_avail: &mut u8, byte_pos: &mut usize| -> Option<u16> {
            while *bits_avail < width {
                let b = *input.get(*byte_pos)?;
                *byte_pos += 1;
                *bit_buf = (*bit_buf << 8) | b as u32;
                *bits_avail += 8;
            }
            *bits_avail -= width;
            let code = ((*bit_buf >> *bits_avail) & ((1u32 << width) - 1)) as u16;
            Some(code)
        };

    let mut table: Vec<Vec<u8>> = Vec::with_capacity(MAX_TABLE);
    let reset = |table: &mut Vec<Vec<u8>>| {
        table.clear();
        for b in 0..=255u8 {
            table.push(vec![b]);
        }
        table.push(Vec::new()); // 256: CLEAR
        table.push(Vec::new()); // 257: EOD
    };
    reset(&mut table);

    let mut width: u8 = 9;
    let mut prev: Option<Vec<u8>> = None;
    let early = usize::from(early_change);

    while let Some(code) = read_code(width, &mut bit_buf, &mut bits_avail, &mut byte_pos) {
        if code == EOD {
            break;
        }
        if code == CLEAR {
            reset(&mut table);
            width = 9;
            prev = None;
            continue;
        }
        let code_idx = code as usize;
        let entry = if code_idx < table.len() {
            table[code_idx].clone()
        } else if code_idx == table.len() {
            let p = prev.as_ref().ok_or(StreamErr::Decode)?;
            let mut next = Vec::with_capacity(p.len() + 1);
            next.extend_from_slice(p);
            next.push(p[0]);
            next
        } else {
            return Err(StreamErr::Decode);
        };
        if out.len() + entry.len() > limit {
            return Err(StreamErr::Limit);
        }
        out.extend_from_slice(&entry);

        if let Some(p) = &prev
            && table.len() < MAX_TABLE
        {
            let mut new_entry = Vec::with_capacity(p.len() + 1);
            new_entry.extend_from_slice(p);
            new_entry.push(entry[0]);
            table.push(new_entry);
            let threshold = (1usize << width) - early;
            if table.len() >= threshold && width < 12 {
                width += 1;
            }
        }
        prev = Some(entry);
    }
    Ok(())
}

fn apply_predictor(
    data: Vec<u8>,
    parms: Option<&Dict>,
    limit: usize,
) -> std::result::Result<Vec<u8>, StreamErr> {
    let Some(parms) = parms else {
        return Ok(data);
    };
    let predictor = dict_get(parms, b"Predictor").and_then(PdfObj::as_int).unwrap_or(1);
    if predictor <= 1 {
        return Ok(data);
    }
    let colors = dict_get(parms, b"Colors")
        .and_then(PdfObj::as_int)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(1)
        .max(1);
    let bpc = dict_get(parms, b"BitsPerComponent")
        .and_then(PdfObj::as_int)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(8);
    let columns = dict_get(parms, b"Columns")
        .and_then(PdfObj::as_int)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(1)
        .max(1);

    let row_bits =
        columns.checked_mul(colors).and_then(|v| v.checked_mul(bpc)).ok_or(StreamErr::Decode)?;
    let row_bytes = row_bits.div_ceil(8);
    let bpp = colors.checked_mul(bpc).ok_or(StreamErr::Decode)?.div_ceil(8).max(1);
    if row_bytes == 0 {
        return Err(StreamErr::Decode);
    }

    if predictor == 2 {
        // TIFF Predictor 2 (horizontal differencing, 8-bit components).
        if bpc != 8 {
            return Err(StreamErr::Unsupported);
        }
        let mut out = data;
        for row in out.chunks_mut(row_bytes) {
            for i in bpp..row.len() {
                row[i] = row[i].wrapping_add(row[i - bpp]);
            }
        }
        return Ok(out);
    }

    if (10..=15).contains(&predictor) {
        // PNG Predictors (filter tag byte + row_bytes per scanline).
        let stride = row_bytes.checked_add(1).ok_or(StreamErr::Decode)?;
        if row_bytes > limit {
            return Err(StreamErr::Limit);
        }
        let rows = data.len() / stride;
        if rows == 0 {
            return Ok(Vec::new());
        }
        let out_len = rows.checked_mul(row_bytes).ok_or(StreamErr::Decode)?;
        if out_len > limit {
            return Err(StreamErr::Limit);
        }
        let mut out = Vec::with_capacity(out_len);
        let mut prev_row = vec![0u8; row_bytes];
        let mut cur_row = vec![0u8; row_bytes];
        for chunk in data.chunks_exact(stride) {
            let filter = chunk[0];
            let src = &chunk[1..];
            match filter {
                0 => cur_row.copy_from_slice(src),
                1 => {
                    for i in 0..row_bytes {
                        let left = if i >= bpp { cur_row[i - bpp] } else { 0 };
                        cur_row[i] = src[i].wrapping_add(left);
                    }
                }
                2 => {
                    for i in 0..row_bytes {
                        cur_row[i] = src[i].wrapping_add(prev_row[i]);
                    }
                }
                3 => {
                    for i in 0..row_bytes {
                        let left = if i >= bpp { cur_row[i - bpp] as u16 } else { 0 };
                        let up = prev_row[i] as u16;
                        cur_row[i] = src[i].wrapping_add(((left + up) / 2) as u8);
                    }
                }
                4 => {
                    for i in 0..row_bytes {
                        let a = if i >= bpp { cur_row[i - bpp] as i32 } else { 0 };
                        let b = prev_row[i] as i32;
                        let c = if i >= bpp { prev_row[i - bpp] as i32 } else { 0 };
                        let p = a + b - c;
                        let pa = (p - a).abs();
                        let pb = (p - b).abs();
                        let pc = (p - c).abs();
                        let pr = if pa <= pb && pa <= pc {
                            a
                        } else if pb <= pc {
                            b
                        } else {
                            c
                        };
                        cur_row[i] = src[i].wrapping_add(pr as u8);
                    }
                }
                _ => return Err(StreamErr::Decode),
            }
            out.extend_from_slice(&cur_row);
            std::mem::swap(&mut prev_row, &mut cur_row);
        }
        return Ok(out);
    }

    Err(StreamErr::Unsupported)
}

// ── Font Encodings & ToUnicode CMap ──────────────────────────────────────────

#[derive(Debug, Clone)]
enum BfRangeTarget {
    Sequential(Vec<u16>),
    Array(Vec<String>),
}

#[derive(Debug, Clone)]
struct BfRange {
    code_len: usize,
    start: u32,
    end: u32,
    target: BfRangeTarget,
}

#[derive(Debug, Clone, Default)]
struct ToUnicodeMap {
    codespaces: Vec<(usize, u32, u32)>,
    bf_chars: HashMap<(usize, u32), String>,
    bf_ranges: Vec<BfRange>,
    code_lengths: Vec<usize>,
}

impl ToUnicodeMap {
    fn slice_target(target: &BfRangeTarget, offset: usize, len: usize) -> BfRangeTarget {
        match target {
            BfRangeTarget::Array(arr) => {
                if offset >= arr.len() {
                    BfRangeTarget::Array(Vec::new())
                } else {
                    let end = offset.saturating_add(len).min(arr.len());
                    BfRangeTarget::Array(arr[offset..end].to_vec())
                }
            }
            BfRangeTarget::Sequential(base) => {
                let mut units = base.clone();
                if let Some(last) = units.last_mut() {
                    *last = last.wrapping_add(offset as u16);
                }
                BfRangeTarget::Sequential(units)
            }
        }
    }

    fn insert_disjoint_range(
        by_len: &mut BTreeMap<usize, BTreeMap<u32, BfRange>>,
        range: BfRange,
        total_ranges: &mut usize,
    ) -> Result<()> {
        let map = by_len.entry(range.code_len).or_default();
        // Collect overlapping existing intervals so first-seen entries preserve precedence while
        // keeping the stored intervals strictly disjoint for O(log R) binary search.
        let mut overlaps: Vec<(u32, u32)> = Vec::new();
        if let Some((&s, r)) = map.range(..=range.start).next_back()
            && r.end >= range.start
        {
            overlaps.push((s, r.end));
        }
        for (&s, r) in map.range(range.start..=range.end) {
            if overlaps.last().is_none_or(|&(ls, _)| ls != s) {
                overlaps.push((s, r.end));
            }
        }
        if overlaps.is_empty() {
            if *total_ranges >= MAX_CMAP_ENTRIES {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            *total_ranges += 1;
            map.insert(range.start, range);
            return Ok(());
        }

        let mut cur = range.start;
        for (ov_start, ov_end) in overlaps {
            if cur < ov_start {
                let seg_end = ov_start - 1;
                if *total_ranges >= MAX_CMAP_ENTRIES {
                    return Err(ExtractionLimitExceeded::Bytes.into());
                }
                let offset = (cur - range.start) as usize;
                let seg_len = (seg_end - cur) as usize + 1;
                *total_ranges += 1;
                map.insert(
                    cur,
                    BfRange {
                        code_len: range.code_len,
                        start: cur,
                        end: seg_end,
                        target: Self::slice_target(&range.target, offset, seg_len),
                    },
                );
            }
            if ov_end >= range.end {
                return Ok(());
            }
            cur = ov_end.saturating_add(1);
            if cur > range.end {
                return Ok(());
            }
        }
        if cur <= range.end {
            if *total_ranges >= MAX_CMAP_ENTRIES {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            let offset = (cur - range.start) as usize;
            let seg_len = (range.end - cur) as usize + 1;
            *total_ranges += 1;
            map.insert(
                cur,
                BfRange {
                    code_len: range.code_len,
                    start: cur,
                    end: range.end,
                    target: Self::slice_target(&range.target, offset, seg_len),
                },
            );
        }
        Ok(())
    }

    fn parse(bytes: &[u8], control: &ScanControl) -> Result<Self> {
        let mut map = Self::default();
        let tokens = tokenize_cmap(bytes, control)?;
        let mut ranges_by_len: BTreeMap<usize, BTreeMap<u32, BfRange>> = BTreeMap::new();
        let mut total_entries = 0usize;
        let mut total_ranges = 0usize;
        let mut i = 0usize;
        while i < tokens.len() {
            if i & 0x3FF == 0 {
                control.check()?;
            }
            match tokens[i] {
                b"begincodespacerange" => {
                    i += 1;
                    while i + 1 < tokens.len() && tokens[i] != b"endcodespacerange" {
                        if let (Some((len, lo)), Some((_, hi))) =
                            (parse_cmap_hex_code(tokens[i]), parse_cmap_hex_code(tokens[i + 1]))
                        {
                            if map.codespaces.len() >= MAX_CMAP_CODESPACES {
                                return Err(ExtractionLimitExceeded::Bytes.into());
                            }
                            map.codespaces.push((len, lo, hi));
                            if !map.code_lengths.contains(&len) {
                                map.code_lengths.push(len);
                            }
                        }
                        i += 2;
                    }
                }
                b"beginbfchar" => {
                    i += 1;
                    while i + 1 < tokens.len() && tokens[i] != b"endbfchar" {
                        if let (Some((len, code)), Some(dst)) =
                            (parse_cmap_hex_code(tokens[i]), parse_cmap_hex_bytes(tokens[i + 1]))
                        {
                            total_entries += 1;
                            if total_entries > MAX_CMAP_ENTRIES {
                                return Err(ExtractionLimitExceeded::Bytes.into());
                            }
                            map.bf_chars.insert((len, code), utf16be_to_string(&dst));
                            if !map.code_lengths.contains(&len) {
                                map.code_lengths.push(len);
                            }
                        }
                        i += 2;
                    }
                }
                b"beginbfrange" => {
                    i += 1;
                    while i + 2 < tokens.len() && tokens[i] != b"endbfrange" {
                        let start_parsed = parse_cmap_hex_code(tokens[i]);
                        let end_parsed = parse_cmap_hex_code(tokens[i + 1]);
                        if tokens[i + 2] == b"[" {
                            let mut j = i + 3;
                            let mut arr = Vec::new();
                            while j < tokens.len() && tokens[j] != b"]" {
                                if let Some(dst) = parse_cmap_hex_bytes(tokens[j]) {
                                    total_entries += 1;
                                    if total_entries > MAX_CMAP_ENTRIES {
                                        return Err(ExtractionLimitExceeded::Bytes.into());
                                    }
                                    arr.push(utf16be_to_string(&dst));
                                }
                                j += 1;
                            }
                            if let (Some((len, start)), Some((_, end))) = (start_parsed, end_parsed)
                                && end >= start
                            {
                                Self::insert_disjoint_range(
                                    &mut ranges_by_len,
                                    BfRange {
                                        code_len: len,
                                        start,
                                        end,
                                        target: BfRangeTarget::Array(arr),
                                    },
                                    &mut total_ranges,
                                )?;
                                if !map.code_lengths.contains(&len) {
                                    map.code_lengths.push(len);
                                }
                            }
                            i = (j + 1).min(tokens.len());
                        } else {
                            if let (Some((len, start)), Some((_, end)), Some(dst)) =
                                (start_parsed, end_parsed, parse_cmap_hex_bytes(tokens[i + 2]))
                                && end >= start
                            {
                                let units: Vec<u16> = dst
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|c| u16::from_be_bytes(*c))
                                    .collect();
                                if !units.is_empty() {
                                    total_entries += 1;
                                    if total_entries > MAX_CMAP_ENTRIES {
                                        return Err(ExtractionLimitExceeded::Bytes.into());
                                    }
                                    Self::insert_disjoint_range(
                                        &mut ranges_by_len,
                                        BfRange {
                                            code_len: len,
                                            start,
                                            end,
                                            target: BfRangeTarget::Sequential(units),
                                        },
                                        &mut total_ranges,
                                    )?;
                                    if !map.code_lengths.contains(&len) {
                                        map.code_lengths.push(len);
                                    }
                                }
                            }
                            i += 3;
                        }
                    }
                }
                _ => i += 1,
            }
        }
        map.bf_ranges = ranges_by_len.into_values().flat_map(|m| m.into_values()).collect();
        // Sort and coalesce codespace intervals per code length for fast binary search.
        map.codespaces.sort_unstable();
        let mut merged_cs: Vec<(usize, u32, u32)> = Vec::with_capacity(map.codespaces.len());
        for (len, lo, hi) in map.codespaces {
            if lo > hi {
                continue;
            }
            if let Some(last) = merged_cs.last_mut()
                && last.0 == len
                && lo <= last.2.saturating_add(1)
            {
                last.2 = last.2.max(hi);
            } else {
                merged_cs.push((len, lo, hi));
            }
        }
        map.codespaces = merged_cs;
        map.code_lengths.sort_unstable();
        Ok(map)
    }

    fn in_codespace(&self, len: usize, code: u32) -> bool {
        if self.codespaces.is_empty() {
            return true;
        }
        let idx = self.codespaces.partition_point(|&(cl, lo, _)| (cl, lo) <= (len, code));
        if idx > 0 {
            let (cl, lo, hi) = self.codespaces[idx - 1];
            return cl == len && code >= lo && code <= hi;
        }
        false
    }

    fn lookup(&self, len: usize, code: u32) -> Option<String> {
        if let Some(s) = self.bf_chars.get(&(len, code)) {
            return Some(s.clone());
        }
        let idx = self.bf_ranges.partition_point(|r| (r.code_len, r.start) <= (len, code));
        if idx > 0 {
            let r = &self.bf_ranges[idx - 1];
            if r.code_len == len && code >= r.start && code <= r.end {
                let offset = (code - r.start) as usize;
                return match &r.target {
                    BfRangeTarget::Array(arr) => arr.get(offset).cloned(),
                    BfRangeTarget::Sequential(base) => {
                        let mut units = base.clone();
                        if let Some(last) = units.last_mut() {
                            *last = last.wrapping_add(offset as u16);
                        }
                        Some(char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect())
                    }
                };
            }
        }
        None
    }

    fn decode(
        &self,
        bytes: &[u8],
        out: &mut String,
        max_remaining_out: Option<usize>,
        control: &ScanControl,
    ) -> Result<()> {
        let mut i = 0usize;
        while i < bytes.len() {
            control.check()?;
            let mut matched = false;
            let mut matched_codespace_len: Option<usize> = None;
            // Try declared codespace lengths first (shortest valid match per PDF §9.7.6.2).
            for &len in &self.code_lengths {
                if len == 0 || i + len > bytes.len() {
                    continue;
                }
                let code = read_be_u64(&bytes[i..i + len]) as u32;
                if !self.in_codespace(len, code) {
                    continue;
                }
                if matched_codespace_len.is_none() {
                    matched_codespace_len = Some(len);
                }
                if let Some(s) = self.lookup(len, code) {
                    if max_remaining_out.is_some_and(|rem| out.len().saturating_add(s.len()) > rem)
                    {
                        return Err(ExtractionLimitExceeded::Bytes.into());
                    }
                    out.push_str(&s);
                    i += len;
                    matched = true;
                    break;
                }
            }
            if !matched {
                if let Some(cs_len) = matched_codespace_len
                    && cs_len > 1
                {
                    i += cs_len;
                } else {
                    let b = bytes[i];
                    if (0x20..=0x7E).contains(&b) {
                        if max_remaining_out.is_some_and(|rem| out.len() >= rem) {
                            return Err(ExtractionLimitExceeded::Bytes.into());
                        }
                        out.push(b as char);
                    }
                    i += 1;
                }
            }
        }
        Ok(())
    }
}

fn tokenize_cmap<'a>(bytes: &'a [u8], control: &ScanControl) -> Result<Vec<&'a [u8]>> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if tokens.len() & 0x3FF == 0 {
            control.check()?;
        }
        let b = bytes[i];
        if is_ws(b) {
            i += 1;
        } else if b == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
        } else if b == b'<' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            if tokens.len() >= MAX_CMAP_TOKENS {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            tokens.push(&bytes[start..i]);
        } else if b == b'[' || b == b']' {
            if tokens.len() >= MAX_CMAP_TOKENS {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            tokens.push(&bytes[i..i + 1]);
            i += 1;
        } else {
            let start = i;
            while i < bytes.len() && !is_ws(bytes[i]) && !is_delim(bytes[i]) {
                i += 1;
            }
            if i > start {
                if tokens.len() >= MAX_CMAP_TOKENS {
                    return Err(ExtractionLimitExceeded::Bytes.into());
                }
                tokens.push(&bytes[start..i]);
            } else {
                i += 1;
            }
        }
    }
    Ok(tokens)
}

fn parse_cmap_hex_bytes(token: &[u8]) -> Option<Vec<u8>> {
    if token.len() < 2 || token[0] != b'<' || *token.last()? != b'>' {
        return None;
    }
    let mut out = Vec::new();
    let mut hi: Option<u8> = None;
    for &b in &token[1..token.len() - 1] {
        if is_ws(b) {
            continue;
        }
        let v = hex_val(b)?;
        if let Some(h) = hi.take() {
            out.push((h << 4) | v);
        } else {
            hi = Some(v);
        }
    }
    if let Some(h) = hi {
        out.push(h << 4);
    }
    Some(out)
}

fn parse_cmap_hex_code(token: &[u8]) -> Option<(usize, u32)> {
    let bytes = parse_cmap_hex_bytes(token)?;
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    Some((bytes.len(), read_be_u64(&bytes) as u32))
}

fn utf16be_to_string(bytes: &[u8]) -> String {
    if bytes.len() == 1 {
        return (bytes[0] as char).to_string();
    }
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
    char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

#[derive(Debug, Clone)]
enum FontEncoding {
    SingleByte(Box<[char; 256]>),
    IdentityUtf16Be,
    ToUnicode(ToUnicodeMap),
}

impl Default for FontEncoding {
    fn default() -> Self {
        Self::SingleByte(Box::new(build_single_byte_table(BaseEnc::WinAnsi)))
    }
}

impl FontEncoding {
    fn decode_bytes(
        &self,
        bytes: &[u8],
        out: &mut String,
        max_remaining_out: Option<usize>,
        control: &ScanControl,
    ) -> Result<()> {
        if bytes.starts_with(&[0xFE, 0xFF]) {
            let decoded = utf16be_to_string(&bytes[2..]);
            if max_remaining_out.is_some_and(|rem| out.len().saturating_add(decoded.len()) > rem) {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
            out.push_str(&decoded);
            return Ok(());
        }
        match self {
            FontEncoding::ToUnicode(cmap) => cmap.decode(bytes, out, max_remaining_out, control)?,
            FontEncoding::IdentityUtf16Be => {
                if bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
                    let decoded = utf16be_to_string(bytes);
                    if max_remaining_out
                        .is_some_and(|rem| out.len().saturating_add(decoded.len()) > rem)
                    {
                        return Err(ExtractionLimitExceeded::Bytes.into());
                    }
                    out.push_str(&decoded);
                } else {
                    for &b in bytes {
                        let ch = b as char;
                        if max_remaining_out
                            .is_some_and(|rem| out.len().saturating_add(ch.len_utf8()) > rem)
                        {
                            return Err(ExtractionLimitExceeded::Bytes.into());
                        }
                        out.push(ch);
                    }
                }
            }
            FontEncoding::SingleByte(table) => {
                for &b in bytes {
                    let ch = table[b as usize];
                    if ch != '\0' {
                        if max_remaining_out
                            .is_some_and(|rem| out.len().saturating_add(ch.len_utf8()) > rem)
                        {
                            return Err(ExtractionLimitExceeded::Bytes.into());
                        }
                        out.push(ch);
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
enum BaseEnc {
    WinAnsi,
    MacRoman,
    PdfDoc,
    Standard,
}

// PDF Reference Annex D: WinAnsiEncoding (0x80..=0xFF)
const WIN_ANSI_UPPER: [u16; 128] = [
    0x20AC, 0x0000, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0x0000, 0x017D, 0x0000, 0x0000, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x0000, 0x017E, 0x0178, 0x00A0, 0x00A1, 0x00A2, 0x00A3,
    0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00BA, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x00BF, 0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x00D0, 0x00D1, 0x00D2, 0x00D3,
    0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x00F0, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x00FE, 0x00FF,
];

// PDF Reference Annex D: MacRomanEncoding (0x80..=0xFF)
const MAC_ROMAN_UPPER: [u16; 128] = [
    0x00C4, 0x00C5, 0x00C7, 0x00C9, 0x00D1, 0x00D6, 0x00DC, 0x00E1, 0x00E0, 0x00E2, 0x00E4, 0x00E3,
    0x00E5, 0x00E7, 0x00E9, 0x00E8, 0x00EA, 0x00EB, 0x00ED, 0x00EC, 0x00EE, 0x00EF, 0x00F1, 0x00F3,
    0x00F2, 0x00F4, 0x00F6, 0x00F5, 0x00FA, 0x00F9, 0x00FB, 0x00FC, 0x2020, 0x00B0, 0x00A2, 0x00A3,
    0x00A7, 0x2022, 0x00B6, 0x00DF, 0x00AE, 0x00A9, 0x2122, 0x00B4, 0x00A8, 0x0000, 0x00C6, 0x00D8,
    0x0000, 0x00B1, 0x0000, 0x0000, 0x00A5, 0x00B5, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x00AA,
    0x00BA, 0x0000, 0x00E6, 0x00F8, 0x00BF, 0x00A1, 0x00AC, 0x0000, 0x0192, 0x0000, 0x0000, 0x00AB,
    0x00BB, 0x2026, 0x00A0, 0x00C0, 0x00C3, 0x00D5, 0x0152, 0x0153, 0x2013, 0x2014, 0x201C, 0x201D,
    0x2018, 0x2019, 0x00F7, 0x0000, 0x00FF, 0x0178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02,
    0x2021, 0x00B7, 0x201A, 0x201E, 0x2030, 0x00C2, 0x00CA, 0x00C1, 0x00CB, 0x00C8, 0x00CD, 0x00CE,
    0x00CF, 0x00CC, 0x00D3, 0x00D4, 0x0000, 0x00D2, 0x00DA, 0x00DB, 0x00D9, 0x0131, 0x02C6, 0x02DC,
    0x00AF, 0x02D8, 0x02D9, 0x02DA, 0x00B8, 0x02DD, 0x02DB, 0x02C7,
];

// PDF Reference Annex D: PDFDocEncoding (0x80..=0xFF)
const PDF_DOC_UPPER: [u16; 128] = [
    0x2022, 0x2020, 0x2021, 0x2026, 0x2014, 0x2013, 0x0192, 0x2044, 0x2039, 0x203A, 0x2212, 0x2030,
    0x201E, 0x201C, 0x201D, 0x2018, 0x2019, 0x201A, 0x2122, 0xFB01, 0xFB02, 0x0141, 0x0152, 0x0160,
    0x0178, 0x017D, 0x0131, 0x0142, 0x0153, 0x0161, 0x017E, 0x0000, 0x20AC, 0x00A1, 0x00A2, 0x00A3,
    0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x0000, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00BA, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x00BF, 0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x00D0, 0x00D1, 0x00D2, 0x00D3,
    0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x00F0, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x00FE, 0x00FF,
];

fn build_single_byte_table(base: BaseEnc) -> [char; 256] {
    let mut table = ['\0'; 256];
    for i in 0x20..=0x7Eu8 {
        table[i as usize] = i as char;
    }
    table[b'\t' as usize] = '\t';
    table[b'\n' as usize] = '\n';
    table[b'\r' as usize] = '\r';
    match base {
        BaseEnc::WinAnsi => {
            for (i, &cp) in WIN_ANSI_UPPER.iter().enumerate() {
                table[0x80 + i] = char::from_u32(cp as u32).unwrap_or('\0');
            }
        }
        BaseEnc::MacRoman => {
            for (i, &cp) in MAC_ROMAN_UPPER.iter().enumerate() {
                table[0x80 + i] = char::from_u32(cp as u32).unwrap_or('\0');
            }
        }
        BaseEnc::PdfDoc => {
            for (i, &cp) in PDF_DOC_UPPER.iter().enumerate() {
                table[0x80 + i] = char::from_u32(cp as u32).unwrap_or('\0');
            }
        }
        BaseEnc::Standard => {
            table[0x27] = '\u{2019}';
            table[0x60] = '\u{2018}';
            for &(code, ch) in &[
                (0xA1u8, '¡'),
                (0xA2, '¢'),
                (0xA3, '£'),
                (0xA4, '⁄'),
                (0xA5, '¥'),
                (0xA6, 'ƒ'),
                (0xA7, '§'),
                (0xA8, '¤'),
                (0xA9, '\''),
                (0xAA, '“'),
                (0xAB, '«'),
                (0xAC, '‹'),
                (0xAD, '›'),
                (0xAE, 'ﬁ'),
                (0xAF, 'ﬂ'),
                (0xB1, '–'),
                (0xB2, '†'),
                (0xB3, '‡'),
                (0xB4, '·'),
                (0xB6, '¶'),
                (0xB7, '•'),
                (0xB8, '‚'),
                (0xB9, '„'),
                (0xBA, '”'),
                (0xBB, '»'),
                (0xBC, '…'),
                (0xBD, '‰'),
                (0xBF, '¿'),
                (0xC1, '`'),
                (0xC2, '´'),
                (0xC3, 'ˆ'),
                (0xC4, '˜'),
                (0xC5, '¯'),
                (0xC6, '˘'),
                (0xC7, '˙'),
                (0xC8, '¨'),
                (0xCA, '˚'),
                (0xCB, '¸'),
                (0xCD, '˝'),
                (0xCE, '˛'),
                (0xCF, 'ˇ'),
                (0xD0, '—'),
                (0xE1, 'Æ'),
                (0xE3, 'ª'),
                (0xE8, 'Ł'),
                (0xE9, 'Ø'),
                (0xEA, 'Œ'),
                (0xEB, 'º'),
                (0xF1, 'æ'),
                (0xF5, 'ı'),
                (0xF8, 'ł'),
                (0xF9, 'ø'),
                (0xFA, 'œ'),
                (0xFB, 'ß'),
            ] {
                table[code as usize] = ch;
            }
        }
    }
    table
}

// Compact sorted Adobe Glyph List subset for /Differences binary search.
// Replaces lopdf's 519 KiB generated `Glyph::from_name` match tree.
const GLYPH_TO_CHAR: &[(&str, char)] = &[
    ("AE", 'Æ'),
    ("Aacute", 'Á'),
    ("Acircumflex", 'Â'),
    ("Adieresis", 'Ä'),
    ("Agrave", 'À'),
    ("Aring", 'Å'),
    ("Atilde", 'Ã'),
    ("Ccedilla", 'Ç'),
    ("Eacute", 'É'),
    ("Ecircumflex", 'Ê'),
    ("Edieresis", 'Ë'),
    ("Egrave", 'È'),
    ("Eth", 'Ð'),
    ("Euro", '€'),
    ("Iacute", 'Í'),
    ("Icircumflex", 'Î'),
    ("Idieresis", 'Ï'),
    ("Igrave", 'Ì'),
    ("Lslash", 'Ł'),
    ("Ntilde", 'Ñ'),
    ("OE", 'Œ'),
    ("Oacute", 'Ó'),
    ("Ocircumflex", 'Ô'),
    ("Odieresis", 'Ö'),
    ("Ograve", 'Ò'),
    ("Oslash", 'Ø'),
    ("Otilde", 'Õ'),
    ("Scaron", 'Š'),
    ("Thorn", 'Þ'),
    ("Uacute", 'Ú'),
    ("Ucircumflex", 'Û'),
    ("Udieresis", 'Ü'),
    ("Ugrave", 'Ù'),
    ("Yacute", 'Ý'),
    ("Ydieresis", 'Ÿ'),
    ("Zcaron", 'Ž'),
    ("aacute", 'á'),
    ("acircumflex", 'â'),
    ("acute", '´'),
    ("adieresis", 'ä'),
    ("ae", 'æ'),
    ("agrave", 'à'),
    ("ampersand", '&'),
    ("aring", 'å'),
    ("asciicircum", '^'),
    ("asciitilde", '~'),
    ("asterisk", '*'),
    ("at", '@'),
    ("atilde", 'ã'),
    ("backslash", '\\'),
    ("bar", '|'),
    ("braceleft", '{'),
    ("braceright", '}'),
    ("bracketleft", '['),
    ("bracketright", ']'),
    ("breve", '˘'),
    ("brokenbar", '¦'),
    ("bullet", '•'),
    ("caron", 'ˇ'),
    ("ccedilla", 'ç'),
    ("cedilla", '¸'),
    ("cent", '¢'),
    ("circumflex", 'ˆ'),
    ("colon", ':'),
    ("comma", ','),
    ("copyright", '©'),
    ("currency", '¤'),
    ("dagger", '†'),
    ("daggerdbl", '‡'),
    ("degree", '°'),
    ("dieresis", '¨'),
    ("divide", '÷'),
    ("dollar", '$'),
    ("dotaccent", '˙'),
    ("dotlessi", 'ı'),
    ("eacute", 'é'),
    ("ecircumflex", 'ê'),
    ("edieresis", 'ë'),
    ("egrave", 'è'),
    ("eight", '8'),
    ("ellipsis", '…'),
    ("emdash", '—'),
    ("endash", '–'),
    ("equal", '='),
    ("eth", 'ð'),
    ("exclam", '!'),
    ("exclamdown", '¡'),
    ("fi", 'ﬁ'),
    ("five", '5'),
    ("fl", 'ﬂ'),
    ("florin", 'ƒ'),
    ("four", '4'),
    ("fraction", '⁄'),
    ("germandbls", 'ß'),
    ("grave", '`'),
    ("greater", '>'),
    ("guillemotleft", '«'),
    ("guillemotright", '»'),
    ("guilsinglleft", '‹'),
    ("guilsinglright", '›'),
    ("hungarumlaut", '˝'),
    ("hyphen", '-'),
    ("iacute", 'í'),
    ("icircumflex", 'î'),
    ("idieresis", 'ï'),
    ("igrave", 'ì'),
    ("less", '<'),
    ("logicalnot", '¬'),
    ("lslash", 'ł'),
    ("macron", '¯'),
    ("minus", '−'),
    ("mu", 'µ'),
    ("multiply", '×'),
    ("nbspace", '\u{00A0}'),
    ("nine", '9'),
    ("ntilde", 'ñ'),
    ("numbersign", '#'),
    ("oacute", 'ó'),
    ("ocircumflex", 'ô'),
    ("odieresis", 'ö'),
    ("oe", 'œ'),
    ("ogonek", '˛'),
    ("ograve", 'ò'),
    ("one", '1'),
    ("onehalf", '½'),
    ("onequarter", '¼'),
    ("onesuperior", '¹'),
    ("ordfeminine", 'ª'),
    ("ordmasculine", 'º'),
    ("oslash", 'ø'),
    ("otilde", 'õ'),
    ("paragraph", '¶'),
    ("parenleft", '('),
    ("parenright", ')'),
    ("percent", '%'),
    ("period", '.'),
    ("periodcentered", '·'),
    ("perthousand", '‰'),
    ("plus", '+'),
    ("plusminus", '±'),
    ("question", '?'),
    ("questiondown", '¿'),
    ("quotedbl", '"'),
    ("quotedblbase", '„'),
    ("quotedblleft", '“'),
    ("quotedblright", '”'),
    ("quoteleft", '‘'),
    ("quoteright", '’'),
    ("quotesinglbase", '‚'),
    ("quotesingle", '\''),
    ("registered", '®'),
    ("ring", '˚'),
    ("scaron", 'š'),
    ("section", '§'),
    ("semicolon", ';'),
    ("seven", '7'),
    ("six", '6'),
    ("slash", '/'),
    ("space", ' '),
    ("sterling", '£'),
    ("thorn", 'þ'),
    ("three", '3'),
    ("threequarters", '¾'),
    ("threesuperior", '³'),
    ("tilde", '˜'),
    ("trademark", '™'),
    ("two", '2'),
    ("twosuperior", '²'),
    ("uacute", 'ú'),
    ("ucircumflex", 'û'),
    ("udieresis", 'ü'),
    ("ugrave", 'ù'),
    ("underscore", '_'),
    ("yacute", 'ý'),
    ("ydieresis", 'ÿ'),
    ("yen", '¥'),
    ("zcaron", 'ž'),
    ("zero", '0'),
];

fn glyph_name_to_char(name: &[u8]) -> Option<char> {
    let s = std::str::from_utf8(name).ok()?;
    let base = s.split('.').next().unwrap_or(s);
    if base.len() == 1 {
        let ch = base.chars().next()?;
        if ch.is_ascii_graphic() {
            return Some(ch);
        }
    }
    if let Ok(idx) = GLYPH_TO_CHAR.binary_search_by_key(&base, |(k, _)| *k) {
        return Some(GLYPH_TO_CHAR[idx].1);
    }
    if let Some(hex) = base.strip_prefix("uni")
        && hex.len() == 4
        && let Ok(cp) = u32::from_str_radix(hex, 16)
    {
        return char::from_u32(cp);
    }
    if let Some(hex) = base.strip_prefix('u')
        && (4..=6).contains(&hex.len())
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(cp) = u32::from_str_radix(hex, 16)
    {
        return char::from_u32(cp);
    }
    None
}

fn load_page_fonts(
    doc: &mut PdfDoc<'_>,
    resources: Option<&Dict>,
    remaining_work: &mut Option<usize>,
    control: &ScanControl,
    strict_streams: bool,
) -> Result<HashMap<Vec<u8>, FontEncoding>> {
    let mut fonts = HashMap::new();
    let Some(res) = resources else {
        return Ok(fonts);
    };
    let Some(font_entry) = dict_get(res, b"Font").cloned() else {
        return Ok(fonts);
    };
    let (_, font_obj) = doc.deref(font_entry)?;
    let PdfObj::Dict(font_dict) = font_obj else {
        return Ok(fonts);
    };
    for (font_name, font_ref) in font_dict {
        control.check()?;
        let (_, resolved) = doc.deref(font_ref)?;
        let Some(fdict) = resolved.as_dict() else {
            continue;
        };
        // 1. ToUnicode CMap takes highest precedence.
        if let Some(tu_entry) = dict_get(fdict, b"ToUnicode").cloned() {
            let (_, tu_obj) = doc.deref(tu_entry)?;
            if let PdfObj::Stream { dict: sdict, raw_range } = tu_obj {
                match doc.decode_stream_obj(sdict, raw_range, remaining_work) {
                    Ok(cmap_bytes) => {
                        let cmap = ToUnicodeMap::parse(&cmap_bytes, control)?;
                        fonts.insert(font_name, FontEncoding::ToUnicode(cmap));
                        continue;
                    }
                    Err(StreamErr::Limit) => return Err(ExtractionLimitExceeded::Bytes.into()),
                    Err(StreamErr::Decode | StreamErr::Unsupported) if strict_streams => {
                        return Err(invalid_pdf());
                    }
                    Err(_) => {}
                }
            }
        }
        // 2. /Encoding name or dictionary with /BaseEncoding + /Differences.
        let subtype = dict_get(fdict, b"Subtype").and_then(PdfObj::as_name);
        let encoding = match dict_get(fdict, b"Encoding").cloned() {
            Some(enc_entry) => {
                let (_, enc_obj) = doc.deref(enc_entry)?;
                match enc_obj {
                    PdfObj::Name(n) => match n.as_slice() {
                        b"WinAnsiEncoding" => FontEncoding::SingleByte(Box::new(
                            build_single_byte_table(BaseEnc::WinAnsi),
                        )),
                        b"MacRomanEncoding" => FontEncoding::SingleByte(Box::new(
                            build_single_byte_table(BaseEnc::MacRoman),
                        )),
                        b"PDFDocEncoding" => FontEncoding::SingleByte(Box::new(
                            build_single_byte_table(BaseEnc::PdfDoc),
                        )),
                        b"StandardEncoding" => FontEncoding::SingleByte(Box::new(
                            build_single_byte_table(BaseEnc::Standard),
                        )),
                        b"Identity-H" | b"Identity-V" => FontEncoding::IdentityUtf16Be,
                        _ => FontEncoding::default(),
                    },
                    PdfObj::Dict(ed) => {
                        let base = match dict_get(&ed, b"BaseEncoding").and_then(PdfObj::as_name) {
                            Some(b"MacRomanEncoding") => BaseEnc::MacRoman,
                            Some(b"PDFDocEncoding") => BaseEnc::PdfDoc,
                            Some(b"StandardEncoding") => BaseEnc::Standard,
                            _ => BaseEnc::WinAnsi,
                        };
                        let mut table = build_single_byte_table(base);
                        if let Some(diffs_entry) = dict_get(&ed, b"Differences").cloned()
                            && let (_, PdfObj::Array(diffs)) = doc.deref(diffs_entry)?
                        {
                            let mut code = 0usize;
                            for item in diffs {
                                match item {
                                    PdfObj::Int(n) if (0..=255).contains(&n) => code = n as usize,
                                    PdfObj::Name(g) if code < 256 => {
                                        if let Some(ch) = glyph_name_to_char(&g) {
                                            table[code] = ch;
                                        }
                                        code += 1;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        FontEncoding::SingleByte(Box::new(table))
                    }
                    _ => FontEncoding::default(),
                }
            }
            None if subtype == Some(b"Type0") => FontEncoding::IdentityUtf16Be,
            None => FontEncoding::default(),
        };
        fonts.insert(font_name, encoding);
    }
    Ok(fonts)
}

// ── Content Stream Text Extraction ───────────────────────────────────────────

fn extract_content_text(
    stream: &[u8],
    fonts: &HashMap<Vec<u8>, FontEncoding>,
    out: &mut String,
    max_remaining_out: Option<usize>,
    control: &ScanControl,
) -> Result<()> {
    let default_enc = FontEncoding::default();
    let mut current_font: Option<Vec<u8>> = None;
    let mut operands: Vec<PdfObj> = Vec::new();
    let mut last_tm_y: Option<f64> = None;
    let mut lex = Lexer::new(stream, 0);

    while lex.pos < stream.len() {
        control.check()?;
        lex.skip_ws_and_comments();
        let Some(b) = lex.peek() else {
            break;
        };
        match b {
            b'/' | b'(' | b'<' | b'[' => {
                operands.push(lex.parse_object(0, false)?);
            }
            _ => {
                let word = lex.read_word();
                if word.is_empty() {
                    return Err(invalid_pdf());
                }
                if word == b"true" || word == b"false" {
                    operands.push(PdfObj::Bool);
                    continue;
                }
                if word == b"null" {
                    operands.push(PdfObj::Null);
                    continue;
                }
                if matches!(word[0], b'0'..=b'9' | b'+' | b'-' | b'.')
                    && let Ok(s) = std::str::from_utf8(word)
                {
                    if let Ok(n) = s.parse::<i64>() {
                        operands.push(PdfObj::Int(n));
                        continue;
                    }
                    if let Ok(f) = s.parse::<f64>()
                        && f.is_finite()
                    {
                        operands.push(PdfObj::Real(f));
                        continue;
                    }
                }

                // Inline image: BI <dict entries> ID <raw bytes> EI
                if word == b"BI" {
                    skip_inline_image(&mut lex);
                    operands.clear();
                    continue;
                }

                let enc = current_font.as_ref().and_then(|f| fonts.get(f)).unwrap_or(&default_enc);

                match word {
                    b"BT" => {
                        last_tm_y = None;
                    }
                    b"ET" => {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        last_tm_y = None;
                    }
                    b"Tf" => {
                        if operands.len() < 2 {
                            return Err(invalid_pdf());
                        }
                        let name = operands[operands.len() - 2]
                            .as_name()
                            .ok_or_else(invalid_pdf)?
                            .to_vec();
                        let _size =
                            operands[operands.len() - 1].as_f64().ok_or_else(invalid_pdf)?;
                        current_font = Some(name);
                    }
                    b"Tj" => {
                        let raw =
                            operands.last().and_then(PdfObj::as_str).ok_or_else(invalid_pdf)?;
                        enc.decode_bytes(raw, out, max_remaining_out, control)?;
                    }
                    b"TJ" => {
                        let arr =
                            operands.last().and_then(PdfObj::as_array).ok_or_else(invalid_pdf)?;
                        let mut wrote_any = false;
                        for item in arr {
                            match item {
                                PdfObj::Str(raw) => {
                                    let before = out.len();
                                    enc.decode_bytes(raw, out, max_remaining_out, control)?;
                                    if out.len() > before {
                                        wrote_any = true;
                                    }
                                }
                                PdfObj::Int(n) if *n < -100 && !out.ends_with([' ', '\n']) => {
                                    out.push(' ');
                                }
                                PdfObj::Real(f) if *f < -100.0 && !out.ends_with([' ', '\n']) => {
                                    out.push(' ');
                                }
                                _ => {}
                            }
                        }
                        if wrote_any && !out.ends_with([' ', '\n']) {
                            out.push(' ');
                        }
                    }
                    b"'" => {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        let raw =
                            operands.last().and_then(PdfObj::as_str).ok_or_else(invalid_pdf)?;
                        enc.decode_bytes(raw, out, max_remaining_out, control)?;
                    }
                    b"\"" => {
                        if operands.len() < 3 {
                            return Err(invalid_pdf());
                        }
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        let raw =
                            operands.last().and_then(PdfObj::as_str).ok_or_else(invalid_pdf)?;
                        enc.decode_bytes(raw, out, max_remaining_out, control)?;
                    }
                    b"T*" => {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                    }
                    b"Td" | b"TD" => {
                        if operands.len() >= 2
                            && let Some(ty) = operands[operands.len() - 1].as_f64()
                            && ty.abs() > 0.0
                            && !out.is_empty()
                            && !out.ends_with('\n')
                        {
                            out.push('\n');
                        }
                    }
                    b"Tm" => {
                        if operands.len() >= 6
                            && let Some(y) = operands[operands.len() - 1].as_f64()
                        {
                            if let Some(prev_y) = last_tm_y
                                && (y - prev_y).abs() > 0.5
                                && !out.is_empty()
                                && !out.ends_with('\n')
                            {
                                out.push('\n');
                            }
                            last_tm_y = Some(y);
                        }
                    }
                    _ => {}
                }
                operands.clear();
                if max_remaining_out.is_some_and(|rem| out.len() > rem) {
                    return Err(ExtractionLimitExceeded::Bytes.into());
                }
            }
        }
    }
    Ok(())
}

fn skip_inline_image(lex: &mut Lexer<'_>) {
    // Advance past key/value pairs until `ID`, then scan for `\sEI(\s|$)`.
    while lex.pos < lex.data.len() {
        lex.skip_ws_and_comments();
        if lex.starts_with(b"ID") && lex.data.get(lex.pos + 2).is_some_and(|&b| is_ws(b)) {
            lex.pos += 3; // skip `ID` + single whitespace byte
            break;
        }
        if lex.parse_object(0, false).is_err() {
            lex.pos += 1;
        }
    }
    while lex.pos + 2 <= lex.data.len() {
        if &lex.data[lex.pos..lex.pos + 2] == b"EI"
            && (lex.pos == 0 || is_ws(lex.data[lex.pos - 1]))
            && lex.data.get(lex.pos + 2).is_none_or(|&b| is_ws(b) || is_delim(b))
        {
            lex.pos += 2;
            return;
        }
        lex.pos += 1;
    }
    lex.pos = lex.data.len();
}

fn extract_pdf(
    data: &[u8],
    max_bytes: Option<usize>,
    control: &ScanControl,
    strict_streams: bool,
) -> Result<Vec<(String, Vec<u8>)>> {
    control.check()?;
    if max_bytes.is_some_and(|max| data.len() > max) {
        return Err(ExtractionLimitExceeded::Bytes.into());
    }
    if !has_pdf_magic(data) {
        bail!("invalid PDF header");
    }
    let mut doc = PdfDoc::parse(data, max_bytes, control)?;
    control.check()?;
    if doc.is_encrypted() {
        bail!("encrypted PDFs are not supported");
    }
    let pages = doc.collect_pages(max_bytes, control)?;
    if pages.is_empty() {
        return Ok(Vec::new());
    }

    let mut output = Vec::new();
    let mut total = 0usize;
    let mut remaining_work = max_bytes;

    for (number, page_id, resources) in pages {
        control.check()?;
        let page_obj = doc.get_object(page_id)?;
        let Some(page_dict) = page_obj.as_dict() else {
            return Err(invalid_pdf());
        };
        let fonts = load_page_fonts(
            &mut doc,
            resources.as_deref(),
            &mut remaining_work,
            control,
            strict_streams,
        )?;
        let content_refs: Vec<PdfObj> = match dict_get(page_dict, b"Contents").cloned() {
            None => Vec::new(),
            Some(c) => {
                let (_, resolved) = doc.deref(c)?;
                match resolved {
                    PdfObj::Array(arr) => arr,
                    other => vec![other],
                }
            }
        };
        let mut combined_content = Vec::new();
        for item in content_refs {
            control.check()?;
            let (_, resolved) = doc.deref(item)?;
            if let PdfObj::Stream { dict: sdict, raw_range } = resolved {
                match doc.decode_stream_obj(sdict, raw_range, &mut remaining_work) {
                    Ok(bytes) => {
                        if !combined_content.is_empty() {
                            combined_content.push(b'\n');
                        }
                        combined_content.extend_from_slice(&bytes);
                    }
                    Err(StreamErr::Limit) => return Err(ExtractionLimitExceeded::Bytes.into()),
                    Err(StreamErr::Decode | StreamErr::Unsupported) if strict_streams => {
                        return Err(invalid_pdf());
                    }
                    Err(_) => {}
                }
            }
        }
        let mut text = String::new();
        let max_rem_out = max_bytes.map(|max| max.saturating_sub(total));
        extract_content_text(&combined_content, &fonts, &mut text, max_rem_out, control)?;
        control.check()?;
        if max_bytes.is_some_and(|max| text.len() > max.saturating_sub(total)) {
            return Err(ExtractionLimitExceeded::Bytes.into());
        }
        total += text.len();
        if !text.trim().is_empty() {
            output.push((format!("page-{number}.txt"), text.into_bytes()));
        }
    }
    control.check()?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use lopdf::{Document, LoadOptions, Object};

    use super::*;
    use crate::{CancellationToken, ScanAborted};

    fn fixture() -> Vec<u8> {
        let hex: String = include_str!("testdata/pages.pdf.hex").split_whitespace().collect();
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn save(document: &mut Document) -> Vec<u8> {
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();
        bytes
    }

    fn extract(bytes: &[u8], max: usize) -> Result<Vec<(String, Vec<u8>)>> {
        extract_pdf_text_from_bytes_with_budget(bytes, max, &ScanControl::default())
    }

    #[test]
    fn pdf_extracts_hex_strings_and_split_tokens_with_inherited_fonts() {
        let bytes = fixture();
        let document = Document::load_mem_with_options(
            &bytes,
            LoadOptions { strict: true, ..Default::default() },
        )
        .unwrap();
        assert_eq!(document.page_iter().count(), 2, "{document:?}");
        assert!(!bytes.windows(5).any(|window| window == b"demo_"));
        let pages = extract(&bytes, MAX_BYTES).unwrap();
        assert_eq!(
            pages,
            vec![
                ("page-1.txt".into(), b"token=demo_abcd1234efgh5678\n".to_vec()),
                ("page-2.txt".into(), b"demo_1234abcd5678efgh \n".to_vec()),
            ]
        );
    }

    #[test]
    fn pdf_large_page_tree_preserves_page_boundaries_and_original_inheritance() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        let mut kids = Vec::new();
        for index in 0..128 {
            let mut page = doc.get_dictionary((3, 0)).unwrap().clone();
            let stream = doc.add_object(lopdf::Stream::new(
                lopdf::Dictionary::new(),
                format!("BT /F1 12 Tf (page {index}) Tj /F1 12 Tf ( tail) Tj ET").into_bytes(),
            ));
            page.set("Contents", stream);
            kids.push(Object::Reference(doc.add_object(page)));
        }
        doc.get_dictionary_mut((2, 0)).unwrap().set("Kids", kids);
        doc.get_dictionary_mut((2, 0)).unwrap().set("Count", 128);
        let pages = extract(&save(&mut doc), MAX_BYTES).unwrap();
        assert_eq!(pages.len(), 128);
        for (index, (name, text)) in pages.iter().enumerate() {
            assert_eq!(name, &format!("page-{}.txt", index + 1));
            assert_eq!(text, format!("page {index} tail\n").as_bytes());
        }
    }

    #[test]
    fn pdf_extracts_compressed_streams_and_file_inputs() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        doc.compress();
        let bytes = save(&mut doc);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("document.pdf");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            extract_pdf_text_with_limits(&path, ResourceLimits::default()).unwrap(),
            extract(&fixture(), MAX_BYTES).unwrap()
        );
    }

    #[test]
    fn pdf_indirect_filters_decode_page_text() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        let filter = doc.add_object(Object::Name(b"FlateDecode".to_vec()));
        let filters = doc.add_object(Object::Array(vec![Object::Reference(filter)]));
        let stream = doc.get_object_mut((4, 0)).unwrap().as_stream_mut().unwrap();
        stream.set_content(zlib_compress(b"BT /F1 12 Tf (example text) Tj ET"));
        stream.dict.set("Filter", filters);
        let pages = extract_pdf_text_from_bytes_with_budget_strict(
            &save(&mut doc),
            MAX_BYTES,
            &ScanControl::default(),
        )
        .unwrap();
        assert_eq!(pages[0], ("page-1.txt".into(), b"example text\n".to_vec()));
    }

    #[test]
    fn pdf_stream_size_cap_respects_unlimited_mode_and_empty_filter_arrays() {
        let bytes = vec![0; MAX_STREAM_BYTES + 1];
        let range = (0, bytes.len());
        let dict = vec![(b"Filter".to_vec(), PdfObj::Array(Vec::new()))];
        assert!(matches!(
            decompress_stream(&bytes, &dict, range, &mut Some(MAX_BYTES)),
            Err(StreamErr::Limit)
        ));
        assert_eq!(decompress_stream(&bytes, &dict, range, &mut None).unwrap().len(), bytes.len());
    }

    #[test]
    fn pdf_corrupt_streams_do_not_discard_readable_page_text() {
        for replace_page in [false, true] {
            let mut doc = Document::load_mem(&fixture()).unwrap();
            let corrupt = doc.add_object(lopdf::Stream::new(
                // Brotli reports a real decode error. lopdf's Flate decoder can
                // instead recover corruption as an empty successful output.
                lopdf::dictionary! { "Filter" => "BrotliDecode" },
                b"not a brotli stream".to_vec(),
            ));
            doc.get_dictionary_mut((3, 0)).unwrap().set(
                "Contents",
                if replace_page {
                    Object::Reference(corrupt)
                } else {
                    Object::Array(vec![Object::Reference((4, 0)), Object::Reference(corrupt)])
                },
            );
            let mut expected = extract(&fixture(), MAX_BYTES).unwrap();
            if replace_page {
                expected.remove(0);
            }
            let bytes = save(&mut doc);
            assert_eq!(extract(&bytes, MAX_BYTES).unwrap(), expected);
            let error = extract_pdf_text_from_bytes_with_budget_strict(
                &bytes,
                MAX_BYTES,
                &ScanControl::default(),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "invalid or unsupported PDF");
        }
    }

    #[test]
    fn pdf_input_and_decompressed_page_budgets_are_strict() {
        assert!(
            extract(&fixture(), 16)
                .unwrap_err()
                .downcast_ref::<ExtractionLimitExceeded>()
                .is_some()
        );
        let mut doc = Document::load_mem(&fixture()).unwrap();
        doc.get_object_mut((4, 0))
            .unwrap()
            .as_stream_mut()
            .unwrap()
            .set_content(format!("BT /F1 12 Tf ({}) Tj ET", "x".repeat(1024 * 1024)).into_bytes());
        doc.compress();
        let bytes = save(&mut doc);
        assert!(bytes.len() < 16 * 1024);
        assert!(
            extract(&bytes, 16 * 1024)
                .unwrap_err()
                .downcast_ref::<ExtractionLimitExceeded>()
                .is_some()
        );
    }

    #[test]
    fn pdf_aggregate_output_budget_does_not_return_partial_pages() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        for id in [(4, 0), (6, 0)] {
            doc.get_object_mut(id)
                .unwrap()
                .as_stream_mut()
                .unwrap()
                .set_content(format!("BT /F1 12 Tf ({}) Tj ET", "x".repeat(800)).into_bytes());
        }
        doc.compress();
        let bytes = save(&mut doc);
        let cap = bytes.len().max(1024);
        assert!(cap < 1600);
        assert!(
            extract(&bytes, cap).unwrap_err().downcast_ref::<ExtractionLimitExceeded>().is_some()
        );
    }

    #[test]
    fn pdf_shared_stream_work_is_bounded_even_when_it_produces_little_text() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        doc.get_object_mut((4, 0))
            .unwrap()
            .as_stream_mut()
            .unwrap()
            .set_content([vec![b' '; 4096], b"BT /F1 12 Tf (small) Tj ET".to_vec()].concat());
        let page = doc.get_dictionary((3, 0)).unwrap().clone();
        let kids: Vec<Object> = (0..32).map(|_| doc.add_object(page.clone()).into()).collect();
        doc.get_dictionary_mut((2, 0)).unwrap().set("Kids", kids);
        doc.get_dictionary_mut((2, 0)).unwrap().set("Count", 32);
        doc.compress();
        let bytes = save(&mut doc);
        assert!(bytes.len() < 16 * 1024);
        assert!(extract(&bytes, 16 * 1024).unwrap_err().is::<ExtractionLimitExceeded>());
    }

    #[test]
    fn pdf_repeated_page_ids_are_extracted_only_once_with_original_page_numbers() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        doc.get_dictionary_mut((2, 0)).unwrap().set(
            "Kids",
            vec![Object::Reference((3, 0)), Object::Reference((3, 0)), Object::Reference((5, 0))],
        );
        doc.get_dictionary_mut((2, 0)).unwrap().set("Count", 3);
        let pages = extract(&save(&mut doc), MAX_BYTES).unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].0, "page-1.txt");
        assert_eq!(pages[1].0, "page-3.txt");
    }

    #[test]
    fn pdf_malformed_later_page_fails_without_partial_output() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        doc.get_object_mut((6, 0)).unwrap().as_stream_mut().unwrap().set_content(b"Tf".to_vec());
        assert!(extract(&save(&mut doc), MAX_BYTES).is_err());
        let error = extract(b"%PDF-1.4\nsecret-in-malformed-document", MAX_BYTES).unwrap_err();
        assert!(!error.to_string().contains("secret-in-malformed-document"));
    }

    #[test]
    fn pdf_font_cmap_decompression_is_bounded() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        let cmap =
            doc.add_object(lopdf::Stream::new(lopdf::Dictionary::new(), vec![b' '; 1024 * 1024]));
        doc.get_dictionary_mut((7, 0)).unwrap().set("ToUnicode", cmap);
        doc.get_dictionary_mut((7, 0)).unwrap().remove(b"Encoding");
        doc.compress();
        let bytes = save(&mut doc);
        assert!(bytes.len() < 16 * 1024);
        assert!(
            extract(&bytes, 16 * 1024)
                .unwrap_err()
                .downcast_ref::<ExtractionLimitExceeded>()
                .is_some()
        );
    }

    #[test]
    fn pdf_decodes_non_ascii_font_encodings() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        doc.get_object_mut((4, 0))
            .unwrap()
            .as_stream_mut()
            .unwrap()
            .set_content(b"BT /F1 12 Tf <636166e9> Tj ET".to_vec());
        assert_eq!(extract(&save(&mut doc), MAX_BYTES).unwrap()[0].1, "café\n".as_bytes());
    }

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    type ObjStmSpec<'a> = (u32, &'a str, Vec<(u32, Vec<u8>)>);

    /// Build a valid PDF 1.5 file with a cross-reference stream (`/Type /XRef`)
    /// where the catalog (`1`), pages (`2`), and one or more page dicts (`100..`)
    /// live inside compressed object streams (`/Type /ObjStm` or escaped `/Obj#53tm`).
    fn build_pdf15_with_objstms(
        objstms: &[ObjStmSpec<'_>],
        raw_objects: &[(u32, Vec<u8>)],
        root_obj: u32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");

        // Map object number -> XRef entry tuple (type, field1, field2)
        let mut max_obj = root_obj;
        let mut entries: HashMap<u32, (u8, u64, u64)> = HashMap::new();
        entries.insert(0, (0, 0, 65535));

        for (obj_num, body) in raw_objects {
            max_obj = max_obj.max(*obj_num);
            let off = out.len() as u64;
            entries.insert(*obj_num, (1, off, 0));
            out.extend_from_slice(format!("{obj_num} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }

        for (stm_num, type_spelling, items) in objstms {
            max_obj = max_obj.max(*stm_num);
            let mut header = Vec::new();
            let mut body = Vec::new();
            for (idx, (obj_num, obj_bytes)) in items.iter().enumerate() {
                max_obj = max_obj.max(*obj_num);
                entries.insert(*obj_num, (2, *stm_num as u64, idx as u64));
                header.extend_from_slice(format!("{obj_num} {} ", body.len()).as_bytes());
                body.extend_from_slice(obj_bytes);
                body.push(b'\n');
            }
            let first = header.len();
            let mut raw = header;
            raw.extend_from_slice(&body);
            let compressed = zlib_compress(&raw);
            let off = out.len() as u64;
            entries.insert(*stm_num, (1, off, 0));
            out.extend_from_slice(
                format!(
                    "{stm_num} 0 obj\n<< /Type /{type_spelling} /N {} /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
                    items.len(),
                    compressed.len()
                )
                .as_bytes(),
            );
            out.extend_from_slice(&compressed);
            out.extend_from_slice(b"\nendstream\nendobj\n");
        }

        let xref_obj = max_obj + 1;
        let xref_off = out.len();
        entries.insert(xref_obj, (1, xref_off as u64, 0));
        let size = xref_obj + 1;

        // Build uncompressed /W [1 4 2] cross-reference stream data, then Flate-compress.
        let mut xref_raw = Vec::with_capacity(size as usize * 7);
        for num in 0..size {
            let (ty, f1, f2) = entries.get(&num).copied().unwrap_or((0, 0, 0));
            xref_raw.push(ty);
            xref_raw.extend_from_slice(&(f1 as u32).to_be_bytes());
            xref_raw.extend_from_slice(&(f2 as u16).to_be_bytes());
        }
        let xref_compressed = zlib_compress(&xref_raw);
        out.extend_from_slice(
            format!(
                "{xref_obj} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 2] /Root {root_obj} 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
                xref_compressed.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&xref_compressed);
        out.extend_from_slice(
            format!("\nendstream\nendobj\nstartxref\n{xref_off}\n%%EOF\n").as_bytes(),
        );
        out
    }

    #[test]
    fn pdf_loading_object_stream_decompression_is_bounded() {
        // Real PDF 1.5 ObjStm containing the referenced page dictionary padded to 1 MiB.
        let mut padded_page = b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_vec();
        padded_page.resize(1024 * 1024, b' ');
        let content = b"<< /Length 27 >>\nstream\nBT /F1 12 Tf (hello) Tj ET\nendstream".to_vec();
        let bytes = build_pdf15_with_objstms(
            &[(
                5,
                "ObjStm",
                vec![
                    (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
                    (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
                    (3, padded_page),
                ],
            )],
            &[(4, content)],
            1,
        );
        assert!(bytes.len() < 16 * 1024);
        assert!(
            extract(&bytes, 16 * 1024)
                .unwrap_err()
                .downcast_ref::<ExtractionLimitExceeded>()
                .is_some()
        );
    }

    #[test]
    fn pdf_indirect_length_does_not_swallow_object_stream_limits() {
        let mut length = b"27".to_vec();
        length.resize(32 * 1024, b' ');
        let bytes = build_pdf15_with_objstms(
            &[(5, "ObjStm", vec![(6, length)])],
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_vec()),
                (4, b"<< /Length 6 0 R >>\nstream\nBT /F1 12 Tf (hello) Tj ET\nendstream".to_vec()),
            ],
            1,
        );
        assert_eq!(extract(&bytes, MAX_BYTES).unwrap()[0].1, b"hello\n");
        assert!(bytes.len() < 16 * 1024);
        assert!(extract(&bytes, 16 * 1024).unwrap_err().is::<ExtractionLimitExceeded>());
    }

    #[test]
    fn pdf_loading_budget_does_not_count_endstream_as_another_stream() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        let mut stream = lopdf::Stream::new(
            lopdf::dictionary! { "Type" => "KFTest", "N" => 1, "First" => 6 },
            format!("100 0 ({})", "x".repeat(4000)).into_bytes(),
        );
        stream.compress().unwrap();
        doc.add_object(stream);
        let mut bytes = save(&mut doc);
        let offset = bytes.windows(7).position(|word| word == b"/KFTest").unwrap() + 1;
        bytes[offset..offset + 6].copy_from_slice(b"ObjStm");
        assert_eq!(extract(&bytes, 16 * 1024).unwrap(), extract(&fixture(), MAX_BYTES).unwrap());
    }

    #[test]
    fn pdf_aggregate_loading_budget_covers_multiple_and_escaped_object_streams() {
        // 8 referenced `/Obj#53tm` object streams, each ~4 KB decompressed (~32 KB total > 16 KB cap).
        let mut objstms = Vec::new();
        let mut kids = Vec::new();
        for index in 0..8u32 {
            let page_num = 100 + index;
            let stm_num = 200 + index;
            kids.push(format!("{page_num} 0 R"));
            let mut page_dict = b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_vec();
            page_dict.resize(4000, b' ');
            objstms.push((stm_num, "Obj#53tm", vec![(page_num, page_dict)]));
        }
        let pages_dict = format!("<< /Type /Pages /Kids [{}] /Count 8 >>", kids.join(" "));
        let content = b"<< /Length 27 >>\nstream\nBT /F1 12 Tf (hello) Tj ET\nendstream".to_vec();
        let bytes = build_pdf15_with_objstms(
            &objstms,
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
                (2, pages_dict.into_bytes()),
                (4, content),
            ],
            1,
        );
        let cap = 16 * 1024;
        assert!(bytes.len() < cap);
        // Works with generous budget (proving escaped `/Obj#53tm` and XRef stream decode cleanly).
        let pages = extract(&bytes, MAX_BYTES).unwrap();
        assert_eq!(pages.len(), 8);
        assert_eq!(pages[0], ("page-1.txt".into(), b"hello\n".to_vec()));
        // Fails when aggregate ObjStm decompression exceeds cap.
        assert!(
            extract(&bytes, cap).unwrap_err().downcast_ref::<ExtractionLimitExceeded>().is_some()
        );
    }

    #[test]
    fn pdf_filters_predictors_cmaps_differences_and_inline_images() {
        // Verify GLYPH_TO_CHAR is strictly sorted for binary search.
        for pair in GLYPH_TO_CHAR.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "GLYPH_TO_CHAR out of order: {:?} >= {:?}",
                pair[0].0,
                pair[1].0
            );
        }

        // ASCIIHexDecode
        let mut out = Vec::new();
        decode_ascii_hex(b"68 65 6C 6C 6F>", 64, &mut out).unwrap();
        assert_eq!(out, b"hello");
        // ASCII85Decode (`9jqo^` -> `Man `, `z` -> 4 NULs)
        out.clear();
        decode_ascii85(b"9jqo^z~>", 64, &mut out).unwrap();
        assert_eq!(out, b"Man \0\0\0\0");
        // RunLengthDecode
        out.clear();
        decode_run_length(&[2, b'a', b'b', b'c', 254, b'!', 128], 64, &mut out).unwrap();
        assert_eq!(out, b"abc!!!");
        // LZWDecode (EarlyChange = true): encode "ABABAB" (9-bit codes: CLEAR=256, A=65, B=66, AB=258, ABA=259 -> wait: A,B,258,258,EOD)
        // Bit packing (9 bits each): 256, 65, 66, 258, 258, 257
        let codes: &[u16] = &[256, b'A' as u16, b'B' as u16, 258, 258, 257];
        let mut lzw_bytes = Vec::new();
        let mut acc: u32 = 0;
        let mut bits: u8 = 0;
        for &c in codes {
            acc = (acc << 9) | c as u32;
            bits += 9;
            while bits >= 8 {
                bits -= 8;
                lzw_bytes.push(((acc >> bits) & 0xFF) as u8);
            }
        }
        if bits > 0 {
            lzw_bytes.push(((acc << (8 - bits)) & 0xFF) as u8);
        }
        out.clear();
        decode_lzw(&lzw_bytes, true, 64, &mut out).unwrap();
        assert_eq!(out, b"ABABAB");

        // PNG predictor (Up filter = 2) on 3-byte rows
        let parms =
            vec![(b"Predictor".to_vec(), PdfObj::Int(12)), (b"Columns".to_vec(), PdfObj::Int(3))];
        let filtered = vec![
            0, 10, 20, 30, // row 0 (None): [10, 20, 30]
            2, 1, 2, 3, // row 1 (Up):   [11, 22, 33]
        ];
        assert_eq!(
            apply_predictor(filtered, Some(&parms), 64).unwrap(),
            vec![10, 20, 30, 11, 22, 33]
        );

        // ToUnicode CMap with codespacerange, bfchar, sequential bfrange, and array bfrange
        let cmap = ToUnicodeMap::parse(
            b"1 begincodespacerange\n<0001> <FFFF>\nendcodespacerange\n\
              1 beginbfchar\n<0001> <004B>\nendbfchar\n\
              2 beginbfrange\n<0002> <0004> <0065>\n\
              <0005> <0006> [<003D> <0039>]\nendbfrange\n",
            &ScanControl::default(),
        )
        .unwrap();
        let mut decoded = String::new();
        cmap.decode(
            &[0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6],
            &mut decoded,
            None,
            &ScanControl::default(),
        )
        .unwrap();
        assert_eq!(decoded, "Kefg=9");

        // Unmapped 2-byte CID in codespace advances by 2 without emitting raw ASCII bytes or desyncing.
        let mut unmapped_out = String::new();
        cmap.decode(&[0x00, 0x41, 0x00, 0x01], &mut unmapped_out, None, &ScanControl::default())
            .unwrap();
        assert_eq!(unmapped_out, "K");

        // ToUnicode expansion respects max_remaining_out budget.
        let big_cmap = ToUnicodeMap::parse(
            b"1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
              1 beginbfchar\n<41> <00410042004300440045004600470048>\nendbfchar\n",
            &ScanControl::default(),
        )
        .unwrap();
        let mut limited = String::new();
        assert!(
            big_cmap
                .decode(b"AAAA", &mut limited, Some(10), &ScanControl::default())
                .unwrap_err()
                .downcast_ref::<ExtractionLimitExceeded>()
                .is_some()
        );

        // PNG predictor with row_bytes > data.len() rejects huge /Columns without allocating.
        let huge_parms = vec![
            (b"Predictor".to_vec(), PdfObj::Int(12)),
            (b"Columns".to_vec(), PdfObj::Int(1_000_000_000)),
        ];
        assert!(matches!(
            apply_predictor(vec![0, 1, 2], Some(&huge_parms), 64),
            Err(StreamErr::Limit)
        ));
        let small_parms =
            vec![(b"Predictor".to_vec(), PdfObj::Int(12)), (b"Columns".to_vec(), PdfObj::Int(16))];
        assert_eq!(
            apply_predictor(vec![0, 1, 2], Some(&small_parms), 64).unwrap(),
            Vec::<u8>::new()
        );

        // Cyclic indirect /Length does not overflow the stack.
        let cyclic_pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Length 2 0 R >>\nstream\nabc\nendstream\nendobj\n\
            2 0 obj\n<< /Length 1 0 R >>\nstream\ndef\nendstream\nendobj\n\
            xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000059 00000 n \n\
            trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n109\n%%EOF\n";
        assert!(extract(cyclic_pdf, MAX_BYTES).is_err());

        // Hybrid-reference PDF: same-revision /XRefStm overrides Free entries in classic xref.
        let objstm_body = b"3 0 << /Type /Page /Parent 2 0 R /Contents 4 0 R >>";
        let objstm_compressed = zlib_compress(objstm_body);
        let mut hybrid = Vec::new();
        hybrid.extend_from_slice(b"%PDF-1.5\n");
        let off1 = hybrid.len();
        hybrid.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let off2 = hybrid.len();
        hybrid.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        let off4 = hybrid.len();
        hybrid.extend_from_slice(
            b"4 0 obj\n<< /Length 28 >>\nstream\nBT /F1 12 Tf (hybrid) Tj ET\nendstream\nendobj\n",
        );
        let off5 = hybrid.len();
        hybrid.extend_from_slice(
            format!(
                "5 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length {} >>\nstream\n",
                objstm_compressed.len()
            )
            .as_bytes(),
        );
        hybrid.extend_from_slice(&objstm_compressed);
        hybrid.extend_from_slice(b"\nendstream\nendobj\n");
        let off6 = hybrid.len();
        // XRefStm for object 3 compressed inside ObjStm 5
        let mut xstm_raw = Vec::new();
        xstm_raw.push(2);
        xstm_raw.extend_from_slice(&5u32.to_be_bytes());
        xstm_raw.extend_from_slice(&0u16.to_be_bytes());
        let xstm_compressed = zlib_compress(&xstm_raw);
        hybrid.extend_from_slice(
            format!(
                "6 0 obj\n<< /Type /XRef /Size 7 /Index [3 1] /W [1 4 2] /Filter /FlateDecode /Length {} >>\nstream\n",
                xstm_compressed.len()
            )
            .as_bytes(),
        );
        hybrid.extend_from_slice(&xstm_compressed);
        hybrid.extend_from_slice(b"\nendstream\nendobj\n");
        let xref_off = hybrid.len();
        hybrid.extend_from_slice(
            format!(
                "xref\n0 6\n\
                 0000000000 65535 f \n\
                 {off1:010} 00000 n \n\
                 {off2:010} 00000 n \n\
                 0000000000 65535 f \n\
                 {off4:010} 00000 n \n\
                 {off5:010} 00000 n \n\
                 trailer\n<< /Size 7 /Root 1 0 R /XRefStm {off6} >>\nstartxref\n{xref_off}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let hybrid_pages = extract(&hybrid, MAX_BYTES).unwrap();
        assert_eq!(hybrid_pages, vec![("page-1.txt".into(), b"hybrid\n".to_vec())]);

        // /Encoding with /Differences + inline image BI..ID..EI inside content stream
        let mut doc = Document::load_mem(&fixture()).unwrap();
        let mut enc_dict = lopdf::Dictionary::new();
        enc_dict.set("Type", Object::Name(b"Encoding".to_vec()));
        enc_dict.set("BaseEncoding", Object::Name(b"WinAnsiEncoding".to_vec()));
        enc_dict.set(
            "Differences",
            Object::Array(vec![
                Object::Integer(0x81),
                Object::Name(b"Euro".to_vec()),
                Object::Name(b"uni007A".to_vec()),
            ]),
        );
        doc.get_dictionary_mut((7, 0)).unwrap().set("Encoding", enc_dict);
        doc.get_object_mut((4, 0)).unwrap().as_stream_mut().unwrap().set_content(
            b"BI /W 1 /H 1 /CS /G /BPC 8 ID \xFF EI BT /F1 12 Tf <8182> Tj ET".to_vec(),
        );
        let pages = extract(&save(&mut doc), MAX_BYTES).unwrap();
        assert_eq!(pages[0].1, "€z\n".as_bytes());
    }

    #[test]
    fn pdf_missing_or_direct_page_tree_remains_an_empty_extraction() {
        for pages in [None, Some(Object::Dictionary(lopdf::Dictionary::new()))] {
            let mut doc = Document::load_mem(&fixture()).unwrap();
            let catalog = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
            let catalog = doc.get_dictionary_mut(catalog).unwrap();
            catalog.remove(b"Pages");
            if let Some(pages) = pages {
                catalog.set("Pages", pages);
            }
            assert!(extract(&save(&mut doc), MAX_BYTES).unwrap().is_empty());
        }
    }

    #[test]
    fn pdf_encrypted_documents_fail_without_partial_text() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        doc.trailer.set(
            "ID",
            vec![Object::string_literal("fixture-id"), Object::string_literal("fixture-id")],
        );
        let state = lopdf::EncryptionState::try_from(lopdf::EncryptionVersion::V1 {
            document: &doc,
            owner_password: "fixture-owner",
            user_password: "fixture-user",
            permissions: lopdf::Permissions::all(),
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        assert!(extract(&save(&mut doc), MAX_BYTES).is_err());
    }

    #[test]
    fn pdf_page_limit_is_checked_before_returning_any_text() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        let page = doc.get_dictionary((3, 0)).unwrap().clone();
        let kids: Vec<Object> =
            (0..=MAX_PAGES).map(|_| doc.add_object(page.clone()).into()).collect();
        doc.get_dictionary_mut((2, 0)).unwrap().set("Kids", kids);
        doc.get_dictionary_mut((2, 0)).unwrap().set("Count", (MAX_PAGES + 1) as i64);
        let error = extract(&save(&mut doc), MAX_BYTES).unwrap_err();
        assert!(matches!(error.downcast_ref::<PdfPageLimitExceeded>(), Some(PdfPageLimitExceeded)));
    }

    #[test]
    fn pdf_cancellation_between_pages_does_not_return_partial_output() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let checks = Arc::new(AtomicUsize::new(0));
        let control = ScanControl::default().with_check_observer(move |_| {
            if checks.fetch_add(1, Ordering::Relaxed) == 6 {
                Err(ScanAborted::Cancelled)
            } else {
                Ok(())
            }
        });
        let error =
            extract_pdf_text_from_bytes_with_budget(&fixture(), MAX_BYTES, &control).unwrap_err();
        assert_eq!(error.downcast_ref::<ScanAborted>(), Some(&ScanAborted::Cancelled));
    }

    #[test]
    fn pdf_empty_pages_have_no_text_and_controls_propagate() {
        let mut doc = Document::load_mem(&fixture()).unwrap();
        for id in [(4, 0), (6, 0)] {
            doc.get_object_mut(id).unwrap().as_stream_mut().unwrap().set_content(Vec::new());
        }
        assert!(extract(&save(&mut doc), MAX_BYTES).unwrap().is_empty());
        let token = CancellationToken::default();
        token.cancel();
        let control = ScanControl::default().with_cancellation(token);
        let error =
            extract_pdf_text_from_bytes_with_budget(&fixture(), MAX_BYTES, &control).unwrap_err();
        assert_eq!(error.downcast_ref::<ScanAborted>(), Some(&ScanAborted::Cancelled));
        let control = ScanControl::default().with_deadline(std::time::Instant::now());
        let error =
            extract_pdf_text_from_bytes_with_budget(&fixture(), MAX_BYTES, &control).unwrap_err();
        assert_eq!(error.downcast_ref::<ScanAborted>(), Some(&ScanAborted::TimedOut));
    }

    #[test]
    fn pdf_failed_flate_stream_debits_work_budget() {
        let mut compressed = zlib_compress(&vec![b'A'; 16 * 1024]);
        // Corrupt the Adler32 checksum trailer so zlib inflates the payload before failing.
        let len = compressed.len();
        compressed[len - 1] ^= 0xFF;
        let dict = vec![(b"Filter".to_vec(), PdfObj::Name(b"FlateDecode".to_vec()))];
        let mut remaining = Some(20 * 1024);
        assert!(matches!(
            decompress_stream(&compressed, &dict, (0, compressed.len()), &mut remaining),
            Err(StreamErr::Decode)
        ));
        assert!(remaining.unwrap() <= 4 * 1024, "failed decode must charge inflated work");
        // Repeating the failed decode exhausts the remaining budget and fails with Limit.
        assert!(matches!(
            decompress_stream(&compressed, &dict, (0, compressed.len()), &mut remaining),
            Err(StreamErr::Limit)
        ));
    }

    #[test]
    fn pdf_xref_and_objstm_entry_caps_prevent_amplification() {
        // 1-byte /W [0 1 0] xref stream encoding 10,000 entries fails under a tight budget cap.
        let xstm_raw = vec![0u8; 10_000];
        let xstm_compressed = zlib_compress(&xstm_raw);
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.5\n");
        let off = pdf.len();
        pdf.extend_from_slice(
            format!(
                "1 0 obj\n<< /Type /XRef /Size 10000 /W [0 1 0] /Filter /FlateDecode /Length {} >>\nstream\n",
                xstm_compressed.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&xstm_compressed);
        pdf.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{off}\n%%EOF\n").as_bytes());
        let err = extract(&pdf, 32 * 1024).unwrap_err();
        assert!(err.is::<ExtractionLimitExceeded>());

        // Classic xref table declaring huge count fails immediately before looping.
        let classic =
            b"%PDF-1.4\nxref\n0 300000\ntrailer\n<< /Size 300000 >>\nstartxref\n9\n%%EOF\n";
        let err = extract(classic, MAX_BYTES).unwrap_err();
        assert!(err.is::<ExtractionLimitExceeded>());
    }

    #[test]
    fn pdf_tounicode_disjoint_ranges_preserve_precedence_and_cap_entries() {
        // Overlapping ranges preserve first-seen precedence in binary search.
        let cmap = ToUnicodeMap::parse(
            b"1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
              2 beginbfrange\n<02> <04> <0041>\n<01> <05> <0061>\nendbfrange\n",
            &ScanControl::default(),
        )
        .unwrap();
        let mut out = String::new();
        cmap.decode(&[1, 2, 3, 4, 5], &mut out, None, &ScanControl::default()).unwrap();
        assert_eq!(out, "aABCe");

        // Adversarial CMap exceeding MAX_CMAP_TOKENS fails cleanly with ExtractionLimitExceeded.
        let mut huge = Vec::from(&b"1 beginbfchar\n"[..]);
        for _ in 0..(MAX_CMAP_TOKENS / 2 + 10) {
            huge.extend_from_slice(b"<01><0041>");
        }
        let err = ToUnicodeMap::parse(&huge, &ScanControl::default()).unwrap_err();
        assert!(err.is::<ExtractionLimitExceeded>());
    }

    #[test]
    fn pdf_malformed_repeated_startxref_tail_is_bounded() {
        let mut data = Vec::from(&b"%PDF-1.4\n"[..]);
        data.extend_from_slice(&b"startxref".repeat(7_000));
        assert_eq!(find_startxref(&data, &ScanControl::default()).unwrap(), None);
    }
}

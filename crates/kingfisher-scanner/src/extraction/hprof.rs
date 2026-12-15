//! Java heap dump (HPROF) extraction. The dump is parsed, never executed.
//!
//! A password that sits alone in a `String` object has no `password=` text next to it, so a
//! scan of the raw bytes cannot see it. The object graph does name it: the field that refers to
//! the string is called `password`. This module follows the fields whose name looks like a
//! credential and writes one line per value, in the shape the keyword rules already match:
//!
//! ```text
//! com.mchange.v2.c3p0.impl.DbAuth.password = "value"
//! ```
//!
//! It also writes the strings of the dump that a raw scan cannot read, the UTF-16 ones
//! (a `char[]`, or a `byte[]` of a compact string whose coder is UTF-16).
use std::{
    collections::BTreeSet,
    fs::File,
    hash::{Hash, Hasher},
    sync::OnceLock,
};

use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};

use super::ExtractionLimitExceeded;
pub use crate::archive::HPROF_MAGIC;
use crate::{ScanControl, archive::limits::ResourceLimits};

/// Case-insensitive names of the fields whose value is written out.
pub const DEFAULT_FIELD_PATTERN: &str = r"(?i)pass(word|wd|phrase)|secret|token|api_?key|credential|private_?key|access_?key|authorization|bearer|session_?id|signing_?key|encryption_?key|keystore_?pass|truststore_?pass";

pub const CREDENTIALS_NAME: &str = "hprof-credentials.txt";
pub const STRINGS_NAME: &str = "hprof-strings.txt";

/// Bytes of a referenced array that are read: a credential is short.
const MAX_VALUE_BYTES: usize = 8192;
/// Output budget of the credential lines. Exceeding it is an error, never a partial list.
const MAX_CREDENTIAL_BYTES: usize = 64 * 1024 * 1024;
/// Output budget of the strings blob. It stops at the cap and says so.
const MAX_STRINGS_BYTES: usize = 128 * 1024 * 1024;
/// Bytes of one array read for the strings blob.
const MAX_STRING_ARRAY_BYTES: usize = 1024 * 1024;
const MIN_STRING_CHARS: usize = 8;
/// Cooperative-cancellation granularity: one unit per sub-record or per 4 KiB of data walked.
const CONTROL_INTERVAL: u32 = 1 << 14;
const MAX_CLASS_DEPTH: usize = 256;
/// Bounds on what a hostile dump can make the extractor keep in memory (names, classes and
/// credential references). A real 668 MB dump has about 311,000 names and 22,000 classes.
#[derive(Clone, Copy)]
struct Caps {
    names: usize,
    classes: usize,
    refs: usize,
}

const CAPS: Caps = Caps { names: 8_000_000, classes: 2_000_000, refs: 8_000_000 };

pub fn has_hprof_magic(data: &[u8]) -> bool {
    data.starts_with(HPROF_MAGIC)
}

/// The default field-name pattern, compiled once.
pub fn default_field_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(DEFAULT_FIELD_PATTERN).expect("valid default pattern"))
}

/// Extract from a dump on disk. The file is mapped, never read into memory.
pub fn extract_hprof_file(
    file: &File,
    field_pattern: &Regex,
    resources: ResourceLimits,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    // SAFETY: the mapping is read-only and dropped before returning; the caller owns the file.
    let mapped = unsafe { memmap2::Mmap::map(file) }.context("Failed to map the heap dump")?;
    extract_hprof(&mapped, field_pattern, resources, control)
}

/// Extract the credential lines and the UTF-16 strings of a heap dump.
///
/// Returns `(name, text)` pairs, either of which is left out when empty. Truncated or
/// unsupported parts of the dump are skipped (and logged at debug level); the credential
/// output budget is strict.
pub fn extract_hprof(
    data: &[u8],
    field_pattern: &Regex,
    resources: ResourceLimits,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    extract_with_caps(data, field_pattern, resources, control, CAPS)
}

fn extract_with_caps(
    data: &[u8],
    field_pattern: &Regex,
    resources: ResourceLimits,
    control: &ScanControl,
    caps: Caps,
) -> Result<Vec<(String, Vec<u8>)>> {
    control.check()?;
    let (heap, index) = parse_index(data, resources, caps, control)?;
    let layout = Layout::new(&index, field_pattern, heap.id);

    // Pass 2: the objects that the credential-named fields refer to.
    let mut refs: Vec<(u32, u64)> = layout.static_refs.clone();
    let mut gaps = heap.walk(Want::INSTANCES, control, &mut |sub| {
        if let Sub::Instance { class, data, .. } = sub
            && let Some(fields) = layout.interesting.get(&class)
        {
            for &(offset, label) in fields {
                if let Some(value) = read_id(data, offset, heap.id)
                    && value != 0
                {
                    refs.push((label, value));
                }
            }
            if resources.exceeds(refs.len(), caps.refs) {
                return Err(ExtractionLimitExceeded::HeapObjects.into());
            }
        }
        Ok(())
    })?;
    let wanted: FxHashSet<u64> = refs.iter().map(|&(_, id)| id).collect();

    // Pass 3: which of them are Strings, and what their `value` array and coder are.
    let mut strings: FxHashMap<u64, (u64, Option<u8>)> = FxHashMap::default();
    if let Some(string) = &layout.string
        && !wanted.is_empty()
    {
        gaps += heap.walk(Want::INSTANCES, control, &mut |sub| {
            if let Sub::Instance { id, class, data } = sub
                && class == string.class
                && wanted.contains(&id)
                && let Some(value) = read_id(data, string.value_offset, heap.id)
            {
                let coder = string.coder_offset.and_then(|offset| data.get(offset).copied());
                strings.insert(id, (value, coder));
            }
            Ok(())
        })?;
    }
    let mut arrays_wanted = wanted;
    arrays_wanted.extend(strings.values().map(|&(value, _)| value));

    // Pass 4: the arrays, for the wanted values and for the strings blob.
    let mut arrays: FxHashMap<u64, (u8, &[u8])> = FxHashMap::default();
    let mut blob = StringsBlob::new(resources);
    gaps += heap.walk(Want::ARRAYS, control, &mut |sub| {
        if let Sub::Array { id, ty, data, .. } = sub {
            if arrays_wanted.contains(&id) {
                arrays.insert(id, (ty, &data[..data.len().min(MAX_VALUE_BYTES)]));
            }
            blob.add_array(ty, &data[..data.len().min(MAX_STRING_ARRAY_BYTES)]);
        }
        Ok(())
    })?;
    if gaps > 0 {
        tracing::debug!(gaps, "Heap dump parts were truncated or not understood and were skipped");
    }
    if blob.full {
        tracing::warn!(
            "The UTF-16 strings of a heap dump exceed {} MiB; the rest is not scanned",
            MAX_STRINGS_BYTES / (1024 * 1024)
        );
    }

    let mut lines = BTreeSet::new();
    let mut bytes = 0usize;
    for (label, id) in refs {
        let value = match strings.get(&id) {
            Some(&(value, coder)) => arrays.get(&value).map(|&(ty, data)| decode(ty, data, coder)),
            None => arrays.get(&id).map(|&(ty, data)| decode(ty, data, None)),
        };
        let Some(value) = value.map(sanitize).filter(|value| !value.trim().is_empty()) else {
            continue;
        };
        let line = format!("{} = \"{value}\"\n", layout.labels[label as usize]);
        if lines.insert(line.clone()) {
            bytes += line.len();
            if resources.exceeds(bytes, MAX_CREDENTIAL_BYTES) {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
        }
    }
    control.check()?;

    let mut out = Vec::new();
    if !lines.is_empty() {
        out.push((CREDENTIALS_NAME.to_owned(), lines.into_iter().collect::<String>().into_bytes()));
    }
    if !blob.out.is_empty() {
        out.push((STRINGS_NAME.to_owned(), blob.out));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Parsing

#[derive(Clone, Copy)]
struct Want {
    classes: bool,
    instances: bool,
    arrays: bool,
}

impl Want {
    const CLASSES: Self = Self { classes: true, instances: false, arrays: false };
    const INSTANCES: Self = Self { classes: false, instances: true, arrays: false };
    const ARRAYS: Self = Self { classes: false, instances: false, arrays: true };
}

enum Sub<'a> {
    Class { id: u64, info: ClassInfo },
    Instance { id: u64, class: u64, data: &'a [u8] },
    Array { id: u64, ty: u8, data: &'a [u8] },
}

struct ClassInfo {
    super_id: u64,
    /// Instance fields of this class only: (name id, type).
    fields: Vec<(u64, u8)>,
    /// Static fields that hold an object: (name id, object id).
    statics: Vec<(u64, u64)>,
}

struct Index<'a> {
    names: FxHashMap<u64, &'a [u8]>,
    class_names: FxHashMap<u64, u64>,
    classes: FxHashMap<u64, ClassInfo>,
}

impl Index<'_> {
    fn name(&self, id: u64) -> String {
        self.names
            .get(&id)
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .unwrap_or_default()
    }

    fn class_name(&self, class: u64) -> String {
        self.class_names
            .get(&class)
            .map(|&name| self.name(name).replace('/', "."))
            .unwrap_or_else(|| format!("class@{class:x}"))
    }
}

struct Heap<'a> {
    data: &'a [u8],
    id: usize,
    segments: Vec<(usize, usize)>,
}

struct Cur<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        let slice = self.d.get(self.p..end)?;
        self.p = end;
        Some(slice)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    fn u1(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u2(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn u4(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn uid(&mut self, id: usize) -> Option<u64> {
        self.take(id).map(be_id)
    }
}

fn be_id(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

fn read_id(data: &[u8], offset: usize, id: usize) -> Option<u64> {
    data.get(offset..offset.checked_add(id)?).map(be_id)
}

fn type_size(ty: u8, id: usize) -> Option<usize> {
    match ty {
        2 => Some(id),
        4 | 8 => Some(1),
        5 | 9 => Some(2),
        6 | 10 => Some(4),
        7 | 11 => Some(8),
        _ => None,
    }
}

/// Pass 1: names, loaded classes and class layouts.
fn parse_index<'a>(
    data: &'a [u8],
    resources: ResourceLimits,
    caps: Caps,
    control: &ScanControl,
) -> Result<(Heap<'a>, Index<'a>)> {
    if !has_hprof_magic(data) {
        bail!("not a Java heap dump");
    }
    let nul = data.iter().position(|&b| b == 0).ok_or_else(|| anyhow!("unterminated header"))?;
    let mut c = Cur { d: data, p: nul + 1 };
    let id = c.u4().ok_or_else(|| anyhow!("truncated header"))? as usize;
    if id != 4 && id != 8 {
        bail!("unsupported identifier size {id}");
    }
    c.skip(8).ok_or_else(|| anyhow!("truncated header"))?;

    let mut names = FxHashMap::default();
    let mut class_names = FxHashMap::default();
    let mut segments = Vec::new();
    let mut counter = 0u32;
    while c.p < data.len() {
        counter += 1;
        if counter.is_multiple_of(CONTROL_INTERVAL) {
            control.check()?;
        }
        let (Some(tag), Some(_), Some(len)) = (c.u1(), c.u4(), c.u4()) else { break };
        let start = c.p;
        let end = start.saturating_add(len as usize).min(data.len());
        let mut body = Cur { d: &data[..end], p: start };
        match tag {
            0x01 => {
                if let Some(name) = body.uid(id) {
                    names.insert(name, &data[body.p..end]);
                    if resources.exceeds(names.len(), caps.names) {
                        return Err(ExtractionLimitExceeded::HeapObjects.into());
                    }
                }
            }
            0x02 => {
                let _ = body.skip(4);
                if let (Some(class), Some(_), Some(name)) = (body.uid(id), body.u4(), body.uid(id))
                {
                    class_names.insert(class, name);
                }
            }
            0x0C | 0x1C => segments.push((start, end)),
            _ => {}
        }
        c.p = end;
    }

    let heap = Heap { data, id, segments };
    let mut classes = FxHashMap::default();
    heap.walk(Want::CLASSES, control, &mut |sub| {
        if let Sub::Class { id, info } = sub {
            classes.insert(id, info);
            if resources.exceeds(classes.len(), caps.classes) {
                return Err(ExtractionLimitExceeded::HeapObjects.into());
            }
        }
        Ok(())
    })?;
    Ok((heap, Index { names, class_names, classes }))
}

impl<'a> Heap<'a> {
    /// Visit the sub-records of every heap segment. Returns the number of segments that were
    /// cut short by truncated data or a sub-record that is not understood.
    fn walk(
        &self,
        want: Want,
        control: &ScanControl,
        f: &mut dyn FnMut(Sub<'a>) -> Result<()>,
    ) -> Result<u32> {
        let mut gaps = 0;
        let mut counter = 0u32;
        let data: &'a [u8] = self.data;
        for &(start, end) in &self.segments {
            let mut c = Cur { d: &data[..end], p: start };
            while c.p < end {
                let before = c.p;
                let Some(tag) = c.u1() else { break };
                let understood = self.sub(tag, &mut c, want, f)?.is_some();
                // A large array counts for more than a small record, so the check below is
                // reached every few tens of MiB however the dump is laid out.
                counter = counter.saturating_add(1 + ((c.p - before) >> 12) as u32);
                if counter >= CONTROL_INTERVAL {
                    counter = 0;
                    control.check()?;
                }
                if !understood {
                    gaps += 1;
                    break;
                }
            }
        }
        Ok(gaps)
    }

    /// One sub-record. `None` means it is truncated or its tag is unknown.
    fn sub(
        &self,
        tag: u8,
        c: &mut Cur<'a>,
        want: Want,
        f: &mut dyn FnMut(Sub<'a>) -> Result<()>,
    ) -> Result<Option<()>> {
        let id = self.id;
        macro_rules! t {
            ($e:expr) => {
                match $e {
                    Some(value) => value,
                    None => return Ok(None),
                }
            };
        }
        match tag {
            // Roots with one identifier, including the Android ones.
            0xFF | 0x05 | 0x07 | 0x89 | 0x8A | 0x8B | 0x8D => t!(c.skip(id)),
            0x01 => t!(c.skip(id * 2)),
            0x02 | 0x03 | 0x08 | 0x8E => t!(c.skip(id + 8)),
            0x04 | 0x06 => t!(c.skip(id + 4)),
            0xFE => t!(c.skip(4 + id)),
            0x20 => {
                let class = t!(c.uid(id));
                t!(c.skip(4));
                let super_id = t!(c.uid(id));
                // loader, signers, protection domain and two reserved identifiers, instance size
                t!(c.skip(id * 5 + 4));
                for _ in 0..t!(c.u2()) {
                    t!(c.skip(2));
                    let ty = t!(c.u1());
                    t!(c.skip(t!(type_size(ty, id))));
                }
                let mut statics = Vec::new();
                for _ in 0..t!(c.u2()) {
                    let name = t!(c.uid(id));
                    let ty = t!(c.u1());
                    let value = t!(c.take(t!(type_size(ty, id))));
                    if want.classes && ty == 2 {
                        statics.push((name, be_id(value)));
                    }
                }
                let mut fields = Vec::new();
                for _ in 0..t!(c.u2()) {
                    let name = t!(c.uid(id));
                    fields.push((name, t!(c.u1())));
                }
                if want.classes {
                    f(Sub::Class { id: class, info: ClassInfo { super_id, fields, statics } })?;
                }
            }
            0x21 => {
                let object = t!(c.uid(id));
                t!(c.skip(4));
                let class = t!(c.uid(id));
                let len = t!(c.u4()) as usize;
                let data = t!(c.take(len));
                if want.instances {
                    f(Sub::Instance { id: object, class, data })?;
                }
            }
            0x22 => {
                t!(c.skip(id + 4));
                let count = t!(c.u4()) as usize;
                t!(c.skip(id));
                t!(c.skip(t!(count.checked_mul(id))));
            }
            0x23 => {
                let array = t!(c.uid(id));
                t!(c.skip(4));
                let count = t!(c.u4()) as usize;
                let ty = t!(c.u1());
                let bytes = t!(count.checked_mul(t!(type_size(ty, id))));
                let data = t!(c.take(bytes));
                if want.arrays {
                    f(Sub::Array { id: array, ty, data })?;
                }
            }
            _ => return Ok(None),
        }
        Ok(Some(()))
    }
}

// ---------------------------------------------------------------------------------------------
// Field layout

struct StringLayout {
    class: u64,
    value_offset: usize,
    coder_offset: Option<usize>,
}

struct Layout {
    labels: Vec<String>,
    /// For each class: the offset of every object field whose name matches, with its label.
    interesting: FxHashMap<u64, Vec<(usize, u32)>>,
    /// Static fields that match: (label, object id).
    static_refs: Vec<(u32, u64)>,
    string: Option<StringLayout>,
}

impl Layout {
    fn new(index: &Index<'_>, pattern: &Regex, id: usize) -> Self {
        let mut matches: FxHashMap<u64, bool> = FxHashMap::default();
        let mut matched =
            |name: u64| *matches.entry(name).or_insert_with(|| pattern.is_match(&index.name(name)));
        let mut labels = Vec::new();
        let mut label_ids: FxHashMap<(u64, u64), u32> = FxHashMap::default();
        let mut label = |class: u64, name: u64| {
            *label_ids.entry((class, name)).or_insert_with(|| {
                labels.push(format!("{}.{}", index.class_name(class), index.name(name)));
                (labels.len() - 1) as u32
            })
        };

        let mut interesting = FxHashMap::default();
        let mut static_refs = Vec::new();
        let mut string = None;
        for (&class, info) in &index.classes {
            for &(name, value) in &info.statics {
                if value != 0 && matched(name) {
                    static_refs.push((label(class, name), value));
                }
            }
            let mut offset = 0usize;
            let mut found = Vec::new();
            let mut value_offset = None;
            let mut coder_offset = None;
            for (declaring, name, ty) in flatten(index, class) {
                if ty == 2 && matched(name) {
                    found.push((offset, label(declaring, name)));
                }
                if declaring == class {
                    match index.names.get(&name).copied() {
                        Some(b"value") => value_offset = Some(offset),
                        Some(b"coder") => coder_offset = Some(offset),
                        _ => {}
                    }
                }
                let Some(size) = type_size(ty, id) else { break };
                offset += size;
            }
            if !found.is_empty() {
                interesting.insert(class, found);
            }
            if index
                .class_names
                .get(&class)
                .and_then(|name| index.names.get(name))
                .is_some_and(|name| *name == b"java/lang/String".as_slice())
                && let Some(value_offset) = value_offset
            {
                string = Some(StringLayout { class, value_offset, coder_offset });
            }
        }
        Self { labels, interesting, static_refs, string }
    }
}

/// The instance fields of a class, then those of its super class, and so on: the order of
/// the bytes of an instance. Each entry is (declaring class, name id, type).
fn flatten(index: &Index<'_>, class: u64) -> Vec<(u64, u64, u8)> {
    let mut out = Vec::new();
    let mut current = class;
    for _ in 0..MAX_CLASS_DEPTH {
        let Some(info) = index.classes.get(&current) else { break };
        out.extend(info.fields.iter().map(|&(name, ty)| (current, name, ty)));
        if info.super_id == 0 {
            break;
        }
        current = info.super_id;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Values

/// A Java string value: a `char[]` is UTF-16 big-endian; a `byte[]` is Latin-1 (coder 0) or
/// UTF-16 in the byte order of the machine that wrote the dump (coder 1, little-endian on x86).
fn decode(ty: u8, data: &[u8], coder: Option<u8>) -> String {
    match (ty, coder) {
        (5, _) => utf16(data, u16::from_be_bytes),
        (8, Some(1)) => utf16(data, u16::from_le_bytes),
        (8, Some(_)) => data.iter().map(|&b| char::from(b)).collect(),
        (8, None) => match std::str::from_utf8(data) {
            Ok(text) => text.to_owned(),
            Err(_) => data.iter().map(|&b| char::from(b)).collect(),
        },
        _ => String::new(),
    }
}

fn utf16(data: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let units: Vec<u16> = data.as_chunks::<2>().0.iter().map(|pair| unit(*pair)).collect();
    String::from_utf16_lossy(&units)
}

fn sanitize(value: String) -> String {
    value.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// The strings of the dump that a raw scan cannot read.
struct StringsBlob {
    out: Vec<u8>,
    seen: FxHashSet<u64>,
    cap: Option<usize>,
    full: bool,
}

impl StringsBlob {
    fn new(resources: ResourceLimits) -> Self {
        Self {
            out: Vec::new(),
            seen: FxHashSet::default(),
            cap: resources.limit(MAX_STRINGS_BYTES),
            full: false,
        }
    }

    fn add_array(&mut self, ty: u8, data: &[u8]) {
        if self.full {
            return;
        }
        match ty {
            5 => {
                for part in utf16(data, u16::from_be_bytes).split(|c: char| c.is_control()) {
                    self.add(part);
                }
            }
            // Compact strings of coder 1: UTF-16 little-endian inside a byte[].
            8 => {
                let mut run = String::new();
                for pair in data.as_chunks::<2>().0 {
                    if pair[1] == 0 && (0x20..0x7f).contains(&pair[0]) {
                        run.push(char::from(pair[0]));
                    } else {
                        self.add(&run);
                        run.clear();
                    }
                }
                self.add(&run);
            }
            _ => {}
        }
    }

    fn add(&mut self, text: &str) {
        if self.full || text.chars().count() < MIN_STRING_CHARS {
            return;
        }
        let mut hasher = FxHasher::default();
        text.hash(&mut hasher);
        if !self.seen.insert(hasher.finish()) {
            return;
        }
        if self.cap.is_some_and(|cap| self.out.len() + text.len() + 1 > cap) {
            self.full = true;
            return;
        }
        self.out.extend_from_slice(text.as_bytes());
        self.out.push(b'\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes a dump the way a JVM does, with a configurable identifier size.
    struct Builder {
        id: usize,
        next: u64,
        names: Vec<(String, u64)>,
        classes: Vec<(String, u64)>,
        heap: Vec<u8>,
        class_ids: FxHashMap<String, u64>,
    }

    impl Builder {
        fn new(id: usize) -> Self {
            Self {
                id,
                next: 0x1000,
                names: Vec::new(),
                classes: Vec::new(),
                heap: Vec::new(),
                class_ids: FxHashMap::default(),
            }
        }

        fn new_id(&mut self) -> u64 {
            self.next += 8;
            self.next
        }

        fn name(&mut self, text: &str) -> u64 {
            if let Some((_, id)) = self.names.iter().find(|(name, _)| name == text) {
                return *id;
            }
            let id = self.new_id();
            self.names.push((text.to_owned(), id));
            id
        }

        fn put_id(&self, out: &mut Vec<u8>, value: u64) {
            if self.id == 4 {
                out.extend_from_slice(&(value as u32).to_be_bytes());
            } else {
                out.extend_from_slice(&value.to_be_bytes());
            }
        }

        fn class(
            &mut self,
            name: &str,
            super_id: u64,
            fields: &[(&str, u8)],
            statics: &[(&str, u64)],
        ) -> u64 {
            let class = self.new_id();
            self.name(name);
            self.class_ids.insert(name.to_owned(), class);
            self.classes.push((name.to_owned(), class));
            let mut sub = vec![0x20];
            self.put_id(&mut sub, class);
            sub.extend_from_slice(&0u32.to_be_bytes());
            self.put_id(&mut sub, super_id);
            for _ in 0..5 {
                self.put_id(&mut sub, 0);
            }
            sub.extend_from_slice(&0u32.to_be_bytes());
            sub.extend_from_slice(&0u16.to_be_bytes());
            sub.extend_from_slice(&(statics.len() as u16).to_be_bytes());
            for (field, value) in statics {
                let field_id = self.name(field);
                self.put_id(&mut sub, field_id);
                sub.push(2);
                self.put_id(&mut sub, *value);
            }
            sub.extend_from_slice(&(fields.len() as u16).to_be_bytes());
            for (field, ty) in fields {
                let field_id = self.name(field);
                self.put_id(&mut sub, field_id);
                sub.push(*ty);
            }
            self.heap.extend(sub);
            class
        }

        fn array(&mut self, ty: u8, count: usize, data: &[u8]) -> u64 {
            let array = self.new_id();
            let mut sub = vec![0x23];
            self.put_id(&mut sub, array);
            sub.extend_from_slice(&0u32.to_be_bytes());
            sub.extend_from_slice(&(count as u32).to_be_bytes());
            sub.push(ty);
            sub.extend_from_slice(data);
            self.heap.extend(sub);
            array
        }

        fn instance(&mut self, class: &str, data: &[u8]) -> u64 {
            let object = self.new_id();
            let class = self.class_ids[class];
            let mut sub = vec![0x21];
            self.put_id(&mut sub, object);
            sub.extend_from_slice(&0u32.to_be_bytes());
            self.put_id(&mut sub, class);
            sub.extend_from_slice(&(data.len() as u32).to_be_bytes());
            sub.extend_from_slice(data);
            self.heap.extend(sub);
            object
        }

        fn string_class(&mut self) {
            self.class("java/lang/String", 0, &[("value", 2), ("coder", 8), ("hash", 10)], &[]);
        }

        /// A String whose value is a Latin-1 byte[] (coder 0), a UTF-16LE byte[] (coder 1) or a char[].
        fn string(&mut self, text: &str, kind: &str) -> u64 {
            let (array, coder) = match kind {
                "latin1" => (self.array(8, text.len(), text.as_bytes()), 0u8),
                "utf16le" => {
                    let data: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
                    (self.array(8, data.len(), &data), 1)
                }
                _ => {
                    let data: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
                    (self.array(5, text.encode_utf16().count(), &data), 0)
                }
            };
            let mut data = Vec::new();
            self.put_id(&mut data, array);
            data.push(coder);
            data.extend_from_slice(&0u32.to_be_bytes());
            self.instance("java/lang/String", &data)
        }

        fn obj(&self, id: u64) -> Vec<u8> {
            let mut out = Vec::new();
            self.put_id(&mut out, id);
            out
        }

        fn finish(&self, tag: u8) -> Vec<u8> {
            let record = |tag: u8, body: &[u8]| {
                let mut out = vec![tag];
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&(body.len() as u32).to_be_bytes());
                out.extend_from_slice(body);
                out
            };
            let mut out = b"JAVA PROFILE 1.0.2\0".to_vec();
            out.extend_from_slice(&(self.id as u32).to_be_bytes());
            out.extend_from_slice(&0u64.to_be_bytes());
            for (name, id) in &self.names {
                let mut body = self.obj(*id);
                body.extend_from_slice(name.as_bytes());
                out.extend(record(0x01, &body));
            }
            for (serial, (name, class)) in self.classes.iter().enumerate() {
                let mut body = (serial as u32 + 1).to_be_bytes().to_vec();
                self.put_id(&mut body, *class);
                body.extend_from_slice(&0u32.to_be_bytes());
                let name_id = self.names.iter().find(|(n, _)| n == name).unwrap().1;
                self.put_id(&mut body, name_id);
                out.extend(record(0x02, &body));
            }
            out.extend(record(tag, &self.heap));
            out
        }
    }

    fn run(dump: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
        extract_hprof(
            dump,
            default_field_pattern(),
            ResourceLimits::default(),
            &ScanControl::default(),
        )
    }

    fn text(entries: &[(String, Vec<u8>)], name: &str) -> String {
        entries
            .iter()
            .find(|(entry, _)| entry == name)
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_default()
    }

    fn credentials_dump(id: usize, tag: u8) -> Vec<u8> {
        let mut b = Builder::new(id);
        b.string_class();
        b.class("com/example/Db", 0, &[("user", 2), ("password", 2)], &[]);
        b.class("com/example/Base", 0, &[("apiToken", 2)], &[]);
        b.class("com/example/Child", b.class_ids["com/example/Base"], &[("label", 2)], &[]);
        let secret = b.string("Fake-DB-Pa55w0rd-2026!", "latin1");
        let user = b.string("tem_app", "latin1");
        let mut data = b.obj(user);
        data.extend(b.obj(secret));
        b.instance("com/example/Db", &data);
        // The instance bytes list the fields of the class first, then those of its super class.
        let token = b.string("fake_token_Zx81kQ7mP2vL9aTn4cRw", "utf16le");
        let label = b.string("not a credential value", "latin1");
        let mut data = b.obj(label);
        data.extend(b.obj(token));
        b.instance("com/example/Child", &data);
        b.finish(tag)
    }

    #[test]
    fn follows_credential_fields_for_both_identifier_sizes_and_both_dump_tags() {
        for (id, tag) in [(8, 0x1C), (4, 0x0C), (8, 0x0C), (4, 0x1C)] {
            let out = run(&credentials_dump(id, tag)).unwrap();
            let credentials = text(&out, CREDENTIALS_NAME);
            assert!(
                credentials.contains("com.example.Db.password = \"Fake-DB-Pa55w0rd-2026!\""),
                "id {id} tag {tag:#x}: {credentials}"
            );
            // A field of a super class is declared by that class; coder 1 is decoded as UTF-16.
            assert!(
                credentials
                    .contains("com.example.Base.apiToken = \"fake_token_Zx81kQ7mP2vL9aTn4cRw\""),
                "id {id} tag {tag:#x}: {credentials}"
            );
            assert!(!credentials.contains("tem_app"));
            assert!(!credentials.contains("not a credential value"));
        }
    }

    #[test]
    fn follows_static_fields_and_char_arrays() {
        let mut b = Builder::new(8);
        b.string_class();
        let key = b.string("AKfake0123456789abcdefFAKEKEY", "latin1");
        let chars: Vec<u8> =
            "FakeCharArrayPw-77!x".encode_utf16().flat_map(u16::to_be_bytes).collect();
        let array = b.array(5, "FakeCharArrayPw-77!x".len(), &chars);
        b.class("com/example/Settings", 0, &[("password", 2)], &[("API_KEY", key)]);
        let data = b.obj(array);
        b.instance("com/example/Settings", &data);
        let legacy = b.string("legacy-char-secret-123", "chars");
        b.class("com/example/OldAuth", 0, &[("secret", 2)], &[]);
        let data = b.obj(legacy);
        b.instance("com/example/OldAuth", &data);

        let credentials = text(&run(&b.finish(0x1C)).unwrap(), CREDENTIALS_NAME);

        assert!(
            credentials
                .contains("com.example.Settings.API_KEY = \"AKfake0123456789abcdefFAKEKEY\"")
        );
        assert!(credentials.contains("com.example.Settings.password = \"FakeCharArrayPw-77!x\""));
        assert!(credentials.contains("com.example.OldAuth.secret = \"legacy-char-secret-123\""));
    }

    #[test]
    fn a_null_reference_is_skipped() {
        let mut b = Builder::new(8);
        b.string_class();
        b.class("com/example/Late", 0, &[("password", 2)], &[]);
        let null = b.obj(0);
        b.instance("com/example/Late", &null);
        let dump = b.finish(0x1C);
        assert!(text(&run(&dump).unwrap(), CREDENTIALS_NAME).is_empty());
    }

    #[test]
    fn writes_the_utf16_strings_a_raw_scan_cannot_read() {
        let mut b = Builder::new(8);
        b.string_class();
        b.string("Authorization: Basic c3ZjOnNlY3JldA==", "utf16le");
        b.string("chars-in-a-char-array-secret", "chars");
        b.string("short", "utf16le");
        let out = run(&b.finish(0x1C)).unwrap();
        let strings = text(&out, STRINGS_NAME);
        assert!(strings.contains("Authorization: Basic c3ZjOnNlY3JldA=="));
        assert!(strings.contains("chars-in-a-char-array-secret"));
        assert!(!strings.contains("short"));
    }

    #[test]
    fn a_truncated_dump_returns_what_was_complete() {
        let dump = credentials_dump(8, 0x1C);
        let out = run(&dump[..dump.len() - 40]).unwrap();
        assert!(text(&out, CREDENTIALS_NAME).contains("com.example.Db.password"));
    }

    #[test]
    fn an_unknown_sub_record_stops_the_segment_without_failing() {
        let mut b = Builder::new(8);
        b.string_class();
        b.heap.push(0x7E);
        assert!(run(&b.finish(0x1C)).unwrap().is_empty());
    }

    #[test]
    fn rejects_other_files_and_bad_identifier_sizes() {
        assert!(run(b"not a dump").is_err());
        let mut b = Builder::new(8);
        b.string_class();
        let mut dump = b.finish(0x1C);
        let nul = dump.iter().position(|&x| x == 0).unwrap();
        dump[nul + 1..nul + 5].copy_from_slice(&3u32.to_be_bytes());
        assert!(run(&dump).is_err());
    }

    #[test]
    fn a_custom_field_pattern_selects_other_fields() {
        let mut b = Builder::new(8);
        b.string_class();
        b.class("com/example/Conn", 0, &[("dsn", 2), ("password", 2)], &[]);
        let dsn = b.string("postgres://u:p@host/db", "latin1");
        let pw = b.string("ignored-by-this-pattern", "latin1");
        let mut data = b.obj(dsn);
        data.extend(b.obj(pw));
        b.instance("com/example/Conn", &data);
        let pattern = Regex::new("^dsn$").unwrap();
        let out = extract_hprof(
            &b.finish(0x1C),
            &pattern,
            ResourceLimits::default(),
            &ScanControl::default(),
        )
        .unwrap();
        let credentials = text(&out, CREDENTIALS_NAME);
        assert!(credentials.contains("com.example.Conn.dsn = \"postgres://u:p@host/db\""));
        assert!(!credentials.contains("ignored-by-this-pattern"));
    }

    #[test]
    fn output_is_sanitized_and_deduplicated() {
        let mut b = Builder::new(8);
        b.string_class();
        b.class("com/example/Auth", 0, &[("password", 2)], &[]);
        let pw = b.string("line1\nline2-secret", "latin1");
        for _ in 0..3 {
            let data = b.obj(pw);
            b.instance("com/example/Auth", &data);
        }
        let credentials = text(&run(&b.finish(0x1C)).unwrap(), CREDENTIALS_NAME);
        assert_eq!(credentials, "com.example.Auth.password = \"line1 line2-secret\"\n");
    }

    #[test]
    fn matches_the_fixture_written_by_an_independent_python_writer() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/hprof/credentials.hprof");
        let dump = std::fs::read(path).unwrap();
        assert!(has_hprof_magic(&dump));
        let out = run(&dump).unwrap();
        let credentials = text(&out, CREDENTIALS_NAME);
        for line in [
            "com.mchange.v2.c3p0.impl.DbAuth.password = \"Fake-DB-Pa55w0rd-2026!\"",
            "javax.mail.PasswordAuthentication.password = \"fake-smtp-secret-9f8e7d6c5b4a\"",
            "org.apache.http.auth.UsernamePasswordCredentials.password = \"FakeHttpPassw0rd12345\"",
            "com.example.legacy.OldAuth.password = \"FakeCharArrayPw-77!x\"",
            "com.example.Settings.apiToken = \"fake_token_Zx81kQ7mP2vL9aTn4cRw\"",
            "com.example.Settings.API_KEY = \"AKfake0123456789abcdefFAKEKEY\"",
            // A credential-looking name with a harmless value is emitted; the rules decide.
            "com.example.Settings.passwordAlgorithm = \"SHA-256WithSalt\"",
        ] {
            assert!(credentials.contains(line), "missing {line:?} in:\n{credentials}");
        }
        assert!(!credentials.contains("tem_app"));
    }

    #[test]
    fn a_cancelled_scan_stops_extraction() {
        let token = crate::scan_control::CancellationToken::default();
        token.cancel();
        let control = ScanControl::default().with_cancellation(token);
        let dump = credentials_dump(8, 0x1C);
        let error =
            extract_hprof(&dump, default_field_pattern(), ResourceLimits::default(), &control)
                .unwrap_err();
        assert!(error.is::<crate::scan_control::ScanAborted>());
    }

    fn run_with_caps(dump: &[u8], resources: ResourceLimits, caps: Caps) -> Result<usize> {
        extract_with_caps(dump, default_field_pattern(), resources, &ScanControl::default(), caps)
            .map(|entries| entries.len())
    }

    #[test]
    fn a_dump_with_more_objects_than_the_caps_fails_instead_of_exhausting_memory() {
        let mut b = Builder::new(8);
        b.string_class();
        b.class("com/example/Auth", 0, &[("password", 2)], &[]);
        for i in 0..20 {
            let pw = b.string(&format!("secret-number-{i:04}"), "latin1");
            let data = b.obj(pw);
            b.instance("com/example/Auth", &data);
        }
        let dump = b.finish(0x1C);
        let default = ResourceLimits::default();
        let roomy = Caps { names: 1000, classes: 1000, refs: 1000 };

        assert!(run_with_caps(&dump, default, roomy).is_ok());
        for caps in
            [Caps { names: 2, ..roomy }, Caps { classes: 1, ..roomy }, Caps { refs: 10, ..roomy }]
        {
            let error = run_with_caps(&dump, default, caps).unwrap_err();
            assert!(error.is::<ExtractionLimitExceeded>(), "{error:#}");
        }
        // `--no-limits` lifts them.
        let unlimited = ResourceLimits { unlimited: true };
        assert!(run_with_caps(&dump, unlimited, Caps { names: 2, classes: 1, refs: 10 }).is_ok());
    }

    #[test]
    fn a_record_longer_than_the_file_and_a_huge_array_count_do_not_panic_or_allocate() {
        let mut b = Builder::new(8);
        b.string_class();
        // A primitive array that claims 4 billion elements but carries none.
        let mut sub = vec![0x23];
        b.put_id(&mut sub, 0xAAAA);
        sub.extend_from_slice(&0u32.to_be_bytes());
        sub.extend_from_slice(&u32::MAX.to_be_bytes());
        sub.push(11);
        b.heap.extend(sub);
        let mut dump = b.finish(0x1C);
        // And a record header whose length runs past the end of the file.
        dump.extend_from_slice(&[0x1C, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0x20]);
        assert!(run(&dump).unwrap().is_empty());
    }
}

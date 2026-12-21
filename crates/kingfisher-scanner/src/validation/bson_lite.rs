//! Minimal pure-Rust BSON 1.1 encoder and decoder.
//!
//! Covers MongoDB wire-protocol (`OP_MSG`) command documents and Kingfisher's
//! `--format bson` report output without pulling the full `bson` crate graph.

use anyhow::{Result, anyhow};

const MAX_BSON_DEPTH: usize = 64;
const MAX_BSON_DOC_SIZE: usize = 16 * 1024 * 1024;
const MAX_BSON_ELEMENTS: usize = 65_536;

#[derive(Debug, Clone, PartialEq)]
pub enum BsonValue {
    Double(f64),
    String(String),
    Document(BsonDoc),
    Array(Vec<BsonValue>),
    Binary {
        subtype: u8,
        bytes: Vec<u8>,
    },
    Bool(bool),
    Null,
    Int32(i32),
    Int64(i64),
    /// Placeholder for BSON 1.1 server-only types (ObjectId, Timestamp, DateTime, Decimal128, etc.)
    /// that must be skipped cleanly when parsing MongoDB responses.
    Other(u8),
}

impl BsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_document(&self) -> Option<&BsonDoc> {
        match self {
            Self::Document(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[BsonValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        match self {
            Self::Int32(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int64(v) => Some(*v),
            Self::Int32(v) => Some(i64::from(*v)),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Double(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_binary(&self) -> Option<&[u8]> {
        match self {
            Self::Binary { bytes, .. } => Some(bytes),
            _ => None,
        }
    }
}

impl From<&str> for BsonValue {
    fn from(s: &str) -> Self {
        Self::String(s.to_owned())
    }
}

impl From<String> for BsonValue {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

impl From<i32> for BsonValue {
    fn from(v: i32) -> Self {
        Self::Int32(v)
    }
}

impl From<i64> for BsonValue {
    fn from(v: i64) -> Self {
        Self::Int64(v)
    }
}

impl From<f64> for BsonValue {
    fn from(v: f64) -> Self {
        Self::Double(v)
    }
}

impl From<bool> for BsonValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<BsonDoc> for BsonValue {
    fn from(d: BsonDoc) -> Self {
        Self::Document(d)
    }
}

impl From<Vec<BsonValue>> for BsonValue {
    fn from(a: Vec<BsonValue>) -> Self {
        Self::Array(a)
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct BsonDoc {
    entries: Vec<(String, BsonValue)>,
}

impl BsonDoc {
    pub fn new() -> Self {
        Self { entries: Vec::new() }
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<BsonValue>) {
        let key = key.into();
        let value = value.into();
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k == &key) {
            *existing = value;
        } else {
            self.entries.push((key, value));
        }
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.iter().any(|(k, _)| k == key)
    }

    pub fn get(&self, key: &str) -> Option<&BsonValue> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get_str(&self, key: &str) -> Result<&str> {
        self.get(key).and_then(BsonValue::as_str).ok_or_else(|| anyhow!("missing string '{key}'"))
    }

    pub fn get_i32(&self, key: &str) -> Result<i32> {
        self.get(key).and_then(BsonValue::as_i32).ok_or_else(|| anyhow!("missing i32 '{key}'"))
    }

    pub fn get_i64(&self, key: &str) -> Result<i64> {
        self.get(key).and_then(BsonValue::as_i64).ok_or_else(|| anyhow!("missing i64 '{key}'"))
    }

    pub fn get_f64(&self, key: &str) -> Result<f64> {
        self.get(key).and_then(BsonValue::as_f64).ok_or_else(|| anyhow!("missing f64 '{key}'"))
    }

    pub fn get_bool(&self, key: &str) -> Result<bool> {
        self.get(key).and_then(BsonValue::as_bool).ok_or_else(|| anyhow!("missing bool '{key}'"))
    }

    pub fn get_document(&self, key: &str) -> Result<&BsonDoc> {
        self.get(key)
            .and_then(BsonValue::as_document)
            .ok_or_else(|| anyhow!("missing document '{key}'"))
    }

    pub fn get_array(&self, key: &str) -> Result<&[BsonValue]> {
        self.get(key).and_then(BsonValue::as_array).ok_or_else(|| anyhow!("missing array '{key}'"))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        encode_doc(self, &mut out, 0)?;
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut remaining_elements = MAX_BSON_ELEMENTS;
        let (doc, consumed) = decode_doc(bytes, 0, &mut remaining_elements)?;
        if consumed != bytes.len() {
            return Err(anyhow!(
                "trailing bytes after BSON document ({consumed} != {})",
                bytes.len()
            ));
        }
        Ok(doc)
    }
}

/// Encode a `serde_json::Value::Object` directly into BSON 1.1 document bytes.
pub fn encode_json_object_to_bson(value: &serde_json::Value) -> Result<Vec<u8>> {
    let obj =
        value.as_object().ok_or_else(|| anyhow!("top-level BSON value must be a JSON object"))?;
    let mut out = Vec::with_capacity(256);
    encode_json_map(obj, &mut out, 0)?;
    Ok(out)
}

fn push_cstring(out: &mut Vec<u8>, key: &str) -> Result<()> {
    if key.as_bytes().contains(&0) {
        return Err(anyhow!("BSON key contains interior NUL byte"));
    }
    out.extend_from_slice(key.as_bytes());
    out.push(0);
    Ok(())
}

fn push_bson_string(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = i32::try_from(s.len() + 1).map_err(|_| anyhow!("BSON string exceeds i32::MAX"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    Ok(())
}

fn finish_doc_len(out: &mut [u8], start: usize) -> Result<()> {
    let len =
        i32::try_from(out.len() - start).map_err(|_| anyhow!("BSON document exceeds i32::MAX"))?;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

fn encode_doc(doc: &BsonDoc, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    if depth > MAX_BSON_DEPTH {
        return Err(anyhow!("BSON nesting depth exceeded"));
    }
    let start = out.len();
    out.extend_from_slice(&0i32.to_le_bytes());
    for (k, v) in &doc.entries {
        encode_element(k, v, out, depth + 1)?;
    }
    out.push(0);
    finish_doc_len(out, start)
}

fn encode_array(items: &[BsonValue], out: &mut Vec<u8>, depth: usize) -> Result<()> {
    if depth > MAX_BSON_DEPTH {
        return Err(anyhow!("BSON nesting depth exceeded"));
    }
    let start = out.len();
    out.extend_from_slice(&0i32.to_le_bytes());
    for (idx, item) in items.iter().enumerate() {
        let key = idx.to_string();
        encode_element(&key, item, out, depth + 1)?;
    }
    out.push(0);
    finish_doc_len(out, start)
}

fn encode_element(key: &str, value: &BsonValue, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    match value {
        BsonValue::Double(v) => {
            out.push(0x01);
            push_cstring(out, key)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        BsonValue::String(s) => {
            out.push(0x02);
            push_cstring(out, key)?;
            push_bson_string(out, s)?;
        }
        BsonValue::Document(doc) => {
            out.push(0x03);
            push_cstring(out, key)?;
            encode_doc(doc, out, depth)?;
        }
        BsonValue::Array(arr) => {
            out.push(0x04);
            push_cstring(out, key)?;
            encode_array(arr, out, depth)?;
        }
        BsonValue::Binary { subtype, bytes } => {
            out.push(0x05);
            push_cstring(out, key)?;
            let len =
                i32::try_from(bytes.len()).map_err(|_| anyhow!("BSON binary exceeds i32::MAX"))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.push(*subtype);
            out.extend_from_slice(bytes);
        }
        BsonValue::Bool(b) => {
            out.push(0x08);
            push_cstring(out, key)?;
            out.push(u8::from(*b));
        }
        BsonValue::Null => {
            out.push(0x0A);
            push_cstring(out, key)?;
        }
        BsonValue::Int32(v) => {
            out.push(0x10);
            push_cstring(out, key)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        BsonValue::Int64(v) => {
            out.push(0x12);
            push_cstring(out, key)?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        BsonValue::Other(tag) => {
            return Err(anyhow!("cannot encode unsupported BSON type 0x{tag:02x}"));
        }
    }
    Ok(())
}

fn encode_json_map(
    map: &serde_json::Map<String, serde_json::Value>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_BSON_DEPTH {
        return Err(anyhow!("BSON nesting depth exceeded"));
    }
    let start = out.len();
    out.extend_from_slice(&0i32.to_le_bytes());
    for (k, v) in map {
        encode_json_element(k, v, out, depth + 1)?;
    }
    out.push(0);
    finish_doc_len(out, start)
}

fn encode_json_array(arr: &[serde_json::Value], out: &mut Vec<u8>, depth: usize) -> Result<()> {
    if depth > MAX_BSON_DEPTH {
        return Err(anyhow!("BSON nesting depth exceeded"));
    }
    let start = out.len();
    out.extend_from_slice(&0i32.to_le_bytes());
    for (idx, v) in arr.iter().enumerate() {
        let key = idx.to_string();
        encode_json_element(&key, v, out, depth + 1)?;
    }
    out.push(0);
    finish_doc_len(out, start)
}

fn encode_json_element(
    key: &str,
    value: &serde_json::Value,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<()> {
    match value {
        serde_json::Value::Null => {
            out.push(0x0A);
            push_cstring(out, key)?;
        }
        serde_json::Value::Bool(b) => {
            out.push(0x08);
            push_cstring(out, key)?;
            out.push(u8::from(*b));
        }
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if let Ok(i32_val) = i32::try_from(i) {
                    out.push(0x10);
                    push_cstring(out, key)?;
                    out.extend_from_slice(&i32_val.to_le_bytes());
                } else {
                    out.push(0x12);
                    push_cstring(out, key)?;
                    out.extend_from_slice(&i.to_le_bytes());
                }
            } else if n.is_u64() {
                // BSON has no unsigned integer type. A double can silently round large IDs.
                return Err(anyhow!("unsigned integer exceeds the BSON int64 range"));
            } else if let Some(f) = n.as_f64() {
                out.push(0x01);
                push_cstring(out, key)?;
                out.extend_from_slice(&f.to_le_bytes());
            } else {
                return Err(anyhow!("unsupported JSON number for BSON"));
            }
        }
        serde_json::Value::String(s) => {
            out.push(0x02);
            push_cstring(out, key)?;
            push_bson_string(out, s)?;
        }
        serde_json::Value::Array(arr) => {
            out.push(0x04);
            push_cstring(out, key)?;
            encode_json_array(arr, out, depth)?;
        }
        serde_json::Value::Object(map) => {
            out.push(0x03);
            push_cstring(out, key)?;
            encode_json_map(map, out, depth)?;
        }
    }
    Ok(())
}

fn read_cstring<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a str> {
    let rel = bytes[*pos..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow!("unterminated BSON cstring"))?;
    let s = std::str::from_utf8(&bytes[*pos..*pos + rel])
        .map_err(|_| anyhow!("invalid UTF-8 in BSON cstring"))?;
    *pos += rel + 1;
    Ok(s)
}

fn read_i32_le(bytes: &[u8], pos: &mut usize) -> Result<i32> {
    if *pos + 4 > bytes.len() {
        return Err(anyhow!("truncated BSON i32"));
    }
    let v = i32::from_le_bytes(bytes[*pos..*pos + 4].try_into().expect("4 bytes"));
    *pos += 4;
    Ok(v)
}

fn read_bson_string(bytes: &[u8], pos: &mut usize) -> Result<String> {
    let len = read_i32_le(bytes, pos)?;
    if len < 1 {
        return Err(anyhow!("invalid BSON string length: {len}"));
    }
    let ulen = len as usize;
    if *pos + ulen > bytes.len() || bytes[*pos + ulen - 1] != 0 {
        return Err(anyhow!("truncated or unterminated BSON string"));
    }
    let s = std::str::from_utf8(&bytes[*pos..*pos + ulen - 1])
        .map_err(|_| anyhow!("invalid UTF-8 in BSON string"))?
        .to_owned();
    *pos += ulen;
    Ok(s)
}

fn decode_doc(
    bytes: &[u8],
    depth: usize,
    remaining_elements: &mut usize,
) -> Result<(BsonDoc, usize)> {
    if depth > MAX_BSON_DEPTH {
        return Err(anyhow!("BSON nesting depth exceeded"));
    }
    if bytes.len() < 5 {
        return Err(anyhow!("BSON document shorter than 5 bytes"));
    }
    let doc_len = i32::from_le_bytes(bytes[..4].try_into().expect("4 bytes"));
    if doc_len < 5 || (doc_len as usize) > bytes.len() || (doc_len as usize) > MAX_BSON_DOC_SIZE {
        return Err(anyhow!("invalid BSON document length: {doc_len}"));
    }
    let end = doc_len as usize;
    if bytes[end - 1] != 0 {
        return Err(anyhow!("BSON document missing trailing NUL byte"));
    }

    let slice = &bytes[..end - 1];
    let mut pos = 4usize;
    let mut doc = BsonDoc::new();

    while pos < slice.len() {
        if *remaining_elements == 0 {
            return Err(anyhow!("BSON element limit exceeded ({MAX_BSON_ELEMENTS})"));
        }
        *remaining_elements -= 1;
        let tag = slice[pos];
        pos += 1;
        let key = read_cstring(slice, &mut pos)?.to_owned();
        let val = decode_value(tag, slice, &mut pos, depth + 1, remaining_elements)?;
        doc.entries.push((key, val));
    }

    Ok((doc, end))
}

fn decode_value(
    tag: u8,
    bytes: &[u8],
    pos: &mut usize,
    depth: usize,
    remaining_elements: &mut usize,
) -> Result<BsonValue> {
    match tag {
        0x01 => {
            // Double
            if *pos + 8 > bytes.len() {
                return Err(anyhow!("truncated BSON double"));
            }
            let v = f64::from_le_bytes(bytes[*pos..*pos + 8].try_into().expect("8 bytes"));
            *pos += 8;
            Ok(BsonValue::Double(v))
        }
        0x02 => Ok(BsonValue::String(read_bson_string(bytes, pos)?)),
        0x03 => {
            let (doc, consumed) = decode_doc(&bytes[*pos..], depth, remaining_elements)?;
            *pos += consumed;
            Ok(BsonValue::Document(doc))
        }
        0x04 => {
            let (doc, consumed) = decode_doc(&bytes[*pos..], depth, remaining_elements)?;
            *pos += consumed;
            Ok(BsonValue::Array(doc.entries.into_iter().map(|(_, v)| v).collect()))
        }
        0x05 => {
            let len = read_i32_le(bytes, pos)?;
            if len < 0 || *pos + 1 + (len as usize) > bytes.len() {
                return Err(anyhow!("invalid BSON binary length: {len}"));
            }
            let subtype = bytes[*pos];
            *pos += 1;
            let data = bytes[*pos..*pos + (len as usize)].to_vec();
            *pos += len as usize;
            Ok(BsonValue::Binary { subtype, bytes: data })
        }
        0x06 | 0x0A | 0x7F | 0xFF => {
            // Undefined, Null, MaxKey, MinKey
            Ok(if tag == 0x0A { BsonValue::Null } else { BsonValue::Other(tag) })
        }
        0x07 => {
            // ObjectId (12 bytes)
            if *pos + 12 > bytes.len() {
                return Err(anyhow!("truncated BSON ObjectId"));
            }
            *pos += 12;
            Ok(BsonValue::Other(tag))
        }
        0x08 => {
            if *pos >= bytes.len() {
                return Err(anyhow!("truncated BSON bool"));
            }
            let b = bytes[*pos] != 0;
            *pos += 1;
            Ok(BsonValue::Bool(b))
        }
        0x09 | 0x11 => {
            // UTC DateTime / Timestamp (8 bytes)
            if *pos + 8 > bytes.len() {
                return Err(anyhow!("truncated BSON 8-byte value"));
            }
            *pos += 8;
            Ok(BsonValue::Other(tag))
        }
        0x0B => {
            // Regex: two cstrings
            let _ = read_cstring(bytes, pos)?;
            let _ = read_cstring(bytes, pos)?;
            Ok(BsonValue::Other(tag))
        }
        0x0C => {
            // DBPointer: string + 12 bytes
            let _ = read_bson_string(bytes, pos)?;
            if *pos + 12 > bytes.len() {
                return Err(anyhow!("truncated BSON DBPointer"));
            }
            *pos += 12;
            Ok(BsonValue::Other(tag))
        }
        0x0D | 0x0E => {
            // JavaScript / Symbol
            let _ = read_bson_string(bytes, pos)?;
            Ok(BsonValue::Other(tag))
        }
        0x0F => {
            // CodeWithScope: int32 total size (includes the 4 bytes)
            let len = read_i32_le(bytes, pos)?;
            if len < 4 || *pos + (len as usize - 4) > bytes.len() {
                return Err(anyhow!("invalid BSON CodeWithScope length"));
            }
            *pos += len as usize - 4;
            Ok(BsonValue::Other(tag))
        }
        0x10 => Ok(BsonValue::Int32(read_i32_le(bytes, pos)?)),
        0x12 => {
            if *pos + 8 > bytes.len() {
                return Err(anyhow!("truncated BSON i64"));
            }
            let v = i64::from_le_bytes(bytes[*pos..*pos + 8].try_into().expect("8 bytes"));
            *pos += 8;
            Ok(BsonValue::Int64(v))
        }
        0x13 => {
            // Decimal128 (16 bytes)
            if *pos + 16 > bytes.len() {
                return Err(anyhow!("truncated BSON Decimal128"));
            }
            *pos += 16;
            Ok(BsonValue::Other(tag))
        }
        other => Err(anyhow!("unknown BSON element type 0x{other:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_bson_doc_and_json_encoding() {
        let mut inner = BsonDoc::new();
        inner.insert("nested", "yes");
        let mut doc = BsonDoc::new();
        doc.insert("ok", 1.0f64);
        doc.insert("count", 42i32);
        doc.insert("big", 5_000_000_000i64);
        doc.insert("flag", true);
        doc.insert("empty", BsonValue::Null);
        doc.insert("payload", BsonValue::Binary { subtype: 0, bytes: b"hello".to_vec() });
        doc.insert("arr", vec![BsonValue::from("a"), BsonValue::from(2i32)]);
        doc.insert("sub", inner);

        let bytes = doc.to_bytes().unwrap();
        let decoded = BsonDoc::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, doc);

        let json_val = serde_json::json!({
            "audit": { "summary": { "discovered": 1 }, "tags": ["a", "b"], "ok": true, "none": null }
        });
        let json_bson = encode_json_object_to_bson(&json_val).unwrap();
        let parsed = BsonDoc::from_bytes(&json_bson).unwrap();
        assert!(parsed.contains_key("audit"));
        assert_eq!(
            parsed
                .get_document("audit")
                .unwrap()
                .get_document("summary")
                .unwrap()
                .get_i32("discovered")
                .unwrap(),
            1
        );
    }

    #[test]
    fn json_integers_must_fit_in_bson_without_rounding() {
        let max = serde_json::json!({"id": i64::MAX as u64});
        let bytes = encode_json_object_to_bson(&max).unwrap();
        assert_eq!(BsonDoc::from_bytes(&bytes).unwrap().get_i64("id").unwrap(), i64::MAX);

        let overflow = serde_json::json!({"ids": [u64::MAX]});
        assert!(encode_json_object_to_bson(&overflow).is_err());
    }

    #[test]
    fn skips_mongodb_server_only_types_cleanly() {
        // Build a BSON doc with ObjectId (0x07), Timestamp (0x11), DateTime (0x09), and ok: 1.0
        let mut raw = Vec::new();
        raw.extend_from_slice(&0i32.to_le_bytes());
        raw.push(0x07);
        raw.extend_from_slice(b"_id\0");
        raw.extend_from_slice(&[1u8; 12]);
        raw.push(0x11);
        raw.extend_from_slice(b"operationTime\0");
        raw.extend_from_slice(&[2u8; 8]);
        raw.push(0x09);
        raw.extend_from_slice(b"localTime\0");
        raw.extend_from_slice(&[3u8; 8]);
        raw.push(0x01);
        raw.extend_from_slice(b"ok\0");
        raw.extend_from_slice(&1.0f64.to_le_bytes());
        raw.push(0x00);
        let len = (raw.len() as i32).to_le_bytes();
        raw[..4].copy_from_slice(&len);

        let doc = BsonDoc::from_bytes(&raw).unwrap();
        assert_eq!(doc.get_f64("ok").unwrap(), 1.0);
        assert_eq!(doc.get("_id"), Some(&BsonValue::Other(0x07)));
    }

    #[test]
    fn decode_enforces_cumulative_element_budget() {
        // Construct a flat document containing MAX_BSON_ELEMENTS + 1 null elements (3 bytes each).
        let count = MAX_BSON_ELEMENTS + 1;
        let total_len = 4 + count * 3 + 1;
        let mut raw = Vec::with_capacity(total_len);
        raw.extend_from_slice(&(total_len as i32).to_le_bytes());
        for _ in 0..count {
            raw.push(0x0A); // Null
            raw.extend_from_slice(b"a\0");
        }
        raw.push(0);
        let err = BsonDoc::from_bytes(&raw).unwrap_err();
        assert!(err.to_string().contains("element limit"), "unexpected error: {err}");
    }
}

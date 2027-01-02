//! Compact `serde_json::Value`-based deserialization and unified JSON writing helpers
//! for cold paths (API clients, metadata, reports, diffs, caches).
//!
//! Sharing one non-generic set of field accessors and `Value` writers avoids
//! monomorphizing `serde_json::de::Deserializer` and `serde_json::ser::Serializer`
//! across dozens of cold structs and writer types.

use std::collections::BTreeMap;
use std::io::Write;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value};

/// Borrowed/owned wrapper around a JSON object map for compact cold-path parsing.
pub struct Obj(pub Map<String, Value>);

impl Obj {
    #[inline(never)]
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let value: Value = serde_json::from_slice(bytes)?;
        Self::from_value(value)
    }

    #[inline(never)]
    pub fn from_value(value: Value) -> Result<Self> {
        match value {
            Value::Object(map) => Ok(Self(map)),
            _ => bail!("expected JSON object"),
        }
    }

    pub fn take(&mut self, key: &str) -> Option<Value> {
        self.0.remove(key)
    }

    #[inline(never)]
    pub fn req_val(&mut self, key: &str) -> Result<Value> {
        self.0.remove(key).ok_or_else(|| anyhow!("missing field `{key}`"))
    }

    #[inline(never)]
    pub fn req_str(&mut self, key: &str) -> Result<String> {
        as_string(self.req_val(key)?, key)
    }

    #[inline(never)]
    pub fn opt_str(&mut self, key: &str) -> Result<Option<String>> {
        match self.0.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => as_string(v, key).map(Some),
        }
    }

    #[inline(never)]
    pub fn req_bool(&mut self, key: &str) -> Result<bool> {
        as_bool(self.req_val(key)?, key)
    }

    #[inline(never)]
    pub fn bool_or_default(&mut self, key: &str) -> Result<bool> {
        match self.0.remove(key) {
            None => Ok(false),
            Some(v) => as_bool(v, key),
        }
    }

    #[inline(never)]
    pub fn opt_u64(&mut self, key: &str) -> Result<Option<u64>> {
        match self.0.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => as_u64(v, key).map(Some),
        }
    }

    #[inline(never)]
    pub fn opt_i64(&mut self, key: &str) -> Result<Option<i64>> {
        match self.0.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => as_i64(v, key).map(Some),
        }
    }

    #[inline(never)]
    pub fn req_array(&mut self, key: &str) -> Result<Vec<Value>> {
        as_array(self.req_val(key)?, key)
    }

    #[inline(never)]
    pub fn array_or_default(&mut self, key: &str) -> Result<Vec<Value>> {
        match self.0.remove(key) {
            None => Ok(Vec::new()),
            Some(v) => as_array(v, key),
        }
    }

    #[inline(never)]
    pub fn req_obj(&mut self, key: &str) -> Result<Obj> {
        Self::from_value(self.req_val(key)?).with_context(|| format!("expected object for `{key}`"))
    }

    #[inline(never)]
    pub fn opt_obj(&mut self, key: &str) -> Result<Option<Obj>> {
        match self.0.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => Self::from_value(v)
                .map(Some)
                .with_context(|| format!("expected object for `{key}`")),
        }
    }
}

#[inline(never)]
pub fn from_slice_array(bytes: &[u8]) -> Result<Vec<Value>> {
    match serde_json::from_slice::<Value>(bytes)? {
        Value::Array(items) => Ok(items),
        _ => bail!("expected JSON array"),
    }
}

#[inline(never)]
pub fn as_string(v: Value, field: &str) -> Result<String> {
    match v {
        Value::String(s) => Ok(s),
        _ => bail!("expected string for `{field}`"),
    }
}

#[inline(never)]
pub fn as_bool(v: Value, field: &str) -> Result<bool> {
    match v {
        Value::Bool(b) => Ok(b),
        _ => bail!("expected boolean for `{field}`"),
    }
}

#[inline(never)]
pub fn as_u64(v: Value, field: &str) -> Result<u64> {
    match v {
        Value::Number(n) => {
            n.as_u64().ok_or_else(|| anyhow!("expected unsigned integer for `{field}`"))
        }
        _ => bail!("expected unsigned integer for `{field}`"),
    }
}

#[inline(never)]
pub fn as_i64(v: Value, field: &str) -> Result<i64> {
    match v {
        Value::Number(n) => n.as_i64().ok_or_else(|| anyhow!("expected integer for `{field}`")),
        _ => bail!("expected integer for `{field}`"),
    }
}

#[inline(never)]
pub fn as_array(v: Value, field: &str) -> Result<Vec<Value>> {
    match v {
        Value::Array(a) => Ok(a),
        _ => bail!("expected array for `{field}`"),
    }
}

/// Serialize a `serde_json::Value` through a single non-generic `Vec<u8>` serializer.
#[inline(never)]
pub fn to_json_vec(value: &Value, pretty: bool) -> serde_json::Result<Vec<u8>> {
    if pretty { serde_json::to_vec_pretty(value) } else { serde_json::to_vec(value) }
}

/// Serialize a `serde_json::Value` to a `String` via the single non-generic `Vec<u8>` serializer.
#[inline(never)]
pub fn to_json_string(value: &Value, pretty: bool) -> serde_json::Result<String> {
    let bytes = to_json_vec(value, pretty)?;
    // SAFETY: `serde_json::to_vec` / `to_vec_pretty` always emit valid UTF-8.
    Ok(unsafe { String::from_utf8_unchecked(bytes) })
}

/// Write a `serde_json::Value` to any writer without monomorphizing `serde_json::Serializer`.
#[inline(never)]
pub fn write_json(writer: &mut dyn Write, value: &Value, pretty: bool) -> Result<()> {
    let bytes = to_json_vec(value, pretty)?;
    writer.write_all(&bytes)?;
    Ok(())
}

/// Non-generic infallible builder for `serde_json::Value::Object` on cold serialization paths.
#[derive(Default)]
pub struct JsonObj(pub Map<String, Value>);

impl JsonObj {
    pub fn new() -> Self {
        Self(Map::new())
    }

    #[inline(never)]
    pub fn val(&mut self, key: &str, value: Value) {
        self.0.insert(key.to_owned(), value);
    }

    #[inline(never)]
    pub fn opt_val(&mut self, key: &str, value: Option<Value>) {
        if let Some(value) = value {
            self.0.insert(key.to_owned(), value);
        }
    }

    #[inline(never)]
    pub fn opt_val_null(&mut self, key: &str, value: Option<Value>) {
        self.0.insert(key.to_owned(), value.unwrap_or(Value::Null));
    }

    #[inline(never)]
    pub fn str(&mut self, key: &str, value: &str) {
        self.0.insert(key.to_owned(), Value::String(value.to_owned()));
    }

    #[inline(never)]
    pub fn opt_str(&mut self, key: &str, value: Option<&str>) {
        if let Some(value) = value {
            self.0.insert(key.to_owned(), Value::String(value.to_owned()));
        }
    }

    #[inline(never)]
    pub fn opt_str_null(&mut self, key: &str, value: Option<&str>) {
        self.0.insert(
            key.to_owned(),
            match value {
                Some(s) => Value::String(s.to_owned()),
                None => Value::Null,
            },
        );
    }

    #[inline(never)]
    pub fn nonempty_str(&mut self, key: &str, value: &str) {
        if !value.is_empty() {
            self.0.insert(key.to_owned(), Value::String(value.to_owned()));
        }
    }

    #[inline(never)]
    pub fn bool(&mut self, key: &str, value: bool) {
        self.0.insert(key.to_owned(), Value::Bool(value));
    }

    #[inline(never)]
    pub fn opt_bool(&mut self, key: &str, value: Option<bool>) {
        if let Some(value) = value {
            self.0.insert(key.to_owned(), Value::Bool(value));
        }
    }

    #[inline(never)]
    pub fn opt_bool_null(&mut self, key: &str, value: Option<bool>) {
        self.0.insert(key.to_owned(), value.map_or(Value::Null, Value::Bool));
    }

    #[inline(never)]
    pub fn u64(&mut self, key: &str, value: u64) {
        self.0.insert(key.to_owned(), Value::from(value));
    }

    #[inline(never)]
    pub fn opt_u64(&mut self, key: &str, value: Option<u64>) {
        if let Some(value) = value {
            self.0.insert(key.to_owned(), Value::from(value));
        }
    }

    #[inline(never)]
    pub fn usize(&mut self, key: &str, value: usize) {
        self.u64(key, value as u64);
    }

    #[inline(never)]
    pub fn opt_usize(&mut self, key: &str, value: Option<usize>) {
        self.opt_u64(key, value.map(|v| v as u64));
    }

    #[inline(never)]
    pub fn opt_i64(&mut self, key: &str, value: Option<i64>) {
        if let Some(value) = value {
            self.0.insert(key.to_owned(), Value::from(value));
        }
    }

    #[inline(never)]
    pub fn opt_f64(&mut self, key: &str, value: Option<f64>) {
        if let Some(value) = value {
            self.0.insert(key.to_owned(), Value::from(value));
        }
    }

    #[inline(never)]
    pub fn strs(&mut self, key: &str, items: &[String]) {
        self.0.insert(
            key.to_owned(),
            Value::Array(items.iter().map(|s| Value::String(s.clone())).collect()),
        );
    }

    #[inline(never)]
    pub fn nonempty_strs(&mut self, key: &str, items: &[String]) {
        if !items.is_empty() {
            self.strs(key, items);
        }
    }

    #[inline(never)]
    pub fn opt_strs_null(&mut self, key: &str, items: Option<&[String]>) {
        match items {
            Some(items) => self.strs(key, items),
            None => {
                self.0.insert(key.to_owned(), Value::Null);
            }
        }
    }

    #[inline(never)]
    pub fn vals(&mut self, key: &str, items: Vec<Value>) {
        self.0.insert(key.to_owned(), Value::Array(items));
    }

    #[inline(never)]
    pub fn nonempty_vals(&mut self, key: &str, items: Vec<Value>) {
        if !items.is_empty() {
            self.0.insert(key.to_owned(), Value::Array(items));
        }
    }

    #[inline(never)]
    pub fn nonempty_str_map(&mut self, key: &str, map: &BTreeMap<String, String>) {
        if !map.is_empty() {
            let mut out = Map::new();
            for (mk, mv) in map {
                out.insert(mk.clone(), Value::String(mv.clone()));
            }
            self.0.insert(key.to_owned(), Value::Object(out));
        }
    }

    #[inline(never)]
    pub fn nonempty_usize_map(&mut self, key: &str, map: &BTreeMap<String, usize>) {
        if !map.is_empty() {
            let mut out = Map::new();
            for (mk, mv) in map {
                out.insert(mk.clone(), Value::from(*mv as u64));
            }
            self.0.insert(key.to_owned(), Value::Object(out));
        }
    }

    pub fn into_value(self) -> Value {
        Value::Object(self.0)
    }
}

use std::fmt::{self, Write as _};

use anyhow::{Result, anyhow};
use serde::{Deserialize, Deserializer, Serialize, de};

const DELIMITER: char = '|';
const FLATTEN_DEPTH: usize = 2;
const MAX_DEPTH: usize = 256;

/// Encode any serializable value in Kingfisher's 2.x LLM-friendly TOON wire format
/// (pipe-delimited, 2-space indent, safe dotted-key folding up to depth 2).
pub fn encode_llm_friendly<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    let json = serde_json::to_vec(value)?;
    encode_json_bytes(&json)
}

fn encode_json_bytes(json: &[u8]) -> Result<String> {
    let toon_value: ToonValue = serde_json::from_slice(json)?;
    let mut out = String::new();
    match &toon_value {
        ToonValue::Array(arr) => write_array(&mut out, None, arr, 0)?,
        ToonValue::Object(obj) => write_object(&mut out, obj, 0, false)?,
        _ => write_primitive(&mut out, &toon_value)?,
    }
    Ok(out)
}

#[derive(Clone, Debug)]
enum ToonValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
    Array(Vec<ToonValue>),
    Object(Vec<(String, ToonValue)>),
}

impl ToonValue {
    fn is_primitive(&self) -> bool {
        matches!(
            self,
            Self::Null
                | Self::Bool(_)
                | Self::Int(_)
                | Self::Uint(_)
                | Self::Float(_)
                | Self::Str(_)
        )
    }

    fn as_object(&self) -> Option<&[(String, ToonValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }
}

fn object_get<'a>(entries: &'a [(String, ToonValue)], key: &str) -> Option<&'a ToonValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn object_insert(entries: &mut Vec<(String, ToonValue)>, key: String, value: ToonValue) {
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| *k == key) {
        *existing = value;
    } else {
        entries.push((key, value));
    }
}

fn normalize_f64(f: f64) -> ToonValue {
    if f.is_nan() || f.is_infinite() {
        ToonValue::Null
    } else if f == 0.0 && f.is_sign_negative() {
        ToonValue::Uint(0)
    } else {
        ToonValue::Float(f)
    }
}

impl<'de> Deserialize<'de> for ToonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct ToonValueVisitor;

        impl<'de> de::Visitor<'de> for ToonValueVisitor {
            type Value = ToonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> std::result::Result<ToonValue, E> {
                Ok(ToonValue::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<ToonValue, E> {
                Ok(if v == 0 { ToonValue::Uint(0) } else { ToonValue::Int(v) })
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<ToonValue, E> {
                Ok(ToonValue::Uint(v))
            }

            fn visit_f64<E>(self, v: f64) -> std::result::Result<ToonValue, E> {
                Ok(normalize_f64(v))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<ToonValue, E> {
                Ok(ToonValue::Str(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> std::result::Result<ToonValue, E> {
                Ok(ToonValue::Str(v))
            }

            fn visit_none<E>(self) -> std::result::Result<ToonValue, E> {
                Ok(ToonValue::Null)
            }

            fn visit_unit<E>(self) -> std::result::Result<ToonValue, E> {
                Ok(ToonValue::Null)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<ToonValue, A::Error> {
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(elem) = seq.next_element()? {
                    items.push(elem);
                }
                Ok(ToonValue::Array(items))
            }

            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<ToonValue, A::Error> {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((k, v)) = map.next_entry()? {
                    object_insert(&mut entries, k, v);
                }
                Ok(ToonValue::Object(entries))
            }
        }

        deserializer.deserialize_any(ToonValueVisitor)
    }
}

fn check_depth(depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(anyhow!("TOON nesting depth exceeds maximum of {MAX_DEPTH}"));
    }
    Ok(())
}

fn write_indent(out: &mut String, depth: usize) {
    for _ in 0..depth * 2 {
        out.push(' ');
    }
}

fn is_identifier_segment(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_') && chars.all(|c| c.is_alphanumeric() || c == '_')
}

fn is_valid_unquoted_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_')
        && chars.all(|c| c.is_alphanumeric() || c == '_' || c == '.')
}

fn is_numeric_like(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let i = usize::from(bytes[0] == b'-');
    if i >= bytes.len() || !bytes[i].is_ascii_digit() {
        return false;
    }
    if bytes[i] == b'0' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
        return false;
    }
    bytes[i..].iter().all(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
}

fn needs_quoting(s: &str) -> bool {
    if s.is_empty()
        || matches!(s, "null" | "true" | "false")
        || is_numeric_like(s)
        || s.starts_with(char::is_whitespace)
        || s.ends_with(char::is_whitespace)
        || s.starts_with('-')
        || (s.starts_with('0') && s.as_bytes().get(1).is_some_and(u8::is_ascii_digit))
    {
        return true;
    }
    s.chars().any(|ch| {
        matches!(ch, '[' | ']' | '{' | '}' | ':' | '-' | '\\' | '"' | '\n' | '\r' | '\t')
            || ch == DELIMITER
    })
}

fn write_quoted_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(ch),
        }
    }
    out.push('"');
}

fn write_key(out: &mut String, key: &str) {
    if is_valid_unquoted_key(key) {
        out.push_str(key);
    } else {
        write_quoted_string(out, key);
    }
}

fn remove_trailing_zeros(s: &str) -> String {
    let Some((int_part, frac_part)) = s.split_once('.') else {
        return s.to_owned();
    };
    let trimmed = frac_part.trim_end_matches('0');
    if trimmed.is_empty() { int_part.to_owned() } else { format!("{int_part}.{trimmed}") }
}

fn format_f64_canonical(f: f64) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() <= i64::MAX as f64 {
        return format!("{}", f as i64);
    }
    let default_fmt = format!("{f}");
    if default_fmt.contains(['e', 'E']) {
        if !f.is_finite() || f == 0.0 {
            "0".to_owned()
        } else if f.abs() >= 1.0 && f.abs().fract() == 0.0 {
            format!("{}{}", if f < 0.0 { "-" } else { "" }, f.abs().trunc() as i64)
        } else {
            remove_trailing_zeros(&format!("{f:.17}"))
        }
    } else {
        remove_trailing_zeros(&default_fmt)
    }
}

fn write_primitive(out: &mut String, value: &ToonValue) -> Result<()> {
    match value {
        ToonValue::Null => out.push_str("null"),
        ToonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ToonValue::Int(i) => {
            let _ = write!(out, "{i}");
        }
        ToonValue::Uint(u) => {
            let _ = write!(out, "{u}");
        }
        ToonValue::Float(f) => out.push_str(&format_f64_canonical(*f)),
        ToonValue::Str(s) => {
            if needs_quoting(s) {
                write_quoted_string(out, s);
            } else {
                out.push_str(s);
            }
        }
        _ => return Err(anyhow!("expected primitive TOON value")),
    }
    Ok(())
}

fn analyze_foldable_chain<'a>(
    key: &str,
    value: &'a ToonValue,
    sibling_keys: &[&str],
) -> Option<(String, &'a ToonValue)> {
    if !is_identifier_segment(key) {
        return None;
    }
    let mut segments = vec![key];
    let mut current = value;
    while let Some([(next_key, next_val)]) = current.as_object() {
        if segments.len() >= FLATTEN_DEPTH || !is_identifier_segment(next_key) {
            break;
        }
        segments.push(next_key.as_str());
        current = next_val;
    }
    if segments.len() < 2 {
        return None;
    }
    let folded_key = segments.join(".");
    if sibling_keys.contains(&folded_key.as_str()) {
        return None;
    }
    Some((folded_key, current))
}

fn write_object(
    out: &mut String,
    entries: &[(String, ToonValue)],
    depth: usize,
    disable_folding: bool,
) -> Result<()> {
    check_depth(depth)?;
    let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();

    for (idx, (key, value)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let has_conflicting_sibling = keys.iter().any(|&k| {
            (k.len() > key.len() && k.starts_with(key.as_str()) && k.as_bytes()[key.len()] == b'.')
                || (k.contains('.') && k == key.as_str())
        });

        let folded = if !disable_folding && !has_conflicting_sibling {
            analyze_foldable_chain(key, value, &keys)
        } else {
            None
        };

        let (key, value) = match &folded {
            Some((folded_key, leaf)) => (folded_key, *leaf),
            None => (key, value),
        };
        match value {
            ToonValue::Array(arr) => write_array(out, Some(key), arr, depth)?,
            ToonValue::Object(nested) => {
                write_indent(out, depth);
                write_key(out, key);
                out.push(':');
                if !nested.is_empty() {
                    out.push('\n');
                    write_object(
                        out,
                        nested,
                        depth + 1,
                        disable_folding || has_conflicting_sibling || folded.is_some(),
                    )?;
                }
            }
            _ => {
                write_indent(out, depth);
                write_key(out, key);
                out.push_str(": ");
                write_primitive(out, value)?;
            }
        }
    }
    Ok(())
}

fn write_array_header(
    out: &mut String,
    key: Option<&str>,
    len: usize,
    fields: Option<&[&str]>,
    depth: usize,
) {
    if let Some(k) = key {
        write_indent(out, depth);
        write_key(out, k);
    }
    let _ = write!(out, "[{len}{DELIMITER}]");
    if let Some(fields) = fields {
        out.push('{');
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push(DELIMITER);
            }
            write_key(out, field);
        }
        out.push('}');
    }
    out.push(':');
}

fn tabular_keys(arr: &[ToonValue]) -> Option<Vec<&str>> {
    let first = arr.first()?.as_object()?;
    if !first.iter().all(|(_, v)| v.is_primitive()) {
        return None;
    }
    let keys: Vec<&str> = first.iter().map(|(k, _)| k.as_str()).collect();
    for item in &arr[1..] {
        let obj = item.as_object()?;
        if obj.len() != keys.len()
            || !keys.iter().all(|&k| object_get(obj, k).is_some())
            || !obj.iter().all(|(_, v)| v.is_primitive())
        {
            return None;
        }
    }
    Some(keys)
}

fn write_tabular_rows(
    out: &mut String,
    arr: &[ToonValue],
    keys: &[&str],
    row_depth: usize,
) -> Result<()> {
    for (row_idx, item) in arr.iter().enumerate() {
        if let Some(obj) = item.as_object() {
            write_indent(out, row_depth);
            for (col_idx, &key) in keys.iter().enumerate() {
                if col_idx > 0 {
                    out.push(DELIMITER);
                }
                if let Some(val) = object_get(obj, key) {
                    write_primitive(out, val)?;
                } else {
                    out.push_str("null");
                }
            }
            if row_idx + 1 < arr.len() {
                out.push('\n');
            }
        }
    }
    Ok(())
}

fn write_array(out: &mut String, key: Option<&str>, arr: &[ToonValue], depth: usize) -> Result<()> {
    check_depth(depth)?;
    if arr.is_empty() {
        write_array_header(out, key, 0, None, depth);
        return Ok(());
    }
    if let Some(keys) = tabular_keys(arr) {
        write_array_header(out, key, arr.len(), Some(&keys), depth);
        out.push('\n');
        write_tabular_rows(out, arr, &keys, depth + 1)?;
    } else if arr.iter().all(ToonValue::is_primitive) {
        write_array_header(out, key, arr.len(), None, depth);
        out.push(' ');
        for (i, item) in arr.iter().enumerate() {
            if i > 0 {
                out.push(DELIMITER);
            }
            write_primitive(out, item)?;
        }
    } else {
        write_array_header(out, key, arr.len(), None, depth);
        out.push('\n');
        for (i, item) in arr.iter().enumerate() {
            write_indent(out, depth + 1);
            out.push('-');
            match item {
                ToonValue::Array(inner) => {
                    out.push(' ');
                    write_array(out, None, inner, depth + 1)?;
                }
                ToonValue::Object(obj) => {
                    if let Some((first_key, first_val)) = obj.first() {
                        out.push(' ');
                        match first_val {
                            ToonValue::Array(inner) => {
                                write_key(out, first_key);
                                if let Some(keys) = tabular_keys(inner) {
                                    write_array_header(out, None, inner.len(), Some(&keys), 0);
                                    out.push('\n');
                                    write_tabular_rows(out, inner, &keys, depth + 3)?;
                                } else {
                                    write_array(out, None, inner, depth + 2)?;
                                }
                            }
                            ToonValue::Object(nested) => {
                                write_key(out, first_key);
                                out.push(':');
                                if !nested.is_empty() {
                                    out.push('\n');
                                    write_object(out, nested, depth + 3, false)?;
                                }
                            }
                            _ => {
                                write_key(out, first_key);
                                out.push_str(": ");
                                write_primitive(out, first_val)?;
                            }
                        }
                        for (field_key, field_val) in &obj[1..] {
                            out.push('\n');
                            write_indent(out, depth + 2);
                            match field_val {
                                ToonValue::Array(inner) => {
                                    write_key(out, field_key);
                                    write_array(out, None, inner, depth + 2)?;
                                }
                                ToonValue::Object(nested) => {
                                    write_key(out, field_key);
                                    out.push(':');
                                    if !nested.is_empty() {
                                        out.push('\n');
                                        write_object(out, nested, depth + 3, false)?;
                                    }
                                }
                                _ => {
                                    write_key(out, field_key);
                                    out.push_str(": ");
                                    write_primitive(out, field_val)?;
                                }
                            }
                        }
                    }
                }
                _ => {
                    out.push(' ');
                    write_primitive(out, item)?;
                }
            }
            if i + 1 < arr.len() {
                out.push('\n');
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use toon_format::{Delimiter, EncodeOptions, Indent};

    use super::*;

    fn reference_encode<T: Serialize>(value: &T) -> String {
        let opts = EncodeOptions::new()
            .with_delimiter(Delimiter::Pipe)
            .with_indent(Indent::Spaces(2))
            .with_key_folding(toon_format::types::KeyFoldingMode::Safe)
            .with_flatten_depth(2);
        toon_format::encode(value, &opts).unwrap()
    }

    fn assert_encoding<T: Serialize>(value: &T, expected: &str) {
        let encoded = encode_llm_friendly(value).unwrap();
        assert_eq!(encoded, expected);
        assert_eq!(encoded, reference_encode(value));
        let decoded: Value = toon_format::decode_default(&encoded).unwrap();
        assert_eq!(decoded, serde_json::to_value(value).unwrap());
    }

    #[test]
    fn nested_maps_preserve_legacy_safe_folding_and_depth() {
        let value = json!({"report": {"metadata": {"source": {"name": "fixture"}}}});
        let encoded = encode_llm_friendly(&value).unwrap();
        assert_eq!(encoded, "report.metadata:\n  source:\n    name: fixture");
        let options = toon_format::DecodeOptions::new()
            .with_expand_paths(toon_format::types::PathExpansionMode::Safe);
        assert_eq!(toon_format::decode::<Value>(&encoded, &options).unwrap(), value);
    }

    #[test]
    fn nested_folded_array_rows_stay_under_their_header() {
        let value = json!({"metadata": {"a": 1, "data": {"items": [{"k": 1}, {"k": 2}]}}});
        let encoded = encode_llm_friendly(&value).unwrap();
        assert!(encoded.contains("\n  data.items[2|]{k}:\n    1\n    2"), "{encoded}");
        let options = toon_format::DecodeOptions::new()
            .with_expand_paths(toon_format::types::PathExpansionMode::Safe);
        assert_eq!(toon_format::decode::<Value>(&encoded, &options).unwrap(), value);
    }

    #[test]
    fn literal_dotted_keys_do_not_expand_or_collide_with_nested_keys() {
        assert_encoding(&json!({"source.name": "fixture"}), "source.name: fixture");
        assert_encoding(
            &json!({
                "source": {"name": {"value": "nested"}},
                "source.name.value": "literal"
            }),
            "source:\n  name:\n    value: nested\nsource.name.value: literal",
        );
    }

    #[test]
    fn empty_arrays_preserve_legacy_length_headers() {
        assert_encoding(&json!({"values": []}), "values[0|]:");
        assert_encoding(&json!([]), "[0|]:");
    }

    #[test]
    fn primitive_and_tabular_arrays_keep_pipe_delimiters_and_two_space_indent() {
        assert_encoding(
            &json!({"report": {
                "values": [1, 2, 3],
                "rows": [{"name": "one", "active": true}, {"name": "two", "active": false}]
            }}),
            "report:\n  values[3|]: 1|2|3\n  rows[2|]{name|active}:\n    one|true\n    two|false",
        );
    }

    #[test]
    fn uniform_nested_rows_preserve_legacy_list_layout() {
        assert_encoding(
            &json!([
                {"name": "one", "metadata": {"kind": "demo"}},
                {"name": "two", "metadata": {"kind": "test"}}
            ]),
            "[2|]:\n  - name: one\n    metadata:\n      kind: demo\n  - name: two\n    metadata:\n      kind: test",
        );
    }

    #[test]
    fn uniform_object_maps_preserve_legacy_folded_keys() {
        let value = json!({"alice": {"role": "reader"}, "bob": {"role": "writer"}});
        let encoded = encode_llm_friendly(&value).unwrap();
        assert_eq!(encoded, "alice.role: reader\nbob.role: writer");
        let options = toon_format::DecodeOptions::new()
            .with_expand_paths(toon_format::types::PathExpansionMode::Safe);
        assert_eq!(toon_format::decode::<Value>(&encoded, &options).unwrap(), value);
    }

    #[test]
    fn pipe_delimiters_and_special_strings_round_trip_without_changing_values() {
        assert_encoding(
            &json!({"values": ["a|b", "a,b", "true", "line\nnext", " a ", ""]}),
            "values[6|]: \"a|b\"|a,b|\"true\"|\"line\\nnext\"|\" a \"|\"\"",
        );
    }

    #[test]
    fn serde_objects_keep_field_names_values_and_order() {
        #[derive(Serialize)]
        struct Profile {
            name: &'static str,
            active: bool,
        }
        #[derive(Serialize)]
        struct Record {
            id: u32,
            profile: Profile,
            tags: Vec<&'static str>,
        }

        assert_encoding(
            &Record {
                id: 7,
                profile: Profile { name: "fixture", active: true },
                tags: vec!["api", "test"],
            },
            "id: 7\nprofile:\n  name: fixture\n  active: true\ntags[2|]: api|test",
        );
    }

    #[test]
    fn matches_reference_toon_encoder_on_edge_cases() {
        #[derive(Serialize)]
        struct Row {
            k: &'static str,
            v: f64,
        }
        #[derive(Serialize)]
        struct EdgeCase {
            empty_obj: serde_json::Map<String, Value>,
            neg_zero: f64,
            whole_float: f64,
            tiny_float: f64,
            nan_val: f64,
            inf_val: f64,
            list_with_tabular_first: Vec<Value>,
            weird_strings: Vec<&'static str>,
            matrix: Vec<Vec<u32>>,
        }
        let sample = EdgeCase {
            empty_obj: serde_json::Map::new(),
            neg_zero: -0.0,
            whole_float: 42.0,
            tiny_float: 1.5e-8,
            nan_val: f64::NAN,
            inf_val: f64::INFINITY,
            list_with_tabular_first: vec![
                json!({
                    "rows": [{"a": 1, "b": "x"}, {"a": 2, "b": "y"}],
                    "tail": "ok"
                }),
                json!({}),
                json!({"nested": {"only": [10, 20]}}),
            ],
            weird_strings: vec![
                "",
                "null",
                "true",
                "false",
                "0",
                "01",
                "-5",
                "3.14",
                "1e5",
                "-dash",
                "a:b",
                "[arr]",
                "{obj}",
                "a\"b\\c",
                "tab\there",
                "cr\rhere",
                "ok_plain",
            ],
            matrix: vec![vec![1, 2], vec![], vec![3]],
        };
        assert_eq!(encode_llm_friendly(&sample).unwrap(), reference_encode(&sample));

        let rows = vec![Row { k: "a", v: 1.25 }, Row { k: "b", v: -0.0 }];
        assert_eq!(encode_llm_friendly(&rows).unwrap(), reference_encode(&rows));
    }
}

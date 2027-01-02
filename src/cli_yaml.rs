//! Compatibility for CLI YAML files with unquoted string fields.
use std::fmt::Write as _;

use anyhow::Result;

/// Emit a [`serde_json::Value`] as standard block YAML without pulling in libyaml's emitter.
pub(crate) fn to_yaml_string(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_yaml_value(&mut out, value, 0, true);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn needs_yaml_quotes(s: &str) -> bool {
    if s.is_empty() || s == "..." {
        return true;
    }
    let bytes = s.as_bytes();
    if s.starts_with(char::is_whitespace) || s.ends_with(char::is_whitespace) {
        return true;
    }
    if matches!(
        bytes[0],
        b'-' | b'?'
            | b':'
            | b','
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'#'
            | b'&'
            | b'*'
            | b'!'
            | b'|'
            | b'>'
            | b'\''
            | b'"'
            | b'%'
            | b'@'
            | b'`'
    ) {
        return true;
    }
    if bytes[bytes.len() - 1] == b':' {
        return true;
    }
    if s.contains(": ") || s.contains(" #") || s.contains('\t') {
        return true;
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return true;
    }
    if matches!(
        s.to_ascii_lowercase().as_str(),
        "null"
            | "~"
            | "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | "y"
            | "n"
            | ".nan"
            | ".inf"
            | "+.inf"
            | "-.inf"
    ) {
        return true;
    }
    if s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok()
        || s.starts_with("0x")
        || s.starts_with("0X")
        || s.starts_with("0o")
        || s.starts_with("0O")
        || s.starts_with("0b")
        || s.starts_with("0B")
    {
        return true;
    }
    false
}

fn write_yaml_string(out: &mut String, s: &str) {
    if !needs_yaml_quotes(s) {
        out.push_str(s);
        return;
    }
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_yaml_value(
    out: &mut String,
    value: &serde_json::Value,
    indent: usize,
    first_indent: bool,
) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        serde_json::Value::String(s) => write_yaml_string(out, s),
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                if idx > 0 || first_indent {
                    write_indent(out, indent);
                }
                match item {
                    serde_json::Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        write_yaml_map(out, map, indent + 2, false);
                    }
                    serde_json::Value::Array(nested) if !nested.is_empty() => {
                        out.push_str("-\n");
                        write_yaml_value(out, item, indent + 2, true);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value(out, item, indent + 2, false);
                    }
                }
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            write_yaml_map(out, map, indent, first_indent);
        }
    }
}

fn write_yaml_map(
    out: &mut String,
    map: &serde_json::Map<String, serde_json::Value>,
    indent: usize,
    first_indent: bool,
) {
    for (idx, (key, val)) in map.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if idx > 0 || first_indent {
            write_indent(out, indent);
        }
        write_yaml_string(out, key);
        match val {
            serde_json::Value::Object(nested) if !nested.is_empty() => {
                out.push_str(":\n");
                write_yaml_map(out, nested, indent + 2, true);
            }
            serde_json::Value::Array(items) if !items.is_empty() => {
                out.push_str(":\n");
                write_yaml_value(out, val, indent + 2, true);
            }
            _ => {
                out.push_str(": ");
                write_yaml_value(out, val, indent + 2, false);
            }
        }
    }
}

pub(crate) fn parse_with<T>(input: &[u8], f: impl Fn(&[u8]) -> Result<T>) -> Result<T> {
    let json = kingfisher_rules::yaml_slice_to_json_vec(input)?;
    match f(&json) {
        Ok(value) => Ok(value),
        Err(error) => {
            // A generic YAML Value has already interpreted bare IDs, fingerprints and
            // patterns as numbers or booleans, and represents empty sections/lists as
            // JSON null. Ask the shared YAML reader for the original strings and empty
            // collections only on failure, keeping type checking on the JSON schema.
            if let Ok(cli_json) = kingfisher_rules::yaml_slice_to_cli_json_vec(input) {
                return f(&cli_json);
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::to_yaml_string;

    #[test]
    fn to_yaml_string_roundtrips_via_yaml_serde() {
        let cases = [
            json!({}),
            json!([]),
            json!({
                "version": 2,
                "scan": {
                    "confidence": "medium",
                    "no_validate": true,
                    "max_size": 256,
                    "ratio": 0.75,
                    "empty_map": {},
                    "empty_list": [],
                    "nullable": null
                },
                "repositories": [
                    {
                        "id": "0x1234567890123456",
                        "numeric_id": "42",
                        "findings": [
                            {
                                "fingerprint": "1234567890123456",
                                "path": "dir/file: name #1.txt",
                                "note": "line1\nline2\t\"quoted\"\\slash",
                                "reserved": ["true", "false", "null", "yes", "no", "~", "", " lead", "trail ", "---", "..."]
                            }
                        ]
                    }
                ],
                "matrix": [["a", "b"], ["c"]]
            }),
        ];
        for expected in cases {
            let emitted = to_yaml_string(&expected);
            let parsed: Value = yaml_serde::from_str(&emitted)
                .unwrap_or_else(|e| panic!("failed to parse emitted YAML:\n{emitted}\nerr: {e}"));
            assert_eq!(parsed, expected, "mismatch for YAML:\n{emitted}");
        }
    }
}

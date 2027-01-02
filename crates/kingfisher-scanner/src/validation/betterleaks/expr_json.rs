use std::fmt::Write;

use anyhow::{Result, ensure};
use serde_json::{Value as JsonValue, value::RawValue};

use super::{ObjectMap, Value};

/// Go decodes numbers in an untyped JSON value as float64, including integral tokens.
pub(super) fn decode(input: &str, upstream: bool) -> Result<Value> {
    if !upstream {
        return Ok(Value::from_json(serde_json::from_slice(input.as_bytes())?));
    }
    match decode_upstream(input) {
        Err(error) => match replace_unpaired_surrogates(input) {
            Some(repaired) => decode_upstream(&repaired),
            None => Err(error),
        },
        decoded => decoded,
    }
}

fn decode_upstream(input: &str) -> Result<Value> {
    from_untyped_json(serde_json::from_slice::<&RawValue>(input.as_bytes())?, 0)
}

// Go decodes unpaired surrogate escapes as U+FFFD. Try this repair only when the
// normal parser rejects the input and leave valid pairs and literal escapes alone.
fn replace_unpaired_surrogates(input: &str) -> Option<String> {
    fn code_unit(escape: &[u8]) -> Option<u16> {
        escape
            .strip_prefix(b"\\u")?
            .get(..4)?
            .iter()
            .try_fold(0, |unit, byte| Some(unit * 16 + char::from(*byte).to_digit(16)? as u16))
    }

    let bytes = input.as_bytes();
    let mut output = String::new();
    let mut copied = 0;
    let mut index = 0;
    let mut quoted = false;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => quoted = !quoted,
            b'\\' if quoted => match code_unit(&bytes[index..]) {
                Some(0xd800..=0xdbff)
                    if matches!(code_unit(&bytes[index + 6..]), Some(0xdc00..=0xdfff)) =>
                {
                    index += 12;
                    continue;
                }
                Some(0xd800..=0xdfff) => {
                    output.push_str(&input[copied..index]);
                    output.push_str("\\ufffd");
                    copied = index + 6;
                    index = copied;
                    continue;
                }
                _ => index += 1,
            },
            _ => {}
        }
        index += 1;
    }
    (copied > 0).then(|| {
        output.push_str(&input[copied..]);
        output
    })
}

fn from_untyped_json(value: &RawValue, depth: usize) -> Result<Value> {
    // Keep the normal serde_json nesting bound while borrowing the raw number
    // tokens so rounding is independent of the legacy decoder.
    ensure!(depth < 128, "JSON nesting limit exceeded");
    let value = value.get();
    Ok(match value.as_bytes().first() {
        Some(b'-' | b'0'..=b'9') => {
            let number = value.parse::<f64>()?;
            ensure!(number.is_finite(), "Invalid JSON number");
            Value::Float(number)
        }
        Some(b'[') => Value::Array(
            serde_json::from_slice::<Vec<&RawValue>>(value.as_bytes())?
                .into_iter()
                .map(|value| from_untyped_json(value, depth + 1))
                .collect::<Result<Vec<_>>>()?,
        ),
        Some(b'{') => {
            struct UntypedObjectVisitor(usize);

            impl<'de> serde::de::Visitor<'de> for UntypedObjectVisitor {
                type Value = ObjectMap;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a JSON object")
                }

                fn visit_map<A>(self, mut access: A) -> std::result::Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut entries = Vec::with_capacity(access.size_hint().unwrap_or(0));
                    while let Some((key, raw)) = access.next_entry::<String, &RawValue>()? {
                        let parsed =
                            from_untyped_json(raw, self.0).map_err(serde::de::Error::custom)?;
                        entries.push((key, parsed));
                    }
                    Ok(ObjectMap::from_entries(entries))
                }
            }

            let mut de = serde_json::Deserializer::from_slice(value.as_bytes());
            let map =
                serde::Deserializer::deserialize_map(&mut de, UntypedObjectVisitor(depth + 1))?;
            de.end()?;
            Value::Object(map)
        }
        _ => Value::from_json(serde_json::from_slice(value.as_bytes())?),
    })
}

pub(super) fn encode(value: &Value, upstream: bool) -> Result<String> {
    if !upstream {
        return Ok(serde_json::to_string(&value.to_json())?);
    }
    let mut output = String::new();
    write_value(&mut output, value, 0)?;
    Ok(output)
}

fn write_value(output: &mut String, value: &Value, depth: usize) -> Result<()> {
    match value {
        Value::Float(value) => write_float(output, *value)?,
        Value::String(value) => write_string(output, value)?,
        Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                line(output, index, depth + 1);
                write_value(output, value, depth + 1)?;
            }
            if !values.is_empty() {
                line(output, 0, depth);
            }
            output.push(']');
        }
        Value::Object(values) => {
            output.push('{');
            for (index, (key, value)) in values.iter().enumerate() {
                line(output, index, depth + 1);
                write_string(output, key)?;
                output.push_str(": ");
                write_value(output, value, depth + 1)?;
            }
            if !values.is_empty() {
                line(output, 0, depth);
            }
            output.push('}');
        }
        value => match value.to_json() {
            JsonValue::String(value) => write_string(output, &value)?,
            value => output.push_str(&serde_json::to_string(&value)?),
        },
    }
    Ok(())
}

fn line(output: &mut String, index: usize, depth: usize) {
    if index > 0 {
        output.push(',');
    }
    output.push('\n');
    output.extend(std::iter::repeat_n(' ', depth * 2));
}

fn write_string(output: &mut String, value: &str) -> Result<()> {
    for character in serde_json::to_string(value)?.chars() {
        match character {
            '&' => output.push_str("\\u0026"),
            '<' => output.push_str("\\u003c"),
            '>' => output.push_str("\\u003e"),
            '\u{2028}' => output.push_str("\\u2028"),
            '\u{2029}' => output.push_str("\\u2029"),
            _ => output.push(character),
        }
    }
    Ok(())
}

fn write_float(output: &mut String, value: f64) -> Result<()> {
    ensure!(value.is_finite(), "JSON cannot encode non-finite numbers");
    if value.is_sign_negative() {
        output.push('-');
    }
    if value == 0.0 {
        output.push('0');
        return Ok(());
    }

    let absolute = value.abs();
    // Both formats use the shortest round-trip mantissa. Go chooses fixed notation
    // over a different exponent range than serde_json and omits its trailing .0.
    let shortest = serde_json::to_string(&absolute)?;
    let (mantissa, exponent) = match shortest.split_once('e') {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i32>()?),
        None => (shortest.as_str(), 0),
    };
    let point = mantissa.find('.').unwrap_or(mantissa.len()) as i32 + exponent;
    let digits = mantissa.replace('.', "");
    let significant = digits.trim_start_matches('0');
    let point = point - (digits.len() - significant.len()) as i32;
    let significant = significant.trim_end_matches('0');

    if !(1e-6..1e21).contains(&absolute) {
        output.push_str(&significant[..1]);
        if significant.len() > 1 {
            output.push('.');
            output.push_str(&significant[1..]);
        }
        write!(output, "e{:+}", point - 1)?;
    } else if point <= 0 {
        output.push_str("0.");
        output.extend(std::iter::repeat_n('0', (-point) as usize));
        output.push_str(significant);
    } else {
        let point = point as usize;
        if point >= significant.len() {
            output.push_str(significant);
            output.extend(std::iter::repeat_n('0', point - significant.len()));
        } else {
            output.push_str(&significant[..point]);
            output.push('.');
            output.push_str(&significant[point..]);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_json_matches_go_numbers_order_and_escaping() {
        let input = "{\"values\":[-0,0.000001,0.0000001,1e20,1e21,1.5],\"html\":\"<>&\\u2028\\u2029\",\"empty\":[]}";
        let value = decode(input, true).unwrap();
        assert_eq!(
            encode(&value, true).unwrap(),
            "{\n  \"empty\": [],\n  \"html\": \"\\u003c\\u003e\\u0026\\u2028\\u2029\",\n  \"values\": [\n    -0,\n    0.000001,\n    1e-7,\n    100000000000000000000,\n    1e+21,\n    1.5\n  ]\n}"
        );
        assert_eq!(decode("2", true).unwrap(), Value::Float(2.0));
        assert_eq!(decode("2", false).unwrap(), Value::Integer(2));
        assert_eq!(decode("1.2345678901234567", true).unwrap(), Value::Float(1.2345678901234567));
        assert!(decode("1e400", true).is_err());
        assert_eq!(
            encode(&decode(r#"{"key":"<>&"}"#, false).unwrap(), false).unwrap(),
            r#"{"key":"<>&"}"#
        );
    }

    #[test]
    fn upstream_json_replaces_only_unpaired_surrogates() {
        let encoded = r#"["\ud800x","\udfff","\ud83d\ude00","\\ud800"]"#;
        assert_eq!(
            decode(encoded, true).unwrap().to_json(),
            serde_json::json!(["�x", "�", "😀", r"\ud800"])
        );
        assert!(decode(encoded, false).is_err());
        assert!(decode(r#"["\ud800",]"#, true).is_err());
    }

    #[test]
    fn upstream_json_keeps_last_duplicate_key_and_handles_reverse_sorted_objects() {
        let dup = decode(r#"{"b":1,"a":2,"b":3,"a":4,"c":5}"#, true).unwrap();
        assert_eq!(encode(&dup, true).unwrap(), "{\n  \"a\": 4,\n  \"b\": 3,\n  \"c\": 5\n}");

        let mut payload = String::from("{");
        for idx in (0..20_000).rev() {
            if idx != 19_999 {
                payload.push(',');
            }
            write!(&mut payload, "\"k{idx:05}\":{idx}").unwrap();
        }
        payload.push('}');

        let decoded = decode(&payload, true).unwrap();
        let Value::Object(map) = decoded else {
            panic!("expected decoded JSON object");
        };
        assert_eq!(map.len(), 20_000);
        assert_eq!(map.get("k00000"), Some(&Value::Float(0.0)));
        assert_eq!(map.get("k19999"), Some(&Value::Float(19_999.0)));
    }
}

//! Compact pure-Rust TOML 1.0 parser targeting `serde_json::Value`.
//!
//! Used to load Betterleaks `.toml` rule files without pulling in `toml` + `winnow`.

use std::collections::HashMap;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Number, Value};

const MAX_DEPTH: usize = 128;

pub(crate) fn parse(input: &str) -> Result<Value> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut parser = Parser { src: input.as_bytes(), pos: 0, depth: 0 };
    parser.parse_document()
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TableKind {
    Implicit,
    Explicit,
    Dotted,
    Inline,
}

struct TableNode {
    entries: HashMap<String, Node>,
    kind: TableKind,
}

impl TableNode {
    fn new(kind: TableKind) -> Self {
        Self { entries: HashMap::new(), kind }
    }
}

enum Node {
    Table(TableNode),
    Array { items: Vec<Node>, is_aot: bool },
    Scalar(Value),
}

impl Node {
    fn into_value(self) -> Value {
        match self {
            Node::Table(t) => {
                let mut map = Map::new();
                for (k, v) in t.entries {
                    map.insert(k, v.into_value());
                }
                Value::Object(map)
            }
            Node::Array { items, .. } => {
                Value::Array(items.into_iter().map(Node::into_value).collect())
            }
            Node::Scalar(v) => v,
        }
    }
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.src.get(self.pos + offset).copied()
    }

    fn starts_with(&self, pat: &[u8]) -> bool {
        self.src[self.pos..].starts_with(pat)
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn err(&self, msg: &str) -> anyhow::Error {
        let prefix = &self.src[..self.pos];
        let line = prefix.iter().filter(|&&b| b == b'\n').count() + 1;
        let col = prefix.iter().rev().take_while(|&&b| b != b'\n').count() + 1;
        anyhow!("TOML parse error at {line}:{col}: {msg}")
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some(b'#') {
            while let Some(b) = self.peek() {
                if b == b'\n' || b == b'\r' {
                    break;
                }
                self.pos += 1;
            }
        }
    }

    fn skip_ws_and_newlines(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\n' | b'\r') => self.pos += 1,
                Some(b'#') => self.skip_comment(),
                _ => break,
            }
        }
    }

    fn expect_line_end(&mut self) -> Result<()> {
        self.skip_ws();
        self.skip_comment();
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.pos += 1;
                Ok(())
            }
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
                Ok(())
            }
            Some(b) => Err(self.err(&format!("unexpected byte '{}' at end of line", b as char))),
        }
    }

    fn parse_document(&mut self) -> Result<Value> {
        let mut root = TableNode::new(TableKind::Explicit);
        let mut current_path: Vec<String> = Vec::new();
        loop {
            self.skip_ws_and_newlines();
            let Some(b) = self.peek() else {
                break;
            };
            if b == b'[' {
                let is_array = self.peek_at(1) == Some(b'[');
                self.pos += if is_array { 2 } else { 1 };
                let path = self.parse_key_path()?;
                self.skip_ws();
                if is_array {
                    if !self.starts_with(b"]]") {
                        return Err(self.err("expected ']]'"));
                    }
                    self.pos += 2;
                    ensure_array_table(&mut root, &path)
                        .with_context(|| self.err("invalid array of tables"))?;
                } else {
                    if self.bump() != Some(b']') {
                        return Err(self.err("expected ']'"));
                    }
                    ensure_table(&mut root, &path)
                        .with_context(|| self.err("invalid table header"))?;
                }
                self.expect_line_end()?;
                current_path = path;
            } else {
                let key = self.parse_key_path()?;
                self.skip_ws();
                if self.bump() != Some(b'=') {
                    return Err(self.err("expected '=' after key"));
                }
                self.skip_ws();
                let val = self.parse_value()?;
                self.expect_line_end()?;
                let table = resolve_current_table(&mut root, &current_path)
                    .with_context(|| self.err("invalid table context"))?;
                insert_dotted(table, &key, val)
                    .with_context(|| self.err("duplicate or conflicting key"))?;
            }
        }
        Ok(Node::Table(root).into_value())
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>> {
        let mut parts = Vec::new();
        loop {
            self.skip_ws();
            parts.push(self.parse_simple_key()?);
            if parts.len() > MAX_DEPTH {
                return Err(self.err("key nesting exceeds maximum depth"));
            }
            self.skip_ws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if parts.is_empty() {
            return Err(self.err("empty key"));
        }
        Ok(parts)
    }

    fn parse_simple_key(&mut self) -> Result<String> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(false),
            Some(b'\'') => self.parse_literal_string(false),
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(self.err("expected key"));
                }
                Ok(std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| self.err("invalid UTF-8 in key"))?
                    .to_owned())
            }
            None => Err(self.err("unexpected EOF while parsing key")),
        }
    }

    fn parse_value(&mut self) -> Result<Node> {
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected EOF while parsing value"));
        };
        match b {
            b'"' => {
                if self.starts_with(b"\"\"\"") {
                    Ok(Node::Scalar(Value::String(self.parse_basic_string(true)?)))
                } else {
                    Ok(Node::Scalar(Value::String(self.parse_basic_string(false)?)))
                }
            }
            b'\'' => {
                if self.starts_with(b"'''") {
                    Ok(Node::Scalar(Value::String(self.parse_literal_string(true)?)))
                } else {
                    Ok(Node::Scalar(Value::String(self.parse_literal_string(false)?)))
                }
            }
            b'[' => self.parse_array(),
            b'{' => self.parse_inline_table(),
            _ => Ok(Node::Scalar(self.parse_scalar()?)),
        }
    }

    fn parse_basic_string(&mut self, multiline: bool) -> Result<String> {
        if multiline {
            self.pos += 3;
            if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
                self.pos += 2;
            } else if self.peek() == Some(b'\n') {
                self.pos += 1;
            }
        } else {
            self.pos += 1;
        }
        let mut out = String::new();
        loop {
            let Some(b) = self.peek() else {
                return Err(self.err("unterminated basic string"));
            };
            if multiline && self.starts_with(b"\"\"\"") {
                let mut quotes = 0;
                while self.peek_at(quotes) == Some(b'"') {
                    quotes += 1;
                }
                if quotes > 5 {
                    return Err(self.err("too many consecutive quotes in multiline basic string"));
                }
                for _ in 0..(quotes - 3) {
                    out.push('"');
                }
                self.pos += quotes;
                return Ok(out);
            }
            if !multiline && b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if !multiline && (b == b'\n' || b == b'\r') {
                return Err(self.err("newline inside single-line basic string"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.bump().ok_or_else(|| self.err("unterminated escape sequence"))?;
                match esc {
                    b'b' => out.push('\u{0008}'),
                    b't' => out.push('\t'),
                    b'n' => out.push('\n'),
                    b'f' => out.push('\u{000C}'),
                    b'r' => out.push('\r'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'u' => out.push(self.parse_unicode_escape(4)?),
                    b'U' => out.push(self.parse_unicode_escape(8)?),
                    b' ' | b'\t' | b'\n' | b'\r' if multiline => {
                        if esc == b' ' || esc == b'\t' {
                            self.skip_ws();
                            match self.bump() {
                                Some(b'\n') => {}
                                Some(b'\r') if self.peek() == Some(b'\n') => self.pos += 1,
                                Some(b'\r') => {}
                                _ => {
                                    return Err(self
                                        .err("line-ending backslash must be followed by newline"));
                                }
                            }
                        } else if esc == b'\r' && self.peek() == Some(b'\n') {
                            self.pos += 1;
                        }
                        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                            self.pos += 1;
                        }
                    }
                    _ => return Err(self.err("invalid escape sequence")),
                }
            } else {
                let ch = self.next_char()?;
                out.push(ch);
            }
        }
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char> {
        if self.pos + digits > self.src.len() {
            return Err(self.err("truncated unicode escape"));
        }
        let slice = &self.src[self.pos..self.pos + digits];
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return Err(self.err("invalid hex in unicode escape"));
        }
        let hex = std::str::from_utf8(slice).map_err(|_| self.err("invalid unicode escape"))?;
        self.pos += digits;
        let code =
            u32::from_str_radix(hex, 16).map_err(|_| self.err("invalid hex in unicode escape"))?;
        char::from_u32(code).ok_or_else(|| self.err("invalid unicode scalar value"))
    }

    fn parse_literal_string(&mut self, multiline: bool) -> Result<String> {
        if multiline {
            self.pos += 3;
            if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
                self.pos += 2;
            } else if self.peek() == Some(b'\n') {
                self.pos += 1;
            }
        } else {
            self.pos += 1;
        }
        let start = self.pos;
        loop {
            let Some(b) = self.peek() else {
                return Err(self.err("unterminated literal string"));
            };
            if multiline && self.starts_with(b"'''") {
                let mut quotes = 0;
                while self.peek_at(quotes) == Some(b'\'') {
                    quotes += 1;
                }
                if quotes > 5 {
                    return Err(self.err("too many consecutive quotes in multiline literal string"));
                }
                let end = self.pos + (quotes - 3);
                let s = std::str::from_utf8(&self.src[start..end])
                    .map_err(|_| self.err("invalid UTF-8 in literal string"))?
                    .to_owned();
                self.pos += quotes;
                return Ok(s);
            }
            if !multiline && b == b'\'' {
                let s = std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| self.err("invalid UTF-8 in literal string"))?
                    .to_owned();
                self.pos += 1;
                return Ok(s);
            }
            if !multiline && (b == b'\n' || b == b'\r') {
                return Err(self.err("newline inside single-line literal string"));
            }
            self.pos += 1;
        }
    }

    fn next_char(&mut self) -> Result<char> {
        let Some(&first) = self.src.get(self.pos) else {
            return Err(self.err("unexpected EOF"));
        };
        if first < 0x80 {
            self.pos += 1;
            return Ok(first as char);
        }
        let width = match first {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return Err(self.err("invalid UTF-8 in string")),
        };
        let end = self.pos + width;
        if end > self.src.len() {
            return Err(self.err("invalid UTF-8 in string"));
        }
        let s = std::str::from_utf8(&self.src[self.pos..end])
            .map_err(|_| self.err("invalid UTF-8 in string"))?;
        let ch = s.chars().next().ok_or_else(|| self.err("unexpected EOF"))?;
        self.pos = end;
        Ok(ch)
    }

    fn parse_array(&mut self) -> Result<Node> {
        if self.depth >= MAX_DEPTH {
            return Err(self.err("nesting exceeds maximum depth"));
        }
        self.depth += 1;
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_newlines();
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(Node::Array { items, is_aot: false });
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_newlines();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Node::Array { items, is_aot: false });
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<Node> {
        if self.depth >= MAX_DEPTH {
            return Err(self.err("nesting exceeds maximum depth"));
        }
        self.depth += 1;
        self.pos += 1; // '{'
        let mut table = TableNode::new(TableKind::Inline);
        loop {
            self.skip_ws_and_newlines();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(Node::Table(table));
            }
            let key = self.parse_key_path()?;
            self.skip_ws();
            if self.bump() != Some(b'=') {
                return Err(self.err("expected '=' in inline table"));
            }
            self.skip_ws();
            let val = self.parse_value()?;
            insert_dotted(&mut table, &key, val)
                .with_context(|| self.err("duplicate key in inline table"))?;
            self.skip_ws_and_newlines();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Node::Table(table));
                }
                _ => return Err(self.err("expected ',' or '}' in inline table")),
            }
        }
    }

    fn parse_scalar(&mut self) -> Result<Value> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b',' | b']' | b'}' | b'#' | b'\n' | b'\r') {
                break;
            }
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in value"))?
            .trim_end_matches([' ', '\t']);
        if raw.is_empty() {
            return Err(self.err("empty value"));
        }
        match raw {
            "true" => return Ok(Value::Bool(true)),
            "false" => return Ok(Value::Bool(false)),
            _ => {}
        }
        if is_valid_toml_datetime(raw) {
            return Ok(Value::String(raw.to_owned()));
        }
        if let Some(rest) = raw.strip_prefix("0x") {
            let n = parse_radix_int(rest, 16).ok_or_else(|| self.err("invalid hex integer"))?;
            return Ok(Value::Number(Number::from(n)));
        }
        if let Some(rest) = raw.strip_prefix("0o") {
            let n = parse_radix_int(rest, 8).ok_or_else(|| self.err("invalid octal integer"))?;
            return Ok(Value::Number(Number::from(n)));
        }
        if let Some(rest) = raw.strip_prefix("0b") {
            let n = parse_radix_int(rest, 2).ok_or_else(|| self.err("invalid binary integer"))?;
            return Ok(Value::Number(Number::from(n)));
        }
        let cleaned = strip_underscores(raw, u8::is_ascii_digit)
            .ok_or_else(|| self.err("invalid numeric literal"))?;
        if cleaned.contains(['.', 'e', 'E']) {
            let f = parse_toml_float(&cleaned).ok_or_else(|| self.err("invalid float literal"))?;
            let n = Number::from_f64(f).ok_or_else(|| self.err("non-finite float"))?;
            return Ok(Value::Number(n));
        }
        let digits = cleaned.strip_prefix(['+', '-']).unwrap_or(&cleaned);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(self.err(&format!("invalid TOML scalar '{raw}'")));
        }
        if digits.len() > 1 && digits.starts_with('0') {
            return Err(self.err("leading zeros are not allowed in TOML integers"));
        }
        if let Ok(n) = cleaned.parse::<i64>() {
            return Ok(Value::Number(Number::from(n)));
        }
        if let Ok(n) = cleaned.parse::<u64>() {
            return Ok(Value::Number(Number::from(n)));
        }
        Err(self.err(&format!("invalid TOML scalar '{raw}'")))
    }
}

fn parse_two_digits(b: &[u8]) -> Option<u8> {
    if b.len() < 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return None;
    }
    Some((b[0] - b'0') * 10 + (b[1] - b'0'))
}

fn is_valid_calendar_date(year: i32, month: u8, day: u8) -> bool {
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

fn parse_date_prefix(b: &[u8]) -> Option<()> {
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if !b[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year: i32 = std::str::from_utf8(&b[..4]).ok()?.parse().ok()?;
    let month = parse_two_digits(&b[5..7])?;
    let day = parse_two_digits(&b[8..10])?;
    is_valid_calendar_date(year, month, day).then_some(())
}

fn parse_time_prefix(b: &[u8]) -> Option<usize> {
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let hour = parse_two_digits(&b[0..2])?;
    let minute = parse_two_digits(&b[3..5])?;
    let second = parse_two_digits(&b[6..8])?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut pos = 8;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while b.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }
    Some(pos)
}

fn is_valid_toml_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() >= 10 && b[4] == b'-' {
        if parse_date_prefix(b).is_none() {
            return false;
        }
        if b.len() == 10 {
            return true;
        }
        if !matches!(b[10], b'T' | b't' | b' ') {
            return false;
        }
        let Some(time_len) = parse_time_prefix(&b[11..]) else {
            return false;
        };
        let rest = &b[11 + time_len..];
        return match rest {
            [] | [b'Z' | b'z'] => true,
            [b'+' | b'-', h0, h1, b':', m0, m1] => {
                let Some(oh) = parse_two_digits(&[*h0, *h1]) else {
                    return false;
                };
                let Some(om) = parse_two_digits(&[*m0, *m1]) else {
                    return false;
                };
                oh <= 23 && om <= 59
            }
            _ => false,
        };
    }
    if b.len() >= 8 && b[2] == b':' {
        return parse_time_prefix(b) == Some(b.len());
    }
    false
}

fn strip_underscores(raw: &str, is_digit: fn(&u8) -> bool) -> Option<String> {
    if raw.is_empty() || raw.starts_with('_') || raw.ends_with('_') || raw.contains("__") {
        return None;
    }
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'_' {
            let prev = bytes.get(i.checked_sub(1)?)?;
            let next = bytes.get(i + 1)?;
            if !is_digit(prev) || !is_digit(next) {
                return None;
            }
        }
    }
    Some(raw.replace('_', ""))
}

fn parse_radix_int(raw: &str, radix: u32) -> Option<u64> {
    let is_digit: fn(&u8) -> bool = match radix {
        16 => u8::is_ascii_hexdigit,
        8 => |b: &u8| matches!(b, b'0'..=b'7'),
        2 => |b: &u8| matches!(b, b'0' | b'1'),
        _ => return None,
    };
    let cleaned = strip_underscores(raw, is_digit)?;
    if cleaned.is_empty() || !cleaned.as_bytes().iter().all(is_digit) {
        return None;
    }
    u64::from_str_radix(&cleaned, radix).ok()
}

fn parse_toml_float(cleaned: &str) -> Option<f64> {
    let body = cleaned.strip_prefix(['+', '-']).unwrap_or(cleaned);
    let (mant, exp) = match body.find(['e', 'E']) {
        Some(idx) => (&body[..idx], Some(&body[idx + 1..])),
        None => (body, None),
    };
    if let Some(exp_str) = exp {
        let exp_digits = exp_str.strip_prefix(['+', '-']).unwrap_or(exp_str);
        if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    if let Some((int_part, frac_part)) = mant.split_once('.') {
        if int_part.is_empty()
            || frac_part.is_empty()
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
            || (int_part.len() > 1 && int_part.starts_with('0'))
        {
            return None;
        }
    } else if exp.is_none()
        || mant.is_empty()
        || !mant.bytes().all(|b| b.is_ascii_digit())
        || (mant.len() > 1 && mant.starts_with('0'))
    {
        return None;
    }
    cleaned.parse::<f64>().ok()
}

fn navigate_header_prefix<'a>(
    mut cur: &'a mut TableNode,
    path: &[String],
) -> Result<&'a mut TableNode> {
    for seg in path {
        let entry = cur
            .entries
            .entry(seg.clone())
            .or_insert_with(|| Node::Table(TableNode::new(TableKind::Implicit)));
        cur = match entry {
            Node::Table(t) if t.kind != TableKind::Inline => t,
            Node::Table(_) => bail!("cannot extend inline table '{seg}'"),
            Node::Array { items, is_aot: true } => match items.last_mut() {
                Some(Node::Table(t)) => t,
                _ => bail!("cannot index into non-table array '{seg}'"),
            },
            Node::Array { is_aot: false, .. } => bail!("cannot extend static array '{seg}'"),
            Node::Scalar(_) => bail!("key '{seg}' is not a table"),
        };
    }
    Ok(cur)
}

fn ensure_table(root: &mut TableNode, path: &[String]) -> Result<()> {
    let (last, prefix) = path.split_last().context("empty table path")?;
    let parent = navigate_header_prefix(root, prefix)?;
    match parent.entries.entry(last.clone()) {
        std::collections::hash_map::Entry::Vacant(v) => {
            v.insert(Node::Table(TableNode::new(TableKind::Explicit)));
            Ok(())
        }
        std::collections::hash_map::Entry::Occupied(mut o) => match o.get_mut() {
            Node::Table(t) if t.kind == TableKind::Implicit => {
                t.kind = TableKind::Explicit;
                Ok(())
            }
            Node::Table(_) => bail!("table '{last}' cannot be redefined"),
            _ => bail!("table '{last}' conflicts with existing non-table value"),
        },
    }
}

fn ensure_array_table(root: &mut TableNode, path: &[String]) -> Result<()> {
    let (last, prefix) = path.split_last().context("empty array-of-tables path")?;
    let parent = navigate_header_prefix(root, prefix)?;
    let entry = parent
        .entries
        .entry(last.clone())
        .or_insert_with(|| Node::Array { items: Vec::new(), is_aot: true });
    match entry {
        Node::Array { items, is_aot: true } => {
            items.push(Node::Table(TableNode::new(TableKind::Explicit)));
            Ok(())
        }
        Node::Array { is_aot: false, .. } => {
            bail!("array of tables '{last}' conflicts with static array")
        }
        _ => bail!("array of tables '{last}' conflicts with existing non-array value"),
    }
}

fn resolve_current_table<'a>(
    root: &'a mut TableNode,
    path: &[String],
) -> Result<&'a mut TableNode> {
    navigate_header_prefix(root, path)
}

fn insert_dotted(table: &mut TableNode, key: &[String], val: Node) -> Result<()> {
    let (last, prefix) = key.split_last().context("empty key")?;
    let mut cur = table;
    for seg in prefix {
        let entry = cur
            .entries
            .entry(seg.clone())
            .or_insert_with(|| Node::Table(TableNode::new(TableKind::Dotted)));
        cur = match entry {
            Node::Table(t) => match t.kind {
                TableKind::Dotted => t,
                TableKind::Implicit => {
                    t.kind = TableKind::Dotted;
                    t
                }
                TableKind::Explicit | TableKind::Inline => {
                    bail!("dotted key '{seg}' cannot modify closed table")
                }
            },
            _ => bail!("dotted key '{seg}' conflicts with non-table value"),
        };
    }
    if cur.entries.contains_key(last) {
        bail!("duplicate key '{last}'");
    }
    cur.entries.insert(last.clone(), val);
    Ok(())
}

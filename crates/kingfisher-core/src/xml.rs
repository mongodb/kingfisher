//! Compact pure-Rust XML 1.0 streaming reader.
//!
//! Covers well-formedness checking, namespaces/local names, attribute parsing
//! with XML attribute-value normalization, entity and character references,
//! CDATA sections, comments, declarations/PIs, and DOCTYPE skipping without
//! external XML crate dependencies.

use std::borrow::Cow;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError(pub String);

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for XmlError {}

/// A start or empty-element tag (`<name ...>` or `<name .../>`).
#[derive(Debug, Clone)]
pub struct StartTag<'a> {
    name: &'a str,
    attrs_raw: &'a str,
}

impl<'a> StartTag<'a> {
    pub fn name(&self) -> &'a str {
        self.name
    }

    pub fn local_name(&self) -> &'a str {
        match self.name.rsplit_once(':') {
            Some((_, local)) => local,
            None => self.name,
        }
    }

    /// Validates all attributes and returns the normalized, entity-decoded value of `key`.
    pub fn attr(&self, key: &str) -> Result<Option<String>, XmlError> {
        let mut found = None;
        for item in self.attributes() {
            let (k, v) = item?;
            if k == key && found.is_none() {
                found = Some(v);
            }
        }
        Ok(found)
    }

    /// Validates attribute syntax and uniqueness on this tag (rejecting unclosed quotes,
    /// missing `=`, invalid entities, and duplicate attribute names per XML 1.0 §3.1).
    pub fn validate_attributes(&self) -> Result<(), XmlError> {
        let mut seen: Vec<&'a str> = Vec::new();
        for item in self.attributes() {
            let (k, _) = item?;
            if seen.contains(&k) {
                return Err(XmlError(format!("duplicate XML attribute '{k}'")));
            }
            seen.push(k);
        }
        Ok(())
    }

    /// Iterates `(name, normalized_decoded_value)` attributes on this tag.
    pub fn attributes(&self) -> AttrIter<'a> {
        AttrIter { rest: self.attrs_raw }
    }
}

pub struct AttrIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = Result<(&'a str, String), XmlError>;

    fn next(&mut self) -> Option<Self::Item> {
        let s = trim_xml_ws_start(self.rest);
        if s.is_empty() {
            self.rest = s;
            return None;
        }
        let name_end = scan_name(s);
        if name_end == 0 {
            self.rest = "";
            return Some(Err(XmlError("invalid XML attribute name".into())));
        }
        let name = &s[..name_end];
        let after_name = trim_xml_ws_start(&s[name_end..]);
        let after_eq = match after_name.strip_prefix('=') {
            Some(r) => trim_xml_ws_start(r),
            None => {
                self.rest = "";
                return Some(Err(XmlError("expected '=' after XML attribute name".into())));
            }
        };
        let quote = match after_eq.as_bytes().first().copied() {
            Some(q @ (b'"' | b'\'')) => q,
            _ => {
                self.rest = "";
                return Some(Err(XmlError("expected quoted XML attribute value".into())));
            }
        };
        let val_start = &after_eq[1..];
        let Some(end_idx) = val_start.as_bytes().iter().position(|&b| b == quote) else {
            self.rest = "";
            return Some(Err(XmlError("unterminated XML attribute value".into())));
        };
        let raw_val = &val_start[..end_idx];
        let next_rest = &val_start[end_idx + 1..];
        // XML 1.0 §3.1 requires whitespace between consecutive attributes.
        if !next_rest.is_empty() && !is_xml_ws(next_rest.as_bytes()[0]) {
            self.rest = "";
            return Some(Err(XmlError("missing whitespace between XML attributes".into())));
        }
        self.rest = next_rest;
        Some(decode_xml_text(raw_val, true).map(|v| (name, v.into_owned())))
    }
}

#[derive(Debug, Clone)]
pub enum XmlEvent<'a> {
    Start(StartTag<'a>),
    Empty(StartTag<'a>),
    End(&'a str),
    Text(Cow<'a, str>),
    CData(&'a str),
    Eof,
}

pub struct XmlReader<'a> {
    input: &'a str,
    pos: usize,
    stack: Vec<&'a str>,
    trim_text: bool,
}

impl<'a> XmlReader<'a> {
    pub fn new(input: &'a str) -> Self {
        Self { input, pos: 0, stack: Vec::new(), trim_text: false }
    }

    pub fn trim_text(mut self, yes: bool) -> Self {
        self.trim_text = yes;
        self
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    #[inline(never)]
    pub fn read_event(&mut self) -> Result<XmlEvent<'a>, XmlError> {
        loop {
            let s = self.rest();
            if s.is_empty() {
                if !self.stack.is_empty() {
                    return Err(XmlError("unclosed XML element before EOF".into()));
                }
                return Ok(XmlEvent::Eof);
            }
            if !s.starts_with('<') {
                let end = s.find('<').unwrap_or(s.len());
                let raw = &s[..end];
                self.pos += end;
                if raw.contains("]]>") {
                    return Err(XmlError("unexpected ']]>' in XML text".into()));
                }
                if self.stack.is_empty() && raw.contains('&') {
                    return Err(XmlError("unexpected entity reference outside XML root".into()));
                }
                let decoded = decode_xml_text(raw, false)?;
                if self.trim_text {
                    let trimmed = decoded.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    return Ok(XmlEvent::Text(Cow::Owned(trimmed.to_owned())));
                }
                return Ok(XmlEvent::Text(decoded));
            }

            // Comment: <!-- ... -->
            if let Some(after) = s.strip_prefix("<!--") {
                let Some(end) = after.find("-->") else {
                    return Err(XmlError("unterminated XML comment".into()));
                };
                if after[..end].contains("--") || after[..end].ends_with('-') {
                    return Err(XmlError("invalid '--' inside XML comment".into()));
                }
                self.pos += 4 + end + 3;
                continue;
            }

            // CDATA: <![CDATA[ ... ]]>
            if let Some(after) = s.strip_prefix("<![CDATA[") {
                let Some(end) = after.find("]]>") else {
                    return Err(XmlError("unterminated XML CDATA section".into()));
                };
                let text = &after[..end];
                self.pos += 9 + end + 3;
                return Ok(XmlEvent::CData(text));
            }

            // Declaration / Processing Instruction: <? ... ?>
            if let Some(after) = s.strip_prefix("<?") {
                let Some(end) = after.find("?>") else {
                    return Err(XmlError("unterminated XML processing instruction".into()));
                };
                self.pos += 2 + end + 2;
                continue;
            }

            // DOCTYPE: <!DOCTYPE ...> (XML 1.0 §2.8: exact uppercase followed by whitespace,
            // with optional internal subset `[...]`)
            if s.starts_with("<!DOCTYPE") && s.as_bytes().get(9).is_some_and(|&b| is_xml_ws(b)) {
                let mut i = 9usize;
                let bytes = s.as_bytes();
                let mut bracket_depth = 0usize;
                let mut quote = 0u8;
                let mut closed = false;
                while i < bytes.len() {
                    if quote != 0 {
                        if bytes[i] == quote {
                            quote = 0;
                        }
                        i += 1;
                        continue;
                    }
                    if bracket_depth > 0 {
                        if let Some(after_comment) = s[i..].strip_prefix("<!--") {
                            let Some(end) = after_comment.find("-->") else {
                                return Err(XmlError("unterminated XML comment in DOCTYPE".into()));
                            };
                            if after_comment[..end].contains("--")
                                || after_comment[..end].ends_with('-')
                            {
                                return Err(XmlError(
                                    "invalid '--' inside XML comment in DOCTYPE".into(),
                                ));
                            }
                            i += 4 + end + 3;
                            continue;
                        }
                        if let Some(after_pi) = s[i..].strip_prefix("<?") {
                            let Some(end) = after_pi.find("?>") else {
                                return Err(XmlError(
                                    "unterminated XML processing instruction in DOCTYPE".into(),
                                ));
                            };
                            i += 2 + end + 2;
                            continue;
                        }
                    }
                    match bytes[i] {
                        b'"' | b'\'' => quote = bytes[i],
                        b'[' => bracket_depth += 1,
                        b']' => {
                            if bracket_depth == 0 {
                                return Err(XmlError("unexpected ']' in XML DOCTYPE".into()));
                            }
                            bracket_depth -= 1;
                        }
                        b'>' if bracket_depth == 0 => {
                            self.pos += i + 1;
                            closed = true;
                            break;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                if !closed {
                    return Err(XmlError("unterminated XML DOCTYPE".into()));
                }
                continue;
            }

            // End tag: </name>
            if let Some(after) = s.strip_prefix("</") {
                let Some(gt) = after.find('>') else {
                    return Err(XmlError("unterminated XML end tag".into()));
                };
                let inner = &after[..gt];
                let name_end = scan_name(inner);
                if name_end == 0 || !trim_xml_ws_start(&inner[name_end..]).is_empty() {
                    return Err(XmlError("invalid XML end tag name".into()));
                }
                let name = &inner[..name_end];
                self.pos += 2 + gt + 1;
                let expected = self
                    .stack
                    .pop()
                    .ok_or_else(|| XmlError(format!("unexpected closing tag </{name}>")))?;
                if expected != name {
                    return Err(XmlError(format!(
                        "mismatched closing tag </{name}>, expected </{expected}>"
                    )));
                }
                return Ok(XmlEvent::End(name));
            }

            // Start or empty tag: <name ...> or <name .../>
            let after = &s[1..];
            let Some(gt) = find_tag_end(after)? else {
                return Err(XmlError("unterminated XML start tag".into()));
            };
            let raw_tag = &after[..gt];
            self.pos += 1 + gt + 1;
            let (body, is_empty) = match raw_tag.strip_suffix('/') {
                Some(b) => (b, true),
                None => (raw_tag, false),
            };
            let name_end = scan_name(body);
            if name_end == 0 {
                return Err(XmlError("invalid XML element name".into()));
            }
            let name = &body[..name_end];
            let attrs_raw = &body[name_end..];
            if !attrs_raw.is_empty() && !is_xml_ws(attrs_raw.as_bytes()[0]) {
                return Err(XmlError("invalid character after XML element name".into()));
            }
            let tag = StartTag { name, attrs_raw };
            if is_empty {
                return Ok(XmlEvent::Empty(tag));
            }
            self.stack.push(name);
            return Ok(XmlEvent::Start(tag));
        }
    }

    /// Reads concatenated text/CDATA content until the matching end tag for the element
    /// just opened by `XmlEvent::Start`. Nested elements are skipped while preserving depth.
    #[inline(never)]
    pub fn read_text(&mut self, open_name: &str) -> Result<String, XmlError> {
        let mut out = String::new();
        let mut nested = 0usize;
        loop {
            match self.read_event()? {
                XmlEvent::Start(_) => nested += 1,
                XmlEvent::Empty(_) => {}
                XmlEvent::End(name) => {
                    if nested == 0 {
                        debug_assert_eq!(name, open_name);
                        return Ok(if self.trim_text { out.trim().to_owned() } else { out });
                    }
                    nested -= 1;
                }
                XmlEvent::Text(t) if nested == 0 => out.push_str(&t),
                XmlEvent::CData(t) if nested == 0 => out.push_str(t),
                XmlEvent::Text(_) | XmlEvent::CData(_) => {}
                XmlEvent::Eof => {
                    return Err(XmlError(format!("unexpected EOF inside <{open_name}>")));
                }
            }
        }
    }
}

fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn trim_xml_ws_start(s: &str) -> &str {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && is_xml_ws(b[i]) {
        i += 1;
    }
    &s[i..]
}

fn scan_name(s: &str) -> usize {
    let mut iter = s.char_indices();
    let Some((_, first)) = iter.next() else {
        return 0;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == ':' || !first.is_ascii()) {
        return 0;
    }
    for (idx, c) in iter {
        if !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':') || !c.is_ascii()) {
            return idx;
        }
    }
    s.len()
}

fn find_tag_end(s: &str) -> Result<Option<usize>, XmlError> {
    let bytes = s.as_bytes();
    let mut quote = 0u8;
    for (i, &b) in bytes.iter().enumerate() {
        if quote != 0 {
            if b == quote {
                quote = 0;
            } else if b == b'<' {
                return Err(XmlError("unescaped '<' inside XML attribute value".into()));
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'<' {
            return Err(XmlError("unescaped '<' inside XML tag".into()));
        } else if b == b'>' {
            return Ok(Some(i));
        }
    }
    Ok(None)
}

/// Decodes XML 1.0 entity and numeric character references (`&amp;`, `&lt;`, `&gt;`, `&quot;`,
/// `&apos;`, `&#ddd;`, `&#xhhh;`), normalizing CRLF/CR to LF (and whitespace to space in
/// attribute values per XML 1.0 §3.3.3).
pub fn decode_xml_text<'a>(
    raw: &'a str,
    normalize_attr_ws: bool,
) -> Result<Cow<'a, str>, XmlError> {
    if !raw.contains('&')
        && !raw.contains('\r')
        && (!normalize_attr_ws || (!raw.contains('\n') && !raw.contains('\t')))
    {
        return Ok(Cow::Borrowed(raw));
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 1;
                }
                out.push(if normalize_attr_ws { ' ' } else { '\n' });
                i += 1;
            }
            b'\n' | b'\t' if normalize_attr_ws => {
                out.push(' ');
                i += 1;
            }
            b'&' => {
                let rest = &raw[i + 1..];
                let Some(semi) = rest.find(';') else {
                    return Err(XmlError("unterminated XML entity reference".into()));
                };
                let ent = &rest[..semi];
                let ch = resolve_entity(ent)?;
                out.push(ch);
                i += 1 + semi + 1;
            }
            _ => {
                let ch = raw[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Ok(Cow::Owned(out))
}

fn resolve_entity(ent: &str) -> Result<char, XmlError> {
    match ent {
        "amp" => return Ok('&'),
        "lt" => return Ok('<'),
        "gt" => return Ok('>'),
        "quot" => return Ok('"'),
        "apos" => return Ok('\''),
        _ => {}
    }
    if let Some(num) = ent.strip_prefix('#') {
        let code = if let Some(hex) = num.strip_prefix('x') {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(XmlError(format!("invalid XML char ref &#{num};")));
            }
            u32::from_str_radix(hex, 16)
        } else {
            if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
                return Err(XmlError(format!("invalid XML char ref &#{num};")));
            }
            num.parse::<u32>()
        }
        .map_err(|_| XmlError(format!("invalid XML char ref &#{num};")))?;
        // XML 1.0 §2.2 Char production excludes U+0000 and most C0 controls.
        let valid_xml_char = matches!(
            code,
            0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
        );
        if !valid_xml_char {
            return Err(XmlError(format!("disallowed XML char ref &#{num};")));
        }
        return char::from_u32(code)
            .ok_or_else(|| XmlError(format!("invalid Unicode scalar in &#{num};")));
    }
    Err(XmlError(format!("unknown XML entity &{ent};")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_elements_attrs_entities_and_cdata() {
        let xml = "\
            <?xml version=\"1.0\"?>\
            <!-- comment -->\
            <ns:Root a=\"1 &amp; 2\" Encoded=\"true\">\
                <Child>hi &lt;&#x41;&#66;&gt;<![CDATA[<raw>&]]></Child>\
                <Empty k='v'/>\
            </ns:Root>";
        let mut r = XmlReader::new(xml);
        let XmlEvent::Start(root) = r.read_event().unwrap() else { panic!() };
        assert_eq!(root.name(), "ns:Root");
        assert_eq!(root.local_name(), "Root");
        assert_eq!(root.attr("a").unwrap().as_deref(), Some("1 & 2"));
        assert_eq!(root.attr("Encoded").unwrap().as_deref(), Some("true"));
        let XmlEvent::Start(child) = r.read_event().unwrap() else { panic!() };
        assert_eq!(child.local_name(), "Child");
        assert_eq!(r.read_text(child.name()).unwrap(), "hi <AB><raw>&");
        let XmlEvent::Empty(emp) = r.read_event().unwrap() else { panic!() };
        assert_eq!(emp.attr("k").unwrap().as_deref(), Some("v"));
        assert!(matches!(r.read_event().unwrap(), XmlEvent::End("ns:Root")));
        assert!(matches!(r.read_event().unwrap(), XmlEvent::Eof));
    }

    #[test]
    fn rejects_malformed_xml() {
        assert!(XmlReader::new("<a x='1'><b/></a>").read_event().is_ok());
        let mut bad = XmlReader::new("<a></b>");
        assert!(bad.read_event().is_ok());
        assert!(bad.read_event().is_err());

        let mut bad_attr = XmlReader::new("<a x=1>");
        let XmlEvent::Start(tag) = bad_attr.read_event().unwrap() else { panic!() };
        assert!(tag.validate_attributes().is_err());

        let mut dup_attr = XmlReader::new("<a x='1' x='2'/>");
        let XmlEvent::Empty(tag) = dup_attr.read_event().unwrap() else { panic!() };
        assert!(tag.validate_attributes().is_err());

        let mut bad_ent = XmlReader::new("<a>&unknown;</a>");
        assert!(bad_ent.read_event().is_ok());
        assert!(bad_ent.read_event().is_err());

        for bad_ref in ["<a>&#+65;</a>", "<a>&#x+41;</a>", "<a>&#X41;</a>"] {
            let mut r = XmlReader::new(bad_ref);
            assert!(r.read_event().is_ok());
            assert!(r.read_event().is_err(), "expected error for {bad_ref}");
        }

        // Trailing hyphen before `-->` is forbidden by XML 1.0 §2.5.
        assert!(XmlReader::new("<!-- foo ---><root/>").read_event().is_err());

        // HTML5 lowercase `<!doctype` and missing whitespace after `<!DOCTYPE` are invalid XML.
        assert!(XmlReader::new("<!doctype html><html></html>").read_event().is_err());
        assert!(XmlReader::new("<!DOCTYPEroot><root/>").read_event().is_err());

        // Internal DTD subsets containing apostrophes or `]>` inside comments are valid XML.
        let mut r1 = XmlReader::new("<!DOCTYPE root [ <!-- don't --> ]><root/>");
        assert!(matches!(r1.read_event().unwrap(), XmlEvent::Empty(t) if t.name() == "root"));
        let mut r2 = XmlReader::new("<!DOCTYPE root [ <!-- ]> --> <?pi don't ?> ]><root/>");
        assert!(matches!(r2.read_event().unwrap(), XmlEvent::Empty(t) if t.name() == "root"));
    }
}

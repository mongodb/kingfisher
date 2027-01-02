//! Compact RFC 4013 SASLprep implementation backed by an XZ-compressed Unicode
//! NFKC + RFC 3454 (`D_1`, `D_2`, `A_1`) binary table (Unicode-3.0 / RFC 3454).
//!
//! Printable ASCII inputs take a zero-allocation fast path without touching or
//! decompressing the embedded table.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;
use std::io::Read;
use std::sync::OnceLock;

static SASLPREP_BIN_XZ: &[u8] = include_bytes!("saslprep.bin.xz");
static TABLES: OnceLock<SaslprepTables> = OnceLock::new();

struct SaslprepTables {
    /// Sorted by `codepoint`: `(codepoint, start_offset_in_nfkd_chars, len_u16)`
    nfkd_index: Vec<(u32, u32, u16)>,
    nfkd_chars: Vec<char>,
    /// Sorted by `codepoint`: `(codepoint, canonical_combining_class)`
    ccc: Vec<(u32, u8)>,
    /// Sorted by `(first, second)`: `(first, second, composed)`
    comp: Vec<(u32, u32, char)>,
    d1: Vec<(u32, u32)>,
    d2: Vec<(u32, u32)>,
    a1: Vec<(u32, u32)>,
}

fn read_u32(data: &[u8], pos: &mut usize) -> u32 {
    let mut val = 0u32;
    let mut shift = 0u32;
    loop {
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u32) << shift;
        if b < 0x80 {
            return val;
        }
        shift += 7;
    }
}

fn read_ranges(data: &[u8], pos: &mut usize) -> Vec<(u32, u32)> {
    let len = read_u32(data, pos) as usize;
    let mut out = Vec::with_capacity(len);
    let mut prev = 0u32;
    for _ in 0..len {
        let start = prev + read_u32(data, pos);
        let end = start + read_u32(data, pos);
        out.push((start, end));
        prev = end;
    }
    out
}

#[inline(never)]
fn tables() -> &'static SaslprepTables {
    TABLES.get_or_init(|| {
        let mut raw = Vec::with_capacity(40 * 1024);
        let mut slice = SASLPREP_BIN_XZ;
        lzma_rust2::XzReader::new(&mut slice as &mut dyn std::io::Read, false)
            .read_to_end(&mut raw)
            .expect("valid embedded saslprep.bin.xz");
        let mut pos = 0usize;

        let nfkd_len = read_u32(&raw, &mut pos) as usize;
        let mut nfkd_index = Vec::with_capacity(nfkd_len);
        let mut nfkd_chars = Vec::with_capacity(nfkd_len * 2);
        let mut prev = 0u32;
        for _ in 0..nfkd_len {
            prev += read_u32(&raw, &mut pos);
            let seq_len = read_u32(&raw, &mut pos) as usize;
            let start = nfkd_chars.len() as u32;
            for _ in 0..seq_len {
                let cp = read_u32(&raw, &mut pos);
                nfkd_chars.push(char::from_u32(cp).expect("valid NFKD char"));
            }
            nfkd_index.push((prev, start, seq_len as u16));
        }

        let ccc_len = read_u32(&raw, &mut pos) as usize;
        let mut ccc = Vec::with_capacity(ccc_len);
        let mut prev = 0u32;
        for _ in 0..ccc_len {
            prev += read_u32(&raw, &mut pos);
            let class = raw[pos];
            pos += 1;
            ccc.push((prev, class));
        }

        let comp_len = read_u32(&raw, &mut pos) as usize;
        let mut comp = Vec::with_capacity(comp_len);
        let mut prev_a = 0u32;
        for _ in 0..comp_len {
            prev_a += read_u32(&raw, &mut pos);
            let b = read_u32(&raw, &mut pos);
            let c = char::from_u32(read_u32(&raw, &mut pos)).expect("valid composed char");
            comp.push((prev_a, b, c));
        }

        let d1 = read_ranges(&raw, &mut pos);
        let d2 = read_ranges(&raw, &mut pos);
        let a1 = read_ranges(&raw, &mut pos);

        SaslprepTables { nfkd_index, nfkd_chars, ccc, comp, d1, d2, a1 }
    })
}

impl SaslprepTables {
    fn combining_class(&self, c: char) -> u8 {
        let cp = c as u32;
        if cp < 0x0300 {
            return 0;
        }
        self.ccc.binary_search_by_key(&cp, |&(k, _)| k).map(|idx| self.ccc[idx].1).unwrap_or(0)
    }

    fn compose_pair(&self, a: char, b: char) -> Option<char> {
        let a_cp = a as u32;
        let b_cp = b as u32;
        if (0x1100..=0x1112).contains(&a_cp) && (0x1161..=0x1175).contains(&b_cp) {
            return char::from_u32(0xAC00 + (a_cp - 0x1100) * 588 + (b_cp - 0x1161) * 28);
        }
        if (0xAC00..=0xD7A3).contains(&a_cp)
            && (a_cp - 0xAC00).is_multiple_of(28)
            && (0x11A8..=0x11C2).contains(&b_cp)
        {
            return char::from_u32(a_cp + (b_cp - 0x11A7));
        }
        self.comp
            .binary_search_by(|&(ka, kb, _)| ka.cmp(&a_cp).then_with(|| kb.cmp(&b_cp)))
            .ok()
            .map(|idx| self.comp[idx].2)
    }

    fn nfkc(&self, s: &str) -> String {
        let mut buf: Vec<char> = Vec::with_capacity(s.len());
        for c in s.chars() {
            let cp = c as u32;
            if (0xAC00..=0xD7A3).contains(&cp) {
                let si = cp - 0xAC00;
                buf.push(char::from_u32(0x1100 + si / 588).unwrap());
                buf.push(char::from_u32(0x1161 + (si % 588) / 28).unwrap());
                let t = si % 28;
                if t != 0 {
                    buf.push(char::from_u32(0x11A7 + t).unwrap());
                }
            } else if cp >= 0x00A0
                && let Ok(idx) = self.nfkd_index.binary_search_by_key(&cp, |&(k, _, _)| k)
            {
                let (_, start, len) = self.nfkd_index[idx];
                let start = start as usize;
                buf.extend_from_slice(&self.nfkd_chars[start..start + len as usize]);
            } else {
                buf.push(c);
            }
        }

        // UAX #15 Canonical Ordering Algorithm (stable insertion sort over non-zero CCC runs).
        let mut i = 0;
        while i < buf.len() {
            if self.combining_class(buf[i]) == 0 {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < buf.len() && self.combining_class(buf[j]) > 0 {
                j += 1;
            }
            for k in (i + 1)..j {
                let cur = buf[k];
                let cur_ccc = self.combining_class(cur);
                let mut m = k;
                while m > i && self.combining_class(buf[m - 1]) > cur_ccc {
                    buf[m] = buf[m - 1];
                    m -= 1;
                }
                buf[m] = cur;
            }
            i = j;
        }

        // UAX #15 Canonical Composition Algorithm.
        let mut out: Vec<char> = Vec::with_capacity(buf.len());
        let mut starter_idx: Option<usize> = None;
        let mut last_ccc: u8 = 0;
        for ch in buf {
            let c_ccc = self.combining_class(ch);
            if let Some(si) = starter_idx
                && !(last_ccc != 0 && last_ccc >= c_ccc)
                && let Some(composed) = self.compose_pair(out[si], ch)
            {
                out[si] = composed;
                continue;
            }
            if c_ccc == 0 {
                starter_idx = Some(out.len());
                last_ccc = 0;
            } else {
                last_ccc = c_ccc;
            }
            out.push(ch);
        }

        out.into_iter().collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SaslprepError {
    ProhibitedCharacter(char),
    ProhibitedBidirectionalText,
}

impl fmt::Display for SaslprepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ProhibitedCharacter(c) => write!(f, "prohibited character `{c}`"),
            Self::ProhibitedBidirectionalText => f.write_str("prohibited bidirectional text"),
        }
    }
}

impl std::error::Error for SaslprepError {}

/// Prepares a string with the RFC 4013 SASLprep profile of stringprep (RFC 3454).
pub(crate) fn saslprep(s: &str) -> Result<Cow<'_, str>, SaslprepError> {
    // Fast path for printable ASCII text (no C.2.1 control characters).
    if s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Ok(Cow::Borrowed(s));
    }

    // RFC 4013 §2.1 Mapping: C.1.2 -> ASCII space; B.1 -> nothing.
    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        if non_ascii_space(c) {
            mapped.push(' ');
        } else if !commonly_mapped_to_nothing(c) {
            mapped.push(c);
        }
    }

    let tbl = tables();

    // RFC 4013 §2.2 Normalization: NFKC.
    let normalized = tbl.nfkc(&mapped);

    // RFC 4013 §2.3 Prohibited Output (C.1.2, C.2.1, C.2.2, C.3, C.4, C.6, C.7, C.8, C.9).
    // C.5 (surrogates) cannot occur in valid Rust UTF-8 strings.
    if let Some(c) = normalized.chars().find(|&c| is_prohibited(c)) {
        return Err(SaslprepError::ProhibitedCharacter(c));
    }

    // RFC 4013 §2.4 Bidirectional Characters (RFC 3454 §6).
    if is_prohibited_bidi(&normalized, tbl) {
        return Err(SaslprepError::ProhibitedBidirectionalText);
    }

    // RFC 4013 §2.5 Unassigned Code Points (RFC 3454 Table A.1).
    if let Some(c) = normalized.chars().find(|&c| in_ranges(c, &tbl.a1)) {
        return Err(SaslprepError::ProhibitedCharacter(c));
    }

    Ok(Cow::Owned(normalized))
}

/// RFC 3454 Table B.1: Commonly mapped to nothing.
fn commonly_mapped_to_nothing(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{1806}'
            | '\u{180B}'..='\u{180D}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
    )
}

/// RFC 3454 Table C.1.2: Non-ASCII space characters.
fn non_ascii_space(c: char) -> bool {
    matches!(
        c,
        '\u{00A0}' | '\u{1680}' | '\u{2000}'..='\u{200B}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

fn is_prohibited(c: char) -> bool {
    let u = c as u32;
    non_ascii_space(c)
        || u <= 0x1F
        || u == 0x7F
        || matches!(
            c,
            // C.2.2 Non-ASCII control characters
            '\u{0080}'..='\u{009F}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{180E}'
                | '\u{200C}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2063}'
                | '\u{206A}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFD}' // C.2.2 + C.6
                | '\u{1D173}'..='\u{1D17A}'
                // C.3 Private use
                | '\u{E000}'..='\u{F8FF}'
                | '\u{F0000}'..='\u{FFFFD}'
                | '\u{100000}'..='\u{10FFFD}'
                // C.4 Non-character code points (FDD0..=FDEF; xFFFE..=xFFFF handled below)
                | '\u{FDD0}'..='\u{FDEF}'
                // C.7 Inappropriate for canonical representation
                | '\u{2FF0}'..='\u{2FFB}'
                // C.8 Change display properties or are deprecated
                | '\u{0340}'..='\u{0341}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                // C.9 Tagging characters
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
        || (u & 0xFFFE) == 0xFFFE
}

/// RFC 3454 §6 Bidirectional Characters.
fn is_prohibited_bidi(s: &str, tbl: &SaslprepTables) -> bool {
    let is_randal = |c: char| in_ranges(c, &tbl.d1);
    if !s.chars().any(is_randal) {
        return false;
    }
    if s.chars().any(|c| in_ranges(c, &tbl.d2)) {
        return true;
    }
    let first = s.chars().next().is_some_and(is_randal);
    let last = s.chars().next_back().is_some_and(is_randal);
    !(first && last)
}

fn in_ranges(c: char, table: &[(u32, u32)]) -> bool {
    let cp = c as u32;
    table
        .binary_search_by(|&(start, end)| {
            if start > cp {
                Ordering::Greater
            } else if end < cp {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4013_section3_examples() {
        assert_eq!(saslprep("I\u{00AD}X").unwrap(), "IX");
        assert_eq!(saslprep("user").unwrap(), "user");
        assert_eq!(saslprep("USER").unwrap(), "USER");
        assert_eq!(saslprep("\u{00AA}").unwrap(), "a");
        assert_eq!(saslprep("\u{2168}").unwrap(), "IX");
        assert!(matches!(
            saslprep("\u{0007}"),
            Err(SaslprepError::ProhibitedCharacter('\u{0007}'))
        ));
        assert_eq!(saslprep("\u{0627}\u{0031}"), Err(SaslprepError::ProhibitedBidirectionalText));
    }

    #[test]
    fn ascii_fast_path_and_control_rejection() {
        let borrowed = saslprep("p@ssw0rd !~").unwrap();
        assert!(matches!(borrowed, Cow::Borrowed("p@ssw0rd !~")));
        assert!(saslprep("bad\npass").is_err());
        assert!(saslprep("bad\x7fpass").is_err());
    }

    #[test]
    fn mapping_nfkc_bidi_and_unassigned() {
        assert_eq!(saslprep("cafe\u{0301}\u{00A0}pw").unwrap(), "caf\u{00E9} pw");
        assert_eq!(saslprep("\u{00AD}").unwrap(), "");
        assert_eq!(saslprep("\u{0627}\u{0031}\u{0628}").unwrap(), "\u{0627}1\u{0628}");
        assert_eq!(saslprep("\u{0627}a\u{0628}"), Err(SaslprepError::ProhibitedBidirectionalText));
        assert!(saslprep("\u{0221}").is_err());
        assert!(saslprep("\u{1FFFE}").is_err());
    }

    #[test]
    fn hangul_and_multi_mark_nfkc() {
        let tbl = tables();
        // Hangul L+V+T composition
        assert_eq!(tbl.nfkc("\u{1100}\u{1161}\u{11A8}"), "\u{AC01}");
        // Canonical ordering of combining marks (ccc 230 then ccc 220 -> reordered and composed)
        assert_eq!(tbl.nfkc("a\u{0301}\u{0323}"), "\u{1EA1}\u{0301}");
        // Compatibility ligature + combining mark
        assert_eq!(tbl.nfkc("\u{FB01}e\u{0301}"), "fi\u{00E9}");
    }
}

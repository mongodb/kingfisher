//! Safe string escaping utilities.
//!
//! This module provides utilities for safely displaying byte strings that may
//! contain non-UTF8 data, ANSI escape codes, or control characters.

use std::{
    borrow::Cow,
    fmt::{Display, Formatter},
};

/// Strips ANSI CSI, OSC, DCS/SOS/PM/APC, character-set, and 2-byte ESC sequences.
fn strip_ansi_codes(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    // Fast path: no ESC (0x1B) and no 8-bit CSI (U+009B = 0xC2 0x9B).
    if !bytes.contains(&0x1B) && !bytes.windows(2).any(|w| w == [0xC2, 0x9B]) {
        return Cow::Borrowed(s);
    }

    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        let is_esc = bytes[i] == 0x1B;
        let is_csi_8bit = bytes[i] == 0xC2 && bytes.get(i + 1) == Some(&0x9B);
        if !is_esc && !is_csi_8bit {
            let start = i;
            i += 1;
            while i < bytes.len()
                && bytes[i] != 0x1B
                && !(bytes[i] == 0xC2 && bytes.get(i + 1) == Some(&0x9B))
            {
                i += 1;
            }
            out.push_str(&s[start..i]);
            continue;
        }

        if is_csi_8bit {
            if let Some(end) = scan_csi_tail(bytes, i + 2) {
                i = end;
            } else {
                i += 2;
            }
            continue;
        }

        // ESC (0x1B)
        let Some(&next) = bytes.get(i + 1) else {
            i += 1;
            continue;
        };
        match next {
            // CSI: ESC [ params intermediates final
            b'[' => {
                if let Some(end) = scan_csi_tail(bytes, i + 2) {
                    i = end;
                } else {
                    // Incomplete CSI: drop only ESC, leaving '[' and trailing bytes.
                    i += 1;
                }
            }
            // OSC: ESC ] ... (BEL | ST | EOF)
            b']' => {
                i = scan_string_terminator(bytes, i + 2, true);
            }
            // DCS (P), SOS (X), PM (^), APC (_): ESC <ch> ... (ST | EOF)
            b'P' | b'X' | b'^' | b'_' => {
                i = scan_string_terminator(bytes, i + 2, false);
            }
            // nF escape sequences (e.g. character set designation ESC ( 0): 0x20..=0x2F* 0x30..=0x7E
            0x20..=0x2F => {
                let mut j = i + 2;
                while j < bytes.len() && (0x20..=0x2F).contains(&bytes[j]) {
                    j += 1;
                }
                if j < bytes.len() && (0x30..=0x7E).contains(&bytes[j]) {
                    i = j + 1;
                } else {
                    i += 1;
                }
            }
            // Standard 2-byte ESC sequence (0x30..=0x7E)
            0x30..=0x7E => {
                i += 2;
            }
            // Unrecognized byte after ESC: drop ESC and keep the following character.
            _ => {
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

fn scan_csi_tail(bytes: &[u8], mut j: usize) -> Option<usize> {
    while j < bytes.len() && (0x30..=0x3F).contains(&bytes[j]) {
        j += 1;
    }
    while j < bytes.len() && (0x20..=0x2F).contains(&bytes[j]) {
        j += 1;
    }
    if j < bytes.len() && (0x40..=0x7E).contains(&bytes[j]) { Some(j + 1) } else { None }
}

fn scan_string_terminator(bytes: &[u8], mut j: usize, allow_bel: bool) -> usize {
    while j < bytes.len() {
        if allow_bel && bytes[j] == 0x07 {
            return j + 1;
        }
        if bytes[j] == 0x1B && bytes.get(j + 1) == Some(&b'\\') {
            return j + 2;
        }
        j += 1;
    }
    bytes.len()
}

/// Returns `true` for Unicode bidi/zero-width format controls that can reorder
/// or disguise rendered terminal output.
pub fn is_unsafe_terminal_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
    )
}

/// Drops escape bytes and escapes other non-printing characters, preserving whitespace
/// (except standalone carriage returns not followed by `\n`) and neutralizing Unicode
/// bidi/zero-width format controls.
///
/// Returns borrowed data if no escaping was needed, avoiding allocations.
fn escape_nonprinting(s: &str, escape_whitespace_controls: bool) -> Cow<'_, str> {
    let needs_escape = |ch: char| {
        is_unsafe_terminal_format_char(ch)
            || (ch.is_control() && (escape_whitespace_controls || !ch.is_whitespace()))
    };

    // Fast path: return original when clean and free of standalone CR.
    let has_standalone_cr = !escape_whitespace_controls
        && s.as_bytes()
            .iter()
            .enumerate()
            .any(|(idx, &b)| b == b'\r' && s.as_bytes().get(idx + 1) != Some(&b'\n'));
    if !has_standalone_cr && !s.chars().any(needs_escape) {
        return Cow::Borrowed(s);
    }

    let mut escaped = String::with_capacity(s.len() * 2);
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            // Drop any escape byte left after ANSI sequence stripping.
            '\x1B' => continue,
            '\n' if escape_whitespace_controls => escaped.push_str("\\n"),
            '\r' if escape_whitespace_controls => escaped.push_str("\\r"),
            '\t' if escape_whitespace_controls => escaped.push_str("\\t"),
            '\r' if chars.peek() != Some(&'\n') => escaped.push_str("\\r"),
            ch if needs_escape(ch) => {
                use std::fmt::Write;
                write!(escaped, "{}", ch.escape_unicode()).expect("string writing must succeed");
            }
            ch => escaped.push(ch),
        }
    }

    Cow::Owned(escaped)
}

/// Sanitize a string for single-line human-facing terminal or log output.
///
/// Strips ANSI/OSC/CSI escape sequences, escapes all C0/C1 control characters
/// (including `\r`, `\n`, and `\t`), and escapes Unicode bidi/zero-width format
/// controls. Returns borrowed data without allocating when already clean.
pub fn sanitize_terminal_line(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|ch| ch.is_control() || is_unsafe_terminal_format_char(ch)) {
        return Cow::Borrowed(s);
    }
    let stripped = strip_ansi_codes(s);
    Cow::Owned(escape_nonprinting(&stripped, true).into_owned())
}

/// Sanitize a string for multi-line human-facing terminal output.
///
/// Strips ANSI/OSC/CSI escape sequences, escapes non-whitespace C0/C1 controls,
/// standalone carriage returns, and Unicode bidi/zero-width format controls while
/// preserving intentional newlines and CRLF line endings.
pub fn sanitize_terminal_multiline(s: &str) -> Cow<'_, str> {
    let has_standalone_cr = s
        .as_bytes()
        .iter()
        .enumerate()
        .any(|(idx, &b)| b == b'\r' && s.as_bytes().get(idx + 1) != Some(&b'\n'));
    if !has_standalone_cr
        && !s.chars().any(|ch| {
            is_unsafe_terminal_format_char(ch) || (ch.is_control() && !ch.is_whitespace())
        })
    {
        return Cow::Borrowed(s);
    }
    let stripped = strip_ansi_codes(s);
    Cow::Owned(escape_nonprinting(&stripped, false).into_owned())
}

/// A wrapper around `&[u8]` that provides safe string formatting.
///
/// When displayed, `Escaped` will:
/// 1. Convert from UTF-8 with replacement of invalid sequences
/// 2. Remove ANSI control sequences
/// 3. Drop remaining escape bytes and escape other control characters (except whitespace)
///
/// # Examples
///
/// ```
/// use kingfisher_core::Escaped;
///
/// let bytes = b"Hello\x00World";
/// let escaped = Escaped(bytes);
/// assert_eq!(escaped.to_string(), "Hello\\u{0}World");
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Escaped<'a>(pub &'a [u8]);

impl Display for Escaped<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        // First handle UTF-8 decoding with replacement characters
        let decoded = String::from_utf8_lossy(self.0);
        // Then strip ANSI sequences and escape control/bidi chars
        let stripped = strip_ansi_codes(&decoded);
        let escaped = escape_nonprinting(&stripped, false);
        f.write_str(&escaped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_normal_text() {
        let input = "Hello, World!";
        let result = escape_nonprinting(input, false);
        assert!(matches!(result, Cow::Borrowed(_)));
        assert_eq!(result, "Hello, World!");
    }

    #[test]
    fn test_escape_with_whitespace() {
        let input = "Hello\n\t World!";
        let result = escape_nonprinting(input, false);
        assert!(matches!(result, Cow::Borrowed(_)));
        assert_eq!(result, "Hello\n\t World!");
    }

    #[test]
    fn test_escape_control_chars() {
        let input = "Hello\x00World\x01";
        let result = escape_nonprinting(input, false);
        assert!(matches!(result, Cow::Owned(_)));
        assert_eq!(result, "Hello\\u{0}World\\u{1}");
    }

    #[test]
    fn escaped_escapes_unicode_bidi_and_format_controls() {
        let input = "safe\u{202E}txt.exe\u{202C}\u{2066}iso\u{2069}\u{061C}\u{200F}\u{FEFF}";
        let rendered = Escaped(input.as_bytes()).to_string();
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\u{202C}'));
        assert!(!rendered.contains('\u{2066}'));
        assert!(!rendered.contains('\u{2069}'));
        assert!(!rendered.contains('\u{061C}'));
        assert!(!rendered.contains('\u{200F}'));
        assert!(!rendered.contains('\u{FEFF}'));
        assert!(rendered.contains("\\u{202e}"));
    }

    #[test]
    fn sanitize_terminal_line_escapes_newlines_ansi_and_bidi() {
        let input = "ok\x1b[31mred\x1b[0m\nforged\r\u{202E}evil";
        let rendered = sanitize_terminal_line(input);
        assert_eq!(rendered, "okred\\nforged\\r\\u{202e}evil");
        assert!(matches!(sanitize_terminal_line("plain/path.txt"), Cow::Borrowed(_)));
    }

    #[test]
    fn test_escaped_struct_simple() {
        let bytes = b"Hello World";
        let escaped = Escaped(bytes);
        assert_eq!(escaped.to_string(), "Hello World");
    }

    #[test]
    fn test_escaped_struct_ansi_codes() {
        let bytes = b"\x1b[31mRed\x1b[0m \x1b[32mGreen\x1b[0m";
        let escaped = Escaped(bytes);
        assert_eq!(escaped.to_string(), "Red Green");
    }

    #[test]
    fn escaped_strips_terminal_control_sequence_families() {
        for input in [
            "\x1b[1;31mvisible\x1b[0m",
            "\x1b[2J\x1b[Hvisible\x1b[K",
            "\u{9b}31mvisible\u{9b}0m",
            "\x1b]0;window title\x07visible",
            "\x1b]8;;https://example.invalid\x1b\\visible\x1b]8;;\x1b\\",
            "\x1b]8;;https://example.invalid\x07visible\x1b]8;;\x07",
            "\x1bPdevice data\x1b\\visible",
            "\x1b(0\x1b)Bvisible",
        ] {
            assert_eq!(Escaped(input.as_bytes()).to_string(), "visible", "{input:?}");
        }
    }

    #[test]
    fn escaped_preserves_unicode_and_whitespace_around_controls() {
        let input = "\x1b[32m日本語 🔑\x1b[0m\r\n\t\u{a0}\0\u{7f}\u{85}";
        assert_eq!(
            Escaped(input.as_bytes()).to_string(),
            "日本語 🔑\r\n\t\u{a0}\\u{0}\\u{7f}\u{85}"
        );
        assert_eq!(Escaped(b"\x1b[31m\xff\x1b[0m").to_string(), "\u{fffd}");
    }

    #[test]
    fn escaped_handles_incomplete_and_unrecognized_sequences() {
        for (input, expected) in [
            ("text\x1b", "text"),
            ("text\x1b[", "text["),
            ("text\x1b[?", "text[?"),
            ("text\x1b]unfinished title", "text"),
            ("text\x1bPunfinished data", "text"),
            ("text\x1b☃", "text☃"),
            ("text\u{80}", "text\\u{80}"),
        ] {
            assert_eq!(Escaped(input.as_bytes()).to_string(), expected, "{input:?}");
        }
    }

    #[test]
    fn escaped_propagates_formatting_errors() {
        struct Reject;

        impl std::fmt::Write for Reject {
            fn write_str(&mut self, _: &str) -> std::fmt::Result {
                Err(std::fmt::Error)
            }
        }

        assert!(std::fmt::write(&mut Reject, format_args!("{}", Escaped(b"\x1b[31mred"))).is_err());
    }

    #[test]
    fn test_escaped_struct_invalid_utf8() {
        let bytes = b"Hello\xFF\xFEWorld";
        let escaped = Escaped(bytes);
        assert_eq!(escaped.to_string(), "Hello\u{FFFD}\u{FFFD}World");
    }

    #[test]
    fn test_escaped_struct_empty() {
        let bytes = b"";
        let escaped = Escaped(bytes);
        assert_eq!(escaped.to_string(), "");
    }
}

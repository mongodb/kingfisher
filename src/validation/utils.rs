use crate::validation::SerializableCaptures;

// Re-export from the scanner crate so the rest of this module can use it.
pub use kingfisher_scanner::validation::{
    check_url_resolvable, check_url_resolvable_sync, find_closest_variable, is_ssrf_safe_ip,
};

fn collapse_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_was_whitespace = false;

    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_was_whitespace {
                out.push(' ');
                prev_was_whitespace = true;
            }
        } else {
            out.push(ch);
            prev_was_whitespace = false;
        }
    }

    out.trim().to_string()
}

fn decode_common_html_entities(input: &str) -> String {
    let mut decoded = input.to_string();
    const ENTITY_REPLACEMENTS: [(&str, &str); 8] = [
        ("&nbsp;", " "),
        ("&#160;", " "),
        ("&amp;", "&"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#34;", "\""),
        ("&#39;", "'"),
    ];

    for (entity, replacement) in ENTITY_REPLACEMENTS {
        decoded = decoded.replace(entity, replacement);
    }

    decoded
}

fn is_skipped_html_tag(tag_name: &str) -> bool {
    tag_name.eq_ignore_ascii_case("script")
        || tag_name.eq_ignore_ascii_case("style")
        || tag_name.eq_ignore_ascii_case("noscript")
        || tag_name.eq_ignore_ascii_case("template")
}

/// Find the byte index of the closing `>` of an HTML tag starting at `start` (pointing at `<`),
/// ignoring `>` inside single- or double-quoted attribute values.
fn find_html_tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut quote: u8 = 0;
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn push_text_chunk(out: &mut String, text: &str) {
    let chunk = text.trim();
    if !chunk.is_empty() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(chunk);
    }
}

/// Returns true when `<` at `lt` begins an HTML tag, declaration, or processing instruction
/// rather than literal text (such as `balance < 5`).
fn is_html_markup_open(bytes: &[u8], lt: usize) -> bool {
    match bytes.get(lt + 1).copied() {
        Some(b) if b.is_ascii_alphabetic() => true,
        Some(b'/') | Some(b'?') => bytes.get(lt + 2).is_some_and(u8::is_ascii_alphabetic),
        Some(b'!') => bytes.get(lt + 2).is_some_and(|b| b.is_ascii_alphabetic() || *b == b'['),
        _ => false,
    }
}

/// If `<` at `lt` begins the closing tag for `target` (e.g. `</script>`), returns the byte
/// index of its closing `>`.
fn find_matching_closing_tag_end(bytes: &[u8], lt: usize, target: &str) -> Option<usize> {
    if bytes.get(lt + 1) != Some(&b'/') {
        return None;
    }
    let name_start = lt + 2;
    let name_end = name_start + target.len();
    let name = bytes.get(name_start..name_end)?;
    if !name.eq_ignore_ascii_case(target.as_bytes()) {
        return None;
    }
    match bytes.get(name_end).copied() {
        Some(b'>') => Some(name_end),
        Some(b) if b.is_ascii_whitespace() || b == b'/' => {
            memchr::memchr(b'>', &bytes[name_end..]).map(|rel| name_end + rel)
        }
        _ => None,
    }
}

fn strip_html_markup(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut text_start = 0;
    let mut skip_until: Option<&str> = None;

    while i < bytes.len() {
        let Some(rel_lt) = memchr::memchr(b'<', &bytes[i..]) else {
            break;
        };
        let lt = i + rel_lt;

        if let Some(target) = skip_until {
            if let Some(gt) = find_matching_closing_tag_end(bytes, lt, target) {
                skip_until = None;
                i = gt + 1;
                text_start = i;
            } else {
                i = lt + 1;
            }
            continue;
        }

        // HTML comment: `<!-- ... -->`
        if bytes[lt..].starts_with(b"<!--") {
            push_text_chunk(&mut out, &input[text_start..lt]);
            if let Some(end_rel) = input[lt + 4..].find("-->") {
                i = lt + 4 + end_rel + 3;
                text_start = i;
                continue;
            }
            text_start = bytes.len();
            break;
        }

        // CDATA section: `<![CDATA[ ... ]]>`
        if bytes[lt..].starts_with(b"<![CDATA[") {
            push_text_chunk(&mut out, &input[text_start..lt]);
            if let Some(end_rel) = input[lt + 9..].find("]]>") {
                i = lt + 9 + end_rel + 3;
                text_start = i;
                continue;
            }
            text_start = bytes.len();
            break;
        }

        if !is_html_markup_open(bytes, lt) {
            i = lt + 1;
            continue;
        }

        let Some(gt) = find_html_tag_end(bytes, lt) else {
            // Unclosed `<tag...`: keep the remaining text literally.
            break;
        };

        push_text_chunk(&mut out, &input[text_start..lt]);

        let inside = input[lt + 1..gt].trim();
        let is_closing = inside.starts_with('/');
        let name_slice = inside.trim_start_matches('/');
        let name_end = name_slice
            .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
            .unwrap_or(name_slice.len());
        let tag_name = &name_slice[..name_end];

        if !is_closing && !inside.ends_with('/') && is_skipped_html_tag(tag_name) {
            skip_until = Some(tag_name);
        }

        i = gt + 1;
        text_start = i;
    }

    if skip_until.is_none() && text_start < bytes.len() {
        push_text_chunk(&mut out, &input[text_start..]);
    }

    collapse_whitespace(&decode_common_html_entities(&out))
}

/// Formats validation response text for report output.
///
/// When `strip_html` is true, HTML markup is stripped and common entities are decoded before
/// optional truncation.
pub fn format_response_body_for_display(body: &str, max_len: usize, strip_html: bool) -> String {
    // A zero limit requests the entire body. For plain text, only copy the
    // displayed prefix, even if the original response is large.
    let end =
        |text: &str| if max_len == 0 { text.len() } else { text.floor_char_boundary(max_len) };
    if !strip_html {
        return body[..end(body)].to_owned();
    }
    let mut rendered = strip_html_markup(body);
    rendered.truncate(end(&rendered));
    rendered
}

/// Return (NAME, value, start, end) for the captures we care about.
///
/// * Named captures keep their (upper-cased) name
/// * Keep only the first named `TOKEN` capture
/// * If there is no named `TOKEN`, call the first unnamed capture `TOKEN`
pub fn process_captures(captures: &SerializableCaptures) -> Vec<(String, String, usize, usize)> {
    let mut saw_unnamed = false;
    let mut saw_token = false;
    let has_named_token = captures
        .captures
        .iter()
        .any(|capture| capture.name.is_some_and(|name| name.eq_ignore_ascii_case("TOKEN")));

    captures
        .captures
        .iter()
        .filter_map(|cap| {
            if let Some(name) = &cap.name {
                if name.eq_ignore_ascii_case("TOKEN") {
                    if saw_token {
                        return None;
                    }
                    saw_token = true;
                }
                Some((name.to_uppercase(), cap.raw_value().to_string(), cap.start, cap.end))
            } else if !has_named_token && !saw_unnamed {
                saw_unnamed = true;
                Some(("TOKEN".to_string(), cap.raw_value().to_string(), cap.start, cap.end))
            } else {
                // Ignore any additional unnamed captures (e.g., from unintended groups)
                None
            }
        })
        .collect()
}

// -----------------------------------------------------------------------------
// tests
// -----------------------------------------------------------------------------
//
#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::{SerializableCapture, SerializableCaptures};
    use kingfisher_core::url::Url;
    use smallvec::smallvec;

    #[test]
    fn single_unnamed_capture_is_returned() {
        let captures = SerializableCaptures {
            captures: smallvec![SerializableCapture {
                name: None,
                match_number: 0, // This test is for a rule with *no* explicit captures
                start: 1,
                end: 4,
                value: "abc".into(),
            }],
        };
        let result = process_captures(&captures);
        assert_eq!(result, vec![("TOKEN".to_string(), "abc".to_string(), 1usize, 4usize)]);
    }

    #[test]
    fn named_token_suppresses_unnamed_token_fallback() {
        let captures = SerializableCaptures {
            captures: smallvec![
                SerializableCapture {
                    name: Some("TOKEN"),
                    match_number: 2,
                    start: 2,
                    end: 4,
                    value: "cd".into(),
                },
                SerializableCapture {
                    name: None,
                    match_number: 1,
                    start: 0,
                    end: 2,
                    value: "ab".into()
                },
            ],
        };

        assert_eq!(
            process_captures(&captures),
            vec![("TOKEN".to_string(), "cd".to_string(), 2usize, 4usize)]
        );
    }
    #[test]
    fn includes_whole_match_when_multiple() {
        let captures = SerializableCaptures {
            captures: smallvec![
                SerializableCapture {
                    name: None,
                    match_number: 1,
                    start: 1,
                    end: 4,
                    value: "bcd".into(),
                },
                SerializableCapture {
                    name: Some("foo"),
                    match_number: 2,
                    start: 1,
                    end: 4,
                    value: "bcd".into(),
                },
            ],
        };
        let result = process_captures(&captures);

        // The first unnamed capture ("bcd") becomes "TOKEN".
        assert_eq!(
            result,
            vec![
                ("TOKEN".to_string(), "bcd".to_string(), 1usize, 4usize),
                ("FOO".to_string(), "bcd".to_string(), 1usize, 4usize),
            ]
        );
    }

    #[test]
    fn includes_whole_match_and_unnamed_groups() {
        let captures = SerializableCaptures {
            captures: smallvec![
                SerializableCapture {
                    name: Some("foo"),
                    match_number: 1,
                    start: 0,
                    end: 2,
                    value: "aa".into(),
                },
                SerializableCapture {
                    name: None,
                    match_number: 2,
                    start: 4,
                    end: 6,
                    value: "cc".into(),
                },
            ],
        };
        let result = process_captures(&captures);

        // The unnamed capture becomes TOKEN alongside the named FOO capture.
        assert_eq!(
            result,
            vec![
                ("FOO".to_string(), "aa".to_string(), 0usize, 2usize),
                ("TOKEN".to_string(), "cc".to_string(), 4usize, 6usize),
            ]
        );
    }

    #[test]
    fn prefers_closest_preceding_variable() {
        let captures = vec![
            ("TOKEN".to_string(), "secret".to_string(), 75usize, 115usize),
            ("AKID".to_string(), "preceding".to_string(), 30usize, 50usize),
            ("AKID".to_string(), "following".to_string(), 180usize, 200usize),
        ];

        let result = find_closest_variable(&captures, "secret", "TOKEN", "AKID").unwrap();

        assert_eq!(result, "preceding".to_string());
    }

    #[test]
    fn falls_back_to_following_when_no_preceding() {
        let captures = vec![
            ("TOKEN".to_string(), "secret".to_string(), 10usize, 50usize),
            ("AKID".to_string(), "after".to_string(), 60usize, 80usize),
        ];

        let result = find_closest_variable(&captures, "secret", "TOKEN", "AKID").unwrap();

        assert_eq!(result, "after".to_string());
    }

    // ---- SSRF IP validation tests ----

    #[test]
    fn ssrf_rejects_loopback() {
        assert!(!is_ssrf_safe_ip(&"127.0.0.1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"::1".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_unspecified() {
        assert!(!is_ssrf_safe_ip(&"0.0.0.0".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"::".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_private_ranges() {
        assert!(!is_ssrf_safe_ip(&"10.0.0.1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"172.16.0.1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_link_local_and_metadata() {
        assert!(!is_ssrf_safe_ip(&"169.254.169.254".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"169.254.1.1".parse().unwrap()));
    }

    #[test]
    fn ssrf_accepts_public_ips() {
        assert!(is_ssrf_safe_ip(&"8.8.8.8".parse().unwrap()));
        assert!(is_ssrf_safe_ip(&"1.1.1.1".parse().unwrap()));
        assert!(is_ssrf_safe_ip(&"2606:4700::1111".parse().unwrap()));
        assert!(is_ssrf_safe_ip(&"64:ff9b::1.1.1.1".parse().unwrap()));
        assert!(is_ssrf_safe_ip(&"2002:0101:0101::1".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_ipv6_transition_and_discard_ranges() {
        assert!(!is_ssrf_safe_ip(&"64:ff9b::169.254.169.254".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"64:ff9b:1::1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"::ffff:0:127.0.0.1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"100::1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"2002:7f00:0001::1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip(&"2002:a9fe:a9fe::1".parse().unwrap()));
    }

    #[test]
    fn format_response_body_for_display_strips_html() {
        let html = r#"<!doctype html>
            <html>
              <head>
                <script>console.log("ignore");</script>
              </head>
              <body><h1>Hello &amp; goodbye</h1><p>World</p></body>
            </html>"#;

        let rendered = format_response_body_for_display(html, 0, true);

        assert_eq!(rendered, "Hello & goodbye World");
    }

    #[test]
    fn format_response_body_for_display_handles_comparisons_in_script_and_text() {
        let script_html =
            "<script>if (a < b) noop(); const c = \"<!--\";</script><p>Access denied</p>";
        assert_eq!(format_response_body_for_display(script_html, 0, true), "Access denied");

        let text_html = "<p>balance < 5 and limit > 0</p>";
        assert_eq!(
            format_response_body_for_display(text_html, 0, true),
            "balance < 5 and limit > 0"
        );

        let trailing = "<p>a<5 and trailing <";
        assert_eq!(format_response_body_for_display(trailing, 0, true), "a<5 and trailing <");
    }

    #[test]
    fn format_response_body_for_display_handles_deeply_nested_html() {
        let depth = 5000;
        let html = format!("{}leaf{}", "<div>".repeat(depth), "</div>".repeat(depth));
        let rendered = format_response_body_for_display(&html, 0, true);
        assert!(rendered.is_empty() || rendered == "leaf");
    }

    #[test]
    fn format_response_body_for_display_truncates_on_utf8_boundary() {
        let body = "é".repeat(10);
        let rendered = format_response_body_for_display(&body, 7, false);
        assert_eq!(rendered, "ééé");
    }

    #[test]
    fn check_url_resolvable_blocks_localhost() {
        let url = Url::parse("https://localhost/path").unwrap();
        let result = check_url_resolvable_sync(&url, false);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("SSRF protection"));
    }

    #[test]
    fn check_url_resolvable_allows_localhost_when_opted_in() {
        let url = Url::parse("https://localhost/path").unwrap();
        let result = check_url_resolvable_sync(&url, true);
        assert!(result.is_ok());
    }
}

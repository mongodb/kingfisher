use std::sync::LazyLock;

use tl::{Node, ParserOptions};

use crate::validation::SerializableCaptures;

// Re-export from the scanner crate so the rest of this module can use it.
pub use kingfisher_scanner::validation::{
    check_url_resolvable, find_closest_variable, is_ssrf_safe_ip,
};

static HTML_PARSER_OPTIONS: LazyLock<ParserOptions> = LazyLock::new(ParserOptions::default);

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

const MAX_HTML_TRAVERSAL_DEPTH: usize = 128;

fn extract_visible_text_from_html(input: &str) -> Option<String> {
    let dom = tl::parse(input, *HTML_PARSER_OPTIONS).ok()?;
    let parser = dom.parser();

    let mut out = String::new();
    let mut stack: Vec<(tl::NodeHandle, usize)> =
        dom.children().iter().rev().map(|&h| (h, 0usize)).collect();

    while let Some((handle, depth)) = stack.pop() {
        let Some(node) = handle.get(parser) else {
            continue;
        };
        match node {
            Node::Raw(raw) => {
                let chunk = raw.as_utf8_str();
                let chunk = chunk.trim();
                if !chunk.is_empty() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(chunk);
                }
            }
            Node::Comment(_) => {}
            Node::Tag(tag) => {
                let name = tag.name().as_utf8_str();
                if name.eq_ignore_ascii_case("script")
                    || name.eq_ignore_ascii_case("style")
                    || name.eq_ignore_ascii_case("noscript")
                    || name.eq_ignore_ascii_case("template")
                {
                    continue;
                }
                if depth >= MAX_HTML_TRAVERSAL_DEPTH {
                    continue;
                }
                let start = stack.len();
                for child in tag.children().top().iter() {
                    stack.push((*child, depth + 1));
                }
                stack[start..].reverse();
            }
        }
    }

    Some(collapse_whitespace(&decode_common_html_entities(&out)))
}

fn strip_html_markup(input: &str) -> String {
    extract_visible_text_from_html(input)
        .unwrap_or_else(|| collapse_whitespace(&decode_common_html_entities(input)))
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
    use reqwest::Url;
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

    #[tokio::test]
    async fn check_url_resolvable_blocks_localhost() {
        let url = Url::parse("https://localhost/path").unwrap();
        let result = check_url_resolvable(&url, false).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("SSRF protection"));
    }

    #[tokio::test]
    async fn check_url_resolvable_allows_localhost_when_opted_in() {
        let url = Url::parse("https://localhost/path").unwrap();
        let result = check_url_resolvable(&url, true).await;
        assert!(result.is_ok());
    }
}

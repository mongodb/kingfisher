use anyhow::Result;

use super::{Language, css, lexer};

const MAX_HTML_SUBTREE_DEPTH: usize = 32;
const MAX_HTML_TAG_TEXT_BYTES: usize = 64 * 1024;
const MAX_HTML_TOTAL_TEXT_BYTES: usize = 4 * 1024 * 1024;

enum HtmlNode<'a> {
    Raw(&'a str),
    Tag(HtmlTag<'a>),
}

struct HtmlTag<'a> {
    name: &'a str,
    attrs: Vec<(&'a str, Option<&'a str>)>,
    children: Vec<usize>,
}

pub(super) fn stream_context_candidates<F>(source: &[u8], sink: &mut F) -> Result<()>
where
    F: FnMut(&str) -> bool,
{
    let html = String::from_utf8_lossy(source);
    if html.trim().is_empty() {
        return Ok(());
    }

    let nodes = parse_html(&html);
    let mut total_flattened_bytes = 0usize;
    let mut stopped = false;

    for node in &nodes {
        if stopped {
            break;
        }
        let HtmlNode::Tag(tag) = node else {
            continue;
        };

        for &(key, value) in &tag.attrs {
            let Some(value) = value else {
                continue;
            };
            let candidate = format!("{key} = {value}");
            if !sink(&candidate) {
                return Ok(());
            }
        }

        if tag.name.eq_ignore_ascii_case("script") {
            let script_text = collect_raw_tag_text(tag, &nodes, source.len());
            let script_text = script_text.trim();
            if !script_text.is_empty() {
                lexer::stream_context_candidates(
                    script_text.as_bytes(),
                    &Language::JavaScript,
                    &mut |candidate| {
                        let cont = sink(candidate);
                        if !cont {
                            stopped = true;
                        }
                        cont
                    },
                )?;
            }
        } else if tag.name.eq_ignore_ascii_case("style") {
            let style_text = collect_raw_tag_text(tag, &nodes, source.len());
            let style_text = style_text.trim();
            if !style_text.is_empty() {
                css::stream_context_candidates(style_text.as_bytes(), &mut |candidate| {
                    let cont = sink(candidate);
                    if !cont {
                        stopped = true;
                    }
                    cont
                })?;
            }
        } else {
            let inner_text = text_without_embedded_code(tag, &nodes, &mut total_flattened_bytes);
            if !inner_text.is_empty() && !sink(&format!("{} = {inner_text}", tag.name)) {
                return Ok(());
            }
        }
    }

    Ok(())
}

fn is_void_element(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn parse_html<'a>(input: &'a str) -> Vec<HtmlNode<'a>> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut nodes: Vec<HtmlNode<'a>> = Vec::new();
    let mut open_stack: Vec<usize> = Vec::new();
    let mut pos = 0usize;

    while pos < len {
        let Some(rel_lt) = memchr::memchr(b'<', &bytes[pos..]) else {
            push_raw(&mut nodes, &open_stack, &input[pos..]);
            break;
        };
        let lt = pos + rel_lt;
        if lt > pos {
            push_raw(&mut nodes, &open_stack, &input[pos..lt]);
        }

        if lt + 1 >= len {
            push_raw(&mut nodes, &open_stack, &input[lt..]);
            break;
        }

        let next = bytes[lt + 1];
        // Comment: <!-- ... -->
        if bytes[lt..].starts_with(b"<!--") {
            pos = match find_subslice(&bytes[lt + 4..], b"-->") {
                Some(end) => lt + 4 + end + 3,
                None => len,
            };
            continue;
        }
        // Processing instruction / doctype / CDATA declaration: <!...> or <?...>
        if next == b'!' || next == b'?' {
            pos = match memchr::memchr(b'>', &bytes[lt + 2..]) {
                Some(end) => lt + 2 + end + 1,
                None => len,
            };
            continue;
        }
        // Closing tag: </name ...>
        if next == b'/' {
            let name_start = lt + 2;
            let mut cur = name_start;
            while cur < len && is_tag_name_byte(bytes[cur]) {
                cur += 1;
            }
            let close_name = &input[name_start..cur];
            let gt = match memchr::memchr(b'>', &bytes[cur..]) {
                Some(end) => cur + end + 1,
                None => len,
            };
            if !close_name.is_empty() {
                // Bounded search from top of stack so unmatched closing tags stay O(1) amortized.
                let search_floor = open_stack.len().saturating_sub(64);
                if let Some(rel) = open_stack[search_floor..].iter().rposition(|&idx| {
                    matches!(&nodes[idx], HtmlNode::Tag(t) if t.name.eq_ignore_ascii_case(close_name))
                }) {
                    open_stack.truncate(search_floor + rel);
                }
            }
            pos = gt;
            continue;
        }
        // Not a valid opening tag start: emit '<' as raw text and continue.
        if !next.is_ascii_alphabetic() {
            push_raw(&mut nodes, &open_stack, &input[lt..lt + 1]);
            pos = lt + 1;
            continue;
        }

        // Opening tag: <name attrs... [/]>
        let name_start = lt + 1;
        let mut cur = name_start;
        while cur < len && is_tag_name_byte(bytes[cur]) {
            cur += 1;
        }
        let tag_name = &input[name_start..cur];
        let (attrs, self_closing, tag_end) = parse_tag_attrs(input, cur);
        let tag_idx = nodes.len();
        nodes.push(HtmlNode::Tag(HtmlTag { name: tag_name, attrs, children: Vec::new() }));
        if let Some(&parent_idx) = open_stack.last()
            && let HtmlNode::Tag(parent) = &mut nodes[parent_idx]
        {
            parent.children.push(tag_idx);
        }
        pos = tag_end;

        if self_closing || is_void_element(tag_name) {
            continue;
        }

        // Raw-text elements (<script>, <style>) scan verbatim to their matching close tag.
        if tag_name.eq_ignore_ascii_case("script") || tag_name.eq_ignore_ascii_case("style") {
            let raw_start = pos;
            let (raw_end, after_close) = find_raw_close_tag(bytes, pos, tag_name.as_bytes());
            if raw_end > raw_start {
                let raw_idx = nodes.len();
                nodes.push(HtmlNode::Raw(&input[raw_start..raw_end]));
                if let HtmlNode::Tag(tag) = &mut nodes[tag_idx] {
                    tag.children.push(raw_idx);
                }
            }
            pos = after_close;
            continue;
        }

        open_stack.push(tag_idx);
    }

    nodes
}

fn push_raw<'a>(nodes: &mut Vec<HtmlNode<'a>>, open_stack: &[usize], text: &'a str) {
    if text.is_empty() {
        return;
    }
    let idx = nodes.len();
    nodes.push(HtmlNode::Raw(text));
    if let Some(&parent_idx) = open_stack.last()
        && let HtmlNode::Tag(parent) = &mut nodes[parent_idx]
    {
        parent.children.push(idx);
    }
}

fn is_tag_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.')
}

fn is_attr_name_byte(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'=' | b'>' | b'/' | b'<' | b'"' | b'\'')
}

fn parse_tag_attrs(input: &str, mut cur: usize) -> (Vec<(&str, Option<&str>)>, bool, usize) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut attrs = Vec::new();
    let mut self_closing = false;

    while cur < len {
        while cur < len && bytes[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if cur >= len {
            break;
        }
        if bytes[cur] == b'>' {
            cur += 1;
            break;
        }
        if bytes[cur] == b'/' {
            self_closing = true;
            cur += 1;
            if cur < len && bytes[cur] == b'>' {
                cur += 1;
                break;
            }
            continue;
        }

        let name_start = cur;
        while cur < len && is_attr_name_byte(bytes[cur]) {
            cur += 1;
        }
        if cur == name_start {
            cur += 1;
            continue;
        }
        let attr_name = &input[name_start..cur];

        while cur < len && bytes[cur].is_ascii_whitespace() {
            cur += 1;
        }
        let value = if cur < len && bytes[cur] == b'=' {
            cur += 1;
            while cur < len && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur < len && (bytes[cur] == b'"' || bytes[cur] == b'\'') {
                let quote = bytes[cur];
                cur += 1;
                let val_start = cur;
                let val_end = match memchr::memchr(quote, &bytes[cur..]) {
                    Some(rel) => {
                        cur += rel + 1;
                        val_start + rel
                    }
                    None => {
                        cur = len;
                        len
                    }
                };
                Some(&input[val_start..val_end])
            } else {
                let val_start = cur;
                while cur < len && !bytes[cur].is_ascii_whitespace() && bytes[cur] != b'>' {
                    cur += 1;
                }
                Some(&input[val_start..cur])
            }
        } else {
            None
        };
        attrs.push((attr_name, value));
    }

    (attrs, self_closing, cur)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    while let Some(rel) = memchr::memchr(first, &haystack[i..]) {
        let pos = i + rel;
        if pos + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

fn find_raw_close_tag(bytes: &[u8], start: usize, tag_name: &[u8]) -> (usize, usize) {
    let mut pos = start;
    let len = bytes.len();
    while let Some(rel) = memchr::memchr(b'<', &bytes[pos..]) {
        let lt = pos + rel;
        let name_start = lt + 2;
        if lt + 1 < len
            && bytes[lt + 1] == b'/'
            && name_start + tag_name.len() <= len
            && bytes[name_start..name_start + tag_name.len()].eq_ignore_ascii_case(tag_name)
        {
            let after_name = name_start + tag_name.len();
            if after_name >= len
                || bytes[after_name] == b'>'
                || bytes[after_name] == b'/'
                || bytes[after_name].is_ascii_whitespace()
            {
                let after_close = match memchr::memchr(b'>', &bytes[after_name..]) {
                    Some(gt) => after_name + gt + 1,
                    None => len,
                };
                return (lt, after_close);
            }
        }
        pos = lt + 1;
    }
    (len, len)
}

fn push_children_reversed(stack: &mut Vec<(usize, usize)>, tag: &HtmlTag<'_>, depth: usize) {
    let start = stack.len();
    stack.extend(tag.children.iter().map(|&idx| (idx, depth)));
    stack[start..].reverse();
}

fn collect_raw_tag_text(tag: &HtmlTag<'_>, nodes: &[HtmlNode<'_>], max_bytes: usize) -> String {
    let mut out = String::new();
    let mut stack = Vec::new();
    push_children_reversed(&mut stack, tag, 0);
    while let Some((idx, depth)) = stack.pop() {
        if out.len() >= max_bytes {
            break;
        }
        let Some(node) = nodes.get(idx) else {
            continue;
        };
        match node {
            HtmlNode::Raw(s) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if s.len() <= remaining {
                    out.push_str(s);
                } else {
                    let mut end = remaining;
                    while end > 0 && !s.is_char_boundary(end) {
                        end -= 1;
                    }
                    out.push_str(&s[..end]);
                    break;
                }
            }
            HtmlNode::Tag(child) if depth < MAX_HTML_SUBTREE_DEPTH => {
                push_children_reversed(&mut stack, child, depth + 1);
            }
            HtmlNode::Tag(_) => {}
        }
    }
    out
}

fn text_without_embedded_code(
    tag: &HtmlTag<'_>,
    nodes: &[HtmlNode<'_>],
    total_flattened_bytes: &mut usize,
) -> String {
    let mut text = String::new();
    if *total_flattened_bytes >= MAX_HTML_TOTAL_TEXT_BYTES {
        // Once the document-wide subtree flattening budget is exhausted, still
        // emit each tag's direct raw text in O(N) total work so deeply nested
        // secrets are never dropped.
        for &idx in &tag.children {
            if text.len() >= MAX_HTML_TAG_TEXT_BYTES {
                break;
            }
            if let Some(HtmlNode::Raw(raw)) = nodes.get(idx) {
                push_bounded(&mut text, raw, MAX_HTML_TAG_TEXT_BYTES);
            }
        }
        return text.trim().to_string();
    }

    collect_visible_text(tag, nodes, &mut text);
    *total_flattened_bytes = total_flattened_bytes.saturating_add(text.len());
    text.trim().to_string()
}

fn push_bounded(out: &mut String, s: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(out.len());
    if remaining == 0 {
        return;
    }
    if s.len() <= remaining {
        out.push_str(s);
    } else {
        let mut end = remaining;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
    }
}

fn collect_visible_text(tag: &HtmlTag<'_>, nodes: &[HtmlNode<'_>], out: &mut String) {
    let mut stack = Vec::new();
    push_children_reversed(&mut stack, tag, 0);

    while let Some((idx, depth)) = stack.pop() {
        if out.len() >= MAX_HTML_TAG_TEXT_BYTES {
            break;
        }
        let Some(node) = nodes.get(idx) else {
            continue;
        };

        match node {
            HtmlNode::Raw(raw) => {
                push_bounded(out, raw, MAX_HTML_TAG_TEXT_BYTES);
            }
            HtmlNode::Tag(child) if depth < MAX_HTML_SUBTREE_DEPTH => {
                if child.name.eq_ignore_ascii_case("script")
                    || child.name.eq_ignore_ascii_case("style")
                {
                    continue;
                }
                push_children_reversed(&mut stack, child, depth + 1);
            }
            HtmlNode::Tag(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deeply_nested_html_does_not_overflow_stack_and_keeps_innermost_secret() {
        let depth = 5_000;
        let mut html = String::with_capacity(depth * 11 + 64);
        for _ in 0..depth {
            html.push_str("<div>");
        }
        html.push_str("secret_token_value");
        for _ in 0..depth {
            html.push_str("</div>");
        }

        let mut found = false;
        stream_context_candidates(html.as_bytes(), &mut |candidate| {
            if candidate.contains("secret_token_value") {
                found = true;
            }
            true
        })
        .unwrap();
        assert!(found, "innermost secret text must still be extracted under deep nesting");
    }

    #[test]
    fn extracts_attrs_script_style_and_visible_text_without_comments() {
        let html = br#"<!DOCTYPE html>
<html>
  <!-- secret_in_comment = hidden -->
  <head>
    <style>.bg { background: url("https://example.com/?token=css_secret"); }</style>
    <script>const apiKey = "js_secret_val"; if (a < b) {}</script>
  </head>
  <body>
    <input type="hidden" data-token="attr_secret_val" disabled />
    <div id='box'>prefix <span>inner_secret_val</span></div>
  </body>
</html>"#;
        let mut out = Vec::new();
        stream_context_candidates(html, &mut |c| {
            out.push(c.to_string());
            true
        })
        .unwrap();
        assert!(out.iter().any(|c| c == "data-token = attr_secret_val"), "{out:?}");
        assert!(out.iter().any(|c| c.contains("js_secret_val")), "{out:?}");
        assert!(out.iter().any(|c| c.contains("css_secret")), "{out:?}");
        assert!(out.iter().any(|c| c == "span = inner_secret_val"), "{out:?}");
        assert!(out.iter().any(|c| c == "div = prefix inner_secret_val"), "{out:?}");
        assert!(!out.iter().any(|c| c.contains("secret_in_comment")), "{out:?}");
    }
}

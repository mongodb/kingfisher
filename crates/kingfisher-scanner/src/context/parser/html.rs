use anyhow::Result;
use tl::{HTMLTag, Node, NodeHandle, Parser, ParserOptions};

use super::{Language, css, lexer};

const MAX_HTML_SUBTREE_DEPTH: usize = 32;
const MAX_HTML_TAG_TEXT_BYTES: usize = 64 * 1024;
const MAX_HTML_TOTAL_TEXT_BYTES: usize = 4 * 1024 * 1024;

pub(super) fn stream_context_candidates<F>(source: &[u8], sink: &mut F) -> Result<()>
where
    F: FnMut(&str) -> bool,
{
    let html = String::from_utf8_lossy(source);
    if html.trim().is_empty() {
        return Ok(());
    }

    let dom = match tl::parse(&html, ParserOptions::default()) {
        Ok(dom) => dom,
        Err(_) => return Ok(()),
    };
    let parser = dom.parser();
    let mut total_flattened_bytes = 0usize;
    let mut stopped = false;

    for node in dom.nodes() {
        if stopped {
            break;
        }
        let Some(tag) = node.as_tag() else {
            continue;
        };
        let tag_name = tag.name().as_utf8_str().to_string();
        let normalized_tag_name = tag_name.to_ascii_lowercase();

        for (key, value) in tag.attributes().iter() {
            let Some(value) = value else {
                continue;
            };
            let candidate = format!("{key} = {value}");
            if !sink(&candidate) {
                return Ok(());
            }
        }

        match normalized_tag_name.as_str() {
            "script" => {
                let script_text = collect_raw_tag_text(tag, parser, source.len());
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
            }
            "style" => {
                let style_text = collect_raw_tag_text(tag, parser, source.len());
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
            }
            _ => {
                let inner_text =
                    text_without_embedded_code(tag, parser, &mut total_flattened_bytes);
                if !inner_text.is_empty() && !sink(&format!("{tag_name} = {inner_text}")) {
                    return Ok(());
                }
            }
        }
    }

    Ok(())
}

fn push_children_reversed(stack: &mut Vec<(NodeHandle, usize)>, tag: &HTMLTag<'_>, depth: usize) {
    let start = stack.len();
    stack.extend(tag.children().top().iter().map(|&h| (h, depth)));
    stack[start..].reverse();
}

fn collect_raw_tag_text(tag: &HTMLTag<'_>, parser: &Parser<'_>, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut stack = Vec::new();
    push_children_reversed(&mut stack, tag, 0);
    while let Some((handle, depth)) = stack.pop() {
        if out.len() >= max_bytes {
            break;
        }
        let Some(node) = handle.get(parser) else {
            continue;
        };
        match node {
            Node::Raw(raw) => {
                let s = raw.as_utf8_str();
                let remaining = max_bytes.saturating_sub(out.len());
                if s.len() <= remaining {
                    out.push_str(s.as_ref());
                } else {
                    let mut end = remaining;
                    while end > 0 && !s.is_char_boundary(end) {
                        end -= 1;
                    }
                    out.push_str(&s[..end]);
                    break;
                }
            }
            Node::Comment(_) => {}
            Node::Tag(child) if depth < MAX_HTML_SUBTREE_DEPTH => {
                push_children_reversed(&mut stack, child, depth + 1);
            }
            Node::Tag(_) => {}
        }
    }
    out
}

fn text_without_embedded_code(
    tag: &HTMLTag<'_>,
    parser: &Parser<'_>,
    total_flattened_bytes: &mut usize,
) -> String {
    let mut text = String::new();
    if *total_flattened_bytes >= MAX_HTML_TOTAL_TEXT_BYTES {
        // Once the document-wide subtree flattening budget is exhausted, still
        // emit each tag's direct raw text in O(N) total work so deeply nested
        // secrets are never dropped.
        for handle in tag.children().top().iter() {
            if text.len() >= MAX_HTML_TAG_TEXT_BYTES {
                break;
            }
            if let Some(Node::Raw(raw)) = handle.get(parser) {
                push_bounded(&mut text, raw.as_utf8_str().as_ref(), MAX_HTML_TAG_TEXT_BYTES);
            }
        }
        return text.trim().to_string();
    }

    collect_visible_text(tag, parser, &mut text);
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

fn collect_visible_text(tag: &HTMLTag<'_>, parser: &Parser<'_>, out: &mut String) {
    let mut stack = Vec::new();
    push_children_reversed(&mut stack, tag, 0);

    while let Some((handle, depth)) = stack.pop() {
        if out.len() >= MAX_HTML_TAG_TEXT_BYTES {
            break;
        }
        let Some(node) = handle.get(parser) else {
            continue;
        };

        match node {
            Node::Raw(raw) => {
                push_bounded(out, raw.as_utf8_str().as_ref(), MAX_HTML_TAG_TEXT_BYTES);
            }
            Node::Comment(_) => {}
            Node::Tag(child) if depth < MAX_HTML_SUBTREE_DEPTH => {
                let child_name = child.name().as_utf8_str();
                if child_name.eq_ignore_ascii_case("script")
                    || child_name.eq_ignore_ascii_case("style")
                {
                    continue;
                }
                push_children_reversed(&mut stack, child, depth + 1);
            }
            Node::Tag(_) => {}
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
}

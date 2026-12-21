use std::borrow::Cow;

use anyhow::Result;

pub(super) fn stream_context_candidates<F>(source: &[u8], sink: &mut F) -> Result<()>
where
    F: FnMut(&str) -> bool,
{
    let css = String::from_utf8_lossy(source);
    if css.trim().is_empty() {
        return Ok(());
    }

    let mut tokenizer = Tokenizer::new(&css);
    let mut stopped = false;
    parse_stylesheet(&mut tokenizer, sink, &mut stopped);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Decoded<'a> {
    text: Cow<'a, str>,
    raw: Option<&'a str>,
}

impl<'a> Decoded<'a> {
    fn borrowed(slice: &'a str) -> Self {
        Self { text: Cow::Borrowed(slice), raw: None }
    }

    fn from_owned(owned: String, raw_slice: &'a str) -> Self {
        let raw = (raw_slice != owned.as_str()).then_some(raw_slice);
        Self { text: Cow::Owned(owned), raw }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CssToken<'a> {
    Whitespace,
    Ident(Decoded<'a>),
    Function(Decoded<'a>),
    AtKeyword(Cow<'a, str>),
    Hash(Decoded<'a>),
    QuotedString(Decoded<'a>),
    UnquotedUrl(Decoded<'a>),
    Number(Cow<'a, str>),
    Percentage(Cow<'a, str>),
    Dimension(Cow<'a, str>),
    Colon,
    Semicolon,
    OpenParen,
    CloseParen,
    OpenBracket,
    CloseBracket,
    OpenCurly,
    CloseCurly,
    Delim(char),
}

struct Tokenizer<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> Tokenizer<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn peek_byte(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn peek_byte_at(&self, offset: usize) -> Option<u8> {
        self.input.as_bytes().get(self.pos + offset).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.rest().chars().next()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_comments(&mut self) {
        while self.rest().starts_with("/*") {
            self.pos += 2;
            if let Some(end) = self.rest().find("*/") {
                self.pos += end + 2;
            } else {
                self.pos = self.input.len();
            }
        }
    }

    fn is_valid_escape_at(&self, offset: usize) -> bool {
        if self.peek_byte_at(offset) != Some(b'\\') {
            return false;
        }
        !matches!(self.peek_byte_at(offset + 1), Some(b'\n' | b'\r' | 0x0c))
    }

    fn starts_ident_at(&self, offset: usize) -> bool {
        match self.peek_byte_at(offset) {
            Some(b'-') => match self.peek_byte_at(offset + 1) {
                Some(b'-') => true,
                Some(b'\\') => self.is_valid_escape_at(offset + 1),
                Some(b) => is_ident_start_byte(b),
                None => false,
            },
            Some(b'\\') => self.is_valid_escape_at(offset),
            Some(b) => is_ident_start_byte(b),
            None => false,
        }
    }

    fn starts_number(&self) -> bool {
        match self.peek_byte() {
            Some(b'+' | b'-') => match self.peek_byte_at(1) {
                Some(b) if b.is_ascii_digit() => true,
                Some(b'.') => self.peek_byte_at(2).is_some_and(|b| b.is_ascii_digit()),
                _ => false,
            },
            Some(b'.') => self.peek_byte_at(1).is_some_and(|b| b.is_ascii_digit()),
            Some(b) => b.is_ascii_digit(),
            None => false,
        }
    }

    fn consume_escape(&mut self) -> char {
        let mut hex = 0u32;
        let mut digits = 0u8;
        while digits < 6 {
            let Some(b) = self.peek_byte() else { break };
            let Some(d) = (b as char).to_digit(16) else { break };
            hex = (hex << 4) | d;
            self.pos += 1;
            digits += 1;
        }
        if digits > 0 {
            if self.peek_byte() == Some(b'\r') && self.peek_byte_at(1) == Some(b'\n') {
                self.pos += 2;
            } else if self.peek_byte().is_some_and(is_css_whitespace) {
                self.pos += 1;
            }
            if hex == 0 || hex > 0x10FFFF {
                return '\u{FFFD}';
            }
            return char::from_u32(hex).unwrap_or('\u{FFFD}');
        }
        self.next_char().unwrap_or('\u{FFFD}')
    }

    fn consume_name(&mut self) -> Decoded<'a> {
        let start = self.pos;
        let mut owned: Option<String> = None;
        while let Some(b) = self.peek_byte() {
            if is_ident_byte(b) {
                let ch = self.next_char().unwrap();
                if let Some(buf) = &mut owned {
                    buf.push(ch);
                }
            } else if self.is_valid_escape_at(0) {
                let buf = owned.get_or_insert_with(|| self.input[start..self.pos].to_string());
                self.pos += 1;
                buf.push(self.consume_escape());
            } else {
                break;
            }
        }
        let raw_slice = &self.input[start..self.pos];
        match owned {
            Some(buf) => Decoded::from_owned(buf, raw_slice),
            None => Decoded::borrowed(raw_slice),
        }
    }

    fn consume_string(&mut self, quote: u8) -> Decoded<'a> {
        let start = self.pos;
        let mut owned: Option<String> = None;
        while let Some(b) = self.peek_byte() {
            if b == quote {
                let end = self.pos;
                self.pos += 1;
                let raw_slice = &self.input[start..end];
                return match owned {
                    Some(buf) => Decoded::from_owned(buf, raw_slice),
                    None => Decoded::borrowed(raw_slice),
                };
            }
            if matches!(b, b'\n' | b'\r' | 0x0c) {
                break;
            }
            if b == b'\\' {
                let buf = owned.get_or_insert_with(|| self.input[start..self.pos].to_string());
                self.pos += 1;
                match self.peek_byte() {
                    None => break,
                    Some(b'\r') => {
                        self.pos += if self.peek_byte_at(1) == Some(b'\n') { 2 } else { 1 };
                    }
                    Some(b'\n' | 0x0c) => {
                        self.pos += 1;
                    }
                    Some(_) => buf.push(self.consume_escape()),
                }
                continue;
            }
            let ch = self.next_char().unwrap();
            if let Some(buf) = &mut owned {
                buf.push(ch);
            }
        }
        let raw_slice = &self.input[start..self.pos];
        match owned {
            Some(buf) => Decoded::from_owned(buf, raw_slice),
            None => Decoded::borrowed(raw_slice),
        }
    }

    fn consume_unquoted_url(&mut self) -> Decoded<'a> {
        while self.peek_byte().is_some_and(is_css_whitespace) {
            self.pos += 1;
        }
        let start = self.pos;
        let mut owned: Option<String> = None;
        while let Some(b) = self.peek_byte() {
            if b == b')' {
                let end = self.pos;
                self.pos += 1;
                let raw_slice = &self.input[start..end];
                return match owned {
                    Some(buf) => Decoded::from_owned(buf, raw_slice),
                    None => Decoded::borrowed(raw_slice),
                };
            }
            if is_css_whitespace(b) {
                let end = self.pos;
                while self.peek_byte().is_some_and(is_css_whitespace) {
                    self.pos += 1;
                }
                if self.peek_byte() == Some(b')') {
                    self.pos += 1;
                }
                let raw_slice = &self.input[start..end];
                return match owned {
                    Some(buf) => Decoded::from_owned(buf, raw_slice),
                    None => Decoded::borrowed(raw_slice),
                };
            }
            if b == b'\\' && self.is_valid_escape_at(0) {
                let buf = owned.get_or_insert_with(|| self.input[start..self.pos].to_string());
                self.pos += 1;
                buf.push(self.consume_escape());
                continue;
            }
            let ch = self.next_char().unwrap();
            if let Some(buf) = &mut owned {
                buf.push(ch);
            }
        }
        let raw_slice = &self.input[start..self.pos];
        match owned {
            Some(buf) => Decoded::from_owned(buf, raw_slice),
            None => Decoded::borrowed(raw_slice),
        }
    }

    fn consume_number_slice(&mut self) -> &'a str {
        let start = self.pos;
        if matches!(self.peek_byte(), Some(b'+' | b'-')) {
            self.pos += 1;
        }
        while self.peek_byte().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.peek_byte() == Some(b'.')
            && self.peek_byte_at(1).is_some_and(|b| b.is_ascii_digit())
        {
            self.pos += 2;
            while self.peek_byte().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek_byte(), Some(b'e' | b'E')) {
            let exp_offset = if matches!(self.peek_byte_at(1), Some(b'+' | b'-')) { 2 } else { 1 };
            if self.peek_byte_at(exp_offset).is_some_and(|b| b.is_ascii_digit()) {
                self.pos += exp_offset + 1;
                while self.peek_byte().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
        }
        &self.input[start..self.pos]
    }

    fn next_token(&mut self) -> Option<CssToken<'a>> {
        self.skip_comments();
        let b = self.peek_byte()?;
        if is_css_whitespace(b) {
            while self.peek_byte().is_some_and(is_css_whitespace) {
                self.pos += 1;
            }
            return Some(CssToken::Whitespace);
        }
        match b {
            b'"' | b'\'' => {
                self.pos += 1;
                Some(CssToken::QuotedString(self.consume_string(b)))
            }
            b':' => {
                self.pos += 1;
                Some(CssToken::Colon)
            }
            b';' => {
                self.pos += 1;
                Some(CssToken::Semicolon)
            }
            b'(' => {
                self.pos += 1;
                Some(CssToken::OpenParen)
            }
            b')' => {
                self.pos += 1;
                Some(CssToken::CloseParen)
            }
            b'[' => {
                self.pos += 1;
                Some(CssToken::OpenBracket)
            }
            b']' => {
                self.pos += 1;
                Some(CssToken::CloseBracket)
            }
            b'{' => {
                self.pos += 1;
                Some(CssToken::OpenCurly)
            }
            b'}' => {
                self.pos += 1;
                Some(CssToken::CloseCurly)
            }
            b'#' => {
                self.pos += 1;
                if self.peek_byte().is_some_and(is_ident_byte) || self.is_valid_escape_at(0) {
                    Some(CssToken::Hash(self.consume_name()))
                } else {
                    Some(CssToken::Delim('#'))
                }
            }
            b'@' => {
                self.pos += 1;
                if self.starts_ident_at(0) {
                    let name = self.consume_name();
                    Some(CssToken::AtKeyword(name.text))
                } else {
                    Some(CssToken::Delim('@'))
                }
            }
            _ if self.starts_number() => {
                let num = self.consume_number_slice();
                if self.starts_ident_at(0) {
                    let unit = self.consume_name();
                    Some(CssToken::Dimension(Cow::Owned(format!("{num}{}", unit.text))))
                } else if self.peek_byte() == Some(b'%') {
                    self.pos += 1;
                    Some(CssToken::Percentage(Cow::Borrowed(
                        &self.input[self.pos - num.len() - 1..self.pos],
                    )))
                } else {
                    Some(CssToken::Number(Cow::Borrowed(num)))
                }
            }
            _ if self.starts_ident_at(0) => {
                let name = self.consume_name();
                if self.peek_byte() == Some(b'(') {
                    self.pos += 1;
                    if name.text.eq_ignore_ascii_case("url") {
                        let mut look = self.pos;
                        while self
                            .input
                            .as_bytes()
                            .get(look)
                            .copied()
                            .is_some_and(is_css_whitespace)
                        {
                            look += 1;
                        }
                        if !matches!(self.input.as_bytes().get(look), Some(b'"' | b'\'')) {
                            return Some(CssToken::UnquotedUrl(self.consume_unquoted_url()));
                        }
                    }
                    Some(CssToken::Function(name))
                } else {
                    Some(CssToken::Ident(name))
                }
            }
            _ => Some(CssToken::Delim(self.next_char().unwrap())),
        }
    }
}

#[inline]
fn is_css_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

#[inline]
fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b >= 0x80
}

const MAX_NESTING_DEPTH: usize = 64;

fn skip_balanced_block(tokenizer: &mut Tokenizer<'_>, close: CssToken<'static>) {
    let mut expected = vec![close];
    while let Some(tok) = tokenizer.next_token() {
        if expected.last() == Some(&tok) {
            expected.pop();
            if expected.is_empty() {
                return;
            }
            continue;
        }
        match tok {
            CssToken::OpenParen | CssToken::Function(_) => expected.push(CssToken::CloseParen),
            CssToken::OpenBracket => expected.push(CssToken::CloseBracket),
            CssToken::OpenCurly => expected.push(CssToken::CloseCurly),
            _ => {}
        }
    }
}

fn should_parse_at_rule_block(name: &str) -> bool {
    name.eq_ignore_ascii_case("media")
        || name.eq_ignore_ascii_case("supports")
        || name.eq_ignore_ascii_case("layer")
        || name.eq_ignore_ascii_case("container")
        || name.eq_ignore_ascii_case("scope")
        || name.eq_ignore_ascii_case("document")
        || name.eq_ignore_ascii_case("-webkit-document")
        || name.eq_ignore_ascii_case("-moz-document")
        || name.eq_ignore_ascii_case("starting-style")
        || name.eq_ignore_ascii_case("page")
        || name.eq_ignore_ascii_case("font-face")
        || name.eq_ignore_ascii_case("property")
        || name.eq_ignore_ascii_case("counter-style")
        || name.eq_ignore_ascii_case("font-palette-values")
        || name.eq_ignore_ascii_case("position-try")
        || name.eq_ignore_ascii_case("keyframes")
        || name.eq_ignore_ascii_case("-webkit-keyframes")
        || name.eq_ignore_ascii_case("-moz-keyframes")
}

fn handle_at_rule<F>(
    tokenizer: &mut Tokenizer<'_>,
    name: &str,
    stop_at_close_curly: bool,
    sink: &mut F,
    stopped: &mut bool,
    depth: usize,
) -> bool
where
    F: FnMut(&str) -> bool,
{
    let parse_block = should_parse_at_rule_block(name);
    while let Some(tok) = tokenizer.next_token() {
        match tok {
            CssToken::Semicolon => return false,
            CssToken::CloseCurly if stop_at_close_curly => return true,
            CssToken::OpenCurly => {
                if parse_block {
                    parse_rule_body(tokenizer, sink, stopped, depth + 1);
                } else {
                    skip_balanced_block(tokenizer, CssToken::CloseCurly);
                }
                return false;
            }
            CssToken::OpenParen | CssToken::Function(_) => {
                skip_balanced_block(tokenizer, CssToken::CloseParen);
            }
            CssToken::OpenBracket => skip_balanced_block(tokenizer, CssToken::CloseBracket),
            _ => {}
        }
    }
    false
}

fn parse_stylesheet<F>(tokenizer: &mut Tokenizer<'_>, sink: &mut F, stopped: &mut bool)
where
    F: FnMut(&str) -> bool,
{
    while !*stopped {
        let Some(tok) = tokenizer.next_token() else { break };
        match tok {
            CssToken::Whitespace => {}
            CssToken::AtKeyword(name) => {
                handle_at_rule(tokenizer, &name, false, sink, stopped, 0);
            }
            CssToken::OpenCurly => parse_rule_body(tokenizer, sink, stopped, 0),
            _ => {
                if matches!(tok, CssToken::OpenParen | CssToken::Function(_)) {
                    skip_balanced_block(tokenizer, CssToken::CloseParen);
                } else if tok == CssToken::OpenBracket {
                    skip_balanced_block(tokenizer, CssToken::CloseBracket);
                }
                while let Some(next) = tokenizer.next_token() {
                    match next {
                        CssToken::OpenCurly => {
                            parse_rule_body(tokenizer, sink, stopped, 0);
                            break;
                        }
                        CssToken::OpenParen | CssToken::Function(_) => {
                            skip_balanced_block(tokenizer, CssToken::CloseParen);
                        }
                        CssToken::OpenBracket => {
                            skip_balanced_block(tokenizer, CssToken::CloseBracket);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
enum ValueNode<'a> {
    Token(CssToken<'a>),
    Function(Decoded<'a>, Vec<ValueNode<'a>>),
    Block(Vec<ValueNode<'a>>),
}

fn collect_nested_block<'a>(
    tokenizer: &mut Tokenizer<'a>,
    close: CssToken<'static>,
    depth: usize,
) -> Vec<ValueNode<'a>> {
    if depth >= MAX_NESTING_DEPTH {
        skip_balanced_block(tokenizer, close);
        return Vec::new();
    }
    let mut nodes = Vec::new();
    while let Some(tok) = tokenizer.next_token() {
        if tok == close {
            break;
        }
        match tok {
            CssToken::Function(name) => {
                let inner = collect_nested_block(tokenizer, CssToken::CloseParen, depth + 1);
                nodes.push(ValueNode::Function(name, inner));
            }
            CssToken::OpenParen => {
                let inner = collect_nested_block(tokenizer, CssToken::CloseParen, depth + 1);
                nodes.push(ValueNode::Block(inner));
            }
            CssToken::OpenBracket => {
                let inner = collect_nested_block(tokenizer, CssToken::CloseBracket, depth + 1);
                nodes.push(ValueNode::Block(inner));
            }
            CssToken::OpenCurly => {
                let inner = collect_nested_block(tokenizer, CssToken::CloseCurly, depth + 1);
                nodes.push(ValueNode::Block(inner));
            }
            other => nodes.push(ValueNode::Token(other)),
        }
    }
    nodes
}

fn parse_rule_body<F>(tokenizer: &mut Tokenizer<'_>, sink: &mut F, stopped: &mut bool, depth: usize)
where
    F: FnMut(&str) -> bool,
{
    if depth >= MAX_NESTING_DEPTH {
        skip_balanced_block(tokenizer, CssToken::CloseCurly);
        return;
    }
    while !*stopped {
        let Some(tok) = tokenizer.next_token() else { break };
        match tok {
            CssToken::Whitespace | CssToken::Semicolon => continue,
            CssToken::CloseCurly => return,
            CssToken::AtKeyword(name) => {
                if handle_at_rule(tokenizer, &name, true, sink, stopped, depth) {
                    return;
                }
                continue;
            }
            CssToken::Ident(name) => {
                let mut next = tokenizer.next_token();
                while matches!(next, Some(CssToken::Whitespace)) {
                    next = tokenizer.next_token();
                }
                match next {
                    Some(CssToken::Colon) => {
                        let mut nodes = Vec::new();
                        let mut hit_close_curly = false;
                        let mut nested_rule = false;
                        while let Some(vtok) = tokenizer.next_token() {
                            match vtok {
                                CssToken::Semicolon => break,
                                CssToken::CloseCurly => {
                                    hit_close_curly = true;
                                    break;
                                }
                                CssToken::OpenCurly if !name.text.starts_with("--") => {
                                    nested_rule = true;
                                    break;
                                }
                                CssToken::OpenCurly => {
                                    let inner = collect_nested_block(
                                        tokenizer,
                                        CssToken::CloseCurly,
                                        depth + 1,
                                    );
                                    nodes.push(ValueNode::Block(inner));
                                }
                                CssToken::Function(fname) => {
                                    let inner = collect_nested_block(
                                        tokenizer,
                                        CssToken::CloseParen,
                                        depth + 1,
                                    );
                                    nodes.push(ValueNode::Function(fname, inner));
                                }
                                CssToken::OpenParen => {
                                    let inner = collect_nested_block(
                                        tokenizer,
                                        CssToken::CloseParen,
                                        depth + 1,
                                    );
                                    nodes.push(ValueNode::Block(inner));
                                }
                                CssToken::OpenBracket => {
                                    let inner = collect_nested_block(
                                        tokenizer,
                                        CssToken::CloseBracket,
                                        depth + 1,
                                    );
                                    nodes.push(ValueNode::Block(inner));
                                }
                                other => nodes.push(ValueNode::Token(other)),
                            }
                        }
                        if nested_rule {
                            parse_rule_body(tokenizer, sink, stopped, depth + 1);
                        } else {
                            emit_declaration(&name, &nodes, sink, stopped);
                            if hit_close_curly {
                                return;
                            }
                        }
                    }
                    Some(CssToken::OpenCurly) => {
                        parse_rule_body(tokenizer, sink, stopped, depth + 1)
                    }
                    Some(CssToken::Semicolon) | None => {}
                    Some(CssToken::CloseCurly) => return,
                    Some(other) => {
                        if recover_rule_item(tokenizer, other, sink, stopped, depth) {
                            return;
                        }
                    }
                }
            }
            other => {
                if recover_rule_item(tokenizer, other, sink, stopped, depth) {
                    return;
                }
            }
        }
    }
}

fn recover_rule_item<F>(
    tokenizer: &mut Tokenizer<'_>,
    first: CssToken<'_>,
    sink: &mut F,
    stopped: &mut bool,
    depth: usize,
) -> bool
where
    F: FnMut(&str) -> bool,
{
    match first {
        CssToken::OpenCurly => {
            parse_rule_body(tokenizer, sink, stopped, depth + 1);
            return false;
        }
        CssToken::OpenParen | CssToken::Function(_) => {
            skip_balanced_block(tokenizer, CssToken::CloseParen);
        }
        CssToken::OpenBracket => skip_balanced_block(tokenizer, CssToken::CloseBracket),
        CssToken::Semicolon => return false,
        CssToken::CloseCurly => return true,
        _ => {}
    }
    while let Some(tok) = tokenizer.next_token() {
        match tok {
            CssToken::OpenCurly => {
                parse_rule_body(tokenizer, sink, stopped, depth + 1);
                return false;
            }
            CssToken::Semicolon => return false,
            CssToken::CloseCurly => return true,
            CssToken::OpenParen | CssToken::Function(_) => {
                skip_balanced_block(tokenizer, CssToken::CloseParen);
            }
            CssToken::OpenBracket => skip_balanced_block(tokenizer, CssToken::CloseBracket),
            _ => {}
        }
    }
    false
}

fn is_trailing_important(nodes: &[ValueNode<'_>], bang_idx: usize) -> bool {
    let mut i = bang_idx + 1;
    while matches!(nodes.get(i), Some(ValueNode::Token(CssToken::Whitespace))) {
        i += 1;
    }
    let Some(ValueNode::Token(CssToken::Ident(ident))) = nodes.get(i) else {
        return false;
    };
    if !ident.text.eq_ignore_ascii_case("important") {
        return false;
    }
    i += 1;
    while matches!(nodes.get(i), Some(ValueNode::Token(CssToken::Whitespace))) {
        i += 1;
    }
    i == nodes.len()
}

fn collect_node_values(node: &ValueNode<'_>, values: &mut Vec<String>, depth: usize) {
    if depth >= MAX_NESTING_DEPTH {
        return;
    }
    match node {
        ValueNode::Token(tok) => match tok {
            CssToken::QuotedString(decoded)
            | CssToken::UnquotedUrl(decoded)
            | CssToken::Ident(decoded)
            | CssToken::Hash(decoded) => {
                values.push(decoded.text.to_string());
                if let Some(raw) = decoded.raw {
                    values.push(raw.to_string());
                }
            }
            CssToken::Number(value) | CssToken::Percentage(value) | CssToken::Dimension(value) => {
                values.push(value.to_string());
            }
            _ => {}
        },
        ValueNode::Function(name, inner) => {
            values.push(format!("{}(", name.text));
            if let Some(raw) = name.raw {
                values.push(format!("{raw}("));
            }
            for child in inner {
                collect_node_values(child, values, depth + 1);
            }
        }
        ValueNode::Block(inner) => {
            for child in inner {
                collect_node_values(child, values, depth + 1);
            }
        }
    }
}

fn emit_declaration<F>(
    name: &Decoded<'_>,
    nodes: &[ValueNode<'_>],
    sink: &mut F,
    stopped: &mut bool,
) where
    F: FnMut(&str) -> bool,
{
    let mut values = Vec::new();
    let mut important = false;
    for (idx, node) in nodes.iter().enumerate() {
        if matches!(node, ValueNode::Token(CssToken::Delim('!')))
            && is_trailing_important(nodes, idx)
        {
            important = true;
            break;
        }
        collect_node_values(node, &mut values, 0);
    }

    if values.is_empty() && !important {
        return;
    }
    if values.is_empty() && important {
        values.push("important".to_string());
    }

    for value in &values {
        if *stopped {
            break;
        }
        let candidate = format!("{} = {value}", name.text);
        *stopped = !sink(&candidate);
    }
    if let Some(raw_name) = name.raw {
        for value in &values {
            if *stopped {
                break;
            }
            let candidate = format!("{raw_name} = {value}");
            *stopped = !sink(&candidate);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates(source: &[u8]) -> Vec<String> {
        let mut candidates = Vec::new();
        stream_context_candidates(source, &mut |candidate| {
            candidates.push(candidate.to_owned());
            true
        })
        .unwrap();
        candidates
    }

    #[test]
    fn collects_all_value_token_kinds_and_nested_blocks_in_order() {
        let source = br#"
            :root {
                password: "secret";
                url: url(https://example.test/token);
                quoted-url: url("https://example.test/quoted");
                ident: token;
                hash: #abc123;
                unrestricted-hash: #123abc;
                numbers: 12 25% 4px;
                calls: outer("nested", inner(2));
                blocks: ("paren" ["square"] {"curly"});
                &:hover { password: "hover"; }
            }
            .next { last: "after"; }
        "#;
        assert_eq!(
            candidates(source),
            [
                "password = secret",
                "url = https://example.test/token",
                "quoted-url = url(",
                "quoted-url = https://example.test/quoted",
                "ident = token",
                "hash = abc123",
                "unrestricted-hash = 123abc",
                "numbers = 12",
                "numbers = 25%",
                "numbers = 4px",
                "calls = outer(",
                "calls = nested",
                "calls = inner(",
                "calls = 2",
                "blocks = paren",
                "blocks = square",
                "blocks = curly",
                "password = hover",
                "last = after",
            ]
        );
    }

    #[test]
    fn decodes_owned_escaped_strings_and_preserves_important_handling() {
        let source = br#"
            :root {
                --api\2d key: "sec\72 et";
                --id: to\6b en;
                --quoted-url: url("https://example.test/\74 oken");
                --hash: #\61 bc;
                --escaped-fn: f\6f o("v\61 lue");
                priority: "kept" ! IMPORTANT;
                only: !important;
            }
        "#;
        assert_eq!(
            candidates(source),
            [
                "--api-key = secret",
                "--api-key = sec\\72 et",
                "--api\\2d key = secret",
                "--api\\2d key = sec\\72 et",
                "--id = token",
                "--id = to\\6b en",
                "--quoted-url = url(",
                "--quoted-url = https://example.test/token",
                "--quoted-url = https://example.test/\\74 oken",
                "--hash = abc",
                "--hash = \\61 bc",
                "--escaped-fn = foo(",
                "--escaped-fn = f\\6f o(",
                "--escaped-fn = value",
                "--escaped-fn = v\\61 lue",
                "priority = kept",
                "only = important",
            ]
        );
    }

    #[test]
    fn failed_or_nonterminal_important_probes_advance_and_preserve_value_order() {
        let source = br#"
            body {
                mismatch: !not-important;
                before: !important other;
                after: other !important;
                repeated: !important !important;
                mixed: !important !not-important !important;
                double: !!important;
                last: "after all probes";
            }
        "#;
        assert_eq!(
            candidates(source),
            [
                "mismatch = not-important",
                "before = important",
                "before = other",
                "after = other",
                "repeated = important",
                "mixed = important",
                "mixed = not-important",
                "double = important",
                "last = after all probes",
            ]
        );
    }

    #[test]
    fn sink_can_stop_within_values_nested_rules_and_stylesheet_rules() {
        let source = br#"
            :root {
                first: outer("nested", inner(2));
                &:hover { second: "hover"; }
                third: "after";
            }
            .next { last: "final"; }
        "#;
        let all = candidates(source);
        assert_eq!(all.len(), 7);
        for limit in 1..=all.len() {
            let mut emitted = Vec::new();
            stream_context_candidates(source, &mut |candidate| {
                emitted.push(candidate.to_owned());
                emitted.len() < limit
            })
            .unwrap();
            assert_eq!(emitted, all[..limit]);
        }
    }

    #[test]
    fn parses_conditional_and_declaration_at_rules_while_ignoring_comments_and_imports() {
        let source = br#"
            @import url(https://example.test/ignored);
            @media screen { body { password: "in-media"; } }
            @supports (display: grid) { .card { token: "in-supports"; } }
            @layer base { :root { --api-key: "in-layer"; } }
            @font-face { src: url("https://example.test/font-secret"); }
            @property --secret { initial-value: "in-property"; }
            body {
                /* password: "ignored"; */
                password: "visible";
                broken;
                other: "after";
            }
        "#;
        assert_eq!(
            candidates(source),
            [
                "password = in-media",
                "token = in-supports",
                "--api-key = in-layer",
                "src = url(",
                "src = https://example.test/font-secret",
                "initial-value = in-property",
                "password = visible",
                "other = after",
            ]
        );
        for empty in [b"".as_slice(), b" \r\n\t", b"/* comment only */"] {
            assert!(candidates(empty).is_empty());
        }
        assert_eq!(candidates(b"body { token: \"invalid \xff\"; }"), ["token = invalid \u{fffd}"]);
    }

    #[test]
    fn deeply_nested_blocks_do_not_overflow_and_at_rule_preserves_next_rule() {
        // Deep nesting must not overflow the stack.
        let deep = format!("{}{}", "(".repeat(20_000), ")".repeat(20_000));
        assert!(candidates(deep.as_bytes()).is_empty());
        let deep_rules = format!("{}{}", "a{".repeat(5_000), "}".repeat(5_000));
        assert!(candidates(deep_rules.as_bytes()).is_empty());

        // An @-rule inside a rule block without trailing ';' must not eat the closing '}' and
        // swallow the following rule.
        let source = br#"
            .a { color: red; @foo bar }
            .b { secret: "kept"; }
        "#;
        assert_eq!(candidates(source), ["color = red", "secret = kept"]);
    }
}

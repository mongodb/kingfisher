//! Compact, pure-Rust Liquid template engine for Kingfisher rule validation,
//! revocation, and checksum templates.
//!
//! Provides a drop-in subset of the `liquid` / `liquid-core` API used across
//! `kingfisher-rules`, `kingfisher-scanner`, and the CLI without pulling in
//! `pest`, `time`, `kstring`, `itertools`, or default `regex` Unicode tables.

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    fmt,
    sync::Arc,
};

use serde::Serialize;

/// Error returned when parsing or rendering a Liquid template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    msg: String,
}

impl Error {
    /// Construct an error with the given message.
    pub fn with_msg(msg: impl Into<String>) -> Self {
        Self { msg: msg.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}

/// Result type for Liquid operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Data model types matching `liquid::model`.
pub mod model {
    use super::*;

    /// Key-value map of template variables.
    pub type Object = BTreeMap<String, Value>;

    /// Primitive Liquid scalar value.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Scalar {
        Str(String),
        Int(i64),
        Float(f64),
        Bool(bool),
    }

    impl Scalar {
        pub fn to_kstr(&self) -> Cow<'_, str> {
            match self {
                Self::Str(s) => Cow::Borrowed(s.as_str()),
                Self::Int(i) => Cow::Owned(i.to_string()),
                Self::Float(f) => Cow::Owned(format_float(*f)),
                Self::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
            }
        }

        pub fn to_integer(&self) -> Option<i64> {
            match self {
                Self::Int(i) => Some(*i),
                Self::Str(s) => s.trim().parse::<i64>().ok(),
                Self::Bool(_) | Self::Float(_) => None,
            }
        }

        pub fn to_float(&self) -> Option<f64> {
            match self {
                Self::Float(f) => Some(*f),
                Self::Int(i) => Some(*i as f64),
                Self::Str(s) => s.trim().parse::<f64>().ok(),
                Self::Bool(_) => None,
            }
        }

        pub fn to_bool(&self) -> Option<bool> {
            match self {
                Self::Bool(b) => Some(*b),
                _ => None,
            }
        }
    }

    impl fmt::Display for Scalar {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.to_kstr())
        }
    }

    impl Serialize for Scalar {
        fn serialize<S: serde::Serializer>(
            &self,
            serializer: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            match self {
                Self::Str(s) => serializer.serialize_str(s),
                Self::Int(i) => serializer.serialize_i64(*i),
                Self::Float(f) => serializer.serialize_f64(*f),
                Self::Bool(b) => serializer.serialize_bool(*b),
            }
        }
    }

    impl From<&str> for Scalar {
        fn from(v: &str) -> Self {
            Self::Str(v.to_owned())
        }
    }

    impl From<String> for Scalar {
        fn from(v: String) -> Self {
            Self::Str(v)
        }
    }

    impl From<Cow<'_, str>> for Scalar {
        fn from(v: Cow<'_, str>) -> Self {
            Self::Str(v.into_owned())
        }
    }

    impl From<i64> for Scalar {
        fn from(v: i64) -> Self {
            Self::Int(v)
        }
    }

    impl From<i32> for Scalar {
        fn from(v: i32) -> Self {
            Self::Int(i64::from(v))
        }
    }

    impl From<u32> for Scalar {
        fn from(v: u32) -> Self {
            Self::Int(i64::from(v))
        }
    }

    impl From<usize> for Scalar {
        fn from(v: usize) -> Self {
            Self::Int(v as i64)
        }
    }

    impl From<f64> for Scalar {
        fn from(v: f64) -> Self {
            Self::Float(v)
        }
    }

    impl From<bool> for Scalar {
        fn from(v: bool) -> Self {
            Self::Bool(v)
        }
    }

    /// Dynamically typed Liquid value.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Value {
        Scalar(Scalar),
        Array(Vec<Value>),
        Object(Object),
        Nil,
    }

    impl Value {
        pub fn scalar(v: impl Into<Scalar>) -> Self {
            Self::Scalar(v.into())
        }

        pub fn from_json(v: serde_json::Value) -> Self {
            match v {
                serde_json::Value::Null => Self::Nil,
                serde_json::Value::Bool(b) => Self::Scalar(Scalar::Bool(b)),
                serde_json::Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        Self::Scalar(Scalar::Int(i))
                    } else if let Some(u) = n.as_u64() {
                        if let Ok(i) = i64::try_from(u) {
                            Self::Scalar(Scalar::Int(i))
                        } else {
                            Self::Scalar(Scalar::Float(u as f64))
                        }
                    } else if let Some(f) = n.as_f64() {
                        Self::Scalar(Scalar::Float(f))
                    } else {
                        Self::Nil
                    }
                }
                serde_json::Value::String(s) => Self::Scalar(Scalar::Str(s)),
                serde_json::Value::Array(arr) => {
                    Self::Array(arr.into_iter().map(Self::from_json).collect())
                }
                serde_json::Value::Object(map) => {
                    let mut out = Object::new();
                    for (k, v) in map {
                        out.insert(k, Self::from_json(v));
                    }
                    Self::Object(out)
                }
            }
        }

        pub(crate) fn is_truthy(&self) -> bool {
            !matches!(self, Self::Nil | Self::Scalar(Scalar::Bool(false)))
        }

        pub(crate) fn is_empty_value(&self) -> bool {
            match self {
                Self::Nil => true,
                Self::Scalar(Scalar::Str(s)) => s.is_empty(),
                Self::Array(a) => a.is_empty(),
                Self::Object(o) => o.is_empty(),
                Self::Scalar(_) => false,
            }
        }

        pub(crate) fn is_blank_value(&self) -> bool {
            match self {
                Self::Nil | Self::Scalar(Scalar::Bool(false)) => true,
                Self::Scalar(Scalar::Str(s)) => s.trim().is_empty(),
                Self::Array(a) => a.is_empty(),
                Self::Object(o) => o.is_empty(),
                Self::Scalar(_) => false,
            }
        }
    }

    impl Serialize for Value {
        fn serialize<S: serde::Serializer>(
            &self,
            serializer: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            match self {
                Self::Scalar(s) => s.serialize(serializer),
                Self::Array(arr) => arr.serialize(serializer),
                Self::Object(obj) => obj.serialize(serializer),
                Self::Nil => serializer.serialize_unit(),
            }
        }
    }

    /// Read-only view over a Liquid value.
    pub trait ValueView {
        fn to_kstr(&self) -> Cow<'_, str>;
        fn as_scalar(&self) -> Option<&Scalar>;
        fn as_object(&self) -> Option<&Object>;
        fn as_array(&self) -> Option<&[Value]>;
        fn is_nil(&self) -> bool;
        fn to_value(&self) -> Value;
    }

    impl ValueView for Value {
        fn to_kstr(&self) -> Cow<'_, str> {
            match self {
                Self::Scalar(s) => s.to_kstr(),
                Self::Nil => Cow::Borrowed(""),
                Self::Array(items) => {
                    let mut out = String::new();
                    for item in items {
                        out.push_str(&item.to_kstr());
                    }
                    Cow::Owned(out)
                }
                Self::Object(_) => Cow::Borrowed(""),
            }
        }

        fn as_scalar(&self) -> Option<&Scalar> {
            match self {
                Self::Scalar(s) => Some(s),
                _ => None,
            }
        }

        fn as_object(&self) -> Option<&Object> {
            match self {
                Self::Object(o) => Some(o),
                _ => None,
            }
        }

        fn as_array(&self) -> Option<&[Value]> {
            match self {
                Self::Array(a) => Some(a.as_slice()),
                _ => None,
            }
        }

        fn is_nil(&self) -> bool {
            matches!(self, Self::Nil)
        }

        fn to_value(&self) -> Value {
            self.clone()
        }
    }

    impl ValueView for Scalar {
        fn to_kstr(&self) -> Cow<'_, str> {
            Scalar::to_kstr(self)
        }

        fn as_scalar(&self) -> Option<&Scalar> {
            Some(self)
        }

        fn as_object(&self) -> Option<&Object> {
            None
        }

        fn as_array(&self) -> Option<&[Value]> {
            None
        }

        fn is_nil(&self) -> bool {
            false
        }

        fn to_value(&self) -> Value {
            Value::Scalar(self.clone())
        }
    }

    /// Convert any `Serialize` value into a Liquid `Value`.
    pub fn to_value<T: Serialize>(value: &T) -> Result<Value> {
        let json = serde_json::to_value(value).map_err(|e| Error::with_msg(e.to_string()))?;
        Ok(Value::from_json(json))
    }

    fn format_float(f: f64) -> String {
        if f.fract() == 0.0 && f.is_finite() { format!("{f:.1}") } else { f.to_string() }
    }
}

pub use model::{Object, Scalar, Value, ValueView};

/// Build a `liquid::Object` from a JSON-like literal: `object!({ "KEY": value })`.
#[macro_export]
macro_rules! liquid_object {
    ({ $($tt:tt)* }) => {{
        let json = $crate::__serde_json::json!({ $($tt)* });
        match $crate::liquid::model::Value::from_json(json) {
            $crate::liquid::model::Value::Object(map) => map,
            _ => unreachable!("liquid_object! always constructs an object"),
        }
    }};
}

pub use crate::liquid_object as object;

/// Runtime evaluation state passed to filters.
pub struct Runtime<'a> {
    globals: &'a Object,
    locals: Object,
    counters: HashMap<String, i64>,
}

impl<'a> Runtime<'a> {
    pub fn new(globals: &'a Object) -> Self {
        Self { globals, locals: Object::new(), counters: HashMap::new() }
    }

    fn get_root(&self, name: &str) -> Option<&Value> {
        self.locals.get(name).or_else(|| self.globals.get(name))
    }

    fn eval_expr(&self, expr: &Expression, strict: bool) -> Result<Value> {
        match &expr.inner {
            ExprInner::Literal(v) => Ok(v.clone()),
            ExprInner::Empty | ExprInner::Blank => Ok(Value::Nil),
            ExprInner::Range(start, end) => {
                let s = self.eval_expr(start, strict)?.as_scalar().and_then(Scalar::to_integer);
                let e = self.eval_expr(end, strict)?.as_scalar().and_then(Scalar::to_integer);
                match (s, e) {
                    (Some(s), Some(e)) => {
                        if e < s {
                            Ok(Value::Array(Vec::new()))
                        } else if e.abs_diff(s) >= 100_000 {
                            Err(Error::with_msg("Range exceeds maximum size"))
                        } else {
                            Ok(Value::Array((s..=e).map(Value::scalar).collect()))
                        }
                    }
                    _ => Err(Error::with_msg("Range bounds must be integers")),
                }
            }
            ExprInner::Var(path) => self.eval_var(path, strict),
        }
    }

    fn eval_var(&self, path: &VarPath, strict: bool) -> Result<Value> {
        let Some(mut current) = self.get_root(&path.root).cloned() else {
            return if strict {
                Err(Error::with_msg(format!("Unknown variable '{}'", path.root)))
            } else {
                Ok(Value::Nil)
            };
        };
        for seg in &path.segments {
            let key = match seg {
                PathSeg::Field(name) => Value::scalar(name.as_str()),
                PathSeg::Index(expr) => self.eval_expr(expr, strict)?,
            };
            match lookup_member(&current, &key) {
                Some(next) => current = next,
                None => {
                    return if strict {
                        Err(Error::with_msg("Unknown index"))
                    } else {
                        Ok(Value::Nil)
                    };
                }
            }
        }
        Ok(current)
    }
}

fn lookup_member(target: &Value, key: &Value) -> Option<Value> {
    match target {
        Value::Object(map) => {
            let name = key.to_kstr();
            if let Some(v) = map.get(name.as_ref()) {
                Some(v.clone())
            } else if name == "size" {
                Some(Value::scalar(map.len() as i64))
            } else {
                None
            }
        }
        Value::Array(items) => {
            if let Some(idx) = key.as_scalar().and_then(Scalar::to_integer) {
                let len = items.len() as i64;
                let resolved = if idx < 0 { len + idx } else { idx };
                if resolved >= 0 && (resolved as usize) < items.len() {
                    return Some(items[resolved as usize].clone());
                }
                return None;
            }
            match key.to_kstr().as_ref() {
                "size" => Some(Value::scalar(items.len() as i64)),
                "first" => Some(items.first().cloned().unwrap_or(Value::Nil)),
                "last" => Some(items.last().cloned().unwrap_or(Value::Nil)),
                _ => None,
            }
        }
        Value::Scalar(Scalar::Str(s)) => match key.to_kstr().as_ref() {
            "size" => Some(Value::scalar(s.chars().count() as i64)),
            _ => None,
        },
        _ => None,
    }
}

/// Parsed Liquid expression (literal, variable path, or range).
#[derive(Debug, Clone)]
pub struct Expression {
    inner: ExprInner,
}

#[derive(Debug, Clone)]
enum ExprInner {
    Literal(Value),
    Empty,
    Blank,
    Var(VarPath),
    Range(Box<Expression>, Box<Expression>),
}

#[derive(Debug, Clone)]
struct VarPath {
    root: String,
    segments: Vec<PathSeg>,
}

#[derive(Debug, Clone)]
enum PathSeg {
    Field(String),
    Index(Expression),
}

impl Expression {
    /// Construct a literal expression.
    pub fn with_literal(v: impl Into<Scalar>) -> Self {
        Self { inner: ExprInner::Literal(Value::scalar(v)) }
    }

    /// Evaluate the expression strictly (missing variables return an error).
    pub fn evaluate(&self, runtime: &Runtime<'_>) -> Result<Value> {
        runtime.eval_expr(self, true)
    }

    /// Evaluate the expression leniently (missing variables return `Value::Nil`).
    pub fn try_evaluate(&self, runtime: &Runtime<'_>) -> Value {
        runtime.eval_expr(self, false).unwrap_or(Value::Nil)
    }
}

/// Positional and keyword arguments parsed for a filter invocation.
pub struct FilterArguments {
    positional: std::vec::IntoIter<Expression>,
    keyword: Vec<(String, Expression)>,
}

impl FilterArguments {
    pub fn positional_len(&self) -> usize {
        self.positional.len()
    }

    pub fn keyword_len(&self) -> usize {
        self.keyword.len()
    }

    pub fn next_positional(&mut self) -> Option<Expression> {
        self.positional.next()
    }

    pub fn take_keyword(&mut self, name: &str) -> Option<Expression> {
        let pos = self.keyword.iter().position(|(k, _)| k == name)?;
        Some(self.keyword.remove(pos).1)
    }

    pub fn assert_empty(&self) -> Result<()> {
        if self.positional.len() > 0 {
            return Err(Error::with_msg("Unexpected positional filter argument"));
        }
        if !self.keyword.is_empty() {
            return Err(Error::with_msg("Unexpected keyword filter argument"));
        }
        Ok(())
    }
}

/// A compiled Liquid filter instance.
pub trait Filter: Send + Sync + fmt::Display + fmt::Debug {
    fn evaluate(&self, input: &dyn ValueView, runtime: &Runtime<'_>) -> Result<Value>;
}

/// Factory that validates and compiles filter arguments at template parse time.
pub trait ParseFilter: Send + Sync {
    fn name(&self) -> &str;
    fn parse(&self, args: FilterArguments) -> Result<Box<dyn Filter>>;
}

/// Builder for a configured Liquid [`Parser`].
#[derive(Clone, Default)]
pub struct ParserBuilder {
    filters: HashMap<String, Arc<dyn ParseFilter>>,
}

impl ParserBuilder {
    /// Create a builder pre-populated with standard Liquid filters.
    pub fn with_stdlib() -> Self {
        let mut builder = Self::default();
        stdlib::register_stdlib(&mut builder);
        builder
    }

    /// Register (or override) a filter parser.
    pub fn filter<P: ParseFilter + 'static>(mut self, parser: P) -> Self {
        self.filters.insert(parser.name().to_owned(), Arc::new(parser));
        self
    }

    /// Build an immutable [`Parser`].
    pub fn build(self) -> Result<Parser> {
        Ok(Parser { filters: Arc::new(self.filters) })
    }
}

/// Compiled Liquid parser with a fixed set of registered filters.
#[derive(Clone)]
pub struct Parser {
    filters: Arc<HashMap<String, Arc<dyn ParseFilter>>>,
}

impl Parser {
    /// Parse a Liquid template string into an executable [`Template`].
    pub fn parse(&self, source: &str) -> Result<Template> {
        let tokens = lex(source)?;
        let mut cursor = 0;
        let nodes = self.parse_block(&tokens, &mut cursor, &[])?;
        if cursor != tokens.len() {
            return Err(Error::with_msg("Unexpected trailing tag"));
        }
        Ok(Template { nodes })
    }

    fn parse_block(
        &self,
        tokens: &[Token],
        cursor: &mut usize,
        stop_tags: &[&str],
    ) -> Result<Vec<Node>> {
        let mut nodes = Vec::new();
        while *cursor < tokens.len() {
            match &tokens[*cursor] {
                Token::Text(t) => {
                    if !t.is_empty() {
                        nodes.push(Node::Text(t.clone()));
                    }
                    *cursor += 1;
                }
                Token::Output(src) => {
                    *cursor += 1;
                    let chain = self.parse_filter_chain(src)?;
                    nodes.push(Node::Output(chain));
                }
                Token::Tag(src) => {
                    let (tag_name, rest) = split_tag_name(src);
                    if stop_tags.contains(&tag_name) {
                        return Ok(nodes);
                    }
                    *cursor += 1;
                    match tag_name {
                        "assign" => {
                            let (name, expr_src) = parse_assign_header(rest)?;
                            let value = self.parse_filter_chain(expr_src)?;
                            nodes.push(Node::Assign { name, value });
                        }
                        "capture" => {
                            let name = rest.trim();
                            if !is_ident(name) {
                                return Err(Error::with_msg("Invalid capture variable name"));
                            }
                            let body = self.parse_block(tokens, cursor, &["endcapture"])?;
                            consume_tag(tokens, cursor, "endcapture")?;
                            nodes.push(Node::Capture { name: name.to_owned(), body });
                        }
                        "if" | "unless" => {
                            let negate = tag_name == "unless";
                            let first_cond = parse_condition(rest)?;
                            let first_body = self.parse_block(
                                tokens,
                                cursor,
                                &["elsif", "else", "endif", "endunless"],
                            )?;
                            let end_tag = if negate { "endunless" } else { "endif" };
                            let mut branches = vec![(
                                if negate {
                                    Condition::Not(Box::new(first_cond))
                                } else {
                                    first_cond
                                },
                                first_body,
                            )];
                            let mut else_branch = Vec::new();
                            loop {
                                match peek_tag(tokens, *cursor) {
                                    Some(("elsif", cond_src)) => {
                                        *cursor += 1;
                                        let cond = parse_condition(cond_src)?;
                                        let body = self.parse_block(
                                            tokens,
                                            cursor,
                                            &["elsif", "else", end_tag],
                                        )?;
                                        branches.push((cond, body));
                                    }
                                    Some(("else", _)) => {
                                        *cursor += 1;
                                        else_branch =
                                            self.parse_block(tokens, cursor, &[end_tag])?;
                                        consume_tag(tokens, cursor, end_tag)?;
                                        break;
                                    }
                                    Some((t, _)) if t == end_tag => {
                                        *cursor += 1;
                                        break;
                                    }
                                    _ => {
                                        return Err(Error::with_msg(format!(
                                            "Unclosed '{tag_name}' block"
                                        )));
                                    }
                                }
                            }
                            nodes.push(Node::If { branches, else_branch });
                        }
                        "case" => {
                            let expr = parse_single_expr(rest)?;
                            let mut whens = Vec::new();
                            let mut else_branch = Vec::new();
                            // Ignore whitespace/text before first when/else/endcase.
                            let _ =
                                self.parse_block(tokens, cursor, &["when", "else", "endcase"])?;
                            loop {
                                match peek_tag(tokens, *cursor) {
                                    Some(("when", vals_src)) => {
                                        *cursor += 1;
                                        let vals = parse_when_values(vals_src)?;
                                        let body = self.parse_block(
                                            tokens,
                                            cursor,
                                            &["when", "else", "endcase"],
                                        )?;
                                        whens.push((vals, body));
                                    }
                                    Some(("else", _)) => {
                                        *cursor += 1;
                                        else_branch =
                                            self.parse_block(tokens, cursor, &["endcase"])?;
                                        consume_tag(tokens, cursor, "endcase")?;
                                        break;
                                    }
                                    Some(("endcase", _)) => {
                                        *cursor += 1;
                                        break;
                                    }
                                    _ => return Err(Error::with_msg("Unclosed 'case' block")),
                                }
                            }
                            nodes.push(Node::Case { expr, whens, else_branch });
                        }
                        "for" => {
                            let spec = parse_for_header(rest)?;
                            let body = self.parse_block(tokens, cursor, &["else", "endfor"])?;
                            let mut else_branch = Vec::new();
                            if matches!(peek_tag(tokens, *cursor), Some(("else", _))) {
                                *cursor += 1;
                                else_branch = self.parse_block(tokens, cursor, &["endfor"])?;
                            }
                            consume_tag(tokens, cursor, "endfor")?;
                            nodes.push(Node::For {
                                var: spec.var,
                                iter: spec.iter,
                                limit: spec.limit,
                                offset: spec.offset,
                                reversed: spec.reversed,
                                body,
                                else_branch,
                            });
                        }
                        "increment" => {
                            let name = rest.trim();
                            if !is_ident(name) {
                                return Err(Error::with_msg("Invalid increment variable"));
                            }
                            nodes.push(Node::Increment(name.to_owned()));
                        }
                        "decrement" => {
                            let name = rest.trim();
                            if !is_ident(name) {
                                return Err(Error::with_msg("Invalid decrement variable"));
                            }
                            nodes.push(Node::Decrement(name.to_owned()));
                        }
                        "break" => nodes.push(Node::Break),
                        "continue" => nodes.push(Node::Continue),
                        other => {
                            return Err(Error::with_msg(format!("Unknown tag '{other}'")));
                        }
                    }
                }
            }
        }
        if !stop_tags.is_empty() {
            return Err(Error::with_msg("Unclosed block tag"));
        }
        Ok(nodes)
    }

    fn parse_filter_chain(&self, src: &str) -> Result<FilterChain> {
        let mut p = ExprParser::new(src);
        let initial = p.parse_expr()?;
        let mut filters = Vec::new();
        let mut first_is_default = false;
        loop {
            p.skip_ws();
            if !p.eat_char('|') {
                break;
            }
            p.skip_ws();
            let name = p.parse_filter_name()?;
            if filters.is_empty() && name == "default" {
                first_is_default = true;
            }
            p.skip_ws();
            let mut positional = Vec::new();
            let mut keyword = Vec::new();
            if p.eat_char(':') {
                p.skip_ws();
                if p.is_eof() || p.peek_char() == Some('|') {
                    return Err(Error::with_msg("Expected filter argument after ':'"));
                }
                loop {
                    p.skip_ws();
                    if let Some(kw) = p.try_parse_keyword_arg_name() {
                        p.skip_ws();
                        let val = p.parse_expr()?;
                        keyword.push((kw, val));
                    } else {
                        positional.push(p.parse_expr()?);
                    }
                    p.skip_ws();
                    if !p.eat_char(',') {
                        break;
                    }
                }
            }
            let factory = self
                .filters
                .get(&name)
                .ok_or_else(|| Error::with_msg(format!("Unknown filter '{name}'")))?;
            let args = FilterArguments { positional: positional.into_iter(), keyword };
            filters.push(factory.parse(args)?);
        }
        p.skip_ws();
        if !p.is_eof() {
            return Err(Error::with_msg("Unexpected trailing characters in expression"));
        }
        Ok(FilterChain { initial, filters, first_is_default })
    }
}

/// Compiled Liquid template ready for rendering.
pub struct Template {
    nodes: Vec<Node>,
}

impl Template {
    /// Render the template against the provided global variables.
    pub fn render(&self, globals: &Object) -> Result<String> {
        crate::liquid_filters::crypto::with_render_budget(|| {
            let mut runtime = Runtime::new(globals);
            let mut out = String::new();
            let _ = eval_nodes(&self.nodes, &mut runtime, &mut out)?;
            Ok(out)
        })
    }
}

enum Node {
    Text(String),
    Output(FilterChain),
    Assign {
        name: String,
        value: FilterChain,
    },
    Capture {
        name: String,
        body: Vec<Node>,
    },
    If {
        branches: Vec<(Condition, Vec<Node>)>,
        else_branch: Vec<Node>,
    },
    Case {
        expr: Expression,
        whens: Vec<(Vec<Expression>, Vec<Node>)>,
        else_branch: Vec<Node>,
    },
    For {
        var: String,
        iter: Expression,
        limit: Option<Expression>,
        offset: Option<Expression>,
        reversed: bool,
        body: Vec<Node>,
        else_branch: Vec<Node>,
    },
    Increment(String),
    Decrement(String),
    Break,
    Continue,
}

struct FilterChain {
    initial: Expression,
    filters: Vec<Box<dyn Filter>>,
    first_is_default: bool,
}

impl FilterChain {
    fn evaluate(&self, runtime: &Runtime<'_>) -> Result<Value> {
        let mut value = runtime.eval_expr(&self.initial, !self.first_is_default)?;
        for filter in &self.filters {
            value = filter.evaluate(&value, runtime)?;
        }
        Ok(value)
    }
}

#[derive(Debug, Clone)]
enum Condition {
    Truthy(Expression),
    Not(Box<Condition>),
    Compare(Expression, CmpOp, Expression),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
}

#[derive(Debug, Clone, Copy)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Normal,
    Break,
    Continue,
}

fn eval_nodes(nodes: &[Node], runtime: &mut Runtime<'_>, out: &mut String) -> Result<Flow> {
    for node in nodes {
        match node {
            Node::Text(text) => out.push_str(text),
            Node::Output(chain) => {
                let value = chain.evaluate(runtime)?;
                out.push_str(&value.to_kstr());
            }
            Node::Assign { name, value } => {
                let val = value.evaluate(runtime)?;
                runtime.locals.insert(name.clone(), val);
            }
            Node::Capture { name, body } => {
                let mut buf = String::new();
                let flow = eval_nodes(body, runtime, &mut buf)?;
                runtime.locals.insert(name.clone(), Value::scalar(buf));
                if flow != Flow::Normal {
                    return Ok(flow);
                }
            }
            Node::If { branches, else_branch } => {
                let mut matched = false;
                for (cond, body) in branches {
                    if eval_condition(cond, runtime)? {
                        matched = true;
                        let flow = eval_nodes(body, runtime, out)?;
                        if flow != Flow::Normal {
                            return Ok(flow);
                        }
                        break;
                    }
                }
                if !matched {
                    let flow = eval_nodes(else_branch, runtime, out)?;
                    if flow != Flow::Normal {
                        return Ok(flow);
                    }
                }
            }
            Node::Case { expr, whens, else_branch } => {
                let target = expr.try_evaluate(runtime);
                let mut matched = false;
                for (vals, body) in whens {
                    if vals.iter().any(|v| values_equal(&target, &v.try_evaluate(runtime))) {
                        matched = true;
                        let flow = eval_nodes(body, runtime, out)?;
                        if flow != Flow::Normal {
                            return Ok(flow);
                        }
                    }
                }
                if !matched {
                    let flow = eval_nodes(else_branch, runtime, out)?;
                    if flow != Flow::Normal {
                        return Ok(flow);
                    }
                }
            }
            Node::For { var, iter, limit, offset, reversed, body, else_branch } => {
                let mut items = match runtime.eval_expr(iter, false)? {
                    Value::Array(a) => a,
                    Value::Object(o) => o
                        .into_iter()
                        .map(|(k, v)| Value::Array(vec![Value::scalar(k), v]))
                        .collect(),
                    _ => Vec::new(),
                };
                if let Some(off_expr) = offset {
                    let off = off_expr
                        .try_evaluate(runtime)
                        .as_scalar()
                        .and_then(Scalar::to_integer)
                        .unwrap_or(0)
                        .max(0) as usize;
                    if off >= items.len() {
                        items.clear();
                    } else {
                        items.drain(..off);
                    }
                }
                if let Some(lim_expr) = limit {
                    let lim = lim_expr
                        .try_evaluate(runtime)
                        .as_scalar()
                        .and_then(Scalar::to_integer)
                        .unwrap_or(0)
                        .max(0) as usize;
                    items.truncate(lim);
                }
                if *reversed {
                    items.reverse();
                }
                if items.is_empty() {
                    let flow = eval_nodes(else_branch, runtime, out)?;
                    if flow != Flow::Normal {
                        return Ok(flow);
                    }
                } else {
                    let prev_var = runtime.locals.get(var).cloned();
                    let prev_forloop = runtime.locals.get("forloop").cloned();
                    let len = items.len();
                    for (idx, item) in items.into_iter().enumerate() {
                        runtime.locals.insert(var.clone(), item);
                        let mut fl = Object::new();
                        fl.insert("index".into(), Value::scalar((idx + 1) as i64));
                        fl.insert("index0".into(), Value::scalar(idx as i64));
                        fl.insert("rindex".into(), Value::scalar((len - idx) as i64));
                        fl.insert("rindex0".into(), Value::scalar((len - idx - 1) as i64));
                        fl.insert("first".into(), Value::scalar(idx == 0));
                        fl.insert("last".into(), Value::scalar(idx + 1 == len));
                        fl.insert("length".into(), Value::scalar(len as i64));
                        runtime.locals.insert("forloop".into(), Value::Object(fl));
                        match eval_nodes(body, runtime, out)? {
                            Flow::Normal | Flow::Continue => {}
                            Flow::Break => break,
                        }
                    }
                    match prev_var {
                        Some(v) => {
                            runtime.locals.insert(var.clone(), v);
                        }
                        None => {
                            runtime.locals.remove(var);
                        }
                    }
                    match prev_forloop {
                        Some(v) => {
                            runtime.locals.insert("forloop".into(), v);
                        }
                        None => {
                            runtime.locals.remove("forloop");
                        }
                    }
                }
            }
            Node::Increment(name) => {
                let entry = runtime.counters.entry(name.clone()).or_insert(0);
                let val = *entry;
                *entry += 1;
                out.push_str(&val.to_string());
            }
            Node::Decrement(name) => {
                let entry = runtime.counters.entry(name.clone()).or_insert(0);
                *entry -= 1;
                out.push_str(&entry.to_string());
            }
            Node::Break => return Ok(Flow::Break),
            Node::Continue => return Ok(Flow::Continue),
        }
    }
    Ok(Flow::Normal)
}

fn eval_condition(cond: &Condition, runtime: &Runtime<'_>) -> Result<bool> {
    match cond {
        Condition::Truthy(expr) => Ok(expr.try_evaluate(runtime).is_truthy()),
        Condition::Not(inner) => Ok(!eval_condition(inner, runtime)?),
        Condition::And(lhs, rhs) => {
            Ok(eval_condition(lhs, runtime)? && eval_condition(rhs, runtime)?)
        }
        Condition::Or(lhs, rhs) => {
            Ok(eval_condition(lhs, runtime)? || eval_condition(rhs, runtime)?)
        }
        Condition::Compare(lhs_expr, op, rhs_expr) => {
            if matches!(rhs_expr.inner, ExprInner::Empty) {
                let lhs = lhs_expr.try_evaluate(runtime);
                return Ok(match op {
                    CmpOp::Eq => lhs.is_empty_value(),
                    CmpOp::Ne => !lhs.is_empty_value(),
                    _ => false,
                });
            }
            if matches!(rhs_expr.inner, ExprInner::Blank) {
                let lhs = lhs_expr.try_evaluate(runtime);
                return Ok(match op {
                    CmpOp::Eq => lhs.is_blank_value(),
                    CmpOp::Ne => !lhs.is_blank_value(),
                    _ => false,
                });
            }
            let lhs = lhs_expr.try_evaluate(runtime);
            let rhs = rhs_expr.try_evaluate(runtime);
            Ok(match op {
                CmpOp::Eq => values_equal(&lhs, &rhs),
                CmpOp::Ne => !values_equal(&lhs, &rhs),
                CmpOp::Lt => compare_values(&lhs, &rhs).is_some_and(|o| o.is_lt()),
                CmpOp::Le => compare_values(&lhs, &rhs).is_some_and(|o| o.is_le()),
                CmpOp::Gt => compare_values(&lhs, &rhs).is_some_and(|o| o.is_gt()),
                CmpOp::Ge => compare_values(&lhs, &rhs).is_some_and(|o| o.is_ge()),
                CmpOp::Contains => match (&lhs, &rhs) {
                    (Value::Scalar(Scalar::Str(hay)), Value::Scalar(needle)) => {
                        hay.contains(needle.to_kstr().as_ref())
                    }
                    (Value::Array(items), needle) => items.iter().any(|i| values_equal(i, needle)),
                    (Value::Object(map), Value::Scalar(key)) => {
                        map.contains_key(key.to_kstr().as_ref())
                    }
                    _ => false,
                },
            })
        }
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Scalar(Scalar::Int(x)), Value::Scalar(Scalar::Float(y))) => (*x as f64) == *y,
        (Value::Scalar(Scalar::Float(x)), Value::Scalar(Scalar::Int(y))) => *x == (*y as f64),
        _ => a == b,
    }
}

fn compare_values(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Scalar(Scalar::Int(x)), Value::Scalar(Scalar::Int(y))) => Some(x.cmp(y)),
        (Value::Scalar(Scalar::Float(x)), Value::Scalar(Scalar::Float(y))) => x.partial_cmp(y),
        (Value::Scalar(Scalar::Int(x)), Value::Scalar(Scalar::Float(y))) => {
            (*x as f64).partial_cmp(y)
        }
        (Value::Scalar(Scalar::Float(x)), Value::Scalar(Scalar::Int(y))) => {
            x.partial_cmp(&(*y as f64))
        }
        (Value::Scalar(Scalar::Str(x)), Value::Scalar(Scalar::Str(y))) => Some(x.cmp(y)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Lexer (raw/comment-aware, shared by parser and crypto-filter scanner)
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum Token {
    Text(String),
    Output(String),
    Tag(String),
}

struct RawChunk {
    kind: ChunkKind,
    trim_left: bool,
    trim_right: bool,
}

enum ChunkKind {
    Text(String),
    Output(String),
    Tag(String),
    RawText(String),
    Comment,
}

fn find_delimiter_end(s: &str, closing: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let close = closing.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if i + close.len() <= bytes.len() && &bytes[i..i + close.len()] == close {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_next_open(s: &str) -> Option<(usize, bool)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'{' {
            if bytes[i + 1] == b'{' {
                return Some((i, true));
            }
            if bytes[i + 1] == b'%' {
                return Some((i, false));
            }
        }
        i += 1;
    }
    None
}

fn parse_tag_open_info(inner: &str) -> (&str, bool, bool) {
    let (trim_left, rest) = match inner.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, inner),
    };
    let (trim_right, rest) = match rest.strip_suffix('-') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    (rest.trim(), trim_left, trim_right)
}

/// Matches a simple Liquid control tag (`{%-? <name> -?%}`) immediately starting at `after_open`
/// (the slice right after `{%`) without scanning across arbitrary text for quotes or distant `%}`.
fn match_control_tag(after_open: &str) -> Option<(&str, usize, bool, bool)> {
    let bytes = after_open.as_bytes();
    let mut i = 0;
    let trim_left = if bytes.get(i) == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let name_start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == name_start {
        return None;
    }
    let name = &after_open[name_start..i];
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let trim_right = if bytes.get(i) == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };
    if bytes.get(i..i + 2) == Some(b"%}") {
        Some((name, i + 2, trim_left, trim_right))
    } else {
        None
    }
}

fn find_endraw(s: &str) -> Option<(usize, usize, bool, bool)> {
    let mut pos = 0;
    while let Some((rel, is_output)) = find_next_open(&s[pos..]) {
        let start = pos + rel;
        if is_output {
            pos = start + 2;
            continue;
        }
        let after_open = start + 2;
        if let Some((name, consumed, tl, tr)) = match_control_tag(&s[after_open..])
            && name == "endraw"
        {
            return Some((start, after_open + consumed, tl, tr));
        }
        pos = after_open;
    }
    None
}

fn skip_comment_block(s: &str) -> Option<(usize, bool)> {
    let mut depth = 1usize;
    let mut pos = 0;
    while let Some((rel, is_output)) = find_next_open(&s[pos..]) {
        let start = pos + rel;
        if is_output {
            pos = start + 2;
            continue;
        }
        let after_open = start + 2;
        let Some((name, consumed, _tl, tr)) = match_control_tag(&s[after_open..]) else {
            pos = after_open;
            continue;
        };
        match name {
            "raw" => {
                // Liquid allows `{% raw %}...{% endraw %}` inside comments; any
                // `{% endcomment %}` inside the raw section is ignored.
                pos = after_open + consumed;
                let (_raw_end, next_pos, _, _) = find_endraw(&s[pos..])?;
                pos += next_pos;
            }
            "comment" => {
                depth += 1;
                pos = after_open + consumed;
            }
            "endcomment" => {
                pos = after_open + consumed;
                depth -= 1;
                if depth == 0 {
                    return Some((pos, tr));
                }
            }
            _ => {
                pos = after_open;
            }
        }
    }
    None
}

fn lex(source: &str) -> Result<Vec<Token>> {
    let mut chunks = Vec::new();
    let mut pos = 0;
    while pos < source.len() {
        let Some((rel, is_output)) = find_next_open(&source[pos..]) else {
            chunks.push(RawChunk {
                kind: ChunkKind::Text(source[pos..].to_owned()),
                trim_left: false,
                trim_right: false,
            });
            break;
        };
        if rel > 0 {
            chunks.push(RawChunk {
                kind: ChunkKind::Text(source[pos..pos + rel].to_owned()),
                trim_left: false,
                trim_right: false,
            });
        }
        let open_start = pos + rel;
        let after_open = open_start + 2;
        let closing = if is_output { "}}" } else { "%}" };
        let Some(end_rel) = find_delimiter_end(&source[after_open..], closing) else {
            return Err(Error::with_msg("Unclosed Liquid delimiter"));
        };
        let inner = &source[after_open..after_open + end_rel];
        let (body, trim_left, trim_right) = parse_tag_open_info(inner);
        pos = after_open + end_rel + 2;

        if is_output {
            chunks.push(RawChunk {
                kind: ChunkKind::Output(body.to_owned()),
                trim_left,
                trim_right,
            });
        } else {
            let (tag_name, _) = split_tag_name(body);
            match tag_name {
                "raw" => {
                    let Some((raw_len, after_endraw, end_tl, end_tr)) = find_endraw(&source[pos..])
                    else {
                        return Err(Error::with_msg("Unclosed 'raw' block"));
                    };
                    let mut raw_text = &source[pos..pos + raw_len];
                    if trim_right {
                        raw_text = raw_text.trim_start();
                    }
                    if end_tl {
                        raw_text = raw_text.trim_end();
                    }
                    chunks.push(RawChunk {
                        kind: ChunkKind::RawText(raw_text.to_owned()),
                        trim_left,
                        trim_right: end_tr,
                    });
                    pos += after_endraw;
                }
                "comment" => {
                    let Some((after_end, end_tr)) = skip_comment_block(&source[pos..]) else {
                        return Err(Error::with_msg("Unclosed 'comment' block"));
                    };
                    chunks.push(RawChunk {
                        kind: ChunkKind::Comment,
                        trim_left,
                        trim_right: end_tr,
                    });
                    pos += after_end;
                }
                _ => {
                    chunks.push(RawChunk {
                        kind: ChunkKind::Tag(body.to_owned()),
                        trim_left,
                        trim_right,
                    });
                }
            }
        }
    }

    // Apply Liquid whitespace control (`{{-`, `-}}`, `{%-`, `-%}`).
    for i in 0..chunks.len() {
        if chunks[i].trim_left
            && i > 0
            && let ChunkKind::Text(ref mut prev) = chunks[i - 1].kind
        {
            let trimmed_len = prev.trim_end().len();
            prev.truncate(trimmed_len);
        }
        if chunks[i].trim_right
            && i + 1 < chunks.len()
            && let ChunkKind::Text(ref mut next) = chunks[i + 1].kind
        {
            let trimmed = next.trim_start().to_owned();
            *next = trimmed;
        }
    }

    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        match chunk.kind {
            ChunkKind::Text(t) | ChunkKind::RawText(t) => {
                if !t.is_empty() {
                    out.push(Token::Text(t));
                }
            }
            ChunkKind::Output(s) => out.push(Token::Output(s)),
            ChunkKind::Tag(s) => out.push(Token::Tag(s)),
            ChunkKind::Comment => {}
        }
    }
    Ok(out)
}

/// Walk every executable `{{ ... }}` and `{% ... %}` slice in `source`,
/// ignoring `{% raw %}` and (possibly nested) `{% comment %}` blocks.
/// Malformed or unclosed executable elements are still yielded so callers
/// (such as crypto-filter detection) fail closed.
pub(crate) fn scan_executable_elements(source: &str, mut f: impl FnMut(&str)) {
    let mut pos = 0;
    while pos < source.len() {
        let Some((rel, is_output)) = find_next_open(&source[pos..]) else {
            break;
        };
        let open_start = pos + rel;
        let after_open = open_start + 2;
        let closing = if is_output { "}}" } else { "%}" };
        let Some(end_rel) = find_delimiter_end(&source[after_open..], closing) else {
            f(&source[open_start..]);
            break;
        };
        let elem_end = after_open + end_rel + 2;
        if is_output {
            f(&source[open_start..elem_end]);
            pos = elem_end;
        } else {
            let inner = &source[after_open..after_open + end_rel];
            let (body, _, _) = parse_tag_open_info(inner);
            let (tag_name, _) = split_tag_name(body);
            pos = elem_end;
            match tag_name {
                "raw" => match find_endraw(&source[pos..]) {
                    Some((_, next_pos, _, _)) => pos += next_pos,
                    None => break,
                },
                "comment" => match skip_comment_block(&source[pos..]) {
                    Some((next_pos, _)) => pos += next_pos,
                    None => break,
                },
                _ => f(&source[open_start..elem_end]),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tag & Expression Parsers
// ---------------------------------------------------------------------------

fn split_tag_name(src: &str) -> (&str, &str) {
    let trimmed = src.trim();
    match trimmed.find(|c: char| c.is_whitespace()) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim_start()),
        None => (trimmed, ""),
    }
}

fn peek_tag(tokens: &[Token], cursor: usize) -> Option<(&str, &str)> {
    match tokens.get(cursor) {
        Some(Token::Tag(s)) => Some(split_tag_name(s)),
        _ => None,
    }
}

fn consume_tag(tokens: &[Token], cursor: &mut usize, expected: &str) -> Result<()> {
    match peek_tag(tokens, *cursor) {
        Some((name, _)) if name == expected => {
            *cursor += 1;
            Ok(())
        }
        _ => Err(Error::with_msg(format!("Expected '{expected}' tag"))),
    }
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn parse_assign_header(src: &str) -> Result<(String, &str)> {
    let (lhs, rhs) =
        src.split_once('=').ok_or_else(|| Error::with_msg("Expected '=' in assign"))?;
    let name = lhs.trim();
    if !is_ident(name) {
        return Err(Error::with_msg("Invalid assign variable name"));
    }
    Ok((name.to_owned(), rhs.trim()))
}

struct ForSpec {
    var: String,
    iter: Expression,
    limit: Option<Expression>,
    offset: Option<Expression>,
    reversed: bool,
}

fn parse_for_header(src: &str) -> Result<ForSpec> {
    let mut p = ExprParser::new(src);
    p.skip_ws();
    let var = p.parse_ident()?;
    p.skip_ws();
    let kw = p.parse_ident()?;
    if kw != "in" {
        return Err(Error::with_msg("Expected 'in' in for tag"));
    }
    p.skip_ws();
    let iter = p.parse_expr()?;
    let mut limit = None;
    let mut offset = None;
    let mut reversed = false;
    loop {
        p.skip_ws();
        if p.is_eof() {
            break;
        }
        let opt = p.parse_ident()?;
        p.skip_ws();
        match opt.as_str() {
            "reversed" => reversed = true,
            "limit" => {
                if !p.eat_char(':') {
                    return Err(Error::with_msg("Expected ':' after limit"));
                }
                p.skip_ws();
                limit = Some(p.parse_expr()?);
            }
            "offset" => {
                if !p.eat_char(':') {
                    return Err(Error::with_msg("Expected ':' after offset"));
                }
                p.skip_ws();
                offset = Some(p.parse_expr()?);
            }
            _ => return Err(Error::with_msg(format!("Unknown for parameter '{opt}'"))),
        }
    }
    Ok(ForSpec { var, iter, limit, offset, reversed })
}

fn parse_single_expr(src: &str) -> Result<Expression> {
    let mut p = ExprParser::new(src);
    let expr = p.parse_expr()?;
    p.skip_ws();
    if !p.is_eof() {
        return Err(Error::with_msg("Unexpected trailing characters in expression"));
    }
    Ok(expr)
}

fn parse_when_values(src: &str) -> Result<Vec<Expression>> {
    let mut p = ExprParser::new(src);
    let mut vals = Vec::new();
    loop {
        p.skip_ws();
        vals.push(p.parse_expr()?);
        p.skip_ws();
        if p.eat_char(',') || p.eat_keyword("or") {
            continue;
        }
        break;
    }
    p.skip_ws();
    if !p.is_eof() {
        return Err(Error::with_msg("Unexpected trailing characters in when tag"));
    }
    Ok(vals)
}

fn parse_condition(src: &str) -> Result<Condition> {
    let mut p = ExprParser::new(src);
    let mut atoms = Vec::new();
    let mut ops = Vec::new();
    atoms.push(p.parse_comparison()?);
    loop {
        p.skip_ws();
        if p.eat_keyword("and") {
            ops.push(true);
            atoms.push(p.parse_comparison()?);
        } else if p.eat_keyword("or") {
            ops.push(false);
            atoms.push(p.parse_comparison()?);
        } else {
            break;
        }
    }
    p.skip_ws();
    if !p.is_eof() {
        return Err(Error::with_msg("Unexpected trailing characters in condition"));
    }
    // Liquid evaluates `and`/`or` right-to-left.
    let mut acc = atoms.pop().unwrap();
    while let (Some(lhs), Some(is_and)) = (atoms.pop(), ops.pop()) {
        acc = if is_and {
            Condition::And(Box::new(lhs), Box::new(acc))
        } else {
            Condition::Or(Box::new(lhs), Box::new(acc))
        };
    }
    Ok(acc)
}

struct ExprParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> ExprParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek_char(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek_char() {
            if c.is_whitespace() {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn eat_char(&mut self, expected: char) -> bool {
        if self.peek_char() == Some(expected) {
            self.pos += expected.len_utf8();
            true
        } else {
            false
        }
    }

    fn eat_str(&mut self, expected: &str) -> bool {
        if self.rest().starts_with(expected) {
            self.pos += expected.len();
            true
        } else {
            false
        }
    }

    fn eat_keyword(&mut self, kw: &str) -> bool {
        let rest = self.rest();
        if let Some(after) = rest.strip_prefix(kw) {
            let boundary = after
                .chars()
                .next()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')));
            if boundary {
                self.pos += kw.len();
                return true;
            }
        }
        false
    }

    fn parse_ident(&mut self) -> Result<String> {
        self.skip_ws();
        let start = self.pos;
        let Some(first) = self.peek_char() else {
            return Err(Error::with_msg("Expected identifier"));
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return Err(Error::with_msg("Expected identifier"));
        }
        self.pos += first.len_utf8();
        while let Some(c) = self.peek_char() {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_filter_name(&mut self) -> Result<String> {
        self.parse_ident()
    }

    fn try_parse_keyword_arg_name(&mut self) -> Option<String> {
        let saved = self.pos;
        let Ok(name) = self.parse_ident() else {
            self.pos = saved;
            return None;
        };
        self.skip_ws();
        if self.eat_char(':') {
            Some(name)
        } else {
            self.pos = saved;
            None
        }
    }

    fn parse_comparison(&mut self) -> Result<Condition> {
        self.skip_ws();
        let lhs = self.parse_expr()?;
        self.skip_ws();
        let op = if self.eat_str("==") {
            Some(CmpOp::Eq)
        } else if self.eat_str("!=") || self.eat_str("<>") {
            Some(CmpOp::Ne)
        } else if self.eat_str("<=") {
            Some(CmpOp::Le)
        } else if self.eat_str(">=") {
            Some(CmpOp::Ge)
        } else if self.eat_char('<') {
            Some(CmpOp::Lt)
        } else if self.eat_char('>') {
            Some(CmpOp::Gt)
        } else if self.eat_keyword("contains") {
            Some(CmpOp::Contains)
        } else {
            None
        };
        match op {
            Some(op) => {
                self.skip_ws();
                let rhs = self.parse_expr()?;
                Ok(Condition::Compare(lhs, op, rhs))
            }
            None => Ok(Condition::Truthy(lhs)),
        }
    }

    fn parse_expr(&mut self) -> Result<Expression> {
        self.skip_ws();
        let Some(c) = self.peek_char() else {
            return Err(Error::with_msg("Expected expression"));
        };
        // Liquid string literals have no backslash escapes.
        if c == '\'' || c == '"' {
            self.pos += 1;
            let start = self.pos;
            while let Some(ch) = self.peek_char() {
                if ch == c {
                    let s = self.src[start..self.pos].to_owned();
                    self.pos += 1;
                    return Ok(Expression { inner: ExprInner::Literal(Value::scalar(s)) });
                }
                self.pos += ch.len_utf8();
            }
            return Err(Error::with_msg("Unterminated string literal"));
        }
        // Range expression: `(start..end)`
        if c == '(' {
            self.pos += 1;
            let start = self.parse_expr()?;
            self.skip_ws();
            if !self.eat_str("..") {
                return Err(Error::with_msg("Expected '..' in range expression"));
            }
            let end = self.parse_expr()?;
            self.skip_ws();
            if !self.eat_char(')') {
                return Err(Error::with_msg("Expected ')' after range expression"));
            }
            return Ok(Expression { inner: ExprInner::Range(Box::new(start), Box::new(end)) });
        }
        // Numeric literal (int or float, optionally negative).
        if c.is_ascii_digit()
            || (c == '-' && self.rest()[1..].chars().next().is_some_and(|n| n.is_ascii_digit()))
        {
            return self.parse_number();
        }
        // Keywords or variable path.
        let ident = self.parse_ident()?;
        if !matches!(self.peek_char(), Some('.' | '[')) {
            match ident.as_str() {
                "true" => return Ok(Expression { inner: ExprInner::Literal(Value::scalar(true)) }),
                "false" => {
                    return Ok(Expression { inner: ExprInner::Literal(Value::scalar(false)) });
                }
                "nil" | "null" => return Ok(Expression { inner: ExprInner::Literal(Value::Nil) }),
                "empty" => return Ok(Expression { inner: ExprInner::Empty }),
                "blank" => return Ok(Expression { inner: ExprInner::Blank }),
                _ => {}
            }
        }
        let mut segments = Vec::new();
        loop {
            if self.rest().starts_with("..") {
                break;
            }
            if self.eat_char('.') {
                let field = self.parse_ident()?;
                segments.push(PathSeg::Field(field));
            } else if self.eat_char('[') {
                let idx = self.parse_expr()?;
                self.skip_ws();
                if !self.eat_char(']') {
                    return Err(Error::with_msg("Expected ']' in index expression"));
                }
                segments.push(PathSeg::Index(idx));
            } else {
                break;
            }
        }
        Ok(Expression { inner: ExprInner::Var(VarPath { root: ident, segments }) })
    }

    fn parse_number(&mut self) -> Result<Expression> {
        let start = self.pos;
        self.eat_char('-');
        while self.peek_char().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.peek_char() == Some('.')
            && !self.rest().starts_with("..")
            && self.rest()[1..].chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            is_float = true;
            self.pos += 1;
            while self.peek_char().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let text = &self.src[start..self.pos];
        if is_float {
            let f: f64 = text.parse().map_err(|_| Error::with_msg("Invalid float literal"))?;
            Ok(Expression { inner: ExprInner::Literal(Value::scalar(f)) })
        } else {
            let i: i64 = text.parse().map_err(|_| Error::with_msg("Invalid integer literal"))?;
            Ok(Expression { inner: ExprInner::Literal(Value::scalar(i)) })
        }
    }
}

// ---------------------------------------------------------------------------
// Standard Liquid Filters
// ---------------------------------------------------------------------------

mod stdlib {
    use super::*;

    #[derive(Debug, Clone, Copy)]
    enum StdKind {
        Append,
        Prepend,
        Default,
        Remove,
        RemoveFirst,
        Replace,
        ReplaceFirst,
        Strip,
        Lstrip,
        Rstrip,
        StripNewlines,
        Upcase,
        Downcase,
        Capitalize,
        Size,
        Slice,
        Split,
        Join,
        First,
        Last,
        Reverse,
        Sort,
        SortNatural,
        Uniq,
        Compact,
        Map,
        Where,
        Concat,
        Plus,
        Minus,
        Times,
        DividedBy,
        Modulo,
        Abs,
        Ceil,
        Floor,
        Round,
        AtLeast,
        AtMost,
        Escape,
        EscapeOnce,
        UrlEncode,
        UrlDecode,
        Truncate,
        TruncateWords,
        NewlineToBr,
        StripHtml,
    }

    impl StdKind {
        const ALL: &'static [Self] = &[
            Self::Append,
            Self::Prepend,
            Self::Default,
            Self::Remove,
            Self::RemoveFirst,
            Self::Replace,
            Self::ReplaceFirst,
            Self::Strip,
            Self::Lstrip,
            Self::Rstrip,
            Self::StripNewlines,
            Self::Upcase,
            Self::Downcase,
            Self::Capitalize,
            Self::Size,
            Self::Slice,
            Self::Split,
            Self::Join,
            Self::First,
            Self::Last,
            Self::Reverse,
            Self::Sort,
            Self::SortNatural,
            Self::Uniq,
            Self::Compact,
            Self::Map,
            Self::Where,
            Self::Concat,
            Self::Plus,
            Self::Minus,
            Self::Times,
            Self::DividedBy,
            Self::Modulo,
            Self::Abs,
            Self::Ceil,
            Self::Floor,
            Self::Round,
            Self::AtLeast,
            Self::AtMost,
            Self::Escape,
            Self::EscapeOnce,
            Self::UrlEncode,
            Self::UrlDecode,
            Self::Truncate,
            Self::TruncateWords,
            Self::NewlineToBr,
            Self::StripHtml,
        ];

        const fn name(self) -> &'static str {
            match self {
                Self::Append => "append",
                Self::Prepend => "prepend",
                Self::Default => "default",
                Self::Remove => "remove",
                Self::RemoveFirst => "remove_first",
                Self::Replace => "replace",
                Self::ReplaceFirst => "replace_first",
                Self::Strip => "strip",
                Self::Lstrip => "lstrip",
                Self::Rstrip => "rstrip",
                Self::StripNewlines => "strip_newlines",
                Self::Upcase => "upcase",
                Self::Downcase => "downcase",
                Self::Capitalize => "capitalize",
                Self::Size => "size",
                Self::Slice => "slice",
                Self::Split => "split",
                Self::Join => "join",
                Self::First => "first",
                Self::Last => "last",
                Self::Reverse => "reverse",
                Self::Sort => "sort",
                Self::SortNatural => "sort_natural",
                Self::Uniq => "uniq",
                Self::Compact => "compact",
                Self::Map => "map",
                Self::Where => "where",
                Self::Concat => "concat",
                Self::Plus => "plus",
                Self::Minus => "minus",
                Self::Times => "times",
                Self::DividedBy => "divided_by",
                Self::Modulo => "modulo",
                Self::Abs => "abs",
                Self::Ceil => "ceil",
                Self::Floor => "floor",
                Self::Round => "round",
                Self::AtLeast => "at_least",
                Self::AtMost => "at_most",
                Self::Escape => "escape",
                Self::EscapeOnce => "escape_once",
                Self::UrlEncode => "url_encode",
                Self::UrlDecode => "url_decode",
                Self::Truncate => "truncate",
                Self::TruncateWords => "truncatewords",
                Self::NewlineToBr => "newline_to_br",
                Self::StripHtml => "strip_html",
            }
        }

        const fn arity(self) -> (usize, usize) {
            match self {
                Self::Strip
                | Self::Lstrip
                | Self::Rstrip
                | Self::StripNewlines
                | Self::Upcase
                | Self::Downcase
                | Self::Capitalize
                | Self::Size
                | Self::First
                | Self::Last
                | Self::Reverse
                | Self::Uniq
                | Self::Abs
                | Self::Ceil
                | Self::Floor
                | Self::Escape
                | Self::EscapeOnce
                | Self::UrlEncode
                | Self::UrlDecode
                | Self::NewlineToBr
                | Self::StripHtml => (0, 0),
                Self::Default
                | Self::Join
                | Self::Sort
                | Self::SortNatural
                | Self::Compact
                | Self::Round => (0, 1),
                Self::Append
                | Self::Prepend
                | Self::Remove
                | Self::RemoveFirst
                | Self::Split
                | Self::Map
                | Self::Concat
                | Self::Plus
                | Self::Minus
                | Self::Times
                | Self::DividedBy
                | Self::Modulo
                | Self::AtLeast
                | Self::AtMost => (1, 1),
                Self::Replace | Self::ReplaceFirst | Self::Slice | Self::Where => (1, 2),
                Self::Truncate | Self::TruncateWords => (0, 2),
            }
        }
    }

    struct StdParser(StdKind);

    impl ParseFilter for StdParser {
        fn name(&self) -> &str {
            self.0.name()
        }

        fn parse(&self, mut args: FilterArguments) -> Result<Box<dyn Filter>> {
            let (min, max) = self.0.arity();
            let allow_false = if matches!(self.0, StdKind::Default) {
                args.take_keyword("allow_false")
            } else {
                None
            };
            let mut pos = Vec::new();
            while let Some(e) = args.next_positional() {
                pos.push(e);
            }
            args.assert_empty()?;
            if pos.len() < min || pos.len() > max {
                return Err(Error::with_msg(format!(
                    "Filter '{}' expected {min}..={max} arguments, got {}",
                    self.0.name(),
                    pos.len()
                )));
            }
            Ok(Box::new(StdFilter { kind: self.0, args: pos, allow_false }))
        }
    }

    #[derive(Debug)]
    struct StdFilter {
        kind: StdKind,
        args: Vec<Expression>,
        allow_false: Option<Expression>,
    }

    impl fmt::Display for StdFilter {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.kind.name())
        }
    }

    impl Filter for StdFilter {
        fn evaluate(&self, input: &dyn ValueView, runtime: &Runtime<'_>) -> Result<Value> {
            match self.kind {
                StdKind::Append => {
                    let s = self.args[0].evaluate(runtime)?;
                    Ok(Value::scalar(format!("{}{}", input.to_kstr(), s.to_kstr())))
                }
                StdKind::Prepend => {
                    let s = self.args[0].evaluate(runtime)?;
                    Ok(Value::scalar(format!("{}{}", s.to_kstr(), input.to_kstr())))
                }
                StdKind::Default => {
                    let allow_false = self
                        .allow_false
                        .as_ref()
                        .and_then(|e| e.try_evaluate(runtime).as_scalar().and_then(Scalar::to_bool))
                        .unwrap_or(false);
                    let val = input.to_value();
                    let use_default = match &val {
                        Value::Nil => true,
                        Value::Scalar(Scalar::Bool(false)) => !allow_false,
                        Value::Scalar(Scalar::Str(s)) => s.is_empty(),
                        Value::Array(a) => a.is_empty(),
                        Value::Object(o) => o.is_empty(),
                        _ => false,
                    };
                    if use_default {
                        match self.args.first() {
                            Some(expr) => Ok(expr.try_evaluate(runtime)),
                            None => Ok(Value::scalar("")),
                        }
                    } else {
                        Ok(val)
                    }
                }
                StdKind::Remove => {
                    let needle = self.args[0].evaluate(runtime)?;
                    Ok(Value::scalar(input.to_kstr().replace(needle.to_kstr().as_ref(), "")))
                }
                StdKind::RemoveFirst => {
                    let needle = self.args[0].evaluate(runtime)?;
                    Ok(Value::scalar(input.to_kstr().replacen(needle.to_kstr().as_ref(), "", 1)))
                }
                StdKind::Replace => {
                    let pat = self.args[0].evaluate(runtime)?;
                    let rep = match self.args.get(1) {
                        Some(e) => e.evaluate(runtime)?.to_kstr().into_owned(),
                        None => String::new(),
                    };
                    Ok(Value::scalar(input.to_kstr().replace(pat.to_kstr().as_ref(), &rep)))
                }
                StdKind::ReplaceFirst => {
                    let pat = self.args[0].evaluate(runtime)?;
                    let rep = match self.args.get(1) {
                        Some(e) => e.evaluate(runtime)?.to_kstr().into_owned(),
                        None => String::new(),
                    };
                    Ok(Value::scalar(input.to_kstr().replacen(pat.to_kstr().as_ref(), &rep, 1)))
                }
                StdKind::Strip => Ok(Value::scalar(input.to_kstr().trim().to_owned())),
                StdKind::Lstrip => Ok(Value::scalar(input.to_kstr().trim_start().to_owned())),
                StdKind::Rstrip => Ok(Value::scalar(input.to_kstr().trim_end().to_owned())),
                StdKind::StripNewlines => {
                    Ok(Value::scalar(input.to_kstr().replace(['\r', '\n'], "")))
                }
                StdKind::Upcase => Ok(Value::scalar(input.to_kstr().to_uppercase())),
                StdKind::Downcase => Ok(Value::scalar(input.to_kstr().to_lowercase())),
                StdKind::Capitalize => {
                    let s = input.to_kstr();
                    let mut chars = s.chars();
                    let out = match chars.next() {
                        Some(first) => {
                            let mut buf = first.to_uppercase().to_string();
                            buf.push_str(chars.as_str());
                            buf
                        }
                        None => String::new(),
                    };
                    Ok(Value::scalar(out))
                }
                StdKind::Size => {
                    let len = if let Some(arr) = input.as_array() {
                        arr.len()
                    } else if let Some(obj) = input.as_object() {
                        obj.len()
                    } else if input.is_nil() {
                        0
                    } else {
                        input.to_kstr().chars().count()
                    };
                    Ok(Value::scalar(len as i64))
                }
                StdKind::Slice => {
                    let offset = self.args[0]
                        .evaluate(runtime)?
                        .as_scalar()
                        .and_then(Scalar::to_integer)
                        .ok_or_else(|| Error::with_msg("slice: invalid integer argument"))?;
                    let len = match self.args.get(1) {
                        Some(e) => e
                            .evaluate(runtime)?
                            .as_scalar()
                            .and_then(Scalar::to_integer)
                            .ok_or_else(|| Error::with_msg("slice: invalid integer argument"))?
                            .max(0) as usize,
                        None => 1,
                    };
                    if let Some(arr) = input.as_array() {
                        let start = resolve_slice_start(offset, arr.len());
                        let end = start.saturating_add(len).min(arr.len());
                        Ok(Value::Array(arr[start..end].to_vec()))
                    } else {
                        let chars: Vec<char> = input.to_kstr().chars().collect();
                        let start = resolve_slice_start(offset, chars.len());
                        let end = start.saturating_add(len).min(chars.len());
                        Ok(Value::scalar(chars[start..end].iter().collect::<String>()))
                    }
                }
                StdKind::Split => {
                    let delim = self.args[0].evaluate(runtime)?;
                    let d = delim.to_kstr();
                    let s = input.to_kstr();
                    let parts: Vec<Value> = if d.is_empty() {
                        s.chars().map(|c| Value::scalar(c.to_string())).collect()
                    } else {
                        s.split(d.as_ref()).map(Value::scalar).collect()
                    };
                    Ok(Value::Array(parts))
                }
                StdKind::Join => {
                    let sep = match self.args.first() {
                        Some(e) => e.evaluate(runtime)?.to_kstr().into_owned(),
                        None => " ".to_owned(),
                    };
                    if let Some(arr) = input.as_array() {
                        let joined = arr
                            .iter()
                            .map(|v| v.to_kstr().into_owned())
                            .collect::<Vec<_>>()
                            .join(&sep);
                        Ok(Value::scalar(joined))
                    } else {
                        Ok(Value::scalar(input.to_kstr().into_owned()))
                    }
                }
                StdKind::First => {
                    Ok(input.as_array().and_then(|a| a.first().cloned()).unwrap_or(Value::Nil))
                }
                StdKind::Last => {
                    Ok(input.as_array().and_then(|a| a.last().cloned()).unwrap_or(Value::Nil))
                }
                StdKind::Reverse => {
                    if let Some(arr) = input.as_array() {
                        let mut v = arr.to_vec();
                        v.reverse();
                        Ok(Value::Array(v))
                    } else {
                        Ok(input.to_value())
                    }
                }
                StdKind::Sort | StdKind::SortNatural => {
                    let natural = matches!(self.kind, StdKind::SortNatural);
                    let prop = match self.args.first() {
                        Some(e) => Some(e.evaluate(runtime)?.to_kstr().into_owned()),
                        None => None,
                    };
                    let mut arr = input.as_array().map(|a| a.to_vec()).unwrap_or_default();
                    crate::sort_stable_by(&mut arr, |a, b| {
                        let ka = extract_prop(a, prop.as_deref());
                        let kb = extract_prop(b, prop.as_deref());
                        if natural {
                            ka.to_kstr().to_lowercase().cmp(&kb.to_kstr().to_lowercase())
                        } else {
                            compare_values(&ka, &kb)
                                .unwrap_or_else(|| ka.to_kstr().cmp(&kb.to_kstr()))
                        }
                    });
                    Ok(Value::Array(arr))
                }
                StdKind::Uniq => {
                    let mut out = Vec::new();
                    if let Some(arr) = input.as_array() {
                        for item in arr {
                            if !out.iter().any(|existing| values_equal(existing, item)) {
                                out.push(item.clone());
                            }
                        }
                    }
                    Ok(Value::Array(out))
                }
                StdKind::Compact => {
                    let prop = match self.args.first() {
                        Some(e) => Some(e.evaluate(runtime)?.to_kstr().into_owned()),
                        None => None,
                    };
                    let out = input
                        .as_array()
                        .unwrap_or(&[])
                        .iter()
                        .filter(|item| !extract_prop(item, prop.as_deref()).is_nil())
                        .cloned()
                        .collect();
                    Ok(Value::Array(out))
                }
                StdKind::Map => {
                    let prop = self.args[0].evaluate(runtime)?.to_kstr().into_owned();
                    let out = input
                        .as_array()
                        .unwrap_or(&[])
                        .iter()
                        .map(|item| extract_prop(item, Some(&prop)))
                        .collect();
                    Ok(Value::Array(out))
                }
                StdKind::Where => {
                    let prop = self.args[0].evaluate(runtime)?.to_kstr().into_owned();
                    let target = match self.args.get(1) {
                        Some(e) => Some(e.evaluate(runtime)?),
                        None => None,
                    };
                    let out = input
                        .as_array()
                        .unwrap_or(&[])
                        .iter()
                        .filter(|item| {
                            let val = extract_prop(item, Some(&prop));
                            match &target {
                                Some(t) => values_equal(&val, t),
                                None => val.is_truthy(),
                            }
                        })
                        .cloned()
                        .collect();
                    Ok(Value::Array(out))
                }
                StdKind::Concat => {
                    let rhs = self.args[0].evaluate(runtime)?;
                    let mut out = input.as_array().map(|a| a.to_vec()).unwrap_or_default();
                    if let Some(other) = rhs.as_array() {
                        out.extend(other.iter().cloned());
                    }
                    Ok(Value::Array(out))
                }
                StdKind::Plus
                | StdKind::Minus
                | StdKind::Times
                | StdKind::DividedBy
                | StdKind::Modulo => {
                    let rhs = self.args[0].evaluate(runtime)?;
                    eval_math(self.kind, input, &rhs)
                }
                StdKind::Abs => {
                    if let Some(i) = input.as_scalar().and_then(Scalar::to_integer) {
                        Ok(Value::scalar(i.saturating_abs()))
                    } else {
                        let f = input.as_scalar().and_then(Scalar::to_float).unwrap_or(0.0);
                        Ok(Value::scalar(f.abs()))
                    }
                }
                StdKind::Ceil => {
                    let f = input.as_scalar().and_then(Scalar::to_float).unwrap_or(0.0);
                    Ok(Value::scalar(f.ceil() as i64))
                }
                StdKind::Floor => {
                    let f = input.as_scalar().and_then(Scalar::to_float).unwrap_or(0.0);
                    Ok(Value::scalar(f.floor() as i64))
                }
                StdKind::Round => {
                    let f = input.as_scalar().and_then(Scalar::to_float).unwrap_or(0.0);
                    let prec = match self.args.first() {
                        Some(e) => e
                            .evaluate(runtime)?
                            .as_scalar()
                            .and_then(Scalar::to_integer)
                            .unwrap_or(0),
                        None => 0,
                    };
                    if prec <= 0 {
                        Ok(Value::scalar(f.round() as i64))
                    } else {
                        let factor = 10_f64.powi(prec.min(15) as i32);
                        Ok(Value::scalar((f * factor).round() / factor))
                    }
                }
                StdKind::AtLeast => {
                    let rhs = self.args[0].evaluate(runtime)?;
                    eval_minmax(input, &rhs, true)
                }
                StdKind::AtMost => {
                    let rhs = self.args[0].evaluate(runtime)?;
                    eval_minmax(input, &rhs, false)
                }
                StdKind::Escape => Ok(Value::scalar(html_escape(&input.to_kstr()))),
                StdKind::EscapeOnce => Ok(Value::scalar(html_escape_once(&input.to_kstr()))),
                StdKind::UrlEncode => Ok(Value::scalar(percent_encode_basic(&input.to_kstr()))),
                StdKind::UrlDecode => Ok(Value::scalar(percent_decode_basic(&input.to_kstr()))),
                StdKind::Truncate => {
                    let max_len = match self.args.first() {
                        Some(e) => e
                            .evaluate(runtime)?
                            .as_scalar()
                            .and_then(Scalar::to_integer)
                            .unwrap_or(50)
                            .max(0) as usize,
                        None => 50,
                    };
                    let ellipsis = match self.args.get(1) {
                        Some(e) => e.evaluate(runtime)?.to_kstr().into_owned(),
                        None => "...".to_owned(),
                    };
                    let s = input.to_kstr();
                    let chars: Vec<char> = s.chars().collect();
                    if chars.len() <= max_len {
                        Ok(Value::scalar(s.into_owned()))
                    } else {
                        let ell_len = ellipsis.chars().count();
                        let keep = max_len.saturating_sub(ell_len);
                        let mut out: String = chars[..keep].iter().collect();
                        out.push_str(&ellipsis);
                        Ok(Value::scalar(out))
                    }
                }
                StdKind::TruncateWords => {
                    let max_words = match self.args.first() {
                        Some(e) => e
                            .evaluate(runtime)?
                            .as_scalar()
                            .and_then(Scalar::to_integer)
                            .unwrap_or(15)
                            .max(1) as usize,
                        None => 15,
                    };
                    let ellipsis = match self.args.get(1) {
                        Some(e) => e.evaluate(runtime)?.to_kstr().into_owned(),
                        None => "...".to_owned(),
                    };
                    let s = input.to_kstr();
                    let words: Vec<&str> = s.split_whitespace().collect();
                    if words.len() <= max_words {
                        Ok(Value::scalar(s.into_owned()))
                    } else {
                        Ok(Value::scalar(format!("{}{ellipsis}", words[..max_words].join(" "))))
                    }
                }
                StdKind::NewlineToBr => Ok(Value::scalar(
                    input.to_kstr().replace("\r\n", "\n").replace('\n', "<br />\n"),
                )),
                StdKind::StripHtml => {
                    let mut out = String::new();
                    let mut in_tag = false;
                    for ch in input.to_kstr().chars() {
                        match ch {
                            '<' => in_tag = true,
                            '>' => in_tag = false,
                            _ if !in_tag => out.push(ch),
                            _ => {}
                        }
                    }
                    Ok(Value::scalar(out))
                }
            }
        }
    }

    fn resolve_slice_start(offset: i64, len: usize) -> usize {
        if offset < 0 {
            let back = usize::try_from(offset.unsigned_abs()).unwrap_or(usize::MAX);
            len.saturating_sub(back)
        } else {
            usize::try_from(offset).unwrap_or(usize::MAX).min(len)
        }
    }

    fn extract_prop(val: &Value, prop: Option<&str>) -> Value {
        match prop {
            Some(p) => lookup_member(val, &Value::scalar(p)).unwrap_or(Value::Nil),
            None => val.clone(),
        }
    }

    fn parse_num(v: &dyn ValueView) -> (Option<i64>, f64) {
        if let Some(s) = v.as_scalar() {
            match s {
                Scalar::Int(i) => (Some(*i), *i as f64),
                Scalar::Float(f) => (None, *f),
                Scalar::Str(txt) => {
                    let trimmed = txt.trim();
                    if let Ok(i) = trimmed.parse::<i64>() {
                        (Some(i), i as f64)
                    } else if let Ok(f) = trimmed.parse::<f64>() {
                        (None, f)
                    } else {
                        (Some(0), 0.0)
                    }
                }
                Scalar::Bool(_) => (Some(0), 0.0),
            }
        } else {
            (Some(0), 0.0)
        }
    }

    fn eval_math(kind: StdKind, lhs: &dyn ValueView, rhs: &Value) -> Result<Value> {
        let (li, lf) = parse_num(lhs);
        let (ri, rf) = parse_num(rhs);
        if let (Some(a), Some(b)) = (li, ri) {
            return match kind {
                StdKind::Plus => Ok(Value::scalar(a.wrapping_add(b))),
                StdKind::Minus => Ok(Value::scalar(a.wrapping_sub(b))),
                StdKind::Times => Ok(Value::scalar(a.wrapping_mul(b))),
                StdKind::DividedBy => {
                    if b == 0 {
                        Err(Error::with_msg("Division by zero"))
                    } else {
                        a.checked_div(b)
                            .map(Value::scalar)
                            .ok_or_else(|| Error::with_msg("Integer overflow"))
                    }
                }
                StdKind::Modulo => {
                    if b == 0 {
                        Err(Error::with_msg("Modulo by zero"))
                    } else {
                        Ok(Value::scalar(a.checked_rem(b).unwrap_or(0)))
                    }
                }
                _ => unreachable!(),
            };
        }
        match kind {
            StdKind::Plus => Ok(Value::scalar(lf + rf)),
            StdKind::Minus => Ok(Value::scalar(lf - rf)),
            StdKind::Times => Ok(Value::scalar(lf * rf)),
            StdKind::DividedBy => {
                if rf == 0.0 {
                    Err(Error::with_msg("Division by zero"))
                } else {
                    Ok(Value::scalar(lf / rf))
                }
            }
            StdKind::Modulo => {
                if rf == 0.0 {
                    Err(Error::with_msg("Modulo by zero"))
                } else {
                    Ok(Value::scalar(lf % rf))
                }
            }
            _ => unreachable!(),
        }
    }

    fn eval_minmax(lhs: &dyn ValueView, rhs: &Value, is_max: bool) -> Result<Value> {
        let (li, lf) = parse_num(lhs);
        let (ri, rf) = parse_num(rhs);
        if let (Some(a), Some(b)) = (li, ri) {
            Ok(Value::scalar(if is_max { a.max(b) } else { a.min(b) }))
        } else {
            Ok(Value::scalar(if is_max { lf.max(rf) } else { lf.min(rf) }))
        }
    }

    fn html_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                _ => out.push(ch),
            }
        }
        out
    }

    fn percent_encode_basic(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else if b == b' ' {
                out.push('+');
            } else {
                use fmt::Write as _;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
        out
    }

    fn percent_decode_basic(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'+' {
                out.push(b' ');
                i += 1;
            } else if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn is_html_entity_at(bytes: &[u8], start: usize) -> bool {
        debug_assert_eq!(bytes[start], b'&');
        let mut i = start + 1;
        if i >= bytes.len() {
            return false;
        }
        if bytes[i] == b'#' {
            i += 1;
            if i >= bytes.len() {
                return false;
            }
            if matches!(bytes[i], b'x' | b'X') {
                i += 1;
                let digits_start = i;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                i > digits_start && bytes.get(i) == Some(&b';')
            } else {
                let digits_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                i > digits_start && bytes.get(i) == Some(&b';')
            }
        } else if bytes[i].is_ascii_alphabetic() {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            bytes.get(i) == Some(&b';')
        } else {
            false
        }
    }

    fn html_escape_once(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let bytes = s.as_bytes();
        for (idx, ch) in s.char_indices() {
            match ch {
                '&' if is_html_entity_at(bytes, idx) => out.push('&'),
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                _ => out.push(ch),
            }
        }
        out
    }

    pub(super) fn register_stdlib(builder: &mut ParserBuilder) {
        for &kind in StdKind::ALL {
            builder.filters.insert(kind.name().to_owned(), Arc::new(StdParser(kind)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liquid_handles_range_overflow_i64_min_and_percent_plus() {
        let parser = ParserBuilder::with_stdlib().build().unwrap();
        let mut globals = Object::new();
        globals.insert("min".into(), Value::scalar(i64::MIN));
        globals.insert("max".into(), Value::scalar(i64::MAX));

        // Signed subtraction overflow in range bounds must still hit the 100k cap.
        let range_tpl = parser.parse("{% for i in (min..max) %}{{ i }}{% endfor %}").unwrap();
        assert!(range_tpl.render(&globals).is_err());

        // i64::MIN arithmetic and slice offsets must not panic.
        assert!(parser.parse("{{ min | divided_by: -1 }}").unwrap().render(&globals).is_err());
        assert_eq!(parser.parse("{{ min | modulo: -1 }}").unwrap().render(&globals).unwrap(), "0");
        assert_eq!(
            parser.parse("{{ min | abs }}").unwrap().render(&globals).unwrap(),
            i64::MAX.to_string()
        );
        assert_eq!(
            parser.parse("{{ 'abc' | slice: min, 2 }}").unwrap().render(&globals).unwrap(),
            "ab"
        );

        // `%+1` must not be decoded as hex `0x01`.
        assert_eq!(
            parser.parse("{{ '%+1%41' | url_decode }}").unwrap().render(&globals).unwrap(),
            "% 1A"
        );

        // Floats must not be truncated by `to_integer()` in `abs`.
        assert_eq!(parser.parse("{{ -17.5 | abs }}").unwrap().render(&globals).unwrap(), "17.5");
        assert_eq!(parser.parse("{{ -0.5 | abs }}").unwrap().render(&globals).unwrap(), "0.5");

        // Quotes and bare `{%` inside raw/comment blocks must not confuse closing tags.
        assert_eq!(
            parser
                .parse("{% raw %}{% it's %} use {% for tags{% endraw %}{{ 1 }}")
                .unwrap()
                .render(&globals)
                .unwrap(),
            "{% it's %} use {% for tags1"
        );
        assert_eq!(
            parser
                .parse("{% comment %}{% don't %} {% without close{% endcomment %}ok")
                .unwrap()
                .render(&globals)
                .unwrap(),
            "ok"
        );

        // `escape_once` must preserve existing entities and avoid double-escaping.
        assert_eq!(
            parser
                .parse("{{ '&amp;lt; &#60; &apos; a & b < c' | escape_once }}")
                .unwrap()
                .render(&globals)
                .unwrap(),
            "&amp;lt; &#60; &apos; a &amp; b &lt; c"
        );
    }
}

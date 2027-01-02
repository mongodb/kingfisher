//! Rule collection and loading utilities.

use anyhow::{Context, Result, bail, ensure};
use log::{debug, error};
use serde::Deserialize;
use thiserror::Error;
use walkdir::WalkDir;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Read},
    path::Path,
};

pub use crate::rule::{BetterleaksExpr, Confidence, Revocation, RuleSyntax, Validation};
use crate::rule::{Rule, jv};
use serde::de::DeserializeOwned;

#[derive(Debug, Error)]
pub enum RulesError {
    #[error("Failed to parse YAML file at path: {0}")]
    YamlParseError(String),

    #[error("Invalid input: {0} is neither a file nor a directory")]
    InvalidInputError(String),

    #[error("File system error: {0}")]
    FileSystemError(#[from] std::io::Error),

    #[error("Error building YAML types: {0}")]
    YamlTypesBuildError(String),

    #[error("Invalid ResponseMatcher variant in file: {0}, at line: {1}, column: {2}")]
    InvalidResponseMatcherVariant(String, usize, usize),

    #[error("HTTP validation for rule `{rule_id}` in file {path} missing response_matcher")]
    MissingResponseMatcher { path: String, rule_id: String },

    #[error("HTTP revocation for rule `{rule_id}` in file {path} missing response_matcher")]
    MissingRevocationMatcher { path: String, rule_id: String },
}

#[derive(Clone, Default)]
pub struct Rules {
    pub rules: BTreeMap<String, RuleSyntax>,
    pub betterleaks_prefilter: Option<BetterleaksExpr>,
}

pub(crate) struct RawRules {
    pub(crate) betterleaks_prefilter: Option<BetterleaksExpr>,
    betterleaks_global_filter: Option<BetterleaksExpr>,
    betterleaks_skip_global_filter: BTreeSet<String>,
    betterleaks_filter_suffixes: Vec<(String, BetterleaksExpr)>,
    pub(crate) rules: Vec<RuleSyntax>,
}

impl<'de> Deserialize<'de> for RawRules {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let YamlToJson(value) =
            with_yaml_mode(YamlMode::LegacyRule, || YamlToJson::deserialize(deserializer))?;
        Self::from_json_value(value).map_err(serde::de::Error::custom)
    }
}

impl RawRules {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "RawRules")?;
        Ok(Self {
            betterleaks_prefilter: jv::opt_field(
                &mut obj,
                "betterleaks_prefilter",
                BetterleaksExpr::from_json_value,
            )?,
            betterleaks_global_filter: jv::opt_field(
                &mut obj,
                "betterleaks_global_filter",
                BetterleaksExpr::from_json_value,
            )?,
            betterleaks_skip_global_filter: jv::opt_set_str(
                &mut obj,
                "betterleaks_skip_global_filter",
            )?,
            betterleaks_filter_suffixes: jv::opt_pairs(
                &mut obj,
                "betterleaks_filter_suffixes",
                BetterleaksExpr::from_json_value,
            )?,
            rules: jv::req_vec(&mut obj, "rules", RuleSyntax::from_json_value)?,
        })
    }

    pub(crate) fn expand_global_filters(&mut self) {
        let Some(global_filter) = self.betterleaks_global_filter.take() else {
            return;
        };
        for rule in &mut self.rules {
            if self.betterleaks_skip_global_filter.contains(&rule.id) {
                continue;
            }
            let mut combined = match rule.betterleaks_filter.take() {
                Some(rule_filter) => BetterleaksExpr::Binary {
                    operator: "||".into(),
                    left: Box::new(global_filter.clone()),
                    right: Box::new(rule_filter),
                },
                None => global_filter.clone(),
            };
            if let Some(idx) =
                self.betterleaks_filter_suffixes.iter().position(|(id, _)| id == &rule.id)
            {
                let (_, suffix) = self.betterleaks_filter_suffixes.swap_remove(idx);
                combined = BetterleaksExpr::Binary {
                    operator: "||".into(),
                    left: Box::new(combined),
                    right: Box::new(suffix),
                };
            }
            rule.betterleaks_filter = Some(combined);
        }
    }
}

struct RawRulePolicies {
    rules: Vec<RawRulePolicy>,
}

struct RawRulePolicy {
    allow_internal_ips: bool,
}

impl RawRulePolicies {
    #[inline(never)]
    fn from_json_value(value: serde_json::Value) -> Result<Self> {
        let mut obj = jv::expect_obj(value, "RawRulePolicies").map_err(|e| anyhow::anyhow!(e))?;
        let rules = jv::req_vec(&mut obj, "rules", |item| {
            let mut r = jv::expect_obj(item, "RawRulePolicy")?;
            Ok(RawRulePolicy {
                allow_internal_ips: jv::opt_bool(&mut r, "allow_internal_ips", false)?,
            })
        })
        .map_err(|e| anyhow::anyhow!(e))?;
        Ok(Self { rules })
    }
}

impl Rules {
    pub fn new() -> Self {
        Self { rules: BTreeMap::new(), betterleaks_prefilter: None }
    }

    pub(crate) fn from_parts(
        rules: BTreeMap<String, RuleSyntax>,
        betterleaks_prefilter: Option<BetterleaksExpr>,
    ) -> Self {
        Self { rules, betterleaks_prefilter }
    }

    pub fn update(&mut self, other: Rules) {
        self.betterleaks_prefilter =
            match (self.betterleaks_prefilter.take(), other.betterleaks_prefilter) {
                (Some(left), Some(right)) => Some(BetterleaksExpr::Binary {
                    operator: "||".into(),
                    left: Box::new(left),
                    right: Box::new(right),
                }),
                (left, right) => left.or(right),
            };
        self.rules.extend(other.rules);
    }

    pub fn from_paths_and_contents<'a, I: IntoIterator<Item = (&'a Path, &'a [u8])>>(
        iterable: I,
        confidence: Confidence,
    ) -> Result<Self> {
        let mut rules = Self::new();
        for (path, contents) in iterable {
            match parse_rule_document_with(contents, false, RawRules::from_json_value) {
                Ok((mut rs, _)) => {
                    rs.expand_global_filters();
                    rules.update(Self {
                        rules: BTreeMap::new(),
                        betterleaks_prefilter: rs.betterleaks_prefilter,
                    });
                    for rule_syntax in rs.rules {
                        rule_syntax.warn_if_invalid_checksum_templates();
                        rule_syntax.check_http_fallbacks().with_context(|| {
                            format!("Invalid HTTP fallbacks for rule {}", rule_syntax.id)
                        })?;
                        if !rule_syntax.confidence.is_at_least(&confidence) {
                            continue;
                        }
                        if let Some(Validation::Http(http_val)) = &rule_syntax.validation
                            && http_val
                                .request
                                .response_matcher
                                .as_ref()
                                .is_none_or(|m| m.is_empty())
                        {
                            bail!(RulesError::MissingResponseMatcher {
                                path: path.display().to_string(),
                                rule_id: rule_syntax.id.clone(),
                            });
                        }
                        if let Some(Revocation::Http(http_revocation)) = &rule_syntax.revocation
                            && http_revocation
                                .request
                                .response_matcher
                                .as_ref()
                                .is_none_or(|m| m.is_empty())
                        {
                            bail!(RulesError::MissingRevocationMatcher {
                                path: path.display().to_string(),
                                rule_id: rule_syntax.id.clone(),
                            });
                        }
                        rules.rules.insert(rule_syntax.id.clone(), rule_syntax);
                    }
                }
                Err((message, location)) => {
                    if let Some((line, column)) = location {
                        error!(
                            "Failed to parse rules YAML from {}: {}, at line: {}, column: {}",
                            path.display(),
                            message,
                            line,
                            column
                        );
                        bail!(RulesError::InvalidResponseMatcherVariant(
                            path.display().to_string(),
                            line,
                            column,
                        ));
                    } else {
                        error!("Failed to parse rules YAML from {}: {}", path.display(), message);
                        bail!(RulesError::YamlParseError(format!(
                            "Failed to load rules YAML from {}: {}",
                            path.display(),
                            message
                        )));
                    }
                }
            }
        }
        Ok(rules)
    }

    pub fn from_paths<P: AsRef<Path>, I: IntoIterator<Item = P>>(
        paths: I,
        confidence: Confidence,
    ) -> Result<Self> {
        Self::from_paths_impl(paths, confidence, None)
    }

    /// Load custom rules with their runtime validation policy and source prefilter.
    ///
    /// Only pass trusted rule paths. Kingfisher YAML can request internal IP access for validation.
    /// The caller authorizes the request. Betterleaks TOML makes no such request. Later definitions
    /// of the same ID replace both the earlier rule and its policy.
    pub fn load_runtime_rules<P: AsRef<Path>, I: IntoIterator<Item = P>>(
        paths: I,
        confidence: Confidence,
    ) -> Result<(Vec<Rule>, Option<BetterleaksExpr>)> {
        let mut opt_ins = BTreeSet::new();
        let Self { rules, betterleaks_prefilter } =
            Self::from_paths_impl(paths, confidence, Some(&mut opt_ins))?;
        let rules = rules
            .into_iter()
            .map(|(id, syntax)| Rule::new(syntax).with_allow_internal_ips(opt_ins.contains(&id)))
            .collect();
        Ok((rules, betterleaks_prefilter))
    }

    fn from_paths_impl<P: AsRef<Path>, I: IntoIterator<Item = P>>(
        paths: I,
        confidence: Confidence,
        mut opt_ins: Option<&mut BTreeSet<String>>,
    ) -> Result<Self> {
        let mut num_paths = 0;
        let mut rules = Rules::new();
        for input in paths {
            num_paths += 1;
            let input = input.as_ref();
            if input.is_file() {
                rules.update(Self::from_file(input, confidence, opt_ins.as_deref_mut())?);
            } else if input.is_dir() {
                rules.update(Self::from_directory_impl(input, confidence, opt_ins.as_deref_mut())?);
            } else {
                error!("Invalid input type: {} is neither a file nor a directory", input.display());
                bail!(RulesError::InvalidInputError(input.display().to_string()));
            }
        }
        debug!("Loaded {} rules from {} paths", rules.num_rules(), num_paths);
        Ok(rules)
    }

    pub fn from_yaml_file<P: AsRef<Path>>(path: P, confidence: Confidence) -> Result<Self> {
        Self::from_yaml_file_impl(path.as_ref(), confidence, None)
    }

    fn from_yaml_file_impl(
        path: &Path,
        confidence: Confidence,
        mut opt_ins: Option<&mut BTreeSet<String>>,
    ) -> Result<Self> {
        match load_yaml_rule_file(path, opt_ins.is_some()) {
            Ok((mut rs, policies)) => {
                rs.expand_global_filters();
                let mut rules = Rules::new();
                rules.betterleaks_prefilter = rs.betterleaks_prefilter;
                for (index, rule_syntax) in rs.rules.into_iter().enumerate() {
                    rule_syntax.warn_if_invalid_checksum_templates();
                    rule_syntax.check_http_fallbacks().with_context(|| {
                        format!("Invalid HTTP fallbacks for rule {}", rule_syntax.id)
                    })?;
                    if !rule_syntax.confidence.is_at_least(&confidence) {
                        continue;
                    }
                    if let Some(Validation::Http(http_val)) = &rule_syntax.validation
                        && http_val.request.response_matcher.as_ref().is_none_or(|m| m.is_empty())
                    {
                        bail!(RulesError::MissingResponseMatcher {
                            path: path.display().to_string(),
                            rule_id: rule_syntax.id.clone(),
                        });
                    }
                    if let Some(Revocation::Http(http_revocation)) = &rule_syntax.revocation
                        && http_revocation
                            .request
                            .response_matcher
                            .as_ref()
                            .is_none_or(|m| m.is_empty())
                    {
                        bail!(RulesError::MissingRevocationMatcher {
                            path: path.display().to_string(),
                            rule_id: rule_syntax.id.clone(),
                        });
                    }
                    if let Some(opt_ins) = opt_ins.as_deref_mut() {
                        if policies
                            .as_ref()
                            .and_then(|policies| policies.rules.get(index))
                            .is_some_and(|policy| policy.allow_internal_ips)
                        {
                            opt_ins.insert(rule_syntax.id.clone());
                        } else {
                            opt_ins.remove(&rule_syntax.id);
                        }
                    }
                    rules.rules.insert(rule_syntax.id.clone(), rule_syntax);
                }
                debug!("Loaded {} rules from {}", rules.num_rules(), path.display());
                Ok(rules)
            }
            Err(e) => {
                error!("Failed to load rules YAML from {}: {}", path.display(), e);
                bail!(RulesError::YamlParseError(format!(
                    "Failed to load rules YAML from {}: {}",
                    path.display(),
                    e
                )))
            }
        }
    }

    pub fn from_toml_file<P: AsRef<Path>>(path: P, confidence: Confidence) -> Result<Self> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to open Betterleaks TOML file: {}", path.display()))?;
        crate::betterleaks::import_custom_config_rules(&contents, confidence)
            .with_context(|| format!("Failed to import Betterleaks TOML from {}", path.display()))
    }

    fn from_file(
        path: &Path,
        confidence: Confidence,
        opt_ins: Option<&mut BTreeSet<String>>,
    ) -> Result<Self> {
        if path.extension().and_then(|extension| extension.to_str()) != Some("toml") {
            return Self::from_yaml_file_impl(path, confidence, opt_ins);
        }
        let rules = Self::from_toml_file(path, confidence)?;
        if let Some(opt_ins) = opt_ins {
            for id in rules.rules.keys() {
                opt_ins.remove(id);
            }
        }
        Ok(rules)
    }

    pub fn from_yaml_files<P: AsRef<Path>, I: IntoIterator<Item = P>>(
        paths: I,
        confidence: Confidence,
    ) -> Result<Self> {
        let mut num_paths = 0;
        let mut rules = Rules::new();
        for path in paths {
            num_paths += 1;
            rules.update(Rules::from_yaml_file(path.as_ref(), confidence)?);
        }
        debug!("Loaded {} rules from {} YAML files", rules.num_rules(), num_paths);
        Ok(rules)
    }

    pub fn from_directory<P: AsRef<Path>>(path: P, confidence: Confidence) -> Result<Self> {
        Self::from_directory_impl(path.as_ref(), confidence, None)
    }

    fn from_directory_impl(
        path: &Path,
        confidence: Confidence,
        mut opt_ins: Option<&mut BTreeSet<String>>,
    ) -> Result<Self> {
        // The previous walker treated this path as stdin and yielded no files.
        if path == Path::new("-") {
            return Ok(Self::new());
        }

        const RULE_SUFFIXES: [&[u8]; 3] = [b".yaml", b".yml", b".toml"];
        let mut rule_files = Vec::new();
        for entry in WalkDir::new(path).follow_links(true) {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    debug!("Failed to read directory entry: {}", e);
                    continue;
                }
            };
            if entry.file_type().is_dir() {
                continue;
            }
            // An explicitly supplied file is loaded regardless of its suffix.
            let filename = entry.file_name().as_encoded_bytes();
            if entry.depth() != 0 && !RULE_SUFFIXES.iter().any(|suffix| filename.ends_with(suffix))
            {
                continue;
            }
            let path = entry.into_path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("toml")
                || is_betterleaks_toml_document(&path)
            {
                rule_files.push(path);
            }
        }
        crate::sort_stable(&mut rule_files);
        debug!("Found {} rule files in {}", rule_files.len(), path.display());
        let mut rules = Self::new();
        for rule_file in rule_files {
            rules.update(Self::from_file(&rule_file, confidence, opt_ins.as_deref_mut())?);
        }
        Ok(rules)
    }

    #[inline]
    pub fn num_rules(&self) -> usize {
        self.rules.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    #[inline]
    pub fn iter_rules(&self) -> std::collections::btree_map::Values<'_, String, RuleSyntax> {
        self.rules.values()
    }
}

fn is_betterleaks_toml_document(path: &Path) -> bool {
    std::fs::read_to_string(path).ok().is_some_and(|contents| {
        crate::toml_lite::parse(&contents)
            .ok()
            .and_then(|v| v.get("rules").map(serde_json::Value::is_array))
            .unwrap_or(false)
    })
}

impl IntoIterator for Rules {
    type Item = RuleSyntax;
    type IntoIter = std::collections::btree_map::IntoValues<String, RuleSyntax>;

    fn into_iter(self) -> Self::IntoIter {
        self.rules.into_values()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum YamlMode {
    Any,
    ForceString,
    ForceOptString,
    ForceStringSeq { null_to_empty: bool },
    ForceStringMap,
    SeqOf(YamlElem),
    LegacyRule,
    CliOptMap,
    CliMap,
    CliOptMapSeq,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum YamlElem {
    ForceString,
    CliMap,
}

std::thread_local! {
    static YAML_MODE: std::cell::Cell<YamlMode> = const { std::cell::Cell::new(YamlMode::Any) };
}

struct YamlModeGuard(YamlMode);

impl Drop for YamlModeGuard {
    fn drop(&mut self) {
        YAML_MODE.with(|cell| cell.set(self.0));
    }
}

fn with_yaml_mode<T>(mode: YamlMode, f: impl FnOnce() -> T) -> T {
    let prev = YAML_MODE.with(|cell| cell.replace(mode));
    let _guard = YamlModeGuard(prev);
    f()
}

// Single YAML-to-JSON deserializer shared by strict YAML transcoding, legacy rule fallback,
// and CLI config/baseline fallback. Using one Deserialize type keeps yaml_serde monomorphized
// once while recovering raw YAML scalar spellings on legacy/CLI fallback paths.
struct YamlToJson(serde_json::Value);

impl<'de> Deserialize<'de> for YamlToJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mode = YAML_MODE.with(|cell| cell.get());
        let visitor = YamlToJsonVisitor(mode);
        match mode {
            YamlMode::Any | YamlMode::LegacyRule => deserializer.deserialize_any(visitor),
            YamlMode::ForceString => deserializer.deserialize_string(visitor),
            YamlMode::ForceOptString
            | YamlMode::ForceStringSeq { .. }
            | YamlMode::CliOptMap
            | YamlMode::CliOptMapSeq => deserializer.deserialize_option(visitor),
            YamlMode::SeqOf(_) => deserializer.deserialize_seq(visitor),
            YamlMode::ForceStringMap | YamlMode::CliMap => deserializer.deserialize_map(visitor),
        }
    }
}

struct YamlToJsonVisitor(YamlMode);

impl<'de> serde::de::Visitor<'de> for YamlToJsonVisitor {
    type Value = YamlToJson;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a YAML value")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        self.visit_none()
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        let v = match self.0 {
            YamlMode::CliOptMap | YamlMode::CliMap => serde_json::Value::Object(Default::default()),
            YamlMode::ForceStringSeq { null_to_empty: true } | YamlMode::CliOptMapSeq => {
                serde_json::Value::Array(Vec::new())
            }
            _ => serde_json::Value::Null,
        };
        Ok(YamlToJson(v))
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        let inner_mode = match self.0 {
            YamlMode::ForceOptString => YamlMode::ForceString,
            YamlMode::ForceStringSeq { .. } => YamlMode::SeqOf(YamlElem::ForceString),
            YamlMode::CliOptMap => YamlMode::CliMap,
            YamlMode::CliOptMapSeq => YamlMode::SeqOf(YamlElem::CliMap),
            other => other,
        };
        with_yaml_mode(inner_mode, || YamlToJson::deserialize(deserializer))
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(YamlToJson(serde_json::Value::Bool(v)))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(YamlToJson(serde_json::Value::Number(v.into())))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(YamlToJson(serde_json::Value::Number(v.into())))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        if !v.is_finite() {
            return Err(E::custom("non-finite YAML number is not supported"));
        }
        serde_json::Number::from_f64(v)
            .map(|n| YamlToJson(serde_json::Value::Number(n)))
            .ok_or_else(|| E::custom("non-finite YAML number is not supported"))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(YamlToJson(serde_json::Value::String(v.to_owned())))
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(YamlToJson(serde_json::Value::String(v)))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let elem_mode = match self.0 {
            YamlMode::LegacyRule => YamlMode::LegacyRule,
            YamlMode::SeqOf(YamlElem::ForceString) => YamlMode::ForceString,
            YamlMode::SeqOf(YamlElem::CliMap) => YamlMode::CliMap,
            _ => YamlMode::Any,
        };
        let mut values = Vec::new();
        while let Some(YamlToJson(value)) =
            with_yaml_mode(elem_mode, || seq.next_element::<YamlToJson>())?
        {
            values.push(value);
        }
        Ok(YamlToJson(serde_json::Value::Array(values)))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let key_mode = match self.0 {
            YamlMode::Any => YamlMode::Any,
            _ => YamlMode::ForceString,
        };
        let mut values = serde_json::Map::new();
        while let Some(YamlToJson(raw_key)) =
            with_yaml_mode(key_mode, || map.next_key::<YamlToJson>())?
        {
            let key = match raw_key {
                serde_json::Value::String(s) => s,
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
                _ => return Err(serde::de::Error::custom("key must be a string")),
            };
            let val_mode = match self.0 {
                YamlMode::ForceStringMap => YamlMode::ForceString,
                YamlMode::LegacyRule => match key.as_str() {
                    "rules"
                    | "validation"
                    | "revocation"
                    | "fallbacks"
                    | "content"
                    | "steps"
                    | "request"
                    | "auth"
                    | "oauth2"
                    | "ropc"
                    | "depends_on_rule"
                    | "pattern_requirements"
                    | "checksum"
                    | "actual" => YamlMode::LegacyRule,
                    "id" | "name" | "pattern" | "rule_id" | "variable" | "expected"
                    | "template" | "client_id" | "method" => YamlMode::ForceString,
                    "path" | "body" | "within" | "special_chars" | "requires_capture"
                    | "username" | "password" | "client_secret" | "scope" => {
                        YamlMode::ForceOptString
                    }
                    "examples" | "negative_examples" | "keywords" | "tags" | "references"
                    | "ignore_if_contains" => YamlMode::ForceStringSeq { null_to_empty: false },
                    "headers" => YamlMode::ForceStringMap,
                    _ => YamlMode::Any,
                },
                YamlMode::CliMap => match key.as_str() {
                    "scan" | "rules" | "validation" | "rps_per_rule" | "filters" | "output"
                    | "baseline" | "alerts" | "defaults" | "global" | "git" | "ExactFindings" => {
                        YamlMode::CliOptMap
                    }
                    "repositories" | "findings" | "matches" | "webhooks" => YamlMode::CliOptMapSeq,
                    "enabled"
                    | "disabled"
                    | "exclude"
                    | "excluded"
                    | "paths"
                    | "path_prefixes"
                    | "skip_path_prefixes"
                    | "file_extensions"
                    | "skip_file_extensions"
                    | "skip_words"
                    | "skip_regex"
                    | "extra_ignore_comments"
                    | "skip_aws_accounts"
                    | "enable_internal_ips_for"
                    | "endpoints" => YamlMode::ForceStringSeq { null_to_empty: true },
                    "user_agent_suffix" | "path" => YamlMode::ForceOptString,
                    "id" | "filepath" | "fingerprint" | "rule_id" | "first_seen_at"
                    | "last_updated_at" | "lastupdated" => YamlMode::ForceString,
                    _ => YamlMode::Any,
                },
                _ => YamlMode::Any,
            };
            let YamlToJson(value) = with_yaml_mode(val_mode, || map.next_value::<YamlToJson>())?;
            if values.insert(key.clone(), value).is_some() {
                let msg = match self.0 {
                    YamlMode::LegacyRule => "duplicate rule field".to_owned(),
                    YamlMode::CliMap => "duplicate YAML field".to_owned(),
                    _ => format!("duplicate entry with key \"{key}\""),
                };
                return Err(serde::de::Error::custom(msg));
            }
        }
        Ok(YamlToJson(serde_json::Value::Object(values)))
    }

    fn visit_enum<A: serde::de::EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        use serde::de::VariantAccess;
        let (YamlToJson(tag), variant) =
            with_yaml_mode(YamlMode::ForceString, || data.variant::<YamlToJson>())?;
        let tag_str = match tag {
            serde_json::Value::String(s) => s,
            _ => return Err(serde::de::Error::custom("YAML tag must be a string")),
        };
        let inner = with_yaml_mode(self.0, || variant.newtype_variant::<YamlToJson>())?.0;
        let mut obj = serde_json::Map::new();
        obj.insert(tag_str, inner);
        Ok(YamlToJson(serde_json::Value::Object(obj)))
    }
}

pub(crate) type YamlJsonError = (String, Option<(usize, usize)>);

fn yaml_slice_to_json_value_with_location(
    contents: &[u8],
    mode: YamlMode,
) -> std::result::Result<serde_json::Value, YamlJsonError> {
    with_yaml_mode(mode, || yaml_serde::from_slice::<YamlToJson>(contents))
        .map(|YamlToJson(v)| v)
        .map_err(|e| (e.to_string(), e.location().map(|loc| (loc.line(), loc.column()))))
}

#[doc(hidden)]
pub fn yaml_slice_to_json_vec(contents: &[u8]) -> Result<Vec<u8>> {
    let value = yaml_slice_to_json_value_with_location(contents, YamlMode::Any)
        .map_err(|(msg, _)| anyhow::anyhow!(msg))?;
    Ok(serde_json::to_vec(&value)?)
}

#[doc(hidden)]
pub fn yaml_slice_to_cli_json_vec(contents: &[u8]) -> Result<Vec<u8>> {
    let value = yaml_slice_to_json_value_with_location(contents, YamlMode::CliOptMap)
        .map_err(|(msg, _)| anyhow::anyhow!(msg))?;
    Ok(serde_json::to_vec(&value)?)
}

pub(crate) fn parse_rule_document_with<T>(
    contents: &[u8],
    retain_value: bool,
    parse_value: fn(serde_json::Value) -> std::result::Result<T, String>,
) -> std::result::Result<(T, Option<serde_json::Value>), YamlJsonError> {
    if contents.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(contents)
    {
        let retained = retain_value.then(|| val.clone());
        return parse_value(val).map(|doc| (doc, retained)).map_err(|msg| (msg, Some((1, 1))));
    }
    let val = yaml_slice_to_json_value_with_location(contents, YamlMode::Any)?;
    let retained = retain_value.then(|| val.clone());
    match parse_value(val) {
        Ok(doc) => Ok((doc, retained)),
        Err(error_msg) => {
            if let Ok(legacy_val) =
                yaml_slice_to_json_value_with_location(contents, YamlMode::LegacyRule)
            {
                let retained = retain_value.then(|| legacy_val.clone());
                if let Ok(doc) = parse_value(legacy_val) {
                    return Ok((doc, retained));
                }
            }
            Err((error_msg, None))
        }
    }
}

pub fn load_yaml_file<T: DeserializeOwned, P: AsRef<Path>>(path: P) -> Result<T> {
    load_yaml_file_with(path.as_ref(), |reader| Ok(yaml_serde::from_reader(reader)?))
}

fn load_yaml_rule_file(
    path: &Path,
    load_policy: bool,
) -> Result<(RawRules, Option<RawRulePolicies>)> {
    load_yaml_file_with(path, |mut reader| {
        let mut contents = Vec::new();
        reader.read_to_end(&mut contents)?;
        // Most rule files never request internal IPs. Skip retaining the parsed Value unless
        // the key appears anywhere in the bytes.
        const POLICY_KEY: &[u8] = b"allow_internal_ips";
        let need_policy =
            load_policy && contents.windows(POLICY_KEY.len()).any(|window| window == POLICY_KEY);
        let (rules, retained) =
            parse_rule_document_with(&contents, need_policy, RawRules::from_json_value)
                .map_err(|(message, _)| anyhow::anyhow!(message))?;
        let Some(value) = retained else {
            return Ok((rules, None));
        };
        let policies = RawRulePolicies::from_json_value(value)?;
        ensure!(
            policies.rules.len() == rules.rules.len(),
            "Rule policy entries do not line up with rule definitions"
        );
        Ok((rules, Some(policies)))
    })
}

fn load_yaml_file_with<T>(
    path: &Path,
    parse: impl FnOnce(BufReader<File>) -> Result<T>,
) -> Result<T> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open YAML file: {}", path.display()))?;
    parse(BufReader::new(file))
        .with_context(|| format!("Failed to parse YAML from file: {}", path.display()))
}

#[cfg(test)]
mod yaml_file_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kingfisher_yaml_rules_load_unchanged_without_oauth2() {
        // Unmodified Kingfisher-format examples that omit optional OAuth2 service auth.
        // Keep these as YAML: constructing Rust literals would not test file compatibility.
        let fixtures: &[(&str, &[u8])] = &[
            ("algolia.yml", include_bytes!("fixtures/kingfisher/algolia.yml")),
            ("modal.yml", include_bytes!("fixtures/kingfisher/modal.yml")),
            ("package-upload.yml", include_bytes!("fixtures/kingfisher/package-upload.yml")),
            ("pypi.yml", include_bytes!("fixtures/kingfisher/pypi.yml")),
            ("twitch.yml", include_bytes!("fixtures/kingfisher/twitch.yml")),
        ];
        let rules = Rules::from_paths_and_contents(
            fixtures.iter().map(|(name, contents)| (Path::new(name), *contents)),
            Confidence::Low,
        )
        .unwrap();
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fixtures/kingfisher");
        let file_rules = Rules::from_paths([directory], Confidence::Low).unwrap();
        assert_eq!(rules.rules, file_rules.rules);
        assert_eq!(rules.num_rules(), 6);

        let mut http_rules = 0;
        for rule in rules.iter_rules() {
            let regex = rule.as_regex().unwrap();
            for example in &rule.examples {
                assert!(regex.is_match(example.as_bytes()), "{}: {example}", rule.id);
            }
            if let Some(Validation::Http(http)) = &rule.validation {
                http_rules += 1;
                assert!(http.auth.is_none(), "{} must not require service auth", rule.id);
                let serialized = serde_json::to_value(rule).unwrap();
                assert!(serialized["validation"]["content"].get("auth").is_none());
                let round_trip: RuleSyntax = serde_json::from_value(serialized).unwrap();
                assert_eq!(*rule, round_trip);
            }
        }
        assert_eq!(http_rules, 4);

        let algolia = &rules.rules["kingfisher.algolia.1"];
        let Some(Validation::Http(http)) = &algolia.validation else { panic!() };
        assert_eq!(http.request.headers["X-Algolia-API-Key"], "{{ TOKEN }}");
        assert_eq!(http.request.headers["X-Algolia-Application-Id"], "{{ APPID }}");
        assert_eq!(http.request.url, "https://{{ APPID }}-dsn.algolia.net/1/keys/{{ TOKEN }}");
        let dependency = algolia.depends_on_rule[0].as_ref().unwrap();
        assert_eq!(dependency.rule_id, "kingfisher.algolia.2");
        assert_eq!(dependency.variable, "APPID");
        assert!(!rules.rules[&dependency.rule_id].visible);

        let Some(Validation::Http(pypi)) = &rules.rules["kingfisher.pypi.1"].validation else {
            panic!()
        };
        assert!(pypi.request.response_is_html);
        assert_eq!(pypi.request.multipart.as_ref().unwrap().parts.len(), 11);

        let Some(Validation::Grpc(modal)) = &rules.rules["kingfisher.modal.1"].validation else {
            panic!()
        };
        assert_eq!(modal.request.body.as_deref(), Some("\0\0\0\0\0"));
        assert_eq!(modal.request.headers["x-modal-token-id"], "{{ TOKEN_ID }}");

        let Some(Revocation::HttpMultiStep(twitch)) =
            &rules.rules["kingfisher.twitch.1"].revocation
        else {
            panic!()
        };
        assert_eq!(twitch.steps.len(), 2);
        assert_eq!(twitch.steps[0].request.headers["Authorization"], "OAuth {{ TOKEN }}");
        assert_eq!(
            twitch.steps[1].request.body.as_deref(),
            Some("client_id={{ CLIENT_ID | url_encode }}&token={{ TOKEN | url_encode }}")
        );

        // Exercise the same native compilation path used by the CLI and SDKs, not just Serde.
        crate::RulesDatabase::from_rule_collection(rules).unwrap();
    }

    #[test]
    fn loads_betterleaks_toml_as_namespaced_custom_rules() {
        let path = std::env::temp_dir()
            .join(format!("kingfisher-custom-{}.toml", crate::crypto::uuid_v4()));
        std::fs::write(
            &path,
            r#"
[[rules]]
id = "component"
description = "Component"
regex = '''(component_[a-z]+)'''
confidence = "medium"

[[rules]]
id = "token"
description = "Token"
regex = '''(token=)(demo_[A-Za-z0-9]{16})'''
secretGroup = 2
confidence = "high"
validate = '''{"result": "valid"}'''
components = [{ id = "component", optional = true }]
"#,
        )
        .unwrap();

        let rules = Rules::from_paths([path.as_path()], Confidence::Low).unwrap();
        std::fs::remove_file(path).ok();

        assert!(rules.rules.contains_key("custom.component"));
        let token = rules.rules.get("custom.token").unwrap();
        assert!(token.as_regex().unwrap().is_match(b"token=demo_AbCdEfGhIjKlMnOp"));
        assert!(token.validation.is_some());
        assert_eq!(token.depends_on_rule[0].as_ref().unwrap().rule_id, "custom.component");
    }

    #[test]
    fn directory_loading_ignores_unrelated_toml_files() {
        let directory =
            std::env::temp_dir().join(format!("kingfisher-rules-dir-{}", crate::crypto::uuid_v4()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(
            directory.join("rules.yml"),
            r#"
rules:
  - id: private.directory-rule
    name: Directory YAML rule
    pattern: '(directory_[A-Za-z0-9]+)'
"#,
        )
        .unwrap();
        std::fs::write(
            directory.join("Cargo.toml"),
            "[package]\nname = \"not-a-rule\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            directory.join("pyproject.toml"),
            "[project]\nname = \"not-a-rule\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            directory.join("custom.toml"),
            r#"
[[rules]]
id = "directory-toml"
description = "Directory TOML rule"
regex = '''(toml_[A-Za-z0-9]+)'''
"#,
        )
        .unwrap();

        let rules = Rules::from_directory(&directory, Confidence::Low).unwrap();
        std::fs::remove_dir_all(directory).ok();

        assert_eq!(rules.rules.len(), 2);
        assert!(rules.rules.contains_key("private.directory-rule"));
        assert!(rules.rules.contains_key("custom.directory-toml"));
    }

    #[test]
    fn directory_loading_filters_descendants_by_suffix_but_accepts_an_explicit_file() {
        let directory =
            std::env::temp_dir().join(format!("kingfisher-rules-dir-{}", crate::crypto::uuid_v4()));
        let nested = directory.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(directory.join(".gitignore"), "*\n").unwrap();
        std::fs::write(nested.join(".yaml"), include_bytes!("fixtures/kingfisher/algolia.yml"))
            .unwrap();
        let explicit_file = nested.join("rules.txt");
        std::fs::write(&explicit_file, include_bytes!("fixtures/kingfisher/modal.yml")).unwrap();

        let directory_rules = Rules::from_directory(&directory, Confidence::Low);
        let explicit_rules = Rules::from_directory(&explicit_file, Confidence::Low);
        std::fs::remove_dir_all(directory).unwrap();

        let directory_rules = directory_rules.unwrap();
        assert!(directory_rules.rules.contains_key("kingfisher.algolia.1"));
        assert!(!directory_rules.rules.contains_key("kingfisher.modal.1"));
        assert!(explicit_rules.unwrap().rules.contains_key("kingfisher.modal.1"));
    }

    #[test]
    fn expand_global_filters_applies_default_skip_and_suffix() {
        let yaml = r#"
betterleaks_global_filter:
  kind: string
  value: global
betterleaks_skip_global_filter:
  - skip-rule
betterleaks_filter_suffixes:
  suffix-rule:
    kind: string
    value: suffix
rules:
  - id: default-rule
    name: Default
    pattern: "a"
    betterleaks_filter:
      kind: string
      value: local
  - id: bare-rule
    name: Bare
    pattern: "b"
  - id: skip-rule
    name: Skip
    pattern: "c"
    betterleaks_filter:
      kind: string
      value: skip_only
  - id: suffix-rule
    name: Suffix
    pattern: "d"
    betterleaks_filter:
      kind: string
      value: mid
"#;
        let mut raw: RawRules = yaml_serde::from_str(yaml).unwrap();
        raw.expand_global_filters();

        let lit = |s: &str| BetterleaksExpr::String { value: s.into() };
        let or = |left, right| BetterleaksExpr::Binary {
            operator: "||".into(),
            left: Box::new(left),
            right: Box::new(right),
        };
        let by_id: BTreeMap<_, _> =
            raw.rules.into_iter().map(|r| (r.id, r.betterleaks_filter)).collect();

        assert_eq!(by_id["default-rule"], Some(or(lit("global"), lit("local"))));
        assert_eq!(by_id["bare-rule"], Some(lit("global")));
        assert_eq!(by_id["skip-rule"], Some(lit("skip_only")));
        assert_eq!(by_id["suffix-rule"], Some(or(or(lit("global"), lit("mid")), lit("suffix"))));
    }
}

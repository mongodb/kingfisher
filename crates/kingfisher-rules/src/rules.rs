//! Rule collection and loading utilities.

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use thiserror::Error;
use tracing::{debug, debug_span, error};
use walkdir::WalkDir;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Read},
    path::Path,
};

use crate::rule::Rule;
pub use crate::rule::{BetterleaksExpr, Confidence, Revocation, RuleSyntax, Validation};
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

#[derive(Deserialize)]
struct RawRules {
    #[serde(default)]
    betterleaks_prefilter: Option<BetterleaksExpr>,
    rules: Vec<RuleSyntax>,
}

#[derive(Deserialize)]
struct RawRulePolicies {
    rules: Vec<RawRulePolicy>,
}

#[derive(Deserialize)]
struct RawRulePolicy {
    #[serde(default)]
    allow_internal_ips: bool,
}

impl Rules {
    pub fn new() -> Self {
        Self { rules: BTreeMap::new(), betterleaks_prefilter: None }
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
            match yaml_serde::from_slice::<RawRules>(contents) {
                Ok(rs) => {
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
                Err(e) => {
                    if let Some(location) = e.location() {
                        error!(
                            "Failed to parse rules YAML from {}: {}, at line: {}, column: {}",
                            path.display(),
                            e,
                            location.line(),
                            location.column()
                        );
                        bail!(RulesError::InvalidResponseMatcherVariant(
                            path.display().to_string(),
                            location.line(),
                            location.column(),
                        ));
                    } else {
                        error!("Failed to parse rules YAML from {}: {}", path.display(), e);
                        bail!(RulesError::YamlParseError(format!(
                            "Failed to load rules YAML from {}: {}",
                            path.display(),
                            e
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
        let _span = debug_span!("Rules::from_yaml_file", "{}", path.display()).entered();
        match load_yaml_rule_file(path, opt_ins.is_some()) {
            Ok((rs, policies)) => {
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
        let yaml = crate::betterleaks::import_custom_config(&contents, &path.display().to_string())
            .with_context(|| {
                format!("Failed to import Betterleaks TOML from {}", path.display())
            })?;
        Self::from_paths_and_contents([(path, yaml.as_bytes())], confidence)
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
        let _span = debug_span!("Rules::from_directory", "{}", path.display()).entered();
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
        rule_files.sort();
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
    std::fs::read_to_string(path)
        .ok()
        .and_then(|contents| toml::from_str::<toml::Value>(&contents).ok())
        .and_then(|document| document.get("rules").cloned())
        .is_some_and(|rules| rules.is_array())
}

impl IntoIterator for Rules {
    type Item = RuleSyntax;
    type IntoIter = std::collections::btree_map::IntoValues<String, RuleSyntax>;

    fn into_iter(self) -> Self::IntoIter {
        self.rules.into_values()
    }
}

pub fn load_yaml_file<T: DeserializeOwned, P: AsRef<Path>>(path: P) -> Result<T> {
    load_yaml_file_with(path.as_ref(), |reader| Ok(yaml_serde::from_reader(reader)?))
}

fn load_yaml_rule_file(
    path: &Path,
    load_policy: bool,
) -> Result<(RawRules, Option<RawRulePolicies>)> {
    if !load_policy {
        return load_yaml_file(path).map(|rules| (rules, None));
    }
    load_yaml_file_with(path, |mut reader| {
        let mut contents = Vec::new();
        reader.read_to_end(&mut contents)?;
        let rules: RawRules = yaml_serde::from_slice(&contents)?;
        // Most rule files never request internal IPs. Skip the second parse unless the key
        // appears anywhere in the bytes.
        const POLICY_KEY: &[u8] = b"allow_internal_ips";
        if !contents.windows(POLICY_KEY.len()).any(|window| window == POLICY_KEY) {
            return Ok((rules, None));
        }
        // Parse a second view of the same bytes to retain the legacy RuleSyntax decoder and its
        // diagnostics. The policy follows the rule at the same position in the document.
        let policies: RawRulePolicies = yaml_serde::from_slice(&contents)?;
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
        let path =
            std::env::temp_dir().join(format!("kingfisher-custom-{}.toml", uuid::Uuid::new_v4()));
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
            std::env::temp_dir().join(format!("kingfisher-rules-dir-{}", uuid::Uuid::new_v4()));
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
            std::env::temp_dir().join(format!("kingfisher-rules-dir-{}", uuid::Uuid::new_v4()));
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
}

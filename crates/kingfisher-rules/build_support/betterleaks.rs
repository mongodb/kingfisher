use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use regex::Regex;
use serde::{Deserialize, Serialize};

// The pinned detector's minimum body length can consume an END marker and the
// next BEGIN marker when a short fixture appears before a real key. With the
// explicit structural filter, complete short containers can safely be candidates.
// Derive both labels from the source pattern; unknown upstream forms stay intact.
#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn bounded_private_key_pattern(pattern: &str) -> String {
    const SOURCE: &str = r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S-]{64,}?KEY(?: BLOCK)?-----";
    if pattern != SOURCE {
        return pattern.to_string();
    }
    let (begin, _) = pattern.split_once(r"[\s\S-]{64,}?").expect("known source pattern");
    let end = begin.strip_prefix("(?i)").expect("known source flags").replace("BEGIN", "END");
    format!(r"{begin}[\s\S-]*?{end}")
}

/// Relax assignment context without copying provider token formats into the overlay.
/// Only a single mandatory, top-level capture is supported: retaining its index/name
/// keeps the reported secret and capture-based expressions stable. Parsing the whole
/// pattern before extracting nodes preserves scoped flags (notably Voyage's prefix).
#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn bare_pattern(pattern: &str, secret_group: usize) -> Result<String> {
    use regex_syntax::hir::{Hir, HirKind};

    let compiled = regex::bytes::RegexBuilder::new(pattern).unicode(false).build()?;
    if compiled.captures_len() != 2 || secret_group > 1 {
        bail!("bare requires exactly one secret capture (group 1)");
    }
    let hir =
        regex_syntax::ParserBuilder::new().unicode(false).utf8(false).build().parse(pattern)?;
    let nodes = match hir.kind() {
        HirKind::Concat(nodes) => nodes.as_slice(),
        HirKind::Capture(_) => std::slice::from_ref(&hir),
        _ => bail!("bare requires a mandatory top-level secret capture"),
    };
    let index = nodes
        .iter()
        .position(|node| matches!(node.kind(), HirKind::Capture(_)))
        .ok_or_else(|| anyhow!("bare requires a mandatory top-level secret capture"))?;
    if nodes[index].properties().minimum_len().is_none_or(|len| len == 0) {
        bail!("bare requires a nonempty secret capture");
    }

    // Preserve assertion-only prefixes on already-bare rules. Otherwise replace
    // assignment context with an ASCII token boundary. The delimiter is consumed
    // without lookbehind; the secret remains capture group 1.
    let prefix = &nodes[..index];
    let mut bare = if !prefix.is_empty()
        && prefix.iter().all(|node| matches!(node.kind(), HirKind::Look(_)))
    {
        prefix.to_vec()
    } else {
        vec![
            regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(r"(?:\A|[^A-Za-z0-9_-])")?,
        ]
    };
    bare.extend_from_slice(&nodes[index..]);
    let bare = Hir::concat(bare);
    // HIR's printer emits (?-u:...) around byte classes/assertions. Kingfisher's
    // byte regex engine already runs with unicode=false, so normalizing printer-generated
    // `(?-u:` keeps serialized patterns compact and readable. Reparse and compare trees
    // to enforce semantic equivalence.
    let result = bare.to_string().replace("(?-u:", "(?:");
    let reparsed =
        regex_syntax::ParserBuilder::new().unicode(false).utf8(false).build().parse(&result)?;
    if reparsed != bare {
        bail!("bare serialization changed regex semantics");
    }
    regex::bytes::RegexBuilder::new(&result)
        .unicode(false)
        .build()
        .context("bare generated an invalid byte regex")?;
    Ok(result)
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
const OMITTED_BUILTIN_RULE_IDS: &[&str] = &["generic-password", "generic-username"];

struct BetterleaksConfig {
    min_version: Option<String>,
    extend: Option<BetterleaksExtend>,
    prefilter: Option<String>,
    filter: Option<String>,
    rules: Vec<BetterleaksRule>,
}

struct BetterleaksExtend {
    path: Option<String>,
    use_default: bool,
    disabled_rules: Vec<String>,
}

struct BetterleaksRule {
    id: String,
    description: String,
    regex: Option<String>,
    path: Option<String>,
    secret_group: usize,
    confidence: String,
    specificity: i64,
    tags: Vec<String>,
    keywords: Vec<String>,
    skip_report: bool,
    kingfisher_expr_semantics: BetterleaksExprSemantics,
    validate: Option<String>,
    analyze: Option<String>,
    revoke: Option<String>,
    filter: Option<String>,
    components: Option<Vec<BetterleaksComponent>>,
}

struct BetterleaksComponent {
    id: String,
    optional: bool,
    within: Option<String>,
}

fn toml_expect_str(field: &str, value: &serde_json::Value) -> Result<String> {
    match value {
        serde_json::Value::String(s) => Ok(s.clone()),
        _ => bail!("expected string for field `{field}`"),
    }
}

fn toml_expect_bool(field: &str, value: &serde_json::Value) -> Result<bool> {
    match value {
        serde_json::Value::Bool(b) => Ok(*b),
        _ => bail!("expected boolean for field `{field}`"),
    }
}

fn toml_expect_i64(field: &str, value: &serde_json::Value) -> Result<i64> {
    match value {
        serde_json::Value::Number(n) => {
            n.as_i64().with_context(|| format!("invalid integer for field `{field}`"))
        }
        _ => bail!("expected integer for field `{field}`"),
    }
}

fn toml_expect_usize(field: &str, value: &serde_json::Value) -> Result<usize> {
    let raw = toml_expect_i64(field, value)?;
    usize::try_from(raw)
        .with_context(|| format!("invalid non-negative integer for field `{field}`"))
}

fn toml_expect_string_list(field: &str, value: &serde_json::Value) -> Result<Vec<String>> {
    let serde_json::Value::Array(items) = value else {
        bail!("expected array of strings for field `{field}`");
    };
    items.iter().map(|item| toml_expect_str(field, item)).collect()
}

fn parse_betterleaks_extend(value: &serde_json::Value) -> Result<BetterleaksExtend> {
    let serde_json::Value::Object(table) = value else {
        bail!("expected table for field `extend`");
    };
    let mut extend =
        BetterleaksExtend { path: None, use_default: false, disabled_rules: Vec::new() };
    for (key, v) in table {
        match key.as_str() {
            "path" => extend.path = Some(toml_expect_str(key, v)?),
            "useDefault" => extend.use_default = toml_expect_bool(key, v)?,
            "disabledRules" => extend.disabled_rules = toml_expect_string_list(key, v)?,
            other => bail!("unknown field `{other}` in Betterleaks `extend`"),
        }
    }
    Ok(extend)
}

fn parse_betterleaks_component(value: &serde_json::Value) -> Result<BetterleaksComponent> {
    let serde_json::Value::Object(table) = value else {
        bail!("expected table in `components`");
    };
    let mut id: Option<String> = None;
    let mut optional = false;
    let mut within: Option<String> = None;
    for (key, v) in table {
        match key.as_str() {
            "id" => id = Some(toml_expect_str(key, v)?),
            "optional" => optional = toml_expect_bool(key, v)?,
            "within" => within = Some(toml_expect_str(key, v)?),
            other => bail!("unknown field `{other}` in Betterleaks component"),
        }
    }
    let id = id.ok_or_else(|| anyhow!("missing field `id` in Betterleaks component"))?;
    Ok(BetterleaksComponent { id, optional, within })
}

fn parse_betterleaks_rule(value: &serde_json::Value) -> Result<BetterleaksRule> {
    let serde_json::Value::Object(table) = value else {
        bail!("expected table in `rules`");
    };
    let mut id: Option<String> = None;
    let mut description = String::new();
    let mut regex: Option<String> = None;
    let mut path: Option<String> = None;
    let mut secret_group: Option<usize> = None;
    let mut confidence = String::new();
    let mut specificity = 0_i64;
    let mut tags = Vec::new();
    let mut keywords = Vec::new();
    let mut skip_report = false;
    let mut kingfisher_expr_semantics = BetterleaksExprSemantics::Legacy;
    let mut validate: Option<String> = None;
    let mut analyze: Option<String> = None;
    let mut revoke: Option<String> = None;
    let mut filter: Option<String> = None;
    let mut components: Option<Vec<BetterleaksComponent>> = None;
    for (key, v) in table {
        match key.as_str() {
            "id" => id = Some(toml_expect_str(key, v)?),
            "description" => description = toml_expect_str(key, v)?,
            "regex" => regex = Some(toml_expect_str(key, v)?),
            "path" => path = Some(toml_expect_str(key, v)?),
            "secretGroup" | "valueGroup" => {
                if secret_group.is_some() {
                    bail!("duplicate field `secretGroup`/`valueGroup` in Betterleaks rule");
                }
                secret_group = Some(toml_expect_usize(key, v)?);
            }
            "confidence" => confidence = toml_expect_str(key, v)?,
            "specificity" => specificity = toml_expect_i64(key, v)?,
            "tags" => tags = toml_expect_string_list(key, v)?,
            "keywords" => keywords = toml_expect_string_list(key, v)?,
            "skipReport" => skip_report = toml_expect_bool(key, v)?,
            "kingfisherExprSemantics" => {
                kingfisher_expr_semantics = match toml_expect_str(key, v)?.as_str() {
                    "legacy" => BetterleaksExprSemantics::Legacy,
                    "betterleaks" => BetterleaksExprSemantics::Betterleaks,
                    other => bail!("unknown kingfisherExprSemantics `{other}`"),
                };
            }
            "validate" => validate = Some(toml_expect_str(key, v)?),
            "analyze" => analyze = Some(toml_expect_str(key, v)?),
            "revoke" => revoke = Some(toml_expect_str(key, v)?),
            "filter" => filter = Some(toml_expect_str(key, v)?),
            "components" => {
                let serde_json::Value::Array(items) = v else {
                    bail!("expected array for field `components`");
                };
                components = Some(
                    items.iter().map(parse_betterleaks_component).collect::<Result<Vec<_>>>()?,
                );
            }
            other => bail!("unknown field `{other}` in Betterleaks rule"),
        }
    }
    let id = id.ok_or_else(|| anyhow!("missing field `id` in Betterleaks rule"))?;
    Ok(BetterleaksRule {
        id,
        description,
        regex,
        path,
        secret_group: secret_group.unwrap_or(0),
        confidence,
        specificity,
        tags,
        keywords,
        skip_report,
        kingfisher_expr_semantics,
        validate,
        analyze,
        revoke,
        filter,
        components,
    })
}

fn parse_betterleaks_config(contents: &str) -> Result<BetterleaksConfig> {
    let serde_json::Value::Object(table) =
        crate::toml_lite::parse(contents).context("invalid Betterleaks TOML")?
    else {
        bail!("invalid Betterleaks TOML root");
    };
    let mut config = BetterleaksConfig {
        min_version: None,
        extend: None,
        prefilter: None,
        filter: None,
        rules: Vec::new(),
    };
    for (key, v) in table {
        match key.as_str() {
            "title" | "description" => {
                let _ = toml_expect_str(&key, &v)?;
            }
            "minVersion" => config.min_version = Some(toml_expect_str(&key, &v)?),
            "extend" => config.extend = Some(parse_betterleaks_extend(&v)?),
            "prefilter" => config.prefilter = Some(toml_expect_str(&key, &v)?),
            "filter" => config.filter = Some(toml_expect_str(&key, &v)?),
            "rules" => {
                let serde_json::Value::Array(items) = v else {
                    bail!("expected array for field `rules`");
                };
                config.rules =
                    items.iter().map(parse_betterleaks_rule).collect::<Result<Vec<_>>>()?;
            }
            other => bail!("unknown field `{other}` in Betterleaks config"),
        }
    }
    Ok(config)
}

#[allow(unexpected_cfgs)]
#[cfg_attr(any(test, not(kingfisher_rules_bundled_assets)), derive(Serialize))]
struct Snapshot {
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Option::is_none")
    )]
    betterleaks_prefilter: Option<BetterleaksExpr>,
    rules: Vec<ImportedRule>,
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Deserialize)]
struct CapabilityOverlay {
    version: u32,
    #[serde(default)]
    rules: BTreeMap<String, RuleCapabilities>,
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Default, Deserialize)]
struct RuleCapabilities {
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    verify_candidates: Vec<String>,
    #[serde(default)]
    component_within_overrides: BTreeMap<String, String>,
    access_map: Option<BetterleaksAccessMap>,
    revocation: Option<yaml_serde::Value>,
    revocation_bindings: Option<BetterleaksRevocationBindings>,
    validation: Option<TypedValidation>,
    validation_override: Option<String>,
    analyze_override: Option<String>,
    filter_override: Option<String>,
    authoritative: Option<bool>,
    confidence: Option<String>,
    tls_mode: Option<String>,
    #[serde(default)]
    bare: bool,
}

/// Kingfisher validators that can be bound directly to a Betterleaks detector.
#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum TypedValidation {
    Named(NamedTypedValidation),
    Configured(ConfiguredTypedValidation),
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Deserialize)]
enum NamedTypedValidation {
    #[serde(rename = "Assumed")]
    Assumed,
    #[serde(rename = "JWT")]
    Jwt,
    #[serde(rename = "MongoDB")]
    MongoDb,
    #[serde(rename = "CredentialUri")]
    CredentialUri,
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Deserialize)]
#[serde(tag = "type", content = "content")]
enum ConfiguredTypedValidation {
    Ethereum(EthereumValidation),
}

#[allow(unexpected_cfgs)]
#[cfg_attr(any(test, not(kingfisher_rules_bundled_assets)), derive(Serialize))]
#[cfg_attr(any(test, not(kingfisher_rules_bundled_assets)), serde(untagged))]
enum ImportedRevocation {
    #[allow(unexpected_cfgs)]
    #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
    Overlay(yaml_serde::Value),
    Betterleaks(Validation),
}

#[allow(unexpected_cfgs)]
#[cfg_attr(any(test, not(kingfisher_rules_bundled_assets)), derive(Serialize))]
struct ImportedRule {
    name: String,
    id: String,
    pattern: String,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Vec::is_empty")
    )]
    references: Vec<String>,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "is_zero")
    )]
    specificity: i64,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Vec::is_empty")
    )]
    tags: Vec<String>,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Vec::is_empty")
    )]
    keywords: Vec<String>,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "is_false")
    )]
    betterleaks_path_only: bool,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "is_medium")
    )]
    confidence: String,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "is_true")
    )]
    authoritative: bool,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "is_true")
    )]
    visible: bool,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Option::is_none")
    )]
    validation: Option<Validation>,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Option::is_none")
    )]
    revocation: Option<ImportedRevocation>,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Vec::is_empty")
    )]
    depends_on_rule: Vec<DependsOnRule>,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Option::is_none")
    )]
    path: Option<String>,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Option::is_none")
    )]
    betterleaks_filter: Option<BetterleaksExpr>,
    betterleaks_secret_group: usize,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Option::is_none")
    )]
    #[allow(dead_code)]
    tls_mode: Option<String>,
}

#[allow(unexpected_cfgs)]
#[cfg_attr(any(test, not(kingfisher_rules_bundled_assets)), derive(Serialize))]
struct DependsOnRule {
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "is_false")
    )]
    verify_candidates: bool,
    rule_id: String,
    variable: String,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "is_false")
    )]
    optional: bool,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Option::is_none")
    )]
    within: Option<String>,
}

#[allow(unexpected_cfgs)]
#[cfg_attr(any(test, not(kingfisher_rules_bundled_assets)), derive(Serialize))]
#[cfg_attr(
    any(test, not(kingfisher_rules_bundled_assets)),
    serde(tag = "type", content = "content")
)]
enum Validation {
    Betterleaks(Box<BetterleaksValidation>),
    #[allow(unexpected_cfgs)]
    #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
    Assumed,
    #[allow(unexpected_cfgs)]
    #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
    #[serde(rename = "AWS")]
    Aws,
    #[allow(unexpected_cfgs)]
    #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
    #[serde(rename = "JWT")]
    Jwt,
    #[allow(unexpected_cfgs)]
    #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
    MongoDB,
    #[allow(unexpected_cfgs)]
    #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
    CredentialUri,
    #[allow(unexpected_cfgs)]
    #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
    Ethereum(EthereumValidation),
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum EthereumValidation {
    PrivateKey,
    PublicKey,
    Mnemonic,
}

#[allow(unexpected_cfgs)]
#[cfg_attr(any(test, not(kingfisher_rules_bundled_assets)), derive(Serialize))]
struct BetterleaksValidation {
    #[allow(dead_code)]
    source: String,
    expression: BetterleaksExpr,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "BetterleaksExprSemantics::is_legacy")
    )]
    expr_semantics: BetterleaksExprSemantics,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(
        any(test, not(kingfisher_rules_bundled_assets)),
        serde(skip_serializing_if = "Option::is_none")
    )]
    analyze: Option<BetterleaksExpr>,
    #[allow(unexpected_cfgs)]
    #[cfg_attr(any(test, not(kingfisher_rules_bundled_assets)), serde(default))]
    components: BTreeMap<String, String>,
    #[allow(unexpected_cfgs)]
    #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
    #[serde(default, skip_serializing_if = "BetterleaksCapabilities::is_empty")]
    capabilities: BetterleaksCapabilities,
}

/// JSON and expression semantics used by a provider validation or analysis program.
#[derive(
    Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum BetterleaksExprSemantics {
    #[default]
    Legacy,
    Betterleaks,
}

impl BetterleaksExprSemantics {
    pub(crate) fn is_legacy(&self) -> bool {
        *self == Self::Legacy
    }
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Default, Deserialize, Serialize)]
struct BetterleaksCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_map: Option<BetterleaksAccessMap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revocation_bindings: Option<BetterleaksRevocationBindings>,
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
impl BetterleaksCapabilities {
    fn is_empty(&self) -> bool {
        self.access_map.is_none() && self.revocation_bindings.is_none()
    }
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Deserialize, Serialize)]
struct BetterleaksAccessMap {
    handler: BetterleaksAccessMapHandler,
    #[serde(default)]
    inputs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_false")]
    reachable_2xx: bool,
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum BetterleaksAccessMapHandler {
    Aws,
    Gcp,
    GcpApiKey,
    AzureClientSecret,
    AzureStorage,
    Algolia,
    Alibaba,
    Artifactory,
    Salesforce,
    Airtable,
    Anthropic,
    Auth0,
    Buildkite,
    Circleci,
    Digitalocean,
    Fastly,
    Github,
    Gitlab,
    Harness,
    Huggingface,
    IbmCloud,
    Monday,
    Openai,
    Paypal,
    Pinecone,
    Sendgrid,
    Sendinblue,
    Stripe,
    Terraform,
    WeightsAndBiases,
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
#[derive(Clone, Deserialize, Serialize)]
struct BetterleaksRevocationBindings {
    #[serde(default = "default_finding_secret_source")]
    secret: String,
    #[serde(default)]
    variables: BTreeMap<String, String>,
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn default_finding_secret_source() -> String {
    "finding.secret".to_string()
}

#[cfg(kingfisher_rules_bundled_assets)]
use crate::rule::BetterleaksExpr;

#[cfg(not(kingfisher_rules_bundled_assets))]
#[derive(Debug, Serialize, PartialEq, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum BetterleaksExpr {
    Nil,
    Identifier {
        value: String,
    },
    Integer {
        value: i64,
    },
    Float {
        value: String,
    },
    Bool {
        value: bool,
    },
    String {
        value: String,
    },
    Unary {
        operator: String,
        node: Box<BetterleaksExpr>,
    },
    Binary {
        operator: String,
        left: Box<BetterleaksExpr>,
        right: Box<BetterleaksExpr>,
    },
    Chain {
        node: Box<BetterleaksExpr>,
    },
    Member {
        node: Box<BetterleaksExpr>,
        property: Box<BetterleaksExpr>,
        #[serde(default)]
        optional: bool,
        #[serde(default)]
        method: bool,
    },
    Slice {
        node: Box<BetterleaksExpr>,
        from: Box<BetterleaksExpr>,
        to: Box<BetterleaksExpr>,
    },
    Call {
        callee: Box<BetterleaksExpr>,
        #[serde(default)]
        arguments: Vec<BetterleaksExpr>,
    },
    Builtin {
        name: String,
        #[serde(default)]
        arguments: Vec<BetterleaksExpr>,
    },
    Conditional {
        cond: Box<BetterleaksExpr>,
        exp1: Box<BetterleaksExpr>,
        exp2: Box<BetterleaksExpr>,
    },
    VariableDeclarator {
        name: String,
        value: Box<BetterleaksExpr>,
        expr: Box<BetterleaksExpr>,
    },
    Sequence {
        #[serde(default)]
        nodes: Vec<BetterleaksExpr>,
    },
    Array {
        #[serde(default)]
        nodes: Vec<BetterleaksExpr>,
    },
    Map {
        #[serde(default)]
        pairs: Vec<BetterleaksExpr>,
    },
    Pair {
        key: Box<BetterleaksExpr>,
        value: Box<BetterleaksExpr>,
    },
    Predicate {
        node: Box<BetterleaksExpr>,
    },
    Pointer {
        name: String,
    },
}

#[allow(dead_code, unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
pub fn import_config(contents: &str, source: &str, capabilities: &str) -> Result<String> {
    import_config_with_references(contents, source, capabilities, &BTreeMap::new())
}

#[allow(dead_code, unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
pub fn import_config_with_references(
    contents: &str,
    source: &str,
    capabilities: &str,
    references: &BTreeMap<String, String>,
) -> Result<String> {
    let capability_overlay: CapabilityOverlay =
        yaml_serde::from_str(capabilities).context("invalid Betterleaks capability overlay")?;
    let (snapshot, source_count, omitted_low_value, omitted_path_only) =
        import_snapshot_with_namespace(
            contents,
            capability_overlay,
            "betterleaks.",
            true,
            references,
        )?;
    let yaml = yaml_serde::to_string(&snapshot)?;
    Ok(format!(
        "# Generated from source {source}; do not edit.\n\
         # Imported {} of {source_count} Betterleaks rules. Omitted low-value generic rules: {}.\n\
         # Omitted filename-only built-in rules: {}.\n\
         # Custom path-only rules retain path matching semantics.\n{yaml}",
        source_count - omitted_low_value.len() - omitted_path_only.len(),
        omitted_low_value.join(", "),
        omitted_path_only.join(", "),
    ))
}

/// Import a Betterleaks TOML config supplied as a Kingfisher custom rule file,
/// returning a YAML document (used by tests and CLI inspection helpers).
#[allow(dead_code, unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
pub(crate) fn import_custom_config(contents: &str, source: &str) -> Result<String> {
    let (snapshot, source_count) = import_custom_snapshot(contents)?;
    let yaml = yaml_serde::to_string(&snapshot)?;
    Ok(format!(
        "# Generated from source {source}; do not edit.\n\
         # Imported {source_count} of {source_count} Betterleaks rules. Omitted low-value generic rules: .\n\
         # Omitted filename-only built-in rules: .\n\
         # Custom path-only rules retain path matching semantics.\n{yaml}",
    ))
}

/// Import a Betterleaks TOML config supplied as a Kingfisher custom rule file,
/// directly constructing runtime `Rules` without serializing `Snapshot` through JSON.
#[allow(dead_code, unexpected_cfgs)]
#[cfg(kingfisher_rules_bundled_assets)]
pub(crate) fn import_custom_config_rules(
    contents: &str,
    confidence: crate::rule::Confidence,
) -> Result<crate::rules::Rules> {
    let (snapshot, _) = import_custom_snapshot(contents)?;
    let mut rules = BTreeMap::new();
    for rule in snapshot.rules {
        let rule_confidence = match rule.confidence.as_str() {
            "low" => crate::rule::Confidence::Low,
            "high" => crate::rule::Confidence::High,
            _ => crate::rule::Confidence::Medium,
        };
        if !rule_confidence.is_at_least(&confidence) {
            continue;
        }
        let validation = rule.validation.map(|v| match v {
            Validation::Betterleaks(v) => {
                crate::rule::Validation::Betterleaks(crate::rule::BetterleaksValidation {
                    #[cfg(debug_assertions)]
                    source: v.source,
                    expression: v.expression,
                    expr_semantics: v.expr_semantics,
                    analyze: v.analyze,
                    components: v.components,
                    capabilities: crate::rule::BetterleaksCapabilities::default(),
                })
            }
            #[cfg(test)]
            _ => unreachable!("custom TOML rules only emit Betterleaks validation"),
        });
        let revocation = match rule.revocation {
            Some(ImportedRevocation::Betterleaks(Validation::Betterleaks(v))) => {
                if !v.expr_semantics.is_legacy() {
                    bail!("expr_semantics applies to validation and analysis");
                }
                Some(crate::rule::Revocation::Betterleaks(crate::rule::BetterleaksValidation {
                    #[cfg(debug_assertions)]
                    source: v.source,
                    expression: v.expression,
                    expr_semantics: v.expr_semantics,
                    analyze: v.analyze,
                    components: v.components,
                    capabilities: crate::rule::BetterleaksCapabilities::default(),
                }))
            }
            #[cfg(test)]
            Some(_) => unreachable!("custom TOML rules only emit Betterleaks revocation"),
            None => None,
        };
        let depends_on_rule = rule
            .depends_on_rule
            .into_iter()
            .map(|dep| {
                Some(crate::rule::DependsOnRule {
                    verify_candidates: dep.verify_candidates,
                    rule_id: dep.rule_id,
                    variable: dep.variable,
                    optional: dep.optional,
                    within: dep.within,
                })
            })
            .collect();
        let syntax = crate::rule::RuleSyntax {
            name: rule.name,
            id: rule.id,
            pattern: rule.pattern,
            specificity: rule.specificity,
            tags: rule.tags,
            keywords: rule.keywords,
            betterleaks_path_only: rule.betterleaks_path_only,
            path: rule.path,
            betterleaks_filter: rule.betterleaks_filter,
            betterleaks_secret_group: Some(rule.betterleaks_secret_group),
            authoritative: rule.authoritative,
            vectorscan_compatible: true,
            min_entropy: 0.0,
            confidence: rule_confidence,
            visible: rule.visible,
            examples: Vec::new(),
            negative_examples: Vec::new(),
            references: rule.references,
            validation,
            revocation,
            fallbacks: Vec::new(),
            depends_on_rule,
            pattern_requirements: None,
            tls_mode: None,
        };
        rules.insert(syntax.id.clone(), syntax);
    }
    Ok(crate::rules::Rules::from_parts(rules, snapshot.betterleaks_prefilter))
}

/// Parse custom YAML Expr source directly into `crate::rule::BetterleaksExpr`.
#[allow(dead_code, unexpected_cfgs)]
#[cfg(kingfisher_rules_bundled_assets)]
pub(crate) fn parse_custom_provider_expr(
    source: &str,
    semantics: BetterleaksExprSemantics,
) -> Result<crate::rule::BetterleaksExpr> {
    if semantics.is_legacy() { parse_expression(source) } else { parse_upstream_expression(source) }
}

/// Parse custom YAML Expr source into the same portable JSON representation as imported TOML.
#[allow(dead_code, unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
pub(crate) fn parse_custom_expression(source: &str) -> Result<serde_json::Value> {
    Ok(serde_json::to_value(parse_expression(source)?)?)
}

#[allow(dead_code, unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
pub(crate) fn parse_custom_provider_expression(
    source: &str,
    semantics: BetterleaksExprSemantics,
) -> Result<serde_json::Value> {
    if semantics.is_legacy() {
        parse_custom_expression(source)
    } else {
        Ok(serde_json::to_value(parse_upstream_expression(source)?)?)
    }
}

#[allow(unexpected_cfgs)]
fn archived_defaults() -> Result<String> {
    #[cfg(kingfisher_rules_bundled_assets)]
    {
        let bytes = crate::defaults::read_rules_asset(crate::defaults::ASSET_BETTERLEAKS_TOML)
            .context("failed to read archived Betterleaks defaults")?;
        serde_json::from_slice(&bytes).context("archived Betterleaks defaults are not valid JSON")
    }
    #[cfg(not(kingfisher_rules_bundled_assets))]
    {
        use std::io::Read;

        let mut defaults = String::new();
        flate2::read::GzDecoder::new(include_bytes!("../data/betterleaks.toml.gz").as_slice())
            .read_to_string(&mut defaults)
            .context("failed to read archived Betterleaks defaults")?;
        Ok(defaults)
    }
}

fn resolve_config(
    contents: &str,
    ancestry: &mut Vec<std::path::PathBuf>,
    depth: usize,
) -> Result<BetterleaksConfig> {
    let mut config: BetterleaksConfig =
        parse_betterleaks_config(contents).context("invalid Betterleaks TOML")?;
    config.min_version = config.min_version.filter(|value| !value.trim().is_empty());
    config.prefilter = config.prefilter.filter(|value| !value.trim().is_empty());
    config.filter = config.filter.filter(|value| !value.trim().is_empty());
    for rule in &mut config.rules {
        rule.validate = rule.validate.take().filter(|value| !value.trim().is_empty());
        rule.analyze = rule.analyze.take().filter(|value| !value.trim().is_empty());
        rule.revoke = rule.revoke.take().filter(|value| !value.trim().is_empty());
        rule.filter = rule.filter.take().filter(|value| !value.trim().is_empty());
    }
    if let Some(version) = config.min_version.as_deref() {
        // This declares the Betterleaks configuration dialect, not Kingfisher's binary version.
        // Accept v1/v2 constraints while refusing a future incompatible dialect explicitly.
        let pattern =
            Regex::new(r"^v?([0-9]+)\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")?;
        let captures = pattern
            .captures(version)
            .ok_or_else(|| anyhow!("invalid Betterleaks minVersion {version:?}"))?;
        let major: u64 = captures[1].parse()?;
        if major > 2 {
            bail!(
                "unsupported Betterleaks minVersion {version:?}: supported configuration major version is 2"
            );
        }
    }
    let mut ids = BTreeSet::new();
    for rule in &config.rules {
        if !ids.insert(rule.id.clone()) {
            bail!("duplicate Betterleaks rule ID {:?}", rule.id);
        }
    }
    let Some(extend) = config.extend.take() else { return Ok(config) };
    if extend.path.as_deref().is_some_and(|path| !path.is_empty()) && extend.use_default {
        bail!("Betterleaks extend.path and extend.useDefault are mutually exclusive");
    }
    let path = extend.path.filter(|path| !path.is_empty());
    if path.is_none() && !extend.use_default {
        return Ok(config);
    }
    if depth >= 2 {
        bail!("Betterleaks config extension exceeds maximum depth of 2");
    }
    let base_contents = if let Some(path) = path.as_deref() {
        let canonical = std::fs::canonicalize(path)
            .with_context(|| format!("failed to load extended Betterleaks config {path:?}"))?;
        if ancestry.contains(&canonical) {
            bail!("Betterleaks config extension cycle at {path:?}");
        }
        ancestry.push(canonical);
        std::fs::read_to_string(path)
            .with_context(|| format!("failed to load extended Betterleaks config {path:?}"))?
    } else {
        archived_defaults()?
    };
    let base = resolve_config(&base_contents, ancestry, depth + 1)?;
    if path.is_some() {
        ancestry.pop();
    }
    let mut disabled = BTreeSet::new();
    for id in extend.disabled_rules {
        disabled.insert(id);
    }
    config.rules.extend(
        base.rules
            .into_iter()
            .filter(|rule| !ids.contains(&rule.id) && !disabled.contains(&rule.id)),
    );
    config.prefilter = extend_expression(base.prefilter, config.prefilter);
    config.filter = extend_expression(base.filter, config.filter);
    Ok(config)
}

fn extend_expression(base: Option<String>, child: Option<String>) -> Option<String> {
    match (
        base.filter(|source| !source.trim().is_empty()),
        child.filter(|source| !source.trim().is_empty()),
    ) {
        (Some(base), Some(child)) => Some(format!("({base}) || ({child})")),
        (base, child) => base.or(child),
    }
}

fn validate_component_within(window: &str, rule_id: &str) -> Result<()> {
    let window_pattern = Regex::new(r"^[+-]?[0-9]+[CcLl]?$")?;
    let trimmed = window.trim();
    if trimmed.is_empty() {
        bail!("invalid component within {window:?} on {rule_id}");
    }
    for token in trimmed.split(',').map(str::trim) {
        if !window_pattern.is_match(token)
            || token
                .trim_start_matches(['+', '-'])
                .trim_end_matches(['C', 'c', 'L', 'l'])
                .parse::<usize>()
                .is_err()
        {
            bail!("invalid component within {window:?} on {rule_id}");
        }
    }
    Ok(())
}

fn validate_source_config(config: &BetterleaksConfig) -> Result<()> {
    let mut rules = BTreeMap::new();
    for rule in &config.rules {
        rules.insert(rule.id.as_str(), rule);
    }
    for rule in &config.rules {
        if rule.id.trim().is_empty() {
            bail!("Betterleaks rule id is missing or empty");
        }
        let path_only = rule.regex.as_deref().is_none_or(str::is_empty);
        if path_only && rule.path.as_deref().is_none_or(str::is_empty) {
            bail!("Betterleaks rule {} has neither regex nor path", rule.id);
        }
        if path_only
            && (rule.secret_group != 0
                || rule.components.as_ref().is_some_and(|components| !components.is_empty())
                || rule.validate.is_some()
                || rule.analyze.is_some()
                || rule.revoke.is_some())
        {
            bail!(
                "path-only Betterleaks rule {} cannot declare captures, components, validation, analysis, or revocation",
                rule.id
            );
        }
        if rule.analyze.is_some() && rule.validate.is_none() {
            bail!("analysis on {} requires a validation expression", rule.id);
        }
        if !rule.kingfisher_expr_semantics.is_legacy()
            && rule.validate.is_none()
            && rule.revoke.is_none()
        {
            bail!(
                "kingfisherExprSemantics on {} requires a validation or revocation expression",
                rule.id
            );
        }
        let mut components = BTreeSet::new();
        for component in rule.components.as_deref().unwrap_or_default() {
            if component.id == rule.id {
                bail!("Betterleaks rule {} cannot reference itself as a component", rule.id);
            }
            if !components.insert(&component.id) {
                bail!("duplicate component {} on {}", component.id, rule.id);
            }
            let Some(target) = rules.get(component.id.as_str()) else {
                bail!("component {} on {} does not exist", component.id, rule.id)
            };
            if target.regex.as_deref().is_none_or(str::is_empty)
                || target.components.as_ref().is_some_and(|components| !components.is_empty())
            {
                bail!(
                    "component {} on {} must be a content rule without components",
                    component.id,
                    rule.id
                );
            }
            if let Some(window) =
                component.within.as_deref().map(str::trim).filter(|window| !window.is_empty())
            {
                validate_component_within(window, &rule.id)?;
            }
        }
    }
    Ok(())
}

fn import_custom_snapshot(contents: &str) -> Result<(Snapshot, usize)> {
    const NAMESPACE: &str = "custom.";
    let source_config = resolve_config(contents, &mut Vec::new(), 0)?;
    validate_source_config(&source_config)?;
    let source_count = source_config.rules.len();
    let prefilter = source_config
        .prefilter
        .as_deref()
        .map(parse_expression)
        .transpose()
        .context("failed to parse the Betterleaks global prefilter")?;
    if let Some(expression) = prefilter.as_ref() {
        validate_filter_expression(expression)
            .context("unsupported operation in the Betterleaks global prefilter")?;
    }
    let global_filter = source_config
        .filter
        .as_deref()
        .map(parse_expression)
        .transpose()
        .context("failed to parse the Betterleaks global filter")?;
    if let Some(expression) = global_filter.as_ref() {
        validate_filter_expression(expression)
            .context("unsupported operation in the Betterleaks global filter")?;
    }
    let mut imported = Vec::with_capacity(source_count);

    for source_rule in source_config.rules {
        let path_only = source_rule.regex.as_deref().is_none_or(str::is_empty);
        let source_pattern = if path_only {
            "(?:)".to_string()
        } else {
            source_rule.regex.clone().expect("checked regex")
        };
        let compiled_pattern = regex::bytes::RegexBuilder::new(&source_pattern)
            .unicode(false)
            .size_limit(16 * 1024 * 1024)
            .build()
            .with_context(|| {
                format!("Betterleaks rule {} is not Rust-regex compatible", source_rule.id)
            })?;
        if source_rule.secret_group > 0
            && source_rule.secret_group >= compiled_pattern.captures_len()
        {
            bail!(
                "configured secret group {} does not exist on {} ({} capture groups)",
                source_rule.secret_group,
                source_rule.id,
                compiled_pattern.captures_len().saturating_sub(1)
            );
        }
        if let Some(path) = source_rule.path.as_deref() {
            regex::bytes::RegexBuilder::new(path)
                .build()
                .or_else(|_| regex::bytes::RegexBuilder::new(path).unicode(false).build())
                .with_context(|| format!("invalid path regex on {}", source_rule.id))?;
        }

        let source_components = source_rule.components.as_deref().unwrap_or_default();
        let mut components = BTreeMap::new();
        for component in source_components {
            components.insert(component.id.clone(), component_variable(&component.id));
        }
        let depends_on_rule = source_components
            .iter()
            .map(|component| DependsOnRule {
                rule_id: qualify_id(&component.id, NAMESPACE),
                verify_candidates: false,
                variable: component_variable(&component.id),
                optional: component.optional,
                within: Some(component.within.clone().unwrap_or_else(|| "0".to_string())),
            })
            .collect();

        let provider_parser = if source_rule.kingfisher_expr_semantics.is_legacy() {
            parse_expression
        } else {
            parse_upstream_expression
        };
        let validation_expression = source_rule
            .validate
            .as_deref()
            .map(provider_parser)
            .transpose()
            .with_context(|| format!("failed to parse validation for {}", source_rule.id))?;
        if let Some(expression) = validation_expression.as_ref() {
            validate_validation_expression(expression).with_context(|| {
                format!("unsupported validation operation in {}", source_rule.id)
            })?;
        }
        let analysis_expression =
            source_rule
                .analyze
                .as_deref()
                .map(provider_parser)
                .transpose()
                .with_context(|| format!("failed to parse analysis for {}", source_rule.id))?;
        if let Some(expression) = analysis_expression.as_ref() {
            validate_analysis_expression(expression)
                .with_context(|| format!("unsupported analysis operation in {}", source_rule.id))?;
        }
        if validation_expression.is_none() && analysis_expression.is_some() {
            bail!(
                "access-map/analysis/revocation bindings on {} require Betterleaks validation",
                source_rule.id
            );
        }
        let validation = validation_expression.map(|expression| {
            Validation::Betterleaks(Box::new(BetterleaksValidation {
                source: source_rule.validate.expect("parsed validation has source"),
                expression,
                expr_semantics: source_rule.kingfisher_expr_semantics,
                analyze: analysis_expression,
                components: components.clone(),
                #[allow(unexpected_cfgs)]
                #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
                capabilities: BetterleaksCapabilities::default(),
            }))
        });
        let confidence = match source_rule.confidence.to_ascii_lowercase().as_str() {
            "" | "medium" => "medium",
            "low" => "low",
            "high" => "high",
            other => bail!("unsupported confidence {other:?} on {}", source_rule.id),
        };
        let rule_filter = source_rule
            .filter
            .as_deref()
            .map(parse_expression)
            .transpose()
            .with_context(|| format!("failed to parse filter for {}", source_rule.id))?;
        if let Some(expression) = rule_filter.as_ref() {
            validate_filter_expression(expression)
                .with_context(|| format!("unsupported filter operation in {}", source_rule.id))?;
        }
        let betterleaks_filter = combine_filters([global_filter.clone(), rule_filter]);
        let revocation = match source_rule.revoke.as_deref() {
            Some(source) => {
                let expression = provider_parser(source).with_context(|| {
                    format!("failed to parse revocation for {}", source_rule.id)
                })?;
                validate_revocation_expression(&expression).with_context(|| {
                    format!("unsupported revocation operation in {}", source_rule.id)
                })?;
                Some(ImportedRevocation::Betterleaks(Validation::Betterleaks(Box::new(
                    BetterleaksValidation {
                        source: source.to_string(),
                        expression,
                        expr_semantics: source_rule.kingfisher_expr_semantics,
                        analyze: None,
                        components,
                        #[allow(unexpected_cfgs)]
                        #[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
                        capabilities: BetterleaksCapabilities::default(),
                    },
                ))))
            }
            None => None,
        };

        imported.push(ImportedRule {
            name: if source_rule.description.trim().is_empty() {
                source_rule.id.clone()
            } else {
                source_rule.description
            },
            id: qualify_id(&source_rule.id, NAMESPACE),
            pattern: source_pattern,
            references: Vec::new(),
            specificity: source_rule.specificity,
            tags: source_rule.tags,
            keywords: source_rule.keywords,
            betterleaks_path_only: path_only,
            confidence: confidence.to_string(),
            authoritative: true,
            visible: !source_rule.skip_report,
            validation,
            revocation,
            depends_on_rule,
            path: source_rule.path,
            betterleaks_filter,
            betterleaks_secret_group: source_rule.secret_group,
            tls_mode: None,
        });
    }
    crate::sort_stable_by(&mut imported, |left, right| left.id.cmp(&right.id));
    Ok((Snapshot { betterleaks_prefilter: prefilter, rules: imported }, source_count))
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn import_snapshot_with_namespace(
    contents: &str,
    mut capability_overlay: CapabilityOverlay,
    namespace: &str,
    filter_builtins: bool,
    references: &BTreeMap<String, String>,
) -> Result<(Snapshot, usize, Vec<String>, Vec<String>)> {
    let source_config = resolve_config(contents, &mut Vec::new(), 0)?;
    validate_source_config(&source_config)?;
    if capability_overlay.version != 1 {
        bail!("unsupported Betterleaks capability overlay version {}", capability_overlay.version);
    }
    let source_count = source_config.rules.len();
    let parse_source = if filter_builtins { parse_upstream_expression } else { parse_expression };
    let mut prefilter = source_config
        .prefilter
        .as_deref()
        .map(parse_source)
        .transpose()
        .context("failed to parse the Betterleaks global prefilter")?;
    if let Some(expression) = prefilter.as_mut() {
        if filter_builtins {
            remove_builtin_confidence_computation("global prefilter", expression)?;
        }
        validate_filter_expression(expression)
            .context("unsupported operation in the Betterleaks global prefilter")?;
    }
    let global_filter = source_config
        .filter
        .as_deref()
        .map(parse_source)
        .transpose()
        .context("failed to parse the Betterleaks global filter")?;
    if let Some(expression) = global_filter.as_ref() {
        validate_filter_expression(expression)
            .context("unsupported operation in the Betterleaks global filter")?;
    }
    let mut imported = Vec::with_capacity(source_count);
    let mut omitted_low_value = Vec::new();
    let mut omitted_path_only = Vec::new();

    for source_rule in source_config.rules {
        if filter_builtins && OMITTED_BUILTIN_RULE_IDS.contains(&source_rule.id.as_str()) {
            omitted_low_value.push(source_rule.id);
            continue;
        }
        let path_only = source_rule.regex.as_deref().is_none_or(str::is_empty);
        // A filename alone is not evidence of exposed secret material. Keep these
        // rules available to explicit custom configs, but never bundle them.
        if filter_builtins && path_only {
            omitted_path_only.push(source_rule.id);
            continue;
        }
        let rule_capabilities =
            capability_overlay.rules.remove(&source_rule.id).unwrap_or_default();
        let source_pattern = if path_only {
            if rule_capabilities.bare {
                bail!("bare on {} requires a regex", source_rule.id);
            }
            if !rule_capabilities.verify_candidates.is_empty()
                || !rule_capabilities.component_within_overrides.is_empty()
                || rule_capabilities.access_map.is_some()
                || rule_capabilities.revocation.is_some()
                || rule_capabilities.validation.is_some()
                || rule_capabilities.validation_override.is_some()
                || rule_capabilities.analyze_override.is_some()
            {
                bail!("capabilities target path-only Betterleaks rule {}", source_rule.id);
            }
            "(?:)".to_string()
        } else {
            source_rule.regex.clone().expect("checked regex")
        };
        let source_pattern = if filter_builtins
            && source_rule.id == "private-key"
            && rule_capabilities
                .filter_override
                .as_deref()
                .is_some_and(|filter| filter.contains("malformedPrivateKey("))
        {
            bounded_private_key_pattern(&source_pattern)
        } else {
            source_pattern
        };
        let compiled_pattern = regex::bytes::RegexBuilder::new(&source_pattern)
            .unicode(false)
            .size_limit(16 * 1024 * 1024)
            .build()
            .with_context(|| {
                format!("Betterleaks rule {} is not Rust-regex compatible", source_rule.id)
            })?;
        if source_rule.secret_group > 0
            && source_rule.secret_group >= compiled_pattern.captures_len()
        {
            bail!(
                "configured secret group {} does not exist on {} ({} capture groups)",
                source_rule.secret_group,
                source_rule.id,
                compiled_pattern.captures_len().saturating_sub(1)
            );
        }
        let source_pattern = if rule_capabilities.bare {
            bare_pattern(&source_pattern, source_rule.secret_group)
                .with_context(|| format!("cannot apply bare to {}", source_rule.id))?
        } else {
            source_pattern
        };
        if let Some(path) = source_rule.path.as_deref() {
            regex::bytes::RegexBuilder::new(path)
                .build()
                .or_else(|_| regex::bytes::RegexBuilder::new(path).unicode(false).build())
                .with_context(|| format!("invalid path regex on {}", source_rule.id))?;
        }

        let source_components = source_rule.components.as_deref().unwrap_or_default();
        let mut components = BTreeMap::new();
        for component in source_components {
            components.insert(component.id.clone(), component_variable(&component.id));
        }
        validate_capability_sources(&source_rule.id, &components, &rule_capabilities)?;
        for variable in &rule_capabilities.verify_candidates {
            if !components.values().any(|name| name == variable) {
                bail!(
                    "candidate verification on {} references missing component variable {variable}",
                    source_rule.id
                );
            }
        }
        for (component_id, window) in &rule_capabilities.component_within_overrides {
            if !components.contains_key(component_id) {
                bail!(
                    "component_within_overrides on {} references missing component {component_id}",
                    source_rule.id
                );
            }
            validate_component_within(window, &source_rule.id)?;
        }
        let depends_on_rule = source_components
            .iter()
            .map(|component| DependsOnRule {
                rule_id: qualify_id(&component.id, namespace),
                verify_candidates: rule_capabilities
                    .verify_candidates
                    .contains(&component_variable(&component.id)),
                variable: component_variable(&component.id),
                optional: component.optional,
                // Preserve an explicit unconstrained marker so runtime association can distinguish
                // Betterleaks components from legacy Kingfisher dependencies with `within: None`.
                within: Some(
                    rule_capabilities
                        .component_within_overrides
                        .get(&component.id)
                        .cloned()
                        .or_else(|| component.within.clone())
                        .unwrap_or_else(|| "0".to_string()),
                ),
            })
            .collect();
        if rule_capabilities.validation.is_some()
            && (rule_capabilities.validation_override.is_some() || source_rule.validate.is_some())
        {
            bail!(
                "typed validation cannot be combined with a Betterleaks validation on {}",
                source_rule.id
            );
        }
        let validation_source =
            rule_capabilities.validation_override.as_deref().or(source_rule.validate.as_deref());
        let provider_parser = if source_rule.kingfisher_expr_semantics.is_legacy() {
            parse_source
        } else {
            parse_upstream_expression
        };
        let parse_validation = if rule_capabilities.validation_override.is_some() {
            parse_expression
        } else {
            provider_parser
        };
        let validation_expression = if rule_capabilities.validation.is_some() {
            None
        } else {
            validation_source
                .map(parse_validation)
                .transpose()
                .with_context(|| format!("failed to parse validation for {}", source_rule.id))?
        };
        if let Some(expression) = validation_expression.as_ref() {
            validate_validation_expression(expression).with_context(|| {
                format!("unsupported validation operation in {}", source_rule.id)
            })?;
        }
        let analysis_source =
            rule_capabilities.analyze_override.as_deref().or(source_rule.analyze.as_deref());
        let parse_analysis = if rule_capabilities.analyze_override.is_some() {
            parse_expression
        } else {
            provider_parser
        };
        let analysis_expression = if rule_capabilities.validation.is_some() {
            if rule_capabilities.analyze_override.is_some() {
                bail!("analyze_override on {} requires Betterleaks validation", source_rule.id);
            }
            None
        } else {
            analysis_source
                .map(parse_analysis)
                .transpose()
                .with_context(|| format!("failed to parse analysis for {}", source_rule.id))?
        };
        if let Some(expression) = analysis_expression.as_ref() {
            validate_analysis_expression(expression)
                .with_context(|| format!("unsupported analysis operation in {}", source_rule.id))?;
        }
        if validation_expression.is_none()
            && (rule_capabilities.access_map.is_some()
                || rule_capabilities.revocation_bindings.is_some()
                || analysis_expression.is_some())
        {
            bail!(
                "access-map/analysis/revocation bindings on {} require Betterleaks validation",
                source_rule.id
            );
        }
        if rule_capabilities.revocation_bindings.is_some() && rule_capabilities.revocation.is_none()
        {
            bail!("revocation bindings on {} have no revocation action", source_rule.id);
        }
        let validation = if let Some(typed_validation) = rule_capabilities.validation {
            Some(match typed_validation {
                TypedValidation::Named(NamedTypedValidation::Assumed) => Validation::Assumed,
                TypedValidation::Named(NamedTypedValidation::Jwt) => Validation::Jwt,
                TypedValidation::Named(NamedTypedValidation::MongoDb) => Validation::MongoDB,
                TypedValidation::Named(NamedTypedValidation::CredentialUri) => {
                    Validation::CredentialUri
                }
                TypedValidation::Configured(ConfiguredTypedValidation::Ethereum(kind)) => {
                    Validation::Ethereum(kind)
                }
            })
        } else {
            validation_expression.map(|expression| {
                Validation::Betterleaks(Box::new(BetterleaksValidation {
                    source: validation_source.expect("parsed validation has source").to_string(),
                    expression,
                    expr_semantics: source_rule.kingfisher_expr_semantics,
                    analyze: analysis_expression,
                    components: components.clone(),
                    capabilities: BetterleaksCapabilities {
                        access_map: rule_capabilities.access_map.clone(),
                        revocation_bindings: rule_capabilities.revocation_bindings.clone(),
                    },
                }))
            })
        };
        let confidence = match rule_capabilities
            .confidence
            .as_deref()
            .unwrap_or(&source_rule.confidence)
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "medium" => "medium",
            "low" => "low",
            "high" => "high",
            other => bail!("unsupported confidence {other:?} on {}", source_rule.id),
        };
        // Betterleaks has no notion of TLS strictness, so `tls_mode` is a
        // Kingfisher operational capability supplied by the overlay. It only
        // relaxes anything when the operator also passes `--tls-mode lax`, and
        // it is meaningless without a validator, so reject it on rules that
        // never make a connection.
        let tls_mode = match rule_capabilities.tls_mode.as_deref() {
            None => None,
            Some(raw) => {
                let normalized = raw.to_ascii_lowercase();
                match normalized.as_str() {
                    "strict" | "lax" | "off" => {}
                    other => bail!("unsupported tls_mode {other:?} on {}", source_rule.id),
                }
                if validation.is_none() {
                    bail!("tls_mode on {} requires a validator", source_rule.id);
                }
                Some(normalized)
            }
        };
        let rule_filter = source_rule
            .filter
            .as_deref()
            .map(parse_source)
            .transpose()
            .with_context(|| format!("failed to parse filter for {}", source_rule.id))?;
        if let Some(expression) = rule_filter.as_ref() {
            validate_filter_expression(expression)
                .with_context(|| format!("unsupported filter operation in {}", source_rule.id))?;
        }
        let capability_filter = rule_capabilities
            .filter_override
            .as_deref()
            .map(parse_expression)
            .transpose()
            .with_context(|| format!("failed to parse filter override for {}", source_rule.id))?;
        if let Some(expression) = capability_filter.as_ref() {
            validate_filter_expression(expression).with_context(|| {
                format!("unsupported filter override operation in {}", source_rule.id)
            })?;
        }
        let mut betterleaks_filter =
            combine_filters([global_filter.clone(), rule_filter, capability_filter]);
        // Built-ins must contain no legacy confidence-only computation, including
        // global/overlay calls. Custom TOML retains calls only for their string return
        // values in rejection expressions; evaluation never changes rule confidence.
        if filter_builtins && let Some(expression) = betterleaks_filter.as_mut() {
            remove_builtin_confidence_computation(&source_rule.id, expression)?;
        }

        imported.push(ImportedRule {
            name: if source_rule.description.trim().is_empty() {
                source_rule.id.clone()
            } else {
                source_rule.description
            },
            id: qualify_id(&source_rule.id, namespace),
            pattern: source_pattern,
            references: references
                .get(&source_rule.id)
                .cloned()
                .into_iter()
                .chain(rule_capabilities.references)
                .collect(),
            specificity: source_rule.specificity,
            tags: source_rule.tags,
            keywords: if rule_capabilities.bare { Vec::new() } else { source_rule.keywords },
            betterleaks_path_only: path_only,
            confidence: confidence.to_string(),
            authoritative: rule_capabilities.authoritative.unwrap_or(true),
            visible: !source_rule.skip_report,
            validation,
            revocation: match (rule_capabilities.revocation, source_rule.revoke.as_deref()) {
                (Some(mut revocation), _) => {
                    if !components.is_empty()
                        && let Some(mapping) = revocation.as_mapping_mut()
                        && mapping.get(yaml_serde::Value::String("type".into()))
                            == Some(&yaml_serde::Value::String("Betterleaks".into()))
                        && let Some(content) = mapping
                            .get_mut(yaml_serde::Value::String("content".into()))
                            .and_then(yaml_serde::Value::as_mapping_mut)
                    {
                        let components_key = yaml_serde::Value::String("components".into());
                        if !content.contains_key(&components_key) {
                            content.insert(
                                components_key,
                                yaml_serde::to_value(&components).with_context(|| {
                                    format!(
                                        "failed to serialize components for revocation on {}",
                                        source_rule.id
                                    )
                                })?,
                            );
                        }
                    }
                    Some(ImportedRevocation::Overlay(revocation))
                }
                (None, Some(source)) => {
                    let expression = provider_parser(source).with_context(|| {
                        format!("failed to parse revocation for {}", source_rule.id)
                    })?;
                    validate_revocation_expression(&expression).with_context(|| {
                        format!("unsupported revocation operation in {}", source_rule.id)
                    })?;
                    Some(ImportedRevocation::Betterleaks(Validation::Betterleaks(Box::new(
                        BetterleaksValidation {
                            source: source.to_string(),
                            expression,
                            expr_semantics: source_rule.kingfisher_expr_semantics,
                            analyze: None,
                            components,
                            capabilities: BetterleaksCapabilities::default(),
                        },
                    ))))
                }
                (None, None) => None,
            },
            depends_on_rule,
            path: source_rule.path,
            betterleaks_filter,
            betterleaks_secret_group: source_rule.secret_group,
            tls_mode,
        });
    }
    if !capability_overlay.rules.is_empty() {
        bail!(
            "capability overlay references missing Betterleaks rules: {}",
            capability_overlay.rules.keys().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    if namespace == "betterleaks."
        && imported.iter().any(|rule| rule.id == "betterleaks.aws-access-token")
        && imported.iter().any(|rule| rule.id == "betterleaks.aws-secret-access-key")
    {
        imported.push(aws_session_token_rule(namespace));
    }
    crate::sort_stable_by(&mut imported, |left, right| left.id.cmp(&right.id));

    Ok((
        Snapshot { betterleaks_prefilter: prefilter, rules: imported },
        source_count,
        omitted_low_value,
        omitted_path_only,
    ))
}

/// Preserve AWS STS validation when the upstream AWS access-key rule is used with temporary
/// credentials. The session token is detected as a separate finding so the existing typed AWS
/// validator can receive all three credential values.
#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn aws_session_token_rule(namespace: &str) -> ImportedRule {
    ImportedRule {
        name: "AWS Session Token".to_string(),
        id: qualify_id("aws-session-token", namespace),
        pattern: r#"(?x)\b(?i:AWS[_-]?(?:SESSION|SECURITY)[_-]?TOKEN)\b["']?\s*(?:=|:)\s*["']?([A-Za-z0-9/+=._-]{16,2048})(?:["'\s,;}]|$)"#.to_string(),
        references: [
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_use-resources.html",
            "https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html",
        ].map(str::to_owned).into(),
        specificity: 0,
        tags: Vec::new(),
        keywords: Vec::new(),
        betterleaks_path_only: false,
        confidence: "medium".to_string(),
        authoritative: true,
        visible: true,
        validation: Some(Validation::Aws),
        revocation: None,
        depends_on_rule: vec![
            DependsOnRule {
                rule_id: qualify_id("aws-access-token", namespace),
                verify_candidates: true,
                variable: "AKID".to_string(),
                optional: false,
                within: Some("5L".to_string()),
            },
            DependsOnRule {
                rule_id: qualify_id("aws-secret-access-key", namespace),
                verify_candidates: true,
                variable: "AWS_SECRET_ACCESS_KEY".to_string(),
                optional: false,
                within: Some("5L".to_string()),
            },
        ],
        path: None,
        betterleaks_filter: None,
        betterleaks_secret_group: 0,
        tls_mode: None,
    }
}

fn qualify_id(id: &str, namespace: &str) -> String {
    if namespace.is_empty() || id.starts_with(namespace) {
        id.to_string()
    } else {
        format!("{namespace}{id}")
    }
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn validate_capability_sources(
    rule_id: &str,
    components: &BTreeMap<String, String>,
    capabilities: &RuleCapabilities,
) -> Result<()> {
    let sources = capabilities
        .access_map
        .iter()
        .flat_map(|mapping| mapping.inputs.values())
        .chain(capabilities.revocation_bindings.iter().map(|bindings| &bindings.secret))
        .chain(
            capabilities
                .revocation_bindings
                .iter()
                .flat_map(|bindings| bindings.variables.values()),
        );
    for source in sources {
        if source == "finding.secret" {
            continue;
        }
        let Some(component_id) = source.strip_prefix("components.") else {
            bail!("invalid capability source {source:?} on {rule_id}");
        };
        if !components.contains_key(component_id) {
            bail!("capability source {source:?} on {rule_id} references a missing component");
        }
    }
    Ok(())
}

fn combine_filters<const N: usize>(
    filters: [Option<BetterleaksExpr>; N],
) -> Option<BetterleaksExpr> {
    filters.into_iter().flatten().reduce(|left, right| BetterleaksExpr::Binary {
        operator: "||".to_string(),
        left: Box::new(left),
        right: Box::new(right),
    })
}

/// Strip only the pinned detectors' known legacy confidence computations. Even no-op
/// calls would leave needless matching work in the built-in AST. Match exact expressions
/// and reject remaining references/calls rather than risk deleting rejection logic or errors.
#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn remove_builtin_confidence_computation(
    rule_id: &str,
    expression: &mut BetterleaksExpr,
) -> Result<()> {
    let level = match rule_id {
        "generic-api-key" => Some(
            r#"matchesAny(genericMatchContext, [`(?i)\b[a-z0-9]+[_.-]+token\b`]) ? "medium" : "low""#,
        ),
        "generic-credential-uri" => Some(
            r#"(isExampleValue || isSyntheticCredentialTuple || isTestOrDocumentationSource || hasLowConfidenceHost) ? "low" : "medium""#,
        ),
        _ => None,
    }
    .map(parse_expression)
    .transpose()?;
    // These exact literal-regex computations feed only the URI confidence branch.
    // Keep isInstructionalPlaceholder, isSyntheticExampleURI, hasIgnoredHost and all
    // other bindings intact. Any new use of a removed binding fails closed below.
    let bindings = if rule_id == "generic-credential-uri" {
        let mut bindings = BTreeMap::new();
        for (name, source) in [
            (
                "isExampleValue",
                r#"matchesAny(finding["secret"], [
                  `(?i)^(?:(?:(?:an?|my)(?:[ _.-]|%(?:20|2d|5f))*)?example(?:(?:[ _.-]|%(?:20|2d|5f))*(?:password|passwd|pwd))?|(?:password|passwd|pwd)(?:[ _.-]|%(?:20|2d|5f))*example)(?:(?:[ _.-]|%(?:20|2d|5f))*[0-9]{1,4})?[!?.]*$`
                ])"#,
            ),
            (
                "isSyntheticCredentialTuple",
                r#"matchesAny(finding["match"], [
                  `(?i)^[a-z][a-z0-9+.-]*://(?:foo|test|user(?:name)?|example(?:[_.-]?user)?)[0-9]{0,4}:(?:bar|test|pass(?:word)?|passwd|pwd|token|secret)[0-9]{0,4}[!?.]?@`
                ])"#,
            ),
            (
                "isTestOrDocumentationSource",
                r#"matchesAny(attributes["path"], [
                  `(?i)(?:^|[/\\])(?:__tests__|tests?|testdata|specs?|fixtures?|mocks?|examples?|samples?|demos?|tutorials?|templates?|qa|e2e|documentation|docs?(?:[-_][a-z0-9-]+)?)(?:[/\\]|$)`,
                  `(?i)(?:^|[/\\])readme(?:\.[^/\\]+)?$`,
                  `(?i)(?:^|[/\\])[^/\\]*(?:[_.-](?:test|spec)|(?:test|spec)[_.-])[^/\\]*\.[^/\\]+$`,
                  `(?i)\.(?:example|sample|template)(?:\.[^/\\]+)?$`,
                  `(?i)\.(?:md|mdx|rst|adoc|asciidoc)$`
                ])"#,
            ),
            (
                "hasLowConfidencePath",
                r#"matchesAny(attributes["path"], [
                  `(?i)(?:^|[/_.-])(?:tests?|specs?|fixtures?|mocks?|fakes?|stubs?|examples?|samples?|demos?|docs?|documentation|readme|changelog|tutorials?|templates?|testdata|__tests__|__mocks__|__fixtures__|stories|storybook|bench(?:marks?)?|e2e|cypress|playwright|snapshots?)(?:[/_.-]|$)`,
                  `(?i)\.(?:md|mdx|rst|adoc|asciidoc)$`
                ])"#,
            ),
            (
                "hasLowConfidenceHost",
                r#"matchesAny(finding["match"], [
                  `(?i)^[a-z][a-z0-9+.-]*://[^@\s]+@(?:(?:[a-z0-9_-]+\.)*example(?:\.(?:com|org|net))?|(?:[a-z0-9_-]+\.)*(?:invalid|test|localhost))\.?(?::[0-9]{1,5})?(?:,(?:(?:[a-z0-9_-]+\.)*example(?:\.(?:com|org|net))?|(?:[a-z0-9_-]+\.)*(?:invalid|test|localhost))\.?(?::[0-9]{1,5})?)*(?:[/?\s'"\x60#<>{}\[\];)]|,?$)`
                ])"#,
            ),
        ] {
            bindings.insert(name, parse_expression(source)?);
        }
        bindings
    } else {
        BTreeMap::new()
    };

    fn visit(
        expression: &mut BetterleaksExpr,
        rule_id: &str,
        level: Option<&BetterleaksExpr>,
        bindings: &BTreeMap<&str, BetterleaksExpr>,
    ) -> Result<()> {
        let replacement = match expression {
            BetterleaksExpr::VariableDeclarator { name, value, expr }
                if name == "level" && level.is_some_and(|level| value.as_ref() == level) =>
            {
                match expr.as_mut() {
                    BetterleaksExpr::VariableDeclarator { name, value, expr }
                        if name == "_"
                            && matches!(value.as_ref(), BetterleaksExpr::Call { callee, arguments }
                                if expression_name(callee).as_deref() == Some("setConfidence")
                                    && arguments == &[BetterleaksExpr::Identifier { value: "level".into() }]) =>
                    {
                        Some(std::mem::replace(expr.as_mut(), BetterleaksExpr::Nil))
                    }
                    _ => None,
                }
            }
            BetterleaksExpr::VariableDeclarator { name, value, expr }
                if bindings
                    .get(name.as_str())
                    .is_some_and(|expected| value.as_ref() == expected) =>
            {
                Some(std::mem::replace(expr.as_mut(), BetterleaksExpr::Nil))
            }
            _ => None,
        };
        if let Some(replacement) = replacement {
            *expression = replacement;
            // Consecutive confidence-only bindings may now be at the root.
            return visit(expression, rule_id, level, bindings);
        }

        match expression {
            BetterleaksExpr::Call { callee, arguments } => {
                if matches!(
                    expression_name(callee).as_deref(),
                    Some("setConfidence" | "filter.setConfidence")
                ) {
                    bail!(
                        "unsupported {rule_id} legacy confidence call; review the pinned upstream filter"
                    );
                }
                visit(callee, rule_id, level, bindings)?;
                for argument in arguments {
                    visit(argument, rule_id, level, bindings)?;
                }
            }
            BetterleaksExpr::Identifier { value }
                if (value == "level" && level.is_some())
                    || bindings.contains_key(value.as_str()) =>
            {
                bail!(
                    "unexpected {rule_id} reference to confidence-only variable {value}; review the pinned upstream filter"
                );
            }
            BetterleaksExpr::VariableDeclarator { name, .. }
                if (name == "level" && level.is_some()) || bindings.contains_key(name.as_str()) =>
            {
                bail!(
                    "unsupported {rule_id} confidence-only computation {name}; review the pinned upstream filter"
                );
            }
            BetterleaksExpr::Unary { node, .. }
            | BetterleaksExpr::Chain { node }
            | BetterleaksExpr::Predicate { node } => visit(node, rule_id, level, bindings)?,
            BetterleaksExpr::Binary { left, right, .. } => {
                visit(left, rule_id, level, bindings)?;
                visit(right, rule_id, level, bindings)?;
            }
            BetterleaksExpr::Member { node, property, .. } => {
                visit(node, rule_id, level, bindings)?;
                visit(property, rule_id, level, bindings)?;
            }
            BetterleaksExpr::Slice { node, from, to } => {
                visit(node, rule_id, level, bindings)?;
                visit(from, rule_id, level, bindings)?;
                visit(to, rule_id, level, bindings)?;
            }
            BetterleaksExpr::Conditional { cond, exp1, exp2 } => {
                visit(cond, rule_id, level, bindings)?;
                visit(exp1, rule_id, level, bindings)?;
                visit(exp2, rule_id, level, bindings)?;
            }
            BetterleaksExpr::VariableDeclarator { value, expr, .. } => {
                visit(value, rule_id, level, bindings)?;
                visit(expr, rule_id, level, bindings)?;
            }
            BetterleaksExpr::Pair { key, value } => {
                visit(key, rule_id, level, bindings)?;
                visit(value, rule_id, level, bindings)?;
            }
            BetterleaksExpr::Builtin { arguments, .. }
            | BetterleaksExpr::Sequence { nodes: arguments }
            | BetterleaksExpr::Array { nodes: arguments }
            | BetterleaksExpr::Map { pairs: arguments } => {
                for argument in arguments {
                    visit(argument, rule_id, level, bindings)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    visit(expression, rule_id, level.as_ref(), &bindings)
}

fn validate_filter_expression(expression: &BetterleaksExpr) -> Result<()> {
    match expression {
        BetterleaksExpr::Call { callee, arguments } => {
            let name = expression_name(callee)
                .ok_or_else(|| anyhow!("dynamic function calls are not supported"))?;
            // Legacy setConfidence/filter.setConfidence are recognized only so existing
            // custom YAML/TOML rejection expressions keep loading. Runtime calls return
            // their string argument unchanged and never mutate configured confidence.
            let supported = if let BetterleaksExpr::Member { method: true, .. } = callee.as_ref() {
                if name.starts_with("filter.") {
                    matches!(
                        name.as_str(),
                        "filter.matchesAny"
                            | "filter.findMatch"
                            | "filter.containsAny"
                            | "filter.entropy"
                            | "filter.tokenRatio"
                            | "filter.failsTokenEfficiency"
                            | "filter.setConfidence"
                    )
                } else {
                    matches!(name.as_str(), "crypto.sha256")
                        || matches!(
                            name.rsplit('.').next(),
                            Some(
                                "contains"
                                    | "startsWith"
                                    | "endsWith"
                                    | "substring"
                                    | "lastIndexOf"
                                    | "replace"
                            )
                        )
                }
            } else {
                matches!(
                    name.as_str(),
                    "matchesAny"
                        | "malformedPrivateKey"
                        | "testPrivateKey"
                        | "malformedJwt"
                        | "findMatch"
                        | "containsAny"
                        | "startsWithAny"
                        | "intersects"
                        | "entropy"
                        | "tokenRatio"
                        | "failsTokenEfficiency"
                        | "setConfidence"
                        | "len"
                        | "size"
                        | "max"
                        | "min"
                        | "split"
                        | "join"
                        | "lower"
                        | "upper"
                        | "trim"
                        | "trimPrefix"
                        | "trimSuffix"
                        | "repeat"
                        | "indexOf"
                        | "lastIndexOf"
                        | "hasPrefix"
                        | "hasSuffix"
                        | "keys"
                        | "values"
                        | "reverse"
                        | "sort"
                        | "uniq"
                        | "flatten"
                        | "concat"
                        | "first"
                        | "last"
                        | "get"
                        | "sum"
                        | "mean"
                        | "abs"
                        | "ceil"
                        | "floor"
                        | "round"
                        | "type"
                        | "string"
                        | "int"
                        | "float"
                        | "toJSON"
                        | "fromJSON"
                        | "fromBase64"
                )
            };
            if !supported {
                bail!("unsupported Betterleaks filter call {name:?}");
            }
            validate_filter_expression(callee)?;
            for argument in arguments {
                validate_filter_expression(argument)?;
            }
        }
        BetterleaksExpr::Builtin { name, arguments } => {
            if !matches!(
                name.as_str(),
                "any"
                    | "all"
                    | "none"
                    | "one"
                    | "map"
                    | "filter"
                    | "find"
                    | "findLast"
                    | "findIndex"
                    | "findLastIndex"
                    | "count"
                    | "lastIndexOf"
                    | "replace"
                    | "sum"
            ) {
                bail!("unsupported Betterleaks filter builtin {name:?}");
            }
            for argument in arguments {
                validate_filter_expression(argument)?;
            }
        }
        BetterleaksExpr::Unary { operator, node } => {
            if !matches!(operator.as_str(), "!" | "not" | "-") {
                bail!("unsupported Betterleaks filter unary operator {operator:?}");
            }
            validate_filter_expression(node)?
        }
        BetterleaksExpr::Predicate { node } | BetterleaksExpr::Chain { node } => {
            validate_filter_expression(node)?
        }
        BetterleaksExpr::Binary { operator, left, right } => {
            if !matches!(
                operator.as_str(),
                "||" | "or"
                    | "&&"
                    | "and"
                    | "??"
                    | "=="
                    | "!="
                    | "<"
                    | "<="
                    | ">"
                    | ">="
                    | "+"
                    | "-"
                    | "*"
                    | "/"
                    | "%"
                    | "contains"
                    | "in"
                    | "startsWith"
                    | "endsWith"
                    | "matches"
                    | ".."
                    | "**"
                    | "^"
            ) {
                bail!("unsupported Betterleaks filter binary operator {operator:?}");
            }
            validate_filter_expression(left)?;
            validate_filter_expression(right)?;
        }
        BetterleaksExpr::Member { node, property, .. } => {
            validate_filter_expression(node)?;
            validate_filter_expression(property)?;
        }
        BetterleaksExpr::Slice { node, from, to } => {
            validate_filter_expression(node)?;
            validate_filter_expression(from)?;
            validate_filter_expression(to)?;
        }
        BetterleaksExpr::Conditional { cond, exp1, exp2 } => {
            validate_filter_expression(cond)?;
            validate_filter_expression(exp1)?;
            validate_filter_expression(exp2)?;
        }
        BetterleaksExpr::VariableDeclarator { value, expr, .. } => {
            validate_filter_expression(value)?;
            validate_filter_expression(expr)?;
        }
        BetterleaksExpr::Array { nodes }
        | BetterleaksExpr::Map { pairs: nodes }
        | BetterleaksExpr::Sequence { nodes } => {
            for node in nodes {
                validate_filter_expression(node)?;
            }
        }
        BetterleaksExpr::Pair { key, value } => {
            validate_filter_expression(key)?;
            validate_filter_expression(value)?;
        }
        BetterleaksExpr::Nil
        | BetterleaksExpr::Identifier { .. }
        | BetterleaksExpr::Integer { .. }
        | BetterleaksExpr::Float { .. }
        | BetterleaksExpr::Bool { .. }
        | BetterleaksExpr::String { .. }
        | BetterleaksExpr::Pointer { .. } => {}
    }
    Ok(())
}

fn validate_validation_expression(expression: &BetterleaksExpr) -> Result<()> {
    validate_provider_expression(expression, false, false)
}

fn validate_revocation_expression(expression: &BetterleaksExpr) -> Result<()> {
    validate_provider_expression(expression, true, false)
}

fn validate_analysis_expression(expression: &BetterleaksExpr) -> Result<()> {
    validate_provider_expression(expression, false, true)
}

fn validate_provider_expression(
    expression: &BetterleaksExpr,
    revoke: bool,
    analyze: bool,
) -> Result<()> {
    match expression {
        BetterleaksExpr::Call { callee, arguments } => {
            let time_method = !revoke
                && matches!(
                    callee.as_ref(),
                    BetterleaksExpr::Member { property, method: true, .. }
                        if matches!(
                            property.as_ref(),
                            BetterleaksExpr::String { value }
                                if matches!(
                                    value.as_str(),
                                    "Unix" | "UnixMilli" | "UnixMicro" | "UnixNano" | "Format"
                                    | "String" | "Add" | "Sub" | "Before" | "After" | "Equal"
                                    | "UTC" | "In" | "Year" | "Month" | "Day" | "Hour" | "Minute"
                                    | "Second" | "Nanosecond" | "Hours" | "Minutes" | "Seconds"
                                    | "Milliseconds" | "Microseconds" | "Nanoseconds"
                                    | "AddDate" | "Compare" | "GoString" | "ISOWeek" | "IsDST"
                                    | "IsZero" | "Local" | "Location" | "Round" | "Truncate"
                                    | "Weekday" | "YearDay" | "Zone" | "ZoneBounds" | "Abs"
                                    | "AppendBinary" | "AppendFormat" | "AppendText" | "GobEncode"
                                    | "MarshalBinary" | "MarshalJSON" | "MarshalText"
                                )
                        )
                );
            let name = expression_name(callee)
                .or_else(|| time_method.then(String::new))
                .ok_or_else(|| anyhow!("dynamic function calls are not supported"))?;
            let supported = time_method
                || (!revoke && matches!(name.as_str(), "date" | "duration" | "now" | "timezone"))
                || (revoke && matches!(name.as_str(), "http.delete" | "revoke.unknown"))
                || (analyze && name == "analysis.capabilities")
                || if let BetterleaksExpr::Member { method: true, .. } = callee.as_ref() {
                    matches!(name.rsplit('.').next(), Some("contains" | "split"))
                        || matches!(
                            name.as_str(),
                            "http.get"
                                | "http.post"
                                | "validate.unknown"
                                | "bytes"
                                | "size"
                                | "substring"
                                | "base64.encode"
                                | "base64.decode"
                                | "base64url.encode"
                                | "base64url.decode"
                                | "hex.encode"
                                | "hex.decode"
                                | "crypto.sha1"
                                | "crypto.sha256"
                                | "crypto.sha384"
                                | "crypto.sha512"
                                | "crypto.md5"
                                | "crypto.hmacSha1"
                                | "crypto.hmacSha256"
                                | "crypto.hmacSha384"
                                | "crypto.hmacSha512"
                                | "crypto.ecPublicKey"
                                | "crypto.ecdh"
                                | "crypto.ecdsaSign"
                                | "crypto.ecdsaVerify"
                                | "crypto.aesGcmEncrypt"
                                | "crypto.aesGcmDecrypt"
                                | "crypto.hkdfSha256"
                                | "crypto.pbkdf2Sha256"
                                | "crypto.ed25519PublicKey"
                                | "crypto.ed25519Sign"
                                | "crypto.ed25519Verify"
                                | "crypto.randomBytes"
                                | "crypto.constantTimeEqual"
                                | "strings.urlQueryEscape"
                                | "strings.splitTrim"
                                | "strings.obfuscate"
                                | "json.string"
                                | "time.nowUnix"
                                | "time.nowRFC3339"
                                | "env.getOrDefault"
                                | "env.get"
                                | "filter.matchesAny"
                                | "aws.validate"
                                | "gcp.validate"
                                | "azure.validateStorage"
                                | "azure.validateServicePrincipal"
                                | "azure.validateAppConfig"
                                | "azure.validateServiceBusSAS"
                        )
                } else {
                    matches!(
                        name.as_str(),
                        "bytes"
                            | "size"
                            | "substring"
                            | "toJSON"
                            | "toBase64"
                            | "fromBase64"
                            | "type"
                            | "string"
                            | "int"
                            | "float"
                            | "len"
                            | "trim"
                            | "split"
                            | "splitAfter"
                            | "matchesAny"
                            | "containsAny"
                            | "startsWithAny"
                            | "entropy"
                            | "tokenRatio"
                            | "failsTokenEfficiency"
                            | "findMatch"
                            | "intersects"
                            | "flatten"
                            | "sort"
                            | "uniq"
                            | "concat"
                            | "last"
                            | "lower"
                            | "upper"
                            | "join"
                            | "keys"
                            | "values"
                            | "toPairs"
                            | "fromPairs"
                            | "take"
                            | "get"
                            | "fromJSON"
                            | "trimPrefix"
                            | "trimSuffix"
                            | "repeat"
                            | "indexOf"
                            | "hasPrefix"
                            | "hasSuffix"
                            | "reverse"
                            | "first"
                            | "sum"
                            | "min"
                            | "max"
                            | "mean"
                            | "median"
                            | "abs"
                            | "ceil"
                            | "floor"
                            | "round"
                            | "bitand"
                            | "bitor"
                            | "bitxor"
                            | "bitnand"
                            | "bitshl"
                            | "bitshr"
                            | "bitushr"
                            | "bitnot"
                    )
                };
            if !supported {
                bail!("unsupported Betterleaks validation call {name:?}");
            }
            validate_provider_expression(callee, revoke, analyze)?;
            for argument in arguments {
                validate_provider_expression(argument, revoke, analyze)?;
            }
        }
        BetterleaksExpr::Builtin { name, arguments } => {
            if !matches!(
                name.as_str(),
                "any"
                    | "all"
                    | "none"
                    | "one"
                    | "filter"
                    | "map"
                    | "find"
                    | "findLast"
                    | "findIndex"
                    | "findLastIndex"
                    | "count"
                    | "lastIndexOf"
                    | "replace"
                    | "groupBy"
                    | "sortBy"
                    | "reduce"
                    | "sum"
            ) {
                bail!("unsupported Betterleaks validation builtin {name:?}");
            }
            for argument in arguments {
                validate_provider_expression(argument, revoke, analyze)?;
            }
        }
        BetterleaksExpr::Unary { operator, node } => {
            if !matches!(operator.as_str(), "!" | "not" | "-" | "+") {
                bail!("unsupported Betterleaks validation unary operator {operator:?}");
            }
            validate_provider_expression(node, revoke, analyze)?;
        }
        BetterleaksExpr::Binary { operator, left, right } => {
            if !matches!(
                operator.as_str(),
                "&&" | "and"
                    | "||"
                    | "or"
                    | "??"
                    | "+"
                    | "-"
                    | "*"
                    | "/"
                    | "%"
                    | "**"
                    | "^"
                    | ".."
                    | "=="
                    | "!="
                    | ">"
                    | ">="
                    | "<"
                    | "<="
                    | "in"
                    | "contains"
                    | "startsWith"
                    | "endsWith"
                    | "matches"
            ) {
                bail!("unsupported Betterleaks validation binary operator {operator:?}");
            }
            validate_provider_expression(left, revoke, analyze)?;
            validate_provider_expression(right, revoke, analyze)?;
        }
        BetterleaksExpr::Predicate { node } | BetterleaksExpr::Chain { node } => {
            validate_provider_expression(node, revoke, analyze)?
        }
        BetterleaksExpr::Member { node, property, .. } => {
            validate_provider_expression(node, revoke, analyze)?;
            validate_provider_expression(property, revoke, analyze)?;
        }
        BetterleaksExpr::Slice { node, from, to } => {
            validate_provider_expression(node, revoke, analyze)?;
            validate_provider_expression(from, revoke, analyze)?;
            validate_provider_expression(to, revoke, analyze)?;
        }
        BetterleaksExpr::Conditional { cond, exp1, exp2 } => {
            validate_provider_expression(cond, revoke, analyze)?;
            validate_provider_expression(exp1, revoke, analyze)?;
            validate_provider_expression(exp2, revoke, analyze)?;
        }
        BetterleaksExpr::VariableDeclarator { value, expr, .. } => {
            validate_provider_expression(value, revoke, analyze)?;
            validate_provider_expression(expr, revoke, analyze)?;
        }
        BetterleaksExpr::Array { nodes }
        | BetterleaksExpr::Map { pairs: nodes }
        | BetterleaksExpr::Sequence { nodes } => {
            for node in nodes {
                validate_provider_expression(node, revoke, analyze)?;
            }
        }
        BetterleaksExpr::Pair { key, value } => {
            validate_provider_expression(key, revoke, analyze)?;
            validate_provider_expression(value, revoke, analyze)?;
        }
        BetterleaksExpr::Nil
        | BetterleaksExpr::Identifier { .. }
        | BetterleaksExpr::Integer { .. }
        | BetterleaksExpr::Float { .. }
        | BetterleaksExpr::Bool { .. }
        | BetterleaksExpr::String { .. }
        | BetterleaksExpr::Pointer { .. } => {}
    }
    Ok(())
}

fn expression_name(expression: &BetterleaksExpr) -> Option<String> {
    match expression {
        BetterleaksExpr::Identifier { value } => Some(value.clone()),
        BetterleaksExpr::Member { node, property, .. } => {
            let parent = expression_name(node)?;
            let BetterleaksExpr::String { value } = property.as_ref() else {
                return None;
            };
            Some(format!("{parent}.{value}"))
        }
        _ => None,
    }
}

fn component_variable(id: &str) -> String {
    let mut variable = String::new();
    for ch in id.chars() {
        if ch.is_ascii_alphanumeric() {
            variable.push(ch.to_ascii_uppercase());
        } else {
            variable.push('_');
        }
    }
    variable
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn is_medium(value: &String) -> bool {
    value == "medium"
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn is_true(value: &bool) -> bool {
    *value
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn is_false(value: &bool) -> bool {
    !*value
}

#[allow(unexpected_cfgs)]
#[cfg(any(test, not(kingfisher_rules_bundled_assets)))]
fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Identifier(String),
    Integer(i64, String),
    Float(String, String),
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Nil,
    Let,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    DoubleColon,
    Semicolon,
    Dot,
    OptionalDot,
    Question,
    Operator(String),
    Eof,
}

fn parse_expression(source: &str) -> Result<BetterleaksExpr> {
    Parser::new(source, Precedence::Legacy)?.parse_program(Token::Eof)
}

fn parse_upstream_expression(source: &str) -> Result<BetterleaksExpr> {
    Parser::new(source, Precedence::Upstream)?.parse_program(Token::Eof)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Precedence {
    Legacy,
    Upstream,
}

struct Parser {
    tokens: Vec<Token>,
    position: usize,
    precedence: Precedence,
    depth: usize,
    expanded_nodes: usize,
    expanded_text_bytes: usize,
}

// Bound recursive descent depth so adversarially nested expressions fail cleanly
// instead of overflowing the stack during custom rule import.
const MAX_EXPR_NESTING_DEPTH: usize = 256;
// Only syntax that evaluates the same source operand twice consumes this budget.
// Nested omitted-branch ternaries would otherwise duplicate an AST exponentially.
const MAX_EXPANDED_EXPR_NODES: usize = 512;
const MAX_EXPANDED_EXPR_TEXT_BYTES: usize = 1024 * 1024;

impl Parser {
    fn new(source: &str, precedence: Precedence) -> Result<Self> {
        Ok(Self {
            tokens: lex(source)?,
            position: 0,
            precedence,
            depth: 0,
            expanded_nodes: 0,
            expanded_text_bytes: 0,
        })
    }

    fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.depth >= MAX_EXPR_NESTING_DEPTH {
            bail!("expression exceeds maximum nesting depth ({MAX_EXPR_NESTING_DEPTH})");
        }
        self.depth += 1;
        let result = f(self);
        self.depth -= 1;
        result
    }

    fn bump_depth(&mut self, delta: usize) -> Result<()> {
        if self.depth.saturating_add(delta) > MAX_EXPR_NESTING_DEPTH {
            bail!("expression exceeds maximum nesting depth ({MAX_EXPR_NESTING_DEPTH})");
        }
        self.depth += delta;
        Ok(())
    }

    fn parse_program(&mut self, terminator: Token) -> Result<BetterleaksExpr> {
        self.with_depth(|this| this.parse_program_inner(terminator))
    }

    fn parse_program_inner(&mut self, terminator: Token) -> Result<BetterleaksExpr> {
        let saved_depth = self.depth;
        let result = (|| {
            let mut declarations = Vec::new();
            while self.peek() == &Token::Let {
                self.bump_depth(1)?;
                self.advance();
                let name = self.take_identifier("variable name after `let`")?;
                self.expect_operator("=")?;
                let value = self.parse_expr(0)?;
                self.expect(Token::Semicolon)?;
                declarations.push((name, value));
            }
            let expression = self.parse_expr(0)?;
            let mut expression = self.finish_program(expression, terminator)?;
            for (name, value) in declarations.into_iter().rev() {
                expression = BetterleaksExpr::VariableDeclarator {
                    name,
                    value: Box::new(value),
                    expr: Box::new(expression),
                };
            }
            Ok(expression)
        })();
        self.depth = saved_depth;
        result
    }

    fn finish_program(
        &mut self,
        expression: BetterleaksExpr,
        terminator: Token,
    ) -> Result<BetterleaksExpr> {
        if self.peek() != &Token::Semicolon {
            self.expect(terminator)?;
        } else {
            self.advance();
            if self.peek() != &Token::Eof || terminator != Token::Eof {
                let rest = self.parse_program(terminator)?;
                return Ok(BetterleaksExpr::Sequence { nodes: vec![expression, rest] });
            }
        }
        Ok(expression)
    }

    fn parse_expr(&mut self, min_precedence: u16) -> Result<BetterleaksExpr> {
        self.with_depth(|this| this.parse_expr_inner(min_precedence))
    }

    fn parse_expr_inner(&mut self, min_precedence: u16) -> Result<BetterleaksExpr> {
        if min_precedence == 0 && self.at_keyword("if") {
            return self.parse_if();
        }
        let saved_depth = self.depth;
        let result = (|| {
            let mut left = self.parse_prefix()?;
            let mut previous_coalescing = false;
            loop {
                if self.peek() == &Token::Question && min_precedence == 0 {
                    self.bump_depth(1)?;
                    self.advance();
                    let exp1 = if self.peek() == &Token::Colon {
                        self.duplicate_operand(&left)?
                    } else {
                        self.parse_expr(0)?
                    };
                    self.expect(Token::Colon)?;
                    let exp2 = self.parse_expr(0)?;
                    left = BetterleaksExpr::Conditional {
                        cond: Box::new(left),
                        exp1: Box::new(exp1),
                        exp2: Box::new(exp2),
                    };
                    previous_coalescing = false;
                    continue;
                }

                let Token::Operator(operator) = self.peek() else {
                    break;
                };
                let negated = operator == "not";
                let operator = if negated {
                    match self.tokens.get(self.position + 1) {
                        Some(Token::Operator(op))
                            if matches!(
                                op.as_str(),
                                "in" | "matches" | "contains" | "startsWith" | "endsWith"
                            ) =>
                        {
                            op
                        }
                        _ => break,
                    }
                } else {
                    operator
                };
                let Some((precedence, right_associative)) =
                    binary_precedence(operator, self.precedence)
                else {
                    break;
                };
                if precedence < min_precedence {
                    break;
                }
                if self.precedence == Precedence::Upstream
                    && previous_coalescing
                    && !matches!(operator.as_str(), "??" | "|")
                {
                    bail!("coalescing and another binary operator require parentheses");
                }
                previous_coalescing = operator == "??";
                let operator = operator.clone();
                self.advance();
                if negated {
                    self.advance();
                }
                if operator == "|" {
                    self.bump_depth(1)?;
                    let value = self.take_identifier("function name after `|`")?;
                    let mut arguments = vec![left];
                    arguments.extend(self.parse_arguments()?);
                    left = Self::make_call(BetterleaksExpr::Identifier { value }, arguments);
                    continue;
                }
                self.bump_depth(if negated { 2 } else { 1 })?;
                let right =
                    self.parse_expr(if right_associative { precedence } else { precedence + 1 })?;
                let mut middle = if is_ordered_comparison(&operator) && self.at_ordered_comparison()
                {
                    Some(self.duplicate_operand(&right)?)
                } else {
                    None
                };
                let binary = BetterleaksExpr::Binary {
                    operator,
                    left: Box::new(left),
                    right: Box::new(right),
                };
                left = if negated {
                    BetterleaksExpr::Unary { operator: "not".to_string(), node: Box::new(binary) }
                } else {
                    binary
                };
                // An ordered chain short-circuits and reevaluates each shared operand if it continues.
                while let Some(previous) = middle {
                    self.bump_depth(1)?;
                    let Token::Operator(operator) = self.advance().clone() else { unreachable!() };
                    let right = self.parse_expr(precedence + 1)?;
                    middle = if self.at_ordered_comparison() {
                        Some(self.duplicate_operand(&right)?)
                    } else {
                        None
                    };
                    let next = BetterleaksExpr::Binary {
                        operator,
                        left: Box::new(previous),
                        right: Box::new(right),
                    };
                    left = BetterleaksExpr::Binary {
                        operator: "&&".to_string(),
                        left: Box::new(left),
                        right: Box::new(next),
                    };
                }
            }
            Ok(left)
        })();
        self.depth = saved_depth;
        result
    }

    fn at_ordered_comparison(&self) -> bool {
        matches!(self.peek(), Token::Operator(operator) if is_ordered_comparison(operator))
    }

    fn duplicate_operand(&mut self, operand: &BetterleaksExpr) -> Result<BetterleaksExpr> {
        use BetterleaksExpr as Expr;

        let mut pending = vec![operand];
        while let Some(node) = pending.pop() {
            self.expanded_nodes += 1;
            let text = match node {
                Expr::Identifier { value }
                | Expr::Float { value }
                | Expr::String { value }
                | Expr::Pointer { name: value }
                | Expr::VariableDeclarator { name: value, .. }
                | Expr::Builtin { name: value, .. }
                | Expr::Unary { operator: value, .. }
                | Expr::Binary { operator: value, .. } => value.len(),
                _ => 0,
            };
            self.expanded_text_bytes = self.expanded_text_bytes.saturating_add(text);
            if self.expanded_nodes > MAX_EXPANDED_EXPR_NODES
                || self.expanded_text_bytes > MAX_EXPANDED_EXPR_TEXT_BYTES
            {
                bail!("Betterleaks expression operand expansion exceeds its size limit");
            }
            match node {
                Expr::Unary { node, .. } | Expr::Chain { node } | Expr::Predicate { node } => {
                    pending.push(node);
                }
                Expr::Binary { left, right, .. }
                | Expr::Member { node: left, property: right, .. }
                | Expr::VariableDeclarator { value: left, expr: right, .. }
                | Expr::Pair { key: left, value: right } => pending.extend([&**left, &**right]),
                Expr::Slice { node, from, to }
                | Expr::Conditional { cond: node, exp1: from, exp2: to } => {
                    pending.extend([&**node, &**from, &**to]);
                }
                Expr::Call { callee, arguments } => {
                    pending.push(callee);
                    pending.extend(arguments);
                }
                Expr::Builtin { arguments: nodes, .. }
                | Expr::Sequence { nodes }
                | Expr::Array { nodes }
                | Expr::Map { pairs: nodes } => pending.extend(nodes),
                Expr::Nil
                | Expr::Identifier { .. }
                | Expr::Integer { .. }
                | Expr::Float { .. }
                | Expr::Bool { .. }
                | Expr::String { .. }
                | Expr::Pointer { .. } => {}
            }
        }
        Ok(operand.clone())
    }

    fn parse_if(&mut self) -> Result<BetterleaksExpr> {
        self.with_depth(|this| this.parse_if_inner())
    }

    fn parse_if_inner(&mut self) -> Result<BetterleaksExpr> {
        self.advance();
        let cond = self.parse_expr(0)?;
        self.expect(Token::LBrace)?;
        let exp1 = self.parse_program(Token::RBrace)?;
        if !self.at_keyword("else") {
            bail!("expected `else` after `if` branch");
        }
        self.advance();
        let exp2 = if self.at_keyword("if") {
            self.parse_if()?
        } else {
            self.expect(Token::LBrace)?;
            self.parse_program(Token::RBrace)?
        };
        Ok(BetterleaksExpr::Conditional {
            cond: Box::new(cond),
            exp1: Box::new(exp1),
            exp2: Box::new(exp2),
        })
    }

    fn at_keyword(&self, keyword: &str) -> bool {
        matches!(self.peek(), Token::Identifier(value) if value == keyword)
    }

    fn parse_prefix(&mut self) -> Result<BetterleaksExpr> {
        self.with_depth(|this| this.parse_prefix_inner())
    }

    fn parse_prefix_inner(&mut self) -> Result<BetterleaksExpr> {
        if let Token::Operator(operator) = self.peek()
            && matches!(operator.as_str(), "!" | "not" | "-" | "+")
        {
            let operator = operator.clone();
            self.advance();
            if self.precedence == Precedence::Legacy {
                return Ok(BetterleaksExpr::Unary {
                    operator,
                    node: Box::new(self.parse_prefix()?),
                });
            }
            let precedence = if matches!(operator.as_str(), "!" | "not") { 50 } else { 90 };
            let node = self.parse_expr(precedence)?;
            return self.parse_postfix(BetterleaksExpr::Unary { operator, node: Box::new(node) });
        }
        let primary = self.parse_primary()?;
        self.parse_postfix(primary)
    }

    fn parse_primary(&mut self) -> Result<BetterleaksExpr> {
        match self.advance().clone() {
            Token::Identifier(value) if value.starts_with('#') => {
                Ok(BetterleaksExpr::Pointer { name: value })
            }
            Token::Dot => {
                let value = self.take_member_name()?;
                Ok(BetterleaksExpr::Member {
                    node: Box::new(BetterleaksExpr::Pointer { name: "#".to_string() }),
                    property: Box::new(BetterleaksExpr::String { value }),
                    optional: false,
                    method: false,
                })
            }
            Token::Identifier(value) => Ok(BetterleaksExpr::Identifier { value }),
            Token::DoubleColon => {
                // Named calls already bypass local variables in this evaluator.
                let value = self.take_identifier("function name after `::`")?;
                let arguments = self.parse_arguments()?;
                Ok(Self::make_call(BetterleaksExpr::Identifier { value }, arguments))
            }
            Token::Integer(value, _) => Ok(BetterleaksExpr::Integer { value }),
            Token::Float(value, _) => Ok(BetterleaksExpr::Float { value }),
            Token::String(value) => Ok(BetterleaksExpr::String { value }),
            Token::Bytes(value) => Ok(Self::make_call(
                BetterleaksExpr::Member {
                    node: Box::new(BetterleaksExpr::Identifier { value: "base64".to_string() }),
                    property: Box::new(BetterleaksExpr::String { value: "decode".to_string() }),
                    optional: false,
                    method: false,
                },
                vec![BetterleaksExpr::String { value: STANDARD.encode(value) }],
            )),
            Token::Bool(value) => Ok(BetterleaksExpr::Bool { value }),
            Token::Nil => Ok(BetterleaksExpr::Nil),
            Token::LParen => self.parse_program(Token::RParen),
            Token::LBracket => self.parse_array(),
            Token::LBrace => self.parse_braced(),
            token => bail!("unexpected token {token:?} in expression"),
        }
    }

    fn parse_postfix(&mut self, mut node: BetterleaksExpr) -> Result<BetterleaksExpr> {
        let saved_depth = self.depth;
        let result = (|| {
            let mut optional_chain = false;
            loop {
                match self.peek() {
                    Token::Dot | Token::OptionalDot => {
                        self.bump_depth(1)?;
                        let optional = self.advance() == &Token::OptionalDot;
                        optional_chain |= optional;
                        if optional && self.peek() == &Token::LBracket {
                            self.advance();
                            let property = self.parse_expr(0)?;
                            self.expect(Token::RBracket)?;
                            node = BetterleaksExpr::Member {
                                node: Box::new(node),
                                property: Box::new(property),
                                optional: true,
                                method: false,
                            };
                            continue;
                        }
                        let property = self.take_member_name()?;
                        node = BetterleaksExpr::Member {
                            node: Box::new(node),
                            property: Box::new(BetterleaksExpr::String { value: property }),
                            optional,
                            method: false,
                        };
                    }
                    Token::LBracket => {
                        self.bump_depth(1)?;
                        self.advance();
                        if self.peek() == &Token::Colon {
                            self.advance();
                            let to = if self.peek() == &Token::RBracket {
                                BetterleaksExpr::Integer { value: i64::MAX }
                            } else {
                                self.parse_expr(0)?
                            };
                            self.expect(Token::RBracket)?;
                            node = BetterleaksExpr::Slice {
                                node: Box::new(node),
                                from: Box::new(BetterleaksExpr::Integer { value: 0 }),
                                to: Box::new(to),
                            };
                        } else {
                            let from = self.parse_expr(0)?;
                            if self.peek() == &Token::Colon {
                                self.advance();
                                let to = if self.peek() == &Token::RBracket {
                                    BetterleaksExpr::Integer { value: i64::MAX }
                                } else {
                                    self.parse_expr(0)?
                                };
                                self.expect(Token::RBracket)?;
                                node = BetterleaksExpr::Slice {
                                    node: Box::new(node),
                                    from: Box::new(from),
                                    to: Box::new(to),
                                };
                            } else {
                                self.expect(Token::RBracket)?;
                                node = BetterleaksExpr::Member {
                                    node: Box::new(node),
                                    property: Box::new(from),
                                    optional: false,
                                    method: false,
                                };
                            }
                        }
                    }
                    Token::LParen => {
                        self.bump_depth(1)?;
                        let arguments = self.parse_arguments()?;
                        node = Self::make_call(node, arguments);
                    }
                    _ => break,
                }
            }
            if optional_chain {
                self.bump_depth(1)?;
                Ok(BetterleaksExpr::Chain { node: Box::new(node) })
            } else {
                Ok(node)
            }
        })();
        self.depth = saved_depth;
        result
    }

    fn make_call(mut callee: BetterleaksExpr, arguments: Vec<BetterleaksExpr>) -> BetterleaksExpr {
        if let BetterleaksExpr::Member { method, .. } = &mut callee {
            *method = true;
        }
        if let BetterleaksExpr::Identifier { value } = &callee
            && (matches!(
                value.as_str(),
                "any"
                    | "all"
                    | "none"
                    | "one"
                    | "filter"
                    | "map"
                    | "find"
                    | "findLast"
                    | "findIndex"
                    | "findLastIndex"
                    | "count"
                    | "lastIndexOf"
                    | "replace"
                    | "groupBy"
                    | "sortBy"
                    | "reduce"
            ) || (value == "sum" && arguments.len() > 1))
        {
            return BetterleaksExpr::Builtin { name: value.clone(), arguments };
        }
        BetterleaksExpr::Call { callee: Box::new(callee), arguments }
    }

    fn parse_arguments(&mut self) -> Result<Vec<BetterleaksExpr>> {
        self.with_depth(|this| this.parse_arguments_inner())
    }

    fn parse_arguments_inner(&mut self) -> Result<Vec<BetterleaksExpr>> {
        self.expect(Token::LParen)?;
        let mut arguments = Vec::new();
        while self.peek() != &Token::RParen {
            arguments.push(self.parse_expr(0)?);
            if self.peek() != &Token::Comma {
                break;
            }
            self.advance();
        }
        self.expect(Token::RParen)?;
        Ok(arguments)
    }

    fn parse_array(&mut self) -> Result<BetterleaksExpr> {
        self.with_depth(|this| this.parse_array_inner())
    }

    fn parse_array_inner(&mut self) -> Result<BetterleaksExpr> {
        let mut nodes = Vec::new();
        while self.peek() != &Token::RBracket {
            nodes.push(self.parse_expr(0)?);
            if self.peek() != &Token::Comma {
                break;
            }
            self.advance();
        }
        self.expect(Token::RBracket)?;
        Ok(BetterleaksExpr::Array { nodes })
    }

    fn parse_braced(&mut self) -> Result<BetterleaksExpr> {
        self.with_depth(|this| this.parse_braced_inner())
    }

    fn parse_braced_inner(&mut self) -> Result<BetterleaksExpr> {
        if self.peek() == &Token::RBrace {
            self.advance();
            return Ok(BetterleaksExpr::Map { pairs: Vec::new() });
        }
        let mut key = if self.peek() == &Token::LParen {
            let expression = self.parse_expr(0)?;
            if self.peek() != &Token::Colon {
                let node = self.finish_program(expression, Token::RBrace)?;
                return Ok(BetterleaksExpr::Predicate { node: Box::new(node) });
            }
            expression
        } else if self.tokens.get(self.position + 1) == Some(&Token::Colon)
            && literal_map_key(self.peek()).is_some()
        {
            self.parse_map_key()?
        } else {
            let node = self.parse_program(Token::RBrace)?;
            return Ok(BetterleaksExpr::Predicate { node: Box::new(node) });
        };

        let mut pairs = Vec::new();
        loop {
            self.expect(Token::Colon)?;
            pairs.push(BetterleaksExpr::Pair {
                key: Box::new(key),
                value: Box::new(self.parse_expr(0)?),
            });
            if self.peek() != &Token::Comma {
                break;
            }
            self.advance();
            if self.peek() == &Token::RBrace {
                break;
            }
            key = self.parse_map_key()?;
        }
        self.expect(Token::RBrace)?;
        Ok(BetterleaksExpr::Map { pairs })
    }

    fn parse_map_key(&mut self) -> Result<BetterleaksExpr> {
        if self.peek() == &Token::LParen {
            return self.parse_expr(0);
        }
        let token = self.advance();
        let value =
            literal_map_key(token).ok_or_else(|| anyhow!("unexpected map key {token:?}"))?;
        Ok(BetterleaksExpr::String { value: value.to_string() })
    }

    fn take_identifier(&mut self, description: &str) -> Result<String> {
        match self.advance().clone() {
            Token::Identifier(value) => Ok(value),
            token => bail!("expected {description}, found {token:?}"),
        }
    }

    fn take_member_name(&mut self) -> Result<String> {
        match self.advance().clone() {
            Token::Identifier(value) => Ok(value),
            Token::Operator(value) if value.chars().all(is_identifier_character) => Ok(value),
            Token::Bool(true) => Ok("true".to_string()),
            Token::Bool(false) => Ok("false".to_string()),
            Token::Nil => Ok("nil".to_string()),
            Token::Let => Ok("let".to_string()),
            token => bail!("expected member name, found {token:?}"),
        }
    }

    fn expect_operator(&mut self, expected: &str) -> Result<()> {
        match self.advance() {
            Token::Operator(actual) if actual == expected => Ok(()),
            actual => bail!("expected operator {expected:?}, found {actual:?}"),
        }
    }

    fn expect(&mut self, expected: Token) -> Result<()> {
        let actual = self.advance();
        if actual == &expected { Ok(()) } else { bail!("expected {expected:?}, found {actual:?}") }
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.position).unwrap_or(&Token::Eof)
    }

    fn advance(&mut self) -> &Token {
        let position = self.position;
        self.position = self.position.saturating_add(1);
        self.tokens.get(position).unwrap_or(&Token::Eof)
    }
}

fn literal_map_key(token: &Token) -> Option<&str> {
    Some(match token {
        Token::String(value) | Token::Identifier(value) => value,
        Token::Integer(_, spelling) | Token::Float(_, spelling) => spelling,
        Token::Bool(true) => "true",
        Token::Bool(false) => "false",
        Token::Nil => "nil",
        _ => return None,
    })
}

fn is_identifier_character(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '#' | '$')
}

fn is_ordered_comparison(operator: &str) -> bool {
    matches!(operator, "<" | "<=" | ">" | ">=")
}

fn binary_precedence(operator: &str, precedence: Precedence) -> Option<(u16, bool)> {
    // Preserve the grouping of existing custom YAML and TOML expressions.
    if precedence == Precedence::Legacy {
        return Some(match operator {
            "|" => (0, false),
            "||" | "or" => (1, false),
            "??" => (2, true),
            "&&" | "and" => (3, false),
            "==" | "!=" => (4, false),
            "in" | "contains" | "startsWith" | "endsWith" | "matches" | "<" | "<=" | ">" | ">=" => {
                (5, false)
            }
            "+" | "-" => (6, false),
            "*" | "/" | "%" => (7, false),
            ".." => (8, false),
            "**" | "^" => (9, true),
            _ => return None,
        });
    }
    // Match the precedence of Expr 1.17.8, which the pinned Betterleaks uses.
    Some(match operator {
        "|" => (0, false),
        "||" | "or" => (10, false),
        "&&" | "and" => (15, false),
        "==" | "!=" | "in" | "contains" | "startsWith" | "endsWith" | "matches" | "<" | "<="
        | ">" | ">=" => (20, false),
        ".." => (25, false),
        "+" | "-" => (30, false),
        "*" | "/" | "%" => (60, false),
        "**" | "^" => (100, true),
        "??" => (500, false),
        _ => return None,
    })
}

fn lex(source: &str) -> Result<Vec<Token>> {
    let mut chars = source.char_indices().peekable();
    let mut tokens = Vec::new();
    while let Some((offset, ch)) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        let token = match ch {
            '(' => Token::LParen,
            ')' => Token::RParen,
            '[' => Token::LBracket,
            ']' => Token::RBracket,
            '{' => Token::LBrace,
            '}' => Token::RBrace,
            ',' => Token::Comma,
            ':' if chars.peek().is_some_and(|(_, next)| *next == ':') => {
                chars.next();
                Token::DoubleColon
            }
            ':' => Token::Colon,
            ';' => Token::Semicolon,
            '.' if chars.peek().is_some_and(|(_, next)| *next == '.') => {
                chars.next();
                Token::Operator("..".to_string())
            }
            '.' if chars.peek().is_some_and(|(_, next)| next.is_ascii_digit()) => {
                lex_number(source, offset, ch, &mut chars)?
            }
            '.' => Token::Dot,
            '?' if chars.peek().is_some_and(|(_, next)| *next == '.') => {
                chars.next();
                Token::OptionalDot
            }
            '?' if chars.peek().is_some_and(|(_, next)| *next == '?') => {
                chars.next();
                Token::Operator("??".to_string())
            }
            '?' => Token::Question,
            '"' | '\'' => Token::String(String::from_utf8(read_quoted(&mut chars, ch, false)?)?),
            '`' => Token::String(read_raw_string(&mut chars)?),
            'b' | 'B' if chars.peek().is_some_and(|(_, next)| matches!(next, '\'' | '"')) => {
                let (_, delimiter) = chars.next().expect("peeked delimiter exists");
                Token::Bytes(read_quoted(&mut chars, delimiter, true)?)
            }
            '/' if chars.peek().is_some_and(|(_, next)| *next == '/') => {
                chars.next();
                while chars.next().is_some_and(|(_, value)| value != '\n') {}
                continue;
            }
            '/' if chars.peek().is_some_and(|(_, next)| *next == '*') => {
                let Some(end) = source[offset + 2..].find("*/") else {
                    bail!("unterminated block comment at byte {offset}");
                };
                let end = offset + end + 4;
                while chars.next_if(|(position, _)| *position < end).is_some() {}
                continue;
            }
            '0'..='9' => lex_number(source, offset, ch, &mut chars)?,
            _ if is_identifier_character(ch) => {
                let end =
                    take_while_end(&mut chars, is_identifier_character).max(offset + ch.len_utf8());
                let word = &source[offset..end];
                match word {
                    "let" => Token::Let,
                    "true" => Token::Bool(true),
                    "false" => Token::Bool(false),
                    "nil" => Token::Nil,
                    "and" | "or" | "in" | "contains" | "startsWith" | "endsWith" | "matches"
                    | "not" => Token::Operator(word.to_string()),
                    _ => Token::Identifier(word.to_string()),
                }
            }
            '*' if chars.peek().is_some_and(|(_, next)| *next == '*') => {
                chars.next();
                Token::Operator("**".to_string())
            }
            '+' | '-' | '*' | '%' | '^' => Token::Operator(ch.to_string()),
            '/' => Token::Operator("/".to_string()),
            '=' | '!' | '<' | '>' | '&' | '|' => {
                let mut operator = ch.to_string();
                if chars.peek().is_some_and(|(_, next)| {
                    matches!(
                        (ch, *next),
                        ('=', '=') | ('!', '=') | ('<', '=') | ('>', '=') | ('&', '&') | ('|', '|')
                    )
                }) {
                    operator.push(chars.next().expect("peeked character exists").1);
                }
                Token::Operator(operator)
            }
            other => bail!("unexpected character {other:?} at byte {offset}"),
        };
        tokens.push(token);
    }
    tokens.push(Token::Eof);
    Ok(tokens)
}

fn lex_number(
    source: &str,
    offset: usize,
    first: char,
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
) -> Result<Token> {
    if first == '0' {
        let radix = match chars.peek().map(|(_, ch)| *ch) {
            Some('x' | 'X') => 16,
            Some('o' | 'O') => 8,
            Some('b' | 'B') => 2,
            _ => 10,
        };
        if radix != 10 {
            chars.next();
            let start = offset + 2;
            let end = take_while_end(chars, |ch| ch.is_digit(radix) || ch == '_').max(start);
            let raw = source[start..end].replace('_', "");
            return Ok(Token::Integer(
                i64::from_str_radix(&raw, radix)
                    .with_context(|| format!("invalid radix-{radix} integer at byte {offset}"))?,
                source[offset..end].to_string(),
            ));
        }
    }

    let is_digit = |ch: char| ch.is_ascii_digit() || ch == '_';
    let mut end = take_while_end(chars, is_digit).max(offset + 1);
    let mut float = first == '.';
    if !float
        && chars
            .peek()
            .is_some_and(|(position, ch)| *ch == '.' && !source[*position..].starts_with(".."))
    {
        chars.next();
        float = true;
        end = take_while_end(chars, is_digit).max(end + 1);
    }
    if matches!(chars.peek(), Some((_, 'e' | 'E'))) {
        float = true;
        chars.next();
        if matches!(chars.peek(), Some((_, '+' | '-'))) {
            chars.next();
            end += 1;
        }
        end = take_while_end(chars, is_digit).max(end + 1);
    }
    let spelling = source[offset..end].to_string();
    let raw = spelling.replace('_', "");
    if float {
        let number: f64 = raw.parse().with_context(|| format!("invalid float at byte {offset}"))?;
        if !number.is_finite() {
            bail!("non-finite float at byte {offset}");
        }
        Ok(Token::Float(raw, spelling))
    } else {
        Ok(Token::Integer(
            raw.parse().with_context(|| format!("invalid integer at byte {offset}"))?,
            spelling,
        ))
    }
}

fn take_while_end<I, F>(chars: &mut std::iter::Peekable<I>, predicate: F) -> usize
where
    I: Iterator<Item = (usize, char)> + Clone,
    F: Fn(char) -> bool,
{
    let mut end = chars.peek().map_or(0, |(offset, _)| *offset);
    while let Some((offset, value)) = chars.peek().copied() {
        if !predicate(value) {
            return offset;
        }
        chars.next();
        end = offset + value.len_utf8();
    }
    end
}

fn read_raw_string<I>(chars: &mut std::iter::Peekable<I>) -> Result<String>
where
    I: Iterator<Item = (usize, char)>,
{
    let mut result = String::new();
    while let Some((_, value)) = chars.next() {
        if value == '`' && chars.next_if(|(_, next)| *next == '`').is_none() {
            return Ok(result);
        }
        result.push(value);
    }
    bail!("unterminated raw string")
}

fn read_quoted<I>(
    chars: &mut std::iter::Peekable<I>,
    delimiter: char,
    bytes_literal: bool,
) -> Result<Vec<u8>>
where
    I: Iterator<Item = (usize, char)>,
{
    let mut result = Vec::new();
    let mut encoded = [0; 4];
    while let Some((offset, value)) = chars.next() {
        if value == delimiter {
            return Ok(result);
        }
        if value != '\\' {
            if bytes_literal && value == '\n' {
                bail!("unterminated byte literal at byte {offset}");
            }
            let value = if bytes_literal && value == '\r' { '\n' } else { value };
            result.extend_from_slice(value.encode_utf8(&mut encoded).as_bytes());
            continue;
        }
        let (_, escaped) = chars.next().ok_or_else(|| anyhow!("unterminated escape"))?;
        let value = match escaped {
            'a' => '\u{07}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'b' => '\u{08}',
            'f' => '\u{0c}',
            'v' => '\u{0b}',
            '\\' => '\\',
            '/' if !bytes_literal => '/',
            '\'' | '"' if !bytes_literal || escaped == delimiter => escaped,
            'x' | '0'..='3' => {
                let code = if escaped == 'x' {
                    read_escape_digits(chars, 16, 2, offset)?
                } else {
                    escaped.to_digit(8).expect("matched octal digit") * 64
                        + read_escape_digits(chars, 8, 2, offset)?
                };
                if bytes_literal {
                    result.push(code as u8);
                    continue;
                }
                char::from_u32(code).expect("byte is a valid Unicode code point")
            }
            'u' | 'U' if !bytes_literal => {
                let code = if escaped == 'u' && chars.next_if(|(_, ch)| *ch == '{').is_some() {
                    let mut code = 0;
                    let mut count = 0;
                    while let Some((_, ch)) = chars.next_if(|(_, ch)| *ch != '}') {
                        count += 1;
                        let digit = ch.to_digit(16).filter(|_| count <= 6);
                        code = code * 16 + digit.context("invalid braced Unicode escape")?;
                    }
                    if count == 0 || chars.next().is_none() {
                        bail!("invalid braced Unicode escape at byte {offset}");
                    }
                    code
                } else {
                    read_escape_digits(chars, 16, if escaped == 'u' { 4 } else { 8 }, offset)?
                };
                char::from_u32(code)
                    .ok_or_else(|| anyhow!("invalid Unicode escape at byte {offset}"))?
            }
            other => bail!("unsupported escape \\{other} at byte {offset}"),
        };
        result.extend_from_slice(value.encode_utf8(&mut encoded).as_bytes());
    }
    bail!("unterminated quoted literal")
}

fn read_escape_digits<I>(
    chars: &mut std::iter::Peekable<I>,
    radix: u32,
    count: usize,
    offset: usize,
) -> Result<u32>
where
    I: Iterator<Item = (usize, char)>,
{
    let mut code = 0;
    for _ in 0..count {
        let digit = chars.next().and_then(|(_, ch)| ch.to_digit(radix));
        code = code * radix
            + digit.ok_or_else(|| anyhow!("invalid numeric escape at byte {offset}"))?;
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_validation_analysis_and_revocation_import_as_separate_programs() {
        let source = r#"
[[rules]]
id = "v2-token"
description = "Synthetic v2 token"
regex = '(cf[ua]t_[A-Za-z0-9]{48})'
filter = 'lower(finding["match"]) contains "client"'
validate = '''
let account_token = finding["secret"] startsWith "cfat_";
let scopes = filter(["read", 42], {type(#) == "string"});
let valid = all(scopes, {type(#) == "string"}) && len(scopes) > 0;
valid ? {"result": "valid", "analysis": {"account_token": account_token}} : {"result": "unknown"}
'''
analyze = 'analysis.capabilities({"read": len(validation.analysis?.scopes ?? []) > 0})'
revoke = 'http.delete("https://example.invalid/revoke")'
"#;
        let yaml = import_config(source, "synthetic-v2", "version: 1\nrules: {}\n").unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let rule = &snapshot["rules"][0];
        assert_eq!(rule["validation"]["type"].as_str(), Some("Betterleaks"));
        assert!(rule["validation"]["content"]["source"].as_str().unwrap().contains("startsWith"));
        assert!(yaml.contains("name: filter"));
        assert!(yaml.contains("name: all"));
        assert_eq!(rule["revocation"]["type"].as_str(), Some("Betterleaks"));
        assert!(!rule["validation"]["content"]["analyze"].is_null());
        assert!(rule["revocation"]["content"]["source"].as_str().unwrap().contains("http.delete"));
        assert!(!rule["validation"]["content"]["source"].as_str().unwrap().contains("http.delete"));
    }

    #[test]
    fn imports_from_base64_mapbox_filters_for_builtins_and_custom_toml() {
        // Exact shared Mapbox filter from Betterleaks v2.0.0-rc.7 (8f376ff9).
        let filter = r#"
let parts = split(finding["secret"], ".");
let payload = len(parts) == 3 ? parts[1] : "";
let padding = (4 - len(payload) % 4) % 4;
entropy(finding["secret"]) < 4 || len(payload) % 4 == 1 ||
 !(fromBase64(replace(replace(payload, "-", "+"), "_", "/") + repeat("=", padding)) matches
   '^\\{"u":"[^"\\\\\\x00-\\x1f]+"\\s*,\\s*"a"\\s*:\\s*"[A-Za-z0-9]+"\\s*\\}$')
"#;
        let expected_filter = yaml_serde::to_value(parse_expression(filter).unwrap()).unwrap();
        for (id, prefix) in [("mapbox-api-token", "pk"), ("mapbox-secret-token", "sk")] {
            let source = format!(
                r#"
minVersion = "v2.0.0-rc.1"
[[rules]]
id = "{id}"
regex = '''\b({prefix}\.eyJ1Ijoi[A-Za-z0-9_-]{{15,300}}\.[A-Za-z0-9_-]{{21}}[AQgw])(?:$|[^A-Za-z0-9_-])'''
filter = '''{filter}'''
"#
            );
            for (namespace, yaml) in [
                (
                    "betterleaks.",
                    import_config(&source, "rc.7-mapbox", EMPTY_CAPABILITIES).unwrap(),
                ),
                ("custom.", import_custom_config(&source, "custom-mapbox.toml").unwrap()),
            ] {
                let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
                let rules = snapshot["rules"].as_sequence().unwrap();
                assert_eq!(rules.len(), 1);
                assert_eq!(rules[0]["id"].as_str().unwrap(), format!("{namespace}{id}"));
                assert_eq!(rules[0]["betterleaks_filter"], expected_filter);
            }
        }
    }

    #[test]
    fn imports_base64_helpers_for_validation_analysis_and_revocation() {
        for field in ["validate", "analyze", "revoke"] {
            let validation = if field == "analyze" { "validate='true'\n" } else { "" };
            let source = format!(
                "[[rules]]\nid='base64-scope'\nregex='token'\n{validation}{field}='fromBase64(toBase64(\"fixture\")) == \"fixture\"'"
            );
            import_custom_config(&source, "test").unwrap();
        }
    }

    #[test]
    fn imports_immutable_v2_provider_program_fixture_without_losing_stages() {
        let source = include_str!("fixtures/betterleaks-v2.toml");
        let yaml =
            import_custom_config(source, "Betterleaks 22ae2f41a70d759e83e832a6a1b205fac729223b")
                .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let rule = &snapshot["rules"][0];
        assert_eq!(rule["id"], "custom.buildkite-user-access-token");
        assert_eq!(rule["validation"]["type"], "Betterleaks");
        assert!(!rule["validation"]["content"]["analyze"].is_null());
        assert_eq!(rule["revocation"]["type"], "Betterleaks");
        assert!(yaml.contains("value: analysis") && yaml.contains("value: capabilities"));
        assert!(yaml.contains("value: revoke") && yaml.contains("value: delete"));
        assert!(!rule["betterleaks_filter"].is_null());
    }

    #[test]
    fn dangerous_revocation_helpers_are_rejected_outside_revocation() {
        for field in ["validate", "analyze"] {
            let validation = if field == "analyze" { "validate='true'\n" } else { "" };
            let source = format!(
                "[[rules]]\nid='scope-test'\nregex='token'\n{validation}{field}='http.delete(\"https://example.invalid\")'"
            );
            assert!(import_custom_config(&source, "test").is_err());
        }
    }

    #[test]
    fn retains_v2_metadata_and_path_only_rules() {
        let yaml = import_custom_config(
            r#"
minVersion = "v2.0.0-rc.1"
[[rules]]
id = "private-key-file"
path = '\.key$'
specificity = -17
tags = ["private", "key"]
"#,
            "test",
        )
        .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let rule = &snapshot["rules"][0];
        assert_eq!(rule["id"], "custom.private-key-file");
        assert_eq!(rule["specificity"].as_i64(), Some(-17));
        assert_eq!(rule["tags"][0], "private");
        assert_eq!(rule["betterleaks_path_only"].as_bool(), Some(true));
        assert_eq!(rule["pattern"], "(?:)");
    }

    #[test]
    fn excludes_filename_only_rules_from_builtins_but_preserves_custom_rules() {
        let source = r#"
[[rules]]
id = "filename-without-regex"
path = '\.key$'

[[rules]]
id = "filename-with-empty-regex"
regex = ''
path = '\.p12$'

[[rules]]
id = "content-with-path"
regex = '(specific_[a-z0-9]{16})'
path = '\.env$'

[[rules]]
id = "content-only"
regex = '(other_[a-z0-9]{16})'
"#;
        let builtins = import_config(source, "test", EMPTY_CAPABILITIES).unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&builtins).unwrap();
        let rules = snapshot["rules"].as_sequence().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["id"], "betterleaks.content-only");
        assert_eq!(rules[1]["id"], "betterleaks.content-with-path");
        assert_eq!(rules[1]["path"], r"\.env$");
        assert!(rules.iter().all(|rule| rule["betterleaks_path_only"].as_bool() != Some(true)));
        assert!(builtins.contains("Imported 2 of 4 Betterleaks rules"));

        let custom = import_custom_config(source, "test").unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&custom).unwrap();
        let rules = snapshot["rules"].as_sequence().unwrap();
        assert_eq!(rules.len(), 4);
        assert_eq!(
            rules
                .iter()
                .filter(|rule| rule["betterleaks_path_only"].as_bool() == Some(true))
                .count(),
            2
        );
        assert!(rules.iter().all(|rule| rule["id"].as_str().unwrap().starts_with("custom.")));
    }

    #[test]
    fn rejects_invalid_v2_configuration_instead_of_dropping_fields() {
        for source in [
            "unknown = true\n[[rules]]\nid='x'\nregex='token'",
            "[[rules]]\nid='x'\nregex='token'\nvalidte='true'",
            "[[rules]]\nid='x'\nregex='token'\n[[rules]]\nid='x'\nregex='other'",
            "[[rules]]\nid=''\nregex='token'",
            "[[rules]]\nid='x'",
            "[[rules]]\nid='x'\npath='secret'\nvalidate='true'",
            "[[rules]]\nid='x'\nregex='token'\nanalyze='true'",
            "[[rules]]\nid='x'\nregex='token'\ncomponents=[{id='missing'}]",
            "[[rules]]\nid='x'\nregex='token'\ncomponents=[{id='x'}]",
            "minVersion='broken'\n[[rules]]\nid='x'\nregex='token'",
            "minVersion='v3.0.0'\n[[rules]]\nid='x'\nregex='token'",
            "[extend]\nurl='https://example.invalid/config.toml'",
            "[extend]\npath='base.toml'\nuseDefault=true",
        ] {
            assert!(import_custom_config(source, "invalid-test").is_err(), "{source}");
        }
    }

    #[test]
    fn extends_local_configs_with_complete_rule_replacement_and_additive_filters() {
        let unique =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let directory = std::env::temp_dir()
            .join(format!("kingfisher-betterleaks-extend-{}-{unique}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let base_path = directory.join("base.toml");
        std::fs::write(
            &base_path,
            r#"
prefilter = 'containsAny(attributes.path, ["base/"])'
filter = 'finding.secret == "base-secret"'
[[rules]]
id = "keep"
regex = 'base-token'
[[rules]]
id = "replace"
regex = 'old-token'
tags = ["old"]
[[rules]]
id = "disabled"
regex = 'disabled-token'
"#,
        )
        .unwrap();
        let path_literal = serde_json::to_string(&base_path.to_string_lossy()).unwrap();
        let child = format!(
            r#"
prefilter = 'containsAny(attributes.path, ["child/"])'
filter = 'finding.secret == "child-secret"'
[extend]
path = {path_literal}
disabledRules = ["disabled"]
[[rules]]
id = "replace"
regex = 'new-token'
"#
        );
        let yaml = import_custom_config(&child, "child").unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let rules = snapshot["rules"].as_sequence().unwrap();
        assert_eq!(rules.len(), 2);
        let replacement = rules.iter().find(|rule| rule["id"] == "custom.replace").unwrap();
        assert_eq!(replacement["pattern"], "new-token");
        assert!(replacement["tags"].is_null());
        assert!(yaml.contains("base-secret") && yaml.contains("child-secret"));
        assert!(yaml.contains("base/") && yaml.contains("child/"));
        // A cycle and an overdeep inheritance chain must both fail deterministically.
        std::fs::write(&base_path, format!("[extend]\npath={path_literal}\n")).unwrap();
        assert!(
            format!("{:#}", import_custom_config(&child, "cycle").unwrap_err()).contains("cycle")
        );
        let middle_path = directory.join("middle.toml");
        let last_path = directory.join("last.toml");
        std::fs::write(&middle_path, "[[rules]]\nid='keep'\nregex='middle-token'\n").unwrap();
        std::fs::write(
            &base_path,
            format!(
                "[extend]\npath={}\n",
                serde_json::to_string(&middle_path.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        assert!(import_custom_config(&child, "maximum-supported-depth").is_ok());
        std::fs::write(&last_path, "[[rules]]\nid='last'\nregex='last-token'\n").unwrap();
        std::fs::write(
            &middle_path,
            format!(
                "[extend]\npath={}\n",
                serde_json::to_string(&last_path.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        assert!(
            format!("{:#}", import_custom_config(&child, "overdeep").unwrap_err())
                .contains("maximum depth of 2")
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn v2_schema_errors_identify_the_invalid_field_or_rule() {
        for (source, expected) in [
            ("minVersion='future'", "invalid Betterleaks minVersion"),
            ("minVersion='v3.0.0'", "supported configuration major version is 2"),
            ("[[rules]]\nid='x'\nregex='token'\nvalidte='true'", "validte"),
            ("[[rules]]\nid='x'\nregex='token'\nrequired=[]", "required"),
            ("[[rules]]\nid='x'\nregex='token'\ncomponents=[{id='x'}]", "cannot reference itself"),
            (
                "[[rules]]\nid='x'\nregex='token'\n[[rules]]\nid='x'\nregex='other'",
                "duplicate Betterleaks rule ID",
            ),
            (
                "[[rules]]\nid='x'\nregex='token'\ncomponents=[{id='helper',within='bad'}]\n[[rules]]\nid='helper'\nregex='secret'",
                "invalid component within",
            ),
            ("[[rules]]\nid='x'\nregex='token'\nvalueGroup=-1", "valueGroup"),
        ] {
            let error = format!("{:#}", import_custom_config(source, "invalid").unwrap_err());
            assert!(error.contains(expected), "expected {expected:?} in {error}");
        }
        let blank_programs = "minVersion=''\nprefilter=' '\nfilter=''\n[[rules]]\nid='x'\nregex='token'\nvalidate=' '\nanalyze=''\nrevoke=''\nfilter=' '\n";
        assert!(import_custom_config(blank_programs, "blank-programs").is_ok());
    }

    #[test]
    fn embedded_defaults_match_the_archived_toml_byte_for_byte() {
        let archive = include_bytes!("../generated/upstream-sources.json.gz");
        let sources: BTreeMap<String, Option<String>> =
            serde_json::from_reader(flate2::read::GzDecoder::new(archive.as_slice())).unwrap();
        let (_, source) = sources
            .iter()
            .find(|(url, _)| url.ends_with("/config/betterleaks.toml"))
            .expect("Betterleaks defaults must be in the pinned source archive");
        assert_eq!(archived_defaults().unwrap(), source.as_deref().unwrap());
    }

    #[test]
    fn extends_archived_defaults_without_network_or_kingfisher_overlays() {
        let yaml =
            import_custom_config("[extend]\nuseDefault=true\ndisabledRules=['github-pat']", "test")
                .unwrap();
        assert!(yaml.contains("id: custom.generic-api-key"));
        assert!(!yaml.contains("id: custom.github-pat\n"));
    }

    #[test]
    fn cryptographic_extensions_are_available_only_in_provider_programs() {
        let calls = [
            "hex.decode(\"ff00\")",
            "base64url.encode(bytes(\"payload\"))",
            "base64url.decode(\"_wA\")",
            "crypto.sha384(\"message\")",
            "crypto.sha512(\"message\")",
            "crypto.hmacSha384(\"key\", \"message\")",
            "crypto.hmacSha512(\"key\", \"message\")",
            "crypto.ecPublicKey(\"P-256\", finding.secret)",
            "crypto.ecdh(\"X25519\", finding.secret, bytes(\"peer\"))",
            "crypto.ecdsaSign(\"P-256\", finding.secret, \"message\")",
            "crypto.ecdsaVerify(\"P-384\", \"public\", \"message\", \"signature\", \"der\")",
            "crypto.aesGcmEncrypt(\"key\", \"nonce\", \"message\")",
            "crypto.aesGcmDecrypt(\"key\", \"nonce\", \"sealed\", \"aad\")",
            "crypto.hkdfSha256(\"ikm\", \"salt\", \"info\", 32)",
            "crypto.pbkdf2Sha256(\"password\", \"salt\", 4096, 32)",
            "crypto.ed25519PublicKey(finding.secret)",
            "crypto.ed25519Sign(finding.secret, \"message\")",
            "crypto.ed25519Verify(\"public\", \"message\", \"signature\")",
            "crypto.randomBytes(12)",
            "crypto.constantTimeEqual(\"a\", \"b\")",
        ];
        for source in calls {
            let ast = parse_expression(source).unwrap();
            validate_validation_expression(&ast).unwrap();
            validate_revocation_expression(&ast).unwrap();
            validate_analysis_expression(&ast).unwrap();
            assert!(validate_filter_expression(&ast).is_err(), "{source}");
            let toml = format!(
                "[[rules]]\nid='cryptographic-example'\nregex='(acme_[a-z0-9]{{32}})'\nvalidate='''let output = {source}; {{result: \"unknown\"}}'''\n"
            );
            assert!(import_custom_config(&toml, "crypto-extension").is_ok(), "{source}");
        }
        let unknown = parse_expression("crypto.ecdsaTypo(\"key\")").unwrap();
        assert!(validate_validation_expression(&unknown).is_err());
    }

    #[test]
    fn parser_handles_sequences_optional_chains_ranges_and_native_helpers() {
        for source in [
            "let a = 1; a; let b = 2; a + b",
            "components[\"id\"]?.captures[\"region\"] ?? \"default\"",
            "all(1..3, {# <= 3}) && 2 ** 3 == 8",
            "findLastIndex([1,2], {# == 2})",
        ] {
            let ast = parse_expression(source).unwrap();
            validate_validation_expression(&ast).unwrap();
        }
    }

    #[test]
    fn provider_parser_matches_expr_source_forms() {
        let equivalent = [
            (
                "if true { let name = ' fixture '; name | trim() } else if false { 'x' } else { 'y' };",
                "true ? (let name = ' fixture '; trim(name)) : false ? 'x' : 'y'",
            ),
            (
                "[' A ', ' B '] | map(trim(#)) | join(',')",
                "join(map([' A ', ' B '], trim(#)), ',')",
            ),
            ("'abc' not /* document the predicate */ contains 'z'", "not ('abc' contains 'z')"),
            ("-2 ** +2", "-(2 ** +2)"),
            ("1 + 2..4", "(1 + 2)..4"),
            ("2 + nil ?? 1", "2 + (nil ?? 1)"),
            ("0x10 + .5e1 + 1_000 + 0b11 + 0o11", "16 + .5e1 + 1000 + 3 + 9"),
            ("map([{id: 'fixture'}], .id)", "map([{id: 'fixture'}], #.id)"),
        ];
        for (source, expanded) in equivalent {
            let expression = parse_upstream_expression(source).unwrap();
            assert_eq!(expression, parse_upstream_expression(expanded).unwrap(), "{source}");
            validate_validation_expression(&expression).unwrap();
        }
        for invalid in ["'x' | trim", "if true { 'x' }", "1e-", "1 /* unfinished"] {
            assert!(parse_expression(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn provider_literals_and_computed_keys_use_the_existing_ast() {
        let examples = [
            (
                r#"let 日本 = "read"; {(日本): "\u{2705}\U0001F44D\xE9\123", 0x10: "a", 1_000: "b", true: 1}"#,
                r#"let 日本 = "read"; {(日本): "✅👍éS", "0x10": "a", "1_000": "b", "true": 1}"#,
            ),
            (
                r#"let permission = {("scope:" + "read"): true}; permission["scope:read"] && b"\x00\377"[1] == 255 && len(B"é") == 2"#,
                r#"let permission = {("scope:" + "read"): true}; permission["scope:read"] && base64.decode("AP8=")[1] == 255 && len(base64.decode("w6k=")) == 2"#,
            ),
            (r#"`a``b`"#, r#""a`b""#),
            (
                r#"let result = map([true], {{("+"): #}})[0]; result["+"]"#,
                r#"let result = map([true], {{"+": #}})[0]; result["+"]"#,
            ),
            (r#"map([true], { (#); # })"#, r#"map([true], { #; # })"#),
            (r#"{true: 1, nil: 2}.true"#, r#"{"true": 1, "nil": 2}["true"]"#),
        ];
        for parser in [parse_expression, parse_upstream_expression] {
            for (source, equivalent) in examples {
                let actual = parser(source).unwrap();
                assert_eq!(actual, parser(equivalent).unwrap(), "{source}");
                validate_validation_expression(&actual).unwrap();
                validate_analysis_expression(&actual).unwrap();
            }
        }

        for invalid in [r#"b"\u00e9""#, r#"b"\x0""#, r#"b"\400""#, r#""\u{110000}""#] {
            assert!(parse_expression(invalid).is_err(), "{invalid}");
        }
        let bytes = parse_expression(r#"b"fixture""#).unwrap();
        assert!(validate_filter_expression(&bytes).is_err());
    }

    #[test]
    fn provider_time_calls_allow_literal_methods_on_computed_receivers() {
        for source in [
            r#"date("2026-01-02").Unix()"#,
            r#"date("2026-01-02").In(timezone("UTC")).Add(duration("1h")).Format("15:04")"#,
            r#"let elapsed = now().Sub(date("2026-01-02")); elapsed.Hours()"#,
        ] {
            let ast = parse_expression(source).unwrap();
            validate_validation_expression(&ast).unwrap();
            validate_analysis_expression(&ast).unwrap();
            assert!(validate_revocation_expression(&ast).is_err());
            assert!(validate_filter_expression(&ast).is_err());
        }
        let unknown = parse_expression(r#"date("2026-01-02").UnexpectedMethod()"#).unwrap();
        assert!(validate_validation_expression(&unknown).is_err());
        let denied =
            parse_expression(r#"http.delete("https://example.invalid").String()"#).unwrap();
        assert!(validate_analysis_expression(&denied).is_err());
    }

    #[test]
    fn custom_yaml_and_toml_keep_legacy_operator_grouping() {
        for (source, grouped) in [
            (
                r#"{result: true ?? false && false ? "valid" : "invalid"}"#,
                r#"{result: (true ?? (false && false)) ? "valid" : "invalid"}"#,
            ),
            (
                r#"true == "objects:read" in ["objects:read"]"#,
                r#"true == ("objects:read" in ["objects:read"])"#,
            ),
            (
                r#"true == "read enabled" contains "read""#,
                r#"true == ("read enabled" contains "read")"#,
            ),
            (
                r#"true == "read enabled" matches "^read""#,
                r#"true == ("read enabled" matches "^read")"#,
            ),
            ("-2^2 > 0", "((-2)^2) > 0"),
        ] {
            let grouped = parse_expression(grouped).unwrap();
            assert_eq!(
                parse_custom_expression(source).unwrap(),
                serde_json::to_value(&grouped).unwrap()
            );
            let toml = format!("[[rules]]\nid='fixture'\nregex='token'\nvalidate='''{source}'''\n");
            let yaml = import_custom_config(&toml, "custom.toml").unwrap();
            let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
            assert_eq!(
                snapshot["rules"][0]["validation"]["content"]["expression"],
                yaml_serde::to_value(grouped).unwrap()
            );
        }
        assert!(parse_upstream_expression("true ?? false && false").is_err());
        assert_eq!(
            parse_upstream_expression("-2^2 > 0").unwrap(),
            parse_upstream_expression("(-(2^2)) > 0").unwrap(),
        );
    }

    #[test]
    fn explicit_builtins_and_repeated_operands_lower_without_new_ast_nodes() {
        for (source, expanded) in [
            ("::trim(' fixture ')", "trim(' fixture ')"),
            ("::map([1, 2], # + 1)[0]", "map([1, 2], # + 1)[0]"),
            (
                "len(finding.secret) > 0 ?: false",
                "len(finding.secret) > 0 ? len(finding.secret) > 0 : false",
            ),
            (
                "0 < len(finding.secret) <= 64 < 100",
                "(0 < len(finding.secret) && len(finding.secret) <= 64) && 64 < 100",
            ),
        ] {
            let actual = parse_expression(source).unwrap();
            assert_eq!(actual, parse_expression(expanded).unwrap(), "{source}");
            validate_validation_expression(&actual).unwrap();
            validate_analysis_expression(&actual).unwrap();
        }
        assert!(parse_expression("::trim").is_err());
        assert!(parse_expression("::(trim)('fixture')").is_err());
    }

    #[test]
    fn parser_bounds_repeated_operand_expansion() {
        let mut nested = "true".to_string();
        for _ in 0..16 {
            nested = format!("({nested}) ?: false");
        }
        let long_chain = vec!["(1 + 1 + 1 + 1)"; (MAX_EXPANDED_EXPR_NODES / 7) + 4].join(" < ");
        let long_literal = format!("\"{}\" ?: false", "a".repeat(MAX_EXPANDED_EXPR_TEXT_BYTES + 1));
        for source in [nested, long_chain, long_literal] {
            let error = parse_expression(&source).expect_err("expansion should exceed its budget");
            assert!(format!("{error:#}").contains("operand expansion exceeds its size limit"));
        }
    }

    #[test]
    fn imports_native_validation_and_analysis_source() {
        let imported = import_custom_config(
            r#"
[[rules]]
id = "fixture-token"
regex = '(fixture_[0-9a-z]+)'
validate = '''
let value = finding.secret | toBase64() | fromBase64();
if value startsWith "fixture_" {
  {result: "valid", analysis: {scopes: ["read", "list"]}}
} else {
  {result: "unknown"}
}
'''
analyze = '''
let scores = validation.analysis.scopes | map({#index + 1});
let total = scores | reduce(#acc + #, 0);
let sorted = sortBy(scores, #, "desc");
let grouped = groupBy(sorted, string(#));
{capabilities: analysis.capabilities({read: total == 3 && len(grouped) == 2})}
'''
"#,
            "fixture.toml",
        )
        .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&imported).unwrap();
        let program = &snapshot["rules"][0]["validation"]["content"];
        assert_eq!(program["expression"]["kind"].as_str(), Some("variable_declarator"));
        assert_eq!(program["analyze"]["kind"].as_str(), Some("variable_declarator"));
        let pointer = parse_expression("reduce([1], #acc, 0)").unwrap();
        let BetterleaksExpr::Builtin { arguments, .. } = pointer else {
            panic!("expected a lazy builtin");
        };
        assert_eq!(arguments[1], BetterleaksExpr::Pointer { name: "#acc".into() });
    }

    #[test]
    fn parser_handles_local_programs_in_predicate_bodies() {
        // The generic API-key filter normalizes XML tag attributes inside a map predicate.
        let expression = parse_expression(
            r#"
let credentialMatch = finding["match"];
let nameContext = containsAny(credentialMatch, ["<"])
  ? join(map(split(credentialMatch, "<"), {
      let tag = findMatch(#, `^[\w.:-]+(?:(?:[ \t]+|[ \t]*\r?\n[ \t]*)[\w.:-]{1,64}[ \t]*=[ \t]*(?:"[^"<\r\n]*"|'[^'<\r\n]*')){0,5}[ \t]*(?:\r?\n[ \t]*)?>`);
      tag == "" ? # : replace(#, tag, findMatch(tag, `^[\w.:-]+`) + ">", 1)
    }), "<")
  : credentialMatch;
matchesAny(nameContext, [`(?i)<publicKey>`])
"#,
        )
        .unwrap();
        validate_filter_expression(&expression).unwrap();

        let expression =
            parse_expression("map([1, 2], {let value = # + 1; value; value > 2})").unwrap();
        let BetterleaksExpr::Builtin { arguments, .. } = expression else {
            panic!("expected a map builtin");
        };
        let BetterleaksExpr::Predicate { node } = &arguments[1] else {
            panic!("expected a predicate argument");
        };
        let BetterleaksExpr::VariableDeclarator { name, expr, .. } = node.as_ref() else {
            panic!("expected a predicate-local variable");
        };
        assert_eq!(name, "value");
        assert!(matches!(expr.as_ref(), BetterleaksExpr::Sequence { .. }));
        validate_filter_expression(node).unwrap();
    }

    #[test]
    fn bare_preserves_flags_names_and_boundaries() {
        let generated =
            bare_pattern(r"(?i:provider)=(?P<secret>(?:pa|al)-[A-Z]{3})(?:[\s;]|$)", 1).unwrap();
        let re = regex::bytes::RegexBuilder::new(&generated).unicode(false).build().unwrap();
        for input in ["pa-ABC", "OTHER=pa-ABC", "pa-ABC # provider"] {
            assert_eq!(
                re.captures(input.as_bytes()).unwrap().name("secret").unwrap().as_bytes(),
                b"pa-ABC"
            );
        }
        for input in ["pa-abc", "PA-ABC", "xpa-ABC", "_pa-ABC", "-pa-ABC", "pa-ABCD", "pa-ABC_"] {
            assert!(!re.is_match(input.as_bytes()), "{input}");
        }
        let global = bare_pattern(r"(?i)provider=(sk-[a-f]{3})(?:[\s;]|$)", 0).unwrap();
        assert!(
            regex::bytes::RegexBuilder::new(&global)
                .unicode(false)
                .build()
                .unwrap()
                .is_match(b"SK-ABC")
        );
    }

    #[test]
    fn bare_preserves_already_bare_assertions() {
        let pattern = r"\b(token_[A-Za-z]{3})\b";
        let original = regex::bytes::Regex::new(pattern).unwrap();
        let bare = regex::bytes::RegexBuilder::new(&bare_pattern(pattern, 0).unwrap())
            .unicode(false)
            .build()
            .unwrap();
        for input in ["token_Abc", " token_Abc ", "-token_Abc", "xtoken_Abc", "token_Abcd"] {
            assert_eq!(
                original.is_match(input.as_bytes()),
                bare.is_match(input.as_bytes()),
                "{input}"
            );
        }
    }

    #[test]
    fn bare_rejects_unsupported_capture_layouts() {
        for pattern in [
            r"token_[a-z]+",
            r"(prefix)(secret)",
            r"prefix(?:(secret))?",
            r"prefix(?:(secret))+",
            r"prefix(secret)|other",
            r"prefix(a*)",
        ] {
            assert!(bare_pattern(pattern, 0).is_err(), "{pattern}");
        }
        assert!(bare_pattern(r"prefix(secret)", 2).is_err());
    }

    #[test]
    fn bare_overlay_only_changes_opted_in_patterns() {
        let source = r#"
[[rules]]
id = "example"
description = "Example"
regex = '''provider=(token_[a-z]{3})(?:\s|$)'''
secretGroup = 1
filter = '''entropy(finding["secret"]) <= 3.5'''
validate = '''{"result": "unknown"}'''
"#;
        let overlay = "version: 1\nrules:\n  example:\n    bare: true\n";
        let imported: yaml_serde::Value =
            yaml_serde::from_str(&import_config(source, "test", overlay).unwrap()).unwrap();
        let original: yaml_serde::Value =
            yaml_serde::from_str(&import_config(source, "test", EMPTY_CAPABILITIES).unwrap())
                .unwrap();
        let rule = &imported["rules"][0];
        assert!(
            regex::bytes::RegexBuilder::new(rule["pattern"].as_str().unwrap())
                .unicode(false)
                .build()
                .unwrap()
                .is_match(b"token_abc")
        );
        assert!(
            !regex::bytes::Regex::new(original["rules"][0]["pattern"].as_str().unwrap())
                .unwrap()
                .is_match(b"token_abc")
        );
        assert_eq!(rule["betterleaks_secret_group"].as_u64(), Some(1));
        for field in ["validation", "betterleaks_filter"] {
            assert_eq!(rule[field], original["rules"][0][field]);
        }
        let unsupported = source.replace("(token_[a-z]{3})", "(token_)([a-z]{3})");
        assert!(
            format!("{:#}", import_config(&unsupported, "test", overlay).unwrap_err())
                .contains("cannot apply bare to example")
        );
    }

    const EMPTY_CAPABILITIES: &str = "version: 1\nrules: {}\n";

    #[test]
    fn parses_validation_language_features() {
        let expression = parse_expression(
            r#"let r = http.get("https://example.test", {"Authorization": "Bearer " + finding["secret"]}); r.status == 200 ? {"result": "valid"} : validate.unknown(r)"#,
        )
        .unwrap();
        assert!(matches!(expression, BetterleaksExpr::VariableDeclarator { .. }));
    }

    #[test]
    fn component_variables_are_provider_neutral() {
        assert_eq!(component_variable("aws-secret-access-key"), "AWS_SECRET_ACCESS_KEY");
        assert!(!component_variable("aws-secret-access-key").contains("BETTERLEAKS"));
    }

    #[test]
    fn components_retain_constrained_and_unconstrained_association_markers() {
        let yaml = import_config(
            r#"
[[rules]]
id = "primary"
description = "Primary"
regex = '''(primary)'''
components = [
  { id = "near", within = "5L" },
  { id = "anywhere", optional = true },
]

[[rules]]
id = "near"
description = "Near"
regex = '''(near)'''
skipReport = true

[[rules]]
id = "anywhere"
description = "Anywhere"
regex = '''(anywhere)'''
skipReport = true
"#,
            "test",
            EMPTY_CAPABILITIES,
        )
        .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let rules = snapshot["rules"].as_sequence().unwrap();
        let primary = rules.iter().find(|rule| rule["id"] == "betterleaks.primary").unwrap();
        let dependencies = primary["depends_on_rule"].as_sequence().unwrap();

        assert_eq!(dependencies[0]["within"], "5L");
        assert_eq!(dependencies[1]["within"], "0");
    }

    #[test]
    fn preserves_capture_names_and_records_secret_group() {
        let source = r#"
[[rules]]
id = "capture-selection"
description = "Capture selection"
regex = '''(kind)-(?P<secret>[a-z]+)-([0-9]+)'''
secretGroup = 3
"#;
        for field in ["secretGroup", "valueGroup"] {
            let yaml =
                import_config(&source.replace("secretGroup", field), "test", EMPTY_CAPABILITIES)
                    .unwrap();
            assert!(yaml.contains("pattern: (kind)-(?P<secret>[a-z]+)-([0-9]+)"));
            assert!(yaml.contains("betterleaks_secret_group: 3"), "{field}");
        }
    }

    #[test]
    fn rejects_a_missing_explicit_secret_group() {
        let error = import_config(
            r#"
[[rules]]
id = "bad-capture-selection"
description = "Bad capture selection"
regex = '''(only-one)'''
secretGroup = 2
"#,
            "test",
            EMPTY_CAPABILITIES,
        )
        .unwrap_err();

        assert!(error.to_string().contains("configured secret group 2 does not exist"));
    }

    #[test]
    fn does_not_emit_matching_engine_bypass_metadata() {
        let yaml = import_config(
            r#"
[[rules]]
id = "broad-password-test"
description = "Broad password test"
regex = '''password=(?P<secret>.{5,250})'''
confidence = "low"

[[rules]]
id = "ordinary-token"
description = "Ordinary token"
regex = '''token_(?P<secret>[a-z]+)'''
"#,
            "test",
            EMPTY_CAPABILITIES,
        )
        .unwrap();

        assert!(yaml.contains("id: betterleaks.broad-password-test"));
        assert!(!yaml.contains("vectorscan_compatible:"));
    }

    #[test]
    fn builtin_generic_confidence_is_static_without_changing_rejection_predicates() {
        let source = r#"
[[rules]]
id = "generic-api-key"
regex = '''key = (\w{10,})'''
confidence = "low"
filter = '''
    entropy(finding.secret) < 3 || (
      let genericMatchContext = finding.match;
      let level = matchesAny(genericMatchContext, [
        `(?i)\b[a-z0-9]+[_.-]+token\b`
      ]) ? "medium" : "low";
      let _ = setConfidence(level);
      finding.secret == "reject-me"
    )
'''
"#;
        let capabilities = "version: 1\nrules:\n  generic-api-key:\n    confidence: low\n";
        let builtin = import_config(source, "test", capabilities).unwrap();
        let builtin: yaml_serde::Value = yaml_serde::from_str(&builtin).unwrap();
        let rule = &builtin["rules"][0];
        assert_eq!(rule["confidence"].as_str(), Some("low"));
        let expected_filter = parse_expression(
            r#"
            entropy(finding.secret) < 3 || (
              let genericMatchContext = finding.match;
              finding.secret == "reject-me"
            )
        "#,
        )
        .unwrap();
        assert_eq!(rule["betterleaks_filter"], yaml_serde::to_value(expected_filter).unwrap());

        let custom = import_custom_config(source, "test").unwrap();
        let custom: yaml_serde::Value = yaml_serde::from_str(&custom).unwrap();
        assert_eq!(custom["rules"][0]["confidence"].as_str(), Some("low"));
        let original: toml::Value = toml::from_str(source).unwrap();
        let original_filter = original["rules"][0]["filter"].as_str().unwrap();
        assert_eq!(
            custom["rules"][0]["betterleaks_filter"],
            yaml_serde::to_value(parse_expression(original_filter).unwrap()).unwrap()
        );
    }

    #[test]
    fn builtin_generic_import_requires_review_of_unknown_legacy_confidence_layouts() {
        let source = r#"
[[rules]]
id = "generic-api-key"
regex = '''key = (\w{10,})'''
filter = 'let _ = setConfidence("high"); false'
"#;
        let error = import_config(source, "test", EMPTY_CAPABILITIES).unwrap_err();
        assert!(error.to_string().contains("unsupported generic-api-key legacy confidence call"));
        // Custom calls remain loadable solely as inert string-value passthroughs.
        assert!(import_custom_config(source, "test").is_ok());
    }

    #[test]
    fn builtin_credential_uri_removes_only_pinned_confidence_computations() {
        let archived = resolve_config("[extend]\nuseDefault=true", &mut Vec::new(), 0).unwrap();
        let original_filter = archived
            .rules
            .iter()
            .find(|rule| rule.id == "generic-credential-uri")
            .unwrap()
            .filter
            .as_deref()
            .unwrap();
        let source = format!(
            "[[rules]]\nid='generic-credential-uri'\nregex='token'\nconfidence='medium'\nfilter='''{original_filter}'''"
        );
        let builtin = import_config(&source, "archived-uri", EMPTY_CAPABILITIES).unwrap();
        let builtin: yaml_serde::Value = yaml_serde::from_str(&builtin).unwrap();
        let rule = &builtin["rules"][0];
        assert!(rule["confidence"].is_null() || rule["confidence"].as_str() == Some("medium"));

        // Independently remove only the six confidence-only source statements. The
        // resulting AST must preserve every other binding and rejection predicate.
        let removed = [
            "isExampleValue",
            "isSyntheticCredentialTuple",
            "isTestOrDocumentationSource",
            "hasLowConfidenceHost",
            "level",
            "_",
        ];
        let mut expected = String::new();
        let mut skipping = false;
        for line in original_filter.lines() {
            if removed.iter().any(|name| line.trim_start().starts_with(&format!("let {name} ="))) {
                skipping = true;
            }
            if skipping {
                skipping = !line.trim_end().ends_with(';');
            } else {
                expected.push_str(line);
                expected.push('\n');
            }
        }
        assert!(!skipping);
        assert_eq!(
            rule["betterleaks_filter"],
            yaml_serde::to_value(parse_expression(&expected).unwrap()).unwrap()
        );
        let custom = import_custom_config(&source, "archived-uri").unwrap();
        let custom: yaml_serde::Value = yaml_serde::from_str(&custom).unwrap();
        assert_eq!(
            custom["rules"][0]["betterleaks_filter"],
            yaml_serde::to_value(parse_expression(original_filter).unwrap()).unwrap()
        );

        // Do not discard a changed computation (which might now error), or a binding
        // that upstream starts sharing with the rejection body.
        for (original, changed) in [
            ("let isExampleValue = matchesAny", "let isExampleValue = fromBase64"),
            ("\nisInstructionalPlaceholder\n", "\nisExampleValue\n"),
        ] {
            assert!(original_filter.contains(original));
            let mut changed =
                parse_expression(&original_filter.replacen(original, changed, 1)).unwrap();
            assert!(
                remove_builtin_confidence_computation("generic-credential-uri", &mut changed)
                    .is_err()
            );
        }
    }

    #[test]
    fn unknown_builtin_confidence_calls_require_review_in_all_filter_inputs() {
        for field in ["prefilter", "filter"] {
            let source = format!(
                "{field}='let _ = setConfidence(\"high\"); false'\n[[rules]]\nid='token'\nregex='token'\n"
            );
            assert!(import_config(&source, "test", EMPTY_CAPABILITIES).is_err());
            assert!(import_custom_config(&source, "test").is_ok());
        }
        let source = "[[rules]]\nid='token'\nregex='token'\n";
        let overlay = "version: 1\nrules:\n  token:\n    filter_override: 'setConfidence(\"low\") == \"low\"'\n";
        assert!(import_config(source, "test", overlay).is_err());
    }

    #[test]
    fn imports_generic_api_keys_but_omits_generic_passwords_and_usernames_from_builtins() {
        let source = r#"
[[rules]]
id = "generic-api-key"
description = "Generic API key"
regex = '''key=(?P<secret>[a-z]+)'''

[[rules]]
id = "generic-password"
description = "Generic password"
regex = '''password=(?P<secret>[a-z]+)'''

[[rules]]
id = "generic-username"
description = "Generic username"
regex = '''username=(?P<secret>[a-z]+)'''

[[rules]]
id = "specific-token"
description = "Specific token"
regex = '''specific_(?P<secret>[a-z]+)'''
"#;

        let builtins = import_config(source, "test", EMPTY_CAPABILITIES).unwrap();
        assert!(builtins.contains("betterleaks.generic-api-key"));
        assert!(!builtins.contains("betterleaks.generic-password"));
        assert!(!builtins.contains("betterleaks.generic-username"));
        assert!(builtins.contains("betterleaks.specific-token"));

        let custom = import_custom_config(source, "test").unwrap();
        assert!(custom.contains("custom.generic-api-key"));
        assert!(custom.contains("custom.generic-password"));
        assert!(custom.contains("custom.generic-username"));
    }

    #[test]
    fn applies_capability_confidence_and_authority_overrides() {
        let yaml = import_config(
            r#"
[[rules]]
id = "broad-api-key-test"
description = "Broad API key test"
regex = '''key=(?P<secret>[a-z]+)'''
confidence = "high"
"#,
            "test",
            r#"
version: 1
rules:
  broad-api-key-test:
    confidence: low
    authoritative: false
"#,
        )
        .unwrap();

        assert!(yaml.contains("confidence: low"));
        assert!(yaml.contains("authoritative: false"));
    }

    #[test]
    fn applies_capability_tls_mode_override() {
        let yaml = import_config(
            r#"
[[rules]]
id = "mongodb-connection-string-test"
description = "MongoDB connection string test"
regex = '''(?P<secret>mongodb://[^\s]+)'''
"#,
            "test",
            r#"
version: 1
rules:
  mongodb-connection-string-test:
    validation: MongoDB
    tls_mode: lax
"#,
        )
        .unwrap();

        assert!(yaml.contains("tls_mode: lax"), "expected tls_mode in:\n{yaml}");
    }

    #[test]
    fn rejects_unsupported_tls_mode() {
        let error = import_config(
            r#"
[[rules]]
id = "tls-mode-typo-test"
description = "TLS mode typo test"
regex = '''(?P<secret>mongodb://[^\s]+)'''
"#,
            "test",
            r#"
version: 1
rules:
  tls-mode-typo-test:
    validation: MongoDB
    tls_mode: relaxed
"#,
        )
        .unwrap_err();

        assert!(error.to_string().contains("unsupported tls_mode"), "unexpected error: {error}");
    }

    #[test]
    fn rejects_tls_mode_without_a_validator() {
        // `tls_mode` only affects how a validator dials an endpoint, so setting
        // it on a detect-only rule is a mistake worth failing the build over.
        let error = import_config(
            r#"
[[rules]]
id = "tls-mode-no-validator-test"
description = "TLS mode without validator test"
regex = '''key=(?P<secret>[a-z]+)'''
"#,
            "test",
            r#"
version: 1
rules:
  tls-mode-no-validator-test:
    tls_mode: lax
"#,
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("tls_mode on tls-mode-no-validator-test requires a validator"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn keeps_source_prefilter_separate_and_preserves_candidate_keywords() {
        let yaml = import_config(
            r#"
prefilter = '''matchesAny(attributes["path"], ["vendor/"])'''
filter = '''containsAny(finding["secret"], ["global-filter"])'''

[[rules]]
id = "filter-separation"
description = "Filter separation"
regex = '''token_(?P<secret>[a-z]+)'''
keywords = ["token_"]
filter = '''containsAny(finding["secret"], ["rule-filter"])'''
"#,
            "test",
            EMPTY_CAPABILITIES,
        )
        .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let prefilter = yaml_serde::to_string(&snapshot["betterleaks_prefilter"]).unwrap();
        let finding_filter =
            yaml_serde::to_string(&snapshot["rules"][0]["betterleaks_filter"]).unwrap();

        assert!(prefilter.contains("vendor/"));
        assert!(!prefilter.contains("global-filter"));
        assert!(finding_filter.contains("global-filter"));
        assert!(finding_filter.contains("rule-filter"));
        assert!(!finding_filter.contains("vendor/"));
        assert_eq!(snapshot["rules"][0]["keywords"][0], "token_");
    }

    #[test]
    fn rejects_candidate_verification_component_drift() {
        let error = import_config(
            r#"
[[rules]]
id = "composite"
description = "Composite"
regex = 'token_([a-z]+)'
validate = 'true'
"#,
            "test",
            "version: 1\nrules:\n  composite:\n    verify_candidates: [MISSING_SECRET]\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("missing component variable MISSING_SECRET"));
    }

    #[test]
    fn rejects_capability_component_drift() {
        let error = import_config(
            r#"
[[rules]]
id = "composite"
description = "Composite"
regex = '''token_(?P<secret>[a-z]+)'''
validate = '''true'''
"#,
            "test",
            r#"
version: 1
rules:
  composite:
    access_map:
      handler: aws
      inputs:
        secret: components.missing-secret
"#,
        )
        .unwrap_err();

        assert!(error.to_string().contains("references a missing component"));
    }

    #[test]
    fn applies_google_api_key_access_map_handler() {
        let yaml = import_config(
            r#"
[[rules]]
id = "gcp-api-key"
description = "Google API key"
regex = '''(?P<secret>AIza[a-zA-Z0-9_-]{35})'''
validate = '''let r = http.get("https://example.test"); r.status == 200'''
"#,
            "test",
            r#"
version: 1
rules:
  gcp-api-key:
    access_map:
      handler: gcp_api_key
"#,
        )
        .unwrap();

        assert!(yaml.contains("handler: gcp_api_key"));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn validation_override_replaces_unsafe_upstream_expression_and_preserves_source() {
        let yaml = import_config(
            r#"
[[rules]]
id = "provider-token"
description = "Provider token"
regex = '''token_[a-z]+'''
validate = '''http.get("https://unsafe.example")'''
"#,
            "test",
            r#"
version: 1
rules:
  provider-token:
    validation_override: 'http.get("https://safe.example")'
"#,
        )
        .unwrap();

        assert!(yaml.contains("safe.example"));
        assert!(yaml.contains("value: https://safe.example"));
        assert!(!yaml.contains("unsafe.example"));
    }

    #[test]
    fn filter_override_is_combined_with_upstream_filter() {
        let yaml = import_config(
            r#"
[[rules]]
id = "stripe-access-token"
description = "Stripe access token"
regex = '''\b(sk_(?:test|live)_[A-Za-z0-9]{16})\b'''
filter = '''filter.entropy(finding["secret"]) < 3.5'''
"#,
            "test",
            r#"
version: 1
rules:
  stripe-access-token:
    filter_override: 'finding["secret"].startsWith("sk_test_")'
"#,
        )
        .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let filter = yaml_serde::to_string(&snapshot["rules"][0]["betterleaks_filter"]).unwrap();

        assert!(filter.contains("sk_test_"));
        assert!(filter.contains("3.5"));
    }

    #[test]
    fn builtin_private_key_containers_end_before_source_or_the_next_key() {
        let pattern = r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S-]{64,}?KEY(?: BLOCK)?-----";
        let source = format!(
            "[[rules]]\nid = 'private-key'\ndescription = 'Private key'\nregex = '''{pattern}'''\n"
        );
        let yaml = import_config(
            &source,
            "test",
            r#"
version: 1
rules:
  private-key:
    filter_override: 'malformedPrivateKey(finding["secret"])'
"#,
        )
        .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let imported = snapshot["rules"][0]["pattern"].as_str().unwrap();
        let re = regex::bytes::Regex::new(imported).unwrap();
        let fake = "-----BEGIN RSA PRIVATE KEY-----\nfoo\nbar\nfoobar\nbarfoo\n-----END RSA PRIVATE KEY-----";
        let key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n-----END PRIVATE KEY-----";
        let input = format!(
            "{fake}\nmultiline_list =\n  first\n  second\nassert.Equal(t, \"{fake}\")\n{key}"
        );
        let matched: Vec<_> = re.find_iter(input.as_bytes()).collect();
        assert_eq!(matched.len(), 3);
        assert_eq!(matched[0].as_bytes(), fake.as_bytes());
        assert_eq!(matched[1].as_bytes(), fake.as_bytes());
        assert_eq!(matched[2].as_bytes(), key.as_bytes());
        assert_eq!(matched[2].start(), input.find(key).unwrap());
        for body in ["", "foo"] {
            let short = format!("-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----");
            assert_eq!(re.find(short.as_bytes()).unwrap().as_bytes(), short.as_bytes());
        }
        let legacy = import_custom_config(&source, "legacy.toml").unwrap();
        let legacy: yaml_serde::Value = yaml_serde::from_str(&legacy).unwrap();
        assert_eq!(legacy["rules"][0]["pattern"].as_str().unwrap(), pattern);
        let unfiltered = import_config(&source, "test", "version: 1\nrules: {}\n").unwrap();
        let unfiltered: yaml_serde::Value = yaml_serde::from_str(&unfiltered).unwrap();
        assert_eq!(unfiltered["rules"][0]["pattern"].as_str().unwrap(), pattern);
        let unknown = pattern.replace("{64,}", "{65,}");
        assert_eq!(bounded_private_key_pattern(&unknown), unknown);
    }

    #[test]
    fn upstash_developer_regex_is_imported_verbatim_without_vectorscan_rewrite() {
        let pattern = r#"(?i)(?:upstash[_. -](?:developer[_. -])?api[_. -](?:key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((?:[a-z0-9_+%.-]+@[a-z0-9-]+(?:[.][a-z0-9-]+)+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|(?:[a-z0-9+/]{4}){14,100}(?:[a-z0-9+/]{2}==|[a-z0-9+/]{3}=)?))(?:\\?['"\x60]|[\s;)]|\\[nr]|$)|(?i:\bhttps://api\.upstash\.com(?:[/\s'"\x60?#]|$)[\s\S]{0,300}?\b(?:([a-z0-9_+%.-]+@[a-z0-9-]+(?:[.][a-z0-9-]+)+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})|basic[ \t]+((?:[a-z0-9+/]{4}){14,100}(?:[a-z0-9+/]{2}==|[a-z0-9+/]{3}=)?))(?:[\s'"\x60,;)}\]]|$))|(?i:\b(?:([a-z0-9_+%.-]+@[a-z0-9-]+(?:[.][a-z0-9-]+)+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})|basic[ \t]+((?:[a-z0-9+/]{4}){14,100}(?:[a-z0-9+/]{2}==|[a-z0-9+/]{3}=)?))(?:[\s'"\x60,;)}\]]|$)[\s\S]{0,300}?\bhttps://api\.upstash\.com(?:[/\s'"\x60?#]|$))"#;
        let source = format!(
            "[[rules]]\nid = 'upstash-developer-api-key.1'\ndescription = 'Upstash'\nregex = '''{pattern}'''\n"
        );
        let imported = import_config(&source, "test", "version: 1\nrules: {}\n").unwrap();
        let imported: yaml_serde::Value = yaml_serde::from_str(&imported).unwrap();
        assert_eq!(imported["rules"][0]["pattern"].as_str().unwrap(), pattern);
        let re = regex::bytes::Regex::new(pattern).unwrap();
        assert!(re.is_match(
            b"upstash_developer_api_key=user@example.com:86bf47e2-8a6c-4538-b50a-5839deeda727"
        ));
    }

    #[test]
    fn private_key_structure_filter_is_explicit_and_preserves_legacy_rules() {
        let source = r#"
[[rules]]
id = "private-key"
description = "Private key"
regex = '''-----BEGIN PRIVATE KEY-----[\s\S]+-----END PRIVATE KEY-----'''
filter = '''finding.secret == "upstream placeholder"'''
"#;
        let yaml = import_config(
            source,
            "test",
            r#"
version: 1
rules:
  private-key:
    filter_override: 'malformedPrivateKey(finding["secret"])'
"#,
        )
        .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let filter = yaml_serde::to_string(&snapshot["rules"][0]["betterleaks_filter"]).unwrap();
        assert!(filter.contains("malformedPrivateKey"));
        assert!(filter.contains("upstream placeholder"));
        let legacy = import_custom_config(source, "legacy.toml").unwrap();
        assert!(!legacy.contains("malformedPrivateKey"));
        assert!(legacy.contains("upstream placeholder"));
    }

    #[test]
    fn imports_typed_validation_overrides() {
        let yaml = import_config(
            r#"
[[rules]]
id = "private-key"
description = "Private key"
regex = '''(-----BEGIN PRIVATE KEY-----)'''

[[rules]]
id = "mongodb-connection-string"
description = "MongoDB URI"
regex = '''(mongodb://[^[:space:]]+)'''

[[rules]]
id = "jwt"
description = "JWT"
regex = '''(ey[a-z]+)'''

[[rules]]
id = "generic-credential-uri"
description = "Credential URI"
regex = '''(?P<uri>(?P<scheme>postgresql)://user:(?P<password>[^@]+)@host)'''
secretGroup = 3

[[rules]]
id = "polymarket-private-key"
description = "Polymarket private key"
regex = '''(0x[a-fA-F0-9]{64})'''
"#,
            "test",
            r#"
version: 1
rules:
  private-key:
    validation: Assumed
  mongodb-connection-string:
    validation: MongoDB
  jwt:
    validation: JWT
  generic-credential-uri:
    validation: CredentialUri
  polymarket-private-key:
    validation:
      type: Ethereum
      content: private_key
"#,
        )
        .unwrap();

        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let validations: BTreeMap<_, _> = snapshot["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|rule| {
                (rule["id"].as_str().unwrap(), yaml_serde::to_string(&rule["validation"]).unwrap())
            })
            .collect();

        assert!(validations["betterleaks.private-key"].contains("type: Assumed"));
        assert!(validations["betterleaks.mongodb-connection-string"].contains("type: MongoDB"));
        assert!(validations["betterleaks.jwt"].contains("type: JWT"));
        assert!(validations["betterleaks.generic-credential-uri"].contains("type: CredentialUri"));
        assert!(validations["betterleaks.polymarket-private-key"].contains("type: Ethereum"));
        assert!(validations["betterleaks.polymarket-private-key"].contains("private_key"));
    }

    #[test]
    fn component_within_overrides_tighten_and_validate_windows() {
        let toml = r#"
[[rules]]
id = "primary"
regex = 'secret_[a-z]{8}'
components = [{ id = "tenant-url" }]

[[rules]]
id = "tenant-url"
regex = 'https://[a-z]+\.example\.com'
"#;
        let yaml = import_config(
            toml,
            "test",
            r#"
version: 1
rules:
  primary:
    component_within_overrides:
      tenant-url: 15L
"#,
        )
        .unwrap();
        let snapshot: yaml_serde::Value = yaml_serde::from_str(&yaml).unwrap();
        let primary = &snapshot["rules"][0];
        assert_eq!(primary["depends_on_rule"][0]["within"], "15L");

        let unknown = import_config(
            toml,
            "test",
            "version: 1\nrules:\n  primary:\n    component_within_overrides:\n      missing: 15L\n",
        )
        .unwrap_err();
        assert!(format!("{unknown:#}").contains("missing component"));

        let invalid = import_config(
            toml,
            "test",
            "version: 1\nrules:\n  primary:\n    component_within_overrides:\n      tenant-url: bogus\n",
        )
        .unwrap_err();
        assert!(format!("{invalid:#}").contains("invalid component within"));
    }

    #[test]
    fn rejects_deeply_nested_expressions_without_stack_overflow() {
        let parens = format!("{}true{}", "(".repeat(400), ")".repeat(400));
        let unary = format!("{}true", "!".repeat(400));
        let arrays = format!("{}1{}", "[".repeat(400), "]".repeat(400));
        let lets = format!("{}x", "let x = 1; ".repeat(300));
        let binaries = format!("true{}", " || true".repeat(300));
        let members = format!("a{}", ".b".repeat(300));
        let pipes = format!("a{}", " | lower()".repeat(300));
        let indices = format!("a{}", "[0]".repeat(300));
        let comparisons = format!("1{}", " < 1".repeat(300));
        for expr in [parens, unary, arrays, lets, binaries, members, pipes, indices, comparisons] {
            let err = parse_expression(&expr).unwrap_err();
            assert!(
                err.to_string().contains("maximum nesting depth"),
                "unexpected error for nested expr: {err}"
            );
            let err = parse_upstream_expression(&expr).unwrap_err();
            assert!(
                err.to_string().contains("maximum nesting depth"),
                "unexpected upstream error for nested expr: {err}"
            );
        }
    }
}

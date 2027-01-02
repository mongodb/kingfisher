//! This module defines rule syntax and evaluation types for secret detection.
//!
//! It provides structures and methods to represent validation configurations,
//! HTTP requests for validation, rule syntax (with support for comment stripping),
//! and associated metadata such as confidence and fingerprints.

use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fmt,
    hash::Hash,
    path::Path,
    str::FromStr,
    sync::{LazyLock, OnceLock},
};

use anyhow::{Context, Result, anyhow};
use log::{debug, warn};
use regex::Regex;
#[cfg(feature = "schemars")]
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::xxh3_64;

use crate::liquid::{self, ParserBuilder, model::Value, object};
use crate::liquid_filters;

/// Shared non-generic JSON `Value` decoders used by all rule schema types so
/// serde deserializers are never monomorphized per rule struct or enum.
pub(crate) mod jv {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Map, Value};

    pub(crate) type Obj = Map<String, Value>;

    #[inline(never)]
    pub(crate) fn expect_obj(value: Value, ctx: &str) -> Result<Obj, String> {
        match value {
            Value::Object(obj) => Ok(obj),
            _ => Err(format!("expected mapping for {ctx}")),
        }
    }

    #[inline(never)]
    pub(crate) fn deny_unknown(obj: &Obj, ctx: &str) -> Result<(), String> {
        if let Some((key, _)) = obj.iter().next() {
            return Err(format!("unknown field `{key}` in {ctx}"));
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn expect_str(value: Value, field: &str) -> Result<String, String> {
        match value {
            Value::String(s) => Ok(s),
            _ => Err(format!("expected string for `{field}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn req_str(obj: &mut Obj, key: &str) -> Result<String, String> {
        match obj.remove(key) {
            Some(Value::String(s)) => Ok(s),
            Some(_) => Err(format!("expected string for `{key}`")),
            None => Err(format!("missing field `{key}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn opt_str(obj: &mut Obj, key: &str) -> Result<Option<String>, String> {
        match obj.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(format!("expected string for `{key}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn opt_bool(obj: &mut Obj, key: &str, default: bool) -> Result<bool, String> {
        match obj.remove(key) {
            None => Ok(default),
            Some(Value::Bool(b)) => Ok(b),
            Some(_) => Err(format!("expected boolean for `{key}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn req_bool(obj: &mut Obj, key: &str) -> Result<bool, String> {
        match obj.remove(key) {
            Some(Value::Bool(b)) => Ok(b),
            Some(_) => Err(format!("expected boolean for `{key}`")),
            None => Err(format!("missing field `{key}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn opt_usize(obj: &mut Obj, key: &str) -> Result<Option<usize>, String> {
        match obj.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .map(Some)
                .ok_or_else(|| format!("invalid integer for `{key}`")),
            Some(_) => Err(format!("expected integer for `{key}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn opt_i64(obj: &mut Obj, key: &str, default: i64) -> Result<i64, String> {
        match obj.remove(key) {
            None => Ok(default),
            Some(Value::Number(n)) => {
                n.as_i64().ok_or_else(|| format!("invalid integer for `{key}`"))
            }
            Some(_) => Err(format!("expected integer for `{key}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn opt_f32(obj: &mut Obj, key: &str, default: f32) -> Result<f32, String> {
        match obj.remove(key) {
            None => Ok(default),
            Some(Value::Number(n)) => n
                .as_f64()
                .filter(|f| f.is_finite())
                .map(|f| f as f32)
                .ok_or_else(|| format!("invalid number for `{key}`")),
            Some(_) => Err(format!("expected number for `{key}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn req_f32(obj: &mut Obj, key: &str) -> Result<f32, String> {
        match obj.remove(key) {
            Some(Value::Number(n)) => n
                .as_f64()
                .filter(|f| f.is_finite())
                .map(|f| f as f32)
                .ok_or_else(|| format!("invalid number for `{key}`")),
            Some(_) => Err(format!("expected number for `{key}`")),
            None => Err(format!("missing field `{key}`")),
        }
    }

    #[inline(never)]
    pub(crate) fn expect_vec_str(value: Value, key: &str) -> Result<Vec<String>, String> {
        let Value::Array(arr) = value else {
            return Err(format!("expected array of strings for `{key}`"));
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(expect_str(item, key)?);
        }
        Ok(out)
    }

    #[inline(never)]
    pub(crate) fn opt_vec_str(obj: &mut Obj, key: &str) -> Result<Vec<String>, String> {
        match obj.remove(key) {
            None => Ok(Vec::new()),
            Some(v) => expect_vec_str(v, key),
        }
    }

    #[inline(never)]
    pub(crate) fn opt_option_vec_str(
        obj: &mut Obj,
        key: &str,
    ) -> Result<Option<Vec<String>>, String> {
        match obj.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => expect_vec_str(v, key).map(Some),
        }
    }

    #[inline(never)]
    pub(crate) fn opt_set_str(obj: &mut Obj, key: &str) -> Result<BTreeSet<String>, String> {
        let items = opt_vec_str(obj, key)?;
        let mut out = BTreeSet::new();
        for item in items {
            out.insert(item);
        }
        Ok(out)
    }

    #[inline(never)]
    pub(crate) fn opt_str_map(
        obj: &mut Obj,
        key: &str,
    ) -> Result<BTreeMap<String, String>, String> {
        match obj.remove(key) {
            None => Ok(BTreeMap::new()),
            Some(Value::Object(map)) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k, expect_str(v, key)?);
                }
                Ok(out)
            }
            Some(_) => Err(format!("expected mapping for `{key}`")),
        }
    }

    pub(crate) fn opt_pairs<T>(
        obj: &mut Obj,
        key: &str,
        f: fn(Value) -> Result<T, String>,
    ) -> Result<Vec<(String, T)>, String> {
        match obj.remove(key) {
            None => Ok(Vec::new()),
            Some(Value::Object(map)) => {
                let mut out = Vec::with_capacity(map.len());
                for (k, v) in map {
                    out.push((k, f(v)?));
                }
                Ok(out)
            }
            Some(_) => Err(format!("expected mapping for `{key}`")),
        }
    }

    pub(crate) fn opt_map<T>(
        obj: &mut Obj,
        key: &str,
        f: fn(Value) -> Result<T, String>,
    ) -> Result<BTreeMap<String, T>, String> {
        match obj.remove(key) {
            None => Ok(BTreeMap::new()),
            Some(Value::Object(map)) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k, f(v)?);
                }
                Ok(out)
            }
            Some(_) => Err(format!("expected mapping for `{key}`")),
        }
    }

    pub(crate) fn opt_option_map<T>(
        obj: &mut Obj,
        key: &str,
        f: fn(Value) -> Result<T, String>,
    ) -> Result<Option<BTreeMap<String, T>>, String> {
        match obj.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Object(map)) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k, f(v)?);
                }
                Ok(Some(out))
            }
            Some(_) => Err(format!("expected mapping for `{key}`")),
        }
    }

    pub(crate) fn opt_field<T>(
        obj: &mut Obj,
        key: &str,
        f: fn(Value) -> Result<T, String>,
    ) -> Result<Option<T>, String> {
        match obj.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => f(v).map(Some),
        }
    }

    pub(crate) fn req_field<T>(
        obj: &mut Obj,
        key: &str,
        f: fn(Value) -> Result<T, String>,
    ) -> Result<T, String> {
        match obj.remove(key) {
            Some(v) => f(v),
            None => Err(format!("missing field `{key}`")),
        }
    }

    pub(crate) fn req_vec<T>(
        obj: &mut Obj,
        key: &str,
        f: fn(Value) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        let Some(v) = obj.remove(key) else {
            return Err(format!("missing field `{key}`"));
        };
        let Value::Array(arr) = v else {
            return Err(format!("expected array for `{key}`"));
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(f(item)?);
        }
        Ok(out)
    }

    pub(crate) fn opt_vec<T>(
        obj: &mut Obj,
        key: &str,
        f: fn(Value) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        match obj.remove(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(f(item)?);
                }
                Ok(out)
            }
            Some(_) => Err(format!("expected array for `{key}`")),
        }
    }

    pub(crate) fn opt_option_vec<T>(
        obj: &mut Obj,
        key: &str,
        f: fn(Value) -> Result<T, String>,
    ) -> Result<Option<Vec<T>>, String> {
        match obj.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(f(item)?);
                }
                Ok(Some(out))
            }
            Some(_) => Err(format!("expected array for `{key}`")),
        }
    }
}

macro_rules! impl_deserialize_from_json_value {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl<'de> Deserialize<'de> for $ty {
                fn deserialize<D: serde::Deserializer<'de>>(
                    deserializer: D,
                ) -> std::result::Result<Self, D::Error> {
                    Self::from_json_value(serde_json::Value::deserialize(deserializer)?)
                        .map_err(serde::de::Error::custom)
                }
            }
        )+
    };
}

/// TLS certificate validation mode for secret validation requests.
///
/// Controls how TLS certificates are validated when connecting to endpoints
/// during credential validation (e.g., database connections, API calls).
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy, Default)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Full WebPKI certificate validation: trusted CA chain, hostname match, not expired.
    /// This is the default and most secure mode.
    #[default]
    Strict,

    /// Permit certificate-verification bypass when both the global policy and
    /// the rule opt into lax mode. Validators configure their own transports;
    /// hostname and expiry checks are not guaranteed in this mode.
    Lax,

    /// Disable all TLS certificate validation. Use with extreme caution.
    Off,
}

impl TlsMode {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        match jv::expect_str(value, "tls_mode")?.as_str() {
            "strict" => Ok(Self::Strict),
            "lax" => Ok(Self::Lax),
            "off" => Ok(Self::Off),
            other => Err(format!("unknown TlsMode `{other}`")),
        }
    }
}

/// Represents various types of validation that a rule can perform.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
#[serde(tag = "type", content = "content")]
pub enum Validation {
    /// Mark a high-signal match as not attempted without performing network validation.
    Assumed,
    AWS,
    AzureStorage,
    Coinbase,
    GCP,
    MongoDB,
    MySQL,
    Postgres,
    Jdbc,
    /// Dispatch a captured credential URI to an HTTPS Basic Auth or database validator.
    ///
    /// Scan rules can provide a named `URI` capture; otherwise `TOKEN` is used. Keeping `TOKEN`
    /// separate lets broad URI detectors report only the embedded password while validation uses
    /// the complete connection string.
    CredentialUri,
    JWT,
    /// Deterministic, network-free Ethereum key-material validation.
    Ethereum(EthereumValidation),
    Raw(String),
    /// A pre-parsed Betterleaks validation expression. The Expr parser is used only by the
    /// snapshot generator; production builds evaluate this portable AST directly.
    Betterleaks(BetterleaksValidation),
    Http(HttpValidation),
    Grpc(GrpcValidation),
}

impl Validation {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "Validation")?;
        let tag = jv::req_str(&mut obj, "type")?;
        let content = obj.remove("content");
        match tag.as_str() {
            "Assumed" | "AWS" | "AzureStorage" | "Coinbase" | "GCP" | "MongoDB" | "MySQL"
            | "Postgres" | "Jdbc" | "CredentialUri" | "JWT" => {
                if let Some(c) = content
                    && !c.is_null()
                {
                    return Err(format!("validation variant `{tag}` does not take content"));
                }
                Ok(match tag.as_str() {
                    "Assumed" => Self::Assumed,
                    "AWS" => Self::AWS,
                    "AzureStorage" => Self::AzureStorage,
                    "Coinbase" => Self::Coinbase,
                    "GCP" => Self::GCP,
                    "MongoDB" => Self::MongoDB,
                    "MySQL" => Self::MySQL,
                    "Postgres" => Self::Postgres,
                    "Jdbc" => Self::Jdbc,
                    "CredentialUri" => Self::CredentialUri,
                    "JWT" => Self::JWT,
                    _ => unreachable!(),
                })
            }
            "Ethereum" => {
                let c = content.ok_or_else(|| "missing field `content`".to_string())?;
                Ok(Self::Ethereum(EthereumValidation::from_json_value(c)?))
            }
            "Raw" => {
                let c = content.ok_or_else(|| "missing field `content`".to_string())?;
                Ok(Self::Raw(jv::expect_str(c, "content")?))
            }
            "Betterleaks" => {
                let c = content.ok_or_else(|| "missing field `content`".to_string())?;
                Ok(Self::Betterleaks(BetterleaksValidation::from_json_value(c)?))
            }
            "Http" => {
                let c = content.ok_or_else(|| "missing field `content`".to_string())?;
                Ok(Self::Http(HttpValidation::from_json_value(c)?))
            }
            "Grpc" => {
                let c = content.ok_or_else(|| "missing field `content`".to_string())?;
                Ok(Self::Grpc(GrpcValidation::from_json_value(c)?))
            }
            other => Err(format!("unknown Validation variant `{other}`")),
        }
    }

    /// Return an inspection copy with literal OAuth2 operator credentials redacted.
    ///
    /// Environment variable names, client IDs and other validation metadata are
    /// preserved. This does not resolve environment variables or mutate the
    /// executable configuration; ordinary `Serialize` remains lossless.
    pub fn redacted_for_inspection(&self) -> Self {
        let mut inspected = self.clone();
        if let Self::Http(http) = &mut inspected {
            redact_http_auth(http);
        }
        inspected
    }
}

fn redact_http_auth(http: &mut HttpValidation) {
    if let Some(auth) = &mut http.auth {
        let credentials = &mut auth.oauth2.ropc;
        for value in
            [&mut credentials.username, &mut credentials.password, &mut credentials.client_secret]
                .into_iter()
                .flatten()
        {
            *value = "[REDACTED]".into();
        }
    }
}

pub use crate::betterleaks::BetterleaksExprSemantics;

/// A Betterleaks validation expression parsed at snapshot-generation time.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct BetterleaksValidation {
    /// Original Betterleaks expression retained for development-time inspection.
    #[cfg(debug_assertions)]
    pub source: String,
    pub expression: BetterleaksExpr,
    /// Explicit opt-in to the upstream provider expression dialect.
    #[serde(skip_serializing_if = "BetterleaksExprSemantics::is_legacy")]
    pub expr_semantics: BetterleaksExprSemantics,
    /// Optional Betterleaks analysis program, evaluated only by explicit access mapping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analyze: Option<BetterleaksExpr>,
    /// Betterleaks component rule ID to the Kingfisher dependency variable populated at runtime.
    #[serde(default)]
    pub components: BTreeMap<String, String>,
    /// Kingfisher-only operational capabilities joined to this Betterleaks detector at build time.
    #[serde(default)]
    pub capabilities: BetterleaksCapabilities,
}

/// Operational metadata that is intentionally kept separate from Betterleaks detection rules.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default)]
pub struct BetterleaksCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_map: Option<BetterleaksAccessMap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_bindings: Option<BetterleaksRevocationBindings>,
}

impl BetterleaksCapabilities {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "BetterleaksCapabilities")?;
        Ok(Self {
            access_map: jv::opt_field(
                &mut obj,
                "access_map",
                BetterleaksAccessMap::from_json_value,
            )?,
            revocation_bindings: jv::opt_field(
                &mut obj,
                "revocation_bindings",
                BetterleaksRevocationBindings::from_json_value,
            )?,
        })
    }
}

/// Access-map collector selected for a Betterleaks detector.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct BetterleaksAccessMap {
    pub handler: BetterleaksAccessMapHandler,
    /// Handler input name to `finding.secret` or `components.<betterleaks-rule-id>`.
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    /// Permit access mapping for a reachable 2xx validation response even if it was inconclusive.
    #[serde(default)]
    pub reachable_2xx: bool,
}

impl BetterleaksAccessMap {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "BetterleaksAccessMap")?;
        Ok(Self {
            handler: jv::req_field(
                &mut obj,
                "handler",
                BetterleaksAccessMapHandler::from_json_value,
            )?,
            inputs: jv::opt_str_map(&mut obj, "inputs")?,
            reachable_2xx: jv::opt_bool(&mut obj, "reachable_2xx", false)?,
        })
    }
}

#[non_exhaustive]
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum BetterleaksAccessMapHandler {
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

impl BetterleaksAccessMapHandler {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        match jv::expect_str(value, "handler")?.as_str() {
            "aws" => Ok(Self::Aws),
            "gcp" => Ok(Self::Gcp),
            "gcp_api_key" => Ok(Self::GcpApiKey),
            "azure_client_secret" => Ok(Self::AzureClientSecret),
            "azure_storage" => Ok(Self::AzureStorage),
            "algolia" => Ok(Self::Algolia),
            "alibaba" => Ok(Self::Alibaba),
            "artifactory" => Ok(Self::Artifactory),
            "salesforce" => Ok(Self::Salesforce),
            "airtable" => Ok(Self::Airtable),
            "anthropic" => Ok(Self::Anthropic),
            "auth0" => Ok(Self::Auth0),
            "buildkite" => Ok(Self::Buildkite),
            "circleci" => Ok(Self::Circleci),
            "digitalocean" => Ok(Self::Digitalocean),
            "fastly" => Ok(Self::Fastly),
            "github" => Ok(Self::Github),
            "gitlab" => Ok(Self::Gitlab),
            "harness" => Ok(Self::Harness),
            "huggingface" => Ok(Self::Huggingface),
            "ibm_cloud" => Ok(Self::IbmCloud),
            "monday" => Ok(Self::Monday),
            "openai" => Ok(Self::Openai),
            "paypal" => Ok(Self::Paypal),
            "pinecone" => Ok(Self::Pinecone),
            "sendgrid" => Ok(Self::Sendgrid),
            "sendinblue" => Ok(Self::Sendinblue),
            "stripe" => Ok(Self::Stripe),
            "terraform" => Ok(Self::Terraform),
            "weights_and_biases" => Ok(Self::WeightsAndBiases),
            other => Err(format!("unknown BetterleaksAccessMapHandler `{other}`")),
        }
    }
}

/// Native access-map handler name for Veles rules that do not carry a
/// `BetterleaksAccessMap` capability block.
///
/// Includes retired Veles IDs so custom or legacy Veles rule packs loaded via
/// `--rules-path` keep their native access-map routing.
pub fn veles_access_map_handler(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        "veles.secrets/circleciproject" => Some("circleci"),
        "veles.secrets/slackappconfigrefreshtoken"
        | "veles.secrets/slackappleveltoken"
        | "veles.secrets/slackappconfigaccesstoken" => Some("slack"),
        "veles.secrets/digitaloceanapikey" => Some("digitalocean"),
        "veles.secrets/sendgrid" => Some("sendgrid"),
        _ => None,
    }
}

/// Remaps a Betterleaks finding and its components into an existing revocation action.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct BetterleaksRevocationBindings {
    /// Value passed as the positional secret to `kingfisher revoke`.
    #[serde(default = "default_finding_secret_source")]
    pub secret: String,
    /// Revocation template variable to a Betterleaks finding/component source.
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
}

impl BetterleaksRevocationBindings {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "BetterleaksRevocationBindings")?;
        let secret = match obj.remove("secret") {
            None => default_finding_secret_source(),
            Some(v) => jv::expect_str(v, "secret")?,
        };
        Ok(Self { secret, variables: jv::opt_str_map(&mut obj, "variables")? })
    }
}

fn default_finding_secret_source() -> String {
    "finding.secret".to_string()
}

/// Portable subset of expr-lang's AST used by Betterleaks validation rules.
///
/// Keeping the parsed representation in the generated rule snapshot means neither Go nor the
/// expr parser is present in a production Kingfisher build.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BetterleaksExpr {
    Nil,
    Identifier {
        value: String,
    },
    Integer {
        value: i64,
    },
    Float {
        /// Decimal spelling retained from the source to keep this type Eq/Ord/Hash.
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

impl BetterleaksExpr {
    /// Collect literal variable names from `env.get("NAME")` calls in this AST.
    ///
    /// Names retain their spelling and are sorted and deduplicated. This does not read
    /// the environment, evaluate branches, or determine whether an input is mandatory.
    /// Dynamic arguments and `env.getOrDefault` names are not included.
    pub fn env_input_vars(&self) -> BTreeSet<String> {
        let mut vars = BTreeSet::new();
        let mut nodes = vec![self];
        while let Some(node) = nodes.pop() {
            match node {
                Self::Call { callee, arguments } => {
                    if let Self::Member { node, property, .. } = callee.as_ref()
                        && matches!(node.as_ref(), Self::Identifier { value } if value == "env")
                        && matches!(property.as_ref(), Self::String { value } if value == "get")
                        && let [Self::String { value }] = arguments.as_slice()
                    {
                        vars.insert(value.clone());
                    }
                    nodes.push(callee);
                    nodes.extend(arguments);
                }
                Self::Unary { node, .. } | Self::Chain { node } | Self::Predicate { node } => {
                    nodes.push(node);
                }
                Self::Binary { left, right, .. } => {
                    nodes.extend([left.as_ref(), right.as_ref()]);
                }
                Self::Member { node, property, .. } => {
                    nodes.extend([node.as_ref(), property.as_ref()]);
                }
                Self::Slice { node, from, to } => {
                    nodes.extend([node.as_ref(), from.as_ref(), to.as_ref()]);
                }
                Self::Builtin { arguments, .. } => nodes.extend(arguments),
                Self::Conditional { cond, exp1, exp2 } => {
                    nodes.extend([cond.as_ref(), exp1.as_ref(), exp2.as_ref()]);
                }
                Self::VariableDeclarator { value, expr, .. } => {
                    nodes.extend([value.as_ref(), expr.as_ref()]);
                }
                Self::Sequence { nodes: children }
                | Self::Array { nodes: children }
                | Self::Map { pairs: children } => nodes.extend(children),
                Self::Pair { key, value } => {
                    nodes.extend([key.as_ref(), value.as_ref()]);
                }
                Self::Nil
                | Self::Identifier { .. }
                | Self::Integer { .. }
                | Self::Float { .. }
                | Self::Bool { .. }
                | Self::String { .. }
                | Self::Pointer { .. } => {}
            }
        }
        vars
    }

    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "BetterleaksExpr")?;
        let take_expr = |obj: &mut jv::Obj, key: &str| {
            obj.remove(key)
                .ok_or_else(|| format!("missing field `{key}` in BetterleaksExpr"))
                .and_then(|v| Self::from_json_value(v).map(Box::new))
        };
        let take_vec = |obj: &mut jv::Obj, key: &str| match obj.remove(key) {
            None | Some(serde_json::Value::Null) => Ok(Vec::new()),
            Some(serde_json::Value::Array(arr)) => {
                arr.into_iter().map(Self::from_json_value).collect()
            }
            _ => Err(format!("invalid array field `{key}` in BetterleaksExpr")),
        };
        let kind = jv::req_str(&mut obj, "kind")?;
        match kind.as_str() {
            "nil" => Ok(Self::Nil),
            "identifier" => Ok(Self::Identifier { value: jv::req_str(&mut obj, "value")? }),
            "integer" => match obj.remove("value") {
                Some(serde_json::Value::Number(n)) => n
                    .as_i64()
                    .map(|value| Self::Integer { value })
                    .ok_or_else(|| "invalid integer value in BetterleaksExpr".to_string()),
                _ => Err("missing integer value in BetterleaksExpr".to_string()),
            },
            "float" => Ok(Self::Float { value: jv::req_str(&mut obj, "value")? }),
            "bool" => Ok(Self::Bool { value: jv::req_bool(&mut obj, "value")? }),
            "string" => Ok(Self::String { value: jv::req_str(&mut obj, "value")? }),
            "unary" => Ok(Self::Unary {
                operator: jv::req_str(&mut obj, "operator")?,
                node: take_expr(&mut obj, "node")?,
            }),
            "binary" => Ok(Self::Binary {
                operator: jv::req_str(&mut obj, "operator")?,
                left: take_expr(&mut obj, "left")?,
                right: take_expr(&mut obj, "right")?,
            }),
            "chain" => Ok(Self::Chain { node: take_expr(&mut obj, "node")? }),
            "member" => Ok(Self::Member {
                node: take_expr(&mut obj, "node")?,
                property: take_expr(&mut obj, "property")?,
                optional: jv::opt_bool(&mut obj, "optional", false)?,
                method: jv::opt_bool(&mut obj, "method", false)?,
            }),
            "slice" => Ok(Self::Slice {
                node: take_expr(&mut obj, "node")?,
                from: take_expr(&mut obj, "from")?,
                to: take_expr(&mut obj, "to")?,
            }),
            "call" => Ok(Self::Call {
                callee: take_expr(&mut obj, "callee")?,
                arguments: take_vec(&mut obj, "arguments")?,
            }),
            "builtin" => Ok(Self::Builtin {
                name: jv::req_str(&mut obj, "name")?,
                arguments: take_vec(&mut obj, "arguments")?,
            }),
            "conditional" => Ok(Self::Conditional {
                cond: take_expr(&mut obj, "cond")?,
                exp1: take_expr(&mut obj, "exp1")?,
                exp2: take_expr(&mut obj, "exp2")?,
            }),
            "variable_declarator" => Ok(Self::VariableDeclarator {
                name: jv::req_str(&mut obj, "name")?,
                value: take_expr(&mut obj, "value")?,
                expr: take_expr(&mut obj, "expr")?,
            }),
            "sequence" => Ok(Self::Sequence { nodes: take_vec(&mut obj, "nodes")? }),
            "array" => Ok(Self::Array { nodes: take_vec(&mut obj, "nodes")? }),
            "map" => Ok(Self::Map { pairs: take_vec(&mut obj, "pairs")? }),
            "pair" => Ok(Self::Pair {
                key: take_expr(&mut obj, "key")?,
                value: take_expr(&mut obj, "value")?,
            }),
            "predicate" => Ok(Self::Predicate { node: take_expr(&mut obj, "node")? }),
            "pointer" => Ok(Self::Pointer { name: jv::req_str(&mut obj, "name")? }),
            other => Err(format!("unknown BetterleaksExpr kind `{other}`")),
        }
    }
}

/// Ethereum key material that can be validated and mapped to a public address locally.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum EthereumValidation {
    PrivateKey,
    PublicKey,
    Mnemonic,
}

impl EthereumValidation {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        match jv::expect_str(value, "EthereumValidation")?.as_str() {
            "private_key" => Ok(Self::PrivateKey),
            "public_key" => Ok(Self::PublicKey),
            "mnemonic" => Ok(Self::Mnemonic),
            other => Err(format!("unknown EthereumValidation `{other}`")),
        }
    }
}

/// Represents revocation actions that a rule can perform.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
#[serde(tag = "type", content = "content")]
pub enum Revocation {
    AWS,
    GCP,
    /// Explicit Betterleaks revocation program; never evaluated by scanning or validation.
    Betterleaks(BetterleaksValidation),
    Http(HttpValidation),
    /// Multi-step HTTP revocation (up to 2 steps).
    /// Some services require looking up an ID before deletion.
    HttpMultiStep(HttpMultiStepRevocation),
}

impl Revocation {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "Revocation")?;
        let tag = jv::req_str(&mut obj, "type")?;
        let content = obj.remove("content");
        match tag.as_str() {
            "AWS" | "GCP" => {
                if let Some(c) = content
                    && !c.is_null()
                {
                    return Err(format!("revocation variant `{tag}` does not take content"));
                }
                Ok(if tag == "AWS" { Self::AWS } else { Self::GCP })
            }
            "Betterleaks" => {
                let c = content.ok_or_else(|| "missing field `content`".to_string())?;
                let parsed = BetterleaksValidation::from_json_value(c)?;
                if !parsed.expr_semantics.is_legacy() {
                    return Err("expr_semantics applies to validation and analysis".to_string());
                }
                Ok(Self::Betterleaks(parsed))
            }
            "Http" => {
                let c = content.ok_or_else(|| "missing field `content`".to_string())?;
                let mut payload = jv::expect_obj(c, "Http revocation")?;
                // Check auth before parsing credentials so malformed auth still produces a
                // credential-free error.
                if let Some(auth) = payload.remove("auth")
                    && !auth.is_null()
                {
                    return Err("OAuth2 auth is supported for validation only".to_string());
                }
                Ok(Self::Http(HttpValidation {
                    request: jv::req_field(&mut payload, "request", HttpRequest::from_json_value)?,
                    multipart: jv::opt_field(
                        &mut payload,
                        "multipart",
                        MultipartConfig::from_json_value,
                    )?,
                    auth: None,
                }))
            }
            "HttpMultiStep" => {
                let c = content.ok_or_else(|| "missing field `content`".to_string())?;
                Ok(Self::HttpMultiStep(HttpMultiStepRevocation::from_json_value(c)?))
            }
            other => Err(format!("unknown Revocation variant `{other}`")),
        }
    }

    /// Redact literal OAuth2 credentials even in programmatically built actions.
    /// Loading rule files rejects revocation auth; inspection must also be safe
    /// for Rust callers that construct `Revocation::Http` directly.
    pub fn redacted_for_inspection(&self) -> Self {
        let mut inspected = self.clone();
        if let Self::Http(http) = &mut inspected {
            redact_http_auth(http);
        }
        inspected
    }
}

fn expr_semantics_from_json(
    value: serde_json::Value,
) -> std::result::Result<BetterleaksExprSemantics, String> {
    match jv::expect_str(value, "expr_semantics")?.as_str() {
        "legacy" => Ok(BetterleaksExprSemantics::Legacy),
        "betterleaks" => Ok(BetterleaksExprSemantics::Betterleaks),
        other => Err(format!("unknown expr_semantics `{other}`")),
    }
}

impl BetterleaksValidation {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "BetterleaksValidation")?;
        let expr_semantics = match obj.remove("expr_semantics") {
            None => BetterleaksExprSemantics::default(),
            Some(v) => expr_semantics_from_json(v)?,
        };
        let parse_expr = |raw: serde_json::Value| -> std::result::Result<BetterleaksExpr, String> {
            match raw {
                serde_json::Value::String(source) => {
                    crate::betterleaks::parse_custom_provider_expr(&source, expr_semantics)
                        .map_err(|e| e.to_string())
                }
                other => BetterleaksExpr::from_json_value(other),
            }
        };
        let raw_expr =
            obj.remove("expression").ok_or_else(|| "missing field `expression`".to_string())?;
        #[cfg(debug_assertions)]
        let source = {
            let explicit = match obj.remove("source") {
                None => String::new(),
                Some(v) => jv::expect_str(v, "source")?,
            };
            if explicit.is_empty() { raw_expr.as_str().unwrap_or("").to_owned() } else { explicit }
        };
        let expression = parse_expr(raw_expr)?;
        let analyze = match obj.remove("analyze") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(parse_expr(v)?),
        };
        let components = jv::opt_str_map(&mut obj, "components")?;
        let capabilities = match obj.remove("capabilities") {
            None => BetterleaksCapabilities::default(),
            Some(v) => BetterleaksCapabilities::from_json_value(v)?,
        };
        Ok(Self {
            #[cfg(debug_assertions)]
            source,
            expression,
            expr_semantics,
            analyze,
            components,
            capabilities,
        })
    }
}

/// Configuration for multi-step HTTP revocation.
///
/// This allows up to 2 steps where the first step can extract values
/// (e.g., an ID) from its response, which are then used in the second step.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct HttpMultiStepRevocation {
    /// Sequential steps to execute (minimum 1, maximum 2).
    pub steps: Vec<RevocationStep>,
}

impl HttpMultiStepRevocation {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "HttpMultiStepRevocation")?;
        Ok(Self { steps: jv::req_vec(&mut obj, "steps", RevocationStep::from_json_value)? })
    }
}

/// A single step in a multi-step revocation process.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct RevocationStep {
    /// Human-readable name for this step (e.g., "lookup_id", "delete").
    #[serde(default)]
    pub name: Option<String>,

    /// HTTP request configuration for this step.
    pub request: HttpRequest,

    /// Optional multipart configuration for this step.
    #[serde(default)]
    pub multipart: Option<MultipartConfig>,

    /// Variables to extract from the response for use in subsequent steps.
    /// Keys are variable names (uppercase), values are extraction patterns.
    #[serde(default)]
    pub extract: Option<BTreeMap<String, ResponseExtractor>>,
}

impl RevocationStep {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "RevocationStep")?;
        Ok(Self {
            name: jv::opt_str(&mut obj, "name")?,
            request: jv::req_field(&mut obj, "request", HttpRequest::from_json_value)?,
            multipart: jv::opt_field(&mut obj, "multipart", MultipartConfig::from_json_value)?,
            extract: jv::opt_option_map(&mut obj, "extract", ResponseExtractor::from_json_value)?,
        })
    }
}

/// Describes how to extract a value from an HTTP response.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
#[serde(tag = "type")]
pub enum ResponseExtractor {
    /// Extract from JSON response using a JSONPath-like syntax.
    /// Example: `$.data.id` or `$.items[0].token_id`
    JsonPath { path: String },

    /// Extract using a regex pattern with a capture group.
    /// The first capture group is used as the extracted value.
    Regex { pattern: String },

    /// Extract an HTTP response header value.
    Header { name: String },

    /// Extract the entire response body as-is.
    Body,

    /// Extract the HTTP status code as a string.
    StatusCode,
}

impl ResponseExtractor {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "ResponseExtractor")?;
        match jv::req_str(&mut obj, "type")?.as_str() {
            "JsonPath" => Ok(Self::JsonPath { path: jv::req_str(&mut obj, "path")? }),
            "Regex" => Ok(Self::Regex { pattern: jv::req_str(&mut obj, "pattern")? }),
            "Header" => Ok(Self::Header { name: jv::req_str(&mut obj, "name")? }),
            "Body" => Ok(Self::Body),
            "StatusCode" => Ok(Self::StatusCode),
            other => Err(format!("unknown ResponseExtractor type `{other}`")),
        }
    }
}

/// Specifies that a rule depends on a variable from another rule.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct DependsOnRule {
    /// Try ranked credential candidates against an explicitly supported fixed-endpoint validator.
    /// Endpoint dependencies must never opt in. Defaults to strict association.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verify_candidates: bool,
    pub rule_id: String,
    pub variable: String,
    /// Whether the dependency may be absent without preventing validation.
    #[serde(default)]
    pub optional: bool,
    /// Betterleaks proximity expression retained for association and parity diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<String>,
}

impl DependsOnRule {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "DependsOnRule")?;
        Ok(Self {
            verify_candidates: jv::opt_bool(&mut obj, "verify_candidates", false)?,
            rule_id: jv::req_str(&mut obj, "rule_id")?,
            variable: jv::req_str(&mut obj, "variable")?,
            optional: jv::opt_bool(&mut obj, "optional", false)?,
            within: jv::opt_str(&mut obj, "within")?,
        })
    }
}

/// Specifies character type requirements for matched secrets.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct PatternRequirements {
    /// Minimum number of digits required (0-9)
    #[serde(default)]
    pub min_digits: Option<usize>,
    /// Minimum number of uppercase letters required (A-Z)
    #[serde(default)]
    pub min_uppercase: Option<usize>,
    /// Minimum number of lowercase letters required (a-z)
    #[serde(default)]
    pub min_lowercase: Option<usize>,
    /// Minimum number of special characters required
    #[serde(default)]
    pub min_special_chars: Option<usize>,
    /// Custom set of characters to consider as "special" (defaults to common punctuation)
    #[serde(default)]
    pub special_chars: Option<String>,
    /// Words that should cause the match to be excluded when present (case-insensitive)
    #[serde(default)]
    pub ignore_if_contains: Option<Vec<String>>,
    /// Optional checksum validation configuration.
    #[serde(default)]
    pub checksum: Option<ChecksumRequirement>,
}

impl PatternRequirements {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "PatternRequirements")?;
        Ok(Self {
            min_digits: jv::opt_usize(&mut obj, "min_digits")?,
            min_uppercase: jv::opt_usize(&mut obj, "min_uppercase")?,
            min_lowercase: jv::opt_usize(&mut obj, "min_lowercase")?,
            min_special_chars: jv::opt_usize(&mut obj, "min_special_chars")?,
            special_chars: jv::opt_str(&mut obj, "special_chars")?,
            ignore_if_contains: jv::opt_option_vec_str(&mut obj, "ignore_if_contains")?,
            checksum: jv::opt_field(&mut obj, "checksum", ChecksumRequirement::from_json_value)?,
        })
    }
}

/// Defines a checksum validation strategy for a matched pattern.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct ChecksumRequirement {
    /// Template describing how to extract the checksum from the match.
    pub actual: ChecksumActual,
    /// Template describing how to compute the expected checksum.
    pub expected: String,
    /// When true, checksum evaluation is skipped if the required capture is missing.
    #[serde(default)]
    pub skip_if_missing: bool,
}

impl ChecksumRequirement {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "ChecksumRequirement")?;
        Ok(Self {
            actual: jv::req_field(&mut obj, "actual", ChecksumActual::from_json_value)?,
            expected: jv::req_str(&mut obj, "expected")?,
            skip_if_missing: jv::opt_bool(&mut obj, "skip_if_missing", false)?,
        })
    }
}

/// Describes how to extract the checksum value from a match.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct ChecksumActual {
    /// Liquid template used to compute the checksum from the match.
    pub template: String,
    /// Optional capture group that must be present before evaluating the checksum.
    #[serde(default)]
    pub requires_capture: Option<String>,
}

impl ChecksumActual {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "ChecksumActual")?;
        Ok(Self {
            template: jv::req_str(&mut obj, "template")?,
            requires_capture: jv::opt_str(&mut obj, "requires_capture")?,
        })
    }
}

/// Contextual information available when validating pattern requirements.
#[derive(Clone, Copy)]
pub struct PatternRequirementContext<'a> {
    /// Compiled regex associated with the rule.
    pub regex: &'a regex::bytes::Regex,
    /// Captures for the current match.
    pub captures: &'a regex::bytes::Captures<'a>,
    /// Full bytes matched by the rule (capture group 0).
    pub full_match: &'a [u8],
}

/// Meta-regex contextual information available when validating pattern requirements
/// without compiling a `regex::bytes::Regex`.
#[derive(Clone, Copy)]
pub struct MetaPatternRequirementContext<'a> {
    /// Compiled meta-regex matcher associated with the rule.
    pub matcher: &'a crate::meta_matcher::MetaMatcher,
    /// Captures for the current match.
    pub captures: &'a regex_automata::util::captures::Captures,
    /// Full input buffer referenced by `captures`.
    pub haystack: &'a [u8],
    /// Full bytes matched by the rule (capture group 0).
    pub full_match: &'a [u8],
}

const IGNORE_CONTAINS_AUTOMATON_MIN_TERMS: usize = 8;

const fn build_ascii_byte_table(chars: &str) -> [bool; 128] {
    let mut table = [false; 128];
    let bytes = chars.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 128 {
            table[b as usize] = true;
        }
        i += 1;
    }
    table
}

#[derive(Debug, Clone)]
struct CachedIgnoreContains {
    /// Snapshot of the original `ignore_if_contains` vector so mutated public
    /// `Rule.syntax` never uses a stale matcher.
    source_terms: Vec<String>,
    /// Non-empty trimmed original terms in declaration order.
    trimmed: Vec<String>,
    /// Pre-lowercased trimmed terms (only populated when non-ASCII matching may run).
    lowered: Vec<String>,
    all_ascii: bool,
    ascii_ac: Option<aho_corasick::AhoCorasick>,
    unicode_ac: Option<aho_corasick::AhoCorasick>,
}

impl CachedIgnoreContains {
    fn build(source_terms: &[String]) -> Self {
        let trimmed: Vec<String> = source_terms
            .iter()
            .filter_map(|term| {
                let t = term.trim();
                (!t.is_empty()).then(|| t.to_owned())
            })
            .collect();
        let all_ascii = trimmed.iter().all(|term| term.is_ascii());
        let ascii_ac = (all_ascii && trimmed.len() >= IGNORE_CONTAINS_AUTOMATON_MIN_TERMS)
            .then(|| {
                aho_corasick::AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&trimmed)
                    .ok()
            })
            .flatten();
        let lowered: Vec<String> = trimmed.iter().map(|term| term.to_lowercase()).collect();
        let unicode_ac = (lowered.len() >= IGNORE_CONTAINS_AUTOMATON_MIN_TERMS)
            .then(|| aho_corasick::AhoCorasick::new(&lowered).ok())
            .flatten();
        Self {
            source_terms: source_terms.to_vec(),
            trimmed,
            lowered,
            all_ascii,
            ascii_ac,
            unicode_ac,
        }
    }

    fn first_matching_term(&self, input: &[u8]) -> Option<String> {
        if self.trimmed.is_empty() {
            return None;
        }
        // Only take the ASCII byte fast path when both input and terms are pure ASCII;
        // non-ASCII inputs can lowercase into ASCII (e.g., Kelvin sign 'K' -> 'k').
        if self.all_ascii && input.is_ascii() {
            if let Some(ac) = &self.ascii_ac
                && !ac.is_match(input)
            {
                return None;
            }
            return self
                .trimmed
                .iter()
                .find(|term| {
                    crate::betterleaks_filter::ascii_contains_ignore_case(input, term.as_bytes())
                })
                .cloned();
        }
        let lowercase_input = String::from_utf8_lossy(input).to_lowercase();
        if let Some(ac) = &self.unicode_ac
            && !ac.is_match(lowercase_input.as_bytes())
        {
            return None;
        }
        self.trimmed.iter().zip(self.lowered.iter()).find_map(|(original, lowered)| {
            memchr::memmem::find(lowercase_input.as_bytes(), lowered.as_bytes())
                .is_some()
                .then(|| original.clone())
        })
    }
}

impl PatternRequirements {
    /// Default special characters if none are specified
    const DEFAULT_SPECIAL_CHARS: &'static str = "!@#$%^&*()_+-=[]{}|;:'\",.<>?/\\`~";
    const DEFAULT_SPECIAL_TABLE: [bool; 128] = build_ascii_byte_table(Self::DEFAULT_SPECIAL_CHARS);

    /// Validates whether the given byte slice meets the character requirements.
    /// Returns the validation outcome, including whether the match should be ignored
    /// due to `ignore_if_contains` entries when that behaviour is enabled.
    pub fn validate(
        &self,
        input: &[u8],
        context: Option<PatternRequirementContext<'_>>,
        respect_ignore_if_contains: bool,
    ) -> PatternValidationResult {
        self.validate_with_cached_ignore(input, context, respect_ignore_if_contains, None)
    }

    fn validate_with_cached_ignore(
        &self,
        input: &[u8],
        context: Option<PatternRequirementContext<'_>>,
        respect_ignore_if_contains: bool,
        cached_ignore: Option<&CachedIgnoreContains>,
    ) -> PatternValidationResult {
        self.validate_with_context(
            input,
            respect_ignore_if_contains,
            cached_ignore,
            context.map(|ctx| {
                (
                    ctx.full_match,
                    move |name: &str| ctx.captures.name(name).is_some(),
                    move |globals: &mut liquid::Object| {
                        for name in ctx.regex.capture_names().flatten() {
                            if let Some(capture) = ctx.captures.name(name) {
                                let value = String::from_utf8_lossy(capture.as_bytes()).to_string();
                                globals.insert(name.to_owned(), Value::scalar(value.clone()));
                                globals.insert(name.to_ascii_uppercase(), Value::scalar(value));
                            }
                        }
                    },
                )
            }),
        )
    }

    /// Validates whether the given byte slice meets the character requirements using
    /// a [`MetaPatternRequirementContext`].
    pub fn validate_meta(
        &self,
        input: &[u8],
        context: Option<MetaPatternRequirementContext<'_>>,
        respect_ignore_if_contains: bool,
    ) -> PatternValidationResult {
        self.validate_meta_with_cached_ignore(input, context, respect_ignore_if_contains, None)
    }

    fn validate_meta_with_cached_ignore(
        &self,
        input: &[u8],
        context: Option<MetaPatternRequirementContext<'_>>,
        respect_ignore_if_contains: bool,
        cached_ignore: Option<&CachedIgnoreContains>,
    ) -> PatternValidationResult {
        self.validate_with_context(
            input,
            respect_ignore_if_contains,
            cached_ignore,
            context.map(|ctx| {
                (
                    ctx.full_match,
                    move |name: &str| ctx.captures.get_group_by_name(name).is_some(),
                    move |globals: &mut liquid::Object| {
                        for name in ctx.matcher.capture_names().flatten() {
                            if let Some(span) = ctx.captures.get_group_by_name(name) {
                                let value =
                                    String::from_utf8_lossy(&ctx.haystack[span.start..span.end])
                                        .to_string();
                                globals.insert(name.to_owned(), Value::scalar(value.clone()));
                                globals.insert(name.to_ascii_uppercase(), Value::scalar(value));
                            }
                        }
                    },
                )
            }),
        )
    }

    fn validate_with_context<HasCapture, InsertCaptures>(
        &self,
        input: &[u8],
        respect_ignore_if_contains: bool,
        cached_ignore: Option<&CachedIgnoreContains>,
        context: Option<(&[u8], HasCapture, InsertCaptures)>,
    ) -> PatternValidationResult
    where
        HasCapture: Fn(&str) -> bool,
        InsertCaptures: FnOnce(&mut liquid::Object),
    {
        let need_digits = self.min_digits.unwrap_or(0);
        let need_upper = self.min_uppercase.unwrap_or(0);
        let need_lower = self.min_lowercase.unwrap_or(0);
        let need_special = self.min_special_chars.unwrap_or(0);

        let special_chars_str =
            self.special_chars.as_deref().unwrap_or(Self::DEFAULT_SPECIAL_CHARS);
        let ascii_special_table = if need_special > 0 && special_chars_str.is_ascii() {
            Some(if self.special_chars.is_none() {
                Self::DEFAULT_SPECIAL_TABLE
            } else {
                build_ascii_byte_table(special_chars_str)
            })
        } else {
            None
        };

        // Single-pass ASCII byte count avoids UTF-8 decoding and repeated character scans;
        // UTF-8 continuation bytes and U+FFFD are never ASCII, so counts are exact.
        if need_digits > 0 || need_upper > 0 || need_lower > 0 || ascii_special_table.is_some() {
            let mut digits = 0usize;
            let mut upper = 0usize;
            let mut lower = 0usize;
            let mut special = 0usize;
            for &b in input {
                if b < 128 {
                    if b.is_ascii_digit() {
                        digits += 1;
                    } else if b.is_ascii_uppercase() {
                        upper += 1;
                    } else if b.is_ascii_lowercase() {
                        lower += 1;
                    }
                    if let Some(table) = &ascii_special_table
                        && table[b as usize]
                    {
                        special += 1;
                    }
                }
            }
            if digits < need_digits
                || upper < need_upper
                || lower < need_lower
                || (ascii_special_table.is_some() && special < need_special)
            {
                return PatternValidationResult::Failed;
            }
        }

        // Non-ASCII custom special character requirement fallback.
        if need_special > 0 && ascii_special_table.is_none() {
            let s = String::from_utf8_lossy(input);
            let special_count = s.chars().filter(|c| special_chars_str.contains(*c)).count();
            if special_count < need_special {
                return PatternValidationResult::Failed;
            }
        }

        // Check ignore-if-contains requirement
        if respect_ignore_if_contains && let Some(ignore_terms) = self.ignore_if_contains.as_ref() {
            let matched_term = if let Some(cached) = cached_ignore {
                cached.first_matching_term(input)
            } else if input.is_ascii() && ignore_terms.iter().all(|term| term.is_ascii()) {
                ignore_terms.iter().find_map(|term| {
                    let trimmed = term.trim();
                    (!trimmed.is_empty()
                        && crate::betterleaks_filter::ascii_contains_ignore_case(
                            input,
                            trimmed.as_bytes(),
                        ))
                    .then(|| trimmed.to_owned())
                })
            } else {
                let lowercase_input = String::from_utf8_lossy(input).to_lowercase();
                ignore_terms.iter().find_map(|term| {
                    let trimmed = term.trim();
                    if trimmed.is_empty() {
                        return None;
                    }
                    let lowered = trimmed.to_lowercase();
                    memchr::memmem::find(lowercase_input.as_bytes(), lowered.as_bytes())
                        .is_some()
                        .then(|| trimmed.to_owned())
                })
            };
            if let Some(matched_term) = matched_term {
                return PatternValidationResult::IgnoredBySubstring { matched_term };
            }
        }

        if let Some(checksum) = &self.checksum {
            let Some((full_match, has_capture, insert_captures)) = context else {
                return if checksum.skip_if_missing {
                    PatternValidationResult::Passed
                } else {
                    PatternValidationResult::Failed
                };
            };

            if let Some(required) = checksum.actual.requires_capture.as_deref()
                && !has_capture(required)
            {
                return if checksum.skip_if_missing {
                    PatternValidationResult::Passed
                } else {
                    PatternValidationResult::Failed
                };
            }

            let mut globals = object!({
                "MATCH": String::from_utf8_lossy(input).into_owned(),
                "FULL_MATCH": String::from_utf8_lossy(full_match).to_string(),
            });
            insert_captures(&mut globals);

            let actual =
                match render_pattern_requirement_template(&checksum.actual.template, &globals) {
                    Ok(rendered) => rendered,
                    Err(error) => {
                        debug!("{error} field={}", "actual");
                        return PatternValidationResult::Failed;
                    }
                };
            let expected = match render_pattern_requirement_template(&checksum.expected, &globals) {
                Ok(rendered) => rendered,
                Err(error) => {
                    debug!("{error} field={}", "expected");
                    return PatternValidationResult::Failed;
                }
            };

            if actual != expected {
                let actual_len = actual.chars().count();
                let expected_len = expected.chars().count();
                return PatternValidationResult::FailedChecksum { actual_len, expected_len };
            }
        }

        PatternValidationResult::Passed
    }
}

fn render_pattern_requirement_template(
    template: &str,
    globals: &liquid::Object,
) -> Result<String, String> {
    // Liquid adds source expressions and evaluated filter inputs to its errors. These
    // can contain matched credentials or private keys, so never expose the engine error.
    PATTERN_REQUIREMENTS_TEMPLATE_PARSER
        .parse(template)
        .map_err(|_| "Failed to parse checksum template".to_string())
        .and_then(|parsed| {
            parsed.render(globals).map_err(|_| "Failed to render checksum template".to_string())
        })
}

/// Result of validating [`PatternRequirements`] against a potential match.
#[derive(Debug, PartialEq, Eq)]
pub enum PatternValidationResult {
    /// All requirements are satisfied and the match should be kept.
    Passed,
    /// Requirements were not satisfied.
    Failed,
    /// Checksum requirements were not satisfied; captures basic mismatch details for debugging.
    FailedChecksum { actual_len: usize, expected_len: usize },
    /// The match contains one of the `ignore_if_contains` substrings and should be skipped.
    IgnoredBySubstring { matched_term: String },
}

/// Configuration for HTTP validation. This contains a request configuration
/// and an optional multipart configuration.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct HttpValidation {
    pub request: HttpRequest,
    pub multipart: Option<MultipartConfig>,
    /// Authentication for a configured verification service, separate from the candidate secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Box<HttpValidationAuth>>,
}

impl HttpValidation {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "HttpValidation")?;
        Ok(Self {
            request: jv::req_field(&mut obj, "request", HttpRequest::from_json_value)?,
            multipart: jv::opt_field(&mut obj, "multipart", MultipartConfig::from_json_value)?,
            auth: jv::opt_field(&mut obj, "auth", HttpValidationAuth::from_json_value)?
                .map(Box::new),
        })
    }
}

/// Maximum additional HTTP environments attempted after the primary.
pub const MAX_HTTP_FALLBACKS: usize = 2;

/// An explicit alternative environment. Validation and revocation reuse are independent opt-ins.
#[derive(Debug, Serialize, PartialEq, PartialOrd, Clone)]
pub struct HttpFallback {
    /// Unique environment identifier; `primary` is reserved.
    pub id: String,
    /// False by default. Reuse primary method/auth/headers/body/matchers, not its target URL.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reuse_primary_validation_logic: bool,
    /// Required replacement URL when reusing validation logic; the primary URL is not inherited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Complete independent HTTP validation; required unless reuse is explicitly true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<Validation>,
    /// False by default. Reuse primary action logic, with explicit replacement URL(s).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reuse_primary_revocation_logic: bool,
    /// Required replacement URL for reused single-request HTTP revocation logic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_url: Option<String>,
    /// One replacement URL per existing multi-step action step; never alternative mutation targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocation_urls: Vec<String>,
    /// Independent action. Omission is unavailable unless primary revocation reuse is explicit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<Revocation>,
}

impl HttpFallback {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "HttpFallback")?;
        let out = Self {
            id: jv::req_str(&mut obj, "id")?,
            reuse_primary_validation_logic: jv::opt_bool(
                &mut obj,
                "reuse_primary_validation_logic",
                false,
            )?,
            url: jv::opt_str(&mut obj, "url")?,
            validation: jv::opt_field(&mut obj, "validation", Validation::from_json_value)?,
            reuse_primary_revocation_logic: jv::opt_bool(
                &mut obj,
                "reuse_primary_revocation_logic",
                false,
            )?,
            revocation_url: jv::opt_str(&mut obj, "revocation_url")?,
            revocation_urls: jv::opt_vec_str(&mut obj, "revocation_urls")?,
            revocation: jv::opt_field(&mut obj, "revocation", Revocation::from_json_value)?,
        };
        jv::deny_unknown(&obj, "HttpFallback")?;
        Ok(out)
    }

    fn resolved_revocation<'a>(
        &'a self,
        primary: Option<&Revocation>,
    ) -> Result<Option<Cow<'a, Revocation>>> {
        use anyhow::{bail, ensure};
        if !self.reuse_primary_revocation_logic {
            ensure!(
                self.revocation_url.is_none() && self.revocation_urls.is_empty(),
                "Revocation URL overrides require reuse_primary_revocation_logic: true"
            );
            return Ok(self.revocation.as_ref().map(Cow::Borrowed));
        }
        ensure!(
            self.revocation.is_none(),
            "reuse_primary_revocation_logic: true cannot include revocation"
        );
        let mut action = primary
            .context("reuse_primary_revocation_logic: true requires primary revocation")?
            .clone();
        match &mut action {
            Revocation::Http(http) => {
                ensure!(
                    self.revocation_urls.is_empty(),
                    "Single-request revocation logic reuse requires revocation_url, not revocation_urls"
                );
                http.request.url = self
                    .revocation_url
                    .as_ref()
                    .filter(|url| !url.trim().is_empty())
                    .context(
                        "Single-request revocation logic reuse requires a nonblank revocation_url",
                    )?
                    .clone();
                http.request.fallback_urls.clear();
            }
            Revocation::HttpMultiStep(multi) => {
                ensure!(
                    self.revocation_url.is_none(),
                    "Multi-step revocation logic reuse requires revocation_urls, not revocation_url"
                );
                ensure!(
                    (1..=2).contains(&multi.steps.len())
                        && self.revocation_urls.len() == multi.steps.len()
                        && self.revocation_urls.iter().all(|url| !url.trim().is_empty()),
                    "Multi-step revocation logic reuse requires one nonblank revocation_urls entry per step (one or two steps)"
                );
                for (step, url) in multi.steps.iter_mut().zip(&self.revocation_urls) {
                    step.request.url = url.clone();
                    step.request.fallback_urls.clear();
                }
            }
            _ => bail!(
                "Primary revocation logic reuse supports only HTTP and HTTP multi-step actions"
            ),
        }
        Ok(Some(Cow::Owned(action)))
    }
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct HttpValidationAuth {
    pub oauth2: OAuth2Config,
}

impl HttpValidationAuth {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "HttpValidationAuth")?;
        let out =
            Self { oauth2: jv::req_field(&mut obj, "oauth2", OAuth2Config::from_json_value)? };
        jv::deny_unknown(&obj, "HttpValidationAuth")?;
        Ok(out)
    }
}

/// OAuth2 password-grant authentication for an explicitly configured verifier.
/// Values are operator configuration, never templates populated from findings.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct OAuth2Config {
    pub token_endpoint: String,
    #[serde(default = "default_token_header")]
    pub token_header: String,
    pub ropc: OAuth2PasswordCredentials,
}

impl OAuth2Config {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "OAuth2Config")?;
        let token_endpoint = jv::req_str(&mut obj, "token_endpoint")?;
        let token_header = match obj.remove("token_header") {
            None => default_token_header(),
            Some(v) => jv::expect_str(v, "token_header")?,
        };
        let ropc = jv::req_field(&mut obj, "ropc", OAuth2PasswordCredentials::from_json_value)?;
        jv::deny_unknown(&obj, "OAuth2Config")?;
        Ok(Self { token_endpoint, token_header, ropc })
    }
}

fn default_token_header() -> String {
    "Authorization".into()
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct OAuth2PasswordCredentials {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub username_env: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub password_env: Option<String>,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

impl OAuth2PasswordCredentials {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "OAuth2PasswordCredentials")?;
        let out = Self {
            username: jv::opt_str(&mut obj, "username")?,
            username_env: jv::opt_str(&mut obj, "username_env")?,
            password: jv::opt_str(&mut obj, "password")?,
            password_env: jv::opt_str(&mut obj, "password_env")?,
            client_id: jv::req_str(&mut obj, "client_id")?,
            client_secret: jv::opt_str(&mut obj, "client_secret")?,
            client_secret_env: jv::opt_str(&mut obj, "client_secret_env")?,
            scope: jv::opt_str(&mut obj, "scope")?,
        };
        jv::deny_unknown(&obj, "OAuth2PasswordCredentials")?;
        Ok(out)
    }
}

impl fmt::Debug for OAuth2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Config").finish_non_exhaustive()
    }
}

impl fmt::Debug for OAuth2PasswordCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2PasswordCredentials").finish_non_exhaustive()
    }
}

/// Configuration for gRPC validation.
///
/// This is intended for services that are gRPC-only (HTTP/2 + trailers),
/// such as Modal's control plane.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct GrpcValidation {
    pub request: GrpcRequest,
}

impl GrpcValidation {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "GrpcValidation")?;
        Ok(Self { request: jv::req_field(&mut obj, "request", GrpcRequest::from_json_value)? })
    }
}

/// Configuration for a single gRPC unary request.
///
/// Notes:
/// - `url` should include the full gRPC method path, e.g.
///   `https://api.modal.com/modal.client.ModalClientModal/ContainerHello`
/// - `headers` can include custom auth headers, content-type, etc.
/// - `body` is sent as raw bytes; YAML `\u0000` escapes are supported.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct GrpcRequest {
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub response_matcher: Option<Vec<ResponseMatcher>>,
}

impl GrpcRequest {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "GrpcRequest")?;
        Ok(Self {
            url: jv::req_str(&mut obj, "url")?,
            headers: jv::opt_str_map(&mut obj, "headers")?,
            body: jv::opt_str(&mut obj, "body")?,
            response_matcher: jv::opt_option_vec(
                &mut obj,
                "response_matcher",
                ResponseMatcher::from_json_value,
            )?,
        })
    }
}

/// Configuration for an HTTP request used for validation.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
#[serde(into = "HttpRequestDefinition")]
pub struct HttpRequest {
    pub method: String,
    /// Primary URL template. YAML also accepts an ordered, nonempty list of URLs.
    pub url: String,
    /// Additional URL templates, attempted in order after `url` for validation.
    /// Revocation selects exactly one URL using the accepted validation endpoint index.
    pub fallback_urls: Vec<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub response_matcher: Option<Vec<ResponseMatcher>>,
    pub multipart: Option<MultipartConfig>,
    // allow HTML only when explicitly set true
    pub response_is_html: bool,
}

impl HttpRequest {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "HttpRequest")?;
        let method = jv::req_str(&mut obj, "method")?;
        let (url, fallback_urls) = match obj.remove("url") {
            Some(serde_json::Value::String(u)) => (u, Vec::new()),
            Some(serde_json::Value::Array(arr)) => {
                let mut urls = Vec::with_capacity(arr.len());
                for item in arr {
                    urls.push(jv::expect_str(item, "url")?);
                }
                if urls.is_empty() {
                    return Err("HTTP url list must contain at least one endpoint".to_string());
                }
                if urls.iter().any(|u| u.trim().is_empty()) {
                    return Err("HTTP url list cannot contain an empty endpoint".to_string());
                }
                let first = urls.remove(0);
                (first, urls)
            }
            Some(_) => return Err("expected a URL string or sequence of URL strings".to_string()),
            None => return Err("missing field `url`".to_string()),
        };
        Ok(Self {
            method,
            url,
            fallback_urls,
            headers: jv::opt_str_map(&mut obj, "headers")?,
            body: jv::opt_str(&mut obj, "body")?,
            response_matcher: jv::opt_option_vec(
                &mut obj,
                "response_matcher",
                ResponseMatcher::from_json_value,
            )?,
            multipart: jv::opt_field(&mut obj, "multipart", MultipartConfig::from_json_value)?,
            response_is_html: jv::opt_bool(&mut obj, "response_is_html", false)?,
        })
    }

    /// URL templates in their configured order, including the primary URL.
    pub fn urls(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.url.as_str()).chain(self.fallback_urls.iter().map(String::as_str))
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum HttpRequestUrls {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Serialize)]
struct HttpRequestDefinition {
    method: String,
    url: HttpRequestUrls,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    response_matcher: Option<Vec<ResponseMatcher>>,
    multipart: Option<MultipartConfig>,
    response_is_html: bool,
}

impl From<HttpRequest> for HttpRequestDefinition {
    fn from(request: HttpRequest) -> Self {
        let url = if request.fallback_urls.is_empty() {
            HttpRequestUrls::Single(request.url)
        } else {
            HttpRequestUrls::Multiple(
                std::iter::once(request.url).chain(request.fallback_urls).collect(),
            )
        };
        Self {
            method: request.method,
            url,
            headers: request.headers,
            body: request.body,
            response_matcher: request.response_matcher,
            multipart: request.multipart,
            response_is_html: request.response_is_html,
        }
    }
}

/// Configuration for multipart HTTP requests.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct MultipartConfig {
    pub parts: Vec<MultipartPart>,
}

impl MultipartConfig {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "MultipartConfig")?;
        Ok(Self { parts: jv::req_vec(&mut obj, "parts", MultipartPart::from_json_value)? })
    }
}

/// Configuration for a single multipart part.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct MultipartPart {
    pub name: String,
    #[serde(rename = "type")]
    pub part_type: String,
    pub content: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

impl MultipartPart {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "MultipartPart")?;
        Ok(Self {
            name: jv::req_str(&mut obj, "name")?,
            part_type: jv::req_str(&mut obj, "type")?,
            content: jv::req_str(&mut obj, "content")?,
            content_type: jv::opt_str(&mut obj, "content_type")?,
        })
    }
}

// ── wrapper with deny_unknown_fields ───────────────────────────
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub struct ReportResponseData {
    report_response: bool,
}

impl ReportResponseData {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "ReportResponseData")?;
        let report_response = jv::opt_bool(&mut obj, "report_response", true)?;
        jv::deny_unknown(&obj, "ReportResponseData")?;
        Ok(Self { report_response })
    }
}

/// Describes how to match HTTP responses.
/// This is an untagged enum to allow for different matching strategies.
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
#[serde(untagged)]
pub enum ResponseMatcher {
    WordMatch {
        r#type: String,
        words: Vec<String>,
        match_all_words: bool,
        negative: bool, // true = “fail if the pattern *does* appear”
    },
    StatusMatch {
        r#type: String,
        status: Vec<u16>,
        match_all_status: bool,
        negative: bool, // true = “fail if the status *does* match”
    },
    HeaderMatch {
        r#type: String,        // "HeaderMatch"
        header: String,        // e.g. "content-type"
        expected: Vec<String>, // one or more acceptable tokens
        match_all_values: bool,
    },
    JsonValid {
        // "JsonValid"
        r#type: String,
    },
    XmlValid {
        // "XmlValid"
        r#type: String,
    },
    ReportResponse(ReportResponseData),
}

impl ResponseMatcher {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "ResponseMatcher")?;
        let opt_bool_present = |obj: &mut jv::Obj, key: &str| match obj.remove(key) {
            None => Ok(None),
            Some(serde_json::Value::Bool(b)) => Ok(Some(b)),
            Some(_) => Err(format!("expected boolean for `{key}`")),
        };
        let kind = match obj.remove("type") {
            None => None,
            Some(v) => Some(jv::expect_str(v, "type")?),
        };
        let words = match obj.remove("words") {
            None => None,
            Some(v) => Some(jv::expect_vec_str(v, "words")?),
        };
        let match_all_words = opt_bool_present(&mut obj, "match_all_words")?;
        let status = match obj.remove("status") {
            None => None,
            Some(serde_json::Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let code = item
                        .as_u64()
                        .and_then(|n| u16::try_from(n).ok())
                        .ok_or_else(|| "invalid status code in ResponseMatcher".to_string())?;
                    out.push(code);
                }
                Some(out)
            }
            Some(_) => return Err("expected array of u16 for `status`".to_string()),
        };
        let match_all_status = opt_bool_present(&mut obj, "match_all_status")?;
        let negative = opt_bool_present(&mut obj, "negative")?;
        let header = match obj.remove("header") {
            None => None,
            Some(v) => Some(jv::expect_str(v, "header")?),
        };
        let expected = match obj.remove("expected") {
            None => None,
            Some(v) => Some(jv::expect_vec_str(v, "expected")?),
        };
        let match_all_values = opt_bool_present(&mut obj, "match_all_values")?;
        let report_response = opt_bool_present(&mut obj, "report_response")?;
        let has_unknown = !obj.is_empty();

        if let Some(r#type) = kind {
            if let Some(words) = words {
                return Ok(Self::WordMatch {
                    r#type,
                    words,
                    match_all_words: match_all_words.unwrap_or(false),
                    negative: negative.unwrap_or(false),
                });
            }
            if let Some(status) = status {
                return Ok(Self::StatusMatch {
                    r#type,
                    status,
                    match_all_status: match_all_status.unwrap_or(false),
                    negative: negative.unwrap_or(false),
                });
            }
            if let (Some(header), Some(expected)) = (header, expected) {
                return Ok(Self::HeaderMatch {
                    r#type,
                    header,
                    expected,
                    match_all_values: match_all_values.unwrap_or(false),
                });
            }
            if r#type == "XmlValid" {
                return Ok(Self::XmlValid { r#type });
            }
            return Ok(Self::JsonValid { r#type });
        }

        if !has_unknown
            && words.is_none()
            && match_all_words.is_none()
            && status.is_none()
            && match_all_status.is_none()
            && negative.is_none()
            && header.is_none()
            && expected.is_none()
            && match_all_values.is_none()
        {
            return Ok(Self::ReportResponse(ReportResponseData {
                report_response: report_response.unwrap_or(true),
            }));
        }

        Err("data did not match any variant of ResponseMatcher".to_string())
    }
}

/// The confidence level associated with a rule.
#[derive(Debug, Hash, PartialEq, Eq, Clone, Copy, Default)]
pub enum Confidence {
    Low,
    #[default]
    Medium,
    High,
}

impl PartialOrd for Confidence {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Confidence {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Confidence::Low, Confidence::Low) => Ordering::Equal,
            (Confidence::Low, _) => Ordering::Less,
            (Confidence::Medium, Confidence::Low) => Ordering::Greater,
            (Confidence::Medium, Confidence::Medium) => Ordering::Equal,
            (Confidence::Medium, Confidence::High) => Ordering::Less,
            (Confidence::High, Confidence::High) => Ordering::Equal,
            (Confidence::High, _) => Ordering::Greater,
        }
    }
}

impl Confidence {
    /// Returns true if the current confidence is at least as high as `other`.
    pub fn is_at_least(&self, other: &Confidence) -> bool {
        self >= other
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        };
        write!(f, "{}", s)
    }
}

impl FromStr for Confidence {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "low" => Ok(Confidence::Low),
            "medium" => Ok(Confidence::Medium),
            "high" => Ok(Confidence::High),
            _ => Err(anyhow!("Invalid confidence level: {}", s)),
        }
    }
}

#[cfg(feature = "schemars")]
impl JsonSchema for Confidence {
    fn schema_name() -> Cow<'static, str> {
        "Confidence".into()
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "enum": ["Low", "Medium", "High"]
        })
    }
}

// Custom serialization/deserialization for case-insensitive handling.
impl Serialize for Confidence {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl Confidence {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        jv::expect_str(value, "confidence")?.parse().map_err(|e: anyhow::Error| e.to_string())
    }
}

/// The syntactic representation of a rule.
#[derive(Serialize, Debug, PartialEq, PartialOrd, Clone)]
pub struct RuleSyntax {
    /// Human-readable name of the rule.
    pub name: String,
    /// Globally unique identifier for the rule.
    pub id: String,
    /// The regex pattern used by the rule.
    pub pattern: String,
    /// Higher values take precedence when imported Betterleaks findings overlap.
    #[serde(default)]
    pub specificity: i64,
    /// Optional metadata labels retained from custom YAML and Betterleaks TOML.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Case-insensitive candidate keywords; at least one must occur in the source fragment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// A Betterleaks path-only rule reports its matching path without content matching.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub betterleaks_path_only: bool,
    /// Optional source-path predicate. The content pattern is evaluated only for matching paths.
    #[serde(default)]
    pub path: Option<String>,
    /// Betterleaks expression that returns true when a candidate should be discarded.
    #[serde(default)]
    pub betterleaks_filter: Option<BetterleaksExpr>,
    /// Betterleaks capture-selection semantics.
    ///
    /// `Some(0)` selects the first non-empty capture, while `Some(n)` selects capture `n`.
    /// `None` uses the capture-selection behavior of the Kingfisher rule format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub betterleaks_secret_group: Option<usize>,
    /// Whether a successful validator may establish that this finding is an active credential.
    pub authoritative: bool,
    /// Legacy v1 matching-engine hint.
    ///
    /// Kingfisher v2 retains this field for custom-rule deserialization compatibility but ignores
    /// its value: every rule uses the pure-Rust prefilter gate for candidate detection and is
    /// then confirmed by the exact Rust regex for capture extraction.
    pub vectorscan_compatible: bool,
    /// Minimum Shannon entropy required.
    pub min_entropy: f32,
    /// Confidence level of the rule.
    pub confidence: Confidence,
    /// Whether the rule is visible to end-users.
    pub visible: bool,
    /// Example inputs that should match.
    #[serde(default)]
    pub examples: Vec<String>,
    /// Example inputs that should not match.
    #[serde(default)]
    pub negative_examples: Vec<String>,
    /// References (e.g., URLs) for further context.
    #[serde(default)]
    pub references: Vec<String>,
    /// Optional validation configuration.
    #[serde(default)]
    pub validation: Option<Validation>,
    /// Optional revocation configuration.
    #[serde(default)]
    pub revocation: Option<Revocation>,
    /// Optional named HTTP environments; execution requires explicit opt-in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<HttpFallback>,
    /// Optional dependencies on other rules.
    #[serde(default)]
    pub depends_on_rule: Vec<Option<DependsOnRule>>,
    /// Optional character type requirements for matched secrets.
    #[serde(default)]
    pub pattern_requirements: Option<PatternRequirements>,
    /// Optional TLS mode for validation connections.
    #[serde(default)]
    pub tls_mode: Option<TlsMode>,
}

/// Regex pattern used to remove vectorscan-style comments from rule patterns.
pub static RULE_COMMENTS_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(\(\?#[^)]*\))|(\s\#[\sa-zA-Z]*$)")
        .expect("comment-stripping regex should compile")
});

static PATTERN_REQUIREMENTS_TEMPLATE_PARSER: LazyLock<liquid::Parser> = LazyLock::new(|| {
    // Checksums run per match on the scan hot path.
    liquid_filters::register_checksum_filters(ParserBuilder::with_stdlib())
        .build()
        .expect("pattern requirement template parser should compile")
});

impl RuleSyntax {
    pub(crate) fn warn_if_invalid_checksum_templates(&self) {
        if let Some(checksum) = self
            .pattern_requirements
            .as_ref()
            .and_then(|requirements| requirements.checksum.as_ref())
        {
            for (field, source) in [
                ("checksum.actual.template", &checksum.actual.template),
                ("checksum.expected", &checksum.expected),
            ] {
                // Parser errors may quote rule literals, including sensitive inputs.
                if PATTERN_REQUIREMENTS_TEMPLATE_PARSER.parse(source).is_err() {
                    warn!("Invalid {field} for rule {}", self.id);
                }
            }
        }
    }

    /// Inspection copy with literal OAuth2 operator credentials redacted in every environment.
    pub fn redacted_for_inspection(&self) -> Self {
        let mut inspected = self.clone();
        inspected.validation =
            inspected.validation.as_ref().map(Validation::redacted_for_inspection);
        inspected.revocation =
            inspected.revocation.as_ref().map(Revocation::redacted_for_inspection);
        for fallback in &mut inspected.fallbacks {
            fallback.validation =
                fallback.validation.as_ref().map(Validation::redacted_for_inspection);
            fallback.revocation =
                fallback.revocation.as_ref().map(Revocation::redacted_for_inspection);
        }
        inspected
    }

    /// Creates a visible custom rule with no validators, filters, or entropy threshold.
    ///
    /// The pattern is compiled by `RulesDatabase`; construction itself performs no I/O.
    pub fn new(id: impl Into<String>, name: impl Into<String>, pattern: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            pattern: pattern.into(),
            specificity: 0,
            tags: Vec::new(),
            keywords: Vec::new(),
            betterleaks_path_only: false,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            authoritative: true,
            vectorscan_compatible: true,
            min_entropy: 0.0,
            confidence: Confidence::default(),
            visible: true,
            examples: Vec::new(),
            negative_examples: Vec::new(),
            references: Vec::new(),
            validation: None,
            revocation: None,
            fallbacks: Vec::new(),
            depends_on_rule: Vec::new(),
            pattern_requirements: None,
            tls_mode: None,
        }
    }

    /// Validate only the new optional capability; legacy rules need no migration.
    pub fn check_http_fallbacks(&self) -> Result<()> {
        use anyhow::{bail, ensure};
        if self.fallbacks.is_empty() {
            return Ok(());
        }
        ensure!(
            self.fallbacks.len() <= MAX_HTTP_FALLBACKS,
            "At most two HTTP fallbacks are allowed"
        );
        let Some(Validation::Http(primary)) = &self.validation else {
            bail!("HTTP fallbacks require primary HTTP validation");
        };
        ensure!(
            primary.request.fallback_urls.is_empty(),
            "Do not mix named fallbacks with legacy URL lists"
        );
        let mut ids = std::collections::BTreeSet::new();
        for fallback in &self.fallbacks {
            ensure!(
                !fallback.id.is_empty()
                    && fallback.id != "primary"
                    && fallback
                        .id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                    && ids.insert(&fallback.id),
                "Fallback IDs must be unique, nonempty identifiers other than primary"
            );
            if fallback.reuse_primary_validation_logic {
                ensure!(
                    fallback.validation.is_none(),
                    "reuse_primary_validation_logic: true cannot include validation"
                );
                ensure!(
                    fallback.url.as_ref().is_some_and(|url| !url.trim().is_empty()),
                    "reuse_primary_validation_logic: true requires a nonblank url (only the logic is reused)"
                );
            } else {
                ensure!(
                    fallback.url.is_none(),
                    "Fallback url requires reuse_primary_validation_logic: true"
                );
                let Some(Validation::Http(http)) = &fallback.validation else {
                    bail!(
                        "reuse_primary_validation_logic defaults to false and requires complete HTTP validation"
                    );
                };
                ensure!(
                    http.request.fallback_urls.is_empty() && !http.request.url.trim().is_empty(),
                    "Fallback validation must have one nonblank scalar URL"
                );
                ensure!(
                    http.request.response_matcher.as_ref().is_some_and(|m| !m.is_empty()),
                    "Fallback HTTP validation requires response_matcher"
                );
            }
            if let Some(action) = fallback.resolved_revocation(self.revocation.as_ref())? {
                let requests: Vec<_> = match action.as_ref() {
                    Revocation::Http(http) => vec![&http.request],
                    Revocation::HttpMultiStep(multi) => {
                        ensure!(
                            (1..=2).contains(&multi.steps.len()),
                            "Fallback revocation requires one or two steps"
                        );
                        multi.steps.iter().map(|step| &step.request).collect()
                    }
                    _ => bail!("Fallback revocation must be HTTP or HTTP multi-step"),
                };
                ensure!(
                    requests.iter().all(|r| r.fallback_urls.is_empty()),
                    "Named fallback revocation must use scalar URLs"
                );
                ensure!(
                    requests.last().is_some_and(|r| r
                        .response_matcher
                        .as_ref()
                        .is_some_and(|m| !m.is_empty())),
                    "Fallback revocation requires a final response_matcher"
                );
            }
        }
        Ok(())
    }

    /// Resolve HTTP configurations without rendering templates or performing I/O.
    /// The primary is always first. Disabled alternatives impose no input requirements.
    pub fn http_validations(&self, enabled: bool) -> Result<Vec<(Option<&str>, HttpValidation)>> {
        self.check_http_fallbacks()?;
        let Some(Validation::Http(primary)) = &self.validation else { return Ok(Vec::new()) };
        let mut first = primary.clone();
        first.request.fallback_urls.clear();
        let mut configurations = vec![(None, first)];
        if !enabled {
            return Ok(configurations);
        }
        if self.fallbacks.is_empty() {
            // Legacy lists must remain loadable and must still try the primary
            // when alternatives are enabled. Keep the same bounded execution
            // policy as named fallbacks instead of rejecting the whole rule.
            if primary.request.fallback_urls.len() > MAX_HTTP_FALLBACKS {
                static WARN_LEGACY_URL_LIMIT: std::sync::Once = std::sync::Once::new();
                WARN_LEGACY_URL_LIMIT.call_once(|| {
                    log::warn!("HTTP validation uses only the first three URLs in legacy URL lists (primary and two fallbacks); additional URLs are ignored");
                });
            }
            for url in primary.request.fallback_urls.iter().take(MAX_HTTP_FALLBACKS) {
                let mut http = primary.clone();
                http.request.url = url.clone();
                http.request.fallback_urls.clear();
                configurations.push((None, http));
            }
        } else {
            for fallback in &self.fallbacks {
                let mut http = if fallback.reuse_primary_validation_logic {
                    primary.clone()
                } else if let Some(Validation::Http(http)) = &fallback.validation {
                    http.clone()
                } else {
                    unreachable!("checked HTTP fallback")
                };
                if fallback.reuse_primary_validation_logic {
                    http.request.url = fallback.url.clone().expect("checked fallback URL");
                }
                configurations.push((Some(fallback.id.as_str()), http));
            }
        }
        Ok(configurations)
    }

    /// Select one environment's action. Primary revocation is reused only on explicit opt-in.
    pub fn selected_revocation(
        &self,
        fallback_id: Option<&str>,
    ) -> Result<Option<Cow<'_, Revocation>>> {
        match fallback_id {
            None => Ok(self.revocation.as_ref().map(Cow::Borrowed)),
            Some(id) => self
                .fallbacks
                .iter()
                .find(|fallback| fallback.id == id)
                .ok_or_else(|| anyhow!("Unknown validated fallback ID"))?
                .resolved_revocation(self.revocation.as_ref()),
        }
    }

    /// Maximum allowed regex size.
    const REGEX_SIZE_LIMIT: usize = 16 * 1024 * 1024;

    /// Returns the rule pattern with comments removed.
    pub fn uncommented_pattern(&self) -> Cow<'_, str> {
        if !self.pattern.contains('#') {
            return Cow::Borrowed(&self.pattern);
        }
        RULE_COMMENTS_PATTERN.replace_all(&self.pattern, "")
    }

    /// Helper to build a regex from a pattern string.
    fn build_regex(pattern: &str) -> Result<regex::bytes::Regex> {
        regex::bytes::RegexBuilder::new(pattern)
            .unicode(false)
            .size_limit(Self::REGEX_SIZE_LIMIT)
            .build()
            .context("Failed to build regex")
    }

    /// Helper to build a path regex with the same size cap as rule patterns.
    pub(crate) fn build_path_regex(pattern: &str) -> Result<regex::bytes::Regex> {
        regex::bytes::RegexBuilder::new(pattern)
            .size_limit(Self::REGEX_SIZE_LIMIT)
            .build()
            .or_else(|_| {
                regex::bytes::RegexBuilder::new(pattern)
                    .unicode(false)
                    .size_limit(Self::REGEX_SIZE_LIMIT)
                    .build()
            })
            .context("Failed to build path regex")
    }

    /// Compile the rule pattern into a regex.
    pub fn as_regex(&self) -> Result<regex::bytes::Regex> {
        Self::build_regex(&self.uncommented_pattern())
    }

    /// Return whether this rule is eligible for the supplied source path.
    pub fn matches_path(&self, path: &str) -> bool {
        self.path.as_deref().is_none_or(|pattern| {
            Self::build_path_regex(pattern).is_ok_and(|re| re.is_match(path.as_bytes()))
        })
    }

    /// Return the imported Betterleaks filter expression, if present.
    pub fn betterleaks_filter(&self) -> Option<&BetterleaksExpr> {
        self.betterleaks_filter.as_ref()
    }

    /// Return the Betterleaks capture selector, if this is an imported Betterleaks rule.
    pub fn betterleaks_secret_group(&self) -> Option<usize> {
        self.betterleaks_secret_group
    }

    /// Whether validation may authoritatively classify this rule as active.
    pub fn is_authoritative(&self) -> bool {
        self.authoritative
    }

    /// Return whether Vectorscan is used as the rule's candidate prefilter.
    pub fn vectorscan_compatible(&self) -> bool {
        true
    }

    /// Compile the rule pattern into an anchored regex (matching end-of-input).
    ///
    /// # Example
    ///
    /// ```
    /// # use kingfisher_rules::RuleSyntax;
    /// let r = RuleSyntax {
    ///     name: "Test rule".to_string(),
    ///     id: "test.1".to_string(),
    ///     pattern: r"hello\s*world".to_string(),
    ///     specificity: 0,
    ///     tags: vec![],
    ///     keywords: vec![],
    ///     betterleaks_path_only: false,
    ///     path: None,
    ///     betterleaks_filter: None,
    ///     betterleaks_secret_group: None,
    ///     vectorscan_compatible: true,
    ///     fallbacks: Vec::new(),
    ///     examples: vec![],
    ///     negative_examples: vec![],
    ///     references: vec![],
    ///     min_entropy: 0.0,
    ///     confidence: Default::default(),
    ///     visible: true,
    ///     validation: None,
    ///     revocation: None,
    ///     depends_on_rule: vec![],
    ///     pattern_requirements: None,
    ///     tls_mode: None,
    ///     authoritative: true,
    /// };
    /// assert_eq!(r.as_anchored_regex().unwrap().as_str(), r"hello\s*world$");
    /// ```
    pub fn as_anchored_regex(&self) -> Result<regex::bytes::Regex> {
        Self::build_regex(&format!("{}$", self.uncommented_pattern()))
    }

    /// Compile a regex constrained to the actual end of a candidate window.
    /// Grouping preserves alternatives; `\z` remains exact in multiline mode.
    pub fn as_endpoint_regex(&self) -> Result<regex::bytes::Regex> {
        Self::build_regex(&format!(r"(?:{})\z", self.uncommented_pattern()))
    }

    /// Computes a content-based fingerprint of the rule's pattern.
    pub fn finding_sha1_fingerprint(&self) -> String {
        let hash = xxh3_64(self.pattern.as_bytes());
        format!("{:x}", hash)
    }

    /// Serializes the rule syntax to JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("Serialization of rule syntax should succeed")
    }

    /// Loads rule syntax definitions from a YAML file.
    pub fn from_yaml_file<P: AsRef<Path>>(path: P) -> Result<Vec<Self>> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read file: {}", path.display()))?;
        let parse_doc = |value: serde_json::Value| -> std::result::Result<Vec<RuleSyntax>, String> {
            match value {
                serde_json::Value::Array(arr) => {
                    let mut rules = Vec::with_capacity(arr.len());
                    for item in arr {
                        rules.push(RuleSyntax::from_json_value(item)?);
                    }
                    Ok(rules)
                }
                serde_json::Value::Object(_) => {
                    let mut raw = crate::rules::RawRules::from_json_value(value)?;
                    raw.expand_global_filters();
                    Ok(raw.rules)
                }
                _ => {
                    Err("expected a sequence of rules or a mapping with a `rules` key".to_string())
                }
            }
        };

        let (rules, _) =
            crate::rules::parse_rule_document_with(contents.as_bytes(), false, parse_doc).map_err(
                |(msg, loc)| {
                    let context = loc.map_or(String::new(), |(line, col)| {
                        format!(" at line {line} column {col}")
                    });
                    anyhow!("Failed to parse YAML from {}{}: {}", path.display(), context, msg)
                },
            )?;

        for rule in &rules {
            rule.warn_if_invalid_checksum_templates();
        }
        Ok(rules)
    }

    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "RuleSyntax")?;
        let confidence = match obj.remove("confidence") {
            None => Confidence::default(),
            Some(v) => Confidence::from_json_value(v)?,
        };
        let depends_on_rule = match obj.remove("depends_on_rule") {
            None => Vec::new(),
            Some(serde_json::Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    if item.is_null() {
                        out.push(None);
                    } else {
                        out.push(Some(DependsOnRule::from_json_value(item)?));
                    }
                }
                out
            }
            Some(_) => return Err("expected array for `depends_on_rule`".to_string()),
        };
        Ok(Self {
            name: jv::req_str(&mut obj, "name")?,
            id: jv::req_str(&mut obj, "id")?,
            pattern: jv::req_str(&mut obj, "pattern")?,
            specificity: jv::opt_i64(&mut obj, "specificity", 0)?,
            tags: jv::opt_vec_str(&mut obj, "tags")?,
            keywords: jv::opt_vec_str(&mut obj, "keywords")?,
            betterleaks_path_only: jv::opt_bool(&mut obj, "betterleaks_path_only", false)?,
            path: jv::opt_str(&mut obj, "path")?,
            betterleaks_filter: jv::opt_field(
                &mut obj,
                "betterleaks_filter",
                BetterleaksExpr::from_json_value,
            )?,
            betterleaks_secret_group: jv::opt_usize(&mut obj, "betterleaks_secret_group")?,
            authoritative: jv::opt_bool(&mut obj, "authoritative", true)?,
            vectorscan_compatible: jv::opt_bool(&mut obj, "vectorscan_compatible", true)?,
            min_entropy: jv::opt_f32(&mut obj, "min_entropy", 0.0)?,
            confidence,
            visible: jv::opt_bool(&mut obj, "visible", true)?,
            examples: jv::opt_vec_str(&mut obj, "examples")?,
            negative_examples: jv::opt_vec_str(&mut obj, "negative_examples")?,
            references: jv::opt_vec_str(&mut obj, "references")?,
            validation: jv::opt_field(&mut obj, "validation", Validation::from_json_value)?,
            revocation: jv::opt_field(&mut obj, "revocation", Revocation::from_json_value)?,
            fallbacks: jv::opt_vec(&mut obj, "fallbacks", HttpFallback::from_json_value)?,
            depends_on_rule,
            pattern_requirements: jv::opt_field(
                &mut obj,
                "pattern_requirements",
                PatternRequirements::from_json_value,
            )?,
            tls_mode: jv::opt_field(&mut obj, "tls_mode", TlsMode::from_json_value)?,
        })
    }
}

/// A rule combines its syntactic definition with computed metadata.
#[derive(Serialize, Debug, Clone)]
pub struct Rule {
    pub syntax: RuleSyntax,
    finding_sha1_fingerprint: String,
    min_entropy: f32,
    visible: bool,
    #[serde(skip)]
    allow_internal_ips: bool,
    #[serde(skip)]
    runtime_minimum_confidence: Confidence,
    #[serde(skip)]
    runtime_dependency_helper: bool,
    /// Original runtime and syntax visibility while a static helper threshold hides this rule.
    #[serde(skip)]
    runtime_helper_visibility: Option<(bool, bool)>,
    #[serde(skip)]
    path_regex: OnceLock<(String, Option<regex::bytes::Regex>)>,
    #[serde(skip)]
    keyword_regex: OnceLock<(Vec<String>, Option<aho_corasick::AhoCorasick>)>,
    #[serde(skip)]
    ignore_if_contains_matcher: OnceLock<CachedIgnoreContains>,
}

impl Rule {
    #[inline(never)]
    pub(crate) fn from_json_value(value: serde_json::Value) -> std::result::Result<Self, String> {
        let mut obj = jv::expect_obj(value, "Rule")?;
        Ok(Self {
            syntax: jv::req_field(&mut obj, "syntax", RuleSyntax::from_json_value)?,
            finding_sha1_fingerprint: jv::req_str(&mut obj, "finding_sha1_fingerprint")?,
            min_entropy: jv::req_f32(&mut obj, "min_entropy")?,
            visible: jv::req_bool(&mut obj, "visible")?,
            allow_internal_ips: false,
            runtime_minimum_confidence: Confidence::Low,
            runtime_dependency_helper: false,
            runtime_helper_visibility: None,
            path_regex: OnceLock::new(),
            keyword_regex: OnceLock::new(),
            ignore_if_contains_matcher: OnceLock::new(),
        })
    }
}

impl_deserialize_from_json_value!(
    TlsMode,
    Validation,
    BetterleaksValidation,
    BetterleaksCapabilities,
    BetterleaksAccessMap,
    BetterleaksAccessMapHandler,
    BetterleaksRevocationBindings,
    BetterleaksExpr,
    EthereumValidation,
    Revocation,
    HttpMultiStepRevocation,
    RevocationStep,
    ResponseExtractor,
    DependsOnRule,
    PatternRequirements,
    ChecksumRequirement,
    ChecksumActual,
    HttpValidation,
    HttpFallback,
    HttpValidationAuth,
    OAuth2Config,
    OAuth2PasswordCredentials,
    GrpcValidation,
    GrpcRequest,
    HttpRequest,
    MultipartConfig,
    MultipartPart,
    ReportResponseData,
    ResponseMatcher,
    Confidence,
    RuleSyntax,
    Rule,
);

impl PartialEq for Rule {
    fn eq(&self, other: &Self) -> bool {
        self.syntax == other.syntax
            && self.finding_sha1_fingerprint == other.finding_sha1_fingerprint
            && self.min_entropy == other.min_entropy
            && self.visible == other.visible
            && self.allow_internal_ips == other.allow_internal_ips
            && self.runtime_minimum_confidence == other.runtime_minimum_confidence
            && self.runtime_dependency_helper == other.runtime_dependency_helper
            && self.runtime_helper_visibility == other.runtime_helper_visibility
    }
}

impl Rule {
    /// Constructs a new rule from its syntax.
    pub fn new(syntax: RuleSyntax) -> Self {
        Self {
            finding_sha1_fingerprint: syntax.finding_sha1_fingerprint(),
            min_entropy: syntax.min_entropy,
            visible: syntax.visible,
            allow_internal_ips: false,
            runtime_minimum_confidence: Confidence::Low,
            runtime_dependency_helper: false,
            runtime_helper_visibility: None,
            path_regex: OnceLock::new(),
            keyword_regex: OnceLock::new(),
            ignore_if_contains_matcher: OnceLock::new(),
            syntax,
        }
    }

    fn cached_ignore_if_contains(&self) -> Option<&CachedIgnoreContains> {
        let ignore_terms =
            self.syntax.pattern_requirements.as_ref()?.ignore_if_contains.as_ref()?;
        let cached = self
            .ignore_if_contains_matcher
            .get_or_init(|| CachedIgnoreContains::build(ignore_terms));
        (cached.source_terms == *ignore_terms).then_some(cached)
    }

    /// Validates this rule's `pattern_requirements` using the rule's lazily cached
    /// SIMD `ignore_if_contains` matcher when configured.
    pub fn validate_pattern_requirements(
        &self,
        input: &[u8],
        context: Option<PatternRequirementContext<'_>>,
        respect_ignore_if_contains: bool,
    ) -> PatternValidationResult {
        let Some(reqs) = self.syntax.pattern_requirements.as_ref() else {
            return PatternValidationResult::Passed;
        };
        let cached =
            if respect_ignore_if_contains { self.cached_ignore_if_contains() } else { None };
        reqs.validate_with_cached_ignore(input, context, respect_ignore_if_contains, cached)
    }

    /// Meta-regex counterpart to [`Self::validate_pattern_requirements`].
    pub fn validate_pattern_requirements_meta(
        &self,
        input: &[u8],
        context: Option<MetaPatternRequirementContext<'_>>,
        respect_ignore_if_contains: bool,
    ) -> PatternValidationResult {
        let Some(reqs) = self.syntax.pattern_requirements.as_ref() else {
            return PatternValidationResult::Passed;
        };
        let cached =
            if respect_ignore_if_contains { self.cached_ignore_if_contains() } else { None };
        reqs.validate_meta_with_cached_ignore(input, context, respect_ignore_if_contains, cached)
    }

    /// Returns a reference to the rule's syntax.
    pub fn syntax(&self) -> &RuleSyntax {
        &self.syntax
    }

    /// Whether the loaded Kingfisher YAML requests internal IP access for validation.
    ///
    /// The caller must authorize the request before using it to permit internal destinations.
    pub fn allow_internal_ips(&self) -> bool {
        self.allow_internal_ips
    }

    pub(crate) fn with_allow_internal_ips(mut self, allow: bool) -> Self {
        self.allow_internal_ips = allow;
        self
    }

    /// Return whether this source fragment meets the rule's optional keyword gate.
    pub fn matches_keywords(&self, bytes: &[u8]) -> bool {
        // Most captures contain their own provider keyword. Keep that short check
        // cheap; searching a whole source byte by byte for every candidate is not.
        if bytes.len() <= 256 || self.syntax.keywords.is_empty() {
            return self.matches_keywords_uncached(bytes);
        }
        let (keywords, ascii_ac) = self.keyword_regex.get_or_init(|| {
            let patterns: Vec<&str> = self
                .syntax
                .keywords
                .iter()
                .filter(|keyword| keyword.is_ascii())
                .map(String::as_str)
                .collect();
            let compiled = (!patterns.is_empty())
                .then(|| {
                    aho_corasick::AhoCorasickBuilder::new()
                        .ascii_case_insensitive(true)
                        .build(&patterns)
                        .ok()
                })
                .flatten();
            (self.syntax.keywords.clone(), compiled)
        });
        if keywords == &self.syntax.keywords
            && let Some(matcher) = ascii_ac
        {
            // Preserve the existing Unicode lowercase/lossy-UTF-8 semantics rather
            // than letting Unicode folding widen ASCII-only keyword matches.
            return matcher.is_match(bytes)
                || keywords.iter().filter(|keyword| !keyword.is_ascii()).any(|keyword| {
                    let lower = keyword.to_lowercase();
                    let haystack = String::from_utf8_lossy(bytes).to_lowercase();
                    memchr::memmem::find(haystack.as_bytes(), lower.as_bytes()).is_some()
                });
        }
        // Public syntax can change after the cache is initialized. Compilation
        // limits and mutated keywords must retain the original matching behavior.
        self.matches_keywords_uncached(bytes)
    }

    fn matches_keywords_uncached(&self, bytes: &[u8]) -> bool {
        self.syntax.keywords.is_empty()
            || self.syntax.keywords.iter().any(|keyword| {
                if keyword.is_empty() {
                    return true;
                }
                if keyword.is_ascii() {
                    crate::betterleaks_filter::ascii_contains_ignore_case(bytes, keyword.as_bytes())
                } else {
                    let lower = keyword.to_lowercase();
                    let haystack = String::from_utf8_lossy(bytes).to_lowercase();
                    memchr::memmem::find(haystack.as_bytes(), lower.as_bytes()).is_some()
                }
            })
    }

    /// Returns the JSON representation of the rule's syntax.
    pub fn json_syntax(&self) -> String {
        self.syntax.to_json()
    }

    /// Returns the rule's computed fingerprint.
    pub fn finding_sha1_fingerprint(&self) -> &str {
        &self.finding_sha1_fingerprint
    }

    /// Returns the human-readable name of the rule.
    pub fn name(&self) -> &str {
        &self.syntax.name
    }

    /// Returns the unique identifier of the rule.
    pub fn id(&self) -> &str {
        &self.syntax.id
    }

    /// Returns the rule's minimum entropy requirement.
    pub fn min_entropy(&self) -> f32 {
        self.min_entropy
    }

    /// Updates the rule's minimum entropy value.
    ///
    /// Returns an error if the new value is negative.
    pub fn set_entropy(&mut self, new_entropy: f32) -> Result<()> {
        if new_entropy < 0.0 {
            return Err(anyhow!("Entropy value cannot be negative"));
        }
        self.min_entropy = new_entropy;
        self.syntax.min_entropy = new_entropy;
        Ok(())
    }

    /// Returns whether the rule is visible.
    pub fn visible(&self) -> bool {
        self.visible
    }

    /// Returns the confidence level of the rule.
    pub fn confidence(&self) -> Confidence {
        self.syntax.confidence
    }

    /// Configure a static confidence threshold after rule selection has resolved helpers.
    ///
    /// Helper-only hiding is reversed when reconfigured; explicit reporting suppression is not.
    pub fn set_runtime_confidence_filter(
        &mut self,
        minimum_confidence: Confidence,
        dependency_helper: bool,
    ) {
        if let Some((visible, syntax_visible)) = self.runtime_helper_visibility.take() {
            self.visible = visible;
            self.syntax.visible = syntax_visible;
        }
        self.runtime_minimum_confidence = minimum_confidence;
        self.runtime_dependency_helper = dependency_helper;
        if dependency_helper && !self.confidence().is_at_least(&minimum_confidence) {
            self.runtime_helper_visibility = Some((self.visible, self.syntax.visible));
            self.visible = false;
            self.syntax.visible = false;
        }
    }

    /// Compatibility wrapper using only the rule's configured confidence.
    ///
    /// The supplied legacy effective confidence is ignored.
    #[deprecated(
        note = "Confidence is static; use confidence(), runtime_minimum_confidence(), and is_runtime_dependency_helper()"
    )]
    pub fn accepts_effective_confidence(&self, _confidence: Confidence) -> bool {
        self.runtime_dependency_helper
            || self.confidence().is_at_least(&self.runtime_minimum_confidence)
    }

    /// Compatibility wrapper using only the rule's configured reporting threshold.
    ///
    /// The supplied legacy effective confidence is ignored.
    #[deprecated(
        note = "Confidence is static; compare confidence() with runtime_minimum_confidence()"
    )]
    pub fn reports_effective_confidence(&self, _confidence: Confidence) -> bool {
        self.confidence().is_at_least(&self.runtime_minimum_confidence)
    }

    /// Return whether this rule was included to support another selected rule.
    pub fn is_runtime_dependency_helper(&self) -> bool {
        self.runtime_dependency_helper
    }

    /// Return the scan-time minimum confidence configured by the rule loader.
    pub fn runtime_minimum_confidence(&self) -> Confidence {
        self.runtime_minimum_confidence
    }

    /// Permanently keep a match available for association without reporting it as a finding.
    pub fn suppress_runtime_reporting(&mut self) {
        self.runtime_helper_visibility = None;
        self.visible = false;
        self.syntax.visible = false;
    }

    /// Returns the character requirements for this rule, if any.
    pub fn pattern_requirements(&self) -> Option<&PatternRequirements> {
        self.syntax.pattern_requirements.as_ref()
    }

    /// Validate and populate the cached path regex so startup does not discard
    /// a compiled regex only to recompile it on first match.
    pub(crate) fn validate_and_cache_path_regex(&self) -> Result<()> {
        let Some(pattern) = self.syntax.path.as_deref() else {
            return Ok(());
        };
        if let Some((cached_pattern, cached_regex)) = self.path_regex.get()
            && cached_pattern == pattern
        {
            return if cached_regex.is_some() {
                Ok(())
            } else {
                RuleSyntax::build_path_regex(pattern).map(|_| ())
            };
        }
        let regex = RuleSyntax::build_path_regex(pattern)?;
        let _ = self.path_regex.set((pattern.to_owned(), Some(regex)));
        Ok(())
    }

    /// Return whether this rule is eligible for the supplied source path.
    pub fn matches_path(&self, path: &str) -> bool {
        let Some(pattern) = self.syntax.path.as_deref() else {
            return true;
        };
        let (cached_pattern, regex) = self
            .path_regex
            .get_or_init(|| (pattern.to_owned(), RuleSyntax::build_path_regex(pattern).ok()));
        if cached_pattern != pattern {
            // Syntax is public and can be changed after the cache is initialized.
            // Preserve that behavior rather than using a stale compiled restriction.
            return self.syntax.matches_path(path);
        }
        regex.as_ref().is_some_and(|regex| regex.is_match(path.as_bytes()))
    }

    /// Return the imported Betterleaks filter expression, if present.
    pub fn betterleaks_filter(&self) -> Option<&BetterleaksExpr> {
        self.syntax.betterleaks_filter()
    }

    /// Return the Betterleaks capture selector, if this is an imported Betterleaks rule.
    pub fn betterleaks_secret_group(&self) -> Option<usize> {
        self.syntax.betterleaks_secret_group()
    }

    /// Return whether Vectorscan is used as the rule's candidate prefilter.
    pub fn vectorscan_compatible(&self) -> bool {
        self.syntax.vectorscan_compatible()
    }

    /// Returns the TLS mode for this rule, if specified.
    pub fn tls_mode(&self) -> Option<TlsMode> {
        self.syntax.tls_mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated, reason = "the compatibility wrappers must remain callable")]
    fn legacy_confidence_wrappers_use_only_configured_confidence() {
        for configured in [Confidence::Low, Confidence::Medium, Confidence::High] {
            let mut syntax = RuleSyntax::new("acme.static", "Static confidence fixture", "token");
            syntax.confidence = configured;
            let mut rule = Rule::new(syntax);
            rule.set_runtime_confidence_filter(Confidence::Medium, false);
            for legacy in [Confidence::Low, Confidence::Medium, Confidence::High] {
                let selected = configured.is_at_least(&Confidence::Medium);
                assert_eq!(rule.accepts_effective_confidence(legacy), selected);
                assert_eq!(rule.reports_effective_confidence(legacy), selected);
                assert_eq!(rule.confidence(), configured);
            }
        }
    }

    #[test]
    fn below_threshold_helpers_are_hidden_without_changing_configured_confidence() {
        let mut syntax = RuleSyntax::new("acme.helper", "Helper fixture", "token");
        syntax.confidence = Confidence::Low;
        let mut rule = Rule::new(syntax);
        rule.set_runtime_confidence_filter(Confidence::Medium, true);
        assert_eq!(rule.confidence(), Confidence::Low);
        assert_eq!(rule.runtime_minimum_confidence(), Confidence::Medium);
        assert!(rule.is_runtime_dependency_helper());
        assert!(!rule.visible());
        assert!(!rule.syntax().visible);
        assert!(!rule.confidence().is_at_least(&rule.runtime_minimum_confidence()));
        assert_eq!(rule.clone(), rule);
    }

    #[test]
    fn reportable_helpers_keep_their_configured_visibility() {
        for visible in [false, true] {
            let mut syntax = RuleSyntax::new("acme.helper", "Helper fixture", "token");
            syntax.confidence = Confidence::High;
            syntax.visible = visible;
            let mut rule = Rule::new(syntax);
            rule.set_runtime_confidence_filter(Confidence::High, true);
            assert_eq!(rule.visible(), visible);
            assert_eq!(rule.syntax().visible, visible);
            assert_eq!(rule.confidence(), Confidence::High);
            assert!(rule.confidence().is_at_least(&rule.runtime_minimum_confidence()));
        }
    }

    #[test]
    fn helper_reconfiguration_restores_both_original_visibility_flags() {
        for visible in [false, true] {
            for syntax_visible in [false, true] {
                let mut syntax = RuleSyntax::new("acme.helper", "Helper fixture", "token");
                syntax.confidence = Confidence::Low;
                syntax.visible = visible;
                let mut original = Rule::new(syntax);
                original.syntax.visible = syntax_visible;
                for (minimum, helper) in
                    [(Confidence::Low, false), (Confidence::Low, true), (Confidence::High, false)]
                {
                    let mut rule = original.clone();
                    rule.set_runtime_confidence_filter(Confidence::High, true);
                    assert!(!rule.visible());
                    assert!(!rule.syntax().visible);
                    rule.set_runtime_confidence_filter(minimum, helper);
                    assert_eq!(rule.visible(), visible);
                    assert_eq!(rule.syntax().visible, syntax_visible);
                    assert_eq!(rule.confidence(), Confidence::Low);
                    assert_eq!(rule.runtime_minimum_confidence(), minimum);
                    assert_eq!(rule.is_runtime_dependency_helper(), helper);
                    assert!(rule.runtime_helper_visibility.is_none());
                }
            }
        }
    }

    #[test]
    fn repeated_helper_configuration_preserves_original_visibility() {
        let mut syntax = RuleSyntax::new("acme.helper", "Helper fixture", "token");
        syntax.confidence = Confidence::Low;
        let mut rule = Rule::new(syntax);
        let original = rule.clone();
        for minimum in [Confidence::High, Confidence::Medium, Confidence::Medium, Confidence::High]
        {
            rule.set_runtime_confidence_filter(minimum, true);
            assert!(!rule.visible());
            assert!(!rule.syntax().visible);
        }
        rule.set_runtime_confidence_filter(Confidence::Low, false);
        assert_eq!(rule, original);
        assert!(rule.visible());
        assert!(rule.syntax().visible);
    }

    #[test]
    fn permanent_suppression_survives_helper_reconfiguration() {
        for helper_first in [false, true] {
            let mut syntax = RuleSyntax::new("acme.helper", "Helper fixture", "token");
            syntax.confidence = Confidence::Low;
            let mut rule = Rule::new(syntax);
            if helper_first {
                rule.set_runtime_confidence_filter(Confidence::High, true);
            }
            rule.suppress_runtime_reporting();
            assert!(rule.runtime_helper_visibility.is_none());
            for (minimum, helper) in
                [(Confidence::Low, false), (Confidence::High, true), (Confidence::Low, false)]
            {
                rule.set_runtime_confidence_filter(minimum, helper);
                assert!(!rule.visible());
                assert!(!rule.syntax().visible);
            }
        }
    }

    #[test]
    fn cloned_hidden_helpers_restore_visibility_independently() {
        let mut syntax = RuleSyntax::new("acme.helper", "Helper fixture", "token");
        syntax.confidence = Confidence::Low;
        let mut rule = Rule::new(syntax);
        rule.set_runtime_confidence_filter(Confidence::High, true);
        let mut cloned = rule.clone();
        assert_eq!(rule, cloned);
        cloned.set_runtime_confidence_filter(Confidence::Low, false);
        assert!(cloned.visible());
        assert!(cloned.syntax().visible);
        assert!(!rule.visible());
        assert!(!rule.syntax().visible);
        assert!(rule.is_runtime_dependency_helper());
        cloned.suppress_runtime_reporting();
        rule.set_runtime_confidence_filter(Confidence::Low, false);
        assert!(rule.visible());
        assert!(rule.syntax().visible);
        assert!(!cloned.visible());
        assert!(!cloned.syntax().visible);
    }

    #[test]
    fn helper_visibility_snapshot_affects_equality_but_not_serialization() {
        let mut syntax = RuleSyntax::new("acme.helper", "Helper fixture", "token");
        syntax.confidence = Confidence::Low;
        let original = Rule::new(syntax);
        assert!(original.runtime_helper_visibility.is_none());
        let mut temporary = original.clone();
        temporary.set_runtime_confidence_filter(Confidence::High, true);
        let mut permanent = original.clone();
        permanent.suppress_runtime_reporting();
        permanent.set_runtime_confidence_filter(Confidence::High, true);
        assert_eq!(temporary.syntax(), permanent.syntax());
        assert_eq!(temporary.visible(), permanent.visible());
        assert_ne!(temporary, permanent);
        let serialized = serde_json::to_value(&temporary).unwrap();
        assert_eq!(serialized, serde_json::to_value(&permanent).unwrap());
        assert!(serialized.get("runtime_helper_visibility").is_none());
        let mut restored: Rule = serde_json::from_value(serialized).unwrap();
        assert!(restored.runtime_helper_visibility.is_none());
        let mut expected = original;
        expected.suppress_runtime_reporting();
        assert_eq!(restored, expected);
        restored.set_runtime_confidence_filter(Confidence::Low, false);
        assert!(!restored.visible());
        assert!(!restored.syntax().visible);
    }

    #[test]
    fn runtime_path_regex_is_cached_without_changing_serialization_or_equality() {
        let mut syntax = RuleSyntax::new("acme.path", "Path fixture", "token");
        syntax.path = Some(r"(?i)\.pem$".into());
        let rule = Rule::new(syntax);
        let cold = rule.clone();
        let serialized = serde_json::to_value(&rule).unwrap();
        assert!(rule.path_regex.get().is_none());
        for _ in 0..1000 {
            assert!(rule.matches_path("private.PEM"));
            assert!(!rule.matches_path("source.rs"));
        }
        let (pattern, compiled) = rule.path_regex.get().expect("path regex was cached");
        assert_eq!(pattern, r"(?i)\.pem$");
        assert!(compiled.is_some());
        assert_eq!(rule, cold);
        assert_eq!(rule, rule.clone());
        assert_eq!(serde_json::to_value(&rule).unwrap(), serialized);
        let restored: Rule = serde_json::from_value(serialized).unwrap();
        assert_eq!(rule, restored);
        assert!(restored.path_regex.get().is_none());
        assert!(restored.matches_path("private.pem"));
    }

    #[test]
    fn runtime_path_cache_preserves_invalid_and_mutated_path_restrictions() {
        let mut rule = Rule::new(RuleSyntax::new("acme.path", "Path fixture", "token"));
        assert!(rule.matches_path("anywhere"));
        assert!(rule.path_regex.get().is_none());
        rule.syntax.path = Some("[".into());
        assert!(!rule.matches_path("anywhere"));
        assert!(!rule.matches_path("another"));
        assert!(rule.path_regex.get().unwrap().1.is_none());
        rule.syntax.path = Some(r"\.key$".into());
        assert!(rule.matches_path("private.key"));
        assert!(!rule.matches_path("source.rs"));
        rule.syntax.path = None;
        assert!(rule.matches_path("anywhere"));
    }

    #[test]
    fn candidate_keywords_support_ascii_and_unicode_case_folding() {
        let mut syntax = RuleSyntax::new("acme.keyword", "Keyword", "token");
        assert!(Rule::new(syntax.clone()).matches_keywords(b""));
        syntax.keywords = vec!["Provider".into(), "CAFÉ".into()];
        let rule = Rule::new(syntax);
        assert!(rule.matches_keywords(b"pRoViDeR"));
        assert!(rule.matches_keywords("café".as_bytes()));
        assert!(!rule.matches_keywords(b"unrelated"));
    }

    #[test]
    fn large_source_keyword_search_preserves_literal_and_case_folding_semantics() {
        for keywords in [
            vec!["Provider", "CAFÉ"],
            vec!["[literal]+.*", "k"],
            vec!["�", "ASCII"],
            vec![""],
            vec!["CAFÉ"],
        ] {
            let mut syntax = RuleSyntax::new("acme.keyword", "Keyword", "token");
            syntax.keywords = keywords.into_iter().map(str::to_owned).collect();
            let rule = Rule::new(syntax);
            for value in [
                b"pRoViDeR".as_slice(),
                "café".as_bytes(),
                b"[LITERAL]+.*",
                b"LITERALxxxxx",
                "K".as_bytes(),
                b"\xffASCII",
                b"\xff",
                b"unrelated",
            ] {
                let bytes = [vec![b' '; 4096], value.to_vec()].concat();
                assert_eq!(rule.matches_keywords(&bytes), rule.matches_keywords_uncached(&bytes));
            }
        }
    }

    #[test]
    fn runtime_keyword_cache_preserves_serialization_equality_and_mutated_keywords() {
        let mut syntax = RuleSyntax::new("acme.keyword", "Keyword", "token");
        syntax.keywords = vec!["provider".into()];
        let mut rule = Rule::new(syntax);
        let cold = rule.clone();
        let serialized = serde_json::to_value(&rule).unwrap();
        let bytes = [vec![b' '; 4096], b"PROVIDER".to_vec()].concat();
        assert!(rule.matches_keywords(&bytes));
        assert!(rule.keyword_regex.get().unwrap().1.is_some());
        assert_eq!(rule, cold);
        assert_eq!(rule, rule.clone());
        assert_eq!(serde_json::to_value(&rule).unwrap(), serialized);
        let restored: Rule = serde_json::from_value(serialized).unwrap();
        assert!(restored.keyword_regex.get().is_none());
        assert!(restored.matches_keywords(&bytes));
        rule.syntax.keywords = vec!["replacement".into()];
        assert!(!rule.matches_keywords(&bytes));
        let replacement = [vec![b' '; 4096], b"REPLACEMENT".to_vec()].concat();
        assert!(rule.matches_keywords(&replacement));
        rule.syntax.keywords.clear();
        assert!(rule.matches_keywords(&bytes));
    }

    #[test]
    fn betterleaks_env_inputs_collect_only_literal_get_calls() {
        let program: BetterleaksValidation = serde_json::from_value(serde_json::json!({
            "expression": r#"
                let dynamic = "DYNAMIC";
                [env.get("Z_ADMIN"), env.get("A_ID"), env.get("Z_ADMIN"),
                 env.get(dynamic), env.get("COMPUTED" + "_NAME"),
                 env.getOrDefault("OPTIONAL", "fallback"), other.get("OTHER"),
                 "env.get(\"STRING_ONLY\")", false ? env.get("BRANCH_INPUT") : ""]
            "#,
            "analyze": "env.get('ANALYZE_ONLY')"
        }))
        .unwrap();
        assert_eq!(
            program.expression.env_input_vars().into_iter().collect::<Vec<_>>(),
            ["A_ID", "BRANCH_INPUT", "Z_ADMIN"]
        );
    }

    #[test]
    fn betterleaks_env_inputs_traverse_nested_expression_nodes() {
        let cases: &[(&str, &[&str])] = &[
            (
                "let admin = env.get('LET'); !env.get('UNARY') && (env.get('COND') ? env.get('YES') : env.get('NO'))",
                &["COND", "LET", "NO", "UNARY", "YES"],
            ),
            ("{'entry': [env.get('ARRAY')]}[env.get('MEMBER')]", &["ARRAY", "MEMBER"]),
            ("env.get('NODE')[env.get('FROM'):env.get('TO')]", &["FROM", "NODE", "TO"]),
            ("map([1], env.get('PREDICATE'))", &["PREDICATE"]),
            ("http.get(env.get('CALL_ARGUMENT'))", &["CALL_ARGUMENT"]),
            ("env.get(env.get('DYNAMIC_ARGUMENT'))", &["DYNAMIC_ARGUMENT"]),
            ("env.get('CHAIN')?.field", &["CHAIN"]),
        ];
        for (source, expected) in cases {
            let program: BetterleaksValidation =
                serde_json::from_value(serde_json::json!({"expression": source})).unwrap();
            assert_eq!(
                program.expression.env_input_vars().into_iter().collect::<Vec<_>>(),
                *expected,
                "{source}"
            );
        }
    }

    #[test]
    fn custom_yaml_betterleaks_programs_accept_source_and_round_trip_as_ast() {
        let yaml = r#"
type: Betterleaks
content:
  expression: 'let r = http.get("https://example.invalid"); r.status == 200 ? {"result": "valid"} : validate.unknown(r)'
  analyze: 'analysis.capabilities({"read": true})'
"#;
        let validation: Validation = yaml_serde::from_str(yaml).unwrap();
        let Validation::Betterleaks(program) = &validation else { panic!("wrong validator") };
        assert!(matches!(program.expression, BetterleaksExpr::VariableDeclarator { .. }));
        assert!(program.analyze.is_some());
        let ast_yaml = yaml_serde::to_string(&validation).unwrap();
        assert_eq!(yaml_serde::from_str::<Validation>(&ast_yaml).unwrap(), validation);
        let revocation: Revocation = yaml_serde::from_str("type: Betterleaks\ncontent:\n  expression: 'let r = http.delete(\"https://example.invalid\"); r.status == 204 ? {\"result\": \"revoked\"} : revoke.unknown(r)'\n").unwrap();
        assert!(matches!(revocation, Revocation::Betterleaks(_)));
        assert!(
            yaml_serde::from_str::<Validation>(
                "type: Betterleaks\ncontent:\n  expression: 'let broken ='\n"
            )
            .is_err()
        );
    }

    #[test]
    fn http_url_strings_and_fallback_lists_round_trip_without_changing_other_request_fields() {
        for url in [
            serde_json::json!("https://primary.example/identity"),
            serde_json::json!([
                "https://primary.example/identity",
                "https://secondary.example/identity",
                "{{ THIRD_ENDPOINT }}/identity"
            ]),
        ] {
            let definition = serde_json::json!({
                "method": "POST", "url": url,
                "headers": {"Authorization": "Bearer {{ TOKEN }}"},
                "body": "{{ TOKEN }}", "multipart": null,
                "response_matcher": [{"type": "StatusMatch", "status": [200],
                    "match_all_status": false, "negative": false}],
                "response_is_html": true
            });
            let request: HttpRequest = serde_json::from_value(definition.clone()).unwrap();
            assert_eq!(serde_json::to_value(&request).unwrap(), definition);
            let yaml = yaml_serde::to_string(&request).unwrap();
            assert_eq!(yaml_serde::from_str::<HttpRequest>(&yaml).unwrap(), request);
        }
    }

    #[test]
    fn http_url_lists_reject_empty_non_string_and_blank_endpoints() {
        for url in [
            serde_json::json!([]),
            serde_json::json!(["https://primary.example", "  "]),
            serde_json::json!(["https://primary.example", 42]),
        ] {
            assert!(
                serde_json::from_value::<HttpRequest>(serde_json::json!({
                    "method": "GET", "url": url
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn http_url_list_with_one_endpoint_preserves_scalar_request_behavior() {
        let request: HttpRequest =
            yaml_serde::from_str("method: GET\nurl:\n  - https://primary.example/identity\n")
                .unwrap();
        assert_eq!(request.url, "https://primary.example/identity");
        assert!(request.fallback_urls.is_empty());
        assert_eq!(request.urls().collect::<Vec<_>>(), ["https://primary.example/identity"]);
        assert!(serde_json::to_value(&request).unwrap()["url"].is_string());
    }
    use regex::bytes::Regex as BytesRegex;

    #[test]
    fn http_revocation_rejects_oauth2_auth_during_deserialization() {
        let password = "operator-password-secret";
        let client_secret = "operator-client-secret";
        for auth in [
            serde_json::json!({"oauth2": {
                "token_endpoint": "https://idp.example.com/token",
                "ropc": {"username": "operator", "password": password,
                         "client_id": "scanner", "client_secret": client_secret}
            }}),
            // Malformed auth must be rejected without reporting any of its values.
            serde_json::json!({"oauth2": {"ropc": {
                "password": [password], "client_secret": {"secret": client_secret}
            }}}),
        ] {
            let definition = serde_json::json!({"type": "Http", "content": {
                "auth": auth,
                "request": {"method": "DELETE", "url": "https://api.example.com/token",
                    "response_matcher": [{"type": "StatusMatch", "status": [204]}]}
            }});
            let json_error = serde_json::from_value::<Revocation>(definition.clone()).unwrap_err();
            let yaml = yaml_serde::to_string(&definition).unwrap();
            let yaml_error = yaml_serde::from_str::<Revocation>(&yaml).unwrap_err();
            for error in [json_error.to_string(), yaml_error.to_string()] {
                assert!(error.contains("OAuth2 auth is supported for validation only"));
                assert!(!error.contains(password));
                assert!(!error.contains(client_secret));
            }
            let document = serde_json::json!({"rules": [{
                "id": "acme.revocation-auth", "name": "Revocation auth fixture",
                "pattern": "(synthetic-secret)", "revocation": definition
            }]});
            let yaml = yaml_serde::to_string(&document).unwrap();
            let error = crate::Rules::from_paths_and_contents(
                [(Path::new("revocation-auth.yml"), yaml.as_bytes())],
                Confidence::Low,
            )
            .err()
            .expect("unsupported auth must fail during rule loading");
            assert!(!error.to_string().contains(password));
            assert!(!error.to_string().contains(client_secret));
        }
    }

    #[test]
    fn supported_revocation_definitions_preserve_defaults_and_round_trip() {
        for definition in [
            serde_json::json!({"type": "AWS"}),
            serde_json::json!({"type": "GCP"}),
            serde_json::json!({"type": "Http", "content": {
                "request": {"method": "DELETE", "url": "https://api.example.com/token"}
            }}),
            serde_json::json!({"type": "Http", "content": {
                "auth": null,
                "request": {"method": "DELETE", "url": "https://api.example.com/token"}
            }}),
            serde_json::json!({"type": "HttpMultiStep", "content": {"steps": [{
                "request": {"method": "DELETE", "url": "https://api.example.com/token"}
            }]}}),
        ] {
            let revocation: Revocation = serde_json::from_value(definition).unwrap();
            let serialized = serde_json::to_value(&revocation).unwrap();
            assert_eq!(serde_json::from_value::<Revocation>(serialized).unwrap(), revocation);
            let yaml = yaml_serde::to_string(&revocation).unwrap();
            assert_eq!(yaml_serde::from_str::<Revocation>(&yaml).unwrap(), revocation);
            if let Revocation::Http(http) = revocation {
                assert!(http.auth.is_none());
                assert!(http.multipart.is_none());
                assert!(http.request.headers.is_empty());
                assert!(!http.request.response_is_html);
            }
        }
    }

    #[test]
    fn oauth2_inspection_redacts_literals_without_changing_lossless_serialization() {
        for credentials in [
            serde_json::json!({"username": "operator-user-secret", "password": "operator-password-secret",
                "client_id": "scanner", "client_secret": "operator-client-secret"}),
            serde_json::json!({"username_env": "KF_OPERATOR_USERNAME", "password_env": "KF_OPERATOR_PASSWORD",
                "client_id": "scanner", "client_secret_env": "KF_OPERATOR_CLIENT_SECRET"}),
        ] {
            let validation: Validation = serde_json::from_value(serde_json::json!({
                "type": "Http", "content": {
                    "auth": {"oauth2": {"token_endpoint": "https://idp.example.com/token", "ropc": credentials}},
                    "request": {"method": "GET", "url": "https://verifier.example.com/verify"}
                }
            })).unwrap();
            let original = serde_json::to_value(&validation).unwrap();
            let inspected = validation.redacted_for_inspection();
            let redacted = serde_json::to_value(&inspected).unwrap();
            let credentials = &redacted["content"]["auth"]["oauth2"]["ropc"];
            for field in ["username", "password", "client_secret"] {
                let expected = if original["content"]["auth"]["oauth2"]["ropc"][field].is_null() {
                    serde_json::Value::Null
                } else {
                    serde_json::json!("[REDACTED]")
                };
                assert_eq!(credentials[field], expected);
            }
            for field in ["username_env", "password_env", "client_secret_env", "client_id", "scope"]
            {
                assert_eq!(
                    credentials[field],
                    original["content"]["auth"]["oauth2"]["ropc"][field]
                );
            }
            assert_eq!(redacted["content"]["auth"]["oauth2"]["token_header"], "Authorization");
            assert_eq!(serde_json::to_value(&validation).unwrap(), original);
            assert_eq!(serde_json::from_value::<Validation>(original).unwrap(), validation);
        }
    }

    #[test]
    fn test_pattern_requirements_digits() {
        let reqs = PatternRequirements {
            min_digits: Some(2),
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: None,
            checksum: None,
        };

        // Should pass: has 3 digits
        assert!(matches!(reqs.validate(b"abc123def", None, true), PatternValidationResult::Passed));

        // Should fail: only 1 digit
        assert!(matches!(reqs.validate(b"abc1def", None, true), PatternValidationResult::Failed));

        // Should fail: no digits
        assert!(matches!(reqs.validate(b"abcdef", None, true), PatternValidationResult::Failed));
    }

    #[test]
    fn test_pattern_requirements_checksum() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: None,
            checksum: Some(ChecksumRequirement {
                actual: ChecksumActual {
                    template: "{{ MATCH | suffix: 6 }}".to_string(),
                    requires_capture: Some("checksum".to_string()),
                },
                expected: "{{ BODY | crc32 | base62: 6 }}".to_string(),
                skip_if_missing: true,
            }),
        };

        let token = b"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";
        let regex =
            BytesRegex::new(r"(?x) ghp_(?P<body>[A-Za-z0-9]{30})(?P<checksum>[A-Za-z0-9]{6})")
                .unwrap();
        let captures = regex.captures(token).expect("token should match");
        assert!(matches!(
            reqs.validate(
                token,
                Some(PatternRequirementContext {
                    regex: &regex,
                    captures: &captures,
                    full_match: token
                }),
                true
            ),
            PatternValidationResult::Passed
        ));

        let mut invalid = token.to_vec();
        *invalid.last_mut().unwrap() = b'0';
        let captures_invalid =
            regex.captures(&invalid).expect("invalid token should still match pattern");
        assert!(matches!(
            reqs.validate(
                &invalid,
                Some(PatternRequirementContext {
                    regex: &regex,
                    captures: &captures_invalid,
                    full_match: &invalid,
                }),
                true
            ),
            PatternValidationResult::FailedChecksum { .. }
        ));

        let legacy = b"ghp_legacy_token";
        assert!(matches!(reqs.validate(legacy, None, true), PatternValidationResult::Passed));
    }

    #[test]
    fn invalid_checksum_templates_do_not_prevent_other_rules_from_loading() {
        use crate::{Rules, RulesDatabase};

        let source = r#"
rules:
  - id: custom.checksum
    name: Checksum fixture
    pattern: '(test)'
    pattern_requirements:
      checksum:
        actual:
          template: '{{ MATCH | sha384 | sha512 }}'
        expected: '{{ MATCH | hmac_sha512: "test" }}'
  - id: custom.other
    name: Other fixture
    pattern: '(other)'
"#;
        let load = |source: &str| {
            Rules::from_paths_and_contents(
                [(Path::new("checksum.yml"), source.as_bytes())],
                Confidence::Low,
            )
        };
        let rules = load(source).unwrap();
        let check = rules.rules["custom.checksum"]
            .pattern_requirements
            .as_ref()
            .unwrap()
            .checksum
            .as_ref()
            .unwrap();
        let globals = object!({"MATCH": "test"});
        for template in [&check.actual.template, &check.expected] {
            assert!(!render_pattern_requirement_template(template, &globals).unwrap().is_empty());
        }
        assert!(RulesDatabase::from_rule_collection(rules).is_ok());

        for filter in ["sha384", "hmac_sha512"] {
            let invalid = source.replace(filter, "unknown_filter");
            let rules = load(&invalid).unwrap();
            assert!(rules.rules.contains_key("custom.other"));
            assert!(rules.rules.contains_key("custom.checksum"));
            assert!(RulesDatabase::from_rule_collection(rules).is_ok());
        }
    }

    #[test]
    fn pattern_requirement_templates_reject_crypto_filters_without_leaking_inputs() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let marker = "checksum-private-key-marker";
        let encoded = STANDARD.encode(marker);
        let globals = object!({"MATCH": encoded.clone(), "PRIVATE": marker});
        // Checksums run per match during scanning; expensive or nondeterministic crypto
        // filters are not registered for them at all.
        for source in [
            "{{ MATCH | ed25519_public_key }}".to_string(),
            "{{ '' | ed25519_sign: PRIVATE }}".to_string(),
            format!("{{{{ '' | ecdsa_sign: '{encoded}', 'P-256' }}}}"),
            "{{ '' | random_bytes: 16 }}".to_string(),
            "{{ MATCH | pbkdf2_sha256: '', 1000000, 1 }}".to_string(),
        ] {
            let error = render_pattern_requirement_template(&source, &globals).unwrap_err();
            assert_eq!(error, "Failed to parse checksum template");
            assert!(!error.contains(marker));
            assert!(!error.contains(&encoded));
        }
        let source = format!("{{{{ '{marker}' | nonexistent_filter }}}}");
        let error = render_pattern_requirement_template(&source, &globals).unwrap_err();
        assert_eq!(error, "Failed to parse checksum template");
        assert!(!error.contains(marker));

        let regex = BytesRegex::new(r"(.+)").unwrap();
        let token = encoded.as_bytes();
        let captures = regex.captures(token).unwrap();
        let invalid = "{{ MATCH | ed25519_public_key }}";
        for (actual, expected) in [(invalid, ""), ("", invalid)] {
            let reqs = PatternRequirements {
                min_digits: None,
                min_uppercase: None,
                min_lowercase: None,
                min_special_chars: None,
                special_chars: None,
                ignore_if_contains: None,
                checksum: Some(ChecksumRequirement {
                    actual: ChecksumActual { template: actual.into(), requires_capture: None },
                    expected: expected.into(),
                    skip_if_missing: false,
                }),
            };
            assert_eq!(
                reqs.validate(
                    token,
                    Some(PatternRequirementContext {
                        regex: &regex,
                        captures: &captures,
                        full_match: token
                    }),
                    true,
                ),
                PatternValidationResult::Failed,
            );
        }
    }

    #[test]
    fn test_pattern_requirements_uppercase() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: Some(2),
            min_lowercase: None,
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: None,
            checksum: None,
        };

        // Should pass: has 3 uppercase
        assert!(matches!(reqs.validate(b"ABCdef", None, true), PatternValidationResult::Passed));

        // Should fail: only 1 uppercase
        assert!(matches!(reqs.validate(b"Adef", None, true), PatternValidationResult::Failed));

        // Should fail: no uppercase
        assert!(matches!(reqs.validate(b"abcdef", None, true), PatternValidationResult::Failed));
    }

    #[test]
    fn test_pattern_requirements_lowercase() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: Some(2),
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: None,
            checksum: None,
        };

        // Should pass: has 3 lowercase
        assert!(matches!(reqs.validate(b"ABCdef", None, true), PatternValidationResult::Passed));

        // Should fail: only 1 lowercase
        assert!(matches!(reqs.validate(b"ABCd", None, true), PatternValidationResult::Failed));

        // Should fail: no lowercase
        assert!(matches!(reqs.validate(b"ABC123", None, true), PatternValidationResult::Failed));
    }

    #[test]
    fn test_pattern_requirements_special_chars() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: Some(2),
            special_chars: None, // uses default
            ignore_if_contains: None,
            checksum: None,
        };

        // Should pass: has 2 special chars
        assert!(matches!(reqs.validate(b"abc!@def", None, true), PatternValidationResult::Passed));

        // Should fail: only 1 special char
        assert!(matches!(reqs.validate(b"abc!def", None, true), PatternValidationResult::Failed));

        // Should fail: no special chars
        assert!(matches!(reqs.validate(b"abcdef", None, true), PatternValidationResult::Failed));
    }

    #[test]
    fn test_pattern_requirements_custom_special_chars() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: Some(2),
            special_chars: Some("$%^".to_string()),
            ignore_if_contains: None,
            checksum: None,
        };

        // Should pass: has 2 custom special chars
        assert!(matches!(reqs.validate(b"abc$%def", None, true), PatternValidationResult::Passed));

        // Should fail: has special chars but not the custom ones
        assert!(matches!(reqs.validate(b"abc!@def", None, true), PatternValidationResult::Failed));

        // Should fail: only 1 custom special char
        assert!(matches!(reqs.validate(b"abc$def", None, true), PatternValidationResult::Failed));
    }

    #[test]
    fn test_pattern_requirements_combined() {
        let reqs = PatternRequirements {
            min_digits: Some(1),
            min_uppercase: Some(1),
            min_lowercase: Some(1),
            min_special_chars: Some(1),
            special_chars: None,
            ignore_if_contains: None,
            checksum: None,
        };

        // Should pass: has all requirements
        assert!(matches!(reqs.validate(b"Abc1!", None, true), PatternValidationResult::Passed));

        // Should fail: missing digit
        assert!(matches!(reqs.validate(b"Abc!", None, true), PatternValidationResult::Failed));

        // Should fail: missing uppercase
        assert!(matches!(reqs.validate(b"abc1!", None, true), PatternValidationResult::Failed));

        // Should fail: missing lowercase
        assert!(matches!(reqs.validate(b"ABC1!", None, true), PatternValidationResult::Failed));

        // Should fail: missing special
        assert!(matches!(reqs.validate(b"Abc1", None, true), PatternValidationResult::Failed));
    }

    #[test]
    fn test_pattern_requirements_ignore_if_contains() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: Some(vec!["test".to_string(), "Demo".to_string()]),
            checksum: None,
        };

        // Should fail: contains "test" (case-insensitive)
        assert!(matches!(
            reqs.validate(b"MyTestToken", None, true),
            PatternValidationResult::IgnoredBySubstring { .. }
        ));

        // Should fail: contains "demo" (case-insensitive)
        assert!(matches!(
            reqs.validate(b"example-demo-value", None, true),
            PatternValidationResult::IgnoredBySubstring { .. }
        ));

        // Should pass: does not contain excluded words
        assert!(matches!(
            reqs.validate(b"example-value", None, true),
            PatternValidationResult::Passed
        ));
    }

    #[test]
    fn test_pattern_requirements_ignore_if_contains_ignores_empty_entries() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: Some(vec![" ".to_string(), "".to_string(), "BLOCK".to_string()]),
            checksum: None,
        };

        // Should fail only when non-empty exclusion matches
        assert!(matches!(
            reqs.validate(b"needs-blocking", None, true),
            PatternValidationResult::IgnoredBySubstring { .. }
        ));
        assert!(matches!(reqs.validate(b"allowed", None, true), PatternValidationResult::Passed));
    }

    #[test]
    fn test_pattern_requirements_ignore_if_contains_can_be_disabled() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: Some(vec!["ignoreme".to_string()]),
            checksum: None,
        };

        // With ignoring enabled, the match is skipped
        assert!(matches!(
            reqs.validate(b"value-ignoreme", None, true),
            PatternValidationResult::IgnoredBySubstring { .. }
        ));

        // With ignoring disabled, the same input passes requirements
        assert!(matches!(
            reqs.validate(b"value-ignoreme", None, false),
            PatternValidationResult::Passed
        ));
    }

    #[test]
    fn test_rule_cached_ignore_if_contains_preserves_order_unicode_and_mutation() {
        let terms: Vec<String> = vec![
            "  ", "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "changeme",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut syntax = RuleSyntax::new("acme.ignore-cache", "Ignore cache", "token");
        syntax.pattern_requirements = Some(PatternRequirements {
            min_digits: Some(1),
            min_uppercase: Some(1),
            min_lowercase: Some(1),
            min_special_chars: Some(1),
            special_chars: None,
            ignore_if_contains: Some(terms),
            checksum: None,
        });
        let mut rule = Rule::new(syntax);
        assert!(rule.ignore_if_contains_matcher.get().is_none());

        // Non-matching candidate triggers lazy Aho-Corasick build and passes.
        assert_eq!(
            rule.validate_pattern_requirements(b"ValidSecret9!", None, true),
            PatternValidationResult::Passed
        );
        let cached = rule.ignore_if_contains_matcher.get().expect("matcher should be cached");
        assert!(cached.ascii_ac.is_some());

        // Declaration order is preserved even when a later-listed term appears earlier in the input.
        assert_eq!(
            rule.validate_pattern_requirements(b"ChangeMe1!_BETA", None, true),
            PatternValidationResult::IgnoredBySubstring { matched_term: "beta".to_string() }
        );

        // Non-ASCII Kelvin sign 'K' lowercases to 'k', matching ASCII term 'k' via Unicode fallback.
        let mut k_syntax = RuleSyntax::new("acme.kelvin", "Kelvin", "token");
        k_syntax.pattern_requirements = Some(PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: Some(vec!["k".to_string()]),
            checksum: None,
        });
        let k_rule = Rule::new(k_syntax);
        assert_eq!(
            k_rule.validate_pattern_requirements("K".as_bytes(), None, true),
            PatternValidationResult::IgnoredBySubstring { matched_term: "k".to_string() }
        );

        // Mutating public syntax invalidates the cached matcher.
        rule.syntax.pattern_requirements.as_mut().unwrap().ignore_if_contains =
            Some(vec!["replacement".to_string()]);
        assert_eq!(
            rule.validate_pattern_requirements(b"ChangeMe1!_BETA", None, true),
            PatternValidationResult::Passed
        );
        assert_eq!(
            rule.validate_pattern_requirements(b"Ab1!_REPLACEMENT", None, true),
            PatternValidationResult::IgnoredBySubstring { matched_term: "replacement".to_string() }
        );
    }

    #[test]
    fn test_pattern_requirements_none() {
        let reqs = PatternRequirements {
            min_digits: None,
            min_uppercase: None,
            min_lowercase: None,
            min_special_chars: None,
            special_chars: None,
            ignore_if_contains: None,
            checksum: None,
        };

        // Should pass: no requirements
        assert!(matches!(reqs.validate(b"anything", None, true), PatternValidationResult::Passed));
        assert!(matches!(reqs.validate(b"123", None, true), PatternValidationResult::Passed));
        assert!(matches!(reqs.validate(b"!@#", None, true), PatternValidationResult::Passed));
    }

    #[test]
    fn path_regex_enforces_size_limit() {
        let oversized = "a{10000000}";
        assert!(RuleSyntax::build_path_regex(oversized).is_err());
        let syntax: RuleSyntax = yaml_serde::from_str(&format!(
            "name: oversized-path\nid: custom.oversized-path\npattern: '(token)'\npath: '{oversized}'\n"
        ))
        .unwrap();
        assert!(!syntax.matches_path("a"));
        let rule = Rule::new(syntax);
        assert!(!rule.matches_path("a"));
    }
}

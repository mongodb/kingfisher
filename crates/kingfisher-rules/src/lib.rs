#![doc = include_str!("../README.md")]

#[path = "../build_support/betterleaks.rs"]
mod betterleaks;
pub mod betterleaks_filter;
#[doc(hidden)]
pub mod bip39;
#[cfg(test)]
#[allow(dead_code)]
#[path = "../build_support/builtin_docs.rs"]
mod builtin_docs;
#[doc(hidden)]
pub mod crypto;
pub mod defaults;
pub mod gate;
#[cfg(test)]
#[allow(dead_code)]
#[path = "../build_support/imported_capabilities.rs"]
mod imported_capabilities;
pub mod legacy_aliases;
pub mod liquid;
pub mod liquid_filters;
pub mod meta_matcher;
mod private_key;
pub mod rule;
pub mod rules;
pub mod rules_database;
mod tokenizer;
#[path = "../build_support/toml_lite.rs"]
pub(crate) mod toml_lite;
#[cfg(test)]
#[allow(dead_code)]
#[path = "../build_support/veles.rs"]
mod veles;

pub use rule::{
    BetterleaksAccessMap, BetterleaksAccessMapHandler, BetterleaksCapabilities, BetterleaksExpr,
    BetterleaksExprSemantics, BetterleaksRevocationBindings, BetterleaksValidation, ChecksumActual,
    ChecksumRequirement, Confidence, DependsOnRule, EthereumValidation, GrpcRequest,
    GrpcValidation, HttpFallback, HttpMultiStepRevocation, HttpRequest, HttpValidation,
    HttpValidationAuth, MetaPatternRequirementContext, MultipartConfig, MultipartPart,
    OAuth2Config, OAuth2PasswordCredentials, PatternRequirementContext, PatternRequirements,
    PatternValidationResult, RULE_COMMENTS_PATTERN, ReportResponseData, ResponseExtractor,
    ResponseMatcher, Revocation, RevocationStep, Rule, RuleSyntax, TlsMode, Validation,
};

pub use rules::{Rules, RulesError};
#[doc(hidden)]
pub use rules::{yaml_slice_to_cli_json_vec, yaml_slice_to_json_vec};

pub use meta_matcher::{MetaMatcher, RuleScratch};
pub use rules_database::{RuleCacheConfig, RuleCacheStatus, RulesDatabase, format_regex_pattern};

pub use defaults::{
    get_betterleaks_rule_files, get_betterleaks_rules, get_builtin_rule_files, get_builtin_rules,
};

pub use legacy_aliases::{LEGACY_RULE_PREFIX, legacy_aliases, legacy_family, replacements_for};

#[cfg(feature = "__scanner-internals")]
#[doc(hidden)]
pub use private_key::{
    is_expired_cert_private_key, is_expired_cert_private_key_in_bytes, is_test_private_key_in_bytes,
};

pub use liquid_filters::register_all as register_liquid_filters;

#[doc(hidden)]
pub use serde_json as __serde_json;

pub(crate) use kingfisher_core::{sort_dedup, sort_stable, sort_stable_by};

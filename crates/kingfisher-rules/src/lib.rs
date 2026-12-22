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
#[cfg(test)]
#[allow(dead_code)]
#[path = "../build_support/imported_capabilities.rs"]
mod imported_capabilities;
pub mod legacy_aliases;
pub mod liquid_filters;
mod native_pattern_variants;
mod private_key;
#[cfg(feature = "__scanner-internals")]
#[doc(hidden)]
pub mod replay_regex;
#[cfg(feature = "__scanner-internals")]
mod replay_starts;
pub mod rule;
pub mod rules;
pub mod rules_database;
#[doc(hidden)]
pub mod scanner_pool;
mod tokenizer;
#[cfg(test)]
#[allow(dead_code)]
#[path = "../build_support/veles.rs"]
mod veles;

pub use rule::{
    BetterleaksAccessMap, BetterleaksAccessMapHandler, BetterleaksCapabilities, BetterleaksExpr,
    BetterleaksExprSemantics, BetterleaksRevocationBindings, BetterleaksValidation, ChecksumActual,
    ChecksumRequirement, Confidence, DependsOnRule, EthereumValidation, GrpcRequest,
    GrpcValidation, HttpFallback, HttpMultiStepRevocation, HttpRequest, HttpValidation,
    HttpValidationAuth, MultipartConfig, MultipartPart, OAuth2Config, OAuth2PasswordCredentials,
    PatternRequirementContext, PatternRequirements, PatternValidationResult, RULE_COMMENTS_PATTERN,
    ReportResponseData, ResponseExtractor, ResponseMatcher, Revocation, RevocationStep, Rule,
    RuleSyntax, TlsMode, Validation,
};

#[doc(hidden)]
pub use rules::yaml_slice_to_json_vec;
pub use rules::{Rules, RulesError};

#[cfg(feature = "__scanner-internals")]
#[doc(hidden)]
pub use rules_database::BoundedRightContext;
pub use rules_database::{RuleCacheConfig, RuleCacheStatus, RulesDatabase, format_regex_pattern};

pub use defaults::{
    get_betterleaks_rule_files, get_betterleaks_rules, get_builtin_rule_files, get_builtin_rules,
};

pub use legacy_aliases::{LEGACY_RULE_PREFIX, legacy_aliases, legacy_family, replacements_for};

pub use liquid_filters::register_all as register_liquid_filters;

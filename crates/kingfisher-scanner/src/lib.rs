#![doc = include_str!("../README.md")]

#[cfg(any(test, feature = "validation", feature = "__cli-internals"))]
mod candidate_context;
mod components;
mod scan_context;
pub use scan_context::{ScanContext, ScanOutput};
mod finding;
mod line_index;
mod postprocess;
#[doc(hidden)]
pub mod primitives;
pub mod redact;
mod scan_control;
mod scanner;
mod scanner_pool;

#[cfg(feature = "validation")]
pub mod validation;

#[cfg(feature = "git")]
pub mod git;

pub use finding::{Finding, FindingLocation, SerializableCapture, SerializableCaptures};
pub use scan_control::{CancellationToken, ScanAborted, ScanControl};
pub use scanner::{Scanner, ScannerConfig};
pub use scanner_pool::ScannerPool;

pub use kingfisher_core::{
    Blob, BlobId, Location, OffsetSpan, SourcePoint, SourceSpan, ValidationOutcome,
};
pub use kingfisher_rules::{Confidence, Rule, RuleSyntax, RulesDatabase, get_builtin_rules};

#[cfg(feature = "validation")]
pub use validation::{
    CredentialInputDiagnostic, ResolvedCredential, RevocationInputs, ValidatedFinding,
    ValidationReason, Validator, ValidatorBuilder,
};

#[cfg(feature = "validation")]
pub use validation::{Revoker, revocation::DirectRevocationResult};

#[cfg(feature = "archives")]
pub mod archive;

#[cfg(feature = "context")]
pub mod context;
#[cfg(feature = "extraction")]
pub mod extraction;

/// Internal CLI integration. This feature and every item here may change without notice.
/// Embedders should use `Scanner` and the supported detection-options APIs.
#[cfg(feature = "__cli-internals")]
#[doc(hidden)]
pub mod __cli_internals {
    pub use crate::components::dependency_keep;
    pub mod candidate_context {
        pub use crate::candidate_context::{assignment_family, scopes};
    }
    pub use crate::line_index::LineIndex;
    pub use crate::postprocess::*;
    #[cfg(feature = "validation")]
    pub mod crypto_hash {
        pub use crate::validation::crypto_hash::{
            Sha256Hasher, Sha384Hasher, Sha512Hasher, fill_random, hmac_sha1, hmac_sha256,
            hmac_sha384, hmac_sha512, random_range_u64, sha1, sha256, sha384, sha512,
        };
    }
    #[cfg(feature = "validation")]
    pub use crate::validation::host_scheduler::HostScheduler;
    #[cfg(feature = "validation")]
    pub use crate::validation::template_vars::extract_template_vars;
    #[cfg(feature = "validation")]
    pub fn clear_dns_cache() {
        crate::validation::http_validation::clear_dns_cache();
    }
    #[cfg(feature = "validation")]
    pub mod candidate_verification {
        pub use crate::validation::candidates::*;
    }
    #[cfg(feature = "validation")]
    pub mod validation_cancel {
        pub use crate::validation::limits::{
            CancelSignal, is_current_cancelled, sleep_until_cancellable, with_cancel_scope,
        };
    }

    /// Internal CLI tree-diff adapter; no blob reads or rename detection.
    #[cfg(feature = "git")]
    pub fn git_tree_changes(
        repo: &gix::Repository,
        current: &gix::Tree<'_>,
        base: Option<&gix::Tree<'_>>,
        control: &crate::ScanControl,
    ) -> anyhow::Result<Vec<gix::diff::tree::recorder::Change>> {
        crate::git::cli_tree_changes(repo, current, base, control)
    }

    #[cfg(feature = "context")]
    pub mod inline_ignore {
        pub use crate::context::inline_ignore::*;
    }

    #[cfg(feature = "context")]
    pub mod parser {
        pub use crate::context::parser::*;
    }

    pub use kingfisher_rules::{
        is_expired_cert_private_key, is_expired_cert_private_key_in_bytes,
        is_test_private_key_in_bytes,
    };
}

#![doc = include_str!("../README.md")]

#[cfg(any(test, feature = "validation", feature = "__cli-internals"))]
mod candidate_context;
mod components;
mod scan_context;
pub use scan_context::{ScanContext, ScanOutput};
mod confirmation;
mod finding;
mod line_index;
mod postprocess;
#[doc(hidden)]
pub mod primitives;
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
    pub use crate::confirmation::IndexedCaptures;
    pub use crate::line_index::LineIndex;
    pub use crate::postprocess::*;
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

    pub fn candidate_index(
        db: &crate::RulesDatabase,
        rule: usize,
        input: &[u8],
        range: std::ops::Range<usize>,
    ) -> crate::primitives::CandidateMatchIndex {
        crate::primitives::CandidateMatchIndex::new_in_range_with_maximum_len(
            &db.anchored_regexes()[rule],
            input,
            range,
            db.confirmation_maximum_len(rule),
            db.confirmation_match_maximum_len(rule),
            db.confirmation_prefix_stable(rule),
            db.confirmation_line_restart_safe(rule),
        )
    }

    pub fn confirm<'r, 'h>(
        index: &crate::primitives::CandidateMatchIndex,
        regex: &'r regex::bytes::Regex,
        endpoint: Option<&regex::bytes::Regex>,
        haystack: &'h [u8],
        start: usize,
    ) -> IndexedCaptures<'r, 'h> {
        index
            .captures_with_control(regex, endpoint, haystack, start, &crate::ScanControl::default())
            .expect("unlimited scan cannot be cancelled")
    }

    pub fn confirmation_line_floor(
        db: &crate::RulesDatabase,
        rule: usize,
        bytes: &[u8],
        default_start: usize,
        scan_end: usize,
    ) -> usize {
        crate::primitives::confirmation_line_floor(db, rule, bytes, default_start, scan_end)
    }

    pub fn confirm_bounded<'r, 'h>(
        db: &'r crate::RulesDatabase,
        rule: usize,
        re: &'r regex::bytes::Regex,
        candidate_index: Option<&crate::primitives::CandidateMatchIndex>,
        source_bytes: &'h [u8],
        scan_start: usize,
        scan_end: usize,
    ) -> (IndexedCaptures<'r, 'h>, &'h [u8], usize) {
        crate::primitives::bounded_confirmation_captures_with_control(
            db,
            rule,
            re,
            candidate_index,
            source_bytes,
            scan_start,
            scan_end,
            &crate::ScanControl::default(),
        )
        .expect("unlimited scan cannot be cancelled")
    }

    pub fn confirmation_needs_wider_window(
        db: &crate::RulesDatabase,
        rule: usize,
        confirmed: bool,
        source_bytes: &[u8],
        window_start: usize,
        window_end: usize,
        endpoint_match: &mut Option<bool>,
    ) -> bool {
        crate::primitives::confirmation_needs_wider_window(
            db,
            rule,
            confirmed,
            source_bytes,
            window_start,
            window_end,
            endpoint_match,
        )
    }
}

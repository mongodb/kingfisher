//! Safe-match filters: identify *benign* placeholder/example/redacted strings
//! so they don't get treated as real secrets. When a rule matches, we log
//! which rule/explanation fired at `debug!` level.
//
// Usage:
//   if is_safe_match(bytes) { /* skip finding */ }
//
// If you also want the specific reason:
//   if let Some(reason) = is_safe_match_reason(bytes) {
//       // reason contains the rule description
//   }

use log::debug;
use regex::bytes::{Regex, RegexSet, RegexSetBuilder};
use std::sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicBool, Ordering},
};

const SKIPWORD_AUTOMATON_MIN_TERMS: usize = 8;

#[inline]
fn ascii_contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    let n = needle.len();
    if n == 0 {
        return true;
    }
    if n > haystack.len() {
        return false;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = first_lo.to_ascii_uppercase();
    if n == 1 {
        return if first_lo == first_hi {
            memchr::memchr(first_lo, haystack).is_some()
        } else {
            memchr::memchr2(first_lo, first_hi, haystack).is_some()
        };
    }
    let last = needle[n - 1];
    let limit = haystack.len() - n;
    let mut pos = 0;
    while pos <= limit {
        let found = if first_lo == first_hi {
            memchr::memchr(first_lo, &haystack[pos..=limit])
        } else {
            memchr::memchr2(first_lo, first_hi, &haystack[pos..=limit])
        };
        let Some(offset) = found else {
            return false;
        };
        let idx = pos + offset;
        if haystack[idx + n - 1].eq_ignore_ascii_case(&last)
            && haystack[idx + 1..idx + n - 1].eq_ignore_ascii_case(&needle[1..n - 1])
        {
            return true;
        }
        pos = idx + 1;
    }
    false
}

/// Scan-scoped user allow-list (skip-regexes and skip-words) avoiding global
/// mutable state leakage and per-match mutex contention across scans.
#[derive(Clone, Default)]
pub struct UserSafeList {
    regexes: Arc<Vec<Regex>>,
    skipwords: Arc<Vec<String>>,
    all_ascii_skipwords: bool,
    ascii_skipword_regex: Option<Arc<Regex>>,
}

impl UserSafeList {
    pub fn is_empty(&self) -> bool {
        self.regexes.is_empty() && self.skipwords.is_empty()
    }

    pub fn from_compiled(regexes: Vec<Regex>, skipwords: &[String]) -> Self {
        let lowered: Vec<String> = skipwords.iter().map(|w| w.to_lowercase()).collect();
        let all_ascii_skipwords = lowered.iter().all(|w| w.is_ascii());
        let ascii_skipword_regex = (all_ascii_skipwords
            && lowered.len() >= SKIPWORD_AUTOMATON_MIN_TERMS
            && !lowered.iter().any(|w| w.is_empty()))
        .then(|| {
            let escaped: Vec<String> = lowered.iter().map(|w| regex::escape(w)).collect();
            regex::bytes::RegexBuilder::new(&escaped.join("|"))
                .case_insensitive(true)
                .unicode(false)
                .build()
                .ok()
                .map(Arc::new)
        })
        .flatten();
        Self {
            regexes: Arc::new(regexes),
            skipwords: Arc::new(lowered),
            all_ascii_skipwords,
            ascii_skipword_regex,
        }
    }

    pub fn from_patterns(
        regex_patterns: &[String],
        skipwords: &[String],
    ) -> std::result::Result<Self, regex::Error> {
        let mut regexes = Vec::with_capacity(regex_patterns.len());
        for pattern in regex_patterns {
            regexes.push(compile_user_regex(pattern)?);
        }
        Ok(Self::from_compiled(regexes, skipwords))
    }

    pub fn is_match(&self, secret: &[u8], full_match: &[u8]) -> bool {
        if self.is_empty() {
            return false;
        }
        if self.regexes.iter().any(|re| re.is_match(secret) || re.is_match(full_match)) {
            debug!("Safe match: user skip-regex");
            return true;
        }
        if !self.skipwords.is_empty() {
            let contains_skipword = |bytes: &[u8]| -> bool {
                // Only bypass UTF-8/Unicode lowercasing when both bytes and skipwords are ASCII
                // so non-ASCII Unicode case folds (e.g., 'K' -> 'k') and invalid-UTF-8 rejection
                // remain identical.
                if self.all_ascii_skipwords && bytes.is_ascii() {
                    if let Some(re) = &self.ascii_skipword_regex {
                        return re.is_match(bytes);
                    }
                    return self
                        .skipwords
                        .iter()
                        .any(|w| ascii_contains_ignore_case(bytes, w.as_bytes()));
                }
                if let Ok(s) = std::str::from_utf8(bytes) {
                    let lower = s.to_lowercase();
                    return self
                        .skipwords
                        .iter()
                        .any(|w| memchr::memmem::find(lower.as_bytes(), w.as_bytes()).is_some());
                }
                false
            };
            if contains_skipword(secret) || contains_skipword(full_match) {
                debug!("Safe match: user skip-word");
                return true;
            }
        }
        false
    }
}

/// Compile a bytes regex with ASCII case-folding fallback when Unicode case tables are disabled.
pub(crate) fn compile_user_regex(pattern: &str) -> std::result::Result<Regex, regex::Error> {
    Regex::new(pattern).or_else(|_| regex::bytes::RegexBuilder::new(pattern).unicode(false).build())
}

const SAFE_LIST_SPECS: &[(&str, &str)] = &[
    ("Assignment ending with EXAMPLEKEY (placeholder)", r"(?i)[:=][^:=]{0,64}EXAMPLEKEY"),
    (
        "AWS AKIA key explicitly marked as example/fake/test/sample",
        r"(?i)\b(AKIA(?:.*?EXAMPLE|.*?FAKE|TEST|.*?SAMPLE))\b",
    ),
    (
        "Secret-like key followed by redaction marker (&&, ||, or ***** run)",
        r"(?i)(password|pass|pwd|passwd|secret|cred|key|auth|authorization)[^=:?]{0,8}[=:?][^=:?]{0,8}\s(&&|\|\||\*{5,50})",
    ),
    (
        "Secret-like key + short value followed by another short assignment on same line (example-y)",
        r"(?i)^\s*(?:password|pass|pwd|passwd|secret|cred|key|auth|authorization)\s{0,4}[=:]\s{0,4}\w{4,12}\s{1,6}=\s{0,6}\D{0,3}\w{1,12}\s*$",
    ),
    (
        "Secret-like key assigned from a shell variable reference (e.g., $FOO), not a literal",
        r"(?i)(password|pass|pwd|passwd|secret|cred|key|auth|authorization)[^=:?]{0,8}[=:?][^=:?]{0,8}\$\w{4,30}",
    ),
    (
        "Secret-like key set via randomness generator command (openssl rand ...), not a literal",
        r"(?i)(password|pass|pwd|passwd|secret|cred|key|auth|authorization)[^=:?]{0,16}[=:?][^=:?]{0,8}\bopenssl\s{0,4}rand\b",
    ),
    (
        "Secret-like key assigned a value containing 'encrypted' (metadata/marker)",
        r"(?i)(password|pass|pwd|passwd|secret|cred|key|auth|authorization)[^=:?]{0,8}[=:?][^=:?]{0,8}encrypted",
    ),
    (
        "Secret-like key assigned boolean literal (true/false)",
        r"(?i)(password|pass|pwd|passwd|secret|cred|key|auth|authorization)[^=:?]{0,8}[=:?][^=:?]{0,8}\b(?:false|true)\b",
    ),
    (
        "Secret-like key assigned to null-ish or self-referential placeholders",
        r"(?i)(password|pass|pwd|passwd|secret|cred|key|auth|authorization)[^=:?]{0,8}[=:?][^=:?]{0,8}\b(null|nil|none|password|pass|pwd|passwd|secret|cred|key|auth|authorization).{1,6}$",
    ),
    (
        "Classic xkcd fake password 'hunter2'",
        r"(?i)(password|pass|pwd|passwd|secret|cred|key|auth|authorization)[^=:?]{0,8}[=:?][^=:?]{0,8}hunter2",
    ),
    ("Obvious placeholder sequences (123456789 or abcdefghij)", r"(?i)123456789|abcdefghij"),
    ("Literal placeholder tag '<secretmanager>'", r"(?i)<secretmanager>"),
    (
        "OpenAPI schema references near assignment/query (not a secret)",
        r"(?i)[=:?][^=:?]{0,8}#/components/schemas/",
    ),
    (
        "Example MongoDB URI with placeholder user/pass like user:pass or foo:bar",
        r"(?i)\b(mongodb(?:\+srv)?://(?:user|foo)[^:@]+:(?:pass|bar)[^@]+@[-\w.%+/:]{3,64}(?:/\w+)?)",
    ),
    ("Classpath URI (configuration reference, not a secret)", r"(?i)\b(classpath://)"),
    (
        "Assignment using property placeholder like ${ENV_VAR}",
        r"(?i)(\b[^\s\t]{0,16}[=:][^$]*\$\{[a-z_-]{5,30}\})",
    ),
    (
        "URL with basic auth to host ending in example/test (placeholder)",
        r"(?i)\b((?:https?:)?//[^:@]{3,50}:[^:@]{3,50}@[\w.]{0,16}(?:example|test))",
    ),
    (
        "Assignment ending with SECRETMANAGER (explicit placeholder)",
        r"(?i)[:=][^:=]{0,32}\bSECRETMANAGER",
    ),
];

/// Case-insensitive patterns that indicate a *benign* match (placeholders, examples, redactions, etc.).
/// Compiled into a single `RegexSet` so non-matching candidates fail in one pass.
/// `is_safe_match()` returns true if any of these are present and logs which rule fired.
/// `is_safe_match_reason()` returns the matching rule's description instead of logging.
///
/// Necessary ASCII-case-insensitive literal prefilter covering every pattern in
/// `SAFE_LIST_SPECS`. Because several `SAFE_LIST_SPECS` patterns lack common prefix
/// literals, `RegexSet` cannot extract a whole-set SIMD prefilter; this literal
/// alternation compiles to Teddy/Aho-Corasick SIMD and rejects non-placeholder
/// secrets in one pass before invoking `SAFE_LIST_REGEX_SET`.
static SAFE_LIST_PREFILTER: LazyLock<Regex> = LazyLock::new(|| {
    regex::bytes::RegexBuilder::new(
        r"(?i)example|test|akia|pass|pwd|secret|cred|key|auth|123456789|abcdefghij|#/components/schemas/|mongodb|classpath://|\$\{",
    )
    .unicode(false)
    .build()
    .expect("invalid safe-list prefilter regex")
});

static SAFE_LIST_REGEX_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSetBuilder::new(SAFE_LIST_SPECS.iter().map(|(_, pat)| *pat))
        .unicode(false)
        .build()
        .unwrap_or_else(|e| {
            debug!("Failed to compile safe-list regex set: {e}");
            panic!("invalid safe-list regex set: {e}");
        })
});

// Legacy process-global allow-list patterns (regexes) and skipwords retained
// for backward compatibility with direct API callers and tests. CLI scans use
// scan-scoped `UserSafeList` instances instead.
static HAS_GLOBAL_USER_FILTERS: AtomicBool = AtomicBool::new(false);
static USER_SAFE_REGEXES: LazyLock<Mutex<Vec<Regex>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static USER_SAFE_SKIPWORDS: LazyLock<Mutex<Vec<String>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Register an additional allow-list regex provided by the user.
/// If the pattern fails to compile, the error is returned so the caller can
/// surface it.
pub fn add_user_regex(pattern: &str) -> std::result::Result<(), regex::Error> {
    register_user_regex(compile_user_regex(pattern)?);
    Ok(())
}

pub(crate) fn register_user_regex(regex: Regex) {
    USER_SAFE_REGEXES.lock().unwrap().push(regex);
    HAS_GLOBAL_USER_FILTERS.store(true, Ordering::Release);
}

/// Register an allow-list skipword provided by the user. Comparisons are
/// case-insensitive.
pub fn add_user_skipword(word: &str) {
    USER_SAFE_SKIPWORDS.lock().unwrap().push(word.to_lowercase());
    HAS_GLOBAL_USER_FILTERS.store(true, Ordering::Release);
}

/// Returns `true` if the given input matches any user-supplied allow-list
/// patterns (regexes or skipwords).
///
/// `secret` is the primary capture group (typically just the secret value)
/// while `full_match` includes the entire match, allowing regexes to target
/// surrounding context such as variable names.
pub fn is_user_match(secret: &[u8], full_match: &[u8]) -> bool {
    if !HAS_GLOBAL_USER_FILTERS.load(Ordering::Acquire) {
        return false;
    }

    {
        let regexes = USER_SAFE_REGEXES.lock().unwrap();
        if regexes.iter().any(|re| re.is_match(secret) || re.is_match(full_match)) {
            debug!("Safe match: user skip-regex");
            return true;
        }
    }

    let skipwords = USER_SAFE_SKIPWORDS.lock().unwrap();
    if skipwords.is_empty() {
        return false;
    }

    // Check skipwords against both the secret and full match (case-insensitive)
    let all_ascii = skipwords.iter().all(|w| w.is_ascii());
    let contains_skipword = |bytes: &[u8]| -> bool {
        if all_ascii && bytes.is_ascii() {
            return skipwords.iter().any(|w| ascii_contains_ignore_case(bytes, w.as_bytes()));
        }
        if let Ok(s) = std::str::from_utf8(bytes) {
            let lower = s.to_lowercase();
            return skipwords
                .iter()
                .any(|w| memchr::memmem::find(lower.as_bytes(), w.as_bytes()).is_some());
        }
        false
    };

    if contains_skipword(secret) || contains_skipword(full_match) {
        debug!("Safe match: user skip-word");
        return true;
    }

    false
}

/// Returns `Some(&'static str)` with the rule description if the input likely
/// contains *benign* placeholder/test strings; otherwise `None`.
pub fn is_safe_match_reason(input: &[u8]) -> Option<&'static str> {
    if !SAFE_LIST_PREFILTER.is_match(input) {
        return None;
    }
    SAFE_LIST_REGEX_SET.matches(input).iter().next().map(|idx| SAFE_LIST_SPECS[idx].0)
}

/// Test helper: clear all user-provided allow-list configuration.
#[doc(hidden)]
pub fn clear_user_filters_for_tests() {
    USER_SAFE_REGEXES.lock().unwrap().clear();
    USER_SAFE_SKIPWORDS.lock().unwrap().clear();
    HAS_GLOBAL_USER_FILTERS.store(false, Ordering::Release);
}

/// Returns true if the input likely contains *benign* placeholder/test strings,
/// and logs which rule triggered at `debug!` level.
pub fn is_safe_match(input: &[u8]) -> bool {
    if !SAFE_LIST_PREFILTER.is_match(input) {
        return false;
    }
    if log::log_enabled!(log::Level::Debug) {
        if let Some(reason) =
            SAFE_LIST_REGEX_SET.matches(input).iter().next().map(|idx| SAFE_LIST_SPECS[idx].0)
        {
            debug!("Safe match: {reason}");
            true
        } else {
            false
        }
    } else {
        SAFE_LIST_REGEX_SET.is_match(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_entropy_uri_password_containing_key_double_equals_is_not_safelisted() {
        let uri = b"postgres://admin:key=9fK2mP8q=rT4vX7zL@prod.db.internal:5432/app";
        assert_eq!(is_safe_match_reason(uri), None);
        let password = b"key=9fK2mP8q=rT4vX7zL";
        assert_eq!(is_safe_match_reason(password), None);
    }

    #[test]
    fn safe_list_prefilter_matches_every_spec() {
        let samples: &[&[u8]] = &[
            b"secret=FOOBAR_EXAMPLEKEY",
            b"AKIAIOSFODNN7EXAMPLE",
            b"password = *****",
            b"password = abcd = efgh",
            b"token_key=$MY_SECRET_VAR",
            b"auth = openssl rand -hex 16",
            b"pwd=encrypted",
            b"secret=false",
            b"cred=null12",
            b"pass=hunter2",
            b"tok_123456789_xyz",
            b"<secretmanager>",
            b"ref=#/components/schemas/Token",
            b"mongodb+srv://user1:pass1@cluster0.internal/db",
            b"classpath://application.yml",
            b"token=${my_env_var}",
            b"https://alice:s3cr3t@api.example",
            b"val=SECRETMANAGER",
        ];
        assert_eq!(samples.len(), SAFE_LIST_SPECS.len());
        for (idx, sample) in samples.iter().enumerate() {
            assert!(
                SAFE_LIST_PREFILTER.is_match(sample),
                "prefilter missed SAFE_LIST_SPECS[{idx}] ({})",
                SAFE_LIST_SPECS[idx].0
            );
            assert!(
                is_safe_match(sample),
                "is_safe_match missed SAFE_LIST_SPECS[{idx}] ({})",
                SAFE_LIST_SPECS[idx].0
            );
        }
        assert!(!SAFE_LIST_PREFILTER.is_match(b"ghp_9xK2mP8qR4vW7zN3bL5cF1dJ6hT0yQ2sA8uE"));
    }

    #[test]
    fn user_safe_list_is_scoped_per_instance() {
        let list_a = UserSafeList::from_patterns(&[r"allowed_token_[0-9]+".to_string()], &[])
            .expect("valid regex");
        let list_b =
            UserSafeList::from_patterns(&[], &["placeholder".to_string()]).expect("valid skipword");
        let empty = UserSafeList::default();

        assert!(list_a.is_match(b"allowed_token_42", b"allowed_token_42"));
        assert!(!list_b.is_match(b"allowed_token_42", b"allowed_token_42"));
        assert!(list_b.is_match(b"my_PLACEHOLDER_key", b"my_PLACEHOLDER_key"));
        assert!(!list_a.is_match(b"my_PLACEHOLDER_key", b"my_PLACEHOLDER_key"));
        assert!(!empty.is_match(b"allowed_token_42", b"allowed_token_42"));
    }

    #[test]
    fn user_safe_list_simd_skipwords_preserve_multi_term_unicode_and_invalid_utf8() {
        let words: Vec<String> =
            (0..SKIPWORD_AUTOMATON_MIN_TERMS).map(|i| format!("skipword_{i}")).collect();
        let multi = UserSafeList::from_patterns(&[], &words).expect("valid skipwords");
        assert!(multi.ascii_skipword_regex.is_some());
        assert!(multi.is_match(b"prefix_SKIPWORD_7_suffix", b"prefix_SKIPWORD_7_suffix"));
        assert!(!multi.is_match(b"real_secret_token_9xK2mP", b"real_secret_token_9xK2mP"));
        // Invalid UTF-8 bytes must keep returning false for skipwords.
        assert!(!multi.is_match(b"\xffskipword_0", b"\xffskipword_0"));

        // Non-ASCII Kelvin sign 'K' still matches ASCII skipword 'k' via Unicode fallback.
        let kelvin = UserSafeList::from_patterns(&[], &["k".to_string()]).expect("valid skipword");
        assert!(kelvin.is_match("K".as_bytes(), "K".as_bytes()));
    }
}

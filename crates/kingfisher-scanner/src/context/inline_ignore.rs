use kingfisher_core::location::OffsetSpan;

/// Configuration for inline ignore directives.
#[derive(Clone, Debug, Default)]
pub struct InlineIgnoreConfig {
    tokens: Vec<Vec<u8>>,
}

impl InlineIgnoreConfig {
    /// Create a new configuration.
    ///
    /// * `additional_tokens` - inline ignore directives supplied by the user.
    pub fn new(additional_tokens: &[String]) -> Self {
        let mut tokens = vec![b"kingfisher:ignore".to_vec()];

        for token in additional_tokens {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }

            let lowered = trimmed.to_ascii_lowercase().into_bytes();
            if tokens.iter().any(|existing| existing == &lowered) {
                continue;
            }

            tokens.push(lowered);
        }

        Self { tokens }
    }

    /// Return a configuration with inline ignores disabled.
    #[cfg(any(feature = "__cli-internals", test))]
    pub fn disabled() -> Self {
        Self { tokens: Vec::new() }
    }

    #[inline]
    fn has_tokens(&self) -> bool {
        !self.tokens.is_empty()
    }

    /// Returns `true` when the provided blob slice contains an inline ignore
    /// directive that should suppress a finding for the given span.
    #[cfg(any(feature = "__cli-internals", test))]
    pub fn should_ignore(&self, blob_bytes: &[u8], span: &OffsetSpan) -> bool {
        self.should_ignore_with_budget(blob_bytes, span, usize::MAX)
            .expect("unlimited directive search")
    }

    pub fn should_ignore_cached(
        &self,
        bytes: &[u8],
        span: &OffsetSpan,
        cache: &std::sync::OnceLock<InlineIgnoreIndex>,
    ) -> bool {
        if let Some(index) = cache.get() {
            return if index.capped {
                self.should_ignore_with_budget(bytes, span, 65_536).unwrap_or(false)
            } else {
                index.should_ignore(span)
            };
        }
        if let Some(ignore) = self.should_ignore_with_budget(bytes, span, 4096) {
            return ignore;
        }
        let index = cache.get_or_init(|| InlineIgnoreIndex::new(self, bytes));
        if index.capped {
            self.should_ignore_with_budget(bytes, span, 65_536).unwrap_or(false)
        } else {
            index.should_ignore(span)
        }
    }

    fn should_ignore_with_budget(
        &self,
        blob_bytes: &[u8],
        span: &OffsetSpan,
        mut budget: usize,
    ) -> Option<bool> {
        if !self.has_tokens() {
            return Some(false);
        }

        let (start_line_start, start_line_end) = line_bounds(blob_bytes, span.start, budget)?;
        if start_line_end > start_line_start {
            let start_line = &blob_bytes[start_line_start..start_line_end];
            budget = budget.checked_sub(start_line.len().max(128))?;
            if line_has_directive(start_line, &self.tokens) {
                return Some(true);
            }
        }

        // Scan backwards to allow directives that appear before the start of a
        // multi-line string or value. This mirrors tools like Gitleaks where
        // the ignore directive is often placed immediately above the secret.
        let mut cursor = start_line_start;
        while cursor > 0 {
            let previous_index = cursor.saturating_sub(1);
            let (prev_start, prev_end) = line_bounds(blob_bytes, previous_index, budget)?;
            if prev_end <= prev_start {
                break;
            }

            let prev_line = &blob_bytes[prev_start..prev_end];
            budget = budget.checked_sub(prev_line.len().max(128))?;
            if line_has_directive(prev_line, &self.tokens) {
                return Some(true);
            }

            if !should_skip_for_directive_search(prev_line) {
                break;
            }

            if prev_start == 0 {
                break;
            }

            cursor = prev_start;
        }

        let end_index = span.end.saturating_sub(1).min(blob_bytes.len());
        let (closing_line_start, closing_line_end) =
            if (start_line_start..=start_line_end).contains(&end_index) {
                // This line was already inspected and charged against the budget.
                (start_line_start, start_line_end)
            } else {
                line_bounds(blob_bytes, end_index, budget)?
            };
        if closing_line_end > closing_line_start
            && (closing_line_start != start_line_start || closing_line_end != start_line_end)
        {
            let closing_line = &blob_bytes[closing_line_start..closing_line_end];
            budget = budget.checked_sub(closing_line.len().max(128))?;
            if line_has_directive(closing_line, &self.tokens) {
                return Some(true);
            }
        }

        // Also consider lines after the match so that multi-line strings can be
        // ignored when the directive appears after the closing delimiter (a
        // common pattern in languages like Python).
        let mut cursor = closing_line_end;
        while cursor < blob_bytes.len() {
            if blob_bytes[cursor] == b'\n' {
                budget = budget.checked_sub(1)?;
                cursor += 1;
                continue;
            }

            let (_, next_end) = line_bounds(blob_bytes, cursor, budget)?;
            if next_end <= cursor {
                break;
            }

            let next_line = &blob_bytes[cursor..next_end];
            budget = budget.checked_sub(next_line.len().max(128))?;
            if line_has_directive(next_line, &self.tokens) {
                return Some(true);
            }

            if !should_skip_for_directive_search(next_line) {
                break;
            }

            cursor = next_end;
        }

        Some(false)
    }
}

/// Maximum number of physical lines materialized in [`InlineIgnoreIndex`]
/// (~4 MiB ceiling) before falling back to bounded per-span probing.
const MAX_INLINE_IGNORE_INDEX_LINES: usize = 250_000;

/// Per-input summaries of the existing backward/forward directive searches.
#[derive(Default, Clone)]
pub struct InlineIgnoreIndex {
    lines: Vec<IgnoreLine>,
    byte_len: usize,
    capped: bool,
}

#[derive(Clone)]
struct IgnoreLine {
    start: usize,
    directive: bool,
    before: bool,
    after: bool,
    can_skip: bool,
}

impl InlineIgnoreIndex {
    pub fn new(config: &InlineIgnoreConfig, bytes: &[u8]) -> Self {
        if !config.has_tokens() {
            return Self::default();
        }
        // Fast whole-buffer precheck: if none of the ignore tokens appear anywhere
        // in `bytes`, no line can carry a directive so an empty index is exact.
        // Skip the precheck for oversized (>64-byte) custom tokens to avoid
        // lowercasing the entire buffer in `line_has_directive`.
        if config.tokens.iter().all(|token| token.len() <= 64)
            && !line_has_directive(bytes, &config.tokens)
        {
            return Self::default();
        }
        let mut lines = Vec::new();
        let mut start = 0;
        let mut before = false;
        for end in memchr::memchr_iter(b'\n', bytes).chain(std::iter::once(bytes.len())) {
            if lines.len() >= MAX_INLINE_IGNORE_INDEX_LINES {
                return Self { lines: Vec::new(), byte_len: bytes.len(), capped: true };
            }
            let line = &bytes[start..end];
            let directive = line_has_directive(line, &config.tokens);
            let can_skip = should_skip_for_directive_search(line);
            lines.push(IgnoreLine { start, directive, before, after: false, can_skip });
            // Backward searches stop at an empty physical line.
            before = !line.is_empty() && (directive || (can_skip && before));
            start = end + 1;
        }
        let mut after = false;
        for line in lines.iter_mut().rev() {
            // Forward searches skip empty lines and continue across encoded bodies.
            line.after = after;
            after = line.directive || (line.can_skip && after);
        }
        Self { lines, byte_len: bytes.len(), capped: false }
    }

    pub fn should_ignore(&self, span: &OffsetSpan) -> bool {
        if self.lines.is_empty() {
            return false;
        }
        let line = |offset: usize| {
            self.lines
                .partition_point(|line| line.start <= offset.min(self.byte_len))
                .saturating_sub(1)
        };
        let start = &self.lines[line(span.start)];
        let closing = &self.lines[line(span.end.saturating_sub(1))];
        start.directive || start.before || closing.directive || closing.after
    }
}

fn should_skip_for_directive_search(line: &[u8]) -> bool {
    let trimmed = trim_ascii_whitespace(line);
    if trimmed.is_empty() {
        return true;
    }

    if matches!(trimmed[0], b'"' | b'\'' | b'`') && trimmed.iter().all(|&b| b == trimmed[0]) {
        return true;
    }

    if ends_with_multiline_delimiter(trimmed) {
        return true;
    }

    if looks_like_pem_boundary(trimmed) {
        return true;
    }

    if looks_like_encoded_secret_body(trimmed) {
        return true;
    }

    false
}

fn ends_with_multiline_delimiter(trimmed: &[u8]) -> bool {
    trimmed.last_chunk::<3>().is_some_and(|&[first, second, last]| {
        matches!(last, b'"' | b'\'' | b'`') && first == last && second == last
    })
}

fn looks_like_pem_boundary(trimmed: &[u8]) -> bool {
    trimmed.starts_with(b"-----BEGIN ") || trimmed.starts_with(b"-----END ")
}

fn looks_like_encoded_secret_body(trimmed: &[u8]) -> bool {
    const MIN_LEN: usize = 16;

    if trimmed.len() < MIN_LEN {
        return false;
    }

    let is_base64ish = trimmed.iter().all(|&b| {
        matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'+'
                | b'/'
                | b'='
                | b'-'
                | b'_'
        )
    });
    if is_base64ish {
        return true;
    }

    // Allow directives to be placed after payloads that mix a high percentage of
    // alpha-numeric characters commonly seen in encoded data (e.g. cryptographic
    // material that includes punctuation like ':' or '.') without risking
    // accidentally skipping regular source lines.
    let allowed = |b: u8| {
        matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'+'
                | b'/'
                | b'='
                | b'-'
                | b'_'
                | b':'
                | b'.'
        )
    };

    let allowed_count = trimmed.iter().copied().filter(|&b| allowed(b)).count();
    allowed_count * 10 >= trimmed.len() * 9
}

fn trim_ascii_whitespace(line: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < line.len() && line[start].is_ascii_whitespace() {
        start += 1;
    }

    let mut end = line.len();
    while end > start && line[end - 1].is_ascii_whitespace() {
        end -= 1;
    }

    &line[start..end]
}

fn line_bounds(bytes: &[u8], index: usize, budget: usize) -> Option<(usize, usize)> {
    let index = index.min(bytes.len());
    // Include one delimiter beyond the byte budget so a line exactly at the limit
    // is still recognized. Never walk a whole minified line before checking its cost.
    let left = index.saturating_sub(budget.saturating_add(1));
    let start = match memchr::memrchr(b'\n', &bytes[left..index]) {
        Some(newline) => left + newline + 1,
        None if left == 0 => 0,
        None => return None,
    };
    let remaining = budget.checked_sub(index - start)?;
    let right = index.saturating_add(remaining).saturating_add(1).min(bytes.len());
    let end = match memchr::memchr(b'\n', &bytes[index..right]) {
        Some(newline) => index + newline,
        None if right == bytes.len() => bytes.len(),
        None => return None,
    };
    (end - start <= budget).then_some((start, end))
}

fn line_has_directive(line: &[u8], tokens: &[Vec<u8>]) -> bool {
    if line.is_empty() {
        return false;
    }

    // Tokens are ASCII-lowercased by InlineIgnoreConfig::new. Search only their
    // possible first bytes, without allocating and lowercasing every source line.
    let lowercase = std::cell::OnceCell::new();
    tokens.iter().any(|token| {
        if token.len() > line.len() {
            return false;
        }
        // Keep linear substring search for arbitrarily long custom directives,
        // rather than repeatedly comparing a long common prefix at every byte.
        if token.len() > 64 {
            return memchr::memmem::find(
                lowercase.get_or_init(|| line.to_ascii_lowercase()),
                token,
            )
            .is_some();
        }
        let Some(&first) = token.first() else { return true };
        let matches_at = |at| {
            line[at..].get(..token.len()).is_some_and(|value| value.eq_ignore_ascii_case(token))
        };
        let uppercase = first.to_ascii_uppercase();
        if first == uppercase {
            memchr::memchr_iter(first, line).any(matches_at)
        } else {
            memchr::memchr2_iter(first, uppercase, line).any(matches_at)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        InlineIgnoreConfig, line_bounds, line_has_directive, should_skip_for_directive_search,
        trim_ascii_whitespace,
    };
    use kingfisher_core::location::OffsetSpan;

    #[test]
    fn indexed_searches_match_original_directive_searches() {
        use super::InlineIgnoreIndex;
        let config = InlineIgnoreConfig::new(&["CUSTOM:IGNORE".into()]);
        for input in [
            "first\nkingfisher:ignore\n\"\"\"\naGVsbG93b3JsZGhlbGxvd29ybGRoZWxsb3dvcmxk\n\"\"\"\nlast",
            "first\nCUSTOM:IGNORE\n  \nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4\nlast\n",
            "kingfisher:ignore\n\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4\nlast",
            "first\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4\n\nKingfisher:Ignore\nlast",
            "first\r\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4\r\ncustom:ignore\r\nlast",
            "first\nsecret = ''''\n01234567:abcdefgh\n'''\nKingfisher:Ignore\n",
            "",
            "\n\n",
            "kingfisher:ignore",
            "normal line\n",
        ] {
            let bytes = input.as_bytes();
            let index = InlineIgnoreIndex::new(&config, bytes);
            for start in 0..=bytes.len() {
                for end in start..=bytes.len() {
                    let span = OffsetSpan { start, end };
                    assert_eq!(
                        index.should_ignore(&span),
                        config.should_ignore(bytes, &span),
                        "input={input:?} span={span:?}"
                    );
                }
            }
        }
        assert!(
            !InlineIgnoreIndex::new(&InlineIgnoreConfig::disabled(), b"kingfisher:ignore")
                .should_ignore(&OffsetSpan { start: 0, end: 1 })
        );
    }

    #[test]
    fn sparse_directives_do_not_build_a_full_input_index() {
        let config = InlineIgnoreConfig::new(&[]);
        let cache = std::sync::OnceLock::new();
        let input = b"ordinary source line\nsecret_abcd1234\nordinary source line\n";
        assert!(!config.should_ignore_cached(input, &OffsetSpan { start: 22, end: 36 }, &cache));
        assert!(cache.get().is_none());
        let dense = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4\n".repeat(1000);
        assert!(!config.should_ignore_cached(
            dense.as_bytes(),
            &OffsetSpan { start: 0, end: 10 },
            &cache
        ));
        assert!(cache.get().is_some());
    }

    #[test]
    fn oversized_line_count_caps_index_memory_and_falls_back_safely() {
        let config = InlineIgnoreConfig::new(&[]);
        let mut bytes = b"secret-value".to_vec();
        bytes.extend(std::iter::repeat_n(b'\n', super::MAX_INLINE_IGNORE_INDEX_LINES + 500));
        bytes.extend_from_slice(b"kingfisher:ignore\n");
        let cache = std::sync::OnceLock::new();
        let span = OffsetSpan { start: 0, end: 12 };
        assert!(!config.should_ignore_cached(&bytes, &span, &cache));
        let index = cache.get().expect("capped sentinel should be cached");
        assert!(index.capped);
        assert!(index.lines.is_empty());
    }

    #[test]
    fn oversized_line_count_without_directives_caches_empty_index() {
        let config = InlineIgnoreConfig::new(&[]);
        let mut bytes = b"secret-value".to_vec();
        bytes.extend(std::iter::repeat_n(b'\n', super::MAX_INLINE_IGNORE_INDEX_LINES + 500));
        let cache = std::sync::OnceLock::new();
        let span = OffsetSpan { start: 0, end: 12 };
        assert!(!config.should_ignore_cached(&bytes, &span, &cache));
        let index = cache.get().expect("empty index should be cached");
        assert!(!index.capped);
        assert!(index.lines.is_empty());
    }

    #[test]
    fn dense_encoded_lines_have_one_summary_per_line() {
        use super::InlineIgnoreIndex;
        let config = InlineIgnoreConfig::new(&[]);
        let mut input = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4\n".repeat(10_000);
        input.push_str("# ordinary separator\n# kingfisher:ignore\n");
        let index = InlineIgnoreIndex::new(&config, input.as_bytes());
        assert_eq!(index.lines.len(), 10_003);
        for start in (0..10_000 * 33).step_by(33) {
            assert!(!index.should_ignore(&OffsetSpan { start, end: start + 1 }));
        }
    }

    #[test]
    fn dense_encoded_lines_without_directives_skip_line_indexing() {
        use super::InlineIgnoreIndex;
        let config = InlineIgnoreConfig::new(&[]);
        let input = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4\n".repeat(10_000);
        let index = InlineIgnoreIndex::new(&config, input.as_bytes());
        assert!(!index.capped);
        assert!(index.lines.is_empty());
        assert!(!index.should_ignore(&OffsetSpan { start: 0, end: 10 }));
    }

    #[test]
    fn bounds_cover_expected_ranges() {
        let data = b"one\ntwo\nthree";
        assert_eq!(line_bounds(data, 0, usize::MAX), Some((0, 3)));
        assert_eq!(line_bounds(data, 4, usize::MAX), Some((4, 7)));
        assert_eq!(line_bounds(data, data.len(), usize::MAX), Some((8, 13)));
    }

    #[test]
    fn bounded_line_probes_match_unlimited_bounds_at_every_limit() {
        fn original_bounds(bytes: &[u8], index: usize) -> (usize, usize) {
            let mut start = index.min(bytes.len());
            while start > 0 && bytes[start - 1] != b'\n' {
                start -= 1;
            }
            let mut end = index.min(bytes.len());
            while end < bytes.len() && bytes[end] != b'\n' {
                end += 1;
            }
            (start, end)
        }
        for bytes in
            [b"".as_slice(), b"\n\n", b"one\ntwo\nthree", b"one\r\ntwo\r\n", b"\xff\0abc\n\x80def"]
        {
            for index in 0..=bytes.len() + 2 {
                let (start, end) = original_bounds(bytes, index);
                for budget in 0..=bytes.len() + 2 {
                    assert_eq!(
                        line_bounds(bytes, index, budget),
                        (end - start <= budget).then_some((start, end)),
                        "index={index}, budget={budget}, bytes={bytes:?}"
                    );
                }
                assert_eq!(line_bounds(bytes, index, usize::MAX), Some((start, end)));
            }
        }
    }

    #[test]
    fn already_inspected_long_line_does_not_force_an_index() {
        let config = InlineIgnoreConfig::new(&[]);
        let mut bytes = vec![b'x'; 3000];
        bytes.extend_from_slice(b"\nordinary source line\n");
        let cache = std::sync::OnceLock::new();
        assert!(!config.should_ignore_cached(&bytes, &OffsetSpan { start: 10, end: 12 }, &cache));
        assert!(cache.get().is_none());
    }

    #[test]
    fn long_empty_line_runs_use_the_bounded_search_fallback() {
        let config = InlineIgnoreConfig::new(&[]);
        for directive in [false, true] {
            let mut bytes = b"secret-value".to_vec();
            bytes.extend(std::iter::repeat_n(b'\n', 8192));
            if directive {
                bytes.extend_from_slice(b"# kingfisher:ignore");
            }
            let cache = std::sync::OnceLock::new();
            let span = OffsetSpan { start: 0, end: 12 };
            assert_eq!(config.should_ignore_cached(&bytes, &span, &cache), directive);
            assert_eq!(config.should_ignore(&bytes, &span), directive);
            assert!(cache.get().is_some());
        }
    }

    #[test]
    fn minified_line_fallback_keeps_directive_results() {
        let config = InlineIgnoreConfig::new(&[]);
        for directive in [false, true] {
            let mut bytes = vec![b'x'; 16 * 1024];
            if directive {
                bytes.extend_from_slice(b" // KINGFISHER:IGNORE");
            }
            bytes.extend_from_slice(b"\nordinary line\n");
            assert!(line_bounds(&bytes, 8192, 4096).is_none());
            for start in [0, 4095, 8192, 16383, bytes.len()] {
                let cache = std::sync::OnceLock::new();
                let span = OffsetSpan { start, end: (start + 4).min(bytes.len()) };
                assert_eq!(
                    config.should_ignore_cached(&bytes, &span, &cache),
                    config.should_ignore(&bytes, &span),
                    "start={start}, directive={directive}"
                );
            }
        }
    }

    #[test]
    fn allocation_free_directive_search_matches_ascii_lowercase_reference() {
        let mut tokens =
            InlineIgnoreConfig::new(&["CUSTOM:IGNORE".into(), "ÉIgnore".into()]).tokens;
        tokens.extend([b"abc".to_vec(), b"\0\xffa".to_vec()]);
        tokens.push([vec![b'a'; 256], b"b".to_vec()].concat());
        let mut lines = [
            b"".as_slice(),
            b"aBc",
            b"# KINGFISHER:ignore",
            b"# custom:IGNORE",
            b"\0\xffA",
            "éIGNORE".as_bytes(),
            "ÉIGNORE".as_bytes(),
        ]
        .into_iter()
        .map(Vec::from)
        .collect::<Vec<_>>();
        lines.push(vec![b'A'; 8192]);
        lines.push([vec![b'A'; 8192], b"B".to_vec()].concat());
        let mut state = 0x1234_5678_9abc_def0u64;
        for length in 0..256 {
            let mut line = Vec::new();
            for _ in 0..length {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                line.push((state >> 32) as u8);
            }
            if length % 3 == 0 {
                line.extend_from_slice(b"CuStOm:IgNoRe");
            }
            lines.push(line);
        }
        for line in &lines {
            let lowercase = line.to_ascii_lowercase();
            for tokens in [tokens.as_slice(), &[Vec::new()][..], &[][..]] {
                let expected = !line.is_empty()
                    && tokens
                        .iter()
                        .any(|token| memchr::memmem::find(&lowercase, token.as_slice()).is_some());
                assert_eq!(line_has_directive(line, tokens), expected, "line={line:?}");
            }
        }
    }

    #[test]
    fn detects_directives_in_lines() {
        let tokens = vec![b"kingfisher:ignore".to_vec()];
        assert!(line_has_directive(b"secret # kingfisher:ignore", &tokens));
        assert!(line_has_directive(b"kingfisher:ignore before value", &tokens));
        assert!(line_has_directive(b"value // Gitleaks:Allow", &[b"gitleaks:allow".to_vec()]));
        assert!(!line_has_directive(b"secret", &tokens));
    }

    #[test]
    fn respects_multiline_block_comment_prefix() {
        let tokens = vec![b"kingfisher:ignore".to_vec()];
        assert!(line_has_directive(b" * kingfisher:ignore", &tokens));
    }

    #[test]
    fn ignores_multi_line_string_with_trailing_comment() {
        let blob = b"let secret = \"\"\"\nline1\nline2\n\"\"\"\n# kingfisher:ignore\n";
        let matched = b"line1\nline2\n";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::new(&[]);
        assert!(config.should_ignore(blob, &span));
    }

    #[test]
    fn ignores_multiline_with_directive_on_closing_line() {
        let blob = b"api_key = \"\"\"\nline1\nline2\n\"\"\"  // kingfisher:ignore\n";
        let matched = b"line1\nline2\n";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::new(&[]);
        assert!(config.should_ignore(blob, &span));
    }

    #[test]
    fn ignores_pem_with_directive_before_block() {
        let blob = b"// kingfisher:ignore\napi_key = \"\"\"\n-----BEGIN RSA PRIVATE KEY-----\nMIICWwIBAAKBgQC7\n-----END RSA PRIVATE KEY-----\n\"\"\"\n";
        let matched = b"MIICWwIBAAKBgQC7\n";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::new(&[]);
        assert!(config.should_ignore(blob, &span));
    }

    #[test]
    fn ignores_multiline_hex_payload_with_directive() {
        let blob = b"# kingfisher:ignore\nsecret = \"\"\"\n00112233445566778899aabbccddeeff\nffeeddccbbaa99887766554433221100\n\"\"\"\n";
        let matched = b"00112233445566778899aabbccddeeff\nffeeddccbbaa99887766554433221100\n";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::new(&[]);
        assert!(config.should_ignore(blob, &span));
    }

    #[test]
    fn ignores_multiline_base32_payload_with_directive_after_block() {
        let blob =
            b"secret = \"\"\"\nMFRGGZDFMZTWQ2LK\nONSWG4TFOQ======\n\"\"\"\n// kingfisher:ignore\n";
        let matched = b"MFRGGZDFMZTWQ2LK\nONSWG4TFOQ======\n";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::new(&[]);
        assert!(config.should_ignore(blob, &span));
    }

    #[test]
    fn ignores_multiline_without_trailing_newline() {
        let blob = b"let secret = \"\"\"\nline1\nline2\n\"\"\"\n# kingfisher:ignore\n";
        let matched = b"line1\nline2";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::new(&[]);
        assert!(config.should_ignore(blob, &span));
    }

    #[test]
    fn ignores_multiline_with_directive_before_secret() {
        let blob = b"// kingfisher:ignore\nlet secret = \"\"\"\nline1\nline2\n\"\"\"\n";
        let matched = b"line1\nline2\n";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::new(&[]);
        assert!(config.should_ignore(blob, &span));
    }

    #[test]
    fn ignores_single_line_secret_with_directive_on_previous_line() {
        let blob = b"# safe-secret\n123456\n";
        let matched = b"123456";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::new(&["safe-secret".to_string()]);
        assert!(config.should_ignore(blob, &span));
    }

    #[test]
    fn trim_ascii_whitespace_returns_inner_slice() {
        assert_eq!(trim_ascii_whitespace(b"  abc  "), b"abc");
        assert!(trim_ascii_whitespace(b"   ").is_empty());
    }

    #[test]
    fn skips_lines_with_only_delimiters() {
        assert!(should_skip_for_directive_search(b"\"\"\""));
        assert!(should_skip_for_directive_search(b"   \"\"\"   "));
        assert!(should_skip_for_directive_search(b"let secret = \"\"\""));
        assert!(!should_skip_for_directive_search(b"value"));
        assert!(should_skip_for_directive_search(b"-----BEGIN RSA PRIVATE KEY-----"));
        assert!(should_skip_for_directive_search(b"MIICWwIBAAKBgQC7"));
        assert!(should_skip_for_directive_search(b"0011223344556677"));
        assert!(should_skip_for_directive_search(b"MFRGGZDFMZTWQ2LK"));
    }

    #[test]
    fn disabled_config_never_ignores() {
        let blob = b"let secret = 'value' # kingfisher:ignore";
        let matched = b"value";
        let start = blob
            .windows(matched.len())
            .position(|window| window == matched)
            .expect("match bytes present");
        let span = OffsetSpan::from_range(start..start + matched.len());
        let config = InlineIgnoreConfig::disabled();
        assert!(!config.should_ignore(blob, &span));
    }
}

use std::io::{self, BufReader, Cursor, Read, Write};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use kingfisher_rules::{Confidence, Rule, RuleSyntax, Rules, RulesDatabase};
use kingfisher_scanner::redact::{Mode, Redactor, StreamOptions};
use tempfile::NamedTempFile;

fn write_rule_file(yaml: &str) -> NamedTempFile {
    let mut f = NamedTempFile::with_suffix(".yml").unwrap();
    f.write_all(yaml.as_bytes()).unwrap();
    f.flush().unwrap();
    f
}

fn demo_redactor() -> Redactor {
    let f = write_rule_file(
        r#"
rules:
  - name: Demo Secret
    id: demo.secret
    pattern: '(demo_[A-Z]{4})'
    confidence: low
  - name: Multiline Split
    id: demo.split
    pattern: '(start\naaa\nend)'
    confidence: low
  - name: Hidden Helper
    id: demo.hidden
    pattern: '(hid_[0-9]{4})'
    visible: false
    confidence: low
  - name: Env Only Secret
    id: demo.env_only
    pattern: '(env_[A-Z]{4})'
    path: '\.env$'
    confidence: low
"#,
    );
    Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low).unwrap()
}

#[test]
fn stream_and_whole_modes_handle_line_splits_and_crlf() {
    let redactor = demo_redactor();

    // Stream mode preserves CRLF and does not match across newlines.
    let input = "before demo_ABCD\r\nstart\naaa\nend\npartial demo_WXYZ";
    let mut out = Vec::new();
    redactor.redact_to("", &mut Cursor::new(input), &mut out, Mode::Stream, "[REDACTED]").unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "before [REDACTED]\r\nstart\naaa\nend\npartial [REDACTED]"
    );

    // Whole mode matches across newlines too.
    let mut whole_out = Vec::new();
    redactor
        .redact_to("", &mut Cursor::new(input), &mut whole_out, Mode::Whole, "[REDACTED]")
        .unwrap();
    assert_eq!(
        String::from_utf8(whole_out).unwrap(),
        "before [REDACTED]\r\n[REDACTED]\npartial [REDACTED]"
    );
}

#[test]
fn buffered_stream_matches_single_record_reads_across_refills() {
    let redactor = Redactor::new().unwrap();
    let first = concat!("ghp_", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cD0fG3iJ6");
    let second = first.replace("aB3", "Xy9");
    let encoded = STANDARD.encode(format!("value {second}"));
    let burst = format!("token={first}\r\n\nclean café\n{second} {first}\nencoded={encoded}\r\n");
    let mut input = burst.repeat(16);
    // Split a token across the 64 KiB read boundary, then enter and leave a PEM guard.
    input.push_str(&".".repeat(64 * 1024 - input.len() - 20));
    input.push_str(first);
    // The blocks between markers have no matches of their own.
    input.push_str("\r\n-----BEGIN PRIVATE KEY-----\n");
    input.push_str(&"body line\r\n".repeat(160));
    input.push_str("-----END PRIVATE KEY-----\n");
    input.push_str(&burst);
    input.push_str(&format!("tail {first} {second}"));

    let numbered = StreamOptions { replacement: "[{n}]".into(), ..StreamOptions::default() };
    for opts in [StreamOptions::default(), StreamOptions::resilient_stream(), numbered] {
        let mut expected = Vec::new();
        // A one-byte buffer cannot expose a second line to the redactor.
        let mut single = BufReader::with_capacity(1, input.as_bytes());
        let stats = redactor.redact_with_options("", &mut single, &mut expected, &opts).unwrap();
        let mut actual = Vec::new();
        let buffered = redactor.redact_reader("", input.as_bytes(), &mut actual, &opts).unwrap();
        assert_eq!(buffered, stats);
        assert_eq!(stats.records_processed, input.lines().count() as u64);
        assert_eq!(stats.redactions, 17 * 4 + 5 + 160);
        assert!(actual == expected, "output changed with buffering (resilient={})", opts.resilient);
        let text = std::str::from_utf8(&actual).unwrap();
        assert!(!text.contains(first));
        assert!(!text.contains(&second));
        assert!(!text.contains("body"));
        if opts.replacement.contains("{n}") {
            assert!(text.starts_with("token=[1]\r\n\nclean café\n[2] [1]\nencoded=[3]\r\n"));
            assert!(text.ends_with("tail [1] [2]"));
        }
    }
}

#[test]
fn buffered_stream_handles_invalid_records_in_order() {
    let redactor = demo_redactor();
    let opts = StreamOptions { replacement: "[{n}]".into(), ..StreamOptions::resilient_stream() };
    let clean = "clean\r\n".repeat(256);
    for (bad, reason) in [(0xff, "valid UTF-8"), (0, "without NUL")] {
        let mut input = format!("demo_AAAA\n{clean}bad ").into_bytes();
        input.push(bad);
        input.extend_from_slice(b" demo_BBBB\ndemo_AAAA\n");
        let mut out = Vec::new();
        let err = redactor
            .redact_reader("", &input[..], &mut out, &StreamOptions::default())
            .unwrap_err();
        assert!(err.to_string().contains(reason));
        assert_eq!(out, format!("[REDACTED]\n{clean}").as_bytes());

        let mut single = BufReader::with_capacity(1, &input[..]);
        let mut expected = Vec::new();
        let stats = redactor.redact_with_options("", &mut single, &mut expected, &opts).unwrap();
        out.clear();
        assert_eq!(redactor.redact_reader("", &input[..], &mut out, &opts).unwrap(), stats);
        assert_eq!(stats.invalid_utf8_records, u64::from(bad == 0xff));
        assert_eq!(out, expected);
        assert!(out.ends_with(b" [2]\n[1]\n"));
    }
}

#[test]
fn buffered_stream_keeps_rules_without_literals() {
    // Exercise long runs and conservative fallbacks in separate rule sets.
    let clean = "ok.\n".repeat(63); // runs start four bytes before a block boundary
    for (pattern, secret) in [
        ("([0-9]{24})", "123456789012345678901234"),
        ("([0-9]{14})", "12345678901234"),
        ("([a-fA-F0-9]{8})", "aB1234ef"),
        (r"([^\w\s]{3})", "?!+"),
    ] {
        let rule = Rule::new(RuleSyntax::new("demo.run", "No literal", pattern));
        let db = RulesDatabase::from_rules(vec![rule]).unwrap();
        let redactor = Redactor::from_rules_database(db.into()).unwrap();
        let input = format!("start\n{clean}{secret}\r\n{}", clean.repeat(6));
        let mut out = Vec::new();
        let stats = redactor
            .redact_reader("", input.as_bytes(), &mut out, &StreamOptions::default())
            .unwrap();
        assert_eq!(stats.redactions, 1, "{pattern}");
        assert_eq!(out, input.replace(secret, "[REDACTED]").as_bytes());
    }
}

#[test]
fn numbered_replacements_are_stable_and_bounded() {
    let redactor = demo_redactor();
    let input = "a=demo_AAAA b=demo_BBBB a2=demo_AAAA c=demo_CCCC";

    let mut out = Vec::new();
    redactor.redact_to("", &mut Cursor::new(input), &mut out, Mode::Stream, "<S:{n}/{n}>").unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "a=<S:1/1> b=<S:2/2> a2=<S:1/1> c=<S:3/3>");

    // Strict overflow fails closed.
    let strict_opts = StreamOptions {
        replacement: "[{n}]".into(),
        max_numbered_secrets: 2,
        ..StreamOptions::default()
    };
    let err = redactor
        .redact_with_options("", &mut Cursor::new(input), &mut Vec::new(), &strict_opts)
        .unwrap_err();
    assert!(err.to_string().contains("too many distinct numbered replacements"));
    assert!(!err.to_string().contains("demo_CCCC"));

    // Resilient FIFO eviction keeps monotonic IDs and records eviction stats.
    let resilient_opts = StreamOptions {
        replacement: "[{n}]".into(),
        max_numbered_secrets: 2,
        ..StreamOptions::resilient_stream()
    };
    let mut resilient_out = Vec::new();
    let stats = redactor
        .redact_with_options(
            "",
            &mut Cursor::new("demo_AAAA demo_BBBB demo_CCCC demo_AAAA"),
            &mut resilient_out,
            &resilient_opts,
        )
        .unwrap();
    assert_eq!(String::from_utf8(resilient_out).unwrap(), "[1] [2] [3] [4]");
    assert_eq!(stats.number_evictions, 2);
    assert_eq!(stats.redactions, 4);
}

#[test]
fn overlaps_adjacent_hidden_rules_and_inline_ignore_comments() {
    let f = write_rule_file(
        r#"
rules:
  - name: Inner
    id: demo.inner
    pattern: '(tok_[A-Z]{4})'
    confidence: low
  - name: Outer
    id: demo.outer
    pattern: '(pre_tok_[A-Z]{4}_suf)'
    confidence: low
  - name: Hidden
    id: demo.hidden
    pattern: '(hid_[0-9]{4})'
    visible: false
    confidence: low
"#,
    );
    let redactor =
        Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low).unwrap();

    // Overlapping spans merge; adjacent spans stay distinct; hidden rules still redact;
    // inline ignore comments in untrusted input MUST NEVER suppress redaction.
    let input = "pre_tok_ABCD_suf tok_AAAAtok_BBBB hid_1234 # kingfisher:ignore betterleaks:allow";
    let mut out = Vec::new();
    redactor.redact_to("", &mut Cursor::new(input), &mut out, Mode::Stream, "[{n}]").unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "[1] [2][3] [4] # kingfisher:ignore betterleaks:allow"
    );
}

#[test]
fn overlapping_filters_use_only_accepted_spans_and_the_current_record() {
    let mut f = NamedTempFile::with_suffix(".toml").unwrap();
    f.write_all(
        br#"
[[rules]]
id = "specific"
regex = '(tok_[A-Z]{4}(?:_right)?)'
specificity = 10
filter = 'containsAny(finding["fragment_raw"], ["skip-specific"])'
[[rules]]
id = "generic"
regex = '((?:left_)?tok_[A-Z]{4}(?:_right_end)?)'
specificity = -100
filter = 'containsAny(finding["fragment_raw"], ["skip-generic"])'
"#,
    )
    .unwrap();
    let (rules, _) = Rules::load_runtime_rules([f.path()], Confidence::Low).unwrap();
    let records = concat!(
        "left_tok_ABCD_right\n",     // partial overlap, redact the union
        "left_tok_ABCD_right_end\n", // generic contains specific
        "skip-generic left_tok_ABCD_right_end\n",
        "skip-specific tok_ABCD\n",
        "skip-specific skip-generic tok_ABCD\n",
        "tok_ABCD\n",
    );
    let input = records.repeat(16);
    let opts = StreamOptions { replacement: "[{n}]".into(), ..StreamOptions::default() };
    let expected = concat!(
        "[1]\n[2]\nskip-generic left_[3]_end\n",
        "skip-specific [4]\nskip-specific skip-generic tok_ABCD\n[4]\n",
    );
    // Exercise both the built-in coverage optimization and full custom
    // filter evaluation using the same deliberately overlapping rules.
    for builtins_only in [false, true] {
        let redactor = Redactor::from_selected_rules(rules.clone(), builtins_only).unwrap();
        let mut out = Vec::new();
        let stats = redactor.redact_reader("", input.as_bytes(), &mut out, &opts).unwrap();
        assert_eq!(stats.redactions, 5 * 16);
        assert_eq!(out, expected.repeat(16).as_bytes());
    }
}

#[test]
fn repeated_secret_still_evaluates_each_lines_filter_context() {
    let mut f = NamedTempFile::with_suffix(".toml").unwrap();
    f.write_all(
        br#"
[[rules]]
id = "context"
regex = '(tok_[A-Z]{4})'
filter = 'containsAny(finding.secret, ["NONE"]) || containsAny(finding.fragment_raw, ["example"])'
"#,
    )
    .unwrap();
    let redactor =
        Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low).unwrap();
    let input = "tok_ABCD\nexample tok_ABCD\ntok_NONE\ntok_XYZZ\n".repeat(64);
    let mut out = Vec::new();
    redactor.redact_reader("", input.as_bytes(), &mut out, &StreamOptions::default()).unwrap();
    let expected = "[REDACTED]\nexample tok_ABCD\ntok_NONE\n[REDACTED]\n".repeat(64);
    assert_eq!(out, expected.as_bytes());
}

#[test]
fn covered_custom_capture_still_reports_filter_errors() {
    let mut f = NamedTempFile::with_suffix(".toml").unwrap();
    f.write_all(
        br#"
[[rules]]
id = "a-specific"
regex = '(tok_[A-Z]{4})'
[[rules]]
id = "b-broad"
regex = '(tok_[A-Z]{4})'
specificity = -100
filter = 'entropy(42) < 3'
"#,
    )
    .unwrap();
    let redactor =
        Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low).unwrap();
    let err = redactor.redact("token=tok_ABCD").unwrap_err();
    assert!(err.to_string().contains("could not safely match"));
}

#[test]
fn base64_standard_urlsafe_and_nested_replace_full_outer_span() {
    let redactor = demo_redactor();
    let inner = format!("{} demo_ABCD", "~~~".repeat(16));
    let std_encoded = STANDARD.encode(&inner);
    let url_encoded = URL_SAFE.encode(&inner);
    let nested_encoded = STANDARD.encode(&std_encoded);
    assert!(
        std_encoded.ends_with('=') || url_encoded.ends_with('=') || nested_encoded.ends_with('=')
    );

    let input = format!("s={std_encoded} u={url_encoded} n={nested_encoded}");
    let out = redactor.redact(&input).unwrap();
    assert_eq!(out, "s=[REDACTED] u=[REDACTED] n=[REDACTED]");

    // Disabling Base64 leaves encoded tokens untouched.
    let opts = StreamOptions { max_decode_depth: 0, ..StreamOptions::default() };
    let mut no_b64 = Vec::new();
    redactor.redact_with_options("", &mut Cursor::new(&input), &mut no_b64, &opts).unwrap();
    assert_eq!(String::from_utf8(no_b64).unwrap(), input);
}

#[test]
fn path_filtering_respects_logical_path() {
    let redactor = demo_redactor();
    let input = "secret=env_ABCD";
    let mut anon = Vec::new();
    redactor
        .redact_to("notes.txt", &mut Cursor::new(input), &mut anon, Mode::Whole, "[X]")
        .unwrap();
    assert_eq!(String::from_utf8(anon).unwrap(), input);

    let mut env_out = Vec::new();
    redactor
        .redact_to("config/.env", &mut Cursor::new(input), &mut env_out, Mode::Whole, "[X]")
        .unwrap();
    assert_eq!(String::from_utf8(env_out).unwrap(), "secret=[X]");
}

#[test]
fn builtin_redactor_protects_multiline_pem_keys_and_isolates_decoded_blocks() {
    let redactor = Redactor::new().unwrap();

    // Multi-line PEM key streamed line-by-line is fully redacted across lines,
    // mismatched END cannot close the outer BEGIN, and text after matching END resumes.
    let pem_stream = concat!(
        "before\n",
        "-----BEGIN RSA PRIVATE KEY-----\n",
        "MIIEowIBAAKCAQEAsecretbodyline1\n",
        "-----END EC PRIVATE KEY-----\n",
        "stillsecretbodyline2\n",
        "-----END RSA PRIVATE KEY-----\n",
        "after clean line\n",
    );
    let mut out = Vec::new();
    redactor.redact_to("", &mut Cursor::new(pem_stream), &mut out, Mode::Stream, "[KEY]").unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.starts_with("before\n"));
    assert!(out.ends_with("after clean line\n"));
    assert!(!out.contains("secretbodyline1"));
    assert!(!out.contains("stillsecretbodyline2"));
    assert!(!out.contains("BEGIN RSA PRIVATE KEY"));

    // Unclosed PEM header inside a Base64 blob must NOT leak into subsequent lines.
    let unclosed_b64 = STANDARD.encode("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAbody");
    let combined = format!("encoded={unclosed_b64}\nclean trailing line\n");
    let mut out2 = Vec::new();
    redactor.redact_to("", &mut Cursor::new(&combined), &mut out2, Mode::Stream, "[KEY]").unwrap();
    assert_eq!(String::from_utf8(out2).unwrap(), "encoded=[KEY]\nclean trailing line\n");

    // Resilient mode auto-resets an unclosed PEM guard after `max_pem_lines`.
    let unclosed =
        concat!("-----BEGIN RSA PRIVATE KEY-----\n", "body1\n", "body2\n", "recovered line\n",);
    let opts = StreamOptions { max_pem_lines: 3, ..StreamOptions::resilient_stream() };
    let mut out3 = Vec::new();
    let stats =
        redactor.redact_with_options("", &mut Cursor::new(unclosed), &mut out3, &opts).unwrap();
    let out3 = String::from_utf8(out3).unwrap();
    assert_eq!(out3, "[REDACTED]\n[REDACTED]\n[REDACTED]\nrecovered line\n");
    assert_eq!(stats.pem_guard_resets, 1);

    // >32 nested BEGIN markers fail closed in strict mode without leaking input.
    let nested = "-----BEGIN RSA PRIVATE KEY-----\n".repeat(33);
    assert!(
        redactor
            .redact_to("", &mut Cursor::new(&nested), &mut Vec::new(), Mode::Stream, "[KEY]")
            .is_err()
    );

    // In resilient mode a nested marker beyond the stack limit must not
    // let the corresponding END close the outer key prematurely.
    let ends = "-----END RSA PRIVATE KEY-----\n".repeat(32);
    let stream = format!("{nested}{ends}still-secret\n-----END RSA PRIVATE KEY-----\nclean\n");
    let mut out = Vec::new();
    redactor
        .redact_reader("", stream.as_bytes(), &mut out, &StreamOptions::resilient_stream())
        .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("still-secret"));
    assert!(out.ends_with("clean\n"));
}

#[test]
fn strict_fails_closed_while_resilient_slides_over_invalid_utf8_and_oversized_records() {
    let redactor = demo_redactor();

    // Strict rejects NUL, invalid UTF-8, and oversized records.
    assert!(
        redactor
            .redact_to("", &mut Cursor::new(b"a\0demo_ABCD"), &mut Vec::new(), Mode::Stream, "[X]")
            .is_err()
    );
    assert!(
        redactor
            .redact_to(
                "",
                &mut Cursor::new(b"bad \xff demo_ABCD"),
                &mut Vec::new(),
                Mode::Stream,
                "[X]"
            )
            .is_err()
    );
    let tiny_strict = StreamOptions { max_record_bytes: 16, ..StreamOptions::default() };
    assert!(
        redactor
            .redact_with_options(
                "",
                &mut Cursor::new("0123456789abcdef demo_ABCD\n"),
                &mut Vec::new(),
                &tiny_strict
            )
            .is_err()
    );
    let zero_limit = StreamOptions { max_record_bytes: 0, ..StreamOptions::default() };
    assert!(redactor.redact_reader("", b"x".as_slice(), Vec::new(), &zero_limit).is_err());
    let tiny = StreamOptions { max_record_bytes: 1, ..StreamOptions::resilient_stream() };
    let mut tiny_out = Vec::new();
    let utf8 = "🍂é🍁\n";
    let stats = redactor.redact_reader("", utf8.as_bytes(), &mut tiny_out, &tiny).unwrap();
    assert_eq!(tiny_out, utf8.as_bytes());
    assert_eq!(stats.invalid_utf8_records, 0);

    // Resilient handles invalid UTF-8 lossily and still redacts secrets.
    let lossy = redactor.redact_bytes_lossy(b"prefix \xff\xfe demo_ABCD suffix").unwrap();
    assert_eq!(lossy, "prefix \u{FFFD}\u{FFFD} [REDACTED] suffix");

    // Resilient sliding window redacts secrets straddling chunk boundaries.
    let long_line =
        format!("{}demo_AAAA{}demo_BBBB{}\n", "x".repeat(40), "y".repeat(45), "z".repeat(40));
    let tiny_resilient =
        StreamOptions { max_record_bytes: 48, ..StreamOptions::resilient_stream() };
    let mut out = Vec::new();
    let stats = redactor
        .redact_with_options("", &mut Cursor::new(&long_line), &mut out, &tiny_resilient)
        .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("demo_AAAA"));
    assert!(!out.contains("demo_BBBB"));
    assert_eq!(
        out,
        format!("{}[REDACTED]{}[REDACTED]{}\n", "x".repeat(40), "y".repeat(45), "z".repeat(40))
    );
    assert_eq!(stats.oversized_records, 1);
    assert_eq!(stats.redactions, 2);
}

#[test]
fn resilient_preserves_contextual_captures_across_windows_and_at_eof() {
    let f = write_rule_file(
        r#"
rules:
  - name: Assigned Secret
    id: demo.assigned
    pattern: 'password=([A-Z]{8})'
    confidence: low
"#,
    );
    let redactor =
        Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low).unwrap();

    for mode in [Mode::Stream, Mode::Whole] {
        // Include both a capture straddling the cut and a capture entirely in the
        // lookahead whose required assignment prefix starts before the cut.
        for pad in [0, 5, 9, 24, 27] {
            for tail in [0, 32, 100] {
                let input = format!("{}password=ABCDEFGH{}", ".".repeat(pad), ".".repeat(tail));
                let expected = input.replace("ABCDEFGH", "[REDACTED]");
                for limit in [input.len(), 17, 32] {
                    let opts = StreamOptions {
                        mode,
                        max_record_bytes: limit,
                        ..StreamOptions::resilient_stream()
                    };
                    let mut out = Vec::new();
                    let stats =
                        redactor.redact_reader("", input.as_bytes(), &mut out, &opts).unwrap();
                    assert_eq!(out, expected.as_bytes(), "{mode:?}, {pad}, {tail}, {limit}");
                    assert_eq!(stats.records_processed, 1);
                    assert_eq!(stats.oversized_records, u64::from(input.len() > limit));
                    assert_eq!(stats.redactions, 1);
                }
            }
        }
    }
}

#[test]
fn oversized_lines_preserve_nested_pem_markers_across_window_cuts() {
    let redactor = Redactor::new().unwrap();
    let opts = StreamOptions { max_record_bytes: 32, ..StreamOptions::resilient_stream() };
    let begin = "-----BEGIN PRIVATE KEY-----";
    let end = "-----END PRIVATE KEY-----";
    // The first 64-byte window covers the nested marker, but the normal
    // 32-byte cut would split it. Losing either transition corrupts the stack.
    for pad in [0, 10, 20, 31, 32, 34] {
        let line = |marker| format!("{}{marker}{}", ".".repeat(pad), ".".repeat(120));
        for (nested_begin, nested_end) in [(line(begin), end.into()), (begin.into(), line(end))] {
            let input =
                format!("{begin}\n{nested_begin}\n{nested_end}\nhidden body\n{end}\nclean\n");
            let mut out = Vec::new();
            let stats = redactor.redact_reader("", input.as_bytes(), &mut out, &opts).unwrap();
            let output = String::from_utf8(out).unwrap();
            assert!(!output.contains("hidden body"), "pad={pad}, output={output}");
            assert!(output.ends_with("\nclean\n"), "pad={pad}, output={output}");
            assert_eq!(stats.records_processed, 6);
            assert_eq!(stats.oversized_records, 1);
        }
    }
}

#[test]
fn bounded_secret_filling_a_window_preserves_the_following_text() {
    let rule = Rule::new(RuleSyntax::new("demo.bounded", "Bounded", "(KEY_[A-Z]{12})"));
    let db = RulesDatabase::from_rules(vec![rule]).unwrap();
    let redactor = Redactor::from_rules_database(db.into()).unwrap();
    // A complete fixed-width match exactly fills the first 16-byte window.
    for mode in [Mode::Stream, Mode::Whole] {
        let opts = StreamOptions {
            mode,
            max_record_bytes: 8,
            replacement: "[{n}]".into(),
            ..StreamOptions::resilient_stream()
        };
        for (input, expected) in [
            ("KEY_ABCDEFGHIJKL/logs tag\n", "[1]/logs tag\n"),
            ("KEY_ABCDEFGHIJKLKEY_ABCDEFGHIJKL\n", "[1][1]\n"),
        ] {
            let mut out = Vec::new();
            redactor.redact_reader("", input.as_bytes(), &mut out, &opts).unwrap();
            assert_eq!(out, expected.as_bytes());
        }
    }
}

#[test]
fn buffered_builtin_overlap_still_protects_generic_continuations() {
    let redactor = Redactor::new().unwrap();
    let token = concat!("ghp_", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cD0fG3iJ6");
    // The specific rule already covers the generic capture, but only the
    // generic assignment can explain the continuation past this window.
    let opts = StreamOptions { max_record_bytes: 23, ..StreamOptions::resilient_stream() };
    let input = format!("token={token}BND_SUFFIX done\n");
    let mut out = Vec::new();
    redactor.redact_reader("", input.as_bytes(), &mut out, &opts).unwrap();
    assert_eq!(out, b"token=[REDACTED] done\n");
}

#[test]
fn oversized_non_pem_secret_is_suppressed_until_delimiter() {
    let f = write_rule_file(
        r#"
rules:
  - name: Giant Secret
    id: demo.giant
    pattern: '(GIANT_[A-Z]{8,})'
    confidence: low
  - name: Giant Assignment
    id: demo.giant.assigned
    pattern: 'password=([A-Z]{8,})'
    confidence: low
"#,
    );
    let redactor =
        Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low).unwrap();
    let input = format!("tok=GIANT_{} after\n", "Q".repeat(200));
    let opts = StreamOptions { max_record_bytes: 32, ..StreamOptions::resilient_stream() };
    let mut out = Vec::new();
    redactor.redact_with_options("", &mut Cursor::new(&input), &mut out, &opts).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("QQQQ"));
    assert!(out.starts_with("tok=[REDACTED]"));
    assert!(out.ends_with(" after\n"));

    // Count malformed input even when we never emit the continuation.
    for (suffix, invalid) in [(&b"\xff\xff"[..], 1), ("é".as_bytes(), 0)] {
        let mut input = format!("GIANT_{}", "Q".repeat(121)).into_bytes();
        input.extend_from_slice(suffix);
        input.extend_from_slice(b" after\n");
        let mut out = Vec::new();
        let stats = redactor.redact_reader("", &input[..], &mut out, &opts).unwrap();
        assert_eq!(out, b"[REDACTED] after\n");
        assert_eq!(stats.invalid_utf8_records, invalid);
    }

    for tail in ["", " after\n"] {
        let input = format!("password={}{}", "Q".repeat(200), tail);
        let mut out = Vec::new();
        let stats = redactor.redact_reader("", input.as_bytes(), &mut out, &opts).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), format!("password=[REDACTED]{tail}"));
        assert_eq!(stats.records_processed, 1);
        assert_eq!(stats.redactions, 1);
    }
}

#[test]
fn path_only_rules_are_rejected() {
    let f = write_rule_file(
        r#"
rules:
  - name: Path Only
    id: demo.pathonly
    pattern: ''
    path: '\.pem$'
    betterleaks_path_only: true
    confidence: low
"#,
    );
    let err = Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low)
        .err()
        .expect("path-only rule must fail");
    assert!(err.to_string().contains("content rule"));
}

#[test]
fn handles_eintr_on_read_and_write() {
    struct FlakyWriter {
        inner: Vec<u8>,
        interrupts_left: usize,
    }
    impl Write for FlakyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.interrupts_left > 0 {
                self.interrupts_left -= 1;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "retry"));
            }
            self.inner.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let redactor = demo_redactor();
    let mut writer = FlakyWriter { inner: Vec::new(), interrupts_left: 3 };
    redactor
        .redact_to("", &mut Cursor::new("hi demo_ABCD\n"), &mut writer, Mode::Stream, "[X]")
        .unwrap();
    assert_eq!(String::from_utf8(writer.inner).unwrap(), "hi [X]\n");
}

#[test]
fn betterleaks_filter_does_not_panic_on_non_utf8_regex_boundary() {
    // Byte-oriented `(?-u)` pattern can land mid-codepoint on multi-byte UTF-8 input.
    let mut f = tempfile::Builder::new().suffix(".toml").tempfile().unwrap();
    write!(
        f,
        r#"
[[rules]]
id = "utf8-filter-rule"
description = "Mid-UTF8 Filter Rule"
regex = '(?-u)pre_(..)._end'
filter = 'Secret == "never"'
"#
    )
    .unwrap();
    let redactor =
        Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low).unwrap();
    // '€' is 3 bytes (0xE2 0x82 0xAC); capture `(..)` slices mid-codepoint.
    let input = "pre_€_end\n";
    let mut out = Vec::new();
    redactor.redact_to("", &mut Cursor::new(input), &mut out, Mode::Stream, "[R]").unwrap();
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out, "pre_[R]_end\n");
}

#[test]
fn resilient_assignment_after_pem_close_in_same_window_does_not_leak() {
    let redactor = Redactor::new().unwrap();
    // Deterministic high-entropy value longer than the 128-byte window (max_record_bytes = 64).
    const ALPHABET: &[u8] = b"aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cD0fG3iJ6kL9nO2qR5tU8wX1zA4bC7eF0hI3m";
    let mut state: u32 = 0x1234_5678;
    let secret: String = (0..180)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ALPHABET[((state >> 16) as usize) % ALPHABET.len()] as char
        })
        .collect();
    let tail_probe = &secret[secret.len() - 24..];

    // 64 body bytes ensures `Mode::Whole` also enters the closing window with `pem_was_open == true`.
    let pem_body = "B".repeat(64);
    for (mode, expected_prefix) in [
        (Mode::Stream, "[REDACTED]\n[REDACTED]\n[REDACTED]"),
        (Mode::Whole, "[REDACTED][REDACTED]"),
    ] {
        let opts =
            StreamOptions { mode, max_record_bytes: 64, ..StreamOptions::resilient_stream() };
        for sep in [" api_key=", "="] {
            let input = format!(
                "-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\nbody-----END RSA PRIVATE KEY-----{sep}{secret} after\n"
            );
            let mut out = Vec::new();
            redactor.redact_reader("", input.as_bytes(), &mut out, &opts).unwrap();
            let out = String::from_utf8(out).unwrap();
            assert!(!out.contains(&secret[..24]), "mode={mode:?} sep={sep:?} leaked head: {out:?}");
            assert!(!out.contains(tail_probe), "mode={mode:?} sep={sep:?} leaked tail: {out:?}");
            assert_eq!(
                out,
                format!("{expected_prefix}{sep}[REDACTED] after\n"),
                "mode={mode:?} sep={sep:?}"
            );
        }
    }
}

#[test]
fn resilient_lookahead_assignment_preserves_numbering_and_trailing_text() {
    let f = write_rule_file(
        r#"
rules:
  - name: Assigned Token
    id: demo.assigned
    pattern: 'api_key=([A-Za-z0-9]{16,})'
    confidence: low
"#,
    );
    let redactor =
        Redactor::with_rules(&[f.path().to_str().unwrap()], false, Confidence::Low).unwrap();
    let secret = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
    // max_record_bytes = 32 -> window_bytes = 64, emit_end = 32.
    // Pad 36 bytes so `api_key=` starts in the overlap (prefix_start >= emit_end),
    // and pad 16 bytes so `0 < prefix_start < emit_end` while still fitting in the
    // shifted next window.
    for pad_len in [36usize, 16usize] {
        let pad = "p".repeat(pad_len);
        let input = format!("api_key={secret}\n{pad} api_key={secret}:keep_me_after_colon\n");
        let opts = StreamOptions {
            max_record_bytes: 32,
            replacement: "[S:{n}]".into(),
            ..StreamOptions::resilient_stream()
        };
        let mut out = Vec::new();
        redactor.redact_reader("", input.as_bytes(), &mut out, &opts).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("api_key=[S:1]\n{pad} api_key=[S:1]:keep_me_after_colon\n"),
            "pad_len={pad_len}"
        );
    }
}

#[test]
fn resilient_oversized_line_at_max_pem_lines_closes_end_marker_cleanly() {
    let redactor = Redactor::new().unwrap();
    let opts = StreamOptions {
        max_record_bytes: 32,
        max_pem_lines: 4,
        ..StreamOptions::resilient_stream()
    };

    // 4th line is oversized with `-----END` straddling the 64-byte window edge.
    let closed = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nbody2\nbody3\n{}-----END RSA PRIVATE KEY----- visible\n",
        "A".repeat(55)
    );
    let mut out = Vec::new();
    let stats = redactor.redact_reader("", closed.as_bytes(), &mut out, &opts).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("AAA"), "key body leaked: {out:?}");
    assert!(out.ends_with(" visible\n"), "text after END was over-redacted: {out:?}");
    assert_eq!(stats.pem_guard_resets, 0);

    // An unclosed oversized 4th line still resets the guard once its newline arrives.
    let unclosed = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nbody2\nbody3\n{}\nline5_visible\n",
        "A".repeat(120)
    );
    let mut out = Vec::new();
    let stats = redactor.redact_reader("", unclosed.as_bytes(), &mut out, &opts).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("AAA"), "key body leaked: {out:?}");
    assert!(out.ends_with("\nline5_visible\n"), "line 5 should be preserved: {out:?}");
    assert_eq!(stats.pem_guard_resets, 1);
}

#[test]
fn parallel_stream_matches_single_threaded_across_chunks_numbering_pem_base64_and_eof() {
    let redactor = Redactor::new().unwrap();
    let ghp_a = "ghp_0123456789abcdef0123456789abcdef0123";
    let ghp_b = "ghp_fedcba9876543210fedcba9876543210fedc";
    let ghp_c = "ghp_111122223333444455556666777788889999";
    let ghp_d = "ghp_aaaaBBBBccccDDDDeeeeFFFF000011112222";
    let ghp_e = "ghp_999988887777666655554444333322221111";
    let b64_secret = STANDARD.encode(format!("token={ghp_b}").as_bytes());
    let clean = "2026-04-20T12:00:00Z INFO worker=http status=200 latency_ms=14 path=/healthz\n";

    // Build ~1 MiB input crossing warmup (128 KiB) and multiple 256 KiB parallel chunks.
    let mut strict_input = Vec::with_capacity(1_100_000);
    let push_clean = |buf: &mut Vec<u8>, target_len: usize| {
        while buf.len() < target_len {
            buf.extend_from_slice(clean.as_bytes());
        }
    };

    push_clean(&mut strict_input, 50_000);
    strict_input.extend_from_slice(format!("a={ghp_a} b={ghp_b}\r\n").as_bytes());
    // PEM block straddling the 128 KiB warmup -> parallel pool transition.
    push_clean(&mut strict_input, 130_950);
    strict_input.extend_from_slice(b"-----BEGIN RSA PRIVATE KEY-----\r\n");
    for i in 0..8 {
        strict_input
            .extend_from_slice(format!("MIIEowIBAAKCAQEAline{i:02}SecretBodyData\r\n").as_bytes());
    }
    strict_input.extend_from_slice(b"-----END RSA PRIVATE KEY-----\r\n");

    // Secrets + Base64 across chunks 1 and 2, triggering FIFO numbering eviction in resilient mode.
    push_clean(&mut strict_input, 300_000);
    strict_input.extend_from_slice(format!("c={ghp_c} b64={b64_secret}\n").as_bytes());
    // PEM block straddling the ~384 KiB parallel chunk boundary.
    push_clean(&mut strict_input, 393_150);
    strict_input.extend_from_slice(b"-----BEGIN EC PRIVATE KEY-----\n");
    for i in 0..10 {
        strict_input.extend_from_slice(format!("MHcCAQEEIboundaryKeyBodyLine{i:02}\n").as_bytes());
    }
    strict_input.extend_from_slice(b"-----END EC PRIVATE KEY-----\n");

    push_clean(&mut strict_input, 700_000);
    strict_input.extend_from_slice(format!("d={ghp_d} e={ghp_e} a_again={ghp_a}\n").as_bytes());
    push_clean(&mut strict_input, 980_000);
    // Final line without trailing newline.
    strict_input.extend_from_slice(format!("tail={ghp_c}").as_bytes());

    let strict_base = StreamOptions { replacement: "[SEC:{n}]".into(), ..StreamOptions::default() };
    let mut out_1 = Vec::new();
    let stats_1 = redactor
        .redact_reader(
            "app.log",
            strict_input.as_slice(),
            &mut out_1,
            &StreamOptions { jobs: 1, ..strict_base.clone() },
        )
        .unwrap();
    let mut out_4 = Vec::new();
    let stats_4 = redactor
        .redact_reader(
            "app.log",
            strict_input.as_slice(),
            &mut out_4,
            &StreamOptions { jobs: 4, ..strict_base },
        )
        .unwrap();
    assert_eq!(out_4, out_1);
    assert_eq!(stats_4, stats_1);
    assert!(!String::from_utf8(out_4).unwrap().contains("ghp_"));

    // Resilient parity with invalid UTF-8, NUL bytes, oversized lines, numbering
    // evictions, and an unclosed PEM key spanning a parallel chunk boundary.
    let mut resilient_input = strict_input;
    resilient_input.extend_from_slice(b"\n");
    resilient_input.extend_from_slice(b"bad utf8 \xff\xfe with ");
    resilient_input.extend_from_slice(ghp_a.as_bytes());
    resilient_input.extend_from_slice(b"\n");
    resilient_input.extend_from_slice(b"nul \0 byte with ");
    resilient_input.extend_from_slice(ghp_b.as_bytes());
    resilient_input.extend_from_slice(b"\n");
    // Oversized single line (> 512 bytes) between chunks.
    resilient_input.extend_from_slice(&vec![b'x'; 700]);
    resilient_input.extend_from_slice(format!(" {ghp_d} ").as_bytes());
    resilient_input.extend_from_slice(&vec![b'y'; 700]);
    resilient_input.extend_from_slice(b"\n");
    // Unclosed PEM key hitting max_pem_lines = 5 across chunk boundary.
    let target = resilient_input.len() + 260_000;
    push_clean(&mut resilient_input, target);
    resilient_input.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
    for i in 0..8 {
        resilient_input.extend_from_slice(format!("unclosed_line_{i}\n").as_bytes());
    }
    resilient_input.extend_from_slice(format!("after_reset={ghp_e}\n").as_bytes());

    let resilient_base = StreamOptions {
        replacement: "[R:{n}]".into(),
        max_record_bytes: 512,
        max_numbered_secrets: 3,
        max_pem_lines: 5,
        ..StreamOptions::resilient_stream()
    };
    let mut r_out_1 = Vec::new();
    let r_stats_1 = redactor
        .redact_reader(
            "app.log",
            resilient_input.as_slice(),
            &mut r_out_1,
            &StreamOptions { jobs: 1, ..resilient_base.clone() },
        )
        .unwrap();
    let mut r_out_4 = Vec::new();
    let r_stats_4 = redactor
        .redact_reader(
            "app.log",
            resilient_input.as_slice(),
            &mut r_out_4,
            &StreamOptions { jobs: 4, ..resilient_base },
        )
        .unwrap();
    assert_eq!(r_out_4, r_out_1);
    assert_eq!(r_stats_4, r_stats_1);
    assert!(r_stats_4.number_evictions > 0);
    assert!(r_stats_4.pem_guard_resets > 0);
}

#[test]
fn parallel_strict_fails_closed_at_exact_record_without_hanging_workers() {
    let redactor = Redactor::new().unwrap();
    let ghp = "ghp_0123456789abcdef0123456789abcdef0123";
    let clean = "2026-04-20T12:00:00Z INFO ok line for strict failure parity test\n";

    // Build ~900 KiB input so the parallel pool is active when the error hits.
    let mut base = Vec::with_capacity(950_000);
    while base.len() < 600_000 {
        base.extend_from_slice(clean.as_bytes());
    }
    base.extend_from_slice(format!("before_err={ghp}\n").as_bytes());

    let cases: [(&str, Vec<u8>, usize); 3] = [
        ("invalid_utf8", b"bad \xff line\n".to_vec(), 4096),
        ("nul_byte", b"nul \0 line\n".to_vec(), 4096),
        ("oversized_line", [vec![b'a'; 5000], b"\n".to_vec()].concat(), 4096),
    ];

    for (name, bad_line, limit) in cases {
        let mut input = base.clone();
        input.extend_from_slice(&bad_line);
        while input.len() < 950_000 {
            input.extend_from_slice(clean.as_bytes());
        }

        let opts = StreamOptions { max_record_bytes: limit, ..StreamOptions::default() };
        let mut out_1 = Vec::new();
        let err_1 = redactor
            .redact_reader(
                "",
                input.as_slice(),
                &mut out_1,
                &StreamOptions { jobs: 1, ..opts.clone() },
            )
            .unwrap_err();
        let mut out_4 = Vec::new();
        let err_4 = redactor
            .redact_reader("", input.as_slice(), &mut out_4, &StreamOptions { jobs: 4, ..opts })
            .unwrap_err();

        assert_eq!(out_4, out_1, "prefix mismatch for {name}");
        assert_eq!(err_4.to_string(), err_1.to_string(), "error mismatch for {name}");
    }
}

#[test]
fn parallel_stream_flushes_live_pipe_after_bulk_burst_before_eof() {
    use std::sync::mpsc;

    struct ChannelReader {
        rx: mpsc::Receiver<Vec<u8>>,
        cur: Vec<u8>,
        pos: usize,
    }
    impl Read for ChannelReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.cur.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.cur = chunk;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let take = (self.cur.len() - self.pos).min(buf.len());
            buf[..take].copy_from_slice(&self.cur[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    struct ChannelWriter {
        tx: mpsc::Sender<Vec<u8>>,
    }
    impl Write for ChannelWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !buf.is_empty() {
                let _ = self.tx.send(buf.to_vec());
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let redactor = Redactor::new().unwrap();
    let (in_tx, in_rx) = mpsc::channel();
    let (out_tx, out_rx) = mpsc::channel();

    // Send 3x 70 KiB chunks to trigger the parallel pool, then pause mid-stream
    // and send a single live line without closing EOF.
    let clean_line = "2026-04-20T12:00:00Z INFO burst line padding for live pipe test\n";
    let mut burst = Vec::with_capacity(72_000);
    while burst.len() < 70_000 {
        burst.extend_from_slice(clean_line.as_bytes());
    }
    let expected_burst_bytes = burst.len() * 3;
    for _ in 0..3 {
        in_tx.send(burst.clone()).unwrap();
    }

    let handle = std::thread::spawn(move || {
        let reader = ChannelReader { rx: in_rx, cur: Vec::new(), pos: 0 };
        let writer = ChannelWriter { tx: out_tx };
        let opts = StreamOptions { jobs: 4, ..StreamOptions::default() };
        redactor.redact_reader("", reader, writer, &opts).unwrap()
    });

    // Send a short live line (split across two small writes to also test
    // `ReadStep::FlushAndRetry` with in-flight burst work).
    let ghp = "ghp_0123456789abcdef0123456789abcdef0123";
    in_tx.send(b"live=".to_vec()).unwrap();
    // Wait until the burst drains BEFORE the live newline arrives.
    let mut received = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while received.len() < expected_burst_bytes {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let chunk = out_rx
            .recv_timeout(remaining)
            .expect("burst should flush while paused mid-line before EOF");
        received.extend_from_slice(&chunk);
    }

    in_tx.send(format!("{ghp}\n").into_bytes()).unwrap();
    let expected_tail = b"live=[REDACTED]\n";
    while received.len() < expected_burst_bytes + expected_tail.len() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let chunk =
            out_rx.recv_timeout(remaining).expect("live line should flush immediately before EOF");
        received.extend_from_slice(&chunk);
    }
    assert!(received.ends_with(expected_tail));

    drop(in_tx);
    let stats = handle.join().unwrap();
    assert_eq!(stats.redactions, 1);
}

#[test]
fn dense_chunk_gate_matches_single_record_line_semantics() {
    use std::io::Cursor;

    let redactor = Redactor::new().unwrap();
    let ghp_a = "ghp_0123456789abcdef0123456789abcdef0123";
    let ghp_b = "ghp_fedcba9876543210fedcba9876543210fedc";
    let aws_ak = "AKIAIOSFODNN7EXAMPLE";
    let b64_secret = base64::engine::general_purpose::STANDARD.encode(format!("token={ghp_b}"));

    // Every line contains common literals (`api`, `service`, `token`) so
    // `mark_redaction_blocks` marks every 256-byte block and triggers the
    // chunk-level SIMD `scan_regions_into` branch across multiple 256 KiB chunks.
    let mut input = String::with_capacity(800_000);
    let padding = "x".repeat(600);
    let mut i = 0usize;
    while input.len() < 750_000 {
        match i % 9 {
            0 => {
                input.push_str(
                    "2026-04-20T12:00:00Z INFO service=checkout path=/api/v1/orders ok=true\n",
                );
            }
            1 => {
                // Start-of-line secret with CRLF.
                input.push_str(ghp_a);
                input.push_str(" service=checkout path=/api/v1/auth\r\n");
            }
            2 => {
                // Secret touching exact end-of-line with CRLF.
                input.push_str("service=checkout path=/api/v1/users auth=");
                input.push_str(ghp_b);
                input.push_str("\r\n");
            }
            3 => {
                // Long line with multiple separated matches (multi-window on one line).
                input.push_str("service=checkout path=/api/v1/batch a=");
                input.push_str(ghp_a);
                input.push(' ');
                input.push_str(&padding);
                input.push_str(" b=");
                input.push_str(ghp_b);
                input.push('\n');
            }
            4 => {
                // Base64-encoded secret on a dense keyword line.
                input.push_str("service=checkout path=/api/v1/blob payload=");
                input.push_str(&b64_secret);
                input.push('\n');
            }
            5 => {
                // Keyword on line N, high-entropy non-prefixed value on line N+1:
                // must never leak keywords across lines.
                input.push_str("service=checkout path=/api/v1/config aws_secret_access_key=\n");
                input.push_str("wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY\n");
            }
            6 => {
                input.push_str("service=checkout path=/api/v1/aws key=");
                input.push_str(aws_ak);
                input.push('\n');
            }
            _ => {
                input.push_str(
                    "2026-04-20T12:00:01Z INFO service=billing path=/api/v1/invoices status=200\n",
                );
            }
        }
        i += 1;
    }
    // Trailing partial line without newline.
    input.push_str("service=checkout path=/api/v1/tail ");
    input.push_str(ghp_a);

    // Ground truth: unbuffered line-by-line via a 1-line-at-a-time BufRead so
    // `finish_burst` is never engaged.
    struct OneLineBuf<'a> {
        rest: &'a [u8],
    }
    impl io::Read for OneLineBuf<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.rest.len());
            buf[..n].copy_from_slice(&self.rest[..n]);
            self.rest = &self.rest[n..];
            Ok(n)
        }
    }
    impl io::BufRead for OneLineBuf<'_> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.rest.is_empty() {
                return Ok(&[]);
            }
            let end = self.rest.iter().position(|&b| b == b'\n').map_or(self.rest.len(), |p| p + 1);
            Ok(&self.rest[..end])
        }
        fn consume(&mut self, amt: usize) {
            self.rest = &self.rest[amt..];
        }
    }

    let base_opts = StreamOptions {
        replacement: "<SECRET:{n}>".to_string(),
        jobs: 1,
        ..StreamOptions::default()
    };
    let mut expected = Vec::new();
    let expected_stats = redactor
        .redact_with_options(
            "logs/api.log",
            &mut OneLineBuf { rest: input.as_bytes() },
            &mut expected,
            &base_opts,
        )
        .unwrap();
    assert!(expected_stats.redactions > 100);

    let mut serial_out = Vec::new();
    let serial_stats = redactor
        .redact_reader("logs/api.log", Cursor::new(input.as_bytes()), &mut serial_out, &base_opts)
        .unwrap();
    assert_eq!(serial_out, expected, "jobs=1 burst dense gate diverged from line-by-line");
    assert_eq!(serial_stats, expected_stats);

    let mut parallel_out = Vec::new();
    let parallel_opts = StreamOptions { jobs: 4, ..base_opts };
    let parallel_stats = redactor
        .redact_reader(
            "logs/api.log",
            Cursor::new(input.as_bytes()),
            &mut parallel_out,
            &parallel_opts,
        )
        .unwrap();
    assert_eq!(parallel_out, expected, "jobs=4 parallel dense gate diverged from line-by-line");
    assert_eq!(parallel_stats, expected_stats);
}

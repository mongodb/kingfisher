use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

const DEMO_RULES: &str = r#"
rules:
  - name: Demo Secret
    id: demo.secret
    pattern: '(demo_[A-Z]{4})'
    confidence: low
  - name: Multiline Split
    id: demo.split
    pattern: '(start\naaa\nend)'
    confidence: low
  - name: Legacy
    id: demo.secret-legacy
    pattern: '(old_[A-Z]{4})'
    confidence: low
  - name: Other
    id: demo.secretary
    pattern: '(other_[A-Z]{4})'
    confidence: low
"#;

#[test]
fn cli_redact_streams_live_before_eof() {
    let dir = TempDir::new().unwrap();
    let rules = dir.path().join("rules.yml");
    fs::write(&rules, DEMO_RULES).unwrap();

    for resilient in [false, true] {
        let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
        cmd.arg("redact");
        if resilient {
            cmd.arg("--resilient");
        }
        let mut child = cmd
            .arg("--rules-path")
            .arg(&rules)
            .args(["--no-builtins", "--replacement", "<S:{n}>"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, rx) = mpsc::channel();
        let reader = thread::spawn(move || {
            loop {
                let mut line = String::new();
                if stdout.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                tx.send(line).unwrap();
            }
        });
        let mut next_line = || {
            rx.recv_timeout(Duration::from_secs(10)).unwrap_or_else(|err| {
                let _ = child.kill();
                let _ = child.wait();
                panic!("waiting for a complete log line (resilient={resilient}): {err}");
            })
        };

        // A partial next record must not delay the preceding complete line.
        stdin.write_all(b"first demo_AAAA\nsecond demo_BB").unwrap();
        assert_eq!(next_line(), "first <S:1>\n");
        stdin.write_all(b"BB and demo_AAAA\nthird demo_AAAA\n").unwrap();
        assert_eq!(next_line(), "second <S:2> and <S:1>\n");
        assert_eq!(next_line(), "third <S:1>\n");

        // Leave enough complete lines after the first for the buffered fast path.
        // The partial tail must not hold back any complete output in the burst.
        let clean = ".".repeat(2048);
        let burst = format!("start\n{clean}\nnext demo_CCCC\ntail demo_CC");
        stdin.write_all(burst.as_bytes()).unwrap();
        assert_eq!(next_line(), "start\n");
        assert_eq!(next_line(), format!("{clean}\n"));
        assert_eq!(next_line(), "next <S:3>\n");
        stdin.write_all(b"CC\n").unwrap();
        assert_eq!(next_line(), "tail <S:3>\n");

        drop(stdin);
        assert!(child.wait().unwrap().success());
        reader.join().unwrap();
    }
}

#[test]
fn cli_redact_keeps_selected_detectors_in_scan_skipped_directories() {
    let dir = TempDir::new().unwrap();
    let nested = dir.path().join("node_modules").join("sample");
    fs::create_dir_all(&nested).unwrap();
    let input = nested.join("app.log");
    fs::write(
        &input,
        concat!(
            "token=ghp_",
            "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cD0fG3iJ6\n",
            "-----BEGIN PRIVATE KEY-----\nsynthetic-body\n-----END PRIVATE KEY-----\n",
            "done\n",
        ),
    )
    .unwrap();
    cargo_bin_cmd!("kingfisher")
        .args(["redact", "--rule", "betterleaks.github-pat"])
        .args(["--rule", "betterleaks.private-key"])
        .arg(&input)
        .assert()
        .success()
        .stdout("token=[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED]\ndone\n");
}

#[test]
fn cli_redact_respects_rule_paths_in_nested_files() {
    let dir = TempDir::new().unwrap();
    let nested = dir.path().join("project");
    fs::create_dir(&nested).unwrap();
    let text = "repo_token: aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cD0fG3\n";
    for (name, expected) in [(".coveralls.yml", "repo_token: [REDACTED]\n"), ("other.yml", text)] {
        let input = nested.join(name);
        fs::write(&input, text).unwrap();
        cargo_bin_cmd!("kingfisher")
            .args(["redact", "--rule", "betterleaks.coveralls-repo-token-coveralls-yml"])
            .arg(&input)
            .assert()
            .success()
            .stdout(expected);
    }
}

#[test]
fn cli_redact_streams_file_larger_than_whole_record_limit() {
    let dir = TempDir::new().unwrap();
    let rules = dir.path().join("rules.yml");
    let input = dir.path().join("input.log");
    let output = dir.path().join("output.log");
    fs::write(&rules, DEMO_RULES).unwrap();

    // Split the first secret across a 64 KiB read, then exceed 32 MiB in total.
    // Generate and verify one record at a time to bound test memory as well.
    const ROWS: usize = 512;
    let prefix = ".".repeat(64 * 1024 - 4);
    let row = format!("{prefix}demo_AAAA\r\n");
    let tail = "tail demo_BBBB";
    {
        let mut file = File::create(&input).unwrap();
        for _ in 0..ROWS {
            file.write_all(row.as_bytes()).unwrap();
        }
        file.write_all(tail.as_bytes()).unwrap();
    }

    // Files default to streaming mode, so large logs work without `--stream`.
    let result = cargo_bin_cmd!("kingfisher")
        .args(["redact", "--no-builtins", "--rules-path"])
        .arg(&rules)
        .arg("--max-record-bytes")
        .arg(row.len().to_string())
        .args(["--stats", "-o"])
        .arg(&output)
        .arg(&input)
        .assert()
        .success();

    let expected = format!("{prefix}[REDACTED]\r\n");
    let expected_tail = "tail [REDACTED]";
    let stats = format!(
        "records={} bytes_in={} bytes_out={} redactions={}",
        ROWS + 1,
        ROWS * row.len() + tail.len(),
        ROWS * expected.len() + expected_tail.len(),
        ROWS + 1
    );
    assert!(result.get_output().stdout.is_empty());
    let stderr = String::from_utf8_lossy(&result.get_output().stderr);
    assert!(stderr.contains(&stats), "{stderr}");
    let mut reader = BufReader::new(File::open(&output).unwrap());
    let mut line = String::new();
    for i in 0..ROWS {
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line == expected, "incorrect output at row {i}");
    }
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, expected_tail);
    assert!(reader.fill_buf().unwrap().is_empty());

    // Explicit `--whole` mode enforces the memory limit and never silently falls back.
    let rejected = cargo_bin_cmd!("kingfisher")
        .args(["redact", "--whole", "--no-builtins", "--rules-path"])
        .arg(&rules)
        .arg("--max-record-bytes")
        .arg(row.len().to_string())
        .arg(&input)
        .assert()
        .failure()
        .stdout("");
    assert!(String::from_utf8_lossy(&rejected.get_output().stderr).contains("stream mode"));
}

#[test]
fn cli_redact_whole_file_and_private_output_no_clobber() {
    let dir = TempDir::new().unwrap();
    let rules = dir.path().join("rules.yml");
    let input = dir.path().join("in.txt");
    let output = dir.path().join("out.txt");
    fs::write(&rules, DEMO_RULES).unwrap();
    fs::write(&input, "x=demo_ABCD\nstart\naaa\nend\n").unwrap();

    // Default file mode streams line-by-line, so multiline non-PEM patterns need `--whole`.
    let streamed = cargo_bin_cmd!("kingfisher")
        .args(["redact"])
        .arg(&input)
        .args(["--rules-path"])
        .arg(&rules)
        .args(["--no-builtins", "--stats"])
        .assert()
        .success()
        .stdout("x=[REDACTED]\nstart\naaa\nend\n");
    let streamed_stderr = String::from_utf8_lossy(&streamed.get_output().stderr);
    assert!(streamed_stderr.contains("redact: records=4"));
    assert!(streamed_stderr.contains("redactions=1"));

    // `--whole` buffers the file as one record for multiline detection.
    let assert = cargo_bin_cmd!("kingfisher")
        .args(["redact", "--whole"])
        .arg(&input)
        .args(["--rules-path"])
        .arg(&rules)
        .args(["--no-builtins", "-o"])
        .arg(&output)
        .arg("--stats")
        .assert()
        .success();

    assert!(assert.get_output().stdout.is_empty());
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("redact: records=1"));
    assert!(stderr.contains("redactions=2"));
    assert_eq!(fs::read_to_string(&output).unwrap(), "x=[REDACTED]\n[REDACTED]\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&output).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Re-running with the same output file fails closed without clobbering.
    cargo_bin_cmd!("kingfisher")
        .args(["redact", "--whole"])
        .arg(&input)
        .args(["--rules-path"])
        .arg(&rules)
        .args(["--no-builtins", "-o"])
        .arg(&output)
        .assert()
        .failure();
    assert_eq!(fs::read_to_string(&output).unwrap(), "x=[REDACTED]\n[REDACTED]\n");
}

#[test]
fn cli_redact_resilient_and_rule_selectors_and_error_cases() {
    let dir = TempDir::new().unwrap();
    let rules = dir.path().join("rules.yml");
    fs::write(&rules, DEMO_RULES).unwrap();

    // Resilient mode tolerates invalid UTF-8 on stdin and prints clean stdout.
    let res = cargo_bin_cmd!("kingfisher")
        .args(["redact", "--rules-path"])
        .arg(&rules)
        .args(["--no-builtins", "--resilient", "--max-record-bytes", "32"])
        .write_stdin(b"bad \xff demo_ABCD\n".as_slice())
        .assert()
        .success();
    assert_eq!(String::from_utf8_lossy(&res.get_output().stdout), "bad \u{FFFD} [REDACTED]\n");
    assert!(res.get_output().stderr.is_empty());

    // `--exclude-rule` disables matching rule cleanly.
    let excluded = cargo_bin_cmd!("kingfisher")
        .args(["redact", "--rules-path"])
        .arg(&rules)
        .args(["--no-builtins", "--exclude-rule", "demo.secret"])
        .write_stdin("demo_ABCD\n")
        .assert()
        .success();
    assert_eq!(String::from_utf8_lossy(&excluded.get_output().stdout), "demo_ABCD\n");

    // Invalid option combinations fail closed with empty stdout.
    let bad =
        cargo_bin_cmd!("kingfisher").args(["redact", "--stream", "--whole"]).assert().failure();
    assert!(bad.get_output().stdout.is_empty());

    let bad_depth = cargo_bin_cmd!("kingfisher")
        .args(["redact", "--rules-path"])
        .arg(&rules)
        .args(["--no-builtins", "--max-decode-depth", "6"])
        .write_stdin("hello\n")
        .assert()
        .failure();
    assert!(bad_depth.get_output().stdout.is_empty());
}

#[test]
fn cli_redact_jobs_flag_and_config_produce_identical_output() {
    let dir = TempDir::new().unwrap();
    let rules = dir.path().join("rules.yml");
    let config = dir.path().join("kingfisher.yaml");
    let input = dir.path().join("bulk.log");
    fs::write(&rules, DEMO_RULES).unwrap();
    fs::write(
        &config,
        format!(
            "rules:\n  load_builtins: false\n  paths:\n    - {}\nredact:\n  jobs: 4\n  replacement: \"[S:{{n}}]\"\n",
            rules.display()
        ),
    )
    .unwrap();

    // > 512 KiB so parallel workers engage across multiple chunks.
    let mut data = String::with_capacity(600_000);
    for i in 0..9_000 {
        if i % 300 == 0 {
            data.push_str("2026-04-20 INFO token=demo_ABCD request=ok\n");
        } else if i % 450 == 0 {
            data.push_str("2026-04-20 INFO token=demo_WXYZ request=ok\n");
        } else {
            data.push_str("2026-04-20 INFO status=200 latency_ms=12 path=/api/v1/healthz\n");
        }
    }
    fs::write(&input, &data).unwrap();

    let single = cargo_bin_cmd!("kingfisher")
        .args(["redact", "-j", "1", "--replacement", "[S:{n}]", "--no-builtins", "--rules-path"])
        .arg(&rules)
        .arg(&input)
        .assert()
        .success();

    let parallel = cargo_bin_cmd!("kingfisher")
        .args([
            "redact",
            "--jobs",
            "4",
            "--replacement",
            "[S:{n}]",
            "--no-builtins",
            "--rules-path",
        ])
        .arg(&rules)
        .arg(&input)
        .assert()
        .success();

    let from_cfg = cargo_bin_cmd!("kingfisher")
        .args(["redact", "--config"])
        .arg(&config)
        .arg(&input)
        .assert()
        .success();

    assert_eq!(parallel.get_output().stdout, single.get_output().stdout);
    assert_eq!(from_cfg.get_output().stdout, single.get_output().stdout);
    let text = String::from_utf8(parallel.get_output().stdout.clone()).unwrap();
    assert!(text.contains("token=[S:1]"));
    assert!(text.contains("token=[S:2]"));
    assert!(!text.contains("demo_ABCD"));
    assert!(!text.contains("demo_WXYZ"));
}

#[test]
fn cli_redact_config_selects_families_and_keeps_scan_settings_separate() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::write(root.join("rules.yml"), DEMO_RULES).unwrap();
    fs::write(
        root.join("kingfisher.yaml"),
        r#"
rules:
  load_builtins: false
  paths: [rules.yml]
  enabled: [demo.secret]
  disabled: [demo.secret-legacy]
redact:
  mode: stream
  replacement: '[ID:{n}]'
  stats: true
scan:
  confidence: high
output:
  path: unused.json
"#,
    )
    .unwrap();
    fs::write(root.join("app.log"), "demo_ABCD old_EFGH other_IJKL\ndemo_ABCD\n").unwrap();
    let result = cargo_bin_cmd!("kingfisher")
        .current_dir(root)
        .args(["redact", "--config", "kingfisher.yaml", "app.log"])
        .assert()
        .success()
        .stdout("[ID:1] old_EFGH other_IJKL\n[ID:1]\n");
    assert!(String::from_utf8_lossy(&result.get_output().stderr).contains("records=2 "));
    assert!(!root.join("unused.json").exists());

    // Explicit selectors add to the configuration. Exclusions still win.
    cargo_bin_cmd!("kingfisher")
        .current_dir(root)
        .args(["--config", "kingfisher.yaml", "redact", "--rule", "demo", "--replacement", "*"])
        .args(["--exclude-rule", "demo.secret"])
        .write_stdin("demo_ABCD old_EFGH other_IJKL\n")
        .assert()
        .success()
        .stdout("demo_ABCD old_EFGH *\n");

    // Without --config, the neighboring kingfisher.yaml must have no effect.
    cargo_bin_cmd!("kingfisher")
        .current_dir(root)
        .args(["redact", "--no-builtins", "--rules-path", "rules.yml", "--rule", "demo.secret"])
        .write_stdin("demo_ABCD old_EFGH other_IJKL\n")
        .assert()
        .success()
        .stdout("[REDACTED] [REDACTED] other_IJKL\n")
        .stderr("");

    // `redact.mode: whole` in config enables multiline matching, and `--stream` overrides it.
    fs::write(
        root.join("whole.yaml"),
        "rules:\n  load_builtins: false\n  paths: [rules.yml]\nredact:\n  mode: whole\n",
    )
    .unwrap();
    fs::write(root.join("multi.txt"), "start\naaa\nend\n").unwrap();
    cargo_bin_cmd!("kingfisher")
        .current_dir(root)
        .args(["redact", "--config", "whole.yaml", "multi.txt"])
        .assert()
        .success()
        .stdout("[REDACTED]\n");
    cargo_bin_cmd!("kingfisher")
        .current_dir(root)
        .args(["redact", "--config", "whole.yaml", "--stream", "multi.txt"])
        .assert()
        .success()
        .stdout("start\naaa\nend\n");
}

#[test]
fn cli_redact_rejects_bad_config_before_writing() {
    let dir = TempDir::new().unwrap();
    for policy in [
        None,
        Some("redact:\n  mode: unknown"),
        Some("rules:\n  enabled: [missing.family]"),
        Some("rules:\n  disabled: [all]"),
    ] {
        if let Some(policy) = policy {
            fs::write(dir.path().join("policy.yml"), policy).unwrap();
        }
        cargo_bin_cmd!("kingfisher")
            .current_dir(dir.path())
            .args(["redact", "--config", "policy.yml", "--output", "output.log"])
            .write_stdin("sensitive\n")
            .assert()
            .failure()
            .stdout("");
        assert!(!dir.path().join("output.log").exists());
    }
}

#[test]
fn cli_redact_output_not_left_behind_on_missing_input_or_strict_failure() {
    let dir = TempDir::new().unwrap();
    let rules = dir.path().join("rules.yml");
    fs::write(&rules, DEMO_RULES).unwrap();

    // Missing input must fail without creating the output file.
    let missing = dir.path().join("does-not-exist.txt");
    let out_missing = dir.path().join("out-missing.txt");
    cargo_bin_cmd!("kingfisher")
        .args(["redact"])
        .arg(&missing)
        .args(["--rules-path"])
        .arg(&rules)
        .args(["--no-builtins", "-o"])
        .arg(&out_missing)
        .assert()
        .failure();
    assert!(!out_missing.exists(), "missing input must not leave an empty output file");

    // Strict mode failure on invalid UTF-8 must remove the partially created output file.
    let invalid_input = dir.path().join("invalid.bin");
    let out_invalid = dir.path().join("out-invalid.txt");
    fs::write(&invalid_input, b"ok line\nbad \xff bytes\n").unwrap();
    cargo_bin_cmd!("kingfisher")
        .args(["redact"])
        .arg(&invalid_input)
        .args(["--rules-path"])
        .arg(&rules)
        .args(["--no-builtins", "-o"])
        .arg(&out_invalid)
        .assert()
        .failure();
    assert!(!out_invalid.exists(), "failed redaction must remove partial output file");
}

#[test]
fn cli_redact_help_renders_literal_numbering_placeholder() {
    for flag in ["-h", "--help"] {
        let out = cargo_bin_cmd!("kingfisher").args(["redact", flag]).assert().success();
        let stdout = String::from_utf8_lossy(&out.get_output().stdout);
        assert!(stdout.contains("`{n}`"), "redact {flag} missing literal `{{n}}`:\n{stdout}");
    }
}

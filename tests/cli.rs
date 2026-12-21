use assert_cmd::Command;
use predicates::{prelude::PredicateBooleanExt, str::contains};
use serde_json::Value;
use std::fs;
use tempfile::tempdir;

mod test {

    use super::*;

    fn write_fake_cache_entry(cache_dir: &std::path::Path, cache_key: &str) {
        // Historical entries omit the current payload digest. They must remain
        // discoverable by pruning even though they cannot be loaded for scanning.
        let header = serde_json::json!({
            "format_version": 1,
            "cache_key": cache_key,
            "rule_count": 1,
            "vectorscan_version": "test",
            "target": "test",
            "database_kind": "block",
        });
        let header_bytes = serde_json::to_vec(&header).expect("header should serialize");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"KFRULEDB");
        bytes.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&header_bytes);
        bytes.extend_from_slice(b"not-a-real-vectorscan-db");
        fs::write(cache_dir.join(format!("{cache_key}.vscdb")), bytes)
            .expect("cache entry should be written");
    }

    fn init_git_repository(path: &std::path::Path) {
        let status = std::process::Command::new("git")
            .args(["init", "--quiet"])
            .arg(path)
            .status()
            .expect("git should run");
        assert!(status.success());
        let status = std::process::Command::new("git")
            .args(["-C"])
            .arg(path)
            .args(["add", "."])
            .status()
            .expect("git add should run");
        assert!(status.success());
        let status = std::process::Command::new("git")
            .args(["-C"])
            .arg(path)
            .args([
                "-c",
                "user.name=Kingfisher Test",
                "-c",
                "user.email=kingfisher@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "-m",
                "test fixture",
            ])
            .status()
            .expect("git commit should run");
        assert!(status.success());
    }

    #[test]
    fn cli_lists_rules_pretty() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["rules", "list", "--format", "pretty", "--no-update-check"])
            .assert()
            .success()
            .stdout(contains("betterleaks.aws-access-token").and(contains("Pattern")));
    }
    #[test]
    fn cli_lists_rules_json() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["rules", "list", "--format", "json", "--no-update-check"])
            .assert()
            .success()
            .stdout(contains("betterleaks.aws-access-token").and(contains("pattern")));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn cli_can_show_imported_betterleaks_validation() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "rules",
                "list",
                "--rule",
                "ebay-client-secret",
                "--show-validation",
                "--format",
                "json",
                "--no-update-check",
            ])
            .assert()
            .success()
            .stdout(
                contains("grant_type=refresh_token&refresh_token=betterleaks-validation-token")
                    .and(contains("validation"))
                    .and(contains("https://api.ebay.com/identity/v1/oauth2/token\"")),
            );
    }

    #[cfg(debug_assertions)]
    #[test]
    fn cli_rules_list_redacts_oauth2_credentials() {
        let temp = tempdir().expect("tempdir should be created");
        let path = temp.path().join("oauth2 inspection.yml");
        fs::write(
            &path,
            r#"
 rules:
   - id: acme.oauth2-inspection
     name: OAuth2 inspection fixture
     pattern: '(synthetic-secret)'
     validation:
       type: Http
       content:
         auth:
           oauth2:
             token_endpoint: https://idp.example.com/token
             ropc:
               username: operator-user-secret
               password: operator-password-secret
               client_id: scanner
               client_secret: operator-client-secret
         request:
           method: GET
           url: https://verifier.example.com/verify
           response_matcher:
             - type: StatusMatch
               status: [200]
"#,
        )
        .expect("rule fixture should be written");
        for format in ["json", "pretty"] {
            let output = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
                .args([
                    "rules",
                    "list",
                    "--show-validation",
                    "--format",
                    format,
                    "--load-builtins=false",
                    "--no-update-check",
                    "--rules-path",
                ])
                .arg(&path)
                .timeout(std::time::Duration::from_secs(30))
                .assert()
                .success()
                .get_output()
                .clone();
            for bytes in [&output.stdout, &output.stderr] {
                let text = String::from_utf8_lossy(bytes);
                for secret in
                    ["operator-user-secret", "operator-password-secret", "operator-client-secret"]
                {
                    assert!(
                        !text.contains(secret),
                        "inspection must not expose operator credentials"
                    );
                }
            }
            if format == "json" {
                let rules: Value =
                    serde_json::from_slice(&output.stdout).expect("valid rules JSON");
                assert_eq!(rules[0]["id"], "acme.oauth2-inspection");
                let auth = &rules[0]["validation"]["content"]["auth"]["oauth2"];
                assert_eq!(auth["token_header"], "Authorization");
                for field in ["username", "password", "client_secret"] {
                    assert_eq!(auth["ropc"][field], "[REDACTED]");
                }
                assert_eq!(auth["ropc"]["client_id"], "scanner");
            }
        }
    }

    #[test]
    fn cli_version_flag() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .arg("--version")
            .assert()
            .success()
            .stdout(contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn cli_scan_generates_html_audit_report() {
        let temp = tempdir().expect("tempdir should be created");
        let input_dir = temp.path().join("repo");
        let output_html = temp.path().join("audit-report.html");
        let audit_log = temp.path().join("repository-events.jsonl");
        fs::create_dir_all(&input_dir).expect("input directory should be created");
        fs::write(input_dir.join("README.txt"), "no credentials here")
            .expect("seed file should be written");
        init_git_repository(&input_dir);

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_dir.to_str().unwrap(),
                "--format",
                "html",
                "--output",
                output_html.to_str().unwrap(),
                "--audit-log",
                audit_log.to_str().unwrap(),
                "--rule",
                "betterleaks.aws-access-token",
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .success();

        let html = fs::read_to_string(&output_html).expect("html report should be written");
        assert!(html.contains("Kingfisher Audit Report"));
        assert!(html.contains("Scan Summary"));
        assert!(html.contains("Repository Coverage"));
        assert!(html.contains(input_dir.to_str().unwrap()));
        assert!(html.contains("data-table-search=\"repository-coverage-table\""));
        assert!(html.contains("class=\"sort-button\""));
        assert!(!html.contains("<script src="));
        let events = fs::read_to_string(audit_log).expect("repository audit log should be written");
        assert!(events.contains("repository_scan_started"));
        assert!(events.contains("repository_scan_completed"));
        assert!(events.contains("run_completed"));
    }

    #[test]
    fn cli_audits_each_local_repository_in_a_parent_directory() {
        let temp = tempdir().expect("tempdir should be created");
        let workspace = temp.path().join("workspace");
        let rules_dir = temp.path().join("rules");
        let output_json = temp.path().join("report.json");
        fs::create_dir_all(&workspace).expect("workspace should be created");
        fs::create_dir_all(&rules_dir).expect("rules directory should be created");
        fs::write(
            rules_dir.join("demo.yml"),
            r#"
rules:
  - id: custom.audit.1
    name: Audit fixture
    pattern: '(audit_fixture_secret_[0-9]{4})'
    confidence: medium
"#,
        )
        .expect("rule should be written");

        for name in ["alpha", "beta"] {
            let repository = workspace.join(name);
            fs::create_dir_all(&repository).expect("repository should be created");
            fs::write(repository.join("README.txt"), format!("repository {name}"))
                .expect("seed file should be written");
            init_git_repository(&repository);
        }

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                workspace.to_str().unwrap(),
                "--format",
                "json",
                "--output",
                output_json.to_str().unwrap(),
                "--rules-path",
                rules_dir.to_str().unwrap(),
                "--load-builtins=false",
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .success();

        let report: Value =
            serde_json::from_slice(&fs::read(output_json).expect("JSON report should be written"))
                .expect("JSON report should parse");
        assert_eq!(report["audit"]["summary"]["discovered"], 2);
        assert_eq!(report["audit"]["summary"]["scan_succeeded"], 2);
        let repositories = report["audit"]["repositories"].as_array().unwrap();
        assert!(
            repositories.iter().all(|record| record["scan"]["status"] == "completed"),
            "every scanned repository should complete: {repositories:?}"
        );
        assert!(
            repositories.iter().all(|record| record["git"]["tip_sha"].is_string()),
            "every scanned repository should record a git tip SHA: {repositories:?}"
        );
    }

    #[test]
    fn cli_scan_generates_toon_report_for_llms() {
        let temp = tempdir().expect("tempdir should be created");
        let rules_dir = temp.path().join("rules");
        let input_dir = temp.path().join("repo");
        let output_toon = temp.path().join("findings.toon");

        fs::create_dir_all(&rules_dir).expect("rules directory should be created");
        fs::create_dir_all(&input_dir).expect("input directory should be created");
        fs::write(
            rules_dir.join("demo.yml"),
            r#"
rules:
  - id: custom.demo.1
    name: Demo secret
    pattern: '(demo_secret_[0-9]{4})'
    confidence: medium
"#,
        )
        .expect("rule should be written");
        fs::write(input_dir.join("README.txt"), "demo_secret_1234")
            .expect("seed file should be written");
        init_git_repository(&input_dir);

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_dir.to_str().unwrap(),
                "--format",
                "toon",
                "--output",
                output_toon.to_str().unwrap(),
                "--rules-path",
                rules_dir.to_str().unwrap(),
                "--load-builtins=false",
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let toon = fs::read_to_string(&output_toon).expect("toon report should be written");
        let decoded: Value = toon_format::decode_default(&toon).expect("toon should decode");
        assert_eq!(decoded["schema"], "kingfisher.toon.v1");
        assert_eq!(decoded["scan"]["summary"]["findings"], 1);
        assert_eq!(decoded["findings"][0]["rule_id"], "custom.demo.1");
        assert_eq!(decoded["findings"][0]["validation_status"], "Not Attempted");
        assert_eq!(decoded["findings"][0]["validation_outcome"], "not_attempted");
        assert_eq!(decoded["audit"]["summary"]["discovered"], 1);
        assert_eq!(decoded["audit"]["summary"]["scan_succeeded"], 1);
        assert_eq!(decoded["audit"]["repositories"][0]["git"]["scope"], "all_fetched_git_objects");
    }

    #[test]
    fn cli_scan_adds_custom_rules_to_betterleaks_defaults() {
        let temp = tempdir().expect("tempdir should be created");
        let rules_dir = temp.path().join("rules");
        let input_dir = temp.path().join("repo");
        let output_toon = temp.path().join("findings.toon");

        fs::create_dir_all(&rules_dir).expect("rules directory should be created");
        fs::create_dir_all(&input_dir).expect("input directory should be created");
        fs::write(
            rules_dir.join("demo.yml"),
            r#"
rules:
  - id: custom.additive.1
    name: Additive demo secret
    pattern: '(demo_secret_1234)'
    confidence: medium
"#,
        )
        .expect("rule should be written");
        fs::write(
            input_dir.join("README.txt"),
            "aws_key = AKIA6ODU5DHT7VPXGCE4\n\
             aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n\
             demo_secret_1234\n",
        )
        .expect("seed file should be written");

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_dir.to_str().unwrap(),
                "--format",
                "toon",
                "--output",
                output_toon.to_str().unwrap(),
                "--rules-path",
                rules_dir.to_str().unwrap(),
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let toon = fs::read_to_string(&output_toon).expect("toon report should be written");
        let decoded: Value = toon_format::decode_default(&toon).expect("toon should decode");
        let findings = decoded["findings"].as_array().expect("findings should be an array");
        let rule_ids: Vec<_> =
            findings.iter().filter_map(|finding| finding["rule_id"].as_str()).collect();
        assert!(rule_ids.contains(&"betterleaks.aws-access-token"), "{rule_ids:?}");
        assert!(rule_ids.contains(&"custom.additive.1"), "{rule_ids:?}");
    }

    #[test]
    fn cli_scan_loads_betterleaks_toml_custom_rules() {
        let temp = tempdir().expect("tempdir should be created");
        let rules_path = temp.path().join("rules");
        let input_path = temp.path().join("input.txt");
        let output_path = temp.path().join("findings.json");

        fs::create_dir_all(&rules_path).expect("rules directory should be created");
        fs::write(
            rules_path.join("custom.toml"),
            r#"
[[rules]]
id = "demo-token"
description = "Demo Betterleaks token"
regex = '''(demo_secret_[0-9]{4})'''
secretGroup = 1
confidence = "high"
"#,
        )
        .expect("Betterleaks TOML should be written");
        fs::write(&input_path, "token=demo_secret_1234").expect("input should be written");

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_path.to_str().unwrap(),
                "--rules-path",
                rules_path.to_str().unwrap(),
                "--load-builtins=false",
                "--no-validate",
                "--format",
                "json",
                "--output",
                output_path.to_str().unwrap(),
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let report: Value = serde_json::from_str(
            &fs::read_to_string(output_path).expect("JSON report should be written"),
        )
        .expect("JSON report should parse");
        assert_eq!(report["findings"][0]["rule"]["id"], "custom.demo-token");
    }

    #[test]
    fn overlapping_imported_rules_prefer_the_validated_catalog_rule() {
        let temp = tempdir().expect("tempdir should be created");
        let input = temp.path().join("slack.txt");
        let output = temp.path().join("findings.json");
        let refresh_suffix: String =
            "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY".chars().cycle().take(147).collect();
        fs::write(&input, format!("xoxe-1-{refresh_suffix}")).unwrap();

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input.to_str().unwrap(),
                "--rule",
                "betterleaks.slack-config-refresh-token",
                "--rule",
                "veles.secrets/slackappconfigrefreshtoken",
                "--no-validate",
                "--format",
                "json",
                "--output",
                output.to_str().unwrap(),
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let report: Value = serde_json::from_str(&fs::read_to_string(output).unwrap()).unwrap();
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["rule"]["id"], "veles.secrets/slackappconfigrefreshtoken");
    }

    #[test]
    fn generic_credential_uri_yields_to_provider_specific_betterleaks_rule() {
        let temp = tempdir().expect("tempdir should be created");
        let input = temp.path().join("mongodb.env");
        let output = temp.path().join("findings.json");
        fs::write(&input, "MONGO_URL=mongodb://svc_reader:q9V7nB2K4xL8@mongo.internal:27017/app")
            .unwrap();

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input.to_str().unwrap(),
                "--rule",
                "betterleaks.mongodb-connection-string",
                "--rule",
                "betterleaks.generic-credential-uri",
                "--no-validate",
                "--format",
                "json",
                "--output",
                output.to_str().unwrap(),
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let report: Value = serde_json::from_str(&fs::read_to_string(output).unwrap()).unwrap();
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["rule"]["id"], "betterleaks.mongodb-connection-string");
    }

    #[test]
    fn cli_scan_can_disable_betterleaks_defaults_for_custom_only_scans() {
        let temp = tempdir().expect("tempdir should be created");
        let rules_dir = temp.path().join("rules");
        let input_dir = temp.path().join("repo");
        let output_toon = temp.path().join("findings.toon");

        fs::create_dir_all(&rules_dir).expect("rules directory should be created");
        fs::create_dir_all(&input_dir).expect("input directory should be created");
        fs::write(
            rules_dir.join("demo.yml"),
            r#"
rules:
  - id: custom.only.1
    name: Custom-only demo secret
    pattern: '(demo_secret_1234)'
    confidence: medium
"#,
        )
        .expect("rule should be written");
        fs::write(
            input_dir.join("README.txt"),
            "aws_key = AKIA6ODU5DHT7VPXGCE4\ndemo_secret_1234\n",
        )
        .expect("seed file should be written");

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_dir.to_str().unwrap(),
                "--format",
                "toon",
                "--output",
                output_toon.to_str().unwrap(),
                "--rules-path",
                rules_dir.to_str().unwrap(),
                "--load-builtins=false",
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let toon = fs::read_to_string(&output_toon).expect("toon report should be written");
        let decoded: Value = toon_format::decode_default(&toon).expect("toon should decode");
        let findings = decoded["findings"].as_array().expect("findings should be an array");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["rule_id"], "custom.only.1");
    }

    #[test]
    fn cli_scan_applies_repeated_include_and_exclude_rule_flags() {
        let temp = tempdir().expect("tempdir should be created");
        let rules_dir = temp.path().join("rules");
        let input_dir = temp.path().join("repo");
        let output_toon = temp.path().join("findings.toon");

        fs::create_dir_all(&rules_dir).expect("rules directory should be created");
        fs::create_dir_all(&input_dir).expect("input directory should be created");
        fs::write(
            rules_dir.join("demo.yml"),
            r#"
rules:
  - id: custom.demo.1
    name: Demo secret 1
    pattern: '(demo_secret_1234)'
    confidence: medium
  - id: custom.demo.2
    name: Demo secret 2
    pattern: '(demo_secret_5678)'
    confidence: medium
  - id: custom.other.1
    name: Other secret
    pattern: '(other_secret_abcd)'
    confidence: medium
"#,
        )
        .expect("rules should be written");
        fs::write(
            input_dir.join("README.txt"),
            "demo_secret_1234\ndemo_secret_5678\nother_secret_abcd\n",
        )
        .expect("seed file should be written");

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_dir.to_str().unwrap(),
                "--format",
                "toon",
                "--output",
                output_toon.to_str().unwrap(),
                "--rules-path",
                rules_dir.to_str().unwrap(),
                "--load-builtins=false",
                "--rule",
                "custom.demo",
                "--rule",
                "custom.other.1",
                "--exclude-rule",
                "custom.demo.2",
                "--exclude-rule",
                "custom.other.1",
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let toon = fs::read_to_string(&output_toon).expect("toon report should be written");
        let decoded: Value = toon_format::decode_default(&toon).expect("toon should decode");
        assert_eq!(decoded["scan"]["summary"]["findings"], 1);
        assert_eq!(decoded["findings"][0]["rule_id"], "custom.demo.1");
    }

    #[test]
    fn cli_rule_cache_refreshes_when_external_rules_path_changes() {
        let temp = tempdir().expect("tempdir should be created");
        let rules_dir = temp.path().join("rules");
        let input_dir = temp.path().join("repo");
        let cache_dir = temp.path().join("rule-cache");
        let first_output = temp.path().join("first.toon");
        let second_output = temp.path().join("second.toon");

        fs::create_dir_all(&rules_dir).expect("rules directory should be created");
        fs::create_dir_all(&input_dir).expect("input directory should be created");
        fs::write(input_dir.join("README.txt"), "demo_secret_1234\ndemo_secret_abcd\n")
            .expect("seed file should be written");

        let rule_file = rules_dir.join("demo.yml");
        fs::write(
            &rule_file,
            r#"
rules:
  - id: custom.demo.1
    name: Demo secret
    pattern: '(demo_secret_[0-9]{4})'
    confidence: medium
"#,
        )
        .expect("initial rule should be written");

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_dir.to_str().unwrap(),
                "--format",
                "toon",
                "--output",
                first_output.to_str().unwrap(),
                "--rules-path",
                rules_dir.to_str().unwrap(),
                "--load-builtins=false",
                "--rule-cache-dir",
                cache_dir.to_str().unwrap(),
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let first_toon = fs::read_to_string(&first_output).expect("first toon should be written");
        let first_decoded: Value =
            toon_format::decode_default(&first_toon).expect("first toon should decode");
        assert_eq!(first_decoded["scan"]["summary"]["findings"], 1);
        assert_eq!(first_decoded["findings"][0]["snippet"], "demo_secret_1234");
        assert_eq!(fs::read_dir(&cache_dir).expect("cache dir should exist").count(), 1);

        fs::write(
            &rule_file,
            r#"
rules:
  - id: custom.demo.1
    name: Demo secret
    pattern: '(demo_secret_[a-z]{4})'
    confidence: medium
"#,
        )
        .expect("updated rule should be written");

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_dir.to_str().unwrap(),
                "--format",
                "toon",
                "--output",
                second_output.to_str().unwrap(),
                "--rules-path",
                rules_dir.to_str().unwrap(),
                "--load-builtins=false",
                "--rule-cache-dir",
                cache_dir.to_str().unwrap(),
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .code(200);

        let second_toon =
            fs::read_to_string(&second_output).expect("second toon should be written");
        let second_decoded: Value =
            toon_format::decode_default(&second_toon).expect("second toon should decode");
        assert_eq!(second_decoded["scan"]["summary"]["findings"], 1);
        assert_eq!(second_decoded["findings"][0]["snippet"], "demo_secret_abcd");
        assert_eq!(fs::read_dir(&cache_dir).expect("cache dir should exist").count(), 2);
    }

    #[test]
    fn cli_rules_prune_cache_dry_run_does_not_delete_candidates() {
        let temp = tempdir().expect("tempdir should be created");
        let cache_dir = temp.path().join("rule-cache");
        fs::create_dir_all(&cache_dir).expect("cache dir should be created");
        for index in 0..12 {
            write_fake_cache_entry(&cache_dir, &format!("entry-{index:02}"));
        }

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "rules",
                "prune-cache",
                "--rule-cache-dir",
                cache_dir.to_str().unwrap(),
                "--rule-cache-max-entries",
                "10",
                "--rule-cache-max-age",
                "0s",
                "--dry-run",
                "--no-update-check",
            ])
            .assert()
            .success()
            .stdout(contains("would remove 2 entries"));

        assert_eq!(fs::read_dir(&cache_dir).expect("cache dir should exist").count(), 12);
    }

    #[test]
    fn cli_scan_prune_rule_cache_removes_old_excess_entries() {
        let temp = tempdir().expect("tempdir should be created");
        let rules_dir = temp.path().join("rules");
        let input_dir = temp.path().join("repo");
        let cache_dir = temp.path().join("rule-cache");
        let output_toon = temp.path().join("findings.toon");

        fs::create_dir_all(&rules_dir).expect("rules directory should be created");
        fs::create_dir_all(&input_dir).expect("input directory should be created");
        fs::create_dir_all(&cache_dir).expect("cache dir should be created");
        fs::write(input_dir.join("README.txt"), "demo_secret_1234\n")
            .expect("seed file should be written");
        fs::write(
            rules_dir.join("demo.yml"),
            r#"
rules:
  - id: custom.demo.1
    name: Demo secret
    pattern: '(demo_secret_[0-9]{4})'
    confidence: medium
"#,
        )
        .expect("rule should be written");
        for index in 0..12 {
            write_fake_cache_entry(&cache_dir, &format!("entry-{index:02}"));
        }

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                input_dir.to_str().unwrap(),
                "--format",
                "toon",
                "--output",
                output_toon.to_str().unwrap(),
                "--rules-path",
                rules_dir.to_str().unwrap(),
                "--load-builtins=false",
                "--rule-cache-dir",
                cache_dir.to_str().unwrap(),
                "--prune-rule-cache",
                "--rule-cache-max-entries",
                "10",
                "--rule-cache-max-age",
                "0s",
                "--no-validate",
                "--no-update-check",
            ])
            .assert()
            .code(200);

        assert_eq!(fs::read_dir(&cache_dir).expect("cache dir should exist").count(), 11);
    }
}

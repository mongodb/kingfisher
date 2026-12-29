use std::fs;

use assert_cmd::Command;
use clap::Parser;
use predicates::prelude::*;
use tempfile::tempdir;

const GH_PAT: &str = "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";

#[test]
fn manage_baseline_enables_no_dedup() -> anyhow::Result<()> {
    use kingfisher::cli::{
        commands::scan::ScanOperation,
        global::{Command, CommandLineArgs},
    };

    let dir = tempdir()?;

    let args = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        dir.path().to_str().unwrap(),
        "--manage-baseline",
        "--no-update-check",
    ])?;

    let command = match args.command {
        Command::Scan(scan_args) => scan_args,
        other => panic!("unexpected command parsed: {:?}", other),
    };

    let scan_args = match command.into_operation()? {
        ScanOperation::Scan(scan_args) => scan_args,
        op => panic!("expected scan operation, got {:?}", op),
    };

    assert!(scan_args.manage_baseline);
    assert!(scan_args.no_dedup);

    Ok(())
}

#[test]
fn baseline_create_and_filter() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let file = dir.path().join("leak.txt");
    fs::write(&file, format!("token = \"{}\"\n", GH_PAT))?;
    let baseline = dir.path().join("baseline.yaml");

    // Create baseline with manage flag
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--no-binary",
            "--confidence=low",
            "--no-validate",
            "--format",
            "json",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            "--git-history=none",
            "--no-update-check",
        ])
        .assert()
        .code(200)
        .stdout(predicate::str::contains(GH_PAT));

    assert!(baseline.exists(), "baseline file created");

    let initial_baseline = fs::read_to_string(&baseline)?;
    assert!(initial_baseline.contains("version: 2"));
    assert!(initial_baseline.contains("fingerprint_algorithm: kingfisher-v1"));
    assert!(initial_baseline.contains("repositories:"));
    assert!(!initial_baseline.contains("ExactFindings:"));

    // Scanning with the baseline should suppress the existing finding and leave
    // the baseline untouched.
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--no-binary",
            "--confidence=low",
            "--no-validate",
            "--format",
            "json",
            "--baseline-file",
            baseline.to_str().unwrap(),
            "--git-history=none",
            "--no-update-check",
        ])
        .assert()
        .code(0)
        .stdout(predicate::str::contains(GH_PAT).not());

    let baseline_after_scan = fs::read_to_string(&baseline)?;
    assert_eq!(initial_baseline, baseline_after_scan, "baseline remains stable after reuse");

    // Managing the baseline again should not churn entries or report the secret
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--no-binary",
            "--confidence=low",
            "--no-validate",
            "--format",
            "json",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            "--git-history=none",
            "--no-update-check",
        ])
        .assert()
        .code(0)
        .stdout(predicate::str::contains(GH_PAT).not());

    let rerun_baseline = fs::read_to_string(&baseline)?;
    assert_eq!(initial_baseline, rerun_baseline, "baseline remains stable");

    Ok(())
}

#[test]
fn baseline_exclude_prunes_entries() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let git_dir = dir.path().join(".git");
    std::fs::create_dir(&git_dir)?;
    let secret_file = git_dir.join("secret.txt");
    fs::write(&secret_file, format!("token = \"{}\"\n", GH_PAT))?;
    let baseline = dir.path().join("baseline.yaml");

    // Initial baseline includes the .git secret
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--no-binary",
            "--confidence=low",
            "--no-validate",
            "--format",
            "json",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            "--no-update-check",
        ])
        .assert()
        .code(200);

    let content = fs::read_to_string(&baseline)?;
    assert!(content.contains(".git/secret.txt"));

    // Rescan with exclusion, which should prune the .git entry
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--no-binary",
            "--confidence=low",
            "--no-validate",
            "--format",
            "json",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            "--exclude=.git",
            "--no-update-check",
        ])
        .assert()
        .code(0);

    let content = fs::read_to_string(&baseline)?;
    assert!(!content.contains(".git/secret.txt"));

    Ok(())
}

#[test]
fn manage_baseline_omits_hidden_helper_matches_by_default() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let run_git = |args: &[&str]| -> anyhow::Result<()> {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .env("GIT_AUTHOR_NAME", "Kingfisher Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Kingfisher Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()?;
        anyhow::ensure!(status.success(), "git {args:?} failed with {status}");
        Ok(())
    };
    run_git(&["init", "-q"])?;
    run_git(&["-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Initial commit"])?;

    fs::write(dir.path().join("storage.txt"), "https://mystorageaccount.blob.core.windows.net\n")?;
    run_git(&["add", "storage.txt"])?;

    let baseline = dir.path().join("baseline.yml");
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "--no-update-check",
            "scan",
            "--staged",
            "--no-validate",
            "--redact",
            "--rule",
            "betterleaks.azure-storage-account-name",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .code(0);

    let default_baseline = fs::read_to_string(&baseline)?;
    assert!(
        !default_baseline.contains("betterleaks.azure-storage-account-name"),
        "hidden helper rule must be omitted from managed baseline by default:\n{default_baseline}"
    );
    let parsed_default = kingfisher::baseline::load_baseline(&baseline)?;
    assert!(
        parsed_default.repositories.is_empty(),
        "expected empty baseline repositories, got:\n{default_baseline}"
    );

    // Opting in explicitly with --include-hidden-findings includes the helper match.
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "--no-update-check",
            "scan",
            "--staged",
            "--no-validate",
            "--redact",
            "--include-hidden-findings",
            "--rule",
            "betterleaks.azure-storage-account-name",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .code(0);

    let opted_in_baseline = fs::read_to_string(&baseline)?;
    assert!(
        opted_in_baseline.contains("betterleaks.azure-storage-account-name"),
        "explicit --include-hidden-findings should include helper rule:\n{opted_in_baseline}"
    );

    // Re-running without --include-hidden-findings prunes the stale hidden helper entry.
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "--no-update-check",
            "scan",
            "--staged",
            "--no-validate",
            "--redact",
            "--rule",
            "betterleaks.azure-storage-account-name",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .code(0);

    let pruned_baseline = fs::read_to_string(&baseline)?;
    assert!(
        !pruned_baseline.contains("betterleaks.azure-storage-account-name"),
        "stale hidden helper entry should be pruned on default manage-baseline:\n{pruned_baseline}"
    );
    assert!(kingfisher::baseline::load_baseline(&baseline)?.repositories.is_empty());

    Ok(())
}

#[tokio::test]
async fn manage_baseline_preserves_dependent_validation_while_omitting_hidden_helper()
-> anyhow::Result<()> {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    let server = MockServer::start().await;
    let secret_token = "kfdep_9aB3cD7eF1gH5jK9mN2pQ6rS0tU4vW8x";
    let helper_id = "tenant_alpha_7419";

    Mock::given(method("GET"))
        .and(path(format!("/tenants/{helper_id}/check")))
        .and(header("authorization", format!("Bearer {secret_token}")))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .expect(1..)
        .mount(&server)
        .await;

    let work = tempdir()?;
    let rules_dir = work.path().join("rules");
    fs::create_dir(&rules_dir)?;
    let rules_file = rules_dir.join("dependent.yml");
    fs::write(
        &rules_file,
        format!(
            r#"rules:
  - id: custom.hidden-tenant
    name: Hidden Tenant Helper
    pattern: 'TENANT_ID=([a-z0-9_]+)'
    min_entropy: 1.0
    confidence: medium
    visible: false
  - id: custom.dependent-token
    name: Dependent API Token
    pattern: 'API_TOKEN=(kfdep_[A-Za-z0-9]{{32}})'
    min_entropy: 3.0
    confidence: high
    depends_on_rule:
      - rule_id: custom.hidden-tenant
        variable: TENANT
    validation:
      type: Http
      content:
        request:
          method: GET
          url: "{}/tenants/{{{{ TENANT }}}}/check"
          headers:
            Authorization: "Bearer {{{{ TOKEN }}}}"
          response_matcher:
            - type: StatusMatch
              status: [200]
"#,
            server.uri()
        ),
    )?;

    let scan_dir = work.path().join("repo");
    fs::create_dir(&scan_dir)?;
    fs::write(
        scan_dir.join("config.env"),
        format!("TENANT_ID={helper_id}\nAPI_TOKEN={secret_token}\n"),
    )?;
    let baseline = work.path().join("baseline.yml");

    // First scan: hidden helper supplies TENANT so primary validates as Active (exit 205),
    // while baseline.yml records ONLY custom.dependent-token and omits custom.hidden-tenant.
    let output = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "--no-update-check",
            "--allow-internal-ips",
            "scan",
            scan_dir.to_str().unwrap(),
            "--load-builtins=false",
            "--rules-path",
            rules_file.to_str().unwrap(),
            "--format",
            "json",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            "--git-history=none",
        ])
        .assert()
        .code(205)
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&output)?;
    let findings = report["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 1, "only visible primary finding should be reported: {report}");
    assert_eq!(findings[0]["rule"]["id"], "custom.dependent-token");
    assert_eq!(findings[0]["finding"]["validation"]["outcome"], "verified_active");

    let baseline_yaml = fs::read_to_string(&baseline)?;
    assert!(
        baseline_yaml.contains("custom.dependent-token"),
        "visible primary rule must be recorded in managed baseline:\n{baseline_yaml}"
    );
    assert!(
        !baseline_yaml.contains("custom.hidden-tenant"),
        "hidden helper rule must be omitted from managed baseline:\n{baseline_yaml}"
    );

    // Re-running --manage-baseline suppresses the already-baselined visible finding (exit 0)
    // and keeps the baseline identical without pruning the visible finding or adding the helper.
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "--no-update-check",
            "--allow-internal-ips",
            "scan",
            scan_dir.to_str().unwrap(),
            "--load-builtins=false",
            "--rules-path",
            rules_file.to_str().unwrap(),
            "--format",
            "json",
            "--manage-baseline",
            "--baseline-file",
            baseline.to_str().unwrap(),
            "--git-history=none",
        ])
        .assert()
        .code(0);

    let rerun_yaml = fs::read_to_string(&baseline)?;
    assert_eq!(baseline_yaml, rerun_yaml, "managed baseline must remain stable on rerun");

    Ok(())
}

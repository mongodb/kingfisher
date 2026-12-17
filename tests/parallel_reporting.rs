use std::{fs, path::Path};

use anyhow::Result;
use assert_cmd::Command;
use serde_json::Value;
use tempfile::{TempDir, tempdir};

fn fixture() -> Result<TempDir> {
    let temp = tempdir()?;
    fs::write(
        temp.path().join("rules.yml"),
        r#"rules:
  - id: custom.parallel-report
    name: Parallel report fixture
    pattern: '(parallel_fixture_[0-9]{4})'
    confidence: medium
"#,
    )?;
    for index in 0..11 {
        let repo = temp.path().join(format!("repo {index}"));
        gix::init(&repo)?;
        fs::write(
            repo.join(format!("input-{index}.txt")),
            format!("parallel_fixture_{index:04}\n"),
        )?;
    }
    Ok(temp)
}

fn scan(root: &Path, count: usize, format: &str) -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
    cmd.current_dir(root)
        .arg("scan")
        .args((0..count).map(|index| root.join(format!("repo {index}"))))
        .args([
            "--git-history=none",
            "--jobs=2",
            "--no-validate",
            "--no-update-check",
            "--no-rule-cache",
            "--load-builtins=false",
            "--rules-path",
            "rules.yml",
            "--format",
            format,
        ]);
    cmd
}

fn assert_complete(audit: &Value, count: usize) {
    assert_eq!(audit["summary"]["discovered"], count);
    assert_eq!(audit["summary"]["scan_succeeded"], count);
    assert_eq!(audit["repositories"].as_array().unwrap().len(), count);
    assert!(audit["completed_at"].is_string());
}

#[test]
fn json_is_one_complete_document_across_the_parallel_threshold() -> Result<()> {
    let temp = fixture()?;
    for count in [10, 11] {
        let result = scan(temp.path(), count, "json").arg("--rule-stats").assert().code(200);
        let output = result.get_output();
        assert!(String::from_utf8_lossy(&output.stderr).contains("Rule Performance Stats"));
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["metadata"]["summary"]["findings"], count);
        assert_eq!(report["findings"].as_array().unwrap().len(), count);
        assert_complete(&report["audit"], count);
    }

    let path = temp.path().join("report.json");
    let result = scan(temp.path(), 11, "json")
        .args(["--rule-stats", "--output"])
        .arg(&path)
        .assert()
        .code(200);
    assert!(
        String::from_utf8_lossy(&result.get_output().stderr).contains("Rule Performance Stats")
    );
    let summary: Value = serde_json::from_slice(&result.get_output().stdout)?;
    assert_eq!(summary["findings"], 11);
    let report: Value = serde_json::from_slice(&fs::read(path)?)?;
    assert_complete(&report["audit"], 11);
    Ok(())
}

#[test]
fn parallel_document_formats_include_all_repositories_once() -> Result<()> {
    let temp = fixture()?;
    let sarif = scan(temp.path(), 11, "sarif").assert().code(200);
    let report: Value = serde_json::from_slice(&sarif.get_output().stdout)?;
    let run = &report["runs"][0];
    assert_eq!(run["results"].as_array().unwrap().len(), 11);
    assert_complete(&run["properties"]["repository_audit"], 11);

    let toon = scan(temp.path(), 11, "toon").assert().code(200);
    let text = std::str::from_utf8(&toon.get_output().stdout)?;
    let report: Value = toon_format::decode_default(text)?;
    assert_eq!(report["findings"].as_array().unwrap().len(), 11);
    assert_complete(&report["audit"], 11);

    let html = scan(temp.path(), 11, "html").assert().code(200);
    let text = std::str::from_utf8(&html.get_output().stdout)?;
    assert_eq!(text.matches("<!doctype html>").count(), 1);
    for index in 0..11 {
        assert!(text.contains(&format!("input-{index}.txt")));
    }
    Ok(())
}

#[test]
fn parallel_jsonl_streams_individual_audits_then_the_complete_manifest() -> Result<()> {
    let temp = fixture()?;
    let result = scan(temp.path(), 11, "jsonl").arg("--quiet").assert().code(200);
    let text = std::str::from_utf8(&result.get_output().stdout)?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    let (last, streamed) = records.split_last().unwrap();
    assert_complete(&last["audit"], 11);
    assert_eq!(last["rule_ids"], serde_json::json!(["custom.parallel-report"]));
    assert!(last["scan_scope"].is_string());
    assert_eq!(streamed.len(), 22);
    for pair in streamed.as_chunks::<2>().0 {
        assert_eq!(pair[0]["rule"]["id"], "custom.parallel-report");
        assert!(pair[1].get("rule_ids").is_none());
        let audit = &pair[1]["audit"];
        assert_eq!(audit["run_id"], last["audit"]["run_id"]);
        assert_eq!(audit["summary"]["scan_succeeded"], 1);
        assert_eq!(audit["repositories"].as_array().unwrap().len(), 1);
        assert!(
            last["audit"]["repositories"].as_array().unwrap().contains(&audit["repositories"][0])
        );
    }
    Ok(())
}

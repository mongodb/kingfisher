//! Compare saved scan reports through the offline CLI.
use std::{fs, path::Path};

use anyhow::Result;
use assert_cmd::Command;
use serde_json::{Value, json};
use tempfile::tempdir;

const FIRST: &str = "2024-01-01T00:00:00Z";
const SECOND: &str = "2024-01-02T00:00:00Z";
const THIRD: &str = "2024-01-03T00:00:00Z";
const PRIVATE: &str = "PRIVATE_FIXTURE_DO_NOT_COPY";

fn cli(root: &Path, operation: &str) -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
    cmd.current_dir(root).env("NO_COLOR", "1").arg(operation);
    cmd
}

fn diff(root: &Path, previous: &str, current: &str) -> Command {
    let mut cmd = cli(root, "diff");
    cmd.args([previous, current, "--format", "json"]);
    cmd
}

fn output_json(cmd: &mut Command) -> Result<Value> {
    let result = cmd.assert().success();
    let output = result.get_output();
    assert!(!std::str::from_utf8(&output.stdout)?.contains(PRIVATE));
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn finding(path: &str, fingerprint: &str, outcome: &str) -> Value {
    json!({
        "rule": {"id": "custom.example"},
        "finding": {
            "path": path, "line": 7, "fingerprint": fingerprint,
            "validation": {"outcome": outcome, "response": PRIVATE},
            "snippet": PRIVATE, "dependent_captures": {"helper": PRIVATE},
            "validate_command": PRIVATE, "revoke_command": PRIVATE, "blast_radius_command": PRIVATE
        }
    })
}

fn snapshot(time: &str, findings: &[Value]) -> Value {
    json!({
        "findings": findings,
        "rule_ids": ["custom.example"],
        "metadata": {"scan_timestamp": time, "command_line_args": [PRIVATE]},
        "audit": {"started_at": time, "completed_at": time, "summary": {
            "discovered": 1, "scan_succeeded": 1, "scan_partial": 0,
            "fetch_failed": 0, "scan_failed": 0, "pending": 0
        }}
    })
}

fn row<'a>(report: &'a Value, path: &str) -> &'a Value {
    report["findings"].as_array().unwrap().iter().find(|r| r["finding"]["path"] == path).unwrap()
}

#[test]
fn compares_real_scan_reports_and_distinguishes_new_rules() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path();
    let rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("legacy_custom_revocation.yml");
    let tokens = ["ghp_zSRy4fRFcO1twT3f", "glpat-L3g5Dp2Km7Sb3C0q"];
    fs::write(root.join("input file.txt"), tokens.join("\n"))?;
    for (output, format) in
        [("before.json", "json"), ("after.json", "json"), ("after.jsonl", "jsonl")]
    {
        let mut cmd = cli(root, "scan");
        cmd.args([
            "input file.txt",
            "--git-history=none",
            "--no-update-check",
            "--no-validate",
            "--load-builtins=false",
            "--no-rule-cache",
            "--rules-path",
        ])
        .arg(&rules)
        .args(["--format", format, "-o", output]);
        if output == "before.json" {
            cmd.args(["--rule", "github.custom"]);
        }
        cmd.assert().code(200);
    }
    let json = output_json(&mut diff(root, "before.json", "after.json"))?;
    let jsonl = output_json(&mut diff(root, "before.json", "after.jsonl"))?;
    for (current, report) in [("after.json", &json), ("after.jsonl", &jsonl)] {
        let source = fs::read_to_string(root.join(current))?;
        for token in tokens {
            assert!(source.contains(token));
            assert!(!report.to_string().contains(token));
        }
        let summary = &report["comparison"]["summary"];
        assert_eq!(summary["new"], 1);
        assert_eq!(summary["known"], 1);
    }
    assert_eq!(json["comparison"]["summary"], jsonl["comparison"]["summary"]);
    assert_eq!(json["comparison"]["summary"]["new_rule"], 1);
    let rows = json["findings"].as_array().unwrap();
    let added = rows.iter().find(|r| r["rule"]["id"] == "gitlab.custom").unwrap();
    assert_eq!(added["comparison"]["new_rule"], true);
    // The same scan written in different formats identifies the same occurrences.
    let same = output_json(&mut diff(root, "after.json", "after.jsonl"))?;
    assert_eq!(same["comparison"]["summary"]["known"], 2);
    assert_eq!(same["comparison"]["summary"]["new"], 0);
    // Disabling that same rule provides no evidence of removal.
    let narrower = output_json(&mut diff(root, "after.json", "before.json"))?;
    assert_eq!(narrower["comparison"]["summary"]["unconfirmed"], 1);
    assert_eq!(narrower["comparison"]["summary"]["resolved"], 0);
    Ok(())
}

#[test]
fn tracks_newly_active_resolved_and_reintroduced_findings_across_saved_diffs() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path();
    let inactive = finding("one", "11", "verified_inactive");
    let active = finding("one", "11", "verified_active");
    let other = finding("two", "22", "not_attempted");
    fs::write(root.join("first"), snapshot(FIRST, &[inactive, other.clone()]).to_string())?;
    fs::write(root.join("second"), snapshot(SECOND, std::slice::from_ref(&active)).to_string())?;
    fs::write(root.join("third"), snapshot(THIRD, &[active, other]).to_string())?;

    diff(root, "first", "second").args(["-o", "history.json"]).assert().success();
    let saved = fs::read_to_string(root.join("history.json"))?;
    assert!(!saved.contains(PRIVATE));
    let report: Value = serde_json::from_str(&saved)?;
    let summary = &report["comparison"]["summary"];
    assert_eq!(summary["known"], 1);
    assert_eq!(summary["newly_active"], 1);
    assert_eq!(summary["resolved"], 1);
    assert_eq!(row(&report, "one")["comparison"]["newly_active"], true);
    let removed = &row(&report, "two")["comparison"];
    assert_eq!(removed["change"], "resolved");
    assert_eq!(removed["last_seen_at"], FIRST);
    assert_eq!(removed["resolved_at"], SECOND);

    let next = output_json(&mut diff(root, "history.json", "third"))?;
    assert_eq!(next["comparison"]["summary"]["reintroduced"], 1);
    let back = &row(&next, "two")["comparison"];
    assert_eq!(back["id"], removed["id"]);
    assert_eq!(back["change"], "reintroduced");
    assert_eq!(back["first_seen_at"], FIRST);
    assert_eq!(back["last_seen_at"], THIRD);
    assert_eq!(back["resolved_at"], SECOND);
    Ok(())
}

#[test]
fn incomplete_coverage_cannot_resolve_a_missing_finding() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path();
    let previous = snapshot(FIRST, &[finding("one", "11", "not_attempted")]);
    fs::write(root.join("before"), previous.to_string())?;
    let mut current = snapshot(SECOND, &[]);
    current["audit"]["summary"]["scan_partial"] = json!(1);
    current["audit"]["summary"]["scan_succeeded"] = json!(0);
    fs::write(root.join("partial"), current.to_string())?;
    let report = output_json(&mut diff(root, "before", "partial"))?;
    let summary = &report["comparison"]["summary"];
    assert_eq!(summary["resolved"], 0);
    assert_eq!(summary["unconfirmed"], 1);
    assert_eq!(row(&report, "one")["comparison"]["change"], "unconfirmed");
    Ok(())
}

#[test]
fn old_review_fields_are_ignored_while_scan_history_survives() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path();
    let first = finding("one", "11", "not_attempted");
    let copy = finding("two", "11", "not_attempted");
    fs::write(root.join("before"), snapshot(FIRST, &[]).to_string())?;
    fs::write(root.join("after"), snapshot(SECOND, &[first.clone(), copy]).to_string())?;
    fs::write(root.join("current"), snapshot(THIRD, &[first]).to_string())?;

    // Both retained and missing occurrences must discard legacy reviewer text.
    let mut old = output_json(&mut diff(root, "before", "after"))?;
    old["comparison"]["summary"]["expired"] = json!(2);
    for item in old["findings"].as_array_mut().unwrap() {
        item["triage"] = json!({
            "id": item["comparison"]["id"], "status": "accepted_risk",
            "owner": PRIVATE, "reason": PRIVATE, "expires_on": "2000-01-01", "updated_at": SECOND
        });
        item["comparison"]["expired"] = json!(true);
        item["comparison"]["effective_status"] = json!("open");
    }
    fs::write(root.join("history.json"), old.to_string())?;
    let report = output_json(&mut diff(root, "history.json", "current"))?;
    let summary = &report["comparison"]["summary"];
    assert_eq!(summary["known"], 1);
    assert_eq!(summary["resolved"], 1);
    assert!(summary.get("expired").is_none());
    for (path, change) in [("one", "known"), ("two", "resolved")] {
        let item = row(&report, path);
        let state = &item["comparison"];
        assert_eq!(state["id"], row(&old, path)["comparison"]["id"]);
        assert_eq!(state["first_seen_at"], SECOND);
        assert_eq!(state["change"], change);
        assert!(item.get("triage").is_none());
        assert!(state.get("effective_status").is_none());
        assert!(state.get("expired").is_none());
    }

    for format in ["pretty", "toon"] {
        let result = cli(root, "diff")
            .args(["history.json", "current", "--format", format])
            .assert()
            .success();
        let text = std::str::from_utf8(&result.get_output().stdout)?;
        assert!(!text.contains(PRIVATE));
        if format == "toon" {
            let decoded: Value = toon_format::decode_default(text)?;
            assert_eq!(decoded["comparison"]["summary"], *summary);
        } else {
            assert!(text.contains("resolved"));
            assert!(!text.contains("Expired decisions"));
        }
    }
    Ok(())
}

#[test]
fn refuses_malformed_inputs_without_replacing_existing_files() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path();
    let entry = finding("one", "11", "not_attempted");
    let report = snapshot(FIRST, std::slice::from_ref(&entry)).to_string();
    fs::write(root.join("valid"), &report)?;
    for bad in [
        "{}".to_owned(),
        format!("{entry}\n{{bad json\n"),
        r#"{"findings":[{}]}"#.to_owned(),
        r#"{"findings":[42]}"#.to_owned(),
        r#"{"findings":"truncated","audit":{"summary":{}}}"#.to_owned(),
    ] {
        fs::write(root.join("bad"), bad)?;
        diff(root, "valid", "bad").assert().code(1);
    }
    diff(root, "valid", "valid").args(["-o", "valid"]).assert().failure();
    assert_eq!(fs::read_to_string(root.join("valid"))?, report);
    Ok(())
}

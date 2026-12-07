use std::{fs, process::Command};

use assert_cmd::prelude::*;

#[test]
fn rc7_mapbox_builtins_scan_bare_tokens_and_apply_payload_filters() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("mapbox.txt");
    let report = directory.path().join("report.json");
    let signature = "Ab3DeF9gHk2mNp6Qr8St0A";
    let mut lines = Vec::new();
    let mut expected = Vec::new();
    for (id, prefix) in [("mapbox-api-token", "pk"), ("mapbox-secret-token", "sk")] {
        for (index, username) in ["fixture", "fixture地图"].into_iter().enumerate() {
            let payload = format!(r#"{{"u":"{username}","a":"clAb3DeF9gHk2mNp6Qr8St0Vw1"}}"#);
            let token = format!("{prefix}.{}.{signature}", URL_SAFE_NO_PAD.encode(payload));
            lines.push(if index == 0 {
                token.clone()
            } else {
                format!("MAPBOX_TOKEN=\"{token}\"")
            });
            lines.push(format!("x{token}"));
            lines.push(format!("{token}_"));
            expected.push((format!("betterleaks.{id}"), token));
        }
        for payload in [
            r#"{"u":"fixture","b":"clAb3DeF9gHk2mNp6Qr8St0Vw1"}"#,
            r#"{"u":"fixture","a":"clAb3DeF9gHk2mNp6Qr8St0Vw1","extra":true}"#,
        ] {
            lines.push(format!("{prefix}.{}.{signature}", URL_SAFE_NO_PAD.encode(payload)));
        }
        let payload = format!(r#"{{"u":"{}","a":"{}"}}"#, "a".repeat(120), "a".repeat(20));
        lines.push(format!("{prefix}.{}.{}", URL_SAFE_NO_PAD.encode(payload), "A".repeat(22)));
    }
    fs::write(&input, lines.join("\n")).unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .arg("scan")
        .arg(&input)
        .args([
            "--rule",
            "betterleaks.mapbox-api-token",
            "--rule",
            "betterleaks.mapbox-secret-token",
            "--git-history=none",
            "--no-validate",
            "--no-update-check",
            "--no-rule-cache",
            "--format=json",
        ])
        .arg("--output")
        .arg(&report)
        .assert()
        .code(200);
    let report: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    let mut actual: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            (
                record["rule"]["id"].as_str().unwrap().to_string(),
                record["finding"]["snippet"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
}

#[test]
fn veles_precedence_preserves_heroku_tokens_outside_veles_boundaries() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("heroku.txt");
    let report = directory.path().join("report.json");
    let body: String = "Ab3DeF9gHk2mNp6Qr8St0Vw1".chars().cycle().take(57).collect();
    let mut tokens = Vec::new();
    let mut expected = Vec::new();
    for (last, id) in [
        ("A", "veles.secrets/herokuplatformkey"),
        ("_", "veles.secrets/herokuplatformkey"),
        ("-", "betterleaks.heroku-api-key-v2"),
    ] {
        let token = format!("HRKU-AA{body}{last}");
        tokens.push(token.clone());
        expected.push((id.to_string(), token));
    }
    fs::write(&input, tokens.join("\n")).unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .arg("scan")
        .arg(&input)
        .args([
            "--rule",
            "betterleaks.heroku-api-key-v2",
            "--rule",
            "veles.secrets/herokuplatformkey",
            "--git-history=none",
            "--no-validate",
            "--no-update-check",
            "--no-rule-cache",
            "--format=json",
        ])
        .arg("--output")
        .arg(&report)
        .assert()
        .code(200);
    let report: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    let mut actual: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            (
                record["rule"]["id"].as_str().unwrap().to_string(),
                record["finding"]["snippet"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
}

#[test]
fn builtins_do_not_report_files_from_their_names_alone() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("private.p12");
    let report = directory.path().join("report.json");
    fs::write(&input, []).unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .arg("scan")
        .arg(&input)
        .args(["--git-history=none", "--no-validate", "--no-update-check", "--format=json"])
        .arg("--output")
        .arg(&report)
        .assert()
        .success();
    let report: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert!(report["findings"].as_array().unwrap().is_empty());
}

#[test]
fn custom_v2_path_only_rules_detect_empty_files_without_provider_requests() {
    let directory = tempfile::tempdir().unwrap();
    let rules = directory.path().join("rules.toml");
    let input = directory.path().join("private.key");
    let report = directory.path().join("report.json");
    fs::write(
        &rules,
        r#"
minVersion = "2.0.0"
[[rules]]
id = "key-file"
description = "Key file"
path = '\.key$'
tags = ["inventory"]
"#,
    )
    .unwrap();
    fs::write(&input, []).unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .arg("scan")
        .arg(&input)
        .args([
            "--git-history",
            "none",
            "--no-validate",
            "--no-update-check",
            "--no-rule-cache",
            "--load-builtins=false",
            "--format",
            "json",
            "--rules-path",
        ])
        .arg(&rules)
        .arg("--output")
        .arg(&report)
        .assert()
        .code(200);
    let report: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"]["id"], "custom.key-file");
}

#[test]
fn custom_v2_specificity_filters_contained_findings() {
    let directory = tempfile::tempdir().unwrap();
    let rules = directory.path().join("rules.toml");
    let input = directory.path().join("input.txt");
    let report = directory.path().join("report.json");
    fs::write(
        &rules,
        r#"
[[rules]]
id = "service"
description = "Service token"
regex = '(svc_Q7m2V9r4)'
specificity = 10
validate = '{result: "unknown"}'
revoke = '{result: "unknown"}'
[[rules]]
id = "generic"
regex = '(Q7m2V9r4)'
"#,
    )
    .unwrap();
    fs::write(&input, "svc_Q7m2V9r4\nQ7m2V9r4").unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .arg("scan")
        .arg(&input)
        .args([
            "--git-history",
            "none",
            "--no-validate",
            "--no-update-check",
            "--no-rule-cache",
            "--load-builtins=false",
            "--format",
            "json",
            "--rules-path",
        ])
        .arg(&rules)
        .arg("--output")
        .arg(&report)
        .assert()
        .code(200);
    let report: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().any(|finding| finding["rule"]["id"] == "custom.service"));
    assert!(findings.iter().any(|finding| finding["rule"]["id"] == "custom.generic"));
}

#[test]
fn custom_specificity_helpers_preserve_ancestors_and_do_not_outlive_owners() {
    let directory = tempfile::tempdir().unwrap();
    let rules = directory.path().join("rules.toml");
    let input = directory.path().join("input.txt");
    let report = directory.path().join("report.json");
    for (primary, helper, extra, content, mut expected) in [
        ("svc_(Q7m2V9r4)", "(Q7m2V9r4)", "", "svc_Q7m2V9r4", vec!["custom.primary"]),
        (
            "(Q7m2V9r4)",
            "helper_(R8n3W0s5)",
            "[[rules]]\nid='specific'\nregex='(owner_Q7m2V9r4)'\nspecificity=5\n\
             [[rules]]\nid='generic'\nregex='(W0s5)'\n",
            "owner_Q7m2V9r4 helper_R8n3W0s5",
            vec!["custom.specific", "custom.generic"],
        ),
    ] {
        fs::write(
            &rules,
            format!(
                r#"
[[rules]]
id='primary'
regex='{primary}'
components=[{{id='helper',within='1L'}}]
[[rules]]
id='helper'
regex='{helper}'
specificity=10
skipReport=true
{extra}
"#
            ),
        )
        .unwrap();
        fs::write(&input, content).unwrap();
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .arg("scan")
            .arg(&input)
            .args([
                "--git-history=none",
                "--no-validate",
                "--no-update-check",
                "--no-rule-cache",
                "--load-builtins=false",
                "--format=json",
                "--rules-path",
            ])
            .arg(&rules)
            .arg("--output")
            .arg(&report)
            .assert()
            .code(200);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        let mut actual: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["rule"]["id"].as_str().unwrap())
            .collect();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }
}

#[test]
fn custom_keywords_gate_raw_and_decoded_sources_in_both_rule_formats() {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.txt");
    let report = directory.path().join("report.json");
    let token = "svc_Q7m2V9r4xR4vN8kT";
    let decoded_without_keyword =
        format!("configuration: {token} # scanning fixture without provider context");
    let decoded_with_keyword =
        format!("provider-context: {token} # scanning fixture with provider context");
    for (extension, rules) in [
        (
            "toml",
            r#"[[rules]]
id = "keyword-token"
regex = '(svc_Q7m2V9r4xR4vN8kT)'
keywords = ["provider-context"]
"#,
        ),
        (
            "yml",
            r#"rules:
  - name: Keyword token
    id: private.keyword-token
    pattern: '(svc_Q7m2V9r4xR4vN8kT)'
    keywords: [provider-context]
"#,
        ),
    ] {
        let rule_path = directory.path().join(format!("rules.{extension}"));
        fs::write(&rule_path, rules).unwrap();
        for (payload, expected) in [
            (token.to_owned(), 0),
            (format!("PrOvIdEr-CoNtExT {} {token}", "x".repeat(6000)), 1),
            (STANDARD.encode(&decoded_with_keyword), 1),
            (format!("provider-context {}", STANDARD.encode(&decoded_without_keyword)), 0),
        ] {
            fs::write(&input, payload).unwrap();
            Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
                .arg("scan")
                .arg(&input)
                .args([
                    "--git-history",
                    "none",
                    "--no-validate",
                    "--no-update-check",
                    "--no-rule-cache",
                    "--load-builtins=false",
                    "--format",
                    "json",
                    "--rules-path",
                ])
                .arg(&rule_path)
                .arg("--output")
                .arg(&report)
                .assert()
                .code(if expected == 0 { 0 } else { 200 });
            let report: serde_json::Value =
                serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
            assert_eq!(report["findings"].as_array().unwrap().len(), expected, "{extension}");
        }
    }
}

#[tokio::test]
async fn custom_betterleaks_rules_validate_and_analyze_in_toml_and_yaml() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    let server = MockServer::start().await;
    let token = "svc_Q7m2V9r4xR4vN8kT";
    let rejected_token = "svc_Z2m7P4r9xR6tN3kV";
    Mock::given(method("GET"))
        .and(path("/identity"))
        .and(header("authorization", format!("Bearer {token}")))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("x-scope-mode", "verified")
                .append_header("x-scope-mode", "ignored")
                .set_body_json(serde_json::json!({
                    "owner":"fixture-user", "private":"private-validation-evidence"
                })),
        )
        .expect(4)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/identity"))
        .and(header("authorization", format!("Bearer {rejected_token}")))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(serde_json::json!({"code":"invalid_token"})),
        )
        .expect(4)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/permissions"))
        .and(header("authorization", format!("Bearer {token}")))
        .respond_with(ResponseTemplate::new(200).set_body_string("private-analysis-evidence"))
        .expect(2)
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let expression = r#"
let response = http.get(env.get("SERVICE_URL") + "/identity", {"Authorization":"Bearer " + finding.secret});
let observed = date(timezone("America/New_York"), "2025-01-15 07:00:00");
let scopes = {("scope:" + "read"): b"\x00\xff"[1] == 255};
if response.status == 200 && response.headers["x-scope-mode"] == "verified" && scopes["scope:read"] {
  {"result":"valid", "analysis":{
    "owner":response.json.owner,
    "private":response.json.private,
    "observed":observed.Format("2006-01-02T15:04:05Z07:00")
  }}
} else if response.status == 401 && response.json?.code == "invalid_token" {
  {"result":"invalid", "reason":"fixture rejected the credential"}
} else {
  validate.unknown(response)
}
"#;
    let analyze = r#"
let response = http.get(env.get("SERVICE_URL") + "/permissions", {"Authorization":"Bearer " + finding.secret});
let observed = date(validation.analysis.observed);
let expires = date("2025-01-15T12:30:00Z");
{
  "identity":{"username":validation.analysis.owner},
  "capabilities":analysis.capabilities({
    ("re" + "ad"):response.status == 200 && observed + duration("30m") == expires &&
      expires.Sub(observed).Minutes() == 30.0 && len(B"é") == 2
  }),
  "metadata":{
    "environment":" production " | trim(),
    "notes":[" scope listing ", "scope listing", ""],
    "observed":validation.analysis.observed,
    "expires_at":expires.Unix(),
    "map_keys":{0x10:"hex", 1_000:"decimal", true:"bool"},
    "credential_echo":finding.secret
  }
}
"#;
    let toml_path = directory.path().join("analysis.toml");
    let yaml_path = directory.path().join("analysis.yml");
    fs::write(
        &toml_path,
        format!(
            r#"
[[rules]]
id = "analysis-token"
description = "Service analysis token"
regex = '(svc_[A-Za-z0-9]{{16}})'
validate = '''{expression}'''
analyze = '''{analyze}'''
"#
        ),
    )
    .unwrap();
    fs::write(
        &yaml_path,
        yaml_serde::to_string(&serde_json::json!({"rules":[{
            "id":"private.analysis-token",
            "name":"Service analysis token",
            "pattern":"(svc_[A-Za-z0-9]{16})",
            "validation":{"type":"Betterleaks", "content":{
                "expression":expression, "analyze":analyze
            }}
        }]}))
        .unwrap(),
    )
    .unwrap();
    let origin = server.uri();
    tokio::task::spawn_blocking(move || {
        for (rule_path, rule) in
            [(toml_path, "custom.analysis-token"), (yaml_path, "private.analysis-token")]
        {
            let command = |subcommand: &str, supplied_token: &str| {
                let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
                cmd.args([
                    subcommand,
                    "--rule",
                    rule,
                    supplied_token,
                    "--no-builtins",
                    "--no-update-check",
                    "--allow-internal-ips",
                    "--format",
                    "json",
                    "--rules-path",
                ])
                .arg(&rule_path)
                .arg("--var")
                .arg(format!("SERVICE_URL={origin}"));
                cmd
            };
            let rejected = command("validate", rejected_token).assert().code(1);
            assert!(
                String::from_utf8_lossy(&rejected.get_output().stdout)
                    .contains("verified_inactive")
            );
            command("blast-radius", rejected_token).assert().failure();

            command("validate", token).assert().success();
            let output = command("blast-radius", token).assert().success();
            let output = String::from_utf8_lossy(&output.get_output().stdout);
            let report: serde_json::Value = serde_json::from_str(&output).unwrap();
            let mapped = &report[0]["result"];
            assert_eq!(mapped["identity"]["id"], "fixture-user");
            let analysis = &mapped["provider_metadata"]["betterleaks_analysis"];
            assert_eq!(analysis["capabilities"], serde_json::json!(["read"]));
            assert_eq!(analysis["metadata"]["environment"], "production");
            assert_eq!(analysis["metadata"]["notes"], serde_json::json!(["scope listing"]));
            assert_eq!(analysis["metadata"]["observed"], "2025-01-15T07:00:00-05:00");
            assert_eq!(analysis["metadata"]["expires_at"], 1736944200);
            assert_eq!(
                analysis["metadata"]["map_keys"],
                serde_json::json!({"0x10":"hex", "1_000":"decimal", "true":"bool"})
            );
            assert_eq!(analysis["metadata"]["credential_echo"], "[REDACTED]");
            assert!(!output.contains("private-validation-evidence"));
            assert!(!output.contains("private-analysis-evidence"));
            assert!(!output.contains(token));
        }
    })
    .await
    .unwrap();
    server.verify().await;
}

#[tokio::test]
async fn custom_betterleaks_expr_semantics_matches_go_in_both_formats() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    let server = MockServer::start().await;
    let token = "svc_Q7m2V9r4xR4vN8kT";
    Mock::given(method("GET"))
        .and(path("/identity"))
        .and(header("authorization", format!("Bearer {token}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"count": 7})))
        .expect(6)
        .mount(&server)
        .await;

    let expression = r#"
let reply = http.get(env.get("SERVICE_URL") + "/identity", {"Authorization":"Bearer " + finding.secret});
let first_key = env.getOrDefault("BAD_MAP_KEY", "") == "yes" ? reply.json.count : "key";
let choices = {(first_key): "first", "key": "second"};
let gap = date("2025-03-09 02:30:00", "2006-01-02 15:04:05", "America/New_York");
if reply.status == 200 && type(reply.status) == "int" && type(reply.json.count) == "float" &&
    type(fromJSON("7")) == "float" && choices.key == "first" && len("é") == 1 {
  {"result":"valid", "analysis":{
    "date":gap,
    "interval":duration("-1m30s"),
    "bytes":b"\x00\xff"
  }}
} else {
  validate.unknown(reply)
}
"#;
    let analyze = r#"
let evidence = validation.analysis;
let zone = timezone("Europe/Berlin");
let fold = date(zone, "2025-10-26 02:30:00");
let month_end = date("2025-01-31").AddDate(0,1,0).Format("2006-01-02");
{
  "capabilities":analysis.capabilities({
    "read":type(evidence.date) == "time.Time" && type(evidence.interval) == "time.Duration" &&
      type(evidence.bytes[1]) == "uint" && evidence.bytes[1] == 255 &&
      fold.Format("MST") == "CET" && month_end == "2025-03-03"
  }),
  "metadata":{
    "gap":evidence.date.Format("2006-01-02 15:04:05 MST"),
    "rounded":evidence.interval.Round(duration("1m")).String(),
    "serialized":toJSON({"z":"<&>", "n":fromJSON("1e21")})
  }
}
"#;

    let directory = tempfile::tempdir().unwrap();
    let expression =
        expression.replace("env.get(\"SERVICE_URL\")", &format!("\"{}\"", server.uri()));
    let input = directory.path().join("sample.env");
    fs::write(&input, format!("SERVICE_API_TOKEN={token}\n")).unwrap();
    let toml_path = directory.path().join("parity.toml");
    let yaml_path = directory.path().join("parity.yml");
    fs::write(
        &toml_path,
        format!(
            r#"
[[rules]]
id = "parity-token"
description = "Service parity token"
regex = '(svc_[A-Za-z0-9]{{16}})'
kingfisherExprSemantics = "betterleaks"
validate = '''{expression}'''
analyze = '''{analyze}'''
"#
        ),
    )
    .unwrap();
    fs::write(
        &yaml_path,
        yaml_serde::to_string(&serde_json::json!({"rules":[{
            "id":"private.parity-token",
            "name":"Service parity token",
            "pattern":"(svc_[A-Za-z0-9]{16})",
            "validation":{"type":"Betterleaks", "content":{
                "expr_semantics":"betterleaks", "expression":expression, "analyze":analyze
            }}
        }]}))
        .unwrap(),
    )
    .unwrap();

    tokio::task::spawn_blocking(move || {
        for (rule_path, rule) in
            [(toml_path, "custom.parity-token"), (yaml_path, "private.parity-token")]
        {
            let command = |subcommand: &str| {
                let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
                cmd.args([
                    subcommand,
                    "--rule",
                    rule,
                    token,
                    "--no-builtins",
                    "--no-update-check",
                    "--allow-internal-ips",
                    "--format=json",
                    "--rules-path",
                ])
                .arg(&rule_path);
                cmd
            };
            let bad_key = command("validate").args(["--var", "BAD_MAP_KEY=yes"]).assert().failure();
            assert!(String::from_utf8_lossy(&bad_key.get_output().stdout).contains("unavailable"));
            let output = command("blast-radius").assert().success();
            let direct: serde_json::Value =
                serde_json::from_slice(&output.get_output().stdout).unwrap();
            let report_path = rule_path.with_extension("report.json");
            Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
                .arg("scan")
                .arg(&input)
                .args([
                    "--blast-radius",
                    "--load-builtins=false",
                    "--no-update-check",
                    "--allow-internal-ips",
                    "--redact",
                    "--format=json",
                    "--rules-path",
                ])
                .arg(&rule_path)
                .arg("--output")
                .arg(&report_path)
                .assert()
                .code(205);
            let scanned: serde_json::Value =
                serde_json::from_slice(&fs::read(report_path).unwrap()).unwrap();
            for result in [&direct[0]["result"], &scanned["access_map"][0]] {
                let analysis = &result["provider_metadata"]["betterleaks_analysis"];
                assert_eq!(analysis["capabilities"], serde_json::json!(["read"]));
                assert_eq!(analysis["metadata"]["gap"], "2025-03-09 01:30:00 EST");
                assert_eq!(analysis["metadata"]["rounded"], "-2m0s");
                assert_eq!(
                    analysis["metadata"]["serialized"],
                    "{\n  \"n\": 1e+21,\n  \"z\": \"\\u003c\\u0026\\u003e\"\n}"
                );
            }
        }
    })
    .await
    .unwrap();
    server.verify().await;
}

#[test]
fn cli_redacts_allowlisted_identity_metadata_and_private_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let rules = directory.path().join("identity.yml");
    let input = directory.path().join("input.txt");
    let token = "svc_Q7m2V9r4xR4vN8kT";
    fs::write(&input, token).unwrap();
    fs::write(&rules, serde_json::json!({"rules":[{
        "id":"custom.identity", "name":"Identity fixture", "pattern":"(svc_[A-Za-z0-9]{16})",
        "validation":{"type":"Betterleaks", "content":{
            "expression":r#"{result:"valid", analysis:{id:"12345678", username:"fixture-user", private:"private-evidence"}}"#,
            "capabilities":{"access_map":{"handler":"github"}}
        }}
    }]}).to_string()).unwrap();
    for redact in [false, true] {
        let report = directory.path().join(format!("report-{redact}.json"));
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
        command
            .arg("scan")
            .arg(&input)
            .args([
                "--git-history=none",
                "--load-builtins=false",
                "--no-rule-cache",
                "--no-update-check",
                "--rules-path",
            ])
            .arg(&rules)
            .args(["--format", "json", "--output"])
            .arg(&report);
        if redact {
            command.arg("--redact");
        }
        command.assert().code(205);
        let output = fs::read_to_string(&report).unwrap();
        assert!(!output.contains("private-evidence"));
        assert_eq!(output.contains("fixture-user"), !redact, "{output}");
        if redact {
            assert!(output.contains("[REDACTED:"));
            assert!(!output.contains(token));
        }
    }
}

#[tokio::test]
async fn custom_v2_revoke_preserves_unknown_outcomes_after_submitted_mutations() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };
    let server = MockServer::start().await;
    let token = "svc_Q7m2V9r4xR4vN8kT";
    Mock::given(method("DELETE"))
        .and(path("/revoke"))
        .and(header("authorization", format!("Bearer {token}")))
        .respond_with(ResponseTemplate::new(200).set_body_string("private-revocation-evidence"))
        .expect(3)
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let origin = server.uri();
    tokio::task::spawn_blocking(move || {
        let rule_path=directory.path().join("revoke.toml");
        for (program,status,code) in [
            (r#"{result:"unknown"}"#,"unknown",1),
            (r#"{result:"error"}"#,"failed",1),
            (r#"let r=http.delete(env.get("SERVICE_URL")+"/revoke", {"Authorization":"Bearer "+finding.secret}); fromJSON(r.body)"#,"unknown",1),
            (r#"let r=http.delete(env.get("SERVICE_URL")+"/revoke", {"Authorization":"Bearer "+finding.secret}); {result:"revoked", unexpected:true}"#,"unknown",1),
            (r#"let r=http.delete(env.get("SERVICE_URL")+"/revoke", {"Authorization":"Bearer "+finding.secret}); r.status==200 ? {result:"revoked"} : {result:"error"}"#,"succeeded",0),
        ] {
            fs::write(&rule_path,format!("[[rules]]\nid='revoke-token'\nregex='(svc_[A-Za-z0-9]{{16}})'\nrevoke='''\n{program}\n'''\n")).unwrap();
            let assertion=Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
                .args(["revoke","--rule","custom.revoke-token",token,"--no-builtins",
                    "--no-update-check","--format","json","--retries","5","--rules-path"])
                .arg(&rule_path).arg("--var").arg(format!("SERVICE_URL={origin}"))
                .assert().code(code);
            let result:serde_json::Value=serde_json::from_slice(&assertion.get_output().stdout).unwrap();
            assert_eq!(result["revocation_status"],status,"{program}");
            assert_eq!(result["revoked"],status=="succeeded");
        }
    }).await.unwrap();
    server.verify().await;
}

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use anyhow::Result;
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

fn http_request(method: &str, url: String) -> Value {
    json!({
        "type": "Http",
        "content": {
            "request": {
                "method": method,
                "url": url,
                "headers": {"Authorization": "Bearer {{ TOKEN }}"},
                "response_matcher": [{"type": "StatusMatch", "status": [200]}]
            }
        }
    })
}

fn command(subcommand: &str, rules: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kingfisher"));
    command.args(["--no-update-check", subcommand, "--rules-path"]).arg(rules);
    command.env("NO_PROXY", "*");
    command
}

async fn run(mut command: Command) -> Result<Output> {
    Ok(tokio::task::spawn_blocking(move || command.output()).await??)
}

#[tokio::test]
async fn scan_limits_private_validation_to_approved_rules() -> Result<()> {
    let server = MockServer::start().await;
    let directory = tempfile::tempdir()?;
    let rules_path = directory.path().join("rules.yml");
    let input_path = directory.path().join("input.txt");
    let report_path = directory.path().join("report.json");
    let cases = [
        ("marked", Some(true)),
        ("vault-token", Some(false)),
        ("group/token", None),
        ("unrelated", None),
    ];
    let mut rules = Vec::new();
    let mut input = String::new();
    for (index, (suffix, allow_internal_ips)) in cases.iter().enumerate() {
        let token = format!("kf{index}_Q7m2V9r4xR4vN8kT");
        input.push_str(&token);
        input.push('\n');
        let mut rule = json!({
            "id": format!("custom.{suffix}"),
            "name": format!("Fixture {suffix}"),
            "pattern": format!("({token})"),
            "validation": http_request("GET", format!("{}/{suffix}", server.uri()))
        });
        if let Some(allowed) = allow_internal_ips {
            rule["allow_internal_ips"] = json!(allowed);
        }
        rules.push(rule);
    }
    fs::write(&input_path, input)?;
    fs::write(&rules_path, yaml_serde::to_string(&json!({"rules": rules}))?)?;
    fs::write(
        directory.path().join("kingfisher.yml"),
        "global:\n  enable_rule_internal_ips: true\n  enable_internal_ips_for: ['custom.vault-*']\n",
    )?;

    let scenarios: &[(&[&str], &[&str])] = &[
        (&[], &[]),
        (&["--enable-rule-internal-ips"], &["marked"]),
        (
            &[
                "--enable-rule-internal-ips",
                "--enable-internal-ips-for",
                "custom.vault-*",
                "--enable-internal-ips-for",
                "custom.group*",
                "--enable-internal-ips-for",
                "custom.Unrelated",
            ],
            &["group/token", "marked", "vault-token"],
        ),
        (
            &["--config", "kingfisher.yml", "--enable-internal-ips-for", "custom.group*"],
            &["group/token", "marked", "vault-token"],
        ),
        (&["--allow-internal-ips"], &["group/token", "marked", "unrelated", "vault-token"]),
    ];
    for (flags, expected) in scenarios {
        server.reset().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
        let mut scan = command("scan", &rules_path);
        scan.current_dir(directory.path())
            .arg(&input_path)
            .args([
                "--load-builtins=false",
                "--no-rule-cache",
                "--validation-retries=0",
                "--format=json",
                "--output",
            ])
            .arg(&report_path)
            .args(*flags);
        let output = run(scan).await?;
        assert_eq!(
            output.status.code(),
            Some(if expected.is_empty() { 200 } else { 205 }),
            "{flags:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let report: Value = serde_json::from_slice(&fs::read(&report_path)?)?;
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), cases.len(), "{flags:?}");
        for (suffix, _) in cases {
            let id = format!("custom.{suffix}");
            let finding = findings.iter().find(|finding| finding["rule"]["id"] == id).unwrap();
            let outcome = if expected.contains(&suffix) { "verified_active" } else { "skipped" };
            assert_eq!(finding["finding"]["validation"]["outcome"], outcome, "{flags:?}: {id}");
        }

        let requests = server.received_requests().await.unwrap();
        let mut requested: Vec<_> =
            requests.iter().map(|request| request.url.path().strip_prefix('/').unwrap()).collect();
        requested.sort_unstable();
        assert_eq!(requested, *expected, "{flags:?}");
    }
    Ok(())
}

#[tokio::test]
async fn direct_validation_selects_betterleaks_rules_by_their_loaded_id() -> Result<()> {
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
    let directory = tempfile::tempdir()?;
    let rules = directory.path().join("rules.toml");
    let token = "svc_Q7m2V9r4xR4vN8kT";
    fs::write(
        &rules,
        format!(
            r#"[[rules]]
id = "toml-token"
description = "TOML validation fixture"
regex = '({token})'
validate = '''
let r = http.get("{}/identity", {{"Authorization": "Bearer " + finding.secret}});
r.status == 200 ? {{"result": "valid"}} : validate.unknown(r)
'''
"#,
            server.uri()
        ),
    )?;
    for (pattern, expected) in [
        ("toml-token", "unavailable"),
        ("custom.toml", "unavailable"),
        ("custom.toml-token", "verified_active"),
    ] {
        let mut validate = command("validate", &rules);
        validate.args([
            "--no-builtins",
            "--rule",
            "custom.toml-token",
            "--format=json",
            "--enable-internal-ips-for",
            pattern,
            token,
        ]);
        let output = run(validate).await?;
        let result: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
        assert_eq!(result["validation_outcome"], expected, "{pattern}");
        assert_eq!(output.status.success(), expected == "verified_active", "{pattern}");
    }

    let mut invalid = command("validate", &rules);
    invalid.args([
        "--no-builtins",
        "--rule",
        "custom.toml-token",
        "--enable-internal-ips-for",
        "[",
        token,
    ]);
    let output = run(invalid).await?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--enable-internal-ips-for"));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/identity");
    Ok(())
}

#[tokio::test]
async fn revoke_fallbacks_requires_permission_for_private_prevalidation() -> Result<()> {
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
    Mock::given(method("DELETE")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
    let directory = tempfile::tempdir()?;
    let rules = directory.path().join("rules.yml");
    let token = "svc_Q7m2V9r4xR4vN8kT";
    fs::write(
        &rules,
        yaml_serde::to_string(&json!({"rules": [{
            "id": "custom.marked",
            "name": "Fixture marked",
            "pattern": format!("({token})"),
            "allow_internal_ips": true,
            "validation": http_request("GET", format!("{}/identity", server.uri())),
            "revocation": http_request("DELETE", format!("{}/revoke", server.uri()))
        }]}))?,
    )?;

    let mut denied = command("revoke", &rules);
    denied.args(["--no-builtins", "--rule", "custom.marked", "--fallbacks", token]);
    let output = run(denied).await?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("TargetBlocked"));
    assert!(server.received_requests().await.unwrap().is_empty());

    let mut allowed = command("revoke", &rules);
    allowed.args([
        "--no-builtins",
        "--rule",
        "custom.marked",
        "--fallbacks",
        "--enable-rule-internal-ips",
        "--format=json",
        token,
    ]);
    let output = run(allowed).await?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["revoked"], true);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].url.path(), "/identity");
    assert_eq!(requests[1].method, "DELETE");
    assert_eq!(requests[1].url.path(), "/revoke");
    Ok(())
}

#[tokio::test]
async fn revoke_fallbacks_checks_the_mutation_target_after_public_prevalidation() -> Result<()> {
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
    Mock::given(method("DELETE")).respond_with(ResponseTemplate::new(200)).mount(&server).await;
    let directory = tempfile::tempdir()?;
    let rules = directory.path().join("rules.yml");
    let token = "svc_Q7m2V9r4xR4vN8kT";
    fs::write(
        &rules,
        yaml_serde::to_string(&json!({"rules": [{
            "id": "custom.checked",
            "name": "Fixture checked",
            "pattern": format!("({token})"),
            "validation": http_request("GET", "http://1.1.1.1/identity".into()),
            "revocation": http_request("DELETE", format!("{}/revoke", server.uri()))
        }]}))?,
    )?;

    let revoke = || {
        let mut command = command("revoke", &rules);
        // Simulate a public validation peer on a local proxy and keep all test traffic local.
        command
            .env_remove("http_proxy")
            .env_remove("no_proxy")
            .env("HTTP_PROXY", server.uri())
            .env("NO_PROXY", "127.0.0.1")
            .args(["--no-builtins", "--rule", "custom.checked", "--format=json", token]);
        command
    };
    let mut denied = revoke();
    denied.arg("--fallbacks");
    let output = run(denied).await?;
    assert!(!output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    assert_eq!(result["revoked"], false);
    assert!(result["message"].as_str().unwrap().contains("target_blocked"), "{result}");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/identity");

    // A direct primary invocation still works with the same private endpoint.
    let output = run(revoke()).await?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].method, "DELETE");
    assert_eq!(requests[1].url.path(), "/revoke");
    Ok(())
}

#[tokio::test]
async fn direct_validation_credential_uri_honors_internal_ip_policy_for_hostname() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])?;
    let tls_config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
    )?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = Arc::clone(&hits);

    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]);
                let response = if req.contains("authorization: Basic ")
                    || req.contains("Authorization: Basic ")
                {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let directory = tempfile::tempdir()?;
    let rules = directory.path().join("rules.yml");
    fs::write(
        &rules,
        yaml_serde::to_string(&json!({"rules": [{
            "id": "custom.uri-https",
            "name": "Fixture HTTPS credential URI",
            "pattern": "(https://[^\\s]+)",
            "min_entropy": 0,
            "validation": { "type": "CredentialUri" }
        }]}))?,
    )?;
    let uri = format!("https://alice:hunter2@localhost:{port}/protected");

    // Without internal-IP permission, localhost must be blocked with zero requests sent.
    let mut blocked = command("validate", &rules);
    blocked.args([
        "--no-builtins",
        "--tls-mode=off",
        "--rule",
        "custom.uri-https",
        "--format=json",
        &uri,
    ]);
    let output = run(blocked).await?;
    assert!(!output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    assert_eq!(result["validation_outcome"], "unavailable", "{result}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // With --allow-internal-ips, direct validation must allow localhost through credential_uri_client.
    let mut allowed = command("validate", &rules);
    allowed.args([
        "--no-builtins",
        "--tls-mode=off",
        "--allow-internal-ips",
        "--rule",
        "custom.uri-https",
        "--format=json",
        &uri,
    ]);
    let output = run(allowed).await?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["validation_outcome"], "verified_active", "{result}");
    assert!(hits.load(Ordering::SeqCst) >= 2, "expected challenge + authenticated request");

    // Per-rule --enable-internal-ips-for must also work for CredentialUri hostnames.
    hits.store(0, Ordering::SeqCst);
    let mut per_rule = command("validate", &rules);
    per_rule.args([
        "--no-builtins",
        "--tls-mode=off",
        "--enable-internal-ips-for",
        "custom.uri-*",
        "--rule",
        "custom.uri-https",
        "--format=json",
        &uri,
    ]);
    let output = run(per_rule).await?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["validation_outcome"], "verified_active", "{result}");
    assert!(hits.load(Ordering::SeqCst) >= 2);

    server.abort();
    Ok(())
}

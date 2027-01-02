//
// CLI tests for the `kingfisher validate` and `kingfisher revoke` commands.
// These tests validate CLI argument parsing, error messages, and basic functionality
// using synthetic credentials and loopback mocks. Some built-in validator tests
// may attempt provider requests, but do not require valid credentials.

use assert_cmd::Command;
use predicates::{prelude::PredicateBooleanExt, str::contains};
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    thread,
};
use tempfile::TempDir;

const LEGACY_REVOCATION_RULES: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/legacy_custom_revocation.yml");

fn local_revocation_url() -> String {
    local_revocation_url_with_body(r#"{"revoked":true}"#)
}

fn local_revocation_url_with_body(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        let header_end = loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break request.len(),
                Ok(n) => {
                    request.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                }
            }
        };
        let content_len = std::str::from_utf8(&request[..header_end])
            .ok()
            .and_then(|hdrs| {
                hdrs.lines().find_map(|line| {
                    let (name, val) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| val.trim().parse::<usize>().ok())
                        .flatten()
                })
            })
            .unwrap_or(0);
        while request.len().saturating_sub(header_end) < content_len {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => request.extend_from_slice(&chunk[..n]),
            }
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).unwrap();
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
    });
    format!("http://{address}/revoke")
}

// =============================================================================
// Validate Command Tests
// =============================================================================

mod validate {
    use super::*;

    #[test]
    fn validate_help_shows_all_options() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["validate", "--help"])
            .assert()
            .success()
            .stdout(
                contains("Directly validate a known secret")
                    .and(contains("SECRET"))
                    .and(contains("--rule"))
                    .and(contains("--arg"))
                    .and(contains("--var"))
                    .and(contains("--timeout"))
                    .and(contains("--retries"))
                    .and(contains("--rules-path"))
                    .and(contains("--no-builtins"))
                    .and(contains("--format")),
            );
    }

    #[test]
    fn validate_requires_rule_flag() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["validate", "test-secret", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("--rule"));
    }

    #[test]
    fn validate_requires_secret() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["validate", "--rule", "github-pat", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("No secret provided"));
    }

    #[test]
    fn validate_rejects_empty_secret() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["validate", "--rule", "github-pat", "", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("Secret cannot be empty"));
    }

    #[test]
    fn validate_rejects_unknown_rule() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "nonexistent.rule.xyz",
                "test-secret",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("No rule found matching"));
    }

    #[test]
    fn validate_accepts_rule_prefix() {
        // Short selectors resolve against Betterleaks rule IDs by default.
        // The actual validation will fail but the rule should be found
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["validate", "--rule", "github-pat", "fake-api-key-12345", "--no-update-check"])
            .assert()
            .code(predicates::function::function(|code: &i32| {
                // Exit 1 means validation failed (expected with fake key)
                // Exit 0 would mean valid (unexpected but possible)
                *code == 0 || *code == 1
            }))
            .stdout(contains("GitHub").or(contains("github")));
    }

    #[test]
    fn validate_json_output() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key-12345",
                "--format",
                "json",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1))
            .stdout(
                contains("rule_id")
                    .and(contains("rule_name"))
                    .and(contains("is_valid"))
                    .and(contains("message")),
            );
    }

    #[test]
    fn validate_toon_output() {
        let assert = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "betterleaks.github-pat",
                "fake-api-key-12345",
                "--format",
                "toon",
                "--no-update-check",
            ])
            .assert();

        let output = assert.get_output();
        assert!(output.status.code().is_some_and(|code| code == 0 || code == 1));
        let toon = String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8");
        let decoded: Value = toon_format::decode_default(&toon).expect("toon should decode");
        assert!(decoded.get("rule_id").is_some());
        assert!(decoded.get("rule_name").is_some());
        assert!(decoded.get("message").is_some());
    }

    #[test]
    fn validate_text_output() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key-12345",
                "--format",
                "text",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1))
            .stdout(contains("Rule:").and(contains("Result:")));
    }

    /// HTTP infrastructure failures (DNS, SSRF preflight, connection
    /// refused, etc.) must surface as a structured DirectValidationResult
    /// rather than short-circuiting the validate command. Also verifies
    /// the secret is not leaked into stdout via the error message.
    #[test]
    fn validate_http_failure_emits_structured_result() {
        // Closing an accepted connection fails immediately on every platform;
        // a closed port can instead exhaust the deadline on Windows.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("github=http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            let mut request = [0_u8; 4096];
            assert!(stream.read(&mut request).unwrap() > 0);
        });
        let secret = "ghp_redaction_test_secret_value_xyz";
        let assert = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "betterleaks.github-pat",
                secret,
                "--format",
                "json",
                "--allow-internal-ips",
                "--endpoint",
                &endpoint,
                "--timeout",
                "10",
                "--retries",
                "0",
                "--no-update-check",
            ])
            .assert();
        let output = assert.get_output();
        assert!(output.status.code().is_some_and(|code| code == 0 || code == 1));
        let stdout = String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8");
        let decoded: Value = serde_json::from_str(&stdout).expect("json should decode");
        assert_eq!(decoded.get("rule_id").and_then(|v| v.as_str()), Some("betterleaks.github-pat"));
        assert_eq!(decoded.get("is_valid").and_then(|v| v.as_bool()), Some(false));
        let message = decoded.get("message").and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            message.contains("Betterleaks validation request failed"),
            "message should explain the failure, got: {message}"
        );
        // The CLI must never echo the user's secret back to stdout, even
        // when the upstream validation fails. We emit a generic error
        // message and only log the underlying detail at debug level.
        assert!(!stdout.contains(secret), "secret must not appear in stdout output, got: {stdout}");
        server.join().unwrap();
    }

    /// gRPC infrastructure failures must surface as a structured
    /// DirectValidationResult and must not leak the secret into stdout.
    /// Mirrors `validate_http_failure_emits_structured_result` for the
    /// gRPC code path.
    #[test]
    fn validate_grpc_failure_emits_structured_result() {
        let tmp = TempDir::new().unwrap();
        // Custom rule with gRPC validation pointing at an unreachable port
        // so we deterministically trigger a connection failure rather than
        // depending on any built-in provider's reachability.
        fs::write(
            tmp.path().join("custom_grpc_rule.yml"),
            r#"
rules:
  - name: Custom gRPC Rule
    id: test.custom.grpc
    pattern: "grpc_[a-z0-9]{8}"
    validation:
      type: Grpc
      content:
        request:
          url: http://127.0.0.1:1/example.Service/Method
          headers:
            content-type: application/grpc
            x-token: "{{ TOKEN }}"
          response_matcher:
            - report_response: true
            - type: HeaderMatch
              header: grpc-status
              expected:
                - "0"
"#,
        )
        .unwrap();

        let secret = "grpc_redaction_test_secret_xyz";
        let assert = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "test.custom.grpc",
                secret,
                "--rules-path",
                tmp.path().to_str().unwrap(),
                "--no-builtins",
                "--format",
                "json",
                "--allow-internal-ips",
                "--timeout",
                "2",
                "--retries",
                "0",
                "--no-update-check",
            ])
            .assert();
        let output = assert.get_output();
        assert!(output.status.code().is_some_and(|code| code == 0 || code == 1));
        let stdout = String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8");
        let decoded: Value = serde_json::from_str(&stdout).expect("json should decode");
        assert_eq!(decoded.get("rule_id").and_then(|v| v.as_str()), Some("test.custom.grpc"));
        assert_eq!(decoded.get("is_valid").and_then(|v| v.as_bool()), Some(false));
        let message = decoded.get("message").and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            message.contains("gRPC validation failed"),
            "message should explain the failure, got: {message}"
        );
        assert!(!stdout.contains(secret), "secret must not appear in stdout output, got: {stdout}");
    }

    #[test]
    fn validate_with_timeout() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key",
                "--timeout",
                "5",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_rejects_invalid_timeout() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key",
                "--timeout",
                "100",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("100").or(contains("invalid")).or(contains("range")));
    }

    #[test]
    fn validate_with_retries() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key",
                "--retries",
                "3",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_rejects_invalid_retries() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key",
                "--retries",
                "10",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("10").or(contains("invalid")).or(contains("range")));
    }

    #[test]
    fn validate_with_var_flag() {
        // AWS validation requires AKID variable
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "aws",
                "--var",
                "AKID=AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_with_arg_flag() {
        // AWS validation with --arg (auto-assigns to AKID)
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "aws",
                "--arg",
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_rejects_ambiguous_provider_selector() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["validate", "--rule", "github", "fake-secret", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("Ambiguous rule selector").and(contains("betterleaks.github-pat")));
    }

    #[test]
    fn validate_rejects_invalid_var_format() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "betterleaks.aws-access-token",
                "--var",
                "INVALID_FORMAT_NO_EQUALS",
                "fake-secret",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("Invalid variable format").or(contains("NAME=VALUE")));
    }

    #[test]
    fn validate_rule_without_validation() {
        // Create a temporary rule without validation
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("no_validation.yml"),
            r#"
rules:
  - name: No Validation Rule
    id: test.no.validation
    pattern: "test_pattern_[a-z0-9]{4}"
"#,
        )
        .unwrap();

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "test.no.validation",
                "test_pattern_abcd",
                "--rules-path",
                tmp.path().to_str().unwrap(),
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("No rules with validation found"));
    }

    #[test]
    fn validate_no_builtins_with_custom_rule() {
        use std::sync::Arc;

        use rcgen::{CertifiedKey, generate_simple_self_signed};
        use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};

        let tmp = TempDir::new().unwrap();
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // A hostname also exercises Tokio's blocking DNS worker before shutdown.
        let address = format!("localhost:{}", listener.local_addr().unwrap().port());
        const ATTEMPTS: usize = 8;
        let server = thread::spawn(move || {
            for _ in 0..ATTEMPTS {
                let (socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
                let mut stream =
                    StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), socket);
                let mut request = [0_u8; 4096];
                assert!(stream.read(&mut request).unwrap() > 0);
                stream
                    .write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
            }
        });
        fs::write(
            tmp.path().join("custom_rule.yml"),
            format!(
                r#"
rules:
  - name: Custom HTTP Rule
    id: test.custom.http
    pattern: "custom_[a-z0-9]{{8}}"
    validation:
      type: Http
      content:
        request:
          method: GET
          url: "https://{address}/validate"
          response_matcher:
            - status:
                - 200
              type: StatusMatch
"#
            ),
        )
        .unwrap();

        // Exercise repeated nonzero exits after HTTP work. Exiting directly from
        // the runtime thread could crash during Windows allocator teardown.
        for _ in 0..ATTEMPTS {
            Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
                .args([
                    "validate",
                    "--rule",
                    "test.custom.http",
                    "custom_12345678",
                    "--allow-internal-ips",
                    "--tls-mode",
                    "lax",
                    "--retries",
                    "0",
                    "--timeout",
                    "10",
                    "--rules-path",
                ])
                .arg(tmp.path())
                .args(["--no-builtins", "--no-update-check"])
                .assert()
                .code(1)
                .stdout(contains("Custom HTTP Rule").and(contains("INVALID")).and(contains("401")));
        }
        server.join().unwrap();
    }

    #[test]
    fn validate_missing_required_variable() {
        // AWS access-key validation requires its secret component.
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "betterleaks.aws-access-token",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("AKID").or(contains("variable")));
    }

    #[test]
    fn validate_http_missing_variable_has_an_actionable_secret_safe_hint() {
        let directory = TempDir::new().unwrap();
        let rules = directory.path().join("rules.yml");
        fs::write(
            &rules,
            r#"rules:
  - id: acme.http-hint
    name: HTTP input hint
    pattern: '(fixture_[a-z0-9]+)'
    min_entropy: 0
    depends_on_rule:
      - rule_id: acme.http-org
        variable: ORG
    validation:
      type: Http
      content:
        request:
          method: GET
          url: 'https://example.invalid/{{ ORG }}/verify'
          headers:
            Authorization: 'Bearer {{ TOKEN }}'
          response_matcher:
            - type: StatusMatch
              status: [200]
  - id: acme.http-org
    name: HTTP organization component
    pattern: 'org_([a-z0-9]+)'
    min_entropy: 0
    visible: false
"#,
        )
        .unwrap();
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["validate", "--rule=acme.http-hint", "fixture_sensitivevalue", "--rules-path"])
            .arg(rules)
            .args(["--no-builtins", "--no-update-check"])
            .assert()
            .failure()
            .stderr(
                contains("--var ORG=<value>")
                    .and(contains("kingfisher validate --rule acme.http-hint"))
                    .and(contains("normally captured from rule 'acme.http-org'"))
                    .and(contains("fixture_sensitivevalue").not()),
            );
    }

    #[test]
    fn validate_too_many_args() {
        // GitHub PAT validation only needs TOKEN, no additional variables.
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "github-pat",
                "--arg",
                "extra1",
                "--arg",
                "extra2",
                "fake-api-key",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("Too many --arg"));
    }

    #[test]
    fn validate_mongodb_with_connection_uri() {
        // MongoDB validation expects a connection URI
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "mongodb",
                "mongodb://user:pass@localhost:27017/test",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_postgres_with_connection_url() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "postgres",
                "postgres://user:pass@localhost:5432/test",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_mysql_with_connection_url() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "mysql",
                "mysql://user:pass@localhost:3306/test",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_jdbc_with_connection_string() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "jdbc",
                "jdbc:postgresql://localhost:5432/test?user=admin&password=secret",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_jwt_token() {
        // kingfisher:ignore (synthetic JWT fixture used only to test the validation flow)
        let fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["validate", "--rule", "jwt", fake_jwt, "--no-update-check"])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_format_invalid_value() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "github-pat",
                "fake-key",
                "--format",
                "yaml",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("yaml").or(contains("invalid")));
    }
}

// =============================================================================
// Revoke Command Tests
// =============================================================================

mod revoke {
    use super::*;

    #[tokio::test]
    async fn revoke_http_errors_do_not_expose_url_credentials() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(429))
            .expect(3)
            .mount(&server)
            .await;
        let work = TempDir::new().unwrap();
        let rules_path = work.path().join("redaction.yml");
        for (url, outcome, category) in [
            (
                format!("{}/{{{{ TOKEN }}}}/{{{{ COMPANION }}}}", server.uri()),
                "unknown",
                "http_status",
            ),
            (
                "invalid URL {{ TOKEN }} {{ COMPANION }}".into(),
                "failed",
                "configuration_or_provider",
            ),
        ] {
            fs::write(
                &rules_path,
                serde_json::to_vec(&serde_json::json!({"rules": [{
                    "id": "acme.redaction", "name": "Redaction regression", "pattern": "(fixture)",
                    "revocation": {"type": "Http", "content": {"request": {
                        "method": "DELETE", "url": url,
                        "response_matcher": [{"type": "StatusMatch", "status": [204]}],
                    }}},
                }]}))
                .unwrap(),
            )
            .unwrap();
            for format in ["text", "json", "toon"] {
                let mut command =
                    std::process::Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
                command
                    .args(["revoke", "--rule", "acme.redaction", "redaction-secret-fixture"])
                    .args(["--var", "COMPANION=redaction-companion-fixture", "--rules-path"])
                    .arg(&rules_path)
                    .args([
                        "--no-builtins",
                        "--no-update-check",
                        "--retries",
                        "2",
                        "--format",
                        format,
                    ]);
                let output =
                    tokio::task::spawn_blocking(move || command.output()).await.unwrap().unwrap();
                assert_eq!(output.status.code(), Some(1));
                let stdout = String::from_utf8(output.stdout).unwrap();
                let stderr = String::from_utf8(output.stderr).unwrap();
                assert!(stdout.contains(category), "{format}: {stdout}");
                for sensitive in
                    ["redaction-secret-fixture", "redaction-companion-fixture", &server.uri()]
                {
                    assert!(!stdout.contains(sensitive), "{format}: {stdout}");
                    assert!(!stderr.contains(sensitive), "{format}: {stderr}");
                }
                if format == "json" {
                    let result: Value = serde_json::from_str(&stdout).unwrap();
                    assert_eq!(result["revocation_status"], outcome);
                }
            }
        }
    }

    #[test]
    fn revoke_help_shows_all_options() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["revoke", "--help"])
            .assert()
            .success()
            .stdout(
                contains("Directly revoke a known secret")
                    .and(contains("SECRET"))
                    .and(contains("--rule"))
                    .and(contains("--arg"))
                    .and(contains("--var"))
                    .and(contains("--timeout"))
                    .and(contains("--retries"))
                    .and(contains("--aws-profile"))
                    .and(contains("--aws-use-default-credentials"))
                    .and(contains("--aws-user-name"))
                    .and(contains("--aws-region"))
                    .and(contains("--aws-action"))
                    .and(contains("--rules-path"))
                    .and(contains("--no-builtins"))
                    .and(contains("--format")),
            );
    }

    #[test]
    fn revoke_requires_rule_flag() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["revoke", "test-secret", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("--rule"));
    }

    #[test]
    fn revoke_requires_secret() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["revoke", "--rule", "slack", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("No secret provided"));
    }

    #[test]
    fn revoke_rejects_empty_secret() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["revoke", "--rule", "slack", "", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("Secret cannot be empty"));
    }

    #[test]
    fn revoke_rejects_unknown_rule() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["revoke", "--rule", "nonexistent.rule.xyz", "test-secret", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("No rule found matching"));
    }

    #[test]
    fn revoke_accepts_rule_prefix() {
        let url = local_revocation_url();
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["revoke", "--rule", "slack", "xoxb-fake-token-12345", "--no-update-check"])
            .args([
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--var",
                &format!("REVOCATION_URL={url}"),
                "--allow-internal-ips",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1))
            .stdout(contains("Slack").or(contains("slack")));
    }

    #[test]
    fn revoke_json_output() {
        let url = local_revocation_url();
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--var",
                &format!("REVOCATION_URL={url}"),
                "--allow-internal-ips",
                "--format",
                "json",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1))
            .stdout(
                contains("rule_id")
                    .and(contains("rule_name"))
                    .and(contains("revoked"))
                    .and(contains("message")),
            );
    }

    #[test]
    fn revoke_toon_output() {
        let url = local_revocation_url();
        let assert = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack.custom",
                "xoxb-fake-token",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--var",
                &format!("REVOCATION_URL={url}"),
                "--allow-internal-ips",
                "--format",
                "toon",
                "--no-update-check",
            ])
            .assert();

        let output = assert.get_output();
        assert!(output.status.code().is_some_and(|code| code == 0 || code == 1));
        let toon = String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8");
        let decoded: Value = toon_format::decode_default(&toon).expect("toon should decode");
        assert!(decoded.get("rule_id").is_some());
        assert!(decoded.get("rule_name").is_some());
        assert!(decoded.get("message").is_some());
    }

    #[test]
    fn revoke_text_output() {
        let url = local_revocation_url();
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--var",
                &format!("REVOCATION_URL={url}"),
                "--allow-internal-ips",
                "--format",
                "text",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1))
            .stdout(contains("Rule:").and(contains("Result:")));
    }

    #[test]
    fn revoke_with_timeout() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--timeout",
                "5",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_rejects_invalid_timeout() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--timeout",
                "100",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("100").or(contains("invalid")).or(contains("range")));
    }

    #[test]
    fn revoke_with_retries() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--retries",
                "3",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_rejects_invalid_retries() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--retries",
                "10",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("10").or(contains("invalid")).or(contains("range")));
    }

    #[test]
    fn revoke_rejects_aws_options_for_non_aws_rules() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack.custom",
                "--aws-action",
                "delete",
                "xoxb-fake-token",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("AWS-specific revocation options"));
    }

    #[test]
    fn revoke_rejects_temporary_aws_credentials_without_network() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "aws.custom",
                "--var",
                "AKID=ASIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stdout(contains("UNSUPPORTED").and(contains("status=unsupported")));
    }

    #[test]
    fn revoke_reports_temporary_aws_status_in_json() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "aws.custom",
                "--var",
                "AKID=ASIAIOSFODNN7EXAMPLE",
                "--format",
                "json",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stdout(contains(r#""revocation_status": "unsupported""#));
    }

    #[test]
    fn revoke_reports_temporary_aws_status_in_toon() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "aws.custom",
                "--var",
                "AKID=ASIAIOSFODNN7EXAMPLE",
                "--format",
                "toon",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stdout(contains("revocation_status: unsupported"));
    }

    #[test]
    fn revoke_requires_exact_rule_when_multiple_aws_rules_match() {
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("aws.yml"),
            r#"
rules:
  - name: AWS One
    id: aws.one
    pattern: '(AKIA[0-9A-Z]{16})'
    revocation:
      type: AWS
  - name: AWS Two
    id: aws.two
    pattern: '(AKIA[0-9A-Z]{16})'
    revocation:
      type: AWS
"#,
        )
        .unwrap();

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "aws",
                "--var",
                "AKID=AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--rules-path",
            ])
            .arg(tmp.path())
            .args(["--no-builtins", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("matches multiple rules including an AWS revocation rule"));
    }

    #[test]
    fn revoke_requires_exact_rule_when_aws_and_http_rules_match() {
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("mixed.yml"),
            r#"
rules:
  - name: AWS Rule
    id: mixed.aws
    pattern: '(AKIA[0-9A-Z]{16})'
    revocation:
      type: AWS
  - name: HTTP Rule
    id: mixed.http
    pattern: '(secret-[0-9]+)'
    revocation:
      type: Http
      content:
        request:
          method: POST
          url: https://example.invalid/revoke
          response_matcher:
            - type: StatusMatch
              status: [200]
"#,
        )
        .unwrap();

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "mixed",
                "--var",
                "AKID=AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--rules-path",
            ])
            .arg(tmp.path())
            .args(["--no-builtins", "--no-update-check"])
            .assert()
            .failure()
            .stderr(contains("matches multiple rules including an AWS revocation rule"));
    }

    #[test]
    fn revoke_with_var_flag() {
        // AWS revocation requires AKID variable
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "aws",
                "--var",
                "AKID=AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_with_arg_flag() {
        // AWS revocation with --arg (auto-assigns to AKID)
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "aws",
                "--arg",
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_rejects_invalid_var_format() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "aws",
                "--var",
                "INVALID_FORMAT_NO_EQUALS",
                "fake-secret",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("Invalid variable format").or(contains("NAME=VALUE")));
    }

    #[test]
    fn revoke_rule_without_revocation() {
        // Create a temporary rule without revocation
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("no_revocation.yml"),
            r#"
rules:
  - name: No Revocation Rule
    id: test.no.revocation
    pattern: "test_pattern_[a-z0-9]{4}"
"#,
        )
        .unwrap();

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "test.no.revocation",
                "test_pattern_abcd",
                "--rules-path",
                tmp.path().to_str().unwrap(),
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("No rules with revocation found"));
    }

    #[test]
    fn revoke_gcp_with_service_account_json() {
        // GCP revocation expects service account JSON
        let fake_sa_json =
            r#"{"type":"service_account","project_id":"test","private_key_id":"key123"}"#;
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "gcp",
                fake_sa_json,
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_github_token() {
        // GitHub has revocation support
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "github",
                "ghp_fake1234567890abcdefghijklmnopqrstuvw",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_gitlab_token() {
        // GitLab has revocation support
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "gitlab",
                "glpat-fake1234567890abcdefgh",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_missing_required_variable() {
        // AWS revocation requires AKID - should fail if not provided
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "aws",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("AKID").or(contains("variable")));
    }

    #[test]
    fn revoke_format_invalid_value() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--format",
                "xml",
                "--no-update-check",
            ])
            .assert()
            .failure()
            .stderr(contains("xml").or(contains("invalid")));
    }
}

// =============================================================================
// Shared/Cross-Command Tests
// =============================================================================

mod shared {
    use super::*;

    #[test]
    fn validate_and_revoke_exist_as_subcommands() {
        // Verify both commands show up in main help
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .arg("--help")
            .assert()
            .success()
            .stdout(contains("validate").and(contains("revoke")));
    }

    #[test]
    fn validate_with_custom_rules_path() {
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("custom.yml"),
            r#"
rules:
  - name: Custom Validate Rule
    id: custom.validate.test
    pattern: "customval_[a-z0-9]{4}"
    validation:
      type: Http
      content:
        request:
          method: GET
          url: "https://httpbin.org/status/200"
          response_matcher:
            - status:
                - 200
              type: StatusMatch
"#,
        )
        .unwrap();

        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "custom.validate.test",
                "customval_abcd",
                "--rules-path",
                tmp.path().to_str().unwrap(),
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1))
            .stdout(contains("Custom Validate Rule"));
    }

    #[test]
    fn multiple_rules_path_flags() {
        let tmp1 = TempDir::new().unwrap();
        let tmp2 = TempDir::new().unwrap();

        fs::write(
            tmp1.path().join("rule1.yml"),
            r#"
rules:
  - name: Rule One
    id: multi.path.one
    pattern: "ruleone_[a-z]{4}"
    validation:
      type: Http
      content:
        request:
          method: GET
          url: "https://httpbin.org/status/200"
          response_matcher:
            - status:
                - 200
              type: StatusMatch
"#,
        )
        .unwrap();

        fs::write(
            tmp2.path().join("rule2.yml"),
            r#"
rules:
  - name: Rule Two
    id: multi.path.two
    pattern: "ruletwo_[a-z]{4}"
    validation:
      type: Http
      content:
        request:
          method: GET
          url: "https://httpbin.org/status/200"
          response_matcher:
            - status:
                - 200
              type: StatusMatch
"#,
        )
        .unwrap();

        // Should be able to find rules from both paths
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "validate",
                "--rule",
                "multi.path.one",
                "ruleone_abcd",
                "--rules-path",
                tmp1.path().to_str().unwrap(),
                "--rules-path",
                tmp2.path().to_str().unwrap(),
                "--no-builtins",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1))
            .stdout(contains("Rule One"));
    }

    #[test]
    fn validate_with_verbose_flag() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "--verbose",
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_with_verbose_flag() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "--verbose",
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_verbose_logs_omit_sensitive_response_body() {
        const SENSITIVE_MARKER: &str = "SENSITIVE-CLI-REVOKE-RESPONSE-TOKEN-998877";
        let url = local_revocation_url_with_body(
            r#"{"revoked":true,"rotated_token":"SENSITIVE-CLI-REVOKE-RESPONSE-TOKEN-998877"}"#,
        );
        let output = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "-v",
                "revoke",
                "--rule",
                "slack",
                "xoxb-fake-token",
                "--rules-path",
                LEGACY_REVOCATION_RULES,
                "--no-builtins",
                "--var",
                &format!("REVOCATION_URL={url}"),
                "--allow-internal-ips",
                "--format",
                "json",
                "--no-update-check",
            ])
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "expected revocation success, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(
                "Revocation response: status=200 OK, content_type=application/json, body_len="
            ),
            "expected metadata-only revocation debug log in stderr, got:\n{stderr}"
        );
        assert!(
            !stderr.contains(SENSITIVE_MARKER),
            "verbose stderr must never include raw revocation response bodies:\n{stderr}"
        );
        let stdout: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(stdout["revoked"], Value::Bool(true));
        assert!(
            stdout["message"].as_str().is_some_and(|msg| msg.contains(SENSITIVE_MARKER)),
            "explicit command result should still retain the documented response message"
        );
    }

    #[test]
    fn validate_with_quiet_flag() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "--quiet",
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn revoke_with_quiet_flag() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["--quiet", "revoke", "--rule", "slack", "xoxb-fake-token", "--no-update-check"])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }

    #[test]
    fn validate_with_tls_lax_flag() {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "--tls-mode",
                "lax",
                "validate",
                "--rule",
                "github-pat",
                "fake-api-key",
                "--no-update-check",
            ])
            .assert()
            .code(predicates::function::function(|code: &i32| *code == 0 || *code == 1));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_prefix_preserves_completed_results_and_continues_after_http_failure() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    let server = MockServer::start().await;
    for (endpoint, status) in [("first", 200), ("failed", 503), ("last", 200)] {
        Mock::given(method("POST"))
            .and(path(format!("/{endpoint}")))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
    }
    let definitions: Vec<_> = ["first", "failed", "last"].into_iter().enumerate().map(|(index, endpoint)| {
        serde_json::json!({"id": format!("acme.{index}"), "name": endpoint, "pattern": "(fixture)",
            "revocation": {"type": "Http", "content": {"request": {"method": "POST",
                "url": format!("{}/{endpoint}", server.uri()),
                "response_matcher": [{"type": "StatusMatch", "status": [200]}]}}}})
    }).collect();
    let directory = TempDir::new().unwrap();
    let file = directory.path().join("rules.yml");
    fs::write(&file, serde_json::to_vec(&serde_json::json!({"rules": definitions})).unwrap())
        .unwrap();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args(["revoke", "--rule", "acme", "fixture", "--rules-path"])
            .arg(file)
            .args(["--no-builtins", "--no-update-check", "--format", "json", "--retries", "2"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    })
    .await
    .unwrap();
    let results: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(results.as_array().unwrap().len(), 3);
    assert_eq!(results[0]["revocation_status"], "succeeded");
    assert_eq!(results[1]["revocation_status"], "unknown");
    assert_eq!(results[2]["revocation_status"], "succeeded");
}

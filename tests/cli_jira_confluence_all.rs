use clap::Parser;

use kingfisher::cli::{
    commands::scan::{ScanOperation, UNLIMITED_RESULTS},
    global::{Command, CommandLineArgs},
};

fn scan_args_from(argv: &[&str]) -> anyhow::Result<kingfisher::cli::commands::scan::ScanArgs> {
    let args = CommandLineArgs::try_parse_from(argv)?;

    let command = match args.command {
        Command::Scan(scan_args) => scan_args,
        other => panic!("unexpected command parsed: {:?}", other),
    };

    match command.into_operation()? {
        ScanOperation::Scan(scan_args) => Ok(scan_args),
        op => panic!("expected scan operation, got {:?}", op),
    }
}

#[test]
fn jira_all_lifts_the_result_limit() -> anyhow::Result<()> {
    let scan_args = scan_args_from(&[
        "kingfisher",
        "scan",
        "jira",
        "--url",
        "https://example.atlassian.net",
        "--jql",
        "project = TEST",
        "--all",
        "--no-update-check",
    ])?;

    assert_eq!(scan_args.input_specifier_args.max_results, UNLIMITED_RESULTS);

    Ok(())
}

#[test]
fn confluence_all_lifts_the_result_limit() -> anyhow::Result<()> {
    let scan_args = scan_args_from(&[
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        "https://example.atlassian.net/wiki",
        "--cql",
        "label = secret",
        "--all",
        "--no-update-check",
    ])?;

    assert_eq!(scan_args.input_specifier_args.max_results, UNLIMITED_RESULTS);

    Ok(())
}

#[test]
fn jira_defaults_to_a_bounded_result_limit() -> anyhow::Result<()> {
    let scan_args = scan_args_from(&[
        "kingfisher",
        "scan",
        "jira",
        "--url",
        "https://example.atlassian.net",
        "--jql",
        "project = TEST",
        "--no-update-check",
    ])?;

    assert_eq!(scan_args.input_specifier_args.max_results, 100);

    Ok(())
}

#[test]
fn jira_attachments_are_off_unless_requested() -> anyhow::Result<()> {
    let argv = |extra: &[&'static str]| {
        let mut argv = vec![
            "kingfisher",
            "scan",
            "jira",
            "--url",
            "https://example.atlassian.net",
            "--jql",
            "project = TEST",
            "--no-update-check",
        ];
        argv.extend_from_slice(extra);
        argv
    };

    assert!(!scan_args_from(&argv(&[]))?.input_specifier_args.jira_include_attachments);
    assert!(
        scan_args_from(&argv(&["--include-attachments"]))?
            .input_specifier_args
            .jira_include_attachments
    );

    Ok(())
}

#[test]
fn jira_project_properties_are_off_unless_requested() -> anyhow::Result<()> {
    let argv = |extra: &[&'static str]| {
        let mut argv = vec![
            "kingfisher",
            "scan",
            "jira",
            "--url",
            "https://example.atlassian.net",
            "--jql",
            "project = TEST",
            "--no-update-check",
        ];
        argv.extend_from_slice(extra);
        argv
    };

    assert!(!scan_args_from(&argv(&[]))?.input_specifier_args.jira_include_project_properties);
    assert!(
        scan_args_from(&argv(&["--include-project-properties"]))?
            .input_specifier_args
            .jira_include_project_properties
    );

    Ok(())
}

#[test]
fn jira_walk_project_replaces_the_jql_and_honours_skip_project() -> anyhow::Result<()> {
    let args = scan_args_from(&[
        "kingfisher",
        "scan",
        "jira",
        "--url",
        "https://example.atlassian.net",
        "--walk-project",
        "OLD",
        "--walk-project",
        "Skipped",
        "--skip-project",
        "skipped",
        "--max-issue-number",
        "250",
        "--no-update-check",
    ])?;
    let input = args.input_specifier_args;

    assert_eq!(input.jql, None);
    assert_eq!(input.jira_walk_projects, ["OLD"]);
    assert_eq!(input.jira_max_issue_number, Some(250));

    Ok(())
}

#[test]
fn jira_needs_a_jql_or_a_project_to_walk() {
    let without = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "jira",
        "--url",
        "https://example.atlassian.net",
        "--no-update-check",
    ]);
    assert!(without.is_err());

    let number_alone = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "jira",
        "--url",
        "https://example.atlassian.net",
        "--jql",
        "project = TEST",
        "--max-issue-number",
        "5",
        "--no-update-check",
    ]);
    assert!(number_alone.is_err());
}

#[test]
fn flat_jira_walk_project_works_without_jql() -> anyhow::Result<()> {
    let args = scan_args_from(&[
        "kingfisher",
        "scan",
        "--jira-url",
        "https://example.atlassian.net",
        "--jira-walk-project",
        "OLD",
        "--jira-max-issue-number",
        "50",
        "--no-update-check",
    ])?;
    let input = args.input_specifier_args;

    assert_eq!(input.jql, None);
    assert_eq!(input.jira_walk_projects, ["OLD"]);
    assert_eq!(input.jira_max_issue_number, Some(50));

    let preview = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "--jira-url",
        "https://example.atlassian.net",
        "--jira-walk-project",
        "OLD",
        "--preview",
        "--no-update-check",
    ])?;
    let Command::Scan(command) = preview.command else { panic!("expected scan") };
    assert!(command.preview);
    let ScanOperation::Scan(preview_args) = command.into_operation()? else {
        panic!("expected scan operation");
    };
    assert_eq!(preview_args.input_specifier_args.jql, None);
    assert_eq!(preview_args.input_specifier_args.jira_walk_projects, ["OLD"]);

    let both = scan_args_from(&[
        "kingfisher",
        "scan",
        "--jira-url",
        "https://example.atlassian.net",
        "--jql",
        "project = TEST",
        "--jira-walk-project",
        "OLD",
        "--no-update-check",
    ])?;
    assert_eq!(both.input_specifier_args.jql.as_deref(), Some("project = TEST"));
    assert_eq!(both.input_specifier_args.jira_walk_projects, ["OLD"]);

    Ok(())
}

#[test]
fn flat_jira_url_requires_jql_or_walk_project() {
    let url_alone = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "--jira-url",
        "https://example.atlassian.net",
        "--no-update-check",
    ])
    .expect_err("--jira-url needs --jql or --jira-walk-project");
    assert_eq!(url_alone.kind(), clap::error::ErrorKind::MissingRequiredArgument);

    let walk_alone = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "--jira-walk-project",
        "OLD",
        "--no-update-check",
    ])
    .expect_err("--jira-walk-project needs --jira-url");
    assert_eq!(walk_alone.kind(), clap::error::ErrorKind::MissingRequiredArgument);
}

#[test]
fn jira_walk_projects_that_are_all_skipped_are_an_error() {
    let args = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "jira",
        "--url",
        "https://example.atlassian.net",
        "--walk-project",
        "OLD",
        "--skip-project",
        "old",
        "--no-update-check",
    ])
    .unwrap();
    let Command::Scan(command) = args.command else { panic!("expected scan") };

    let error = command.into_operation().unwrap_err();

    assert!(error.to_string().contains("--skip-project"));
}

#[test]
fn jira_all_conflicts_with_an_explicit_max_results() {
    // The default value of `--max-results` must not trigger the conflict, but
    // passing both explicitly is contradictory and should be rejected.
    let err = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "jira",
        "--url",
        "https://example.atlassian.net",
        "--jql",
        "project = TEST",
        "--all",
        "--max-results",
        "5",
        "--no-update-check",
    ])
    .expect_err("--all and --max-results must conflict");

    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn confluence_all_conflicts_with_an_explicit_max_results() {
    let err = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        "https://example.atlassian.net/wiki",
        "--cql",
        "label = secret",
        "--all",
        "--max-results",
        "5",
        "--no-update-check",
    ])
    .expect_err("--all and --max-results must conflict");

    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
}

const CONFLUENCE_URL: &str = "https://example.atlassian.net/wiki";

#[test]
fn confluence_extras_are_off_by_default() -> anyhow::Result<()> {
    let scan_args = scan_args_from(&[
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        CONFLUENCE_URL,
        "--cql",
        "label = secret",
        "--no-update-check",
    ])?;

    let options = scan_args.input_specifier_args.confluence_options;
    assert!(!options.include_versions);
    assert!(!options.include_attachments);
    assert!(!options.include_databases);
    assert!(options.statuses.is_empty());
    assert!(options.spaces.is_empty());

    Ok(())
}

#[test]
fn confluence_include_attachments_enables_the_download() -> anyhow::Result<()> {
    let scan_args = scan_args_from(&[
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        CONFLUENCE_URL,
        "--cql",
        "type = attachment",
        "--include-attachments",
        "--no-update-check",
    ])?;

    assert!(scan_args.input_specifier_args.confluence_options.include_attachments);

    Ok(())
}

#[test]
fn confluence_include_databases_enables_the_export() -> anyhow::Result<()> {
    let scan_args = scan_args_from(&[
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        CONFLUENCE_URL,
        "--cql",
        "type = database",
        "--include-databases",
        "--no-update-check",
    ])?;

    assert!(scan_args.input_specifier_args.confluence_options.include_databases);

    Ok(())
}

#[test]
fn confluence_status_can_replace_the_cql_query() -> anyhow::Result<()> {
    use kingfisher::confluence::ConfluenceContentStatus::{Archived, Trashed};

    let scan_args = scan_args_from(&[
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        CONFLUENCE_URL,
        "--status",
        "archived",
        "--status",
        "trashed",
        "--space",
        "ABC",
        "--include-versions",
        "--no-update-check",
    ])?;

    assert_eq!(scan_args.input_specifier_args.cql, None);
    let options = scan_args.input_specifier_args.confluence_options;
    assert_eq!(options.statuses, [Archived, Trashed]);
    assert_eq!(options.spaces, ["ABC"]);
    assert!(options.include_versions);

    Ok(())
}

#[test]
fn confluence_needs_a_cql_query_or_a_status() {
    let err = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        CONFLUENCE_URL,
        "--no-update-check",
    ])
    .expect_err("a selection is required");

    assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
}

#[test]
fn confluence_space_requires_a_status() {
    let err = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        CONFLUENCE_URL,
        "--cql",
        "label = secret",
        "--space",
        "ABC",
        "--no-update-check",
    ])
    .expect_err("--space only applies to --status");

    assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
}

#[test]
fn confluence_status_rejects_unknown_states() {
    let err = CommandLineArgs::try_parse_from([
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        CONFLUENCE_URL,
        "--status",
        "deleted",
        "--no-update-check",
    ])
    .expect_err("only current, archived, trashed and draft are states");

    assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
}

#[test]
fn confluence_status_current_lists_pages_without_a_cql_query() -> anyhow::Result<()> {
    use kingfisher::confluence::ConfluenceContentStatus::Current;

    let scan_args = scan_args_from(&[
        "kingfisher",
        "scan",
        "confluence",
        "--url",
        CONFLUENCE_URL,
        "--status",
        "current",
        "--space",
        "ABC",
        "--include-attachments",
        "--no-update-check",
    ])?;

    assert_eq!(scan_args.input_specifier_args.cql, None);
    let options = scan_args.input_specifier_args.confluence_options;
    assert_eq!(options.statuses, [Current]);
    assert_eq!(options.spaces, ["ABC"]);
    assert!(options.include_attachments);

    Ok(())
}

#[tokio::test]
async fn retained_atlassian_downloads_are_isolated_between_scans() -> anyhow::Result<()> {
    use std::{fs, time::Duration};

    use serde_json::json;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

    let work = tempfile::tempdir()?;
    let clones = work.path().join("retained downloads");
    let rule = work.path().join("demo.yml");
    fs::write(
        &rule,
        r#"
rules:
  - id: demo.secret
    name: Demo secret
    pattern: "demo_secret_[0-9]{4}"
    confidence: low
"#,
    )?;
    let server = MockServer::start().await;
    let scan = |provider: &str, query: [&str; 2], code: i32| -> anyhow::Result<serde_json::Value> {
        let output = assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .current_dir(work.path())
            .env_remove("KF_JIRA_USER")
            .env_remove("KF_JIRA_TOKEN")
            .env_remove("KF_CONFLUENCE_USER")
            .env("KF_CONFLUENCE_TOKEN", "local-test")
            .env("NO_PROXY", "127.0.0.1")
            .args([
                "scan",
                "--no-validate",
                "--no-update-check",
                "--quiet",
                "--jobs=2",
                "--format=json",
                "--confidence=low",
                "--load-builtins=false",
                "--rules-path",
            ])
            .arg(&rule)
            .arg("--git-clone-dir")
            .arg(&clones)
            .args([provider, "--url", &server.uri()])
            .args(query)
            .timeout(Duration::from_secs(30))
            .assert()
            .code(code);
        Ok(serde_json::from_slice(&output.get_output().stdout)?)
    };
    for (provider, query, api, results, empty, link, source) in [
        (
            "jira",
            ["--jql", "project = TEST"],
            "/rest/api/latest/search",
            json!({"issues": [{
                "id": "1", "key": "TEST-1", "self": "https://example.invalid/issue/1",
                "fields": {"summary": "demo_secret_1234"}
            }], "total": 1}),
            json!({"issues": [], "total": 0}),
            "/browse/TEST-1",
            "jira_issues/TEST-1/issue.json",
        ),
        (
            "confluence",
            ["--cql", "type = page"],
            "/rest/api/content/search",
            json!({"results": [{
                "id": "42", "title": "demo_secret_1234", "_links": {"webui": "/pages/42"}
            }], "_links": {}}),
            json!({"results": [], "_links": {}}),
            "/pages/42",
            "confluence_pages/0-42.json",
        ),
    ] {
        let legacy = clones.join(source);
        fs::create_dir_all(legacy.parent().unwrap())?;
        fs::write(&legacy, "demo_secret_4567")?;
        Mock::given(path("/rest/api/latest/serverInfo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
        Mock::given(path(api))
            .respond_with(ResponseTemplate::new(200).set_body_json(results))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(path(api))
            .respond_with(ResponseTemplate::new(200).set_body_json(empty))
            .mount(&server)
            .await;

        let report = scan(provider, query, 200)?;
        assert_eq!(report["findings"].as_array().unwrap().len(), 1);
        let finding = &report["findings"][0]["finding"];
        assert_eq!(finding["path"], format!("{}{link}", server.uri()));
        assert_eq!(finding["source_file"], source);
        assert_eq!(scan(provider, query, 0)?["findings"], json!([]));

        // Neither a previous run's artifacts nor existing user data should be modified.
        assert_eq!(fs::read_to_string(&legacy)?, "demo_secret_4567");
        assert!(fs::read_dir(&clones)?.any(|entry| entry.unwrap().path().join(source).is_file()));
        server.reset().await;
    }
    Ok(())
}

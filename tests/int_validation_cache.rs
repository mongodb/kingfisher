use std::{
    fs,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::Result;
use kingfisher::kingfisher_core::url::Url;
use kingfisher::{
    cli::{
        GlobalArgs,
        commands::{
            azure::AzureRepoType,
            bitbucket::{BitbucketAuthArgs, BitbucketRepoType},
            gitea::GiteaRepoType,
            github::{GitCloneMode, GitHistoryMode, GitHubRepoType},
            gitlab::GitLabRepoType,
            inputs::{ContentFilteringArgs, InputSpecifierArgs},
            output::{OutputArgs, ReportOutputFormat},
            rules::{RuleCacheArgs, RuleSpecifierArgs},
            scan::{ConfidenceLevel, ScanArgs},
        },
        global::{Mode, TlsMode},
    },
    findings_store::FindingsStore,
    rule_loader::RuleLoader,
    rules_database::RulesDatabase,
    scanner::run_async_scan,
    update::UpdateStatus,
};
use tempfile::TempDir;
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{method, path},
};

#[tokio::test]
async fn test_validation_cache_and_depvars() -> Result<()> {
    check_validation_cache_and_depvars(false, false, false).await?;
    check_validation_cache_and_depvars(true, false, false).await?;
    check_validation_cache_and_depvars(true, true, false).await?;
    check_validation_cache_and_depvars(false, false, true).await
}

async fn check_validation_cache_and_depvars(
    different_dependencies: bool,
    named_context: bool,
    spill_across_chunks: bool,
) -> Result<()> {
    /* --------------------------------------------------------- *
     * 1. Spin-up Wiremock and count incoming validation calls  *
     * --------------------------------------------------------- */
    let server = MockServer::start().await;
    let hit_counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&hit_counter);

    Mock::given(method("GET"))
        .and(path("/validate"))
        .respond_with(move |req: &Request| {
            counter_clone.fetch_add(1, Ordering::SeqCst);
            let rejected = req.url.query_pairs().any(|(_, value)| value == "component_rejected");
            ResponseTemplate::new(200).set_body_string(if rejected {
                "{\"error_code\":\"403003\"}"
            } else {
                "ok"
            })
        })
        .mount(&server)
        .await;

    /* --------------------------------------------------------- *
     * 2. Synthetic rules exercising depends_on_rule + HTTP val *
     * --------------------------------------------------------- */
    let helper_pattern =
        if different_dependencies { "(component_[a-z]+)" } else { "(demokey_[a-z0-9]{8})" };
    let validation_variable =
        if different_dependencies { "{{ COMPONENT }}" } else { "{{ TOKEN }}" };
    let dependencies = if named_context {
        ""
    } else {
        "        depends_on_rule:\n          - rule_id: demo.key.1\n            variable: COMPONENT\n"
    };
    let primary_pattern = if named_context {
        r"(demokey_[a-z0-9]{8})\s+(?P<COMPONENT>component_[a-z]+)"
    } else {
        r"(demokey_[a-z0-9]{8})"
    };
    let rules_yaml = format!(
        r#"
    rules:
      - name: Demo API Key
        id: demo.key.1
        pattern: '{helper_pattern}'
        confidence: low
        min_entropy: 0.0
    
      - name: Demo API Key Validation
        id: demo.key.validation.1
{dependencies}        pattern: '{primary_pattern}'
        confidence: low
        validation:
          type: Http
          content:
            request:
              method: GET
              url: '{base}/validate?token={validation_variable}'
              response_matcher:
                  - report_response: true
                  - type: WordMatch
                    words:
                      - '"error_code":"403003"'
                    negative: true
    "#,
        base = server.uri()
    );

    /* --------------------------------------------------------- *
     * 3. Temp workspace:  rules file + input with 2 duplicates *
     * --------------------------------------------------------- */
    let work_dir = TempDir::new()?;
    let rules_file = work_dir.path().join("demo.yml");
    fs::write(&rules_file, rules_yaml)?;

    let secret_file = work_dir.path().join("secrets.txt");
    let mut input_files = vec![secret_file.clone()];
    if different_dependencies {
        fs::write(&secret_file, "demokey_abcdefgh\ncomponent_accepted")?;
        let other_file = work_dir.path().join("other.txt");
        fs::write(&other_file, "demokey_abcdefgh\ncomponent_rejected")?;
        input_files.push(other_file);
    } else {
        fs::write(&secret_file, "demokey_abcdefgh\ndemokey_abcdefgh")?;
    }

    if spill_across_chunks {
        // num_jobs=2 uses validation chunks of 200 blobs. Cross the boundary
        // with duplicates and dependency helpers in every blob.
        for index in 1..205 {
            let file = work_dir.path().join(format!("chunk-{index}.txt"));
            fs::write(&file, format!("# fixture {index}\ndemokey_abcdefgh\ndemokey_abcdefgh"))?;
            input_files.push(file);
        }
    }

    /* --------------------------------------------------------- *
     * 4. Build Scan / Global args (no_dedup=true to keep dups) *
     * --------------------------------------------------------- */
    let scan_args = ScanArgs {
        num_jobs: 2,
        rules: RuleSpecifierArgs {
            rules_path: vec![work_dir.path().to_path_buf()],
            rule: vec!["all".into()],
            exclude_rule: Vec::new(),
            load_builtins: false,
        },
        rule_cache: RuleCacheArgs::default(),
        input_specifier_args: InputSpecifierArgs {
            path_inputs: input_files,
            git_url: Vec::new(),
            git_clone_dir: None,
            keep_clones: false,
            repo_clone_limit: None,
            include_contributors: false,
            github_user: Vec::new(),
            github_include_gists: false,
            github_organization: Vec::new(),
            github_exclude: Vec::new(),
            all_github_organizations: false,
            github_api_url: Url::parse("https://api.github.com/").unwrap(),
            github_repo_type: GitHubRepoType::Source,
            github_event_user: Vec::new(),
            github_event_lookback_hours: 24,

            gitlab_user: Vec::new(),
            gitlab_include_snippets: false,
            gitlab_group: Vec::new(),
            gitlab_exclude: Vec::new(),
            all_gitlab_groups: false,
            gitlab_api_url: Url::parse("https://gitlab.com/").unwrap(),
            gitlab_repo_type: GitLabRepoType::Owner,
            gitlab_include_subgroups: false,

            huggingface_user: Vec::new(),
            huggingface_organization: Vec::new(),
            huggingface_model: Vec::new(),
            huggingface_dataset: Vec::new(),
            huggingface_space: Vec::new(),
            huggingface_bucket: Vec::new(),
            huggingface_exclude: Vec::new(),

            gitea_user: Vec::new(),
            gitea_organization: Vec::new(),
            gitea_exclude: Vec::new(),
            all_gitea_organizations: false,
            gitea_api_url: Url::parse("https://gitea.com/api/v1/").unwrap(),
            gitea_repo_type: GiteaRepoType::Source,

            bitbucket_user: Vec::new(),
            bitbucket_include_snippets: false,
            bitbucket_workspace: Vec::new(),
            bitbucket_project: Vec::new(),
            bitbucket_exclude: Vec::new(),
            all_bitbucket_workspaces: false,
            bitbucket_api_url: Url::parse("https://api.bitbucket.org/2.0/").unwrap(),
            bitbucket_repo_type: BitbucketRepoType::Source,
            bitbucket_auth: BitbucketAuthArgs::default(),

            azure_organization: Vec::new(),
            azure_project: Vec::new(),
            azure_exclude: Vec::new(),
            all_azure_projects: false,
            azure_base_url: Url::parse("https://dev.azure.com/").unwrap(),
            azure_repo_type: AzureRepoType::Source,

            jira_url: None,
            jql: None,
            jira_include_comments: false,
            jira_include_changelog: false,
            jira_include_attachments: false,
            jira_include_project_properties: false,
            jira_walk_projects: Vec::new(),
            jira_max_issue_number: None,
            confluence_url: None,
            cql: None,
            confluence_options: Default::default(),
            max_results: 100,
            slack_query: None,
            slack_api_url: Url::parse("https://slack.com/api/").unwrap(),
            teams_query: None,
            teams_api_url: Url::parse("https://graph.microsoft.com/").unwrap(),
            postman_workspaces: Vec::new(),
            postman_collections: Vec::new(),
            postman_environments: Vec::new(),
            postman_all: false,
            postman_include_mocks_monitors: false,
            postman_api_url: Url::parse("https://api.getpostman.com/").unwrap(),
            // s3
            s3_bucket: None,
            s3_prefix: None,
            object_cache_dir: None,
            role_arn: None,
            aws_local_profile: None,
            gcs_bucket: None,
            gcs_prefix: None,
            gcs_service_account: None,
            azure_blob: None,
            // Docker image scanning
            docker_image: Vec::new(),
            docker_archive: Vec::new(),
            // git clone / history options
            git_clone: GitCloneMode::Bare,
            git_history: GitHistoryMode::Full,
            commit_metadata: true,
            repo_artifacts: false,
            scan_nested_repos: true,
            since_commit: None,
            since_hours: None,
            history_time_range: None,
            branch: None,
            branch_root: false,
            branch_root_commit: None,
            staged: false,
        },
        content_filtering_args: ContentFilteringArgs {
            path_selection: Default::default(),
            no_limits: false,
            max_file_size_mb: 25.0,
            extraction_depth: 2,
            no_binary: true,
            no_extract_archives: false,
            exclude: Vec::new(), // Exclude patterns
            exclude_vendor: false,
            exclude_tests: false,
            modified_after: None,
        },
        confidence: ConfidenceLevel::Low,
        disk_offload: spill_across_chunks,
        no_validate: false,
        no_timeouts: false,
        access_map: false,
        blast_radius_options: Default::default(),
        rule_stats: false,
        only_valid: false,
        validation_filter: None,
        include_hidden_findings: false,
        min_entropy: Some(0.0),
        redact: false,
        git_repo_timeout: 1800, // 30 minutes
        audit_log: None,
        output_args: OutputArgs { output: None, format: ReportOutputFormat::Pretty },
        no_dedup: true, // keep duplicates so the cache is stressed
        view_report: false,
        baseline_file: None,
        manage_baseline: false,
        skip_regex: Vec::new(),
        skip_word: Vec::new(),
        skip_aws_account: Vec::new(),
        skip_aws_account_file: None,
        no_base64: false,
        turbo: false,
        extra_ignore_comments: Vec::new(),
        no_inline_ignore: false,
        no_ignore_if_contains: false,
        no_safe_list: false,
        ignore_expired_certs: false,
        view_report_port: 7890,
        view_report_address: "127.0.0.1".to_string(),
        validation_retries: 1,
        validation_rps: None,
        validation_rps_rule: Vec::new(),
        validation_timeout: 10,
        full_validation_response: false,
        max_validation_response_length: 2048,
        alert_webhook: Vec::new(),
        alert_format: None,
        alert_on: kingfisher::alerts::AlertOn::Findings,
        alert_min_confidence: ConfidenceLevel::Medium,
        alert_include_secret: false,
        alert_report_url: None,
        alert_detail: kingfisher::alerts::AlertDetail::Auto,
        alert_finding_filter: kingfisher::alerts::AlertFindingFilter::All,
        alert_prevent_empty: false,
        alert_dry_run: false,
        config_webhook_overrides: Vec::new(),
    };

    /* --------------------------------------------------------- *
     * 5. Load rules, run scan                                  *
     * --------------------------------------------------------- */
    // ---------------------------------------------------------
    // 5. Load rules, record them, run scan
    // ---------------------------------------------------------
    let loaded = RuleLoader::from_rule_specifiers(&scan_args.rules).load(&scan_args)?;
    let resolved = loaded.resolve_enabled_rules()?;
    let rules_db = Arc::new(RulesDatabase::from_rules(resolved.into_iter().cloned().collect())?);

    let datastore = Arc::new(Mutex::new(FindingsStore::new(work_dir.path().to_path_buf())));

    {
        let mut ds = datastore.lock().unwrap();
        ds.record_rules(rules_db.rules());
    }

    let global_args = GlobalArgs {
        verbose: 0,
        quiet: true,
        color: Mode::Auto,
        progress: Mode::Never,
        no_update_check: false,
        self_update: false,
        ignore_certs: false,
        user_agent_suffix: None,
        tls_mode: TlsMode::Strict,
        allow_internal_ips: true,
        http_fallbacks: false,
        endpoint: Vec::new(),
        endpoint_config: None,
        config: None,
        ..Default::default()
    };
    let update_status = UpdateStatus::default();

    run_async_scan(
        &global_args,
        &scan_args,
        Arc::clone(&datastore),
        &rules_db,
        &update_status,
        false,
    )?;

    /* --------------------------------------------------------- *
     * 6. Assertions                                             *
     * --------------------------------------------------------- */
    // Repeated credentials share a request only when their dependencies also match.
    assert_eq!(
        hit_counter.load(Ordering::SeqCst),
        if different_dependencies { 2 } else { 1 },
        "each distinct credential and dependency pair should be validated once"
    );

    let ds = datastore.lock().unwrap();
    for entry in ds.get_matches() {
        if entry.2.rule.syntax().id == "demo.key.validation.1" {
            if different_dependencies {
                let accepted_blob =
                    kingfisher::blob::BlobId::new(b"demokey_abcdefgh\ncomponent_accepted");
                let accepted = entry.2.blob_id == accepted_blob;
                assert_eq!(entry.2.validation_success, accepted);
                assert_eq!(
                    if named_context {
                        entry
                            .2
                            .groups
                            .captures
                            .iter()
                            .find(|capture| capture.name == Some("COMPONENT"))
                            .map(|capture| capture.raw_value())
                    } else {
                        entry.2.dependent_captures.get("COMPONENT").map(String::as_str)
                    },
                    Some(if accepted { "component_accepted" } else { "component_rejected" }),
                );
                continue;
            }
            assert_eq!(
                entry.2.dependent_captures.get("COMPONENT").map(String::as_str),
                Some("demokey_abcdefgh"),
                "every dependent occurrence must retain its selected token"
            );
        }
    }
    let total_matches = ds.get_matches().len();
    assert_eq!(
        total_matches,
        if spill_across_chunks { 4 * 205 } else { 4 },
        "expected 2 matches per rule per blob (dup secrets)"
    ); // 2 for each rule

    Ok(())
}

#[tokio::test]
async fn test_phase1_and_phase2_run_concurrently_with_disjoint_writeback() -> Result<()> {
    let server = MockServer::start().await;
    let simple_received_at = Arc::new(Mutex::new(None::<std::time::Instant>));
    let dep_received_at = Arc::new(Mutex::new(None::<std::time::Instant>));
    let simple_hits = Arc::new(AtomicUsize::new(0));
    let dep_hits = Arc::new(AtomicUsize::new(0));

    {
        let simple_ts = Arc::clone(&simple_received_at);
        let hits = Arc::clone(&simple_hits);
        Mock::given(method("GET"))
            .and(path("/simple"))
            .respond_with(move |_req: &Request| {
                hits.fetch_add(1, Ordering::SeqCst);
                *simple_ts.lock().unwrap() = Some(std::time::Instant::now());
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(400))
                    .set_body_string("simple-ok")
            })
            .mount(&server)
            .await;

        let dep_ts = Arc::clone(&dep_received_at);
        let hits_dep = Arc::clone(&dep_hits);
        Mock::given(method("GET"))
            .and(path("/dep"))
            .respond_with(move |_req: &Request| {
                hits_dep.fetch_add(1, Ordering::SeqCst);
                *dep_ts.lock().unwrap() = Some(std::time::Instant::now());
                ResponseTemplate::new(200).set_body_string("dep-ok")
            })
            .mount(&server)
            .await;
    }

    let rules_yaml = format!(
        r#"
rules:
  - name: Demo Simple Rule
    id: demo.simple.1
    pattern: '(simplekey_[a-z0-9]{{8}})'
    confidence: low
    min_entropy: 0.0
    validation:
      type: Http
      content:
        request:
          method: GET
          url: '{base}/simple?token={{{{ TOKEN }}}}'
          response_matcher:
            - type: StatusMatch
              status: [200]

  - name: Demo Dep Helper
    id: demo.dep.helper
    pattern: '(depcomp_[a-z]+)'
    confidence: low
    min_entropy: 0.0

  - name: Demo Dep Primary
    id: demo.dep.primary
    depends_on_rule:
      - rule_id: demo.dep.helper
        variable: COMPONENT
    pattern: '(depkey_[a-z0-9]{{8}})'
    confidence: low
    min_entropy: 0.0
    validation:
      type: Http
      content:
        request:
          method: GET
          url: '{base}/dep?token={{{{ COMPONENT }}}}'
          response_matcher:
            - type: StatusMatch
              status: [200]
"#,
        base = server.uri()
    );

    let work_dir = TempDir::new()?;
    fs::write(work_dir.path().join("concurrent.yml"), rules_yaml)?;
    let simple_file = work_dir.path().join("simple.txt");
    let dep_file = work_dir.path().join("dep.txt");
    fs::write(&simple_file, "simplekey_12345678\nsimplekey_12345678")?;
    fs::write(&dep_file, "depkey_abcdefgh\ndepcomp_alpha")?;

    let scan_args = ScanArgs {
        num_jobs: 2,
        rules: RuleSpecifierArgs {
            rules_path: vec![work_dir.path().to_path_buf()],
            rule: vec!["all".into()],
            exclude_rule: Vec::new(),
            load_builtins: false,
        },
        rule_cache: RuleCacheArgs::default(),
        input_specifier_args: InputSpecifierArgs {
            path_inputs: vec![simple_file, dep_file],
            git_url: Vec::new(),
            git_clone_dir: None,
            keep_clones: false,
            repo_clone_limit: None,
            include_contributors: false,
            github_user: Vec::new(),
            github_include_gists: false,
            github_organization: Vec::new(),
            github_exclude: Vec::new(),
            all_github_organizations: false,
            github_api_url: Url::parse("https://api.github.com/").unwrap(),
            github_repo_type: GitHubRepoType::Source,
            github_event_user: Vec::new(),
            github_event_lookback_hours: 24,
            gitlab_user: Vec::new(),
            gitlab_include_snippets: false,
            gitlab_group: Vec::new(),
            gitlab_exclude: Vec::new(),
            all_gitlab_groups: false,
            gitlab_api_url: Url::parse("https://gitlab.com/").unwrap(),
            gitlab_repo_type: GitLabRepoType::Owner,
            gitlab_include_subgroups: false,
            huggingface_user: Vec::new(),
            huggingface_organization: Vec::new(),
            huggingface_model: Vec::new(),
            huggingface_dataset: Vec::new(),
            huggingface_space: Vec::new(),
            huggingface_bucket: Vec::new(),
            huggingface_exclude: Vec::new(),
            gitea_user: Vec::new(),
            gitea_organization: Vec::new(),
            gitea_exclude: Vec::new(),
            all_gitea_organizations: false,
            gitea_api_url: Url::parse("https://gitea.com/api/v1/").unwrap(),
            gitea_repo_type: GiteaRepoType::Source,
            bitbucket_user: Vec::new(),
            bitbucket_include_snippets: false,
            bitbucket_workspace: Vec::new(),
            bitbucket_project: Vec::new(),
            bitbucket_exclude: Vec::new(),
            all_bitbucket_workspaces: false,
            bitbucket_api_url: Url::parse("https://api.bitbucket.org/2.0/").unwrap(),
            bitbucket_repo_type: BitbucketRepoType::Source,
            bitbucket_auth: BitbucketAuthArgs::default(),
            azure_organization: Vec::new(),
            azure_project: Vec::new(),
            azure_exclude: Vec::new(),
            all_azure_projects: false,
            azure_base_url: Url::parse("https://dev.azure.com/").unwrap(),
            azure_repo_type: AzureRepoType::Source,
            jira_url: None,
            jql: None,
            jira_include_comments: false,
            jira_include_changelog: false,
            jira_include_attachments: false,
            jira_include_project_properties: false,
            jira_walk_projects: Vec::new(),
            jira_max_issue_number: None,
            confluence_url: None,
            cql: None,
            confluence_options: Default::default(),
            max_results: 100,
            slack_query: None,
            slack_api_url: Url::parse("https://slack.com/api/").unwrap(),
            teams_query: None,
            teams_api_url: Url::parse("https://graph.microsoft.com/").unwrap(),
            postman_workspaces: Vec::new(),
            postman_collections: Vec::new(),
            postman_environments: Vec::new(),
            postman_all: false,
            postman_include_mocks_monitors: false,
            postman_api_url: Url::parse("https://api.getpostman.com/").unwrap(),
            s3_bucket: None,
            s3_prefix: None,
            object_cache_dir: None,
            role_arn: None,
            aws_local_profile: None,
            gcs_bucket: None,
            gcs_prefix: None,
            gcs_service_account: None,
            azure_blob: None,
            docker_image: Vec::new(),
            docker_archive: Vec::new(),
            git_clone: GitCloneMode::Bare,
            git_history: GitHistoryMode::Full,
            commit_metadata: true,
            repo_artifacts: false,
            scan_nested_repos: true,
            since_commit: None,
            since_hours: None,
            history_time_range: None,
            branch: None,
            branch_root: false,
            branch_root_commit: None,
            staged: false,
        },
        content_filtering_args: ContentFilteringArgs {
            path_selection: Default::default(),
            no_limits: false,
            max_file_size_mb: 25.0,
            extraction_depth: 2,
            no_binary: true,
            no_extract_archives: false,
            exclude: Vec::new(),
            exclude_vendor: false,
            exclude_tests: false,
            modified_after: None,
        },
        confidence: ConfidenceLevel::Low,
        disk_offload: false,
        no_validate: false,
        no_timeouts: false,
        access_map: false,
        blast_radius_options: Default::default(),
        rule_stats: false,
        only_valid: false,
        validation_filter: None,
        include_hidden_findings: false,
        min_entropy: Some(0.0),
        redact: false,
        git_repo_timeout: 1800,
        audit_log: None,
        output_args: OutputArgs { output: None, format: ReportOutputFormat::Pretty },
        no_dedup: true,
        view_report: false,
        baseline_file: None,
        manage_baseline: false,
        skip_regex: Vec::new(),
        skip_word: Vec::new(),
        skip_aws_account: Vec::new(),
        skip_aws_account_file: None,
        no_base64: false,
        turbo: false,
        extra_ignore_comments: Vec::new(),
        no_inline_ignore: false,
        no_ignore_if_contains: false,
        no_safe_list: false,
        ignore_expired_certs: false,
        view_report_port: 7890,
        view_report_address: "127.0.0.1".to_string(),
        validation_retries: 0,
        validation_rps: None,
        validation_rps_rule: Vec::new(),
        validation_timeout: 10,
        full_validation_response: false,
        max_validation_response_length: 2048,
        alert_webhook: Vec::new(),
        alert_format: None,
        alert_on: kingfisher::alerts::AlertOn::Findings,
        alert_min_confidence: ConfidenceLevel::Medium,
        alert_include_secret: false,
        alert_report_url: None,
        alert_detail: kingfisher::alerts::AlertDetail::Auto,
        alert_finding_filter: kingfisher::alerts::AlertFindingFilter::All,
        alert_prevent_empty: false,
        alert_dry_run: false,
        config_webhook_overrides: Vec::new(),
    };

    let loaded = RuleLoader::from_rule_specifiers(&scan_args.rules).load(&scan_args)?;
    let resolved = loaded.resolve_enabled_rules()?;
    let rules_db = Arc::new(RulesDatabase::from_rules(resolved.into_iter().cloned().collect())?);
    let datastore = Arc::new(Mutex::new(FindingsStore::new(work_dir.path().to_path_buf())));
    datastore.lock().unwrap().record_rules(rules_db.rules());

    let global_args = GlobalArgs {
        verbose: 0,
        quiet: true,
        color: Mode::Auto,
        progress: Mode::Never,
        no_update_check: true,
        tls_mode: TlsMode::Strict,
        allow_internal_ips: true,
        ..Default::default()
    };

    let started = std::time::Instant::now();
    run_async_scan(
        &global_args,
        &scan_args,
        Arc::clone(&datastore),
        &rules_db,
        &UpdateStatus::default(),
        false,
    )?;
    let elapsed = started.elapsed();

    assert_eq!(
        simple_hits.load(Ordering::SeqCst),
        1,
        "simple duplicates should deduplicate to 1 request"
    );
    assert_eq!(dep_hits.load(Ordering::SeqCst), 1, "dependent rule should issue 1 request");
    let simple_ts = simple_received_at.lock().unwrap().expect("simple request received");
    let dep_ts = dep_received_at.lock().unwrap().expect("dependent request received");
    let skew = dep_ts.saturating_duration_since(simple_ts);
    // If Phase 2 waited for Phase 1's 400ms response, skew would be >= 400ms.
    assert!(
        skew < std::time::Duration::from_millis(350),
        "Phase 2 must run concurrently with Phase 1 (skew={skew:?}, total={elapsed:?})"
    );

    let ds = datastore.lock().unwrap();
    let simple_matches: Vec<_> =
        ds.get_matches().iter().filter(|m| m.2.rule.syntax().id == "demo.simple.1").collect();
    let dep_matches: Vec<_> =
        ds.get_matches().iter().filter(|m| m.2.rule.syntax().id == "demo.dep.primary").collect();
    assert_eq!(simple_matches.len(), 2);
    assert!(simple_matches.iter().all(|m| m.2.validation_success));
    assert_eq!(dep_matches.len(), 1);
    assert!(dep_matches[0].2.validation_success);
    assert_eq!(
        dep_matches[0].2.dependent_captures.get("COMPONENT").map(String::as_str),
        Some("depcomp_alpha")
    );

    Ok(())
}

#[tokio::test]
async fn test_streaming_validation_respects_baseline_and_serial_jobs() -> Result<()> {
    let server = MockServer::start().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    Mock::given(method("GET"))
        .and(path("/streamcheck"))
        .respond_with(move |_req: &Request| {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(50))
                .set_body_string("ok")
        })
        .mount(&server)
        .await;

    let rules_yaml = format!(
        r#"
rules:
  - name: Demo Stream Rule
    id: demo.stream.1
    pattern: '(streamkey_[a-z0-9]{{8}})'
    confidence: low
    min_entropy: 0.0
    validation:
      type: Http
      content:
        request:
          method: GET
          url: '{base}/streamcheck?token={{{{ TOKEN }}}}'
          response_matcher:
            - type: StatusMatch
              status: [200]
"#,
        base = server.uri()
    );

    let work_dir = TempDir::new()?;
    fs::write(work_dir.path().join("stream.yml"), rules_yaml)?;
    let f1 = work_dir.path().join("a.txt");
    let f2 = work_dir.path().join("b.txt");
    fs::write(&f1, "streamkey_aaaa1111\nstreamkey_bbbb2222\n")?;
    fs::write(&f2, "streamkey_aaaa1111\n")?;

    let baseline_file = work_dir.path().join("baseline.yml");

    let build_args =
        |num_jobs: usize, manage_baseline: bool, baseline: Option<std::path::PathBuf>| ScanArgs {
            num_jobs,
            rules: RuleSpecifierArgs {
                rules_path: vec![work_dir.path().to_path_buf()],
                rule: vec!["all".into()],
                exclude_rule: Vec::new(),
                load_builtins: false,
            },
            rule_cache: RuleCacheArgs::default(),
            input_specifier_args: InputSpecifierArgs {
                path_inputs: vec![f1.clone(), f2.clone()],
                git_url: Vec::new(),
                git_clone_dir: None,
                keep_clones: false,
                repo_clone_limit: None,
                include_contributors: false,
                github_user: Vec::new(),
                github_include_gists: false,
                github_organization: Vec::new(),
                github_exclude: Vec::new(),
                all_github_organizations: false,
                github_api_url: Url::parse("https://api.github.com/").unwrap(),
                github_repo_type: GitHubRepoType::Source,
                github_event_user: Vec::new(),
                github_event_lookback_hours: 24,
                gitlab_user: Vec::new(),
                gitlab_include_snippets: false,
                gitlab_group: Vec::new(),
                gitlab_exclude: Vec::new(),
                all_gitlab_groups: false,
                gitlab_api_url: Url::parse("https://gitlab.com/").unwrap(),
                gitlab_repo_type: GitLabRepoType::Owner,
                gitlab_include_subgroups: false,
                huggingface_user: Vec::new(),
                huggingface_organization: Vec::new(),
                huggingface_model: Vec::new(),
                huggingface_dataset: Vec::new(),
                huggingface_space: Vec::new(),
                huggingface_bucket: Vec::new(),
                huggingface_exclude: Vec::new(),
                gitea_user: Vec::new(),
                gitea_organization: Vec::new(),
                gitea_exclude: Vec::new(),
                all_gitea_organizations: false,
                gitea_api_url: Url::parse("https://gitea.com/api/v1/").unwrap(),
                gitea_repo_type: GiteaRepoType::Source,
                bitbucket_user: Vec::new(),
                bitbucket_include_snippets: false,
                bitbucket_workspace: Vec::new(),
                bitbucket_project: Vec::new(),
                bitbucket_exclude: Vec::new(),
                all_bitbucket_workspaces: false,
                bitbucket_api_url: Url::parse("https://api.bitbucket.org/2.0/").unwrap(),
                bitbucket_repo_type: BitbucketRepoType::Source,
                bitbucket_auth: BitbucketAuthArgs::default(),
                azure_organization: Vec::new(),
                azure_project: Vec::new(),
                azure_exclude: Vec::new(),
                all_azure_projects: false,
                azure_base_url: Url::parse("https://dev.azure.com/").unwrap(),
                azure_repo_type: AzureRepoType::Source,
                jira_url: None,
                jql: None,
                jira_include_comments: false,
                jira_include_changelog: false,
                jira_include_attachments: false,
                jira_include_project_properties: false,
                jira_walk_projects: Vec::new(),
                jira_max_issue_number: None,
                confluence_url: None,
                cql: None,
                confluence_options: Default::default(),
                max_results: 100,
                slack_query: None,
                slack_api_url: Url::parse("https://slack.com/api/").unwrap(),
                teams_query: None,
                teams_api_url: Url::parse("https://graph.microsoft.com/").unwrap(),
                postman_workspaces: Vec::new(),
                postman_collections: Vec::new(),
                postman_environments: Vec::new(),
                postman_all: false,
                postman_include_mocks_monitors: false,
                postman_api_url: Url::parse("https://api.getpostman.com/").unwrap(),
                s3_bucket: None,
                s3_prefix: None,
                object_cache_dir: None,
                role_arn: None,
                aws_local_profile: None,
                gcs_bucket: None,
                gcs_prefix: None,
                gcs_service_account: None,
                azure_blob: None,
                docker_image: Vec::new(),
                docker_archive: Vec::new(),
                git_clone: GitCloneMode::Bare,
                git_history: GitHistoryMode::Full,
                commit_metadata: true,
                repo_artifacts: false,
                scan_nested_repos: true,
                since_commit: None,
                since_hours: None,
                history_time_range: None,
                branch: None,
                branch_root: false,
                branch_root_commit: None,
                staged: false,
            },
            content_filtering_args: ContentFilteringArgs {
                path_selection: Default::default(),
                no_limits: false,
                max_file_size_mb: 25.0,
                extraction_depth: 2,
                no_binary: true,
                no_extract_archives: false,
                exclude: Vec::new(),
                exclude_vendor: false,
                exclude_tests: false,
                modified_after: None,
            },
            confidence: ConfidenceLevel::Low,
            disk_offload: false,
            no_validate: false,
            no_timeouts: false,
            access_map: false,
            blast_radius_options: Default::default(),
            rule_stats: false,
            only_valid: false,
            validation_filter: None,
            include_hidden_findings: false,
            min_entropy: Some(0.0),
            redact: false,
            git_repo_timeout: 1800,
            audit_log: None,
            output_args: OutputArgs { output: None, format: ReportOutputFormat::Pretty },
            no_dedup: true,
            view_report: false,
            baseline_file: baseline,
            manage_baseline,
            skip_regex: Vec::new(),
            skip_word: Vec::new(),
            skip_aws_account: Vec::new(),
            skip_aws_account_file: None,
            no_base64: false,
            turbo: false,
            extra_ignore_comments: Vec::new(),
            no_inline_ignore: false,
            no_ignore_if_contains: false,
            no_safe_list: false,
            ignore_expired_certs: false,
            view_report_port: 7890,
            view_report_address: "127.0.0.1".to_string(),
            validation_retries: 0,
            validation_rps: None,
            validation_rps_rule: Vec::new(),
            validation_timeout: 10,
            full_validation_response: false,
            max_validation_response_length: 2048,
            alert_webhook: Vec::new(),
            alert_format: None,
            alert_on: kingfisher::alerts::AlertOn::Findings,
            alert_min_confidence: ConfidenceLevel::Medium,
            alert_include_secret: false,
            alert_report_url: None,
            alert_detail: kingfisher::alerts::AlertDetail::Auto,
            alert_finding_filter: kingfisher::alerts::AlertFindingFilter::All,
            alert_prevent_empty: false,
            alert_dry_run: false,
            config_webhook_overrides: Vec::new(),
        };

    let global_args = GlobalArgs {
        verbose: 0,
        quiet: true,
        color: Mode::Auto,
        progress: Mode::Never,
        no_update_check: true,
        tls_mode: TlsMode::Strict,
        allow_internal_ips: true,
        ..Default::default()
    };

    // 1. --no-validate must never trigger streaming or post-scan validation requests.
    let mut args_no_val = build_args(4, false, None);
    args_no_val.no_validate = true;
    let loaded = RuleLoader::from_rule_specifiers(&args_no_val.rules).load(&args_no_val)?;
    let resolved = loaded.resolve_enabled_rules()?;
    let rules_db = Arc::new(RulesDatabase::from_rules(resolved.into_iter().cloned().collect())?);
    let ds_no_val = Arc::new(Mutex::new(FindingsStore::new(work_dir.path().to_path_buf())));
    ds_no_val.lock().unwrap().record_rules(rules_db.rules());
    run_async_scan(
        &global_args,
        &args_no_val,
        Arc::clone(&ds_no_val),
        &rules_db,
        &UpdateStatus::default(),
        false,
    )?;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "--no-validate must issue zero HTTP requests");

    // 2. Create baseline with manage_baseline=true and verify filtering hides baselined matches.
    let args_stream = build_args(4, true, Some(baseline_file.clone()));
    let ds_create = Arc::new(Mutex::new(FindingsStore::new(work_dir.path().to_path_buf())));
    ds_create.lock().unwrap().record_rules(rules_db.rules());
    run_async_scan(
        &global_args,
        &args_stream,
        Arc::clone(&ds_create),
        &rules_db,
        &UpdateStatus::default(),
        false,
    )?;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(baseline_file.exists());

    let args_baseline = build_args(4, false, Some(baseline_file.clone()));
    let ds_baseline = Arc::new(Mutex::new(FindingsStore::new(work_dir.path().to_path_buf())));
    ds_baseline.lock().unwrap().record_rules(rules_db.rules());
    run_async_scan(
        &global_args,
        &args_baseline,
        Arc::clone(&ds_baseline),
        &rules_db,
        &UpdateStatus::default(),
        false,
    )?;
    assert_eq!(
        ds_baseline.lock().unwrap().get_matches().iter().filter(|m| m.2.visible).count(),
        0,
        "all baselined matches must be hidden"
    );

    // 3. Fresh tokens with streaming enabled (num_jobs = 4) and serial (num_jobs = 1).
    let f3 = work_dir.path().join("c.txt");
    let f4 = work_dir.path().join("d.txt");
    fs::write(&f3, "streamkey_cccc3333\nstreamkey_dddd4444\n")?;
    fs::write(&f4, "streamkey_cccc3333\n")?;

    hits.store(0, Ordering::SeqCst);
    let mut args_parallel = build_args(4, false, None);
    args_parallel.input_specifier_args.path_inputs = vec![f3.clone(), f4.clone()];
    let ds_parallel = Arc::new(Mutex::new(FindingsStore::new(work_dir.path().to_path_buf())));
    ds_parallel.lock().unwrap().record_rules(rules_db.rules());
    run_async_scan(
        &global_args,
        &args_parallel,
        Arc::clone(&ds_parallel),
        &rules_db,
        &UpdateStatus::default(),
        false,
    )?;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "streaming + final validation must coalesce duplicates to 1 HTTP request per unique token"
    );
    {
        let ds = ds_parallel.lock().unwrap();
        assert_eq!(ds.get_matches().len(), 3);
        assert!(ds.get_matches().iter().all(|m| m.2.validation_success));
    }

    let f5 = work_dir.path().join("e.txt");
    fs::write(&f5, "streamkey_eeee5555\n")?;
    hits.store(0, Ordering::SeqCst);
    let mut args_serial = build_args(1, false, None);
    args_serial.input_specifier_args.path_inputs = vec![f5];
    let ds_serial = Arc::new(Mutex::new(FindingsStore::new(work_dir.path().to_path_buf())));
    ds_serial.lock().unwrap().record_rules(rules_db.rules());
    run_async_scan(
        &global_args,
        &args_serial,
        Arc::clone(&ds_serial),
        &rules_db,
        &UpdateStatus::default(),
        false,
    )?;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(ds_serial.lock().unwrap().get_matches()[0].2.validation_success);

    Ok(())
}

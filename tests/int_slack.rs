use std::sync::{Arc, Mutex};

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
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

struct TestContext {
    rules_db: Arc<RulesDatabase>,
}

impl TestContext {
    fn new() -> Result<Self> {
        let scan_args = ScanArgs {
            num_jobs: 2,
            rules: RuleSpecifierArgs {
                rules_path: Vec::new(),
                rule: vec!["all".into()],
                exclude_rule: Vec::new(),
                load_builtins: true,
            },
            rule_cache: RuleCacheArgs::default(),
            input_specifier_args: InputSpecifierArgs {
                path_inputs: Vec::new(),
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
                max_results: 10,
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
            extra_ignore_comments: Vec::new(),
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
            no_validate: true,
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

        let loaded = RuleLoader::from_rule_specifiers(&scan_args.rules).load(&scan_args)?;
        let resolved = loaded.resolve_enabled_rules()?;
        let rules_db = RulesDatabase::from_rules(resolved.into_iter().cloned().collect())?;
        Ok(Self { rules_db: Arc::new(rules_db) })
    }
}

#[tokio::test]
async fn test_scan_slack_messages() -> Result<()> {
    use std::env;
    let ctx = TestContext::new()?;

    let server = MockServer::start().await;
    let response = serde_json::json!({
        "ok": true,
        "messages": {
            "matches": [{
                "permalink": "https://example.slack.com/archives/C123/p1234",
                "text": "This contains a github token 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",
                "ts": "1234.56",
                "channel": {"id": "C123", "name": "general"}
            }],
            "pagination": {"page": 1, "page_count": 1}
        }
    });
    Mock::given(method("GET"))
        .and(path("/search.messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .mount(&server)
        .await;
    let file_response = serde_json::json!({
        "ok": true,
        "files": {
            "matches": [{
                "id": "F123",
                "name": "credentials.txt",
                "title": "credentials.txt",
                "permalink": "https://example.slack.com/files/U123/F123/credentials.txt",
                "url_private_download": format!("{}/files/F123/download", server.uri())
            }],
            "pagination": {"page": 1, "page_count": 1}
        }
    });
    Mock::given(method("GET"))
        .and(path("/search.files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(file_response))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/files/F123/download"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "This file contains a github token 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",
        ))
        .mount(&server)
        .await;

    // TODO: Audit that the environment access only happens in single-threaded code.
    unsafe { env::set_var("KF_SLACK_TOKEN", "xoxp-test") };

    let temp_dir = TempDir::new()?;
    let clone_dir = temp_dir.path().to_path_buf();

    let scan_args = ScanArgs {
        num_jobs: 2,
        rules: RuleSpecifierArgs {
            rules_path: Vec::new(),
            rule: vec!["all".into()],
            exclude_rule: Vec::new(),
            load_builtins: true,
        },
        rule_cache: RuleCacheArgs::default(),
        input_specifier_args: InputSpecifierArgs {
            path_inputs: Vec::new(),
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
            slack_query: Some("test".into()),
            slack_api_url: Url::parse(&format!("{}/", server.uri()))?,
            teams_query: None,
            teams_api_url: Url::parse("https://graph.microsoft.com/").unwrap(),
            postman_workspaces: Vec::new(),
            postman_collections: Vec::new(),
            postman_environments: Vec::new(),
            postman_all: false,
            postman_include_mocks_monitors: false,
            postman_api_url: Url::parse("https://api.getpostman.com/").unwrap(),
            max_results: 10,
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
        no_validate: true,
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
        view_report: false,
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

    let global_args = GlobalArgs {
        verbose: 0,
        quiet: true,
        color: Mode::Auto,
        no_update_check: false,
        self_update: false,
        progress: Mode::Never,
        ignore_certs: false,
        user_agent_suffix: None,
        tls_mode: TlsMode::Strict,
        allow_internal_ips: false,
        http_fallbacks: false,
        endpoint: Vec::new(),
        endpoint_config: None,
        config: None,
        ..Default::default()
    };

    let datastore = Arc::new(Mutex::new(FindingsStore::new(clone_dir.clone())));
    let update_status = UpdateStatus::default();

    run_async_scan(
        &global_args,
        &scan_args,
        Arc::clone(&datastore),
        &ctx.rules_db,
        &update_status,
        false,
    )?;

    let (findings, scanned_slack_file) = {
        let ds = datastore.lock().unwrap();
        (
            ds.get_matches().len(),
            ds.slack_links().keys().any(|path| path.starts_with(clone_dir.join("slack_files"))),
        )
    };
    assert!(findings >= 2);
    assert!(scanned_slack_file);
    Ok(())
}

use super::*;

fn write_json_value(writer: &mut dyn std::io::Write, value: &serde_json::Value) -> Result<()> {
    kingfisher_core::json_de::write_json(writer, value, false)
}

fn scan_scope(args: &cli::commands::scan::ScanArgs) -> Result<String> {
    let files = &args.content_filtering_args;
    // Record changes to the effective filters without copying user-provided
    // regexes, exclusions or other potentially sensitive configuration.
    // Keep the 2.23 byte representation (including path field order and f32 precision)
    // so an upgrade alone cannot turn resolved findings into unconfirmed ones.
    let mut settings = serde_json::to_vec(&(
        (
            &files.path_selection,
            &files.exclude,
            files.max_file_size_bytes(),
            files.no_binary,
            files.no_extract_archives,
            files.extraction_depth,
            files.no_limits,
            files.modified_after.map(crate::util::format_rfc3339_utc_offset),
        ),
        (
            args.confidence.to_string(),
            args.min_entropy,
            args.no_base64,
            args.turbo,
            args.include_hidden_findings,
            args.no_dedup,
            args.no_inline_ignore,
            args.no_ignore_if_contains,
            args.no_safe_list,
            &args.extra_ignore_comments,
            &args.skip_word,
            &args.skip_regex,
            &args.skip_aws_account,
        ),
        (
            args.effective_validation_filter(),
            args.baseline_file.as_ref().map(|p| p.to_string_lossy()),
            args.input_specifier_args.git_history.to_string(),
            args.input_specifier_args.staged,
            args.input_specifier_args.scan_nested_repos,
        ),
    ))?;
    if files.exclude_vendor {
        settings.extend_from_slice(b"\0exclude_vendor");
    }
    if files.exclude_tests {
        settings.extend_from_slice(b"\0exclude_tests");
    }
    if args.ignore_expired_certs {
        settings.extend_from_slice(b"\0ignore_expired_certs");
    }
    Ok(blake3::hash(&settings).to_hex().to_string())
}

impl DetailsReporter {
    /// Comparison metadata lives on JSON snapshots and the final JSONL audit.
    /// Include rules that returned zero hits to distinguish newly enabled rules.
    fn snapshot_meta(
        &self,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<(Vec<Arc<kingfisher_rules::rule::Rule>>, String, bool)> {
        let rules = self.datastore.lock().unwrap().get_rules()?;
        // Changes to baseline contents, validation availability, or pre-commit
        // file selection can make an unchanged finding disappear even when the
        // flags and repository audit look identical.
        let filtered_results = args.manage_baseline
            || args.baseline_file.is_some()
            || args.effective_validation_filter() != cli::commands::scan::ValidationFilter::All
            || self.audit_context.as_ref().is_some_and(|ctx| ctx.pre_commit_files);
        Ok((rules, scan_scope(args)?, filtered_results))
    }

    pub(super) fn json_format_dyn(
        &self,
        writer: &mut dyn std::io::Write,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        let envelope = self.build_report_envelope(args)?;
        let (rules, scan_scope, filtered_results) = self.snapshot_meta(args)?;
        let mut rule_ids: Vec<_> = rules.iter().map(|rule| rule.id()).collect();
        kingfisher_core::sort_stable(&mut rule_ids);
        // Emit one compact report, including when no findings were found.
        // JSONL has a separate writer for streaming individual records.
        //
        // Serialize into a single buffer and emit via a single `write_all`
        // so callers that need cross-thread atomicity can synchronize
        // at the call site by holding `std::io::stdout().lock()` around this
        // call. We intentionally do NOT acquire the stdout lock here because
        // this method is generic over any `Write` and is also called with file
        // writers and `Cursor<Vec<u8>>` in tests. Flushing is the caller's
        // responsibility — flushing here would defeat upstream `BufWriter`
        // buffering and turn an otherwise-benign BrokenPipe into a hard error.
        //
        // Serialize each finding through `serde_json::Value` one at a time so
        // report structs share the existing `Value` serializer monomorphization
        // without materializing a full `Value::Array` of all findings in memory.
        let mut buf = Vec::with_capacity(8 * 1024);
        buf.extend_from_slice(br#"{"findings":["#);
        for (idx, record) in envelope.findings.iter().enumerate() {
            if idx > 0 {
                buf.push(b',');
            }
            write_json_value(&mut buf, &record.to_json())?;
        }
        buf.push(b']');
        if let Some(access_map) = envelope.access_map.as_ref() {
            buf.extend_from_slice(br#","access_map":"#);
            let val =
                serde_json::Value::Array(access_map.iter().map(AccessMapEntry::to_json).collect());
            write_json_value(&mut buf, &val)?;
        }
        if let Some(audit) = envelope.audit.as_ref() {
            buf.extend_from_slice(br#","audit":"#);
            write_json_value(&mut buf, &audit.to_json())?;
        }
        if let Some(metadata) = envelope.metadata.as_ref() {
            buf.extend_from_slice(br#","metadata":"#);
            write_json_value(&mut buf, &metadata.to_json())?;
        }
        buf.extend_from_slice(br#","rule_ids":"#);
        let val = serde_json::Value::Array(
            rule_ids.into_iter().map(|id| serde_json::Value::String(id.to_owned())).collect(),
        );
        write_json_value(&mut buf, &val)?;
        buf.extend_from_slice(br#","scan_scope":"#);
        write_json_value(&mut buf, &serde_json::Value::String(scan_scope))?;
        buf.extend_from_slice(br#","filtered_results":"#);
        write_json_value(&mut buf, &serde_json::Value::Bool(filtered_results))?;
        buf.extend_from_slice(b"}\n");
        writer.write_all(&buf)?;
        Ok(())
    }

    pub fn json_format<W: std::io::Write>(
        &self,
        mut writer: W,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        self.json_format_dyn(&mut writer, args)
    }

    pub(super) fn jsonl_format_dyn(
        &self,
        writer: &mut dyn std::io::Write,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        let envelope = self.build_report_records(args)?;
        for record in envelope.findings {
            write_json_value(writer, &record.to_json())?;
            writeln!(writer)?;
        }

        if let Some(access_map) = envelope.access_map {
            let val =
                serde_json::Value::Array(access_map.iter().map(AccessMapEntry::to_json).collect());
            let payload = serde_json::json!({ "access_map": val });
            write_json_value(writer, &payload)?;
            writeln!(writer)?;
        }

        if let Some(audit) = envelope.audit {
            let audit_val = audit.to_json();
            let payload = if audit.completed_at.is_some() {
                let (rules, scan_scope, filtered_results) = self.snapshot_meta(args)?;
                let mut rule_ids: Vec<_> = rules.iter().map(|rule| rule.id()).collect();
                kingfisher_core::sort_stable(&mut rule_ids);
                serde_json::json!({
                    "audit": audit_val,
                    "rule_ids": rule_ids,
                    "scan_scope": scan_scope,
                    "filtered_results": filtered_results,
                })
            } else {
                serde_json::json!({ "audit": audit_val })
            };
            write_json_value(writer, &payload)?;
            writeln!(writer)?;
        }
        Ok(())
    }

    pub fn jsonl_format<W: std::io::Write>(
        &self,
        mut writer: W,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        self.jsonl_format_dyn(&mut writer, args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands::github::GitCloneMode;
    use crate::cli::commands::github::GitHistoryMode;
    use crate::cli::commands::rules::{RuleCacheArgs, RuleSpecifierArgs};
    use crate::matcher::{SerializableCapture, SerializableCaptures};
    use crate::rules::rule::{Confidence, Rule, RuleSyntax};
    use crate::{
        blob::BlobId,
        cli::commands::azure::AzureRepoType,
        cli::commands::bitbucket::{BitbucketAuthArgs, BitbucketRepoType},
        cli::commands::gitea::GiteaRepoType,
        cli::commands::github::GitHubRepoType,
        cli::commands::inputs::ContentFilteringArgs,
        cli::commands::inputs::InputSpecifierArgs,
        cli::commands::output::{OutputArgs, ReportOutputFormat},
        cli::commands::scan::ConfidenceLevel,
        findings_store::FindingsStore,
        location::{Location, OffsetSpan, SourcePoint, SourceSpan},
        matcher::Match,
        origin::Origin,
        reporter::styles::Styles,
        validation_body,
    };
    use kingfisher_core::url::Url;
    use smallvec::smallvec;
    use std::{
        io::Cursor,
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    #[test]
    fn scan_scope_preserves_legacy_snapshots_until_new_filters_are_enabled() -> Result<()> {
        let mut args = create_default_args();
        args.min_entropy = Some(3.2);
        let old = br#"[[{"include_prefixes":[],"exclude_prefixes":[],"include_extensions":[],"exclude_extensions":[]},[],26214400,true,false,2,false,null],["medium",3.2,false,false,false,false,false,false,false,[],[],[],[]],["all",null,"full",false,true]]"#;
        let legacy = blake3::hash(old).to_hex().to_string();
        assert_eq!(scan_scope(&args)?, legacy);
        let mut scopes = std::collections::HashSet::from([legacy]);
        args.content_filtering_args.exclude_vendor = true;
        assert!(scopes.insert(scan_scope(&args)?));
        args.content_filtering_args.exclude_tests = true;
        assert!(scopes.insert(scan_scope(&args)?));
        args.ignore_expired_certs = true;
        assert!(scopes.insert(scan_scope(&args)?));
        Ok(())
    }

    fn create_default_args() -> cli::commands::scan::ScanArgs {
        use crate::cli::commands::gitlab::GitLabRepoType; // bring enum into scope

        cli::commands::scan::ScanArgs {
            num_jobs: 1,
            no_dedup: false,
            view_report: false,
            rules: RuleSpecifierArgs {
                rules_path: Vec::new(),
                rule: vec!["all".into()],
                exclude_rule: Vec::new(),
                load_builtins: true,
            },
            rule_cache: RuleCacheArgs::default(),
            input_specifier_args: InputSpecifierArgs {
                // local path / git URL inputs
                path_inputs: Vec::new(),
                git_url: Vec::new(),
                git_clone_dir: None,
                keep_clones: false,
                repo_clone_limit: None,
                include_contributors: false,

                // GitHub
                github_user: Vec::new(),
                github_include_gists: false,
                github_organization: Vec::new(),
                github_exclude: Vec::new(),
                all_github_organizations: false,
                github_api_url: Url::parse("https://api.github.com/").unwrap(),
                github_repo_type: GitHubRepoType::Source,
                github_event_user: Vec::new(),
                github_event_lookback_hours: 24,

                // GitLab
                gitlab_user: Vec::new(),
                gitlab_include_snippets: false,
                gitlab_group: Vec::new(),
                gitlab_exclude: Vec::new(),
                all_gitlab_groups: false,
                gitlab_api_url: Url::parse("https://gitlab.com/").unwrap(),
                gitlab_repo_type: GitLabRepoType::All,
                gitlab_include_subgroups: false,

                // Hugging Face
                huggingface_user: Vec::new(),
                huggingface_organization: Vec::new(),
                huggingface_model: Vec::new(),
                huggingface_dataset: Vec::new(),
                huggingface_space: Vec::new(),
                huggingface_bucket: Vec::new(),
                huggingface_exclude: Vec::new(),

                // Gitea
                gitea_user: Vec::new(),
                gitea_organization: Vec::new(),
                gitea_exclude: Vec::new(),
                all_gitea_organizations: false,
                gitea_api_url: Url::parse("https://gitea.com/api/v1/").unwrap(),
                gitea_repo_type: GiteaRepoType::Source,

                // Bitbucket
                bitbucket_user: Vec::new(),
                bitbucket_include_snippets: false,
                bitbucket_workspace: Vec::new(),
                bitbucket_project: Vec::new(),
                bitbucket_exclude: Vec::new(),
                all_bitbucket_workspaces: false,
                bitbucket_api_url: Url::parse("https://api.bitbucket.org/2.0/").unwrap(),
                bitbucket_repo_type: BitbucketRepoType::Source,
                bitbucket_auth: BitbucketAuthArgs::default(),
                // Azure DevOps
                azure_organization: Vec::new(),
                azure_project: Vec::new(),
                azure_exclude: Vec::new(),
                all_azure_projects: false,
                azure_base_url: Url::parse("https://dev.azure.com/").unwrap(),
                azure_repo_type: AzureRepoType::Source,
                // Jira options
                jira_url: None,
                jql: None,
                jira_include_comments: false,
                jira_include_changelog: false,
                jira_include_attachments: false,
                jira_include_project_properties: false,
                jira_walk_projects: Vec::new(),
                jira_max_issue_number: None,
                // Confluence options
                confluence_url: None,
                cql: None,
                confluence_options: Default::default(),
                max_results: 100,
                // Slack options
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

                docker_image: Vec::new(),
                docker_archive: Vec::new(),
                // clone / history options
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
                no_extract_archives: false,
                extraction_depth: 2,
                exclude: Vec::new(), // Exclude patterns
                exclude_vendor: false,
                exclude_tests: false,
                modified_after: None,
                no_binary: true,
            },
            confidence: ConfidenceLevel::Medium,
            disk_offload: false,
            no_validate: false,
            no_timeouts: false,
            access_map: false,
            blast_radius_options: Default::default(),
            rule_stats: false,
            only_valid: false,
            validation_filter: None,
            include_hidden_findings: false,
            min_entropy: None,
            redact: false,
            git_repo_timeout: 1800, // 30 minutes
            audit_log: None,
            output_args: OutputArgs { output: None, format: ReportOutputFormat::Pretty },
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
            validation_timeout: 10,
            validation_retries: 1,
            validation_rps: None,
            validation_rps_rule: Vec::new(),
            full_validation_response: false,
            max_validation_response_length: 2048,
            alert_webhook: Vec::new(),
            alert_format: None,
            alert_on: crate::alerts::AlertOn::Findings,
            alert_min_confidence: cli::commands::scan::ConfidenceLevel::Medium,
            alert_include_secret: false,
            alert_report_url: None,
            alert_detail: crate::alerts::AlertDetail::Auto,
            alert_finding_filter: crate::alerts::AlertFindingFilter::All,
            alert_prevent_empty: false,
            alert_dry_run: false,
            config_webhook_overrides: Vec::new(),
        }
    }

    fn create_mock_match(rule_name: &str, rule_text_id: &str, validation_success: bool) -> Match {
        let syntax = RuleSyntax {
            name: rule_name.to_string(),
            id: rule_text_id.to_string(),
            pattern: "dummy".to_string(),
            min_entropy: 0.0,
            confidence: Confidence::Medium,
            visible: true,
            examples: vec![],
            negative_examples: vec![],
            references: vec![],
            validation: None,
            revocation: None,
            depends_on_rule: vec![],
            pattern_requirements: None,
            tls_mode: None,
            path: None,
            betterleaks_filter: None,
            betterleaks_secret_group: None,
            specificity: 0,
            tags: Vec::new(),
            betterleaks_path_only: false,
            keywords: Vec::new(),
            authoritative: true,
            vectorscan_compatible: true,
            fallbacks: Vec::new(),
        };
        let rule = Arc::new(Rule::new(syntax));
        Match {
            location: Location::with_source_span(
                OffsetSpan { start: 10, end: 20 },
                Some(SourceSpan {
                    start: SourcePoint { line: 5, column: 10 },
                    end: SourcePoint { line: 5, column: 20 },
                }),
            ),
            groups: SerializableCaptures {
                captures: smallvec![SerializableCapture {
                    name: Some("token"),
                    match_number: 1,
                    start: 10,
                    end: 20,
                    value: "mock_token".into(),
                }],
            },
            blob_id: BlobId::new(b"mock_blob"),
            finding_fingerprint: 123,
            rule,
            validation_response_body: validation_body::from_string("validation response"),
            validation_response_status: 200,
            validation_success,
            validation_outcome: if validation_success {
                kingfisher_core::ValidationOutcome::VerifiedActive
            } else {
                kingfisher_core::ValidationOutcome::VerifiedInactive
            },
            calculated_entropy: 4.5,
            visible: true,
            is_base64: false,
            dependent_captures: std::collections::BTreeMap::new(),
            ambiguous_dependencies: Default::default(),
            dependency_candidates: Default::default(),
            utf16_columns: None,
        }
    }

    fn setup_mock_reporter(matches: Vec<ReportMatch>) -> DetailsReporter {
        let mut datastore = FindingsStore::new(PathBuf::from("/tmp"));
        if !matches.is_empty() {
            let blob_metadata = BlobMetadata {
                id: BlobId::new(b"mock_blob"),
                num_bytes: 1024,
                mime_essence: Some("text/plain".to_string()),
                language: Some("Rust".to_string()),
            };
            let dedup = true;
            for m in matches.clone() {
                datastore.record(
                    vec![(
                        Arc::new(OriginSet::new(
                            Origin::from_file(PathBuf::from("/mock/path/file.rs")),
                            vec![],
                        )),
                        Arc::new(blob_metadata.clone()),
                        m.m.clone(),
                    )],
                    dedup,
                );
            }
        }
        DetailsReporter {
            datastore: Arc::new(Mutex::new(datastore)),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        }
    }

    #[test]
    fn test_json_format() -> Result<()> {
        let mock_match = create_mock_match("MockRule", "mock_rule_1", true);
        let matches = vec![ReportMatch {
            origin: OriginSet::new(Origin::from_file(PathBuf::from("/mock/path/file.rs")), vec![]),
            blob_metadata: BlobMetadata {
                id: BlobId::new(b"mock_blob"),
                num_bytes: 1024,
                mime_essence: Some("text/plain".to_string()),
                language: Some("Rust".to_string()),
            },
            m: mock_match,
            comment: None,
            match_confidence: Confidence::Medium,
            visible: true,
            validation_response_body: validation_body::from_string("validation response"),
            validation_response_status: 200,
            validation_success: true,
            validation_outcome: kingfisher_core::ValidationOutcome::VerifiedActive,
        }];
        let reporter = setup_mock_reporter(matches);
        let mut collector =
            crate::scan_audit::ScanAuditCollector::new("2026-01-01T00:00:00Z".to_string(), None)?;
        collector.discover_local(std::path::Path::new("/tmp/repo"));
        reporter.datastore.lock().unwrap().set_scan_audit(collector.finish()?);
        let mut output = Cursor::new(Vec::new());
        reporter.json_format(&mut output, &create_default_args())?;
        let json_output: serde_json::Value = serde_json::from_slice(&output.into_inner())?;
        let findings =
            json_output.get("findings").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        assert!(!findings.is_empty(), "JSON output should not be empty");
        let first = &findings[0];
        assert_eq!(first["rule"]["name"], "mock_rule_1");
        assert_eq!(first["rule"]["description"], "MockRule");
        assert_eq!(first["rule"]["id"], "mock_rule_1");
        assert_eq!(first["rule"]["title"], "MOCK_RULE_1 => [MOCK_RULE_1]");
        assert_eq!(first["finding"]["language"], "Rust");
        assert_eq!(json_output["audit"]["summary"]["discovered"], 1);
        Ok(())
    }

    #[test]
    fn jsonl_appends_repository_audit_record() -> Result<()> {
        let reporter = setup_mock_reporter(Vec::new());
        let mut collector =
            crate::scan_audit::ScanAuditCollector::new("2026-01-01T00:00:00Z".to_string(), None)?;
        collector.discover_local(std::path::Path::new("/tmp/repo"));
        reporter.datastore.lock().unwrap().set_scan_audit(collector.finish()?);

        let mut output = Cursor::new(Vec::new());
        reporter.jsonl_format(&mut output, &create_default_args())?;
        let lines = String::from_utf8(output.into_inner())?;
        let audit: serde_json::Value = serde_json::from_str(lines.trim())?;
        assert_eq!(audit["audit"]["schema"], "kingfisher.repository-audit.v1");
        assert_eq!(audit["audit"]["repositories"][0]["repository"], "/tmp/repo");
        Ok(())
    }

    #[test]
    fn sarif_document_preserves_envelope_and_builtin_descriptors() -> Result<()> {
        let reporter = setup_mock_reporter(Vec::new());
        let args = create_default_args();
        let mut output = Vec::new();
        reporter.sarif_format(&mut output, false, &args)?;
        assert_eq!(output.last(), Some(&b'\n'));
        let document: serde_json::Value = serde_json::from_slice(&output)?;
        let mut expected_driver = serde_json::json!({
            "name": "kingfisher",
            "semanticVersion": env!("CARGO_PKG_VERSION"),
            "fullName": format!("Kingfisher {}", env!("CARGO_PKG_VERSION")),
            "informationUri": env!("CARGO_PKG_HOMEPAGE"),
            "downloadUri": env!("CARGO_PKG_REPOSITORY"),
            "shortDescription": {"text": env!("CARGO_PKG_DESCRIPTION")},
            "rules": []
        });
        assert_eq!(
            document,
            serde_json::json!({
                "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{"tool": {"driver": expected_driver}, "results": []}]
            })
        );

        let rules = crate::defaults::get_builtin_rules(None)?;
        let rule = rules.iter_rules().next().expect("a builtin rule");
        let finding = create_mock_match(&rule.name, &rule.id, true);
        let blob_metadata = Arc::new(BlobMetadata {
            id: finding.blob_id,
            num_bytes: 1024,
            mime_essence: Some("text/plain".to_string()),
            language: Some("Rust".to_string()),
        });
        reporter.datastore.lock().unwrap().record(
            vec![(
                Arc::new(OriginSet::new(Origin::from_file(PathBuf::from("fixture.rs")), vec![])),
                blob_metadata,
                finding,
            )],
            true,
        );
        let mut output = Vec::new();
        reporter.sarif_format(&mut output, false, &args)?;
        let document: serde_json::Value = serde_json::from_slice(&output)?;
        expected_driver["rules"] = serde_json::json!([{
            "id": rule.id,
            "shortDescription": {"text": finding_title(&rule.id)},
            "fullDescription": {"text": rule.name},
            "help": {"text": rule.references.join("\n")}
        }]);
        assert_eq!(document["runs"][0]["tool"]["driver"], expected_driver);
        let results = document["runs"][0]["results"].as_array().expect("SARIF results");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], rule.id);
        assert!(document["runs"][0].get("properties").is_none());
        Ok(())
    }

    #[test]
    fn sarif_document_emits_only_selected_run_properties() -> Result<()> {
        use crate::access_map::{
            AccessMapResult, AccessSummary, PermissionSummary, ScanAccessMapResult, Severity,
        };

        let reporter = setup_mock_reporter(Vec::new());
        let result = AccessMapResult {
            cloud: "example".to_string(),
            fingerprint: Some("public-fixture-fingerprint".to_string()),
            identity: AccessSummary {
                id: "reader@example.test".to_string(),
                access_type: "user".to_string(),
                project: None,
                tenant: None,
                account_id: None,
            },
            roles: Vec::new(),
            permissions: PermissionSummary::default(),
            resources: Vec::new(),
            severity: Severity::Low,
            recommendations: Vec::new(),
            risk_notes: Vec::new(),
            token_details: None,
            provider_metadata: None,
        };
        let expected = serde_json::to_value(access_map_entry_from_result(&result))?;
        reporter.datastore.lock().unwrap().set_access_map_results(vec![ScanAccessMapResult {
            result,
            finding_fingerprints: Vec::new(),
            mapping_succeeded: true,
        }]);
        let mut args = create_default_args();
        let mut output = Vec::new();
        reporter.sarif_format(&mut output, false, &args)?;
        let document: serde_json::Value = serde_json::from_slice(&output)?;
        assert!(document["runs"][0].get("properties").is_none());

        args.access_map = true;
        let mut output = Vec::new();
        reporter.sarif_format(&mut output, false, &args)?;
        let document: serde_json::Value = serde_json::from_slice(&output)?;
        assert_eq!(
            document["runs"][0]["properties"],
            serde_json::json!({"access_map": [expected]})
        );

        let mut audit =
            crate::scan_audit::ScanAuditCollector::new("2026-01-01T00:00:00Z".to_string(), None)?;
        audit.discover_local(std::path::Path::new("fixture-repository"));
        reporter.datastore.lock().unwrap().set_scan_audit(audit.finish()?);
        let mut output = Vec::new();
        reporter.sarif_format(&mut output, false, &args)?;
        let document: serde_json::Value = serde_json::from_slice(&output)?;
        let properties = &document["runs"][0]["properties"];
        assert_eq!(properties.as_object().expect("run properties").len(), 2);
        assert_eq!(properties["access_map"][0], expected);
        assert_eq!(properties["repository_audit"]["summary"]["discovered"], 1);
        Ok(())
    }

    #[test]
    fn repository_audit_is_emitted_by_every_report_format() -> Result<()> {
        let reporter = setup_mock_reporter(Vec::new());
        let mut collector =
            crate::scan_audit::ScanAuditCollector::new("2026-01-01T00:00:00Z".to_string(), None)?;
        collector.discover_local(std::path::Path::new("/tmp/repo"));
        reporter.datastore.lock().unwrap().set_scan_audit(collector.finish()?);
        let args = create_default_args();

        let mut json = Cursor::new(Vec::new());
        reporter.json_format(&mut json, &args)?;
        let json: serde_json::Value = serde_json::from_slice(&json.into_inner())?;
        assert_eq!(json["audit"]["summary"]["discovered"], 1);

        let mut jsonl = Cursor::new(Vec::new());
        reporter.jsonl_format(&mut jsonl, &args)?;
        assert!(String::from_utf8(jsonl.into_inner())?.contains("\"audit\""));

        let mut bson = Cursor::new(Vec::new());
        reporter.bson_format(&mut bson, &args)?;
        let bson =
            kingfisher_scanner::validation::bson_lite::BsonDoc::from_bytes(&bson.into_inner())?;
        assert!(bson.contains_key("audit"));

        let mut toon = Cursor::new(Vec::new());
        reporter.toon_format(&mut toon, &args)?;
        let toon: serde_json::Value =
            ::toon_format::decode_default(&String::from_utf8(toon.into_inner())?)?;
        assert_eq!(toon["audit"]["summary"]["discovered"], 1);

        let mut sarif = Cursor::new(Vec::new());
        reporter.sarif_format(&mut sarif, false, &args)?;
        let sarif: serde_json::Value = serde_json::from_slice(&sarif.into_inner())?;
        assert_eq!(sarif["runs"][0]["properties"]["repository_audit"]["summary"]["discovered"], 1);

        let mut pretty = Cursor::new(Vec::new());
        reporter.pretty_format(&mut pretty, &args)?;
        assert!(!String::from_utf8(pretty.into_inner())?.contains("REPOSITORY COVERAGE"));

        let mut audit_args = create_default_args();
        audit_args.audit_log = Some(PathBuf::from("audit.jsonl"));
        let mut pretty = Cursor::new(Vec::new());
        reporter.pretty_format(&mut pretty, &audit_args)?;
        assert!(String::from_utf8(pretty.into_inner())?.contains("REPOSITORY COVERAGE"));

        let mut html = Cursor::new(Vec::new());
        reporter.html_format(&mut html, &args)?;
        assert!(String::from_utf8(html.into_inner())?.contains("Repository Coverage"));
        Ok(())
    }

    #[test]
    fn hidden_findings_are_opt_in_but_empty_json_reports_are_emitted() -> Result<()> {
        let mut hidden_match = create_mock_match("HiddenHelper", "hidden_helper", false);
        hidden_match.visible = false;
        let reporter = setup_mock_reporter(vec![ReportMatch {
            origin: OriginSet::new(Origin::from_file(PathBuf::from("/mock/path/file.rs")), vec![]),
            blob_metadata: BlobMetadata {
                id: BlobId::new(b"mock_blob"),
                num_bytes: 1024,
                mime_essence: Some("text/plain".to_string()),
                language: Some("Rust".to_string()),
            },
            m: hidden_match,
            comment: None,
            match_confidence: Confidence::Medium,
            visible: false,
            validation_response_body: validation_body::from_string("validation response"),
            validation_response_status: 200,
            validation_success: false,
            validation_outcome: kingfisher_core::ValidationOutcome::VerifiedInactive,
        }]);

        let datastore = reporter.datastore.lock().unwrap();
        assert!(datastore.get_summary(false).is_empty());
        assert_eq!(datastore.get_summary(true).get("HiddenHelper"), Some(&1));
        drop(datastore);

        let mut output = Cursor::new(Vec::new());
        reporter.json_format(&mut output, &create_default_args())?;
        let json_output: serde_json::Value = serde_json::from_slice(&output.into_inner())?;
        assert_eq!(json_output["findings"].as_array().unwrap().len(), 0);

        let mut args = create_default_args();
        args.include_hidden_findings = true;
        let mut output = Cursor::new(Vec::new());
        reporter.json_format(&mut output, &args)?;
        let json_output: serde_json::Value = serde_json::from_slice(&output.into_inner())?;
        assert_eq!(json_output["findings"].as_array().unwrap().len(), 1);

        Ok(())
    }

    #[test]
    fn test_validation_status_in_json() -> Result<()> {
        let test_cases = vec![(true, "Active Credential"), (false, "Inactive Credential")];
        for (validation_success, expected_status) in test_cases {
            let mock_match = create_mock_match("MockRule", "mock_rule_1", validation_success);
            let matches = vec![ReportMatch {
                origin: OriginSet::new(
                    Origin::from_file(PathBuf::from("/mock/path/file.rs")),
                    vec![],
                ),
                blob_metadata: BlobMetadata {
                    id: BlobId::new(b"mock_blob"),
                    num_bytes: 1024,
                    mime_essence: Some("text/plain".to_string()),
                    language: Some("Rust".to_string()),
                },
                m: mock_match,
                comment: None,
                match_confidence: Confidence::Medium,
                visible: true,
                validation_response_body: validation_body::from_string("validation response"),
                validation_response_status: 200,
                validation_success,
                validation_outcome: if validation_success {
                    kingfisher_core::ValidationOutcome::VerifiedActive
                } else {
                    kingfisher_core::ValidationOutcome::VerifiedInactive
                },
            }];
            let reporter = setup_mock_reporter(matches);
            let mut output = Cursor::new(Vec::new());
            reporter.json_format(&mut output, &create_default_args())?;
            let json_output: serde_json::Value = serde_json::from_slice(&output.into_inner())?;
            let findings =
                json_output.get("findings").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            assert!(!findings.is_empty(), "JSON output should not be empty");
            let first = &findings[0];
            let validation_status = first["finding"]["validation"]["status"].as_str().unwrap();
            assert_eq!(validation_status, expected_status);
            let expected_outcome =
                if validation_success { "verified_active" } else { "verified_inactive" };
            assert_eq!(first["finding"]["validation"]["outcome"].as_str(), Some(expected_outcome));
        }
        Ok(())
    }
}

use std::fmt::{Display, Formatter, Result as FmtResult};

use kingfisher_core::{sanitize_terminal_line, sanitize_terminal_multiline};

use crate::formatting::prefixed;

use super::*;

const ACCESS_MAP_FIELD_COLON_COLUMN: usize = 18;

fn write_access_map_field(
    writer: &mut dyn std::io::Write,
    label: &str,
    value: impl Display,
) -> Result<()> {
    write_access_map_field_dyn(writer, label, &value)
}

fn write_access_map_field_dyn(
    writer: &mut dyn std::io::Write,
    label: &str,
    value: &dyn Display,
) -> Result<()> {
    let dots = ACCESS_MAP_FIELD_COLON_COLUMN.saturating_sub(label.len());
    let rendered = value.to_string();
    writeln!(writer, "{label}{}: {}", ".".repeat(dots), sanitize_terminal_line(&rendered))?;
    Ok(())
}

impl DetailsReporter {
    pub(super) fn pretty_format_dyn(
        &self,
        writer: &mut dyn std::io::Write,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        let envelope = self.build_report_records(args)?;
        let num_findings = envelope.findings.len();
        for (index, record) in envelope.findings.iter().enumerate() {
            self.write_finding_record(writer, record)?;
            if index + 1 != num_findings {
                writeln!(writer)?;
            }
        }

        if let Some(access_map) = envelope.access_map {
            self.write_access_map(writer, &access_map)?;
        }
        if args.audit_log.is_some()
            && let Some(audit) = envelope.audit
        {
            self.write_repository_audit(writer, &audit)?;
        }
        Ok(())
    }

    pub fn pretty_format<W: std::io::Write>(
        &self,
        mut writer: W,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        self.pretty_format_dyn(&mut writer, args)
    }

    fn write_repository_audit(
        &self,
        writer: &mut dyn std::io::Write,
        audit: &crate::scan_audit::ScanAuditManifest,
    ) -> Result<()> {
        writeln!(writer, " |{}", self.style_heading("REPOSITORY COVERAGE"))?;
        writeln!(writer, " |Run ID..........: {}", audit.run_id)?;
        writeln!(writer, " |Repositories....: {}", audit.summary.discovered)?;
        writeln!(writer, " |__Completed.....: {}", audit.summary.scan_succeeded)?;
        writeln!(writer, " |__Failed........: {}", audit.summary.scan_failed)?;
        writeln!(writer, " |__Fetch Failed..: {}", audit.summary.fetch_failed)?;
        for repository in &audit.repositories {
            writeln!(
                writer,
                " |Repo............: {}",
                sanitize_terminal_line(&repository.repository)
            )?;
            let status = if repository.fetch.status == "failed" {
                "fetch_failed"
            } else {
                repository.scan.status.as_str()
            };
            writeln!(writer, " |__Status........: {status}")?;
            if let Some(started_at) = &repository.scan.started_at {
                writeln!(writer, " |__Started.......: {started_at}")?;
            }
            if let Some(duration) = repository.scan.duration_seconds {
                writeln!(writer, " |__Duration......: {duration:.3}s")?;
            }
            if let Some(git) = &repository.git {
                if let Some(sha) = &git.tip_sha {
                    writeln!(writer, " |__Tip SHA.......: {sha}")?;
                }
                writeln!(writer, " |__Scope.........: {}", git.scope)?;
                if let Some(sha) = &git.base_sha {
                    writeln!(writer, " |__Base SHA......: {sha}")?;
                }
                if let Some(sha) = &git.inclusive_root_sha {
                    writeln!(writer, " |__Root SHA......: {sha}")?;
                }
            }
            if let Some(stats) = &repository.stats {
                writeln!(writer, " |__Blobs.........: {}", stats.blobs_scanned)?;
                writeln!(writer, " |__Bytes.........: {}", stats.bytes_scanned)?;
                writeln!(writer, " |__Findings......: {}", stats.findings)?;
            }
            if let Some(error) = repository.scan.error.as_ref().or(repository.fetch.error.as_ref())
            {
                writeln!(writer, " |__Error.........: {}", sanitize_terminal_line(error))?;
            }
        }
        Ok(())
    }

    fn write_finding_record(
        &self,
        writer: &mut dyn std::io::Write,
        record: &FindingReporterRecord,
    ) -> Result<()> {
        use kingfisher_core::ValidationOutcome;

        let validation_outcome = record.finding.validation.outcome;
        let lock_icon = match validation_outcome {
            ValidationOutcome::VerifiedActive => "🔓 ",
            ValidationOutcome::Assumed => "🔒 ",
            ValidationOutcome::LocallyDerived => "◇ ",
            _ => "",
        };
        let formatted_heading =
            format_args!("{}{}", lock_icon, sanitize_terminal_line(&record.rule.title));
        if validation_outcome.is_actionable() {
            writeln!(writer, "{}", self.style_finding_active_heading(formatted_heading))?;
        } else {
            writeln!(writer, "{}", self.style_finding_heading(formatted_heading))?;
        }
        writeln!(writer, "{}", PrettyFindingRecord(self, record))?;
        Ok(())
    }

    fn write_access_map(
        &self,
        writer: &mut dyn std::io::Write,
        entries: &[AccessMapEntry],
    ) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }

        writeln!(writer, " |{}", self.style_heading("BLAST RADIUS"))?;
        for entry in entries {
            for role in &entry.roles {
                write_access_map_field(
                    writer,
                    " |__role",
                    format_args!("{} [{}]", role.name, role.source),
                )?;
                if !role.permissions.is_empty() {
                    write_access_map_field(writer, " |____grants", role.permissions.join(","))?;
                }
            }
            for group in &entry.groups {
                write_access_map_field(writer, " |_service", entry.provider.to_uppercase())?;
                if let Some(account) = &entry.account {
                    write_access_map_field(writer, " |__account", account)?;
                }
                for resource in &group.resources {
                    write_access_map_field(writer, " |____resource", resource)?;
                }
                if !group.permissions.is_empty() {
                    write_access_map_field(
                        writer,
                        " |____permission",
                        group.permissions.join(","),
                    )?;
                }
            }
            if let Some(evidence) = entry
                .provider_metadata
                .as_ref()
                .and_then(|metadata| metadata.authorization_evidence.as_ref())
            {
                write_access_map_field(writer, " |__policies", evidence.policies.len())?;
                write_access_map_field(writer, " |__paths", evidence.paths.len())?;
                write_access_map_field(writer, " |__role-impact", evidence.role_impacts.len())?;
                write_access_map_field(writer, " |__api-probes", evidence.probes.len())?;
                for probe in &evidence.probes {
                    write_access_map_field(
                        writer,
                        " |____probe",
                        format_args!(
                            "[{}] {} {}{}{}{}{}",
                            probe.status,
                            probe.service,
                            probe.method,
                            probe
                                .region
                                .as_deref()
                                .map(|region| format!(" in {region}"))
                                .unwrap_or_default(),
                            probe
                                .resource
                                .as_deref()
                                .map(|resource| format!(" for {resource}"))
                                .unwrap_or_default(),
                            probe
                                .reason
                                .as_deref()
                                .map(|reason| format!(" ({reason})"))
                                .unwrap_or_default(),
                            probe
                                .attributes
                                .iter()
                                .map(|(key, value)| format!(" {key}={value}"))
                                .collect::<String>()
                        ),
                    )?;
                }
                for path in evidence.paths.iter().take(25) {
                    let hops = path
                        .hops
                        .iter()
                        .map(|hop| format!("{} --{}--> {}", hop.from, hop.relationship, hop.to))
                        .collect::<Vec<_>>()
                        .join("; ");
                    write_access_map_field(
                        writer,
                        " |____path",
                        format_args!(
                            "[{} {}] {}",
                            path.direction.as_deref().unwrap_or("unknown"),
                            path.status,
                            hops
                        ),
                    )?;
                }
                if evidence.paths.len() > 25 {
                    write_access_map_field(
                        writer,
                        " |____path",
                        format_args!(
                            "{} additional paths in structured output",
                            evidence.paths.len() - 25
                        ),
                    )?;
                }
            }

            writeln!(writer)?;
        }

        Ok(())
    }

    fn write_git_metadata_value(
        &self,
        f: &mut Formatter<'_>,
        git: &serde_json::Value,
    ) -> FmtResult {
        if let Some(repo_url) = git
            .get("repository_url")
            .and_then(|value| value.as_str())
            .filter(|url| !url.trim().is_empty())
        {
            writeln!(
                f,
                " |Git Repo........: {}",
                self.style_metadata(sanitize_terminal_line(repo_url))
            )?;
        }
        if let Some(commit) = git.get("commit") {
            if let Some(url) = commit.get("url").and_then(|v| v.as_str()) {
                writeln!(
                    f,
                    " |__Commit........: {}",
                    self.style_metadata(sanitize_terminal_line(url))
                )?;
            }
            if let Some(author) = commit.get("author").filter(|v| !v.is_null()) {
                let name = author.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let email = author.get("email").and_then(|v| v.as_str()).unwrap_or("");
                writeln!(
                    prefixed(f, " |__"),
                    "Author........: {} <{}>",
                    sanitize_terminal_multiline(name),
                    sanitize_terminal_multiline(email)
                )?;
            }
            if let Some(committer) = commit.get("committer") {
                let name = committer.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let email = committer.get("email").and_then(|v| v.as_str()).unwrap_or("");
                writeln!(
                    prefixed(f, " |__"),
                    "Committer.....: {} <{}>",
                    sanitize_terminal_multiline(name),
                    sanitize_terminal_multiline(email)
                )?;
            }
            if let Some(date) = commit.get("date").and_then(|v| v.as_str()) {
                writeln!(
                    prefixed(f, " |__"),
                    "Date..........: {}",
                    sanitize_terminal_multiline(date)
                )?;
            }
        }
        if let Some(file) = git.get("file") {
            if let Some(path) = file.get("path").and_then(|v| v.as_str()) {
                writeln!(
                    prefixed(f, " |__"),
                    "Path..........: {}",
                    sanitize_terminal_multiline(path)
                )?;
            }
            if let Some(url) = file.get("url").and_then(|v| v.as_str()) {
                writeln!(
                    prefixed(f, " |__"),
                    "Git Link......: {}",
                    self.style_metadata(sanitize_terminal_multiline(url))
                )?;
            }
            if let Some(cmd) = file.get("git_command").and_then(|v| v.as_str()) {
                writeln!(
                    prefixed(f, " |__"),
                    "Git Command...: {}",
                    self.style_metadata(sanitize_terminal_multiline(cmd))
                )?;
            }
        }
        Ok(())
    }
}

pub struct PrettyFindingRecord<'a>(&'a DetailsReporter, &'a FindingReporterRecord);

impl<'a> Display for PrettyFindingRecord<'a> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        let reporter = self.0;
        let record = self.1;
        let finding = &record.finding;
        let is_actionable = finding.validation.outcome.is_actionable();
        let style = if is_actionable {
            &reporter.styles.style_active_creds
        } else {
            &reporter.styles.style_match
        };
        writeln!(
            f,
            " |Finding.........: {}",
            style.apply_to(sanitize_terminal_multiline(&finding.snippet))
        )?;
        writeln!(f, " |Description.....: {}", sanitize_terminal_line(&record.rule.description))?;
        if let Some(enc) = &finding.encoding {
            writeln!(f, " |Encoding........: {}", sanitize_terminal_line(enc))?;
        }
        writeln!(f, " |Fingerprint.....: {}", sanitize_terminal_line(&finding.fingerprint))?;
        writeln!(f, " |Confidence......: {}", sanitize_terminal_line(&finding.confidence))?;
        writeln!(f, " |Entropy.........: {}", sanitize_terminal_line(&finding.entropy))?;
        if is_actionable {
            writeln!(
                f,
                " |Validation......: {}",
                reporter.style_finding_active_heading(sanitize_terminal_line(
                    &finding.validation.status
                ))
            )?;
        } else {
            writeln!(
                f,
                " |Validation......: {}",
                sanitize_terminal_line(&finding.validation.status)
            )?;
        }
        if !finding.validation.response.is_empty() {
            writeln!(
                f,
                " |__Response......: {}",
                style.apply_to(sanitize_terminal_line(&finding.validation.response))
            )?;
        }
        if let Some(validate_cmd) = &finding.validate_command {
            writeln!(
                f,
                " |Validate Cmd....: {}",
                reporter.style_metadata(sanitize_terminal_line(validate_cmd))
            )?;
        }
        if let Some(revoke_cmd) = &finding.revoke_command {
            writeln!(
                f,
                " |Revoke Cmd......: {}",
                reporter.style_active_creds(sanitize_terminal_line(revoke_cmd))
            )?;
        }
        if let Some(blast_radius_cmd) = &finding.blast_radius_command {
            writeln!(
                f,
                " |Blast Radius Cmd: {}",
                reporter.style_metadata(sanitize_terminal_line(blast_radius_cmd))
            )?;
        }
        writeln!(f, " |Language........: {}", sanitize_terminal_line(&finding.language))?;
        writeln!(f, " |Line Num........: {}", finding.line)?;
        writeln!(
            f,
            " |Path............: {}",
            style.apply_to(sanitize_terminal_line(&finding.path))
        )?;
        if let Some(git) = &finding.git_metadata {
            reporter.write_git_metadata_value(f, git)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn git_metadata_without_a_remote_omits_the_repository_line() {
        struct GitMetadata<'a>(&'a DetailsReporter, &'a serde_json::Value);
        impl Display for GitMetadata<'_> {
            fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
                self.0.write_git_metadata_value(formatter, self.1)
            }
        }
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                std::path::PathBuf::new(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        for repository_url in [None, Some(""), Some(" "), Some("https://example.test/repo")] {
            let mut metadata = serde_json::json!({"file": {"path": "secrets.env"}});
            if let Some(url) = repository_url {
                metadata["repository_url"] = serde_json::json!(url);
            }
            let output = GitMetadata(&reporter, &metadata).to_string();
            assert!(output.contains("Path..........: secrets.env"));
            assert_eq!(
                output.contains("Git Repo........:"),
                repository_url.is_some_and(|url| !url.trim().is_empty())
            );
        }
    }

    #[test]
    fn multiline_git_metadata_preserves_prefixes_and_blank_lines() {
        struct GitMetadata<'a>(&'a DetailsReporter, &'a serde_json::Value);
        impl Display for GitMetadata<'_> {
            fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
                self.0.write_git_metadata_value(formatter, self.1)
            }
        }
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                std::path::PathBuf::new(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let metadata = serde_json::json!({
            "commit": {
                "author": {"name": "Alíce\n\nBob", "email": "dev\nteam"},
                "committer": {"name": "", "email": ""},
                "date": "day\r\ndate",
            },
            "file": {
                "path": "first\n\nsecond\n",
                "url": "https://example.test/file\ncontinued",
                "git_command": "git show\n",
            },
        });
        assert_eq!(
            GitMetadata(&reporter, &metadata).to_string(),
            concat!(
                " |__Author........: Alíce\n\n |__Bob <dev\n |__team>\n",
                " |__Committer.....:  <>\n",
                " |__Date..........: day\r\n |__date\n",
                " |__Path..........: first\n\n |__second\n\n",
                " |__Git Link......: https://example.test/file\n |__continued\n",
                " |__Git Command...: git show\n\n",
            )
        );
    }

    #[test]
    fn blast_radius_fields_align_colons() {
        let labels = [
            " |__role",
            " |____grants",
            " |_service",
            " |__account",
            " |____resource",
            " |____permission",
            " |__policies",
            " |__paths",
            " |__role-impact",
            " |__api-probes",
            " |____probe",
            " |____path",
        ];

        for label in labels {
            let mut output = Vec::new();
            write_access_map_field(&mut output, label, "value").unwrap();
            let output = String::from_utf8(output).unwrap();
            assert_eq!(output.find(':').unwrap(), ACCESS_MAP_FIELD_COLON_COLUMN, "{output}");
        }
    }

    #[test]
    fn high_confidence_findings_use_active_color_with_locked_icon() {
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                std::path::PathBuf::new(),
            ))),
            styles: Styles::new(true),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let record = FindingReporterRecord {
            rule: RuleMetadata {
                title: "PEM => [CUSTOM.PEM]".to_string(),
                name: "pem".to_string(),
                id: "custom.pem".to_string(),
                description: "PEM private key".to_string(),
            },
            finding: FindingRecordData {
                dependent_captures: Default::default(),
                ambiguous_dependencies: Default::default(),
                snippet: "secret".to_string(),
                fingerprint: "123".to_string(),
                confidence: "high".to_string(),
                entropy: "6.00".to_string(),
                validation: ValidationInfo {
                    outcome: kingfisher_core::ValidationOutcome::Assumed,
                    status: "Assumed Valid (Not Live-Validated)".to_string(),
                    response: String::new(),
                },
                language: "Unknown".to_string(),
                line: 2,
                column_start: 1,
                column_end: 7,
                path: "/tmp/private.pem".to_string(),
                encoding: None,
                source_file: None,
                git_metadata: None,
                validate_command: None,
                revoke_command: None,
                blast_radius_command: Some(
                    "kingfisher blast-radius --rule custom.example 'secret'".to_string(),
                ),
                source_region: Default::default(),
            },
        };
        let expected_heading =
            reporter.style_finding_active_heading("🔒 PEM => [CUSTOM.PEM]".to_string()).to_string();
        let expected_snippet = reporter.style_active_creds("secret").to_string();
        let expected_status =
            reporter.style_finding_active_heading("Assumed Valid (Not Live-Validated)").to_string();

        let mut output = Vec::new();
        reporter.write_finding_record(&mut output, &record).unwrap();
        let output = String::from_utf8(output).unwrap();

        assert!(output.contains(&expected_heading));
        assert!(output.contains(&format!(" |Finding.........: {expected_snippet}")));
        assert!(output.contains(" |Description.....: PEM private key"));
        assert!(output.contains(&format!(" |Validation......: {expected_status}")));
        assert!(output.contains(" |Blast Radius Cmd:"));
        assert!(output.contains("kingfisher blast-radius --rule custom.example 'secret'"));
    }

    #[test]
    fn pretty_output_escapes_terminal_and_bidi_controls_in_paths_git_and_responses() {
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                std::path::PathBuf::new(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let record = FindingReporterRecord {
            rule: RuleMetadata {
                title: "Test".to_string(),
                name: "test".to_string(),
                id: "custom.test".to_string(),
                description: "desc".to_string(),
            },
            finding: FindingRecordData {
                dependent_captures: Default::default(),
                ambiguous_dependencies: Default::default(),
                snippet: "secret".to_string(),
                fingerprint: "123".to_string(),
                confidence: "high".to_string(),
                entropy: "6.00".to_string(),
                validation: ValidationInfo {
                    outcome: kingfisher_core::ValidationOutcome::VerifiedInactive,
                    status: "Inactive".to_string(),
                    response: "\x1b]52;c;ZXY=\x07forged\nline".to_string(),
                },
                language: "Unknown".to_string(),
                line: 1,
                column_start: 1,
                column_end: 7,
                path: "dir/\x1b[31mevil\u{202E}txt\nfake".to_string(),
                encoding: None,
                source_file: None,
                git_metadata: Some(serde_json::json!({
                    "commit": {
                        "author": {
                            "name": "Alice\x1b[2J\u{202E}Bob",
                            "email": "a\x1b]0;title\x07@example.com"
                        }
                    }
                })),
                validate_command: None,
                revoke_command: None,
                blast_radius_command: None,
                source_region: Default::default(),
            },
        };

        let mut output = Vec::new();
        reporter.write_finding_record(&mut output, &record).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(!output.contains('\x1b'), "output must not contain raw ESC: {output:?}");
        assert!(!output.contains('\x07'), "output must not contain raw BEL: {output:?}");
        assert!(!output.contains('\u{202E}'), "output must not contain raw bidi RLO: {output:?}");
        assert!(output.contains("dir/evil\\u{202e}txt\\nfake"), "got: {output:?}");
        assert!(output.contains("forged\\nline"), "got: {output:?}");
    }
}

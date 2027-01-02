use serde::Serialize;

use super::*;

#[derive(Serialize)]
struct ToonReportEnvelope {
    schema: &'static str,
    scan: ToonScanMetadata,
    #[serde(serialize_with = "serialize_findings")]
    findings: Vec<FindingReporterRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_map: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct ToonScanMetadata {
    generated_at: String,
    scan_timestamp: String,
    target: Option<String>,
    kingfisher_version: String,
    latest_version_available: Option<String>,
    update_check_status: Option<String>,
    summary: ScanReportSummary,
}

// Project each record as it is serialized. This avoids allocating a second
// vector of findings and copying each snippet and its metadata.
fn serialize_findings<S: serde::Serializer>(
    records: &[FindingReporterRecord],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.collect_seq(records.iter().map(ToonFindingRecord::from_record))
}

#[derive(Serialize)]
struct ToonFindingRecord<'a> {
    title: &'a str,
    rule_id: &'a str,
    rule_name: &'a str,
    description: &'a str,
    validation_status: &'a str,
    validation_outcome: kingfisher_core::ValidationOutcome,
    path: &'a str,
    line: u32,
    column_start: u32,
    column_end: u32,
    confidence: &'a str,
    entropy: f32,
    language: &'a str,
    fingerprint: &'a str,
    snippet: &'a str,
    validation_response: Option<&'a str>,
    encoding: Option<&'a str>,
    validate_command: Option<&'a str>,
    revoke_command: Option<&'a str>,
    blast_radius_command: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    git_repository_id: Option<&'a serde_json::Value>,
    git_repository_url: Option<&'a str>,
    git_commit_id: Option<&'a str>,
    git_commit_url: Option<&'a str>,
    git_author_name: Option<&'a str>,
    git_author_email: Option<&'a str>,
    git_committer_name: Option<&'a str>,
    git_committer_email: Option<&'a str>,
    git_file_url: Option<&'a str>,
}

impl<'a> ToonFindingRecord<'a> {
    fn from_record(record: &'a FindingReporterRecord) -> Self {
        let git = record.finding.git_metadata.as_ref();

        Self {
            title: &record.rule.title,
            rule_id: &record.rule.id,
            rule_name: &record.rule.name,
            description: &record.rule.description,
            validation_status: &record.finding.validation.status,
            validation_outcome: record.finding.validation.outcome,
            path: &record.finding.path,
            line: record.finding.line,
            column_start: record.finding.column_start,
            column_end: record.finding.column_end,
            confidence: &record.finding.confidence,
            entropy: record.finding.entropy.parse().unwrap_or_default(),
            language: &record.finding.language,
            fingerprint: &record.finding.fingerprint,
            snippet: &record.finding.snippet,
            validation_response: non_empty(&record.finding.validation.response),
            encoding: record.finding.encoding.as_deref(),
            validate_command: record.finding.validate_command.as_deref(),
            revoke_command: record.finding.revoke_command.as_deref(),
            blast_radius_command: record.finding.blast_radius_command.as_deref(),
            git_repository_id: git.and_then(|git| git.get("repository_id")),
            git_repository_url: json_string(git, &["repository_url"]),
            git_commit_id: json_string(git, &["commit", "id"]),
            git_commit_url: json_string(git, &["commit", "url"]),
            git_author_name: json_string(git, &["commit", "author", "name"]),
            git_author_email: json_string(git, &["commit", "author", "email"]),
            git_committer_name: json_string(git, &["commit", "committer", "name"]),
            git_committer_email: json_string(git, &["commit", "committer", "email"]),
            git_file_url: json_string(git, &["file", "url"]),
        }
    }
}

fn json_string<'a>(value: Option<&'a serde_json::Value>, path: &[&str]) -> Option<&'a str> {
    let mut current = value?;
    for segment in path {
        current = current.get(*segment)?;
    }
    current.as_str().and_then(non_empty)
}

fn non_empty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

impl DetailsReporter {
    pub(super) fn toon_format_dyn(
        &self,
        writer: &mut dyn std::io::Write,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        let envelope = self.build_report_records(args)?;
        let metadata =
            self.build_report_metadata(args, &envelope.findings, envelope.access_map.as_ref());
        let payload = ToonReportEnvelope {
            schema: "kingfisher.toon.v1",
            scan: ToonScanMetadata {
                generated_at: metadata.generated_at,
                scan_timestamp: metadata.scan_timestamp,
                target: metadata.target,
                kingfisher_version: metadata.kingfisher_version,
                latest_version_available: metadata.latest_version_available,
                update_check_status: metadata.update_check_status,
                summary: metadata.summary,
            },
            findings: envelope.findings,
            access_map: envelope.access_map.as_ref().map(|entries| {
                serde_json::Value::Array(entries.iter().map(AccessMapEntry::to_json).collect())
            }),
            audit: envelope.audit.as_ref().map(crate::scan_audit::ScanAuditManifest::to_json),
        };

        write!(writer, "{}", crate::toon::encode_llm_friendly(&payload)?)?;
        writeln!(writer)?;
        Ok(())
    }

    pub fn toon_format<W: std::io::Write>(
        &self,
        mut writer: W,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        self.toon_format_dyn(&mut writer, args)
    }
}

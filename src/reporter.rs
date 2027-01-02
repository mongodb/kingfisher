use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::Result;
#[cfg(test)]
use http::StatusCode;
use kingfisher_core::json_de::JsonObj;
use kingfisher_core::url::Url;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
#[cfg(feature = "schemars")]
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

use crate::{
    access_map::{
        AccessSummary, AccessTokenDetails, PermissionSummary, ProviderMetadata, ResourceExposure,
        RoleBinding,
    },
    alerts::AlertAccessMapEntry,
    blob::BlobMetadata,
    bstring_escape::Escaped,
    cli,
    cli::global::GlobalArgs,
    finding_data, findings_store,
    matcher::{Match, compute_finding_fingerprint},
    origin::{Origin, OriginSet},
    rules::rule::Confidence,
    validation_body::{self, ValidationResponseBody},
};
mod bson_format;
mod commands;
use commands::{
    BlastRadiusCommandContext, build_blast_radius_command, build_revoke_command_for_rule,
    build_validate_command_for_rule, extract_akid_from_validation_body, with_rule_loading,
};
mod html_format;
mod json_format;
mod pretty_format;
mod sarif_format;
pub mod styles;
mod toon_format;
use std::io::IsTerminal;

use styles::{StyledObject, Styles};

use crate::{
    cli::commands::output::ReportOutputFormat,
    location::SourceSpan,
    origin::{GitRepoOrigin, get_repo_url},
};

fn display_rule_id(rule_id: &str) -> String {
    rule_id
        .strip_prefix("betterleaks.")
        .or_else(|| rule_id.strip_prefix("veles."))
        .unwrap_or(rule_id)
        .to_string()
}

fn finding_title(rule_id: &str) -> String {
    format!("{} => [{}]", display_rule_id(rule_id).to_uppercase(), rule_id.to_uppercase())
}

/// Validation also stores endpoint configuration in the capture map for
/// follow-up actions. Only expose an endpoint when the rule or match uses it.
fn report_dependent_captures(m: &Match) -> BTreeMap<String, String> {
    use crate::provider_endpoints::{endpoint_var_names, is_reserved_trusted_endpoint_var};
    use kingfisher_scanner::validation::http_validation::is_validation_endpoint_var;

    let inputs = std::cell::LazyCell::new(|| commands::rule_input_vars(m.rule.syntax()));
    kingfisher_core::collect_btree_map(
        m.dependent_captures
            .iter()
            .filter(|(name, _)| {
                let name = name.as_str();
                if name.starts_with("__BETTERLEAKS_") || is_validation_endpoint_var(name) {
                    return false;
                }
                if !endpoint_var_names().contains(&name) || inputs.contains(name) {
                    return true;
                }
                // Non-reserved names can also be genuine named regex captures.
                !is_reserved_trusted_endpoint_var(name)
                    && m.groups.captures.iter().any(|capture| {
                        capture.name.is_some_and(|key| key.eq_ignore_ascii_case(name))
                    })
            })
            .map(|(name, value)| (name.clone(), value.clone())),
    )
}

fn is_sensitive_arg_key(key: &str) -> bool {
    let normalized = key.trim_start_matches('-').to_ascii_lowercase();
    let exact = [
        "arg",
        "var",
        "token",
        "secret",
        "password",
        "pass",
        "key",
        "api-key",
        "apikey",
        "auth",
        "oauth-token",
        "pat",
        "credential",
        "credentials",
    ];
    if exact.iter().any(|candidate| *candidate == normalized) {
        return true;
    }

    let contains =
        ["token", "secret", "password", "apikey", "api-key", "auth", "credential", "webhook"];
    contains.iter().any(|candidate| normalized.contains(candidate))
}

fn sanitize_command_line_args(args: &[String]) -> Vec<String> {
    let mut sanitized = Vec::with_capacity(args.len());
    let mut redact_next = false;

    for arg in args {
        if redact_next {
            sanitized.push("***REDACTED***".to_string());
            redact_next = false;
            continue;
        }

        let Some(stripped) = arg.strip_prefix('-') else {
            sanitized.push(arg.clone());
            continue;
        };

        if stripped.is_empty() {
            sanitized.push(arg.clone());
            continue;
        }

        let key_value_split = arg.split_once('=');
        if let Some((key, _)) = key_value_split {
            if is_sensitive_arg_key(key) {
                sanitized.push(format!("{key}=***REDACTED***"));
            } else {
                sanitized.push(arg.clone());
            }
            continue;
        }

        if is_sensitive_arg_key(arg) {
            sanitized.push(arg.clone());
            redact_next = true;
            continue;
        }

        sanitized.push(arg.clone());
    }

    sanitized
}

fn format_validation_response(validation_body: &str, redact: bool, full_response: bool) -> String {
    if redact {
        // Validation errors can include a rendered request URL, whose query
        // string may contain the finding's secret. Redact the entire body so
        // report formats cannot expose it through an error path.
        return crate::util::redact_value(validation_body);
    }

    if full_response {
        return validation_body.to_string();
    }

    const MAX_RESPONSE_LENGTH: usize = 512;
    if validation_body.chars().take(MAX_RESPONSE_LENGTH + 1).count() <= MAX_RESPONSE_LENGTH {
        return validation_body.to_string();
    }

    // Betterleaks bodies sort JSON keys, placing potentially large metadata before
    // the result. Keep that result visible in a bounded human-readable preview.
    let summary_first = serde_json::from_slice::<serde_json::Value>(validation_body.as_bytes())
        .ok()
        .and_then(|mut body| {
            let fields = body.as_object_mut()?;
            let result = fields.remove("result")?;
            if !matches!(
                result.as_str(),
                Some("valid" | "invalid" | "unknown" | "skipped" | "revoked")
            ) {
                return None;
            }
            let result = serde_json::to_string(&result).ok()?;
            if fields.is_empty() {
                Some(format!("{{\"result\":{result}}}"))
            } else {
                let rest = serde_json::to_string(fields).ok()?;
                Some(format!("{{\"result\":{result},{}", &rest[1..]))
            }
        });
    let mut chars = summary_first.as_deref().unwrap_or(validation_body).chars();
    let truncated_body: String = chars.by_ref().take(MAX_RESPONSE_LENGTH).collect();
    let ellipsis = if chars.next().is_some() { "..." } else { "" };
    format!("{truncated_body}{ellipsis}")
}

// Encode URL path delimiters and literal percent signs, but preserve directory separators.
const BLOB_PATH_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'|');

const BITBUCKET_FRAGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'|');

const AZURE_QUERY_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'|');

/// GitHub gist file anchors lowercase filenames, collapse runs of non-alphanumeric
/// characters (except `_`) to `-`, and omit leading/trailing separators.
fn gist_file_anchor(file_path: &str) -> String {
    let normalized = file_path.replace('\\', "/");
    let name = normalized.rsplit('/').next().unwrap_or(normalized.as_str());
    let slug = name
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("-");
    format!("file-{slug}")
}

pub(crate) fn build_git_urls(
    repo_url: &str,
    commit_id: &str,
    file_path: &str,
    line: usize,
) -> (String, String, String) {
    let repo_url = repo_url.trim_end_matches('/');
    let mut repository_url = repo_url.to_string();
    let mut commit_url = format!("{repo_url}/commit/{commit_id}");
    let encoded_path = utf8_percent_encode(file_path, BLOB_PATH_ENCODE_SET);
    let mut file_url = format!("{repo_url}/blob/{commit_id}/{encoded_path}#L{line}");

    if let Ok(parsed) = Url::parse(repo_url) {
        let scheme = parsed.scheme();
        let host = parsed.host_str().unwrap_or_default();
        let segments: Vec<&str> = parsed
            .path_segments()
            .map(|segments| segments.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();

        let format_anchor = |path: &str| {
            let normalized = path.replace('\\', "/");
            utf8_percent_encode(normalized.trim_start_matches('/'), BITBUCKET_FRAGMENT_ENCODE_SET)
                .to_string()
        };

        if host.eq_ignore_ascii_case("gist.github.com") {
            // Gists do not use /blob/ or /commit/ paths. Point at the revision
            // page and use GitHub's #file-...-L{line} fragment for the match.
            repository_url = repo_url.to_string();
            commit_url = format!("{repo_url}/{commit_id}");
            let anchor = gist_file_anchor(file_path);
            if line > 0 {
                file_url = format!("{repo_url}/{commit_id}#{anchor}-L{line}");
            } else {
                file_url = format!("{repo_url}/{commit_id}#{anchor}");
            }
        } else if host.eq_ignore_ascii_case("bitbucket.org") {
            let joined = segments.join("/");
            let base = if joined.is_empty() {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}/{joined}")
            };
            let anchor = format_anchor(file_path);
            repository_url = base.clone();
            commit_url = format!("{base}/commits/{commit_id}");
            file_url = format!("{base}/commits/{commit_id}#L{anchor}F{line}");
        } else if host.contains("bitbucket") {
            if segments.len() >= 3 && segments[0].eq_ignore_ascii_case("scm") {
                let project = segments[1];
                let repo = segments[2];
                let base = format!("{scheme}://{host}/projects/{project}/repos/{repo}");
                let anchor = format_anchor(file_path);
                repository_url = base.clone();
                commit_url = format!("{base}/commits/{commit_id}");
                file_url = format!("{base}/commits/{commit_id}#L{anchor}F{line}");
            }
        } else if host.eq_ignore_ascii_case("dev.azure.com") || host.ends_with(".visualstudio.com")
        {
            let normalized = file_path.replace('\\', "/");
            let trimmed = normalized.trim_start_matches('/');
            let encoded_path = utf8_percent_encode(trimmed, AZURE_QUERY_ENCODE_SET).to_string();
            repository_url = repo_url.to_string();
            commit_url = format!("{repo_url}/commit/{commit_id}");
            if line > 0 {
                file_url =
                    format!("{repo_url}/commit/{commit_id}?path=/{}&line={line}", encoded_path);
            } else {
                file_url = format!("{repo_url}/commit/{commit_id}?path=/{}", encoded_path);
            }
        }
    }

    (repository_url, commit_url, file_url)
}

pub fn run(
    global_args: &GlobalArgs,
    ds: Arc<Mutex<findings_store::FindingsStore>>,
    args: &cli::commands::scan::ScanArgs,
    audit_context: Option<ScanAuditContext>,
) -> Result<()> {
    let writer = args.output_args.get_writer()?;
    run_with_writer(global_args, ds, args, audit_context, writer)
}

/// Same as [`run`], but writes into a caller-provided `Write` instead of
/// constructing one from `args.output_args`. Useful when the caller wants
/// to render into an in-memory buffer first (e.g. so a stdout lock can be
/// held only around the final atomic emit, not around the report's CPU
/// work).
pub fn run_with_writer<W: std::io::Write>(
    global_args: &GlobalArgs,
    ds: Arc<Mutex<findings_store::FindingsStore>>,
    args: &cli::commands::scan::ScanArgs,
    audit_context: Option<ScanAuditContext>,
    writer: W,
) -> Result<()> {
    global_args.use_color(std::io::stdout());
    let stdout_is_tty = std::io::stdout().is_terminal();
    let use_color = stdout_is_tty && !args.output_args.has_output();
    let styles = Styles::new(use_color);

    let ds_clone = Arc::clone(&ds);
    let reporter = DetailsReporter {
        datastore: ds_clone,
        styles,
        validation_filter: args.effective_validation_filter(),
        audit_context,
    };
    reporter.report(args.output_args.format, writer, args)
}
pub struct DetailsReporter {
    pub datastore: Arc<Mutex<findings_store::FindingsStore>>,
    pub styles: Styles,
    pub validation_filter: cli::commands::scan::ValidationFilter,
    pub audit_context: Option<ScanAuditContext>,
}

/// Apply the same validation policy to report rows and the scan exit status.
pub fn filtered_validation_outcome(
    finding: &Match,
    filter: cli::commands::scan::ValidationFilter,
) -> Option<kingfisher_core::ValidationOutcome> {
    use cli::commands::scan::ValidationFilter;

    let outcome = if finding.rule.syntax().is_authoritative() {
        finding.validation_outcome
    } else {
        kingfisher_core::ValidationOutcome::NotAttempted
    };
    match filter {
        ValidationFilter::All => Some(outcome),
        ValidationFilter::Active => outcome.is_verified_active().then_some(outcome),
        ValidationFilter::Actionable => outcome.is_actionable().then_some(outcome),
    }
}

#[derive(Clone, Debug)]
pub struct ScanAuditContext {
    pub scan_timestamp: Option<String>,
    pub scan_duration_seconds: Option<f64>,
    pub rules_applied: Option<usize>,
    pub successful_validations: Option<usize>,
    pub failed_validations: Option<usize>,
    pub skipped_validations: Option<usize>,
    pub blobs_scanned: Option<u64>,
    pub bytes_scanned: Option<u64>,
    pub running_version: Option<String>,
    pub latest_version: Option<String>,
    pub update_check_status: Option<String>,
    pub pre_commit_files: bool,
}

impl DetailsReporter {
    pub fn extract_git_metadata(
        &self,
        prov: &GitRepoOrigin,
        source_span: &SourceSpan,
    ) -> Option<serde_json::Value> {
        let repo_url = self
            .repo_artifact_url(prov.repo_path.as_ref())
            .or_else(|| get_repo_url(&prov.repo_path).ok().map(|url| url.to_string()))
            .and_then(|raw| {
                // Local origin URLs can embed clone credentials even though
                // explicit GitUrl inputs cannot. Never copy those into reports.
                let mut url = Url::parse(&raw).ok()?;
                if url.host_str().is_none() || !matches!(url.scheme(), "http" | "https") {
                    return None;
                }
                url.set_username("").ok()?;
                url.set_password(None).ok()?;
                url.set_query(None);
                url.set_fragment(None);
                Some(url.to_string())
            });
        let repository_id = repo_url
            .as_deref()
            .and_then(|url| self.datastore.lock().ok().and_then(|ds| ds.repo_id(url)));
        let repo_url = repo_url.map(|url| url.trim_end_matches(".git").to_string());
        if let Some(cs) = &prov.first_commit {
            let cmd = &cs.commit_metadata;
            let commit_id = cmd.commit_id.to_string();
            let atime = jiff::Timestamp::from_second(cmd.committer_timestamp.seconds)
                .ok()
                .and_then(|ts| {
                    jiff::tz::Offset::from_seconds(cmd.committer_timestamp.offset).ok().map(
                        |offset| {
                            let dt = ts.to_zoned_datetime(jiff::tz::TimeZone::fixed(offset));
                            format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day())
                        },
                    )
                })
                .unwrap_or_else(|| cmd.committer_timestamp.seconds.to_string());

            let mut git_metadata = serde_json::json!({
                "commit": {
                    "id": commit_id,
                    "date": atime,
                    "committer": {
                        "name": &cmd.committer_name,
                        "email": &cmd.committer_email,
                    },
                    "author": cmd.author_name.as_ref().or(cmd.author_email.as_ref()).map(|_| serde_json::json!({
                        "name": &cmd.author_name,
                        "email": &cmd.author_email,
                    })),
                },
                "file": {
                    "path": &cs.blob_path,
                    "git_command": format!(
                        "git -C {} show {}:{}",
                        prov.repo_path.display(),
                        cmd.commit_id,
                        &cs.blob_path
                    )
                }
            });
            if let Some(repo_url) = repo_url {
                let (repository_url, commit_url, file_url) =
                    build_git_urls(&repo_url, &commit_id, &cs.blob_path, source_span.start.line);
                git_metadata["repository_url"] = serde_json::json!(repository_url);
                git_metadata["commit"]["url"] = serde_json::json!(commit_url);
                git_metadata["file"]["url"] = serde_json::json!(file_url);
            }
            if let Some(id) = repository_id {
                git_metadata["repository_id"] = serde_json::json!(id);
            }
            Some(git_metadata)
        } else {
            // Repository identity does not depend on collecting commit metadata.
            let mut metadata = serde_json::json!({"repository_url": repo_url?});
            if let Some(id) = repository_id {
                metadata["repository_id"] = serde_json::json!(id);
            }
            Some(metadata)
        }
    }

    /// The path of a file downloaded by a Jira or Confluence scan, relative to the download
    /// folder and with `/` separators; `None` for anything else.
    fn path_within_download(&self, path: &std::path::Path) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        let relative = path.strip_prefix(ds.atlassian_root()).ok()?;
        let first = relative.components().next()?.as_os_str();
        if first != "jira_issues" && first != "confluence_pages" {
            return None;
        }
        let parts: Vec<_> =
            relative.components().map(|part| part.as_os_str().to_string_lossy()).collect();
        Some(parts.join("/"))
    }

    /// If the given file path corresponds to a Jira issue downloaded to disk,
    /// return the online Jira URL for that issue.
    fn jira_issue_url(
        &self,
        path: &std::path::Path,
        args: &cli::commands::scan::ScanArgs,
    ) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        // Behind the Atlassian API gateway the site address was resolved while fetching.
        let jira_url = match ds.jira_site_url() {
            Some(site) => site.to_owned(),
            None => args
                .input_specifier_args
                .jira_url
                .as_ref()?
                .as_str()
                .trim_end_matches('/')
                .to_owned(),
        };
        let jira_dir = ds.atlassian_root().join("jira_issues");
        if path.starts_with(&jira_dir) {
            let relative = path.strip_prefix(&jira_dir).ok()?;
            let mut components = relative.components();
            let key = if components.clone().count() > 1 {
                components
                    .next()
                    .and_then(|component| component.as_os_str().to_str())
                    .filter(|segment| !segment.is_empty())
                    .map(std::borrow::Cow::from)
            } else {
                None
            }
            .or_else(|| path.file_stem().map(|stem| stem.to_string_lossy()))?;
            Some(format!("{}/browse/{}", jira_url, key))
        } else {
            None
        }
    }

    fn normalized_finding_fingerprint(m: &Match, origin: &OriginSet) -> u64 {
        // Preserve the historical second-entry fallback for normalized report fingerprints.
        // Validator inputs use a separate key; changing this selection would break baselines.
        let finding_value = m
            .groups
            .captures
            .get(1)
            .or_else(|| m.groups.captures.first())
            .map(|capture| capture.raw_value())
            .unwrap_or("");
        let offset_start = m.location.offset_span.start as u64;
        let offset_end = m.location.offset_span.end as u64;
        let has_file = origin.iter().any(|o| matches!(o, Origin::File(_)));
        let has_git = origin.iter().any(|o| matches!(o, Origin::GitRepo(_)));
        let origin_key = if has_file || has_git { "file_git" } else { "ext" };
        compute_finding_fingerprint(finding_value, origin_key, offset_start, offset_end)
    }

    fn origin_set_contains_git(origin: &OriginSet) -> bool {
        origin.iter().any(|o| matches!(o, Origin::GitRepo(_)))
    }

    fn merge_origins_for_dedup(existing: &mut ReportMatch, incoming: ReportMatch) {
        let existing_has_git = Self::origin_set_contains_git(&existing.origin);
        let incoming_has_git = Self::origin_set_contains_git(&incoming.origin);
        let prefer_git = existing_has_git || incoming_has_git;
        let replace = incoming_has_git && !existing_has_git;
        let mut origins = Vec::new();
        let first = if replace { &incoming.origin } else { &existing.origin };
        for origin in first.iter().chain(incoming.origin.iter()) {
            if (!prefer_git || matches!(origin, Origin::GitRepo(_))) && !origins.contains(origin) {
                origins.push(origin.clone());
            }
        }
        if replace {
            *existing = incoming;
        }
        if let Some(origin_set) = OriginSet::try_from_iter(origins) {
            existing.origin = origin_set;
        }
    }

    /// If the given file path corresponds to a Confluence page downloaded to disk,
    /// return the URL for that page.
    fn confluence_page_url(&self, path: &std::path::Path) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        link_for_path_or_archive(ds.confluence_links(), path).cloned()
    }

    /// If the given path corresponds to a Slack message or file downloaded to disk,
    /// return its permalink.
    fn slack_message_url(&self, path: &std::path::Path) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        ds.slack_links().get(path).cloned()
    }

    fn teams_message_url(&self, path: &std::path::Path) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        ds.teams_links().get(path).cloned()
    }

    fn postman_resource_url(&self, path: &std::path::Path) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        ds.postman_links().get(path).cloned()
    }

    fn repo_artifact_url(&self, path: &std::path::Path) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        ds.repo_links().get(path).cloned()
    }

    fn s3_display_path(&self, path: &std::path::Path) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        for (dir, bucket) in ds.s3_buckets().iter() {
            if path.starts_with(dir) {
                let rel = path.strip_prefix(dir).ok()?;
                return Some(format!("s3://{}/{}", bucket, rel.display()));
            }
        }
        None
    }

    fn docker_display_path(&self, path: &std::path::Path) -> Option<String> {
        let ds = self.datastore.lock().ok()?;
        for (dir, image) in ds.docker_images().iter() {
            if path.starts_with(dir) {
                let rel = path.strip_prefix(dir).ok()?;
                let mut rel_str = rel.display().to_string();
                rel_str = rel_str.replace(".decomp.tar!", ".tar.gz | ");
                rel_str = rel_str.replace(".tar!", ".tar | ");
                rel_str = rel_str.replace('!', " | ");
                return Some(format!("{} | {}", image, rel_str));
            }
        }
        None
    }

    fn process_matches(
        &self,
        validation_filter: cli::commands::scan::ValidationFilter,
        filter_visible: bool,
    ) -> Result<Vec<ReportMatch>> {
        let datastore = self.datastore.lock().unwrap();
        Ok(datastore
            .get_matches()
            .iter()
            .filter(|msg| {
                (!filter_visible || msg.2.visible)
                    && filtered_validation_outcome(&msg.2, validation_filter).is_some()
            })
            .map(|msg| {
                let (origin, blob_metadata, match_item) = &**msg;
                let non_authoritative = !match_item.rule.syntax().is_authoritative();
                let mut sanitized_match = match_item.clone();
                if non_authoritative {
                    sanitized_match.validation_response_body = None;
                    sanitized_match.validation_response_status = 100;
                    sanitized_match.validation_success = false;
                    sanitized_match.validation_outcome =
                        kingfisher_core::ValidationOutcome::NotAttempted;
                }
                let sanitized_validation_body = sanitized_match.validation_response_body.clone();
                let sanitized_validation_status = sanitized_match.validation_response_status;
                let sanitized_validation_success = sanitized_match.validation_success;
                let sanitized_validation_outcome = sanitized_match.validation_outcome;
                ReportMatch {
                    origin: (**origin).clone(),
                    blob_metadata: (**blob_metadata).clone(),
                    m: sanitized_match,
                    comment: None,
                    visible: match_item.visible,
                    match_confidence: match_item.rule.confidence(),
                    validation_response_body: sanitized_validation_body,
                    validation_response_status: sanitized_validation_status,
                    validation_success: sanitized_validation_success,
                    validation_outcome: sanitized_validation_outcome,
                }
            })
            .collect())
    }

    pub fn get_filtered_matches(&self, include_hidden_findings: bool) -> Result<Vec<ReportMatch>> {
        self.process_matches(self.validation_filter, !include_hidden_findings)
    }

    pub fn get_unfiltered_matches(
        &self,
        validation_filter: Option<cli::commands::scan::ValidationFilter>,
    ) -> Result<Vec<ReportMatch>> {
        self.process_matches(validation_filter.unwrap_or(self.validation_filter), false)
    }

    pub fn deduplicate_matches(
        &self,
        matches: Vec<ReportMatch>,
        no_dedup: bool,
    ) -> Vec<ReportMatch> {
        if no_dedup {
            return matches;
        }

        use std::collections::{HashMap, hash_map::Entry};
        let mut by_fp = HashMap::new();

        for rm in matches {
            let m = &rm.m;
            let dependencies = (!m.dependent_captures.is_empty()
                || !m.ambiguous_dependencies.is_empty()
                || !m.dependency_candidates.is_empty())
            .then(|| {
                let mut hasher = blake3::Hasher::new();
                crate::findings_store::update_dependency_maps_hash(
                    &mut hasher,
                    &m.dependent_captures,
                    &m.ambiguous_dependencies,
                    &m.dependency_candidates,
                );
                *hasher.finalize().as_bytes()
            });
            let repository = if Self::origin_set_contains_git(&rm.origin) {
                self.datastore.lock().ok().and_then(|ds| ds.repository_dedup_scope(&rm.origin))
            } else {
                None
            };
            let key = (
                Self::normalized_finding_fingerprint(m, &rm.origin),
                m.rule.id().to_string(),
                dependencies,
                repository,
            );
            match by_fp.entry(key) {
                Entry::Occupied(mut existing) => {
                    Self::merge_origins_for_dedup(existing.get_mut(), rm);
                }
                Entry::Vacant(slot) => {
                    slot.insert(rm);
                }
            }
        }
        by_fp.into_values().collect()
    }

    fn output_sort_path(origin: &Origin) -> Cow<'_, str> {
        match origin {
            Origin::GitRepo(_) => origin.full_path().map(|path| {
                Cow::Owned(
                    path.into_os_string()
                        .into_string()
                        .unwrap_or_else(|path| path.to_string_lossy().into_owned()),
                )
            }),
            _ => origin.blob_path().map(Path::to_string_lossy),
        }
        .unwrap_or_default()
    }

    fn matches_for_output(&self, args: &cli::commands::scan::ScanArgs) -> Result<Vec<ReportMatch>> {
        let mut matches = self.get_filtered_matches(args.include_hidden_findings)?;
        if !args.no_dedup {
            matches = self.deduplicate_matches(matches, false);
        } else if matches.iter().any(|rm| rm.origin.len() > 1) {
            let mut expanded = Vec::new();
            for rm in matches {
                if rm.origin.len() > 1 {
                    for origin in rm.origin.iter() {
                        let mut single = rm.clone();
                        single.origin = OriginSet::new(origin.clone(), Vec::new());
                        expanded.push(single);
                    }
                } else {
                    expanded.push(rm);
                }
            }
            matches = expanded;
        }
        crate::util::sort_stable_by(&mut matches, |a, b| {
            Self::output_sort_path(a.origin.first())
                .cmp(&Self::output_sort_path(b.origin.first()))
                .then_with(|| {
                    let first = a.m.location.resolved_source_span().start;
                    let second = b.m.location.resolved_source_span().start;
                    (first.line, first.column).cmp(&(second.line, second.column))
                })
        });
        Ok(matches)
    }

    pub fn build_finding_record(
        &self,
        rm: &ReportMatch,
        args: &cli::commands::scan::ScanArgs,
    ) -> FindingReporterRecord {
        let source_span = rm.m.location.resolved_source_span();
        let line_num = source_span.start.line;

        // Prefer the named TOKEN capture (when present) for display + validate/revoke commands.
        // This avoids cases like Modal CLI pairs where capture(0) is an ID and TOKEN is the secret.
        let snippet_capture =
            rm.m.groups
                .captures
                .iter()
                .find(|c| c.name.map(|n| n.eq_ignore_ascii_case("TOKEN")).unwrap_or(false))
                .or_else(|| rm.m.groups.captures.first());

        // Get raw snippet value (for revoke/validate command) and display snippet (for output)
        let (raw_snippet, snippet) = if let Some(capture) = snippet_capture {
            let raw = capture.raw_value().to_string();
            let displayed = capture.display_value();
            (raw, Escaped(displayed.as_ref().as_bytes()).to_string())
        } else {
            (String::new(), String::new())
        };

        let validation_status = if rm.validation_outcome
            == kingfisher_core::ValidationOutcome::Skipped
            && validation_body::as_str(&rm.validation_response_body)
                .starts_with("(skip list entry)")
        {
            "Canary Token (Skipped)".to_string()
        } else {
            rm.validation_outcome.display_name().to_string()
        };

        let raw_validation_body = validation_body::as_str(&rm.validation_response_body);
        let sanitized_local_body = match rm.m.rule.syntax().validation.as_ref() {
            Some(crate::rules::Validation::Ethereum(kind)) => {
                kingfisher_scanner::validation::ethereum::sanitized_report_body(
                    *kind,
                    rm.validation_outcome,
                    raw_validation_body,
                )
            }
            _ => Some(raw_validation_body.to_string()),
        };
        const SANITIZATION_FAILURE_PLACEHOLDER: &str =
            "[validation response omitted: local evidence failed sanitization]";
        let response_body = format_validation_response(
            sanitized_local_body.as_deref().unwrap_or(SANITIZATION_FAILURE_PLACEHOLDER),
            args.redact,
            args.full_validation_response,
        );

        let git_metadata_val = rm
            .origin
            .iter()
            .filter_map(|origin| {
                if let Origin::GitRepo(e) = origin {
                    self.extract_git_metadata(e, &source_span)
                } else {
                    None
                }
            })
            .map(|mut metadata| {
                if !args.input_specifier_args.commit_metadata
                    && let Some(commit) = metadata.get_mut("commit").and_then(|v| v.as_object_mut())
                {
                    // Path selection may require full traversal metadata internally. Preserve
                    // repository/file links and IDs, while respecting the reporting opt-out.
                    for field in ["date", "committer", "author"] {
                        commit.remove(field);
                    }
                }
                metadata
            })
            .next();

        let file_path = rm
            .origin
            .iter()
            .find_map(|origin| self.origin_display_path(origin, args))
            .or_else(|| {
                rm.origin.iter().find_map(|origin| {
                    origin
                        .blob_path()
                        .map(|p| p.display().to_string())
                        .and_then(Self::non_empty_string)
                })
            })
            .or_else(|| self.git_object_fallback_path(rm))
            .unwrap_or_else(|| format!("blob:{}", rm.blob_metadata.id.hex()));

        let source_file = if file_path.starts_with("http") {
            rm.origin.iter().find_map(|origin| match origin {
                Origin::File(e) => self.path_within_download(&e.path),
                _ => None,
            })
        } else {
            None
        };

        // Only a match read directly from a plain file can be mapped back to its source line;
        // decoded (base64), git-history, and extracted-archive content cannot.
        let local_file = if rm.m.is_base64 {
            None
        } else {
            rm.origin.iter().find_map(|origin| match origin {
                Origin::File(e) => Some(e.path.as_ref().clone()),
                _ => None,
            })
        };

        // Generate validate/revoke/blast-radius commands only if not redacting (they contain the secret)
        let (validate_command, revoke_command, blast_radius_command) = if args.redact
            || !rm.m.ambiguous_dependencies.is_empty()
        {
            (None, None, None)
        } else {
            // Try to find AKID from captures (for AWS)
            let akid_from_captures: Option<String> =
                rm.m.groups
                    .captures
                    .iter()
                    .find(|c| c.name == Some("AKID") || c.name == Some("akid"))
                    .map(|c| c.raw_value().to_string());

            // Try to extract AKID from validation response body (fallback for AWS)
            let akid_from_body = extract_akid_from_validation_body(&rm.validation_response_body);

            // Generate validate command for findings with validation support
            let validate_cmd = if rm.m.rule.syntax().validation.is_some() {
                // Merge dependent captures with named regex captures so the generated command is runnable.
                // (E.g., Modal needs TOKEN_ID, which is a named capture on the same rule.)
                let mut merged_vars = rm.m.dependent_captures.clone();
                for cap in rm.m.groups.captures.iter() {
                    let Some(name) = cap.name else { continue };
                    if name.eq_ignore_ascii_case("TOKEN")
                        || kingfisher_scanner::validation::http_validation::is_validation_endpoint_var(&name.to_uppercase()) {
                        continue;
                    }
                    merged_vars
                        .entry(name.to_uppercase())
                        .or_insert_with(|| cap.raw_value().to_string());
                }

                build_validate_command_for_rule(
                    rm.m.rule.syntax(),
                    &raw_snippet,
                    &merged_vars,
                    akid_from_captures.as_deref(),
                    akid_from_body.as_deref(),
                )
            } else {
                None
            };

            let blast_radius_cmd = rm.m.rule.syntax().validation.as_ref().and_then(|validation| {
                let mut merged_vars = rm.m.dependent_captures.clone();
                for cap in rm.m.groups.captures.iter() {
                    let Some(name) = cap.name else { continue };
                    if name.eq_ignore_ascii_case("TOKEN")
                        || kingfisher_scanner::validation::http_validation::is_validation_endpoint_var(&name.to_uppercase()) {
                        continue;
                    }
                    merged_vars
                        .entry(name.to_uppercase())
                        .or_insert_with(|| cap.raw_value().to_string());
                }
                build_blast_radius_command(
                    rm.m.rule.id(),
                    validation,
                    crate::validation::is_aws_session_token_rule(&rm.m.rule),
                    &raw_snippet,
                    &BlastRadiusCommandContext {
                        dependent_captures: &merged_vars,
                        akid_from_captures: akid_from_captures.as_deref(),
                        akid_from_validation_body: akid_from_body.as_deref(),
                        rules_path: &args.rules.rules_path,
                        load_builtins: args.rules.load_builtins,
                    },
                )
            });

            // Generate revoke command for active credentials with revocation support
            let revoke_cmd = if rm.validation_outcome.is_verified_active() {
                if let Some(revocation) = rm
                    .m
                    .rule
                    .syntax()
                    .selected_revocation(
                        rm.m.dependent_captures.get("VALIDATION_FALLBACK_ID").map(String::as_str),
                    )
                    .ok()
                    .flatten()
                {
                    // Merge dependent captures with named regex captures so the generated command is runnable.
                    // (Some rules capture required revocation parameters directly in the match.)
                    let mut merged_vars = rm.m.dependent_captures.clone();
                    for cap in rm.m.groups.captures.iter() {
                        let Some(name) = cap.name else { continue };
                        if name.eq_ignore_ascii_case("TOKEN")
                            || kingfisher_scanner::validation::http_validation::is_validation_endpoint_var(&name.to_uppercase()) {
                            continue;
                        }
                        merged_vars
                            .entry(name.to_uppercase())
                            .or_insert_with(|| cap.raw_value().to_string());
                    }
                    build_revoke_command_for_rule(
                        rm.m.rule.syntax(),
                        &revocation,
                        &raw_snippet,
                        &merged_vars,
                        akid_from_captures.as_deref(),
                        akid_from_body.as_deref(),
                    )
                } else {
                    None
                }
            } else {
                None
            };

            (
                with_rule_loading(validate_cmd, &args.rules.rules_path, args.rules.load_builtins),
                with_rule_loading(revoke_cmd, &args.rules.rules_path, args.rules.load_builtins),
                blast_radius_cmd,
            )
        };

        FindingReporterRecord {
            rule: RuleMetadata {
                name: display_rule_id(rm.m.rule.id()),
                id: rm.m.rule.id().to_string(),
                description: rm.m.rule.name().to_string(),
                title: finding_title(rm.m.rule.id()),
            },
            finding: FindingRecordData {
                dependent_captures: if args.redact {
                    BTreeMap::new()
                } else {
                    report_dependent_captures(&rm.m)
                },
                ambiguous_dependencies: rm.m.ambiguous_dependencies.clone(),
                snippet,
                fingerprint: rm.m.finding_fingerprint.to_string(),
                confidence: rm.match_confidence.to_string(),
                entropy: format!("{:.2}", rm.m.calculated_entropy),
                validation: ValidationInfo {
                    outcome: rm.validation_outcome,
                    status: validation_status,
                    response: response_body,
                },
                language: rm
                    .blob_metadata
                    .language
                    .clone()
                    .unwrap_or_else(|| "Unknown".to_string()),
                line: line_num as u32,
                column_start: source_span.start.column as u32,
                column_end: source_span.end.column as u32,
                path: file_path,
                source_file,
                encoding: if rm.m.is_base64 { Some("base64".to_string()) } else { None },
                git_metadata: git_metadata_val,
                validate_command,
                revoke_command,
                blast_radius_command,
                source_region: SourceRegionHint {
                    line_end: source_span.end.line as u32,
                    local_file,
                    matched_value: raw_snippet,
                    utf16_columns: rm.m.utf16_columns,
                },
            },
        }
    }

    fn origin_display_path(
        &self,
        origin: &Origin,
        args: &cli::commands::scan::ScanArgs,
    ) -> Option<String> {
        match origin {
            Origin::File(e) => self
                .repo_artifact_url(&e.path)
                .and_then(Self::non_empty_string)
                .or_else(|| self.jira_issue_url(&e.path, args).and_then(Self::non_empty_string))
                .or_else(|| self.confluence_page_url(&e.path).and_then(Self::non_empty_string))
                .or_else(|| self.slack_message_url(&e.path).and_then(Self::non_empty_string))
                .or_else(|| self.teams_message_url(&e.path).and_then(Self::non_empty_string))
                .or_else(|| self.postman_resource_url(&e.path).and_then(Self::non_empty_string))
                .or_else(|| self.s3_display_path(&e.path).and_then(Self::non_empty_string))
                .or_else(|| self.docker_display_path(&e.path).and_then(Self::non_empty_string))
                .or_else(|| Self::non_empty_string(e.path.display().to_string())),
            Origin::GitRepo(e) => {
                e.first_commit.as_ref().and_then(|c| Self::non_empty_string(c.blob_path.clone()))
            }
            Origin::Extended(e) => {
                e.path().map(|p| p.display().to_string()).and_then(Self::non_empty_string)
            }
        }
    }

    fn git_object_fallback_path(&self, rm: &ReportMatch) -> Option<String> {
        let blob_hex = rm.blob_metadata.id.hex();
        rm.origin.iter().find_map(|origin| {
            if let Origin::GitRepo(repo_origin) = origin {
                let (prefix, suffix) = blob_hex.split_at(2);
                let repo_path = repo_origin.repo_path.as_ref();
                let git_dir_objects = repo_path.join(".git").join("objects");
                let objects_dir = if git_dir_objects.is_dir() {
                    git_dir_objects
                } else {
                    repo_path.join("objects")
                };
                let fallback_path = objects_dir.join(prefix).join(suffix);
                Self::non_empty_string(fallback_path.display().to_string())
            } else {
                None
            }
        })
    }

    fn non_empty_string(value: String) -> Option<String> {
        if value.trim().is_empty() { None } else { Some(value) }
    }

    pub fn build_finding_records(
        &self,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<Vec<FindingReporterRecord>> {
        let matches = self.matches_for_output(args)?;
        Ok(matches.into_iter().map(|rm| self.build_finding_record(&rm, args)).collect())
    }

    pub fn build_report_envelope(
        &self,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<ReportEnvelope> {
        let mut report = self.build_report_records(args)?;
        report.metadata =
            Some(self.build_report_metadata(args, &report.findings, report.access_map.as_ref()));
        Ok(report)
    }

    // JSONL, BSON, SARIF and pretty output don't emit scan metadata. Avoid
    // collecting command-line arguments and recounting findings for them.
    fn build_report_records(&self, args: &cli::commands::scan::ScanArgs) -> Result<ReportEnvelope> {
        let findings = self.build_finding_records(args)?;
        let access_map = self.build_access_map_records(args);
        let audit = self.datastore.lock().unwrap().scan_audit().cloned();
        Ok(ReportEnvelope { findings, access_map, audit, metadata: None })
    }

    fn build_report_metadata(
        &self,
        args: &cli::commands::scan::ScanArgs,
        findings: &[FindingReporterRecord],
        access_map: Option<&Vec<AccessMapEntry>>,
    ) -> ScanReportMetadata {
        let mut active_findings = 0usize;
        let mut inactive_findings = 0usize;
        let mut locally_derived_findings = 0usize;
        let mut invalid_material_findings = 0usize;
        let mut unknown_validation_findings = 0usize;

        for record in findings {
            match record.finding.validation.outcome {
                kingfisher_core::ValidationOutcome::VerifiedActive => active_findings += 1,
                kingfisher_core::ValidationOutcome::VerifiedInactive => inactive_findings += 1,
                kingfisher_core::ValidationOutcome::LocallyDerived => locally_derived_findings += 1,
                kingfisher_core::ValidationOutcome::InvalidMaterial => {
                    invalid_material_findings += 1
                }
                _ => unknown_validation_findings += 1,
            }
        }

        let command_line_args: Vec<String> = std::env::args().collect();
        let sanitized_command_line_args = sanitize_command_line_args(&command_line_args);
        let scan_timestamp = self.audit_context.as_ref().and_then(|ctx| ctx.scan_timestamp.clone());
        let generated_at = generated_at_for_scan_timezone(scan_timestamp.as_deref());
        let scan_timestamp = scan_timestamp.unwrap_or_else(|| generated_at.clone());

        ScanReportMetadata {
            generated_at,
            scan_timestamp,
            target: derive_scan_target(args),
            command_line_args: sanitized_command_line_args,
            kingfisher_version: self
                .audit_context
                .as_ref()
                .and_then(|ctx| ctx.running_version.clone())
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            latest_version_available: self
                .audit_context
                .as_ref()
                .and_then(|ctx| ctx.latest_version.clone()),
            update_check_status: self
                .audit_context
                .as_ref()
                .and_then(|ctx| ctx.update_check_status.clone()),
            summary: ScanReportSummary {
                findings: findings.len(),
                active_findings,
                inactive_findings,
                locally_derived_findings,
                invalid_material_findings,
                unknown_validation_findings,
                access_map_identities: access_map.map_or(0, Vec::len),
                rules_applied: self.audit_context.as_ref().and_then(|ctx| ctx.rules_applied),
                confidence_level: args.confidence.to_string(),
                custom_rules_used: !args.rules.rules_path.is_empty() || !args.rules.load_builtins,
                successful_validations: self
                    .audit_context
                    .as_ref()
                    .and_then(|ctx| ctx.successful_validations),
                failed_validations: self
                    .audit_context
                    .as_ref()
                    .and_then(|ctx| ctx.failed_validations),
                skipped_validations: self
                    .audit_context
                    .as_ref()
                    .and_then(|ctx| ctx.skipped_validations),
                blobs_scanned: self.audit_context.as_ref().and_then(|ctx| ctx.blobs_scanned),
                bytes_scanned: self.audit_context.as_ref().and_then(|ctx| ctx.bytes_scanned),
                scan_duration_seconds: self
                    .audit_context
                    .as_ref()
                    .and_then(|ctx| ctx.scan_duration_seconds),
            },
        }
    }

    pub(crate) fn build_access_map_records(
        &self,
        args: &cli::commands::scan::ScanArgs,
    ) -> Option<Vec<AccessMapEntry>> {
        if !args.access_map {
            return None;
        }

        let ds = self.datastore.lock().unwrap();
        let non_authoritative_fingerprints: BTreeSet<String> = ds
            .get_matches()
            .iter()
            .filter(|message| !message.2.rule.syntax().is_authoritative())
            .map(|message| message.2.finding_fingerprint.to_string())
            .collect();
        let raw_results = ds.access_map_results();

        if raw_results.is_empty() {
            return None;
        }

        let mut entries = Vec::new();
        for mapped in raw_results.iter().filter(|mapped| {
            !mapped
                .finding_fingerprints
                .iter()
                .any(|fingerprint| non_authoritative_fingerprints.contains(fingerprint))
        }) {
            let mut entry = access_map_entry_from_result(&mapped.result);
            entry.finding_fingerprints = mapped.finding_fingerprints.clone();
            entries.push(entry);
        }

        (!entries.is_empty()).then_some(entries)
    }

    #[doc(hidden)]
    pub fn build_alert_access_map_entries(
        &self,
        args: &cli::commands::scan::ScanArgs,
    ) -> Vec<AlertAccessMapEntry> {
        if !args.access_map {
            return Vec::new();
        }

        let ds = self.datastore.lock().unwrap();
        let non_authoritative_fingerprints: BTreeSet<String> = ds
            .get_matches()
            .iter()
            .filter(|message| !message.2.rule.syntax().is_authoritative())
            .map(|message| message.2.finding_fingerprint.to_string())
            .collect();
        ds.access_map_results()
            .iter()
            .filter(|mapped| {
                !mapped
                    .finding_fingerprints
                    .iter()
                    .any(|fingerprint| non_authoritative_fingerprints.contains(fingerprint))
            })
            .map(|mapped| AlertAccessMapEntry {
                finding_fingerprints: mapped.finding_fingerprints.clone(),
                // Report output represents a mapped identity as one resource when the provider
                // returns no child resources, so alert impact follows the same convention.
                impacted_resources: mapped.result.resources.len().max(1),
                mapping_succeeded: mapped.mapping_succeeded,
            })
            .collect()
    }

    fn style_finding_heading<D>(&self, val: D) -> StyledObject<D> {
        self.styles.style_finding_heading.apply_to(val)
    }

    fn style_finding_active_heading<D>(&self, val: D) -> StyledObject<D> {
        self.styles.style_finding_active_heading.apply_to(val)
    }

    fn style_heading<D>(&self, val: D) -> StyledObject<D> {
        self.styles.style_heading.apply_to(val)
    }

    fn style_metadata<D>(&self, val: D) -> StyledObject<D> {
        self.styles.style_metadata.apply_to(val)
    }

    fn style_active_creds<D>(&self, val: D) -> StyledObject<D> {
        self.styles.style_active_creds.apply_to(val)
    }
}

fn normalize_permissions(cloud: &str, permissions: &[String]) -> Vec<String> {
    if cloud.eq_ignore_ascii_case("aws") {
        return Vec::new();
    }

    let mut set = BTreeSet::new();
    for perm in permissions {
        let normalized = perm.trim();
        if !normalized.is_empty() {
            set.insert(normalized.to_string());
        }
    }

    set.into_iter().collect()
}

fn summarize_account(identity: &AccessSummary) -> Option<String> {
    identity
        .account_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| identity.project.clone().filter(|s| !s.trim().is_empty()))
        .or_else(|| identity.tenant.clone().filter(|s| !s.trim().is_empty()))
        .or_else(|| Some(identity.id.clone()).filter(|s| !s.trim().is_empty()))
}

fn format_resource(resource: &ResourceExposure) -> String {
    let name = resource.name.trim();
    if name.is_empty() {
        return resource.resource_type.clone();
    }

    let resource_type = resource.resource_type.trim();
    if resource_type.is_empty() { name.to_string() } else { format!("{}:{}", resource_type, name) }
}
/// A trait for things that can be output as a document.
///
/// This trait is used to factor output-related code, such as friendly handling
/// of buffering, into one place.
pub trait Reportable {
    type Format;
    fn report<W: std::io::Write>(
        &self,
        format: Self::Format,
        writer: W,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()>;
}
impl DetailsReporter {
    fn report_dyn(
        &self,
        format: ReportOutputFormat,
        writer: &mut dyn std::io::Write,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        match format {
            ReportOutputFormat::Pretty => self.pretty_format_dyn(writer, args),
            ReportOutputFormat::Json => self.json_format_dyn(writer, args),
            ReportOutputFormat::Jsonl => self.jsonl_format_dyn(writer, args),
            ReportOutputFormat::Bson => self.bson_format_dyn(writer, args),
            ReportOutputFormat::Toon => self.toon_format_dyn(writer, args),
            ReportOutputFormat::Sarif => self.sarif_format_dyn(writer, args.no_dedup, args),
            ReportOutputFormat::Html => self.html_format_dyn(writer, args),
        }
    }
}

impl Reportable for DetailsReporter {
    type Format = ReportOutputFormat;

    fn report<W: std::io::Write>(
        &self,
        format: Self::Format,
        mut writer: W,
        args: &cli::commands::scan::ScanArgs,
    ) -> Result<()> {
        self.report_dyn(format, &mut writer, args)
    }
}

fn generated_at_for_scan_timezone(scan_timestamp: Option<&str>) -> String {
    if let Some(scan_timestamp) = scan_timestamp
        && let Some((_, offset)) = crate::util::parse_rfc3339_with_offset(scan_timestamp)
    {
        let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::fixed(offset));
        return crate::util::format_zoned_rfc3339(&now);
    }
    crate::util::format_zoned_rfc3339(&jiff::ZonedDateTime::now())
}

fn derive_scan_target(args: &cli::commands::scan::ScanArgs) -> Option<String> {
    let mut targets = Vec::new();
    let input_args = &args.input_specifier_args;

    for path in &input_args.path_inputs {
        targets.push(path.display().to_string());
    }
    for git in &input_args.git_url {
        targets.push(git.to_string());
    }
    if let Some(bucket) = &input_args.s3_bucket {
        targets.push(format!("s3://{bucket}"));
    }
    if let Some(bucket) = &input_args.gcs_bucket {
        targets.push(format!("gcs://{bucket}"));
    }
    for image in &input_args.docker_image {
        targets.push(format!("docker://{image}"));
    }
    for archive in &input_args.docker_archive {
        targets.push(format!("docker-archive://{}", archive.display()));
    }
    if input_args.jira_url.is_some() {
        targets.push("jira".to_string());
    }
    if input_args.confluence_url.is_some() {
        targets.push("confluence".to_string());
    }
    if input_args.slack_query.is_some() {
        targets.push("slack".to_string());
    }

    if targets.is_empty() {
        return None;
    }
    if targets.len() == 1 {
        return targets.pop();
    }
    Some(format!("{} targets", targets.len()))
}

/// A match produced by one of kingfisher's rules.
/// This corresponds to a single location.
#[derive(Clone)]
#[cfg_attr(feature = "schemars", derive(Serialize, JsonSchema))]
pub struct ReportMatch {
    pub origin: OriginSet,

    #[cfg_attr(feature = "schemars", serde(rename = "blob_metadata"))]
    pub blob_metadata: BlobMetadata,

    #[cfg_attr(feature = "schemars", serde(flatten))]
    pub m: Match,

    /// An optional comment assigned to the match
    pub comment: Option<String>,

    /// The confidence level of the match
    pub match_confidence: Confidence,

    /// Whether the match is visible in the output
    pub visible: bool,

    /// Validation Body
    #[cfg_attr(
        feature = "schemars",
        serde(
            default,
            serialize_with = "validation_body::serialize",
            deserialize_with = "validation_body::deserialize"
        )
    )]
    #[cfg_attr(feature = "schemars", schemars(schema_with = "validation_body::schema"))]
    pub validation_response_body: ValidationResponseBody,

    /// Validation Status Code
    pub validation_response_status: u16,

    /// Validation Success
    pub validation_success: bool,

    /// Semantic validation outcome used for filtering and reporting.
    pub validation_outcome: kingfisher_core::ValidationOutcome,
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct FindingReporterRecord {
    pub rule: RuleMetadata,
    pub finding: FindingRecordData,
}

impl FindingReporterRecord {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.val("rule", self.rule.to_json());
        o.val("finding", self.finding.to_json());
        o.into_value()
    }
}

impl Serialize for FindingReporterRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AccessMapEntry {
    pub provider: String,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub account: Option<String>,
    pub groups: Vec<AccessMapResourceGroup>,
    /// Direct and reachable roles associated with the credential.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub roles: Vec<RoleBinding>,
    #[cfg_attr(feature = "schemars", serde(default))]
    pub token_details: Option<AccessTokenDetails>,
    #[cfg_attr(feature = "schemars", serde(default))]
    pub provider_metadata: Option<ProviderMetadata>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub fingerprint: Option<String>,
    /// Permissions classified by severity (admin / privilege_escalation / risky / read_only).
    /// Same shape as PermissionSummary; aggregated across all groups for this identity.
    /// Absent when the underlying provider didn't classify (e.g., imported reports).
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub permissions_by_severity: Option<PermissionSummary>,
    /// Discriminator context to tell duplicate-named identities apart in the UI.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub context: Option<AccessIdentityContext>,
    /// Fingerprints of the scan findings that share this credential.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub finding_fingerprints: Vec<String>,
}

impl AccessMapEntry {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("provider", &self.provider);
        o.opt_str("account", self.account.as_deref());
        o.vals("groups", self.groups.iter().map(AccessMapResourceGroup::to_json).collect());
        o.nonempty_vals("roles", self.roles.iter().map(RoleBinding::to_json).collect());
        o.opt_val_null(
            "token_details",
            self.token_details.as_ref().map(AccessTokenDetails::to_json),
        );
        o.opt_val_null(
            "provider_metadata",
            self.provider_metadata.as_ref().map(ProviderMetadata::to_json),
        );
        o.opt_str("fingerprint", self.fingerprint.as_deref());
        o.opt_val(
            "permissions_by_severity",
            self.permissions_by_severity.as_ref().map(PermissionSummary::to_json),
        );
        o.opt_val("context", self.context.as_ref().map(AccessIdentityContext::to_json));
        o.nonempty_strs("finding_fingerprints", &self.finding_fingerprints);
        o.into_value()
    }
}

impl Serialize for AccessMapEntry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Convert a provider result into the access-map shape consumed by report viewers.
pub fn access_map_entry_from_result(result: &crate::access_map::AccessMapResult) -> AccessMapEntry {
    let account = summarize_account(&result.identity);
    let mut grouped: std::collections::HashMap<Vec<String>, Vec<String>> =
        std::collections::HashMap::new();

    if result.resources.is_empty() {
        grouped.insert(Vec::new(), vec![result.identity.id.clone()]);
    } else {
        for resource in &result.resources {
            let resource_name = format_resource(resource);
            let permissions = normalize_permissions(&result.cloud, &resource.permissions);
            grouped.entry(permissions).or_default().push(resource_name);
        }
    }

    let mut groups: Vec<AccessMapResourceGroup> = grouped
        .into_iter()
        .map(|(permissions, mut resources)| {
            kingfisher_core::sort_stable(&mut resources);
            AccessMapResourceGroup { resources, permissions }
        })
        .collect();
    crate::util::sort_stable_by(&mut groups, |a, b| a.resources.cmp(&b.resources));

    let permissions_by_severity =
        if result.permissions.is_empty() { None } else { Some(result.permissions.clone()) };

    AccessMapEntry {
        provider: result.cloud.clone(),
        account,
        groups,
        roles: result.roles.clone(),
        token_details: result.token_details.clone(),
        provider_metadata: result.provider_metadata.clone(),
        fingerprint: result.fingerprint.clone(),
        permissions_by_severity,
        context: AccessIdentityContext::from_summary(&result.identity),
        finding_fingerprints: Vec::new(),
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AccessMapResourceGroup {
    pub resources: Vec<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Vec::is_empty"))]
    pub permissions: Vec<String>,
}

impl AccessMapResourceGroup {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.strs("resources", &self.resources);
        o.nonempty_strs("permissions", &self.permissions);
        o.into_value()
    }
}

impl Serialize for AccessMapResourceGroup {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Optional identity context (project, tenant, account, host) used by the
/// viewer to disambiguate duplicate-named identities.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct AccessIdentityContext {
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub project: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub tenant: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub account_id: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub identity_id: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub access_type: Option<String>,
}

impl AccessIdentityContext {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.opt_str("project", self.project.as_deref());
        o.opt_str("tenant", self.tenant.as_deref());
        o.opt_str("account_id", self.account_id.as_deref());
        o.opt_str("identity_id", self.identity_id.as_deref());
        o.opt_str("access_type", self.access_type.as_deref());
        o.into_value()
    }

    fn from_summary(identity: &AccessSummary) -> Option<Self> {
        let project = identity.project.clone().filter(|s| !s.trim().is_empty());
        let tenant = identity.tenant.clone().filter(|s| !s.trim().is_empty());
        let account_id = identity.account_id.clone().filter(|s| !s.trim().is_empty());
        let id = identity.id.clone();
        let identity_id = if id.trim().is_empty() { None } else { Some(id) };
        let access_type = if identity.access_type.trim().is_empty() {
            None
        } else {
            Some(identity.access_type.clone())
        };

        if project.is_none()
            && tenant.is_none()
            && account_id.is_none()
            && identity_id.is_none()
            && access_type.is_none()
        {
            return None;
        }

        Some(Self { project, tenant, account_id, identity_id, access_type })
    }
}

impl Serialize for AccessIdentityContext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct ReportEnvelope {
    pub findings: Vec<FindingReporterRecord>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub access_map: Option<Vec<AccessMapEntry>>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub audit: Option<crate::scan_audit::ScanAuditManifest>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub metadata: Option<ScanReportMetadata>,
}

impl ReportEnvelope {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.vals("findings", self.findings.iter().map(FindingReporterRecord::to_json).collect());
        o.opt_val(
            "access_map",
            self.access_map
                .as_ref()
                .map(|entries| Value::Array(entries.iter().map(AccessMapEntry::to_json).collect())),
        );
        o.opt_val("audit", self.audit.as_ref().map(crate::scan_audit::ScanAuditManifest::to_json));
        o.opt_val("metadata", self.metadata.as_ref().map(ScanReportMetadata::to_json));
        o.into_value()
    }
}

impl Serialize for ReportEnvelope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct ScanReportMetadata {
    pub generated_at: String,
    pub scan_timestamp: String,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub target: Option<String>,
    pub command_line_args: Vec<String>,
    pub kingfisher_version: String,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub latest_version_available: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub update_check_status: Option<String>,
    pub summary: ScanReportSummary,
}

impl ScanReportMetadata {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("generated_at", &self.generated_at);
        o.str("scan_timestamp", &self.scan_timestamp);
        o.opt_str("target", self.target.as_deref());
        o.strs("command_line_args", &self.command_line_args);
        o.str("kingfisher_version", &self.kingfisher_version);
        o.opt_str("latest_version_available", self.latest_version_available.as_deref());
        o.opt_str("update_check_status", self.update_check_status.as_deref());
        o.val("summary", self.summary.to_json());
        o.into_value()
    }
}

impl Serialize for ScanReportMetadata {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct ScanReportSummary {
    pub findings: usize,
    pub active_findings: usize,
    pub inactive_findings: usize,
    pub locally_derived_findings: usize,
    pub invalid_material_findings: usize,
    pub unknown_validation_findings: usize,
    pub access_map_identities: usize,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub rules_applied: Option<usize>,
    pub confidence_level: String,
    pub custom_rules_used: bool,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub successful_validations: Option<usize>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub failed_validations: Option<usize>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub skipped_validations: Option<usize>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub blobs_scanned: Option<u64>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub bytes_scanned: Option<u64>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub scan_duration_seconds: Option<f64>,
}

impl ScanReportSummary {
    #[inline(never)]
    pub(crate) fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.usize("findings", self.findings);
        o.usize("active_findings", self.active_findings);
        o.usize("inactive_findings", self.inactive_findings);
        o.usize("locally_derived_findings", self.locally_derived_findings);
        o.usize("invalid_material_findings", self.invalid_material_findings);
        o.usize("unknown_validation_findings", self.unknown_validation_findings);
        o.usize("access_map_identities", self.access_map_identities);
        o.opt_usize("rules_applied", self.rules_applied);
        o.str("confidence_level", &self.confidence_level);
        o.bool("custom_rules_used", self.custom_rules_used);
        o.opt_usize("successful_validations", self.successful_validations);
        o.opt_usize("failed_validations", self.failed_validations);
        o.opt_usize("skipped_validations", self.skipped_validations);
        o.opt_u64("blobs_scanned", self.blobs_scanned);
        o.opt_u64("bytes_scanned", self.bytes_scanned);
        o.opt_f64("scan_duration_seconds", self.scan_duration_seconds);
        o.into_value()
    }
}

impl Serialize for ScanReportSummary {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct RuleMetadata {
    /// The display title combining the short and fully qualified rule IDs.
    pub title: String,
    /// The short display ID, with a built-in rule namespace removed.
    pub name: String,
    /// The globally unique rule identifier.
    pub id: String,
    /// The human-readable description declared by the rule.
    pub description: String,
}

impl RuleMetadata {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("title", &self.title);
        o.str("name", &self.name);
        o.str("id", &self.id);
        o.str("description", &self.description);
        o.into_value()
    }
}

impl Serialize for RuleMetadata {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct ValidationInfo {
    pub outcome: kingfisher_core::ValidationOutcome,
    pub status: String,
    pub response: String,
}

impl ValidationInfo {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("outcome", self.outcome.as_str());
        o.str("status", &self.status);
        o.str("response", &self.response);
        o.into_value()
    }
}

impl Serialize for ValidationInfo {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "schemars", derive(JsonSchema))]
pub struct FindingRecordData {
    /// Resolved validation context, omitted from redacted reports.
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "BTreeMap::is_empty"))]
    pub dependent_captures: BTreeMap<String, String>,
    #[cfg_attr(feature = "schemars", serde(default, skip_serializing_if = "BTreeMap::is_empty"))]
    pub ambiguous_dependencies: BTreeMap<String, usize>,
    pub snippet: String,
    pub fingerprint: String,
    pub confidence: String,
    pub entropy: String,
    pub validation: ValidationInfo,
    pub language: String,
    pub line: u32,
    pub column_start: u32,
    pub column_end: u32,
    pub path: String,
    /// For downloaded sources (Jira, Confluence): where the match sits inside the item, relative
    /// to the download folder; a file inside an archive is `<archive>!<member>`, nested archives
    /// repeat the `!`.
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub source_file: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub encoding: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub git_metadata: Option<serde_json::Value>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub validate_command: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub revoke_command: Option<String>,
    #[cfg_attr(feature = "schemars", serde(skip_serializing_if = "Option::is_none"))]
    pub blast_radius_command: Option<String>,
    /// Extra location details used only by the SARIF writer; never serialized, so the
    /// JSON/TOON/BSON wire formats are unchanged.
    #[cfg_attr(feature = "schemars", serde(skip))]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    pub source_region: SourceRegionHint,
}

impl FindingRecordData {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.nonempty_str_map("dependent_captures", &self.dependent_captures);
        o.nonempty_usize_map("ambiguous_dependencies", &self.ambiguous_dependencies);
        o.str("snippet", &self.snippet);
        o.str("fingerprint", &self.fingerprint);
        o.str("confidence", &self.confidence);
        o.str("entropy", &self.entropy);
        o.val("validation", self.validation.to_json());
        o.str("language", &self.language);
        o.u64("line", u64::from(self.line));
        o.u64("column_start", u64::from(self.column_start));
        o.u64("column_end", u64::from(self.column_end));
        o.str("path", &self.path);
        o.opt_str("source_file", self.source_file.as_deref());
        o.opt_str("encoding", self.encoding.as_deref());
        o.opt_val("git_metadata", self.git_metadata.clone());
        o.opt_str("validate_command", self.validate_command.as_deref());
        o.opt_str("revoke_command", self.revoke_command.as_deref());
        o.opt_str("blast_radius_command", self.blast_radius_command.as_deref());
        o.into_value()
    }
}

impl Serialize for FindingRecordData {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// Location details that SARIF needs but the 2.x wire formats do not carry.
#[derive(Clone, Debug, Default)]
pub struct SourceRegionHint {
    /// 1-based line on which the match ends (`column_end` is on this line).
    /// Zero means "same as `line`".
    pub line_end: u32,
    /// A plain on-disk file holding the scanned bytes, when the finding came straight
    /// from one. SARIF uses it to convert byte columns to UTF-16 code units.
    pub local_file: Option<PathBuf>,
    /// The reported (unredacted) value, used to confirm `local_file` still holds the
    /// scanned bytes before trusting it.
    pub matched_value: String,
    /// Precomputed 0-based UTF-16 code-unit `(start, end_exclusive)` columns captured at
    /// match time, used by SARIF when `local_file` is unavailable or modified.
    pub utf16_columns: Option<(u32, u32)>,
}

impl From<finding_data::FindingDataEntry> for ReportMatch {
    fn from(e: finding_data::FindingDataEntry) -> Self {
        let mut match_val = e.match_val;
        let non_authoritative = !match_val.rule.syntax().is_authoritative();
        if non_authoritative {
            match_val.validation_response_body = None;
            match_val.validation_response_status = 100;
            match_val.validation_success = false;
            match_val.validation_outcome = kingfisher_core::ValidationOutcome::NotAttempted;
        }
        let validation_response_body = match_val.validation_response_body.clone();
        let validation_response_status = match_val.validation_response_status;
        let validation_success = match_val.validation_success;
        let validation_outcome = match_val.validation_outcome;
        ReportMatch {
            origin: e.origin,
            blob_metadata: e.blob_metadata,
            m: match_val,
            comment: e.match_comment,
            visible: e.visible,
            match_confidence: e.match_confidence,
            validation_response_body,
            validation_response_status,
            validation_success,
            validation_outcome,
        }
    }
}

/// The link registered for `path`, or for the archive it was extracted from: a file inside an
/// archive is reported as `<archive>!<member>`, and nested archives repeat the `!`.
fn link_for_path_or_archive<'a, S: std::hash::BuildHasher>(
    links: &'a std::collections::HashMap<std::path::PathBuf, String, S>,
    path: &std::path::Path,
) -> Option<&'a String> {
    if let Some(link) = links.get(path) {
        return Some(link);
    }
    let text = path.to_str()?;
    let mut end = text.len();
    while let Some(bang) = text[..end].rfind('!') {
        end = bang;
        if let Some(link) = links.get(std::path::Path::new(&text[..end])) {
            return Some(link);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::git_test_fixture as fixture;

    use super::*;
    use crate::{
        blob::{BlobId, BlobMetadata},
        cli::commands::inputs::{ContentFilteringArgs, InputSpecifierArgs},
        cli::commands::output::OutputArgs,
        cli::commands::scan::{ConfidenceLevel, ScanArgs},
        cli::commands::{
            azure::AzureRepoType,
            bitbucket::{BitbucketAuthArgs, BitbucketRepoType},
            gitea::GiteaRepoType,
            github::{GitCloneMode, GitHistoryMode, GitHubRepoType},
            gitlab::GitLabRepoType,
            rules::{RuleCacheArgs, RuleSpecifierArgs},
        },
        findings_store,
        git_commit_metadata::CommitMetadata,
        location::{Location, OffsetSpan, SourcePoint, SourceSpan},
        matcher::{SerializableCapture, SerializableCaptures},
        origin::{Origin, OriginSet},
        rules::rule::{Confidence, Rule, RuleSyntax},
    };
    use gix::{ObjectId, date::Time};
    use smallvec::SmallVec;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    #[test]
    fn a_file_inside_an_archive_gets_the_link_of_the_archive() {
        let links = std::collections::HashMap::from([
            (PathBuf::from("/t/pages/3-att1-app.zip"), "https://site/att1".to_string()),
            (PathBuf::from("/t/pages/4-att2-a!b.zip"), "https://site/att2".to_string()),
        ]);
        let find = |path: &str| {
            link_for_path_or_archive(&links, std::path::Path::new(path)).map(String::as_str)
        };

        assert_eq!(find("/t/pages/3-att1-app.zip"), Some("https://site/att1"));
        assert_eq!(find("/t/pages/3-att1-app.zip!.env.sample"), Some("https://site/att1"));
        assert_eq!(
            find("/t/pages/3-att1-app.zip!inner.zip!deep/key.pem"),
            Some("https://site/att1")
        );
        // A `!` in the file's own name still resolves, with or without a member.
        assert_eq!(find("/t/pages/4-att2-a!b.zip"), Some("https://site/att2"));
        assert_eq!(find("/t/pages/4-att2-a!b.zip!member"), Some("https://site/att2"));
        assert_eq!(find("/t/pages/other.zip!member"), None);
        assert_eq!(find("/t/pages"), None);
    }

    fn sample_scan_args() -> ScanArgs {
        ScanArgs {
            num_jobs: 1,
            rules: RuleSpecifierArgs::default(),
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
                gitlab_repo_type: GitLabRepoType::All,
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
                max_results: 100,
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
            extra_ignore_comments: Vec::new(),
            content_filtering_args: ContentFilteringArgs {
                path_selection: Default::default(),
                no_limits: false,
                max_file_size_mb: 256.0,
                exclude: Vec::new(),
                exclude_vendor: false,
                exclude_tests: false,
                no_extract_archives: false,
                extraction_depth: 2,
                modified_after: None,
                no_binary: false,
            },
            confidence: ConfidenceLevel::Medium,
            disk_offload: false,
            no_validate: false,
            no_timeouts: false,
            access_map: false,
            blast_radius_options: Default::default(),
            only_valid: false,
            validation_filter: None,
            include_hidden_findings: false,
            min_entropy: None,
            rule_stats: false,
            no_dedup: false,
            view_report: false,
            redact: false,
            no_base64: false,
            turbo: false,
            git_repo_timeout: 1_800,
            audit_log: None,
            output_args: OutputArgs { output: None, format: ReportOutputFormat::Pretty },
            baseline_file: None,
            manage_baseline: false,
            skip_regex: Vec::new(),
            skip_word: Vec::new(),
            skip_aws_account: Vec::new(),
            skip_aws_account_file: None,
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

    fn sample_report_match(
        validation_body: &str,
        validation_status: u16,
        validation_success: bool,
    ) -> (ReportMatch, String) {
        let repo_path = Arc::new(PathBuf::from("/tmp/repo"));
        let commit_metadata = Arc::new(CommitMetadata {
            commit_id: ObjectId::from_hex(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            author_name: None,
            author_email: None,
            committer_name: "Alice".into(),
            committer_email: "alice@exmple.com".into(),
            committer_timestamp: Time::new(0, 0),
        });
        let blob_path = "path/in/history.txt".to_string();
        let origin = OriginSet::new(
            Origin::from_git_repo_with_first_commit(repo_path, commit_metadata, blob_path.clone()),
            vec![],
        );

        let rule = Arc::new(Rule::new(RuleSyntax {
            name: "Test Rule".into(),
            id: "test.rule".into(),
            pattern: ".*".into(),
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
        }));

        let blob_id = BlobId::new(b"blob-data");
        let validation_body_stored = validation_body::from_string(validation_body);
        let report_match = ReportMatch {
            origin,
            blob_metadata: BlobMetadata {
                id: blob_id,
                num_bytes: 42,
                mime_essence: None,
                language: Some("Unknown".into()),
            },
            m: Match {
                location: Location::with_source_span(
                    OffsetSpan { start: 0, end: 10 },
                    Some(SourceSpan {
                        start: SourcePoint { line: 19, column: 0 },
                        end: SourcePoint { line: 19, column: 10 },
                    }),
                ),
                groups: SerializableCaptures {
                    captures: SmallVec::<[SerializableCapture; 2]>::new(),
                },
                blob_id,
                finding_fingerprint: 123,
                rule: Arc::clone(&rule),
                validation_response_body: validation_body_stored.clone(),
                validation_response_status: validation_status,
                validation_success,
                validation_outcome: if validation_success {
                    kingfisher_core::ValidationOutcome::VerifiedActive
                } else if validation_status == StatusCode::PRECONDITION_REQUIRED.as_u16() {
                    kingfisher_core::ValidationOutcome::Skipped
                } else {
                    kingfisher_core::ValidationOutcome::VerifiedInactive
                },
                calculated_entropy: 5.29,
                visible: true,
                is_base64: false,
                dependent_captures: std::collections::BTreeMap::new(),
                ambiguous_dependencies: Default::default(),
                dependency_candidates: Default::default(),
                utf16_columns: None,
            },
            comment: None,
            match_confidence: Confidence::Medium,
            visible: true,
            validation_response_body: validation_body_stored,
            validation_response_status: validation_status,
            validation_success,
            validation_outcome: if validation_success {
                kingfisher_core::ValidationOutcome::VerifiedActive
            } else if validation_status == StatusCode::PRECONDITION_REQUIRED.as_u16() {
                kingfisher_core::ValidationOutcome::Skipped
            } else {
                kingfisher_core::ValidationOutcome::VerifiedInactive
            },
        };

        (report_match, blob_path)
    }

    #[test]
    fn merging_duplicate_origins_keeps_the_git_representative_in_either_order() {
        let (git, _) = sample_report_match("git", StatusCode::OK.as_u16(), true);
        let (mut file, _) = sample_report_match("file", StatusCode::BAD_REQUEST.as_u16(), false);
        file.origin =
            OriginSet::single(Origin::from_file(PathBuf::from("project").join("case.txt")));

        for (mut first, second) in [(git.clone(), file.clone()), (file, git.clone())] {
            DetailsReporter::merge_origins_for_dedup(&mut first, second);
            assert_eq!(first.origin.len(), 1);
            assert_eq!(first.origin.first(), git.origin.first());
            assert_eq!(first.validation_response_status, StatusCode::OK.as_u16());
        }
    }

    fn build_validation_response(
        validation_body: &str,
        redact: bool,
        full_response: bool,
    ) -> String {
        let temp = tempdir().unwrap();
        let datastore =
            Arc::new(Mutex::new(findings_store::FindingsStore::new(temp.path().to_path_buf())));
        let reporter = DetailsReporter {
            datastore,
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };

        let (report_match, _) = sample_report_match(validation_body, StatusCode::OK.as_u16(), true);
        let mut scan_args = sample_scan_args();
        scan_args.redact = redact;
        scan_args.full_validation_response = full_response;

        let record = reporter.build_finding_record(&report_match, &scan_args);
        record.finding.validation.response
    }

    #[test]
    fn validation_filters_use_semantic_outcomes() {
        use kingfisher_core::ValidationOutcome;

        let outcomes = [
            ValidationOutcome::VerifiedActive,
            ValidationOutcome::Assumed,
            ValidationOutcome::LocallyDerived,
            ValidationOutcome::InvalidMaterial,
            ValidationOutcome::VerifiedInactive,
            ValidationOutcome::Unavailable,
            ValidationOutcome::Skipped,
            ValidationOutcome::NotAttempted,
        ];
        let temp = tempdir().unwrap();
        let mut store = findings_store::FindingsStore::new(temp.path().to_path_buf());
        let mut batch = Vec::new();
        for (index, outcome) in outcomes.into_iter().enumerate() {
            let (mut report_match, _) = sample_report_match("", StatusCode::OK.as_u16(), false);
            report_match.m.finding_fingerprint = index as u64;
            report_match.m.validation_outcome = outcome;
            batch.push((
                Arc::new(report_match.origin),
                Arc::new(report_match.blob_metadata),
                report_match.m,
            ));
        }
        store.record(batch, false);

        let mut reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(store)),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        assert_eq!(reporter.get_filtered_matches(false).unwrap().len(), 8);

        reporter.validation_filter = cli::commands::scan::ValidationFilter::Active;
        assert_eq!(reporter.get_filtered_matches(false).unwrap().len(), 1);

        reporter.validation_filter = cli::commands::scan::ValidationFilter::Actionable;
        let actionable = reporter.get_filtered_matches(false).unwrap();
        assert_eq!(actionable.len(), 3);
        assert!(actionable.iter().all(|finding| finding.validation_outcome.is_actionable()));
    }

    #[test]
    fn report_preserves_declared_custom_yaml_rule_name() {
        let temp = tempdir().unwrap();
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                temp.path().to_path_buf(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let (mut report_match, _) = sample_report_match("", StatusCode::OK.as_u16(), false);
        let rule = Arc::get_mut(&mut report_match.m.rule).expect("sample rule should be unique");
        rule.syntax.name = "Legacy Custom YAML Rule Name".to_string();
        rule.syntax.id = "private.legacy-rule.1234".to_string();

        let record = reporter.build_finding_record(&report_match, &sample_scan_args());

        assert_eq!(record.rule.name, "private.legacy-rule.1234");
        assert_eq!(record.rule.id, "private.legacy-rule.1234");
        assert_eq!(record.rule.description, "Legacy Custom YAML Rule Name");
    }

    #[test]
    fn mongodb_report_omits_unrelated_validation_endpoints_but_preserves_captures() {
        use crate::provider_endpoints::ProviderEndpointOverrides;
        use kingfisher_rules::liquid::{Object, ValueView};

        let temp = tempdir().unwrap();
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                temp.path().to_path_buf(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let (mut report_match, _) = sample_report_match("", StatusCode::OK.as_u16(), true);
        let mut rules = crate::defaults::get_builtin_rules(Some(Confidence::Low)).unwrap();
        let syntax = rules.rules.remove("betterleaks.mongodb-connection-string").unwrap();
        report_match.m.rule = Arc::new(Rule::new(syntax));
        let mut globals = Object::new();
        ProviderEndpointOverrides::default().apply_scan_overrides(&mut globals);
        for (name, value) in &globals {
            report_match.m.dependent_captures.insert(name.to_string(), value.to_kstr().to_string());
        }
        assert_eq!(report_match.m.dependent_captures.len(), 6);
        // An explicit operator override is also irrelevant to this rule.
        report_match
            .m
            .dependent_captures
            .insert("JIRA_BASE_URL".into(), "https://jira.invalid".into());
        let mut args = sample_scan_args();
        args.rules.load_builtins = true;
        let record = reporter.build_finding_record(&report_match, &args);
        let json = serde_json::to_value(record).unwrap();
        assert!(json["finding"].get("dependent_captures").is_none());
        assert!(json["finding"]["validate_command"].is_string());

        report_match.m.groups.captures.push(SerializableCapture {
            name: Some("CONFLUENCE_BASE_URL"),
            match_number: 1,
            start: 0,
            end: 7,
            value: "fixture".into(),
        });
        report_match.m.dependent_captures.insert("CONFLUENCE_BASE_URL".into(), "fixture".into());
        report_match.m.dependent_captures.insert("SERVICE_BASE_URL".into(), "fixture".into());
        let record = reporter.build_finding_record(&report_match, &args);
        assert_eq!(
            record.finding.dependent_captures,
            BTreeMap::from([
                ("CONFLUENCE_BASE_URL".into(), "fixture".into()),
                ("SERVICE_BASE_URL".into(), "fixture".into()),
            ])
        );
    }

    fn sample_aws_report_match() -> ReportMatch {
        let mut rules = crate::defaults::get_builtin_rules(Some(Confidence::Low)).unwrap();
        let syntax = rules.rules.remove("betterleaks.aws-access-token").unwrap();
        let (mut report_match, _) = sample_report_match("", StatusCode::OK.as_u16(), true);
        report_match.m.rule = Arc::new(Rule::new(syntax));
        report_match.m.groups.captures.push(SerializableCapture {
            name: Some("TOKEN"),
            match_number: 1,
            start: 0,
            end: 20,
            value: "AKIAIOSFODNN7EXAMPLE".into(),
        });
        report_match.m.groups.captures.push(SerializableCapture {
            name: Some("BODY"),
            match_number: 2,
            start: 0,
            end: 20,
            value: "unrelated-parser-capture".into(),
        });
        report_match.m.dependent_captures = BTreeMap::from([
            ("AWS_SECRET_ACCESS_KEY".into(), "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
            (
                "__BETTERLEAKS_COMPONENTS".into(),
                serde_json::json!({"betterleaks.aws-secret-access-key": {
                    "secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                    "captures": {}
                }})
                .to_string(),
            ),
            ("__BETTERLEAKS_FINDING_CAPTURES".into(), "{}".into()),
            ("__BETTERLEAKS_RULE_ID".into(), "betterleaks.aws-access-token".into()),
            ("UNRELATED".into(), "unrelated-component".into()),
        ]);
        report_match
    }

    #[test]
    fn serialized_aws_commands_preserve_credential_roles_without_private_context() {
        let temp = tempdir().unwrap();
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                temp.path().to_path_buf(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        // Use the real AWS rule and reporter, with synthetic validation state only.
        let report_match = sample_aws_report_match();
        let mut args = sample_scan_args();
        args.rules.load_builtins = true;
        let record = reporter.build_finding_record(&report_match, &args);
        let report = serde_json::to_value(record).unwrap();
        assert_eq!(
            report["finding"]["validate_command"],
            "kingfisher validate --rule 'betterleaks.aws-access-token' --var AWS_SECRET_ACCESS_KEY='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' 'AKIAIOSFODNN7EXAMPLE'"
        );
        assert_eq!(
            report["finding"]["revoke_command"],
            "kingfisher revoke --rule 'betterleaks.aws-access-token' --var AKID='AKIAIOSFODNN7EXAMPLE' 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'"
        );
        let captures = report["finding"]["dependent_captures"].as_object().unwrap();
        assert!(captures.keys().all(|name| !name.starts_with("__BETTERLEAKS_")));
    }

    #[test]
    fn aws_report_commands_require_unredacted_unambiguous_inputs_and_active_revocation() {
        use kingfisher_core::ValidationOutcome;

        let temp = tempdir().unwrap();
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                temp.path().to_path_buf(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let mut report_match = sample_aws_report_match();
        let mut args = sample_scan_args();
        args.rules.load_builtins = true;
        for outcome in [
            ValidationOutcome::VerifiedInactive,
            ValidationOutcome::LocallyDerived,
            ValidationOutcome::InvalidMaterial,
            ValidationOutcome::Unavailable,
            ValidationOutcome::Skipped,
            ValidationOutcome::NotAttempted,
            ValidationOutcome::Assumed,
        ] {
            report_match.validation_outcome = outcome;
            report_match.m.validation_outcome = outcome;
            let record = reporter.build_finding_record(&report_match, &args);
            let report = serde_json::to_value(record).unwrap();
            assert!(report["finding"].get("revoke_command").is_none(), "{outcome:?}");
            assert!(report["finding"].get("validate_command").is_some(), "{outcome:?}");
        }

        report_match.validation_outcome = ValidationOutcome::VerifiedActive;
        report_match.m.validation_outcome = ValidationOutcome::VerifiedActive;
        args.redact = true;
        let record = reporter.build_finding_record(&report_match, &args);
        let report = serde_json::to_value(record).unwrap();
        for name in
            ["validate_command", "revoke_command", "blast_radius_command", "dependent_captures"]
        {
            assert!(report["finding"].get(name).is_none(), "{name}");
        }

        args.redact = false;
        report_match.m.ambiguous_dependencies.insert("AWS_SECRET_ACCESS_KEY".into(), 2);
        let record = reporter.build_finding_record(&report_match, &args);
        assert!(record.finding.validate_command.is_none());
        assert!(record.finding.revoke_command.is_none());
        assert!(record.finding.blast_radius_command.is_none());

        report_match.m.ambiguous_dependencies.clear();
        report_match.m.dependent_captures.remove("AWS_SECRET_ACCESS_KEY");
        let record = reporter.build_finding_record(&report_match, &args);
        assert!(record.finding.validate_command.is_none());
        assert!(record.finding.revoke_command.is_none());
    }

    #[test]
    fn report_titles_strip_builtin_rule_namespaces() {
        assert_eq!(display_rule_id("betterleaks.gcp-api-key"), "gcp-api-key");
        assert_eq!(display_rule_id("veles.secrets/circleciproject"), "secrets/circleciproject");
        assert_eq!(display_rule_id("custom.gcp-api-key"), "custom.gcp-api-key");
    }

    #[test]
    fn report_uses_rule_id_title_and_rule_name_description_for_veles() {
        let temp = tempdir().unwrap();
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                temp.path().to_path_buf(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let (mut report_match, _) = sample_report_match("", StatusCode::OK.as_u16(), false);
        let rule = Arc::get_mut(&mut report_match.m.rule).expect("sample rule should be unique");
        rule.syntax.name = "CircleCI Project Token".to_string();
        rule.syntax.id = "veles.secrets/circleciproject".to_string();

        let record = reporter.build_finding_record(&report_match, &sample_scan_args());

        assert_eq!(record.rule.name, "secrets/circleciproject");
        assert_eq!(record.rule.description, "CircleCI Project Token");
    }

    #[test]
    fn build_finding_record_uses_git_blob_path() {
        let temp = tempdir().unwrap();
        let datastore =
            Arc::new(Mutex::new(findings_store::FindingsStore::new(temp.path().to_path_buf())));
        let reporter = DetailsReporter {
            datastore,
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };

        let (report_match, blob_path) =
            sample_report_match("Bad credentials", StatusCode::UNAUTHORIZED.as_u16(), false);

        let scan_args = sample_scan_args();

        let record = reporter.build_finding_record(&report_match, &scan_args);
        assert_eq!(record.finding.path, blob_path);
        let git_file_path = record
            .finding
            .git_metadata
            .as_ref()
            .and_then(|git| git.get("file"))
            .and_then(|file| file.get("path"))
            .and_then(|path| path.as_str())
            .unwrap();
        assert_eq!(git_file_path, "path/in/history.txt");
        assert!(record.finding.git_metadata.as_ref().unwrap().get("repository_id").is_none());
    }

    #[test]
    fn jira_and_confluence_findings_name_the_file_inside_the_download() {
        let temp = tempdir().unwrap();
        let datastore =
            Arc::new(Mutex::new(findings_store::FindingsStore::new(temp.path().to_path_buf())));
        {
            let mut ds = datastore.lock().unwrap();
            ds.register_confluence_page(
                temp.path().join("confluence_pages").join("3-att-app.zip"),
                "https://site.example/wiki/att".to_string(),
            );
            ds.register_slack_message(
                temp.path().join("slack").join("c.json"),
                "https://slack.example/c".to_string(),
            );
        }
        let reporter = DetailsReporter {
            datastore,
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let mut args = sample_scan_args();
        args.input_specifier_args.jira_url = Some(Url::parse("https://jira.example").unwrap());
        let finding = |path: String| {
            let (mut report_match, _) = sample_report_match("", StatusCode::OK.as_u16(), false);
            report_match.origin = OriginSet::single(Origin::from_file(PathBuf::from(path)));
            reporter.build_finding_record(&report_match, &args).finding
        };
        let root = temp.path().display().to_string();

        let jira = finding(format!(
            "{root}/jira_issues/ABC-1/attachments/1-logs.zip!inner.zip!dir/app.log"
        ));
        assert_eq!(jira.path, "https://jira.example/browse/ABC-1");
        assert_eq!(
            jira.source_file.as_deref(),
            Some("jira_issues/ABC-1/attachments/1-logs.zip!inner.zip!dir/app.log")
        );

        let confluence = finding(format!("{root}/confluence_pages/3-att-app.zip!.env"));
        assert_eq!(confluence.path, "https://site.example/wiki/att");
        assert_eq!(confluence.source_file.as_deref(), Some("confluence_pages/3-att-app.zip!.env"));

        // Other downloaded sources and local files keep their path and gain no field.
        let slack = finding(format!("{root}/slack/c.json"));
        assert_eq!(slack.path, "https://slack.example/c");
        assert_eq!(slack.source_file, None);
        let local = finding(format!("{root}/other/x.txt"));
        assert_eq!(local.source_file, None);
        let outside = finding("elsewhere/x.txt".to_string());
        assert_eq!(outside.source_file, None);
    }

    #[test]
    fn disabling_commit_details_keeps_repository_links_and_file_identity() {
        let temp = tempdir().unwrap();
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                temp.path().to_path_buf(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let (report_match, _) = sample_report_match("", StatusCode::OK.as_u16(), false);
        let mut args = sample_scan_args();
        let before =
            reporter.build_finding_record(&report_match, &args).finding.git_metadata.unwrap();
        args.input_specifier_args.commit_metadata = false;
        let after =
            reporter.build_finding_record(&report_match, &args).finding.git_metadata.unwrap();
        assert_eq!(after["repository_url"], before["repository_url"]);
        assert_eq!(after["file"], before["file"]);
        assert_eq!(after["commit"]["id"], before["commit"]["id"]);
        assert_eq!(after["commit"]["url"], before["commit"]["url"]);
        for field in ["date", "committer", "author"] {
            assert!(after["commit"].get(field).is_none());
        }
    }

    #[test]
    fn skip_list_matches_surface_skip_reason() {
        let temp = tempdir().unwrap();
        let datastore =
            Arc::new(Mutex::new(findings_store::FindingsStore::new(temp.path().to_path_buf())));
        let reporter = DetailsReporter {
            datastore,
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };

        let (report_match, _) = sample_report_match(
            "(skip list entry) AWS validation not attempted for account 111122223333.",
            StatusCode::PRECONDITION_REQUIRED.as_u16(),
            false,
        );
        let scan_args = sample_scan_args();

        let record = reporter.build_finding_record(&report_match, &scan_args);
        assert_eq!(record.finding.validation.status, "Canary Token (Skipped)");
        assert_eq!(
            record.finding.validation.response,
            "(skip list entry) AWS validation not attempted for account 111122223333."
        );
    }

    #[test]
    fn unavailable_validation_surfaces_as_inconclusive_validation() {
        let temp = tempdir().unwrap();
        let datastore =
            Arc::new(Mutex::new(findings_store::FindingsStore::new(temp.path().to_path_buf())));
        let reporter = DetailsReporter {
            datastore,
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };

        let (mut report_match, _) = sample_report_match(
            "validator unavailable",
            StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            false,
        );
        report_match.validation_outcome = kingfisher_core::ValidationOutcome::Unavailable;

        let record = reporter.build_finding_record(&report_match, &sample_scan_args());
        assert_eq!(record.finding.validation.status, "Inconclusive Validation");
    }

    #[test]
    fn malformed_local_evidence_uses_safe_placeholder() {
        let temp = tempdir().unwrap();
        let datastore =
            Arc::new(Mutex::new(findings_store::FindingsStore::new(temp.path().to_path_buf())));
        let reporter = DetailsReporter {
            datastore,
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };

        let (mut report_match, _) = sample_report_match("{}", StatusCode::OK.as_u16(), false);
        Arc::get_mut(&mut report_match.m.rule)
            .expect("sample rule must be uniquely owned")
            .syntax
            .validation = Some(crate::rules::Validation::Ethereum(
            crate::rules::rule::EthereumValidation::PrivateKey,
        ));
        report_match.validation_outcome = kingfisher_core::ValidationOutcome::LocallyDerived;

        let record = reporter.build_finding_record(&report_match, &sample_scan_args());
        assert_eq!(
            record.finding.validation.response,
            "[validation response omitted: local evidence failed sanitization]"
        );
    }

    #[test]
    fn validation_response_truncates_when_flag_off() {
        let body = "a".repeat(513);
        let response = build_validation_response(&body, false, false);
        assert_eq!(response, format!("{}...", "a".repeat(512)));
    }

    #[test]
    fn validation_preview_preserves_short_json_verbatim() {
        for body in [
            "{\n  \"metadata\": {\"username\": \"public\"},\n  \"result\": \"valid\"\n}\n"
                .to_owned(),
            format!("{{\"metadata\":\"{}\",\"result\":\"valid\"}}", "é".repeat(480)),
            format!("{{\"result\":\"valid\"}}{}", " ".repeat(494)),
        ] {
            assert!(body.chars().count() <= 512);
            assert_eq!(format_validation_response(&body, false, false), body);
        }
    }

    #[test]
    fn validation_preview_keeps_result_before_large_identity_metadata() {
        let body = serde_json::json!({
            "metadata": {"username": "a".repeat(2048)}, "result": "valid"
        })
        .to_string();
        let preview = format_validation_response(&body, false, false);
        assert!(preview.starts_with(r#"{"result":"valid","metadata":"#));
        assert!(preview.ends_with("..."));
        assert_eq!(format_validation_response(&body, false, true), body);
        assert!(!format_validation_response(&body, true, false).contains("valid"));
    }

    #[test]
    fn validation_response_full_when_flag_on() {
        let body = "a".repeat(513);
        let response = build_validation_response(&body, false, true);
        assert_eq!(response, body);
    }

    #[test]
    fn validation_response_truncation_counts_chars() {
        let body = "é".repeat(513);
        let response = build_validation_response(&body, false, false);

        assert!(response.ends_with("..."));
        assert_eq!(response.chars().count(), 515);
        assert!(response.chars().take(512).all(|ch| ch == 'é'));
    }

    #[test]
    fn sanitize_command_line_args_redacts_secret_values() {
        let input = vec![
            "kingfisher".to_string(),
            "scan".to_string(),
            "--token".to_string(),
            "abcd".to_string(),
            "--output=report.html".to_string(),
            "--arg=TOP_SECRET".to_string(),
            "--var".to_string(),
            "TOKEN=inline".to_string(),
            "--alert-webhook".to_string(),
            "https://hooks.slack.com/services/T000/B000/webhook-secret".to_string(),
            "--alert-webhook=https://example.test/hook-secret".to_string(),
            "--path".to_string(),
            "./repo".to_string(),
        ];
        let sanitized = sanitize_command_line_args(&input);

        assert_eq!(sanitized[2], "--token");
        assert_eq!(sanitized[3], "***REDACTED***");
        assert_eq!(sanitized[4], "--output=report.html");
        assert_eq!(sanitized[5], "--arg=***REDACTED***");
        assert_eq!(sanitized[6], "--var");
        assert_eq!(sanitized[7], "***REDACTED***");
        assert_eq!(sanitized[8], "--alert-webhook");
        assert_eq!(sanitized[9], "***REDACTED***");
        assert_eq!(sanitized[10], "--alert-webhook=***REDACTED***");
    }

    #[test]
    fn validation_errors_are_redacted_when_report_redaction_is_enabled() {
        let secret = "validation-secret-should-not-appear";
        let body =
            format!("Validation endpoint resolution failed: https://example.test/?token={secret}");

        let response = build_validation_response(&body, true, true);

        assert!(!response.contains(secret));
        assert!(response.starts_with("[REDACTED:"));
    }

    #[test]
    fn report_envelope_contains_audit_metadata() {
        let temp = tempdir().unwrap();
        let datastore =
            Arc::new(Mutex::new(findings_store::FindingsStore::new(temp.path().to_path_buf())));
        let reporter = DetailsReporter {
            datastore,
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };

        let mut args = sample_scan_args();
        args.input_specifier_args.path_inputs.push(PathBuf::from("/tmp/project"));

        let envelope = reporter.build_report_envelope(&args).expect("build envelope");
        let metadata = envelope.metadata.expect("metadata should be present");

        assert_eq!(metadata.summary.findings, 0);
        assert_eq!(metadata.summary.active_findings, 0);
        assert_eq!(metadata.summary.inactive_findings, 0);
        assert_eq!(metadata.summary.access_map_identities, 0);
        assert_eq!(metadata.target.as_deref(), Some("/tmp/project"));
        assert_eq!(metadata.kingfisher_version, env!("CARGO_PKG_VERSION"));
    }

    use super::{build_git_urls, gist_file_anchor};

    #[test]
    fn blob_links_encode_file_paths() {
        let paths = [
            ("src/lib.rs", "src/lib.rs"),
            ("src/C#/appsettings.json", "src/C%23/appsettings.json"),
            ("src/C#/100% done?.txt", "src/C%23/100%25%20done%3F.txt"),
            ("config/what?.env", "config/what%3F.env"),
            ("100% done.txt", "100%25%20done.txt"),
            ("dir/encoded%23%2F.env", "dir/encoded%2523%252F.env"),
            ("dir/hello world.txt", "dir/hello%20world.txt"),
            ("café/秘密.env", "caf%C3%A9/%E7%A7%98%E5%AF%86.env"),
            (r"dir/back\slash.env", "dir/back%5Cslash.env"),
            ("dir/pipe|name.env", "dir/pipe%7Cname.env"),
            ("dir/control\t\n.env", "dir/control%09%0A.env"),
        ];

        for repo in ["https://github.com/org/repo", "https://git.example.com/org/repo"] {
            for (path, encoded_path) in paths {
                let (repo_url, commit_url, file_url) = build_git_urls(repo, "abc123", path, 7);

                assert_eq!(repo_url, repo);
                assert_eq!(commit_url, format!("{repo}/commit/abc123"));
                assert_eq!(
                    file_url,
                    format!("{repo}/blob/abc123/{encoded_path}#L7"),
                    "incorrect file URL for {path:?}"
                );

                let parsed = kingfisher_core::url::Url::parse(&file_url).unwrap();
                assert_eq!(parsed.query(), None);
                assert_eq!(parsed.fragment(), Some("L7"));
            }
        }
    }

    #[test]
    fn azure_commit_links_use_query_paths() {
        let (repo_url, commit_url, file_url) = build_git_urls(
            "https://dev.azure.com/org/project/_git/repo",
            "0123456789abcdef",
            "dir/file.txt",
            7,
        );

        assert_eq!(repo_url, "https://dev.azure.com/org/project/_git/repo");
        assert_eq!(
            commit_url,
            "https://dev.azure.com/org/project/_git/repo/commit/0123456789abcdef"
        );
        assert_eq!(
            file_url,
            "https://dev.azure.com/org/project/_git/repo/commit/0123456789abcdef?path=/dir/file.txt&line=7"
        );
    }

    #[test]
    fn azure_commit_links_encode_query_special_chars() {
        let cases = [
            ("src/R&D/appsettings.json", "src/R%26D/appsettings.json"),
            ("libs/c++/config.yml", "libs/c%2B%2B/config.yml"),
            ("src/R&D/c++/x.yml", "src/R%26D/c%2B%2B/x.yml"),
            ("dir/file.txt", "dir/file.txt"),
            ("", ""),
        ];

        for repo in [
            "https://dev.azure.com/org/project/_git/repo",
            "https://org.visualstudio.com/project/_git/repo",
        ] {
            for (path, encoded_path) in cases {
                let (_, _, file_url) = build_git_urls(repo, "abc123", path, 7);
                assert_eq!(
                    file_url,
                    format!("{repo}/commit/abc123?path=/{encoded_path}&line=7"),
                    "incorrect Azure file URL for {path:?} on {repo}"
                );

                let parsed = kingfisher_core::url::Url::parse(&file_url).unwrap();
                let params: Vec<(String, String)> =
                    parsed.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
                assert_eq!(
                    params,
                    vec![
                        ("path".to_string(), format!("/{path}")),
                        ("line".to_string(), "7".to_string()),
                    ]
                );

                let (_, _, no_line_url) = build_git_urls(repo, "abc123", path, 0);
                assert_eq!(
                    no_line_url,
                    format!("{repo}/commit/abc123?path=/{encoded_path}"),
                    "incorrect Azure file URL without line for {path:?} on {repo}"
                );
            }
        }
    }

    #[test]
    fn gist_file_anchor_slugifies_filename() {
        assert_eq!(gist_file_anchor("README.md"), "file-readme-md");
        assert_eq!(gist_file_anchor("dir/hello_world.rb"), "file-hello_world-rb");
        assert_eq!(gist_file_anchor(".git_commit.sh"), "file-git_commit-sh");
        assert_eq!(gist_file_anchor("uniTerm .md"), "file-uniterm-md");
        assert_eq!(gist_file_anchor(".env"), "file-env");
        assert_eq!(gist_file_anchor("token.env."), "file-token-env");
        assert_eq!(gist_file_anchor(r"dir\.env"), "file-env");
    }

    #[test]
    fn gist_dotfile_links_use_normalized_anchors() {
        let (repo_url, commit_url, file_url) =
            build_git_urls("https://gist.github.com/abc/", "def", ".git_commit.sh", 12);
        assert_eq!(repo_url, "https://gist.github.com/abc");
        assert_eq!(commit_url, "https://gist.github.com/abc/def");
        assert_eq!(file_url, "https://gist.github.com/abc/def#file-git_commit-sh-L12");

        let (_, _, file_url) =
            build_git_urls("https://gist.github.com/abc", "def", "uniTerm .md", 0);
        assert_eq!(file_url, "https://gist.github.com/abc/def#file-uniterm-md");
    }

    #[test]
    fn gist_links_skip_blob_paths() {
        let (repo_url, commit_url, file_url) = build_git_urls(
            "https://gist.github.com/alice/0123456789abcdef0123456789abcdef",
            "aabbccddeeff00112233445566778899aabbccdd",
            "secrets/token.env",
            12,
        );

        assert_eq!(repo_url, "https://gist.github.com/alice/0123456789abcdef0123456789abcdef");
        assert_eq!(
            commit_url,
            "https://gist.github.com/alice/0123456789abcdef0123456789abcdef/aabbccddeeff00112233445566778899aabbccdd"
        );
        assert_eq!(
            file_url,
            "https://gist.github.com/alice/0123456789abcdef0123456789abcdef/aabbccddeeff00112233445566778899aabbccdd#file-token-env-L12"
        );
    }

    #[test]
    fn repository_metadata_without_commits_omits_remote_credentials() {
        let directory = tempdir().unwrap();
        let repo_path = directory.path().join("repository.git");
        let repo = gix::init_bare(&repo_path).unwrap();
        fixture::origin(&repo, "https://clone-user:synthetic-token@gitlab.example.com/acme/repo.git?token=synthetic-query#synthetic-fragment").unwrap();
        drop(repo);
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                directory.path().to_path_buf(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let origin = GitRepoOrigin { repo_path: Arc::new(repo_path), first_commit: None };
        let span = SourceSpan {
            start: SourcePoint { line: 1, column: 0 },
            end: SourcePoint { line: 1, column: 1 },
        };
        let metadata = reporter.extract_git_metadata(&origin, &span).unwrap();
        assert_eq!(metadata["repository_url"], "https://gitlab.example.com/acme/repo");
        let serialized = serde_json::to_string(&metadata).unwrap();
        assert!(!serialized.contains("synthetic-"));
        assert!(!serialized.contains("clone-user"));
    }

    #[test]
    fn repository_metadata_does_not_invent_urls_for_local_repositories() {
        let directory = tempdir().unwrap();
        let repo_path = directory.path().join("repository.git");
        let repo = gix::init_bare(&repo_path).unwrap();
        let reporter = DetailsReporter {
            datastore: Arc::new(Mutex::new(findings_store::FindingsStore::new(
                directory.path().to_path_buf(),
            ))),
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };
        let span = SourceSpan {
            start: SourcePoint { line: 1, column: 0 },
            end: SourcePoint { line: 1, column: 1 },
        };
        for remote in [
            None,
            Some(directory.path().to_string_lossy().into_owned()),
            Some(Url::from_directory_path(directory.path()).unwrap().to_string()),
            Some("javascript://example.com/%0aalert(1)".to_string()),
        ] {
            if let Some(remote) = remote {
                fixture::origin(&repo, &remote).unwrap();
            }
            let origin =
                GitRepoOrigin { repo_path: Arc::new(repo_path.clone()), first_commit: None };
            assert!(reporter.extract_git_metadata(&origin, &span).is_none());
            let origin = Origin::from_git_repo_with_first_commit(
                Arc::new(repo_path.clone()),
                Arc::new(CommitMetadata {
                    commit_id: ObjectId::from_hex(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                        .unwrap(),
                    author_name: None,
                    author_email: None,
                    committer_name: "Fixture".into(),
                    committer_email: "fixture@example.invalid".into(),
                    committer_timestamp: Time::new(0, 0),
                }),
                "secret.txt".into(),
            );
            let Origin::GitRepo(origin) = origin else { unreachable!() };
            let metadata = reporter.extract_git_metadata(&origin, &span).unwrap();
            assert!(metadata.get("repository_url").is_none());
            assert!(metadata["commit"].get("url").is_none());
            assert!(metadata["file"].get("url").is_none());
            assert_eq!(metadata["file"]["path"], "secret.txt");
            assert_eq!(metadata["commit"]["id"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            let mut config = repo
                .config_file_mut(repo.config_path(gix::config::Source::Local).unwrap())
                .unwrap();
            config.remove_section("remote", "origin");
            config.commit().unwrap();
        }
    }

    #[test]
    fn extract_git_metadata_uses_registered_repo_permalink_after_cleanup() {
        let store_root = tempdir().unwrap();
        let datastore = Arc::new(Mutex::new(findings_store::FindingsStore::new(
            store_root.path().to_path_buf(),
        )));

        let repo_root = tempdir().unwrap();
        let repo_path = repo_root.path().to_path_buf();
        drop(repo_root);
        assert!(!repo_path.exists());

        let repo_url = "https://github.com/mongodb/kingfisher.git";
        datastore.lock().unwrap().register_repo_link(repo_path.clone(), "https://clone-user:synthetic-token@github.com/mongodb/kingfisher.git?token=synthetic-query#synthetic-fragment".into());
        datastore.lock().unwrap().register_repo_id(repo_url, 123456789);

        let reporter = DetailsReporter {
            datastore,
            styles: Styles::new(false),
            validation_filter: cli::commands::scan::ValidationFilter::All,
            audit_context: None,
        };

        let commit_metadata = Arc::new(CommitMetadata {
            commit_id: ObjectId::from_hex(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            author_name: Some("Original Author".into()),
            author_email: Some("original@example.invalid".into()),
            committer_name: "Alice".into(),
            committer_email: "alice@exmple.com".into(),
            committer_timestamp: Time::new(0, 0),
        });
        let origin = Origin::from_git_repo_with_first_commit(
            Arc::new(repo_path),
            commit_metadata,
            "tests/smoke_branch.rs".to_string(),
        );
        let source_span = SourceSpan {
            start: SourcePoint { line: 29, column: 0 },
            end: SourcePoint { line: 29, column: 0 },
        };

        let git = match &origin {
            Origin::GitRepo(repo_origin) => reporter
                .extract_git_metadata(repo_origin, &source_span)
                .expect("expected git metadata"),
            _ => unreachable!("expected git origin"),
        };

        assert_eq!(git["commit"]["author"]["name"], "Original Author");
        assert_eq!(git["commit"]["author"]["email"], "original@example.invalid");
        assert_eq!(git["repository_url"].as_str(), Some("https://github.com/mongodb/kingfisher"));
        assert_eq!(git["repository_id"].as_u64(), Some(123456789));
        assert_eq!(
            git["commit"]["url"].as_str(),
            Some(
                "https://github.com/mongodb/kingfisher/commit/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
        );
        assert_eq!(
            git["file"]["url"].as_str(),
            Some(
                "https://github.com/mongodb/kingfisher/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/tests/smoke_branch.rs#L29"
            )
        );
    }
}

//! Compare saved snapshots without loading rules, validating credentials, or
//! retaining snippets, response bodies, commands, or access-map data.
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Read, Write},
    path::Path,
};

use crate::cli::commands::diff::{DiffArgs, DiffFormat};
use anyhow::{Context, Result, bail, ensure};
use kingfisher_core::ValidationOutcome;
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const SCHEMA: &str = "kingfisher.diff.v1";

fn parse_opt_str(obj: &Map<String, Value>, key: &str) -> Result<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("expected string for `{key}`"),
    }
}

fn parse_req_str(obj: &Map<String, Value>, key: &str) -> Result<String> {
    match obj.get(key) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => bail!("expected string for `{key}`"),
    }
}

fn parse_bool(obj: &Map<String, Value>, key: &str, required: bool) -> Result<bool> {
    match obj.get(key) {
        Some(Value::Bool(b)) => Ok(*b),
        None if !required => Ok(false),
        _ => bail!("expected bool for `{key}`"),
    }
}

fn parse_usize_default(obj: &Map<String, Value>, key: &str) -> Result<usize> {
    match obj.get(key) {
        None => Ok(0),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .with_context(|| format!("expected integer for `{key}`")),
    }
}

fn parse_u32_default(obj: &Map<String, Value>, key: &str) -> Result<u32> {
    match obj.get(key) {
        None => Ok(0),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .with_context(|| format!("expected integer for `{key}`")),
    }
}

fn parse_outcome(value: &Value) -> Result<ValidationOutcome> {
    match value.as_str() {
        Some("verified_active") => Ok(ValidationOutcome::VerifiedActive),
        Some("assumed") => Ok(ValidationOutcome::Assumed),
        Some("locally_derived") => Ok(ValidationOutcome::LocallyDerived),
        Some("invalid_material") => Ok(ValidationOutcome::InvalidMaterial),
        Some("verified_inactive") => Ok(ValidationOutcome::VerifiedInactive),
        Some("unavailable") => Ok(ValidationOutcome::Unavailable),
        Some("skipped") => Ok(ValidationOutcome::Skipped),
        Some("not_attempted") => Ok(ValidationOutcome::NotAttempted),
        _ => bail!("invalid validation outcome"),
    }
}

#[derive(Default, Serialize)]
struct Coverage {
    discovered: usize,
    scan_succeeded: usize,
    fetch_failed: usize,
    scan_failed: usize,
    scan_partial: usize,
    pending: usize,
}

impl Coverage {
    fn from_json(value: &Value) -> Result<Self> {
        let obj = value.as_object().context("expected object")?;
        Ok(Self {
            discovered: parse_usize_default(obj, "discovered")?,
            scan_succeeded: parse_usize_default(obj, "scan_succeeded")?,
            fetch_failed: parse_usize_default(obj, "fetch_failed")?,
            scan_failed: parse_usize_default(obj, "scan_failed")?,
            scan_partial: parse_usize_default(obj, "scan_partial")?,
            pending: parse_usize_default(obj, "pending")?,
        })
    }

    fn incomplete(&self) -> bool {
        self.fetch_failed != 0
            || self.scan_failed != 0
            || self.scan_partial != 0
            || self.pending != 0
            || self.scan_succeeded < self.discovered
    }
}

#[derive(Default, Serialize)]
struct Snapshot {
    scan_timestamp: Option<String>,
    rule_ids: Option<BTreeSet<String>>,
    scan_scope: Option<String>,
    coverage: Option<Coverage>,
    filtered_results: bool,
    complete_audit: bool,
    // Hashed repository + Git scope. No fetch errors or source credentials.
    repositories: BTreeMap<String, bool>,
}

fn parse_string_set(value: &Value) -> Result<BTreeSet<String>> {
    let arr = value.as_array().context("expected array of strings")?;
    arr.iter().map(|item| item.as_str().map(str::to_owned).context("expected string")).collect()
}

impl Snapshot {
    fn from_json(value: &Value) -> Result<Self> {
        let obj = value.as_object().context("expected snapshot object")?;
        let rule_ids = match obj.get("rule_ids") {
            None | Some(Value::Null) => None,
            Some(v) => Some(parse_string_set(v)?),
        };
        let coverage = match obj.get("coverage") {
            None | Some(Value::Null) => None,
            Some(v) => Some(Coverage::from_json(v)?),
        };
        let mut repositories = BTreeMap::new();
        if let Some(repos) = obj.get("repositories") {
            let map = repos.as_object().context("expected repositories object")?;
            for (k, v) in map {
                repositories.insert(k.clone(), v.as_bool().context("expected bool")?);
            }
        }
        Ok(Self {
            scan_timestamp: parse_opt_str(obj, "scan_timestamp")?,
            rule_ids,
            scan_scope: parse_opt_str(obj, "scan_scope")?,
            coverage,
            filtered_results: parse_bool(obj, "filtered_results", true)?,
            complete_audit: parse_bool(obj, "complete_audit", true)?,
            repositories,
        })
    }
}

fn repo_name(raw: &str) -> String {
    raw.trim_end_matches('/').trim_end_matches(".git").replace('\\', "/")
}

fn repository_scope(record: &Value) -> String {
    let git = &record["git"];
    let scope = [
        &git["scope"],
        &git["tip_ref"],
        &git["base_sha"],
        &git["inclusive_root_sha"],
        &git["since_timestamp"],
        &git["until_timestamp"],
        &git["shallow"],
    ];
    let mut hash = Sha256::new();
    hash.update(repo_name(record["repository"].as_str().unwrap_or_default()));
    hash.update([0]);
    hash.update(serde_json::to_vec(&scope).expect("JSON values serialize"));
    hex::encode(hash.finalize())
}

impl Snapshot {
    fn read_audit(&mut self, audit: &Value) -> Result<BTreeMap<String, String>> {
        let mut repo_keys = BTreeMap::new();
        let mut coverage =
            Coverage::from_json(&audit["summary"]).context("invalid report audit summary")?;
        if let Some(timestamp) = audit["started_at"].as_str() {
            self.scan_timestamp = Some(timestamp.to_owned());
        }
        self.complete_audit = audit["completed_at"].is_string();
        self.repositories.clear();
        if let Some(records) = audit["repositories"].as_array() {
            for record in records {
                let repo = record["repository"].as_str().context("missing audited repository")?;
                let complete = record["scan"]["status"] == "completed"
                    && record["fetch"]["status"] != "failed"
                    && record["git"]["scope"] != "multiple_targets";
                let scope = repository_scope(record);
                repo_keys.insert(repo_name(repo), scope.clone());
                self.repositories.insert(scope, complete);
            }
            if coverage.discovered == 0 && !records.is_empty() {
                coverage.discovered = records.len();
                coverage.scan_succeeded = self.repositories.values().filter(|&&v| v).count();
            }
        }
        self.coverage = Some(coverage);
        Ok(repo_keys)
    }

    // A missing finding is evidence of removal only within comparable coverage.
    // Preserve its original scope across inconclusive intermediate comparisons.
    fn covers(&self, row: &Row, complete_portfolio: Option<&str>) -> bool {
        let previous = &row.comparison;
        if !self.complete_audit
            || self.filtered_results
            || self.rule_ids.as_ref().is_some_and(|rules| !rules.contains(&row.rule.id))
            || previous
                .scan_scope
                .as_ref()
                .is_some_and(|scope| self.scan_scope.as_ref() != Some(scope))
        {
            return false;
        }
        if let Some(key) = &previous.repository_scope {
            return self.repositories.get(key).copied() == Some(true);
        }
        complete_portfolio.is_some() && previous.portfolio_scope.as_deref() == complete_portfolio
    }

    fn portfolio_scope(&self) -> Option<String> {
        let count = self.coverage.as_ref()?.discovered;
        if count == 0 {
            return None;
        }
        let mut digest = Sha256::new();
        digest.update((count as u64).to_le_bytes());
        for scope in self.repositories.keys() {
            digest.update(scope);
        }
        Some(hex::encode(digest.finalize()))
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Change {
    #[default]
    New,
    Known,
    Reintroduced,
    Resolved,
    Unconfirmed,
}

impl Change {
    fn from_json(value: &Value) -> Result<Self> {
        match value.as_str() {
            Some("new") => Ok(Self::New),
            Some("known") => Ok(Self::Known),
            Some("reintroduced") => Ok(Self::Reintroduced),
            Some("resolved") => Ok(Self::Resolved),
            Some("unconfirmed") => Ok(Self::Unconfirmed),
            _ => bail!("invalid change value"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Known => "known",
            Self::Reintroduced => "reintroduced",
            Self::Resolved => "resolved",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

#[derive(Default, Serialize)]
struct History {
    id: String,
    change: Change,
    first_seen_at: Option<String>,
    last_seen_at: Option<String>,
    resolved_at: Option<String>,
    last_outcome: ValidationOutcome,
    new_rule: bool,
    newly_active: bool,
    scan_scope: Option<String>,
    repository_scope: Option<String>,
    portfolio_scope: Option<String>,
}

impl History {
    fn from_json(value: &Value) -> Result<Self> {
        let obj = value.as_object().context("expected comparison object")?;
        Ok(Self {
            id: parse_req_str(obj, "id")?,
            change: Change::from_json(obj.get("change").context("missing change")?)?,
            first_seen_at: parse_opt_str(obj, "first_seen_at")?,
            last_seen_at: parse_opt_str(obj, "last_seen_at")?,
            resolved_at: parse_opt_str(obj, "resolved_at")?,
            last_outcome: parse_outcome(obj.get("last_outcome").context("missing last_outcome")?)?,
            new_rule: parse_bool(obj, "new_rule", true)?,
            newly_active: parse_bool(obj, "newly_active", true)?,
            scan_scope: parse_opt_str(obj, "scan_scope")?,
            repository_scope: parse_opt_str(obj, "repository_scope")?,
            portfolio_scope: parse_opt_str(obj, "portfolio_scope")?,
        })
    }
}

#[derive(Serialize)]
struct Rule {
    id: String,
    name: String,
}

#[derive(Serialize)]
struct Validation {
    outcome: ValidationOutcome,
    status: String,
}

impl Default for Validation {
    fn default() -> Self {
        let outcome = ValidationOutcome::NotAttempted;
        Self { outcome, status: outcome.display_name().to_owned() }
    }
}

#[derive(Serialize)]
struct Finding {
    fingerprint: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_file: Option<String>,
    line: u32,
    column_start: u32,
    confidence: String,
    validation: Validation,
    #[serde(skip_serializing_if = "Option::is_none")]
    git_metadata: Option<Repository>,
}

#[derive(Serialize)]
struct Repository {
    repository_url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    repository_id: String,
}

impl Repository {
    fn for_display(raw: &str, id: String) -> Option<Self> {
        let mut url = url::Url::parse(raw).ok()?;
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        url.set_username("").ok()?;
        url.set_password(None).ok()?;
        url.set_query(None);
        url.set_fragment(None);
        Some(Self { repository_url: url.to_string(), repository_id: id })
    }
}

#[derive(Serialize)]
struct Row {
    rule: Rule,
    finding: Finding,
    comparison: History,
}

fn string_id(value: &Value) -> String {
    match value {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

impl Row {
    fn from_json(value: &Value) -> Result<Self> {
        let obj = value.as_object().context("expected row object")?;
        let rule_obj = obj.get("rule").and_then(Value::as_object).context("missing rule")?;
        let rule = Rule {
            id: parse_req_str(rule_obj, "id")?,
            name: match rule_obj.get("name") {
                None => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => bail!("expected string for `rule.name`"),
            },
        };
        let finding_obj =
            obj.get("finding").and_then(Value::as_object).context("missing finding")?;
        let validation = match finding_obj.get("validation") {
            None => Validation::default(),
            Some(v) => {
                let vobj = v.as_object().context("expected validation object")?;
                let outcome = match vobj.get("outcome") {
                    None => ValidationOutcome::default(),
                    Some(o) => parse_outcome(o)?,
                };
                let status = match vobj.get("status") {
                    None => String::new(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => bail!("expected string for `validation.status`"),
                };
                Validation { outcome, status }
            }
        };
        let finding = Finding {
            fingerprint: parse_req_str(finding_obj, "fingerprint")?,
            path: parse_req_str(finding_obj, "path")?,
            source_file: parse_opt_str(finding_obj, "source_file")?,
            line: parse_u32_default(finding_obj, "line")?,
            column_start: parse_u32_default(finding_obj, "column_start")?,
            confidence: match finding_obj.get("confidence") {
                None => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => bail!("expected string for `finding.confidence`"),
            },
            validation,
            git_metadata: None,
        };
        let comparison = match obj.get("comparison") {
            None => History::default(),
            Some(v) => History::from_json(v)?,
        };
        Ok(Self { rule, finding, comparison })
    }

    fn read(mut value: Value, history: bool) -> Result<Self> {
        let git = value
            .get_mut("finding")
            .and_then(|f| f.get_mut("git_metadata"))
            .map(Value::take)
            .unwrap_or_default();
        let repo = git["repository_url"].as_str().unwrap_or_default();
        let repo_id = string_id(&git["repository_id"]);
        let legacy = value["finding"]["validation"].get("outcome").is_none();
        if let Some(fp) = value.get_mut("finding").and_then(|f| f.get_mut("fingerprint"))
            && fp.is_u64()
        {
            *fp = Value::String(fp.to_string());
        }
        let mut row = Self::from_json(&value).context("invalid Kingfisher finding")?;
        let finding = &mut row.finding;
        ensure!(
            !row.rule.id.is_empty() && !finding.fingerprint.is_empty(),
            "empty rule ID or fingerprint"
        );
        if row.rule.name.is_empty() {
            row.rule.name.clone_from(&row.rule.id);
        }
        if finding.source_file.as_deref().is_some_and(str::is_empty) {
            finding.source_file = None;
        }
        let validation = &mut finding.validation;
        if legacy {
            // Older reports only included the display label.
            for outcome in [
                ValidationOutcome::VerifiedActive,
                ValidationOutcome::VerifiedInactive,
                ValidationOutcome::Assumed,
                ValidationOutcome::LocallyDerived,
                ValidationOutcome::InvalidMaterial,
                ValidationOutcome::Unavailable,
                ValidationOutcome::Skipped,
            ] {
                if validation.status == outcome.display_name() {
                    validation.outcome = outcome;
                    break;
                }
            }
        }
        validation.status = validation.outcome.display_name().to_owned();
        if history {
            let id = &row.comparison.id;
            ensure!(
                id.len() == 64
                    && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "invalid comparison ID"
            );
        } else {
            // Keep this tuple stable across comparisons. Fingerprints alone
            // omit the repository, path, downloaded source file, and rule.
            let stable_source = finding.source_file.as_deref().map(stable_source_file);
            let mut identity = vec![
                "kingfisher",
                repo,
                &repo_id,
                &row.rule.id,
                &finding.path,
                &finding.fingerprint,
            ];
            if let Some(source_file) = stable_source.as_deref() {
                identity.push(source_file);
            }
            row.comparison = History {
                id: hex::encode(Sha256::digest(serde_json::to_vec(&identity)?)),
                last_outcome: validation.outcome,
                ..History::default()
            };
        }
        finding.git_metadata = Repository::for_display(repo, repo_id);
        Ok(row)
    }
}

/// Strips the volatile search-result ordinal from `confluence_pages/<index>-<rest>`
/// paths so comparison identity depends on stable content/attachment IDs, version
/// suffixes, and archive members rather than export ordering.
fn stable_source_file(source_file: &str) -> Cow<'_, str> {
    if let Some(rest) = source_file.strip_prefix("confluence_pages/")
        && let Some((ordinal, tail)) = rest.split_once('-')
        && !ordinal.is_empty()
        && ordinal.bytes().all(|b| b.is_ascii_digit())
        && !tail.is_empty()
    {
        return Cow::Owned(format!("confluence_pages/{tail}"));
    }
    Cow::Borrowed(source_file)
}

#[derive(Default)]
struct Report {
    rows: BTreeMap<String, Row>,
    snapshot: Snapshot,
    history: bool,
}

impl Report {
    fn read(path: &Path) -> Result<Self> {
        Self::parse(BufReader::new(
            File::open(path).with_context(|| format!("opening {}", path.display()))?,
        ))
        .with_context(|| format!("reading {}", path.display()))
    }

    fn parse(reader: impl Read) -> Result<Self> {
        let mut report = Report::default();
        let mut seen = false;
        let mut run_id = None;
        let mut repo_keys = BTreeMap::new();
        // JSONL also accepts the per-repository envelopes and terminal audit
        // written to stdout by older parallel scans. Never skip malformed lines.
        // Drop each JSONL record's snippets and responses before reading the next.
        for document in serde_json::Deserializer::from_reader(reader).into_iter::<Value>() {
            let mut doc = document?;
            ensure!(!report.history, "expected a single comparison document");
            if doc["findings"].is_number()
                && doc["kingfisher"].is_object()
                && !doc["audit"].is_object()
            {
                // The separate, trailing summary emitted by JSONL and older JSON scans.
                continue;
            }
            ensure!(
                doc.get("findings").is_none_or(Value::is_array),
                "expected an array of findings"
            );
            if let Some(ids) = doc.get("rule_ids") {
                report.snapshot.rule_ids = Some(parse_string_set(ids)?);
            }
            if let Some(scope) = doc.get("scan_scope") {
                report.snapshot.scan_scope =
                    Some(scope.as_str().context("invalid scan scope")?.to_owned());
            }
            if let Some(filtered) = doc.get("filtered_results") {
                report.snapshot.filtered_results =
                    filtered.as_bool().context("invalid result filter")?;
            }
            if let Some(comparison) = doc.get_mut("comparison") {
                ensure!(!seen && comparison["schema"] == SCHEMA, "unsupported comparison report");
                report.history = true;
                report.snapshot = Snapshot::from_json(&comparison["current"])?;
                ensure!(doc["findings"].is_array(), "missing comparison findings");
            }
            if doc["findings"].is_array() {
                if !report.history
                    && let Some(timestamp) = doc["metadata"]["scan_timestamp"].as_str()
                {
                    report.snapshot.scan_timestamp = Some(timestamp.to_owned());
                }
                for value in doc["findings"].as_array_mut().unwrap().drain(..) {
                    let row = Row::read(value, report.history)?;
                    if report.history {
                        ensure!(
                            !report.rows.contains_key(&row.comparison.id),
                            "duplicate comparison ID"
                        );
                    }
                    report.insert(row);
                }
                seen = true;
            } else if doc.get("finding").is_some() {
                report.insert(Row::read(doc, false)?);
                seen = true;
                continue;
            } else if !doc["audit"].is_object() && !doc["access_map"].is_array() {
                bail!("expected native Kingfisher JSON or JSONL");
            }
            if let Some(audit) = doc.get("audit").filter(|v| !v.is_null()) {
                if let Some(id) = audit["run_id"].as_str() {
                    ensure!(
                        run_id.get_or_insert_with(|| id.to_string()) == id,
                        "report mixes multiple scan runs"
                    );
                }
                repo_keys = report.snapshot.read_audit(audit)?;
                seen = true;
            }
        }
        ensure!(seen, "report contains no scan results or audit");
        if !report.history {
            let snapshot = &report.snapshot;
            let portfolio = snapshot.portfolio_scope();
            for row in report.rows.values_mut() {
                let state = &mut row.comparison;
                state.first_seen_at.clone_from(&snapshot.scan_timestamp);
                state.last_seen_at.clone_from(&snapshot.scan_timestamp);
                state.scan_scope.clone_from(&snapshot.scan_scope);
                let path = row.finding.path.replace('\\', "/");
                state.repository_scope = row
                    .finding
                    .git_metadata
                    .as_ref()
                    .and_then(|git| repo_keys.get(&repo_name(&git.repository_url)))
                    .or_else(|| {
                        Path::new(&path).ancestors().find_map(|p| repo_keys.get(p.to_str()?))
                    })
                    .cloned();
                if state.repository_scope.is_none() {
                    state.portfolio_scope.clone_from(&portfolio);
                }
            }
        }
        Ok(report)
    }

    fn insert(&mut self, row: Row) {
        // Multiple Git commits may repeat the same occurrence. Keep the
        // strongest evidence once, independent of worker completion order.
        self.rows
            .entry(row.comparison.id.clone())
            .and_modify(|stored| {
                if row.finding.validation.outcome.is_verified_active() {
                    stored.finding.validation.outcome = ValidationOutcome::VerifiedActive;
                    stored.finding.validation.status =
                        ValidationOutcome::VerifiedActive.display_name().to_owned();
                    stored.comparison.last_outcome = ValidationOutcome::VerifiedActive;
                }
            })
            .or_insert(row);
    }
}

#[derive(Default, Serialize)]
struct Summary {
    new: usize,
    known: usize,
    resolved: usize,
    reintroduced: usize,
    unconfirmed: usize,
    newly_active: usize,
    new_rule: usize,
}

#[derive(Serialize)]
struct Comparison {
    schema: &'static str,
    previous_at: Option<String>,
    current: Snapshot,
    summary: Summary,
}

#[derive(Serialize)]
struct Diff {
    comparison: Comparison,
    findings: Vec<Row>,
}

fn compare(mut previous: Report, current: Report) -> Diff {
    let snapshot = current.snapshot;
    let mut findings = Vec::with_capacity(current.rows.len());
    let mut summary = Summary::default();
    for (id, mut row) in current.rows {
        let state = &mut row.comparison;
        if let Some(old) = previous.rows.remove(&id) {
            let prior = old.comparison;
            if prior.first_seen_at.is_some() {
                state.first_seen_at = prior.first_seen_at;
            }
            state.resolved_at = prior.resolved_at;
            state.newly_active =
                state.last_outcome.is_verified_active() && !prior.last_outcome.is_verified_active();
            if prior.change == Change::Resolved {
                state.change = Change::Reintroduced;
                summary.reintroduced += 1;
            } else {
                state.change = Change::Known;
                summary.known += 1;
            }
        } else {
            state.new_rule =
                previous.snapshot.rule_ids.as_ref().is_some_and(|ids| !ids.contains(&row.rule.id));
            summary.new += 1;
        }
        summary.new_rule += usize::from(state.new_rule);
        summary.newly_active += usize::from(state.newly_active);
        findings.push(row);
    }

    let portfolio = snapshot.portfolio_scope().filter(|_| {
        snapshot.coverage.as_ref().is_some_and(|summary| !summary.incomplete())
            && snapshot.repositories.values().all(|&ok| ok)
    });
    for mut row in previous.rows.into_values() {
        let resolved = row.comparison.change == Change::Resolved;
        if resolved || snapshot.covers(&row, portfolio.as_deref()) {
            if !resolved {
                row.comparison.resolved_at.clone_from(&snapshot.scan_timestamp);
                summary.resolved += 1;
            }
            row.comparison.change = Change::Resolved;
        } else {
            row.comparison.change = Change::Unconfirmed;
            summary.unconfirmed += 1;
        }
        row.comparison.new_rule = false;
        row.comparison.newly_active = false;
        row.finding.validation = Validation::default();
        findings.push(row);
    }

    Diff {
        comparison: Comparison {
            schema: SCHEMA,
            previous_at: previous.snapshot.scan_timestamp,
            current: snapshot,
            summary,
        },
        findings,
    }
}

impl Diff {
    fn pretty(&self, out: &mut impl Write) -> Result<()> {
        let summary = &self.comparison.summary;
        writeln!(out, "Kingfisher report comparison")?;
        if let Some(coverage) = &self.comparison.current.coverage {
            writeln!(
                out,
                "Repositories completed   {} / {}",
                coverage.scan_succeeded, coverage.discovered
            )?;
        }
        for (label, count) in [
            ("New", summary.new),
            ("Known", summary.known),
            ("Newly resolved", summary.resolved),
            ("Reintroduced", summary.reintroduced),
            ("Unconfirmed", summary.unconfirmed),
            ("Newly active", summary.newly_active),
            ("Newly enabled rule", summary.new_rule),
        ] {
            writeln!(out, "{label:<24} {count}")?;
        }
        for row in &self.findings {
            let state = &row.comparison;
            let safe = kingfisher_core::sanitize_terminal_line;
            write!(out, "\n{:<13} {}  ", state.change.label(), safe(&row.rule.id))?;
            if let Some(repo) = &row.finding.git_metadata {
                write!(out, "{}  ", safe(&repo.repository_url))?;
            }
            write!(out, "{}:{}", safe(&row.finding.path), row.finding.line)?;
            if let Some(source_file) = &row.finding.source_file {
                write!(out, " ({})", safe(source_file))?;
            }
            write!(out, "  [{}]", safe(&row.finding.fingerprint))?;
            for (enabled, label) in
                [(state.newly_active, "newly active"), (state.new_rule, "new rule")]
            {
                if enabled {
                    write!(out, "  ({label})")?;
                }
            }
        }
        writeln!(out)?;
        Ok(())
    }
}

pub(crate) fn run(args: DiffArgs) -> Result<()> {
    let previous = Report::read(&args.previous)?;
    let current = Report::read(&args.current)?;
    ensure!(!current.history, "current input must be a scan report");
    if let Some(path) = &args.output.output
        && path.try_exists()?
    {
        for input in [&args.previous, &args.current] {
            ensure!(!same_file::is_same_file(input, path)?, "output would overwrite an input file");
        }
    }
    let diff = compare(previous, current);
    let mut out = args.output.get_writer()?;
    match args.output.format {
        DiffFormat::Pretty => diff.pretty(&mut out)?,
        DiffFormat::Json => {
            serde_json::to_writer(&mut *out, &diff)?;
            writeln!(out)?;
        }
        DiffFormat::Toon => writeln!(out, "{}", crate::toon::encode_llm_friendly(&diff)?)?,
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(doc: &Value) -> Report {
        Report::parse(doc.to_string().as_bytes()).unwrap()
    }

    fn finding() -> Value {
        json!({"rule": {"id": "custom.example"}, "finding": {"fingerprint": "11", "path": "one"}})
    }

    #[test]
    fn invalid_record_stops_before_reading_the_rest_of_the_stream() {
        let mut input = std::io::Cursor::new(b"{}\n{\"findings\":[]}");
        assert!(Report::parse(&mut input).is_err());
        assert!(input.position() < input.get_ref().len() as u64);
    }

    #[test]
    fn comparison_id_is_stable_and_scoped_to_the_repository() {
        let row = Row::read(finding(), false).unwrap();
        assert_eq!(
            row.comparison.id,
            "bacba8e4450377ccb7ed7d590e95f4889723b5a93f608a0b073fa6d57f6c60c0"
        );
        let mut doc = finding();
        doc["finding"]["git_metadata"] = json!({
            "repository_url":"https://user:PRIVATE@example.test/org/project?key=PRIVATE",
            "repository_id":7, "commit":{"message":"PRIVATE"}
        });
        let scoped = Row::read(doc.clone(), false).unwrap();
        assert_ne!(scoped.comparison.id, row.comparison.id);
        let saved = serde_json::to_string(&scoped).unwrap();
        assert!(!saved.contains("PRIVATE"));
        assert!(saved.contains("https://example.test/org/project"));
        doc["finding"]["git_metadata"]["repository_id"] = json!(8);
        assert_ne!(scoped.comparison.id, Row::read(doc, false).unwrap().comparison.id);
    }

    fn audited() -> Value {
        json!({
            "findings": [finding()], "scan_scope":"same", "rule_ids": ["custom.example"], "filtered_results": false,
            "audit": {
                "run_id":"A", "completed_at":"2026-03-01T12:00:00Z",
                "summary":{"discovered":1, "scan_succeeded":1},
                "repositories":[{"repository":"repo", "scan":{"status":"completed"}, "git": null}]
            }
        })
    }

    #[test]
    fn require_comparable_coverage_and_keep_the_original_scope_across_gaps() {
        let mut complete = audited();
        complete["findings"] = json!([]);
        for (pointer, value) in [
            ("/audit", Value::Null),
            ("/audit/completed_at", Value::Null),
            ("/audit/repositories/0/repository", json!("other")),
            ("/audit/repositories/0/scan/status", json!("partial")),
            ("/audit/repositories/0/git", json!({"scope":"branch_history"})),
            ("/scan_scope", json!("narrow")),
            ("/rule_ids", json!(["other"])),
            ("/filtered_results", json!(true)),
        ] {
            let mut changed = complete.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            let diff = compare(read(&audited()), read(&changed));
            assert_eq!(diff.comparison.summary.unconfirmed, 1, "{pointer}");
            let restored = compare(read(&serde_json::to_value(diff).unwrap()), read(&complete));
            assert_eq!(restored.comparison.summary.resolved, 1, "{pointer}");
        }
    }

    #[test]
    fn completed_repositories_can_resolve_independently_of_failed_ones() {
        let mut doc = audited();
        doc["findings"] = json!([finding(), finding()]);
        doc["audit"]["repositories"] = json!([null, null]);
        for (index, name) in ["alpha", "beta"].into_iter().enumerate() {
            let repo = format!("https://example.test/org/{name}");
            doc["findings"][index]["finding"]["git_metadata"] = json!({"repository_url":repo});
            doc["audit"]["repositories"][index] =
                json!({"repository":repo,"scan":{"status":"completed"}});
        }
        doc["audit"]["summary"] = json!({"discovered":2,"scan_succeeded":2});
        let before = read(&doc);
        assert_eq!(before.rows.len(), 2);
        doc["findings"] = json!([]);
        doc["audit"]["repositories"][1]["scan"]["status"] = json!("partial");
        doc["audit"]["summary"] = json!({"discovered":2,"scan_succeeded":1,"scan_partial":1});
        let result = compare(before, read(&doc));
        assert_eq!(result.comparison.summary.resolved, 1);
        assert_eq!(result.comparison.summary.unconfirmed, 1);
    }

    #[test]
    fn reject_mixed_runs_and_repeated_history_entries() {
        let mut next = audited();
        next["audit"]["run_id"] = json!("B");
        let mixed = format!("{}\n{}", audited(), next);
        assert!(Report::parse(mixed.as_bytes()).is_err());
        let diff = compare(read(&audited()), read(&next));
        let mut doc = serde_json::to_value(diff).unwrap();
        doc["findings"] = json!([doc["findings"][0], doc["findings"][0]]);
        assert!(Report::parse(doc.to_string().as_bytes()).is_err());
    }

    #[test]
    fn pretty_diff_escapes_unicode_bidi_and_ansi_controls() {
        let mut next = audited();
        next["findings"][0]["finding"]["path"] = json!("dir/\u{202E}txt.exe\x1b[31m");
        let diff = compare(read(&json!({"findings": []})), read(&next));
        let mut out = Vec::new();
        diff.pretty(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains('\u{202E}'), "got: {text:?}");
        assert!(!text.contains('\x1b'), "got: {text:?}");
        assert!(text.contains("\\u{202e}"), "got: {text:?}");
    }
}

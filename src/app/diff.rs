//! Compare saved snapshots without loading rules, validating credentials, or
//! retaining snippets, response bodies, commands, or access-map data.
use std::{
    borrow::Cow,
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader, Write},
    path::Path,
};

use crate::cli::commands::diff::{DiffArgs, DiffFormat};
use anyhow::{Context, Result, bail, ensure};
use kingfisher_core::{
    ValidationOutcome, hex,
    json_de::{self, JsonObj},
};
use kingfisher_scanner::__cli_internals::crypto_hash;
use serde_json::{Map, Value};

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

#[derive(Default)]
struct Coverage {
    discovered: usize,
    scan_succeeded: usize,
    fetch_failed: usize,
    scan_failed: usize,
    scan_partial: usize,
    pending: usize,
}

impl Coverage {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.usize("discovered", self.discovered);
        o.usize("scan_succeeded", self.scan_succeeded);
        o.usize("fetch_failed", self.fetch_failed);
        o.usize("scan_failed", self.scan_failed);
        o.usize("scan_partial", self.scan_partial);
        o.usize("pending", self.pending);
        o.into_value()
    }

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

#[derive(Default)]
struct Snapshot {
    scan_timestamp: Option<String>,
    rule_ids: Option<Vec<String>>,
    scan_scope: Option<String>,
    coverage: Option<Coverage>,
    filtered_results: bool,
    complete_audit: bool,
    // Hashed repository + Git scope. No fetch errors or source credentials.
    repositories: HashMap<String, bool>,
}

impl Snapshot {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.opt_str_null("scan_timestamp", self.scan_timestamp.as_deref());
        o.opt_strs_null("rule_ids", self.rule_ids.as_deref());
        o.opt_str_null("scan_scope", self.scan_scope.as_deref());
        o.opt_val_null("coverage", self.coverage.as_ref().map(Coverage::to_json));
        o.bool("filtered_results", self.filtered_results);
        o.bool("complete_audit", self.complete_audit);
        let mut repos = Map::new();
        for (k, &v) in &self.repositories {
            repos.insert(k.clone(), Value::Bool(v));
        }
        o.val("repositories", Value::Object(repos));
        o.into_value()
    }
}

fn next_json_chunk(reader: &mut impl BufRead, buf: &mut Vec<u8>) -> Result<bool> {
    buf.clear();
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escape = false;
    let mut saw_non_ws = false;
    loop {
        let start = buf.len();
        let n = reader.read_until(b'\n', buf)?;
        if n == 0 {
            return Ok(saw_non_ws);
        }
        for &b in &buf[start..] {
            if in_string {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_string = false;
                }
            } else {
                match b {
                    b'"' => {
                        in_string = true;
                        saw_non_ws = true;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        saw_non_ws = true;
                    }
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        saw_non_ws = true;
                    }
                    b' ' | b'\t' | b'\r' | b'\n' => {}
                    _ => {
                        saw_non_ws = true;
                    }
                }
            }
        }
        if saw_non_ws && !in_string && depth == 0 {
            return Ok(true);
        }
    }
}

fn parse_string_set(value: &Value) -> Result<Vec<String>> {
    let arr = value.as_array().context("expected array of strings")?;
    let mut items: Vec<String> = arr
        .iter()
        .map(|item| item.as_str().map(str::to_owned).context("expected string"))
        .collect::<Result<_>>()?;
    crate::util::sort_stable_by(&mut items, |a, b| a.cmp(b));
    items.dedup();
    Ok(items)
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
        let mut repositories = HashMap::new();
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
    let mut hash = crypto_hash::Sha256Hasher::new();
    hash.update(repo_name(record["repository"].as_str().unwrap_or_default()).as_bytes());
    hash.update(&[0]);
    hash.update(&serde_json::to_vec(&scope).expect("JSON values serialize"));
    hex::encode(hash.finalize())
}

impl Snapshot {
    fn read_audit(&mut self, audit: &Value) -> Result<HashMap<String, String>> {
        let mut repo_keys = HashMap::new();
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
            || self
                .rule_ids
                .as_ref()
                .is_some_and(|rules| rules.binary_search(&row.rule.id).is_err())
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
        let mut keys: Vec<&String> = self.repositories.keys().collect();
        crate::util::sort_stable_by(&mut keys, |a, b| a.cmp(b));
        let mut digest = crypto_hash::Sha256Hasher::new();
        digest.update(&(count as u64).to_le_bytes());
        for scope in keys {
            digest.update(scope.as_bytes());
        }
        Some(hex::encode(digest.finalize()))
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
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

#[derive(Default)]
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
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("id", &self.id);
        o.str("change", self.change.label());
        o.opt_str_null("first_seen_at", self.first_seen_at.as_deref());
        o.opt_str_null("last_seen_at", self.last_seen_at.as_deref());
        o.opt_str_null("resolved_at", self.resolved_at.as_deref());
        o.str("last_outcome", self.last_outcome.as_str());
        o.bool("new_rule", self.new_rule);
        o.bool("newly_active", self.newly_active);
        o.opt_str_null("scan_scope", self.scan_scope.as_deref());
        o.opt_str_null("repository_scope", self.repository_scope.as_deref());
        o.opt_str_null("portfolio_scope", self.portfolio_scope.as_deref());
        o.into_value()
    }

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

struct Rule {
    id: String,
    name: String,
}

impl Rule {
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("id", &self.id);
        o.str("name", &self.name);
        o.into_value()
    }
}

struct Validation {
    outcome: ValidationOutcome,
    status: String,
}

impl Validation {
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("outcome", self.outcome.as_str());
        o.str("status", &self.status);
        o.into_value()
    }
}

impl Default for Validation {
    fn default() -> Self {
        let outcome = ValidationOutcome::NotAttempted;
        Self { outcome, status: outcome.display_name().to_owned() }
    }
}

struct Finding {
    fingerprint: String,
    path: String,
    source_file: Option<String>,
    line: u32,
    column_start: u32,
    confidence: String,
    validation: Validation,
    git_metadata: Option<Repository>,
}

impl Finding {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("fingerprint", &self.fingerprint);
        o.str("path", &self.path);
        o.opt_str("source_file", self.source_file.as_deref());
        o.u64("line", u64::from(self.line));
        o.u64("column_start", u64::from(self.column_start));
        o.str("confidence", &self.confidence);
        o.val("validation", self.validation.to_json());
        o.opt_val("git_metadata", self.git_metadata.as_ref().map(Repository::to_json));
        o.into_value()
    }
}

struct Repository {
    repository_url: String,
    repository_id: String,
}

impl Repository {
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("repository_url", &self.repository_url);
        o.nonempty_str("repository_id", &self.repository_id);
        o.into_value()
    }

    fn for_display(raw: &str, id: String) -> Option<Self> {
        let mut url = kingfisher_core::url::Url::parse(raw).ok()?;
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

struct Row {
    rule: Rule,
    finding: Finding,
    comparison: History,
}

impl Row {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.val("rule", self.rule.to_json());
        o.val("finding", self.finding.to_json());
        o.val("comparison", self.comparison.to_json());
        o.into_value()
    }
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
                id: hex::encode(crypto_hash::sha256(&serde_json::to_vec(&identity)?)),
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
    rows: HashMap<String, Row>,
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

    fn parse(mut reader: impl BufRead) -> Result<Self> {
        let mut report = Report::default();
        let mut seen = false;
        let mut run_id = None;
        let mut repo_keys = HashMap::new();
        // JSONL also accepts the per-repository envelopes and terminal audit
        // written to stdout by older parallel scans. Never skip malformed lines.
        // Drop each JSONL record's snippets and responses before reading the next.
        let mut buf = Vec::new();
        while next_json_chunk(&mut reader, &mut buf)? {
            for document in serde_json::Deserializer::from_slice(&buf).into_iter::<Value>() {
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
                    ensure!(
                        !seen && comparison["schema"] == SCHEMA,
                        "unsupported comparison report"
                    );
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

#[derive(Default)]
struct Summary {
    new: usize,
    known: usize,
    resolved: usize,
    reintroduced: usize,
    unconfirmed: usize,
    newly_active: usize,
    new_rule: usize,
}

impl Summary {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.usize("new", self.new);
        o.usize("known", self.known);
        o.usize("resolved", self.resolved);
        o.usize("reintroduced", self.reintroduced);
        o.usize("unconfirmed", self.unconfirmed);
        o.usize("newly_active", self.newly_active);
        o.usize("new_rule", self.new_rule);
        o.into_value()
    }
}

struct Comparison {
    schema: &'static str,
    previous_at: Option<String>,
    current: Snapshot,
    summary: Summary,
}

impl Comparison {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.str("schema", self.schema);
        o.opt_str_null("previous_at", self.previous_at.as_deref());
        o.val("current", self.current.to_json());
        o.val("summary", self.summary.to_json());
        o.into_value()
    }
}

struct Diff {
    comparison: Comparison,
    findings: Vec<Row>,
}

impl Diff {
    #[inline(never)]
    fn to_json(&self) -> Value {
        let mut o = JsonObj::new();
        o.val("comparison", self.comparison.to_json());
        o.vals("findings", self.findings.iter().map(Row::to_json).collect());
        o.into_value()
    }
}

#[cfg(test)]
impl serde::Serialize for Diff {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

#[cfg(test)]
impl serde::Serialize for Snapshot {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

fn compare(mut previous: Report, current: Report) -> Diff {
    let snapshot = current.snapshot;
    let mut findings = Vec::with_capacity(current.rows.len());
    let mut summary = Summary::default();
    let mut current_rows: Vec<(String, Row)> = current.rows.into_iter().collect();
    crate::util::sort_stable_by(&mut current_rows, |a, b| a.0.cmp(&b.0));
    for (id, mut row) in current_rows {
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
            state.new_rule = previous
                .snapshot
                .rule_ids
                .as_ref()
                .is_some_and(|ids| ids.binary_search(&row.rule.id).is_err());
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
    let mut remaining_rows: Vec<(String, Row)> = previous.rows.into_iter().collect();
    crate::util::sort_stable_by(&mut remaining_rows, |a, b| a.0.cmp(&b.0));
    for (_id, mut row) in remaining_rows {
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
            json_de::write_json(&mut *out, &diff.to_json(), false)?;
            writeln!(out)?;
        }
        DiffFormat::Toon => {
            writeln!(out, "{}", crate::toon::encode_llm_friendly(&diff.to_json())?)?
        }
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
        let saved = serde_json::to_string(&scoped.to_json()).unwrap();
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

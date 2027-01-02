//! Alert sinks: post scan results to Slack / Microsoft Teams / a generic webhook.
//!
//! Activated via CLI (`--alert-webhook`) or `kingfisher.yaml`. The dispatch is
//! best-effort: failure to deliver an alert never changes the scan exit code,
//! it only emits a `warn!` on stderr. Every webhook URL is treated as a secret —
//! we redact path/query when logging.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, Result};
use kingfisher_core::url::Url;
use kingfisher_scanner::validation::http_client::{self, Client};
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use kingfisher_core::ValidationOutcome;

use crate::cli::commands::scan::ConfidenceLevel;
use crate::reporter::FindingReporterRecord;

pub mod discord;
pub mod generic;
pub mod googlechat;
pub mod mattermost;
pub mod slack;
pub mod teams;

/// Trigger condition for an alert.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AlertOn {
    /// Only post when at least one finding is reported.
    #[default]
    Findings,
    /// Always post, even on a clean run.
    Always,
}

crate::cli::impl_cli_enum!(AlertOn {
    Findings => "findings",
    Always => "always",
});

/// How much per-finding detail to include in alert payloads.
///
/// `Auto` switches to `Summary` once the per-sink filtered finding count
/// exceeds [`AUTO_DETAIL_THRESHOLD`] — at that volume, chat detail blocks add
/// noise without being actionable, and the operator should be pivoting to the
/// full report (see `--alert-report-url`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertDetail {
    /// Headline + top-rules + report link only. No per-finding lines.
    Summary,
    /// Headline + top-rules + per-finding lines (capped at 10).
    Detail,
    /// `Detail` if filtered findings ≤ [`AUTO_DETAIL_THRESHOLD`], else `Summary`.
    #[default]
    Auto,
}

crate::cli::impl_cli_enum!(AlertDetail {
    Summary => "summary",
    Detail => "detail",
    Auto => "auto",
});

/// Auto-mode threshold: if a sink's filtered finding count exceeds this, the
/// payload drops the per-finding block and points at the full report instead.
pub const AUTO_DETAIL_THRESHOLD: usize = 25;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct AccessMapImpact {
    entry_id: usize,
    resources: usize,
}

type AccessMapImpactIndex = HashMap<String, Vec<AccessMapImpact>>;

/// Scan-only access-map metadata used to correlate findings with successful mapping results.
/// This stays separate from the public report schema.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct AlertAccessMapEntry {
    pub(crate) finding_fingerprints: Vec<String>,
    pub(crate) impacted_resources: usize,
    pub(crate) mapping_succeeded: bool,
}

/// Webhook payload format / target.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertFormat {
    /// Slack incoming-webhook (Block Kit).
    Slack,
    /// Microsoft Teams incoming-webhook (Adaptive Card / MessageCard).
    Teams,
    /// Generic JSON envelope (`{ summary, findings }`).
    Generic,
    /// Discord incoming-webhook (color-coded `embeds`).
    Discord,
    /// Mattermost incoming-webhook (Slack-compatible `attachments`).
    Mattermost,
    /// Google Chat incoming-webhook (`cardsV2` payload).
    Googlechat,
}

crate::cli::impl_cli_enum!(AlertFormat {
    Slack => "slack",
    Teams => "teams",
    Generic => "generic",
    Discord => "discord",
    Mattermost => "mattermost",
    Googlechat => "googlechat",
});

impl AlertFormat {
    /// Heuristic: infer the format from the webhook host when the user did
    /// not pass `--alert-format`.
    pub fn infer_from_url(url: &str) -> Self {
        let host = Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_lowercase));
        match host.as_deref() {
            Some(h) if host_matches(h, "slack.com") => AlertFormat::Slack,
            Some(h)
                if host_matches(h, "office.com")
                    || host_matches(h, "webhook.office.com")
                    || host_matches(h, "webhook.office.net") =>
            {
                AlertFormat::Teams
            }
            Some(h) if host_matches(h, "discord.com") || host_matches(h, "discordapp.com") => {
                AlertFormat::Discord
            }
            Some(h) if host_matches(h, "chat.googleapis.com") => AlertFormat::Googlechat,
            _ => AlertFormat::Generic,
        }
    }
}

/// Which findings a sink is allowed to report, independent of `min_confidence`.
///
/// `AccessMapOnly` requires both a verified-active finding and a successful
/// correlated mapping. A mapping alone is insufficient: some capabilities allow
/// mapping after an inconclusive but reachable validation response.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertFindingFilter {
    /// No filtering by validation status or access-map result.
    #[default]
    All,
    /// Drop `VerifiedInactive` findings; keep active + unknown/not-attempted.
    ExcludeInactive,
    /// Keep only `VerifiedActive` findings. Note this excludes `Assumed`, which
    /// was never live-validated.
    OnlyActive,
    /// Keep only findings with a matching successful `--blast-radius` result
    /// and a `VerifiedActive` validation outcome.
    AccessMapOnly,
}

crate::cli::impl_cli_enum!(AlertFindingFilter {
    All => "all",
    ExcludeInactive => "exclude-inactive",
    OnlyActive => "only-active",
    AccessMapOnly => "access-map-only",
});

/// One configured webhook destination. `--alert-webhook` may be repeated to
/// produce more than one. The config-file equivalent is `alerts.webhooks[]`.
#[derive(Clone, Debug)]
pub struct AlertSink {
    pub url: String,
    pub format: AlertFormat,
    pub on: AlertOn,
    pub min_confidence: ConfidenceLevel,
    pub include_secret: bool,
    /// Pivot link rendered in the payload — typically the URL of the full
    /// report artifact (CI run, S3 object, SARIF in Code Scanning, etc).
    /// `None` omits the link from the payload.
    pub report_url: Option<String>,
    /// How much per-finding detail to include. `Auto` is resolved against the
    /// per-sink filtered finding count at dispatch time before the payload
    /// builder runs, so each `build_payload` only sees `Summary` or `Detail`.
    pub detail: AlertDetail,
    /// Which findings this sink is allowed to report, on top of `min_confidence`.
    pub finding_filter: AlertFindingFilter,
    /// When `true`, skip this sink entirely if filtering (min-confidence +
    /// finding_filter) leaves nothing to report — except for `on: Always`
    /// sinks, which are heartbeats and always post so that silence keeps
    /// meaning "the scan never ran". Defaults to `false` to preserve
    /// pre-existing behavior on upgrade.
    pub prevent_empty: bool,
}

/// Summary numbers we surface to every sink, regardless of format.
///
/// Built per-sink in `dispatch` from that sink's own filtered finding list, so
/// counts describe that filtered list even when detail rendering is capped.
/// `unfiltered_total` retains the whole-scan count so payloads can distinguish
/// a clean scan from one whose findings were all excluded by sink filters.
///
/// Per-sink fields (`report_url`, `detail`, `unfiltered_total`) are overlaid
/// by `dispatch` immediately after construction. They are intentionally not
/// parameters of `from_findings` because they don't derive from the (already
/// filtered) finding list passed to it.
#[derive(Clone, Debug, Serialize)]
pub struct AlertSummary {
    pub total: usize,
    pub active: usize,
    pub inactive: usize,
    pub unknown: usize,
    pub by_rule: Vec<(String, usize)>,
    pub kingfisher_version: String,
    pub target: Option<String>,
    /// Pivot link, copied from the per-sink configuration. `None` → no link
    /// is rendered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_url: Option<String>,
    /// Resolved detail level (`Summary` or `Detail`, never `Auto`).
    pub detail: AlertDetail,
    /// Sum of resource counts from distinct successful access-map entries
    /// correlated with this sink's findings. Repeated occurrences of one mapping
    /// count once. `0` when no successful mappings are correlated.
    pub impacted_resources: usize,
    /// Whole-scan finding count, before this sink's `min_confidence` /
    /// `finding_filter` were applied. Used only to distinguish "the scan
    /// found nothing" (`unfiltered_total == 0`) from "this sink's filters
    /// excluded everything the scan found" (`unfiltered_total > 0 && total
    /// == 0`) — payload builders must not otherwise use this in place of
    /// `total`.
    pub unfiltered_total: usize,
}

impl AlertSummary {
    /// Build a whole-scan alert summary without access-map context.
    ///
    /// Kept as the stable public entry point for library callers. Alert dispatch uses the
    /// per-sink helper below after applying sink-specific filters.
    pub fn from_findings(findings: &[FindingReporterRecord], target: Option<String>) -> Self {
        let findings: Vec<_> = findings.iter().collect();
        Self::from_filtered_findings(&findings, target, &HashMap::new())
    }

    /// `access_map_impact` maps a finding's fingerprint to its successful
    /// access-map entries (see `dispatch`); pass an empty map when access-map
    /// data isn't available.
    fn from_filtered_findings(
        findings: &[&FindingReporterRecord],
        target: Option<String>,
        access_map_impact: &AccessMapImpactIndex,
    ) -> Self {
        let mut active = 0usize;
        let mut inactive = 0usize;
        let mut unknown = 0usize;
        let mut impacted_resources = 0usize;
        let mut counted_access_map_entries = HashSet::new();
        let mut by_rule_map: HashMap<String, usize> = HashMap::new();
        for f in findings {
            *by_rule_map.entry(f.rule.id.clone()).or_default() += 1;
            match f.finding.validation.outcome {
                ValidationOutcome::VerifiedActive => active += 1,
                ValidationOutcome::VerifiedInactive => inactive += 1,
                _ => unknown += 1,
            }
            if let Some(impacts) = access_map_impact.get(&f.finding.fingerprint) {
                for impact in impacts {
                    if counted_access_map_entries.insert(impact.entry_id) {
                        impacted_resources += impact.resources;
                    }
                }
            }
        }
        let mut by_rule: Vec<(String, usize)> = by_rule_map.into_iter().collect();
        crate::util::sort_stable_by(&mut by_rule, |a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        by_rule.truncate(5);

        Self {
            total: findings.len(),
            active,
            inactive,
            unknown,
            by_rule,
            kingfisher_version: env!("CARGO_PKG_VERSION").to_string(),
            target,
            report_url: None,
            // Placeholder; `dispatch` overwrites this per-sink with a resolved
            // value (`Summary` or `Detail`) before calling `build_payload`.
            detail: AlertDetail::Detail,
            impacted_resources,
            // Placeholder; `dispatch` overwrites this immediately with the
            // whole-scan finding count.
            unfiltered_total: 0,
        }
    }
}

/// Build a reqwest client suitable for outbound webhook POSTs. Webhook hosts
/// are public services; we always run with strict TLS validation here even if
/// the user passed `--tls-mode=off` for credential validation, since the user
/// almost certainly does not intend to lower TLS for their own paging service.
fn build_client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .redirect(http_client::redirect::Policy::none())
        .user_agent(format!("kingfisher/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed to build webhook HTTP client")
}

/// Tail-match a hostname against a webhook host so substrings like
/// `not-slack.com.attacker.example` cannot be misclassified.
fn host_matches(host: &str, suffix: &str) -> bool {
    host == suffix || host.ends_with(&format!(".{suffix}"))
}

/// Validate a webhook URL.
///
/// Webhook URLs typically embed a secret token in the path (e.g.
/// `hooks.slack.com/services/T0/B0/<secret>`) and the payload contains
/// finding metadata, so the transport must protect both. Default policy:
///
/// * Must parse and have a non-empty host.
/// * Scheme must be `https`.
/// * `http` is allowed *only* when the host is a loopback address
///   (`localhost`, `127.0.0.0/8`, `::1`) — useful for local development and
///   on-host webhook receivers without exposing webhooks-in-the-clear on a
///   network.
pub fn validate_webhook_url(url: &str) -> Result<()> {
    parse_webhook_url(url).map(drop)
}

fn parse_webhook_url(url: &str) -> Result<Url> {
    let parsed = Url::parse(url)
        .with_context(|| format!("invalid webhook URL `{}`", redact_for_log(url)))?;
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("");
    if host.is_empty() {
        anyhow::bail!("webhook URL `{}` has no host", redact_for_log(url));
    }
    match scheme {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        "http" => {
            anyhow::bail!(
                "webhook URL `{}` uses cleartext `http://`; webhook tokens and finding \
                 metadata must not traverse the network unencrypted. Use `https://`, or a \
                 loopback host (`localhost`/`127.0.0.1`/`::1`) for local testing.",
                redact_for_log(url)
            );
        }
        _ => {
            anyhow::bail!(
                "webhook URL `{}` uses unsupported scheme `{scheme}` (only `https` is \
                 allowed; `http` is allowed only for loopback hosts)",
                redact_for_log(url)
            );
        }
    }
    Ok(parsed)
}

/// True when `host` resolves unambiguously to the local machine — i.e. the
/// loopback hostname or any IPv4 in `127.0.0.0/8` or the IPv6 loopback `::1`.
/// We deliberately do not consult DNS; only literal hostnames and IP
/// literals count, so a malicious resolver cannot trick us into accepting
/// `http://` for a remote host.
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    // `url::Url::host_str` keeps the surrounding `[...]` on IPv6 literals;
    // `IpAddr::from_str` rejects that form, so strip the brackets first.
    let trimmed = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn redact_for_log(url: &str) -> String {
    redact_webhook(url)
}

/// Redact the path/query of a webhook URL so we never log the full secret token
/// embedded by Slack/Teams/etc. e.g. `https://hooks.slack.com/services/...` →
/// `https://hooks.slack.com/<redacted>`.
pub fn redact_webhook(url: &str) -> String {
    match Url::parse(url) {
        Ok(u) => {
            let scheme = u.scheme();
            let host = u.host_str().unwrap_or("");
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            format!("{scheme}://{host}{port}/<redacted>")
        }
        Err(_) => "<unparseable webhook url>".to_string(),
    }
}

/// Dispatch the configured alerts. Best-effort: a bad webhook produces a
/// `warn!` and never propagates as an error to the caller.
pub fn dispatch(sinks: &[AlertSink], findings: &[FindingReporterRecord], target: Option<String>) {
    dispatch_with_context(sinks, findings, &[], target, false);
}

/// Dispatch alerts with scan-only access-map correlation and dry-run context.
///
/// `access_map` is the (possibly empty) set of `--blast-radius` results for this scan; it is used
/// both for `AlertFindingFilter::AccessMapOnly` filtering and to populate
/// `AlertSummary::impacted_resources`. `dry_run` builds and logs each sink's resolved payload
/// instead of POSTing it.
#[doc(hidden)]
pub fn dispatch_with_context(
    sinks: &[AlertSink],
    findings: &[FindingReporterRecord],
    access_map: &[AlertAccessMapEntry],
    target: Option<String>,
    dry_run: bool,
) {
    if sinks.is_empty() {
        return;
    }
    let mut client = None;
    if dry_run && sinks.iter().any(|sink| sink.include_secret) {
        warn!("alert dry-run: include_secret is ignored; dry-run payloads are always redacted");
    }

    let unfiltered_total = findings.len();
    let access_map_impact = build_access_map_impact(access_map);
    debug!("alert dispatch: total={} sinks={}", unfiltered_total, sinks.len());

    for sink in sinks {
        if matches!(sink.on, AlertOn::Findings) && unfiltered_total == 0 {
            debug!(
                "alert dispatch: skipping {} (on=findings, no findings)",
                redact_webhook(&sink.url)
            );
            continue;
        }
        let filtered: Vec<&FindingReporterRecord> = findings
            .iter()
            .filter(|f| matches_min_confidence(&f.finding.confidence, sink.min_confidence))
            .filter(|f| {
                matches_finding_filter(
                    f.finding.validation.outcome,
                    &f.finding.fingerprint,
                    sink.finding_filter,
                    &access_map_impact,
                )
            })
            .collect();

        // `on: Always` is an explicit heartbeat: the operator has asked for a
        // message on every run so that silence means "the scan didn't run".
        // `prevent_empty` must not be able to reintroduce silence there —
        // otherwise a run whose findings were all filtered out is
        // indistinguishable from a dead CI job.
        let is_heartbeat_sink = matches!(sink.on, AlertOn::Always);
        if sink.prevent_empty && filtered.is_empty() && !is_heartbeat_sink {
            debug!(
                "alert dispatch: skipping {} (filters left nothing to report)",
                redact_webhook(&sink.url)
            );
            continue;
        }

        // Per-sink summary, built from this sink's own filtered set, and
        // resolve `Auto` based on this sink's filtered count.
        let resolved_detail = match sink.detail {
            AlertDetail::Auto => {
                if filtered.len() > AUTO_DETAIL_THRESHOLD {
                    AlertDetail::Summary
                } else {
                    AlertDetail::Detail
                }
            }
            other => other,
        };
        let mut summary =
            AlertSummary::from_filtered_findings(&filtered, target.clone(), &access_map_impact);
        summary.report_url = sink.report_url.clone();
        summary.detail = resolved_detail;
        summary.unfiltered_total = unfiltered_total;

        let payload = build_sink_payload(sink, &summary, &filtered, dry_run);

        if dry_run {
            info!(
                "alert dry-run: would POST to {} ({} finding(s)):\n{}",
                redact_webhook(&sink.url),
                filtered.len(),
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
            continue;
        }

        if client.is_none() {
            client = match build_client() {
                Ok(client) => Some(client),
                Err(e) => {
                    warn!("alert dispatch: failed to build HTTP client: {}", e);
                    return;
                }
            };
        }

        match post(client.as_ref().expect("client initialized above"), &sink.url, &payload) {
            Ok(()) => {
                info!("alert posted to {}", redact_webhook(&sink.url));
            }
            Err(e) => {
                warn!("alert dispatch failed for {}: {}", redact_webhook(&sink.url), e);
            }
        }
    }
}

fn build_access_map_impact(access_map: &[AlertAccessMapEntry]) -> AccessMapImpactIndex {
    let mut index = HashMap::new();

    for (entry_id, entry) in access_map.iter().enumerate() {
        if !entry.mapping_succeeded {
            continue;
        }

        // The entry id lets summaries avoid multiplying impact when one credential appears at
        // multiple finding offsets.
        let fingerprints: HashSet<&str> =
            entry.finding_fingerprints.iter().map(String::as_str).collect();

        for fingerprint in fingerprints {
            index
                .entry(fingerprint.to_string())
                .or_insert_with(Vec::new)
                .push(AccessMapImpact { entry_id, resources: entry.impacted_resources });
        }
    }

    index
}

fn build_sink_payload(
    sink: &AlertSink,
    summary: &AlertSummary,
    findings: &[&FindingReporterRecord],
    dry_run: bool,
) -> serde_json::Value {
    // Dry-run payloads are commonly persisted in terminal or CI logs. Keep them redacted even
    // when the real sink is explicitly configured to include truncated secrets.
    let include_secret = sink.include_secret && !dry_run;
    match sink.format {
        AlertFormat::Slack => slack::build_payload(summary, findings, include_secret),
        AlertFormat::Teams => teams::build_payload(summary, findings, include_secret),
        AlertFormat::Generic => generic::build_payload(summary, findings, include_secret),
        AlertFormat::Discord => discord::build_payload(summary, findings, include_secret),
        AlertFormat::Mattermost => mattermost::build_payload(summary, findings, include_secret),
        AlertFormat::Googlechat => googlechat::build_payload(summary, findings, include_secret),
    }
}

fn matches_min_confidence(finding_confidence: &str, threshold: ConfidenceLevel) -> bool {
    let level = match finding_confidence {
        "Low" => ConfidenceLevel::Low,
        "Medium" => ConfidenceLevel::Medium,
        "High" => ConfidenceLevel::High,
        _ => ConfidenceLevel::Medium,
    };
    level >= threshold
}

fn matches_finding_filter(
    outcome: ValidationOutcome,
    fingerprint: &str,
    filter: AlertFindingFilter,
    access_map_impact: &AccessMapImpactIndex,
) -> bool {
    match filter {
        AlertFindingFilter::All => true,
        AlertFindingFilter::ExcludeInactive => outcome != ValidationOutcome::VerifiedInactive,
        AlertFindingFilter::OnlyActive => outcome.is_verified_active(),
        AlertFindingFilter::AccessMapOnly => {
            outcome.is_verified_active() && access_map_impact.contains_key(fingerprint)
        }
    }
}

fn post(client: &Client, url: &str, payload: &serde_json::Value) -> Result<()> {
    let destination = parse_webhook_url(url)?;
    let resp = client
        .post(destination)
        .json(payload)
        .send()
        .map_err(http_client::Error::without_url)
        .with_context(|| format!("POST to {} failed", redact_webhook(url)))?;
    let status = resp.status();
    if !status.is_success() {
        let raw = crate::util::read_response_text_prefix(resp, 1024);
        let sanitized = kingfisher_core::sanitize_terminal_line(&raw);
        let preview: String = sanitized.chars().take(200).collect();
        anyhow::bail!("webhook returned HTTP {}: {}", status, preview);
    }
    Ok(())
}

#[inline(never)]
pub(crate) fn json_obj(entries: &mut [(&str, Value)]) -> Value {
    let mut map = Map::new();
    for (k, v) in entries {
        map.insert((*k).to_string(), std::mem::take(v));
    }
    Value::Object(map)
}

#[inline(never)]
pub(crate) fn severity_index(summary: &AlertSummary) -> usize {
    if summary.active > 0 {
        2
    } else if summary.total > 0 || summary.unfiltered_total > 0 {
        1
    } else {
        0
    }
}

#[inline(never)]
pub(crate) fn format_header(
    summary: &AlertSummary,
    prefix_active_emoji: bool,
    include_breakdown: bool,
) -> String {
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    if summary.total == 0 {
        if summary.unfiltered_total > 0 {
            format!(
                "Kingfisher: scan complete — 0 of {} finding{} matched this alert's filters",
                summary.unfiltered_total,
                plural(summary.unfiltered_total),
            )
        } else {
            "Kingfisher: scan complete — no findings".to_string()
        }
    } else if !include_breakdown {
        format!("Kingfisher: {} finding{}", summary.total, plural(summary.total))
    } else {
        let prefix = if prefix_active_emoji && summary.active > 0 { "🚨 " } else { "" };
        if summary.impacted_resources > 0 {
            format!(
                "{prefix}Kingfisher: {} finding{} ({} active, {} inactive, {} unknown, {} impacted resource{})",
                summary.total,
                plural(summary.total),
                summary.active,
                summary.inactive,
                summary.unknown,
                summary.impacted_resources,
                plural(summary.impacted_resources),
            )
        } else {
            format!(
                "{prefix}Kingfisher: {} finding{} ({} active, {} inactive, {} unknown)",
                summary.total,
                plural(summary.total),
                summary.active,
                summary.inactive,
                summary.unknown,
            )
        }
    }
}

#[inline(never)]
pub(crate) fn format_summary_suppressed(total: usize, open_em: &str, close_em: &str) -> String {
    format!(
        "{open_em}{total} findings — per-finding detail suppressed (summary mode). See full report for specifics.{close_em}"
    )
}

#[inline(never)]
pub(crate) fn format_version_label(version: &str) -> String {
    format!("kingfisher v{version}")
}

#[inline(never)]
pub(crate) fn truncate_chars(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let prefix: String = s.chars().take(n).collect();
    format!("{prefix}…")
}

/// Escape a value before embedding it in a backtick code span. Replace
/// backticks with U+02CB so a user-controlled value cannot terminate the
/// span and inject markdown, and collapse newlines so a single finding
/// does not fragment the bullet list.
#[inline(never)]
pub(crate) fn escape_code_span(s: &str) -> String {
    s.replace('`', "\u{02CB}").replace(['\n', '\r'], " ")
}

/// Replace bold delimiters, escape underscores/pipes, and normalize newlines
/// in values rendered inside a `**bold**` span.
#[inline(never)]
pub(crate) fn escape_bold(s: &str) -> String {
    s.replace("**", "\u{02CB}\u{02CB}")
        .replace('_', "\\_")
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
}

#[inline(never)]
pub(crate) fn format_top_rules_bullets(
    by_rule: &[(String, usize)],
    escape: fn(&str) -> String,
) -> String {
    by_rule
        .iter()
        .map(|(rule, count)| format!("• `{}` — {count}", escape(rule)))
        .collect::<Vec<_>>()
        .join("\n")
}

#[inline(never)]
pub(crate) fn format_markdown_findings(
    findings: &[&FindingReporterRecord],
    limit: usize,
    include_secret: bool,
) -> String {
    let take = findings.len().min(limit);
    let mut details = String::new();
    for f in findings.iter().take(take) {
        let snippet = if include_secret {
            escape_code_span(&truncate_chars(&f.finding.snippet, 32))
        } else {
            "redacted".to_string()
        };
        details.push_str(&format!(
            "- **{}** at `{}:{}` — `{}` (validation: {}) — fp:`{}`\n",
            escape_bold(&f.rule.id),
            escape_code_span(&f.finding.path),
            f.finding.line,
            snippet,
            escape_bold(&f.finding.validation.status),
            escape_code_span(&f.finding.fingerprint),
        ));
    }
    if findings.len() > take {
        details.push_str(&format!("_…{} more findings omitted_\n", findings.len() - take));
    }
    details
}

/// Shared test helper: build a fully-formed `FindingReporterRecord` so payload
/// builders can be unit-tested against per-finding rendering (fingerprint,
/// snippet redaction, summary-mode suppression). Test-only; not for runtime
/// callers.
#[cfg(test)]
pub(crate) fn make_test_record(
    rule_id: &str,
    fingerprint: &str,
) -> crate::reporter::FindingReporterRecord {
    use crate::reporter::{FindingRecordData, FindingReporterRecord, RuleMetadata, ValidationInfo};
    FindingReporterRecord {
        rule: RuleMetadata {
            title: format!("{} => [{}]", rule_id.to_uppercase(), rule_id.to_uppercase()),
            name: rule_id.to_string(),
            id: rule_id.to_string(),
            description: rule_id.to_string(),
        },
        finding: FindingRecordData {
            dependent_captures: Default::default(),
            ambiguous_dependencies: Default::default(),
            snippet: "AKIAEXAMPLE_REDACTED_TOKEN_12345".to_string(),
            fingerprint: fingerprint.to_string(),
            confidence: "Medium".to_string(),
            entropy: "4.5".to_string(),
            validation: ValidationInfo {
                outcome: ValidationOutcome::VerifiedActive,
                status: "Active Credential".to_string(),
                response: String::new(),
            },
            language: "rust".to_string(),
            line: 42,
            column_start: 10,
            column_end: 50,
            path: "src/foo.rs".to_string(),
            encoding: None,
            source_file: None,
            git_metadata: None,
            validate_command: None,
            revoke_command: None,
            blast_radius_command: None,
            source_region: Default::default(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kingfisher_core::ValidationOutcome as VO;

    #[test]
    fn redact_webhook_keeps_host() {
        let r = redact_webhook("https://hooks.slack.com/services/T0/B0/XXX");
        assert_eq!(r, "https://hooks.slack.com/<redacted>");
    }

    #[test]
    fn redact_webhook_unparseable() {
        let r = redact_webhook("not a url");
        assert_eq!(r, "<unparseable webhook url>");
    }

    #[test]
    fn validate_webhook_accepts_https() {
        validate_webhook_url("https://hooks.slack.com/services/T0/B0/XXX").unwrap();
    }

    #[test]
    fn validate_webhook_rejects_remote_http() {
        let err = validate_webhook_url("http://example.com/hook").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("cleartext `http://`"), "got: {msg}");
    }

    #[test]
    fn validate_webhook_allows_http_localhost() {
        validate_webhook_url("http://localhost:8080/hook").unwrap();
        validate_webhook_url("http://127.0.0.1:9000/hook").unwrap();
        validate_webhook_url("http://[::1]:9000/hook").unwrap();
    }

    #[test]
    fn validate_webhook_rejects_unknown_scheme() {
        let err = validate_webhook_url("ftp://example.com/hook").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("unsupported scheme"), "got: {msg}");
    }

    #[test]
    fn validate_webhook_rejects_no_host() {
        // url::Url::parse on a relative-style file URL leaves no host.
        let err = validate_webhook_url("file:///etc/passwd").unwrap_err();
        let msg = format!("{err:#}");
        // Either "no host" or "unsupported scheme" is acceptable; both are
        // hard rejections.
        assert!(msg.contains("no host") || msg.contains("unsupported scheme"), "got: {msg}");
    }

    #[test]
    fn infer_format_slack() {
        assert_eq!(
            AlertFormat::infer_from_url("https://hooks.slack.com/services/T0/B0/XXX"),
            AlertFormat::Slack
        );
    }

    #[test]
    fn infer_format_teams() {
        assert_eq!(
            AlertFormat::infer_from_url(
                "https://outlook.office.com/webhook/abc/IncomingWebhook/def"
            ),
            AlertFormat::Teams
        );
    }

    #[test]
    fn infer_format_generic_fallback() {
        assert_eq!(
            AlertFormat::infer_from_url("https://example.com/webhook"),
            AlertFormat::Generic
        );
    }

    #[test]
    fn infer_format_discord() {
        assert_eq!(
            AlertFormat::infer_from_url("https://discord.com/api/webhooks/123/abc"),
            AlertFormat::Discord
        );
        assert_eq!(
            AlertFormat::infer_from_url("https://discordapp.com/api/webhooks/123/abc"),
            AlertFormat::Discord
        );
    }

    #[test]
    fn infer_format_googlechat() {
        assert_eq!(
            AlertFormat::infer_from_url(
                "https://chat.googleapis.com/v1/spaces/AAA/messages?key=k&token=t"
            ),
            AlertFormat::Googlechat
        );
    }

    #[test]
    fn infer_format_mattermost_falls_back_to_generic_without_override() {
        // Mattermost is self-hosted with no canonical domain; users must pass
        // `--alert-format mattermost` explicitly. Inference falls through.
        assert_eq!(
            AlertFormat::infer_from_url("https://mattermost.example.com/hooks/abcdef"),
            AlertFormat::Generic
        );
    }

    #[test]
    fn auto_detail_threshold_is_inclusive_at_25() {
        // Boundary regression: filtered.len() == THRESHOLD must stay in
        // Detail mode; > THRESHOLD must escalate to Summary.
        assert_eq!(AUTO_DETAIL_THRESHOLD, 25);
        // The resolution itself lives inside `dispatch`; this test pins the
        // constant so any future tuning is intentional.
    }

    #[test]
    fn finding_filter_all_matches_everything() {
        let map = HashMap::new();
        for outcome in [VO::VerifiedActive, VO::VerifiedInactive, VO::NotAttempted, VO::Assumed] {
            assert!(matches_finding_filter(outcome, "fp1", AlertFindingFilter::All, &map));
        }
    }

    #[test]
    fn finding_filter_exclude_inactive_drops_only_inactive() {
        let map = HashMap::new();
        assert!(matches_finding_filter(
            VO::VerifiedActive,
            "fp1",
            AlertFindingFilter::ExcludeInactive,
            &map
        ));
        assert!(matches_finding_filter(
            VO::NotAttempted,
            "fp1",
            AlertFindingFilter::ExcludeInactive,
            &map
        ));
        assert!(!matches_finding_filter(
            VO::VerifiedInactive,
            "fp1",
            AlertFindingFilter::ExcludeInactive,
            &map
        ));
    }

    #[test]
    fn finding_filter_only_active_keeps_only_verified_active() {
        let map = HashMap::new();
        assert!(matches_finding_filter(
            VO::VerifiedActive,
            "fp1",
            AlertFindingFilter::OnlyActive,
            &map
        ));
        // `Assumed` was never live-validated, so it is not "active" here even
        // though `is_actionable()` accepts it for --validation-filter.
        for outcome in [VO::VerifiedInactive, VO::NotAttempted, VO::Assumed, VO::Unavailable] {
            assert!(!matches_finding_filter(outcome, "fp1", AlertFindingFilter::OnlyActive, &map));
        }
    }

    #[test]
    fn finding_filter_access_map_only_requires_fingerprint_match() {
        let mut map = HashMap::new();
        map.insert("fp-mapped".to_string(), vec![AccessMapImpact { entry_id: 0, resources: 3 }]);
        assert!(matches_finding_filter(
            VO::VerifiedActive,
            "fp-mapped",
            AlertFindingFilter::AccessMapOnly,
            &map
        ));
        assert!(!matches_finding_filter(
            VO::VerifiedActive,
            "fp-other",
            AlertFindingFilter::AccessMapOnly,
            &map
        ));
    }

    #[test]
    fn finding_filter_access_map_only_still_requires_active_outcome() {
        // Regression: an access-map entry can exist for a fingerprint whose
        // finding did NOT validate as active (e.g. a GitLab-rule finding
        // recorded on a bare 2xx response per maybe_record_access_map in
        // scanner/validation.rs). AccessMapOnly must not let that through —
        // its doc comment promises it's a subset of OnlyActive.
        let mut map = HashMap::new();
        map.insert("fp-gitlab".to_string(), vec![AccessMapImpact { entry_id: 0, resources: 1 }]);
        assert!(!matches_finding_filter(
            VO::VerifiedInactive,
            "fp-gitlab",
            AlertFindingFilter::AccessMapOnly,
            &map
        ));
    }

    /// Like `make_test_record`, but with a configurable confidence/validation
    /// outcome so dispatch-level tests can exercise `min_confidence` /
    /// `finding_filter`. `status` is derived from `outcome` so the record stays
    /// internally consistent, matching what the reporter produces.
    fn record_with(
        rule_id: &str,
        fingerprint: &str,
        confidence: &str,
        outcome: ValidationOutcome,
    ) -> crate::reporter::FindingReporterRecord {
        use crate::reporter::{
            FindingRecordData, FindingReporterRecord, RuleMetadata, ValidationInfo,
        };
        FindingReporterRecord {
            rule: RuleMetadata {
                title: format!("{} => [{}]", rule_id.to_uppercase(), rule_id.to_uppercase()),
                name: rule_id.to_string(),
                id: rule_id.to_string(),
                description: rule_id.to_string(),
            },
            finding: FindingRecordData {
                dependent_captures: Default::default(),
                ambiguous_dependencies: Default::default(),
                snippet: "AKIAEXAMPLE_REDACTED_TOKEN_12345".to_string(),
                fingerprint: fingerprint.to_string(),
                confidence: confidence.to_string(),
                entropy: "4.5".to_string(),
                validation: ValidationInfo {
                    outcome,
                    status: outcome.display_name().to_string(),
                    response: String::new(),
                },
                language: "rust".to_string(),
                line: 42,
                column_start: 10,
                column_end: 50,
                path: "src/foo.rs".to_string(),
                encoding: None,
                source_file: None,
                git_metadata: None,
                validate_command: None,
                revoke_command: None,
                blast_radius_command: None,
                source_region: Default::default(),
            },
        }
    }

    fn test_sink(url: &str) -> AlertSink {
        AlertSink {
            url: url.to_string(),
            format: AlertFormat::Generic,
            on: AlertOn::Findings,
            min_confidence: ConfidenceLevel::Low,
            include_secret: false,
            report_url: None,
            detail: AlertDetail::Detail,
            finding_filter: AlertFindingFilter::All,
            prevent_empty: false,
        }
    }

    fn access_map_entry(
        fingerprints: &[&str],
        resources: &[&str],
        mapping_succeeded: bool,
    ) -> AlertAccessMapEntry {
        AlertAccessMapEntry {
            finding_fingerprints: fingerprints
                .iter()
                .map(|fingerprint| (*fingerprint).to_string())
                .collect(),
            impacted_resources: resources.len(),
            mapping_succeeded,
        }
    }

    #[test]
    fn dry_run_payload_stays_redacted_when_sink_includes_secrets() {
        let mut sink = test_sink("https://example.com/webhook");
        sink.include_secret = true;
        let mut finding =
            record_with("betterleaks.aws-access-token", "fp1", "High", VO::VerifiedActive);
        finding
            .finding
            .dependent_captures
            .insert("AWS_SECRET_ACCESS_KEY".to_string(), "wJalrXUtnFEMI/K7MDENG/bPxRfiCY".into());
        finding.finding.validate_command =
            Some("kingfisher validate --rule aws 'AKIAEXAMPLE_REDACTED_TOKEN_12345'".to_string());
        finding.finding.revoke_command =
            Some("kingfisher revoke --rule aws 'AKIAEXAMPLE_REDACTED_TOKEN_12345'".to_string());
        finding.finding.blast_radius_command =
            Some("kingfisher access-map aws 'AKIAEXAMPLE_REDACTED_TOKEN_12345'".to_string());
        let findings = vec![&finding];
        let summary = AlertSummary::from_filtered_findings(&findings, None, &HashMap::new());

        let dry_run_payload = build_sink_payload(&sink, &summary, &findings, true).to_string();
        assert!(!dry_run_payload.contains("AKIAEXAMPLE_REDACTED_TOKEN_12345"));
        assert!(!dry_run_payload.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCY"));
        assert!(!dry_run_payload.contains("validate_command"));
        assert!(!dry_run_payload.contains("revoke_command"));
        assert!(!dry_run_payload.contains("blast_radius_command"));
        assert!(!dry_run_payload.contains("dependent_captures"));
        assert!(dry_run_payload.contains("<redacted>"));

        let live_payload = build_sink_payload(&sink, &summary, &findings, false).to_string();
        assert!(live_payload.contains("AKIAEXAMPLE_REDACTED_TOKEN_12345"));
        assert!(live_payload.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCY"));
    }

    #[test]
    fn access_map_impact_ignores_failed_mappings() {
        let access_map = vec![access_map_entry(&["fp-mapped"], &["failed identity"], false)];

        assert!(build_access_map_impact(&access_map).is_empty());
    }

    #[test]
    fn access_map_impact_accumulates_distinct_entries_for_one_fingerprint() {
        let access_map = vec![
            access_map_entry(&["fp-mapped"], &["bucket-a", "bucket-b"], true),
            access_map_entry(&["fp-mapped"], &["queue-a"], true),
        ];
        let impact = build_access_map_impact(&access_map);
        let finding =
            record_with("betterleaks.aws-access-token", "fp-mapped", "High", VO::VerifiedActive);
        let summary = AlertSummary::from_filtered_findings(&[&finding], None, &impact);

        assert_eq!(summary.impacted_resources, 3);
    }

    mod dispatch_tests {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        use super::*;

        #[tokio::test]
        async fn prevent_empty_skips_sink_when_filters_leave_nothing() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.min_confidence = ConfidenceLevel::High;
            sink.prevent_empty = true;

            let findings = vec![record_with(
                "betterleaks.aws-access-token",
                "fp1",
                "Medium",
                VO::VerifiedActive,
            )];
            dispatch_with_context(&[sink], &findings, &[], None, false);

            assert_eq!(server.received_requests().await.unwrap().len(), 0);
        }

        #[tokio::test]
        async fn prevent_empty_false_still_posts_when_filters_leave_nothing() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.min_confidence = ConfidenceLevel::High;
            sink.prevent_empty = false;

            let findings = vec![record_with(
                "betterleaks.aws-access-token",
                "fp1",
                "Medium",
                VO::VerifiedActive,
            )];
            dispatch_with_context(&[sink], &findings, &[], None, false);

            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            // The scan wasn't clean — one finding existed, it just didn't
            // pass this sink's min_confidence — so the posted summary must
            // say so via unfiltered_total, not just report total == 0.
            let body: serde_json::Value = requests[0].body_json().unwrap();
            assert_eq!(body["summary"]["total"], 0);
            assert_eq!(body["summary"]["unfiltered_total"], 1);
        }

        #[tokio::test]
        async fn always_heartbeat_posts_despite_prevent_empty_on_zero_total() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.on = AlertOn::Always;
            sink.prevent_empty = true;

            dispatch_with_context(&[sink], &[], &[], None, false);

            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        #[tokio::test]
        async fn always_heartbeat_posts_even_when_filters_drop_every_finding() {
            // A heartbeat sink exists so that silence means "the scan didn't
            // run". If prevent_empty could mute it on a run whose findings were
            // all filtered out, silence would become ambiguous.
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.on = AlertOn::Always;
            sink.prevent_empty = true;
            sink.finding_filter = AlertFindingFilter::OnlyActive;

            let findings = vec![record_with(
                "betterleaks.aws-access-token",
                "fp1",
                "High",
                VO::VerifiedInactive,
            )];
            dispatch_with_context(&[sink], &findings, &[], None, false);

            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            let body: serde_json::Value = requests[0].body_json().unwrap();
            assert_eq!(body["summary"]["total"], 0);
            assert_eq!(body["summary"]["unfiltered_total"], 1);
        }

        #[tokio::test]
        async fn access_map_only_filters_to_matching_fingerprint_and_reports_impact() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.finding_filter = AlertFindingFilter::AccessMapOnly;
            sink.min_confidence = ConfidenceLevel::Low;

            let mapped = record_with(
                "betterleaks.aws-access-token",
                "fp-mapped",
                "High",
                VO::VerifiedActive,
            );
            let unmapped = record_with(
                "betterleaks.aws-secret-access-key",
                "fp-other",
                "High",
                VO::VerifiedActive,
            );
            let access_map = vec![access_map_entry(
                &["fp-mapped"],
                &["arn:aws:s3:::bucket-a", "arn:aws:s3:::bucket-b"],
                true,
            )];

            dispatch_with_context(&[sink], &[mapped, unmapped], &access_map, None, false);

            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            let body: serde_json::Value = requests[0].body_json().unwrap();
            assert_eq!(body["findings"].as_array().unwrap().len(), 1);
            assert_eq!(body["findings"][0]["finding"]["fingerprint"], "fp-mapped");
            assert_eq!(body["summary"]["impacted_resources"], 2);
        }

        #[tokio::test]
        async fn access_map_only_excludes_finding_with_access_map_entry_but_inactive_status() {
            // Regression: an access-map entry can be recorded for a finding
            // that never validated as active (e.g. a GitLab-rule finding
            // recorded on a bare 2xx response). AccessMapOnly must still
            // exclude it, since it's documented as a subset of OnlyActive.
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.finding_filter = AlertFindingFilter::AccessMapOnly;
            sink.min_confidence = ConfidenceLevel::Low;
            sink.prevent_empty = true;

            let inactive_but_mapped =
                record_with("betterleaks.gitlab-pat", "fp-gitlab", "High", VO::VerifiedInactive);
            let access_map = vec![access_map_entry(&["fp-gitlab"], &["group/project"], true)];

            dispatch_with_context(&[sink], &[inactive_but_mapped], &access_map, None, false);

            assert_eq!(server.received_requests().await.unwrap().len(), 0);
        }

        #[tokio::test]
        async fn access_map_only_skips_failed_mapping_results() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.finding_filter = AlertFindingFilter::AccessMapOnly;
            sink.prevent_empty = true;

            let finding = record_with(
                "betterleaks.aws-access-token",
                "fp-mapped",
                "High",
                VO::VerifiedActive,
            );
            let access_map = vec![access_map_entry(&["fp-mapped"], &["mapping failed"], false)];

            dispatch_with_context(&[sink], &[finding], &access_map, None, false);

            assert_eq!(server.received_requests().await.unwrap().len(), 0);
        }

        #[test]
        fn post_does_not_leak_webhook_secret_in_error_chain() {
            // Bind and drop a local listener so the port refuses connections immediately.
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);

            let secret = "SUPER_SECRET_WEBHOOK_TOKEN_998877";
            let url = format!("https://127.0.0.1:{port}/services/T0/B0/{secret}?sig={secret}");
            let client = build_client().unwrap();
            let err = post(&client, &url, &serde_json::json!({"ok": true})).unwrap_err();
            let full_chain = format!("{err:?}");
            assert!(
                !full_chain.contains(secret),
                "webhook secret leaked in error chain: {full_chain}"
            );
            assert!(!err.to_string().contains(secret));
        }

        #[test]
        fn post_rejects_non_loopback_cleartext() {
            let client = build_client().unwrap();
            let err =
                post(&client, "http://example.invalid/hook", &serde_json::json!({"ok": true}))
                    .unwrap_err();
            assert!(err.to_string().contains("uses cleartext"));
        }

        #[tokio::test]
        async fn post_does_not_follow_redirects() {
            let target = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .expect(0)
                .mount(&target)
                .await;

            let redirector = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(
                    ResponseTemplate::new(307).insert_header("location", target.uri().as_str()),
                )
                .expect(1)
                .mount(&redirector)
                .await;

            let client = build_client().unwrap();
            let err =
                post(&client, &redirector.uri(), &serde_json::json!({"ok": true})).unwrap_err();
            assert!(err.to_string().contains("307"));
            assert_eq!(target.received_requests().await.unwrap().len(), 0);
        }

        #[tokio::test]
        async fn repeated_credential_fingerprints_all_match_without_double_counting_impact() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.finding_filter = AlertFindingFilter::AccessMapOnly;

            let findings = vec![
                record_with("betterleaks.aws-access-token", "fp-first", "High", VO::VerifiedActive),
                record_with(
                    "betterleaks.aws-access-token",
                    "fp-second",
                    "High",
                    VO::VerifiedActive,
                ),
            ];
            let access_map = vec![access_map_entry(
                &["fp-first", "fp-second"],
                &["arn:aws:s3:::bucket-a", "arn:aws:s3:::bucket-b"],
                true,
            )];

            dispatch_with_context(&[sink], &findings, &access_map, None, false);

            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            let body: serde_json::Value = requests[0].body_json().unwrap();
            assert_eq!(body["findings"].as_array().unwrap().len(), 2);
            assert_eq!(body["summary"]["impacted_resources"], 2);
        }

        #[tokio::test]
        async fn access_map_only_filters_everything_when_access_map_is_empty() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.finding_filter = AlertFindingFilter::AccessMapOnly;
            sink.prevent_empty = true;

            let findings = vec![record_with(
                "betterleaks.aws-access-token",
                "fp1",
                "High",
                VO::VerifiedActive,
            )];
            dispatch_with_context(&[sink], &findings, &[], None, false);

            assert_eq!(server.received_requests().await.unwrap().len(), 0);
        }

        #[tokio::test]
        async fn dry_run_makes_no_http_calls() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let sink = test_sink(&server.uri());
            let findings = vec![record_with(
                "betterleaks.aws-access-token",
                "fp1",
                "High",
                VO::VerifiedActive,
            )];
            dispatch_with_context(&[sink], &findings, &[], None, true);

            assert_eq!(server.received_requests().await.unwrap().len(), 0);
        }

        #[tokio::test]
        async fn header_counts_reflect_only_active_filter_not_whole_scan() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let mut sink = test_sink(&server.uri());
            sink.finding_filter = AlertFindingFilter::OnlyActive;

            let findings = vec![
                record_with(
                    "betterleaks.aws-access-token",
                    "fp-active",
                    "High",
                    VO::VerifiedActive,
                ),
                record_with(
                    "betterleaks.aws-secret-access-key",
                    "fp-inactive",
                    "High",
                    VO::VerifiedInactive,
                ),
            ];
            dispatch_with_context(&[sink], &findings, &[], None, false);

            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            let body: serde_json::Value = requests[0].body_json().unwrap();
            assert_eq!(body["summary"]["total"], 1);
            assert_eq!(body["summary"]["active"], 1);
            assert_eq!(body["summary"]["inactive"], 0);
            assert_eq!(body["findings"].as_array().unwrap().len(), 1);
        }
    }
}

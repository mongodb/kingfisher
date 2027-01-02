//! Mattermost incoming-webhook payload (Slack-compatible `attachments`).
//!
//! Mattermost deployments have no single webhook hostname, so the
//! `infer_from_url` heuristic cannot distinguish a Mattermost URL from any
//! other generic webhook. Users must pass `--alert-format mattermost`
//! explicitly.
//!
//! Uses Slack-compatible `attachments` for the red/amber/green sidebar and
//! report link, independently of the Slack sink's Block Kit payload.

use serde_json::Value;

use crate::alerts::{
    AlertDetail, AlertSummary, escape_code_span, format_header, format_markdown_findings,
    format_summary_suppressed, format_top_rules_bullets, format_version_label, json_obj,
    severity_index,
};
use crate::reporter::FindingReporterRecord;

const PER_FINDING_LIMIT: usize = 10;

const COLOR_RED: &str = "#C0392B";
const COLOR_AMBER: &str = "#F39C12";
const COLOR_GREEN: &str = "#27AE60";
const COLORS: [&str; 3] = [COLOR_GREEN, COLOR_AMBER, COLOR_RED];

#[inline(never)]
pub fn build_payload(
    summary: &AlertSummary,
    findings: &[&FindingReporterRecord],
    include_secret: bool,
) -> Value {
    let header = format_header(summary, false, true);
    let color = COLORS[severity_index(summary)];

    let field = |short: bool, title: &str, value: String| -> Value {
        json_obj(&mut [
            ("short", Value::Bool(short)),
            ("title", Value::from(title)),
            ("value", Value::from(value)),
        ])
    };
    let mut fields: Vec<Value> = vec![
        field(true, "Active", summary.active.to_string()),
        field(true, "Inactive", summary.inactive.to_string()),
        field(true, "Unknown", summary.unknown.to_string()),
    ];
    if summary.impacted_resources > 0 {
        fields.push(field(true, "Impacted resources", summary.impacted_resources.to_string()));
    }
    if let Some(t) = &summary.target {
        fields.push(field(false, "Target", format!("`{}`", escape_code_span(t))));
    }
    if !summary.by_rule.is_empty() {
        fields.push(field(
            false,
            "Top rules",
            format_top_rules_bullets(&summary.by_rule, escape_code_span),
        ));
    }

    let mut attachment = json_obj(&mut [
        ("color", Value::from(color)),
        ("title", Value::from(header.as_str())),
        ("fields", Value::Array(fields)),
        ("footer", Value::from(format_version_label(&summary.kingfisher_version))),
    ]);

    if !findings.is_empty() && summary.detail == AlertDetail::Detail {
        attachment["text"] =
            Value::String(format_markdown_findings(findings, PER_FINDING_LIMIT, include_secret));
    } else if summary.detail == AlertDetail::Summary && summary.total > 0 {
        attachment["text"] = Value::String(format_summary_suppressed(summary.total, "_", "_"));
    }

    if let Some(url) = &summary.report_url {
        // Mattermost renders `attachments[].title_link` as a clickable title.
        // Setting both `title_link` and a fallback field makes the link
        // visible regardless of how a given client/version renders.
        attachment["title_link"] = Value::String(url.clone());
        if let Some(fields_arr) = attachment["fields"].as_array_mut() {
            fields_arr.push(field(false, "Full report", format!("[Open]({url})")));
        }
    }

    json_obj(&mut [("text", Value::from(header)), ("attachments", Value::Array(vec![attachment]))])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(total: usize, active: usize) -> AlertSummary {
        AlertSummary {
            total,
            active,
            inactive: 0,
            unknown: 0,
            by_rule: vec![],
            kingfisher_version: "test".to_string(),
            target: None,
            report_url: None,
            detail: crate::alerts::AlertDetail::Detail,
            impacted_resources: 0,
            unfiltered_total: 0,
        }
    }

    #[test]
    fn color_red_when_active() {
        let p = build_payload(&summary(3, 1), &[], false);
        assert_eq!(p["attachments"][0]["color"], COLOR_RED);
    }

    #[test]
    fn color_amber_when_findings_no_active() {
        let p = build_payload(&summary(2, 0), &[], false);
        assert_eq!(p["attachments"][0]["color"], COLOR_AMBER);
    }

    #[test]
    fn color_green_when_empty() {
        let p = build_payload(&summary(0, 0), &[], false);
        assert_eq!(p["attachments"][0]["color"], COLOR_GREEN);
    }

    #[test]
    fn fallback_text_carries_header() {
        let p = build_payload(&summary(0, 0), &[], false);
        let text = p["text"].as_str().unwrap();
        assert!(text.contains("no findings"));
    }

    #[test]
    fn header_distinguishes_clean_scan_from_filtered_to_empty() {
        let mut s = summary(0, 0);
        s.unfiltered_total = 5;
        let p = build_payload(&s, &[], false);
        let text = p["text"].as_str().unwrap();
        assert!(!text.contains("no findings"), "got: {text}");
        assert!(text.contains("matched this alert's filters"), "got: {text}");
        assert_eq!(p["attachments"][0]["color"], COLOR_AMBER);
    }

    #[test]
    fn footer_carries_version() {
        let p = build_payload(&summary(0, 0), &[], false);
        assert_eq!(p["attachments"][0]["footer"], "kingfisher vtest");
    }

    #[test]
    fn report_url_renders_as_title_link() {
        let mut s = summary(0, 0);
        s.report_url = Some("https://ci.example/run/3".to_string());
        let p = build_payload(&s, &[], false);
        assert_eq!(p["attachments"][0]["title_link"], "https://ci.example/run/3");
    }

    #[test]
    fn summary_mode_emits_suppression_notice() {
        let mut s = summary(40, 0);
        s.detail = crate::alerts::AlertDetail::Summary;
        let rec = crate::alerts::make_test_record("betterleaks.aws-access-token", "fp-y");
        let p = build_payload(&s, &[&rec], false);
        let text = p["attachments"][0]["text"].as_str().unwrap();
        assert!(text.contains("per-finding detail suppressed"));
        assert!(!text.contains("betterleaks.aws-access-token"));
    }

    #[test]
    fn detail_mode_includes_fingerprint() {
        let s = summary(1, 1);
        let rec = crate::alerts::make_test_record("betterleaks.aws-access-token", "fp-mm-7");
        let p = build_payload(&s, &[&rec], false);
        let text = p["attachments"][0]["text"].as_str().unwrap();
        assert!(text.contains("fp:`fp-mm-7`"));
    }
}

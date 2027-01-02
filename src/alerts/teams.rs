//! Microsoft Teams incoming-webhook payload (legacy MessageCard schema).
//!
//! Builds a MessageCard payload with an OpenUri report action. The configured
//! webhook must support this schema; Power Automate workflows can require
//! a different payload format.

use serde_json::Value;

use crate::alerts::{
    AlertDetail, AlertSummary, escape_code_span, format_header, format_markdown_findings,
    format_summary_suppressed, format_version_label, json_obj, severity_index,
};
use crate::reporter::FindingReporterRecord;

const PER_FINDING_LIMIT: usize = 10;
const THEME_COLORS: [&str; 3] = ["27AE60", "F39C12", "C0392B"];

#[inline(never)]
pub fn build_payload(
    summary: &AlertSummary,
    findings: &[&FindingReporterRecord],
    include_secret: bool,
) -> Value {
    let title = format_header(summary, false, false);
    let theme_color = THEME_COLORS[severity_index(summary)];

    let fact = |name: &str, value: String| -> Value {
        json_obj(&mut [("name", Value::from(name)), ("value", Value::from(value))])
    };
    let mut facts: Vec<Value> = vec![
        fact("Active", summary.active.to_string()),
        fact("Inactive", summary.inactive.to_string()),
        fact("Unknown", summary.unknown.to_string()),
    ];
    if summary.impacted_resources > 0 {
        facts.push(fact("Impacted resources", summary.impacted_resources.to_string()));
    }
    if let Some(t) = &summary.target {
        facts.push(fact("Target", format!("`{}`", escape_code_span(t))));
    }
    for (rule, count) in &summary.by_rule {
        facts.push(fact(rule, count.to_string()));
    }

    let mut sections: Vec<Value> = vec![json_obj(&mut [
        ("activityTitle", Value::from(title.as_str())),
        ("activitySubtitle", Value::from(format_version_label(&summary.kingfisher_version))),
        ("facts", Value::Array(facts)),
        ("markdown", Value::Bool(true)),
    ])];

    if !findings.is_empty() && summary.detail == AlertDetail::Detail {
        sections.push(json_obj(&mut [
            ("title", Value::from("Findings")),
            (
                "text",
                Value::from(format_markdown_findings(findings, PER_FINDING_LIMIT, include_secret)),
            ),
        ]));
    } else if summary.detail == AlertDetail::Summary && summary.total > 0 {
        sections.push(json_obj(&mut [
            ("title", Value::from("Findings")),
            ("text", Value::from(format_summary_suppressed(summary.total, "_", "_"))),
        ]));
    }

    let mut card = json_obj(&mut [
        ("@type", Value::from("MessageCard")),
        ("@context", Value::from("https://schema.org/extensions")),
        ("summary", Value::from(title.as_str())),
        ("themeColor", Value::from(theme_color)),
        ("title", Value::from(title)),
        ("sections", Value::Array(sections)),
    ]);

    if let Some(url) = &summary.report_url {
        // Teams renders an `OpenUri` action as a button on the card.
        card["potentialAction"] = Value::Array(vec![json_obj(&mut [
            ("@type", Value::from("OpenUri")),
            ("name", Value::from("Full report")),
            (
                "targets",
                Value::Array(vec![json_obj(&mut [
                    ("os", Value::from("default")),
                    ("uri", Value::from(url.as_str())),
                ])]),
            ),
        ])]);
    }

    card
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
    fn theme_color_red_when_active() {
        let p = build_payload(&summary(3, 1), &[], false);
        assert_eq!(p["themeColor"], "C0392B");
    }

    #[test]
    fn theme_color_green_when_empty() {
        let p = build_payload(&summary(0, 0), &[], false);
        assert_eq!(p["themeColor"], "27AE60");
    }

    #[test]
    fn theme_color_amber_when_findings_no_active() {
        let p = build_payload(&summary(2, 0), &[], false);
        assert_eq!(p["themeColor"], "F39C12");
    }

    #[test]
    fn title_distinguishes_clean_scan_from_filtered_to_empty() {
        let p = build_payload(&summary(0, 0), &[], false);
        assert_eq!(p["title"], "Kingfisher: scan complete — no findings");

        let mut s = summary(0, 0);
        s.unfiltered_total = 5;
        let p2 = build_payload(&s, &[], false);
        let title = p2["title"].as_str().unwrap();
        assert!(!title.contains("no findings"), "got: {title}");
        assert!(title.contains("matched this alert's filters"), "got: {title}");
        assert_eq!(p2["themeColor"], "F39C12");
    }

    #[test]
    fn report_url_adds_open_uri_action() {
        let mut s = summary(1, 0);
        s.report_url = Some("https://ci.example/run/77".to_string());
        let p = build_payload(&s, &[], false);
        assert_eq!(p["potentialAction"][0]["@type"], "OpenUri");
        assert_eq!(p["potentialAction"][0]["targets"][0]["uri"], "https://ci.example/run/77");
    }

    #[test]
    fn summary_mode_emits_suppression_notice() {
        let mut s = summary(40, 0);
        s.detail = crate::alerts::AlertDetail::Summary;
        let rec = crate::alerts::make_test_record("betterleaks.aws-access-token", "fp-t");
        let p = build_payload(&s, &[&rec], false);
        let serialized = serde_json::to_string(&p).unwrap();
        assert!(serialized.contains("per-finding detail suppressed"));
        assert!(!serialized.contains("betterleaks.aws-access-token"));
    }

    #[test]
    fn detail_mode_includes_fingerprint() {
        let s = summary(1, 1);
        let rec = crate::alerts::make_test_record("betterleaks.aws-access-token", "fp-teams-5");
        let p = build_payload(&s, &[&rec], false);
        let serialized = serde_json::to_string(&p).unwrap();
        assert!(serialized.contains("fp:`fp-teams-5`"));
    }

    #[test]
    fn target_fact_escapes_markdown_and_backticks() {
        let mut s = summary(1, 0);
        s.target = Some("[click](https://evil.example) `break`\ninjected".to_string());
        let p = build_payload(&s, &[], false);
        let facts = p["sections"][0]["facts"].as_array().unwrap();
        let target =
            facts.iter().find(|f| f["name"] == "Target").unwrap()["value"].as_str().unwrap();
        assert!(target.starts_with('`') && target.ends_with('`'), "got: {target}");
        assert!(!target[1..target.len() - 1].contains('`'), "got: {target}");
        assert!(!target.contains('\n'), "got: {target}");
    }
}

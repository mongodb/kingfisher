//! Discord incoming-webhook payload (`embeds`).
//!
//! A single embed carries the summary as `fields`, the per-finding detail in
//! the embed `description`, and a footer with the Kingfisher version. The
//! sidebar is color-coded the same way the Teams card is: red on any active
//! credential, amber for unverified findings, green for a clean run.

use serde_json::Value;

use crate::alerts::{
    AlertDetail, AlertSummary, escape_code_span, format_header, format_summary_suppressed,
    format_top_rules_bullets, format_version_label, json_obj, severity_index, truncate_chars,
};
use crate::reporter::FindingReporterRecord;

const PER_FINDING_LIMIT: usize = 10;

// Leave room in the embed description for the omitted-findings notice.
const DESCRIPTION_SOFT_LIMIT: usize = 1900;

const COLOR_RED: u32 = 0xC0_39_2B; // active live secrets
const COLOR_AMBER: u32 = 0xF3_9C_12; // findings existed, but none included here are active
const COLOR_GREEN: u32 = 0x27_AE_60; // clean
const COLORS: [u32; 3] = [COLOR_GREEN, COLOR_AMBER, COLOR_RED];

#[inline(never)]
pub fn build_payload(
    summary: &AlertSummary,
    findings: &[&FindingReporterRecord],
    include_secret: bool,
) -> Value {
    let title = format_header(summary, false, true);
    let color = COLORS[severity_index(summary)];

    let field = |name: &str, value: String, inline: bool| -> Value {
        json_obj(&mut [
            ("name", Value::from(name)),
            ("value", Value::from(value)),
            ("inline", Value::Bool(inline)),
        ])
    };
    let mut fields: Vec<Value> = vec![
        field("Active", summary.active.to_string(), true),
        field("Inactive", summary.inactive.to_string(), true),
        field("Unknown", summary.unknown.to_string(), true),
    ];
    if summary.impacted_resources > 0 {
        fields.push(field("Impacted resources", summary.impacted_resources.to_string(), true));
    }
    if let Some(t) = &summary.target {
        fields.push(field(
            "Target",
            format!("`{}`", escape_code_span(&truncate_chars(t, 1000))),
            false,
        ));
    }
    if !summary.by_rule.is_empty() {
        fields.push(field(
            "Top rules",
            truncate_chars(&format_top_rules_bullets(&summary.by_rule, escape_code_span), 1000),
            false,
        ));
    }

    let mut embed = json_obj(&mut [
        ("title", Value::from(title)),
        ("color", Value::from(color)),
        ("fields", Value::Array(fields)),
        (
            "footer",
            json_obj(&mut [(
                "text",
                Value::from(format_version_label(&summary.kingfisher_version)),
            )]),
        ),
    ]);

    if !findings.is_empty() && summary.detail == AlertDetail::Detail {
        let take = findings.len().min(PER_FINDING_LIMIT);
        let mut detail = String::new();
        for f in findings.iter().take(take) {
            let snippet = if include_secret {
                escape_code_span(&truncate_chars(&f.finding.snippet, 32))
            } else {
                "redacted".to_string()
            };
            detail.push_str(&format!(
                "• `{}` at `{}:{}` — `{}` (validation: {}) — fp:`{}`\n",
                escape_code_span(&f.rule.id),
                escape_code_span(&f.finding.path),
                f.finding.line,
                snippet,
                escape_md(&f.finding.validation.status),
                escape_code_span(&f.finding.fingerprint),
            ));
        }
        if findings.len() > take {
            detail.push_str(&format!("…{} more findings omitted", findings.len() - take));
        }
        embed["description"] = Value::String(truncate_chars(&detail, DESCRIPTION_SOFT_LIMIT));
    } else if summary.detail == AlertDetail::Summary && summary.total > 0 {
        embed["description"] = Value::String(format_summary_suppressed(summary.total, "_", "_"));
    }

    // Render the report URL as a clickable embed link in the title (Discord
    // does not have a dedicated "actions" surface on webhook embeds).
    if let Some(url) = &summary.report_url {
        embed["url"] = Value::String(url.clone());
        // Append a fields entry too — embed `url` only renders if the title
        // is short enough; the field guarantees the link is visible.
        if let Some(fields_arr) = embed["fields"].as_array_mut() {
            fields_arr.push(field("Full report", format!("[Open]({url})"), false));
        }
    }

    json_obj(&mut [("embeds", Value::Array(vec![embed]))])
}

/// Escape Discord markdown metacharacters in fields rendered outside a code
/// span (e.g. validation status). Backslash-escapes the common formatters.
fn escape_md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '*' | '_' | '~' | '`' | '|' | '>' | '<' | '[' | ']' | '(' | ')' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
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
        assert_eq!(p["embeds"][0]["color"], COLOR_RED);
    }

    #[test]
    fn color_amber_when_findings_no_active() {
        let p = build_payload(&summary(2, 0), &[], false);
        assert_eq!(p["embeds"][0]["color"], COLOR_AMBER);
    }

    #[test]
    fn color_green_when_empty() {
        let p = build_payload(&summary(0, 0), &[], false);
        assert_eq!(p["embeds"][0]["color"], COLOR_GREEN);
        assert_eq!(p["embeds"][0]["title"], "Kingfisher: scan complete — no findings");
    }

    #[test]
    fn title_distinguishes_clean_scan_from_filtered_to_empty() {
        let mut s = summary(0, 0);
        s.unfiltered_total = 5;
        let p = build_payload(&s, &[], false);
        let title = p["embeds"][0]["title"].as_str().unwrap();
        assert!(!title.contains("no findings"), "got: {title}");
        assert!(title.contains("matched this alert's filters"), "got: {title}");
        assert_eq!(p["embeds"][0]["color"], COLOR_AMBER);
    }

    #[test]
    fn footer_carries_version() {
        let p = build_payload(&summary(0, 0), &[], false);
        assert_eq!(p["embeds"][0]["footer"]["text"], "kingfisher vtest");
    }

    #[test]
    fn empty_findings_has_no_description() {
        let p = build_payload(&summary(0, 0), &[], false);
        assert!(p["embeds"][0].get("description").is_none());
    }

    #[test]
    fn report_url_renders_as_field_and_embed_url() {
        let mut s = summary(0, 0);
        s.report_url = Some("https://ci.example/run/9".to_string());
        let p = build_payload(&s, &[], false);
        assert_eq!(p["embeds"][0]["url"], "https://ci.example/run/9");
        let serialized = serde_json::to_string(&p).unwrap();
        assert!(serialized.contains("Full report"));
    }

    #[test]
    fn summary_mode_emits_suppression_notice() {
        let mut s = summary(50, 5);
        s.detail = crate::alerts::AlertDetail::Summary;
        let rec = crate::alerts::make_test_record("betterleaks.aws-access-token", "fp-x");
        let p = build_payload(&s, &[&rec], false);
        let desc = p["embeds"][0]["description"].as_str().unwrap();
        assert!(desc.contains("per-finding detail suppressed"));
        assert!(!desc.contains("betterleaks.aws-access-token"));
    }

    #[test]
    fn detail_mode_includes_fingerprint() {
        let s = summary(1, 1);
        let rec = crate::alerts::make_test_record("betterleaks.aws-access-token", "fp-d-99");
        let p = build_payload(&s, &[&rec], false);
        let desc = p["embeds"][0]["description"].as_str().unwrap();
        assert!(desc.contains("fp:`fp-d-99`"));
    }
}

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Deserialize)]
struct Snapshot {
    rules: Vec<DocRule>,
}

#[derive(Deserialize)]
struct DocRule {
    id: String,
    #[serde(default = "default_confidence")]
    confidence: String,
    #[serde(default = "default_true")]
    visible: bool,
    validation: Option<yaml_serde::Value>,
    revocation: Option<yaml_serde::Value>,
}

#[allow(dead_code)]
pub struct CustomRulePack<'a> {
    pub key: &'a str,
    pub label: &'a str,
    pub rules_path: &'a str,
    pub snapshots: &'a [&'a str],
}

struct RenderedRule<'a> {
    rule: DocRule,
    source_key: &'a str,
    source_label: &'a str,
}

#[derive(Default)]
struct RuleCounts {
    total: usize,
    visible: usize,
    helpers: usize,
    high: usize,
    medium: usize,
    low: usize,
    default_confidence: usize,
    validation: usize,
    revocation: usize,
}

impl RuleCounts {
    fn count(rules: &[&DocRule]) -> Self {
        let total = rules.len();
        let helpers = rules.iter().filter(|rule| !rule.visible).count();
        let high = rules.iter().filter(|rule| rule.confidence.eq_ignore_ascii_case("high")).count();
        let medium =
            rules.iter().filter(|rule| rule.confidence.eq_ignore_ascii_case("medium")).count();
        let low = rules.iter().filter(|rule| rule.confidence.eq_ignore_ascii_case("low")).count();
        let default_confidence =
            rules.iter().filter(|rule| !rule.confidence.eq_ignore_ascii_case("low")).count();
        let validation = rules.iter().filter(|rule| rule.validation.is_some()).count();
        let revocation = rules.iter().filter(|rule| rule.revocation.is_some()).count();
        Self {
            total,
            visible: total - helpers,
            helpers,
            high,
            medium,
            low,
            default_confidence,
            validation,
            revocation,
        }
    }
}

#[allow(dead_code)]
pub fn generate_builtin_rules_page(snapshots: &[&str]) -> Result<String> {
    generate_rules_page(snapshots, &[])
}

pub fn generate_rules_page(
    builtin_snapshots: &[&str],
    custom_packs: &[CustomRulePack<'_>],
) -> Result<String> {
    let mut rendered = Vec::new();
    for (source, yaml) in builtin_snapshots.iter().enumerate() {
        let snapshot: Snapshot = yaml_serde::from_str(yaml).with_context(|| {
            format!("failed to read generated rule source #{source} for documentation")
        })?;
        for rule in snapshot.rules {
            rendered.push(RenderedRule { rule, source_key: "builtin", source_label: "Built-in" });
        }
    }
    for pack in custom_packs {
        for (source, yaml) in pack.snapshots.iter().enumerate() {
            let snapshot: Snapshot = yaml_serde::from_str(yaml).with_context(|| {
                format!(
                    "failed to read custom rule pack `{}` source #{source} for documentation",
                    pack.key
                )
            })?;
            for rule in snapshot.rules {
                rendered.push(RenderedRule {
                    rule,
                    source_key: pack.key,
                    source_label: pack.label,
                });
            }
        }
    }
    rendered.sort_by(|left, right| left.rule.id.cmp(&right.rule.id));

    let mut ids = BTreeSet::new();
    for entry in &rendered {
        if !ids.insert(entry.rule.id.as_str()) {
            bail!("duplicate rule ID {} while generating documentation", entry.rule.id);
        }
    }

    let all_rules: Vec<&DocRule> = rendered.iter().map(|entry| &entry.rule).collect();
    let builtin_rules: Vec<&DocRule> = rendered
        .iter()
        .filter(|entry| entry.source_key == "builtin")
        .map(|entry| &entry.rule)
        .collect();
    let custom_rules: Vec<&DocRule> = rendered
        .iter()
        .filter(|entry| entry.source_key != "builtin")
        .map(|entry| &entry.rule)
        .collect();

    let total = RuleCounts::count(&all_rules);
    let builtin = RuleCounts::count(&builtin_rules);
    let custom = RuleCounts::count(&custom_rules);
    let has_custom = !custom_rules.is_empty();

    let mut page = if has_custom {
        let pack_paths: Vec<&str> = custom_packs.iter().map(|pack| pack.rules_path).collect();
        let pack_flags = pack_paths
            .iter()
            .map(|path| format!("--rules-path {path}"))
            .collect::<Vec<_>>()
            .join(" ");
        let pack_list =
            pack_paths.iter().map(|path| format!("`{path}`")).collect::<Vec<_>>().join(", ");
        let pack_desc_paths = pack_paths.join(", ");

        format!(
            r#"---
title: "Rules Catalog"
description: "Generated catalog of Kingfisher's {total_rules} rules ({builtin_rules} built-in + {custom_rules} opt-in custom in {pack_desc_paths}; {visible_rules} visible, {helper_rules} helpers) with {validation_rules} live validators and {revocation_rules} direct revocations."
---

# Rules Catalog

<!-- Generated by cargo run -p kingfisher-rule-bundle. Do not edit manually. -->

Kingfisher ships **{total_rules} rules** in this repository: **{builtin_rules} built-in rules**
embedded in the binary (from Betterleaks, Veles, and rare first-party exceptions) plus
**{custom_rules} opt-in custom rules** in {pack_list}.

Across all **{total_rules} rules**, **{validation_rules}** include live validation
({builtin_validation} built-in, {custom_validation} custom) and **{revocation_rules}** support
direct revocation ({builtin_revocation} built-in, {custom_revocation} custom). The catalog contains
**{visible_rules} visible detectors** ({builtin_visible} built-in, {custom_visible} custom) and
**{helper_rules} hidden component/helper rules** ({builtin_helpers} built-in, {custom_helpers}
custom) used to assemble composite credentials ({high_rules} high, {medium_rules} medium, and
{low_rules} low confidence; **{default_rules}** selected at the default `medium` confidence
threshold: {builtin_default} built-in and {custom_default} custom).

Built-in rules are enabled automatically. To include the opt-in custom rules alongside built-ins,
pass `{pack_flags}`:

```sh
kingfisher scan ./path/to/scan {pack_flags}
```

Generally useful detectors belong upstream in Betterleaks. First-party built-in exceptions require
a specific reason, tracking issue, and condition for migration or removal in the bundle provenance.

`Yes` means the operation is included for that rule. `None` means the rule detects findings but
does not provide that operation.

<div class="rules-summary" aria-label="Rule catalog summary">
<div class="rules-stat"><strong>{total_rules}</strong><span>Total rules</span><small>{builtin_rules} built-in · {custom_rules} custom</small></div>
<div class="rules-stat"><strong>{visible_rules}</strong><span>Visible detectors</span><small>{helper_rules} helpers · {default_rules} medium+ · {low_rules} low</small></div>
<div class="rules-stat"><strong>{validation_rules}</strong><span>Live validation</span><small>{builtin_validation} built-in · {custom_validation} custom</small></div>
<div class="rules-stat"><strong>{revocation_rules}</strong><span>Direct revocation</span><small>{builtin_revocation} built-in · {custom_revocation} custom</small></div>
</div>

!!! tip "Search"
    Filter by rule ID, source (built-in vs. opt-in custom pack), confidence, visibility (visible detectors vs. hidden helpers), live validation, or direct revocation support. Click any column header to sort.

<input type="text" class="rules-search" aria-label="Search detection rules" placeholder="Search by provider or rule ID (e.g. github, aws, stripe, fireworks)…" />
<div class="rules-count"></div>

<table class="rules-table">
<thead>
<tr>
<th>Rule ID</th>
<th>Source</th>
<th>Confidence</th>
<th>Validation</th>
<th>Revocation</th>
</tr>
</thead>
<tbody>
"#,
            total_rules = total.total,
            builtin_rules = builtin.total,
            custom_rules = custom.total,
            visible_rules = total.visible,
            builtin_visible = builtin.visible,
            custom_visible = custom.visible,
            helper_rules = total.helpers,
            builtin_helpers = builtin.helpers,
            custom_helpers = custom.helpers,
            high_rules = total.high,
            medium_rules = total.medium,
            low_rules = total.low,
            default_rules = total.default_confidence,
            builtin_default = builtin.default_confidence,
            custom_default = custom.default_confidence,
            validation_rules = total.validation,
            builtin_validation = builtin.validation,
            custom_validation = custom.validation,
            revocation_rules = total.revocation,
            builtin_revocation = builtin.revocation,
            custom_revocation = custom.revocation,
        )
    } else {
        format!(
            r#"---
title: "Built-in Rules"
description: "Generated list of Kingfisher's {rule_count} built-in rules ({visible_count} visible, {helper_count} helpers) from Betterleaks, Veles, and first-party Kingfisher rules, with {validation_count} live validators and {revocation_count} direct revocations."
---

# Built-in Rules

<!-- Generated by cargo run -p kingfisher-rule-bundle. Do not edit manually. -->

Kingfisher embeds **{rule_count} rules** from Betterleaks, Veles, and first-party Kingfisher rules. Of these,
**{validation_count}** include validation and **{revocation_count}** support direct revocation.
The catalog contains **{visible_count} visible detectors** and **{helper_count} hidden component/helper rules**
used to assemble composite credentials ({high_count} high, {medium_count} medium, and {low_count} low
confidence; **{default_confidence_count}** selected at the default `medium` confidence threshold).

Generally useful detectors belong upstream in Betterleaks. First-party rules and exceptions record
their source provenance and upstream migration conditions in the bundle manifest.

`Yes` means the operation is embedded in the current build. `None` means the rule detects findings
but does not provide that operation.

<div class="rules-summary" aria-label="Built-in catalog summary">
<div class="rules-stat"><strong>{rule_count}</strong><span>Bundled rules</span><small>{visible_count} visible · {helper_count} helpers</small></div>
<div class="rules-stat"><strong>{default_confidence_count}</strong><span>Default (medium+)</span><small>{high_count} high · {medium_count} medium · {low_count} low</small></div>
<div class="rules-stat"><strong>{validation_count}</strong><span>Live validation</span><small>Provider API or local checks</small></div>
<div class="rules-stat"><strong>{revocation_count}</strong><span>Direct revocation</span><small>Explicit CLI or SDK action</small></div>
</div>

!!! tip "Search"
    Filter by rule ID, confidence, visibility (visible detectors vs. hidden helpers), live validation, or direct revocation support. Click any column header to sort.

<input type="text" class="rules-search" aria-label="Search detection rules" placeholder="Search by provider or rule ID (e.g. github, aws, stripe, fireworks)…" />
<div class="rules-count"></div>

<table class="rules-table">
<thead>
<tr>
<th>Rule ID</th>
<th>Confidence</th>
<th>Validation</th>
<th>Revocation</th>
</tr>
</thead>
<tbody>
"#,
            rule_count = total.total,
            visible_count = total.visible,
            helper_count = total.helpers,
            high_count = total.high,
            medium_count = total.medium,
            low_count = total.low,
            default_confidence_count = total.default_confidence,
            validation_count = total.validation,
            revocation_count = total.revocation,
        )
    };

    for entry in rendered {
        let visibility = if entry.rule.visible { "visible" } else { "helper" };
        if has_custom {
            page.push_str(&format!(
                "<tr data-source=\"{}\" data-visibility=\"{visibility}\">\n<td><code>{}</code></td>\n<td>{}</td>\n<td>{}</td>\n<td>{}</td>\n<td>{}</td>\n</tr>\n",
                escape_html(entry.source_key),
                escape_html(&entry.rule.id),
                escape_html(entry.source_label),
                title_case(&entry.rule.confidence),
                support_label(entry.rule.validation.is_some()),
                support_label(entry.rule.revocation.is_some()),
            ));
        } else {
            page.push_str(&format!(
                "<tr data-visibility=\"{visibility}\">\n<td><code>{}</code></td>\n<td>{}</td>\n<td>{}</td>\n<td>{}</td>\n</tr>\n",
                escape_html(&entry.rule.id),
                title_case(&entry.rule.confidence),
                support_label(entry.rule.validation.is_some()),
                support_label(entry.rule.revocation.is_some()),
            ));
        }
    }
    page.push_str("</tbody>\n</table>\n");
    Ok(page)
}

fn support_label(supported: bool) -> &'static str {
    if supported { "Yes" } else { "None" }
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn title_case(value: &str) -> String {
    let mut chars = value.chars();
    chars
        .next()
        .map_or_else(String::new, |first| first.to_uppercase().collect::<String>() + chars.as_str())
}

fn default_confidence() -> String {
    "medium".to_string()
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn documents_combined_capability_types() {
        let page = generate_builtin_rules_page(&[
            r#"
rules:
  - name: Expression token
    id: betterleaks.expression-token
    pattern: token
    confidence: high
    validation:
      type: Betterleaks
      content: {}
    revocation:
      type: HttpMultiStep
      content: { steps: [] }
"#,
            r#"
rules:
  - name: Raw token
    id: veles.secrets/raw
    pattern: token
    visible: false
    validation:
      type: Raw
      content: gcs_hmac
"#,
        ])
        .unwrap();

        assert!(page.contains("**2 rules**"));
        assert!(page.contains("**2** include validation"));
        assert!(page.contains("**1** support direct revocation"));
        assert!(page.contains("**1 visible detectors** and **1 hidden component/helper rules**"));
        assert!(page.contains("1 high, 1 medium, and 0 low"));
        assert!(page.contains("**2** selected at the default `medium` confidence threshold"));
        assert!(page.contains("<tr data-visibility=\"visible\">"));
        assert!(page.contains("<tr data-visibility=\"helper\">"));
        assert!(!page.contains("<th>Rule Name</th>"));
        assert!(!page.contains("<th>Catalog</th>"));
        assert!(!page.contains("Expression token"));
        assert!(page.contains("Yes</td>"));
        assert!(page.contains("None</td>"));
        assert!(!page.contains("Raw token"));
    }

    #[test]
    fn counts_low_confidence_separately_from_default_selection() {
        let page = generate_builtin_rules_page(&[r#"
rules:
  - { name: High, id: betterleaks.high, pattern: token, confidence: high }
  - { name: Med, id: betterleaks.med, pattern: token, confidence: medium }
  - { name: Low, id: betterleaks.low, pattern: token, confidence: low }
"#])
        .unwrap();

        assert!(page.contains("1 high, 1 medium, and 1 low"));
        assert!(page.contains("**2** selected at the default `medium` confidence threshold"));
        assert!(page.contains("<strong>2</strong><span>Default (medium+)</span>"));
    }

    #[test]
    fn labels_all_capability_types_as_yes() {
        let page = generate_builtin_rules_page(&[r#"
rules:
  - { name: JWT, id: betterleaks.jwt, pattern: token, validation: { type: JWT } }
  - { name: HTTP, id: betterleaks.http, pattern: token, validation: { type: Http, content: {} }, revocation: { type: AWS } }
"#])
        .unwrap();

        assert_eq!(page.matches("Yes</td>").count(), 3);
    }

    #[test]
    fn includes_custom_rule_packs_with_combined_and_split_counts() {
        let custom_snapshots = [r#"
rules:
  - name: Custom API key
    id: custom.mongodb.example-api-key
    pattern: token
    confidence: high
    validation: { type: Http, content: {} }
    revocation: { type: Http, content: {} }
  - name: Custom helper
    id: custom.mongodb.example-helper
    pattern: helper
    visible: false
"#];
        let page = generate_rules_page(
            &[r#"
rules:
  - { name: Built-in high, id: betterleaks.high, pattern: token, confidence: high, validation: { type: JWT } }
  - { name: Built-in low, id: betterleaks.low, pattern: token, confidence: low }
"#],
            &[CustomRulePack {
                key: "custom-llm-providers",
                label: "Custom (llm-providers)",
                rules_path: "./custom-rules/llm-providers",
                snapshots: &custom_snapshots,
            }],
        )
        .unwrap();

        assert!(page.contains("# Rules Catalog"));
        assert!(page.contains("**4 rules**"));
        assert!(page.contains("**2 built-in rules**"));
        assert!(page.contains("**2 opt-in custom rules** in `./custom-rules/llm-providers`"));
        assert!(page.contains("**2** include live validation\n(1 built-in, 1 custom)"));
        assert!(page.contains("**1** support\ndirect revocation (0 built-in, 1 custom)"));
        assert!(page.contains("**3 visible detectors** (2 built-in, 1 custom)"));
        assert!(page.contains("**1 hidden component/helper rules** (0 built-in, 1\ncustom)"));
        assert!(page.contains("2 high, 1 medium, and\n1 low confidence; **3** selected"));
        assert!(page.contains("<th>Source</th>"));
        assert!(page.contains("<tr data-source=\"builtin\" data-visibility=\"visible\">"));
        assert!(page.contains(
            "<tr data-source=\"custom-llm-providers\" data-visibility=\"visible\">\n<td><code>custom.mongodb.example-api-key</code></td>\n<td>Custom (llm-providers)</td>"
        ));
        assert!(
            page.contains("<tr data-source=\"custom-llm-providers\" data-visibility=\"helper\">")
        );
        assert!(
            page.contains(
                "kingfisher scan ./path/to/scan --rules-path ./custom-rules/llm-providers"
            )
        );
    }

    #[test]
    fn rejects_duplicate_ids_across_builtin_and_custom_packs() {
        let custom_snapshots = [r#"
rules:
  - { name: Dup, id: betterleaks.dup, pattern: token }
"#];
        let error = generate_rules_page(
            &[r#"
rules:
  - { name: Dup, id: betterleaks.dup, pattern: token }
"#],
            &[CustomRulePack {
                key: "custom-llm-providers",
                label: "Custom (llm-providers)",
                rules_path: "./custom-rules/llm-providers",
                snapshots: &custom_snapshots,
            }],
        )
        .unwrap_err();
        assert!(error.to_string().contains("duplicate rule ID betterleaks.dup"));
    }

    #[test]
    fn escapes_untrusted_upstream_metadata() {
        let page = generate_builtin_rules_page(&[r#"
rules:
  - name: <script>alert('x')</script>
    id: veles.<script>alert('x')</script>
    pattern: token
"#])
        .unwrap();

        assert!(!page.contains("<script>"));
        assert!(page.contains("veles.&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
    }
}

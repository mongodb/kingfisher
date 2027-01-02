//! Path-only database contracts for the pure-Rust prefilter gate.

use super::*;
use crate::{gate::Search, rule::RuleSyntax};

fn path_rule(id: &str, path: &str) -> Rule {
    let mut syntax = RuleSyntax::new(id, "Path-only fixture", "(?:)");
    syntax.betterleaks_path_only = true;
    syntax.path = Some(path.to_owned());
    Rule::new(syntax)
}

fn path_rules() -> Vec<Rule> {
    vec![path_rule("acme.file-key", r"\.key$"), path_rule("acme.file-p12", r"\.p12$")]
}

fn mixed_rules() -> Vec<Rule> {
    vec![
        path_rule("acme.file-key", r"\.key$"),
        Rule::new(RuleSyntax::new("acme.demo", "Demo fixture", "demo_[0-9]{4}")),
        path_rule("acme.file-p12", r"\.p12$"),
        Rule::new(RuleSyntax::new("acme.secret", "Secret fixture", "secret_[0-9]{4}")),
    ]
}

fn gate_confirmed_rule_ids(database: &RulesDatabase, bytes: &[u8]) -> Result<Vec<usize>> {
    let (regions, _) = database.gate().scan_regions(bytes, |_| true);
    let mut ids = Vec::new();
    for (rule_id, search) in regions {
        let re = database.matcher(rule_id)?;
        let mut caps = re.captures();
        let mut scratch = re.scratch(false);
        match search {
            Search::Starts(starts) => {
                for at in starts {
                    if re.search_range_using(bytes, at..bytes.len(), true, &mut caps, &mut scratch)
                    {
                        ids.push(rule_id);
                    }
                }
            }
            Search::Windows(windows) => {
                for range in windows {
                    let mut at = range.start;
                    while at <= range.end
                        && re.search_range_using(
                            bytes,
                            at..range.end,
                            false,
                            &mut caps,
                            &mut scratch,
                        )
                    {
                        let m = caps.get_group(0).unwrap();
                        if m.end == range.end && range.end < bytes.len() {
                            break;
                        }
                        ids.push(rule_id);
                        at = m.end.max(at + 1);
                    }
                }
            }
        }
    }
    ids.sort_unstable();
    Ok(ids)
}

fn path_findings(
    database: &RulesDatabase,
    path: &str,
    bytes: &[u8],
) -> Result<Vec<(usize, String, String)>> {
    Ok(database
        .path_only_rules_for_source(path, None, bytes)?
        .into_iter()
        .map(|(index, rule)| {
            (index, rule.id().to_owned(), rule.finding_sha1_fingerprint().to_owned())
        })
        .collect())
}

#[test]
fn path_only_contract_all_path_only_findings_are_independent_of_content() -> Result<()> {
    let rules = path_rules();
    let fingerprints =
        rules.iter().map(|rule| rule.finding_sha1_fingerprint().to_owned()).collect::<Vec<_>>();
    let database = RulesDatabase::from_rules(rules)?;
    assert_eq!(database.num_rules(), 2);
    assert!(gate_confirmed_rule_ids(&database, b"ordinary text")?.is_empty());
    for bytes in [&b""[..], &b"unrelated content"[..], &[0, 0, 0, 0][..]] {
        assert_eq!(
            path_findings(&database, "secrets/private.key", bytes)?,
            vec![(0, "acme.file-key".to_owned(), fingerprints[0].clone())]
        );
        assert_eq!(
            path_findings(&database, "secrets/archive.p12", bytes)?,
            vec![(1, "acme.file-p12".to_owned(), fingerprints[1].clone())]
        );
        assert!(path_findings(&database, "source.rs", bytes)?.is_empty());
    }
    let error = RulesDatabase::from_rules(Vec::new()).err().expect("empty rules must fail");
    assert_eq!(error.to_string(), "No rules to compile");
    Ok(())
}

#[test]
fn path_only_contract_mixed_rules_keep_catalog_ids_and_repeated_content_hits() -> Result<()> {
    let rules = mixed_rules();
    let key_fingerprint = rules[0].finding_sha1_fingerprint().to_owned();
    let p12_fingerprint = rules[2].finding_sha1_fingerprint().to_owned();
    let database = RulesDatabase::from_rules(rules)?;
    let bytes = b"demo_1234 secret_5678 demo_9012 secret_3456";
    let ids = gate_confirmed_rule_ids(&database, bytes)?;
    assert_eq!(ids, vec![1, 1, 3, 3]);
    assert_eq!(database.rules()[1].id(), "acme.demo");
    assert_eq!(database.rules()[3].id(), "acme.secret");
    assert_eq!(
        path_findings(&database, "private.key", bytes)?,
        vec![(0, "acme.file-key".to_owned(), key_fingerprint)]
    );
    assert_eq!(
        path_findings(&database, "archive.p12", b"unrelated")?,
        vec![(2, "acme.file-p12".to_owned(), p12_fingerprint)]
    );
    Ok(())
}

#[test]
fn path_only_contract_never_emits_content_candidates_on_nul_bytes() -> Result<()> {
    let content = b"demo_1234 secret_5678 demo_9012 secret_3456";
    let mut middle = content[..10].to_vec();
    middle.extend_from_slice(&[0; 64]);
    middle.extend_from_slice(&content[10..]);
    let mut end = content.to_vec();
    end.extend_from_slice(&[0; 64]);
    let mut start = vec![0; 64];
    start.extend_from_slice(content);
    let blocks = [middle, end, start, content.to_vec()];
    for (rules, content_ids) in
        [(path_rules(), Vec::new()), (mixed_rules(), vec![1_usize, 1, 3, 3])]
    {
        let database = RulesDatabase::from_rules(rules)?;
        for block in &blocks {
            assert_eq!(gate_confirmed_rule_ids(&database, block)?, content_ids);
        }
    }
    Ok(())
}

#[test]
fn path_only_regression_cache_key_distinguishes_content_and_path_only_modes() {
    let mut syntax = RuleSyntax::new("acme.cache-mode", "Cache mode fixture", "token_[0-9]{4}");
    let content = Rule::new(syntax.clone());
    syntax.betterleaks_path_only = true;
    let path_only = Rule::new(syntax);
    assert_eq!(content.id(), path_only.id());
    assert_eq!(content.syntax().pattern, path_only.syntax().pattern);
    assert_eq!(content.finding_sha1_fingerprint(), path_only.finding_sha1_fingerprint());
    assert_ne!(compute_rule_cache_key(&[content]), compute_rule_cache_key(&[path_only]));
}

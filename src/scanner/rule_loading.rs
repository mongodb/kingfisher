//! Load rules, manage their compiled cache, and record rule metadata.

use std::sync::{Arc, Mutex};

use crate::progress::ProgressBar;
use anyhow::{Context, Result};
use kingfisher_rules::{BetterleaksExpr, Rule};
use log::info;

use crate::{
    cli::commands::scan,
    findings_store::FindingsStore,
    rule_loader::RuleLoader,
    rules_database::{
        RuleCacheConfig, RuleCachePruneConfig, RulesDatabase, compute_rule_cache_key,
        prune_rule_cache,
    },
};

pub(super) fn resolve_scan_rules(
    args: &scan::ScanArgs,
) -> Result<(Vec<Rule>, Option<BetterleaksExpr>)> {
    let loaded =
        RuleLoader::from_rule_specifiers(&args.rules).load(args).context("Failed to load rules")?;
    let mut rules = loaded.resolve_enabled_rules_owned().context("Failed to resolve rules")?;
    let betterleaks_prefilter = loaded.betterleaks_prefilter_for(&rules);
    if let Some(min_entropy) = args.min_entropy {
        for rule in &mut rules {
            let _ = rule.set_entropy(min_entropy);
        }
    }
    Ok((rules, betterleaks_prefilter))
}

/// Load selected rules, compile their database, and record metadata in the datastore.
///
/// # Errors
///
/// Returns rule loading, selection, regex/filter compilation, and native allocation errors.
///
/// # Panics
///
/// Panics if the caller's datastore mutex has been poisoned.
pub fn load_and_record_rules(
    args: &scan::ScanArgs,
    datastore: &Arc<Mutex<FindingsStore>>,
    use_progress: bool,
) -> Result<RulesDatabase> {
    let init_progress =
        if use_progress { ProgressBar::new_spinner() } else { ProgressBar::hidden() };
    let (rules, betterleaks_prefilter) = resolve_scan_rules(args)?;
    if args.rule_cache.enabled() && args.rule_cache.prune_rule_cache {
        let cache = RuleCacheConfig::from_dir_or_env(args.rule_cache.rule_cache_dir.clone());
        let protected_cache_key = compute_rule_cache_key(&rules);
        let summary = prune_rule_cache(
            &cache,
            &RuleCachePruneConfig {
                max_entries: args.rule_cache.rule_cache_max_entries,
                max_age: args.rule_cache.rule_cache_max_age,
                protected_cache_key: Some(protected_cache_key),
                dry_run: false,
            },
        );
        info!(
            "Pruned rule cache cache_dir={} scanned_entries={} valid_entries={} removed_entries={} removed_bytes={} removal_errors={}",
            cache.cache_dir().display(),
            summary.scanned_entries,
            summary.valid_entries,
            summary.removed_entries,
            summary.removed_bytes,
            summary.removal_errors
        );
    }
    let rules_db =
        RulesDatabase::from_rules_with_betterleaks_prefilter(rules, betterleaks_prefilter)
            .context("Failed to compile rules")?;
    init_progress.set_message("Recording rules...");
    datastore.lock().unwrap().record_rules(rules_db.rules());
    Ok(rules_db)
}

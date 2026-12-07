use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use chrono::Local;
use indicatif::HumanBytes;
use serde_json::json;
use tokio::time::Instant;
use tracing::debug;

use crate::{
    cli::{
        commands::{output::ReportOutputFormat, scan},
        global,
    },
    findings_store,
    formatting::comma_grouped,
    matcher::MatcherStats,
    rule_profiling::ConcurrentRuleProfiler,
    rules_database::RulesDatabase,
    update::{UpdateCheckStatus, UpdateStatus},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanSummaryTotals {
    pub findings: usize,
    pub successful_validations: usize,
    pub failed_validations: usize,
    pub skipped_validations: usize,
    pub blobs_scanned: u64,
    pub bytes_scanned: u64,
}

impl ScanSummaryTotals {
    pub fn delta_since(&self, baseline: &Self) -> Self {
        Self {
            findings: self.findings.saturating_sub(baseline.findings),
            successful_validations: self
                .successful_validations
                .saturating_sub(baseline.successful_validations),
            failed_validations: self.failed_validations.saturating_sub(baseline.failed_validations),
            skipped_validations: self
                .skipped_validations
                .saturating_sub(baseline.skipped_validations),
            blobs_scanned: self.blobs_scanned.saturating_sub(baseline.blobs_scanned),
            bytes_scanned: self.bytes_scanned.saturating_sub(baseline.bytes_scanned),
        }
    }
}

macro_rules! safe_println {
    ($($arg:tt)*) => {
        if let Err(e) = writeln!(io::stdout(), $($arg)*) {
            if e.kind() == io::ErrorKind::BrokenPipe {
                // Silently exit: the consumer went away
                std::process::exit(0);
            } else {
                // Unexpected stdout failures remain fatal.
                panic!("stdout error: {}", e);
            }
        }
    };
}

pub fn compute_scan_totals(
    datastore: &Arc<Mutex<findings_store::FindingsStore>>,
    args: &scan::ScanArgs,
    matcher_stats: &Mutex<MatcherStats>,
) -> ScanSummaryTotals {
    let ds = datastore.lock().unwrap();

    let all_matches = ds.get_matches();

    let total_findings = if args.no_dedup {
        all_matches.iter().fold(0, |count, msg| {
            let (origin_set, _, match_item) = &**msg;
            if !args.include_hidden_findings && !match_item.visible {
                return count;
            }
            if match_item.rule.syntax().is_authoritative()
                && match_item.validation_outcome.is_verified_active()
            {
                count + origin_set.len()
            } else {
                count + 1
            }
        })
    } else {
        if args.include_hidden_findings { all_matches.len() } else { ds.get_num_matches() }
    };

    let actionable_filter =
        args.effective_validation_filter() == scan::ValidationFilter::Actionable;
    let (successful_validations, failed_validations, skipped_validations) =
        all_matches.iter().fold((0, 0, 0), |(success, fail, skipped), msg| {
            let (origin_set, _, match_item) = &**msg;
            if !args.include_hidden_findings && !match_item.visible {
                return (success, fail, skipped);
            }
            let increment = if args.no_dedup { origin_set.len() } else { 1 };
            let outcome = if !match_item.rule.syntax().is_authoritative() {
                kingfisher_core::ValidationOutcome::NotAttempted
            } else {
                match_item.validation_outcome
            };
            match outcome {
                kingfisher_core::ValidationOutcome::VerifiedActive => {
                    (success + increment, fail, skipped)
                }
                kingfisher_core::ValidationOutcome::Assumed
                | kingfisher_core::ValidationOutcome::LocallyDerived => {
                    if actionable_filter {
                        (success + increment, fail, skipped)
                    } else {
                        (success, fail, skipped + increment)
                    }
                }
                kingfisher_core::ValidationOutcome::VerifiedInactive => {
                    (success, fail + increment, skipped)
                }
                kingfisher_core::ValidationOutcome::InvalidMaterial => {
                    (success, fail + increment, skipped)
                }
                kingfisher_core::ValidationOutcome::Skipped => (success, fail, skipped + increment),
                _ => (success, fail, skipped),
            }
        });

    let matcher_stats = matcher_stats.lock().unwrap();

    ScanSummaryTotals {
        findings: total_findings,
        successful_validations,
        failed_validations,
        skipped_validations,
        blobs_scanned: matcher_stats.blobs_scanned,
        bytes_scanned: matcher_stats.bytes_scanned,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn print_scan_summary(
    start_time: Instant,
    scan_started_at: chrono::DateTime<Local>,
    datastore: &Arc<Mutex<findings_store::FindingsStore>>,
    global_args: &global::GlobalArgs,
    args: &scan::ScanArgs,
    rules_db: &RulesDatabase,
    matcher_stats: &Mutex<MatcherStats>,
    profiler: Option<&ConcurrentRuleProfiler>,
    update_status: &UpdateStatus,
    repo_context: Option<(&str, ScanSummaryTotals)>,
    precomputed_summary: Option<(ScanSummaryTotals, Vec<(&'static str, usize)>)>,
) {
    if global_args.quiet {
        if args.rule_stats
            && let Some(prof) = profiler
        {
            let stats = prof.generate_report();
            if !stats.is_empty() {
                let name_w = stats.iter().map(|s| s.rule_name.len()).max().unwrap_or(4);
                let id_w = stats.iter().map(|s| s.rule_id.len()).max().unwrap_or(2);
                safe_println!("\n{:-^1$}", " Rule Performance Stats ", name_w + id_w + 47);
                safe_println!(
                    "Confirmation/filter stage only; average = total stage time / accepted matches."
                );
                safe_println!(
                    "{: <name_w$}  {: <id_w$}  {: >8}  {: >15}  {: >15}",
                    "Rule",
                    "ID",
                    "Matches",
                    "Slowest",
                    "Average",
                    name_w = name_w,
                    id_w = id_w
                );
                safe_println!("{:-<width$}", "", width = name_w + id_w + 49);
                for rs in stats {
                    safe_println!(
                        "{: <name_w$}  {: <id_w$}  {: >8}  {: >15?}  {: >15?}",
                        rs.rule_name,
                        rs.rule_id,
                        rs.total_matches,
                        rs.slowest_match_time,
                        rs.average_match_time,
                        name_w = name_w,
                        id_w = id_w
                    );
                }
            }
        }
        return;
    }

    let (num_rules, sorted_findings) = if let Some((_, findings)) = &precomputed_summary {
        (rules_db.num_rules(), findings.clone())
    } else {
        let ds = datastore.lock().unwrap();
        let num_rules = rules_db.num_rules();
        let findings_by_rule = ds.get_summary(args.include_hidden_findings);
        let mut sorted: Vec<_> = findings_by_rule.into_iter().collect();
        sorted.sort_by_key(|b| std::cmp::Reverse(b.1));
        (num_rules, sorted)
    };
    let duration = start_time.elapsed();

    let totals = if let Some((totals, _)) = &precomputed_summary {
        *totals
    } else {
        compute_scan_totals(datastore, args, matcher_stats)
    };
    let delta_totals = repo_context.map(|(_, baseline)| totals.delta_since(&baseline));

    let should_print_overall = repo_context.is_none();

    if args.output_args.format == ReportOutputFormat::Json
        || args.output_args.format == ReportOutputFormat::Jsonl
    {
        if should_print_overall {
            let summary = json!({
                "findings": totals.findings,
                "successful_validations": totals.successful_validations,
                "failed_validations": totals.failed_validations,
                "skipped_validations": totals.skipped_validations,
                "rules_applied": num_rules,
                "blobs_scanned": totals.blobs_scanned,
                "bytes_scanned": totals.bytes_scanned,
                "scan_duration": duration.as_secs_f64(),
                "scan_date": scan_started_at.to_rfc3339(),
                "kingfisher": {
                    "version_used": update_status.running_version.clone(),
                    "latest_version": update_status.latest_version.clone(),
                    "update_check_status": update_status.check_status.as_str(),
                    "update_check_message": update_status.message.clone(),
                },
                "findings_by_rule": sorted_findings
            });
            safe_println!("{}", summary.to_string());
        }
    } else if args.output_args.format == ReportOutputFormat::Pretty
        || args.output_args.output.is_some()
    {
        let scan_date = scan_started_at.format("%Y-%m-%d %H:%M:%S %Z");
        let latest_version = match update_status.check_status {
            UpdateCheckStatus::Disabled => "Update check disabled (--no-update-check)".to_string(),
            UpdateCheckStatus::Failed => "Unknown (update check failed)".to_string(),
            UpdateCheckStatus::Ok => {
                update_status.latest_version.clone().unwrap_or_else(|| "Unknown".to_string())
            }
        };

        if let Some((repo_name, baseline)) = repo_context {
            let delta = delta_totals.unwrap_or_default();
            safe_println!("\n==========================================");
            safe_println!("Repository Summary: {}", repo_name);
            safe_println!("==========================================");
            safe_println!(
                " |Findings added..............: {}",
                comma_grouped(delta.findings as u128)
            );
            safe_println!(
                " |__Successful Validations....: {}",
                comma_grouped(delta.successful_validations as u128)
            );
            safe_println!(
                " |__Failed Validations........: {}",
                comma_grouped(delta.failed_validations as u128)
            );
            safe_println!(
                " |__Skipped Validations.......: {}",
                comma_grouped(delta.skipped_validations as u128)
            );
            safe_println!(
                " |Blobs Scanned (delta)......: {}",
                comma_grouped(delta.blobs_scanned as u128)
            );
            safe_println!(" |Bytes Scanned (delta)......: {}", HumanBytes(delta.bytes_scanned));
            safe_println!(
                " |Baseline findings...........: {}",
                comma_grouped(baseline.findings as u128)
            );
        }

        if should_print_overall {
            safe_println!("\n==========================================");
            safe_println!("Scan Summary:");
            safe_println!("==========================================");
            safe_println!(
                " |Findings....................: {}",
                comma_grouped(totals.findings as u128)
            );
            safe_println!(
                " |__Successful Validations....: {}",
                comma_grouped(totals.successful_validations as u128)
            );
            safe_println!(
                " |__Failed Validations........: {}",
                comma_grouped(totals.failed_validations as u128)
            );
            safe_println!(
                " |__Skipped Validations.......: {}",
                comma_grouped(totals.skipped_validations as u128)
            );
            safe_println!(" |Rules Applied...............: {}", comma_grouped(num_rules as u128));
            safe_println!(
                " |__Blobs Scanned.............: {}",
                comma_grouped(totals.blobs_scanned as u128)
            );
            safe_println!(" |Bytes Scanned...............: {}", HumanBytes(totals.bytes_scanned));
            safe_println!(
                " |Scan Duration...............: {}",
                crate::formatting::format_duration(duration)
            );
            safe_println!(" |Scan Date...................: {}", scan_date);
            safe_println!(" |Kingfisher Version..........: {}", &update_status.running_version);
            safe_println!(" |__Latest Version............: {}", latest_version);
        }
    }

    if should_print_overall
        && args.rule_stats
        && let Some(prof) = profiler
    {
        let stats = prof.generate_report();
        if !stats.is_empty() {
            let name_w = stats.iter().map(|s| s.rule_name.len()).max().unwrap_or(4);
            let id_w = stats.iter().map(|s| s.rule_id.len()).max().unwrap_or(2);
            safe_println!("\n{:-^1$}", " Rule Performance Stats ", name_w + id_w + 47);
            safe_println!(
                "Confirmation/filter stage only; average = total stage time / accepted matches."
            );
            safe_println!(
                "{: <name_w$}  {: <id_w$}  {: >8}  {: >15}  {: >15}",
                "Rule",
                "ID",
                "Matches",
                "Slowest",
                "Average",
                name_w = name_w,
                id_w = id_w
            );
            safe_println!("{:-<width$}", "", width = name_w + id_w + 49);

            for rs in stats {
                safe_println!(
                    "{: <name_w$}  {: <id_w$}  {: >8}  {: >15?}  {: >15?}",
                    rs.rule_name,
                    rs.rule_id,
                    rs.total_matches,
                    rs.slowest_match_time,
                    rs.average_match_time,
                    name_w = name_w,
                    id_w = id_w
                );
            }
        }
    }

    debug!("\nAll Rules with Matches:");
    debug!("=======================");
    let max_rule_length = sorted_findings.iter().map(|(rule, _)| rule.len()).max().unwrap_or(0);
    for (rule, count) in sorted_findings {
        debug!("{: <width$}: {}", rule, count, width = max_rule_length);
    }
}

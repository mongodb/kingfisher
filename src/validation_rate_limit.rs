use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use kingfisher_core::fx_hash::FxHashMap;
use parking_lot::{Mutex, RwLock};

use crate::rules::rule::Validation;

const DEFAULT_BUCKET: &str = "__default__";

#[derive(Clone, Debug)]
pub struct ValidationRateLimiter {
    default_rps: Option<f64>,
    per_rule: Vec<(String, f64)>,
    next_allowed: Arc<RwLock<FxHashMap<String, Arc<Mutex<Instant>>>>>,
}

pub struct RuleRequestGate<'a> {
    limiter: &'a ValidationRateLimiter,
    rule_id: &'a str,
}

impl kingfisher_scanner::validation::engine::HttpRequestGate for RuleRequestGate<'_> {
    fn wait(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.limiter.wait_for_rule(self.rule_id);
        })
    }

    fn wait_sync(&self) {
        self.limiter.wait_for_rule(self.rule_id);
    }

    fn wait_sync_until(&self, deadline: Option<Instant>) -> bool {
        self.limiter.wait_for_rule_until(self.rule_id, deadline)
    }
}

impl ValidationRateLimiter {
    pub fn http_gate<'a>(&'a self, rule_id: &'a str) -> RuleRequestGate<'a> {
        RuleRequestGate { limiter: self, rule_id }
    }

    pub fn from_cli(default_rps: Option<f64>, per_rule: &[String]) -> Result<Option<Self>> {
        let default_rps = default_rps.map(validate_rps).transpose()?;
        let mut normalized = Vec::with_capacity(per_rule.len());
        for item in per_rule {
            let (selector, rps) = parse_rule_rps_mapping(item)?;
            normalized.push((selector, rps));
        }

        if default_rps.is_none() && normalized.is_empty() {
            return Ok(None);
        }

        Ok(Some(Self {
            default_rps,
            per_rule: normalized,
            next_allowed: Arc::new(RwLock::new(FxHashMap::default())),
        }))
    }

    pub fn effective_rps(&self, rule_id: &str) -> Option<f64> {
        self.effective_limit(rule_id).map(|(_, rps)| rps)
    }

    pub fn wait_for_rule(&self, rule_id: &str) {
        let _ = self.wait_for_rule_until(rule_id, None);
    }

    pub fn wait_for_rule_until(&self, rule_id: &str, deadline: Option<Instant>) -> bool {
        use kingfisher_scanner::__cli_internals::validation_cancel::{
            is_current_cancelled, sleep_until_cancellable,
        };

        if is_current_cancelled() {
            return false;
        }
        let Some((bucket, rps)) = self.effective_limit(rule_id) else {
            return deadline.is_none_or(|d| Instant::now() < d);
        };

        let interval = Duration::from_secs_f64(1.0 / rps);
        let gate = if let Some(existing) = self.next_allowed.read().get(&bucket) {
            Arc::clone(existing)
        } else {
            self.next_allowed
                .write()
                .entry(bucket)
                .or_insert_with(|| Arc::new(Mutex::new(Instant::now())))
                .clone()
        };

        let scheduled = {
            let mut next_slot = match deadline {
                Some(deadline) => match gate.try_lock_until(deadline) {
                    Some(guard) => guard,
                    None => return false,
                },
                None => gate.lock(),
            };
            if is_current_cancelled() {
                return false;
            }
            let now = Instant::now();
            let scheduled = (*next_slot).max(now);
            if let Some(deadline) = deadline
                && scheduled >= deadline
            {
                return false;
            }
            *next_slot = scheduled + interval;
            scheduled
        };

        scheduled <= Instant::now() || sleep_until_cancellable(scheduled)
    }

    fn effective_limit(&self, rule_id: &str) -> Option<(String, f64)> {
        let mut best: Option<(&str, f64)> = None;
        for (selector, rps) in &self.per_rule {
            if selector_matches(rule_id, selector)
                && best.as_ref().is_none_or(|(current, _)| selector.len() > current.len())
            {
                best = Some((selector.as_str(), *rps));
            }
        }

        if let Some((selector, rps)) = best {
            return Some((selector.to_string(), rps));
        }

        self.default_rps.map(|rps| (DEFAULT_BUCKET.to_string(), rps))
    }
}

pub fn parse_rule_rps_mapping(input: &str) -> Result<(String, f64)> {
    let (raw_selector, raw_rps) = input
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("Invalid value '{input}'. Expected RULE=RPS"))?;
    let selector = normalize_rule_selector(raw_selector)?;
    let rps = validate_rps(raw_rps.parse::<f64>().map_err(|_| {
        anyhow::anyhow!("Invalid RPS value '{raw_rps}' for selector '{raw_selector}'")
    })?)?;
    Ok((selector, rps))
}

pub fn normalize_rule_selector(input: &str) -> Result<String> {
    let selector = input.trim();
    if selector.is_empty() {
        bail!("Rule selector cannot be empty");
    }

    Ok(selector.to_string())
}

fn validate_rps(value: f64) -> Result<f64> {
    if !value.is_finite() || value <= 0.0 {
        bail!("RPS must be a positive number");
    }
    Ok(value)
}

fn selector_matches(rule_id: &str, selector: &str) -> bool {
    let matches_prefix = |id: &str| {
        id == selector
            || id.strip_prefix(selector).is_some_and(|suffix| suffix.starts_with(['.', '-']))
    };

    matches_prefix(rule_id)
        || (!selector.starts_with("betterleaks.")
            && !selector.starts_with("kingfisher.")
            && ["betterleaks.", "kingfisher."]
                .into_iter()
                .any(|namespace| rule_id.strip_prefix(namespace).is_some_and(matches_prefix)))
}

pub fn should_rate_limit_validation(validation: &Validation) -> bool {
    !matches!(validation, Validation::Assumed | Validation::Ethereum(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_rule_selector_allows_short_names() {
        assert_eq!(normalize_rule_selector("github").unwrap(), "github");
        assert_eq!(normalize_rule_selector(" custom.github ").unwrap(), "custom.github");
    }

    #[test]
    fn parse_rule_rps_mapping_parses_rule_and_rate() {
        let (selector, rps) = parse_rule_rps_mapping("github=2.5").unwrap();
        assert_eq!(selector, "github");
        assert_eq!(rps, 2.5);
    }

    #[test]
    fn effective_rps_uses_longest_prefix_match() {
        let limiter = ValidationRateLimiter::from_cli(
            Some(10.0),
            &[
                "github=2".to_string(),
                "github.1=0.5".to_string(),
                "betterleaks.github-pat=1".to_string(),
            ],
        )
        .unwrap()
        .unwrap();

        assert_eq!(limiter.effective_rps("betterleaks.github-pat"), Some(1.0));
        assert_eq!(limiter.effective_rps("betterleaks.github-oauth"), Some(2.0));
        assert_eq!(limiter.effective_rps("kingfisher.github.1"), Some(0.5));
        assert_eq!(limiter.effective_rps("betterleaks.gitlab-pat"), Some(10.0));
    }

    #[test]
    fn wait_for_rule_spaces_requests_for_same_bucket() {
        let limiter = ValidationRateLimiter::from_cli(Some(50.0), &[]).unwrap().unwrap();

        limiter.wait_for_rule("betterleaks.github-pat");

        let start = std::time::Instant::now();
        limiter.wait_for_rule("betterleaks.github-oauth");

        // Allow timing jitter from runtime scheduling while still asserting spacing happened.
        assert!(start.elapsed() >= Duration::from_millis(15));
    }

    #[test]
    fn wait_for_rule_until_does_not_block_shorter_deadline_behind_sleep() {
        // 2 RPS => 500ms interval.
        let limiter = Arc::new(ValidationRateLimiter::from_cli(Some(2.0), &[]).unwrap().unwrap());
        // Consume the immediate slot so the next caller must sleep ~500ms.
        assert!(limiter.wait_for_rule_until("betterleaks.github-pat", None));

        let limiter_bg = Arc::clone(&limiter);
        let entered = Arc::new(std::sync::Barrier::new(2));
        let entered_bg = Arc::clone(&entered);
        let sleeper = std::thread::spawn(move || {
            entered_bg.wait();
            limiter_bg.wait_for_rule_until(
                "betterleaks.github-pat",
                Some(Instant::now() + Duration::from_secs(5)),
            )
        });
        entered.wait();
        // Give the background caller a moment to reserve the t+500ms slot and enter sleep.
        std::thread::sleep(Duration::from_millis(20));

        let start = Instant::now();
        let allowed = limiter
            .wait_for_rule_until("betterleaks.github-pat", Some(start + Duration::from_millis(50)));
        let elapsed = start.elapsed();

        assert!(!allowed, "short deadline must reject a slot scheduled past the deadline");
        assert!(
            elapsed < Duration::from_millis(150),
            "short-deadline caller must not wait behind another thread's sleep (took {elapsed:?})"
        );
        assert!(sleeper.join().unwrap());
    }

    #[test]
    fn wait_for_rule_until_wakes_promptly_on_cancel() {
        use kingfisher_scanner::__cli_internals::validation_cancel::{
            CancelSignal, with_cancel_scope,
        };

        // 0.2 RPS => 5s interval.
        let limiter = Arc::new(ValidationRateLimiter::from_cli(Some(0.2), &[]).unwrap().unwrap());
        assert!(limiter.wait_for_rule_until("betterleaks.github-pat", None));

        let cancel = CancelSignal::new();
        let cancel_bg = Arc::clone(&cancel);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            cancel_bg.cancel();
        });

        let start = Instant::now();
        let allowed = with_cancel_scope(Some(cancel), || {
            limiter.wait_for_rule_until(
                "betterleaks.github-pat",
                Some(Instant::now() + Duration::from_secs(10)),
            )
        });
        let elapsed = start.elapsed();
        trigger.join().unwrap();

        assert!(!allowed, "cancelled rate-limit wait must return false");
        assert!(
            elapsed < Duration::from_millis(500),
            "cancelled wait must wake promptly instead of sleeping 5s (took {elapsed:?})"
        );
    }

    #[test]
    fn should_rate_limit_non_http_validators() {
        assert!(should_rate_limit_validation(&Validation::AWS));
        assert!(!should_rate_limit_validation(&Validation::Ethereum(
            kingfisher_rules::EthereumValidation::PrivateKey
        )));
        assert!(should_rate_limit_validation(&Validation::GCP));
        assert!(should_rate_limit_validation(&Validation::MongoDB));
        assert!(should_rate_limit_validation(&Validation::Postgres));
        assert!(should_rate_limit_validation(&Validation::Coinbase));
    }

    #[test]
    fn should_rate_limit_raw_validation() {
        assert!(should_rate_limit_validation(&Validation::Raw("azurebatch".to_string())));
    }
}

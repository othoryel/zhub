use crate::error::{ZhubError, ZhubResult};
use crate::types::{
    ProbeResult, ScanCandidateLog, ScanProgress, ScanServiceStatus, ServiceCatalogItem,
    StrategyItem, StrategyRating,
};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

#[async_trait::async_trait]
pub trait StrategyApplier: Send + Sync {
    async fn apply_strategy(&self, strategy_id: &str) -> ZhubResult<()>;
    async fn stop_zapret(&self) -> ZhubResult<()>;
    fn scan_proxy(&self) -> Option<String> { None }
}

#[derive(Debug, Clone, Default)]
pub struct FailoverOutcome {
    pub chosen_strategy: Option<String>,
    pub last_applied_strategy: Option<String>,
    pub ratings: HashMap<String, StrategyRating>,
    pub results: HashMap<String, Vec<ProbeResult>>,
    pub tested_count: usize,
    pub aborted_control_down: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AutoFixTrialOutcome {
    pub kept_strategy: Option<String>,
    pub restored_strategy: Option<String>,
    pub fixed_targets: Vec<String>,
    pub unresolved_targets: Vec<String>,
    pub regressed: bool,
    pub ratings: HashMap<String, StrategyRating>,
    pub results: HashMap<String, Vec<ProbeResult>>,
    pub tested_count: usize,
    pub aborted_control_down: bool,
}

#[async_trait::async_trait]
trait FailoverProber: Send + Sync {
    async fn check_control(&self) -> ProbeResult;
    async fn prewarm_dns(&self, _items: &[ServiceCatalogItem]) {}
    async fn probe_services(
        &self,
        items: &[ServiceCatalogItem],
    ) -> HashMap<String, Vec<ProbeResult>>;
    async fn probe_services_full(
        &self,
        items: &[ServiceCatalogItem],
    ) -> HashMap<String, Vec<ProbeResult>> {
        self.probe_services(items).await
    }
}

struct LiveProber {
    proxy: Option<String>,
    dns_cache: tokio::sync::OnceCell<crate::probe::DnsCache>,
}

impl LiveProber {
    fn new(proxy: Option<String>) -> Self {
        Self {
            proxy,
            dns_cache: tokio::sync::OnceCell::new(),
        }
    }
}

#[async_trait::async_trait]
impl FailoverProber for LiveProber {
    async fn check_control(&self) -> ProbeResult {
        crate::probe::probe_control_via(self.proxy.as_deref()).await
    }

    async fn prewarm_dns(&self, items: &[ServiceCatalogItem]) {
        if self.proxy.is_some() { return; }
        let _ = self
            .dns_cache
            .get_or_init(|| async { crate::probe::prewarm_dns_cache(items).await })
            .await;
    }

    async fn probe_services(
        &self,
        items: &[ServiceCatalogItem],
    ) -> HashMap<String, Vec<ProbeResult>> {
        if self.proxy.is_some() {
            return self.probe_services_full(items).await;
        }
        crate::probe::probe_services_for_scan(items, self.dns_cache.get()).await
    }

    async fn probe_services_full(
        &self,
        items: &[ServiceCatalogItem],
    ) -> HashMap<String, Vec<ProbeResult>> {
        crate::probe::probe_services_parallel(items, self.proxy.as_deref()).await
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub const PROBE_DEGRADED_MS: u32 = 3_000;
pub const EARLY_VICTORY_AVG_MS: u32 = 600;
pub const EARLY_VICTORY_MAX_PROBE_MS: u32 = 1_200;
const FIRST_CANDIDATE_SETTLE_MS: u64 = 350;
const CANDIDATE_SETTLE_MS: u64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceHealth {
    Pending,
    Healthy,
    Degraded,
    Failed,
}

pub fn is_probe_failed(p: &ProbeResult) -> bool {
    !p.ok || p.failure_stage == "isp_redirect"
}

pub fn is_probe_degraded(p: &ProbeResult) -> bool {
    !is_probe_failed(p) && p.ms >= PROBE_DEGRADED_MS
}

pub fn is_probe_healthy(p: &ProbeResult) -> bool {
    !is_probe_failed(p) && p.ms < PROBE_DEGRADED_MS
}

/// Canonical strict `.all()` health classification shared by scan scoring, `run_check`, and scheduler.
pub fn service_health(checks: &[ProbeResult]) -> ServiceHealth {
    if checks.is_empty() {
        return ServiceHealth::Pending;
    }
    if checks.iter().any(is_probe_failed) {
        return ServiceHealth::Failed;
    }
    if checks.iter().any(is_probe_degraded) {
        return ServiceHealth::Degraded;
    }
    ServiceHealth::Healthy
}

pub fn service_is_healthy(checks: &[ProbeResult]) -> bool {
    service_health(checks) == ServiceHealth::Healthy
}

/// Representative latency for a service:
/// - `Failed`: failing probe (preferring `isp_redirect`, else slowest failing probe)
/// - `Degraded` / `Healthy`: slowest probe (worst-case latency across all checks of this service)
pub fn service_latency_ms(checks: &[ProbeResult]) -> u32 {
    if checks.is_empty() {
        return 0;
    }
    if service_health(checks) == ServiceHealth::Failed {
        if let Some(redir) = checks.iter().find(|p| p.failure_stage == "isp_redirect") {
            return redir.ms;
        }
        return checks
            .iter()
            .filter(|p| is_probe_failed(p))
            .map(|p| p.ms)
            .max()
            .unwrap_or(0);
    }
    checks.iter().map(|p| p.ms).max().unwrap_or(0)
}

pub fn score_results(
    results: &HashMap<String, Vec<ProbeResult>>,
    favorite_services: &[String],
) -> StrategyRating {
    let fav_set: HashSet<&str> = favorite_services.iter().map(|s| s.as_str()).collect();
    let total = results.len() as u32;
    let tested_at = unix_now();

    if total == 0 {
        return StrategyRating {
            ok: 0,
            total: 0,
            score: 0,
            avg_ms: 0,
            tested_at,
        };
    }

    let mut healthy_services: u32 = 0;
    let mut degraded_services: u32 = 0;
    let mut weighted_points: u64 = 0;
    let mut weighted_max: u64 = 0;
    let mut ms_sum: u64 = 0;
    let mut ms_count: u64 = 0;

    for (service_id, checks) in results {
        let weight: u64 = if fav_set.contains(service_id.as_str()) {
            3
        } else {
            1
        };
        weighted_max += weight * 2;

        match service_health(checks) {
            ServiceHealth::Healthy => {
                healthy_services += 1;
                weighted_points += weight * 2;
                ms_sum += service_latency_ms(checks) as u64;
                ms_count += 1;
            }
            ServiceHealth::Degraded => {
                degraded_services += 1;
                weighted_points += weight;
                ms_sum += service_latency_ms(checks) as u64;
                ms_count += 1;
            }
            ServiceHealth::Failed | ServiceHealth::Pending => {}
        }
    }

    let avg_ms = ms_sum
        .checked_div(ms_count)
        .map_or(0, |v| v.min(u32::MAX as u64) as u32);

    if healthy_services == 0 && degraded_services == 0 {
        return StrategyRating {
            ok: 0,
            total,
            score: 0,
            avg_ms,
            tested_at,
        };
    }

    // Overflow-safe lexicographic 3-tier u32 score (max 3_506_506_499 < u32::MAX):
    // 1. Primary (step 7_000_000, max 3_500_000_000): Healthy service ratio strictly dominates
    // 2. Secondary (step 6_500, max 6_500_000): Favorite-weighted health (Healthy=2x, Degraded=1x, Failed=0)
    // 3. Tertiary (max 6_499 < 6_500): Lower avg_ms breaks ties (1ms resolution up to 6_499ms)
    let healthy_scaled = ((healthy_services as u64 * 500) / total as u64) as u32;
    let pass_component = healthy_scaled * 7_000_000;
    let weighted_component = (weighted_points * 1_000)
        .checked_div(weighted_max)
        .map_or(0, |v| v as u32 * 6_500);
    let latency_component = 6_499u32.saturating_sub(avg_ms.min(6_499));

    let score = pass_component + weighted_component + latency_component;

    StrategyRating {
        ok: healthy_services,
        total,
        score,
        avg_ms,
        tested_at,
    }
}

fn order_candidates(
    strategies: &[StrategyItem],
    favorites: &[String],
    existing_ratings: &HashMap<String, StrategyRating>,
    quick: bool,
) -> Vec<StrategyItem> {
    let fav_rank: HashMap<&str, usize> = favorites
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();

    let mut fav_items: Vec<(usize, StrategyItem)> = Vec::new();
    let mut rated_items: Vec<(u32, u32, u64, usize, StrategyItem)> = Vec::new();
    let mut other_items: Vec<StrategyItem> = Vec::new();

    for (idx, s) in strategies.iter().enumerate() {
        if let Some(&rank) = fav_rank.get(s.id.as_str()) {
            fav_items.push((rank, s.clone()));
        } else if let Some(rating) = existing_ratings.get(&s.id) {
            rated_items.push((rating.score, rating.avg_ms, rating.tested_at, idx, s.clone()));
        } else {
            other_items.push(s.clone());
        }
    }

    fav_items.sort_by_key(|(rank, _)| *rank);
    rated_items.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.3.cmp(&b.3))
    });

    let fav_vec: Vec<StrategyItem> = fav_items.into_iter().map(|(_, s)| s).collect();

    if !quick {
        let mut all = Vec::with_capacity(strategies.len());
        all.extend(fav_vec);
        all.extend(rated_items.into_iter().map(|(_, _, _, _, s)| s));
        all.extend(other_items);
        return all;
    }

    // Quick mode: cap to top 10 diverse candidates while rotating untested and
    // stale rated presets so repeated quick scans do not repeat the exact same 10.
    const QUICK_CAP: usize = 10;
    let mut selected: Vec<StrategyItem> = Vec::with_capacity(QUICK_CAP);
    let mut seen: HashSet<String> = HashSet::new();
    let has_exploration_pool = !other_items.is_empty() || rated_items.len() > 4;

    let fav_budget = if has_exploration_pool { 4 } else { QUICK_CAP };
    for s in &fav_vec {
        if selected.len() >= fav_budget || selected.len() >= QUICK_CAP {
            break;
        }
        if seen.insert(s.id.clone()) {
            selected.push(s.clone());
        }
    }

    let best_rated_budget = if !other_items.is_empty() {
        4
    } else if rated_items.len() > 6 {
        5
    } else {
        QUICK_CAP
    };
    let mut best_added = 0usize;
    for (score, _, _, _, s) in &rated_items {
        if best_added >= best_rated_budget || selected.len() >= QUICK_CAP {
            break;
        }
        if *score == 0 {
            break;
        }
        if seen.insert(s.id.clone()) {
            selected.push(s.clone());
            best_added += 1;
        }
    }

    // Reserve exploration slots for untested/new strategies before stale rated ones.
    let untested_budget = if !other_items.is_empty() {
        QUICK_CAP
            .saturating_sub(selected.len())
            .min(other_items.len())
    } else {
        0
    };
    let stale_reserve = if other_items.is_empty() || rated_items.len() <= best_added {
        0
    } else {
        QUICK_CAP
            .saturating_sub(selected.len())
            .saturating_sub(untested_budget)
    };
    let _ = stale_reserve;
    if untested_budget > 0 {
        if other_items.len() <= untested_budget {
            for s in &other_items {
                if selected.len() >= QUICK_CAP {
                    break;
                }
                if seen.insert(s.id.clone()) {
                    selected.push(s.clone());
                }
            }
        } else {
            let step = other_items.len() as f64 / untested_budget as f64;
            for i in 0..untested_budget {
                let idx = ((i as f64 * step).floor() as usize).min(other_items.len() - 1);
                let s = &other_items[idx];
                if seen.insert(s.id.clone()) {
                    selected.push(s.clone());
                }
            }
        }
    }

    // Rotate stale rated strategies (oldest tested_at first, then higher score) into remaining slots.
    if selected.len() < QUICK_CAP && !rated_items.is_empty() {
        let mut stale_rated = rated_items.clone();
        stale_rated.sort_by(|a, b| {
            a.2.cmp(&b.2)
                .then_with(|| b.0.cmp(&a.0))
                .then_with(|| a.3.cmp(&b.3))
        });
        for (_, _, _, _, s) in stale_rated {
            if selected.len() >= QUICK_CAP {
                break;
            }
            if seen.insert(s.id.clone()) {
                selected.push(s);
            }
        }
    }

    // Final fallback: fill any remaining slots from leftover favorites, untested, or rated.
    for s in fav_vec
        .into_iter()
        .chain(other_items)
        .chain(rated_items.into_iter().map(|(_, _, _, _, s)| s))
    {
        if selected.len() >= QUICK_CAP {
            break;
        }
        if seen.insert(s.id.clone()) {
            selected.push(s);
        }
    }

    selected
}

fn split_canary_services(
    services: &[ServiceCatalogItem],
    favorite_services: &[String],
) -> (Vec<ServiceCatalogItem>, Vec<ServiceCatalogItem>) {
    let fav_set: HashSet<&str> = favorite_services.iter().map(|s| s.as_str()).collect();
    let mut canary = Vec::new();
    let mut rest = Vec::new();

    for svc in services {
        if fav_set.contains(svc.id.as_str()) {
            canary.push(svc.clone());
        } else {
            rest.push(svc.clone());
        }
    }

    if canary.is_empty() {
        let split_at = services.len().min(2);
        return (services[..split_at].to_vec(), services[split_at..].to_vec());
    }

    (canary, rest)
}

fn summarize_service_statuses(
    services: &[ServiceCatalogItem],
    results: &HashMap<String, Vec<ProbeResult>>,
) -> Vec<ScanServiceStatus> {
    services
        .iter()
        .filter_map(|svc| {
            let checks = results.get(&svc.id)?;
            if checks.is_empty() {
                return None;
            }
            let health = service_health(checks);
            let ms = service_latency_ms(checks);
            Some(ScanServiceStatus {
                id: svc.id.clone(),
                ok: health == ServiceHealth::Healthy,
                degraded: health == ServiceHealth::Degraded,
                ms,
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn run_failover_with_prober<P: FailoverProber, A: StrategyApplier, F>(
    prober: &P,
    applier: &A,
    strategies: &[StrategyItem],
    services: &[ServiceCatalogItem],
    favorites: &[String],
    favorite_services: &[String],
    existing_ratings: &HashMap<String, StrategyRating>,
    quick: bool,
    cancel: CancellationToken,
    on_progress: F,
) -> ZhubResult<FailoverOutcome>
where
    F: Fn(ScanProgress) + Send + Sync,
{
    let started_at = unix_now();
    let candidates = order_candidates(strategies, favorites, existing_ratings, quick);
    let total = candidates.len() as u32;

    let mut entries: Vec<ScanCandidateLog> = Vec::with_capacity(candidates.len());
    let mut best_strategy: Option<String> = None;
    let mut best_strategy_name: Option<String> = None;
    let mut best_rating: Option<StrategyRating> = None;

    let make_progress = |running: bool,
                         done: u32,
                         current: String,
                         current_id: String,
                         phase: &str,
                         finished_at: Option<u64>,
                         best_id: &Option<String>,
                         best_name: &Option<String>,
                         best_r: &Option<StrategyRating>,
                         log: &[ScanCandidateLog]|
     -> ScanProgress {
        ScanProgress {
            running,
            done,
            total,
            current,
            current_id,
            started_at: Some(started_at),
            finished_at,
            phase: phase.to_string(),
            quick,
            best_strategy_id: best_id.clone(),
            best_strategy_name: best_name.clone(),
            best_ok: best_r.as_ref().map(|r| r.ok).unwrap_or(0),
            best_total: best_r.as_ref().map(|r| r.total).unwrap_or(0),
            best_avg_ms: best_r.as_ref().map(|r| r.avg_ms).unwrap_or(0),
            entries: log.to_vec(),
        }
    };

    on_progress(make_progress(
        true,
        0,
        String::new(),
        String::new(),
        "control",
        None,
        &best_strategy,
        &best_strategy_name,
        &best_rating,
        &entries,
    ));

    if cancel.is_cancelled() {
        on_progress(make_progress(
            false,
            0,
            String::new(),
            String::new(),
            "cancelled",
            Some(unix_now()),
            &best_strategy,
            &best_strategy_name,
            &best_rating,
            &entries,
        ));
        return Err(ZhubError::Cancelled);
    }

    // Step 1: Verify control connectivity before touching strategies
    let control = prober.check_control().await;
    if !control.ok {
        on_progress(make_progress(
            false,
            0,
            String::new(),
            String::new(),
            "aborted_control_down",
            Some(unix_now()),
            &best_strategy,
            &best_strategy_name,
            &best_rating,
            &entries,
        ));
        return Ok(FailoverOutcome {
            aborted_control_down: true,
            ..Default::default()
        });
    }

    if candidates.is_empty() || services.is_empty() {
        on_progress(make_progress(
            false,
            0,
            String::new(),
            String::new(),
            "done",
            Some(unix_now()),
            &best_strategy,
            &best_strategy_name,
            &best_rating,
            &entries,
        ));
        return Ok(FailoverOutcome::default());
    }

    // Pre-warm DNS cache once for all monitored service check hosts
    prober.prewarm_dns(services).await;
    if cancel.is_cancelled() {
        on_progress(make_progress(
            false,
            0,
            String::new(),
            String::new(),
            "cancelled",
            Some(unix_now()),
            &best_strategy,
            &best_strategy_name,
            &best_rating,
            &entries,
        ));
        return Err(ZhubError::Cancelled);
    }

    let (canary_services, rest_services) = split_canary_services(services, favorite_services);

    let mut ratings: HashMap<String, StrategyRating> = HashMap::new();
    let mut best_results: HashMap<String, Vec<ProbeResult>> = HashMap::new();
    let mut last_applied: Option<String> = None;
    let mut tested_count: usize = 0;

    // Step 3: Fail-fast two-stage probing with rich per-strategy telemetry
    for (idx, strategy) in candidates.iter().enumerate() {
        if cancel.is_cancelled() {
            on_progress(make_progress(
                false,
                idx as u32,
                String::new(),
                String::new(),
                "cancelled",
                Some(unix_now()),
                &best_strategy,
                &best_strategy_name,
                &best_rating,
                &entries,
            ));
            return Err(ZhubError::Cancelled);
        }

        let entry_idx = entries.len();
        entries.push(ScanCandidateLog {
            strategy_id: strategy.id.clone(),
            strategy_name: strategy.name.clone(),
            status: "testing".to_string(),
            ok: 0,
            total: services.len() as u32,
            avg_ms: 0,
            score: 0,
            detail: String::new(),
            services: Vec::new(),
        });

        on_progress(make_progress(
            true,
            idx as u32,
            strategy.name.clone(),
            strategy.id.clone(),
            "applying",
            None,
            &best_strategy,
            &best_strategy_name,
            &best_rating,
            &entries,
        ));

        if let Err(err) = applier.apply_strategy(&strategy.id).await {
            // Starting the candidate may already have stopped the preceding process.
            last_applied = None;
            let err_msg: String = err.to_string().chars().take(120).collect();
            ratings.insert(
                strategy.id.clone(),
                StrategyRating {
                    ok: 0,
                    total: services.len() as u32,
                    score: 0,
                    avg_ms: 0,
                    tested_at: unix_now(),
                },
            );
            entries[entry_idx].status = "error".to_string();
            entries[entry_idx].detail = err_msg;
            tested_count += 1;
            on_progress(make_progress(
                true,
                (idx + 1) as u32,
                strategy.name.clone(),
                strategy.id.clone(),
                "tested",
                None,
                &best_strategy,
                &best_strategy_name,
                &best_rating,
                &entries,
            ));
            continue;
        }
        last_applied = Some(strategy.id.clone());

        // Brief settle delay after applying strategy (skipped in unit tests;
        // first candidate allows 350ms for WinDivert cold load, subsequent 200ms)
        if !cfg!(test) {
            let settle_ms = if idx == 0 {
                FIRST_CANDIDATE_SETTLE_MS
            } else {
                CANDIDATE_SETTLE_MS
            };
            tokio::select! {
                _ = cancel.cancelled() => {
                    entries.pop();
                    on_progress(make_progress(
                        false,
                        idx as u32,
                        String::new(),
                        String::new(),
                        "cancelled",
                        Some(unix_now()),
                        &best_strategy,
                        &best_strategy_name,
                        &best_rating,
                        &entries,
                    ));
                    return Err(ZhubError::Cancelled);
                }
                _ = tokio::time::sleep(Duration::from_millis(settle_ms)) => {}
            }
        }

        // Only run 2-stage canary pruning when we already have a strong candidate (or best_ok >= rest)
        // so early candidates and <=6-service batches without pruning probe in ONE parallel batch.
        let can_prune = best_rating.as_ref().is_some_and(|r| {
            r.total > 0 && (r.ok * 2 > r.total || r.ok as usize >= rest_services.len())
        });
        let use_canary = can_prune && !rest_services.is_empty();

        let combined_results = if use_canary {
            // Stage A: Canary probe (prune dead candidates before probing remaining services)
            on_progress(make_progress(
                true,
                idx as u32,
                strategy.name.clone(),
                strategy.id.clone(),
                "canary",
                None,
                &best_strategy,
                &best_strategy_name,
                &best_rating,
                &entries,
            ));

            let mut results = prober.probe_services(&canary_services).await;
            if cancel.is_cancelled() {
                entries.pop();
                on_progress(make_progress(
                    false,
                    idx as u32,
                    String::new(),
                    String::new(),
                    "cancelled",
                    Some(unix_now()),
                    &best_strategy,
                    &best_strategy_name,
                    &best_rating,
                    &entries,
                ));
                return Err(ZhubError::Cancelled);
            }

            let canary_reachable = results
                .values()
                .filter(|checks| {
                    matches!(
                        service_health(checks),
                        ServiceHealth::Healthy | ServiceHealth::Degraded
                    )
                })
                .count();

            if canary_reachable == 0 {
                // Early prune: canary completely failed while we already have a strong/dominating candidate
                for svc in &rest_services {
                    results.entry(svc.id.clone()).or_default();
                }
                let rating = score_results(&results, favorite_services);
                let svc_summary = summarize_service_statuses(services, &results);
                ratings.insert(strategy.id.clone(), rating.clone());
                entries[entry_idx].status = "pruned".to_string();
                entries[entry_idx].ok = rating.ok;
                entries[entry_idx].total = rating.total;
                entries[entry_idx].avg_ms = rating.avg_ms;
                entries[entry_idx].score = rating.score;
                entries[entry_idx].detail = "pruned".to_string();
                entries[entry_idx].services = svc_summary;
                tested_count += 1;
                on_progress(make_progress(
                    true,
                    (idx + 1) as u32,
                    strategy.name.clone(),
                    strategy.id.clone(),
                    "pruned",
                    None,
                    &best_strategy,
                    &best_strategy_name,
                    &best_rating,
                    &entries,
                ));
                continue;
            }

            // Stage B: Full probe of remaining services
            entries[entry_idx].services = summarize_service_statuses(services, &results);
            on_progress(make_progress(
                true,
                idx as u32,
                strategy.name.clone(),
                strategy.id.clone(),
                "probing",
                None,
                &best_strategy,
                &best_strategy_name,
                &best_rating,
                &entries,
            ));
            let rest_results = prober.probe_services(&rest_services).await;
            results.extend(rest_results);
            results
        } else {
            // Single parallel batch when pruning is not yet active (halves worst-case latency)
            on_progress(make_progress(
                true,
                idx as u32,
                strategy.name.clone(),
                strategy.id.clone(),
                "probing",
                None,
                &best_strategy,
                &best_strategy_name,
                &best_rating,
                &entries,
            ));
            prober.probe_services(services).await
        };

        if cancel.is_cancelled() {
            entries.pop();
            on_progress(make_progress(
                false,
                idx as u32,
                String::new(),
                String::new(),
                "cancelled",
                Some(unix_now()),
                &best_strategy,
                &best_strategy_name,
                &best_rating,
                &entries,
            ));
            return Err(ZhubError::Cancelled);
        }

        let rating = score_results(&combined_results, favorite_services);
        let svc_summary = summarize_service_statuses(services, &combined_results);
        ratings.insert(strategy.id.clone(), rating.clone());
        tested_count += 1;

        let is_better = match &best_rating {
            None => rating.score > 0,
            Some(prev) => rating.score > prev.score,
        };
        if is_better {
            // Demote any prior "best" entry back to "passed"
            for prev_entry in entries.iter_mut() {
                if prev_entry.status == "best" {
                    prev_entry.status = "passed".to_string();
                }
            }
            best_strategy = Some(strategy.id.clone());
            best_strategy_name = Some(strategy.name.clone());
            best_rating = Some(rating.clone());
            best_results = combined_results.clone();
        }

        entries[entry_idx].status = if is_better {
            "best".to_string()
        } else {
            "passed".to_string()
        };
        entries[entry_idx].ok = rating.ok;
        entries[entry_idx].total = rating.total;
        entries[entry_idx].avg_ms = rating.avg_ms;
        entries[entry_idx].score = rating.score;
        entries[entry_idx].services = svc_summary;

        // Early victory ONLY in quick mode once we hit 100% healthy, low avg, AND no sluggish probe
        let max_probe_ms = combined_results
            .values()
            .flatten()
            .map(|p| p.ms)
            .max()
            .unwrap_or(u32::MAX);
        let early_victory = quick
            && rating.total > 0
            && rating.ok == rating.total
            && rating.avg_ms < EARLY_VICTORY_AVG_MS
            && max_probe_ms < EARLY_VICTORY_MAX_PROBE_MS;
        if early_victory {
            entries[entry_idx].detail = "early_victory".to_string();
        }

        on_progress(make_progress(
            true,
            (idx + 1) as u32,
            strategy.name.clone(),
            strategy.id.clone(),
            "tested",
            None,
            &best_strategy,
            &best_strategy_name,
            &best_rating,
            &entries,
        ));

        if early_victory {
            break;
        }
    }

    // Step 4: Apply the winning strategy if it wasn't the last one applied,
    // wait settle delay after re-apply, then run ONE full uncached verification probe
    // (including full YouTube CDN + Discord UDP STUN)
    if let Some(ref winner) = best_strategy {
        if last_applied.as_deref() != Some(winner.as_str())
            && applier.apply_strategy(winner).await.is_ok() {
                last_applied = Some(winner.clone());
                if !cfg!(test) {
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            on_progress(make_progress(
                                false,
                                tested_count as u32,
                                String::new(),
                                String::new(),
                                "cancelled",
                                Some(unix_now()),
                                &best_strategy,
                                &best_strategy_name,
                                &best_rating,
                                &entries,
                            ));
                            return Err(ZhubError::Cancelled);
                        }
                        _ = tokio::time::sleep(Duration::from_millis(CANDIDATE_SETTLE_MS)) => {}
                    }
                }
            }
        if cancel.is_cancelled() {
            on_progress(make_progress(
                false,
                tested_count as u32,
                String::new(),
                String::new(),
                "cancelled",
                Some(unix_now()),
                &best_strategy,
                &best_strategy_name,
                &best_rating,
                &entries,
            ));
            return Err(ZhubError::Cancelled);
        }
        if last_applied.as_deref() == Some(winner.as_str()) {
            on_progress(make_progress(
                true,
                tested_count as u32,
                best_strategy_name.clone().unwrap_or_default(),
                winner.clone(),
                "probing",
                None,
                &best_strategy,
                &best_strategy_name,
                &best_rating,
                &entries,
            ));
            let full_results = tokio::select! {
                _ = cancel.cancelled() => {
                    on_progress(make_progress(
                        false,
                        tested_count as u32,
                        String::new(),
                        String::new(),
                        "cancelled",
                        Some(unix_now()),
                        &best_strategy,
                        &best_strategy_name,
                        &best_rating,
                        &entries,
                    ));
                    return Err(ZhubError::Cancelled);
                }
                res = prober.probe_services_full(services) => res,
            };
            if cancel.is_cancelled() {
                on_progress(make_progress(
                    false,
                    tested_count as u32,
                    String::new(),
                    String::new(),
                    "cancelled",
                    Some(unix_now()),
                    &best_strategy,
                    &best_strategy_name,
                    &best_rating,
                    &entries,
                ));
                return Err(ZhubError::Cancelled);
            }
            if !full_results.is_empty() {
                let full_rating = score_results(&full_results, favorite_services);
                let full_summary = summarize_service_statuses(services, &full_results);
                ratings.insert(winner.clone(), full_rating.clone());
                best_rating = Some(full_rating.clone());
                best_results = full_results;
                if let Some(entry) = entries.iter_mut().find(|e| e.strategy_id == *winner) {
                    entry.ok = full_rating.ok;
                    entry.total = full_rating.total;
                    entry.avg_ms = full_rating.avg_ms;
                    entry.score = full_rating.score;
                    entry.services = full_summary;
                }
            }
        }
    }

    if cancel.is_cancelled() {
        on_progress(make_progress(
            false,
            tested_count as u32,
            String::new(),
            String::new(),
            "cancelled",
            Some(unix_now()),
            &best_strategy,
            &best_strategy_name,
            &best_rating,
            &entries,
        ));
        return Err(ZhubError::Cancelled);
    }

    if best_rating.as_ref().is_some_and(|r| r.ok == 0 && r.score == 0) {
        best_strategy = None;
        best_strategy_name = None;
        best_rating = None;
    }
    on_progress(make_progress(
        false,
        tested_count as u32,
        best_strategy_name.clone().unwrap_or_default(),
        best_strategy.clone().unwrap_or_default(),
        "done",
        Some(unix_now()),
        &best_strategy,
        &best_strategy_name,
        &best_rating,
        &entries,
    ));

    Ok(FailoverOutcome {
        chosen_strategy: best_strategy,
        last_applied_strategy: last_applied,
        ratings,
        results: best_results,
        tested_count,
        aborted_control_down: false,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_failover<A: StrategyApplier, F>(
    applier: &A,
    strategies: &[StrategyItem],
    services: &[ServiceCatalogItem],
    favorites: &[String],
    favorite_services: &[String],
    existing_ratings: &HashMap<String, StrategyRating>,
    quick: bool,
    cancel: CancellationToken,
    on_progress: F,
) -> ZhubResult<FailoverOutcome>
where
    F: Fn(ScanProgress) + Send + Sync,
{
    let prober = LiveProber::new(applier.scan_proxy());
    run_failover_with_prober(
        &prober,
        applier,
        strategies,
        services,
        favorites,
        favorite_services,
        existing_ratings,
        quick,
        cancel,
        on_progress,
    )
    .await
}


fn auto_fix_health_rank(checks: Option<&Vec<ProbeResult>>) -> i32 {
    match checks {
        None => 0,
        Some(checks) => match service_health(checks) {
            ServiceHealth::Failed | ServiceHealth::Pending => 0,
            ServiceHealth::Degraded => 1,
            ServiceHealth::Healthy => 2,
        },
    }
}

async fn restore_previous_strategy<A: StrategyApplier>(
    applier: &A,
    previous_strategy: &str,
    last_applied_strategy: Option<&str>,
) -> ZhubResult<Option<String>> {
    if previous_strategy.is_empty() {
        return Ok(None);
    }
    if last_applied_strategy != Some(previous_strategy) {
        applier.apply_strategy(previous_strategy).await?;
    }
    Ok(Some(previous_strategy.to_string()))
}

#[allow(clippy::too_many_arguments)]
async fn run_auto_fix_trial_with_prober<P, A, F>(
    prober: &P,
    applier: &A,
    previous_strategy: &str,
    baseline_results: &HashMap<String, Vec<ProbeResult>>,
    strategies: &[StrategyItem],
    services: &[ServiceCatalogItem],
    target_ids: &[String],
    monitored_ids: &[String],
    favorites: &[String],
    favorite_services: &[String],
    existing_ratings: &HashMap<String, StrategyRating>,
    quick: bool,
    cancel: CancellationToken,
    on_progress: F,
) -> ZhubResult<AutoFixTrialOutcome>
where
    P: FailoverProber,
    A: StrategyApplier,
    F: Fn(ScanProgress) + Send + Sync,
{
    let outcome = match run_failover_with_prober(
        prober,
        applier,
        strategies,
        services,
        favorites,
        favorite_services,
        existing_ratings,
        quick,
        cancel,
        on_progress,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            if !previous_strategy.is_empty() {
                let _ = applier.apply_strategy(previous_strategy).await;
            }
            return Err(err);
        }
    };

    if outcome.aborted_control_down {
        return Ok(AutoFixTrialOutcome {
            unresolved_targets: target_ids.to_vec(),
            ratings: outcome.ratings,
            results: outcome.results,
            tested_count: outcome.tested_count,
            aborted_control_down: true,
            ..Default::default()
        });
    }

    let Some(winner) = outcome.chosen_strategy.clone() else {
        let restored = restore_previous_strategy(
            applier,
            previous_strategy,
            outcome.last_applied_strategy.as_deref(),
        )
        .await?;
        return Ok(AutoFixTrialOutcome {
            restored_strategy: restored,
            unresolved_targets: target_ids.to_vec(),
            ratings: outcome.ratings,
            results: outcome.results,
            tested_count: outcome.tested_count,
            ..Default::default()
        });
    };

    let fixed_targets: Vec<String> = target_ids
        .iter()
        .filter(|id| auto_fix_health_rank(outcome.results.get(*id)) > 0)
        .cloned()
        .collect();
    let regressed = monitored_ids.iter().any(|id| {
        auto_fix_health_rank(outcome.results.get(id))
            < auto_fix_health_rank(baseline_results.get(id))
    });

    if fixed_targets.is_empty() || regressed {
        let restored = restore_previous_strategy(
            applier,
            previous_strategy,
            outcome.last_applied_strategy.as_deref(),
        )
        .await?;
        return Ok(AutoFixTrialOutcome {
            restored_strategy: restored,
            unresolved_targets: target_ids.to_vec(),
            regressed,
            ratings: outcome.ratings,
            results: outcome.results,
            tested_count: outcome.tested_count,
            ..Default::default()
        });
    }

    if outcome.last_applied_strategy.as_deref() != Some(winner.as_str()) {
        if let Err(err) = applier.apply_strategy(&winner).await {
            let _ = restore_previous_strategy(applier, previous_strategy, None).await;
            return Err(err);
        }
    }

    let unresolved_targets: Vec<String> = target_ids
        .iter()
        .filter(|id| !fixed_targets.contains(id))
        .cloned()
        .collect();
    Ok(AutoFixTrialOutcome {
        kept_strategy: Some(winner),
        fixed_targets,
        unresolved_targets,
        ratings: outcome.ratings,
        results: outcome.results,
        tested_count: outcome.tested_count,
        ..Default::default()
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_auto_fix_trial<A, F>(
    applier: &A,
    previous_strategy: &str,
    baseline_results: &HashMap<String, Vec<ProbeResult>>,
    strategies: &[StrategyItem],
    services: &[ServiceCatalogItem],
    target_ids: &[String],
    monitored_ids: &[String],
    favorites: &[String],
    favorite_services: &[String],
    existing_ratings: &HashMap<String, StrategyRating>,
    quick: bool,
    cancel: CancellationToken,
    on_progress: F,
) -> ZhubResult<AutoFixTrialOutcome>
where
    A: StrategyApplier,
    F: Fn(ScanProgress) + Send + Sync,
{
    let prober = LiveProber::new(applier.scan_proxy());
    run_auto_fix_trial_with_prober(
        &prober,
        applier,
        previous_strategy,
        baseline_results,
        strategies,
        services,
        target_ids,
        monitored_ids,
        favorites,
        favorite_services,
        existing_ratings,
        quick,
        cancel,
        on_progress,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn make_probe(service_id: &str, ok: bool, ms: u32) -> ProbeResult {
        ProbeResult {
            service_id: service_id.to_string(),
            url: format!("https://{}.example/", service_id),
            ok,
            status: if ok { Some(200) } else { None },
            ms,
            failure_stage: if ok { String::new() } else { "tls".to_string() },
            ..Default::default()
        }
    }

    fn make_service(id: &str) -> ServiceCatalogItem {
        ServiceCatalogItem {
            id: id.to_string(),
            name: id.to_string(),
            checks: vec![format!("https://{}.example/", id)],
            ..Default::default()
        }
    }

    fn make_strategy(id: &str) -> StrategyItem {
        StrategyItem {
            id: id.to_string(),
            name: format!("Strategy {}", id),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn combined_screen_and_final_verification_use_authenticated_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://scan:test@{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") && req.len() < 8192 {
                    req.push(stream.read_u8().await.unwrap());
                }
                let req = String::from_utf8(req).unwrap().to_ascii_lowercase();
                assert!(req.starts_with("get http://probe.invalid/"));
                assert!(req.contains("proxy-authorization: basic "));
                stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
            }
        });
        let prober = LiveProber::new(Some(proxy));
        let mut service = make_service("local");
        service.checks = vec!["http://probe.invalid/".into()];
        let services = [service];
        for result in [prober.probe_services(&services).await, prober.probe_services_full(&services).await] {
            assert!(result["local"][0].ok);
        }
        server.await.unwrap();
    }

    struct MockApplier {
        applied: Mutex<Vec<String>>,
        current: Mutex<String>,
    }

    impl MockApplier {
        fn new() -> Self {
            Self {
                applied: Mutex::new(Vec::new()),
                current: Mutex::new(String::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl StrategyApplier for MockApplier {
        async fn apply_strategy(&self, strategy_id: &str) -> ZhubResult<()> {
            self.applied.lock().unwrap().push(strategy_id.to_string());
            *self.current.lock().unwrap() = strategy_id.to_string();
            Ok(())
        }

        async fn stop_zapret(&self) -> ZhubResult<()> {
            Ok(())
        }
    }

    struct MockProber<'a> {
        control_ok: bool,
        applier: &'a MockApplier,
        /// strategy_id -> (service_id -> (ok, ms))
        matrix: HashMap<String, HashMap<String, (bool, u32)>>,
        cancel_after_n_probes: Option<(usize, CancellationToken)>,
        probe_calls: Mutex<usize>,
        full_probe_calls: Mutex<usize>,
        prewarm_calls: Mutex<usize>,
    }

    impl<'a> MockProber<'a> {
        fn new(
            control_ok: bool,
            applier: &'a MockApplier,
            matrix: HashMap<String, HashMap<String, (bool, u32)>>,
            cancel_after_n_probes: Option<(usize, CancellationToken)>,
        ) -> Self {
            Self {
                control_ok,
                applier,
                matrix,
                cancel_after_n_probes,
                probe_calls: Mutex::new(0),
                full_probe_calls: Mutex::new(0),
                prewarm_calls: Mutex::new(0),
            }
        }

        fn build_results(
            &self,
            items: &[ServiceCatalogItem],
            full: bool,
        ) -> HashMap<String, Vec<ProbeResult>> {
            let strat = self.applier.current.lock().unwrap().clone();
            let strat_map = self.matrix.get(&strat);
            let mut out = HashMap::new();
            for item in items {
                let (ok, ms) = strat_map
                    .and_then(|m| m.get(&item.id))
                    .copied()
                    .unwrap_or((false, 500));
                let mut probe = make_probe(&item.id, ok, ms);
                if full && ok {
                    if item.supports_cdn {
                        probe.throughput_kbps = Some(850);
                    }
                    if item.supports_udp {
                        probe.udp_ok = Some(true);
                    }
                }
                out.insert(item.id.clone(), vec![probe]);
            }
            out
        }
    }

    #[async_trait::async_trait]
    impl<'a> FailoverProber for MockProber<'a> {
        async fn check_control(&self) -> ProbeResult {
            ProbeResult {
                service_id: "control".to_string(),
                ok: self.control_ok,
                ms: 25,
                ..Default::default()
            }
        }

        async fn prewarm_dns(&self, _items: &[ServiceCatalogItem]) {
            *self.prewarm_calls.lock().unwrap() += 1;
        }

        async fn probe_services(
            &self,
            items: &[ServiceCatalogItem],
        ) -> HashMap<String, Vec<ProbeResult>> {
            let mut calls = self.probe_calls.lock().unwrap();
            *calls += 1;
            if let Some((limit, ref token)) = self.cancel_after_n_probes {
                if *calls >= limit {
                    token.cancel();
                }
            }
            drop(calls);
            self.build_results(items, false)
        }

        async fn probe_services_full(
            &self,
            items: &[ServiceCatalogItem],
        ) -> HashMap<String, Vec<ProbeResult>> {
            *self.full_probe_calls.lock().unwrap() += 1;
            self.build_results(items, true)
        }
    }

    #[test]
    fn score_results_favorite_weighting_and_tie_breaking() {
        let favs = vec!["youtube".to_string()];

        // 2/3 passing (normal + normal) vs 2/3 passing (favorite + normal)
        let mut r_no_fav = HashMap::new();
        r_no_fav.insert("youtube".into(), vec![make_probe("youtube", false, 500)]);
        r_no_fav.insert("discord".into(), vec![make_probe("discord", true, 100)]);
        r_no_fav.insert("steam".into(), vec![make_probe("steam", true, 100)]);

        let mut r_with_fav = HashMap::new();
        r_with_fav.insert("youtube".into(), vec![make_probe("youtube", true, 200)]);
        r_with_fav.insert("discord".into(), vec![make_probe("discord", true, 200)]);
        r_with_fav.insert("steam".into(), vec![make_probe("steam", false, 500)]);

        let s_no_fav = score_results(&r_no_fav, &favs);
        let s_with_fav = score_results(&r_with_fav, &favs);
        assert_eq!(s_no_fav.ok, 2);
        assert_eq!(s_with_fav.ok, 2);
        assert!(
            s_with_fav.score > s_no_fav.score,
            "favorite hit should break ok/total tie: {} vs {}",
            s_with_fav.score,
            s_no_fav.score
        );

        // Higher ok/total ALWAYS beats lower ok/total even without favorite
        let mut r_only_fav = HashMap::new();
        r_only_fav.insert("youtube".into(), vec![make_probe("youtube", true, 50)]);
        r_only_fav.insert("discord".into(), vec![make_probe("discord", false, 500)]);
        r_only_fav.insert("steam".into(), vec![make_probe("steam", false, 500)]);
        let s_only_fav = score_results(&r_only_fav, &favs);
        assert!(
            s_no_fav.score > s_only_fav.score,
            "2/3 ok should always beat 1/3 ok: {} vs {}",
            s_no_fav.score,
            s_only_fav.score
        );

        // Lower avg_ms breaks equal ok/total and equal favorite hits
        let mut r_fast = HashMap::new();
        r_fast.insert("youtube".into(), vec![make_probe("youtube", true, 80)]);
        r_fast.insert("discord".into(), vec![make_probe("discord", true, 100)]);
        let mut r_slow = HashMap::new();
        r_slow.insert("youtube".into(), vec![make_probe("youtube", true, 400)]);
        r_slow.insert("discord".into(), vec![make_probe("discord", true, 500)]);
        assert!(score_results(&r_fast, &favs).score > score_results(&r_slow, &favs).score);
    }

    #[tokio::test]
    async fn auto_fix_trial_keeps_winner_when_target_fixed_without_regression() {
        let applier = MockApplier::new();
        let matrix = HashMap::from([
            ("s1".into(), HashMap::from([("target".into(), (false, 500)), ("youtube".into(), (true, 100))])),
            ("s2".into(), HashMap::from([("target".into(), (true, 100)), ("youtube".into(), (true, 100))])),
        ]);
        let prober = MockProber::new(true, &applier, matrix, None);
        let baseline = HashMap::from([
            ("target".into(), vec![make_probe("target", false, 500)]),
            ("youtube".into(), vec![make_probe("youtube", true, 100)]),
        ]);
        let outcome = run_auto_fix_trial_with_prober(
            &prober,
            &applier,
            "s1",
            &baseline,
            &[make_strategy("s1"), make_strategy("s2")],
            &[make_service("target"), make_service("youtube")],
            &["target".to_string()],
            &["youtube".to_string()],
            &[],
            &[],
            &HashMap::new(),
            false,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(outcome.kept_strategy.as_deref(), Some("s2"));
        assert_eq!(outcome.fixed_targets, vec!["target".to_string()]);
        assert!(outcome.unresolved_targets.is_empty());
        assert!(!outcome.regressed);
        assert_eq!(applier.applied.lock().unwrap().last().map(String::as_str), Some("s2"));
    }

    #[tokio::test]
    async fn auto_fix_trial_restores_previous_strategy_on_monitored_regression() {
        let applier = MockApplier::new();
        let matrix = HashMap::from([
            ("s1".into(), HashMap::from([
                ("target".into(), (false, 500)),
                ("youtube".into(), (true, 500)),
                ("discord".into(), (true, 500)),
                ("steam".into(), (true, 500)),
            ])),
            ("s2".into(), HashMap::from([
                ("target".into(), (true, 50)),
                ("youtube".into(), (false, 500)),
                ("discord".into(), (true, 50)),
                ("steam".into(), (true, 50)),
            ])),
        ]);
        let prober = MockProber::new(true, &applier, matrix, None);
        let baseline = HashMap::from([
            ("target".into(), vec![make_probe("target", false, 500)]),
            ("youtube".into(), vec![make_probe("youtube", true, 500)]),
            ("discord".into(), vec![make_probe("discord", true, 500)]),
            ("steam".into(), vec![make_probe("steam", true, 500)]),
        ]);
        let outcome = run_auto_fix_trial_with_prober(
            &prober,
            &applier,
            "s1",
            &baseline,
            &[make_strategy("s1"), make_strategy("s2")],
            &[
                make_service("target"),
                make_service("youtube"),
                make_service("discord"),
                make_service("steam"),
            ],
            &["target".to_string()],
            &["youtube".to_string(), "discord".to_string(), "steam".to_string()],
            &[],
            &[],
            &HashMap::new(),
            false,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(outcome.kept_strategy, None);
        assert_eq!(outcome.restored_strategy.as_deref(), Some("s1"));
        assert!(outcome.regressed);
        assert_eq!(applier.applied.lock().unwrap().last().map(String::as_str), Some("s1"));
    }

    #[tokio::test]
    async fn auto_fix_trial_conflicting_domains_keep_best_total_health() {
        let applier = MockApplier::new();
        let matrix = HashMap::from([
            ("s1".into(), HashMap::from([
                ("a".into(), (false, 500)),
                ("b".into(), (false, 500)),
                ("youtube".into(), (true, 500)),
            ])),
            ("s2".into(), HashMap::from([
                ("a".into(), (true, 50)),
                ("b".into(), (false, 500)),
                ("youtube".into(), (true, 50)),
            ])),
            ("s3".into(), HashMap::from([
                ("a".into(), (false, 500)),
                ("b".into(), (true, 500)),
                ("youtube".into(), (true, 500)),
            ])),
        ]);
        let prober = MockProber::new(true, &applier, matrix, None);
        let baseline = HashMap::from([
            ("a".into(), vec![make_probe("a", false, 500)]),
            ("b".into(), vec![make_probe("b", false, 500)]),
            ("youtube".into(), vec![make_probe("youtube", true, 500)]),
        ]);
        let outcome = run_auto_fix_trial_with_prober(
            &prober,
            &applier,
            "s1",
            &baseline,
            &[make_strategy("s1"), make_strategy("s2"), make_strategy("s3")],
            &[make_service("a"), make_service("b"), make_service("youtube")],
            &["a".to_string(), "b".to_string()],
            &["youtube".to_string()],
            &[],
            &[],
            &HashMap::new(),
            false,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(outcome.kept_strategy.as_deref(), Some("s2"));
        assert_eq!(outcome.fixed_targets, vec!["a".to_string()]);
        assert_eq!(outcome.unresolved_targets, vec!["b".to_string()]);
        assert!(!outcome.regressed);
    }

    #[tokio::test]
    async fn failover_aborts_when_control_down() {
        let applier = MockApplier::new();
        let prober = MockProber::new(false, &applier, HashMap::new(), None);
        let strategies = vec![make_strategy("s1"), make_strategy("s2")];
        let services = vec![make_service("youtube")];

        let outcome = run_failover_with_prober(
            &prober,
            &applier,
            &strategies,
            &services,
            &[],
            &[],
            &HashMap::new(),
            false,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();

        assert!(outcome.aborted_control_down);
        assert!(outcome.chosen_strategy.is_none());
        assert!(applier.applied.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn failover_orders_favorites_first_and_selects_winner() {
        let applier = MockApplier::new();
        let mut matrix: HashMap<String, HashMap<String, (bool, u32)>> = HashMap::new();

        // s1: 1/3 ok
        matrix.insert(
            "s1".into(),
            HashMap::from([
                ("youtube".into(), (true, 200)),
                ("discord".into(), (false, 500)),
                ("steam".into(), (false, 500)),
            ]),
        );
        // s2 (winner): 3/3 ok, 120ms
        matrix.insert(
            "s2".into(),
            HashMap::from([
                ("youtube".into(), (true, 100)),
                ("discord".into(), (true, 120)),
                ("steam".into(), (true, 140)),
            ]),
        );
        // s3 (favorite, partial): 2/3 ok
        matrix.insert(
            "s3".into(),
            HashMap::from([
                ("youtube".into(), (true, 150)),
                ("discord".into(), (true, 150)),
                ("steam".into(), (false, 500)),
            ]),
        );

        let prober = MockProber::new(true, &applier, matrix, None);

        let strategies = vec![make_strategy("s1"), make_strategy("s2"), make_strategy("s3")];
        let services = vec![
            make_service("youtube"),
            make_service("discord"),
            make_service("steam"),
        ];
        let favorites = vec!["s3".to_string()];
        let fav_services = vec!["youtube".to_string()];

        let outcome = run_failover_with_prober(
            &prober,
            &applier,
            &strategies,
            &services,
            &favorites,
            &fav_services,
            &HashMap::new(),
            false,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();

        assert!(!outcome.aborted_control_down);
        assert_eq!(outcome.chosen_strategy.as_deref(), Some("s2"));

        let applied = applier.applied.lock().unwrap().clone();
        // Favorite s3 must be tested first, and winner s2 must be applied at the end
        assert_eq!(applied.first().map(|s| s.as_str()), Some("s3"));
        assert_eq!(applied.last().map(|s| s.as_str()), Some("s2"));
    }

    #[tokio::test]
    async fn failover_respects_cancellation_token() {
        let applier = MockApplier::new();
        let cancel = CancellationToken::new();
        let prober = MockProber::new(true, &applier, HashMap::new(), Some((1, cancel.clone())));

        let strategies = vec![make_strategy("s1"), make_strategy("s2"), make_strategy("s3")];
        let services = vec![make_service("youtube"), make_service("discord")];

        let err = run_failover_with_prober(
            &prober,
            &applier,
            &strategies,
            &services,
            &[],
            &[],
            &HashMap::new(),
            false,
            cancel,
            |_| {},
        )
        .await
        .unwrap_err();

        assert!(matches!(err, ZhubError::Cancelled));
    }

    #[tokio::test]
    async fn failover_quick_mode_caps_and_early_victories() {
        let applier = MockApplier::new();
        let mut matrix: HashMap<String, HashMap<String, (bool, u32)>> = HashMap::new();
        // Make s1 a 100% fast winner (<600ms) -> quick mode should stop after testing only s1
        matrix.insert(
            "s1".into(),
            HashMap::from([
                ("youtube".into(), (true, 90)),
                ("discord".into(), (true, 110)),
            ]),
        );

        let prober = MockProber::new(true, &applier, matrix, None);

        let strategies: Vec<StrategyItem> = (1..=15)
            .map(|i| make_strategy(&format!("s{}", i)))
            .collect();
        let services = vec![make_service("youtube"), make_service("discord")];

        // Verify quick mode candidate cap is <= 10
        let ordered = order_candidates(&strategies, &[], &HashMap::new(), true);
        assert_eq!(ordered.len(), 10);

        let outcome = run_failover_with_prober(
            &prober,
            &applier,
            &strategies,
            &services,
            &[],
            &["youtube".to_string()],
            &HashMap::new(),
            true,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();

        assert_eq!(outcome.chosen_strategy.as_deref(), Some("s1"));
        assert_eq!(outcome.tested_count, 1);
    }

    #[test]
    fn quick_mode_includes_untested_strategies_even_when_many_are_already_rated() {
        let strategies: Vec<StrategyItem> = (1..=20)
            .map(|i| make_strategy(&format!("s{i}")))
            .collect();
        let mut ratings = HashMap::new();
        for i in 1..=15 {
            ratings.insert(
                format!("s{i}"),
                StrategyRating {
                    ok: 10,
                    total: 10,
                    score: 3_500_000_000 - i * 100,
                    avg_ms: 100 + i,
                    tested_at: 2_000 + i as u64,
                },
            );
        }
        let ordered = order_candidates(&strategies, &[], &ratings, true);
        assert_eq!(ordered.len(), 10);
        assert_eq!(ordered[0].id, "s1");
        let untested_count = ordered
            .iter()
            .filter(|s| !ratings.contains_key(&s.id))
            .count();
        assert!(
            untested_count >= 2,
            "expected untested strategies in quick scan, got {ordered:?}"
        );
    }

    #[test]
    fn quick_mode_rotates_stale_rated_strategies_into_slots() {
        let strategies: Vec<StrategyItem> = (1..=15)
            .map(|i| make_strategy(&format!("s{i}")))
            .collect();
        let mut ratings = HashMap::new();
        for i in 1..=15 {
            ratings.insert(
                format!("s{i}"),
                StrategyRating {
                    ok: 10,
                    total: 10,
                    score: 3_500_000_000 - i * 100,
                    avg_ms: 100 + i,
                    tested_at: if i >= 13 { 100 + i as u64 } else { 5_000 + i as u64 },
                },
            );
        }
        let ordered = order_candidates(&strategies, &[], &ratings, true);
        assert_eq!(ordered.len(), 10);
        assert_eq!(ordered[0].id, "s1");
        assert!(
            ordered.iter().any(|s| s.id == "s13") && ordered.iter().any(|s| s.id == "s14"),
            "expected oldest rated strategies to rotate into quick scan, got {ordered:?}"
        );
    }

    #[tokio::test]
    async fn failover_prunes_canary_failures_when_strong_candidate_exists() {
        let applier = MockApplier::new();
        let mut matrix: HashMap<String, HashMap<String, (bool, u32)>> = HashMap::new();

        // s1: strong candidate (2/3 ok -> >50%)
        matrix.insert(
            "s1".into(),
            HashMap::from([
                ("youtube".into(), (true, 120)),
                ("discord".into(), (true, 120)),
                ("steam".into(), (false, 500)),
            ]),
        );
        // s2: fails canary ("youtube"), would pass non-canary if probed
        matrix.insert(
            "s2".into(),
            HashMap::from([
                ("youtube".into(), (false, 500)),
                ("discord".into(), (true, 100)),
                ("steam".into(), (true, 100)),
            ]),
        );

        let prober = MockProber::new(true, &applier, matrix, None);

        let strategies = vec![make_strategy("s1"), make_strategy("s2")];
        let services = vec![
            make_service("youtube"),
            make_service("discord"),
            make_service("steam"),
        ];

        let outcome = run_failover_with_prober(
            &prober,
            &applier,
            &strategies,
            &services,
            &[],
            &["youtube".to_string()],
            &HashMap::new(),
            false,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();

        assert_eq!(outcome.chosen_strategy.as_deref(), Some("s1"));
        // s1 took 1 single-batch scan call (no strong candidate yet); s2 was pruned after 1 canary call -> 2 scan calls
        assert_eq!(*prober.probe_calls.lock().unwrap(), 2);
        assert_eq!(*prober.full_probe_calls.lock().unwrap(), 1);
        assert_eq!(outcome.ratings["s2"].ok, 0);
    }

    #[test]
    fn partial_service_failure_is_failed_and_never_counted_as_4_of_4() {
        let mut results = HashMap::new();
        // YouTube: www.youtube.com times out at 5000ms while i.ytimg.com succeeds in 90ms
        results.insert(
            "youtube".into(),
            vec![
                make_probe("youtube", false, 5_000),
                make_probe("youtube", true, 90),
            ],
        );
        results.insert("discord".into(), vec![make_probe("discord", true, 80)]);
        results.insert("steam".into(), vec![make_probe("steam", true, 120)]);
        results.insert("google".into(), vec![make_probe("google", true, 60)]);

        assert_eq!(service_health(&results["youtube"]), ServiceHealth::Failed);
        assert_eq!(service_latency_ms(&results["youtube"]), 5_000);

        let rating = score_results(&results, &["youtube".into()]);
        assert_eq!(rating.ok, 3, "partial YouTube failure must score 3/4, never 4/4");
        assert_eq!(rating.total, 4);

        let services = vec![
            make_service("youtube"),
            make_service("discord"),
            make_service("steam"),
            make_service("google"),
        ];
        let summary = summarize_service_statuses(&services, &results);
        let yt = summary.iter().find(|s| s.id == "youtube").unwrap();
        assert!(!yt.ok);
        assert!(!yt.degraded);
        assert_eq!(yt.ms, 5_000);
    }

    #[test]
    fn degraded_slow_service_not_counted_as_healthy_and_ranks_between_healthy_and_failed() {
        let favs = vec!["youtube".to_string()];

        let mut all_healthy = HashMap::new();
        all_healthy.insert("youtube".into(), vec![make_probe("youtube", true, 180)]);
        all_healthy.insert("discord".into(), vec![make_probe("discord", true, 80)]);
        all_healthy.insert("steam".into(), vec![make_probe("steam", true, 120)]);
        all_healthy.insert("google".into(), vec![make_probe("google", true, 70)]);

        let mut yt_degraded = HashMap::new();
        yt_degraded.insert("youtube".into(), vec![make_probe("youtube", true, 4_800)]);
        yt_degraded.insert("discord".into(), vec![make_probe("discord", true, 80)]);
        yt_degraded.insert("steam".into(), vec![make_probe("steam", true, 120)]);
        yt_degraded.insert("google".into(), vec![make_probe("google", true, 70)]);

        let mut yt_failed = HashMap::new();
        yt_failed.insert("youtube".into(), vec![make_probe("youtube", false, 5_000)]);
        yt_failed.insert("discord".into(), vec![make_probe("discord", true, 80)]);
        yt_failed.insert("steam".into(), vec![make_probe("steam", true, 120)]);
        yt_failed.insert("google".into(), vec![make_probe("google", true, 70)]);

        let mut all_degraded = HashMap::new();
        all_degraded.insert("youtube".into(), vec![make_probe("youtube", true, 3_500)]);
        all_degraded.insert("discord".into(), vec![make_probe("discord", true, 3_200)]);

        assert_eq!(service_health(&yt_degraded["youtube"]), ServiceHealth::Degraded);

        let r_4h = score_results(&all_healthy, &favs);
        let r_3h1d = score_results(&yt_degraded, &favs);
        let r_3h1f = score_results(&yt_failed, &favs);
        let r_all_d = score_results(&all_degraded, &favs);

        assert_eq!(r_4h.ok, 4);
        assert_eq!(r_3h1d.ok, 3, "4800ms YouTube must not count as 4/4 healthy");
        assert_eq!(r_3h1f.ok, 3);
        assert!(r_4h.score > r_3h1d.score, "4H must beat 3H+1D");
        assert!(r_3h1d.score > r_3h1f.score, "3H+1D must beat 3H+1F");
        assert!(r_3h1d.avg_ms > 1_000, "degraded 4800ms must drag avg_ms visibly");
        assert!(r_all_d.score > 0, "all-degraded fallback must have positive score");
    }

    #[tokio::test]
    async fn quick_mode_does_not_early_victory_when_one_service_is_sluggish() {
        let applier = MockApplier::new();
        let mut matrix: HashMap<String, HashMap<String, (bool, u32)>> = HashMap::new();
        // s1: 4/4 healthy and avg_ms = (1500+60+60+60)/4 = 420 < 600,
        // BUT YouTube is 1500ms (>= EARLY_VICTORY_MAX_PROBE_MS = 1200) -> must NOT stop early!
        matrix.insert(
            "s1".into(),
            HashMap::from([
                ("youtube".into(), (true, 1_500)),
                ("discord".into(), (true, 60)),
                ("steam".into(), (true, 60)),
                ("google".into(), (true, 60)),
            ]),
        );
        // s2: genuinely fast across all 4 services
        matrix.insert(
            "s2".into(),
            HashMap::from([
                ("youtube".into(), (true, 90)),
                ("discord".into(), (true, 80)),
                ("steam".into(), (true, 110)),
                ("google".into(), (true, 70)),
            ]),
        );

        let prober = MockProber::new(true, &applier, matrix, None);

        let strategies = vec![make_strategy("s1"), make_strategy("s2"), make_strategy("s3")];
        let services = vec![
            make_service("youtube"),
            make_service("discord"),
            make_service("steam"),
            make_service("google"),
        ];

        let outcome = run_failover_with_prober(
            &prober,
            &applier,
            &strategies,
            &services,
            &[],
            &["youtube".to_string()],
            &HashMap::new(),
            true,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();

        assert_eq!(outcome.chosen_strategy.as_deref(), Some("s2"));
        assert_eq!(outcome.tested_count, 2, "must skip early victory on s1 and stop on fast s2");
    }

    #[tokio::test]
    async fn failover_fast_scan_single_batch_and_full_winner_verification() {
        let applier = MockApplier::new();
        let mut matrix: HashMap<String, HashMap<String, (bool, u32)>> = HashMap::new();
        // s1: weak candidate (1/4 ok) -> must NOT trigger canary pruning on s2!
        matrix.insert(
            "s1".into(),
            HashMap::from([
                ("youtube".into(), (false, 500)),
                ("discord".into(), (false, 500)),
                ("steam".into(), (false, 500)),
                ("google".into(), (true, 90)),
            ]),
        );
        // s2: fails canary (youtube) but passes 3/4 -> must beat weak s1 (no premature pruning)
        matrix.insert(
            "s2".into(),
            HashMap::from([
                ("youtube".into(), (false, 500)),
                ("discord".into(), (true, 100)),
                ("steam".into(), (true, 120)),
                ("google".into(), (true, 70)),
            ]),
        );
        // s3: 4/4 winner -> probed after strong s2 (3/4 > 50%), passes canary + rest
        matrix.insert(
            "s3".into(),
            HashMap::from([
                ("youtube".into(), (true, 110)),
                ("discord".into(), (true, 100)),
                ("steam".into(), (true, 120)),
                ("google".into(), (true, 70)),
            ]),
        );

        let prober = MockProber::new(true, &applier, matrix, None);
        let strategies = vec![make_strategy("s1"), make_strategy("s2"), make_strategy("s3")];
        let mut yt = make_service("youtube");
        yt.supports_cdn = true;
        yt.supports_udp = true;
        let mut dc = make_service("discord");
        dc.supports_udp = true;
        let services = vec![yt, dc, make_service("steam"), make_service("google")];

        let outcome = run_failover_with_prober(
            &prober,
            &applier,
            &strategies,
            &services,
            &[],
            &["youtube".to_string()],
            &HashMap::new(),
            false,
            CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();

        assert_eq!(outcome.chosen_strategy.as_deref(), Some("s3"));
        assert_eq!(outcome.ratings["s2"].ok, 3, "weak s1 must not prematurely prune s2");
        assert_eq!(*prober.prewarm_calls.lock().unwrap(), 1, "DNS prewarm must run once");
        // s1 (1 batch) + s2 (1 batch, weak s1 doesn't prune) + s3 (canary + rest = 2) = 4 scan calls
        assert_eq!(*prober.probe_calls.lock().unwrap(), 4);
        // Step 4 runs full verification once for the winning strategy
        assert_eq!(
            *prober.full_probe_calls.lock().unwrap(),
            1,
            "winner must receive one full verification probe"
        );
        assert_eq!(
            outcome.results["youtube"][0].throughput_kbps,
            Some(850),
            "full winner verification must populate YouTube CDN throughput"
        );
        assert_eq!(
            outcome.results["discord"][0].udp_ok,
            Some(true),
            "full winner verification must populate Discord UDP STUN"
        );
    }
}

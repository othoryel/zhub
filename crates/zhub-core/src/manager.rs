use crate::catalog;
use crate::engine::{self, StrategyApplier};
use crate::error::{ZhubError, ZhubResult};
use crate::game_fixes;
use crate::platform::{self, AppPaths, VpnProcessGuard, WinwsProcessGuard};
use crate::probe;
use crate::tg_proxy::{self, TgProxyRuntime};
use crate::theme;
use crate::types::*;
use crate::updater;
use crate::vpn;
use crate::zapret_config;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify};
use tokio_util::sync::CancellationToken;

const MAX_HISTORY_ENTRIES: usize = 200;
const MAX_STABILITY_SAMPLES: usize = 288;
const MIN_CHECK_INTERVAL: u32 = 5;
const MAX_CHECK_INTERVAL: u32 = 1440;
const VPN_PING_TIMEOUT_SECS: u64 = 2;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn clamp_interval(minutes: u32) -> u32 {
    minutes.clamp(MIN_CHECK_INTERVAL, MAX_CHECK_INTERVAL)
}

const SITE_RECHECK_SECS: u64 = 60;
const AUTO_FIX_COOLDOWN_SECS: u64 = 30 * 60;
const AUTO_FIX_RECHECK_SECS: u64 = 6 * 60 * 60;
const MAX_WATCHLIST_ENTRIES: usize = 128;

fn site_next_check_at(now: u64, check_interval_minutes: u32, accelerated: bool) -> u64 {
    let delay = if accelerated {
        SITE_RECHECK_SECS
    } else {
        u64::from(check_interval_minutes.max(1)) * 60
    };
    now.saturating_add(delay)
}

fn normalize_domain_value(raw: &str) -> Option<String> {
    crate::combined::normalize_domain_suffix(raw)
}

fn normalize_route_value(raw: Option<&str>) -> Option<Option<String>> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Some(None),
        Some(route) => {
            let route = route.to_ascii_lowercase();
            matches!(route.as_str(), "zapret" | "vpn" | "direct").then_some(Some(route))
        }
    }
}

fn normalize_watch_entry(
    entry: WatchEntry,
    catalog_items: &[ServiceCatalogItem],
) -> ZhubResult<WatchEntry> {
    let catalog_id = entry
        .catalog_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let pinned_route = normalize_route_value(entry.pinned_route.as_deref()).ok_or_else(|| {
        ZhubError::validation("pinned_route", "expected zapret, vpn or direct")
    })?;
    let mut label = entry.label.trim().chars().take(120).collect::<String>();
    let mut id = entry.id.trim().to_string();
    if (id.len() > 128 && !(id.len() <= 266 && id.starts_with("catalog:user-"))) || id.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(ZhubError::validation("watchlist", "invalid watch entry id"));
    }

    let url = if let Some(catalog_id) = catalog_id.as_deref() {
        let item = catalog_items
            .iter()
            .find(|item| item.id == catalog_id)
            .ok_or_else(|| {
                ZhubError::validation("catalog_id", format!("unknown catalog service: {catalog_id}"))
            })?;
        id = format!("catalog:{catalog_id}");
        if label.is_empty() {
            label = item.name.clone();
        }
        item.checks.first().cloned().ok_or_else(|| {
            ZhubError::validation("catalog_id", "catalog service has no probe URL")
        })?
    } else {
        let raw_url = entry.url.trim();
        if raw_url.is_empty() {
            return Err(ZhubError::validation("url", "watch entry URL is required"));
        }
        let candidate = if raw_url.contains("://") {
            raw_url.to_string()
        } else {
            format!("https://{raw_url}")
        };
        let mut parsed = url::Url::parse(&candidate)
            .map_err(|_| ZhubError::validation("url", "invalid watch entry URL"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().filter(|host| !host.is_empty()).is_none()
        {
            return Err(ZhubError::validation(
                "url",
                "watch entry URL must be http or https with a host",
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ZhubError::validation(
                "url",
                "watch entry URL must not contain credentials",
            ));
        }
        parsed.set_fragment(None);
        if label.is_empty() {
            label = parsed.host_str().unwrap_or_default().to_string();
        }
        if id.is_empty() {
            let digest = Sha256::digest(parsed.as_str().as_bytes());
            let mut suffix = String::with_capacity(16);
            for byte in &digest[..8] {
                use std::fmt::Write as _;
                let _ = write!(&mut suffix, "{byte:02x}");
            }
            id = format!("watch:{suffix}");
        }
        parsed.to_string()
    };

    Ok(WatchEntry {
        id,
        label,
        url,
        catalog_id,
        pinned_route,
        excluded: entry.excluded,
    })
}

fn normalize_watchlist(
    entries: Vec<WatchEntry>,
    catalog_items: &[ServiceCatalogItem],
) -> ZhubResult<Vec<WatchEntry>> {
    if entries.len() > MAX_WATCHLIST_ENTRIES {
        return Err(ZhubError::validation(
            "watchlist",
            format!("watchlist is limited to {MAX_WATCHLIST_ENTRIES} entries"),
        ));
    }
    let mut seen_ids = HashSet::new();
    let mut seen_targets = HashSet::new();
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        let entry = normalize_watch_entry(entry, catalog_items)?;
        let target = entry
            .catalog_id
            .as_ref()
            .map(|id| format!("catalog:{id}"))
            .unwrap_or_else(|| entry.url.clone());
        if !seen_ids.insert(entry.id.clone()) || !seen_targets.insert(target) {
            return Err(ZhubError::validation(
                "watchlist",
                "duplicate watch entry",
            ));
        }
        normalized.push(entry);
    }
    Ok(normalized)
}

fn normalize_watchlist_lenient(
    entries: Vec<WatchEntry>,
    catalog_items: &[ServiceCatalogItem],
) -> Vec<WatchEntry> {
    let mut seen_ids = HashSet::new();
    let mut seen_targets = HashSet::new();
    let mut normalized = Vec::new();
    for entry in entries {
        if normalized.len() >= MAX_WATCHLIST_ENTRIES {
            break;
        }
        let Ok(entry) = normalize_watch_entry(entry, catalog_items) else {
            continue;
        };
        let target = entry
            .catalog_id
            .as_ref()
            .map(|id| format!("catalog:{id}"))
            .unwrap_or_else(|| entry.url.clone());
        if seen_ids.insert(entry.id.clone()) && seen_targets.insert(target) {
            normalized.push(entry);
        }
    }
    normalized
}

fn watch_entry_domain(entry: &WatchEntry, catalog_items: &[ServiceCatalogItem]) -> String {
    if let Some(catalog_id) = entry.catalog_id.as_deref() {
        if let Some(domain) = catalog_items
            .iter()
            .find(|item| item.id == catalog_id)
            .and_then(|item| item.domains.first())
            .and_then(|domain| normalize_domain_value(domain))
        {
            return domain;
        }
    }
    url::Url::parse(&entry.url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_string))
        .and_then(|host| normalize_domain_value(&host))
        .unwrap_or_default()
}

fn normalize_site_fix_decisions(decisions: Vec<SiteFixDecision>) -> Vec<SiteFixDecision> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();
    for mut decision in decisions {
        decision.watch_id = decision.watch_id.trim().to_string();
        if decision.watch_id.is_empty() || !seen.insert(decision.watch_id.clone()) {
            continue;
        }
        let Some(domain) = normalize_domain_value(&decision.domain) else {
            continue;
        };
        decision.domain = domain;
        decision.route = normalize_route_value(decision.route.as_deref()).flatten();
        decision.source = decision.source.trim().to_string();
        if decision.source.is_empty() {
            decision.source = "auto_fix".to_string();
        }
        decision.status = decision.status.trim().to_ascii_lowercase();
        if !matches!(
            decision.status.as_str(),
            "watching" | "healthy" | "degraded" | "broken" | "network_down" | "inconclusive"
                | "fixed" | "offered" | "cooldown" | "needs_profile"
        ) {
            decision.status = "watching".to_string();
        }
        decision.strategy_id = decision
            .strategy_id
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        decision.profile_id = decision
            .profile_id
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        decision.retry_count = decision.retry_count.min(10);
        decision.reason = decision.reason.trim().chars().take(500).collect();
        normalized.push(decision);
    }
    normalized.sort_by(|a, b| a.watch_id.cmp(&b.watch_id));
    normalized
}

fn normalize_domain_rules(rules: Vec<DomainRouteRule>) -> Vec<DomainRouteRule> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();
    for rule in rules {
        let Some(domain_suffix) = normalize_domain_value(&rule.domain_suffix) else {
            continue;
        };
        let Some(Some(route)) = normalize_route_value(Some(&rule.route)) else {
            continue;
        };
        if !seen.insert(domain_suffix.clone()) {
            continue;
        }
        let source = rule.source.trim().to_string();
        normalized.push(DomainRouteRule {
            domain_suffix,
            route,
            source: if source.is_empty() {
                "manual".to_string()
            } else {
                source
            },
        });
    }
    normalized.sort_by(|a, b| a.domain_suffix.cmp(&b.domain_suffix));
    normalized
}


fn auto_fix_profile_suitable(kind: &str) -> bool {
    !matches!(kind.to_ascii_lowercase().as_str(), "openvpn" | "amneziawg")
}

fn choose_auto_fix_profile_id(
    active_profile: Option<&str>,
    combined_profile: Option<&str>,
    last_selected_profile: Option<&str>,
    profiles: &[(String, String)],
) -> Option<String> {
    let suitable: Vec<&str> = profiles
        .iter()
        .filter(|(_, kind)| auto_fix_profile_suitable(kind))
        .map(|(id, _)| id.as_str())
        .collect();
    for candidate in [active_profile, combined_profile, last_selected_profile]
        .into_iter()
        .flatten()
    {
        if suitable.contains(&candidate) {
            return Some(candidate.to_string());
        }
    }
    if suitable.len() == 1 {
        return Some(suitable[0].to_string());
    }
    None
}

fn auto_fix_retry_delay(retry_count: u32) -> u64 {
    match retry_count {
        0 | 1 => 60,
        2 => 300,
        3 => 900,
        4 => 1_800,
        _ => 3_600,
    }
}

fn mark_auto_fix_vpn_disconnected(mut decision: SiteFixDecision, now: u64) -> SiteFixDecision {
    decision.retry_count = decision.retry_count.saturating_add(1).min(10);
    decision.status = "degraded".to_string();
    decision.reason =
        "VPN disconnected; domain rule kept and retry scheduled".to_string();
    decision.last_checked_at = Some(now);
    decision.next_recheck_at =
        Some(now.saturating_add(auto_fix_retry_delay(decision.retry_count)));
    decision.cooldown_until = None;
    decision
}

fn mark_auto_fix_vpn_disconnected_in_state(state: &mut AppState, now: u64) {
    for decision in &mut state.site_fix_decisions {
        if decision.route.as_deref() == Some("vpn")
            && decision.source == "auto_fix"
            && matches!(
                decision.status.as_str(),
                "fixed" | "degraded" | "broken" | "cooldown"
            )
        {
            let old = std::mem::take(decision);
            *decision = mark_auto_fix_vpn_disconnected(old, now);
        }
    }
}

#[derive(Debug, Clone)]
struct AutoFixTarget {
    watch_id: String,
    domain: String,
    item: ServiceCatalogItem,
    decision: SiteFixDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoFixDesiredRoute {
    Zapret,
    Vpn,
    Default,
}

#[derive(Debug, Clone, Default)]
struct AutoFixRoutePhase {
    verified: Vec<String>,
    pinned: Vec<String>,
    error: Option<String>,
}

fn auto_fix_outcome(decision: &SiteFixDecision, status: &str, reason: &str) -> SiteFixOutcome {
    SiteFixOutcome {
        watch_id: decision.watch_id.clone(),
        domain: decision.domain.clone(),
        status: status.to_string(),
        route: decision.route.clone(),
        strategy_id: decision.strategy_id.clone(),
        profile_id: decision.profile_id.clone(),
        reason: if reason.is_empty() {
            decision.reason.clone()
        } else {
            reason.to_string()
        },
    }
}

fn site_results_reachable(results: &[ProbeResult]) -> bool {
    !results.is_empty()
        && results
            .iter()
            .all(|result| result.ok || probe::probe_is_plain_http_error(result))
}

fn auto_fix_decision_for_entry(
    state: &AppState,
    entry: &WatchEntry,
    domain: &str,
) -> SiteFixDecision {
    let catalog_watch_id = entry
        .catalog_id
        .as_ref()
        .map(|id| format!("catalog:{id}"));
    state
        .site_fix_decisions
        .iter()
        .find(|decision| {
            decision.watch_id == entry.id
                || Some(&decision.watch_id) == catalog_watch_id.as_ref()
                || decision.domain == domain
        })
        .cloned()
        .unwrap_or_else(|| SiteFixDecision {
            watch_id: entry.id.clone(),
            domain: domain.to_string(),
            source: "auto_fix".to_string(),
            status: "watching".to_string(),
            ..Default::default()
        })
}

fn auto_fix_target_for_decision(
    state: &AppState,
    decision: SiteFixDecision,
    preferred_entry: Option<&WatchEntry>,
) -> Option<AutoFixTarget> {
    let preferred = preferred_entry.filter(|entry| {
        entry.id == decision.watch_id
            || entry.catalog_id.as_ref().is_some_and(|id| {
                decision.watch_id == format!("catalog:{id}")
            })
            || watch_entry_domain(entry, &state.catalog) == decision.domain
    });
    let entry = preferred.cloned().or_else(|| {
        state
            .watchlist
            .iter()
            .find(|entry| entry.id == decision.watch_id)
            .cloned()
    });
    if entry
        .as_ref()
        .is_some_and(|entry| entry.excluded || entry.pinned_route.is_some())
    {
        return None;
    }
    let catalog_id = entry
        .as_ref()
        .and_then(|entry| entry.catalog_id.clone())
        .or_else(|| {
            decision
                .watch_id
                .strip_prefix("catalog:")
                .map(str::to_string)
        });
    let item = if let Some(catalog_id) = catalog_id {
        state
            .catalog
            .iter()
            .find(|item| item.id == catalog_id)?
            .clone()
    } else {
        ServiceCatalogItem {
            id: decision.watch_id.clone(),
            name: entry
                .as_ref()
                .map(|entry| entry.label.clone())
                .unwrap_or_else(|| decision.domain.clone()),
            domains: vec![decision.domain.clone()],
            checks: vec![entry
                .as_ref()
                .map(|entry| entry.url.clone())
                .unwrap_or_else(|| format!("https://{}/", decision.domain))],
            source: "watchlist".to_string(),
            ..Default::default()
        }
    };
    Some(AutoFixTarget {
        watch_id: decision.watch_id.clone(),
        domain: decision.domain.clone(),
        item,
        decision,
    })
}

fn collect_auto_fix_targets(
    state: &AppState,
    entry: &WatchEntry,
    entry_decision: &SiteFixDecision,
) -> Vec<AutoFixTarget> {
    let now = now_unix_secs();
    let mut decisions = Vec::new();
    if entry_decision.status == "broken"
        || (entry_decision.status == "degraded"
            && entry_decision.consecutive_failures >= 2)
    {
        decisions.push(entry_decision.clone());
    }
    let mut others: Vec<SiteFixDecision> = state
        .site_fix_decisions
        .iter()
        .filter(|decision| {
            state.watchlist.iter().any(|e| e.id == decision.watch_id && !e.excluded && e.pinned_route.is_none())
                && decision.status == "broken"
                && !decision.manual_pin
                && decision.cooldown_until.is_none_or(|until| until <= now)
                && decision.watch_id != entry_decision.watch_id
        })
        .cloned()
        .collect();
    others.sort_by(|a, b| a.watch_id.cmp(&b.watch_id));
    decisions.extend(others);

    let mut seen_domains = HashSet::new();
    let mut targets = Vec::new();
    for decision in decisions {
        if !seen_domains.insert(decision.domain.clone()) {
            continue;
        }
        if let Some(target) = auto_fix_target_for_decision(state, decision, Some(entry)) {
            targets.push(target);
        }
    }
    targets
}

fn mark_auto_fix_fixed(
    decision: &mut SiteFixDecision,
    route: &str,
    strategy_id: Option<String>,
    profile_id: Option<String>,
    now: u64,
    reason: String,
) {
    decision.status = "fixed".to_string();
    decision.route = Some(route.to_string());
    decision.source = "auto_fix".to_string();
    decision.reason = reason;
    decision.consecutive_failures = 0;
    decision.decided_at = Some(now);
    decision.last_checked_at = Some(now);
    decision.next_recheck_at = Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
    decision.cooldown_until = None;
    if strategy_id.is_some() {
        decision.strategy_id = strategy_id;
    }
    if profile_id.is_some() {
        decision.profile_id = profile_id;
    }
    decision.retry_count = 0;
    decision.manual_pin = false;
}

fn mark_auto_fix_cooldown(
    decision: &mut SiteFixDecision,
    route: Option<String>,
    now: u64,
    reason: String,
) {
    decision.status = "cooldown".to_string();
    decision.route = route;
    decision.source = "auto_fix".to_string();
    decision.reason = reason;
    decision.decided_at = Some(now);
    decision.last_checked_at = Some(now);
    decision.cooldown_until = Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
    decision.next_recheck_at = decision.cooldown_until;
}

fn vpn_startup_mode(state: &AppState, boot_id: &str) -> Option<&'static str> {
    if state.mode != "off" || state.startup_vpn_profile.is_empty()
        || normalize_boot_suppression(state.boot_suppression.clone(), boot_id).is_some()
    {
        return None;
    }
    Some(if state.zapret_on_boot { "combined" } else { "vpn" })
}

fn normalize_site_state(state: &mut AppState) {
    catalog::sync_user_services(state);
    state.watchlist =
        normalize_watchlist_lenient(std::mem::take(&mut state.watchlist), &state.catalog);
    state.site_fix_decisions =
        normalize_site_fix_decisions(std::mem::take(&mut state.site_fix_decisions));
    state.domain_rules = normalize_domain_rules(std::mem::take(&mut state.domain_rules));
}

struct SiteObservation {
    watch_id: String,
    domain: String,
    results: Vec<ProbeResult>,
    control: ProbeResult,
}

fn apply_site_observations(
    state: &mut AppState,
    observations: Vec<SiteObservation>,
    now: u64,
) -> bool {
    let mut existing: HashMap<String, SiteFixDecision> = state
        .site_fix_decisions
        .drain(..)
        .map(|decision| (decision.watch_id.clone(), decision))
        .collect();
    let mut decisions = Vec::new();
    let mut accelerated = false;

    for observation in observations {
        let previous = existing.remove(&observation.watch_id);
        let previous_failures = previous
            .as_ref()
            .map(|decision| decision.consecutive_failures)
            .unwrap_or(0);
        let (classification, failures) =
            probe::classify_site_round(&observation.results, &observation.control, previous_failures);
        let status = match classification {
            SiteFailure::Healthy => "healthy",
            SiteFailure::Degraded => "degraded",
            SiteFailure::Broken => "broken",
            SiteFailure::NetworkDown => "network_down",
            SiteFailure::Inconclusive => "inconclusive",
        };
        let observation_accelerated = matches!(
            classification,
            SiteFailure::Broken | SiteFailure::NetworkDown
        ) || (classification == SiteFailure::Degraded && failures > 0);
        let preserve_status = previous.as_ref().is_some_and(|decision| {
            decision.manual_pin
                || matches!(
                    decision.status.as_str(),
                    "fixed" | "offered" | "cooldown" | "needs_profile"
                )
        });
        accelerated |= observation_accelerated && !preserve_status;

        let representative = observation
            .results
            .iter()
            .find(|result| probe::probe_is_block_failure(result));
        let reason = match classification {
            SiteFailure::Healthy => "Site is reachable".to_string(),
            SiteFailure::Degraded if failures == 0 => {
                "Site is reachable but degraded".to_string()
            }
            SiteFailure::NetworkDown => {
                "Control probe failed; network appears down".to_string()
            }
            SiteFailure::Inconclusive => {
                "Plain HTTP response; no block signs".to_string()
            }
            _ => representative
                .map(|result| {
                    if !result.detail.trim().is_empty() {
                        result.detail.clone()
                    } else if !result.error.trim().is_empty() {
                        result.error.clone()
                    } else {
                        result.failure_stage.clone()
                    }
                })
                .unwrap_or_else(|| "Site probe failed".to_string()),
        };

        let decided_at = if classification == SiteFailure::Broken {
            match previous.as_ref() {
                Some(decision) if decision.status == "broken" && decision.decided_at.is_some() => {
                    decision.decided_at
                }
                _ => Some(now),
            }
        } else {
            previous.as_ref().and_then(|decision| decision.decided_at)
        };

        let previous_status = previous
            .as_ref()
            .map(|decision| decision.status.clone())
            .unwrap_or_default();
        let effective_status = if previous
            .as_ref()
            .is_some_and(|decision| decision.manual_pin)
            && classification == SiteFailure::Broken
        {
            "cooldown".to_string()
        } else if previous_status == "offered" && classification == SiteFailure::Broken {
            "offered".to_string()
        } else if previous_status == "fixed"
            && matches!(classification, SiteFailure::Healthy | SiteFailure::Degraded)
        {
            "fixed".to_string()
        } else if previous_status == "degraded"
            && previous
                .as_ref()
                .and_then(|decision| decision.route.as_deref())
                == Some("vpn")
            && classification == SiteFailure::Broken
            && failures < 2
        {
            "degraded".to_string()
        } else {
            status.to_string()
        };
        let effective_reason = if effective_status == "fixed" {
            "Site is reachable via auto-fix route".to_string()
        } else if effective_status == "offered" {
            previous
                .as_ref()
                .map(|decision| decision.reason.clone())
                .filter(|reason| !reason.trim().is_empty())
                .unwrap_or(reason)
        } else {
            reason
        };
        let next_recheck_at = if matches!(effective_status.as_str(), "fixed" | "offered") {
            previous
                .as_ref()
                .and_then(|decision| decision.next_recheck_at)
                .or(Some(now.saturating_add(AUTO_FIX_RECHECK_SECS)))
        } else if effective_status == "cooldown" {
            previous
                .as_ref()
                .and_then(|decision| decision.cooldown_until.or(decision.next_recheck_at))
                .or(Some(site_next_check_at(
                    now,
                    state.check_interval_minutes,
                    observation_accelerated,
                )))
        } else {
            Some(site_next_check_at(
                now,
                state.check_interval_minutes,
                observation_accelerated && !preserve_status,
            ))
        };
        decisions.push(SiteFixDecision {
            watch_id: observation.watch_id,
            domain: observation.domain,
            route: previous.as_ref().and_then(|decision| decision.route.clone()),
            source: previous
                .as_ref()
                .map(|decision| decision.source.clone())
                .filter(|source| !source.trim().is_empty())
                .unwrap_or_else(|| "auto_fix".to_string()),
            reason: effective_reason,
            status: effective_status,
            consecutive_failures: failures,
            decided_at,
            last_checked_at: Some(now),
            next_recheck_at,
            cooldown_until: previous
                .as_ref()
                .and_then(|decision| decision.cooldown_until),
            strategy_id: previous
                .as_ref()
                .and_then(|decision| decision.strategy_id.clone()),
            profile_id: previous
                .as_ref()
                .and_then(|decision| decision.profile_id.clone()),
            manual_pin: previous
                .as_ref()
                .is_some_and(|decision| decision.manual_pin),
            retry_count: previous
                .as_ref()
                .map(|decision| decision.retry_count)
                .unwrap_or(0),
        });
    }

    decisions.extend(existing.into_values().filter(|decision| {
        decision.route.is_some()
            || decision.manual_pin
            || matches!(
                decision.status.as_str(),
                "fixed" | "offered" | "degraded" | "needs_profile"
            )
            || decision
                .cooldown_until
                .map(|until| until > now)
                .unwrap_or(false)
    }));
    decisions.sort_by(|a, b| a.watch_id.cmp(&b.watch_id));
    state.site_fix_decisions = decisions;
    accelerated
}

fn should_run_scheduled_failover(st: &AppState, auto_fix_acted: bool) -> bool {
    if auto_fix_acted || !st.auto_strategy || !st.zapret_active || st.mode != "zapret" {
        return false;
    }
    st.monitored_services.iter().any(|svc_id| {
        st.results
            .get(svc_id)
            .map(|probes| engine::service_health(probes) == engine::ServiceHealth::Failed)
            .unwrap_or(false)
    })
}

fn push_history(state: &mut AppState, event: impl Into<String>, detail: impl Into<String>, ok: bool) {
    state.history.insert(
        0,
        HistoryEntry {
            ts: now_unix_secs(),
            event: event.into(),
            detail: detail.into(),
            ok,
            watch_id: None,
            domain: None,
            route: None,
        },
    );
    if state.history.len() > MAX_HISTORY_ENTRIES {
        state.history.truncate(MAX_HISTORY_ENTRIES);
    }
}

fn push_stability_sample(state: &mut AppState, ok: u32, total: u32, avg_ms: u32) {
    state.stability_history.push(StabilitySample {
        ts: now_unix_secs(),
        ok,
        total,
        avg_ms,
        mode: state.mode.clone(),
        strategy: state.active_strategy.clone(),
    });
    if state.stability_history.len() > MAX_STABILITY_SAMPLES {
        let excess = state.stability_history.len() - MAX_STABILITY_SAMPLES;
        state.stability_history.drain(0..excess);
    }
}

fn slugify_imported_strategy(suggested: &str, content: &str) -> String {
    if let Ok(slug) = zapret_config::validate_strategy_slug(suggested) {
        return slug;
    }

    let mut raw = String::with_capacity(suggested.len());
    let mut prev_dash = false;
    for ch in suggested.chars() {
        if ch.is_ascii_alphanumeric() {
            raw.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch == '_' {
            raw.push('_');
            prev_dash = false;
        } else if !prev_dash && !raw.is_empty() {
            raw.push('-');
            prev_dash = true;
        }
    }
    let cleaned = raw.trim_matches(|c| c == '-' || c == '_');
    let truncated: String = cleaned.chars().take(64).collect();
    let trimmed = truncated.trim_matches('-');
    if let Ok(slug) = zapret_config::validate_strategy_slug(trimmed) {
        return slug;
    }

    let digest = Sha256::digest(content.as_bytes());
    let short_hash = hex::encode(&digest[..4]);
    format!("imported-{short_hash}")
}

fn compute_next_check(auto_check: bool, interval_minutes: u32, existing: Option<u64>) -> Option<u64> {
    if !auto_check {
        return None;
    }
    let now = now_unix_secs();
    let span = u64::from(clamp_interval(interval_minutes)) * 60;
    if let Some(ts) = existing {
        if ts > now && ts <= now.saturating_add(span) {
            return Some(ts);
        }
    }
    Some(now.saturating_add(span))
}

fn default_zapret_engine_str() -> String {
    "zapret2".to_string()
}

fn default_true() -> bool {
    true
}

fn default_strategy_for_engine(strategies: &[StrategyItem], engine: &str) -> Option<String> {
    if engine == "zapret2" {
        strategies
            .iter()
            .find(|s| s.engine == "zapret2" && s.name == "Flowseal: general (ALT6)")
            .or_else(|| strategies.iter().find(|s| s.engine == "zapret2"))
            .map(|s| s.id.clone())
    } else {
        strategies
            .iter()
            .find(|s| s.engine == "zapret1" && s.original)
            .or_else(|| strategies.iter().find(|s| s.engine == "zapret1"))
            .map(|s| s.id.clone())
    }
}

fn best_or_default_strategy_for_engine(
    strategies: &[StrategyItem],
    ratings: &HashMap<String, StrategyRating>,
    engine: &str,
) -> Option<String> {
    let best_rated = strategies
        .iter()
        .filter(|s| s.engine == engine)
        .filter_map(|s| {
            let r = ratings.get(&s.id)?;
            if r.score > 0 {
                Some((r.score, std::cmp::Reverse(r.avg_ms), s.id.clone()))
            } else {
                None
            }
        })
        .max_by_key(|(score, rev_ms, _)| (*score, *rev_ms))
        .map(|(_, _, id)| id);

    best_rated.or_else(|| default_strategy_for_engine(strategies, engine))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootDecision {
    Rise,
    SuppressedManualOff,
    Disabled,
    NotInstalled,
}

fn zapret_boot_decision(
    setting: bool,
    boot_id: &str,
    suppression: Option<&BootSuppression>,
    zapret_installed: bool,
) -> BootDecision {
    if !setting {
        return BootDecision::Disabled;
    }
    if let Some(suppression) = suppression {
        if suppression.manual_off && suppression.boot_id == boot_id {
            return BootDecision::SuppressedManualOff;
        }
    }
    if !zapret_installed {
        return BootDecision::NotInstalled;
    }
    BootDecision::Rise
}

fn normalize_boot_suppression(
    suppression: Option<BootSuppression>,
    boot_id: &str,
) -> Option<BootSuppression> {
    suppression.filter(|suppression| suppression.manual_off && suppression.boot_id == boot_id)
}

fn zapret_boot_retry_delays() -> Vec<Duration> {
    [2, 5, 10, 20]
        .into_iter()
        .map(Duration::from_secs)
        .collect()
}

fn current_boot_id() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let boot_id = raw.trim();
            if !boot_id.is_empty() {
                return boot_id.to_string();
            }
        }
    }
    #[cfg(windows)]
    {
        let uptime_ms = u128::from(unsafe {
            windows_sys::Win32::System::SystemInformation::GetTickCount64()
        });
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis())
            .unwrap_or(0);
        return format!("win-{}", now_ms.saturating_sub(uptime_ms) / 10_000);
    }
    #[cfg(not(windows))]
    {
        "unknown-boot".to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "snake_case")]
struct PersistedState {
    revision: u64,
    mode: String,
    #[serde(default = "default_zapret_engine_str")]
    zapret_engine: String,
    auto_check: bool,
    check_interval_minutes: u32,
    auto_strategy: bool,
    notifications: bool,
    simple_mode: bool,
    #[serde(default)]
    autostart: bool,
    #[serde(default = "default_true")]
    zapret_on_boot: bool,
    #[serde(default)]
    startup_vpn_profile: String,
    #[serde(default)]
    site_hosts: HashMap<String, Vec<String>>,
    #[serde(default = "default_true")]
    auto_fix_sites: bool,
    #[serde(default)]
    boot_suppression: Option<BootSuppression>,
    #[serde(default)]
    boot_rise_done_boot_id: Option<String>,
    #[serde(default)]
    boot_report: Option<BootReport>,
    #[serde(default)]
    subscriptions: HashMap<String, SubscriptionMeta>,
    #[serde(default)]
    start_minimized: bool,
    #[serde(default = "default_true")]
    close_to_tray: bool,
    #[serde(default)]
    minimize_to_tray: bool,
    next_check_at: Option<u64>,
    checked_at: Option<u64>,
    active_strategy: String,
    monitored_services: Vec<String>,
    favorite_services: Vec<String>,
    favorite_strategies: Vec<String>,
    custom_domains: Vec<String>,
    #[serde(default)]
    watchlist: Vec<WatchEntry>,
    #[serde(default)]
    site_fix_decisions: Vec<SiteFixDecision>,
    #[serde(default)]
    domain_rules: Vec<DomainRouteRule>,
    results: HashMap<String, Vec<ProbeResult>>,
    ratings: HashMap<String, StrategyRating>,
    active_profile: Option<String>,
    profile_pings: HashMap<String, PingResult>,
    rules: Vec<AppRouteRule>,
    default_route: String,
    #[serde(default)]
    combined_rules: Vec<AppRouteRule>,
    #[serde(default = "default_combined_route")]
    combined_default_route: String,
    #[serde(default)]
    combined_profile: Option<String>,
    last_mode: String,
    unified_routes: bool,
    history: Vec<HistoryEntry>,
    #[serde(default)]
    stability_history: Vec<StabilitySample>,
    updates: UpdateStatus,
    ui_prefs: UiPrefs,
    #[serde(default)]
    game_settings: GameSettings,
    #[serde(default)]
    tg_proxy: TgProxySettings,
}

impl PersistedState {
    fn from_app_state(state: &AppState) -> Self {
        let mut profile_pings = HashMap::new();
        for p in &state.profiles {
            if let Some(ref ping) = p.ping {
                profile_pings.insert(p.id.clone(), ping.clone());
            }
        }
        Self {
            revision: state.revision,
            mode: state.mode.clone(),
            zapret_engine: state.zapret_engine.clone(),
            auto_check: state.auto_check,
            check_interval_minutes: state.check_interval_minutes,
            auto_strategy: state.auto_strategy,
            notifications: state.notifications,
            simple_mode: state.simple_mode,
            autostart: state.autostart,
            zapret_on_boot: state.zapret_on_boot,
            startup_vpn_profile: state.startup_vpn_profile.clone(),
            site_hosts: state.site_hosts.clone(),
            auto_fix_sites: state.auto_fix_sites,
            boot_suppression: state.boot_suppression.clone(),
            boot_rise_done_boot_id: state.boot_rise_done_boot_id.clone(),
            boot_report: state.boot_report.clone(),
            subscriptions: state.subscriptions.clone(),
            start_minimized: state.start_minimized,
            close_to_tray: state.close_to_tray,
            minimize_to_tray: state.minimize_to_tray,
            next_check_at: state.next_check_at,
            checked_at: state.checked_at,
            active_strategy: state.active_strategy.clone(),
            monitored_services: state.monitored_services.clone(),
            favorite_services: state.favorite_services.clone(),
            favorite_strategies: state.favorite_strategies.clone(),
            custom_domains: state.custom_domains.clone(),
            watchlist: state.watchlist.clone(),
            site_fix_decisions: state.site_fix_decisions.clone(),
            domain_rules: state.domain_rules.clone(),
            results: state.results.clone(),
            ratings: state.ratings.clone(),
            active_profile: state.active_profile.clone(),
            profile_pings,
            rules: state.rules.clone(),
            default_route: state.default_route.clone(),
            combined_rules: state.combined_rules.clone(),
            combined_default_route: state.combined_default_route.clone(),
            combined_profile: state.combined_profile.clone(),
            last_mode: state.last_mode.clone(),
            unified_routes: true,
            history: state.history.clone(),
            stability_history: state.stability_history.clone(),
            updates: state.updates.clone(),
            ui_prefs: state.ui_prefs.clone(),
            game_settings: state.game_settings.clone(),
            tg_proxy: state.tg_proxy.settings.clone(),
        }
    }
}

enum ZapretStart {
    V1(ZapretConfig, String, String, GameSettings),
    V2(String, GameSettings),
}

struct VpnStart {
    scan_proxy: Option<String>,
    id: String,
    name: String,
    kind: String,
    path: std::path::PathBuf,
    bytes: zeroize::Zeroizing<Vec<u8>>,
    scope: Option<crate::combined::CaptureScope>,
    live_routes: Option<crate::live_routes::LiveRoutes>,
    masque: Option<crate::masque::Tunnel>,
    _warp_relay: Option<Arc<crate::warp_relay::WarpRelay>>,
    domains: Vec<DomainRouteRule>,
}

fn clear_session(st: &mut AppState) {
    st.mode = "off".into();
    st.masque_status = None;
    st.zapret_active = false;
    st.zapret_install.service_active = platform::has_foreign_zapret(None);
    st.active_profile = None;
    st.combined_pending = false;
    st.tunnel_started_at = None;
}

pub struct AppManager {
    #[cfg(test)]
    test_singbox_for_native_awg: bool,
    running_vpn: RwLock<Option<Arc<VpnStart>>>,
    paths: AppPaths,
    state: RwLock<AppState>,
    secrets: RwLock<Vec<VpnProfileSecret>>,
    // Sticky until restart: a recovered store must be reloaded, not overwritten with stale memory.
    profile_store_error: Option<&'static str>,
    state_load_error: Option<&'static str>,
    op_lock: AsyncMutex<()>,
    save_lock: StdMutex<()>,
    schedule_notify: Notify,
    scan_cancel: AsyncMutex<Option<CancellationToken>>,
    winws_guard: AsyncMutex<Option<WinwsProcessGuard>>,
    vpn_guard: AsyncMutex<Option<VpnProcessGuard>>,
    tg_proxy: Arc<TgProxyRuntime>,
    sub_proxy: Arc<crate::sub_proxy::SubProxyManager>,
    undo_snapshot: RwLock<Option<(String, String)>>,
    events: broadcast::Sender<AppEvent>,
}

impl AppManager {
    pub fn new(paths: AppPaths) -> Arc<Self> {
        let _ = paths.ensure_dirs();
        let _ = catalog::ensure_fake_bins_extracted(&paths.fake_dir);
        let _ = catalog::ensure_zapret2_assets_extracted(
            &paths.lua_dir,
            &paths.lists_dir,
            &paths.fake_dir,
        );

        let ((mut state, migrated_secrets, profile_pings), state_load_error) = match load_initial_state(&paths) {
            Ok(loaded) => (loaded, None),
            Err(message) => ((AppState::default(), Vec::new(), HashMap::new()), Some(message)),
        };
        let (mut secrets, mut profile_store_error) = match load_secrets_file(&paths) {
            Ok(Some(profiles)) => (profiles, None),
            Ok(None) if has_unresolved_profile_refs(&state, &migrated_secrets, &profile_pings) => (
                Vec::new(), Some("VPN profile store secrets.json is missing but saved settings refer to profiles. Restore it and restart ZHub; settings and profiles are read-only."),
            ),
            Ok(None) => (Vec::new(), None),
            Err(ZhubError::Serde(_) | ZhubError::Validation { .. }) => (
                Vec::new(), Some("VPN profile store secrets.json is invalid. Restore a valid copy and restart ZHub; settings and profiles are read-only."),
            ),
            Err(_) => (
                Vec::new(), Some("Cannot read VPN profile store secrets.json. Check file access and restart ZHub; settings and profiles are read-only."),
            ),
        };

        let mut secrets_changed = false;
        if !migrated_secrets.is_empty() {
            let existing: HashMap<_, _> = secrets.iter().map(|p| (p.id.as_str(), p)).collect();
            let conflict = migrated_secrets.iter().any(|legacy| {
                existing.get(legacy.id.as_str()).is_some_and(|present| *present != legacy)
            });
            if conflict {
                // Both files contain the same ID but disagree about the saved
                // profile. Do not mix the files or log their contents.
                profile_store_error = Some("VPN profiles conflict between legacy state.json and secrets.json. Preserve both files, resolve the conflicting profile IDs, and restart ZHub; settings and profiles are read-only.");
            } else {
                let mut existing_ids: HashSet<String> = secrets.iter().map(|s| s.id.clone()).collect();
                for secret in migrated_secrets {
                    if existing_ids.insert(secret.id.clone()) {
                        secrets.push(secret);
                        secrets_changed = true;
                    }
                }
            }
        }

        // Never discard the only copy of legacy credentials by saving a normalized state
        // before the migration to the separate profile store has actually succeeded.
        if secrets_changed && profile_store_error.is_none() && state_load_error.is_none()
            && write_secrets_file(&paths, &secrets).is_err()
        {
            profile_store_error = Some("Cannot migrate VPN profiles to secrets.json. Check file access and restart ZHub; settings and profiles are read-only.");
        }
        if let Some(message) = profile_store_error {
            push_history(&mut state, "vpn", message, false);
        }
        if let Some(message) = state_load_error {
            push_history(&mut state, "settings", message, false);
        }

        // Populate live fields
        state.version = ZHUB_VERSION.to_string();
        state.updates.zhub_current = ZHUB_VERSION.to_string();
        // Discovery may survive restart; a cached tag never authorizes a package
        // on this running host until its release metadata has been checked.
        state.updates.zhub_installable_tag = None;
        state.updates.zhub_update_available = state.updates.zhub_latest.as_deref()
            .is_some_and(|tag| updater::newer_stable_app_tag(ZHUB_VERSION, tag));
        state.platform = if cfg!(windows) {
            "windows".to_string()
        } else {
            "linux".to_string()
        };
        let (distro, distro_pretty) = platform::detect_linux_distro();
        state.distro = distro;
        state.distro_pretty = distro_pretty;
        if state.zapret_engine != "zapret2" && state.zapret_engine != "zapret1" {
            state.zapret_engine = "zapret2".to_string();
        }
        state.busy = String::new();
        state.scan = ScanProgress::default();
        state.undo_available = false;
        state.catalog = catalog::builtin_catalog();
        state.strategies = catalog::list_strategies(Some(&paths.custom_strategies_dir));
        state.game_fixes_catalog = game_fixes::builtin_game_fixes();
        state.available_fakes = game_fixes::list_available_fakes(&paths.fake_dir);
        // Fallback defaults are for display only until the original file is recovered.
        if state_load_error.is_none() {
            let exclude_existing = game_fixes::read_user_exclude_domains(&paths);
            if let Ok(loaded_cnt) = game_fixes::apply_game_settings_to_disk(
                &paths,
                &state.game_settings,
                &state.custom_domains,
                &exclude_existing,
            ) {
                state.game_settings.ipset_entries_count = loaded_cnt;
            }
        }
        let active_matches_engine = state
            .strategies
            .iter()
            .find(|s| s.id == state.active_strategy)
            .map(|s| s.engine == state.zapret_engine)
            .unwrap_or(false);
        if state.active_strategy.is_empty() || !active_matches_engine {
            if let Some(default_id) =
                default_strategy_for_engine(&state.strategies, &state.zapret_engine)
            {
                state.active_strategy = default_id;
            }
        }
        state.zapret_install =
            platform::detect_zapret_install_for_engine(&paths, &state.zapret_engine);
        state.capabilities = platform::detect_capabilities(&paths);
        state.capabilities.firewall_backend = crate::linux_fw::detect_firewall_backend();
        // A Zapret process found at startup belongs to someone else until
        // this manager launches and owns its own guard. Attributing it to
        // ZHub hid the conflict and made boot rise claim it was already on.
        state.zapret_active = false;
        state.detected_theme = theme::resolve_theme(&state.ui_prefs, &theme::detect_system_theme());
        state.profiles = secrets
            .iter()
            .map(|s| s.to_summary(profile_pings.get(&s.id).cloned()))
            .collect();
        let live_subscriptions: HashSet<String> = state
            .profiles
            .iter()
            .filter_map(|profile| profile.subscription_id.clone())
            .collect();
        state
            .subscriptions
            .retain(|id, _| live_subscriptions.contains(id));
        let subscription_now = now_unix_secs();
        for id in live_subscriptions {
            state.subscriptions.entry(id.clone()).or_insert_with(|| {
                SubscriptionMeta {
                    subscription_id: id,
                    next_refresh_at: Some(subscription_now.saturating_add(60 * 60)),
                    ..Default::default()
                }
            });
        }
        state.check_interval_minutes = clamp_interval(state.check_interval_minutes);
        state.next_check_at =
            compute_next_check(state.auto_check, state.check_interval_minutes, state.next_check_at);
        normalize_site_state(&mut state);
        state.active_profile = None;
        state.combined_profile = state.combined_profile.take()
            .filter(|id| state.profiles.iter().any(|p| &p.id == id));
        if matches!(state.mode.as_str(), "vpn" | "combined") || (state.mode == "zapret" && !state.zapret_active) {
            // VPN processes are not persisted across daemon/app restarts.
            state.mode = "off".to_string();
        }
        if state.mode != "zapret" && state.mode != "vpn" && state.mode != "off" {
            state.mode = "off".to_string();
        }
        state.boot_suppression =
            normalize_boot_suppression(state.boot_suppression.take(), &current_boot_id());
        if state.default_route != "vpn" && state.default_route != "direct" {
            state.default_route = "vpn".to_string();
        }
        if state.revision == 0 {
            state.revision = 1;
        }
        #[cfg(not(test))]
        {
            let (os_autostart, os_minimized) = platform::get_autostart_status();
            state.autostart = os_autostart;
            if os_autostart {
                state.start_minimized = os_minimized;
            }
            state.autostart_report = platform::autostart_report();
            // Only the unprivileged GUI process may write into the user home;
            // the root daemon must never reconcile desktop autostart entries.
            if state_load_error.is_none() && !platform::is_elevated() && state.autostart {
                if let Ok(report) =
                    platform::reconcile_autostart(true, state.start_minimized)
                {
                    state.autostart_report = report;
                }
            }
        }

        let tg_proxy = Arc::new(TgProxyRuntime::new());
        tg_proxy.enable_helper_supervision();
        let mut tg_settings_changed = false;
        if tg_proxy::validate_and_normalize_secret(&state.tg_proxy.settings.secret).is_err() {
            state.tg_proxy.settings.secret = tg_proxy::generate_secret_hex();
            tg_settings_changed = true;
        }
        if tg_proxy::validate_bind_host(&state.tg_proxy.settings.host).is_err() {
            state.tg_proxy.settings.host = "127.0.0.1".to_string();
            tg_settings_changed = true;
        }
        if state.tg_proxy.settings.port == 0 {
            state.tg_proxy.settings.port = 1443;
            tg_settings_changed = true;
        }
        if state.tg_proxy.settings.enabled && state.tg_proxy.settings.tele2drive_bridge {
            tg_proxy.set_tele2drive_status(Tele2DriveStatus {
                state: "error".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: "Tele2Drive config has not been published by the GUI yet".to_string(),
            });
        }
        #[cfg(not(test))]
        if state_load_error.is_none() {
            if state.game_settings.twitch_1080p_mode == "off" {
                let _ = crate::twitch_1080p::remove_hosts_entry();
            } else if state.game_settings.twitch_1080p_mode == "sni_proxy" {
                let _ = crate::twitch_1080p::remove_hosts_entry();
                state.game_settings.twitch_1080p_mode = "off".to_string();
                state.game_settings.twitch_sni_active_ip = None;
                state.game_settings.twitch_sni_last_ms = None;
            }
        }
        let tg_autostart = state.tg_proxy.settings.enabled;
        state.tg_proxy = tg_proxy.status(&state.tg_proxy.settings);
        let sub_proxy = crate::sub_proxy::SubProxyManager::new(paths.config_dir.join("sub_proxies.json"));

        let (events, _) = broadcast::channel(128);
        let mgr = Arc::new(Self {
            #[cfg(test)]
            test_singbox_for_native_awg: true,
            paths,
            state: RwLock::new(state),
            secrets: RwLock::new(secrets),
            profile_store_error,
            state_load_error,
            op_lock: AsyncMutex::new(()),
            save_lock: StdMutex::new(()),
            schedule_notify: Notify::new(),
            scan_cancel: AsyncMutex::new(None),
            winws_guard: AsyncMutex::new(None),
            vpn_guard: AsyncMutex::new(None),
            running_vpn: RwLock::new(None),
            tg_proxy,
            sub_proxy,
            undo_snapshot: RwLock::new(None),
            events,
        });

        if profile_store_error.is_none() && state_load_error.is_none() && (secrets_changed || tg_settings_changed) {
            let snapshot = mgr.get_state();
            let _ = mgr.persist_state(&snapshot);
        }

        if tg_autostart {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let mgr_tg = Arc::clone(&mgr);
                handle.spawn(async move {
                    mgr_tg.start_tg_proxy_if_enabled().await;
                });
            }
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let sp = Arc::clone(&mgr.sub_proxy);
            handle.spawn(async move {
                if sp.has_entries().await {
                    let _ = sp.ensure_running().await;
                }
            });
        }

        mgr
    }

    pub async fn sub_proxy_status(&self) -> crate::sub_proxy::SubProxyStatus {
        self.sub_proxy.status().await
    }

    pub async fn sub_proxy_create(
        &self,
        url: String,
        custom_hwid: Option<String>,
        name: Option<String>,
    ) -> ZhubResult<crate::sub_proxy::SubProxyCreateResult> {
        self.sub_proxy.create_proxy(url, custom_hwid, name).await
    }

    pub async fn sub_proxy_update_hwid(
        &self,
        id: String,
        custom_hwid: Option<String>,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.update_hwid(id, custom_hwid).await
    }

    pub async fn sub_proxy_delete(&self, id: String) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.delete_proxy(id).await
    }

    pub async fn sub_proxy_set_allow_lan(
        &self,
        allow_lan: bool,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.set_allow_lan(allow_lan).await
    }

    pub async fn sub_proxy_sync_payload(
        &self,
        id: String,
    ) -> ZhubResult<crate::sub_proxy::SubProxySyncPayload> {
        self.sub_proxy.sync_payload(id).await
    }

    pub async fn sub_proxy_start_capture(
        &self,
    ) -> ZhubResult<crate::sub_proxy::CaptureSessionStatus> {
        self.sub_proxy.start_capture().await
    }

    pub async fn sub_proxy_capture_status(&self) -> crate::sub_proxy::CaptureSessionStatus {
        self.sub_proxy.capture_status().await
    }

    pub async fn sub_proxy_stop_capture(&self) -> crate::sub_proxy::CaptureSessionStatus {
        self.sub_proxy.stop_capture().await
    }

    pub async fn sub_proxy_set_spoof_identity(
        &self,
        identity: crate::sub_proxy::DeviceIdentity,
        enabled: bool,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.set_spoof_identity(identity, enabled).await
    }

    pub async fn sub_proxy_set_spoof_enabled(
        &self,
        enabled: bool,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.set_spoof_enabled(enabled).await
    }

    pub async fn sub_proxy_clear_spoof_identity(
        &self,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.clear_spoof_identity().await
    }

    async fn start_tg_proxy_if_enabled(&self) {
        let settings = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        if !settings.enabled || self.tg_proxy.is_running() {
            return;
        }
        if let Err(err) = self.tg_proxy.start(&settings).await {
            tracing::warn!("TG WS Proxy auto-start failed: {err}");
        }
        self.refresh_tele2drive_status(&settings);
        self.emit_ephemeral(|st| {
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
        });
    }

    pub async fn stop_tg_proxy(&self) {
        self.tg_proxy.stop().await;
        self.emit_ephemeral(|st| {
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
        });
    }

    fn refresh_tele2drive_status(&self, settings: &TgProxySettings) {
        if !settings.enabled || !settings.tele2drive_bridge {
            self.tg_proxy.set_tele2drive_status(Tele2DriveStatus {
                state: "off".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: if settings.enabled {
                    "Tele2Drive bridge is disabled".to_string()
                } else {
                    "TG WS Proxy is disabled".to_string()
                },
            });
            return;
        }
        let current = self.tg_proxy.tele2drive_status();
        if current.state == "published" || current.state == "conflict" {
            let mut next = current;
            next.listener_ok = next.listener_ok && self.tg_proxy.helper_running();
            self.tg_proxy.set_tele2drive_status(next);
        } else {
            self.tg_proxy.set_tele2drive_status(Tele2DriveStatus {
                state: "error".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: "Tele2Drive config has not been published by the GUI yet".to_string(),
            });
        }
    }

    /// Publishes or removes the Tele2Drive bridge config in the user's home.
    /// Only the unprivileged GUI process may call this; the root daemon
    /// supervises the helper but never writes into the user home.
    pub fn sync_tele2drive_bridge_for(
        &self,
        settings: &TgProxySettings,
        listener_ok: bool,
    ) -> Tele2DriveStatus {
        #[cfg(unix)]
        {
            if platform::is_elevated() {
                let status = Tele2DriveStatus {
                    state: "error".to_string(),
                    config_path: String::new(),
                    listener_ok: false,
                    detail: "Tele2Drive config is published by the GUI, not the daemon"
                        .to_string(),
                };
                self.tg_proxy.set_tele2drive_status(status.clone());
                return status;
            }
        }
        let status = match tg_proxy::tele2drive_config_root(&self.paths.data_dir) {
            Some(root) => match tg_proxy::sync_tele2drive_config(&root, settings, listener_ok) {
                Ok(status) => status,
                Err(err) => Tele2DriveStatus {
                    state: "error".to_string(),
                    config_path: String::new(),
                    listener_ok: false,
                    detail: format!("Failed to publish Tele2Drive config: {err}"),
                },
            },
            None => Tele2DriveStatus {
                state: "error".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: "Unable to determine the user config directory".to_string(),
            },
        };
        self.tg_proxy.set_tele2drive_status(status.clone());
        status
    }

    /// Explicitly replaces a foreign Tele2Drive config after backing it up.
    /// Like ordinary sync, this is GUI-only on Linux: the root daemon never
    /// writes into the user home.
    pub fn replace_tele2drive_config_for(
        &self,
        settings: &TgProxySettings,
        listener_ok: bool,
    ) -> Tele2DriveStatus {
        #[cfg(unix)]
        {
            if platform::is_elevated() {
                let status = Tele2DriveStatus {
                    state: "error".to_string(),
                    config_path: String::new(),
                    listener_ok: false,
                    detail: "Tele2Drive config is published by the GUI, not the daemon"
                        .to_string(),
                };
                self.tg_proxy.set_tele2drive_status(status.clone());
                return status;
            }
        }
        let status = match tg_proxy::tele2drive_config_root(&self.paths.data_dir) {
            Some(root) => {
                match tg_proxy::replace_foreign_tele2drive_config(&root, settings, listener_ok) {
                    Ok(status) => status,
                    Err(err) => Tele2DriveStatus {
                        state: "error".to_string(),
                        config_path: String::new(),
                        listener_ok: false,
                        detail: format!("Failed to replace Tele2Drive config: {err}"),
                    },
                }
            }
            None => Tele2DriveStatus {
                state: "error".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: "Unable to determine the user config directory".to_string(),
            },
        };
        self.tg_proxy.set_tele2drive_status(status.clone());
        status
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn start_scheduler(self: &Arc<Self>) {
        // Ensure TG WS Proxy starts if persisted enabled == true and wasn't started yet.
        let mgr_tg = Arc::clone(self);
        tokio::spawn(async move {
            mgr_tg.start_tg_proxy_if_enabled().await;
        });

        // Zapret on boot belongs to the privileged daemon on Linux (the GUI
        // process is gated out inside run_zapret_boot_rise) and to the single
        // GUI process on Windows.
        let mgr_boot = Arc::clone(self);
        tokio::spawn(async move {
            mgr_boot.run_zapret_boot_rise().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            mgr_boot.record_boot_report();
        });

        let weak_subscriptions = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            loop {
                let Some(manager) = weak_subscriptions.upgrade() else {
                    break;
                };
                manager.refresh_due_subscriptions().await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });

        // A single task owns both timers, so a full check and a lightweight
        // release poll never run concurrently or catch up in bursts after sleep.
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let mut full_due = Instant::now();
            let mut failures = 0u32;
            loop {
                let Some(manager) = weak.upgrade() else { break };
                let mut delay = updater::RELEASE_POLL;
                if Instant::now() >= full_due {
                    if let Err(err) = manager.check_updates().await {
                        tracing::debug!("scheduled check_updates failed: {err}");
                    }
                    full_due = Instant::now() + Duration::from_secs(6 * 3600);
                } else {
                    let current = manager.state.read().expect("state lock").updates.zhub_latest.clone();
                    match updater::poll_release(current.as_deref()).await {
                        Ok(release) => {
                            failures = 0;
                            if let Some(tag) = release {
                                let url = format!("https://github.com/othoryel/zhub/releases/tag/{tag}");
                                if manager.publish_release(current, tag.clone(), url, String::new())
                                    && updater::newer_stable_app_tag(ZHUB_VERSION, &tag)
                                    && updater::polled_package_is_available(&tag).await
                                {
                                    manager.confirm_polled_package(&tag);
                                }
                            }
                        }
                        Err(wait) => {
                            delay = wait.max(updater::RELEASE_POLL * (1 << failures));
                            failures = (failures + 1).min(3);
                        }
                    }
                }
                drop(manager);
                tokio::time::sleep(delay.min(full_due.saturating_duration_since(Instant::now()))).await;
            }
        });

        // A combined status is only valid while both managed children live.
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let Some(manager) = weak.upgrade() else { break };
                if let Err(e) = manager.reconcile_combined_session().await {
                    tracing::warn!("Failed to update combined session: {e}");
                }
            }
        });

        // Reactive auto-check scheduler loop.
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let (auto_check, next_check_at) = {
                    let st = mgr.state.read().expect("state lock");
                    (st.auto_check, st.next_check_at)
                };

                if !auto_check {
                    mgr.schedule_notify.notified().await;
                    continue;
                }

                let Some(target_ts) = next_check_at else {
                    mgr.schedule_notify.notified().await;
                    continue;
                };

                let now = now_unix_secs();
                let wait_secs = target_ts.saturating_sub(now);
                if wait_secs > 0 {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                        _ = mgr.schedule_notify.notified() => {
                            continue;
                        }
                    }
                }

                // Re-check flag in case it was disabled right as the timer elapsed.
                let still_enabled = mgr.state.read().expect("state lock").auto_check;
                if !still_enabled {
                    continue;
                }

                match mgr.run_check(None, false).await {
                    Ok(st) => {
                        let mut auto_fix_acted = false;
                        if st.auto_fix_sites {
                            if let Some(entry) = mgr.next_auto_fix_entry(&st) {
                                auto_fix_acted = true;
                                if let Err(err) = mgr.auto_fix_site(&entry).await {
                                    tracing::warn!("scheduled auto-fix failed: {err}");
                                    auto_fix_acted = false;
                                }
                            }
                        }
                        if should_run_scheduled_failover(&st, auto_fix_acted) {
                            if let Err(err) = mgr.run_failover(None, false, true).await {
                                tracing::warn!("scheduled failover failed: {err}");
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!("scheduled check failed: {err}");
                    }
                }

                let _ = mgr.mutate_and_persist(|st| {
                    if !st.auto_check {
                        st.next_check_at = None;
                        return;
                    }
                    let now = now_unix_secs();
                    let normal = site_next_check_at(now, st.check_interval_minutes, false);
                    st.next_check_at = Some(match st.next_check_at {
                        Some(existing) if existing > now && existing < normal => existing,
                        _ => normal,
                    });
                });
            }
        });
    }

    async fn run_zapret_boot_rise(self: &Arc<Self>) {
        #[cfg(not(windows))]
        {
            if !platform::is_elevated() {
                return;
            }
        }
        let boot_id = current_boot_id();
        if !self.get_state().startup_vpn_profile.is_empty() {
            let _op = self.op_lock.lock().await;
            let state = self.get_state();
            let Some(mode) = vpn_startup_mode(&state, &boot_id) else { return };
            let id = &state.startup_vpn_profile;
            if let Err(err) = self.switch_unlocked(mode, Some(id)).await {
                let _ = self.mutate_and_persist(|st| {
                    push_history(st, "startup", format!("{mode}: {err}"), false);
                });
            }
            return;
        }
        let (setting, suppression, installed, marker, mode) = {
            let st = self.state.read().expect("state lock");
            let installed = if st.zapret_engine == "zapret1" {
                st.zapret_install.v1_installed
            } else {
                st.zapret_install.v2_installed
            };
            (
                st.zapret_on_boot,
                st.boot_suppression.clone(),
                installed,
                st.boot_rise_done_boot_id.clone(),
                st.mode.clone(),
            )
        };
        let decision = zapret_boot_decision(setting, &boot_id, suppression.as_ref(), installed);
        if marker.as_deref() == Some(boot_id.as_str()) {
            // Reapply the user's current startup choice on relaunch. Active
            // sessions and explicit stops take precedence over this preference.
            if decision == BootDecision::Rise && mode == "off" {
                self.run_zapret_boot_rise_for_boot_internal(&boot_id, installed, true)
                    .await;
            }
            return;
        }
        if decision == BootDecision::Rise && mode == "off" {
            // Bounded network-ready wait; Zapret itself is local, so after the
            // window we still attempt the rise instead of giving up offline.
            for delay in zapret_boot_retry_delays() {
                if probe::probe_control().await.ok {
                    break;
                }
                tokio::time::sleep(delay).await;
                let st = self.state.read().expect("state lock");
                if !st.zapret_on_boot || !st.startup_vpn_profile.is_empty() || st.mode != "off" {
                    return;
                }
                if normalize_boot_suppression(st.boot_suppression.clone(), &boot_id).is_some() {
                    return;
                }
            }
        }
        self.run_zapret_boot_rise_for_boot(&boot_id, installed).await;
    }

    async fn run_zapret_boot_rise_for_boot(
        &self,
        boot_id: &str,
        zapret_installed: bool,
    ) -> BootDecision {
        self.run_zapret_boot_rise_for_boot_internal(boot_id, zapret_installed, false)
            .await
    }

    async fn run_zapret_boot_rise_for_boot_internal(
        &self,
        boot_id: &str,
        zapret_installed: bool,
        allow_repeat: bool,
    ) -> BootDecision {
        let (setting, suppression, marker, mode, zapret_active) = {
            let st = self.state.read().expect("state lock");
            (
                st.zapret_on_boot,
                st.boot_suppression.clone(),
                st.boot_rise_done_boot_id.clone(),
                st.mode.clone(),
                st.zapret_active,
            )
        };
        let decision = zapret_boot_decision(setting, boot_id, suppression.as_ref(), zapret_installed);
        if marker.as_deref() == Some(boot_id) && !allow_repeat {
            return decision;
        }
        let boot_id_owned = boot_id.to_string();
        match decision {
            BootDecision::Disabled => {
                let _ = self.mutate_and_persist(|st| {
                    st.boot_rise_done_boot_id = Some(boot_id_owned);
                    push_history(st, "boot", "Zapret on boot is disabled", true);
                });
                return decision;
            }
            BootDecision::SuppressedManualOff => {
                let _ = self.mutate_and_persist(|st| {
                    st.boot_rise_done_boot_id = Some(boot_id_owned);
                    push_history(
                        st,
                        "boot",
                        "Zapret on boot skipped: protection was turned off manually in this boot",
                        true,
                    );
                });
                return decision;
            }
            BootDecision::NotInstalled => {
                let _ = self.mutate_and_persist(|st| {
                    st.boot_rise_done_boot_id = Some(boot_id_owned);
                    push_history(
                        st,
                        "boot",
                        "Zapret on boot skipped: Zapret is not installed",
                        false,
                    );
                });
                return decision;
            }
            BootDecision::Rise => {}
        }
        if mode == "zapret" && zapret_active {
            let _ = self.mutate_and_persist(|st| {
                st.boot_rise_done_boot_id = Some(boot_id_owned);
                push_history(st, "boot", "Zapret is already active on boot", true);
            });
            return BootDecision::Rise;
        }
        if mode != "off" {
            let _ = self.mutate_and_persist(|st| {
                st.boot_rise_done_boot_id = Some(boot_id_owned);
                push_history(
                    st,
                    "boot",
                    "Zapret on boot skipped: another protection mode is active",
                    true,
                );
            });
            return BootDecision::Rise;
        }
        if platform::has_foreign_zapret(None) {
            let _ = self.mutate_and_persist(|st| {
                st.boot_rise_done_boot_id = Some(boot_id_owned);
                st.zapret_install.service_active = true;
                push_history(
                    st,
                    "boot",
                    "Zapret on boot skipped: another Zapret is already running outside ZHub",
                    false,
                );
            });
            return BootDecision::Rise;
        }
        // Mark before attempting so a repeated scheduler start cannot race a
        // second rise; failures stay bounded to this boot.
        let _ = self.mutate_and_persist(|st| {
            st.boot_rise_done_boot_id = Some(boot_id_owned);
        });
        let delays = zapret_boot_retry_delays();
        let mut last_error = String::new();
        for attempt in 0..=delays.len() {
            let (setting_now, suppression_now, mode_now) = {
                let st = self.state.read().expect("state lock");
                (st.zapret_on_boot, st.boot_suppression.clone(), st.mode.clone())
            };
            if !setting_now {
                return BootDecision::Disabled;
            }
            if normalize_boot_suppression(suppression_now, boot_id).is_some() {
                return BootDecision::SuppressedManualOff;
            }
            if mode_now != "off" {
                return BootDecision::Rise;
            }
            let result = {
                let _op = self.op_lock.lock().await;
                if self.state.read().expect("state lock").mode != "off" {
                    Ok(self.get_state())
                } else {
                    self.switch_unlocked("zapret", None).await
                }
            };
            match result {
                Ok(_) => {
                    if self.get_state().mode == "zapret" {
                        let _ = self.mutate_and_persist(|st| {
                            push_history(st, "boot", "Zapret started on boot", true);
                        });
                    }
                    return BootDecision::Rise;
                }
                Err(err) => {
                    last_error = err.to_string();
                    if last_error.contains("already running outside ZHub")
                        || last_error.contains("already in use by PID")
                    {
                        let _ = self.mutate_and_persist(|st| {
                            st.zapret_install.service_active = true;
                            push_history(
                                st,
                                "boot",
                                "Zapret on boot skipped: another Zapret is already running outside ZHub",
                                false,
                            );
                        });
                        return BootDecision::Rise;
                    }
                    if attempt < delays.len() {
                        tokio::time::sleep(delays[attempt]).await;
                    }
                }
            }
        }
        let _ = self.mutate_and_persist(|st| {
            push_history(
                st,
                "boot",
                format!("Zapret on boot failed after bounded attempts: {last_error}"),
                false,
            );
        });
        BootDecision::Rise
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.events.subscribe()
    }

    pub fn get_state(&self) -> AppState {
        let mut snap = self.state.read().expect("state lock").clone();
        snap.tg_proxy = self.tg_proxy.status(&snap.tg_proxy.settings);
        snap
    }

    pub fn window_prefs(&self) -> (bool, bool, String) {
        let st = self.state.read().expect("state lock");
        (
            st.close_to_tray,
            st.minimize_to_tray,
            st.detected_theme.mode.clone(),
        )
    }

    fn require_profile_store_ready(&self) -> ZhubResult<()> {
        match (self.state_load_error, self.profile_store_error) {
            (Some(state), Some(profiles)) => Err(ZhubError::Config(format!("{state} {profiles}"))),
            (Some(message), None) | (None, Some(message)) => Err(ZhubError::Config(message.into())),
            (None, None) => Ok(()),
        }
    }

    fn persist_state(&self, state: &AppState) -> ZhubResult<()> {
        self.require_profile_store_ready()?;
        let _guard = self.save_lock.lock().expect("save lock");
        // Parallel ping replies may reach the save lock out of revision order.
        let current = self.state.read().expect("state lock");
        let persisted = PersistedState::from_app_state(if current.revision > state.revision {
            &current
        } else {
            state
        });
        drop(current);
        let bytes = serde_json::to_vec_pretty(&persisted)?;
        // PersistedState contains the TG WS Proxy secret, so state.json must
        // never be group/world-readable.
        platform::atomic_write_bytes(&self.paths.state_file, &bytes, true)
    }

    fn mutate_and_persist<F>(&self, f: F) -> ZhubResult<AppState>
    where
        F: FnOnce(&mut AppState),
    {
        self.require_profile_store_ready()?;
        let snapshot = {
            let mut st = self.state.write().expect("state lock");
            f(&mut st);
            normalize_site_state(&mut st);
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
            st.revision = st.revision.saturating_add(1);
            st.clone()
        };
        self.persist_state(&snapshot)?;
        let _ = self.events.send(AppEvent::StateChanged(snapshot.clone()));
        Ok(snapshot)
    }

    fn emit_ephemeral<F>(&self, f: F) -> AppState
    where
        F: FnOnce(&mut AppState),
    {
        let snapshot = {
            let mut st = self.state.write().expect("state lock");
            f(&mut st);
            normalize_site_state(&mut st);
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
            st.revision = st.revision.saturating_add(1);
            st.clone()
        };
        let _ = self.events.send(AppEvent::StateChanged(snapshot.clone()));
        snapshot
    }

    fn current_config_path(&self) -> std::path::PathBuf {
        self.paths.config_dir.join("zapret.config")
    }

    fn current_zapret2_preset_path(&self) -> std::path::PathBuf {
        self.paths.config_dir.join("zapret2.preset")
    }

    fn strategy_engine_for(&self, strategy_id: &str, raw: &str) -> &'static str {
        let from_catalog = {
            let st = self.state.read().expect("state lock");
            st.strategies
                .iter()
                .find(|s| s.id == strategy_id)
                .map(|s| s.engine.clone())
        };
        match from_catalog.as_deref() {
            Some("zapret2") => "zapret2",
            Some("zapret1") => "zapret1",
            _ => {
                if zapret_config::is_zapret2_text(raw) {
                    "zapret2"
                } else {
                    "zapret1"
                }
            }
        }
    }

    fn read_current_raw_config(&self, strategy_id: Option<&str>) -> ZhubResult<String> {
        if let Some(id) = strategy_id {
            return catalog::read_strategy_text(id, Some(&self.paths.custom_strategies_dir));
        }
        let (active_id, active_engine) = {
            let st = self.state.read().expect("state lock");
            (st.active_strategy.clone(), st.zapret_engine.clone())
        };
        if active_engine == "zapret2" {
            if !active_id.is_empty() {
                if let Ok(text) = catalog::read_strategy_text(
                    &active_id,
                    Some(&self.paths.custom_strategies_dir),
                ) {
                    return Ok(text);
                }
            }
            let z2_path = self.current_zapret2_preset_path();
            if z2_path.is_file() {
                if let Ok(text) = std::fs::read_to_string(&z2_path) {
                    if !text.trim().is_empty() {
                        return Ok(text);
                    }
                }
            }
        }
        let live_path = self.current_config_path();
        if live_path.is_file() {
            if let Ok(text) = std::fs::read_to_string(&live_path) {
                if !text.trim().is_empty() {
                    #[cfg(windows)]
                    if active_engine == "zapret1" {
                        return catalog::upgrade_saved_classic(&active_id, text);
                    }
                    return Ok(text);
                }
            }
        }
        if !active_id.is_empty() {
            if let Ok(text) =
                catalog::read_strategy_text(&active_id, Some(&self.paths.custom_strategies_dir))
            {
                return Ok(text);
            }
        }
        render_strategy_config(&ZapretConfig::default(), &self.paths)
    }

    async fn stop_zapret_internal(&self) -> ZhubResult<()> {
        let mut guard = self.winws_guard.lock().await;
        platform::stop_zapret_process(&mut guard, &self.paths)
    }

    async fn ensure_no_foreign_zapret(&self) -> ZhubResult<()> {
        let own_pid = self
            .winws_guard
            .lock()
            .await
            .as_ref()
            .and_then(|guard| guard.pid());
        platform::ensure_no_foreign_zapret(own_pid)
    }

    async fn stop_vpn_internal(&self) -> ZhubResult<()> {
        let mut guard = self.vpn_guard.lock().await;
        platform::stop_vpn_process(&mut guard)
    }

    fn prepare_zapret(&self) -> ZhubResult<ZapretStart> {
        let state = self.get_state();
        let raw = self.read_current_raw_config(None)?;
        let engine = self.strategy_engine_for(&state.active_strategy, &raw);
        let install = platform::detect_zapret_install_for_engine(&self.paths, engine);
        if !install.installed {
            let _ = self.mutate_and_persist(|st| st.zapret_install = install);
            return Err(ZhubError::NotFound(format!("Install {engine} before enabling Zapret")));
        }
        let exclude = game_fixes::read_user_exclude_domains(&self.paths);
        game_fixes::apply_game_settings_to_disk(&self.paths, &state.game_settings, &state.custom_domains, &exclude)?;
        if engine == "zapret2" {
            zapret_config::compile_zapret2_args_with_options(
                &raw, &self.paths.lua_dir, &self.paths.lists_dir, &self.paths.fake_dir,
                cfg!(windows), &state.game_settings,
            )?;
            Ok(ZapretStart::V2(raw, state.game_settings))
        } else {
            let (cfg, _) = zapret_config::parse_config(&raw)?;
            zapret_config::validate_config(&cfg)?;
            let rendered = render_strategy_config(&cfg, &self.paths)?;
            Ok(ZapretStart::V1(cfg, rendered, state.active_strategy, state.game_settings))
        }
    }

    async fn prepare_vpn(&self, id: Option<&str>, mode: &str) -> ZhubResult<VpnStart> {
        let st = self.get_state();
        let combined = mode != "vpn";
        let mut profile = if mode == "zapret" { crate::combined::local_profile() } else {
            let secrets = self.secrets.read().expect("secrets lock");
            let pick = id.or(st.active_profile.as_deref()).or(st.combined_profile.as_deref());
            let selected = match pick {
                Some(id) => secrets.iter().find(|p| p.id == id),
                None => secrets.iter().find(|p| {
                    !combined
                        || match p.kind.as_str() {
                            "openvpn" => false,
                            "amneziawg" => p
                                .awg_config
                                .as_deref()
                                .and_then(crate::warp_relay::parse_awg_for_singbox)
                                .is_some(),
                            _ => true,
                        }
                }),
            };
            selected.cloned().ok_or_else(|| ZhubError::NotFound("Select a compatible VPN profile first".into()))?
        };
        vpn::validate_saved_native_profile(&profile)?;
        let awg_plan = if profile.kind == "amneziawg" {
            #[cfg(test)]
            let singbox_ok = self.test_singbox_for_native_awg;
            #[cfg(not(test))]
            let singbox_ok = platform::find_singbox(&self.paths).is_some();
            if singbox_ok {
                profile
                    .awg_config
                    .as_deref()
                    .and_then(crate::warp_relay::parse_awg_for_singbox)
            } else {
                None
            }
        } else {
            None
        };
        let (fallback, rules, domains) = crate::combined::effective(
            mode,
            &st.combined_default_route,
            &st.combined_rules,
            &st.domain_rules,
        );
        let is_native_only = profile.kind == "openvpn"
            || (profile.kind == "amneziawg" && awg_plan.is_none());
        if is_native_only {
            let ru = st.ui_prefs.language == "ru";
            let mut reasons = Vec::new();
            if combined {
                reasons.push(if ru { "совместный режим не поддерживается нативным профилем" } else { "combined mode is unsupported by this native profile" }.to_owned());
            }
            let full = profile.kind == "amneziawg" && profile.awg_config.as_deref()
                .is_some_and(|cfg| vpn::native_awg_has_full_routes(cfg.as_bytes()));
            let domain_direct = domains.iter().filter(|r| r.route == "direct").count();
            if domain_direct > 0 {
                let label = if ru { "домены «Напрямую»" } else { "Direct domain rules" };
                reasons.push(format!("{label}: {domain_direct}"));
            }
            let domain_other = domains.iter().filter(|r| r.route != "direct" && (!full || r.route != "vpn")).count();
            if domain_other > 0 {
                let label = if ru { "доменным правилам нужен профиль с явными полными маршрутами IPv4 и IPv6" } else { "domain rules require explicit full IPv4 and IPv6 profile routes" };
                reasons.push(format!("{label}: {domain_other}"));
            }
            if fallback == "direct" {
                reasons.push(if ru { "маршрут по умолчанию «Напрямую»" } else { "default route: Direct" }.to_owned());
            }
            let direct = rules.iter().filter(|r| r.route == "direct").count();
            if direct > 0 {
                let label = if ru { "приложения «Напрямую»" } else { "Direct app rules" };
                reasons.push(format!("{label}: {direct}"));
            }
            if !combined && (fallback != "vpn" && fallback != "direct"
                || rules.iter().any(|r| r.route != "vpn" && r.route != "direct"))
            {
                reasons.push(if ru { "неподдерживаемый сохранённый маршрут приложения" } else { "unsupported saved application route" }.to_owned());
            }
            if !reasons.is_empty() {
                let conflicts = reasons.join("; ");
                let reason = if ru {
                    format!("Этот нативный профиль не поддерживает выбранные настройки ({conflicts}). Откройте «Приложения»: там перечислены сохранённые исключения «Напрямую». Домены можно проверить во вкладке «Домены». Маршрут по умолчанию не меняет исключения. Выберите «Только VPN» с совместимыми правилами или совместимый профиль. Настройки не изменены.")
                } else {
                    format!("This native profile cannot apply the selected settings ({conflicts}). Review saved Direct exceptions in Apps and domain routing under Apps > Domains. Changing the default does not change saved overrides. Choose VPN-only with supported rules, or use a compatible profile. Your settings were not changed.")
                };
                return Err(ZhubError::Config(reason));
            }
        }
        #[cfg(not(test))]
        match profile.kind.as_str() {
            "amneziawg" if !combined && awg_plan.is_none() => {
                if platform::find_amneziawg(&self.paths).is_none() {
                    let text = if st.ui_prefs.language == "ru" { "Не найден нативный компонент AmneziaWG. Откройте VPN → Компоненты VPN и проверьте установку AmneziaWG." } else { "Native AmneziaWG not found. Open VPN > VPN components and check the AmneziaWG installation." };
                    return Err(ZhubError::NotFound(text.into()));
                }
            }
            "openvpn" if !combined => {
                if platform::find_openvpn(&self.paths).is_none() {
                    return Err(ZhubError::NotFound("OpenVPN is not installed".into()));
                }
            }
            _ if platform::find_singbox(&self.paths).is_none() => {
                // The binary may have been removed since startup. Notify the UI before teardown.
                if st.capabilities.singbox_found {
                    let caps = self.detect_capabilities_live();
                    self.emit_ephemeral(|state| state.capabilities = caps);
                }
                let text = if st.ui_prefs.language == "ru" { "Не найден sing-box. Откройте VPN → Компоненты VPN и проверьте установку sing-box." } else { "sing-box not found. Open VPN > VPN components and check the sing-box installation." };
                return Err(ZhubError::NotFound(text.into()));
            }
            _ => {}
        }
        if mode != "zapret" && profile.kind == "local-split" {
            return Err(ZhubError::Config("Invalid VPN profile".into()));
        }
        let awg_obf = if let Some(plan) = awg_plan {
            profile.kind = "wireguard".into();
            profile.endpoint = Some(plan.endpoint);
            Some(plan.obfuscation)
        } else {
            None
        };
        let mut scan_proxy = None;
        let mut live_routes = None;
        let masque = if profile.kind == "masque" {
            Some(crate::masque::prepare(&self.paths, &mut profile).await?)
        } else { None };
        let mut warp_relay = None;
        let (path, bytes, scope) = if matches!(profile.kind.as_str(), "openvpn" | "amneziawg") {
            let (path, bytes) = self.prepare_vpn_runtime_config(&profile, &rules, &fallback)?;
            (path, bytes, None)
        } else {
            // The fixed template only contains infrastructure rules. App routes live in
            // watched rule sets; inline process rules would shadow all future edits.
            let rules = crate::combined::validate(rules, &fallback)?;
            let (mut cfg, mut scope) = if combined {
                let (mut cfg, scope) = crate::combined::prepare(&profile, vec![], domains.clone(), &fallback).await?;
                scan_proxy = Some(crate::combined::add_scan_listener(&mut cfg)?);
                (cfg, Some(scope))
            } else {
                (crate::combined::vpn_only(&profile, vec![], domains.clone(), &fallback)?, None)
            };
            if let Some(tunnel) = &masque {
                tunnel.exclude(&mut cfg)?;
                if let Some(ref mut sc) = scope {
                    sc.add_peers(tunnel.peer_ips());
                }
            }
            #[cfg(test)]
            let use_native_awg = false;
            #[cfg(not(test))]
            let use_native_awg = platform::find_singbox(&self.paths)
                .is_some_and(|bin| platform::singbox_supports_native_awg(&bin));

            if let Some(ref obf) = awg_obf {
                if use_native_awg {
                    let peers = crate::warp_relay::attach_native_awg_to_singbox_config(&mut cfg, obf).await?;
                    if let Some(ref mut sc) = scope {
                        sc.add_peers(peers);
                    }
                } else {
                    let relay = crate::warp_relay::attach_awg_to_singbox_config(
                        &mut cfg,
                        obf,
                        profile.id.starts_with("warp-awg-"),
                    )
                    .await?;
                    if let Some(ref mut sc) = scope {
                        sc.add_peers(relay.peer_ips());
                    }
                    warp_relay = Some(relay);
                }
            } else if let Some(ref junk) = profile.awg_junk {
                if use_native_awg {
                    let obf: crate::warp_relay::AwgFullObfuscation = junk.clone().into();
                    let peers = crate::warp_relay::attach_native_awg_to_singbox_config(&mut cfg, &obf).await?;
                    if let Some(ref mut sc) = scope {
                        sc.add_peers(peers);
                    }
                } else {
                    let relay = crate::warp_relay::attach_to_singbox_config(&mut cfg, junk, profile.id.starts_with("warp-awg-")).await?;
                    if let Some(ref mut sc) = scope {
                        sc.add_peers(relay.peer_ips());
                    }
                    warp_relay = Some(relay);
                }
            }
            live_routes = Some(crate::live_routes::LiveRoutes::prepare(
                &self.paths, mode, &fallback, &rules, domains.len(), &mut cfg,
            ).await?);
            (self.paths.config_dir.join("sing-box.json"), serde_json::to_vec_pretty(&cfg)?, scope)
        };
        Ok(VpnStart {
            scan_proxy,
            id: profile.id.clone(), name: profile.name.clone(), kind: profile.kind.clone(),
            path, bytes: zeroize::Zeroizing::new(bytes), scope, live_routes,
            masque,
            _warp_relay: warp_relay,
            domains: st.domain_rules.clone(),
        })
    }

    fn scan_proxy(&self) -> Option<String> {
        self.running_vpn.read().expect("runtime lock").as_ref()?.scan_proxy.clone()
    }

    fn capture_scope(&self) -> Option<crate::combined::CaptureScope> {
        self.running_vpn.read().expect("runtime lock").as_ref().and_then(|v| v.scope.clone())
    }

    async fn launch_stack(&self, zapret: Option<&ZapretStart>, vpn: Option<&VpnStart>) -> ZhubResult<()> {
        if zapret.is_some() {
            self.ensure_no_foreign_zapret().await?;
        }
        if let Some(start) = zapret {
            let scope = vpn.and_then(|v| v.scope.as_ref());
            let mut guard = self.winws_guard.lock().await;
            *guard = match start {
                ZapretStart::V2(raw, settings) => {
                    platform::atomic_write_bytes(&self.current_zapret2_preset_path(), raw.as_bytes(), false)?;
                    if cfg!(test) { None } else {
                        platform::start_zapret2_scoped(&self.paths, raw, settings, scope)?
                    }
                }
                ZapretStart::V1(cfg, rendered, id, settings) => {
                    platform::atomic_write_bytes(&self.current_config_path(), rendered.as_bytes(), false)?;
                    if cfg!(test) { None } else {
                        platform::start_zapret_scoped(&self.paths, cfg, scope, Some((id, settings)))?
                    }
                }
            };
        }
        if let Some(start) = vpn {
            platform::atomic_write_bytes(&start.path, &start.bytes, true)?;
            *self.vpn_guard.lock().await = platform::start_vpn_process(&self.paths, &start.kind)?;
            #[cfg(not(test))]
            if start.path.ends_with("sing-box.json") && start.kind != "local-split" {
                self.verify_singbox_tunnel(&start.name).await?;
            }
        }
        // A component may exit after its own startup check while we wait
        // for its counterpart. Check the pair on both start and rollback.
        #[cfg(not(test))]
        if zapret.is_some() && vpn.is_some() {
            if let Some(name) = self.exited_component().await {
                return Err(ZhubError::Platform(format!("{name} exited during combined startup")));
            }
        }
        Ok(())
    }

    #[cfg(not(test))]
    async fn verify_singbox_tunnel(&self, profile_name: &str) -> ZhubResult<()> {
        // Wait for sing-box's local hub-check proxy (127.0.0.1:19876) to actually
        // bind before probing — Wintun on Windows and tun/auto_redirect nftables
        // on Linux frequently take 500–2500 ms to initialize.
        let bind_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut ready = false;
        while tokio::time::Instant::now() < bind_deadline {
            if self.vpn_guard.lock().await.as_mut().is_some_and(|p| p.exited()) {
                break;
            }
            if tokio::net::TcpStream::connect("127.0.0.1:19876").await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        let proxy = reqwest::Proxy::all("http://127.0.0.1:19876")
            .map_err(|e| ZhubError::Network(format!("hub-check proxy error: {e}")))?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|e| ZhubError::Network(format!("hub-check client error: {e}")))?;

        let probes = [
            "http://connectivitycheck.gstatic.com/generate_204",
            "https://www.gstatic.com/generate_204",
            "http://cp.cloudflare.com/generate_204",
        ];
        let mut last_err = if ready {
            String::new()
        } else {
            "local hub-check proxy 127.0.0.1:19876 did not become ready in 5s".to_string()
        };

        if ready {
            for attempt in 0..2 {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                for url in probes {
                    match client.head(url).send().await {
                        Ok(_) => return Ok(()),
                        Err(e) => {
                            let mut root: &dyn std::error::Error = &e;
                            while let Some(src) = root.source() {
                                root = src;
                            }
                            last_err = format!("{e}: {root}");
                        }
                    }
                }
            }
        }
        let log_hint = std::fs::read_to_string(self.paths.data_dir.join("sing-box.log"))
            .ok()
            .and_then(|txt| {
                txt.lines()
                    .rev()
                    .find(|l| l.contains("ERROR") || l.contains("FATAL"))
                    .map(|l| l.trim().to_string())
            });
        let ru = self.state.read().expect("state lock").ui_prefs.language == "ru";
        let detail = log_hint.unwrap_or(last_err);
        let msg = if ru {
            format!("Сервер «{profile_name}» не отвечает через туннель ({detail}). Выберите другой сервер.")
        } else {
            format!("VPN server '{profile_name}' did not respond through the tunnel ({detail}). Choose another server.")
        };
        Err(ZhubError::Network(msg))
    }

    async fn exited_component(&self) -> Option<&'static str> {
        if self.vpn_guard.lock().await.as_mut().is_none_or(|p| p.exited()) {
            Some("sing-box")
        } else if self.winws_guard.lock().await.as_mut().is_none_or(|p| p.exited()) {
            Some("Zapret")
        } else {
            None
        }
    }

    async fn reconcile_combined_session(&self) -> ZhubResult<()> {
        let Ok(_op) = self.op_lock.try_lock() else { return Ok(()) };
        // Keep the foreign-Zapret flag live even while ZHub protection is
        // off, so the tray/UI can show the conflict instead of offering to
        // start a second copy. Our own guard PID is excluded.
        let own_pid = self
            .winws_guard
            .lock()
            .await
            .as_ref()
            .and_then(|guard| guard.pid());
        let foreign_active = platform::has_foreign_zapret(own_pid);
        if self.state.read().expect("state lock").zapret_install.service_active != foreign_active {
            let _ = self.mutate_and_persist(|st| {
                st.zapret_install.service_active = foreign_active;
            });
        }
        let status = self.running_vpn.read().expect("runtime lock").as_ref()
            .and_then(|v|v.masque.as_ref()).map(|t| t.status().to_owned());
        if self.state.read().expect("state lock").masque_status != status {
            self.emit_ephemeral(|st| st.masque_status = status);
        }
        let mode = self.state.read().expect("state lock").mode.clone();
        if self.scan_proxy().is_none() && matches!(mode.as_str(), "vpn" | "zapret") {
            let exited = if mode == "vpn" {
                self.vpn_guard.lock().await.as_mut().is_some_and(|p| p.exited())
            } else {
                self.winws_guard.lock().await.as_mut().is_some_and(|p| p.exited())
            };
            if exited {
                *self.winws_guard.lock().await = None;
                *self.vpn_guard.lock().await = None;
                *self.running_vpn.write().expect("runtime lock") = None;
                self.mutate_and_persist(|st| {
                    clear_session(st);
                    st.busy.clear();
                    if mode == "vpn" {
                        mark_auto_fix_vpn_disconnected_in_state(st, now_unix_secs());
                    }
                    push_history(st, "mode", format!("{mode} process exited"), false);
                })?;
            }
            return Ok(());
        }
        self.reconcile_combined_unlocked().await.map(|_| ())
    }

    /// Caller holds op_lock. Return the component name if this operation stopped a broken session.
    async fn reconcile_combined_unlocked(&self) -> ZhubResult<Option<&'static str>> {
        if self.scan_proxy().is_none() && self.state.read().expect("state lock").mode != "combined" {
            return Ok(None);
        }
        let Some(name) = self.exited_component().await else { return Ok(None) };
        let restore_zapret = name == "sing-box" && {
            let st = self.state.read().expect("state lock");
            st.zapret_active && st.mode == "combined"
        };
        *self.winws_guard.lock().await = None;
        *self.vpn_guard.lock().await = None;
        *self.running_vpn.write().expect("runtime lock") = None;
        self.mutate_and_persist(|st| {
            clear_session(st);
            st.busy.clear();
            if name != "Zapret" {
                mark_auto_fix_vpn_disconnected_in_state(st, now_unix_secs());
            }
            push_history(st, "mode", format!("Combined mode stopped: {name} exited"), false);
        })?;
        // A combined WinDivert filter is scoped to the tunnel. Rebuild it
        // for standalone mode, retaining any required direct exceptions.
        if restore_zapret {
            let restored = self.switch_unlocked("zapret", None).await.is_ok();
            self.mutate_and_persist(|st| {
                let detail = if restored {
                    "VPN exited, Zapret restored without VPN"
                } else {
                    "VPN exited, failed to restore Zapret"
                };
                push_history(st, "mode", detail, false);
            })?;
        }
        Ok(Some(name))
    }

    // Probes hold op_lock to keep their route stable. While holding it they
    // must perform the same liveness checks as the background watchdog.
    async fn probe_while_locked(&self, items: &[ServiceCatalogItem]) -> ZhubResult<HashMap<String, Vec<ProbeResult>>> {
        self.probe_services_while_locked(items, self.scan_proxy()).await
    }

    async fn probe_services_while_locked(
        &self,
        items: &[ServiceCatalogItem],
        proxy: Option<String>,
    ) -> ZhubResult<HashMap<String, Vec<ProbeResult>>> {
        let probes = probe::probe_services_parallel(items, proxy.as_deref());
        if self.scan_proxy().is_none() && self.state.read().expect("state lock").mode != "combined" {
            return Ok(probes.await);
        }
        tokio::pin!(probes);
        loop {
            let result = tokio::select! {
                result = &mut probes => Some(result),
                _ = tokio::time::sleep(Duration::from_secs(1)) => None,
            };
            if let Some(name) = self.reconcile_combined_unlocked().await? {
                return Err(ZhubError::Platform(format!("Combined mode stopped: {name} exited")));
            }
            if let Some(result) = result { return Ok(result); }
        }
    }

    async fn stop_stack(&self) -> ZhubResult<()> {
        self.stop_zapret_internal().await?;
        self.stop_vpn_internal().await?;
        *self.running_vpn.write().expect("runtime lock") = None;
        Ok(())
    }

    /// Caller holds op_lock. Prepare before teardown and retain the exact running
    /// VPN config for rollback, including any not-yet-applied routing changes.
    async fn switch_unlocked(&self, mode: &str, id: Option<&str>) -> ZhubResult<AppState> {
        if mode == "off" {
            self.stop_stack().await?;
            return self.mutate_and_persist(|st| {
                clear_session(st);
                push_history(st, "mode", "Protection turned off", true);
            });
        }
        // A known-bad settings/profile store cannot publish the new session.
        // Reject activation before staging any config or installing a runtime;
        // the off branch above must still tear down an already-owned runtime.
        self.require_profile_store_ready()?;
        let prev = self.get_state();
        // A standalone Zapret session must survive a broken or unavailable
        // VPN runtime. Only a Direct exception requires local app routing.
        let local_split = mode == "zapret";
        let needs_direct = prev.combined_default_route == "direct"
            || prev.domain_rules.iter().any(|r| r.route == "direct")
            || prev.combined_rules.iter().any(|r| r.route == "direct");
        let vpn = if matches!(mode, "vpn" | "combined") || (local_split && needs_direct) {
            Some(Arc::new(self.prepare_vpn(id, mode).await?))
        } else { None };
        let needs_zapret = matches!(mode, "zapret" | "combined");
        let zapret = if needs_zapret {
            Some(self.prepare_zapret()?)
        } else { None };
        let previous_vpn = self.running_vpn.read().expect("runtime lock").clone();
        let previous_zapret = if prev.zapret_active && !needs_zapret {
            self.prepare_zapret().ok()
        } else { None };
        self.stop_stack().await?;
        if let Err(err) = self.launch_stack(zapret.as_ref(), vpn.as_deref()).await {
            // Drop only the children of this attempt. Never start the old tunnel alongside a failed one.
            *self.winws_guard.lock().await = None;
            *self.vpn_guard.lock().await = None;
            let rollback_zapret = if prev.zapret_active { previous_zapret.as_ref().or(zapret.as_ref()) } else { None };
            let restored = prev.mode != "off"
                && (!prev.zapret_active || rollback_zapret.is_some())
                && (prev.active_profile.is_none() || previous_vpn.is_some())
                && self.launch_stack(rollback_zapret, previous_vpn.as_deref()).await.is_ok();
            if restored {
                *self.running_vpn.write().expect("runtime lock") = previous_vpn;
            } else {
                *self.winws_guard.lock().await = None;
                *self.vpn_guard.lock().await = None;
            }
            let _ = self.mutate_and_persist(|st| {
                if !restored {
                    clear_session(st);
                    if prev.active_profile.is_some() {
                        mark_auto_fix_vpn_disconnected_in_state(st, now_unix_secs());
                    }
                } else if st.tunnel_started_at.is_some() { st.tunnel_started_at = Some(now_unix_secs()); }
                let detail = if restored { "Start failed, previous mode restored" } else { "Start failed, protection off" };
                push_history(st, "mode", detail, false);
            });
            return Err(err);
        }
        *self.running_vpn.write().expect("runtime lock") = vpn.clone();
        let install = platform::detect_zapret_install_for_engine(&self.paths, &prev.zapret_engine);
        self.mutate_and_persist(|st| {
            st.mode = mode.into();
            st.last_mode = mode.into();
            st.boot_suppression = None;
            st.zapret_active = needs_zapret;
            st.zapret_install = install;
            st.masque_status = vpn.as_ref().and_then(|v| v.masque.as_ref()).map(|t| t.status().into());
            st.active_profile = vpn.as_ref().filter(|_| !local_split).map(|p| p.id.clone());
            st.tunnel_started_at = vpn.as_ref().filter(|p| p.path.ends_with("sing-box.json")).map(|_| now_unix_secs());
            st.combined_pending = false;
            if st.active_profile.is_some() {
                st.combined_profile.clone_from(&st.active_profile);
            }
            let detail = match &vpn {
                Some(_) if local_split => "Zapret started with application routing".into(),
                Some(p) if mode == "combined" => format!("Combined mode active ({})", p.name),
                Some(p) => format!("Connected VPN profile: {}", p.name),
                None => {
                    let name = st.strategies.iter().find(|s| s.id == st.active_strategy)
                        .map(|s| s.name.as_str()).unwrap_or(&st.active_strategy);
                    format!("Zapret started ({}, strategy: {name})", st.zapret_engine)
                }
            };
            push_history(st, if mode == "vpn" { "vpn" } else { "mode" }, detail, true);
        })
    }

    async fn apply_strategy_internal(&self, strategy_id: &str) -> ZhubResult<()> {
        let game_settings = self.state.read().expect("state lock").game_settings.clone();
        self.apply_strategy_prepared(strategy_id, &game_settings, None)
            .await
    }

    /// Applies a strategy, optionally reusing hoisted game-settings disk sync and
    /// pre-checked `(v2_installed, v1_installed)` flags during failover scanning to
    /// eliminate ~400-700ms of redundant disk writes & process checks per candidate.
    async fn apply_strategy_prepared(
        &self,
        strategy_id: &str,
        game_settings: &GameSettings,
        hoisted_install: Option<(bool, bool)>,
    ) -> ZhubResult<()> {
        let raw = catalog::read_strategy_text(strategy_id, Some(&self.paths.custom_strategies_dir))?;
        let engine = self.strategy_engine_for(strategy_id, &raw);
        self.ensure_no_foreign_zapret().await?;

        if hoisted_install.is_none() {
            let custom_domains = self.state.read().expect("state lock").custom_domains.clone();
            let exclude_domains = platform::read_hostlist_file(
                &self.paths.lists_dir.join("zapret-hosts-user-exclude.txt"),
            );
            game_fixes::apply_game_settings_to_disk(
                &self.paths,
                game_settings,
                &custom_domains,
                &exclude_domains,
            )?;
        }

        if engine == "zapret2" {
            let v2_installed = match hoisted_install {
                Some((v2, _)) => v2,
                None => platform::detect_zapret_install_for_engine(&self.paths, "zapret2").v2_installed,
            };
            if !v2_installed {
                return Err(ZhubError::Platform(
                    "Zapret 2 is not installed. Install official Zapret 2 before running Zapret 2 strategies."
                        .to_string(),
                ));
            }
            platform::atomic_write_bytes(
                &self.current_zapret2_preset_path(),
                raw.as_bytes(),
                false,
            )?;
            let mut guard = self.winws_guard.lock().await;
            platform::stop_zapret_process(&mut guard, &self.paths)?;
            *guard = platform::start_zapret2_scoped(
                &self.paths,
                &raw,
                game_settings,
                self.capture_scope().as_ref(),
            )?;
            return Ok(());
        }

        let v1_installed = match hoisted_install {
            Some((_, v1)) => v1,
            None => platform::detect_zapret_install_for_engine(&self.paths, "zapret1").v1_installed,
        };
        if !v1_installed {
            return Err(ZhubError::Platform(
                "Zapret v1 is not installed. Install official Zapret before running Zapret v1 strategies."
                    .to_string(),
            ));
        }

        let live_existing = std::fs::read_to_string(self.current_config_path()).unwrap_or_default();
        let prepared = catalog::prepare_strategy_text(&raw, &live_existing);
        let (cfg, _) = zapret_config::parse_config(&prepared)?;
        zapret_config::validate_config(&cfg)?;

        let rendered = render_strategy_config(&cfg, &self.paths)?;
        platform::atomic_write_bytes(&self.current_config_path(), rendered.as_bytes(), false)?;

        let mut guard = self.winws_guard.lock().await;
        platform::stop_zapret_process(&mut guard, &self.paths)?;
        *guard = platform::start_zapret_scoped(&self.paths, &cfg, self.capture_scope().as_ref(), Some((strategy_id, game_settings)))?;
        Ok(())
    }

    pub async fn set_mode(&self, mode: String) -> ZhubResult<AppState> {
        let mode = mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "zapret" | "vpn" | "combined" | "off") {
            return Err(ZhubError::validation("mode", "expected zapret, vpn, combined or off"));
        }
        let _op = self.op_lock.lock().await;
        let state = self.switch_unlocked(&mode, None).await?;
        if mode == "off" {
            // An explicit manual off suppresses the boot rise and auto-fix
            // until the next boot or a manual enable.
            return self.mutate_and_persist(|st| {
                st.boot_suppression = Some(BootSuppression {
                    boot_id: current_boot_id(),
                    manual_off: true,
                });
            });
        }
        Ok(state)
    }

    /// Shutdown cleanup is not a manual off: it must not suppress the boot
    /// rise after a daemon restart or the next system boot.
    pub async fn stop_for_shutdown(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let _ = crate::twitch_1080p::remove_hosts_entry();
        self.switch_unlocked("off", None).await
    }

    fn prepare_vpn_runtime_config(
        &self,
        profile: &VpnProfileSecret,
        rules: &[AppRouteRule],
        default_route: &str,
    ) -> ZhubResult<(std::path::PathBuf, Vec<u8>)> {
        if profile.kind.eq_ignore_ascii_case("amneziawg") {
            let cfg = profile
                .awg_config
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ZhubError::Config("AmneziaWG profile is missing config".to_string())
                })?;
            let path = self.paths.config_dir.join("zhub-awg.conf");
            Ok((path, cfg.as_bytes().to_vec()))
        } else if profile.kind.eq_ignore_ascii_case("openvpn") {
            let cfg = profile
                .ovpn_config
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ZhubError::Config("OpenVPN profile is missing config".to_string())
                })?;
            let path = self.paths.config_dir.join("openvpn.ovpn");
            Ok((path, cfg.as_bytes().to_vec()))
        } else {
            let sb = vpn::build_singbox_config(profile, rules, None, default_route)?;
            let bytes = serde_json::to_vec_pretty(&sb)?;
            let path = self.paths.config_dir.join("sing-box.json");
            Ok((path, bytes))
        }
    }

    #[cfg(windows)]
    pub async fn install_vpn_component(&self, id: &str) -> Result<AppState, String> {
        let _op = self.op_lock.lock().await;
        let st = self.get_state();
        if st.profiles.iter().any(|p| Some(&p.id) == st.active_profile.as_ref() && p.kind == id) {
            return Err("Disconnect the active VPN before updating its component".into());
        }
        crate::components::install(id).await?;
        let caps = self.detect_capabilities_live();
        let found = match id {
            "amneziawg" => caps.amneziawg_found,
            "openvpn" => caps.openvpn_found,
            _ => false,
        };
        let state = self.emit_ephemeral(|st| st.capabilities = caps);
        if !found {
            return Err(format!("{id} executable missing after installation"));
        }
        Ok(state)
    }

    pub fn refresh_vpn_components(&self) -> AppState {
        let caps = self.detect_capabilities_live();
        self.emit_ephemeral(|st| st.capabilities = caps)
    }

    pub async fn uninstall_amneziawg(&self) -> Result<AppState, String> {
        let _op = self.op_lock.lock().await;
        if self
            .running_vpn
            .read()
            .expect("runtime lock")
            .as_ref()
            .is_some_and(|r| r.kind == "amneziawg")
        {
            return Err("Disconnect the active native AmneziaWG tunnel before uninstalling AmneziaWG".into());
        }
        crate::components::uninstall_amneziawg().await?;
        let caps = self.detect_capabilities_live();
        Ok(self.emit_ephemeral(|st| st.capabilities = caps))
    }

    fn detect_capabilities_live(&self) -> Capabilities {
        let mut caps = platform::detect_capabilities(&self.paths);
        caps.firewall_backend = crate::linux_fw::detect_firewall_backend();
        caps
    }

    pub fn clear_history(&self) -> ZhubResult<AppState> {
        self.mutate_and_persist(|st| {
            st.history.clear();
        })
    }

    pub fn update_settings(&self, patch: SettingsPatch) -> ZhubResult<AppState> {
        self.require_profile_store_ready()?;
        let mut schedule_touched = false;
        let custom_domains_updated = patch.custom_domains.clone();
        let normalized_watchlist = match patch.watchlist.clone() {
            Some(entries) => {
                let catalog_items = self.state.read().expect("state lock").catalog.clone();
                Some(normalize_watchlist(entries, &catalog_items)?)
            }
            None => None,
        };

        let requested_engine = if let Some(ref raw_engine) = patch.zapret_engine {
            let norm = raw_engine.trim().to_ascii_lowercase();
            if norm != "zapret2" && norm != "zapret1" {
                return Err(ZhubError::validation(
                    "zapret_engine",
                    format!("unsupported zapret_engine '{raw_engine}'; expected 'zapret2' or 'zapret1'"),
                ));
            }
            Some(norm)
        } else {
            None
        };

        let (autostart_changed, target_autostart, target_minimized, engine_changed) = {
            let st = self.state.read().expect("state lock");
            let new_auto = patch.autostart.unwrap_or(st.autostart);
            let new_min = patch.start_minimized.unwrap_or(st.start_minimized);
            let eng_changed = requested_engine
                .as_deref()
                .map(|e| e != st.zapret_engine)
                .unwrap_or(false);
            (
                new_auto != st.autostart || new_min != st.start_minimized,
                new_auto,
                new_min,
                eng_changed,
            )
        };

        let startup_id = patch.startup_vpn_profile.as_deref().filter(|id| !id.is_empty());
        // Verify a requested startup ID before applying any other settings, and keep it valid
        // until the patch is committed. Clearing it and unrelated settings need no profile lock.
        let _settings_op = if engine_changed || startup_id.is_some() {
            let lock = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
            if engine_changed {
                self.require_combined_off()?;
            }
            if let Some(id) = startup_id {
                if !self.secrets.read().expect("secrets lock").iter().any(|p| p.id == id) {
                    return Err(ZhubError::validation("startup_vpn_profile", "Selected VPN profile no longer exists"));
                }
            }
            Some(lock)
        } else { None };

        let refreshed_engine_install = requested_engine
            .as_deref()
            .filter(|_| engine_changed)
            .map(|eng| platform::detect_zapret_install_for_engine(&self.paths, eng));

        #[cfg(not(test))]
        if autostart_changed {
            platform::set_autostart(target_autostart, target_minimized)?;
        }
        #[cfg(test)]
        let _ = target_minimized;

        let snapshot = self.mutate_and_persist(|st| {
            if let Some(auto_check) = patch.auto_check {
                st.auto_check = auto_check;
                schedule_touched = true;
            }
            if let Some(interval) = patch.check_interval_minutes {
                st.check_interval_minutes = clamp_interval(interval);
                schedule_touched = true;
            }
            if let Some(auto_strategy) = patch.auto_strategy {
                st.auto_strategy = auto_strategy;
            }
            if let Some(notifications) = patch.notifications {
                st.notifications = notifications;
            }
            if let Some(simple_mode) = patch.simple_mode {
                st.simple_mode = simple_mode;
            }
            if let Some(id) = patch.startup_vpn_profile {
                st.startup_vpn_profile = id;
            }
            if let Some(hosts) = patch.site_hosts {
                st.site_hosts = hosts;
            }
            if let Some(zapret_on_boot) = patch.zapret_on_boot {
                st.zapret_on_boot = zapret_on_boot;
            }
            if let Some(auto_fix_sites) = patch.auto_fix_sites {
                st.auto_fix_sites = auto_fix_sites;
            }
            if let Some(autostart) = patch.autostart {
                st.autostart = autostart;
            }
            if let Some(start_minimized) = patch.start_minimized {
                st.start_minimized = start_minimized;
            }
            if autostart_changed {
                st.autostart_report = platform::autostart_report();
            }
            if let Some(close_to_tray) = patch.close_to_tray {
                st.close_to_tray = close_to_tray;
            }
            if let Some(minimize_to_tray) = patch.minimize_to_tray {
                st.minimize_to_tray = minimize_to_tray;
            }
            if let Some(monitored) = patch.monitored_services {
                st.monitored_services = dedup_strings(monitored);
            }
            if let Some(fav_services) = patch.favorite_services {
                st.favorite_services = dedup_strings(fav_services);
            }
            if let Some(fav_strategies) = patch.favorite_strategies {
                st.favorite_strategies = dedup_strings(fav_strategies);
            }
            if let Some(domains) = patch.custom_domains {
                st.custom_domains = dedup_strings(domains);
            }
            if let Some(watchlist) = normalized_watchlist {
                st.watchlist = watchlist;
            }

            if let (Some(new_engine), Some(new_install)) =
                (requested_engine.clone(), refreshed_engine_install.clone())
            {
                st.zapret_engine = new_engine.clone();
                st.zapret_install = new_install.clone();

                // Mirror active engine metadata into updates.zapret_* fields
                if new_engine == "zapret2" {
                    st.updates.zapret_installed = new_install
                        .v2_version
                        .clone()
                        .or_else(|| st.updates.zapret2_installed.clone());
                    st.updates.zapret_latest = st.updates.zapret2_latest.clone();
                    st.updates.zapret_update_available = st.updates.zapret2_update_available;
                    st.updates.zapret_release_url = st.updates.zapret2_release_url.clone();
                } else {
                    st.updates.zapret_installed = new_install.v1_version.clone();
                    st.updates.zapret_update_available = false;
                    st.updates.zapret_release_url =
                        "https://github.com/bol-van/zapret/releases".to_string();
                }

                let active_belongs_to_engine = st
                    .strategies
                    .iter()
                    .find(|s| s.id == st.active_strategy)
                    .map(|s| s.engine == new_engine)
                    .unwrap_or(false);
                if !active_belongs_to_engine {
                    if let Some(best_id) = best_or_default_strategy_for_engine(
                        &st.strategies,
                        &st.ratings,
                        &new_engine,
                    ) {
                        st.active_strategy = best_id;
                    }
                }

                push_history(
                    st,
                    "config",
                    format!("Switched DPI engine to {new_engine}"),
                    true,
                );
            }

            if autostart_changed {
                push_history(
                    st,
                    "settings",
                    if target_autostart {
                        "Autostart enabled"
                    } else {
                        "Autostart disabled"
                    },
                    true,
                );
            }

            // Immediately sync next_check_at with current auto_check & interval.
            if schedule_touched {
                st.next_check_at = if st.auto_check {
                    Some(
                        now_unix_secs()
                            .saturating_add(u64::from(st.check_interval_minutes) * 60),
                    )
                } else {
                    None
                };
            }
        })?;

        if let Some(domains) = custom_domains_updated {
            let game_settings = self.state.read().expect("state lock").game_settings.clone();
            let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
            if let Err(err) = game_fixes::apply_game_settings_to_disk(
                &self.paths,
                &game_settings,
                &domains,
                &exclude_domains,
            ) {
                tracing::warn!("failed to sync custom domains to disk: {err}");
            }
        }

        if schedule_touched {
            self.schedule_notify.notify_one();
        }

        Ok(snapshot)
    }

    pub fn update_ui_prefs(&self, patch: UiPrefsPatch) -> ZhubResult<AppState> {
        if let Some(lang) = patch.language.as_deref() {
            if !matches!(lang, "ru" | "en") {
                return Err(ZhubError::validation("language", "expected ru or en"));
            }
        }
        self.require_profile_store_ready()?;
        let system_theme = theme::detect_system_theme();
        // These are unapplied preferences until the save succeeds. Serialize with
        // other saves before taking the state lock, just as persist_state does.
        let snapshot = {
            let _save = self.save_lock.lock().expect("save lock");
            let mut current = self.state.write().expect("state lock");
            let mut st = current.clone();
            if let Some(lang) = patch.language {
                st.ui_prefs.language = lang;
            }
            if let Some(mode) = patch.theme_mode {
                st.ui_prefs.theme_mode = mode;
            }
            if let Some(source) = patch.accent_source {
                st.ui_prefs.accent_source = source;
            }
            if let Some(accent) = patch.custom_accent {
                st.ui_prefs.custom_accent = accent;
            }
            if let Some(effect) = patch.effect_mode {
                st.ui_prefs.effect_mode = effect;
            }
            st.detected_theme = theme::resolve_theme(&st.ui_prefs, &system_theme);
            normalize_site_state(&mut st);
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
            st.revision = st.revision.saturating_add(1);
            let bytes = serde_json::to_vec_pretty(&PersistedState::from_app_state(&st))?;
            platform::atomic_write_bytes(&self.paths.state_file, &bytes, true)?;
            *current = st.clone();
            st
        };
        let _ = self.events.send(AppEvent::StateChanged(snapshot.clone()));
        Ok(snapshot)
    }

    pub fn refresh_system_theme(&self) -> ZhubResult<AppState> {
        let system_theme = theme::detect_system_theme();
        self.mutate_and_persist(|st| {
            st.detected_theme = theme::resolve_theme(&st.ui_prefs, &system_theme);
        })
    }

    pub async fn run_check(
        &self,
        services: Option<Vec<String>>,
        failed_only: bool,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;

        let is_full_monitored_check = services.as_ref().map(|s| s.is_empty()).unwrap_or(true) && !failed_only;
        let (target_items, fav_services, watch_entries, catalog_items, auto_fix_sites): (
            Vec<ServiceCatalogItem>,
            Vec<String>,
            Vec<WatchEntry>,
            Vec<ServiceCatalogItem>,
            bool,
        ) = {
            let st = self.state.read().expect("state lock");
            let requested: Vec<String> = match services {
                Some(list) if !list.is_empty() => list,
                _ if !st.monitored_services.is_empty() => st.monitored_services.clone(),
                _ => st.catalog.iter().map(|c| c.id.clone()).collect(),
            };
            let req_set: HashSet<String> = requested.into_iter().collect();
            let items = st
                .catalog
                .iter()
                .filter(|item| req_set.contains(&item.id))
                .filter(|item| {
                    if !failed_only {
                        return true;
                    }
                    match st.results.get(&item.id) {
                        Some(probes) if !probes.is_empty() => !engine::service_is_healthy(probes),
                        _ => true,
                    }
                })
                .cloned()
                .collect();
            (
                items,
                st.favorite_services.clone(),
                st.watchlist.clone(),
                st.catalog.clone(),
                st.auto_fix_sites,
            )
        };

        self.emit_ephemeral(|st| {
            st.busy = "check".to_string();
        });

        let probed = match self.probe_services_while_locked(&target_items, None).await {
            Ok(res) => res,
            Err(err) => {
                self.emit_ephemeral(|st| {
                    if st.busy == "check" {
                        st.busy.clear();
                    }
                });
                return Err(err);
            }
        };
        let mut observations = Vec::new();
        if is_full_monitored_check && auto_fix_sites {
            let target_ids: HashSet<&str> =
                target_items.iter().map(|item| item.id.as_str()).collect();
            let mut watch_items = Vec::new();
            let mut watch_keys = Vec::new();
            for entry in &watch_entries {
                if entry.excluded || entry.pinned_route.is_some() {
                    continue;
                }
                if entry
                    .catalog_id
                    .as_deref()
                    .map(|id| target_ids.contains(id))
                    .unwrap_or(false)
                {
                    continue;
                }
                let domain = watch_entry_domain(entry, &catalog_items);
                let item = if let Some(catalog_id) = entry.catalog_id.as_deref() {
                    match catalog_items.iter().find(|item| item.id == catalog_id) {
                        Some(item) => item.clone(),
                        None => continue,
                    }
                } else {
                    ServiceCatalogItem {
                        id: entry.id.clone(),
                        name: entry.label.clone(),
                        domains: vec![domain.clone()],
                        checks: vec![entry.url.clone()],
                        source: "watchlist".to_string(),
                        default_monitor: false,
                        supports_udp: false,
                        supports_cdn: false,
                    }
                };
                watch_keys.push((entry.id.clone(), domain, item.id.clone()));
                watch_items.push(item);
            }
            let watch_probed = if watch_items.is_empty() {
                HashMap::new()
            } else {
                match self.probe_services_while_locked(&watch_items, None).await {
                    Ok(res) => res,
                    Err(err) => {
                        self.emit_ephemeral(|st| {
                            if st.busy == "check" {
                                st.busy.clear();
                            }
                        });
                        return Err(err);
                    }
                }
            };
            let reachable = probed
                .values()
                .chain(watch_probed.values())
                .flatten()
                .any(|result| result.ok && !probe::probe_is_plain_http_error(result));
            let control = if reachable {
                ProbeResult {
                    service_id: "control".to_string(),
                    ok: true,
                    status: Some(204),
                    ..Default::default()
                }
            } else {
                probe::probe_control_via(None).await
            };
            for item in &target_items {
                if !watch_entries.iter().any(|entry| {
                    !entry.excluded && entry.pinned_route.is_none()
                        && entry.catalog_id.as_deref() == Some(item.id.as_str())
                }) { continue; }
                observations.push(SiteObservation {
                    watch_id: format!("catalog:{}", item.id),
                    domain: item.domains.first().cloned().unwrap_or_default(),
                    results: probed.get(&item.id).cloned().unwrap_or_default(),
                    control: control.clone(),
                });
            }
            for (watch_id, domain, key) in watch_keys {
                observations.push(SiteObservation {
                    watch_id,
                    domain,
                    results: watch_probed.get(&key).cloned().unwrap_or_default(),
                    control: control.clone(),
                });
            }
        }
        let now = now_unix_secs();

        let check_rating = engine::score_results(&probed, &fav_services);
        let ok_services = check_rating.ok as usize;
        let total_services = check_rating.total as usize;
        let avg_ms = check_rating.avg_ms;

        self.mutate_and_persist(|st| {
            for (svc_id, res) in probed {
                st.results.insert(svc_id, res);
            }
            st.checked_at = Some(now);
            st.busy = String::new();
            let accelerated = if is_full_monitored_check && auto_fix_sites {
                apply_site_observations(st, observations, now)
            } else {
                false
            };
            if st.auto_check {
                st.next_check_at = Some(site_next_check_at(
                    now,
                    st.check_interval_minutes,
                    accelerated,
                ));
            }

            // Keep active Zapret strategy rating synchronized with live monitored probe results
            if st.mode == "zapret" && st.zapret_active && !st.active_strategy.is_empty() {
                let mon_ids: Vec<String> = if st.monitored_services.is_empty() {
                    st.catalog.iter().map(|c| c.id.clone()).collect()
                } else {
                    st.monitored_services.clone()
                };
                if !mon_ids.is_empty() && mon_ids.iter().all(|id| st.results.contains_key(id)) {
                    let monitored_results: HashMap<String, Vec<ProbeResult>> = mon_ids
                        .iter()
                        .filter_map(|id| st.results.get(id).map(|v| (id.clone(), v.clone())))
                        .collect();
                    let synced = engine::score_results(&monitored_results, &st.favorite_services);
                    st.ratings.insert(st.active_strategy.clone(), synced);
                }
            }

            if is_full_monitored_check && total_services > 0 {
                push_stability_sample(st, ok_services as u32, total_services as u32, avg_ms);
            }
            push_history(
                st,
                "check",
                format!("Checked {total_services} services ({ok_services} reachable)"),
                ok_services == total_services,
            );
        })
    }


    fn record_auto_fix_decisions(
        &self,
        decisions: Vec<SiteFixDecision>,
        histories: Vec<(String, bool)>,
    ) -> ZhubResult<AppState> {
        let now = now_unix_secs();
        let history_decisions = decisions.clone();
        self.mutate_and_persist(|st| {
            for decision in decisions {
                if let Some(existing) = st
                    .site_fix_decisions
                    .iter_mut()
                    .find(|existing| existing.watch_id == decision.watch_id)
                {
                    *existing = decision;
                } else {
                    st.site_fix_decisions.push(decision);
                }
            }
            st.site_fix_decisions
                .sort_by(|a, b| a.watch_id.cmp(&b.watch_id));
            if st.auto_check {
                let candidate = st
                    .site_fix_decisions
                    .iter()
                    .filter_map(|decision| {
                        decision.next_recheck_at.or(decision.cooldown_until)
                    })
                    .filter(|at| *at > now)
                    .min();
                if let Some(candidate) = candidate {
                    let normal =
                        site_next_check_at(now, st.check_interval_minutes, false);
                    st.next_check_at = Some(match st.next_check_at {
                        Some(existing) => existing.min(candidate),
                        None => candidate.min(normal),
                    });
                }
            }
            for (detail, ok) in histories.into_iter().rev() {
                let decision = history_decisions
                    .iter()
                    .find(|decision| detail.contains(&decision.domain))
                    .cloned();
                push_history(st, "auto_fix", detail, ok);
                if let (Some(decision), Some(entry)) = (decision, st.history.first_mut()) {
                    entry.watch_id = Some(decision.watch_id);
                    entry.domain = Some(decision.domain);
                    entry.route = decision.route;
                }
            }
        })
    }

    fn auto_fix_profile_id(
        &self,
        state: &AppState,
        preferred: Option<&str>,
    ) -> Option<String> {
        let profiles: Vec<(String, String)> = self
            .secrets
            .read()
            .expect("secrets lock")
            .iter()
            .filter(|profile| profile.outbound.is_some() || profile.endpoint.is_some())
            .map(|profile| (profile.id.clone(), profile.kind.clone()))
            .collect();
        if let Some(preferred) = preferred {
            if profiles.iter().any(|(id, kind)| {
                id == preferred && auto_fix_profile_suitable(kind)
            }) {
                return Some(preferred.to_string());
            }
        }
        choose_auto_fix_profile_id(
            state.active_profile.as_deref(),
            state.combined_profile.as_deref(),
            state.combined_profile.as_deref(),
            &profiles,
        )
    }

    /// Caller holds op_lock. Applies domain-route changes, restarts the
    /// stack when needed, then verifies targets on the real system route.
    async fn apply_and_verify_auto_fix_route(
        &self,
        targets: &[AutoFixTarget],
        desired: AutoFixDesiredRoute,
        profile_id: Option<&str>,
    ) -> AutoFixRoutePhase {
        let state = self.get_state();
        let desired_rule: Option<&str> = match desired {
            AutoFixDesiredRoute::Default => None,
            AutoFixDesiredRoute::Zapret
                if state.mode == "zapret"
                    || (state.mode == "combined"
                        && state.combined_default_route == "zapret") =>
            {
                None
            }
            AutoFixDesiredRoute::Zapret => Some("zapret"),
            AutoFixDesiredRoute::Vpn
                if state.mode == "combined"
                    && state.combined_default_route == "vpn" =>
            {
                None
            }
            AutoFixDesiredRoute::Vpn => Some("vpn"),
        };
        let desired_label: &str = match desired {
            AutoFixDesiredRoute::Zapret => "zapret",
            AutoFixDesiredRoute::Vpn => "vpn",
            AutoFixDesiredRoute::Default => {
                if state.mode == "zapret" {
                    "zapret"
                } else {
                    state.combined_default_route.as_str()
                }
            }
        };

        let mut changes: Vec<(String, Option<String>)> = Vec::new();
        let mut pinned: Vec<String> = Vec::new();
        for target in targets {
            if let Some(existing) = state
                .domain_rules
                .iter()
                .find(|rule| rule.domain_suffix == target.domain)
            {
                if existing.source != "auto_fix" {
                    if existing.route != desired_label {
                        pinned.push(target.watch_id.clone());
                    }
                    continue;
                }
                if desired_rule == Some(existing.route.as_str()) {
                    continue;
                }
                changes.push((
                    target.domain.clone(),
                    desired_rule.map(str::to_string),
                ));
            } else if let Some(route) = desired_rule {
                changes.push((target.domain.clone(), Some(route.to_string())));
            }
        }

        let active_targets: Vec<&AutoFixTarget> = targets
            .iter()
            .filter(|target| !pinned.contains(&target.watch_id))
            .collect();
        let needs_switch_without_changes =
            (state.mode == "off" && desired == AutoFixDesiredRoute::Vpn)
                || (state.mode == "vpn" && desired == AutoFixDesiredRoute::Zapret);
        let mut error: Option<String> = None;

        if !changes.is_empty() || needs_switch_without_changes {
            let needs_combined = state.mode == "combined"
                || needs_switch_without_changes
                || changes
                    .iter()
                    .any(|(_, route)| route.as_deref() == Some("vpn"));
            let switch_profile = profile_id
                .map(str::to_string)
                .or_else(|| state.active_profile.clone())
                .or_else(|| state.combined_profile.clone());
            if needs_combined && switch_profile.is_none() {
                error = Some("No suitable VPN profile selected".to_string());
            } else {
                if !changes.is_empty() {
                    let mut rules = state.domain_rules.clone();
                    for (domain, route) in &changes {
                        rules.retain(|rule| {
                            !(rule.domain_suffix == *domain
                                && rule.source == "auto_fix")
                        });
                        if let Some(route) = route {
                            rules.push(DomainRouteRule {
                                domain_suffix: domain.clone(),
                                route: route.clone(),
                                source: "auto_fix".to_string(),
                            });
                        }
                    }
                    match crate::combined::validate_domain_rules(rules) {
                        Ok(rules) => {
                            if let Err(err) = self.mutate_and_persist(|st| {
                                st.domain_rules = rules;
                                if st.mode != "off" {
                                    st.combined_pending = true;
                                }
                            }) {
                                error = Some(err.to_string());
                            }
                        }
                        Err(err) => error = Some(err.to_string()),
                    }
                }
                if error.is_none() {
                    let switch_res = if needs_combined {
                        self.switch_unlocked("combined", switch_profile.as_deref())
                            .await
                            .map(|_| ())
                    } else if state.mode == "zapret" && self.scan_proxy().is_some() {
                        self.switch_unlocked("zapret", None).await.map(|_| ())
                    } else {
                        Ok(())
                    };
                    if let Err(err) = switch_res {
                        error = Some(err.to_string());
                    }
                }
            }
        }

        if let Some(error) = error {
            return AutoFixRoutePhase {
                pinned,
                error: Some(error),
                ..Default::default()
            };
        }

        let items: Vec<ServiceCatalogItem> = active_targets
            .iter()
            .map(|target| target.item.clone())
            .collect();
        let probed = probe::probe_services_parallel(&items, None).await;
        let mut verified = Vec::new();
        for target in active_targets {
            if probed
                .get(&target.item.id)
                .is_some_and(|results| site_results_reachable(results))
            {
                verified.push(target.watch_id.clone());
            }
        }
        AutoFixRoutePhase {
            verified,
            pinned,
            error: None,
        }
    }

    /// Caller holds op_lock.
    async fn run_auto_fix_strategy_trial(
        &self,
        targets: &[AutoFixTarget],
        monitored: &[ServiceCatalogItem],
        baseline: &HashMap<String, Vec<ProbeResult>>,
    ) -> ZhubResult<engine::AutoFixTrialOutcome> {
        let state = self.get_state();
        let prev_strategy = state.active_strategy.clone();
        let prev_raw = self.read_current_raw_config(None).unwrap_or_default();
        let strategies: Vec<StrategyItem> = state
            .strategies
            .iter()
            .filter(|strategy| strategy.engine == state.zapret_engine)
            .cloned()
            .collect();
        let mut services: Vec<ServiceCatalogItem> =
            targets.iter().map(|target| target.item.clone()).collect();
        services.extend(monitored.iter().cloned());
        let target_ids: Vec<String> =
            targets.iter().map(|target| target.item.id.clone()).collect();
        let monitored_ids: Vec<String> =
            monitored.iter().map(|item| item.id.clone()).collect();
        let favorite_services = target_ids.clone();
        let favorites = state.favorite_strategies.clone();
        let ratings = state.ratings.clone();

        let cancel = CancellationToken::new();
        *self.scan_cancel.lock().await = Some(cancel.clone());
        let expected_total = strategies.len().min(10) as u32;
        let started_at = now_unix_secs();
        self.emit_ephemeral(|st| {
            st.busy = "failover".to_string();
            st.scan = ScanProgress {
                running: true,
                done: 0,
                total: expected_total,
                current: String::new(),
                current_id: String::new(),
                started_at: Some(started_at),
                finished_at: None,
                phase: "control".to_string(),
                quick: true,
                best_strategy_id: None,
                best_strategy_name: None,
                best_ok: 0,
                best_total: 0,
                best_avg_ms: 0,
                entries: Vec::new(),
            };
        });

        let (scan_game_settings, scan_custom_domains, scan_engine) = {
            let st = self.state.read().expect("state lock");
            (
                st.game_settings.clone(),
                st.custom_domains.clone(),
                st.zapret_engine.clone(),
            )
        };
        let scan_exclude_domains = platform::read_hostlist_file(
            &self.paths.lists_dir.join("zapret-hosts-user-exclude.txt"),
        );
        let _ = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &scan_game_settings,
            &scan_custom_domains,
            &scan_exclude_domains,
        );
        let scan_install =
            platform::detect_zapret_install_for_engine(&self.paths, &scan_engine);
        let applier = ManagerApplier {
            manager: self,
            game_settings: scan_game_settings,
            hoisted_install: Some((scan_install.v2_installed, scan_install.v1_installed)),
        };
        let combined_scan = self.scan_proxy().is_some();
        let trial = engine::run_auto_fix_trial(
            &applier,
            &prev_strategy,
            baseline,
            &strategies,
            &services,
            &target_ids,
            &monitored_ids,
            &favorites,
            &favorite_services,
            &ratings,
            true,
            cancel,
            |progress| {
                {
                    let mut st = self.state.write().expect("state lock");
                    if let Some(last) = progress.entries.last() {
                        if matches!(
                            last.status.as_str(),
                            "passed" | "best" | "pruned" | "error"
                        ) {
                            st.ratings.insert(
                                last.strategy_id.clone(),
                                StrategyRating {
                                    ok: last.ok,
                                    total: last.total,
                                    score: last.score,
                                    avg_ms: last.avg_ms,
                                    tested_at: now_unix_secs(),
                                },
                            );
                        }
                    }
                    st.scan = progress.clone();
                }
                let _ = self.events.send(AppEvent::ScanProgress(progress));
            },
        );
        tokio::pin!(trial);
        let mut outcome_res = loop {
            tokio::select! {
                result = &mut trial => break result,
                _ = tokio::time::sleep(Duration::from_secs(1)), if combined_scan => {
                    if self.vpn_guard.lock().await.as_mut().is_none_or(|p| p.exited()) {
                        break Err(ZhubError::Platform(
                            "sing-box exited during auto-fix scan".into(),
                        ));
                    }
                }
            }
        };
        *self.scan_cancel.lock().await = None;
        if combined_scan {
            if let Some(name) = self.reconcile_combined_unlocked().await? {
                outcome_res = Err(ZhubError::Platform(format!(
                    "Combined mode stopped: {name} exited"
                )));
            }
        }

        match outcome_res {
            Ok(outcome) => {
                let kept = outcome.kept_strategy.clone();
                let restored = outcome.restored_strategy.clone();
                let regressed = outcome.regressed;
                let aborted = outcome.aborted_control_down;
                let catalog_ids: HashSet<String> =
                    state.catalog.iter().map(|item| item.id.clone()).collect();
                if let Some(winner) = &kept {
                    if winner != &prev_strategy {
                        let mut undo = self.undo_snapshot.write().expect("undo lock");
                        *undo = Some((prev_strategy.clone(), prev_raw));
                    }
                }
                self.mutate_and_persist(|st| {
                    st.scan.running = false;
                    st.scan.finished_at = Some(now_unix_secs());
                    st.busy = String::new();
                    st.checked_at = Some(now_unix_secs());
                    for (strategy_id, rating) in &outcome.ratings {
                        st.ratings.insert(strategy_id.clone(), rating.clone());
                    }
                    for (service_id, results) in &outcome.results {
                        if catalog_ids.contains(service_id) {
                            st.results.insert(service_id.clone(), results.clone());
                        }
                    }
                    if let Some(winner) = &kept {
                        st.active_strategy = winner.clone();
                        st.undo_available = true;
                    }
                    let detail = if aborted {
                        "Auto-fix strategy trial aborted: control endpoints unreachable"
                            .to_string()
                    } else if let Some(winner) = &kept {
                        format!("Auto-fix kept strategy {winner}")
                    } else if regressed {
                        format!(
                            "Auto-fix restored strategy {} after monitored regression",
                            restored.as_deref().unwrap_or(&prev_strategy)
                        )
                    } else {
                        format!(
                            "Auto-fix restored strategy {}; no strategy fixed the target",
                            restored.as_deref().unwrap_or(&prev_strategy)
                        )
                    };
                    push_history(st, "auto_fix", detail, kept.is_some());
                })?;
                Ok(outcome)
            }
            Err(err) => {
                let _ = self.mutate_and_persist(|st| {
                    st.scan.running = false;
                    st.scan.finished_at = Some(now_unix_secs());
                    st.busy = String::new();
                    push_history(
                        st,
                        "auto_fix",
                        format!("Auto-fix strategy trial failed: {err}"),
                        false,
                    );
                });
                Err(err)
            }
        }
    }

    fn next_auto_fix_entry(&self, state: &AppState) -> Option<WatchEntry> {
        let now = now_unix_secs();
        let mut decisions: Vec<&SiteFixDecision> = state
            .site_fix_decisions
            .iter()
            .filter(|decision| {
                !decision.manual_pin
                    && match decision.status.as_str() {
                        "broken" => decision
                            .cooldown_until
                            .is_none_or(|until| until <= now),
                        "degraded" => {
                            decision.route.as_deref() == Some("vpn")
                                && decision
                                    .next_recheck_at
                                    .is_none_or(|at| at <= now)
                        }
                        "fixed" => decision
                            .next_recheck_at
                            .is_some_and(|at| at <= now),
                        _ => false,
                    }
            })
            .collect();
        decisions.sort_by_key(|decision| {
            decision
                .next_recheck_at
                .or(decision.cooldown_until)
                .unwrap_or(0)
        });
        decisions.into_iter().find_map(|decision| {
            state.watchlist.iter().find(|e| e.id == decision.watch_id
                && !e.excluded && e.pinned_route.is_none()).cloned()
        })
    }

    pub async fn auto_fix_site(
        &self,
        entry: &WatchEntry,
    ) -> ZhubResult<SiteFixOutcome> {
        let _op = self.op_lock.lock().await;
        // The user may have paused or removed this site while we waited for the lock.
        let current = self.get_state();
        let entry = current.watchlist.iter().find(|e| e.id == entry.id)
            .ok_or_else(|| ZhubError::validation("watch_id", "site no longer watched"))?;
        self.auto_fix_site_unlocked(entry, false).await
    }

    /// Caller holds op_lock. One repair at a time; all currently broken
    /// domains share one strategy trial so they cannot cycle the global
    /// strategy against each other.
    async fn auto_fix_site_unlocked(
        &self,
        entry: &WatchEntry,
        manual: bool,
    ) -> ZhubResult<SiteFixOutcome> {
        let now = now_unix_secs();
        let mut state = self.get_state();
        let domain = watch_entry_domain(entry, &state.catalog);
        if domain.is_empty() {
            return Err(ZhubError::validation(
                "watchlist",
                "watch entry has no valid domain",
            ));
        }
        let mut decision = auto_fix_decision_for_entry(&state, entry, &domain);
        if entry.excluded || entry.pinned_route.is_some() {
            return Ok(auto_fix_outcome(
                &decision,
                "pinned",
                "Manual pin or exclusion wins over auto-fix",
            ));
        }
        if decision.manual_pin && !manual {
            return Ok(auto_fix_outcome(
                &decision,
                "cooldown",
                "Domain is manually pinned after rollback",
            ));
        }
        if !manual && decision.cooldown_until.is_some_and(|until| until > now) {
            return Ok(auto_fix_outcome(&decision, "cooldown", ""));
        }
        if normalize_boot_suppression(state.boot_suppression.clone(), &current_boot_id())
            .is_some()
        {
            return Ok(auto_fix_outcome(
                &decision,
                "blocked_manual_off",
                "Protection was turned off manually in this boot",
            ));
        }
        if !manual && !state.auto_fix_sites {
            return Ok(auto_fix_outcome(
                &decision,
                "disabled",
                "Site auto-fix is disabled",
            ));
        }

        if decision.status == "fixed" {
            if !manual && decision.next_recheck_at.is_some_and(|at| at > now) {
                return Ok(auto_fix_outcome(&decision, "fixed", ""));
            }
            let Some(target) =
                auto_fix_target_for_decision(&state, decision.clone(), Some(entry))
            else {
                return Ok(auto_fix_outcome(&decision, "pinned", ""));
            };
            if decision.route.as_deref() == Some("vpn") {
                if matches!(state.mode.as_str(), "combined" | "zapret") {
                    let probed =
                        self.probe_while_locked(std::slice::from_ref(&target.item)).await?;
                    let zapret_reachable = probed
                        .get(&target.item.id)
                        .is_some_and(|results| site_results_reachable(results));
                    if zapret_reachable {
                        let profile = self.auto_fix_profile_id(&state, None);
                        let phase = self
                            .apply_and_verify_auto_fix_route(
                                std::slice::from_ref(&target),
                                AutoFixDesiredRoute::Default,
                                profile.as_deref(),
                            )
                            .await;
                        if phase.verified.contains(&target.watch_id) {
                            mark_auto_fix_fixed(
                                &mut decision,
                                "zapret",
                                (!state.active_strategy.is_empty())
                                    .then(|| state.active_strategy.clone()),
                                if state.mode == "combined" {
                                    profile.clone()
                                } else {
                                    None
                                },
                                now,
                                "Zapret works again; VPN domain rule removed".into(),
                            );
                            self.record_auto_fix_decisions(
                                vec![decision.clone()],
                                vec![(
                                    format!(
                                        "Auto-fix removed VPN rule for {}",
                                        decision.domain
                                    ),
                                    true,
                                )],
                            )?;
                            return Ok(auto_fix_outcome(&decision, "fixed", ""));
                        }
                        decision = mark_auto_fix_vpn_disconnected(decision, now);
                        decision.reason = phase.error.unwrap_or_else(|| {
                            "Zapret recheck passed but route verification failed".into()
                        });
                        self.record_auto_fix_decisions(
                            vec![decision.clone()],
                            vec![(
                                format!(
                                    "Auto-fix could not remove VPN rule for {}",
                                    decision.domain
                                ),
                                false,
                            )],
                        )?;
                        return Ok(auto_fix_outcome(&decision, "degraded", ""));
                    }
                    decision.last_checked_at = Some(now);
                    decision.next_recheck_at =
                        Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                    decision.reason =
                        "Zapret still cannot reach the site; VPN rule kept".into();
                    self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
                    return Ok(auto_fix_outcome(&decision, "fixed", ""));
                }
                decision.next_recheck_at =
                    Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
                return Ok(auto_fix_outcome(&decision, "fixed", ""));
            }
            if decision.route.as_deref() == Some("zapret") {
                let probed =
                    self.probe_while_locked(std::slice::from_ref(&target.item)).await?;
                if probed
                    .get(&target.item.id)
                    .is_some_and(|results| site_results_reachable(results))
                {
                    decision.last_checked_at = Some(now);
                    decision.next_recheck_at =
                        Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                    self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
                    return Ok(auto_fix_outcome(&decision, "fixed", ""));
                }
                decision.status = "broken".to_string();
                decision.consecutive_failures = 2;
                decision.reason = "Site broke again on Zapret recheck".into();
                self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
                state = self.get_state();
                decision = auto_fix_decision_for_entry(&state, entry, &domain);
            } else {
                return Ok(auto_fix_outcome(&decision, "fixed", ""));
            }
        }

        if decision.status == "degraded"
            && decision.route.as_deref() == Some("vpn")
            && decision.consecutive_failures < 2
        {
            if !manual && decision.next_recheck_at.is_some_and(|at| at > now) {
                return Ok(auto_fix_outcome(&decision, "degraded", ""));
            }
            if matches!(state.mode.as_str(), "combined" | "off") {
                let Some(target) =
                    auto_fix_target_for_decision(&state, decision.clone(), Some(entry))
                else {
                    return Ok(auto_fix_outcome(&decision, "pinned", ""));
                };
                let profile = self
                    .auto_fix_profile_id(&state, decision.profile_id.as_deref());
                let Some(profile) = profile else {
                    decision.status = "needs_profile".to_string();
                    decision.cooldown_until =
                        Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                    decision.next_recheck_at = decision.cooldown_until;
                    decision.reason =
                        "Choose a suitable sing-box VPN profile for auto-fix".into();
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Auto-fix needs a VPN profile for {}", decision.domain),
                            false,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "needs_profile", ""));
                };
                let phase = self
                    .apply_and_verify_auto_fix_route(
                        std::slice::from_ref(&target),
                        AutoFixDesiredRoute::Vpn,
                        Some(&profile),
                    )
                    .await;
                if phase.verified.contains(&target.watch_id) {
                    mark_auto_fix_fixed(
                        &mut decision,
                        "vpn",
                        (!state.active_strategy.is_empty())
                            .then(|| state.active_strategy.clone()),
                        Some(profile),
                        now,
                        "VPN domain route restored".into(),
                    );
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Auto-fix restored VPN route for {}", decision.domain),
                            true,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "fixed", ""));
                }
                decision = mark_auto_fix_vpn_disconnected(decision, now);
                if let Some(error) = phase.error {
                    decision.reason = error;
                }
                self.record_auto_fix_decisions(
                    vec![decision.clone()],
                    vec![(
                        format!("Auto-fix VPN retry failed for {}", decision.domain),
                        false,
                    )],
                )?;
                return Ok(auto_fix_outcome(&decision, "degraded", ""));
            }
            decision.next_recheck_at = Some(now.saturating_add(3_600));
            self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
            return Ok(auto_fix_outcome(&decision, "degraded", ""));
        }

        if decision.status == "offered" {
            if !manual {
                return Ok(auto_fix_outcome(&decision, "offered", ""));
            }
            if state.mode == "off" {
                return Ok(auto_fix_outcome(
                    &decision,
                    "blocked_off",
                    "Protection is off; fix-now will not enable it",
                ));
            }
            if state.mode == "vpn" {
                let Some(target) =
                    auto_fix_target_for_decision(&state, decision.clone(), Some(entry))
                else {
                    return Ok(auto_fix_outcome(&decision, "pinned", ""));
                };
                let profile =
                    self.auto_fix_profile_id(&state, decision.profile_id.as_deref());
                let Some(profile) = profile else {
                    decision.status = "needs_profile".to_string();
                    decision.cooldown_until =
                        Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                    decision.next_recheck_at = decision.cooldown_until;
                    decision.reason =
                        "Choose a suitable sing-box VPN profile for combined mode".into();
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Fix-now needs a VPN profile for {}", decision.domain),
                            false,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "needs_profile", ""));
                };
                let phase = self
                    .apply_and_verify_auto_fix_route(
                        std::slice::from_ref(&target),
                        AutoFixDesiredRoute::Vpn,
                        Some(&profile),
                    )
                    .await;
                if phase.verified.contains(&target.watch_id) {
                    mark_auto_fix_fixed(
                        &mut decision,
                        "vpn",
                        None,
                        Some(profile),
                        now,
                        "Combined mode accepted; domain routed via VPN".into(),
                    );
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Fix-now accepted combined mode for {}", decision.domain),
                            true,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "fixed", ""));
                }
                if phase.pinned.contains(&target.watch_id) {
                    decision.status = "cooldown".to_string();
                    decision.manual_pin = true;
                    decision.reason = "Manual domain rule preserved".to_string();
                    decision.cooldown_until =
                        Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                    decision.next_recheck_at = decision.cooldown_until;
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Fix-now preserved manual rule for {}", decision.domain),
                            true,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "cooldown", ""));
                }
                decision.profile_id = Some(profile);
                mark_auto_fix_cooldown(
                    &mut decision,
                    Some("vpn".to_string()),
                    now,
                    phase.error.unwrap_or_else(|| {
                        "Combined mode switch could not reach the site".into()
                    }),
                );
                self.record_auto_fix_decisions(
                    vec![decision.clone()],
                    vec![(
                        format!("Fix-now combined switch failed for {}", decision.domain),
                        false,
                    )],
                )?;
                return Ok(auto_fix_outcome(&decision, "cooldown", ""));
            }
            decision.status = "broken".to_string();
            decision.consecutive_failures = decision.consecutive_failures.max(2);
            decision.manual_pin = false;
            decision.cooldown_until = None;
        }
        if matches!(decision.status.as_str(), "cooldown" | "needs_profile") {
            decision.status = "broken".to_string();
            decision.consecutive_failures = decision.consecutive_failures.max(2);
            decision.cooldown_until = None;
        }
        if manual && decision.status != "broken" && decision.status != "fixed" {
            decision.status = "broken".to_string();
            decision.consecutive_failures = decision.consecutive_failures.max(2);
            decision.manual_pin = false;
            decision.cooldown_until = None;
        }
        if !(decision.status == "broken"
            || (decision.status == "degraded"
                && decision.consecutive_failures >= 2))
        {
            let status = decision.status.clone();
            return Ok(auto_fix_outcome(&decision, &status, ""));
        }

        if state.mode == "vpn" {
            if manual {
                if let Some(target) =
                    auto_fix_target_for_decision(&state, decision.clone(), Some(entry))
                {
                    let probed = probe::probe_services_parallel(
                        std::slice::from_ref(&target.item),
                        None,
                    )
                    .await;
                    if probed
                        .get(&target.item.id)
                        .is_some_and(|results| site_results_reachable(results))
                    {
                        mark_auto_fix_fixed(
                            &mut decision,
                            "vpn",
                            None,
                            state.active_profile.clone(),
                            now,
                            "Site is reachable via VPN".into(),
                        );
                        self.record_auto_fix_decisions(
                            vec![decision.clone()],
                            vec![(
                                format!("Fix-now verified {} via VPN", decision.domain),
                                true,
                            )],
                        )?;
                        return Ok(auto_fix_outcome(&decision, "fixed", ""));
                    }
                }
            }
            let targets = collect_auto_fix_targets(&state, entry, &decision);
            let mut decisions = Vec::new();
            let mut histories = Vec::new();
            for target in targets {
                let mut offered = target.decision;
                offered.status = "offered".to_string();
                offered.route = Some("vpn".to_string());
                offered.source = "auto_fix".to_string();
                offered.reason =
                    "Combined mode offer: Zapret default with this domain via VPN"
                        .to_string();
                offered.decided_at = Some(now);
                offered.last_checked_at = Some(now);
                offered.next_recheck_at =
                    Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                offered.cooldown_until = None;
                histories.push((
                    format!("Auto-fix offered combined mode for {}", offered.domain),
                    true,
                ));
                decisions.push(offered);
            }
            if decisions.is_empty() {
                decision.status = "offered".to_string();
                decision.route = Some("vpn".to_string());
                decision.reason =
                    "Combined mode offer: Zapret default with this domain via VPN"
                        .to_string();
                decision.next_recheck_at =
                    Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                decisions.push(decision.clone());
            }
            let final_decision = decisions
                .iter()
                .find(|item| item.watch_id == decision.watch_id)
                .cloned()
                .unwrap_or_else(|| decision.clone());
            self.record_auto_fix_decisions(decisions, histories)?;
            return Ok(auto_fix_outcome(&final_decision, "offered", ""));
        }
        if state.mode == "off" {
            return Ok(auto_fix_outcome(
                &decision,
                "blocked_off",
                "Protection is off; auto-fix will not enable it",
            ));
        }
        if !matches!(state.mode.as_str(), "zapret" | "combined") {
            return Ok(auto_fix_outcome(&decision, "blocked", ""));
        }

        let targets = collect_auto_fix_targets(&state, entry, &decision);
        if targets.is_empty() {
            return Ok(auto_fix_outcome(&decision, "pinned", ""));
        }
        let target_item_ids: HashSet<String> =
            targets.iter().map(|target| target.item.id.clone()).collect();
        let monitored_set: HashSet<&String> =
            state.monitored_services.iter().collect();
        let monitored: Vec<ServiceCatalogItem> = state
            .catalog
            .iter()
            .filter(|item| {
                (monitored_set.is_empty() || monitored_set.contains(&item.id))
                    && !target_item_ids.contains(&item.id)
            })
            .cloned()
            .collect();
        let mut probe_items: Vec<ServiceCatalogItem> = Vec::new();
        let mut seen_items = HashSet::new();
        for item in targets
            .iter()
            .map(|target| target.item.clone())
            .chain(monitored.iter().cloned())
        {
            if seen_items.insert(item.id.clone()) {
                probe_items.push(item);
            }
        }
        let baseline = self.probe_while_locked(&probe_items).await?;

        let mut decisions: HashMap<String, SiteFixDecision> = targets
            .iter()
            .map(|target| (target.watch_id.clone(), target.decision.clone()))
            .collect();
        let mut histories: Vec<(String, bool)> = Vec::new();
        let mut fixed_zapret: Vec<AutoFixTarget> = Vec::new();
        let mut unresolved: Vec<AutoFixTarget> = Vec::new();
        for target in &targets {
            if baseline
                .get(&target.item.id)
                .is_some_and(|results| site_results_reachable(results))
            {
                fixed_zapret.push(target.clone());
            } else {
                unresolved.push(target.clone());
            }
        }

        let mut trial_strategy: Option<String> =
            (!state.active_strategy.is_empty()).then(|| state.active_strategy.clone());
        let mut aborted = false;
        let mut cancelled = false;
        let has_strategies = state
            .strategies
            .iter()
            .any(|strategy| strategy.engine == state.zapret_engine);
        if !unresolved.is_empty()
            && state.zapret_active
            && !state.active_strategy.is_empty()
            && has_strategies
        {
            match self
                .run_auto_fix_strategy_trial(&unresolved, &monitored, &baseline)
                .await
            {
                Ok(outcome) => {
                    aborted = outcome.aborted_control_down;
                    trial_strategy = outcome
                        .kept_strategy
                        .clone()
                        .or_else(|| outcome.restored_strategy.clone())
                        .or(trial_strategy);
                    if !aborted {
                        let fixed_ids: HashSet<String> =
                            outcome.fixed_targets.into_iter().collect();
                        let mut still_unresolved = Vec::new();
                        for target in unresolved {
                            if fixed_ids.contains(&target.item.id) {
                                fixed_zapret.push(target);
                            } else {
                                still_unresolved.push(target);
                            }
                        }
                        unresolved = still_unresolved;
                    }
                }
                Err(err) => {
                    cancelled = matches!(err, ZhubError::Cancelled);
                    histories.push((
                        format!("Auto-fix strategy trial failed: {err}"),
                        false,
                    ));
                }
            }
        } else if !unresolved.is_empty() {
            histories.push((
                "Auto-fix skipped strategy trial: Zapret strategy unavailable".into(),
                false,
            ));
        }

        if !fixed_zapret.is_empty() {
            let current = self.get_state();
            let manual_routes: HashMap<String, String> = current
                .domain_rules
                .iter()
                .filter(|rule| rule.source != "auto_fix")
                .map(|rule| (rule.domain_suffix.clone(), rule.route.clone()))
                .collect();
            let profile = self.auto_fix_profile_id(&current, None);
            let phase = self
                .apply_and_verify_auto_fix_route(
                    &fixed_zapret,
                    AutoFixDesiredRoute::Zapret,
                    profile.as_deref(),
                )
                .await;
            for target in fixed_zapret {
                let target_decision = decisions
                    .get_mut(&target.watch_id)
                    .expect("target decision");
                if phase.verified.contains(&target.watch_id) {
                    mark_auto_fix_fixed(
                        target_decision,
                        "zapret",
                        trial_strategy.clone(),
                        if current.mode == "combined" {
                            profile.clone()
                        } else {
                            None
                        },
                        now,
                        "Fixed via Zapret strategy".into(),
                    );
                    histories.push((
                        format!("Auto-fix fixed {} via Zapret", target.domain),
                        true,
                    ));
                } else if phase.pinned.contains(&target.watch_id) {
                    target_decision.status = "cooldown".to_string();
                    target_decision.manual_pin = true;
                    target_decision.route =
                        manual_routes.get(&target.domain).cloned();
                    target_decision.reason =
                        "Manual domain rule preserved".to_string();
                    target_decision.cooldown_until =
                        Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                    target_decision.next_recheck_at = target_decision.cooldown_until;
                    histories.push((
                        format!("Auto-fix preserved manual rule for {}", target.domain),
                        true,
                    ));
                } else {
                    target_decision.reason = phase.error.clone().unwrap_or_else(|| {
                        "Zapret route verification failed".to_string()
                    });
                    unresolved.push(target);
                }
            }
        }

        if aborted || cancelled {
            for target in &unresolved {
                let target_decision = decisions
                    .get_mut(&target.watch_id)
                    .expect("target decision");
                if aborted {
                    target_decision.status = "network_down".to_string();
                    target_decision.reason =
                        "Control probe failed; network appears down".to_string();
                    target_decision.last_checked_at = Some(now);
                    target_decision.next_recheck_at = Some(now.saturating_add(60));
                    target_decision.cooldown_until = None;
                } else {
                    let route = target_decision.route.clone();
                    mark_auto_fix_cooldown(
                        target_decision,
                        route,
                        now,
                        "Auto-fix strategy trial cancelled".into(),
                    );
                }
            }
        } else if !unresolved.is_empty() {
            let current = self.get_state();
            let manual_routes: HashMap<String, String> = current
                .domain_rules
                .iter()
                .filter(|rule| rule.source != "auto_fix")
                .map(|rule| (rule.domain_suffix.clone(), rule.route.clone()))
                .collect();
            if current.mode == "combined"
                && current.combined_default_route == "vpn"
            {
                let profile = self.auto_fix_profile_id(&current, None);
                let phase = self
                    .apply_and_verify_auto_fix_route(
                        &unresolved,
                        AutoFixDesiredRoute::Default,
                        profile.as_deref(),
                    )
                    .await;
                for target in &unresolved {
                    let target_decision = decisions
                        .get_mut(&target.watch_id)
                        .expect("target decision");
                    if phase.verified.contains(&target.watch_id) {
                        mark_auto_fix_fixed(
                            target_decision,
                            "vpn",
                            trial_strategy.clone(),
                            profile.clone(),
                            now,
                            "Fixed via VPN default route".into(),
                        );
                        histories.push((
                            format!("Auto-fix fixed {} via VPN", target.domain),
                            true,
                        ));
                    } else if phase.pinned.contains(&target.watch_id) {
                        target_decision.status = "cooldown".to_string();
                        target_decision.manual_pin = true;
                        target_decision.route =
                            manual_routes.get(&target.domain).cloned();
                        target_decision.reason =
                            "Manual domain rule preserved".to_string();
                        target_decision.cooldown_until =
                            Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                        target_decision.next_recheck_at =
                            target_decision.cooldown_until;
                    } else {
                        target_decision.retry_count =
                            target_decision.retry_count.saturating_add(1).min(10);
                        mark_auto_fix_cooldown(
                            target_decision,
                            Some("vpn".to_string()),
                            now,
                            phase.error.clone().unwrap_or_else(|| {
                                "Zapret and VPN routes could not reach the site".into()
                            }),
                        );
                        histories.push((
                            format!(
                                "Auto-fix could not fix {} via Zapret or VPN",
                                target.domain
                            ),
                            false,
                        ));
                    }
                }
            } else {
                let profile = self.auto_fix_profile_id(&current, None);
                if let Some(profile) = profile {
                    let phase = self
                        .apply_and_verify_auto_fix_route(
                            &unresolved,
                            AutoFixDesiredRoute::Vpn,
                            Some(&profile),
                        )
                        .await;
                    for target in &unresolved {
                        let target_decision = decisions
                            .get_mut(&target.watch_id)
                            .expect("target decision");
                        if phase.verified.contains(&target.watch_id) {
                            mark_auto_fix_fixed(
                                target_decision,
                                "vpn",
                                trial_strategy.clone(),
                                Some(profile.clone()),
                                now,
                                "Fixed via VPN domain rule".into(),
                            );
                            histories.push((
                                format!(
                                    "Auto-fix fixed {} via VPN domain rule",
                                    target.domain
                                ),
                                true,
                            ));
                        } else if phase.pinned.contains(&target.watch_id) {
                            target_decision.status = "cooldown".to_string();
                            target_decision.manual_pin = true;
                            target_decision.route =
                                manual_routes.get(&target.domain).cloned();
                            target_decision.reason =
                                "Manual domain rule preserved".to_string();
                            target_decision.cooldown_until =
                                Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                            target_decision.next_recheck_at =
                                target_decision.cooldown_until;
                        } else {
                            target_decision.profile_id = Some(profile.clone());
                            target_decision.retry_count =
                                target_decision.retry_count.saturating_add(1).min(10);
                            mark_auto_fix_cooldown(
                                target_decision,
                                Some("vpn".to_string()),
                                now,
                                phase.error.clone().unwrap_or_else(|| {
                                    "VPN domain route could not reach the site".into()
                                }),
                            );
                            histories.push((
                                format!(
                                    "Auto-fix VPN fallback failed for {}",
                                    target.domain
                                ),
                                false,
                            ));
                        }
                    }
                } else {
                    for target in &unresolved {
                        let target_decision = decisions
                            .get_mut(&target.watch_id)
                            .expect("target decision");
                        target_decision.status = "needs_profile".to_string();
                        target_decision.route = Some("vpn".to_string());
                        target_decision.source = "auto_fix".to_string();
                        target_decision.reason =
                            "Choose a suitable sing-box VPN profile for auto-fix"
                                .to_string();
                        target_decision.decided_at = Some(now);
                        target_decision.last_checked_at = Some(now);
                        target_decision.cooldown_until =
                            Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                        target_decision.next_recheck_at =
                            target_decision.cooldown_until;
                        histories.push((
                            format!(
                                "Auto-fix needs a VPN profile for {}",
                                target.domain
                            ),
                            false,
                        ));
                    }
                }
            }
        }

        let final_decision = decisions
            .get(&decision.watch_id)
            .cloned()
            .unwrap_or_else(|| decision.clone());
        self.record_auto_fix_decisions(
            decisions.into_values().collect(),
            histories,
        )?;
        let status = if aborted
            && unresolved
                .iter()
                .any(|target| target.watch_id == final_decision.watch_id)
        {
            "network_down"
        } else if cancelled
            && unresolved
                .iter()
                .any(|target| target.watch_id == final_decision.watch_id)
        {
            "cancelled"
        } else {
            final_decision.status.as_str()
        };
        Ok(auto_fix_outcome(&final_decision, status, ""))
    }

    pub async fn rollback_site_fix(
        &self,
        watch_id: &str,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let now = now_unix_secs();
        let state = self.get_state();
        let mut decision = state
            .site_fix_decisions
            .iter()
            .find(|decision| decision.watch_id == watch_id)
            .cloned()
            .ok_or_else(|| {
                ZhubError::validation("watch_id", "unknown site-fix decision")
            })?;
        let domain = decision.domain.clone();
        let had_auto_rule = state.domain_rules.iter().any(|rule| {
            rule.domain_suffix == domain && rule.source == "auto_fix"
        });
        let rules: Vec<DomainRouteRule> = state
            .domain_rules
            .iter()
            .filter(|rule| {
                !(rule.domain_suffix == domain && rule.source == "auto_fix")
            })
            .cloned()
            .collect();
        decision.status = "cooldown".to_string();
        decision.manual_pin = true;
        decision.route = None;
        decision.reason = "Auto-fix rolled back by user".to_string();
        decision.decided_at = Some(now);
        decision.last_checked_at = Some(now);
        decision.cooldown_until = Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
        decision.next_recheck_at = decision.cooldown_until;
        decision.retry_count = 0;
        let decision_for_state = decision.clone();
        let mut snapshot = self.mutate_and_persist(|st| {
            st.domain_rules = rules;
            if let Some(existing) = st
                .site_fix_decisions
                .iter_mut()
                .find(|existing| existing.watch_id == decision_for_state.watch_id)
            {
                *existing = decision_for_state;
            } else {
                st.site_fix_decisions.push(decision_for_state);
            }
            if st.mode != "off" && had_auto_rule {
                st.combined_pending = true;
            }
            push_history(
                st,
                "auto_fix",
                format!("Auto-fix rolled back for {domain}"),
                true,
            );
        })?;
        if had_auto_rule {
            let switch_res = match state.mode.as_str() {
                "combined" => {
                    self.switch_unlocked(
                        "combined",
                        state
                            .active_profile
                            .as_deref()
                            .or(state.combined_profile.as_deref()),
                    )
                    .await
                }
                "zapret" if self.scan_proxy().is_some() => {
                    self.switch_unlocked("zapret", None).await
                }
                _ => Ok(snapshot.clone()),
            };
            match switch_res {
                Ok(next) => snapshot = next,
                Err(err) => {
                    let _ = self.mutate_and_persist(|st| {
                        push_history(
                            st,
                            "auto_fix",
                            format!(
                                "Auto-fix rollback could not restart routing for {domain}: {err}"
                            ),
                            false,
                        );
                    });
                    return Err(err);
                }
            }
        }
        Ok(snapshot)
    }


    fn auto_fix_entry_for_watch_id(state: &AppState, watch_id: &str) -> Option<WatchEntry> {
        if let Some(entry) = state.watchlist.iter().find(|entry| entry.id == watch_id) {
            return Some(entry.clone());
        }
        let decision = state
            .site_fix_decisions
            .iter()
            .find(|decision| decision.watch_id == watch_id)?;
        if let Some(catalog_id) = decision.watch_id.strip_prefix("catalog:") {
            if let Some(item) = state.catalog.iter().find(|item| item.id == catalog_id) {
                return Some(WatchEntry {
                    id: decision.watch_id.clone(),
                    label: item.name.clone(),
                    url: item.checks.first().cloned().unwrap_or_else(|| {
                        format!("https://{}/", decision.domain)
                    }),
                    catalog_id: Some(catalog_id.to_string()),
                    pinned_route: None,
                    excluded: false,
                });
            }
        }
        Some(WatchEntry {
            id: decision.watch_id.clone(),
            label: decision.domain.clone(),
            url: format!("https://{}/", decision.domain),
            catalog_id: None,
            pinned_route: None,
            excluded: false,
        })
    }

    pub async fn fix_site_now(&self, watch_id: &str) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let state = self.get_state();
        let entry = Self::auto_fix_entry_for_watch_id(&state, watch_id).ok_or_else(|| {
            ZhubError::validation("watch_id", "unknown watchlist entry")
        })?;
        let _outcome = self.auto_fix_site_unlocked(&entry, true).await?;
        Ok(self.get_state())
    }

    // Publish one state change only after the config and derived Zapret list are saved.
    fn commit_watchlist(&self, remove: &[String], change: impl FnOnce(&mut AppState)) -> ZhubResult<AppState> {
        let _save = self.save_lock.lock().expect("save lock");
        let mut state = self.state.write().expect("state lock");
        let mut next = state.clone();
        change(&mut next);
        next.custom_domains.retain(|d| !remove.contains(d));
        normalize_site_state(&mut next);
        next.revision = next.revision.saturating_add(1);
        let bytes = serde_json::to_vec_pretty(&PersistedState::from_app_state(&next))?;
        let changed = next.custom_domains != state.custom_domains;
        let write_list = |domains: &[String]| platform::atomic_write_bytes(
            &self.paths.lists_dir.join("zapret-hosts-user.txt"),
            platform::format_hostlist(domains).as_bytes(), false,
        );
        if changed {
            write_list(&next.custom_domains)?;
        }
        if let Err(err) = platform::atomic_write_bytes(&self.paths.state_file, &bytes, true) {
            if changed { write_list(&state.custom_domains)?; }
            return Err(err);
        }
        *state = next.clone();
        drop(state);
        let _ = self.events.send(AppEvent::StateChanged(next.clone()));
        Ok(next)
    }

    pub async fn save_watchlist(&self, entries: Vec<WatchEntry>) -> ZhubResult<AppState> {
        self.save_watchlist_and_remove(entries, Vec::new()).await
    }

    pub async fn save_watchlist_and_remove(
        &self, entries: Vec<WatchEntry>, remove_domains: Vec<String>,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let state = self.get_state();
        let normalized = normalize_watchlist(entries, &state.catalog)?;
        let entry_domains: HashMap<String, String> = normalized
            .iter()
            .map(|entry| {
                (
                    entry.id.clone(),
                    watch_entry_domain(entry, &state.catalog),
                )
            })
            .collect();
        let pinned_or_excluded_domains: HashSet<String> = normalized
            .iter()
            .filter(|entry| entry.excluded || entry.pinned_route.is_some())
            .map(|entry| watch_entry_domain(entry, &state.catalog))
            .collect();
        let mut decisions: Vec<SiteFixDecision> = state
            .site_fix_decisions
            .iter()
            .filter(|decision| {
                entry_domains
                        .get(&decision.watch_id)
                        .is_some_and(|domain| domain == &decision.domain)
            })
            .cloned()
            .collect();
        for decision in &mut decisions {
            if pinned_or_excluded_domains.contains(&decision.domain)
                && matches!(
                    decision.status.as_str(),
                    "fixed" | "offered" | "degraded"
                )
            {
                decision.status = "cooldown".to_string();
                decision.reason =
                    "Manual watchlist pin or exclusion wins over auto-fix".to_string();
                decision.cooldown_until = None;
                decision.next_recheck_at = None;
            }
        }
        let decision_domains: HashSet<String> =
            decisions.iter().map(|decision| decision.domain.clone()).collect();
        let mut rules: Vec<DomainRouteRule> = state
            .domain_rules
            .iter()
            .filter(|rule| {
                if rule.source == "watchlist_pin" {
                    return false;
                }
                if rule.source == "auto_fix" {
                    return decision_domains.contains(&rule.domain_suffix)
                        && !pinned_or_excluded_domains.contains(&rule.domain_suffix);
                }
                true
            })
            .cloned()
            .collect();
        for entry in &normalized {
            if entry.excluded {
                continue;
            }
            if let Some(route) = &entry.pinned_route {
                let domain = watch_entry_domain(entry, &state.catalog);
                if let Some(existing) =
                    rules.iter().find(|rule| rule.domain_suffix == domain)
                {
                    if existing.route == *route {
                        continue;
                    }
                    return Err(ZhubError::validation(
                        "pinned_route",
                        format!(
                            "manual domain rule for {domain} already routes via {}",
                            existing.route
                        ),
                    ));
                }
                rules.push(DomainRouteRule {
                    domain_suffix: domain,
                    route: route.clone(),
                    source: "watchlist_pin".to_string(),
                });
            }
        }
        let rules = crate::combined::validate_domain_rules(rules)?;
        let needs_combined = normalized.iter().any(|entry| {
            !entry.excluded
                && matches!(
                    (state.mode.as_str(), entry.pinned_route.as_deref()),
                    ("zapret", Some("vpn")) | ("vpn", Some("zapret" | "direct"))
                )
        });
        let profile = self.auto_fix_profile_id(&state, None);
        let rules_changed = rules != state.domain_rules;
        if remove_domains.is_empty() && normalized == state.watchlist
            && !rules_changed
            && decisions == state.site_fix_decisions
            && !needs_combined
        {
            return Ok(state);
        }
        let normalized_for_state = normalized.clone();
        let rules_for_state = rules.clone();
        let decisions_for_state = decisions.clone();
        let mut snapshot = self.commit_watchlist(&remove_domains, |st| {
            st.watchlist = normalized_for_state;
            st.domain_rules = rules_for_state;
            st.site_fix_decisions = decisions_for_state;
            if rules_changed && st.mode != "off" {
                st.combined_pending = true;
            }
            push_history(
                st,
                "watchlist",
                format!("Saved {} watchlist entries", normalized.len()),
                true,
            );
        })?;
        if (!rules_changed && !needs_combined) || state.mode == "off" {
            return Ok(snapshot);
        }
        let switch_res = match state.mode.as_str() {
            "combined" => {
                self.switch_unlocked(
                    "combined",
                    state
                        .active_profile
                        .as_deref()
                        .or(state.combined_profile.as_deref()),
                )
                .await
            }
            "zapret" if needs_combined && profile.is_some() => {
                self.switch_unlocked("combined", profile.as_deref()).await
            }
            "zapret" if needs_combined => Ok(snapshot.clone()),
            "zapret" if state.zapret_active || self.scan_proxy().is_some() => {
                self.switch_unlocked("zapret", None).await
            }
            "vpn" if needs_combined && profile.is_some() => {
                self.switch_unlocked("combined", profile.as_deref()).await
            }
            "vpn" if needs_combined => Ok(snapshot.clone()),
            _ => Ok(snapshot.clone()),
        };
        match switch_res {
            Ok(next) => {
                snapshot = next;
                Ok(snapshot)
            }
            Err(err) => {
                let _ = self.mutate_and_persist(|st| {
                    push_history(
                        st,
                        "watchlist",
                        format!("Watchlist routing restart failed: {err}"),
                        false,
                    );
                });
                Err(err)
            }
        }
    }

    pub async fn run_failover(
        &self,
        strategy_id: Option<String>,
        force: bool,
        quick: bool,
    ) -> ZhubResult<AppState> {
        self.run_failover_with_filter(strategy_id, force, quick, false, None)
            .await
    }

    pub async fn run_targeted_scan(
        &self,
        favorites_only: bool,
        target_domain: Option<String>,
    ) -> ZhubResult<AppState> {
        let clean_domain = match target_domain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let host = catalog::sanitize_hostname(raw).ok_or_else(|| {
                    ZhubError::validation("target_domain", format!("Invalid domain: {raw}"))
                })?;
                Some(host)
            }
            None => None,
        };
        self.run_failover_with_filter(None, false, false, favorites_only, clean_domain)
            .await
    }

    async fn run_failover_with_filter(
        &self,
        strategy_id: Option<String>,
        force: bool,
        quick: bool,
        favorites_only: bool,
        target_domain: Option<String>,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;

        // A scan launches Zapret candidates even when protection was off,
        // so it must not start while another Zapret is already running.
        self.ensure_no_foreign_zapret().await?;
        // A forced strategy or scan launches Zapret; starting it alongside an
        // ordinary VPN would skip the combined capture restrictions.
        let prev_strategy = {
            let st = self.state.read().expect("state lock");
            if st.mode == "combined" && strategy_id.is_none() && self.scan_proxy().is_none() {
                return Err(ZhubError::Busy("Reconnect Zapret + VPN before scanning".into()));
            }
            if st.mode == "vpn" && (force || strategy_id.is_none()) {
                let message = if st.ui_prefs.language == "ru" {
                    "Для запуска стратегии переключитесь с VPN на Zapret или Zapret + VPN."
                } else {
                    "Switch from VPN to Zapret or Zapret + VPN before starting a strategy."
                };
                return Err(ZhubError::Busy(message.into()));
            }
            st.active_strategy.clone()
        };
        let prev_raw = self.read_current_raw_config(None).unwrap_or_default();

        if let Some(target_id) = strategy_id {
            self.emit_ephemeral(|st| {
                st.busy = "failover".to_string();
            });

            let apply_res: ZhubResult<()> = async {
                let raw = catalog::read_strategy_text(
                    &target_id,
                    Some(&self.paths.custom_strategies_dir),
                )?;
                let strategy_engine = self.strategy_engine_for(&target_id, &raw);

                let (custom_domains, should_restart, game_settings) = {
                    let st = self.state.read().expect("state lock");
                    (
                        st.custom_domains.clone(),
                        st.zapret_active || force,
                        st.game_settings.clone(),
                    )
                };
                let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
                game_fixes::apply_game_settings_to_disk(
                    &self.paths,
                    &game_settings,
                    &custom_domains,
                    &exclude_domains,
                )?;

                if strategy_engine == "zapret2" {
                    zapret_config::compile_zapret2_args_with_options(
                        &raw,
                        &self.paths.lua_dir,
                        &self.paths.lists_dir,
                        &self.paths.fake_dir,
                        cfg!(windows),
                        &game_settings,
                    )?;
                    platform::atomic_write_bytes(
                        &self.current_zapret2_preset_path(),
                        raw.as_bytes(),
                        false,
                    )?;
                    if should_restart {
                        let install =
                            platform::detect_zapret_install_for_engine(&self.paths, "zapret2");
                        if !install.v2_installed {
                            return Err(ZhubError::Platform(
                                "Zapret 2 is not installed. Install official Zapret 2 before applying Zapret 2 strategies."
                                    .to_string(),
                            ));
                        }
                        let mut guard = self.winws_guard.lock().await;
                        platform::stop_zapret_process(&mut guard, &self.paths)?;
                        *guard = platform::start_zapret2_scoped(
                            &self.paths,
                            &raw,
                            &game_settings,
                            self.capture_scope().as_ref(),
                        )?;
                    }
                    return Ok(());
                }

                let live_existing =
                    std::fs::read_to_string(self.current_config_path()).unwrap_or_default();
                let prepared = catalog::prepare_strategy_text(&raw, &live_existing);
                let (cfg, _) = zapret_config::parse_config(&prepared)?;
                zapret_config::validate_config(&cfg)?;

                let rendered = render_strategy_config(&cfg, &self.paths)?;
                platform::atomic_write_bytes(
                    &self.current_config_path(),
                    rendered.as_bytes(),
                    false,
                )?;

                if should_restart {
                    let install =
                        platform::detect_zapret_install_for_engine(&self.paths, "zapret1");
                    if !install.v1_installed {
                        return Err(ZhubError::Platform(
                            "Zapret v1 is not installed. Install official Zapret before applying Zapret v1 strategies."
                                .to_string(),
                        ));
                    }
                    let mut guard = self.winws_guard.lock().await;
                    platform::stop_zapret_process(&mut guard, &self.paths)?;
                    *guard = platform::start_zapret_scoped(&self.paths, &cfg, self.capture_scope().as_ref(), Some((&target_id, &game_settings)))?;
                }
                Ok(())
            }
            .await;

            if let Err(err) = apply_res {
                self.reconcile_combined_unlocked().await?;
                self.emit_ephemeral(|st| {
                    st.busy = String::new();
                });
                return Err(err);
            }

            {
                let mut undo = self.undo_snapshot.write().expect("undo lock");
                *undo = Some((prev_strategy, prev_raw));
            }

            let (items, fav_services, restarted_process) = {
                let st = self.state.read().expect("state lock");
                let mon: HashSet<&String> = st.monitored_services.iter().collect();
                let items: Vec<ServiceCatalogItem> = st
                    .catalog
                    .iter()
                    .filter(|c| mon.is_empty() || mon.contains(&c.id))
                    .cloned()
                    .collect();
                (items, st.favorite_services.clone(), st.zapret_active || force)
            };

            if restarted_process && !cfg!(test) {
                tokio::time::sleep(Duration::from_millis(450)).await;
            }

            let results = self.probe_while_locked(&items).await?;
            let rating = engine::score_results(&results, &fav_services);
            let now = now_unix_secs();

            return self.mutate_and_persist(|st| {
                st.active_strategy = target_id.clone();
                st.undo_available = true;
                st.ratings.insert(target_id.clone(), rating.clone());
                for (k, v) in results {
                    st.results.insert(k, v);
                }
                if force && st.mode != "combined" {
                    st.mode = "zapret".to_string();
                    st.zapret_active = true;
                }
                if rating.total > 0 {
                    push_stability_sample(st, rating.ok, rating.total, rating.avg_ms);
                }
                st.checked_at = Some(now);
                st.busy = String::new();
                let strategy_name = st
                    .strategies
                    .iter()
                    .find(|s| s.id == target_id)
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| target_id.clone());
                push_history(
                    st,
                    "strategy",
                    format!(
                        "Applied strategy {strategy_name} (score {}, {}/{})",
                        rating.score, rating.ok, rating.total
                    ),
                    true,
                );
            });
        }

        // Full or quick automatic failover scan (filtered to active DPI engine)
        let (was_zapret_active, strategies, services, favorites, favorite_services, existing_ratings) = {
            let st = self.state.read().expect("state lock");
            let active_engine = st.zapret_engine.clone();
            let services: Vec<ServiceCatalogItem> = if let Some(ref domain) = target_domain {
                vec![ServiceCatalogItem {
                    id: format!("target:{domain}"),
                    name: domain.clone(),
                    domains: vec![domain.clone()],
                    checks: vec![format!("https://{domain}/")],
                    source: "custom".to_string(),
                    default_monitor: true,
                    supports_udp: false,
                    supports_cdn: false,
                }]
            } else {
                let mon: HashSet<&String> = st.monitored_services.iter().collect();
                st.catalog
                    .iter()
                    .filter(|c| mon.is_empty() || mon.contains(&c.id))
                    .cloned()
                    .collect()
            };
            let fav_set: HashSet<&str> = st.favorite_strategies.iter().map(String::as_str).collect();
            let filtered_strategies: Vec<StrategyItem> = st
                .strategies
                .iter()
                .filter(|s| s.engine == active_engine)
                .filter(|s| !favorites_only || fav_set.contains(s.id.as_str()))
                .cloned()
                .collect();
            if favorites_only && filtered_strategies.is_empty() {
                return Err(ZhubError::validation(
                    "favorites_only",
                    "No favorite strategies found for the active Zapret engine",
                ));
            }
            (
                st.zapret_active || st.mode == "zapret",
                filtered_strategies,
                services,
                st.favorite_strategies.clone(),
                st.favorite_services.clone(),
                st.ratings.clone(),
            )
        };

        let cancel = CancellationToken::new();
        {
            let mut slot = self.scan_cancel.lock().await;
            *slot = Some(cancel.clone());
        }

        let started_at = now_unix_secs();
        let expected_total = if quick {
            strategies.len().min(10) as u32
        } else {
            strategies.len() as u32
        };
        self.emit_ephemeral(|st| {
            st.busy = "failover".to_string();
            st.scan = ScanProgress {
                running: true,
                done: 0,
                total: expected_total,
                current: String::new(),
                current_id: String::new(),
                started_at: Some(started_at),
                finished_at: None,
                phase: "control".to_string(),
                quick,
                best_strategy_id: None,
                best_strategy_name: None,
                best_ok: 0,
                best_total: 0,
                best_avg_ms: 0,
                entries: Vec::new(),
            };
        });

        // Hoist hostlist/game-settings disk sync and binary install detection ONCE before scanning.
        let is_single_target = target_domain.is_some();
        let (scan_game_settings, scan_custom_domains, scan_engine) = {
            let st = self.state.read().expect("state lock");
            (
                st.game_settings.clone(),
                st.custom_domains.clone(),
                st.zapret_engine.clone(),
            )
        };
        let mut effective_custom_domains = scan_custom_domains.clone();
        if let Some(ref dom) = target_domain {
            if !effective_custom_domains.iter().any(|d| d.eq_ignore_ascii_case(dom)) {
                effective_custom_domains.push(dom.clone());
            }
        }
        let scan_exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let _ = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &scan_game_settings,
            &effective_custom_domains,
            &scan_exclude_domains,
        );
        let scan_install = platform::detect_zapret_install_for_engine(&self.paths, &scan_engine);

        let applier = ManagerApplier {
            manager: self,
            game_settings: scan_game_settings.clone(),
            hoisted_install: Some((scan_install.v2_installed, scan_install.v1_installed)),
        };
        let combined_scan = self.scan_proxy().is_some();
        let scan = engine::run_failover(
            &applier,
            &strategies,
            &services,
            &favorites,
            &favorite_services,
            &existing_ratings,
            quick,
            cancel,
            |progress| {
                {
                    let mut st = self.state.write().expect("state lock");
                    // Do not overwrite multi-service global ratings during a single-domain test.
                    if !is_single_target {
                        if let Some(last) = progress.entries.last() {
                            if matches!(
                                last.status.as_str(),
                                "passed" | "best" | "pruned" | "error"
                            ) {
                                st.ratings.insert(
                                    last.strategy_id.clone(),
                                    StrategyRating {
                                        ok: last.ok,
                                        total: last.total,
                                        score: last.score,
                                        avg_ms: last.avg_ms,
                                        tested_at: now_unix_secs(),
                                    },
                                );
                            }
                        }
                    }
                    st.scan = progress.clone();
                }
                let _ = self.events.send(AppEvent::ScanProgress(progress));
            },
        );
        tokio::pin!(scan);
        // The regular watchdog cannot acquire op_lock until the scan finishes.
        // Zapret is restarted intentionally during selection, sing-box must stay up.
        let mut outcome_res = loop {
            tokio::select! {
                result = &mut scan => break result,
                _ = tokio::time::sleep(Duration::from_secs(1)), if combined_scan => {
                    if self.vpn_guard.lock().await.as_mut().is_none_or(|p| p.exited()) {
                        break Err(ZhubError::Platform("sing-box exited during scan".into()));
                    }
                }
            }
        };
        *self.scan_cancel.lock().await = None;

        if combined_scan {
            if let Ok(outcome) = &outcome_res {
                if let Some(winner) = &outcome.chosen_strategy {
                    if outcome.last_applied_strategy.as_ref() != Some(winner) {
                        if let Err(e) = self.apply_strategy_internal(winner).await {
                            outcome_res = Err(e);
                        }
                    }
                }
            }
            let restore = outcome_res.as_ref().map_or(true, |r| r.chosen_strategy.is_none() && r.tested_count > 0);
            if restore && self.vpn_guard.lock().await.as_mut().is_some_and(|p| !p.exited()) {
                if let Err(err) = self.apply_strategy_internal(&prev_strategy).await {
                    outcome_res = Err(err);
                }
            }
            if let Some(name) = self.reconcile_combined_unlocked().await? {
                outcome_res = Err(ZhubError::Platform(format!("Combined mode stopped: {name} exited")));
            }
        }
        match outcome_res {
            Ok(outcome) => {
                let mut applied_winner = false;
                if let Some(ref winner) = outcome.chosen_strategy {
                    let already_running = outcome.last_applied_strategy.as_deref() == Some(winner.as_str());
                    if combined_scan || already_running || self.apply_strategy_internal(winner).await.is_ok() {
                        applied_winner = true;
                        let mut undo = self.undo_snapshot.write().expect("undo lock");
                        *undo = Some((prev_strategy, prev_raw));
                    }
                } else if !was_zapret_active {
                    let _ = self.stop_zapret_internal().await;
                }

                let now = now_unix_secs();
                self.mutate_and_persist(|st| {
                    st.scan.running = false;
                    st.scan.finished_at = Some(now);
                    st.busy = String::new();
                    st.checked_at = Some(now);
                    if !is_single_target {
                        for (k, v) in outcome.ratings {
                            st.ratings.insert(k, v);
                        }
                        for (k, v) in outcome.results {
                            st.results.insert(k, v);
                        }
                    }
                    if let Some(ref winner) = outcome.chosen_strategy {
                        let winner_name = st
                            .strategies
                            .iter()
                            .find(|s| &s.id == winner)
                            .map(|s| s.name.clone())
                            .unwrap_or_else(|| winner.clone());
                        st.active_strategy = winner.clone();
                        st.undo_available = true;
                        if applied_winner && st.mode != "combined" {
                            st.mode = "zapret".to_string();
                            st.zapret_active = true;
                            st.active_profile = None;
                        }
                        if !is_single_target {
                            if let Some(r) = st.ratings.get(winner).cloned() {
                                if r.total > 0 {
                                    push_stability_sample(st, r.ok, r.total, r.avg_ms);
                                }
                            }
                        }
                        push_history(
                            st,
                            "failover",
                            format!(
                                "Selected strategy {winner_name} after testing {} candidates",
                                outcome.tested_count
                            ),
                            true,
                        );
                    } else if outcome.aborted_control_down {
                        push_history(
                            st,
                            "failover",
                            "Failover aborted: control endpoints unreachable",
                            false,
                        );
                    } else {
                        push_history(
                            st,
                            "failover",
                            format!(
                                "Scan finished ({} tested, no better strategy found)",
                                outcome.tested_count
                            ),
                            false,
                        );
                    }
                })
            }
            Err(err) => {
                if !was_zapret_active {
                    let _ = self.stop_zapret_internal().await;
                }
                let _ = self.mutate_and_persist(|st| {
                    st.scan.running = false;
                    st.scan.finished_at = Some(now_unix_secs());
                    st.busy = String::new();
                    push_history(st, "failover", format!("Failover stopped: {err}"), false);
                });
                Err(err)
            }
        }
    }

    pub async fn cancel_scan(&self) -> ZhubResult<AppState> {
        {
            let slot = self.scan_cancel.lock().await;
            if let Some(ref token) = *slot {
                token.cancel();
            }
        }
        self.mutate_and_persist(|st| {
            st.scan.running = false;
            if st.busy == "failover" {
                st.busy = String::new();
            }
        })
    }

    pub async fn undo_strategy(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;

        let (prev_id, prev_raw) = {
            let mut undo = self.undo_snapshot.write().expect("undo lock");
            undo.take().ok_or_else(|| {
                ZhubError::NotFound("No previous strategy snapshot available to undo".to_string())
            })?
        };

        let (should_restart, game_settings) = {
            let st = self.state.read().expect("state lock");
            (st.zapret_active, st.game_settings.clone())
        };
        let prev_engine = self.strategy_engine_for(&prev_id, &prev_raw);
        if prev_engine == "zapret2" {
            platform::atomic_write_bytes(
                &self.current_zapret2_preset_path(),
                prev_raw.as_bytes(),
                false,
            )?;
            if should_restart {
                let mut guard = self.winws_guard.lock().await;
                platform::stop_zapret_process(&mut guard, &self.paths)?;
                *guard = platform::start_zapret2_scoped(
                    &self.paths,
                    &prev_raw,
                    &game_settings,
                    self.capture_scope().as_ref(),
                )?;
            }
        } else {
            let (cfg, _) = zapret_config::parse_config(&prev_raw)?;
            let rendered = render_strategy_config(&cfg, &self.paths)?;
            platform::atomic_write_bytes(&self.current_config_path(), rendered.as_bytes(), false)?;

            if should_restart {
                let mut guard = self.winws_guard.lock().await;
                platform::stop_zapret_process(&mut guard, &self.paths)?;
                *guard = platform::start_zapret_scoped(&self.paths, &cfg, self.capture_scope().as_ref(), Some((&prev_id, &game_settings)))?;
            }
        }

        self.mutate_and_persist(|st| {
            st.active_strategy = prev_id.clone();
            st.undo_available = false;
            push_history(
                st,
                "undo",
                format!("Restored previous strategy: {prev_id}"),
                true,
            );
        })
    }

    pub fn get_zapret_config(&self, strategy_id: Option<String>) -> ZhubResult<ZapretConfigPayload> {
        let raw = self.read_current_raw_config(strategy_id.as_deref())?;
        let (state_domains, game_settings) = {
            let st = self.state.read().expect("state lock");
            (st.custom_domains.clone(), st.game_settings.clone())
        };
        let custom_domains = if !state_domains.is_empty() {
            state_domains
        } else {
            platform::read_hostlist_file(&self.paths.lists_dir.join("zapret-hosts-user.txt"))
        };
        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);

        if zapret_config::is_zapret2_text(&raw) {
            let win_args = zapret_config::compile_zapret2_args_with_options(
                &raw,
                &self.paths.lua_dir,
                &self.paths.lists_dir,
                &self.paths.fake_dir,
                true,
                &game_settings,
            )
            .unwrap_or_default();
            let lin_args = zapret_config::compile_zapret2_args_with_options(
                &raw,
                &self.paths.lua_dir,
                &self.paths.lists_dir,
                &self.paths.fake_dir,
                false,
                &game_settings,
            )
            .unwrap_or_default();
            let winws_preview = if win_args.is_empty() {
                String::new()
            } else {
                format!("winws2.exe {}", win_args.join(" "))
            };
            let linux_preview = if lin_args.is_empty() {
                String::new()
            } else {
                format!("NFQWS2_OPT='\n{}\n'", lin_args.join("\n"))
            };
            let parsed_v2 = zapret_config::parse_zapret2_rules(&raw);
            return Ok(ZapretConfigPayload {
                config: parsed_v2,
                custom_domains,
                exclude_domains,
                linux_preview,
                winws_preview,
                strategy_id,
                raw_warning: "Zapret 2 Lua strategy (read-only preview)".to_string(),
            });
        }

        let (config, raw_warning) = zapret_config::parse_config(&raw)?;
        let linux_preview = render_strategy_config(&config, &self.paths).unwrap_or_default();
        let active_id = strategy_id.clone().unwrap_or_else(|| self.get_state().active_strategy);
        let builtin = if cfg!(windows) {
            catalog::classic_args(&active_id, &config, &self.paths, &game_settings)?
        } else { None };
        let winws_preview = if let Some(args) = builtin {
            zapret_config::format_winws_command(&args)
        } else {
            zapret_config::preview_winws_command(
                &config, &self.paths.zapret_dir, &self.paths.lists_dir, &self.paths.fake_dir,
            ).unwrap_or_default()
        };

        Ok(ZapretConfigPayload {
            config,
            custom_domains,
            exclude_domains,
            linux_preview,
            winws_preview,
            strategy_id,
            raw_warning,
        })
    }

    pub async fn save_zapret_config(&self, req: SaveZapretConfigRequest) -> ZhubResult<AppState> {
        zapret_config::validate_config(&req.config)?;
        let _op = self.op_lock.lock().await;

        let game_settings = self.state.read().expect("state lock").game_settings.clone();
        let rendered = render_strategy_config(&req.config, &self.paths)?;
        game_fixes::write_user_exclude_domains(&self.paths, &req.exclude_domains)?;
        game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &game_settings,
            &req.custom_domains,
            &req.exclude_domains,
        )?;
        platform::atomic_write_bytes(&self.current_config_path(), rendered.as_bytes(), false)?;

        let should_restart = req.apply_now && self.state.read().expect("state lock").zapret_active;
        if should_restart {
            let mut guard = self.winws_guard.lock().await;
            platform::stop_zapret_process(&mut guard, &self.paths)?;
            *guard = {
                let st = self.get_state();
                platform::start_zapret_scoped(&self.paths, &req.config, self.capture_scope().as_ref(),
                    Some((&st.active_strategy, &st.game_settings)))?
            };
        }

        let custom_domains = dedup_strings(req.custom_domains);
        self.mutate_and_persist(|st| {
            st.custom_domains = custom_domains;
            push_history(
                st,
                "config",
                if should_restart {
                    "Saved and applied Zapret configuration"
                } else {
                    "Saved Zapret configuration"
                },
                true,
            );
        })
    }

    pub fn save_custom_strategy(&self, name: String, config: ZapretConfig) -> ZhubResult<AppState> {
        let slug = zapret_config::slugify_strategy_name(&name)?;
        if slug.is_empty() || slug.contains('/') || slug.contains('\\') || slug.contains("..") {
            return Err(ZhubError::validation("name", "invalid custom strategy name"));
        }
        zapret_config::validate_config(&config)?;

        let rendered = render_strategy_config(&config, &self.paths)?;
        let target = self
            .paths
            .custom_strategies_dir
            .join(format!("{slug}.config"));
        platform::atomic_write_bytes(&target, rendered.as_bytes(), false)?;

        let refreshed = catalog::list_strategies(Some(&self.paths.custom_strategies_dir));
        self.mutate_and_persist(|st| {
            st.strategies = refreshed;
            push_history(
                st,
                "strategy",
                format!("Saved custom strategy: custom-{slug}"),
                true,
            );
        })
    }

    pub fn delete_custom_strategy(&self, id: String) -> ZhubResult<AppState> {
        let raw_slug = id.strip_prefix("custom-").ok_or_else(|| {
            ZhubError::validation("id", "only custom strategies ('custom-...') can be deleted")
        })?;
        let slug = zapret_config::validate_strategy_slug(raw_slug)?;
        if slug.is_empty()
            || slug != raw_slug
            || slug.contains('/')
            || slug.contains('\\')
            || slug.contains("..")
        {
            return Err(ZhubError::validation("id", "invalid custom strategy id"));
        }

        let z2_target = self
            .paths
            .custom_strategies_dir
            .join(format!("{slug}.z2"));
        let v1_target = self
            .paths
            .custom_strategies_dir
            .join(format!("{slug}.config"));
        let mut removed_any = false;
        if z2_target.is_file() {
            std::fs::remove_file(&z2_target)?;
            removed_any = true;
        }
        if v1_target.is_file() {
            std::fs::remove_file(&v1_target)?;
            removed_any = true;
        }
        if !removed_any {
            return Err(ZhubError::NotFound(format!("custom strategy '{id}' not found")));
        }

        let refreshed = catalog::list_strategies(Some(&self.paths.custom_strategies_dir));
        self.mutate_and_persist(|st| {
            st.strategies = refreshed;
            st.favorite_strategies.retain(|s| s != &id);
            push_history(st, "strategy", format!("Deleted custom strategy: {id}"), true);
        })
    }

    pub async fn import_strategy(
        &self,
        name: String,
        content: String,
        apply_now: bool,
    ) -> ZhubResult<AppState> {
        let imported = zapret_config::parse_import_strategy_any(
            &content,
            &name,
            &self.paths.lua_dir,
            &self.paths.lists_dir,
            &self.paths.fake_dir,
        )?;

        let (strategy_id, engine_label) = match imported {
            zapret_config::ImportedStrategy::Zapret2 {
                name: suggested_name,
                raw_preset,
            } => {
                let slug = slugify_imported_strategy(&suggested_name, &content);
                let target = self
                    .paths
                    .custom_strategies_dir
                    .join(format!("{slug}.z2"));
                let stale_v1 = self
                    .paths
                    .custom_strategies_dir
                    .join(format!("{slug}.config"));
                let _ = std::fs::remove_file(&stale_v1);
                platform::atomic_write_bytes(&target, raw_preset.as_bytes(), false)?;
                (format!("custom-{slug}"), "zapret2")
            }
            zapret_config::ImportedStrategy::Zapret1 {
                name: suggested_name,
                config: cfg,
            } => {
                let slug = slugify_imported_strategy(&suggested_name, &content);
                let rendered = zapret_config::render_linux_config(&cfg, "/opt/zapret")?;
                let target = self
                    .paths
                    .custom_strategies_dir
                    .join(format!("{slug}.config"));
                let stale_v2 = self
                    .paths
                    .custom_strategies_dir
                    .join(format!("{slug}.z2"));
                let _ = std::fs::remove_file(&stale_v2);
                platform::atomic_write_bytes(&target, rendered.as_bytes(), false)?;
                (format!("custom-{slug}"), "zapret1")
            }
        };

        let refreshed = catalog::list_strategies(Some(&self.paths.custom_strategies_dir));
        let state = self.mutate_and_persist(|st| {
            st.strategies = refreshed;
            push_history(
                st,
                "strategy",
                format!("Imported custom {engine_label} strategy: {strategy_id}"),
                true,
            );
        })?;

        if apply_now {
            self.run_failover(Some(strategy_id), true, false).await
        } else {
            Ok(state)
        }
    }

    pub fn export_strategy_link(&self, strategy_id: String) -> ZhubResult<String> {
        let raw = catalog::read_strategy_text(
            &strategy_id,
            Some(&self.paths.custom_strategies_dir),
        )?;
        let friendly_name = {
            let st = self.state.read().expect("state lock");
            st.strategies
                .iter()
                .find(|s| s.id == strategy_id)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| strategy_id.clone())
        };
        if zapret_config::is_zapret2_text(&raw) {
            return zapret_config::encode_zapret2_strategy_link(&friendly_name, &raw);
        }
        let (cfg, _) = zapret_config::parse_config(&raw)?;
        zapret_config::encode_strategy_link(&friendly_name, &cfg)
    }

    fn publish_release(&self, previous: Option<String>, tag: String, url: String, notes: String) -> bool {
        let snapshot = {
            let mut st = self.state.write().expect("state lock");
            // Do not overwrite a newer manual check that completed during this request.
            if st.updates.zhub_latest != previous || previous.as_ref() == Some(&tag) { return false; }
            st.updates.zhub_installable_tag = None;
            st.updates.zhub_update_available = updater::newer_stable_app_tag(ZHUB_VERSION, &tag);
            st.updates.zhub_latest = Some(tag);
            st.updates.zhub_release_url = url;
            st.updates.zhub_release_notes = notes;
            st.revision = st.revision.saturating_add(1);
            st.clone()
        };
        let _ = self.events.send(AppEvent::StateChanged(snapshot));
        true
    }

    fn confirm_polled_package(&self, tag: &str) {
        let snapshot = {
            let mut st = self.state.write().expect("state lock");
            // A newer manual check or HEAD can win while metadata is in flight.
            if st.updates.zhub_latest.as_deref() != Some(tag) || !st.updates.zhub_update_available
                || st.updates.zhub_installable_tag.as_deref() == Some(tag) { return; }
            st.updates.zhub_installable_tag = Some(tag.to_owned());
            st.revision = st.revision.saturating_add(1);
            st.clone()
        };
        let _ = self.events.send(AppEvent::StateChanged(snapshot));
    }

    pub async fn check_updates(&self) -> ZhubResult<AppState> {
        let (active_engine, observed_tag) = {
            let st = self.state.read().expect("state lock");
            (st.zapret_engine.clone(), st.updates.zhub_latest.clone())
        };
        let install = platform::detect_zapret_install_for_engine(&self.paths, &active_engine);
        let status = updater::check_all_updates_for_engine(
            &self.paths,
            &active_engine,
            install.v1_version.as_deref(),
            install.v2_version.as_deref(),
        )
        .await;
        let (distro, distro_pretty) = platform::detect_linux_distro();
        let fw_backend = crate::linux_fw::detect_firewall_backend();
        self.mutate_and_persist(|st| {
            let mut status = status;
            let superseded = st.updates.zhub_latest != observed_tag
                && status.zhub_latest != st.updates.zhub_latest;
            if superseded || status.zhub_latest.is_none() {
                // Keep discovery across a transient failure, but never let failed or
                // stale metadata manufacture a capability for a different version.
                status.zhub_installable_tag = if superseded { st.updates.zhub_installable_tag.clone() } else { None };
                status.zhub_latest = st.updates.zhub_latest.clone();
                status.zhub_release_notes = st.updates.zhub_release_notes.clone();
                status.zhub_release_url = st.updates.zhub_release_url.clone();
                status.zhub_update_available = st.updates.zhub_update_available;
            }
            st.updates = status;
            st.zapret_install = install;
            st.distro = distro;
            st.distro_pretty = distro_pretty;
            st.capabilities.firewall_backend = fw_backend;
        })
    }

    fn require_combined_off(&self) -> ZhubResult<()> {
        let st = self.state.read().expect("state lock");
        if st.mode == "combined" || (st.mode == "zapret" && st.tunnel_started_at.is_some()) {
            let msg = if st.ui_prefs.language == "ru" {
                "Сначала отключите защиту на главной странице."
            } else {
                "Turn off protection on the Home page first."
            };
            return Err(ZhubError::Busy(msg.into()));
        }
        Ok(())
    }

    pub async fn install_official_zapret(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.require_combined_off()?;
        let engine = self.state.read().expect("state lock").zapret_engine.clone();

        self.emit_ephemeral(|st| {
            st.busy = "install".to_string();
        });

        // Stop active zapret process first so binaries/drivers are not locked.
        let _ = self.stop_zapret_internal().await;

        let events = self.events.clone();
        let install_res =
            updater::install_official_zapret_for_engine(&self.paths, &engine, move |progress| {
                let _ = events.send(AppEvent::DownloadProgress(progress));
            })
            .await;

        let label = if engine == "zapret2" {
            "Zapret 2"
        } else {
            "Zapret"
        };

        match install_res {
            Ok(install) => {
                let caps = self.detect_capabilities_live();
                let ver = install.installed_version.clone();
                self.mutate_and_persist(|st| {
                    st.busy = String::new();
                    st.zapret_active = false;
                    st.zapret_install = install;
                    st.capabilities = caps;
                    st.updates.zapret_installed = ver.clone();
                    st.updates.zapret_update_available = false;
                    if engine == "zapret2" {
                        st.updates.zapret2_installed = ver.clone();
                        st.updates.zapret2_update_available = false;
                    }
                    push_history(
                        st,
                        "install",
                        format!(
                            "Installed official {label} ({})",
                            ver.as_deref().unwrap_or("unknown")
                        ),
                        true,
                    );
                })
            }
            Err(err) => {
                let _ = self.mutate_and_persist(|st| {
                    st.busy = String::new();
                    push_history(st, "install", format!("{label} install failed: {err}"), false);
                });
                Err(err)
            }
        }
    }

    pub async fn diagnose_installation(&self) -> ZhubResult<DiagnosticReport> {
        let (engine, autostart, report) = {
            let st = self.state.read().expect("state lock");
            (
                st.zapret_engine.clone(),
                st.autostart,
                st.autostart_report.clone(),
            )
        };
        let mut diagnostic =
            platform::diagnose_installation_for_engine(&self.paths, &engine).await;
        let ok = !autostart
            || (report.xdg_entry
                && (report.session_entry.is_some()
                    || matches!(report.environment.as_str(), "xdg" | "windows")));
        diagnostic.items.retain(|item| item.id != "autostart");
        diagnostic.items.push(DiagnosticItem {
            id: "autostart".to_string(),
            label: "Autostart".to_string(),
            ok,
            detail: match &report.session_entry {
                Some(path) => format!("{} ({})", report.detail, path),
                None => report.detail.clone(),
            },
            severity: if ok { "info".to_string() } else { "warning".to_string() },
            targets: Vec::new(),
        });
        diagnostic.ok = diagnostic.ok && ok;
        Ok(diagnostic)
    }

    async fn restart_zapret_if_active(&self) -> ZhubResult<()> {
        let (is_active, active_strategy) = {
            let st = self.state.read().expect("state lock");
            (st.zapret_active && matches!(st.mode.as_str(), "zapret" | "combined"), st.active_strategy.clone())
        };
        if is_active && !active_strategy.is_empty() {
            self.apply_strategy_internal(&active_strategy).await?;
        }
        Ok(())
    }

    pub async fn update_game_settings(&self, patch: GameSettingsPatch) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;

        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        if let Some(mode) = patch.game_filter_mode {
            let norm = mode.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "disabled" | "all" | "tcp" | "udp") {
                return Err(ZhubError::validation(
                    "game_filter_mode",
                    format!("Unsupported Game Filter mode: {mode:?}"),
                ));
            }
            next_settings.game_filter_mode = norm;
        }
        if let Some(tcp) = patch.game_filter_tcp_ports {
            next_settings.game_filter_tcp_ports = game_fixes::validate_port_spec(&tcp)?;
        }
        if let Some(udp) = patch.game_filter_udp_ports {
            next_settings.game_filter_udp_ports = game_fixes::validate_port_spec(&udp)?;
        }
        if let Some(ipset) = patch.ipset_mode {
            let norm = ipset.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "none" | "loaded" | "any") {
                return Err(ZhubError::validation(
                    "ipset_mode",
                    format!("Unsupported IPSet mode: {ipset:?}"),
                ));
            }
            next_settings.ipset_mode = norm;
        }
        if let Some(fake) = patch.active_game_udp_fake {
            next_settings.active_game_udp_fake = game_fixes::validate_fake_filename(&fake)?;
        }
        if let Some(fake) = patch.active_discord_udp_fake {
            next_settings.active_discord_udp_fake = game_fixes::validate_fake_filename(&fake)?;
        }
        if let Some(ws) = patch.youtube_ws_mode {
            let norm = ws.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "disabled" | "ws-disorder" | "ws-disorder2" | "ws-fake") {
                return Err(ZhubError::validation(
                    "youtube_ws_mode",
                    format!("Unsupported YouTube WS mode: {ws:?}"),
                ));
            }
            next_settings.youtube_ws_mode = norm;
        }
        if let Some(profile) = patch.game_profile {
            let norm = profile.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "default" | "gv1" | "gv2" | "gv3" | "gv4" | "xtreme") {
                return Err(ZhubError::validation(
                    "game_profile",
                    format!("Unsupported game profile: {profile:?}"),
                ));
            }
            next_settings.game_profile = norm.clone();
            if let Some((_, recommended_fake)) = game_fixes::game_profile_spec(&norm) {
                next_settings.active_game_udp_fake = recommended_fake.to_string();
                if next_settings.game_filter_mode == "disabled" {
                    next_settings.game_filter_mode = "all".to_string();
                }
            }
        }
        if let Some(fixes) = patch.enabled_fixes {
            let valid_ids: HashSet<String> = game_fixes::builtin_game_fixes()
                .into_iter()
                .map(|f| f.id)
                .collect();
            next_settings.enabled_fixes = dedup_strings(fixes)
                .into_iter()
                .filter(|id| valid_ids.contains(id))
                .collect();
        }
        if let Some(ips) = patch.custom_game_ips {
            let mut normalized = Vec::with_capacity(ips.len());
            for raw in ips {
                normalized.push(game_fixes::normalize_ip_or_cidr(&raw)?);
            }
            next_settings.custom_game_ips = dedup_strings(normalized);
        }
        if let Some(excl_ips) = patch.custom_game_exclude_ips {
            let mut normalized = Vec::with_capacity(excl_ips.len());
            for raw in excl_ips {
                normalized.push(game_fixes::normalize_ip_or_cidr(&raw)?);
            }
            next_settings.custom_game_exclude_ips = dedup_strings(normalized);
        }

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;
        let available_fakes = game_fixes::list_available_fakes(&self.paths.fake_dir);

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            st.available_fakes = available_fakes;
            push_history(
                st,
                "config",
                format!(
                    "Game settings updated (GameFilter: {}, IPSet: {})",
                    next_settings.game_filter_mode, next_settings.ipset_mode
                ),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn apply_game_fix(
        &self,
        fix_id: String,
        enabled: bool,
        apply_recommended: bool,
    ) -> ZhubResult<AppState> {
        let catalog = game_fixes::builtin_game_fixes();
        let fix = catalog
            .iter()
            .find(|f| f.id == fix_id)
            .cloned()
            .ok_or_else(|| ZhubError::NotFound(format!("Unknown game fix '{fix_id}'")))?;

        let _op = self.op_lock.lock().await;
        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        if enabled {
            // Enforce mutual exclusion between FACEIT bypass and FACEIT/Steam exclude
            if fix.id == "faceit_eu_bypass" {
                next_settings
                    .enabled_fixes
                    .retain(|id| id != "faceit_steam_exclude");
            } else if fix.id == "faceit_steam_exclude" {
                next_settings
                    .enabled_fixes
                    .retain(|id| id != "faceit_eu_bypass");
            }
            if !next_settings.enabled_fixes.contains(&fix.id) {
                next_settings.enabled_fixes.push(fix.id.clone());
            }
            if apply_recommended {
                if fix.kind == "bypass" {
                    if let Some(ref gf) = fix.recommended_game_filter {
                        next_settings.game_filter_mode =
                            match (next_settings.game_filter_mode.as_str(), gf.as_str()) {
                                ("all", _) | (_, "all") => "all".to_string(),
                                ("tcp", "udp") | ("udp", "tcp") => "all".to_string(),
                                ("disabled", rec) => rec.to_string(),
                                (cur, _) => cur.to_string(),
                            };
                    }
                    if let Some(ref udp) = fix.recommended_udp_ports {
                        next_settings.game_filter_udp_ports = udp.clone();
                    }
                    if let Some(ref ipset) = fix.recommended_ipset_mode {
                        next_settings.ipset_mode =
                            match (next_settings.ipset_mode.as_str(), ipset.as_str()) {
                                ("any", _) | (_, "any") => "any".to_string(),
                                ("none", rec) => rec.to_string(),
                                (cur, _) => cur.to_string(),
                            };
                    }
                    if let Some(ref fake) = fix.recommended_udp_fake {
                        if fix.id == "discord_voice_fix" {
                            next_settings.active_discord_udp_fake = fake.clone();
                        } else {
                            next_settings.active_game_udp_fake = fake.clone();
                        }
                    }
                } else {
                    // Exclude fixes only disable GameFilter / IPSet if no bypass fixes remain enabled
                    let has_bypass_enabled = next_settings.enabled_fixes.iter().any(|eid| {
                        catalog
                            .iter()
                            .any(|item| item.id == *eid && item.kind == "bypass")
                    });
                    if !has_bypass_enabled {
                        if let Some(ref gf) = fix.recommended_game_filter {
                            next_settings.game_filter_mode = gf.clone();
                        }
                        if let Some(ref ipset) = fix.recommended_ipset_mode {
                            next_settings.ipset_mode = ipset.clone();
                        }
                    }
                }
            }
        } else {
            next_settings.enabled_fixes.retain(|id| id != &fix.id);
        }

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;
        let available_fakes = game_fixes::list_available_fakes(&self.paths.fake_dir);

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            st.available_fakes = available_fakes;
            push_history(
                st,
                "config",
                if enabled {
                    format!("Applied game fix: {}", fix.name)
                } else {
                    format!("Disabled game fix: {}", fix.name)
                },
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn update_flowseal_ipset(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.emit_ephemeral(|st| {
            st.busy = "ipset".to_string();
        });

        let dl_res = game_fixes::download_flowseal_ipset(&self.paths).await;
        let downloaded_count = match dl_res {
            Ok(cnt) => cnt,
            Err(err) => {
                self.emit_ephemeral(|st| {
                    st.busy = String::new();
                });
                return Err(err);
            }
        };

        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };
        next_settings.ipset_mode = "loaded".to_string();
        next_settings.ipset_updated_at = Some(now_unix_secs());

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt.max(downloaded_count);

        let updated = self.mutate_and_persist(|st| {
            st.busy = String::new();
            st.game_settings = next_settings.clone();
            push_history(
                st,
                "config",
                format!("Updated Flowseal IPSet ({loaded_cnt} CIDRs)"),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn check_strategy_updates(&self) -> StrategyUpdateReport {
        updater::check_strategy_updates(&self.paths).await
    }

    pub async fn sync_upstream_strategies(
        &self,
        filenames: Vec<String>,
    ) -> ZhubResult<StrategySyncOutcome> {
        let _op = self.op_lock.lock().await;
        let (added, updated, skipped) =
            updater::sync_upstream_strategies(&self.paths, &filenames).await?;
        let refreshed = catalog::list_strategies(Some(&self.paths.custom_strategies_dir));
        let state = self.mutate_and_persist(|st| {
            st.strategies = refreshed;
            if added > 0 || updated > 0 {
                push_history(
                    st,
                    "strategy",
                    format!("Synced upstream strategies (added: {added}, updated: {updated})"),
                    true,
                );
            }
        })?;
        Ok(StrategySyncOutcome {
            added,
            updated,
            skipped,
            state,
        })
    }

    pub async fn test_game_fixes(&self) -> ZhubResult<GameTestReport> {
        let (engine, zapret_active, active_strategy, settings) = {
            let st = self.state.read().expect("state lock");
            let strat_name = st
                .strategies
                .iter()
                .find(|s| s.id == st.active_strategy)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| st.active_strategy.clone());
            (
                st.zapret_engine.clone(),
                st.zapret_active,
                strat_name,
                st.game_settings.clone(),
            )
        };

        Ok(game_fixes::probe_game_endpoints(
            &self.paths,
            &engine,
            zapret_active,
            &active_strategy,
            &settings,
        )
        .await)
    }

    pub async fn probe_custom_game_server(
        &self,
        address: String,
    ) -> ZhubResult<CustomServerProbeResult> {
        game_fixes::probe_custom_game_server(&address).await
    }

    pub async fn probe_custom_endpoint(
        &self,
        address: String,
        port: Option<u16>,
    ) -> ZhubResult<CustomEndpointProbeResult> {
        probe::probe_custom_endpoint(&address, port)
            .await
            .map_err(|msg| ZhubError::validation("address", msg))
    }

    pub async fn add_custom_game_ip(
        &self,
        address: String,
        mode: String,
    ) -> ZhubResult<AppState> {
        let mode_norm = mode.trim().to_ascii_lowercase();
        if mode_norm != "bypass" && mode_norm != "exclude" {
            return Err(ZhubError::validation(
                "mode",
                format!("Unsupported custom game IP mode '{mode}'; expected 'bypass' or 'exclude'"),
            ));
        }

        let cidr = match game_fixes::normalize_ip_or_cidr(&address) {
            Ok(c) => c,
            Err(_) => {
                let (host, port) = game_fixes::parse_game_server_address(&address)?;
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    match ip {
                        std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                        std::net::IpAddr::V6(v6) => format!("{v6}/128"),
                    }
                } else {
                    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::net::lookup_host((host.as_str(), port)),
                    )
                    .await
                    .map_err(|_| {
                        ZhubError::Network(format!("DNS resolve timed out for '{host}'"))
                    })?
                    .map_err(|e| {
                        ZhubError::Network(format!("Failed to resolve '{host}': {e}"))
                    })?
                    .collect();
                    let chosen = addrs
                        .iter()
                        .find(|a| a.is_ipv4())
                        .or_else(|| addrs.first())
                        .ok_or_else(|| {
                            ZhubError::NotFound(format!("No IP addresses found for '{host}'"))
                        })?;
                    match chosen.ip() {
                        std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                        std::net::IpAddr::V6(v6) => format!("{v6}/128"),
                    }
                }
            }
        };

        let _op = self.op_lock.lock().await;
        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        if mode_norm == "bypass" {
            if !next_settings.custom_game_ips.contains(&cidr) {
                next_settings.custom_game_ips.push(cidr.clone());
            }
            if next_settings.ipset_mode == "none" {
                next_settings.ipset_mode = "loaded".to_string();
            }
        } else if !next_settings.custom_game_exclude_ips.contains(&cidr) {
            next_settings.custom_game_exclude_ips.push(cidr.clone());
        }

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            push_history(
                st,
                "config",
                format!("Added custom game IP ({mode_norm}): {cidr}"),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn remove_custom_game_ip(
        &self,
        cidr: String,
        mode: String,
    ) -> ZhubResult<AppState> {
        let mode_norm = mode.trim().to_ascii_lowercase();
        if mode_norm != "bypass" && mode_norm != "exclude" {
            return Err(ZhubError::validation(
                "mode",
                format!("Unsupported custom game IP mode '{mode}'; expected 'bypass' or 'exclude'"),
            ));
        }

        let trimmed = cidr.trim().to_string();
        if trimmed.is_empty() {
            return Err(ZhubError::validation("cidr", "CIDR cannot be empty"));
        }
        let normalized_alt = game_fixes::normalize_ip_or_cidr(&trimmed).ok();

        let _op = self.op_lock.lock().await;
        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        let list = if mode_norm == "bypass" {
            &mut next_settings.custom_game_ips
        } else {
            &mut next_settings.custom_game_exclude_ips
        };
        list.retain(|entry| {
            entry != &trimmed && normalized_alt.as_deref() != Some(entry.as_str())
        });

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            push_history(
                st,
                "config",
                format!("Removed custom game IP ({mode_norm}): {trimmed}"),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub fn check_network_conflicts(&self) -> ZhubResult<Vec<DiagnosticItem>> {
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy(
            "Network state is changing; retry the conflict check".into()))?;
        self.check_network_conflicts_unlocked()
    }

    fn check_network_conflicts_unlocked(&self) -> ZhubResult<Vec<DiagnosticItem>> {
        let st = self.get_state();
        let active_uses_ts = if !st.active_strategy.is_empty() {
            catalog::read_strategy_text(&st.active_strategy, Some(&self.paths.custom_strategies_dir))
                .ok()
                .map(|raw| {
                    let args: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
                    platform::args_use_tcp_timestamps(&args)
                })
                .unwrap_or(false)
        } else {
            false
        };
        let sni_hosts_active = st.game_settings.twitch_1080p_mode == "sni_proxy"
            && st.game_settings.twitch_sni_active_ip.is_some();
        let zhub_vpn_runtime = self
            .running_vpn
            .read()
            .expect("runtime lock")
            .as_ref()
            .map(|r| match r.kind.as_str() {
                "openvpn" => "openvpn",
                "amneziawg" => "amneziawg",
                _ => "sing-box",
            });
        let mut own_pids = vec![std::process::id()];
        let winws_guard = self.winws_guard.try_lock().map_err(|_| ZhubError::Busy(
            "Network state is changing; retry the conflict check".into()))?;
        if let Some(pid) = winws_guard.as_ref().and_then(|w| w.pid()) {
            own_pids.push(pid);
        }
        // Preserve the live child handle through process classification. An
        // unavailable guard is not an empty or external process snapshot.
        let mut vpn_guard = self.vpn_guard.try_lock().map_err(|_| ZhubError::Busy(
            "Network state is changing; retry the conflict check".into()))?;
        if let Some(pid) = vpn_guard.as_mut().and_then(|v| v.live_pid()) {
            own_pids.push(pid);
        }
        platform::check_network_conflicts(
            st.zapret_active || st.scan.running,
            zhub_vpn_runtime,
            active_uses_ts,
            sni_hosts_active,
            Some(&self.paths.data_dir),
            &own_pids,
        )
    }

    pub fn stop_conflict_target(
        &self,
        pid: Option<u32>,
        service: Option<String>,
    ) -> ZhubResult<Vec<DiagnosticItem>> {
        let svc_clean = service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if pid.is_none() && svc_clean.is_none() {
            return Err(ZhubError::validation(
                "conflict",
                "Expected a process PID or Windows service name",
            ));
        }
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy(
            "Network state is changing; retry the conflict check".into()))?;
        let current = self.check_network_conflicts_unlocked()?;
        let matched = current
            .iter()
            .flat_map(|it| it.targets.iter())
            .find(|t| match (pid, svc_clean) {
                (Some(p), Some(s)) => {
                    t.pid == Some(p)
                        && t.service
                            .as_deref()
                            .is_some_and(|ts| ts.eq_ignore_ascii_case(s))
                }
                (Some(p), None) => t.pid == Some(p),
                (None, Some(s)) => t
                    .service
                    .as_deref()
                    .is_some_and(|ts| ts.eq_ignore_ascii_case(s)),
                (None, None) => false,
            })
            .cloned();
        let Some(target) = matched else {
            return Ok(current);
        };
        // A PID from a diagnostic snapshot is not a stable foreign-process
        // identity. Never terminate an unverified sing-box by PID.
        if target.process.eq_ignore_ascii_case("sing-box.exe")
            || target.process.eq_ignore_ascii_case("sing-box")
        {
            return Err(ZhubError::Config(
                "sing-box ownership is unconfirmed; close it in the owning app".into()));
        }
        platform::stop_conflict_target(&target)?;
        std::thread::sleep(Duration::from_millis(300));
        self.check_network_conflicts_unlocked()
    }

    pub async fn test_youtube_cdn(&self) -> ZhubResult<GameTestReport> {
        let (engine, zapret_active, active_strategy) = {
            let st = self.state.read().expect("state lock");
            let name = st
                .strategies
                .iter()
                .find(|s| s.id == st.active_strategy)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| st.active_strategy.clone());
            (st.zapret_engine.clone(), st.zapret_active, name)
        };
        Ok(game_fixes::probe_youtube_cdn(&engine, zapret_active, &active_strategy).await)
    }

    pub async fn generate_warp_profile(
        &self,
        format: Option<&str>,
        options: Option<crate::types::WarpGeneratorOptions>,
    ) -> ZhubResult<AppState> {
        let format = if options.is_some() {
            None
        } else {
            validate_warp_profile_format(format)?
        };
        let _op = self.op_lock.lock().await;
        self.require_profile_store_ready()?;
        let masque = format == Some("masque-accepted");
        let profile = if let Some(opts) = options {
            crate::warp::register_warp_profile_with_options(&opts).await?
        } else if masque {
            crate::masque::register(&self.paths).await?
        } else {
            crate::warp::register_warp_profile(format).await?
        };
        self.store_generated_warp_profile(profile)
    }

    // Caller holds op_lock. Creating a profile must not rotate credentials or
    // disconnect an existing tunnel: names and IDs can also come from backups.
    fn store_generated_warp_profile(&self, mut profile: VpnProfileSecret) -> ZhubResult<AppState> {
        let masque = profile.kind == "masque";
        let (profiles, summary) = {
            let stored = self.secrets.read().expect("secrets lock");
            if stored.iter().any(|existing| existing.id == profile.id) {
                return Err(ZhubError::Config("Generated WARP profile ID already exists".into()));
            }
            let names: HashSet<_> = stored.iter().map(|p| p.name.as_str()).collect();
            if names.contains(profile.name.as_str()) {
                let base = profile.name.clone();
                let mut n = 2;
                loop {
                    profile.name = format!("{base} ({n})");
                    if !names.contains(profile.name.as_str()) { break; }
                    n += 1;
                }
            }
            let summary = profile.to_summary(None);
            let mut next = stored.clone();
            next.push(profile);
            (next, summary)
        };
        let committed = self.commit_profile_update(Some(profiles), |st| {
            let detail = format!("Generated {} profile", summary.name);
            st.profiles.push(summary);
            push_history(st, "vpn", detail, true);
        })?;
        // Enrollment can be retried from its pending file until both local writes succeed.
        if masque && cfg!(windows) {
            let _ = std::fs::remove_file(self.paths.config_dir.join("masque-pending.json"));
        }
        Ok(committed)
    }

    pub async fn reinstall_zapret(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.require_combined_off()?;
        let (engine, mode) = {
            let st = self.state.read().expect("state lock");
            (st.zapret_engine.clone(), st.mode.clone())
        };
        self.emit_ephemeral(|st| {
            st.busy = "install".to_string();
        });
        if mode == "zapret" {
            let _ = self.stop_stack().await;
        } else {
            let _ = self.stop_zapret_internal().await;
        }
        let target_dir = if engine == "zapret2" {
            self.paths.zapret2_dir.clone()
        } else {
            self.paths.zapret_dir.clone()
        };
        if target_dir.is_dir() {
            let _ = std::fs::remove_dir_all(&target_dir);
        }
        #[cfg(target_os = "linux")]
        {
            let nft_bin = ["/usr/sbin/nft", "/sbin/nft", "nft"]
                .into_iter()
                .find(|p| *p == "nft" || std::path::Path::new(p).is_file())
                .unwrap_or("nft");
            for tbl in ["zhub_zapret", "zapret", "zapret2"] {
                let _ = std::process::Command::new(nft_bin)
                    .args(["delete", "table", "inet", tbl])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
        let _ = self.paths.ensure_dirs();
        let events = self.events.clone();
        let install_res =
            updater::install_official_zapret_for_engine(&self.paths, &engine, move |progress| {
                let _ = events.send(AppEvent::DownloadProgress(progress));
            })
            .await;
        let label = if engine == "zapret2" { "Zapret 2" } else { "Zapret" };
        let caps = self.detect_capabilities_live();
        match install_res {
            Ok(install) => {
                let ver = install.installed_version.clone();
                self.mutate_and_persist(|st| {
                    st.busy = String::new();
                    st.mode = "off".to_string();
                    st.zapret_active = false;
                    st.zapret_install = install;
                    st.capabilities = caps;
                    push_history(
                        st,
                        "install",
                        format!("Cleanly reinstalled {label} ({})", ver.as_deref().unwrap_or("unknown")),
                        true,
                    );
                })
            }
            Err(err) => {
                let install = platform::detect_zapret_install_for_engine(&self.paths, &engine);
                let _ = self.mutate_and_persist(|st| {
                    st.busy = String::new();
                    st.mode = "off".to_string();
                    st.zapret_active = false;
                    st.zapret_install = install;
                    st.capabilities = caps;
                });
                Err(err)
            }
        }
    }

    pub async fn set_twitch_1080p_mode(
        &self,
        mode: String,
        custom_ip: Option<String>,
        services: Option<Vec<String>>,
    ) -> ZhubResult<AppState> {
        let mode_norm = mode.trim().to_ascii_lowercase();
        if !matches!(mode_norm.as_str(), "off" | "vpn" | "sni_proxy") {
            return Err(ZhubError::validation(
                "twitch_1080p_mode",
                format!("Unsupported geo-bypass mode '{mode}'; expected 'off', 'vpn', or 'sni_proxy'"),
            ));
        }

        let _op = self.op_lock.lock().await;
        let custom_trimmed = custom_ip
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let (prev_mode, existing_bundles) = {
            let st = self.state.read().expect("state lock");
            (
                st.game_settings.twitch_1080p_mode.clone(),
                st.game_settings.geo_services.clone(),
            )
        };
        let active_bundles = crate::twitch_1080p::sanitize_geo_bundles(
            services.as_deref().unwrap_or(&existing_bundles),
        );
        let effective_mode = mode_norm.clone();
        let active_domains = crate::twitch_1080p::domains_for_geo_bundles(&active_bundles);
        let probe_targets = crate::twitch_1080p::probe_targets_for_geo_bundles(&active_bundles);

        match effective_mode.as_str() {
            "off" => {
                let quiet_selection_update = prev_mode == "off" && services.is_some() && custom_trimmed.is_empty();
                if !quiet_selection_update {
                    if let Err(err) = crate::twitch_1080p::remove_hosts_entry() {
                        tracing::warn!("failed to remove geo-bypass SNI hosts block: {err}");
                    } else {
                        crate::twitch_1080p::flush_dns_cache_async().await;
                    }
                }
                let running = self.running_vpn.read().expect("runtime lock").clone();
                self.mutate_and_persist(|st| {
                    st.domain_rules
                        .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                    st.game_settings.twitch_1080p_mode = "off".to_string();
                    st.game_settings.twitch_sni_active_ip = None;
                    st.game_settings.twitch_sni_last_ms = None;
                    if services.is_some() {
                        st.game_settings.geo_services = active_bundles.clone();
                    }
                    if !custom_trimmed.is_empty() {
                        st.game_settings.twitch_sni_ip = custom_trimmed.clone();
                    }
                    st.combined_pending = st.mode != "off"
                        && running
                            .as_ref()
                            .is_some_and(|active| active.domains != st.domain_rules);
                    if !quiet_selection_update {
                        push_history(st, "config", "Disabled geo-bypass mode", true);
                    }
                })
            }
            "vpn" => {
                if prev_mode == "sni_proxy" {
                    if let Err(err) = crate::twitch_1080p::remove_hosts_entry() {
                        tracing::warn!("failed to remove geo-bypass SNI hosts block: {err}");
                    } else {
                        crate::twitch_1080p::flush_dns_cache_async().await;
                    }
                }
                let running = self.running_vpn.read().expect("runtime lock").clone();
                self.mutate_and_persist(|st| {
                    st.domain_rules
                        .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                    for domain in &active_domains {
                        if !st
                            .domain_rules
                            .iter()
                            .any(|r| r.domain_suffix.eq_ignore_ascii_case(domain))
                        {
                            st.domain_rules.push(DomainRouteRule {
                                domain_suffix: (*domain).to_string(),
                                route: "vpn".to_string(),
                                source: crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE.to_string(),
                            });
                        }
                    }
                    st.game_settings.twitch_1080p_mode = "vpn".to_string();
                    st.game_settings.geo_services = active_bundles.clone();
                    st.game_settings.twitch_sni_active_ip = None;
                    st.game_settings.twitch_sni_last_ms = None;
                    st.combined_pending = st.mode != "off"
                        && ((!active_domains.is_empty()
                            && running
                                .as_ref()
                                .is_none_or(|active| active.domains != st.domain_rules))
                            || running
                                .as_ref()
                                .is_some_and(|active| active.domains != st.domain_rules));
                    if active_bundles.is_empty() {
                        push_history(
                            st,
                            "config",
                            "Selected geo-bypass via VPN (no services selected yet)",
                            true,
                        );
                    } else {
                        push_history(
                            st,
                            "config",
                            format!("Enabled geo-bypass via VPN ({})", active_bundles.join(", ")),
                            true,
                        );
                    }
                })
            }
            "sni_proxy" => {
                if active_domains.is_empty() {
                    if prev_mode == "sni_proxy" {
                        if let Err(err) = crate::twitch_1080p::remove_hosts_entry() {
                            tracing::warn!("failed to remove geo-bypass SNI hosts block: {err}");
                        } else {
                            crate::twitch_1080p::flush_dns_cache_async().await;
                        }
                    }
                    let running = self.running_vpn.read().expect("runtime lock").clone();
                    return self.mutate_and_persist(|st| {
                        st.domain_rules
                            .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                        st.game_settings.twitch_1080p_mode = "sni_proxy".to_string();
                        st.game_settings.geo_services = Vec::new();
                        st.game_settings.twitch_sni_ip = custom_trimmed.clone();
                        st.game_settings.twitch_sni_active_ip = None;
                        st.game_settings.twitch_sni_last_ms = None;
                        st.combined_pending = st.mode != "off"
                            && running
                                .as_ref()
                                .is_some_and(|active| active.domains != st.domain_rules);
                        push_history(
                            st,
                            "config",
                            "Selected geo-bypass via SNI proxy (no services selected yet)",
                            true,
                        );
                    });
                }
                let probe = crate::twitch_1080p::find_best_sni_proxy_for_domains(
                    (!custom_trimmed.is_empty()).then_some(custom_trimmed.as_str()),
                    &probe_targets,
                )
                .await?;
                let ip: std::net::IpAddr = crate::twitch_1080p::parse_sni_ip(&probe.ip)?;
                crate::twitch_1080p::write_hosts_for_domains(ip, &active_domains)?;
                crate::twitch_1080p::flush_dns_cache_async().await;
                let running = self.running_vpn.read().expect("runtime lock").clone();
                self.mutate_and_persist(|st| {
                    st.domain_rules
                        .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                    st.game_settings.twitch_1080p_mode = "sni_proxy".to_string();
                    st.game_settings.geo_services = active_bundles.clone();
                    st.game_settings.twitch_sni_ip = custom_trimmed.clone();
                    st.game_settings.twitch_sni_active_ip = Some(probe.ip.clone());
                    st.game_settings.twitch_sni_last_ms = Some(probe.ms);
                    st.combined_pending = st.mode != "off"
                        && running
                            .as_ref()
                            .is_some_and(|active| active.domains != st.domain_rules);
                    push_history(
                        st,
                        "config",
                        format!(
                            "Enabled geo-bypass via SNI proxy {} ({}, {} ms) for {}",
                            probe.ip,
                            probe.region,
                            probe.ms,
                            active_bundles.join(", ")
                        ),
                        true,
                    );
                })
            }
            _ => unreachable!(),
        }
    }

    pub async fn check_twitch_sni(
        &self,
        custom_ip: Option<String>,
    ) -> ZhubResult<TwitchSniProbeResult> {
        let custom_trimmed = custom_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(raw) = custom_trimmed {
            let ip = crate::twitch_1080p::parse_sni_ip(&raw)?;
            let bundles = self
                .state
                .read()
                .expect("state lock")
                .game_settings
                .geo_services
                .clone();
            let targets = crate::twitch_1080p::probe_targets_for_geo_bundles(&bundles);
            return Ok(crate::twitch_1080p::probe_sni_proxy_for_domains(ip, "CUSTOM", &targets).await);
        }

        let _op = self.op_lock.lock().await;
        let (mode, active_ip, bundles) = {
            let st = self.state.read().expect("state lock");
            (
                st.game_settings.twitch_1080p_mode.clone(),
                st.game_settings.twitch_sni_active_ip.clone(),
                st.game_settings.geo_services.clone(),
            )
        };
        let targets = crate::twitch_1080p::probe_targets_for_geo_bundles(&bundles);

        if mode == "sni_proxy" {
            if let Some(ip_str) = active_ip.as_deref() {
                if let Ok(ip) = crate::twitch_1080p::parse_sni_ip(ip_str) {
                    let res = crate::twitch_1080p::probe_sni_proxy_for_domains(ip, "ACTIVE", &targets).await;
                    if res.ok {
                        let _ = self.mutate_and_persist(|st| {
                            st.game_settings.twitch_sni_last_ms = Some(res.ms);
                        });
                        return Ok(res);
                    }
                    // Active proxy failed — attempt automatic failover
                    if let Ok(fallback) =
                        crate::twitch_1080p::find_best_sni_proxy_for_domains(None, &targets).await
                    {
                        if let Ok(fb_ip) = crate::twitch_1080p::parse_sni_ip(&fallback.ip) {
                            let domains = crate::twitch_1080p::domains_for_geo_bundles(&bundles);
                            if crate::twitch_1080p::write_hosts_for_domains(fb_ip, &domains).is_ok() {
                                crate::twitch_1080p::flush_dns_cache_async().await;
                                let _ = self.mutate_and_persist(|st| {
                                    st.game_settings.twitch_sni_active_ip =
                                        Some(fallback.ip.clone());
                                    st.game_settings.twitch_sni_last_ms = Some(fallback.ms);
                                    push_history(
                                        st,
                                        "config",
                                        format!(
                                            "Switched geo-bypass SNI proxy to fallback {} ({} ms)",
                                            fallback.ip, fallback.ms
                                        ),
                                        true,
                                    );
                                });
                                return Ok(fallback);
                            }
                        }
                    }
                    // No working SNI proxy left — auto-rollback hosts to keep sites accessible
                    if crate::twitch_1080p::remove_hosts_entry().is_ok() {
                        crate::twitch_1080p::flush_dns_cache_async().await;
                    }
                    let _ = self.mutate_and_persist(|st| {
                        st.game_settings.twitch_1080p_mode = "off".to_string();
                        st.game_settings.twitch_sni_active_ip = None;
                        st.game_settings.twitch_sni_last_ms = None;
                        push_history(
                            st,
                            "config",
                            "Auto-disabled geo-bypass SNI proxy (no reachable server passed TLS verification)",
                            false,
                        );
                    });
                    return Ok(res);
                }
            }
        }

        crate::twitch_1080p::find_best_sni_proxy_for_domains(None, &targets).await
    }

    pub async fn apply_game_scenario(&self, scenario: String) -> ZhubResult<AppState> {
        let scenario_norm = scenario.trim().to_ascii_lowercase();
        if !matches!(
            scenario_norm.as_str(),
            "all_games" | "normal" | "faceit_eu" | "games_bypass" | "low_ping"
        ) {
            return Err(ZhubError::validation(
                "scenario",
                format!(
                    "Unsupported game scenario '{scenario}'; expected 'all_games', 'normal', 'faceit_eu', 'games_bypass', or 'low_ping'"
                ),
            ));
        }

        let _op = self.op_lock.lock().await;
        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        match scenario_norm.as_str() {
            "all_games" => {
                next_settings.game_filter_mode = "all".to_string();
                next_settings.game_filter_tcp_ports = "1024-65535".to_string();
                next_settings.game_filter_udp_ports =
                    "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535".to_string();
                next_settings.ipset_mode = "loaded".to_string();
                next_settings.active_game_udp_fake = "quic_initial_4pda_to.bin".to_string();
                next_settings.active_discord_udp_fake = "stun.bin".to_string();
                next_settings
                    .enabled_fixes
                    .retain(|id| id != "faceit_steam_exclude" && id != "valorant_lowping");
                for fix_id in [
                    "faceit_eu_bypass",
                    "cloudflare_aws_games",
                    "league_riot_fix",
                    "roblox_bypass",
                    "discord_voice_fix",
                    "warframe_dbd_ubisoft",
                ] {
                    if !next_settings.enabled_fixes.iter().any(|id| id == fix_id) {
                        next_settings.enabled_fixes.push(fix_id.to_string());
                    }
                }
            }
            "normal" => {
                next_settings.game_filter_mode = "disabled".to_string();
                next_settings.ipset_mode = "none".to_string();
                next_settings.game_profile = "default".to_string();
                next_settings.enabled_fixes.clear();
                next_settings.active_game_udp_fake = "ACTIVE_GAME_UDP.bin".to_string();
                next_settings.twitch_1080p_mode = "off".to_string();
                next_settings.twitch_sni_active_ip = None;
                next_settings.twitch_sni_last_ms = None;
                let _ = crate::twitch_1080p::remove_hosts_entry();
            }
            "faceit_eu" => {
                next_settings.game_filter_mode = "udp".to_string();
                next_settings.game_filter_udp_ports =
                    "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535".to_string();
                next_settings.ipset_mode = "any".to_string();
                next_settings.active_game_udp_fake = "quic_initial_4pda_to.bin".to_string();
                next_settings
                    .enabled_fixes
                    .retain(|id| id != "faceit_steam_exclude");
                if !next_settings
                    .enabled_fixes
                    .iter()
                    .any(|id| id == "faceit_eu_bypass")
                {
                    next_settings
                        .enabled_fixes
                        .push("faceit_eu_bypass".to_string());
                }
            }
            "games_bypass" => {
                next_settings.game_filter_mode = "all".to_string();
                next_settings.game_filter_tcp_ports = "1024-65535".to_string();
                next_settings.game_filter_udp_ports = "1024-65535".to_string();
                next_settings.ipset_mode = "loaded".to_string();
                for fix_id in [
                    "cloudflare_aws_games",
                    "league_riot_fix",
                    "roblox_bypass",
                    "discord_voice_fix",
                    "warframe_dbd_ubisoft",
                ] {
                    if !next_settings.enabled_fixes.iter().any(|id| id == fix_id) {
                        next_settings.enabled_fixes.push(fix_id.to_string());
                    }
                }
            }
            "low_ping" => {
                next_settings.game_filter_mode = "disabled".to_string();
                next_settings.ipset_mode = "none".to_string();
                next_settings.enabled_fixes = vec![
                    "faceit_steam_exclude".to_string(),
                    "valorant_lowping".to_string(),
                ];
            }
            _ => unreachable!(),
        }

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;
        let available_fakes = game_fixes::list_available_fakes(&self.paths.fake_dir);

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            st.available_fakes = available_fakes;
            if scenario_norm == "normal" {
                st.domain_rules
                    .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                st.combined_pending = st.mode != "off";
            }
            push_history(
                st,
                "config",
                format!("Applied game scenario: {scenario_norm}"),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn toggle_tg_proxy(&self, enabled: bool) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let mut settings = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        settings.enabled = enabled;

        if enabled {
            if let Err(err) = self.tg_proxy.start(&settings).await {
                let _ = self.emit_ephemeral(|st| {
                    st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
                });
                return Err(err);
            }
        } else {
            self.tg_proxy.stop().await;
        }

        let host = settings.host.clone();
        let port = settings.port;
        self.refresh_tele2drive_status(&settings);
        self.mutate_and_persist(|st| {
            st.tg_proxy.settings = settings;
            push_history(
                st,
                "tg_proxy",
                if enabled {
                    format!("TG WS Proxy started ({host}:{port})")
                } else {
                    "TG WS Proxy stopped".to_string()
                },
                true,
            );
        })
    }

    pub async fn update_tg_proxy_settings(
        &self,
        patch: TgProxySettingsPatch,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let mut next = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();

        if let Some(enabled) = patch.enabled {
            next.enabled = enabled;
        }
        if let Some(host) = patch.host {
            next.host = tg_proxy::validate_bind_host(&host)?;
        }
        if let Some(port) = patch.port {
            if port < 1024 {
                return Err(ZhubError::validation(
                    "port",
                    "TG WS Proxy port must be between 1024 and 65535",
                ));
            }
            next.port = port;
        }
        if let Some(secret) = patch.secret {
            next.secret = tg_proxy::validate_and_normalize_secret(&secret)?;
        }
        if let Some(fallback_cfproxy) = patch.fallback_cfproxy {
            next.fallback_cfproxy = fallback_cfproxy;
        }
        if let Some(domains) = patch.custom_cf_domains {
            next.custom_cf_domains = tg_proxy::validate_custom_cf_domains(domains);
        }
        if let Some(cf_mode) = patch.cf_mode {
            next.cf_mode = tg_proxy::normalize_cf_mode(&cf_mode).to_string();
        }
        if let Some(media_via_cf) = patch.media_via_cf {
            next.media_via_cf = media_via_cf;
        }
        if let Some(cf_no_secure) = patch.cf_no_secure {
            next.cf_no_secure = cf_no_secure;
        }
        if let Some(worker_domains) = patch.cf_worker_domains {
            next.cf_worker_domains = tg_proxy::validate_custom_cf_domains(worker_domains);
        }
        if let Some(disable_tcp_fallback) = patch.disable_tcp_fallback {
            next.disable_tcp_fallback = disable_tcp_fallback;
        }
        if let Some(tele2drive_bridge) = patch.tele2drive_bridge {
            next.tele2drive_bridge = tele2drive_bridge;
        }

        if next.enabled {
            let was_running = self.tg_proxy.is_running();
            if let Err(err) = self.tg_proxy.start(&next).await {
                // A wildcard-to-loopback change on the same port may require
                // releasing the old socket first. Restore it if that failed.
                if was_running && !self.tg_proxy.is_running() {
                    let previous = self.get_state().tg_proxy.settings;
                    self.tg_proxy.start(&previous).await?;
                }
                return Err(err);
            }
        } else {
            self.tg_proxy.stop().await;
        }

        let host = next.host.clone();
        let port = next.port;
        self.refresh_tele2drive_status(&next);
        self.mutate_and_persist(|st| {
            st.tg_proxy.settings = next;
            push_history(
                st,
                "tg_proxy",
                format!("Updated TG WS Proxy settings ({host}:{port})"),
                true,
            );
        })
    }

    pub async fn regenerate_tg_proxy_secret(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let mut next = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        next.secret = tg_proxy::generate_secret_hex();

        if next.enabled || self.tg_proxy.is_running() {
            self.tg_proxy.start(&next).await?;
        }

        self.refresh_tele2drive_status(&next);
        self.mutate_and_persist(|st| {
            st.tg_proxy.settings = next;
            push_history(st, "tg_proxy", "Regenerated TG WS Proxy secret", true);
        })
    }

    pub async fn test_tg_proxy(&self) -> ZhubResult<TgProxyTestReport> {
        let settings = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        Ok(tg_proxy::test_tg_proxy(&settings).await)
    }

    pub async fn diagnose_network(&self) -> ZhubResult<NetworkReport> {
        Ok(platform::diagnose_network().await)
    }

    pub async fn diagnose_site(&self, raw_url: String) -> ZhubResult<SiteDoctorReport> {
        let state = self.get_state();
        let entry = normalize_watch_entry(
            WatchEntry {
                id: String::new(),
                label: String::new(),
                url: raw_url,
                catalog_id: None,
                pinned_route: None,
                excluded: false,
            },
            &state.catalog,
        )?;
        let mut domain = watch_entry_domain(&entry, &state.catalog);
        if domain.is_empty() {
            domain = url::Url::parse(&entry.url)
                .ok()
                .and_then(|parsed| parsed.host_str().map(str::to_string))
                .unwrap_or_default();
        }
        let proxy = self.scan_proxy();
        let service = catalog::site_check_plan(&domain, &entry.url, &state.custom_domains);
        let known = service.as_ref().map(|s| s.checks.as_slice()).unwrap_or_default();
        let (resources, probe, control, mut related) = tokio::join!(
            probe::check_page_resources(&entry.url, known, proxy.as_deref()),
            probe::probe_url("site_doctor", &entry.url, 6_000, proxy.as_deref()),
            probe::probe_control_via(proxy.as_deref()),
            async {
                match &service {
                    Some(item) => probe::probe_service(item, proxy.as_deref()).await,
                    None => Vec::new(),
                }
            }
        );
        let classification = probe::classify_site_failure(std::slice::from_ref(&probe), &control);
        let verdict = match classification {
            SiteFailure::Healthy => "healthy",
            SiteFailure::Degraded => "degraded",
            SiteFailure::Broken => "broken",
            SiteFailure::NetworkDown => "network_down",
            SiteFailure::Inconclusive => "inconclusive",
        }
        .to_string();
        let failure_stage = if probe.ok && !probe::probe_is_plain_http_error(&probe) {
            String::new()
        } else if !probe.failure_stage.trim().is_empty() {
            probe.failure_stage.clone()
        } else if probe.status.is_some() {
            "http".to_string()
        } else {
            "unknown".to_string()
        };
        let suggested_route = match verdict.as_str() {
            "healthy" | "network_down" => "none",
            "inconclusive" => "recheck",
            _ if state.mode == "vpn" => "combined",
            _ => "zapret_then_vpn",
        }
        .to_string();
        let suggested_domains = service.as_ref()
            .map(|item| {
                item.domains
                    .iter()
                    .filter_map(|candidate| normalize_domain_value(candidate))
                    .collect::<Vec<_>>()
            })
            .filter(|domains| !domains.is_empty())
            .unwrap_or_else(|| vec![domain.clone()]);
        let stage_item = |id: &str, label: &str, ms: Option<u32>, stage: &str| {
            let failed = failure_stage == stage;
            // A proxy or redirect can return HTTP without individual timings.
            // Plain HTTP never performs a TLS handshake.
            let applicable = id != "tls" || entry.url.starts_with("https://");
            let ok = !failed && applicable && match id {
                "http" => probe.status.is_some() && !probe::probe_is_plain_http_error(&probe),
                _ => ms.is_some() || probe.ok || probe.status.is_some(),
            };
            let detail = if failed {
                if !probe.error.trim().is_empty() {
                    probe.error.clone()
                } else {
                    probe.detail.clone()
                }
            } else if id == "http" {
                match probe.status {
                    Some(status) => format!("HTTP {status}"),
                    None => "No HTTP response".to_string(),
                }
            } else if let Some(ms) = ms {
                format!("{ms} ms")
            } else if ok {
                "Timing unavailable".to_string()
            } else {
                "Not reached".to_string()
            };
            DiagnosticItem {
                id: id.to_string(),
                label: label.to_string(),
                ok,
                detail,
                severity: if failed {
                    "error"
                } else if ok {
                    "ok"
                } else {
                    "info"
                }
                .to_string(),
                targets: Vec::new(),
            }
        };
        let mut items = vec![
            stage_item("dns", "DNS", probe.dns_ms, "dns"),
            stage_item("tcp", "TCP", probe.tcp_ms, "tcp"),
            stage_item("tls", "TLS", probe.tls_ms, "tls"),
            stage_item("http", "HTTP", probe.ttfb_ms, "http"),
        ];
        items.push(DiagnosticItem {
            id: "control".to_string(),
            label: "Control".to_string(),
            ok: control.ok,
            detail: if control.ok {
                format!("{} ms", control.ms)
            } else {
                control.error.clone()
            },
            severity: if control.ok { "ok" } else { "warning" }.to_string(),
            targets: Vec::new(),
        });
        let detail = if !probe.detail.trim().is_empty() {
            probe.detail.clone()
        } else {
            probe.error.clone()
        };
        related.extend(resources);
        Ok(SiteDoctorReport {
            service_name: service.map(|item| item.name),
            related,
            url: entry.url,
            domain,
            verdict,
            failure_stage,
            suggested_route,
            suggested_domains,
            items,
            probe: Some(probe),
            control_ok: control.ok,
            checked_at: now_unix_secs(),
            detail,
        })
    }

    pub async fn recover_network(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        {
            let slot = self.scan_cancel.lock().await;
            if let Some(token) = slot.as_ref() {
                token.cancel();
            }
        }
        let before = self.get_state();
        let mut removed: Vec<&str> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        match self.stop_zapret_internal().await {
            Ok(()) => {
                if before.zapret_active || matches!(before.mode.as_str(), "zapret" | "combined") {
                    removed.push("Zapret");
                }
            }
            Err(err) => errors.push(format!("Zapret stop failed: {err}")),
        }
        match self.stop_vpn_internal().await {
            Ok(()) => {
                if before.active_profile.is_some()
                    || matches!(before.mode.as_str(), "vpn" | "combined")
                {
                    removed.push("VPN tunnel, routes and tunnel DNS");
                }
            }
            Err(err) => errors.push(format!("VPN stop failed: {err}")),
        }
        *self.running_vpn.write().expect("runtime lock") = None;
        crate::linux_fw::cleanup_stale_firewall();
        removed.push("ZHub firewall rules");
        let ok = errors.is_empty();
        let removed_text = if removed.is_empty() {
            "nothing active".to_string()
        } else {
            removed.join(", ")
        };
        let detail = if ok {
            format!("Network recovery: stopped {removed_text}; system DNS and routes restored")
        } else {
            format!(
                "Network recovery: stopped {removed_text}; {}",
                errors.join("; ")
            )
        };
        self.mutate_and_persist(|st| {
            if ok {
                clear_session(st);
                st.combined_pending = false;
            }
            st.busy = String::new();
            st.scan.running = false;
            st.boot_suppression = Some(BootSuppression {
                boot_id: current_boot_id(),
                manual_off: true,
            });
            push_history(st, "recover", detail, ok);
        })
    }

    async fn refresh_due_subscriptions(&self) {
        #[cfg(all(not(windows), not(test)))]
        if !platform::is_elevated() {
            return;
        }
        let now = now_unix_secs();
        let (due, has_orphans) = {
            let st = self.state.read().expect("state lock");
            let live: HashSet<String> = st
                .profiles
                .iter()
                .filter_map(|profile| profile.subscription_id.clone())
                .collect();
            let due = st
                .subscriptions
                .values()
                .filter(|meta| {
                    live.contains(&meta.subscription_id)
                        && meta.next_refresh_at.map(|at| at <= now).unwrap_or(false)
                })
                .map(|meta| meta.subscription_id.clone())
                .collect::<Vec<_>>();
            let has_orphans = st.subscriptions.keys().any(|id| !live.contains(id));
            (due, has_orphans)
        };
        if has_orphans {
            let _ = self.mutate_and_persist(|st| {
                let live: HashSet<String> = st
                    .profiles
                    .iter()
                    .filter_map(|profile| profile.subscription_id.clone())
                    .collect();
                st.subscriptions.retain(|id, _| live.contains(id));
            });
        }
        for subscription_id in due {
            if let Err(err) = self
                .refresh_vpn_subscription(subscription_id.clone())
                .await
            {
                let _ = self.mutate_and_persist(|st| {
                    if let Some(meta) = st.subscriptions.get_mut(&subscription_id) {
                        meta.retry_count = meta.retry_count.saturating_add(1);
                        meta.last_error = err.to_string();
                        let delay = (15 * 60_u64)
                            .saturating_mul(1_u64 << meta.retry_count.min(6));
                        meta.next_refresh_at = Some(
                            now_unix_secs().saturating_add(delay.min(24 * 60 * 60)),
                        );
                    }
                    push_history(
                        st,
                        "vpn",
                        format!("Subscription auto-refresh failed: {err}"),
                        false,
                    );
                });
            }
        }
    }

    fn record_boot_report(&self) {
        #[cfg(all(not(windows), not(test)))]
        if !platform::is_elevated() {
            return;
        }
        let state = self.get_state();
        let boot_id = current_boot_id();
        let monitored_ids = if state.monitored_services.is_empty() {
            state.catalog.iter().map(|item| item.id.clone()).collect::<Vec<_>>()
        } else {
            state.monitored_services.clone()
        };
        let monitored_total = monitored_ids.len() as u32;
        let monitored_ok = monitored_ids
            .iter()
            .filter(|id| {
                state.results.get(*id).is_some_and(|probes| {
                    probes
                        .iter()
                        .any(|probe| probe.ok && !probe::probe_is_plain_http_error(probe))
                })
            })
            .count() as u32;
        let detail = if state.mode == "combined" {
            "Zapret + VPN started"
        } else if state.mode == "vpn" {
            "VPN started"
        } else if !state.startup_vpn_profile.is_empty() {
            if normalize_boot_suppression(state.boot_suppression.clone(), &boot_id).is_some() {
                "Startup suppressed by manual off"
            } else {
                "VPN startup failed"
            }
        } else if state.zapret_active {
            "Zapret raised on boot"
        } else if !state.zapret_on_boot {
            "Zapret on boot is disabled"
        } else if state
            .boot_suppression
            .as_ref()
            .is_some_and(|suppression| suppression.manual_off && suppression.boot_id == boot_id)
        {
            "Zapret suppressed by manual off this boot"
        } else {
            "Zapret was not raised on boot"
        }
        .to_string();
        let report = BootReport {
            boot_id: boot_id.clone(),
            zapret_raised: state.zapret_active,
            strategy: state
                .strategies
                .iter()
                .find(|strategy| strategy.id == state.active_strategy)
                .map(|strategy| strategy.name.clone())
                .unwrap_or_else(|| state.active_strategy.clone()),
            tg_proxy_ok: !state.tg_proxy.settings.tele2drive_bridge
                || matches!(
                    state.tg_proxy.tele2drive.state.as_str(),
                    "published" | "off"
                ),
            auto_fixes: state
                .site_fix_decisions
                .iter()
                .filter(|decision| decision.status == "fixed")
                .count() as u32,
            detail,
            created_at: now_unix_secs(),
            mode: state.mode.clone(),
            monitored_ok,
            monitored_total,
            vpn_domains: state
                .domain_rules
                .iter()
                .filter(|rule| rule.route == "vpn")
                .map(|rule| rule.domain_suffix.clone())
                .collect(),
        };
        let _ = self.mutate_and_persist(|st| {
            let created_at = st
                .boot_report
                .as_ref()
                .filter(|existing| existing.boot_id == boot_id)
                .map(|existing| existing.created_at)
                .unwrap_or(report.created_at);
            st.boot_report = Some(BootReport {
                created_at,
                ..report
            });
        });
    }

    pub fn list_installed_apps(&self) -> ZhubResult<Vec<InstalledApp>> {
        Ok(platform::list_installed_apps())
    }

    pub async fn save_combined_rules(
        &self,
        rules: Vec<AppRouteRule>,
        default_route: String,
    ) -> ZhubResult<AppState> {
        let rules = crate::combined::validate(rules, &default_route)?;
        let _op = self.op_lock.lock().await;
        let count = rules.len();
        let running = self.running_vpn.read().expect("runtime lock").clone();
        let domains = self.state.read().expect("state lock").domain_rules.clone();
        let direct = domains.iter().any(|r| r.route == "direct") || default_route == "direct" || rules.iter().any(|r| r.route == "direct");
        let update = match running.as_deref() {
            Some(session) => match &session.live_routes {
                Some(routes) => Some(routes.stage(&self.paths, &session.bytes, &default_route, &rules).await?),
                None if direct => return Err(ZhubError::Config(
                    "Direct routes require a sing-box profile, not OpenVPN or AmneziaWG".into(),
                )),
                None => None,
            },
            None => None,
        };
        // Match persist_state's lock order. Publish neither the revision nor the
        // new rules to the UI until both the files and settings are committed.
        let snapshot = {
            let _save = self.save_lock.lock().expect("save lock");
            let mut current = self.state.write().expect("state lock");
            let mut next = current.clone();
            next.combined_pending = (next.mode == "zapret" && running.is_none() && direct)
                || running.as_ref().is_some_and(|session|
                    (!matches!(session.kind.as_str(), "openvpn" | "amneziawg") || session.live_routes.is_some()) && session.domains != domains);
            next.combined_rules = rules;
            next.combined_default_route = default_route;
            next.revision = next.revision.saturating_add(1);
            push_history(&mut next, "rules", format!("Saved {count} application routes"), true);
            let bytes = serde_json::to_vec_pretty(&PersistedState::from_app_state(&next))?;
            let save = || crate::live_routes::replace(&self.paths.state_file, &bytes);
            match update {
                Some(changes) => changes.commit(save)?,
                None => save()?,
            }
            *current = next.clone();
            next
        };
        let _ = self.events.send(AppEvent::StateChanged(snapshot.clone()));
        Ok(snapshot)
    }

    pub async fn save_domain_rules(
        &self,
        domain_rules: Vec<DomainRouteRule>,
    ) -> ZhubResult<AppState> {
        let domain_rules = crate::combined::validate_domain_rules(domain_rules)?;
        let _op = self.op_lock.lock().await;
        let count = domain_rules.len();
        let running = self.running_vpn.read().expect("runtime lock").clone();
        let native_session = running.as_ref().filter(|v| matches!(v.kind.as_str(), "openvpn" | "amneziawg") && v.live_routes.is_none());
        if running.as_ref().is_some_and(|v| v.live_routes.is_none()) && !domain_rules.is_empty() {
            let st = self.get_state();
            let (fallback, rules, domains) = crate::combined::effective(
                &st.mode, &st.combined_default_route, &st.combined_rules, &domain_rules,
            );
            let harmless = native_session.is_some_and(|v| v.kind == "amneziawg"
                && vpn::native_awg_has_full_routes(v.bytes.as_slice()))
                && st.mode == "vpn" && fallback == "vpn"
                && rules.iter().all(|r| r.route == "vpn")
                && domains.iter().all(|r| r.route == "vpn");
            if !harmless {
                let text = if st.ui_prefs.language == "ru" {
                    "Нативный VPN не может применить эти доменные правила. Для явных VPN-доменов нужен полный туннель IPv4 и IPv6, для доменов «Напрямую» — совместимый управляемый профиль. Проверьте «Приложения → Домены»."
                } else {
                    "Native VPN cannot apply these domain rules. Explicit VPN domains require a full dual-stack tunnel; Direct domains require a compatible managed profile. Review Apps > Domains."
                };
                return Err(ZhubError::Config(text.into()));
            }
        }
        let pending = native_session.is_none() && running.as_ref().is_some_and(|active| active.domains != domain_rules);
        self.mutate_and_persist(|st| {
            st.combined_pending = st.mode != "off" && (pending ||
                (st.mode == "zapret" && running.is_none()
                    && (st.combined_default_route == "direct"
                        || st.combined_rules.iter().any(|r| r.route == "direct")
                        || domain_rules.iter().any(|r| r.route == "direct"))));
            st.domain_rules = domain_rules;
            push_history(st, "rules", format!("Saved {count} domain routing rules"), true);
        })
    }

    pub fn save_app_rules(
        &self,
        rules: Vec<AppRouteRule>,
        default_route: String,
    ) -> ZhubResult<AppState> {
        let route_norm = default_route.trim().to_ascii_lowercase();
        if route_norm != "vpn" && route_norm != "direct" {
            return Err(ZhubError::validation(
                "default_route",
                "default_route must be 'vpn' or 'direct'",
            ));
        }

        let mut seen = HashSet::new();
        let mut clean_rules = Vec::with_capacity(rules.len());
        for rule in rules {
            let proc_name = rule.process.trim().to_string();
            let r = rule.route.trim().to_ascii_lowercase();
            if proc_name.is_empty()
                || proc_name.len() > 512
                || proc_name.chars().any(|c| c.is_control())
            {
                return Err(ZhubError::validation("rules", "invalid process name in rule"));
            }
            if r != "vpn" && r != "direct" {
                return Err(ZhubError::validation(
                    "rules",
                    "rule route must be 'vpn' or 'direct'",
                ));
            }
            if seen.insert(proc_name.to_ascii_lowercase()) {
                clean_rules.push(AppRouteRule {
                    process: proc_name,
                    route: r,
                });
            }
        }

        let count = clean_rules.len();
        self.mutate_and_persist(|st| {
            st.rules = clean_rules;
            st.default_route = route_norm;
            push_history(
                st,
                "rules",
                format!("Saved {count} app routing rules"),
                true,
            );
        })
    }

    fn merge_vpn_profiles(
        &self,
        imported: Vec<VpnProfileSecret>,
        rejected: Vec<String>,
    ) -> ZhubResult<ImportVpnResult> {
        self.merge_vpn_profiles_with_meta(imported, rejected, Vec::new())
    }

    fn merge_vpn_profiles_with_meta(
        &self,
        imported: Vec<VpnProfileSecret>,
        rejected: Vec<String>,
        metas: Vec<SubscriptionMeta>,
    ) -> ZhubResult<ImportVpnResult> {
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
        self.require_profile_store_ready()?;
        let running = self.state.read().expect("state lock").active_profile.clone();
        let (added, profiles, summaries) = {
            let existing_pings: HashMap<String, PingResult> = self
                .state
                .read()
                .expect("state lock")
                .profiles
                .iter()
                .filter_map(|p| p.ping.clone().map(|ping| (p.id.clone(), ping)))
                .collect();

            // op_lock serializes profile writers. Plan the entire merge in memory first.
            let mut draft = self.secrets.read().expect("secrets lock").clone();
            let secrets = &mut draft;

            // Group incoming subscription batches by normalized subscription_id so refreshing
            // a subscription replaces its profiles in-place while preserving IDs & cached pings
            // of unchanged nodes (keeping active_profile unbroken across refreshes).
            let mut sub_batches: HashMap<String, Vec<VpnProfileSecret>> = HashMap::new();
            let mut sub_order: Vec<String> = Vec::new();
            let mut manual_incoming: Vec<VpnProfileSecret> = Vec::new();

            for item in imported {
                if let Some(sub_id) = item
                    .source_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(subscription_id_for_url)
                {
                    if !sub_batches.contains_key(&sub_id) {
                        sub_order.push(sub_id.clone());
                    }
                    sub_batches.entry(sub_id).or_default().push(item);
                } else {
                    manual_incoming.push(item);
                }
            }

            let mut added = 0usize;

            if !sub_batches.is_empty() {
                // Capture existing node fingerprints per refreshed subscription to preserve IDs.
                let mut existing_by_sub_full: HashMap<
                    (String, String, String, Option<u16>, String),
                    Option<String>,
                > = HashMap::new();
                let mut existing_by_sub_host: HashMap<
                    (String, String, String, Option<u16>),
                    Vec<String>,
                > = HashMap::new();

                for s in secrets.iter() {
                    if let Some(sub_id) = s
                        .source_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .map(subscription_id_for_url)
                    {
                        if sub_batches.contains_key(&sub_id) {
                            let sum = s.to_summary(None);
                            let kind_l = s.kind.to_ascii_lowercase();
                            let srv_l = sum.server.to_ascii_lowercase();
                            existing_by_sub_full
                                .entry((sub_id.clone(), kind_l.clone(), srv_l.clone(), sum.port, s.name.clone()))
                                .and_modify(|candidate| *candidate = None)
                                .or_insert_with(|| Some(s.id.clone()));
                            existing_by_sub_host
                                .entry((sub_id, kind_l, srv_l, sum.port))
                                .or_default()
                                .push(s.id.clone());
                        }
                    }
                }

                // Rewrite each incoming subscription batch, preserving existing node IDs when possible
                // and deduplicating within the batch.
                let mut used_ids: HashSet<String> = secrets
                    .iter()
                    .filter(|s| {
                        let sub = s
                            .source_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|u| !u.is_empty())
                            .map(subscription_id_for_url);
                        match sub {
                            Some(ref id) => !sub_batches.contains_key(id),
                            None => true,
                        }
                    })
                    .map(|s| s.id.clone())
                    .collect();

                let mut prepared_batches: HashMap<String, Vec<VpnProfileSecret>> = HashMap::new();
                for sub_id in &sub_order {
                    if let Some(batch) = sub_batches.remove(sub_id) {
                        // An endpoint can host several different profiles. Only treat a label
                        // change as a rename when this subscription has one old and one new
                        // candidate for that endpoint; exact labels take precedence.
                        let mut incoming_hosts: HashMap<_, (usize, HashMap<String, usize>)> = HashMap::new();
                        let keyed: Vec<_> = batch.into_iter().map(|item| {
                            let summary = item.to_summary(None);
                            let key = (item.kind.to_ascii_lowercase(), summary.server.to_ascii_lowercase(), summary.port);
                            let (count, labels) = incoming_hosts.entry(key.clone()).or_default();
                            *count += 1;
                            *labels.entry(item.name.clone()).or_default() += 1;
                            (item, key)
                        }).collect();
                        let mut out = Vec::with_capacity(keyed.len());
                        for (mut item, host_key) in keyed {
                            let counts = incoming_hosts.get(&host_key);
                            let single_incoming = counts.is_some_and(|(count, _)| *count == 1);
                            let unique_label = counts.is_some_and(|(_, labels)| labels.get(&item.name) == Some(&1));
                            let (kind, server, port) = host_key;
                            // Two nodes sharing the same endpoint and label have no stable public
                            // identity. Keep both; never move a selection by list order.
                            let by_label = if unique_label {
                                existing_by_sub_full.remove(&(sub_id.clone(), kind.clone(), server.clone(), port, item.name.clone())).flatten()
                            } else { None };
                            let matched_id = by_label.filter(|id| !used_ids.contains(id))
                                .or_else(|| {
                                    if !single_incoming { return None; }
                                    match existing_by_sub_host.get(&(sub_id.clone(), kind, server, port))?.as_slice() {
                                        [id] if !used_ids.contains(id) => Some(id.clone()),
                                        _ => None,
                                    }
                                });
                            if let Some(prev_id) = matched_id {
                                item.id = prev_id;
                            }
                            if used_ids.insert(item.id.clone()) {
                                added += 1;
                                out.push(item);
                            }
                        }
                        if !out.is_empty() {
                            prepared_batches.insert(sub_id.clone(), out);
                        }
                    }
                }

                // Rebuild secrets vector replacing refreshed subscriptions at their first occurrence.
                let mut rebuilt: Vec<VpnProfileSecret> =
                    Vec::with_capacity(secrets.len() + added);
                let mut inserted_subs: HashSet<String> = HashSet::new();
                for s in secrets.drain(..) {
                    let sub = s
                        .source_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .map(subscription_id_for_url);
                    if let Some(ref sid) = sub {
                        if let Some(batch) = prepared_batches.remove(sid) {
                            inserted_subs.insert(sid.clone());
                            rebuilt.extend(batch);
                            continue;
                        }
                        if inserted_subs.contains(sid) {
                            continue;
                        }
                    }
                    rebuilt.push(s);
                }
                for sub_id in sub_order {
                    if let Some(batch) = prepared_batches.remove(&sub_id) {
                        rebuilt.extend(batch);
                    }
                }
                *secrets = rebuilt;
            }

            // Append non-subscription profiles deduplicated by id.
            let mut existing_ids: HashSet<String> = secrets.iter().map(|s| s.id.clone()).collect();
            for item in manual_incoming {
                if existing_ids.insert(item.id.clone()) {
                    secrets.push(item);
                    added += 1;
                }
            }

            if running.as_ref().is_some_and(|id| !secrets.iter().any(|p| &p.id == id)) {
                return Err(ZhubError::Busy("Disconnect the active profile before replacing its subscription".into()));
            }
            let summaries = secrets
                .iter()
                .map(|s| s.to_summary(existing_pings.get(&s.id).cloned()))
                .collect::<Vec<_>>();
            (added, draft, summaries)
        };

        let state = self.commit_profile_update(Some(profiles), |st| {
            st.profiles = summaries;
            let live_subscriptions: HashSet<String> = st
                .profiles
                .iter()
                .filter_map(|profile| profile.subscription_id.clone())
                .collect();
            st.subscriptions
                .retain(|id, _| live_subscriptions.contains(id));
            for meta in metas {
                if live_subscriptions.contains(&meta.subscription_id) {
                    st.subscriptions
                        .insert(meta.subscription_id.clone(), meta);
                }
            }
            let subscription_now = now_unix_secs();
            for id in live_subscriptions {
                st.subscriptions.entry(id.clone()).or_insert_with(|| {
                    SubscriptionMeta {
                        subscription_id: id,
                        next_refresh_at: Some(subscription_now.saturating_add(24 * 60 * 60)),
                        ..Default::default()
                    }
                });
            }
            if !st.startup_vpn_profile.is_empty() && !st.profiles.iter().any(|p| p.id == st.startup_vpn_profile) {
                st.startup_vpn_profile.clear();
            }
            if st.combined_profile.as_ref().is_some_and(|id| !st.profiles.iter().any(|p| &p.id == id)) {
                st.combined_profile = None;
            }
            if let Some(ref active) = st.active_profile {
                if !st.profiles.iter().any(|p| &p.id == active) {
                    st.active_profile = None;
                }
            }
            push_history(
                st,
                "vpn",
                format!("Imported {added} VPN profile(s) ({} rejected)", rejected.len()),
                added > 0 || rejected.is_empty(),
            );
        })?;

        Ok(ImportVpnResult {
            added,
            rejected,
            state,
        })
    }

    pub fn import_vpn_profiles(
        &self,
        text: String,
        name: Option<String>,
    ) -> ZhubResult<ImportVpnResult> {
        let (imported, rejected) = vpn::import_profiles_report(&text, name.as_deref())?;
        self.merge_vpn_profiles(imported, rejected)
    }

    pub async fn import_vpn_smart(
        &self,
        text: String,
        name: Option<String>,
    ) -> ZhubResult<ImportVpnResult> {
        self.require_profile_store_ready()?;
        let identity = self.sub_proxy.active_spoof_identity().await;
        let (imported, rejected, metas) =
            vpn::import_smart_with_meta_as(&text, name.as_deref(), identity.as_ref()).await?;
        self.merge_vpn_profiles_with_meta(imported, rejected, metas)
    }

    pub async fn install_singbox(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.require_combined_off()?;
        self.emit_ephemeral(|st| {
            st.busy = "install_singbox".to_string();
        });

        let events = self.events.clone();
        let res = updater::install_singbox(&self.paths, move |progress| {
            let _ = events.send(AppEvent::DownloadProgress(progress));
        })
        .await;

        let tag = match res {
            Ok(t) => t,
            Err(err) => {
                self.emit_ephemeral(|st| {
                    st.busy = String::new();
                });
                return Err(err);
            }
        };

        let caps = self.detect_capabilities_live();
        self.mutate_and_persist(|st| {
            st.busy = String::new();
            st.capabilities = caps;
            push_history(st, "vpn", format!("Installed official sing-box {tag}"), true);
        })
    }

    pub async fn fetch_vpn_subscription(&self, url: String) -> ZhubResult<ImportVpnResult> {
        self.require_profile_store_ready()?;
        let identity = self.sub_proxy.active_spoof_identity().await;
        let (imported, rejected, meta) =
            vpn::fetch_subscription_with_meta_as(&url, identity.as_ref()).await?;
        self.merge_vpn_profiles_with_meta(imported, rejected, vec![meta])
    }

    pub async fn refresh_vpn_subscription(
        &self,
        subscription_id: String,
    ) -> ZhubResult<ImportVpnResult> {
        self.require_profile_store_ready()?;
        let target_id = subscription_id.trim().to_string();
        if target_id.is_empty() {
            return Err(ZhubError::validation(
                "subscription_id",
                "subscription_id cannot be empty",
            ));
        }

        let (source_url, existing_group) = {
            let secrets = self.secrets.read().expect("secrets lock");
            secrets
                .iter()
                .find_map(|s| {
                    let url = s.source_url.as_deref()?.trim();
                    if !url.is_empty() && subscription_id_for_url(url) == target_id {
                        Some((url.to_string(), s.source_group.clone()))
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    ZhubError::NotFound(format!("VPN subscription '{target_id}' not found"))
                })?
        };

        let identity = self.sub_proxy.active_spoof_identity().await;
        let (mut imported, rejected, meta) =
            vpn::fetch_subscription_with_meta_as(&source_url, identity.as_ref()).await?;
        if imported.is_empty() {
            return Err(ZhubError::validation(
                "subscription",
                "Подписка вернула 0 профилей — прежние серверы сохранены.",
            ));
        }
        // Preserve previous group title if fetch returned empty source_group.
        for item in &mut imported {
            if item
                .source_group
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                item.source_group = existing_group.clone();
            }
        }
        self.merge_vpn_profiles_with_meta(imported, rejected, vec![meta])
    }

    pub async fn delete_vpn_group(&self, group_key: String) -> ZhubResult<AppState> {
        let key = group_key.trim();
        if key.is_empty() {
            return Err(ZhubError::validation("group_key", "group_key cannot be empty"));
        }
        let _op = self.op_lock.lock().await;
        self.require_profile_store_ready()?;
        let (ids, label) = {
            let stored = self.secrets.read().expect("secrets lock");
            let mut ids = HashSet::new();
            let mut label = key.to_owned();
            for s in stored.iter() {
                let matches = if let Some(sub_id) = key.strip_prefix("sub:") {
                    s.source_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .map(subscription_id_for_url)
                        .as_deref()
                        == Some(sub_id)
                } else if let Some(group_name) = key.strip_prefix("group:") {
                    s.source_url.as_deref().map(str::trim).unwrap_or("").is_empty()
                        && s.source_group.as_deref() == Some(group_name)
                } else if key == "manual" {
                    s.source_url.as_deref().map(str::trim).unwrap_or("").is_empty()
                        && s.source_group
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or("")
                            .is_empty()
                } else {
                    false
                };
                if matches {
                    if let Some(name) = s.source_group.as_deref().filter(|name| !name.trim().is_empty()) {
                        label = name.to_owned();
                    }
                    ids.insert(s.id.clone());
                }
            }
            (ids, label)
        };
        if ids.is_empty() {
            return Err(ZhubError::NotFound(format!("VPN group '{key}' has no profiles")));
        }
        let detail = format!("Deleted VPN group '{label}' ({} profile(s))", ids.len());
        self.delete_profile_ids_locked(ids, detail).await
    }

    pub async fn connect_vpn(&self, id: String) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.switch_unlocked("vpn", Some(&id)).await
    }

    pub async fn connect_combined(&self, id: String) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.switch_unlocked("combined", Some(&id)).await
    }

    pub async fn ping_vpn(&self, id: String) -> ZhubResult<AppState> {
        self.ping_vpn_batch(vec![id]).await
    }

    async fn resolve_ping_ip(host: &str, port: u16, timeout_secs: u64) -> Result<std::net::IpAddr, String> {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Ok(ip);
        }
        let addrs = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| format!("DNS timeout after {timeout_secs}s"))?
        .map_err(|e| format!("DNS error: {e}"))?;
        let mut fallback = None;
        for sa in addrs {
            if sa.is_ipv4() {
                return Ok(sa.ip());
            }
            if fallback.is_none() {
                fallback = Some(sa.ip());
            }
        }
        fallback.ok_or_else(|| "DNS returned no addresses".to_string())
    }

    async fn probe_vpn_profile_ping(server: &str, port: u16) -> PingResult {
        let host = server.trim().trim_matches(&['[', ']'][..]);
        let mut result = PingResult { target: host.into(), method: "ICMP".into(), ..Default::default() };
        match Self::resolve_ping_ip(host, port, VPN_PING_TIMEOUT_SECS).await {
            Err(error) => result.error = error,
            Ok(ip) => {
                result.target = ip.to_string();
                let mut samples = Vec::with_capacity(3);
                for _ in 0..3 {
                    match platform::icmp_ping_ip(ip, 1100).await {
                        Ok(ms) => samples.push(ms),
                        Err(error) => { result.error = error; break; }
                    }
                }
                if !samples.is_empty() {
                    samples.sort_unstable();
                    result.ms = Some(samples[samples.len()/2]);
                    result.ok = true;
                    result.error.clear();
                }
            }
        }
        result.tested_at = now_unix_secs();
        result
    }

    pub async fn ping_vpn_batch(&self, ids: Vec<String>) -> ZhubResult<AppState> {
        use futures_util::{stream, StreamExt};
        if ids.is_empty() || ids.len() > 32 {
            return Err(ZhubError::validation("ids", "Expected 1 to 32 profile IDs"));
        }
        let wanted: HashSet<_> = ids.into_iter().collect();
        let profiles: Vec<_> = self.secrets.read().expect("secrets lock").iter()
            .filter(|p| wanted.contains(&p.id)).map(|p| p.to_summary(None)).collect();
        if profiles.is_empty() {
            return Err(ZhubError::NotFound("VPN profile not found".into()));
        }
        if profiles.len()==1 && profiles[0].server.is_empty() {
            return Err(ZhubError::validation("server","VPN profile has no server address"));
        }
        let active = self.running_vpn.read().expect("runtime lock").as_ref()
            .and_then(|v| v._warp_relay.as_ref().map(|r| (v.id.clone(), Arc::downgrade(r))));
        let edge = self.running_vpn.read().expect("runtime lock").as_ref()
            .and_then(|v| v.masque.as_ref().map(|t| (v.id.clone(),t.target().to_owned())));
        let masque_ping = self.running_vpn.read().expect("runtime lock").as_ref()
            .and_then(|v| v.masque.as_ref().map(|t| (v.id.clone(), t.recent_ping())));
        let edge = &edge;
        let active = &active;
        let masque_ping = &masque_ping;
        let mut results: HashMap<_,_> = stream::iter(profiles)
            .map(|summary| async move {
                let host = edge.as_ref().filter(|(id,_)| id == &summary.id)
                    .map(|(_,ip)|ip).unwrap_or(&summary.server);
                let mut ping_res = Self::probe_vpn_profile_ping(host, summary.port.unwrap_or(0)).await;
                if !ping_res.ok {
                    if let Some((_, relay)) = active.as_ref().filter(|(id, _)| id == &summary.id) {
                        if let Some(sample) = relay.upgrade().and_then(|r| r.recent_response()) {
                            ping_res = sample;
                        }
                    } else if let Some((_, Some(sample))) = masque_ping.as_ref().filter(|(id, _)| id == &summary.id) {
                        ping_res = sample.clone();
                    }
                }
                (summary.id, (summary.server, summary.port, ping_res))
            })
            .buffer_unordered(8)
            .collect().await;
        self.mutate_and_persist(|st| {
            for p in &mut st.profiles {
                if let Some((server,port,ping)) = results.remove(&p.id) {
                    if p.server == server && p.port == port {
                        p.ping = Some(ping);
                    }
                }
            }
        })
    }

    pub async fn delete_vpn(&self, id: String) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.require_profile_store_ready()?;
        let name = self.secrets.read().expect("secrets lock")
            .iter().find(|p| p.id == id).map(|p| p.name.clone())
            .ok_or_else(|| ZhubError::NotFound(format!("VPN profile '{id}' not found")))?;
        self.delete_profile_ids_locked(HashSet::from([id]), format!("Deleted VPN profile: {name}")).await
    }

    // Caller holds op_lock. Never hold a synchronous lock while stopping a managed session.
    async fn delete_profile_ids_locked(&self, ids: HashSet<String>, detail: String) -> ZhubResult<AppState> {
        let (active, ru) = {
            let state = self.state.read().expect("state lock");
            (state.active_profile.clone().filter(|id| ids.contains(id)), state.ui_prefs.language == "ru")
        };
        if let Some(id) = active.as_ref() {
            // An AmneziaWG profile may actually be running on sing-box. Trust the running
            // descriptor; if it is unavailable, do not assume a native service has stopped.
            let running_kind = self.running_vpn.read().expect("runtime lock").as_ref()
                .filter(|run| &run.id == id).map(|run| run.kind.clone());
            let native_awg = match running_kind {
                Some(kind) => kind == "amneziawg",
                None => self.secrets.read().expect("secrets lock").iter()
                    .any(|p| &p.id == id && p.kind == "amneziawg"),
            };
            if native_awg {
                return Err(ZhubError::Busy(if ru {
                    "Сначала отключите профиль AmneziaWG и убедитесь, что нативный туннель остановлен. Ничего не удалено."
                } else {
                    "Disconnect the AmneziaWG profile and verify the native tunnel has stopped before deleting it. Nothing was removed."
                }.into()));
            }
            self.stop_stack().await.map_err(|_| ZhubError::Busy(if ru {
                "Не удалось подтвердить остановку VPN. Профили не удалены."
            } else {
                "Could not confirm the VPN stopped. No profiles were removed."
            }.into()))?;
            self.emit_ephemeral(clear_session);
        }
        let result = self.commit_profile_delete(&ids, detail);
        if active.is_some() {
            return result.map_err(|err| ZhubError::Config(if ru {
                format!("Управляемое подключение VPN остановлено, но удаление не завершено: {err}")
            } else {
                format!("The managed VPN session was stopped, but deletion did not complete: {err}")
            }));
        }
        result
    }

    // For ordinary I/O failures, protect profile data first. These remain two files:
    // this rollback does not make deletion atomic across a power loss.
    fn commit_profile_delete(&self, ids: &HashSet<String>, detail: String) -> ZhubResult<AppState> {
        let kept: Vec<_> = self.secrets.read().expect("secrets lock").iter()
            .filter(|p| !ids.contains(&p.id)).cloned().collect();
        self.commit_profile_update(Some(kept), |next| {
            next.profiles.retain(|p| !ids.contains(&p.id));
            let live: HashSet<_> = next.profiles.iter().filter_map(|p| p.subscription_id.clone()).collect();
            next.subscriptions.retain(|id, _| live.contains(id));
            if ids.contains(&next.startup_vpn_profile) {
                next.startup_vpn_profile.clear();
            }
            if next.combined_profile.as_ref().is_some_and(|id| ids.contains(id)) {
                next.combined_profile = None;
            }
            push_history(next, "vpn", detail, true);
        })
    }

    // Caller holds op_lock. Persist the projected profile list and its settings together;
    // do not publish partial results for ordinary filesystem errors.
    fn commit_profile_update<F>(&self, profiles: Option<Vec<VpnProfileSecret>>, update: F) -> ZhubResult<AppState>
    where
        F: FnOnce(&mut AppState),
    {
        self.require_profile_store_ready()?;
        let mut snapshot = {
            // Same order as other staged settings writes. No secrets lock is held here.
            let _save = self.save_lock.lock().expect("save lock");
            let mut current = self.state.write().expect("state lock");
            let mut next = current.clone();
            update(&mut next);
            normalize_site_state(&mut next);
            next.revision = next.revision.saturating_add(1);

            // Settings-only restores write just one file; there is no second write to roll back.
            let previous = if profiles.is_some() {
                match std::fs::read(&self.paths.state_file) {
                    Ok(bytes) => Some(zeroize::Zeroizing::new(bytes)),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(err) => return Err(err.into()),
                }
            } else { None };
            let written = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&PersistedState::from_app_state(&next))?);
            platform::atomic_write_bytes(&self.paths.state_file, &written, true)?;
            let store_result = profiles.as_deref().map_or(Ok(()), |p| write_secrets_file(&self.paths, p));
            if let Err(cause) = store_result {
                if rollback_profile_settings(&self.paths.state_file, previous.as_ref().map(|b| b.as_slice()), &written).is_err() {
                    return Err(ZhubError::Config(if current.ui_prefs.language == "ru" {
                        "Файл профилей VPN не изменён, но прежние настройки восстановить не удалось. Проверьте доступ к state.json и выбор профиля запуска, затем перезапустите ZHub."
                    } else {
                        "The VPN profile file was not changed, but the previous settings could not be restored. Check state.json access and the startup selection, then restart ZHub."
                    }.into()));
                }
                return Err(cause);
            }
            *current = next.clone();
            next
        };
        // op_lock still excludes competing profile writers and paired backup snapshots.
        if let Some(profiles) = profiles {
            *self.secrets.write().expect("secrets lock") = profiles;
        }
        // Only settings are persisted. Refresh runtime observations outside the write locks.
        snapshot.tg_proxy = self.tg_proxy.status(&snapshot.tg_proxy.settings);
        {
            let mut current = self.state.write().expect("state lock");
            if current.revision == snapshot.revision {
                current.tg_proxy.clone_from(&snapshot.tg_proxy);
            }
        }
        let _ = self.events.send(AppEvent::StateChanged(snapshot.clone()));
        Ok(snapshot)
    }

    pub fn export_encrypted_backup(&self, passphrase: String) -> ZhubResult<String> {
        self.require_profile_store_ready()?;
        if passphrase.is_empty() {
            return Err(ZhubError::validation(
                "passphrase",
                "backup passphrase cannot be empty",
            ));
        }

        // Profile operations update two stores. Capture both under their operation guard,
        // then release it before serializing or encrypting. No runtime network status is exported.
        let (state, secrets) = {
            let _op = self.op_lock.try_lock().map_err(|_| {
                ZhubError::Busy("Another operation is in progress; retry the backup when it finishes".into())
            })?;
            let state = self.state.read().expect("state lock").clone();
            let secrets = self.secrets.read().expect("secrets lock").clone();
            (state, secrets)
        };

        let payload = serde_json::json!({
            "schema": 1,
            "auto_check": state.auto_check,
            "auto": state.auto_check,
            "check_interval_minutes": state.check_interval_minutes,
            "auto_strategy": state.auto_strategy,
            "notifications": state.notifications,
            "simple_mode": state.simple_mode,
            "zapret_on_boot": state.zapret_on_boot,
            "startup_vpn_profile": state.startup_vpn_profile,
            "site_hosts": state.site_hosts,
            "auto_fix_sites": state.auto_fix_sites,
            "tele2drive_bridge": state.tg_proxy.settings.tele2drive_bridge,
            "monitored_services": state.monitored_services,
            "services": state.monitored_services,
            "favorite_services": state.favorite_services,
            "favorite_strategies": state.favorite_strategies,
            "favorites": state.favorite_strategies,
            "custom_domains": state.custom_domains,
            "watchlist": state.watchlist,
            "site_fix_decisions": state.site_fix_decisions,
            "domain_rules": state.domain_rules,
            "rules": state.rules,
            "default_route": state.default_route,
            "unified_routes": true,
            "combined_default_route": state.combined_default_route,
            "combined_rules": state.combined_rules,
            "combined_profile": state.combined_profile,
            "ui_prefs": state.ui_prefs,
            "subscriptions": state.subscriptions,
            "profiles": secrets,
        });

        let encrypted = vpn::encrypt_backup(&payload, &passphrase)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(encrypted))
    }

    pub fn import_encrypted_backup(
        &self,
        base64_blob: String,
        passphrase: String,
    ) -> ZhubResult<AppState> {
        if passphrase.is_empty() {
            return Err(ZhubError::validation(
                "passphrase",
                "backup passphrase cannot be empty",
            ));
        }

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(base64_blob.trim())
            .map_err(|e| ZhubError::Validation {
                field: "backup".to_string(),
                message: format!("invalid base64 backup blob: {e}"),
            })?;

        let payload = vpn::decrypt_backup(&bytes, &passphrase)?;
        self.restore_backup_payload(payload)
    }

    fn restore_backup_payload(&self, payload: serde_json::Value) -> ZhubResult<AppState> {
        let obj = payload.as_object().ok_or_else(|| {
            ZhubError::Validation {
                field: "backup".to_string(),
                message: "backup payload must be a JSON object".to_string(),
            }
        })?;

        let schema = obj.get("schema").and_then(|v| v.as_u64()).unwrap_or(0);
        if schema != 1 {
            return Err(ZhubError::validation(
                "schema",
                format!("unsupported backup schema version: {schema}"),
            ));
        }

        let auto_check = obj
            .get("auto_check")
            .or_else(|| obj.get("auto"))
            .and_then(|v| v.as_bool());
        let check_interval = obj
            .get("check_interval_minutes")
            .and_then(|v| v.as_u64())
            .map(|v| clamp_interval(v.min(u64::from(u32::MAX)) as u32));
        let auto_strategy = obj.get("auto_strategy").and_then(|v| v.as_bool());
        let notifications = obj.get("notifications").and_then(|v| v.as_bool());
        let simple_mode = obj.get("simple_mode").and_then(|v| v.as_bool());
        let startup_vpn_profile = obj.get("startup_vpn_profile").and_then(|v| v.as_str()).map(str::to_owned);
        let site_hosts = obj.get("site_hosts").and_then(|v| serde_json::from_value(v.clone()).ok());
        let zapret_on_boot = obj.get("zapret_on_boot").and_then(|v| v.as_bool());
        let auto_fix_sites = obj.get("auto_fix_sites").and_then(|v| v.as_bool());
        let tele2drive_bridge = obj.get("tele2drive_bridge").and_then(|v| v.as_bool());

        let monitored_services = obj
            .get("monitored_services")
            .or_else(|| obj.get("services"))
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let favorite_services = obj
            .get("favorite_services")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let favorite_strategies = obj
            .get("favorite_strategies")
            .or_else(|| obj.get("favorites"))
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let custom_domains = obj
            .get("custom_domains")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let watchlist = obj
            .get("watchlist")
            .and_then(|v| serde_json::from_value::<Vec<WatchEntry>>(v.clone()).ok());
        let site_fix_decisions = obj
            .get("site_fix_decisions")
            .and_then(|v| serde_json::from_value::<Vec<SiteFixDecision>>(v.clone()).ok());
        let restored_subscriptions = obj.get("subscriptions").and_then(|v| {
            serde_json::from_value::<HashMap<String, SubscriptionMeta>>(v.clone()).ok()
        });
        let domain_rules = match obj.get("domain_rules") {
            Some(v) => Some(crate::combined::restore_domain_rules(
                serde_json::from_value::<Vec<DomainRouteRule>>(v.clone())?,
            )?),
            None => None,
        };
        let rules = obj
            .get("rules")
            .and_then(|v| serde_json::from_value::<Vec<AppRouteRule>>(v.clone()).ok());
        let default_route = obj
            .get("default_route")
            .and_then(|v| v.as_str())
            .filter(|r| *r == "vpn" || *r == "direct")
            .map(|s| s.to_string());
        let ui_prefs = obj
            .get("ui_prefs")
            .and_then(|v| serde_json::from_value::<UiPrefs>(v.clone()).ok());

        let legacy = obj.get("unified_routes").and_then(|v| v.as_bool()) != Some(true);
        let combined = if let Some(raw) = obj.get("combined_rules") {
            let route = obj.get("combined_default_route").and_then(|v| v.as_str()).unwrap_or("zapret");
            let (rules, skipped) = crate::combined::restore_rules(serde_json::from_value(raw.clone())?, route)?;
            let id = obj.get("combined_profile").and_then(|v| v.as_str()).map(str::to_owned);
            Some((rules, route.to_owned(), id, skipped))
        } else {
            None
        };

        // Omitted means settings-only; an explicit array replaces the whole profile store.
        // Never skip malformed entries and then persist a partial replacement.
        let restored_profiles = obj.get("profiles").map(parse_backup_profiles).transpose()?;

        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
        self.require_combined_off()?;
        // A settings-only archive cannot supply a missing profile. Reject the entire restore
        // before any writes instead of persisting an ID that can lock a fresh installation.
        if restored_profiles.is_none() {
            if let Some(id) = startup_vpn_profile.as_deref().filter(|id| !id.is_empty()) {
                if !self.secrets.read().expect("secrets lock").iter().any(|p| p.id == id) {
                    return Err(ZhubError::validation("startup_vpn_profile", "Selected VPN profile no longer exists"));
                }
            }
        }
        if restored_profiles.is_some() && self.get_state().active_profile.is_some() {
            return Err(ZhubError::Busy("Disconnect the active VPN before restoring profiles".into()));
        }
        let summaries = restored_profiles.as_ref().map(|profiles| {
            profiles.iter().map(|p| p.to_summary(None)).collect::<Vec<_>>()
        });

        let system_theme = theme::detect_system_theme();
        let domains_for_hostlist = custom_domains.clone();

        let apply_settings = |st: &mut AppState| {
            if let Some(v) = auto_check {
                st.auto_check = v;
            }
            if let Some(v) = check_interval {
                st.check_interval_minutes = v;
            }
            if let Some(v) = auto_strategy {
                st.auto_strategy = v;
            }
            if let Some(v) = notifications {
                st.notifications = v;
            }
            if let Some(v) = simple_mode {
                st.simple_mode = v;
            }
            if let Some(v) = startup_vpn_profile {
                st.startup_vpn_profile = v;
            }
            if let Some(v) = site_hosts {
                st.site_hosts = v;
            }
            if let Some(v) = zapret_on_boot {
                st.zapret_on_boot = v;
            }
            if let Some(v) = auto_fix_sites {
                st.auto_fix_sites = v;
            }
            if let Some(v) = tele2drive_bridge {
                st.tg_proxy.settings.tele2drive_bridge = v;
            }
            if let Some(v) = monitored_services {
                st.monitored_services = dedup_strings(v);
            }
            if let Some(v) = favorite_services {
                st.favorite_services = dedup_strings(v);
            }
            if let Some(v) = favorite_strategies {
                st.favorite_strategies = dedup_strings(v);
            }
            if let Some(v) = custom_domains {
                st.custom_domains = dedup_strings(v);
            }
            if let Some(v) = watchlist {
                st.watchlist = v;
            }
            if let Some(v) = site_fix_decisions {
                st.site_fix_decisions = v;
            }
            if let Some(v) = domain_rules {
                st.domain_rules = v;
            }
            if let Some(v) = rules {
                st.rules = v;
            }
            if let Some(v) = default_route {
                st.default_route = v;
            }
            let mut skipped_paths = 0;
            if let Some((rules, route, id, skipped)) = combined {
                skipped_paths = skipped;
                st.combined_rules = rules;
                st.combined_default_route = route;
                st.combined_profile = id;
            }
            if legacy { merge_legacy_rules(st); }
            if let Some(v) = ui_prefs {
                st.ui_prefs = v;
                st.detected_theme = theme::resolve_theme(&st.ui_prefs, &system_theme);
            }
            if let Some(p) = summaries {
                st.profiles = p;
                if !st.startup_vpn_profile.is_empty()
                    && !st.profiles.iter().any(|p| p.id == st.startup_vpn_profile)
                {
                    st.startup_vpn_profile.clear();
                }
                let live: HashSet<String> = st.profiles.iter().filter_map(|x| x.subscription_id.clone()).collect();
                st.subscriptions = restored_subscriptions.unwrap_or_default();
                st.subscriptions.retain(|id, _| live.contains(id));
                let now = now_unix_secs();
                for id in live {
                    st.subscriptions.entry(id.clone()).or_insert_with(|| SubscriptionMeta { subscription_id: id, next_refresh_at: Some(now.saturating_add(60 * 60)), ..Default::default() });
                }
                if let Some(ref active) = st.active_profile {
                    if !st.profiles.iter().any(|item| &item.id == active) {
                        st.active_profile = None;
                    }
                }
            }
            st.next_check_at = if st.auto_check {
                Some(now_unix_secs().saturating_add(u64::from(st.check_interval_minutes) * 60))
            } else {
                None
            };
            st.combined_profile = st.combined_profile.take()
                .filter(|id| st.profiles.iter().any(|p| &p.id == id));
            let detail = if skipped_paths == 0 {
                "Restored settings from encrypted backup".to_owned()
            } else {
                format!("Backup restored, skipped {skipped_paths} Zapret + VPN paths for another operating system")
            };
            push_history(st, "backup", detail, true);
        };
        let snapshot = self.commit_profile_update(restored_profiles, apply_settings)?;

        if let Some(domains) = domains_for_hostlist {
            let exclude_domains = platform::read_hostlist_file(
                &self.paths.lists_dir.join("zapret-hosts-user-exclude.txt"),
            );
            let _ = platform::write_hostlists(&self.paths, &domains, &exclude_domains);
        }

        self.schedule_notify.notify_one();
        Ok(snapshot)
    }
}

struct ManagerApplier<'a> {
    manager: &'a AppManager,
    game_settings: GameSettings,
    hoisted_install: Option<(bool, bool)>,
}

#[async_trait::async_trait]
impl<'a> StrategyApplier for ManagerApplier<'a> {
    fn scan_proxy(&self) -> Option<String> { self.manager.scan_proxy() }
    async fn apply_strategy(&self, strategy_id: &str) -> ZhubResult<()> {
        self.manager
            .apply_strategy_prepared(strategy_id, &self.game_settings, self.hoisted_install)
            .await
    }

    async fn stop_zapret(&self) -> ZhubResult<()> {
        self.manager.stop_zapret_internal().await
    }
}

fn dedup_strings(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
        }
    }
    out
}

fn validate_warp_profile_format(input: Option<&str>) -> ZhubResult<Option<&'static str>> {
    let Some(raw) = input else { return Ok(None) };
    // Only the explicit consent token can request MASQUE enrollment.
    if raw == "masque-accepted" {
        return Ok(Some("masque-accepted"));
    }
    ["wireguard", "amneziawg", "amneziawg_native"]
        .into_iter()
        .find(|kind| raw.trim().eq_ignore_ascii_case(kind))
        .map(Some)
        .ok_or_else(|| ZhubError::validation("format", "unsupported WARP profile format"))
}

fn load_secrets_file(paths: &AppPaths) -> ZhubResult<Option<Vec<VpnProfileSecret>>> {
    match std::fs::read(&paths.secrets_file) {
        Ok(bytes) => {
            let entries: serde_json::Value = serde_json::from_slice(&bytes)?;
            Ok(Some(parse_backup_profiles(&entries)?))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn rollback_profile_settings(path: &std::path::Path, previous: Option<&[u8]>, written: &[u8]) -> ZhubResult<()> {
    // Do not overwrite another application's intervening file with a stale snapshot.
    let actual = zeroize::Zeroizing::new(std::fs::read(path)?);
    if actual.as_slice() != written {
        return Err(ZhubError::Config("Settings changed outside this operation".into()));
    }
    match previous {
        Some(bytes) => platform::atomic_write_bytes(path, bytes, true),
        None => Ok(std::fs::remove_file(path)?),
    }
}

fn write_secrets_file(paths: &AppPaths, secrets: &[VpnProfileSecret]) -> ZhubResult<()> {
    let bytes = serde_json::to_vec_pretty(secrets)?;
    platform::atomic_write_bytes(&paths.secrets_file, &bytes, true)
}

fn has_unresolved_profile_refs(
    state: &AppState,
    legacy: &[VpnProfileSecret],
    pings: &HashMap<String, PingResult>,
) -> bool {
    let ids: HashSet<_> = legacy.iter().map(|p| p.id.as_str()).collect();
    let subscriptions: HashSet<_> = legacy.iter().filter_map(|p| p.to_summary(None).subscription_id).collect();
    [state.active_profile.as_deref(), state.combined_profile.as_deref(), Some(state.startup_vpn_profile.as_str())]
        .into_iter().flatten().chain(pings.keys().map(String::as_str))
        .any(|id| !id.is_empty() && !ids.contains(id))
        || state.subscriptions.keys().any(|id| !subscriptions.contains(id))
}

fn parse_backup_profiles(raw: &serde_json::Value) -> ZhubResult<Vec<VpnProfileSecret>> {
    let entries = raw.as_array()
        .ok_or_else(|| ZhubError::validation("profiles", "expected a list of profiles"))?;
    let mut result = Vec::with_capacity(entries.len());
    let mut ids = HashSet::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        // Do not include raw fields in validation errors: they may contain credentials.
        let invalid = |reason: &str| ZhubError::validation("profiles", format!("entry {}: {reason}", index + 1));
        let mut fields = entry.as_object().cloned().ok_or_else(|| invalid("expected an object"))?;
        if fields.get("ovpn_config").is_none_or(serde_json::Value::is_null) {
            if let Some(config) = fields.remove("config") {
                fields.insert("ovpn_config".into(), config);
            }
        }
        let profile: VpnProfileSecret = serde_json::from_value(serde_json::Value::Object(fields))
            .map_err(|_| invalid("invalid profile fields"))?;
        if [&profile.id, &profile.name, &profile.kind].iter().any(|s| s.trim().is_empty()) {
            return Err(invalid("missing profile ID, name or kind"));
        }
        if !ids.insert(profile.id.clone()) {
            return Err(invalid("duplicate profile ID"));
        }
        for item in [&profile.outbound, &profile.endpoint].into_iter().flatten() {
            if !item.as_object().is_some_and(|obj| !obj.is_empty()) {
                return Err(invalid("invalid profile connection data"));
            }
        }
        if profile.outbound.is_none() && profile.endpoint.is_none()
            && ![profile.ovpn_config.as_deref(), profile.awg_config.as_deref()]
                .into_iter().flatten().any(|s| !s.trim().is_empty())
        {
            return Err(invalid("missing profile connection data"));
        }
        result.push(profile);
    }
    Ok(result)
}

fn merge_legacy_rules(state: &mut AppState) {
    if state.combined_rules.is_empty() && !state.rules.is_empty() {
        state.combined_default_route.clone_from(&state.default_route);
    }
    for old in &state.rules {
        if matches!(old.route.as_str(),"vpn" | "direct") && !state.combined_rules.iter().any(|r| {
            if cfg!(windows) { r.process.replace('/', "\\").eq_ignore_ascii_case(&old.process.replace('/', "\\")) }
            else { r.process == old.process }
        }) {
            state.combined_rules.push(old.clone());
        }
    }
}

type LoadedState = (AppState, Vec<VpnProfileSecret>, HashMap<String, PingResult>);

fn load_initial_state(paths: &AppPaths) -> Result<LoadedState, &'static str> {
    let mut state = AppState::default();
    let mut migrated_secrets = Vec::new();
    let mut profile_pings = HashMap::new();

    const READ_ERROR: &str = "Cannot read settings file state.json. Check file access and restart ZHub; settings and profiles are read-only.";
    let raw = match std::fs::read(&paths.state_file) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // A dangling link is an existing store, not a new installation.
            match std::fs::symlink_metadata(&paths.state_file) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
                    return Ok((state, migrated_secrets, profile_pings)),
                _ => return Err(READ_ERROR),
            }
        }
        Err(_) => return Err(READ_ERROR),
    };
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|_| "Settings file state.json contains invalid JSON. Restore a valid file and restart ZHub; settings and profiles are read-only.")?;
    let obj = val.as_object()
        .ok_or("Settings file state.json must be a JSON object. Restore a valid file and restart ZHub; settings and profiles are read-only.")?;

    if let Some(rev) = obj.get("revision").and_then(|v| v.as_u64()) {
        state.revision = rev;
    }
    if let Some(mode) = obj.get("mode").and_then(|v| v.as_str()) {
        state.mode = mode.to_string();
    }
    if let Some(engine) = obj.get("zapret_engine").and_then(|v| v.as_str()) {
        if engine == "zapret2" || engine == "zapret1" {
            state.zapret_engine = engine.to_string();
        }
    }
    if let Some(auto_check) = obj
        .get("auto_check")
        .or_else(|| obj.get("auto"))
        .and_then(|v| v.as_bool())
    {
        state.auto_check = auto_check;
    }
    if let Some(interval) = obj.get("check_interval_minutes").and_then(|v| v.as_u64()) {
        state.check_interval_minutes = clamp_interval(interval.min(u64::from(u32::MAX)) as u32);
    }
    if let Some(v) = obj.get("auto_strategy").and_then(|v| v.as_bool()) {
        state.auto_strategy = v;
    }
    if let Some(v) = obj.get("notifications").and_then(|v| v.as_bool()) {
        state.notifications = v;
    }
    if let Some(v) = obj.get("simple_mode").and_then(|v| v.as_bool()) {
        state.simple_mode = v;
    }
    if let Some(v) = obj.get("autostart").and_then(|v| v.as_bool()) {
        state.autostart = v;
    }
    if let Some(v) = obj.get("zapret_on_boot").and_then(|v| v.as_bool()) {
        state.zapret_on_boot = v;
    }
    if let Some(v) = obj.get("startup_vpn_profile").and_then(|v| v.as_str()) {
        state.startup_vpn_profile = v.to_owned();
    }
    if let Some(v) = obj.get("site_hosts").and_then(|v| serde_json::from_value(v.clone()).ok()) {
        state.site_hosts = v;
    }
    if let Some(v) = obj.get("auto_fix_sites").and_then(|v| v.as_bool()) {
        state.auto_fix_sites = v;
    }
    if let Some(v) = obj.get("boot_suppression") {
        state.boot_suppression =
            serde_json::from_value::<BootSuppression>(v.clone()).ok();
    }
    if let Some(v) = obj.get("boot_rise_done_boot_id").and_then(|v| v.as_str()) {
        state.boot_rise_done_boot_id = Some(v.to_string());
    }
    if let Some(v) = obj.get("boot_report") {
        state.boot_report = serde_json::from_value::<BootReport>(v.clone()).ok();
    }
    if let Some(v) = obj.get("subscriptions").and_then(|v| {
        serde_json::from_value::<HashMap<String, SubscriptionMeta>>(v.clone()).ok()
    }) {
        state.subscriptions = v;
    }
    if let Some(v) = obj.get("start_minimized").and_then(|v| v.as_bool()) {
        state.start_minimized = v;
    }
    if let Some(v) = obj.get("close_to_tray").and_then(|v| v.as_bool()) {
        state.close_to_tray = v;
    }
    if let Some(v) = obj.get("minimize_to_tray").and_then(|v| v.as_bool()) {
        state.minimize_to_tray = v;
    }
    if let Some(ts) = obj
        .get("next_check_at")
        .or_else(|| obj.get("next_check"))
        .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
    {
        state.next_check_at = Some(ts);
    }
    if let Some(ts) = obj.get("checked_at").and_then(|v| v.as_u64()) {
        state.checked_at = Some(ts);
    }
    if let Some(s) = obj
        .get("active_strategy")
        .or_else(|| obj.get("strategy"))
        .and_then(|v| v.as_str())
    {
        state.active_strategy = s.to_string();
    }
    if let Some(v) = obj
        .get("monitored_services")
        .or_else(|| obj.get("services"))
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
    {
        state.monitored_services = dedup_strings(v);
    }
    if let Some(v) = obj
        .get("favorite_services")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
    {
        state.favorite_services = dedup_strings(v);
    }
    if let Some(v) = obj
        .get("favorite_strategies")
        .or_else(|| obj.get("favorites"))
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
    {
        state.favorite_strategies = dedup_strings(v);
    }
    if let Some(v) = obj
        .get("custom_domains")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
    {
        state.custom_domains = dedup_strings(v);
    }
    if let Some(v) = obj
        .get("watchlist")
        .and_then(|v| serde_json::from_value::<Vec<WatchEntry>>(v.clone()).ok())
    {
        state.watchlist = v;
    }
    if let Some(v) = obj
        .get("site_fix_decisions")
        .and_then(|v| serde_json::from_value::<Vec<SiteFixDecision>>(v.clone()).ok())
    {
        state.site_fix_decisions = v;
    }
    if let Some(v) = obj
        .get("domain_rules")
        .and_then(|v| serde_json::from_value::<Vec<DomainRouteRule>>(v.clone()).ok())
    {
        state.domain_rules = v;
    }
    if let Some(v) = obj
        .get("results")
        .and_then(|v| serde_json::from_value::<HashMap<String, Vec<ProbeResult>>>(v.clone()).ok())
    {
        state.results = v;
    }
    if let Some(v) = obj
        .get("ratings")
        .and_then(|v| serde_json::from_value::<HashMap<String, StrategyRating>>(v.clone()).ok())
    {
        state.ratings = v;
    }
    if let Some(v) = obj
        .get("active_profile")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
    {
        state.active_profile = Some(v);
    }
    if let Some(v) = obj
        .get("profile_pings")
        .and_then(|v| serde_json::from_value::<HashMap<String, PingResult>>(v.clone()).ok())
    {
        profile_pings = v.into_iter().filter(|(_, p)| p.method == "ICMP"
            && !p.target.is_empty() && now_unix_secs().saturating_sub(p.tested_at) < 300).collect();
    }
    if let Some(v) = obj
        .get("rules")
        .and_then(|v| serde_json::from_value::<Vec<AppRouteRule>>(v.clone()).ok())
    {
        state.rules = v;
    }
    if let Some(rules) = obj.get("combined_rules").and_then(|v| {
        serde_json::from_value::<Vec<AppRouteRule>>(v.clone()).ok()
    }) {
        // Preserve invalid legacy entries for editing. Activation revalidates the entire policy.
        state.combined_rules = rules;
    }
    if let Some(route @ ("zapret" | "vpn" | "direct")) = obj.get("combined_default_route").and_then(|v| v.as_str()) {
        state.combined_default_route = route.into();
    }
    if let Some(mode @ ("zapret" | "vpn" | "combined")) = obj.get("last_mode").and_then(|v| v.as_str()) {
        state.last_mode = mode.to_string();
    }
    state.combined_profile = obj.get("combined_profile").and_then(|v| v.as_str()).map(str::to_owned);
    if let Some(v) = obj.get("default_route").and_then(|v| v.as_str()) {
        state.default_route = v.to_string();
    }
    if obj.get("unified_routes").and_then(|v| v.as_bool()) != Some(true) {
        merge_legacy_rules(&mut state);
    }
    if let Some(v) = obj
        .get("history")
        .and_then(|v| serde_json::from_value::<Vec<HistoryEntry>>(v.clone()).ok())
    {
        state.history = v.into_iter().take(MAX_HISTORY_ENTRIES).collect();
    }
    if let Some(v) = obj
        .get("stability_history")
        .and_then(|v| serde_json::from_value::<Vec<StabilitySample>>(v.clone()).ok())
    {
        let len = v.len();
        state.stability_history = if len > MAX_STABILITY_SAMPLES {
            v.into_iter().skip(len - MAX_STABILITY_SAMPLES).collect()
        } else {
            v
        };
    }
    if let Some(v) = obj
        .get("updates")
        .and_then(|v| serde_json::from_value::<UpdateStatus>(v.clone()).ok())
    {
        state.updates = v;
    }
    if let Some(v) = obj
        .get("ui_prefs")
        .and_then(|v| serde_json::from_value::<UiPrefs>(v.clone()).ok())
    {
        state.ui_prefs = v;
    }
    if let Some(v) = obj
        .get("game_settings")
        .and_then(|v| serde_json::from_value::<GameSettings>(v.clone()).ok())
    {
        state.game_settings = v;
    }
    if let Some(v) = obj
        .get("tg_proxy")
        .and_then(|v| serde_json::from_value::<TgProxySettings>(v.clone()).ok())
    {
        state.tg_proxy.settings = v;
    }

    // A legacy state can be the only copy of all VPN profiles. Validate the
    // whole list, including duplicate IDs, before migration or normalization.
    // The backup reader understands both native payloads and Python v2 "config".
    if let Some(entries) = obj.get("profiles") {
        migrated_secrets = parse_backup_profiles(entries)
            .map_err(|_| "Settings file state.json contains invalid or duplicate legacy VPN profiles. Restore a complete profile list and restart ZHub; settings and profiles are read-only.")?;
    }

    Ok((state, migrated_secrets, profile_pings))
}

// V1 strategy files use Linux syntax even on Windows. WinWS gets native
// list and fake paths separately when compiling its command line.
fn render_strategy_config(cfg: &ZapretConfig, paths: &AppPaths) -> ZhubResult<String> {
    if cfg!(windows) {
        zapret_config::render_linux_config(cfg, "/opt/zapret")
    } else {
        zapret_config::render_linux_config(cfg, &paths.zapret_dir.to_string_lossy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn app_update_contract_cache_and_late_poll_do_not_authorize_another_tag() {
        let root = tempfile::tempdir().unwrap();
        let paths = test_paths(root.path());
        paths.ensure_dirs().unwrap();
        let initial = UpdateStatus {
            zhub_latest: Some("v999.1.0".into()), zhub_update_available: true,
            zhub_installable_tag: Some("v999.1.0".into()), ..UpdateStatus::default()
        };
        let mut legacy = serde_json::to_value(&initial).unwrap();
        legacy.as_object_mut().unwrap().remove("zhub_installable_tag");
        let decoded: UpdateStatus = serde_json::from_value(legacy).unwrap();
        assert!(decoded.zhub_installable_tag.is_none());
        std::fs::write(&paths.state_file, serde_json::to_vec(&serde_json::json!({"updates": initial})).unwrap()).unwrap();
        let mgr = AppManager::new(paths);
        let old = mgr.get_state().updates;
        assert!(old.zhub_update_available);
        assert!(old.zhub_installable_tag.is_none());
        mgr.confirm_polled_package("v999.1.0");
        assert_eq!(mgr.get_state().updates.zhub_installable_tag.as_deref(), Some("v999.1.0"));
        let next = "v999.2.0";
        assert!(mgr.publish_release(old.zhub_latest, next.into(), "url".into(), String::new()));
        mgr.confirm_polled_package("v999.1.0"); // metadata for the superseded tag arrived late
        assert!(mgr.get_state().updates.zhub_installable_tag.is_none());
        mgr.confirm_polled_package(next);
        assert_eq!(mgr.get_state().updates.zhub_installable_tag.as_deref(), Some(next));
    }

    #[test]
    fn release_poll_only_notifies_once_and_preserves_component_status() {
        let root = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(root.path()));
        let mut events = mgr.subscribe();
        let before = mgr.get_state().updates;
        let new = "v999.1.0".to_string();
        mgr.publish_release(before.zhub_latest.clone(), new.clone(), "url".into(), "notes".into());
        let AppEvent::StateChanged(st) = events.try_recv().unwrap() else { panic!() };
        assert!(st.updates.zhub_update_available);
        assert_eq!(st.updates.zapret_latest, before.zapret_latest);
        assert_eq!(st.updates.checked_at, before.checked_at);
        mgr.publish_release(Some(new.clone()), new.clone(), String::new(), String::new());
        mgr.publish_release(before.zhub_latest, "v2.0".into(), String::new(), String::new());
        assert!(events.try_recv().is_err());
        assert_eq!(mgr.get_state().updates.zhub_latest, Some(new));
    }

    #[test]
    fn strategy_config_uses_platform_appropriate_root() {
        let mut paths = test_paths(std::path::Path::new("/srv/zhub"));
        let cfg = ZapretConfig::default();
        let expected_root = if cfg!(windows) {
            paths.zapret_dir = PathBuf::from(r"C:\Users\dimon\AppData\Local\zhub\zapret");
            "/opt/zapret"
        } else {
            "/srv/zhub/data/zapret"
        };
        assert_eq!(
            render_strategy_config(&cfg, &paths).unwrap(),
            zapret_config::render_linux_config(&cfg, expected_root).unwrap()
        );
        if !cfg!(windows) {
            paths.zapret_dir = PathBuf::from("/srv/../zapret");
            assert!(render_strategy_config(&cfg, &paths).is_err());
        }
    }

    fn test_paths(root: &std::path::Path) -> AppPaths {
        AppPaths {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            state_file: root.join("config").join("state.json"),
            secrets_file: root.join("config").join("secrets.json"),
            custom_strategies_dir: root.join("config").join("strategies"),
            zapret_dir: root.join("data").join("zapret"),
            zapret2_dir: root.join("data").join("zapret2"),
            lua_dir: root.join("data").join("zapret2").join("lua"),
            lists_dir: root.join("data").join("lists"),
            fake_dir: root.join("data").join("fake"),
            backup_dir: root.join("data").join("backups"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn persisted_state_file_is_owner_only_because_it_contains_tg_proxy_secret() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        mgr.update_settings(SettingsPatch {
            notifications: Some(false),
            ..Default::default()
        })
        .expect("persist state");

        let mode = std::fs::metadata(&paths.state_file)
            .expect("state file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn zapret_boot_missing_setting_defaults_true_even_after_vpn_mode() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        std::fs::write(
            &paths.state_file,
            serde_json::json!({
                "mode": "vpn",
                "last_mode": "vpn",
                "auto_check": true,
                "check_interval_minutes": 60,
                "auto_strategy": true,
                "notifications": true,
                "simple_mode": false
            })
            .to_string(),
        )
        .unwrap();

        let state = AppManager::new(paths).get_state();
        assert!(state.zapret_on_boot);
        assert_eq!(state.mode, "off");
        assert_eq!(
            zapret_boot_decision(state.zapret_on_boot, "boot-1", None, true),
            BootDecision::Rise
        );
    }

    #[test]
    fn zapret_boot_decision_covers_disabled_suppressed_new_boot_and_missing_install() {
        let suppression = BootSuppression {
            boot_id: "boot-1".to_string(),
            manual_off: true,
        };

        assert_eq!(
            zapret_boot_decision(false, "boot-1", None, true),
            BootDecision::Disabled
        );
        assert_eq!(
            zapret_boot_decision(true, "boot-1", Some(&suppression), true),
            BootDecision::SuppressedManualOff
        );
        assert_eq!(
            zapret_boot_decision(true, "boot-2", Some(&suppression), true),
            BootDecision::Rise
        );
        assert_eq!(
            normalize_boot_suppression(Some(suppression.clone()), "boot-2"),
            None
        );
        assert_eq!(
            normalize_boot_suppression(Some(suppression.clone()), "boot-1"),
            Some(suppression)
        );
        assert_eq!(
            zapret_boot_decision(true, "boot-1", None, false),
            BootDecision::NotInstalled
        );
        assert_eq!(
            zapret_boot_retry_delays(),
            vec![
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_secs(10),
                Duration::from_secs(20),
            ]
        );
    }

    #[tokio::test]
    async fn zapret_boot_manual_off_suppresses_same_boot_after_reload() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let state = mgr.set_mode("off".to_string()).await.unwrap();
        let suppression = state
            .boot_suppression
            .clone()
            .expect("manual off must record boot suppression");
        assert!(suppression.manual_off);
        assert_eq!(suppression.boot_id, current_boot_id());

        let reloaded = AppManager::new(paths).get_state();
        assert_eq!(reloaded.boot_suppression, Some(suppression.clone()));
        assert_eq!(
            zapret_boot_decision(
                true,
                &suppression.boot_id,
                reloaded.boot_suppression.as_ref(),
                true,
            ),
            BootDecision::SuppressedManualOff
        );
    }

    #[test]
    fn vpn_boot_modes_respect_manual_stop_and_active_session() {
        let mut st = AppState::default();
        assert_eq!(vpn_startup_mode(&st, "boot"), None);
        st.startup_vpn_profile = "chosen".into();
        assert_eq!(vpn_startup_mode(&st, "boot"), Some("combined"));
        st.zapret_on_boot = false;
        assert_eq!(vpn_startup_mode(&st, "boot"), Some("vpn"));
        st.boot_suppression = Some(BootSuppression { boot_id: "boot".into(), manual_off: true });
        assert_eq!(vpn_startup_mode(&st, "boot"), None);
        assert_eq!(vpn_startup_mode(&st, "next"), Some("vpn"));
        st.mode = "zapret".into();
        assert_eq!(vpn_startup_mode(&st, "next"), None);
    }

    #[test]
    fn site_watch_and_startup_survive_reload() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let selected = mgr.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state.profiles[0].id.clone();
        let id = "user-virustotal.com";
        mgr.update_settings(SettingsPatch {
            custom_domains: Some(vec!["virustotal.com".into()]),
            site_hosts: Some(HashMap::from([("virustotal.com".into(), vec!["api.virustotal.com".into()])])),
            monitored_services: Some(vec![id.into()]),
            startup_vpn_profile: Some(selected.clone()),
            ..Default::default()
        }).unwrap();
        mgr.update_settings(SettingsPatch {
            watchlist: Some(vec![WatchEntry {
                id: format!("catalog:{id}"), catalog_id: Some(id.into()), label: "VirusTotal".into(),
                url: "https://virustotal.com/".into(), pinned_route: None, excluded: false,
            }]),
            ..Default::default()
        }).unwrap();
        let st = AppManager::new(paths).get_state();
        assert_eq!(st.watchlist.len(), 1);
        assert_eq!(st.monitored_services, [id]);
        assert_eq!(st.startup_vpn_profile, selected);
        assert_eq!(st.catalog.iter().find(|c| c.id == id).unwrap().domains.len(), 3);
    }

    #[test]
    fn zapret_boot_disabling_setting_persists_and_cancels_rise() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        assert!(mgr.get_state().zapret_on_boot);

        let state = mgr
            .update_settings(SettingsPatch {
                zapret_on_boot: Some(false),
                ..Default::default()
            })
            .unwrap();
        assert!(!state.zapret_on_boot);
        assert_eq!(
            zapret_boot_decision(state.zapret_on_boot, "boot-1", None, true),
            BootDecision::Disabled
        );
        assert!(!AppManager::new(paths).get_state().zapret_on_boot);
    }

    #[tokio::test]
    async fn zapret_boot_missing_zapret_records_history_without_mode_change() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));

        let outcome = mgr.run_zapret_boot_rise_for_boot("boot-1", false).await;

        assert_eq!(outcome, BootDecision::NotInstalled);
        let state = mgr.get_state();
        assert_eq!(state.mode, "off");
        assert_eq!(
            state
                .history
                .iter()
                .filter(|entry| entry.event == "boot")
                .count(),
            1
        );
    }

    #[test]
    fn auto_fix_profile_choice_prefers_active_then_combined_then_last_then_single() {
        let profiles = vec![
            ("active".to_string(), "vless".to_string()),
            ("combined".to_string(), "trojan".to_string()),
            ("last".to_string(), "wireguard".to_string()),
        ];
        assert_eq!(
            choose_auto_fix_profile_id(Some("active"), Some("combined"), Some("last"), &profiles).as_deref(),
            Some("active")
        );
        let profiles = vec![
            ("active".to_string(), "openvpn".to_string()),
            ("combined".to_string(), "trojan".to_string()),
            ("last".to_string(), "wireguard".to_string()),
        ];
        assert_eq!(
            choose_auto_fix_profile_id(Some("active"), Some("combined"), Some("last"), &profiles).as_deref(),
            Some("combined")
        );
        assert_eq!(
            choose_auto_fix_profile_id(None, None, Some("last"), &profiles).as_deref(),
            Some("last")
        );
        let single = vec![
            ("only".to_string(), "vless".to_string()),
            ("bad".to_string(), "amneziawg".to_string()),
        ];
        assert_eq!(choose_auto_fix_profile_id(None, None, None, &single).as_deref(), Some("only"));
        assert_eq!(choose_auto_fix_profile_id(None, None, None, &profiles), None);
    }

    #[test]
    fn auto_fix_vpn_disconnect_keeps_rule_and_backs_off() {
        assert_eq!(AUTO_FIX_COOLDOWN_SECS, 30 * 60);
        assert_eq!(AUTO_FIX_RECHECK_SECS, 6 * 60 * 60);
        let decision = SiteFixDecision {
            watch_id: "watch-1".into(),
            domain: "example.org".into(),
            route: Some("vpn".into()),
            status: "fixed".into(),
            next_recheck_at: Some(999),
            ..Default::default()
        };
        let first = mark_auto_fix_vpn_disconnected(decision, 1_000);
        assert_eq!(first.status, "degraded");
        assert_eq!(first.route.as_deref(), Some("vpn"));
        assert_eq!(first.retry_count, 1);
        assert_eq!(first.next_recheck_at, Some(1_060));
        let second = mark_auto_fix_vpn_disconnected(first, 1_060);
        assert_eq!(second.retry_count, 2);
        assert_eq!(second.next_recheck_at, Some(1_360));
    }

    #[tokio::test]
    async fn watch_only_repair_and_atomic_site_removal() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let domain = "example.org";
        let id = "catalog:user-example.org";
        let decision = SiteFixDecision { watch_id:id.into(), domain:domain.into(),
            status:"broken".into(), consecutive_failures:2, ..Default::default() };
        mgr.update_settings(SettingsPatch { custom_domains:Some(vec![domain.into()]), ..Default::default() }).unwrap();
        let mut st = mgr.get_state();
        st.site_fix_decisions = vec![decision.clone()];
        assert!(mgr.next_auto_fix_entry(&st).is_none());
        let entry = WatchEntry { id:id.into(), label:"Example".into(), url:"https://example.org/".into(),
            catalog_id: Some("user-example.org".into()), excluded:false, pinned_route:None };
        st.watchlist.push(entry.clone());
        st.site_fix_decisions.push(SiteFixDecision { watch_id:"catalog:youtube".into(), domain:"youtube.com".into(), ..decision.clone() });
        assert_eq!(mgr.next_auto_fix_entry(&st).unwrap().id, id);
        assert_eq!(collect_auto_fix_targets(&st, &entry, &decision).len(), 1);
        st.watchlist[0].excluded = true;
        assert!(mgr.next_auto_fix_entry(&st).is_none());
        mgr.save_watchlist(vec![entry.clone()]).await.unwrap();
        std::fs::remove_file(&paths.state_file).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        assert!(mgr.save_watchlist_and_remove(vec![], vec![domain.into()]).await.is_err());
        assert_eq!(mgr.get_state().watchlist.len(), 1);
        assert_eq!(mgr.get_state().custom_domains, [domain]);
        assert!(platform::read_hostlist_file(&paths.lists_dir.join("zapret-hosts-user.txt")).contains(&domain.to_owned()));
        std::fs::remove_dir(&paths.state_file).unwrap();
        mgr.save_watchlist_and_remove(vec![], vec![domain.into()]).await.unwrap();
        assert!(mgr.auto_fix_site(&entry).await.is_err());
        let restored = AppManager::new(paths).get_state();
        assert!(restored.watchlist.is_empty() && restored.custom_domains.is_empty());
        assert!(!restored.catalog.iter().any(|c| c.id=="user-example.org"));
    }

    #[tokio::test]
    async fn auto_fix_vpn_only_records_combined_offer_without_switching() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let entry = WatchEntry {
            id: "watch-1".into(),
            label: "Example".into(),
            url: "https://example.org/".into(),
            catalog_id: None,
            pinned_route: None,
            excluded: false,
        };
        mgr.mutate_and_persist(|st| {
            st.mode = "vpn".into();
            st.watchlist = vec![entry.clone()];
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: entry.id.clone(),
                domain: "example.org".into(),
                status: "broken".into(),
                consecutive_failures: 2,
                ..Default::default()
            }];
        })
        .unwrap();
        let outcome = mgr.auto_fix_site(&entry).await.unwrap();
        assert_eq!(outcome.status, "offered");
        let state = mgr.get_state();
        assert_eq!(state.mode, "vpn");
        assert_eq!(state.site_fix_decisions[0].status, "offered");
        assert_eq!(state.site_fix_decisions[0].route.as_deref(), Some("vpn"));
    }

    #[tokio::test]
    async fn auto_fix_manual_off_this_boot_blocks_repair() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let entry = WatchEntry {
            id: "watch-1".into(),
            label: "Example".into(),
            url: "https://example.org/".into(),
            catalog_id: None,
            pinned_route: None,
            excluded: false,
        };
        mgr.mutate_and_persist(|st| {
            st.mode = "zapret".into();
            st.boot_suppression = Some(BootSuppression {
                boot_id: current_boot_id(),
                manual_off: true,
            });
            st.watchlist = vec![entry.clone()];
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: entry.id.clone(),
                domain: "example.org".into(),
                status: "broken".into(),
                consecutive_failures: 2,
                ..Default::default()
            }];
        })
        .unwrap();
        let outcome = mgr.auto_fix_site(&entry).await.unwrap();
        assert_eq!(outcome.status, "blocked_manual_off");
        assert_eq!(mgr.get_state().site_fix_decisions[0].status, "broken");
    }

    #[tokio::test]
    async fn auto_fix_rollback_pins_only_that_domain_with_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.mutate_and_persist(|st| {
            st.mode = "off".into();
            st.auto_fix_sites = true;
            st.domain_rules = vec![DomainRouteRule {
                domain_suffix: "example.org".into(),
                route: "vpn".into(),
                source: "auto_fix".into(),
            }];
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: "watch-1".into(),
                domain: "example.org".into(),
                route: Some("vpn".into()),
                source: "auto_fix".into(),
                status: "fixed".into(),
                strategy_id: Some("s2".into()),
                profile_id: Some("p1".into()),
                manual_pin: false,
                retry_count: 0,
                ..Default::default()
            }];
        })
        .unwrap();
        mgr.rollback_site_fix("watch-1").await.unwrap();
        let state = mgr.get_state();
        assert!(state.auto_fix_sites);
        assert!(state.domain_rules.is_empty());
        assert_eq!(state.site_fix_decisions[0].status, "cooldown");
        assert!(state.site_fix_decisions[0].manual_pin);
        assert!(state.site_fix_decisions[0].cooldown_until.unwrap() >= now_unix_secs() + 1_700);
    }

    #[test]
    fn watchlist_auto_fix_defaults_persist_and_backup_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        assert!(mgr.get_state().auto_fix_sites);

        let state = mgr
            .update_settings(SettingsPatch {
                auto_fix_sites: Some(false),
                watchlist: Some(vec![
                    WatchEntry {
                        url: "example.com/path".to_string(),
                        ..Default::default()
                    },
                    WatchEntry {
                        catalog_id: Some("youtube".to_string()),
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            })
            .unwrap();
        assert!(!state.auto_fix_sites);
        assert_eq!(state.watchlist.len(), 2);

        let duplicate = mgr.update_settings(SettingsPatch {
            auto_fix_sites: Some(true),
            watchlist: Some(vec![
                WatchEntry {
                    url: "example.com/path".to_string(),
                    ..Default::default()
                },
                WatchEntry {
                    url: "https://example.com/path".to_string(),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        });
        assert!(duplicate.is_err());
        assert!(!mgr.get_state().auto_fix_sites);
        assert_eq!(mgr.get_state().watchlist.len(), 2);

        let invalid = mgr.update_settings(SettingsPatch {
            watchlist: Some(vec![WatchEntry {
                url: "ftp://example.net/".to_string(),
                ..Default::default()
            }]),
            ..Default::default()
        });
        assert!(invalid.is_err());
        assert_eq!(mgr.get_state().watchlist.len(), 2);
        assert!(state
            .watchlist
            .iter()
            .any(|entry| entry.url == "https://example.com/path"));
        assert!(state
            .watchlist
            .iter()
            .any(|entry| entry.id == "catalog:youtube"));

        mgr.mutate_and_persist(|st| {
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: "catalog:youtube".to_string(),
                domain: "YouTube.COM.".to_string(),
                route: Some("vpn".to_string()),
                source: "auto_fix".to_string(),
                reason: "TLS reset".to_string(),
                status: "broken".to_string(),
                consecutive_failures: 2,
                ..Default::default()
            }];
            st.domain_rules = vec![DomainRouteRule {
                domain_suffix: "*.Example.org".to_string(),
                route: "vpn".to_string(),
                source: "auto_fix".to_string(),
            }];
        })
        .unwrap();

        let reloaded = AppManager::new(paths).get_state();
        assert!(!reloaded.auto_fix_sites);
        assert_eq!(reloaded.watchlist.len(), 2);
        assert_eq!(reloaded.site_fix_decisions[0].domain, "youtube.com");
        assert_eq!(reloaded.domain_rules[0].domain_suffix, "example.org");

        let blob = mgr
            .export_encrypted_backup("watchlist-test-passphrase".to_string())
            .unwrap();
        let restored_dir = tempfile::tempdir().unwrap();
        let restored_mgr = AppManager::new(test_paths(restored_dir.path()));
        let restored = restored_mgr
            .import_encrypted_backup(blob, "watchlist-test-passphrase".to_string())
            .unwrap();
        assert!(!restored.auto_fix_sites);
        assert_eq!(restored.watchlist.len(), 2);
        assert_eq!(restored.site_fix_decisions.len(), 1);
        assert_eq!(restored.domain_rules.len(), 1);
    }

    #[test]
    fn site_recheck_threshold_and_accelerated_schedule() {
        let mut state = AppState::default();
        state.check_interval_minutes = 60;
        let control = ProbeResult {
            service_id: "control".to_string(),
            ok: true,
            status: Some(204),
            ..Default::default()
        };
        let failed = ProbeResult {
            service_id: "watch:test".to_string(),
            url: "https://example.com/".to_string(),
            ok: false,
            failure_stage: "tls".to_string(),
            error: "connection reset".to_string(),
            ..Default::default()
        };
        let observation = |results: Vec<ProbeResult>| SiteObservation {
            watch_id: "watch:test".to_string(),
            domain: "example.com".to_string(),
            results,
            control: control.clone(),
        };

        assert!(apply_site_observations(
            &mut state,
            vec![observation(vec![failed.clone()])],
            1_000,
        ));
        assert_eq!(state.site_fix_decisions[0].status, "degraded");
        assert_eq!(state.site_fix_decisions[0].consecutive_failures, 1);
        assert_eq!(state.site_fix_decisions[0].next_recheck_at, Some(1_060));

        assert!(apply_site_observations(
            &mut state,
            vec![observation(vec![failed])],
            1_060,
        ));
        assert_eq!(state.site_fix_decisions[0].status, "broken");
        assert_eq!(state.site_fix_decisions[0].consecutive_failures, 2);
        assert_eq!(state.site_fix_decisions[0].next_recheck_at, Some(1_120));

        let plain = ProbeResult {
            service_id: "watch:test".to_string(),
            url: "https://example.com/".to_string(),
            ok: true,
            status: Some(404),
            ms: 120,
            ..Default::default()
        };
        assert!(!apply_site_observations(
            &mut state,
            vec![observation(vec![plain])],
            1_120,
        ));
        assert_eq!(state.site_fix_decisions[0].status, "inconclusive");
        assert_eq!(state.site_fix_decisions[0].consecutive_failures, 0);
        assert_eq!(state.site_fix_decisions[0].next_recheck_at, Some(4_720));
        assert_eq!(site_next_check_at(1_000, 60, true), 1_060);
        assert_eq!(site_next_check_at(1_000, 60, false), 4_600);
    }

    #[tokio::test]
    async fn tele2drive_bridge_defaults_true_and_patch_persists() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        assert!(mgr.get_state().tg_proxy.settings.tele2drive_bridge);

        let state = mgr
            .update_tg_proxy_settings(TgProxySettingsPatch {
                tele2drive_bridge: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!state.tg_proxy.settings.tele2drive_bridge);
        assert_eq!(state.tg_proxy.tele2drive.state, "off");
        assert!(!AppManager::new(paths)
            .get_state()
            .tg_proxy
            .settings
            .tele2drive_bridge);
    }

    #[test]
    fn ui_prefs_failed_write_does_not_publish_or_replay_patch() {
        let temp = tempfile::tempdir().unwrap();
        let paths = test_paths(temp.path());
        let manager = AppManager::new(paths.clone());
        let update = |lang: &str| manager.update_ui_prefs(UiPrefsPatch {
            language: Some(lang.into()), ..Default::default()
        });
        let saved = update("ru").unwrap();
        let mut events = manager.subscribe();
        // Keep the genuine file intact; a directory cannot be replaced by a staged file.
        let backup = temp.path().join("unchanged-state.json");
        std::fs::rename(&paths.state_file, &backup).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        assert!(update("en").is_err());
        std::fs::remove_dir(&paths.state_file).unwrap();
        std::fs::rename(backup, &paths.state_file).unwrap();

        let after = manager.get_state();
        assert_eq!(after.ui_prefs.language, saved.ui_prefs.language);
        assert_eq!(after.revision, saved.revision);
        assert!(matches!(events.try_recv(), Err(tokio::sync::broadcast::error::TryRecvError::Empty)));
        manager.update_ui_prefs(UiPrefsPatch { theme_mode: Some("dark".into()), ..Default::default() }).unwrap();
        let restored = AppManager::new(paths).get_state();
        assert_eq!(restored.ui_prefs.language, "ru");
        assert_eq!(restored.ui_prefs.theme_mode, "dark");
    }

    #[test]
    fn ui_prefs_concurrent_updates_keep_both_successful_changes() {
        let temp = tempfile::tempdir().unwrap();
        let paths = test_paths(temp.path());
        let manager = AppManager::new(paths.clone());
        let initial_revision = manager.get_state().revision;
        let gate = std::sync::Barrier::new(2);
        std::thread::scope(|group| {
            group.spawn(|| {
                gate.wait();
                manager.update_ui_prefs(UiPrefsPatch { language: Some("en".into()), ..Default::default() }).unwrap();
            });
            gate.wait();
            manager.update_ui_prefs(UiPrefsPatch { theme_mode: Some("dark".into()), ..Default::default() }).unwrap();
        });
        let snap = manager.get_state();
        assert_eq!(snap.revision, initial_revision + 2);
        let restored = AppManager::new(paths).get_state();
        assert_eq!(restored.ui_prefs.language, "en");
        assert_eq!(restored.ui_prefs.theme_mode, "dark");
    }

    #[test]
    fn language_migrates_without_changing_system_theme() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        assert_eq!(manager.get_state().ui_prefs.language, "ru");
        for (old, expected) in [("en", "en"), ("auto", "ru"), ("uk", "ru"), ("de", "ru"), ("es", "ru")] {
            manager.mutate_and_persist(|s| s.ui_prefs.language = old.into()).unwrap();
            let reloaded = AppManager::new(paths.clone()).get_state();
            assert_eq!(reloaded.ui_prefs.language, expected);
            assert_eq!(reloaded.ui_prefs.theme_mode, "auto");
        }
        let set = |lang: &str| manager.update_ui_prefs(UiPrefsPatch {
            language: Some(lang.into()), ..Default::default()
        });
        assert_eq!(set("en").unwrap().ui_prefs.language, "en");
        assert!(set("auto").is_err());
        assert_eq!(manager.get_state().ui_prefs.language, "en");
    }

    #[test]
    fn reactive_auto_check_toggle_updates_next_check_revision_and_event() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = AppManager::new(test_paths(dir.path()));
        let mut rx = mgr.subscribe();

        let initial = mgr.get_state();
        assert!(initial.auto_check);
        assert!(initial.next_check_at.is_some());

        // Disable auto_check -> next_check_at becomes None immediately & emits StateChanged.
        let disabled = mgr
            .update_settings(SettingsPatch {
                auto_check: Some(false),
                ..Default::default()
            })
            .expect("disable auto_check");
        assert!(!disabled.auto_check);
        assert_eq!(disabled.next_check_at, None);
        assert!(disabled.revision > initial.revision);

        let ev1 = rx.try_recv().expect("expected StateChanged event on disable");
        match ev1 {
            AppEvent::StateChanged(s) => {
                assert!(!s.auto_check);
                assert_eq!(s.next_check_at, None);
                assert_eq!(s.revision, disabled.revision);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // Re-enable auto_check -> next_check_at becomes Some(...) immediately & emits StateChanged.
        let enabled = mgr
            .update_settings(SettingsPatch {
                auto_check: Some(true),
                ..Default::default()
            })
            .expect("enable auto_check");
        assert!(enabled.auto_check);
        assert!(enabled.next_check_at.is_some());
        assert!(enabled.revision > disabled.revision);

        let ev2 = rx.try_recv().expect("expected StateChanged event on enable");
        match ev2 {
            AppEvent::StateChanged(s) => {
                assert!(s.auto_check);
                assert!(s.next_check_at.is_some());
                assert_eq!(s.revision, enabled.revision);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn check_interval_clamping_and_persistence_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let low = mgr
            .update_settings(SettingsPatch {
                check_interval_minutes: Some(1),
                ..Default::default()
            })
            .expect("clamp low");
        assert_eq!(low.check_interval_minutes, 5);

        let high = mgr
            .update_settings(SettingsPatch {
                check_interval_minutes: Some(9999),
                ..Default::default()
            })
            .expect("clamp high");
        assert_eq!(high.check_interval_minutes, 1440);

        let custom = mgr
            .update_settings(SettingsPatch {
                auto_check: Some(false),
                check_interval_minutes: Some(45),
                notifications: Some(false),
                ..Default::default()
            })
            .expect("save settings");
        assert_eq!(custom.check_interval_minutes, 45);
        assert!(!custom.auto_check);
        assert!(!custom.notifications);

        // Reload a fresh AppManager from the same paths and verify persistence.
        let reloaded = AppManager::new(paths);
        let st = reloaded.get_state();
        assert_eq!(st.check_interval_minutes, 45);
        assert!(!st.auto_check);
        assert_eq!(st.next_check_at, None);
        assert!(!st.notifications);
    }

    #[tokio::test]
    async fn combined_unified_migrates_once_and_preserves_direct_rules() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        let raw=serde_json::json!({
            "rules":[{"process":"browser","route":"direct"},{"process":"game","route":"direct"}],
            "combined_rules":[{"process":"browser","route":"vpn"}]
        });
        std::fs::write(&paths.state_file,raw.to_string()).unwrap();
        let mgr=AppManager::new(paths.clone());
        let st=mgr.get_state();
        assert_eq!(st.combined_rules.len(),2);
        assert_eq!(st.combined_rules[0].route,"vpn");
        let (fallback,rules,_domains)=crate::combined::effective("zapret","vpn",&st.combined_rules,&st.domain_rules);
        assert_eq!(fallback,"zapret");
        assert_eq!(rules[0].route,"zapret");
        assert_eq!(rules[1].route,"direct");
        mgr.save_combined_rules(vec![],"direct".into()).await.unwrap();
        let reloaded=AppManager::new(paths).get_state();
        assert!(reloaded.combined_rules.is_empty());
        assert_eq!(reloaded.combined_default_route,"direct");
    }

    #[tokio::test]
    async fn combined_policy_validates_before_replacing_rules() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let rule = |process: &str, route: &str| AppRouteRule { process: process.into(), route: route.into() };
        let saved = mgr.save_combined_rules(vec![rule(" browser ", "vpn")], "zapret".into()).await.unwrap();
        assert_eq!(saved.combined_rules[0].process, "browser");
        for bad in [vec![rule("bad\nname", "vpn")], vec![rule("app", "unknown")],
                    vec![rule("x", "vpn"), rule("x", "zapret")], vec![rule("bin/chat", "vpn")]] {
            assert!(mgr.save_combined_rules(bad, "zapret".into()).await.is_err());
        }
        assert!(mgr.save_combined_rules(vec![], "unknown".into()).await.is_err());
        let again = AppManager::new(test_paths(dir.path())).get_state();
        assert_eq!(again.combined_rules, saved.combined_rules);
        assert!(again.rules.is_empty());
    }

    #[test]
    fn combined_policy_loads_separately_and_never_resumes_a_stale_connection() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        std::fs::write(&paths.state_file, serde_json::json!({
            "mode": "combined", "active_profile": "stale",
            "combined_default_route": "zapret",
            "combined_rules": [{"process":"browser.exe", "route":"vpn"}],
            "rules": [{"process":"steam.exe", "route":"direct"}],
            "default_route":"vpn"
        }).to_string()).unwrap();
        let state = serde_json::to_value(AppManager::new(paths).get_state()).unwrap();
        assert_eq!(state["combined_rules"][0]["route"], "vpn");
        assert_eq!(state["combined_default_route"], "zapret");
        assert_eq!(state["default_route"], "vpn");
        assert_eq!(state["rules"][0]["route"], "direct");
        assert_eq!(state["mode"], "off");
        assert!(state["active_profile"].is_null());
    }

    #[tokio::test]
    async fn combined_backup_preserves_profiles_and_reports_foreign_paths() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let peer = vpn::import_profiles_report("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab",None).unwrap().0.remove(0);
        let foreign = if cfg!(windows) { "/usr/bin/firefox" } else { r"C:\Apps\Chat.exe" };
        let payload = serde_json::json!({
            "schema": 1, "combined_rules":[{"process":foreign,"route":"vpn"}, {"process":"editor","route":"vpn"}],
            "combined_default_route":"zapret","combined_profile":peer.id,"profiles":[peer],
        });
        let blob = base64::engine::general_purpose::STANDARD.encode(vpn::encrypt_backup(&payload,"test-passphrase-fixture").unwrap());
        let st = mgr.import_encrypted_backup(blob, "test-passphrase-fixture".into()).unwrap();
        assert_eq!(st.profiles.len(),1);
        assert_eq!(st.combined_profile.as_deref(),Some(st.profiles[0].id.as_str()));
        assert_eq!(st.combined_rules.len(),1);
        assert_eq!(st.combined_rules[0].process,"editor");
        assert!(st.history[0].detail.contains("skipped 1"));
    }

    #[tokio::test]
    async fn combined_checks_clear_dead_session_while_holding_operation_lock() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.mode = "combined".into();
            st.zapret_active = true;
            st.busy = "check".into();
        });
        let _op = mgr.op_lock.lock().await;
        assert!(mgr.probe_while_locked(&[]).await.is_err());
        let st = mgr.get_state();
        assert_eq!(st.mode, "off");
        assert!(st.busy.is_empty() && !st.zapret_active);
    }

    #[tokio::test]
    async fn run_check_clears_busy_when_combined_session_exits() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.mode = "combined".into();
            st.zapret_active = true;
            st.catalog.clear();
            st.monitored_services.clear();
        });
        assert!(mgr.run_check(None, false).await.is_err());
        let st = mgr.get_state();
        assert_eq!(st.mode, "off");
        assert!(st.busy.is_empty(), "busy flag must be cleared on run_check error");
    }

    #[tokio::test]
    async fn run_check_with_empty_catalog_completes_without_sticking_busy() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.catalog.clear();
            st.monitored_services.clear();
            st.auto_fix_sites = false;
        });
        let st = mgr.run_check(None, false).await.unwrap();
        assert!(st.busy.is_empty());
        assert!(st.checked_at.is_some());
    }

    #[tokio::test]
    async fn combined_rejects_scans_without_isolated_listener() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.mode = "combined".into();
            st.zapret_active = true;
            st.strategies.clear();
            st.catalog.clear();
            st.monitored_services.clear();
        });
        for quick in [true, false] {
            assert!(matches!(mgr.run_failover(None, false, quick).await, Err(ZhubError::Busy(_))));
        }
        assert!(!mgr.get_state().scan.running);
    }

    #[tokio::test]
    async fn encrypted_backup_export_import_roundtrip() {
        let dir1 = tempfile::tempdir().expect("tempdir1");
        let mgr1 = AppManager::new(test_paths(dir1.path()));

        mgr1.update_settings(SettingsPatch {
            auto_check: Some(false),
            check_interval_minutes: Some(30),
            custom_domains: Some(vec!["example.org".to_string(), "sub.example.net".to_string()]),
            ..Default::default()
        })
        .expect("update settings");

        mgr1.save_app_rules(
            vec![
                AppRouteRule {
                    process: "firefox.exe".to_string(),
                    route: "vpn".to_string(),
                },
                AppRouteRule {
                    process: "steam.exe".to_string(),
                    route: "direct".to_string(),
                },
            ],
            "direct".to_string(),
        )
        .expect("save rules");

        mgr1.save_combined_rules(vec![AppRouteRule {
            process: "chat".into(), route: "zapret".into()
        }], "vpn".into()).await.unwrap();
        let blob = mgr1
            .export_encrypted_backup("strong-test-passphrase".to_string())
            .expect("export backup");
        assert!(!blob.is_empty());

        let dir2 = tempfile::tempdir().expect("tempdir2");
        let mgr2 = AppManager::new(test_paths(dir2.path()));
        let restored = mgr2
            .import_encrypted_backup(blob, "strong-test-passphrase".to_string())
            .expect("import backup");

        assert!(!restored.auto_check);
        assert_eq!(restored.check_interval_minutes, 30);
        assert_eq!(restored.default_route, "direct");
        assert_eq!(restored.combined_default_route, "vpn");
        assert_eq!(restored.combined_rules[0].route, "zapret");
        assert_eq!(restored.rules.len(), 2);
        assert_eq!(restored.rules[0].process, "firefox.exe");
        assert_eq!(restored.rules[1].route, "direct");
        assert_eq!(
            restored.custom_domains,
            vec!["example.org".to_string(), "sub.example.net".to_string()]
        );
    }

    #[test]
    fn legacy_python_v2_state_migration_extracts_secrets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        paths.ensure_dirs().expect("ensure dirs");

        let legacy_json = serde_json::json!({
            "auto": false,
            "check_interval_minutes": 15,
            "services": ["youtube", "discord"],
            "favorites": ["alt-1"],
            "profiles": [
                {
                    "id": "0123456789abcdef0123456789abcdef",
                    "name": "Legacy VLESS",
                    "kind": "vless",
                    "outbound": {
                        "type": "vless",
                        "server": "vpn.example.com",
                        "server_port": 443,
                        "uuid": "secret-uuid-value"
                    }
                }
            ]
        });
        std::fs::write(
            &paths.state_file,
            serde_json::to_vec_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let mgr = AppManager::new(paths.clone());
        let st = mgr.get_state();
        assert!(!st.auto_check);
        assert_eq!(st.check_interval_minutes, 15);
        assert_eq!(st.monitored_services, vec!["youtube", "discord"]);
        assert_eq!(st.favorite_strategies, vec!["alt-1"]);
        assert_eq!(st.profiles.len(), 1);
        assert_eq!(st.profiles[0].server, "vpn.example.com");
        assert_eq!(st.profiles[0].port, Some(443));

        // Secrets file should now exist, and rewritten state.json must NOT contain the secret UUID.
        assert!(paths.secrets_file.is_file());
        let rewritten_state = std::fs::read_to_string(&paths.state_file).unwrap();
        assert!(!rewritten_state.contains("secret-uuid-value"));
        let _ = PathBuf::from(&paths.state_file);
    }

    #[tokio::test]
    async fn import_and_export_strategy_roundtrip() {
        let dir1 = tempfile::tempdir().expect("tempdir1");
        let mgr1 = AppManager::new(test_paths(dir1.path()));

        let bat = r#"@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
start "zapret" /min "%BIN%winws.exe" --wf-tcp=80,443 --wf-udp=443 ^
--filter-tcp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-fake-tls="%BIN%tls_clienthello_www_google_com.bin"
"#;

        let st = mgr1
            .import_strategy("YouTube ALT (9)".to_string(), bat.to_string(), false)
            .await
            .expect("import bat strategy");

        assert!(
            st.strategies.iter().any(|s| s.id == "custom-youtube-alt-9"),
            "expected custom-youtube-alt-9 in strategies"
        );
        assert!(st
            .history
            .iter()
            .any(|h| h.detail.contains("custom-youtube-alt-9")));

        let link = mgr1
            .export_strategy_link("custom-youtube-alt-9".to_string())
            .expect("export link");
        assert!(link.starts_with("zhub://strategy/"));

        let dir2 = tempfile::tempdir().expect("tempdir2");
        let mgr2 = AppManager::new(test_paths(dir2.path()));
        let st2 = mgr2
            .import_strategy(String::new(), link, false)
            .await
            .expect("re-import strategy link");

        let imported = st2
            .strategies
            .iter()
            .find(|s| s.custom)
            .expect("expected imported custom strategy");
        let cfg1 = mgr1
            .get_zapret_config(Some("custom-youtube-alt-9".to_string()))
            .expect("cfg1");
        let cfg2 = mgr2
            .get_zapret_config(Some(imported.id.clone()))
            .expect("cfg2");
        assert_eq!(cfg1.config, cfg2.config);
    }

    #[test]
    fn stability_history_cap_and_persistence_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let snapshot = mgr
            .mutate_and_persist(|st| {
                st.mode = "zapret".to_string();
                st.active_strategy = "alt-1".to_string();
                for i in 0..300u32 {
                    push_stability_sample(st, i % 5, 4, 20 + i);
                }
            })
            .expect("persist stability samples");

        assert_eq!(snapshot.stability_history.len(), MAX_STABILITY_SAMPLES);
        // Oldest 12 (0..12) should have been trimmed; first remaining sample has avg_ms == 20 + 12 = 32
        assert_eq!(snapshot.stability_history.first().unwrap().avg_ms, 32);
        assert_eq!(snapshot.stability_history.last().unwrap().avg_ms, 319);
        assert_eq!(snapshot.stability_history.last().unwrap().strategy, "alt-1");

        // Reload fresh AppManager and verify all 288 samples persisted
        let reloaded = AppManager::new(paths);
        let st = reloaded.get_state();
        assert_eq!(st.stability_history.len(), MAX_STABILITY_SAMPLES);
        assert_eq!(st.stability_history.first().unwrap().avg_ms, 32);
        assert_eq!(st.stability_history.last().unwrap().avg_ms, 319);
    }

    #[tokio::test]
    async fn dual_engine_switching_persistence_and_z2_strategy_import() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let initial = mgr.get_state();
        assert_eq!(initial.zapret_engine, "zapret2");
        assert_eq!(initial.zapret_install.engine, "zapret2");
        let initial_strat = initial
            .strategies
            .iter()
            .find(|s| s.id == initial.active_strategy)
            .expect("initial active strategy");
        assert_eq!(initial_strat.engine, "zapret2");
        assert_eq!(initial_strat.name, "Flowseal: general (ALT6)");
        assert!(paths.lua_dir.join("blobs.lua").is_file());
        assert!(paths.lists_dir.join("list-general-user.txt").is_file());

        // Reject invalid engine name
        assert!(mgr
            .update_settings(SettingsPatch {
                zapret_engine: Some("zapret3".to_string()),
                ..Default::default()
            })
            .is_err());

        // Switch to zapret1 -> active_strategy auto-switches to a v1 strategy & persists
        let switched_v1 = mgr
            .update_settings(SettingsPatch {
                zapret_engine: Some("zapret1".to_string()),
                ..Default::default()
            })
            .expect("switch to zapret1");
        assert_eq!(switched_v1.zapret_engine, "zapret1");
        assert_eq!(switched_v1.zapret_install.engine, "zapret1");
        let v1_strat = switched_v1
            .strategies
            .iter()
            .find(|s| s.id == switched_v1.active_strategy)
            .expect("v1 active strategy");
        assert_eq!(v1_strat.engine, "zapret1");
        assert!(switched_v1
            .history
            .iter()
            .any(|h| h.detail == "Switched DPI engine to zapret1"));

        // Reload persists zapret1 choice
        let reloaded = AppManager::new(paths.clone());
        assert_eq!(reloaded.get_state().zapret_engine, "zapret1");

        // Import a Flowseal 2.0 .bat preset -> saved as .z2 with engine = "zapret2"
        let alt6_raw = catalog::read_strategy_text(&initial.active_strategy, None).unwrap();
        let after_import = reloaded
            .import_strategy("My Flowseal V2".to_string(), alt6_raw, false)
            .await
            .expect("import Flowseal v2");
        let custom_v2 = after_import
            .strategies
            .iter()
            .find(|s| s.id == "custom-my-flowseal-v2")
            .expect("imported z2 strategy");
        assert_eq!(custom_v2.engine, "zapret2");
        assert!(paths
            .custom_strategies_dir
            .join("my-flowseal-v2.z2")
            .is_file());

        // Delete custom z2 strategy cleanly
        let after_del = reloaded
            .delete_custom_strategy("custom-my-flowseal-v2".to_string())
            .expect("delete custom z2");
        assert!(!after_del
            .strategies
            .iter()
            .any(|s| s.id == "custom-my-flowseal-v2"));
    }

    #[tokio::test]
    async fn faceit_mutual_exclusion_custom_ips_and_game_scenarios() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        // 1. FACEIT mutual exclusion
        let st1 = mgr
            .apply_game_fix("faceit_eu_bypass".to_string(), true, true)
            .await
            .expect("enable faceit_eu_bypass");
        assert!(st1
            .game_settings
            .enabled_fixes
            .contains(&"faceit_eu_bypass".to_string()));
        assert!(!st1
            .game_settings
            .enabled_fixes
            .contains(&"faceit_steam_exclude".to_string()));
        assert_eq!(st1.game_settings.ipset_mode, "any");

        let st2 = mgr
            .apply_game_fix("faceit_steam_exclude".to_string(), true, true)
            .await
            .expect("enable faceit_steam_exclude");
        assert!(st2
            .game_settings
            .enabled_fixes
            .contains(&"faceit_steam_exclude".to_string()));
        assert!(!st2
            .game_settings
            .enabled_fixes
            .contains(&"faceit_eu_bypass".to_string()));
        assert_eq!(st2.game_settings.ipset_mode, "none");

        // 2. Custom game IPs: adding bypass IP while ipset_mode == "none" switches to "loaded"
        let st3 = mgr
            .add_custom_game_ip(
                "connect 51.38.1.2:27015; password abc".to_string(),
                "bypass".to_string(),
            )
            .await
            .expect("add bypass IP");
        assert_eq!(st3.game_settings.ipset_mode, "loaded");
        assert_eq!(
            st3.game_settings.custom_game_ips,
            vec!["51.38.1.2/32".to_string()]
        );
        let ipset_all = std::fs::read_to_string(paths.lists_dir.join("ipset-all.txt")).unwrap();
        assert!(ipset_all.contains("51.38.1.2/32"));

        let st4 = mgr
            .add_custom_game_ip("192.0.2.55".to_string(), "exclude".to_string())
            .await
            .expect("add exclude IP");
        assert_eq!(
            st4.game_settings.custom_game_exclude_ips,
            vec!["192.0.2.55/32".to_string()]
        );
        let ipset_excl =
            std::fs::read_to_string(paths.lists_dir.join("ipset-exclude-user.txt")).unwrap();
        assert_eq!(ipset_excl.trim(), "192.0.2.55/32");

        let st5 = mgr
            .remove_custom_game_ip("51.38.1.2/32".to_string(), "bypass".to_string())
            .await
            .expect("remove bypass IP");
        assert!(st5.game_settings.custom_game_ips.is_empty());

        let st6 = mgr
            .remove_custom_game_ip("192.0.2.55/32".to_string(), "exclude".to_string())
            .await
            .expect("remove exclude IP");
        assert!(st6.game_settings.custom_game_exclude_ips.is_empty());
        let ipset_excl_after =
            std::fs::read_to_string(paths.lists_dir.join("ipset-exclude-user.txt")).unwrap();
        assert_eq!(ipset_excl_after.trim(), "203.0.113.113/32");

        // 3. All 4 scenarios
        assert!(mgr
            .apply_game_scenario("invalid_scenario".to_string())
            .await
            .is_err());

        let s_faceit = mgr
            .apply_game_scenario("faceit_eu".to_string())
            .await
            .expect("faceit_eu scenario");
        assert_eq!(s_faceit.game_settings.game_filter_mode, "udp");
        assert_eq!(
            s_faceit.game_settings.game_filter_udp_ports,
            "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535"
        );
        assert_eq!(s_faceit.game_settings.ipset_mode, "any");
        assert_eq!(
            s_faceit.game_settings.active_game_udp_fake,
            "quic_initial_4pda_to.bin"
        );
        assert!(s_faceit
            .game_settings
            .enabled_fixes
            .contains(&"faceit_eu_bypass".to_string()));
        assert!(!s_faceit
            .game_settings
            .enabled_fixes
            .contains(&"faceit_steam_exclude".to_string()));

        let s_games = mgr
            .apply_game_scenario("games_bypass".to_string())
            .await
            .expect("games_bypass scenario");
        assert_eq!(s_games.game_settings.game_filter_mode, "all");
        assert_eq!(s_games.game_settings.game_filter_tcp_ports, "1024-65535");
        assert_eq!(s_games.game_settings.game_filter_udp_ports, "1024-65535");
        assert_eq!(s_games.game_settings.ipset_mode, "loaded");
        for req_fix in [
            "cloudflare_aws_games",
            "league_riot_fix",
            "roblox_bypass",
            "discord_voice_fix",
            "warframe_dbd_ubisoft",
        ] {
            assert!(
                s_games
                    .game_settings
                    .enabled_fixes
                    .contains(&req_fix.to_string()),
                "missing {req_fix} in games_bypass scenario"
            );
        }

        let s_low = mgr
            .apply_game_scenario("low_ping".to_string())
            .await
            .expect("low_ping scenario");
        assert_eq!(s_low.game_settings.game_filter_mode, "disabled");
        assert_eq!(s_low.game_settings.ipset_mode, "none");
        assert_eq!(
            s_low.game_settings.enabled_fixes,
            vec![
                "faceit_steam_exclude".to_string(),
                "valorant_lowping".to_string()
            ]
        );

        let s_all = mgr
            .apply_game_scenario("all_games".to_string())
            .await
            .expect("all_games scenario");
        assert_eq!(s_all.game_settings.game_filter_mode, "all");
        assert_eq!(s_all.game_settings.game_filter_tcp_ports, "1024-65535");
        assert_eq!(
            s_all.game_settings.game_filter_udp_ports,
            "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535"
        );
        assert_eq!(s_all.game_settings.ipset_mode, "loaded");
        assert_eq!(
            s_all.game_settings.active_game_udp_fake,
            "quic_initial_4pda_to.bin"
        );
        assert_eq!(s_all.game_settings.active_discord_udp_fake, "stun.bin");
        assert!(!s_all
            .game_settings
            .enabled_fixes
            .contains(&"faceit_steam_exclude".to_string()));
        assert!(!s_all
            .game_settings
            .enabled_fixes
            .contains(&"valorant_lowping".to_string()));
        for req_fix in [
            "faceit_eu_bypass",
            "cloudflare_aws_games",
            "league_riot_fix",
            "roblox_bypass",
            "discord_voice_fix",
            "warframe_dbd_ubisoft",
        ] {
            assert!(
                s_all
                    .game_settings
                    .enabled_fixes
                    .contains(&req_fix.to_string()),
                "missing {req_fix} in all_games scenario"
            );
        }

        let s_norm = mgr
            .apply_game_scenario("normal".to_string())
            .await
            .expect("normal scenario");
        assert_eq!(s_norm.game_settings.game_filter_mode, "disabled");
        assert_eq!(s_norm.game_settings.ipset_mode, "none");
        assert!(s_norm.game_settings.enabled_fixes.is_empty());
        assert_eq!(
            s_norm.game_settings.active_game_udp_fake,
            "ACTIVE_GAME_UDP.bin"
        );
        let restored = std::fs::read(paths.fake_dir.join("ACTIVE_GAME_UDP.bin")).unwrap();
        let embedded = crate::catalog::read_fake_bin("ACTIVE_GAME_UDP.bin").unwrap();
        assert_eq!(restored.as_slice(), embedded);
    }

    #[tokio::test]
    async fn apply_game_fix_never_downgrades_bypass_or_breaks_active_bypass_on_exclude() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = AppManager::new(test_paths(dir.path()));

        // Start with roblox_bypass (game_filter_mode = "all", ipset_mode = "loaded")
        let s1 = mgr
            .apply_game_fix("roblox_bypass".to_string(), true, true)
            .await
            .unwrap();
        assert_eq!(s1.game_settings.game_filter_mode, "all");
        assert_eq!(s1.game_settings.ipset_mode, "loaded");

        // Adding faceit_eu_bypass (recommends udp + any) must KEEP "all" and UPGRADE ipset to "any"
        let s2 = mgr
            .apply_game_fix("faceit_eu_bypass".to_string(), true, true)
            .await
            .unwrap();
        assert_eq!(s2.game_settings.game_filter_mode, "all");
        assert_eq!(s2.game_settings.ipset_mode, "any");

        // Adding league_riot_fix (recommends tcp + loaded) must NEVER downgrade "all" or "any"
        let s3 = mgr
            .apply_game_fix("league_riot_fix".to_string(), true, true)
            .await
            .unwrap();
        assert_eq!(s3.game_settings.game_filter_mode, "all");
        assert_eq!(s3.game_settings.ipset_mode, "any");

        // Adding valorant_lowping (exclude) while bypass fixes remain enabled must NOT disable game_filter
        let s4 = mgr
            .apply_game_fix("valorant_lowping".to_string(), true, true)
            .await
            .unwrap();
        assert_eq!(s4.game_settings.game_filter_mode, "all");
        assert_eq!(s4.game_settings.ipset_mode, "any");
    }

    #[tokio::test]
    async fn tg_proxy_manager_lifecycle_secret_regen_and_persistence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let initial = mgr.get_state();
        assert!(!initial.tg_proxy.running);
        assert_eq!(initial.tg_proxy.secret.len(), 32);
        assert!(initial.tg_proxy.tg_link.starts_with("tg://proxy?server=127.0.0.1&port=1443&secret=dd"));

        // Pick a free ephemeral port for isolated testing
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);

        let updated = mgr
            .update_tg_proxy_settings(TgProxySettingsPatch {
                port: Some(port),
                enabled: Some(true),
                ..Default::default()
            })
            .await
            .expect("start tg proxy via update_tg_proxy_settings");
        assert!(updated.tg_proxy.running);
        assert_eq!(updated.tg_proxy.port, port);

        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_port = occupied.local_addr().unwrap().port();
        assert!(mgr.update_tg_proxy_settings(TgProxySettingsPatch {
            host: Some("127.0.0.1".into()), port: Some(bad_port), ..Default::default()
        }).await.is_err());
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok());
        assert_eq!(mgr.get_state().tg_proxy.port, port);

        let old_secret = updated.tg_proxy.secret.clone();
        let regen = mgr
            .regenerate_tg_proxy_secret()
            .await
            .expect("regenerate secret");
        assert!(regen.tg_proxy.running);
        assert_ne!(regen.tg_proxy.secret, old_secret);
        assert_eq!(regen.tg_proxy.secret.len(), 32);

        let stopped = mgr.toggle_tg_proxy(false).await.expect("stop tg proxy");
        assert!(!stopped.tg_proxy.running);
        assert!(!stopped.tg_proxy.settings.enabled);

        // Reload persists port & new secret
        let reloaded = AppManager::new(paths);
        let rs = reloaded.get_state();
        assert_eq!(rs.tg_proxy.port, port);
        assert_eq!(rs.tg_proxy.secret, regen.tg_proxy.secret);
        assert!(!rs.tg_proxy.running);
    }

    fn test_awg_native_profile(id: &str) -> VpnProfileSecret {
        let private = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let public = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        serde_json::from_value(serde_json::json!({
            "id":id, "name":"Native fixture", "kind":"amneziawg",
            "awg_config": format!("# fixture-new-native\n[Interface]\nPrivateKey = {private}\nAddress = 192.0.2.3/32\n[Peer]\nPublicKey = {public}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 192.0.2.0/24\n")
        })).unwrap()
    }

    #[test]
    fn native_profile_summary_marks_managed_compatibility_without_exposing_config() {
        let baseline = test_awg_native_profile("managed-summary-fixture");
        let text = baseline.awg_config.as_ref().unwrap();
        assert_eq!(baseline.to_summary(None).native_only, Some(false));
        let mut native = test_awg_native_profile("imported-summary-fixture");
        native.name = "WARP imported".into();
        native.awg_config = Some(text.replace("[Peer]", "ListenPort = 51820\n[Peer]"));
        let public = native.to_summary(None);
        assert_eq!(public.native_only, Some(true));
        let serialized = serde_json::to_string(&public).unwrap();
        assert!(!serialized.contains("ListenPort"));
        assert!(!serialized.contains("PrivateKey"));
        assert!(!serialized.contains("awg_config"));
        // Test the generated profile's public type only, not a live tunnel.
        let fixture_key = base64::engine::general_purpose::STANDARD.encode([1u8;32]);
        let fixture_peer = base64::engine::general_purpose::STANDARD.encode([2u8;32]);
        let generated = crate::warp::build_warp_amneziawg_singbox_profile(
            fixture_key.clone(), fixture_peer.clone(),
            vec!["192.0.2.3/32".into()], None, "192.0.2.1:4123",
        );
        assert_eq!(generated.to_summary(None).kind,"wireguard");
        assert_eq!(generated.to_summary(None).native_only,None);
        let explicit_native = crate::warp::build_warp_amneziawg_profile(
            fixture_key, fixture_peer,
            vec!["192.0.2.3/32".into()], "192.0.2.1:4123",
        );
        assert_eq!(explicit_native.to_summary(None).kind,"amneziawg");
        assert_eq!(explicit_native.to_summary(None).native_only,Some(false));
    }

    fn test_manager_without_singbox_for_native_awg(paths: AppPaths) -> Arc<AppManager> {
        let mut manager = AppManager::new(paths);
        Arc::get_mut(&mut manager).expect("isolated test manager").test_singbox_for_native_awg = false;
        manager
    }

    #[tokio::test]
    async fn conflict_check_rejects_transition_instead_of_guessing_ownership() {
        let home = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(home.path()));
        let _op = mgr.op_lock.lock().await;
        assert!(matches!(mgr.check_network_conflicts(), Err(ZhubError::Busy(_))));
        assert!(matches!(mgr.stop_conflict_target(Some(4480), None), Err(ZhubError::Busy(_))));
    }

    #[tokio::test]
    async fn imported_native_only_options_survive_vpn_and_cannot_start_a_lossy_combined_session() {
        let home = tempfile::tempdir().unwrap();
        let paths = test_paths(home.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let mut p = test_awg_native_profile("native-only-fixture");
        let text = p.awg_config.as_ref().unwrap().replace("[Peer]", "ListenPort = 51820\n[Peer]");
        p.awg_config = Some(text.clone());
        write_secrets_file(&paths, &[p]).unwrap();
        let mgr = AppManager::new(paths);
        assert!(mgr.test_singbox_for_native_awg); // Simulate both available backends.
        mgr.mutate_and_persist(|s| {
            s.ui_prefs.language = "en".into();
            s.combined_default_route = "vpn".into();
            s.domain_rules.clear();
            s.combined_rules.clear();
        }).unwrap();
        let start = mgr.prepare_vpn(Some("native-only-fixture"),"vpn").await.expect("compatible native VPN-only preparation");
        assert_eq!(start.kind,"amneziawg");
        assert_eq!(start.bytes.as_slice(),text.as_bytes());
        assert_eq!(start.path.file_name().unwrap(),"zhub-awg.conf");
        assert!(!start.path.exists()); // Preparation must not start any process or change routes.
        let before=mgr.get_state();
        match mgr.prepare_vpn(Some("native-only-fixture"),"combined").await {
            Err(ZhubError::Config(msg))=>assert!(msg.contains("combined mode") && msg.contains("VPN-only")),
            _=>panic!("cannot silently select a backend that drops native options"),
        }
        let after=mgr.get_state();
        assert_eq!(before.mode,after.mode);
        assert_eq!(before.revision,after.revision);
        assert_eq!(before.combined_default_route,after.combined_default_route);
        assert_eq!(before.combined_rules,after.combined_rules);
        assert_eq!(before.domain_rules,after.domain_rules);
    }

    #[tokio::test]
    async fn native_vpn_only_accepts_redundant_effective_domain_rules_only_for_full_tunnel() {
        let home = tempfile::tempdir().unwrap();
        let paths = test_paths(home.path());
        let mut full = test_awg_native_profile("full-route-fixture");
        let text = full.awg_config.as_ref().unwrap()
            .replace("Address = 192.0.2.3/32", "Address = 192.0.2.3/32, 2001:db8::3/128")
            .replace("AllowedIPs = 192.0.2.0/24", "AllowedIPs = 0.0.0.0/0, ::/0");
        full.awg_config = Some(text.clone());
        let partial = test_awg_native_profile("partial-route-fixture");
        write_secrets_file(&paths, &[full, partial]).unwrap();
        let mgr = test_manager_without_singbox_for_native_awg(paths.clone());
        let rule = |domain: &str, route: &str| DomainRouteRule {
            domain_suffix: domain.into(), route: route.into(), source: "manual".into()
        };
        mgr.mutate_and_persist(|s| {
            s.ui_prefs.language = "en".into();
            s.combined_default_route = "vpn".into();
            s.combined_rules = vec![AppRouteRule { process: "fixture.exe".into(), route: "vpn".into() }];
            s.domain_rules = vec![rule("example.test", "vpn"), rule("other.test", "zapret")];
        }).unwrap();
        let before = mgr.get_state();
        let start = mgr.prepare_vpn(Some("full-route-fixture"),"vpn").await
            .expect("all effective routes already use a full native tunnel");
        assert_eq!(start.bytes.as_slice(), text.as_bytes());
        assert!(!paths.config_dir.join("zhub-awg.conf").exists());
        assert_eq!(mgr.get_state().domain_rules, before.domain_rules);
        assert!(mgr.prepare_vpn(Some("partial-route-fixture"),"vpn").await.is_err());
        assert!(mgr.prepare_vpn(Some("full-route-fixture"),"combined").await.is_err());
        mgr.mutate_and_persist(|s| {
            s.combined_rules = vec![AppRouteRule {process:"fixture.exe".into(), route:"direct".into()}];
        }).unwrap();
        assert!(mgr.prepare_vpn(Some("full-route-fixture"),"vpn").await.is_err());
        mgr.mutate_and_persist(|s| {s.combined_rules.clear();}).unwrap();
        // Simulate an existing native runtime without creating any child or network device.
        *mgr.running_vpn.write().unwrap() = Some(Arc::new(start));
        mgr.emit_ephemeral(|s| {s.mode="vpn".into();s.active_profile=Some("full-route-fixture".into());});
        let saved = mgr.save_domain_rules(vec![rule("new.test","vpn")]).await.unwrap();
        assert!(!saved.combined_pending);
        assert_eq!(saved.domain_rules, vec![rule("new.test","vpn")]);
        assert!(mgr.save_domain_rules(vec![rule("new.test","direct")]).await.is_err());
        assert_eq!(mgr.get_state().domain_rules, saved.domain_rules);
    }


    #[tokio::test]
    async fn ordinary_native_preflight_policy_matrix_preserves_existing_session_and_store() {
        let home = tempfile::tempdir().unwrap();
        let paths = test_paths(home.path());
        let mut full = test_awg_native_profile("full-matrix-fixture");
        let text = full.awg_config.as_ref().unwrap()
            .replace("Address = 192.0.2.3/32", "Address = 192.0.2.3/32, 2001:db8::3/128")
            .replace("AllowedIPs = 192.0.2.0/24", "AllowedIPs = 0.0.0.0/0, ::/0");
        full.awg_config = Some(text);
        let partial = test_awg_native_profile("partial-matrix-fixture");
        let fixtures = [full, partial];
        write_secrets_file(&paths, &fixtures).unwrap();
        let mgr = test_manager_without_singbox_for_native_awg(paths.clone());

        mgr.mutate_and_persist(|s| {
            s.combined_default_route = "vpn".into();
            s.domain_rules.clear();
            s.combined_rules.clear();
        }).unwrap();
        // Harmless in-memory ownership fixture only, absolutely no child process.
        let previous = Arc::new(mgr.prepare_vpn(Some("full-matrix-fixture"),"vpn").await.unwrap());
        *mgr.running_vpn.write().unwrap() = Some(previous.clone());
        mgr.emit_ephemeral(|s| {
            s.mode = "vpn".into();
            s.active_profile = Some("full-matrix-fixture".into());
        });
        let original_secret_bytes = std::fs::read(&paths.secrets_file).unwrap();
        let mut attempts=0;
        let mut allowed=0;
        let mut refused=0;
        for default in ["vpn","zapret","direct"] {
            for app in [None,Some("vpn"),Some("zapret"),Some("direct")] {
                for domain in [None,Some("vpn"),Some("zapret"),Some("direct")] {
                    mgr.mutate_and_persist(|s| {
                        s.combined_default_route = default.into();
                        s.combined_rules = app.into_iter().map(|r|AppRouteRule {
                            process:"matrix-fixture.exe".into(), route:r.into()
                        }).collect();
                        s.domain_rules = domain.into_iter().map(|r|DomainRouteRule {
                            domain_suffix:"matrix.invalid".into(), route:r.into(), source:"manual".into()
                        }).collect();
                    }).unwrap();
                    let before=mgr.get_state();
                    let raw_state=std::fs::read(&paths.state_file).unwrap();
                    for (n,profile) in fixtures.iter().enumerate() {
                        for mode in ["vpn","combined"] {
                            attempts+=1;
                            let expected = mode=="vpn" && default!="direct" && app!=Some("direct")
                                && (domain.is_none() || (n==0 && domain!=Some("direct")));
                            let result=mgr.prepare_vpn(Some(&profile.id),mode).await;
                            assert_eq!(result.is_ok(),expected,"case {attempts}: policy preflight");
                            if let Ok(start)=result {
                                allowed+=1;
                                assert_eq!(start.kind,"amneziawg");
                                assert!(start.bytes.as_slice()==profile.awg_config.as_deref().unwrap().as_bytes(),
                                    "case {attempts}: native bytes changed");
                                assert!(start.scope.is_none() && start.live_routes.is_none());
                            } else {
                                refused+=1;
                                // Exercise the real public transition only after the pure
                                // preflight rejects. In the Rust unit harness native startup
                                // is mocked, and no real network/process API is invoked.
                                let attempted = if mode=="combined" {
                                    mgr.connect_combined(profile.id.clone()).await
                                } else {
                                    mgr.connect_vpn(profile.id.clone()).await
                                };
                                assert!(attempted.is_err(),"case {attempts}: failed policy reached activation");
                            }
                            let after=mgr.get_state();
                            assert_eq!(after.revision,before.revision,"case {attempts}: revision changed");
                            assert_eq!(after.mode,before.mode,"case {attempts}: existing state changed");
                            assert_eq!(after.active_profile,before.active_profile);
                            assert_eq!(after.combined_default_route,before.combined_default_route);
                            assert_eq!(after.combined_rules,before.combined_rules);
                            assert_eq!(after.domain_rules,before.domain_rules);
                            assert!(mgr.running_vpn.read().unwrap().as_ref().is_some_and(|p| Arc::ptr_eq(p,&previous)),
                                "case {attempts}: existing runtime displaced");
                            assert!(std::fs::read(&paths.state_file).unwrap()==raw_state,"case {attempts}: state overwritten");
                            assert!(std::fs::read(&paths.secrets_file).unwrap()==original_secret_bytes,"case {attempts}: stored profile overwritten");
                            assert!(!paths.config_dir.join("zhub-awg.conf").exists(),"case {attempts}: config staged before authorization");
                        }
                    }
                }
            }
        }
        assert_eq!((attempts,allowed,refused),(192,24,168));
    }

    #[tokio::test]
    async fn native_awg_reports_the_actual_route_conflict_and_keeps_rules() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let id = "native-route-fixture".to_owned();
        write_secrets_file(&paths, &[test_awg_native_profile(&id)]).unwrap();
        let mgr = test_manager_without_singbox_for_native_awg(paths);
        for (case, expected) in [(0, "combined mode"), (1, "domain rules: 1"), (2, "default route: Direct"), (3, "Direct app rules: 1")] {
            mgr.mutate_and_persist(|s| {
                s.ui_prefs.language = "en".into();
                s.combined_default_route = if case == 2 { "direct" } else { "vpn" }.into();
                s.domain_rules = if case == 1 { vec![DomainRouteRule {
                    domain_suffix: "example.test".into(), route: "direct".into(), source: "manual".into()
                }] } else { vec![] };
                s.combined_rules = if case == 3 { vec![AppRouteRule {
                    process: "example.exe".into(), route: "direct".into(),
                }] } else { vec![] };
            }).unwrap();
            let before=mgr.get_state();
            let mode=if case == 0 { "combined" } else { "vpn" };
            match mgr.prepare_vpn(Some(&id),mode).await {
                Err(ZhubError::Config(msg)) => assert!(msg.contains(expected), "{msg}"),
                _ => panic!("expected a route conflict before startup"),
            }
            let after=mgr.get_state();
            assert_eq!(before.combined_default_route,after.combined_default_route);
            assert_eq!(before.domain_rules,after.domain_rules);
            assert_eq!(before.combined_rules,after.combined_rules);
        }
    }

    #[tokio::test]
    async fn combined_external_routes_and_failed_secret_writes_are_safe() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = test_manager_without_singbox_for_native_awg(paths.clone());
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        let id = res.state.profiles[0].id.clone();
        let old = mgr.get_state();
        mgr.save_combined_rules(vec![], "direct".into()).await.unwrap();
        mgr.persist_state(&old).unwrap();
        assert_eq!(AppManager::new(paths.clone()).get_state().combined_default_route, "direct");
        for kind in ["amneziawg", "openvpn"] {
            let profile = if kind == "amneziawg" {
                test_awg_native_profile(&id)
            } else {
                serde_json::from_value(serde_json::json!({
                    "id": id, "name":"OpenVPN fixture", "kind":"openvpn",
                    "ovpn_config":"client\ndev tun\nproto udp\nremote 192.0.2.1 1194\n"
                })).unwrap()
            };
            mgr.secrets.write().unwrap()[0] = profile;
            assert!(matches!(mgr.prepare_vpn(Some(&id), "vpn").await,
                Err(ZhubError::Config(msg)) if msg.contains("нативный профиль") || msg.contains("native profile")));
        }
        std::fs::remove_file(&paths.secrets_file).unwrap();
        std::fs::create_dir(&paths.secrets_file).unwrap();
        assert!(mgr.delete_vpn(id.clone()).await.is_err());
        assert_eq!(mgr.secrets.read().unwrap()[0].id, id);
        assert!(mgr.delete_vpn_group("manual".into()).await.is_err());
        assert_eq!(mgr.secrets.read().unwrap()[0].id, id);
    }

    #[tokio::test]
    async fn combined_exit_reconciles_missing_children_and_protects_active_config() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.mutate_and_persist(|s| {
            s.mode = "combined".into();
            s.active_profile = Some("lab".into());
            s.zapret_active = true;
        }).unwrap();
        assert!(mgr.update_settings(SettingsPatch { zapret_engine: Some("zapret1".into()), ..Default::default() }).is_err());
        mgr.reconcile_combined_session().await.unwrap();
        let st = mgr.get_state();
        assert_eq!(st.mode, "off");
        assert!(!st.zapret_active);
        assert!(st.active_profile.is_none());
        assert!(!st.history[0].ok);
    }

    #[tokio::test]
    async fn vpn_route_edit_keeps_session_and_restores_rules_on_save_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        mgr.connect_vpn(res.state.profiles[0].id.clone()).await.unwrap();
        let session = || mgr.running_vpn.read().unwrap().clone().unwrap();
        let before = session();
        let rule = AppRouteRule { process: "browser.exe".into(), route: "vpn".into() };
        let saved = mgr.save_combined_rules(vec![rule], "direct".into()).await.unwrap();
        assert!(!saved.combined_pending);
        assert!(Arc::ptr_eq(&before, &session()));
        let cfg: serde_json::Value = serde_json::from_slice(&before.bytes).unwrap();
        let vpn = cfg["route"]["rule_set"].as_array().unwrap().iter()
            .find(|entry| entry["tag"] == "apps-name-vpn").unwrap()["path"].as_str().unwrap();
        let previous = std::fs::read(vpn).unwrap();
        std::fs::remove_file(&paths.state_file).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        assert!(mgr.save_combined_rules(vec![], "vpn".into()).await.is_err());
        assert_eq!(std::fs::read(vpn).unwrap(), previous);
        assert_eq!(mgr.get_state().combined_rules, saved.combined_rules);
        assert_eq!(mgr.get_state().combined_default_route, "direct");
        assert!(Arc::ptr_eq(&before, &session()));
    }

    #[tokio::test]
    async fn game_scenarios_rules_and_ip_changes_persist() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        assert!(mgr.apply_game_scenario("other".into()).await.is_err());
        for scenario in ["all_games", "faceit_eu", "low_ping", "games_bypass", "normal"] {
            let state = mgr.apply_game_scenario(scenario.into()).await.unwrap();
            assert_eq!(state.game_settings.enabled_fixes.is_empty(), scenario == "normal");
        }
        let cidr = "198.51.100.0/24";
        for mode in ["bypass", "exclude"] {
            let added = mgr.add_custom_game_ip(cidr.into(), mode.into()).await.unwrap().game_settings;
            let contains = |s: &GameSettings| s.custom_game_ips.iter()
                .chain(&s.custom_game_exclude_ips).any(|x| x == cidr);
            assert!(contains(&added));
            let removed = mgr.remove_custom_game_ip(cidr.into(), mode.into()).await.unwrap().game_settings;
            assert!(!contains(&removed));
        }
        assert!(mgr.add_custom_game_ip(cidr.into(), "other".into()).await.is_err());
        assert!(mgr.probe_custom_endpoint("".into(), None).await.is_err());
        let rule = |name: &str| AppRouteRule { process: name.into(), route: "direct".into() };
        assert!(mgr.save_app_rules(vec![rule("")], "vpn".into()).is_err());
        let st = mgr.save_app_rules(vec![rule("Lab.exe"), rule("lab.EXE")], "vpn".into()).unwrap();
        assert_eq!(st.rules.len(), 1);
        assert!(mgr.save_app_rules(vec![], "other".into()).is_err());
        drop(mgr);
        let reopened = AppManager::new(paths).get_state();
        assert_eq!(reopened.rules, st.rules);
        assert_eq!(reopened.default_route, "vpn");
    }

    #[tokio::test]
    async fn manager_import_rules_games_and_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let report = mgr.diagnose_installation().await.unwrap();
        assert!(!report.items.is_empty());
        assert!(mgr.connect_vpn("missing".into()).await.is_err());
        assert!(mgr.ping_vpn("missing".into()).await.is_err());
        assert!(mgr.ping_vpn_batch(vec![]).await.is_err());
        assert!(mgr.ping_vpn_batch(vec!["missing".into(); 33]).await.is_err());
        assert!(mgr.delete_vpn_group("".into()).await.is_err());
        let res = mgr.import_vpn_smart(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(),
            None,
        ).await.unwrap();
        assert_eq!(res.added, 1);
        assert!(mgr.probe_custom_game_server("".into()).await.is_err());
        let before = mgr.get_state().game_settings.custom_game_ips;
        assert!(mgr.update_game_settings(GameSettingsPatch {
            custom_game_ips: Some(vec!["invalid".into()]), ..Default::default()
        }).await.is_err());
        assert_eq!(mgr.get_state().game_settings.custom_game_ips, before);
        let patched = mgr.update_game_settings(GameSettingsPatch {
            custom_game_ips: Some(vec!["192.0.2.7".into(); 2]),
            custom_game_exclude_ips: Some(vec!["198.51.100.0/24".into()]),
            ..Default::default()
        }).await.unwrap();
        assert_eq!(patched.game_settings.custom_game_ips.len(), 1);
        assert!(mgr.apply_game_fix("unknown".into(), true, false).await.is_err());
        for enabled in [true, false] {
            let state = mgr.apply_game_fix("faceit_eu_bypass".into(), enabled, false).await.unwrap();
            assert_eq!(state.game_settings.enabled_fixes.iter().any(|id| id == "faceit_eu_bypass"), enabled);
        }
        assert!(!mgr.cancel_scan().await.unwrap().scan.running);
        let cleared = mgr.clear_history().unwrap();
        assert!(cleared.history.is_empty());
        assert_eq!(cleared.profiles.len(), 1);
        assert!(mgr.delete_vpn_group("manual".into()).await.unwrap().profiles.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "downloads official Zapret packages to temporary storage without loading drivers"]
    async fn live_zapret_packages_and_updates() {
        crate::init_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        for engine in ["zapret2", "zapret1"] {
            mgr.update_settings(SettingsPatch { zapret_engine: Some(engine.into()), ..Default::default() }).unwrap();
            let st = mgr.install_official_zapret().await.unwrap();
            assert!(st.zapret_install.installed && st.busy.is_empty());
            assert!(!st.zapret_active);
        }
        let status = mgr.check_updates().await.unwrap().updates;
        assert!(status.zapret_installed.is_some() && status.zapret2_installed.is_some());
        assert!(status.zapret_latest.is_some() && status.zapret2_latest.is_some(), "{}", status.error);
    }

    #[tokio::test]
    #[ignore = "requires online network diagnostics"]
    async fn live_diagnostics_and_ipset() {
        crate::init_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let network = mgr.diagnose_network().await.unwrap();
        assert!(!network.items.is_empty());
        let ips = mgr.update_flowseal_ipset().await.unwrap();
        assert!(ips.busy.is_empty());
        let games = mgr.test_game_fixes().await.unwrap();
        assert!(games.total_count > 0 && games.ok_count <= games.total_count);
        eprintln!("Game diagnostics {}/{} reachable", games.ok_count, games.total_count);
        let telegram = mgr.test_tg_proxy().await.unwrap();
        assert!(telegram.dc2_ws_ok || telegram.dc4_ws_ok);
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "downloads official sing-box into a temporary directory"]
    async fn live_singbox_install_and_detect() {
        crate::init_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let state = mgr.install_singbox().await.unwrap();
        assert!(state.capabilities.singbox_found);
        assert!(state.busy.is_empty() && state.tunnel_started_at.is_none());
        assert_eq!(platform::find_singbox(&paths).unwrap(), paths.data_dir.join("bin/sing-box.exe"));
        let v = crate::components::versions(&paths, false).await.unwrap();
        assert!(v["singbox"]["current"].is_string(), "{v}");
    }

    #[tokio::test]
    async fn late_vpn_exit_preserves_zapret_without_leaving_stale_session() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.mode = "combined".into();
            st.zapret_active = true;
            st.active_profile = Some("failed".into());
            st.tunnel_started_at = Some(42);
        });
        let paths = mgr.paths();
        #[cfg(windows)]
        for file in ["winws2.exe","WinDivert.dll","WinDivert64.sys","cygwin1.dll"] {
            std::fs::write(paths.zapret2_dir.join(file), "stub").unwrap();
        }
        #[cfg(not(windows))]
        platform::atomic_write_executable_bytes(&paths.zapret2_dir.join("nfqws2"), b"stub").unwrap();
        // The official Zapret 2 release supplies these two scripts in addition to the bundled assets.
        for file in ["zapret-lib.lua", "zapret-antidpi.lua"] {
            std::fs::write(paths.lua_dir.join(file), "-- stub").unwrap();
        }
        // The test platform simulates a dropped VPN guard. The manager must
        // re-prepare standalone Zapret from the bundled preset.
        mgr.reconcile_combined_session().await.unwrap();
        let st = mgr.get_state();
        assert_eq!(st.mode, "zapret");
        assert!(st.zapret_active);
        assert!(st.active_profile.is_none());
        assert!(st.tunnel_started_at.is_none());
        assert!(mgr.running_vpn.read().unwrap().is_none());
        let staged = mgr.save_combined_rules(vec![], "direct".into()).await.unwrap();
        assert!(staged.combined_pending);
        let active = mgr.set_mode("zapret".into()).await.unwrap();
        assert!(!active.combined_pending && active.tunnel_started_at.is_some());
    }

    #[tokio::test]
    async fn live_process_rules_surround_specific_domains_and_preserve_pending_edits() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let domain = |host: &str, route: &str| DomainRouteRule {
            domain_suffix: host.into(), route: route.into(), source: "manual".into(),
        };
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        let id = res.state.profiles[0].id.clone();
        let rules = vec![domain("example.org", "vpn"), domain("chat.example.org", "direct")];
        mgr.save_domain_rules(rules.clone()).await.unwrap();
        mgr.connect_vpn(id).await.unwrap();
        let cfg: serde_json::Value = serde_json::from_slice(
            &std::fs::read(paths.config_dir.join("sing-box.json")).unwrap()
        ).unwrap();
        let routes = cfg["route"]["rules"].as_array().unwrap();
        let process = routes.iter().position(|r| r["rule_set"][0] == "apps-name-vpn").unwrap();
        let sub = routes.iter().position(|r| r["domain_suffix"][0] == "chat.example.org").unwrap();
        let parent = routes.iter().position(|r| r["domain_suffix"][0] == "example.org").unwrap();
        let fallback = routes.iter().position(|r| r["rule_set"][0] == "apps-default-vpn").unwrap();
        assert!(process < sub && sub < parent && parent < fallback);
        assert!(cfg["dns"]["rules"].as_array().unwrap().iter().any(|r|
            r["domain_suffix"][0] == "chat.example.org" && r["server"] == "dns-direct"));
        assert!(mgr.save_domain_rules(vec![]).await.unwrap().combined_pending);
        assert!(mgr.save_combined_rules(vec![], "vpn".into()).await.unwrap().combined_pending);
        assert!(!mgr.save_domain_rules(rules).await.unwrap().combined_pending);
        mgr.set_mode("off".into()).await.unwrap();
    }

    #[tokio::test]
    async fn combined_mode_transitions_preserve_session_and_apply_live_rules() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let make = |name: &str, route: &str| AppRouteRule { process:name.into(), route:route.into() };
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        let id = res.state.profiles[0].id.clone();
        mgr.save_combined_rules(vec![make("chat", "vpn")], "zapret".into()).await.unwrap();
        mgr.connect_vpn(id.clone()).await.unwrap();
        assert!(matches!(mgr.run_failover(Some("missing_strategy".into()), true, false).await, Err(ZhubError::Busy(_))),
            "a strategy must not start an unscoped Zapret process while VPN-only mode is active");
        // Missing Zapret fails before any teardown.
        assert!(mgr.connect_combined(id.clone()).await.is_err());
        assert_eq!(mgr.get_state().mode, "vpn");
        assert_eq!(mgr.get_state().active_profile.as_ref(), Some(&id));
        #[cfg(windows)]
        for file in ["winws2.exe","WinDivert.dll","WinDivert64.sys","cygwin1.dll"] {
            std::fs::write(paths.zapret2_dir.join(file), "stub").unwrap();
        }
        #[cfg(not(windows))]
        platform::atomic_write_executable_bytes(&paths.zapret2_dir.join("nfqws2"), b"stub").unwrap();
        // The official Zapret 2 release supplies these two scripts in addition to the bundled assets.
        for file in ["zapret-lib.lua", "zapret-antidpi.lua"] {
            std::fs::write(paths.lua_dir.join(file), "-- stub").unwrap();
        }
        let active = mgr.connect_combined(id.clone()).await.unwrap();
        assert_eq!(active.mode, "combined");
        assert!(active.zapret_active && !active.combined_pending);
        assert!(active.tunnel_started_at.is_some());
        assert!(mgr.scan_proxy().is_some());
        assert_eq!(active.active_profile.as_ref(), Some(&id));
        assert_eq!(active.combined_profile.as_ref(), Some(&id));
        assert!(mgr.connect_combined("unknown".into()).await.is_err());
        assert_eq!(mgr.get_state().mode, "combined");
        let file = paths.config_dir.join("sing-box.json");
        let config = || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(config()["route"]["final"], "direct");
        let changed = mgr.save_combined_rules(vec![make("chat", "zapret")], "vpn".into()).await.unwrap();
        assert!(!changed.combined_pending);
        assert_eq!(changed.tunnel_started_at, active.tunnel_started_at);
        let source = |tag: &str| {
            let cfg = config();
            let entry = cfg["route"]["rule_set"].as_array().unwrap().iter()
                .find(|r| r["tag"] == tag).unwrap();
            let data = std::fs::read(entry["path"].as_str().unwrap()).unwrap();
            serde_json::from_slice::<serde_json::Value>(&data).unwrap()["rules"].clone()
        };
        assert_eq!(source("apps-name-zapret").as_array().unwrap().len(), 1);
        assert_eq!(source("apps-name-vpn"), serde_json::json!([]));
        assert_eq!(source("apps-default-vpn")[0]["network"], serde_json::json!(["tcp", "udp"]));
        let direct = mgr.save_combined_rules(vec![make("chat", "direct")], "vpn".into()).await.unwrap();
        assert!(!direct.combined_pending);
        assert_eq!(source("apps-name-direct").as_array().unwrap().len(), 1);
        assert_eq!(config()["route"]["final"], "direct");
        let reverted = mgr.save_combined_rules(vec![make("chat", "vpn")], "zapret".into()).await.unwrap();
        assert!(!reverted.combined_pending, "returning to the running rules requires no restart");
        mgr.save_combined_rules(vec![make("chat", "zapret")], "vpn".into()).await.unwrap();
        let reconnected = mgr.set_mode("combined".into()).await.unwrap();
        assert!(!reconnected.combined_pending);
        assert_eq!(config()["route"]["final"], "vpn");
        assert_eq!(mgr.set_mode("zapret".into()).await.unwrap().mode, "zapret");
        assert!(mgr.running_vpn.read().unwrap().is_none());
        // Force a write failure after Zapret starts, without touching any real processes.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(mgr.connect_combined(id.clone()).await.is_err());
        assert_eq!(mgr.get_state().mode, "zapret");
        assert!(mgr.get_state().active_profile.is_none());
        std::fs::remove_dir(&file).unwrap();
        mgr.connect_combined(id.clone()).await.unwrap();
        let off = mgr.set_mode("off".into()).await.unwrap();
        assert!(!off.zapret_active && off.active_profile.is_none());
        assert_eq!(off.combined_profile.as_ref(), Some(&id));
        mgr.connect_combined(id.clone()).await.unwrap();
        let deleted = mgr.delete_vpn(id).await.unwrap();
        assert!(deleted.active_profile.is_none() && deleted.combined_profile.is_none());
        assert_eq!(deleted.mode, "off");
        assert!(!deleted.zapret_active);
    }

    #[tokio::test]
    async fn runtime_snapshot_remains_authoritative_after_transient_state_write_failure() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let id = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .unwrap().state.profiles[0].id.clone();
        let state_backup = paths.config_dir.join("settings-before-fault.fixture");
        std::fs::rename(&paths.state_file, &state_backup).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        // This I/O fault appeared after healthy startup; callers must retain the
        // original save error, but re-read the actual runtime via get_state.
        assert!(manager.connect_vpn(id.clone()).await.is_err());
        let active = manager.get_state();
        assert_eq!(active.mode, "vpn");
        assert_eq!(active.active_profile.as_ref(), Some(&id));
        assert!(manager.running_vpn.read().unwrap().is_some());
        assert!(manager.set_mode("off".into()).await.is_err());
        let stopped = manager.get_state();
        assert_eq!(stopped.mode, "off");
        assert!(stopped.active_profile.is_none());
        assert!(stopped.revision > active.revision);
        assert!(manager.running_vpn.read().unwrap().is_none());
        assert!(paths.state_file.is_dir() && state_backup.is_file());
    }

    #[tokio::test]
    async fn known_invalid_storage_cannot_install_a_hidden_vpn_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let id = {
            let manager = AppManager::new(paths.clone());
            manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
                .unwrap().state.profiles[0].id.clone()
        };
        let invalid = b"{broken settings fixture";
        std::fs::write(&paths.state_file, invalid).unwrap();
        let manager = AppManager::new(paths.clone());
        assert!(manager.get_state().profiles.iter().any(|entry| entry.id == id));
        assert!(manager.require_profile_store_ready().is_err());
        let path = paths.config_dir.join("sing-box.json");
        assert!(!path.exists());
        let result = manager.connect_vpn(id).await;
        assert!(result.is_err());
        assert_eq!(manager.get_state().mode, "off");
        assert!(manager.running_vpn.read().unwrap().is_none(),
            "a rejected activation cannot retain an unreported runtime");
        assert!(!path.exists(), "a rejected activation must not stage a runtime config");
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), invalid);
    }

    #[tokio::test]
    async fn known_invalid_storage_still_allows_owned_runtime_teardown() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mut manager = AppManager::new(paths.clone());
        let id = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .unwrap().state.profiles[0].id.clone();
        manager.connect_vpn(id).await.unwrap();
        assert!(manager.running_vpn.read().unwrap().is_some());
        // Fault injection after a synthetic runtime is installed: persistence is
        // unavailable, but the explicit off path must still release ownership.
        Arc::get_mut(&mut manager).expect("only the fixture owns the manager").state_load_error = Some("read-only storage fixture");
        assert!(manager.set_mode("off".into()).await.is_err());
        assert!(manager.running_vpn.read().unwrap().is_none());
    }

    async fn check_vpn_switch_after_launch_failure(block_rollback: bool) {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let previous = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .unwrap().state.profiles[0].id.clone();
        let candidate = manager.import_vpn_profiles(
            "client\nremote 192.0.2.1 1194\n".into(), Some("Local OpenVPN fixture".into()),
        ).unwrap().state.profiles.into_iter().find(|p| p.kind == "openvpn").unwrap().id;
        manager.connect_vpn(previous.clone()).await.unwrap();
        let old_runtime = manager.running_vpn.read().unwrap().clone().unwrap();
        let old_bytes = std::fs::read(&old_runtime.path).unwrap();
        let candidate_path = paths.config_dir.join("openvpn.ovpn");
        // Both profiles prepare normally; only the launch-time atomic writes fail.
        let plan = manager.prepare_vpn(Some(&candidate), "vpn").await.unwrap();
        assert_eq!(plan.path, candidate_path);
        drop(plan);
        std::fs::create_dir(&candidate_path).unwrap();
        if block_rollback {
            std::fs::rename(&old_runtime.path, paths.config_dir.join("original.fixture")).unwrap();
            std::fs::create_dir(&old_runtime.path).unwrap();
        }
        assert!(manager.connect_vpn(candidate).await.is_err());
        let state = manager.get_state();
        let event = &state.history[0];
        assert!(!event.ok);
        assert!(candidate_path.is_dir());
        if block_rollback {
            assert_eq!(event.detail, "Start failed, protection off");
            assert_eq!(state.mode, "off");
            assert!(state.active_profile.is_none() && state.tunnel_started_at.is_none());
            assert!(!state.zapret_active && !state.combined_pending && state.masque_status.is_none());
            assert!(manager.running_vpn.read().unwrap().is_none());
        } else {
            assert_eq!(event.detail, "Start failed, previous mode restored");
            assert_eq!(state.mode, "vpn");
            assert_eq!(state.active_profile.as_ref(), Some(&previous));
            assert!(state.tunnel_started_at.is_some());
            let runtime = manager.running_vpn.read().unwrap();
            assert!(Arc::ptr_eq(runtime.as_ref().unwrap(), &old_runtime));
            assert!(std::fs::read(&old_runtime.path).unwrap() == old_bytes);
        }
    }

    #[tokio::test]
    async fn launch_failure_rolls_back_exact_previous_runtime() {
        check_vpn_switch_after_launch_failure(false).await;
    }

    #[tokio::test]
    async fn launch_failure_with_failed_rollback_clears_session() {
        check_vpn_switch_after_launch_failure(true).await;
    }

    #[tokio::test]
    async fn mode_switching_is_mutually_exclusive_and_preserves_state_on_preflight_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths);

        // Simulate active Zapret mode
        mgr.mutate_and_persist(|st| {
            st.mode = "zapret".to_string();
            st.zapret_active = true;
            st.active_profile = None;
        })
        .unwrap();

        // Pre-flight failure: attempting VPN with no profile MUST NOT disable Zapret!
        assert!(mgr.set_mode("vpn".to_string()).await.is_err());
        let after_err = mgr.get_state();
        assert_eq!(after_err.mode, "zapret");
        assert!(after_err.zapret_active);

        // Import a valid VPN profile and switch seamlessly to VPN
        let import = mgr
            .import_vpn_profiles(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=tcp#TestVPN".to_string(),
                None,
            )
            .expect("import vpn");
        assert_eq!(import.added, 1);
        let prof_id = import.state.profiles[0].id.clone();

        let vpn_state = mgr.connect_vpn(prof_id.clone()).await.expect("connect vpn");
        assert_eq!(vpn_state.mode, "vpn");
        assert!(!vpn_state.zapret_active, "Zapret must be inactive when VPN is active");
        assert_eq!(vpn_state.active_profile.as_deref(), Some(prof_id.as_str()));

        // Pre-flight failure: switching to Zapret when Zapret binary is missing MUST NOT kill VPN!
        assert!(mgr.set_mode("zapret".to_string()).await.is_err());
        let still_vpn = mgr.get_state();
        assert_eq!(still_vpn.mode, "vpn");
        assert!(!still_vpn.zapret_active);
        assert_eq!(still_vpn.active_profile.as_deref(), Some(prof_id.as_str()));

        // Turning off clears both cleanly
        let off = mgr.set_mode("off".to_string()).await.expect("set off");
        assert_eq!(off.mode, "off");
        assert!(!off.zapret_active);
        assert!(off.active_profile.is_none());
    }

    #[test]
    fn window_tray_defaults_and_overrides_persist_across_reloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let initial = mgr.get_state();
        assert!(initial.close_to_tray);
        assert!(!initial.minimize_to_tray);
        assert_eq!(mgr.window_prefs().0, true);
        assert!(!mgr.window_prefs().1);

        let updated = mgr
            .update_settings(SettingsPatch {
                close_to_tray: Some(false),
                minimize_to_tray: Some(true),
                ..Default::default()
            })
            .expect("update window tray settings");
        assert!(!updated.close_to_tray);
        assert!(updated.minimize_to_tray);
        assert_eq!(mgr.window_prefs().0, false);
        assert!(mgr.window_prefs().1);

        // Reload fresh AppManager from state.json and confirm persistence
        let reloaded = AppManager::new(paths);
        let rs = reloaded.get_state();
        assert!(!rs.close_to_tray);
        assert!(rs.minimize_to_tray);
    }

    #[test]
    fn get_zapret_config_parses_zapret2_preset_rules_and_options() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths);

        let alt6_id = mgr
            .get_state()
            .strategies
            .iter()
            .find(|s| s.engine == "zapret2" && s.name.contains("ALT6"))
            .expect("ALT6 zapret2 strategy must exist")
            .id
            .clone();
        let payload = mgr
            .get_zapret_config(Some(alt6_id))
            .expect("get_zapret_config for zapret2 ALT6");
        assert!(
            payload.config.rules.len() >= 8,
            "expected >= 8 parsed Zapret 2 rules, got {}",
            payload.config.rules.len()
        );
        assert!(payload.raw_warning.contains("Zapret 2"));
        assert!(!payload.winws_preview.is_empty());
    }

    #[tokio::test]
    async fn vpn_subscription_refresh_in_place_and_delete_group() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths);

        let sub_url = "https://subs.example.test/sub/secret-token-123".to_string();
        let expected_sub_id = subscription_id_for_url(&sub_url);

        let make_secret = |id: &str, name: &str, server: &str, port: u16, url: Option<String>, grp: Option<&str>| {
            VpnProfileSecret {
                id: id.to_string(),
                name: name.to_string(),
                kind: "vless".to_string(),
                outbound: Some(serde_json::json!({
                    "type": "vless",
                    "tag": "vpn",
                    "server": server,
                    "server_port": port,
                    "uuid": "11111111-1111-1111-1111-111111111111"
                })),
                endpoint: None,
                ovpn_config: None,
                awg_config: None,
                source_url: url,
                source_group: grp.map(|s| s.to_string()),
                awg_junk: None,
        dns_server: None,
            }
        };

        // Initial import: 2 nodes in subscription + 1 manual node
        let res1 = mgr
            .merge_vpn_profiles(
                vec![
                    make_secret("id-a", "DE 1", "de1.example.test", 443, Some(sub_url.clone()), Some("MySub")),
                    make_secret("id-b", "NL 1", "nl1.example.test", 443, Some(sub_url.clone()), Some("MySub")),
                    make_secret("id-m", "Manual", "man.example.test", 443, None, None),
                ],
                vec![],
            )
            .expect("initial merge");
        assert_eq!(res1.state.profiles.len(), 3);
        assert_eq!(res1.state.profiles[0].subscription_id.as_deref(), Some(expected_sub_id.as_str()));
        assert_eq!(res1.state.profiles[0].source_host.as_deref(), Some("subs.example.test"));

        // Attach cached ping + active_profile on id-a
        mgr.mutate_and_persist(|st| {
            st.active_profile = Some("id-a".to_string());
            if let Some(p) = st.profiles.iter_mut().find(|p| p.id == "id-a") {
                p.ping = Some(PingResult {
                    ok: true,
                    method: "ICMP".into(), target: "127.0.0.1".into(),
                    ms: Some(42),
                    error: String::new(),
                    tested_at: 100,
                });
            }
        })
        .unwrap();

        // Refresh subscription with new generated IDs: DE 1 stays (must keep id-a & 42ms ping!), NL 1 removed, FI 1 added
        let res2 = mgr
            .merge_vpn_profiles(
                vec![
                    make_secret("new-id-a", "DE 1", "de1.example.test", 443, Some(sub_url.clone()), Some("MySub")),
                    make_secret("new-id-c", "FI 1", "fi1.example.test", 443, Some(sub_url.clone()), Some("MySub")),
                ],
                vec![],
            )
            .expect("refresh merge");

        assert_eq!(res2.state.profiles.len(), 3);
        assert_eq!(res2.state.active_profile.as_deref(), Some("id-a"));
        let de1 = res2.state.profiles.iter().find(|p| p.name == "DE 1").unwrap();
        assert_eq!(de1.id, "id-a", "existing node ID must be preserved on refresh");
        assert_eq!(de1.ping.as_ref().and_then(|p| p.ms), Some(42), "cached ping must be preserved on refresh");
        assert!(res2.state.profiles.iter().any(|p| p.name == "FI 1"));
        assert!(!res2.state.profiles.iter().any(|p| p.name == "NL 1"));
        assert!(res2.state.profiles.iter().any(|p| p.id == "id-m"), "manual profile must remain untouched");

        // Delete the subscription group -> only manual profile remains, active_profile cleared
        let after_del = mgr
            .delete_vpn_group(format!("sub:{expected_sub_id}"))
            .await
            .expect("delete_vpn_group");
        assert_eq!(after_del.profiles.len(), 1);
        assert_eq!(after_del.profiles[0].id, "id-m");
        assert!(after_del.active_profile.is_none());
    }

    #[test]
    fn boot_report_is_recorded_once_per_boot_and_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        mgr.mutate_and_persist(|st| {
            st.mode = "zapret".into();
            st.zapret_active = true;
            st.domain_rules.push(DomainRouteRule { domain_suffix: "telegram.org".into(), route: "vpn".into(), source: "auto_fix".into() });
        }).unwrap();
        mgr.record_boot_report();
        let first = mgr.get_state().boot_report.expect("boot report");
        assert!(first.zapret_raised);
        assert_eq!(first.vpn_domains, vec!["telegram.org".to_string()]);
        mgr.record_boot_report();
        assert_eq!(mgr.get_state().boot_report.unwrap().created_at, first.created_at);
        assert!(AppManager::new(paths).get_state().boot_report.is_some());
    }

    #[tokio::test]
    #[ignore = "requires live public YouTube service endpoints"]
    async fn live_site_doctor_youtube_components() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let report = mgr.diagnose_site("https://youtube.com/".into()).await.unwrap();
        assert_eq!(report.service_name.as_deref(), Some("YouTube"));
        assert!(report.related.len() >= 5);
        for part in &report.related {
            println!("{} {:?} {} {}", part.url, part.status, part.failure_stage, part.ms);
        }
        assert!(report.related.iter().any(|r| r.url.contains("youtube.googleapis.com") && r.status == Some(200)));
        assert!(report.related.iter().any(|r| r.url.contains("googlevideo.com") && r.status == Some(204)));
    }

    #[tokio::test]
    async fn ping_batch_local_profiles_publishes_once_per_batch() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            while server.accept().await.is_ok() {}
        });
        let profiles: Vec<VpnProfileSecret> = (0..96).map(|id| serde_json::from_value(serde_json::json!({
            "id":id.to_string(),"name":"local","kind":"vless",
            "outbound":{"server":"127.0.0.1","server_port":port}
        })).unwrap()).collect();
        let ids: Vec<_> = profiles.iter().map(|p| p.id.clone()).collect();
        mgr.state.write().unwrap().profiles=profiles.iter().map(|p|p.to_summary(None)).collect();
        *mgr.secrets.write().unwrap()=profiles;
        let revision=mgr.get_state().revision;
        let start=Instant::now();
        for group in ids.chunks(32) {
            mgr.ping_vpn_batch(group.to_vec()).await.unwrap();
        }
        let state=mgr.get_state();
        println!("96 loopback ICMP probes in {:?}, {} state writes",start.elapsed(),state.revision-revision);
        assert_eq!(state.revision-revision,3);
        assert_eq!(state.profiles.len(),96);
        assert!(state.profiles.iter().all(|p| p.ping.as_ref().is_some_and(|r| r.ok && r.method == "ICMP" && r.target == "127.0.0.1")));
        accept.abort();
    }

    #[tokio::test]
    async fn site_doctor_rejects_garbage_and_recovery_suppresses_this_boot() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        assert!(mgr.diagnose_site("not a url at all".into()).await.is_err());
        let state = mgr.recover_network().await.expect("recover");
        assert_eq!(state.mode, "off");
        assert!(!state.zapret_active);
        assert!(state.boot_suppression.is_some_and(|s| s.manual_off && s.boot_id == current_boot_id()));
        assert_eq!(state.history[0].event, "recover");
    }

    #[tokio::test]
    async fn awg_connect_validates_in_memory_before_overwriting_existing_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = test_manager_without_singbox_for_native_awg(paths.clone());

        #[cfg(windows)]
        {
            let initial = mgr.get_state();
            assert_eq!(
                initial.capabilities.firewall_backend.as_deref(),
                Some("windivert")
            );
            assert!(initial.distro.is_none());
            assert!(initial.distro_pretty.is_none());
        }

        // Seed an active AmneziaWG config file on disk.
        let awg_path = paths.config_dir.join("zhub-awg.conf");
        std::fs::write(&awg_path, "[Interface]\nPrivateKey = old_key\n").unwrap();

        // Insert a broken AmneziaWG profile (missing awg_config) and a valid one.
        let bad_profile = VpnProfileSecret {
            id: "awg-bad".to_string(),
            name: "Broken AWG".to_string(),
            kind: "amneziawg".to_string(),
            outbound: None,
            endpoint: None,
            ovpn_config: None,
            awg_config: Some("   ".to_string()),
            source_url: None,
            source_group: None,
            awg_junk: None,
        dns_server: None,
        };
        let good_profile = test_awg_native_profile("awg-good");
        {
            let mut secrets = mgr.secrets.write().expect("secrets lock");
            secrets.push(bad_profile);
            secrets.push(good_profile);
        }

        // Broken profile must fail BEFORE stopping active VPN or overwriting zhub-awg.conf!
        assert!(mgr.connect_vpn("awg-bad".to_string()).await.is_err());
        let still_old = std::fs::read_to_string(&awg_path).unwrap();
        assert!(still_old.contains("old_key"));

        // Valid profile writes new config after stop_vpn_internal and updates state cleanly.
        let connected = mgr
            .connect_vpn("awg-good".to_string())
            .await
            .expect("connect good awg");
        assert_eq!(connected.mode, "vpn");
        assert_eq!(connected.active_profile.as_deref(), Some("awg-good"));
        let updated = std::fs::read_to_string(&awg_path).unwrap();
        assert!(updated.contains("# fixture-new-native"));
    }

    #[test]
    fn scheduled_failover_runs_when_auto_fix_sites_enabled_and_idle() {
        let mut st = AppState::default();
        st.auto_fix_sites = true;
        st.auto_strategy = true;
        st.zapret_active = true;
        st.mode = "zapret".to_string();
        st.monitored_services = vec!["youtube".to_string()];
        st.results.insert(
            "youtube".to_string(),
            vec![ProbeResult {
                service_id: "youtube".to_string(),
                url: "https://www.youtube.com/generate_204".to_string(),
                ok: false,
                status: None,
                ms: 3000,
                dns_ms: None,
                tcp_ms: None,
                tls_ms: None,
                ttfb_ms: None,
                failure_stage: "timeout".to_string(),
                error: "timeout".to_string(),
                detail: String::new(),
                throughput_kbps: None,
                udp_ok: None,
            }],
        );
        // When auto_fix_sites did not act (nothing in watchlist needed fixing), failover MUST run.
        assert!(should_run_scheduled_failover(&st, false));
        // When auto_fix_sites DID act, skip failover for this tick.
        assert!(!should_run_scheduled_failover(&st, true));
        // When auto_strategy is off, never run failover.
        st.auto_strategy = false;
        assert!(!should_run_scheduled_failover(&st, false));
    }

    #[tokio::test]
    async fn ping_vpn_batch_pings_wireguard_and_amneziawg_via_icmp() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let wg = crate::warp::build_warp_wireguard_profile(
            "AAAA".to_string(),
            "BBBB".to_string(),
            vec!["172.16.0.2/32".to_string()],
            None,
            Some("127.0.0.1:2408"),
        );
        let awg = crate::warp::build_warp_amneziawg_profile(
            "AAAA".to_string(),
            "BBBB".to_string(),
            vec!["172.16.0.2/32".to_string()],
            "127.0.0.1:2408",
        );
        let ids = vec![wg.id.clone(), awg.id.clone()];
        let summaries = vec![wg.to_summary(None), awg.to_summary(None)];
        mgr.state.write().unwrap().profiles = summaries;
        *mgr.secrets.write().unwrap() = vec![wg, awg];

        let state = mgr.ping_vpn_batch(ids).await.expect("ping batch");
        assert_eq!(state.profiles.len(), 2);
        for p in &state.profiles {
            let ping = p.ping.as_ref().expect("ping result present");
            assert!(ping.ok, "{} ({}) ping failed: {}", p.name, p.kind, ping.error);
            assert!(ping.ms.is_some());
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires an existing DPAPI protected profile and sing-box"]
    async fn live_masque_excludes_edges_and_keeps_keys_out_of_singbox() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let staged = mgr.paths.config_dir.join("masque-pending.json");
        std::fs::copy(std::env::var("ZHUB_MASQUE_TEST_CONFIG").unwrap(), &staged).unwrap();
        let state = mgr.generate_warp_profile(Some("masque-accepted"), None).await.unwrap();
        assert!(!staged.exists());
        let profile = state.profiles.iter().find(|p| p.kind=="masque").unwrap();
        for mode in ["vpn", "combined"] {
            let session = mgr.prepare_vpn(Some(&profile.id),mode).await.unwrap();
            let t = session.masque.as_ref().unwrap();
            assert!(matches!(t.status(), "h3"|"h2"));
            let cfg:serde_json::Value=serde_json::from_slice(&session.bytes).unwrap();
            assert!(!cfg.to_string().contains("dpapi:"));
            let excludes=cfg.pointer("/inbounds/1/route_exclude_address").unwrap().as_array().unwrap();
            assert!(excludes.iter().any(|e| e.as_str()==Some("162.159.198.2/32")));
            let file=dir.path().join("test-sb.json");
            std::fs::write(&file,session.bytes.as_slice()).unwrap();
            let check=std::process::Command::new(std::env::var("ZHUB_TEST_SINGBOX").unwrap())
                .args(["check","-c"]).arg(file).output().unwrap();
            assert!(check.status.success(), "sing-box check failed: {}",String::from_utf8_lossy(&check.stderr));
        }
    }

    async fn assert_deletion_preserves_only_existing_startup_target(by_group: bool) {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let profile = |id: &str, group: &str| serde_json::json!({
            "id":id, "name":id, "kind":"openvpn", "ovpn_config":"client\nremote example.test 443",
            "source_group":group
        });
        manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[
            profile("other","First"), profile("target","Selected"), profile("sibling","Selected"),
            profile("remaining","Keep")
        ]})).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("target".into()), ..Default::default() }).unwrap();
        let kept = if by_group {
            manager.delete_vpn_group("group:First".into()).await.unwrap()
        } else {
            manager.delete_vpn("other".into()).await.unwrap()
        };
        assert_eq!(kept.startup_vpn_profile, "target");
        drop(manager);
        let reopened = AppManager::new(paths.clone());
        assert_eq!(reopened.get_state().startup_vpn_profile, "target");
        let removed = if by_group {
            reopened.delete_vpn_group("group:Selected".into()).await.unwrap()
        } else {
            reopened.delete_vpn("target".into()).await.unwrap()
        };
        assert!(removed.startup_vpn_profile.is_empty(), "deleted startup target must not survive");
        assert!(removed.profiles.iter().any(|p| p.id == "remaining"));
        drop(reopened);
        let state = AppManager::new(paths).get_state();
        assert!(state.startup_vpn_profile.is_empty());
        assert!(!state.profiles.iter().any(|p| p.id == "target"));
    }

    #[tokio::test]
    async fn profile_deletion_preserves_other_or_clears_removed_startup_target() {
        assert_deletion_preserves_only_existing_startup_target(false).await;
    }

    #[tokio::test]
    async fn group_deletion_preserves_other_or_clears_removed_startup_target() {
        assert_deletion_preserves_only_existing_startup_target(true).await;
    }

    #[tokio::test]
    async fn storage_e2e_unicode_import_prefs_backup_restore_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir.path().join("Дані 日本 #1"));
        let manager = AppManager::new(paths.clone());
        let first = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap();
        let chosen = first.state.profiles[0].id.clone();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some(chosen.clone()), ..Default::default() }).unwrap();

        // Different public callers save a profile and a UI preference concurrently.
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let import = scope.spawn(|| {
                barrier.wait();
                manager.import_vpn_profiles(
                    "vless://11111111-2222-3333-4444-555555555556@192.0.2.2:443?security=tls&sni=example.test#Other".into(),
                    None,
                ).unwrap().added
            });
            barrier.wait();
            manager.update_ui_prefs(UiPrefsPatch { language: Some("ru".into()), ..Default::default() }).unwrap();
            assert_eq!(import.join().unwrap(), 1);
        });
        let saved = manager.get_state();
        assert_eq!(saved.profiles.len(), 2);
        assert_eq!(saved.ui_prefs.language, "ru");
        assert_eq!(saved.startup_vpn_profile, chosen);
        let source_profiles = std::fs::read(&paths.secrets_file).unwrap();
        let archive = manager.export_encrypted_backup("local-unicode-fixture".into()).unwrap();
        drop(manager);

        let reopened = AppManager::new(paths.clone());
        assert_eq!(reopened.get_state().startup_vpn_profile, chosen);
        assert_eq!(reopened.get_state().ui_prefs.language, "ru");
        assert!(reopened.delete_vpn(chosen.clone()).await.unwrap().startup_vpn_profile.is_empty());
        let restored = reopened.import_encrypted_backup(archive, "local-unicode-fixture".into()).unwrap();
        assert_eq!(restored.startup_vpn_profile, chosen);
        assert_eq!(restored.profiles.len(), 2);
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), source_profiles);
        drop(reopened);
        let last = AppManager::new(paths);
        assert_eq!(last.get_state().startup_vpn_profile, chosen);
        assert_eq!(last.get_state().profiles.len(), 2);
        assert_eq!(last.get_state().ui_prefs.language, "ru");
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_locked_profile_file_can_retry_without_mutating_previous_settings() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir.path().join("Профили 日本 #2"));
        let manager = AppManager::new(paths.clone());
        manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap();
        let before_state = std::fs::read(&paths.state_file).unwrap();
        let before_profiles = std::fs::read(&paths.secrets_file).unwrap();
        let before_revision = manager.get_state().revision;
        let second = "vless://11111111-2222-3333-4444-555555555556@192.0.2.2:443?security=tls&sni=example.test#Other";
        // Permit reading, not replacing. The test only locks its own temporary file.
        let blocked = std::fs::OpenOptions::new().read(true).share_mode(1).open(&paths.secrets_file).unwrap();
        assert!(manager.import_vpn_profiles(second.into(), None).is_err());
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), before_state);
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), before_profiles);
        assert_eq!(manager.get_state().revision, before_revision);
        assert_eq!(manager.get_state().profiles.len(), 1);
        drop(blocked);
        assert_eq!(manager.import_vpn_profiles(second.into(), None).unwrap().added, 1);
        drop(manager);
        assert_eq!(AppManager::new(paths).get_state().profiles.len(), 2);
    }

    #[cfg(windows)]
    async fn assert_failed_delete_preserves_profile_pair(group: bool, lock_state: bool) {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir.path().join("Профили 日本 #3"));
        let manager = AppManager::new(paths.clone());
        let p = |id: &str, group: &str| serde_json::json!({"id":id,"name":id,"kind":"openvpn","ovpn_config":"client","source_group":group});
        manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[p("chosen","Targets"),p("extra","Targets"),p("keep","Keep")],"startup_vpn_profile":"chosen","notifications":false})).unwrap();
        let state_bytes = std::fs::read(&paths.state_file).unwrap();
        let store_bytes = std::fs::read(&paths.secrets_file).unwrap();
        let revision = manager.get_state().revision;
        let path = if lock_state { &paths.state_file } else { &paths.secrets_file };
        let locked = std::fs::OpenOptions::new().read(true).share_mode(1).open(path).unwrap();
        let operation = if group { manager.delete_vpn_group("group:Targets".into()).await } else { manager.delete_vpn("chosen".into()).await };
        assert!(operation.is_err(), "locked write unexpectedly succeeded");
        assert!(std::fs::read(&paths.state_file).unwrap() == state_bytes, "state bytes changed after failed delete");
        assert!(std::fs::read(&paths.secrets_file).unwrap() == store_bytes, "profile bytes changed after failed delete");
        let unchanged = manager.get_state();
        assert_eq!(unchanged.revision, revision);
        assert_eq!(unchanged.profiles.len(), 3);
        assert_eq!(unchanged.startup_vpn_profile, "chosen");
        assert!(!unchanged.notifications);
        drop(locked);
        drop(manager);
        let fresh = AppManager::new(paths.clone());
        assert_eq!(fresh.get_state().startup_vpn_profile, "chosen");
        assert_eq!(fresh.get_state().profiles.len(), 3);
        let retry = if group { fresh.delete_vpn_group("group:Targets".into()).await } else { fresh.delete_vpn("chosen".into()).await };
        assert!(retry.unwrap().startup_vpn_profile.is_empty());
        drop(fresh);
        let last = AppManager::new(paths).get_state();
        assert_eq!(last.profiles.len(), if group { 1 } else { 2 });
        assert!(!last.notifications);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn storage_e2e_delete_preserves_both_files_on_state_lock() {
        for group in [false, true] { assert_failed_delete_preserves_profile_pair(group, true).await; }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn storage_e2e_delete_preserves_both_files_on_profile_lock() {
        for group in [false, true] { assert_failed_delete_preserves_profile_pair(group, false).await; }
    }

    #[tokio::test]
    async fn storage_e2e_active_native_awg_delete_keeps_session_and_files_until_disconnected() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let profile = serde_json::json!({"id":"native","name":"Local native","kind":"amneziawg","awg_config":"[Interface]","source_group":"Local"});
        manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[profile],"startup_vpn_profile":"native"})).unwrap();
        // A synthetic managed session descriptor only. No process, service or network is started.
        *manager.running_vpn.write().unwrap() = Some(Arc::new(VpnStart {
            scan_proxy: None, id: "native".into(), name: "Local native".into(), kind: "amneziawg".into(),
            path: paths.config_dir.join("fixture.conf"), bytes: zeroize::Zeroizing::new(Vec::new()),
            scope: None, live_routes: None, masque: None, _warp_relay: None, domains: Vec::new(),
        }));
        manager.emit_ephemeral(|s| { s.mode = "vpn".into(); s.active_profile = Some("native".into()); });
        let prior_state = std::fs::read(&paths.state_file).unwrap();
        let prior_profiles = std::fs::read(&paths.secrets_file).unwrap();
        for group in [false, true] {
            let result = if group { manager.delete_vpn_group("group:Local".into()).await } else { manager.delete_vpn("native".into()).await };
            assert!(matches!(result, Err(ZhubError::Busy(_))), "must require explicit disconnect for active native AWG");
            assert!(manager.running_vpn.read().unwrap().is_some());
            assert_eq!(manager.get_state().active_profile.as_deref(), Some("native"));
            assert!(std::fs::read(&paths.state_file).unwrap() == prior_state);
            assert!(std::fs::read(&paths.secrets_file).unwrap() == prior_profiles);
        }
        manager.set_mode("off".into()).await.unwrap();
        assert!(manager.delete_vpn("native".into()).await.unwrap().profiles.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn storage_e2e_converted_awg_uses_managed_runtime_and_reports_late_save_failure() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let profile = serde_json::json!({"id":"converted","name":"Local","kind":"amneziawg","awg_config":"[Interface]"});
        manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[profile],"startup_vpn_profile":"converted"})).unwrap();
        manager.update_ui_prefs(UiPrefsPatch { language: Some("en".into()), ..Default::default() }).unwrap();
        // This is the descriptor emitted when the native-format profile uses sing-box.
        *manager.running_vpn.write().unwrap() = Some(Arc::new(VpnStart {
            scan_proxy: None, id: "converted".into(), name: "Local".into(), kind: "wireguard".into(),
            path: paths.config_dir.join("fixture.json"), bytes: zeroize::Zeroizing::new(Vec::new()),
            scope: None, live_routes: None, masque: None, _warp_relay: None, domains: Vec::new(),
        }));
        manager.emit_ephemeral(|s| { s.mode = "vpn".into(); s.active_profile = Some("converted".into()); });
        let original_profiles = std::fs::read(&paths.secrets_file).unwrap();
        let locked = std::fs::OpenOptions::new().read(true).share_mode(1).open(&paths.state_file).unwrap();
        let error = manager.delete_vpn("converted".into()).await.err().expect("settings write must fail").to_string();
        assert!(error.contains("session was stopped"), "{error}");
        assert!(manager.running_vpn.read().unwrap().is_none());
        let state = manager.get_state();
        assert!(state.active_profile.is_none());
        assert_eq!(state.mode, "off");
        assert_eq!(state.startup_vpn_profile, "converted");
        assert!(std::fs::read(&paths.secrets_file).unwrap() == original_profiles);
        drop(locked);
        assert!(manager.delete_vpn("converted".into()).await.unwrap().profiles.is_empty());
    }

    #[test]
    fn storage_e2e_settings_rollback_never_overwrites_an_intervening_edit() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state.json");
        std::fs::write(&file, b"external edit").unwrap();
        assert!(rollback_profile_settings(&file, Some(b"previous"), b"our edit").is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"external edit");
        std::fs::write(&file, b"our edit").unwrap();
        rollback_profile_settings(&file, Some(b"previous"), b"our edit").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"previous");
        rollback_profile_settings(&file, None, b"previous").unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn startup_selection_requires_existing_profile_and_preserves_every_other_setting_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let id = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state.profiles[0].id.clone();
        let before = manager.update_settings(SettingsPatch { startup_vpn_profile: Some(id.clone()), ..Default::default() }).unwrap();
        let bytes = std::fs::read(&paths.state_file).unwrap();
        let error = manager.update_settings(SettingsPatch {
            startup_vpn_profile: Some("missing-local-fixture".into()),
            notifications: Some(!before.notifications), ..Default::default()
        }).err().expect("invalid startup selection must fail before applying the rest of the patch");
        assert!(matches!(error, ZhubError::Validation { ref field, .. } if field == "startup_vpn_profile"));
        assert!(std::fs::read(&paths.state_file).unwrap() == bytes);
        assert_eq!(manager.get_state().notifications, before.notifications);
        assert_eq!(manager.get_state().startup_vpn_profile, id);
        {
            let _editing = manager.op_lock.try_lock().unwrap();
            assert!(matches!(manager.update_settings(SettingsPatch {
                startup_vpn_profile: Some(id.clone()), ..Default::default()
            }), Err(ZhubError::Busy(_))));
            manager.update_settings(SettingsPatch { notifications: Some(!before.notifications), ..Default::default() }).unwrap();
        }
        let clear = manager.update_settings(SettingsPatch { startup_vpn_profile: Some(String::new()), ..Default::default() }).unwrap();
        assert!(clear.startup_vpn_profile.is_empty());
        drop(manager);
        let fresh = AppManager::new(paths);
        assert!(fresh.require_profile_store_ready().is_ok());
        assert!(fresh.get_state().startup_vpn_profile.is_empty());
    }

    fn local_subscription_profile(id: &str, name: &str, host: &str) -> VpnProfileSecret {
        serde_json::from_value(serde_json::json!({
            "id":id, "name":name, "kind":"socks", "source_url":"https://example.test/fixture",
            "source_group":"Local fixtures", "outbound":{"type":"socks","server":host,"server_port":1080}
        })).unwrap()
    }

    #[test]
    fn startup_selection_survives_matching_subscription_refresh_and_clears_only_if_removed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let a = |id| local_subscription_profile(id, "A", "192.0.2.1");
        let b = |id| local_subscription_profile(id, "B", "192.0.2.2");
        // These are already-parsed fixture nodes; no URL is fetched.
        manager.merge_vpn_profiles(vec![a("A"), b("B")], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("A".into()), ..Default::default() }).unwrap();
        let refreshed = manager.merge_vpn_profiles(vec![b("fresh-b"), a("fresh-a")], vec![]).unwrap();
        assert_eq!(refreshed.state.startup_vpn_profile, "A");
        assert!(refreshed.state.profiles.iter().any(|p| p.id == "A"));
        let removed = manager.merge_vpn_profiles(vec![b("new-b")], vec![]).unwrap();
        assert!(removed.state.startup_vpn_profile.is_empty());
        assert_eq!(removed.state.profiles[0].id, "B");
        drop(manager);
        let reopened = AppManager::new(paths);
        assert!(reopened.get_state().startup_vpn_profile.is_empty());
        assert_eq!(reopened.get_state().profiles[0].id, "B");
    }

    fn assert_shared_subscription_endpoint_preserves_distinct_profiles(new_first: bool) {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let make = |id, name| local_subscription_profile(id, name, "192.0.2.9");
        manager.merge_vpn_profiles(vec![make("chosen", "Original")], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("chosen".into()), ..Default::default() }).unwrap();
        let original = make("parser-a", "Original");
        let mut extra = make("parser-b", "New");
        extra.outbound.as_mut().unwrap()["username"] = serde_json::json!("fixture-second");
        let incoming = if new_first { vec![extra, original] } else { vec![original, extra] };
        let merged = manager.merge_vpn_profiles(incoming, vec![]).unwrap().state;
        assert_eq!(merged.profiles.len(), 2, "one unchanged endpoint must not swallow a distinct new profile");
        assert_eq!(merged.startup_vpn_profile, "chosen");
        assert!(merged.profiles.iter().any(|p| p.id == "chosen" && p.name == "Original"));
        assert!(merged.profiles.iter().any(|p| p.id == "parser-b" && p.name == "New"));
        drop(manager);
        let reopened = AppManager::new(paths);
        assert!(reopened.require_profile_store_ready().is_ok());
        let restored = reopened.get_state();
        assert_eq!(restored.startup_vpn_profile, "chosen");
        assert_eq!(restored.profiles.len(), 2);
    }

    #[test]
    fn subscription_duplicate_endpoint_keeps_new_node_after_an_exact_match() {
        assert_shared_subscription_endpoint_preserves_distinct_profiles(false);
    }

    #[test]
    fn subscription_duplicate_endpoint_does_not_assign_the_selected_id_to_an_earlier_new_node() {
        assert_shared_subscription_endpoint_preserves_distinct_profiles(true);
    }

    #[test]
    fn subscription_duplicate_endpoint_allows_only_a_one_to_one_rename() {
        let dir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(test_paths(dir.path()));
        let make = |id, name| local_subscription_profile(id, name, "192.0.2.9");
        manager.merge_vpn_profiles(vec![make("chosen", "Original")], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("chosen".into()), ..Default::default() }).unwrap();
        let renamed = manager.merge_vpn_profiles(vec![make("parser-a", "Renamed")], vec![]).unwrap().state;
        assert_eq!(renamed.profiles[0].id, "chosen");
        assert_eq!(renamed.profiles[0].name, "Renamed");
        assert_eq!(renamed.startup_vpn_profile, "chosen");
        manager.merge_vpn_profiles(vec![make("same", "Renamed"), make("extra", "Extra")], vec![]).unwrap();
        let ambiguous = manager.merge_vpn_profiles(vec![make("fresh", "Unknown")], vec![]).unwrap().state;
        assert_eq!(ambiguous.profiles[0].id, "fresh");
        assert!(ambiguous.startup_vpn_profile.is_empty());
    }

    fn assert_ambiguous_subscription_labels_never_move_an_old_selection(new_first: bool) {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let make = |id| local_subscription_profile(id, "Shared label", "192.0.2.9");
        manager.merge_vpn_profiles(vec![make("chosen")], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("chosen".into()), ..Default::default() }).unwrap();
        let incoming = || {
            let first = make("parser-a");
            let mut other = make("parser-b");
            other.outbound.as_mut().unwrap()["username"] = serde_json::json!("fixture-second");
            if new_first { vec![other, first] } else { vec![first, other] }
        };
        // A running selection which cannot be identified safely must not silently switch.
        // Set only the local state, not an actual runtime or network connection.
        manager.emit_ephemeral(|s| { s.active_profile = Some("chosen".into()); s.mode = "vpn".into(); });
        let prior = std::fs::read(&paths.secrets_file).unwrap();
        assert!(matches!(manager.merge_vpn_profiles(incoming(), vec![]), Err(ZhubError::Busy(_))));
        assert!(std::fs::read(&paths.secrets_file).unwrap() == prior);
        assert_eq!(manager.get_state().active_profile.as_deref(), Some("chosen"));
        manager.emit_ephemeral(|s| { s.active_profile = None; s.mode = "off".into(); });
        let merged = manager.merge_vpn_profiles(incoming(), vec![]).unwrap().state;
        assert!(merged.startup_vpn_profile.is_empty());
        assert_eq!(merged.profiles.len(), 2);
        assert!(merged.profiles.iter().any(|p| p.id == "parser-a"));
        assert!(merged.profiles.iter().any(|p| p.id == "parser-b"));
        // The inverse ambiguity (two old labels, one new) is not a stable match either.
        let one = manager.merge_vpn_profiles(vec![make("fresh")], vec![]).unwrap().state;
        assert_eq!(one.profiles[0].id, "fresh");
    }

    #[test]
    fn subscription_duplicate_endpoint_same_label_allows_no_guess_in_original_order() {
        assert_ambiguous_subscription_labels_never_move_an_old_selection(false);
    }

    #[test]
    fn subscription_duplicate_endpoint_same_label_allows_no_guess_in_reversed_order() {
        assert_ambiguous_subscription_labels_never_move_an_old_selection(true);
    }

    #[cfg(windows)]
    fn assert_import_error_preserves_pair_then_retries_once(subscription: bool, lock_state: bool) {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir.path().join("QA 日本 #4"));
        let manager = AppManager::new(paths.clone());
        let chosen = if subscription {
            manager.merge_vpn_profiles(vec![
                local_subscription_profile("A","A","192.0.2.1"),
                local_subscription_profile("old","Old","192.0.2.2"),
            ], vec![]).unwrap();
            "A".to_string()
        } else {
            manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state.profiles[0].id.clone()
        };
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some(chosen.clone()), ..Default::default() }).unwrap();
        if subscription {
            manager.emit_ephemeral(|s| { s.active_profile = Some(chosen.clone()); s.mode = "vpn".into(); });
        }
        let try_import = || {
            if subscription {
                manager.merge_vpn_profiles(vec![
                    local_subscription_profile("fresh-a","A","192.0.2.1"),
                    local_subscription_profile("new","New","192.0.2.3"),
                ], vec![])
            } else {
                manager.import_vpn_profiles(
                    "vless://11111111-2222-3333-4444-555555555556@192.0.2.2:443?security=tls&sni=example.test#Other".into(),
                    None,
                )
            }
        };
        let original_state = std::fs::read(&paths.state_file).unwrap();
        let original_store = std::fs::read(&paths.secrets_file).unwrap();
        let before = manager.get_state();
        let path = if lock_state { &paths.state_file } else { &paths.secrets_file };
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(path).unwrap();
        assert!(try_import().is_err());
        assert!(std::fs::read(&paths.secrets_file).unwrap() == original_store, "failed import changed the profile file");
        assert!(std::fs::read(&paths.state_file).unwrap() == original_state, "failed import changed the settings file");
        assert_eq!(manager.get_state().revision, before.revision);
        assert_eq!(manager.get_state().profiles.len(), before.profiles.len());
        assert_eq!(manager.get_state().startup_vpn_profile, chosen);
        assert_eq!(manager.get_state().active_profile, before.active_profile);
        drop(held);
        let retry = try_import().unwrap();
        assert_eq!(retry.state.profiles.len(), 2);
        assert_eq!(retry.state.startup_vpn_profile, chosen);
        if subscription {
            assert_eq!(retry.state.active_profile.as_deref(), Some("A"));
            assert!(retry.state.profiles.iter().any(|p| p.id == "new"));
            assert!(!retry.state.profiles.iter().any(|p| p.id == "old"));
        } else {
            assert_eq!(retry.added, 1);
        }
        drop(manager);
        let reopened = AppManager::new(paths).get_state();
        assert_eq!(reopened.profiles.len(), 2);
        assert_eq!(reopened.startup_vpn_profile, chosen);
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_manual_import_pair_handles_each_locked_file_and_retry() {
        for lock_state in [true,false] { assert_import_error_preserves_pair_then_retries_once(false, lock_state); }
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_subscription_refresh_pair_handles_each_locked_file_and_retry() {
        for lock_state in [true,false] { assert_import_error_preserves_pair_then_retries_once(true, lock_state); }
    }

    #[tokio::test]
    async fn storage_e2e_subscription_commands_check_store_before_processing_urls() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(&paths.state_file, b"invalid").unwrap();
        let manager = AppManager::new(paths);
        // Even a regression cannot make a request: neither argument is a usable destination.
        let fetch = manager.fetch_vpn_subscription(String::new()).await.err().expect("unusable store");
        assert!(fetch.to_string().contains("state.json"));
        let refresh = manager.refresh_vpn_subscription(String::new()).await.err().expect("unusable store");
        assert!(refresh.to_string().contains("state.json"));
    }

    const STORE_TEST_PROFILE: &str =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.test#Local";

    #[test]
    fn backup_export_rejects_an_in_flight_profile_operation_then_exports_a_coherent_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(test_paths(dir.path()));
        let pass = "local-export-fixture";
        {
            // Profile mutations own this guard until settings and secrets agree.
            let _changing_profiles = manager.op_lock.try_lock().unwrap();
            assert!(matches!(manager.export_encrypted_backup(pass.into()), Err(ZhubError::Busy(_))),
                "an in-flight profile edit must not produce an archive");
        }
        let profile = serde_json::json!({"id":"B","name":"Local B","kind":"openvpn","ovpn_config":"client"});
        manager.restore_backup_payload(serde_json::json!({
            "schema":1,"profiles":[profile],"startup_vpn_profile":"B","tele2drive_bridge":false
        })).unwrap();
        let raw = manager.export_encrypted_backup(pass.into()).unwrap();
        let bytes = base64::engine::general_purpose::STANDARD.decode(raw).unwrap();
        let payload = vpn::decrypt_backup(&bytes, pass).unwrap();
        assert_eq!(payload["startup_vpn_profile"], "B");
        assert_eq!(payload["profiles"][0]["id"], "B");
        assert_eq!(payload["tele2drive_bridge"], false);
        assert!(manager.op_lock.try_lock().is_ok());
    }

    fn restore_profile_fixture(manager: &AppManager, payload: serde_json::Value) -> ZhubResult<AppState> {
        let pass = "local-profile-restore-fixture";
        let encrypted = vpn::encrypt_backup(&payload, pass)?;
        manager.import_encrypted_backup(base64::engine::general_purpose::STANDARD.encode(encrypted), pass.into())
    }

    #[cfg(windows)]
    fn assert_profile_replacement_lock_and_retry(generated: bool, lock_state: bool) {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let original = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state;
        let old_id = original.profiles[0].id.clone();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some(old_id.clone()), ..Default::default() }).unwrap();
        let pending = paths.config_dir.join("masque-pending.json");
        if generated { std::fs::write(&pending, b"synthetic pending marker").unwrap(); }
        let hosts = paths.lists_dir.join("zapret-hosts-user.txt");
        let initial_hosts = std::fs::read(&hosts).ok();
        let before_state = std::fs::read(&paths.state_file).unwrap();
        let before_store = std::fs::read(&paths.secrets_file).unwrap();
        let profile = serde_json::json!({"id":"fixture-B","name":"Fixture B","kind":"masque",
            "endpoint":{"type":"masque","server":"192.0.2.3","server_port":443}});
        let apply = |m: &AppManager| {
            if generated {
                // Start after registration: no external request or real credentials.
                let _op = m.op_lock.try_lock().unwrap();
                m.store_generated_warp_profile(serde_json::from_value(profile.clone()).unwrap())
            } else {
                restore_profile_fixture(m, serde_json::json!({"schema":1,"profiles":[profile],
                    "startup_vpn_profile":"fixture-B","simple_mode":!original.simple_mode,
                    "custom_domains":["storage-fixture.test"],"auto_check":false}))
            }
        };
        let locked = if lock_state { &paths.state_file } else { &paths.secrets_file };
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(locked).unwrap();
        let before = manager.get_state();
        assert!(apply(&manager).is_err());
        assert!(std::fs::read(&paths.state_file).unwrap() == before_state, "failed operation changed settings");
        assert!(std::fs::read(&paths.secrets_file).unwrap() == before_store, "failed operation changed stored profiles");
        assert_eq!(manager.get_state().revision, before.revision);
        assert_eq!(manager.get_state().profiles[0].id, old_id);
        assert_eq!(manager.get_state().profiles.len(), 1);
        assert!(std::fs::read(&hosts).ok() == initial_hosts);
        if generated { assert_eq!(std::fs::read(&pending).unwrap(), b"synthetic pending marker"); }
        drop(held);
        drop(manager);
        let reopened = AppManager::new(paths.clone());
        assert_eq!(reopened.get_state().startup_vpn_profile, old_id);
        assert_eq!(reopened.get_state().profiles[0].id, old_id);
        assert_eq!(reopened.get_state().profiles.len(), 1);
        apply(&reopened).unwrap();
        drop(reopened);
        let after = AppManager::new(paths).get_state();
        assert!(after.profiles.iter().any(|p| p.id == "fixture-B"));
        if generated {
            assert_eq!(after.profiles.len(), 2);
            assert!(after.profiles.iter().any(|p| p.id == old_id));
            assert_eq!(after.startup_vpn_profile, old_id);
            assert!(!pending.exists());
        } else {
            assert_eq!(after.profiles.len(), 1);
            assert_eq!(after.startup_vpn_profile, "fixture-B");
            assert_eq!(after.simple_mode, !original.simple_mode);
            assert!(!after.auto_check);
            assert!(after.next_check_at.is_none());
            assert!(std::fs::read_to_string(hosts).unwrap().lines().any(|s| s == "storage-fixture.test"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_full_backup_restore_preserves_both_original_files_on_lock() {
        for lock_state in [true, false] { assert_profile_replacement_lock_and_retry(false, lock_state); }
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_generated_masque_preserves_both_files_and_pending_until_success() {
        for lock_state in [true, false] { assert_profile_replacement_lock_and_retry(true, lock_state); }
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_in_flight_generated_write_excludes_restore_and_import_until_rollback() {
        use std::{os::windows::fs::OpenOptionsExt, sync::mpsc, time::Duration};
        let deadline = Duration::from_secs(30);
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let before = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state;
        let old_id = before.profiles[0].id.clone();
        let before_state = std::fs::read(&paths.state_file).unwrap();
        let before_store = std::fs::read(&paths.secrets_file).unwrap();
        let pending = paths.config_dir.join("masque-pending.json");
        std::fs::write(&pending, b"local fixture").unwrap();
        let prepared: VpnProfileSecret = serde_json::from_value(serde_json::json!({
            "id":"generated","name":"Local MASQUE","kind":"masque","endpoint":{"type":"masque","server":"192.0.2.3","server_port":443}
        })).unwrap();
        let pass = "concurrent-storage-restore";
        let payload = serde_json::json!({"schema":1,"profiles":[{"id":"replacement","name":"Local fixture","kind":"socks",
            "outbound":{"type":"socks","server":"192.0.2.4","server_port":1080}}],"startup_vpn_profile":"replacement"});
        let archive = base64::engine::general_purpose::STANDARD.encode(vpn::encrypt_backup(&payload,pass).unwrap());
        // Hold the real writer at the save boundary, and deny even reads on the fixture
        // profile file until competing public commands have explicitly returned Busy.
        let save = manager.save_lock.lock().unwrap();
        let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(&paths.secrets_file).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = {
            let m = Arc::clone(&manager);
            let p = prepared.clone();
            std::thread::spawn(move || {
                let _op = m.op_lock.try_lock().unwrap();
                entered_tx.send(()).unwrap();
                let failed = m.store_generated_warp_profile(p).is_err();
                done_tx.send(failed).unwrap();
            })
        };
        entered_rx.recv_timeout(deadline).expect("generated writer did not enter");
        let (busy_tx, busy_rx) = mpsc::channel();
        let others = {
            let m = Arc::clone(&manager);
            let blob = archive.clone();
            std::thread::spawn(move || {
                let import_busy = matches!(m.import_vpn_profiles(STORE_TEST_PROFILE.into(), None), Err(ZhubError::Busy(_)));
                let restore_busy = matches!(m.import_encrypted_backup(blob, pass.into()), Err(ZhubError::Busy(_)));
                busy_tx.send((import_busy, restore_busy)).unwrap();
            })
        };
        assert_eq!(busy_rx.recv_timeout(deadline).expect("competing calls hung"), (true, true));
        assert!(std::fs::read(&paths.state_file).unwrap() == before_state);
        drop(save);
        assert!(done_rx.recv_timeout(deadline).expect("storage rollback hung"));
        worker.join().unwrap();
        others.join().unwrap();
        drop(held);
        assert!(std::fs::read(&paths.state_file).unwrap() == before_state);
        assert!(std::fs::read(&paths.secrets_file).unwrap() == before_store);
        assert_eq!(std::fs::read(&pending).unwrap(), b"local fixture");
        assert_eq!(manager.get_state().profiles[0].id, old_id);
        {
            let _op = manager.op_lock.try_lock().unwrap();
            assert_eq!(manager.store_generated_warp_profile(prepared).unwrap().profiles.len(), 2);
        }
        assert!(!pending.exists());
        assert_eq!(manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state.profiles.len(), 3);
        assert_eq!(manager.import_encrypted_backup(archive, pass.into()).unwrap().profiles.len(), 1);
        drop(manager);
        let recovered = AppManager::new(paths).get_state();
        assert_eq!(recovered.startup_vpn_profile, "replacement");
        assert_eq!(recovered.profiles[0].id, "replacement");
    }

    #[cfg(windows)]
    #[test]
    fn backup_settings_only_write_failure_keeps_memory_disk_and_hostlist_at_previous_values() {
        use std::os::windows::fs::OpenOptionsExt;
        for requested in ["B", ""] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            let m = AppManager::new(paths.clone());
            m.merge_vpn_profiles(vec![
                local_subscription_profile("A","A","192.0.2.1"),
                local_subscription_profile("B","B","192.0.2.2"),
            ], vec![]).unwrap();
            m.update_settings(SettingsPatch { startup_vpn_profile: Some("A".into()), ..Default::default() }).unwrap();
            let before = m.get_state();
            let before_state = std::fs::read(&paths.state_file).unwrap();
            let before_store = std::fs::read(&paths.secrets_file).unwrap();
            let hosts = paths.lists_dir.join("zapret-hosts-user.txt");
            let before_hosts = std::fs::read(&hosts).ok();
            let pass = "settings-retry-fixture";
            let payload = serde_json::json!({"schema":1,"startup_vpn_profile":requested,
                "simple_mode":!before.simple_mode,"custom_domains":["restore-fixture.test"]});
            let archive = base64::engine::general_purpose::STANDARD.encode(vpn::encrypt_backup(&payload,pass).unwrap());
            let restore = |m: &AppManager| m.import_encrypted_backup(archive.clone(), pass.to_owned());
            let state_lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(&paths.state_file).unwrap();
            assert!(restore(&m).is_err());
            assert!(std::fs::read(&paths.state_file).unwrap() == before_state);
            assert!(std::fs::read(&paths.secrets_file).unwrap() == before_store);
            assert!(std::fs::read(&hosts).ok() == before_hosts);
            let failed = m.get_state();
            assert_eq!(failed.startup_vpn_profile, "A", "failed settings restore was published in memory");
            assert_eq!(failed.simple_mode, before.simple_mode);
            assert_eq!(failed.revision, before.revision);
            drop(state_lock);
            drop(m);
            let reopened = AppManager::new(paths.clone());
            assert_eq!(reopened.get_state().startup_vpn_profile, "A");
            // A settings-only archive does not need to modify the profile file.
            let store_lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(&paths.secrets_file).unwrap();
            for _ in 0..2 {
                let restored = restore(&reopened).unwrap();
                assert_eq!(restored.startup_vpn_profile, requested);
                assert_eq!(restored.simple_mode, !before.simple_mode);
                assert_eq!(restored.profiles.len(), 2);
            }
            assert!(std::fs::read(&paths.secrets_file).unwrap() == before_store);
            assert!(std::fs::read_to_string(hosts).unwrap().lines().any(|d| d == "restore-fixture.test"));
            drop(store_lock);
            drop(reopened);
            assert_eq!(AppManager::new(paths).get_state().startup_vpn_profile, requested);
        }
    }

    #[test]
    fn backup_settings_only_unknown_startup_does_not_lock_a_fresh_install() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let before = std::fs::read(&paths.state_file).ok();
        let accepted = restore_profile_fixture(&manager, serde_json::json!({
            "schema":1, "startup_vpn_profile":"missing"
        })).is_ok();
        let immediately_after = std::fs::read(&paths.state_file).ok();
        drop(manager);
        let reopened = AppManager::new(paths.clone());
        assert!(reopened.require_profile_store_ready().is_ok(), "settings-only restore locked the fresh installation after restart");
        assert!(!accepted, "an unknown explicit startup profile must be rejected");
        assert!(immediately_after == before, "invalid settings-only restore changed state.json");
        assert!(reopened.get_state().startup_vpn_profile.is_empty());
        assert!(!paths.secrets_file.exists());
    }

    #[test]
    fn backup_settings_only_startup_keeps_the_old_choice_on_error_and_accepts_explicit_clear() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        manager.merge_vpn_profiles(vec![
            local_subscription_profile("A","A","192.0.2.1"),
            local_subscription_profile("B","B","192.0.2.2"),
        ], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("A".into()), ..Default::default() }).unwrap();
        let state = std::fs::read(&paths.state_file).unwrap();
        let profiles = std::fs::read(&paths.secrets_file).unwrap();
        let before = manager.get_state();
        let invalid = restore_profile_fixture(&manager, serde_json::json!({
            "schema":1, "startup_vpn_profile":"fixture-not-on-this-device", "simple_mode":!before.simple_mode
        }));
        let error = invalid.err().expect("settings-only restore accepted an unknown startup ID").to_string();
        assert!(error.contains("startup_vpn_profile") && !error.contains("fixture-not-on-this-device"));
        assert_eq!(manager.get_state().startup_vpn_profile, "A");
        assert_eq!(manager.get_state().simple_mode, before.simple_mode);
        assert!(std::fs::read(&paths.state_file).unwrap() == state);
        assert!(std::fs::read(&paths.secrets_file).unwrap() == profiles);
        let valid = restore_profile_fixture(&manager, serde_json::json!({"schema":1,"startup_vpn_profile":"B"})).unwrap();
        assert_eq!(valid.startup_vpn_profile, "B");
        let omitted = restore_profile_fixture(&manager, serde_json::json!({"schema":1})).unwrap();
        assert_eq!(omitted.startup_vpn_profile, "B");
        let clear = restore_profile_fixture(&manager, serde_json::json!({"schema":1,"startup_vpn_profile":""})).unwrap();
        assert!(clear.startup_vpn_profile.is_empty());
        assert!(std::fs::read(&paths.secrets_file).unwrap() == profiles);
        drop(manager);
        let reopened = AppManager::new(paths);
        assert!(reopened.get_state().startup_vpn_profile.is_empty());
        assert_eq!(reopened.get_state().profiles.len(), 2);
    }

    #[test]
    fn backup_profile_restore_rejects_the_whole_batch_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap();
        let before_state = std::fs::read(&paths.state_file).unwrap();
        let before_store = std::fs::read(&paths.secrets_file).unwrap();
        let before = manager.get_state();
        let good = serde_json::json!({"id":"B", "name":"New profile", "kind":"openvpn", "ovpn_config":"client\nremote example.test 443"});
        for (case, field) in [
            ("null field", serde_json::Value::Null),
            ("not an array", serde_json::json!({})),
            ("incomplete entry after valid", serde_json::json!([good, {"name":"incomplete"}])),
            ("null entry", serde_json::json!([null])),
            ("duplicate IDs", serde_json::json!([good, good])),
            ("empty id", serde_json::json!([{"id":" ", "name":"B", "kind":"openvpn", "ovpn_config":"client"}])),
            ("invalid endpoint shape", serde_json::json!([{"id":"B", "name":"B", "kind":"wireguard", "endpoint":42}])),
            ("no usable payload", serde_json::json!([{"id":"B", "name":"B", "kind":"wireguard", "endpoint":null}])),
        ] {
            let payload = serde_json::json!({"schema":1,"notifications":!before.notifications,"profiles":field});
            let restored = if case == "incomplete entry after valid" {
                // Exercise the real public entry point once, without re-encrypting each shape.
                restore_profile_fixture(&manager, payload)
            } else {
                manager.restore_backup_payload(payload)
            };
            let error = restored.err().unwrap_or_else(|| panic!("accepted invalid case: {case}"));
            assert!(error.to_string().contains("profiles"), "{case}: {error}");
            assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), before_store, "{case}");
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), before_state, "{case}");
            assert_eq!(manager.get_state().revision, before.revision, "{case}");
        }
    }

    #[test]
    fn backup_profile_restore_distinguishes_omitted_legacy_and_explicit_empty() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap();
        let before = std::fs::read(&paths.secrets_file).unwrap();
        let prior_id = manager.get_state().profiles[0].id.clone();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some(prior_id.clone()), ..Default::default() }).unwrap();
        let settings_only = manager.restore_backup_payload(serde_json::json!({"schema":1,"notifications":false})).unwrap();
        assert_eq!(settings_only.profiles.len(), 1);
        assert_eq!(settings_only.startup_vpn_profile, prior_id);
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), before);
        let legacy = serde_json::json!({"id":"legacy-B", "name":"Legacy", "kind":"openvpn", "config":"client\nremote example.test 443"});
        let restored = manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[legacy]})).unwrap();
        assert_eq!(restored.profiles[0].id, "legacy-B");
        assert!(restored.startup_vpn_profile.is_empty());
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("legacy-B".into()), ..Default::default() }).unwrap();
        let same = manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[legacy]})).unwrap();
        assert_eq!(same.startup_vpn_profile, "legacy-B");
        let empty = manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[]})).unwrap();
        assert!(empty.profiles.is_empty());
        assert!(empty.startup_vpn_profile.is_empty());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), b"[]");
    }

    #[tokio::test]
    async fn saved_native_profiles_validate_before_mode_and_runtime_effects() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let bad_awg = serde_json::json!({"id":"invalid-awg", "name":"AWG", "kind":"amneziawg",
            "awg_config":"[Interface]\nAddress = 192.0.2.3/32\n# private-fixture-marker\n"});
        let bad_ovpn = serde_json::json!({"id":"invalid-ovpn", "name":"OVPN", "kind":"openvpn",
            "ovpn_config":"client\nremote 192.0.2.1 1194\n<private-fixture-marker>\n"});
        let profiles: Vec<VpnProfileSecret> = serde_json::from_value(serde_json::json!([bad_awg, bad_ovpn])).unwrap();
        write_secrets_file(&paths, &profiles).unwrap();
        let saved = std::fs::read(&paths.secrets_file).unwrap();
        let mgr = AppManager::new(paths.clone());
        for (id, kind) in [("invalid-awg", "AmneziaWG"), ("invalid-ovpn", "OpenVPN")] {
            // Neither fixture can reach a backend in combined mode, even on the
            // old path. Require validation to precede the mode error as well.
            let error = match mgr.prepare_vpn(Some(id), "combined").await {
                Err(e) => e.to_string(),
                Ok(_) => panic!("invalid native profile reached runtime preparation"),
            };
            assert!(error.contains("Saved") && error.contains(kind) && error.contains("invalid"));
            assert!(!error.contains("private-fixture-marker"));
        }
        assert!(!paths.config_dir.join("zhub-awg.conf").exists());
        assert!(!paths.config_dir.join("openvpn.ovpn").exists());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), saved);
        // An invalid replacement must fail before stopping the previous session.
        mgr.mutate_and_persist(|s| {
            s.mode = "vpn".into();
            s.active_profile = Some("previous-fixture".into());
        }).unwrap();
        assert!(mgr.connect_vpn("invalid-awg".into()).await.is_err());
        assert_eq!(mgr.get_state().mode, "vpn");
        assert_eq!(mgr.get_state().active_profile.as_deref(), Some("previous-fixture"));
        assert!(!paths.config_dir.join("zhub-awg.conf").exists());
    }

    #[tokio::test]
    async fn saved_native_openvpn_keeps_original_valid_legacy_bytes_after_restart() {
        for prefix in ["", "\u{feff}"] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let original = format!("{prefix}# legacy note\r\nclient\r\nremote 192.0.2.1 1194\r\n");
            let legacy = serde_json::json!({"profiles":[{"id":"legacy-native", "name":"Legacy", "kind":"openvpn","config":original}]});
            std::fs::write(&paths.state_file, serde_json::to_vec(&legacy).unwrap()).unwrap();
            drop(AppManager::new(paths.clone()));
            let manager = AppManager::new(paths.clone());
            let plan = manager.prepare_vpn(Some("legacy-native"), "vpn").await.expect("prepare only");
            assert_eq!(plan.kind, "openvpn");
            assert!(plan.bytes.as_slice() == original.as_bytes());
            assert!(!paths.config_dir.join("openvpn.ovpn").exists());
        }
    }

    #[test]
    fn state_load_detects_conflicting_store_without_partial_writes() {
        for conflict in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let mut stored = serde_json::json!({"id":"stable-id", "name":"Stable", "kind":"openvpn", "ovpn_config":"client\nremote 192.0.2.1 443"});
            let native = serde_json::to_vec(&serde_json::json!([stored])).unwrap();
            std::fs::write(&paths.secrets_file, &native).unwrap();
            if conflict {
                stored["ovpn_config"] = serde_json::json!("client\nremote 192.0.2.9 443\n# private-fixture-marker");
            }
            let additional = serde_json::json!({"id":"extra", "name":"Other", "kind":"openvpn", "config":"client\nremote 192.0.2.2 443"});
            let state = serde_json::to_vec(&serde_json::json!({"profiles":[additional, stored]})).unwrap();
            std::fs::write(&paths.state_file, &state).unwrap();
            let mgr = AppManager::new(paths.clone());
            if conflict {
                let err = mgr.require_profile_store_ready().expect_err("conflicting payloads share an id").to_string();
                assert!(err.contains("conflict") && !err.contains("private-fixture-marker"));
                assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), native);
                assert_eq!(std::fs::read(&paths.state_file).unwrap(), state);
                assert_eq!(mgr.get_state().profiles.len(), 1);
            } else {
                mgr.require_profile_store_ready().unwrap();
                let profiles = load_secrets_file(&paths).unwrap().unwrap();
                assert_eq!(profiles.len(), 2);
                assert_eq!(profiles.iter().filter(|p| p.id == "stable-id").count(), 1);
            }
        }
    }

    #[test]
    fn state_load_never_replaces_partially_migrated_legacy_profiles() {
        let legacy = serde_json::json!({"id":"legacy-B", "name":"Legacy", "kind":"openvpn", "config":"client\nremote example.test 443"});
        for raw in [
            serde_json::json!([legacy, null]),
            serde_json::json!([legacy, legacy]),
            serde_json::json!({"unexpected":"private-fixture-marker"}),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let (profiles, _) = vpn::import_profiles_report(STORE_TEST_PROFILE, None).unwrap();
            write_secrets_file(&paths, &profiles).unwrap();
            let prior = std::fs::read(&paths.secrets_file).unwrap();
            let state = serde_json::to_vec(&serde_json::json!({"profiles":raw})).unwrap();
            std::fs::write(&paths.state_file, &state).unwrap();
            let manager = AppManager::new(paths.clone());
            assert!(manager.require_profile_store_ready().is_err(), "partial migration was accepted");
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), state);
            assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), prior);
        }
    }

    #[test]
    fn state_load_accepts_native_and_legacy_openvpn_payloads_in_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let native = serde_json::json!({"id":"native", "name":"Current", "kind":"openvpn","ovpn_config":"client\nremote 192.0.2.1 443"});
        let legacy = serde_json::json!({"id":"legacy", "name":"Legacy", "kind":"openvpn","config":"client\nremote 192.0.2.2 443"});
        let raw = serde_json::to_vec(&serde_json::json!({"profiles":[native, legacy]})).unwrap();
        std::fs::write(&paths.state_file, raw).unwrap();
        AppManager::new(paths.clone()).require_profile_store_ready().unwrap();
        let migrated = load_secrets_file(&paths).unwrap().unwrap();
        assert_eq!(migrated.len(), 2);
        assert!(migrated[0].ovpn_config.as_deref().unwrap().contains("192.0.2.1"));
        assert!(migrated[1].ovpn_config.as_deref().unwrap().contains("192.0.2.2"));
    }

    #[test]
    fn state_load_accepts_utf8_bom_on_legacy_windows_settings() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(&paths.state_file, b"\xef\xbb\xbf{\"auto\":false,\"notifications\":false}").unwrap();
        let (loaded, _, _) = load_initial_state(&paths).expect("UTF-8 BOM from Windows editor");
        assert!(!loaded.auto_check);
        assert!(!loaded.notifications);
    }

    #[test]
    fn state_load_invalid_data_preserves_both_stores_and_requires_restart() {
        for (invalid, reason) in [
            (br#"{"local-fixture-private-marker":"#.as_slice(), "invalid"),
            (b"[1,2]".as_slice(), "object"),
            (b"\xff\xfe".as_slice(), "invalid"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let (profiles, _) = vpn::import_profiles_report(STORE_TEST_PROFILE, None).unwrap();
            write_secrets_file(&paths, &profiles).unwrap();
            let original_store = std::fs::read(&paths.secrets_file).unwrap();
            std::fs::write(&paths.state_file, invalid).unwrap();

            let manager = AppManager::new(paths.clone());
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), invalid, "existing state overwritten");
            assert_eq!(manager.get_state().profiles.len(), 1);
            let error = manager.require_profile_store_ready().expect_err("must be read-only").to_string();
            assert!(error.contains("state.json") && error.contains(reason) && !error.contains("private-marker"));
            assert!(manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).is_err());
            assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), original_store);

            // External repair must not authorize stale in-memory defaults to overwrite it.
            let fixed = br#"{"notifications":false}"#;
            std::fs::write(&paths.state_file, fixed).unwrap();
            assert!(manager.mutate_and_persist(|s| s.notifications = true).is_err());
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), fixed);
            drop(manager);
            let restarted = AppManager::new(paths);
            restarted.require_profile_store_ready().unwrap();
            assert!(!restarted.get_state().notifications);
            assert_eq!(restarted.get_state().profiles.len(), 1);
        }
    }

    #[test]
    fn state_load_reports_independent_read_and_profile_errors_together() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.state_file).unwrap();
        std::fs::write(&paths.secrets_file, b"not-json").unwrap();
        let manager = AppManager::new(paths.clone());
        let error = manager.require_profile_store_ready().expect_err("both stores invalid").to_string();
        assert!(error.contains("state.json") && error.contains("read") && error.contains("secrets.json"));
        assert!(paths.state_file.is_dir());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), b"not-json");
    }

    #[test]
    fn profile_store_rejects_duplicate_ids_and_invalid_connection_shapes_on_startup() {
        let good = serde_json::json!({"id":"same-id", "name":"existing", "kind":"openvpn", "ovpn_config":"client"});
        let second = serde_json::json!({"id":"same-id", "name":"private-marker", "kind":"openvpn", "ovpn_config":"client"});
        let malformed = serde_json::json!({"id":"B", "name":"private-marker", "kind":"wireguard", "endpoint":42});
        for entries in [serde_json::json!([good, second]), serde_json::json!([good, malformed])] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let original_store = serde_json::to_vec_pretty(&entries).unwrap();
            let original_settings = br#"{"startup_vpn_profile":"same-id"}"#;
            std::fs::write(&paths.secrets_file, &original_store).unwrap();
            std::fs::write(&paths.state_file, original_settings).unwrap();
            let manager = AppManager::new(paths.clone());
            assert!(manager.get_state().history.iter().any(|e| !e.ok && e.detail.contains("secrets.json")));
            let error = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).err()
                .expect("must not replace structurally invalid store").to_string();
            assert!(error.contains("invalid") && error.contains("secrets.json"));
            assert!(!error.contains("private-marker"));
            assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), original_store);
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), original_settings);
        }
    }

    #[test]
    fn profile_store_accepts_unique_modern_and_legacy_records_without_rewriting() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let data = br#"[
            {"id":"A","name":"modern","kind":"openvpn","ovpn_config":"client"},
            {"id":"B","name":"legacy","kind":"openvpn","config":"client"}
        ]"#;
        std::fs::write(&paths.secrets_file, data).unwrap();
        let manager = AppManager::new(paths.clone());
        assert!(manager.require_profile_store_ready().is_ok());
        let profiles = manager.secrets.read().unwrap();
        assert_eq!(profiles.len(), 2);
        assert!(profiles.iter().all(|p| p.ovpn_config.as_deref() == Some("client")));
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), data);
    }

    #[test]
    fn oversized_import_does_not_limit_or_partially_replace_a_large_existing_store() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let existing: Vec<_> = (0..1001).map(|i| test_awg_native_profile(&format!("existing-{i}"))).collect();
        write_secrets_file(&paths, &existing).unwrap();
        let manager = AppManager::new(paths.clone());
        assert_eq!(manager.get_state().profiles.len(), 1001);
        let before = std::fs::read(&paths.secrets_file).unwrap();
        let node = serde_json::json!({"type":"socks","tag":"new","server":"192.0.2.1","server_port":1080});
        let document = serde_json::to_string(&vec![node; 1001]).unwrap();
        assert!(manager.import_vpn_profiles(document, None).is_err());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), before);
        assert!(manager.secrets.read().unwrap().iter().eq(&existing));
        assert_eq!(AppManager::new(paths).get_state().profiles.len(), 1001);
    }

    #[test]
    fn profile_store_missing_allows_first_import() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        assert_eq!(manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().added, 1);
        assert_eq!(AppManager::new(paths).get_state().profiles.len(), 1);
    }

    #[test]
    fn profile_store_invalid_preserves_original_and_legacy_until_restart() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let broken = br#"[{"id":"local-fixture","name":"#;
        let old_profile = crate::warp::build_warp_wireguard_profile(
            "test-private".into(), "test-peer".into(), vec!["192.0.2.1/32".into()], None, None,
        );
        let legacy = serde_json::to_vec(&serde_json::json!({"profiles":[old_profile]})).unwrap();
        std::fs::write(&paths.secrets_file, broken).unwrap();
        std::fs::write(&paths.state_file, &legacy).unwrap();
        let manager = AppManager::new(paths.clone());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), broken);
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), legacy);
        let err = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).err().expect("must protect existing VPN store");
        assert!(err.to_string().contains("invalid"), "{err}");
        assert!(err.to_string().contains("restart"));
        assert!(manager.get_state().history.iter().any(|e| !e.ok && e.detail.contains("secrets.json")));
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), broken);
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), legacy);
        // Repair is deliberate: this stale manager must never overwrite the newly restored file.
        std::fs::write(&paths.secrets_file, b"[]").unwrap();
        assert!(manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).is_err());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), b"[]");
        drop(manager);
        let restarted = AppManager::new(paths);
        assert_eq!(restarted.get_state().profiles.len(), 1);
        assert_eq!(restarted.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().added, 1);
    }

    #[test]
    fn profile_store_missing_with_saved_references_keeps_state_and_does_not_create_store() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let state = br#"{"startup_vpn_profile":"previous-id","combined_profile":"previous-id"}"#;
        std::fs::write(&paths.state_file, state).unwrap();
        let manager = AppManager::new(paths.clone());
        let err = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .err().expect("must not replace a missing store with a fresh one");
        assert!(err.to_string().contains("missing"), "{err}");
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), state);
        assert!(!paths.secrets_file.exists());
    }

    #[tokio::test]
    async fn profile_store_read_only_blocks_settings_backup_and_smart_import_early() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(&paths.secrets_file, b"not-json").unwrap();
        let manager = AppManager::new(paths);
        let before = manager.get_state();
        let settings = manager.update_settings(SettingsPatch {
            notifications: Some(!before.notifications),
            ..Default::default()
        });
        assert!(settings.is_err());
        assert_eq!(manager.get_state().notifications, before.notifications);
        assert!(manager.mutate_and_persist(|s| s.notifications = !s.notifications).is_err());
        assert_eq!(manager.get_state().revision, before.revision);
        // No network endpoint or credentials are passed to either check.
        let error = manager.export_encrypted_backup("local-test-only".into()).err()
            .expect("must not export an incomplete backup");
        assert!(error.to_string().contains("secrets.json"));
        let error = manager.import_vpn_smart(String::new(), None).await.err()
            .expect("must preflight the local store before processing smart input");
        assert!(error.to_string().contains("secrets.json"));
    }

    #[test]
    fn profile_store_read_error_is_not_an_empty_install() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.secrets_file).unwrap();
        let manager = AppManager::new(paths.clone());
        // Remove the unusable entry so a write would normally succeed.
        std::fs::remove_dir(&paths.secrets_file).unwrap();
        let err = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).err().expect("must protect existing VPN store");
        assert!(err.to_string().contains("read"), "{err}");
        assert!(!paths.secrets_file.exists());
    }

    #[test]
    fn studio_preview_then_local_import_preserves_existing_session_and_policy() {
        // Entirely synthetic profile-store transaction: no runtime starts or
        // network calls. "vpn" represents an explicitly constructed state.
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let id = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .unwrap().state.profiles[0].id.clone();
        {
            let mut state = manager.state.write().unwrap();
            state.mode = "vpn".into();
            state.active_profile = Some(id.clone());
            state.combined_profile = Some(id.clone());
            state.startup_vpn_profile = id.clone();
            state.combined_default_route = "vpn".into();
            state.combined_rules = vec![AppRouteRule {
                process: "fixture.exe".into(), route: "direct".into(),
            }];
            state.domain_rules = vec![DomainRouteRule {
                domain_suffix: "example.test".into(), route: "vpn".into(), source: "manual".into(),
            }];
        }
        let before = manager.get_state();
        let old_secret_bytes = std::fs::read(&paths.secrets_file).unwrap();
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let peer = base64::engine::general_purpose::STANDARD.encode([8u8; 32]);
        let config = format!("[Interface]\nPrivateKey = {key}\nAddress = 192.0.2.3/32\nMTU = 1380\n[Peer]\nPublicKey = {peer}\nEndpoint = 192.0.2.9:51820\nAllowedIPs = 192.0.2.0/24\n");
        let preview = vpn::preview_local_vpn_profile(&config).unwrap();
        assert_eq!(preview.route_count, 1);
        assert!(!preview.default_ipv4 && !preview.default_ipv6);
        assert_eq!(manager.get_state().revision, before.revision);
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), old_secret_bytes);
        let saved = manager.import_vpn_profiles(config, Some("Studio fixture".into())).unwrap();
        assert_eq!(saved.added, 1);
        assert!(saved.rejected.is_empty());
        assert_eq!(saved.state.profiles.len(), 2);
        assert_eq!(saved.state.mode, before.mode);
        assert_eq!(saved.state.active_profile, before.active_profile);
        assert_eq!(saved.state.combined_profile, before.combined_profile);
        assert_eq!(saved.state.startup_vpn_profile, before.startup_vpn_profile);
        assert_eq!(saved.state.combined_default_route, before.combined_default_route);
        assert_eq!(serde_json::to_value(&saved.state.combined_rules).unwrap(),
                   serde_json::to_value(&before.combined_rules).unwrap());
        assert_eq!(serde_json::to_value(&saved.state.domain_rules).unwrap(),
                   serde_json::to_value(&before.domain_rules).unwrap());
        let stored = load_secrets_file(&paths).unwrap().unwrap();
        let new_profile = stored.iter().find(|p| p.name == "Studio fixture").unwrap();
        let endpoint = new_profile.endpoint.as_ref().unwrap();
        assert_eq!(endpoint["peers"][0]["allowed_ips"], serde_json::json!(["192.0.2.0/24"]));
        assert_eq!(endpoint["mtu"], 1380);
        // No key values are exposed in the public state.
        let public = serde_json::to_string(&saved.state).unwrap();
        assert!(!public.contains(&key) && !public.contains(&peer));
        assert!(manager.running_vpn.try_read().unwrap().is_none());
    }

    #[test]
    fn warp_preflight_keeps_supported_formats_and_explicit_masque_consent() {
        assert_eq!(validate_warp_profile_format(None).unwrap(), None);
        for (input, canonical) in [
            (" WireGuard ", "wireguard"), ("AmneziaWG", "amneziawg"),
            ("amneziawg_native", "amneziawg_native"), ("masque-accepted", "masque-accepted"),
        ] {
            assert_eq!(validate_warp_profile_format(Some(input)).unwrap(), Some(canonical));
        }
    }

    #[tokio::test]
    async fn warp_preflight_rejects_unknown_format_before_registration() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        // Keep a second guard in place even if format checking regresses: this test must never register.
        std::fs::write(&paths.secrets_file, b"not-json").unwrap();
        let manager = AppManager::new(paths.clone());
        for format in ["masque", "masque-accepted ", "MASQUE-ACCEPTED", "unknown", ""] {
            let error = manager.generate_warp_profile(Some(format), None).await.err().expect("invalid format");
            assert!(matches!(error, ZhubError::Validation { ref field, .. } if field == "format"),
                "wrong error for invalid format: {error}");
        }
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), b"not-json");
        assert!(!paths.config_dir.join("masque-pending.json").exists());
    }

    #[tokio::test]
    async fn warp_generation_preserves_named_import_and_selected_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let mut imported = crate::warp::build_warp_wireguard_profile(
            "test-private".into(), "test-peer".into(), vec!["192.0.2.1/32".into()], None, None,
        );
        imported.id = "import-id".into();
        imported.source_group = None;
        let mut generated = imported.clone();
        generated.id = "warp-0123abcd".into();
        generated.source_group = Some("Cloudflare WARP".into());
        {
            let mut state = mgr.state.write().unwrap();
            state.profiles.push(imported.to_summary(None));
            state.combined_profile = Some(imported.id.clone());
            state.startup_vpn_profile = imported.id.clone();
        }
        mgr.secrets.write().unwrap().push(imported);
        let state = mgr.store_generated_warp_profile(generated.clone()).unwrap();
        assert_eq!(state.profiles.len(), 2);
        assert!(state.profiles.iter().any(|p| p.id == "import-id"));
        assert_eq!(state.combined_profile.as_deref(), Some("import-id"));
        assert_eq!(state.startup_vpn_profile, "import-id");
        let persisted = load_secrets_file(&mgr.paths).unwrap().unwrap();
        assert_eq!(persisted.len(), 2);
        assert_eq!(persisted[0].id, "import-id");
        assert_eq!(persisted[1].id, generated.id);
        assert_eq!(persisted[1].name, "Cloudflare WARP (2)");

        // Regeneration while a previous generated profile is selected must
        // leave its tunnel and saved startup selection alone.
        {
            let mut state = mgr.state.write().unwrap();
            state.mode = "vpn".into();
            state.active_profile = Some(generated.id.clone());
            state.combined_profile = state.active_profile.clone();
            state.startup_vpn_profile = generated.id.clone();
        }
        let mut another = generated.clone();
        another.id = "warp-0123abce".into();
        let state = mgr.store_generated_warp_profile(another.clone()).unwrap();
        assert_eq!(state.profiles.len(), 3);
        assert_eq!(state.profiles.last().unwrap().name, "Cloudflare WARP (3)");
        assert_eq!(state.mode, "vpn");
        assert_eq!(state.active_profile.as_deref(), Some(generated.id.as_str()));
        assert_eq!(state.combined_profile, state.active_profile);
        assert_eq!(state.startup_vpn_profile, generated.id);

        assert!(mgr.store_generated_warp_profile(another).is_err());
        assert_eq!(load_secrets_file(&mgr.paths).unwrap().unwrap().len(), 3);
        assert_eq!(mgr.get_state().profiles.len(), 3);
    }

    #[tokio::test]
    async fn warp_amneziawg_profile_supports_combined_split_routing_and_relay() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let profile = crate::warp::build_warp_amneziawg_singbox_profile(
            "AAAA".to_string(),
            "BBBB".to_string(),
            vec!["172.16.0.2/32".to_string()],
            Some(vec![1, 2, 3]),
            "127.0.0.1:2408",
        );
        let id = profile.id.clone();
        let summary = profile.to_summary(None);
        {
            let mut st = mgr.state.write().unwrap();
            st.profiles = vec![summary];
            st.combined_default_route = "zapret".to_string();
            st.combined_rules = vec![AppRouteRule {
                process: "discord.exe".to_string(),
                route: "vpn".to_string(),
            }];
            st.domain_rules = vec![DomainRouteRule {
                domain_suffix: "usher.ttvnw.net".to_string(),
                route: "vpn".to_string(),
                source: "manual".to_string(),
            }];
        }
        *mgr.secrets.write().unwrap() = vec![profile];

        let started = mgr.prepare_vpn(Some(&id), "combined").await.expect("prepare combined WARP AWG");
        assert!(started._warp_relay.is_some());
        let cfg: serde_json::Value = serde_json::from_slice(&started.bytes).unwrap();
        assert_eq!(cfg.pointer("/endpoints/0/peers/0/address").and_then(|v| v.as_str()), Some("127.0.0.1"));
        let port = cfg.pointer("/endpoints/0/peers/0/port").and_then(|v| v.as_u64()).unwrap();
        assert_ne!(port, 2408);
        let excluded = cfg
            .pointer("/inbounds/1/route_exclude_address")
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(excluded.iter().any(|v| v.as_str() == Some("127.0.0.1/32")));
    }

    #[tokio::test]
    async fn geo_bypass_modes_do_not_auto_enable_twitch_when_services_empty() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));

        let after_vpn = mgr
            .set_twitch_1080p_mode("vpn".to_string(), None, Some(Vec::new()))
            .await
            .expect("select vpn with empty services");
        assert_eq!(after_vpn.game_settings.twitch_1080p_mode, "vpn");
        assert!(after_vpn.game_settings.geo_services.is_empty());
        assert!(
            !after_vpn
                .domain_rules
                .iter()
                .any(|r| r.source == crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE)
        );
        assert!(after_vpn.game_settings.twitch_sni_active_ip.is_none());

        let after_sni = mgr
            .set_twitch_1080p_mode("sni_proxy".to_string(), None, Some(Vec::new()))
            .await
            .expect("select sni_proxy with empty services");
        assert_eq!(after_sni.game_settings.twitch_1080p_mode, "sni_proxy");
        assert!(after_sni.game_settings.geo_services.is_empty());
        assert!(
            !after_sni
                .domain_rules
                .iter()
                .any(|r| r.source == crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE)
        );
        assert!(after_sni.game_settings.twitch_sni_active_ip.is_none());
        assert!(after_sni.game_settings.twitch_sni_last_ms.is_none());
    }
}

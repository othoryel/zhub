use super::*;

pub(super) const SITE_RECHECK_SECS: u64 = 60;
pub(super) const AUTO_FIX_COOLDOWN_SECS: u64 = 30 * 60;
pub(super) const AUTO_FIX_RECHECK_SECS: u64 = 6 * 60 * 60;
pub(super) const MAX_WATCHLIST_ENTRIES: usize = 128;

pub(super) fn site_next_check_at(now: u64, check_interval_minutes: u32, accelerated: bool) -> u64 {
    let delay = if accelerated {
        SITE_RECHECK_SECS
    } else {
        u64::from(check_interval_minutes.max(1)) * 60
    };
    now.saturating_add(delay)
}

pub(super) fn normalize_domain_value(raw: &str) -> Option<String> {
    crate::combined::normalize_domain_suffix(raw)
}

pub(super) fn normalize_route_value(raw: Option<&str>) -> Option<Option<String>> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Some(None),
        Some(route) => {
            let route = route.to_ascii_lowercase();
            matches!(route.as_str(), "zapret" | "vpn" | "direct").then_some(Some(route))
        }
    }
}

pub(super) fn normalize_watch_entry(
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

pub(super) fn normalize_watchlist(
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

pub(super) fn normalize_watchlist_lenient(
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

pub(super) fn watch_entry_domain(entry: &WatchEntry, catalog_items: &[ServiceCatalogItem]) -> String {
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

pub(super) fn normalize_site_fix_decisions(decisions: Vec<SiteFixDecision>) -> Vec<SiteFixDecision> {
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

pub(super) fn normalize_domain_rules(rules: Vec<DomainRouteRule>) -> Vec<DomainRouteRule> {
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


pub(super) fn auto_fix_profile_suitable(kind: &str) -> bool {
    !matches!(kind.to_ascii_lowercase().as_str(), "openvpn" | "amneziawg")
}

pub(super) fn choose_auto_fix_profile_id(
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

pub(super) fn auto_fix_retry_delay(retry_count: u32) -> u64 {
    match retry_count {
        0 | 1 => 60,
        2 => 300,
        3 => 900,
        4 => 1_800,
        _ => 3_600,
    }
}

pub(super) fn mark_auto_fix_vpn_disconnected(mut decision: SiteFixDecision, now: u64) -> SiteFixDecision {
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

pub(super) fn mark_auto_fix_vpn_disconnected_in_state(state: &mut AppState, now: u64) {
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
pub(super) struct AutoFixTarget {
    pub(super) watch_id: String,
    pub(super) domain: String,
    pub(super) item: ServiceCatalogItem,
    pub(super) decision: SiteFixDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AutoFixDesiredRoute {
    Zapret,
    Vpn,
    Default,
}

#[derive(Debug, Clone, Default)]
pub(super) struct AutoFixRoutePhase {
    pub(super) verified: Vec<String>,
    pub(super) pinned: Vec<String>,
    pub(super) error: Option<String>,
}

pub(super) fn auto_fix_outcome(decision: &SiteFixDecision, status: &str, reason: &str) -> SiteFixOutcome {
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

pub(super) fn site_results_reachable(results: &[ProbeResult]) -> bool {
    !results.is_empty()
        && results
            .iter()
            .all(|result| result.ok || probe::probe_is_plain_http_error(result))
}

pub(super) fn auto_fix_decision_for_entry(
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

pub(super) fn auto_fix_target_for_decision(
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

pub(super) fn collect_auto_fix_targets(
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

pub(super) fn mark_auto_fix_fixed(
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

pub(super) fn mark_auto_fix_cooldown(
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

pub(super) fn vpn_startup_mode(state: &AppState, boot_id: &str) -> Option<&'static str> {
    if state.mode != "off" || state.startup_vpn_profile.is_empty()
        || normalize_boot_suppression(state.boot_suppression.clone(), boot_id).is_some()
    {
        return None;
    }
    Some(if state.zapret_on_boot { "combined" } else { "vpn" })
}

pub(super) fn normalize_site_state(state: &mut AppState) {
    catalog::sync_user_services(state);
    state.watchlist =
        normalize_watchlist_lenient(std::mem::take(&mut state.watchlist), &state.catalog);
    state.site_fix_decisions =
        normalize_site_fix_decisions(std::mem::take(&mut state.site_fix_decisions));
    state.domain_rules = normalize_domain_rules(std::mem::take(&mut state.domain_rules));
}

pub(super) struct SiteObservation {
    pub(super) watch_id: String,
    pub(super) domain: String,
    pub(super) results: Vec<ProbeResult>,
    pub(super) control: ProbeResult,
}

pub(super) fn apply_site_observations(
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

pub(super) fn should_run_scheduled_failover(st: &AppState, auto_fix_acted: bool) -> bool {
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


use super::*;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "snake_case")]
pub(super) struct PersistedState {
    pub(super) revision: u64,
    pub(super) mode: String,
    #[serde(default = "default_zapret_engine_str")]
    pub(super) zapret_engine: String,
    pub(super) auto_check: bool,
    pub(super) check_interval_minutes: u32,
    pub(super) auto_strategy: bool,
    pub(super) notifications: bool,
    pub(super) simple_mode: bool,
    #[serde(default)]
    pub(super) autostart: bool,
    #[serde(default = "default_true")]
    pub(super) zapret_on_boot: bool,
    #[serde(default)]
    pub(super) startup_vpn_profile: String,
    #[serde(default)]
    pub(super) site_hosts: HashMap<String, Vec<String>>,
    #[serde(default = "default_true")]
    pub(super) auto_fix_sites: bool,
    #[serde(default)]
    pub(super) boot_suppression: Option<BootSuppression>,
    #[serde(default)]
    pub(super) boot_rise_done_boot_id: Option<String>,
    #[serde(default)]
    pub(super) boot_report: Option<BootReport>,
    #[serde(default)]
    pub(super) subscriptions: HashMap<String, SubscriptionMeta>,
    #[serde(default)]
    pub(super) start_minimized: bool,
    #[serde(default = "default_true")]
    pub(super) close_to_tray: bool,
    #[serde(default)]
    pub(super) minimize_to_tray: bool,
    pub(super) next_check_at: Option<u64>,
    pub(super) checked_at: Option<u64>,
    pub(super) active_strategy: String,
    pub(super) monitored_services: Vec<String>,
    pub(super) favorite_services: Vec<String>,
    pub(super) favorite_strategies: Vec<String>,
    #[serde(default)]
    pub(super) favorite_profiles: Vec<String>,
    pub(super) custom_domains: Vec<String>,
    #[serde(default)]
    pub(super) watchlist: Vec<WatchEntry>,
    #[serde(default)]
    pub(super) site_fix_decisions: Vec<SiteFixDecision>,
    #[serde(default)]
    pub(super) domain_rules: Vec<DomainRouteRule>,
    pub(super) results: HashMap<String, Vec<ProbeResult>>,
    pub(super) ratings: HashMap<String, StrategyRating>,
    pub(super) active_profile: Option<String>,
    pub(super) profile_pings: HashMap<String, PingResult>,
    pub(super) rules: Vec<AppRouteRule>,
    pub(super) default_route: String,
    #[serde(default)]
    pub(super) combined_rules: Vec<AppRouteRule>,
    #[serde(default = "default_combined_route")]
    pub(super) combined_default_route: String,
    #[serde(default)]
    pub(super) combined_profile: Option<String>,
    pub(super) last_mode: String,
    pub(super) unified_routes: bool,
    pub(super) history: Vec<HistoryEntry>,
    #[serde(default)]
    pub(super) stability_history: Vec<StabilitySample>,
    pub(super) updates: UpdateStatus,
    pub(super) ui_prefs: UiPrefs,
    #[serde(default)]
    pub(super) game_settings: GameSettings,
    #[serde(default)]
    pub(super) tg_proxy: TgProxySettings,
}

impl PersistedState {
    pub(super) fn from_app_state(state: &AppState) -> Self {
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
            favorite_profiles: state.favorite_profiles.clone(),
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


pub(super) struct ManagerApplier<'a> {
    pub(super) manager: &'a AppManager,
    pub(super) attempted: std::sync::atomic::AtomicBool,
    pub(super) active_config: Option<(String, String)>,
    pub(super) game_settings: GameSettings,
    pub(super) hoisted_install: Option<(bool, bool)>,
}

#[async_trait::async_trait]
impl<'a> StrategyApplier for ManagerApplier<'a> {
    fn scan_proxy(&self) -> Option<String> { self.manager.scan_proxy() }
    async fn apply_strategy(&self, strategy_id: &str) -> ZhubResult<()> {
        self.attempted.store(true, std::sync::atomic::Ordering::Relaxed);
        // An automatic trial must test and restore the user's live settings
        // whenever the engine selects the previous strategy by ID.
        if let Some((id, raw)) = &self.active_config {
            if id == strategy_id {
                return self.manager.apply_strategy_text(
                    strategy_id, &self.game_settings, self.hoisted_install, raw.clone(),
                ).await;
            }
        }
        self.manager
            .apply_strategy_prepared(strategy_id, &self.game_settings, self.hoisted_install)
            .await
    }

    async fn stop_zapret(&self) -> ZhubResult<()> {
        self.manager.stop_zapret_internal().await
    }
}

pub(super) fn dedup_strings(items: Vec<String>) -> Vec<String> {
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

pub(super) fn validate_warp_profile_format(input: Option<&str>) -> ZhubResult<Option<&'static str>> {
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

pub(super) fn load_secrets_file(paths: &AppPaths) -> ZhubResult<Option<Vec<VpnProfileSecret>>> {
    match std::fs::read(&paths.secrets_file) {
        Ok(bytes) => {
            let entries: serde_json::Value = serde_json::from_slice(&bytes)?;
            Ok(Some(parse_backup_profiles(&entries)?))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

pub(super) fn rollback_profile_settings(path: &std::path::Path, previous: Option<&[u8]>, written: &[u8]) -> ZhubResult<()> {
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

pub(super) fn write_secrets_file(paths: &AppPaths, secrets: &[VpnProfileSecret]) -> ZhubResult<()> {
    let bytes = serde_json::to_vec_pretty(secrets)?;
    platform::atomic_write_bytes(&paths.secrets_file, &bytes, true)
}

pub(super) fn has_unresolved_profile_refs(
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

pub(super) fn parse_backup_profiles(raw: &serde_json::Value) -> ZhubResult<Vec<VpnProfileSecret>> {
    let entries = raw.as_array()
        .ok_or_else(|| ZhubError::validation("profiles", "expected a list of profiles"))?;
    let mut result = Vec::with_capacity(entries.len());
    let mut ids = HashSet::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        // Do not include raw fields in validation errors: they may contain credentials.
        let invalid = |reason: &str| ZhubError::validation("profiles", format!("entry {}: {reason}", index + 1));
        let fields = entry.as_object().cloned().ok_or_else(|| invalid("expected an object"))?;
        if fields.get("kind").and_then(|v| v.as_str()).is_some_and(|k| k.eq_ignore_ascii_case("openvpn")) {
            continue;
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
            && !profile.awg_config.as_deref().is_some_and(|s| !s.trim().is_empty())
        {
            return Err(invalid("missing profile connection data"));
        }
        crate::vpn::validate_backup_profile_security(&profile)
            .map_err(|_| invalid("disallowed or invalid profile security settings"))?;
        result.push(profile);
    }
    Ok(result)
}

pub(super) fn merge_legacy_rules(state: &mut AppState) {
    if state.combined_rules.is_empty() && !state.rules.is_empty() {
        state.combined_default_route.clone_from(&state.default_route);
    }
    for old in &state.rules {
        let trimmed = old.process.trim();
        if crate::combined::is_protected_process(trimmed) {
            continue;
        }
        let foreign_abs = if cfg!(target_os = "linux") {
            crate::vpn::is_windows_abs_path(trimmed)
        } else {
            trimmed.starts_with('/')
        };
        if foreign_abs {
            continue;
        }
        if matches!(old.route.as_str(),"vpn" | "direct") && !state.combined_rules.iter().any(|r| {
            if cfg!(windows) { r.process.replace('/', "\\").eq_ignore_ascii_case(&old.process.replace('/', "\\")) }
            else { r.process == old.process }
        }) {
            state.combined_rules.push(old.clone());
        }
    }
}

pub(super) type LoadedState = (AppState, Vec<VpnProfileSecret>, HashMap<String, PingResult>);

pub(super) fn load_initial_state(paths: &AppPaths) -> Result<LoadedState, &'static str> {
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
        .get("favorite_profiles")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
    {
        state.favorite_profiles = dedup_strings(v);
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
        state.rules = v
            .into_iter()
            .filter(|r| !crate::combined::is_protected_process(&r.process))
            .collect();
    }
    if let Some(rules) = obj.get("combined_rules").and_then(|v| {
        serde_json::from_value::<Vec<AppRouteRule>>(v.clone()).ok()
    }) {
        // Preserve invalid legacy entries for editing, except protected ZHub processes
        // which are always routed directly and must never block session startup.
        state.combined_rules = rules
            .into_iter()
            .filter(|r| !crate::combined::is_protected_process(&r.process))
            .collect();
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
pub(super) fn render_strategy_config(cfg: &ZapretConfig, paths: &AppPaths) -> ZhubResult<String> {
    if cfg!(windows) {
        zapret_config::render_linux_config(cfg, "/opt/zapret")
    } else {
        zapret_config::render_linux_config(cfg, &paths.zapret_dir.to_string_lossy())
    }
}



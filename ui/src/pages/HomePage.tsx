import { isGeneratedWarp, warpStatus } from '../utils/warpStatus';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUpRight,
  ChevronRight,
  Compass,
  Globe,
  Info,
  Plus,
  RefreshCw,
  RotateCcw,
  Send,
  Shield,
  SlidersHorizontal,
  X,
  Zap,
} from 'lucide-react';
import { api, openExternalUrl } from '../api';
import { PowerDial } from '../components/PowerDial';
import { ScanMonitor } from '../components/ScanMonitor';
import { Select, type SelectOption } from '../components/Select';
import { TrafficBar } from '../components/TrafficBar';
import { VpnServerMenu } from '../components/VpnServerMenu';
import { ZapretBanner } from '../components/ZapretBanner';
import {
  Button,
  PageHeader,
  SectionCard,
  StatusBadge,
  Switch,
  Tooltip,
} from '../components/ui';
import {
  formatCountdown,
  formatInterval,
  formatRelativeTime,
  t,
  type ResolvedLang,
} from '../i18n';
import { useZhubStore } from '../store';
import type { AppState, ProbeResult } from '../types';
import {
  isRedirectProbe,
  summarizeServiceProbes,
  type ServiceHealthKind,
} from '../utils/probeHealth';
import { acceptsCombined, type HomeMode } from '../utils/routing';

export { StartupOptions } from '../components/StartupOptions';

function autoCheckDisabledLabel(lang: ResolvedLang): string {
  return lang === 'ru' ? 'Выключена' : 'Disabled';
}

function allServicesLabel(lang: ResolvedLang): string {
  return lang === 'ru' ? 'Все сервисы' : 'All services';
}

function ispRedirectLabel(lang: ResolvedLang): string {
  return lang === 'ru' ? 'Редирект ISP' : 'ISP redirect';
}

function formatSentenceLabel(raw: string): string {
  const cleaned = raw.trim().replace(/[_-]+/g, ' ');
  if (!cleaned) return '';
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1).toLowerCase();
}

const PREFERRED_MODE_KEY = 'zhub.preferred_mode';

function readPreferredMode(): HomeMode | null {
  try {
    const mode = window.localStorage.getItem(PREFERRED_MODE_KEY);
    return mode === 'combined' || mode === 'vpn' || mode === 'zapret' ? mode : null;
  } catch {
    return null;
  }
}

export function HomePage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const setPage = useZhubStore((s) => s.setPage);
  const setSettingsTab = useZhubStore((s) => s.setSettingsTab);
  const setMode = useZhubStore((s) => s.setMode);
  const connectVpn = useZhubStore((s) => s.connectVpn);
  const showToast = useZhubStore((s) => s.showToast);
  const updateSettings = useZhubStore((s) => s.updateSettings);
  const runCheck = useZhubStore((s) => s.runCheck);
  const runFailover = useZhubStore((s) => s.runFailover);
  const cancelScan = useZhubStore((s) => s.cancelScan);
  const undoStrategy = useZhubStore((s) => s.undoStrategy);
  const toggleTgProxy = useZhubStore((s) => s.toggleTgProxy);

  const chosenMode = useZhubStore((s) => s.homeTab);
  const setViewTab = useZhubStore((s) => s.selectHomeTab);
  const connectCombined = useZhubStore((s) => s.connectCombined);
  const selectedCombined = useZhubStore((s) => s.combinedChoice);
  const selectCombinedProfile = useZhubStore((s) => s.selectCombinedProfile);
  const applyState = useZhubStore((s) => s.applyState);

  const [selectedVpnId, setSelectedVpnId] = useState<string>('');
  const [switchingMode, setSwitchingMode] = useState(false);
  const [togglingTg, setTogglingTg] = useState(false);
  const [checking, setChecking] = useState(false);
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());
  const profileRefreshInFlight = useRef<Promise<void> | null>(null);
  const profileRefreshSequence = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const synchronizeProfileSelection = useCallback((next: AppState) => {
    const profiles = next.profiles ?? [];
    const ids = new Set(profiles.map((profile) => profile.id));
    const currentChoice = useZhubStore.getState().combinedChoice;
    const active = (next.mode === 'vpn' || next.mode === 'combined') && ids.has(next.active_profile ?? '')
      ? next.active_profile
      : null;
    const fallback = [
      active,
      ids.has(currentChoice) ? currentChoice : null,
      ids.has(next.combined_profile ?? '') ? next.combined_profile : null,
      profiles.find((profile) => acceptsCombined(profile.kind, profile.native_only))?.id,
      profiles[0]?.id,
    ].find((id): id is string => Boolean(id && ids.has(id)));

    if (currentChoice !== (fallback ?? '')) {
      selectCombinedProfile(fallback ?? '');
    }
    setSelectedVpnId(fallback ?? '');
  }, [selectCombinedProfile]);

  const refreshVpnProfiles = useCallback(async () => {
    if (profileRefreshInFlight.current) return profileRefreshInFlight.current;
    const sequence = ++profileRefreshSequence.current;
    const task = (async () => {
      try {
        const latest = await api.getState();
        if (!mountedRef.current) return;
        applyState(latest);
        // Always synchronize from the accepted store snapshot so a rejected
        // Linux daemon/local revision mismatch cannot overwrite selection.
        const accepted = useZhubStore.getState().state;
        if (accepted) synchronizeProfileSelection(accepted);
      } catch {
        // Keep the last known list when the daemon is briefly unavailable.
      } finally {
        if (profileRefreshSequence.current === sequence) {
          profileRefreshInFlight.current = null;
        }
      }
    })();
    profileRefreshInFlight.current = task;
    return task;
  }, [applyState, synchronizeProfileSelection]);

  useEffect(() => {
    void refreshVpnProfiles();
  }, [refreshVpnProfiles]);

  useEffect(() => {
    if (state) synchronizeProfileSelection(state);
  }, [state?.revision, state?.mode, state?.active_profile, state?.profiles, synchronizeProfileSelection]);

  const windowPaused = useZhubStore((s) => s.windowPaused);
  useEffect(() => {
    if (windowPaused) return;
    setNowTick(Date.now());
    const id = window.setInterval(() => setNowTick(Date.now()), 15_000);
    return () => window.clearInterval(id);
  }, [windowPaused]);

  const serviceMatrix = useMemo(() => {
    if (!state) {
      return {
        ok: 0,
        total: 0,
        avgMs: 0,
        maxMs: 500,
        rows: [] as Array<{
          id: string;
          name: string;
          health: ServiceHealthKind;
          primary: ProbeResult | null;
        }>,
      };
    }

    const catalogById = new Map(state.catalog.map((c) => [c.id, c]));
    const monitoredIds = state.monitored_services.filter((id) => catalogById.has(id));

    let ok = 0;
    let msSum = 0;
    let msCount = 0;

    const allRows = monitoredIds.map((id) => {
      const item = catalogById.get(id)!;
      const probes = state.results[id] ?? [];
      const summary = summarizeServiceProbes(probes);

      if (summary.health === 'ok') ok += 1;
      if (
        (summary.health === 'ok' || summary.health === 'degraded') &&
        summary.representative !== null
      ) {
        msSum += summary.representative.ms;
        msCount += 1;
      }

      return {
        id,
        name: item.name,
        health: summary.health,
        primary: summary.representative,
      };
    });

    const visibleRows = allRows.slice(0, 6);
    const reachableLatencies = visibleRows
      .filter((r) => r.health === 'ok' || r.health === 'degraded')
      .map((r) => r.primary?.ms ?? 0);
    const maxMs = Math.max(400, ...reachableLatencies);

    return {
      ok,
      total: allRows.length,
      avgMs: msCount > 0 ? Math.round(msSum / msCount) : 0,
      maxMs,
      rows: visibleRows,
    };
  }, [state]);

  const stabilitySummary = useMemo(() => {
    if (!state || state.stability_history.length < 2) return null;
    const sorted = [...state.stability_history].sort((a, b) => a.ts - b.ts);
    const cutoff = Math.floor(Date.now() / 1000) - 86_400;
    const recent24h = sorted.filter((s) => s.ts >= cutoff);
    const use24h = recent24h.length >= 2;
    const series = use24h ? recent24h : sorted;

    const pcts = series.map((s) =>
      s.total > 0 ? Math.max(0, Math.min(100, (s.ok / s.total) * 100)) : 0,
    );
    const avgPct = Math.round(pcts.reduce((acc, v) => acc + v, 0) / pcts.length);

    return {
      avgPct,
      windowLabel: use24h ? t(lang, 'stability.window24h') : t(lang, 'stability.windowAll'),
    };
  }, [state, lang]);

  if (!state) return null;

  const ru = lang === 'ru';
  const running =
    state.mode === 'combined' ||
    state.mode === 'vpn' ||
    (state.mode === 'zapret' && state.zapret_active);
  const last =
    state.last_mode === 'combined' || state.last_mode === 'vpn' ? state.last_mode : 'zapret';
  const viewTab = running ? state.mode : (chosenMode ?? readPreferredMode() ?? last);
  const isVpnContext = viewTab === 'vpn';
  const combined = viewTab === 'combined';
  const zap = combined || viewTab === 'zapret';
  const vpn = combined || isVpnContext;
  const compatible = state.profiles.filter((p) => acceptsCombined(p.kind, p.native_only));
  const engineLabel = state.zapret_engine === 'zapret2' ? 'Zapret 2' : 'Zapret 1';
  const isBusy = Boolean(state.busy) || switchingMode || state.scan.running;
  const activeStrategyObj = state.strategies.find((s) => s.id === state.active_strategy);
  const activeRating = state.ratings[state.active_strategy];

  const pick = (both: boolean) => {
    // Keep an explicitly selected profile even when the requested mode is
    // incompatible. Filtering it out would silently change the VPN peer.
    const list = state.profiles;
    const preferred = both
      ? [selectedCombined, state.combined_profile, state.active_profile, selectedVpnId]
      : [selectedCombined, selectedVpnId, state.active_profile, state.combined_profile];
    return (
      preferred
        .map((id) => list.find((p) => p.id === id))
        .find(Boolean) ?? (both ? compatible[0] ?? list[0] : list[0])
    );
  };
  const chosenVpnProfile = pick(combined);
  const selectedAcceptsCombined = chosenVpnProfile
    ? acceptsCombined(chosenVpnProfile.kind, chosenVpnProfile.native_only) : false;
  const vpnSelectOptions: SelectOption[] = state.profiles.map((p) => ({
    value: p.id,
    label: p.name,
    description:
      p.ping?.ok && p.ping.ms !== null
        ? `${p.kind} · ${p.ping.method ?? 'ICMP'} ${p.ping.ms} ${t(lang, 'common.ms')}`
        : `${p.kind}${p.server ? ` · ${p.server}` : ''}`,
  }));

  const start = async (target: HomeMode | 'off', id?: string) => {
    if (isBusy) return;
    if (target !== 'off' && target !== 'vpn' && !state.zapret_install.installed) {
      showToast(t(lang, 'home.targetMissing', { target: engineLabel }), 'error');
      setSettingsTab('engine');
      return;
    }
    const server = id || pick(target === 'combined')?.id;
    const profile = state.profiles.find((p) => p.id === server);
    if (target === 'combined' && profile && !acceptsCombined(profile.kind, profile.native_only)) {
      showToast(t(lang, 'combined.profileHelp'), 'info');
      return;
    }
    if ((target === 'combined' || target === 'vpn') && !server) {
      showToast(
        t(lang, target === 'combined' ? 'combined.profileNeeded' : 'home.vpnAddProfileHint'),
        'info',
      );
      setPage('vpn');
      return;
    }
    if (
      target !== 'off' &&
      state.platform === 'linux' &&
      !state.capabilities.daemon_connected &&
      !state.capabilities.is_admin
    ) {
      showToast(t(lang, 'home.daemonRequired'), 'error');
      setSettingsTab('engine');
      return;
    }
    if (target !== 'off' && state.platform === 'windows' && !state.capabilities.is_admin) {
      showToast(t(lang, 'combined.admin'), 'error');
      return;
    }
    setSwitchingMode(true);
    try {
      if (target === 'combined') await connectCombined(server!);
      else if (target === 'vpn') await connectVpn(server!);
      else await setMode(target);
      const actual = useZhubStore.getState().state?.mode;
      if (actual === target && target !== 'off') {
        setViewTab(target);
        try {
          window.localStorage.setItem(PREFERRED_MODE_KEY, target);
        } catch {
          /* optional */
        }
      }
    } finally {
      setSwitchingMode(false);
    }
  };

  const toggle = (z: boolean, v: boolean) => {
    if (isBusy) return;
    const target = z && v ? 'combined' : z ? 'zapret' : v ? 'vpn' : 'off';
    if (running) {
      void start(target).then(() => {
        if (target === 'off' && useZhubStore.getState().state?.mode === 'off') setViewTab('off');
      });
      return;
    }
    setViewTab(target);
    if (target !== 'off') {
      try {
        window.localStorage.setItem(PREFERRED_MODE_KEY, target);
      } catch {
        /* optional */
      }
    }
  };

  const chooseServer = (id: string) => {
    setSelectedVpnId(id);
    selectCombinedProfile(id);
    if (running && vpn && id !== state.active_profile) {
      void start(combined ? 'combined' : 'vpn', id);
    }
  };

  const checkingNow = checking || state.busy === 'check';

  const handleCheckNow = async () => {
    if (checkingNow || checkingId !== null || state.scan.running) return;
    setChecking(true);
    try {
      await runCheck(null, false);
    } finally {
      setChecking(false);
    }
  };

  const handleCheckOne = async (id: string) => {
    if (checkingNow || checkingId !== null || state.scan.running) return;
    setCheckingId(id);
    try {
      await runCheck([id], false);
    } finally {
      setCheckingId(null);
    }
  };

  const handleToggleTg = async (next: boolean) => {
    if (togglingTg) return;
    setTogglingTg(true);
    try {
      await toggleTgProxy(next);
    } finally {
      setTogglingTg(false);
    }
  };

  const activeWarp = running && vpn && isGeneratedWarp(state.active_profile) ? warpStatus(lang, state.masque_status) : null;
  const dialLabel = state.scan.running
    ? t(lang, 'strategies.scanning')
    : activeWarp ? activeWarp.started : running
      ? ru
        ? 'Включено'
        : 'Connected'
      : ru
        ? 'Выключено'
        : 'Disconnected';
  const dialSublabel = state.scan.running
    ? activeStrategyObj?.name ?? engineLabel
    : activeWarp ? activeWarp.unverified : running
      ? combined
        ? `${engineLabel} + VPN`
        : zap
          ? engineLabel
          : chosenVpnProfile?.name ?? 'VPN'
      : zap || vpn
        ? ru
          ? `Готово: ${combined ? `${engineLabel} + VPN` : zap ? engineLabel : 'VPN'}`
          : `Ready: ${combined ? `${engineLabel} + VPN` : zap ? engineLabel : 'VPN'}`
        : ru
          ? 'Включите Zapret или VPN справа'
          : 'Enable Zapret or VPN on the right';

  const routesToVpn = (route: string) => route === 'vpn' || (!combined && route === 'zapret');
  const vpnAppCount = state.combined_rules.filter((r) => routesToVpn(r.route)).length;
  const vpnDomainCount = state.domain_rules.filter((r) => routesToVpn(r.route)).length;
  const usesVpn = routesToVpn(state.combined_default_route) || vpnAppCount > 0 || vpnDomainCount > 0;
  const defaultDirect = state.combined_default_route === 'direct';
  const saveAppRules = useZhubStore((s) => s.saveAppRules);
  const switchDefaultRouteToVpn = useZhubStore((s) => s.switchDefaultRouteToVpn);
  const usesZapret =
    state.combined_default_route === 'zapret' ||
    state.combined_rules.some((r) => r.route === 'zapret') ||
    state.domain_rules.some((r) => r.route === 'zapret');
  const routeNote = state.combined_pending
    ? t(lang, 'combined.unsaved')
    : vpn && !usesVpn
      ? ru
        ? 'Нет приложений и доменов для VPN'
        : 'No apps or domains assigned to VPN'
      : vpn && defaultDirect
        ? ru
          ? 'По умолчанию: Напрямую'
          : 'Default route: Direct'
        : combined && !usesZapret
          ? ru
            ? 'Не выбраны приложения для Zapret'
            : 'No apps assigned to Zapret'
          : ru
            ? 'Маршрутизация'
            : 'App routing';

  void nowTick;
  const countdownText = state.auto_check
    ? formatCountdown(lang, state.next_check_at)
    : autoCheckDisabledLabel(lang);
  const lastCheckText = formatRelativeTime(lang, state.checked_at);

  return (
    <div className="space-y-4">
      <PageHeader
        title={t(lang, 'home.title')}
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <Tooltip
              content={
                ru
                  ? 'Текущий движок обхода блокировок. Переключить версию можно в Настройках → Движок и обновления.'
                  : 'Active bypass engine. Switch versions in Settings → Engine & updates.'
              }
            >
              <button
                type="button"
                onClick={() => setSettingsTab('engine')}
                className="inline-flex items-center focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] rounded-[var(--tag-radius)]"
              >
                <StatusBadge
                  tone={
                    state.zapret_active
                      ? 'ok'
                      : state.zapret_install.installed
                        ? 'muted'
                        : 'warn'
                  }
                  dot
                  label={
                    <span className="inline-flex items-center gap-1.5">
                      <span>{engineLabel}</span>
                      <span className="font-mono text-[11px] opacity-80">
                        {state.zapret_install.installed
                          ? state.zapret_install.installed_version || t(lang, 'common.ok')
                          : t(lang, 'common.missing')}
                      </span>
                    </span>
                  }
                />
              </button>
            </Tooltip>

            {state.platform === 'linux' ? (
              <Tooltip
                content={
                  ru
                    ? 'Состояние системной службы для управления Zapret и VPN без пароля.'
                    : 'Status of the background service managing Zapret and VPN.'
                }
              >
                <button
                  type="button"
                  onClick={() => setSettingsTab('engine')}
                  className="inline-flex items-center focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] rounded-[var(--tag-radius)]"
                >
                  <StatusBadge
                    tone={
                      state.capabilities.daemon_connected || state.capabilities.is_admin
                        ? 'ok'
                        : 'warn'
                    }
                    dot
                    label={
                      state.capabilities.daemon_connected
                        ? t(lang, 'home.daemonConnected')
                        : state.capabilities.is_admin
                          ? t(lang, 'home.rootRights')
                          : t(lang, 'home.daemonRequired')
                    }
                  />
                </button>
              </Tooltip>
            ) : (
              <Tooltip
                content={
                  ru
                    ? 'Для работы драйвера WinDivert и маршрутов требуются права администратора.'
                    : 'Administrator rights are required for WinDivert and routing.'
                }
              >
                <span className="inline-flex items-center">
                  <StatusBadge
                    tone={state.capabilities.is_admin ? 'ok' : 'warn'}
                    dot
                    label={`${t(lang, 'home.adminRights')}: ${
                      state.capabilities.is_admin ? t(lang, 'common.yes') : t(lang, 'common.no')
                    }`}
                  />
                </span>
              </Tooltip>
            )}
          </div>
        }
      />

      <ZapretBanner />

      {/* Block 1: Hero Power Control Deck */}
      <SectionCard className="relative overflow-hidden">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-24 -left-24 w-72 h-72 rounded-full blur-3xl transition-opacity duration-500"
          style={{
            opacity: running ? 0.14 : 0.04,
            background:
              state.mode === 'zapret'
                ? 'radial-gradient(circle, var(--status-ok) 0%, transparent 70%)'
                : 'radial-gradient(circle, var(--accent) 0%, transparent 70%)',
          }}
        />
        <div className="relative grid grid-cols-1 md:grid-cols-[240px_1fr] items-center gap-8 max-w-[820px] mx-auto px-6 py-7">
          <PowerDial
            active={running}
            busy={isBusy}
            mode={viewTab}
            label={dialLabel}
            sublabel={dialSublabel}
            title={
              running
                ? t(lang, 'home.turnOff')
                : ru
                  ? 'Включить выбранные компоненты'
                  : 'Start selected components'
            }
            disabled={isBusy || (!zap && !vpn) || (!running && combined && !!chosenVpnProfile && !selectedAcceptsCombined)}
            onToggle={() =>
              void start(running ? 'off' : combined ? 'combined' : zap ? 'zapret' : 'vpn')
            }
          />

          <div className="min-w-0 space-y-2.5">
            <div className="rounded-[var(--card-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] divide-y divide-[var(--border-subtle)] overflow-hidden">
              <div
                className={`px-3.5 py-3 flex items-center justify-between gap-3 transition-colors ${
                  zap ? 'bg-[var(--accent-soft)]/25' : ''
                }`}
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <span
                    className={`w-7 h-7 rounded-[8px] flex items-center justify-center shrink-0 transition-colors ${
                      zap
                        ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                        : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                    }`}
                  >
                    <Zap size={15} strokeWidth={1.7} aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <div className="text-[13.5px] font-medium text-[var(--text-primary)] leading-tight">
                      {engineLabel}
                    </div>
                    <div className="text-[11.5px] text-[var(--text-tertiary)] truncate mt-0.5">
                      {activeStrategyObj?.name ?? state.active_strategy ?? (ru ? 'Обход DPI' : 'DPI bypass')}
                    </div>
                  </div>
                </div>
                <Switch
                  checked={zap}
                  disabled={isBusy}
                  onChange={(next) => toggle(next, vpn)}
                  ariaLabel={engineLabel}
                />
              </div>

              <div
                className={`px-3.5 py-3 space-y-2.5 transition-colors ${
                  vpn ? 'bg-[var(--accent-soft)]/25' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span
                      className={`w-7 h-7 rounded-[8px] flex items-center justify-center shrink-0 transition-colors ${
                        vpn
                          ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                          : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                      }`}
                    >
                      <Shield size={15} strokeWidth={1.7} aria-hidden="true" />
                    </span>
                    <div className="min-w-0">
                      <div className="text-[13.5px] font-medium text-[var(--text-primary)] leading-tight">
                        VPN
                      </div>
                      <div className="text-[11.5px] text-[var(--text-tertiary)] truncate mt-0.5">
                        {chosenVpnProfile?.name ?? (ru ? 'Туннель для выбранных приложений' : 'Tunnel for routed apps')}
                      </div>
                    </div>
                  </div>
                  <Switch
                    checked={vpn}
                    disabled={isBusy}
                    onChange={(next) => toggle(zap, next)}
                    ariaLabel="VPN"
                  />
                </div>

                {vpn ? (
                  chosenVpnProfile ? (
                    <Select
                      value={chosenVpnProfile.id}
                      options={vpnSelectOptions}
                      renderMenu={(choose) => (
                        <VpnServerMenu
                          profiles={state.profiles}
                          selected={chosenVpnProfile.id}
                          choose={choose}
                        />
                      )}
                      onChange={chooseServer}
                      onOpen={refreshVpnProfiles}
                      disabled={isBusy}
                      ariaLabel={t(lang, 'home.selectVpnServer')}
                    />
                  ) : (
                    <Button
                      variant="secondary"
                      size="sm"
                      className="w-full"
                      onClick={() => setPage('vpn')}
                    >
                      <Plus size={14} strokeWidth={1.7} />
                      <span>{t(lang, 'home.addVpnServer')}</span>
                    </Button>
                  )
                ) : null}
              </div>
            </div>

            {vpn && chosenVpnProfile && (
              <div className="space-y-2 text-[12px] text-[var(--text-secondary)]">
                {isGeneratedWarp(chosenVpnProfile.id) && <p>{ru ? 'Профиль типа WARP ZHub' : 'ZHub WARP profile type'}</p>}
                {combined && !selectedAcceptsCombined && (
                  <p className="text-[var(--status-warn)]">{t(lang, 'combined.profileHelp')}</p>
                )}
                {combined && selectedAcceptsCombined && !state.capabilities.singbox_found && (
                  <p className="text-[var(--status-warn)]">{ru ? 'Для совместного режима нужен компонент sing-box.' : 'Combined mode requires the sing-box component.'}</p>
                )}
                {defaultDirect && !selectedAcceptsCombined && (
                  <div className="surface-card p-2 space-y-1">
                    <p className="text-[var(--status-warn)] font-medium">{ru ? 'Маршрут по умолчанию: Напрямую (несовместим с нативным VPN)' : 'Default route: Direct (incompatible with native VPN)'}</p>
                    <p>{ru ? 'Этот нативный VPN-профиль не поддерживает режим «по умолчанию напрямую» и отклоняет запуск. Переключение маршрута не затронет сохранённые исключения приложений и доменов.' : 'Native VPN cannot start with a Direct default route. Changing it does not alter saved app/domain exceptions or make a native-only profile combined-compatible.'}</p>
                    {state.mode === 'off' && (
                      <Button size="sm" variant="secondary" disabled={isBusy}
                        onClick={async () => {
                          const current = useZhubStore.getState().state;
                          if (isBusy || !current || current.busy || current.mode !== 'off'
                            || current.combined_default_route !== 'direct') return;
                          setSwitchingMode(true);
                          try { await saveAppRules(current.combined_rules, 'vpn', true); }
                          finally { setSwitchingMode(false); }
                        }}>
                        {ru ? 'Маршрут по умолчанию через VPN' : 'Set default route to VPN'}
                      </Button>
                    )}
                  </div>
                )}
                {defaultDirect && selectedAcceptsCombined && (
                  vpnAppCount === 0 && vpnDomainCount === 0 ? (
                    <div className="surface-card p-2.5 space-y-1.5">
                      <p className="text-[var(--status-warn)] font-medium">
                        {ru ? 'Маршрут по умолчанию: Напрямую' : 'Default route: Direct'}
                      </p>
                      <p>
                        {ru
                          ? 'Обычный трафик сейчас идёт напрямую в обход VPN, потому что для VPN не назначено ни одного приложения и домена.'
                          : 'Regular traffic is currently routed directly bypassing VPN because no apps or domains are assigned to VPN.'}
                      </p>
                      <Button size="sm" variant="secondary" disabled={isBusy}
                        onClick={async () => {
                          const current = useZhubStore.getState().state;
                          if (isBusy || !current || current.busy || current.combined_default_route !== 'direct') return;
                          setSwitchingMode(true);
                          try { await switchDefaultRouteToVpn(false); }
                          finally { setSwitchingMode(false); }
                        }}>
                        {ru ? 'Направить трафик по умолчанию через VPN' : 'Route default traffic through VPN'}
                      </Button>
                    </div>
                  ) : (
                    <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/60 px-3 py-2 flex items-start gap-2 text-[12px] text-[var(--text-secondary)]">
                      <Info size={14} className="shrink-0 mt-0.5 text-[var(--text-tertiary)]" strokeWidth={1.6} aria-hidden="true" />
                      <div className="min-w-0">
                        <span className="font-medium text-[var(--text-primary)]">
                          {ru ? 'Раздельная маршрутизация: ' : 'Split tunneling: '}
                        </span>
                        <span>
                          {ru
                            ? `обычный трафик идёт напрямую, через VPN — ${vpnAppCount} прил. и ${vpnDomainCount} домен.`
                            : `regular traffic goes Direct, via VPN — ${vpnAppCount} app(s) and ${vpnDomainCount} domain(s).`}
                        </span>
                      </div>
                    </div>
                  )
                )}
              </div>
            )}

            <button
              type="button"
              onClick={() => setPage('apps')}
              className="w-full flex items-center justify-between gap-2 px-3.5 py-2.5 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/70 text-[13px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] transition-colors focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              <span className="inline-flex items-center gap-2 min-w-0">
                <SlidersHorizontal size={14} className="shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.6} aria-hidden="true" />
                <span
                  className={`truncate ${
                    state.combined_pending || (vpn && !usesVpn) || (combined && !usesZapret)
                      ? 'text-[var(--status-warn)] font-medium'
                      : ''
                  }`}
                >
                  {routeNote}
                </span>
              </span>
              <ChevronRight size={14} className="shrink-0 text-[var(--text-muted)]" strokeWidth={1.7} aria-hidden="true" />
            </button>
          </div>
        </div>

        {running && state.tunnel_started_at ? (
          <TrafficBar
            key={state.tunnel_started_at}
            start={state.tunnel_started_at}
            ru={ru}
            combined={combined}
          />
        ) : null}

        <ScanMonitor embedded />

        {/* Integrated footer bar: Logical state display for Off / Zapret / VPN / Combined */}
        <div className="border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/30 px-5 py-3 flex flex-wrap items-center justify-between gap-x-5 gap-y-3">
          {!zap && !vpn ? (
            <div className="text-[13px] text-[var(--text-tertiary)] flex-1 min-w-[200px]">
              {ru
                ? 'Защита выключена — выберите Zapret или VPN справа'
                : 'Protection is off — toggle Zapret or VPN on the right'}
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 min-w-0 flex-1">
              {zap ? (
                <button
                  type="button"
                  onClick={() => setPage('strategies')}
                  className="-mx-2 px-2 py-1 rounded-[var(--control-radius)] hover:bg-[var(--bg-hover)] transition-colors text-left flex items-center gap-2.5 max-w-full focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
                >
                  <div className="min-w-0">
                    <div className="text-[11px] text-[var(--text-tertiary)] leading-tight whitespace-nowrap">
                      {running
                        ? combined
                          ? `${engineLabel} · ${ru ? 'стратегия' : 'strategy'}`
                          : t(lang, 'home.activeStrategy')
                        : ru
                          ? 'Выбранная стратегия'
                          : 'Selected strategy'}
                    </div>
                    <div
                      className={`text-[13px] font-medium truncate max-w-[240px] mt-0.5 ${
                        running ? 'text-[var(--text-primary)]' : 'text-[var(--text-secondary)]'
                      }`}
                    >
                      {activeStrategyObj?.name ?? state.active_strategy ?? t(lang, 'common.none')}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)] whitespace-nowrap">
                      {activeRating && activeRating.total > 0
                        ? activeRating.avg_ms > 0
                          ? `${activeRating.ok}/${activeRating.total} · ${activeRating.avg_ms} ${t(lang, 'common.ms')}`
                          : `${activeRating.ok}/${activeRating.total}`
                        : t(lang, 'strategies.notTested')}
                    </span>
                    <ChevronRight className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" strokeWidth={1.7} aria-hidden="true" />
                  </div>
                </button>
              ) : null}

              {combined ? (
                <span className="hidden sm:block h-7 w-px bg-[var(--border-subtle)] shrink-0" aria-hidden="true" />
              ) : null}

              {vpn ? (
                <button
                  type="button"
                  onClick={() => setPage('vpn')}
                  className="-mx-2 px-2 py-1 rounded-[var(--control-radius)] hover:bg-[var(--bg-hover)] transition-colors text-left flex items-center gap-2.5 max-w-full focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
                >
                  <div className="min-w-0">
                    <div className="text-[11px] text-[var(--text-tertiary)] leading-tight whitespace-nowrap">
                      {running
                        ? combined
                          ? `VPN · ${ru ? 'сервер' : 'server'}`
                          : t(lang, 'home.activeProfile')
                        : ru
                          ? 'Выбранный VPN'
                          : 'Selected VPN'}
                    </div>
                    <div
                      className={`text-[13px] font-medium truncate max-w-[220px] mt-0.5 ${
                        running ? 'text-[var(--text-primary)]' : 'text-[var(--text-secondary)]'
                      }`}
                    >
                      {chosenVpnProfile?.name ?? t(lang, 'common.none')}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)] whitespace-nowrap">
                      {chosenVpnProfile?.ping?.ok && chosenVpnProfile.ping.ms !== null
                        ? `${chosenVpnProfile.ping.method ?? 'ICMP'} ${chosenVpnProfile.ping.ms} ${t(lang, 'common.ms')}`
                        : chosenVpnProfile?.kind ?? '—'}
                    </span>
                    <ChevronRight className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" strokeWidth={1.7} aria-hidden="true" />
                  </div>
                </button>
              ) : null}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 shrink-0">
            <div className="flex items-center gap-2.5 shrink-0">
              <Switch
                checked={state.auto_check}
                onChange={(next) => void updateSettings({ auto_check: next })}
                ariaLabel={t(lang, 'services.autoCheck')}
              />
              <div>
                <div className="flex items-center gap-1.5 text-[12px] font-medium text-[var(--text-primary)] whitespace-nowrap">
                  <span>{t(lang, 'services.autoCheck')}</span>
                  {state.auto_check ? (
                    <button
                      type="button"
                      onClick={() => setPage('strategies')}
                      className="font-mono text-[11px] tabular-nums text-[var(--text-tertiary)] hover:text-[var(--text-primary)] transition-colors"
                    >
                      · {formatInterval(lang, state.check_interval_minutes)}
                    </button>
                  ) : null}
                </div>
                <div className="text-[11px] font-mono tabular-nums text-[var(--text-tertiary)] whitespace-nowrap">
                  {countdownText}
                </div>
              </div>
            </div>

            {zap || vpn ? (
              <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                {!zap ? (
                  <Button variant="secondary" size="sm" onClick={() => setPage('vpn')}>
                    <Shield className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
                    <span>{t(lang, 'home.openVpnProfiles')}</span>
                  </Button>
                ) : !state.scan.running ? (
                  <>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => runFailover(null, false, true)}
                    >
                      <Zap className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
                      <span>{t(lang, 'home.quickScan')}</span>
                    </Button>
                    {!combined ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => runFailover(null, false, false)}
                        tooltip={
                          ru
                            ? 'Проверить все доступные стратегии и выбрать лучшую по скорости и стабильности.'
                            : 'Test all strategies and pick the best one.'
                        }
                      >
                        <Compass className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
                        <span>{t(lang, 'home.fullScan')}</span>
                      </Button>
                    ) : null}
                  </>
                ) : (
                  <Button variant="danger" size="sm" onClick={cancelScan}>
                    <X className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
                    <span>{t(lang, 'home.stopScan')}</span>
                  </Button>
                )}

                {zap && state.undo_available ? (
                  <Button variant="ghost" size="sm" onClick={undoStrategy}>
                    <RotateCcw className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
                    <span>{t(lang, 'common.undo')}</span>
                  </Button>
                ) : null}
              </div>
            ) : null}
          </div>
        </div>
      </SectionCard>

      {/* Block 2: Compact Telegram Proxy Strip (explicitly kept per user choice, deduplicated) */}
      <SectionCard padding="none">
        <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <Send
              className={`w-4 h-4 shrink-0 ${
                state.tg_proxy.running ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
              }`}
              strokeWidth={1.6}
              aria-hidden="true"
            />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                  {t(lang, 'tg.homeStripTitle')}
                </span>
                <StatusBadge
                  tone={state.tg_proxy.running ? 'ok' : 'muted'}
                  dot
                  label={
                    state.tg_proxy.running
                      ? `${state.tg_proxy.host}:${state.tg_proxy.port}`
                      : ru
                        ? 'Выключен'
                        : 'Off'
                  }
                />
              </div>
              <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 truncate">
                {state.tg_proxy.running
                  ? t(lang, 'tg.homeStripOn')
                  : ru
                    ? 'Встроенный прокси для работы Telegram без VPN'
                    : 'Built-in proxy for Telegram without VPN'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {state.tg_proxy.running ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void openExternalUrl(state.tg_proxy.tg_link)}
              >
                <span>{t(lang, 'tg.openInTelegram')}</span>
                <ArrowUpRight className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} aria-hidden="true" />
              </Button>
            ) : null}

            <Switch
              checked={state.tg_proxy.running}
              disabled={togglingTg}
              onChange={(next) => void handleToggleTg(next)}
              ariaLabel={t(lang, 'tg.homeStripTitle')}
            />

            <Button variant="ghost" size="sm" onClick={() => setPage('telegram')}>
              <span>{ru ? 'Настроить' : 'Configure'}</span>
              <ChevronRight className="w-3.5 h-3.5 text-[var(--text-muted)]" strokeWidth={1.7} aria-hidden="true" />
            </Button>
          </div>
        </div>
      </SectionCard>

      {/* Block 3: Monitored Services Summary */}
      <SectionCard
        icon={<Globe className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />}
        title={t(lang, 'nav.services')}
        badge={
          <StatusBadge
            tone={
              serviceMatrix.total === 0
                ? 'muted'
                : serviceMatrix.ok === serviceMatrix.total
                  ? 'ok'
                  : serviceMatrix.ok > 0
                    ? 'warn'
                    : 'err'
            }
            dot
            label={
              serviceMatrix.avgMs > 0
                ? `${serviceMatrix.ok}/${serviceMatrix.total} · ${serviceMatrix.avgMs} ${t(lang, 'common.ms')}`
                : `${serviceMatrix.ok}/${serviceMatrix.total}`
            }
          />
        }
        actions={
          <>
            {stabilitySummary ? (
              <Tooltip content={t(lang, 'stability.title')}>
                <button
                  type="button"
                  onClick={() => setSettingsTab('history')}
                  className="inline-flex items-center gap-1.5 h-8 px-2.5 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-[12px] font-mono tabular-nums text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
                >
                  <span>
                    {stabilitySummary.avgPct}% · {stabilitySummary.windowLabel}
                  </span>
                </button>
              </Tooltip>
            ) : null}

            <Button
              variant="secondary"
              size="sm"
              disabled={checkingNow || state.scan.running || serviceMatrix.total === 0}
              onClick={handleCheckNow}
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${checkingNow ? 'animate-spin text-[var(--accent)]' : ''}`}
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <span>{t(lang, 'home.quickCheck')}</span>
            </Button>
          </>
        }
      >
        <div className="divide-y divide-[var(--border-subtle)]">
          {serviceMatrix.rows.length === 0 ? (
            <div className="px-4 py-6 flex flex-col items-center justify-center gap-2 text-center text-[13px] text-[var(--text-tertiary)]">
              <p>
                {ru
                  ? 'Не выбрано ни одного сервиса для мониторинга.'
                  : 'No services selected for monitoring.'}
              </p>
              <Button variant="secondary" size="sm" onClick={() => setPage('services')}>
                {allServicesLabel(lang)}
              </Button>
            </div>
          ) : null}
          {serviceMatrix.rows.map((row) => {
            const p = row.primary;
            const redirect = isRedirectProbe(p);
            const isRowChecking = checkingId === row.id;
            const latency = p?.ms ?? null;
            const barPct =
              row.health === 'fail'
                ? 100
                : latency !== null && latency > 0
                  ? Math.max(8, Math.min(100, Math.round((latency / serviceMatrix.maxMs) * 100)))
                  : 0;
            const barColor =
              row.health === 'fail'
                ? 'var(--status-err)'
                : row.health === 'degraded' || (latency !== null && latency >= 450)
                  ? 'var(--status-warn)'
                  : 'var(--status-ok)';

            return (
              <button
                key={row.id}
                type="button"
                disabled={checkingNow || isRowChecking || state.scan.running}
                onClick={() => handleCheckOne(row.id)}
                aria-label={`${t(lang, 'common.refresh')} ${row.name}`}
                className="w-full px-4 py-2.5 flex items-center gap-3 text-left hover:bg-[var(--bg-hover)] transition-colors disabled:opacity-70 focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
              >
                <span
                  className="w-1.5 h-1.5 rounded-full shrink-0"
                  style={{
                    backgroundColor:
                      row.health === 'ok'
                        ? 'var(--status-ok)'
                        : row.health === 'degraded'
                          ? 'var(--status-warn)'
                          : row.health === 'fail'
                            ? 'var(--status-err)'
                            : 'var(--text-muted)',
                  }}
                />

                <div className="flex items-center gap-2 min-w-0 flex-1">
                  <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                    {row.name}
                  </span>

                  {redirect ? (
                    <StatusBadge tone="warn" label={ispRedirectLabel(lang)} />
                  ) : row.health === 'fail' ? (
                    <StatusBadge tone="err" label={formatSentenceLabel(p?.failure_stage || 'error')} />
                  ) : row.health === 'degraded' ? (
                    <StatusBadge tone="warn" label={t(lang, 'services.probeSlow')} />
                  ) : null}
                </div>

                <div
                  className="hidden sm:block w-[96px] h-[4px] rounded-full bg-[var(--bg-input)] overflow-hidden shrink-0"
                  aria-hidden="true"
                >
                  {barPct > 0 ? (
                    <div
                      className="h-full rounded-full transition-[width] duration-300"
                      style={{
                        width: `${barPct}%`,
                        backgroundColor: barColor,
                      }}
                    />
                  ) : null}
                </div>

                <span
                  className="w-[72px] text-right font-mono text-[12.5px] tabular-nums shrink-0"
                  style={{
                    color:
                      row.health === 'fail'
                        ? 'var(--status-err)'
                        : row.health === 'degraded'
                          ? 'var(--status-warn)'
                          : latency !== null
                            ? 'var(--text-primary)'
                            : 'var(--text-muted)',
                  }}
                >
                  {isRowChecking ? (
                    <RefreshCw
                      className="w-3.5 h-3.5 inline animate-spin text-[var(--accent)]"
                      strokeWidth={1.6}
                    />
                  ) : latency !== null ? (
                    `${latency} ${t(lang, 'common.ms')}`
                  ) : (
                    '—'
                  )}
                </span>
              </button>
            );
          })}
        </div>

        <div className="px-4 py-2.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-2 text-[12px]">
          <span className="text-[var(--text-tertiary)] tabular-nums truncate">
            {t(lang, 'home.lastCheck')}: {lastCheckText}
          </span>
          <Button variant="ghost" size="sm" onClick={() => setPage('services')}>
            <span>{allServicesLabel(lang)}</span>
            <ChevronRight className="w-3.5 h-3.5 text-[var(--text-muted)]" strokeWidth={1.7} aria-hidden="true" />
          </Button>
        </div>
      </SectionCard>
    </div>
  );
}

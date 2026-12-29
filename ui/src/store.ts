import { create } from 'zustand';
import { isGeneratedWarp, warpStatus } from './utils/warpStatus';
import { acceptState, missingComponent, missingSingbox } from './utils/routing';
import { summarizeServiceProbes } from './utils/probeHealth';
import { api, subscribeEvents } from './api';
import { formatHistoryDetail, resolveLang, t, type ResolvedLang } from './i18n';
import type {
  AppRouteRule, DomainRouteRule,
  AppState,
  CustomServerProbeResult,
  DownloadProgress,
  GameSettingsPatch,
  GameTestReport,
  SettingsPatch,
  TgProxySettingsPatch,
  TgProxyTestReport,
  UiPrefsPatch,
  WatchEntry,
} from './types';

export type PageId =
  | 'home'
  | 'services'
  | 'strategies'
  | 'games'
  | 'zapret'
  | 'telegram'
  | 'vpn'
  | 'apps'
  | 'history'
  | 'settings';

const ACTIVE_PAGE_STORAGE_KEY = 'zhub.active_page';
const VALID_PAGES: ReadonlySet<PageId> = new Set<PageId>([
  'home',
  'services',
  'strategies',
  'games',
  'zapret',
  'telegram',
  'vpn',
  'apps',
  'history',
  'settings',
]);

let navCurrentIdx = 0;
let navMaxIdx = 0;
let navHistoryInitialized = false;
let settingsSeq = 0;
const pendingSettings = new Map<number, Partial<AppState>>();
let settingsQueue: Promise<void> = Promise.resolve();

export function isValidPageId(value: unknown): value is PageId {
  return typeof value === 'string' && VALID_PAGES.has(value as PageId);
}

export function getPageFromHash(): PageId | null {
  if (typeof window === 'undefined') return null;
  const raw = window.location.hash.replace(/^#/, '').trim();
  return isValidPageId(raw) ? raw : null;
}

export function canGoBackPage(): boolean {
  return navCurrentIdx > 0;
}

export function canGoForwardPage(): boolean {
  return navCurrentIdx < navMaxIdx;
}

function saveActivePage(page: PageId): void {
  try {
    window.localStorage.setItem(ACTIVE_PAGE_STORAGE_KEY, page);
  } catch {
    // ignore storage errors
  }
}

function loadInitialActivePage(): PageId {
  try {
    const saved = window.localStorage.getItem(ACTIVE_PAGE_STORAGE_KEY) as PageId | null;
    if (saved && VALID_PAGES.has(saved)) {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return 'home';
}

export function initPageHistory(): PageId {
  if (typeof window === 'undefined') return loadInitialActivePage();

  const histState = window.history.state as { zhubPage?: unknown; idx?: unknown } | null;
  if (histState && isValidPageId(histState.zhubPage) && typeof histState.idx === 'number') {
    navCurrentIdx = histState.idx;
    navMaxIdx = Math.max(navMaxIdx, navCurrentIdx);
    navHistoryInitialized = true;
    saveActivePage(histState.zhubPage);
    if (useZhubStore.getState().activePage !== histState.zhubPage) {
      useZhubStore.setState({ activePage: histState.zhubPage });
    }
    return histState.zhubPage;
  }

  if (navHistoryInitialized) {
    return useZhubStore.getState().activePage;
  }

  const initial = getPageFromHash() ?? loadInitialActivePage();
  navCurrentIdx = 0;
  navMaxIdx = 0;
  navHistoryInitialized = true;
  try {
    window.history.replaceState({ zhubPage: initial, idx: 0 }, '', `#${initial}`);
  } catch {
    // ignore history errors
  }
  saveActivePage(initial);
  if (useZhubStore.getState().activePage !== initial) {
    useZhubStore.setState({ activePage: initial });
  }
  return initial;
}

function syncPausedClass(paused: boolean): void {
  if (typeof document !== 'undefined') {
    document.documentElement.classList.toggle('zhub-paused', paused);
  }
}

export interface ToastItem {
  id: number;
  text: string;
  kind: 'info' | 'ok' | 'error';
}

export type ZapretTabId = 'strategies' | 'config';
export type SettingsTabId = 'general' | 'engine' | 'history' | 'backup';
export type ServicesTabId = 'catalog' | 'check' | 'watch';

interface ZhubStore {
  state: AppState | null;
  loading: boolean;
  error: string | null;
  toast: ToastItem | null;
  activePage: PageId;
  zapretTab: ZapretTabId;
  settingsTab: SettingsTabId;
  servicesTab: ServicesTabId;
  homeTab: 'zapret' | 'vpn' | 'combined' | 'off' | null;
  combinedChoice: string;
  selectHomeTab: (tab: 'zapret' | 'vpn' | 'combined' | 'off') => void;
  selectCombinedProfile: (id: string) => void;
  setZapretTab: (tab: ZapretTabId) => void;
  setSettingsTab: (tab: SettingsTabId) => void;
  setServicesTab: (tab: ServicesTabId) => void;
  windowPaused: boolean;
  downloadProgress: DownloadProgress | null;
  lang: ResolvedLang;
  gameTestReport: GameTestReport | null;
  testingGames: boolean;
  customServerResult: CustomServerProbeResult | null;
  probingCustomServer: boolean;
  tgProxyTestReport: TgProxyTestReport | null;
  testingTgProxy: boolean;
  scanSummaryDismissed: boolean;

  applyState: (next: AppState, sourceEvent?: boolean) => void;
  init: () => () => void;
  setPage: (page: PageId) => void;
  syncPageFromHistory: (page: PageId, idx?: number) => void;
  setWindowPaused: (paused: boolean) => void;
  showToast: (text: string, kind?: ToastItem['kind']) => void;
  clearToast: () => void;
  dismissScanSummary: () => void;

  setMode: (mode: string) => Promise<void>;
  updateSettings: (patch: SettingsPatch) => Promise<void>;
  updateGameSettings: (patch: GameSettingsPatch) => Promise<void>;
  applyGameFix: (fixId: string, enabled: boolean, applyRecommended: boolean) => Promise<void>;
  setTwitch1080pMode: (mode: 'off' | 'vpn' | 'sni_proxy', customIp?: string, services?: string[]) => Promise<boolean>;
  checkTwitchSni: (customIp?: string) => Promise<import('./types').TwitchSniProbeResult | null>;
  generateWarpProfile: (
    format?: 'wireguard' | 'amneziawg' | 'masque-accepted',
    options?: import('./types').WarpGeneratorOptions,
  ) => Promise<boolean>;
  runTargetedScan: (favoritesOnly: boolean, targetDomain?: string) => Promise<void>;
  reinstallZapret: () => Promise<boolean>;
  updateFlowsealIpset: () => Promise<void>;
  testGameFixes: () => Promise<void>;
  probeCustomGameServer: (address: string) => Promise<CustomServerProbeResult | null>;
  addCustomGameIp: (address: string, mode: 'bypass' | 'exclude') => Promise<void>;
  removeCustomGameIp: (cidr: string, mode: 'bypass' | 'exclude') => Promise<void>;
  applyGameScenario: (scenario: 'all_games' | 'normal' | 'faceit_eu' | 'games_bypass' | 'low_ping') => Promise<void>;
  toggleTgProxy: (enabled: boolean) => Promise<void>;
  updateTgProxySettings: (patch: TgProxySettingsPatch) => Promise<void>;
  regenerateTgProxySecret: () => Promise<void>;
  replaceTele2DriveConfig: () => Promise<void>;
  testTgProxy: () => Promise<void>;
  updateUiPrefs: (patch: UiPrefsPatch) => Promise<void>;
  refreshSystemTheme: () => Promise<void>;
  reconnectDaemon: () => Promise<void>;
  runCheck: (services?: string[] | null, failedOnly?: boolean) => Promise<void>;
  runFailover: (strategyId?: string | null, force?: boolean, quick?: boolean) => Promise<void>;
  cancelScan: () => Promise<void>;
  undoStrategy: () => Promise<void>;
  importStrategy: (name: string, content: string, applyNow: boolean) => Promise<boolean>;
  exportStrategyLink: (strategyId: string) => Promise<string | null>;
  checkUpdates: () => Promise<void>;
  installOfficialZapret: () => Promise<void>;
  installingSingbox: boolean;
  installSingbox: () => Promise<void>;
  saveAppRules: (rules: AppRouteRule[], defaultRoute: string, combined?: boolean) => Promise<boolean>;
  saveDomainRules: (rules: DomainRouteRule[]) => Promise<boolean>;
  switchDefaultRouteToVpn: (clearExceptions: boolean) => Promise<boolean>;
  saveWatchlist: (entries: WatchEntry[], removeDomains?: string[]) => Promise<boolean>;
  fixSiteNow: (watchId: string) => Promise<boolean>;
  rollbackSiteFix: (watchId: string) => Promise<boolean>;
  recoverNetwork: () => Promise<boolean>;
  connectCombined: (id: string) => Promise<boolean>;
  connectVpn: (id: string) => Promise<boolean>;
  pingVpn: (id: string | string[]) => Promise<void>;
  deleteVpn: (id: string) => Promise<void>;
  deleteVpnGroup: (groupKey: string) => Promise<void>;
}

function needsInstall(store: ZhubStore, mode: string, id?: string): boolean {
  if (!missingSingbox(store.state, mode, id)) return false;
  store.showToast(t(store.lang, 'combined.missing'), 'info');
  document.getElementById('singbox-install')?.scrollIntoView({ block: 'nearest' });
  return true;
}

let toastTimer: number | null = null;
let toastSeq = 0;

function extractErrorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === 'string') return err;
  return String(err);
}

function applyThemeToDom(state: AppState): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  const pref = state.ui_prefs.theme_mode;
  const prefersDark =
    typeof window !== 'undefined'
      ? window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? true
      : true;

  const isLight =
    pref === 'light' ||
    (pref === 'auto' &&
      (state.detected_theme.mode === 'light' ||
        (state.detected_theme.mode !== 'dark' && !prefersDark)));

  root.classList.toggle('light', isLight);
  root.classList.toggle('dark', !isLight);

  const dt = state.detected_theme;
  if (dt.accent) root.style.setProperty('--accent', dt.accent);
  if (dt.accent_hover) root.style.setProperty('--accent-hover', dt.accent_hover);
  if (dt.accent_soft) root.style.setProperty('--accent-soft', dt.accent_soft);
  if (dt.accent_fg) root.style.setProperty('--accent-fg', dt.accent_fg);
}

export const useZhubStore = create<ZhubStore>((set, get) => {
  // Backends can answer commands out of order. Always reconcile the
  // authoritative state, but only the latest request may claim success or
  // replace the user's current notification.
  let networkRequest = 0;
  const confirmNetworkReply = (request: number, next: AppState, mode: string, id?: string): boolean => {
    const accepted = acceptState(get().state, next);
    get().applyState(next);
    if (!accepted || request !== networkRequest) return false;
    const current = get();
    if (current.state?.mode === mode && (id === undefined || current.state.active_profile === id)) return true;
    current.showToast(current.lang === 'ru'
      ? 'Запрошенный сетевой режим не подтверждён. Проверьте текущее состояние.'
      : 'Requested network state was not confirmed. Check the current status.', 'error');
    return false;
  };
  const reportNetworkError = (err: unknown, request: number) => {
    const current = get();
    if (request === networkRequest)
      current.showToast(t(current.lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error');
    // A lost reply or failed save does not prove that the runtime operation failed.
    // Read once, without replaying it or blocking the UI on an unresponsive backend.
    void api.getState().then((next) => get().applyState(next)).catch(() => { /* preserve original error and state */ });
  };
  const initialPage = getPageFromHash() ?? loadInitialActivePage();
  const initialZapretTab =
    initialPage === 'zapret' ? 'config' : 'strategies';
  const initialSettingsTab = initialPage === 'history' ? 'history' : 'general';
  return {
  state: null,
  loading: true,
  error: null,
  toast: null,
  homeTab: null,
  selectHomeTab: (homeTab) => set({ homeTab }),
  combinedChoice: '',
  selectCombinedProfile: (combinedChoice) => set({ combinedChoice }),
  activePage: initialPage,
  zapretTab: initialZapretTab,
  settingsTab: initialSettingsTab,
  servicesTab: 'catalog',
  setZapretTab: (tab) => {
    const page: PageId = tab === 'config' ? 'zapret' : 'strategies';
    set({ zapretTab: tab });
    get().setPage(page);
  },
  setSettingsTab: (tab) => {
    const page: PageId = tab === 'history' ? 'history' : 'settings';
    set({ settingsTab: tab });
    get().setPage(page);
  },
  setServicesTab: (tab) => set({ servicesTab: tab }),
  windowPaused: typeof document !== 'undefined' ? document.hidden : false,
  downloadProgress: null,
  lang: 'ru',
  gameTestReport: null,
  testingGames: false,
  customServerResult: null,
  probingCustomServer: false,
  tgProxyTestReport: null,
  testingTgProxy: false,
  scanSummaryDismissed: false,

  applyState(next: AppState, sourceEvent = false) {
    const current = get().state;
    if (!acceptState(current, next, sourceEvent)) {
      return;
    }
    const lang = resolveLang(next.ui_prefs.language);
    if (typeof document !== 'undefined') document.documentElement.lang = lang;
    applyThemeToDom(next);
    const mode = next.mode;
    if (current?.mode === 'combined' && next.platform === 'linux' &&
        current.capabilities.daemon_connected && !next.capabilities.daemon_connected) {
      get().showToast(t(lang, 'combined.daemonLost'), 'error');
    } else if (current?.mode === 'combined' && mode === 'off' &&
        next.history[0]?.detail.startsWith('Combined mode stopped:')) {
      // A history entry may also be imported. Only recognized process names
      // belong in notifications, never raw log or user-controlled text.
      const detail = next.history[0].detail;
      const known = detail === 'Combined mode stopped: sing-box exited'
        || detail === 'Combined mode stopped: Zapret exited';
      get().showToast(known ? formatHistoryDetail(lang, 'mode', detail) : t(lang, 'combined.stopped'), 'error');
    } else if (current &&
               (next.history[0]?.detail === 'VPN exited, Zapret restored without VPN' ||
                next.history[0]?.detail === 'VPN exited, failed to restore Zapret') &&
               next.history[0].detail !== current.history[0]?.detail) {
      get().showToast(formatHistoryDetail(lang, 'mode', next.history[0].detail), 'error');
    } else if (current && resolveLang(current.ui_prefs.language) !== lang) {
      get().clearToast();
    }
    const switched = mode !== current?.mode && (mode === 'combined' || mode === 'zapret' || mode === 'vpn');
    set({
      state: pendingSettings.size ? Object.assign({}, next, ...pendingSettings.values()) : next, lang, error: null,
      ...(switched ? { homeTab: mode } : {}),
      ...((mode === 'combined' || mode === 'vpn') && next.active_profile
        ? { combinedChoice: next.active_profile }
        : {}),
    });
  },

  init() {
    set({ loading: true, error: null });
    let disposed = false;
    let unsubEvents: () => void = () => {};
    let nativePaused = false;
    const recomputePaused = () => {
      if (disposed) return;
      const hidden = typeof document !== 'undefined' && document.hidden;
      get().setWindowPaused(nativePaused || hidden);
    };
    const onVisibilityChange = () => recomputePaused();
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange);
      recomputePaused();
    }

    // Return a cleanup immediately: get_state may never answer when a daemon exits.
    void subscribeEvents({
      onState: (s) => { if (!disposed) get().applyState(s, true); },
      onWindowPaused: (paused) => {
        nativePaused = paused;
        recomputePaused();
      },
      onScan: (scan) => {
        if (disposed) return;
        const cur = get().state;
        if (!cur) return;
        // Buffered progress may arrive after an authoritative snapshot for a later run.
        // Timestamps have second precision: equality is not evidence that an event is stale.
        const seenStart = cur.scan.started_at;
        if (seenStart != null && scan.started_at != null && scan.started_at < seenStart) return;
        const nextRatings = { ...cur.ratings };
        const nowTs = Math.floor(Date.now() / 1000);
        for (const entry of scan.entries) {
          if (
            (entry.status === 'passed' || entry.status === 'best' || entry.status === 'pruned') &&
            entry.total > 0
          ) {
            nextRatings[entry.strategy_id] = {
              ok: entry.ok,
              total: entry.total,
              score: entry.score,
              avg_ms: entry.avg_ms,
              tested_at: nowTs,
            };
          }
        }
        set({
          state: { ...cur, scan, ratings: nextRatings },
          ...(scan.running ? { scanSummaryDismissed: false } : {}),
        });
      },
      onDownload: (progress) => {
        if (disposed) return;
        set({ downloadProgress: progress });
        if (progress.stage === 'done' || progress.stage === 'error') {
          window.setTimeout(() => {
            const dp = get().downloadProgress;
            if (!disposed && dp === progress) {
              set({ downloadProgress: null });
            }
          }, 2200);
        }
      },
    }).then(async (release) => {
      if (disposed) { release(); return; }
      unsubEvents = release;
      const initial = await api.getState();
      if (!disposed) get().applyState(initial);
    }).catch((err) => {
      if (!disposed) set({ error: extractErrorMessage(err) });
    }).finally(() => {
      if (!disposed) set({ loading: false });
    });
    return () => {
      if (disposed) return;
      disposed = true;
      unsubEvents();
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
      syncPausedClass(false);
    };
  },

  setPage(page: PageId) {
    const tabPatch: Partial<Pick<ZhubStore, 'zapretTab' | 'settingsTab'>> = {};
    if (page === 'strategies') tabPatch.zapretTab = 'strategies';
    else if (page === 'zapret') tabPatch.zapretTab = 'config';
    else if (page === 'history') tabPatch.settingsTab = 'history';
    else if (page === 'settings' && get().activePage !== 'settings') {
      if (get().settingsTab === 'history') tabPatch.settingsTab = 'general';
    }

    if (page === get().activePage) {
      if (Object.keys(tabPatch).length > 0) set(tabPatch);
      return;
    }
    navCurrentIdx += 1;
    navMaxIdx = navCurrentIdx;
    if (typeof window !== 'undefined') {
      try {
        window.history.pushState({ zhubPage: page, idx: navCurrentIdx }, '', `#${page}`);
      } catch {
        // ignore history errors
      }
    }
    saveActivePage(page);
    set({ activePage: page, ...tabPatch });
  },

  syncPageFromHistory(page: PageId, idx?: number) {
    if (typeof idx === 'number') {
      navCurrentIdx = idx;
      if (idx > navMaxIdx) navMaxIdx = idx;
    }
    saveActivePage(page);
    const tabPatch: Partial<Pick<ZhubStore, 'zapretTab' | 'settingsTab'>> = {};
    if (page === 'strategies') tabPatch.zapretTab = 'strategies';
    else if (page === 'zapret') tabPatch.zapretTab = 'config';
    else if (page === 'history') tabPatch.settingsTab = 'history';
    else if (page === 'settings' && get().settingsTab === 'history') {
      tabPatch.settingsTab = 'general';
    }
    if (get().activePage !== page || Object.keys(tabPatch).length > 0) {
      set({ activePage: page, ...tabPatch });
    }
  },

  setWindowPaused(paused: boolean) {
    syncPausedClass(paused);
    if (get().windowPaused !== paused) {
      set({ windowPaused: paused });
    }
  },

  showToast(text: string, kind: ToastItem['kind'] = 'info') {
    toastSeq += 1;
    const id = toastSeq;
    set({ toast: { id, text, kind } });
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
    }
    toastTimer = window.setTimeout(() => {
      if (get().toast?.id === id) {
        set({ toast: null });
      }
    }, 3600);
  },

  clearToast() {
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    set({ toast: null });
  },

  dismissScanSummary() {
    set({ scanSummaryDismissed: true });
  },

  async setMode(mode: string) {
    const request = ++networkRequest;
    if (needsInstall(get(), mode)) return;
    try {
      const next = await api.setMode(mode);
      if (!confirmNetworkReply(request, next, mode)) return;
      get().showToast(t(get().lang, 'toast.modeChanged', { mode: t(get().lang, 'mode.' + mode) }), 'ok');
    } catch (err) {
      reportNetworkError(err, request);
    }
  },

  async updateSettings(patch: SettingsPatch) {
    const seq = ++settingsSeq;
    const optimistic: Partial<AppState> = {};
    if (patch.monitored_services !== undefined) optimistic.monitored_services = patch.monitored_services;
    if (patch.favorite_services !== undefined) optimistic.favorite_services = patch.favorite_services;
    if (patch.favorite_strategies !== undefined) optimistic.favorite_strategies = patch.favorite_strategies;
    if (patch.favorite_profiles !== undefined) optimistic.favorite_profiles = patch.favorite_profiles;
    if (Object.keys(optimistic).length > 0) {
      pendingSettings.set(seq, optimistic);
      set((s) => (s.state ? { state: { ...s.state, ...optimistic } } : s));
    }
    const run = async () => {
      try {
        const next = await api.updateSettings(patch);
        pendingSettings.delete(seq);
        if (seq === settingsSeq) {
          get().applyState(next);
        }
      } catch (err) {
        pendingSettings.delete(seq);
        const msg = extractErrorMessage(err);
        get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
        if (seq === settingsSeq) {
          try {
            const latest = await api.getState();
            get().applyState(latest);
          } catch {
            // ignore fallback refresh error
          }
        }
      }
    };
    const nextTask = settingsQueue.then(run, run);
    settingsQueue = nextTask;
    await nextTask;
  },

  async updateGameSettings(patch: GameSettingsPatch) {
    try {
      const next = await api.updateGameSettings(patch);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async setTwitch1080pMode(mode: 'off' | 'vpn' | 'sni_proxy', customIp?: string, services?: string[]) {
    const prevMode = get().state?.game_settings?.twitch_1080p_mode ?? 'off';
    try {
      const next = await api.setTwitch1080pMode(mode, customIp, services);
      get().applyState(next);
      if (mode === 'off' && prevMode === 'off' && services !== undefined) {
        return true;
      }
      const ru = get().lang === 'ru';
      const noServicesSelected =
        next.game_settings.twitch_1080p_mode !== 'off' &&
        (next.game_settings.geo_services?.length ?? 0) === 0;
      const msg = noServicesSelected
        ? ru
          ? 'Режим выбран — отметьте нужные сервисы ниже'
          : 'Mode selected — choose services below'
        : next.game_settings.twitch_1080p_mode === 'vpn'
          ? ru
            ? 'Обход геоблокировок включён через VPN'
            : 'Geo-bypass enabled via VPN split-routing'
          : next.game_settings.twitch_1080p_mode === 'sni_proxy'
            ? ru
              ? `Обход геоблокировок включён через SNI-прокси ${next.game_settings.twitch_sni_active_ip ?? ''}`.trim()
              : `Geo-bypass enabled via SNI proxy ${next.game_settings.twitch_sni_active_ip ?? ''}`.trim()
            : ru
              ? 'Обход геоблокировок выключен'
              : 'Geo-bypass disabled';
      get().showToast(msg, noServicesSelected ? 'info' : 'ok');
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return false;
    }
  },

  async generateWarpProfile(
    format: 'wireguard' | 'amneziawg' | 'masque-accepted' = 'amneziawg',
    options?: import('./types').WarpGeneratorOptions,
  ) {
    try {
      const next = await api.generateWarpProfile(format, options);
      get().applyState(next);
      const copy = warpStatus(get().lang);
      const missing = missingComponent('wireguard', next.capabilities); // Exposed WARP formats use managed runtime.
      get().showToast(missing ? copy.created + ' ' + copy.missing : copy.created, 'ok');
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return false;
    }
  },

  async runTargetedScan(favoritesOnly: boolean, targetDomain?: string) {
    const cur = get().state;
    const lang = get().lang;
    if (cur?.mode === 'vpn') {
      get().showToast(t(lang, 'combined.strategyHint'), 'info');
      return;
    }
    if (cur?.scan.running) {
      return;
    }
    set((s) => ({
      scanSummaryDismissed: false,
      state: s.state
        ? {
            ...s.state,
            busy: 'failover',
            scan: {
              ...s.state.scan,
              running: true,
              done: 0,
              total: 0,
              current: '',
              current_id: '',
              started_at: Math.floor(Date.now() / 1000),
              finished_at: null,
              phase: 'control',
              quick: false,
              entries: [],
            },
          }
        : null,
    }));
    get().showToast(t(lang, 'toast.scanStarted'), 'info');
    try {
      const next = await api.runTargetedScan(favoritesOnly, targetDomain);
      get().applyState(next);
      if (next.scan.phase === 'aborted_control_down') {
        get().showToast(t(lang, 'scan.summaryAborted'), 'error');
      } else if (next.scan.best_strategy_name) {
        get().showToast(
          t(lang, 'scan.selectedToast', {
            name: next.scan.best_strategy_name,
            ok: next.scan.best_ok,
            total: next.scan.best_total,
            ms: next.scan.best_avg_ms,
          }),
          'ok',
        );
      } else if (next.scan.phase !== 'cancelled') {
        get().showToast(t(lang, 'scan.summaryNoBetter'), 'info');
      }
    } catch (err) {
      const msg = extractErrorMessage(err);
      set((s) => ({
        state: s.state
          ? {
              ...s.state,
              busy: '',
              scan: { ...s.state.scan, running: false },
            }
          : null,
      }));
      get().showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async reinstallZapret() {
    try {
      const next = await api.reinstallZapret();
      get().applyState(next);
      get().showToast(
        get().lang === 'ru' ? 'Zapret переустановлен начисто' : 'Zapret reinstalled cleanly',
        'ok',
      );
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return false;
    }
  },

  async checkTwitchSni(customIp?: string) {
    try {
      const res = await api.checkTwitchSni(customIp);
      const refreshed = await api.getState();
      get().applyState(refreshed);
      const ru = get().lang === 'ru';
      get().showToast(
        res.ok
          ? ru
            ? `SNI-прокси ${res.ip} работает (${res.ms} мс)`
            : `SNI proxy ${res.ip} verified (${res.ms} ms)`
          : ru
            ? `SNI-прокси ${res.ip} недоступен: ${res.detail}`
            : `SNI proxy ${res.ip} failed: ${res.detail}`,
        res.ok ? 'ok' : 'error',
      );
      return res;
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return null;
    }
  },

  async applyGameFix(fixId: string, enabled: boolean, applyRecommended: boolean) {
    try {
      const next = await api.applyGameFix(fixId, enabled, applyRecommended);
      get().applyState(next);
      get().showToast(
        t(get().lang, enabled ? 'games.fixApplied' : 'games.fixDisabled'),
        enabled ? 'ok' : 'info',
      );
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async updateFlowsealIpset() {
    try {
      const next = await api.updateFlowsealIpset();
      get().applyState(next);
      get().showToast(t(get().lang, 'games.ipsetUpdated'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async testGameFixes() {
    set({ testingGames: true });
    try {
      const report = await api.testGameFixes();
      set({ gameTestReport: report });
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      set({ testingGames: false });
    }
  },

  async probeCustomGameServer(address: string) {
    set({ probingCustomServer: true });
    try {
      const result = await api.probeCustomGameServer(address);
      set({ customServerResult: result });
      return result;
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return null;
    } finally {
      set({ probingCustomServer: false });
    }
  },

  async addCustomGameIp(address: string, mode: 'bypass' | 'exclude') {
    try {
      const next = await api.addCustomGameIp(address, mode);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async removeCustomGameIp(cidr: string, mode: 'bypass' | 'exclude') {
    try {
      const next = await api.removeCustomGameIp(cidr, mode);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async applyGameScenario(scenario: 'all_games' | 'normal' | 'faceit_eu' | 'games_bypass' | 'low_ping') {
    try {
      const next = await api.applyGameScenario(scenario);
      get().applyState(next);
      get().showToast(t(get().lang, 'games.fixApplied'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async toggleTgProxy(enabled: boolean) {
    try {
      const next = await api.toggleTgProxy(enabled);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async updateTgProxySettings(patch: TgProxySettingsPatch) {
    try {
      const next = await api.updateTgProxySettings(patch);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async regenerateTgProxySecret() {
    try {
      const next = await api.regenerateTgProxySecret();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async replaceTele2DriveConfig() {
    try {
      const next = await api.replaceTele2DriveConfig();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async testTgProxy() {
    set({ testingTgProxy: true });
    try {
      const report = await api.testTgProxy();
      set({ tgProxyTestReport: report });
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      set({ testingTgProxy: false });
    }
  },

  async updateUiPrefs(patch: UiPrefsPatch) {
    try {
      const next = await api.updateUiPrefs(patch);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async refreshSystemTheme() {
    try {
      const next = await api.refreshSystemTheme();
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async reconnectDaemon() {
    try {
      const next = await api.reconnectDaemon();
      get().applyState(next, true);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async runCheck(services = null, failedOnly = false) {
    try {
      const lang = get().lang;
      const ru = lang === 'ru';
      get().showToast(t(lang, 'toast.checkStarted'), 'info');
      const next = await api.runCheck(services, failedOnly);
      get().applyState(next);
      const checkedIds =
        services && services.length > 0 ? services : next.monitored_services;
      const total = checkedIds.length;
      let ok = 0;
      for (const id of checkedIds) {
        if (summarizeServiceProbes(next.results[id] ?? []).health === 'ok') ok += 1;
      }
      if (total === 0) {
        get().showToast(ru ? 'Нет сервисов для проверки' : 'No services to check', 'info');
      } else {
        get().showToast(
          ru
            ? `Проверка завершена: ${ok}/${total} доступно`
            : `Check complete: ${ok}/${total} reachable`,
          ok === total ? 'ok' : 'info',
        );
      }
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async runFailover(strategyId = null, force = false, quick = true) {
    if (get().state?.mode === 'vpn' && (force || !strategyId)) {
      get().showToast(t(get().lang, 'combined.strategyHint'), 'info');
      return;
    }
    try {
      if (!strategyId) {
        const cur = get().state;
        if (cur) {
          set({
            scanSummaryDismissed: false,
            state: {
              ...cur,
              scan: {
                running: true,
                done: 0,
                total: 0,
                current: '',
                current_id: '',
                started_at: Math.floor(Date.now() / 1000),
                finished_at: null,
                phase: 'control',
                quick,
                best_strategy_id: null,
                best_strategy_name: null,
                best_ok: 0,
                best_total: 0,
                best_avg_ms: 0,
                entries: [],
              },
            },
          });
        }
        get().showToast(t(get().lang, 'toast.scanStarted'), 'info');
      }
      const next = await api.runFailover(strategyId, force, quick);
      get().applyState(next);
      if (!strategyId && !next.scan.running) {
        const lang = get().lang;
        if (next.scan.phase === 'aborted_control_down') {
          get().showToast(t(lang, 'scan.summaryAborted'), 'error');
        } else if (next.scan.best_strategy_name) {
          get().showToast(
            t(lang, 'scan.selectedToast', {
              name: next.scan.best_strategy_name,
              ok: next.scan.best_ok,
              total: next.scan.best_total,
              ms: next.scan.best_avg_ms,
            }),
            'ok',
          );
        } else if (next.scan.phase !== 'cancelled') {
          get().showToast(t(lang, 'scan.summaryNoBetter'), 'info');
        }
      }
    } catch (err) {
      const msg = extractErrorMessage(err);
      if (!strategyId) {
        set((s) => ({
          state: s.state
            ? {
                ...s.state,
                busy: '',
                scan: { ...s.state.scan, running: false },
              }
            : null,
        }));
      }
      void api.getState().then(get().applyState).catch(() => {});
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async cancelScan() {
    try {
      const next = await api.cancelScan();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.scanCancelled'), 'info');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async undoStrategy() {
    try {
      const next = await api.undoStrategy();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.strategyUndone'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async importStrategy(name: string, content: string, applyNow: boolean) {
    try {
      const next = await api.importStrategy(name, content, applyNow);
      get().applyState(next);
      get().showToast(t(get().lang, 'strategies.importSuccess'), 'ok');
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return false;
    }
  },

  async exportStrategyLink(strategyId: string) {
    try {
      return await api.exportStrategyLink(strategyId);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return null;
    }
  },

  async checkUpdates() {
    try {
      const next = await api.checkUpdates();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.updatesChecked'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async installOfficialZapret() {
    try {
      const next = await api.installOfficialZapret();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.zapretInstalled'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  installingSingbox: false,
  async installSingbox() {
    if (get().installingSingbox) return;
    set({ installingSingbox: true });
    try {
      const next = await api.installSingbox();
      get().applyState(next);
      if (!next.capabilities.singbox_found) throw new Error(t(get().lang, 'banner.singboxMissing'));
      get().showToast(t(get().lang, 'banner.singboxInstalled'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      set({ installingSingbox: false, downloadProgress: null });
    }
  },

  async saveAppRules(rules: AppRouteRule[], defaultRoute: string, combined = false) {
    try {
      const next = combined
        ? await api.saveCombinedRules(rules, defaultRoute)
        : await api.saveAppRules(rules, defaultRoute);
      get().applyState(next);
      get().showToast(t(get().lang, combined && next.combined_pending ? 'combined.saved' : 'toast.rulesSaved'), 'ok');
      return true;
    } catch (err) {
      try { get().applyState(await api.getState()); } catch { /* keep original error */ }
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error');
      return false;
    }
  },

  async saveDomainRules(rules: DomainRouteRule[]) {
    try {
      const next = await api.saveDomainRules(rules);
      get().applyState(next);
      let applied = true;
      if (next.combined_pending && next.active_profile) {
        applied = next.mode === 'combined'
          ? await get().connectCombined(next.active_profile)
          : next.mode === 'vpn'
            ? await get().connectVpn(next.active_profile)
            : true;
      }
      if (applied) get().showToast(t(get().lang, 'toast.rulesSaved'), 'ok');
      return applied;
    } catch (err) {
      try { get().applyState(await api.getState()); } catch { /* keep original error */ }
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error');
      return false;
    }
  },

  async switchDefaultRouteToVpn(clearExceptions: boolean) {
    const current = get().state;
    const lang = get().lang;
    if (!current) return false;
    const isNonVpnException = (route: string) =>
      current.mode === 'vpn' ? route === 'direct' : route !== 'vpn';
    const prevAppRules = current.combined_rules;
    const prevDefault = current.combined_default_route;
    const prevDomainRules = current.domain_rules ?? [];
    const nonVpnAppRules = prevAppRules.filter((r) => isNonVpnException(r.route));
    const nonVpnDomainRules = prevDomainRules.filter((r) => isNonVpnException(r.route));
    const totalExceptions = nonVpnAppRules.length + nonVpnDomainRules.length;

    try {
      let next: AppState;
      if (!clearExceptions) {
        next = await api.saveCombinedRules(prevAppRules, 'vpn');
      } else {
        const keptApps = prevAppRules.filter((r) => !isNonVpnException(r.route));
        const keptDomains = prevDomainRules.filter((r) => !isNonVpnException(r.route));
        next = await api.saveCombinedRules(keptApps, 'vpn');
        if (nonVpnDomainRules.length > 0) {
          try {
            next = await api.saveDomainRules(keptDomains);
          } catch (domErr) {
            let rollbackFailed = false;
            try {
              await api.saveCombinedRules(prevAppRules, prevDefault);
            } catch {
              rollbackFailed = true;
            }
            try {
              await api.saveDomainRules(prevDomainRules);
            } catch {
              rollbackFailed = true;
            }
            try {
              get().applyState(await api.getState());
            } catch { /* keep original error */ }
            const baseMsg = extractErrorMessage(domErr);
            const fullMsg = rollbackFailed
              ? (lang === 'ru'
                ? `${baseMsg} (откат правил завершился с ошибкой — проверьте раздел «Маршрутизация»)`
                : `${baseMsg} (rule rollback also failed — check Routing)`)
              : baseMsg;
            get().showToast(fullMsg, 'error');
            return false;
          }
        }
      }

      get().applyState(next);
      let reconnected = true;
      if (next.combined_pending && next.active_profile) {
        if (next.mode === 'combined') {
          reconnected = await get().connectCombined(next.active_profile);
        } else if (next.mode === 'vpn') {
          reconnected = await get().connectVpn(next.active_profile);
        }
      }
      if (reconnected) {
        get().showToast(
          clearExceptions
            ? (lang === 'ru'
              ? `Весь трафик направлен через VPN (сброшено исключений: ${totalExceptions})`
              : `All traffic routed via VPN (${totalExceptions} exceptions cleared)`)
            : (lang === 'ru'
              ? 'Маршрут по умолчанию переключён на VPN (исключения сохранены)'
              : 'Default route switched to VPN (exceptions preserved)'),
          'ok',
        );
      }
      return reconnected;
    } catch (err) {
      try { get().applyState(await api.getState()); } catch { /* keep original error */ }
      get().showToast(extractErrorMessage(err), 'error');
      return false;
    }
  },


  async saveWatchlist(entries: WatchEntry[], removeDomains: string[] = []) {
    try { get().applyState(await api.saveWatchlist(entries, removeDomains)); get().showToast(t(get().lang, 'toast.watchlistSaved'), 'ok'); return true; }
    catch (err) { get().showToast(t(get().lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error'); return false; }
  },

  async fixSiteNow(watchId: string) {
    try { get().applyState(await api.fixSiteNow(watchId)); get().showToast(t(get().lang, 'toast.siteFixDone'), 'ok'); return true; }
    catch (err) { try { get().applyState(await api.getState()); } catch { /* original error */ } get().showToast(t(get().lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error'); return false; }
  },

  async rollbackSiteFix(watchId: string) {
    try { get().applyState(await api.rollbackSiteFix(watchId)); get().showToast(t(get().lang, 'toast.siteFixRolledBack'), 'info'); return true; }
    catch (err) { get().showToast(t(get().lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error'); return false; }
  },

  async recoverNetwork() {
    try {
      get().applyState(await api.recoverNetwork());
      get().showToast(get().lang === 'ru' ? 'Сеть восстановлена: Zapret и VPN остановлены, правила ZHub сняты' : 'Network recovered: Zapret and VPN stopped, ZHub rules removed', 'info');
      return true;
    } catch (err) {
      try { get().applyState(await api.getState()); } catch { /* original error */ }
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error');
      return false;
    }
  },

  async connectCombined(id: string) {
    const request = ++networkRequest;
    if (needsInstall(get(), 'combined', id)) return false;
    try {
      const next = await api.connectCombined(id);
      if (!confirmNetworkReply(request, next, 'combined', id)) return false;
      get().showToast(t(get().lang, 'combined.on'), 'ok');
      return true;
    } catch (err) {
      reportNetworkError(err, request);
      return false;
    }
  },

  async connectVpn(id: string) {
    const request = ++networkRequest;
    if (needsInstall(get(), 'vpn', id)) return false;
    try {
      const next = await api.connectVpn(id);
      if (!confirmNetworkReply(request, next, 'vpn', id)) return false;
      const current = get().state!;
      get().showToast(isGeneratedWarp(current.active_profile) ? warpStatus(get().lang, current.masque_status).active : t(get().lang, 'toast.vpnConnected'), 'ok');
      return true;
    } catch (err) {
      reportNetworkError(err, request);
      return false;
    }
  },

  async pingVpn(id: string | string[]) {
    try {
      const next = Array.isArray(id) ? await api.pingVpnBatch(id) : await api.pingVpn(id);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async deleteVpn(id: string) {
    try {
      const next = await api.deleteVpn(id);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.vpnDeleted'), 'info');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async deleteVpnGroup(groupKey: string) {
    try {
      const next = await api.deleteVpnGroup(groupKey);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.vpnDeleted'), 'info');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },
};
});

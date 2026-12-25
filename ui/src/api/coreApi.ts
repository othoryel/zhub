import { Channel, invoke, isTauri } from '@tauri-apps/api/core';
import type {
  AppRouteRule,
  AppState,
  DiagnosticReport,
  DownloadProgress,
  InstalledApp,
  NetworkReport,
  SaveZapretConfigRequest,
  ScanProgress,
  SettingsPatch,
  SiteDoctorReport,
  UiPrefsPatch,
  WatchEntry,
  ZapretConfig,
  ZapretConfigPayload,
  DomainRouteRule,
} from '../types';
import { acceptsCombined, normalizeDomainRule } from '../utils/routing';
import {
  nowSec,
  MOCK_IS_LINUX,
  computeMockTheme,
  mockState,
  syncMockSites,
  runningCombinedRules,
  setRunningCombinedRules,
  mockPolicyKey,
  mockZapretConfig,
  setMockZapretConfig,
  mockExcludeDomains,
  setMockExcludeDomains,
  mockScanTimer,
  setMockScanTimer,
  mockWatchDomain,
  mockUpsertDecision,
  cloneState,
  bumpAndEmit,
  emitScan,
  emitDownload,
  sleep,
  toBase64Url,
  buildMockPreviews,
} from './mockState';

export const coreApi = {
  async tele2driveInstalled(): Promise<boolean> {
    return isTauri() ? invoke<boolean>('tele2drive_installed') : false;
  },

  async tele2driveVersionInfo(online: boolean): Promise<{
    installed: boolean;
    current: string | null;
    latest: string | null;
    update: boolean;
  }> {
    if (isTauri()) {
      return invoke('tele2drive_version_info', { online });
    }
    return { installed: true, current: '1.8.0', latest: online ? '1.8.1' : null, update: online };
  },

  async resolveHostIp(host: string): Promise<string | null> {
    if (!isTauri()) return null;
    try {
      return await invoke<string | null>('resolve_host_ip', { host });
    } catch {
      return null;
    }
  },

  async installTele2drive(onProgress: (percent: number) => void): Promise<boolean> {
    if (!isTauri()) throw new Error('Desktop only');
    const progress = new Channel<number>();
    progress.onmessage = onProgress;
    return invoke<boolean>('install_tele2drive', { progress });
  },

  async openTele2drive(): Promise<void> {
    return invoke<void>('open_tele2drive');
  },

  async tunnelOctets(): Promise<[number, number] | null> {
    if (isTauri()) return invoke<[number, number] | null>('tunnel_octets');
    const seconds = nowSec() - (mockState.tunnel_started_at ?? nowSec());
    return [seconds * 1240000, seconds * 86500];
  },
  async getState(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('get_state');
    return cloneState();
  },

  async setMode(mode: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('set_mode', { mode });
    if (mode === 'combined') {
      return coreApi.connectCombined(mockState.combined_profile ?? mockState.profiles[0]?.id ?? '');
    }
    mockState.combined_pending = false;
    mockState.mode = mode;
    setRunningCombinedRules(mockPolicyKey());
    mockState.tunnel_started_at = mode === 'vpn' ? nowSec() : null;
    mockState.zapret_active = mode === 'zapret';
    if (mode !== 'vpn') mockState.active_profile = null;
    else if (!mockState.active_profile && mockState.profiles.length > 0) {
      mockState.active_profile = mockState.profiles[0].id;
    }
    return bumpAndEmit({ name: 'mode', detail: `Switched mode to ${mode}`, ok: true });
  },

  async updateSettings(patch: SettingsPatch): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('update_settings', { patch });
    if (patch.auto_check !== undefined) mockState.auto_check = patch.auto_check;
    if (patch.check_interval_minutes !== undefined) {
      mockState.check_interval_minutes = Math.max(1, patch.check_interval_minutes);
    }
    if (patch.auto_strategy !== undefined) mockState.auto_strategy = patch.auto_strategy;
    if (patch.notifications !== undefined) mockState.notifications = patch.notifications;
    if (patch.simple_mode !== undefined) mockState.simple_mode = patch.simple_mode;
    if (patch.zapret_on_boot !== undefined) mockState.zapret_on_boot = patch.zapret_on_boot;
    const prevAutostart = mockState.autostart;
    const prevEngine = mockState.zapret_engine;
    if (patch.autostart !== undefined) mockState.autostart = patch.autostart;
    if (patch.start_minimized !== undefined) mockState.start_minimized = patch.start_minimized;
    if (patch.autostart !== undefined || patch.start_minimized !== undefined) {
      mockState.autostart_report = mockState.autostart
        ? {
            environment: MOCK_IS_LINUX ? 'hyprland-ryoku' : 'windows',
            xdg_entry: MOCK_IS_LINUX,
            session_entry: MOCK_IS_LINUX ? '/home/user/.config/hypr/user.lua' : null,
            detail: MOCK_IS_LINUX
              ? 'XDG autostart entry and Ryoku Hyprland session entry are present'
              : 'Windows Run registry autostart is enabled',
          }
        : {
            environment: MOCK_IS_LINUX ? 'hyprland-ryoku' : 'windows',
            xdg_entry: false,
            session_entry: null,
            detail: 'Autostart is disabled',
          };
    }
    if (patch.close_to_tray !== undefined) mockState.close_to_tray = patch.close_to_tray;
    if (patch.minimize_to_tray !== undefined) mockState.minimize_to_tray = patch.minimize_to_tray;
    if (patch.zapret_engine !== undefined) {
      const nextEngine = patch.zapret_engine === 'zapret1' ? 'zapret1' : 'zapret2';
      mockState.zapret_engine = nextEngine;
      mockState.zapret_install.engine = nextEngine;
      mockState.zapret_install.installed =
        nextEngine === 'zapret2'
          ? mockState.zapret_install.v2_installed
          : mockState.zapret_install.v1_installed;
      mockState.zapret_install.installed_version =
        nextEngine === 'zapret2'
          ? mockState.zapret_install.v2_version
          : mockState.zapret_install.v1_version;
      mockState.zapret_install.binary_path = MOCK_IS_LINUX
        ? nextEngine === 'zapret2'
          ? '/var/lib/zhub/zapret2/nfqws2'
          : '/var/lib/zhub/zapret/nfqws'
        : nextEngine === 'zapret2'
          ? 'C:\\ProgramData\\zhub\\zapret2\\bin\\winws2.exe'
          : 'C:\\ProgramData\\zhub\\zapret\\bin\\winws.exe';
      mockState.zapret_install.install_dir = MOCK_IS_LINUX
        ? nextEngine === 'zapret2'
          ? '/var/lib/zhub/zapret2'
          : '/var/lib/zhub/zapret'
        : nextEngine === 'zapret2'
          ? 'C:\\ProgramData\\zhub\\zapret2'
          : 'C:\\ProgramData\\zhub\\zapret';
    }
    if (patch.monitored_services !== undefined) mockState.monitored_services = [...patch.monitored_services];
    if (patch.favorite_services !== undefined) mockState.favorite_services = [...patch.favorite_services];
    if (patch.favorite_strategies !== undefined) mockState.favorite_strategies = [...patch.favorite_strategies];
    if (patch.startup_vpn_profile !== undefined) mockState.startup_vpn_profile = patch.startup_vpn_profile;
    if (patch.site_hosts) mockState.site_hosts = patch.site_hosts;
    if (patch.custom_domains !== undefined) mockState.custom_domains = [...patch.custom_domains];
    if (patch.custom_domains || patch.site_hosts) syncMockSites();
    if (patch.auto_fix_sites !== undefined) mockState.auto_fix_sites = patch.auto_fix_sites;
    if (patch.watchlist !== undefined) mockState.watchlist = JSON.parse(JSON.stringify(patch.watchlist));

    if (patch.auto_check !== undefined || patch.check_interval_minutes !== undefined) {
      mockState.next_check_at = mockState.auto_check
        ? nowSec() + mockState.check_interval_minutes * 60
        : null;
    }
    if (patch.zapret_engine !== undefined && mockState.zapret_engine !== prevEngine) {
      return bumpAndEmit({
        name: 'engine',
        detail: `Switched DPI engine to ${mockState.zapret_engine}`,
        ok: true,
      });
    }
    if (patch.autostart !== undefined && patch.autostart !== prevAutostart) {
      return bumpAndEmit({
        name: 'autostart',
        detail: patch.autostart ? 'Autostart enabled' : 'Autostart disabled',
        ok: true,
      });
    }
    return bumpAndEmit();
  },

  async updateUiPrefs(patch: UiPrefsPatch): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('update_ui_prefs', { patch });
    mockState.ui_prefs = {
      ...mockState.ui_prefs,
      ...(patch.language !== undefined ? { language: patch.language } : {}),
      ...(patch.theme_mode !== undefined ? { theme_mode: patch.theme_mode } : {}),
      ...(patch.accent_source !== undefined ? { accent_source: patch.accent_source } : {}),
      ...(patch.custom_accent !== undefined ? { custom_accent: patch.custom_accent } : {}),
      ...(patch.effect_mode !== undefined ? { effect_mode: patch.effect_mode } : {}),
    };
    mockState.detected_theme = computeMockTheme(
      mockState.ui_prefs.theme_mode,
      mockState.ui_prefs.accent_source,
      mockState.ui_prefs.custom_accent,
    );
    return bumpAndEmit();
  },

  async refreshSystemTheme(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('refresh_system_theme');
    mockState.detected_theme = computeMockTheme(
      mockState.ui_prefs.theme_mode,
      mockState.ui_prefs.accent_source,
      mockState.ui_prefs.custom_accent,
    );
    return bumpAndEmit();
  },

  async reconnectDaemon(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('reconnect_daemon');
    await sleep(220);
    if (MOCK_IS_LINUX) {
      mockState.capabilities.daemon_connected = true;
      mockState.capabilities.is_admin = true;
    }
    return bumpAndEmit({
      name: 'mode',
      detail: 'Reconnected to zhub-daemon',
      ok: true,
    });
  },

  async runCheck(services: string[] | null, failed_only: boolean): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('run_check', { services, failed_only });
    const ids = services ?? mockState.monitored_services;
    const targets = failed_only
      ? ids.filter((id) => !(mockState.results[id]?.[0]?.ok))
      : ids;
    for (const id of targets) {
      const ok = Math.random() > 0.15;
      const ms = ok ? Math.round(45 + Math.random() * 140) : 4000;
      const item = mockState.catalog.find(c => c.id === id);
      const urls = item?.checks.length ? item.checks : ['https://' + (item?.domains[0] ?? id + '.com')];
      mockState.results[id] = urls.map(url => ({
          service_id: id, url,
          ok,
          status: ok ? 200 : null,
          ms,
          dns_ms: ok ? 14 : 20,
          tcp_ms: ok ? 28 : 55,
          tls_ms: ok ? 38 : null,
          ttfb_ms: ok ? Math.max(10, ms - 80) : null,
          failure_stage: ok ? '' : 'tls',
          error: ok ? '' : 'TLS handshake timeout',
          detail: ok ? 'HTTP 200 OK' : 'Connection reset',
          throughput_kbps: ok && item?.supports_cdn ? Math.round(15000 + Math.random() * 25000) : null,
          udp_ok: ok && item?.supports_udp ? true : null,
      }));
    }
    mockState.checked_at = nowSec();
    if (mockState.auto_check) {
      mockState.next_check_at = nowSec() + mockState.check_interval_minutes * 60;
    }
    const okProbes = ids
      .map((id) => mockState.results[id]?.[0])
      .filter((p): p is NonNullable<typeof p> => Boolean(p && p.ok));
    const okCount = okProbes.length;
    const avgMs =
      okProbes.length > 0
        ? Math.round(okProbes.reduce((sum, p) => sum + p.ms, 0) / okProbes.length)
        : 0;
    mockState.stability_history.push({
      ts: nowSec(),
      ok: okCount,
      total: ids.length,
      avg_ms: avgMs,
      mode: mockState.mode,
      strategy: mockState.active_strategy,
    });
    if (mockState.stability_history.length > 288) {
      mockState.stability_history = mockState.stability_history.slice(-288);
    }
    return bumpAndEmit({
      name: 'check',
      detail: `Checked ${targets.length} services (${okCount}/${ids.length} reachable)`,
      ok: okCount === ids.length,
    });
  },

  async runFailover(strategy_id: string | null, force: boolean, quick: boolean): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('run_failover', { strategy_id, force, quick });
    if (strategy_id) {
      mockState.active_strategy = strategy_id;
      mockState.undo_available = true;
      return bumpAndEmit({
        name: 'strategy',
        detail: `Applied strategy ${strategy_id}${force ? ' (forced)' : ''}`,
        ok: true,
      });
    }
    const list = quick ? mockState.strategies.slice(0, 3) : mockState.strategies;
    const startedAt = nowSec();
    const entries: ScanProgress['entries'] = [];
    emitScan({
      running: true,
      done: 0,
      total: list.length,
      current: list[0]?.name ?? '',
      current_id: list[0]?.id ?? '',
      started_at: startedAt,
      finished_at: null,
      phase: 'control',
      quick,
      best_strategy_id: null,
      best_strategy_name: null,
      best_ok: 0,
      best_total: 0,
      best_avg_ms: 0,
      entries: [],
    });
    let idx = 0;
    let bestEntry: ScanProgress['entries'][number] | null = null;
    if (mockScanTimer !== null) window.clearInterval(mockScanTimer);
    setMockScanTimer(window.setInterval(() => {
      const strat = list[idx];
      if (!strat) {
        if (mockScanTimer !== null) {
          window.clearInterval(mockScanTimer);
          setMockScanTimer(null);
        }
        return;
      }
      const okCount = idx === 0 ? 5 : Math.max(2, 5 - idx);
      const avgMs = 86 + idx * 19;
      const score = Math.round((okCount / 5) * 100 - idx * 3);
      const isNewBest = !bestEntry || score > bestEntry.score;
      const entry: ScanProgress['entries'][number] = {
        strategy_id: strat.id,
        strategy_name: strat.name,
        status: isNewBest ? 'best' : 'passed',
        ok: okCount,
        total: 5,
        avg_ms: avgMs,
        score,
        detail: `${okCount}/5 ok`,
        services: [
          { id: 'youtube', ok: true, ms: avgMs - 8 },
          { id: 'discord', ok: true, ms: avgMs + 6 },
          { id: 'telegram', ok: okCount >= 5, ms: okCount >= 5 ? avgMs + 14 : 4000 },
          { id: 'github', ok: okCount >= 4, ms: avgMs - 12 },
          { id: 'cloudflare', ok: true, ms: 42 },
        ],
      };
      if (isNewBest) {
        bestEntry = entry;
      }
      entries.push(entry);
      mockState.ratings[strat.id] = {
        ok: okCount,
        total: 5,
        score,
        avg_ms: avgMs,
        tested_at: nowSec(),
      };
      idx += 1;
      if (idx >= list.length) {
        if (mockScanTimer !== null) {
          window.clearInterval(mockScanTimer);
          setMockScanTimer(null);
        }
        const finalScan: ScanProgress = {
          running: false,
          done: list.length,
          total: list.length,
          current: '',
          current_id: '',
          started_at: startedAt,
          finished_at: nowSec(),
          phase: 'done',
          quick,
          best_strategy_id: bestEntry?.strategy_id ?? null,
          best_strategy_name: bestEntry?.strategy_name ?? null,
          best_ok: bestEntry?.ok ?? 0,
          best_total: bestEntry?.total ?? 0,
          best_avg_ms: bestEntry?.avg_ms ?? 0,
          entries: [...entries],
        };
        emitScan(finalScan);
        if (bestEntry) {
          mockState.active_strategy = bestEntry.strategy_id;
        }
        bumpAndEmit({
          name: 'scan',
          detail: `Selected ${bestEntry?.strategy_id ?? 'default'} (score ${bestEntry?.score ?? 0})`,
          ok: true,
        });
      } else {
        const nextStrat = list[idx];
        emitScan({
          running: true,
          done: idx,
          total: list.length,
          current: nextStrat.name,
          current_id: nextStrat.id,
          started_at: startedAt,
          finished_at: null,
          phase: idx % 2 === 0 ? 'probing' : 'canary',
          quick,
          best_strategy_id: bestEntry?.strategy_id ?? null,
          best_strategy_name: bestEntry?.strategy_name ?? null,
          best_ok: bestEntry?.ok ?? 0,
          best_total: bestEntry?.total ?? 0,
          best_avg_ms: bestEntry?.avg_ms ?? 0,
          entries: [
            ...entries,
            {
              strategy_id: nextStrat.id,
              strategy_name: nextStrat.name,
              status: 'testing',
              ok: 0,
              total: 5,
              avg_ms: 0,
              score: 0,
              detail: '',
              services: [],
            },
          ],
        });
      }
    }, 700));
    return bumpAndEmit();
  },

  async cancelScan(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('cancel_scan');
    if (mockScanTimer !== null) {
      window.clearInterval(mockScanTimer);
      setMockScanTimer(null);
    }
    emitScan({
      ...mockState.scan,
      running: false,
      current: '',
      current_id: '',
      finished_at: nowSec(),
      phase: 'cancelled',
    });
    return bumpAndEmit({ name: 'scan', detail: 'Scan cancelled', ok: false });
  },

  async undoStrategy(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('undo_strategy');
    mockState.active_strategy = 'general_multisplit';
    mockState.undo_available = false;
    return bumpAndEmit({ name: 'strategy', detail: 'Reverted to general_multisplit', ok: true });
  },

  async getZapretConfig(strategy_id: string | null): Promise<ZapretConfigPayload> {
    if (isTauri()) return invoke<ZapretConfigPayload>('get_zapret_config', { strategy_id });
    const previews = buildMockPreviews(mockZapretConfig);
    return {
      config: JSON.parse(JSON.stringify(mockZapretConfig)) as ZapretConfig,
      custom_domains: [...mockState.custom_domains],
      exclude_domains: [...mockExcludeDomains],
      linux_preview: previews.linux,
      winws_preview: previews.winws,
      strategy_id: strategy_id ?? mockState.active_strategy,
      raw_warning: '',
    };
  },

  async saveZapretConfig(payload: SaveZapretConfigRequest): Promise<ZapretConfigPayload> {
    if (isTauri()) return invoke<ZapretConfigPayload>('save_zapret_config', { payload });
    setMockZapretConfig(JSON.parse(JSON.stringify(payload.config)) as ZapretConfig);
    mockState.custom_domains = [...payload.custom_domains];
    setMockExcludeDomains([...payload.exclude_domains]);
    const previews = buildMockPreviews(mockZapretConfig);
    bumpAndEmit({
      name: 'config',
      detail: payload.apply_now ? 'Saved and applied Zapret config' : 'Saved Zapret config',
      ok: true,
    });
    return {
      config: JSON.parse(JSON.stringify(mockZapretConfig)) as ZapretConfig,
      custom_domains: [...mockState.custom_domains],
      exclude_domains: [...mockExcludeDomains],
      linux_preview: previews.linux,
      winws_preview: previews.winws,
      strategy_id: mockState.active_strategy,
      raw_warning: '',
    };
  },

  async saveCustomStrategy(name: string, config: ZapretConfig): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('save_custom_strategy', { name, config });
    const id = `custom_${name.toLowerCase().replace(/[^a-z0-9]+/g, '_')}_${Date.now()}`;
    mockState.strategies.push({
      id,
      name,
      original: false,
      custom: true,
      source: 'user',
      engine: mockState.zapret_engine,
    });
    return bumpAndEmit({ name: 'strategy', detail: `Created custom strategy "${name}"`, ok: true });
  },

  async deleteCustomStrategy(id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('delete_custom_strategy', { id });
    mockState.strategies = mockState.strategies.filter((s) => s.id !== id);
    if (mockState.active_strategy === id) mockState.active_strategy = 'general_alt6';
    return bumpAndEmit({ name: 'strategy', detail: `Deleted custom strategy ${id}`, ok: true });
  },

  async importStrategy(name: string, content: string, apply_now: boolean): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('import_strategy', { name, content, apply_now });
    const trimmedContent = content.trim();
    if (!trimmedContent) {
      throw new Error('Strategy content is empty');
    }
    const cleanName = name.trim() || 'Imported strategy';
    const baseSlug =
      cleanName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '') || 'imported';
    let id = `custom-${baseSlug}`;
    if (mockState.strategies.some((s) => s.id === id)) {
      id = `custom-${baseSlug}-${Date.now().toString(36).slice(-4)}`;
    }
    mockState.strategies.push({
      id,
      name: cleanName,
      original: false,
      custom: true,
      source: 'user',
      engine: mockState.zapret_engine,
    });
    if (apply_now) {
      mockState.active_strategy = id;
      mockState.undo_available = true;
    }
    return bumpAndEmit({ name: 'import', detail: `Imported custom strategy: ${id}`, ok: true });
  },

  async exportStrategyLink(strategy_id: string): Promise<string> {
    if (isTauri()) return invoke<string>('export_strategy_link', { strategy_id });
    const strat = mockState.strategies.find((s) => s.id === strategy_id);
    const payload = JSON.stringify({
      v: 1,
      id: strategy_id,
      name: strat?.name ?? strategy_id,
      config: mockZapretConfig,
    });
    return `zhub://strategy/${toBase64Url(payload)}`;
  },

  async checkUpdates(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('check_updates');
    mockState.updates = {
      ...mockState.updates,
      zhub_current: '1.3.2',
      zhub_latest: '1.3.2',
      zhub_update_available: false,
      zhub_installable_tag: null,
      zhub_release_url: 'https://github.com/othoryel/zhub/releases/tag/v1.3.2',
      zhub_release_notes: 'Improved DPI diagnostics, faster strategy scanner, UI polish.',
      zapret_installed: mockState.zapret_install.v1_version,
      zapret_latest: 'v72.14',
      zapret_update_available: mockState.zapret_install.v1_version !== 'v72.14',
      zapret2_installed: mockState.zapret_install.v2_version,
      zapret2_latest: 'v1.1.0',
      zapret2_update_available: mockState.zapret_install.v2_version !== 'v1.1.0',
      checked_at: nowSec(),
      error: '',
    };
    return bumpAndEmit({ name: 'update', detail: 'Update available: zapret2 v1.1.0', ok: true });
  },

  async installOfficialZapret(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('install_official_zapret');
    const isV2 = mockState.zapret_engine === 'zapret2';
    const targetVer = isV2 ? 'v1.1.0' : 'v72.14';
    const archiveName = isV2 ? 'zapret2-v1.1.0.zip' : 'zapret-v72.14.zip';
    const total = 18_400_000;
    const steps: Array<[DownloadProgress['stage'], number, number, string]> = [
      ['checking', 0, 5, 'Resolving latest official release…'],
      ['downloading', 4_600_000, 28, `Downloading ${archiveName}…`],
      ['downloading', 11_200_000, 58, `Downloading ${archiveName}…`],
      ['downloading', total, 78, 'Download complete'],
      ['verifying', total, 86, 'Verifying SHA-256 checksum…'],
      ['extracting', total, 94, `Extracting ${isV2 ? 'winws2.exe' : 'winws.exe'} and WinDivert64.sys…`],
      ['installing', total, 98, 'Registering components…'],
      ['done', total, 100, `${isV2 ? 'Zapret 2' : 'Zapret'} ${targetVer} installed`],
    ];
    for (const [stage, bytes, percent, message] of steps) {
      emitDownload({ stage, downloaded_bytes: bytes, total_bytes: total, percent, message });
      await sleep(240);
    }
    mockState.zapret_install = {
      ...mockState.zapret_install,
      installed: true,
      installed_version: targetVer,
      windivert_found: true,
      cygwin_found: true,
      config_exists: true,
      hostlist_exists: true,
      missing_files: [],
      ...(isV2
        ? { v2_installed: true, v2_version: targetVer, lua_ready: true }
        : { v1_installed: true, v1_version: targetVer }),
    };
    if (isV2) {
      mockState.updates.zapret2_installed = targetVer;
      mockState.updates.zapret2_update_available = false;
      return bumpAndEmit({ name: 'install', detail: `Installed official Zapret 2 (${targetVer})`, ok: true });
    }
    mockState.updates.zapret_installed = targetVer;
    mockState.updates.zapret_update_available = false;
    return bumpAndEmit({ name: 'install', detail: `Installed official Zapret (${targetVer})`, ok: true });
  },

  async diagnoseInstallation(): Promise<DiagnosticReport> {
    if (isTauri()) return invoke<DiagnosticReport>('diagnose_installation');
    if (MOCK_IS_LINUX) {
      return {
        ok: true,
        items: [
          {
            id: 'zapret_install',
            label: 'Zapret installation',
            ok: true,
            detail: mockState.zapret_install.binary_path,
            severity: 'ok',
          },
          {
            id: 'driver',
            label: 'nfqws / nfqws2',
            ok: true,
            detail: 'nftables queue backend available',
            severity: 'ok',
          },
          {
            id: 'admin_rights',
            label: 'Root / daemon privileges',
            ok: mockState.capabilities.daemon_connected || mockState.capabilities.is_admin,
            detail: mockState.capabilities.daemon_connected
              ? 'Connected to zhub-daemon socket'
              : 'Daemon not connected',
            severity:
              mockState.capabilities.daemon_connected || mockState.capabilities.is_admin
                ? 'ok'
                : 'warn',
          },
          {
            id: 'singbox',
            label: 'sing-box core',
            ok: true,
            detail: '/usr/bin/sing-box',
            severity: 'ok',
          },
        ],
      };
    }
    return {
      ok: true,
      items: [
        { id: 'zapret_install', label: 'winws.exe binary', ok: true, detail: mockState.zapret_install.binary_path, severity: 'ok' },
        { id: 'driver', label: 'WinDivert driver', ok: true, detail: 'WinDivert64.sys verified', severity: 'ok' },
        { id: 'admin_rights', label: 'Administrator privileges', ok: true, detail: 'Running elevated', severity: 'ok' },
        { id: 'singbox', label: 'sing-box core', ok: true, detail: 'Found in app bundle', severity: 'ok' },
      ],
    };
  },

  async diagnoseNetwork(): Promise<NetworkReport> {
    if (isTauri()) return invoke<NetworkReport>('diagnose_network');
    return {
      ok: true,
      interface: 'Ethernet 2',
      local_ip: '192.168.1.42',
      dns_servers: ['1.1.1.1', '9.9.9.9'],
      dns_hijack_suspected: false,
      ipv6_available: false,
      control_ok: true,
      control_ms: 42,
      items: [
        { id: 'dns', label: 'DNS resolver', ok: true, detail: 'No hijacking detected', severity: 'ok' },
        { id: 'control', label: 'Control endpoint', ok: true, detail: '42 ms RTT', severity: 'ok' },
        { id: 'ipv6', label: 'IPv6 connectivity', ok: false, detail: 'Disabled or unavailable', severity: 'info' },
      ],
    };
  },

  async diagnoseSite(url: string): Promise<SiteDoctorReport> {
    if (isTauri()) return invoke<SiteDoctorReport>('diagnose_site', { url });
    await sleep(250);
    const parsed = new URL(/^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`);
    const domain = parsed.hostname.toLowerCase();
    const broken = /telegram|rutracker|blocked/.test(domain);
    return {
      url: parsed.toString(),
      domain,
      verdict: broken ? 'broken' : 'healthy',
      failure_stage: broken ? 'tls' : '',
      suggested_route: broken ? 'zapret_then_vpn' : 'none',
      suggested_domains: [domain],
      items: [
        { id: 'dns', label: 'DNS', ok: true, detail: '18 ms', severity: 'ok' },
        { id: 'tcp', label: 'TCP', ok: true, detail: '34 ms', severity: 'ok' },
        { id: 'tls', label: 'TLS', ok: !broken, detail: broken ? 'TLS handshake timeout' : '48 ms', severity: broken ? 'error' : 'ok' },
        { id: 'http', label: 'HTTP', ok: !broken, detail: broken ? 'No HTTP response' : 'HTTP 200', severity: broken ? 'info' : 'ok' },
        { id: 'control', label: 'Control', ok: true, detail: '42 ms', severity: 'ok' },
      ],
      probe: {
        service_id: 'site_doctor', url: parsed.toString(), ok: !broken, status: broken ? null : 200,
        ms: broken ? 4000 : 142, dns_ms: 18, tcp_ms: 34, tls_ms: broken ? null : 48, ttfb_ms: broken ? null : 42,
        failure_stage: broken ? 'tls' : '', error: broken ? 'TLS handshake timeout' : '',
        detail: broken ? 'RST after ClientHello' : 'HTTP 200 OK', throughput_kbps: broken ? null : 28400, udp_ok: null,
      },
      control_ok: true,
      checked_at: nowSec(),
      detail: broken ? 'RST after ClientHello' : 'HTTP 200 OK',
    };
  },

  async recoverNetwork(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('recover_network');
    mockState.mode = 'off';
    mockState.zapret_active = false;
    mockState.active_profile = null;
    mockState.combined_pending = false;
    mockState.tunnel_started_at = null;
    mockState.boot_suppression = { boot_id: 'mock-boot', manual_off: true };
    return bumpAndEmit({ name: 'recover', detail: 'Network recovery: stopped Zapret, VPN tunnel, routes and tunnel DNS, ZHub firewall rules; system DNS and routes restored', ok: true });
  },

  async listInstalledApps(): Promise<InstalledApp[]> {
    if (isTauri()) return invoke<InstalledApp[]>('list_installed_apps');
    if (MOCK_IS_LINUX) {
      return [
        { name: 'Firefox', process: 'firefox', path: '/usr/lib/firefox/firefox', icon: '', detected_process: true, source: 'desktop' },
        { name: 'Discord', process: 'discord', path: '/usr/bin/discord', icon: '', detected_process: true, source: 'desktop' },
        { name: 'Steam', process: 'steam', path: '/usr/bin/steam', icon: '', detected_process: true, source: 'desktop' },
        { name: 'Vesktop', process: 'vesktop', path: '/usr/bin/vesktop', icon: '', detected_process: true, source: 'desktop' },
      ];
    }
    return [
      { name: 'Discord', process: 'Discord.exe', path: 'C:\\Users\\User\\AppData\\Local\\Discord\\app-1.0.9175\\Discord.exe', icon: '', detected_process: true, source: 'registry' },
      { name: 'Google Chrome', process: 'chrome.exe', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', icon: '', detected_process: true, source: 'registry' },
      { name: 'Telegram Desktop', process: 'Telegram.exe', path: 'C:\\Users\\User\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe', icon: '', detected_process: true, source: 'registry' },
      { name: 'Steam', process: 'steam.exe', path: 'C:\\Program Files (x86)\\Steam\\steam.exe', icon: '', detected_process: true, source: 'registry' },
      { name: 'Spotify', process: 'Spotify.exe', path: 'C:\\Users\\User\\AppData\\Roaming\\Spotify\\Spotify.exe', icon: '', detected_process: true, source: 'start-menu' },
      { name: 'Visual Studio Code', process: 'Code.exe', path: 'C:\\Users\\User\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', icon: '', detected_process: true, source: 'registry' },
      { name: 'Legacy Launcher', process: '', path: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Legacy Launcher.lnk', icon: '', detected_process: false, source: 'start-menu' },
      { name: 'Custom Game Client', process: '', path: 'C:\\Games\\CustomClient\\Launcher', icon: '', detected_process: false, source: 'uwp' },
    ];
  },

  async saveCombinedRules(rules: AppRouteRule[], default_route: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('save_combined_rules', { rules, default_route });
    if (default_route !== 'vpn' && default_route !== 'zapret' && default_route !== 'direct') throw new Error('Invalid default route');
    mockState.combined_rules = rules.map((r) => ({ ...r }));
    mockState.combined_default_route = default_route;
    mockState.combined_pending = mockState.mode !== 'off' && mockPolicyKey() !== runningCombinedRules;
    return bumpAndEmit({ name: 'rules', detail: 'Saved '+rules.length+' combined routing rules', ok: true });
  },


  async saveWatchlist(watchlist: WatchEntry[], remove_domains: string[] = []): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('save_watchlist', { watchlist, remove_domains });
    const pinned = new Set(watchlist.filter((e) => e.excluded || e.pinned_route).map(mockWatchDomain));
    let rules = mockState.domain_rules.filter((r) => r.source !== 'watchlist_pin' && !(r.source === 'auto_fix' && pinned.has(r.domain_suffix)));
    for (const entry of watchlist) {
      if (entry.excluded || !entry.pinned_route) continue;
      const domain = mockWatchDomain(entry);
      const existing = rules.find((r) => r.domain_suffix === domain);
      if (existing && existing.route !== entry.pinned_route) throw new Error(`manual domain rule for ${domain} already routes via ${existing.route}`);
      if (!existing) rules = [...rules, { domain_suffix: domain, route: entry.pinned_route, source: 'watchlist_pin' }];
    }
    mockState.custom_domains = mockState.custom_domains.filter(d=>!remove_domains.includes(d));
    mockState.watchlist = JSON.parse(JSON.stringify(watchlist));
    syncMockSites();
    mockState.domain_rules = rules;
    const ids = new Set(watchlist.map((e) => e.id));
    mockState.site_fix_decisions = mockState.site_fix_decisions.filter((d) => ids.has(d.watch_id));
    if (watchlist.some((e) => !e.excluded && e.pinned_route === 'vpn') && mockState.mode === 'zapret' && mockState.profiles[0]) {
      mockState.mode = 'combined'; mockState.active_profile = mockState.combined_profile ?? mockState.profiles[0].id; mockState.combined_profile = mockState.active_profile; mockState.zapret_active = true;
    }
    mockState.combined_pending = false;
    return bumpAndEmit({ name: 'watchlist', detail: `Saved ${watchlist.length} watchlist entries`, ok: true });
  },

  async fixSiteNow(watch_id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('fix_site_now', { watch_id });
    await sleep(300);
    const entry = mockState.watchlist.find((e) => e.id === watch_id);
    const old = mockState.site_fix_decisions.find((d) => d.watch_id === watch_id);
    if (!entry && !old) throw new Error('unknown watchlist entry');
    if (entry?.excluded || entry?.pinned_route || mockState.mode === 'off') return bumpAndEmit();
    const domain = entry ? mockWatchDomain(entry) : old!.domain;
    if (mockState.mode === 'vpn' && old?.status !== 'offered') {
      mockUpsertDecision(watch_id, domain, { status: 'offered', route: 'vpn', reason: 'Combined mode offer: Zapret default with this domain via VPN' });
    } else if (mockState.mode === 'vpn') {
      mockState.mode = 'combined'; mockState.zapret_active = true;
      mockState.domain_rules = [...mockState.domain_rules.filter((r) => r.domain_suffix !== domain), { domain_suffix: domain, route: 'vpn', source: 'auto_fix' }];
      mockUpsertDecision(watch_id, domain, { status: 'fixed', route: 'vpn', profile_id: mockState.active_profile, manual_pin: false, cooldown_until: null, reason: 'Combined mode accepted; domain routed via VPN' });
    } else {
      mockUpsertDecision(watch_id, domain, { status: 'fixed', route: 'zapret', strategy_id: mockState.active_strategy, manual_pin: false, cooldown_until: null, reason: 'Fixed via Zapret strategy' });
    }
    return bumpAndEmit({ name: 'auto_fix', detail: `Fix-now ${domain}`, ok: true, watch_id, domain, route: mockState.site_fix_decisions.find((d) => d.watch_id === watch_id)?.route ?? null });
  },

  async rollbackSiteFix(watch_id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('rollback_site_fix', { watch_id });
    const old = mockState.site_fix_decisions.find((d) => d.watch_id === watch_id);
    if (!old) throw new Error('unknown site-fix decision');
    mockState.domain_rules = mockState.domain_rules.filter((r) => !(r.domain_suffix === old.domain && r.source === 'auto_fix'));
    mockUpsertDecision(watch_id, old.domain, { status: 'cooldown', route: null, manual_pin: true, retry_count: 0, cooldown_until: nowSec() + 1800, next_recheck_at: nowSec() + 1800, reason: 'Auto-fix rolled back by user' });
    return bumpAndEmit({ name: 'auto_fix', detail: `Auto-fix rolled back for ${old.domain}`, ok: true, watch_id, domain: old.domain, route: null });
  },

  async saveDomainRules(domain_rules: DomainRouteRule[]): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('save_domain_rules', { domain_rules });
    const seen = new Set<string>();
    const clean = domain_rules.map((r) => {
      const domain_suffix = normalizeDomainRule(r.domain_suffix);
      if (!domain_suffix || !['zapret', 'vpn', 'direct'].includes(r.route) || seen.has(domain_suffix)) {
        throw new Error('Invalid or duplicate domain rule');
      }
      seen.add(domain_suffix);
      return { ...r, domain_suffix, source: r.source?.trim() || 'manual' };
    });
    mockState.domain_rules = clean;
    mockState.combined_pending = mockState.mode !== 'off' && mockPolicyKey() !== runningCombinedRules;
    return bumpAndEmit({ name: 'rules', detail: 'Saved '+clean.length+' domain routing rules', ok: true });
  },

  async connectCombined(id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('connect_combined', { id });
    const profile = mockState.profiles.find((p) => p.id === id);
    if (!profile || !acceptsCombined(profile.kind, profile.native_only)) throw new Error('Select a sing-box profile');
    mockState.mode = 'combined';
    mockState.tunnel_started_at = nowSec();
    mockState.zapret_active = true;
    mockState.active_profile = id;
    mockState.combined_profile = id;
    setRunningCombinedRules(mockPolicyKey());
    mockState.combined_pending = false;
    return bumpAndEmit({ name: 'mode', detail: 'Combined mode active ('+profile.name+')', ok: true });
  },

  async saveAppRules(rules: AppRouteRule[], default_route: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('save_app_rules', { rules, default_route });
    mockState.rules = rules.map((r) => ({ ...r }));
    mockState.default_route = default_route;
    return bumpAndEmit({ name: 'apps', detail: `Saved ${rules.length} routing rules (default: ${default_route})`, ok: true });
  },

};

import { coreApi } from './coreApi';
import { invoke, isTauri } from '@tauri-apps/api/core';
import type {
  AppState,
  CustomEndpointProbeResult,
  CustomServerProbeResult,
  DiagnosticItem,
  DiscordRpcConfig,
  DiscordRpcStatus,
  GameSettingsPatch,
  GameTestReport,
  TgProxySettingsPatch,
  TgProxyTestReport,
  Twitch1080pMode,
  TwitchSniProbeResult,
} from '../types';
import {
  nowSec,
  MOCK_LAN_IP,
  mockState,
  mockPhoneProxyRule,
  setMockPhoneProxyRule,
  setMockDiscordRpcConfig,
  buildMockDiscordRpcStatus,
  buildMockTgLinks,
  generateMockHexSecret,
  syncMockTele2Drive,
  bumpAndEmit,
  sleep,
  parseMockGameServerAddress,
  normalizeMockGameCidr,
} from './mockState';

export const extrasApi = {
  async diagnoseTransfer() {
    return invoke<Array<{ host: string; samples: Array<{ bytes: number; status: number | null; ms: number; result: string }> }>>('diagnose_transfer');
  },
  async updateGameSettings(patch: GameSettingsPatch): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('update_game_settings', { patch });
    mockState.game_settings = {
      ...mockState.game_settings,
      ...(patch.excluded_processes !== undefined ? { excluded_processes: [...patch.excluded_processes] } : {}),
      ...(patch.game_filter_mode !== undefined ? { game_filter_mode: patch.game_filter_mode } : {}),
      ...(patch.game_filter_tcp_ports !== undefined ? { game_filter_tcp_ports: patch.game_filter_tcp_ports } : {}),
      ...(patch.game_filter_udp_ports !== undefined ? { game_filter_udp_ports: patch.game_filter_udp_ports } : {}),
      ...(patch.ipset_mode !== undefined ? { ipset_mode: patch.ipset_mode } : {}),
      ...(patch.game_profile !== undefined ? { game_profile: patch.game_profile } : {}),
      ...(patch.active_game_udp_fake !== undefined ? { active_game_udp_fake: patch.active_game_udp_fake } : {}),
      ...(patch.active_discord_udp_fake !== undefined ? { active_discord_udp_fake: patch.active_discord_udp_fake } : {}),
      ...(patch.youtube_ws_mode !== undefined ? { youtube_ws_mode: patch.youtube_ws_mode } : {}),
      ...(patch.enabled_fixes !== undefined ? { enabled_fixes: [...patch.enabled_fixes] } : {}),
      ...(patch.custom_game_ips !== undefined ? { custom_game_ips: [...patch.custom_game_ips] } : {}),
      ...(patch.custom_game_exclude_ips !== undefined
        ? { custom_game_exclude_ips: [...patch.custom_game_exclude_ips] }
        : {}),
    };
    return bumpAndEmit({ name: 'games', detail: 'Game settings updated', ok: true });
  },

  async setTwitch1080pMode(
    mode: Twitch1080pMode,
    customIp?: string,
    services?: string[],
  ): Promise<AppState> {
    if (isTauri()) {
      return invoke<AppState>('set_twitch_1080p_mode', {
        mode,
        custom_ip: customIp?.trim() ? customIp.trim() : null,
        services: services !== undefined ? services : null,
      });
    }
    const cleanIp = customIp?.trim() ?? '';
    const activeServices = services !== undefined ? services : (mockState.game_settings.geo_services ?? []);
    mockState.domain_rules = mockState.domain_rules.filter((r) => r.source !== 'twitch_1080p');
    if (mode === 'vpn') {
      if (activeServices.includes('twitch_1080p')) {
        for (const domain of ['usher.ttvnw.net', 'gql.twitch.tv']) {
          if (!mockState.domain_rules.some((r) => r.domain_suffix === domain)) {
            mockState.domain_rules.push({
              domain_suffix: domain,
              route: 'vpn',
              source: 'twitch_1080p',
            });
          }
        }
      }
      mockState.game_settings.twitch_1080p_mode = 'vpn';
      mockState.game_settings.geo_services = activeServices;
      mockState.game_settings.twitch_sni_active_ip = null;
      mockState.game_settings.twitch_sni_last_ms = null;
      mockState.combined_pending = mockState.mode !== 'off' && activeServices.length > 0;
    } else if (mode === 'sni_proxy') {
      mockState.game_settings.twitch_1080p_mode = 'sni_proxy';
      mockState.game_settings.geo_services = activeServices;
      mockState.game_settings.twitch_sni_ip = cleanIp;
      mockState.game_settings.twitch_sni_active_ip =
        activeServices.length > 0 ? cleanIp || '143.20.64.192' : null;
      mockState.game_settings.twitch_sni_last_ms = activeServices.length > 0 ? 94 : null;
    } else {
      mockState.game_settings.twitch_1080p_mode = 'off';
      if (services !== undefined) mockState.game_settings.geo_services = activeServices;
      mockState.game_settings.twitch_sni_active_ip = null;
      mockState.game_settings.twitch_sni_last_ms = null;
      if (cleanIp) mockState.game_settings.twitch_sni_ip = cleanIp;
    }
    return bumpAndEmit({ name: 'config', detail: `Geo-bypass mode: ${mode}`, ok: true });
  },

  async checkNetworkConflicts(): Promise<DiagnosticItem[]> {
    if (isTauri()) return invoke<DiagnosticItem[]>('check_network_conflicts');
    return [];
  },

  async stopConflictTarget(
    pid: number | null,
    service: string | null,
  ): Promise<DiagnosticItem[]> {
    if (isTauri()) return invoke<DiagnosticItem[]>('stop_conflict_target', { pid, service });
    return [];
  },

  async testYoutubeCdn(): Promise<GameTestReport> {
    if (isTauri()) return invoke<GameTestReport>('test_youtube_cdn');
    await sleep(250);
    return {
      tested_at: nowSec(),
      engine: mockState.zapret_engine,
      zapret_active: mockState.zapret_active,
      active_strategy: mockState.active_strategy,
      game_filter_mode: '',
      ipset_mode: '',
      active_game_udp_fake: '',
      winws2_log_ok: null,
      winws2_profiles: null,
      ok_count: 6,
      total_count: 6,
      items: [
        { id: 'yt_web', group: 'YouTube', label: 'YouTube Web', target: 'https://www.youtube.com/generate_204', kind: 'https', ok: true, status: 204, ms: 42, failure_stage: '', detail: '' },
        { id: 'yt_img', group: 'YouTube CDN', label: 'i.ytimg.com', target: 'https://i.ytimg.com/generate_204', kind: 'https', ok: true, status: 204, ms: 48, failure_stage: '', detail: '' },
        { id: 'yt_api', group: 'YouTube API', label: 'youtubei.googleapis.com', target: 'https://youtubei.googleapis.com/', kind: 'https', ok: true, status: 404, ms: 55, failure_stage: '', detail: '' },
        { id: 'yt_manifest', group: 'YouTube Video', label: 'manifest.googlevideo.com', target: 'https://manifest.googlevideo.com/', kind: 'https', ok: true, status: 404, ms: 61, failure_stage: '', detail: '' },
        { id: 'yt_jnn', group: 'YouTube API', label: 'jnn-pa.googleapis.com', target: 'https://jnn-pa.googleapis.com/', kind: 'https', ok: true, status: 404, ms: 53, failure_stage: '', detail: '' },
        { id: 'yt_signaler', group: 'YouTube API', label: 'signaler-pa.youtube.com', target: 'https://signaler-pa.youtube.com/', kind: 'https', ok: true, status: 404, ms: 57, failure_stage: '', detail: '' },
      ],
    };
  },

  async runTargetedScan(favoritesOnly: boolean, targetDomain?: string): Promise<AppState> {
    if (isTauri()) {
      return invoke<AppState>('run_targeted_scan', {
        favorites_only: favoritesOnly,
        target_domain: targetDomain?.trim() ? targetDomain.trim() : null,
      });
    }
    return coreApi.runFailover(null, false, favoritesOnly);
  },

  async reinstallZapret(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('reinstall_zapret');
    await sleep(400);
    return bumpAndEmit({ name: 'install', detail: 'Cleanly reinstalled Zapret', ok: true });
  },

  async checkTwitchSni(customIp?: string): Promise<TwitchSniProbeResult> {
    if (isTauri()) {
      return invoke<TwitchSniProbeResult>('check_twitch_sni', {
        custom_ip: customIp?.trim() ? customIp.trim() : null,
      });
    }
    const target = customIp?.trim() || mockState.game_settings.twitch_sni_active_ip || '143.20.64.192';
    return {
      ip: target,
      region: customIp?.trim() ? 'CUSTOM' : 'EU',
      ok: true,
      usher_ok: true,
      gql_ok: true,
      ms: 94,
      detail: 'usher+gql TLS verified (94 ms)',
    };
  },

  async applyGameFix(
    fixId: string,
    enabled: boolean,
    applyRecommended: boolean,
  ): Promise<AppState> {
    if (isTauri()) {
      return invoke<AppState>('apply_game_fix', {
        fix_id: fixId,
        enabled,
        apply_recommended: applyRecommended,
      });
    }
    const fix = mockState.game_fixes_catalog.find((f) => f.id === fixId);
    const set = new Set(mockState.game_settings.enabled_fixes);
    if (enabled) {
      if (fixId === 'faceit_eu_bypass') set.delete('faceit_steam_exclude');
      else if (fixId === 'faceit_steam_exclude') set.delete('faceit_eu_bypass');
      set.add(fixId);
    } else {
      set.delete(fixId);
    }
    mockState.game_settings.enabled_fixes = Array.from(set);
    if (enabled && applyRecommended) {
      if (fixId === 'faceit_eu_bypass') {
        mockState.game_settings.ipset_mode = 'any';
        mockState.game_settings.game_filter_mode = 'udp';
        mockState.game_settings.game_filter_udp_ports =
          '88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535';
        mockState.game_settings.active_game_udp_fake = 'quic_initial_4pda_to.bin';
      } else if (fix) {
        if (fix.recommended_game_filter) {
          mockState.game_settings.game_filter_mode = fix.recommended_game_filter;
        }
        if (fix.recommended_udp_ports) {
          mockState.game_settings.game_filter_udp_ports = fix.recommended_udp_ports;
        }
        if (fix.recommended_ipset_mode) {
          mockState.game_settings.ipset_mode = fix.recommended_ipset_mode;
        }
        if (fix.recommended_udp_fake) {
          mockState.game_settings.active_game_udp_fake = fix.recommended_udp_fake;
        }
      }
    }
    return bumpAndEmit({
      name: 'games',
      detail: `${enabled ? 'Applied' : 'Disabled'} game fix: ${fix?.name ?? fixId}`,
      ok: true,
    });
  },

  async probeCustomEndpoint(
    address: string,
    port?: number | null,
  ): Promise<CustomEndpointProbeResult> {
    if (isTauri()) {
      return invoke<CustomEndpointProbeResult>('probe_custom_endpoint', {
        address,
        port: port ?? null,
      });
    }
    await sleep(280);
    const cleaned = address
      .trim()
      .replace(/^connect\s+/i, '')
      .replace(/;.*$/, '')
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')
      .trim();
    if (!cleaned) throw new Error('Введите домен или IP-адрес');

    let host = cleaned;
    let resolvedPort = port ?? 443;
    const v6Match = cleaned.match(/^\[([^\]]+)\](?::(\d+))?$/);
    if (v6Match) {
      host = v6Match[1];
      if (v6Match[2]) resolvedPort = Number(v6Match[2]);
    } else if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(cleaned) || /^[^:]+:\d+$/.test(cleaned)) {
      const idx = cleaned.lastIndexOf(':');
      host = cleaned.slice(0, idx);
      resolvedPort = Number(cleaned.slice(idx + 1));
    }

    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
    const resolvedIps = isIp ? [host] : ['104.21.48.12', '172.67.184.91'];
    const isWeb = [443, 8443, 80, 8080, 2053, 2083, 2087, 2096].includes(resolvedPort);
    const isUdp = resolvedPort === 53 || resolvedPort === 3478 || (resolvedPort >= 27000 && resolvedPort <= 27100);
    const tcpMs = isIp ? 24 : 41;
    const tlsMs = isWeb && resolvedPort !== 80 && resolvedPort !== 8080 ? 38 : null;

    return {
      input: address.trim(),
      host,
      port: resolvedPort,
      target_kind: isIp ? 'ip' : 'domain',
      resolved_ips: resolvedIps,
      ok: true,
      total_ms: tcpMs + (tlsMs ?? 0) + (isIp ? 0 : 14),
      dns_ms: isIp ? 0 : 14,
      tcp_ok: true,
      tcp_ms: tcpMs,
      tcp_detail: `TCP подключено (${tcpMs} мс)`,
      tls_ok: tlsMs !== null ? true : null,
      tls_ms: tlsMs,
      http_status: isWeb ? 200 : null,
      tls_detail: tlsMs !== null ? `TLS ОК (${tlsMs} мс) · HTTP 200` : isWeb ? 'HTTP 200 (18 мс)' : '',
      udp_ok: isUdp ? true : null,
      udp_ms: isUdp ? 31 : null,
      udp_detail: isUdp ? (resolvedPort === 53 ? 'UDP DNS ответ (64 Б)' : 'UDP ответ ОК (31 мс)') : '',
      failure_stage: '',
      summary: isWeb ? `Доступен · HTTP 200 за ${tcpMs + (tlsMs ?? 0)} мс` : `Порт ${resolvedPort} открыт (${tcpMs} мс)`,
    };
  },

  async probeCustomGameServer(address: string): Promise<CustomServerProbeResult> {
    if (isTauri()) return invoke<CustomServerProbeResult>('probe_custom_game_server', { address });
    const { host, port } = parseMockGameServerAddress(address);
    await sleep(320);
    const isIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    const isIpv6 = host.includes(':');
    const resolvedIp = isIpv4 || isIpv6 ? host : '51.38.102.44';
    const suggestedCidr = isIpv6 ? `${resolvedIp}/128` : `${resolvedIp}/32`;
    const isTcpService = port === 443 || port === 80 || port === 2099;
    return {
      input: address.trim(),
      host,
      resolved_ip: resolvedIp,
      port,
      udp_ok: true,
      udp_ms: 48,
      udp_detail: 'A2S_INFO response received',
      server_name: 'FACEIT EU Frankfurt #412',
      server_map: 'de_mirage',
      tcp_ok: isTcpService,
      tcp_ms: isTcpService ? 52 : null,
      tcp_detail: isTcpService ? 'TCP connected' : 'Connection refused (expected for UDP game server)',
      suggested_cidr: suggestedCidr,
    };
  },

  async addCustomGameIp(address: string, mode: 'bypass' | 'exclude'): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('add_custom_game_ip', { address, mode });
    const cidr = normalizeMockGameCidr(address);
    if (mode === 'bypass') {
      if (!mockState.game_settings.custom_game_ips.includes(cidr)) {
        mockState.game_settings.custom_game_ips = [...mockState.game_settings.custom_game_ips, cidr];
      }
      if (mockState.game_settings.ipset_mode === 'none') {
        mockState.game_settings.ipset_mode = 'loaded';
      }
    } else if (!mockState.game_settings.custom_game_exclude_ips.includes(cidr)) {
      mockState.game_settings.custom_game_exclude_ips = [
        ...mockState.game_settings.custom_game_exclude_ips,
        cidr,
      ];
    }
    return bumpAndEmit({
      name: 'games',
      detail: `Added custom game IP (${mode}): ${cidr}`,
      ok: true,
    });
  },

  async removeCustomGameIp(cidr: string, mode: 'bypass' | 'exclude'): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('remove_custom_game_ip', { cidr, mode });
    if (mode === 'bypass') {
      mockState.game_settings.custom_game_ips = mockState.game_settings.custom_game_ips.filter(
        (item) => item !== cidr,
      );
    } else {
      mockState.game_settings.custom_game_exclude_ips =
        mockState.game_settings.custom_game_exclude_ips.filter((item) => item !== cidr);
    }
    return bumpAndEmit({
      name: 'games',
      detail: `Removed custom game IP (${mode}): ${cidr}`,
      ok: true,
    });
  },

  async applyGameScenario(
    scenario: 'all_games' | 'normal' | 'faceit_eu' | 'games_bypass' | 'low_ping',
  ): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('apply_game_scenario', { scenario });
    const gs = mockState.game_settings;
    if (scenario === 'all_games') {
      gs.game_filter_mode = 'all';
      gs.game_filter_tcp_ports = '1024-65535';
      gs.game_filter_udp_ports = '88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535';
      gs.ipset_mode = 'loaded';
      gs.active_game_udp_fake = 'quic_initial_4pda_to.bin';
      gs.active_discord_udp_fake = 'stun.bin';
      gs.enabled_fixes = [
        'faceit_eu_bypass',
        'cloudflare_aws_games',
        'league_riot_fix',
        'roblox_bypass',
        'discord_voice_fix',
        'warframe_dbd_ubisoft',
      ];
    } else if (scenario === 'normal') {
      gs.game_filter_mode = 'disabled';
      gs.ipset_mode = 'none';
      gs.enabled_fixes = [];
      gs.custom_game_ips = [];
      gs.custom_game_exclude_ips = [];
      gs.excluded_processes = [];
      gs.active_discord_udp_fake = 'ACTIVE_DISCORD_UDP.bin';
      gs.game_profile = 'default';
      gs.youtube_ws_mode = 'disabled';
      gs.twitch_1080p_mode = 'off';
      gs.twitch_sni_active_ip = null;
      gs.twitch_sni_last_ms = null;
      gs.active_game_udp_fake = 'ACTIVE_GAME_UDP.bin';
    } else if (scenario === 'faceit_eu') {
      gs.game_filter_mode = 'udp';
      gs.game_filter_udp_ports = '88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535';
      gs.ipset_mode = 'any';
      gs.active_game_udp_fake = 'quic_initial_4pda_to.bin';
      const set = new Set(gs.enabled_fixes);
      set.delete('faceit_steam_exclude');
      set.add('faceit_eu_bypass');
      gs.enabled_fixes = Array.from(set);
    } else if (scenario === 'games_bypass') {
      gs.game_filter_mode = 'all';
      gs.game_filter_tcp_ports = '1024-65535';
      gs.game_filter_udp_ports = '1024-65535';
      gs.ipset_mode = 'loaded';
      const set = new Set(gs.enabled_fixes);
      for (const id of [
        'cloudflare_aws_games',
        'league_riot_fix',
        'roblox_bypass',
        'discord_voice_fix',
        'warframe_dbd_ubisoft',
      ]) {
        set.add(id);
      }
      gs.enabled_fixes = Array.from(set);
    } else if (scenario === 'low_ping') {
      gs.game_filter_mode = 'disabled';
      gs.ipset_mode = 'none';
      gs.enabled_fixes = ['faceit_steam_exclude', 'valorant_lowping'];
    }
    return bumpAndEmit({
      name: 'games',
      detail: `Applied game scenario: ${scenario}`,
      ok: true,
    });
  },

  async updateFlowsealIpset(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('update_flowseal_ipset');
    await sleep(350);
    mockState.game_settings.ipset_entries_count = 33512;
    mockState.game_settings.ipset_updated_at = nowSec();
    return bumpAndEmit({
      name: 'games',
      detail: 'Updated Flowseal IPSet (33512 subnets)',
      ok: true,
    });
  },

  async checkStrategyUpdates(): Promise<import('../types').StrategyUpdateReport> {
    if (isTauri()) {
      return invoke<import('../types').StrategyUpdateReport>('check_strategy_updates');
    }
    await sleep(450);
    return {
      checked_at: nowSec(),
      flowseal_tag: '2.0.0',
      zapret2_installed: 'v1.0.9',
      zapret2_latest: 'v1.0.9',
      zapret2_update_available: false,
      zapret1_installed: 'v72.13',
      zapret1_latest: 'v72.13',
      zapret1_update_available: false,
      remote_count: 24,
      up_to_date_count: 24,
      new_presets: [],
      updated_presets: [],
      error: '',
    };
  },

  async syncUpstreamStrategies(
    filenames: string[],
  ): Promise<import('../types').StrategySyncOutcome> {
    if (isTauri()) {
      return invoke<import('../types').StrategySyncOutcome>('sync_upstream_strategies', {
        filenames,
      });
    }
    await sleep(350);
    const state = bumpAndEmit({
      name: 'strategy',
      detail: `Synced upstream strategies (${filenames.length})`,
      ok: true,
    });
    return { added: filenames.length, updated: 0, skipped: 0, state };
  },

  async testGameFixes(): Promise<GameTestReport> {
    if (isTauri()) return invoke<GameTestReport>('test_game_fixes');
    await sleep(450);
    const items: GameTestReport['items'] = [
      { id: 'faceit-api', group: 'FACEIT', label: 'FACEIT EU API', target: 'api.faceit.com:443', kind: 'https', ok: true, status: 200, ms: 64, failure_stage: '', detail: 'HTTP 200 OK' },
      { id: 'steam-store', group: 'Steam', label: 'Steam Store & CM', target: 'store.steampowered.com:443', kind: 'https', ok: true, status: 200, ms: 58, failure_stage: '', detail: 'HTTP 200 OK' },
      { id: 'discord-udp', group: 'Discord UDP', label: 'Discord Voice STUN', target: 'stun.discord.gg:3478', kind: 'udp_stun', ok: true, status: null, ms: 46, failure_stage: '', detail: 'STUN Binding Response' },
      { id: 'cf-edge', group: 'Cloudflare', label: 'Cloudflare Edge', target: '1.1.1.1:443', kind: 'https', ok: true, status: 200, ms: 29, failure_stage: '', detail: 'HTTP 200 OK' },
      { id: 'riot-lol', group: 'Riot / LoL :2099', label: 'LoL Chat & Match', target: 'eu1.chat.si.riotgames.com:2099', kind: 'tcp', ok: true, status: null, ms: 72, failure_stage: '', detail: 'TCP connected' },
      { id: 'roblox-web', group: 'Roblox', label: 'Roblox API', target: 'www.roblox.com:443', kind: 'https', ok: true, status: 200, ms: 112, failure_stage: '', detail: 'HTTP 200 OK' },
      { id: 'pub-multi', group: 'EA / Epic / Ubisoft / Warframe', label: 'Epic & Warframe Match', target: 'api.warframe.com:443', kind: 'https', ok: false, status: null, ms: 2400, failure_stage: 'tls', detail: 'TLS handshake timeout' },
    ];
    return {
      tested_at: nowSec(),
      engine: mockState.zapret_engine,
      zapret_active: mockState.zapret_active,
      active_strategy: mockState.active_strategy,
      game_filter_mode: mockState.game_settings.game_filter_mode,
      ipset_mode: mockState.game_settings.ipset_mode,
      active_game_udp_fake: mockState.game_settings.active_game_udp_fake,
      winws2_log_ok: true,
      winws2_profiles: 9,
      ok_count: items.filter((i) => i.ok).length,
      total_count: items.length,
      items,
    };
  },

  async toggleTgProxy(enabled: boolean): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('toggle_tg_proxy', { enabled });
    const tg = mockState.tg_proxy;
    tg.settings.enabled = enabled;
    tg.running = enabled;
    tg.last_error = null;
    if (enabled) {
      if (tg.total_connections === 0) {
        tg.active_connections = 3;
        tg.total_connections = 12;
        tg.ws_connections = 10;
        tg.cf_connections = 2;
        tg.tcp_connections = 0;
        tg.bytes_up = 428_000;
        tg.bytes_down = 2_840_000;
      } else {
        tg.active_connections = Math.max(1, tg.active_connections);
      }
    } else {
      tg.active_connections = 0;
    }
    syncMockTele2Drive(tg);
    return bumpAndEmit({
      name: 'tg_proxy',
      detail: enabled
        ? `Started TG WS Proxy on ${tg.host}:${tg.port}`
        : 'Stopped TG WS Proxy',
      ok: true,
    });
  },

  async updateTgProxySettings(patch: TgProxySettingsPatch): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('update_tg_proxy_settings', { patch });
    const tg = mockState.tg_proxy;
    const nextHost = patch.host !== undefined ? patch.host.trim() || '127.0.0.1' : tg.settings.host;
    const nextPort =
      patch.port !== undefined
        ? Math.max(1, Math.min(65535, Math.round(patch.port)))
        : tg.settings.port;
    const nextSecret =
      patch.secret !== undefined && /^[0-9a-fA-F]{32}$/.test(patch.secret.trim())
        ? patch.secret.trim().toLowerCase()
        : tg.settings.secret;
    const nextEnabled = patch.enabled !== undefined ? patch.enabled : tg.settings.enabled;
    const nextCfFallback =
      patch.fallback_cfproxy !== undefined
        ? patch.fallback_cfproxy
        : tg.settings.fallback_cfproxy;
    const nextCfDomains =
      patch.custom_cf_domains !== undefined
        ? patch.custom_cf_domains.map((d) => d.trim()).filter(Boolean)
        : tg.settings.custom_cf_domains;
    const nextCfMode = patch.cf_mode !== undefined ? patch.cf_mode : tg.settings.cf_mode;
    const nextMediaViaCf =
      patch.media_via_cf !== undefined ? patch.media_via_cf : tg.settings.media_via_cf;
    const nextCfNoSecure =
      patch.cf_no_secure !== undefined ? patch.cf_no_secure : tg.settings.cf_no_secure;
    const nextCfWorkers =
      patch.cf_worker_domains !== undefined
        ? patch.cf_worker_domains.map((d) => d.trim()).filter(Boolean)
        : tg.settings.cf_worker_domains;
    const nextDisableTcp =
      patch.disable_tcp_fallback !== undefined
        ? patch.disable_tcp_fallback
        : tg.settings.disable_tcp_fallback;
    const nextTele2DriveBridge =
      patch.tele2drive_bridge !== undefined
        ? patch.tele2drive_bridge
        : tg.settings.tele2drive_bridge;

    tg.settings = {
      enabled: nextEnabled,
      host: nextHost,
      port: nextPort,
      secret: nextSecret,
      fallback_cfproxy: nextCfFallback,
      custom_cf_domains: nextCfDomains,
      cf_mode: nextCfMode,
      media_via_cf: nextMediaViaCf,
      cf_no_secure: nextCfNoSecure,
      cf_worker_domains: nextCfWorkers,
      disable_tcp_fallback: nextDisableTcp,
      tele2drive_bridge: nextTele2DriveBridge,
    };
    tg.host = nextHost;
    tg.port = nextPort;
    tg.secret = nextSecret;
    tg.running = nextEnabled;
    if (!nextEnabled) tg.active_connections = 0;
    const links = buildMockTgLinks(nextHost, nextPort, nextSecret);
    const lanLinks =
      nextHost === '0.0.0.0' || nextHost === '::'
        ? buildMockTgLinks(MOCK_LAN_IP, nextPort, nextSecret)
        : null;
    tg.tg_link = links.tg_link;
    tg.tme_link = links.tme_link;
    tg.lan_ip = MOCK_LAN_IP;
    tg.lan_tg_link = lanLinks?.tg_link ?? null;
    tg.lan_tme_link = lanLinks?.tme_link ?? null;
    tg.last_error = null;
    syncMockTele2Drive(tg);
    return bumpAndEmit({
      name: 'tg_proxy',
      detail: `Updated TG WS Proxy settings (${nextHost}:${nextPort})`,
      ok: true,
    });
  },

  async regenerateTgProxySecret(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('regenerate_tg_proxy_secret');
    const tg = mockState.tg_proxy;
    const secret = generateMockHexSecret();
    tg.settings.secret = secret;
    tg.secret = secret;
    const links = buildMockTgLinks(tg.host, tg.port, secret);
    const lanLinks =
      tg.host === '0.0.0.0' || tg.host === '::'
        ? buildMockTgLinks(MOCK_LAN_IP, tg.port, secret)
        : null;
    tg.tg_link = links.tg_link;
    tg.tme_link = links.tme_link;
    tg.lan_ip = MOCK_LAN_IP;
    tg.lan_tg_link = lanLinks?.tg_link ?? null;
    tg.lan_tme_link = lanLinks?.tme_link ?? null;
    syncMockTele2Drive(tg);
    return bumpAndEmit({
      name: 'tg_proxy',
      detail: 'Regenerated TG WS Proxy secret',
      ok: true,
    });
  },

  async replaceTele2DriveConfig(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('replace_tele2drive_config');
    const tg = mockState.tg_proxy;
    syncMockTele2Drive(tg);
    return bumpAndEmit({
      name: 'tg_proxy',
      detail: 'Replaced foreign Tele2Drive config',
      ok: true,
    });
  },

  async testTgProxy(): Promise<TgProxyTestReport> {
    if (isTauri()) return invoke<TgProxyTestReport>('test_tg_proxy');
    await sleep(400);
    const tg = mockState.tg_proxy;
    const cfEnabled = tg.settings.fallback_cfproxy;
    const cfDomain = cfEnabled
      ? tg.settings.custom_cf_domains[0] ?? 'cf.example.workers.dev'
      : null;
    return {
      ok: true,
      dc2_ws_ok: true,
      dc2_ms: 68,
      dc2_detail: 'HTTP 101 Switching Protocols (149.154.167.220)',
      dc4_ws_ok: true,
      dc4_ms: 74,
      dc4_detail: 'HTTP 101 Switching Protocols (149.154.167.220)',
      cf_ok: cfEnabled,
      cf_ms: cfEnabled ? 112 : null,
      cf_domain: cfDomain,
      local_listening: tg.running,
      tested_at: nowSec(),
    };
  },

  async phoneProxyRuleStatus(): Promise<boolean> {
    if (isTauri()) {
      return invoke<boolean>('phone_proxy_rule_status');
    }
    return mockPhoneProxyRule;
  },

  async phoneProxyRule(allow: boolean): Promise<void> {
    if (isTauri()) {
      await invoke<void>('phone_proxy_rule', { allow });
      return;
    }
    setMockPhoneProxyRule(allow);
  },

  async discordRpcStatus(): Promise<DiscordRpcStatus> {
    if (isTauri()) {
      return invoke<DiscordRpcStatus>('discord_rpc_status');
    }
    return buildMockDiscordRpcStatus();
  },

  async discordRpcUpdate(config: DiscordRpcConfig): Promise<DiscordRpcStatus> {
    if (isTauri()) {
      return invoke<DiscordRpcStatus>('discord_rpc_update', { config });
    }
    setMockDiscordRpcConfig({ ...config });
    return buildMockDiscordRpcStatus();
  },
};

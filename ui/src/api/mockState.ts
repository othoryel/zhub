import type {
  AppState,
  DetectedTheme,
  DiscordRpcConfig,
  DiscordRpcStatus,
  DownloadProgress,
  ScanProgress,
  TgProxyStatus,
  WatchEntry,
  ZapretConfig,
} from '../types';
import type { EventHandlers } from '../api';

// ---------------------------------------------------------------------------
// Realistic browser-preview mock state & helpers (used only when !isTauri())
// ---------------------------------------------------------------------------

export const nowSec = () => Math.floor(Date.now() / 1000);
export const MOCK_LAN_IP = '192.168.1.42';

export const MOCK_QUERY =
  typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
export const MOCK_IS_LINUX =
  MOCK_QUERY?.get('platform') === 'linux' ||
  (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_MOCK_PLATFORM ===
    'linux';
export const MOCK_DAEMON_OFF = MOCK_QUERY?.get('daemon') === 'off';

export const PRESET_ACCENTS: Record<string, { dark: string; light: string }> = {
  '#2dd4bf': { dark: '#2dd4bf', light: '#0d9488' },
  '#38bdf8': { dark: '#38bdf8', light: '#0284c7' },
  '#10b981': { dark: '#10b981', light: '#059669' },
  '#f59e0b': { dark: '#f59e0b', light: '#d97706' },
  '#f43f5e': { dark: '#f43f5e', light: '#e11d48' },
  '#6366f1': { dark: '#818cf8', light: '#4f46e5' },
};

export function computeMockTheme(mode: string, accentSource: string, customAccent: string): DetectedTheme {
  const prefersDark =
    typeof window !== 'undefined'
      ? window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? true
      : true;
  const resolvedMode: 'dark' | 'light' =
    mode === 'light' ? 'light' : mode === 'dark' ? 'dark' : prefersDark ? 'dark' : 'light';

  let accent = resolvedMode === 'dark' ? '#38bdf8' : '#0284c7';
  let source = MOCK_IS_LINUX ? 'omarchy' : 'windows-dwm';
  let sourceLabel = MOCK_IS_LINUX ? 'Omarchy' : 'Windows DWM';

  if (accentSource === 'custom' && /^#[0-9a-fA-F]{6}$/.test(customAccent)) {
    accent = customAccent;
    source = 'custom';
    sourceLabel = 'Custom';
  } else if (accentSource === 'preset' && PRESET_ACCENTS[customAccent]) {
    accent = PRESET_ACCENTS[customAccent][resolvedMode];
    source = 'preset';
    sourceLabel = 'Preset';
  }

  const r = parseInt(accent.slice(1, 3), 16);
  const g = parseInt(accent.slice(3, 5), 16);
  const b = parseInt(accent.slice(5, 7), 16);
  const lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
  const accentFg = lum > 0.62 ? '#0b1117' : '#ffffff';

  return {
    mode: resolvedMode,
    accent,
    accent_hover: resolvedMode === 'dark' ? `color-mix(in srgb, ${accent} 82%, white)` : `color-mix(in srgb, ${accent} 84%, black)`,
    accent_soft: `rgba(${r}, ${g}, ${b}, ${resolvedMode === 'dark' ? 0.15 : 0.12})`,
    accent_fg: accentFg,
    contrast_ratio: resolvedMode === 'dark' ? 8.4 : 4.8,
    source,
    source_label: sourceLabel,
  };
}

export let mockListeners: EventHandlers[] = [];
export let mockState: AppState = createInitialMockState();
export let mockPhoneProxyRule = false;
export let mockDiscordRpcConfig: DiscordRpcConfig = {
  enabled: true,
  client_id: '1585841920775692401',
  show_strategy: false,
  show_vpn: false,
  show_connection_status: true,
  show_timer: true,
  large_image: 'zhub',
};

export function buildMockDiscordRpcStatus(): DiscordRpcStatus {
  const ru = mockState.ui_prefs.language !== 'en';
  const mode = mockState.mode;
  if (!mockDiscordRpcConfig.show_connection_status) {
    return {
      config: { ...mockDiscordRpcConfig },
      connected: mockDiscordRpcConfig.enabled && /^\d{17,22}$/.test(mockDiscordRpcConfig.client_id.trim()),
      last_error: mockDiscordRpcConfig.enabled && !/^\d{17,22}$/.test(mockDiscordRpcConfig.client_id.trim()) ? 'Missing or invalid Application ID' : null,
      details: '',
      state_line: ru ? 'Лучший менеджер Zapret и VPN' : 'Best Zapret & VPN Manager',
    };
  }
  let details = ru ? 'В ожидании' : 'Idle';
  if (mode === 'combined') details = ru ? 'Zapret 2 + VPN' : 'Zapret 2 + VPN';
  else if (mode === 'vpn') details = ru ? 'Подключён к VPN' : 'VPN Connected';
  else if (mode === 'zapret' || mockState.zapret_active) details = ru ? 'Zapret 2 активен' : 'Zapret 2 Active';
  const parts: string[] = [];
  if (mockDiscordRpcConfig.show_strategy && mockState.active_strategy && (mode === 'zapret' || mode === 'combined')) {
    parts.push(mockState.active_strategy);
  }
  if (mockDiscordRpcConfig.show_vpn && mockState.active_profile && (mode === 'vpn' || mode === 'combined')) {
    const prof = mockState.profiles.find((p) => p.id === mockState.active_profile);
    if (prof) parts.push(prof.name);
  }
  if (mockState.tg_proxy.running) parts.push('TG Proxy');
  const state_line = parts.length > 0 ? parts.join(' • ') : `ZHub v${mockState.version}`;
  const validId = /^\d{17,22}$/.test(mockDiscordRpcConfig.client_id.trim());
  return {
    config: { ...mockDiscordRpcConfig },
    connected: mockDiscordRpcConfig.enabled && validId,
    last_error: mockDiscordRpcConfig.enabled && !validId ? 'Missing or invalid Application ID' : null,
    details,
    state_line,
  };
}
export function syncMockSites() {
  const s = mockState;
  s.catalog = s.catalog.filter(item => item.source !== 'user-site');
  const roots = s.custom_domains.map(h => h.replace(/^www\./, ''));
  for (const entry of s.watchlist) {
    if (entry.catalog_id?.startsWith('user-')) roots.push(entry.catalog_id.slice(5));
  }
  s.site_hosts = Object.fromEntries(Object.entries(s.site_hosts).filter(([host]) => roots.includes(host)));
  for (const root of roots) {
    if (s.catalog.some(item => item.domains.includes(root))) continue;
    const vt = root === 'virustotal.com';
    const name = vt ? 'VirusTotal' : root[0].toUpperCase() + root.split('.')[0].slice(1);
    const domains = [...new Set([root, ...(vt ? ['www.' + root] : []), ...(s.site_hosts[root] ?? [])])];
    s.catalog.push({id:'user-' + root, name, domains, checks:domains.map(h => 'https://' + h + '/'),
      source:'user-site', default_monitor:false, supports_udp:false, supports_cdn:false});
  }
  const valid = (id: string) => !id.startsWith('user-') || s.catalog.some(item => item.id === id);
  s.monitored_services = s.monitored_services.filter(valid);
  s.favorite_services = s.favorite_services.filter(valid);
  s.watchlist = s.watchlist.filter(e => !e.catalog_id || valid(e.catalog_id));
}
syncMockSites();
export let runningCombinedRules = '';

export function mockPolicyKey() {
  const rules = mockState.combined_rules.map(({ process, route }) => [process, route]);
  const domains = (mockState.domain_rules ?? []).map(({ domain_suffix, route }) => [domain_suffix, route]);
  return JSON.stringify([mockState.combined_default_route, rules.sort(), domains.sort()]);
}
export let mockZapretConfig: ZapretConfig = createDefaultZapretConfig();
export let mockExcludeDomains: string[] = ['localhost', 'gosuslugi.ru', 'sberbank.ru'];
export let mockScanTimer: number | null = null;

export function createDefaultZapretConfig(): ZapretConfig {
  return {
    fwtype: 'nftables',
    mode_filter: 'hostlist',
    disable_ipv6: false,
    nfqws_enable: true,
    nfqws_ports_tcp: '80,443',
    nfqws_ports_udp: '443,50000-50100',
    nfqws_tcp_pkt_out: 9,
    nfqws_tcp_pkt_in: 3,
    nfqws_udp_pkt_out: 9,
    nfqws_udp_pkt_in: 0,
    autohostlist_retrans_threshold: 3,
    autohostlist_fail_threshold: 3,
    autohostlist_fail_time: 60,
    rules: [
      {
        enabled: true,
        protocol: 'tcp',
        ports: '443',
        filter_l7: 'tls',
        hostlist_mode: 'user_hostlist',
        hostlist_domains: '',
        hostlist_file: 'list-general.txt',
        hostlist_exclude: 'lists/list-exclude.txt',
        ipset_file: '',
        dpi_desync: 'multisplit',
        split_pos: '2',
        split_seqovl: 681,
        split_seqovl_pattern: 'bin/tls_clienthello_www_google_com.bin',
        fooling: 'ts',
        repeats: 6,
        ttl: null,
        autottl: '',
        fake_tls: '',
        fake_quic: '',
        fake_unknown_udp: '',
        fake_discord: '',
        fake_stun: '',
        ip_id: 'zero',
        any_protocol: false,
        cutoff: '',
      },
      {
        enabled: true,
        protocol: 'udp',
        ports: '443',
        filter_l7: 'quic',
        hostlist_mode: 'user_hostlist',
        hostlist_domains: '',
        hostlist_file: 'list-general.txt',
        hostlist_exclude: '',
        ipset_file: '',
        dpi_desync: 'fake',
        split_pos: '',
        split_seqovl: null,
        split_seqovl_pattern: '',
        fooling: '',
        repeats: 6,
        ttl: null,
        autottl: '',
        fake_tls: '',
        fake_quic: 'bin/quic_initial_www_google_com.bin',
        fake_unknown_udp: '',
        fake_discord: '',
        fake_stun: '',
        ip_id: '',
        any_protocol: false,
        cutoff: 'n2',
      },
    ],
  };
}

export function createInitialMockState(): AppState {
  const ts = nowSec();
  return {
    version: '1.5.0',
    platform: MOCK_IS_LINUX ? 'linux' : 'windows',
    distro: MOCK_IS_LINUX ? 'arch' : null,
    distro_pretty: MOCK_IS_LINUX ? 'Arch Linux' : null,
    revision: 1,
    capabilities: {
      zapret: true,
      vpn: true,
      is_admin: MOCK_IS_LINUX ? !MOCK_DAEMON_OFF : true,
      daemon_connected: MOCK_IS_LINUX ? !MOCK_DAEMON_OFF : true,
      singbox_found: MOCK_QUERY?.get('singbox') !== 'off',
      amneziawg_found: false,
      firewall_backend: MOCK_IS_LINUX ? 'nftables' : 'windivert',
    },
    mode: 'zapret',
    zapret_active: true,
    zapret_engine: 'zapret2',
    busy: '',
    auto_check: true,
    check_interval_minutes: 15,
    auto_strategy: true,
    notifications: true,
    simple_mode: false,
    autostart: false,
    zapret_on_boot: true,
    startup_vpn_profile: '',
    site_hosts: {},
    auto_fix_sites: true,
    boot_suppression: null,
    boot_report: {
      boot_id: 'mock-boot',
      zapret_raised: true,
      strategy: 'Alt 6',
      tg_proxy_ok: true,
      auto_fixes: 1,
      detail: 'Zapret raised on boot',
      created_at: ts - 600,
      mode: 'zapret',
      monitored_ok: 4,
      monitored_total: 5,
      vpn_domains: ['telegram.org'],
    },
    subscriptions: {
      sub_platina_01: { subscription_id: 'sub_platina_01', upload: 2_147_483_648, download: 18_253_611_008, total: 107_374_182_400, expire: ts + 23 * 86400, updated_at: ts - 3600, next_refresh_at: ts + 82800, retry_count: 0, last_error: '' },
      sub_helper_02: { subscription_id: 'sub_helper_02', upload: 536_870_912, download: 4_294_967_296, total: null, expire: ts + 41 * 86400, updated_at: ts - 7200, next_refresh_at: ts + 79200, retry_count: 0, last_error: '' },
    },
    start_minimized: false,
    autostart_report: {
      environment: MOCK_IS_LINUX ? 'hyprland-ryoku' : 'windows',
      xdg_entry: false,
      session_entry: null,
      detail: 'Autostart is disabled',
    },
    close_to_tray: true,
    minimize_to_tray: false,
    next_check_at: ts + 15 * 60,
    checked_at: ts - 180,
    active_strategy: 'flowseal_v2_alt6',
    undo_available: true,
    monitored_services: ['youtube', 'discord', 'telegram', 'github', 'cloudflare'],
    favorite_services: ['youtube', 'discord'],
    favorite_strategies: ['flowseal_v2_alt6', 'general_alt6'],
    favorite_profiles: [],
    custom_domains: ['example.org'],
    watchlist: [{ id: 'watch-youtube', label: 'YouTube', url: 'https://youtube.com/', catalog_id: 'youtube', pinned_route: null, excluded: false }],
    site_fix_decisions: [],
    results: {
      youtube: [
        {
          service_id: 'youtube',
          url: 'https://www.youtube.com',
          ok: true,
          status: 200,
          ms: 142,
          dns_ms: 18,
          tcp_ms: 34,
          tls_ms: 48,
          ttfb_ms: 42,
          failure_stage: '',
          error: '',
          detail: 'HTTP 200 OK',
          throughput_kbps: 28400,
          udp_ok: true,
        },
      ],
      discord: [
        {
          service_id: 'discord',
          url: 'https://discord.com',
          ok: true,
          status: 200,
          ms: 118,
          dns_ms: 14,
          tcp_ms: 28,
          tls_ms: 41,
          ttfb_ms: 35,
          failure_stage: '',
          error: '',
          detail: 'HTTP 200 OK',
          throughput_kbps: 19200,
          udp_ok: true,
        },
      ],
      telegram: [
        {
          service_id: 'telegram',
          url: 'https://telegram.org',
          ok: false,
          status: null,
          ms: 4000,
          dns_ms: 21,
          tcp_ms: 52,
          tls_ms: null,
          ttfb_ms: null,
          failure_stage: 'tls',
          error: 'TLS handshake timeout',
          detail: 'RST after ClientHello',
          throughput_kbps: null,
          udp_ok: null,
        },
      ],
      github: [
        {
          service_id: 'github',
          url: 'https://github.com',
          ok: true,
          status: 200,
          ms: 96,
          dns_ms: 12,
          tcp_ms: 24,
          tls_ms: 31,
          ttfb_ms: 29,
          failure_stage: '',
          error: '',
          detail: 'HTTP 200 OK',
          throughput_kbps: 34100,
          udp_ok: null,
        },
      ],
      cloudflare: [
        {
          service_id: 'cloudflare',
          url: 'https://1.1.1.1',
          ok: true,
          status: 200,
          ms: 48,
          dns_ms: 8,
          tcp_ms: 12,
          tls_ms: 16,
          ttfb_ms: 12,
          failure_stage: '',
          error: '',
          detail: 'HTTP 200 OK',
          throughput_kbps: 46000,
          udp_ok: true,
        },
      ],
    },
    ratings: {
      flowseal_v2_alt6: { ok: 5, total: 5, score: 94, avg_ms: 89, tested_at: ts - 300 },
      flowseal_v2_fake_tls_auto: { ok: 4, total: 5, score: 88, avg_ms: 97, tested_at: ts - 450 },
      general_alt6: { ok: 4, total: 5, score: 86, avg_ms: 101, tested_at: ts - 600 },
      general_multisplit: { ok: 4, total: 5, score: 82, avg_ms: 124, tested_at: ts - 1200 },
      general_fake_tls: { ok: 3, total: 5, score: 68, avg_ms: 158, tested_at: ts - 2400 },
    },
    scan: {
      running: false,
      done: 0,
      total: 0,
      current: '',
      current_id: '',
      started_at: null,
      finished_at: null,
      phase: '',
      quick: true,
      best_strategy_id: null,
      best_strategy_name: null,
      best_ok: 0,
      best_total: 0,
      best_avg_ms: 0,
      entries: [],
    },
    profiles: [
      {
        id: 'vpn-platina-de',
        name: 'Frankfurt · VLESS Reality',
        kind: 'vless',
        server: 'de-fra-01.platinavpn.icu',
        port: 443,
        ping: { ok: true, ms: 48, error: '', tested_at: ts - 300 },
        source_group: 'PlatinaVPN',
        subscription_id: 'sub_platina_01',
        source_host: 'subs.platinavpn.icu',
      },
      {
        id: 'vpn-platina-nl',
        name: 'Amsterdam · Hysteria2',
        kind: 'hy2',
        server: 'nl-ams-02.platinavpn.icu',
        port: 8443,
        ping: { ok: true, ms: 62, error: '', tested_at: ts - 300 },
        source_group: 'PlatinaVPN',
        subscription_id: 'sub_platina_01',
        source_host: 'subs.platinavpn.icu',
      },
      {
        id: 'vpn-helper-fi',
        name: 'Helsinki · TUIC v5',
        kind: 'tuic',
        server: 'fi-hel-01.helper-internet.bot',
        port: 443,
        ping: { ok: true, ms: 39, error: '', tested_at: ts - 300 },
        source_group: 'Helper VPN',
        subscription_id: 'sub_helper_02',
        source_host: 'helper-internet.bot',
      },
      {
        id: 'vpn-helper-se',
        name: 'Stockholm · Trojan',
        kind: 'trojan',
        server: 'se-arn-03.helper-internet.bot',
        port: 443,
        ping: { ok: true, ms: 71, error: '', tested_at: ts - 300 },
        source_group: 'Helper VPN',
        subscription_id: 'sub_helper_02',
        source_host: 'helper-internet.bot',
      },
      {
        id: 'vpn-manual-1',
        name: 'Home WireGuard',
        kind: 'wireguard',
        server: 'wg.home.example.net',
        port: 51820,
        ping: { ok: true, ms: 28, error: '', tested_at: ts - 300 },
        source_group: null,
        subscription_id: null,
        source_host: null,
      },
    ],
    active_profile: null,
    rules: [{ process: MOCK_IS_LINUX ? 'discord' : 'Discord.exe', route: 'direct' }],
    default_route: 'vpn',
    combined_rules: [],
    domain_rules: [],
    combined_default_route: 'zapret',
    combined_profile: null,
    combined_pending: false,
    history: [
      { ts: ts - 180, event: 'check', detail: '4/5 services reachable (101 ms avg)', ok: true },
      { ts: ts - 600, event: 'strategy', detail: 'Switched to general_alt6 (score 86)', ok: true },
      { ts: ts - 1800, event: 'probe', detail: 'Telegram TLS handshake timeout', ok: false },
      { ts: ts - 3600, event: 'mode', detail: 'Enabled Zapret mode', ok: true },
    ],
    stability_history: [
      { ts: ts - 82800, ok: 5, total: 5, avg_ms: 92, mode: 'zapret', strategy: 'general_multisplit' },
      { ts: ts - 77400, ok: 5, total: 5, avg_ms: 96, mode: 'zapret', strategy: 'general_multisplit' },
      { ts: ts - 72000, ok: 4, total: 5, avg_ms: 112, mode: 'zapret', strategy: 'general_multisplit' },
      { ts: ts - 66600, ok: 5, total: 5, avg_ms: 98, mode: 'zapret', strategy: 'general_multisplit' },
      { ts: ts - 61200, ok: 5, total: 5, avg_ms: 104, mode: 'zapret', strategy: 'general_multisplit' },
      { ts: ts - 55800, ok: 4, total: 5, avg_ms: 118, mode: 'zapret', strategy: 'general_multisplit' },
      { ts: ts - 50400, ok: 3, total: 5, avg_ms: 164, mode: 'zapret', strategy: 'general_multisplit' },
      { ts: ts - 45000, ok: 2, total: 5, avg_ms: 248, mode: 'zapret', strategy: 'general_multisplit' },
      { ts: ts - 39600, ok: 3, total: 5, avg_ms: 189, mode: 'zapret', strategy: 'general_fake_tls' },
      { ts: ts - 34200, ok: 4, total: 5, avg_ms: 146, mode: 'zapret', strategy: 'general_fake_tls' },
      { ts: ts - 28800, ok: 4, total: 5, avg_ms: 131, mode: 'zapret', strategy: 'general_fake_tls' },
      { ts: ts - 23400, ok: 5, total: 5, avg_ms: 109, mode: 'zapret', strategy: 'general_alt6' },
      { ts: ts - 18000, ok: 5, total: 5, avg_ms: 97, mode: 'zapret', strategy: 'general_alt6' },
      { ts: ts - 12600, ok: 4, total: 5, avg_ms: 114, mode: 'zapret', strategy: 'general_alt6' },
      { ts: ts - 7200, ok: 5, total: 5, avg_ms: 94, mode: 'zapret', strategy: 'general_alt6' },
      { ts: ts - 3600, ok: 5, total: 5, avg_ms: 99, mode: 'zapret', strategy: 'general_alt6' },
      { ts: ts - 1800, ok: 4, total: 5, avg_ms: 106, mode: 'zapret', strategy: 'general_alt6' },
      { ts: ts - 180, ok: 4, total: 5, avg_ms: 101, mode: 'zapret', strategy: 'general_alt6' },
    ],
    zapret_install: {
      engine: 'zapret2',
      installed: true,
      installed_version: 'v1.0.9',
      binary_path: MOCK_IS_LINUX
        ? '/var/lib/zhub/zapret2/nfqws2'
        : 'C:\\ProgramData\\zhub\\zapret2\\bin\\winws2.exe',
      install_dir: MOCK_IS_LINUX
        ? '/var/lib/zhub/zapret2'
        : 'C:\\ProgramData\\zhub\\zapret2',
      windivert_found: !MOCK_IS_LINUX,
      cygwin_found: !MOCK_IS_LINUX,
      config_exists: true,
      hostlist_exists: true,
      service_active: true,
      missing_files: [],
      v2_installed: true,
      v2_version: 'v1.0.9',
      v1_installed: true,
      v1_version: 'v72.13',
      lua_ready: true,
    },
    updates: {
      zhub_current: '1.5.0',
      zhub_latest: '1.5.0',
      zhub_update_available: false,
      zhub_installable_tag: null,
      zhub_release_url: 'https://github.com/othoryel/zhub/releases',
      zhub_release_notes: '',
      zapret_installed: 'v72.13',
      zapret_latest: 'v72.13',
      zapret_update_available: false,
      zapret_release_url: 'https://github.com/bol-van/zapret/releases',
      zapret_asset_name: 'zapret-v72.13.zip',
      zapret2_installed: 'v1.0.9',
      zapret2_latest: 'v1.0.9',
      zapret2_update_available: false,
      zapret2_release_url: 'https://github.com/bol-van/zapret2/releases',
      singbox_installed: '1.14.11-lx.61',
      singbox_latest: '1.14.11-lx.61',
      singbox_update_available: false,
      singbox_release_url: 'https://github.com/Leadaxe/sing-box-lx/releases',
      checked_at: ts - 900,
      error: '',
    },
    ui_prefs: {
      language: 'ru',
      theme_mode: 'dark',
      accent_source: 'system',
      custom_accent: '#38bdf8',
      effect_mode: 'off',
    },
    detected_theme: computeMockTheme('dark', 'system', '#38bdf8'),
    catalog: [
      {
        id: 'youtube',
        name: 'YouTube',
        domains: ['youtube.com', 'googlevideo.com', 'ytimg.com'],
        checks: ['https', 'cdn'],
        source: 'builtin',
        default_monitor: true,
        supports_udp: true,
        supports_cdn: true,
      },
      {
        id: 'discord',
        name: 'Discord',
        domains: ['discord.com', 'discord.gg', 'discordapp.net'],
        checks: ['https', 'udp'],
        source: 'builtin',
        default_monitor: true,
        supports_udp: true,
        supports_cdn: false,
      },
      {
        id: 'telegram',
        name: 'Telegram',
        domains: ['telegram.org', 't.me'],
        checks: ['https'],
        source: 'builtin',
        default_monitor: true,
        supports_udp: false,
        supports_cdn: false,
      },
      {
        id: 'github',
        name: 'GitHub',
        domains: ['github.com', 'githubusercontent.com'],
        checks: ['https'],
        source: 'builtin',
        default_monitor: true,
        supports_udp: false,
        supports_cdn: true,
      },
      {
        id: 'cloudflare',
        name: 'Cloudflare',
        domains: ['1.1.1.1', 'cloudflare.com'],
        checks: ['https', 'udp'],
        source: 'builtin',
        default_monitor: true,
        supports_udp: true,
        supports_cdn: true,
      },
      {
        id: 'spotify',
        name: 'Spotify',
        domains: ['open.spotify.com', 'scdn.co'],
        checks: ['https'],
        source: 'builtin',
        default_monitor: false,
        supports_udp: false,
        supports_cdn: true,
      },
    ],
    strategies: [
      { id: 'flowseal_v2_alt6', name: 'Flowseal: general (ALT6)', original: true, custom: false, source: 'flowseal-v2', engine: 'zapret2' },
      { id: 'flowseal_v2_fake_tls_auto', name: 'Flowseal: general (FAKE TLS AUTO)', original: true, custom: false, source: 'flowseal-v2', engine: 'zapret2' },
      { id: 'general_alt6', name: 'general (ALT6)', original: true, custom: false, source: 'official', engine: 'zapret1' },
      { id: 'general_multisplit', name: 'general (MULTISPLIT)', original: true, custom: false, source: 'official', engine: 'zapret1' },
      { id: 'general_fake_tls', name: 'general (FAKE TLS)', original: true, custom: false, source: 'official', engine: 'zapret1' },
      { id: 'general_simple', name: 'general (SIMPLE)', original: true, custom: false, source: 'official', engine: 'zapret1' },
    ],
    game_settings: {
      game_filter_mode: 'all',
      game_filter_tcp_ports: '1024-65535',
      game_filter_udp_ports: '1024-65535',
      ipset_mode: 'loaded',
      active_game_udp_fake: 'quic_initial_4pda_to.bin',
      active_discord_udp_fake: 'stun.bin',
      youtube_ws_mode: 'disabled',
      enabled_fixes: ['faceit_eu_bypass', 'discord_voice_fix'],
      custom_game_ips: [],
      custom_game_exclude_ips: [],
      ipset_entries_count: 33336,
      ipset_updated_at: ts - 7200,
      twitch_1080p_mode: 'off',
      twitch_sni_ip: '',
      twitch_sni_active_ip: null,
      twitch_sni_last_ms: null,
      game_profile: 'default',
      geo_services: ['twitch_1080p'],
    },
    game_fixes_catalog: [
      {
        id: 'faceit_eu_bypass',
        name: 'FACEIT EU',
        games: 'CS2 · FACEIT',
        kind: 'bypass',
        source: '#16544',
        summary: 'Обход блокировок API, матчей и голосовых серверов FACEIT EU.',
        anticheat_note: 'При конфликте с FACEIT AC используйте исключение или windivert-hide.',
        recommended_game_filter: 'udp',
        recommended_udp_ports: '88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535',
        recommended_ipset_mode: 'any',
        recommended_udp_fake: 'quic_initial_4pda_to.bin',
        domains: ['faceit.com', 'api.faceit.com'],
        exclude_domains: [],
        cidrs: [],
      },
      {
        id: 'faceit_steam_exclude',
        name: 'FACEIT / Steam без лагов',
        games: 'CS2 · Dota 2 · Steam',
        kind: 'exclude',
        source: '#18422',
        summary: 'Исключает Valve SDR и игровые реле Steam из перехвата для минимального пинга.',
        anticheat_note: 'Безопасно для VAC и FACEIT Anti-Cheat.',
        recommended_game_filter: 'disabled',
        recommended_udp_ports: null,
        recommended_ipset_mode: 'none',
        recommended_udp_fake: null,
        domains: [],
        exclude_domains: ['steampowered.com', 'steamcontent.com', 'valve.net'],
        cidrs: [],
      },
      {
        id: 'cloudflare_aws_games',
        name: 'Cloudflare & AWS игры',
        games: 'Apex · Dead by Daylight · Helldivers 2',
        kind: 'bypass',
        source: '#2354',
        summary: 'Обход ограничений игровых серверов на Cloudflare и Amazon AWS через IPSet.',
        anticheat_note: '',
        recommended_game_filter: 'all',
        recommended_udp_ports: '1024-65535',
        recommended_ipset_mode: 'loaded',
        recommended_udp_fake: 'quic_initial_4pda_to.bin',
        domains: ['cloudflare.com', 'amazonaws.com'],
        exclude_domains: [],
        cidrs: [],
      },
      {
        id: 'league_riot_fix',
        name: 'League of Legends',
        games: 'LoL · Riot Client',
        kind: 'bypass',
        source: '#17109',
        summary: 'Стабильный доступ к Riot Client, чату (:2099) и игровым серверам LoL.',
        anticheat_note: 'Совместимо с Riot Vanguard при использовании стандартного WinDivert.',
        recommended_game_filter: 'all',
        recommended_udp_ports: '5000-5500,1024-65535',
        recommended_ipset_mode: 'loaded',
        recommended_udp_fake: 'stun.bin',
        domains: ['riotgames.com', 'leagueoflegends.com'],
        exclude_domains: [],
        cidrs: [],
      },
      {
        id: 'valorant_lowping',
        name: 'Valorant low-ping',
        games: 'Valorant · Riot',
        kind: 'exclude',
        source: '#18901',
        summary: 'Исключает игровые UDP-реле Valorant из десинхронизации для снижения джиттера.',
        anticheat_note: 'Снижает риск ложных срабатываний Riot Vanguard.',
        recommended_game_filter: 'tcp',
        recommended_udp_ports: null,
        recommended_ipset_mode: 'loaded',
        recommended_udp_fake: null,
        domains: [],
        exclude_domains: ['playvalorant.com', 'riotcdn.net'],
        cidrs: [],
      },
      {
        id: 'roblox_bypass',
        name: 'Roblox',
        games: 'Roblox',
        kind: 'bypass',
        source: '#15988',
        summary: 'Обход блокировок веб-клиента, CDN и игровых UDP-портов Roblox.',
        anticheat_note: '',
        recommended_game_filter: 'all',
        recommended_udp_ports: '49152-65535',
        recommended_ipset_mode: 'loaded',
        recommended_udp_fake: 'quic_initial_lemana_pro.bin',
        domains: ['roblox.com', 'rbxcdn.com'],
        exclude_domains: [],
        cidrs: [],
      },
      {
        id: 'discord_voice_fix',
        name: 'Discord Voice 5000ms',
        games: 'Discord Voice · WebRTC',
        kind: 'bypass',
        source: '#14201',
        summary: 'Устраняет зависание RTC Connecting и пинг 5000ms в голосовых каналах Discord.',
        anticheat_note: '',
        recommended_game_filter: 'udp',
        recommended_udp_ports: '50000-50100,1024-65535',
        recommended_ipset_mode: 'loaded',
        recommended_udp_fake: 'stun.bin',
        domains: ['discord.gg', 'discord.media'],
        exclude_domains: [],
        cidrs: [],
      },
      {
        id: 'warframe_dbd_ubisoft',
        name: 'Warframe / Ubisoft / Fortnite / Tarkov',
        games: 'Warframe · Ubisoft · Epic · EFT',
        kind: 'bypass',
        source: '#19012',
        summary: 'Комплексный обход лаунчеров, матчмейкинга и UDP-трафика крупных издателей.',
        anticheat_note: 'Проверено с BattlEye и Easy Anti-Cheat.',
        recommended_game_filter: 'all',
        recommended_udp_ports: '1024-65535',
        recommended_ipset_mode: 'loaded',
        recommended_udp_fake: 'dns.bin',
        domains: ['warframe.com', 'ubisoft.com', 'epicgames.com', 'escapefromtarkov.com'],
        exclude_domains: [],
        cidrs: [],
      },
    ],
    available_fakes: [
      'quic_initial_4pda_to.bin',
      'stun.bin',
      'dns.bin',
      'quic_initial_lemana_pro.bin',
      'quic_initial_www_google_com.bin',
      'tls_clienthello_www_google_com.bin',
    ],
    tg_proxy: createInitialMockTgProxy(),
  };
}

export function buildMockTgLinks(host: string, port: number, secret: string): { tg_link: string; tme_link: string } {
  const server = host === '0.0.0.0' ? '127.0.0.1' : host;
  return {
    tg_link: `tg://proxy?server=${server}&port=${port}&secret=dd${secret}`,
    tme_link: `https://t.me/proxy?server=${server}&port=${port}&secret=dd${secret}`,
  };
}

export function generateMockHexSecret(): string {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function syncMockTele2Drive(tg: TgProxyStatus): void {
  tg.helper_running = tg.running;
  if (!tg.settings.enabled || !tg.settings.tele2drive_bridge) {
    tg.tele2drive = {
      state: 'off',
      config_path: '~/.config/tg-ws-proxy/config.json',
      listener_ok: false,
      detail: tg.settings.enabled
        ? 'Tele2Drive bridge is disabled'
        : 'TG WS Proxy is disabled',
    };
    return;
  }
  tg.tele2drive = {
    state: 'published',
    config_path: '~/.config/tg-ws-proxy/config.json',
    listener_ok: tg.running,
    detail: tg.running
      ? 'Tele2Drive config published and tg-ws-proxy is listening'
      : 'Tele2Drive config published; tg-ws-proxy is not listening yet',
  };
}

export function createInitialMockTgProxy(): TgProxyStatus {
  const host = '127.0.0.1';
  const port = 1443;
  const secret = '0123456789abcdef0123456789abcdef';
  const links = buildMockTgLinks(host, port, secret);
  const lanLinks = buildMockTgLinks(MOCK_LAN_IP, port, secret);
  return {
    running: false,
    helper_running: false,
    host,
    port,
    secret,
    tg_link: links.tg_link,
    tme_link: links.tme_link,
    lan_ip: MOCK_LAN_IP,
    lan_tg_link: lanLinks.tg_link,
    lan_tme_link: lanLinks.tme_link,
    active_connections: 0,
    total_connections: 0,
    ws_connections: 0,
    cf_connections: 0,
    tcp_connections: 0,
    bytes_up: 0,
    bytes_down: 0,
    last_error: null,
    tele2drive: {
      state: 'off',
      config_path: '~/.config/tg-ws-proxy/config.json',
      listener_ok: false,
      detail: 'TG WS Proxy is disabled',
    },
    settings: {
      enabled: false,
      host,
      port,
      secret,
      fallback_cfproxy: true,
      custom_cf_domains: [],
      cf_mode: 'fallback',
      media_via_cf: true,
      cf_no_secure: false,
      cf_worker_domains: [],
      disable_tcp_fallback: false,
      tele2drive_bridge: true,
    },
  };
}


export function mockWatchDomain(entry: WatchEntry): string {
  const item = entry.catalog_id ? mockState.catalog.find((c) => c.id === entry.catalog_id) : undefined;
  if (item?.domains[0]) return item.domains[0];
  try { return new URL(entry.url).hostname; } catch { return entry.url; }
}
export function mockUpsertDecision(watchId: string, domain: string, patch: Partial<import('../types').SiteFixDecision>) {
  const now = nowSec();
  const old = mockState.site_fix_decisions.find((d) => d.watch_id === watchId);
  const next = { route: null, source: 'auto_fix', reason: '', status: 'watching', consecutive_failures: 0, decided_at: now, last_checked_at: now, next_recheck_at: now + 21600, cooldown_until: null, strategy_id: null, profile_id: null, manual_pin: false, retry_count: 0, ...old, ...patch, watch_id: watchId, domain };
  mockState.site_fix_decisions = [...mockState.site_fix_decisions.filter((d) => d.watch_id !== watchId), next];
  return next;
}

export function cloneState(): AppState {
  return JSON.parse(JSON.stringify(mockState)) as AppState;
}

export function bumpAndEmit(event?: { name: string; detail: string; ok: boolean; watch_id?: string | null; domain?: string | null; route?: string | null }): AppState {
  mockState.revision += 1;
  if (event) {
    mockState.history.unshift({ ts: nowSec(), event: event.name, detail: event.detail, ok: event.ok, watch_id: event.watch_id ?? null, domain: event.domain ?? null, route: event.route ?? null });
    mockState.history = mockState.history.slice(0, 100);
  }
  const snap = cloneState();
  for (const h of mockListeners) {
    h.onState(snap);
  }
  return snap;
}

export function emitScan(p: ScanProgress) {
  mockState.scan = { ...p };
  for (const h of mockListeners) {
    h.onScan({ ...p });
  }
}

export function emitDownload(d: DownloadProgress) {
  for (const h of mockListeners) {
    h.onDownload({ ...d });
  }
}

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export function toBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function buildMockPreviews(cfg: ZapretConfig): { linux: string; winws: string } {
  const linux = [
    `FWTYPE=${cfg.fwtype}`,
    `MODE_FILTER=${cfg.mode_filter}`,
    `DISABLE_IPV6=${cfg.disable_ipv6 ? 1 : 0}`,
    `NFQWS_ENABLE=${cfg.nfqws_enable ? 1 : 0}`,
    `NFQWS_PORTS_TCP="${cfg.nfqws_ports_tcp}"`,
    `NFQWS_PORTS_UDP="${cfg.nfqws_ports_udp}"`,
    `NFQWS_TCP_PKT_OUT=${cfg.nfqws_tcp_pkt_out}`,
    `NFQWS_UDP_PKT_OUT=${cfg.nfqws_udp_pkt_out}`,
  ].join('\n');

  const winwsParts = ['winws.exe'];
  for (const r of cfg.rules) {
    if (!r.enabled) continue;
    winwsParts.push(`--filter-${r.protocol === 'udp' ? 'udp' : 'tcp'}=${r.ports}`);
    if (r.dpi_desync) winwsParts.push(`--dpi-desync=${r.dpi_desync}`);
    if (r.split_pos) winwsParts.push(`--dpi-desync-split-pos=${r.split_pos}`);
    if (r.fooling) winwsParts.push(`--dpi-desync-fooling=${r.fooling}`);
    if (r.repeats !== null) winwsParts.push(`--dpi-desync-repeats=${r.repeats}`);
    winwsParts.push('--new');
  }
  return { linux, winws: winwsParts.join(' ') };
}

export function parseMockGameServerAddress(raw: string): { host: string; port: number } {
  let cleaned = raw.trim().replace(/^connect\s+/i, '');
  const semiIdx = cleaned.indexOf(';');
  if (semiIdx >= 0) cleaned = cleaned.slice(0, semiIdx);
  cleaned = cleaned.trim().replace(/^['"]+|['"]+$/g, '');
  if (!cleaned) {
    throw new Error('Server address is empty');
  }
  if (cleaned.startsWith('[')) {
    const closeIdx = cleaned.indexOf(']');
    if (closeIdx < 0) throw new Error('Invalid IPv6 address');
    const host = cleaned.slice(1, closeIdx);
    const rest = cleaned.slice(closeIdx + 1);
    const port = rest.startsWith(':') ? parseInt(rest.slice(1), 10) : 27015;
    if (!Number.isFinite(port) || port < 1 || port > 65535) throw new Error('Invalid port');
    return { host, port };
  }
  const slashIdx = cleaned.indexOf('/');
  const withoutCidr = slashIdx >= 0 ? cleaned.slice(0, slashIdx) : cleaned;
  const colonParts = withoutCidr.split(':');
  if (colonParts.length === 2 && colonParts[0] && /^\d+$/.test(colonParts[1])) {
    const port = parseInt(colonParts[1], 10);
    if (port < 1 || port > 65535) throw new Error('Invalid port');
    return { host: colonParts[0], port };
  }
  return { host: withoutCidr, port: 27015 };
}

export function normalizeMockGameCidr(raw: string): string {
  const cleaned = raw.trim().replace(/^connect\s+/i, '').split(';')[0].trim().replace(/^['"]+|['"]+$/g, '');
  if (!cleaned) throw new Error('Address is empty');
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(cleaned) || /^[0-9a-fA-F:]+\/\d{1,3}$/.test(cleaned)) {
    return cleaned;
  }
  const { host } = parseMockGameServerAddress(cleaned);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return `${host}/32`;
  if (host.includes(':')) return `${host}/128`;
  return '51.38.102.44/32';
}


export function setMockListeners(v: EventHandlers[]) { mockListeners = v; }
export function setMockPhoneProxyRule(v: boolean) { mockPhoneProxyRule = v; }
export function setMockDiscordRpcConfig(v: DiscordRpcConfig) { mockDiscordRpcConfig = v; }
export function setRunningCombinedRules(v: string) { runningCombinedRules = v; }
export function setMockZapretConfig(v: ZapretConfig) { mockZapretConfig = v; }
export function setMockExcludeDomains(v: string[]) { mockExcludeDomains = v; }
export function setMockScanTimer(v: number | null) { mockScanTimer = v; }

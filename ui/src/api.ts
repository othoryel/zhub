import { Channel, invoke, isTauri } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { openUrl } from '@tauri-apps/plugin-opener';
import type {
  AppRouteRule, DomainRouteRule,
  AppState,
  CaptureSessionStatus,
  CustomEndpointProbeResult,
  CustomServerProbeResult,
  DetectedTheme,
  DeviceIdentity,
  DiagnosticItem,
  DiagnosticReport,
  DownloadProgress,
  GameSettingsPatch,
  GameTestReport,
  ImportVpnResult,
  LocalProfilePreview,
  InstalledApp,
  NetworkReport,
  SaveZapretConfigRequest,
  ScanProgress,
  SettingsPatch,
  SiteDoctorReport,
  SubProxyCreateResult,
  SubProxyStatus,
  SubProxySyncPayload,
  TgProxySettingsPatch,
  TgProxyStatus,
  TgProxyTestReport,
  Twitch1080pMode,
  TwitchSniProbeResult,
  UiPrefsPatch,
  WatchEntry,
  ZapretConfig,
  ZapretConfigPayload,
} from './types';
import { acceptsCombined, normalizeDomainRule } from './utils/routing';

export interface EventHandlers {
  onState: (s: AppState) => void;
  onScan: (p: ScanProgress) => void;
  onDownload: (d: DownloadProgress) => void;
  onWindowPaused?: (paused: boolean) => void;
}

// ---------------------------------------------------------------------------
// Realistic browser-preview mock state & helpers (used only when !isTauri())
// ---------------------------------------------------------------------------

const nowSec = () => Math.floor(Date.now() / 1000);
const MOCK_LAN_IP = '192.168.1.42';

const MOCK_QUERY =
  typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
const MOCK_IS_LINUX =
  MOCK_QUERY?.get('platform') === 'linux' ||
  (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_MOCK_PLATFORM ===
    'linux';
const MOCK_DAEMON_OFF = MOCK_QUERY?.get('daemon') === 'off';

const PRESET_ACCENTS: Record<string, { dark: string; light: string }> = {
  '#38bdf8': { dark: '#38bdf8', light: '#0284c7' },
  '#10b981': { dark: '#10b981', light: '#059669' },
  '#f59e0b': { dark: '#f59e0b', light: '#d97706' },
  '#f43f5e': { dark: '#f43f5e', light: '#e11d48' },
  '#6366f1': { dark: '#818cf8', light: '#4f46e5' },
};

function computeMockTheme(mode: string, accentSource: string, customAccent: string): DetectedTheme {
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
    accent_hover: resolvedMode === 'dark' ? '#7dd3fc' : '#0369a1',
    accent_soft: `rgba(${r}, ${g}, ${b}, ${resolvedMode === 'dark' ? 0.15 : 0.12})`,
    accent_fg: accentFg,
    contrast_ratio: resolvedMode === 'dark' ? 8.4 : 4.8,
    source,
    source_label: sourceLabel,
  };
}

let mockListeners: EventHandlers[] = [];
let mockState: AppState = createInitialMockState();
let mockPhoneProxyRule = false;
function syncMockSites() {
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
let runningCombinedRules = '';

function mockPolicyKey() {
  const rules = mockState.combined_rules.map(({ process, route }) => [process, route]);
  const domains = (mockState.domain_rules ?? []).map(({ domain_suffix, route }) => [domain_suffix, route]);
  return JSON.stringify([mockState.combined_default_route, rules.sort(), domains.sort()]);
}
let mockZapretConfig: ZapretConfig = createDefaultZapretConfig();
let mockExcludeDomains: string[] = ['localhost', 'gosuslugi.ru', 'sberbank.ru'];
let mockScanTimer: number | null = null;

function createDefaultZapretConfig(): ZapretConfig {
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

function createInitialMockState(): AppState {
  const ts = nowSec();
  return {
    version: '1.3.0',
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
      openvpn_found: MOCK_IS_LINUX,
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
      zhub_current: '1.3.0',
      zhub_latest: '1.3.0',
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

function buildMockTgLinks(host: string, port: number, secret: string): { tg_link: string; tme_link: string } {
  const server = host === '0.0.0.0' ? '127.0.0.1' : host;
  return {
    tg_link: `tg://proxy?server=${server}&port=${port}&secret=dd${secret}`,
    tme_link: `https://t.me/proxy?server=${server}&port=${port}&secret=dd${secret}`,
  };
}

function generateMockHexSecret(): string {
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

function syncMockTele2Drive(tg: TgProxyStatus): void {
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

function createInitialMockTgProxy(): TgProxyStatus {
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


function mockWatchDomain(entry: WatchEntry): string {
  const item = entry.catalog_id ? mockState.catalog.find((c) => c.id === entry.catalog_id) : undefined;
  if (item?.domains[0]) return item.domains[0];
  try { return new URL(entry.url).hostname; } catch { return entry.url; }
}
function mockUpsertDecision(watchId: string, domain: string, patch: Partial<import('./types').SiteFixDecision>) {
  const now = nowSec();
  const old = mockState.site_fix_decisions.find((d) => d.watch_id === watchId);
  const next = { route: null, source: 'auto_fix', reason: '', status: 'watching', consecutive_failures: 0, decided_at: now, last_checked_at: now, next_recheck_at: now + 21600, cooldown_until: null, strategy_id: null, profile_id: null, manual_pin: false, retry_count: 0, ...old, ...patch, watch_id: watchId, domain };
  mockState.site_fix_decisions = [...mockState.site_fix_decisions.filter((d) => d.watch_id !== watchId), next];
  return next;
}

function cloneState(): AppState {
  return JSON.parse(JSON.stringify(mockState)) as AppState;
}

function bumpAndEmit(event?: { name: string; detail: string; ok: boolean; watch_id?: string | null; domain?: string | null; route?: string | null }): AppState {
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

function emitScan(p: ScanProgress) {
  mockState.scan = { ...p };
  for (const h of mockListeners) {
    h.onScan({ ...p });
  }
}

function emitDownload(d: DownloadProgress) {
  for (const h of mockListeners) {
    h.onDownload({ ...d });
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function toBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function buildMockPreviews(cfg: ZapretConfig): { linux: string; winws: string } {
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

function parseMockGameServerAddress(raw: string): { host: string; port: number } {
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

function normalizeMockGameCidr(raw: string): string {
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

// ---------------------------------------------------------------------------
// Public API (all commands with exact snake_case keys)
// ---------------------------------------------------------------------------

export const api = {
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
      return api.connectCombined(mockState.combined_profile ?? mockState.profiles[0]?.id ?? '');
    }
    mockState.combined_pending = false;
    mockState.mode = mode;
    runningCombinedRules = mockPolicyKey();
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
    mockScanTimer = window.setInterval(() => {
      const strat = list[idx];
      if (!strat) {
        if (mockScanTimer !== null) {
          window.clearInterval(mockScanTimer);
          mockScanTimer = null;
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
          mockScanTimer = null;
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
    }, 700);
    return bumpAndEmit();
  },

  async cancelScan(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('cancel_scan');
    if (mockScanTimer !== null) {
      window.clearInterval(mockScanTimer);
      mockScanTimer = null;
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
    mockZapretConfig = JSON.parse(JSON.stringify(payload.config)) as ZapretConfig;
    mockState.custom_domains = [...payload.custom_domains];
    mockExcludeDomains = [...payload.exclude_domains];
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
      zhub_current: '1.3.0',
      zhub_latest: '1.3.0',
      zhub_update_available: false,
      zhub_installable_tag: null,
      zhub_release_url: 'https://github.com/othoryel/zhub/releases/tag/v1.3.0',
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
    runningCombinedRules = mockPolicyKey();
    mockState.combined_pending = false;
    return bumpAndEmit({ name: 'mode', detail: 'Combined mode active ('+profile.name+')', ok: true });
  },

  async saveAppRules(rules: AppRouteRule[], default_route: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('save_app_rules', { rules, default_route });
    mockState.rules = rules.map((r) => ({ ...r }));
    mockState.default_route = default_route;
    return bumpAndEmit({ name: 'apps', detail: `Saved ${rules.length} routing rules (default: ${default_route})`, ok: true });
  },

  async previewLocalVpnProfile(text: string): Promise<LocalProfilePreview> {
    if (isTauri()) return invoke<LocalProfilePreview>('preview_local_vpn_profile', { text });
    // Browser preview cannot run the actual native parser. Do not certify a
    // configuration using a looser synthetic parser.
    throw new Error('Desktop profile validation required');
  },

  async importVpnProfiles(text: string, name: string | null): Promise<ImportVpnResult> {
    if (isTauri()) return invoke<ImportVpnResult>('import_vpn_profiles', { text, name });
    const lines = text.split(/\r?\n/);
    const added: string[] = [];
    const rejected: string[] = [];
    for (const [index, rawLine] of lines.entries()) {
      const line = rawLine.trim();
      if (!line) continue;
      if (/^(vless|vmess|trojan|ss):\/\//i.test(line)) {
        const kind = line.split('://')[0].toLowerCase();
        mockState.profiles.push({
          id: `vpn-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          name: name?.trim() || `${kind.toUpperCase()} profile ${mockState.profiles.length + 1}`,
          kind,
          server: 'imported.example.net',
          port: 443,
          ping: null,
        });
        added.push(line);
      } else {
        rejected.push(`Line ${index + 1}: unrecognized profile`);
      }
    }
    const state = bumpAndEmit({ name: 'vpn', detail: `Imported ${added.length} VPN profiles`, ok: added.length > 0 });
    return { added: added.length, rejected, state };
  },

  async fetchVpnSubscription(url: string): Promise<ImportVpnResult> {
    if (isTauri()) return invoke<ImportVpnResult>('fetch_vpn_subscription', { url });
    await sleep(300);
    let host = 'subscription.example.net';
    try {
      host = new URL(url).hostname || host;
    } catch {
      // keep fallback host
    }
    const subId = `sub_${Date.now().toString(36)}`;
    mockState.profiles.push({
      id: `vpn-sub-${Date.now()}`,
      name: 'Subscription · Finland',
      kind: 'vless',
      server: `fi-hel-01.${host}`,
      port: 443,
      ping: { ok: true, ms: 46, error: '', tested_at: nowSec() },
      source_group: host,
      subscription_id: subId,
      source_host: host,
    });
    const state = bumpAndEmit({ name: 'vpn', detail: `Fetched subscription from ${host}`, ok: true });
    return { added: 1, rejected: [], state };
  },

  async pickVpnImportFile(): Promise<{ name: string; text: string } | null> {
    if (isTauri()) return invoke<{ name: string; text: string } | null>('pick_vpn_import_file');
    return null;
  },

  async importVpnSmart(text: string, name?: string | null): Promise<ImportVpnResult> {
    if (isTauri()) return invoke<ImportVpnResult>('import_vpn_smart', { text, name: name ?? null });
    await sleep(220);
    const trimmed = text.trim();
    if (!trimmed) {
      return { added: 0, rejected: [], state: cloneState() };
    }

    const customGroup = name?.trim() || null;
    const rejected: string[] = [];
    let added = 0;

    // Detect multi-line config files (WireGuard/AWG, OpenVPN, JSON, Clash YAML)
    if (/^[ \t]*\[Interface\][ \t]*(?:#.*)?$/im.test(trimmed) && /^[ \t]*\[Peer\][ \t]*(?:#.*)?$/im.test(trimmed)) {
      const isAwg = /^[ \t]*(?:Jc|Jmin|Jmax|S[1-4]|H[1-4]|I[1-5])[ \t]*=/im.test(trimmed);
      const endpoint = trimmed.match(/^[ \t]*Endpoint[ \t]*=[ \t]*([^\s#@/?\\]+)[ \t]*(?:#.*)?$/im)?.[1];
      let peer: URL;
      try {
        peer = new URL('udp://' + (endpoint ?? ''));
        if (!peer.hostname || !Number(peer.port)) throw new Error();
      } catch {
        return { added: 0, rejected: ['Invalid or missing Peer Endpoint'], state: cloneState() };
      }
      mockState.profiles.push({
        id: `vpn-cfg-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: customGroup || (isAwg ? 'AmneziaWG Config' : 'WireGuard Config'),
        kind: isAwg ? 'amneziawg' : 'wireguard',
        server: peer.hostname.replace(/^\[|\]$/g, ''),
        port: Number(peer.port),
        ping: null,
        source_group: customGroup,
        subscription_id: null,
        source_host: null,
      });
      added += 1;
    } else if (/^\s*client\b/m.test(trimmed) && /^\s*remote\s+/m.test(trimmed)) {
      const remoteMatch = trimmed.match(/^\s*remote\s+(\S+)(?:\s+(\d+))?/m);
      mockState.profiles.push({
        id: `vpn-ovpn-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: customGroup || 'OpenVPN Profile',
        kind: 'openvpn',
        server: remoteMatch?.[1] || 'ovpn.imported.net',
        port: remoteMatch?.[2] ? parseInt(remoteMatch[2], 10) : 1194,
        ping: null,
        source_group: customGroup,
        subscription_id: null,
        source_host: null,
      });
      added += 1;
    } else if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      mockState.profiles.push({
        id: `vpn-json-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: customGroup || 'JSON Outbound',
        kind: 'vless',
        server: 'json.imported.net',
        port: 443,
        ping: null,
        source_group: customGroup,
        subscription_id: null,
        source_host: null,
      });
      added += 1;
    } else if (/^\s*proxies\s*:/m.test(trimmed)) {
      mockState.profiles.push({
        id: `vpn-clash-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: customGroup || 'Clash Node 1',
        kind: 'trojan',
        server: 'clash.imported.net',
        port: 443,
        ping: null,
        source_group: customGroup,
        subscription_id: null,
        source_host: null,
      });
      added += 1;
    } else {
      const lines = text.split(/\r?\n/);
      const subPattern =
        /^(https:\/\/(?!.*@)|happ:\/\/add\/|v2raytun:\/\/|hiddify:\/\/|clash:\/\/|sub:\/\/|streisand:\/\/|v2rayng:\/\/)/i;
      const uriPattern =
        /^(vless|vmess|trojan|ss|hy2|hysteria2|hysteria|tuic|anytls|wg|wireguard|awg|vpn|socks5|socks|http|https|ssh):\/\//i;

      for (const [index, rawLine] of lines.entries()) {
        const line = rawLine.trim();
        if (!line) continue;
        if (/^happ:\/\/crypt/i.test(line)) {
          rejected.push(`Line ${index + 1}: unsupported encrypted profile link`);
          continue;
        }
        if (subPattern.test(line)) {
          let host = 'sub.example.net';
          try {
            const inner = line.replace(/^(happ:\/\/add\/|v2raytun:\/\/import\/|hiddify:\/\/import\/|sub:\/\/)/i, '');
            host = new URL(inner.startsWith('http') ? inner : line).hostname || host;
          } catch {
            // keep fallback host
          }
          const subId = `sub_${Date.now().toString(36)}_${Math.floor(Math.random() * 999)}`;
          const groupTitle = customGroup || host;
          mockState.profiles.push(
            {
              id: `vpn-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
              name: `${groupTitle} · Germany`,
              kind: 'vless',
              server: `de-01.${host}`,
              port: 443,
              ping: { ok: true, ms: 44, error: '', tested_at: nowSec() },
              source_group: groupTitle,
              subscription_id: subId,
              source_host: host,
            },
            {
              id: `vpn-${Date.now() + 1}-${Math.floor(Math.random() * 10000)}`,
              name: `${groupTitle} · Netherlands`,
              kind: 'hy2',
              server: `nl-01.${host}`,
              port: 8443,
              ping: { ok: true, ms: 58, error: '', tested_at: nowSec() },
              source_group: groupTitle,
              subscription_id: subId,
              source_host: host,
            },
          );
          added += 2;
        } else if (uriPattern.test(line)) {
          const rawScheme = line.split('://')[0].toLowerCase();
          const kind = rawScheme === 'hysteria2' ? 'hy2' : rawScheme === 'wg' ? 'wireguard' : rawScheme;
          const hashIdx = line.indexOf('#');
          // URLSearchParams decodes malformed UTF-8 lossily, like the native label parser.
          // Preserve literal + and &; a display fragment is not a form query.
          const remark = hashIdx < 0 ? '' : (new URLSearchParams(
            'label=' + line.slice(hashIdx + 1).replace(/\+/g, '%2B').replace(/&/g, '%26'),
          ).get('label') ?? '').trim();
          mockState.profiles.push({
            id: `vpn-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
            name: remark || `${kind.toUpperCase()} · Node ${mockState.profiles.length + 1}`,
            kind,
            server: 'imported.example.net',
            port: 443,
            ping: null,
            source_group: customGroup,
            subscription_id: null,
            source_host: null,
          });
          added += 1;
        } else {
          rejected.push(`Line ${index + 1}: unrecognized profile`);
        }
      }
    }

    const state = bumpAndEmit({
      name: 'vpn',
      detail: `Smart-imported ${added} VPN profile(s)`,
      ok: added > 0,
    });
    return { added, rejected, state };
  },

  async refreshVpnSubscription(subscriptionId: string): Promise<ImportVpnResult> {
    if (isTauri()) {
      return invoke<ImportVpnResult>('refresh_vpn_subscription', {
        subscription_id: subscriptionId,
      });
    }
    await sleep(350);
    const matching = mockState.profiles.filter((p) => p.subscription_id === subscriptionId);
    if (matching.length === 0) {
      throw new Error(`Subscription ${subscriptionId} not found`);
    }
    for (const prof of matching) {
      prof.ping = {
        ok: true,
        ms: Math.round(32 + Math.random() * 65),
        error: '',
        tested_at: nowSec(),
      };
    }
    const state = bumpAndEmit({
      name: 'vpn',
      detail: `Refreshed subscription ${matching[0].source_group || subscriptionId} (${matching.length} nodes)`,
      ok: true,
    });
    return { added: matching.length, rejected: [], state };
  },

  async subProxyStatus(): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_status');
    }
    return { running: false, port: 17890, allow_lan: false, lan_ip: null, entries: [], spoof_enabled: false, spoof_identity: null };
  },

  async subProxyCreate(
    url: string,
    customHwid?: string | null,
    name?: string | null,
  ): Promise<SubProxyCreateResult> {
    if (isTauri()) {
      return invoke<SubProxyCreateResult>('sub_proxy_create', {
        url,
        custom_hwid: customHwid || null,
        name: name || null,
      });
    }
    const id = Math.random().toString(16).slice(2, 18);
    const hwid = customHwid?.trim() || crypto.randomUUID();
    const entry = {
      id,
      name: name?.trim() || 'Demo Sub',
      source_host: 'example.com',
      hwid,
      local_url: `http://127.0.0.1:17890/sub/${id}`,
      lan_url: null,
      created_at: nowSec(),
      request_count: 0,
    };
    return {
      entry,
      status: { running: true, port: 17890, allow_lan: false, lan_ip: null, entries: [entry], spoof_enabled: false, spoof_identity: null },
    };
  },

  async subProxyUpdateHwid(id: string, customHwid?: string | null): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_update_hwid', {
        id,
        custom_hwid: customHwid || null,
      });
    }
    return { running: false, port: 17890, allow_lan: false, lan_ip: null, entries: [], spoof_enabled: false, spoof_identity: null };
  },

  async subProxyDelete(id: string): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_delete', { id });
    }
    return { running: false, port: 17890, allow_lan: false, lan_ip: null, entries: [], spoof_enabled: false, spoof_identity: null };
  },

  async subProxySetAllowLan(allowLan: boolean): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_set_allow_lan', { allow_lan: allowLan });
    }
    return {
      running: false,
      port: 17890,
      allow_lan: allowLan,
      lan_ip: null,
      entries: [],
      spoof_enabled: false,
      spoof_identity: null,
    };
  },

  async subProxySyncPayload(id: string): Promise<SubProxySyncPayload> {
    if (isTauri()) {
      return invoke<SubProxySyncPayload>('sub_proxy_sync_payload', { id });
    }
    return { sync_uri: `zhub-sync://v1?data=demo`, name: 'Demo', hwid: 'demo' };
  },

  async subProxyStartCapture(): Promise<CaptureSessionStatus> {
    if (isTauri()) {
      return invoke<CaptureSessionStatus>('sub_proxy_start_capture');
    }
    return {
      active: false,
      capture_url: null,
      lan_ip: null,
      port: null,
      expires_at: null,
      captured: null,
      last_browser_hit: null,
    };
  },

  async subProxyCaptureStatus(): Promise<CaptureSessionStatus> {
    if (isTauri()) {
      return invoke<CaptureSessionStatus>('sub_proxy_capture_status');
    }
    return {
      active: false,
      capture_url: null,
      lan_ip: null,
      port: null,
      expires_at: null,
      captured: null,
      last_browser_hit: null,
    };
  },

  async subProxyStopCapture(): Promise<CaptureSessionStatus> {
    if (isTauri()) {
      return invoke<CaptureSessionStatus>('sub_proxy_stop_capture');
    }
    return {
      active: false,
      capture_url: null,
      lan_ip: null,
      port: null,
      expires_at: null,
      captured: null,
      last_browser_hit: null,
    };
  },

  async subProxySetSpoofIdentity(
    identity: DeviceIdentity,
    enabled: boolean,
  ): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_set_spoof_identity', { identity, enabled });
    }
    return {
      running: false,
      port: 17890,
      allow_lan: false,
      lan_ip: null,
      entries: [],
      spoof_enabled: enabled,
      spoof_identity: identity,
    };
  },

  async subProxySetSpoofEnabled(enabled: boolean): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_set_spoof_enabled', { enabled });
    }
    return {
      running: false,
      port: 17890,
      allow_lan: false,
      lan_ip: null,
      entries: [],
      spoof_enabled: enabled,
      spoof_identity: null,
    };
  },

  async subProxyClearSpoofIdentity(): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_clear_spoof_identity');
    }
    return {
      running: false,
      port: 17890,
      allow_lan: false,
      lan_ip: null,
      entries: [],
      spoof_enabled: false,
      spoof_identity: null,
    };
  },

  async deleteVpnGroup(groupKey: string): Promise<AppState> {
    if (isTauri()) {
      return invoke<AppState>('delete_vpn_group', { group_key: groupKey });
    }
    const before = mockState.profiles.length;
    mockState.profiles = mockState.profiles.filter((p) => {
      if (groupKey.startsWith('sub:')) {
        return p.subscription_id !== groupKey.slice(4);
      }
      if (groupKey.startsWith('group:')) {
        return Boolean(p.subscription_id) || p.source_group !== groupKey.slice(6);
      }
      if (groupKey === 'manual') {
        return Boolean(p.subscription_id) || Boolean(p.source_group);
      }
      return true;
    });
    if (
      mockState.active_profile &&
      !mockState.profiles.some((p) => p.id === mockState.active_profile)
    ) {
      mockState.active_profile = null;
      mockState.mode = 'off';
      mockState.zapret_active = false;
      mockState.combined_pending = false;
    }
    if (!mockState.profiles.some((p) => p.id === mockState.combined_profile)) mockState.combined_profile = null;
    const removed = before - mockState.profiles.length;
    return bumpAndEmit({
      name: 'vpn',
      detail: `Deleted VPN group ${groupKey} (${removed} profile(s))`,
      ok: true,
    });
  },

  async installSingbox(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('install_singbox');
    await sleep(400);
    mockState.capabilities.singbox_found = true;
    mockState.capabilities.vpn = true;
    return bumpAndEmit({ name: 'vpn', detail: 'Installed official sing-box', ok: true });
  },

  async connectVpn(id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('connect_vpn', { id });
    mockState.active_profile = id;
    mockState.combined_pending = false;
    mockState.mode = 'vpn';
    mockState.tunnel_started_at = nowSec();
    runningCombinedRules = mockPolicyKey();
    mockState.zapret_active = false;
    return bumpAndEmit({ name: 'vpn', detail: `Connected VPN profile ${id}`, ok: true });
  },

  async pingVpnBatch(ids: string[]): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('ping_vpn_batch', { ids });
    throw new Error('ICMP is available only in the desktop app.');
  },

  async pingVpn(id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('ping_vpn', { id });
    throw new Error('ICMP is available only in the desktop app.');
  },

  async deleteVpn(id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('delete_vpn', { id });
    mockState.profiles = mockState.profiles.filter((p) => p.id !== id);
    if (mockState.combined_profile === id) mockState.combined_profile = null;
    if (mockState.active_profile === id) {
      mockState.active_profile = null;
      mockState.zapret_active = false;
      mockState.combined_pending = false;
      mockState.mode = 'off';
    }
    return bumpAndEmit({ name: 'vpn', detail: `Deleted VPN profile ${id}`, ok: true });
  },

  async exportEncryptedBackup(passphrase: string): Promise<string> {
    if (isTauri()) return invoke<string>('export_encrypted_backup', { passphrase });
    throw new Error('Backups are available in the ZHub desktop app.');
  },

  async importEncryptedBackup(base64_blob: string, passphrase: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('import_encrypted_backup', { base64_blob, passphrase });
    throw new Error('Backups are available in the ZHub desktop app.');
  },

  async updateGameSettings(patch: GameSettingsPatch): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('update_game_settings', { patch });
    mockState.game_settings = {
      ...mockState.game_settings,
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

  async generateWarpProfile(
    format: 'wireguard' | 'amneziawg' | 'masque-accepted' = 'amneziawg',
    options?: import('./types').WarpGeneratorOptions,
  ): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('generate_warp_profile', { format, options: options ?? null });
    await sleep(300);
    if (format === 'masque-accepted') throw new Error('MASQUE requires the desktop app');
    const baseName = format === 'wireguard' ? 'Cloudflare WARP' : 'Cloudflare WARP (AmneziaWG)';
    const names = new Set(mockState.profiles.map((p) => p.name));
    let name = baseName;
    for (let n = 2; names.has(name); n++) name = `${baseName} (${n})`;
    let n = mockState.profiles.length + 1;
    while (mockState.profiles.some((p) => p.id === `warp-mock-${n}`)) n++;
    mockState.profiles = [
      ...mockState.profiles,
      {
        id: `warp-mock-${n}`,
        name,
        // The exposed built-in WireGuard and AmneziaWG formats both produce
        // a managed WireGuard endpoint in the desktop backend. Native .conf
        // imports are a separate format, not a matching profile by name.
        kind: 'wireguard',
        server: '188.114.96.1',
        port: 2408,
        ping: null,
        source_group: 'Cloudflare WARP',
      },
    ];
    return bumpAndEmit({
      name: 'vpn',
      detail: `Generated ${name} profile`,
      ok: true,
    });
  },

  async runTargetedScan(favoritesOnly: boolean, targetDomain?: string): Promise<AppState> {
    if (isTauri()) {
      return invoke<AppState>('run_targeted_scan', {
        favorites_only: favoritesOnly,
        target_domain: targetDomain?.trim() ? targetDomain.trim() : null,
      });
    }
    return this.runFailover(null, false, favoritesOnly);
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

  async checkStrategyUpdates(): Promise<import('./types').StrategyUpdateReport> {
    if (isTauri()) {
      return invoke<import('./types').StrategyUpdateReport>('check_strategy_updates');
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
  ): Promise<import('./types').StrategySyncOutcome> {
    if (isTauri()) {
      return invoke<import('./types').StrategySyncOutcome>('sync_upstream_strategies', {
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
    mockPhoneProxyRule = allow;
  },
};

export async function openExternalUrl(url: string): Promise<void> {
  if (!url) return;
  if (isTauri()) {
    await openUrl(url);
    return;
  }
  window.open(url, '_blank', 'noopener,noreferrer');
}

export async function subscribeEvents(handlers: EventHandlers): Promise<() => void> {
  if (isTauri()) {
    const listeners: (() => void)[] = [];
    // Tauri unlisten is asynchronous at runtime. Release every handle even if one fails.
    const release = () => Promise.allSettled(listeners.splice(0).map(async (unlisten) => unlisten()));
    try {
      listeners.push(await listen<AppState>('state-changed', (e) => handlers.onState(e.payload)));
      listeners.push(await listen<ScanProgress>('scan-progress', (e) => handlers.onScan(e.payload)));
      listeners.push(await listen<DownloadProgress>('download-progress', (e) => handlers.onDownload(e.payload)));
      listeners.push(await listen<boolean>('window-paused', (e) =>
        handlers.onWindowPaused?.(Boolean(e.payload)),
      ));
    } catch (error) {
      await release();
      throw error;
    }
    return () => { void release(); };
  }
  mockListeners.push(handlers);
  return () => {
    mockListeners = mockListeners.filter((h) => h !== handlers);
  };
}

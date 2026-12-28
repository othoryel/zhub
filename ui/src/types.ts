import type warpPresets from '../../assets/warp-presets.json';

export type AppUpdateMethod = 'native' | 'package_manager' | 'manual' | 'missing_pkexec';

export interface Capabilities {
  app_update_method?: AppUpdateMethod;
  zapret: boolean;
  vpn: boolean;
  is_admin: boolean;
  daemon_connected: boolean;
  singbox_found: boolean;
  amneziawg_found: boolean;
  firewall_backend?: string | null;
}

export interface ProbeResult {
  service_id: string;
  url: string;
  ok: boolean;
  status: number | null;
  ms: number;
  dns_ms: number | null;
  tcp_ms: number | null;
  tls_ms: number | null;
  ttfb_ms: number | null;
  failure_stage: string;
  error: string;
  detail: string;
  throughput_kbps: number | null;
  udp_ok: boolean | null;
}

export interface StrategyRating {
  ok: number;
  total: number;
  score: number;
  avg_ms: number;
  tested_at: number;
}

export interface ScanServiceStatus {
  id: string;
  ok: boolean;
  degraded?: boolean;
  ms: number;
}

export interface ScanCandidateLog {
  strategy_id: string;
  strategy_name: string;
  status: 'testing' | 'passed' | 'best' | 'pruned' | 'error' | string;
  ok: number;
  total: number;
  avg_ms: number;
  score: number;
  detail: string;
  services: ScanServiceStatus[];
}

export interface ScanProgress {
  running: boolean;
  done: number;
  total: number;
  current: string;
  current_id: string;
  started_at: number | null;
  finished_at: number | null;
  phase: string;
  quick: boolean;
  best_strategy_id: string | null;
  best_strategy_name: string | null;
  best_ok: number;
  best_total: number;
  best_avg_ms: number;
  entries: ScanCandidateLog[];
}

export interface DownloadProgress {
  stage: 'checking' | 'downloading' | 'verifying' | 'extracting' | 'installing' | 'done' | 'error' | string;
  downloaded_bytes: number;
  total_bytes: number | null;
  percent: number;
  message: string;
}

export interface PingResult {
  target?: string;
  method?: string;
  ok: boolean;
  ms: number | null;
  error: string;
  tested_at: number;
}

export interface VpnProfileSummary {
  id: string;
  name: string;
  kind: string;
  server: string;
  port: number | null;
  ping: PingResult | null;
  source_group?: string | null;
  subscription_id?: string | null;
  source_host?: string | null;
  native_only?: boolean | null;
}

export interface AppRouteRule {
  process: string;
  route: 'vpn' | 'direct' | string;
}

export interface DomainRouteRule {
  domain_suffix: string;
  route: 'zapret' | 'vpn' | 'direct' | string;
  source: string;
}

export interface WatchEntry {
  id: string;
  label: string;
  url: string;
  catalog_id: string | null;
  pinned_route: 'zapret' | 'vpn' | 'direct' | string | null;
  excluded: boolean;
}

export interface SiteFixDecision {
  watch_id: string;
  domain: string;
  route: string | null;
  source: string;
  reason: string;
  status: string;
  consecutive_failures: number;
  decided_at: number | null;
  last_checked_at: number | null;
  next_recheck_at: number | null;
  cooldown_until: number | null;
  strategy_id: string | null;
  profile_id: string | null;
  manual_pin: boolean;
  retry_count: number;
}

export interface InstalledApp {
  name: string;
  process: string;
  path: string;
  icon: string;
  detected_process: boolean;
  source: string;
}

export interface HistoryEntry {
  ts: number;
  event: string;
  detail: string;
  ok: boolean;
  watch_id?: string | null;
  domain?: string | null;
  route?: string | null;
}

export interface SubscriptionMeta {
  subscription_id: string;
  upload: number | null;
  download: number | null;
  total: number | null;
  expire: number | null;
  updated_at: number;
  next_refresh_at: number | null;
  retry_count: number;
  last_error: string;
}

export interface SiteDoctorReport {
  service_name?: string | null;
  related?: ProbeResult[];
  url: string;
  domain: string;
  verdict: string;
  failure_stage: string;
  suggested_route: string;
  suggested_domains: string[];
  items: DiagnosticItem[];
  probe: ProbeResult | null;
  control_ok: boolean;
  checked_at: number;
  detail: string;
}

export interface BootReport {
  boot_id: string;
  zapret_raised: boolean;
  strategy: string;
  tg_proxy_ok: boolean;
  auto_fixes: number;
  detail: string;
  created_at: number;
  mode: string;
  monitored_ok: number;
  monitored_total: number;
  vpn_domains: string[];
}

export interface StabilitySample {
  ts: number;
  ok: number;
  total: number;
  avg_ms: number;
  mode: string;
  strategy: string;
}

export type ZapretEngine = 'zapret2' | 'zapret1';

export interface ZapretInstallStatus {
  engine: ZapretEngine | string;
  installed: boolean;
  installed_version: string | null;
  binary_path: string;
  install_dir: string;
  windivert_found: boolean;
  cygwin_found: boolean;
  config_exists: boolean;
  hostlist_exists: boolean;
  service_active: boolean;
  missing_files: string[];
  v2_installed: boolean;
  v2_version: string | null;
  v1_installed: boolean;
  v1_version: string | null;
  lua_ready: boolean;
}

export interface UpdateStatus {
  zhub_current: string;
  zhub_latest: string | null;
  zhub_update_available: boolean;
  zhub_installable_tag?: string | null;
  zhub_release_url: string;
  zhub_release_notes: string;
  zapret_installed: string | null;
  zapret_latest: string | null;
  zapret_update_available: boolean;
  zapret_release_url: string;
  zapret_asset_name: string;
  zapret2_installed: string | null;
  zapret2_latest: string | null;
  zapret2_update_available: boolean;
  zapret2_release_url: string;
  singbox_installed?: string | null;
  singbox_latest?: string | null;
  singbox_update_available?: boolean;
  singbox_release_url?: string;
  checked_at: number | null;
  error: string;
}

export type LanguageCode = 'ru' | 'en';
export type ThemeMode = 'auto' | 'dark' | 'light';
export type AccentSource = 'system' | 'preset' | 'custom';
export type EffectMode =
  | 'off'
  | 'snow'
  | 'rain'
  | 'ambient'
  | 'telemetry'
  | 'matrix'
  | 'sakura'
  | 'fireflies'
  | 'stars';

export interface UiPrefs {
  language: LanguageCode;
  theme_mode: ThemeMode | string;
  accent_source: AccentSource | string;
  custom_accent: string;
  effect_mode: EffectMode | string;
}

export interface DetectedTheme {
  mode: 'dark' | 'light' | string;
  accent: string;
  accent_hover: string;
  accent_soft: string;
  accent_fg: string;
  contrast_ratio: number;
  source: string;
  source_label: string;
}

export interface ServiceCatalogItem {
  id: string;
  name: string;
  domains: string[];
  checks: string[];
  source: string;
  default_monitor: boolean;
  supports_udp: boolean;
  supports_cdn: boolean;
}

export interface StrategyItem {
  id: string;
  name: string;
  original: boolean;
  custom: boolean;
  source: string;
  engine: ZapretEngine | string;
}

export interface ZapretRule {
  enabled: boolean;
  protocol: 'tcp' | 'udp' | 'l7' | string;
  ports: string;
  filter_l7: string;
  hostlist_mode: string;
  hostlist_domains: string;
  hostlist_file: string;
  hostlist_exclude: string;
  ipset_file: string;
  dpi_desync: string;
  split_pos: string;
  split_seqovl: number | null;
  split_seqovl_pattern: string;
  fooling: string;
  repeats: number | null;
  ttl: number | null;
  autottl: string;
  fake_tls: string;
  fake_quic: string;
  fake_unknown_udp: string;
  fake_discord: string;
  fake_stun: string;
  ip_id: string;
  any_protocol: boolean;
  cutoff: string;
}

export interface ZapretConfig {
  fwtype: 'nftables' | 'iptables' | string;
  mode_filter: 'none' | 'ipset' | 'hostlist' | 'autohostlist' | string;
  disable_ipv6: boolean;
  nfqws_enable: boolean;
  nfqws_ports_tcp: string;
  nfqws_ports_udp: string;
  nfqws_tcp_pkt_out: number;
  nfqws_tcp_pkt_in: number;
  nfqws_udp_pkt_out: number;
  nfqws_udp_pkt_in: number;
  autohostlist_retrans_threshold: number;
  autohostlist_fail_threshold: number;
  autohostlist_fail_time: number;
  rules: ZapretRule[];
}

export interface ZapretConfigPayload {
  config: ZapretConfig;
  custom_domains: string[];
  exclude_domains: string[];
  linux_preview: string;
  winws_preview: string;
  strategy_id: string | null;
  raw_warning: string;
}

export interface SaveZapretConfigRequest {
  config: ZapretConfig;
  custom_domains: string[];
  exclude_domains: string[];
  apply_now: boolean;
}

export interface SettingsPatch {
  auto_check?: boolean;
  check_interval_minutes?: number;
  auto_strategy?: boolean;
  notifications?: boolean;
  simple_mode?: boolean;
  autostart?: boolean;
  zapret_on_boot?: boolean;
  startup_vpn_profile?: string;
  site_hosts?: Record<string, string[]>;
  auto_fix_sites?: boolean;
  watchlist?: WatchEntry[];
  start_minimized?: boolean;
  close_to_tray?: boolean;
  minimize_to_tray?: boolean;
  zapret_engine?: ZapretEngine | string;
  monitored_services?: string[];
  favorite_services?: string[];
  favorite_strategies?: string[];
  favorite_profiles?: string[];
  custom_domains?: string[];
}

export interface UiPrefsPatch {
  language?: LanguageCode;
  theme_mode?: string;
  accent_source?: string;
  custom_accent?: string;
  effect_mode?: string;
}

export interface ConflictTarget {
  name: string;
  pid?: number | null;
  service?: string | null;
  process?: string;
}

export interface DiagnosticItem {
  id: string;
  label: string;
  ok: boolean;
  detail: string;
  severity: 'ok' | 'warn' | 'error' | 'info' | string;
  targets?: ConflictTarget[];
}

export interface DiagnosticReport {
  ok: boolean;
  items: DiagnosticItem[];
}

export interface NetworkReport {
  ok: boolean;
  interface: string;
  local_ip: string;
  dns_servers: string[];
  dns_hijack_suspected: boolean;
  ipv6_available: boolean;
  control_ok: boolean;
  control_ms: number | null;
  items: DiagnosticItem[];
}

export type GameFilterMode = 'disabled' | 'all' | 'tcp' | 'udp';
export type IpsetMode = 'none' | 'loaded' | 'any';
export type YoutubeWsMode = 'disabled' | 'ws-disorder' | 'ws-disorder2' | 'ws-fake';
export type Twitch1080pMode = 'off' | 'vpn' | 'sni_proxy';

export interface TwitchSniProbeResult {
  ip: string;
  region: string;
  ok: boolean;
  usher_ok: boolean;
  gql_ok: boolean;
  ms: number;
  detail: string;
}

export interface GameSettings {
  game_filter_mode: GameFilterMode | string;
  game_filter_tcp_ports: string;
  game_filter_udp_ports: string;
  ipset_mode: IpsetMode | string;
  active_game_udp_fake: string;
  active_discord_udp_fake: string;
  youtube_ws_mode: YoutubeWsMode | string;
  enabled_fixes: string[];
  custom_game_ips: string[];
  excluded_processes?: string[];
  custom_game_exclude_ips: string[];
  ipset_entries_count: number;
  ipset_updated_at: number | null;
  twitch_1080p_mode?: Twitch1080pMode | string;
  twitch_sni_ip?: string;
  twitch_sni_active_ip?: string | null;
  twitch_sni_last_ms?: number | null;
  game_profile?: string;
  geo_services?: string[];
}

export interface GameSettingsPatch {
  game_filter_mode?: GameFilterMode | string;
  game_filter_tcp_ports?: string;
  game_filter_udp_ports?: string;
  ipset_mode?: IpsetMode | string;
  active_game_udp_fake?: string;
  active_discord_udp_fake?: string;
  youtube_ws_mode?: YoutubeWsMode | string;
  enabled_fixes?: string[];
  custom_game_ips?: string[];
  excluded_processes?: string[];
  custom_game_exclude_ips?: string[];
  game_profile?: string;
}

export interface CustomServerProbeResult {
  input: string;
  host: string;
  resolved_ip: string | null;
  port: number;
  udp_ok: boolean;
  udp_ms: number | null;
  udp_detail: string;
  server_name: string | null;
  server_map: string | null;
  tcp_ok: boolean;
  tcp_ms: number | null;
  tcp_detail: string;
  suggested_cidr: string | null;
}

export interface GameFixPreset {
  id: string;
  name: string;
  games: string;
  kind: 'bypass' | 'exclude' | string;
  source: string;
  summary: string;
  anticheat_note: string;
  recommended_game_filter: string | null;
  recommended_udp_ports: string | null;
  recommended_ipset_mode: string | null;
  recommended_udp_fake: string | null;
  domains: string[];
  exclude_domains: string[];
  cidrs: string[];
}

export interface GameProbeItem {
  id: string;
  group: string;
  label: string;
  target: string;
  kind: 'https' | 'tcp' | 'udp_stun' | string;
  ok: boolean;
  status: number | null;
  ms: number;
  failure_stage: string;
  detail: string;
}

export interface GameTestReport {
  tested_at: number;
  engine: string;
  zapret_active: boolean;
  active_strategy: string;
  game_filter_mode: string;
  ipset_mode: string;
  active_game_udp_fake: string;
  winws2_log_ok: boolean | null;
  winws2_profiles: number | null;
  ok_count: number;
  total_count: number;
  items: GameProbeItem[];
}

export type TgProxyCfMode = 'fallback' | 'priority' | 'only';

export interface TgProxySettings {
  enabled: boolean;
  host: string;
  port: number;
  secret: string;
  fallback_cfproxy: boolean;
  custom_cf_domains: string[];
  cf_mode: TgProxyCfMode | string;
  media_via_cf: boolean;
  cf_no_secure: boolean;
  cf_worker_domains: string[];
  disable_tcp_fallback: boolean;
  tele2drive_bridge: boolean;
}

export interface Tele2DriveStatus {
  state: 'published' | 'conflict' | 'off' | 'error' | string;
  config_path: string;
  listener_ok: boolean;
  detail: string;
}

export interface TgProxySettingsPatch {
  enabled?: boolean;
  host?: string;
  port?: number;
  secret?: string;
  fallback_cfproxy?: boolean;
  custom_cf_domains?: string[];
  cf_mode?: TgProxyCfMode | string;
  media_via_cf?: boolean;
  cf_no_secure?: boolean;
  cf_worker_domains?: string[];
  disable_tcp_fallback?: boolean;
  tele2drive_bridge?: boolean;
}

export interface TgProxyStatus {
  running: boolean;
  helper_running?: boolean;
  host: string;
  port: number;
  secret: string;
  tg_link: string;
  tme_link: string;
  lan_ip?: string | null;
  lan_tg_link?: string | null;
  lan_tme_link?: string | null;
  active_connections: number;
  total_connections: number;
  ws_connections: number;
  cf_connections: number;
  tcp_connections: number;
  bytes_up: number;
  bytes_down: number;
  last_error: string | null;
  tele2drive?: Tele2DriveStatus;
  settings: TgProxySettings;
}

export interface TgProxyTestReport {
  ok: boolean;
  dc2_ws_ok: boolean;
  dc2_ms: number | null;
  dc2_detail: string;
  dc4_ws_ok: boolean;
  dc4_ms: number | null;
  dc4_detail: string;
  cf_ok: boolean;
  cf_ms: number | null;
  cf_domain: string | null;
  local_listening: boolean;
  tested_at: number;
}

export interface AutostartReport {
  environment: string;
  xdg_entry: boolean;
  session_entry: string | null;
  detail: string;
}

export interface SubProxyEntryView {
  id: string;
  name: string;
  source_host: string;
  hwid: string;
  local_url: string;
  lan_url: string | null;
  created_at: number;
  request_count: number;
}

export interface DeviceIdentity {
  label: string;
  hwid: string;
  user_agent: string;
  device_os: string;
  ver_os: string;
  device_model: string;
  extra_headers: Record<string, string>;
  captured_at: number;
  source_ip: string | null;
}

export interface CaptureSessionStatus {
  active: boolean;
  capture_url: string | null;
  lan_ip: string | null;
  port: number | null;
  expires_at: number | null;
  captured: DeviceIdentity | null;
  last_browser_hit: string | null;
}

export interface SubProxyStatus {
  running: boolean;
  port: number;
  allow_lan: boolean;
  lan_ip: string | null;
  entries: SubProxyEntryView[];
  spoof_enabled: boolean;
  spoof_identity: DeviceIdentity | null;
}

export interface SubProxyCreateResult {
  entry: SubProxyEntryView;
  status: SubProxyStatus;
}

export interface SubProxySyncPayload {
  sync_uri: string;
  name: string;
  hwid: string;
}

export interface AppState {
  version: string;
  platform: 'windows' | 'linux' | string;
  distro?: string | null;
  distro_pretty?: string | null;
  revision: number;
  capabilities: Capabilities;
  mode: 'zapret' | 'vpn' | 'combined' | 'off' | string;
  zapret_active: boolean;
  zapret_engine: ZapretEngine | string;
  busy: string;
  auto_check: boolean;
  check_interval_minutes: number;
  auto_strategy: boolean;
  notifications: boolean;
  simple_mode: boolean;
  autostart: boolean;
  zapret_on_boot: boolean;
  startup_vpn_profile: string;
  site_hosts: Record<string, string[]>;
  auto_fix_sites: boolean;
  boot_suppression?: { boot_id: string; manual_off: boolean } | null;
  boot_report?: BootReport | null;
  subscriptions?: Record<string, SubscriptionMeta>;
  start_minimized: boolean;
  autostart_report: AutostartReport;
  close_to_tray: boolean;
  minimize_to_tray: boolean;
  next_check_at: number | null;
  checked_at: number | null;
  active_strategy: string;
  undo_available: boolean;
  monitored_services: string[];
  favorite_services: string[];
  favorite_strategies: string[];
  favorite_profiles?: string[];
  custom_domains: string[];
  watchlist: WatchEntry[];
  site_fix_decisions: SiteFixDecision[];
  results: Record<string, ProbeResult[]>;
  ratings: Record<string, StrategyRating>;
  scan: ScanProgress;
  profiles: VpnProfileSummary[];
  masque_status?: 'h3' | 'h2' | 'reconnecting' | null;
  active_profile: string | null;
  rules: AppRouteRule[];
  default_route: 'vpn' | 'direct' | string;
  combined_rules: AppRouteRule[];
  domain_rules: DomainRouteRule[];
  combined_default_route: 'zapret' | 'vpn' | 'direct';
  last_mode?: string;
  combined_profile: string | null;
  combined_pending: boolean;
  tunnel_started_at?: number | null;
  history: HistoryEntry[];
  stability_history: StabilitySample[];
  zapret_install: ZapretInstallStatus;
  updates: UpdateStatus;
  ui_prefs: UiPrefs;
  detected_theme: DetectedTheme;
  catalog: ServiceCatalogItem[];
  strategies: StrategyItem[];
  game_settings: GameSettings;
  game_fixes_catalog: GameFixPreset[];
  available_fakes: string[];
  tg_proxy: TgProxyStatus;
}

/** Secret-free local format metadata, not proof of a working connection. */
export interface LocalProfilePreview {
  format: 'wireguard' | 'amneziawg';
  engine: 'sing-box' | 'AmneziaWG';
  combined_eligible: boolean;
  address_count: number;
  route_count: number;
  default_ipv4: boolean;
  default_ipv6: boolean;
  dns_explicit: boolean;
  mtu: number | null;
}

export interface ImportVpnResult {
  added: number;
  rejected: string[];
  state: AppState;
}

export interface UpstreamStrategyItem {
  filename: string;
  name: string;
  slug: string;
  status: 'new' | 'updated' | string;
  download_url: string;
}

export interface StrategyUpdateReport {
  checked_at: number;
  flowseal_tag: string | null;
  zapret2_installed: string | null;
  zapret2_latest: string | null;
  zapret2_update_available: boolean;
  zapret1_installed: string | null;
  zapret1_latest: string | null;
  zapret1_update_available: boolean;
  remote_count: number;
  up_to_date_count: number;
  new_presets: UpstreamStrategyItem[];
  updated_presets: UpstreamStrategyItem[];
  error: string;
}

export interface StrategySyncOutcome {
  added: number;
  updated: number;
  skipped: number;
  state: AppState;
}

export interface CustomEndpointProbeResult {
  input: string;
  host: string;
  port: number;
  target_kind: 'ip' | 'domain' | string;
  resolved_ips: string[];
  ok: boolean;
  total_ms: number;
  dns_ms: number | null;
  tcp_ok: boolean;
  tcp_ms: number | null;
  tcp_detail: string;
  tls_ok: boolean | null;
  tls_ms: number | null;
  http_status: number | null;
  tls_detail: string;
  udp_ok: boolean | null;
  udp_ms: number | null;
  udp_detail: string;
  failure_stage: string;
  summary: string;
}

export type WarpRelayId = keyof typeof warpPresets.relays;
export interface WarpGeneratorOptions {
  variant?: 'awg1' | 'awg2' | 'awg3' | 'wireguard';
  server?: 'default' | 'default2' | 'fra1' | 'fra2' | 'random' | 'custom' | WarpRelayId;
  custom_endpoint?: string;
  dns?: keyof typeof warpPresets.dns;
  mtu?: number;
  ipv6?: boolean;
  keepalive?: number;
  custom_sni?: string;
  custom_i1?: string;
}

export interface DiscordRpcConfig {
  enabled: boolean;
  client_id: string;
  show_strategy: boolean;
  show_vpn: boolean;
  show_connection_status: boolean;
  show_timer: boolean;
  large_image: string;
}

export interface DiscordRpcStatus {
  config: DiscordRpcConfig;
  connected: boolean;
  last_error: string | null;
  details: string;
  state_line: string;
}

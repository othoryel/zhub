import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Check,
  ChevronDown,
  Crosshair,
  Download,
  Gamepad2,
  Globe,
  Headphones,
  Info,
  Loader2,
  Plus,
  PowerOff,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  Sliders,
  Tv,
  X,
} from 'lucide-react';
import { api } from '../api';
import { Select, type SelectOption } from './Select';
import { StatusBadge } from './ui';
import { formatRelativeTime, t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import { acceptsCombined } from '../utils/routing';
import type { GameFilterMode, GameFixPreset, GameTestReport, IpsetMode, Twitch1080pMode, YoutubeWsMode } from '../types';

const FACEIT_FAKE_CYCLE = [
  'quic_initial_4pda_to.bin',
  'stun.bin',
  'stun2.bin',
  'dns.bin',
  'quic_initial_lemana_pro.bin',
  'quic_initial_5ka_ru.bin',
  'quic_initial_rutube_ru.bin',
  'quic_initial_tencent_com.bin',
  'tls_clienthello_sochi_park.bin',
] as const;

const DISCORD_FAKE_CYCLE = [
  'stun.bin',
  'stun2.bin',
  'quic_initial_4pda_to.bin',
  'quic_initial_5ka_ru.bin',
  'quic_initial_rutube_ru.bin',
  'quic_initial_tencent_com.bin',
  'tls_clienthello_sochi_park.bin',
  'ACTIVE_DISCORD_UDP.bin',
] as const;

const GEO_BUNDLE_IDS = [
  {
    id: 'twitch_1080p',
    labelRu: 'Twitch 1080p',
    labelEn: 'Twitch 1080p',
    descRu: 'Плейлисты и API (видео идёт напрямую)',
    descEn: 'Playlists & API (video loads directly)',
  },
  {
    id: 'ai_bundle',
    labelRu: 'AI-сервисы',
    labelEn: 'AI services',
    descRu: 'ChatGPT, Claude, Gemini, Grok, DeepL',
    descEn: 'ChatGPT, Claude, Gemini, Grok, DeepL',
  },
  {
    id: 'spotify_geo',
    labelRu: 'Spotify',
    labelEn: 'Spotify',
    descRu: 'Авторизация, каталог и веб-плеер',
    descEn: 'Login, catalog & web player',
  },
  {
    id: 'xbox_geo',
    labelRu: 'Xbox Live',
    labelEn: 'Xbox Live',
    descRu: 'Токены XSTS и облачный запуск',
    descEn: 'XSTS tokens & cloud launch',
  },
] as const;

const GAME_PROFILES = [
  { id: 'default', label: 'Default' },
  { id: 'gv1', label: 'Gv1' },
  { id: 'gv2', label: 'Gv2' },
  { id: 'gv3', label: 'Gv3' },
  { id: 'gv4', label: 'Gv4' },
  { id: 'xtreme', label: 'Xtreme' },
] as const;

const FACEIT_FIX_IDS = new Set([
  'faceit_eu_bypass',
  'faceit_steam_exclude',
  'faceit_eu',
  'faceit_steam_nolag',
]);

const VOICE_FIX_IDS = new Set(['discord_voice_fix']);
const CLOUD_SERVICE_FIX_IDS = new Set(['cloudflare_16kb_universal', 'streaming_media_ai_fix']);
const RIOT_FIX_IDS = new Set(['league_riot_fix', 'valorant_lowping']);

type FaceitMode = 'bypass' | 'exclude' | 'off';

function gamesUiCopy(lang: ResolvedLang) {
  switch (lang) {
    case 'ru':
      return {
        statusMode: 'Состояние',
        statusFixes: 'Включено фиксов',
        statusFaceit: 'FACEIT / CS2',
        statusOff: 'Все функции выключены',
        statusOn: 'Есть активные настройки',
        disableAllBtn: 'Отключить все функции',
        disableAllDone: 'Всё выключено',
        faceitShortOff: 'Не задано',
        faceitShortBypass: 'EU Матчи',
        faceitShortExclude: 'Мимо Zapret',
        unifiedGamesTitle: 'Игры и Discord',
        unifiedGamesHint:
          'Включайте только то, чем пользуетесь. Фиксы используют общие параметры портов и IPSet.',
        sectionVoice: 'Голос и связь',
        sectionCloudServices: 'Облака, CDN и сервисы',
        sectionRiot: 'Riot Games',
        sectionOnlineGames: 'Онлайн-игры и лаунчеры',
        badgeBypass: 'Обход',
        badgeDirect: 'Мимо Zapret',
        discordFakeLabel: 'Пакет',
        discordFakeCycle: 'Сменить',
        serverCheckToggle: 'Проверить конкретный сервер матча (по IP)',
        serverCheckSubtitle:
          'Если не подключается к матчу CS2/FACEIT, вставьте сюда команду connect IP:порт из консоли.',
        shortFixes: {
          discord_voice_fix: {
            title: 'Discord Голос',
            desc: 'Голосовые каналы, звонки, стрим экрана и релеи EU/Финляндии, если висит «Подключение к RTC» или пинг 5000 мс.',
          },
          roblox_bypass: {
            title: 'Roblox',
            desc: 'Если не открывается сайт, не грузятся скины и аватарки или выкидывает при входе в игру.',
          },
          cloudflare_aws_games: {
            title: 'Apex Legends, EA App, Battlefield, DBD, PUBG',
            desc: 'Если не запускается EA App или игра зависает при подключении к серверам.',
          },
          league_riot_fix: {
            title: 'League of Legends (Riot EUW)',
            desc: 'Если Riot Client бесконечно грузится или не открывается лобби и чат.',
          },
          warframe_dbd_ubisoft: {
            title: 'Warframe, Ubisoft Connect, Fortnite, Tarkov',
            desc: 'Если не входит в лаунчер или зависает проверка обновлений.',
          },
          valorant_lowping: {
            title: 'Valorant (Riot Vanguard)',
            desc: 'Исключает домены Valorant. На Windows с Zapret 2 ≥ 1.0.9 также исключает процесс игры.',
          },
          cloudflare_16kb_universal: {
            title: 'Cloudflare, AWS, Hetzner (16 КБ)',
            desc: 'Обход зависания и обрыва соединений после ~16–20 КБ на Cloudflare, AWS, Hetzner, DigitalOcean и OVH.',
          },
          battlenet_blizzard_fix: {
            title: 'Battle.net (Overwatch 2, Diablo IV, WoW, CoD)',
            desc: 'Если Battle.net бесконечно грузит вход, обновления или выкидывает из европейских матчей.',
          },
          rockstar_gta_fix: {
            title: 'Rockstar Games (GTA Online, RDR2)',
            desc: 'Если лаунчер уходит в офлайн, не пускает в Social Club или обрывает сессию GTA Online.',
          },
          helldivers_poe2_rust_fix: {
            title: 'Helldivers 2, PoE 2, Rust, Photon',
            desc: 'Если не пускает на серверы Helldivers 2, сбрасывает вход в Path of Exile 2 или рвёт кооп-лобби.',
          },
          minecraft_mods_fix: {
            title: 'Minecraft, Hypixel, Modrinth, CurseForge',
            desc: 'Скины и сессии Mojang, скачивание сборок модов (16 КБ) и подключение к Hypixel/Minehut.',
          },
          streaming_media_ai_fix: {
            title: 'Twitch CDN, SoundCloud, Figma, Notion',
            desc: 'Снимает DPI-замедление и буферизацию CDN. Для обхода региональных лимитов используйте блок «Обход геоблокировок» выше.',
          },
        } as Record<string, { title: string; desc: string }>,
      };
    default:
      return {
        statusMode: 'Status',
        statusFixes: 'Active fixes',
        statusFaceit: 'FACEIT / CS2',
        statusOff: 'All features off',
        statusOn: 'Active rules',
        disableAllBtn:
          'Disable all features',
        disableAllDone:
          'All disabled',
        faceitShortOff: 'Not set',
        faceitShortBypass: 'EU Matches',
        faceitShortExclude: 'Skip Zapret',
        unifiedGamesTitle: 'Games & Discord',
        unifiedGamesHint:
          'Toggle only what you use. Fixes share port and IPSet settings.',
        sectionVoice: 'Voice & Chat',
        sectionCloudServices: 'Cloud, CDN & Services',
        sectionRiot: 'Riot Games',
        sectionOnlineGames: 'Online Games & Launchers',
        badgeBypass: 'Bypass',
        badgeDirect: 'Skip Zapret',
        discordFakeLabel: 'Packet',
        discordFakeCycle: 'Switch',
        serverCheckToggle: 'Check a specific match server by IP',
        serverCheckSubtitle:
          'Paste a CS2/FACEIT console "connect IP:port" string to test UDP/TCP reachability.',
        shortFixes: {
          faceit_eu_bypass: { title: 'FACEIT EU', desc: 'Helps CS2 connect to European FACEIT matches.' },
          faceit_steam_exclude: { title: 'FACEIT, CS2 & Steam', desc: 'Sends game traffic directly to reduce latency and packet loss.' },
          cloudflare_aws_games: { title: 'Cloudflare & AWS games', desc: 'Helps Apex Legends, Battlefield, EA App, DBD and PUBG connect.' },
          league_riot_fix: { title: 'League of Legends', desc: 'Helps with Riot sign-in, EUW lobbies and chat.' },
          valorant_lowping: { title: 'Valorant', desc: 'Excludes Valorant domains and, on Windows with Zapret 2 ≥ 1.0.9, its game process.' },
          roblox_bypass: { title: 'Roblox', desc: 'Helps load avatars, open the website and join games.' },
          discord_voice_fix: { title: 'Discord Voice', desc: 'Voice channels, calls, screen share and EU/Finland relays when voice stalls at RTC Connecting or shows 5000 ms.' },
          warframe_dbd_ubisoft: { title: 'Warframe, Ubisoft, Fortnite & Tarkov', desc: 'Helps launchers sign in, check for updates and find matches.' },
          cloudflare_16kb_universal: { title: 'Cloudflare, AWS & Hetzner (16 KB)', desc: 'Bypasses connection stalls/drops after ~16–20 KB on Cloudflare, AWS, Hetzner, DigitalOcean & OVH.' },
          battlenet_blizzard_fix: { title: 'Battle.net (OW2, Diablo IV, WoW, CoD)', desc: 'Helps Battle.net sign in, download updates and connect to EU servers.' },
          rockstar_gta_fix: { title: 'Rockstar Games (GTA Online, RDR2)', desc: 'Helps Rockstar Launcher stay online and connect to Social Club / GTA Online.' },
          helldivers_poe2_rust_fix: { title: 'Helldivers 2, PoE 2, Rust & Photon', desc: 'Helps Helldivers 2, Path of Exile 2, Rust and Photon co-op lobbies connect.' },
          minecraft_mods_fix: { title: 'Minecraft, Hypixel, Modrinth & CurseForge', desc: 'Fixes Mojang auth/skins, modpack CDN downloads (16 KB) and Hypixel access.' },
          streaming_media_ai_fix: { title: 'Twitch CDN, SoundCloud, Figma & Notion', desc: 'Reduces DPI throttling and buffering on CDNs. Use the Geo-bypass card above for regional IP restrictions.' },
        } as Record<string, { title: string; desc: string }>,
      };
  }
}

function humanFakeLabel(lang: ResolvedLang, file: string): string {
  switch (file) {
    case 'ACTIVE_GAME_UDP.bin':
      return lang === 'ru' ? 'Стандартный (Flowseal)' : 'Default (Flowseal)';
    case 'ACTIVE_DISCORD_UDP.bin':
      return lang === 'ru' ? 'Стандартный Discord' : 'Default Discord';
    case 'quic_initial_4pda_to.bin':
      return lang === 'ru' ? 'QUIC 4PDA (лучший для FACEIT)' : 'QUIC 4PDA (best for FACEIT)';
    case 'stun.bin':
      return lang === 'ru' ? 'STUN (голос и игры UDP)' : 'STUN (voice & UDP games)';
    case 'stun2.bin':
      return lang === 'ru' ? 'STUN v2 (альтернативный UDP)' : 'STUN v2 (alt UDP)';
    case 'dns.bin':
      return lang === 'ru' ? 'DNS-пакет (резервный)' : 'DNS packet (fallback)';
    case 'quic_initial_lemana_pro.bin':
      return lang === 'ru' ? 'QUIC Lemana (для Roblox / UDP)' : 'QUIC Lemana (Roblox / UDP)';
    case 'quic_initial_dbankcloud_ru.bin':
      return lang === 'ru' ? 'QUIC DBank (Discord медиа)' : 'QUIC DBank (Discord media)';
    case 'quic_initial_5ka_ru.bin':
      return lang === 'ru' ? 'QUIC 5KA (обход DPI)' : 'QUIC 5KA (DPI bypass)';
    case 'quic_initial_rutube_ru.bin':
      return lang === 'ru' ? 'QUIC RuTube (обход DPI)' : 'QUIC RuTube (DPI bypass)';
    case 'quic_initial_tencent_com.bin':
      return lang === 'ru' ? 'QUIC Tencent (игры UDP)' : 'QUIC Tencent (UDP games)';
    case 'tls_clienthello_sochi_park.bin':
      return lang === 'ru' ? 'TLS Sochi Park (обход DPI)' : 'TLS Sochi Park (DPI bypass)';
    case 'quic_initial_www_google_com.bin':
      return 'QUIC Google';
    case 'tls_clienthello_www_google_com.bin':
      return 'TLS ClientHello Google';
    default:
      return file;
  }
}

function humanWsLabel(lang: ResolvedLang, mode: YoutubeWsMode): string {
  switch (mode) {
    case 'disabled':
      return lang === 'ru' ? 'Выкл (обычно не нужно)' : 'Off (default)';
    case 'ws-disorder':
      return lang === 'ru' ? 'ws-disorder (мягкий)' : 'ws-disorder (light)';
    case 'ws-disorder2':
      return lang === 'ru' ? 'ws-disorder2 (усиленный)' : 'ws-disorder2 (strong)';
    case 'ws-fake':
      return lang === 'ru' ? 'ws-fake (подмена)' : 'ws-fake (spoof)';
  }
}

function CompactToggle({
  checked,
  onChange,
  ariaLabel,
  disabled = false,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  ariaLabel: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={() => {
        if (!disabled) onChange(!checked);
      }}
      className={`relative inline-flex h-[20px] w-[36px] shrink-0 items-center rounded-full border transition-colors ${
        checked
          ? 'bg-[var(--accent)] border-transparent'
          : 'bg-[var(--bg-input)] border-[var(--border-strong)]'
      }`}
    >
      <span
        className={`inline-block h-[14px] w-[14px] rounded-full transition-transform duration-150 ${
          checked
            ? 'translate-x-[18px] bg-[var(--accent-fg)]'
            : 'translate-x-[2px] bg-[var(--text-tertiary)]'
        }`}
      />
    </button>
  );
}

export function GameFixesPanel() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const gameTestReport = useZhubStore((s) => s.gameTestReport);
  const testingGames = useZhubStore((s) => s.testingGames);
  const customServerResult = useZhubStore((s) => s.customServerResult);
  const probingCustomServer = useZhubStore((s) => s.probingCustomServer);

  const updateGameSettings = useZhubStore((s) => s.updateGameSettings);
  const applyGameFix = useZhubStore((s) => s.applyGameFix);
  const setTwitch1080pMode = useZhubStore((s) => s.setTwitch1080pMode);
  const checkTwitchSni = useZhubStore((s) => s.checkTwitchSni);
  const connectCombined = useZhubStore((s) => s.connectCombined);
  const connectVpn = useZhubStore((s) => s.connectVpn);
  const setMode = useZhubStore((s) => s.setMode);
  const updateFlowsealIpset = useZhubStore((s) => s.updateFlowsealIpset);
  const testGameFixes = useZhubStore((s) => s.testGameFixes);
  const probeCustomGameServer = useZhubStore((s) => s.probeCustomGameServer);
  const addCustomGameIp = useZhubStore((s) => s.addCustomGameIp);
  const removeCustomGameIp = useZhubStore((s) => s.removeCustomGameIp);
  const showToast = useZhubStore((s) => s.showToast);
  const applyGameScenario = useZhubStore((s) => s.applyGameScenario);

  const gs = state?.game_settings;
  const copy = useMemo(() => gamesUiCopy(lang), [lang]);

  const [busyResetAll, setBusyResetAll] = useState(false);
  const [busyFaceit, setBusyFaceit] = useState(false);
  const [cyclingFake, setCyclingFake] = useState(false);
  const [cyclingDiscordFake, setCyclingDiscordFake] = useState(false);
  const [serverInput, setServerInput] = useState('');
  const [addingIpMode, setAddingIpMode] = useState<'bypass' | 'exclude' | null>(null);
  const [busyFixId, setBusyFixId] = useState<string | null>(null);
  const [serverToolOpen, setServerToolOpen] = useState(() =>
    Boolean(
      (useZhubStore.getState().state?.game_settings?.custom_game_ips?.length ?? 0) > 0 ||
        (useZhubStore.getState().state?.game_settings?.custom_game_exclude_ips?.length ?? 0) > 0,
    ),
  );
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [sniSettingsOpen, setSniSettingsOpen] = useState(false);

  const [tcpDraft, setTcpDraft] = useState(gs?.game_filter_tcp_ports ?? '1024-65535');
  const [udpDraft, setUdpDraft] = useState(gs?.game_filter_udp_ports ?? '1024-65535');
  const [savingPorts, setSavingPorts] = useState(false);
  const [updatingIpset, setUpdatingIpset] = useState(false);
  const [twitchBusy, setTwitchBusy] = useState(false);
  const [twitchChecking, setTwitchChecking] = useState(false);
  const [applyingCombined, setApplyingCombined] = useState(false);
  const [twitchIpDraft, setTwitchIpDraft] = useState(gs?.twitch_sni_ip ?? '');
  const [ytCdnReport, setYtCdnReport] = useState<GameTestReport | null>(null);
  const [transfer, setTransfer] = useState<Awaited<ReturnType<typeof api.diagnoseTransfer>>>([]);
  const [checkingTransfer, setCheckingTransfer] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [processName, setProcessName] = useState('');
  const [savingProcess, setSavingProcess] = useState(false);
  const [testingYtCdn, setTestingYtCdn] = useState(false);

  useEffect(() => {
    setTwitchIpDraft(gs?.twitch_sni_ip ?? '');
  }, [gs?.twitch_sni_ip]);

  useEffect(() => {
    if (gs) {
      setTcpDraft(gs.game_filter_tcp_ports);
      setUdpDraft(gs.game_filter_udp_ports);
    }
  }, [gs?.game_filter_tcp_ports, gs?.game_filter_udp_ports]);

  const fakeOptions: SelectOption[] = useMemo(() => {
    const list = (state?.available_fakes ?? []).filter(f => f !== 'quic_initial_dbankcloud_ru.bin');
    const seen = new Set<string>(['ACTIVE_GAME_UDP.bin', ...list]);
    if (gs?.active_game_udp_fake) seen.add(gs.active_game_udp_fake);
    if (gs?.active_discord_udp_fake) seen.add(gs.active_discord_udp_fake);
    return Array.from(seen).map((f) => ({
      value: f,
      label: humanFakeLabel(lang, f),
      description: f,
    }));
  }, [state?.available_fakes, gs?.active_game_udp_fake, gs?.active_discord_udp_fake, lang]);

  const youtubeWsOptions: SelectOption[] = useMemo(
    () =>
      (['disabled', 'ws-disorder', 'ws-disorder2', 'ws-fake'] as const).map((mode) => ({
        value: mode,
        label: humanWsLabel(lang, mode),
      })),
    [lang],
  );

  if (!state || !gs) return null;

  const enabledFixSet = new Set(gs.enabled_fixes);
  const customBypassIps = gs.custom_game_ips ?? [];
  const customExcludeIps = gs.custom_game_exclude_ips ?? [];

  const twitchMode: Twitch1080pMode =
    gs.twitch_1080p_mode === 'vpn' || gs.twitch_1080p_mode === 'sni_proxy'
      ? gs.twitch_1080p_mode
      : 'off';
  const activeGeoServices = Array.isArray(gs.geo_services) ? gs.geo_services : [];
  const activeGameProfile = gs.game_profile || 'default';
  const hasSingboxProfile = state.profiles.some(
    (p) => acceptsCombined(p.kind, p.native_only),
  );
  const ru = lang === 'ru';
  const noVpnRequired = ru ? 'VPN не требуется' : 'No VPN required';

  const processes = gs.excluded_processes ?? [];
  const [major, minor, patch] = (state.zapret_install?.v2_version ?? '').replace(/^v/, '').split('.').map(Number);
  const processSupport = state.platform === 'windows' && state.zapret_engine === 'zapret2'
    && (major > 1 || (major === 1 && (minor > 0 || (minor === 0 && patch >= 9))));
  const saveProcesses = async (names: string[]) => {
    setSavingProcess(true);
    try { await updateGameSettings({ excluded_processes: names }); }
    finally { setSavingProcess(false); }
  };
  const allDisabled =
    gs.game_filter_mode === 'disabled' &&
    gs.ipset_mode === 'none' &&
    gs.enabled_fixes.length === 0 &&
    gs.youtube_ws_mode === 'disabled' &&
    gs.active_game_udp_fake === 'ACTIVE_GAME_UDP.bin' &&
    !customBypassIps.length && !customExcludeIps.length && !gs.excluded_processes?.length &&
    gs.active_discord_udp_fake === 'ACTIVE_DISCORD_UDP.bin' &&
    activeGameProfile === 'default' &&
    twitchMode === 'off';

  const faceitMode: FaceitMode = enabledFixSet.has('faceit_eu_bypass')
    ? 'bypass'
    : enabledFixSet.has('faceit_steam_exclude')
      ? 'exclude'
      : 'off';

  const otherFixes = state.game_fixes_catalog.filter((f) => !FACEIT_FIX_IDS.has(f.id));
  const voiceFixes = otherFixes.filter((f) => VOICE_FIX_IDS.has(f.id));
  const cloudServiceFixes = otherFixes.filter((f) => CLOUD_SERVICE_FIX_IDS.has(f.id));
  const riotFixes = otherFixes.filter((f) => RIOT_FIX_IDS.has(f.id));
  const onlineGameFixes = otherFixes.filter(
    (f) =>
      !VOICE_FIX_IDS.has(f.id) &&
      !CLOUD_SERVICE_FIX_IDS.has(f.id) &&
      !RIOT_FIX_IDS.has(f.id),
  );
  const activeOtherCount = otherFixes.filter((f) => enabledFixSet.has(f.id)).length;

  const portsDirty =
    tcpDraft.trim() !== gs.game_filter_tcp_ports ||
    udpDraft.trim() !== gs.game_filter_udp_ports;

  const faceitStatusLabel =
    faceitMode === 'bypass'
      ? copy.faceitShortBypass
      : faceitMode === 'exclude'
        ? copy.faceitShortExclude
        : copy.faceitShortOff;

  const handleDisableAll = async () => {
    if (busyResetAll || allDisabled) return;
    if (!confirmReset && (customBypassIps.length || customExcludeIps.length || processes.length)) {
      setConfirmReset(true);
      return;
    }
    setConfirmReset(false);
    setBusyResetAll(true);
    try {
      await applyGameScenario('normal');
    } finally {
      setBusyResetAll(false);
    }
  };

  const handleTwitchMode = async (next: Twitch1080pMode, servicesOverride?: string[]) => {
    if (twitchBusy) return;
    const effectiveServices =
      servicesOverride !== undefined ? servicesOverride : activeGeoServices;
    setTwitchBusy(true);
    try {
      await setTwitch1080pMode(
        next,
        next === 'sni_proxy' ? twitchIpDraft.trim() || undefined : undefined,
        effectiveServices,
      );
    } finally {
      setTwitchBusy(false);
    }
  };

  const handleToggleGeoBundle = async (bundleId: string) => {
    if (twitchBusy) return;
    const has = activeGeoServices.includes(bundleId);
    const next = has
      ? activeGeoServices.filter((x) => x !== bundleId)
      : [...activeGeoServices, bundleId];
    await handleTwitchMode(twitchMode, next);
  };

  const handleTestYoutubeCdn = async () => {
    if (testingYtCdn) return;
    setTestingYtCdn(true);
    try {
      const report = await api.testYoutubeCdn();
      setYtCdnReport(report);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setTestingYtCdn(false);
    }
  };

  const handleApplyCombined = async () => {
    if (applyingCombined) return;
    setApplyingCombined(true);
    try {
      if (state.mode === 'combined' && state.active_profile) {
        await connectCombined(state.active_profile);
      } else if (state.mode === 'vpn' && state.active_profile) {
        await connectVpn(state.active_profile);
      } else if (state.mode === 'zapret' && twitchMode === 'vpn') {
        const compat = state.profiles.find((p) => acceptsCombined(p.kind, p.native_only));
        if (compat) {
          await connectCombined(state.combined_profile || compat.id);
        } else {
          showToast(
            ru
              ? 'Добавьте профиль sing-box в разделе VPN, чтобы включить Zapret + VPN.'
              : 'Add a sing-box profile in VPN to enable Zapret + VPN.',
            'info',
          );
        }
      } else if (state.mode === 'zapret') {
        await setMode('zapret');
      }
    } finally {
      setApplyingCombined(false);
    }
  };

  const handleCheckTwitchSni = async () => {
    if (twitchChecking) return;
    setTwitchChecking(true);
    try {
      await checkTwitchSni(twitchIpDraft.trim() || undefined);
    } finally {
      setTwitchChecking(false);
    }
  };

  const handleFaceitMode = async (next: FaceitMode) => {
    if (busyFaceit) return;
    if (next === 'bypass' && enabledFixSet.has('faceit_eu_bypass')) return;
    if (next === 'exclude' && enabledFixSet.has('faceit_steam_exclude')) return;
    setBusyFaceit(true);
    try {
      if (next === 'off') {
        if (faceitMode !== 'off') await applyGameFix(faceitMode === 'bypass' ? 'faceit_eu_bypass' : 'faceit_steam_exclude', false, false);
      } else if (next === 'bypass') {
        await applyGameFix('faceit_eu_bypass', true, true);
      } else {
        await applyGameFix('faceit_steam_exclude', true, true);
      }
    } finally {
      setBusyFaceit(false);
    }
  };

  const handleCycleFaceitFake = async () => {
    if (cyclingFake) return;
    const curIdx = FACEIT_FAKE_CYCLE.indexOf(
      gs.active_game_udp_fake as (typeof FACEIT_FAKE_CYCLE)[number],
    );
    const nextFake = FACEIT_FAKE_CYCLE[(curIdx + 1) % FACEIT_FAKE_CYCLE.length];
    setCyclingFake(true);
    try {
      await updateGameSettings({ active_game_udp_fake: nextFake });
    } finally {
      setCyclingFake(false);
    }
  };

  const handleCycleDiscordFake = async () => {
    if (cyclingDiscordFake) return;
    const curIdx = DISCORD_FAKE_CYCLE.indexOf(
      gs.active_discord_udp_fake as (typeof DISCORD_FAKE_CYCLE)[number],
    );
    const nextFake = DISCORD_FAKE_CYCLE[(curIdx + 1) % DISCORD_FAKE_CYCLE.length];
    setCyclingDiscordFake(true);
    try {
      await updateGameSettings({ active_discord_udp_fake: nextFake });
    } finally {
      setCyclingDiscordFake(false);
    }
  };

  const handleProbeServer = async (e: React.FormEvent) => {
    e.preventDefault();
    const addr = serverInput.trim();
    if (!addr || probingCustomServer) return;
    await probeCustomGameServer(addr);
  };

  const handleAddServerIp = async (mode: 'bypass' | 'exclude') => {
    const ip = customServerResult?.resolved_ip;
    const target = ip && customServerResult
      ? (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + customServerResult.port
      : serverInput.trim();
    if (!target || addingIpMode) return;
    setAddingIpMode(mode);
    try {
      await addCustomGameIp(target, mode);
    } finally {
      setAddingIpMode(null);
    }
  };

  const handleFixAction = async (
    fixId: string,
    enabled: boolean,
    applyRecommended: boolean,
  ) => {
    setBusyFixId(fixId);
    try {
      await applyGameFix(fixId, enabled, applyRecommended);
    } finally {
      setBusyFixId(null);
    }
  };

  const handleSavePorts = async () => {
    if (!portsDirty || savingPorts) return;
    setSavingPorts(true);
    try {
      await updateGameSettings({
        game_filter_tcp_ports: tcpDraft.trim(),
        game_filter_udp_ports: udpDraft.trim(),
      });
    } finally {
      setSavingPorts(false);
    }
  };

  const handleUpdateIpset = async () => {
    if (updatingIpset) return;
    setUpdatingIpset(true);
    try {
      await updateFlowsealIpset();
    } finally {
      setUpdatingIpset(false);
    }
  };

  const formattedSubnets = gs.ipset_entries_count.toLocaleString(
    lang === 'ru'
      ? 'ru-RU'
      : 'en-US',
  );

  const gameFilterModes: Array<{ id: GameFilterMode; label: string }> = [
    { id: 'disabled', label: t(lang, 'games.modeDisabled') },
    { id: 'all', label: t(lang, 'games.modeAll') },
    { id: 'tcp', label: t(lang, 'games.modeTcp') },
    { id: 'udp', label: t(lang, 'games.modeUdp') },
  ];

  const ipsetModes: Array<{ id: IpsetMode; label: string }> = [
    { id: 'none', label: t(lang, 'games.ipsetNone') },
    { id: 'loaded', label: t(lang, 'games.ipsetLoaded') },
    { id: 'any', label: t(lang, 'games.ipsetAny') },
  ];

  const renderFixRow = (fix: GameFixPreset) => {
    const enabled = enabledFixSet.has(fix.id);
    const isBusy = busyFixId === fix.id;
    const isExclude = fix.kind === 'exclude';
    const isDiscord = fix.id === 'discord_voice_fix';
    const shortInfo = copy.shortFixes[fix.id];
    const title = shortInfo?.title ?? fix.name;
    const desc = shortInfo?.desc ?? fix.summary;

    return (
      <div
        key={fix.id}
        className={`px-5 py-3.5 flex items-start justify-between gap-4 transition-colors hover:bg-[var(--bg-hover)] ${
          enabled ? (isExclude ? 'bg-[var(--status-warn-soft)]/14' : 'bg-[var(--accent-soft)]/12') : ''
        }`}
      >
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[13.5px] font-medium text-[var(--text-primary)] leading-snug">
              {title}
            </span>
            <span
              className={`px-1.5 py-0.5 rounded-[var(--tag-radius)] text-[10.5px] font-medium border ${
                isExclude
                  ? 'bg-[var(--status-warn-soft)]/45 border-[var(--status-warn)]/30 text-[var(--status-warn)]'
                  : 'bg-[var(--bg-input)] border-[var(--border-subtle)] text-[var(--text-tertiary)]'
              }`}
            >
              {isExclude ? copy.badgeDirect : copy.badgeBypass}
            </span>
            {enabled && (
              <span
                className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--tag-radius)] text-[10.5px] font-medium ${
                  isExclude
                    ? 'bg-[var(--status-warn-soft)] text-[var(--status-warn)]'
                    : 'bg-[var(--accent-soft)] text-[var(--accent)]'
                }`}
              >
                <Check className="w-3 h-3" strokeWidth={1.8} />
                <span>{t(lang, 'common.on')}</span>
              </span>
            )}
          </div>
          <p className="text-[12.5px] text-[var(--text-secondary)] leading-relaxed">{desc}</p>

          {isDiscord && enabled && (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <span className="text-[11.5px] text-[var(--text-tertiary)]">
                {copy.discordFakeLabel}:{' '}
                <span className="font-medium text-[var(--text-secondary)]">
                  {humanFakeLabel(lang, gs.active_discord_udp_fake)}
                </span>
              </span>
              <button
                type="button"
                disabled={cyclingDiscordFake}
                onClick={() => void handleCycleDiscordFake()}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors"
              >
                {cyclingDiscordFake ? (
                  <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.6} />
                ) : (
                  <RefreshCw className="w-3 h-3" strokeWidth={1.6} />
                )}
                <span>{copy.discordFakeCycle}</span>
              </button>
            </div>
          )}

          {enabled && fix.anticheat_note && !isDiscord && (() => {
            const isLinux = state.platform === 'linux';
            if (isLinux && /windivert|faceit\.sys/i.test(fix.anticheat_note)) {
              return null;
            }
            return (
              <div className="flex items-start gap-1.5 text-[11.5px] text-[var(--text-tertiary)] leading-snug pt-0.5">
                <Info className="w-3.5 h-3.5 shrink-0 mt-0.5 text-[var(--text-muted)]" strokeWidth={1.6} />
                <span>{fix.anticheat_note}</span>
              </div>
            );
          })()}
        </div>

        <div className="flex items-center gap-2 shrink-0 pt-0.5">
          {isBusy && (
            <Loader2
              className="w-3.5 h-3.5 animate-spin text-[var(--accent)] shrink-0"
              strokeWidth={1.6}
            />
          )}
          <CompactToggle
            checked={enabled}
            disabled={isBusy}
            onChange={(next) => void handleFixAction(fix.id, next, next)}
            ariaLabel={title}
          />
        </div>
      </div>
    );
  };

  return (
    <div className="space-y-4">
      {/* Live Current State Strip + Disable All Tab Features Button */}
      <section
        data-snow-surface="true"
        className="surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-[12.5px]"
      >
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-[var(--text-tertiary)]">{copy.statusMode}:</span>
            <span className="font-medium text-[var(--text-primary)]">
              {allDisabled ? copy.statusOff : copy.statusOn}
            </span>
          </div>

          <span className="hidden sm:block h-3.5 w-px bg-[var(--border-subtle)]" aria-hidden="true" />

          <div className="flex items-center gap-2">
            <span className="text-[var(--text-tertiary)]">{copy.statusFaceit}:</span>
            <span
              className="font-medium"
              style={{
                color:
                  faceitMode === 'bypass'
                    ? 'var(--accent)'
                    : faceitMode === 'exclude'
                      ? 'var(--status-warn)'
                      : 'var(--text-tertiary)',
              }}
            >
              {faceitStatusLabel}
            </span>
          </div>

          <span className="hidden sm:block h-3.5 w-px bg-[var(--border-subtle)]" aria-hidden="true" />

          <div className="flex items-center gap-2">
            <span className="text-[var(--text-tertiary)]">{copy.statusFixes}:</span>
            <span className="font-mono tabular-nums font-medium text-[var(--text-primary)]">
              {gs.enabled_fixes.length}
            </span>
          </div>
        </div>

        <button
          type="button"
          disabled={allDisabled || busyResetAll}
          onClick={() => void handleDisableAll()}
          className="btn-secondary !min-h-[32px] !px-3 !text-[12px] shrink-0"
        >
          {busyResetAll ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
          ) : (
            <PowerOff className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
          )}
          <span>{allDisabled ? copy.disableAllDone : confirmReset
            ? (ru ? 'Сбросить и удалить ручные IP и процессы' : 'Reset and remove manual IP and process rules')
            : copy.disableAllBtn}</span>
        </button>
        {confirmReset && <button type="button" className="btn-secondary" onClick={() => setConfirmReset(false)}>
          {ru ? 'Отмена' : 'Cancel'}
        </button>}
      </section>

      {/* Step 2.0 — Twitch 1080p Hybrid Mode (VPN split-routing or verified SNI proxy) */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div className="flex-1 min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-[14px] font-medium text-[var(--text-primary)]">
              <Globe className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
              <span>{ru ? 'Обход геоблокировок' : 'Geo-bypass'}</span>
              <StatusBadge
                tone="muted"
                label={
                  twitchMode === 'off'
                    ? (ru ? 'VPN или SNI' : 'VPN or SNI')
                    : twitchMode === 'sni_proxy'
                      ? noVpnRequired
                      : state.mode === 'combined' || state.mode === 'zapret'
                        ? 'VPN + Zapret'
                        : 'VPN'
                }
              />
              {twitchMode !== 'off' && (
                <StatusBadge
                  tone={
                    activeGeoServices.length === 0
                      ? 'warn'
                      : twitchMode === 'vpn'
                        ? hasSingboxProfile
                          ? 'ok'
                          : 'warn'
                        : gs.twitch_sni_active_ip
                          ? 'ok'
                          : 'warn'
                  }
                  label={
                    activeGeoServices.length === 0
                      ? ru
                        ? 'Выберите сервисы'
                        : 'Select services'
                      : twitchMode === 'vpn'
                        ? hasSingboxProfile
                          ? `${ru ? 'Сервисов' : 'Services'} · ${activeGeoServices.length}`
                          : ru
                            ? 'Нужен VPN-профиль'
                            : 'VPN profile needed'
                        : gs.twitch_sni_active_ip
                          ? `SNI · ${gs.twitch_sni_active_ip}${gs.twitch_sni_last_ms ? ` · ${gs.twitch_sni_last_ms} ${t(lang, 'common.ms')}` : ''}`
                          : twitchBusy || twitchChecking
                            ? ru
                              ? 'SNI · проверка…'
                              : 'SNI · checking…'
                            : ru
                              ? 'SNI · не активен'
                              : 'SNI · inactive'
                  }
                />
              )}
            </div>
            <p className="text-[12.5px] text-[var(--text-secondary)] leading-[19px]">
              {twitchMode === 'vpn'
                ? ru
                  ? 'Выбранные сервисы направляются через VPN-профиль ZHub. Основной трафик и видеопотоки идут напрямую.'
                  : 'Selected services route through your ZHub VPN profile. Other traffic and video streams load directly.'
                : twitchMode === 'sni_proxy'
                  ? ru
                    ? 'Без VPN: ZHub проверяет TLS-сертификат выбранных сервисов и прописывает рабочий SNI-прокси в hosts. При выключении или закрытии запись откатывается сама.'
                    : 'No VPN needed: ZHub verifies TLS certificates for selected services and writes a working SNI proxy into hosts. Automatically rolled back on disable or exit.'
                  : ru
                    ? 'Выберите нужные сервисы ниже и способ обхода региональных ограничений: через VPN-профиль или через проверенный SNI-прокси без VPN.'
                    : 'Choose the services below and a bypass method for IP-based geo-restrictions: via VPN split-routing or a TLS-verified SNI proxy.'}
            </p>
          </div>

          <div
            role="radiogroup"
            aria-label={ru ? 'Режим обхода геоблокировок' : 'Geo-bypass mode'}
            className="inline-flex flex-wrap p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 shrink-0"
          >
            {(
              [
                { id: 'off' as const, label: ru ? 'Выкл' : 'Off' },
                { id: 'vpn' as const, label: ru ? 'Через VPN' : 'Via VPN' },
                { id: 'sni_proxy' as const, label: ru ? 'SNI-прокси' : 'SNI proxy' },
              ] as const
            ).map((opt) => {
              const selected = twitchMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  disabled={twitchBusy}
                  onClick={() => {
                    if (!selected) void handleTwitchMode(opt.id);
                  }}
                  className={`px-3 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors whitespace-nowrap border ${
                    selected
                      ? opt.id === 'off'
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] border-[var(--border-subtle)]'
                        : 'bg-[var(--accent)] text-[var(--accent-fg)] border-transparent'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] border-transparent'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="px-5 py-3 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/20 grid grid-cols-1 sm:grid-cols-2 gap-2">
          {GEO_BUNDLE_IDS.map((bundle) => {
            const selected = activeGeoServices.includes(bundle.id);
            return (
              <button
                key={bundle.id}
                type="button"
                aria-pressed={selected}
                disabled={twitchBusy}
                onClick={() => void handleToggleGeoBundle(bundle.id)}
                className={`px-3 py-2.5 rounded-[9px] border text-left flex items-start justify-between gap-2.5 transition-colors ${
                  selected
                    ? 'bg-[var(--accent-soft)]/50 border-[var(--accent)]/40 hover:bg-[var(--accent-soft)]/70'
                    : 'bg-[var(--bg-input)]/70 border-[var(--border-subtle)] hover:border-[var(--border-strong)]'
                }`}
              >
                <div className="min-w-0">
                  <div
                    className={`text-[12.5px] font-medium leading-snug ${
                      selected ? 'text-[var(--text-primary)]' : 'text-[var(--text-secondary)]'
                    }`}
                  >
                    {ru ? bundle.labelRu : bundle.labelEn}
                  </div>
                  <div className="text-[11.5px] text-[var(--text-tertiary)] leading-snug mt-0.5 truncate">
                    {ru ? bundle.descRu : bundle.descEn}
                  </div>
                </div>
                <span
                  className={`w-4 h-4 rounded-[4px] border shrink-0 mt-0.5 inline-flex items-center justify-center transition-colors ${
                    selected
                      ? 'bg-[var(--accent)] border-transparent text-[var(--accent-fg)]'
                      : 'border-[var(--border-strong)] bg-[var(--bg-canvas)]/60'
                  }`}
                  aria-hidden="true"
                >
                  {selected && <Check className="w-3 h-3" strokeWidth={2.4} />}
                </span>
              </button>
            );
          })}
        </div>

        {twitchMode === 'vpn' &&
          (!hasSingboxProfile ||
            (state.combined_pending &&
              (activeGeoServices.length > 0 ||
                state.mode === 'combined' ||
                state.mode === 'vpn'))) && (
          <div className="px-5 py-3 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/30 flex flex-wrap items-center justify-between gap-2.5 text-[12px]">
            {!hasSingboxProfile ? (
              <span className="text-[var(--status-warn)]">
                {ru
                  ? 'Добавьте зарубежный VPN-профиль sing-box в разделе VPN — иначе правило не сработает.'
                  : 'Add a foreign sing-box profile in the VPN tab for this route to work.'}
              </span>
            ) : (
              <>
                <span className="text-[var(--text-secondary)]">
                  {ru
                    ? 'Правило сохранено. Примените изменения, чтобы обновить маршрутизацию.'
                    : 'Rule saved. Apply changes to update active routing.'}
                </span>
                <button
                  type="button"
                  disabled={applyingCombined}
                  onClick={() => void handleApplyCombined()}
                  className="btn-secondary !min-h-[30px] !px-3 !text-[12px] shrink-0"
                >
                  {applyingCombined && <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />}
                  <span>{ru ? 'Применить правила' : 'Apply rules'}</span>
                </button>
              </>
            )}
          </div>
        )}

        {twitchMode === 'sni_proxy' && (
          <div className="border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/20">
            {state.platform === 'linux' && !state.capabilities.daemon_connected && !state.capabilities.is_admin && (
              <p className="px-5 pt-3 text-[12px] text-[var(--status-warn)] leading-snug">
                {ru
                  ? 'Для записи в /etc/hosts на Linux нужен запущенный zhub-daemon.service или права root.'
                  : 'Updating /etc/hosts on Linux requires zhub-daemon.service or root privileges.'}
              </p>
            )}
            <button
              type="button"
              onClick={() => setSniSettingsOpen((v) => !v)}
              aria-expanded={sniSettingsOpen}
              className="w-full px-5 py-2.5 flex items-center justify-between gap-3 text-left hover:bg-[var(--bg-hover)] transition-colors"
            >
              <div className="flex items-center gap-2 min-w-0 text-[12.5px]">
                <span className="font-medium text-[var(--text-secondary)]">
                  {ru ? 'Настройки SNI-прокси' : 'SNI proxy settings'}
                </span>
                <span className="font-mono text-[11.5px] text-[var(--text-tertiary)] truncate">
                  {gs.twitch_sni_ip ? gs.twitch_sni_ip : ru ? 'Автоподбор' : 'Auto-select'}
                </span>
              </div>
              <ChevronDown
                className={`w-4 h-4 text-[var(--text-secondary)] shrink-0 transition-transform duration-[160ms] ${
                  sniSettingsOpen ? 'rotate-180' : ''
                }`}
                strokeWidth={1.6}
              />
            </button>
            {sniSettingsOpen && (
              <div className="px-5 pb-3.5 pt-2 border-t border-[var(--border-subtle)]/70 bg-[var(--bg-canvas)]/30 space-y-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={twitchIpDraft}
                    onChange={(e) => setTwitchIpDraft(e.target.value)}
                    spellCheck={false}
                    autoComplete="off"
                    aria-label={ru ? 'Свой IP SNI-прокси' : 'Custom SNI proxy IP'}
                    placeholder={ru ? 'Автоподбор (или свой IPv4 / IPv6)' : 'Auto-select (or custom IPv4 / IPv6)'}
                    className="input-field font-mono flex-1 min-w-[200px] !min-h-[34px] !text-[12.5px]"
                  />
                  <button
                    type="button"
                    disabled={twitchBusy}
                    onClick={() => void handleTwitchMode('sni_proxy')}
                    className="btn-secondary !min-h-[34px] !px-3 !text-[12px] shrink-0"
                  >
                    {twitchBusy ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                    ) : (
                      <Check className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.6} />
                    )}
                    <span>{ru ? 'Применить' : 'Apply'}</span>
                  </button>
                  <button
                    type="button"
                    disabled={twitchChecking}
                    onClick={() => void handleCheckTwitchSni()}
                    className="btn-secondary !min-h-[34px] !px-3 !text-[12px] shrink-0"
                  >
                    {twitchChecking ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                    ) : (
                      <RefreshCw className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                    )}
                    <span>{ru ? 'Проверить SNI-прокси' : 'Test SNI proxy'}</span>
                  </button>
                </div>
                <p className="text-[11.5px] text-[var(--text-tertiary)] leading-snug">
                  {ru
                    ? 'Совет: если в браузере включён «Безопасный DNS» (DoH), он может игнорировать файл hosts — отключите DoH для проверки.'
                    : 'Tip: if browser DNS-over-HTTPS (DoH) is enabled, it may bypass the hosts file.'}
                </p>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Step 2A — FACEIT / CS2 Dedicated 2-Way Switch */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-[14px] font-medium text-[var(--text-primary)]">
              <Crosshair className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} />
              <span>{t(lang, 'games.faceit.title')}</span>
              <StatusBadge tone="muted" label="Zapret 2" />
            </div>
            <p className="text-[12.5px] text-[var(--text-secondary)] mt-0.5 leading-[19px] min-h-[38px]">
              {faceitMode === 'bypass'
                ? t(lang, 'games.faceit.descBypass')
                : faceitMode === 'exclude'
                  ? t(lang, 'games.faceit.descExclude')
                  : t(lang, 'games.faceit.descOff')}
            </p>
          </div>

          <div
            role="radiogroup"
            aria-label={t(lang, 'games.faceit.title')}
            className="inline-flex flex-wrap sm:flex-nowrap p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 shrink-0"
          >
            {(
              [
                { id: 'off' as const, label: t(lang, 'games.faceit.modeOff') },
                { id: 'bypass' as const, label: copy.faceitShortBypass },
                { id: 'exclude' as const, label: copy.faceitShortExclude },
              ] as const
            ).map((opt) => {
              const selected = faceitMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  disabled={busyFaceit}
                  onClick={() => void handleFaceitMode(opt.id)}
                  className={`px-3.5 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors whitespace-nowrap border ${
                    selected
                      ? opt.id === 'bypass'
                        ? 'bg-[var(--accent)] text-[var(--accent-fg)] border-transparent'
                        : 'bg-[var(--status-warn-soft)] text-[var(--status-warn)] border-[var(--status-warn)]/35'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] border-transparent'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="px-5 py-3 border-t border-[var(--border-subtle)] space-y-2.5 bg-[var(--bg-canvas)]/30">
          {faceitMode === 'bypass' && (
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
              <div className="flex flex-wrap items-center gap-2 text-[12.5px] flex-1 min-w-0">
                <span className="text-[var(--text-tertiary)]">
                  {t(lang, 'games.faceit.currentFake')}:
                </span>
                <span className="font-medium text-[var(--text-primary)]">
                  {humanFakeLabel(lang, gs.active_game_udp_fake)}
                </span>
              </div>

              <button
                type="button"
                disabled={cyclingFake}
                onClick={() => void handleCycleFaceitFake()}
                className="btn-secondary !min-h-[30px] !px-3 !text-[12px] shrink-0"
              >
                {cyclingFake ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                ) : (
                  <RefreshCw className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                )}
                <span>{t(lang, 'games.faceit.cycleFake')}</span>
              </button>
            </div>
          )}

          <div className="flex items-start gap-2 text-[12px] text-[var(--status-warn)] leading-snug">
            <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" strokeWidth={1.6} />
            <span>
              {t(
                lang,
                state.platform === 'linux' ? 'games.faceit.acNoteLinux' : 'games.faceit.acNote',
              )}
            </span>
          </div>
        </div>
      </section>

      {/* Step 2B — Unified Games & Discord Card (Voice · Riot Games · Online Games) */}
      {otherFixes.length > 0 && (
        <section data-snow-surface="true" className="surface-card overflow-hidden">
          <div className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5 min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-[14px] font-medium text-[var(--text-primary)]">
                <Gamepad2 className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} />
                <span>{copy.unifiedGamesTitle}</span>
                <StatusBadge tone="muted" label="Zapret 2" />
              </div>
              <p className="text-[12px] text-[var(--text-tertiary)]">{copy.unifiedGamesHint}</p>
            </div>
            <span className="tag-mono tabular-nums shrink-0">
              {activeOtherCount} / {otherFixes.length}
            </span>
          </div>

          {voiceFixes.length > 0 && (
            <div className="border-t border-[var(--border-subtle)]">
              <div className="px-5 py-2 bg-[var(--bg-canvas)]/45 border-b border-[var(--border-subtle)] flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text-tertiary)]">
                <Headphones className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                <span>{copy.sectionVoice}</span>
              </div>
              <div className="divide-y divide-[var(--border-subtle)]">
                {voiceFixes.map(renderFixRow)}
              </div>
            </div>
          )}

          {cloudServiceFixes.length > 0 && (
            <div className="border-t border-[var(--border-subtle)]">
              <div className="px-5 py-2 bg-[var(--bg-canvas)]/45 border-b border-[var(--border-subtle)] flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text-tertiary)]">
                <Globe className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                <span>{copy.sectionCloudServices}</span>
              </div>
              <div className="divide-y divide-[var(--border-subtle)]">
                {cloudServiceFixes.map(renderFixRow)}
              </div>
            </div>
          )}

          {riotFixes.length > 0 && (
            <div className="border-t border-[var(--border-subtle)]">
              <div className="px-5 py-2 bg-[var(--bg-canvas)]/45 border-b border-[var(--border-subtle)] flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text-tertiary)]">
                <Shield className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                <span>{copy.sectionRiot}</span>
              </div>
              <div className="divide-y divide-[var(--border-subtle)]">
                {riotFixes.map(renderFixRow)}
              </div>
            </div>
          )}

          {onlineGameFixes.length > 0 && (
            <div className="border-t border-[var(--border-subtle)]">
              <div className="px-5 py-2 bg-[var(--bg-canvas)]/45 border-b border-[var(--border-subtle)] flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text-tertiary)]">
                <Gamepad2 className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                <span>{copy.sectionOnlineGames}</span>
              </div>
              <div className="divide-y divide-[var(--border-subtle)]">
                {onlineGameFixes.map(renderFixRow)}
              </div>
            </div>
          )}
        </section>
      )}

      {(state.platform === 'windows' || processes.length > 0) && (
        <section data-snow-surface="true" className="surface-card relative overflow-hidden px-5 py-4 space-y-3 border-[var(--accent)]/45 bg-[linear-gradient(105deg,var(--bg-elevated),var(--accent-soft))]">
          <div className="absolute left-0 top-0 bottom-0 w-1 bg-[var(--accent)]" aria-hidden="true" />
          <div className="flex items-center flex-wrap gap-2 text-[14px] font-semibold text-[var(--text-primary)]">
            <span className="w-7 h-7 rounded-[8px] bg-[var(--accent-soft)] text-[var(--accent)] flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4" />
            </span>
            {ru ? 'Исключения по процессам' : 'Process exclusions'}
            <StatusBadge tone={processSupport ? 'muted' : 'warn'} label="Windows · Zapret 2 ≥ 1.0.9" />
            {processes.length > 0 && <span className="tag-mono !text-[var(--accent)]">{processes.length}</span>}
          </div>
          <p className="text-[12px] leading-relaxed text-[var(--text-primary)]/80">
            {processSupport
              ? (ru ? 'Эти процессы будут пропущены через Zapret. Маршруты VPN при этом не меняются.' : 'These processes bypass Zapret. VPN routes stay unchanged.')
              : (ru ? 'Фильтр процессов недоступен. Для FACEIT и Valorant действуют только доменные исключения.' : 'Process filtering unavailable. Only domain exclusions apply to FACEIT and Valorant.')}
          </p>
          {processSupport && <form className="flex gap-2" onSubmit={async e => {
            e.preventDefault();
            const name = processName.trim().toLowerCase();
            if (!name || savingProcess) return;
            await saveProcesses([...new Set([...processes, name])]);
            if (useZhubStore.getState().state?.game_settings.excluded_processes?.includes(name)) setProcessName('');
          }}>
            <input className="input flex-1 min-w-0 !border-[var(--accent)]/35 !bg-[var(--bg-canvas)]/80 focus:!border-[var(--accent)]" aria-label={ru ? 'Имя процесса' : 'Process name'}
              placeholder={ru ? 'Например, cs2.exe или telegram.exe' : 'For example, cs2.exe or telegram.exe'} value={processName} maxLength={128} disabled={savingProcess}
              onChange={e => setProcessName(e.target.value)} />
            <button type="submit" className="btn-primary shrink-0" disabled={savingProcess || !processName.trim()}>{ru ? 'Добавить исключение' : 'Add exclusion'}</button>
          </form>}
          <div className="flex flex-wrap gap-2 min-h-7 items-center">
            {processes.map(name => <button key={name} type="button" className="btn-secondary" disabled={savingProcess}
              onClick={() => void saveProcesses(processes.filter(p => p !== name))}>{name}<X className="w-3 h-3" /></button>)}
            {processSupport && processes.length === 0 && <span className="text-[11.5px] text-[var(--text-tertiary)]">{ru ? 'Пока нет исключений' : 'No exclusions yet'}</span>}
          </div>
        </section>
      )}

      {/* Step 3 — Compact Connectivity Check */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <Activity className="w-4 h-4 text-[var(--text-secondary)] shrink-0" strokeWidth={1.6} />
              <span className="text-[14px] font-medium text-[var(--text-primary)]">
                {t(lang, 'games.connectivityTest')}
              </span>
              <StatusBadge tone="muted" label={noVpnRequired} />
              {gameTestReport && (
                <span
                  className={`tag-mono tabular-nums ${
                    gameTestReport.ok_count === gameTestReport.total_count
                      ? '!text-[var(--status-ok)]'
                      : gameTestReport.ok_count > 0
                        ? '!text-[var(--status-warn)]'
                        : '!text-[var(--status-err)]'
                  }`}
                >
                  {gameTestReport.ok_count}/{gameTestReport.total_count}
                </span>
              )}
            </div>
            <p className="text-[12px] text-[var(--text-tertiary)]">
              {t(lang, 'games.testDisclaimer')}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={testingYtCdn}
              onClick={() => void handleTestYoutubeCdn()}
              className="btn-secondary !min-h-[34px] !px-3.5 !text-[12.5px] shrink-0"
            >
              {testingYtCdn ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
              ) : (
                <Tv className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
              )}
              <span>{ru ? 'Тест YouTube CDN' : 'Test YouTube CDN'}</span>
            </button>

            <button
              type="button"
              disabled={testingGames}
              onClick={() => void testGameFixes()}
              className="btn-secondary !min-h-[34px] !px-3.5 !text-[12.5px] shrink-0"
            >
              {testingGames ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
              ) : (
                <RefreshCw className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
              )}
              <span>{testingGames ? t(lang, 'games.testing') : t(lang, 'games.testNow')}</span>
            </button>
          </div>
        </div>

        <div className="border-t border-[var(--border-subtle)] px-5 py-3 space-y-2">
          <div className="flex flex-wrap items-center gap-3">
            <button type="button" className="btn-secondary" disabled={checkingTransfer} onClick={async () => {
              setCheckingTransfer(true);
              setTransfer([]);
              try { setTransfer(await api.diagnoseTransfer()); }
              catch (e) { showToast(String(e), 'error'); }
              finally { setCheckingTransfer(false); }
            }}>
              {checkingTransfer && <Loader2 className="w-4 h-4 animate-spin" />}
              {ru ? 'Тест обрыва 16–20 КБ' : '16–20 KB stall test'}
            </button>
            <span className="text-[12px] text-[var(--text-secondary)]">
              {ru ? 'Две загрузки по 64 КБ с каждого CDN без системного HTTP-прокси. VPN остаётся активным, если включён.' : 'Two 64 KB downloads per CDN without the system HTTP proxy. Active VPN routes still apply.'}
            </span>
          </div>
          {transfer.map(row => {
            const stalls = row.samples.filter(s => s.result === 'stall').length;
            const ok = row.samples.every(s => s.result === 'ok');
            const labels: Record<string, string> = ru
              ? { stall: 'обрыв', short: 'короткий ответ', network: 'ошибка сети', timeout: 'таймаут', encoded: 'сжатие', http: 'ошибка HTTP' }
              : { stall: 'stall', short: 'short response', network: 'network error', timeout: 'timeout', encoded: 'compressed', http: 'HTTP error' };
            return <div key={row.host} className="flex flex-wrap items-center gap-2 text-[12px]">
              <strong>{row.host}</strong>
              <StatusBadge tone={ok ? 'ok' : 'warn'} label={ok ? 'OK' : stalls === 2
                ? (ru ? 'Повторный обрыв на 16–20 КБ' : 'Repeated stall at 16–20 KB')
                : (ru ? 'Нужна перепроверка' : 'Retest needed')} />
              {row.samples.map((s, i) => <span key={i} className="tag-mono">
                {s.status && 'HTTP ' + s.status + ' · '}{s.bytes} B · {s.ms} ms {labels[s.result]}
              </span>)}
            </div>;
          })}
        </div>

        {ytCdnReport && (
          <div className="border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/20">
            <div className="px-5 py-2 flex items-center justify-between gap-2 text-[12px] text-[var(--text-secondary)] border-b border-[var(--border-subtle)]">
              <span className="font-medium text-[var(--text-primary)]">
                {ru ? 'Доступность узлов YouTube' : 'YouTube endpoint reachability'}
              </span>
              <span
                className={`tag-mono tabular-nums ${
                  ytCdnReport.ok_count === ytCdnReport.total_count
                    ? '!text-[var(--status-ok)]'
                    : ytCdnReport.ok_count > 0
                      ? '!text-[var(--status-warn)]'
                      : '!text-[var(--status-err)]'
                }`}
              >
                {ytCdnReport.ok_count}/{ytCdnReport.total_count}
              </span>
            </div>
            <div className="divide-y divide-[var(--border-subtle)]">
              {ytCdnReport.items.map((item) => (
                <div
                  key={item.id}
                  className="px-5 py-2 flex items-center justify-between gap-3 text-[12px]"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{
                        backgroundColor: item.ok ? 'var(--status-ok)' : 'var(--status-err)',
                      }}
                    />
                    <span className="text-[var(--text-primary)] truncate">{item.label}</span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {item.status != null && <span className="tag-mono">HTTP {item.status}</span>}
                    {!item.ok && item.failure_stage && (
                      <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--status-err-soft)] text-[var(--status-err)] text-[11px] font-medium">
                        {item.failure_stage}
                      </span>
                    )}
                    <span
                      className="font-mono tabular-nums shrink-0"
                      style={{
                        color: item.ok ? 'var(--text-secondary)' : 'var(--status-err)',
                      }}
                    >
                      {item.ms > 0 ? `${item.ms} ${t(lang, 'common.ms')}` : '—'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {gameTestReport && (
          <div className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
            {gameTestReport.items.map((item) => (
              <div
                key={item.id}
                className="px-5 py-2.5 flex items-center justify-between gap-3 text-[12.5px]"
              >
                <div className="flex items-center gap-2.5 min-w-0 flex-1">
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{
                      backgroundColor: item.ok ? 'var(--status-ok)' : 'var(--status-err)',
                    }}
                  />
                  <span className="tag-mono !text-[11px] shrink-0">{item.group}</span>
                  <span className="font-medium text-[var(--text-primary)] truncate">
                    {item.label}
                  </span>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  {item.status != null && <span className="tag-mono">HTTP {item.status}</span>}
                  {!item.ok && item.failure_stage && (
                    <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--status-err-soft)] text-[var(--status-err)] text-[11px] font-medium">
                      {item.failure_stage}
                    </span>
                  )}
                  <span
                    className="font-mono text-[12px] tabular-nums w-[62px] text-right"
                    style={{
                      color: item.ok ? 'var(--text-primary)' : 'var(--status-err)',
                    }}
                  >
                    {item.ms > 0 ? `${item.ms} ${t(lang, 'common.ms')}` : '—'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Collapsible Match Server IP Prober (collapsed by default unless user has custom IPs) */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <button
          type="button"
          onClick={() => setServerToolOpen((v) => !v)}
          aria-expanded={serverToolOpen}
          className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[var(--bg-hover)] transition-colors"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <Search className="w-4 h-4 text-[var(--text-secondary)] shrink-0" strokeWidth={1.6} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[14px] font-medium text-[var(--text-primary)]">
                  {copy.serverCheckToggle}
                </span>
                <StatusBadge tone="muted" label={noVpnRequired} />
                {customBypassIps.length + customExcludeIps.length > 0 && (
                  <span className="tag-mono tabular-nums">
                    {customBypassIps.length + customExcludeIps.length}
                  </span>
                )}
              </div>
              <div className="text-[12px] text-[var(--text-tertiary)] truncate">
                {copy.serverCheckSubtitle}
              </div>
            </div>
          </div>

          <ChevronDown
            className={`w-4 h-4 text-[var(--text-secondary)] shrink-0 transition-transform duration-[160ms] ${
              serverToolOpen ? 'rotate-180' : ''
            }`}
            strokeWidth={1.6}
          />
        </button>

        {serverToolOpen && (
          <div className="px-5 py-4 border-t border-[var(--border-subtle)] space-y-3.5">
            <form onSubmit={handleProbeServer} className="flex flex-wrap items-center gap-2.5">
              <input
                type="text"
                value={serverInput}
                onChange={(e) => setServerInput(e.target.value)}
                placeholder={t(lang, 'games.serverTest.placeholder')}
                aria-label={copy.serverCheckToggle}
                spellCheck={false}
                autoComplete="off"
                className="input-field font-mono flex-1 min-w-[220px]"
              />
              <button
                type="submit"
                disabled={!serverInput.trim() || probingCustomServer}
                className="btn-primary shrink-0"
              >
                {probingCustomServer ? (
                  <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
                ) : (
                  <Search className="w-4 h-4" strokeWidth={1.6} />
                )}
                <span>
                  {probingCustomServer
                    ? t(lang, 'games.serverTest.checking')
                    : t(lang, 'games.serverTest.checkBtn')}
                </span>
              </button>
            </form>

            {customServerResult && (
              <div className="pt-3 border-t border-[var(--border-subtle)] space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
                  <div className="flex flex-wrap items-center gap-2 flex-1 min-w-0">
                    <span className="tag-mono tabular-nums">
                      {customServerResult.resolved_ip ?? customServerResult.host}:
                      {customServerResult.port}
                    </span>

                    <span
                      className={`tag-mono gap-1.5 tabular-nums ${
                        customServerResult.udp_ok
                          ? '!text-[var(--status-ok)]'
                          : '!text-[var(--status-err)]'
                      }`}
                    >
                      <span
                        className="w-1.5 h-1.5 rounded-full"
                        style={{
                          backgroundColor: customServerResult.udp_ok
                            ? 'var(--status-ok)'
                            : 'var(--status-err)',
                        }}
                      />
                      <span>
                        {customServerResult.udp_ok
                          ? t(lang, 'games.serverTest.udpOk')
                          : t(lang, 'games.serverTest.udpFail')}
                        {customServerResult.udp_ms !== null
                          ? ` · ${customServerResult.udp_ms} ${t(lang, 'common.ms')}`
                          : ''}
                      </span>
                    </span>

                    <span
                      className={`tag-mono gap-1.5 tabular-nums ${
                        customServerResult.tcp_ok
                          ? '!text-[var(--status-ok)]'
                          : '!text-[var(--text-tertiary)]'
                      }`}
                    >
                      <span
                        className="w-1.5 h-1.5 rounded-full"
                        style={{
                          backgroundColor: customServerResult.tcp_ok
                            ? 'var(--status-ok)'
                            : 'var(--text-muted)',
                        }}
                      />
                      <span>
                        {customServerResult.tcp_ok
                          ? t(lang, 'games.serverTest.tcpOk')
                          : t(lang, 'games.serverTest.tcpFail')}
                        {customServerResult.tcp_ms !== null
                          ? ` · ${customServerResult.tcp_ms} ${t(lang, 'common.ms')}`
                          : ''}
                      </span>
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={addingIpMode !== null}
                      onClick={() => void handleAddServerIp('bypass')}
                      className="btn-secondary !min-h-[30px] !px-2.5 !text-[12px]"
                    >
                      {addingIpMode === 'bypass' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                      ) : (
                        <Plus className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.6} />
                      )}
                      <span>{t(lang, 'games.serverTest.addBypass')}</span>
                    </button>

                    <button
                      type="button"
                      disabled={addingIpMode !== null}
                      onClick={() => void handleAddServerIp('exclude')}
                      className="btn-secondary !min-h-[30px] !px-2.5 !text-[12px]"
                    >
                      {addingIpMode === 'exclude' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                      ) : (
                        <Plus className="w-3.5 h-3.5 text-[var(--status-warn)]" strokeWidth={1.6} />
                      )}
                      <span>{t(lang, 'games.serverTest.addExclude')}</span>
                    </button>
                  </div>
                </div>

                {(customServerResult.server_name ||
                  customServerResult.server_map ||
                  (!customServerResult.udp_ok && customServerResult.udp_detail)) && (
                  <div className="text-[12px] text-[var(--text-secondary)] flex flex-wrap items-center gap-x-3 gap-y-1">
                    {customServerResult.server_name && (
                      <span className="font-medium text-[var(--text-primary)]">
                        {customServerResult.server_name}
                      </span>
                    )}
                    {customServerResult.server_map && (
                      <span className="tag-mono">{customServerResult.server_map}</span>
                    )}
                    {!customServerResult.udp_ok && customServerResult.udp_detail && (
                      <span className="font-mono text-[var(--text-tertiary)]">
                        {customServerResult.udp_detail}
                      </span>
                    )}
                  </div>
                )}
              </div>
            )}

            {(customBypassIps.length > 0 || customExcludeIps.length > 0) && (
              <div className="pt-3 border-t border-[var(--border-subtle)] space-y-2.5">
                {customBypassIps.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[12px] text-[var(--text-tertiary)]">
                      {t(lang, 'games.serverTest.customBypassList')}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {customBypassIps.map((cidr) => (
                        <span
                          key={cidr}
                          className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--tag-radius)] bg-[var(--accent-soft)] text-[var(--accent)] font-mono text-[11.5px]"
                        >
                          <span>{cidr}</span>
                          <button
                            type="button"
                            onClick={() => void removeCustomGameIp(cidr, 'bypass')}
                            aria-label={`${t(lang, 'common.delete')} ${cidr}`}
                            className="hover:opacity-75 transition-opacity"
                          >
                            <X className="w-3 h-3" strokeWidth={1.8} />
                          </button>
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {customExcludeIps.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[12px] text-[var(--text-tertiary)]">
                      {t(lang, 'games.serverTest.customExcludeList')}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {customExcludeIps.map((cidr) => (
                        <span
                          key={cidr}
                          className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--tag-radius)] bg-[var(--status-warn-soft)] text-[var(--status-warn)] font-mono text-[11.5px]"
                        >
                          <span>{cidr}</span>
                          <button
                            type="button"
                            onClick={() => void removeCustomGameIp(cidr, 'exclude')}
                            aria-label={`${t(lang, 'common.delete')} ${cidr}`}
                            className="hover:opacity-75 transition-opacity"
                          >
                            <X className="w-3 h-3" strokeWidth={1.8} />
                          </button>
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Collapsible Advanced Settings (collapsed by default) */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <button
          type="button"
          onClick={() => setAdvancedOpen((v) => !v)}
          aria-expanded={advancedOpen}
          className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[var(--bg-hover)] transition-colors"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <Sliders className="w-4 h-4 text-[var(--text-secondary)] shrink-0" strokeWidth={1.6} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-[14px] font-medium text-[var(--text-primary)]">
                {t(lang, 'games.advancedToggle')}
                <StatusBadge tone="muted" label="Zapret 2" />
              </div>
              <div className="text-[12px] text-[var(--text-tertiary)] truncate">
                {t(lang, 'games.advancedDesc')}
              </div>
            </div>
          </div>

          <ChevronDown
            className={`w-4 h-4 text-[var(--text-secondary)] shrink-0 transition-transform duration-[160ms] ${
              advancedOpen ? 'rotate-180' : ''
            }`}
            strokeWidth={1.6}
          />
        </button>

        {advancedOpen && (
          <>
            {/* Game Filter + Ports */}
            <div className="px-5 py-4 border-t border-[var(--border-subtle)] space-y-3.5">
              <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
                <div className="flex-1 min-w-0">
                  <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
                    {t(lang, 'games.gameFilter')}
                  </div>
                  <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5">
                    {t(lang, 'games.gameFilterDesc')}
                  </div>
                </div>

                <div
                  role="radiogroup"
                  aria-label={t(lang, 'games.gameFilter')}
                  className="inline-flex flex-wrap sm:flex-nowrap p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 shrink-0"
                >
                  {gameFilterModes.map((opt) => {
                    const selected = gs.game_filter_mode === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        onClick={() => {
                          if (!selected) {
                            void updateGameSettings({ game_filter_mode: opt.id });
                          }
                        }}
                        className={`px-3 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
                          selected
                            ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                            : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_auto] gap-3 items-end">
                <div>
                  <label
                    htmlFor="game-filter-tcp"
                    className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5"
                  >
                    {t(lang, 'games.tcpPorts')}
                  </label>
                  <input
                    id="game-filter-tcp"
                    type="text"
                    value={tcpDraft}
                    onChange={(e) => setTcpDraft(e.target.value)}
                    onBlur={() => void handleSavePorts()}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleSavePorts();
                    }}
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="1024-65535"
                    className="input-field font-mono !min-h-[36px]"
                  />
                </div>

                <div>
                  <label
                    htmlFor="game-filter-udp"
                    className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5"
                  >
                    {t(lang, 'games.udpPorts')}
                  </label>
                  <input
                    id="game-filter-udp"
                    type="text"
                    value={udpDraft}
                    onChange={(e) => setUdpDraft(e.target.value)}
                    onBlur={() => void handleSavePorts()}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleSavePorts();
                    }}
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="1024-65535"
                    className="input-field font-mono !min-h-[36px]"
                  />
                </div>

                <button
                  type="button"
                  disabled={!portsDirty || savingPorts}
                  onClick={() => void handleSavePorts()}
                  className="btn-secondary !min-h-[36px] !px-3.5 !text-[12.5px]"
                >
                  {savingPorts ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                  ) : (
                    <Check className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                  )}
                  <span>{t(lang, 'common.save')}</span>
                </button>
              </div>
            </div>

            {/* IPSet Filter + Update Flowseal IPSet */}
            <div className="px-5 py-4 border-t border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
              <div className="flex-1 space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[13.5px] font-medium text-[var(--text-primary)]">
                    {t(lang, 'games.ipsetFilter')}
                  </span>
                  <span className="tag-mono tabular-nums">
                    {t(lang, 'games.ipsetEntries', { count: formattedSubnets })}
                  </span>
                  {gs.ipset_updated_at && (
                    <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-muted)]">
                      {formatRelativeTime(lang, gs.ipset_updated_at)}
                    </span>
                  )}
                </div>

                <p className="text-[12px] text-[var(--text-tertiary)]">
                  {t(lang, 'games.ipsetFilterDesc')}
                </p>

                <div
                  role="radiogroup"
                  aria-label={t(lang, 'games.ipsetFilter')}
                  className="inline-flex flex-wrap sm:flex-nowrap p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5"
                >
                  {ipsetModes.map((opt) => {
                    const selected = gs.ipset_mode === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        onClick={() => {
                          if (!selected) {
                            void updateGameSettings({ ipset_mode: opt.id });
                          }
                        }}
                        className={`px-3 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
                          selected
                            ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                            : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <button
                type="button"
                disabled={updatingIpset}
                onClick={() => void handleUpdateIpset()}
                className="btn-secondary !min-h-[34px] !px-3 !text-[12.5px] shrink-0"
              >
                {updatingIpset ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                ) : (
                  <Download className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                )}
                <span>{t(lang, 'games.updateIpset')}</span>
              </button>
            </div>

            {/* Game UDP Profile (Gv1–Gv4 / Xtreme) */}
            <div className="px-5 py-4 border-t border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
                  {ru ? 'Игровой UDP-профиль' : 'Game UDP profile'}
                </div>
                <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5">
                  {ru
                    ? 'Меняет интенсивность повторов fake-пакетов для игр (repeats).'
                    : 'Adjusts fake packet repeat intensity for game UDP profiles.'}
                </div>
              </div>
              <div
                role="radiogroup"
                aria-label={ru ? 'Игровой UDP-профиль' : 'Game UDP profile'}
                className="inline-flex flex-wrap p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 shrink-0"
              >
                {GAME_PROFILES.map((prof) => {
                  const selected = activeGameProfile === prof.id;
                  return (
                    <button
                      key={prof.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      onClick={() => {
                        if (!selected) {
                          void updateGameSettings({ game_profile: prof.id });
                        }
                      }}
                      className={`px-2.5 py-1 rounded-[7px] text-[12px] font-medium transition-colors whitespace-nowrap ${
                        selected
                          ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                          : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                      }`}
                    >
                      {prof.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Active UDP Fakes & YouTube WS */}
            <div className="px-5 py-4 border-t border-[var(--border-subtle)] grid grid-cols-1 md:grid-cols-3 gap-3.5">
              <div>
                <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                  {t(lang, 'games.gameUdpFake')}
                </label>
                <Select
                  value={gs.active_game_udp_fake}
                  onChange={(val) => void updateGameSettings({ active_game_udp_fake: val })}
                  options={fakeOptions}
                  ariaLabel={t(lang, 'games.gameUdpFake')}
                  triggerClassName="min-h-[38px] leading-[1.45] text-[12.5px]"
                />
              </div>

              <div>
                <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                  {t(lang, 'games.discordUdpFake')}
                </label>
                <Select
                  value={gs.active_discord_udp_fake}
                  onChange={(val) => void updateGameSettings({ active_discord_udp_fake: val })}
                  options={fakeOptions}
                  ariaLabel={t(lang, 'games.discordUdpFake')}
                  triggerClassName="min-h-[38px] leading-[1.45] text-[12.5px]"
                />
              </div>

              <div>
                <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                  {t(lang, 'games.youtubeWs')}
                </label>
                <Select
                  value={gs.youtube_ws_mode}
                  onChange={(val) =>
                    void updateGameSettings({ youtube_ws_mode: val as YoutubeWsMode })
                  }
                  options={youtubeWsOptions}
                  ariaLabel={t(lang, 'games.youtubeWs')}
                  triggerClassName="min-h-[38px] leading-[1.45] text-[12.5px]"
                />
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  );
}

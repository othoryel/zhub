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
  X,
} from 'lucide-react';
import { Select, type SelectOption } from './Select';
import { formatRelativeTime, t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { GameFilterMode, GameFixPreset, IpsetMode, YoutubeWsMode } from '../types';

const FACEIT_FAKE_CYCLE = [
  'quic_initial_4pda_to.bin',
  'stun.bin',
  'dns.bin',
  'quic_initial_lemana_pro.bin',
  'ACTIVE_GAME_UDP.bin',
] as const;

const DISCORD_FAKE_CYCLE = [
  'stun.bin',
  'quic_initial_4pda_to.bin',
  'ACTIVE_DISCORD_UDP.bin',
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
        statusFixes: 'Включено игр',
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
          'Включайте только то, чем пользуетесь. Все переключатели работают вместе и применяются сразу.',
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
            desc: 'Голосовые каналы, звонки и стрим экрана, если висит «Подключение к RTC» или пинг 5000 мс.',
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
            desc: 'Пускает Valorant напрямую мимо Zapret, чтобы античит Vanguard и пинг в матче не дёргались.',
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
            title: 'Twitch 1080p, SoundCloud, Figma, Notion',
            desc: 'Снимает DPI-замедление CDN (Twitch, SoundCloud, Steam Workshop, Patreon, Figma, Notion).',
          },
        } as Record<string, { title: string; desc: string }>,
      };
    default:
      return {
        statusMode: 'Status',
        statusFixes: 'Active game fixes',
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
          'Toggle only what you use. All switches work together and apply right away.',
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
          valorant_lowping: { title: 'Valorant', desc: 'Routes Valorant directly to reduce jitter.' },
          roblox_bypass: { title: 'Roblox', desc: 'Helps load avatars, open the website and join games.' },
          discord_voice_fix: { title: 'Discord Voice', desc: 'Helps when voice stalls at RTC Connecting or shows 5000 ms latency.' },
          warframe_dbd_ubisoft: { title: 'Warframe, Ubisoft, Fortnite & Tarkov', desc: 'Helps launchers sign in, check for updates and find matches.' },
          cloudflare_16kb_universal: { title: 'Cloudflare, AWS & Hetzner (16 KB)', desc: 'Bypasses connection stalls/drops after ~16–20 KB on Cloudflare, AWS, Hetzner, DigitalOcean & OVH.' },
          battlenet_blizzard_fix: { title: 'Battle.net (OW2, Diablo IV, WoW, CoD)', desc: 'Helps Battle.net sign in, download updates and connect to EU servers.' },
          rockstar_gta_fix: { title: 'Rockstar Games (GTA Online, RDR2)', desc: 'Helps Rockstar Launcher stay online and connect to Social Club / GTA Online.' },
          helldivers_poe2_rust_fix: { title: 'Helldivers 2, PoE 2, Rust & Photon', desc: 'Helps Helldivers 2, Path of Exile 2, Rust and Photon co-op lobbies connect.' },
          minecraft_mods_fix: { title: 'Minecraft, Hypixel, Modrinth & CurseForge', desc: 'Fixes Mojang auth/skins, modpack CDN downloads (16 KB) and Hypixel access.' },
          streaming_media_ai_fix: { title: 'Twitch 1080p, SoundCloud, Figma & Notion', desc: 'Reduces DPI throttling on Twitch, SoundCloud, Steam Workshop, Patreon, Figma & Notion.' },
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
    case 'dns.bin':
      return lang === 'ru' ? 'DNS-пакет (резервный)' : 'DNS packet (fallback)';
    case 'quic_initial_lemana_pro.bin':
      return lang === 'ru' ? 'QUIC Lemana (для Roblox / UDP)' : 'QUIC Lemana (Roblox / UDP)';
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
  const updateFlowsealIpset = useZhubStore((s) => s.updateFlowsealIpset);
  const testGameFixes = useZhubStore((s) => s.testGameFixes);
  const probeCustomGameServer = useZhubStore((s) => s.probeCustomGameServer);
  const addCustomGameIp = useZhubStore((s) => s.addCustomGameIp);
  const removeCustomGameIp = useZhubStore((s) => s.removeCustomGameIp);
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

  const [tcpDraft, setTcpDraft] = useState(gs?.game_filter_tcp_ports ?? '1024-65535');
  const [udpDraft, setUdpDraft] = useState(gs?.game_filter_udp_ports ?? '1024-65535');
  const [savingPorts, setSavingPorts] = useState(false);
  const [updatingIpset, setUpdatingIpset] = useState(false);

  useEffect(() => {
    if (gs) {
      setTcpDraft(gs.game_filter_tcp_ports);
      setUdpDraft(gs.game_filter_udp_ports);
    }
  }, [gs?.game_filter_tcp_ports, gs?.game_filter_udp_ports]);

  const fakeOptions: SelectOption[] = useMemo(() => {
    const list = state?.available_fakes ?? [];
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

  const allDisabled =
    gs.game_filter_mode === 'disabled' &&
    gs.ipset_mode === 'none' &&
    gs.enabled_fixes.length === 0 &&
    gs.youtube_ws_mode === 'disabled';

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
    setBusyResetAll(true);
    try {
      await applyGameScenario('normal');
      if (gs.youtube_ws_mode !== 'disabled' || gs.active_discord_udp_fake !== 'ACTIVE_DISCORD_UDP.bin') {
        await updateGameSettings({
          youtube_ws_mode: 'disabled',
          active_discord_udp_fake: 'ACTIVE_DISCORD_UDP.bin',
        });
      }
    } finally {
      setBusyResetAll(false);
    }
  };

  const handleFaceitMode = async (next: FaceitMode) => {
    if (busyFaceit) return;
    if (next === 'bypass' && enabledFixSet.has('faceit_eu_bypass')) return;
    if (next === 'exclude' && enabledFixSet.has('faceit_steam_exclude')) return;
    setBusyFaceit(true);
    try {
      if (next === 'bypass') {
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
    const target =
      customServerResult?.suggested_cidr ||
      customServerResult?.resolved_ip ||
      serverInput.trim();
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
          <span>{allDisabled ? copy.disableAllDone : copy.disableAllBtn}</span>
        </button>
      </section>

      {/* Step 2A — FACEIT / CS2 Dedicated 2-Way Switch */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 text-[14px] font-medium text-[var(--text-primary)]">
              <Crosshair className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} />
              <span>{t(lang, 'games.faceit.title')}</span>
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
              <div className="flex items-center gap-2 text-[14px] font-medium text-[var(--text-primary)]">
                <Gamepad2 className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} />
                <span>{copy.unifiedGamesTitle}</span>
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

      {/* Step 3 — Compact Connectivity Check */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <Activity className="w-4 h-4 text-[var(--text-secondary)] shrink-0" strokeWidth={1.6} />
              <span className="text-[14px] font-medium text-[var(--text-primary)]">
                {t(lang, 'games.connectivityTest')}
              </span>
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
              <div className="flex items-center gap-2">
                <span className="text-[14px] font-medium text-[var(--text-primary)]">
                  {copy.serverCheckToggle}
                </span>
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
              <div className="text-[14px] font-medium text-[var(--text-primary)]">
                {t(lang, 'games.advancedToggle')}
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

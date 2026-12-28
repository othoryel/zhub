use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::{TcpStream, UdpSocket};

use crate::error::{ZhubError, ZhubResult};
use crate::platform::{self, AppPaths};
use crate::types::{
    CustomServerProbeResult, GameFixPreset, GameProbeItem, GameSettings, GameTestReport,
};

pub const FLOWSEAL_IPSET_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/ipset-service.txt";

const MAX_IPSET_DOWNLOAD_BYTES: usize = 4 * 1024 * 1024;
const IPSET_NONE_PLACEHOLDER: &str = "203.0.113.113/32\n";
const LIST_PLACEHOLDER_DOMAIN: &str = "domain.example.abc";
const USER_EXCLUDE_FILE: &str = "zhub-user-exclude.txt";
const STOCK_ZAPRET2_LIST_EXCLUDE: &str =
    include_str!("../../../assets/zapret2/lists/list-exclude.txt");

/// Reads user-managed exclude domains separately from merged runtime lists
/// so game-fix exclude presets never become permanently sticky.
pub fn read_user_exclude_domains(paths: &AppPaths) -> Vec<String> {
    try_read_user_excludes(paths).unwrap_or_default()
}

pub(crate) fn try_read_user_excludes(paths: &AppPaths) -> ZhubResult<Vec<String>> {
    let read = |path: &Path| -> ZhubResult<Vec<String>> {
        if !path.try_exists()? { return Ok(Vec::new()); }
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
            return Err(ZhubError::Config("Invalid exclusion list".into()));
        }
        let text = std::fs::read_to_string(path)?;
        let mut seen = HashSet::new();
        Ok(text.lines().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('#'))
            .map(str::to_ascii_lowercase).filter(|s| seen.insert(s.clone())).collect())
    };
    let user_path = paths.lists_dir.join(USER_EXCLUDE_FILE);
    if user_path.try_exists()? {
        return read(&user_path);
    }
    // One-time migration from older versions that merged game-fix excludes
    // into zapret-hosts-user-exclude.txt.
    let legacy = read(&paths.lists_dir.join("zapret-hosts-user-exclude.txt"))?;
    if legacy.is_empty() {
        return Ok(Vec::new());
    }
    let fix_excludes: HashSet<String> = builtin_game_fixes()
        .into_iter()
        .flat_map(|f| f.exclude_domains)
        .map(|d| d.trim().to_ascii_lowercase())
        .collect();
    Ok(legacy
        .into_iter()
        .filter(|d| !fix_excludes.contains(&d.trim().to_ascii_lowercase()))
        .collect())
}

fn is_safe_hostlist_domain(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('#')
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Persists only user-owned exclude domains so runtime merges stay reversible.
pub fn write_user_exclude_domains(paths: &AppPaths, domains: &[String]) -> ZhubResult<()> {
    platform::FileChanges::apply(|files| write_user_excludes_in(files, paths, domains))
}

pub(crate) fn write_user_excludes_in(
    files: &mut platform::FileChanges,
    paths: &AppPaths,
    domains: &[String],
) -> ZhubResult<()> {
    paths.ensure_dirs()?;
    let mut seen = HashSet::new();
    let mut clean = Vec::new();
    for raw in domains {
        let trimmed = raw.trim().to_ascii_lowercase();
        if is_safe_hostlist_domain(&trimmed) && seen.insert(trimmed.clone()) {
            clean.push(trimmed);
        }
    }
    let content = if clean.is_empty() {
        String::new()
    } else {
        format!("{}\n", clean.join("\n"))
    };
    files.write(&paths.lists_dir.join(USER_EXCLUDE_FILE), content.as_bytes())
}

fn domain_excluded_by_entry(domain: &str, exclude_entry: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    let e = exclude_entry.trim().to_ascii_lowercase();
    if d.is_empty() || e.is_empty() {
        return false;
    }
    d == e || d.ends_with(&format!(".{e}")) || e.ends_with(&format!(".{d}"))
}

/// Built-in curated Cloudflare + AWS EU/US + Riot EUW + OVH game server CIDRs
/// used when `ipset_mode == "loaded"` before the user downloads Flowseal's full 33k-line list.
const BUILTIN_GAME_CIDRS: &[&str] = &[
    // Cloudflare core
    "104.16.0.0/13",
    "104.24.0.0/14",
    "162.158.0.0/15",
    "172.64.0.0/13",
    "188.114.96.0/20",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    // Amazon AWS EU-Central / EU-West / US-East (LoL #2354, Apex #3265, DBD, Fortnite, EA)
    "3.64.0.0/12",
    "3.120.0.0/13",
    "13.48.0.0/13",
    "18.156.0.0/14",
    "18.184.0.0/15",
    "18.192.0.0/14",
    "35.156.0.0/14",
    "52.28.0.0/14",
    "52.57.0.0/16",
    "54.93.0.0/16",
    // OVH / Hetzner EU game server ranges (FACEIT EU #16544 / CS2 community servers)
    "51.38.0.0/16",
    "51.68.0.0/16",
    "51.75.0.0/16",
    "51.77.0.0/16",
    "51.83.0.0/16",
    "51.89.0.0/16",
    "51.195.0.0/16",
    "135.125.0.0/16",
    "141.94.0.0/16",
    "145.239.0.0/16",
    "162.19.0.0/16",
    // DigitalOcean EU
    "46.101.0.0/16",
    "134.209.0.0/16",
    "138.68.0.0/16",
    "159.65.0.0/16",
    "164.90.0.0/16",
    "165.22.0.0/16",
    "178.62.0.0/16",
    "188.166.0.0/16",
];

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Curated community Game Fix presets from `Flowseal/zapret-discord-youtube` and `bol-van/zapret2`.
pub fn builtin_game_fixes() -> Vec<GameFixPreset> {
    vec![
        GameFixPreset {
            id: "discord_stream_fix".to_string(),
            name: "Discord — голос и демонстрация экрана (Go Live)".to_string(),
            games: "Discord Voice, Go Live, Screen Share, WebRTC".to_string(),
            kind: "bypass".to_string(),
            source: "Community RU · Discord UDP / STUN / DTLS".to_string(),
            summary: "Включайте, если в Discord работает чат или голос, но демонстрация экрана (демка) бесконечно грузится или зависает на чёрном экране. Расширяет обработку медиа-доменов и UDP-портов Discord/STUN.".to_string(),
            anticheat_note: "Отключите «Высокий приоритет пакетов QoS» в настройках Discord → Голос и видео, если стрим всё ещё обрывается.".to_string(),
            recommended_game_filter: None,
            recommended_udp_ports: None,
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: None,
            domains: vec![
                "discord.com".to_string(),
                "discord.gg".to_string(),
                "discord.media".to_string(),
                "discordapp.com".to_string(),
                "discordapp.net".to_string(),
                "discordcdn.com".to_string(),
                "router.discordapp.net".to_string(),
                "media.discordapp.net".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "162.159.128.0/20".to_string(),
                "162.159.192.0/18".to_string(),
                "104.16.0.0/13".to_string(),
                "172.64.0.0/13".to_string(),
                "188.114.96.0/20".to_string(),
            ],
        },
        GameFixPreset {
            id: "faceit_eu_bypass".to_string(),
            name: "FACEIT и CS2 (европейские серверы)".to_string(),
            games: "FACEIT, CS2 (серверы Нидерландов, Германии, Финляндии, Франции)".to_string(),
            kind: "bypass".to_string(),
            source: "Flowseal #16544 · #18422 · #19018".to_string(),
            summary: "Включайте, если CS2 не пускает в найденный матч FACEIT, бесконечно крутит «Подключение к серверу» или выкидывает по таймауту. Пропускает игровой UDP-трафик европейских серверов через рабочий обход.".to_string(),
            #[cfg(windows)]
            anticheat_note: "Античит FACEIT AC может конфликтовать со стандартным драйвером WinDivert. Если античит выдаст ошибку запуска — используйте скрытый драйвер windivert-hide или временно отключайте Zapret на время матча.".to_string(),
            #[cfg(not(windows))]
            anticheat_note: "На Linux обход работает через nfqws2 и очередь NFQUEUE в nftables без сторонних ядерных драйверов. Если сервер не отвечает, проверьте статус zhub-daemon.service и режим «Все IP».".to_string(),
            recommended_game_filter: Some("udp".to_string()),
            recommended_udp_ports: Some("88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535".to_string()),
            recommended_ipset_mode: Some("any".to_string()),
            recommended_udp_fake: Some("quic_initial_4pda_to.bin".to_string()),
            domains: vec![
                "faceit.com".to_string(),
                "api.faceit.com".to_string(),
                "cdn-frontend.faceit-cdn.net".to_string(),
                "faceit-cdn.net".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "51.38.0.0/16".to_string(),
                "51.68.0.0/16".to_string(),
                "51.75.0.0/16".to_string(),
                "51.77.0.0/16".to_string(),
                "51.83.0.0/16".to_string(),
                "51.89.0.0/16".to_string(),
                "51.195.0.0/16".to_string(),
                "141.94.0.0/16".to_string(),
                "145.239.0.0/16".to_string(),
                "162.19.0.0/16".to_string(),
            ],
        },
        GameFixPreset {
            id: "faceit_steam_exclude".to_string(),
            name: "FACEIT / CS2 / Steam — прямой трафик без Zapret".to_string(),
            games: "CS2, Steam, FACEIT (если игра уже открывается сама)".to_string(),
            kind: "exclude".to_string(),
            source: "Flowseal README · #10378".to_string(),
            summary: "Если CS2, Steam и FACEIT у вас и так работают без обхода — включите это исключение. Zapret полностью перестанет трогать их трафик и пустит игру напрямую, чтобы ложные DPI-пакеты не добавляли лишний пинг и потери пакетов.".to_string(),
            anticheat_note: "Не изменяет пакеты игры — оптимально для минимального стабильного пинга, когда провайдер не блокирует игровые серверы напрямую.".to_string(),
            recommended_game_filter: Some("disabled".to_string()),
            recommended_udp_ports: None,
            recommended_ipset_mode: Some("none".to_string()),
            recommended_udp_fake: None,
            domains: vec![],
            exclude_domains: vec![
                "steampowered.com".to_string(),
                "steamcommunity.com".to_string(),
                "steamstatic.com".to_string(),
                "steamcontent.com".to_string(),
                "steamusercontent.com".to_string(),
                "valve.net".to_string(),
                "valvesoftware.com".to_string(),
                "faceit.com".to_string(),
                "faceit-cdn.net".to_string(),
            ],
            cidrs: vec![],
        },
        GameFixPreset {
            id: "cloudflare_aws_games".to_string(),
            name: "Apex Legends, Battlefield, EA App, DBD, PUBG".to_string(),
            games: "Apex Legends, EA App, Battlefield, Dead by Daylight, PUBG".to_string(),
            kind: "bypass".to_string(),
            source: "Flowseal #3265 · #1911 · #5976".to_string(),
            summary: "Если не открывается EA App, вылетает ошибка подключения к серверам EA/Apex/DBD или игра зависает на входе. Добавляет в обход игровые адреса Cloudflare и Amazon AWS.".to_string(),
            anticheat_note: "Если после заставки Easy Anti-Cheat в Apex висит чёрный экран, обновите базу IP в дополнительных настройках и попробуйте ALT6, ALT11 или EXP.".to_string(),
            recommended_game_filter: Some("all".to_string()),
            recommended_udp_ports: Some("1024-65535".to_string()),
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: Some("ACTIVE_GAME_UDP.bin".to_string()),
            domains: vec![
                "ea.com".to_string(),
                "origin.com".to_string(),
                "electronicarts.com".to_string(),
                "playapex.com".to_string(),
                "apexlegends.com".to_string(),
                "battlefield.com".to_string(),
                "pubg.com".to_string(),
                "krafton.com".to_string(),
                "deadbydaylight.com".to_string(),
                "bhvrdbd.com".to_string(),
                "easy.ac".to_string(),
                "cloudflare.com".to_string(),
                "cloudflare.net".to_string(),
                "cloudflare-ech.com".to_string(),
                "cloudfront.net".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "104.16.0.0/13".to_string(),
                "104.24.0.0/14".to_string(),
                "172.64.0.0/13".to_string(),
                "3.64.0.0/12".to_string(),
                "18.184.0.0/15".to_string(),
                "52.28.0.0/14".to_string(),
            ],
        },
        GameFixPreset {
            id: "league_riot_fix".to_string(),
            name: "League of Legends — вход в клиент и лобби EUW".to_string(),
            games: "League of Legends, Riot Client".to_string(),
            kind: "bypass".to_string(),
            source: "Flowseal #2354 (419 комм.)".to_string(),
            summary: "Если Riot Client бесконечно грузится, не пускает в аккаунт или не открывается лобби и чат League of Legends на EUW.".to_string(),
            anticheat_note: "Можно включать вместе с «Valorant (Мимо Zapret)»: вход Riot Client пойдёт через обход, а матчи Valorant напрямую.".to_string(),
            recommended_game_filter: Some("tcp".to_string()),
            recommended_udp_ports: None,
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: None,
            domains: vec![
                "auth.riotgames.com".to_string(),
                "entitlements.auth.riotgames.com".to_string(),
                "clientconfig.rpg.riotgames.com".to_string(),
                "leagueoflegends.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "3.64.0.0/12".to_string(),
                "3.120.0.0/13".to_string(),
                "18.184.0.0/15".to_string(),
                "52.28.0.0/14".to_string(),
            ],
        },
        GameFixPreset {
            id: "valorant_lowping".to_string(),
            name: "Valorant — прямой трафик без Zapret".to_string(),
            games: "Valorant, Riot Direct (если игра уже запускается сама)".to_string(),
            kind: "exclude".to_string(),
            source: "Flowseal #10378 · Riot Direct".to_string(),
            summary: "Если Valorant уже работает сам, но в матче скачет пинг или пропадают пакеты. Пускает трафик Valorant напрямую мимо Zapret.".to_string(),
            #[cfg(windows)]
            anticheat_note: "Vanguard и Riot Direct не любят дублирующиеся UDP-пакеты: с этим режимом Zapret не трогает матч.".to_string(),
            #[cfg(not(windows))]
            anticheat_note: "Исключает домены из очереди nfqws2 / nftables, чтобы дублирующиеся UDP-пакеты не влияли на пинг и стабильность игрового соединения.".to_string(),
            recommended_game_filter: Some("disabled".to_string()),
            recommended_udp_ports: None,
            recommended_ipset_mode: None,
            recommended_udp_fake: None,
            domains: vec![],
            exclude_domains: vec![
                "riotgames.com".to_string(),
                "riotcdn.net".to_string(),
                "playvalorant.com".to_string(),
                "pvp.net".to_string(),
                "rgpub.io".to_string(),
            ],
            cidrs: vec![],
        },
        GameFixPreset {
            id: "roblox_bypass".to_string(),
            name: "Roblox — сайт, аватарки и игровые серверы".to_string(),
            games: "Roblox (сайт, скины, аватарки, игровые миры)".to_string(),
            kind: "bypass".to_string(),
            source: "Flowseal #6795 (307 комм.)".to_string(),
            summary: "Если в Roblox не открывается сайт, не грузятся скины и аватарки или выкидывает при входе в игру.".to_string(),
            #[cfg(windows)]
            anticheat_note: "Если сайт открылся, а картинки всё ещё пустые, включите защищённый DNS (DoH) в Windows или браузере.".to_string(),
            #[cfg(not(windows))]
            anticheat_note: "Если сайт открылся, а картинки всё ещё пустые, включите защищённый DNS (DoH/DoT) в systemd-resolved, NetworkManager или браузере.".to_string(),
            recommended_game_filter: Some("all".to_string()),
            recommended_udp_ports: Some("1024-65535".to_string()),
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: Some("stun.bin".to_string()),
            domains: vec![
                "roblox.com".to_string(),
                "rbx.com".to_string(),
                "rbxcdn.com".to_string(),
                "setup.rbxcdn.com".to_string(),
                "tr.rbxcdn.com".to_string(),
                "apis.roblox.com".to_string(),
                "assetdelivery.roblox.com".to_string(),
                "clientsettings.roblox.com".to_string(),
                "economy.roblox.com".to_string(),
                "games.roblox.com".to_string(),
                "presence.roblox.com".to_string(),
                "realtime-signalr.roblox.com".to_string(),
                "thumbnails.roblox.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "128.116.0.0/17".to_string(),
            ],
        },
        GameFixPreset {
            id: "discord_voice_fix".to_string(),
            name: "Discord Голос — обход «Подключение к RTC» и 5000 мс".to_string(),
            games: "Discord (голосовые каналы, звонки, демонстрация экрана)".to_string(),
            kind: "bypass".to_string(),
            source: "Flowseal #12487 · .service/hosts".to_string(),
            summary: "Если текст в Discord работает, а голосовой канал зависает на «Подключение к RTC», пинг 5000 мс или не грузится стрим.".to_string(),
            anticheat_note: "Если голос всё равно не подключается, смените UDP-пакет Discord кнопкой рядом (STUN или QUIC 4PDA).".to_string(),
            recommended_game_filter: None,
            recommended_udp_ports: None,
            recommended_ipset_mode: None,
            recommended_udp_fake: Some("stun.bin".to_string()),
            domains: vec![
                "discord.com".to_string(),
                "gateway.discord.gg".to_string(),
                "discord.media".to_string(),
                "finland.discord.media".to_string(),
                "rotterdam.discord.media".to_string(),
                "warsaw.discord.media".to_string(),
                "stockholm.discord.media".to_string(),
                "frankfurt.discord.media".to_string(),
                "discordapp.net".to_string(),
                "discordcdn.com".to_string(),
                "media.discordapp.net".to_string(),
                "images-ext-1.discordapp.net".to_string(),
                "images-ext-2.discordapp.net".to_string(),
                "updates.discord.com".to_string(),
                "dl.discordapp.net".to_string(),
                "dl2.discordapp.net".to_string(),
                "stable.dl2.discordapp.net".to_string(),
                "ptb.dl2.discordapp.net".to_string(),
                "canary.dl2.discordapp.net".to_string(),
                "discordactivities.com".to_string(),
                "discordpartygames.com".to_string(),
                "discordsays.com".to_string(),
                "discord-attachments-uploads-prd.storage.googleapis.com".to_string(),
                "discord-api.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![],
        },
        GameFixPreset {
            id: "warframe_dbd_ubisoft".to_string(),
            name: "Warframe, Ubisoft Connect, Fortnite, Tarkov".to_string(),
            games: "Warframe, Ubisoft Connect, Fortnite, Epic Games, Escape from Tarkov".to_string(),
            kind: "bypass".to_string(),
            source: "Flowseal #5976 (249 комм.)".to_string(),
            summary: "Если не удаётся войти в Ubisoft Connect, Epic Games, Fortnite, Warframe или Tarkov, либо зависает проверка обновлений.".to_string(),
            anticheat_note: "BattlEye и Easy Anti-Cheat работают штатно. Если не пускает в рейд, оставьте режим «База игровых IP» вместо «Все IP».".to_string(),
            recommended_game_filter: Some("all".to_string()),
            recommended_udp_ports: Some("1024-65535".to_string()),
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: Some("ACTIVE_GAME_UDP.bin".to_string()),
            domains: vec![
                "warframe.com".to_string(),
                "warframe.market".to_string(),
                "digitalextremes.com".to_string(),
                "ubisoft.com".to_string(),
                "ubisoftconnect.com".to_string(),
                "uplay.com".to_string(),
                "ubi.com".to_string(),
                "fortnite.com".to_string(),
                "epicgames.com".to_string(),
                "epicgames.dev".to_string(),
                "unrealengine.com".to_string(),
                "escapefromtarkov.com".to_string(),
                "battlestategames.com".to_string(),
                "battleye.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![],
        },
        GameFixPreset {
            id: "cloudflare_16kb_universal".to_string(),
            name: "Cloudflare, AWS, Hetzner — обход обрыва на 16 КБ".to_string(),
            games: "Cloudflare, AWS, Hetzner, DigitalOcean, OVH, CurseForge, NexusMods".to_string(),
            kind: "bypass".to_string(),
            source: "bol-van #1502 · #1806 · ТСПУ 16 КБ".to_string(),
            summary: "Если сайты, лаунчеры или загрузчики модов зависают и сбрасываются после ~16–20 КБ загрузки из-за фильтрации ТСПУ по Cloudflare/AWS/Hetzner.".to_string(),
            anticheat_note: "Лучше всего работает со стратегиями FakedDisorder (BadSeq), PadEncap + Multisplit (MD5), ALT7 или ALT14. Если браузер всё равно зависает — включите DoH (Google DNS).".to_string(),
            recommended_game_filter: Some("tcp".to_string()),
            recommended_udp_ports: None,
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: None,
            domains: vec![
                "cloudflare.com".to_string(),
                "cloudflare.net".to_string(),
                "cloudflare-ech.com".to_string(),
                "cloudflare-dns.com".to_string(),
                "cloudflareclient.com".to_string(),
                "cloudflareinsights.com".to_string(),
                "workers.dev".to_string(),
                "pages.dev".to_string(),
                "r2.dev".to_string(),
                "cloudfront.net".to_string(),
                "amazonaws.com".to_string(),
                "fastly.net".to_string(),
                "curseforge.com".to_string(),
                "nexusmods.com".to_string(),
                "modrinth.com".to_string(),
                "overwolf.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "104.16.0.0/13".to_string(),
                "104.24.0.0/14".to_string(),
                "162.158.0.0/15".to_string(),
                "172.64.0.0/13".to_string(),
                "188.114.96.0/20".to_string(),
                "198.41.128.0/17".to_string(),
                "65.108.0.0/15".to_string(),
                "95.216.0.0/15".to_string(),
                "135.181.0.0/16".to_string(),
                "116.202.0.0/15".to_string(),
                "46.101.0.0/16".to_string(),
                "134.209.0.0/16".to_string(),
                "138.68.0.0/16".to_string(),
                "164.90.0.0/16".to_string(),
                "188.166.0.0/16".to_string(),
            ],
        },
        GameFixPreset {
            id: "battlenet_blizzard_fix".to_string(),
            name: "Battle.net — Overwatch 2, Diablo IV, WoW, Call of Duty".to_string(),
            games: "Battle.net, Overwatch 2, Diablo IV, World of Warcraft, CoD, Hearthstone".to_string(),
            kind: "bypass".to_string(),
            source: "Community RU · Battle.net / Akamai".to_string(),
            summary: "Если Battle.net бесконечно крутит авторизацию, не грузит обновления/магазин или выкидывает из матчей Blizzard EU.".to_string(),
            anticheat_note: "Затрагивает домены авторизации и европейские подсети Blizzard. Региональные ограничения аккаунта на стороне Blizzard обходятся только через VPN/Combined.".to_string(),
            recommended_game_filter: Some("all".to_string()),
            recommended_udp_ports: Some("1024-65535".to_string()),
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: Some("ACTIVE_GAME_UDP.bin".to_string()),
            domains: vec![
                "battle.net".to_string(),
                "eu.battle.net".to_string(),
                "eu.actual.battle.net".to_string(),
                "us.actual.battle.net".to_string(),
                "blizzard.com".to_string(),
                "blz-contentstack.com".to_string(),
                "cdn.blz-contentstack.com".to_string(),
                "blzddist1-a.akamaihd.net".to_string(),
                "activision.com".to_string(),
                "callofduty.com".to_string(),
                "demonware.net".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "185.60.112.0/22".to_string(),
                "137.221.104.0/21".to_string(),
                "37.244.28.0/22".to_string(),
                "37.244.54.0/23".to_string(),
            ],
        },
        GameFixPreset {
            id: "rockstar_gta_fix".to_string(),
            name: "Rockstar Games — GTA Online, RDR2 Online, Social Club".to_string(),
            games: "Rockstar Games Launcher, GTA Online, Red Dead Online, Social Club".to_string(),
            kind: "bypass".to_string(),
            source: "Community RU · Rockstar / AWS".to_string(),
            summary: "Если Rockstar Launcher переходит в автономный режим, не пускает в Social Club или обрывает сессию GTA Online / RDR Online.".to_string(),
            anticheat_note: "BattlEye в GTA Online работает штатно. Если Social Club всё равно выдаёт ошибку 1000.50 — переключитесь на стратегию с badseq (ALT4, ALT14 или FakedDisorder).".to_string(),
            recommended_game_filter: Some("all".to_string()),
            recommended_udp_ports: Some("1024-65535".to_string()),
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: Some("stun.bin".to_string()),
            domains: vec![
                "rockstargames.com".to_string(),
                "socialclub.rockstargames.com".to_string(),
                "prod.ros.rockstargames.com".to_string(),
                "prod.cloud.rockstargames.com".to_string(),
                "patches.rockstargames.com".to_string(),
                "gamedownloads.rockstargames.com".to_string(),
                "media-rockstargames-com.akamaized.net".to_string(),
                "videos-rockstargames-com.akamaized.net".to_string(),
                "take2games.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "192.81.240.0/21".to_string(),
                "104.255.104.0/22".to_string(),
            ],
        },
        GameFixPreset {
            id: "helldivers_poe2_rust_fix".to_string(),
            name: "Helldivers 2, Path of Exile 2, Rust, кооператив Photon".to_string(),
            games: "Helldivers 2, Path of Exile 2, Rust, Lethal Company, Phasmophobia, R.E.P.O.".to_string(),
            kind: "bypass".to_string(),
            source: "Community RU · PSN / GGG / Photon / EAC".to_string(),
            summary: "Если Helldivers 2 не соединяется с серверами, Path of Exile 2 сбрасывает вход, Rust не грузит список серверов или выкидывает кооператив на Photon Engine.".to_string(),
            anticheat_note: "Easy Anti-Cheat и nProtect GameGuard работают штатно. Для стабильных кооп-лобби Photon держите включённой базу игровых IP (loaded).".to_string(),
            recommended_game_filter: Some("all".to_string()),
            recommended_udp_ports: Some("1024-65535".to_string()),
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: Some("ACTIVE_GAME_UDP.bin".to_string()),
            domains: vec![
                "helldivers2.com".to_string(),
                "arrowheadgs.com".to_string(),
                "playstation.com".to_string(),
                "playstation.net".to_string(),
                "sonyentertainmentnetwork.com".to_string(),
                "pathofexile.com".to_string(),
                "pathofexile2.com".to_string(),
                "web.poecdn.com".to_string(),
                "facepunch.com".to_string(),
                "rust.facepunch.com".to_string(),
                "easy.ac".to_string(),
                "easyanticheat.net".to_string(),
                "photonengine.io".to_string(),
                "photonengine.com".to_string(),
                "exitgames.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "3.64.0.0/12".to_string(),
                "18.184.0.0/15".to_string(),
                "18.192.0.0/14".to_string(),
                "52.28.0.0/14".to_string(),
                "54.93.0.0/16".to_string(),
            ],
        },
        GameFixPreset {
            id: "minecraft_mods_fix".to_string(),
            name: "Minecraft, Hypixel, Modrinth, CurseForge".to_string(),
            games: "Minecraft (скины/сессии), Hypixel, Modrinth, CurseForge".to_string(),
            kind: "bypass".to_string(),
            source: "Community RU · Mojang / Cloudflare".to_string(),
            summary: "Если не грузятся скины и авторизация Mojang, не скачиваются сборки с Modrinth/CurseForge (обрыв на 16 КБ) или не пускает на Hypixel/Minehut.".to_string(),
            anticheat_note: "Добавляет домены сессий Mojang, CDN сборок модов и базовые подсети Cloudflare.".to_string(),
            recommended_game_filter: Some("tcp".to_string()),
            recommended_udp_ports: None,
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: None,
            domains: vec![
                "minecraft.net".to_string(),
                "textures.minecraft.net".to_string(),
                "resources.download.minecraft.net".to_string(),
                "mojang.com".to_string(),
                "sessionserver.mojang.com".to_string(),
                "api.mojang.com".to_string(),
                "launchermeta.mojang.com".to_string(),
                "piston-meta.mojang.com".to_string(),
                "piston-data.mojang.com".to_string(),
                "minecraftservices.com".to_string(),
                "api.minecraftservices.com".to_string(),
                "xboxlive.com".to_string(),
                "modrinth.com".to_string(),
                "api.modrinth.com".to_string(),
                "cdn.modrinth.com".to_string(),
                "curseforge.com".to_string(),
                "edge.forgecdn.net".to_string(),
                "mediafilez.forgecdn.net".to_string(),
                "hypixel.net".to_string(),
                "minehut.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "104.16.0.0/13".to_string(),
                "172.64.0.0/13".to_string(),
            ],
        },
        GameFixPreset {
            id: "streaming_media_ai_fix".to_string(),
            name: "Twitch CDN, SoundCloud, Steam Community, Figma, Notion".to_string(),
            games: "Twitch CDN, SoundCloud, Spotify CDN, Steam Workshop, Patreon, Figma, Notion".to_string(),
            kind: "bypass".to_string(),
            source: "Community RU · Fastly / Cloudflare CDN".to_string(),
            summary: "Если видео Twitch буферизирует при уже доступном 1080p, не грузятся треки SoundCloud, Steam Мастерская, Patreon, Figma или Notion.".to_string(),
            anticheat_note: "Zapret снимает DPI-замедление и обрывы CDN. Для возврата самого пункта 1080p в России используйте блок «Twitch 1080p» выше.".to_string(),
            recommended_game_filter: None,
            recommended_udp_ports: None,
            recommended_ipset_mode: Some("loaded".to_string()),
            recommended_udp_fake: None,
            domains: vec![
                "twitch.tv".to_string(),
                "gql.twitch.tv".to_string(),
                "ttvnw.net".to_string(),
                "usher.ttvnw.net".to_string(),
                "jtvnw.net".to_string(),
                "twitchcdn.net".to_string(),
                "live-video.net".to_string(),
                "soundcloud.com".to_string(),
                "sndcdn.com".to_string(),
                "spotify.com".to_string(),
                "scdn.co".to_string(),
                "spotifycdn.com".to_string(),
                "steamcommunity.com".to_string(),
                "steamusercontent.com".to_string(),
                "patreon.com".to_string(),
                "patreonusercontent.com".to_string(),
                "figma.com".to_string(),
                "notion.so".to_string(),
                "canva.com".to_string(),
                "medium.com".to_string(),
                "openai.com".to_string(),
                "chatgpt.com".to_string(),
                "claude.ai".to_string(),
                "anthropic.com".to_string(),
            ],
            exclude_domains: vec![],
            cidrs: vec![
                "151.101.0.0/16".to_string(),
                "104.16.0.0/13".to_string(),
                "172.64.0.0/13".to_string(),
            ],
        },
    ]
}

pub fn game_profile_spec(profile: &str) -> Option<(u32, &'static str)> {
    match profile.trim().to_ascii_lowercase().as_str() {
        "gv1" => Some((4, "stun.bin")),
        "gv2" => Some((6, "quic_initial_4pda_to.bin")),
        "gv3" => Some((8, "quic_initial_dbankcloud_ru.bin")),
        "gv4" => Some((10, "quic_initial_lemana_pro.bin")),
        "xtreme" => Some((12, "quic_initial_4pda_to.bin")),
        _ => None,
    }
}

pub async fn probe_youtube_cdn(
    engine: &str,
    zapret_active: bool,
    active_strategy: &str,
) -> GameTestReport {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .connect_timeout(Duration::from_secs(4))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let (web, ytimg, api, manifest, jnn, signaler) = tokio::join!(
        probe_https_target(&client, "yt_web", "YouTube", "YouTube Web", "https://www.youtube.com/generate_204"),
        probe_https_target(&client, "yt_img", "YouTube CDN", "i.ytimg.com", "https://i.ytimg.com/generate_204"),
        probe_https_target(&client, "yt_api", "YouTube API", "youtubei.googleapis.com", "https://youtubei.googleapis.com/"),
        probe_https_target(&client, "yt_manifest", "YouTube Video", "manifest.googlevideo.com", "https://manifest.googlevideo.com/"),
        probe_https_target(&client, "yt_jnn", "YouTube API", "jnn-pa.googleapis.com", "https://jnn-pa.googleapis.com/"),
        probe_https_target(&client, "yt_signaler", "YouTube API", "signaler-pa.youtube.com", "https://signaler-pa.youtube.com/"),
    );

    let items = vec![web, ytimg, api, manifest, jnn, signaler];
    let ok_count = items.iter().filter(|i| i.ok).count() as u32;
    let total_count = items.len() as u32;
    GameTestReport {
        tested_at: now_unix_secs(),
        engine: engine.to_string(),
        zapret_active,
        active_strategy: active_strategy.to_string(),
        game_filter_mode: String::new(),
        ipset_mode: String::new(),
        active_game_udp_fake: String::new(),
        winws2_log_ok: None,
        winws2_profiles: None,
        ok_count,
        total_count,
        items,
    }
}

/// Validates a comma-separated port/range specification such as `"1024-65535"` or
/// `"88,1024-2407,2409-4499"`. Rejects empty strings, inverted ranges, and non-numeric chars.
pub fn validate_port_spec(spec: &str) -> ZhubResult<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(ZhubError::validation(
            "ports",
            "Port range must be a non-empty comma-separated list of ports/ranges (1-65535)",
        ));
    }
    let mut cleaned = Vec::new();
    for part in trimmed.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            return Err(ZhubError::validation("ports", "Empty port entry in range"));
        }
        if let Some((a, b)) = tok.split_once('-') {
            let start: u16 = a.trim().parse().map_err(|_| {
                ZhubError::validation("ports", format!("Invalid port start: {tok:?}"))
            })?;
            let end: u16 = b.trim().parse().map_err(|_| {
                ZhubError::validation("ports", format!("Invalid port end: {tok:?}"))
            })?;
            if start == 0 || end == 0 || start > end {
                return Err(ZhubError::validation(
                    "ports",
                    format!("Invalid port range: {tok:?}"),
                ));
            }
            cleaned.push(format!("{start}-{end}"));
        } else {
            let p: u16 = tok
                .parse()
                .map_err(|_| ZhubError::validation("ports", format!("Invalid port: {tok:?}")))?;
            if p == 0 {
                return Err(ZhubError::validation("ports", "Port 0 is not valid"));
            }
            cleaned.push(p.to_string());
        }
    }
    Ok(cleaned.join(","))
}

pub fn validate_fake_filename(name: &str) -> ZhubResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || !trimmed.ends_with(".bin")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(ZhubError::validation(
            "fake",
            format!("Invalid fake payload filename: {name:?}"),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn is_valid_cidr_or_ip(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        let Ok(addr) = addr_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
            return false;
        };
        match addr {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(_) => prefix <= 128,
        }
    } else {
        trimmed.parse::<IpAddr>().is_ok()
    }
}

pub fn resolve_game_filter_ports(settings: &GameSettings) -> (String, String, String) {
    let tcp_range = validate_port_spec(&settings.game_filter_tcp_ports)
        .unwrap_or_else(|_| "1024-65535".to_string());
    let udp_range = validate_port_spec(&settings.game_filter_udp_ports)
        .unwrap_or_else(|_| "1024-65535".to_string());
    let mut udp_range = if matches!(settings.game_filter_mode.as_str(), "udp" | "all") {
        udp_range
    } else {
        String::new()
    };
    for ip in &settings.custom_game_ips {
        let port = settings.server_ports.get(ip).copied().unwrap_or(27015);
        if port == 0 || udp_range.split(',').any(|s| {
            let (lo, hi) = s.split_once('-').unwrap_or((s, s));
            lo.parse::<u16>().is_ok_and(|v| v <= port) && hi.parse::<u16>().is_ok_and(|v| v >= port)
        }) { continue; }
        if !udp_range.is_empty() { udp_range.push(','); }
        udp_range.push_str(&port.to_string());
    }
    if !udp_range.is_empty() {
        return if matches!(settings.game_filter_mode.as_str(), "all" | "tcp") {
            (tcp_range.clone(), udp_range, tcp_range)
        } else {
            ("12".into(), udp_range.clone(), udp_range)
        };
    }
    if settings.game_filter_mode == "tcp" {
        (tcp_range.clone(), "12".into(), tcp_range)
    } else {
        ("12".into(), "12".into(), "12".into())
    }
}

pub fn resolve_youtube_ws_vars(mode: &str, lua_prefix: &str) -> (String, String) {
    let (actions, extra) = match mode {
        "ws-disorder" => (
            "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero",
            "",
        ),
        "ws-disorder2" => (
            "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
            "",
        ),
        "ws-fake" => (
            "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
            " --blob=gz:0x00000000",
        ),
        _ => return (String::new(), String::new()),
    };
    let options = format!(
        "--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@\"{lua_prefix}wssize-retry.lua\"{extra}"
    );
    let profile = format!(
        "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --lua-desync=wssize_first_retry --lua-desync=wssize_fixer:wsize=1:scale=1 --payload=tls_client_hello {actions} --new"
    );
    (options, profile)
}

/// Lists all regular `.bin` fake payloads in `fake_dir` (sorted, `ACTIVE_*` placed first).
pub fn list_available_fakes(fake_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(fake_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".bin") {
            out.push(name.to_string());
        }
    }
    out.sort_by(|a, b| {
        let a_act = a.starts_with("ACTIVE_");
        let b_act = b.starts_with("ACTIVE_");
        match (a_act, b_act) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.cmp(b),
        }
    });
    out
}

pub fn normalize_ip_or_cidr(raw: &str) -> ZhubResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("ip", "IP or CIDR cannot be empty"));
    }
    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        let addr = addr_str.trim().parse::<IpAddr>().map_err(|_| {
            ZhubError::validation("ip", format!("Invalid IP address in CIDR: {trimmed:?}"))
        })?;
        let prefix = prefix_str.trim().parse::<u8>().map_err(|_| {
            ZhubError::validation("ip", format!("Invalid CIDR prefix length: {trimmed:?}"))
        })?;
        let max_prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(ZhubError::validation(
                "ip",
                format!("CIDR prefix /{prefix} exceeds /{max_prefix}"),
            ));
        }
        return Ok(format!("{addr}/{prefix}"));
    }
    let addr = trimmed.parse::<IpAddr>().map_err(|_| {
        ZhubError::validation("ip", format!("Invalid IP address or CIDR: {trimmed:?}"))
    })?;
    Ok(match addr {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    })
}

/// Parses a CS2/FACEIT console connect string or raw `host[:port]` input such as
/// `connect 51.38.1.2:27015; password abc`, `51.38.1.2:27015`, `[2001:db8::1]:27015`,
/// or `eu.faceit.com`. Defaults port to `27015` when omitted.
pub fn parse_game_server_address(raw: &str) -> ZhubResult<(String, u16)> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err(ZhubError::validation(
            "address",
            "Server address cannot be empty",
        ));
    }

    // Strip leading "connect " (case-insensitive)
    if s.as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"connect"))
    {
        let rest = &s[7..];
        if rest.starts_with(char::is_whitespace) {
            s = rest.trim_start();
        }
    }

    // Strip trailing "; password ..." / "; ..." console command tail
    if let Some((before_semi, _)) = s.split_once(';') {
        s = before_semi.trim();
    }

    // Trim surrounding quotes and whitespace
    s = s.trim().trim_matches(|c| c == '"' || c == '\'').trim();

    // If trailing arguments remain after whitespace (e.g. "51.38.1.2:27015 password abc"), take first token
    if let Some(first_tok) = s.split_whitespace().next() {
        s = first_tok.trim_matches(|c| c == '"' || c == '\'');
    }

    if s.is_empty() || s.len() > 260 {
        return Err(ZhubError::validation(
            "address",
            "Server address is empty or too long",
        ));
    }

    const FORBIDDEN: &[char] = &[
        '`', '$', '|', '&', '<', '>', '\\', '/', '\0', '\r', '\n', '\t', ' ',
    ];
    if s.chars().any(|c| c.is_control() || FORBIDDEN.contains(&c)) {
        return Err(ZhubError::validation(
            "address",
            "Server address contains forbidden characters",
        ));
    }

    const DEFAULT_GAME_PORT: u16 = 27015;

    let (host, port) = if let Some(after_open) = s.strip_prefix('[') {
        let Some((ipv6_part, tail)) = after_open.split_once(']') else {
            return Err(ZhubError::validation(
                "address",
                "Unclosed '[' in IPv6 server address",
            ));
        };
        let ip = ipv6_part.parse::<std::net::Ipv6Addr>().map_err(|_| {
            ZhubError::validation("address", format!("Invalid IPv6 address: {ipv6_part:?}"))
        })?;
        let port = if tail.is_empty() {
            DEFAULT_GAME_PORT
        } else if let Some(port_str) = tail.strip_prefix(':') {
            let p: u16 = port_str.parse().map_err(|_| {
                ZhubError::validation("address", format!("Invalid port: {port_str:?}"))
            })?;
            if p == 0 {
                return Err(ZhubError::validation("address", "Port 0 is not allowed"));
            }
            p
        } else {
            return Err(ZhubError::validation(
                "address",
                format!("Unexpected trailing characters after ']': {tail:?}"),
            ));
        };
        (ip.to_string(), port)
    } else if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        (v6.to_string(), DEFAULT_GAME_PORT)
    } else if let Some((h, p_str)) = s.rsplit_once(':') {
        let p: u16 = p_str
            .parse()
            .map_err(|_| ZhubError::validation("address", format!("Invalid port: {p_str:?}")))?;
        if p == 0 {
            return Err(ZhubError::validation("address", "Port 0 is not allowed"));
        }
        (h.to_string(), p)
    } else {
        (s.to_string(), DEFAULT_GAME_PORT)
    };

    if host.is_empty() || host.len() > 253 {
        return Err(ZhubError::validation("address", "Invalid server hostname"));
    }

    if host.parse::<IpAddr>().is_err() {
        let valid_host = !host.starts_with('.')
            && !host.ends_with('.')
            && !host.starts_with('-')
            && !host.ends_with('-')
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
        if !valid_host {
            return Err(ZhubError::validation(
                "address",
                format!("Invalid server hostname or IP: {host:?}"),
            ));
        }
    }

    Ok((host, port))
}

fn copy_fake_if_selected(
    files: &mut platform::FileChanges,
    fake_dir: &Path,
    selected: &str,
    active_target: &str,
) -> ZhubResult<()> {
    let safe_name = validate_fake_filename(selected)?;
    if safe_name.eq_ignore_ascii_case(active_target) {
        if let Some(default_bytes) = crate::catalog::read_fake_bin(active_target) {
            files.write(&fake_dir.join(active_target), default_bytes)?;
        }
        return Ok(());
    }
    let src = fake_dir.join(&safe_name);
    if !src.is_file() {
        return Ok(());
    }
    let bytes = std::fs::read(&src)?;
    if bytes.is_empty() || bytes.len() > 65_536 {
        return Err(ZhubError::validation(
            "fake",
            format!("Fake payload {safe_name} has invalid size"),
        ));
    }
    files.write(&fake_dir.join(active_target), &bytes)?;
    Ok(())
}

/// Applies all `GameSettings` + enabled community Game Fix profiles to `lists/` and `fake/` on disk.
/// Returns the number of CIDR entries currently loaded in `ipset-all.txt` (0 for `any`/`none`).
pub fn apply_game_settings_to_disk(
    paths: &AppPaths,
    settings: &GameSettings,
    user_custom_domains: &[String],
    user_exclude_domains: &[String],
) -> ZhubResult<u32> {
    platform::FileChanges::apply(|files| {
        apply_game_settings_in(files, paths, settings, user_custom_domains, user_exclude_domains)
    })
}

pub(crate) fn apply_game_settings_in(
    files: &mut platform::FileChanges,
    paths: &AppPaths,
    settings: &GameSettings,
    user_custom_domains: &[String],
    user_exclude_domains: &[String],
) -> ZhubResult<u32> {
    paths.ensure_dirs()?;
    crate::catalog::install_zapret2_assets(
        &paths.lua_dir,
        &paths.lists_dir,
        &paths.fake_dir,
        files,
    )?;

    let catalog = builtin_game_fixes();
    let enabled_set: HashSet<&str> = settings.enabled_fixes.iter().map(|s| s.as_str()).collect();

    let mut merged_domains: Vec<String> = user_custom_domains.to_vec();
    let mut merged_excludes: Vec<String> = user_exclude_domains.to_vec();
    let mut fix_cidrs: Vec<String> = Vec::new();

    let both_riot_active =
        enabled_set.contains("league_riot_fix") && enabled_set.contains("valorant_lowping");

    for fix in &catalog {
        if !enabled_set.contains(fix.id.as_str()) {
            continue;
        }
        merged_domains.extend(fix.domains.iter().cloned());
        for excl in &fix.exclude_domains {
            // Avoid excluding broad `riotgames.com` when LoL login bypass is enabled alongside Valorant direct.
            if both_riot_active && fix.id == "valorant_lowping" && excl == "riotgames.com" {
                continue;
            }
            merged_excludes.push(excl.clone());
        }
        fix_cidrs.extend(fix.cidrs.iter().cloned());
    }

    // Deduplicate domains while preserving order
    let dedup = |items: Vec<String>| -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for item in items {
            let trimmed = item.trim().to_ascii_lowercase();
            if is_safe_hostlist_domain(&trimmed) && seen.insert(trimmed.clone()) {
                out.push(trimmed);
            }
        }
        out
    };

    let merged_excludes = dedup(merged_excludes);
    let mut merged_domains = dedup(merged_domains);
    merged_domains.retain(|d| !merged_excludes.iter().any(|e| d == e || d.ends_with(&format!(".{e}"))));

    // Keep both Zapret v1 (zapret-hosts-user*.txt) and Zapret 2 Flowseal (list-*-user.txt) synced
    platform::write_hostlists_in(files, paths, &merged_domains, &merged_excludes)?;

    let z2_general = if merged_domains.is_empty() {
        format!("{LIST_PLACEHOLDER_DOMAIN}\n")
    } else {
        format!("{}\n", merged_domains.join("\n"))
    };
    let z2_exclude = if merged_excludes.is_empty() {
        format!("{LIST_PLACEHOLDER_DOMAIN}\n")
    } else {
        format!("{}\n", merged_excludes.join("\n"))
    };
    files.write(
        &paths.lists_dir.join("list-general-user.txt"),
        z2_general.as_bytes(),
    )?;
    files.write(
        &paths.lists_dir.join("list-exclude-user.txt"),
        z2_exclude.as_bytes(),
    )?;

    // Filter stock list-exclude.txt so built-in exclusions (e.g. riotgames.com,
    // epicgames.com, minecraft.net, xboxlive.com, twitch.tv, steamcommunity.com)
    // never silently override an explicitly enabled bypass fix.
    for (name, stock) in [
        ("list-exclude.txt", STOCK_ZAPRET2_LIST_EXCLUDE),
        ("list-exclude-classic.txt", include_str!("../../../assets/flowseal-v1/lists/list-exclude.txt")),
    ] {
        let entries = stock.lines().map(str::trim).filter(|entry| {
            !entry.is_empty() && !merged_domains.iter().any(|dom| domain_excluded_by_entry(dom, entry))
        }).collect::<Vec<_>>();
        let body = format!("{}\n", entries.join("\n"));
        files.write(&paths.lists_dir.join(name), body.as_bytes())?;
    }

    // Write ipset-exclude-user.txt from custom_game_exclude_ips (placeholder only when empty)
    let ipset_exclude_user = paths.lists_dir.join("ipset-exclude-user.txt");
    let mut excl_seen = HashSet::new();
    let mut excl_lines = Vec::new();
    for raw in &settings.custom_game_exclude_ips {
        let c = raw.trim();
        if is_valid_cidr_or_ip(c) && excl_seen.insert(c.to_string()) {
            excl_lines.push(c.to_string());
        }
    }
    let excl_body = if excl_lines.is_empty() {
        IPSET_NONE_PLACEHOLDER.to_string()
    } else {
        format!("{}\n", excl_lines.join("\n"))
    };
    files.write(&ipset_exclude_user, excl_body.as_bytes())?;

    // Write ipset-all.txt strictly per Flowseal semantics:
    // - "none"   -> single TEST-NET-3 placeholder 203.0.113.113/32 (matches nothing real)
    // - "any"    -> empty file (winws2 treats empty --ipset as match-all)
    // - "loaded" -> downloaded Flowseal ipset-service.txt (or built-in game CIDRs) + active fix CIDRs + custom_game_ips
    let ipset_all_path = paths.lists_dir.join("ipset-all.txt");
    let loaded_count: u32 = match settings.ipset_mode.as_str() {
        "any" => {
            files.write(&ipset_all_path, b"")?;
            0
        }
        "loaded" => {
            let mut seen = HashSet::new();
            let mut lines = Vec::new();
            let cached_service_path = paths.lists_dir.join("ipset-service.txt");
            if cached_service_path.is_file() {
                if let Ok(text) = std::fs::read_to_string(&cached_service_path) {
                    for raw in text.lines() {
                        let line = raw.trim();
                        if !line.is_empty()
                            && !line.starts_with('#')
                            && is_valid_cidr_or_ip(line)
                            && seen.insert(line.to_string())
                        {
                            lines.push(line.to_string());
                        }
                    }
                }
            }
            if lines.is_empty() {
                for &cidr in BUILTIN_GAME_CIDRS {
                    if seen.insert(cidr.to_string()) {
                        lines.push(cidr.to_string());
                    }
                }
            }
            for cidr in fix_cidrs.into_iter().chain(settings.custom_game_ips.iter().cloned()) {
                let c = cidr.trim().to_string();
                if is_valid_cidr_or_ip(&c) && seen.insert(c.clone()) {
                    lines.push(c);
                }
            }
            let count = lines.len() as u32;
            let body = format!("{}\n", lines.join("\n"));
            files.write(&ipset_all_path, body.as_bytes())?;
            count
        }
        _ => {
            files.write(&ipset_all_path, IPSET_NONE_PLACEHOLDER.as_bytes())?;
            0
        }
    };

    // Sync selected UDP fake binaries
    copy_fake_if_selected(
        files,
        &paths.fake_dir,
        &settings.active_game_udp_fake,
        "ACTIVE_GAME_UDP.bin",
    )?;
    copy_fake_if_selected(
        files,
        &paths.fake_dir,
        &settings.active_discord_udp_fake,
        "ACTIVE_DISCORD_UDP.bin",
    )?;

    Ok(loaded_count)
}

/// Downloads Flowseal's latest `.service/ipset-service.txt` (Cloudflare/AWS/DO/OVH/Game CIDRs),
/// validates every line as a legal IPv4/IPv6 CIDR, caches it to `lists/ipset-service.txt`,
/// and returns the validated CIDR count.
pub async fn download_flowseal_ipset(paths: &AppPaths) -> ZhubResult<u32> {
    paths.ensure_dirs()?;
    let client = crate::updater::build_github_client(20)?;

    let resp = client
        .get(FLOWSEAL_IPSET_URL)
        .send()
        .await
        .map_err(|e| ZhubError::Network(format!("Failed to download Flowseal IPSet: {e}")))?;

    if !resp.status().is_success() {
        return Err(ZhubError::Network(format!(
            "Flowseal IPSet download returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let bytes =
        crate::updater::read_bounded_bytes(resp, MAX_IPSET_DOWNLOAD_BYTES, "Flowseal IPSet")
            .await?;

    let text = String::from_utf8(bytes)
        .map_err(|_| ZhubError::validation("ipset", "IPSet list is not valid UTF-8"))?;

    let mut seen = HashSet::new();
    let mut valid_lines = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_valid_cidr_or_ip(line) && seen.insert(line.to_string()) {
            valid_lines.push(line.to_string());
        }
    }

    if valid_lines.len() < 10 {
        return Err(ZhubError::validation(
            "ipset",
            format!(
                "Downloaded IPSet contained too few valid CIDR entries ({})",
                valid_lines.len()
            ),
        ));
    }

    let count = valid_lines.len() as u32;
    let body = format!("{}\n", valid_lines.join("\n"));
    platform::atomic_write_bytes(
        &paths.lists_dir.join("ipset-service.txt"),
        body.as_bytes(),
        false,
    )?;

    Ok(count)
}

fn inspect_winws2_log(paths: &AppPaths) -> (Option<bool>, Option<u32>) {
    let log_name = if cfg!(windows) {
        "winws2.log"
    } else {
        "nfqws2.log"
    };
    let log_path = paths.data_dir.join(log_name);
    let Ok(text) = std::fs::read_to_string(&log_path) else {
        return (None, None);
    };
    let lower = text.to_ascii_lowercase();
    let has_capture = lower.contains("capture is started")
        || lower.contains("lua v5")
        || lower.contains("opening netfilter")
        || lower.contains("desync profile")
        || lower.contains("lua_init")
        || lower.contains("qnum");
    let has_error =
        lower.contains("error:") || (lower.contains("blobs.lua:") && lower.contains("failed"));
    let profiles = text.lines().find_map(|line| {
        let l = line.trim();
        let rest = l.strip_prefix("we have ")?;
        let num_str = rest.split_whitespace().next()?;
        num_str.parse::<u32>().ok()
    });
    (Some(has_capture && !has_error), profiles)
}

async fn probe_https_target(
    client: &reqwest::Client,
    id: &str,
    group: &str,
    label: &str,
    url: &str,
) -> GameProbeItem {
    let start = Instant::now();
    match client.get(url).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
            // HTTP status describes the resource, not network reachability.
            GameProbeItem {
                id: id.to_string(),
                group: group.to_string(),
                label: label.to_string(),
                target: url.to_string(),
                kind: "https".to_string(),
                ok: true,
                status: Some(status),
                ms,
                failure_stage: String::new(),
                detail: format!("HTTP {status}"),
            }
        }
        Err(err) => {
            let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            let stage = if err.is_timeout() {
                "timeout"
            } else if lower.contains("dns") || lower.contains("resolve") {
                "dns"
            } else if lower.contains("tls") || lower.contains("handshake") || lower.contains("ssl")
            {
                "tls"
            } else if err.is_connect() {
                "tcp"
            } else {
                "network"
            };
            GameProbeItem {
                id: id.to_string(),
                group: group.to_string(),
                label: label.to_string(),
                target: url.to_string(),
                kind: "https".to_string(),
                ok: false,
                status: None,
                ms,
                failure_stage: stage.to_string(),
                detail: msg.chars().take(120).collect(),
            }
        }
    }
}

/// Sends a real RFC 5389 STUN Binding Request over UDP and checks for a valid Binding Response.
async fn probe_udp_stun_target(
    id: &str,
    group: &str,
    label: &str,
    host_port: &str,
) -> GameProbeItem {
    let start = Instant::now();
    // Minimal 20-byte RFC 5389 STUN Binding Request (type 0x0001, length 0, magic cookie 0x2112A442)
    let req: [u8; 20] = [
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 0x5A, 0x48, 0x55, 0x42, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07, 0x08,
    ];

    let res = tokio::time::timeout(Duration::from_secs(4), async {
        let sock = UdpSocket::bind("0.0.0.0:0").await?;
        sock.connect(host_port).await?;
        sock.send(&req).await?;
        let mut buf = [0u8; 256];
        let n = sock.recv(&mut buf).await?;
        if n >= 20 && buf[0] == 0x01 && buf[1] == 0x01 && buf[4..8] == [0x21, 0x12, 0xA4, 0x42] {
            Ok::<usize, std::io::Error>(n)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unexpected UDP reply ({n} bytes)"),
            ))
        }
    })
    .await;

    let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
    match res {
        Ok(Ok(n)) => GameProbeItem {
            id: id.to_string(),
            group: group.to_string(),
            label: label.to_string(),
            target: host_port.to_string(),
            kind: "udp_stun".to_string(),
            ok: true,
            status: None,
            ms,
            failure_stage: String::new(),
            detail: format!("UDP STUN ok ({n}B)"),
        },
        Ok(Err(err)) => GameProbeItem {
            id: id.to_string(),
            group: group.to_string(),
            label: label.to_string(),
            target: host_port.to_string(),
            kind: "udp_stun".to_string(),
            ok: false,
            status: None,
            ms,
            failure_stage: "udp".to_string(),
            detail: err.to_string().chars().take(120).collect(),
        },
        Err(_) => GameProbeItem {
            id: id.to_string(),
            group: group.to_string(),
            label: label.to_string(),
            target: host_port.to_string(),
            kind: "udp_stun".to_string(),
            ok: false,
            status: None,
            ms,
            failure_stage: "timeout".to_string(),
            detail: "UDP STUN timeout (4s)".to_string(),
        },
    }
}

const A2S_INFO_REQUEST: &[u8] = b"\xFF\xFF\xFF\xFFTSource Engine Query\0";

/// Parses a Valve Source Engine A2S_INFO challenge response (`0xFF 0xFF 0xFF 0xFF 0x41 <4-byte challenge>`).
pub fn parse_a2s_challenge(packet: &[u8]) -> Option<[u8; 4]> {
    if packet.len() >= 9 && &packet[0..4] == b"\xFF\xFF\xFF\xFF" && packet[4] == 0x41 {
        Some([packet[5], packet[6], packet[7], packet[8]])
    } else {
        None
    }
}

/// Parses a Valve Source Engine A2S_INFO response (`0xFF 0xFF 0xFF 0xFF 0x49 <proto> <name>\0<map>\0...`)
/// returning `(server_name, server_map)`.
pub fn parse_a2s_info_response(packet: &[u8]) -> Option<(String, String)> {
    if packet.len() < 8 || &packet[0..4] != b"\xFF\xFF\xFF\xFF" || packet[4] != 0x49 {
        return None;
    }
    let body = &packet[6..];
    let name_end = body.iter().position(|&b| b == 0)?;
    let server_name = String::from_utf8_lossy(&body[..name_end]).trim().to_string();
    let rest = &body[name_end + 1..];
    let map_end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let server_map = String::from_utf8_lossy(&rest[..map_end]).trim().to_string();
    Some((server_name, server_map))
}

async fn probe_udp_a2s(
    addr: SocketAddr,
) -> (bool, Option<u32>, String, Option<String>, Option<String>) {
    let start = Instant::now();
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };

    let res = tokio::time::timeout(Duration::from_secs(3), async {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        sock.send(A2S_INFO_REQUEST).await?;
        let mut buf = [0u8; 1400];
        let mut n = sock.recv(&mut buf).await?;

        // Handle 4-byte challenge handshake (0x41 'A') used by CS2/Source servers
        if let Some(challenge) = parse_a2s_challenge(&buf[..n]) {
            let mut req_with_challenge = Vec::with_capacity(A2S_INFO_REQUEST.len() + 4);
            req_with_challenge.extend_from_slice(A2S_INFO_REQUEST);
            req_with_challenge.extend_from_slice(&challenge);
            sock.send(&req_with_challenge).await?;
            n = sock.recv(&mut buf).await?;
        }

        let payload = buf[..n].to_vec();
        Ok::<Vec<u8>, std::io::Error>(payload)
    })
    .await;

    let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
    match res {
        Ok(Ok(bytes)) => {
            if let Some((name, map)) = parse_a2s_info_response(&bytes) {
                let detail = if !name.is_empty() && !map.is_empty() {
                    format!("A2S_INFO: {name} ({map})")
                } else {
                    format!("A2S_INFO OK ({}B)", bytes.len())
                };
                (
                    true,
                    Some(ms),
                    detail,
                    if name.is_empty() { None } else { Some(name) },
                    if map.is_empty() { None } else { Some(map) },
                )
            } else {
                (
                    true,
                    Some(ms),
                    format!("UDP reply ({} bytes)", bytes.len()),
                    None,
                    None,
                )
            }
        }
        Ok(Err(err)) => (
            false,
            Some(ms),
            err.to_string().chars().take(120).collect(),
            None,
            None,
        ),
        Err(_) => (false, None, "UDP timeout (3s)".to_string(), None, None),
    }
}

async fn probe_tcp_port(addr: SocketAddr) -> (bool, Option<u32>, String) {
    let start = Instant::now();
    match tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => {
            let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
            (true, Some(ms), format!("TCP connected ({ms} ms)"))
        }
        Ok(Err(err)) => {
            let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
            (false, Some(ms), err.to_string().chars().take(120).collect())
        }
        Err(_) => (false, None, "TCP timeout (2.5s)".to_string()),
    }
}

/// Probes a user-provided game server address (`connect ip:port; password ...` or `host[:port]`)
/// with both a real Valve Source Engine A2S_INFO UDP query and a TCP connect check in parallel.
pub async fn probe_custom_game_server(raw: &str) -> ZhubResult<CustomServerProbeResult> {
    let (host, port) = parse_game_server_address(raw)?;

    let lookup_res = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host.clone(), port)),
    )
    .await;

    let resolved: Option<SocketAddr> = match lookup_res {
        Ok(Ok(addrs)) => {
            let list: Vec<SocketAddr> = addrs.collect();
            list.iter()
                .find(|a| a.is_ipv4())
                .or_else(|| list.first())
                .copied()
        }
        Ok(Err(err)) => {
            return Ok(CustomServerProbeResult {
                input: raw.to_string(),
                host,
                resolved_ip: None,
                port,
                udp_ok: false,
                udp_ms: None,
                udp_detail: format!("DNS resolve failed: {err}"),
                server_name: None,
                server_map: None,
                tcp_ok: false,
                tcp_ms: None,
                tcp_detail: "DNS resolve failed".to_string(),
                suggested_cidr: None,
            });
        }
        Err(_) => {
            return Ok(CustomServerProbeResult {
                input: raw.to_string(),
                host,
                resolved_ip: None,
                port,
                udp_ok: false,
                udp_ms: None,
                udp_detail: "DNS resolve timeout (3s)".to_string(),
                server_name: None,
                server_map: None,
                tcp_ok: false,
                tcp_ms: None,
                tcp_detail: "DNS resolve timeout".to_string(),
                suggested_cidr: None,
            });
        }
    };

    let Some(sock_addr) = resolved else {
        return Ok(CustomServerProbeResult {
            input: raw.to_string(),
            host,
            resolved_ip: None,
            port,
            udp_ok: false,
            udp_ms: None,
            udp_detail: "No IP addresses resolved".to_string(),
            server_name: None,
            server_map: None,
            tcp_ok: false,
            tcp_ms: None,
            tcp_detail: "No IP addresses resolved".to_string(),
            suggested_cidr: None,
        });
    };

    let ip = sock_addr.ip();
    let suggested_cidr = Some(match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    });

    let ((udp_ok, udp_ms, udp_detail, server_name, server_map), (tcp_ok, tcp_ms, tcp_detail)) =
        tokio::join!(probe_udp_a2s(sock_addr), probe_tcp_port(sock_addr));

    Ok(CustomServerProbeResult {
        input: raw.to_string(),
        host,
        resolved_ip: Some(ip.to_string()),
        port,
        udp_ok,
        udp_ms,
        udp_detail,
        server_name,
        server_map,
        tcp_ok,
        tcp_ms,
        tcp_detail,
        suggested_cidr,
    })
}

/// Runs real parallel connectivity checks across FACEIT, Steam/CS2, Discord Voice UDP,
/// Cloudflare, Riot/LoL EUW TCP 2099, Roblox, EA, Epic, Ubisoft, and Warframe.
pub async fn probe_game_endpoints(
    paths: &AppPaths,
    engine: &str,
    zapret_active: bool,
    active_strategy: &str,
    settings: &GameSettings,
) -> GameTestReport {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .connect_timeout(Duration::from_secs(4))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    // Battle.net redirects through an OAuth loop without a signed-in browser.
    let battle = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6)).build().unwrap_or_else(|_| client.clone());
    let (
        faceit_web,
        faceit_api,
        steam_store,
        discord_gw,
        discord_stun,
        cf_web,
        cf_stun,
        riot_auth,
        lol_euw_2099,
        roblox_web,
        roblox_cdn,
        ea_web,
        epic_web,
        ubisoft_web,
        warframe_web,
        battlenet_web,
        rockstar_web,
        poe2_web,
        minecraft_modrinth,
        twitch_web,
        twitch_usher,
        twitch_gql,
    ) = tokio::join!(
        probe_https_target(&client, "faceit_web", "FACEIT", "FACEIT Web", "https://www.faceit.com/"),
        probe_https_target(&client, "faceit_api", "FACEIT", "FACEIT API", "https://api.faceit.com/core/v1/games"),
        probe_https_target(&client, "steam_store", "Steam / CS2", "Steam Store", "https://store.steampowered.com/"),
        probe_https_target(&client, "discord_gw", "Discord", "Discord Gateway", "https://gateway.discord.gg/"),
        probe_udp_stun_target("discord_stun", "UDP", "STUN (Google)", "stun.l.google.com:19302"),
        probe_https_target(&client, "cf_web", "Cloudflare", "Cloudflare Edge", "https://www.cloudflare.com/"),
        probe_udp_stun_target("cf_stun", "Cloudflare / UDP", "UDP STUN (Cloudflare)", "stun.cloudflare.com:3478"),
        probe_https_target(&client, "riot_auth", "Riot / LoL", "Riot Auth", "https://auth.riotgames.com/"),
        probe_https_target(&client, "lol_euw_cfg", "Riot / LoL", "LoL Client Config (AWS)", "https://clientconfig.rpg.riotgames.com/"),
        probe_https_target(&client, "roblox_web", "Roblox", "Roblox Web", "https://www.roblox.com/"),
        probe_https_target(&client, "roblox_cdn", "Roblox", "Roblox CDN (tr.rbxcdn)", "https://tr.rbxcdn.com/"),
        probe_https_target(&client, "ea_web", "EA / Apex", "EA / Apex Auth", "https://www.ea.com/"),
        probe_https_target(&client, "epic_web", "Epic / Fortnite", "Epic Games", "https://www.epicgames.com/"),
        probe_https_target(&client, "ubisoft_web", "Ubisoft", "Ubisoft Connect", "https://www.ubisoft.com/"),
        probe_https_target(&client, "warframe_web", "Warframe", "Warframe", "https://www.warframe.com/"),
        probe_https_target(&battle, "battlenet_web", "Battle.net", "Battle.net EU", "https://eu.battle.net/"),
        probe_https_target(&client, "rockstar_web", "Rockstar / GTA", "Rockstar Social Club", "https://socialclub.rockstargames.com/"),
        probe_https_target(&client, "poe2_web", "PoE 2 / Rust", "Path of Exile", "https://www.pathofexile.com/"),
        probe_https_target(&client, "minecraft_modrinth", "Minecraft / Mods", "Modrinth API", "https://api.modrinth.com/v2/tag/loader"),
        probe_https_target(&client, "twitch_web", "Twitch / Media", "Twitch Web", "https://www.twitch.tv/"),
        probe_https_target(&client, "twitch_usher", "Twitch 1080p", "Twitch Playlist (usher)", "https://usher.ttvnw.net/"),
        probe_https_target(&client, "twitch_gql", "Twitch 1080p", "Twitch API (gql)", "https://gql.twitch.tv/"),
    );

    let items = vec![
        faceit_web,
        faceit_api,
        steam_store,
        discord_gw,
        discord_stun,
        cf_web,
        cf_stun,
        riot_auth,
        lol_euw_2099,
        roblox_web,
        roblox_cdn,
        ea_web,
        epic_web,
        ubisoft_web,
        warframe_web,
        battlenet_web,
        rockstar_web,
        poe2_web,
        minecraft_modrinth,
        twitch_web,
        twitch_usher,
        twitch_gql,
    ];

    let ok_count = items.iter().filter(|i| i.ok).count() as u32;
    let total_count = items.len() as u32;
    let (winws2_log_ok, winws2_profiles) = if engine == "zapret2" && zapret_active {
        inspect_winws2_log(paths)
    } else {
        (None, None)
    };

    GameTestReport {
        tested_at: now_unix_secs(),
        engine: engine.to_string(),
        zapret_active,
        active_strategy: active_strategy.to_string(),
        game_filter_mode: settings.game_filter_mode.clone(),
        ipset_mode: settings.ipset_mode.clone(),
        active_game_udp_fake: settings.active_game_udp_fake.clone(),
        winws2_log_ok,
        winws2_profiles,
        ok_count,
        total_count,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_paths(root: &Path) -> AppPaths {
        AppPaths {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            state_file: root.join("config").join("state.json"),
            secrets_file: root.join("config").join("secrets.json"),
            custom_strategies_dir: root.join("config").join("strategies"),
            zapret_dir: root.join("data").join("zapret"),
            zapret2_dir: root.join("data").join("zapret2"),
            lua_dir: root.join("data").join("zapret2").join("lua"),
            lists_dir: root.join("data").join("lists"),
            fake_dir: root.join("data").join("fake"),
            backup_dir: root.join("data").join("backups"),
        }
    }

    #[test]
    fn game_profiles_set_repeats_on_all_strategies() {
        let dir = TempDir::new().unwrap();
        let p = test_paths(dir.path());
        let mut gs = GameSettings {
            enabled_fixes: vec!["faceit_steam_exclude".into(), "valorant_lowping".into()],
            excluded_processes: vec!["test.exe".into()],
            game_filter_mode: "all".into(), ipset_mode: "loaded".into(),
            ..Default::default()
        };
        apply_game_settings_to_disk(&p,&gs,&[],&[]).unwrap();
        #[cfg(windows)]
        let engine = std::env::var_os("ZHUB_TEST_ZAPRET_ROOT").map(std::path::PathBuf::from).map(|d| d.join("zapret2"));
        #[cfg(windows)]
        if let Some(root) = &engine {
            for file in std::fs::read_dir(root.join("lua")).unwrap().flatten() {
                if file.file_name().to_string_lossy().starts_with("zapret-") {
                    std::fs::copy(file.path(),p.lua_dir.join(file.file_name())).unwrap();
                }
            }
        }
        for item in crate::catalog::list_strategies(None).iter().filter(|s| s.engine=="zapret2") {
            let raw = crate::catalog::read_strategy_text(&item.id,None).unwrap();
            for profile in ["gv1","gv2","gv3","gv4","xtreme"] {
                gs.game_profile = profile.into();
                let repeats = game_profile_spec(profile).unwrap().0;
                for win in [true,false] {
                    let args = crate::zapret_config::compile_zapret2_args_with_options(
                        &raw,&p.lua_dir,&p.lists_dir,&p.fake_dir,win,&gs).unwrap();
                    let fake = args.iter().find(|arg|arg.contains("blob=ACTIVE_GAME")).unwrap();
                    assert!(fake.contains(&format!(":repeats={repeats}:")), "{fake}");
                    #[cfg(windows)]
                    if win && profile == "gv1" {
                        let mut args = args;
                        prepend_exclusions(&mut args,&gs).unwrap();
                        assert!(args[0].contains("cs2.exe") && args[0].contains("valorant.exe") && args[0].contains("test.exe"));
                        if let Some(root) = &engine {
                            let launch = || std::process::Command::new(root.join("winws2.exe")).arg("--dry-run")
                                .args(&args).current_dir(&p.fake_dir).env("EXEDIR",&p.fake_dir).output().unwrap();
                            let mut out = launch();
                            if out.status.code() == Some(0xc0000142u32 as i32) {
                                eprintln!("{}: retry after STATUS_DLL_INIT_FAILED",item.name);
                                std::thread::sleep(Duration::from_millis(300));
                                out = launch();
                            }
                            assert!(out.status.success(),"{} {out:?}",item.name);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn validates_port_specs_strictly() {
        assert_eq!(validate_port_spec("1024-65535").unwrap(), "1024-65535");
        assert_eq!(
            validate_port_spec("88, 1024-2407, 2409-4499").unwrap(),
            "88,1024-2407,2409-4499"
        );
        assert!(validate_port_spec("").is_err());
        assert!(validate_port_spec("65535-1024").is_err());
        assert!(validate_port_spec("1024;rm -rf").is_err());
        assert!(validate_port_spec("0").is_err());
    }

    #[test]
    fn validates_cidrs_and_fakes() {
        assert!(is_valid_cidr_or_ip("3.64.0.0/12"));
        assert!(is_valid_cidr_or_ip("1.1.1.1"));
        assert!(is_valid_cidr_or_ip("2606:4700::/32"));
        assert!(!is_valid_cidr_or_ip("3.64.0.0/33"));
        assert!(!is_valid_cidr_or_ip("not-an-ip"));

        assert!(validate_fake_filename("stun.bin").is_ok());
        assert!(validate_fake_filename("quic_initial_4pda_to.bin").is_ok());
        assert!(validate_fake_filename("../evil.bin").is_err());
        assert!(validate_fake_filename("winws2.exe").is_err());
    }

    #[test]
    fn applies_game_settings_and_ipset_modes_cleanly() {
        let tmp = TempDir::new().unwrap();
        let paths = test_paths(tmp.path());

        let mut settings = GameSettings {
            game_filter_mode: "udp".to_string(),
            game_filter_udp_ports: "88,1024-65535".to_string(),
            ipset_mode: "loaded".to_string(),
            active_game_udp_fake: "stun.bin".to_string(),
            enabled_fixes: vec!["faceit_eu_bypass".to_string(), "league_riot_fix".to_string()],
            ..Default::default()
        };

        let count = apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();
        assert!(count >= 25, "expected builtin+fix CIDRs, got {count}");

        let list_general =
            std::fs::read_to_string(paths.lists_dir.join("list-general-user.txt")).unwrap();
        assert!(list_general.contains("faceit.com"));
        assert!(list_general.contains("auth.riotgames.com"));

        let ipset_all = std::fs::read_to_string(paths.lists_dir.join("ipset-all.txt")).unwrap();
        assert!(ipset_all.contains("3.64.0.0/12"));
        assert!(ipset_all.contains("51.38.0.0/16"));

        let active_game_bytes =
            std::fs::read(paths.fake_dir.join("ACTIVE_GAME_UDP.bin")).unwrap();
        let stun_bytes = std::fs::read(paths.fake_dir.join("stun.bin")).unwrap();
        assert_eq!(active_game_bytes, stun_bytes);

        // Switching back to ACTIVE_GAME_UDP.bin must restore original embedded bytes
        let embedded_default =
            crate::catalog::read_fake_bin("ACTIVE_GAME_UDP.bin").expect("embedded default fake");
        assert_ne!(embedded_default, stun_bytes.as_slice());
        settings.active_game_udp_fake = "ACTIVE_GAME_UDP.bin".to_string();
        apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();
        let restored_bytes = std::fs::read(paths.fake_dir.join("ACTIVE_GAME_UDP.bin")).unwrap();
        assert_eq!(restored_bytes.as_slice(), embedded_default);

        // Custom bypass and exclude IPs merge cleanly
        settings.custom_game_ips = vec!["198.51.100.7/32".to_string()];
        settings.custom_game_exclude_ips = vec!["192.0.2.9/32".to_string()];
        apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();
        let ipset_all_custom =
            std::fs::read_to_string(paths.lists_dir.join("ipset-all.txt")).unwrap();
        assert!(ipset_all_custom.contains("198.51.100.7/32"));
        let ipset_excl_custom =
            std::fs::read_to_string(paths.lists_dir.join("ipset-exclude-user.txt")).unwrap();
        assert_eq!(ipset_excl_custom.trim(), "192.0.2.9/32");

        // Clearing custom_game_exclude_ips writes placeholder back
        settings.custom_game_exclude_ips.clear();
        apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();
        let ipset_excl_empty =
            std::fs::read_to_string(paths.lists_dir.join("ipset-exclude-user.txt")).unwrap();
        assert_eq!(ipset_excl_empty.trim(), "203.0.113.113/32");

        // Switching to "any" writes empty ipset-all.txt
        settings.ipset_mode = "any".to_string();
        assert_eq!(apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap(), 0);
        assert_eq!(
            std::fs::read_to_string(paths.lists_dir.join("ipset-all.txt")).unwrap(),
            ""
        );

        // Switching to "none" writes 203.0.113.113/32 placeholder
        settings.ipset_mode = "none".to_string();
        assert_eq!(apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap(), 0);
        assert_eq!(
            std::fs::read_to_string(paths.lists_dir.join("ipset-all.txt"))
                .unwrap()
                .trim(),
            "203.0.113.113/32"
        );
    }

    #[test]
    fn all_flowseal_presets_compile_with_game_filter_and_youtube_ws() {
        let tmp = TempDir::new().unwrap();
        let paths = test_paths(tmp.path());
        crate::catalog::ensure_zapret2_assets_extracted(
            &paths.lua_dir,
            &paths.lists_dir,
            &paths.fake_dir,
        )
        .unwrap();

        let settings = GameSettings {
            game_filter_mode: "all".to_string(),
            game_filter_tcp_ports: "1024-65535".to_string(),
            game_filter_udp_ports:
                "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535".to_string(),
            ipset_mode: "loaded".to_string(),
            youtube_ws_mode: "ws-disorder".to_string(),
            ..Default::default()
        };

        let strategies: Vec<_> = crate::catalog::list_strategies(None)
            .into_iter()
            .filter(|s| s.engine == "zapret2")
            .collect();
        assert_eq!(strategies.len(), 29);

        for s in &strategies {
            let raw = crate::catalog::read_strategy_text(&s.id, None).unwrap();
            let win_args = crate::zapret_config::compile_zapret2_args_with_options(
                &raw,
                &paths.lua_dir,
                &paths.lists_dir,
                &paths.fake_dir,
                true,
                &settings,
            )
            .unwrap_or_else(|e| panic!("Windows compile failed for {}: {e}", s.name));
            assert!(
                win_args.iter().any(|a| a.contains("88,1024-2407")),
                "Expected GameFilter UDP ports in Windows args for {}",
                s.name
            );
            assert!(
                win_args.iter().any(|a| a.contains("wssize-retry.lua")),
                "Expected YouTube WS lua-init in Windows args for {}",
                s.name
            );

            let linux_args = crate::zapret_config::compile_zapret2_args_with_options(
                &raw,
                &paths.lua_dir,
                &paths.lists_dir,
                &paths.fake_dir,
                false,
                &settings,
            )
            .unwrap_or_else(|e| panic!("Linux compile failed for {}: {e}", s.name));
            assert!(
                !linux_args.iter().any(|a| a.starts_with("--wf-")),
                "Linux args must not contain --wf-* flags for {}",
                s.name
            );
        }
    }

    #[test]
    fn parses_game_server_addresses_and_a2s_info_packets() {
        assert_eq!(
            parse_game_server_address("connect 51.38.1.2:27015; password abc").unwrap(),
            ("51.38.1.2".to_string(), 27015)
        );
        assert_eq!(
            parse_game_server_address("  CONNECT \"51.38.1.2:27025\" ; password secret ").unwrap(),
            ("51.38.1.2".to_string(), 27025)
        );
        assert_eq!(
            parse_game_server_address("51.38.1.2").unwrap(),
            ("51.38.1.2".to_string(), 27015)
        );
        assert_eq!(
            parse_game_server_address("[2001:db8::1]:27016").unwrap(),
            ("2001:db8::1".to_string(), 27016)
        );
        assert_eq!(
            parse_game_server_address("eu.faceit.com:27030").unwrap(),
            ("eu.faceit.com".to_string(), 27030)
        );
        assert!(parse_game_server_address("").is_err());
        assert!(parse_game_server_address("51.38.1.2:0").is_err());
        assert!(parse_game_server_address("51.38.1.2:27015|evil").is_err());

        // Challenge packet (0x41)
        let challenge_pkt = b"\xFF\xFF\xFF\xFF\x41\x11\x22\x33\x44";
        assert_eq!(
            parse_a2s_challenge(challenge_pkt),
            Some([0x11, 0x22, 0x33, 0x44])
        );

        // A2S_INFO response packet (0x49)
        let mut info_pkt = Vec::new();
        info_pkt.extend_from_slice(b"\xFF\xFF\xFF\xFF\x49\x11");
        info_pkt.extend_from_slice(b"FACEIT EU Germany #42\0");
        info_pkt.extend_from_slice(b"de_mirage\0");
        info_pkt.extend_from_slice(b"csgo\0Counter-Strike 2\0");
        assert_eq!(
            parse_a2s_info_response(&info_pkt),
            Some((
                "FACEIT EU Germany #42".to_string(),
                "de_mirage".to_string()
            ))
        );
        assert_eq!(parse_a2s_info_response(b"\x00\x01\x02"), None);
    }

    #[test]
    fn faceit_eu_bypass_preset_recommends_ipset_any() {
        let catalog = builtin_game_fixes();
        let faceit = catalog
            .iter()
            .find(|f| f.id == "faceit_eu_bypass")
            .expect("faceit_eu_bypass preset");
        assert_eq!(faceit.recommended_ipset_mode.as_deref(), Some("any"));
        assert_eq!(faceit.recommended_game_filter.as_deref(), Some("udp"));
        assert_eq!(
            faceit.recommended_udp_fake.as_deref(),
            Some("quic_initial_4pda_to.bin")
        );

        #[cfg(not(windows))]
        for fix in &catalog {
            assert!(
                !fix.anticheat_note.contains("WinDivert")
                    && !fix.anticheat_note.contains("windivert-hide")
                    && !fix.anticheat_note.contains("FACEIT AC")
                    && !fix.anticheat_note.contains("Vanguard")
                    && !fix.anticheat_note.contains("в Windows"),
                "Linux anticheat_note for {} leaked Windows-only wording: {}",
                fix.id,
                fix.anticheat_note
            );
        }
    }

    #[test]
    fn inspect_winws2_log_recognizes_linux_and_windows_markers() {
        let tmp = TempDir::new().unwrap();
        let paths = test_paths(tmp.path());
        paths.ensure_dirs().unwrap();

        let log_file = paths.data_dir.join(if cfg!(windows) {
            "winws2.log"
        } else {
            "nfqws2.log"
        });

        assert_eq!(inspect_winws2_log(&paths), (None, None));

        std::fs::write(
            &log_file,
            "opening netfilter queue qnum=200\nwe have 12 desync profiles\n",
        )
        .unwrap();
        assert_eq!(inspect_winws2_log(&paths), (Some(true), Some(12)));

        std::fs::write(
            &log_file,
            "lua_init ok\nERROR: failed to open queue\nwe have 4 desync profiles\n",
        )
        .unwrap();
        assert_eq!(inspect_winws2_log(&paths), (Some(false), Some(4)));
    }

    #[tokio::test]
    #[ignore = "live network and WinDivert/winws2.exe verification on host"]
    async fn live_verify_game_fixes_and_winws2() {
        crate::init_crypto_provider();
        let paths = AppPaths::discover();

        // 1. Baseline without Zapret active
        let base_settings = GameSettings::default();
        let baseline =
            probe_game_endpoints(&paths, "zapret2", false, "none", &base_settings).await;
        println!(
            "=== BASELINE (Zapret OFF): {}/{} OK ===",
            baseline.ok_count, baseline.total_count
        );
        for it in &baseline.items {
            println!(
                "  [{}] {:22} {:24} {}ms ({})",
                if it.ok { "OK" } else { "FAIL" },
                it.group,
                it.label,
                it.ms,
                it.detail
            );
        }

        // 2. Download Flowseal live 33k-line IPSet and apply FACEIT EU + Cloudflare/AWS + LoL + Roblox + Discord Voice fixes
        let dl_cnt = download_flowseal_ipset(&paths)
            .await
            .expect("download Flowseal ipset-service.txt");
        println!("=== DOWNLOADED Flowseal IPSet: {dl_cnt} CIDRs ===");

        let active_settings = GameSettings {
            game_filter_mode: "all".to_string(),
            game_filter_tcp_ports: "1024-65535".to_string(),
            game_filter_udp_ports:
                "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535".to_string(),
            ipset_mode: "loaded".to_string(),
            active_game_udp_fake: "quic_initial_4pda_to.bin".to_string(),
            active_discord_udp_fake: "stun.bin".to_string(),
            youtube_ws_mode: "ws-disorder".to_string(),
            enabled_fixes: vec![
                "faceit_eu_bypass".to_string(),
                "cloudflare_aws_games".to_string(),
                "league_riot_fix".to_string(),
                "roblox_bypass".to_string(),
                "discord_voice_fix".to_string(),
            ],
            ipset_entries_count: dl_cnt,
            ipset_updated_at: Some(now_unix_secs()),
            ..Default::default()
        };

        let applied_cnt = apply_game_settings_to_disk(&paths, &active_settings, &[], &[])
            .expect("apply game settings to disk");
        println!("=== APPLIED ipset-all.txt: {applied_cnt} CIDRs ===");

        // 3. Start real winws2.exe with Flowseal ALT6 + GameFilter + IPSet + YouTube WS
        let strats = crate::catalog::list_strategies(None);
        let alt6 = strats
            .iter()
            .find(|s| s.name == "Flowseal: general (ALT6)")
            .expect("ALT6 preset");
        let raw = crate::catalog::read_strategy_text(&alt6.id, None).expect("read ALT6");

        let mut guard =
            platform::start_zapret2_process_with_settings(&paths, &raw, &active_settings)
                .expect("start winws2.exe with GameFilter + IPSet + YouTube WS");
        tokio::time::sleep(Duration::from_millis(1200)).await;

        let report = probe_game_endpoints(
            &paths,
            "zapret2",
            true,
            &alt6.name,
            &active_settings,
        )
        .await;

        // Cleanly stop winws2.exe right after probes finish
        let _ = platform::stop_zapret_process(&mut guard, &paths);

        println!(
            "=== WITH ZAPRET2 + GAME FIXES: {}/{} OK | winws2_log_ok={:?} | profiles={:?} ===",
            report.ok_count, report.total_count, report.winws2_log_ok, report.winws2_profiles
        );
        for it in &report.items {
            println!(
                "  [{}] {:22} {:24} {}ms ({})",
                if it.ok { "OK" } else { "FAIL" },
                it.group,
                it.label,
                it.ms,
                it.detail
            );
        }

        // Restore safe default ipset/game_filter on host after test
        let _ = apply_game_settings_to_disk(&paths, &GameSettings::default(), &[], &[]);

        assert_eq!(
            report.winws2_log_ok,
            Some(true),
            "winws2.log must show clean capture + LuaJIT without errors"
        );
        assert!(
            report.winws2_profiles.unwrap_or(0) >= 10,
            "Expected >=10 profiles with YouTube WS + GameFilter enabled"
        );
    }

    #[test]
    fn league_and_valorant_coexist_without_excluding_riot_auth() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());

        let settings = GameSettings {
            enabled_fixes: vec![
                "league_riot_fix".to_string(),
                "valorant_lowping".to_string(),
            ],
            ..Default::default()
        };
        apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();

        let general = std::fs::read_to_string(paths.lists_dir.join("list-general-user.txt")).unwrap();
        let exclude = std::fs::read_to_string(paths.lists_dir.join("list-exclude-user.txt")).unwrap();

        assert!(general.lines().any(|l| l == "auth.riotgames.com"));
        assert!(exclude.lines().any(|l| l == "playvalorant.com"));
        assert!(exclude.lines().any(|l| l == "pvp.net"));
        assert!(
            !exclude.lines().any(|l| l == "riotgames.com"),
            "broad riotgames.com must not override LoL login bypass when both Riot fixes are active"
        );
    }

    #[test]
    fn all_builtin_game_fixes_have_unique_ids_and_valid_cidrs() {
        let fixes = builtin_game_fixes();
        assert_eq!(fixes.len(), 15);
        let mut seen = HashSet::new();
        for fix in &fixes {
            assert!(seen.insert(fix.id.as_str()), "duplicate fix id: {}", fix.id);
            assert!(
                !fix.domains.is_empty() || !fix.exclude_domains.is_empty(),
                "fix {} has no domains",
                fix.id
            );
            for cidr in &fix.cidrs {
                assert!(
                    normalize_ip_or_cidr(cidr).is_ok(),
                    "invalid CIDR {cidr} in fix {}",
                    fix.id
                );
            }
        }
    }

    #[test]
    fn bypass_fixes_strip_conflicting_entries_from_list_exclude_and_restore_when_disabled() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());

        let settings = GameSettings {
            enabled_fixes: vec![
                "league_riot_fix".to_string(),
                "minecraft_mods_fix".to_string(),
                "streaming_media_ai_fix".to_string(),
                "warframe_dbd_ubisoft".to_string(),
            ],
            ..Default::default()
        };
        apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();
        let excl = std::fs::read_to_string(paths.lists_dir.join("list-exclude.txt")).unwrap();
        let excl_lines: HashSet<&str> = excl.lines().collect();
        for stripped in [
            "riotgames.com",
            "leagueoflegends.com",
            "minecraft.net",
            "xboxlive.com",
            "twitch.tv",
            "steamcommunity.com",
            "steamusercontent.com",
            "epicgames.com",
            "epicgames.dev",
            "unrealengine.com",
        ] {
            assert!(
                !excl_lines.contains(stripped),
                "{stripped} should be stripped from list-exclude.txt when its fix is enabled"
            );
        }
        assert!(excl_lines.contains("gosuslugi.ru"));
        assert!(excl_lines.contains("sberbank.ru"));

        // A fresh extraction on launch must not reintroduce the exclusion.
        crate::classic::prepare_assets(&paths).unwrap();
        let args = crate::classic::arguments("--hostlist-exclude=%LISTS%list-exclude.txt", &paths, &settings);
        let path = args[0].strip_prefix("--hostlist-exclude=").unwrap();
        let classic = std::fs::read_to_string(path).unwrap();
        assert!(!classic.lines().any(|l| l == "twitch.tv"));
        assert!(classic.lines().any(|l| l == "msi.com"));

        // Disabling fixes restores the full stock list-exclude.txt
        apply_game_settings_to_disk(&paths, &GameSettings::default(), &[], &[]).unwrap();
        assert!(std::fs::read_to_string(path).unwrap().lines().any(|l| l == "twitch.tv"));
        let restored = std::fs::read_to_string(paths.lists_dir.join("list-exclude.txt")).unwrap();
        assert!(restored.lines().any(|l| l == "riotgames.com"));
        assert!(restored.lines().any(|l| l == "minecraft.net"));
        assert!(restored.lines().any(|l| l == "twitch.tv"));
    }

    #[test]
    fn disabling_exclude_fix_does_not_stick_while_manual_excludes_persist() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();

        let manual = vec!["my-manual-direct.example".to_string()];
        write_user_exclude_domains(&paths, &manual).unwrap();

        let enabled_settings = GameSettings {
            enabled_fixes: vec!["faceit_steam_exclude".to_string()],
            ..Default::default()
        };
        let user_excl = read_user_exclude_domains(&paths);
        assert_eq!(user_excl, vec!["my-manual-direct.example"]);
        apply_game_settings_to_disk(&paths, &enabled_settings, &[], &user_excl).unwrap();

        let merged_on =
            std::fs::read_to_string(paths.lists_dir.join("zapret-hosts-user-exclude.txt")).unwrap();
        assert!(merged_on.lines().any(|l| l == "faceit.com"));
        assert!(merged_on.lines().any(|l| l == "my-manual-direct.example"));

        // Re-reading pure user excludes must NOT pull in faceit.com from the runtime merged file
        let user_excl_after = read_user_exclude_domains(&paths);
        assert_eq!(user_excl_after, vec!["my-manual-direct.example"]);

        apply_game_settings_to_disk(&paths, &GameSettings::default(), &[], &user_excl_after)
            .unwrap();
        let merged_off =
            std::fs::read_to_string(paths.lists_dir.join("zapret-hosts-user-exclude.txt")).unwrap();
        assert!(!merged_off.lines().any(|l| l == "faceit.com"));
        assert!(merged_off.lines().any(|l| l == "my-manual-direct.example"));
    }

    #[test]
    fn parse_game_server_address_handles_cyrillic_without_panicking() {
        let _ = parse_game_server_address("сервер:27015");
        let _ = parse_game_server_address("пример.рф");
    }

    #[test]
    fn write_user_exclude_domains_strips_injected_lines_and_comments() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        write_user_exclude_domains(
            &paths,
            &[
                "valid.example".to_string(),
                "bad.example\nevil.example".to_string(),
                "#comment".to_string(),
                "has space.example".to_string(),
            ],
        )
        .unwrap();
        let content = std::fs::read_to_string(paths.lists_dir.join(USER_EXCLUDE_FILE)).unwrap();
        assert_eq!(content, "valid.example\n");
    }
}

pub fn process_names(names: &[String]) -> ZhubResult<Vec<String>> {
    let mut result = Vec::new();
    for raw in names {
        let name = raw.trim().to_ascii_lowercase();
        if result.len() >= 70 || name.len() > 128 || name.len() <= 4 || !name.ends_with(".exe")
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || b" ._-()".contains(&c)) {
            return Err(ZhubError::validation("excluded_processes", "Expected up to 64 executable names, e.g. cs2.exe"));
        }
        if !result.contains(&name) { result.push(name); }
    }
    Ok(result)
}

#[cfg(windows)]
pub(crate) fn process_exclusions(gs: &GameSettings) -> ZhubResult<Vec<String>> {
    let mut names = gs.excluded_processes.clone();
    if gs.enabled_fixes.iter().any(|id| id == "faceit_steam_exclude") {
        names.extend(["cs2.exe","steam.exe","steamwebhelper.exe","faceit.exe"].map(String::from));
    }
    if gs.enabled_fixes.iter().any(|id| id == "valorant_lowping") {
        names.push("valorant-win64-shipping.exe".into());
        names.push("valorant.exe".into());
    }
    process_names(&names)
}

#[cfg(windows)]
pub(crate) fn prepend_exclusions(args: &mut Vec<String>, gs: &GameSettings) -> ZhubResult<()> {
    let names = process_exclusions(gs)?;
    if !names.is_empty() {
        args.splice(0..0, [
            format!("--applist=zhub_skip:{}", names.join(",")),
            "--filter-applist=zhub_skip".into(), "--new".into()
        ]);
    }
    Ok(())
}

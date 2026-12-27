use crate::error::{ZhubError, ZhubResult};
use crate::types::{ServiceCatalogItem, StrategyItem};
use include_dir::{include_dir, Dir};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock};

const DEFAULT_CONFIG_BYTES: &[u8] = include_bytes!("../../../assets/imported/config");
static PRESET_CONFIGS_DIR: Dir<'_> =
    include_dir!("$CARGO_MANIFEST_DIR/../../assets/imported/zapret.cfgs/configurations");
static FAKE_BINS_DIR: Dir<'_> =
    include_dir!("$CARGO_MANIFEST_DIR/../../assets/imported/files/fake");
static ZAPRET_BIN_DIR: Dir<'_> =
    include_dir!("$CARGO_MANIFEST_DIR/../../assets/imported/zapret.cfgs/bin");
static ZAPRET2_PRESETS_DIR: Dir<'_> =
    include_dir!("$CARGO_MANIFEST_DIR/../../assets/zapret2/presets");
static ZAPRET2_LUA_DIR: Dir<'_> =
    include_dir!("$CARGO_MANIFEST_DIR/../../assets/zapret2/lua");
static ZAPRET2_LISTS_DIR: Dir<'_> =
    include_dir!("$CARGO_MANIFEST_DIR/../../assets/zapret2/lists");
static ZAPRET2_FAKE_DIR: Dir<'_> =
    include_dir!("$CARGO_MANIFEST_DIR/../../assets/zapret2/fake");

const ZAPRET2_USER_LIST_FILES: &[&str] = &[
    "list-general-user.txt",
    "list-exclude-user.txt",
    "ipset-exclude-user.txt",
];

const MAX_LIST_FILE_BYTES: u64 = 8 * 1024 * 1024;

static HOSTNAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
        .expect("valid hostname regex")
});

static SAFE_BASENAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$").expect("valid basename regex")
});

static FWTYPE_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^FWTYPE=(\w+)").expect("valid fwtype regex"));

static FWTYPE_REPLACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^FWTYPE=.*$").expect("valid fwtype replace regex"));

struct EmbeddedStrategy {
    id: String,
    name: String,
    original: bool,
    source: &'static str,
    engine: &'static str,
    bytes: &'static [u8],
}

static BUILTIN_STRATEGIES: OnceLock<Vec<EmbeddedStrategy>> = OnceLock::new();
static DISK_CATALOG_CACHE: OnceLock<Vec<ServiceCatalogItem>> = OnceLock::new();

fn sha256_id(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..8])
}

fn zapret2_sha256_id(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let full = hex::encode(digest);
    format!("z2-{}", &full[..12])
}

fn builtin_strategies() -> &'static [EmbeddedStrategy] {
    BUILTIN_STRATEGIES.get_or_init(|| {
        let mut z2_files: Vec<_> = ZAPRET2_PRESETS_DIR.files().collect();
        z2_files.sort_by_key(|f| f.path().to_string_lossy().into_owned());

        let mut v1_files: Vec<_> = PRESET_CONFIGS_DIR.files().collect();
        v1_files.sort_by_key(|f| f.path().to_string_lossy().into_owned());

        let mut items = Vec::with_capacity(z2_files.len() + 1 + v1_files.len());

        // All curated embedded Flowseal 2.0 + bol-van Zapret 2 presets FIRST
        for file in z2_files {
            let Some(stem) = file.path().file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if stem.is_empty() {
                continue;
            }
            let bytes = file.contents();
            let (name, source) = match stem {
                "z2-fakeddisorder" => (
                    "Zapret 2: FakedDisorder (BadSeq)".to_string(),
                    "Zapret 2 (bol-van)",
                ),
                "z2-hostfakesplit-badseq" => (
                    "Zapret 2: HostFakeSplit (BadSeq)".to_string(),
                    "Zapret 2 (bol-van)",
                ),
                "z2-padencap-md5" => (
                    "Zapret 2: PadEncap + Multisplit (MD5)".to_string(),
                    "Zapret 2 (bol-van)",
                ),
                "z2-tspu-hardcore-multidisorder" => (
                    "Zapret 2: TSPU Hardcore (BadSeq + MultiDisorder + TG WS)".to_string(),
                    "ZHub (TSPU Hardcore)",
                ),
                "z2-tspu-autottl-hostfake" => (
                    "Zapret 2: TSPU Universal (AutoTTL + HostFakeSplit + TG WS)".to_string(),
                    "ZHub (TSPU Hardcore)",
                ),
                _ => (format!("Flowseal: {stem}"), "Flowseal 2.0 (zapret2)"),
            };
            items.push(EmbeddedStrategy {
                id: zapret2_sha256_id(bytes),
                name,
                original: false,
                source,
                engine: "zapret2",
                bytes,
            });
        }

        // Classic Zapret v1 presets (original config + 17 curated presets = 18)
        items.push(EmbeddedStrategy {
            id: sha256_id(DEFAULT_CONFIG_BYTES),
            name: "Текущая конфигурация".to_string(),
            original: true,
            source: "Zapret v1",
            engine: "zapret1",
            bytes: DEFAULT_CONFIG_BYTES,
        });

        for file in v1_files {
            let name = file
                .path()
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let bytes = file.contents();
            items.push(EmbeddedStrategy {
                id: sha256_id(bytes),
                name,
                original: false,
                source: "Zapret v1",
                engine: "zapret1",
                bytes,
            });
        }
        // Existing IDs are stable. Only append the six new Windows variants.
        #[cfg(windows)]
        for file in crate::classic::PRESETS.files() {
            let name = file.path().file_stem().unwrap().to_string_lossy().into_owned();
            if !items.iter().any(|s| s.name == name) {
                items.push(EmbeddedStrategy {
                    id: sha256_id(file.contents()), name, original: false,
                    source: "Zapret v1", engine: "zapret1", bytes: file.contents(),
                });
            }
        }
        items
    })
}

fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0')
        && SAFE_BASENAME_RE.is_match(name)
}

pub fn sanitize_hostname(raw: &str) -> Option<String> {
    let mut value = raw.trim().to_string();
    if let Some(stripped) = value.strip_prefix("*.") {
        value = stripped.to_string();
    }
    while value.ends_with('.') {
        value.pop();
    }
    if value.is_empty()
        || value.chars().any(|c| {
            c.is_ascii() && !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        })
    {
        return None;
    }
    if value.parse::<IpAddr>().is_ok() || value.parse::<ipnet::IpNet>().is_ok() {
        return None;
    }
    // IDNA conversion: international names become punycode, ASCII names are
    // lowercased. The regex then enforces the existing hostname shape.
    let value = match url::Host::parse(&value).ok()? {
        url::Host::Domain(domain) => domain,
        _ => return None,
    };
    if value.len() > 253 || !HOSTNAME_RE.is_match(&value) {
        return None;
    }
    Some(value)
}

pub fn parse_domains(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for line in text.lines() {
        let before_comment = line.split('#').next().unwrap_or("");
        if let Some(host) = sanitize_hostname(before_comment) {
            set.insert(host);
        }
    }
    set.into_iter().collect()
}

fn make_service(
    id: &str,
    name: &str,
    domains: &[&str],
    checks: &[&str],
    default_monitor: bool,
    supports_udp: bool,
    supports_cdn: bool,
) -> ServiceCatalogItem {
    ServiceCatalogItem {
        id: id.to_string(),
        name: name.to_string(),
        domains: domains.iter().map(|s| (*s).to_string()).collect(),
        checks: checks.iter().map(|s| (*s).to_string()).collect(),
        source: "built-in".to_string(),
        default_monitor,
        supports_udp,
        supports_cdn,
    }
}

fn default_services() -> Vec<ServiceCatalogItem> {
    vec![
        make_service(
            "youtube",
            "YouTube",
            &[
                "youtube.com",
                "www.youtube.com",
                "m.youtube.com",
                "youtu.be",
                "yt.be",
                "googlevideo.com",
                "manifest.googlevideo.com",
                "ytimg.com",
                "i9.ytimg.com",
                "ggpht.com",
                "yt3.ggpht.com",
                "yt4.ggpht.com",
                "youtube-nocookie.com",
                "youtubei.googleapis.com",
                "youtube.googleapis.com",
                "jnn-pa.googleapis.com",
                "signaler-pa.youtube.com",
                "youtube-ui.l.google.com",
                "wide-youtube.l.google.com",
                "youtubekids.com",
                "gvt1.com",
                "gstatic.com",
                "googleusercontent.com",
            ],
            &[
                "https://www.youtube.com/generate_204",
                "https://i.ytimg.com/generate_204",
            ],
            true,
            true,
            true,
        ),
        make_service(
            "discord",
            "Discord",
            &[
                "discord.com",
                "www.discord.com",
                "discord.gg",
                "gateway.discord.gg",
                "discord.media",
                "discord.app",
                "discord.co",
                "discord.dev",
                "discord.gift",
                "discord.gifts",
                "discord.new",
                "discord.store",
                "discordapp.com",
                "cdn.discordapp.com",
                "discordapp.net",
                "media.discordapp.net",
                "images-ext-1.discordapp.net",
                "discordcdn.com",
                "discordstatus.com",
                "discordactivities.com",
                "discordpartygames.com",
                "discordsays.com",
                "updates.discord.com",
                "dl.discordapp.net",
                "dl2.discordapp.net",
                "stable.dl2.discordapp.net",
                "ptb.dl2.discordapp.net",
                "canary.dl2.discordapp.net",
                "discord-attachments-uploads-prd.storage.googleapis.com",
                "dis.gd",
            ],
            &[
                "https://discord.com/api/v10/gateway",
                "https://cdn.discordapp.com/embed/avatars/0.png",
            ],
            true,
            true,
            false,
        ),
        make_service(
            "steam",
            "Steam",
            &[
                "steampowered.com",
                "store.steampowered.com",
                "steamcommunity.com",
                "steamstatic.com",
                "steamcontent.com",
                "steamusercontent.com",
                "steamserver.net",
                "steamgames.com",
                "steamcdn-a.akamaihd.net",
                "steamcommunity-a.akamaihd.net",
                "steamstore-a.akamaihd.net",
                "steamusercontent-a.akamaihd.net",
                "steamuserimages-a.akamaihd.net",
                "s.team",
                "valvesoftware.com",
            ],
            &[
                "https://store.steampowered.com/",
                "https://steamcommunity.com/",
            ],
            true,
            false,
            false,
        ),
        make_service(
            "google",
            "Google",
            &[
                "google.com",
                "googleapis.com",
                "gstatic.com",
                "googleusercontent.com",
                "1e100.net",
                "gvt1.com",
            ],
            &[
                "https://www.google.com/generate_204",
                "https://www.gstatic.com/generate_204",
            ],
            true,
            false,
            false,
        ),
        make_service(
            "github",
            "GitHub",
            &[
                "github.com",
                "api.github.com",
                "githubusercontent.com",
                "release-assets.githubusercontent.com",
                "objects.githubusercontent.com",
                "githubassets.com",
                "github.io",
            ],
            &["https://github.com/", "https://api.github.com/"],
            true,
            false,
            false,
        ),
        make_service(
            "reddit",
            "Reddit",
            &[
                "reddit.com",
                "www.reddit.com",
                "redd.it",
                "redditstatic.com",
                "redditmedia.com",
            ],
            &[
                "https://www.reddit.com/",
                "https://www.redditstatic.com/",
            ],
            false,
            false,
            false,
        ),
        make_service(
            "twitch",
            "Twitch",
            &[
                "twitch.tv",
                "m.twitch.tv",
                "player.twitch.tv",
                "clips.twitch.tv",
                "ttvnw.net",
                "jtvnw.net",
                "twitchcdn.net",
                "twitchsvc.net",
                "live-video.net",
                "ext-twitch.tv",
            ],
            &["https://www.twitch.tv/", "https://static-cdn.jtvnw.net/"],
            false,
            false,
            false,
        ),
        make_service(
            "spotify",
            "Spotify",
            &[
                "spotify.com",
                "open.spotify.com",
                "scdn.co",
                "pscdn.co",
                "spoti.fi",
                "spotifycdn.com",
                "spotifycdn.net",
                "audio-ak-spotify-com.akamaized.net",
                "audio4-ak-spotify-com.akamaized.net",
            ],
            &["https://open.spotify.com/", "https://api.spotify.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "instagram",
            "Instagram",
            &[
                "instagram.com",
                "www.instagram.com",
                "cdninstagram.com",
                "ig.me",
                "igcdn.com",
                "igtv.com",
            ],
            &["https://www.instagram.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "meta",
            "Meta / Facebook",
            &[
                "facebook.com",
                "www.facebook.com",
                "fb.com",
                "fb.me",
                "fbcdn.net",
                "fbsbx.com",
                "messenger.com",
                "meta.com",
                "whatsapp.com",
                "whatsapp.net",
                "threads.net",
            ],
            &["https://www.facebook.com/", "https://www.meta.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "twitter",
            "Twitter / X",
            &[
                "x.com",
                "twitter.com",
                "twimg.com",
                "t.co",
                "twttr.com",
                "twttr.net",
                "tweetdeck.com",
                "twitpic.com",
                "periscope.tv",
                "pscp.tv",
                "abs.twimg.com",
                "pbs.twimg.com",
            ],
            &["https://x.com/", "https://abs.twimg.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "telegram",
            "Telegram",
            &[
                "telegram.org",
                "web.telegram.org",
                "desktop.telegram.org",
                "core.telegram.org",
                "t.me",
                "telegram.me",
                "telegram.dog",
                "tdesktop.com",
                "telegramusercontent.com",
                "telesco.pe",
            ],
            &["https://telegram.org/", "https://web.telegram.org/"],
            false,
            false,
            false,
        ),
        make_service(
            "openai",
            "OpenAI / ChatGPT",
            &[
                "openai.com",
                "chatgpt.com",
                "api.openai.com",
                "platform.openai.com",
                "oaistatic.com",
                "oaiusercontent.com",
                "sora.com",
            ],
            &["https://chatgpt.com/", "https://api.openai.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "claude",
            "Claude / Anthropic",
            &[
                "claude.ai",
                "anthropic.com",
                "api.anthropic.com",
                "console.anthropic.com",
                "docs.anthropic.com",
                "claudeusercontent.com",
            ],
            &["https://claude.ai/", "https://api.anthropic.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "cloudflare",
            "Cloudflare",
            &[
                "cloudflare.com",
                "cloudflare.net",
                "cloudflare-dns.com",
                "cloudflare-ech.com",
                "cloudflare-quic.com",
                "cloudflare-ipfs.com",
                "cloudflare-warp.com",
                "argotunnel.com",
                "trycloudflare.com",
                "pages.dev",
                "workers.dev",
                "warp.plus",
                "one.one.one",
            ],
            &[
                "https://www.cloudflare.com/cdn-cgi/trace",
                "https://1.1.1.1/",
            ],
            false,
            false,
            false,
        ),
        make_service(
            "rutracker",
            "RuTracker",
            &[
                "rutracker.org",
                "rutracker.net",
                "rutracker.cr",
                "rutracker.nl",
                "rutracker.cc",
                "rutracker.cloud",
                "rutracker.me",
                "rutracker.is",
            ],
            &["https://rutracker.org/"],
            false,
            false,
            false,
        ),
        make_service(
            "netflix",
            "Netflix",
            &[
                "netflix.com",
                "nflxvideo.net",
                "nflximg.net",
                "nflxso.net",
                "nflxext.com",
                "fast.com",
            ],
            &["https://www.netflix.com/", "https://fast.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "soundcloud",
            "SoundCloud",
            &[
                "soundcloud.com",
                "m.soundcloud.com",
                "api.soundcloud.com",
                "stream.soundcloud.com",
                "w.soundcloud.com",
                "sndcdn.com",
            ],
            &["https://soundcloud.com/", "https://sndcdn.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "patreon",
            "Patreon",
            &["patreon.com", "www.patreon.com", "patreonusercontent.com"],
            &["https://www.patreon.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "proton",
            "Proton",
            &[
                "proton.me",
                "protonmail.com",
                "account.proton.me",
                "mail.proton.me",
                "drive.proton.me",
                "protonvpn.com",
                "protonstatus.com",
            ],
            &["https://proton.me/", "https://account.proton.me/"],
            false,
            false,
            false,
        ),
        make_service(
            "apple",
            "Apple",
            &[
                "apple.com",
                "www.apple.com",
                "icloud.com",
                "mzstatic.com",
                "apple-cloudkit.com",
                "cdn-apple.com",
                "itunes.apple.com",
                "apps.apple.com",
            ],
            &["https://www.apple.com/", "https://www.icloud.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "nvidia",
            "NVIDIA",
            &[
                "nvidia.com",
                "www.nvidia.com",
                "developer.nvidia.com",
                "geforce.com",
                "nvidiagrid.net",
                "images.nvidia.com",
                "nvapi.nvidia.com",
            ],
            &["https://www.nvidia.com/", "https://developer.nvidia.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "roblox",
            "Roblox",
            &[
                "roblox.com",
                "www.roblox.com",
                "rbxcdn.com",
                "robloxapi.com",
                "apis.roblox.com",
                "economy.roblox.com",
                "setup.rbxcdn.com",
            ],
            &["https://www.roblox.com/", "https://apis.roblox.com/"],
            false,
            false,
            false,
        ),
        make_service(
            "valorant",
            "Valorant / Riot Games",
            &[
                "playvalorant.com",
                "riotgames.com",
                "auth.riotgames.com",
                "riotcdn.net",
                "pvp.net",
                "leagueoflegends.com",
                "valorantesports.com",
            ],
            &[
                "https://playvalorant.com/",
                "https://www.riotgames.com/",
            ],
            false,
            false,
            false,
        ),
    ]
}

pub(crate) fn is_tracker(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    ["googletagmanager.com", "google-analytics.com", "doubleclick.net",
     "googlesyndication.com", "googleadservices.com", "mc.yandex.ru",
     "mc.yandex.com", "hotjar.com", "static.cloudflareinsights.com",
     "connect.facebook.net", "clarity.ms"].iter().any(|suffix| {
        host == *suffix || host.strip_suffix(suffix).is_some_and(|s| s.ends_with('.'))
    })
}

// Rebuild derived rows before resolving watchlist IDs, including on old configs.
pub(crate) fn sync_user_services(state: &mut crate::types::AppState) {
    state.catalog.retain(|c| c.source != "user-site");
    let mut roots: Vec<_> = state.custom_domains.iter()
        .filter_map(|s| sanitize_hostname(s))
        .map(|s| s.strip_prefix("www.").filter(|h| h.contains('.')).unwrap_or(&s).to_owned())
        .collect();
    for entry in &state.watchlist {
        if let Some(id) = &entry.catalog_id {
            // Removing a Zapret host must not silently discard a watch or pin.
            if let Some(host) = id.strip_prefix("user-").and_then(sanitize_hostname) {
                roots.push(host);
            }
            continue;
        }
        if let Some(h) = url::Url::parse(&entry.url).ok().and_then(|u| sanitize_hostname(u.host_str()?)) {
            roots.push(h.strip_prefix("www.").filter(|s| s.contains('.')).unwrap_or(&h).to_owned());
        }
    }
    roots.sort();
    roots.dedup();
    state.site_hosts.retain(|root, hosts| {
        if !roots.contains(root) { return false; }
        let suffix = format!(".{root}");
        *hosts = hosts.iter().filter_map(|h| sanitize_hostname(h))
            .filter(|h| h.ends_with(&suffix) && !is_tracker(h)).take(12).collect();
        hosts.sort();
        hosts.dedup();
        true
    });
    for root in roots {
        if state.catalog.iter().any(|item| item.domains.contains(&root)) { continue; }
        let name = match root.as_str() {
            "virustotal.com" => "VirusTotal".to_owned(),
            _ => {
                let mut label = root.split('.').next().unwrap_or_default().to_owned();
                if let Some(first) = label.get_mut(..1) { first.make_ascii_uppercase(); }
                label
            }
        };
        let mut domains = vec![root.clone()];
        if root == "virustotal.com" { domains.push("www.virustotal.com".into()); }
        for h in state.site_hosts.get(&root).into_iter().flatten() {
            if !domains.contains(h) { domains.push(h.clone()); }
        }
        let checks = domains.iter().map(|h| format!("https://{h}/")).collect();
        state.catalog.push(ServiceCatalogItem {
            id: format!("user-{root}"), name, domains, checks, source: "user-site".into(),
            default_monitor: false, supports_udp: false, supports_cdn: false,
        });
    }
    let valid = |id: &String| !id.starts_with("user-") || state.catalog.iter().any(|c| &c.id == id);
    state.results.retain(|id, _| valid(id));
    state.monitored_services.retain(valid);
    state.favorite_services.retain(valid);
}

#[test]
fn saved_sites_have_stable_grouped_checks() {
    let mut st = crate::types::AppState {
        catalog: default_services(),
        ..Default::default()
    };
    let count = st.catalog.len();
    st.custom_domains = vec!["www.VirusTotal.com".into(), "virustotal.com".into(), "youtube.com".into()];
    st.site_hosts.insert("virustotal.com".into(), vec!["api.virustotal.com".into(),
        "evilvirustotal.com".into(), "www.googletagmanager.com".into()]);
    sync_user_services(&mut st);
    sync_user_services(&mut st);
    assert_eq!(st.catalog.len(), count + 1);
    let item = st.catalog.last().unwrap();
    assert_eq!(item.name, "VirusTotal");
    assert_eq!(item.domains, ["virustotal.com","www.virustotal.com","api.virustotal.com"]);
    assert_eq!(item.checks.len(), 3);
    st.custom_domains.clear();
    sync_user_services(&mut st);
    assert_eq!(st.catalog.len(), count);
    assert!(st.site_hosts.is_empty());
}

// Expand only interactive site checks. The regular strategy scorer must not depend
// on an API requiring credentials or on every domain in a downloaded routing list.
pub(crate) fn diagnostic_service(domain: &str, primary: &str) -> Option<ServiceCatalogItem> {
    let host = sanitize_hostname(domain)?;
    let mut service = default_services()
        .into_iter()
        .filter_map(|item| {
            let suffix = item.domains.iter()
                .filter(|d| host == **d || host.ends_with(&format!(".{d}")))
                .map(String::len).max().unwrap_or_default();
            let exact = item.checks.iter().any(|u| {
                url::Url::parse(u).ok().is_some_and(|url| url.host_str() == Some(&host))
            });
            let score = if exact { host.len() } else { suffix };
            (score > 0).then_some((score, item))
        })
        .max_by_key(|(score, _)| *score)?.1;
    let extra: &[&str] = match service.id.as_str() {
        "youtube" => &[
            "https://youtube.googleapis.com/$discovery/rest?version=v3",
            "https://youtubei.googleapis.com/generate_204",
            "https://redirector.googlevideo.com/generate_204",
            "https://m.youtube.com/generate_204",
        ],
        "discord" => &["https://discord.com/", "https://discordstatus.com/api/v2/status.json"],
        "steam" => &["https://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/"],
        "google" => &["https://www.googleapis.com/discovery/v1/apis"],
        "github" => &["https://www.githubstatus.com/api/v2/status.json"],
        "reddit" => &["https://www.redditstatus.com/api/v2/status.json"],
        "twitch" => &["https://player.twitch.tv/"],
        "instagram" => &["https://i.instagram.com/"],
        "meta" => &["https://www.messenger.com/", "https://web.whatsapp.com/"],
        "twitter" => &["https://pbs.twimg.com/"],
        "telegram" => &["https://api.telegram.org/", "https://core.telegram.org/", "https://t.me/"],
        "openai" => &["https://status.openai.com/api/v2/status.json"],
        "claude" => &["https://status.claude.com/api/v2/status.json"],
        "cloudflare" => &["https://www.cloudflarestatus.com/api/v2/status.json"],
        "soundcloud" => &["https://api.soundcloud.com/"],
        "proton" => &["https://mail.proton.me/", "https://drive.proton.me/"],
        "apple" => &["https://apps.apple.com/"],
        "roblox" => &["https://status.roblox.com/"],
        _ => &[],
    };
    for url in extra {
        if !service.checks.iter().any(|c| c == url) {
            service.checks.push((*url).to_owned());
        }
    }
    service.checks.retain(|url| url != primary);
    // A site report measures HTTPS reachability, not generic STUN or throughput.
    service.supports_udp = false;
    service.supports_cdn = false;
    Some(service)
}

/// A user can extend the service map by explicitly saving API or media hosts.
/// Never guess hostnames or forward a path, query or credentials to a sibling.
pub(crate) fn site_check_plan(
    domain: &str,
    primary: &str,
    saved: &[String],
) -> Option<ServiceCatalogItem> {
    let host = sanitize_hostname(domain)?;
    let parent = host.strip_prefix("www.").unwrap_or(&host);
    let mut service = diagnostic_service(&host, primary);
    if parent=="epicgames.com" || parent.ends_with(".epicgames.com"){
        let mut item=make_service("epic","Epic Games",&["epicgames.com"],
            &["https://store.epicgames.com/","https://dev.epicgames.com/","https://status.epicgames.com/api/v2/status.json"],false,false,false);
        item.checks.retain(|url|url!=primary);
        service=Some(item);
    }
    if !parent.contains('.') {
        return service;
    }
    let suffix = format!(".{parent}");
    let mut added = 0;
    for name in saved.iter().filter_map(|s| sanitize_hostname(s)) {
        if name == host || !name.ends_with(&suffix) {
            continue;
        }
        let item = service.get_or_insert_with(|| ServiceCatalogItem {
            id: "custom".into(),
            name: parent.to_owned(),
            domains: vec![host.clone()],
            ..Default::default()
        });
        if item.checks.iter().any(|url| {
            url::Url::parse(url).ok().is_some_and(|u| u.host_str() == Some(name.as_str()))
        }) {
            continue;
        }
        item.checks.push(format!("https://{name}/"));
        added += 1;
        // Bound fan-out of an interactive request. Check All covers every saved row.
        if added >= 8 {
            break;
        }
    }
    service
}

fn find_disk_lists_dir() -> Option<PathBuf> {
    let rel = Path::new("assets")
        .join("imported")
        .join("zapret.cfgs")
        .join("lists");
    let mut roots = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..5 {
            if let Some(dir) = cur {
                roots.push(dir.to_path_buf());
                cur = dir.parent();
            } else {
                break;
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let mut cur = Some(cwd.as_path());
        for _ in 0..4 {
            if let Some(dir) = cur {
                roots.push(dir.to_path_buf());
                cur = dir.parent();
            } else {
                break;
            }
        }
    }
    for root in roots {
        let candidate = root.join(&rel);
        if candidate.is_dir() {
            return Some(candidate);
        }
    }
    None
}

fn title_case_key(key: &str) -> String {
    key.split('-')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(chars.as_str());
                    s
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn curated_disk_list_checks(key: &str) -> Option<Vec<String>> {
    let urls: &[&str] = match key {
        "ultimate" => &["https://www.youtube.com/generate_204", "https://discord.com/"],
        "tiktok" => &["https://www.tiktok.com/"],
        "speedtest" => &["https://www.speedtest.net/"],
        "chess" => &["https://www.chess.com/"],
        "rezka" => &["https://rezka.ag/"],
        "nnmclub" => &["https://nnmclub.to/"],
        "russia-blacklist" => &["https://rutracker.org/", "https://www.instagram.com/"],
        _ => return None,
    };
    Some(urls.iter().map(|s| (*s).to_string()).collect())
}

fn load_disk_lists() -> Vec<ServiceCatalogItem> {
    let Some(dir) = find_disk_lists_dir() else {
        return Vec::new();
    };
    let Ok(read_dir) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut paths: Vec<PathBuf> = read_dir
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|path| {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            name.starts_with("list-") && name.ends_with(".txt")
        })
        .collect();
    paths.sort();

    let mut loaded = Vec::new();
    for path in paths {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_LIST_FILE_BYTES {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(key) = stem.strip_prefix("list-") else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let hosts = parse_domains(&text);
        if hosts.is_empty() {
            continue;
        }
        let checks = curated_disk_list_checks(key).unwrap_or_else(|| {
            hosts
                .iter()
                .filter(|h| !h.contains('*') && !h.contains(':'))
                .take(2)
                .map(|h| format!("https://{h}/"))
                .collect()
        });
        loaded.push(ServiceCatalogItem {
            id: key.to_string(),
            name: title_case_key(key),
            domains: hosts,
            checks,
            source: "zapret list".to_string(),
            default_monitor: matches!(key, "youtube" | "discord" | "steam"),
            supports_udp: matches!(key, "youtube" | "discord"),
            supports_cdn: key == "youtube",
        });
    }
    loaded
}

pub fn builtin_catalog() -> Vec<ServiceCatalogItem> {
    let mut services = default_services();
    let disk_items = DISK_CATALOG_CACHE.get_or_init(load_disk_lists);
    if disk_items.is_empty() {
        return services;
    }

    let mut by_id: HashMap<String, usize> = services
        .iter()
        .enumerate()
        .map(|(idx, item)| (item.id.clone(), idx))
        .collect();

    for disk in disk_items {
        if let Some(&idx) = by_id.get(&disk.id) {
            let entry = &mut services[idx];
            let mut seen: BTreeSet<String> = entry.domains.iter().cloned().collect();
            entry.domains.extend(disk.domains.iter().filter(|h| seen.insert((*h).clone())).cloned());
            entry.source = "zapret list".to_string();
        } else {
            by_id.insert(disk.id.clone(), services.len());
            services.push(disk.clone());
        }
    }
    services
}

pub(crate) fn synced_flowseal_id(id: &str, strategies: &[StrategyItem]) -> Option<String> {
    let builtin = builtin_strategies().iter().find(|entry| entry.id == id)?;
    let stem = builtin.name.strip_prefix("Flowseal: ")?;
    let slug = crate::zapret_config::slugify_strategy_name(stem).ok()?;
    let synced = format!("custom-flowseal-{slug}");
    strategies.iter().any(|s| s.id == synced && s.engine == "zapret2").then_some(synced)
}

pub fn list_strategies(custom_dir: Option<&Path>) -> Vec<StrategyItem> {
    let builtins = builtin_strategies();
    let mut items = Vec::with_capacity(builtins.len());
    let mut seen_ids = HashSet::with_capacity(builtins.len());

    let mut synced_flowseal_slugs = HashSet::new();
    if let Some(dir) = custom_dir {
        if dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let is_z2 = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("z2"));
                    if !is_z2 {
                        continue;
                    }
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        if stem.starts_with("flowseal-") {
                            synced_flowseal_slugs.insert(stem.to_string());
                        }
                    }
                }
            }
        }
    }

    for entry in builtins {
        if let Some(stem) = entry.name.strip_prefix("Flowseal: ") {
            if let Ok(base) = crate::zapret_config::slugify_strategy_name(stem) {
                let slug = format!("flowseal-{base}");
                if synced_flowseal_slugs.contains(&slug) {
                    continue;
                }
            }
        }
        seen_ids.insert(entry.id.clone());
        items.push(StrategyItem {
            id: entry.id.clone(),
            name: entry.name.clone(),
            original: entry.original,
            custom: false,
            source: entry.source.to_string(),
            engine: entry.engine.to_string(),
        });
    }

    if let Some(dir) = custom_dir {
        if dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(dir) {
                let mut paths: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|entry| entry.path()))
                    .filter(|p| {
                        p.extension()
                            .and_then(|ext| ext.to_str())
                            .map(|ext| {
                                ext.eq_ignore_ascii_case("config") || ext.eq_ignore_ascii_case("z2")
                            })
                            .unwrap_or(false)
                    })
                    .collect();
                // Prefer `.z2` before `.config` for identical stems, otherwise sort alphabetically
                paths.sort_by(|a, b| {
                    let a_stem = a.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                    let b_stem = b.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                    let a_is_z2 = a
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("z2"))
                        .unwrap_or(false);
                    let b_is_z2 = b
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("z2"))
                        .unwrap_or(false);
                    a_stem.cmp(b_stem).then_with(|| b_is_z2.cmp(&a_is_z2))
                });

                for path in paths {
                    let Ok(meta) = std::fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if !meta.is_file() || meta.file_type().is_symlink() {
                        continue;
                    }
                    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if stem.is_empty() {
                        continue;
                    }
                    let sid = format!("custom-{stem}");
                    if !seen_ids.insert(sid.clone()) {
                        continue;
                    }
                    let is_z2_ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("z2"))
                        .unwrap_or(false);
                    let engine = if is_z2_ext {
                        "zapret2"
                    } else if meta.len() <= MAX_LIST_FILE_BYTES {
                        let raw = std::fs::read(&path)
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .unwrap_or_default();
                        if crate::zapret_config::is_zapret2_text(&raw) {
                            "zapret2"
                        } else {
                            "zapret1"
                        }
                    } else {
                        "zapret1"
                    };
                    let source = if is_z2_ext && stem.starts_with("flowseal-") {
                        "Flowseal (synced)"
                    } else {
                        "custom"
                    };
                    items.push(StrategyItem {
                        id: sid,
                        name: stem.to_string(),
                        original: false,
                        custom: true,
                        source: source.to_string(),
                        engine: engine.to_string(),
                    });
                }
            }
        }
    }

    items
}

// Keep IDs based on the original bytes so saved selections and favorites survive.
#[cfg(any(windows, test))]
fn classic_alt(entry: &EmbeddedStrategy) -> bool {
    entry.engine == "zapret1" && entry.name.to_ascii_lowercase().contains("_alt")
}

#[cfg(any(windows, test))]
fn legacy_classic_config(entry: &EmbeddedStrategy, saved: Option<&str>) -> ZhubResult<String> {
    use crate::zapret_config::{parse_config, render_linux_config};
    let raw = String::from_utf8_lossy(entry.bytes);
    let prepared = prepare_strategy_text(&raw, saved.unwrap_or_default());
    let (mut cfg, _) = parse_config(&prepared)?;
    if let Some(text) = saved {
        // Upgrade only the exact configuration emitted by earlier versions.
        if text != render_linux_config(&cfg, "/opt/zapret")? {
            return Ok(text.to_owned());
        }
    }
    let alt = classic_alt(entry);
    for rule in &mut cfg.rules {
        if rule.ipset_file == "ipset-game.txt" {
            rule.ipset_file = "ipset-all.txt".to_owned();
        }
        if !alt {
            continue;
        }
        if rule.hostlist_file == "zapret-hosts-user.txt" {
            rule.hostlist_file = match (rule.protocol.as_str(), rule.ports.as_str()) {
                ("tcp", "443") => "list-google.txt",
                ("tcp", "80,443") | ("udp", "443") => crate::zapret_config::ALT_GENERAL,
                _ => continue,
            }.to_owned();
        } else if rule.protocol == "udp" && rule.ports == "443" && rule.hostlist_mode == "none" {
            // The second UDP 443 profile is scoped to the configured IP set.
            rule.hostlist_mode = "ipset".to_owned();
            rule.ipset_file = "ipset-all.txt".to_owned();
        }
    }
    render_linux_config(&cfg, "/opt/zapret")
}

#[cfg(any(windows, test))]
fn builtin_windows_config(entry: &EmbeddedStrategy) -> ZhubResult<String> {
    if let Some(template) = crate::classic::preset(&entry.name) {
        let cfg = crate::classic::projection(template)?;
        return crate::zapret_config::render_linux_config(&cfg, "/opt/zapret");
    }
    legacy_classic_config(entry, None)
}

#[cfg(any(windows, test))]
pub(crate) fn upgrade_saved_classic(id: &str, text: String) -> ZhubResult<String> {
    let Some(entry) = builtin_strategies().iter().find(|s| s.id == id && s.engine == "zapret1") else {
        return Ok(text);
    };
    if entry.bytes.starts_with(b"--wf-tcp=") { return Ok(text); }
    let previous = legacy_classic_config(entry, None)?;
    if text == previous || (text.contains("ipset-game.txt") && legacy_classic_config(entry, Some(&text))? == previous) {
        return builtin_windows_config(entry);
    }
    Ok(text)
}

// Match by stable built-in ID *and* editor fields. An edited or imported
// configuration must never be silently replaced with a bundled command.
pub fn classic_args(
    id: &str, cfg: &crate::ZapretConfig, paths: &crate::platform::AppPaths,
    settings: &crate::GameSettings,
) -> ZhubResult<Option<Vec<String>>> {
    let Some(entry) = builtin_strategies().iter().find(|s| s.id == id && s.engine == "zapret1") else {
        return Ok(None);
    };
    let Some(template) = crate::classic::preset(&entry.name) else { return Ok(None) };
    if crate::classic::projection(template)? != *cfg { return Ok(None); }
    Ok(Some(crate::classic::arguments(template, paths, settings)))
}

pub fn read_strategy_text(id: &str, custom_dir: Option<&Path>) -> ZhubResult<String> {
    if let Some(entry) = builtin_strategies().iter().find(|s| s.id == id) {
        #[cfg(windows)]
        if entry.engine == "zapret1" {
            return builtin_windows_config(entry);
        }
        return Ok(String::from_utf8_lossy(entry.bytes).into_owned());
    }

    if let Some(stem) = id.strip_prefix("custom-") {
        if let Some(dir) = custom_dir {
            if !is_safe_filename(stem) {
                return Err(ZhubError::validation(
                    "strategy_id",
                    format!("unsafe custom strategy name: {stem}"),
                ));
            }
            for ext in ["z2", "config"] {
                let filename = format!("{stem}.{ext}");
                let candidate = dir.join(&filename);
                match std::fs::symlink_metadata(&candidate) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_file() {
                            return Err(ZhubError::Security(format!(
                                "refusing to read symlink or non-file strategy: {filename}"
                            )));
                        }
                        let bytes = std::fs::read(&candidate)?;
                        return Ok(String::from_utf8_lossy(&bytes).into_owned());
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(ZhubError::Io(e)),
                }
            }
            return Err(ZhubError::NotFound(format!("strategy not found: {id}")));
        }
    }

    Err(ZhubError::NotFound(format!("strategy not found: {id}")))
}

pub fn read_fake_bin(name: &str) -> Option<&'static [u8]> {
    if !is_safe_filename(name) || !name.to_ascii_lowercase().ends_with(".bin") {
        return None;
    }
    FAKE_BINS_DIR
        .get_file(name)
        .or_else(|| ZAPRET_BIN_DIR.get_file(name))
        .or_else(|| ZAPRET2_FAKE_DIR.get_file(name))
        .map(|file| file.contents())
}

pub fn ensure_fake_bins_extracted(target_dir: &Path) -> ZhubResult<()> {
    std::fs::create_dir_all(target_dir)?;
    for dir in [&FAKE_BINS_DIR, &ZAPRET_BIN_DIR] {
        for file in dir.files() {
            let Some(name) = file.path().file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_safe_filename(name) || !name.to_ascii_lowercase().ends_with(".bin") {
                continue;
            }
            let dest = target_dir.join(name);
            crate::platform::FileChanges::apply(|changes| {
                ensure_runtime_asset(changes, &dest, file.contents())
            })?;
        }
    }
    Ok(())
}

// An interrupted extraction can leave an empty file. Only repair bundled
// runtime files: empty lists are valid and nonempty files may be customized.
fn ensure_runtime_asset(changes: &mut crate::platform::FileChanges, dest: &Path, bundled: &[u8]) -> ZhubResult<()> {
    match std::fs::symlink_metadata(dest) {
        Ok(meta) if !meta.is_file() || meta.len() != 0 => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(ZhubError::Io(e)),
    }
    changes.write(dest, bundled)
}

pub fn ensure_zapret2_assets_extracted(
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<()> {
    crate::platform::FileChanges::apply(|changes| {
        install_zapret2_assets(lua_dir, lists_dir, fake_dir, changes)
    })
}

pub(crate) fn install_zapret2_assets(
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
    changes: &mut crate::platform::FileChanges,
) -> ZhubResult<()> {
    std::fs::create_dir_all(lua_dir)?;
    std::fs::create_dir_all(lists_dir)?;
    std::fs::create_dir_all(fake_dir)?;

    for file in ZAPRET2_LUA_DIR.files() {
        let Some(name) = file.path().file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_filename(name) || !name.to_ascii_lowercase().ends_with(".lua") {
            continue;
        }
        let dest = lua_dir.join(name);
        ensure_runtime_asset(changes, &dest, file.contents())?;
    }

    for file in ZAPRET2_LISTS_DIR.files() {
        let Some(name) = file.path().file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_filename(name) || !name.to_ascii_lowercase().ends_with(".txt") {
            continue;
        }
        let dest = lists_dir.join(name);
        match std::fs::symlink_metadata(&dest) {
            Ok(_) => continue,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                changes.write(&dest, file.contents())?;
            }
            Err(e) => return Err(ZhubError::Io(e)),
        }
    }

    for &user_list in ZAPRET2_USER_LIST_FILES {
        let dest = lists_dir.join(user_list);
        match std::fs::symlink_metadata(&dest) {
            Ok(_) => continue,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                changes.write(&dest, b"")?;
            }
            Err(e) => return Err(ZhubError::Io(e)),
        }
    }

    for file in ZAPRET2_FAKE_DIR.files() {
        let Some(name) = file.path().file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_filename(name) || !name.to_ascii_lowercase().ends_with(".bin") {
            continue;
        }
        let dest = fake_dir.join(name);
        ensure_runtime_asset(changes, &dest, file.contents())?;
    }

    Ok(())
}

pub fn prepare_strategy_text(text: &str, live_config: &str) -> String {
    let mut out = text.to_string();
    if let Some(caps) = FWTYPE_LINE_RE.captures(live_config) {
        let replacement = format!("FWTYPE={}", &caps[1]);
        out = FWTYPE_REPLACE_RE.replace_all(&out, replacement.as_str()).into_owned();
    }
    let had_trailing_nl = out.ends_with('\n');
    let mut cleaned_lines = Vec::new();
    for raw_line in out.split('\n') {
        let has_cr = raw_line.ends_with('\r');
        let line = if has_cr {
            &raw_line[..raw_line.len() - 1]
        } else {
            raw_line
        };
        let stripped = strip_bat_continuation(line);
        if has_cr {
            cleaned_lines.push(format!("{stripped}\r"));
        } else {
            cleaned_lines.push(stripped.to_string());
        }
    }
    let mut joined = cleaned_lines.join("\n");
    if !had_trailing_nl && joined.ends_with('\n') {
        joined.pop();
    }
    joined
}

fn strip_bat_continuation(line: &str) -> &str {
    let trimmed_end = line.trim_end_matches([' ', '\t']);
    if let Some(before_caret) = trimmed_end.strip_suffix('^') {
        if before_caret.ends_with(' ') || before_caret.ends_with('\t') {
            return before_caret.trim_end_matches([' ', '\t']);
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_check_plan_only_uses_explicit_child_hosts() {
        let saved = ["cdn.example.org", "api.EXAMPLE.org", "badexample.org", "example.org",
                     "cdn.example.org", "unknown.org", "https://example.org/private",
                     "example.org.attacker.test"].map(str::to_string);
        let plan = site_check_plan("www.example.org", "https://www.example.org/?secret", &saved).unwrap();
        assert_eq!(plan.checks, ["https://cdn.example.org/", "https://api.example.org/"]);
        assert!(site_check_plan("unrelated.org", "", &saved).is_none());
        let many: Vec<_> = (0..100).map(|i| format!("api{i}.example.org")).collect();
        assert_eq!(site_check_plan("example.org", "", &many).unwrap().checks.len(), 8);
    }

    #[test]
    fn diagnostic_service_matches_aliases_without_crossing_domain_boundaries() {
        for host in ["youtu.be", "youtube.com", "m.youtube.com", "youtube.googleapis.com",
                     "i.ytimg.com", "redirector.googlevideo.com"] {
            let item = diagnostic_service(host, "").unwrap();
            assert_eq!(item.id, "youtube", "{host}");
            assert!(item.checks.iter().any(|url| url.starts_with("https://youtube.googleapis.com/")));
            assert!(item.checks.iter().any(|url| url.starts_with("https://redirector.googlevideo.com/")));
        }
        for host in ["notyoutube.com","youtube.com.example.org","invalid.test","com","127.0.0.1"] {
            assert!(diagnostic_service(host, "").is_none(), "{host}");
        }
        assert_eq!(diagnostic_service("www.gstatic.com","").unwrap().id, "google");
    }

    #[test]
    fn diagnostic_service_deduplicates_and_keeps_regular_checks_unchanged() {
        for item in default_services() {
            let primary = &item.checks[0];
            let extended = diagnostic_service(&item.domains[0], primary).unwrap();
            assert!(!extended.checks.contains(primary));
            assert!(extended.checks.len() <= 8);
            for check in &extended.checks {
                assert!(check.starts_with("https://"));
                assert!(!check.contains('@'));
            }
        }
        assert_eq!(default_services()[0].checks.len(), 2);
    }

    #[test]
    fn sanitize_hostname_and_parse_domains() {
        assert_eq!(
            sanitize_hostname("  *.YouTube.COM. "),
            Some("youtube.com".to_string())
        );
        assert_eq!(sanitize_hostname("1.1.1.1"), None);
        assert_eq!(sanitize_hostname("10.0.0.0/8"), None);
        assert_eq!(sanitize_hostname("*.discord.app:*"), None);
        assert_eq!(sanitize_hostname("not_a_host"), None);

        let parsed = parse_domains(
            "# comment\nyoutube.com # video\n*.DISCORD.GG.\n1.2.3.4\nyoutube.com\n",
        );
        assert_eq!(parsed, vec!["discord.gg", "youtube.com"]);
    }

    #[test]
    fn embedded_strategies_and_fake_bins_count() {
        let strats = list_strategies(None);
        assert_eq!(
            strats.len(),
            29 + if cfg!(windows) { 24 } else { 18 },
            "unexpected preset count"
        );

        let z2_strats: Vec<_> = strats.iter().filter(|s| s.engine == "zapret2").collect();
        let v1_strats: Vec<_> = strats.iter().filter(|s| s.engine == "zapret1").collect();
        assert_eq!(z2_strats.len(), 29);
        assert_eq!(v1_strats.len(), if cfg!(windows) { 24 } else { 18 });

        // Verify obsolete/broken/redundant presets were pruned
        for removed in [
            "DiscordFix",
            "UltimateFix",
            "YoutubeFix_ALT",
        ] {
            assert!(
                !strats.iter().any(|s| s.name == removed),
                "pruned preset should not remain: {removed}"
            );
        }

        let win_lua = Path::new(r"C:\Users\Test\AppData\Local\zhub\zapret2\lua");
        let win_lists = Path::new(r"C:\Users\Test\AppData\Local\zhub\lists");
        let win_fake = Path::new(r"C:\Users\Test\AppData\Local\zhub\fake");
        let lin_lua = Path::new("/var/lib/zhub/zapret2/lua");
        let lin_lists = Path::new("/var/lib/zhub/lists");
        let lin_fake = Path::new("/var/lib/zhub/fake");

        // First 29 must be Zapret 2 presets (24 Flowseal 2.0 + 3 bol-van + 2 ZHub TSPU Hardcore) and pass compile_zapret2_args on Windows + Linux
        for s in &strats[..29] {
            assert_eq!(s.engine, "zapret2");
            assert!(
                matches!(
                    s.source.as_str(),
                    "Flowseal 2.0 (zapret2)" | "Zapret 2 (bol-van)" | "ZHub (TSPU Hardcore)"
                ),
                "unexpected z2 source for {}: {}",
                s.name,
                s.source
            );
            assert!(s.id.starts_with("z2-"));
            assert_eq!(s.id.len(), 15); // "z2-" + 12 hex chars
            assert!(
                s.name.starts_with("Flowseal: ") || s.name.starts_with("Zapret 2: "),
                "unexpected z2 name: {}",
                s.name
            );
            assert!(!s.original);
            assert!(!s.custom);
            let raw = read_strategy_text(&s.id, None).expect("read Zapret 2 preset");
            assert!(raw.contains("--lua-desync"));
            let win_args = crate::zapret_config::compile_zapret2_args(
                &raw, win_lua, win_lists, win_fake, true,
            )
            .unwrap_or_else(|e| panic!("compile_zapret2_args (win) failed for {}: {e}", s.name));
            assert!(!win_args.is_empty(), "empty win args for {}", s.name);
            let lin_args = crate::zapret_config::compile_zapret2_args(
                &raw, lin_lua, lin_lists, lin_fake, false,
            )
            .unwrap_or_else(|e| panic!("compile_zapret2_args (linux) failed for {}: {e}", s.name));
            assert!(!lin_args.is_empty(), "empty linux args for {}", s.name);
        }

        assert!(strats
            .iter()
            .any(|s| s.name == "Flowseal: general (ALT6)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Flowseal: general (ALT7)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Flowseal: general (EXP)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Flowseal: general (FAKE TLS AUTO)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Flowseal: general (ALT5)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Flowseal: general (ALT12)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Flowseal: general (FAKE TLS AUTO ALT4)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Flowseal: general (SIMPLE FAKE ALT2)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Zapret 2: FakedDisorder (BadSeq)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Zapret 2: HostFakeSplit (BadSeq)" && s.engine == "zapret2"));
        assert!(strats
            .iter()
            .any(|s| s.name == "Zapret 2: PadEncap + Multisplit (MD5)" && s.engine == "zapret2"));

        // Classic Zapret v1 original config is at index 29
        let orig = &strats[29];
        assert!(orig.original);
        assert_eq!(orig.engine, "zapret1");
        assert_eq!(orig.source, "Zapret v1");
        assert_eq!(orig.id.len(), 16);
        assert!(orig
            .id
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let text = read_strategy_text(&orig.id, None).expect("read default config");
        assert!(text.contains("NFQWS_OPT="));

        // Every single remaining Zapret v1 preset must pass parse_config + validate_config
        for s in &strats[29..] {
            assert_eq!(s.engine, "zapret1");
            assert_eq!(s.source, "Zapret v1");
            let raw = read_strategy_text(&s.id, None)
                .unwrap_or_else(|e| panic!("read v1 preset {} failed: {e}", s.name));
            let (cfg, _warn) = crate::zapret_config::parse_config(&raw)
                .unwrap_or_else(|e| panic!("parse_config failed for {}: {e}", s.name));
            crate::zapret_config::validate_config(&cfg)
                .unwrap_or_else(|e| panic!("validate_config failed for {}: {e}", s.name));
        }

        // Verify SHA-256 matches raw config bytes
        let expected_id = hex::encode(&Sha256::digest(DEFAULT_CONFIG_BYTES)[..8]);
        assert_eq!(orig.id, expected_id);

        // Fake bins
        assert!(read_fake_bin("tls_clienthello_www_google_com.bin").is_some());
        assert!(read_fake_bin("quic_initial_www_google_com.bin").is_some());
        assert!(read_fake_bin("ACTIVE_DISCORD_UDP.bin").is_some());
        assert!(read_fake_bin("../tls_clienthello_www_google_com.bin").is_none());

        let tmp = tempfile::tempdir().expect("tempdir");
        ensure_fake_bins_extracted(tmp.path()).expect("extract bins");
        let extracted_count = std::fs::read_dir(tmp.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("bin"))
            .count();
        assert!(extracted_count >= 33);

        // Running again preserves existing file
        let marker = b"custom-marker";
        let sample = tmp.path().join("quic_initial_www_google_com.bin");
        std::fs::write(&sample, marker).expect("write marker");
        ensure_fake_bins_extracted(tmp.path()).expect("re-extract");
        assert_eq!(std::fs::read(&sample).expect("read marker"), marker);

        // Zapret 2 asset extraction
        let z2_tmp = tempfile::tempdir().expect("z2 tempdir");
        let lua_dir = z2_tmp.path().join("lua");
        let lists_dir = z2_tmp.path().join("lists");
        let fake_dir = z2_tmp.path().join("fake");
        ensure_zapret2_assets_extracted(&lua_dir, &lists_dir, &fake_dir)
            .expect("extract z2 assets");

        for lua in ["blobs.lua", "quic-upgrade.lua", "wssize-retry.lua"] {
            assert!(lua_dir.join(lua).is_file(), "missing extracted {lua}");
        }
        for list in [
            "list-general.txt",
            "list-google.txt",
            "list-exclude.txt",
            "ipset-all.txt",
            "ipset-exclude.txt",
            "list-general-user.txt",
            "list-exclude-user.txt",
            "ipset-exclude-user.txt",
        ] {
            assert!(lists_dir.join(list).is_file(), "missing extracted {list}");
        }
        let z2_fake_count = std::fs::read_dir(&fake_dir)
            .expect("read fake_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("bin"))
            .count();
        assert_eq!(z2_fake_count, 29);
        assert!(fake_dir.join("dns.bin").is_file(), "missing dns.bin fake");
        assert!(
            fake_dir.join("quic_initial_dbankcloud_ru.bin").is_file(),
            "missing quic_initial_dbankcloud_ru.bin fake"
        );
    }

    #[test]
    fn repairs_empty_runtime_assets_without_overwriting_user_files() {
        let tmp = tempfile::tempdir().unwrap();
        let lua = tmp.path().join("lua");
        let lists = tmp.path().join("lists");
        let fake = tmp.path().join("fake");
        let extract = || ensure_zapret2_assets_extracted(&lua, &lists, &fake).unwrap();
        extract();
        let script = lua.join("blobs.lua");
        let binary = fake.join("dns.bin");
        let expected = [std::fs::read(&script).unwrap(), std::fs::read(&binary).unwrap()];
        let list = lists.join("list-general.txt");
        let custom = lua.join("quic-upgrade.lua");
        for file in [&script, &binary, &list] {
            std::fs::write(file, b"").unwrap();
        }
        std::fs::write(&custom, b"custom").unwrap();
        extract();
        assert_eq!(std::fs::read(script).unwrap(), expected[0]);
        assert_eq!(std::fs::read(binary).unwrap(), expected[1]);
        assert!(std::fs::read(list).unwrap().is_empty());
        assert_eq!(std::fs::read(custom).unwrap(), b"custom");
    }

    #[test]
    fn upgrades_unchanged_alt11_and_preserves_manual_edits() {
        let alt = builtin_strategies().iter().find(|s| s.name == "general_ALT11").unwrap();
        let previous = legacy_classic_config(alt, None).unwrap();
        let upgraded = upgrade_saved_classic(&alt.id, previous.clone()).unwrap();
        assert_eq!(upgraded, builtin_windows_config(alt).unwrap());
        assert_ne!(upgraded, previous);
        let edited = previous.replace("--dpi-desync-repeats=11", "--dpi-desync-repeats=7");
        assert_ne!(edited, previous);
        assert_eq!(upgrade_saved_classic(&alt.id, edited.clone()).unwrap(), edited);
        assert_eq!(upgrade_saved_classic("custom-test", previous.clone()).unwrap(), previous);
    }

    #[test]
    fn classic_presets_only_reference_the_managed_ip_set() {
        for entry in builtin_strategies().iter().filter(|s| s.engine == "zapret1") {
            let rendered = builtin_windows_config(entry).unwrap();
            assert!(!rendered.contains("ipset-game.txt"), "{}", entry.name);
            if String::from_utf8_lossy(entry.bytes).contains("ipset-game.txt") {
                assert!(rendered.contains("ipset-all.txt"), "{}", entry.name);
            }
        }
    }

    #[test]
    fn classic_alts_keep_google_separate_and_preserve_custom_lists() {
        use crate::zapret_config::{compile_winws_args, parse_config, render_linux_config};
        let dir = Path::new("lists");
        let mut count = 0;
        for entry in builtin_strategies().iter().filter(|s| classic_alt(s) && !s.bytes.starts_with(b"--wf-tcp=")) {
            count += 1;
            let fixed = legacy_classic_config(entry, None).unwrap();
            let (cfg, _) = parse_config(&fixed).unwrap();
            let args = compile_winws_args(&cfg, dir, dir, dir).unwrap();
            let uses = |name: &str| args.iter().filter(|arg| arg.ends_with(name)).count();
            assert_eq!(uses("list-google.txt"), 1, "{}", entry.name);
            assert_eq!(uses("list-general.txt"), 2);
            assert_eq!(uses("zapret-hosts-user.txt"), 2);
            assert_eq!(uses("ipset-game.txt"), 0);
            assert_eq!(uses("ipset-all.txt"), 3);
            let old = prepare_strategy_text(&String::from_utf8_lossy(entry.bytes), "");
            let old = render_linux_config(&parse_config(&old).unwrap().0, "/opt/zapret").unwrap();
            assert_eq!(legacy_classic_config(entry, Some(&old)).unwrap(), fixed);
            let edited = format!("{old}# custom\n");
            assert_eq!(legacy_classic_config(entry, Some(&edited)).unwrap(), edited);
        }
        assert_eq!(count, 13);
    }

    #[test]
    fn custom_strategy_traversal_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let custom = tmp.path().join("my_preset.config");
        std::fs::write(&custom, "FWTYPE=nftables\n").expect("write custom");
        let custom_z2 = tmp.path().join("my_v2.z2");
        std::fs::write(&custom_z2, "--filter-tcp=443 --lua-desync=multisplit:pos=1\n")
            .expect("write custom z2");

        let strats = list_strategies(Some(tmp.path()));
        assert!(strats
            .iter()
            .any(|s| s.id == "custom-my_preset" && s.custom && s.engine == "zapret1"));
        assert!(strats
            .iter()
            .any(|s| s.id == "custom-my_v2" && s.custom && s.engine == "zapret2"));
        assert!(read_strategy_text("custom-my_preset", Some(tmp.path())).is_ok());
        assert!(read_strategy_text("custom-my_v2", Some(tmp.path())).is_ok());
        assert!(read_strategy_text("custom-../secret", Some(tmp.path())).is_err());
    }

    #[test]
    fn synced_flowseal_preset_replaces_builtin_duplicate_in_listing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("flowseal-general-alt10.z2"), "--wf-tcp-out=443\n")
            .expect("write synced");
        let strats = list_strategies(Some(tmp.path()));
        assert!(
            strats.iter().any(|s| s.id == "custom-flowseal-general-alt10"),
            "synced preset should appear"
        );
        assert!(
            !strats.iter().any(|s| s.name == "Flowseal: general (ALT10)"),
            "superseded builtin duplicate should be omitted"
        );
    }

    #[test]
    fn catalog_has_major_services_and_flags() {
        let cat = builtin_catalog();
        for required in [
            "youtube",
            "discord",
            "steam",
            "google",
            "github",
            "reddit",
            "twitch",
            "spotify",
            "instagram",
            "meta",
            "twitter",
            "telegram",
            "openai",
            "claude",
            "cloudflare",
            "rutracker",
            "netflix",
            "soundcloud",
            "patreon",
            "proton",
            "apple",
            "nvidia",
            "roblox",
            "valorant",
        ] {
            let item = cat
                .iter()
                .find(|s| s.id == required)
                .unwrap_or_else(|| panic!("missing service {required}"));
            assert!(!item.domains.is_empty(), "{required} domains empty");
            assert!(!item.checks.is_empty(), "{required} checks empty");
        }
        let yt = cat.iter().find(|s| s.id == "youtube").unwrap();
        assert!(yt.supports_cdn);
        assert!(yt.supports_udp);
        let dc = cat.iter().find(|s| s.id == "discord").unwrap();
        assert!(dc.supports_udp);
        assert!(!dc.supports_cdn);
    }

    #[test]
    fn prepare_strategy_preserves_fwtype_and_strips_caret() {
        let live = "FWTYPE=iptables\nMODE_FILTER=autohostlist\n";
        let raw = "FWTYPE=nftables\n--filter-tcp=443 --new ^\n--filter-udp=443 ^\r\n";
        let prepared = prepare_strategy_text(raw, live);
        assert!(prepared.starts_with("FWTYPE=iptables\n"));
        assert!(!prepared.contains(" ^"));
        assert!(prepared.contains("--filter-tcp=443 --new\n"));
        assert!(prepared.contains("--filter-udp=443\r\n"));
    }

    #[test]
    fn curated_disk_list_checks_replace_dead_alphabetical_hosts() {
        for (key, expected) in [
            ("ultimate", "https://www.youtube.com/generate_204"),
            ("tiktok", "https://www.tiktok.com/"),
            ("speedtest", "https://www.speedtest.net/"),
            ("chess", "https://www.chess.com/"),
            ("rezka", "https://rezka.ag/"),
            ("nnmclub", "https://nnmclub.to/"),
            ("russia-blacklist", "https://rutracker.org/"),
        ] {
            let checks = curated_disk_list_checks(key).expect("curated checks present");
            assert!(checks.iter().any(|u| u == expected), "{key}: missing {expected}");
            for u in checks {
                assert!(u.starts_with("https://"));
                assert!(!u.contains("1e100.net"));
                assert!(!u.contains("rezka.fl"));
                assert!(!u.contains("muscdn.com"));
            }
        }
    }
}

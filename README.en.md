<div align="center">

[Русский](README.md) · **English**

# ZHub

**Unified Zapret 2, VPN & Telegram WS Proxy manager for Windows and Linux**

[![Release](https://img.shields.io/github/v/release/othoryel/zhub?label=Release&color=38bdf8&style=flat-square)](https://github.com/othoryel/zhub/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux-22c55e?style=flat-square)](#install)
[![License](https://img.shields.io/badge/License-MIT-a855f7?style=flat-square)](THIRD_PARTY_NOTICES.md)

[Download v1.3.2](https://github.com/othoryel/zhub/releases/tag/v1.3.2) · [What's new](#whats-new-in-132) · [Install](#install) · [First connection](#first-connection) · [Changelog](CHANGELOG.md)

<br />

![ZHub routes Firefox through the VPN, Discord through Zapret and Steam directly.](docs/zhub-banner.en.svg)

</div>

**ZHub (ZapretHub)** brings **Zapret 2**, **VPN** (`sing-box`, AmneziaWG, OpenVPN, WARP/MASQUE), and **Telegram WS Proxy** together in one clean desktop app. Assign routes per app or domain and toggle Zapret, VPN, or combined mode in one click.

## Key features

| Feature | Description |
| --- | --- |
| **Zapret 2 + auto-scan** | Quick and full DPI strategy discovery, built-in Flowseal presets, and an interactive config editor. |
| **Multi-protocol VPN** | Supports `sing-box` (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, AmneziaWG), OpenVPN, and built-in WARP/MASQUE generation. |
| **Per-app & domain routing** | Route apps and domains via VPN, Zapret, or Direct with live rule application and no app restarts. |
| **Telegram WS Proxy** | Built-in proxy for desktop and phone over local Wi-Fi with QR code and one-click connect. |
| **Diagnostics & game fixes** | Service checks (DNS, TCP, TLS), Site Doctor, auto-fix, and presets for Discord, games, and Twitch 1080p. |
| **Customization & Discord RPC** | Custom themes, wallpapers (including GIFs), glassmorphism cards, animated backgrounds (Snow, Matrix, Sakura, Fireflies, Stars), and Discord Rich Presence. |

## What's new in 1.3.2

- **Appearance & customization:** custom wallpapers (including GIFs), dimming, blur, glassmorphism card transparency and corner radius controls, plus 4 new background effects (**Matrix**, **Sakura**, **Fireflies**, **Stars**).
- **Refreshed UI & navigation:** updated Home and Settings pages and streamlined sidebar hierarchy (**Zapret → VPN → Telegram → Services → Routing**).
- **Discord Rich Presence:** displays active ZHub status in Discord with a live preview in Settings.
- **Stability & bug fixes:** live routing rule updates, improved VPN & WARP/MASQUE stability, snow animation fixes, and general polish.

## Screenshots

<details open>
<summary>Dashboard and routing</summary>

![ZHub dashboard with Zapret and VPN active](docs/screenshots/overview-en.png)

![Per-app and per-domain routing rules](docs/screenshots/routing-en.png)

</details>

## Install

> [!TIP]
> Back up your settings before updating (**Settings → Backups**). An update may briefly interrupt active connections.

### Windows 10/11 (x64)

- **Installer:** download and run `ZHub-1.3.2-Setup-x64.exe` (installs to `%LOCALAPPDATA%\Programs\ZHub`).
- **Portable:** extract `ZHub-1.3.2-Portable-x64.zip` and run `zhub.exe`.

### Linux (x86_64 — Arch Linux & compatible distros)

Extract `ZHub-1.3.2-Linux-x86_64.tar.gz`, enter `ZHub`, and run as a regular user:

```bash
bash scripts/install-linux.sh
```

The archive bundles the UI and all three binaries (`zhub`, `zhub-daemon`, `tg-ws-proxy`). The installer sets up dependencies, the `systemd` service, and desktop autostart (XDG, Hyprland, Sway, niri).

<a id="sha256"></a>
<details>
<summary>Verify download with SHA-256</summary>

Compare the hash with `SHA256SUMS.txt` in the release.

**Windows PowerShell**
```powershell
Get-FileHash .\ZHub-1.3.2-Setup-x64.exe -Algorithm SHA256
```

**Linux**
```bash
sha256sum ZHub-1.3.2-Linux-x86_64.tar.gz
```

</details>

## First connection

1. **Zapret:** install **Zapret 2** under **Settings → Engine & updates**, then run **Quick scan** or **Full scan** on **Home**.
2. **VPN:** install **sing-box** under **VPN components**, open **VPN**, and import a profile, subscription, or generate WARP.
3. **Routing:** set a default route (e.g. **Zapret**) and add per-app or per-domain **VPN** / **Direct** rules.
4. **Connect:** pick Zapret 2, VPN, or both on **Home** and press the power button.

> [!IMPORTANT]
> Zapret alone does not hide your IP address. ZHub does not include a kill switch to block traffic if the VPN tunnel drops.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| A site won't load | Open **Services** to check DNS, TCP, and TLS; use Site Doctor or Auto-fix to find a working strategy or domain VPN rule. |
| Compare servers | Open **VPN** and click **Ping** next to a subscription to measure latency without switching servers. |
| App uses the wrong route | In **Routing**, verify the executable path (full path takes precedence over process name). |
| Discord voice or games fail | Open **Fixes** and apply the matching preset. |
| VPN file import error | See [VPN file import guide](docs/vpn-file-import.en.md). |

---

<div align="center">

[Report a bug](https://github.com/othoryel/zhub/issues/new/choose) · [Releases](https://github.com/othoryel/zhub/releases) · [Build from source](docs/build.en.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

</div>

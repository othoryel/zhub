<div align="center">

[Русский](README.md) · **English**

# ZHub

**Unified Zapret 2, VPN (`sing-box-lx` / WARP MASQUE) & Telegram WS Proxy manager for Windows and Linux**

[![Release](https://img.shields.io/github/v/release/othoryel/zhub?label=Release&color=38bdf8&style=flat-square)](https://github.com/othoryel/zhub/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux-22c55e?style=flat-square)](#install)
[![License](https://img.shields.io/badge/License-MIT-a855f7?style=flat-square)](LICENSE)

[Download v1.4.4](https://github.com/othoryel/zhub/releases/latest) · [What's new in 1.4.4](#whats-new-in-144) · [Features](#key-features) · [Install](#install) · [First connection](#first-connection) · [Changelog](CHANGELOG.md)

<br />

![ZHub routes Firefox through the VPN, Discord through Zapret and Steam directly.](docs/zhub-banner.en.svg)

</div>

---

**ZHub (ZapretHub)** brings **Zapret 2**, multi-protocol **VPN** powered by `sing-box-lx` (with native AmneziaWG 1.0–3.x and built-in **WARP/MASQUE**), and **Telegram WS Proxy** together in one fast Rust + Tauri desktop app. Assign routes per app or domain and toggle **Zapret**, **VPN**, or **Combined mode** in one click — without restarting your apps.

## What's new in 1.4.4

- **Linux.** Fixed premature termination of sing-box and Zapret when a temporary worker exits. This could interrupt VLESS and WARP after 10–15 seconds. The daemon saves the last 8 KB of failed tunnel checks before rollback.
- **VPN and subscriptions.** Added VLESS XHTTP import from Xray JSON and share links for sing-box-lx. Fixed Clash YAML parsing for comments, commas and Salamander settings. Hysteria2 now retries early 502 responses for up to 12 seconds.
- **Routing and backups.** Fixed deleted rules returning, YouTube and Discord domain selection, and preservation of Zapret exclusions and Twitch settings. Failed saves and VPN shutdown errors are reported.
- **Zapret and Telegram.** Fixed strategy name collisions, stale ratings, selection after failed checks and proxy settings persistence. Linux reinstallation preserves firewall tables owned by other Zapret installations.
- **Windows and Linux.** Fixed daemon discovery, Windows firewall checks and Linux firewall cleanup. Autostart preserves window manager configuration symlinks and permissions.
- **Interface.** Fixed a gap under the WARP and VPN Spoofer dialogs, lag while picking an accent color, rapid favorite updates and stale IP tooltips.

## Key features

| Module | Highlights |
| --- | --- |
| **Zapret 2 + auto-scan** | Quick and full DPI strategy discovery, built-in Flowseal presets, visual rule editor, and one-click strategy undo. |
| **Multi-protocol VPN (`sing-box-lx`)** | VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS, WireGuard, native **AmneziaWG 1.0–3.x**, and built-in **Cloudflare WARP / MASQUE**. |
| **VPN Spoofer (HWID) & sub proxy** | Phone HWID capture and local Wi-Fi subscription proxy with QR code and quick mobile import (`happ://`, `v2raytun://`, `hiddify://`). |
| **Per-app & domain routing** | Route apps and domains via **VPN**, **Zapret**, or **Direct** with live rule updates and no app restarts. |
| **Telegram WS Proxy** | Built-in MTProto WebSocket proxy for desktop and phone over local Wi-Fi with QR code and one-click connect. |
| **Diagnostics & game fixes** | Service checks (DNS, TCP, TLS), Site Doctor, auto-fix, and presets for Discord, games, and Twitch 1080p. |
| **Customization & Discord RPC** | Themes, custom wallpapers (including GIFs), glassmorphism cards, 5 animated backgrounds (**Snow**, **Matrix**, **Sakura**, **Fireflies**, **Stars**), and Discord Rich Presence. |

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

| Package | File | How to run |
| --- | --- | --- |
| **Installer (recommended)** | `ZHub-1.4.4-Setup-x64.exe` | Run the installer — installs to `%LOCALAPPDATA%\Programs\ZHub`, creates shortcuts, and checks WebView2 Runtime if needed. |
| **Portable** | `ZHub-1.4.4-Portable-x64.zip` | Extract the full archive to a folder and run `zhub.exe` (keep `zhub-startup.exe` beside it for optional sign-in startup). |

### Linux (x86_64 — Arch, Fedora, Debian/Ubuntu, openSUSE)

Extract `ZHub-1.4.4-Linux-x86_64.tar.gz`, enter `ZHub`, and run as a regular user:

```bash
bash scripts/install-linux.sh
```

The archive bundles the UI and all three binaries (`zhub`, `zhub-daemon`, `tg-ws-proxy`). The installer sets up dependencies, the `systemd` service (`nftables` / `iptables`), and desktop autostart (XDG, Hyprland, Sway, niri). Arch Linux users can also build with `packaging/arch/PKGBUILD`.

<a id="sha256"></a>
<details>
<summary>Verify download with SHA-256</summary>

Compare the hash with `SHA256SUMS.txt` in the release.

**Windows PowerShell**
```powershell
Get-FileHash .\ZHub-1.4.4-Setup-x64.exe -Algorithm SHA256
Get-FileHash .\ZHub-1.4.4-Portable-x64.zip -Algorithm SHA256
```

**Linux**
```bash
sha256sum ZHub-1.4.4-Linux-x86_64.tar.gz
```

</details>

## First connection

1. **Zapret:** install **Zapret 2** under **Settings → Engine & updates**, then run **Quick scan** or **Full scan** on **Home**.
2. **VPN:** install **sing-box-lx** under **VPN → VPN components**, then import a profile/subscription or generate built-in **WARP / MASQUE**.
3. **Routing:** set a default route (e.g. **Zapret**) and add per-app or per-domain **VPN** / **Direct** rules.
4. **Connect:** pick **Zapret**, **VPN**, or **Combined** on **Home** and press the power button.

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

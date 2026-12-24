[Русский](README.md) · **English**

# ZHub 1.3.1 · Windows + Linux

ZapretHub (ZHub) manages **Zapret 2**, **VPN** (sing-box, AmneziaWG, OpenVPN, WARP/MASQUE), and **Telegram WS Proxy** on Windows 10/11 and Linux. Pick a route per app or domain and start Zapret, VPN, or both in one click.

[Windows 1.3.1](https://github.com/othoryel/zhub/releases/tag/v1.3.1) · [Linux 1.3.1](https://github.com/othoryel/zhub/releases/tag/v1.3.1) · [Changelog](CHANGELOG.md)

![ZHub routes Firefox through the VPN, Discord through Zapret and Steam directly.](docs/zhub-banner.en.svg)

[Install](#install) · [What's new in 1.3.1](#whats-new-in-131) · [First connection](#first-connection) · [Troubleshooting](#troubleshooting) · [Build](docs/build.en.md)

## What's new in 1.3.1

- **Reliable VPN tunnel readiness check (Linux & Windows):** `verify_singbox_tunnel` now waits up to 5 seconds for `sing-box`'s local `hub-check` proxy (`127.0.0.1:19876`) to bind before probing, with retries and extended timeouts — fixing false `did not respond through the tunnel (cp.cloudflare.com/generate_204)` errors during slow Linux `tun`/`auto_redirect` or Windows Wintun startup.
- **WARP Generator (nellimonix):** real Cloudflare endpoints (`162.159.195.1:500`, `engage.cloudflareclient.com:2408`, `188.114.97.66:4500`, `188.114.96.125:4500`, `random`, and custom `ip:port`), real `dns_server` propagation into `sing-box`, and proper `awg1`/`awg2`/`awg3` obfuscation presets.
- **Telegram WS Proxy:** cleaner, compact page layout (1-click **Open in Telegram** right in the main card, hidden zero telemetry and false-alarm local port error when off, unified collapsible TSPU/Cloudflare & manual config section) plus `Flowseal/tg-ws-proxy` version & update checking.
- **UI polish:** master **Select all** checkbox in Services, VPN profile groups collapsed by default, clearer Settings tab names (**Engine & updates**, **Backups**), and upgraded Snow animation with interactive rolling snowballs that assemble into a snowman.
- **VPN HWID Spoofer & Local Subscription Proxy** (from 1.3.0): **Pretend to be phone** and **Local proxy** modes with QR code and mobile quick-import page.

## Install

Back up settings before updating. An update may briefly interrupt active connections.

**Windows 10/11 x64.** [Verify the checksum](#sha256) and run `ZHub-1.3.1-Setup-x64.exe` (installs to `%LOCALAPPDATA%\Programs\ZHub`). For Portable, extract `ZHub-1.3.1-Portable-x64.zip` and run `zhub.exe`.

**Linux x86_64 (Arch Linux & compatible distros).** Extract `ZHub-1.3.1-Linux-x86_64.tar.gz`, enter `ZHub`, and run as a regular user:

```bash
bash scripts/install-linux.sh
```

The archive bundles the UI and all three binaries (`zhub`, `zhub-daemon`, `tg-ws-proxy`). The installer sets up dependencies, the `systemd` service, and desktop autostart (XDG, Hyprland, Sway, niri, systemd user sessions).

<a id="sha256"></a>
<details>
<summary>Verify a download with SHA-256</summary>

Compare the hash with the matching entry in `SHA256SUMS.txt`.

**Windows PowerShell**

```powershell
Get-FileHash .\ZHub-1.3.1-Setup-x64.exe -Algorithm SHA256
```

**Linux**

```bash
sha256sum ZHub-1.3.1-Linux-x86_64.tar.gz
```

</details>

## First connection

Zapret applies your selected DPI bypass strategy to matching connections. ZHub uses `sing-box` to route individual apps and domains through a VPN. Choose **Direct** to bypass both.

1. Install **Zapret 2** under **Settings → Engine & updates**, then run **Quick scan** or **Full scan** on **Home**.
2. Install **sing-box** under **VPN components**, open **VPN**, and import your profile, subscription, or generate a WARP config.
3. In **Routing**, set a default route (e.g. **Zapret**) and add per-app or per-domain **VPN** / **Direct** rules.
4. On **Home**, pick Zapret 2, VPN, or both, then press the power button.

> [!IMPORTANT]
> Zapret alone does not hide your IP address. ZHub does not include a kill switch to block traffic if the VPN tunnel drops.

<details>
<summary>Screenshots</summary>

![ZHub dashboard with Zapret and VPN active](docs/screenshots/overview-en.png)

![Per-app and per-domain routing rules](docs/screenshots/routing-en.png)

</details>

## Troubleshooting

[How to open a VPN profile from a file and troubleshoot import errors](docs/vpn-file-import.en.md).

| Problem | What to check |
| --- | --- |
| A site won't load | Open **Services** to check DNS, TCP, and TLS; use Site Doctor or Auto-fix to find a working strategy or domain VPN rule. |
| Compare servers | Open **VPN** and click **Ping** next to a subscription to measure latency without switching servers. |
| App uses the wrong route | In **Routing**, verify the executable path (full path takes precedence over process name). Per-app routing requires `sing-box`. |
| Discord voice or FACEIT won't connect | Open **Fixes** and apply the matching preset. |

[Report a bug](https://github.com/othoryel/zhub/issues/new/choose) · [Releases](https://github.com/othoryel/zhub/releases) · [Third-party notices](THIRD_PARTY_NOTICES.md)

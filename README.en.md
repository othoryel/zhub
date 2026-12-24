[Русский](README.md) · **English**

# ZHub 1.2.2 · Windows + Linux

ZapretHub (ZHub) runs Zapret 2 and a VPN on Windows and Arch Linux. Choose a route for each app, then start either service or both with one click.

[Windows 1.2.2](https://github.com/othoryel/zhub/releases/tag/v1.2.2) · [Linux 1.2.2](https://github.com/othoryel/zhub/releases/tag/v1.2.2) · [Changelog](CHANGELOG.md)

The local 1.2.3 candidate is unpublished. The download links and checksums on this page refer to 1.2.2.

**Updates since 1.1.** ZHub checks stable releases on startup and every two minutes (less often after network errors), downloads the package and verifies its SHA-256 against GitHub. Select Install in the notification or Update ZHub in Settings. Installation may interrupt connections. Windows uses Setup even from Portable. Linux requires a system installation in /usr/local/bin and pkexec. From 1.2.0, the Linux updater restarts the interface on success. Restart manually when upgrading from earlier builds. Upgrade from the original 1.1 build or earlier manually once.

When updating from Portable, Setup launches the newly installed copy from `%LOCALAPPDATA%\Programs\ZHub` if “Launch ZHub” is selected and the Windows elevation prompt is accepted. The original portable folder is not replaced. If you start Setup separately (for example, from Explorer), quit the old portable copy from the tray first.

![ZHub routes Firefox through the VPN, Discord through Zapret and Steam directly.](docs/zhub-banner.en.svg)

[Install](#install) · [First connection](#first-connection) · [Troubleshooting](#troubleshooting) · [Build](docs/build.en.md) · [Changelog](CHANGELOG.md)

## Install

Back up settings before updating. An update can interrupt active connections. If a combined VPN session fails, ZHub tries to restore Zapret alone. Traffic can then leave without VPN protection.

**Windows 10/11 x64.** [Verify the checksum](#sha256) and run the unsigned `ZHub-1.2.2-Setup-x64.exe`. Setup closes the installed copy. Launch, desktop shortcut and sign-in startup are independent finish options. For Portable, extract all four executables together and run `zhub.exe`.

**Linux x86_64.** Extract `ZHub-1.2.2-Linux-x86_64.tar.gz`, enter the `ZHub` directory and run as a regular user.

```bash
bash scripts/install-linux.sh
```

The archive includes the UI and all three binaries. The installer uses sudo to install dependencies and the systemd service. Desktop startup supports XDG, Hyprland/Ryoku, Sway, niri and systemd user sessions. Repository installs may prompt for authorization. If AmneziaWG requires an AUR build, review the terminal prompt and refresh versions afterwards.

## Merged features

Home shows the boot report and network recovery. Services includes a watchlist and Site Doctor for DNS, TCP, TLS and HTTP. Automatic fixes try Zapret before routing a specific domain through a compatible VPN. History supports search and rollback. Process rules precede domain and IP routes. Apply pending DNS and domain changes in Apps. VPN subscriptions show expiry, quota and refresh errors when available. Telegram uses a separate helper and a user profile config with mode 0600 on Linux. Keep proxy links and settings private.

<a id="sha256"></a>
<details>
<summary>Verify a download with SHA-256</summary>

Compare the result with the matching entry in the supplied `SHA256SUMS.txt`.

**Windows PowerShell**

```powershell
Get-FileHash .\ZHub-1.2.2-Setup-x64.exe -Algorithm SHA256
```

**Arch Linux**

```bash
sha256sum ZHub-1.2.2-Linux-x86_64.tar.gz
```

</details>

## First connection

Zapret applies your selected strategy to matching connections. ZHub uses sing-box to route individual apps through a VPN. Choose **Direct** to bypass both.

1. To use Zapret, install **Zapret 2** in **Settings**. On **Home**, start a **Quick scan**. It tries up to 10 strategies on your network. Choose **Full scan** to test all available strategies.
2. To route individual apps through a VPN, install **sing-box** under **VPN components**. Open **VPN** and import your own profile or subscription. ZHub doesn't supply VPN servers.
3. In **Apps**, set **Zapret** as the default route, choose **VPN** for Firefox and **Direct** for Steam. Discord will use the default.
4. On **Home**, select Zapret 2, VPN or both. Choose a server if you're using a VPN, then press the power button. If you're already connected when you edit a rule, select **Apply and reconnect**.

> [!IMPORTANT]
> Zapret alone doesn't hide your IP address. If you leave only Zapret enabled, apps assigned to the VPN will also use Zapret outside the VPN tunnel. ZHub has no kill switch to block traffic if the tunnel drops.

<details>
<summary>See the dashboard and app rules</summary>

The dashboard shows session time and total tunnel traffic. These screenshots use demo data.

![ZHub dashboard with Zapret and VPN active, showing session time and traffic](docs/screenshots/overview-en.png)

![Two exceptions to the default Zapret route on the Apps screen](docs/screenshots/routing-en.png)

</details>

## Troubleshooting

[How to open a VPN profile from a file and troubleshoot import errors](docs/vpn-file-import.en.md).

| Problem | What to check |
| --- | --- |
| A site won't load | Open **Services** to check DNS, TCP and TLS. HTTP 404 means the server replied. ZHub checks separately for known ISP block pages. |
| You want to compare servers | Open the VPN list and click **Ping** next to a subscription. ZHub measures TCP connection time without changing servers. |
| An app uses the wrong route | In **Apps**, check the executable path. A full path takes precedence over a process name. App routing requires sing-box. OpenVPN and AmneziaWG use their own profile routes. |
| Discord voice or a FACEIT match won't connect | Open **Fixes** and try the preset for that issue. |

<details>
<summary>Connect Telegram on your computer and phone</summary>

Start TG WS Proxy on the **Telegram** page and click **Open in Telegram**. To use a phone on the same trusted network, choose **PC + phone on Wi-Fi**. Open the phone link in Telegram and leave the computer on. Keep the link private. It contains the proxy secret.

On iPhone, open the `https://t.me/proxy?...` link in Telegram and confirm the connection. Allow Telegram to access the local network in iOS Settings. For manual setup, choose MTProto and enter the PC’s LAN IPv4 address, port and full secret including `dd`. Do not use `127.0.0.1` or the tunnel address `172.29.209.1`.

</details>

<details>
<summary>Back up your profiles and rules before updating</summary>

Open **Settings → Backup → Create**, choose a password and download the `.zhub` file. You'll need both the file and the password to restore it. Restoring replaces your current settings and rules. If the backup includes a VPN profile list, it replaces your current list rather than merging with it. An empty list clears your existing profiles.

The earlier Python app used a different version sequence. If you're running 2.0, [download ZHub 1.2.0 manually](https://github.com/othoryel/zhub/releases).

</details>

[Report a bug](https://github.com/othoryel/zhub/issues/new/choose) · [Releases](https://github.com/othoryel/zhub/releases) · [Third-party notices](THIRD_PARTY_NOTICES.md)

[Русский](README.md) · **English**

# ZapretHub — a manager for Zapret

ZapretHub brings Zapret, your VPN profiles and a Telegram proxy (TG WS Proxy) into one desktop app for Windows 10/11 and Arch Linux. The installer and Start menu use the name ZHub.

**Download:** **[Windows x64 (.exe)](https://github.com/othoryel/zhub/releases/download/v1.0/ZHub-1.0-Setup-x64.exe)** · **[Arch Linux (.sh)](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-arch-linux.sh)**

[Windows portable ZIP](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-windows-x64.zip) · [Checksums](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt) · [Release 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0)

![ZHub 1.0. Two routes: Firefox through a VPN, Steam over a direct connection.](docs/zhub-banner.svg)

## What you can do

- **Find a Zapret strategy for your connection.** A quick scan compares a few candidates; a full scan tests all available strategies. Use the results from your network rather than someone else's recommendation.
- **Switch between VPN and Zapret.** Both modes are on the home screen. With a compatible VPN profile, you can run them together and choose a route for each app. You may need to reconnect an app that's already online.
- **Use Telegram on your computer and phone.** TG WS Proxy runs on your PC. To use it on a phone on the same home Wi-Fi, select “PC + phone on Wi-Fi” and open the phone link in Telegram. Keep that link private: it contains the proxy secret.
- **Troubleshoot apps and games.** The Games page includes presets for specific problems, such as a Discord voice call stuck on “Connecting” or trouble joining a FACEIT match in CS2. Enable the ones you need.

![The Apps screen shows Firefox using a VPN and Steam on a direct route. Demo data.](docs/screenshots/routing.png)

## Install

**Windows 10/11 x64.** Setup is unsigned. Check the downloaded EXE against [SHA256SUMS.txt](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt), then run it. ZHub will appear in the Start menu. If Microsoft Edge WebView2 is missing, its download requires an internet connection. Changing network routes may require administrator rights.

**Arch Linux x86_64.** Open a terminal in the download directory, verify the [checksum](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt), and run:

```bash
bash zhub-1.0-arch-linux.sh
```

The installer builds the app locally and requests elevated permissions to install system files and configure the background service.

## First connection

1. **Settings.** Configure your network components. ZHub manages clients; it does not provide VPN servers.
2. **VPN.** Import a profile or subscription. You can check server latency without switching connections.
3. **Apps.** Choose a route for the app. If the connection is already open, select **Apply and reconnect**.

**If a connection fails:** diagnostics show which stage failed: DNS, TCP, TLS, or HTTP. ZHub has no strict kill switch: traffic may take another route if the selected component goes offline.

<details>
<summary>See the dashboard</summary>

![ZHub dashboard showing connection information with demo data.](docs/screenshots/overview.png)

</details>

## Updates and backups

Before updating, export your VPN profiles, routing rules, and settings to a `.zhub` file. You'll need the password you chose at export to restore it. If the built-in updater doesn't offer an update, [download the release manually](https://github.com/othoryel/zhub/releases/tag/v1.0).

<details>
<summary><strong>For developers: source and build instructions</strong></summary>

The core is written in Rust and the desktop shell uses Tauri. The React and TypeScript interface lives in [`ui/`](ui/). Download the 1.0 release source as [ZIP](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.zip) or [tar.gz](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.tar.gz).

**Windows.** You'll need Node.js, npm, Rust with the MSVC toolchain, and Tauri's native Windows build prerequisites. From the repository root, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\build-rust.ps1
```

The build produces `dist\zhub.exe` and `dist\zhub-daemon.exe`.

**Arch Linux.** To build and install from the repository:

```bash
bash scripts/install-arch-rust.sh
```

**UI only.** To build and test the interface:

```bash
npm --prefix ui ci
npm --prefix ui run build
npm --prefix ui test
```

</details>

[Changelog (Russian)](CHANGELOG.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

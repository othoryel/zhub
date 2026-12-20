# ZHub 1.0

[Русский](README.md) · English

ZHub manages VPN profiles and per-app routes on **Arch Linux** and **Windows 10/11**. You can send Firefox through your VPN, keep Steam on a direct connection, and see where a connection fails.

[Download ZHub 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0) · [Changelog (Russian)](CHANGELOG.md)

![ZHub dashboard with demo data](docs/screenshots/overview.png)

## Download and install

| Platform | File | How to start |
| --- | --- | --- |
| Windows x64 | [ZHub-1.0-Setup-x64.exe](https://github.com/othoryel/zhub/releases/download/v1.0/ZHub-1.0-Setup-x64.exe) | Run the installer; there’s nothing to extract. |
| Arch Linux x86_64 | [zhub-1.0-arch-linux.sh](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-arch-linux.sh) | Run `bash zhub-1.0-arch-linux.sh` in a terminal. |
| Source code | [ZIP](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.zip) · [tar.gz](https://github.com/othoryel/zhub/archive/refs/tags/v1.0.tar.gz) | See [Build from source](#build-from-source). |

Windows Setup adds ZHub to the Start menu. If Microsoft Edge WebView2 is missing, installing it requires an internet connection. ZHub Setup is unsigned. [Setup SHA-256](https://github.com/othoryel/zhub/releases/download/v1.0/ZHub-1.0-Setup-x64.exe.sha256) · [Optional Windows portable ZIP](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-windows-x64.zip)

For the Arch installer and the Windows portable ZIP, check their hashes against [SHA256SUMS.txt](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt) before running it. On Windows, changing network routes may require administrator rights. The Arch installer builds the app locally and asks for elevated permissions when it needs to install system files or configure the background service. Installing over a previous copy keeps your settings, but it’s worth exporting a backup first.

## What it does

- Import VPN profiles and subscriptions, group servers, and check latency without switching connections.
- Route each app through VPN, Zapret, or a direct connection, depending on which components are active.
- See whether a connection fails at DNS, TCP, TLS, or HTTP.
- Save settings, routes, and VPN profiles to a password-protected `.zhub` backup. You’ll need the same password to restore it.

Configure network components in **Settings**, add a profile in **VPN**, and set routes in **Apps**. To use the new rules for an active session, click **Apply and reconnect**.

ZHub manages VPN clients but does not provide VPN servers. It has no strict kill switch: an app can use a fallback route if a component goes offline.

<details>
<summary>Example per-app routes</summary>

![Example app routes using demo data](docs/screenshots/routing.png)

</details>

## Build from source

The core is written in Rust and the desktop shell uses Tauri. The React and TypeScript interface lives in `ui/`.

### Windows

You’ll need Node.js, npm, Rust with the MSVC toolchain, and Tauri’s native Windows build prerequisites. From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\build-rust.ps1
```

The build produces `dist\zhub.exe` and `dist\zhub-daemon.exe`.

### Arch Linux

To build and install from the repository:

```bash
bash scripts/install-arch-rust.sh
```

To build or test just the UI:

```bash
npm --prefix ui ci
npm --prefix ui run build
npm --prefix ui test
```

### Upgrading from an older version

If the older Python app doesn’t offer an update, download [ZHub 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0) manually.

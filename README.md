# ZHub 1.0

A desktop app for managing VPN profiles, per-app routes, and connection checks on **Arch Linux** and **Windows 10/11**.

[Download 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0) · [Changelog](CHANGELOG.md)

![ZHub dashboard with demo data](docs/screenshots/overview.png)

## Download

| Platform | Release asset | How to start |
| --- | --- | --- |
| Windows x64 | `zhub-1.0-windows-x64.zip` | Extract the ZIP and open `zhub.exe`. |
| Arch Linux x86_64 | `zhub-1.0-arch-linux.sh` | In a terminal, run `bash zhub-1.0-arch-linux.sh`. |
| Source | GitHub’s **Source code** archive | See [Build from source](#build-from-source). |

The Arch installer builds the Rust application and asks for elevated permissions when it needs to install system files or configure the background service. An installation over an existing copy keeps its application settings. Export a backup first if those settings matter.

Windows may need administrator rights to change network routes. Download from the release page and compare your file with `SHA256SUMS.txt` before running it.

## What it does

- Import VPN profiles and subscriptions, group servers by subscription, and check latency before switching.
- Give each app a route. Depending on the active components, use VPN, Zapret, or a direct connection. For example, Firefox can use the VPN while Steam connects directly.
- See whether a connection fails at DNS, TCP, TLS, or HTTP instead of getting a single connection error.
- Export settings, routing rules, and VPN profiles to a password-protected `.zhub` backup. Keep the password somewhere safe; it is needed to restore the file.

Install or configure the network components from **Settings**, then import a profile in **VPN**. Use **Apps** to set routes. Click **Apply and reconnect** to switch existing connections to the new rules.

The app manages supported VPN clients; it does not provide VPN servers. Per-app routing depends on which VPN client is active. ZHub has no strict kill switch: an app can use a fallback route if a component is off. Do not rely on it to block all traffic after a disconnect.

<details>
<summary>Per-app routing screen</summary>

![Example app routes using demo data](docs/screenshots/routing.png)

</details>

## Build from source

The current app uses a Rust workspace and a Tauri desktop shell. The interface lives in `ui/` and uses React and TypeScript. The older Python release remains available under [v2.0.0](https://github.com/othoryel/zhub/releases/tag/v2.0.0); the older Python launch scripts are not the 1.0 install path.

### Windows

Use Node.js, npm, Rust with the MSVC toolchain, and the Windows native build prerequisites for Tauri. From the repository root:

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

### Upgrade from an older release

This release is named **1.0** even though the earlier Python app was named **2.0**. If the older app treats 1.0 as a downgrade and does not offer it, download this release manually. The historical tags and release assets are unchanged.

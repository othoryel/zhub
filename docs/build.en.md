[← ZapretHub](../README.en.md) · [Русский](build.md) · **English**

# Build ZHub

For a ready-to-use download, see [release 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0). To work on the code, install Git, stable Rust with Cargo and Node.js with npm. Run the remaining commands from the repository root.

```bash
git clone https://github.com/othoryel/zhub.git
cd zhub
```

For the 1.0 build with the 16 MiB subscription limit, use the [updated source ZIP](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-source.zip) or the `main` branch. The `v1.0` tag and GitHub’s automatic archives contain the original build with the 2 MiB limit.

## Windows x64

Install Visual Studio Build Tools with C++ support, the Windows SDK, the Rust MSVC toolchain and Microsoft Edge WebView2. Run the build in PowerShell.

```powershell
npm.cmd --prefix ui ci
.\windows\build-rust.ps1
```

The script builds the UI, runs the Rust tests and copies `zhub.exe` and `zhub-daemon.exe` to `dist`. Start the app with `dist\zhub.exe`. The [NSIS installer instructions](../packaging/windows/README.md) apply to the `main` branch.

## Arch Linux x86_64

```bash
bash scripts/install-arch-rust.sh
```

Run the script as your regular user. It installs dependencies, builds the UI and Rust binaries, then requests elevated permissions to install the files and configure systemd. Binaries go in `/usr/local/bin`, configuration in `/etc/zhub` and data in `/var/lib/zhub`.

Check the service with `systemctl status zhub-daemon.service`. The `--skip-deps` flag skips dependency installation. The script still builds from source.

## Development and tests

| Path | Contents |
| --- | --- |
| [ui](../ui/) | React and TypeScript interface and demo data |
| [src-tauri](../src-tauri/) | Desktop window, tray and Tauri commands |
| [crates/zhub-core](../crates/zhub-core/) | VPN profiles, strategies, probes and routing |
| [crates/zhub-daemon](../crates/zhub-daemon/) | Background service and command handling |
| [packaging](../packaging/) | Installer and system integration files |

```bash
npm --prefix ui ci
npm --prefix ui test
npm --prefix ui run build
cargo test --locked -p zhub-core -p zhub-daemon
```

Run `npm --prefix ui run dev` to preview the interface in a browser. Open the URL printed in your terminal. The preview uses demo data. Use the native build to test real traffic.

When [reporting an issue](https://github.com/othoryel/zhub/issues/new/choose), include the OS, version, active mode and steps to reproduce it. Remove subscription URLs, keys and proxy secrets from logs. Keep profiles and backups private.

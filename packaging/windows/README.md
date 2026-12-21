# Windows Setup

This per-user installer packages ZHub 1.1 for Windows x64. The finish page offers three independent choices. Launching ZHub in a normal window and creating a desktop shortcut are selected by default. An existing desktop link is shown as present and left unchanged. Sign-in startup defaults to off for a fresh install. When enabled the launcher requests normal Windows approval and starts ZHub minimized. Settings can change this choice. Keep the startup helper next to the executable. Silent setup skips all three actions.

Build with PowerShell 7, NSIS 3.13 or later, Node 24, Rust MSVC and 7-Zip. Run from the repository root.

```powershell
npm --prefix ui ci
npm --prefix ui run build
cargo build --release --locked -p zhub-tauri -p zhub-daemon --features zhub-tauri/custom-protocol
$zip = .\packaging\windows\Build-WindowsPortable.ps1 -OutputPath .\ZHub-Portable.zip
.\packaging\windows\Test-StartupOptions.ps1
.\packaging\windows\Test-FinishOptions.ps1
.\packaging\windows\Test-CloseZHub.ps1
.\packaging\windows\Build-WindowsSetup.ps1 -PortableZip $zip.Path -ExpectedPortableSHA256 $zip.Hash -OutputPath .\ZHub-Setup.exe
```

Specify `-Makensis` if NSIS is not in the default Tauri cache. The build downloads and checks Microsoft’s Authenticode signature on the bootstrapper, then extracts the resulting installer without executing it to verify its version and byte-for-byte payload. The installer itself is unsigned unless signed separately.

When installation starts, Setup closes the recognized copy in the current Windows session after checking prerequisites. Active connections can drop. ZHub gets up to six seconds to stop managed services. Older builds receive a window close request when possible. Setup can terminate a remaining process after verifying its installation path, requesting standard Windows elevation when needed. If files are still locked, the update stops before replacement. Uninstall still requires closing ZHub first.

If the Windows installation record is missing, Setup asks before adopting a recognized 1.0 copy in the default folder. Silent setup declines this prompt. If Setup cannot identify the files or the registered path differs, it offers to rename the entire default folder to the next available `ZHub.backup-N` before installing. The move happens only after confirmation, when installation starts and prerequisites have passed. Silent setup declines. Keep the backup until you have checked the new installation.

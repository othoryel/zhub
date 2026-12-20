# Windows Setup

The NSIS installer packages the same Windows executables as the published ZHub 1.0 portable ZIP. It installs per-user and does not start ZHub, the daemon, or any network service. If Microsoft Edge WebView2 is missing, Setup uses the Microsoft-signed Evergreen bootstrapper; that step requires internet access.

Build it with PowerShell 7, NSIS 3.13 or later, and 7-Zip. Pass a known-good portable ZIP and its checksum from the release. For example, from the repository root:

```powershell
.\packaging\windows\Build-WindowsSetup.ps1 `
  -PortableZip .\zhub-1.0-windows-x64-portable.zip `
  -ExpectedPortableSHA256 9327d06f8a250819d5f11c5604c2c2a6b4e83dc089cf93be4d6ad2714d330a7d `
  -OutputPath .\ZHub-1.0-Setup-x64.exe
```

Specify `-Makensis` if NSIS is not in the default Tauri cache. The build downloads and checks Microsoft’s Authenticode signature on the bootstrapper, then extracts the resulting installer without executing it to verify its version and byte-for-byte payload. The installer itself is unsigned unless signed separately.

Close ZHub from the tray before updating. If the Windows installation record is missing, Setup asks before adopting a recognized 1.0 copy in the default folder. Silent setup declines this prompt. If Setup cannot identify the files or the registered path differs, it offers to rename the entire default folder to the next available `ZHub.backup-N` before installing. The move happens only after confirmation, when installation starts and prerequisites have passed. Silent setup declines. Keep the backup until you have checked the new installation.

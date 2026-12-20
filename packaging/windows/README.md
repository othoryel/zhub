# Windows Setup

The NSIS installer packages the same Windows executables as the published ZHub 1.0 portable ZIP. It installs per-user and does not start ZHub, the daemon, or any network service. If Microsoft Edge WebView2 is missing, Setup uses the Microsoft-signed Evergreen bootstrapper; that step requires internet access.

Build it with PowerShell 7, NSIS 3.13 or later, and 7-Zip. Pass a known-good portable ZIP and its checksum from the release. For example, from the repository root:

```powershell
.\packaging\windows\Build-WindowsSetup.ps1 `
  -PortableZip .\zhub-1.0-windows-x64.zip `
  -ExpectedPortableSHA256 181083408963a8305ba8856d6c8e3c9ce5badbbf1c5c29cb32a1328dab04eaf5 `
  -OutputPath .\ZHub-1.0-Setup-x64.exe
```

Specify `-Makensis` if NSIS is not in the default Tauri cache. The build downloads and checks Microsoft’s Authenticode signature on the bootstrapper, then extracts the resulting installer without executing it to verify its version and byte-for-byte payload. The installer itself is unsigned unless signed separately.

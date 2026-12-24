# Windows Setup

This per-user installer packages ZHub for Windows x64. The finish page offers three independent choices. Launching ZHub in a normal window and creating a desktop shortcut are selected by default. An existing desktop link is shown as present and left unchanged. Sign-in startup defaults to off for a fresh install. When enabled the launcher requests normal Windows approval and starts ZHub minimized. Settings can change this choice. Keep the startup helper next to the executable. Silent setup skips all three actions.

Build with PowerShell 7, NSIS 3.13 or later, Node 24, Rust MSVC and 7-Zip. Run from the repository root.

```powershell
npm --prefix ui ci
npm --prefix ui run build
cargo build --release --locked -p zhub-tauri -p zhub-daemon --features zhub-tauri/custom-protocol
$zip = .\packaging\windows\Build-WindowsPortable.ps1 -OutputPath .\ZHub-Portable.zip
python packaging/windows/test_portable_recognition.py
python packaging/windows/test_payload_locks.py
.\packaging\windows\Test-StartupOptions.ps1
.\packaging\windows\Test-FinishOptions.ps1
.\packaging\windows\Test-CloseZHub.ps1
.\packaging\windows\Build-WindowsSetup.ps1 -PortableZip $zip.Path -ExpectedPortableSHA256 $zip.Hash -OutputPath .\ZHub-Setup.exe
```

The portable builder checks the ZHub product/version and every required input, creates the launcher in staging, verifies each archived file against its source and publishes the ZIP only after success. An existing output is never overwritten; a failed build does not replace or create it.

The x64 package requires executable AMD64/PE32+ images for ZHub, the daemon, and the proxy helper. The NSIS startup helper is an x86/I386 PE32 executable by design. Header checks establish the architecture, not whether a Rust binary was built with release optimizations.

For repeatable packaging on the same toolchain, optionally set `$env:SOURCE_DATE_EPOCH = '1735689600'` before running both builders. Use integer UTC Unix seconds from 1980-01-01 through 2107-12-31; ZIP entries round down to two-second precision. This changes only staging/archive timestamps. It does not change original PE files, signatures, or Rust compilation. With the same already-built runtime binaries, sources, NSIS/packaging toolchain and local verified WebView2 bootstrapper, `Test-WindowsReproducibleBuild.ps1 -PortableZip <known-good ZIP> -WebView2Bootstrapper <file> -ExpectedWebView2SHA256 <trusted digest>` verifies two raw Portable and Setup hashes and the eight uncompressed payload files. Omit the bootstrapper arguments to test only the portable package. Leave the environment variable unset for the usual input timestamps.

For an isolated Cargo target, pass `-ReleaseDir <CARGO_TARGET_DIR>/release` to the portable builder. For an offline setup build, supply `-WebView2Bootstrapper <file>` and `-ExpectedWebView2SHA256 <trusted digest>`. The build verifies the copied bytes and the Microsoft Authenticode signature before embedding the file; do not derive the trusted digest from an unverified download. Omitting these options keeps the usual Cargo output and Microsoft download. Run `Test-WindowsBuildInputs.ps1 -PortableZip <known-good ZIP>` to check isolated inputs and rejection of invalid local bootstrappers.

A portable copy needs the Microsoft Edge WebView2 Runtime. If the application never shows a window and that runtime is missing, Setup can check for it and offer installation. Only the bootstrapper is bundled: installing a missing runtime requires access to Microsoft. This does not diagnose a file-picker failure when the application window already opens.

Specify `-Makensis` if NSIS is not in the default Tauri cache. The build downloads and checks Microsoft’s Authenticode signature on the bootstrapper, then extracts the resulting installer without executing it to verify its version and byte-for-byte payload. The installer itself is unsigned unless signed separately.

When installation starts, Setup closes the recognized copy in the current Windows session after checking prerequisites. Active connections can drop. ZHub gets up to six seconds to stop managed services. Older builds receive a window close request when possible. Setup can terminate a remaining process after verifying its installation path, requesting standard Windows elevation when needed. If files are still locked, the update stops before replacement. Uninstall still requires closing ZHub first.

If the Windows installation record is missing, Setup asks before adopting a recognized portable copy from the 1.0, 1.1 or 1.2 series in the default folder. Silent setup declines this prompt. If Setup cannot identify the files or the registered path differs, it offers to rename the entire default folder to the next available `ZHub.backup-N` before installing. The move happens only after confirmation, when installation starts and prerequisites have passed. Silent setup declines. Keep the backup until you have checked the new installation.

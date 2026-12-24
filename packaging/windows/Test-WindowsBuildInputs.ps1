# Test isolated release inputs without starting ZHub, installing software, or using the network.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PortableZip,
    [string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe'),
    [string]$WebView2Bootstrapper,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedWebView2SHA256
)
$ErrorActionPreference = 'Stop'
if ([bool]$WebView2Bootstrapper -ne [bool]$ExpectedWebView2SHA256) {
    throw 'The optional offline Setup check requires a bootstrapper and its independently verified SHA256.'
}
# A local-input run must never silently fall back to a live download.
function Invoke-WebRequest { throw 'Unexpected network request in offline packaging test.' }
function Assert-Rejected([scriptblock]$Action, [string]$Expected) {
    try { & $Action | Out-Null }
    catch {
        if ($_.Exception.Message -like "*$Expected*") { return }
        throw
    }
    throw "Unexpected packaging success; expected: $Expected"
}
$base = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
$name = 'zhub-build-inputs-' + [guid]::NewGuid().ToString('N')
$temp = Join-Path $base $name
[void](New-Item $temp -ItemType Directory)
try {
    $binaries = Join-Path $temp 'cargo artifacts'
    [void](New-Item $binaries -ItemType Directory)
    $portable = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $PortableZip).Path)
    try {
        $inputs = @('zhub.exe', 'zhub-daemon.exe', 'tg-ws-proxy.exe')
        foreach ($file in $inputs) {
            $entry = $portable.GetEntry($file)
            if (!$entry) { throw "Missing input fixture: $file" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $binaries $file))
        }
    } finally { $portable.Dispose() }
    # A distinct, unchanged AMD64 fixture proves this target is actually used.
    # It is a stand-in from the supplied ZIP, not a proxy that will be run.
    [IO.File]::Copy((Join-Path $binaries 'zhub-daemon.exe'), (Join-Path $binaries 'tg-ws-proxy.exe'), $true)
    $originalLauncher = Join-Path $binaries 'zhub-startup.exe'
    [IO.File]::WriteAllBytes($originalLauncher, [byte[]](9,17,29))
    $originalLauncherHash = (Get-FileHash -LiteralPath $originalLauncher).Hash
    $zip = Join-Path $temp 'portable.zip'
    & "$PSScriptRoot/Build-WindowsPortable.ps1" -ReleaseDir $binaries -OutputPath $zip -Makensis $Makensis | Out-Null
    if ((Get-FileHash -LiteralPath $originalLauncher).Hash -ne $originalLauncherHash) {
        throw 'Portable build modified the input release directory.'
    }
    $digest = (Get-FileHash -LiteralPath $zip).Hash
    $actual = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($file in $inputs) {
            $stream = $actual.GetEntry($file).Open()
            try { $fromZip = (Get-FileHash -InputStream $stream).Hash } finally { $stream.Dispose() }
            if ($fromZip -ne (Get-FileHash -LiteralPath (Join-Path $binaries $file)).Hash) {
                throw "Packager did not use selected Cargo output: $file"
            }
        }
        if (!$actual.GetEntry('zhub-startup.exe')) { throw 'Missing rebuilt startup launcher' }
        $readme = [IO.StreamReader]::new($actual.GetEntry('README.txt').Open())
        try { $help = $readme.ReadToEnd() } finally { $readme.Dispose() }
        if (!$help.Contains('WebView2 Runtime') -or !$help.Contains('internet connection to Microsoft')) {
            throw 'Portable README must explain the missing runtime and online bootstrapper.'
        }
    } finally { $actual.Dispose() }

    # Real Windows version resources: unrelated PE with exactly the release version.
    $wrongMain = Join-Path $temp 'wrong product.exe'
    $testNsi = Join-Path $temp 'wrong-product.nsi'
    $wrongSource = @"
Unicode true
OutFile "$wrongMain"
Name "Foreign fixture"
RequestExecutionLevel user
SilentInstall silent
VIProductVersion "1.3.1.0"
VIAddVersionKey "ProductName" "Foreign product"
VIAddVersionKey "ProductVersion" "1.3.1"
VIAddVersionKey "FileVersion" "1.3.1.0"
VIAddVersionKey "FileDescription" "Fixture"
VIAddVersionKey "LegalCopyright" "Fixture"
Section
SectionEnd
"@
    Set-Content -LiteralPath $testNsi -Value $wrongSource -Encoding utf8
    & $Makensis '/V1' $testNsi
    if ($LASTEXITCODE) { throw 'Could not compile unrelated PE fixture' }
    $wrongInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo($wrongMain)
    if ($wrongInfo.ProductName -cne 'Foreign product' -or $wrongInfo.ProductVersion -cne '1.3.1') {
        throw 'Wrong-product fixture did not contain the requested PE metadata.'
    }
    $wrongTarget = Join-Path $temp 'unrelated Cargo output'
    [void](New-Item $wrongTarget -ItemType Directory)
    foreach ($file in 'zhub-daemon.exe','tg-ws-proxy.exe'){
        Copy-Item -LiteralPath (Join-Path $binaries $file) -Destination (Join-Path $wrongTarget $file)
    }
    Copy-Item -LiteralPath $wrongMain -Destination (Join-Path $wrongTarget 'zhub.exe')
    $wrongZip = Join-Path $temp 'wrong-release.zip'
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsPortable.ps1" -ReleaseDir $wrongTarget -OutputPath $wrongZip -Makensis $Makensis } 'ZHub 1.3.1'
    if (Test-Path -LiteralPath $wrongZip) { throw 'Misidentified binary produced a portable ZIP.' }
    Copy-Item -LiteralPath $zip -Destination $wrongZip
    $edited = [IO.Compression.ZipFile]::Open($wrongZip,'Update')
    try {
        $edited.GetEntry('zhub.exe').Delete()
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($edited,$wrongMain,'zhub.exe')
    } finally { $edited.Dispose() }
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsSetup.ps1" -PortableZip $wrongZip -ExpectedPortableSHA256 (Get-FileHash -LiteralPath $wrongZip).Hash -OutputPath (Join-Path $temp 'wrong-setup.exe') -WebView2Bootstrapper $wrongMain -ExpectedWebView2SHA256 ('0' * 64) } 'ZHub 1.3.1'

    # Catch a real, otherwise well-formed 32-bit PE accidentally staged as an x64 helper.
    [IO.File]::Copy((Join-Path $binaries 'zhub.exe'), (Join-Path $wrongTarget 'zhub.exe'), $true)
    [IO.File]::Copy($wrongMain, (Join-Path $wrongTarget 'tg-ws-proxy.exe'), $true)
    $badArch = Join-Path $temp 'invalid-architecture.zip'
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsPortable.ps1" -ReleaseDir $wrongTarget -OutputPath $badArch -Makensis $Makensis } 'AMD64'
    if (Test-Path -LiteralPath $badArch) { throw 'Wrong-architecture helper produced a portable ZIP.' }
    [IO.File]::WriteAllBytes((Join-Path $wrongTarget 'tg-ws-proxy.exe'), [byte[]](1,2,3))
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsPortable.ps1" -ReleaseDir $wrongTarget -OutputPath $badArch -Makensis $Makensis } 'AMD64'
    Copy-Item -LiteralPath $zip -Destination $badArch
    $edited = [IO.Compression.ZipFile]::Open($badArch,'Update')
    try {
        $edited.GetEntry('zhub-daemon.exe').Delete()
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($edited,$wrongMain,'zhub-daemon.exe')
    } finally { $edited.Dispose() }
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsSetup.ps1" -PortableZip $badArch -ExpectedPortableSHA256 (Get-FileHash -LiteralPath $badArch).Hash -OutputPath (Join-Path $temp 'wrong-arch-setup.exe') -WebView2Bootstrapper $wrongMain -ExpectedWebView2SHA256 ('0' * 64) } 'AMD64'

    $badLauncher = Join-Path $temp 'invalid-launcher.zip'
    Copy-Item -LiteralPath $zip -Destination $badLauncher
    $edited = [IO.Compression.ZipFile]::Open($badLauncher,'Update')
    try {
        $edited.GetEntry('zhub-startup.exe').Delete()
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($edited,(Join-Path $binaries 'zhub.exe'),'zhub-startup.exe')
    } finally { $edited.Dispose() }
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsSetup.ps1" -PortableZip $badLauncher -ExpectedPortableSHA256 (Get-FileHash -LiteralPath $badLauncher).Hash -OutputPath (Join-Path $temp 'wrong-launcher-setup.exe') -WebView2Bootstrapper $wrongMain -ExpectedWebView2SHA256 ('0' * 64) } 'I386'

    # Break input only in a private copy. Nothing under the real checkout is changed.
    $sourceRoot = (Resolve-Path -LiteralPath "$PSScriptRoot/../..").Path
    $copyRoot = Join-Path $temp ('fixture [repo] ' + [char]0x0416)
    foreach ($dir in 'packaging/windows','assets/zapret2/licenses','src-tauri/icons') {
        [void](New-Item -ItemType Directory -Path (Join-Path $copyRoot $dir))
    }
    foreach ($path in 'packaging/windows/Build-WindowsPortable.ps1','packaging/windows/Build-WindowsSetup.ps1','packaging/windows/Test-WindowsSetup.ps1','packaging/windows/zhub-setup.nsi','packaging/windows/close-zhub.nsh','packaging/windows/WindowsReleaseInputs.ps1','packaging/windows/zhub-startup.nsi','src-tauri/icons/icon.ico','THIRD_PARTY_NOTICES.md','assets/zapret2/licenses/Flowseal-LICENSE.txt') {
        Copy-Item -LiteralPath (Join-Path $sourceRoot $path) -Destination (Join-Path $copyRoot $path)
    }
    $builder = Join-Path $copyRoot 'packaging/windows/Build-WindowsPortable.ps1'
    $candidate = Join-Path $copyRoot 'atomic [portable].zip'
    $missing = 'assets/zapret2/licenses/Zapret2-LICENSE.txt'
    function Assert-NoPartialZip {
        $rejected = $false
        try { & $builder -ReleaseDir $binaries -OutputPath $candidate -Makensis $Makensis | Out-Null }
        catch { $rejected = $true }
        if (!$rejected) { throw 'Broken or locked input unexpectedly produced a portable ZIP.' }
        if (Test-Path -LiteralPath $candidate) { throw 'Failed build left a partial ZIP at the release path.' }
    }
    Assert-NoPartialZip
    Copy-Item -LiteralPath (Join-Path $sourceRoot $missing) -Destination (Join-Path $copyRoot $missing)
    $locked = [IO.File]::Open((Join-Path $copyRoot $missing), 'Open', 'Read', 'None')
    try { Assert-NoPartialZip } finally { $locked.Dispose() }
    & $builder -ReleaseDir $binaries -OutputPath $candidate -Makensis $Makensis | Out-Null
    $initial = (Get-FileHash -LiteralPath $candidate).Hash
    $rejected = $false
    try { & $builder -ReleaseDir $binaries -OutputPath $candidate -Makensis $Makensis | Out-Null }
    catch { $rejected = $true }
    if (!$rejected -or (Get-FileHash -LiteralPath $candidate).Hash -ne $initial) {
        throw 'Second build overwrote an existing artifact.'
    }

    if ($WebView2Bootstrapper) {
        $oddSetup = Join-Path $copyRoot 'offline [setup].exe'
        & (Join-Path $copyRoot 'packaging/windows/Build-WindowsSetup.ps1') -PortableZip $candidate -ExpectedPortableSHA256 $initial -OutputPath $oddSetup -Makensis $Makensis -WebView2Bootstrapper $WebView2Bootstrapper -ExpectedWebView2SHA256 $ExpectedWebView2SHA256 | Out-Null
        if (!(Test-Path -LiteralPath $oddSetup -PathType Leaf)) { throw 'Offline Setup was not published to the literal destination.' }
        'PASS: offline Setup built and inspected from a checkout and destination with square brackets, spaces and Cyrillic.'
    }
    if (@(Get-ChildItem -LiteralPath $copyRoot -Directory -Force -Filter '.zhub-portable-build-*').Count) {
        throw 'Portable packaging left a staging directory after success or failure.'
    }
    $fake = Join-Path $temp 'unsigned.exe'
    [IO.File]::WriteAllBytes($fake, [byte[]](1,2,3))
    $setup = Join-Path $temp 'never-built.exe'
    $argsForSetup = @{ PortableZip=$zip; ExpectedPortableSHA256=$digest; OutputPath=$setup; WebView2Bootstrapper=$fake }
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsSetup.ps1" @argsForSetup } 'ExpectedWebView2SHA256'
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsSetup.ps1" @argsForSetup -ExpectedWebView2SHA256 ('0' * 64) } 'bootstrapper checksum'
    Assert-Rejected { & "$PSScriptRoot/Build-WindowsSetup.ps1" @argsForSetup -ExpectedWebView2SHA256 (Get-FileHash $fake).Hash } 'signature'
    if (Test-Path -LiteralPath $setup) { throw 'An invalid bootstrapper produced an installer.' }
    'PASS: isolated Cargo inputs, release identity, atomic ZIP publication and offline bootstrapper verification.'
} finally {
    $full = [IO.Path]::GetFullPath($temp)
    if ((Split-Path -Parent $full).TrimEnd('\') -ne $base.TrimEnd('\') -or (Split-Path -Leaf $full) -cne $name) {
        throw 'Refused unexpected test cleanup path.'
    }
    Remove-Item -Recurse -LiteralPath $full
}
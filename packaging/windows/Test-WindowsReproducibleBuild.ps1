#Requires -Version 7.0
# Rebuild identical inputs twice. Only temp outputs are created; no installer is run.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PortableZip,
    [string]$WebView2Bootstrapper,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedWebView2SHA256,
    [string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe')
)
$ErrorActionPreference = 'Stop'
if ([bool]$WebView2Bootstrapper -ne [bool]$ExpectedWebView2SHA256) {
    throw 'For the Setup A/B check supply both the local bootstrapper and its independently verified SHA256.'
}
function Invoke-WebRequest { throw 'Unexpected network request in reproducible packaging check.' }
function Assert-BadEpoch([scriptblock]$Action, [string]$Out) {
    $rejected = $false
    try { & $Action | Out-Null }
    catch {
        if ($_.Exception.Message -notlike '*SOURCE_DATE_EPOCH*') { throw }
        $rejected = $true
    }
    if (!$rejected -or (Test-Path -LiteralPath $Out)) { throw "Invalid SOURCE_DATE_EPOCH produced an artifact: $Out" }
}
. (Join-Path $PSScriptRoot 'WindowsReleaseInputs.ps1')
$originalEpoch = [Environment]::GetEnvironmentVariable('SOURCE_DATE_EPOCH')
$base = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
$scratchName = 'zhub-repro-test-' + [guid]::NewGuid().ToString('N')
$scratch = Join-Path $base $scratchName
[void](New-Item $scratch -ItemType Directory)
$sourceZip = (Resolve-Path -LiteralPath $PortableZip).Path
$sourceHash = (Get-FileHash -LiteralPath $sourceZip).Hash
try {
    $bin = Join-Path $scratch 'frozen-cargo'
    [void](New-Item $bin -ItemType Directory)
    $source = [IO.Compression.ZipFile]::OpenRead($sourceZip)
    $inputs = @('zhub.exe','tg-ws-proxy.exe')
    try {
        foreach ($name in $inputs) {
            $entry = $source.GetEntry($name)
            if (!$entry) { throw "Missing runtime fixture: $name" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $bin $name))
        }
    } finally { $source.Dispose() }
    $files = @($sourceZip) + @($inputs | ForEach-Object {Join-Path $bin $_})
    if ($WebView2Bootstrapper) { $files += (Resolve-Path -LiteralPath $WebView2Bootstrapper).Path }
    $before = @{}
    foreach ($f in $files) { $before[$f] = @((Get-FileHash -LiteralPath $f).Hash,(Get-Item -LiteralPath $f).LastWriteTimeUtc.Ticks) }
    $badZip = Join-Path $scratch 'bad.zip'
    $badSetup = Join-Path $scratch 'bad.exe'
    foreach ($bad in 'not-a-date','-1','315532799','4354819200','1.5','9999999999999999999999999') {
        $env:SOURCE_DATE_EPOCH = $bad
        Assert-BadEpoch { & "$PSScriptRoot/Build-WindowsPortable.ps1" -ReleaseDir $bin -OutputPath $badZip -Makensis $Makensis } $badZip
        Assert-BadEpoch { & "$PSScriptRoot/Build-WindowsSetup.ps1" -PortableZip $sourceZip -ExpectedPortableSHA256 $sourceHash -OutputPath $badSetup -Makensis $Makensis } $badSetup
    }
    foreach ($bound in '315532800','4354819199') {
        $env:SOURCE_DATE_EPOCH = $bound
        $expected = [long]$bound - ([long]$bound % 2)
        if ((Get-ZHubReleaseEpoch).ToUnixTimeSeconds() -ne $expected) { throw "Incorrect ZIP boundary handling: $bound" }
    }
    $env:SOURCE_DATE_EPOCH = '1735689601' # an odd second: normalized to 2025-01-01 00:00:00 UTC
    $seen = @{}
    foreach ($run in 'a','b') {
        $dir = Join-Path $scratch $run
        [void](New-Item $dir -ItemType Directory)
        $zip = Join-Path $dir 'ZHub-1.4.2-Portable-x64.zip'
        $hash = (& "$PSScriptRoot/Build-WindowsPortable.ps1" -ReleaseDir $bin -OutputPath $zip -Makensis $Makensis).Hash
        $check = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            if ($check.Entries.Count -ne 7) { throw 'Unexpected entry count' }
            foreach ($e in $check.Entries) {
                if ($e.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss') -ne '2025-01-01 00:00:00') {
                    throw "Archive member has nondeterministic time: $($e.FullName)"
                }
            }
        } finally { $check.Dispose() }
        $seen["$run-zip"] = $hash
        if ($WebView2Bootstrapper) {
            $setup = Join-Path $dir 'ZHub-1.4.2-Setup-x64.exe'
            & "$PSScriptRoot/Build-WindowsSetup.ps1" -PortableZip $zip -ExpectedPortableSHA256 $hash -OutputPath $setup -Makensis $Makensis -WebView2Bootstrapper $WebView2Bootstrapper -ExpectedWebView2SHA256 $ExpectedWebView2SHA256 | Out-Null
            $seen["$run-setup"] = (Get-FileHash -LiteralPath $setup).Hash
        } elseif ($run -eq 'a') {
            # Ensure the default ZIP clock would differ, even on a fast test machine.
            Start-Sleep -Seconds 3
        }
    }
    if ($seen['a-zip'] -ne $seen['b-zip']) { throw 'Portable archives differ byte-for-byte.' }
    if ($WebView2Bootstrapper -and $seen['a-setup'] -ne $seen['b-setup']) { throw 'Setup executables differ byte-for-byte.' }
    # The timestamp control must not change any uncompressed file. Build the
    # conventional form from the very same inputs and compare payload hashes.
    Remove-Item -LiteralPath Env:SOURCE_DATE_EPOCH -ErrorAction SilentlyContinue
    $defaultZip = Join-Path $scratch 'default-time.zip'
    & "$PSScriptRoot/Build-WindowsPortable.ps1" -ReleaseDir $bin -OutputPath $defaultZip -Makensis $Makensis | Out-Null
    $defaultArchive = [IO.Compression.ZipFile]::OpenRead($defaultZip)
    $normalized = [IO.Compression.ZipFile]::OpenRead((Join-Path $scratch 'a/ZHub-1.4.2-Portable-x64.zip'))
    try {
        $items = @($normalized.Entries | Sort-Object FullName)
        if ($items.Count -ne 7 -or $defaultArchive.Entries.Count -ne $items.Count) { throw 'Unexpected payload count.' }
        $manifest = foreach ($entry in $items) {
            $other = $defaultArchive.GetEntry($entry.FullName)
            if (!$other -or $other.Length -ne $entry.Length) { throw "Payload mismatch: $($entry.FullName)" }
            $left = $entry.Open()
            try { $expectedHash = (Get-FileHash -InputStream $left -Algorithm SHA256).Hash } finally { $left.Dispose() }
            $right = $other.Open()
            try { $actualHash = (Get-FileHash -InputStream $right -Algorithm SHA256).Hash } finally { $right.Dispose() }
            if ($actualHash -ne $expectedHash) { throw "Release timestamp changed file bytes: $($entry.FullName)" }
            "$($entry.FullName) $($entry.Length) $expectedHash"
        }
        $manifestBytes = [Text.Encoding]::UTF8.GetBytes(($manifest -join [char]10))
        $manifestHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($manifestBytes))
    } finally { $normalized.Dispose(); $defaultArchive.Dispose() }
    foreach ($f in $files) {
        if ((Get-FileHash -LiteralPath $f).Hash -ne $before[$f][0] -or (Get-Item -LiteralPath $f).LastWriteTimeUtc.Ticks -ne $before[$f][1]) {
            throw "Input bytes or timestamp changed: $f"
        }
    }
    "PASS normalized vs default payload: 7/7, manifest $manifestHash"
    "PASS portable A/B: $($seen['a-zip'])"
    if ($WebView2Bootstrapper) { "PASS offline Setup A/B: $($seen['a-setup'])" }
} finally {
    if ($null -eq $originalEpoch) { Remove-Item -LiteralPath Env:SOURCE_DATE_EPOCH -ErrorAction SilentlyContinue }
    else { $env:SOURCE_DATE_EPOCH = $originalEpoch }
    $full = [IO.Path]::GetFullPath($scratch)
    if ((Split-Path -Parent $full).TrimEnd('\') -ne $base.TrimEnd('\') -or (Split-Path -Leaf $full) -cne $scratchName) {
        throw 'Refused unexpected test cleanup path.'
    }
    Remove-Item -Recurse -LiteralPath $full
}

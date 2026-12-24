[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe'),
    [string]$ReleaseDir
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'WindowsReleaseInputs.ps1')
$epoch = Get-ZHubReleaseEpoch
$root = (Resolve-Path -LiteralPath "$PSScriptRoot/../..").Path
$release = if ($PSBoundParameters.ContainsKey('ReleaseDir')) {
    if (-not (Test-Path -LiteralPath $ReleaseDir -PathType Container)) { throw "Cargo release directory not found: $ReleaseDir" }
    (Resolve-Path -LiteralPath $ReleaseDir).Path
} else { Join-Path $root 'target/release' }
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if (Test-Path -LiteralPath $out) { throw "Output already exists: $out" }
$parent = [IO.Path]::GetDirectoryName($out)
if (![IO.Directory]::Exists($parent)) { throw "Output directory not found: $parent" }

$inputs = [ordered]@{}
foreach ($name in 'zhub.exe','zhub-daemon.exe','tg-ws-proxy.exe'){
    $inputs[$name] = Join-Path $release $name
}
foreach ($name in 'THIRD_PARTY_NOTICES.md','assets/zapret2/licenses/Flowseal-LICENSE.txt','assets/zapret2/licenses/Zapret2-LICENSE.txt'){
    $inputs[$name] = Join-Path $root $name
}
foreach ($name in $inputs.Keys) {
    $path = $inputs[$name]
    if (!(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path).Length -le 0) {
        throw "Missing or empty portable input: $name"
    }
}
$ver = [Diagnostics.FileVersionInfo]::GetVersionInfo($inputs['zhub.exe'])
if ($ver.ProductName -ine 'zhub' -or $ver.ProductVersion -notin @('1.3.1','1.3.1.0')) {
    throw 'Expected ZHub 1.3.1 product metadata in zhub.exe.'
}

foreach ($name in 'zhub.exe','zhub-daemon.exe','tg-ws-proxy.exe') {
    Assert-ZHubPEArchitecture $inputs[$name]
}

# Stage next to the destination for a same-volume, no-overwrite publication.
# Never write the generated launcher into the Cargo inputs.
$scratch = Join-Path $parent ('.zhub-portable-build-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $scratch)
$candidate = Join-Path $scratch 'candidate.zip'
$launcher = Join-Path $scratch 'zhub-startup.exe'
$readme = Join-Path $scratch 'README.txt'
try {
    & $Makensis '/V2' "/DSTARTUP_OUT=$launcher" (Join-Path $PSScriptRoot 'zhub-startup.nsi') | Out-Host
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $launcher -PathType Leaf)) { throw 'NSIS failed to build ZHub Startup.' }
    Assert-ZHubPEArchitecture $launcher -Startup
    [IO.File]::WriteAllLines($readme, [string[]]@(
        'ZHub 1.3.1 for Windows 10/11 x64',
        'Extract the entire folder and run zhub.exe. Windows asks for administrator approval.',
        'Keep zhub-startup.exe beside zhub.exe for optional sign-in startup.',
        'VPN components are available in VPN > VPN components.',
        'If no ZHub window opens and Microsoft Edge WebView2 Runtime is missing, use ZHub Setup to check for it. Installing the missing runtime requires an internet connection to Microsoft.'
    ), [Text.UTF8Encoding]::new($false))
    $inputs['zhub-startup.exe'] = $launcher
    $inputs['README.txt'] = $readme
    $zip = [IO.Compression.ZipFile]::Open($candidate, 'Create')
    try {
        foreach ($name in $inputs.Keys) {
            if ($null -eq $epoch) {
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $inputs[$name], $name)
            } else {
                # Set metadata before opening the entry; never retimestamp an input file.
                $entry = $zip.CreateEntry($name, [IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = $epoch
                $src = [IO.File]::OpenRead($inputs[$name])
                try {
                    $dst = $entry.Open()
                    try { $src.CopyTo($dst) } finally { $dst.Dispose() }
                } finally { $src.Dispose() }
            }
        }
    } finally { $zip.Dispose() }

    $zip = [IO.Compression.ZipFile]::OpenRead($candidate)
    try {
        if ($zip.Entries.Count -ne $inputs.Count) { throw 'Unexpected portable ZIP entry count.' }
        foreach ($name in $inputs.Keys) {
            $entry = $zip.GetEntry($name)
            if (!$entry -or $entry.Length -le 0) { throw "Missing or empty packaged file: $name" }
            $stream = $entry.Open()
            try { $actual = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
            finally { $stream.Dispose() }
            if ($actual -ne (Get-FileHash -LiteralPath $inputs[$name] -Algorithm SHA256).Hash) {
                throw "Portable ZIP content mismatch: $name"
            }
        }
    } finally { $zip.Dispose() }

    # File.Move(source,destination) refuses to overwrite a file created since preflight.
    [IO.File]::Move($candidate, $out)
    Get-FileHash -LiteralPath $out -Algorithm SHA256
} finally {
    # Delete only the three known files in our uniquely created staging folder.
    foreach ($owned in $candidate,$launcher,$readme) { [IO.File]::Delete($owned) }
    [IO.Directory]::Delete($scratch)
}

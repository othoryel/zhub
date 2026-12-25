[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PortableZip,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedPortableSHA256,
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe'),
    [string]$SevenZip = '7z.exe',
    [string]$WebView2Bootstrapper,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedWebView2SHA256
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'WindowsReleaseInputs.ps1')
$epoch = Get-ZHubReleaseEpoch

$offline = $PSBoundParameters.ContainsKey('WebView2Bootstrapper')
if ($offline -and -not $PSBoundParameters.ContainsKey('ExpectedWebView2SHA256')) {
    throw 'An offline bootstrapper requires its independently verified ExpectedWebView2SHA256.'
}
$zip = (Resolve-Path -LiteralPath $PortableZip).Path
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([IO.Path]::GetExtension($out) -ine '.exe') { throw 'Output must be an .exe file.' }
if (Test-Path -LiteralPath $out) { throw "Output already exists: $out" }
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ine $ExpectedPortableSHA256) {
    throw 'The portable input ZIP does not match the expected release checksum.'
}

$base = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
$scratchName = 'zhub-setup-build-' + [Guid]::NewGuid().ToString('N')
$scratch = Join-Path $base $scratchName
[void](New-Item -ItemType Directory -Path $scratch)
try {
    $assets = @(
        'zhub.exe', 'zhub-startup.exe', 'tg-ws-proxy.exe', 'README.txt', 'THIRD_PARTY_NOTICES.md',
        'assets/zapret2/licenses/Flowseal-LICENSE.txt',
        'assets/zapret2/licenses/Zapret2-LICENSE.txt'
    )
    $portable = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($asset in $assets) {
            $matches = @($portable.Entries | Where-Object { $_.FullName.Replace('\','/') -ceq $asset })
            if ($matches.Count -ne 1 -or $matches[0].Length -le 0) { throw "Missing or ambiguous portable asset: $asset" }
            $dest = Join-Path $scratch $asset
            [void](New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force)
            [IO.Compression.ZipFileExtensions]::ExtractToFile($matches[0],$dest)
        }
    } finally { $portable.Dispose() }
    $ver = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $scratch 'zhub.exe'))
    if ($ver.ProductName -ine 'zhub' -or $ver.ProductVersion -notin @('1.4.2','1.4.2.0')) {
        throw 'Expected ZHub 1.4.2 product metadata in zhub.exe.'
    }

    foreach ($name in 'zhub.exe','tg-ws-proxy.exe') {
        Assert-ZHubPEArchitecture (Join-Path $scratch $name)
    }
    Assert-ZHubPEArchitecture (Join-Path $scratch 'zhub-startup.exe') -Startup

    $bootstrap = Join-Path $scratch 'MicrosoftEdgeWebview2Setup.exe'
    if ($offline) {
        [IO.File]::Copy((Resolve-Path -LiteralPath $WebView2Bootstrapper).Path, $bootstrap, $false)
    } else {
        Invoke-WebRequest -UseBasicParsing -Uri 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' -OutFile $bootstrap
    }
    if ($ExpectedWebView2SHA256 -and (Get-FileHash -LiteralPath $bootstrap -Algorithm SHA256).Hash -ine $ExpectedWebView2SHA256) {
        throw 'WebView2 bootstrapper checksum mismatch.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $bootstrap
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
        throw 'The Microsoft Authenticode signature on the WebView2 bootstrapper is not valid.'
    }

    if ($null -ne $epoch) {
        # Only private staging metadata changes. In particular, never modify the
        # input ZIP, original bootstrapper, Authenticode bytes, or trust checks.
        foreach ($asset in $assets) {
            [IO.File]::SetLastWriteTimeUtc((Join-Path $scratch $asset), $epoch.UtcDateTime)
        }
        [IO.File]::SetLastWriteTimeUtc($bootstrap, $epoch.UtcDateTime)
    }
    $candidate = Join-Path $scratch 'ZHub-1.4.2-Setup-x64.exe'
    & $Makensis '/V3' "/DPAYLOAD_DIR=$scratch" "/DSETUP_OUT=$candidate" (Join-Path $PSScriptRoot 'zhub-setup.nsi')
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw 'NSIS failed to build ZHub Setup.' }
    & (Join-Path $PSScriptRoot 'Test-WindowsSetup.ps1') -SetupPath $candidate -PortableZip $zip -Bootstrapper $bootstrap -SevenZip $SevenZip
    $outParent = Split-Path -Parent $out
    [void](New-Item -ItemType Directory -Path $outParent -Force)
    $staged = Join-Path $outParent ('.zhub-setup-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::Copy($candidate, $staged, $false)
        [IO.File]::Move($staged, $out)
    } finally {
        if (Test-Path -LiteralPath $staged) {
            Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
        }
    }
    Get-FileHash -LiteralPath $out -Algorithm SHA256
} finally {
    $target = [IO.Path]::GetFullPath($scratch)
    if ((Split-Path -Parent $target).TrimEnd('\') -ieq $base.TrimEnd('\') -and (Split-Path -Leaf $target) -ceq $scratchName) {
        Remove-Item -LiteralPath $target -Recurse
    } else { throw 'Refused unexpected build cleanup path.' }
}

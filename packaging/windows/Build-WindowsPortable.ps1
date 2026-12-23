[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe')
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$release = Join-Path $root 'target/release'
$launcher = Join-Path $release 'zhub-startup.exe'
& $Makensis '/V2' "/DSTARTUP_OUT=$launcher" (Join-Path $PSScriptRoot 'zhub-startup.nsi')
if ($LASTEXITCODE -ne 0) { throw 'NSIS failed to build ZHub Startup.' }
$files = @('zhub.exe', 'zhub-startup.exe', 'zhub-daemon.exe', 'tg-ws-proxy.exe')
$other = @('THIRD_PARTY_NOTICES.md', 'assets/zapret2/licenses/Flowseal-LICENSE.txt', 'assets/zapret2/licenses/Zapret2-LICENSE.txt')
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
foreach ($f in $files) {
    if (!(Test-Path -LiteralPath (Join-Path $release $f))) { throw "Missing $f" }
}
$zip = [IO.Compression.ZipFile]::Open($out, 'Create')
try {
    foreach ($f in $files + $other) {
        $base = if ($files -contains $f) { $release } else { $root }
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $base $f), $f)
    }
    $writer = [IO.StreamWriter]::new($zip.CreateEntry('README.txt').Open())
    try {
        $writer.WriteLine('ZHub 1.2.1 for Windows 10/11 x64')
        $writer.WriteLine('Extract the entire folder and run zhub.exe. Windows asks for administrator approval.')
        $writer.WriteLine('Keep zhub-startup.exe beside zhub.exe for optional sign-in startup.')
        $writer.WriteLine('VPN components are available in VPN > VPN components.')
    } finally { $writer.Dispose() }
} finally { $zip.Dispose() }
Get-FileHash -LiteralPath $out

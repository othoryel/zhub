
param(
    [Parameter(Mandatory)][string]$SetupPath,
    [Parameter(Mandatory)][string]$PortableZip,
    [Parameter(Mandatory)][string]$Bootstrapper,
    [string]$SevenZip = '7z.exe'
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $SetupPath -PathType Leaf)) { throw 'Required single-file Windows Setup is missing.' }
$setup = (Resolve-Path -LiteralPath $SetupPath).Path
$zip = (Resolve-Path -LiteralPath $PortableZip).Path
$bootstrap = (Resolve-Path -LiteralPath $Bootstrapper).Path
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($setup)
if ($info.ProductVersion -ne '1.3.1' -or $info.ProductName -ne 'ZHub') { throw 'Wrong Setup product metadata.' }
& $SevenZip t -bso0 -bsp0 $setup
if ($LASTEXITCODE -ne 0) { throw '7-Zip failed to test the installer payload.' }

$base = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
$scratchName = 'zhub-setup-test-' + [Guid]::NewGuid().ToString('N')
$scratch = Join-Path $base $scratchName
[void](New-Item -ItemType Directory -Path $scratch)
try {
    & $SevenZip x -y -bso0 -bsp0 "-o$scratch" $setup
    if ($LASTEXITCODE -ne 0) { throw 'Could not extract installer payload for verification.' }
    $actual = @(Get-ChildItem -LiteralPath $scratch -File -Recurse)
    $portable = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $names = @(
            'zhub.exe', 'zhub-startup.exe', 'zhub-daemon.exe', 'tg-ws-proxy.exe', 'README.txt', 'THIRD_PARTY_NOTICES.md',
            'Flowseal-LICENSE.txt', 'Zapret2-LICENSE.txt', 'MicrosoftEdgeWebview2Setup.exe'
        )
        foreach ($name in $names) {
            $found = @($actual | Where-Object Name -CEQ $name)
            if ($found.Count -ne 1) { throw "Expected one extracted $name; found $($found.Count)." }
            $hash = (Get-FileHash -LiteralPath $found[0].FullName -Algorithm SHA256).Hash
            if ($name -eq 'MicrosoftEdgeWebview2Setup.exe') {
                $known = (Get-FileHash -LiteralPath $bootstrap -Algorithm SHA256).Hash
                $signature = Get-AuthenticodeSignature -LiteralPath $found[0].FullName
                if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') { throw 'Embedded WebView2 publisher check failed.' }
            } else {
                $entry = @($portable.Entries | Where-Object Name -CEQ $name)
                if ($entry.Count -ne 1) { throw "Incorrect original entry count for $name." }
                $inputStream = $entry[0].Open()
                try { $known = (Get-FileHash -InputStream $inputStream -Algorithm SHA256).Hash } finally { $inputStream.Dispose() }
            }
            if ($hash -cne $known) { throw "Payload differs from verified input: $name" }
        }
        $licenses = @($actual | Where-Object {$_.Name -in @('Flowseal-LICENSE.txt','Zapret2-LICENSE.txt')})
        if (@($licenses | Where-Object { $_.FullName.Replace('\','/') -notlike '*/assets/zapret2/licenses/*' }).Count){throw 'License payload path is incorrect.'}
        $unexpected = @($actual | Where-Object {$_.Name -notin $names -and $_.Name -notin @('Uninstall.exe','[NSIS].nsi','System.dll','nsDialogs.dll','modern-wizard.bmp')})
        if ($unexpected.Count) { throw ("Unexpected NSIS payload file: " + (($unexpected | Select-Object -ExpandProperty Name) -join ", ")) }
    } finally { $portable.Dispose() }
    'Setup product version, archive integrity, all four executables, notices, and Microsoft bootstrapper verified without running the installer.'
} finally {
    $target = [IO.Path]::GetFullPath($scratch)
    if ((Split-Path -Parent $target).TrimEnd('\') -ieq $base.TrimEnd('\') -and (Split-Path -Leaf $target) -ceq $scratchName) {
        Remove-Item -LiteralPath $target -Recurse
    } else { throw 'Refused unexpected test cleanup path.' }
}

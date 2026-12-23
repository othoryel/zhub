# Test the production close routine on isolated NSIS fixtures. No real ZHub is used.
param([string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe'))
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) "zhub close $([guid]::NewGuid().ToString('N'))"
$other = Join-Path $root 'other'
[void](New-Item $other -ItemType Directory -Force)
$fixture = @'
Unicode true
OutFile "zhub.exe"
RequestExecutionLevel user
SilentInstall silent
Section
  System::Call 'kernel32::GetCurrentProcessId() i.r0'
  IfFileExists "$EXEDIR\legacy" ready
  System::Call 'kernel32::CreateEventW(p 0, i 0, i 0, w "io.github.othoryel.zhub-exit-$0") p.r1'
ready:
  FileOpen $2 "$EXEDIR\$0.ready" w
  FileClose $2
  IfFileExists "$EXEDIR\legacy" hang
  System::Call 'kernel32::WaitForSingleObject(p r1, i 20000) i.r2'
  StrCmp $2 0 0 hang
  IfFileExists "$EXEDIR\hang" hang
  SetErrorLevel 42
  Quit
hang:
  Sleep 20000
SectionEnd
'@
$test = @"
Unicode true
LangString PortableCloseFailed 1033 "Could not close the updating parent."
!include "LogicLib.nsh"
!include "$PSScriptRoot\close-zhub.nsh"
OutFile "close.exe"
RequestExecutionLevel user
SilentInstall silent
Function .onInit
  StrCpy `$INSTDIR "`$EXEDIR"
  Call HandleCloseOnly
FunctionEnd
Section
  Call CloseInstalledZHub
  SetErrorLevel `$NeedsElevation
SectionEnd
"@
$fixtures = @()
function Start-TestFixture([string]$path) {
    $proc = Start-Process $path -WindowStyle Hidden -PassThru
    $marker = Join-Path (Split-Path -Parent $path) "$($proc.Id).ready"
    foreach ($attempt in 1..100) {
        if (Test-Path -LiteralPath $marker) {return $proc}
        Start-Sleep -Milliseconds 40
    }
    if (!$proc.HasExited) {$proc.Kill()}
    throw 'Fixture did not start'
}
function Invoke-CloseTest([string]$argument = '', [int]$expected = 0) {
    $options = @{FilePath="$root\close.exe"; WindowStyle='Hidden'; PassThru=$true}
    if ($argument) {$options.ArgumentList = $argument}
    $testRun = Start-Process @options
    if (!$testRun.WaitForExit(15000)) { $testRun.Kill(); throw 'Close routine timed out' }
    if ($testRun.ExitCode -ne $expected) {throw "Unexpected close result for $argument"}
}
try {
    foreach ($name in 'fixture','test') {
        Set-Content "$root\$name.nsi" (Get-Variable -Name $name -ValueOnly) -Encoding utf8
        & $Makensis '/V2' "$root\$name.nsi"
        if ($LASTEXITCODE) {throw "Could not compile $name"}
    }
    Copy-Item "$root\zhub.exe" "$other\zhub.exe"
    Copy-Item "$root\zhub.exe" "$root\zhub-daemon.exe"
    Copy-Item "$root\zhub.exe" "$root\tg-ws-proxy.exe"
    $foreign = Start-TestFixture "$other\zhub.exe"
    $fixtures += $foreign
    Invoke-CloseTest
    foreach ($mode in 'normal','legacy','hang') {
        if ($mode -ne 'normal') {Set-Content "$root\$mode" 'test'}
        $app = Start-TestFixture "$root\zhub.exe"
        $fixtures += $app
        if ($mode -eq 'legacy') {
            $daemon = Start-TestFixture "$root\zhub-daemon.exe"
            $fixtures += $daemon
            $helper = Start-TestFixture "$root\tg-ws-proxy.exe"
            $fixtures += $helper
        }
        if ($mode -eq 'normal') {
            Invoke-CloseTest "--close-zhub=$other" 1
            if ($app.HasExited -or $foreign.HasExited) {throw 'Unexpected target accepted'}
            Invoke-CloseTest "--close-zhub=$root"
        } else {
            Invoke-CloseTest
        }
        if (!$app.WaitForExit(1000)) {throw "$mode ZHub still running"}
        if ($mode -eq 'normal' -and $app.ExitCode -ne 42) {throw 'Graceful shutdown not used'}
        if ($mode -ne 'normal' -and $app.ExitCode -ne 1) {throw "Unexpected $mode exit"}
        if ($mode -eq 'legacy' -and !$daemon.WaitForExit(1000)) {throw 'Daemon still running'}
        if ($mode -eq 'legacy' -and !$helper.WaitForExit(1000)) {throw 'Proxy helper still running'}
        if ($foreign.HasExited) {throw 'Other installation was closed'}
        if ($mode -ne 'normal') {Remove-Item -LiteralPath "$root\$mode"}
        "Verified $mode close and isolation of a second copy."
    }
} finally {
    foreach ($process in $fixtures) {
        if (!$process.HasExited) {$process.Kill(); [void]$process.WaitForExit(3000)}
    }
    $target = [IO.Path]::GetFullPath($root)
    if ((Split-Path -Parent $target) -ieq ([IO.Path]::GetTempPath()).TrimEnd('\') -and
        (Split-Path -Leaf $target) -match '^zhub close [0-9a-f]{32}$') {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}

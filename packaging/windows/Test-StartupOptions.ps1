# Compile the actual NSIS functions against an isolated, non-startup HKCU key.
param(
    [string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe')
)
$ErrorActionPreference = 'Stop'
$id = [guid]::NewGuid().ToString('N')
$root = Join-Path ([IO.Path]::GetTempPath()) "zhub-test-$id"
[void](New-Item $root -ItemType Directory)
$testkey = "Software\ZHubTests-$id"
$src = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'zhub-setup.nsi')
$start = $src.IndexOf('!macro MatchStartup')
$end = $src.IndexOf('Function SaveStartup')
if ($start -lt 0 -or $end -le $start) {throw 'Expected startup code missing'}
$func = $src.Substring($start,$end-$start)
if ($func.Contains('CurrentVersion\Run')) {throw 'Unexpected hardcoded Run path'}
$script = @"
Unicode true
!include "LogicLib.nsh"
!define RUNKEY "$testkey"
OutFile "$root\test.exe"
RequestExecutionLevel user
SilentInstall silent
LangString StartupError 1033 "test failed"
$func
"@
$script += [Environment]::NewLine + @'
Section
  StrCpy $INSTDIR "C:\Folder With Spaces\ZHub"
  Call EnableStartup
  ReadRegStr $0 HKCU "${RUNKEY}" "zhub"
  StrCmp $0 '"$INSTDIR\zhub-startup.exe" --minimized' +2
  SetErrorLevel 1
  WriteRegStr HKCU "${RUNKEY}" "zhub" '"$INSTDIR\zhub.exe"'
  Call EnableStartup
  ReadRegStr $0 HKCU "${RUNKEY}" "zhub"
  StrCmp $0 '"$INSTDIR\zhub-startup.exe"' +2
  SetErrorLevel 2
  !insertmacro MatchStartup
    DeleteRegValue HKCU "${RUNKEY}" "zhub"
  ${EndIf}
  ReadRegStr $0 HKCU "${RUNKEY}" "zhub"
  StrCmp $0 "" +2
  SetErrorLevel 3
  WriteRegStr HKCU "${RUNKEY}" "zhub" '"D:\Another\zhub.exe"'
  !insertmacro MatchStartup
    SetErrorLevel 4
  ${EndIf}
  DeleteRegKey HKCU "${RUNKEY}"
SectionEnd
'@
try {
    Set-Content -LiteralPath "$root\test.nsi" -Value $script -Encoding utf8
    & $Makensis '/V2' "$root\test.nsi"
    if ($LASTEXITCODE) {throw 'Could not compile startup checks'}
    $process = Start-Process -FilePath "$root\test.exe" -WindowStyle Hidden -Wait -PassThru
    if ($process.ExitCode) {throw "Startup check failed at step $($process.ExitCode)"}
    'Verified new install, upgrade, removal and unrelated startup path in isolated registry key.'
} finally {
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($testkey, $false)
    foreach ($name in 'test.exe','test.nsi') {
        Remove-Item -LiteralPath (Join-Path $root $name) -Force -ErrorAction SilentlyContinue
    }
    [IO.Directory]::Delete($root)
}

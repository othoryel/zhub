# Run the actual MUI finish page with temporary paths and a launch marker instead of UAC.
param([string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe'))
$ErrorActionPreference = 'Stop'
$id = [guid]::NewGuid().ToString('N')
$root = Join-Path ([IO.Path]::GetTempPath()) "zhub finish $id"
$key = "Software\ZHubTests-$id"
$src = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'zhub-setup.nsi')
function Get-SetupBlock([string]$start, [string]$end) {
    $a = $src.IndexOf($start)
    $b = $src.IndexOf($end, $a)
    if ($a -lt 0 -or $b -le $a) { throw "Missing $start" }
    $src.Substring($a, $b - $a)
}
$pages = Get-SetupBlock '!define MUI_FINISHPAGE_RUN' '!insertmacro MUI_UNPAGE_CONFIRM'
$functions = Get-SetupBlock 'LangString LaunchLabel' '!macro RequireClosed'
$functions = $functions.Replace('$DESKTOP\', '$EXEDIR\').Replace(
    'ExecShell "runas" "$INSTDIR\zhub.exe" "" SW_SHOWNORMAL',
    'WriteINIStr "$EXEDIR\test.ini" result launch 1')
if ($functions -match 'ExecShell|CurrentVersion\\Run|\$DESKTOP') {throw 'Test isolation failed'}
$pages = $pages.Replace('CUSTOMFUNCTION_SHOW PrepareFinish','CUSTOMFUNCTION_SHOW TestFinish')
$script = @"
Unicode true
!include "MUI2.nsh"
!define RUNKEY "$key"
!define ARP "$key"
OutFile "$root\test.exe"
Name "ZHub finish page test"
RequestExecutionLevel user
Var StartupCheckbox
$pages
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"
$functions
"@
$script += [Environment]::NewLine + @'
Function TestFinish
  StrCpy $INSTDIR "$EXEDIR"
  Call PrepareFinish
  ${NSD_GetState} $mui.FinishPage.Run $0
  ${NSD_GetState} $mui.FinishPage.ShowReadme $1
  ${NSD_GetState} $StartupCheckbox $2
  System::Call 'user32::IsWindowEnabled(p $mui.FinishPage.ShowReadme) i.r3'
  WriteINIStr "$EXEDIR\test.ini" result initial "$0$1$2$3"
  ReadINIStr $0 "$EXEDIR\test.ini" input launch
  ReadINIStr $1 "$EXEDIR\test.ini" input desktop
  ReadINIStr $2 "$EXEDIR\test.ini" input startup
  ${NSD_SetState} $mui.FinishPage.Run $0
  ${NSD_SetState} $mui.FinishPage.ShowReadme $1
  ${NSD_SetState} $StartupCheckbox $2
  System::Call 'user32::PostMessageW(p $HWNDPARENT, i ${WM_COMMAND}, p 1, p 0)'
FunctionEnd
Section
SectionEnd
'@
[void](New-Item $root -ItemType Directory)
$reg = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($key)
try {
    Set-Content "$root\test.nsi" $script -Encoding utf8
    & $Makensis '/V2' "$root\test.nsi"
    if ($LASTEXITCODE) {throw 'Finish page test compilation failed'}
    Copy-Item "$root\test.exe" "$root\zhub.exe"
    $shell = New-Object -ComObject WScript.Shell
    $link = "$root\ZHub.lnk"
    foreach ($case in 0..8) {
        $reg.DeleteValue('zhub', $false)
        if (Test-Path -LiteralPath $link) {Remove-Item -LiteralPath $link}
        $launch = $case -band 1
        $desktop = ($case -shr 1) -band 1
        $startup = ($case -shr 2) -band 1
        $initial = '1101'
        if ($case -eq 8) {
            $reg.SetValue('zhub', """$root\zhub-startup.exe"" --minimized")
            Set-Content $link 'existing' -NoNewline -Encoding ascii
            $initial = '1110'
            $desktop = 1
        }
        Set-Content "$root\test.ini" @('[input]',"launch=$launch","desktop=$desktop","startup=$startup") -Encoding ascii
        $proc = Start-Process "$root\test.exe" -WindowStyle Hidden -PassThru
        if (!$proc.WaitForExit(10000)) { $proc.Kill(); throw "Case $case timed out" }
        $log = Get-Content "$root\test.ini" -Raw
        if ($proc.ExitCode -or $log -notmatch "initial=$initial" -or
            ($log -match '(?s)\[result\].*launch=1') -ne [bool]$launch -or
            (Test-Path -LiteralPath $link) -ne [bool]$desktop -or
            [bool]$reg.GetValue('zhub') -ne [bool]$startup) {throw "Case $case failed $log"}
        if ($case -eq 8) {
            if ((Get-Content $link -Raw) -ne 'existing') {throw 'Existing shortcut replaced'}
        } elseif ($desktop -and $shell.CreateShortcut($link).TargetPath -ine "$root\zhub.exe") {
            throw 'Unexpected desktop target'
        }
    }
    'Verified all 8 finish options combinations, defaults, and preservation of an existing shortcut.'
} finally {
    $reg.Dispose()
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($key, $false)
    foreach ($name in 'test.exe','test.nsi','test.ini','ZHub.lnk','zhub.exe') {
        Remove-Item -LiteralPath (Join-Path $root $name) -Force -ErrorAction SilentlyContinue
    }
    [IO.Directory]::Delete($root)
}

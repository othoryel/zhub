param([string]$Makensis = (Join-Path $env:LOCALAPPDATA 'tauri/NSIS/makensis.exe'))
$ErrorActionPreference='Stop'
$root=Join-Path ([IO.Path]::GetTempPath()) ('zhub-handoff-'+[guid]::NewGuid().ToString('N'))
$portable=Join-Path $root 'portable'; $setup=Join-Path $root 'installed'
New-Item $portable,$setup -ItemType Directory -Force | Out-Null
# Capture/commit are independent: opening or cancelling the wizard must not interrupt a session.
$fixture=@"
Unicode true
RequestExecutionLevel user
SilentInstall silent
OutFile "zhub.exe"
Section
  IfFileExists "`$EXEDIR\legacy" 0 cooperative
  ; The legacy fixture has no exit event. It stays alive for the entire wizard.
  ExecWait '"$setup\zhub-fixture-installer.exe"' `$0
  IfErrors failed
  StrCmp `$0 0 0 legacy_refused
  SetErrorLevel 44
  Quit
legacy_refused:
  SetErrorLevel 45
  Quit
cooperative:
  System::Call 'kernel32::GetCurrentProcessId() i.r0'
  System::Call 'kernel32::CreateEventW(p 0, i 0, i 0, w "io.github.othoryel.zhub-exit-`$0") p.r1'
  Exec '"$setup\zhub-fixture-installer.exe"'
  IfErrors failed
  System::Call 'kernel32::WaitForSingleObject(p r1, i 4500) i.r2'
  StrCmp `$2 0 0 cancelled
  SetErrorLevel 42
  Quit
cancelled:
  SetErrorLevel 43
  Quit
failed:
  SetErrorLevel 1
SectionEnd
"@
# Use the same calls as the real installer. Without the portable handoff the
# installation can succeed, but its parent remains running and wins single-instance.
$prod=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'zhub-setup.nsi')
$capture=if($prod.Contains('Call CaptureUpdatingParent')){'Call CaptureUpdatingParent'}else{''}
$commit=if($prod.Contains('Call CloseUpdatingParent')){'Call CloseUpdatingParent'}else{''}
$test=@"
Unicode true
RequestExecutionLevel user
SilentInstall silent
OutFile "zhub-fixture-installer.exe"
LangString PortableCloseFailed 1033 "Could not close the updating parent."
!include "LogicLib.nsh"
!include "$PSScriptRoot\close-zhub.nsh"
Function .onInit
  StrCpy `$INSTDIR "`$EXEDIR"
  $capture
FunctionEnd
Section
  IfFileExists "`$EXEDIR\cancel" done
  $commit
  Call CloseInstalledZHub
  FileOpen `$1 "`$EXEDIR\installed" w
  FileClose `$1
done:
SectionEnd
"@
try {
  Set-Content -Encoding utf8 -LiteralPath "$portable/fixture.nsi" -Value $fixture
  Set-Content -Encoding utf8 -LiteralPath "$setup/fixture.nsi" -Value $test
  foreach($d in @($portable,$setup)){& $Makensis '/V2' "$d/fixture.nsi";if($LASTEXITCODE){throw 'fixture build failed'}}
  # All processes are isolated fixtures; no real user process or installation is changed.
  foreach($mode in @('cancel','commit','legacy-cancel','legacy-commit')){
    if(Test-Path "$setup/installed"){Remove-Item -LiteralPath "$setup/installed"}
    if($mode -like 'legacy-*'){Set-Content -LiteralPath "$portable/legacy" -Value 'test'}
    if($mode -like '*cancel'){Set-Content -LiteralPath "$setup/cancel" -Value 'test'}
    elseif(Test-Path "$setup/cancel"){Remove-Item -LiteralPath "$setup/cancel"}
    $p=Start-Process -FilePath "$portable/zhub.exe" -WindowStyle Hidden -PassThru
    if(!$p.WaitForExit(9000)){throw "Fixture timed out: $mode"}
    if($mode -eq 'cancel' -and ($p.ExitCode -ne 43 -or (Test-Path "$setup/installed"))){throw 'Cancelled upgrade interrupted the running client'}
    if($mode -eq 'commit' -and $p.ExitCode -ne 42){throw 'Portable updater parent was still alive after installing; new launch would reopen the old process'}
    if($mode -eq 'commit'){
      for($i=0;$i -lt 50 -and !(Test-Path "$setup/installed");$i++){Start-Sleep -Milliseconds 100}
      if(!(Test-Path "$setup/installed")){throw 'Installation did not continue after graceful exit'}
    }
    if($mode -eq 'legacy-cancel' -and ($p.ExitCode -ne 44 -or (Test-Path "$setup/installed"))){throw 'Cancelled legacy upgrade changed a running client'}
    if($mode -eq 'legacy-commit' -and ($p.ExitCode -ne 45 -or (Test-Path "$setup/installed"))){throw 'Installer reported success while its verified legacy portable parent was still alive'}
    Write-Output "PASS $mode"
  }
} finally {
  $full=[IO.Path]::GetFullPath($root)
  if((Split-Path -Parent $full) -ieq [IO.Path]::GetTempPath().TrimEnd('\') -and (Split-Path -Leaf $full) -match '^zhub-handoff-[0-9a-f]{32}$'){Remove-Item -LiteralPath $full -Recurse -Force}
}

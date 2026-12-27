!include "FileFunc.nsh"

; We run as a 32-bit NSIS process. PROCESSENTRY32W has a 36-byte header
; followed by WCHAR szExeFile[MAX_PATH]. Only inspect our application image names.
Var NeedsElevation

; Only the ZHub process which directly launched this installer can offer a
; portable handoff. Preserve its process AND cooperative event handles while
; the wizard is open. Do not close anything when the user cancels the wizard.
Var UpdatingParent
Var UpdatingExitEvent

Function CaptureUpdatingParent
  StrCpy $UpdatingParent 0
  StrCpy $UpdatingExitEvent 0
  System::Call 'kernel32::GetCurrentProcessId() i.r0'
  System::Call 'kernel32::CreateToolhelp32Snapshot(i 2, i 0) p.R1'
  StrCmp $R1 -1 done
  System::Alloc 556
  Pop $R2
  StrCmp $R2 0 close_snapshot
  System::Call '*$R2(i 556)'
  StrCpy $4 0
  System::Call 'kernel32::Process32FirstW(p R1, p R2) i.R3'
  ${While} $R3 != 0
    System::Call '*$R2(i, i, i .r2, i, i, i, i .r3)'
    ${If} $2 == $0
      StrCpy $4 $3
      ${ExitWhile}
    ${EndIf}
    System::Call 'kernel32::Process32NextW(p R1, p R2) i.R3'
  ${EndWhile}
  System::Free $R2
  System::Call 'kernel32::CloseHandle(p R1)'
  StrCmp $4 0 done
  ; Query and wait only. A portable process is never force-terminated.
  System::Call 'kernel32::OpenProcess(i 0x101000, i 0, i r4) p.r1'
  StrCmp $1 0 done
  System::Call 'kernel32::ProcessIdToSessionId(i r0, *i .r2) i.r3'
  StrCmp $3 0 release
  System::Call 'kernel32::ProcessIdToSessionId(i r4, *i .r5) i.r3'
  StrCmp $3 0 release
  StrCmp $2 $5 0 release
  ; Reject a recycled PID (a replacement process started after this setup).
  System::Call 'kernel32::GetProcessTimes(p -1, *l .r6, *l, *l, *l) i.r3'
  StrCmp $3 0 release
  System::Call 'kernel32::GetProcessTimes(p r1, *l .r7, *l, *l, *l) i.r3'
  StrCmp $3 0 release
  System::Int64Op $7 > $6
  Pop $3
  StrCmp $3 0 0 release
  System::Call 'kernel32::QueryFullProcessImageNameW(p r1, i 0, w .r6, *i ${NSIS_MAX_STRLEN}) i.r3'
  StrCmp $3 0 release
  StrCpy $3 $6 9 -9
  StrCmp $3 "\zhub.exe" 0 release
  ; The normal installed-copy routine already handles this case.
  StrCmp $6 "$INSTDIR\zhub.exe" release
  System::Call 'kernel32::OpenEventW(i 2, i 0, w "io.github.othoryel.zhub-exit-$4") p.r2'
  ; Remember a verified parent even if an old build did not create an exit event.
  ; We must never finish successfully while that original instance still runs.
  StrCpy $UpdatingParent $1
  StrCpy $UpdatingExitEvent $2
  Return
release:
  System::Call 'kernel32::CloseHandle(p r1)'
  Return
close_snapshot:
  System::Call 'kernel32::CloseHandle(p R1)'
done:
FunctionEnd

Function CloseUpdatingParent
  StrCmp $UpdatingParent 0 done
  System::Call 'kernel32::WaitForSingleObject(p $UpdatingParent, i 0) i.r0'
  StrCmp $0 0 release
  StrCmp $UpdatingExitEvent 0 failed
  System::Call 'kernel32::SetEvent(p $UpdatingExitEvent) i.r0'
  StrCmp $0 0 failed
  System::Call 'kernel32::WaitForSingleObject(p $UpdatingParent, i 10000) i.r0'
  StrCmp $0 0 release
failed:
  SetErrorLevel 1
  MessageBox MB_OK|MB_ICONSTOP "$(PortableCloseFailed)" /SD IDOK
  Abort
release:
  ${If} $UpdatingExitEvent != 0
    System::Call 'kernel32::CloseHandle(p $UpdatingExitEvent)'
  ${EndIf}
  System::Call 'kernel32::CloseHandle(p $UpdatingParent)'
  StrCpy $UpdatingExitEvent 0
  StrCpy $UpdatingParent 0
done:
FunctionEnd

Function HandleCloseOnly
  ; A privileged retry may only close the fixed installation for the same
  ; user. Never run the installer itself or accept an arbitrary target path.
  ${GetParameters} $0
  StrCpy $1 $0 13
  ${If} $1 == "--close-zhub="
    SetErrorLevel 1
    ${If} $0 == "--close-zhub=$INSTDIR"
      Call CloseInstalledZHub
      SetErrorLevel $NeedsElevation
    ${EndIf}
    Quit
  ${EndIf}
FunctionEnd

Function CloseInstalledZHub
  StrCpy $NeedsElevation 0
  System::Call 'kernel32::GetCurrentProcessId() i.r0'
  System::Call 'kernel32::ProcessIdToSessionId(i r0, *i .R0) i.r1'
  StrCmp $1 0 done
  System::Call 'kernel32::CreateToolhelp32Snapshot(i 2, i 0) p.R1'
  StrCmp $R1 -1 done
  System::Alloc 556
  Pop $R2
  StrCmp $R2 0 close_snapshot
  System::Call '*$R2(i 556)'
  System::Call 'kernel32::Process32FirstW(p R1, p R2) i.R3'
  ${While} $R3 != 0
    System::Call '*$R2(i, i, i .r2, i, i, i, i, i, i, &w260 .r3)'
    ${If} $3 == "zhub.exe"
    ${OrIf} $3 == "zhub-daemon.exe"
    ${OrIf} $3 == "tg-ws-proxy.exe"
    ${OrIf} $3 == "zhub-startup.exe"
    ${OrIf} $3 == "sing-box.exe"
    ${OrIf} $3 == "sing-box-lx.exe"
    ${OrIf} $3 == "winws.exe"
    ${OrIf} $3 == "winws2.exe"
    ${OrIf} $3 == "nfqws.exe"
    ${OrIf} $3 == "nfqws2.exe"
      System::Call 'kernel32::ProcessIdToSessionId(i r2, *i .r4) i.r5'
      ${If} $5 != 0
      ${AndIf} $4 == $R0
        Call CloseMatchingProcess
      ${EndIf}
    ${EndIf}
    System::Call 'kernel32::Process32NextW(p R1, p R2) i.R3'
  ${EndWhile}
  System::Free $R2
close_snapshot:
  System::Call 'kernel32::CloseHandle(p R1)'
done:
FunctionEnd

; $2 is the candidate PID, $3 the filename. Hold the original handle while
; acquiring additional rights, and verify the image on the terminating handle.
Function CloseMatchingProcess
  System::Call 'kernel32::OpenProcess(i 0x101000, i 0, i r2) p.r6'
  ${If} $6 == 0
    ; A non-elevated caller may have query permission but not SYNCHRONIZE.
    System::Call 'kernel32::OpenProcess(i 0x1000, i 0, i r2) p.r6'
    StrCmp $6 0 done
    System::Call 'kernel32::QueryFullProcessImageNameW(p r6, i 0, w .r4, *i ${NSIS_MAX_STRLEN}) i.r5'
    ${If} $5 != 0
    ${AndIf} $4 == "$INSTDIR\$3"
      StrCpy $NeedsElevation 1
    ${EndIf}
    Goto release
  ${EndIf}
  System::Call 'kernel32::QueryFullProcessImageNameW(p r6, i 0, w .r4, *i ${NSIS_MAX_STRLEN}) i.r5'
  StrCmp $5 0 release
  ; Engine helpers live below the installation root (usually data\bin).
  ; Match the verified path prefix so they are stopped before the folder is replaced.
  StrLen $5 "$INSTDIR\"
  StrCpy $7 $4 $5
  StrCmp $7 "$INSTDIR\" 0 release
  System::Call 'kernel32::OpenEventW(i 2, i 0, w "io.github.othoryel.zhub-exit-$2") p.r7'
  ${If} $7 != 0
    System::Call 'kernel32::SetEvent(p r7) i.r5'
    System::Call 'kernel32::CloseHandle(p r7)'
    ${If} $5 != 0
      ; The application has a 3s managed shutdown timeout.
      System::Call 'kernel32::WaitForSingleObject(p r6, i 6000) i.r5'
      StrCmp $5 0 release
    ${EndIf}
  ${ElseIf} $3 == "zhub.exe"
    ; Older builds without the exit event may close normally via WM_CLOSE.
    StrCpy $7 0
    find_window:
      System::Call 'user32::FindWindowExW(p 0, p r7, p 0, w "ZHub") p.r7'
      StrCmp $7 0 force
      System::Call 'user32::GetWindowThreadProcessId(p r7, *i .r4)'
      StrCmp $4 $2 0 find_window
      System::Call 'user32::PostMessageW(p r7, i 0x10, p 0, p 0) i.r5'
      StrCmp $5 0 force
      System::Call 'kernel32::WaitForSingleObject(p r6, i 4000) i.r5'
      StrCmp $5 0 release
  ${EndIf}
force:
  System::Call 'kernel32::OpenProcess(i 0x101001, i 0, i r2) p.r7'
  ${If} $7 == 0
    System::Call 'kernel32::WaitForSingleObject(p r6, i 0) i.r5'
    ${If} $5 == 258
      StrCpy $NeedsElevation 1
    ${EndIf}
    Goto release
  ${EndIf}
  System::Call 'kernel32::QueryFullProcessImageNameW(p r7, i 0, w .r4, *i ${NSIS_MAX_STRLEN}) i.r5'
  ${If} $5 != 0
  ${AndIf} $4 == "$INSTDIR\$3"
    System::Call 'kernel32::TerminateProcess(p r7, i 1) i.r5'
    System::Call 'kernel32::WaitForSingleObject(p r7, i 5000)'
  ${EndIf}
  System::Call 'kernel32::CloseHandle(p r7)'
release:
  System::Call 'kernel32::CloseHandle(p r6)'
done:
FunctionEnd

Unicode true
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WinVer.nsh"
!include "x64.nsh"
!include "close-zhub.nsh"

!ifndef PAYLOAD_DIR
  !error "Supply PAYLOAD_DIR from Build-WindowsSetup.ps1."
!endif
!ifndef SETUP_OUT
  !error "Supply SETUP_OUT from Build-WindowsSetup.ps1."
!endif

!define RUNKEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define PRODUCT "ZHub"
!define VERSION "1.5.0"
!define INSTPATH "$LOCALAPPDATA\Programs\ZHub"
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\ZHub"
!define WEBVIEW2 "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

Var BackupDir
Var StartupCheckbox
Name "ZHub 1.5.0"
OutFile "${SETUP_OUT}"
InstallDir "${INSTPATH}"
RequestExecutionLevel user
ShowInstDetails show
ShowUninstDetails show
BrandingText "ZHub 1.5.0"
Icon "..\..\src-tauri\icons\icon.ico"
UninstallIcon "..\..\src-tauri\icons\icon.ico"

VIProductVersion "1.5.0.0"
VIAddVersionKey /LANG=1033 "ProductName" "ZHub"
VIAddVersionKey /LANG=1033 "ProductVersion" "1.5.0"
VIAddVersionKey /LANG=1033 "FileVersion" "1.5.0.0"
VIAddVersionKey /LANG=1033 "FileDescription" "ZHub 1.5.0 Setup"
VIAddVersionKey /LANG=1033 "LegalCopyright" "ZHub contributors"

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "$(LaunchLabel)"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchZHub
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE SaveStartup
!define MUI_FINISHPAGE_SHOWREADME
!define MUI_FINISHPAGE_SHOWREADME_TEXT "$(DesktopLabel)"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION CreateDesktopShortcut
!define MUI_PAGE_CUSTOMFUNCTION_SHOW PrepareFinish
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"

LangString WrongPlatform ${LANG_ENGLISH} "ZHub requires 64-bit Windows 10 or Windows 11 on an x64 processor."
LangString WrongPlatform ${LANG_RUSSIAN} "Для ZHub нужна 64-разрядная Windows 10 или Windows 11 на процессоре x64."
LangString PreserveCopy ${LANG_ENGLISH} "Setup cannot identify all files in $INSTDIR. Rename this folder to $BackupDir and install ZHub at the original path? The old files will remain in the backup."
LangString PreserveCopy ${LANG_RUSSIAN} "Не удалось распознать установку в $INSTDIR. Сохранить всю папку под именем $BackupDir и установить ZHub заново по прежнему пути? Старые файлы останутся в резервной папке."
LangString PreserveError ${LANG_ENGLISH} "Could not move $INSTDIR. Close ZHub and any programs using this folder, then retry. Setup has not replaced any files."
LangString PreserveError ${LANG_RUSSIAN} "Не удалось переместить $INSTDIR. Закройте ZHub и программы, использующие эту папку, и повторите попытку. Файлы не заменены."
LangString RepairCopy ${LANG_ENGLISH} "ZHub was found in $INSTDIR without a matching installation record. Update the program files here and register this copy in Windows?"
LangString RepairCopy ${LANG_RUSSIAN} "В $INSTDIR найдена копия ZHub без соответствующей записи об установке. Обновить файлы программы в этой папке и зарегистрировать её в Windows?"
LangString CloseApp ${LANG_ENGLISH} "ZHub files are still in use. Exit ZHub from the system tray and try again."
LangString CloseApp ${LANG_RUSSIAN} "Файлы ZHub ещё используются. Выйдите из ZHub через значок в трее и повторите установку."
LangString PortableCloseFailed ${LANG_ENGLISH} "ZHub did not finish closing. Choose Quit in the tray for the copy which started this update, then run Setup again."
LangString PortableCloseFailed ${LANG_RUSSIAN} "ZHub не успел закрыться. Выйдите через трей из копии, которая запустила обновление, и повторите установку."
LangString ClosingApp ${LANG_ENGLISH} "Closing the installed copy of ZHub..."
LangString ClosingApp ${LANG_RUSSIAN} "Завершение работы установленной копии ZHub..."
LangString MissingRuntime ${LANG_ENGLISH} "ZHub needs Microsoft Edge WebView2. Setup can install it from Microsoft now (internet required). Continue?"
LangString MissingRuntime ${LANG_RUSSIAN} "Для ZHub нужен Microsoft Edge WebView2. Установить его с серверов Microsoft? Потребуется интернет."
LangString RuntimeError ${LANG_ENGLISH} "WebView2 installation did not complete. Check your internet connection or install the runtime from Microsoft, then run Setup again."
LangString RuntimeError ${LANG_RUSSIAN} "Не удалось установить WebView2. Проверьте интернет или установите компонент с сайта Microsoft, затем запустите установщик заново."
LangString InstallError ${LANG_ENGLISH} "Could not finish installing ZHub. Check available disk space and try again."
LangString InstallError ${LANG_RUSSIAN} "Установка ZHub не завершена. Проверьте свободное место и повторите попытку."

LangString LaunchLabel ${LANG_ENGLISH} "Launch ZHub now"
LangString LaunchLabel ${LANG_RUSSIAN} "Запустить ZHub после установки"
LangString LaunchError ${LANG_ENGLISH} "ZHub did not start. You can open it from the Start menu."
LangString LaunchError ${LANG_RUSSIAN} "ZHub не запущен. Его можно открыть через меню «Пуск»."
LangString DesktopExists ${LANG_ENGLISH} "ZHub desktop shortcut already exists"
LangString DesktopExists ${LANG_RUSSIAN} "Ярлык ZHub уже есть на рабочем столе"
LangString DesktopLabel ${LANG_ENGLISH} "Create a desktop shortcut"
LangString DesktopLabel ${LANG_RUSSIAN} "Создать ярлык на рабочем столе"
LangString DesktopError ${LANG_ENGLISH} "Could not create the shortcut. You can open ZHub from Start."
LangString DesktopError ${LANG_RUSSIAN} "Не удалось создать ярлык. Откройте ZHub через меню «Пуск»."

LangString StartupLabel ${LANG_ENGLISH} "Start ZHub at sign-in (Windows will ask for permission)"
LangString StartupLabel ${LANG_RUSSIAN} "Запускать ZHub при входе в Windows (с запросом прав)"
LangString StartupError ${LANG_ENGLISH} "Could not change startup. Check ZHub Settings."
LangString StartupError ${LANG_RUSSIAN} "Не удалось изменить автозапуск. Проверьте настройки ZHub."

!macro MatchStartup
  ReadRegStr $0 HKCU "${RUNKEY}" "zhub"
  ${If} $0 == '"$INSTDIR\zhub-startup.exe"'
  ${OrIf} $0 == '"$INSTDIR\zhub-startup.exe" --minimized'
  ${OrIf} $0 == '"$INSTDIR\zhub.exe"'
  ${OrIf} $0 == '"$INSTDIR\zhub.exe" --minimized'
!macroend

Function EnableStartup
  ReadRegStr $0 HKCU "${RUNKEY}" "zhub"
  StrCpy $1 ' --minimized'
  ${If} $0 == '"$INSTDIR\zhub-startup.exe"'
  ${OrIf} $0 == '"$INSTDIR\zhub.exe"'
    StrCpy $1 ""
  ${EndIf}
  ClearErrors
  WriteRegStr HKCU "${RUNKEY}" "zhub" '"$INSTDIR\zhub-startup.exe"$1'
  IfErrors 0 +2
  MessageBox MB_OK|MB_ICONEXCLAMATION "$(StartupError)" /SD IDOK
FunctionEnd

Function SaveStartup
  ${If} $StartupCheckbox == ""
  ${OrIf} $StartupCheckbox == "error"
    Return
  ${EndIf}
  ${NSD_GetState} $StartupCheckbox $2
  ${If} $2 == ${BST_CHECKED}
    Call EnableStartup
  ${Else}
    !insertmacro MatchStartup
      DeleteRegValue HKCU "${RUNKEY}" "zhub"
    ${EndIf}
  ${EndIf}
FunctionEnd

Function PrepareFinish
  ${If} ${RebootFlag}
    Return
  ${EndIf}
  ; MUI places Launch and Desktop at 90u and 110u respectively.
  ${NSD_CreateCheckbox} 120u 130u 195u 18u "$(StartupLabel)"
  Pop $StartupCheckbox
  SetCtlColors $StartupCheckbox "${MUI_TEXTCOLOR}" "${MUI_BGCOLOR}"
  !insertmacro MatchStartup
    ${NSD_Check} $StartupCheckbox
  ${EndIf}
  ${If} ${FileExists} "$DESKTOP\ZHub.lnk"
    ${NSD_SetText} $mui.FinishPage.ShowReadme "$(DesktopExists)"
    EnableWindow $mui.FinishPage.ShowReadme 0
  ${EndIf}
FunctionEnd

Function LaunchZHub
  SetOutPath "$INSTDIR"
  ClearErrors
  ExecShell "runas" "$INSTDIR\zhub.exe" "" SW_SHOWNORMAL
  IfErrors 0 +2
  MessageBox MB_OK|MB_ICONEXCLAMATION "$(LaunchError)" /SD IDOK
FunctionEnd

Function CreateDesktopShortcut
  IfFileExists "$DESKTOP\ZHub.lnk" done
  SetOutPath "$INSTDIR"
  ClearErrors
  CreateShortCut "$DESKTOP\ZHub.lnk" "$INSTDIR\zhub.exe" "" "$INSTDIR\zhub.exe" 0
  IfErrors failed
  GetFileTime "$DESKTOP\ZHub.lnk" $0 $1
  WriteRegStr HKCU "${ARP}" "DesktopShortcut" "$0:$1"
  Goto done
failed:
  MessageBox MB_OK|MB_ICONEXCLAMATION "$(DesktopError)" /SD IDOK
done:
FunctionEnd

!macro RequireClosed Path
  ${If} ${FileExists} "${Path}"
    System::Call 'kernel32::CreateFileW(w "${Path}", i 0x40000000, i 0, p 0, i 3, i 128, p 0) p.r0'
    ${If} $0 == -1
    ${OrIf} $0 == 4294967295
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(CloseApp)" /SD IDOK
      SetErrorLevel 1
      Abort
    ${EndIf}
    System::Call 'kernel32::CloseHandle(p r0)'
  ${EndIf}
!macroend

; Check every delivered executable before changing the first one. A startup
; helper can still be waiting for Windows elevation, even with no GUI.
!macro RequirePayloadClosed
  !insertmacro RequireClosed "$INSTDIR\zhub.exe"
  !insertmacro RequireClosed "$INSTDIR\zhub-daemon.exe"
  !insertmacro RequireClosed "$INSTDIR\tg-ws-proxy.exe"
  !insertmacro RequireClosed "$INSTDIR\zhub-startup.exe"
!macroend

Function .onInit
  ${IfNot} ${AtLeastWin10}
  ${OrIfNot} ${IsNativeAMD64}
    MessageBox MB_OK|MB_ICONSTOP "$(WrongPlatform)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  SetShellVarContext current
  StrCpy $INSTDIR "${INSTPATH}"
  Call HandleCloseOnly
  Call CaptureUpdatingParent
  SetRegView 32
  ReadRegStr $0 HKCU "${ARP}" "InstallLocation"
  ${If} $0 != $INSTDIR
    IfFileExists "$INSTDIR\zhub.exe" check_copy
    ; A directory can contain user data even if no ZHub executable remains.
    ; Allow clean reinstall when ONLY ZHub's own `data` directory is present.
    System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i.r1'
    ${If} $1 != -1
      System::Call 'shlwapi::PathIsDirectoryEmptyW(w "$INSTDIR") i.r1'
      ${If} $1 == 0
        ${If} ${FileExists} "$INSTDIR\data\*.*"
          FindFirst $2 $3 "$INSTDIR\*.*"
          ${DoWhile} $3 != ""
            ${If} $3 != "."
            ${AndIf} $3 != ".."
            ${AndIf} $3 != "data"
              FindClose $2
              Goto foreign
            ${EndIf}
            FindNext $2 $3
          ${Loop}
          FindClose $2
        ${Else}
          Goto foreign
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
  Return
check_copy:
  ; A valid ZHub executable is sufficient to update this fixed per-user path.
  ; Older installers did not ship every helper beside zhub.exe, so requiring
  ; zhub-daemon.exe, README.txt or a matching registry record caused needless
  ; backup prompts for perfectly valid installations.
  ClearErrors
  GetDLLVersion "$INSTDIR\zhub.exe" $1 $2
  IfErrors foreign
  ; GetDLLVersion returns major and minor packed in the high DWORD.
  ; Allow 1.0, 1.1, 1.2, 1.3, 1.4 and 1.5; the exact README signature is still checked below.
  IntCmpU $1 65536 0 foreign 0
  IntCmpU $1 65541 0 0 foreign
  ; Check the PE's own product identity as well as the surrounding layout.
  ; Read version resources only: do not load or run the candidate image.
  System::Call 'version::GetFileVersionInfoSizeW(w "$INSTDIR\zhub.exe", p 0) i.r3'
  StrCmp $3 0 foreign
  IntCmpU $3 1048576 0 0 foreign
  System::Alloc $3
  Pop $4
  StrCmp $4 0 foreign
  StrCpy $8 0
  System::Call 'version::GetFileVersionInfoW(w "$INSTDIR\zhub.exe", i 0, i r3, p r4) i.r5'
  StrCmp $5 0 resource_done
  System::Call 'version::VerQueryValueW(p r4, w "\VarFileInfo\Translation", *p .r6, *i .r7) i.r5'
  StrCmp $5 0 resource_done
  IntCmpU $7 4 0 resource_done 0
  System::Call '*$6(&i2 .r3, &i2 .r5)'
  IntFmt $3 "%04X" $3
  IntFmt $5 "%04X" $5
  System::Call 'version::VerQueryValueW(p r4, w "\StringFileInfo\$3$5\ProductName", *p .r6, *i .r7) i.r5'
  StrCmp $5 0 resource_done
  ; 'zhub' and its terminating NUL. Do not compare truncated product names.
  IntCmpU $7 5 0 resource_done resource_done
  System::Call '*$6(&w5 .r3)'
  StrCmp $3 "zhub" 0 resource_done
  StrCpy $8 1
resource_done:
  System::Free $4
  StrCmp $8 1 0 foreign
  ClearErrors
  FileOpen $1 "$INSTDIR\README.txt" r
  IfErrors confirm
  FileRead $1 $2
  FileClose $1
  StrCmp $2 "ZHub 1.0.3-preview for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.1.3 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.5.0 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.4.6 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.4.5 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.4.4 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.4.3 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.4.2 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.4.1 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.4.0 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.3.2 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.3.1 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.3.0 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.2.2 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.2.1 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.2.0 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.1.2 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.1.1 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.1 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.0.3-preview for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.1.3 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.5.0 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.4.6 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.4.5 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.4.4 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.4.3 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.4.2 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.4.1 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.4.0 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.3.2 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.3.1 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.3.0 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.2.2 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.2.1 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.2.0 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.1.2 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.1.1 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.1 for Windows 10/11 x64$\n" confirm
  StrCmp $2 "ZHub 1.0 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.0 for Windows 10/11 x64$\n" confirm foreign
confirm:
  ; A validated ZHub executable is safe to update in place. Do not ask the
  ; user to adopt a missing or stale uninstall record.
  Return
foreign:
  ; Only plan the move here. Cancelling the wizard must leave the folder intact.
  StrCpy $1 0
next_backup:
  IntOp $1 $1 + 1
  StrCpy $BackupDir "$INSTDIR.backup-$1"
  IfFileExists "$BackupDir" next_backup
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(PreserveCopy)" /SD IDNO IDYES preserve
  SetErrorLevel 1
  Abort
preserve:
  Return
FunctionEnd

Function PreservePreviousFolder
  StrCmp $BackupDir "" done
  ; MoveFileW never replaces a destination created after the prompt.
  System::Call 'kernel32::MoveFileW(w "$INSTDIR", w "$BackupDir") i.r0'
  StrCmp $0 0 failed
  DetailPrint "$INSTDIR -> $BackupDir"
  StrCpy $BackupDir ""
done:
  Return
failed:
  MessageBox MB_OK|MB_ICONSTOP "$(PreserveError)" /SD IDOK
  SetErrorLevel 1
  Abort
FunctionEnd

Function WebView2Version
  ClearErrors
  ReadRegStr $0 HKLM "${WEBVIEW2}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    ClearErrors
    ReadRegStr $0 HKCU "${WEBVIEW2}" "pv"
  ${EndIf}
  Push $0
FunctionEnd

Section "ZHub"
  !insertmacro RequireClosed "$INSTDIR\Uninstall.exe"

  Call WebView2Version
  Pop $0
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    IfSilent install_runtime 0
    MessageBox MB_YESNO|MB_ICONQUESTION "$(MissingRuntime)" IDYES install_runtime
    SetErrorLevel 1
    Abort
install_runtime:
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    ClearErrors
    File "${PAYLOAD_DIR}\MicrosoftEdgeWebview2Setup.exe"
    IfErrors runtime_failed
    ExecWait '"$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" /silent /install' $1
    IfErrors runtime_failed
    Call WebView2Version
    Pop $0
    ${If} $0 == ""
    ${OrIf} $0 == "0.0.0.0"
      Goto runtime_failed
    ${EndIf}
  ${EndIf}

  ; Handoff only after prerequisites and the user has committed to installation.
  Call CloseUpdatingParent
  ; Only stop a recognized copy, after prerequisites and user confirmation.
  ${If} $BackupDir == ""
  ${AndIf} ${FileExists} "$INSTDIR\zhub.exe"
    DetailPrint "$(ClosingApp)"
    Call CloseInstalledZHub
    ${If} $NeedsElevation == 1
      ExecShellWait "runas" "$EXEPATH" "--close-zhub=$INSTDIR" SW_HIDE $0
    ${EndIf}
  ${EndIf}
  !insertmacro RequirePayloadClosed
  Call PreservePreviousFolder
  ClearErrors
  SetOutPath "$INSTDIR"
  File "${PAYLOAD_DIR}\zhub.exe"
  File "${PAYLOAD_DIR}\zhub-startup.exe"
  Delete "$INSTDIR\zhub-daemon.exe"
  File "${PAYLOAD_DIR}\tg-ws-proxy.exe"
  File "${PAYLOAD_DIR}\README.txt"
  File "${PAYLOAD_DIR}\THIRD_PARTY_NOTICES.md"
  IfErrors could_not_install

  ClearErrors
  SetOutPath "$INSTDIR\assets\zapret2\licenses"
  File "${PAYLOAD_DIR}\assets\zapret2\licenses\Flowseal-LICENSE.txt"
  File "${PAYLOAD_DIR}\assets\zapret2\licenses\Zapret2-LICENSE.txt"
  IfErrors could_not_install

  ClearErrors
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  Delete "$SMPROGRAMS\Маршрутизация.lnk"
  CreateShortCut "$SMPROGRAMS\ZHub.lnk" "$INSTDIR\zhub.exe"
  WriteRegStr HKCU "${ARP}" "DisplayName" "ZHub 1.5.0"
  WriteRegStr HKCU "${ARP}" "DisplayVersion" "1.5.0"
  WriteRegStr HKCU "${ARP}" "DisplayIcon" "$INSTDIR\zhub.exe"
  WriteRegStr HKCU "${ARP}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${ARP}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${ARP}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKCU "${ARP}" "URLInfoAbout" "https://github.com/othoryel/zhub"
  WriteRegDWORD HKCU "${ARP}" "NoModify" 1
  WriteRegDWORD HKCU "${ARP}" "NoRepair" 1
  IfErrors could_not_install
  Goto install_done

runtime_failed:
  MessageBox MB_OK|MB_ICONSTOP "$(RuntimeError)" /SD IDOK
  SetErrorLevel 1
  Abort

could_not_install:
  MessageBox MB_OK|MB_ICONSTOP "$(InstallError)" /SD IDOK
  SetErrorLevel 1
  Abort
install_done:
SectionEnd

Function un.onInit
  SetShellVarContext current
  SetRegView 32
  ${If} $INSTDIR != "${INSTPATH}"
    SetErrorLevel 1
    Abort
  ${EndIf}
FunctionEnd

Section "Uninstall"
  !insertmacro RequirePayloadClosed
  ClearErrors
  !insertmacro MatchStartup
    DeleteRegValue HKCU "${RUNKEY}" "zhub"
  ${EndIf}
  ClearErrors
  Delete "$INSTDIR\zhub-startup.exe"
  Delete "$INSTDIR\zhub.exe"
  Delete "$INSTDIR\zhub-daemon.exe"
  Delete "$INSTDIR\tg-ws-proxy.exe"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\assets\zapret2\licenses\Flowseal-LICENSE.txt"
  Delete "$INSTDIR\assets\zapret2\licenses\Zapret2-LICENSE.txt"
  IfErrors uninstall_errors
  RMDir "$INSTDIR\assets\zapret2\licenses"
  RMDir "$INSTDIR\assets\zapret2"
  RMDir "$INSTDIR\assets"
  Delete "$SMPROGRAMS\ZHub.lnk"
  Delete "$SMPROGRAMS\Маршрутизация.lnk"
  ; Only remove the unmodified link created by this installation.
  ${If} ${FileExists} "$DESKTOP\ZHub.lnk"
    ReadRegStr $2 HKCU "${ARP}" "DesktopShortcut"
    GetFileTime "$DESKTOP\ZHub.lnk" $0 $1
    ${If} $2 == "$0:$1"
      Delete "$DESKTOP\ZHub.lnk"
    ${EndIf}
  ${EndIf}
  DeleteRegKey HKCU "${ARP}"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  Goto uninstall_done
uninstall_errors:
  MessageBox MB_OK|MB_ICONEXCLAMATION "$(CloseApp)" /SD IDOK
  SetErrorLevel 1
  Abort
uninstall_done:
SectionEnd

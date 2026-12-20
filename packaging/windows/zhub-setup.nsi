Unicode true
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WinVer.nsh"
!include "x64.nsh"

!ifndef PAYLOAD_DIR
  !error "Supply PAYLOAD_DIR from Build-WindowsSetup.ps1."
!endif
!ifndef SETUP_OUT
  !error "Supply SETUP_OUT from Build-WindowsSetup.ps1."
!endif

!define PRODUCT "ZHub"
!define VERSION "1.0"
!define INSTPATH "$LOCALAPPDATA\Programs\ZHub"
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\ZHub"
!define WEBVIEW2 "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

Var BackupDir
Name "ZHub 1.0 (build 2)"
OutFile "${SETUP_OUT}"
InstallDir "${INSTPATH}"
RequestExecutionLevel user
ShowInstDetails show
ShowUninstDetails show
BrandingText "ZHub 1.0"
Icon "..\..\src-tauri\icons\icon.ico"
UninstallIcon "..\..\src-tauri\icons\icon.ico"

VIProductVersion "1.0.0.0"
VIAddVersionKey /LANG=1033 "ProductName" "ZHub"
VIAddVersionKey /LANG=1033 "ProductVersion" "1.0"
VIAddVersionKey /LANG=1033 "FileVersion" "1.0.0.0"
VIAddVersionKey /LANG=1033 "FileDescription" "ZHub 1.0 Setup"
VIAddVersionKey /LANG=1033 "LegalCopyright" "ZHub contributors"

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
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
LangString RepairCopy ${LANG_ENGLISH} "ZHub 1.0 was found in $INSTDIR without a matching installation record. Update the program files here and register this copy in Windows?"
LangString RepairCopy ${LANG_RUSSIAN} "В $INSTDIR найдена копия ZHub 1.0 без соответствующей записи об установке. Обновить файлы программы в этой папке и зарегистрировать её в Windows?"
LangString CloseApp ${LANG_ENGLISH} "Close ZHub and its background process before continuing."
LangString CloseApp ${LANG_RUSSIAN} "Закройте ZHub и его фоновый процесс перед продолжением."
LangString MissingRuntime ${LANG_ENGLISH} "ZHub needs Microsoft Edge WebView2. Setup can install it from Microsoft now (internet required). Continue?"
LangString MissingRuntime ${LANG_RUSSIAN} "Для ZHub нужен Microsoft Edge WebView2. Установить его с серверов Microsoft? Потребуется интернет."
LangString RuntimeError ${LANG_ENGLISH} "WebView2 installation did not complete. Check your internet connection or install the runtime from Microsoft, then run Setup again."
LangString RuntimeError ${LANG_RUSSIAN} "Не удалось установить WebView2. Проверьте интернет или установите компонент с сайта Microsoft, затем запустите установщик заново."
LangString InstallError ${LANG_ENGLISH} "Could not finish installing ZHub. Check available disk space and try again."
LangString InstallError ${LANG_RUSSIAN} "Установка ZHub не завершена. Проверьте свободное место и повторите попытку."

LangString DesktopLabel ${LANG_ENGLISH} "Create a desktop shortcut"
LangString DesktopLabel ${LANG_RUSSIAN} "Создать ярлык на рабочем столе"
LangString DesktopError ${LANG_ENGLISH} "Could not create the shortcut. You can open ZHub from Start."
LangString DesktopError ${LANG_RUSSIAN} "Не удалось создать ярлык. Откройте ZHub через меню «Пуск»."

Function PrepareFinish
  ${If} ${FileExists} "$DESKTOP\ZHub.lnk"
    ${NSD_Uncheck} $mui.FinishPage.ShowReadme
    ShowWindow $mui.FinishPage.ShowReadme ${SW_HIDE}
  ${EndIf}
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

Function .onInit
  ${IfNot} ${AtLeastWin10}
  ${OrIfNot} ${IsNativeAMD64}
    MessageBox MB_OK|MB_ICONSTOP "$(WrongPlatform)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  SetShellVarContext current
  StrCpy $INSTDIR "${INSTPATH}"
  SetRegView 32
  ReadRegStr $0 HKCU "${ARP}" "InstallLocation"
  ${If} $0 != $INSTDIR
    IfFileExists "$INSTDIR\zhub.exe" check_copy
    IfFileExists "$INSTDIR\zhub-daemon.exe" foreign
    IfFileExists "$INSTDIR\Uninstall.exe" foreign
  ${EndIf}
  Return
check_copy:
  ; A portable or orphaned 1.0 install must match the shipped layout.
  ; Never adopt it silently or redirect an existing registration elsewhere.
  StrCmp $0 "" 0 foreign
  IfFileExists "$INSTDIR\zhub-daemon.exe" 0 foreign
  IfFileExists "$INSTDIR\THIRD_PARTY_NOTICES.md" 0 foreign
  ClearErrors
  GetDLLVersion "$INSTDIR\zhub.exe" $1 $2
  IfErrors foreign
  IntCmp $1 65536 0 foreign foreign
  ClearErrors
  FileOpen $1 "$INSTDIR\README.txt" r
  IfErrors foreign
  FileRead $1 $2
  FileClose $1
  StrCmp $2 "ZHub 1.0 for Windows 10/11 x64$\r$\n" confirm
  StrCmp $2 "ZHub 1.0 for Windows 10/11 x64$\n" confirm foreign
confirm:
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(RepairCopy)" /SD IDNO IDYES repair
  SetErrorLevel 1
  Abort
repair:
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
  !insertmacro RequireClosed "$INSTDIR\zhub.exe"
  !insertmacro RequireClosed "$INSTDIR\zhub-daemon.exe"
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

  Call PreservePreviousFolder
  ClearErrors
  SetOutPath "$INSTDIR"
  File "${PAYLOAD_DIR}\zhub.exe"
  File "${PAYLOAD_DIR}\zhub-daemon.exe"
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
  CreateShortCut "$SMPROGRAMS\ZHub.lnk" "$INSTDIR\zhub.exe"
  WriteRegStr HKCU "${ARP}" "DisplayName" "ZHub 1.0"
  WriteRegStr HKCU "${ARP}" "DisplayVersion" "1.0"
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
  !insertmacro RequireClosed "$INSTDIR\zhub.exe"
  !insertmacro RequireClosed "$INSTDIR\zhub-daemon.exe"
  ClearErrors
  Delete "$INSTDIR\zhub.exe"
  Delete "$INSTDIR\zhub-daemon.exe"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\assets\zapret2\licenses\Flowseal-LICENSE.txt"
  Delete "$INSTDIR\assets\zapret2\licenses\Zapret2-LICENSE.txt"
  IfErrors uninstall_errors
  RMDir "$INSTDIR\assets\zapret2\licenses"
  RMDir "$INSTDIR\assets\zapret2"
  RMDir "$INSTDIR\assets"
  Delete "$SMPROGRAMS\ZHub.lnk"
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

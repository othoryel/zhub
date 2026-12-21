Unicode true
!include "FileFunc.nsh"
Name "ZHub Startup"
OutFile "${STARTUP_OUT}"
RequestExecutionLevel user
SilentInstall silent
AutoCloseWindow true
Icon "..\..\src-tauri\icons\icon.ico"

; Startup entries run at normal integrity. Ask the shell to start only
; the adjacent ZHub executable. Never forward arbitrary arguments.
Section
  ${GetParameters} $0
  StrCmp $0 "--minimized" +2
  StrCpy $0 ""
  SetOutPath "$EXEDIR"
  ExecShell "runas" "$EXEDIR\zhub.exe" "$0"
  IfErrors 0 +2
  SetErrorLevel 1
SectionEnd

; Connection Monitor setup for NSIS 3.
;
; Build from the project root:
;   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-installer.ps1
;
; The setup installs the built window into Program Files, writes the uninstall record,
; and gives the program a Start menu entry and a desktop shortcut. The definitions
; (VERSION, VI_VERSION, DIST, OUTFILE, ICON) come from the build script.

Unicode true
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!ifndef VERSION
  !define VERSION "5.2.0"
!endif
!ifndef VI_VERSION
  !define VI_VERSION "5.2.0.0"
!endif
!ifndef DIST
  !error "DIST is not defined; run scripts\build-installer.ps1"
!endif
!ifndef OUTFILE
  !error "OUTFILE is not defined; run scripts\build-installer.ps1"
!endif
!ifndef ICON
  !error "ICON is not defined; run scripts\build-installer.ps1"
!endif

!define APP_NAME "Connection Monitor"
!define APP_EXE "ConnectMonitor.App.exe"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ConnectMonitor"

; A running copy keeps its exe locked, so both the setup and the uninstaller ask first.
; tasklist prints "no tasks" and returns 1 when nothing matched, so 0 here means "running".
!macro APP_IS_RUNNING
  nsExec::Exec 'cmd.exe /c tasklist.exe /FI "IMAGENAME eq ${APP_EXE}" /NH | find.exe /I "${APP_EXE}"'
  Pop $0
!macroend

Name "${APP_NAME} ${VERSION}"
Caption "${APP_NAME} ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\ConnectMonitor"
InstallDirRegKey HKLM "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel admin
BrandingText "${APP_NAME} ${VERSION}"

VIProductVersion "${VI_VERSION}"
VIAddVersionKey /LANG=1049 "ProductName" "${APP_NAME}"
VIAddVersionKey /LANG=1049 "FileDescription" "${APP_NAME} Setup"
VIAddVersionKey /LANG=1049 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "LegalCopyright" "Copyright (c) 2026 kabzon93region"

!define MUI_ABORTWARNING
!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"

!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "$(RUN_APP)"
!define MUI_FINISHPAGE_RUN_NOTCHECKED

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "Russian"
!insertmacro MUI_LANGUAGE "English"

LangString NEED_X64 ${LANG_RUSSIAN} "Эта версия Connection Monitor рассчитана на 64-разрядную Windows."
LangString NEED_X64 ${LANG_ENGLISH} "This Connection Monitor build requires 64-bit Windows."
LangString RUN_APP ${LANG_RUSSIAN} "Запустить Connection Monitor"
LangString RUN_APP ${LANG_ENGLISH} "Run Connection Monitor"
LangString APP_RUNNING ${LANG_RUSSIAN} "Connection Monitor уже запущен. Закрыть его и продолжить установку?"
LangString APP_RUNNING ${LANG_ENGLISH} "Connection Monitor is running. Close it and continue?"
LangString APP_RUNNING_NO ${LANG_RUSSIAN} "Закройте программу и запустите установку снова."
LangString APP_RUNNING_NO ${LANG_ENGLISH} "Close the program and run the setup again."
LangString NEED_RUNTIME ${LANG_RUSSIAN} "На этом компьютере не найден .NET 10 Desktop Runtime. Программа установится, но не запустится, пока среда не будет установлена: https://dotnet.microsoft.com/download/dotnet/10.0"
LangString NEED_RUNTIME ${LANG_ENGLISH} "The .NET 10 Desktop Runtime was not found. The program will install, but it will not start until the runtime is installed: https://dotnet.microsoft.com/download/dotnet/10.0"
LangString UNINST_RUNNING ${LANG_RUSSIAN} "Connection Monitor запущен. Закрыть его и удалить программу?"
LangString UNINST_RUNNING ${LANG_ENGLISH} "Connection Monitor is running. Close it and remove the program?"

Function .onInit
  SetRegView 64
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "$(NEED_X64)"
    Abort
  ${EndIf}

  ; The window is framework dependent: without the desktop runtime it would not start.
  FindFirst $1 $2 "$PROGRAMFILES64\dotnet\shared\Microsoft.WindowsDesktop.App\10.*"
  FindClose $1
  ${If} $2 == ""
    IfSilent rs_done
    MessageBox MB_ICONEXCLAMATION|MB_OK "$(NEED_RUNTIME)"
    rs_done:
  ${EndIf}
FunctionEnd

Function CheckNotRunning
  !insertmacro APP_IS_RUNNING
  ${If} $0 == 0
    IfSilent cr_close
    MessageBox MB_YESNO|MB_ICONQUESTION "$(APP_RUNNING)" IDYES cr_close IDNO cr_abort
    cr_close:
      nsExec::Exec '"$SYSDIR\taskkill.exe" /IM ${APP_EXE} /F'
      Pop $0
      Sleep 500
      Goto cr_done
    cr_abort:
      MessageBox MB_ICONSTOP "$(APP_RUNNING_NO)"
      Abort
  ${EndIf}
  cr_done:
FunctionEnd

Section "Install"
  SetRegView 64
  SetShellVarContext all
  Call CheckNotRunning

  SetOutPath "$INSTDIR"
  File /r "${DIST}\*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0

  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "kabzon93region"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1

  ${GetSize} "$INSTDIR" "/S=0K" $3 $4 $5
  WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" $3
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  !insertmacro APP_IS_RUNNING
  ${If} $0 == 0
    IfSilent un_close
    MessageBox MB_YESNO|MB_ICONQUESTION "$(UNINST_RUNNING)" IDYES un_close IDNO un_abort
    un_close:
      nsExec::Exec '"$SYSDIR\taskkill.exe" /IM ${APP_EXE} /F'
      Pop $0
      Sleep 500
      Goto un_files
    un_abort:
      Abort
  ${EndIf}
  un_files:

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\ConnectMonitor.App.dll"
  Delete "$INSTDIR\ConnectMonitor.App.deps.json"
  Delete "$INSTDIR\ConnectMonitor.App.runtimeconfig.json"
  Delete "$INSTDIR\ConnectMonitor.Core.dll"
  Delete "$INSTDIR\ConnectMonitor.Windows.dll"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  Delete "$DESKTOP\${APP_NAME}.lnk"

  DeleteRegKey HKLM "${UNINST_KEY}"
SectionEnd

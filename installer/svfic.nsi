Unicode true
ManifestDPIAware true
RequestExecutionLevel user
SetCompressor /SOLID lzma
Name "svfic"
OutFile "${INSTALLER_OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\svfic"
InstallDirRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "InstallLocation"
Icon "${ICON_PATH}"
UninstallIcon "${ICON_PATH}"
BrandingText "svfic ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "svfic"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "svfic ${VERSION} installer"
VIAddVersionKey "CompanyName" "svfic"
VIAddVersionKey "LegalCopyright" "Copyright (c) ${YEAR} svfic"

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "logiclib.nsh"
!include "x64.nsh"
!define MUI_ICON "${ICON_PATH}"
!define MUI_UNICON "${ICON_PATH}"
!define MUI_ABORTWARNING
!define MUI_COMPONENTSPAGE_NODESC
!define MUI_FINISHPAGE_TITLE "svfic ${VERSION} 已安装"
!define MUI_FINISHPAGE_TEXT "svfic 授权工作台已安装。请从桌面或开始菜单启动它。$\r$\n$\r$\n这是本地许可证签发和部署工具；原程序不包含在第一版安装包内。"
!define MUI_FINISHPAGE_RUN "$INSTDIR\svfic.exe"
!define MUI_FINISHPAGE_RUN_TEXT "运行 svfic 授权工作台"
!define MUI_UNFINISHPAGE_NOAUTOCLOSE
!define MUI_UNFINISHPAGE_TITLE "svfic 已卸载"
!define MUI_UNFINISHPAGE_TEXT "程序文件和快捷方式已移除。$\r$\n用户密钥、历史与配置保留在 %APPDATA%\Certa。"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "SimpChinese"

Var TargetState

Function .onInit
  Call CheckInstallTarget
  ${If} $TargetState == "foreign"
    IfSilent svfic_silent_foreign_target
    MessageBox MB_ICONSTOP|MB_OK "目标目录含其他文件。为避免覆盖现有内容，请选择空目录，或先卸载原有 svfic 安装。"
    Abort
svfic_silent_foreign_target:
    SetErrorLevel 17
    Quit
  ${EndIf}
  Call CheckInstalledProcess
  ${If} $0 != "0"
    IfSilent svfic_silent_blocked_install
    ${If} $0 == "timeout"
      MessageBox MB_ICONSTOP|MB_OK "请稍候并再次运行安装程序。"
    ${ElseIf} $0 == "17"
      MessageBox MB_ICONSTOP|MB_OK "已安装的 svfic 正在运行。请关闭窗口后重新运行安装程序。"
    ${Else}
      MessageBox MB_ICONSTOP|MB_OK "无法确认已安装的 svfic 是否正在运行，请先关闭 svfic 后重试。"
    ${EndIf}
    Abort
svfic_silent_blocked_install:
    SetErrorLevel 17
    Quit
  ${EndIf}
  ${If} $TargetState == "empty"
    Return
  ${EndIf}
  IfSilent svfic_install
  MessageBox MB_ICONINFORMATION|MB_YESNO "检测到已有 svfic 安装。继续将保留您的密钥、历史和配置，并覆盖程序文件。$\r$\n要升级吗？" IDYES svfic_install
  Abort
svfic_install:
FunctionEnd

Function CheckInstallTarget
  ; Allow an empty/new target, or a directory carrying this installer's
  ; ownership marker. Never silently overwrite a directory with foreign files.
  StrCpy $TargetState "empty"
  FindFirst $0 $1 "$INSTDIR\*.*"
  svfic_find_loop:
    IfErrors svfic_find_end
    StrCmp $1 "." svfic_find_next
    StrCmp $1 ".." svfic_find_next
    StrCpy $TargetState "foreign"
    Goto svfic_find_end
  svfic_find_next:
    FindNext $0 $1
    Goto svfic_find_loop
  svfic_find_end:
    FindClose $0
  ${If} $TargetState == "empty"
    Return
  ${EndIf}
  ClearErrors
  FileOpen $0 "$INSTDIR\svfic-install.marker" r
  IfErrors svfic_foreign_done
  FileRead $0 $1
  FileClose $0
  StrCmp $1 "${INSTALL_MARKER}" svfic_target_owned
  svfic_foreign_done:
  Return
  svfic_target_owned:
  StrCpy $TargetState "owned"
FunctionEnd

Function CheckInstalledProcess
  ; Read-only process lookup: never overwrite an executable under a running
  ; instance, and apply the same check to silent installs.
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File /oname=process-check.ps1 "${CHECK_SCRIPT}"
  nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\process-check.ps1" -InstallDir "$INSTDIR"'
  Pop $0
  Pop $1
FunctionEnd

Section "svfic" IdSecApp
  SectionIn RO
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File /r "${PAYLOAD}\*.*"
  WriteUninstaller "$INSTDIR\uninst.exe"
  FileOpen $0 "$INSTDIR\svfic-install.marker" w
  FileWrite $0 "${INSTALL_MARKER}"
  FileClose $0
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "DisplayName" "svfic ${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "Publisher" "svfic"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "DisplayIcon" "$INSTDIR\svfic.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "UninstallString" '"$INSTDIR\uninst.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "QuietUninstallString" '"$INSTDIR\uninst.exe" /S'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "NoRepair" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic" "EstimatedSize" "${ESTIMATED_SIZE_KB}"
SectionEnd

Section "桌面快捷方式" IdSecDesktop
  CreateShortcut "$DESKTOP\svfic.lnk" "$INSTDIR\svfic.exe" "" "$INSTDIR\svfic.exe" 0
SectionEnd

Section "开始菜单快捷方式" IdSecStartMenu
  CreateDirectory "$SMPROGRAMS\svfic"
  CreateShortcut "$SMPROGRAMS\svfic\svfic.lnk" "$INSTDIR\svfic.exe" "" "$INSTDIR\svfic.exe" 0
  CreateShortcut "$SMPROGRAMS\svfic\卸载 svfic.lnk" "$INSTDIR\uninst.exe" "" "$INSTDIR\uninst.exe" 0
SectionEnd

Function un.onInit
  ClearErrors
  FileOpen $0 "$INSTDIR\svfic-install.marker" r
  IfErrors un.missingOwner
  FileRead $0 $1
  FileClose $0
  StrCmp $1 "${INSTALL_MARKER}" un.ownerVerified
  un.missingOwner:
  IfSilent un.silentBlocked
  MessageBox MB_ICONSTOP|MB_OK "未在安装目录找到 svfic 安装标记。为避免误删其他文件，已停止卸载。"
  Abort
  un.ownerVerified:
  Call un.CheckInstalledProcess
  ${If} $0 != "0"
    IfSilent un.silentBlocked
    ${If} $0 == "timeout"
      MessageBox MB_ICONSTOP|MB_OK "请稍候并再次卸载 svfic。"
    ${ElseIf} $0 == "17"
      MessageBox MB_ICONSTOP|MB_OK "已安装的 svfic 正在运行。请关闭窗口后重新卸载。"
    ${Else}
      MessageBox MB_ICONSTOP|MB_OK "无法确认已安装的 svfic 是否正在运行，请先关闭 svfic 后重试。"
    ${EndIf}
    Abort
  ${EndIf}
  Return
un.silentBlocked:
  SetErrorLevel 17
  Quit
FunctionEnd

Function un.CheckInstalledProcess
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File /oname=process-check.ps1 "${CHECK_SCRIPT}"
  nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\process-check.ps1" -InstallDir "$INSTDIR"'
  Pop $0
  Pop $1
FunctionEnd

Section "Uninstall"
  SetShellVarContext current
  Delete "$DESKTOP\svfic.lnk"
  Delete "$SMPROGRAMS\svfic\svfic.lnk"
  Delete "$SMPROGRAMS\svfic\卸载 svfic.lnk"
  RMDir "$SMPROGRAMS\svfic"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Svfic"
  ; This is the installer-owned per-user directory, not the user's profile.
  ; NSIS removes the uninstaller itself with its generated delayed deletion.
  RMDir /r "$INSTDIR"
SectionEnd

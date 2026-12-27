; NSIS hooks for the Windows installer (tauri.conf.json bundle.windows.nsis.installerHooks).
;
; The app changed its name twice: "Prototype" until 0.17, "Proxenos" from 0.18, "Antidex" from 0.22. The installer
; treats each productName as another program (its own %LOCALAPPDATA%\<name>, uninstall entry and Start menu
; shortcut). So before installing, an old install under either name is removed with its own uninstaller in silent
; mode. Without /DELETEAPPDATA the uninstaller keeps the app data (%APPDATA% and
; %LOCALAPPDATA%\app.anonclient.prototype*: profiles, chats, sign-in, the browser), and the identifier never
; changed, so the app opens with all of it.
;
; An update (/UPDATE) creates no shortcuts, and the old uninstaller removes its own, so after the install the new
; shortcuts are made here (the desktop one only if there was one).

Var FromOldName
Var HadDesktopShortcut

!include FileFunc.nsh

!macro RemoveOldInstall OLDNAME
  ; Never execute an arbitrary HKCU uninstaller from an elevated process (#308).
  UserInfo::GetAccountType
  Pop $R2
  ${If} $R2 != "Admin"
    ReadRegStr $R0 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${OLDNAME}" "InstallLocation"
    ; the value is stored in quotes
    StrCpy $R1 $R0 1
    ${If} $R1 == '"'
      StrCpy $R0 $R0 "" 1
      StrCpy $R0 $R0 -1
    ${EndIf}
    ; Only trust the expected per-user install directory containing both the old binary and uninstaller.
    ${If} $R0 == "$LOCALAPPDATA\${OLDNAME}"
    ${AndIf} ${FileExists} "$R0\uninstall.exe"
    ${AndIf} ${FileExists} "$R0\${OLDNAME}.exe"
      DetailPrint "Removing the old ${OLDNAME} install from $R0 (app data stays)"
      StrCpy $FromOldName 1
      ${If} ${FileExists} "$DESKTOP\${OLDNAME}.lnk"
        StrCpy $HadDesktopShortcut 1
      ${EndIf}
      ; _?= runs the uninstaller in place, so ExecWait really waits for it
      ExecWait '"$R0\uninstall.exe" /S _?=$R0'
      Delete "$R0\uninstall.exe"
      RMDir "$R0"
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro RemoveOldInstall "Prototype"
  !insertmacro RemoveOldInstall "Proxenos"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ${If} $FromOldName = 1
    CreateShortcut "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\${PRODUCTNAME}.lnk"
    ${If} $HadDesktopShortcut = 1
      CreateShortcut "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
      !insertmacro SetLnkAppUserModelId "$DESKTOP\${PRODUCTNAME}.lnk"
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${un.GetParameters} $R0
  ClearErrors
  ${un.GetOptions} $R0 "/UPDATE" $R1
  ${If} ${Errors}
    ; Restore in the current user's context before removing the launcher.
    ${If} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
      ClearErrors
      ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --restore-shortcuts' $R0
      ${If} ${Errors}
      ${OrIf} $R0 != 0
        MessageBox MB_OK|MB_ICONEXCLAMATION "Не удалось восстановить ярлыки. Закрой Antidex и повтори удаление." /SD IDOK
        Abort
      ${EndIf}
    ${EndIf}
    ; Remove Windows Firewall strict rules owned by THIS Windows user installation (#306),
    ; plus pre-#306 legacy unscoped rules whose executable lives strictly inside THIS user's %USERPROFILE%.
    StrCpy $R0 1
    ClearErrors
    ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --cleanup-strict' $R0
    ${If} ${Errors}
      StrCpy $R0 1
    ${EndIf}
    ${If} $R0 != 0
      ; Compute the owner tag from LOCALAPPDATA (same algorithm as connect::owner_tag) and encode USERPROFILE before UAC elevation.
      nsExec::Exec `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$ErrorActionPreference='Stop';$$la=(''+$$env:LOCALAPPDATA).Trim().TrimEnd('\','/').ToLowerInvariant();if(-not $$la){$$la='default'};$$sha=[Security.Cryptography.SHA256]::Create();$$tag=([BitConverter]::ToString($$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($$la))).Replace('-','').ToLowerInvariant()).Substring(0,8);$$prefix='Antidex strict '+$$tag+'-';$$up=(''+$$env:USERPROFILE).Trim().TrimEnd('\','/');$$upB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($$up));$$clean={$$ErrorActionPreference='Stop';$$u=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($$upB64));$$uPref=if($$u.Length -gt 3){$$u+'\'}else{''};function Test-OwnedRule($$r){$$n=[string]$$r.Name;if($$n -like ($$prefix+'*')){return $$true};if($$n -like 'Antidex strict *' -and $$n.Substring(15) -notmatch '^[0-9a-fA-F]{8}-' -and $$uPref){return ([string]$$r.ApplicationName).Replace('/','\').StartsWith($$uPref,[StringComparison]::OrdinalIgnoreCase)};return $$false};$$rules=(New-Object -ComObject HNetCfg.FwPolicy2).Rules;$$old=@(foreach($$r in $$rules){if(Test-OwnedRule $$r){$$r.Name}});foreach($$n in $$old){$$rules.Remove($$n)};foreach($$r in $$rules){if(Test-OwnedRule $$r){throw 'Rule still present'}}};try{& $$clean;exit 0}catch{try{$$elev='$$prefix='''+$$prefix+''';$$upB64='''+$$upB64+''';'+$$clean.ToString();$$arg=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($$elev));$$p=Start-Process ($$PSHOME+'\powershell.exe') -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand',$$arg -Verb RunAs -Wait -PassThru;exit $$p.ExitCode}catch{exit 1}}"`
      Pop $R0
    ${EndIf}
    ${If} $R0 != 0
      MessageBox MB_OK|MB_ICONEXCLAMATION "Не удалось удалить правила брандмауэра Antidex. Разреши изменение правил и повтори удаление." /SD IDOK
      Abort
    ${EndIf}
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "app.anonclient.prototype"
  ${EndIf}
  ClearErrors
!macroend

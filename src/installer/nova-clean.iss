; NOVA Clean — Inno Setup installer script (Phase 7)
; Version 0.1.1 · Publisher: Nova Inc
;
; UNSIGNED DEVELOPMENT BUILD NOTICE:
; This installer and the binaries it installs are UNSIGNED development builds.
; They are not code-signed with any certificate. Windows SmartScreen will warn.
; Never describe or distribute these builds as signed. Release signing is a
; separate step that requires a real code-signing certificate held by Nova Inc.
;
; Installs: the COMPLETE self-contained publish payload staged by the
; release workflow under ..\..\build\payload\ — desktop UI (payload root =
; {app}) + the Windows service in its OWN pristine publish output under
; {app}\service + every .NET runtime file they need (no pre-installed
; runtime is assumed), with the Rust engine binary under
; {app}\service\engine. The two publish outputs are NEVER merged into one
; flat folder: the v0.1.1 bisection (CI run 46189721244) proved a flat
; Copy-Item -Force merge corrupts same-named files between the outputs and
; the desktop app dies instantly with FileNotFoundException 'WindowsBase'.
; If the engine were absent the service would honestly report
; "engine unavailable".
;
; v0.1.0 POST-MORTEM: the 0.1.0 installer shipped only the two apphost stub
; .exe files + NovaClean.Ipc.dll — the actual program DLLs, runtimeconfig
; and deps files were never staged, so the installed app could not start
; at all. The release workflow now stages the full publish outputs and
; FAILS THE BUILD if any required file is missing from the payload.
;
; AUTO-START (owner requirement): the service is registered with start= auto
; (Automatic — NOT delayed-auto) plus SCM failure-recovery actions (restart
; 5s/15s/60s), and the desktop app gets a per-user logon entry ([Registry]
; HKCU Run) so the UI opens at sign-in. Protection itself lives in the
; service and does not depend on the UI being open.
;
; OPTIONAL COMPONENT — cloudflared (Agent Access tunnel): cloudflared is
; NEVER bundled in this installer. If the owner wants the tunnel, they
; install cloudflared separately and place cloudflared.exe in
; {app}\cloudflared\ (the service also searches %ProgramData%\NovaClean\tunnel\
; and PATH), create the tunnel + DNS record for win-agt.novamail.store in
; their own Cloudflare account, and put config.yml + the credentials file
; in %ProgramData%\NovaClean\tunnel\. The [Dirs] section creates that folder.
; See docs/AGENT_ACCESS.md.
;
; Uninstall contract: stop + remove the service, delete ONLY app-owned files
; and directories. User documents are never touched. Quarantine contents are
; KEPT by default; removal is offered as an explicit owner choice (see [Code]).

#define MyAppName "NOVA Clean"
#define MyAppVersion "0.1.1"
#define MyAppPublisher "Nova Inc"
#define MyAppExeName "NovaClean.exe"
#define MyServiceExeName "NovaCleanService.exe"
#define MyServiceName "NovaCleanService"

[Setup]
AppId={{8F3A2C41-6B1D-4E0A-9C5E-2D7B4A91F0E3}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\NovaClean
DefaultGroupName=NOVA Clean
DisableProgramGroupPage=yes
OutputBaseFilename=NovaClean-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"

[Files]
; The COMPLETE self-contained payload staged by the release workflow under
; ..\..\build\payload\: the desktop publish output at the root (lands in
; {app}) and the service publish output in its own subfolder (lands in
; {app}\service, engine in {app}\service\engine) — the two outputs are
; never merged flat (see the header note). Recursive on purpose — every
; runtime DLL, runtimeconfig.json and deps.json the apps need is
; installed. The release workflow asserts the payload is complete before
; ISCC ever runs.
Source: "..\..\build\payload\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "README-INSTALL.txt"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
; Desktop app auto-launch at user logon (per-user; removed on uninstall).
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "NOVA Clean"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue

[Dirs]
; Owner-placed tunnel configuration lives here (config.yml + credentials,
; created at install time by the owner — never by this installer).
Name: "{commonappdata}\NovaClean\tunnel"

[Icons]
Name: "{group}\NOVA Clean"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall NOVA Clean"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NOVA Clean"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; Register the Windows service (binPath quoted; start= auto) and set failure
; actions: restart after 5s, 15s, 60s, reset the failure counter daily.
Filename: "{sys}\sc.exe"; Parameters: "create {#MyServiceName} binPath= ""{app}\service\{#MyServiceExeName}"" start= auto DisplayName= ""NOVA Clean Service"""; StatusMsg: "Registering the NOVA Clean service..."; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure {#MyServiceName} reset= 86400 actions= restart/5000/restart/15000/restart/60000"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "description {#MyServiceName} ""NOVA Clean protection service: user-mode monitoring, scanning via the Rust engine, quarantine. No kernel driver."""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#MyServiceName}"; StatusMsg: "Starting the NOVA Clean service..."; Flags: runhidden waituntilterminated
; Offer to launch the UI after install.
Filename: "{app}\{#MyAppExeName}"; Description: "Launch NOVA Clean"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Stop and remove the service BEFORE files are deleted ([UninstallRun] runs
; before file removal by default in Inno Setup).
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopNovaCleanService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteNovaCleanService"

[UninstallDelete]
; ONLY app-owned data: service state, logs and settings under ProgramData.
; The quarantine directory is deliberately NOT listed here — it is handled by
; the explicit owner prompt in [Code] (kept by default).
Type: filesandordirs; Name: "{commonappdata}\NovaClean\state.json"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\events.jsonl"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\agent-audit.jsonl"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\agent-token.txt"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\quarantine-index.json"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\logs"

[Code]
{ Uninstall prompt component: quarantine is KEPT by default. The owner may
  explicitly choose to delete it. User documents are never touched either way. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  QuarantineDir: String;
  Answer: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    QuarantineDir := ExpandConstant('{commonappdata}\NovaClean\quarantine');
    if DirExists(QuarantineDir) then
    begin
      Answer := MsgBox(
        'NOVA Clean has been uninstalled.' + #13#10 + #13#10 +
        'Quarantined files still exist in:' + #13#10 + QuarantineDir + #13#10 + #13#10 +
        'By default they are KEPT (they may be evidence, and restore needs the app).' + #13#10 +
        'Choose YES only if you want to permanently delete the quarantine contents now.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2);
      if Answer = IDYES then
      begin
        DelTree(QuarantineDir, True, True, True);
        { Remove the now-empty data dir only if nothing else remains. }
        RemoveDir(ExpandConstant('{commonappdata}\NovaClean'));
      end;
    end;
  end;
end;

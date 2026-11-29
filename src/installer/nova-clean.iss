; NOVA Clean — Inno Setup installer script
; Publisher: Nova Inc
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
; OPTIONAL COMPONENT — cloudflared (Agent Access tunnel): since Phase 6
; the official cloudflared binary ships INSIDE this installer as an
; optional component (default: installed). It is fetched at BUILD time
; only, from the pinned official release recorded in cloudflared.pin.txt
; beside this script; the release pipeline refuses to build when the
; downloaded bytes do not match the pinned SHA-256 or the Cloudflare
; Authenticode signature does not validate. The installer lays down
; cloudflared.exe + a cloudflared.sha256 manifest generated from the
; exact staged bytes into {app}\service\cloudflared\ (the service directory, admin-writable only), and
; the service re-verifies hash + signature before EVERY launch — a
; tampered copy is refused (proven in the release gate). Nothing is ever
; downloaded at install time or at runtime. The owner still creates the
; tunnel + DNS record for win-agt.novamail.store in their own Cloudflare
; account and puts config.yml + the credentials file in
; %ProgramData%\NovaClean\tunnel\. See docs/AGENT_ACCESS.md.
;
; Uninstall contract: stop + remove the service, delete ONLY app-owned files
; and directories. User documents are never touched. Quarantine contents are
; KEPT by default; removal is offered as an explicit owner choice (see [Code]).

#define MyAppName "NOVA Clean"
#define MyAppVersion "0.7.0"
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
; Phase 6 §4 installation validation: Windows 10 or later, x64 only, and
; the installer always requests UAC elevation (PrivilegesRequired=admin).
; A machine that fails any of these is refused before anything is copied.
MinVersion=10.0
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "full"; Description: "Full installation"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "core"; Description: "NOVA Clean core (desktop app, service, engine, recovery tool, offline documentation)"; Types: full custom; Flags: fixed
Name: "cloudflared"; Description: "Cloudflare Tunnel client (optional — only used by the Agent Access remote tunnel; verified before every launch)"; Types: full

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
; Phase 6 §3: the pinned, build-time-verified cloudflared component. It is
; staged OUTSIDE the payload (build\cloudflared\) precisely so this entry
; can be component-conditional. cloudflared.sha256 is generated by the
; release pipeline from the exact staged bytes; the service verifies the
; installed copy against it (plus the Cloudflare Authenticode signature)
; before every launch.
Source: "..\..\build\cloudflared\cloudflared.exe"; DestDir: "{app}\service\cloudflared"; Flags: ignoreversion; Components: cloudflared
Source: "..\..\build\cloudflared\cloudflared.sha256"; DestDir: "{app}\service\cloudflared"; Flags: ignoreversion; Components: cloudflared
Source: "README-INSTALL.txt"; DestDir: "{app}"; Flags: ignoreversion
; Phase 2: the bundled, Ed25519-signed seed definitions package. It lands
; in the ACL-protected definitions store so a fully offline install scans
; with verified definitions from first start. onlyifdoesntexist: an
; upgrade must never clobber a NEWER package the owner has since applied
; (activation is counter-monotonic; the bundled seed is counter 1).
Source: "..\..\signatures\defs.db"; DestDir: "{commonappdata}\NovaClean\definitions"; DestName: "defs.db"; Flags: onlyifdoesntexist

[Registry]
; Desktop app auto-launch at user logon (per-user; removed on uninstall).
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "NOVA Clean"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue

[Dirs]
; P1-002: the full data tree is created at install time so the icacls policy
; step in [Run] can lock it down before the service first starts. Owner-placed
; tunnel configuration lives in tunnel\ (config.yml + credentials, created by
; the owner — never by this installer).
Name: "{commonappdata}\NovaClean"
Name: "{commonappdata}\NovaClean\quarantine"
Name: "{commonappdata}\NovaClean\logs"
Name: "{commonappdata}\NovaClean\updates"
Name: "{commonappdata}\NovaClean\tunnel"
Name: "{commonappdata}\NovaClean\definitions"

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
; P1-002 data-dir ACL policy (must match DataDirSecurity.cs exactly):
; inheritance OFF everywhere; SYSTEM + Administrators FullControl (OI)(CI) on
; root and every subdir; logs additionally gets CREATOR OWNER FullControl
; (OI)(CI) (the interactive user owns/reads back the UI log files they create)
; and Authenticated Users folder-level (WD,AD) ONLY — create/write files, no
; read/list/delete. The service re-validates (and repairs) this DACL at every
; startup and refuses to start the Agent API / tunnel if it cannot.
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\NovaClean"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\NovaClean\quarantine"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\NovaClean\updates"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\NovaClean\tunnel"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\NovaClean\definitions"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\NovaClean\logs"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"" ""*S-1-3-0:(OI)(CI)F"" ""*S-1-5-11:(WD,AD)"""; Flags: runhidden waituntilterminated
; P1-001: record the owner SID — the SID of the user who launched this
; (elevated) installer — so the service can authorize that specific user for
; privileged IPC commands even when they are not a local administrator.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""[IO.File]::WriteAllText('{commonappdata}\NovaClean\owner.sid', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#MyServiceName}"; StatusMsg: "Starting the NOVA Clean service..."; Flags: runhidden waituntilterminated
; Offer to launch the UI after install. P1-025: runasoriginaluser — the UI is
; unprivileged by design and must NOT inherit the installer's elevated token.
Filename: "{app}\{#MyAppExeName}"; Description: "Launch NOVA Clean"; Flags: nowait postinstall skipifsilent runasoriginaluser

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
; Phase 6 §4: the uninstall contract now covers EVERY root-level file the
; service creates — the six below were previously left behind (the first
; five found by auditing the service's data-dir writes against this list;
; the sixth, monitor-state.json, was caught by the v0.7.0 gate's own
; uninstall check in attempt 5 — the audit had missed the user-mode
; monitor's state file. A contract test in NovaClean.Service.Tests keeps
; the two lists in step).
Type: filesandordirs; Name: "{commonappdata}\NovaClean\quarantine-journal.jsonl"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\protection-incidents.jsonl"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\integrity-baseline.json"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\recovery-state.json"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\scan-checkpoint.json"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\monitor-state.json"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\logs"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\state-integrity.key"
Type: filesandordirs; Name: "{commonappdata}\NovaClean\owner.sid"
; P1-024: update staging (manifest + HMAC key) is deleted unconditionally.
Type: filesandordirs; Name: "{commonappdata}\NovaClean\updates"
; P1-024: the tunnel folder holds PRODUCT CREDENTIALS (config.yml + the
; Cloudflare credentials file). Credentials must not outlive the product, so
; the whole tunnel folder is deleted unconditionally at uninstall.
Type: filesandordirs; Name: "{commonappdata}\NovaClean\tunnel"
; Phase 2: the definitions store is app data (the bundled package ships in
; the installer and update packages are re-stageable), deleted at uninstall.
Type: filesandordirs; Name: "{commonappdata}\NovaClean\definitions"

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

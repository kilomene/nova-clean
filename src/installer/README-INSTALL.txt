NOVA Clean 0.1.2 — install notes
================================

Publisher: Nova Inc
Build type: UNSIGNED DEVELOPMENT BUILD. This build is not code-signed.
Windows SmartScreen will warn when you run the installer or the app.
Do not install builds that anyone describes as "signed" unless Nova Inc
has published a signed release with a verifiable certificate.

What gets installed
-------------------
- The desktop app (NovaClean.exe + NovaClean.dll and its runtime files)
- service\               — the "NOVA Clean Service" (NovaCleanService.exe
                           + its runtime files, in its own folder)
- service\engine\        — the Rust detection engine binary
- NovaClean.Ipc.dll      — the shared IPC contract library
The app and service are SELF-CONTAINED: the .NET 8 runtime they need is
installed alongside them in this folder. No separate runtime download is
required. (0.1.0 shipped without the apps' own DLLs and could not start;
0.1.1 fixed that. 0.1.2 fixes what the owner found next on a real PC:
the desktop was denied access to the service pipe, the Scan Running
screen crashed on a binding, and the layout overflowed a 1366x768
screen — see the changelog.)

If anything fails to start
--------------------------
NOVA Clean never fails silently anymore:
- Desktop app crash log:  %ProgramData%\NovaClean\logs\ui-crash.log
  (a fatal error also shows a dialog naming this file before exiting)
- Service startup log:    %ProgramData%\NovaClean\logs\service-startup.log
  (records every start, the engine path it found, and any failure)
- Service event log:      %ProgramData%\NovaClean\events.jsonl
If the engine binary is ever absent, the app says so honestly: scanning
is unavailable, and the service never invents results.

Honest capability notes
-----------------------
- Real-time protection is USER-MODE monitoring (FileSystemWatcher over
  Desktop, Documents and Downloads). NOVA Clean has NO kernel driver or
  minifilter and cannot block file writes before they happen.
- The ransomware guard is user-mode behavioural observation: it reports
  suspicious rename/write bursts; it cannot stop them mid-write.
- Agent Access (in the app) is OFF by default. When enabled it listens on
  127.0.0.1 only (this machine). Agent-proposed remediation runs only
  after you approve the exact plan in the app, once.
- Protection is always-on in the background: real-time monitoring and the
  behaviour guard run inside the Windows service, whether or not the app
  window is open. Closing the app never stops protection.

Auto-start
----------
- The NOVA Clean Service is registered Automatic (starts with Windows,
  not delayed) with restart-on-failure recovery actions.
- The desktop app opens automatically at user logon (per-user Run entry;
  remove it in Task Manager > Startup if you ever want it gone).
- Optional, in Settings: "Boot quick-scan" runs one quick scan each time
  the service starts.

Agent Access tunnel (optional, off by default)
----------------------------------------------
The Agent Access screen has a tunnel toggle for win-agt.novamail.store.
Turning it on makes the service supervise a locally installed cloudflared
process that forwards that hostname to the localhost Agent API. Setup is
a one-time owner job — NOVA Clean never creates Cloudflare resources:
  1. Install cloudflared (Cloudflare's free tool) and place
     cloudflared.exe in the app folder's cloudflared\ subfolder.
  2. In YOUR Cloudflare account: cloudflared tunnel create, and a DNS
     record for win-agt.novamail.store pointing at the tunnel.
  3. Put config.yml (ingress: win-agt.novamail.store ->
     http://127.0.0.1:47821) and the tunnel credentials file in
     %ProgramData%\NovaClean\tunnel\ (the installer creates the folder).
  4. Enable Agent Access, then the tunnel toggle. The app shows the real
     tunnel state; if cloudflared or the config is missing it says
     "not-configured" and tells you exactly what is missing.
Pairing: an agent pairs by presenting the per-install token (service
data folder, agent-token.txt) once to the API and receiving a 24-hour
session token. Rotation, the kill switch, or stopping the listener
revokes all sessions immediately.

Data locations
--------------
Service data (settings, event log, quarantine, agent audit log) lives in:
  %ProgramData%\NovaClean
Your documents are never read as data stores and never deleted.

Uninstall
---------
Uninstalling stops and removes the service and deletes app files.
Quarantine contents are KEPT by default; the uninstaller asks explicitly
if you want them deleted. Nothing else outside the app folder and the
service data folder above is touched.

NOVA Clean 0.7.0 — install notes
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
- recovery\              — the offline recovery tool + its component
                           manifest (verified before it runs)
- service\cloudflared\   — the Cloudflare Tunnel client (OPTIONAL
                           installer component, on by default; only the
                           Agent Access tunnel uses it — see below)
- docs\                  — the offline documentation set, the dependency
                           inventory, third-party licenses and the
                           release SBOM (SBOM.spdx.json)
- NovaClean.Ipc.dll      — the shared IPC contract library
The app and service are SELF-CONTAINED: the .NET 8 runtime they need is
installed alongside them in this folder. No separate runtime download is
required, and NOTHING is downloaded during installation or first run —
the installer is a complete offline package. The full dependency
inventory is in docs\DEPENDENCY_INVENTORY.md. (0.1.0 shipped without
the apps' own DLLs and could not start; 0.1.1 fixed that. 0.1.2 fixes
what the owner found next on a real PC: the desktop was denied access
to the service pipe, the Scan Running screen crashed on a binding, and
the layout overflowed a 1366x768 screen — see the changelog.)

Offline first start
-------------------
With no internet connection the product starts fully working: local
scanning, real-time monitoring, quarantine and remediation all run on
this PC with the bundled, signature-verified definitions. The Updates
screen says so plainly — "Online intelligence: Unavailable in this
build" — because this build has no cloud reputation service and no
online update source. That is information, not an error, and it does
not reduce local protection.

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
Turning it on makes the service supervise a cloudflared process that
forwards that hostname to the localhost Agent API. cloudflared itself
ships with this installer (optional component, on by default): the
official Cloudflare binary, pinned by SHA-256 at build time, installed
in the service folder's cloudflared\ subfolder with a verification
manifest. Before EVERY launch the service checks the binary's hash
against that manifest and its Cloudflare Authenticode signature — a
tampered copy is refused, and the app says so. Setup is a one-time
owner job — NOVA Clean never creates Cloudflare resources:
  1. In YOUR Cloudflare account: cloudflared tunnel create, and a DNS
     record for win-agt.novamail.store pointing at the tunnel.
  2. Put config.yml (ingress: win-agt.novamail.store ->
     http://127.0.0.1:47821) and the tunnel credentials file in
     %ProgramData%\NovaClean\tunnel\ (the installer creates the folder).
  3. Enable Agent Access, then the tunnel toggle. The app shows the real
     tunnel state; if the config is missing it says "not-configured"
     and tells you exactly what is missing.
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
Uninstalling stops and removes the service, deletes the app folder and
every app-owned data file (settings, logs, audit trails, definitions,
tunnel credentials, scan checkpoints, recovery state). The ONE thing
kept by default is the quarantine CONTENTS — they may be evidence —
and the uninstaller asks explicitly if you want them deleted too.
Nothing else outside the app folder and the service data folder above
is touched.

Verifying your download
-----------------------
Every release publishes SHA256SUMS.txt next to the installer. Check
yours before installing:
  Get-FileHash .\NovaClean-Setup-0.7.0.exe -Algorithm SHA256
and compare with SHA256SUMS.txt. The release also ships SBOM.spdx.json
(a software bill of materials covering every installed file) and
BUILD-INFO.txt (toolchains and build provenance). This build is
UNSIGNED (see the notice at the top); a future signed release will say
so in SIGNED.txt instead of UNSIGNED.txt, and its signature can be
checked with Get-AuthenticodeSignature.

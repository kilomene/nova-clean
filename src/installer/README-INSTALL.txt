NOVA Clean 0.1.0 — install notes
================================

Publisher: Nova Inc
Build type: UNSIGNED DEVELOPMENT BUILD. This build is not code-signed.
Windows SmartScreen will warn when you run the installer or the app.
Do not install builds that anyone describes as "signed" unless Nova Inc
has published a signed release with a verifiable certificate.

What gets installed
-------------------
- NovaClean.exe          — the desktop app (this folder)
- NovaCleanService.exe   — the "NOVA Clean Service" Windows service
- NovaClean.Ipc.dll      — the shared IPC contract library
- engine\                — the Rust detection engine binary, when included
                           in the build. If it is absent, the app says so
                           honestly: scanning is unavailable, and the
                           service never invents results.

Honest capability notes
-----------------------
- Real-time protection is USER-MODE monitoring (FileSystemWatcher over
  Desktop, Documents and Downloads). NOVA Clean has NO kernel driver or
  minifilter and cannot block file writes before they happen.
- The ransomware guard is user-mode behavioural observation: it reports
  suspicious rename/write bursts; it cannot stop them mid-write.
- Agent Access (Settings in the app) is OFF by default. When enabled it
  listens on 127.0.0.1 only (this machine). No tunnel is configured in
  this foundation build. Agent-proposed remediation runs only after you
  approve the exact plan in the app, once.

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

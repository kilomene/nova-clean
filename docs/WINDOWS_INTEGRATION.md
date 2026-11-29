# Windows Integration

- **Service:** Windows Service registered by the installer with
  `start= auto` — **Automatic start, not delayed** — plus SCM
  failure-recovery actions (restart after 5s, 15s, 60s; failure counter
  resets daily) and a service description. The service starts with the OS
  whether or not anyone logs on, and the SCM restarts it if it crashes.
- **Desktop app auto-launch:** the installer writes a per-user logon entry
  (HKCU `...\CurrentVersion\Run` → `NovaClean.exe`, removed on uninstall)
  so the UI opens at sign-in. This is a convenience only — see below.
- **Background always-on protection (structural, not a setting):**
  real-time monitoring, the behaviour/ransomware guard, the scan
  scheduler, quarantine, the Agent API and the tunnel supervisor all live
  in the **service process**. The desktop app is a viewer/controller over
  the named pipe. Closing the UI — or never opening it — changes nothing
  about protection: the Dashboard's "Protected in background" headline is
  rendered from the service's own health report over IPC, so it is true
  exactly when the service says monitoring is running.
- **Boot/quick-start scan:** Settings → "Boot quick-scan" makes the
  service run one quick scan at every service start (default off; a
  failed start, e.g. engine unavailable, is logged and never blocks the
  service).
- **Filesystem monitoring:** user-mode APIs (.NET `FileSystemWatcher`)
  feeding a bounded scan queue with lock handling, dedup, and
  large-file policy. Labelled user-mode everywhere it appears.
- **Minifilter reality:** production pre-access interception requires a
  Windows minifilter driver (WDK), Microsoft driver signing /
  attestation, and extensive compatibility testing. That driver is
  **not implemented** and NOVA Clean will not claim
  minifilter-equivalent protection until it exists and is signed. A
  directory watcher is explicitly a weaker, later-notification
  mechanism.
- **Security Center:** registration as a recognised antivirus requires
  meeting Microsoft's requirements; NOVA Clean does not falsely register
  or claim recognition it has not earned. Phase 4 assessed this in full
  (`docs/SECURITY_CENTER.md`): no WSC registration is made, and the
  release gate verifies Defender's state is unchanged by the install.
- **Coexistence:** Defender and Firewall are left fully enabled and
  untouched.

# Windows Integration

- **Service:** Windows Service (auto-start when configured), health monitoring,
  recovery actions, Event Log integration for security events.
- **Filesystem monitoring (Phase 5):** start with documented user-mode APIs
  (`ReadDirectoryChangesW` / .NET `FileSystemWatcher`) feeding a bounded scan
  queue with lock handling, dedup, and large-file policy.
- **Minifilter reality:** production pre-access interception requires a Windows
  minifilter driver (WDK), Microsoft driver signing / attestation, and extensive
  compatibility testing. That driver is **not** implemented in Phase 1–5 and
  NOVA Clean will not claim minifilter-equivalent protection until it exists
  and is signed. A directory watcher is explicitly a weaker, later-notification
  mechanism.
- **Security Center:** registration as a recognised antivirus requires meeting
  Microsoft's requirements; NOVA Clean does not falsely register or claim
  recognition it has not earned.
- **Coexistence:** Defender and Firewall are left fully enabled and untouched.

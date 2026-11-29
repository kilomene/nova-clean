# Security Design

- **Least privilege:** UI is unprivileged; only the service performs remediation.
- **Quarantine:** the shipped (C#) store lives in the data directory under the
  data-dir ACL policy (installer-applied icacls DACL — SYSTEM + Administrators
  only on the core tree, inheritance off — re-validated and repaired by the
  service at startup via `DataDirSecurity`; on failure the service starts no
  Agent API listener and no tunnel). The store streams files (never a whole-file
  read), computes SHA-256 during the copy, fsyncs the stored object and
  re-verifies its hash, journals BEGIN (fsynced) before deleting the original
  and COMMIT after, reconciles interrupted operations on load, and stores
  content neutralised (XOR transform keyed by the item id — reversible
  obfuscation, not encryption, so a stored file is not a live usable copy).
  Restore de-transforms to a temp file, verifies its hash against the recorded
  SHA-256 and refuses on mismatch; restore also refuses to overwrite an
  existing file and requires explicit user action. Nothing is auto-restored
  or deleted on weak heuristics.
- **Self-protection:** restrictive service permissions, state-file integrity
  check (HMAC-SHA256 over `state.json`, keyed by a random machine key stored
  in the ACL-protected data dir; a failed check starts the service degraded
  with the agent kill switch engaged and Agent Access off), and quarantine
  journal crash recovery. There is **no** critical-file monitoring and no
  config-integrity check beyond the `state.json` HMAC described above.
  This never hides the product from the user/admin and never blocks
  legitimate administration or uninstall.
- **Updates:** the service verifies a manually placed update manifest
  locally (`engine verify-update`, HMAC key stored on the PC in
  `%ProgramData%\NovaClean\updates\update-key.bin`, manifest at
  `updates\manifest.txt`). Nothing is downloaded, applied, or rolled back
  by the shipped product: a check reports `not-configured`,
  `engine-unavailable`, `verified`, `invalid`, or `check-failed`, and a
  verified manifest is explicitly not trusted or applied by the check.
  The Rust engine crate contains an updates module with an apply +
  rollback path (`src/engine/src/updates.rs`), but it is not wired to
  the service and is not part of the shipped product's update flow.
  No private keys in the repo; key rotation is documented in RELEASE_PROCESS.md.
- **IPC:** named-pipe ACLs (connect gate), per-session client identity check
  (impersonation snapshot + client process id; remote pipe clients rejected),
  two-tier per-command authorization in dispatch (read-only for any
  authenticated local identity; privileged commands for SYSTEM,
  Administrators, or the install-time owner SID only), schema validation,
  size caps, allow-listed operations only.
- **Coexistence:** never disables Windows Defender/Firewall or other products.
- **No unsigned kernel drivers. Ever.**

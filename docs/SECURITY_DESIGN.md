# Security Design

- **Least privilege:** UI is unprivileged; only the service performs remediation.
- **Quarantine:** protected directory, restrictive ACLs, integrity hash per item,
  atomic move-then-record, tamper-evident metadata, restore requires validation
  and explicit user action; nothing is auto-restored or deleted on weak heuristics.
- **Self-protection:** restrictive service permissions, config integrity checks,
  critical-file monitoring, crash recovery. This never hides the product from
  the user/admin and never blocks legitimate administration or uninstall.
- **Updates:** HTTPS + signed manifest + hash verification + version/rollback
  checks + atomic install + recovery. A GitHub origin alone is never trust.
  No private keys in the repo; key rotation is documented in RELEASE_PROCESS.md.
- **IPC:** named-pipe ACLs, client identity check, schema validation, size caps,
  allow-listed operations only.
- **Coexistence:** never disables Windows Defender/Firewall or other products.
- **No unsigned kernel drivers. Ever.**

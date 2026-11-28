# Threat Model

## Protected against (by design, phased)
File-based malware, trojans, worms, ransomware behaviour, spyware, adware,
malicious scripts, suspicious executables, PUAs, malicious document content,
download-delivered malware, malicious persistence, suspicious process behaviour,
unauthorised system modification, known malicious hashes, and attacks on
NOVA Clean itself.

## Attackers considered
- Malware running as the current user trying to kill/disable the service,
  tamper with quarantine, or forge IPC requests.
- Malformed files (PE, archives) crafted to crash parsers — all parsers are
  bounds-checked and fuzz-oriented tests cover truncation/corruption.
- Archive bombs and path traversal — recursion, decompressed-size, and
  compression-ratio limits; extraction never writes outside a sandbox dir.
- Tampered updates/signatures — signed manifests, verification before use,
  rollback protection, fail-closed.
- A local unprivileged process spoofing the UI's IPC identity — pipe ACLs +
  client authorisation checks.

## Out of scope / honest limits
- No product detects all malware; NOVA Clean does not claim perfect detection.
- Without a signed minifilter driver, pre-access interception is limited;
  user-mode monitoring can miss races a kernel driver would catch.
- Rootkit detection is limited to what documented user/service-level APIs expose.
- Encryption already completed by ransomware cannot be magically reversed.

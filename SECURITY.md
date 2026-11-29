# Security Policy

## Reporting a vulnerability

Report vulnerabilities privately to Nova Inc through the repository owner's
GitHub profile contact route. Do not open a public issue for a vulnerability
that could be exploited against NOVA Clean users, and do not include real
malware samples in any report.

Please include: affected version/commit, Windows version, reproduction steps
using harmless test files only (for example the EICAR test file), impact, and
any suggested fix.

## Supported versions

NOVA Clean completed its eight-phase build program at v0.9.0 with the
Phase 8 qualification classification **Alpha**. Only the latest release
is supported. There is no signed production release yet, and no build in
this repository should be represented as a certified production
antivirus. False-positive reports follow the separate process in
`docs/REPORTING.md`.

## Rules for contributors

- Never commit real malware, private signing keys, credentials, or user files.
- Never add code that disables Windows Defender, Windows Firewall, or other
  security products.
- Never install or bundle an unsigned kernel driver.
- Detection or update code must fail closed: invalid signatures, invalid
  manifests, and tampered quarantine data are rejected, not ignored.

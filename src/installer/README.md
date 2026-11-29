# Installer

`nova-clean.iss` — Inno Setup script: installs the desktop app, the
service, the Rust engine, the recovery tool, the offline documentation
set (`{app}\docs\`), and the optional bundled **cloudflared** component
(`{app}\service\cloudflared\`, Phase 6). It registers the service with failure
actions, sets the ProgramData ACL policy, records the owner SID,
installs the signed seed definitions (only if none exists), and
uninstalls cleanly: every app-owned data file is removed; quarantine
contents are kept by default and deleted only on an explicit owner YES
at uninstall.

- `cloudflared.pin.txt` — the pinned cloudflared release (version,
  URL, SHA-256, size, signer, license). The release pipeline downloads
  exactly this file at build time and refuses to build on any mismatch;
  nothing is downloaded at install time or runtime.
- `README-INSTALL.txt` — ships inside the install dir (and in `{app}`).
- `scripts/release-checksum.ps1` — generates SHA256SUMS.txt for the
  release artifacts.
- `scripts/generate-sbom.ps1` — generates the SPDX 2.3 SBOM
  (SBOM.spdx.json) from `docs/dependencies.json` + the staged payload;
  installed into `{app}\docs\` and published as a release asset.

Builds are UNSIGNED development builds unless a code-signing
certificate is configured in CI (see `docs/RELEASE_PROCESS.md`) — the
script, the README and the release assets (UNSIGNED.txt) all say so.

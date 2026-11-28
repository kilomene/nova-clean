# Installer (Phase 7)

`nova-clean.iss` — Inno Setup script: installs the desktop app + service +
(optional) Rust engine binary, registers the service with failure actions,
shortcuts with the official icon, and an uninstall that removes only
app-owned files (quarantine kept by default, deleted only on an explicit
owner YES at uninstall). `README-INSTALL.txt` ships inside the install dir.
`scripts/release-checksum.ps1` generates SHA256SUMS.txt for release artifacts.
Builds are UNSIGNED development builds — the script and README say so.

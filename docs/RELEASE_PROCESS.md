# Release Process

1. `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test` green.
2. .NET test suite green on Windows; installer build validated.
3. Mandatory security tests green — a release is blocked otherwise.
4. The expanded runtime gate (`.github/workflows/release.yml`) installs
   the real installer on a Windows runner and proves the installed
   product end to end; only a fully green gate publishes. Since
   Phase 6 the gate additionally runs install + first start + all
   product proofs with outbound network blocked for the product's
   executables, and ends with a gating uninstall-cleanliness check.
5. Release assets: the installer, `SHA256SUMS.txt`, `SBOM.spdx.json`
   (SPDX 2.3; also installed into `{app}\docs\`), `BUILD-INFO.txt`
   (toolchain + provenance record), and the signing marker below.
   Release notes state known limitations and install instructions.

## Signing (Phase 6 §6)

The pipeline is Authenticode-ready and inert without a certificate:

- If the CI secrets `WINDOWS_CERT_PFX_BASE64` (base64 of the owner's
  .pfx) and `WINDOWS_CERT_PASSWORD` are configured, the pipeline signs
  every product executable and DLL it builds (desktop, service,
  engine, recovery CLI — never the already-Cloudflare-signed
  cloudflared) with `signtool` (SHA-256, RFC-3161 timestamp), then
  signs the compiled installer the same way, and ships `SIGNED.txt`
  naming the certificate subject.
- If they are not configured, nothing is signed and the release ships
  `UNSIGNED.txt` instead. A build is described as signed only if a
  valid certificate actually signed it — never by intention.
- Definition packages are a separate chain: they are Ed25519-signed
  (Phase 2) and verified by the engine on every load; Authenticode
  does not apply to them.
- The certificate purchase and custody are the owner's decisions; the
  private key never enters the repository.

## Verifying a release (for anyone)

```powershell
# 1. Checksum
Get-FileHash .\NovaClean-Setup-X.Y.Z.exe -Algorithm SHA256   # compare with SHA256SUMS.txt
# 2. Signature (signed releases only)
Get-AuthenticodeSignature .\NovaClean-Setup-X.Y.Z.exe
# 3. Contents
#    SBOM.spdx.json lists every installed file with its SHA-256;
#    docs/DEPENDENCY_INVENTORY.md (installed copy in {app}\docs) lists
#    every component, version, source and license.
```

## Update keys

Update/definition signing keys live outside the repo (secure key
store); rotation: publish the new public key in a signed release,
dual-verify during overlap, revoke the old key in the following signed
manifest.

## Uninstaller

The uninstaller removes only NOVA Clean-owned components; it never
deletes unrelated user files. Quarantine contents are kept by default
and offered for explicit deletion on uninstall (see
`src/installer/nova-clean.iss` — the full data-file contract is pinned
by `Phase6InstallerContractTests`).

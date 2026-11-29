# NOVA Clean — Build & Reproducibility Notes (Phase 6 §6)

How a release is built, what is pinned, and — honestly — what is and
is not reproducible about it.

## Toolchain

| Tool | Version / pinning |
|---|---|
| Rust (engine) | `stable` via the SHA-pinned `dtolnay/rust-toolchain` action; fmt + clippy are gates |
| .NET SDK | `8.0.x` via the SHA-pinned `actions/setup-dotnet` action; the exact SDK/runtime build is printed into the release's `BUILD-INFO.txt` |
| Inno Setup | 6.x, **pre-provisioned** on the runner. The pipeline never installs it (P1-015 removed the unpinned `choco install` fallback); a missing ISCC.exe fails the release loudly |
| GitHub Actions | every action pinned to a full commit SHA |
| cloudflared component | pinned by version + SHA-256 + signer in `src/installer/cloudflared.pin.txt`; fetched at build time only, build fails on any mismatch |

## What a release build does

1. Engine gates: `cargo fmt --check`, `cargo clippy -D warnings`,
   `cargo test`.
2. .NET test gate: the full service test suite on Windows.
3. Release builds: engine (`cargo build --release`); desktop, service,
   recovery CLI and (test-only) smoke driver published self-contained
   for `win-x64`. Publish outputs are **never merged flat** — the
   desktop owns the payload root, the service ships in its own
   subfolder (the v0.1.1 `WindowsBase.dll` overwrite is the reason).
4. cloudflared fetched + verified against the pin; staged outside the
   payload with a `cloudflared.sha256` manifest generated from the
   staged bytes.
5. Recovery component manifest generated from the exact staged bytes.
6. Offline docs staged into the payload (`docs\`), SBOM generated
   (SPDX 2.3, every payload file hashed), inventory validated.
7. Optional Authenticode signing (see `docs/RELEASE_PROCESS.md`) —
   inert unless the owner's certificate is configured in CI secrets.
8. Inno Setup compiles the installer. Payload completeness is asserted
   before ISCC runs; a partial payload fails the build.
9. The expanded runtime gate installs the real installer on the
   Windows runner and proves the installed product end to end —
   including, since Phase 6, an install + full gate run with outbound
   network **blocked** for the product's executables, and a gating
   uninstall-cleanliness check. Only a fully green gate publishes.
10. Release assets: installer, `SHA256SUMS.txt`, `SBOM.spdx.json`,
    `BUILD-INFO.txt`, and `UNSIGNED.txt` (or `SIGNED.txt` when a
    certificate was actually used).

## Reproducibility — the honest position

- **Inputs are pinned**: source at a tag, zero external Rust crates,
  framework-only .NET product projects (test projects pin their NuGet
  versions exactly), a pinned cloudflared binary, a pre-provisioned
  Inno Setup.
- **Bit-for-bit reproducibility is NOT claimed.** PE binaries carry
  linker timestamps, Inno Setup embeds its own metadata, and the
  hosted runner's exact SDK patch build can drift within `8.0.x`.
  Two builds of the same tag may therefore differ byte-wise while
  being built from identical source and inputs.
- **What you can verify**: the published `SHA256SUMS.txt` against your
  download; the SBOM's per-file SHA-256 values against an installed
  tree; the definitions package's Ed25519 signature (verified by the
  engine itself, and reported in the app); the cloudflared pin against
  Cloudflare's published release digest; and — when a release is
  signed — `Get-AuthenticodeSignature` on the installer and
  executables.

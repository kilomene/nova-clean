# Release Process

1. `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test` green.
2. `dotnet build -c Release` green on Windows; installer build validated.
3. Mandatory security tests green — a release is blocked otherwise.
4. Release notes, version, SHA-256 checksums, build info, known limitations,
   and install instructions are published with the release.
5. **Signing honesty:** a build is described as signed only if a valid
   code-signing certificate actually signed it. CI builds from this repo are
   unsigned development builds and are labelled as such.
6. Update signing keys live outside the repo (secure key store); rotation:
   publish new public key in a signed release, dual-verify during overlap,
   revoke the old key in the following signed manifest.
7. Uninstaller removes only NOVA Clean-owned components; it never deletes
   unrelated user files. Quarantine contents are offered for review on uninstall.

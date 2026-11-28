# NOVA Clean Antivirus

NOVA Clean is an independently engineered Windows security platform for
Windows 10 and Windows 11 (x64), built by Nova Inc.

It combines multiple detection layers — SHA-256 hash matching, byte-pattern
signatures, safe PE static analysis, explainable heuristics, archive
inspection, and (in later phases) behavioural and ransomware monitoring —
behind a Windows background service, with a WPF desktop application for
control and reporting.

> **Honest status (Phase 1 — Foundation + UI Kit).** This repository is at
> Phase 1 of the roadmap in `docs/ARCHITECTURE.md`. What is real today:
> the Rust detection-engine crate (SHA-256, EICAR test-signature detection,
> byte-pattern signatures, basic PE header parsing, heuristic scoring) with
> unit tests; the WPF UI kit (design tokens + component styles + showcase);
> project structure, docs, and CI. What is **not** done yet: the Windows
> service host, real-time filesystem monitoring, quarantine UI wiring,
> signed updates, and the installer. Real-time protection today would be a
> directory watcher — that is **not** equivalent to a filesystem minifilter
> driver, and NOVA Clean does not claim that it is. No kernel driver is
> shipped, and no unsigned driver will ever be installed.

## App icon

The official NOVA Clean icon is the **badge version** (chosen by the owner,
2026-11-28): the Nova logo at full size with an emerald/gold shield badge at
bottom-right — `src/desktop-ui/Assets/nova-clean.ico` (7 Windows sizes),
master in `src/desktop-ui/Assets/nova-clean-icon-badge-square.png`,
generator in `scripts/make_icon.py`. See `docs/UI_KIT.md`.

## Architecture at a glance

| Layer | Technology | Path |
|---|---|---|
| Core security engine | Rust (no external crates for the core hash/signature path) | `src/engine/` |
| Desktop application | C# / .NET 8 / WPF | `src/desktop-ui/` |
| Background service | C# / .NET 8 Windows Service (Phase 4) | `src/windows-service/` |
| IPC | Authenticated Windows named pipes, size-limited, validated (Phase 4) | `src/ipc/` |
| Installer | Inno Setup / WiX (Phase 8) | `src/installer/` |
| Signatures | Versioned, validated rule files | `signatures/` |

The UI never performs privileged operations directly; it talks to the
service over the IPC contract. The service remains responsible for
protection when the UI is closed.

## Build

```powershell
# Rust engine
cargo test --manifest-path src/engine/Cargo.toml
cargo clippy --manifest-path src/engine/Cargo.toml -- -D warnings

# Desktop UI (Windows only — WPF)
dotnet build src/desktop-ui/NovaClean.Desktop.csproj -c Release
```

Linux CI builds and tests the Rust engine; Windows CI additionally builds
the WPF application. See `.github/workflows/`.

## Security principles

- No fake scans, fake detections, fake protection status, or hardcoded results.
- No file is deleted on a weak heuristic alone — quarantine is reversible.
- Files are never executed during scanning.
- Updates must be cryptographically signed and verified before use.
- No hidden telemetry; no file contents uploaded by default (see `docs/PRIVACY.md`).
- NOVA Clean coexists with Windows Defender; it never disables it.

## Documentation

- `docs/ARCHITECTURE.md` — system architecture and phases
- `docs/THREAT_MODEL.md` — threat model
- `docs/SECURITY_DESIGN.md` — security boundaries and self-protection
- `docs/DETECTION_ENGINE.md` — detection layers and scoring
- `docs/WINDOWS_INTEGRATION.md` — Windows APIs, service, minifilter reality
- `docs/UI_KIT.md` — design tokens and WPF UI kit
- `docs/PRIVACY.md` — privacy commitments
- `docs/RELEASE_PROCESS.md` — release and installer process
- `SECURITY.md` — vulnerability reporting

## Licence

MIT — Copyright (c) Zenas Ayansipe Olatunde and Nova Inc. See `LICENSE`.

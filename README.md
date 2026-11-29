# NOVA Clean Antivirus

NOVA Clean is an independently engineered Windows security platform for
Windows 10 and Windows 11 (x64), built by Nova Inc.

It combines multiple detection layers — SHA-256 hash matching, byte-pattern
signatures, safe PE static analysis, explainable heuristics, archive
inspection, and (in later phases) behavioural and ransomware monitoring —
behind a Windows background service, with a WPF desktop application for
control and reporting.

> **Honest status — version 0.2.0 (post-Phase-1).** What ships today:
> the Windows service and WPF desktop; IPC over an ACL'd named pipe with
> per-session client identity and **per-user authorization tiers**
> (read-only for authenticated local users; privileged commands for
> SYSTEM, Administrators, or the install-time owner SID only);
> **real-profile monitoring** — the user-mode FileSystemWatcher monitor
> and Quick Scan resolve every real user profile's Desktop / Documents /
> Downloads (plus Startup / Temp where applicable), not the LocalSystem
> profile; a **journaled, integrity-checked quarantine** (streaming copy,
> fsynced BEGIN/COMMIT journal, hash-verified restore, neutralised
> storage, load-time reconciliation); the **Agent API with hash-bound,
> expiring approvals** (each plan action is bound to a SHA-256 captured
> at propose time, re-verified at execution, and plans expire after
> 15 minutes; quarantine restore/delete go through the same
> consent gate; the install token authenticates pairing only and
> sessions are required for every other route); **verified-tunnel
> supervision** (cloudflared is accepted only from the application
> directory and must pass an admin-manifest SHA-256 check plus an
> Authenticode check before every launch — never from PATH or the data
> directory); and an **installer with data-dir ACLs** (SYSTEM +
> Administrators on `%ProgramData%\NovaClean`, re-validated by the
> service at startup, failing securely — no Agent API, no tunnel — when
> the DACL is out of policy). Honest scan accounting ships too: errored,
> inaccessible, excluded and partially scanned counts, a
> `completed-with-errors` terminal state, and a distinct partial verdict
> for archives that could not be fully inspected (never "clean").
> **Phase 2 (v0.3.0) update:** a real signature database now ships and
> is wired into the scan path — an Ed25519-signed, versioned
> definitions package (`docs/DEFINITIONS.md`) that the service and the
> engine both verify before use, bundled into the installer for
> offline first start, with signed update packages verified and
> atomically activated by the update check (rollback protection
> included; nothing is *downloaded* by the service — packages are
> staged locally). The bundled seed package's scope is narrow and
> stated plainly: the EICAR test standard plus synthetic self-authored
> test families — **not real-world malware coverage**. Heuristic
> scoring also ships; "suspicious" is still not "confirmed malware".
> What does **NOT** ship: **kernel anything** — real-time protection
> is a user-mode directory watcher, **not** equivalent to a filesystem
> minifilter driver, and NOVA Clean does not claim that it is. No
> kernel driver is shipped, and no unsigned driver will ever be
> installed.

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

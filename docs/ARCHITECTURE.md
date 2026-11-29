# Architecture

## Layers and boundaries
1. **Rust engine (`src/engine/`)** — hashing, signatures, PE parsing, heuristics,
   archive limits, quarantine logic, scan orchestration. Memory-safe, bounds-checked,
   never executes scanned files, never loads a whole large file unnecessarily
   (streaming hash). The service-facing binary is `nova-clean-engine`
   (`version | scan-file | verify-update` only); the operator CLI is
   `novaclean-cli` (see the per-module decisions below).
2. **Windows service (`src/windows-service/`, Phase 4)** — privileged host. Runs
   independently of the UI, auto-starts when configured, owns protection state,
   remediation, and health monitoring.
3. **Desktop UI (`src/desktop-ui/`)** — WPF presentation only. No privileged file
   operations. Talks to the service through IPC.
4. **IPC (`src/ipc/`)** — authenticated, ACL-controlled named pipes; explicit client
   authorisation, strict request validation, message-size limits, safe serialisation,
   no arbitrary command execution or arbitrary filesystem access through IPC.
5. **Installer (`src/installer/`)** — Inno Setup / WiX; installs app + service,
   registers uninstall, supports upgrade and clean removal of app-owned files only.
6. **.NET tests (`src/tests/NovaClean.Service.Tests/`)** — the §10 test
   project for the C# service components (IPC authorization, agent gate,
   quarantine store, scan manager, tunnel supervisor), wired into CI.

## Per-module decisions (P1-018, Phase 1)

Several engine-crate modules are **engine-library capabilities exercised
by the operator CLI (`novaclean-cli`, NOT shipped in the installer) and
crate tests** — they are not called by the shipped Windows service:

- `behaviour.rs` — behavioural / ransomware scoring (the service's guard
  is its own C# user-mode implementation).
- `remediation.rs` — Total-Clean remediation planning/execution.
- `disinfect.rs` — disinfect-or-delete for confirmed infections.
- `updates.rs` (apply path) — staged update application with rollback.
  The service uses only manifest *verification* (`verify-update` through
  the engine binary); nothing in the shipped product applies an update.
- `scan.rs` / `scan_cache.rs` — batch scan orchestration and the
  clean-only scan cache (the service orchestrates scans itself in C#).
- `agent_proto.rs` — the Agent Access pairing/consent state-machine
  reference (the service's gate is its own C# `AgentGate`).
- `quarantine.rs` — the journaled, integrity-checked Rust quarantine
  store (CLI/test path).

Where the product needs an equivalent, the shipped Windows service
implements its own: its C# quarantine store now follows the same
journaled/integrity discipline as the Rust store as of Phase 1
(streaming copy, fsynced BEGIN/COMMIT journal, hash-verified restore,
neutralised storage, load-time reconciliation). The two implementations
remain separate code; the discipline, not the code, is shared.

The five README-only placeholder directories that previously sat under
`src/` — `src/detection`, `src/monitoring`, `src/quarantine`,
`src/scanner`, `src/updater` — were **removed in Phase 1**. They never
contained product code.

## Scan modes
Quick (high-risk + persistence locations), Full, Custom, Removable, Download,
Startup, and Scheduled — all with cancellation, real progress (files completed /
files discovered), statistics, and safe handling of locked/inaccessible files.
In the shipped service, Quick Scan roots and real-time monitoring are
resolved per real user profile (registry ProfileList), not from the
LocalSystem profile.

## Phases
Phase 1 Foundation (this repo state) → 2 Functional scanner → 3 Quarantine →
4 Service + IPC → 5 Real-time protection → 6 Advanced detection → 7 Signed
updates → 8 Production hardening / installer → 9 Advanced Windows protection
(minifilter etc., only when implemented, tested, and appropriately signed).

## Performance rules
Bounded worker pools, scan caching by (path, size, mtime, hash), duplicate-scan
avoidance, streaming I/O, CPU/memory limits. No unbounded concurrency.

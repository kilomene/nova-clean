# Architecture

## Layers and boundaries
1. **Rust engine (`src/engine/`)** — hashing, signatures, PE parsing, heuristics,
   archive limits, quarantine logic, scan orchestration. Memory-safe, bounds-checked,
   never executes scanned files, never loads a whole large file unnecessarily
   (streaming hash).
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

## Scan modes
Quick (high-risk + persistence locations), Full, Custom, Removable, Download,
Startup, and Scheduled — all with cancellation, real progress (files completed /
files discovered), statistics, and safe handling of locked/inaccessible files.

## Phases
Phase 1 Foundation (this repo state) → 2 Functional scanner → 3 Quarantine →
4 Service + IPC → 5 Real-time protection → 6 Advanced detection → 7 Signed
updates → 8 Production hardening / installer → 9 Advanced Windows protection
(minifilter etc., only when implemented, tested, and appropriately signed).

## Performance rules
Bounded worker pools, scan caching by (path, size, mtime, hash), duplicate-scan
avoidance, streaming I/O, CPU/memory limits. No unbounded concurrency.

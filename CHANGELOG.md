# Changelog

All notable changes to NOVA Clean are documented here.

## [0.1.1] — 2026-11-28 — the build that actually starts

### Fixed — CRITICAL: v0.1.0 could not start after installation
- **Root cause (found by the owner, on a real PC):** the 0.1.0 release
  workflow staged only four files into the installer — the two apphost
  stub .exe files, NovaClean.Ipc.dll and the engine. The actual program
  files (`NovaClean.dll`, `NovaCleanService.dll`, both
  `runtimeconfig.json` and `deps.json` files) were never staged or
  installed, so the installed app literally lacked its own code and died
  instantly, silently, on every launch. (It is also why the 0.1.0
  installer was only ~2.3 MB.)
- **Fix:** the release workflow now runs `dotnet publish -c Release
  -r win-x64 --self-contained true` for the desktop app and the service
  and stages the COMPLETE publish outputs into the installer payload —
  no pre-installed .NET runtime is assumed on the owner's PC. A CI
  assertion step fails the build unless `NovaClean.dll`,
  `NovaClean.runtimeconfig.json`, `NovaClean.deps.json`,
  `NovaCleanService.dll`, `NovaCleanService.runtimeconfig.json` and
  `engine\nova-clean-engine.exe` are all present in the payload.
  The Inno script installs the full payload recursively.
- **Second packaging bug, caught by the new smoke gate before
  publish:** the first v0.1.1 attempts staged both publish outputs
  merged into ONE flat folder (`Copy-Item -Force`). The service's
  publish output carries a 16,208-byte stub `WindowsBase.dll`
  (framework-reference facade), which overwrote the desktop's real
  2,254,632-byte implementation — the app died instantly with
  `FileNotFoundException: WindowsBase` even though every file was
  "present" (bisection-proven in CI run 46189721244; the publish
  output alone launched fine, the merged payload did not). **Fix:**
  the outputs are never merged — desktop at `{app}`, service in its
  own `{app}\service`, engine in `{app}\service\engine`. Final
  release run 46190603616 passed all five smoke steps and published:
  `NovaClean-Setup-0.1.1.exe`, 75,563,415 bytes.

### Added — runtime smoke test gates the release (owner requirement)
- The release workflow now **installs the freshly built installer on
  the Windows CI runner and proves it runs** before anything is
  published: silent install → installed-tree completeness assertion →
  service exists / Automatic / reaches **Running** (startup log checked,
  resolved engine path recorded) → installed engine detects the EICAR
  test file → desktop app launched, **still alive after 15 s**, and no
  `ui-crash.log` written. Any failure fails the workflow and **no
  release is published**. Compile-green alone no longer ships.

### Added — no more silent failure
- **Desktop app:** global exception handling registered from a static
  constructor (DispatcherUnhandledException + AppDomain.UnhandledException
  + TaskScheduler.UnobservedTaskException). Fatal errors are written,
  timestamped, to `%ProgramData%\NovaClean\logs\ui-crash.log` and shown
  in a visible error dialog naming that log path before the app exits.
- **Service:** every start writes `%ProgramData%\NovaClean\logs\service-startup.log`
  (data dir, resolved engine path, success/failure with the exception);
  SCM and console startup failures are logged there instead of being
  swallowed, and construction failures leave the same trace.

### Notes
- The installer is substantially larger than 0.1.0 — that is the
  self-contained .NET runtime, and it is correct and expected.
- Runtime on a real Windows PC is **to be re-proven by the owner's
  reinstall of 0.1.1**; v0.1.0's "installed but never opens" state is
  exactly what this release fixes.

## [Unreleased]

### Added — CI-green round 2 (2026-11-28)
- **Disinfect-or-delete engine** (Rust, `disinfect.rs`): confirmed
  infections are deep-disinfected on a working copy (payload excision,
  archive rebuild), rescanned, restored only when exactly Clean —
  otherwise secure-deleted (overwrite + rename + unlink). Every step
  journaled with before/after SHA-256. Heuristic-only detections are
  never auto-deleted (quarantine + owner rule stands). 7 tests.
- **Agent Access pairing + tunnel supervision**: `POST /agent/pair`
  exchanges the per-install token for a 24-hour session token; rotation
  / kill switch / listener stop revoke all sessions. `TunnelSupervisor`
  supervises an owner-installed cloudflared for
  **win-agt.novamail.store** (off by default, never bundled, no
  Cloudflare resources created by the app). Rust pairing state machine
  + flow tests (2 tests).
- **Attack simulations** (`tests/attack_sims.rs`, synthetic only):
  persistence planting remediated to **traces remaining: 0**;
  shadow-copy deletion, encrypt-burst and fileless-script sims all
  detected. 4 tests.
- **Boot quick-scan** setting (service runs one quick scan at start).
- **Release workflow**: tag-triggered; engine gates + tests, staged
  build, Inno Setup installer + SHA256SUMS, unsigned labelling, GitHub
  release publish.
- Installer: desktop app logon auto-launch (HKCU Run), tunnel data dir.

### Fixed — CI-green round 2
- Ambiguous `RelayCommand`/`AsyncRelayCommand` overloads (CS0121)
  removed at the root; `NamedPipeServerStreamAcl.Create` replaces the
  .NET Framework-only pipe constructor; rustfmt + clippy clean.
- Benchmarks expanded: FP corpus 30 files (0 FP), detection corpus
  10/10, severity tiers 4/4, per-file latency 0.086 ms — see
  `tests/performance/BENCHMARK_RESULTS.md` for targets vs measured.

### Added — Phases 2–9 build (2026-11-28)
- **Phase 2 — Scanner complete (Rust):** quick/full/custom scan modes with
  cancellation + progress; archive scanning (ZIP stored+deflate via a new
  pure-Rust std-only inflate, TAR, GZIP) under bomb/traversal limits;
  script content rules (UTF-16 aware); deep PE analysis (imports, section
  entropy, RWX, overlay, entry-point anomalies) with fuzz-truncation tests;
  clean-only scan cache. Offline-first: the engine has no network code
  (asserted by `tests/offline_mode.rs`).
- **Phase 3 — Quarantine (Rust):** keystream-transformed storage, HMAC
  integrity records, journaled operations with crash recovery, verified
  restore, overwrite-then-delete.
- **Phase 4 — Service + IPC (.NET, framework-only, uncompiled locally —
  first compile is CI):** SCM service host via P/Invoke, named-pipe IPC
  with length-prefixed JSON framing, 64 KiB cap, fixed command set,
  allow-listed settings; protocol in `docs/IPC_PROTOCOL.md`.
- **Phase 5 — WPF full screens (.NET, uncompiled locally):** app shell +
  9 full-screen views with hand-rolled MVVM over the IPC client, honest
  Offline state, design-preview demo data behind a labelled toggle
  (default off), puffy-glass XAML icon family; user-mode FileSystemWatcher
  monitoring (labelled user-mode; minifilter NOT implemented).
- **Phase 6 — Behaviour + ransomware guard (Rust):** sliding-window
  behaviour scoring with backup-tool allowlist and default-off termination
  policy; synthetic ransomware simulator tests prove detection and
  backup-like non-triggering.
- **Phase 7 — Signed updates + installer:** manifest verification
  (HMAC-SHA256, monotonic counter, expiry) before staged atomic apply with
  rollback recovery — production should migrate to Ed25519; Inno Setup
  script + release checksum script (not yet run through ISCC).
- **Phase 8 — Total-Clean remediation engine (Rust):** platform-trait
  trace maps, ordered journaled/reversible remediation plans, destructive
  steps gated on explicit confirmation, "traces remaining: 0/N"
  verification; mock-platform tests prove full removal + rollback.
- **Phase 9 — Agent Access (foundation):** localhost-only Agent Deep-Clean
  API in the service, Rust `AgentGate` consent state machine (unit
  tested), owner-approval gate settable only via local IPC, audit log,
  kill switch, 9th UI screen; tunnel NOT wired, cloudflared NOT bundled —
  see `docs/AGENT_ACCESS.md`.
- **Benchmarks:** `cargo run --release --example bench`; real measured
  results in `tests/performance/BENCHMARK_RESULTS.md` (offline detection
  5/5, 0 confirmed FPs, cold 6,540 files/s on the build VM).
- **Docs:** `docs/AGENT_ACCESS.md`, `docs/COMPETITIVE_ANALYSIS.md`,
  `docs/IPC_PROTOCOL.md`, `docs/REALTIME_MONITORING.md`,
  `docs/DETECTION_ENGINE.md` rewritten for the offline-first design.

### Added
- Official app icon — badge variant (owner decision, 2026-11-28):
  `src/desktop-ui/Assets/nova-clean.ico` (16–256px) wired as the WPF
  `ApplicationIcon`, square master + rounded preview PNGs, and the badge-only
  generator at `scripts/make_icon.py`. The crown variant was rejected and is
  not shipped.

## [0.1.0] — Phase 1: Foundation + UI Kit

### Added
- Repository structure, architecture, threat model, security design,
  detection-engine, Windows-integration, privacy, and release-process docs.
- Rust engine crate: pure-Rust SHA-256, byte-pattern + hash signature
  matching, EICAR test-signature detection, bounds-checked PE header parsing,
  explainable heuristic scoring, and unit/integration tests.
- WPF UI kit: colour / typography / spacing / control ResourceDictionaries,
  severity badges, buttons, cards, toggles, progress, scan tiles, threat rows,
  navigation rail, inputs and dialogs, plus a UI-kit showcase view.
- GitHub Actions: build, test, security-audit, and release workflows with
  least-privilege permissions and pinned actions.

### Not yet implemented (stated honestly)
- Windows service host and named-pipe IPC transport (Phase 4).
- Real-time filesystem monitoring (Phase 5) — a directory watcher is not a
  minifilter driver and will not be described as one.
- Quarantine storage engine wiring to the UI, signed updates, installer.

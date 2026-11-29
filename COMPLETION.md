# NOVA Clean — Completion Statement (v0.1.2)

Written 2026-11-28 at the close of the CI-green + scope A–E round;
v0.1.1 and v0.1.2 corrections added the same day (see below — they
supersede the v0.1.0 release claims wherever they conflict).
Everything below separates **verified** from **unverified** on purpose.

**Phase 1 (v0.2.0) note:** the "What is functional" section below was
corrected in Phase 1 so that engine-crate capabilities (the Rust
quarantine store, remediation, disinfect, behaviour scoring) are no
longer described as if they were the shipped product. The shipped
product's quarantine, IPC authorization, monitoring, update handling
and Agent Access are the C# service implementations described there
and in `docs/ARCHITECTURE.md` / `docs/SECURITY_DESIGN.md`.

**Phase 2 (v0.3.0) note:** the detection database is now real product
surface, not engine-crate-only: the service and the engine load the
same Ed25519-signed definitions package (`docs/DEFINITIONS.md`), the
installer bundles the signed seed package for offline first start, the
update check verifies + atomically activates staged definition
packages with rollback protection, and scans run over a persistent
engine session. The seed package's scope is stated plainly in
docs/DEFINITIONS.md: EICAR + synthetic self-authored test families —
not real-world malware coverage.

**Phase 3 (v0.4.0) note:** Full Scan is now a complete full-system
scanner as specified in `docs/FULL_SCAN.md`: every supported local
volume traversed from its root by a safe walker (reparse points never
descended and always recorded, canonical dedupe, long paths, Unicode,
per-reason skip accounting), a measured coverage report with the
spec's final-status vocabulary, NTFS alternate-data-stream scanning,
read-only investigation of services/drivers/scheduled tasks/startup/
boot/security configuration, a separate and clearly labelled process
inspection (metadata only — **not** a memory scan), resumable scans
via checkpoint, and named-only exclusions (the quarantine store is
excluded from recursive scanning and independently integrity-checked
instead). Raw disk / boot-sector inspection is explicitly **not**
included, and firmware, process memory, encrypted/unmountable volumes
and unmounted EFI contents remain outside coverage — all stated in
docs/FULL_SCAN.md rather than implied.

**Phase 6 (v0.7.0) note:** the installer is now a complete offline
package: every dependency is bundled (desktop, service, engine,
self-contained .NET runtime, signed seed definitions, recovery
components, verification key, offline documentation set, and the
optional cloudflared component — official Cloudflare binary pinned by
SHA-256 at build time, Authenticode-validated, hash-manifest installed,
re-verified by the service before every launch; nothing is downloaded
at install time or runtime). The release gate proves the offline claim
with the product's egress firewall-blocked, proves the genuine
cloudflared is accepted and a tampered copy refused, proves the honest
"online intelligence unavailable" first-start state, and ends with a
gating uninstall-cleanliness check (only the documented quarantine
keep may remain). The release ships an SPDX SBOM, the dependency
inventory and BUILD-INFO provenance; the Authenticode pipeline is
wired but inert without the owner's certificate, so this build remains
an UNSIGNED Alpha development build.

**Phase 5 (v0.6.0) note:** offline recovery and trusted remediation
are now shipped product surface, specified in `docs/RECOVERY.md`: live
and offline persistence investigation with classified evidence (a
read-only registry hive parser serves the offline side); the Rust
total-clean remediation engine wired into the service (trace map →
ordered plan → gate-bound execution with per-action identity
re-verification that fails closed → journaled backups → rollback);
post-clean verification with the explicit states remediated-verified /
remediated-unverified / partially-remediated / verification-incomplete
(never an absolute eradication claim); a target-local offline store
with the same hash discipline as the live quarantine; offline registry
persistence handled as pending-boot proposals only (hives are never
edited; fresh consent on the booted system is required); a severe-
compromise assessment with plain guidance; and a standalone recovery
tool that verifies its components against a build-time SHA-256
manifest before running. **Not built, documented as remaining work in
docs/RECOVERY.md: bootable WinRE/USB media creation and WinRE
integration** — the verifiable recovery core is built; the boot-media
step is described precisely and is gated on the production signing
pipeline. The recovery trust chain is development-grade (build-time
hash manifest + the self-protection baseline), not Authenticode.

**Phase 4 (v0.5.0) note:** real-time protection is now layered
user-mode monitoring as specified in docs/REALTIME_PROTECTION.md:
extended watched locations (Program Files trees, common Startup),
process-start observation, a report-only registry persistence watch,
periodic + overflow + start-up reconciliation sweeps with persisted
overflow/recovered-late accounting, a multi-signal ransomware guard
(alert ≥ 40; containment ≥ 70 with ≥ 2 distinct signals; quarantine
only, never deletion; one attributed process may be suspended), USB
arrival detection with autorun inspection, scan-on-connect and
owner-invoked immunization, and startup self-protection integrity
verification against an HMAC-protected baseline. Windows Security
Center registration was assessed and deliberately NOT performed
(docs/SECURITY_CENTER.md); the release gate verifies Defender's state
is unchanged by the install. The user-mode ceiling stands: no
pre-execution or pre-write blocking exists or is claimed.

**Phase 7 (v0.8.0) note:** the online definitions channel (one
owner-configured source, HTTPS or loopback-HTTP test mocks only, the
identical signed-package engine path, expired packages refused at
activation), per-operation agent records (operation id, session
fingerprint identity, permission level), the completed agent workflow
(pair, validated scan, investigate, plan, consented execute, report),
and the honest tunnel state vocabulary are shipped product surface,
specified in docs/AGENT_ACCESS.md and docs/DEFINITIONS.md. No live
tunnel session is proven by any release: tunnel creation and the DNS
record are install-time owner actions.

**Phase 8 (v0.9.0) note:** the final integration and release
qualification is complete; its full record is the Phase 8
qualification report in the specs folder. Every component was traced
to the installed product and is gate-exercised against it; the
engine-library-only modules (disinfect, behaviour reference,
agent_proto, the Rust quarantine store, batch-scan orchestration, the
program-update apply path) are confirmed NOT part of the product and
are documented as such in docs/ARCHITECTURE.md. The gate gained a
Phase 8 security section (IPC unknown-command refusal, pairing-token
and stolen-session refusal after rotation, consent replay refusal,
quarantine-tamper restore refusal, ungraceful service-crash recovery
with reconciliation). **Classification: ALPHA** — not Beta, not
Production. The blockers are named in the qualification report:
unsigned installer and executables (owner's certificate decision),
seed-only definitions with no real-world corpus, and no independent
validation. The version is 0.9.0, not 1.0.0, because the evidence does
not support a higher classification.

## v0.1.2 correction — v0.1.1 opened but did not work (owner-found, real PC)

The owner installed `NovaClean-Setup-0.1.1.exe` on his own Dell laptop
(1366×768) and sent photographs of what he actually got:

- **Every screen showed "NOVA Clean service is not reachable …
  (Access to the path is denied.)"** Root cause: the named-pipe ACL
  granted access only to the identity the *service* runs as
  (LocalSystem) plus SYSTEM/Administrators. The desktop runs as the
  logged-on user, who held no rights on the pipe at all. The v0.1.1
  smoke gate proved the process stayed alive for 15 s — it never
  proved the UI could talk to the service, so this shipped.
  **Fix:** Authenticated Users now hold `ReadWrite` on the pipe
  (SYSTEM/Administrators keep FullControl; Everyone/anonymous get
  nothing). The fixed command set + validation remains the security
  boundary, as documented in `docs/IPC_PROTOCOL.md`.
- **Opening Scan Running crashed the app:**
  `InvalidOperationException: A TwoWay or OneWayToSource binding cannot
  work on the read-only property 'ProgressPercent'`. The crash dialog +
  `ui-crash.log` worked exactly as designed — that is how the fault was
  identified. **Fix:** `Mode=OneWay` on the binding, plus a whole-tree
  audit of every XAML binding (the only other TwoWay-by-default
  bindings — 8 toggles, 2 text boxes — all target public setters by
  design; 1 fault found, 1 fixed).
- **Layout broke at 1366×768:** dashboard cards clipped off the right
  edge; window minimums (960×620 DIP) exceed that screen at 150%
  scaling. **Fix:** 760×500 minimums, declared PerMonitorV2 DPI
  awareness, star-grid stat tiles, wrapping scan tiles, scroll regions
  on the two screens that lacked them, wrapping mono/audit text.
- **Design fidelity (owner's FAULT 4):** the shipped UI used flat
  vector glyphs and sparse screens, not the approved UI Kit v2 glass
  language. **Fix:** a rendered glassmorphic PNG icon set is now the
  primary iconography; the sidebar is one rigid aligned grid with a
  painted selected state; cards/buttons/progress carry layered
  gradients and soft shadows; Dashboard, Scan Center, Scan Running,
  Protection and Updates gained the kit's content structure, populated
  exclusively with live service data.
- **The gate grew to cover all of it:** the installed app now runs a
  hidden `--smoke-test` mode on the runner — IPC liveness, all 9
  screens loaded against the live service, layout + sidebar assertions
  at 1366×768, a real end-to-end scan (EICAR detected), a real
  monitor-driven quarantine, and pixel-variance-verified full-window
  screenshots of every screen (artifact
  `nova-clean-0.1.2-screenshots`) for the owner's design review. The
  release publishes only if every step passes.
- **Status of the fix:** see the v0.1.2 release run linked in the
  changelog-era note at the end of this file's 0.1.2 section in
  CHANGELOG.md. Runtime on the owner's own PC is **to be re-proven by
  his reinstall of 0.1.2** — not claimed here in advance.

## v0.1.1 correction — v0.1.0 could not start (owner-found, real PC)

The owner installed `NovaClean-Setup-0.1.0.exe` on a real Windows PC:
installation "succeeded", but the app **never opened** — clicked
repeatedly, nothing appeared. He was right, and the v0.1.0 release
claims below were incomplete in a way that mattered:

- **Root cause:** the release workflow staged only four files into the
  installer — `NovaClean.exe`, `NovaCleanService.exe` (both thin
  apphost stubs), `NovaClean.Ipc.dll` and the engine exe. The actual
  program files — `NovaClean.dll`, `NovaCleanService.dll`, both
  `runtimeconfig.json` and `deps.json` files — were never staged or
  installed. The installed app lacked its own code and the .NET
  runtime, and died instantly and silently on every launch. That is
  also why the installer was only 2,315,371 bytes.
- **What CI proved and did not prove:** the .NET code *compiles* in
  CI (true, and still true). Nothing ever installed or launched the
  0.1.0 payload — "compiled" was treated as "works", and it was not.
- **Fix (0.1.1):** the release workflow publishes both apps
  self-contained (`dotnet publish -r win-x64 --self-contained true`),
  stages the COMPLETE publish outputs, and asserts in CI that
  `NovaClean.dll`, `NovaClean.runtimeconfig.json`, `NovaClean.deps.json`,
  `NovaCleanService.dll`, `NovaCleanService.runtimeconfig.json` and
  `engine\nova-clean-engine.exe` are all in the payload — the build
  fails otherwise. The installer installs the full payload recursively.
- **No more silent failure:** the desktop app registers global
  exception handlers from a static constructor; fatal errors are
  logged to `%ProgramData%\NovaClean\logs\ui-crash.log` and shown in a
  visible dialog naming that path before exit. The service traces every
  start (incl. the resolved engine path) and every startup failure to
  `%ProgramData%\NovaClean\logs\service-startup.log`.
- **Runtime smoke test (the new proof standard):** the release
  workflow now installs the freshly built installer on the Windows CI
  runner before publishing: silent install, installed-tree assertion,
  service Automatic + reaches Running (startup log verified), installed
  engine detects the EICAR test file, desktop app launched and still
  alive after 15 s with no `ui-crash.log`. Any failure fails the
  workflow and **no release is published**. Compile-green alone no
  longer ships anything.
- **The smoke gate caught a SECOND packaging bug before publish:**
  the first three v0.1.1 release attempts (runs 46188638820,
  46189196152) passed install + service + engine smoke but the desktop
  app died instantly — `.NET Runtime` event 1026:
  `FileNotFoundException: WindowsBase, Version=8.0.0.0`. Nothing was
  published (the gate held). A bisection probe (run 46189721244)
  proved the desktop publish output launches fine alone, but the
  staged payload did not: the staging step merged both publish outputs
  into one flat folder with `Copy-Item -Force`, and the service's
  publish output carries a 16,208-byte stub `WindowsBase.dll` (the
  net8.0-windows framework-reference facade), which silently overwrote
  the desktop's real 2,254,632-byte implementation (same stub issue in
  `Microsoft.VisualBasic.dll` and `System.Drawing.dll`). **Fix:**
  publish outputs are never merged — the desktop owns `{app}`, the
  service ships its own pristine output under `{app}\service`, the
  engine under `{app}\service\engine`.
- **Status of the fix: VERIFIED AND PUBLISHED.** Release run
  46190603616 (head 05abcd2) — all five smoke steps green: silent
  install; installed tree 659 files (payload 656 files /
  243,067,486 bytes; installed `WindowsBase.dll` = 2,254,632 bytes,
  the real implementation); service Automatic and Running with a sane
  startup log; installed engine returned `malicious` on the EICAR
  fixture; desktop app still alive after 15 s with no `ui-crash.log`.
  Release: https://github.com/kilomene/nova-clean/releases/tag/v0.1.1
  — `NovaClean-Setup-0.1.1.exe`, **75,563,415 bytes**, with
  SHA256SUMS.txt and UNSIGNED.txt. Runtime on the owner's own Windows
  PC is **to be re-proven by the owner's reinstall of 0.1.1** — that
  proof is deliberately NOT claimed here in advance.

## What is functional

- **Rust detection engine** (`src/engine`): file/folder scanning
  (quick/full/custom) with cancellation and progress; SHA-256 hash +
  content-pattern signatures; archive inspection (ZIP stored+deflate
  via a std-only inflate, TAR, GZIP) under bomb/traversal limits; PE
  deep analysis; script content rules; heuristic scoring with
  severity tiers; signed-update manifest verification;
  scan-result cache; offline by construction (no network code).
  The crate also contains a journaled Rust quarantine store,
  remediation planning/execution for persistence mechanisms,
  behaviour/ransomware incident scoring, and disinfect-or-delete —
  those are **engine-library capabilities exercised by the operator
  CLI (`novaclean-cli`, not shipped in the installer) and crate
  tests**, not components of the shipped Windows product (see the
  per-module decisions in `docs/ARCHITECTURE.md`).
- **Disinfect-or-delete** (`disinfect.rs`, engine crate / CLI only —
  not wired into the shipped service): confirmed infections are
  disinfected on a working copy (payload excision, archive rebuild),
  rescanned, restored only when exactly Clean, else secure-deleted —
  fully journaled with before/after SHA-256. Heuristic-only detections
  are never auto-deleted.
- **Shipped quarantine (the product's store, C# `QuarantineStore`)**:
  streaming copy (never a whole-file read) with SHA-256 computed during
  the copy, the stored object fsynced and its hash re-verified, a
  journaled BEGIN/COMMIT record (BEGIN fsynced before the original is
  deleted), load-time reconciliation of interrupted operations,
  neutralised storage (XOR transform keyed by the item id — reversible
  obfuscation, not encryption), and hash-verified restore (restore
  de-transforms to a temp file, compares against the recorded SHA-256,
  refuses on mismatch, and refuses to overwrite an existing file).
- **Windows service** (.NET 8): SCM host, named-pipe IPC with
  per-session client identity and two-tier per-command authorization
  (read-only for authenticated local users; privileged commands for
  SYSTEM, Administrators, or the install-time owner SID only),
  settings store with an allow-list, event log, user-mode
  FileSystemWatcher monitoring over real user profiles, behaviour
  guard, scan scheduler, boot quick-scan option, engine bridge to the
  Rust binary, local update-manifest verification only (nothing is
  downloaded or applied), Agent API + gate.
- **Agent Access** (Phase 9): localhost API (off by default), pairing
  (`POST /agent/pair` → 24 h session token), owner-approval gate for
  remediation plans, full audit log, kill switch, token rotation, and a
  cloudflared **tunnel supervisor** for `win-agt.novamail.store`
  (off by default).
- **Desktop app** (WPF, 9 screens): Dashboard ("Protected in
  background" from live IPC health), Scan Center, Protection, Threats,
  Quarantine, Updates, Agent Access, Settings, About — glass design
  system, all state from the service over IPC, nothing fabricated.
- **Installer + release**: Inno Setup script (service registered
  Automatic with restart-on-failure recovery, per-user logon entry for
  the UI, uninstall that keeps quarantine unless asked) and a
  tag-triggered release workflow producing the installer .exe +
  SHA256SUMS, labelled unsigned.

## What was verified, and how

- **Rust**: `cargo test` — **98/98 passing** locally (library unit
  tests + integration suites incl. `attack_sims`,
  `disinfect_flow`, `agent_pairing_flow`, `offline_mode`);
  `cargo fmt --check` clean; `cargo clippy --all-targets -D warnings`
  clean; release build clean.
- **Benchmarks** (`cargo run --release --example bench`, this VM):
  detection corpus **10/10 (0 missed)**, severity tiers **4/4**, clean
  corpus **0 FP / 30** and 0 flagged at any level, cold throughput
  **11,616 files/s / 47.2 MB/s / 0.086 ms per file** (600 files),
  ransomware sim incident score 100, backup-like activity no incident.
  Targets vs the top 5's published lab numbers, with PASS/NOT-YET per
  line: `tests/performance/BENCHMARK_RESULTS.md`.
- **Attack sims**: persistence planting across 5 mechanism classes
  remediated to **traces remaining: 0** (unrelated entries survive);
  shadow-copy/recovery sabotage, encrypt-burst and fileless-script
  fixtures all detected.
- **CI**: GitHub Actions green on head `f346bdf` — build
  [46175024865](https://github.com/kilomene/nova-clean/actions/runs/46175024865),
  test
  [46175024738](https://github.com/kilomene/nova-clean/actions/runs/46175024738),
  security-audit
  [46175024753](https://github.com/kilomene/nova-clean/actions/runs/46175024753)
  (the .NET code compiles **only** there; it cannot be compiled on
  the Linux build VM). Local Rust total at that head: **98/98 tests**.
  The release workflow ran green from tag `v0.1.0` (same commit):
  run
  [46175307563](https://github.com/kilomene/nova-clean/actions/runs/46175307563),
  artifact `novaclean-release-windows-x64-unsigned`, and a published
  GitHub release carrying **NovaClean-Setup-0.1.0.exe (2,315,371
  bytes)**, SHA256SUMS.txt and UNSIGNED.txt —
  https://github.com/kilomene/nova-clean/releases/tag/v0.1.0
- **Repository integrity**: remote tree diffed against the local tree
  after every push — 0 missing / 0 extra / 0 hash differences.

## NO-FAKE audit (2026-11-28, all 9 screens)

Every control on every screen was traced XAML binding → ViewModel
command → IPC client method → IpcServer dispatch → service/engine
implementation. Method: full source read of all 9 ViewModels, all
XAML, all code-behind, the IPC dispatch switch, and the service
implementations behind them.

| Screen | Control | Real backend it calls | Verified how |
|---|---|---|---|
| Dashboard | Refresh | IPC `health` + `scan.status` → ServiceCore.BuildHealth / ScanManager.Status | Source trace; headline/monitor/engine/quarantine text all built from the returned DTOs |
| Dashboard | Go to Scan Center | Shell navigation only (no data claim) | Source trace |
| Scan Center | Quick / Full / Custom scan tiles | IPC `scan.start` → ScanManager → per-file EngineBridge → `nova-clean-engine scan-file` | Source trace; engine verdict path covered by Rust tests |
| Scan Center | Add/Remove folder | Real `OpenFolderDialog` (code-behind) + local list; paths sent with `scan.start` | Source trace |
| Scan Center | Cancel | IPC `scan.cancel` → ScanManager.Cancel | Source trace |
| Scan Running | Progress bar + counts | Polled IPC `scan.status` (1 s timer): FilesScanned / FilesTotal from real directory enumeration | Source trace — no timer-generated progress anywhere |
| Scan Running | Cancel / Back | IPC `scan.cancel` / navigation | Source trace |
| Protection | Real-time toggle | IPC `settings.set realTimeProtection` → StateStore persist + monitor start/stop side effect | Source trace into ServiceCore.ApplySettingsSideEffects |
| Protection | Refresh + status texts | IPC `health` (monitor running, watched folders, guard state + note) | Source trace |
| Threats | Refresh + list | IPC `scan.status` detections; fallback IPC `events.list` (detection) | Source trace. **Fix made:** event-derived rows previously hard-coded severity "high" — the event log carries no severity; now shown as "not reported" |
| Quarantine | Restore / Delete (+ owner confirm dialogs) | IPC `quarantine.restore` / `quarantine.delete` → QuarantineStore (real files; restore refuses overwrite) | Source trace |
| Quarantine | Refresh + list | IPC `quarantine.list` → store index on disk | Source trace |
| Updates | Check for updates | IPC `updates.check` → ServiceCore.CheckUpdates → EngineBridge `verify-update` → Rust HMAC manifest verification | **Wired in this audit** (was an honest "not wired" message before): Rust integration test `engine_verify_update` proves valid accepted, tampered + wrong-key rejected through the actual binary; .NET side compiles in CI, runtime on Windows UNVERIFIED |
| Updates | Refresh + versions | IPC `health` (engine/definitions versions) | Source trace |
| Agent Access | Enable toggle | IPC `settings.set agentAccessEnabled` → listener start/stop reconcile | Source trace |
| Agent Access | Tunnel toggle | IPC `settings.set agentTunnelEnabled` → TunnelSupervisor.Reconcile | Source trace |
| Agent Access | Approve / Revoke plan | IPC `agent.consent` → AgentGate (consent is single-use, plan-bound) | Source trace; gate rules also proven in Rust agent_proto tests |
| Agent Access | Kill switch | IPC `agent.killswitch` → gate clear + listener stop + tunnel stop + session revoke | Source trace |
| Agent Access | Rotate token | IPC `agent.rotateToken` → token file regenerated, sessions revoked | Source trace |
| Agent Access | Audit list + states | IPC `agent.status` / `agent.audit` → append-only audit log on disk | Source trace |
| Settings | All toggles (protection, scheduled scan, boot scan, cloud reputation) | IPC `settings.set` allow-listed keys → persisted StateStore + side effects | Source trace |
| Settings | Scheduled time, exclusions add/remove | IPC `settings.set scheduledScanTime` / `exclusions` (validated) | Source trace |
| Settings | Design Preview toggle | **Local UI only — never sent to the service. Default OFF.** Sample data appears only when a service call fails AND the owner turned this on; window title + banner + status line all say DESIGN PREVIEW and sample rows are labelled (SAMPLE) | Source trace of AppServices (default `false`), ViewModelBase.TryServiceAsync (preview data only on the failure path), MainViewModel (title/banner) |

**Removed during the audit:** `UiKitShowcase` — an unreachable window
full of inert buttons (e.g. a "Run Quick Scan" button wired to
nothing). Deleted; the design reference lives in the UI-kit artifact,
not in the shipped app.

**Audit verdict:** no stub, placeholder, hard-coded status, fake
progress or dead button remains in the 9 screens. Runtime behaviour
of the .NET paths on a real Windows machine remains UNVERIFIED (no
Windows PC in this environment) — compile-verified in CI and
source-traced, as labelled per row.

## Honest limits (not verified / not implemented)

- **No kernel minifilter.** Real-time protection is user-mode
  directory watching and is labelled as such everywhere. It cannot
  block a write before it happens.
- **.NET runtime behaviour is unverified on a real Windows machine.**
  The C# compiles in CI and the IPC/protocol logic mirrors the tested
  Rust reference implementation, but no Windows PC was available in
  this environment to install the service and click through the app.
  The tunnel's end-to-end path (external network → Cloudflare →
  cloudflared → Agent API) is likewise **unverified** until the owner
  does the install-time Cloudflare setup on a real PC.
- **Update signing is HMAC-SHA256** (symmetric) in this build. It
  proves a package came from whoever holds the shared key; production
  must migrate to **Ed25519** (asymmetric) before real distribution —
  as documented in `docs/COMPETITIVE_ANALYSIS.md` and the `updates.rs`
  module notes.
- **Authenticode checks are presence-only** (a signature existing is
  reported; chain trust is not evaluated).
- **Encrypted-file rollback is not implemented** — the behaviour guard
  detects and reports ransomware bursts; it does not restore files a
  burst already encrypted.
- **Benchmarks are small synthetic corpora on a shared VM**, not
  AV-TEST/AV-Comparatives results. Detection/FP PASS lines are
  corpus claims, never lab claims.
- **Builds are unsigned.** SmartScreen will warn; that is stated on
  the installer, the release notes and `UNSIGNED.txt`, never hidden.
- Windows Defender is never disabled or interfered with; no unsigned
  drivers are installed; no file is deleted on a heuristic score alone.

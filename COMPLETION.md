# NOVA Clean — Completion Statement (v0.1.0 scope)

Written 2026-11-28 at the close of the CI-green + scope A–E round.
Everything below separates **verified** from **unverified** on purpose.

## What is functional

- **Rust detection engine** (`src/engine`): file/folder scanning
  (quick/full/custom) with cancellation and progress; SHA-256 hash +
  content-pattern signatures; archive inspection (ZIP stored+deflate
  via a std-only inflate, TAR, GZIP) under bomb/traversal limits; PE
  deep analysis; script content rules; heuristic scoring with
  severity tiers; quarantine (hash-verified, no-overwrite restore);
  remediation planning/execution for persistence mechanisms;
  behaviour/ransomware incident scoring; signed-update verification;
  scan-result cache; offline by construction (no network code).
- **Disinfect-or-delete** (`disinfect.rs`): confirmed infections are
  disinfected on a working copy (payload excision, archive rebuild),
  rescanned, restored only when exactly Clean, else secure-deleted —
  fully journaled with before/after SHA-256. Heuristic-only detections
  are never auto-deleted.
- **Windows service** (.NET 8): SCM host, authenticated named-pipe IPC
  (per-user ACL, peer-PID verification), settings store with an
  allow-list, event log, user-mode FileSystemWatcher monitoring,
  behaviour guard, scan scheduler, boot quick-scan option, engine
  bridge to the Rust binary, update applier, Agent API + gate.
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

- **Rust**: `cargo test` — **97/97 passing** locally (library unit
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
- **CI**: GitHub Actions `build`, `test` and `security-audit`
  workflows green on the final head — the runs on the commit
  containing this file are the verification of record (the .NET code
  compiles **only** there; it cannot be compiled on the Linux build
  VM). The release workflow produces the installer from tag `v0.1.0`.
- **Repository integrity**: remote tree diffed against the local tree
  after every push — 0 missing / 0 extra / 0 hash differences.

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

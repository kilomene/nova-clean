# Detection Engine

**Offline-first (owner priority, 2026-11-28):** every layer below runs
fully locally. The engine crate contains no network code at all — asserted
structurally by `src/engine/tests/offline_mode.rs`. Cloud lookups, if ever
added, will be an optional extra, never a dependency. The Settings
"cloud reputation" preference is recorded only: this build performs no
cloud reputation lookup.

## What the shipped service actually uses (read this first)

The shipped Windows service scans one file at a time through the engine
binary (`nova-clean-engine scan-file <path>` → `scanner::scan_bytes`).
That path uses:

- the engine's **built-in pattern rules only** — today that is the single
  EICAR test pattern (`SignatureDb::builtin()`; its hash-rule set is
  empty), and
- **heuristic scoring** (`heuristics.rs`, which internally uses the PE
  analyser and the script analyser), and
- **archive inspection** (below), including the partial-verdict rule.

The versioned signature-database loader (`SignatureDb::load`,
`src/engine/src/signatures.rs`) exists in the crate and is exercised by
the operator CLI (`novaclean-cli --db`, not shipped in the installer)
and by crate tests, but **no database file ships and the service path
does not load one**. Real signature coverage is Phase 2's deliverable.
Until then, a "confirmed malware" verdict from the installed product can
in practice arise only from the EICAR test pattern; everything else the
service reports is heuristic suspicion, not a signature confirmation.

Heuristic bands: 0 Clean / 1–19 Low / 20–49 Medium / ≥50 High suspicion.
The engine binary maps Low/Medium/High suspicion to the service verdict
`suspicious`. **"Suspicious" is not "confirmed malware"** — only a
signature match produces `ConfirmedMalware` in the crate (service
verdict `malicious`). A heuristic score alone never deletes a file;
remediation is quarantine + user decision.

## Layers in the engine crate (independent, combined — never a single technique)

1. **Hash signatures** — SHA-256 (streaming, pure Rust in `src/engine/src/hash.rs`).
   Matching runs against the loaded database's hash rules; the built-in
   database's hash-rule set is empty (see above).
2. **Byte-pattern signatures** — versioned rules with name, category, severity,
   and expiry (`src/engine/src/signatures.rs`). The built-in set is the
   EICAR test signature only — EICAR is a test artifact, not malware.
   Signature databases load from a documented text format via
   `SignatureDb::load`; malformed lines are reported, never silently dropped.
   Rule expiry uses the real current unix day on the service path.
3. **Static PE analysis** — deep bounds-checked parsing (`pe.rs`): sections
   with entropy and RWX flags, imports (named + ordinal), exports, data
   directories, Authenticode-table *presence* (signature verification is
   the OS's job and is not claimed), resources, overlay, entry-point
   anomalies. Malformed files return errors, never crash the scanner
   (fuzz-style truncation tests). On the service path this analyser feeds
   heuristic scoring; it is not a standalone verdict.
4. **Script analysis** — content rules for .ps1/.bat/.cmd/.vbs/.js/.hta
   (`scripts.rs`), UTF-16 aware: download cradles, IEX, encoded commands,
   hidden windows, execution-policy bypass, persistence commands,
   shadow-copy deletion, Defender tampering, long base64 blobs. On the
   service path this feeds heuristic scoring.
5. **Heuristics** — scored, explainable indicators (`heuristics.rs`) fed by
   the PE and script analysers. See the bands and the
   suspicious ≠ confirmed distinction above.
6. **Archive inspection** — ZIP (stored + deflate, via a pure-Rust std-only
   inflate in `inflate.rs`), TAR, GZIP, with recursion-depth, byte, entry
   and ratio limits, path-traversal rejection, and bomb detection
   (`archive.rs`). Inner detections are attributed to the entry
   that carries them. **Partial verdict (P1-022, as implemented in
   `scanner.rs`):** when any archive entry could not be extracted/scanned
   (`entries_unscanned > 0`), or the archive layer was suppressed by the
   depth cap (`depth_suppressed`), or a nested entry was itself partial,
   the result is the distinct `Partial` verdict (service verdict
   `partial`) — never `clean`, whatever the heuristic score says. A
   positive heuristic score or a confirmed inner detection still outranks
   Partial. The service counts partial files separately
   (`FilesPartiallyScanned`) and never as scanned-clean.
7. **Behavioural / ransomware monitoring** — (`behaviour.rs`) sliding-window
   scoring of file-modification events: mass-modify rate, high-entropy
   content share, ransom-extension renames, recovery-destruction commands;
   backup tools are allowlisted; process termination only behind an
   explicit policy flag (default off). Proven against a harmless synthetic
   ransomware simulator in `tests/ransomware_sim.rs`. **Engine-crate
   capability only:** the shipped service does not call `behaviour.rs`;
   its user-mode monitor/guard is the C# implementation described in
   `docs/REALTIME_MONITORING.md`.

## Scan orchestration

The crate's batch orchestration (`scan.rs`: Quick / Full / Custom modes
with cooperative cancellation, per-file progress callbacks, per-file error
records, and a clean-only scan cache in `scan_cache.rs` keyed by
(path, mtime, size, sha256); files over 128 MB stream-hashed only) is an
engine-library capability exercised by the operator CLI and crate tests.
The shipped service does its own orchestration in C# (`ScanManager`):
it enumerates real user profiles, calls the engine binary per file with
async stdout/stderr draining, timeouts and cancellation, and reports
honest accounting (errored / inaccessible / excluded / partially scanned
counts, with a `completed-with-errors` terminal state when coverage was
not full).

## Remediation

The crate's Total-Clean remediation model (`remediation.rs`: trace
maps, ordered reversible plans, "traces remaining" verification) IS
wired into the shipped service since Phase 5: the engine binary's
`remediation-trace` / `remediation-verify` serve commands compute plans
and verification verdicts over `snapshot.rs`, and the service's C#
`RemediationService` executes approved plans (journaled,
consent-gated, identity-re-verified). The disinfect-or-delete engine
(`disinfect.rs`) is a different case: it remains an engine-library
capability exercised by the operator CLI and crate tests and is NOT
part of the shipped product (Phase 8 qualification confirmed) — the
product quarantines confirmed infections and remediates them through
the consent-gated chain; it never disinfects-or-deletes automatically.
See `docs/ARCHITECTURE.md` for the per-module decisions.

## ML readiness
A feature-extraction interface may feed a future model, but no fake "AI
detection" exists in this product. Any future model must document training
data, limits, and false-positive rates, run isolated, and never trigger
arbitrary remediation on its own.

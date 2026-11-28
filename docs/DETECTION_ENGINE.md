# Detection Engine

**Offline-first (owner priority, 2026-11-28):** every layer below runs
fully locally. The engine crate contains no network code at all — asserted
structurally by `src/engine/tests/offline_mode.rs`. Cloud lookups, if ever
added, will be an optional extra, never a dependency.

## Layers (independent, combined — never a single technique)
1. **Hash signatures** — SHA-256 (streaming, pure Rust in `src/engine/src/hash.rs`).
2. **Byte-pattern signatures** — versioned rules with name, category, severity,
   and expiry (`src/engine/src/signatures.rs`). Includes the EICAR test signature
   for safe end-to-end testing — EICAR is a test artifact, not malware.
   Signature databases load from a documented text format; malformed lines
   are reported, never silently dropped.
3. **Static PE analysis** — deep bounds-checked parsing (`pe.rs`): sections
   with entropy and RWX flags, imports (named + ordinal), exports, data
   directories, Authenticode-table *presence* (signature verification is
   the OS's job and is not claimed), resources, overlay, entry-point
   anomalies. Malformed files return errors, never crash the scanner
   (fuzz-style truncation tests).
4. **Script analysis** — content rules for .ps1/.bat/.cmd/.vbs/.js/.hta
   (`scripts.rs`), UTF-16 aware: download cradles, IEX, encoded commands,
   hidden windows, execution-policy bypass, persistence commands,
   shadow-copy deletion, Defender tampering, long base64 blobs.
5. **Heuristics** — scored, explainable indicators (`heuristics.rs`) fed by
   the PE and script analysers. Bands: 0 Clean / 1–19 Low / 20–49 Medium /
   ≥50 High suspicion. Only signature matches produce ConfirmedMalware.
   A heuristic score alone never deletes a file; remediation is
   quarantine + user decision.
6. **Archive inspection** — ZIP (stored + deflate, via a pure-Rust std-only
   inflate in `inflate.rs`), TAR, GZIP, with recursion-depth, byte, entry
   and ratio limits, path-traversal rejection, and bomb detection
   (`archive.rs`). Unsupported compression is reported as unscanned,
   never silently passed. Inner detections are attributed to the entry
   that carries them.
7. **Behavioural / ransomware monitoring** — (`behaviour.rs`) sliding-window
   scoring of file-modification events: mass-modify rate, high-entropy
   content share, ransom-extension renames, recovery-destruction commands;
   backup tools are allowlisted; process termination only behind an
   explicit policy flag (default off). Proven against a harmless synthetic
   ransomware simulator in `tests/ransomware_sim.rs`.

## Scan orchestration
Quick / Full / Custom modes (`scan.rs`) with cooperative cancellation,
per-file progress callbacks, per-file error records that never abort the
scan, and a clean-only scan cache (`scan_cache.rs`) keyed by
(path, mtime, size, sha256). Files over 128 MB are stream-hashed only
(hash rules still apply) and reported as such.

## Remediation (Phase 8)
Detection feeds the Total-Clean remediation engine (`remediation.rs`):
trace maps, ordered reversible plans, and a "traces remaining: 0/N"
verification rescan. See `docs/ARCHITECTURE.md` and the Phase 8 notes in
the CHANGELOG.

## ML readiness
A feature-extraction interface may feed a future model, but no fake "AI
detection" exists in this product. Any future model must document training
data, limits, and false-positive rates, run isolated, and never trigger
arbitrary remediation on its own.

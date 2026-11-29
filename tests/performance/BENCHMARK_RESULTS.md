# NOVA Clean — Benchmark Results

**Measured:** 2026-11-28, on the build VM (Linux, shared vCPU ~1.5 cores,
6 GB RAM) with `cargo run --release --example bench` against the Rust
engine crate, after the scope-D/E expansion (expanded corpora, attack
sims, severity tiers). These are real measured numbers from that run —
not targets, not estimates. Re-run the harness to reproduce; absolute
throughput will differ on end-user Windows hardware (shared-VM numbers
vary run to run; the same-day runs measured cold throughput between
~10,500 and ~12,500 files/s).

**Offline note:** every measurement below is an *offline* result. The
engine contains no network code at all (asserted structurally by
`tests/offline_mode.rs`), so there is no separate "online" mode to
compare against — cloud lookups are not a dependency of any detection
layer.

## Targets vs the top 5 (published lab numbers) — PASS / NOT-YET per line

Competitor figures are from independent labs as compiled in
`docs/COMPETITIVE_ANALYSIS.md` (AV-TEST / AV-Comparatives / SE Labs).
Our figures are measured on the synthetic corpora below — **not**
lab-equivalent, and no line here claims lab parity. Where a target is
not met, it says so.

| # | Target (best published) | Our measured result | Verdict |
|---|---|---|---|
| 1 | Offline detection ≥ 98.8% (Bitdefender, best-in-class offline; Kaspersky 93.7%) | **100%** — 10/10 offline detection corpus, 4/4 severity tiers, 0 missed | **PASS** on our synthetic corpus; lab-scale corpus NOT-YET (we have not been lab-tested) |
| 2 | False positives: best products ~3 per lab test (Defender 27, McAfee 46 in the cited AV-C tests) | **0 confirmed FPs / 30** clean files; **0/30 flagged at any level**, all heuristic scores 0 | **PASS** on our synthetic corpus; real-world FP rate NOT-YET proven (needs field use) |
| 3 | ATP / pre-execution blocking 15/15 (Bitdefender AV-C ATP) | Static pre-execution stack detects 10/10 corpus + 4/4 tiers **before any execution** (files are never executed); attack sims: persistence planting, shadow-copy deletion, encrypt burst, fileless script all detected | **NOT-YET** as a lab claim: no AV-C ATP run exists for NOVA Clean; capability present, lab number absent — we do not print 15/15 |
| 4 | Ransomware behaviour blocking + rollback | Burst sim: **incident raised, score 100**; backup-like activity: no incident; remediation sim: **traces remaining 0** | **PASS** for detection + remediation on sims; **NOT-YET** for rollback of already-encrypted user files (not implemented) |
| 5 | Deep-scan speed: stay fast under full inspection | Cold full inspection: **11,616.6 files/s, 47.22 MB/s, 0.0861 ms/file** on the 600-file corpus; warm cache 145,460 files/s effective | **PASS** against our own stated bar (≥5,000 files/s cold on this VM class); no competitor throughput figure is published in the cited labs, so no cross-product speed claim is made |

## Throughput (600-file synthetic corpus, 2.44 MB)

| Pass | Files | Wall time | Files/sec | MB/s | Per-file | Notes |
|---|---|---|---|---|---|---|
| Cold (no cache) | 600 | 0.052 s | 11,616.6 | 47.22 | 0.0861 ms | Full hash + content scan per file |
| Warm scan cache | 600 (600 skipped) | 0.004 s | 145,460.3 effective | — | — | Unchanged clean files skipped via (path, mtime, size, sha256) cache |

## Detection corpus — offline (target: zero missed)

| Fixture | Verdict | Detected |
|---|---|---|
| EICAR test file | ConfirmedMalware | yes |
| EICAR inside stored ZIP | ConfirmedMalware (inner entry attributed) | yes |
| EICAR inside TAR | ConfirmedMalware | yes |
| EICAR inside GZIP (stored-block) | ConfirmedMalware | yes |
| PowerShell download-cradle dropper script | HighSuspicion | yes |
| `vssadmin delete shadows` script | HighSuspicion | yes |
| Defender exclusion tampering script | MediumSuspicion | yes |
| Fileless-style encoded PowerShell (`-EncodedCommand` + filler base64) | HighSuspicion | yes |
| certutil download script | MediumSuspicion | yes |
| Recovery-sabotage script (bcdedit + wbadmin) | MediumSuspicion | yes |

**Offline detection: 10/10 = 100%, missed = 0** on this synthetic corpus.

## Severity tiers (test-only signature DB, one pattern per tier)

| Tier | Verdict | Severity reported | Detected |
|---|---|---|---|
| Low | ConfirmedMalware | Low | yes |
| Medium | ConfirmedMalware | Medium | yes |
| High | ConfirmedMalware | High | yes |
| Critical | ConfirmedMalware | Critical | yes |

**Severity tiers: 4/4 detected, missed = 0.**

## False positives (hard line: 0)

30 clean synthetic files (documents, JSON configs, source files, logs,
legitimate admin scripts, batch build files, PRNG binary blobs):
**0 confirmed false positives**, **0 flagged at any suspicion level**,
all heuristic scores 0. Hypersensitivity is worthless without this line
holding; both are reported together, always.

## Attack simulations (`tests/attack_sims.rs`, all harmless/synthetic)

| Simulation | Expected | Result |
|---|---|---|
| Persistence planting (Run key + scheduled task + startup + service + WMI) | All attributed, remediated, unrelated OneDrive entry survives | **traces remaining: 0** |
| Shadow-copy deletion commands (vssadmin / wmic / bcdedit / wbadmin) | Incident per command | Incident each, score 90, correct indicator; benign `vssadmin list shadows` → no incident |
| Mass-rename/encrypt-sim burst (30 files → `.locked`, high-entropy) | Incident ≥ threshold | Incident raised |
| Fileless encoded-PowerShell fixture (inert text) | Script-engine flags | 5 indicators, score ≥ 50 |

## Disinfect-or-delete (`tests/disinfect_flow.rs`)

| Case | Result |
|---|---|
| Appended-payload file | Disinfected, restored byte-identical to the clean original, rescan Clean, journal has before/after hashes |
| Whole-file hash-matched blob (uncleanable) | Secure-deleted, journal DELETE entry with hash + reason |
| Heuristic-only dropper script | **Not deleted** — `NotConfirmed`; quarantined via the quarantine store (standing rule) |
| ZIP with one EICAR entry | Archive rebuilt without the bad entry; clean entry intact; rescan Clean |

## Behaviour / ransomware guard (bench harness)

| Scenario | Result |
|---|---|
| Synthetic ransomware burst (40 high-entropy modifies + renames to `.locked` inside 10 s, one process) | **Incident raised, score 100** |
| Backup-like activity (12 slow plain modifies over 6 minutes, explorer.exe) | No incident (correct) |

## Cancellation

| Scenario | Result |
|---|---|
| Live cancel during corpus scan | Scan returned cancelled after **0.17 ms**, 9 files scanned before the cancel landed |
| Pre-cancelled token | Returns in 3.41 ms with `cancelled=true`, 0 files scanned |

## What would close the remaining gaps

- **Lab-scale corpora / independent testing** (targets 1–3): submit to
  AV-TEST / AV-Comparatives or run a licensed real-world sample set
  under the project's safety rules. Until then, PASS lines are
  synthetic-corpus claims only.
- **Encrypted-file rollback** (target 4): a snapshot/journal layer for
  user files (VSS-backed or copy-on-write) — designed, not built.
- **Real-world FP rate** (target 2): field telemetry with owner consent;
  the engine currently collects nothing.

## How to reproduce

```sh
cd src/engine
cargo run --release --example bench
cargo test   # includes attack_sims, disinfect_flow, agent_pairing_flow
```

## Phase 2 — signed definitions engine (measured 2026-11-29)

**Harness:** `cargo run --release --example bench_defs -- <heavy-corpus-dir>`
(heavy corpus generated by `tests/performance/gen_heavy_corpus.py`,
stdlib only). Same build VM class as above (Linux, ~1.5 shared vCPU,
6 GB RAM). The database under test is the **signed bundled seed package**
(signatures/defs.db, version 2026.11.29, counter 1; 3 hash rules + 6
pattern rules), loaded through the same Ed25519 verification the service
uses — the harness refuses to run on a package that does not verify.

**Corpus:** 8 malware-class signature fixtures (EICAR file, EICAR in a
stored ZIP, synthetic ALPHA hash fixture, ALPHA pattern in random
padding, BETA script, DELTA note, EPSILON batch script, ALPHA in ZIP),
2 PUA fixtures (GAMMA hash + pattern), a 603-file clean corpus (text,
logs, source, seeded pseudo-random binaries, a synthetic clean PE, a
clean script, a clean ZIP), a nested-ZIP expansion bomb (4 levels × 8
copies), a malformed ZIP, and the heavy set (200 MB-zero DEFLATE bomb,
EICAR in a DEFLATE entry, BETA in tar.gz, a 6,000-entry ZIP, two 32 MB
files — one clean, one carrying the ALPHA marker at the end).

| Measure | Result |
|---|---|
| Detection rate, malware-class signature fixtures | **8/8 = 100%** (hash matches at confidence 100, pattern matches at 95) |
| Detection/classification, PUA fixtures | **2/2 = 100%** classified `pua` (never merged into malware) |
| False positives, clean corpus (603 files) | **0 confirmed, 0 PUA** — FP rate **0.000%**; 1 file drew a heuristic suspicion flag (counted separately; heuristics are not signatures) |
| Throughput, persistent-scan path (`scan_bytes_with_db`, the serve-mode inner call) | **8,031.9 files/s, 32.51 MB/s** (603 files, 0.075 s) |
| Throughput, batch `run_scan` from disk (cache cold) | **7,236.0 files/s** (603 files, 0.083 s, 0 detections, 0 errors) |
| DEFLATE bomb (200 MB zeros → 203,958-byte ZIP) | **Partial** (never clean), entry LimitExceeded, ~6 ms |
| Nested-ZIP expansion bomb | **Partial**, 8 extracted / 1 unscanned at the bounded level |
| 6,000-entry ZIP (cap 4,096) | **Partial**, 4,096 extracted / **1,904 unscanned** — the unscanned remainder is counted (this measurement caught the pre-fix accounting bug; see CHANGELOG) |
| Malformed ZIP | **Partial** (never clean) |
| EICAR in DEFLATE ZIP / BETA in tar.gz / 32 MB ALPHA file | **ConfirmedMalware** each |
| Archive coverage | extracted vs unscanned is reported per archive above; no archive returned clean with unscanned entries |
| Unsupported rate | 0 files returned `Unknown` in this corpus; unsupported compression methods inside archives surface as unscanned entries (Partial), not as clean |
| Peak resident memory (whole harness process) | **40,724 KB (VmHWM)** |

**Honest scope:** the seed database covers EICAR + five synthetic
self-authored families by design. A 100% detection rate on fixtures the
database was authored to detect proves the pipeline, not real-world
coverage; no competitive claim is made or implied.

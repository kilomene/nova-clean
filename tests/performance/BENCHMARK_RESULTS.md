# NOVA Clean — Benchmark Results

**Measured:** 2026-11-28, on the build VM (Linux, shared vCPU ~1.5 cores,
6 GB RAM) with `cargo run --release --example bench` against the Rust
engine crate. These are real measured numbers from that run — not targets,
not estimates. Re-run the harness to reproduce; absolute throughput will
differ on end-user Windows hardware.

**Offline note:** every measurement below is an *offline* result. The
engine contains no network code at all (asserted structurally by
`tests/offline_mode.rs`), so there is no separate "online" mode to compare
against — cloud lookups are not a dependency of any detection layer.

## Throughput (600-file synthetic corpus, 2.44 MB)

| Pass | Files | Wall time | Files/sec | MB/s | Notes |
|---|---|---|---|---|---|
| Cold (no cache) | 600 | 0.092 s | 6,540.6 | 26.59 | Full hash + content scan per file |
| Warm scan cache | 600 (600 skipped) | 0.006 s | 108,817.9 effective | — | Unchanged clean files skipped via (path, mtime, size, sha256) cache |

## Detection corpus — offline (target 100%)

| Fixture | Verdict | Detected |
|---|---|---|
| EICAR test file | ConfirmedMalware | yes |
| EICAR inside stored ZIP | ConfirmedMalware (inner entry attributed) | yes |
| PowerShell download-cradle dropper script | HighSuspicion | yes |
| `vssadmin delete shadows` script | HighSuspicion | yes |
| Defender exclusion tampering script | MediumSuspicion | yes |

**Offline detection: 5/5 = 100%** on this synthetic corpus. This corpus is
small and synthetic by design (project policy: EICAR is the only malware
fixture); it does not claim parity with AV-TEST/AV-Comparatives corpora.

## False positives (target 0 ConfirmedMalware)

6 clean synthetic files (text doc, legitimate admin PowerShell, batch
build file, JSON config, random binary blob, Rust source): **0 confirmed
false positives**, all heuristic scores 0.

## Behaviour / ransomware guard

| Scenario | Result |
|---|---|
| Synthetic ransomware burst (40 high-entropy modifies + renames to `.locked` inside 10 s, one process) | **Incident raised, score 100** |
| Backup-like activity (12 slow plain modifies over 6 minutes, explorer.exe) | No incident (correct) |

## Cancellation

| Scenario | Result |
|---|---|
| Live cancel during corpus scan | Scan returned cancelled after **21.09 ms**, 0 files scanned post-cancel |
| Pre-cancelled token | Returns in 4.57 ms with `cancelled=true`, 0 files scanned |

## How to reproduce

```sh
cd src/engine
cargo run --release --example bench
```

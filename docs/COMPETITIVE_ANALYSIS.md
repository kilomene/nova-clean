# Competitive Analysis — learning from the top 5, out-engineering where we can

Source for competitor facts: the deep-research report
`top-5-strongest-antivirus-world-20261128-1428` (independent labs:
AV-TEST, AV-Comparatives, SE Labs, MITRE Engenuity). Ranking by lab
evidence: 1. Kaspersky Premium, 2. Bitdefender Total Security,
3. ESET, 4. Norton 360 (Avast engine), 5. Avast/AVG. Microsoft Defender
sits just below that tier.

**Original engineering only.** Nothing here copies code, signatures, or
databases from any product. Our signatures come from our own rules and
test corpora. Techniques are matched at the *capability* level — what the
feature does, never how their code does it.

Honesty rule for this document: a row claims "matched" only where a
feature exists **and** a local test/benchmark exercises it. Everything
else is labelled a gap. NOVA Clean has not been submitted to any
independent lab; no lab-equivalent protection claim is made anywhere.

## Technique-by-technique map

| Their documented strength (lab evidence) | NOVA Clean counterpart | Proof on our side | Status |
|---|---|---|---|
| **Offline detection** — Bitdefender best-in-class 98.8% offline; Kaspersky 93.7% (AV-C offline test) | Offline-first architecture: local signature DB, local heuristics, local behaviour engine; the engine crate contains **no network code at all**, so offline is not a degraded mode — it is the only mode | `tests/offline_mode.rs` (structural no-network assertion) + benchmark offline section: 5/5 synthetic corpus detected with networking absent | Matched architecturally; corpus is small/synthetic, not lab-scale |
| **False-positive discipline** — Defender lost ground with 27 FPs in one AV-C test; top products keep FPs near zero | Verdict bands: heuristics alone can never reach ConfirmedMalware and never trigger deletion/quarantine on weak scores; only hash/pattern signature matches confirm | Benchmark FP run: 0/6 confirmed FPs, all clean-corpus scores 0; unit tests pin the benign-PE score below the suspicion band | Matched on synthetic corpus; real-world FP rate unproven until field use |
| **Pre-execution / ATP blocking** — Bitdefender Advanced Threat Defense 15/15 (AV-C ATP test) | Static pre-execution stack: hash + pattern signatures, deep PE analysis (imports, RWX sections, entropy, overlay, entry-point anomalies), script content rules (AMSI-style pattern set) — all before any execution, all explainable per-indicator | Unit tests per PE indicator and per script rule; dropper-script fixture detected pre-execution in benchmark | Partial: no kernel/minifilter interception yet, so "pre-execution" means at scan/monitor time, not at process-create time |
| **Ransomware behaviour blocking + rollback** — top tier detects encryption bursts and rolls back changes | Sliding-window behaviour engine: mass-modify rate, high-entropy content share, ransom-extension renames, recovery-destruction commands (vssadmin/bcdedit/wbadmin), allowlist for backup tools, termination only behind a default-off policy flag | `tests/ransomware_sim.rs`: synthetic burst flagged (benchmark incident score 100); backup-like activity not flagged | Detection matched; **file rollback of encrypted files is a gap** (quarantine protects detected files; we do not yet snapshot user files) |
| **Remediation depth** — top products remove persistence, not just the payload | Total-Clean remediation engine (Phase 8): trace maps attributing files/processes/persistence/settings to a threat; ordered plans (stop → persistence → quarantine → settings → verify); journaled, reversible actions; "traces remaining: 0/N" verification rescan | Mock-platform tests: full remediation reaches 0 traces, unrelated entries survive, journal rollback restores removed entries | Matched in engine logic; Windows platform adapter lands with the service integration |
| **Performance** — top products minimise scan cost (caching of clean files is the standard trick) | Scan cache keyed by (path, mtime, size, sha256), clean-only; archive limits prevent decompression-bomb stalls | Benchmark: cold 6,540 files/s; warm cache skips 600/600 in 6 ms | Matched on synthetic corpus |
| **Signed, rollback-protected updates** | Manifest with monotonic counter, expiry, per-file hashes, signature verified **before** any write; staged apply with backup + interrupted-update recovery | Unit tests: tampered manifest rejected, counter rollback rejected, interrupted apply recovered | Matched with a documented caveat: verification is HMAC-SHA256 (symmetric) in this build; production should migrate to Ed25519 so the verify key can be public |
| **Kernel-level real-time interception** (minifilter drivers) | User-mode FileSystemWatcher monitoring, **labelled as user-mode everywhere** (code, docs, UI) | `docs/REALTIME_MONITORING.md` | **Gap — not implemented**, by design for this phase (no unsigned kernel drivers, per project rules) |

## Where we aim to exceed

1. **Offline parity is absolute, not best-effort.** Competitors' offline
   scores (93.7–98.8%) exist because part of their detection lives in the
   cloud. Ours cannot regress offline: there is no cloud dependency to
   lose. The honest limit is corpus breadth, not connectivity.
2. **Every verdict is explainable.** Each heuristic point names its
   indicator; each signature names its rule. No opaque "AI score".
3. **Remediation verification is a number, not a promise** —
   "traces remaining: 0 / N" from a post-remediation rescan, with a
   journal that can roll the remediation itself back.
4. **Agent operability with an owner gate** (Phase 9): an agent can
   propose deep-clean work remotely, but destructive execution requires
   the owner's on-PC consent per plan — a control model none of the top 5
   expose to their users.

# Real-Time Monitoring — what it is, and what it is not

## Honest label: USER-MODE monitoring

NOVA Clean's real-time monitoring is implemented in the Windows service with
`FileSystemWatcher` — an ordinary user-mode API in an ordinary user-mode
process. **It is not a kernel minifilter, not a device driver, and it cannot
intercept, veto, or block a file operation before it happens.** Every UI
string, health field, and document that describes it uses the words
"user-mode" for exactly this reason.

## What it does

- Watches **every real user profile's** Desktop, Documents, Downloads,
  Startup (`AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`)
  and Temp (`AppData\Local\Temp`) folders that exist, subdirectories
  included, for create / change / rename / delete activity. Profiles are
  enumerated from the registry ProfileList
  (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`),
  skipping the SYSTEM / LocalService / NetworkService pseudo-profiles
  (S-1-5-18/19/20) and any profile rooted under the Windows directory.
  The service runs as LocalSystem, so its own special folders are the
  SYSTEM profile's — those are **never** what is watched. The monitor
  exposes the watched set per profile (`WatchedProfiles`), and when the
  watched set is empty its state is **degraded**, never silently
  "running".
- On a watcher error (e.g. an internal-buffer overflow), the watchers are
  recreated and a **bounded reconciliation sweep** (500 files per sweep,
  counts logged) scans files new/changed since the monitor's last-seen
  index. On service start, files changed since the recorded last-stop
  time (`monitor-state.json` in the data dir) are reconciled the same
  way, so activity while the service was stopped is not missed.
- Watcher callbacks push events into a **bounded queue (512 entries,
  drop-oldest)** with a drop counter surfaced in `health.monitor` — a burst
  can never grow memory without limit.
- A worker thread **debounces/deduplicates by path over 500 ms**, applies the
  owner's exclusion list, and appends surviving events to the JSONL event log
  (`events.jsonl` in the service data dir). Clients see them by polling the
  `events.list` IPC command.
- On-sight scanning probes a file with `FileInfo.Length` plus a
  share-mode try-open (retry-on-lock) — file content is **not** read into
  service memory by the monitor; the engine reads the file itself.
- If the Rust engine binary is installed, new/changed files are scanned on
  sight; a malicious verdict is moved into quarantine and logged as a
  `detection` event. If the engine is **not** installed, monitoring is
  observation + logging only — and says so.

## Phase 4: layered monitoring

Phase 4 extended this watcher layer into the layered architecture in
`docs/REALTIME_PROTECTION.md`: machine-wide watched locations (both
Program Files trees, the common Startup folder), a process-start
observation layer, a report-only registry persistence watch, periodic
reconciliation sweeps (every 5 minutes, not only on overflow/start),
and persisted overflow/recovered-late counters in health. The watcher
remains one layer of several — still user-mode, still reactive.

## Ransomware guard (user-mode behavioural) — Phase 4 multi-signal

The original single rename-burst heuristic was replaced in Phase 4 by
multi-signal scoring (rename/write bursts, extension churn, sampled
high-entropy writes, ransom-note artefacts, backup-file deletion,
shadow-copy sabotage tools) with an alert threshold and a containment
threshold that requires at least two distinct signals — see
`docs/REALTIME_PROTECTION.md` for the full scoring table. Containment
quarantines affected files (never deletes) and may suspend one
attributed process. The legacy description below is kept for history:

Inside the same monitor, a rename-burst heuristic (20+ renames within 10 s in
watched folders) raises a `guard` event. This guard **observes and reports
only** — a user-mode process cannot stop ransomware that is already writing.
The health response carries this limitation verbatim in
`guards.ransomwareGuardNote`.

## What would be needed for kernel interception

True pre-operation interception requires a signed Windows minifilter driver
(and an ELAM/protected-process story for tamper resistance). That is a
separate, later engineering programme with its own signing and certification
requirements; nothing in the current build claims it.

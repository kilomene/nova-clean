# Real-Time Monitoring — what it is, and what it is not

## Honest label: USER-MODE monitoring

NOVA Clean's real-time monitoring is implemented in the Windows service with
`FileSystemWatcher` — an ordinary user-mode API in an ordinary user-mode
process. **It is not a kernel minifilter, not a device driver, and it cannot
intercept, veto, or block a file operation before it happens.** Every UI
string, health field, and document that describes it uses the words
"user-mode" for exactly this reason.

## What it does

- Watches the user's **Desktop, Documents, and Downloads** folders (resolved
  via `Environment.GetFolderPath`, subdirectories included) for create /
  change / rename / delete activity.
- Watcher callbacks push events into a **bounded queue (512 entries,
  drop-oldest)** with a drop counter surfaced in `health.monitor` — a burst
  can never grow memory without limit.
- A worker thread **debounces/deduplicates by path over 500 ms**, applies the
  owner's exclusion list, and appends surviving events to the JSONL event log
  (`events.jsonl` in the service data dir). Clients see them by polling the
  `events.list` IPC command.
- Files are read with **retry-on-lock** (a file the writer still holds is
  retried briefly instead of erroring out).
- If the Rust engine binary is installed, new/changed files are scanned on
  sight; a malicious verdict is moved into quarantine and logged as a
  `detection` event. If the engine is **not** installed, monitoring is
  observation + logging only — and says so.

## Ransomware guard (user-mode behavioural)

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

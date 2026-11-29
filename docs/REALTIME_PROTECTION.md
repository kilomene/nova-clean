# Real-Time Protection (Phase 4) — layered, user-mode, honestly labelled

NOVA Clean's real-time protection is a **layered user-mode architecture**
inside the Windows service. It is **not** a kernel minifilter, **not** a
driver, and it **cannot block a file operation or a process start before
it happens**. Every layer below observes, scans, scores and reacts —
quickly, but after the fact. Any UI string, health field or document
that implied pre-execution blocking would be false, and none does.

## The layers

### 1. File watching (extended)
`FileSystemWatcher` over, per real user profile (registry ProfileList,
never the SYSTEM profile): Desktop, Documents, Downloads, Startup,
Temp — **plus** the machine-wide locations Phase 4 added: the common
Startup folder (`ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`)
and both Program Files trees (application installation locations).
Created/changed/renamed files are scanned on sight through the
persistent engine session; a malicious verdict is quarantined, a PUA
verdict is reported for the owner's decision.

### 2. Process-start observation (execution layer)
A 2-second poll of the process list diffs (pid, start-time) pairs —
pid reuse counts as a new process. For each new process the executable
path is captured when the OS discloses it:

- a **sabotage-tool name** (vssadmin, bcdedit, wbadmin, wmic) feeds the
  ransomware guard as one signal;
- an executable in a **high-risk location** (a watched folder, or the
  temp directory) is scanned on sight; a malicious verdict is reported
  and quarantine is attempted — it will usually fail while the process
  runs, and that failure is reported verbatim, not hidden.

A process that starts and exits inside one poll interval can be missed;
layers 1 and 4 are the compensating coverage.

### 3. Persistence watch (startup locations in the registry)
Every 60 seconds the Run / RunOnce values of HKLM (including the
WOW6432Node view) and of every loaded user hive are snapshotted and
diffed. Additions and changes are logged and their target executables
scanned on sight. **Report-only by design**: this layer never edits the
registry and never quarantines a persistence target — removing one is a
remediation decision, not a watcher action.

### 4. Reconciliation (missed-event detection and recovery)
Live watching loses events: watcher buffer overflows, queue pressure,
service downtime. Losses are **counted and recovered**, never silent:

- the bounded queue's drop counter, the watcher overflow counter and
  the recovered-late counter are cumulative, persisted in
  `monitor-state.json`, and surfaced in `health.monitor` and on the
  Protection screen;
- a watcher **error/overflow** recreates the watchers and runs a
  reconciliation sweep against the monitor's last-seen index;
- a **periodic sweep** runs every 5 minutes;
- at **service start**, files changed since the recorded last stop are
  reconciled, closing the downtime gap;
- every file a sweep recovers is logged and counted as **RECOVERED
  LATE** — processed after the fact, and labelled as such.

Sweeps are bounded (500 files per sweep, overflow logged and picked up
by the next sweep).

## Ransomware guard — multi-signal scoring

Behavioural observations from the layers feed a scorer over a
60-second sliding window. Signals and points (also in
`RansomwareGuard.cs`, the single source of truth):

| Signal | Trigger | Points |
|---|---|---|
| rename-burst | ≥ 20 renames in the window | 25 |
| write-burst | ≥ 40 writes in the window | 20 |
| extension-churn | ≥ 5 renames changing/appending an extension (e.g. `.txt` → `.txt.locked`) | 25 |
| high-entropy-writes | ≥ 5 writes whose sampled head entropy ≥ 7.5 bits/byte | 25 |
| ransom-note | ≥ 1 created file matching ransom-note name patterns | 30 |
| backup-deletion | ≥ 5 deleted files with backup extensions (.bak, .vhd, …) | 20 |
| sabotage-tool | ≥ 1 start of vssadmin / bcdedit / wbadmin / wmic | 20 |

- **Alert** at score ≥ 40: an event-log entry; nothing else happens.
- **Incident (containment)** at score ≥ 70 **with at least two distinct
  signals**. The strongest single signal is worth 30, so no single
  heuristic — and no legitimate bulk operation producing one pattern —
  can ever trigger containment. A photo renamer scores 25. A backup job
  deleting old backups scores 20. Ransomware produces the *combination*.
- A 120-second cooldown after an incident prevents containment storms.

### Containment — reactive, reversible, never destructive
On an incident, the guard:

1. **Quarantines the affected files** (the burst set: rename targets,
   churned files, high-entropy writes, note files) through the normal
   journaled, hash-verified quarantine — reversible from the Quarantine
   screen. **Nothing is ever deleted by the guard.**
2. **Suspends at most one process**, and only with reasonable
   attribution: a shadow-copy sabotage tool, or a process started inside
   the incident window whose executable lives in a *user-writable*
   watched location. Processes running from Program Files or the
   Windows directory are never attributed by location. Suspension
   (NtSuspendProcess) is reversible — it is not termination. When no
   process can be attributed, the incident says so.
3. **Records the incident** (`protection-incidents.jsonl`): score,
   signals, affected files, every containment action with its outcome,
   the attribution result, and recovery guidance. Incidents are shown
   on the Protection screen and via the `protection.incidents` IPC
   command.

## USB and removable-media protection

A 5-second poll of ready removable volumes detects arrivals and
removals. On arrival: the volume is logged, its **autorun.inf is
inspected** (launch directives — `open=`, `shellexecute=`,
`shell\…\command=` — are flagged suspicious; label/icon metadata is
benign), and, when the owner's **scan-on-connect** policy is on
(default), a scan of the volume root is requested through the normal
scan path (deferred, and recorded as deferred, when another scan is
running). Coverage is recorded per arrival (`usb.list`).

**Immunization** is owner-invoked only (privileged `usb.immunize` IPC,
Protection screen button): it creates a **directory** named
`autorun.inf` at the volume root so the classic autorun.inf file cannot
be created there. It refuses — and deletes nothing — when an
`autorun.inf` file already exists. Honest scope: this defeats the
classic autorun mechanism only; it does not prevent every infection,
and user-mode monitoring cannot block writes to removable media.

Files copied FROM removable media into watched folders are covered by
layer 1 like any other file creation.

## Self-protection

At every service start, `SelfProtection` verifies the product's own
files — service executable and assembly, IPC assembly, the Rust
engine, the desktop executable and assembly, and the installed
definitions package — against an integrity baseline recorded on first
start in `integrity-baseline.json` (data dir, Phase 1 ACL policy). The
baseline is HMAC-SHA256-protected with the state-integrity machine
key; a baseline whose HMAC fails is itself reported as tampering and
is **never silently recreated** (recovery: verify the install, delete
the baseline, restart). Tampering is logged as a SECURITY event and
degrades health. Configuration integrity (state.json HMAC), quarantine
integrity (per-object hashes + journal), agent credentials (DPAPI),
the definitions package (Ed25519) and the cloudflared binary
(signature + hash) were covered in Phases 1–2.

Scope, honestly: this **detects** modification after the baseline
exists (trust-on-first-use inside the ACL-protected data dir). It uses
no stealth, hides nothing, and never prevents an administrator from
recovering or uninstalling the product.

## Settings (owner-controlled, privileged IPC tier)

| Key | Default | Effect |
|---|---|---|
| `realTimeProtection` | on | master switch for all layers |
| `ransomwareGuardEnabled` | on | scoring + containment |
| `processWatchEnabled` | on | process-start observation layer |
| `usbScanOnConnect` | on | scan removable volumes on arrival |

## The user-mode ceiling — stated plainly

- No pre-execution blocking; no pre-write blocking. Detection and
  containment are reactive.
- Ransomware that encrypts faster than the poll/queue pipeline can
  still damage files before containment; quarantine preserves the
  *encrypted* copies it isolates — recovery guidance in every incident
  record says to restore documents from an unconnected backup.
- Process observation can miss very short-lived processes.
- USB polling can miss a device inserted and removed between polls.
- Kernel-level interception would require a signed minifilter driver —
  a separate programme (see `docs/WINDOWS_INTEGRATION.md`); nothing in
  this build claims it.

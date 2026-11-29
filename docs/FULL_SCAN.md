# Full Scan — scope, traversal policy, and coverage semantics (Phase 3)

This document defines exactly what NOVA Clean's Full Scan covers, how it
walks the filesystem, how it accounts for everything it could not cover,
and — just as explicitly — what it does **not** cover. The implementation
lives in the Windows service (`ScanManager`, `FullScanWalker`,
`ScanVolumes`, `AlternateDataStreams`, `SystemAreasProbe`) with the same
traversal policy mirrored in the Rust engine's batch scanner
(`src/engine/src/scan.rs`).

## 1. Scope: every supported local volume, from its root

A Full Scan enumerates **all mounted local volumes** (`ScanVolumes`) and
traverses from the **root of each included volume** — not from the
current user's profile. That includes, on the system volume, the Windows
directory, System32, WinSxS, both Program Files directories, ProgramData,
**every** user profile (Desktop, Documents, Downloads, AppData Local and
Roaming, temp folders, Startup folders), the Recycle Bin (`$Recycle.Bin`,
an ordinary hidden/system directory on each volume), hidden and system
files and directories (never skipped for being hidden or system), and all
secondary internal drives.

Volume inclusion policy (each decision is visible in the coverage
report, with its reason):

| Volume kind | Policy |
|---|---|
| Fixed, RAM | Always scanned, from the root. |
| Removable (USB) | Scanned only when the owner enables `fullScanIncludeRemovable` (default off); otherwise recorded as skipped-by-policy. |
| Network | Not a local disk scan; recorded as skipped with reason. |
| CD-ROM / optical | Recorded as skipped with reason. |
| Not ready (no media, offline) | Discovered, recorded as not-ready, never silently dropped. |
| Same physical volume under two letters (same volume serial) | Scanned once, under the first root; the alias is recorded as a duplicate. |

The service runs as LocalSystem, so protected locations other users'
profiles, system directories) are traversed with that privilege
(admin supplement). Anything still inaccessible — a locked file, a
deny-ACL directory, a volume that went away — is **counted and named**,
never silently skipped, and keeps the scan from claiming full coverage.

## 2. Traversal policy (`FullScanWalker`)

- **Reparse points:** a directory junction/symlink *discovered* during
  traversal is never descended — following it can loop forever or escape
  the scan roots. Every one is counted (`directoriesSkippedReparse`).
  Its target is still scanned when reachable as a real directory under a
  scan root. A directory the caller named explicitly as a scan root is
  scanned even if it is itself a reparse point (the caller asked for
  that location; it is scanned once, under the root's own path). File
  reparse points are scanned as leaf files.
- **Deduplication:** directories and files are deduplicated by
  normalized full path across all roots — overlapping roots never scan
  the same physical location twice (duplicates are counted as
  `filesSkipped`, labelled as duplicates, not as coverage).
- **Long paths:** paths at or beyond 240 characters are passed to file
  APIs in `\\?\` verbatim form (service and engine), so trees deeper
  than the legacy 260-character MAX_PATH are fully traversed. Display
  and storage always use the plain form.
- **Unicode:** names are handled as .NET/Win32 Unicode strings end to
  end; no ANSI conversion exists anywhere in the path.
- **Errors:** every directory that cannot be read is counted
  inaccessible with a recorded reason (access-denied, vanished,
  io-error). Files that cannot be read at scan time (locked,
  access-denied, vanished) are counted `filesInaccessible` — never as
  scanned.
- **Changing files:** each file's size/mtime is compared before and
  after its scan; a change is counted (`filesChangedDuringScan`). If a
  *detection's* file changed mid-scan, the final status becomes
  "Verification required".
- **Bound:** one scan enumerates at most 2,000,000 files. Hitting the
  bound stops enumeration, flags `enumerationTruncated`, and the final
  status is "incomplete" — partial coverage is reported, never rounded
  up.

## 3. Coverage report and final status

Every scan produces a `ScanCoverageDto` (see `docs/IPC_PROTOCOL.md`):
volumes, directories and files by measured outcome — discovered, fully
analyzed (definitive engine verdict), partially analyzed, unsupported
(partiality caused by unsupported content, e.g. archive entries that
could not be enumerated), inaccessible, skipped, changed — plus scan
errors, threats found/quarantined, stream counts, quarantine integrity,
the exclusions in force, and honesty notes. Categories are coverage
dimensions, not a partition: a changed file, for example, is counted
both as analyzed and as changed.

The **final status** is exactly one of, by priority: `<Mode> scan
cancelled` → `Verification required` → `Threats remediated` →
`Threats detected` → `<Mode> scan incomplete` → `<Mode> scan completed
with inaccessible files` → `<Mode> scan completed with exclusions` →
`<Mode> scan completed`. The plain "completed" label requires complete
measured coverage: nothing truncated, partial, inaccessible, excluded
or skipped. NOVA Clean never reports "PC is clean" for a scan whose
important areas went unscanned — the label and the numbers say what
actually happened. The report is surfaced in the UI (Scan Center
coverage card, Scan Running live line) with the service's real numbers
only.

## 4. Special system areas (Full Scan)

A Full Scan also investigates, read-only, from trusted metadata
(`SystemAreasProbe`): registered **services and drivers** (registry
ImagePaths resolved and checked: missing binaries and binaries in
user-writable locations are findings), **scheduled tasks** (the task
store's commands, same checks), **startup configuration** (Run/RunOnce
for the machine and for every loadable per-user hive — profiles whose
hive is not loaded are named as not examined), **boot configuration**
(presence of the Windows boot loader only), **EFI** (reported as
mounted/not-mounted; an unmounted EFI partition's contents are not
scanned), and **Windows security configuration** (Defender-disabling
values such as `DisableAntiSpyware` / `DisableRealtimeMonitoring`, and
TamperProtection state — observed and reported). Binaries referenced by
these areas that lie outside the scanned roots are engine-scanned as
part of the Full Scan.

The probe **never** modifies the boot configuration, never deletes or
"repairs" a protected system file, and never changes a Windows security
setting. A finding is evidence for the owner, not an automatic action.

## 5. NTFS alternate data streams

For Full and Custom scans, every scanned file on an NTFS volume has its
**named** alternate data streams enumerated (FindFirstStreamW) and each
stream is scanned by the engine through its `path:stream` form. A
stream is flagged suspicious when the engine detects on it, or when a
stream on a non-executable host file begins with an executable (MZ)
header — that flag is classified *suspicious*, never confirmed malware
on its own. Stream discovered/scanned/suspicious counts are in the
coverage report. Quick Scan does not enumerate streams (stated in its
coverage notes).

## 6. Process inspection is separate

`process.inspect` (Protection screen) inspects running-process
**metadata** — executable paths, on-disk SHA-256 of executables, module
counts/readability, and observable indicators (executable in temp or
Downloads, executable missing from disk, module loaded from temp). It
is labelled in the protocol, the result payload and the UI as **not a
memory scan**: no process memory is read, no injection is performed,
and its results are never merged into Full Scan disk coverage. The disk
scanner makes no claim about memory; this inspection makes no claim
about the disk.

## 7. Raw disk — explicitly NOT included

v0.4.0 does **not** include raw disk or boot-sector inspection. No code
in this product reads or writes partition tables, boot sectors or EFI
partition contents directly, and nothing ever writes to them as
"cleanup". The boot area is covered only by the metadata checks in §4.
A future phase may add a separately validated, read-only boot-sector
check; until it exists and is proven, it is documented here as absent
rather than implied.

## 8. Exclusions

No exclusion is silent. In force for a scan, all named in the report:

- **Owner exclusions** — the `exclusions` setting (owner-controlled via
  Settings; every entry listed in the report; excluded files counted
  separately, never as scanned).
- **The quarantine store** — excluded from recursive scanning because
  scanning neutralised threat storage as ordinary files would be both
  wrong and recursive. In its place, the store's objects are verified
  by an **independent integrity check** (each stored object's
  de-transformed SHA-256 compared with the hash recorded at quarantine
  time) and the checked/failed counts are part of the coverage
  accounting. An integrity failure makes the final status
  "Verification required".
- **Removable volumes when the policy setting is off** — a volume-level
  policy exclusion, reported per volume with its reason (§1).

## 9. Performance and reliability

- **Bounded work:** a single persistent engine session scans files
  sequentially (definitions loaded once); file contents are streamed,
  and files over 128 MB are hash-only via streaming — never loaded
  whole. One malformed file produces a per-file error/partial result;
  it can never abort the scan.
- **Low-priority mode:** with `scanLowPriority` on, the scan thread
  runs below normal priority so interactive work stays responsive.
- **Cancellation:** cooperative, threaded into the engine session;
  cancelling kills any in-flight engine call.
- **Resume:** a scan that ends cancelled or failed leaves
  `scan-checkpoint.json` in the service data directory (mode, roots,
  position, counters, detections, coverage snapshot; rewritten every
  500 files and at interruption). `scan.start` with `resume: true`
  re-enumerates the same roots in the walker's deterministic order and
  skips the processed prefix; the report marks the scan as resumed. A
  completed scan deletes its checkpoint.
- **Scheduling:** the existing scheduled-scan hook (daily quick scan at
  the configured time) is unchanged.

## What Full Scan still does not cover (honest list)

- **Firmware** (UEFI/BIOS, device firmware) — never scanned.
- **Process memory / RAM** — only the separate, labelled metadata
  inspection of §6 exists; RAM contents are not scanned.
- **Raw disk / boot sectors** — not included (§7).
- **Encrypted volumes** (e.g. a locked BitLocker volume) and any volume
  the OS cannot mount — discovered and reported, contents unscanned.
- **Unmounted EFI partitions** — presence checks only (§4).
- **Network volumes and optical media** — out of scope by policy (§1).
- **Files beyond the 2,000,000-file enumeration bound** — reported as
  truncated coverage when it happens (§2).
- **Alternate data streams on non-NTFS volumes** — ADS is an NTFS
  feature; other filesystems report no streams.

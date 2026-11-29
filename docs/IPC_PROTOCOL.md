# NOVA Clean IPC Protocol — v1

Shared contract: `src/ipc/` (project `NovaClean.Ipc`, net8.0, framework-only).
Both the Windows service (`NovaCleanService`) and the desktop UI use this one
library; there is no second copy of the constants anywhere.

## Transport

- Windows named pipe: **`NovaClean.Service.v1`**
- Direction: bidirectional byte stream. One request frame → one response frame.
- Session policy: **up to 4 concurrent pipe instances**. A session that
  produces no complete framed message for **60 seconds** is dropped.
  Dispatch execution is serialized server-side, so concurrent sessions
  cannot interleave privileged operations.

## Framing

| Field | Size | Encoding |
|---|---|---|
| Length prefix | 4 bytes | Little-endian unsigned integer = payload length |
| Payload | N bytes | UTF-8 JSON (one request or response object) |

- **Maximum message: 64 KiB (65,536 bytes) of payload.** A frame announcing a
  larger payload is a protocol violation: the server drops the session without
  responding. The client likewise refuses to send oversized requests.
- There are **no server-push frames** in v1. Clients poll: `scan.status` for
  scan progress and `events.list` (with `sinceSequence`) for events.

## Envelopes

Request:

```json
{ "id": "<opaque string>", "command": "<command>", "payload": { } }
```

`payload` is omitted/null for parameterless commands; commands that take no
payload reject unexpected payload fields.

Response:

```json
{ "id": "<echoed>", "ok": true,  "result": { } }
{ "id": "<echoed>", "ok": false, "errorCode": "<code>", "errorMessage": "<text>" }
```

Error codes: `unknown_command`, `invalid_request`, `message_too_large`,
`invalid_field`, `not_found`, `conflict`, `engine_unavailable`, `internal_error`,
`forbidden` (client authenticated but not authorized for a privileged command).

## Command table (fixed set — nothing else exists)

| Command | Payload | Result | Notes |
|---|---|---|---|
| `health` | — | `HealthResult` | Service/engine state, monitor + guard state, quarantine count. |
| `scan.start` | `{mode: quick\|full\|custom, paths?: string[], resume?: bool}` | `ScanStatusResult` | `paths` required non-empty for custom, forbidden otherwise; max 32; every path must exist. `conflict` if a scan is running. Phase 3: `resume: true` continues the interrupted scan recorded in the service checkpoint when one exists for the same mode (its roots/counters are reused; enumeration is repeated and the processed prefix skipped); with no matching checkpoint it is a fresh scan. |
| `scan.cancel` | — | `ScanStatusResult` | Cooperative cancellation. A cancelled (or failed) scan leaves a resumable checkpoint — see `scan.status`. |
| `scan.status` | — | `ScanStatusResult` | Includes `lastScan`-style fields inline: state, files scanned/total, current path, and `detections[]` from the most recent scan. Phase 3 adds `coverage` (a `ScanCoverageDto`, below) and `interruptedScanAvailable` / `interruptedScanDetail` / `interruptedScanMode` when a checkpoint from an interrupted scan exists. |
| `process.inspect` | `{start?: bool}` | `ProcessInspectionResult` | Phase 3: the SEPARATE process inspection — metadata of running processes (executable paths, on-disk SHA-256, module counts, indicators). Read-only tier. `start: true` begins an inspection on a background task when none is running; the call always returns the latest state (`never-run` \| `running` \| `completed` \| `failed`). **This is not a memory scan** — no process memory is read — and its results are never part of Full Scan disk coverage. The result carries the fixed `label` string saying exactly that. |
| `quarantine.list` | — | `{items: QuarantineItemDto[]}` | Items carry opaque `id`s only. |
| `quarantine.restore` | `{id}` | `{ok, id}` | Id resolved inside the quarantine store only. Refuses to overwrite an existing file at the original path. |
| `quarantine.delete` | `{id}` | `{ok, id}` | Permanently deletes the stored file for that id. |
| `settings.get` | — | `SettingsDto` | |
| `settings.set` | `{settings: {key: value}}` | `SettingsDto` | Allow-listed keys only (below); any unknown key or wrong type rejects the whole request. |
| `events.list` | `{sinceSequence?: long, type?: string}` | `{events: EventDto[], latestSequence}` | Max 100 events per call. Types: `monitor`, `detection`, `scan`, `settings`, `service`, `update`, `guard`. |
| `protection.incidents` | — | `ProtectionIncidentsResult` | Phase 4: recent ransomware-guard incident records (newest first, max 50): score, signals, affected files, containment actions with outcomes, attribution, recovery guidance. Read-only tier. |
| `usb.list` | — | `UsbListResult` | Phase 4: currently connected ready removable volumes (root, label, format, capacity) plus recent arrival records (autorun verdict, scan outcome). Read-only tier. |
| `usb.immunize` | `{root: string}` | `UsbImmunizeResult` | Phase 4: creates an `autorun.inf` **directory** at the root of a ready removable volume (classic-autorun immunization). **Privileged tier.** Refuses — and deletes nothing — when an `autorun.inf` file already exists; rejects non-removable roots. |
| `updates.check` | — | `UpdatesCheckResult` | Honest stub: reports `not-configured` when no signed update source exists (the default). Signed-manifest verification lives in the Rust updater; the service never downloads or applies updates. |
| `agent.status` | — | `AgentStatusResult` | Phase 9: Agent Access enabled/listener/gate state. Read-only. |
| `agent.consent` | `{granted: bool, planId: string}` | `AgentStatusResult` | **Owner-only approval action.** Sets/revokes consent for exactly one proposed plan. |
| `agent.killswitch` | — | `AgentStatusResult` | Clears plan+consent, stops the Agent API listener, disables Agent Access. Re-enable only via Settings. |
| `agent.rotateToken` | — | `AgentStatusResult` | Regenerates the Agent API token; the old token is invalid immediately. The new token is never returned over IPC — it is read from the service data dir by the owner. |
| `agent.audit` | `{max?: int (1..200)}` | `{entries: AuditEntryDto[]}` | Recent Agent API audit entries (newest last). |
| `recovery.investigate` | — | `InvestigationResult` | Phase 5: live persistence investigation (services, drivers, tasks, startup, registry Run/RunOnce, IFEO, AppInit, Winlogon, hosts, Defender config/exclusions, WMI indicators). Entries are evidence with a classification (`attributed-to-detection` \| `suspicious-location` \| `known-system-location` \| `unattributed`) — nothing is changed. Read-only tier. Over IPC, entries are capped at 100 (worst-first) with `totalEntries` + `truncated`. |
| `recovery.status` | — | `RecoveryStatusResult` | Phase 5: component verification summary, last investigation/execution, last verification state + traces remaining, pending-boot proposal presence. Read-only tier. |
| `recovery.plan` | `{detectionPath: string}` | `AgentStatusResult` | Phase 5: propose an engine-planned remediation for a CONFIRMED detection from the last completed scan. **Privileged tier.** Heuristic-only detections are refused (`conflict`) — they stay on the quarantine + owner-confirm path. The plan is proposed into the Phase 1 gate; execution still needs owner consent via `agent.consent`. |
| `recovery.execute` | `{planId: string}` | `RecoveryExecuteResult` | Phase 5: execute a consented plan. **Privileged tier.** The gate re-verifies consent, expiry, single-use, and EVERY action's target identity (hash-bound; fails closed). Actions are journaled with backups; verification runs after execution and the result carries the explicit state (`remediated-verified` \| `remediated-unverified` \| `partially-remediated` \| `verification-incomplete`) + `tracesRemaining`. Long-running: clients should allow minutes, not seconds. |
| `recovery.rollback` | — | `RecoveryRollbackResult` | Phase 5: roll back the most recent remediation execution from its journal (persistence restored, settings reverted, services re-enabled, this execution's pending-boot proposals withdrawn). Quarantined detected files are NOT auto-restored — that stays an explicit owner decision via quarantine restore. **Privileged tier.** |
| `recovery.offlineInvestigate` | `{targetRoot: string}` | `InvestigationResult` | Phase 5: investigate a NON-RUNNING Windows installation (registry hives parsed read-only; tasks/startup/hosts/WMI indicators from files). **Privileged tier.** Refuses (`invalid_field`) when the target does not look like a Windows installation (no SYSTEM/SOFTWARE hive under `Windows\System32\config`). |
| `recovery.offlinePlan` | `{targetRoot: string, threatPath: string}` | `AgentStatusResult` | Phase 5: propose offline remediation for a threat a scan of the target detected (`threatPath` is the Windows-form path). Registry-backed entries become `boot-pending` actions (proposals for the booted system — offline hives are never edited); task/startup/file actions execute against the target-local store. **Privileged tier.** |

### settings.set allow-list (the ONLY settable keys)

| Key | Type | Meaning |
|---|---|---|
| `realTimeProtection` | bool | User-mode FileSystemWatcher monitoring on/off |
| `scheduledScanEnabled` | bool | Scheduled quick scan on/off |
| `scheduledScanTime` | string | `"HH:mm"` 24-hour local time |
| `cloudReputation` | bool | Recorded preference; the service itself performs no cloud lookup |
| `exclusions` | string[] | Max 100 paths excluded from monitor/scheduled handling |
| `agentAccessEnabled` | bool | Phase 9: localhost Agent API runs only when true (default **false**). Setting it true also clears a previously engaged kill switch — the owner's Settings action is the only way back. |
| `bootScanEnabled` | bool | Run one quick scan when the service starts (default **false**). |
| `agentTunnelEnabled` | bool | Phase 9 tunnel: service supervises cloudflared only when true AND Agent Access is on (default **false**). |
| `agentTunnelHostname` | string | Public tunnel hostname (default `win-agt.novamail.store`). Plain hostname only — scheme/path rejected. DNS is an install-time owner action; the app never creates it. |
| `fullScanIncludeRemovable` | bool | Phase 3: Full Scan also covers ready removable volumes (default **false**). The choice and its effect are always visible in the coverage report. |
| `scanLowPriority` | bool | Phase 3: run scans on a below-normal-priority thread (low-priority background mode; default **false**). |
| `usbScanOnConnect` | bool | Phase 4: scan a removable volume's root when it is connected (default **true**). |
| `ransomwareGuardEnabled` | bool | Phase 4: multi-signal ransomware scoring + containment (default **true**). |
| `processWatchEnabled` | bool | Phase 4: process-start observation layer (default **true**). |
| `definitionsUpdateUrl` | string | Phase 7: the ONE online definitions update source URL. HTTPS, or plain HTTP only for a loopback host (local test mocks); user info/fragment rejected; empty (default) = no online source and checks report `not-configured`. A check downloads only the signed definitions package from it — never a program binary. |

### scan.status coverage report (Phase 3)

`ScanStatusResult.coverage` is a `ScanCoverageDto` with measured counts
only — volumes discovered/scanned (+ a per-volume breakdown with skip
reasons), directories discovered/scanned/inaccessible/reparse-skipped,
files discovered / fully analyzed / partially analyzed / unsupported /
inaccessible / duplicates skipped / changed during scan, alternate data
streams discovered/scanned/suspicious, threats detected/quarantined by
the scan, quarantine items integrity-checked/failed, the exclusions in
force (named, never silent), bounded honesty notes, a `systemAreas`
sub-report for Full Scans (services, drivers, scheduled tasks, startup
entries, boot files, EFI status, findings), and `finalStatus` in the
Phase 3 vocabulary: `<Mode> scan completed` \| `… with exclusions` \|
`… with inaccessible files` \| `… incomplete` \| `… cancelled` \|
`Threats detected` \| `Threats remediated` \| `Verification required`.
The plain "completed" label is issued only when measured coverage is
complete. See `docs/FULL_SCAN.md` for the full semantics.

## Security model

- **The pipe ACL is the connect gate; per-command authorization is enforced
  in dispatch.** The server creates the pipe with a `PipeSecurity` granting
  `FullControl` to `SYSTEM` and `Administrators`, and `ReadWrite` to
  **Authenticated Users**. The desktop UI runs as the logged-on user — not
  as the service account — so the interactive user must hold pipe access or
  the UI can never connect (v0.1.1 granted only the service's own account
  and the owner's UI was denied on every screen; fixed in v0.1.2).
  Anonymous/unauthenticated principals get nothing: an authenticated local
  session is required to open the pipe at all.
- **Client identity check + two-tier authorization (in `Dispatch`, via
  `PipeAuthorization`).** At session start the server snapshots the client's
  identity by pipe impersonation (`RunAsClient` → `WindowsIdentity`: user
  SID, SYSTEM flag, Administrators membership) and obtains the client
  process id (`GetNamedPipeClientProcessId`); a session whose client
  process id cannot be obtained is rejected outright (that is the signature
  of a non-local/remote pipe client). Commands then split into two tiers:
  **read-only** (`health`, `scan.status`, `quarantine.list`, `events.list`,
  `settings.get`, `agent.status`, `process.inspect`) — any authenticated local identity; and
  **privileged** (`settings.set`, `scan.start`, `scan.cancel`,
  `quarantine.restore`, `quarantine.delete`, `updates.check`,
  `agent.consent`, `agent.killswitch`, `agent.rotateToken`, `agent.audit`)
  — only SYSTEM, Administrators, or the specific owner SID the installer
  recorded in `%ProgramData%\NovaClean\owner.sid`. If the client identity
  cannot be verified, nothing is allowed. Denials return `forbidden` with
  "This command requires the PC owner or an administrator." Every
  privileged call — allowed and denied — is audit-logged with the client SID.
- **No arbitrary anything.** There is no exec command, no arbitrary file
  read/write/delete. Quarantine operations take an opaque id that is resolved
  inside the quarantine store (files are stored under the id itself, so a
  hostile id cannot escape the quarantine directory).
- **Validation is total.** Unknown command → `unknown_command`. Unknown field
  or settings key, wrong JSON type, oversized frame → the request (or the
  session, for framing violations) is rejected.
- **Phase 9 separation:** the localhost Agent API can *read* approval-gate
  state but has **no route** that sets consent, disengages the kill switch, or
  rotates the token. Those exist only as the IPC commands above, reachable
  only from the owner's local UI over this ACL'd pipe. See
  `docs/AGENT_ACCESS.md` for the Agent Access architecture.

## Health result — monitor/guards fields

`health.monitor`: `{running, mode: "user-mode-layered",
watchedFolders[], droppedEventCount, overflowEventCount,
reconciledEventCount, lastReconciliationUtc, processWatchRunning,
removableMediaRunning}` — the mode string is deliberate: monitoring is
layered user-mode observation (watchers + process observation +
persistence watch + reconciliation sweeps), **not** kernel/minifilter
interception (see `docs/REALTIME_PROTECTION.md`). Phase 4 added the
overflow/recovered-late accounting and the layer-running flags.

`health.guards`: `{ransomwareGuardRunning, ransomwareGuardMode:
"user-mode-behavioural-multisignal", ransomwareGuardNote, currentScore,
alertThreshold, incidentThreshold, incidentCount, lastIncidentUtc}` —
the guard scores multiple behavioural signals; containment (score ≥ 70
with ≥ 2 distinct signals) quarantines affected files and may suspend
one attributed process. It cannot block writes before they happen.

`health.selfProtection`: `{status, baselineCreatedUtc, lastVerifiedUtc,
protectedFileCount, tamperedFiles[]}` — Phase 4 integrity verification
of the product's own binaries and definitions package against the
HMAC-protected baseline (statuses: ok / baseline-created /
tamper-detected / unavailable / not-run).

## Scan behaviour when the engine is absent

The Rust engine ships as `nova-clean-engine.exe` beside the service (or via
`NOVACLEAN_ENGINE_PATH`). If it is not installed, `health.engineAvailable` is
false, `engineState` says so, and a scan ends in state `engine-unavailable`
with zero files scanned. The service never invents detections or versions.

## Versioning

Protocol version is `1` (reported in `health.protocolVersion`). Breaking
changes bump the pipe name suffix (`NovaClean.Service.v2`) rather than
silently changing v1 semantics.

# Changelog

All notable changes to NOVA Clean are documented here.

## [0.9.2] : Data directory file level self healing

- **The bug (found on the owner's own PC, from the new self check
  banner on v0.9.1).** The service ran and monitoring produced real
  events, but the banner reported the service DEGRADED with two file
  level wounds: the agent token store FAILED (access to
  `C:\ProgramData\NovaClean\agent-token.txt` denied, so pairing was
  unavailable) and the definitions state was "invalid" (the engine
  could not read its definitions package as the current verified set).
  Both files were upgrade carried state from the v0.9.0 install whose
  data directory went through a morning of manual permission repair
  (takeown to the owner, recursive icacls resets, a replace grant on
  one log file).
- **Root cause.** `DataDirSecurity.EnsurePolicy` repairs the data root
  and the five policy subdirectories, but it never looked at the FILES
  inside them. A file can carry its own DACL that shuts LocalSystem
  out while every folder around it is perfectly in policy, and both
  wounded files did.
- **Fix (file level policy, `DataDirSecurity.EnsureFilePolicy`).** At
  startup, in the `ServiceCore` constructor and BEFORE the components
  that consume the files are built, the service now enforces the
  policy on its own files: the thirteen data root files (the Phase 6
  uninstall contract inventory), `definitions\defs.db` and
  `definitions\defs.previous.db`, the startup trace in `logs`, and
  every file present in the `quarantine` and `tunnel` folders. Each
  existing file is checked two ways: its DACL must match the file
  policy (inheritance from the locked parent folder enabled, effective
  Allow set exactly SYSTEM and Administrators FullControl plus the
  file owner's FullControl, the materialized CREATOR OWNER entry), and
  the service must actually be able to open it the way its consumer
  needs. Deviations are repaired the folder policy's way: the file's
  explicit rules are stripped so it inherits the locked folder policy,
  ownership is taken first when the DACL refuses even that, and the
  file is then verified again. The folder policy itself is unchanged
  and runs first, and the fail closed listener gates evaluate the
  healed state, exactly as before.
- **The token file's recreate rule.** If `agent-token.txt` remains
  access denied after its permissions repair, it is treated as a
  corrupt token store: the unreadable file is moved aside to a
  timestamped forensic copy (`agent-token.txt.unreadable-*`, never
  silently destroyed; the uninstaller removes the copies with the
  product), the token store then creates a fresh token, and the repair
  report says plainly that pairing was reset. A transient sharing
  lock is NOT unreadability: a locked file is reported as locked and
  left completely alone. No repair and no recreate ever happens on a
  lock.
- **Definitions healing.** After the file repair, if the engine still
  reports the definitions package "invalid" or "missing", the service
  restores the bundled seed from a pristine copy the installer now
  keeps in the app folder (`{app}\definitions\defs-seed.db`, refreshed
  on every install) and has the engine reload and verify it. Only a
  verified state is reported as healed; when no bundled copy exists or
  the restore still does not verify, the honest invalid state stands
  and the log says so.
- **Reporting.** Every repair, reset and unresolved problem is written
  to the startup trace and the event log in plain words (the file,
  what was wrong, what was done), and the self check banner reflects
  the healed state on the next UI read, because the healing runs
  before the consumers initialize.
- **Second owner finding, same live session: Agent Access carried
  state.** On his UPGRADE install the Agent Access screen showed "Not
  running (Agent Access is disabled)" and the tunnel showed the kill
  switch engaged, although his standing order is that Agent Access
  connects automatically. The v0.9.1 default on flip only covered
  FRESH state; his install upgraded over a `state.json` written in the
  v0.9.0 broken save era, so the stored values said disabled and
  engaged, values he never truly chose, and the upgrade faithfully
  respected them. The fix is a ONE TIME migration
  (`StateStore.ApplyAgentAccessAutoMigration`): when the stored state
  loaded cleanly from an existing file and the migration marker
  (a field inside the integrity wrapped state) is absent, the service
  sets Agent Access on and the kill switch disengaged, persists
  through the normal confirmed state path with the marker stamped in
  the same save, and writes a plain event log entry saying the
  migration applied the owner's automatic Agent Access order to
  carried state. It can never run twice. After the migration the
  owner's own hand on the switches rules and nothing flips them
  again. Fresh installs keep the v0.9.1 defaults and are not flipped,
  and a state file that fails its integrity check is never migrated:
  the fail safe stands until the owner re configures.
- **Third owner finding, same session: the scan rate made visible.**
  A Full Scan over 592,606 files on his Dell "feels kinda slow", and
  the Scan Running screen showed only a bare count, so slow was a
  feeling with no number. The service's scan status now carries the
  measured scan rate (files per second over a rolling 30 second
  window of real progress samples, `ScanRateTracker`) and an
  estimated seconds remaining derived from that rate and the
  remaining count, and the Scan Running screen shows both, with the
  remaining time labelled an estimate. When the rate cannot be
  computed yet (the scan just started, or the count has not moved)
  the service sends no figure and the screen says the rate is still
  measuring instead of inventing one. Display only: no engine or
  scan behavior changed.
- **Regression coverage.** New unit tests pin the file policy shape
  (the policy shape compliant; the owner only severed DACL refused; a
  broad principal ACE refused; a missing Administrators entry refused;
  a stranger user's ACE refused) and the healing rules on disk (an
  owner only DACL on the token file is repaired in place with its
  content intact; a token file that stays unreadable is moved to its
  forensic copy and the store recreates healthy; a sharing locked
  token file is left alone). The release gate gains an upgrade shaped
  section (SMOKE 5.6/6): after the owner context section, the gate
  wounds `agent-token.txt` and `definitions\defs.db` with owner only
  DACLs (SYSTEM denied, folders left in policy), restarts the service,
  and asserts both files were repaired, the token store reports
  healthy, the definitions report the verified seed as current, the
  agent listener is up, and the self check data shows no degradation
  from these two items. A second restart with a corrupted defs.db
  content proves the bundled seed restore end to end. The same
  section seeds the pre migration carried state before the wound
  restart (Agent Access off, kill switch engaged, migration marker
  removed, integrity HMAC recomputed with the data dir's own key) and
  asserts the migration ran exactly once, the saved state reads on
  and disengaged with the marker applied, and the listener came up
  after healing; a final phase turns Agent Access off as the owner
  would, restarts, and asserts the choice survived untouched with no
  second migration. Further unit tests pin the migration (carried off
  state flipped once and persisted with its marker; the owner's
  later choices never re flipped; fresh installs untouched) and the
  scan rate math (rate from synthetic progress samples; zero elapsed
  and zero count edges yield no rate; the rolling window baseline;
  the estimate edges). The "before"
  evidence for the section is the owner's own v0.9.1 Dell, whose self
  check banner showed exactly the two failures the section asserts
  against.

## [0.9.1] — Owner-PC fixes: CREATOR OWNER materialization + agent token store containment

- **The bug (found on the owner's own PC, from the installed service's
  startup log).** Agent Access never worked on the owner's Dell: the
  service ran degraded at every start because the P1-002 data-directory
  ACL policy check failed on the `logs` directory with "unexpected
  Allow ACE" for the owner's own account SID. Fail-secure did its job —
  local IPC and scanning continued — but the Agent API listener and the
  tunnel were never started.
- **Root cause.** The logs policy grants CREATOR OWNER FullControl so
  the interactive user owns and can read back the log files the UI
  writes there. On a real owner install the data directories are owned
  by the owner (the elevated installer ran as his admin account), and
  Windows materializes that CREATOR OWNER entry in the logs directory's
  own DACL as the owner's SID. Verification did not know that
  materialized form, rejected the owner's ACE as unexpected, and repair
  could never converge (re-applying the same policy DACL materializes
  the same way). Every CI gate run installs as SYSTEM, where CREATOR
  OWNER materializes as the SYSTEM SID — an ACE the policy already
  allows — so the gate could not see the bug.
- **Fix (`DataDirSecurity`).** For the logs directory only, an Allow
  FullControl ACE held by the directory's current owner is accepted as
  the materialized CREATOR OWNER entry and counts toward that
  requirement. Nothing else was loosened: any other extra Allow ACE
  still fails, inheritance must still be disabled, SYSTEM and
  Administrators FullControl are still required, the Authenticated
  Users write-only rule is unchanged, and the policy DACL itself is
  unchanged, so SYSTEM-owned installs behave exactly as before.
- **Regression coverage.** New unit tests pin the materialized shape
  (owner-SID FullControl ACE compliant for logs, in place of and
  alongside CREATOR OWNER; the same ACE on a non-logs directory still
  fails; an unrelated extra ACE on logs still fails; a weaker owner ACE
  does not count). The release gate reproduces the owner-install
  context in a new SMOKE 5.5/6 section: ownership of the installed data
  tree is moved to the gate's interactive admin user, the service is
  restarted, and the section asserts no ACL policy failure in the
  startup log, no degraded health, and a passing Phase 7 scripted agent
  session (via the test-only driver's new `--agent-session-only`
  mode). The section was proven against the unfixed code first, where
  it failed at exactly that assertion. (Takeown alone was proven NOT
  to reproduce the bug — the already-applied policy DACL verified
  without re-application — so the section also stamps the logs DACL
  into the exact materialized shape the owner's verifier rejected.)
- **Second bug (same startup log, minutes later): the agent token
  store could take the whole service down.** After the permission
  repair work on the data directory, `agent-token.txt` could no longer
  be read, and `AgentTokenStore`'s constructor threw
  (`File.ReadAllText` in `EnsureExists`) straight out of `ServiceCore`
  construction — the process exited before ScmHost ran, antivirus
  protection included, over an agent-access file. The same machine
  had started fine earlier that morning; the token file's state
  changed during the repair work.
- **Fix (`AgentTokenStore` containment).** Token store initialization
  failure can never fail `ServiceCore` construction again. The store
  catches initialization failure and reports it (`Healthy` /
  `LastError`, the AgentAuditLog pattern); while unhealthy, pairing
  fails closed (`Validate` false, `Current` empty, no file access on
  the request path), `ServiceCore` holds the Agent API listener and
  the tunnel down, health reports degraded, and the IPC agent status
  carries `TokenStoreHealthy` / `TokenStoreError` with the reason.
  Scanning, monitoring, quarantine and local IPC run normally. A
  successful `Rotate()` after the file becomes writable restores
  health without a restart. DPAPI migration for the readable case is
  unchanged, and corrupt content in a writable directory still
  self-heals with a fresh token, exactly as before.
- **Regression coverage (token store).** New tests pin the contract:
  a locked token file, a directory in the token file's place, and a
  read-only garbage token file all construct without throwing and
  fail closed; a locked file at the `ServiceCore` level still
  constructs, reports the degradation in the IPC agent status, and
  shows degraded health; healthy stores pair, rotate and self-heal
  exactly as before.
- **Settings did not save — root-caused and fixed (owner report, same
  session).** The trace of the full path (Settings screen → IPC →
  service state write → read-back) found the service side sound
  (serialized dispatch, read-modify-write from current state, atomic
  integrity-wrapped persistence) and the fault in the DESKTOP: every
  settings write was fire-and-forget, the service's confirmed
  `SettingsDto` response was discarded, and the screen kept showing
  the value the owner had asked for even when the write never landed
  (his service was intermittently down that morning — see the token
  store bug — so his saves were failing while looking successful).
  Now every settings save goes through a serialized confirmed-save
  path: the service's returned settings are applied to the screen, and
  a failed save reloads the service's actual values, reverts the
  toggle, and says plainly that the save did not land. The release
  gate proves persistence in the owner-shaped section: a batch of the
  owner's own toggles is set through IPC, the service is restarted,
  every value is read back through IPC, and the on-disk `state.json`
  payload is asserted to hold them.
- **Agent Access and the tunnel are ON by default (owner order).** On
  a fresh install Agent Access is enabled and, when the tunnel config
  files are present in the tunnel folder, the service brings the
  listener and the tunnel up on its own at start — no toggle hunting.
  The kill switch still turns everything off, the fail-secure gates
  (data-dir DACL, token store) still hold the door shut when
  unhealthy, a tamper-degraded state load still forces Agent Access
  off, and the Phase 1 consent gate for destructive remote EXECUTION
  is exactly as it was: the door being open is not action approval.
  When the tunnel files are absent, the Agent Access screen says so
  plainly — files missing, remote access off, local access
  unaffected, files are the owner's to place (via the installer, next
  item) — instead of a dead toggle state. `docs/AGENT_ACCESS.md`
  updated to match.
- **Launch honesty + first-run self check (owner complaint).** The
  desktop shell now checks the whole environment in one pass at
  launch — service state, data-directory security state (now exposed
  in health for exactly this), definitions state, agent listener and
  tunnel state — and shows anything that is not plainly working in
  ONE banner at the top of the window, with what it means. When the
  service is unreachable, that one message leads, instead of every
  screen timing out on its own.
- **Internet wraps around everything (owner's standing law).** When
  an online definitions source is configured, the service now checks
  it BY ITSELF — once shortly after start and every 6 hours — through
  the same verified Phase 7 channel as a manual check. Offline or
  unreachable: the current verified definitions stay, nothing
  degrades, nothing nags. The gate proves the online half (a loopback
  mock is fetched by the restarted service with no manual check call,
  and its event log carries the auto-check line) and the offline half
  is the gate itself: the entire protection and scanning suite runs
  under the egress block on local strength alone. Cloud reputation:
  no cloud reputation service exists in this product (the Updates
  screen has always said so), so there is no lookup to automate —
  nothing was faked; the setting remains a recorded preference.
- **The installer is an installation manager (owner's installation
  law).** (1) Tunnel files: a `tunnel` folder beside the installer
  exe (config.yml + credentials) is copied by the installer into the
  data dir tunnel folder during setup, before the service first
  starts — never by hand again. The gate stages fixture files beside
  the installer and asserts they landed and the service read them.
  (2) End-of-install verification: before the installer calls itself
  done it waits for the service, proves it answers on its IPC pipe,
  and proves its startup trace shows a completed start with no
  failure. The verdict is written to `install-verification.txt` and
  the setup log; on failure the finished page says plainly what did
  not come up. The gate asserts PASS on the healthy install, and a
  scratch install with a deliberately corrupted service executable
  must be reported FAIL by its installer (SMOKE 8/8).
- **Secondary (same owner-PC evidence).** The owner's service took
  about 151 seconds to start, so Start-Service reported failure while
  the process later came up. The SCM host now heartbeats START_PENDING
  with an incrementing checkpoint during initialization, so a slow
  start is reported as still starting instead of failed.
- Classification stays **Alpha / unsigned**, as qualified in Phase 8.
  See `PHASE-8-ADDENDUM-V091.md` in the specs folder.

## [0.9.0] — Phase 8 — final integration & release qualification

- **Qualification verdict: ALPHA.** The Phase 8 qualification report
  (specs folder) is the program's final record. The version is 0.9.0,
  not 1.0.0: the installer and executables are unsigned (pipeline
  wired, certificate is the owner's purchase decision), definitions
  remain the signed seed with no real-world corpus, and no independent
  validation exists. No claim of beating commercial antivirus products
  is made.
- **Integration verification.** Every spec component traced to the
  installed product and gate-exercised against it. Engine-library-only
  modules (disinfect, behaviour reference, agent_proto, the Rust
  quarantine store, batch-scan orchestration, the program-update apply
  path) are confirmed NOT part of the product; `docs/ARCHITECTURE.md`
  and `docs/DETECTION_ENGINE.md` were corrected where Phase 5's
  remediation wiring had left them stale.
- **Phase 8 security gate section** (against the installed product,
  under the offline egress block): unknown IPC command refused
  (`unknown_command`); pairing token refused as a session bearer
  (401) while a real session answered 200; after token rotation the
  stolen session and the old pairing token were refused (401); a
  consented plan executed exactly once — fabricated id and replay
  refused (403); a byte-tampered quarantine object refused restore
  with an integrity error and was kept; the service was killed
  ungracefully and the SCM failure actions restarted it, with the
  file planted during the downtime quarantined by reconciliation.
  New unit tests (`Phase8SecurityTests`) cover the theft/rotation
  scenarios at store level.
- **Detection evaluation, measured fresh:** seed definitions detected
  8/8 synthetic malware fixtures and 2/2 PUA fixtures; 603-file clean
  corpus produced 0 confirmed/PUA false positives (1 heuristic flag);
  archive bombs and malformed archives verdict Partial, never clean;
  serve-path throughput ≈ 7,958 files/s on the build VM.
- **Reporting processes documented** (`docs/REPORTING.md`, shipped in
  the offline documentation set): false-positive reporting (hash-first,
  privacy-preserving) and vulnerability reporting (via `SECURITY.md`).

## [0.8.0] — Phase 7 — online agent & threat intelligence

- **Online definitions channel:** one owner-configured source URL
  (HTTPS; loopback HTTP for test mocks only), downloads verified
  through the identical signed-package engine path — Ed25519
  signature, content hash, monotonic counter, atomic activation.
  Expired packages are now refused at activation. Transport fails
  closed (no redirects, 30 s timeout, 16 MiB streaming cap); an
  unreachable source reports `update-server-unavailable` and changes
  nothing. Manual staged packages keep precedence.
- **Every remote operation is a record:** operation id, session
  fingerprint identity (never the token), and permission level on
  every audit entry.
- **Agent workflow completed:** validated scan start, persistence
  investigation, full engine remediation plans for a named detection,
  and a report assembled only from live service state. Execution
  still requires per-plan owner consent from the local UI.
- **Tunnel state vocabulary:** disabled / not-configured /
  process-running / connected / failed — "connected" only on a
  registered tunnel connection. No live tunnel is proven by the
  release (install-time owner actions remain).

## [0.7.0] — Phase 6 — complete offline installer & release engineering

- **Complete offline bundle.** The installer contains everything with
  zero network at install or first run: desktop, service, engine, the
  self-contained .NET 8 runtime, the signed seed definitions, the
  recovery components, the definitions verification key, and an offline
  documentation set (installed into `{app}\docs\`). The release gate
  proves it: install, first start and the full product proof suite run
  with outbound network **blocked** for the installer and every product
  executable.
- **cloudflared bundled as a verified optional component.** The
  official cloudflared 2026.11.2 binary (Cloudflare, Inc., Apache-2.0)
  is fetched at build time only, pinned by SHA-256
  (`src/installer/cloudflared.pin.txt`), Authenticode-validated in the
  pipeline, installed into `{app}\service\cloudflared\` with a hash manifest,
  and re-verified by the service before every launch. The gate proves
  the genuine copy is accepted and a byte-tampered copy is refused
  with a SHA-256 mismatch. Nothing is downloaded at install time or
  runtime.
- **Honest offline first start.** The Updates screen shows the
  online-intelligence state plainly — unavailable in this build, not
  an error — while local protection runs fully on the bundled,
  signature-verified definitions.
- **Installation validation completed.** Windows 10+ / x64 / UAC
  elevation are enforced by the installer; the uninstall contract now
  covers every data file the service creates (six were previously
  left behind: quarantine journal, protection incidents, integrity
  baseline, recovery state, scan checkpoint, and the monitor state
  file the gate's own uninstall check caught during the release
  attempts), pinned by a new contract test; the gate ends with a
  gating uninstall-cleanliness
  check whose only allowed leftover is the documented quarantine keep.
- **Release engineering.** SPDX 2.3 SBOM ships as a release asset and
  inside the installed docs; `docs/DEPENDENCY_INVENTORY.md` +
  `dependencies.json` record every component (version, source,
  license, architecture, location, offline/optional/bundled);
  `BUILD-INFO.txt` records provenance; the Authenticode pipeline is
  wired and inert without the owner's certificate (secrets
  `WINDOWS_CERT_PFX_BASE64` / `WINDOWS_CERT_PASSWORD`), shipping
  `SIGNED.txt` when a certificate actually signs and `UNSIGNED.txt`
  otherwise. Reproducibility position stated honestly in
  `docs/REPRODUCIBLE_BUILD.md`.

## [0.6.0] — Phase 5 — offline recovery & trusted remediation

- **Persistence investigation (live + offline).** Services, drivers,
  scheduled tasks, startup entries, registry Run/RunOnce, IFEO
  debuggers, AppInit_DLLs, Winlogon shell values, hosts entries,
  Defender configuration/exclusions and WMI persistence indicators,
  collected as evidence with classifications
  (attributed-to-detection / suspicious-location /
  known-system-location / unattributed) and a written reason per entry.
  Nothing is condemned on presence alone. Offline collection parses
  registry hives with a new read-only, bounds-checked `regf` reader —
  there is no code path that writes an offline hive.
- **The Rust total-clean remediation engine is wired into the shipped
  service** (trace map, ordered plan, confirmed-only policy, trace
  recount), closing the Phase 1 audit's disconnection finding.
  Heuristic-only detections are refused at proposal time and stay on
  the quarantine + owner-confirm path.
- **Gate-bound execution.** Plans execute only through the Phase 1
  approval gate (owner consent, 15-minute expiry, single use) with a
  new per-action identity re-verification: every target's hash/identity
  is re-checked at execution, and the gate fails closed when no
  re-verification is wired. Execution journals a backup before every
  change; services are stopped + disabled, never deleted; detected
  files are quarantined, never deleted.
- **Post-clean verification with honest states:**
  remediated-verified / remediated-unverified / partially-remediated /
  verification-incomplete, from an engine trace recount + rescan +
  quarantine integrity re-hash. Rollback replays the journal
  (persistence/settings/services restored; quarantined files are NOT
  auto-restored).
- **Offline recovery.** A target-local store on the non-running
  installation (`<target>\NovaCleanRecovery\`) with the live store's
  hash discipline; offline scanning with the same signed definitions;
  registry persistence becomes pending-boot proposals requiring
  re-verification and fresh owner consent on the booted system.
- **Standalone recovery tool** (`NovaClean.Recovery.exe`, installed in
  `{app}\recovery\`): verifies its components against a build-time
  SHA-256 manifest before running (tamper = refusal, proven in the
  release gate), and its `execute` requires the operator to confirm
  the threat file's exact current SHA-256.
- **Severe-compromise path.** Attributed drivers, disabled security
  services, a missing bootloader, or clustered tamper signals produce
  a plain severe-compromise assessment with evidence-preservation,
  trusted-media and clean-reinstall guidance instead of an in-place
  clean claim.
- **Desktop:** a Recovery & offline remediation card on the Protection
  screen (investigation, plan build, execute-after-approval, rollback,
  offline target tools, severe banner) fed only by real service data.
- **Not built (documented in docs/RECOVERY.md):** bootable WinRE/USB
  media creation and WinRE integration. The verifiable recovery core
  is built; the boot-media step is precise remaining work gated on the
  production signing pipeline.

## [0.5.0] — Phase 4 — real-time protection

Real-time protection becomes layered user-mode monitoring (still
honestly labelled — no kernel driver, no pre-execution blocking):

- **Layered monitoring.** The watcher set gains both Program Files
  trees and the common Startup folder. A process-start observation
  layer scans executables from high-risk locations on sight and feeds
  sabotage-tool starts to the guard. A report-only persistence watch
  polls Run/RunOnce keys (HKLM incl. WOW6432Node, loaded user hives),
  logs additions/changes and scans their targets — it never edits the
  registry.
- **Missed-event detection + recovery.** Watcher overflow, queue-drop
  and recovered-late counters persist across restarts
  (`monitor-state.json`) and surface in health + the Protection screen.
  Reconciliation sweeps run every 5 minutes, after watcher overflow,
  and at service start (downtime gap closed, files logged RECOVERED
  LATE).
- **Ransomware guard, multi-signal.** The single rename-burst heuristic
  is replaced by scored signals (rename/write bursts, extension churn,
  sampled high-entropy writes, ransom-note artefacts, backup deletion,
  sabotage tools). Alert ≥ 40; containment ≥ 70 with ≥ 2 distinct
  signals (max single signal 30 — one heuristic can never contain).
  Containment quarantines affected files (never deletes) and may
  suspend one confidently attributed process (user-writable locations
  only); every incident is recorded with recovery guidance
  (`protection-incidents.jsonl`, Protection screen, IPC).
- **USB protection.** Removable-volume arrival detection, autorun.inf
  inspection, scan-on-connect (owner policy), and owner-invoked
  immunization (`usb.immunize`, privileged) that creates an autorun.inf
  directory and refuses to delete anything. Limits stated honestly.
- **Self-protection.** Startup integrity verification of service/IPC/
  engine/desktop binaries and the definitions package against an
  HMAC-protected baseline; tampering is logged and degrades health;
  the baseline is never silently recreated.
- **Security Center.** Assessed in `docs/SECURITY_CENTER.md`: NOVA
  Clean does not register with WSC (unsigned Alpha; partner-programme
  requirements unmet) and never disables Defender/Firewall. The
  release gate now captures Defender state before install and fails
  if the install changed it.
- IPC: `protection.incidents`, `usb.list` (read-only), `usb.immunize`
  (privileged); settings `usbScanOnConnect`, `ransomwareGuardEnabled`,
  `processWatchEnabled` (all default on). New gate proofs: a harmless
  ransomware simulation produces an incident with every file accounted
  for (zero deleted); a file planted while the service is stopped is
  recovered late and quarantined after restart.

## [0.4.0] — Phase 3 — complete full-system scanner

Full Scan becomes what its name says (spec: `docs/FULL_SCAN.md`):

### Full-system scope and safe traversal
- **Every supported local volume, from its root.** Full Scan enumerates
  all mounted volumes (fixed + RAM always; removable per the new
  `fullScanIncludeRemovable` policy setting; network/optical/not-ready
  recorded with reasons; same-serial aliases scanned once). System
  volume coverage includes Windows, System32, WinSxS, both Program
  Files, ProgramData, ALL user profiles, Recycle Bin, hidden + system
  entries — never just the current user.
- **Safe traversal (`FullScanWalker`):** directory reparse points are
  never descended (loop/escape prevention) and every skip is recorded
  with its reason; canonical-path dedupe across overlapping roots;
  long paths via `\\?\` verbatim form (service + engine); Unicode
  throughout; permission/vanished/I-O errors counted per directory;
  files counted changed when size/mtime moves mid-scan; a 2,000,000
  file enumeration bound that reports truncation instead of faking
  completeness. The Rust engine's batch scanner implements the same
  policy and its Full mode now starts from mounted volume roots.

### Coverage reporting
- **`ScanCoverageDto` on every scan:** volumes/directories/files
  discovered vs fully/partially analyzed vs unsupported vs
  inaccessible vs skipped vs changed, stream counts, threats,
  quarantine integrity, the exclusions in force (named), and honesty
  notes. Surfaced in the UI (Scan Center coverage card, Scan Running
  live line).
- **Final status in the spec vocabulary** — `<Mode> scan completed` /
  `with exclusions` / `with inaccessible files` / `incomplete` /
  `cancelled` / `Threats detected` / `Threats remediated` /
  `Verification required` — computed from measured coverage; plain
  "completed" requires complete coverage.

### Special areas, streams, processes
- **System areas (Full Scan, read-only):** services, drivers,
  scheduled tasks, startup entries (machine + loadable per-user
  hives), boot-loader presence, EFI reachability, and Defender
  security configuration are investigated from trusted metadata;
  missing or user-writable-located binaries are findings; referenced
  binaries outside the roots are engine-scanned. Nothing is modified,
  repaired or deleted.
- **NTFS alternate data streams:** named streams enumerated and
  engine-scanned on Full/Custom scans; engine detections and
  executable-content (MZ) streams on non-executable hosts are flagged
  (the latter as *suspicious*, never as confirmed malware).
- **Process inspection (`process.inspect`, read-only IPC tier):** a
  separate, explicitly labelled metadata inspection — executable
  paths, on-disk hashes, module counts, indicators. **Not a memory
  scan**, never part of disk coverage. New card on the Protection
  screen.

### Reliability and policy
- **Resume:** cancelled/failed scans leave a checkpoint; `scan.start`
  accepts `resume: true` (Scan Center shows a Resume button when an
  interrupted scan exists). Checkpoints are written every 500 files
  and deleted on completion.
- **Low-priority mode:** new `scanLowPriority` setting runs scans on a
  below-normal-priority thread.
- **Exclusions:** none silent. The quarantine store is excluded from
  recursive scanning and verified instead by an independent integrity
  check (stored-object hashes re-verified; counts in the report; a
  failure forces "Verification required").
- **Raw disk:** explicitly NOT included — no code reads or writes
  partition tables, boot sectors or EFI contents. Firmware, process
  memory, encrypted/unmountable volumes and unmounted EFI contents
  remain outside coverage and are listed as such in docs/FULL_SCAN.md.

## [0.3.0] — Phase 2 — real offline detection engine

Phase 2 closes audit finding P1-017: the signature database is no longer
a test-only artifact. A signed, versioned definitions package is wired
into the actual service scan path, end to end.

### Detection database (real, verified, bundled)
- **Signed package format (`defdb` v2):** one self-describing file —
  version, monotonic counter, created/expiry days, hash rules and
  byte-pattern rules carrying severity, classification (malware / PUA),
  family and source — closed by a content SHA-256 and an **Ed25519
  signature**. The loader validates every rule strictly; any failure
  rejects the whole package.
- **Pure-Rust Ed25519 + SHA-512** (std-only, zero new dependencies;
  RFC 8032 test vectors in the suite). The product ships only the
  verification key; the signing seed lives in the offline release vault
  and is never in the repo or installer. Signing happens with the
  vault-only `novaclean-defsign` tool, which is not staged into the
  installer.
- **Bundled seed package** (`signatures/defs.db`, version 2026.11.29,
  counter 1; 3 hash + 6 pattern rules) ships in the installer into the
  ACL-protected definitions store, so a fully offline install scans
  with verified definitions from first start. Content policy: the
  public EICAR test standard plus synthetic Nova-authored test families
  only — **no real-world malware coverage is claimed** (see
  docs/DEFINITIONS.md).
- **Service health reports the truth:** definitions version, state
  (current / expired / recovered-previous / missing / invalid) and the
  verified rule count come from the engine's own verifier. A package
  that did not verify reports no version.

### Signed update architecture
- Staged packages at `%ProgramData%\NovaClean\updates\definitions-package.db`
  are verified and **atomically activated** by the update check
  (temp-write, fsync, rename), with the outgoing package kept as
  `defs.previous.db`. **Rollback protection:** counters must strictly
  increase; replays/downgrades are refused. A corrupted active package
  self-heals from the previous verified package at load and reports the
  recovery. Expired packages still scan but report `expired`.

### Scan path and classification
- **Persistent engine session:** the service talks to the engine over a
  long-lived `serve` process (definitions loaded once, verified), with
  the Phase 1 one-shot process as a one-way fallback — no
  process-per-file in the normal path. Timeouts/cancellation keep the
  P1-009 discipline (process-tree kill).
- **Classification kept separate:** engine results now carry
  classification (malware / pua / suspicious / clean / partial /
  unknown) and a 0–100 confidence (hash 100, pattern 95, heuristic =
  score). PUA verdicts are detections in their own class — recorded by
  scans, reported (not auto-quarantined) by the real-time monitor.
- **Hash lookup is O(1)** (index over hash rules); oversized files are
  hash-only via streaming in both the batch scanner and the engine's
  scan-file path — large files are never loaded whole.
- **Archive accounting fix (found by Phase 2 measurement):** ZIP/TAR
  extraction stopped at the entry cap silently dropped the remaining
  entries from coverage accounting, so a 6,000-entry archive scanned
  "clean" after inspecting 4,096. Remaining entries are now counted as
  unscanned (EOCD total with header-walk fallback) and the verdict is
  Partial, never clean. Regression test included.

### Measurement (Phase 2 harness, `examples/bench_defs.rs`)
Measured on the build VM (Linux, ~1.5 shared vCPU), signed seed DB:
malware-class signature fixtures **8/8 detected**, PUA fixtures **2/2
classified PUA**, clean corpus of 603 files: **0 signature false
positives** (1 heuristic flag, reported separately); serve-path
throughput **≈8,000 files/s, ≈32 MB/s**; deflate bomb (200 MB zeros)
bounded to Partial in ~6 ms; peak RSS ≈ 41 MB. Full table in
tests/performance/BENCHMARK_RESULTS.md. These numbers describe the
synthetic corpus only — no competitive detection is claimed.

## [0.2.0] — Phase 1 — security foundation

Phase 1 corrected the findings of the Phase 1 audit: the security
controls the docs described are now the controls the code implements,
and the docs say plainly where a control does not exist.

### Security foundation
- **IPC authorization tiers:** every pipe session is identified
  (impersonation snapshot + client process id; remote pipe clients are
  rejected), and dispatch enforces two tiers — read-only commands for
  any authenticated local identity; privileged commands for SYSTEM,
  Administrators, or the install-time owner SID only. Privileged calls
  (allowed and denied) are audit-logged with the client SID.
- **Data-dir ACLs:** the installer creates `%ProgramData%\NovaClean`
  and its subdirectories with an explicit DACL (SYSTEM +
  Administrators; owner SID recorded at install), and the service
  re-validates/repairs the DACL at startup, failing securely (no Agent
  API listener, no tunnel) when it is out of policy. Executables are no
  longer resolved from the data directory or from PATH.
- **Hash-bound expiring agent approvals + consent-gated quarantine
  ops:** each plan action records SHA-256, size, detection name,
  severity/confidence, impact and recovery at propose time; execution
  re-hashes every target and refuses (invalidating the plan) on any
  mismatch; plans expire after 15 minutes. Quarantine restore/delete
  through the Agent API go through the same propose → consent →
  one-time-consume gate. The desktop consent area lists every action
  with its hash, detection, confidence, impact, recovery and the plan
  expiry.
- **Session-only agent auth + DPAPI token storage:** the install token
  authenticates `POST /agent/pair` only; every other Agent API route
  requires a session token. The stored token is protected at rest with
  DPAPI (machine scope).
- **Verified cloudflared:** the tunnel supervisor accepts cloudflared
  only from the application directory and verifies it before every
  launch (admin-manifest SHA-256 + Authenticode); output is drained,
  restarts are bounded, and "connected" is reported only on
  cloudflared's own connection-registered signal.
- **Engine bridge timeouts/cancellation:** stdout/stderr are drained
  asynchronously, timeouts actually fire and kill the child, and scan
  cancellation kills the in-flight engine call.
- **Honest scan accounting + partial archive verdicts:** scans report
  errored / inaccessible / excluded / partially scanned counts and end
  `completed-with-errors` when coverage was not full; archives that
  cannot be fully inspected return a distinct partial verdict, never
  clean.
- **Journaled quarantine:** the shipped C# store streams files,
  fsyncs, journals BEGIN/COMMIT, re-verifies hashes, stores content
  neutralised, verifies the hash before restore, and reconciles
  interrupted operations on load.
- **Real-profile monitoring:** the monitor and Quick Scan enumerate
  real user profiles (registry ProfileList) instead of resolving the
  LocalSystem profile; an empty watched set surfaces as degraded.
- **.NET §10 test suite:** a new test project
  (`src/tests/NovaClean.Service.Tests`) covers the service components
  behind the Phase 1 spec §10 proofs.
- **CI pinning/blocking audit:** workflow actions are pinned, the
  cargo-audit gate can actually fail, and superseded runs are
  cancelled.
- **Repo cleanup:** working/scratch folders (`.resume/` and friends)
  and generated fixture bulk were removed from the product tree and
  added to `.gitignore`; the five README-only placeholder directories
  under `src/` were removed, and `docs/ARCHITECTURE.md` records the
  per-module (P1-018) decisions for the engine-crate capabilities that
  remain CLI/test-only.

### Honest limit
- **Detection coverage remains EICAR-pattern + heuristics until
  Phase 2.** No signature database file ships and the service scan
  path does not load one; "suspicious" (heuristic) is not "confirmed
  malware". Update download/apply likewise does not ship: the service
  only verifies a manually placed update manifest locally.

## [0.1.2] — 2026-11-28 — the build that actually works, designed properly

Three faults found by the owner on his own PC (Dell, 1366×768) after
installing 0.1.1, plus a design-fidelity round he ordered from the same
inspection. The v0.1.1 app *opened* — and then did nothing.

### Fixed — CRITICAL: desktop denied access to the service pipe
- **Root cause:** the IPC pipe ACL granted access only to "the current
  user" — which inside the service is the **service account**
  (LocalSystem), not the human at the keyboard. The desktop runs as the
  logged-on user and got **"Access to the path is denied"** on every
  screen; the whole app sat in its honest offline state. The v0.1.1
  smoke gate never noticed because it only checked the process stayed
  alive — it never connected the UI to the service.
- **Fix:** the pipe ACL now grants `FullControl` to SYSTEM and
  Administrators and `ReadWrite` to **Authenticated Users** (never
  Everyone, never anonymous). An authenticated local session is required
  to open the pipe at all; the fixed command set + total validation
  remains the boundary for what any connected client can do.
  `docs/IPC_PROTOCOL.md` updated to match.

### Fixed — CRASH: Scan Running screen killed the app
- **Root cause:** `ProgressBar.Value` binds TwoWay by default and was
  bound to the get-only `ScanRunningViewModel.ProgressPercent` →
  `InvalidOperationException` the moment the screen loaded.
- **Fix:** the binding is explicitly `Mode=OneWay`. **Whole-tree binding
  sweep:** every XAML binding in every view was audited against its
  view-model property. The only other TwoWay-by-default targets —
  `ToggleButton.IsChecked` (×8) and `TextBox.Text` (×2) — all bind to
  properties with public setters **by design** (they write settings back
  to the service). Every remaining binding targets a OneWay-by-default
  property. Exactly **1 fault found, 1 fixed**; the class is now also
  covered by the gate (below), which loads every screen for real.

### Fixed — layout overflow at 1366×768 (and 150% scaling)
- Window minimums (960×620) exceeded a 1366×768 screen at 150% scaling,
  dashboard cards were two fixed 300px boxes in a horizontal stack, the
  scan tiles could not wrap, and two screens had no scroll region.
- **Fix:** window minimums are now 760×500; PerMonitorV2 DPI awareness
  is declared in the manifest; dashboard stat cards are a star-column
  grid; scan tiles wrap; Scan Running and Updates gained scroll
  regions; the Settings exclusion box stretches; audit rows and mono
  path text wrap instead of clipping.

### Design — FAULT 4: the approved glass design, in the app for real
- **Real glass icons:** the primary iconography is now a rendered
  iOS-style glassmorphic PNG set (puffy glass tiles, emerald/gold
  glyphs, real highlights) in `src/desktop-ui/Assets/icons` — sidebar,
  card headers, scan tiles. The flat vector glyph paths are retired
  from primary use.
- **Sidebar alignment:** one rigid grid for all nine items (44px
  `Nova.NavButton`, 38px icon column, shared baseline), painted
  selected state, the real Nova badge as the brand mark.
- **Depth:** layered gradient cards with soft shadows, gradient
  primary/danger buttons and progress bar, gradient sidebar and page —
  flat fills removed from the main surfaces.
- **Richer screens, real data only:** Dashboard gains a four-tile stat
  row (Quarantine / Definitions / Engine / Service) and a Recent
  activity panel fed by `events.list`; Scan Center gains a Last scan
  panel; Scan Running gains Progress / Detections / Session stat
  tiles; Protection gains monitor/guard mode + dropped-event stats;
  Updates gains the service version/state row.

### Added — the expanded smoke gate (release standard from 0.1.2)
The release publishes only if, on the Windows runner, the installed
app's hidden `--smoke-test` mode proves ALL of: IPC liveness through
the UI's own client; all **9 screens loaded** against the live service
with **zero exceptions**; **layout assertions at 1366×768** (no
horizontal overflow anywhere, no vertical overflow outside scroll
regions) and **sidebar invariants** (9 icons, one size, one left edge,
even rhythm); a **real end-to-end scan** (clean + EICAR fixture,
completed, EICAR detected); a **real quarantine** (an EICAR dropped
into a monitor-watched folder is quarantined by the monitor itself);
and a **full-window screenshot of every screen** (PrintWindow,
pixel-variance-verified non-blank) uploaded as the
`nova-clean-0.1.2-screenshots` workflow artifact for the owner's
design review. The 0.1.1 steps (install, tree, service Running,
engine EICAR, normal-launch aliveness) all remain.

### Notes
- Runtime on the owner's own PC is **to be re-proven by his reinstall
  of 0.1.2** — deliberately not claimed here in advance.
- **First CI attempt of this round failed and published nothing** (the
  gate working as intended): the smoke mode's screenshot code used
  `System.Drawing`, which a WPF-only project does not reference
  (CS1069). It was rewritten to raw user32/gdi32 P/Invoke + WPF's own
  PNG encoder — still zero external dependencies — and the release
  workflow's multi-command publish/engine-gate steps now check
  `$LASTEXITCODE` after every command, after a pwsh step masked the
  publish failure behind a later success and surfaced it as a staging
  error instead.
- **Second CI attempt also failed at the gate and published nothing:**
  install, installed-tree, service and engine-EICAR steps all passed,
  but the desktop smoke run exited in about a second and wrote no
  result — the app's fatal-error handler was shutting the process down
  mid-run before the smoke driver could report. In smoke mode the
  handler now logs and lets the driver finish (the crash log's
  existence still fails the gate), the smoke driver writes a
  preliminary result file before doing anything risky, and the
  workflow uploads the ProgramData logs (crash log + startup trace)
  as artifacts so a failure is diagnosable instead of silent.
- **Third CI attempt also failed at the gate and published nothing:**
  the smoke run now survived but did not finish inside the step's
  600-second budget (its internal worst case — long scan poll,
  quarantine poll, nine software-rendered screenshots — sat too close
  to the budget). The fixture is slimmer (60 bulk files), the smoke
  polls are capped tighter, the step budget is 900s, the smoke driver
  writes timestamped progress breadcrumbs, and the ProgramData logs
  are copied into the evidence artifact by a dedicated step (an
  absolute path in the artifact definition itself broke the upload —
  upload-artifact cannot mix workspace and outside paths).
- **Fourth CI attempt produced the evidence, and the true root cause
  of attempts 2–4 was one line:** the smoke branch of `App.OnStartup`
  set `StartupUri = null` to suppress the shell window — and the WPF
  `StartupUri` setter throws `ArgumentNullException` for null. The
  exception fired before the smoke driver ever started: attempt 2
  died instantly via the fatal-error handler, attempts 3–4 hung
  windowless until the step budget expired after that handler was
  taught not to shut down in smoke mode. **Fix at the root:** App.xaml
  declares no `StartupUri` at all; `OnStartup` is now the single
  window-creation path — it builds the shell for a normal launch and
  starts the smoke driver for `--smoke-test`. The collected crash log
  named the exact exception, file and line; that evidence pipeline is
  now a permanent part of the gate.
- **Fifth CI attempt ran the full smoke choreography in ~10 seconds**
  and passed everything except one layout assertion — which the new
  gate exists to catch. Three real defects, all proven by the smoke
  screenshots/result and fixed here: (1) the Dashboard protection
  headline overflowed its card and clipped mid-word — a horizontal
  StackPanel measures children at infinite width; the header is now a
  bounded Grid and Title/Heading text wraps. (2) A mixed state: the
  Dashboard batched health+scan+events into one all-or-nothing call
  but proceeded on partial results, so a late failure painted the red
  "service is not reachable" banner over live data — health alone now
  defines connectivity, the rest is best-effort; Agent Access had the
  same partial-apply shape and is fixed the same way. (3) The service
  reported its version as a hardcoded "0.1.1" literal — it now reports
  its own assembly version.
- **Sixth attempt — the gate passed and 0.1.2 published; the delivery
  screenshot review then caught one more real defect, and the release
  was withdrawn and re-published with the fix rather than shipped
  knowingly broken:** the red offline banner stayed visible over live
  data (reading "Live data from the NOVA Clean service." on red)
  because `IsOffline`/`IsPreview` are computed from `ServiceState` but
  nothing ever raised their change notifications — the banner binding
  evaluated once, at first render, while the state was still the
  initial "Offline". `ViewModelBase.ServiceState` now raises both
  notifications, and the smoke gate asserts per screen that no
  Nova.Red banner is visible while a view model reports Online.

## [0.1.1] — 2026-11-28 — the build that actually starts

### Fixed — CRITICAL: v0.1.0 could not start after installation
- **Root cause (found by the owner, on a real PC):** the 0.1.0 release
  workflow staged only four files into the installer — the two apphost
  stub .exe files, NovaClean.Ipc.dll and the engine. The actual program
  files (`NovaClean.dll`, `NovaCleanService.dll`, both
  `runtimeconfig.json` and `deps.json` files) were never staged or
  installed, so the installed app literally lacked its own code and died
  instantly, silently, on every launch. (It is also why the 0.1.0
  installer was only ~2.3 MB.)
- **Fix:** the release workflow now runs `dotnet publish -c Release
  -r win-x64 --self-contained true` for the desktop app and the service
  and stages the COMPLETE publish outputs into the installer payload —
  no pre-installed .NET runtime is assumed on the owner's PC. A CI
  assertion step fails the build unless `NovaClean.dll`,
  `NovaClean.runtimeconfig.json`, `NovaClean.deps.json`,
  `NovaCleanService.dll`, `NovaCleanService.runtimeconfig.json` and
  `engine\nova-clean-engine.exe` are all present in the payload.
  The Inno script installs the full payload recursively.
- **Second packaging bug, caught by the new smoke gate before
  publish:** the first v0.1.1 attempts staged both publish outputs
  merged into ONE flat folder (`Copy-Item -Force`). The service's
  publish output carries a 16,208-byte stub `WindowsBase.dll`
  (framework-reference facade), which overwrote the desktop's real
  2,254,632-byte implementation — the app died instantly with
  `FileNotFoundException: WindowsBase` even though every file was
  "present" (bisection-proven in CI run 46189721244; the publish
  output alone launched fine, the merged payload did not). **Fix:**
  the outputs are never merged — desktop at `{app}`, service in its
  own `{app}\service`, engine in `{app}\service\engine`. Final
  release run 46190603616 passed all five smoke steps and published:
  `NovaClean-Setup-0.1.1.exe`, 75,563,415 bytes.

### Added — runtime smoke test gates the release (owner requirement)
- The release workflow now **installs the freshly built installer on
  the Windows CI runner and proves it runs** before anything is
  published: silent install → installed-tree completeness assertion →
  service exists / Automatic / reaches **Running** (startup log checked,
  resolved engine path recorded) → installed engine detects the EICAR
  test file → desktop app launched, **still alive after 15 s**, and no
  `ui-crash.log` written. Any failure fails the workflow and **no
  release is published**. Compile-green alone no longer ships.

### Added — no more silent failure
- **Desktop app:** global exception handling registered from a static
  constructor (DispatcherUnhandledException + AppDomain.UnhandledException
  + TaskScheduler.UnobservedTaskException). Fatal errors are written,
  timestamped, to `%ProgramData%\NovaClean\logs\ui-crash.log` and shown
  in a visible error dialog naming that log path before the app exits.
- **Service:** every start writes `%ProgramData%\NovaClean\logs\service-startup.log`
  (data dir, resolved engine path, success/failure with the exception);
  SCM and console startup failures are logged there instead of being
  swallowed, and construction failures leave the same trace.

### Notes
- The installer is substantially larger than 0.1.0 — that is the
  self-contained .NET runtime, and it is correct and expected.
- Runtime on a real Windows PC is **to be re-proven by the owner's
  reinstall of 0.1.1**; v0.1.0's "installed but never opens" state is
  exactly what this release fixes.

## [Unreleased]

### Added — CI-green round 2 (2026-11-28)
- **Disinfect-or-delete engine** (Rust, `disinfect.rs`): confirmed
  infections are deep-disinfected on a working copy (payload excision,
  archive rebuild), rescanned, restored only when exactly Clean —
  otherwise secure-deleted (overwrite + rename + unlink). Every step
  journaled with before/after SHA-256. Heuristic-only detections are
  never auto-deleted (quarantine + owner rule stands). 7 tests.
- **Agent Access pairing + tunnel supervision**: `POST /agent/pair`
  exchanges the per-install token for a 24-hour session token; rotation
  / kill switch / listener stop revoke all sessions. `TunnelSupervisor`
  supervises an owner-installed cloudflared for
  **win-agt.novamail.store** (off by default, never bundled, no
  Cloudflare resources created by the app). Rust pairing state machine
  + flow tests (2 tests).
- **Attack simulations** (`tests/attack_sims.rs`, synthetic only):
  persistence planting remediated to **traces remaining: 0**;
  shadow-copy deletion, encrypt-burst and fileless-script sims all
  detected. 4 tests.
- **Boot quick-scan** setting (service runs one quick scan at start).
- **Release workflow**: tag-triggered; engine gates + tests, staged
  build, Inno Setup installer + SHA256SUMS, unsigned labelling, GitHub
  release publish.
- Installer: desktop app logon auto-launch (HKCU Run), tunnel data dir.

### Fixed — CI-green round 2
- Ambiguous `RelayCommand`/`AsyncRelayCommand` overloads (CS0121)
  removed at the root; `NamedPipeServerStreamAcl.Create` replaces the
  .NET Framework-only pipe constructor; rustfmt + clippy clean.
- Benchmarks expanded: FP corpus 30 files (0 FP), detection corpus
  10/10, severity tiers 4/4, per-file latency 0.086 ms — see
  `tests/performance/BENCHMARK_RESULTS.md` for targets vs measured.

### Added — Phases 2–9 build (2026-11-28)
- **Phase 2 — Scanner complete (Rust):** quick/full/custom scan modes with
  cancellation + progress; archive scanning (ZIP stored+deflate via a new
  pure-Rust std-only inflate, TAR, GZIP) under bomb/traversal limits;
  script content rules (UTF-16 aware); deep PE analysis (imports, section
  entropy, RWX, overlay, entry-point anomalies) with fuzz-truncation tests;
  clean-only scan cache. Offline-first: the engine has no network code
  (asserted by `tests/offline_mode.rs`).
- **Phase 3 — Quarantine (Rust):** keystream-transformed storage, HMAC
  integrity records, journaled operations with crash recovery, verified
  restore, overwrite-then-delete.
- **Phase 4 — Service + IPC (.NET, framework-only, uncompiled locally —
  first compile is CI):** SCM service host via P/Invoke, named-pipe IPC
  with length-prefixed JSON framing, 64 KiB cap, fixed command set,
  allow-listed settings; protocol in `docs/IPC_PROTOCOL.md`.
- **Phase 5 — WPF full screens (.NET, uncompiled locally):** app shell +
  9 full-screen views with hand-rolled MVVM over the IPC client, honest
  Offline state, design-preview demo data behind a labelled toggle
  (default off), puffy-glass XAML icon family; user-mode FileSystemWatcher
  monitoring (labelled user-mode; minifilter NOT implemented).
- **Phase 6 — Behaviour + ransomware guard (Rust):** sliding-window
  behaviour scoring with backup-tool allowlist and default-off termination
  policy; synthetic ransomware simulator tests prove detection and
  backup-like non-triggering.
- **Phase 7 — Signed updates + installer:** manifest verification
  (HMAC-SHA256, monotonic counter, expiry) before staged atomic apply with
  rollback recovery — production should migrate to Ed25519; Inno Setup
  script + release checksum script (not yet run through ISCC).
- **Phase 8 — Total-Clean remediation engine (Rust):** platform-trait
  trace maps, ordered journaled/reversible remediation plans, destructive
  steps gated on explicit confirmation, "traces remaining: 0/N"
  verification; mock-platform tests prove full removal + rollback.
- **Phase 9 — Agent Access (foundation):** localhost-only Agent Deep-Clean
  API in the service, Rust `AgentGate` consent state machine (unit
  tested), owner-approval gate settable only via local IPC, audit log,
  kill switch, 9th UI screen; tunnel NOT wired, cloudflared NOT bundled —
  see `docs/AGENT_ACCESS.md`.
- **Benchmarks:** `cargo run --release --example bench`; real measured
  results in `tests/performance/BENCHMARK_RESULTS.md` (offline detection
  5/5, 0 confirmed FPs, cold 6,540 files/s on the build VM).
- **Docs:** `docs/AGENT_ACCESS.md`, `docs/COMPETITIVE_ANALYSIS.md`,
  `docs/IPC_PROTOCOL.md`, `docs/REALTIME_MONITORING.md`,
  `docs/DETECTION_ENGINE.md` rewritten for the offline-first design.

### Added
- Official app icon — badge variant (owner decision, 2026-11-28):
  `src/desktop-ui/Assets/nova-clean.ico` (16–256px) wired as the WPF
  `ApplicationIcon`, square master + rounded preview PNGs, and the badge-only
  generator at `scripts/make_icon.py`. The crown variant was rejected and is
  not shipped.

## [0.1.0] — Phase 1: Foundation + UI Kit

### Added
- Repository structure, architecture, threat model, security design,
  detection-engine, Windows-integration, privacy, and release-process docs.
- Rust engine crate: pure-Rust SHA-256, byte-pattern + hash signature
  matching, EICAR test-signature detection, bounds-checked PE header parsing,
  explainable heuristic scoring, and unit/integration tests.
- WPF UI kit: colour / typography / spacing / control ResourceDictionaries,
  severity badges, buttons, cards, toggles, progress, scan tiles, threat rows,
  navigation rail, inputs and dialogs, plus a UI-kit showcase view.
- GitHub Actions: build, test, security-audit, and release workflows with
  least-privilege permissions and pinned actions.

### Not yet implemented (stated honestly)
- Windows service host and named-pipe IPC transport (Phase 4).
- Real-time filesystem monitoring (Phase 5) — a directory watcher is not a
  minifilter driver and will not be described as one.
- Quarantine storage engine wiring to the UI, signed updates, installer.

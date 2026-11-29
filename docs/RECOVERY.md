# NOVA Clean — Recovery & Trusted Remediation (Phase 5)

Classification of this whole feature set: **Alpha / unsigned development
build**. This document is the phase's honesty record: what is built and
proven, what is built but limited, and what is documented as remaining
work. Nothing here claims a capability the code does not have.

## What "recovery" means in this product

Two related capabilities:

1. **Trusted remediation on the running system** — investigate
   persistence, build an engine-planned remediation for a confirmed
   detection, execute it under owner consent with journaling and
   rollback, and verify the result with explicit states.
2. **Offline recovery against a non-running Windows installation** — a
   disk that is not booted (attached to another PC, or the same PC
   booted from other media) is scanned, investigated and remediated
   without trusting or executing anything on it.

## The trust problem, stated plainly

A recovery tool that runs executables taken from a potentially infected
system cannot trust them — the infection may own them. NOVA Clean's
answer in this phase:

- The recovery environment's components are the **installed product's
  own files** (the Rust engine, the service assembly) plus the
  standalone recovery tool, all verified before use:
  - `NovaClean.Recovery.exe verify-components` checks every component
    against `recovery-manifest.txt` — SHA-256 values generated at build
    time from the exact payload bytes that shipped. Any mismatch or
    missing file: refusal, exit code 3, and the tool will not scan or
    remediate with an unverified copy.
  - On an installed system, the same files are additionally covered by
    the Phase 4 self-protection baseline (HMAC-protected), which the
    service verifies at every start.
- The recovery tool **never executes anything from the target system**.
  Target files are read as data only: hashed, scanned by the verified
  engine, parsed.
- Offline scanning uses the **same signed definitions package** (Phase 2
  `defdb` v2, Ed25519-verified by the engine before use) as the live
  product. An invalid or tampered package is rejected by the engine,
  exactly as live.

**Trust-chain limits (development grade, stated honestly):** the
manifest is a build-time hash list, not a code signature. It proves the
recovery copy matches what the build produced; it does not prove the
build itself was trustworthy, and a attacker who can rewrite both the
components and the manifest on the recovery media defeats it. The
production answer is Authenticode signing of every component plus the
Phase 2 definitions key custody upgrade (offline/HSM vault) — both are
Phase 6/8 work, tracked there. The product is an unsigned Alpha; treat
the recovery environment accordingly.

## Persistence investigation

`recovery.investigate` (live) and `recovery.offlineInvestigate`
(offline) collect, as evidence:

- services and drivers (name, image path, start type)
- scheduled tasks (live: task store; offline: task XML)
- startup-folder entries (common + per-user)
- registry Run / RunOnce (HKLM incl. WOW6432Node, per-user hives)
- IFEO `Debugger` values, `AppInit_DLLs`, non-default Winlogon
  Shell/Userinit
- hosts-file entries
- Defender configuration and exclusions (live; offline: from the
  SOFTWARE hive where readable)
- WMI persistence indicators (offline: indicator scan of
  `OBJECTS.DATA`; live: repository presence checks)

Every entry carries a **classification** and a written evidence
sentence:

- `attributed-to-detection` — the entry's target is a file the scanner
  detected. This is the only classification a remediation plan acts on.
- `suspicious-location` — the target lives in a user-writable or
  otherwise high-risk location but is not itself detected.
- `known-system-location` — the target lives under a standard Windows
  system location.
- `unattributed` — none of the above could be established.

**Nothing is auto-condemned on presence alone.** Legitimate software
uses every one of these mechanisms; presence is evidence for the owner
to review, not a verdict. Signer presence (Authenticode) is collected
as supporting metadata where the OS exposes it.

Offline registry hives are parsed by a **read-only** `regf` reader
(bounds-checked, caps everywhere, malformed input becomes a note, never
a crash and never a write). There is no code path in this product that
writes to an offline hive.

## Remediation planning and execution

The Rust engine's total-clean remediation module — trace map, plan
ordering, confirmed-only policy, trace recount — is wired into the
shipped service in this phase (it was library-only before; the Phase 1
audit flagged the disconnection as P1-017's sibling gap).

Flow:

1. A scan detects a threat. Only **confirmed** detections (signature
   matches) can be planned. Heuristic-only detections are refused at
   proposal time with the reason stated; they remain on the existing
   quarantine + owner-confirmation path and are never auto-deleted.
2. `recovery.plan` asks the engine for a trace map over a fresh
   platform snapshot: the threat's files, its processes, the
   persistence entries attributed to it, and security settings to
   restore (currently wired live for Defender exclusions covering a
   threat location). Unattributed suspicious entries are reported in
   the trace but never planned.
3. The plan is proposed into the **Phase 1 approval gate**: hash-bound
   per action, 15-minute expiry, single use, owner consent recorded
   only through the local UI (or the owner's IPC client) — the Agent
   API can execute a consented plan but can never create consent.
4. At execution the gate **re-verifies every action's identity**
   (file content hash; persistence identity hash of id+target+location;
   a setting's tampered-value hash; offline file content hashes). Any
   mismatch — or no re-verification hook wired at all — refuses the
   whole execution. The gate fails closed by construction, and a unit
   test proves it.
5. Execution is journaled: before each change, the prior state is
   recorded (registry value bytes, task XML, service start type,
   setting value, the quarantined file's hash). Services/drivers are
   stopped and **disabled (Start=4), never deleted**. Detected files
   are **quarantined, never deleted**.
6. **Verification** runs immediately: the engine recounts traces
   against a fresh snapshot, the threat's files are rescanned, and the
   quarantine store's integrity is re-hashed. The outcome is one of:
   - `remediated-verified` — verification ran, nothing remains, no
     action failed, quarantine integrity clean.
   - `remediated-unverified` — nothing was found remaining, but some
     part of verification could not be completed or quarantine
     integrity failed: the product does not upgrade the claim.
   - `partially-remediated` — an action failed, traces remain, or the
     threat is still detected.
   - `verification-incomplete` — verification itself did not run.

   The product never declares absolute eradication.
7. **Rollback** (`recovery.rollback`) replays the journal backwards:
   persistence entries are restored, settings reverted, services
   re-enabled, and this execution's pending-boot proposals withdrawn.
   Quarantined detected files are deliberately **not** auto-restored —
   putting a detected file back is a separate, explicit owner decision
   in the Quarantine screen.

Settings traces are proven by the executor journal + the gate's
pre-execution re-check, not by the engine recount (the recount covers
files, processes and persistence). The code says so where it happens;
the verification vocabulary is not stretched to cover it.

## Offline remediation

Against a target root (which must look like a Windows installation —
a SYSTEM or SOFTWARE hive under `Windows\System32\config`):

- Files (the threat's payload, task files, startup files) are
  quarantined into the **target's own store**,
  `<target>\NovaCleanRecovery\`, with the live store's discipline:
  hash → copy → verify the stored copy → only then remove the
  original. A recovery journal (`recovery-journal.jsonl`) and index
  are kept there.
- **Registry-backed persistence is never edited offline.** It becomes
  a **pending-boot proposal**
  (`<target>\NovaCleanRecovery\pending-boot-remediation.json`): each
  entry carries the same identity hash the live gate uses. The file
  authorizes nothing. When that system next boots, the installed
  service surfaces the proposals; each must be re-verified against
  the live system and receive **fresh owner consent** before anything
  acts on it.
- Because hive persistence remains in place by design, an offline plan
  with boot-pending actions verifies as `partially-remediated` — the
  honest ceiling for an offline pass. A plan whose actions are all
  filesystem actions can reach `remediated-verified`.

Two hosts share ONE implementation of the offline stack (hive reader,
classification model, collector, target-local store): the Windows
service and the standalone recovery tool compile the same source
files, so they can never disagree about what they found.

### The standalone recovery tool

`NovaClean.Recovery.exe` (installed under `{app}\recovery\`):

```
verify-components [--dir <installRoot>]
scan        --target <root> [--defs <defsDir>]
investigate --target <root>
plan        --target <root> --threat <windowsPath> [--defs <defsDir>]
execute     --target <root> --threat <windowsPath> --confirm <sha256> [--defs <defsDir>]
```

- Every scan/plan/execute run verifies components first and refuses
  (exit 3) on any mismatch.
- `execute` additionally requires `--confirm` to equal the threat
  file's **current** SHA-256 — the operator authorizes the exact bytes
  they reviewed, the same binding the installed gate enforces.
- Exit codes: 0 ok · 2 refused/invalid · 3 component verification
  failed.

## Severe-compromise path

Some evidence means in-place cleaning cannot be trusted. The
assessment (live and offline) treats as **severe**:

- a driver entry attributed to a detection (hard signal), or
- a core security service (WinDefend, WdNisSvc, SecurityHealthService,
  wuauserv) disabled (hard signal), or
- the bootloader (`winload.efi`) missing (hard signal), or
- any two of: Defender tamper flags set, hosts redirection of
  security/update domains, attributed persistence across three or more
  mechanism kinds, a Defender exclusion covering a detection's
  directory.

When severe compromise is suspected, the product says so plainly (red
banner in the Protection screen, guidance in `recovery.status`) and
directs: preserve evidence and forensic copies first, disconnect the
machine from networks, use trusted recovery media, and seriously
consider a clean reinstall from known-good media, restoring documents
— not programs — from backup. It does not pretend an in-place clean
suffices.

## What is NOT built (documented remaining work)

**Bootable recovery media is not automated by this build.** There is
no WinRE integration, no USB image writer, and no boot menu entry.
Shipping one responsibly requires signed boot components and a
production signing identity this Alpha does not have; faking a boot
capability would be worse than documenting it. The verifiable core —
the component-verified recovery tool, the offline scanner, the
offline remediation store — is built and proven. To use it from
trusted media today, an expert can:

1. On a known-clean Windows PC, install NOVA Clean and copy the
   installed `recovery\` folder, the `service\` folder (which contains
   the engine), and a current signed `defs.db` (from
   `%ProgramData%\NovaClean\definitions\`) onto a USB stick.
2. Boot the infected PC from separate trusted Windows installation
   media (Microsoft's official image) into the recovery command
   prompt, or attach the infected disk to the clean PC.
3. From the USB copy, run
   `NovaClean.Recovery.exe verify-components --dir <usb>\` — it must
   report OK before anything else runs.
4. Run `scan` and `investigate` against the offline target, review
   the evidence, then `plan`, and only then `execute` with the
   reviewed file's SHA-256 as `--confirm`.

Formal WinRE/USB integration (signed WIM, boot entry, media creator)
is future work, gated on the production signing pipeline (Phase 6)
and release qualification (Phase 8).

## Gate proofs for this phase

The release gate plants a live persistence chain (EICAR payload +
Run value + scheduled task, + a Defender exclusion where the runner
permits), offline target A (payload + task XML + startup file) and
offline target B (payload + real hives with a Run entry and a
service), then proves through the installed product: the live chain
reaches `remediated-verified` with traces remaining 0 and rolls back
from its journal; offline A reaches `remediated-verified`; offline B
produces pending-boot proposals with state `partially-remediated`;
the recovery CLI verifies the installed components and refuses a
byte-tampered engine copy.

# Agent Access — AGT-style remote agent operation for NOVA Clean

Status: **pairing + tunnel supervision implemented** (Phase 9, tunnel
milestone). The localhost Agent Deep-Clean API, the pairing flow, the
owner-approval gate, the audit log, the kill switch, the UI screen and
the cloudflared supervisor all exist in code. **Since v0.9.1 (owner
order, 2026-11-29) Agent Access and the tunnel are ON BY DEFAULT on a
fresh install** — "it is supposed to be automatically on": the
listener comes up with the service, and when the tunnel config files
are present in the tunnel folder the tunnel comes up on its own too.
The kill switch still turns everything off, and the approval gate for
destructive remote execution is unchanged — the door being open is
not action approval. **cloudflared ships
bundled** as an optional installer component since Phase 6 (pinned and
verified — see `docs/DEPENDENCY_INVENTORY.md`), and no tunnel exists
until the owner does the one-time install-time setup in their own
Cloudflare account (below) — until then
the service honestly reports the tunnel as `not-configured` with the
precise missing piece. The public hostname is **win-agt.novamail.store**
(owner decision, 2026-11-28 — the flattened one-level scheme, like
x-agt / watch-agt in the AGT system).

## Why

The owner operates his Android phone the same way through AGT: an agent
(Phoenix) works on the device through a permanent link while the owner
watches and can intervene. NOVA Clean brings the same model to the PC: an
agent can run deep scans, retrieve trace maps, and *propose* remediation —
but destructive execution always passes through the owner's approval gate
on the PC itself.

## Architecture

```
                 ┌──────────────────────── PC ────────────────────────┐
 agent ──► Cloudflare tunnel ──► cloudflared (optional, owner-enabled, │
 (Phoenix)   win-agt.novamail.store   service-supervised)              │
                                           │ loopback only            │
                                           ▼                          │
                              Agent Deep-Clean API                    │
                              http://127.0.0.1:47821/                 │
                              Bearer token, audit-logged              │
                                           │                          │
                              AgentGate (consent state machine)       │
                                           │                          │
        owner ──► WPF UI "Agent Access" screen ──► named-pipe IPC ────┤
                  (consent / kill switch / token rotation / audit)    │
                                           │                          │
                              Windows service ──► Rust engine         │
                              (scan / quarantine / remediation)       │
                 └─────────────────────────────────────────────────────┘
```

Security invariants:

- The API binds **127.0.0.1 only**. The tunnel, when the owner enables it
  in the later milestone, reaches only this API — never Windows itself,
  never the named pipe, never any other local service.
- **On by default (v0.9.1, owner order).** Agent Access and the
  tunnel default to ON (`agentAccessEnabled = true`,
  `agentTunnelEnabled = true` on a fresh install): the HTTP listener
  starts with the service, and the tunnel supervisor brings the tunnel
  up on its own whenever the tunnel config files are present. The
  owner can turn either off at any time, and the kill switch stops
  both immediately. The fail-secure gates still apply in every state:
  no listener and no tunnel while the data-directory DACL is out of
  policy or the agent token store failed to initialize, and a
  tamper-degraded state load forces Agent Access OFF with the kill
  switch engaged until the owner re-configures. When the tunnel files
  are missing, the Agent Access screen says so plainly — the tunnel
  files are missing, remote access through the hostname is off, local
  Agent Access is unaffected, and the files are the owner's to place —
  instead of showing a dead toggle state.
- **Pairing before access.** An agent pairs once: `POST /agent/pair`
  with the per-install token in the body returns a session token
  (24-hour expiry, in-memory only). The install token authenticates
  **only** `POST /agent/pair`; every other route requires a live session
  token — the install token presented anywhere else is a 401. Token
  rotation, the kill switch, or listener stop revokes every session
  immediately. The pairing rules are proven against the Rust reference
  state machine (`agent_proto.rs` + `tests/agent_pairing_flow.rs`):
  pairing refused while disabled, refused on a stale token generation,
  sessions expire, revocation works.
- **Per-install secret token** (32 random bytes, stored in the service
  data directory, never logged, never returned by any endpoint), compared
  in constant time. Rotation invalidates the old token immediately. At
  rest the token file holds DPAPI-protected bytes (machine scope, via
  crypt32 `CryptProtectData`), never the plaintext token; a legacy
  plaintext file is honoured once and rewritten protected.
- **Approval gate:** the API can *propose* a remediation plan, but
  execution requires owner consent **for that plan id**, and consent can
  only be granted from the local UI over the named pipe (IPC commands
  `agent.consent`, `agent.killswitch`, `agent.rotateToken`, `agent.audit`,
  `agent.status` — see `docs/IPC_PROTOCOL.md`). The API has no consent
  route. One plan = one consent: execution consumes both. The gate logic
  is implemented and unit-tested in the Rust core (`agent_proto.rs`,
  `AgentGate`) and mirrored in the service (`AgentGate.cs`).
- **Plans are bound to file identity, not just paths.** At propose time
  each action records the file's SHA-256 (streamed), size, detection
  name, severity, confidence, an impact note and a recovery note — the
  consent prompt shows the owner all of it (path, hash, detection name,
  confidence, action, impact, recovery). A plan expires 15 minutes after
  proposal. At execution the gate re-hashes every file target: any
  mismatch refuses the whole execution and invalidates the plan, and the
  audit record of an executed plan includes the hashes.
- **Quarantine restore/delete go through the same gate.** There is no
  bearer-only restore or delete: `POST /agent/quarantine/plan`
  (`{id, action: "restore"|"delete"}`) proposes a single-action plan
  capturing the item's recorded SHA-256 and original path, and it
  executes only via `/agent/remediation/execute` with owner consent.
  At execution the stored object's current hash is verified against the
  approved hash before restore. The old direct
  `/agent/quarantine/restore|delete` routes refuse with 403.
- **Plans are built from the service's own last-scan detections.** Agent
  input never names arbitrary paths; there is no arbitrary command
  execution and no arbitrary file access anywhere in the API.
- **Every request is audit-logged** (allowed or denied) to
  `agent-audit.jsonl` in the service data directory, and the full action
  history is viewable in the UI's Agent Access screen. The audit log
  rotates at 5 MB (3 generations kept); an audit write failure flips the
  reported audit health to unhealthy until the next successful write.
- **API hardening:** requests are handled concurrently (bounded at 8
  workers), bodies are capped at 64 KiB before buffering, each request
  has a ~30 s timeout, and failed auth/pair attempts are rate-limited
  per remote endpoint (5 failures within 10 minutes → 10-minute
  lockout, answered 429 and audit-logged).
- **Kill switch** (UI + IPC): clears any pending plan and consent, stops
  the listener, and disables Agent Access. Re-enabling is only possible
  from the Settings screen on the PC.

## API surface (foundation)

| Endpoint | Purpose |
|---|---|
| `POST /agent/pair` | Pairing exchange: body `{pairingToken}` → `{sessionToken, expiresAtUtc, hostname}` (the only route without a Bearer header; every attempt audited) |
| `GET /agent/health` | Service + gate state |
| `POST /agent/scan` | Start a deep (full) scan |
| `GET /agent/scan/status` | Scan progress / results |
| `GET /agent/traces` | Trace map of the last scan's detections |
| `POST /agent/remediation/propose` | Build a remediation plan from detections |
| `POST /agent/remediation/execute` | Execute **only** with owner consent for that plan id |
| `POST /agent/quarantine/list` | Quarantine list by opaque id |
| `POST /agent/quarantine/plan` | Propose a restore/delete plan for one quarantine id (`{id, action}`); executes only via `/agent/remediation/execute` with owner consent |
| `POST /agent/quarantine/restore|delete` | **Refused (403)** — restore/delete are plan actions now, never bearer-only |

## Tunnel supervision (implemented)

`TunnelSupervisor` (service) reconciles a cloudflared child process
with the owner's settings on every settings change:

- Wanted only when Agent Access AND the tunnel are enabled and the kill
  switch is off; stopping is immediate in all other states (the kill
  switch stops the tunnel in the same IPC call).
- Prerequisites are checked and reported verbatim: the cloudflared
  binary is accepted **only** from the service folder
  (`<app>\service\cloudflared\cloudflared.exe` — the service data dir
  and PATH are never searched, because the service runs as LocalSystem), and
  `config.yml` in the service data `tunnel\` folder. Missing either
  → state `not-configured` with the precise reason in `agent.status`
  (`TunnelState` / `TunnelDetail`) and on the Agent Access screen.
- Before **every** launch the binary is verified
  (`CloudflaredTrust.Verify`): its SHA-256 must exactly match the
  admin-installed sibling manifest `cloudflared.sha256`, and it must
  carry an Authenticode signature — an unsigned or wrong-hash binary is
  refused, audit-logged, and never started.
- Launch: `cloudflared tunnel --config <data>\tunnel\config.yml run`.
  Both output streams are drained asynchronously into the bounded
  `tunnel\cloudflared.log` so the child can never stall on a full pipe.
  States are honest: `process-running` means only that the process is
  alive; `connected` is reported only after cloudflared's own output
  registers a tunnel connection. Unexpected exits are restarted by the
  supervisor itself on a timer, at most 3 restarts per 10 minutes
  before the state becomes `failed`.

## What still needs the owner at install time (by design)

1. **cloudflared itself** — since Phase 6 it ships inside the
   installer as an optional component (default on): the official
   Cloudflare binary, pinned by SHA-256 at build time
   (`src/installer/cloudflared.pin.txt`) and laid down in
   `<app>\service\cloudflared\` with its verification manifest. The owner may
   deselect the component or replace the binary with their own copy —
   the service verifies hash + Authenticode before every launch either
   way, and nothing is ever downloaded at install time or runtime.
2. **The Cloudflare side** — tunnel creation and the DNS record for
   **win-agt.novamail.store**, in the owner's own Cloudflare account.
   The app never creates DNS records or Cloudflare resources and holds
   no Cloudflare credentials.
3. **The tunnel config + credentials file** — since v0.9.1 the owner
   places them in a folder named `tunnel` BESIDE the installer exe
   before running it, and the installer copies them into
   `%ProgramData%\NovaClean\tunnel\` during setup, before the service
   first starts (the owner's installation law: nothing is left for the
   owner to copy by hand). Placing them directly in the data folder
   works too. Ingress: `win-agt.novamail.store` →
   `http://127.0.0.1:47821`.
4. **An end-to-end test from an external network** on a real PC before
   remote operation is described as working — code, config and local
   protocol proof are what this repository delivers.


## Phase 7 — operation records, agent workflow, tunnel vocabulary

- **Every remote operation is a record.** Each request carries an
  operation id — the client's `X-Nova-Operation-Id` header when it is a
  bounded token (letters, digits, `-`, `_`, `.`, max 64), otherwise a
  service generated GUID — echoed in the response header and written
  into every audit record the operation produces, together with the
  authenticated identity (a session fingerprint,
  `agent-session:<16 hex of the token's SHA-256>`; a token itself is
  never logged) and the permission level it ran under (`pairing`,
  `session-read`, `session-investigate`, `session-operate`,
  `session-plan`, `session-execute-consented`). Result status is the
  audit outcome (`allowed` / `denied` / `refused` / `executed`) plus the
  HTTP result the client received.
- **Agent workflow routes** (all session authenticated, all through the
  real service paths): `POST /agent/scan` now validates its body —
  `mode` is `quick`, `full` (default) or `custom` with a bounded
  `paths` array under the ScanManager's own rules; `POST
  /agent/investigate` runs the Phase 5 live persistence investigation
  (evidence collection + attribution, read only); `POST
  /agent/remediation/plan` builds a full engine remediation plan for one
  named detection of the last scan; `POST /agent/report` assembles a
  report purely from live service state (health, scan status, agent
  status, remediation status) and claims nothing the service did not
  report. Propose → owner consent → execute → verify is unchanged: the
  API still cannot grant consent, and execution still re-verifies every
  approved identity before consuming it.
- **Tunnel state vocabulary** in `agent.status`: `disabled` (owner has
  the tunnel off), `not-configured` (on, but cloudflared or the owner
  tunnel config is missing), `process-running` (cloudflared is up but
  no connection is registered — reported as disconnected, never as
  connected), `connected` (only after cloudflared registers a tunnel
  connection), `failed`. With the tunnel down, local scanning,
  protection, quarantine and remediation continue untouched; remote
  operations are simply unavailable and the UI shows the actual state.

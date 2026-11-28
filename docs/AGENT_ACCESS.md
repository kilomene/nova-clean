# Agent Access — AGT-style remote agent operation for NOVA Clean

Status: **pairing + tunnel supervision implemented** (Phase 9, tunnel
milestone). The localhost Agent Deep-Clean API, the pairing flow, the
owner-approval gate, the audit log, the kill switch, the UI screen and
the cloudflared supervisor all exist in code. **cloudflared is not
bundled** and no tunnel exists until the owner does the one-time
install-time setup in their own Cloudflare account (below) — until then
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
- **Tunnel off by default.** Agent Access itself is off by default
  (`agentAccessEnabled = false`); the HTTP listener does not start unless
  the owner enables it and the kill switch is off. The tunnel supervisor
  runs only when Agent Access AND `agentTunnelEnabled` are on and the
  kill switch is off.
- **Pairing before access.** An agent pairs once: `POST /agent/pair`
  with the per-install token in the body returns a session token
  (24-hour expiry, in-memory only). API auth then accepts the install
  token or a live session token. Token rotation, the kill switch, or
  listener stop revokes every session immediately. The pairing rules are
  proven against the Rust reference state machine
  (`agent_proto.rs` + `tests/agent_pairing_flow.rs`): pairing refused
  while disabled, refused on a stale token generation, sessions expire,
  revocation works.
- **Per-install secret token** (32 random bytes, stored in the service
  data directory, never logged, never returned by any endpoint), compared
  in constant time. Rotation invalidates the old token immediately.
- **Approval gate:** the API can *propose* a remediation plan, but
  execution requires owner consent **for that plan id**, and consent can
  only be granted from the local UI over the named pipe (IPC commands
  `agent.consent`, `agent.killswitch`, `agent.rotateToken`, `agent.audit`,
  `agent.status` — see `docs/IPC_PROTOCOL.md`). The API has no consent
  route. One plan = one consent: execution consumes both. The gate logic
  is implemented and unit-tested in the Rust core (`agent_proto.rs`,
  `AgentGate`) and mirrored in the service (`AgentGate.cs`).
- **Plans are built from the service's own last-scan detections.** Agent
  input never names arbitrary paths; there is no arbitrary command
  execution and no arbitrary file access anywhere in the API.
- **Every request is audit-logged** (allowed or denied) to
  `agent-audit.jsonl` in the service data directory, and the full action
  history is viewable in the UI's Agent Access screen.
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
| `POST /agent/quarantine/list|restore|delete` | Quarantine operations by opaque id |

## Tunnel supervision (implemented)

`TunnelSupervisor` (service) reconciles a cloudflared child process
with the owner's settings on every settings change:

- Wanted only when Agent Access AND the tunnel are enabled and the kill
  switch is off; stopping is immediate in all other states (the kill
  switch stops the tunnel in the same IPC call).
- Prerequisites are checked and reported verbatim: cloudflared binary
  (app folder `cloudflared\`, then service data `tunnel\`, then PATH)
  and `config.yml` in the service data `tunnel\` folder. Missing either
  → state `not-configured` with the precise reason in `agent.status`
  (`TunnelState` / `TunnelDetail`) and on the Agent Access screen.
- Launch: `cloudflared tunnel --config <data>\tunnel\config.yml run`;
  unexpected exits are audited, with at most 3 restarts per 10 minutes
  before the state becomes `failed`. `running` means the process is
  alive under supervision — edge reachability is not claimed.

## What still needs the owner at install time (by design)

1. **cloudflared itself** — an optional installer component, never
   bundled; the owner installs Cloudflare's tool separately.
2. **The Cloudflare side** — tunnel creation and the DNS record for
   **win-agt.novamail.store**, in the owner's own Cloudflare account.
   The app never creates DNS records or Cloudflare resources and holds
   no Cloudflare credentials.
3. **The tunnel config + credentials file** placed in
   `%ProgramData%\NovaClean\tunnel\` (ingress:
   `win-agt.novamail.store` → `http://127.0.0.1:47821`).
4. **An end-to-end test from an external network** on a real PC before
   remote operation is described as working — code, config and local
   protocol proof are what this repository delivers.

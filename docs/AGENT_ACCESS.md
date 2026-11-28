# Agent Access — AGT-style remote agent operation for NOVA Clean

Status: **foundation implemented** (Phase 9). The localhost Agent Deep-Clean
API, the owner-approval gate, the audit log, the kill switch and the UI
screen exist. The Cloudflare tunnel wiring is a later milestone — **no
tunnel is configured or started by this build, and cloudflared is not
bundled.**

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
 agent ──► Cloudflare tunnel ──► cloudflared (optional, owner-enabled) │
 (Phoenix)        (later milestone)        │ loopback only            │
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
  the owner enables it and the kill switch is off.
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
| `GET /agent/health` | Service + gate state |
| `POST /agent/scan` | Start a deep (full) scan |
| `GET /agent/scan/status` | Scan progress / results |
| `GET /agent/traces` | Trace map of the last scan's detections |
| `POST /agent/remediation/propose` | Build a remediation plan from detections |
| `POST /agent/remediation/execute` | Execute **only** with owner consent for that plan id |
| `POST /agent/quarantine/list|restore|delete` | Quarantine operations by opaque id |

## What remains for the tunnel wiring milestone

1. cloudflared as a documented *optional* installer component (not
   bundled; downloaded by the owner or installed separately).
2. Per-PC permanent hostname under `novamail.store`
   (`<slug>-clean.novamail.store`, following the AGT one-level scheme so
   the free wildcard certificate covers it), created only when the owner
   enables the tunnel.
3. Tunnel process supervision by the service (start/stop with the
   kill switch), and a "Tunnel: connected" state in the UI replacing the
   current honest "not configured (foundation build)" label.
4. End-to-end test from an external network before the feature is ever
   described as working remotely.

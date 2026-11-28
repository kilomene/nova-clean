# Quarantine (Phase 3 — implemented)

Rust engine: `src/engine/src/quarantine.rs`. File bytes are transformed
with a keystream keyed by the original SHA-256 (stored form cannot
execute), records carry an HMAC integrity tag (per-install key, 0600),
operations are journaled (BEGIN/COMMIT) with crash recovery on open,
restore verifies integrity and refuses to overwrite by default, and
permanent delete overwrites with zeros before unlinking. The Windows
service keeps its own store keyed by opaque ids only (see
`docs/IPC_PROTOCOL.md`). No auto-restore; no deletion on weak heuristics.

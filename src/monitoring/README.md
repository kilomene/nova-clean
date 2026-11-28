# Monitoring (Phases 5/6 — implemented)

Behaviour logic in the Rust engine: `src/engine/src/behaviour.rs`
(sliding-window scoring: mass modification, high-entropy content,
ransom-extension renames, recovery-destruction commands; backup tools
allowlisted; termination only behind a default-off policy flag). Proven
by `src/engine/tests/ransomware_sim.rs`. The Windows service hosts a
user-mode FileSystemWatcher monitor (bounded queue, debounce) — honest
limit: user-mode monitoring is not a minifilter driver; see
`docs/REALTIME_MONITORING.md`.

# Updater (Phase 7 — implemented)

Rust engine: `src/engine/src/updates.rs`. Signed manifest (version,
monotonic counter, expiry, per-file SHA-256) verified BEFORE any write;
rollback to a lower counter is rejected; apply is staged with backup and
interrupted updates recover by rollback. Verification is HMAC-SHA256 in
this build — documented honestly: production should migrate to Ed25519
so the verify key can be public. No private keys in this repo; test keys
exist only in tests. The service's `updates.check` IPC is an honest stub
(`not-configured`) until update distribution is wired.

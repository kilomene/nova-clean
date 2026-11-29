//! NOVA Clean core security engine.
//!
//! Layers: SHA-256 hashing (+HMAC), versioned local signature database,
//! bounds-checked deep PE parsing, explainable heuristics, script content
//! rules, archive inspection (ZIP/TAR/GZIP with a pure-Rust DEFLATE decoder),
//! filesystem scan orchestration with cache + cancellation, secure
//! quarantine, a disinfect-or-delete engine for confirmed infections
//! (disinfect → rescan → restore only if Clean, else secure-delete;
//! heuristic-only detections are never auto-deleted), sliding-window
//! behaviour/ransomware monitoring, a Total-Clean
//! remediation engine over a platform trait, signed-update verification with
//! rollback protection, and the Agent Access approval-gate state machine.
//!
//! OFFLINE-FIRST: no layer needs a network connection. This crate contains
//! no networking code at all — a structural guarantee enforced by
//! tests/offline_mode.rs. No scanned file is ever executed.
//!
//! PRODUCT WIRING (Phase 8 qualification): this crate is the engine
//! library; the shipped product is the Windows service driving the
//! `nova-clean-engine` binary. Several modules are library capabilities
//! the shipped service does not call — `disinfect`, `behaviour`,
//! `agent_proto`, the Rust `quarantine` store, `scan`/`scan_cache`
//! batch orchestration, and the `updates` program-update apply path.
//! They are exercised by the (unshipped) operator CLI and the crate
//! tests, and `docs/ARCHITECTURE.md` records the per-module decisions.
//! Nothing in the shipped product's UI or documentation claims them.
pub mod agent_proto;
pub mod archive;
pub mod behaviour;
pub mod defdb;
pub mod disinfect;
pub mod ed25519;
pub mod hash;
pub mod heuristics;
pub mod inflate;
pub mod pe;
pub mod quarantine;
pub mod remediation;
pub mod scan;
pub mod scan_cache;
pub mod scanner;
pub mod scripts;
pub mod sha512;
pub mod signatures;
pub mod signed_doc;
pub mod snapshot;
pub mod updates;

pub use scanner::{scan_bytes, scan_bytes_with_db, ScanResult, Verdict};

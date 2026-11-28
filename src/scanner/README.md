# Scanner module

Implemented in the Rust engine: `src/engine/src/scanner.rs` (verdict
pipeline: hash → pattern → archive recursion → heuristics),
`src/engine/src/scan.rs` (quick / full / custom orchestration,
cancellation token, progress callbacks, per-file errors that never abort),
`src/engine/src/scan_cache.rs` (clean-only cache keyed by
path/mtime/size/sha256), `src/engine/src/archive.rs` +
`src/engine/src/inflate.rs` (ZIP stored+deflate, TAR, GZIP under hard
limits). Progress is files-completed / files-discovered — never simulated.
Benchmarks: `tests/performance/BENCHMARK_RESULTS.md`.

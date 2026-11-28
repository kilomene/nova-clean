# Detection module

All layers live in the Rust engine and run fully offline:
`src/engine/src/{hash,signatures,pe,heuristics,scripts,scanner}.rs` —
hash + byte-pattern signatures with severity/expiry, deep bounds-checked
PE analysis, UTF-16-aware script content rules, explainable heuristic
scoring with verdict bands. Only signature matches confirm malware;
heuristics alone never delete. See `docs/DETECTION_ENGINE.md` and
`docs/COMPETITIVE_ANALYSIS.md`.

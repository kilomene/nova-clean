# Contributing to NOVA Clean

1. Read `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, and `docs/UI_KIT.md` first.
2. Keep module boundaries: engine logic in Rust (`src/engine/`), privileged
   operations only in the service, presentation only in the WPF app.
3. Every advertised feature must be real. If it is not implemented, label it
   honestly in the UI and docs.
4. Run before pushing: `cargo fmt --check`, `cargo clippy -- -D warnings`,
   `cargo test` (engine), and `dotnet build` (Windows, desktop UI).
5. Tests are required for detection, quarantine, update-verification, and
   IPC-validation changes. Use only harmless fixtures (EICAR) — never real malware.
6. UI work must use the UI kit tokens and styles in
   `src/desktop-ui/Themes/`; do not hard-code colours, fonts, or spacing in views.

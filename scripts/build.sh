#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --manifest-path src/engine/Cargo.toml -- --check
cargo clippy --manifest-path src/engine/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src/engine/Cargo.toml
echo "Rust engine OK. WPF build requires Windows: dotnet build src/desktop-ui/NovaClean.Desktop.csproj -c Release"

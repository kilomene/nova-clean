$ErrorActionPreference = 'Stop'
cargo fmt --manifest-path src/engine/Cargo.toml -- --check
cargo clippy --manifest-path src/engine/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src/engine/Cargo.toml
dotnet build src/desktop-ui/NovaClean.Desktop.csproj -c Release

# NOVA Clean — Dependency Inventory (Phase 6 §2)

Every component the installer delivers, where it came from, and under
what license. The machine-readable twin of this file is
`docs/dependencies.json`; both are installed into `{app}\docs\` and the
release pipeline validates the JSON (required fields present, engine
`Cargo.lock` still a single package, cloudflared pin consistent) on
every release build.

**Rules this inventory enforces**

- Nothing is downloaded during installation or first run. The only
  network fetch in the entire pipeline happens at BUILD time in CI:
  the pinned cloudflared binary, verified against its pinned SHA-256
  and its Cloudflare Authenticode signature before it is bundled.
- No unlicensed software is bundled. Own code is MIT; cloudflared is
  Apache-2.0; the .NET runtimes are Microsoft's (see below).
- Test-only packages never ship. The smoke driver is likewise
  test-only and is never in the installer payload (asserted in the
  release gate).

| Component | Version | Source | License | Arch | Install location | Offline required | Optional | Bundled |
|---|---|---|---|---|---|---|---|---|
| NOVA Clean Desktop (WPF UI) | 0.9.2 | This repo, `src/desktop-ui` | MIT | win-x64 | `{app}\` | Yes | No | Yes |
| NOVA Clean Service | 0.9.2 | This repo, `src/windows-service` | MIT | win-x64 | `{app}\service\` | Yes | No | Yes |
| NOVA Clean IPC contract library | 0.9.2 | This repo, `src/ipc` | MIT | AnyCPU | `{app}\` + `{app}\service\` | Yes | No | Yes |
| NOVA Clean detection engine (Rust, **std-only, zero external crates**) | 0.9.2 | This repo, `src/engine` | MIT | win-x64 | `{app}\service\engine\` | Yes | No | Yes |
| NOVA Clean Recovery CLI | 0.9.2 | This repo, `src/recovery-cli` | MIT | win-x64 | `{app}\recovery\` | Yes | No | Yes |
| Microsoft .NET Runtime 8.0 (self-contained) | 8.0.x* | github.com/dotnet/runtime | MIT | win-x64 | `{app}\` + `{app}\service\` (alongside each app; no system runtime needed) | Yes | No | Yes |
| Microsoft Windows Desktop Runtime 8.0 (WPF) | 8.0.x* | github.com/dotnet/wpf | MIT (source); .NET Library License (binary terms) | win-x64 | `{app}\` | Yes | No | Yes |
| Detection definitions — bundled seed (Ed25519-signed) | 2026.11.29 (counter 1) | This repo, `signatures/defs.db` — authored rules only (EICAR pattern + five synthetic self-authored families) | MIT | data | `%ProgramData%\NovaClean\definitions\defs.db` (install-only-if-absent); pristine restore copy at `{app}\definitions\defs-seed.db` (refreshed every install) | Yes | No | Yes |
| Definitions verification public key (Ed25519) | release key 1 | Compiled into the engine (`src/engine/src/defdb.rs`) | MIT | data | inside the engine binary | Yes | No | Yes |
| cloudflared (official release binary, signed by Cloudflare, Inc.) | 2026.11.2 | github.com/cloudflare/cloudflared release asset `cloudflared-windows-amd64.exe` | Apache-2.0 | win-x64 | `{app}\service\cloudflared\` (+ `cloudflared.sha256` manifest) | No (tunnel only) | **Yes** (component, default on) | Yes |
| Offline documentation set | 0.9.2 | This repo, `docs/` | MIT | text | `{app}\docs\`, `{app}\README-INSTALL.txt` | Yes | No | Yes |
| Inno Setup 6 | 6.x | jrsoftware.org — **build-time only** | Inno Setup License | — | not a product component; the setup stub is embedded per its license | No | No | No |
| Test-only NuGet: Microsoft.NET.Test.Sdk 17.11.1, xunit 2.9.2, xunit.runner.visualstudio 2.8.2 | as listed | nuget.org | MIT / Apache-2.0 | any | **never installed** — CI test projects only | No | No | No |
| EICAR test file | standard | eicar.org | public test fixture | data | **never installed** — transient CI fixtures only | No | No | No |

\* The exact .NET 8.0.x build that produced a release is recorded in
that release's `BUILD-INFO.txt` (the pipeline prints
`dotnet --info` and the toolchain versions into it).

**cloudflared pin.** `src/installer/cloudflared.pin.txt` records
version 2026.11.2, SHA-256
`555b46c85582461d189cac30d14ad05480d612613801be9f110b8ce08c5b2113`,
size 55,470,800 bytes, signer Cloudflare, Inc. The release pipeline
fails the build if the fetched bytes differ from the pin or the
signature does not validate; the service re-verifies the installed
copy (hash manifest + Authenticode) before every launch.

**What is deliberately NOT bundled**

- No third-party signature database. The seed definitions are authored
  in this repository; their limited coverage is stated in
  `docs/DEFINITIONS.md` and in every release note.
- No kernel driver, no boot media. See `docs/RECOVERY.md`.
- No telemetry or analytics component of any kind.

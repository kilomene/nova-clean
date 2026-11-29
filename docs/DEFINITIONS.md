# Detection definitions — format, signing, and honest scope

Phase 2 gives NOVA Clean a real, signed, offline detection database. This
document describes the package format, the update discipline, and —
plainly — what the bundled database does and does not cover.

## The package

A definition package is a single text file (`defs.db`):

```text
novaclean-defs 2
version <version-string>
counter <monotonic u64>
created_unix_day <u64>
expires_unix_day <u64>
hash <sha256> <severity> <class> <family> <source> <threat name...>
pattern <id> <severity> <expiry|-> <class> <family> <source> <name...> hex:<hex>
content-sha256 <sha256 of every preceding line, LF-joined>
signature <Ed25519 signature over every preceding line, LF-joined>
```

- `class` is `malware` or `pua`. Classification is evidence-based: a rule
  may only assert `malware` by matching exact content (a full-file
  SHA-256 or a validated byte pattern) — never by file name or location.
- Rule syntax is validated strictly at load: a signed package containing
  a malformed rule is rejected whole.
- The engine (`defdb.rs`) verifies the content hash and the Ed25519
  signature against the release public key compiled into the engine
  before a single rule is used. Any failure = the package does not exist,
  as far as scanning is concerned.

## Signing and key custody

- Packages are signed **offline** with `novaclean-defsign` (a vault-only
  tool that is never staged into the installer).
- The product ships ONLY the Ed25519 public key
  (`defdb::DEFS_PUBLIC_KEY_HEX`).
- The private seed is held in the release vault at
  `~/workspace/nova-clean-specs/keys/defs-signing-seed.hex` (mode 600,
  development stage) and is **never** committed to this repository or
  placed in an installer. Losing it means future definition updates
  require a new engine build carrying a new public key; leaking it means
  anyone can sign definitions — treat it accordingly.
- The unsigned human-authored source for the bundled package is
  `signatures/novaclean-defs.src`; the signed artifact is
  `signatures/defs.db`, bundled by the installer into
  `%ProgramData%\NovaClean\definitions\defs.db` (with `onlyifdoesntexist`,
  so upgrades never clobber a newer applied package).

## Online updates (Phase 7)

Setting `definitionsUpdateUrl` (owner set, privileged IPC) names ONE
online source for the same signed package. An update check with nothing
staged downloads the package from that source and runs it through the
identical engine verification + atomic activation as a staged package:

- Transport policy fails closed: HTTPS only (plain HTTP accepted solely
  for a loopback host, so the channel can be exercised against a local
  mock), no redirects followed, 30 second timeout, 16 MiB streaming cap.
- The download lands in a temp file that is deleted whatever happens;
  only the engine's atomic activation can replace the active package, so
  an interrupted check leaves the local scanner exactly as it was.
- An unreachable source reports `update-server-unavailable`; a package
  that fails signature, content hash, expiration or counter checks
  reports `rejected`. Local definitions never move on a failed check.
- Only definitions are ever downloaded. No program binary is fetched or
  applied by an update check; program updates remain signed installer
  releases. The legacy HMAC manifest path is verification only, as
  before.
- Manual staged packages keep working exactly as described below and
  take precedence over the online source.

## Update discipline

- Staging: place a package at `%ProgramData%\NovaClean\updates\definitions-package.db`
  and run an update check (Updates screen). The service asks the engine
  to verify + activate it; an applied package is archived under
  `updates\applied\`.
- **Rollback protection:** activation requires a strictly greater
  `counter` than the active package. Replays and downgrades are refused.
- **Expiration (Phase 7):** an update package past its `expires_unix_day`
  is refused at activation (`Expired`), however valid its signature. An
  already installed package that later expires still loads and scans,
  reported as expired everywhere — stale definitions must never be newly
  applied, but their aging must not blind the product either.
- **Atomic activation:** the new package is written to a temp file,
  fsynced, and renamed over `defs.db`. The outgoing package becomes
  `defs.previous.db` (one-step rollback via `defs-rollback`).
- **Recovery:** if the active package ever fails verification at load
  (torn write, tampering), the previous verified package is restored and
  the health status reports `recovered-previous`.
- **Expiration:** a package past `expires_unix_day` still loads and scans
  — stale definitions must not blind the product — but the status
  reports `expired` everywhere it surfaces.
- If no package verifies, scans fall back to the built-in rules and the
  health status says so (`missing` / `invalid` / `builtin-fallback`).
  The product never claims a database it did not verify.

## Honest scope of the bundled seed database

The bundled package (version 2026.11.29, counter 1; 3 hash rules + 6
pattern rules) contains ONLY:

- the public **EICAR** antivirus test standard (hash + pattern), and
- **synthetic test families authored by Nova Inc** (`Test.Trojan.SynthAlpha`,
  `Test.Worm.SynthBeta`, `Test.Ransom.SynthDelta`,
  `Test.Script.Downloader.SynthEpsilon`, `Test.PUA.SynthGamma`) whose
  markers exist solely in NOVA Clean's own harmless test fixtures.

It contains **no real-world malware hashes, no third-party vendor data,
and no real malware samples**, and it provides **no meaningful real-world
malware coverage**. It proves the pipeline — verified loading, scanning,
classification, signed updates, rollback — end to end. Real coverage
requires a legitimately sourced production feed, which is a separate
program decision (licensing + a maintained signing operation), not
something this seed pretends to be.

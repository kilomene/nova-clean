//! Offline definitions signing tool — RELEASE VAULT ONLY.
//!
//! This binary is NEVER staged into the installer (the release workflow
//! stages only nova-clean-engine.exe) and must never run on a customer
//! machine. It holds the definitions signing workflow:
//!
//!   novaclean-defsign keygen <seed-file> <pubkey-file>
//!       Generate a new Ed25519 keypair: 32-byte seed -> <seed-file>
//!       (the PRIVATE key — vault storage only, mode 600), public key
//!       hex -> <pubkey-file>. The public key hex is then compiled into
//!       defdb::DEFS_PUBLIC_KEY_HEX by a developer.
//!   novaclean-defsign build <source-file> <seed-file> <out-file>
//!       Sign a definition package. The source file carries:
//!         version <v>
//!         counter <n>
//!         valid_days <n>
//!         <rule lines in defdb v2 syntax>
//!       created_unix_day is stamped today; expires = today + valid_days.
//!   novaclean-defsign verify <defs.db>
//!       Verify a package against the compiled-in release public key and
//!       print its metadata.
//!   novaclean-defsign sign-doc <seed-file> <in-file> <out-file>
//!       Sign an arbitrary text document (e.g. a trusted component
//!       manifest) into the signed-document format (see signed_doc.rs):
//!       the input file's lines become the document's content lines.
//!       The produced document is self-verified against the keypair's
//!       public half before it is written. The engine verifies such
//!       documents with `nova-clean-engine verify-signed-doc <file>`.
//!
//! Entropy for keygen comes from the OS CSPRNG (/dev/urandom on Unix,
//! BCryptGenRandom is unavailable to std-only Rust on Windows — keygen
//! is a Unix-side vault operation by policy; the fallback below mixes
//! time/pid/address entropy and is labelled development-only).

use novaclean_engine::defdb::{build_package, parse_and_verify, DefsMeta};
use novaclean_engine::scanner::today_unix_day;
use std::process::ExitCode;

fn read_seed(path: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read seed file: {e}"))?;
    let hex = text.trim();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("seed file must contain exactly 64 hex characters".into());
    }
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "bad seed hex")?;
    }
    Ok(seed)
}

fn keygen(seed_path: &str, pub_path: &str) -> Result<(), String> {
    let mut seed = [0u8; 32];
    match std::fs::File::open("/dev/urandom") {
        Ok(mut f) => {
            use std::io::Read;
            f.read_exact(&mut seed).map_err(|e| e.to_string())?;
        }
        Err(_) => {
            // DEVELOPMENT-ONLY fallback (labelled): not a CSPRNG.
            eprintln!(
                "WARNING: /dev/urandom unavailable — using weak entropy. DEVELOPMENT KEY ONLY."
            );
            let mut state = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9e3779b97f4a7c15)
                ^ (std::process::id() as u64) << 32;
            for b in seed.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state >> 32) as u8;
            }
        }
    }
    let pk = novaclean_engine::ed25519::public_key_from_seed(&seed);
    std::fs::write(
        seed_path,
        format!("{}\n", novaclean_engine::hash::to_hex(&seed)),
    )
    .map_err(|e| format!("cannot write seed file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(seed_path, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::write(
        pub_path,
        format!("{}\n", novaclean_engine::hash::to_hex(&pk)),
    )
    .map_err(|e| format!("cannot write pubkey file: {e}"))?;
    println!("public key: {}", novaclean_engine::hash::to_hex(&pk));
    println!("seed written to {seed_path} (PRIVATE — vault only, never commit, never ship)");
    Ok(())
}

fn build(source_path: &str, seed_path: &str, out_path: &str) -> Result<(), String> {
    let source =
        std::fs::read_to_string(source_path).map_err(|e| format!("cannot read source: {e}"))?;
    let seed = read_seed(seed_path)?;
    let mut version: Option<String> = None;
    let mut counter: Option<u64> = None;
    let mut valid_days: Option<u64> = None;
    let mut rules: Vec<String> = Vec::new();
    for line in source.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(v) = line.strip_prefix("version ") {
            version = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("counter ") {
            counter = Some(
                v.trim()
                    .parse::<u64>()
                    .map_err(|_| "bad counter in source")?,
            );
        } else if let Some(v) = line.strip_prefix("valid_days ") {
            valid_days = Some(
                v.trim()
                    .parse::<u64>()
                    .map_err(|_| "bad valid_days in source")?,
            );
        } else {
            rules.push(line.to_string());
        }
    }
    let today = today_unix_day();
    let meta = DefsMeta {
        version: version.ok_or("source missing version")?,
        counter: counter.ok_or("source missing counter")?,
        created_unix_day: today,
        expires_unix_day: today + valid_days.ok_or("source missing valid_days")?,
    };
    let pkg = build_package(&meta, &rules, &seed);
    // Self-check: the produced package must verify against the keypair's
    // public half before it is allowed to exist on disk.
    let pk = novaclean_engine::ed25519::public_key_from_seed(&seed);
    parse_and_verify(&pkg, &pk, today).map_err(|e| format!("self-verify failed: {e}"))?;
    std::fs::write(out_path, &pkg).map_err(|e| format!("cannot write package: {e}"))?;
    println!(
        "signed definitions {} (counter {}, {} rule lines, expires day {}) -> {out_path}",
        meta.version,
        meta.counter,
        rules.len(),
        meta.expires_unix_day
    );
    Ok(())
}

fn verify(path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read package: {e}"))?;
    let loaded = parse_and_verify(
        &text,
        &novaclean_engine::defdb::defs_public_key(),
        today_unix_day(),
    )
    .map_err(|e| format!("verification FAILED: {e}"))?;
    println!(
        "verified: version={} counter={} hash_rules={} pattern_rules={} expired={}",
        loaded.meta.version,
        loaded.meta.counter,
        loaded.db.hash_rules.len(),
        loaded.db.pattern_rules.len(),
        loaded.expired
    );
    Ok(())
}

fn sign_doc(seed_path: &str, in_path: &str, out_path: &str) -> Result<(), String> {
    let seed = read_seed(seed_path)?;
    let text = std::fs::read_to_string(in_path).map_err(|e| format!("cannot read input: {e}"))?;
    let lines: Vec<String> = text.lines().map(|l| l.trim_end().to_string()).collect();
    let doc = novaclean_engine::signed_doc::sign_document(&lines, &seed);
    // Self-check: the produced document must verify against the keypair's
    // public half before it is allowed to exist on disk.
    let pk = novaclean_engine::ed25519::public_key_from_seed(&seed);
    novaclean_engine::signed_doc::verify_document(&doc, &pk)
        .map_err(|e| format!("self-verify failed: {e}"))?;
    std::fs::write(out_path, &doc).map_err(|e| format!("cannot write document: {e}"))?;
    println!(
        "signed document ({} content lines) -> {out_path}",
        lines.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(|s| s.as_str()) {
        Some("keygen") => match (args.get(2), args.get(3)) {
            (Some(s), Some(p)) => keygen(s, p),
            _ => Err("usage: keygen <seed-file> <pubkey-file>".into()),
        },
        Some("build") => match (args.get(2), args.get(3), args.get(4)) {
            (Some(s), Some(k), Some(o)) => build(s, k, o),
            _ => Err("usage: build <source-file> <seed-file> <out-file>".into()),
        },
        Some("verify") => match args.get(2) {
            Some(p) => verify(p),
            _ => Err("usage: verify <defs.db>".into()),
        },
        Some("sign-doc") => match (args.get(2), args.get(3), args.get(4)) {
            (Some(k), Some(i), Some(o)) => sign_doc(k, i, o),
            _ => Err("usage: sign-doc <seed-file> <in-file> <out-file>".into()),
        },
        _ => Err(
            "usage: novaclean-defsign keygen <seed> <pub> | build <src> <seed> <out> | verify <defs.db> | sign-doc <seed-file> <in-file> <out-file>"
                .into(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

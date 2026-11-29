//! Service-facing engine binary — implements the exact CLI contract the
//! Windows service's EngineBridge expects:
//!
//!   nova-clean-engine version          -> prints version on stdout, exit 0
//!   nova-clean-engine verify-update <manifest> <key-file>
//!                              -> verifies the signed update manifest with
//!                                 the engine's HMAC verifier; prints
//!                                 "update_manifest=valid" (exit 0) or
//!                                 "update_manifest=invalid error=<e>" (exit 2)
//!   nova-clean-engine verify-signed-doc <file>
//!                              -> verifies a signed document (see
//!                                 signed_doc.rs) against the compiled-in
//!                                 release public key (the definitions
//!                                 key); prints "signed_doc=valid" (exit 0)
//!                                 or "signed_doc=invalid error=<e>"
//!                                 (exit 2)
//!   nova-clean-engine scan-file <path> [--defs-dir <dir>]
//!                              -> prints ONE JSON object:
//!        {"verdict":"clean"|"malicious"|"pua"|"suspicious"|"partial"|"error",
//!         "name":"...","severity":"...","detail":"...","score":<n>,
//!         "classification":"...","confidence":<0-100>,"family":"...",
//!         "source":"...","defs":"<definitions version or builtin>"}
//!        exit 0. Errors (unreadable file, bad usage) exit non-zero with no
//!        JSON, which the bridge treats as an engine error — never a
//!        detection.
//!   nova-clean-engine serve [--defs-dir <dir>]
//!                              -> persistent mode (Phase 2 §6): reads
//!                                 line-delimited commands on stdin —
//!                                 "scan-file <path>", "defs-status",
//!                                 "reload-defs", "quit" — and answers each
//!                                 with one JSON line on stdout. The
//!                                 definitions database is loaded ONCE from
//!                                 the defs dir (verified, Ed25519) instead
//!                                 of per file. Phase 5 adds two
//!                                 remediation commands (see snapshot.rs
//!                                 for the exact wire contract):
//!                                 "remediation-trace <json>" builds the
//!                                 trace map + plan over a service-collected
//!                                 platform snapshot, and
//!                                 "remediation-verify <json>" reports the
//!                                 traces still remaining in a snapshot.
//!                                 Malformed remediation requests answer
//!                                 {"ok":false,"error":"..."} and never
//!                                 break the session.
//!   nova-clean-engine defs-info [--defs-dir <dir>]
//!                              -> prints the definitions status JSON.
//!   nova-clean-engine defs-apply <package-file> [--defs-dir <dir>]
//!                              -> verifies (Ed25519) + atomically activates
//!                                 a definition package; prints
//!                                 "defs_apply=ok version=<v> counter=<n>"
//!                                 (exit 0) or "defs_apply=error error=<e>"
//!                                 (exit 2).
//!   nova-clean-engine defs-rollback [--defs-dir <dir>]
//!                              -> re-activates the previous package.
//!
//! The defs dir may also come from the NOVACLEAN_DEFS_DIR environment
//! variable. With no defs dir (or an unverifiable one), scanning falls
//! back to the built-in rules (the EICAR test pattern only) and REPORTS
//! that fallback in every result — it never pretends to hold a database
//! it did not verify.
//!
//! The operator CLI (batch scans, quarantine management) is novaclean-cli.

use novaclean_engine::defdb::{DefsStatus, DefsStore};
use novaclean_engine::scanner::{scan_bytes_with_db, today_unix_day, ScanResult, Verdict};
use novaclean_engine::signatures::SignatureDb;
use novaclean_engine::updates::{parse_manifest, verify_manifest};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The scan database in force for this process: the verified definitions
/// package when a defs dir is configured and verifies, else the built-in
/// rules. The returned status is reported verbatim in results.
struct ActiveDb {
    db: SignatureDb,
    status: Option<DefsStatus>,
}

fn load_active_db(defs_dir: Option<&Path>) -> ActiveDb {
    let today = today_unix_day();
    if let Some(dir) = defs_dir {
        let store = DefsStore::new(dir);
        let (loaded, status) = store.load_active(today);
        if let Some(loaded) = loaded {
            return ActiveDb {
                db: loaded.db,
                status: Some(status),
            };
        }
        return ActiveDb {
            db: SignatureDb::builtin(),
            status: Some(status),
        };
    }
    ActiveDb {
        db: SignatureDb::builtin(),
        status: None,
    }
}

fn defs_dir_arg(args: &[String]) -> Option<PathBuf> {
    if let Some(pos) = args.iter().position(|a| a == "--defs-dir") {
        if let Some(v) = args.get(pos + 1) {
            return Some(PathBuf::from(v));
        }
    }
    std::env::var_os("NOVACLEAN_DEFS_DIR").map(PathBuf::from)
}

fn scan_json(r: &ScanResult, active: &ActiveDb) -> String {
    let (verdict, severity) = match r.verdict {
        Verdict::ConfirmedMalware => (
            "malicious",
            r.severity
                .as_ref()
                .map(|s| s.as_str().to_string())
                .unwrap_or_else(|| "high".to_string()),
        ),
        Verdict::PotentiallyUnwanted => (
            "pua",
            r.severity
                .as_ref()
                .map(|s| s.as_str().to_string())
                .unwrap_or_else(|| "medium".to_string()),
        ),
        Verdict::HighSuspicion => ("suspicious", "high".to_string()),
        Verdict::MediumSuspicion => ("suspicious", "medium".to_string()),
        Verdict::LowAnomaly => ("suspicious", "low".to_string()),
        Verdict::Partial => ("partial", String::new()),
        Verdict::Clean => ("clean", String::new()),
        // P1-022: an unknown outcome is NEVER reported as clean.
        Verdict::Unknown => ("error", String::new()),
    };
    let mut detail = format!("sha256={} score={}", r.sha256, r.heuristic.score);
    if let Some(m) = &r.detection_method {
        detail.push_str(&format!(" method={m}"));
    }
    if let Some(a) = &r.archive {
        detail.push_str(&format!(
            " archive={} entries={} inner_detections={}",
            a.format,
            a.entries_extracted + a.entries_unscanned,
            a.inner_detections.len()
        ));
    }
    let defs_label = match &active.status {
        Some(s)
            if s.state == "current" || s.state == "expired" || s.state == "recovered-previous" =>
        {
            format!("{} ({})", active.db.version, s.state)
        }
        Some(s) => format!("builtin-fallback ({})", s.state),
        None => "builtin".to_string(),
    };
    format!(
        "{{\"verdict\":\"{}\",\"name\":\"{}\",\"severity\":\"{}\",\"detail\":\"{}\",\"score\":{},\"classification\":\"{}\",\"confidence\":{},\"family\":\"{}\",\"source\":\"{}\",\"defs\":\"{}\"}}",
        verdict,
        json_escape(r.threat_name.as_deref().unwrap_or("")),
        json_escape(&severity),
        json_escape(&detail),
        r.heuristic.score,
        r.classification(),
        r.confidence,
        json_escape(r.family.as_deref().unwrap_or("")),
        json_escape(r.rule_source.as_deref().unwrap_or("")),
        json_escape(&defs_label),
    )
}

fn defs_status_json(active: &ActiveDb) -> String {
    match &active.status {
        Some(s) => format!(
            "{{\"state\":\"{}\",\"version\":\"{}\",\"counter\":{},\"hashRules\":{},\"patternRules\":{},\"expiresUnixDay\":{},\"detail\":\"{}\"}}",
            json_escape(&s.state),
            json_escape(&s.version),
            s.counter,
            s.hash_rules,
            s.pattern_rules,
            s.expires_unix_day,
            json_escape(&s.detail),
        ),
        None => "{\"state\":\"not-configured\",\"version\":\"\",\"counter\":0,\"hashRules\":0,\"patternRules\":1,\"expiresUnixDay\":0,\"detail\":\"no definitions directory configured; built-in test rules only\"}".to_string(),
    }
}

fn scan_one(path: &str, active: &ActiveDb) -> Result<String, u8> {
    let name = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    // Oversized files are never loaded whole (Phase 2 §6): stream the hash
    // and apply hash rules only, exactly like the batch scanner's
    // hash-only-oversized path in scan.rs. The result says so in its
    // detection method — coverage is never overstated.
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size > novaclean_engine::scan::MAX_CONTENT_SCAN_BYTES {
        let file = std::fs::File::open(path).map_err(|e| {
            eprintln!("cannot read {path}: {e}");
            66u8
        })?;
        let digest = novaclean_engine::hash::sha256_reader(file).map_err(|e| {
            eprintln!("cannot read {path}: {e}");
            66u8
        })?;
        let mut r = scan_bytes_with_db(&[], &name, &active.db, today_unix_day());
        r.sha256 = digest.clone();
        if let Some(rule) = active.db.match_hash(&digest) {
            r.verdict = match rule.class {
                novaclean_engine::signatures::DetectionClass::Malware => Verdict::ConfirmedMalware,
                novaclean_engine::signatures::DetectionClass::PotentiallyUnwanted => {
                    Verdict::PotentiallyUnwanted
                }
            };
            r.threat_name = Some(rule.threat_name.clone());
            r.severity = Some(rule.severity.clone());
            r.confidence = 100;
            r.family = Some(rule.family.clone());
            r.rule_source = Some(rule.source.clone());
        }
        r.detection_method = Some("hash-only-oversized".into());
        return Ok(scan_json(&r, active));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        eprintln!("cannot read {path}: {e}");
        66u8
    })?;
    let r = scan_bytes_with_db(&bytes, &name, &active.db, today_unix_day());
    Ok(scan_json(&r, active))
}

/// Extract the JSON argument of a remediation serve command: accepts
/// "<cmd> <json>" and a bare "<cmd>" (empty argument, which the handler
/// reports as a malformed request instead of an unknown command).
fn remediation_arg<'a>(line: &'a str, cmd: &str) -> Option<&'a str> {
    if line == cmd {
        return Some("");
    }
    line.strip_prefix(cmd)?.strip_prefix(' ')
}

fn serve(defs_dir: Option<PathBuf>) -> ExitCode {
    let mut active = load_active_db(defs_dir.as_deref());
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    while let Some(Ok(line)) = lines.next() {
        let line = line.trim_end().to_string();
        if line.is_empty() {
            continue;
        }
        if line == "quit" {
            break;
        } else if line == "defs-status" {
            let _ = writeln!(out, "{}", defs_status_json(&active));
        } else if line == "reload-defs" {
            active = load_active_db(defs_dir.as_deref());
            let _ = writeln!(out, "{}", defs_status_json(&active));
        } else if let Some(json) = remediation_arg(&line, "remediation-trace") {
            let _ = writeln!(
                out,
                "{}",
                novaclean_engine::snapshot::remediation_trace_response(json)
            );
        } else if let Some(json) = remediation_arg(&line, "remediation-verify") {
            let _ = writeln!(
                out,
                "{}",
                novaclean_engine::snapshot::remediation_verify_response(json)
            );
        } else if let Some(path) = line.strip_prefix("scan-file ") {
            match scan_one(path, &active) {
                Ok(json) => {
                    let _ = writeln!(out, "{json}");
                }
                Err(_) => {
                    let _ = writeln!(
                        out,
                        "{{\"verdict\":\"error\",\"name\":\"\",\"severity\":\"\",\"detail\":\"cannot read file\",\"score\":0,\"classification\":\"unknown\",\"confidence\":0,\"family\":\"\",\"source\":\"\",\"defs\":\"\"}}"
                    );
                }
            }
        } else {
            let _ = writeln!(out, "{{\"error\":\"unknown-command\"}}");
        }
        let _ = out.flush();
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("version") => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("verify-update") => {
            let (Some(mf), Some(kf)) = (args.get(2), args.get(3)) else {
                eprintln!("usage: nova-clean-engine verify-update <manifest> <key-file>");
                return ExitCode::from(64);
            };
            let text = std::fs::read_to_string(mf).unwrap_or_default();
            let key = std::fs::read(kf).unwrap_or_default();
            let today = today_unix_day();
            match parse_manifest(&text).and_then(|m| verify_manifest(&m, &key, today)) {
                Ok(()) => {
                    println!("update_manifest=valid");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!("update_manifest=invalid error={e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("verify-signed-doc") => {
            let Some(file) = args.get(2) else {
                eprintln!("usage: nova-clean-engine verify-signed-doc <file>");
                return ExitCode::from(64);
            };
            let text = std::fs::read_to_string(file).unwrap_or_default();
            match novaclean_engine::signed_doc::verify_document(
                &text,
                &novaclean_engine::defdb::defs_public_key(),
            ) {
                Ok(_) => {
                    println!("signed_doc=valid");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!("signed_doc=invalid error={e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("serve") => serve(defs_dir_arg(&args)),
        Some("defs-info") => {
            let active = load_active_db(defs_dir_arg(&args).as_deref());
            println!("{}", defs_status_json(&active));
            ExitCode::SUCCESS
        }
        Some("defs-apply") => {
            let (Some(pkg), Some(dir)) = (args.get(2), defs_dir_arg(&args)) else {
                eprintln!("usage: nova-clean-engine defs-apply <package-file> --defs-dir <dir>");
                return ExitCode::from(64);
            };
            let text = match std::fs::read_to_string(pkg) {
                Ok(t) => t,
                Err(e) => {
                    println!("defs_apply=error error=Io({e})");
                    return ExitCode::from(2);
                }
            };
            let store = DefsStore::new(&dir);
            match store.apply_package(&text, today_unix_day()) {
                Ok(m) => {
                    println!("defs_apply=ok version={} counter={}", m.version, m.counter);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!("defs_apply=error error={e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("defs-rollback") => {
            let Some(dir) = defs_dir_arg(&args) else {
                eprintln!("usage: nova-clean-engine defs-rollback --defs-dir <dir>");
                return ExitCode::from(64);
            };
            let store = DefsStore::new(&dir);
            match store.rollback() {
                Ok(m) => {
                    println!(
                        "defs_rollback=ok version={} counter={}",
                        m.version, m.counter
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!("defs_rollback=error error={e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("scan-file") => {
            let Some(path) = args.get(2) else {
                eprintln!("usage: nova-clean-engine scan-file <path> [--defs-dir <dir>]");
                return ExitCode::from(64);
            };
            let active = load_active_db(defs_dir_arg(&args).as_deref());
            match scan_one(path, &active) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(code) => ExitCode::from(code),
            }
        }
        _ => {
            eprintln!("usage: nova-clean-engine version | scan-file <path> | serve | defs-info | defs-apply <pkg> | defs-rollback | verify-update <manifest> <key-file> | verify-signed-doc <file>");
            ExitCode::from(64)
        }
    }
}

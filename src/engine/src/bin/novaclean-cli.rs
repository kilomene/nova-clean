//! NOVA Clean engine CLI — the bridge the Windows service shells to.
//! Commands:
//!   novaclean-cli scan <path> [--db <sigdb-file>]
//!   novaclean-cli scan-quick | scan-full [--db <file>]
//!   novaclean-cli quarantine <dir> add <file> <threat> <method>
//!   novaclean-cli quarantine <dir> list
//!   novaclean-cli quarantine <dir> restore <id>
//!   novaclean-cli quarantine <dir> delete <id>
//!   novaclean-cli verify-update <manifest> <key-file> <today-unix-day>
//! Output is line-oriented `key=value` so the service can parse it without a
//! JSON dependency. Exit code 0 = clean/success, 2 = detection/failure.
use novaclean_engine::quarantine::QuarantineStore;
use novaclean_engine::scan::{run_scan, CancelToken, ScanMode};
use novaclean_engine::signatures::SignatureDb;
use novaclean_engine::updates::{parse_manifest, verify_manifest};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn today_unix_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn load_db(args: &[String]) -> SignatureDb {
    if let Some(pos) = args.iter().position(|a| a == "--db") {
        if let Some(file) = args.get(pos + 1) {
            if let Ok(text) = std::fs::read_to_string(file) {
                // A signed Phase 2 definition package is verified against
                // the compiled-in release public key; an operator tool must
                // NOT silently scan with a database that failed
                // verification, so a bad package is a hard error here.
                if text.starts_with("novaclean-defs") {
                    match novaclean_engine::defdb::parse_and_verify(
                        &text,
                        &novaclean_engine::defdb::defs_public_key(),
                        today_unix_day(),
                    ) {
                        Ok(loaded) => {
                            eprintln!(
                                "sigdb: verified definitions {} (counter {}, {} hash + {} pattern rules{})",
                                loaded.meta.version,
                                loaded.meta.counter,
                                loaded.db.hash_rules.len(),
                                loaded.db.pattern_rules.len(),
                                if loaded.expired { ", EXPIRED" } else { "" }
                            );
                            return loaded.db;
                        }
                        Err(e) => {
                            eprintln!("sigdb: definition package FAILED verification: {e}");
                            std::process::exit(2);
                        }
                    }
                }
                let (db, errors) = SignatureDb::load(&text);
                for e in &errors {
                    eprintln!("sigdb: {e}");
                }
                return db;
            }
        }
    }
    SignatureDb::builtin()
}

fn print_scan(mode: ScanMode, db: &SignatureDb) -> ExitCode {
    let stats = run_scan(
        &mode,
        db,
        today_unix_day(),
        None,
        &CancelToken::new(),
        &|e| {
            eprintln!(
                "progress files={}/{} current={}",
                e.files_done, e.files_total, e.current_path
            );
        },
    );
    println!("files_scanned={}", stats.files_scanned);
    println!("files_clean={}", stats.files_clean);
    println!("detections={}", stats.detections);
    println!("errors={}", stats.errors.len());
    println!("duration_ms={}", stats.duration_ms);
    for o in &stats.outcomes {
        if o.result.verdict != novaclean_engine::Verdict::Clean {
            println!(
                "detection path={} verdict={:?} threat={} method={}",
                o.path,
                o.result.verdict,
                o.result.threat_name.as_deref().unwrap_or("-"),
                o.result.detection_method.as_deref().unwrap_or("-")
            );
        }
    }
    if stats.detections > 0 {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "scan" => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: scan <path> [--db file]");
                return ExitCode::from(64);
            };
            print_scan(ScanMode::Custom(vec![PathBuf::from(path)]), &load_db(&args))
        }
        "scan-quick" => print_scan(ScanMode::Quick, &load_db(&args)),
        "scan-full" => print_scan(ScanMode::Full, &load_db(&args)),
        "quarantine" => {
            let (Some(dir), Some(op)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: quarantine <dir> <add|list|restore|delete> ...");
                return ExitCode::from(64);
            };
            let store = match QuarantineStore::open(Path::new(dir)) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("quarantine open failed: {e}");
                    return ExitCode::from(2);
                }
            };
            match op.as_str() {
                "add" => {
                    let (Some(f), Some(t), Some(m)) = (args.get(3), args.get(4), args.get(5))
                    else {
                        eprintln!("usage: quarantine <dir> add <file> <threat> <method>");
                        return ExitCode::from(64);
                    };
                    match store.quarantine_file(Path::new(f), t, m) {
                        Ok(r) => {
                            println!("id={}", r.id);
                            println!("sha256_original={}", r.sha256_original);
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("quarantine failed: {e}");
                            ExitCode::from(2)
                        }
                    }
                }
                "list" => match store.list() {
                    Ok(items) => {
                        for (r, integrity) in items {
                            println!(
                                "id={} threat={} original={} integrity={:?}",
                                r.id, r.threat_name, r.original_path, integrity
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("list failed: {e}");
                        ExitCode::from(2)
                    }
                },
                "restore" => {
                    let Some(id) = args.get(3) else {
                        return ExitCode::from(64);
                    };
                    match store.restore(id, false) {
                        Ok(p) => {
                            println!("restored={}", p.display());
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("restore failed: {e}");
                            ExitCode::from(2)
                        }
                    }
                }
                "delete" => {
                    let Some(id) = args.get(3) else {
                        return ExitCode::from(64);
                    };
                    match store.delete_permanent(id) {
                        Ok(()) => {
                            println!("deleted={id}");
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("delete failed: {e}");
                            ExitCode::from(2)
                        }
                    }
                }
                _ => ExitCode::from(64),
            }
        }
        "verify-update" => {
            let (Some(mf), Some(kf), Some(day)) = (args.get(1), args.get(2), args.get(3)) else {
                eprintln!("usage: verify-update <manifest> <key-file> <today-unix-day>");
                return ExitCode::from(64);
            };
            let text = std::fs::read_to_string(mf).unwrap_or_default();
            let key = std::fs::read(kf).unwrap_or_default();
            match parse_manifest(&text)
                .and_then(|m| verify_manifest(&m, &key, day.parse().unwrap_or(0)))
            {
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
        _ => {
            eprintln!("novaclean-cli: scan | scan-quick | scan-full | quarantine | verify-update");
            ExitCode::from(64)
        }
    }
}

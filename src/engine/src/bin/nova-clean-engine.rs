//! Service-facing engine binary — implements the exact CLI contract the
//! Windows service's EngineBridge expects:
//!
//!   nova-clean-engine version          -> prints version on stdout, exit 0
//!   nova-clean-engine scan-file <path> -> prints ONE JSON object:
//!        {"verdict":"clean"|"malicious"|"suspicious","name":"...",
//!         "severity":"...","detail":"..."}
//!        exit 0. Errors (unreadable file, bad usage) exit non-zero with no
//!        JSON, which the bridge treats as an engine error — never a
//!        detection.
//!
//! The operator CLI (batch scans, quarantine management) is novaclean-cli.

use novaclean_engine::scanner::{scan_bytes, Verdict};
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("version") => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("scan-file") => {
            let Some(path) = args.get(2) else {
                eprintln!("usage: nova-clean-engine scan-file <path>");
                return ExitCode::from(64);
            };
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("cannot read {path}: {e}");
                    return ExitCode::from(66);
                }
            };
            let name = std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.clone());
            let r = scan_bytes(&bytes, &name);
            let (verdict, severity) = match r.verdict {
                Verdict::ConfirmedMalware => (
                    "malicious",
                    r.severity
                        .map(|s| s.as_str().to_string())
                        .unwrap_or_else(|| "high".to_string()),
                ),
                Verdict::HighSuspicion => ("suspicious", "high".to_string()),
                Verdict::MediumSuspicion => ("suspicious", "medium".to_string()),
                Verdict::LowAnomaly => ("suspicious", "low".to_string()),
                Verdict::Clean | Verdict::Unknown => ("clean", String::new()),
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
            println!(
                "{{\"verdict\":\"{}\",\"name\":\"{}\",\"severity\":\"{}\",\"detail\":\"{}\"}}",
                verdict,
                json_escape(r.threat_name.as_deref().unwrap_or("")),
                json_escape(&severity),
                json_escape(&detail)
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: nova-clean-engine version | scan-file <path>");
            ExitCode::from(64)
        }
    }
}

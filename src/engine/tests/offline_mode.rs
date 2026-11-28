//! OFFLINE-FIRST verification (owner priority, 2026-11-28):
//! 1. Structural: the engine crate's scan path contains no networking code
//!    at all — this test reads the crate sources and fails if any network
//!    API appears. Detection cannot depend on a connection that may not exist.
//! 2. Functional: the full local corpus (signatures from a local DB file,
//!    heuristics, archives, scripts) detects with zero network involvement.
use novaclean_engine::scanner::{scan_bytes_with_db, Verdict};
use novaclean_engine::signatures::SignatureDb;

#[test]
fn engine_sources_contain_no_networking() {
    let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders = Vec::new();
    for entry in std::fs::read_dir(&src_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().map(|e| e == "rs").unwrap_or(false) {
            let text = std::fs::read_to_string(&path).unwrap();
            for needle in [
                "TcpStream",
                "UdpSocket",
                "TcpListener",
                "reqwest",
                "curl",
                "hyper",
                "std::net",
            ] {
                if text.contains(needle) {
                    offenders.push(format!("{} contains {needle}", path.display()));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "networking found in engine: {offenders:?}"
    );
}

#[test]
fn offline_corpus_detects_from_local_db_only() {
    // A local signature DB file is the ONLY input — no cloud, no feed.
    let (db, errors) = SignatureDb::load(
        "version offline-test\n\
         hash ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad critical Trojan Offline.Abc\n\
         pattern OFF.001 high - Test OfflinePattern hex:4d5a9000deadbeef\n",
    );
    assert!(errors.is_empty());
    assert_eq!(
        scan_bytes_with_db(b"abc", "a.bin", &db, 0).verdict,
        Verdict::ConfirmedMalware
    );
    let mut pat = b"MZ\x90\x00".to_vec();
    pat.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        scan_bytes_with_db(&pat, "b.bin", &db, 0).verdict,
        Verdict::ConfirmedMalware
    );
    // Heuristics also run fully offline.
    let r = scan_bytes_with_db(b"vssadmin delete shadows /all", "evil.bat", &db, 0);
    assert!(r.heuristic.score >= 35);
    // Clean files stay clean offline.
    assert_eq!(
        scan_bytes_with_db(b"ordinary quarterly report text", "r.txt", &db, 0).verdict,
        Verdict::Clean
    );
}

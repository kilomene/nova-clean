//! P1-022 / P1-026 regression tests: an archive whose contents were not
//! fully inspected must return the distinct `Verdict::Partial` outcome —
//! never `Clean` — and expired signature rules must not match when the
//! scan runs with the real current unix day.

use novaclean_engine::scanner::{scan_bytes_with_db, today_unix_day};
use novaclean_engine::signatures::SignatureDb;
use novaclean_engine::{scan_bytes, Verdict};

/// Build a stored/deflate ZIP in memory. Each entry is
/// (name, general-purpose flags, method, data).
fn make_zip(entries: &[(&str, u16, u16, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    for (name, flags, method, data) in entries {
        v.extend_from_slice(&0x04034b50u32.to_le_bytes());
        v.extend_from_slice(&20u16.to_le_bytes()); // version
        v.extend_from_slice(&flags.to_le_bytes());
        v.extend_from_slice(&method.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // time
        v.extend_from_slice(&0u16.to_le_bytes()); // date
        v.extend_from_slice(&novaclean_engine::hash::crc32(data).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // extra len
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(data);
    }
    v.extend_from_slice(&0x06054b50u32.to_le_bytes());
    v.extend_from_slice(&[0u8; 18]);
    v
}

#[test]
fn encrypted_entry_zip_is_partial_never_clean() {
    // General-purpose flag bit 0 set = encrypted entry; the payload bytes
    // are ciphertext and cannot be inspected.
    let z = make_zip(&[("secret.bin", 0x0001, 0, b"\x9f\x3a\xc1\x07ciphertext")]);
    let r = scan_bytes(&z, "encrypted.zip");
    assert_eq!(r.verdict, Verdict::Partial, "{r:?}");
    let a = r.archive.expect("archive summary");
    assert!(a.entries_unscanned > 0, "{a:?}");
}

#[test]
fn unsupported_compression_entry_zip_is_partial_never_clean() {
    // Method 99 is not decoded by the extractor.
    let z = make_zip(&[("packed.bin", 0, 99, b"some packed bytes")]);
    let r = scan_bytes(&z, "unsupported.zip");
    assert_eq!(r.verdict, Verdict::Partial, "{r:?}");
    let a = r.archive.expect("archive summary");
    assert!(a.entries_unscanned > 0, "{a:?}");
}

#[test]
fn zip_nested_past_depth_cap_is_partial_never_clean() {
    // Default archive depth cap is 3: wrap a plain file in 5 layers of ZIP.
    // The innermost layers are suppressed by the cap, so coverage is
    // incomplete at every level above them.
    let mut payload = b"perfectly ordinary contents".to_vec();
    for i in 0..5 {
        let name = format!("layer{i}.zip");
        payload = make_zip(&[(name.as_str(), 0, 0, &payload)]);
    }
    let r = scan_bytes(&payload, "nested.zip");
    assert_eq!(r.verdict, Verdict::Partial, "{r:?}");
}

#[test]
fn clean_zip_still_clean() {
    // Guard against over-correction: a fully-scanned clean archive stays
    // Clean (the smoke fixture's plain files rely on honest clean results).
    let z = make_zip(&[("notes.txt", 0, 0, b"just some notes")]);
    let r = scan_bytes(&z, "notes.zip");
    assert_eq!(r.verdict, Verdict::Clean, "{r:?}");
}

#[test]
fn expired_rule_does_not_match_via_real_day_path() {
    // Rule expires on unix day 1 (1970-01-02) — long past. Via the real-day
    // path (the day the service binary now supplies) it must NOT match;
    // with an injected day within its lifetime it DOES match, proving the
    // rule itself is well-formed and only expiry suppresses it (P1-026).
    let (db, errors) = SignatureDb::load("pattern EXP.001 low 1 Test ExpiredRule hex:585858\n");
    assert!(errors.is_empty(), "{errors:?}");
    assert!(
        today_unix_day() > 1,
        "test assumes the real day is past day 1"
    );

    let via_real_day = scan_bytes_with_db(b"XXX", "x.bin", &db, today_unix_day());
    assert_ne!(
        via_real_day.verdict,
        Verdict::ConfirmedMalware,
        "{via_real_day:?}"
    );
    assert!(via_real_day.threat_name.is_none());

    let via_injected_day = scan_bytes_with_db(b"XXX", "x.bin", &db, 1);
    assert_eq!(via_injected_day.verdict, Verdict::ConfirmedMalware);
    assert_eq!(via_injected_day.threat_name.as_deref(), Some("ExpiredRule"));
}

#[test]
fn zip_past_entry_cap_is_partial_and_counts_the_remainder() {
    // Phase 2 §4 regression: a ZIP with more entries than the extraction
    // cap (4096) must report the un-enumerated remainder as unscanned and
    // return Partial — before the fix, the remainder vanished from the
    // accounting and the file came back Clean on partial inspection.
    let names: Vec<String> = (0..5000).map(|i| format!("entry-{i}.txt")).collect();
    let mut v = Vec::new();
    for name in &names {
        let data = b"x";
        v.extend_from_slice(&0x04034b50u32.to_le_bytes());
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // flags
        v.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&novaclean_engine::hash::crc32(data).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(data);
    }
    // End Of Central Directory with the true total entry count.
    v.extend_from_slice(&0x06054b50u32.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&(names.len() as u16).to_le_bytes());
    v.extend_from_slice(&(names.len() as u16).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());

    let r = scan_bytes(&v, "many-entries.zip");
    assert_eq!(r.verdict, Verdict::Partial, "{r:?}");
    let a = r.archive.expect("archive summary");
    assert_eq!(a.entries_extracted, 4096, "{a:?}");
    assert_eq!(a.entries_unscanned, 5000 - 4096, "{a:?}");
}

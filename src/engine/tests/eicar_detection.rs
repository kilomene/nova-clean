use novaclean_engine::{scan_bytes, signatures, Verdict};
#[test]
fn eicar_test_file_is_detected() {
    let r = scan_bytes(signatures::EICAR_PATTERN, "eicar.com.txt");
    assert_eq!(r.verdict, Verdict::ConfirmedMalware);
    assert_eq!(r.threat_name.as_deref(), Some("EICAR-Test-File"));
}
#[test]
fn clean_text_is_clean() {
    let r = scan_bytes(b"quarterly notes, nothing suspicious", "notes.txt");
    assert_eq!(r.verdict, Verdict::Clean);
}

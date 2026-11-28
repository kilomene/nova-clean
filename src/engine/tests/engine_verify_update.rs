//! The service-facing engine binary's `verify-update` subcommand — the
//! path the Windows service's Updates screen uses to REALLY verify a
//! signed update manifest (HMAC) instead of trusting one.
//!
//! Fixtures are synthetic: a test key and a manifest signed in-test with
//! the library's own `sign_manifest_body`.

use novaclean_engine::updates::sign_manifest_body;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const KEY: &[u8] = b"engine-verify-update-test-key";

fn body() -> String {
    // file hash: 64 hex chars (content hash of the fictional payload).
    let hash = "a".repeat(64);
    format!(
        "novaclean-update 1\nversion 2026.11.28\ncounter 7\nexpires_unix_day 999999\nfile definitions/signatures.txt {hash} 123\n"
    )
}

fn write(dir: &std::path::Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    let mut f = std::fs::File::create(&p).unwrap();
    f.write_all(bytes).unwrap();
    p
}

fn run_verify(manifest: &PathBuf, key: &PathBuf) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nova-clean-engine"))
        .arg("verify-update")
        .arg(manifest)
        .arg(key)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .expect("run engine binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
    )
}

#[test]
fn verify_update_accepts_valid_and_rejects_tampered() {
    let dir = std::env::temp_dir().join(format!("nc-verify-update-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = write(&dir, "update-key.bin", KEY);

    // Valid signed manifest -> valid, exit 0.
    let signed = sign_manifest_body(&body(), KEY);
    let good = write(&dir, "manifest.txt", signed.as_bytes());
    let (ok, stdout) = run_verify(&good, &key_path);
    assert!(ok, "valid manifest must exit 0, got: {stdout}");
    assert_eq!(stdout, "update_manifest=valid");

    // Tampered after signing (version bumped) -> invalid, exit non-zero.
    let tampered = signed.replace("version 2026.11.28", "version 2026.12.01");
    let bad = write(&dir, "manifest-tampered.txt", tampered.as_bytes());
    let (ok, stdout) = run_verify(&bad, &key_path);
    assert!(!ok, "tampered manifest must exit non-zero");
    assert!(
        stdout.starts_with("update_manifest=invalid"),
        "unexpected output: {stdout}"
    );

    // Wrong key -> invalid.
    let wrong_key = write(&dir, "wrong-key.bin", b"not-the-key");
    let (ok, _) = run_verify(&good, &wrong_key);
    assert!(!ok, "wrong key must not verify");

    std::fs::remove_dir_all(&dir).ok();
}

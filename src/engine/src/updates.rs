//! Secure update verification + atomic apply (Phase 7).
//!
//! Manifest format (UTF-8 text):
//!   novaclean-update 1
//!   version <version-string>
//!   counter <monotonic u64>
//!   expires_unix_day <u64>
//!   file <relative-path> <sha256-hex> <size>
//!   ...
//!   signature <hex HMAC-SHA256 over every preceding line, LF-joined>
//!
//! Verification: HMAC-SHA256 with the release verification key supplied by
//! the caller (read from a protected key file by the service — NEVER embedded
//! in this crate and never in the repository), expiry check, and a monotonic
//! counter: a manifest whose counter is not greater than the last applied
//! counter is rejected (rollback protection).
//!
//! HONEST LIMITATION: HMAC is a symmetric construction — a verifier holds the
//! same secret as the signer, so a leaked app binary copy could expose it.
//! This is the strongest signature scheme implementable and *provable* in
//! std-only Rust within this build; the production release process documents
//! migration to an asymmetric scheme (Ed25519) before public distribution
//! (see docs/RELEASE_PROCESS.md). Test keys exist only in tests.
//!
//! Apply is journal-based and atomic per file (write-temp-then-rename), with
//! a backup of every replaced file; `recover()` rolls back an interrupted
//! apply. Fetching updates over the network is the service's job and is out
//! of scope for the engine — the engine only verifies and applies staged
//! files, which keeps the whole pipeline testable offline.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::archive::validate_entry_path;
use crate::hash::{ct_eq, hmac_sha256, sha256_hex, to_hex};

#[derive(Debug, Clone)]
pub struct UpdateManifest {
    pub version: String,
    pub counter: u64,
    pub expires_unix_day: u64,
    pub files: BTreeMap<String, (String, u64)>, // relpath -> (sha256, size)
    pub signature: String,
    /// The exact signed content (all lines before `signature`).
    pub signed_content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    BadFormat(String),
    BadSignature,
    Expired,
    Rollback {
        manifest_counter: u64,
        applied_counter: u64,
    },
    StagedFileMissing(String),
    StagedHashMismatch(String),
    UnsafePath(String),
    Io(String),
}
impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for UpdateError {}

pub fn parse_manifest(text: &str) -> Result<UpdateManifest, UpdateError> {
    let bad = |m: &str| UpdateError::BadFormat(m.into());
    let mut version = None;
    let mut counter = None;
    let mut expires = None;
    let mut files = BTreeMap::new();
    let mut signature = None;
    let mut signed_lines: Vec<&str> = Vec::new();
    let mut first = true;
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        if let Some(sig) = line.strip_prefix("signature ") {
            signature = Some(sig.trim().to_string());
            break;
        }
        signed_lines.push(line);
        if first {
            if line != "novaclean-update 1" {
                return Err(bad("bad magic line"));
            }
            first = false;
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.first().copied() {
            Some("version") if parts.len() == 2 => version = Some(parts[1].to_string()),
            Some("counter") if parts.len() == 2 => counter = parts[1].parse().ok(),
            Some("expires_unix_day") if parts.len() == 2 => expires = parts[1].parse().ok(),
            Some("file") if parts.len() == 4 => {
                let path = parts[1];
                if !validate_entry_path(path) {
                    return Err(UpdateError::UnsafePath(path.into()));
                }
                if parts[2].len() != 64 {
                    return Err(bad("file hash must be 64 hex"));
                }
                let size: u64 = parts[3].parse().map_err(|_| bad("bad file size"))?;
                files.insert(path.to_string(), (parts[2].to_ascii_lowercase(), size));
            }
            _ => return Err(bad("unrecognised line")),
        }
    }
    Ok(UpdateManifest {
        version: version.ok_or_else(|| bad("missing version"))?,
        counter: counter.ok_or_else(|| bad("missing counter"))?,
        expires_unix_day: expires.ok_or_else(|| bad("missing expiry"))?,
        files,
        signature: signature.ok_or_else(|| bad("missing signature"))?,
        signed_content: signed_lines.join("\n"),
    })
}

/// Build the signature for a manifest body (used by the release tooling and
/// by tests; the signing key never ships with the product).
pub fn sign_manifest_body(body_without_signature: &str, key: &[u8]) -> String {
    let body = body_without_signature.trim_end_matches('\n');
    format!(
        "{body}\nsignature {}\n",
        to_hex(&hmac_sha256(key, body.as_bytes()))
    )
}

pub fn verify_manifest(
    m: &UpdateManifest,
    key: &[u8],
    today_unix_day: u64,
) -> Result<(), UpdateError> {
    if today_unix_day > m.expires_unix_day {
        return Err(UpdateError::Expired);
    }
    let expected = to_hex(&hmac_sha256(key, m.signed_content.as_bytes()));
    if !ct_eq(expected.as_bytes(), m.signature.as_bytes()) {
        return Err(UpdateError::BadSignature);
    }
    Ok(())
}

fn state_path(app_dir: &Path) -> PathBuf {
    app_dir.join("update-state.txt")
}
fn journal_path(app_dir: &Path) -> PathBuf {
    app_dir.join("update-journal.log")
}

pub fn applied_counter(app_dir: &Path) -> u64 {
    std::fs::read_to_string(state_path(app_dir))
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("counter "))
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0)
}

fn write_state(app_dir: &Path, m: &UpdateManifest) -> Result<(), UpdateError> {
    let tmp = app_dir.join("update-state.txt.tmp");
    std::fs::write(
        &tmp,
        format!("counter {}\nversion {}\n", m.counter, m.version),
    )
    .map_err(|e| UpdateError::Io(e.to_string()))?;
    std::fs::rename(&tmp, state_path(app_dir)).map_err(|e| UpdateError::Io(e.to_string()))
}

fn journal(app_dir: &Path, line: &str) -> Result<(), UpdateError> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path(app_dir))
        .map_err(|e| UpdateError::Io(e.to_string()))?;
    writeln!(f, "{line}").map_err(|e| UpdateError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| UpdateError::Io(e.to_string()))
}

/// Verify + apply staged files (in `staging_dir`, laid out by relative path)
/// into `app_dir`. Refuses on any verification failure before touching a file.
pub fn apply_update(
    app_dir: &Path,
    staging_dir: &Path,
    manifest_text: &str,
    key: &[u8],
    today_unix_day: u64,
) -> Result<String, UpdateError> {
    let m = parse_manifest(manifest_text)?;
    verify_manifest(&m, key, today_unix_day)?;
    let applied = applied_counter(app_dir);
    if m.counter <= applied {
        return Err(UpdateError::Rollback {
            manifest_counter: m.counter,
            applied_counter: applied,
        });
    }
    // Verify every staged file BEFORE applying anything.
    for (rel, (sha, size)) in &m.files {
        let staged = staging_dir.join(rel);
        let bytes =
            std::fs::read(&staged).map_err(|_| UpdateError::StagedFileMissing(rel.clone()))?;
        if bytes.len() as u64 != *size || &sha256_hex(&bytes) != sha {
            return Err(UpdateError::StagedHashMismatch(rel.clone()));
        }
    }
    std::fs::create_dir_all(app_dir).map_err(|e| UpdateError::Io(e.to_string()))?;
    let backup_dir = app_dir.join("update-backup").join(m.counter.to_string());
    std::fs::create_dir_all(&backup_dir).map_err(|e| UpdateError::Io(e.to_string()))?;
    journal(app_dir, &format!("BEGIN {}", m.counter))?;
    for rel in m.files.keys() {
        let target = app_dir.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| UpdateError::Io(e.to_string()))?;
        }
        if target.exists() {
            let backup = backup_dir.join(rel);
            if let Some(parent) = backup.parent() {
                std::fs::create_dir_all(parent).map_err(|e| UpdateError::Io(e.to_string()))?;
            }
            std::fs::copy(&target, &backup).map_err(|e| UpdateError::Io(e.to_string()))?;
        }
        journal(app_dir, &format!("FILE {rel}"))?;
        let tmp = target.with_extension("ncupdate");
        std::fs::copy(staging_dir.join(rel), &tmp).map_err(|e| UpdateError::Io(e.to_string()))?;
        std::fs::rename(&tmp, &target).map_err(|e| UpdateError::Io(e.to_string()))?;
    }
    write_state(app_dir, &m)?;
    journal(app_dir, &format!("COMMIT {}", m.counter))?;
    Ok(m.version.clone())
}

/// Roll back the newest interrupted apply (BEGIN without COMMIT): restore
/// backups for every FILE line of that apply; files that did not exist
/// before are removed. Returns true when a rollback happened.
pub fn recover_interrupted(app_dir: &Path) -> Result<bool, UpdateError> {
    let text = match std::fs::read_to_string(journal_path(app_dir)) {
        Ok(t) => t,
        Err(_) => return Ok(false),
    };
    let mut open_counter: Option<u64> = None;
    let mut open_files: Vec<String> = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.first().copied() {
            Some("BEGIN") if parts.len() == 2 => {
                open_counter = parts[1].parse().ok();
                open_files.clear();
            }
            Some("FILE") if parts.len() == 2 => open_files.push(parts[1].to_string()),
            Some("COMMIT") => {
                open_counter = None;
                open_files.clear();
            }
            _ => {}
        }
    }
    let counter = match open_counter {
        Some(c) => c,
        None => return Ok(false),
    };
    let backup_dir = app_dir.join("update-backup").join(counter.to_string());
    for rel in &open_files {
        let target = app_dir.join(rel);
        let backup = backup_dir.join(rel);
        if backup.exists() {
            if let Some(parent) = target.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::copy(&backup, &target).map_err(|e| UpdateError::Io(e.to_string()))?;
        } else if target.exists() {
            std::fs::remove_file(&target).map_err(|e| UpdateError::Io(e.to_string()))?;
        }
    }
    journal(app_dir, &format!("COMMIT {counter} (recovered-rollback)"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"TEST-ONLY-KEY-not-a-production-secret";

    fn manifest_for(files: &[(&str, &str)], counter: u64) -> String {
        // files: (relpath, content)
        let mut body = format!(
            "novaclean-update 1\nversion 2026.11.{counter}\ncounter {counter}\nexpires_unix_day 30000\n"
        );
        for (rel, content) in files {
            body.push_str(&format!(
                "file {rel} {} {}\n",
                sha256_hex(content.as_bytes()),
                content.len()
            ));
        }
        sign_manifest_body(&body, KEY)
    }

    fn dirs(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("nc-upd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let app = base.join("app");
        let staging = base.join("staging");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        (app, staging)
    }

    #[test]
    fn valid_update_applies() {
        let (app, staging) = dirs("ok");
        std::fs::write(app.join("engine.bin"), b"old-engine").unwrap();
        std::fs::write(staging.join("engine.bin"), b"new-engine-v2").unwrap();
        std::fs::write(staging.join("sigs.db"), b"sig-data").unwrap();
        let m = manifest_for(
            &[("engine.bin", "new-engine-v2"), ("sigs.db", "sig-data")],
            5,
        );
        let v = apply_update(&app, &staging, &m, KEY, 100).unwrap();
        assert_eq!(v, "2026.11.5");
        assert_eq!(
            std::fs::read(app.join("engine.bin")).unwrap(),
            b"new-engine-v2"
        );
        assert_eq!(applied_counter(&app), 5);
        // Backup of the old file exists.
        assert_eq!(
            std::fs::read(app.join("update-backup/5/engine.bin")).unwrap(),
            b"old-engine"
        );
    }

    #[test]
    fn tampered_manifest_rejected() {
        let (app, staging) = dirs("tamper");
        std::fs::write(staging.join("a.bin"), b"data").unwrap();
        let m = manifest_for(&[("a.bin", "data")], 1);
        let tampered = m.replace("2026.11.1", "2026.11.9");
        assert_eq!(
            apply_update(&app, &staging, &tampered, KEY, 100),
            Err(UpdateError::BadSignature)
        );
        // Wrong key also rejected.
        assert_eq!(
            apply_update(&app, &staging, &m, b"other-key", 100),
            Err(UpdateError::BadSignature)
        );
    }

    #[test]
    fn tampered_staged_file_rejected_before_any_write() {
        let (app, staging) = dirs("staged");
        std::fs::write(app.join("a.bin"), b"original").unwrap();
        std::fs::write(staging.join("a.bin"), b"evil-swap").unwrap();
        let m = manifest_for(&[("a.bin", "expected-content")], 1);
        assert!(matches!(
            apply_update(&app, &staging, &m, KEY, 100),
            Err(UpdateError::StagedHashMismatch(_))
        ));
        assert_eq!(std::fs::read(app.join("a.bin")).unwrap(), b"original");
    }

    #[test]
    fn expired_and_rollback_rejected() {
        let (app, staging) = dirs("expiry");
        std::fs::write(staging.join("a.bin"), b"data").unwrap();
        let m = manifest_for(&[("a.bin", "data")], 3);
        assert_eq!(
            apply_update(&app, &staging, &m, KEY, 30001),
            Err(UpdateError::Expired)
        );
        apply_update(&app, &staging, &m, KEY, 100).unwrap();
        // Same counter again = rollback attempt.
        assert!(matches!(
            apply_update(&app, &staging, &m, KEY, 100),
            Err(UpdateError::Rollback { .. })
        ));
    }

    #[test]
    fn interrupted_apply_rolls_back() {
        let (app, staging) = dirs("interrupt");
        std::fs::write(app.join("a.bin"), b"stable").unwrap();
        std::fs::write(staging.join("a.bin"), b"half-applied").unwrap();
        let m = manifest_for(&[("a.bin", "half-applied")], 7);
        // Simulate a crash mid-apply: journal BEGIN + FILE, backup taken,
        // target replaced, no COMMIT, no state write.
        std::fs::create_dir_all(app.join("update-backup/7")).unwrap();
        std::fs::copy(app.join("a.bin"), app.join("update-backup/7/a.bin")).unwrap();
        journal(&app, "BEGIN 7").unwrap();
        journal(&app, "FILE a.bin").unwrap();
        std::fs::write(app.join("a.bin"), b"half-applied").unwrap();
        let _ = m;
        assert!(recover_interrupted(&app).unwrap());
        assert_eq!(std::fs::read(app.join("a.bin")).unwrap(), b"stable");
        assert!(
            !recover_interrupted(&app).unwrap(),
            "second recover is a no-op"
        );
    }

    #[test]
    fn unsafe_path_in_manifest_rejected() {
        let body = "novaclean-update 1\nversion 1\ncounter 1\nexpires_unix_day 30000\nfile ../evil.bin 0000000000000000000000000000000000000000000000000000000000000000 4\n";
        let m = sign_manifest_body(body, KEY);
        let (app, staging) = dirs("unsafe");
        assert!(matches!(
            apply_update(&app, &staging, &m, KEY, 100),
            Err(UpdateError::UnsafePath(_))
        ));
    }
}

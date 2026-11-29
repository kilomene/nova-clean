//! Secure quarantine (Phase 3).
//!
//! A quarantined file is transformed so it cannot execute (XOR keystream
//! derived from its own SHA-256), stored under a protected directory, and
//! tracked by a metadata record carrying:
//!   * SHA-256 of the original bytes and of the stored bytes
//!   * an HMAC-SHA256 integrity tag over the record, keyed by a per-install
//!     key file — tampering with a record or a stored file is detected on
//!     every list/restore (integrity is re-verified, never assumed)
//!
//! Operations are journaled (BEGIN/COMMIT) and write-then-rename atomic, and
//! `recover()` reconciles interrupted operations at startup. Restore requires
//! integrity verification and an explicit call; it never overwrites an
//! existing file unless the caller passes overwrite = true. Permanent delete
//! overwrites the stored bytes before unlinking.
//!
//! Windows ACL hardening of the quarantine directory is applied by the
//! Windows service layer; on Unix this module sets 0700/0600 permissions.

use std::path::{Path, PathBuf};

use crate::hash::{ct_eq, hmac_sha256, sha256_hex, to_hex, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Integrity {
    Ok,
    RecordTampered,
    StoredFileMissing,
    StoredFileTampered,
}

#[derive(Debug, Clone)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub stored_name: String,
    pub sha256_original: String,
    pub sha256_stored: String,
    pub size_original: u64,
    pub threat_name: String,
    pub detection_method: String,
    pub quarantined_unix: u64,
    pub tag: String,
}

#[derive(Debug)]
pub enum QuarantineError {
    Io(std::io::Error),
    NotFound(String),
    IntegrityFailed(Integrity),
    DestinationExists(String),
    BadRecord(String),
}
impl std::fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for QuarantineError {}
impl From<std::io::Error> for QuarantineError {
    fn from(e: std::io::Error) -> Self {
        QuarantineError::Io(e)
    }
}

pub type QResult<T> = Result<T, QuarantineError>;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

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

/// Minimal field extractor for our own flat JSON records.
fn json_get_str(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let at = text.find(&needle)?;
    let rest = &text[at + needle.len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(n) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(n) {
                            out.push(ch);
                        }
                    }
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}
fn json_get_u64(text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let at = text.find(&needle)?;
    let rest = &text[at + needle.len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

fn set_restrictive(path: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, is_dir); // Windows ACLs are set by the service layer.
    }
}

fn load_or_create_key(dir: &Path) -> QResult<Vec<u8>> {
    let key_path = dir.join("quarantine.key");
    if let Ok(existing) = std::fs::read(&key_path) {
        if existing.len() >= 16 {
            return Ok(existing);
        }
    }
    // Per-install key: OS randomness where available; otherwise a
    // time/pid-seeded digest (documented fallback, never a constant).
    let mut seed = Vec::new();
    #[cfg(unix)]
    {
        // Read exactly 32 bytes — /dev/urandom never EOFs, so an unbounded
        // read would never return.
        use std::io::Read;
        if let Ok(f) = std::fs::File::open("/dev/urandom") {
            let mut buf = vec![0u8; 32];
            if f.take(32).read_exact(&mut buf).is_ok() {
                seed = buf;
            }
        }
    }
    if seed.len() < 32 {
        let mut material =
            format!("nc-key-{}-{}-{:?}", now_nanos(), std::process::id(), dir).into_bytes();
        let digest = Sha256::digest(&material);
        material.extend_from_slice(&digest);
        seed = material;
    }
    let key = Sha256::digest(&seed).to_vec();
    std::fs::write(&key_path, &key)?;
    set_restrictive(&key_path, false);
    Ok(key)
}

/// XOR keystream: block i = SHA256(original_sha256_bytes || i as u64 BE).
fn transform(data: &[u8], original_sha_hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut block_idx: u64 = 0;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut h = Sha256::new();
        h.update(original_sha_hex.as_bytes());
        h.update(&block_idx.to_be_bytes());
        let ks = h.finalize();
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            out.push(data[offset + i] ^ ks[i]);
        }
        offset += take;
        block_idx += 1;
    }
    out
}

pub struct QuarantineStore {
    dir: PathBuf,
    key: Vec<u8>,
}

impl QuarantineStore {
    pub fn open(dir: &Path) -> QResult<Self> {
        std::fs::create_dir_all(dir)?;
        set_restrictive(dir, true);
        let records = dir.join("records");
        std::fs::create_dir_all(&records)?;
        set_restrictive(&records, true);
        let files = dir.join("files");
        std::fs::create_dir_all(&files)?;
        set_restrictive(&files, true);
        let key = load_or_create_key(dir)?;
        let store = Self {
            dir: dir.to_path_buf(),
            key,
        };
        store.recover()?;
        Ok(store)
    }

    fn records_dir(&self) -> PathBuf {
        self.dir.join("records")
    }
    fn files_dir(&self) -> PathBuf {
        self.dir.join("files")
    }
    fn journal_path(&self) -> PathBuf {
        self.dir.join("journal.log")
    }
    fn journal(&self, line: &str) -> QResult<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.journal_path())?;
        writeln!(f, "{line}")?;
        f.sync_all()?;
        Ok(())
    }

    fn tag_for(&self, r: &QuarantineRecord) -> String {
        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            r.id,
            r.original_path,
            r.stored_name,
            r.sha256_original,
            r.sha256_stored,
            r.size_original,
            r.threat_name,
            r.quarantined_unix
        );
        to_hex(&hmac_sha256(&self.key, canonical.as_bytes()))
    }

    fn record_json(&self, r: &QuarantineRecord) -> String {
        format!(
            "{{\"id\":\"{}\",\"original_path\":\"{}\",\"stored_name\":\"{}\",\"sha256_original\":\"{}\",\"sha256_stored\":\"{}\",\"size_original\":{},\"threat_name\":\"{}\",\"detection_method\":\"{}\",\"quarantined_unix\":{},\"tag\":\"{}\"}}",
            json_escape(&r.id),
            json_escape(&r.original_path),
            json_escape(&r.stored_name),
            r.sha256_original,
            r.sha256_stored,
            r.size_original,
            json_escape(&r.threat_name),
            json_escape(&r.detection_method),
            r.quarantined_unix,
            r.tag
        )
    }

    fn parse_record(text: &str) -> QResult<QuarantineRecord> {
        let bad = || QuarantineError::BadRecord("missing field".into());
        Ok(QuarantineRecord {
            id: json_get_str(text, "id").ok_or_else(bad)?,
            original_path: json_get_str(text, "original_path").ok_or_else(bad)?,
            stored_name: json_get_str(text, "stored_name").ok_or_else(bad)?,
            sha256_original: json_get_str(text, "sha256_original").ok_or_else(bad)?,
            sha256_stored: json_get_str(text, "sha256_stored").ok_or_else(bad)?,
            size_original: json_get_u64(text, "size_original").ok_or_else(bad)?,
            threat_name: json_get_str(text, "threat_name").ok_or_else(bad)?,
            detection_method: json_get_str(text, "detection_method").ok_or_else(bad)?,
            quarantined_unix: json_get_u64(text, "quarantined_unix").ok_or_else(bad)?,
            tag: json_get_str(text, "tag").ok_or_else(bad)?,
        })
    }

    fn write_record(&self, r: &QuarantineRecord) -> QResult<()> {
        let tmp = self.records_dir().join(format!("{}.json.tmp", r.id));
        let dst = self.records_dir().join(format!("{}.json", r.id));
        std::fs::write(&tmp, self.record_json(r))?;
        set_restrictive(&tmp, false);
        std::fs::rename(&tmp, &dst)?;
        Ok(())
    }

    fn read_record(&self, id: &str) -> QResult<QuarantineRecord> {
        let path = self.records_dir().join(format!("{id}.json"));
        let text = std::fs::read_to_string(&path)
            .map_err(|_| QuarantineError::NotFound(id.to_string()))?;
        Self::parse_record(&text)
    }

    /// Verify record tag + stored bytes. Called on every list and restore.
    pub fn verify(&self, r: &QuarantineRecord) -> Integrity {
        let expected = self.tag_for(r);
        if !ct_eq(expected.as_bytes(), r.tag.as_bytes()) {
            return Integrity::RecordTampered;
        }
        let stored = self.files_dir().join(&r.stored_name);
        match std::fs::read(&stored) {
            Err(_) => Integrity::StoredFileMissing,
            Ok(bytes) => {
                if sha256_hex(&bytes) != r.sha256_stored {
                    Integrity::StoredFileTampered
                } else {
                    Integrity::Ok
                }
            }
        }
    }

    /// Move a file into quarantine. The original is removed only after the
    /// transformed copy + record are durably written.
    pub fn quarantine_file(
        &self,
        source: &Path,
        threat_name: &str,
        detection_method: &str,
    ) -> QResult<QuarantineRecord> {
        let bytes = std::fs::read(source)?;
        let sha_original = sha256_hex(&bytes);
        let id = {
            let mut candidate;
            let mut salt = 0u64;
            loop {
                let seed = format!(
                    "{}|{}|{}|{}",
                    source.display(),
                    now_nanos(),
                    bytes.len(),
                    salt
                );
                candidate = sha256_hex(seed.as_bytes())[..16].to_string();
                if !self
                    .records_dir()
                    .join(format!("{candidate}.json"))
                    .exists()
                {
                    break;
                }
                salt += 1;
            }
            candidate
        };
        self.journal(&format!("BEGIN {id} quarantine"))?;
        let stored_name = format!("{id}.quar");
        let transformed = transform(&bytes, &sha_original);
        let sha_stored = sha256_hex(&transformed);
        let tmp = self.files_dir().join(format!("{stored_name}.tmp"));
        std::fs::write(&tmp, &transformed)?;
        set_restrictive(&tmp, false);
        std::fs::rename(&tmp, self.files_dir().join(&stored_name))?;
        let mut record = QuarantineRecord {
            id: id.clone(),
            original_path: source.display().to_string(),
            stored_name,
            sha256_original: sha_original,
            sha256_stored: sha_stored,
            size_original: bytes.len() as u64,
            threat_name: threat_name.to_string(),
            detection_method: detection_method.to_string(),
            quarantined_unix: now_unix(),
            tag: String::new(),
        };
        record.tag = self.tag_for(&record);
        self.write_record(&record)?;
        self.journal(&format!("COMMIT {id} quarantine"))?;
        std::fs::remove_file(source)?;
        Ok(record)
    }

    pub fn list(&self) -> QResult<Vec<(QuarantineRecord, Integrity)>> {
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(self.records_dir()) {
            Ok(r) => r,
            Err(_) => return Ok(out),
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(".json") {
                if let Ok(rec) = self.read_record(id) {
                    let integrity = self.verify(&rec);
                    out.push((rec, integrity));
                }
            }
        }
        out.sort_by_key(|x| x.0.quarantined_unix);
        Ok(out)
    }

    /// Restore after full integrity verification. Refuses to overwrite an
    /// existing destination unless `overwrite` is explicitly true.
    pub fn restore(&self, id: &str, overwrite: bool) -> QResult<PathBuf> {
        let record = self.read_record(id)?;
        match self.verify(&record) {
            Integrity::Ok => {}
            other => return Err(QuarantineError::IntegrityFailed(other)),
        }
        self.journal(&format!("BEGIN {id} restore"))?;
        let stored = std::fs::read(self.files_dir().join(&record.stored_name))?;
        let original = transform(&stored, &record.sha256_original);
        if sha256_hex(&original) != record.sha256_original {
            return Err(QuarantineError::IntegrityFailed(
                Integrity::StoredFileTampered,
            ));
        }
        let dest = PathBuf::from(&record.original_path);
        if dest.exists() && !overwrite {
            return Err(QuarantineError::DestinationExists(
                record.original_path.clone(),
            ));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = dest.with_extension("ncrestoring");
        std::fs::write(&tmp, &original)?;
        std::fs::rename(&tmp, &dest)?;
        std::fs::remove_file(self.files_dir().join(&record.stored_name))?;
        std::fs::remove_file(self.records_dir().join(format!("{id}.json")))?;
        self.journal(&format!("COMMIT {id} restore"))?;
        Ok(dest)
    }

    /// Permanent removal: overwrite stored bytes with zeros, sync, unlink.
    pub fn delete_permanent(&self, id: &str) -> QResult<()> {
        let record = self.read_record(id)?;
        self.journal(&format!("BEGIN {id} delete"))?;
        let stored_path = self.files_dir().join(&record.stored_name);
        if let Ok(meta) = std::fs::metadata(&stored_path) {
            let zeros = vec![0u8; meta.len() as usize];
            std::fs::write(&stored_path, &zeros)?;
            // Writable open: FlushFileBuffers/sync_all on a read-only
            // handle fails on Windows (see defdb.rs) — this flush is
            // best-effort by design, but it should actually happen.
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&stored_path) {
                let _ = f.sync_all();
            }
            std::fs::remove_file(&stored_path)?;
        }
        std::fs::remove_file(self.records_dir().join(format!("{id}.json")))?;
        self.journal(&format!("COMMIT {id} delete"))?;
        Ok(())
    }

    /// Reconcile journal BEGINs without COMMIT (crash/interruption):
    ///  - quarantine: if no record exists, the stored copy is partial → drop it.
    ///    If a record exists, the metadata write was the commit point → COMMIT it.
    ///  - restore/delete: conservative — leave state untouched, just close the
    ///    journal entry (a re-run of the operation is safe and explicit).
    pub fn recover(&self) -> QResult<()> {
        let journal = match std::fs::read_to_string(self.journal_path()) {
            Ok(j) => j,
            Err(_) => return Ok(()),
        };
        let mut open: Vec<(String, String)> = Vec::new();
        for line in journal.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 3 {
                match parts[0] {
                    "BEGIN" => open.push((parts[1].to_string(), parts[2].to_string())),
                    "COMMIT" => open.retain(|(id, op)| !(id == parts[1] && op == parts[2])),
                    _ => {}
                }
            }
        }
        for (id, op) in open {
            if op == "quarantine" {
                let record_exists = self.records_dir().join(format!("{id}.json")).exists();
                if record_exists {
                    self.journal(&format!("COMMIT {id} quarantine"))?;
                } else {
                    let partial = self.files_dir().join(format!("{id}.quar"));
                    if partial.exists() {
                        let _ = std::fs::remove_file(&partial);
                    }
                    let tmp = self.files_dir().join(format!("{id}.quar.tmp"));
                    if tmp.exists() {
                        let _ = std::fs::remove_file(&tmp);
                    }
                    self.journal(&format!("COMMIT {id} quarantine-recovered-drop"))?;
                }
            } else {
                self.journal(&format!("COMMIT {id} {op}-recovered-noop"))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nc-quar-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn roundtrip_quarantine_and_restore() {
        let base = store_dir("roundtrip");
        let store = QuarantineStore::open(&base.join("q")).unwrap();
        let victim = base.join("evil.exe");
        std::fs::write(&victim, b"MZ fake malware bytes 123").unwrap();
        let rec = store
            .quarantine_file(&victim, "Trojan.Test", "sha256-hash")
            .unwrap();
        assert!(!victim.exists(), "original must be moved");
        // Stored bytes must not equal the original (transformed).
        let stored = std::fs::read(base.join("q/files").join(&rec.stored_name)).unwrap();
        assert_ne!(stored, b"MZ fake malware bytes 123");
        assert_eq!(store.verify(&rec), Integrity::Ok);
        let restored = store.restore(&rec.id, false).unwrap();
        assert_eq!(
            std::fs::read(&restored).unwrap(),
            b"MZ fake malware bytes 123"
        );
        assert!(store.list().unwrap().is_empty());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn tampered_stored_file_detected_and_restore_refused() {
        let base = store_dir("tamper");
        let store = QuarantineStore::open(&base.join("q")).unwrap();
        let victim = base.join("evil2.exe");
        std::fs::write(&victim, b"payload-bytes").unwrap();
        let rec = store.quarantine_file(&victim, "T", "m").unwrap();
        let stored_path = base.join("q/files").join(&rec.stored_name);
        let mut bytes = std::fs::read(&stored_path).unwrap();
        bytes[0] ^= 0xFF;
        std::fs::write(&stored_path, &bytes).unwrap();
        let listed = store.list().unwrap();
        assert_eq!(listed[0].1, Integrity::StoredFileTampered);
        assert!(matches!(
            store.restore(&rec.id, false),
            Err(QuarantineError::IntegrityFailed(
                Integrity::StoredFileTampered
            ))
        ));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn tampered_record_detected() {
        let base = store_dir("rectamper");
        let store = QuarantineStore::open(&base.join("q")).unwrap();
        let victim = base.join("evil3.exe");
        std::fs::write(&victim, b"payload").unwrap();
        let rec = store.quarantine_file(&victim, "RealName", "m").unwrap();
        // Attacker edits the threat name in the record without the key.
        let rp = base.join("q/records").join(format!("{}.json", rec.id));
        let text = std::fs::read_to_string(&rp)
            .unwrap()
            .replace("RealName", "ForgedNam");
        std::fs::write(&rp, text).unwrap();
        let listed = store.list().unwrap();
        assert_eq!(listed[0].1, Integrity::RecordTampered);
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn restore_refuses_overwrite_by_default() {
        let base = store_dir("overwrite");
        let store = QuarantineStore::open(&base.join("q")).unwrap();
        let victim = base.join("f.exe");
        std::fs::write(&victim, b"orig").unwrap();
        let rec = store.quarantine_file(&victim, "T", "m").unwrap();
        std::fs::write(&victim, b"a new innocent file").unwrap();
        assert!(matches!(
            store.restore(&rec.id, false),
            Err(QuarantineError::DestinationExists(_))
        ));
        let p = store.restore(&rec.id, true).unwrap();
        assert_eq!(std::fs::read(p).unwrap(), b"orig");
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn delete_permanent_removes_everything() {
        let base = store_dir("delete");
        let store = QuarantineStore::open(&base.join("q")).unwrap();
        let victim = base.join("f.exe");
        std::fs::write(&victim, b"gone").unwrap();
        let rec = store.quarantine_file(&victim, "T", "m").unwrap();
        store.delete_permanent(&rec.id).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(!base.join("q/files").join(&rec.stored_name).exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn recovery_drops_partial_quarantine() {
        let base = store_dir("recover");
        let qdir = base.join("q");
        {
            let store = QuarantineStore::open(&qdir).unwrap();
            // Simulate a crash: BEGIN + partial stored file, no record.
            store.journal("BEGIN deadbeef12345678 quarantine").unwrap();
            std::fs::write(qdir.join("files/deadbeef12345678.quar"), b"partial").unwrap();
        }
        let store2 = QuarantineStore::open(&qdir).unwrap(); // recover() runs on open
        assert!(!qdir.join("files/deadbeef12345678.quar").exists());
        assert!(store2.list().unwrap().is_empty());
        std::fs::remove_dir_all(&base).ok();
    }
}

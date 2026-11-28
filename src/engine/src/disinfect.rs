//! Disinfect-or-delete engine (owner requirement E1).
//!
//! Standing rules, in order:
//!   1. ONLY a **confirmed** infection (signature hash/pattern match —
//!      verdict `ConfirmedMalware`) may enter this flow. A heuristic-only
//!      suspicion NEVER auto-deletes: it stays on the original rule —
//!      quarantine + owner confirmation (`FileOutcome::NotConfirmed`).
//!   2. For a confirmed file, disinfection is attempted first, on the
//!      in-memory bytes (the file on disk is untouched until a cleaned
//!      candidate exists and has been verified):
//!        * pattern excision — every byte range matched by a signature
//!          pattern rule is removed (appended / prepended / injected
//!          payload classes);
//!        * archive-entry removal — ZIP/TAR archives are rebuilt without
//!          the infected entries; GZIP content is excised and re-encoded.
//!
//!      A whole-file hash match has no clean substrate and is never
//!      "disinfected" — there is nothing underneath the malware.
//!   3. The candidate is **rescanned**. It is restored to the original
//!      location only when the rescan verdict is exactly `Clean`.
//!   4. If disinfection is impossible or the rescan still flags the file,
//!      the original is **secure-deleted** (overwrite, rename, unlink).
//!   5. Every step is journaled with before/after SHA-256 hashes. Working
//!      copies in the staging directory hold live payload bytes, so they
//!      are secure-deleted on every exit path.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::archive::{self, ArchiveLimits, EntryStatus};
use crate::hash;
use crate::scanner::{scan_bytes_with_db, Verdict};
use crate::signatures::{find_pattern, SignatureDb};

/// Append-only journal sink. The service backs this with a file; tests use
/// the in-memory implementation.
pub trait Journal {
    fn record(&mut self, entry: &str) -> Result<(), String>;
}

/// In-memory journal (tests, dry runs).
#[derive(Debug, Default)]
pub struct VecJournal(pub Vec<String>);

impl Journal for VecJournal {
    fn record(&mut self, entry: &str) -> Result<(), String> {
        self.0.push(entry.to_string());
        Ok(())
    }
}

/// File-backed journal: one line per record, flushed per record.
pub struct FileJournal {
    path: PathBuf,
}

impl FileJournal {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Journal for FileJournal {
    fn record(&mut self, entry: &str) -> Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("journal open: {e}"))?;
        writeln!(f, "{entry}").map_err(|e| format!("journal write: {e}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptOutcome {
    Cleaned {
        bytes: Vec<u8>,
        /// How the payload was removed (journal vocabulary).
        method: String,
        /// Byte ranges removed from the original (pattern excision only).
        removed_ranges: Vec<(usize, usize)>,
    },
    NotCleanable {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOutcome {
    /// Disinfected and restored to the original location; rescan was Clean.
    Disinfected {
        before_sha256: String,
        after_sha256: String,
    },
    /// Disinfection failed or the rescan still flagged the file: the
    /// original was secure-deleted.
    Deleted {
        before_sha256: String,
        reason: String,
    },
    /// NOT a confirmed infection. Nothing was deleted; the caller must
    /// quarantine and ask the owner (the standing rule).
    NotConfirmed { verdict: Verdict },
}

fn matching_pattern_ranges(bytes: &[u8], db: &SignatureDb, today: u64) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for rule in &db.pattern_rules {
        if let Some(exp) = rule.expires_unix_day {
            if today > exp {
                continue;
            }
        }
        if rule.pattern.is_empty() {
            continue;
        }
        let mut from = 0usize;
        while from + rule.pattern.len() <= bytes.len() {
            match find_pattern(&bytes[from..], &rule.pattern) {
                Some(off) => {
                    let start = from + off;
                    ranges.push((start, start + rule.pattern.len()));
                    from = start + rule.pattern.len();
                }
                None => break,
            }
        }
    }
    ranges.sort_unstable();
    // Merge overlapping/adjacent ranges.
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for r in ranges {
        if let Some(last) = merged.last_mut() {
            if r.0 <= last.1 {
                last.1 = last.1.max(r.1);
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

fn excise(bytes: &[u8], ranges: &[(usize, usize)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut cursor = 0usize;
    for &(start, end) in ranges {
        if start > cursor {
            out.extend_from_slice(&bytes[cursor..start]);
        }
        cursor = cursor.max(end);
    }
    if cursor < bytes.len() {
        out.extend_from_slice(&bytes[cursor..]);
    }
    out
}

/// Attempt disinfection of confirmed-infected bytes. Pure: no I/O, the
/// caller's file is never touched by an attempt.
pub fn attempt_disinfect(
    bytes: &[u8],
    file_name: &str,
    db: &SignatureDb,
    today: u64,
) -> AttemptOutcome {
    let digest = hash::sha256_hex(bytes);
    if db.match_hash(&digest).is_some() {
        return AttemptOutcome::NotCleanable {
            reason: "whole-file hash signature match: the file itself is the malware, no clean substrate exists".into(),
        };
    }

    // Archive classes first: entry-level attribution.
    let limits = ArchiveLimits::default();
    if let Some(rep) = archive::extract(bytes, &limits) {
        if rep.error.is_none()
            && rep
                .entries
                .iter()
                .all(|e| e.status == EntryStatus::Extracted)
        {
            let scanned: Vec<(usize, Verdict)> = rep
                .entries
                .iter()
                .enumerate()
                .map(|(i, e)| (i, scan_bytes_with_db(&e.data, &e.path, db, today).verdict))
                .collect();
            let infected: Vec<usize> = scanned
                .iter()
                .filter(|(_, v)| *v == Verdict::ConfirmedMalware)
                .map(|(i, _)| *i)
                .collect();
            if !infected.is_empty() {
                return disinfect_archive(
                    &rep.format,
                    &rep.entries,
                    &infected,
                    &scanned,
                    db,
                    today,
                );
            }
        } else if rep.format == "zip" || rep.format == "tar" || rep.format == "gzip" {
            // It IS an archive but not fully extractable: entry-level
            // disinfection cannot be done safely. Fall through to raw
            // excision; the rescan gate decides.
        }
    }

    // Pattern excision (appended / prepended / injected payload classes).
    let ranges = matching_pattern_ranges(bytes, db, today);
    if ranges.is_empty() {
        return AttemptOutcome::NotCleanable {
            reason: "no excisable signature-pattern ranges (detection is not pattern-based)".into(),
        };
    }
    let cleaned = excise(bytes, &ranges);
    let rescan = scan_bytes_with_db(&cleaned, file_name, db, today);
    if rescan.verdict == Verdict::Clean {
        AttemptOutcome::Cleaned {
            bytes: cleaned,
            method: "pattern-excision".into(),
            removed_ranges: ranges,
        }
    } else {
        AttemptOutcome::NotCleanable {
            reason: format!(
                "rescan after pattern excision still flags the file ({:?})",
                rescan.verdict
            ),
        }
    }
}

fn disinfect_archive(
    format: &str,
    entries: &[archive::ArchiveEntry],
    infected: &[usize],
    scanned: &[(usize, Verdict)],
    db: &SignatureDb,
    today: u64,
) -> AttemptOutcome {
    // Every kept entry must itself be exactly Clean, or the rebuilt
    // archive's rescan cannot be Clean.
    for (i, v) in scanned {
        if !infected.contains(i) && *v != Verdict::Clean {
            return AttemptOutcome::NotCleanable {
                reason: format!("archive entry {} is not clean ({v:?}) and is not confirmed-infected; refusing partial rebuild", entries[*i].path),
            };
        }
    }
    let kept: Vec<&archive::ArchiveEntry> = entries
        .iter()
        .enumerate()
        .filter(|(i, _)| !infected.contains(i))
        .map(|(_, e)| e)
        .collect();
    match format {
        "zip" => {
            let rebuilt = build_zip_stored(&kept);
            finish_archive(rebuilt, "archive-entry-removal:zip", db, today)
        }
        "tar" => {
            let rebuilt = build_tar(&kept);
            finish_archive(rebuilt, "archive-entry-removal:tar", db, today)
        }
        "gzip" => {
            // Single stream: disinfect the content, then re-encode.
            if entries.len() != 1 {
                return AttemptOutcome::NotCleanable {
                    reason: "gzip with unexpected entry count".into(),
                };
            }
            match attempt_disinfect(&entries[0].data, &entries[0].path, db, today) {
                AttemptOutcome::Cleaned { bytes, .. } => {
                    let rebuilt = build_gzip_stored(&bytes);
                    finish_archive(rebuilt, "gzip-content-disinfection", db, today)
                }
                AttemptOutcome::NotCleanable { reason } => AttemptOutcome::NotCleanable {
                    reason: format!("gzip content not disinfectable: {reason}"),
                },
            }
        }
        other => AttemptOutcome::NotCleanable {
            reason: format!("unsupported archive format for disinfection: {other}"),
        },
    }
}

fn finish_archive(rebuilt: Vec<u8>, method: &str, db: &SignatureDb, today: u64) -> AttemptOutcome {
    let rescan = scan_bytes_with_db(&rebuilt, "rebuilt", db, today);
    if rescan.verdict == Verdict::Clean {
        AttemptOutcome::Cleaned {
            bytes: rebuilt,
            method: method.into(),
            removed_ranges: Vec::new(),
        }
    } else {
        AttemptOutcome::NotCleanable {
            reason: format!(
                "rescan of rebuilt archive still flags it ({:?})",
                rescan.verdict
            ),
        }
    }
}

/// Minimal stored (method 0) ZIP with central directory — readable by any
/// standard tool and by this engine's own extractor.
fn build_zip_stored(entries: &[&archive::ArchiveEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for e in entries {
        let name = e.path.as_bytes();
        let crc = hash::crc32(&e.data);
        let local_offset = out.len() as u32;
        out.extend_from_slice(&0x04034b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name);
        out.extend_from_slice(&e.data);

        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_tar(entries: &[&archive::ArchiveEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        let mut hdr = vec![0u8; 512];
        let name = e.path.as_bytes();
        let n = name.len().min(100);
        hdr[..n].copy_from_slice(&name[..n]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", e.data.len()).as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        for b in &mut hdr[148..156] {
            *b = b' ';
        }
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        let cksum: u32 = hdr.iter().map(|&b| b as u32).sum();
        hdr[148..156].copy_from_slice(format!("{:06o}\0 ", cksum).as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&e.data);
        let pad = (512 - (e.data.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

/// GZIP member whose DEFLATE stream uses stored blocks (valid, if not
/// compact — correctness over size for a disinfected restore).
fn build_gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    let mut chunks = data.chunks(65535).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        out.push(if last { 1 } else { 0 });
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&hash::crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// Overwrite a file's bytes with zeros, rename it to a scratch name, then
/// unlink. Best-effort at the filesystem level (true media sanitisation is
/// an OS/SSD-firmware matter and is not claimed).
pub fn secure_delete(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::metadata(path) {
        if meta.is_file() {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                let len = meta.len();
                let zeros = vec![0u8; 8192];
                let mut written = 0u64;
                while written < len {
                    let n = ((len - written) as usize).min(zeros.len());
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    written += n as u64;
                }
                let _ = f.sync_all();
            }
        }
    }
    let scratch = path.with_file_name(format!(
        ".novaclean-purge-{}-{}",
        std::process::id(),
        path.file_name()
            .map(|n| n.to_string_lossy().len())
            .unwrap_or(0)
    ));
    let target = if fs::rename(path, &scratch).is_ok() {
        scratch
    } else {
        path.to_path_buf()
    };
    fs::remove_file(&target).map_err(|e| format!("secure delete unlink: {e}"))
}

/// The full disinfect-or-delete flow for one file on disk.
///
/// The original file is modified ONLY at the very end: replaced by a
/// verified-clean candidate, or secure-deleted. Staging copies hold live
/// payload bytes and are secure-deleted on every path.
pub fn remediate_confirmed_file(
    path: &Path,
    staging_dir: &Path,
    db: &SignatureDb,
    today: u64,
    journal: &mut dyn Journal,
) -> Result<FileOutcome, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let before_sha = hash::sha256_hex(&bytes);
    let scan = scan_bytes_with_db(&bytes, &file_name, db, today);
    if scan.verdict != Verdict::ConfirmedMalware {
        journal.record(&format!(
            "NOT-CONFIRMED path={} verdict={:?} sha256={} action=quarantine+owner-confirmation (never auto-delete)",
            path.display(),
            scan.verdict,
            before_sha
        ))?;
        return Ok(FileOutcome::NotConfirmed {
            verdict: scan.verdict,
        });
    }
    journal.record(&format!(
        "CONFIRMED path={} threat={} method={} sha256={}",
        path.display(),
        scan.threat_name.as_deref().unwrap_or("unknown"),
        scan.detection_method.as_deref().unwrap_or("unknown"),
        before_sha
    ))?;

    fs::create_dir_all(staging_dir).map_err(|e| format!("staging dir: {e}"))?;
    let work_copy = staging_dir.join("work.bin");
    fs::write(&work_copy, &bytes).map_err(|e| format!("working copy: {e}"))?;

    let outcome = attempt_disinfect(&bytes, &file_name, db, today);
    let result = match outcome {
        AttemptOutcome::Cleaned {
            bytes: cleaned,
            method,
            removed_ranges,
        } => {
            let after_sha = hash::sha256_hex(&cleaned);
            // Final verification of the exact bytes about to be restored.
            let verify = scan_bytes_with_db(&cleaned, &file_name, db, today);
            if verify.verdict != Verdict::Clean {
                let reason = format!(
                    "final verification of disinfected candidate failed ({:?})",
                    verify.verdict
                );
                journal.record(&format!(
                    "DELETE path={} sha256={} reason={}",
                    path.display(),
                    before_sha,
                    reason
                ))?;
                secure_delete(path)?;
                FileOutcome::Deleted {
                    before_sha256: before_sha.clone(),
                    reason,
                }
            } else {
                // Atomic-ish restore: write beside the original, rename over.
                let tmp = path.with_file_name(format!(".novaclean-restore-{}", std::process::id()));
                fs::write(&tmp, &cleaned).map_err(|e| format!("restore write: {e}"))?;
                if fs::rename(&tmp, path).is_err() {
                    // Platforms where rename cannot replace: write in place.
                    fs::write(path, &cleaned).map_err(|e| format!("restore in place: {e}"))?;
                    let _ = fs::remove_file(&tmp);
                }
                journal.record(&format!(
                    "DISINFECTED path={} method={} removed_ranges={:?} before_sha256={} after_sha256={} rescan=Clean restored=true",
                    path.display(),
                    method,
                    removed_ranges,
                    before_sha,
                    after_sha
                ))?;
                FileOutcome::Disinfected {
                    before_sha256: before_sha.clone(),
                    after_sha256: after_sha,
                }
            }
        }
        AttemptOutcome::NotCleanable { reason } => {
            journal.record(&format!(
                "DELETE path={} sha256={} reason=not-disinfectable: {}",
                path.display(),
                before_sha,
                reason
            ))?;
            secure_delete(path)?;
            FileOutcome::Deleted {
                before_sha256: before_sha.clone(),
                reason,
            }
        }
    };
    // The working copy holds live payload bytes: purge it on every path.
    let _ = secure_delete(&work_copy);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::EICAR_PATTERN;

    #[test]
    fn appended_payload_excised_and_rescans_clean() {
        let db = SignatureDb::builtin();
        let mut data = b"Dear team, the meeting moved to Friday. ".to_vec();
        data.extend_from_slice(EICAR_PATTERN);
        match attempt_disinfect(&data, "note.txt", &db, 0) {
            AttemptOutcome::Cleaned { bytes, method, .. } => {
                assert_eq!(method, "pattern-excision");
                assert_eq!(bytes, b"Dear team, the meeting moved to Friday. ");
            }
            other => panic!("expected Cleaned, got {other:?}"),
        }
    }

    #[test]
    fn prepended_payload_excised() {
        let db = SignatureDb::builtin();
        let mut data = EICAR_PATTERN.to_vec();
        data.extend_from_slice(b"clean content here");
        match attempt_disinfect(&data, "a.txt", &db, 0) {
            AttemptOutcome::Cleaned { bytes, .. } => assert_eq!(bytes, b"clean content here"),
            other => panic!("expected Cleaned, got {other:?}"),
        }
    }

    #[test]
    fn whole_file_hash_match_is_never_disinfected() {
        let blob = b"synthetic-malware-blob".to_vec();
        let sha = hash::sha256_hex(&blob);
        let (db, errs) = SignatureDb::load(&format!(
            "version test\nhash {sha} critical Test Trojan.SyntheticBlob\n"
        ));
        assert!(errs.is_empty(), "{errs:?}");
        match attempt_disinfect(&blob, "blob.bin", &db, 0) {
            AttemptOutcome::NotCleanable { reason } => {
                assert!(reason.contains("hash"), "{reason}")
            }
            other => panic!("expected NotCleanable, got {other:?}"),
        }
    }
}

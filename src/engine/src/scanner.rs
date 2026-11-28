//! Scan orchestration: combines hash, pattern, PE, heuristic, script and
//! archive layers. Offline-first: every layer runs locally; there is no
//! network call anywhere in this crate's scan path.
use crate::{
    archive::{self, ArchiveLimits, EntryStatus},
    hash, heuristics, pe,
    signatures::{Severity, SignatureDb},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    ConfirmedMalware,
    HighSuspicion,
    MediumSuspicion,
    LowAnomaly,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ArchiveScanSummary {
    pub format: String,
    pub entries_extracted: usize,
    pub entries_unscanned: usize,
    pub inner_detections: Vec<(String, String)>, // (entry path, threat name)
    pub bomb_suspected: bool,
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub sha256: String,
    pub verdict: Verdict,
    pub threat_name: Option<String>,
    pub detection_method: Option<String>,
    pub severity: Option<Severity>,
    pub heuristic: heuristics::HeuristicReport,
    pub is_pe: bool,
    pub archive: Option<ArchiveScanSummary>,
}

fn verdict_from_score(score: u32) -> Verdict {
    match score {
        0 => Verdict::Clean,
        1..=19 => Verdict::LowAnomaly,
        20..=49 => Verdict::MediumSuspicion,
        _ => Verdict::HighSuspicion,
    }
}

/// Scan in-memory bytes against the built-in rules (compat entry point).
pub fn scan_bytes(bytes: &[u8], file_name: &str) -> ScanResult {
    scan_bytes_with_db(bytes, file_name, &SignatureDb::builtin(), 0)
}

/// Full layered scan against an explicit signature database.
pub fn scan_bytes_with_db(
    bytes: &[u8],
    file_name: &str,
    db: &SignatureDb,
    today_unix_day: u64,
) -> ScanResult {
    scan_inner(
        bytes,
        file_name,
        db,
        today_unix_day,
        0,
        &ArchiveLimits::default(),
    )
}

fn scan_inner(
    bytes: &[u8],
    file_name: &str,
    db: &SignatureDb,
    today_unix_day: u64,
    depth: usize,
    limits: &ArchiveLimits,
) -> ScanResult {
    let digest = hash::sha256_hex(bytes);
    let heuristic = heuristics::analyse(bytes, file_name);
    let is_pe = matches!(pe::parse_pe(bytes), Ok(Some(_)));

    // Whole-file signature matches are computed first but NOT returned yet:
    // if this file is an archive, the archive layer runs first so an inner
    // detection is attributed to the entry that actually carries it (a
    // stored archive also exposes inner plaintext to the pattern matcher,
    // which would otherwise mask the attribution).
    let hash_match = db.match_hash(&digest).map(|rule| ScanResult {
        sha256: digest.clone(),
        verdict: Verdict::ConfirmedMalware,
        threat_name: Some(rule.threat_name.clone()),
        detection_method: Some("sha256-hash".into()),
        severity: Some(rule.severity.clone()),
        heuristic: heuristic.clone(),
        is_pe,
        archive: None,
    });
    let pattern_match = db
        .match_pattern(bytes, today_unix_day)
        .map(|rule| ScanResult {
            sha256: digest.clone(),
            verdict: Verdict::ConfirmedMalware,
            threat_name: Some(rule.threat_name.clone()),
            detection_method: Some(format!("byte-pattern:{}", rule.id)),
            severity: Some(rule.severity.clone()),
            heuristic: heuristic.clone(),
            is_pe,
            archive: None,
        });

    // Archive layer: extract under limits and scan contents recursively.
    let mut archive_summary: Option<ArchiveScanSummary> = None;
    if depth < limits.max_depth {
        if let Some(rep) = archive::extract(bytes, limits) {
            let mut summary = ArchiveScanSummary {
                format: rep.format.clone(),
                entries_extracted: 0,
                entries_unscanned: 0,
                inner_detections: Vec::new(),
                bomb_suspected: rep.bomb_suspected,
            };
            let mut worst: Option<ScanResult> = None;
            for entry in &rep.entries {
                match entry.status {
                    EntryStatus::Extracted => {
                        summary.entries_extracted += 1;
                        let inner = scan_inner(
                            &entry.data,
                            &entry.path,
                            db,
                            today_unix_day,
                            depth + 1,
                            limits,
                        );
                        if inner.verdict == Verdict::ConfirmedMalware {
                            summary.inner_detections.push((
                                entry.path.clone(),
                                inner.threat_name.clone().unwrap_or_default(),
                            ));
                            if worst.is_none() {
                                worst = Some(inner);
                            }
                        }
                    }
                    _ => summary.entries_unscanned += 1,
                }
            }
            if let Some(mut w) = worst {
                w.sha256 = digest;
                w.archive = Some(summary);
                return w;
            }
            archive_summary = Some(summary);
        }
    }

    // No inner archive detection: fall back to the whole-file signature
    // matches, keeping the archive summary attached for reporting.
    if let Some(mut m) = hash_match {
        m.archive = archive_summary;
        return m;
    }
    if let Some(mut m) = pattern_match {
        m.archive = archive_summary;
        return m;
    }

    let verdict = verdict_from_score(heuristic.score);
    ScanResult {
        sha256: digest,
        verdict,
        threat_name: None,
        detection_method: if heuristic.score > 0 {
            Some("heuristic".into())
        } else {
            None
        },
        severity: None,
        heuristic,
        is_pe,
        archive: archive_summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eicar_inside_zip_is_detected() {
        // Build a stored ZIP containing the EICAR test string.
        let content = crate::signatures::EICAR_PATTERN;
        let mut z = Vec::new();
        z.extend_from_slice(&0x04034b50u32.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&crate::hash::crc32(content).to_le_bytes());
        z.extend_from_slice(&(content.len() as u32).to_le_bytes());
        z.extend_from_slice(&(content.len() as u32).to_le_bytes());
        z.extend_from_slice(&13u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"eicar.com.txt");
        z.extend_from_slice(content);
        let r = scan_bytes(&z, "bundle.zip");
        assert_eq!(r.verdict, Verdict::ConfirmedMalware);
        let a = r.archive.expect("archive summary");
        assert_eq!(a.inner_detections.len(), 1);
        assert_eq!(a.inner_detections[0].0, "eicar.com.txt");
    }
    #[test]
    fn hash_rule_from_db_detects() {
        let (db, errors) = SignatureDb::load(
            "hash ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad critical Trojan Test.Abc\n",
        );
        assert!(errors.is_empty());
        let r = scan_bytes_with_db(b"abc", "abc.bin", &db, 0);
        assert_eq!(r.verdict, Verdict::ConfirmedMalware);
        assert_eq!(r.threat_name.as_deref(), Some("Test.Abc"));
        assert_eq!(r.detection_method.as_deref(), Some("sha256-hash"));
    }
    #[test]
    fn clean_zip_is_clean() {
        let mut z = Vec::new();
        let content = b"just some notes";
        z.extend_from_slice(&0x04034b50u32.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&crate::hash::crc32(content).to_le_bytes());
        z.extend_from_slice(&(content.len() as u32).to_le_bytes());
        z.extend_from_slice(&(content.len() as u32).to_le_bytes());
        z.extend_from_slice(&9u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"notes.txt");
        z.extend_from_slice(content);
        let r = scan_bytes(&z, "notes.zip");
        assert_eq!(r.verdict, Verdict::Clean);
    }
}

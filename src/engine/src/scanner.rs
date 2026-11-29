//! Scan orchestration: combines hash, pattern, PE, heuristic, script and
//! archive layers. Offline-first: every layer runs locally; there is no
//! network call anywhere in this crate's scan path.
use crate::{
    archive::{self, ArchiveLimits, EntryStatus},
    hash, heuristics, pe,
    signatures::{DetectionClass, Severity, SignatureDb},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    ConfirmedMalware,
    /// A signature rule classified the file as potentially unwanted
    /// software (Phase 2 §5): a real detection, reported separately from
    /// confirmed malware — never merged into it, never counted clean.
    PotentiallyUnwanted,
    HighSuspicion,
    MediumSuspicion,
    LowAnomaly,
    Unknown,
    /// The file was inspected but some of its contents could NOT be
    /// inspected (archive entries unscanned, or the archive layer was
    /// suppressed by the depth cap). A partial result is NEVER clean:
    /// reporting it as clean would overstate coverage (P1-022).
    Partial,
}

#[derive(Debug, Clone)]
pub struct ArchiveScanSummary {
    pub format: String,
    pub entries_extracted: usize,
    pub entries_unscanned: usize,
    pub inner_detections: Vec<(String, String)>, // (entry path, threat name)
    pub bomb_suspected: bool,
    /// True when this file IS an archive but the depth cap suppressed the
    /// archive layer entirely, so none of its entries were inspected.
    pub depth_suppressed: bool,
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
    /// Detection confidence, 0–100 percent (Phase 2 §3): exact hash match
    /// = 100, validated byte-pattern match = 95, heuristic = the score
    /// itself (capped at 100). 0 when there is no detection.
    pub confidence: u8,
    /// Detection family from the matched rule's metadata, when a rule hit.
    pub family: Option<String>,
    /// Provenance of the matched rule (e.g. "novaclean-seed"), when a rule hit.
    pub rule_source: Option<String>,
}

impl ScanResult {
    /// The Phase 2 §5 classification of this result, kept distinct in
    /// reporting: confirmed malware / potentially unwanted / suspicious
    /// (heuristic) / clean / partially scanned / unknown.
    pub fn classification(&self) -> &'static str {
        match self.verdict {
            Verdict::ConfirmedMalware => "malware",
            Verdict::PotentiallyUnwanted => "pua",
            Verdict::HighSuspicion | Verdict::MediumSuspicion | Verdict::LowAnomaly => "suspicious",
            Verdict::Clean => "clean",
            Verdict::Partial => "partial",
            Verdict::Unknown => "unknown",
        }
    }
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
/// Uses the REAL current unix day so signature-rule expiry works on every
/// path that goes through here (P1-026) — previously this passed day 0,
/// which made every expiry date lie in the future forever.
pub fn scan_bytes(bytes: &[u8], file_name: &str) -> ScanResult {
    scan_bytes_with_db(bytes, file_name, &SignatureDb::builtin(), today_unix_day())
}

/// The real current unix day (days since the epoch), as the CLI and the
/// update verifier already compute it.
pub fn today_unix_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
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
        verdict: match rule.class {
            DetectionClass::Malware => Verdict::ConfirmedMalware,
            DetectionClass::PotentiallyUnwanted => Verdict::PotentiallyUnwanted,
        },
        threat_name: Some(rule.threat_name.clone()),
        detection_method: Some("sha256-hash".into()),
        severity: Some(rule.severity.clone()),
        heuristic: heuristic.clone(),
        is_pe,
        archive: None,
        confidence: 100,
        family: Some(rule.family.clone()),
        rule_source: Some(rule.source.clone()),
    });
    let pattern_match = db
        .match_pattern(bytes, today_unix_day)
        .map(|rule| ScanResult {
            sha256: digest.clone(),
            verdict: match rule.class {
                DetectionClass::Malware => Verdict::ConfirmedMalware,
                DetectionClass::PotentiallyUnwanted => Verdict::PotentiallyUnwanted,
            },
            threat_name: Some(rule.threat_name.clone()),
            detection_method: Some(format!("byte-pattern:{}", rule.id)),
            severity: Some(rule.severity.clone()),
            heuristic: heuristic.clone(),
            is_pe,
            archive: None,
            confidence: 95,
            family: Some(rule.family.clone()),
            rule_source: Some(rule.source.clone()),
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
                depth_suppressed: false,
            };
            let mut worst: Option<ScanResult> = None;
            let mut inner_partial = false;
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
                        if inner.verdict == Verdict::Partial {
                            // The entry was extracted but its own contents
                            // were not fully inspected (nested archive) —
                            // the outer archive is therefore partial too.
                            inner_partial = true;
                        }
                        if inner.verdict == Verdict::ConfirmedMalware
                            || inner.verdict == Verdict::PotentiallyUnwanted
                        {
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
            // Entries past the extraction cap were never enumerated; they
            // are unscanned by definition (Phase 2 §4) and must keep this
            // archive out of a clean verdict.
            summary.entries_unscanned += rep.entries_not_enumerated;
            if let Some(mut w) = worst {
                w.sha256 = digest;
                w.archive = Some(summary);
                return w;
            }
            if inner_partial && summary.entries_unscanned == 0 && !summary.depth_suppressed {
                // Represent a partially-scanned inner entry in the summary so
                // the partial verdict below (and any caller reading the
                // summary) can see coverage was incomplete.
                summary.entries_unscanned += 1;
            }
            archive_summary = Some(summary);
        }
    } else if archive::is_archive(bytes).is_some() {
        // Depth cap reached: this file IS an archive but the archive layer
        // is suppressed, so NONE of its entries were inspected. That must
        // surface as a partial scan, never as clean (P1-022).
        archive_summary = Some(ArchiveScanSummary {
            format: archive::is_archive(bytes).unwrap_or("archive").to_string(),
            entries_extracted: 0,
            entries_unscanned: 0,
            inner_detections: Vec::new(),
            bomb_suspected: false,
            depth_suppressed: true,
        });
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

    // Partial-coverage rule (P1-022): if any archive entry went unscanned,
    // or the depth cap suppressed the archive layer, the verdict is the
    // distinct Partial outcome — never Clean, whatever the heuristic score
    // says. A positive heuristic score still outranks Partial (the file was
    // flagged on its own bytes), but a zero score must not become "clean".
    let partially_scanned = archive_summary
        .as_ref()
        .map(|a| a.entries_unscanned > 0 || a.depth_suppressed)
        .unwrap_or(false);
    let score_verdict = verdict_from_score(heuristic.score);
    let verdict = if partially_scanned && score_verdict == Verdict::Clean {
        Verdict::Partial
    } else {
        score_verdict
    };
    let detection_method = if heuristic.score > 0 {
        Some("heuristic".into())
    } else if verdict == Verdict::Partial {
        Some("archive-partial".into())
    } else {
        None
    };
    ScanResult {
        sha256: digest,
        verdict,
        threat_name: None,
        detection_method,
        severity: None,
        heuristic: heuristic.clone(),
        is_pe,
        archive: archive_summary,
        confidence: heuristic.score.min(100) as u8,
        family: None,
        rule_source: None,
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

//! Filesystem scan orchestration: quick / full / custom scan modes over real
//! directories, with a cooperative cancellation token, real progress
//! callbacks (files done / total / current path), per-file error records that
//! never abort the scan, and optional scan-cache acceleration.
//!
//! Quick scan covers high-risk file locations (Downloads, Desktop, Documents,
//! temp) and file-based persistence locations (Startup folders). The Windows
//! registry persistence locations are enumerated by the remediation engine
//! (remediation.rs) through the platform layer — they are listed in
//! PERSISTENCE_FILE_LOCATIONS' companion doc, not scanned as files here.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::scan_cache::ScanCache;
use crate::scanner::{scan_bytes_with_db, ScanResult, Verdict};
use crate::signatures::SignatureDb;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanMode {
    Quick,
    Full,
    Custom(Vec<PathBuf>),
}

#[derive(Debug, Clone)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}
impl CancelToken {
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}
impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct ProgressEvent {
    pub files_done: usize,
    pub files_total: usize,
    pub current_path: String,
    pub detections_so_far: usize,
}

#[derive(Debug, Clone)]
pub struct FileError {
    pub path: String,
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct FileOutcome {
    pub path: String,
    pub result: ScanResult,
    pub from_cache: bool,
}

#[derive(Debug, Default, Clone)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub files_clean: usize,
    pub files_skipped_cache: usize,
    pub detections: usize,
    pub bytes_scanned: u64,
    pub errors: Vec<FileError>,
    pub outcomes: Vec<FileOutcome>,
    pub cancelled: bool,
    pub duration_ms: u128,
}

/// Files larger than this are hashed (streaming) but not content-scanned;
/// the outcome records that honestly via a LowAnomaly-free Clean result with
/// `content_scanned = false` encoded in detection_method = None and the
/// caller-visible note in `errors`-free `skipped_large` counter on stats.
pub const MAX_CONTENT_SCAN_BYTES: u64 = 128 * 1024 * 1024;

/// File-based persistence / high-risk locations checked by Quick scan
/// (relative to the user profile where applicable).
pub fn quick_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    if let Some(h) = home {
        for sub in [
            "Downloads",
            "Desktop",
            "Documents",
            // Startup folder (file-based persistence)
            "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
            "AppData/Local/Temp",
        ] {
            let p = h.join(sub);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }
    let tmp = std::env::temp_dir();
    if tmp.is_dir() && !roots.contains(&tmp) {
        roots.push(tmp);
    }
    roots
}

pub fn full_scan_roots() -> Vec<PathBuf> {
    // Cross-platform: on Windows the service passes drive roots explicitly
    // via Custom mode; here Full = user profile + temp + current dir tree.
    let mut roots = quick_scan_roots();
    if let Some(h) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let p = PathBuf::from(h);
        if p.is_dir() && !roots.contains(&p) {
            roots.push(p);
        }
    }
    roots
}

fn collect_files(roots: &[PathBuf], errors: &mut Vec<FileError>) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack: Vec<PathBuf> = roots.to_vec();
    while let Some(p) = stack.pop() {
        if p.is_file() {
            files.push(p);
            continue;
        }
        match std::fs::read_dir(&p) {
            Ok(rd) => {
                for entry in rd {
                    match entry {
                        Ok(e) => {
                            let path = e.path();
                            // Never follow symlinks into loops.
                            if e.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                                if path.is_file() {
                                    files.push(path);
                                }
                                continue;
                            }
                            if path.is_dir() {
                                stack.push(path);
                            } else if path.is_file() {
                                files.push(path);
                            }
                        }
                        Err(err) => errors.push(FileError {
                            path: p.display().to_string(),
                            error: err.to_string(),
                        }),
                    }
                }
            }
            Err(err) => errors.push(FileError {
                path: p.display().to_string(),
                error: err.to_string(),
            }),
        }
    }
    files.sort();
    files
}

/// Run a scan. `progress` is called after every file. Cancellation is checked
/// before every file; a cancelled scan returns promptly with partial stats.
pub fn run_scan(
    mode: &ScanMode,
    db: &SignatureDb,
    today_unix_day: u64,
    cache: Option<&mut ScanCache>,
    cancel: &CancelToken,
    progress: &dyn Fn(&ProgressEvent),
) -> ScanStats {
    let started = Instant::now();
    let roots = match mode {
        ScanMode::Quick => quick_scan_roots(),
        ScanMode::Full => full_scan_roots(),
        ScanMode::Custom(paths) => paths.clone(),
    };
    let mut stats = ScanStats::default();
    let files = collect_files(&roots, &mut stats.errors);
    let total = files.len();
    let mut cache = cache;
    for file in &files {
        if cancel.is_cancelled() {
            stats.cancelled = true;
            break;
        }
        let path_str = file.display().to_string();
        let meta = std::fs::metadata(file);
        let (mtime, size) = match &meta {
            Ok(m) => (
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                m.len(),
            ),
            Err(_) => (0, 0),
        };
        // Cache fast-path: unchanged + previously clean.
        if let Some(c) = cache.as_deref_mut() {
            if size <= MAX_CONTENT_SCAN_BYTES && c.is_clean_cached(&path_str, mtime, size) {
                stats.files_scanned += 1;
                stats.files_clean += 1;
                stats.files_skipped_cache += 1;
                progress(&ProgressEvent {
                    files_done: stats.files_scanned,
                    files_total: total,
                    current_path: path_str.clone(),
                    detections_so_far: stats.detections,
                });
                continue;
            }
        }
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if size > MAX_CONTENT_SCAN_BYTES {
            // Oversized: stream the hash (never load it whole); hash rules
            // still apply, content layers are honestly not run.
            match std::fs::File::open(file).and_then(crate::hash::sha256_reader) {
                Ok(digest) => {
                    stats.bytes_scanned += size;
                    let mut result = scan_bytes_with_db(&[], &name, db, today_unix_day);
                    result.sha256 = digest.clone();
                    if let Some(rule) = db.match_hash(&digest) {
                        result.verdict = match rule.class {
                            crate::signatures::DetectionClass::Malware => Verdict::ConfirmedMalware,
                            crate::signatures::DetectionClass::PotentiallyUnwanted => {
                                Verdict::PotentiallyUnwanted
                            }
                        };
                        result.threat_name = Some(rule.threat_name.clone());
                        result.severity = Some(rule.severity.clone());
                        result.confidence = 100;
                        result.family = Some(rule.family.clone());
                        result.rule_source = Some(rule.source.clone());
                    }
                    result.detection_method = Some("hash-only-oversized".into());
                    if result.verdict == Verdict::ConfirmedMalware
                        || result.verdict == Verdict::PotentiallyUnwanted
                    {
                        stats.detections += 1;
                    } else {
                        stats.files_clean += 1;
                    }
                    stats.files_scanned += 1;
                    stats.outcomes.push(FileOutcome {
                        path: path_str.clone(),
                        result,
                        from_cache: false,
                    });
                }
                Err(err) => {
                    stats.errors.push(FileError {
                        path: path_str.clone(),
                        error: err.to_string(),
                    });
                    stats.files_scanned += 1;
                }
            }
            progress(&ProgressEvent {
                files_done: stats.files_scanned,
                files_total: total,
                current_path: path_str,
                detections_so_far: stats.detections,
            });
            continue;
        }
        match std::fs::read(file) {
            Ok(bytes) => {
                stats.bytes_scanned += bytes.len() as u64;
                let result = scan_bytes_with_db(&bytes, &name, db, today_unix_day);
                let is_detection = result.verdict == Verdict::ConfirmedMalware
                    || result.verdict == Verdict::PotentiallyUnwanted
                    || result.verdict == Verdict::HighSuspicion;
                if is_detection {
                    stats.detections += 1;
                }
                if result.verdict == Verdict::Clean {
                    stats.files_clean += 1;
                    if let Some(c) = cache.as_deref_mut() {
                        c.record_clean(&path_str, mtime, size, &result.sha256);
                    }
                }
                stats.files_scanned += 1;
                stats.outcomes.push(FileOutcome {
                    path: path_str.clone(),
                    result,
                    from_cache: false,
                });
            }
            Err(err) => {
                stats.errors.push(FileError {
                    path: path_str.clone(),
                    error: err.to_string(),
                });
                stats.files_scanned += 1;
            }
        }
        progress(&ProgressEvent {
            files_done: stats.files_scanned,
            files_total: total,
            current_path: path_str,
            detections_so_far: stats.detections,
        });
    }
    stats.duration_ms = started.elapsed().as_millis();
    stats
}

pub fn scan_one_file(
    path: &Path,
    db: &SignatureDb,
    today_unix_day: u64,
) -> std::io::Result<ScanResult> {
    let bytes = std::fs::read(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(scan_bytes_with_db(&bytes, &name, db, today_unix_day))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn test_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nc-scan-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn custom_scan_finds_eicar_and_reports_progress() {
        let dir = test_dir("custom");
        std::fs::write(dir.join("clean.txt"), b"hello clean world").unwrap();
        std::fs::write(dir.join("eicar.com.txt"), crate::signatures::EICAR_PATTERN).unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("notes.md"), b"ordinary notes").unwrap();
        let events = RefCell::new(Vec::new());
        let stats = run_scan(
            &ScanMode::Custom(vec![dir.clone()]),
            &SignatureDb::builtin(),
            0,
            None,
            &CancelToken::new(),
            &|e: &ProgressEvent| events.borrow_mut().push((e.files_done, e.files_total)),
        );
        assert_eq!(stats.files_scanned, 3);
        assert_eq!(stats.detections, 1);
        assert!(!stats.cancelled);
        let ev = events.borrow();
        assert_eq!(ev.len(), 3);
        assert_eq!(ev[2], (3, 3));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cancellation_stops_scan() {
        let dir = test_dir("cancel");
        for i in 0..50 {
            std::fs::write(dir.join(format!("f{i}.txt")), b"data").unwrap();
        }
        let token = CancelToken::new();
        let token2 = token.clone();
        let count = std::cell::Cell::new(0usize);
        let stats = run_scan(
            &ScanMode::Custom(vec![dir.clone()]),
            &SignatureDb::builtin(),
            0,
            None,
            &token,
            &|_e: &ProgressEvent| {
                count.set(count.get() + 1);
                if count.get() == 5 {
                    token2.cancel();
                }
            },
        );
        assert!(stats.cancelled);
        assert!(stats.files_scanned <= 6, "scanned {}", stats.files_scanned);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cache_skips_unchanged_clean_files() {
        let dir = test_dir("cache");
        std::fs::write(dir.join("a.txt"), b"clean a").unwrap();
        std::fs::write(dir.join("b.txt"), b"clean b").unwrap();
        let mut cache = ScanCache::new();
        let s1 = run_scan(
            &ScanMode::Custom(vec![dir.clone()]),
            &SignatureDb::builtin(),
            0,
            Some(&mut cache),
            &CancelToken::new(),
            &|_| {},
        );
        assert_eq!(s1.files_skipped_cache, 0);
        let s2 = run_scan(
            &ScanMode::Custom(vec![dir.clone()]),
            &SignatureDb::builtin(),
            0,
            Some(&mut cache),
            &CancelToken::new(),
            &|_| {},
        );
        assert_eq!(s2.files_skipped_cache, 2);
        assert_eq!(s2.files_clean, 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_root_is_error_not_abort() {
        let stats = run_scan(
            &ScanMode::Custom(vec![PathBuf::from("/definitely/not/here/nc")]),
            &SignatureDb::builtin(),
            0,
            None,
            &CancelToken::new(),
            &|_| {},
        );
        assert_eq!(stats.files_scanned, 0);
        assert!(!stats.errors.is_empty());
    }
}

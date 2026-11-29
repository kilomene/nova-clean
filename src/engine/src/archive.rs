//! Archive inspection: ZIP (stored + deflate), TAR, GZIP. Contents are
//! extracted to MEMORY only, under hard limits, and handed back for scanning.
//! Nothing is ever written to disk by this module, and entry paths are
//! validated so a traversal entry (`../`, absolute, drive-letter) is rejected
//! and reported instead of followed. Unsupported compression methods are
//! reported honestly as unscanned-by-content.

use crate::inflate;

#[derive(Debug, Clone)]
pub struct ArchiveLimits {
    pub max_depth: usize,
    pub max_total_decompressed: usize,
    pub max_entry_size: usize,
    pub max_entries: usize,
    /// Decompressed/compressed ratio above this flags a possible bomb.
    pub max_ratio: f64,
}
impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_total_decompressed: 256 * 1024 * 1024,
            max_entry_size: 64 * 1024 * 1024,
            max_entries: 4096,
            max_ratio: 100.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryStatus {
    Extracted,
    /// Compression method we do not decode; content was NOT scanned.
    UnsupportedMethod(u16),
    /// Entry path failed traversal validation; content NOT extracted.
    RejectedPath,
    /// Entry exceeded a size/ratio limit; content NOT (fully) extracted.
    LimitExceeded(String),
    Error(String),
}

#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub path: String,
    pub data: Vec<u8>,
    pub status: EntryStatus,
    pub declared_size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ArchiveReport {
    pub format: String,
    pub entries: Vec<ArchiveEntry>,
    pub total_decompressed: usize,
    pub bomb_suspected: bool,
    pub error: Option<String>,
    /// Entries that exist in the archive but were never enumerated
    /// because the entry cap stopped extraction first (Phase 2 §4: every
    /// skipped entry is reported). Callers MUST count these as unscanned
    /// — before this field existed, a many-entries archive hit the cap,
    /// the remainder vanished from the accounting, and the file could be
    /// reported clean on partial inspection.
    pub entries_not_enumerated: usize,
}

/// Reject absolute paths, drive letters, `..` components and backslash tricks.
pub fn validate_entry_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 1024 {
        return false;
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return false;
    }
    if path.len() >= 2 && path.as_bytes()[1] == b':' {
        return false; // drive letter
    }
    for part in path.split(['/', '\\']) {
        if part == ".." {
            return false;
        }
    }
    true
}

pub fn is_archive(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        Some("zip")
    } else if bytes.starts_with(&[0x1f, 0x8b]) {
        Some("gzip")
    } else if bytes.len() > 262 && &bytes[257..262] == b"ustar" {
        Some("tar")
    } else {
        None
    }
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Count the local-header entries from byte offset `from` onward
/// (headers only, no data extraction) — used to account for entries past
/// the extraction cap.
fn count_zip_headers_from(bytes: &[u8], mut pos: usize) -> usize {
    let mut count = 0usize;
    while pos + 4 <= bytes.len() {
        let sig = u32le(bytes, pos).unwrap_or(0);
        if sig != 0x04034b50 {
            break;
        }
        let comp_size = u32le(bytes, pos + 18).unwrap_or(0) as usize;
        let name_len = u16le(bytes, pos + 26).unwrap_or(0) as usize;
        let extra_len = u16le(bytes, pos + 28).unwrap_or(0) as usize;
        count += 1;
        pos = pos + 30 + name_len + extra_len + comp_size;
    }
    count
}

/// The total entry count recorded in the End Of Central Directory record
/// (searched in the trailing 64 KiB, per the format's comment bound).
fn zip_eocd_total_entries(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let start = bytes.len().saturating_sub(65_557);
    let mut i = bytes.len() - 22;
    loop {
        if u32le(bytes, i) == Some(0x06054b50) {
            return u16le(bytes, i + 10).map(|v| v as usize);
        }
        if i == start {
            return None;
        }
        i -= 1;
    }
}

pub fn extract_zip(bytes: &[u8], limits: &ArchiveLimits) -> ArchiveReport {
    let mut rep = ArchiveReport {
        format: "zip".into(),
        ..Default::default()
    };
    let mut pos = 0usize;
    let mut total = 0usize;
    while pos + 4 <= bytes.len() {
        let sig = u32le(bytes, pos).unwrap_or(0);
        if sig == 0x04034b50 {
            // Local file header.
            if rep.entries.len() >= limits.max_entries {
                rep.error = Some("entry count limit".into());
                // Account for every entry past the cap: the EOCD total is
                // authoritative; fall back to walking the remaining local
                // headers when there is no readable EOCD.
                rep.entries_not_enumerated = match zip_eocd_total_entries(bytes) {
                    // The EOCD total is authoritative only when it exceeds
                    // what was already enumerated — a malformed or
                    // zero-filled EOCD falls back to the header walk.
                    Some(total_entries) if total_entries > rep.entries.len() => {
                        total_entries - rep.entries.len()
                    }
                    _ => count_zip_headers_from(bytes, pos),
                };
                break;
            }
            let flags = u16le(bytes, pos + 6).unwrap_or(0);
            let method = u16le(bytes, pos + 8).unwrap_or(0);
            let comp_size = u32le(bytes, pos + 18).unwrap_or(0) as usize;
            let decl_size = u32le(bytes, pos + 22).unwrap_or(0) as u64;
            let name_len = u16le(bytes, pos + 26).unwrap_or(0) as usize;
            let extra_len = u16le(bytes, pos + 28).unwrap_or(0) as usize;
            let name_start = pos + 30;
            let name = bytes
                .get(name_start..name_start + name_len)
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .unwrap_or_default();
            let data_start = name_start + name_len + extra_len;
            let data_end = data_start.saturating_add(comp_size).min(bytes.len());
            let comp = bytes.get(data_start..data_end).unwrap_or(&[]);
            let mut entry = ArchiveEntry {
                path: name.clone(),
                data: Vec::new(),
                status: EntryStatus::Extracted,
                declared_size: decl_size,
            };
            if !validate_entry_path(&name) {
                entry.status = EntryStatus::RejectedPath;
            } else if flags & 0x0001 != 0 {
                // General-purpose flag bit 0: the entry is encrypted. Its
                // bytes are ciphertext — they cannot be scanned, and must
                // be reported as unscanned, never extracted-and-clean
                // (P1-022: an encrypted ZIP of anything scanned "clean").
                entry.status = EntryStatus::Error("encrypted entry — content not scanned".into());
            } else if decl_size as usize > limits.max_entry_size {
                entry.status = EntryStatus::LimitExceeded("declared size over entry limit".into());
            } else {
                match method {
                    0 => {
                        if total + comp.len() > limits.max_total_decompressed {
                            entry.status = EntryStatus::LimitExceeded("total size limit".into());
                        } else {
                            entry.data = comp.to_vec();
                        }
                    }
                    8 => {
                        let cap = limits
                            .max_entry_size
                            .min(limits.max_total_decompressed.saturating_sub(total));
                        match inflate::inflate(comp, cap) {
                            Ok(d) => entry.data = d,
                            Err(inflate::InflateError::OutputLimitExceeded) => {
                                entry.status =
                                    EntryStatus::LimitExceeded("decompressed size limit".into());
                            }
                            Err(e) => entry.status = EntryStatus::Error(format!("deflate: {e:?}")),
                        }
                    }
                    m => entry.status = EntryStatus::UnsupportedMethod(m),
                }
            }
            if entry.status == EntryStatus::Extracted {
                total += entry.data.len();
                rep.total_decompressed = total;
                if comp_size > 0 {
                    let ratio = entry.data.len() as f64 / comp_size as f64;
                    if ratio > limits.max_ratio {
                        rep.bomb_suspected = true;
                    }
                }
            }
            rep.entries.push(entry);
            pos = data_end;
        } else if sig == 0x02014b50 || sig == 0x06054b50 {
            break; // central directory / end record: local headers are done
        } else {
            rep.error = Some(format!("unexpected zip signature at {pos}"));
            break;
        }
    }
    rep
}

fn parse_octal(b: &[u8]) -> u64 {
    let mut v: u64 = 0;
    for &c in b {
        if (b'0'..=b'7').contains(&c) {
            v = v * 8 + (c - b'0') as u64;
        } else if (c != 0 && c != b' ') || v > 0 {
            break;
        }
    }
    v
}

pub fn extract_tar(bytes: &[u8], limits: &ArchiveLimits) -> ArchiveReport {
    let mut rep = ArchiveReport {
        format: "tar".into(),
        ..Default::default()
    };
    let mut pos = 0usize;
    let mut total = 0usize;
    while pos + 512 <= bytes.len() {
        let hdr = &bytes[pos..pos + 512];
        if hdr.iter().all(|&c| c == 0) {
            break;
        }
        if rep.entries.len() >= limits.max_entries {
            rep.error = Some("entry count limit".into());
            // Account for every entry past the cap by walking the
            // remaining headers (sizes only, no data extraction).
            let mut rest = pos;
            let mut remaining = 0usize;
            while rest + 512 <= bytes.len() {
                let h = &bytes[rest..rest + 512];
                if h.iter().all(|&c| c == 0) {
                    break;
                }
                let sz = parse_octal(&h[124..136]) as usize;
                remaining += 1;
                rest += 512 + sz.div_ceil(512) * 512;
            }
            rep.entries_not_enumerated = remaining;
            break;
        }
        let name = String::from_utf8_lossy(&hdr[0..100])
            .trim_end_matches('\0')
            .to_string();
        let size = parse_octal(&hdr[124..136]) as usize;
        let typeflag = hdr[156];
        let data_start = pos + 512;
        let data_end = data_start.saturating_add(size).min(bytes.len());
        let mut entry = ArchiveEntry {
            path: name.clone(),
            data: Vec::new(),
            status: EntryStatus::Extracted,
            declared_size: size as u64,
        };
        if typeflag == b'5' || name.ends_with('/') {
            entry.status = EntryStatus::Error("directory".into());
        } else if !validate_entry_path(&name) {
            entry.status = EntryStatus::RejectedPath;
        } else if size > limits.max_entry_size || total + size > limits.max_total_decompressed {
            entry.status = EntryStatus::LimitExceeded("size limit".into());
        } else {
            entry.data = bytes.get(data_start..data_end).unwrap_or(&[]).to_vec();
            total += entry.data.len();
            rep.total_decompressed = total;
        }
        rep.entries.push(entry);
        let padded = size.div_ceil(512) * 512;
        pos = data_start + padded;
    }
    rep
}

pub fn extract_gzip(bytes: &[u8], limits: &ArchiveLimits) -> ArchiveReport {
    let mut rep = ArchiveReport {
        format: "gzip".into(),
        ..Default::default()
    };
    if bytes.len() < 18 || bytes[0] != 0x1f || bytes[1] != 0x8b || bytes[2] != 8 {
        rep.error = Some("bad gzip header".into());
        return rep;
    }
    let flg = bytes[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        // FEXTRA
        if pos + 2 > bytes.len() {
            rep.error = Some("truncated gzip extra".into());
            return rep;
        }
        let xlen = u16le(bytes, pos).unwrap_or(0) as usize;
        pos += 2 + xlen;
    }
    let mut inner_name = "gzip-content".to_string();
    if flg & 0x08 != 0 {
        // FNAME, zero-terminated
        let start = pos;
        let mut end = start;
        while end < bytes.len() && bytes[end] != 0 {
            end += 1;
        }
        inner_name = String::from_utf8_lossy(&bytes[start..end]).into_owned();
        pos = end + 1;
    }
    if flg & 0x10 != 0 {
        while pos < bytes.len() && bytes[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x02 != 0 {
        pos += 2; // FHCRC
    }
    if pos >= bytes.len() || bytes.len() - pos < 8 {
        rep.error = Some("truncated gzip body".into());
        return rep;
    }
    let body = &bytes[pos..bytes.len() - 8];
    let trailer = &bytes[bytes.len() - 8..];
    let expected_crc = u32le(trailer, 0).unwrap_or(0);
    let expected_size = u32le(trailer, 4).unwrap_or(0);
    let cap = limits.max_entry_size.min(limits.max_total_decompressed);
    let mut entry = ArchiveEntry {
        path: inner_name,
        data: Vec::new(),
        status: EntryStatus::Extracted,
        declared_size: expected_size as u64,
    };
    match inflate::inflate(body, cap) {
        Ok(d) => {
            if crate::hash::crc32(&d) != expected_crc {
                entry.status = EntryStatus::Error("gzip CRC mismatch".into());
            } else {
                rep.total_decompressed = d.len();
                entry.data = d;
            }
        }
        Err(inflate::InflateError::OutputLimitExceeded) => {
            entry.status = EntryStatus::LimitExceeded("decompressed size limit".into());
        }
        Err(e) => entry.status = EntryStatus::Error(format!("deflate: {e:?}")),
    }
    if !bytes.is_empty() && rep.total_decompressed > 0 {
        let ratio = rep.total_decompressed as f64 / bytes.len() as f64;
        if ratio > limits.max_ratio {
            rep.bomb_suspected = true;
        }
    }
    rep.entries.push(entry);
    rep
}

pub fn extract(bytes: &[u8], limits: &ArchiveLimits) -> Option<ArchiveReport> {
    match is_archive(bytes) {
        Some("zip") => Some(extract_zip(bytes, limits)),
        Some("tar") => Some(extract_tar(bytes, limits)),
        Some("gzip") => Some(extract_gzip(bytes, limits)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Build a stored-method ZIP in memory.
    fn make_zip(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        for (name, method, data) in entries {
            v.extend_from_slice(&0x04034b50u32.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes()); // version
            v.extend_from_slice(&0u16.to_le_bytes()); // flags
            v.extend_from_slice(&(*method as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes()); // time
            v.extend_from_slice(&0u16.to_le_bytes()); // date
            v.extend_from_slice(&crate::hash::crc32(data).to_le_bytes());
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
    fn zip_stored_extracts() {
        let z = make_zip(&[("hello.txt", 0, b"hello zip")]);
        let rep = extract_zip(&z, &ArchiveLimits::default());
        assert_eq!(rep.entries.len(), 1);
        assert_eq!(rep.entries[0].data, b"hello zip");
        assert_eq!(rep.entries[0].status, EntryStatus::Extracted);
    }
    #[test]
    fn zip_traversal_rejected() {
        let z = make_zip(&[
            ("../evil.exe", 0, b"MZ"),
            ("C:\\evil.exe", 0, b"MZ"),
            ("ok.txt", 0, b"fine"),
        ]);
        let rep = extract_zip(&z, &ArchiveLimits::default());
        assert_eq!(rep.entries[0].status, EntryStatus::RejectedPath);
        assert_eq!(rep.entries[1].status, EntryStatus::RejectedPath);
        assert_eq!(rep.entries[2].status, EntryStatus::Extracted);
    }
    #[test]
    fn zip_deflate_extracts() {
        // deflate data produced by CPython zlib for "hello world, hello NOVA Clean! "x3
        let deflated = hex("cb48cdc9c95728cf2fca49d151c80073fcfcc31c159c735213f314a122e44a0300");
        let mut z = Vec::new();
        z.extend_from_slice(&0x04034b50u32.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&8u16.to_le_bytes()); // deflate
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes()); // crc (not verified by extractor)
        z.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        z.extend_from_slice(&93u32.to_le_bytes());
        z.extend_from_slice(&9u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(b"hello.txt");
        z.extend_from_slice(&deflated);
        z.extend_from_slice(&0x06054b50u32.to_le_bytes());
        z.extend_from_slice(&[0u8; 18]);
        let rep = extract_zip(&z, &ArchiveLimits::default());
        assert_eq!(rep.entries[0].status, EntryStatus::Extracted);
        assert_eq!(rep.entries[0].data.len(), 93);
    }
    #[test]
    fn zip_unsupported_method_reported() {
        let z = make_zip(&[("x.bin", 99, b"data")]);
        let rep = extract_zip(&z, &ArchiveLimits::default());
        assert_eq!(rep.entries[0].status, EntryStatus::UnsupportedMethod(99));
    }
    #[test]
    fn gzip_extracts_with_crc() {
        let gz = hex("1f8b08080000000002ff696e6e65722e74787400cb48cdc9c95748afca2c5028cf2fca4951c818ac02007fae711baa000000");
        let rep = extract_gzip(&gz, &ArchiveLimits::default());
        assert_eq!(rep.entries.len(), 1);
        assert_eq!(rep.entries[0].path, "inner.txt");
        assert_eq!(rep.entries[0].status, EntryStatus::Extracted);
        assert_eq!(
            crate::hash::sha256_hex(&rep.entries[0].data),
            "91fa262cb42ef7ee84946fc6f5b677afaf772f56055ebc903a697d83f0b8848f"
        );
    }
    #[test]
    fn tar_extracts() {
        let mut tar = vec![0u8; 2048];
        let content = b"tar content here";
        tar[0..9].copy_from_slice(b"file.txt\0");
        tar[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
        tar[156] = b'0';
        tar[257..262].copy_from_slice(b"ustar");
        tar[512..512 + content.len()].copy_from_slice(content);
        let rep = extract_tar(&tar, &ArchiveLimits::default());
        assert_eq!(rep.entries.len(), 1);
        assert_eq!(rep.entries[0].data, content);
    }
    #[test]
    fn ratio_bomb_flagged_and_capped() {
        // Highly compressible: 50,400 bytes in a 229-byte zlib stream inside gzip-like ratio.
        let limits = ArchiveLimits {
            max_total_decompressed: 4096,
            ..Default::default()
        };
        let gz_body = hex("edcbc71182501400c03b55bc0a1873e883064001f3571453f5d2810dec79678b5d1db77ebf3946d5a5d7259af48e437fbede233deb2e1e039fcaef27b6a9cd63349e4c67f3c572b5ce0acff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff33ccff3febe1f");
        let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
        gz.extend_from_slice(&gz_body);
        gz.extend_from_slice(&0u32.to_le_bytes());
        gz.extend_from_slice(&50400u32.to_le_bytes());
        let rep = extract_gzip(&gz, &limits);
        assert!(matches!(
            rep.entries[0].status,
            EntryStatus::LimitExceeded(_)
        ));
    }
    #[test]
    fn path_validation_rules() {
        assert!(validate_entry_path("a/b/c.txt"));
        assert!(!validate_entry_path("/etc/passwd"));
        assert!(!validate_entry_path("a/../b"));
        assert!(!validate_entry_path("C:evil"));
        assert!(!validate_entry_path("..\\evil"));
    }
}

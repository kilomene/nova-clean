//! Bounds-checked PE parsing, deepened: section table with Shannon entropy,
//! import directory (DLLs + functions), export count, data directories,
//! Authenticode certificate-table *presence* (presence only — this does NOT
//! validate any signature), and overlay detection. Malformed input returns
//! Err or a partial info struct; it never panics and never executes anything.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub characteristics: u32,
    pub entropy: f64,
}
impl Section {
    pub fn readable(&self) -> bool {
        self.characteristics & 0x4000_0000 != 0
    }
    pub fn writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }
    pub fn executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }
    /// Readable + writable + executable: a classic packer/injector trait.
    pub fn rwx(&self) -> bool {
        self.readable() && self.writable() && self.executable()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PeInfo {
    pub machine: u16,
    pub num_sections: u16,
    pub is_64bit: bool,
    pub characteristics: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub sections: Vec<Section>,
    /// DLL names from the import directory (lowercased).
    pub imported_dlls: Vec<String>,
    /// Imported function names (named imports only; ordinal imports counted
    /// in `ordinal_import_count`).
    pub imported_functions: Vec<String>,
    pub ordinal_import_count: usize,
    pub export_count: usize,
    /// Data directory 4 (certificate table) is present and non-empty.
    /// Presence only — NOT a validated Authenticode signature.
    pub has_authenticode_table: bool,
    /// A resource directory exists (icons/version info live there).
    pub has_resource_dir: bool,
    /// Bytes appended past the last section's raw data.
    pub overlay_size: usize,
    /// Entry point falls inside a section that is writable+executable.
    pub entry_in_rwx_section: bool,
    /// Entry point is in the last section (common packer trait).
    pub entry_in_last_section: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    TooSmall,
    BadDosMagic,
    BadPeMagic,
    Truncated,
}

fn u16le(b: &[u8], off: usize) -> Result<u16, PeError> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(PeError::Truncated)
}
fn u32le(b: &[u8], off: usize) -> Result<u32, PeError> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(PeError::Truncated)
}
fn u64le(b: &[u8], off: usize) -> Result<u64, PeError> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or(PeError::Truncated)
}

/// Shannon entropy in bits/byte (0.0–8.0) of a byte slice.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &x in data {
        counts[x as usize] += 1;
    }
    let len = data.len() as f64;
    let mut e = 0.0f64;
    for c in counts {
        if c > 0 {
            let p = c as f64 / len;
            e -= p * p.log2();
        }
    }
    e
}

const MAX_SECTIONS: u16 = 96;
const MAX_IMPORT_DESCRIPTORS: usize = 256;
const MAX_THUNKS: usize = 8192;
const MAX_NAME_LEN: usize = 512;

fn rva_to_offset(sections: &[Section], rva: u32) -> Option<usize> {
    for s in sections {
        let start = s.virtual_address;
        let span = s.virtual_size.max(s.raw_size);
        if rva >= start && rva < start.saturating_add(span) {
            let off = s.raw_ptr.saturating_add(rva - start);
            return Some(off as usize);
        }
    }
    if (rva as usize) < 0x1000 {
        return Some(rva as usize); // headers map 1:1
    }
    None
}

fn read_c_string(b: &[u8], off: usize) -> Option<String> {
    let slice = b.get(off..)?;
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    if end > MAX_NAME_LEN {
        return None;
    }
    Some(slice[..end].iter().map(|&c| c as char).collect())
}

pub fn parse_pe(b: &[u8]) -> Result<Option<PeInfo>, PeError> {
    if b.len() < 64 {
        return if b.starts_with(b"MZ") {
            Err(PeError::TooSmall)
        } else {
            Ok(None)
        };
    }
    if !b.starts_with(b"MZ") {
        return Ok(None);
    }
    let pe_off = u32le(b, 0x3c)? as usize;
    let sig = b.get(pe_off..pe_off + 4).ok_or(PeError::Truncated)?;
    if sig != b"PE\0\0" {
        return Err(PeError::BadPeMagic);
    }
    let coff = pe_off + 4;
    let machine = u16le(b, coff)?;
    let num_sections = u16le(b, coff + 2)?.min(MAX_SECTIONS);
    let opt_size = u16le(b, coff + 16)? as usize;
    let characteristics = u16le(b, coff + 18)?;
    let opt = coff + 20;
    let magic = u16le(b, opt)?;
    let is_64bit = magic == 0x20b;
    if magic != 0x10b && magic != 0x20b {
        return Err(PeError::BadPeMagic);
    }
    let entry_point_rva = u32le(b, opt + 16).unwrap_or(0);
    let image_base = if is_64bit {
        u64le(b, opt + 24).unwrap_or(0)
    } else {
        u32le(b, opt + 28).unwrap_or(0) as u64
    };
    // Data directories start at opt+96 (PE32) / opt+112 (PE32+).
    let dd_base = opt + if is_64bit { 112 } else { 96 };
    let num_dirs = u32le(b, opt + if is_64bit { 108 } else { 92 }).unwrap_or(0);
    let dir = |idx: u32| -> (u32, u32) {
        if idx >= num_dirs || idx >= 16 {
            return (0, 0);
        }
        let off = dd_base + (idx as usize) * 8;
        if off + 8 > opt + opt_size {
            return (0, 0);
        }
        (u32le(b, off).unwrap_or(0), u32le(b, off + 4).unwrap_or(0))
    };
    let (export_rva, _export_size) = dir(0);
    let (import_rva, _import_size) = dir(1);
    let (_rsrc_rva, rsrc_size) = dir(2);
    let (_cert_rva, cert_size) = dir(4);

    // Section table.
    let sec_table = opt + opt_size;
    let mut sections: Vec<Section> = Vec::new();
    for i in 0..num_sections as usize {
        let off = sec_table + i * 40;
        let hdr = match b.get(off..off + 40) {
            Some(h) => h,
            None => break,
        };
        let name_bytes = &hdr[0..8];
        let name_end = name_bytes.iter().position(|&c| c == 0).unwrap_or(8);
        let name: String = name_bytes[..name_end].iter().map(|&c| c as char).collect();
        let raw_size = u32le(hdr, 16).unwrap_or(0);
        let raw_ptr = u32le(hdr, 20).unwrap_or(0);
        let raw = b
            .get(raw_ptr as usize..(raw_ptr as usize).saturating_add(raw_size as usize))
            .unwrap_or(&[]);
        sections.push(Section {
            name,
            virtual_size: u32le(hdr, 8).unwrap_or(0),
            virtual_address: u32le(hdr, 12).unwrap_or(0),
            raw_size,
            raw_ptr,
            characteristics: u32le(hdr, 36).unwrap_or(0),
            entropy: shannon_entropy(raw),
        });
    }

    // Overlay: file bytes beyond the end of the last raw section.
    let mut content_end = 0usize;
    for s in &sections {
        content_end = content_end.max((s.raw_ptr as usize).saturating_add(s.raw_size as usize));
    }
    let overlay_size = if content_end > 0 && b.len() > content_end {
        b.len() - content_end
    } else {
        0
    };

    let entry_in_rwx_section = sections.iter().any(|s| {
        entry_point_rva >= s.virtual_address
            && entry_point_rva
                < s.virtual_address
                    .saturating_add(s.virtual_size.max(s.raw_size))
            && s.rwx()
    });
    let entry_in_last_section = sections
        .last()
        .map(|s| {
            entry_point_rva >= s.virtual_address
                && entry_point_rva
                    < s.virtual_address
                        .saturating_add(s.virtual_size.max(s.raw_size))
        })
        .unwrap_or(false);

    // Imports.
    let mut imported_dlls = Vec::new();
    let mut imported_functions = Vec::new();
    let mut ordinal_import_count = 0usize;
    if import_rva != 0 {
        if let Some(mut desc_off) = rva_to_offset(&sections, import_rva) {
            for _ in 0..MAX_IMPORT_DESCRIPTORS {
                let desc = match b.get(desc_off..desc_off + 20) {
                    Some(d) => d,
                    None => break,
                };
                let oft_rva = u32le(desc, 0).unwrap_or(0);
                let name_rva = u32le(desc, 12).unwrap_or(0);
                let ft_rva = u32le(desc, 16).unwrap_or(0);
                if oft_rva == 0 && name_rva == 0 && ft_rva == 0 {
                    break;
                }
                if let Some(noff) = rva_to_offset(&sections, name_rva) {
                    if let Some(dll) = read_c_string(b, noff) {
                        imported_dlls.push(dll.to_ascii_lowercase());
                    }
                }
                let thunk_rva = if oft_rva != 0 { oft_rva } else { ft_rva };
                if let Some(mut toff) = rva_to_offset(&sections, thunk_rva) {
                    let step = if is_64bit { 8 } else { 4 };
                    let ordinal_flag: u64 = if is_64bit {
                        0x8000_0000_0000_0000
                    } else {
                        0x8000_0000
                    };
                    for _ in 0..MAX_THUNKS {
                        let val = if is_64bit {
                            u64le(b, toff).unwrap_or(0)
                        } else {
                            u32le(b, toff).unwrap_or(0) as u64
                        };
                        if val == 0 {
                            break;
                        }
                        if val & ordinal_flag != 0 {
                            ordinal_import_count += 1;
                        } else if let Some(foff) = rva_to_offset(&sections, val as u32) {
                            // IMAGE_IMPORT_BY_NAME: 2-byte hint then name.
                            if let Some(fname) = read_c_string(b, foff + 2) {
                                if imported_functions.len() < MAX_THUNKS {
                                    imported_functions.push(fname);
                                }
                            }
                        }
                        toff += step;
                    }
                }
                desc_off += 20;
            }
        }
    }

    // Exports: count from the export directory's NumberOfNames.
    let mut export_count = 0usize;
    if export_rva != 0 {
        if let Some(eoff) = rva_to_offset(&sections, export_rva) {
            export_count = u32le(b, eoff + 24).unwrap_or(0) as usize;
        }
    }

    Ok(Some(PeInfo {
        machine,
        num_sections,
        is_64bit,
        characteristics,
        entry_point_rva,
        image_base,
        sections,
        imported_dlls,
        imported_functions,
        ordinal_import_count,
        export_count,
        has_authenticode_table: cert_size > 0,
        has_resource_dir: rsrc_size > 0,
        overlay_size,
        entry_in_rwx_section,
        entry_in_last_section,
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a synthetic PE32+ with one .text section and an import directory
    /// importing one named function + one ordinal from kernel32.dll.
    pub fn build_test_pe() -> Vec<u8> {
        let mut v = vec![0u8; 0x600];
        v[0] = b'M';
        v[1] = b'Z';
        v[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        v[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // machine
        v[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
        v[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes()); // opt size
        let opt = coff + 20; // 0x98
        v[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        v[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
        v[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // num dirs
        let dd = opt + 112;
        // import directory (index 1) at RVA 0x1100
        v[dd + 8..dd + 12].copy_from_slice(&0x1100u32.to_le_bytes());
        v[dd + 12..dd + 16].copy_from_slice(&40u32.to_le_bytes());
        // section header at opt+0xF0
        let sec = opt + 0xF0;
        v[sec..sec + 6].copy_from_slice(b".text\0");
        v[sec + 8..sec + 12].copy_from_slice(&0x400u32.to_le_bytes()); // vsize
        v[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // vaddr
        v[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes()); // raw size
        v[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        v[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // R+X
                                                                              // Import descriptor at file offset 0x300 (RVA 0x1100)
        let d = 0x300;
        v[d..d + 4].copy_from_slice(&0x1140u32.to_le_bytes()); // OFT RVA
        v[d + 12..d + 16].copy_from_slice(&0x1180u32.to_le_bytes()); // name RVA
        v[d + 16..d + 20].copy_from_slice(&0x1160u32.to_le_bytes()); // FT RVA
                                                                     // OFT at 0x340: [name RVA 0x11A0, ordinal, 0]
        let oft = 0x340;
        v[oft..oft + 8].copy_from_slice(&0x11A0u64.to_le_bytes());
        v[oft + 8..oft + 16].copy_from_slice(&0x8000_0000_0000_0042u64.to_le_bytes());
        // DLL name at 0x380
        v[0x380..0x380 + 13].copy_from_slice(b"KERNEL32.dll\0");
        // Function name at 0x3A2 (hint at 0x3A0)
        v[0x3A2..0x3A2 + 13].copy_from_slice(b"CreateThread\0");
        v
    }

    #[test]
    fn non_pe_is_none() {
        assert_eq!(parse_pe(b"hello world, not an exe"), Ok(None));
    }
    #[test]
    fn truncated_mz_errors_not_panics() {
        assert!(parse_pe(b"MZ").is_err());
    }
    #[test]
    fn parses_minimal_pe_legacy_fixture() {
        let mut v = vec![0u8; 256];
        v[0] = b'M';
        v[1] = b'Z';
        v[0x3c] = 0x80;
        v[0x80..0x84].copy_from_slice(b"PE\0\0");
        v[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        v[0x86..0x88].copy_from_slice(&3u16.to_le_bytes());
        v[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        let info = parse_pe(&v).unwrap().unwrap();
        assert!(info.is_64bit);
        assert_eq!(info.num_sections, 3);
    }
    #[test]
    fn deep_parse_imports_and_sections() {
        let v = build_test_pe();
        let info = parse_pe(&v).unwrap().unwrap();
        assert_eq!(info.sections.len(), 1);
        assert_eq!(info.sections[0].name, ".text");
        assert!(info.sections[0].executable());
        assert!(!info.sections[0].rwx());
        assert_eq!(info.imported_dlls, vec!["kernel32.dll".to_string()]);
        assert_eq!(info.imported_functions, vec!["CreateThread".to_string()]);
        assert_eq!(info.ordinal_import_count, 1);
        assert_eq!(info.entry_point_rva, 0x1000);
        assert!(!info.has_authenticode_table);
    }
    #[test]
    fn overlay_is_measured() {
        let mut v = build_test_pe();
        let before = parse_pe(&v).unwrap().unwrap().overlay_size;
        assert_eq!(before, 0);
        v.extend_from_slice(&[0xAA; 128]);
        let info = parse_pe(&v).unwrap().unwrap();
        assert_eq!(info.overlay_size, 128);
    }
    #[test]
    fn entropy_sanity() {
        assert!(shannon_entropy(&[0u8; 1000]) < 0.01);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!(shannon_entropy(&all) > 7.9);
    }
    #[test]
    fn fuzz_truncations_never_panic() {
        let v = build_test_pe();
        for cut in 0..v.len() {
            let _ = parse_pe(&v[..cut]);
        }
        // Random corruption at every 37th byte.
        let mut w = v.clone();
        for i in (0..w.len()).step_by(37) {
            w[i] = w[i].wrapping_mul(131).wrapping_add(7);
            let _ = parse_pe(&w);
        }
    }
}

//! Explainable heuristic scoring. Every point is attached to a named reason;
//! a score alone never deletes a file — see scanner::Verdict bands. The scorer
//! combines filename traits, script-content indicators (scripts.rs) and deep
//! PE structure (pe.rs): sections, imports, overlay, entry-point placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub indicator: String,
    pub points: u32,
}
#[derive(Debug, Clone, Default)]
pub struct HeuristicReport {
    pub score: u32,
    pub findings: Vec<Finding>,
}

impl HeuristicReport {
    pub fn absorb(&mut self, findings: Vec<Finding>) {
        for f in findings {
            self.score += f.points;
            self.findings.push(f);
        }
    }
}

const INJECTION_IMPORTS: [&str; 3] = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"];
const INJECTION_IMPORTS_ALT: [&str; 3] = ["VirtualAlloc", "VirtualProtect", "CreateRemoteThread"];
const DOWNLOAD_IMPORTS: [&str; 2] = ["URLDownloadToFileA", "URLDownloadToFileW"];
const EXEC_IMPORTS: [&str; 3] = ["WinExec", "ShellExecuteA", "ShellExecuteW"];
const PERSISTENCE_IMPORTS: [&str; 2] = ["RegSetValueExA", "RegSetValueExW"];
const KEYLOG_IMPORTS: [&str; 2] = ["GetAsyncKeyState", "SetWindowsHookExA"];

pub fn analyse(bytes: &[u8], file_name: &str) -> HeuristicReport {
    let mut r = HeuristicReport::default();
    let lower = file_name.to_ascii_lowercase();

    // Script content rules feed the same scorer.
    if crate::scripts::is_script_file(file_name) {
        r.absorb(crate::scripts::analyse_script(bytes, file_name));
    }

    let mut add = |cond: bool, name: &str, pts: u32| {
        if cond {
            r.score += pts;
            r.findings.push(Finding {
                indicator: name.into(),
                points: pts,
            });
        }
    };

    // Filename traits.
    add(
        lower.ends_with(".exe")
            && bytes.starts_with(b"MZ")
            && crate::pe::parse_pe(bytes)
                .map(|p| p.is_none())
                .unwrap_or(true),
        "extension_claims_executable_but_pe_invalid",
        25,
    );
    add(
        lower.matches('.').count() >= 2 && (lower.ends_with(".exe") || lower.ends_with(".scr")),
        "double_extension_executable",
        20,
    );
    add(
        crate::signatures::find_pattern(bytes, b"powershell -e").is_some()
            || crate::signatures::find_pattern(bytes, b"powershell -E").is_some(),
        "script_invokes_encoded_powershell",
        30,
    );
    add(
        crate::signatures::find_pattern(bytes, b"vssadmin delete").is_some(),
        "script_references_shadow_copy_deletion",
        35,
    );
    add(
        crate::signatures::find_pattern(bytes, b"certutil -").is_some(),
        "script_references_certutil_download_pattern",
        15,
    );

    // Deep PE structure.
    if let Ok(Some(pe)) = crate::pe::parse_pe(bytes) {
        let has_import = |names: &[&str]| {
            names
                .iter()
                .any(|n| pe.imported_functions.iter().any(|f| f == n))
        };
        let has_all = |names: &[&str]| {
            names
                .iter()
                .all(|n| pe.imported_functions.iter().any(|f| f == n))
        };
        add(pe.sections.iter().any(|s| s.rwx()), "pe_section_rwx", 30);
        add(
            pe.sections
                .iter()
                .any(|s| s.raw_size >= 4096 && s.entropy > 7.2),
            "pe_section_high_entropy_packed_or_encrypted",
            15,
        );
        add(
            pe.sections.iter().any(|s| s.name.is_empty()),
            "pe_section_unnamed",
            8,
        );
        add(pe.entry_in_rwx_section, "pe_entry_point_in_rwx_section", 25);
        add(
            pe.entry_in_last_section && pe.sections.len() > 1,
            "pe_entry_point_in_last_section",
            10,
        );
        add(
            pe.overlay_size > 65_536,
            "pe_large_overlay_appended_data",
            12,
        );
        add(
            pe.overlay_size > 0 && pe.overlay_size <= 65_536,
            "pe_overlay_present",
            4,
        );
        add(
            has_all(&INJECTION_IMPORTS) || has_all(&INJECTION_IMPORTS_ALT),
            "imports_process_injection_combo",
            35,
        );
        add(
            has_import(&DOWNLOAD_IMPORTS) && has_import(&EXEC_IMPORTS),
            "imports_download_and_execute_combo",
            25,
        );
        add(
            has_import(&PERSISTENCE_IMPORTS) && has_import(&DOWNLOAD_IMPORTS),
            "imports_persistence_and_download_combo",
            15,
        );
        add(
            has_import(&KEYLOG_IMPORTS),
            "imports_input_capture_apis",
            15,
        );
        add(
            pe.imported_functions.is_empty()
                && pe.ordinal_import_count == 0
                && !pe.sections.is_empty(),
            "pe_no_imports_atypical",
            10,
        );
        add(
            !pe.has_authenticode_table && !pe.has_resource_dir,
            "pe_unsigned_and_no_resources",
            6,
        );
        add(
            pe.sections
                .iter()
                .any(|s| s.virtual_size > 0 && s.raw_size == 0 && s.executable()),
            "pe_executable_section_with_no_raw_data",
            12,
        );
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clean_file_scores_zero() {
        assert_eq!(analyse(b"hello", "notes.txt").score, 0);
    }
    #[test]
    fn shadow_deletion_is_flagged_with_reason() {
        let rep = analyse(b"run vssadmin delete shadows", "x.bat");
        assert!(rep.score >= 35);
        assert!(!rep.findings.is_empty());
    }
    #[test]
    fn benign_pe_scores_low() {
        let v = crate::pe::tests::build_test_pe();
        let rep = analyse(&v, "app.exe");
        // One named import (CreateThread), no bad traits: only possible small
        // points are unsigned/no-resources (+6). Must stay in LowAnomaly.
        assert!(
            rep.score < 20,
            "score {} findings {:?}",
            rep.score,
            rep.findings
        );
    }
    #[test]
    fn rwx_section_flagged() {
        let mut v = crate::pe::tests::build_test_pe();
        // Flip .text characteristics to RWX (offset: sec header at 0x98+0xF0=0x188, +36).
        v[0x188 + 36..0x188 + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes());
        let rep = analyse(&v, "app.exe");
        let names: Vec<&str> = rep.findings.iter().map(|f| f.indicator.as_str()).collect();
        assert!(names.contains(&"pe_section_rwx"), "findings: {names:?}");
        assert!(
            names.contains(&"pe_entry_point_in_rwx_section"),
            "findings: {names:?}"
        );
    }
}

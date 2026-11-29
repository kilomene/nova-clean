//! Phase 2 measurement harness — REAL measured numbers only.
//!
//! Run: cargo run --release --example bench_defs -- [heavy-corpus-dir]
//!
//! Loads the SIGNED bundled definitions package (signatures/defs.db)
//! through the same Ed25519 verification the service uses, then measures
//! against a generated corpus of harmless fixtures only:
//!   * detection rate on the synthetic signature fixtures (EICAR + the
//!     self-authored NOVACLEAN-SYNTHETIC-TEST families) — malware class
//!     and PUA class reported SEPARATELY
//!   * false-positive rate on a clean corpus (text, binaries, clean PE,
//!     clean scripts, clean archives)
//!   * archive behaviour: inner detection, expansion-bomb bounding,
//!     partial verdicts (never clean) for incompletely inspected archives
//!   * throughput of the persistent-scan code path (the exact
//!     scan_bytes_with_db call the engine's serve mode answers), files/s
//!     and MB/s, plus the batch run_scan path for comparison
//!   * peak resident memory of the measuring process (VmHWM)
//!
//! The optional heavy corpus (real deflate bombs, tar.gz, thousands of
//! entries) is produced by tests/performance/gen_heavy_corpus.py — pass
//! its output directory as argv[1]. Nothing here makes competitive
//! claims: the seed database covers EICAR + synthetic test families by
//! design, and these numbers measure THIS corpus only.

use novaclean_engine::defdb::{defs_public_key, parse_and_verify};
use novaclean_engine::scan::{run_scan, CancelToken, ScanMode};
use novaclean_engine::scanner::{scan_bytes_with_db, Verdict};
use novaclean_engine::signatures::SignatureDb;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const ALPHA: &str = "NOVACLEAN-SYNTHETIC-TEST-TROJAN-ALPHA-4D2F9A1C";
const BETA: &str = "NOVACLEAN-SYNTHETIC-TEST-WORM-BETA-81C3E5D7";
const GAMMA: &str = "NOVACLEAN-SYNTHETIC-TEST-PUA-GAMMA-6B04F2A9";
const DELTA: &str = "NOVACLEAN-SYNTHETIC-TEST-RANSOM-DELTA-2E77B90C";
const EPSILON: &str = "NOVACLEAN-SYNTHETIC-TEST-DOWNLOADER-EPSILON-93A1C4B6";

fn prng_bytes(seed: u64, n: usize) -> Vec<u8> {
    let mut s = seed.max(1);
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        out.push((s >> 32) as u8);
    }
    out
}

/// Minimal stored (method 0) ZIP writer for fixtures.
fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let crc = novaclean_engine::hash::crc32(data);
        let offset = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_start = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Minimal synthetic PE32+ fixture (same construction as pe.rs's test
/// builder, duplicated here because that one is cfg(test)-only): one
/// .text section, imports CreateThread + one ordinal from KERNEL32.dll.
/// Perfectly benign — it is never executed, only parsed.
fn build_test_pe() -> Vec<u8> {
    let mut v = vec![0u8; 0x600];
    v[0] = b'M';
    v[1] = b'Z';
    v[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    v[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    v[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    v[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
    let opt = coff + 20;
    v[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    v[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let dd = opt + 112;
    v[dd + 8..dd + 12].copy_from_slice(&0x1100u32.to_le_bytes());
    v[dd + 12..dd + 16].copy_from_slice(&40u32.to_le_bytes());
    let sec = opt + 0xF0;
    v[sec..sec + 6].copy_from_slice(b".text\0");
    v[sec + 8..sec + 12].copy_from_slice(&0x400u32.to_le_bytes());
    v[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    v[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes());
    v[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    v[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    let d = 0x300;
    v[d..d + 4].copy_from_slice(&0x1140u32.to_le_bytes());
    v[d + 12..d + 16].copy_from_slice(&0x1180u32.to_le_bytes());
    v[d + 16..d + 20].copy_from_slice(&0x1160u32.to_le_bytes());
    let oft = 0x340;
    v[oft..oft + 8].copy_from_slice(&0x11A0u64.to_le_bytes());
    v[oft + 8..oft + 16].copy_from_slice(&0x8000_0000_0000_0042u64.to_le_bytes());
    v[0x380..0x380 + 13].copy_from_slice(b"KERNEL32.dll\0");
    v[0x3A2..0x3A2 + 13].copy_from_slice(b"CreateThread\0");
    v
}

fn peak_rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

fn main() {
    let today: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400;

    // ---- Load the SIGNED bundled database exactly as the service does ----
    let defs_path = Path::new("../../signatures/defs.db");
    let defs_text = std::fs::read_to_string(defs_path)
        .expect("signatures/defs.db must exist (build it with novaclean-defsign)");
    let loaded = parse_and_verify(&defs_text, &defs_public_key(), today)
        .expect("bundled definitions must verify against the compiled-in key");
    let db: SignatureDb = loaded.db;
    println!(
        "defs version={} counter={} hash_rules={} pattern_rules={} expired={}",
        loaded.meta.version,
        loaded.meta.counter,
        db.hash_rules.len(),
        db.pattern_rules.len(),
        loaded.expired
    );

    let root = std::env::temp_dir().join(format!("nc-bench-defs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // ---- Malware-class signature fixtures (expect ConfirmedMalware) ----
    let alpha_hash_fixture = format!(
        "NOVA Clean synthetic test fixture - Trojan.SynthAlpha\nThis harmless file exists only so the seed signature database carries a self-authored hash rule.\n{ALPHA}\n"
    );
    let gamma_hash_fixture = format!(
        "NOVA Clean synthetic test fixture - PUA.SynthGamma\nThis harmless file simulates bundled potentially-unwanted software for classification tests.\n{GAMMA}\n"
    );
    let malware_fixtures: Vec<(String, Vec<u8>)> = vec![
        ("eicar.com".into(), EICAR.to_vec()),
        (
            "alpha-hash.txt".into(),
            alpha_hash_fixture.clone().into_bytes(),
        ),
        (
            "alpha-pattern.bin".into(),
            [
                prng_bytes(7, 512).as_slice(),
                ALPHA.as_bytes(),
                prng_bytes(8, 512).as_slice(),
            ]
            .concat(),
        ),
        (
            "beta-script.ps1".into(),
            format!(
                "# synthetic worm test script (harmless)\n# marker: {BETA}\nWrite-Host 'test'\n"
            )
            .into_bytes(),
        ),
        (
            "delta-note.txt".into(),
            format!("SYNTHETIC RANSOM NOTE FIXTURE\n{DELTA}\nNo real encryption exists here.\n")
                .into_bytes(),
        ),
        (
            "epsilon-dropper.bat".into(),
            format!("@echo off\r\nREM synthetic downloader fixture {EPSILON}\r\necho test\r\n")
                .into_bytes(),
        ),
        (
            "eicar-in-zip.zip".into(),
            stored_zip(&[("eicar.com", EICAR)]),
        ),
        (
            "alpha-in-zip.zip".into(),
            stored_zip(&[("readme.txt", b"hello"), ("payload.bin", ALPHA.as_bytes())]),
        ),
    ];
    // Nested-archive expansion bomb: 4 levels x 8 copies of a 4 KiB leaf.
    let leaf = stored_zip(&[("leaf.bin", &vec![0u8; 4096])]);
    let mut level = leaf;
    for _ in 0..3 {
        let entries: Vec<(String, Vec<u8>)> = (0..8)
            .map(|i| (format!("n{i}.zip"), level.clone()))
            .collect();
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        level = stored_zip(&refs);
    }
    let bomb = level;

    let mut malware_hits = 0usize;
    for (name, data) in &malware_fixtures {
        let r = scan_bytes_with_db(data, name, &db, today);
        let hit = r.verdict == Verdict::ConfirmedMalware;
        if hit {
            malware_hits += 1;
        }
        println!(
            "fixture {name}: verdict={:?} class={} name={} confidence={}",
            r.verdict,
            r.classification(),
            r.threat_name.clone().unwrap_or_default(),
            r.confidence
        );
    }
    println!(
        "detection_rate_malware {}/{} = {:.1}%",
        malware_hits,
        malware_fixtures.len(),
        100.0 * malware_hits as f64 / malware_fixtures.len() as f64
    );

    // ---- PUA fixtures (expect PotentiallyUnwanted, NOT malware) ----
    let pua_fixtures: Vec<(String, Vec<u8>)> = vec![
        ("gamma-hash.txt".into(), gamma_hash_fixture.into_bytes()),
        (
            "gamma-pattern.bin".into(),
            [
                b"installer bundle ".as_slice(),
                GAMMA.as_bytes(),
                b" offer".as_slice(),
            ]
            .concat(),
        ),
    ];
    let mut pua_hits = 0usize;
    for (name, data) in &pua_fixtures {
        let r = scan_bytes_with_db(data, name, &db, today);
        if r.verdict == Verdict::PotentiallyUnwanted {
            pua_hits += 1;
        }
        println!(
            "fixture {name}: verdict={:?} class={} name={}",
            r.verdict,
            r.classification(),
            r.threat_name.clone().unwrap_or_default()
        );
    }
    println!(
        "detection_rate_pua {}/{} = {:.1}%",
        pua_hits,
        pua_fixtures.len(),
        100.0 * pua_hits as f64 / pua_fixtures.len() as f64
    );

    // ---- Archive edge cases ----
    let r = scan_bytes_with_db(&bomb, "bomb.zip", &db, today);
    let (extracted, unscanned) = r
        .archive
        .as_ref()
        .map(|a| (a.entries_extracted, a.entries_unscanned))
        .unwrap_or((0, 0));
    println!(
        "archive_bomb verdict={:?} extracted={} unscanned={} (bounded; partial never clean)",
        r.verdict, extracted, unscanned
    );
    let malformed = vec![0x50u8, 0x4b, 0x03, 0x04, 0xff, 0x00, 0x42];
    let r = scan_bytes_with_db(&malformed, "broken.zip", &db, today);
    println!("archive_malformed verdict={:?} (never clean)", r.verdict);

    // ---- Clean corpus: false positives ----
    let clean_dir = root.join("clean");
    std::fs::create_dir_all(&clean_dir).unwrap();
    let mut clean_count = 0usize;
    for i in 0..600 {
        let (name, data) = match i % 4 {
            0 => (
                format!("doc-{i}.txt"),
                format!(
                    "Quarterly report {i}\n{}\n",
                    "lorem ipsum dolor sit amet ".repeat(40)
                )
                .into_bytes(),
            ),
            1 => (format!("data-{i}.bin"), prng_bytes(0x9e37 + i as u64, 8192)),
            2 => (
                format!("log-{i}.log"),
                (0..200)
                    .map(|l| {
                        format!(
                            "2026-11-29T07:{:02}:{:02} INFO worker ok {l}\n",
                            l % 60,
                            l % 60
                        )
                    })
                    .collect::<String>()
                    .into_bytes(),
            ),
            _ => (
                format!("src-{i}.rs"),
                format!(
                    "// module {i}\npub fn f_{i}(x: u32) -> u32 {{ x.wrapping_mul({}) }}\n",
                    31 + i
                )
                .into_bytes(),
            ),
        };
        std::fs::write(clean_dir.join(name), data).unwrap();
        clean_count += 1;
    }
    std::fs::write(clean_dir.join("clean-pe.exe"), build_test_pe()).unwrap();
    clean_count += 1;
    std::fs::write(
        clean_dir.join("clean-script.ps1"),
        "Get-ChildItem C:\\Users | Select-Object Name\nWrite-Host 'inventory done'\n",
    )
    .unwrap();
    clean_count += 1;
    std::fs::write(
        clean_dir.join("clean-archive.zip"),
        stored_zip(&[
            ("a.txt", b"ordinary text"),
            ("b.txt", b"more ordinary text"),
        ]),
    )
    .unwrap();
    clean_count += 1;

    let mut fp_confirmed = 0usize;
    let mut fp_pua = 0usize;
    let mut heuristic_flags = 0usize;
    let mut partials = 0usize;
    let mut unknowns = 0usize;
    for entry in std::fs::read_dir(&clean_dir).unwrap() {
        let p = entry.unwrap().path();
        let data = std::fs::read(&p).unwrap();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let r = scan_bytes_with_db(&data, &name, &db, today);
        match r.verdict {
            Verdict::ConfirmedMalware => fp_confirmed += 1,
            Verdict::PotentiallyUnwanted => fp_pua += 1,
            Verdict::HighSuspicion | Verdict::MediumSuspicion | Verdict::LowAnomaly => {
                heuristic_flags += 1
            }
            Verdict::Partial => partials += 1,
            Verdict::Unknown => unknowns += 1,
            Verdict::Clean => {}
        }
    }
    println!(
        "clean_corpus files={} fp_confirmed={} fp_pua={} heuristic_flags={} partial={} unknown={}",
        clean_count, fp_confirmed, fp_pua, heuristic_flags, partials, unknowns
    );
    println!(
        "false_positive_rate {:.3}% (confirmed+pua over clean corpus)",
        100.0 * (fp_confirmed + fp_pua) as f64 / clean_count as f64
    );

    // ---- Throughput: persistent-scan code path (serve mode's inner call) ----
    let files: Vec<PathBuf> = std::fs::read_dir(&clean_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let contents: Vec<Vec<u8>> = files.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let total_mb: f64 = contents.iter().map(|c| c.len() as f64).sum::<f64>() / 1_048_576.0;
    let t0 = Instant::now();
    let mut scanned = 0usize;
    for (p, data) in files.iter().zip(contents.iter()) {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let _ = scan_bytes_with_db(data, &name, &db, today);
        scanned += 1;
    }
    let wall = t0.elapsed().as_secs_f64();
    println!(
        "throughput_serve_path files={} wall_s={:.3} files_per_sec={:.1} mb_per_sec={:.2}",
        scanned,
        wall,
        scanned as f64 / wall,
        total_mb / wall
    );

    // ---- Throughput: batch run_scan path (disk, cache cold) ----
    let cancel = CancelToken::new();
    let t0 = Instant::now();
    let stats = run_scan(
        &ScanMode::Custom(vec![clean_dir.clone()]),
        &db,
        today,
        None,
        &cancel,
        &|_| {},
    );
    let wall = t0.elapsed().as_secs_f64();
    println!(
        "throughput_batch files_scanned={} bytes={} wall_s={:.3} files_per_sec={:.1} detections={} errors={}",
        stats.files_scanned,
        stats.bytes_scanned,
        wall,
        stats.files_scanned as f64 / wall,
        stats.detections,
        stats.errors.len()
    );

    // ---- Heavy corpus (optional; generated by gen_heavy_corpus.py) ----
    if let Some(heavy) = std::env::args().nth(1) {
        let heavy = PathBuf::from(heavy);
        let mut rows = Vec::new();
        for entry in std::fs::read_dir(&heavy).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().map(|e| e == "json").unwrap_or(false) {
                continue;
            }
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let data = std::fs::read(&p).unwrap();
            let t0 = Instant::now();
            let r = scan_bytes_with_db(&data, &name, &db, today);
            let ms = t0.elapsed().as_millis();
            let (ex, un) = r
                .archive
                .as_ref()
                .map(|a| (a.entries_extracted, a.entries_unscanned))
                .unwrap_or((0, 0));
            rows.push(format!(
                "heavy {name}: size={} verdict={:?} class={} extracted={} unscanned={} ms={}",
                data.len(),
                r.verdict,
                r.classification(),
                ex,
                un,
                ms
            ));
        }
        rows.sort();
        for row in rows {
            println!("{row}");
        }
    }

    println!("peak_rss_kb {}", peak_rss_kb());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::io::stdout().flush();
}

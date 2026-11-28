//! Harmless ransomware SIMULATOR test: creates its own synthetic documents in
//! its own temp directory, "encrypts" them (XOR) and renames them to .locked
//! at high speed while feeding the behaviour monitor — the guard must flag
//! it. A slow, backup-like pattern over the same files must NOT be flagged.
//! No real documents are ever touched: everything lives under a temp dir
//! named for this test and is deleted afterwards.
use novaclean_engine::behaviour::{BehaviourEvent, BehaviourMonitor, BehaviourPolicy, EventKind};
use std::path::PathBuf;

fn sim_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("nc-ransom-sim-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn simulator_is_flagged_by_behaviour_guard() {
    let dir = sim_dir();
    let mut monitor = BehaviourMonitor::new(BehaviourPolicy::default());
    let mut incident = None;
    // Create 40 synthetic documents.
    let mut docs = Vec::new();
    for i in 0..40 {
        let p = dir.join(format!("synthetic-doc-{i}.txt"));
        std::fs::write(&p, format!("harmless synthetic content {i}")).unwrap();
        docs.push(p);
    }
    // Simulate rapid encryption + rename, all inside a 5-second window.
    let mut ts = 10_000u64;
    for (i, p) in docs.iter().enumerate() {
        let data = std::fs::read(p).unwrap();
        let xored: Vec<u8> = data.iter().map(|b| b ^ 0x5A).collect();
        std::fs::write(p, &xored).unwrap();
        let r = monitor.observe(BehaviourEvent {
            ts_secs: ts,
            process: "simulator.exe".into(),
            kind: EventKind::FileModified {
                path: p.display().to_string(),
                high_entropy_content: true,
            },
        });
        if r.is_some() {
            incident = r;
        }
        let locked = dir.join(format!("synthetic-doc-{i}.txt.locked"));
        std::fs::rename(p, &locked).unwrap();
        let r = monitor.observe(BehaviourEvent {
            ts_secs: ts,
            process: "simulator.exe".into(),
            kind: EventKind::FileRenamed {
                from: p.display().to_string(),
                to: locked.display().to_string(),
            },
        });
        if r.is_some() {
            incident = r;
        }
        if i % 10 == 9 {
            ts += 1;
        }
    }
    let inc = incident.expect("simulator must be flagged");
    assert!(inc.score >= 60);
    assert!(inc.files_affected >= 20);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn slow_backup_like_activity_is_not_flagged() {
    let mut monitor = BehaviourMonitor::new(BehaviourPolicy::default());
    // Same volume, spread over an hour, from a backup-named process, no renames.
    for i in 0..40u64 {
        let r = monitor.observe(BehaviourEvent {
            ts_secs: 20_000 + i * 90,
            process: "my-backup-tool.exe".into(),
            kind: EventKind::FileModified {
                path: format!("doc{i}.txt"),
                high_entropy_content: false,
            },
        });
        assert!(r.is_none(), "backup-like activity must not trigger");
    }
}

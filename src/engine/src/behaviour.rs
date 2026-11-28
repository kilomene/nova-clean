//! Behavioural monitoring (Phase 6): sliding-window analysis of file and
//! process events. The monitor scores *patterns*, never single innocent
//! events: rapid mass modification, rename storms to suspicious extensions,
//! high-entropy rewrites, and recovery-destruction commands (shadow-copy
//! deletion, recovery disable). It produces scored, explainable incidents.
//!
//! Containment policy: the engine NEVER terminates a process itself. It
//! recommends an action; the service may act only when the policy flag
//! `terminate_allowed` is explicitly enabled by the owner (default OFF).
//! Processes on the owner's allowlist (backup tools) are observed but never
//! scored — a backup burst must not look like ransomware.

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub enum EventKind {
    FileCreated {
        path: String,
    },
    FileModified {
        path: String,
        high_entropy_content: bool,
    },
    FileRenamed {
        from: String,
        to: String,
    },
    FileDeleted {
        path: String,
    },
    ProcessCommand {
        cmdline: String,
    },
}

#[derive(Debug, Clone)]
pub struct BehaviourEvent {
    /// Caller-supplied clock (seconds). The service uses wall time; tests use
    /// a synthetic clock so windows are deterministic.
    pub ts_secs: u64,
    pub process: String,
    pub kind: EventKind,
}

#[derive(Debug, Clone)]
pub struct BehaviourPolicy {
    pub window_secs: u64,
    pub mass_modify_threshold: usize,
    pub rename_threshold: usize,
    pub incident_threshold: u32,
    /// Default false. When false, incidents recommend notify-and-record only.
    pub terminate_allowed: bool,
    /// Process names (lowercased substrings) that are never scored.
    pub process_allowlist: Vec<String>,
}
impl Default for BehaviourPolicy {
    fn default() -> Self {
        Self {
            window_secs: 10,
            mass_modify_threshold: 20,
            rename_threshold: 10,
            incident_threshold: 60,
            terminate_allowed: false,
            process_allowlist: vec![
                "robocopy".into(),
                "veeam".into(),
                "backup".into(),
                "restic".into(),
                "borg".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Containment {
    NotifyAndRecord,
    TerminateProcessRecommended,
}

#[derive(Debug, Clone)]
pub struct Incident {
    pub process: String,
    pub score: u32,
    pub indicators: Vec<String>,
    pub first_ts: u64,
    pub last_ts: u64,
    pub files_affected: usize,
    pub containment: Containment,
}

const RANSOM_EXTENSIONS: [&str; 12] = [
    ".locked", ".enc", ".crypt", ".crypto", ".ryk", ".wallet", ".locky", ".cerber", ".zepto",
    ".odin", ".thor", ".aesir",
];

fn extension_of(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    match lower.rfind('.') {
        Some(i) if i > 0 => lower[i..].to_string(),
        _ => String::new(),
    }
}

fn is_recovery_destruction(cmdline: &str) -> Option<&'static str> {
    let c = cmdline.to_ascii_lowercase();
    if c.contains("vssadmin") && c.contains("delete") && c.contains("shadow") {
        Some("shadow_copy_deletion_command")
    } else if c.contains("bcdedit") && c.contains("recoveryenabled") && c.contains("no") {
        Some("recovery_disable_command")
    } else if c.contains("wbadmin")
        && c.contains("delete")
        && (c.contains("catalog") || c.contains("backup"))
    {
        Some("backup_catalog_deletion_command")
    } else if c.contains("wmic") && c.contains("shadowcopy") && c.contains("delete") {
        Some("shadow_copy_deletion_wmi")
    } else {
        None
    }
}

#[derive(Default)]
struct ProcessWindow {
    modified_files: HashSet<String>,
    high_entropy_mods: usize,
    renames: usize,
    suspicious_ext_renames: usize,
    events: Vec<(u64, EventKind)>,
    first_ts: u64,
    last_ts: u64,
}

pub struct BehaviourMonitor {
    policy: BehaviourPolicy,
    windows: HashMap<String, ProcessWindow>,
    last_incident: HashMap<String, (u64, u32)>, // process -> (ts, score)
}

impl BehaviourMonitor {
    pub fn new(policy: BehaviourPolicy) -> Self {
        Self {
            policy,
            windows: HashMap::new(),
            last_incident: HashMap::new(),
        }
    }

    fn allowlisted(&self, process: &str) -> bool {
        let p = process.to_ascii_lowercase();
        self.policy
            .process_allowlist
            .iter()
            .any(|a| p.contains(a.as_str()))
    }

    /// Feed one event; returns an incident when the process's window score
    /// crosses the threshold (with repeat suppression: a process re-alerts
    /// only after the suppression interval or a materially higher score).
    pub fn observe(&mut self, ev: BehaviourEvent) -> Option<Incident> {
        let process = ev.process.clone();
        if self.allowlisted(&process) {
            return None;
        }
        // Recovery-destruction commands are single-event critical signals.
        if let EventKind::ProcessCommand { cmdline } = &ev.kind {
            if let Some(indicator) = is_recovery_destruction(cmdline) {
                let incident = Incident {
                    process: process.clone(),
                    score: 90,
                    indicators: vec![indicator.to_string()],
                    first_ts: ev.ts_secs,
                    last_ts: ev.ts_secs,
                    files_affected: 0,
                    containment: if self.policy.terminate_allowed {
                        Containment::TerminateProcessRecommended
                    } else {
                        Containment::NotifyAndRecord
                    },
                };
                if self.should_emit(&process, ev.ts_secs, incident.score) {
                    self.last_incident
                        .insert(process, (ev.ts_secs, incident.score));
                    return Some(incident);
                }
                return None;
            }
        }

        // Compute the window aggregates into locals; the mutable borrow of
        // the window ends before the emit check touches other state.
        let (score, indicators, modified, first_ts, last_ts) = {
            let window = self.windows.entry(process.clone()).or_default();
            window.last_ts = ev.ts_secs;
            // Prune outside the sliding window.
            let cutoff = ev.ts_secs.saturating_sub(self.policy.window_secs);
            window.events.retain(|(ts, _)| *ts >= cutoff);
            window.events.push((ev.ts_secs, ev.kind.clone()));
            // Recompute window aggregates from retained events (exact, no drift).
            window.modified_files.clear();
            window.high_entropy_mods = 0;
            window.renames = 0;
            window.suspicious_ext_renames = 0;
            let mut first = u64::MAX;
            for (ts, kind) in &window.events {
                first = first.min(*ts);
                match kind {
                    EventKind::FileModified {
                        path,
                        high_entropy_content,
                    } => {
                        window.modified_files.insert(path.clone());
                        if *high_entropy_content {
                            window.high_entropy_mods += 1;
                        }
                    }
                    EventKind::FileCreated { path } => {
                        window.modified_files.insert(path.clone());
                    }
                    EventKind::FileRenamed { to, .. } => {
                        window.renames += 1;
                        if RANSOM_EXTENSIONS.contains(&extension_of(to).as_str()) {
                            window.suspicious_ext_renames += 1;
                        }
                    }
                    _ => {}
                }
            }
            window.first_ts = if first == u64::MAX { ev.ts_secs } else { first };

            let mut score = 0u32;
            let mut indicators: Vec<String> = Vec::new();
            let modified = window.modified_files.len();
            if modified >= self.policy.mass_modify_threshold {
                score += 50;
                indicators.push(format!("mass_file_modification:{modified}_files_in_window"));
                if modified >= self.policy.mass_modify_threshold * 2 {
                    score += 20;
                    indicators.push("mass_file_modification_escalated".into());
                }
            }
            if window.suspicious_ext_renames >= self.policy.rename_threshold {
                score += 30;
                indicators.push(format!(
                    "rename_storm_to_ransom_extensions:{}",
                    window.suspicious_ext_renames
                ));
            } else if window.renames >= self.policy.rename_threshold * 2 {
                score += 10;
                indicators.push(format!("rename_storm:{}", window.renames));
            }
            if modified >= 10 && window.high_entropy_mods * 5 >= modified * 3 {
                score += 20;
                indicators.push("majority_high_entropy_rewrites".into());
            }
            (score, indicators, modified, window.first_ts, window.last_ts)
        };

        if score >= self.policy.incident_threshold && self.should_emit(&process, ev.ts_secs, score)
        {
            self.last_incident
                .insert(process.clone(), (ev.ts_secs, score));
            return Some(Incident {
                process,
                score,
                indicators,
                first_ts,
                last_ts,
                files_affected: modified,
                containment: if self.policy.terminate_allowed && score >= 90 {
                    Containment::TerminateProcessRecommended
                } else {
                    Containment::NotifyAndRecord
                },
            });
        }
        None
    }

    fn should_emit(&self, process: &str, ts: u64, score: u32) -> bool {
        match self.last_incident.get(process) {
            None => true,
            Some((last_ts, last_score)) => {
                ts.saturating_sub(*last_ts) >= 30 || score >= last_score + 20
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts: u64, proc_name: &str, kind: EventKind) -> BehaviourEvent {
        BehaviourEvent {
            ts_secs: ts,
            process: proc_name.into(),
            kind,
        }
    }

    #[test]
    fn ransomware_burst_triggers_incident() {
        let mut m = BehaviourMonitor::new(BehaviourPolicy::default());
        let mut incident = None;
        for i in 0..30u64 {
            let r = m.observe(ev(
                100 + i / 10,
                "evil.exe",
                EventKind::FileModified {
                    path: format!("doc{i}.docx"),
                    high_entropy_content: true,
                },
            ));
            if r.is_some() {
                incident = r;
            }
            let r2 = m.observe(ev(
                100 + i / 10,
                "evil.exe",
                EventKind::FileRenamed {
                    from: format!("doc{i}.docx"),
                    to: format!("doc{i}.docx.locked"),
                },
            ));
            if r2.is_some() {
                incident = r2;
            }
        }
        let inc = incident.expect("burst must be flagged");
        assert!(inc.score >= 60, "score {}", inc.score);
        assert_eq!(inc.containment, Containment::NotifyAndRecord); // default policy: no termination
    }

    #[test]
    fn normal_document_editing_does_not_trigger() {
        let mut m = BehaviourMonitor::new(BehaviourPolicy::default());
        for i in 0..8u64 {
            let r = m.observe(ev(
                200 + i * 3,
                "winword.exe",
                EventKind::FileModified {
                    path: format!("report{i}.docx"),
                    high_entropy_content: false,
                },
            ));
            assert!(r.is_none());
        }
    }

    #[test]
    fn allowlisted_backup_burst_does_not_trigger() {
        let mut m = BehaviourMonitor::new(BehaviourPolicy::default());
        for i in 0..60u64 {
            let r = m.observe(ev(
                300 + i / 10,
                "veeam-backup.exe",
                EventKind::FileModified {
                    path: format!("f{i}.dat"),
                    high_entropy_content: true,
                },
            ));
            assert!(r.is_none(), "backup tool must never be scored");
        }
    }

    #[test]
    fn shadow_deletion_command_is_single_event_incident() {
        let mut m = BehaviourMonitor::new(BehaviourPolicy::default());
        let inc = m.observe(ev(
            400,
            "evil.exe",
            EventKind::ProcessCommand {
                cmdline: "vssadmin delete shadows /all /quiet".into(),
            },
        ));
        assert!(inc.is_some());
        assert_eq!(inc.unwrap().indicators[0], "shadow_copy_deletion_command");
    }

    #[test]
    fn slow_modification_below_window_rate_does_not_trigger() {
        let mut m = BehaviourMonitor::new(BehaviourPolicy::default());
        // 30 files but spread over 300 seconds: window never holds 20.
        for i in 0..30u64 {
            let r = m.observe(ev(
                500 + i * 10,
                "editor.exe",
                EventKind::FileModified {
                    path: format!("f{i}.txt"),
                    high_entropy_content: false,
                },
            ));
            assert!(r.is_none());
        }
    }

    #[test]
    fn terminate_only_recommended_when_policy_allows() {
        let policy = BehaviourPolicy {
            terminate_allowed: true,
            ..Default::default()
        };
        let mut m = BehaviourMonitor::new(policy);
        let inc = m.observe(ev(
            700,
            "evil.exe",
            EventKind::ProcessCommand {
                cmdline: "bcdedit /set recoveryenabled no".into(),
            },
        ));
        // Score 90 command incident + terminate_allowed → recommendation on.
        assert_eq!(
            inc.unwrap().containment,
            Containment::TerminateProcessRecommended
        );
    }
}

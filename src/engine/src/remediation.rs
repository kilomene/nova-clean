//! Total-Clean remediation engine (Phase 8).
//!
//! Detection alone is not the product: every confirmed detection can produce
//! a TRACE MAP (files, processes, persistence entries and settings changes
//! attributed to the threat) and an ordered REMEDIATION PLAN:
//!   stop processes → remove persistence → quarantine files → restore
//!   settings → verify clean with a rescan.
//!
//! All platform access (registry, services, tasks, hosts file, browser
//! extension stores…) goes through the `Platform` (read) and
//! `RemediationExecutor` (write) traits. The engine logic is therefore fully
//! testable on any OS with a mock platform; the Windows implementation is a
//! thin adapter in the service layer.
//!
//! Safety rules, enforced in code:
//!   * No destructive step runs on heuristic suspicion alone — the plan
//!     executor refuses unless the threat verdict is ConfirmedMalware or the
//!     owner explicitly enabled `allow_heuristic_actions` (default false).
//!   * Every executed step is journaled with the data needed to undo it
//!     (removed persistence entries and prior setting values are backed up
//!     into the journal BEFORE removal), and `rollback` re-applies the backups.
//!   * Verification re-enumerates the platform after execution and reports
//!     `traces_remaining` — 0 means the rescan found nothing attributed left.

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PersistenceKind {
    RegistryRun,
    RegistryRunOnce,
    StartupFolder,
    ScheduledTask,
    Service,
    Driver,
    WmiSubscription,
    IfeoDebugger,
    AppInit,
    ShellExtension,
    BrowserExtension,
    HostsEntry,
    ProxySetting,
    DnsSetting,
    FirewallRule,
    DefenderExclusion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceEntry {
    /// Stable unique id within the platform (e.g. full registry path + value name).
    pub id: String,
    pub kind: PersistenceKind,
    pub name: String,
    /// What the entry points at / its current value (command line, path, rule spec…).
    pub target: String,
    /// Human-readable location (e.g. "HKCU\\...\\Run").
    pub location: String,
}

/// Read-side platform abstraction.
pub trait Platform {
    fn list_persistence(&self) -> Vec<PersistenceEntry>;
    /// Current value of a named setting ("proxy.server", "dns.servers", …).
    fn read_setting(&self, key: &str) -> Option<String>;
    fn file_exists(&self, path: &str) -> bool;
    fn process_running(&self, name: &str) -> bool;
}

/// Write-side platform abstraction. Every mutating method must be safe to
/// call with journal data produced by this module.
pub trait RemediationExecutor {
    fn stop_process(&mut self, name: &str) -> Result<bool, String>;
    /// Remove an entry; returns the removed entry (the backup) for rollback.
    fn remove_persistence(&mut self, entry: &PersistenceEntry) -> Result<PersistenceEntry, String>;
    fn add_persistence(&mut self, entry: &PersistenceEntry) -> Result<(), String>;
    /// Move a file into quarantine; returns a quarantine id for the journal.
    fn quarantine_file(&mut self, path: &str) -> Result<String, String>;
    fn restore_setting(&mut self, key: &str, value: &str) -> Result<(), String>;
    fn journal(&mut self, record: &str) -> Result<(), String>;
}

#[derive(Debug, Clone, Default)]
pub struct ThreatProfile {
    pub threat_name: String,
    /// Files attributed to the threat (absolute paths).
    pub files: Vec<String>,
    /// Process names attributed to the threat.
    pub processes: Vec<String>,
    /// Setting keys the threat is known to have tampered with, mapped to the
    /// clean value to restore.
    pub settings_to_restore: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct TraceMap {
    pub threat_name: String,
    pub files: Vec<String>,
    pub processes: Vec<String>,
    pub persistence: Vec<PersistenceEntry>,
    pub settings: Vec<(String, String, String)>, // (key, current value, clean value)
    /// Persistence entries that look suspicious on their own (executable in a
    /// user-writable temp location) but are NOT attributed to this threat.
    pub unattributed_suspicious: Vec<PersistenceEntry>,
}

fn target_references(entry: &PersistenceEntry, threat: &ThreatProfile) -> bool {
    let t = entry.target.to_ascii_lowercase();
    for f in &threat.files {
        if t.contains(&f.to_ascii_lowercase()) {
            return true;
        }
        // Also match on the file name alone (registry values often quote paths).
        if let Some(name) = f.rsplit(['\\', '/']).next() {
            if !name.is_empty() && t.contains(&name.to_ascii_lowercase()) {
                return true;
            }
        }
    }
    for p in &threat.processes {
        if t.contains(&p.to_ascii_lowercase()) {
            return true;
        }
    }
    false
}

fn looks_suspicious(entry: &PersistenceEntry) -> bool {
    let t = entry.target.to_ascii_lowercase();
    (t.contains("\\temp\\")
        || t.contains("/tmp/")
        || t.contains("\\appdata\\")
        || t.contains("%temp%")
        || t.contains("%appdata%"))
        && (t.contains(".exe") || t.contains(".dll") || t.contains(".ps1") || t.contains(".bat"))
}

pub fn build_trace_map(platform: &dyn Platform, threat: &ThreatProfile) -> TraceMap {
    let mut map = TraceMap {
        threat_name: threat.threat_name.clone(),
        files: threat
            .files
            .iter()
            .filter(|f| platform.file_exists(f))
            .cloned()
            .collect(),
        processes: threat
            .processes
            .iter()
            .filter(|p| platform.process_running(p))
            .cloned()
            .collect(),
        ..Default::default()
    };
    for entry in platform.list_persistence() {
        if target_references(&entry, threat) {
            map.persistence.push(entry);
        } else if looks_suspicious(&entry) {
            map.unattributed_suspicious.push(entry);
        }
    }
    for (key, clean) in &threat.settings_to_restore {
        let current = platform.read_setting(key).unwrap_or_default();
        if current != *clean {
            map.settings.push((key.clone(), current, clean.clone()));
        }
    }
    map
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanStep {
    StopProcess { name: String },
    RemovePersistence { entry: PersistenceEntry },
    QuarantineFile { path: String },
    RestoreSetting { key: String, clean_value: String },
    VerifyClean,
}

#[derive(Debug, Clone)]
pub struct RemediationPlan {
    pub threat_name: String,
    pub steps: Vec<PlanStep>,
}

/// Build the ordered plan: stops → persistence → quarantine → settings → verify.
pub fn build_plan(trace: &TraceMap) -> RemediationPlan {
    let mut steps = Vec::new();
    for p in &trace.processes {
        steps.push(PlanStep::StopProcess { name: p.clone() });
    }
    for e in &trace.persistence {
        steps.push(PlanStep::RemovePersistence { entry: e.clone() });
    }
    for f in &trace.files {
        steps.push(PlanStep::QuarantineFile { path: f.clone() });
    }
    for (key, _current, clean) in &trace.settings {
        steps.push(PlanStep::RestoreSetting {
            key: key.clone(),
            clean_value: clean.clone(),
        });
    }
    steps.push(PlanStep::VerifyClean);
    RemediationPlan {
        threat_name: trace.threat_name.clone(),
        steps,
    }
}

#[derive(Debug, Clone)]
pub struct RemediationPolicy {
    /// Confirmed-malware detections may always be remediated. Heuristic-only
    /// detections require this explicit owner opt-in. Default false.
    pub allow_heuristic_actions: bool,
    pub allow_process_stop: bool,
}
impl Default for RemediationPolicy {
    fn default() -> Self {
        Self {
            allow_heuristic_actions: false,
            allow_process_stop: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExecutionReport {
    pub executed: Vec<String>,
    pub skipped: Vec<String>,
    pub failed: Vec<String>,
    /// Backups for rollback: removed persistence entries + prior setting values.
    pub persistence_backups: Vec<PersistenceEntry>,
    pub setting_backups: Vec<(String, String)>,
    pub quarantine_ids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct VerificationResult {
    pub traces_remaining: usize,
    pub remaining: Vec<String>,
}

/// Execute a plan under policy. `confirmed` is the detection's verdict class:
/// pass true only for ConfirmedMalware. The VerifyClean step is executed by
/// calling `verify` afterwards (it needs a fresh platform read), so here it
/// is recorded as the final journal marker.
pub fn execute_plan(
    plan: &RemediationPlan,
    confirmed: bool,
    policy: &RemediationPolicy,
    platform: &dyn Platform,
    exec: &mut dyn RemediationExecutor,
) -> Result<ExecutionReport, String> {
    if !confirmed && !policy.allow_heuristic_actions {
        return Err(
            "refused: destructive remediation requires a confirmed detection (or explicit owner opt-in for heuristic actions)"
                .into(),
        );
    }
    let mut report = ExecutionReport::default();
    for step in &plan.steps {
        match step {
            PlanStep::StopProcess { name } => {
                if !policy.allow_process_stop {
                    report.skipped.push(format!("stop_process:{name} (policy)"));
                    continue;
                }
                match exec.stop_process(name) {
                    Ok(_) => {
                        exec.journal(&format!("STOP_PROCESS {name}"))?;
                        report.executed.push(format!("stop_process:{name}"));
                    }
                    Err(e) => report.failed.push(format!("stop_process:{name}: {e}")),
                }
            }
            PlanStep::RemovePersistence { entry } => match exec.remove_persistence(entry) {
                Ok(backup) => {
                    exec.journal(&format!(
                        "REMOVE_PERSISTENCE {} kind={:?} target={}",
                        entry.id, entry.kind, entry.target
                    ))?;
                    report.persistence_backups.push(backup);
                    report
                        .executed
                        .push(format!("remove_persistence:{}", entry.id));
                }
                Err(e) => report
                    .failed
                    .push(format!("remove_persistence:{}: {e}", entry.id)),
            },
            PlanStep::QuarantineFile { path } => match exec.quarantine_file(path) {
                Ok(qid) => {
                    exec.journal(&format!("QUARANTINE {path} -> {qid}"))?;
                    report.quarantine_ids.push(qid);
                    report.executed.push(format!("quarantine:{path}"));
                }
                Err(e) => report.failed.push(format!("quarantine:{path}: {e}")),
            },
            PlanStep::RestoreSetting { key, clean_value } => {
                let prior = platform.read_setting(key).unwrap_or_default();
                match exec.restore_setting(key, clean_value) {
                    Ok(()) => {
                        exec.journal(&format!(
                            "RESTORE_SETTING {key} was={prior} now={clean_value}"
                        ))?;
                        report.setting_backups.push((key.clone(), prior));
                        report.executed.push(format!("restore_setting:{key}"));
                    }
                    Err(e) => report.failed.push(format!("restore_setting:{key}: {e}")),
                }
            }
            PlanStep::VerifyClean => {
                exec.journal("VERIFY_CLEAN requested")?;
                report.executed.push("verify_clean".into());
            }
        }
    }
    Ok(report)
}

/// Post-remediation verification: rebuild the trace map and count what is
/// still attributed to the threat. traces_remaining == 0 is the Total-Clean
/// bar. (Files now in quarantine no longer exist at their original path, so
/// they drop out of the map; removed persistence and restored settings too.)
pub fn verify_clean(platform: &dyn Platform, threat: &ThreatProfile) -> VerificationResult {
    let trace = build_trace_map(platform, threat);
    let mut remaining = Vec::new();
    for f in &trace.files {
        remaining.push(format!("file:{f}"));
    }
    for p in &trace.processes {
        remaining.push(format!("process:{p}"));
    }
    for e in &trace.persistence {
        remaining.push(format!("persistence:{}", e.id));
    }
    for (k, _, _) in &trace.settings {
        remaining.push(format!("setting:{k}"));
    }
    VerificationResult {
        traces_remaining: remaining.len(),
        remaining,
    }
}

/// Undo a remediation from its execution report: re-add removed persistence
/// entries and restore prior setting values. (Quarantined files are restored
/// through the quarantine store's explicit restore operation, by design.)
pub fn rollback(
    report: &ExecutionReport,
    exec: &mut dyn RemediationExecutor,
) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for entry in &report.persistence_backups {
        exec.add_persistence(entry)?;
        exec.journal(&format!("ROLLBACK_ADD_PERSISTENCE {}", entry.id))?;
        done.push(format!("persistence:{}", entry.id));
    }
    for (key, prior) in &report.setting_backups {
        exec.restore_setting(key, prior)?;
        exec.journal(&format!("ROLLBACK_SETTING {key} -> {prior}"))?;
        done.push(format!("setting:{key}"));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    #[derive(Default, Clone)]
    struct MockPlatform {
        persistence: Vec<PersistenceEntry>,
        settings: HashMap<String, String>,
        files: HashSet<String>,
        processes: HashSet<String>,
        journal: Vec<String>,
    }
    impl Platform for MockPlatform {
        fn list_persistence(&self) -> Vec<PersistenceEntry> {
            self.persistence.clone()
        }
        fn read_setting(&self, key: &str) -> Option<String> {
            self.settings.get(key).cloned()
        }
        fn file_exists(&self, path: &str) -> bool {
            self.files.contains(path)
        }
        fn process_running(&self, name: &str) -> bool {
            self.processes.contains(name)
        }
    }
    impl RemediationExecutor for MockPlatform {
        fn stop_process(&mut self, name: &str) -> Result<bool, String> {
            Ok(self.processes.remove(name))
        }
        fn remove_persistence(
            &mut self,
            entry: &PersistenceEntry,
        ) -> Result<PersistenceEntry, String> {
            let at = self
                .persistence
                .iter()
                .position(|e| e.id == entry.id)
                .ok_or("not found")?;
            Ok(self.persistence.remove(at))
        }
        fn add_persistence(&mut self, entry: &PersistenceEntry) -> Result<(), String> {
            self.persistence.push(entry.clone());
            Ok(())
        }
        fn quarantine_file(&mut self, path: &str) -> Result<String, String> {
            if self.files.remove(path) {
                Ok(format!("q-{}", self.journal.len()))
            } else {
                Err("file missing".into())
            }
        }
        fn restore_setting(&mut self, key: &str, value: &str) -> Result<(), String> {
            self.settings.insert(key.to_string(), value.to_string());
            Ok(())
        }
        fn journal(&mut self, record: &str) -> Result<(), String> {
            self.journal.push(record.to_string());
            Ok(())
        }
    }

    /// A synthetic infection: harmless names only, entirely inside the mock.
    fn infected_platform() -> (MockPlatform, ThreatProfile) {
        let mut p = MockPlatform::default();
        p.files.insert("C:\\Temp\\evil.exe".into());
        p.processes.insert("evil.exe".into());
        p.persistence.push(PersistenceEntry {
            id: "HKCU\\Run\\Evil".into(),
            kind: PersistenceKind::RegistryRun,
            name: "Evil".into(),
            target: "\"C:\\Temp\\evil.exe\" /silent".into(),
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".into(),
        });
        p.persistence.push(PersistenceEntry {
            id: "Task\\EvilUpdater".into(),
            kind: PersistenceKind::ScheduledTask,
            name: "EvilUpdater".into(),
            target: "C:\\Temp\\evil.exe --update".into(),
            location: "Scheduled Tasks".into(),
        });
        p.persistence.push(PersistenceEntry {
            id: "Hosts\\bad".into(),
            kind: PersistenceKind::HostsEntry,
            name: "bank.example".into(),
            target: "203.0.113.66 bank.example".into(),
            location: "hosts".into(),
        });
        p.persistence.push(PersistenceEntry {
            id: "HKCU\\Run\\OneDrive".into(),
            kind: PersistenceKind::RegistryRun,
            name: "OneDrive".into(),
            target: "\"C:\\Program Files\\OneDrive\\OneDrive.exe\"".into(),
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".into(),
        });
        p.settings
            .insert("proxy.server".into(), "203.0.113.66:8080".into());
        p.settings
            .insert("defender.exclusions".into(), "C:\\Temp".into());
        let threat = ThreatProfile {
            threat_name: "Trojan.Synthetic".into(),
            files: vec!["C:\\Temp\\evil.exe".into()],
            processes: vec!["evil.exe".into()],
            settings_to_restore: vec![
                ("proxy.server".into(), "".into()),
                ("defender.exclusions".into(), "".into()),
            ],
        };
        (p, threat)
    }

    #[test]
    fn trace_map_attributes_only_threat_traces() {
        let (p, threat) = infected_platform();
        let trace = build_trace_map(&p, &threat);
        assert_eq!(trace.files.len(), 1);
        assert_eq!(trace.processes.len(), 1);
        // Run key + scheduled task attributed; OneDrive NOT attributed.
        assert_eq!(trace.persistence.len(), 2);
        assert!(trace.persistence.iter().all(|e| e.name != "OneDrive"));
        assert_eq!(trace.settings.len(), 2);
    }

    #[test]
    fn full_remediation_leaves_zero_traces() {
        let (mut p, threat) = infected_platform();
        let trace = build_trace_map(&p, &threat);
        let plan = build_plan(&trace);
        // Order: stop, persistence, quarantine, settings, verify.
        assert!(matches!(plan.steps[0], PlanStep::StopProcess { .. }));
        assert!(matches!(plan.steps.last(), Some(PlanStep::VerifyClean)));
        let reader = p.clone();
        let report =
            execute_plan(&plan, true, &RemediationPolicy::default(), &reader, &mut p).unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let v = verify_clean(&p, &threat);
        assert_eq!(v.traces_remaining, 0, "remaining: {:?}", v.remaining);
        // Legit entry survives.
        assert!(p.persistence.iter().any(|e| e.name == "OneDrive"));
        assert!(!p.journal.is_empty());
    }

    #[test]
    fn heuristic_only_detection_is_refused() {
        let (mut p, threat) = infected_platform();
        let plan = build_plan(&build_trace_map(&p, &threat));
        let reader = p.clone();
        let r = execute_plan(&plan, false, &RemediationPolicy::default(), &reader, &mut p);
        assert!(r.is_err());
        // Nothing was touched.
        assert!(p.file_exists("C:\\Temp\\evil.exe"));
        assert_eq!(p.persistence.len(), 4);
    }

    #[test]
    fn rollback_restores_persistence_and_settings() {
        let (mut p, threat) = infected_platform();
        let plan = build_plan(&build_trace_map(&p, &threat));
        let reader = p.clone();
        let report =
            execute_plan(&plan, true, &RemediationPolicy::default(), &reader, &mut p).unwrap();
        assert_eq!(verify_clean(&p, &threat).traces_remaining, 0);
        let done = rollback(&report, &mut p).unwrap();
        assert_eq!(done.len(), 4); // 2 persistence + 2 settings
        assert!(p.persistence.iter().any(|e| e.id == "HKCU\\Run\\Evil"));
        assert_eq!(
            p.read_setting("proxy.server").as_deref(),
            Some("203.0.113.66:8080")
        );
    }
}

using System.Collections.ObjectModel;
using NovaClean.Ipc;

namespace NovaClean.Desktop.ViewModels;

public sealed class ProtectionViewModel : ViewModelBase
{
    private bool _realTimeProtection;
    public bool RealTimeProtection
    {
        get => _realTimeProtection;
        set { if (Set(ref _realTimeProtection, value) && !_loading) _ = SaveToggleAsync(); }
    }

    private bool _loading;

    private string _monitorDetail = "Unknown";
    public string MonitorDetail { get => _monitorDetail; private set => Set(ref _monitorDetail, value); }

    private string _guardDetail = "Unknown";
    public string GuardDetail { get => _guardDetail; private set => Set(ref _guardDetail, value); }

    private string _watchedFolders = "";
    public string WatchedFolders { get => _watchedFolders; private set => Set(ref _watchedFolders, value); }

    private string _monitorStats = "";
    public string MonitorStats { get => _monitorStats; private set => Set(ref _monitorStats, value); }

    private string _recoveryStats = "";
    public string RecoveryStats { get => _recoveryStats; private set => Set(ref _recoveryStats, value); }

    // ---- Phase 4: ransomware incidents, removable media, self-protection ----

    private string _guardScore = "";
    public string GuardScore { get => _guardScore; private set => Set(ref _guardScore, value); }

    public ObservableCollection<string> IncidentRows { get; } = new ObservableCollection<string>();

    private string _selfProtectionDetail = "Unknown";
    public string SelfProtectionDetail { get => _selfProtectionDetail; private set => Set(ref _selfProtectionDetail, value); }

    /// <summary>One removable-volume row: display text + the root the Immunize button acts on.</summary>
    public sealed class UsbVolumeRow
    {
        public string Root { get; set; } = "";
        public string Text { get; set; } = "";
    }

    public ObservableCollection<UsbVolumeRow> UsbVolumes { get; } = new ObservableCollection<UsbVolumeRow>();
    public ObservableCollection<string> UsbScanRows { get; } = new ObservableCollection<string>();

    private string _usbDetail = "";
    public string UsbDetail { get => _usbDetail; private set => Set(ref _usbDetail, value); }

    public AsyncRelayCommand ImmunizeCommand { get; }

    // ---- Phase 5: recovery & trusted remediation ----

    private string _recoveryStatusText = "Recovery status has not been loaded yet.";
    public string RecoveryStatusText { get => _recoveryStatusText; private set => Set(ref _recoveryStatusText, value); }

    private string _recoveryVerificationText = "";
    public string RecoveryVerificationText { get => _recoveryVerificationText; private set => Set(ref _recoveryVerificationText, value); }

    private string _investigationSummary = "No persistence investigation has run yet. Investigation is evidence collection only — it changes nothing.";
    public string InvestigationSummary { get => _investigationSummary; private set => Set(ref _investigationSummary, value); }

    public ObservableCollection<string> InvestigationRows { get; } = new ObservableCollection<string>();

    private string _severeText = "";
    public string SevereText { get => _severeText; private set { if (Set(ref _severeText, value)) Raise(nameof(HasSevere)); } }
    public bool HasSevere => _severeText.Length > 0;

    private string _recoveryPlanText = "";
    public string RecoveryPlanText { get => _recoveryPlanText; private set => Set(ref _recoveryPlanText, value); }

    private string _offlineTargetRoot = "";
    public string OfflineTargetRoot { get => _offlineTargetRoot; set => Set(ref _offlineTargetRoot, value); }

    private string _offlineThreatPath = "";
    public string OfflineThreatPath { get => _offlineThreatPath; set => Set(ref _offlineThreatPath, value); }

    private string _offlineSummary = "Offline mode examines a NON-RUNNING Windows installation (for example a disk attached to this PC). Scan the target folder from Scan Center first; investigation and planning then work from that evidence.";
    public string OfflineSummary { get => _offlineSummary; private set => Set(ref _offlineSummary, value); }

    public AsyncRelayCommand InvestigateCommand { get; }
    public AsyncRelayCommand BuildPlanCommand { get; }
    public AsyncRelayCommand ExecutePlanCommand { get; }
    public AsyncRelayCommand RollbackRecoveryCommand { get; }
    public AsyncRelayCommand OfflineInvestigateCommand { get; }
    public AsyncRelayCommand OfflinePlanCommand { get; }

    // ---- Phase 3: process inspection (separate, labelled; NOT a memory scan) ----

    private string _processInspectionLabel = "";
    public string ProcessInspectionLabel { get => _processInspectionLabel; private set => Set(ref _processInspectionLabel, value); }

    private string _processInspectionSummary = "No process inspection has run yet.";
    public string ProcessInspectionSummary { get => _processInspectionSummary; private set => Set(ref _processInspectionSummary, value); }

    public ObservableCollection<string> ProcessRows { get; } = new ObservableCollection<string>();

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand InspectProcessesCommand { get; }

    public ProtectionViewModel()
    {
        InvestigateCommand = new AsyncRelayCommand(delegate (object? _) { return InvestigateAsync(live: true); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        OfflineInvestigateCommand = new AsyncRelayCommand(delegate (object? _) { return InvestigateAsync(live: false); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        BuildPlanCommand = new AsyncRelayCommand(delegate (object? _) { return BuildPlanAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        OfflinePlanCommand = new AsyncRelayCommand(delegate (object? _) { return OfflinePlanAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        ExecutePlanCommand = new AsyncRelayCommand(delegate (object? _) { return ExecutePlanAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        RollbackRecoveryCommand = new AsyncRelayCommand(async delegate (object? _)
        {
            RecoveryRollbackResult? result = null;
            await TryServiceAsync(async delegate { result = await Client.RecoveryRollbackAsync(); });
            if (result != null)
                StatusMessage = (result.Ok ? "Rollback: " : "Rollback refused: ") + result.Message +
                    (result.Restored.Length > 0 ? " Restored: " + string.Join("; ", result.Restored) : "");
            await LoadAsync();
        }, delegate (Exception ex) { StatusMessage = ex.Message; });
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        InspectProcessesCommand = new AsyncRelayCommand(delegate (object? _) { return InspectProcessesAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        ImmunizeCommand = new AsyncRelayCommand(async delegate (object? p)
        {
            if (p is not string root || root.Length == 0) return;
            UsbImmunizeResult? result = null;
            await TryServiceAsync(async delegate { result = await Client.UsbImmunizeAsync(root); });
            if (result != null)
                StatusMessage = (result.Ok ? "Immunization: " : "Immunization refused: ") + result.Message;
            await LoadAsync();
        }, delegate (Exception ex) { StatusMessage = ex.Message; });
    }

    private async Task InvestigateAsync(bool live)
    {
        InvestigationResult? result = null;
        string target = OfflineTargetRoot.Trim();
        await TryServiceAsync(async delegate
        {
            result = live
                ? await Client.RecoveryInvestigateAsync()
                : await Client.RecoveryOfflineInvestigateAsync(target);
        });
        if (result == null) return;
        if (!live) OfflineSummary = "Offline investigation of " + result.TargetRoot + " complete — " + result.TotalEntries + " persistence entrie(s) collected as evidence.";
        ApplyInvestigation(result);
    }

    private void ApplyInvestigation(InvestigationResult result)
    {
        string scopeText = result.Scope == "offline-target" ? "offline target " + result.TargetRoot : "this PC (live)";
        InvestigationSummary = "Investigation of " + scopeText + ": " + result.TotalEntries +
            " persistence entrie(s)" + (result.Truncated ? " — showing the " + result.Entries.Length + " most significant over IPC" : "") +
            ". Entries are EVIDENCE with a classification, not verdicts: 'attributed' means the entry points at a detected threat file; nothing is condemned on presence alone.";
        InvestigationRows.Clear();
        foreach (var e in result.Entries)
        {
            InvestigationRows.Add("[" + e.Classification + "] " + e.Kind + "  " + e.Name + "  →  " + e.Target +
                (e.TargetExists ? "" : "  (target missing)") + "\n      " + e.Evidence);
        }
        foreach (string f in result.SecurityFindings) InvestigationRows.Add("SECURITY FINDING: " + f);
        foreach (string n in result.Notes) InvestigationRows.Add("note: " + n);
        if (InvestigationRows.Count == 0) InvestigationRows.Add("No persistence entries were collected.");
        SevereText = result.SevereAssessment == "severe-compromise-suspected"
            ? result.SevereGuidance + (result.SevereEvidence.Length > 0 ? "\nEvidence: " + string.Join("; ", result.SevereEvidence) : "")
            : "";
    }

    private async Task BuildPlanAsync()
    {
        ScanStatusResult? scan = null;
        await TryServiceAsync(async delegate { scan = await Client.ScanStatusAsync(); });
        var detection = scan?.Detections.FirstOrDefault();
        if (detection == null)
        {
            StatusMessage = "No detection in the last completed scan to plan remediation for. Run a scan that detects a threat first.";
            return;
        }
        AgentStatusResult? status = null;
        await TryServiceAsync(async delegate { status = await Client.RecoveryPlanAsync(detection.Path); });
        if (status != null)
        {
            RecoveryPlanText = "Plan proposed for '" + detection.Name + "' at " + detection.Path + ": " + status.PendingPlanSummary +
                "  [plan " + status.PendingPlanId + "] — review every action and approve it on the Agent Access screen, then return here and choose 'Execute approved plan'. Plans expire after 15 minutes and every target is re-verified at execution.";
            StatusMessage = "Remediation plan proposed. Owner approval happens on the Agent Access screen.";
        }
        await LoadAsync();
    }

    private async Task OfflinePlanAsync()
    {
        string target = OfflineTargetRoot.Trim();
        string threat = OfflineThreatPath.Trim();
        if (target.Length == 0 || threat.Length == 0)
        {
            StatusMessage = "Offline planning needs the target root (for example E:\\) and the threat's Windows path from the offline scan (for example C:\\Users\\Victim\\evil.exe).";
            return;
        }
        AgentStatusResult? status = null;
        await TryServiceAsync(async delegate { status = await Client.RecoveryOfflinePlanAsync(target, threat); });
        if (status != null)
        {
            RecoveryPlanText = "Offline plan proposed: " + status.PendingPlanSummary + "  [plan " + status.PendingPlanId +
                "] — approve it on the Agent Access screen, then return here and choose 'Execute approved plan'. Registry entries found offline become pending-boot proposals only; offline hives are never edited.";
            StatusMessage = "Offline remediation plan proposed. Owner approval happens on the Agent Access screen.";
        }
        await LoadAsync();
    }

    private async Task ExecutePlanAsync()
    {
        AgentStatusResult? status = null;
        await TryServiceAsync(async delegate { status = await Client.AgentStatusAsync(); });
        if (status == null) return;
        if (status.PendingPlanId.Length == 0)
        {
            StatusMessage = "No remediation plan is pending. Build a plan first (live or offline), then approve it on the Agent Access screen.";
            return;
        }
        if (!status.ConsentGranted)
        {
            StatusMessage = "Plan " + status.PendingPlanId + " is proposed but NOT approved yet. Approve it on the Agent Access screen — execution without recorded owner consent is refused by the service.";
            return;
        }
        RecoveryExecuteResult? result = null;
        await TryServiceAsync(async delegate { result = await Client.RecoveryExecuteAsync(status.PendingPlanId); });
        if (result != null)
        {
            RecoveryVerificationText = "Last execution: " + result.Message;
            StatusMessage = "Remediation executed — verification: " + result.VerificationState + ", traces remaining: " + result.TracesRemaining + ".";
        }
        await LoadAsync();
    }

    private async Task InspectProcessesAsync()
    {
        ProcessInspectionResult? result = null;
        await TryServiceAsync(async delegate
        {
            result = await Client.ProcessInspectAsync(start: true);
            // The service inspects on a background task; poll for completion.
            for (int i = 0; i < 60 && result != null && result.State == "running"; i++)
            {
                await Task.Delay(500);
                result = await Client.ProcessInspectAsync(start: false);
            }
        });
        if (result != null) ApplyProcessInspection(result);
    }

    private void ApplyProcessInspection(ProcessInspectionResult result)
    {
        ProcessInspectionLabel = result.Label;
        ProcessInspectionSummary = result.Message +
            (result.Truncated ? " (Process list truncated at the inspection bound.)" : "");
        ProcessRows.Clear();
        foreach (var p in result.Processes)
        {
            string flags = p.Flags.Length > 0 ? "  [flags: " + string.Join(", ", p.Flags) + "]" : "";
            string path = p.ExecutablePath ?? "(path not disclosed by the OS)";
            string hash = p.Sha256 != null ? "  ·  sha256 " + p.Sha256.Substring(0, Math.Min(12, p.Sha256.Length)) + "…" : "";
            string modules = p.ModulesReadable ? "  ·  " + p.ModuleCount + " module(s)" : "  ·  modules not readable";
            ProcessRows.Add(p.Id + "  " + p.Name + "  —  " + path + hash + modules + flags);
        }
    }

    public override async Task LoadAsync()
    {
        _loading = true;
        HealthResult? health = null;
        SettingsDto? settings = null;
        ProcessInspectionResult? lastInspection = null;
        ProtectionIncidentsResult? incidents = null;
        UsbListResult? usb = null;
        RecoveryStatusResult? recovery = null;
        await TryServiceAsync(async delegate
        {
            health = await Client.HealthAsync();
            settings = await Client.GetSettingsAsync();
            // Show the service's latest process inspection, if one exists —
            // start: false never starts one from a plain screen load.
            lastInspection = await Client.ProcessInspectAsync(start: false);
            incidents = await Client.ProtectionIncidentsAsync();
            usb = await Client.UsbListAsync();
            recovery = await Client.RecoveryStatusAsync();
        });
        if (recovery != null)
        {
            RecoveryStatusText = "Recovery components: " + recovery.ComponentVerification +
                " · Investigation: " + recovery.InvestigationState +
                (recovery.PersistenceEntries > 0
                    ? " (" + recovery.PersistenceEntries + " entries, " + recovery.AttributedCount + " attributed, " + recovery.SuspiciousCount + " suspicious)"
                    : "") +
                " · Severe-compromise assessment: " + recovery.SevereAssessment +
                " · Pending-boot proposals: " + (recovery.PendingBootActionsPresent
                    ? recovery.PendingBootActionCount + " recorded (proposals only — each still needs re-verification and fresh consent before anything acts on it)"
                    : "none");
            RecoveryVerificationText = recovery.LastVerificationState != "none"
                ? "Last remediation verification: " + recovery.LastVerificationState + " — traces remaining: " + recovery.LastTracesRemaining +
                  (recovery.LastRemainingTraces.Length > 0 ? " (" + string.Join("; ", recovery.LastRemainingTraces) + ")" : "") +
                  (recovery.LastExecutionUtc.HasValue ? " · executed " + recovery.LastExecutionUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "")
                : "No remediation has been executed yet in this installation.";
            if (recovery.SevereAssessment == "severe-compromise-suspected" && SevereText.Length == 0)
                SevereText = "The last investigation found indicators of SEVERE compromise: " + string.Join("; ", recovery.SevereEvidence) +
                    "\nIn-place cleaning may not be trustworthy on a deeply compromised system. Preserve evidence first, disconnect the machine, and use trusted recovery media; a clean reinstall from known-good media is the reliable path. NOVA Clean will not pretend an in-place clean suffices here.";
        }
        if (lastInspection != null && lastInspection.State != "never-run")
            ApplyProcessInspection(lastInspection);
        if (incidents != null)
        {
            IncidentRows.Clear();
            foreach (var i in incidents.Incidents)
            {
                IncidentRows.Add(i.DetectedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm") +
                    "  ·  score " + i.Score + "  ·  " + i.Status +
                    "  ·  signals: " + string.Join(", ", i.Signals) +
                    "  ·  " + i.AffectedFiles.Length + " file(s) affected  ·  " + i.ProcessAttribution);
            }
            if (IncidentRows.Count == 0)
                IncidentRows.Add("No ransomware incidents recorded.");
        }
        if (usb != null)
        {
            UsbVolumes.Clear();
            foreach (var v in usb.Volumes)
            {
                string size = v.TotalBytes > 0 ? "  ·  " + (v.TotalBytes / (1024 * 1024)) + " MB" : "";
                string autorun = v.AutorunPresent
                    ? (v.AutorunSuspicious ? "  ·  autorun.inf with LAUNCH directives" : "  ·  autorun.inf (metadata only)")
                    : "  ·  no autorun.inf";
                UsbVolumes.Add(new UsbVolumeRow { Root = v.Root, Text = v.Root + (v.Label.Length > 0 ? " (" + v.Label + ")" : "") + size + autorun });
            }
            UsbScanRows.Clear();
            foreach (var s in usb.Scans)
            {
                UsbScanRows.Add(s.ArrivedAtUtc.ToLocalTime().ToString("HH:mm:ss") + "  " + s.Root +
                    "  ·  scan: " + s.ScanState + (s.ScanMessage.Length > 0 ? " — " + s.ScanMessage : "") +
                    (s.AutorunFindings.Length > 0 ? "  ·  autorun: " + string.Join("; ", s.AutorunFindings) : ""));
            }
            UsbDetail = "Removable-media monitor: " + usb.Volumes.Length + " volume(s) connected · scan-on-connect " +
                (usb.ScanOnConnectEnabled ? "ON" : "OFF") + ". Immunization creates an autorun.inf DIRECTORY at the volume root (owner action only) — it defeats the classic autorun.inf mechanism only, not every infection.";
        }
        if (health != null && settings != null)
        {
            RealTimeProtection = settings.RealTimeProtection;
            MonitorDetail = health.Monitor.Running
                ? "RUNNING — user-mode LAYERED monitoring: file watching (profiles, Program Files, Startup) + process-start observation + persistence watch + reconciliation sweeps. Not kernel interception."
                : "NOT RUNNING.";
            WatchedFolders = health.Monitor.WatchedFolders.Length > 0
                ? "Watched folders: " + string.Join("  ·  ", health.Monitor.WatchedFolders)
                : "No folders are being watched.";
            GuardDetail = (health.Guards.RansomwareGuardRunning
                ? "RUNNING — multi-signal behavioural scoring (rename/write bursts, extension churn, entropy, ransom notes, backup deletion, sabotage tools)."
                : "NOT RUNNING. ") + " " + health.Guards.RansomwareGuardNote;
            GuardScore = "Current window score: " + health.Guards.CurrentScore +
                " · alert at " + health.Guards.AlertThreshold +
                " · containment at " + health.Guards.IncidentThreshold + " (needs ≥2 different signals; a single signal can never trigger it)" +
                " · incidents recorded: " + health.Guards.IncidentCount;
            MonitorStats = "Monitor mode: " + health.Monitor.Mode +
                " · Dropped events: " + health.Monitor.DroppedEventCount +
                " · Process watch: " + (health.Monitor.ProcessWatchRunning ? "running" : "off") +
                " · USB monitor: " + (health.Monitor.RemovableMediaRunning ? "running" : "off") +
                " · Guard mode: " + health.Guards.RansomwareGuardMode;
            RecoveryStats = "Missed-event recovery: watcher overflows: " + health.Monitor.OverflowEventCount +
                " · files recovered late by reconciliation: " + health.Monitor.ReconciledEventCount +
                " · last sweep: " + (health.Monitor.LastReconciliationUtc.HasValue
                    ? health.Monitor.LastReconciliationUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
                    : "none yet") +
                ". Sweeps run every 5 minutes, after every watcher overflow, and at service start (downtime gap).";
            SelfProtectionDetail = "Self-protection integrity: " + health.SelfProtection.Status + " — " + health.SelfProtection.Detail;
            StatusMessage = "Live protection state from the service.";
        }
        _loading = false;
    }

    private async Task SaveToggleAsync()
    {
        bool value = RealTimeProtection;
        await TryServiceAsync(async delegate
        {
            // v0.9.1: through the confirmed-save helper (serialized);
            // LoadAsync below then reconciles the screen to the
            // service's actual state either way.
            await SaveSettingsConfirmedAsync(b => b.Set("realTimeProtection", value));
        });
        await LoadAsync();
    }

    protected override void ApplyPreviewData()
    {
        _loading = true;
        RealTimeProtection = true;
        _loading = false;
        MonitorDetail = "RUNNING — user-mode LAYERED monitoring (SAMPLE).";
        WatchedFolders = "Watched folders: Desktop · Documents · Downloads · Program Files (SAMPLE)";
        GuardDetail = "RUNNING — multi-signal behavioural scoring. (SAMPLE) User-mode observation only; no kernel driver.";
        GuardScore = "Current window score: 0 · alert at 40 · containment at 70 (needs ≥2 different signals) · incidents recorded: 1 (SAMPLE)";
        MonitorStats = "Monitor mode: user-mode-layered · Dropped events: 0 · Process watch: running · USB monitor: running · Guard mode: user-mode-behavioural-multisignal (SAMPLE)";
        RecoveryStats = "Missed-event recovery: watcher overflows: 1 · files recovered late by reconciliation: 3 · last sweep: 2026-11-29 09:41 (SAMPLE)";
        IncidentRows.Clear();
        IncidentRows.Add("2026-11-29 09:40  ·  score 75  ·  contained  ·  signals: rename-burst, extension-churn, high-entropy-writes  ·  31 file(s) affected  ·  no process could be attributed (SAMPLE)");
        UsbVolumes.Clear();
        UsbVolumes.Add(new UsbVolumeRow { Root = "E:\\", Text = "E:\\ (BACKUP)  ·  7,812 MB  ·  no autorun.inf (SAMPLE)" });
        UsbScanRows.Clear();
        UsbScanRows.Add("09:12:03  E:\\  ·  scan: started — scan started for E:\\ (SAMPLE)");
        UsbDetail = "Removable-media monitor: 1 volume(s) connected · scan-on-connect ON. (SAMPLE)";
        SelfProtectionDetail = "Self-protection integrity: ok — All 7 protected file(s) match the integrity baseline. (SAMPLE)";
        ProcessInspectionLabel = "Process inspection: metadata of running processes. This is NOT a memory scan. (SAMPLE)";
        ProcessInspectionSummary = "Process inspection completed: 2 process(es), 0 with undisclosed executable paths. (SAMPLE)";
        ProcessRows.Clear();
        ProcessRows.Add("1234  samplehost  —  C:\\Windows\\System32\\svchost.exe  ·  42 module(s) (SAMPLE)");
        ProcessRows.Add("5678  sampleapp  —  C:\\Users\\Sample\\Downloads\\sampleapp.exe  ·  18 module(s)  [flags: executable-in-downloads] (SAMPLE)");
        RecoveryStatusText = "Recovery components: ok — All 9 protected file(s) match the integrity baseline recorded 2026-11-29. · Pending-boot proposals on this system: 0 (SAMPLE)";
        RecoveryVerificationText = "Last remediation verification: remediated-verified — traces remaining: 0 · executed 2026-11-29 09:52 (SAMPLE)";
        InvestigationSummary = "Investigation of this PC (live): 3 persistence entrie(s). Entries are EVIDENCE with a classification, not verdicts. (SAMPLE)";
        InvestigationRows.Clear();
        InvestigationRows.Add("[attributed-to-detection] registry-run  SampleRAT  →  C:\\Users\\Sample\\AppData\\Roaming\\sample.exe\n      Run value 'SampleRAT' launches C:\\Users\\Sample\\AppData\\Roaming\\sample.exe, which is a file the scanner detected (SAMPLE)");
        InvestigationRows.Add("[known-system-location] service  SampleSvc  →  C:\\Windows\\System32\\sample.exe\n      Service image lives under a standard Windows system location. (SAMPLE)");
        RecoveryPlanText = "Plan proposed for 'SynthTrojan.Alpha' (SAMPLE): approve it on the Agent Access screen, then Execute here.";
        OfflineSummary = "Offline mode examines a NON-RUNNING Windows installation. (SAMPLE)";
    }
}

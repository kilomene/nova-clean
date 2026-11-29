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
        await TryServiceAsync(async delegate
        {
            health = await Client.HealthAsync();
            settings = await Client.GetSettingsAsync();
            // Show the service's latest process inspection, if one exists —
            // start: false never starts one from a plain screen load.
            lastInspection = await Client.ProcessInspectAsync(start: false);
            incidents = await Client.ProtectionIncidentsAsync();
            usb = await Client.UsbListAsync();
        });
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
            await Client.SetSettingsAsync(b => b.Set("realTimeProtection", value));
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
    }
}

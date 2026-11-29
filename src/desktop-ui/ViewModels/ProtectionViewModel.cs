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
        await TryServiceAsync(async delegate
        {
            health = await Client.HealthAsync();
            settings = await Client.GetSettingsAsync();
            // Show the service's latest process inspection, if one exists —
            // start: false never starts one from a plain screen load.
            lastInspection = await Client.ProcessInspectAsync(start: false);
        });
        if (lastInspection != null && lastInspection.State != "never-run")
            ApplyProcessInspection(lastInspection);
        if (health != null && settings != null)
        {
            RealTimeProtection = settings.RealTimeProtection;
            MonitorDetail = health.Monitor.Running
                ? "RUNNING — user-mode FileSystemWatcher monitoring (not kernel interception)."
                : "NOT RUNNING.";
            WatchedFolders = health.Monitor.WatchedFolders.Length > 0
                ? "Watched folders: " + string.Join("  ·  ", health.Monitor.WatchedFolders)
                : "No folders are being watched.";
            GuardDetail = (health.Guards.RansomwareGuardRunning
                ? "RUNNING — user-mode behavioural observation (rename/write bursts are reported)."
                : "NOT RUNNING. ") + " " + health.Guards.RansomwareGuardNote;
            MonitorStats = "Monitor mode: " + health.Monitor.Mode +
                " · Dropped events: " + health.Monitor.DroppedEventCount +
                " · Guard mode: " + health.Guards.RansomwareGuardMode;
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
        MonitorDetail = "RUNNING — user-mode FileSystemWatcher monitoring (SAMPLE).";
        WatchedFolders = "Watched folders: Desktop · Documents · Downloads (SAMPLE)";
        GuardDetail = "RUNNING — user-mode behavioural observation. (SAMPLE) User-mode observation only; no kernel driver.";
        MonitorStats = "Monitor mode: user-mode-filesystem-watcher · Dropped events: 0 · Guard mode: user-mode-behavioural (SAMPLE)";
        ProcessInspectionLabel = "Process inspection: metadata of running processes. This is NOT a memory scan. (SAMPLE)";
        ProcessInspectionSummary = "Process inspection completed: 2 process(es), 0 with undisclosed executable paths. (SAMPLE)";
        ProcessRows.Clear();
        ProcessRows.Add("1234  samplehost  —  C:\\Windows\\System32\\svchost.exe  ·  42 module(s) (SAMPLE)");
        ProcessRows.Add("5678  sampleapp  —  C:\\Users\\Sample\\Downloads\\sampleapp.exe  ·  18 module(s)  [flags: executable-in-downloads] (SAMPLE)");
    }
}

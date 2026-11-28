using NovaClean.Ipc;

namespace NovaClean.Desktop.ViewModels;

public sealed class DashboardViewModel : ViewModelBase
{
    private string _protectionHeadline = "Checking protection state…";
    public string ProtectionHeadline { get => _protectionHeadline; private set => Set(ref _protectionHeadline, value); }

    private string _engineState = "Unknown";
    public string EngineState { get => _engineState; private set => Set(ref _engineState, value); }

    private string _monitorState = "Unknown";
    public string MonitorState { get => _monitorState; private set => Set(ref _monitorState, value); }

    private string _lastScanSummary = "No scan data yet.";
    public string LastScanSummary { get => _lastScanSummary; private set => Set(ref _lastScanSummary, value); }

    private string _quarantineSummary = "—";
    public string QuarantineSummary { get => _quarantineSummary; private set => Set(ref _quarantineSummary, value); }

    private string _definitionsVersion = "—";
    public string DefinitionsVersion { get => _definitionsVersion; private set => Set(ref _definitionsVersion, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public RelayCommand GoScanCommand { get; }

    public DashboardViewModel()
    {
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        GoScanCommand = new RelayCommand(delegate { AppServices.Navigate("ScanCenter"); });
    }

    public override async Task LoadAsync()
    {
        HealthResult? health = null;
        ScanStatusResult? scan = null;
        await TryServiceAsync(async delegate
        {
            health = await Client.HealthAsync();
            scan = await Client.ScanStatusAsync();
        });
        if (health == null || scan == null) return; // offline/preview state already set (preview fills below)
        ProtectionHeadline =
            !health.EngineAvailable ? "Engine not installed — scanning unavailable" :
            health.Monitor.Running ? "Protected in background — monitoring + behaviour guard run in the service, whether or not this window is open" :
            health.ServiceState == "running" ? "Service running — real-time monitoring is off" :
            "Service state: " + health.ServiceState;
        EngineState = health.EngineAvailable
            ? "Engine available" + (health.EngineVersion.Length > 0 ? " (" + health.EngineVersion + ")" : "")
            : "Engine unavailable: " + health.EngineState;
        MonitorState = health.Monitor.Running
            ? "User-mode monitoring ON (FileSystemWatcher — not kernel interception)"
            : "User-mode monitoring OFF";
        DefinitionsVersion = health.DefinitionsVersion.Length > 0 ? health.DefinitionsVersion : "Not reported by engine";
        LastScanSummary = scan.State == "idle"
            ? "No scan has run since the service started."
            : "Last scan: " + scan.State + " (" + scan.Mode + ") — " + scan.FilesScanned + " file(s), " +
              scan.Detections.Length + " detection(s). " + scan.Message;
        QuarantineSummary = health.QuarantineCount + " item(s) in quarantine";
        StatusMessage = "Live data from the NOVA Clean service.";
    }

    protected override void ApplyPreviewData()
    {
        ProtectionHeadline = "Protected in background — service-side monitoring active (SAMPLE)";
        EngineState = "Engine available (SAMPLE)";
        MonitorState = "User-mode monitoring ON (SAMPLE)";
        DefinitionsVersion = "SAMPLE-2026.11.28";
        LastScanSummary = "Last scan: completed (quick) — 12,480 file(s), 1 detection(s). (SAMPLE)";
        QuarantineSummary = "2 item(s) in quarantine (SAMPLE)";
    }
}

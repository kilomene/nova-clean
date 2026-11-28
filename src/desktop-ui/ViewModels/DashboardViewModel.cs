using System.Collections.ObjectModel;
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

    private string _engineVersionSummary = "—";
    public string EngineVersionSummary { get => _engineVersionSummary; private set => Set(ref _engineVersionSummary, value); }

    private string _serviceSummary = "—";
    public string ServiceSummary { get => _serviceSummary; private set => Set(ref _serviceSummary, value); }

    /// <summary>Most recent service events (newest first), straight from events.list.</summary>
    public ObservableCollection<EventDto> RecentEvents { get; } = new ObservableCollection<EventDto>();

    private string _recentEventsEmpty = "";
    public string RecentEventsEmpty { get => _recentEventsEmpty; private set => Set(ref _recentEventsEmpty, value); }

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
        EventsListResult? events = null;
        RecentEvents.Clear();
        // Health ALONE defines connectivity — it is the service's own
        // liveness answer. (Previously health+scan+events ran as one
        // all-or-nothing batch while the code below proceeded on partial
        // results: a late failure flipped the VM to "Offline", then the
        // live data was applied on top — a red "service is not reachable"
        // banner over live data, caught by the v0.1.2 smoke screenshot.)
        bool online = await TryServiceAsync(async delegate
        {
            health = await Client.HealthAsync();
        });
        if (health == null || !online) return; // offline/preview state already set (preview fills below)
        // Best-effort extras: a failure here must not contradict the
        // connection health just proved, so it is caught quietly and the
        // affected fields keep their honest defaults.
        try
        {
            scan = await Client.ScanStatusAsync();
            events = await Client.EventsListAsync(0);
        }
        catch (Exception) { /* connection already proven; partial data stays honest */ }
        if (scan == null) return;
        if (events != null)
        {
            foreach (var e in events.Events.OrderByDescending(e => e.Sequence).Take(8))
                RecentEvents.Add(e);
            RecentEventsEmpty = RecentEvents.Count == 0
                ? "No service events recorded yet. Monitoring, scan and detection events will appear here as they happen."
                : "";
        }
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
        EngineVersionSummary = health.EngineAvailable
            ? (health.EngineVersion.Length > 0 ? health.EngineVersion : "Available")
            : "Not installed";
        ServiceSummary = (health.ServiceVersion.Length > 0 ? "v" + health.ServiceVersion : "—") +
            " · protocol " + health.ProtocolVersion + " · " + health.ServiceState;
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
        EngineVersionSummary = "Available (SAMPLE)";
        ServiceSummary = "v0.1.2 · protocol 1 · running (SAMPLE)";
        RecentEvents.Add(new EventDto { AtUtc = DateTimeOffset.UtcNow, Type = "scan", Message = "Scan completed (quick): 12,480 file(s), 1 detection(s). (SAMPLE)", Path = "" });
        RecentEventsEmpty = "";
    }
}

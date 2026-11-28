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

    public AsyncRelayCommand RefreshCommand { get; }

    public ProtectionViewModel()
    {
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
    }

    public override async Task LoadAsync()
    {
        _loading = true;
        HealthResult? health = null;
        SettingsDto? settings = null;
        await TryServiceAsync(async delegate
        {
            health = await Client.HealthAsync();
            settings = await Client.GetSettingsAsync();
        });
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
    }
}

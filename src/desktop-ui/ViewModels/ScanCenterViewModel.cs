using System.Collections.ObjectModel;

namespace NovaClean.Desktop.ViewModels;

public sealed class ScanCenterViewModel : ViewModelBase
{
    public ObservableCollection<string> CustomPaths { get; } = new ObservableCollection<string>();

    private string _scanState = "Unknown";
    public string ScanState { get => _scanState; private set => Set(ref _scanState, value); }

    private string _lastScanDetail = "";
    public string LastScanDetail { get => _lastScanDetail; private set => Set(ref _lastScanDetail, value); }

    public AsyncRelayCommand QuickScanCommand { get; }
    public AsyncRelayCommand FullScanCommand { get; }
    public AsyncRelayCommand CustomScanCommand { get; }
    public AsyncRelayCommand CancelCommand { get; }
    public RelayCommand AddPathCommand { get; }
    public RelayCommand RemovePathCommand { get; }

    /// <summary>Set by the view (folder picker lives in code-behind where dialogs belong).</summary>
    public Func<string?>? PickFolder { get; set; }

    public ScanCenterViewModel()
    {
        QuickScanCommand = new AsyncRelayCommand(delegate { return StartAsync("quick"); }, OnError);
        FullScanCommand = new AsyncRelayCommand(delegate { return StartAsync("full"); }, OnError);
        CustomScanCommand = new AsyncRelayCommand(delegate { return StartAsync("custom"); }, OnError);
        CancelCommand = new AsyncRelayCommand(delegate (object? _) { return CancelAsync(); }, OnError);
        AddPathCommand = new RelayCommand(delegate
        {
            string? folder = PickFolder?.Invoke();
            if (!string.IsNullOrWhiteSpace(folder) && !CustomPaths.Contains(folder))
                CustomPaths.Add(folder);
        });
        RemovePathCommand = new RelayCommand(delegate (object? p) { if (p is string s) CustomPaths.Remove(s); });
    }

    private void OnError(Exception ex) { StatusMessage = ex.Message; }

    public override async Task LoadAsync()
    {
        await TryServiceAsync(async delegate
        {
            var s = await Client.ScanStatusAsync();
            ScanState = "Scan state: " + s.State + (s.Mode.Length > 0 ? " (" + s.Mode + ")" : "");
            LastScanDetail = s.State == "idle"
                ? "No scan has run since the service started. Start one above — results appear in Scan Running and Threats."
                : s.Message + " Files scanned: " + s.FilesScanned +
                  (s.FilesTotal > 0 ? " of " + s.FilesTotal : "") +
                  ". Detections: " + s.Detections.Length + ".";
        });
        if (IsOffline) { ScanState = "Scan state unavailable — service offline."; LastScanDetail = ""; }
        if (IsPreview) { ScanState = "Scan state: idle (SAMPLE)"; LastScanDetail = "Last scan: completed (quick) — 12,480 file(s), 1 detection(s). (SAMPLE)"; }
    }

    private async Task StartAsync(string mode)
    {
        string[]? paths = null;
        if (mode == "custom")
        {
            if (CustomPaths.Count == 0)
            {
                StatusMessage = "Add at least one folder for a custom scan.";
                return;
            }
            paths = CustomPaths.ToArray();
        }
        bool ok = await TryServiceAsync(async delegate
        {
            await Client.StartScanAsync(mode, paths);
        });
        if (ok) AppServices.Navigate("ScanRunning");
        else if (IsPreview) StatusMessage = "DESIGN PREVIEW — a scan cannot be started without the service.";
    }

    private async Task CancelAsync()
    {
        await TryServiceAsync(async delegate
        {
            var s = await Client.CancelScanAsync();
            ScanState = "Scan state: " + s.State;
            StatusMessage = s.Message;
        });
    }
}

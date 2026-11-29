namespace NovaClean.Desktop.ViewModels;

public sealed class ScanRunningViewModel : ViewModelBase
{
    private string _state = "idle";
    public string State { get => _state; private set => Set(ref _state, value); }

    private double _progressPercent;
    public double ProgressPercent { get => _progressPercent; private set => Set(ref _progressPercent, value); }

    private string _progressText = "No scan is running.";
    public string ProgressText { get => _progressText; private set => Set(ref _progressText, value); }

    private string _currentPath = "";
    public string CurrentPath { get => _currentPath; private set => Set(ref _currentPath, value); }

    private string _detectionSummary = "";
    public string DetectionSummary { get => _detectionSummary; private set => Set(ref _detectionSummary, value); }

    private string _filesSummary = "";
    public string FilesSummary { get => _filesSummary; private set => Set(ref _filesSummary, value); }

    private string _stateSummary = "";
    public string StateSummary { get => _stateSummary; private set => Set(ref _stateSummary, value); }

    private string _coverageLine = "";
    public string CoverageLine { get => _coverageLine; private set => Set(ref _coverageLine, value); }

    private string _finalStatusText = "";
    public string FinalStatusText { get => _finalStatusText; private set => Set(ref _finalStatusText, value); }

    public bool IsRunning => State == "running";

    public AsyncRelayCommand CancelCommand { get; }
    public RelayCommand BackCommand { get; }

    public ScanRunningViewModel()
    {
        CancelCommand = new AsyncRelayCommand(async delegate
        {
            await TryServiceAsync(async delegate { await Client.CancelScanAsync(); });
            await LoadAsync();
        }, delegate (Exception ex) { StatusMessage = ex.Message; });
        BackCommand = new RelayCommand(delegate { AppServices.Navigate("ScanCenter"); });
    }

    /// <summary>Called on load and by the view's 1-second DispatcherTimer poll.</summary>
    public override async Task LoadAsync()
    {
        await TryServiceAsync(async delegate
        {
            var s = await Client.ScanStatusAsync();
            State = s.State;
            Raise(nameof(IsRunning));
            CurrentPath = s.CurrentPath;
            ProgressPercent = s.FilesTotal > 0 ? Math.Min(100.0, 100.0 * s.FilesScanned / s.FilesTotal) : 0;
            ProgressText = s.State == "running"
                ? "Scanning (" + s.Mode + "): " + s.FilesScanned + " / " + (s.FilesTotal > 0 ? s.FilesTotal.ToString() : "…") + " file(s)"
                : "Scan " + s.State + ". " + s.Message;
            DetectionSummary = s.Detections.Length + " detection(s) so far. See the Threats screen for detail.";
            FilesSummary = s.FilesScanned + (s.FilesTotal > 0 ? " / " + s.FilesTotal : "") + " file(s) scanned";
            StateSummary = "State: " + s.State + (s.Mode.Length > 0 ? " · Mode: " + s.Mode : "") +
                (s.StartedAtUtc.HasValue ? " · Started: " + s.StartedAtUtc.Value.ToLocalTime().ToString("HH:mm:ss") : "");
            CoverageLine = CoverageText.Compact(s.Coverage);
            FinalStatusText = s.Coverage != null && s.Coverage.FinalStatus.Length > 0 && s.State != "running"
                ? "Final status: " + s.Coverage.FinalStatus
                : "";
        });
        if (IsPreview)
        {
            State = "running";
            ProgressPercent = 42;
            ProgressText = "Scanning (quick): 5,242 / 12,480 file(s) (SAMPLE)";
            CurrentPath = "C:\\Users\\Sample\\Downloads\\file.dat (SAMPLE)";
            DetectionSummary = "1 detection(s) so far. (SAMPLE)";
            FilesSummary = "5,242 / 12,480 file(s) scanned (SAMPLE)";
            StateSummary = "State: running · Mode: quick (SAMPLE)";
        }
    }
}

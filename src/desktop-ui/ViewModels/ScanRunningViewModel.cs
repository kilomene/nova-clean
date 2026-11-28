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
        });
        if (IsPreview)
        {
            State = "running";
            ProgressPercent = 42;
            ProgressText = "Scanning (quick): 5,242 / 12,480 file(s) (SAMPLE)";
            CurrentPath = "C:\\Users\\Sample\\Downloads\\file.dat (SAMPLE)";
            DetectionSummary = "1 detection(s) so far. (SAMPLE)";
        }
    }
}

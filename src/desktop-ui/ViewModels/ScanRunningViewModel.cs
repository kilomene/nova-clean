using NovaClean.Ipc;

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

    private string _rateSummary = "";
    public string RateSummary { get => _rateSummary; private set => Set(ref _rateSummary, value); }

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
            RateSummary = FormatRateSummary(s);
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
            RateSummary = "Rate: about 412 files per second · Time remaining: about 18 minutes (estimate) (SAMPLE)";
            StateSummary = "State: running · Mode: quick (SAMPLE)";
        }
    }

    /// <summary>
    /// v0.9.2: the measured scan rate and the estimated time remaining,
    /// in plain words. Both figures come from the service's real
    /// progress (ScanRateTracker); when the service cannot compute a
    /// rate yet it sends none, and this line says the rate is still
    /// being measured instead of inventing a number. The remaining
    /// time is always labelled an estimate.
    /// </summary>
    private static string FormatRateSummary(ScanStatusResult s)
    {
        if (s.State != "running") return "";
        if (s.ScanRateFilesPerSecond is not double rate || rate <= 0)
            return "Rate: still measuring. No estimate yet; the figure appears once the scan has a few seconds of progress.";
        string text = "Rate: about " + FormatRate(rate) + " files per second";
        if (s.ScanEtaSeconds is double eta)
            text += " · Time remaining: " + FormatEta(eta) + " (estimate)";
        else
            text += " · Time remaining: not known yet, the total file count is still being counted";
        return text;
    }

    private static string FormatRate(double rate)
    {
        if (rate < 10) return rate.ToString("0.0");
        return ((long)Math.Round(rate)).ToString("N0");
    }

    private static string FormatEta(double etaSeconds)
    {
        if (etaSeconds < 60) return "under a minute";
        long minutes = (long)Math.Ceiling(etaSeconds / 60);
        if (minutes < 60) return "about " + minutes + (minutes == 1 ? " minute" : " minutes");
        long hours = minutes / 60;
        long rest = minutes % 60;
        string text = "about " + hours + (hours == 1 ? " hour" : " hours");
        if (rest > 0) text += " " + rest + (rest == 1 ? " minute" : " minutes");
        return text;
    }
}

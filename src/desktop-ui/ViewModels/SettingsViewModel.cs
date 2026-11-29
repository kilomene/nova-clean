using System.Collections.ObjectModel;

namespace NovaClean.Desktop.ViewModels;

public sealed class SettingsViewModel : ViewModelBase
{
    private bool _loading;

    private bool _realTimeProtection;
    public bool RealTimeProtection
    {
        get => _realTimeProtection;
        set { if (Set(ref _realTimeProtection, value) && !_loading) _ = SaveBoolAsync("realTimeProtection", value); }
    }

    private bool _scheduledScanEnabled;
    public bool ScheduledScanEnabled
    {
        get => _scheduledScanEnabled;
        set { if (Set(ref _scheduledScanEnabled, value) && !_loading) _ = SaveBoolAsync("scheduledScanEnabled", value); }
    }

    private string _scheduledScanTime = "02:00";
    public string ScheduledScanTime
    {
        get => _scheduledScanTime;
        set { if (Set(ref _scheduledScanTime, value) && !_loading) _ = SaveTimeAsync(value); }
    }

    private bool _bootScanEnabled;
    public bool BootScanEnabled
    {
        get => _bootScanEnabled;
        set { if (Set(ref _bootScanEnabled, value) && !_loading) _ = SaveBoolAsync("bootScanEnabled", value); }
    }

    private bool _cloudReputation;
    public bool CloudReputation
    {
        get => _cloudReputation;
        set { if (Set(ref _cloudReputation, value) && !_loading) _ = SaveBoolAsync("cloudReputation", value); }
    }

    private bool _fullScanIncludeRemovable;
    public bool FullScanIncludeRemovable
    {
        get => _fullScanIncludeRemovable;
        set { if (Set(ref _fullScanIncludeRemovable, value) && !_loading) _ = SaveBoolAsync("fullScanIncludeRemovable", value); }
    }

    private bool _scanLowPriority;
    public bool ScanLowPriority
    {
        get => _scanLowPriority;
        set { if (Set(ref _scanLowPriority, value) && !_loading) _ = SaveBoolAsync("scanLowPriority", value); }
    }

    private bool _usbScanOnConnect;
    public bool UsbScanOnConnect
    {
        get => _usbScanOnConnect;
        set { if (Set(ref _usbScanOnConnect, value) && !_loading) _ = SaveBoolAsync("usbScanOnConnect", value); }
    }

    private bool _ransomwareGuardEnabled;
    public bool RansomwareGuardEnabled
    {
        get => _ransomwareGuardEnabled;
        set { if (Set(ref _ransomwareGuardEnabled, value) && !_loading) _ = SaveBoolAsync("ransomwareGuardEnabled", value); }
    }

    private bool _processWatchEnabled;
    public bool ProcessWatchEnabled
    {
        get => _processWatchEnabled;
        set { if (Set(ref _processWatchEnabled, value) && !_loading) _ = SaveBoolAsync("processWatchEnabled", value); }
    }

    public ObservableCollection<string> Exclusions { get; } = new ObservableCollection<string>();

    private string _newExclusion = "";
    public string NewExclusion { get => _newExclusion; set => Set(ref _newExclusion, value); }

    public AsyncRelayCommand AddExclusionCommand { get; }
    public AsyncRelayCommand RemoveExclusionCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }

    /// <summary>DESIGN PREVIEW — local UI only, never sent to the service. Default off.</summary>
    public bool DesignPreview
    {
        get => AppServices.DesignPreview;
        set { AppServices.DesignPreview = value; Raise(); }
    }

    public SettingsViewModel()
    {
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, OnError);
        AddExclusionCommand = new AsyncRelayCommand(async delegate
        {
            string path = NewExclusion.Trim();
            if (path.Length == 0 || Exclusions.Contains(path)) return;
            Exclusions.Add(path);
            NewExclusion = "";
            await SaveExclusionsAsync();
        }, OnError);
        RemoveExclusionCommand = new AsyncRelayCommand(async delegate (object? p)
        {
            if (p is string s) Exclusions.Remove(s);
            await SaveExclusionsAsync();
        }, OnError);
    }

    private void OnError(Exception ex) { StatusMessage = ex.Message; }

    public override async Task LoadAsync()
    {
        _loading = true;
        await TryServiceAsync(async delegate
        {
            var s = await Client.GetSettingsAsync();
            RealTimeProtection = s.RealTimeProtection;
            ScheduledScanEnabled = s.ScheduledScanEnabled;
            ScheduledScanTime = s.ScheduledScanTime;
            CloudReputation = s.CloudReputation;
            BootScanEnabled = s.BootScanEnabled;
            FullScanIncludeRemovable = s.FullScanIncludeRemovable;
            ScanLowPriority = s.ScanLowPriority;
            UsbScanOnConnect = s.UsbScanOnConnect;
            RansomwareGuardEnabled = s.RansomwareGuardEnabled;
            ProcessWatchEnabled = s.ProcessWatchEnabled;
            Exclusions.Clear();
            foreach (string e in s.Exclusions) Exclusions.Add(e);
        });
        _loading = false;
    }

    private async Task SaveBoolAsync(string key, bool value)
    {
        await TryServiceAsync(async delegate
        {
            await Client.SetSettingsAsync(b => b.Set(key, value));
            StatusMessage = "Setting saved: " + key + " = " + value + ".";
        });
    }

    private async Task SaveTimeAsync(string value)
    {
        if (value.Length != 5 || !TimeSpan.TryParse(value, out _))
        {
            StatusMessage = "Scheduled scan time must be HH:mm (24-hour), e.g. 02:00.";
            return;
        }
        await TryServiceAsync(async delegate
        {
            await Client.SetSettingsAsync(b => b.Set("scheduledScanTime", value));
            StatusMessage = "Scheduled scan time saved: " + value + ".";
        });
    }

    private async Task SaveExclusionsAsync()
    {
        string[] snapshot = Exclusions.ToArray();
        await TryServiceAsync(async delegate
        {
            await Client.SetSettingsAsync(b => b.Set("exclusions", snapshot));
            StatusMessage = "Exclusions saved (" + snapshot.Length + ").";
        });
    }
}

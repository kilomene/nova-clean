using System.Collections.ObjectModel;
using NovaClean.Ipc;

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
        await TryServiceAsync(async delegate
        {
            var s = await Client.GetSettingsAsync();
            ApplyConfirmed(s);
        });
    }

    /// <summary>The one apply path: the screen shows exactly the
    /// SettingsDto the service holds — fetched on load, or returned as
    /// the confirmation of a save. Nothing else may set these values.</summary>
    private void ApplyConfirmed(SettingsDto s)
    {
        _loading = true;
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
        _loading = false;
    }

    /// <summary>
    /// v0.9.1: a settings save is CONFIRMED or it is reported as failed —
    /// never silently displayed as saved. The save goes through the
    /// serialized confirmed-save helper; the service's returned
    /// SettingsDto is applied to the screen (so what is shown is what
    /// the service holds, including any value the service kept), and on
    /// failure the screen reloads the service's actual settings, which
    /// reverts the toggle, and says plainly that the save did not land.
    /// </summary>
    private async Task SaveAndConfirmAsync(Action<SettingsChangeBuilder> build, string description)
    {
        try
        {
            var confirmed = await SaveSettingsConfirmedAsync(build);
            ApplyConfirmed(confirmed);
            ServiceState = "Online";
            StatusMessage = "Saved and confirmed by the service: " + description + ".";
        }
        catch (Exception ex)
        {
            StatusMessage = "Could NOT save " + description + " — " + ex.Message +
                " The screen now shows the values the service actually has.";
            await LoadAsync();
        }
    }

    private async Task SaveBoolAsync(string key, bool value)
    {
        await SaveAndConfirmAsync(b => b.Set(key, value), key + " = " + value);
    }

    private async Task SaveTimeAsync(string value)
    {
        if (value.Length != 5 || !TimeSpan.TryParse(value, out _))
        {
            StatusMessage = "Scheduled scan time must be HH:mm (24-hour), e.g. 02:00.";
            await LoadAsync(); // revert the invalid text to the confirmed value
            return;
        }
        await SaveAndConfirmAsync(b => b.Set("scheduledScanTime", value), "scheduledScanTime = " + value);
    }

    private async Task SaveExclusionsAsync()
    {
        string[] snapshot = Exclusions.ToArray();
        await SaveAndConfirmAsync(b => b.Set("exclusions", snapshot), "exclusions (" + snapshot.Length + ")");
    }
}

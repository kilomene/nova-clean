using System.ComponentModel;
using System.Runtime.CompilerServices;
using NovaClean.Ipc;

namespace NovaClean.Desktop.ViewModels;

/// <summary>Hand-rolled MVVM base (framework only — no MVVM toolkit packages).</summary>
public abstract class ViewModelBase : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        return true;
    }

    protected void Raise([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private string _serviceState = "Offline";
    /// <summary>Online | Offline | DesignPreview. Views show an honest offline banner unless Online.
    /// The setter also raises IsOffline/IsPreview: those are computed properties, and
    /// without the explicit notifications their bindings evaluated once at first
    /// render (when the state is still the initial "Offline") and stuck — the red
    /// offline banner stayed visible over live data with a "Live data" message,
    /// caught in the v0.1.2 smoke screenshots after the first gated publish.</summary>
    public string ServiceState
    {
        get => _serviceState;
        protected set
        {
            if (Set(ref _serviceState, value))
            {
                Raise(nameof(IsOffline));
                Raise(nameof(IsPreview));
            }
        }
    }

    public bool IsOffline => ServiceState == "Offline";
    public bool IsPreview => ServiceState == "DesignPreview";

    private string _statusMessage = "";
    public string StatusMessage { get => _statusMessage; protected set => Set(ref _statusMessage, value); }

    protected NovaCleanIpcClient Client => AppServices.Client;

    private readonly System.Threading.SemaphoreSlim _settingsSaveGate = new System.Threading.SemaphoreSlim(1, 1);

    /// <summary>
    /// v0.9.1 confirmed settings save (owner report: "settings do not
    /// save"). Before this, settings writes in the desktop discarded the
    /// service's response — the SettingsDto it actually holds after the
    /// write — and the screen kept showing the value the user had asked
    /// for even when the write never landed (service unreachable,
    /// refused, or timed out): an unconfirmed value displayed as fact,
    /// which the next screen load then appeared to "lose". This helper
    /// serializes saves per view model and returns the CONFIRMED
    /// settings, so callers reconcile the screen to what the service
    /// holds, and a failed write throws into the caller's error path
    /// instead of silently posing as saved.
    /// </summary>
    protected async Task<SettingsDto> SaveSettingsConfirmedAsync(Action<SettingsChangeBuilder> build)
    {
        await _settingsSaveGate.WaitAsync();
        try { return await Client.SetSettingsAsync(build); }
        finally { _settingsSaveGate.Release(); }
    }

    /// <summary>
    /// Runs a service call; on ANY transport/service failure the VM flips to the
    /// honest Offline state (or DesignPreview sample data when the owner turned
    /// the explicitly-labelled preview on in Settings — default off).
    /// </summary>
    protected async Task<bool> TryServiceAsync(Func<Task> call)
    {
        try
        {
            await call();
            ServiceState = "Online";
            return true;
        }
        catch (Exception ex)
        {
            if (AppServices.DesignPreview)
            {
                ServiceState = "DesignPreview";
                StatusMessage = "DESIGN PREVIEW — sample data only. Service is not connected: " + ex.Message;
                ApplyPreviewData();
            }
            else
            {
                ServiceState = "Offline";
                StatusMessage = "NOVA Clean service is not reachable. Nothing on this screen is live data. (" + ex.Message + ")";
            }
            return false;
        }
    }

    /// <summary>Sample data for DESIGN PREVIEW mode only. Never called on a live path.</summary>
    protected virtual void ApplyPreviewData() { }

    public virtual Task LoadAsync() => Task.CompletedTask;
}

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
    /// <summary>Online | Offline | DesignPreview. Views show an honest offline banner unless Online.</summary>
    public string ServiceState { get => _serviceState; protected set => Set(ref _serviceState, value); }

    public bool IsOffline => ServiceState == "Offline";
    public bool IsPreview => ServiceState == "DesignPreview";

    private string _statusMessage = "";
    public string StatusMessage { get => _statusMessage; protected set => Set(ref _statusMessage, value); }

    protected NovaCleanIpcClient Client => AppServices.Client;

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

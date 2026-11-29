using System.Collections.Generic;
using System.Windows.Controls;
using NovaClean.Desktop.Views;

namespace NovaClean.Desktop.ViewModels;

/// <summary>Shell view model: sidebar navigation over the nine full screens.</summary>
public sealed class MainViewModel : ViewModelBase
{
    private object? _currentScreen;
    public object? CurrentScreen { get => _currentScreen; private set => Set(ref _currentScreen, value); }

    private string _currentName = "Dashboard";
    public string CurrentName { get => _currentName; private set => Set(ref _currentName, value); }

    private string _windowTitle = "NOVA Clean";
    public string WindowTitle { get => _windowTitle; private set => Set(ref _windowTitle, value); }

    public bool PreviewBannerVisible => AppServices.DesignPreview;

    private string _serviceBannerText = "";

    /// <summary>
    /// v0.9.1 launch honesty (owner complaint: screens showed no live
    /// data and operations timed out one by one when the service was
    /// down, with nothing saying so up front). The shell now probes the
    /// service ONCE per navigation and, when it is unreachable, shows
    /// this one clear message at the top of the window — the state it
    /// found included — instead of letting every screen fail on its
    /// own. Reachable (even degraded) hides it; the screens' own live
    /// data then speaks for itself.
    /// </summary>
    public string ServiceBannerText { get => _serviceBannerText; private set => Set(ref _serviceBannerText, value); }

    /// <summary>True while the service-unreachable banner should show (never in Design Preview, whose own banner explains that mode).</summary>
    public bool ServiceBannerVisible => _serviceBannerText.Length > 0 && !AppServices.DesignPreview;

    /// <summary>
    /// The first-run self check (v0.9.1, owner's installation law: the
    /// software finishes its own environment — the owner is never sent
    /// hunting through folders). One pass over the whole environment:
    /// service state, data-directory security state, definitions
    /// state, agent listener and tunnel state. Every item that is not
    /// plainly working is named in the shell banner with what it means;
    /// when everything works the banner stays hidden and the screens
    /// show their live data. The service-unreachable case leads the
    /// list (launch honesty: one clear message up front instead of
    /// every screen timing out on its own).
    /// </summary>
    private async Task ProbeServiceAsync()
    {
        if (AppServices.DesignPreview)
        {
            ServiceBannerText = "";
            Raise(nameof(ServiceBannerVisible));
            return;
        }
        var problems = new List<string>();
        try
        {
            var health = await Client.HealthAsync();
            ServiceState = "Online";
            if (health.ServiceState == "degraded")
                problems.Add("Service: running but DEGRADED (one or more protection components report a problem — the Dashboard names them).");
            if (!health.DataDirSecure)
                problems.Add("Data directory security: NOT in policy — " + (health.DataDirSecurityError ?? "the ACL check failed") +
                    " Agent Access and the tunnel stay off until this is repaired; the service re-checks at every start.");
            if (!health.EngineAvailable)
                problems.Add("Scan engine: NOT available (" + health.EngineState + ") — scanning cannot run until the engine component is installed.");
            else if (health.DefinitionsStatus != "current")
                problems.Add("Definitions: state is '" + health.DefinitionsStatus + "' (version " + health.DefinitionsVersion + ") — not the current verified set.");
            try
            {
                var agent = await Client.AgentStatusAsync();
                if (!agent.TokenStoreHealthy)
                    problems.Add("Agent token store: FAILED (" + (agent.TokenStoreError ?? "unknown") + ") — pairing is unavailable; the rest of the product is unaffected.");
                else if (agent.Enabled && !agent.ListenerRunning && !agent.KillSwitchEngaged)
                    problems.Add("Agent Access: enabled but the listener is not running.");
                if (agent.TunnelState == "not-configured")
                    problems.Add("Tunnel: files missing — remote access through " + agent.TunnelHostname +
                        " is off until config.yml and its credentials file are placed in the service data folder's tunnel subfolder (the installer copies them from a tunnel folder beside the installer). Local Agent Access is unaffected.");
            }
            catch (Exception) { /* agent status is part of the same service; the health verdict above already covers reachability */ }
        }
        catch (Exception ex)
        {
            ServiceState = "Offline";
            problems.Add("NOVA Clean service is NOT REACHABLE — " + ex.Message +
                " Nothing in this window is live data and operations cannot run until the service responds. " +
                "Check the NovaCleanService Windows service (services.msc). This message clears on its own once the service answers.");
        }
        ServiceBannerText = problems.Count == 0 ? "" : string.Join("\n", problems);
        Raise(nameof(ServiceBannerVisible));
    }

    public RelayCommand NavigateCommand { get; }

    public MainViewModel()
    {
        NavigateCommand = new RelayCommand(delegate (object? p) { Navigate(p as string ?? "Dashboard"); });
        AppServices.NavigationRequested += Navigate;
        AppServices.DesignPreviewChanged += delegate
        {
            WindowTitle = AppServices.DesignPreview ? "NOVA Clean — DESIGN PREVIEW" : "NOVA Clean";
            Raise(nameof(PreviewBannerVisible));
            _ = ProbeServiceAsync();
        };
        Navigate("Dashboard");
    }

    public void Navigate(string name)
    {
        UserControl view;
        ViewModelBase vm;
        switch (name)
        {
            case "ScanCenter": vm = new ScanCenterViewModel(); view = new ScanCenterView(); break;
            case "ScanRunning": vm = new ScanRunningViewModel(); view = new ScanRunningView(); break;
            case "Threats": vm = new ThreatsViewModel(); view = new ThreatsView(); break;
            case "Quarantine": vm = new QuarantineViewModel(); view = new QuarantineView(); break;
            case "Protection": vm = new ProtectionViewModel(); view = new ProtectionView(); break;
            case "Updates": vm = new UpdatesViewModel(); view = new UpdatesView(); break;
            case "Settings": vm = new SettingsViewModel(); view = new SettingsView(); break;
            case "AgentAccess": vm = new AgentAccessViewModel(); view = new AgentAccessView(); break;
            default: name = "Dashboard"; vm = new DashboardViewModel(); view = new DashboardView(); break;
        }
        view.DataContext = vm;
        CurrentName = name;
        CurrentScreen = view;
        _ = ProbeServiceAsync();
        _ = vm.LoadAsync();
    }
}

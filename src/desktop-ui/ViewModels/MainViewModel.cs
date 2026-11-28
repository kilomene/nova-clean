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

    public RelayCommand NavigateCommand { get; }

    public MainViewModel()
    {
        NavigateCommand = new RelayCommand(delegate (object? p) { Navigate(p as string ?? "Dashboard"); });
        AppServices.NavigationRequested += Navigate;
        AppServices.DesignPreviewChanged += delegate
        {
            WindowTitle = AppServices.DesignPreview ? "NOVA Clean — DESIGN PREVIEW" : "NOVA Clean";
            Raise(nameof(PreviewBannerVisible));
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
        _ = vm.LoadAsync();
    }
}

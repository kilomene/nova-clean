using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using NovaClean.Desktop.ViewModels;

namespace NovaClean.Desktop.Views;

/// <summary>Shell: sidebar nav + full-screen content region.
/// v0.1.2: the selected nav item is painted here (raised surface + primary
/// text) on the same rigid grid as every other item — selection never shifts
/// layout, it only changes colour.</summary>
public partial class MainWindow : Window
{
    private readonly Dictionary<string, Button> _navButtons = new Dictionary<string, Button>();

    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
        _navButtons["Dashboard"] = NavDashboard;
        _navButtons["ScanCenter"] = NavScanCenter;
        _navButtons["ScanRunning"] = NavScanRunning;
        _navButtons["Threats"] = NavThreats;
        _navButtons["Quarantine"] = NavQuarantine;
        _navButtons["Protection"] = NavProtection;
        _navButtons["Updates"] = NavUpdates;
        _navButtons["AgentAccess"] = NavAgentAccess;
        _navButtons["Settings"] = NavSettings;
        AppServices.NavigationRequested += PaintNavSelection;
        PaintNavSelection("Dashboard");
        App.WriteStartupTrace("MainWindow constructed (shell + Dashboard loaded)");
    }

    private void PaintNavSelection(string name)
    {
        var activeBg = (Brush)FindResource("Nova.SurfaceRaised");
        var activeFg = (Brush)FindResource("Nova.TextPrimary");
        var idleFg = (Brush)FindResource("Nova.TextSecondary");
        foreach (var pair in _navButtons)
        {
            bool active = pair.Key == name;
            pair.Value.Background = active ? activeBg : Brushes.Transparent;
            pair.Value.Foreground = active ? activeFg : idleFg;
        }
    }
}

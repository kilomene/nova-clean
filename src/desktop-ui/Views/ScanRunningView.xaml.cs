using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using NovaClean.Desktop.ViewModels;

namespace NovaClean.Desktop.Views;

public partial class ScanRunningView : UserControl
{
    private readonly DispatcherTimer _poll = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };

    public ScanRunningView()
    {
        InitializeComponent();
        _poll.Tick += async delegate
        {
            if (DataContext is ScanRunningViewModel vm)
                await vm.LoadAsync();
        };
        Loaded += delegate { _poll.Start(); };
        Unloaded += delegate { _poll.Stop(); };
    }
}

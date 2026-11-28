using System.Windows;
using NovaClean.Desktop.ViewModels;

namespace NovaClean.Desktop.Views;

/// <summary>Phase 5 shell: sidebar nav + full-screen content region.</summary>
public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
        App.WriteStartupTrace("MainWindow constructed (shell + Dashboard loaded)");
    }
}

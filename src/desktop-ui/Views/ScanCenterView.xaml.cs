using System.Windows.Controls;
using Microsoft.Win32;
using NovaClean.Desktop.ViewModels;

namespace NovaClean.Desktop.Views;

public partial class ScanCenterView : UserControl
{
    public ScanCenterView()
    {
        InitializeComponent();
        DataContextChanged += delegate
        {
            if (DataContext is ScanCenterViewModel vm)
                vm.PickFolder = PickFolder;
        };
    }

    private string? PickFolder()
    {
        // .NET 8 WPF folder picker (framework API).
        var dialog = new OpenFolderDialog { Title = "Choose a folder to scan" };
        return dialog.ShowDialog() == true ? dialog.FolderName : null;
    }
}

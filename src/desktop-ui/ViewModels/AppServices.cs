using NovaClean.Ipc;

namespace NovaClean.Desktop.ViewModels;

/// <summary>App-wide shared state: one IPC client, navigation, and the design-preview flag.</summary>
public static class AppServices
{
    public static NovaCleanIpcClient Client { get; } = new NovaCleanIpcClient();

    /// <summary>Raised by view models that need the shell to switch screens (e.g. Scan Center -> Scan Running).</summary>
    public static event Action<string>? NavigationRequested;
    public static void Navigate(string screen) => NavigationRequested?.Invoke(screen);

    private static bool _designPreview;
    /// <summary>
    /// DESIGN PREVIEW toggle (Settings, local UI only — never a service setting).
    /// Default OFF. When on, screens may show clearly-labelled sample data when
    /// the service is unreachable; the window title and banner say DESIGN PREVIEW.
    /// </summary>
    public static bool DesignPreview
    {
        get => _designPreview;
        set
        {
            _designPreview = value;
            DesignPreviewChanged?.Invoke();
        }
    }
    public static event Action? DesignPreviewChanged;
}

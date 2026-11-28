using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace NovaClean.Desktop;

/// <summary>
/// Application entry. OnStartup opens the shell (Views/MainWindow.xaml) —
/// there is deliberately no StartupUri (see OnStartup for why).
///
/// NO SILENT FAILURE (v0.1.1): global exception handlers are registered from
/// a static constructor — before InitializeComponent, before OnStartup, so
/// even a failure while the very first window is being built is caught.
/// Every unhandled exception is written, timestamped, to
/// %ProgramData%\NovaClean\logs\ui-crash.log and surfaced in a visible error
/// dialog naming that log path before the app exits. The owner must never
/// again face an app that "just doesn't open" with nothing to show for it.
/// </summary>
public partial class App : Application
{
    /// <summary>Crash log: %ProgramData%\NovaClean\logs\ui-crash.log (same data root the service uses).</summary>
    public static string CrashLogPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "NovaClean", "logs", "ui-crash.log");

    static App()
    {
        // Registered before ANY instance code runs — including XAML resource
        // loading in InitializeComponent — so no startup failure is silent.
        AppDomain.CurrentDomain.UnhandledException += OnAppDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
    }

    /// <summary>True while the hidden CI smoke mode (--smoke-test) runs: errors
    /// are logged and reported in smoke-result.json, never shown as dialogs
    /// (a modal dialog in the CI runner's non-interactive session would hang
    /// the gate instead of failing it).</summary>
    public static bool SmokeMode { get; private set; }

    public App()
    {
        InitializeComponent();
        // Registered in the constructor, not OnStartup: the first window is
        // built inside OnStartup, and a dispatcher exception raised while it
        // is being built must land here (log + dialog), not in a bare
        // process death.
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        WriteStartupTrace("app constructed; dispatcher handler registered");
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (Array.IndexOf(e.Args, "--smoke-test") >= 0)
        {
            SmokeMode = true;
            WriteStartupTrace("smoke mode: gated smoke test starting");
            _ = RunSmokeAsync(e.Args);
            return;
        }
        // The shell is created here, not via StartupUri: the smoke branch
        // originally tried `StartupUri = null` to suppress it, and the WPF
        // setter throws ArgumentNullException for null — that one line is
        // what killed or hung every v0.1.2 CI smoke attempt (the exception
        // fired before the smoke driver ever started). App.xaml therefore
        // declares no StartupUri, and this is the single window-creation
        // path for both modes.
        var window = new Views.MainWindow();
        MainWindow = window;
        window.Show();
        WriteStartupTrace("OnStartup completed (main window shown)");
    }

    private async Task RunSmokeAsync(string[] args)
    {
        int code;
        try { code = await SmokeTest.RunAsync(args); }
        catch (Exception ex)
        {
            WriteCrashLog("smoke mode failure", ex);
            code = 3;
        }
        Shutdown(code);
    }

    /// <summary>Startup breadcrumb log: %ProgramData%\NovaClean\logs\ui-startup.log.</summary>
    public static string StartupTracePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "NovaClean", "logs", "ui-startup.log");

    /// <summary>Appends one timestamped startup breadcrumb. Never throws.</summary>
    public static void WriteStartupTrace(string stage)
    {
        try
        {
            string? dir = Path.GetDirectoryName(StartupTracePath);
            if (dir != null) Directory.CreateDirectory(dir);
            File.AppendAllText(StartupTracePath,
                DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz") + " " + stage + "\n");
        }
        catch (Exception) { /* breadcrumbs must never take the app down */ }
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        ReportFatal("UI thread", e.Exception);
        e.Handled = true; // the error was logged (and shown, outside smoke mode)
        if (SmokeMode)
        {
            // Smoke mode must REPORT, not die: the first v0.1.2 CI attempt
            // exited in ~1s with no smoke-result.json at all, because this
            // handler shut the app down while the smoke driver was still
            // mid-run. The crash log's existence fails the gate honestly
            // (CrashLogPresent), and the driver now gets to finish and
            // write its structured result.
            WriteStartupTrace("smoke mode: dispatcher exception logged, smoke run continues to report");
            return;
        }
        Shutdown(-1); // normal mode: we shut down ourselves, deliberately
    }

    private static void OnAppDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        var ex = e.ExceptionObject as Exception
            ?? new Exception("Non-exception object thrown: " + e.ExceptionObject);
        ReportFatal("AppDomain (terminating: " + e.IsTerminating + ")", ex);
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        // A faulted background task must not kill the protection UI — but it
        // must never vanish silently either: log it, show it, observe it.
        WriteCrashLog("Unobserved task exception", e.Exception);
        e.SetObserved();
        if (SmokeMode) return; // logged above; no modal dialogs in smoke mode
        try
        {
            MessageBox.Show(
                "NOVA Clean hit an error in a background task. The app keeps running.\n\n" +
                e.Exception.GetType().Name + ": " + e.Exception.Message + "\n\n" +
                "Details were written to:\n" + CrashLogPath,
                "NOVA Clean — background error",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception) { /* the log on disk is the fallback record */ }
    }

    /// <summary>Log + visible dialog. Used on the fatal paths, before exit.
    /// In smoke mode the log is the report — no dialog (see SmokeMode).</summary>
    private static void ReportFatal(string source, Exception ex)
    {
        WriteCrashLog(source, ex);
        if (SmokeMode) return;
        try
        {
            MessageBox.Show(
                "NOVA Clean ran into an unexpected error and has to close.\n\n" +
                ex.GetType().Name + ": " + ex.Message + "\n\n" +
                "Details were written to:\n" + CrashLogPath + "\n\n" +
                "If the problem repeats, please share that log file so it can be fixed.",
                "NOVA Clean — error",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch (Exception) { /* dialog itself failed; the log on disk is the fallback record */ }
    }

    /// <summary>Appends one timestamped entry to the crash log. Never throws.</summary>
    public static void WriteCrashLog(string source, Exception ex)
    {
        try
        {
            string? dir = Path.GetDirectoryName(CrashLogPath);
            if (dir != null) Directory.CreateDirectory(dir);
            File.AppendAllText(CrashLogPath,
                "==== " + DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz") +
                " [" + source + "] ====\n" + ex + "\n\n");
        }
        catch (Exception) { /* last resort: a crash handler must never throw */ }
    }
}

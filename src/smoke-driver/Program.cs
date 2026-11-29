using System.Windows.Threading;

namespace NovaClean.SmokeDriver;

/// <summary>
/// Entry point of the test-only smoke driver (P1-028). This executable —
/// never the shipped NovaClean.exe — carries the CI smoke flow.
///
/// Bootstrap: instantiate the desktop <see cref="NovaClean.Desktop.App"/>
/// (its constructor loads the real application resources and registers the
/// global exception handlers), mark smoke mode so fatal errors are logged
/// instead of shown as dialogs, then run the smoke flow on the UI thread
/// under a dispatcher pump INSTEAD of the normal MainWindow startup.
/// <c>App.Run()</c> is deliberately not called: <c>App.OnStartup</c> is the
/// normal-launch path and would open the shell window. The exit code is
/// the smoke result (0 = every check passed).
/// </summary>
public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        var app = new NovaClean.Desktop.App();
        NovaClean.Desktop.App.SmokeMode = true;
        NovaClean.Desktop.App.WriteStartupTrace("smoke driver: gated smoke test starting (separate test executable, P1-028)");

        int code = 3;
        var run = SmokeTest.RunAsync(args);
        _ = run.ContinueWith(t =>
        {
            code = t.Status == TaskStatus.RanToCompletion ? t.Result : 3;
            if (t.IsFaulted && t.Exception != null)
                NovaClean.Desktop.App.WriteCrashLog("smoke driver failure", t.Exception);
            Dispatcher.CurrentDispatcher.BeginInvokeShutdown(DispatcherPriority.Background);
        }, TaskScheduler.FromCurrentSynchronizationContext());

        // Pump the dispatcher until the smoke flow finishes and requests
        // shutdown (the role Application.Run would normally play, minus
        // OnStartup's window creation).
        Dispatcher.Run();
        return code;
    }
}

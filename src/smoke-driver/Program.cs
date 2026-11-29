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
        var dispatcher = Dispatcher.CurrentDispatcher;
        // Start the smoke flow ON the dispatcher thread, inside the pump:
        // its awaits must capture the DispatcherSynchronizationContext so
        // continuations (window/view creation) return to this STA thread —
        // the role Application.Run played when the flow was hosted in the
        // app. Starting it before Dispatcher.Run() leaves continuations on
        // MTA threadpool threads and the first FrameworkElement creation
        // throws "The calling thread must be STA" (v0.2.0 gate, attempt 1).
        _ = dispatcher.InvokeAsync(async () =>
        {
            try
            {
                code = await SmokeTest.RunAsync(args);
            }
            catch (Exception ex)
            {
                NovaClean.Desktop.App.WriteCrashLog("smoke driver failure", ex);
                code = 3;
            }
            dispatcher.BeginInvokeShutdown(DispatcherPriority.Background);
        });

        // Pump the dispatcher until the smoke flow finishes and requests
        // shutdown (the role Application.Run would normally play, minus
        // OnStartup's window creation).
        Dispatcher.Run();
        return code;
    }
}

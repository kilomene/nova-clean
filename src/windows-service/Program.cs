namespace NovaClean.Service;

/// <summary>
/// Entry point. Two run modes:
///  - Service mode (default when launched by the SCM): registers with the Service
///    Control Manager via P/Invoke and reports status through SetServiceStatus.
///  - Console mode (interactive launch, or --console): runs the same core in the
///    foreground for debugging; Ctrl+C stops it.
/// Data directory resolution: --data-dir &lt;path&gt; argument, else the
/// NOVACLEAN_DATA_DIR environment variable, else %ProgramData%\NovaClean.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        string dataDir = ResolveDataDir(args);
        ServiceCore core;
        try
        {
            core = new ServiceCore(dataDir);
        }
        catch (Exception ex)
        {
            // Even component construction failing must leave a diagnosable
            // trace in the state directory — never a silent dead service.
            try
            {
                string logDir = Path.Combine(dataDir, "logs");
                Directory.CreateDirectory(logDir);
                File.AppendAllText(Path.Combine(logDir, "service-startup.log"),
                    DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz") +
                    " SERVICE CONSTRUCTION FAILED: " + ex + "\n");
            }
            catch (Exception) { }
            if (Environment.UserInteractive)
                Console.WriteLine("NOVA Clean service failed during construction: " + ex.Message);
            return 1;
        }
        bool consoleMode = args.Contains("--console") || Environment.UserInteractive;
        if (consoleMode)
        {
            Console.WriteLine("NOVA Clean service - console mode. Data dir: " + dataDir);
            Console.WriteLine("Real service core (IPC pipe + user-mode monitoring). Ctrl+C to stop.");
            using var stop = new ManualResetEventSlim(false);
            Console.CancelKeyPress += delegate (object? s, ConsoleCancelEventArgs e) { e.Cancel = true; stop.Set(); };
            try
            {
                core.Start();
            }
            catch (Exception ex)
            {
                core.LogStartupFailure(ex);
                Console.WriteLine("NOVA Clean service startup failed: " + ex.Message);
                return 1;
            }
            stop.Wait();
            core.Stop();
            return 0;
        }
        return ScmHost.Run(core);
    }

    private static string ResolveDataDir(string[] args)
    {
        for (int i = 0; i + 1 < args.Length; i++)
            if (args[i] == "--data-dir")
                return Path.GetFullPath(args[i + 1]);
        string? env = Environment.GetEnvironmentVariable("NOVACLEAN_DATA_DIR");
        if (!string.IsNullOrWhiteSpace(env))
            return Path.GetFullPath(env);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        return Path.Combine(programData, "NovaClean");
    }
}

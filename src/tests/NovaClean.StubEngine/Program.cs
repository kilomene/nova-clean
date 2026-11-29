// NovaClean.StubEngine — a fake detection-engine CLI for the service tests.
//
// It implements the exact CLI contract EngineBridge expects:
//   NovaClean.StubEngine.exe version           -> prints a version string, exit 0
//   NovaClean.StubEngine.exe scan-file <path>  -> prints ONE JSON verdict
//        object on stdout: {"verdict":"clean",...}, exit 0
//
// Behaviour for scan-file is selected by the NOVACLEAN_STUB_MODE env var
// (the child process inherits the test process's environment):
//   "sleep" -> sleep 120 s (far past EngineBridge's 30 s scan-file timeout)
//              so the bridge must kill the process tree and report timeout.
//   "flood" -> write ~5 MB to stderr (many pipe buffers' worth) and only
//              then print the clean verdict and exit 0. A bridge that does
//              not drain stderr asynchronously deadlocks here.
//   default -> print the clean verdict immediately and exit 0.

string mode = Environment.GetEnvironmentVariable("NOVACLEAN_STUB_MODE") ?? "";

if (args.Length >= 1 && args[0] == "version")
{
    Console.Out.WriteLine("nova-clean-engine-stub 1.0.0 (test double, not a real engine)");
    return 0;
}

if (args.Length >= 2 && args[0] == "scan-file")
{
    if (mode == "sleep")
    {
        Thread.Sleep(120_000);
        // Unreachable in the timeout test: the bridge kills the tree first.
        Console.Out.WriteLine("{\"verdict\":\"clean\",\"name\":\"\",\"severity\":\"\",\"detail\":\"stub woke up\",\"score\":0}");
        return 0;
    }
    if (mode == "flood")
    {
        // ~5 MB of stderr: far more than one (or many) pipe buffers.
        string chunk = new string('x', 4096) + "\n";
        long written = 0;
        const long target = 5L * 1024 * 1024;
        while (written < target)
        {
            Console.Error.Write(chunk);
            written += chunk.Length;
        }
        Console.Error.Flush();
    }
    Console.Out.WriteLine("{\"verdict\":\"clean\",\"name\":\"\",\"severity\":\"\",\"detail\":\"stub clean verdict\",\"score\":0}");
    return 0;
}

Console.Error.WriteLine("stub engine: unknown arguments");
return 2;

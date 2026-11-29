// NovaClean.StubEngine — a fake detection-engine CLI for the service tests.
//
// It implements the exact CLI contract EngineBridge expects:
//   NovaClean.StubEngine.exe version           -> prints a version string, exit 0
//   NovaClean.StubEngine.exe scan-file <path>  -> prints ONE JSON verdict
//        object on stdout: {"verdict":"clean",...}, exit 0
//   NovaClean.StubEngine.exe serve             -> persistent line protocol:
//        "scan-file <path>" / "defs-status" / "quit" on stdin, one JSON
//        line per command on stdout.
//   NovaClean.StubEngine.exe defs-info         -> prints the definitions
//        status JSON (state from NOVACLEAN_STUB_DEFS_STATE, default
//        "current").
//   NovaClean.StubEngine.exe defs-apply <pkg> --defs-dir <dir>
//        -> NOVACLEAN_STUB_DEFS_APPLY=ok prints "defs_apply=ok ..." exit 0;
//           anything else prints "defs_apply=error error=BadSignature"
//           exit 2 (an unverifiable package is refused).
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

const string CleanVerdict =
    "{\"verdict\":\"clean\",\"name\":\"\",\"severity\":\"\",\"detail\":\"stub clean verdict\",\"score\":0,\"classification\":\"clean\",\"confidence\":0,\"family\":\"\",\"source\":\"\",\"defs\":\"2099.01.01 (current)\"}";

string DefsInfoJson()
{
    string state = Environment.GetEnvironmentVariable("NOVACLEAN_STUB_DEFS_STATE") ?? "current";
    return "{\"state\":\"" + state + "\",\"version\":\"2099.01.01\",\"counter\":7,\"hashRules\":3,\"patternRules\":6,\"expiresUnixDay\":99999,\"detail\":\"stub definitions\"}";
}

if (args.Length >= 1 && args[0] == "version")
{
    Console.Out.WriteLine("nova-clean-engine-stub 1.0.0 (test double, not a real engine)");
    return 0;
}

if (args.Length >= 1 && args[0] == "defs-info")
{
    Console.Out.WriteLine(DefsInfoJson());
    return 0;
}

if (args.Length >= 1 && args[0] == "defs-apply")
{
    if (Environment.GetEnvironmentVariable("NOVACLEAN_STUB_DEFS_APPLY") == "ok")
    {
        Console.Out.WriteLine("defs_apply=ok version=2099.01.02 counter=8");
        return 0;
    }
    Console.Out.WriteLine("defs_apply=error error=BadSignature");
    return 2;
}

if (args.Length >= 1 && args[0] == "serve")
{
    string? line;
    while ((line = Console.In.ReadLine()) != null)
    {
        if (line == "quit") return 0;
        if (line == "defs-status" || line == "reload-defs")
        {
            Console.Out.WriteLine(DefsInfoJson());
        }
        else if (line.StartsWith("scan-file ", StringComparison.Ordinal))
        {
            if (mode == "sleep")
            {
                Thread.Sleep(120_000);
            }
            if (mode == "flood")
            {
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
            Console.Out.WriteLine(CleanVerdict);
        }
        else
        {
            Console.Out.WriteLine("{\"error\":\"unknown-command\"}");
        }
        Console.Out.Flush();
    }
    return 0;
}

if (args.Length >= 2 && args[0] == "scan-file")
{
    if (mode == "sleep")
    {
        Thread.Sleep(120_000);
        // Unreachable in the timeout test: the bridge kills the tree first.
        Console.Out.WriteLine(CleanVerdict);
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
    Console.Out.WriteLine(CleanVerdict);
    return 0;
}

Console.Error.WriteLine("stub engine: unknown arguments");
return 2;

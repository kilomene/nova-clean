using System.Diagnostics;

namespace NovaClean.Service;

/// <summary>
/// Bridge to the Rust detection engine. The engine ships as a separate CLI
/// binary (nova-clean-engine.exe) placed next to the service or pointed to by
/// NOVACLEAN_ENGINE_PATH. If it is not present, the bridge reports
/// engine-unavailable HONESTLY — the service never invents detections,
/// versions, or scan results.
/// Expected engine CLI contract (Rust side): 
///   nova-clean-engine.exe version            -> prints version on stdout, exit 0
///   nova-clean-engine.exe scan-file &lt;path&gt;   -> prints one JSON object:
///        {"verdict":"clean"|"malicious"|"suspicious","name":"...","severity":"...","detail":"..."}
///        exit 0. Any other exit code / unparsable output is treated as an
///        engine error for that file, never as a detection.
/// </summary>
public sealed class EngineBridge
{
    private readonly string? _enginePath;
    private string _version = "";

    public EngineBridge(string serviceDir)
    {
        string? env = Environment.GetEnvironmentVariable("NOVACLEAN_ENGINE_PATH");
        string[] candidates =
        {
            env ?? "",
            Path.Combine(serviceDir, "nova-clean-engine.exe"),
            Path.Combine(serviceDir, "engine", "nova-clean-engine.exe"),
            Path.Combine(AppContext.BaseDirectory, "nova-clean-engine.exe"),
            Path.Combine(AppContext.BaseDirectory, "engine", "nova-clean-engine.exe")
        };
        foreach (string c in candidates)
            if (!string.IsNullOrWhiteSpace(c) && File.Exists(c)) { _enginePath = c; break; }
    }

    public bool Available => _enginePath != null;

    public string State => Available ? "available" : "engine binary not installed";

    public string Version
    {
        get
        {
            if (!Available) return "";
            if (_version.Length == 0)
            {
                try { _version = RunForOutput("version", null, 5000).Trim(); }
                catch (Exception) { _version = ""; }
            }
            return _version;
        }
    }

    /// <summary>Definitions version is reported by the engine version string; none is fabricated here.</summary>
    public string DefinitionsVersion => Available ? Version : "";

    public sealed class FileVerdict
    {
        public string Verdict = "error";
        public string Name = "";
        public string Severity = "";
        public string Detail = "";
    }

    public FileVerdict ScanFile(string path)
    {
        if (!Available)
            return new FileVerdict { Verdict = "error", Detail = "Engine binary not installed." };
        string output = RunForOutput("scan-file", path, 30000);
        using var doc = System.Text.Json.JsonDocument.Parse(output);
        var root = doc.RootElement;
        var v = new FileVerdict();
        if (root.TryGetProperty("verdict", out var verdict)) v.Verdict = verdict.GetString() ?? "error";
        if (root.TryGetProperty("name", out var name)) v.Name = name.GetString() ?? "";
        if (root.TryGetProperty("severity", out var sev)) v.Severity = sev.GetString() ?? "";
        if (root.TryGetProperty("detail", out var det)) v.Detail = det.GetString() ?? "";
        return v;
    }

    private string RunForOutput(string command, string? arg, int timeoutMs)
    {
        var psi = new ProcessStartInfo
        {
            FileName = _enginePath!,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add(command);
        if (arg != null) psi.ArgumentList.Add(arg);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start the engine process.");
        string stdout = p.StandardOutput.ReadToEnd();
        if (!p.WaitForExit(timeoutMs))
        {
            try { p.Kill(true); } catch (Exception) { }
            throw new TimeoutException("Engine call timed out.");
        }
        if (p.ExitCode != 0)
            throw new InvalidOperationException("Engine exited with code " + p.ExitCode + ".");
        return stdout;
    }
}

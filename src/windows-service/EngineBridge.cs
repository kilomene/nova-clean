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
///        {"verdict":"clean"|"malicious"|"suspicious"|"partial"|"error","name":"...","severity":"...","detail":"...","score":&lt;n&gt;}
///        exit 0. Any other exit code / unparsable output is treated as an
///        engine error for that file, never as a detection.
///
/// Process discipline (P1-009): stdout AND stderr are drained asynchronously
/// from the moment the process starts (a child that fills the stderr pipe
/// buffer can no longer deadlock the caller), the timeout is enforced with
/// WaitForExit + a whole-process-tree kill, and a caller-supplied
/// CancellationToken kills the in-flight engine process — cancellation is
/// never defeated by a hung engine call.
/// </summary>
public class EngineBridge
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

    /// <summary>Absolute path of the resolved engine binary, or null when it is not installed.</summary>
    public string? ResolvedPath => _enginePath;

    public string State => Available ? "available" : "engine binary not installed";

    public string Version
    {
        get
        {
            if (!Available) return "";
            if (_version.Length == 0)
            {
                try { _version = RunForOutputAsync("version", null, 5000, CancellationToken.None).GetAwaiter().GetResult().Trim(); }
                catch (Exception) { _version = ""; }
            }
            return _version;
        }
    }

    /// <summary>Definitions version is reported by the engine version string; none is fabricated here.</summary>
    public string DefinitionsVersion => Available ? Version : "";

    public sealed class FileVerdict
    {
        /// <summary>clean | malicious | suspicious | partial | error | timeout | cancelled</summary>
        public string Verdict = "error";
        public string Name = "";
        public string Severity = "";
        public string Detail = "";
        /// <summary>Engine heuristic score, when the engine result carries one; otherwise null.</summary>
        public double? Score;

        /// <summary>True when the call ended by timeout or cancellation — a distinguishable
        /// outcome the ScanManager counts as a file error, never as a scan result.</summary>
        public bool IsTimeoutOrCancelled => Verdict == "timeout" || Verdict == "cancelled";
    }

    /// <summary>Scans one file. Virtual so tests can subclass a fake engine (P1-009 test seam).</summary>
    public virtual FileVerdict ScanFile(string path)
    {
        return ScanFile(path, CancellationToken.None);
    }

    /// <summary>
    /// Scans one file, honouring <paramref name="ct"/>: cancelling the token
    /// kills the in-flight engine process and returns a "cancelled" verdict.
    /// A call that exceeds the timeout kills the engine process and returns a
    /// "timeout" verdict. Neither outcome is ever reported as a scan result.
    /// </summary>
    public virtual FileVerdict ScanFile(string path, CancellationToken ct)
    {
        if (!Available)
            return new FileVerdict { Verdict = "error", Detail = "Engine binary not installed." };
        try
        {
            string output = RunForOutputAsync("scan-file", path, 30000, ct).GetAwaiter().GetResult();
            using var doc = System.Text.Json.JsonDocument.Parse(output);
            var root = doc.RootElement;
            var v = new FileVerdict();
            if (root.TryGetProperty("verdict", out var verdict)) v.Verdict = verdict.GetString() ?? "error";
            if (root.TryGetProperty("name", out var name)) v.Name = name.GetString() ?? "";
            if (root.TryGetProperty("severity", out var sev)) v.Severity = sev.GetString() ?? "";
            if (root.TryGetProperty("detail", out var det)) v.Detail = det.GetString() ?? "";
            if (root.TryGetProperty("score", out var score) && score.ValueKind == System.Text.Json.JsonValueKind.Number
                && score.TryGetDouble(out double s)) v.Score = s;
            return v;
        }
        catch (EngineTimeoutException ex)
        {
            return new FileVerdict { Verdict = "timeout", Detail = ex.Message };
        }
        catch (OperationCanceledException)
        {
            return new FileVerdict { Verdict = "cancelled", Detail = "Engine call cancelled; the engine process was killed." };
        }
    }

    /// <summary>
    /// Verifies a signed update manifest via the engine binary
    /// (`verify-update <manifest> <key-file>` -> HMAC verification in Rust).
    /// Returns (true, "valid") or (false, engine error detail). Never throws
    /// for an invalid manifest — invalid is a result, not an exception.
    /// </summary>
    public (bool Valid, string Detail) VerifyUpdateManifest(string manifestPath, string keyPath)
    {
        if (!Available) return (false, "Engine binary not installed.");
        try
        {
            var (exitCode, stdout) = RunCapturingAsync("verify-update", manifestPath, keyPath, 30000, CancellationToken.None)
                .GetAwaiter().GetResult();
            string line = (stdout ?? "").Trim();
            if (exitCode == 0 && line == "update_manifest=valid") return (true, "valid");
            const string prefix = "update_manifest=invalid error=";
            if (line.StartsWith(prefix, StringComparison.Ordinal)) return (false, line.Substring(prefix.Length));
            return (false, "Unexpected engine output (exit " + exitCode + "): " + line);
        }
        catch (EngineTimeoutException ex)
        {
            return (false, ex.Message);
        }
    }

    /// <summary>Distinguishable timeout outcome for engine calls (P1-009).</summary>
    internal sealed class EngineTimeoutException : TimeoutException
    {
        public EngineTimeoutException(string message) : base(message) { }
    }

    private async Task<(int ExitCode, string Stdout)> RunCapturingAsync(
        string command, string arg1, string arg2, int timeoutMs, CancellationToken ct)
    {
        var psi = BuildStartInfo(command, arg1, arg2);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start the engine process.");
        string stdout = await RunProcessAsync(p, timeoutMs, ct).ConfigureAwait(false);
        return (p.ExitCode, stdout);
    }

    private async Task<string> RunForOutputAsync(string command, string? arg, int timeoutMs, CancellationToken ct)
    {
        var psi = BuildStartInfo(command, arg, null);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start the engine process.");
        string stdout = await RunProcessAsync(p, timeoutMs, ct).ConfigureAwait(false);
        if (p.ExitCode != 0)
            throw new InvalidOperationException("Engine exited with code " + p.ExitCode + ".");
        return stdout;
    }

    private ProcessStartInfo BuildStartInfo(string command, string? arg1, string? arg2)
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
        if (arg1 != null) psi.ArgumentList.Add(arg1);
        if (arg2 != null) psi.ArgumentList.Add(arg2);
        return psi;
    }

    /// <summary>
    /// Starts asynchronous drains of BOTH stdout and stderr BEFORE waiting,
    /// then waits for exit bounded by <paramref name="timeoutMs"/> and
    /// <paramref name="ct"/>. Without a reader on a stream, a child writing
    /// more than one pipe buffer of output blocks forever and no timeout
    /// evaluated after a blocking read can ever fire (P1-009). On timeout or
    /// cancellation the whole engine process tree is killed. Returns the
    /// drained stdout; stderr is drained and discarded (the bridge's
    /// contract with the engine is stdout).
    /// </summary>
    private static async Task<string> RunProcessAsync(Process p, int timeoutMs, CancellationToken ct)
    {
        Task<string> stdoutDrain = p.StandardOutput.ReadToEndAsync();
        Task<string> stderrDrain = p.StandardError.ReadToEndAsync();

        using var timeoutCts = new CancellationTokenSource(timeoutMs);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
        try
        {
            await p.WaitForExitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try { p.Kill(entireProcessTree: true); } catch (Exception) { }
            // Give the kill a bounded moment to land so the drains complete.
            try
            {
                using var killCts = new CancellationTokenSource(5000);
                await p.WaitForExitAsync(killCts.Token).ConfigureAwait(false);
            }
            catch (Exception) { }
            try { await stderrDrain.ConfigureAwait(false); } catch (Exception) { }
            try { await stdoutDrain.ConfigureAwait(false); } catch (Exception) { }
            if (ct.IsCancellationRequested) throw;
            throw new EngineTimeoutException("Engine call timed out after " + timeoutMs + " ms; the engine process was killed.");
        }
        try { await stderrDrain.ConfigureAwait(false); } catch (Exception) { }
        return await stdoutDrain.ConfigureAwait(false);
    }
}

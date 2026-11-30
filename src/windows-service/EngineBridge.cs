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
///   nova-clean-engine.exe scan-file &lt;path&gt; [--defs-dir &lt;dir&gt;] -> prints one JSON object:
///        {"verdict":"clean"|"malicious"|"pua"|"suspicious"|"partial"|"error","name":"...",
///         "severity":"...","detail":"...","score":&lt;n&gt;,"classification":"...",
///         "confidence":&lt;0-100&gt;,"family":"...","source":"...","defs":"..."}
///        exit 0. Any other exit code / unparsable output is treated as an
///        engine error for that file, never as a detection.
///   nova-clean-engine.exe serve [--defs-dir &lt;dir&gt;]
///        Persistent mode (Phase 2): line-delimited commands on stdin
///        ("scan-file &lt;path&gt;", "defs-status", "reload-defs", "quit"), one JSON
///        response line each on stdout. The verified definitions database
///        is loaded ONCE by the serve process, not per file.
///   nova-clean-engine.exe defs-info [--defs-dir &lt;dir&gt;] -> definitions status JSON.
///   nova-clean-engine.exe defs-apply &lt;pkg&gt; --defs-dir &lt;dir&gt; -> verifies (Ed25519)
///        and atomically activates a definition package.
///
/// Scan path (Phase 2 §6): ScanFile prefers the persistent serve session —
/// no process-per-file. If the serve session cannot start or fails, the
/// bridge falls back to the one-shot process for the rest of its lifetime
/// and the fallback is one-way (a broken serve mode is never retried per
/// file). Both paths enforce the same discipline.
///
/// Process discipline (P1-009): stdout AND stderr are drained asynchronously
/// from the moment a process starts (a child that fills the stderr pipe
/// buffer can no longer deadlock the caller), the timeout is enforced with
/// WaitForExit + a whole-process-tree kill, and a caller-supplied
/// CancellationToken kills the in-flight engine process — cancellation is
/// never defeated by a hung engine call. In serve mode the same timeout
/// kills the serve process and breaks the session.
/// </summary>
public class EngineBridge : IDisposable
{
    private readonly string? _enginePath;
    private readonly string _defsDir;
    private string _version = "";

    // ---- persistent serve session state ----
    private readonly SemaphoreSlim _serveLock = new SemaphoreSlim(1, 1);
    private Process? _serveProcess;
    private StreamWriter? _serveStdin;
    private StreamReader? _serveStdout;
    private bool _serveBroken;

    // ---- definitions info cache (defs-info is a process spawn; 15 s TTL) ----
    private readonly object _defsLock = new object();
    private DateTimeOffset _defsInfoAt = DateTimeOffset.MinValue;
    private DefsInfo _defsInfo = new DefsInfo();

    public EngineBridge(string serviceDir)
    {
        // The service constructs this bridge with its DATA directory
        // (ServiceCore), so the definitions store lives at
        // <dataDir>\definitions — inside the P1-002 ACL policy tree.
        _defsDir = Path.Combine(serviceDir, "definitions");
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

    /// <summary>The definitions store directory this bridge reads status from and applies packages into.</summary>
    public string DefinitionsDir => _defsDir;

    public string State => Available ? "available" : "engine binary not installed";

    public string Version
    {
        get
        {
            if (!Available) return "";
            if (_version.Length == 0)
            {
                try { _version = RunForOutputAsync("version", null, null, 5000, CancellationToken.None).GetAwaiter().GetResult().Trim(); }
                catch (Exception) { _version = ""; }
            }
            return _version;
        }
    }

    /// <summary>Parsed result of the engine's `defs-info` (Phase 2).</summary>
    public sealed class DefsInfo
    {
        /// <summary>current | expired | recovered-previous | missing | invalid | not-configured | engine-unavailable | unknown</summary>
        public string State = "unknown";
        public string Version = "";
        public long Counter;
        public int HashRules;
        public int PatternRules;
        public string Detail = "";
        public int TotalRules => HashRules + PatternRules;
    }

    /// <summary>
    /// Definitions status from the engine's own verifier (cached 15 s).
    /// The engine verifies the package's Ed25519 signature before it
    /// reports a version — a version string here always belongs to a
    /// package that verified. Never fabricated: an absent/invalid package
    /// reports its honest state instead.
    /// </summary>
    public DefsInfo DefinitionsInfo
    {
        get
        {
            if (!Available)
                return new DefsInfo { State = "engine-unavailable", Detail = "Engine binary not installed." };
            lock (_defsLock)
            {
                if (DateTimeOffset.UtcNow - _defsInfoAt < TimeSpan.FromSeconds(15))
                    return _defsInfo;
                _defsInfo = QueryDefsInfo();
                _defsInfoAt = DateTimeOffset.UtcNow;
                return _defsInfo;
            }
        }
    }

    private DefsInfo QueryDefsInfo()
    {
        try
        {
            string output = RunForOutputAsync("defs-info", "--defs-dir", _defsDir, 10000, CancellationToken.None)
                .GetAwaiter().GetResult();
            using var doc = System.Text.Json.JsonDocument.Parse(output);
            var root = doc.RootElement;
            var info = new DefsInfo();
            if (root.TryGetProperty("state", out var st)) info.State = st.GetString() ?? "unknown";
            if (root.TryGetProperty("version", out var v)) info.Version = v.GetString() ?? "";
            if (root.TryGetProperty("counter", out var c) && c.TryGetInt64(out long cn)) info.Counter = cn;
            if (root.TryGetProperty("hashRules", out var h) && h.TryGetInt32(out int hr)) info.HashRules = hr;
            if (root.TryGetProperty("patternRules", out var p) && p.TryGetInt32(out int pr)) info.PatternRules = pr;
            if (root.TryGetProperty("detail", out var d)) info.Detail = d.GetString() ?? "";
            return info;
        }
        catch (Exception ex)
        {
            return new DefsInfo { State = "unknown", Detail = "defs-info failed: " + ex.Message };
        }
    }

    /// <summary>
    /// The active definitions version, reported ONLY when the engine holds
    /// a verified package (current, expired-but-valid, or a recovered
    /// previous package). Missing/invalid packages report "" — the UI then
    /// shows the honest DefinitionsStatus instead of a phantom version.
    /// </summary>
    public string DefinitionsVersion
    {
        get
        {
            var info = DefinitionsInfo;
            return info.State is "current" or "expired" or "recovered-previous" ? info.Version : "";
        }
    }

    /// <summary>Definitions package state (see DefsInfo.State). "engine-unavailable" when there is no engine.</summary>
    public string DefinitionsStatus => DefinitionsInfo.State;

    /// <summary>Total verified rules in the active definitions package (0 when none verified).</summary>
    public int DefinitionRuleCount => DefinitionsVersion.Length > 0 ? DefinitionsInfo.TotalRules : 0;

    public sealed class FileVerdict
    {
        /// <summary>clean | malicious | pua | suspicious | partial | error | timeout | cancelled</summary>
        public string Verdict = "error";
        public string Name = "";
        public string Severity = "";
        public string Detail = "";
        /// <summary>Engine heuristic score, when the engine result carries one; otherwise null.</summary>
        public double? Score;
        /// <summary>Phase 2 §5 classification from the engine: malware | pua | suspicious | clean | partial | unknown ("" when the engine did not report one).</summary>
        public string Classification = "";
        /// <summary>Detection confidence as 0..1, from the engine's 0–100 confidence; null when not reported.</summary>
        public double? Confidence;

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
    /// The persistent serve session is used when it works; the one-shot
    /// process is the fallback (see class remarks).
    /// </summary>
    public virtual FileVerdict ScanFile(string path, CancellationToken ct)
    {
        if (!Available)
            return new FileVerdict { Verdict = "error", Detail = "Engine binary not installed." };
        if (!_serveBroken)
        {
            try
            {
                string line = ServeRequestAsync("scan-file " + path, 30000, ct).GetAwaiter().GetResult();
                return ParseVerdict(line);
            }
            catch (EngineTimeoutException ex)
            {
                return new FileVerdict { Verdict = "timeout", Detail = ex.Message };
            }
            catch (OperationCanceledException)
            {
                return new FileVerdict { Verdict = "cancelled", Detail = "Engine call cancelled; the engine process was killed." };
            }
            catch (Exception)
            {
                // Serve session unusable (engine without serve support,
                // process died, protocol error): break the session and use
                // the one-shot path for this and every later call.
                BreakServeSession();
            }
        }
        return ScanFileOneShot(path, ct);
    }

    private FileVerdict ScanFileOneShot(string path, CancellationToken ct)
    {
        try
        {
            // The one-shot path must scan with the SAME verified database
            // as the serve path — pass the definitions dir explicitly.
            string output = RunForOutputAsync("scan-file", path, "--defs-dir", _defsDir, 30000, ct).GetAwaiter().GetResult();
            return ParseVerdict(output);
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

    private static FileVerdict ParseVerdict(string output)
    {
        using var doc = System.Text.Json.JsonDocument.Parse(output);
        var root = doc.RootElement;
        var v = new FileVerdict();
        if (root.TryGetProperty("verdict", out var verdict)) v.Verdict = verdict.GetString() ?? "error";
        if (root.TryGetProperty("name", out var name)) v.Name = name.GetString() ?? "";
        if (root.TryGetProperty("severity", out var sev)) v.Severity = sev.GetString() ?? "";
        if (root.TryGetProperty("detail", out var det)) v.Detail = det.GetString() ?? "";
        if (root.TryGetProperty("score", out var score) && score.ValueKind == System.Text.Json.JsonValueKind.Number
            && score.TryGetDouble(out double s)) v.Score = s;
        if (root.TryGetProperty("classification", out var cls)) v.Classification = cls.GetString() ?? "";
        if (root.TryGetProperty("confidence", out var conf) && conf.ValueKind == System.Text.Json.JsonValueKind.Number
            && conf.TryGetDouble(out double cf)) v.Confidence = Math.Clamp(cf, 0, 100) / 100.0;
        return v;
    }

    /// <summary>
    /// Verifies + atomically activates a staged definition package via the
    /// engine (`defs-apply`): Ed25519 signature, content hash, monotonic
    /// counter (rollback protection) are all enforced engine-side. On
    /// success the serve session is dropped so the next scan loads the new
    /// database, and the definitions-info cache is invalidated.
    /// Returns (true, version) or (false, engine error detail).
    /// </summary>
    public (bool Applied, string Detail) ApplyDefinitionsPackage(string packagePath)
    {
        if (!Available) return (false, "Engine binary not installed.");
        try
        {
            var (exitCode, stdout) = RunCapturingAsync("defs-apply", packagePath, "--defs-dir", _defsDir, 30000, CancellationToken.None)
                .GetAwaiter().GetResult();
            string line = (stdout ?? "").Trim();
            const string okPrefix = "defs_apply=ok ";
            if (exitCode == 0 && line.StartsWith(okPrefix, StringComparison.Ordinal))
            {
                BreakServeSession(keepBrokenFlag: false);
                lock (_defsLock) { _defsInfoAt = DateTimeOffset.MinValue; }
                return (true, line.Substring(okPrefix.Length));
            }
            const string errPrefix = "defs_apply=error error=";
            if (line.StartsWith(errPrefix, StringComparison.Ordinal)) return (false, line.Substring(errPrefix.Length));
            return (false, "Unexpected engine output (exit " + exitCode + "): " + line);
        }
        catch (EngineTimeoutException ex)
        {
            return (false, ex.Message);
        }
    }

    /// <summary>
    /// Drops the serve session (so the next engine call reloads the
    /// definitions from disk) and invalidates the definitions-info
    /// cache. Used after the definitions store changed outside the
    /// apply path — v0.9.2's startup seed restore — so the next
    /// DefinitionsInfo read is a fresh engine verification of what is
    /// actually on disk now.
    /// </summary>
    public void RefreshDefinitionsStatus()
    {
        if (!Available) return;
        BreakServeSession(keepBrokenFlag: false);
        lock (_defsLock) { _defsInfoAt = DateTimeOffset.MinValue; }
    }

    /// <summary>
    /// Phase 5: asks the engine's remediation brain (remediation.rs, over
    /// the persistent serve session) to build a TRACE MAP + ordered PLAN
    /// from a platform snapshot the service collected from Windows. The
    /// engine does attribution, plan ordering and the confirmed-only
    /// policy refusal; the service only supplies facts and later executes.
    /// <paramref name="requestJson"/> is the {"threat":…,"snapshot":…}
    /// envelope; the return value is the engine's one-line JSON response.
    /// Throws InvalidOperationException with an honest message when the
    /// engine is unavailable or the call fails — never fabricates a plan.
    /// </summary>
    public virtual string RemediationTrace(string requestJson) => ServeRemediation("remediation-trace ", requestJson);

    /// <summary>Phase 5: post-remediation verification — the engine rebuilds
    /// the trace map over a FRESH snapshot and counts traces remaining.</summary>
    public virtual string RemediationVerify(string requestJson) => ServeRemediation("remediation-verify ", requestJson);

    private string ServeRemediation(string prefix, string requestJson)
    {
        if (!Available)
            throw new InvalidOperationException("Engine binary not installed; remediation planning is unavailable.");
        try
        {
            return ServeRequestAsync(prefix + requestJson, 60000, CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (EngineTimeoutException ex)
        {
            throw new InvalidOperationException(ex.Message);
        }
        catch (Exception ex)
        {
            // The serve session may have died (engine crash, earlier
            // one-shot fallback). Break it so the next scan restarts it,
            // and report THIS call as failed — never invent a result.
            BreakServeSession(keepBrokenFlag: false);
            throw new InvalidOperationException("Engine remediation call failed: " + ex.Message);
        }
    }

    /// <summary>
    /// Phase 5: verifies an Ed25519-signed document (the defdb signing
    /// scheme) via the engine binary (`verify-signed-doc <file>`), against
    /// the compiled-in release public key. Returns (true, "valid") or
    /// (false, engine error detail). Never throws for an invalid document.
    /// </summary>
    public (bool Valid, string Detail) VerifySignedDocument(string documentPath)
    {
        if (!Available) return (false, "Engine binary not installed.");
        try
        {
            var (exitCode, stdout) = RunCapturingAsync("verify-signed-doc", documentPath, null, null, 30000, CancellationToken.None)
                .GetAwaiter().GetResult();
            string line = (stdout ?? "").Trim();
            if (exitCode == 0 && line == "signed_doc=valid") return (true, "valid");
            const string prefix = "signed_doc=invalid error=";
            if (line.StartsWith(prefix, StringComparison.Ordinal)) return (false, line.Substring(prefix.Length));
            return (false, "Unexpected engine output (exit " + exitCode + "): " + line);
        }
        catch (EngineTimeoutException ex)
        {
            return (false, ex.Message);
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
            var (exitCode, stdout) = RunCapturingAsync("verify-update", manifestPath, keyPath, null, 30000, CancellationToken.None)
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

    // ---------------- persistent serve session ----------------

    /// <summary>
    /// Sends one command line to the persistent engine process and returns
    /// its single-line response. Serialized: the serve protocol is strictly
    /// request/response. The timeout and the caller's token both kill the
    /// process tree (a hung engine must not wedge the session) and break
    /// the session — the caller decides the outcome (timeout/cancelled/
    /// fallback) from the exception type.
    /// </summary>
    private async Task<string> ServeRequestAsync(string request, int timeoutMs, CancellationToken ct)
    {
        await _serveLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureServeStarted();
            var stdin = _serveStdin!;
            var stdout = _serveStdout!;
            await stdin.WriteLineAsync(request).ConfigureAwait(false);
            await stdin.FlushAsync().ConfigureAwait(false);
            using var timeoutCts = new CancellationTokenSource(timeoutMs);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
            string? line;
            try
            {
                line = await stdout.ReadLineAsync(linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                KillServeProcess();
                if (ct.IsCancellationRequested) throw;
                throw new EngineTimeoutException("Engine serve call timed out after " + timeoutMs + " ms; the engine process was killed.");
            }
            if (line == null)
            {
                KillServeProcess();
                throw new IOException("The engine serve process closed its output stream.");
            }
            return line;
        }
        finally
        {
            _serveLock.Release();
        }
    }

    private void EnsureServeStarted()
    {
        if (_serveProcess != null && !_serveProcess.HasExited) return;
        KillServeProcess();
        var psi = new ProcessStartInfo
        {
            FileName = _enginePath!,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("serve");
        psi.ArgumentList.Add("--defs-dir");
        psi.ArgumentList.Add(_defsDir);
        var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start the engine serve process.");
        // Drain stderr from the start (P1-009): a chatty engine must never
        // block on a full pipe buffer. The serve contract is stdout only.
        _ = p.StandardError.ReadToEndAsync();
        _serveProcess = p;
        _serveStdin = p.StandardInput;
        _serveStdout = p.StandardOutput;
    }

    private void KillServeProcess()
    {
        try { _serveProcess?.Kill(entireProcessTree: true); } catch (Exception) { }
        try { _serveProcess?.Dispose(); } catch (Exception) { }
        _serveProcess = null;
        _serveStdin = null;
        _serveStdout = null;
    }

    /// <summary>Drops the serve session. With keepBrokenFlag the one-shot
    /// fallback becomes permanent (serve failure); without it the next call
    /// restarts serve (used after a definitions update so the new database
    /// is loaded).</summary>
    private void BreakServeSession(bool keepBrokenFlag = true)
    {
        if (keepBrokenFlag) _serveBroken = true;
        KillServeProcess();
    }

    public void Dispose()
    {
        try
        {
            if (_serveProcess != null && !_serveProcess.HasExited)
            {
                try { _serveStdin?.WriteLine("quit"); _serveStdin?.Flush(); } catch (Exception) { }
            }
        }
        catch (Exception) { }
        KillServeProcess();
        _serveLock.Dispose();
    }

    /// <summary>Distinguishable timeout outcome for engine calls (P1-009).</summary>
    internal sealed class EngineTimeoutException : TimeoutException
    {
        public EngineTimeoutException(string message) : base(message) { }
    }

    private async Task<(int ExitCode, string Stdout)> RunCapturingAsync(
        string command, string? arg1, string? arg2, string? arg3, int timeoutMs, CancellationToken ct)
    {
        var psi = BuildStartInfo(command, arg1, arg2, arg3);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start the engine process.");
        string stdout = await RunProcessAsync(p, timeoutMs, ct).ConfigureAwait(false);
        return (p.ExitCode, stdout);
    }

    private async Task<string> RunForOutputAsync(string command, string? arg1, string? arg2, int timeoutMs, CancellationToken ct)
    {
        return await RunForOutputAsync(command, arg1, arg2, null, timeoutMs, ct).ConfigureAwait(false);
    }

    private async Task<string> RunForOutputAsync(string command, string? arg1, string? arg2, string? arg3, int timeoutMs, CancellationToken ct)
    {
        var psi = BuildStartInfo(command, arg1, arg2, arg3);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start the engine process.");
        string stdout = await RunProcessAsync(p, timeoutMs, ct).ConfigureAwait(false);
        if (p.ExitCode != 0)
            throw new InvalidOperationException("Engine exited with code " + p.ExitCode + ".");
        return stdout;
    }

    private ProcessStartInfo BuildStartInfo(string command, string? arg1, string? arg2, string? arg3)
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
        if (arg3 != null) psi.ArgumentList.Add(arg3);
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

using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NovaClean.Service;

/// <summary>
/// Trust verification for the cloudflared binary (P1-006). A binary is
/// trusted ONLY when BOTH hold:
///   1. its streamed SHA-256 exactly matches the expected hash in the
///      sibling manifest (cloudflared.sha256, a text file containing the
///      expected SHA-256 hex, installed by an admin), and
///   2. it carries a valid Authenticode signature
///      (X509Certificate.CreateFromSignedFile succeeds — an unsigned file
///      is rejected outright).
/// Any failure returns false with the precise reason; nothing is started.
/// Exposed as a public static so tests can exercise it with a dummy exe.
/// </summary>
public static class CloudflaredTrust
{
    public static bool Verify(string exePath, string manifestPath, out string reason)
    {
        reason = "";
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            reason = "cloudflared executable not found at " + exePath + ".";
            return false;
        }
        if (string.IsNullOrWhiteSpace(manifestPath) || !File.Exists(manifestPath))
        {
            reason = "cloudflared verification manifest not found at " + manifestPath +
                     ". An admin must install the approved SHA-256 manifest (cloudflared.sha256) next to the executable before the tunnel can start.";
            return false;
        }

        string expected = ReadExpectedHash(manifestPath);
        if (expected.Length == 0)
        {
            reason = "cloudflared verification manifest at " + manifestPath + " contains no SHA-256 hash.";
            return false;
        }

        string actual;
        try
        {
            using var stream = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var sha = SHA256.Create();
            actual = Convert.ToHexString(sha.ComputeHash(stream)).ToLowerInvariant();
        }
        catch (Exception ex)
        {
            reason = "Could not hash cloudflared at " + exePath + ": " + ex.Message;
            return false;
        }
        if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
        {
            reason = "cloudflared SHA-256 mismatch: expected " + expected + " (manifest), actual " + actual +
                     ". The binary does not match the admin-approved hash; refusing to start it.";
            return false;
        }

        try
        {
            // Throws for an unsigned (or corrupt-signature) file.
            using var cert = X509Certificate.CreateFromSignedFile(exePath);
            if (cert == null)
            {
                reason = "cloudflared at " + exePath + " has no Authenticode signature; refusing to start an unsigned binary.";
                return false;
            }
        }
        catch (Exception ex)
        {
            reason = "cloudflared at " + exePath + " is not Authenticode-signed (" + ex.Message + "); refusing to start it.";
            return false;
        }

        reason = "cloudflared verified: SHA-256 matches the admin manifest and the binary is Authenticode-signed.";
        return true;
    }

    private static string ReadExpectedHash(string manifestPath)
    {
        try
        {
            string text = File.ReadAllText(manifestPath);
            foreach (string token in text.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = token.Trim();
                if (t.Length == 64)
                {
                    bool hex = true;
                    foreach (char c in t) if (!Uri.IsHexDigit(c)) { hex = false; break; }
                    if (hex) return t.ToLowerInvariant();
                }
            }
        }
        catch (Exception) { }
        return "";
    }
}

/// <summary>
/// Cloudflare tunnel supervisor (Phase 9 tunnel milestone).
///
/// Model, mirroring the owner's AGT setup: a per-PC permanent public
/// hostname — win-agt.novamail.store (owner decision, 2026-11-28; the
/// flattened one-level scheme under novamail.store) — reaches the PC's
/// localhost Agent API through cloudflared. This class only SUPERVISES a
/// locally installed cloudflared; it never downloads it, never bundles it,
/// never embeds credentials, and never creates DNS records or Cloudflare
/// resources. Those are install-time owner actions (see docs/AGENT_ACCESS.md).
///
/// The tunnel process runs ONLY when ALL hold: Agent Access enabled,
/// tunnel enabled in settings, kill switch off. Prerequisites, checked
/// honestly and reported verbatim in the status detail:
///   1. cloudflared binary — ONLY &lt;app dir&gt;\cloudflared\cloudflared.exe
///      (P1-006: the service data dir and PATH are never searched — both are
///      writable by non-admins and this process runs as LocalSystem), and it
///      must pass CloudflaredTrust.Verify (admin-installed SHA-256 manifest
///      + Authenticode signature) before EVERY launch.
///   2. tunnel configuration — config.yml in the service data dir's
///      tunnel\ folder, created by the owner at install time; it names the
///      tunnel, its credentials file and the ingress rule forwarding
///      win-agt.novamail.store to http://127.0.0.1:47821.
/// Missing prerequisites → state "not-configured" with the precise reason;
/// verification failure → "failed" with the reason; both are audit-logged.
/// The supervisor never pretends a tunnel exists.
///
/// State values (P1-013): stopped | process-running | connected | failed |
/// not-configured. "connected" is set ONLY after cloudflared's own output
/// reports "Registered tunnel connection"; until then a live process is
/// merely "process-running". Both output streams are drained asynchronously
/// into the bounded tunnel log (cloudflared.log) so the child can never
/// block on a full pipe buffer, and unexpected exits are restarted inside
/// the supervisor on a timer — at most 3 restarts per 10 minutes — without
/// waiting for a settings change.
/// </summary>
public sealed class TunnelSupervisor
{
    private const int MaxLogLineChars = 512;
    private const long MaxLogBytes = 5L * 1024 * 1024;
    private static readonly TimeSpan RestartDelay = TimeSpan.FromSeconds(5);

    private readonly string _dataDir;
    private readonly string _appDir;
    private readonly AgentAuditLog _audit;
    private readonly object _lock = new object();
    private readonly object _logLock = new object();
    private Process? _process;
    private string _state = "stopped";
    private string _detail = "Tunnel is disabled in settings.";
    private int _restartCount;
    private DateTimeOffset _windowStart = DateTimeOffset.UtcNow;
    private Timer? _restartTimer;
    private bool _wanted;
    private string _hostname = "";

    public TunnelSupervisor(string dataDir, AgentAuditLog audit)
    {
        _dataDir = dataDir;
        _audit = audit;
        _appDir = AppContext.BaseDirectory;
    }

    public string State { get { lock (_lock) { return _state; } } }
    public string Detail { get { lock (_lock) { return _detail; } } }
    public bool IsRunning { get { lock (_lock) { return (_state == "process-running" || _state == "connected") && _process is { HasExited: false }; } } }

    private string TunnelDir => Path.Combine(_dataDir, "tunnel");
    private string ConfigPath => Path.Combine(TunnelDir, "config.yml");
    private string LogPath => Path.Combine(TunnelDir, "cloudflared.log");
    private string CloudflaredDir => Path.Combine(_appDir, "cloudflared");
    private string CloudflaredPath => Path.Combine(CloudflaredDir, "cloudflared.exe");
    private string ManifestPath => Path.Combine(CloudflaredDir, "cloudflared.sha256");

    /// <summary>The ONLY candidate location (P1-006): the application directory. No data-dir candidate, no PATH search.</summary>
    private string? FindCloudflared()
    {
        return File.Exists(CloudflaredPath) ? CloudflaredPath : null;
    }

    /// <summary>Reconciles the process with the owner's settings. Safe to call on every settings change.</summary>
    public void Reconcile(bool accessEnabled, bool tunnelEnabled, bool killSwitchEngaged, string hostname)
    {
        Process? toStop = null;
        lock (_lock)
        {
            _wanted = accessEnabled && tunnelEnabled && !killSwitchEngaged;
            _hostname = hostname;
            if (!_wanted)
            {
                toStop = StopLocked("stopped",
                    killSwitchEngaged ? "Kill switch engaged — tunnel stopped."
                    : tunnelEnabled ? "Agent Access is off — tunnel stopped."
                    : "Tunnel is disabled in settings.");
            }
            else if (_process is { HasExited: false })
            {
                // already running; keep its honest state
            }
            else
            {
                string? binary = FindCloudflared();
                if (binary == null)
                {
                    _state = "not-configured";
                    _detail = "cloudflared is not installed at " + CloudflaredPath + ". It ships as an optional component of the NOVA Clean installer (build-time pinned and hash-verified — never downloaded at runtime); re-run the installer with the Cloudflare Tunnel component selected, or place a verified copy there with its cloudflared.sha256 verification manifest, place the tunnel config in the service data folder, then toggle the tunnel off and on.";
                }
                else if (!File.Exists(ConfigPath))
                {
                    _state = "not-configured";
                    _detail = "No tunnel config found at " + ConfigPath + ". The owner creates it at install time (cloudflared tunnel create + ingress for " + hostname + " -> http://127.0.0.1:" + AgentApiServer.Port + "). NOVA Clean never creates Cloudflare resources.";
                }
                else
                {
                    StartLocked(binary, hostname);
                }
            }
        }
        KillAndDispose(toStop); // OUTSIDE _lock — see StopLocked for the deadlock this avoids.
    }

    private void StartLocked(string binary, string hostname)
    {
        // Verify BEFORE every launch (P1-006): admin manifest hash + Authenticode.
        if (!CloudflaredTrust.Verify(binary, ManifestPath, out string reason))
        {
            _state = File.Exists(ManifestPath) ? "failed" : "not-configured";
            _detail = "cloudflared verification failed: " + reason;
            _audit.Append("denied", "SYSTEM", "/agent/tunnel", _detail);
            return;
        }
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = binary,
                Arguments = "tunnel --config \"" + ConfigPath + "\" run",
                WorkingDirectory = TunnelDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            _process = Process.Start(psi);
            if (_process == null)
            {
                _state = "failed";
                _detail = "cloudflared failed to start (no process).";
                return;
            }
            // Drain BOTH streams asynchronously (P1-013): an undrained pipe
            // buffer fills and silently stalls the child.
            _process.OutputDataReceived += OnCloudflaredOutput;
            _process.ErrorDataReceived += OnCloudflaredOutput;
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();
            _process.EnableRaisingEvents = true;
            _process.Exited += OnProcessExited;
            _state = "process-running";
            _detail = "cloudflared process is running under service supervision; waiting for it to register a tunnel connection for " + hostname + ".";
            _audit.Append("allowed", "SYSTEM", "/agent/tunnel",
                "cloudflared started (verified hash + signature) for hostname " + hostname + ".");
        }
        catch (Exception ex)
        {
            _state = "failed";
            _detail = "cloudflared failed to start: " + ex.Message;
            _audit.Append("denied", "SYSTEM", "/agent/tunnel", _detail);
        }
    }

    private void OnCloudflaredOutput(object sender, DataReceivedEventArgs e)
    {
        if (e.Data == null) return;
        string line = e.Data.Length > MaxLogLineChars ? e.Data.Substring(0, MaxLogLineChars) : e.Data;
        AppendTunnelLog(line);
        // cloudflared's own connectivity signal: only now may we say "connected".
        if (line.Contains("Registered tunnel connection", StringComparison.Ordinal))
        {
            lock (_lock)
            {
                if (_state == "process-running")
                {
                    _state = "connected";
                    _detail = "cloudflared registered a tunnel connection for " + _hostname + " -> http://127.0.0.1:" + AgentApiServer.Port + ".";
                    _audit.Append("allowed", "SYSTEM", "/agent/tunnel", "Tunnel connection registered for hostname " + _hostname + ".");
                }
            }
        }
    }

    private void AppendTunnelLog(string line)
    {
        lock (_logLock)
        {
            try
            {
                Directory.CreateDirectory(TunnelDir);
                var info = new FileInfo(LogPath);
                if (info.Exists && info.Length > MaxLogBytes) File.Delete(LogPath); // bounded: restart the log rather than grow forever
                File.AppendAllText(LogPath, DateTimeOffset.UtcNow.ToString("o") + " " + line + "\n");
            }
            catch (Exception) { /* logging must never take the supervisor down */ }
        }
    }

    private void OnProcessExited(object? sender, EventArgs e)
    {
        lock (_lock)
        {
            if (!_wanted || _state == "stopped") return; // intentional stop
            // Bounded auto-restart: at most 3 restarts per 10-minute window,
            // driven by the supervisor's own timer (P1-013) — no settings
            // change is needed for the tunnel to heal.
            var now = DateTimeOffset.UtcNow;
            if (now - _windowStart > TimeSpan.FromMinutes(10)) { _windowStart = now; _restartCount = 0; }
            _restartCount++;
            try { _process?.Dispose(); } catch (Exception) { }
            _process = null;
            if (_restartCount > 3)
            {
                _state = "failed";
                _detail = "cloudflared exited repeatedly (more than 3 restarts in 10 minutes); supervision stopped. Check the tunnel config and credentials.";
                _audit.Append("denied", "SYSTEM", "/agent/tunnel", _detail);
                return;
            }
            _state = "failed";
            _detail = "cloudflared exited unexpectedly; the supervisor will restart it in " + (int)RestartDelay.TotalSeconds +
                      " seconds (restart " + _restartCount + " of 3 in this window).";
            _audit.Append("denied", "SYSTEM", "/agent/tunnel", _detail);
            _restartTimer?.Dispose();
            _restartTimer = new Timer(RestartTick, null, RestartDelay, Timeout.InfiniteTimeSpan);
        }
    }

    private void RestartTick(object? state)
    {
        lock (_lock)
        {
            _restartTimer?.Dispose();
            _restartTimer = null;
            if (!_wanted || _state == "stopped") return;
            if (_process is { HasExited: false }) return;
            string? binary = FindCloudflared();
            if (binary == null)
            {
                _state = "not-configured";
                _detail = "cloudflared is not installed at " + CloudflaredPath + ".";
                return;
            }
            if (!File.Exists(ConfigPath))
            {
                _state = "not-configured";
                _detail = "No tunnel config found at " + ConfigPath + ".";
                return;
            }
            StartLocked(binary, _hostname);
        }
    }

    public void Stop()
    {
        Process? toStop;
        lock (_lock) { toStop = StopLocked("stopped", "Tunnel supervisor stopped (service shutdown)."); }
        KillAndDispose(toStop); // OUTSIDE _lock — see StopLocked.
    }

    /// <summary>
    /// Bookkeeping half of a stop, called with _lock held: disarm the
    /// restart timer, detach the exit handler, publish the stopped state
    /// and hand the captured process to the caller, which MUST kill and
    /// dispose it via <see cref="KillAndDispose"/> AFTER releasing _lock.
    ///
    /// Why the split (v0.7.0 gate finding, attempt 3): the old StopLocked
    /// killed and disposed the process while holding _lock. Disposing a
    /// Process waits for its async output readers and exit machinery to
    /// drain; the exit handler (OnProcessExited) and the output handler
    /// both need _lock. When an owner toggled the tunnel off with
    /// cloudflared freshly started and streaming output, the settings.set
    /// dispatch thread held _lock inside Dispose while the exit handler
    /// waited for _lock — a circular wait that froze the supervisor AND,
    /// because IPC dispatch is serialized, every later IPC request (each
    /// dying at the client's 13 s window). The gate's Phase 6 exercise
    /// caught it: the stop never returned, the tamper phase never
    /// reached the service. Detaching the handler and setting the state
    /// BEFORE the kill, then killing/disposing with no lock held, removes
    /// every edge of that cycle.
    /// </summary>
    private Process? StopLocked(string state, string detail)
    {
        _restartTimer?.Dispose();
        _restartTimer = null;
        var proc = _process;
        _process = null;
        if (proc != null)
        {
            // The exit is intentional from here on: no handler re-entry,
            // and if the handler is already queued it returns at once on
            // the stopped state published below.
            try { proc.Exited -= OnProcessExited; } catch (Exception) { }
        }
        _state = state;
        _detail = detail;
        return proc;
    }

    /// <summary>Kill + dispose a captured cloudflared process. Never called with _lock held.</summary>
    private static void KillAndDispose(Process? proc)
    {
        if (proc == null) return;
        try
        {
            if (!proc.HasExited) proc.Kill(entireProcessTree: true);
        }
        catch (Exception) { }
        try { proc.Dispose(); } catch (Exception) { }
    }
}

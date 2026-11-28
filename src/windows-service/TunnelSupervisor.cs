using System.Diagnostics;

namespace NovaClean.Service;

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
///   1. cloudflared binary — searched in the app folder's cloudflared\
///      subfolder (the installer's optional component), then the service
///      data dir's tunnel\ folder, then PATH.
///   2. tunnel configuration — config.yml in the service data dir's
///      tunnel\ folder, created by the owner at install time; it names the
///      tunnel, its credentials file and the ingress rule forwarding
///      win-agt.novamail.store to http://127.0.0.1:47821.
/// Missing prerequisites → state "not-configured" with the precise reason;
/// the supervisor never pretends a tunnel exists.
///
/// State values: disabled | not-configured | starting | running | failed |
/// stopped. "running" means the cloudflared process is alive under our
/// supervision — the supervisor does not claim edge reachability it has
/// not measured.
/// </summary>
public sealed class TunnelSupervisor
{
    private readonly string _dataDir;
    private readonly string _appDir;
    private readonly AgentAuditLog _audit;
    private readonly object _lock = new object();
    private Process? _process;
    private string _state = "disabled";
    private string _detail = "Tunnel is disabled in settings.";
    private int _restartCount;
    private DateTimeOffset _windowStart = DateTimeOffset.UtcNow;

    public TunnelSupervisor(string dataDir, AgentAuditLog audit)
    {
        _dataDir = dataDir;
        _audit = audit;
        _appDir = AppContext.BaseDirectory;
    }

    public string State { get { lock (_lock) { return _state; } } }
    public string Detail { get { lock (_lock) { return _detail; } } }
    public bool IsRunning { get { lock (_lock) { return _state == "running" && _process is { HasExited: false }; } } }

    private string TunnelDir => Path.Combine(_dataDir, "tunnel");
    private string ConfigPath => Path.Combine(TunnelDir, "config.yml");

    private string? FindCloudflared()
    {
        string[] candidates =
        {
            Path.Combine(_appDir, "cloudflared", "cloudflared.exe"),
            Path.Combine(TunnelDir, "cloudflared.exe")
        };
        foreach (string c in candidates)
            if (File.Exists(c)) return c;
        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (pathEnv != null)
        {
            foreach (string dir in pathEnv.Split(Path.PathSeparator))
            {
                if (string.IsNullOrWhiteSpace(dir)) continue;
                string c = Path.Combine(dir.Trim(), "cloudflared.exe");
                if (File.Exists(c)) return c;
            }
        }
        return null;
    }

    /// <summary>Reconciles the process with the owner's settings. Safe to call on every settings change.</summary>
    public void Reconcile(bool accessEnabled, bool tunnelEnabled, bool killSwitchEngaged, string hostname)
    {
        lock (_lock)
        {
            bool wanted = accessEnabled && tunnelEnabled && !killSwitchEngaged;
            if (!wanted)
            {
                StopLocked(tunnelEnabled ? "stopped" : "disabled",
                    killSwitchEngaged ? "Kill switch engaged — tunnel stopped."
                    : tunnelEnabled ? "Agent Access is off — tunnel stopped."
                    : "Tunnel is disabled in settings.");
                return;
            }
            if (_process is { HasExited: false }) { _state = "running"; return; }

            string? binary = FindCloudflared();
            if (binary == null)
            {
                _state = "not-configured";
                _detail = "cloudflared is not installed. It is an optional installer component (never bundled); install it and place the tunnel config in the service data folder, then toggle the tunnel off and on.";
                return;
            }
            if (!File.Exists(ConfigPath))
            {
                _state = "not-configured";
                _detail = "No tunnel config found at " + ConfigPath + ". The owner creates it at install time (cloudflared tunnel create + ingress for " + hostname + " -> http://127.0.0.1:" + AgentApiServer.Port + "). NOVA Clean never creates Cloudflare resources.";
                return;
            }
            StartLocked(binary, hostname);
        }
    }

    private void StartLocked(string binary, string hostname)
    {
        try
        {
            _state = "starting";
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
            _process.EnableRaisingEvents = true;
            _process.Exited += OnProcessExited;
            _state = "running";
            _detail = "cloudflared is running under service supervision; public hostname " + hostname +
                      " (DNS + tunnel credentials are install-time owner setup; process liveness is what this state reports).";
            _audit.Append("allowed", "SYSTEM", "/agent/tunnel",
                "cloudflared started for hostname " + hostname + ".");
        }
        catch (Exception ex)
        {
            _state = "failed";
            _detail = "cloudflared failed to start: " + ex.Message;
            _audit.Append("denied", "SYSTEM", "/agent/tunnel", _detail);
        }
    }

    private void OnProcessExited(object? sender, EventArgs e)
    {
        lock (_lock)
        {
            if (_state == "stopped" || _state == "disabled") return; // intentional stop
            // Bounded auto-restart: at most 3 restarts per 10-minute window.
            var now = DateTimeOffset.UtcNow;
            if (now - _windowStart > TimeSpan.FromMinutes(10)) { _windowStart = now; _restartCount = 0; }
            _restartCount++;
            if (_restartCount > 3)
            {
                _state = "failed";
                _detail = "cloudflared exited repeatedly (more than 3 restarts in 10 minutes); supervision stopped. Check the tunnel config and credentials.";
                _audit.Append("denied", "SYSTEM", "/agent/tunnel", _detail);
                return;
            }
            _state = "failed";
            _detail = "cloudflared exited unexpectedly; it will be restarted on the next settings reconcile (restart " + _restartCount + " of 3 used).";
            _audit.Append("denied", "SYSTEM", "/agent/tunnel", _detail);
            try { _process?.Dispose(); } catch (Exception) { }
            _process = null;
        }
    }

    public void Stop()
    {
        lock (_lock) { StopLocked("stopped", "Tunnel supervisor stopped (service shutdown)."); }
    }

    private void StopLocked(string state, string detail)
    {
        try
        {
            if (_process is { HasExited: false }) _process.Kill(entireProcessTree: true);
        }
        catch (Exception) { }
        try { _process?.Dispose(); } catch (Exception) { }
        _process = null;
        _state = state;
        _detail = detail;
    }
}

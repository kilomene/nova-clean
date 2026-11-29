using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Wires every service component together and owns start/stop ordering.
/// Components: state store, event log, quarantine store, engine bridge,
/// scan manager (+ scheduler), user-mode monitor, approval gate, agent token,
/// agent audit log, named-pipe IPC server, localhost Agent API (Phase 9).
/// </summary>
public sealed class ServiceCore
{
    private readonly ManualResetEventSlim _stopSignal = new ManualResetEventSlim(false);
    private IpcServer? _ipc;

    public string DataDir { get; }
    public StateStore State { get; }
    public EventLog Log { get; }
    public QuarantineStore Quarantine { get; }
    public EngineBridge Engine { get; }
    public ScanManager Scans { get; }
    public UserModeMonitor Monitor { get; }
    public AgentGate Gate { get; }
    public AgentTokenStore Tokens { get; }
    public AgentSessionStore Sessions { get; }
    public AgentAuditLog AgentAudit { get; }
    public AgentApiServer AgentApi { get; }
    public TunnelSupervisor Tunnel { get; }

    /// <summary>P1-002: false when the data-dir DACL could not be brought into policy at startup (fail-secure: no Agent API, no tunnel).</summary>
    public bool DataDirSecure { get; private set; }

    /// <summary>P1-002: why the data-dir DACL check failed (empty when secure).</summary>
    public string DataDirSecurityError { get; private set; } = "";

    /// <summary>P1-001: owner SID recorded by the installer in owner.sid; null = privileged tier is SYSTEM + Administrators only.</summary>
    public string? OwnerSid { get; private set; }

    public ServiceCore(string dataDir)
    {
        DataDir = dataDir;
        Directory.CreateDirectory(dataDir);
        State = new StateStore(dataDir);
        Log = new EventLog(dataDir);
        Quarantine = new QuarantineStore(dataDir);
        Engine = new EngineBridge(dataDir);
        Scans = new ScanManager(Engine, Log, Quarantine, State);
        Monitor = new UserModeMonitor(Log, State, Engine, Quarantine);
        Gate = new AgentGate();
        Tokens = new AgentTokenStore(dataDir);
        Sessions = new AgentSessionStore();
        AgentAudit = new AgentAuditLog(dataDir);
        Gate.AuditLog = AgentAudit;
        Quarantine.EventSink = msg => Log.Append("quarantine", msg);
        AgentApi = new AgentApiServer(this, Tokens, AgentAudit);
        Tunnel = new TunnelSupervisor(dataDir, AgentAudit);
        if (State.LoadDegraded)
        {
            // P1-019: never absorb a corrupt/tampered state file silently.
            Log.Append("service", "SECURITY: state.json failed integrity verification (" + State.LoadError +
                "). Fail-safe state applied: Agent Access kill switch ENGAGED, Agent Access OFF. " +
                "The owner must explicitly re-configure from the local UI.");
            TraceStartup("STATE DEGRADED: " + State.LoadError);
        }
    }

    /// <summary>
    /// Plain-text startup trace in the state directory
    /// (%ProgramData%\NovaClean\logs\service-startup.log). Deliberately
    /// independent of the JSONL event log: a service that fails during
    /// startup must still leave a diagnosable record of how far it got,
    /// which engine path it resolved, and why it died. Never throws.
    /// (The Windows Event Log is not used: it is not available to this
    /// zero-package project — System.Diagnostics.EventLog ships as a NuGet
    /// package for plain console hosts — so this file is the record.)
    /// </summary>
    public void TraceStartup(string message)
    {
        try
        {
            string logDir = Path.Combine(DataDir, "logs");
            Directory.CreateDirectory(logDir);
            File.AppendAllText(Path.Combine(logDir, "service-startup.log"),
                DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz") + " " + message + "\n");
        }
        catch (Exception) { /* tracing must never take the service down */ }
    }

    /// <summary>Records a startup failure in both service logs. Never throws.</summary>
    public void LogStartupFailure(Exception ex)
    {
        TraceStartup("STARTUP FAILED: " + ex);
        try { Log.Append("service", "NOVA Clean service startup FAILED: " + ex.Message); }
        catch (Exception) { }
    }

    public void Start()
    {
        TraceStartup("Service starting. Data dir: " + DataDir +
            ". Engine state: " + Engine.State +
            ". Engine path: " + (Engine.ResolvedPath ?? "(not found - engine unavailable)"));
        try
        {
            StartCore();
            TraceStartup("Service startup succeeded. IPC pipe: " + Protocol.PipeName + ".");
        }
        catch (Exception ex)
        {
            LogStartupFailure(ex);
            throw;
        }
    }

    private void StartCore()
    {
        // P1-002: validate/repair the data-directory DACL BEFORE anything
        // network-facing starts. On failure: log loudly, mark health
        // degraded, and fail securely — the Agent API listener and the
        // tunnel are NOT started (Reconcile* honor DataDirSecure), while
        // local IPC and scanning still run.
        OwnerSid = DataDirSecurity.ReadOwnerSid(DataDir);
        DataDirSecure = DataDirSecurity.EnsurePolicy(DataDir, out string aclReason);
        if (!DataDirSecure)
        {
            DataDirSecurityError = aclReason;
            Log.Append("service", "SECURITY: data directory ACL policy check FAILED for " + DataDir +
                ": " + aclReason + ". Agent API listener and tunnel will NOT start. Local IPC and scanning continue.");
            TraceStartup("DATA DIR ACL POLICY FAILED: " + aclReason);
        }
        Log.Append("service", "NOVA Clean service starting. Engine: " + Engine.State +
            ". Engine path: " + (Engine.ResolvedPath ?? "(not found)") + ".");
        ApplySettingsSideEffects();
        Scans.StartScheduler();
        // Boot/quick-start scan (owner option, default off): one quick scan
        // shortly after service start. A failure (e.g. engine unavailable)
        // is logged honestly and never blocks service startup.
        if (State.GetSettings().BootScanEnabled)
        {
            try
            {
                Scans.Start("quick", null);
                Log.Append("service", "Boot quick-scan started (bootScanEnabled).");
            }
            catch (Exception ex)
            {
                Log.Append("service", "Boot quick-scan could not start: " + ex.Message);
            }
        }
        _ipc = new IpcServer(this);
        _ipc.Start();
        Log.Append("service", "NOVA Clean service running. IPC pipe: " + Protocol.PipeName + ".");
    }

    public void Stop()
    {
        try { _ipc?.Stop(); } catch (Exception) { }
        try { Tunnel.Stop(); } catch (Exception) { }
        try { AgentApi.Stop(); } catch (Exception) { }
        Sessions.RevokeAll();
        try { Monitor.Stop(); } catch (Exception) { }
        try { Scans.DisposeScheduler(); } catch (Exception) { }
        Gate.Clear();
        Log.Append("service", "NOVA Clean service stopped.");
    }

    /// <summary>
    /// REAL update check: verifies the signed manifest the owner (or a
    /// future downloader) placed in <DataDir>\updates\manifest.txt with
    /// the HMAC key in <DataDir>\updates\update-key.bin, via the Rust
    /// engine. Nothing is downloaded or applied by a check; states are
    /// honest: not-configured / engine-unavailable / verified / invalid.
    /// </summary>
    public UpdatesCheckResult CheckUpdates()
    {
        string dir = Path.Combine(DataDir, "updates");
        string manifestPath = Path.Combine(dir, "manifest.txt");
        string keyPath = Path.Combine(dir, "update-key.bin");
        var result = new UpdatesCheckResult
        {
            CurrentDefinitionsVersion = Engine.DefinitionsVersion,
            CurrentEngineVersion = Engine.Version
        };
        if (!File.Exists(manifestPath) || !File.Exists(keyPath))
        {
            result.State = "not-configured";
            result.Message = "No update manifest is present. Place a signed manifest at " + manifestPath +
                " and its key at " + keyPath + " to enable verification. Nothing was downloaded.";
            return result;
        }
        if (!Engine.Available)
        {
            result.State = "engine-unavailable";
            result.Message = "An update manifest is present but the engine binary is not installed, so it cannot be verified. It has NOT been trusted or applied.";
            return result;
        }
        try
        {
            var (valid, detail) = Engine.VerifyUpdateManifest(manifestPath, keyPath);
            result.State = valid ? "verified" : "invalid";
            result.Message = valid
                ? "Update manifest signature VERIFIED by the engine (HMAC). This check applies nothing; staged apply is a separate, owner-visible step."
                : "Update manifest FAILED verification: " + detail + ". It has NOT been trusted or applied.";
            Log.Append("update", "Update manifest check: " + result.State + " (" + detail + ").");
        }
        catch (Exception ex)
        {
            result.State = "check-failed";
            result.Message = "Update verification could not run: " + ex.Message + ". Nothing was trusted or applied.";
        }
        return result;
    }

    public void RequestStop() { _stopSignal.Set(); }
    public void WaitForStop() { _stopSignal.Wait(); }

    /// <summary>Applies the live side effects of the current settings: monitor on/off, Agent API on/off.</summary>
    public void ApplySettingsSideEffects()
    {
        var settings = State.GetSettings();
        if (settings.RealTimeProtection && !Monitor.Running)
            Monitor.Start();
        else if (!settings.RealTimeProtection && Monitor.Running)
            Monitor.Stop();
        ReconcileAgentListener();
        ReconcileTunnel();
    }

    /// <summary>
    /// The tunnel runs only when Agent Access AND the tunnel are enabled and
    /// the kill switch is off. The supervisor itself reports honestly when
    /// cloudflared or the owner's tunnel config is missing (not-configured).
    /// </summary>
    public void ReconcileTunnel()
    {
        var settings = State.GetSettings();
        // P1-002 fail-secure: no tunnel while the data-dir DACL is out of policy.
        Tunnel.Reconcile(settings.AgentAccessEnabled && DataDirSecure, settings.AgentTunnelEnabled,
            State.KillSwitchEngaged, settings.AgentTunnelHostname);
    }

    /// <summary>
    /// The Agent API listener runs ONLY when the owner enabled Agent Access AND
    /// the kill switch is not engaged. Default (disabled) = no listener at all.
    /// </summary>
    public void ReconcileAgentListener()
    {
        var settings = State.GetSettings();
        // P1-002 fail-secure: no listener while the data-dir DACL is out of policy.
        bool shouldRun = settings.AgentAccessEnabled && !State.KillSwitchEngaged && DataDirSecure;
        if (shouldRun && !AgentApi.IsRunning)
        {
            try { AgentApi.Start(); }
            catch (Exception ex)
            {
                Log.Append("service", "Agent API listener failed to start: " + ex.Message);
                AgentAudit.Append("denied", "SYSTEM", "/agent/listener", "Listener start failed: " + ex.Message);
            }
        }
        else if (!shouldRun && AgentApi.IsRunning)
        {
            AgentApi.Stop();
        }
    }

    public HealthResult BuildHealth()
    {
        var settings = State.GetSettings();
        bool monitorIntended = settings.RealTimeProtection;
        return new HealthResult
        {
            // Degraded also covers P1-002 (data-dir ACL out of policy) and
            // P1-019 (state integrity failure); the reasons are in the event
            // log and in DataDirSecurityError / State.LoadError.
            ServiceState = (monitorIntended && !Monitor.Running) || !DataDirSecure || State.LoadDegraded
                || Monitor.State == "degraded" || !Gate.AuditLogHealthy
                ? "degraded" : "running",
            // The service reports its OWN assembly version — a hardcoded
            // literal here still said "0.1.1" in the 0.1.2 build (caught
            // by the v0.1.2 smoke screenshot's Service tile).
            ServiceVersion = typeof(ServiceCore).Assembly.GetName().Version?.ToString(3) ?? "0.0.0",
            ProtocolVersion = Protocol.Version,
            EngineAvailable = Engine.Available,
            EngineState = Engine.State,
            EngineVersion = Engine.Version,
            DefinitionsVersion = Engine.DefinitionsVersion,
            Monitor = new MonitorState
            {
                Running = Monitor.Running,
                Mode = "user-mode-filesystem-watcher",
                WatchedFolders = Monitor.WatchedFolders,
                DroppedEventCount = Monitor.DroppedCount
            },
            Guards = new GuardState
            {
                // The behavioural guard lives inside the user-mode monitor; it
                // runs exactly when the monitor runs. No driver, no blocking.
                RansomwareGuardRunning = Monitor.Running,
                RansomwareGuardMode = "user-mode-behavioural",
                RansomwareGuardNote = "User-mode observation only. NOVA Clean has no kernel driver and cannot block writes before they happen."
            },
            QuarantineCount = Quarantine.Count,
            UtcNow = DateTimeOffset.UtcNow
        };
    }

    public AgentStatusResult BuildAgentStatus()
    {
        var plan = Gate.CurrentPlan;
        return new AgentStatusResult
        {
            Enabled = State.GetSettings().AgentAccessEnabled,
            ListenerRunning = AgentApi.IsRunning,
            BindAddress = "127.0.0.1",
            Port = AgentApiServer.Port,
            KillSwitchEngaged = State.KillSwitchEngaged,
            PlanProposed = plan != null,
            PendingPlanId = plan?.PlanId ?? "",
            PendingPlanSummary = plan?.Summary ?? "",
            ConsentGranted = Gate.ConsentGranted,
            PendingPlanProposedAtUtc = plan?.ProposedAtUtc,
            PendingPlanExpiresAtUtc = plan?.ExpiresAtUtc,
            PendingPlanActions = plan?.Actions.Select(a => new PlanActionDto
            {
                Type = a.Type,
                Path = a.Path,
                QuarantineId = a.QuarantineId,
                Reason = a.Reason,
                Sha256 = a.Sha256,
                SizeBytes = a.SizeBytes,
                DetectionName = a.DetectionName,
                Severity = a.Severity,
                Confidence = a.Confidence,
                Impact = a.Impact,
                Recovery = a.Recovery
            }).ToArray() ?? Array.Empty<PlanActionDto>(),
            AuditLogHealthy = Gate.AuditLogHealthy,
            AuditLogError = Gate.AuditLogError,
            TunnelState = Tunnel.State,
            TunnelHostname = State.GetSettings().AgentTunnelHostname,
            TunnelDetail = Tunnel.Detail,
            PairedSessions = Sessions.ActiveCount
        };
    }
}

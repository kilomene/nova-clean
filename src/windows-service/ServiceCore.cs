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
    /// <summary>Phase 3: the separate, labelled process inspection (metadata only — never a memory scan).</summary>
    public ProcessInspector Processes { get; }
    /// <summary>Phase 4: multi-signal ransomware guard (scoring, incidents, containment).</summary>
    public RansomwareGuard Guard { get; }
    /// <summary>Phase 4: process-start observation layer (execution observation — not blocking).</summary>
    public ProcessWatch ProcessWatch { get; }
    /// <summary>Phase 4: removable-media monitor (arrival, autorun inspection, scan-on-connect, immunization).</summary>
    public RemovableMediaMonitor Removable { get; }
    /// <summary>Phase 4: self-protection integrity verification of the product's own files.</summary>
    public SelfProtection SelfProtection { get; }
    /// <summary>Phase 5: offline recovery &amp; trusted remediation (investigation, engine-planned remediation, journal/rollback, post-clean verification).</summary>
    public RemediationService Remediation { get; }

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
        // v0.9.2: data-directory self healing runs FIRST, before any
        // component that consumes the healed files is constructed —
        // folders (the P1-002 policy, previously enforced in StartCore),
        // then the FILES inside them (EnsureFilePolicy). v0.9.1 proved
        // the gap on the owner's Dell: the folders were fully in policy
        // while agent-token.txt and definitions\defs.db carried file
        // DACLs that shut LocalSystem out, so the token store reported
        // FAILED and the engine reported its definitions "invalid" —
        // file-level wounds a folder-only check could neither see nor
        // heal, discovered by the owner on his Dashboard. Healing
        // reports go to the startup trace immediately and are flushed
        // into the event log as soon as it exists (below).
        var healLogLines = new List<string>();
        OwnerSid = DataDirSecurity.ReadOwnerSid(DataDir);
        DataDirSecure = DataDirSecurity.EnsurePolicy(DataDir, out string aclReason);
        if (!DataDirSecure)
        {
            DataDirSecurityError = aclReason;
            TraceStartup("DATA DIR ACL POLICY FAILED: " + aclReason);
            healLogLines.Add("SECURITY: data directory ACL policy check FAILED for " + DataDir +
                ": " + aclReason + ". Agent API listener and tunnel will NOT start. Local IPC and scanning continue.");
        }
        var fileHealLines = new List<string>();
        DataDirSecurity.EnsureFilePolicy(DataDir, fileHealLines.Add);
        foreach (string line in fileHealLines)
        {
            TraceStartup(line);
            healLogLines.Add(line);
        }
        State = new StateStore(dataDir);
        Log = new EventLog(dataDir);
        foreach (string line in healLogLines) Log.Append("service", line);
        // v0.9.2 one time Agent Access carried state migration (owner's
        // standing order: Agent Access connects automatically). Runs
        // once per data directory, here — after the state store exists
        // and before StartCore reconciles the listener and the tunnel
        // from the settings — and never again (the marker is inside
        // the integrity wrapped state). See
        // StateStore.ApplyAgentAccessAutoMigration for the exact rules.
        {
            var carriedSettings = State.GetSettings();
            bool carriedAgentAccess = carriedSettings.AgentAccessEnabled;
            bool carriedKillSwitch = State.KillSwitchEngaged;
            if (State.ApplyAgentAccessAutoMigration())
            {
                string migrationLine = "AGENT ACCESS MIGRATION: this data directory's saved state predates automatic Agent Access (carried values: Agent Access " +
                    (carriedAgentAccess ? "on" : "off") + ", kill switch " + (carriedKillSwitch ? "engaged" : "disengaged") +
                    "). Applying the owner's standing order that Agent Access connects automatically: Agent Access is set on and the kill switch is set disengaged, saved through the normal state path. " +
                    "This one time migration is now marked applied and will never run again; from here the Agent Access switches answer to the owner alone.";
                Log.Append("service", migrationLine);
                TraceStartup(migrationLine);
            }
        }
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
        Processes = new ProcessInspector();
        // Phase 5: remediation orchestration. Constructed after the gate,
        // scan manager and quarantine store it coordinates; its constructor
        // wires the gate's identity re-verification hook to itself.
        Remediation = new RemediationService(dataDir, Engine, Scans, Quarantine, Gate, Log);
        // Phase 4 components. The guard's containment is delegated so the
        // guard itself never touches a file except its incident log:
        // quarantine is the QuarantineStore's journaled path, suspension
        // is ProcessSuspender, attribution comes from the process watch.
        Guard = new RansomwareGuard(dataDir, Log);
        ProcessWatch = new ProcessWatch();
        Removable = new RemovableMediaMonitor(new DriveInfoRemovableProvider(), Log);
        SelfProtection = new SelfProtection(dataDir, AppContext.BaseDirectory);
        Monitor.Guard = Guard;
        Guard.QuarantineFile = path =>
        {
            if (!File.Exists(path)) return "skipped " + path + " (no longer present)";
            var item = Quarantine.Add(path, "Ransomware guard containment (multi-signal incident)");
            return "quarantined " + path + " (quarantine id " + item.Id + ")";
        };
        Guard.SuspendProcess = pid => ProcessSuspender.TrySuspend(pid);
        Guard.AttributionCandidates = () => ProcessWatch.RecentStarts(TimeSpan.FromSeconds(120))
            .Select(p => (p.Pid, p.Name, p.ExePath)).ToArray();
        Guard.WatchedFoldersProvider = () => Monitor.WatchedFolders;
        ProcessWatch.OnProcessStart = OnProcessStarted;
        Removable.ScanOnConnectEnabled = () => State.GetSettings().UsbScanOnConnect;
        Removable.OnArrivalScan = (volume, findings) =>
        {
            try
            {
                var st = Scans.Start("custom", new[] { volume.Root });
                return "scan started for " + volume.Root + " (scan state: " + st.State + ")";
            }
            catch (InvalidOperationException ex)
            {
                return "deferred: " + ex.Message + " Scan this volume from Scan Center when the current scan finishes.";
            }
            catch (ArgumentException ex)
            {
                return "deferred: " + ex.Message;
            }
        };
        if (State.LoadDegraded)
        {
            // P1-019: never absorb a corrupt/tampered state file silently.
            Log.Append("service", "SECURITY: state.json failed integrity verification (" + State.LoadError +
                "). Fail-safe state applied: Agent Access kill switch ENGAGED, Agent Access OFF. " +
                "The owner must explicitly re-configure from the local UI.");
            TraceStartup("STATE DEGRADED: " + State.LoadError);
        }
        if (!Tokens.Healthy)
        {
            // v0.9.1: the agent token store failed to initialize (the
            // token file could not be read, created or migrated). This
            // degrades the AGENT SURFACE ONLY — pairing unavailable, the
            // listener held down by ReconcileAgentListener — while
            // scanning, monitoring, quarantine and local IPC run
            // normally. Before this containment existed, the same
            // failure threw out of this constructor and took the entire
            // service down (owner-PC evidence, v0.9.0).
            Log.Append("service", "SECURITY: agent token store failed to initialize (" + Tokens.LastError +
                "). Pairing is unavailable and the Agent API listener will NOT start. " +
                "Scanning, monitoring, quarantine and local IPC continue.");
            TraceStartup("AGENT TOKEN STORE FAILED: " + Tokens.LastError);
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
            StartDefinitionsAutoCheck();
        }
        catch (Exception ex)
        {
            LogStartupFailure(ex);
            throw;
        }
    }

    private void StartCore()
    {
        // P1-002: the data-directory DACL policy (folders, and since
        // v0.9.2 the files inside them) was already validated/repaired
        // in the constructor, before the file consumers were built —
        // DataDirSecure / DataDirSecurityError carry the verdict, and
        // the failure was already logged and traced there. On failure
        // the service fails securely here: the Agent API listener and
        // the tunnel are NOT started (Reconcile* honor DataDirSecure),
        // while local IPC and scanning still run.
        Log.Append("service", "NOVA Clean service starting. Engine: " + Engine.State +
            ". Engine path: " + (Engine.ResolvedPath ?? "(not found)") + ".");
        // v0.9.2: definitions healing — after the file-level repair
        // above, if the definitions package STILL does not verify
        // (missing, or content the engine rejects), restore the bundled
        // seed from the install folder's pristine copy and let the
        // engine verify the restore before anything reports a state.
        HealDefinitions();
        // Phase 4 §4: self-protection — verify the product's own files
        // against the integrity baseline (created on first start). A
        // tamper result is logged as a SECURITY event and degrades health;
        // it does not stop the service (an antivirus that refuses to run
        // when tampered would hand the attacker a denial of service).
        SelfProtection.VerifyAtStartup();
        if (SelfProtection.Status == "tamper-detected")
            Log.Append("service", "SECURITY: self-protection integrity check FAILED — " + SelfProtection.Detail);
        else
            Log.Append("service", "Self-protection integrity: " + SelfProtection.Status + " — " + SelfProtection.Detail);
        TraceStartup("Self-protection: " + SelfProtection.Status + ".");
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

    /// <summary>
    /// v0.9.2 definitions healing. Runs in StartCore AFTER the
    /// data-directory file repair (constructor): when the engine still
    /// reports the installed definitions package "invalid" (it could
    /// not be read or failed verification) or "missing", the bundled
    /// seed is restored from the install folder's pristine copy
    /// ({app}\definitions\defs-seed.db, laid down by the installer on
    /// every install — never owner data) and the engine is made to
    /// reload and re-verify it. Only a verified state afterwards is
    /// reported as healed; when no bundled copy exists, or the restore
    /// still does not verify, the honest invalid/missing state stands
    /// and the log says exactly that. A verified-but-expired package is
    /// a working set and is left alone. Never throws.
    /// </summary>
    private void HealDefinitions()
    {
        if (!Engine.Available) return;
        string state;
        try { state = Engine.DefinitionsInfo.State; }
        catch (Exception) { return; }
        if (state != "invalid" && state != "missing") return;
        string? seed = BundledSeedDefinitionsPath();
        if (seed == null)
        {
            Log.Append("service", "Definitions: the installed definitions package reports '" + state +
                "' and no bundled seed copy (defs-seed.db) exists in the install folder to restore from. " +
                "The state stands as reported; protection continues on the engine's built-in rules.");
            TraceStartup("DEFINITIONS NOT RESTORED: state " + state + "; no bundled seed copy in the install folder.");
            return;
        }
        string dest = Path.Combine(DataDir, "definitions", "defs.db");
        if (!TryRestoreSeedFile(dest, seed, out string restoreError))
        {
            Log.Append("service", "Definitions: the installed package reports '" + state +
                "' and restoring the bundled seed from " + seed + " failed: " + restoreError +
                ". The state stands as reported.");
            TraceStartup("DEFINITIONS NOT RESTORED: state " + state + "; seed restore failed: " + restoreError);
            return;
        }
        Engine.RefreshDefinitionsStatus();
        var after = Engine.DefinitionsInfo;
        if (after.State is "current" or "expired" or "recovered-previous")
        {
            Log.Append("service", "Definitions: the installed package reported '" + state +
                "', so the bundled seed package was restored from the install folder and the engine verified it (state " +
                after.State + ", version " + after.Version + ", " + after.TotalRules + " rules).");
            TraceStartup("DEFINITIONS RESTORED: state was " + state + "; bundled seed restored and verified by the engine (" +
                after.State + ", version " + after.Version + ").");
        }
        else
        {
            Log.Append("service", "Definitions: the bundled seed was restored from the install folder, but the engine still reports '" +
                after.State + "' (" + after.Detail + "). The state stands as reported.");
            TraceStartup("DEFINITIONS NOT RESTORED: seed restored but the engine still reports " + after.State + ".");
        }
    }

    /// <summary>
    /// The install folder's pristine bundled-seed copy: {app}\definitions\
    /// defs-seed.db. The service binary lives in {app}\service, so the
    /// app root is its parent; a copy beside the service is accepted as
    /// a fallback. Null when no copy exists.
    /// </summary>
    private string? BundledSeedDefinitionsPath()
    {
        string appRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, ".."));
        string[] candidates =
        {
            Path.Combine(appRoot, "definitions", "defs-seed.db"),
            Path.Combine(AppContext.BaseDirectory, "definitions", "defs-seed.db")
        };
        foreach (string candidate in candidates)
            if (File.Exists(candidate)) return candidate;
        return null;
    }

    /// <summary>
    /// Replaces the data-dir definitions package with the bundled seed
    /// copy. The destination is deleted first and the seed copied in
    /// fresh, so the restored file is a NEW file that inherits the
    /// (policy-locked) definitions folder's permissions — a wounded
    /// destination DACL never survives a restore. Pure file mechanics
    /// (no engine contact), so it is unit-testable as-is.
    /// </summary>
    internal static bool TryRestoreSeedFile(string destPath, string seedPath, out string error)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(destPath)!);
            if (File.Exists(destPath)) File.Delete(destPath);
            File.Copy(seedPath, destPath);
            error = "";
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public void Stop()
    {
        try { _definitionsAutoCheckTimer?.Dispose(); } catch (Exception) { }
        try { _ipc?.Stop(); } catch (Exception) { }
        try { Tunnel.Stop(); } catch (Exception) { }
        try { AgentApi.Stop(); } catch (Exception) { }
        Sessions.RevokeAll();
        try { ProcessWatch.Stop(); } catch (Exception) { }
        try { Removable.Stop(); } catch (Exception) { }
        try { Monitor.Stop(); } catch (Exception) { }
        try { Scans.DisposeScheduler(); } catch (Exception) { }
        Gate.Clear();
        Log.Append("service", "NOVA Clean service stopped.");
    }

    /// <summary>
    /// REAL update check (Phase 2 §2): a definition package staged at
    /// &lt;DataDir&gt;\updates\definitions-package.db is verified by the
    /// engine — Ed25519 signature against the compiled-in release public
    /// key, content hash, monotonic counter (rollback protection) — and
    /// ACTIVATED atomically, with the previous package kept for one-step
    /// rollback. Activation replaces only the definitions database; no
    /// program files ever change. Phase 7: when no package is staged and
    /// the owner configured a definitions source URL, the package is
    /// downloaded from that source and run through the identical engine
    /// path; an unreachable or invalid source changes nothing.
    /// The legacy Phase-1 HMAC manifest check still runs when a manifest
    /// (and no definitions package) is staged. States are honest:
    /// applied / rejected / not-configured / engine-unavailable / invalid.
    /// </summary>
    private readonly object _updateCheckLock = new object();

    public UpdatesCheckResult CheckUpdates()
    {
        // Serialized: a manual IPC check and an automatic check (below)
        // must never run the download/verify/activate path concurrently.
        lock (_updateCheckLock) { return CheckUpdatesCore(); }
    }

    private System.Threading.Timer? _definitionsAutoCheckTimer;
    private int _autoCheckInFlight;
    private int _autoCheckRuns;

    /// <summary>Delay before the first automatic definitions check after service start.</summary>
    internal static readonly TimeSpan AutoCheckInitialDelay = TimeSpan.FromSeconds(30);

    /// <summary>Recurring automatic definitions check interval.</summary>
    internal static readonly TimeSpan AutoCheckInterval = TimeSpan.FromHours(6);

    private void StartDefinitionsAutoCheck()
    {
        _definitionsAutoCheckTimer = new System.Threading.Timer(
            _ => RunDefinitionsAutoCheck(Interlocked.Increment(ref _autoCheckRuns) == 1 ? "start" : "scheduled"),
            null, AutoCheckInitialDelay, AutoCheckInterval);
    }

    /// <summary>
    /// v0.9.1 — the owner's standing law: internet wraps around
    /// everything. When an online definitions source is configured and
    /// the machine is online, the online layer engages BY ITSELF: this
    /// runs one check through the SAME verified Phase 7 channel as a
    /// manual check (signed package, engine verification, atomic
    /// activation), once shortly after start and then on the recurring
    /// interval — no manual check chore. When no source is configured
    /// it is a silent no-op (returns null). When the network is down or
    /// the source is unreachable, the check's honest state is logged
    /// and NOTHING changes or degrades: the current verified
    /// definitions stay, health is untouched, nothing nags. The switch
    /// between online and offline is the service's job, never the
    /// user's. Never throws.
    /// </summary>
    internal UpdatesCheckResult? RunDefinitionsAutoCheck(string trigger)
    {
        if (Interlocked.Exchange(ref _autoCheckInFlight, 1) == 1) return null;
        try
        {
            var settings = State.GetSettings();
            if (string.IsNullOrWhiteSpace(settings.DefinitionsUpdateUrl)) return null;
            var result = CheckUpdates();
            Log.Append("update", "Definitions auto-check (" + trigger + "): state " + result.State + ". " + result.Message);
            return result;
        }
        catch (Exception ex)
        {
            try { Log.Append("update", "Definitions auto-check (" + trigger + ") could not run: " + ex.Message + ". Local definitions unchanged."); }
            catch (Exception) { }
            return null;
        }
        finally { Interlocked.Exchange(ref _autoCheckInFlight, 0); }
    }

    private UpdatesCheckResult CheckUpdatesCore()
    {
        string dir = Path.Combine(DataDir, "updates");
        string defsPackagePath = Path.Combine(dir, "definitions-package.db");
        string manifestPath = Path.Combine(dir, "manifest.txt");
        string keyPath = Path.Combine(dir, "update-key.bin");
        var settings = State.GetSettings();
        bool sourceConfigured = OnlineUpdateSource.Validate(settings.DefinitionsUpdateUrl, out string sourceKind, out _);
        var result = new UpdatesCheckResult
        {
            CurrentDefinitionsVersion = Engine.DefinitionsVersion,
            CurrentEngineVersion = Engine.Version,
            SourceConfigured = sourceConfigured,
            SourceKind = sourceConfigured ? sourceKind : "none",
            LastCheckedUtc = DateTimeOffset.UtcNow
        };
        // Phase 7 section 1: ONLINE channel. When no package is staged
        // manually and the owner configured a source, download the signed
        // definitions package from it and run it through the SAME engine
        // verification + atomic activation as a staged package. The
        // download lands in a temp file that is deleted whatever happens;
        // the active definitions are only ever replaced by the engine's
        // atomic activation, so an interrupted or failed check leaves the
        // local scanner exactly as it was. Only definitions are fetched:
        // no program binary is ever downloaded or applied by a check.
        if (!File.Exists(defsPackagePath) && sourceConfigured)
        {
            result.SourceKind = sourceKind;
            if (!Engine.Available)
            {
                result.State = "engine-unavailable";
                result.Message = "An online definitions source is configured but the engine binary is not installed, so a downloaded package could not be verified. Nothing was downloaded, trusted or applied.";
                return result;
            }
            string tempPath = Path.Combine(dir, "downloaded-definitions-package.db.tmp");
            try
            {
                Directory.CreateDirectory(dir);
                var downloader = new DefinitionsPackageDownloader();
                byte[] packageBytes = downloader.DownloadAsync(new Uri(settings.DefinitionsUpdateUrl.Trim()))
                    .GetAwaiter().GetResult();
                File.WriteAllBytes(tempPath, packageBytes);
                var (applied, detail) = Engine.ApplyDefinitionsPackage(tempPath);
                if (applied)
                {
                    result.State = "applied";
                    result.CurrentDefinitionsVersion = Engine.DefinitionsVersion;
                    result.Message = "Online definitions package signature VERIFIED (Ed25519) and activated atomically: " + detail +
                        ". The previous package is kept for rollback. Source: " + sourceKind + ".";
                    Log.Append("update", "Online definitions package activated: " + detail + ".");
                }
                else
                {
                    result.State = "rejected";
                    result.Message = "Online definitions package FAILED verification and was NOT applied: " + detail +
                        ". Local definitions are unchanged. Source: " + sourceKind + ".";
                    Log.Append("update", "Online definitions package rejected: " + detail + ".");
                }
            }
            catch (UpdateDownloadException ex)
            {
                result.State = ex.State;
                result.Message = ex.Message;
                Log.Append("update", "Online definitions check: " + ex.State + " — " + ex.Message);
            }
            catch (Exception ex)
            {
                result.State = "check-failed";
                result.Message = "Online definitions update could not run: " + ex.Message + ". Nothing was trusted or applied; local definitions are unchanged.";
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch (Exception) { }
            }
            return result;
        }
        if (File.Exists(defsPackagePath))
        {
            result.SourceKind = "manual-stage";
            if (!Engine.Available)
            {
                result.State = "engine-unavailable";
                result.Message = "A definitions package is staged but the engine binary is not installed, so it cannot be verified. It has NOT been trusted or applied.";
                return result;
            }
            try
            {
                var (applied, detail) = Engine.ApplyDefinitionsPackage(defsPackagePath);
                if (applied)
                {
                    // Archive the activated package so a repeated check
                    // does not re-apply (and get honestly rejected as a
                    // stale counter).
                    string archiveDir = Path.Combine(dir, "applied");
                    Directory.CreateDirectory(archiveDir);
                    string archivePath = Path.Combine(archiveDir,
                        "definitions-package-" + DateTimeOffset.UtcNow.ToUnixTimeSeconds() + ".db");
                    File.Move(defsPackagePath, archivePath, overwrite: true);
                    result.State = "applied";
                    result.CurrentDefinitionsVersion = Engine.DefinitionsVersion;
                    result.Message = "Definitions package signature VERIFIED (Ed25519) and activated: " + detail +
                        ". The previous package is kept for rollback. Nothing was downloaded.";
                    Log.Append("update", "Definitions package activated: " + detail + ".");
                }
                else
                {
                    result.State = "rejected";
                    result.Message = "Definitions package FAILED verification and was NOT applied: " + detail +
                        ". The staged file was left in place for inspection.";
                    Log.Append("update", "Definitions package rejected: " + detail + ".");
                }
            }
            catch (Exception ex)
            {
                result.State = "check-failed";
                result.Message = "Definitions update could not run: " + ex.Message + ". Nothing was trusted or applied.";
            }
            return result;
        }
        if (!File.Exists(manifestPath) || !File.Exists(keyPath))
        {
            result.State = "not-configured";
            result.Message = "No definitions package is staged and no online definitions source is configured. Place a signed definitions package at " + defsPackagePath +
                ", or set a definitions update source URL in Settings, to update the detection database. Nothing was downloaded; local definitions are unchanged.";
            return result;
        }
        if (!Engine.Available)
        {
            result.State = "engine-unavailable";
            result.Message = "An update manifest is present but the engine binary is not installed, so it cannot be verified. It has NOT been trusted or applied.";
            return result;
        }
        result.SourceKind = "legacy-manifest";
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

    /// <summary>
    /// Phase 4: a process started. Sabotage-tool names feed the ransomware
    /// guard (a signal — never sufficient alone). Executables in high-risk
    /// locations (watched folders, the temp directory) are scanned on
    /// sight through the persistent engine path; a malicious verdict is
    /// reported and quarantine is attempted — it will usually fail while
    /// the process runs, and that failure is reported, not hidden.
    /// </summary>
    private void OnProcessStarted(ObservedProcessStart info)
    {
        var settings = State.GetSettings();
        if (settings.RansomwareGuardEnabled)
            Guard.ObserveProcessStart(info.Name);
        if (info.ExePath == null || !Engine.Available) return;
        bool highRisk = Monitor.WatchedFolders.Any(w => FullScanWalker.IsUnder(info.ExePath, w))
            || FullScanWalker.IsUnder(info.ExePath, Path.GetTempPath());
        if (!highRisk) return;
        try
        {
            var verdict = Engine.ScanFile(info.ExePath);
            if (verdict.Verdict == "malicious")
            {
                Log.Append("detection", "A process started from a malicious executable (" +
                    (verdict.Name.Length > 0 ? verdict.Name : "malicious file") + ", pid " + info.Pid +
                    "). Attempting quarantine of the executable.", info.ExePath);
                try
                {
                    var item = Quarantine.Add(info.ExePath, "Process-start detection (user-mode observation): " + verdict.Name);
                    Log.Append("detection", "Malicious process executable quarantined (id " + item.Id + ").", info.ExePath);
                }
                catch (Exception ex)
                {
                    Log.Append("detection", "Malicious process executable could NOT be quarantined (it is likely locked by the running process): " +
                        ex.Message + ". The process (pid " + info.Pid + ") is still running — user-mode monitoring cannot stop it.", info.ExePath);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Append("monitor", "Process-start scan failed: " + ex.Message, info.ExePath);
        }
    }

    /// <summary>Applies the live side effects of the current settings: monitor on/off, Agent API on/off.</summary>
    public void ApplySettingsSideEffects()
    {
        var settings = State.GetSettings();
        if (settings.RealTimeProtection && !Monitor.Running)
            Monitor.Start();
        else if (!settings.RealTimeProtection && Monitor.Running)
            Monitor.Stop();
        // Phase 4 layers ride on the real-time protection master switch.
        if (settings.RealTimeProtection && settings.ProcessWatchEnabled && !ProcessWatch.Running)
            ProcessWatch.Start();
        else if ((!settings.RealTimeProtection || !settings.ProcessWatchEnabled) && ProcessWatch.Running)
            ProcessWatch.Stop();
        if (settings.RealTimeProtection && !Removable.Running)
            Removable.Start();
        else if (!settings.RealTimeProtection && Removable.Running)
            Removable.Stop();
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
        // v0.9.1: and none while the token store is degraded — the tunnel
        // exists to serve the Agent API, whose pairing is unavailable then.
        Tunnel.Reconcile(settings.AgentAccessEnabled && DataDirSecure && Tokens.Healthy, settings.AgentTunnelEnabled,
            State.KillSwitchEngaged, settings.AgentTunnelHostname);
    }

    /// <summary>
    /// The Agent API listener runs ONLY when Agent Access is enabled AND
    /// the kill switch is not engaged AND the fail-secure gates pass.
    /// Since v0.9.1 Agent Access is enabled BY DEFAULT (owner order), so
    /// on a healthy fresh install the listener comes up on its own at
    /// start; the owner can still turn it off, and the kill switch stops
    /// it immediately.
    /// </summary>
    public void ReconcileAgentListener()
    {
        var settings = State.GetSettings();
        // P1-002 fail-secure: no listener while the data-dir DACL is out of policy.
        // v0.9.1: no listener while the token store is degraded — pairing
        // could never succeed, and a listener that can only refuse is not
        // started (same fail-secure shape as the DACL gate).
        bool shouldRun = settings.AgentAccessEnabled && !State.KillSwitchEngaged && DataDirSecure && Tokens.Healthy;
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
                || Monitor.State == "degraded" || !Gate.AuditLogHealthy || !Tokens.Healthy
                || SelfProtection.Status == "tamper-detected"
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
            DefinitionsStatus = Engine.DefinitionsStatus,
            DefinitionRuleCount = Engine.DefinitionRuleCount,
            Monitor = new MonitorState
            {
                Running = Monitor.Running,
                Mode = "user-mode-layered",
                WatchedFolders = Monitor.WatchedFolders,
                DroppedEventCount = Monitor.DroppedCount,
                OverflowEventCount = Monitor.OverflowCount,
                ReconciledEventCount = Monitor.ReconciledCount,
                LastReconciliationUtc = Monitor.LastSweepUtc,
                ProcessWatchRunning = ProcessWatch.Running,
                RemovableMediaRunning = Removable.Running
            },
            Guards = new GuardState
            {
                // The multi-signal guard is fed by the layered monitor; it
                // scores only while monitoring runs and the owner has it
                // enabled. No driver, no blocking — containment is reactive.
                RansomwareGuardRunning = Monitor.Running && settings.RansomwareGuardEnabled,
                RansomwareGuardMode = "user-mode-behavioural-multisignal",
                RansomwareGuardNote = "User-mode observation only. NOVA Clean has no kernel driver and cannot block writes before they happen. Containment is reactive: quarantine (reversible) and process suspension after a multi-signal incident.",
                CurrentScore = Guard.CurrentScore,
                AlertThreshold = RansomwareScorer.AlertThreshold,
                IncidentThreshold = RansomwareScorer.IncidentThreshold,
                IncidentCount = Guard.IncidentCount,
                LastIncidentUtc = Guard.LastIncidentUtc
            },
            SelfProtection = new SelfProtectionState
            {
                Status = SelfProtection.Status,
                Detail = SelfProtection.Detail,
                CheckedCount = SelfProtection.CheckedCount,
                TamperedEntries = SelfProtection.TamperedEntries,
                LastCheckUtc = SelfProtection.LastCheckUtc
            },
            QuarantineCount = Quarantine.Count,
            DataDirSecure = DataDirSecure,
            DataDirSecurityError = DataDirSecure ? null : DataDirSecurityError,
            UtcNow = DateTimeOffset.UtcNow
        };
    }

    public AgentStatusResult BuildAgentStatus()
    {
        var settings = State.GetSettings();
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
                EntryId = a.EntryId,
                SettingKey = a.SettingKey,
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
            // v0.9.1: the token-store degradation, reported next to the
            // audit log's (P1-029 pattern) so the Agent Access screen and
            // any IPC consumer can name why pairing is unavailable.
            TokenStoreHealthy = Tokens.Healthy,
            TokenStoreError = Tokens.LastError,
            // Phase 7 section 5 vocabulary: disabled (owner has the
            // tunnel off) | not-configured | process-running
            // (disconnected: process up, no registered connection) |
            // connected (ONLY on a registered tunnel connection) |
            // failed. A stopped supervisor under an enabled tunnel is
            // reported disconnected, never connected.
            TunnelState = !settings.AgentTunnelEnabled ? "disabled"
                : Tunnel.State == "stopped" ? "disconnected"
                : Tunnel.State,
            TunnelHostname = State.GetSettings().AgentTunnelHostname,
            TunnelDetail = Tunnel.Detail,
            PairedSessions = Sessions.ActiveCount
        };
    }
}

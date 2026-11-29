using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace NovaClean.Ipc;

/// <summary>
/// Client for the NOVA Clean service named pipe. One connection per call:
/// simple, stateless, and safe to use from any UI thread (calls are async).
/// Throws IOException / TimeoutException when the service is not reachable —
/// callers must surface that as an honest "service offline" state.
/// </summary>
public sealed class NovaCleanIpcClient
{
    private readonly string _pipeName;
    private readonly int _connectTimeoutMs;

    public NovaCleanIpcClient(string pipeName = Protocol.PipeName, int connectTimeoutMs = 3000)
    {
        _pipeName = pipeName;
        _connectTimeoutMs = connectTimeoutMs;
    }

    public async Task<HealthResult> HealthAsync(CancellationToken ct = default) =>
        RequireResult<HealthResult>(await SendAsync(Protocol.CmdHealth, null, ct).ConfigureAwait(false));

    public async Task<ScanStatusResult> StartScanAsync(string mode, string[]? paths, CancellationToken ct = default) =>
        RequireResult<ScanStatusResult>(await SendAsync(Protocol.CmdScanStart,
            new ScanStartPayload { Mode = mode, Paths = paths }, ct).ConfigureAwait(false));

    /// <summary>Phase 3: start a scan, optionally resuming the interrupted scan recorded in the service checkpoint.</summary>
    public async Task<ScanStatusResult> StartScanAsync(string mode, string[]? paths, bool resume, CancellationToken ct = default) =>
        RequireResult<ScanStatusResult>(await SendAsync(Protocol.CmdScanStart,
            new ScanStartPayload { Mode = mode, Paths = paths, Resume = resume }, ct).ConfigureAwait(false));

    /// <summary>Phase 3: process inspection (separate, labelled; NOT a memory scan).
    /// start=true kicks off an inspection when none is running; returns the latest state.</summary>
    public async Task<ProcessInspectionResult> ProcessInspectAsync(bool start, CancellationToken ct = default) =>
        RequireResult<ProcessInspectionResult>(await SendAsync(Protocol.CmdProcessInspect,
            new ProcessInspectPayload { Start = start }, ct).ConfigureAwait(false));

    public async Task<ScanStatusResult> CancelScanAsync(CancellationToken ct = default) =>
        RequireResult<ScanStatusResult>(await SendAsync(Protocol.CmdScanCancel, null, ct).ConfigureAwait(false));

    public async Task<ScanStatusResult> ScanStatusAsync(CancellationToken ct = default) =>
        RequireResult<ScanStatusResult>(await SendAsync(Protocol.CmdScanStatus, null, ct).ConfigureAwait(false));

    public async Task<QuarantineListResult> QuarantineListAsync(CancellationToken ct = default) =>
        RequireResult<QuarantineListResult>(await SendAsync(Protocol.CmdQuarantineList, null, ct).ConfigureAwait(false));

    public async Task QuarantineRestoreAsync(string id, CancellationToken ct = default) =>
        RequireOk(await SendAsync(Protocol.CmdQuarantineRestore, new IdPayload { Id = id }, ct).ConfigureAwait(false));

    public async Task QuarantineDeleteAsync(string id, CancellationToken ct = default) =>
        RequireOk(await SendAsync(Protocol.CmdQuarantineDelete, new IdPayload { Id = id }, ct).ConfigureAwait(false));

    public async Task<SettingsDto> GetSettingsAsync(CancellationToken ct = default) =>
        RequireResult<SettingsDto>(await SendAsync(Protocol.CmdSettingsGet, null, ct).ConfigureAwait(false));

    public async Task<SettingsDto> SetSettingsAsync(Dictionary<string, JsonElement> settings, CancellationToken ct = default) =>
        RequireResult<SettingsDto>(await SendAsync(Protocol.CmdSettingsSet,
            new SettingsSetPayload { Settings = settings }, ct).ConfigureAwait(false));

    /// <summary>Convenience: build a typed settings change without hand-writing JSON.</summary>
    public async Task<SettingsDto> SetSettingsAsync(Action<SettingsChangeBuilder> build, CancellationToken ct = default)
    {
        var builder = new SettingsChangeBuilder();
        build(builder);
        return await SetSettingsAsync(builder.ToDictionary(), ct).ConfigureAwait(false);
    }

    public async Task<EventsListResult> EventsListAsync(long sinceSequence, string? type = null, CancellationToken ct = default) =>
        RequireResult<EventsListResult>(await SendAsync(Protocol.CmdEventsList,
            new EventsListPayload { SinceSequence = sinceSequence, Type = type }, ct).ConfigureAwait(false));

    // Phase 9 owner controls — named pipe only, by design unreachable from the Agent API.
    public async Task<AgentStatusResult> AgentStatusAsync(CancellationToken ct = default) =>
        RequireResult<AgentStatusResult>(await SendAsync(Protocol.CmdAgentStatus, null, ct).ConfigureAwait(false));

    public async Task<AgentStatusResult> AgentConsentAsync(bool granted, string planId, CancellationToken ct = default) =>
        RequireResult<AgentStatusResult>(await SendAsync(Protocol.CmdAgentConsent,
            new AgentConsentPayload { Granted = granted, PlanId = planId }, ct).ConfigureAwait(false));

    public async Task<AgentStatusResult> AgentKillSwitchAsync(CancellationToken ct = default) =>
        RequireResult<AgentStatusResult>(await SendAsync(Protocol.CmdAgentKillSwitch, null, ct).ConfigureAwait(false));

    public async Task<AgentStatusResult> AgentRotateTokenAsync(CancellationToken ct = default) =>
        RequireResult<AgentStatusResult>(await SendAsync(Protocol.CmdAgentRotateToken, null, ct).ConfigureAwait(false));

    public async Task<AgentAuditResult> AgentAuditAsync(int max, CancellationToken ct = default) =>
        RequireResult<AgentAuditResult>(await SendAsync(Protocol.CmdAgentAudit,
            new AgentAuditPayload { Max = max }, ct).ConfigureAwait(false));

    public async Task<UpdatesCheckResult> UpdatesCheckAsync(CancellationToken ct = default) =>
        RequireResult<UpdatesCheckResult>(await SendAsync(Protocol.CmdUpdatesCheck, null, ct).ConfigureAwait(false));

    // Phase 4 — real-time protection surface.
    /// <summary>Recorded ransomware incidents (newest last).</summary>
    public async Task<ProtectionIncidentsResult> ProtectionIncidentsAsync(CancellationToken ct = default) =>
        RequireResult<ProtectionIncidentsResult>(await SendAsync(Protocol.CmdProtectionIncidents, null, ct).ConfigureAwait(false));

    /// <summary>Currently connected removable volumes + recorded arrival scans.</summary>
    public async Task<UsbListResult> UsbListAsync(CancellationToken ct = default) =>
        RequireResult<UsbListResult>(await SendAsync(Protocol.CmdUsbList, null, ct).ConfigureAwait(false));

    /// <summary>Owner-invoked USB immunization (privileged command tier).</summary>
    public async Task<UsbImmunizeResult> UsbImmunizeAsync(string root, CancellationToken ct = default) =>
        RequireResult<UsbImmunizeResult>(await SendAsync(Protocol.CmdUsbImmunize,
            new UsbImmunizePayload { Root = root }, ct).ConfigureAwait(false));

    // Phase 5 — recovery & trusted remediation.
    /// <summary>Live persistence investigation (read-only tier): evidence with classifications, nothing changed.</summary>
    public async Task<InvestigationResult> RecoveryInvestigateAsync(CancellationToken ct = default) =>
        RequireResult<InvestigationResult>(await SendAsync(Protocol.CmdRecoveryInvestigate, null, ct).ConfigureAwait(false));

    /// <summary>Recovery status: component verification, last execution + verification state, pending-boot proposals.</summary>
    public async Task<RecoveryStatusResult> RecoveryStatusAsync(CancellationToken ct = default) =>
        RequireResult<RecoveryStatusResult>(await SendAsync(Protocol.CmdRecoveryStatus, null, ct).ConfigureAwait(false));

    /// <summary>Propose a remediation plan for a detection from the last completed scan (privileged tier).
    /// Returns the agent status carrying the pending plan for the consent flow.</summary>
    public async Task<AgentStatusResult> RecoveryPlanAsync(string detectionPath, CancellationToken ct = default) =>
        RequireResult<AgentStatusResult>(await SendAsync(Protocol.CmdRecoveryPlan,
            new RecoveryPlanPayload { DetectionPath = detectionPath }, ct).ConfigureAwait(false));

    /// <summary>Execute a consented remediation plan (privileged tier; the gate re-verifies consent + identity).
    /// Execution is synchronous end-to-end (actions + rescan + trace verification), so this call
    /// carries a 5-minute response window instead of the default ~13 s one.</summary>
    public async Task<RecoveryExecuteResult> RecoveryExecuteAsync(string planId, CancellationToken ct = default) =>
        RequireResult<RecoveryExecuteResult>(await SendAsync(Protocol.CmdRecoveryExecute,
            new RecoveryExecutePayload { PlanId = planId }, ct, responseTimeoutMs: 300_000).ConfigureAwait(false));

    /// <summary>Roll back the most recent remediation execution from its journal (privileged tier).</summary>
    public async Task<RecoveryRollbackResult> RecoveryRollbackAsync(CancellationToken ct = default) =>
        RequireResult<RecoveryRollbackResult>(await SendAsync(Protocol.CmdRecoveryRollback, null, ct).ConfigureAwait(false));

    /// <summary>Offline investigation of a non-running Windows installation (privileged tier).</summary>
    public async Task<InvestigationResult> RecoveryOfflineInvestigateAsync(string targetRoot, CancellationToken ct = default) =>
        RequireResult<InvestigationResult>(await SendAsync(Protocol.CmdRecoveryOfflineInvestigate,
            new OfflineTargetPayload { TargetRoot = targetRoot }, ct).ConfigureAwait(false));

    /// <summary>Propose an offline remediation plan for a threat found by scanning the target (privileged tier).</summary>
    public async Task<AgentStatusResult> RecoveryOfflinePlanAsync(string targetRoot, string threatPath, CancellationToken ct = default) =>
        RequireResult<AgentStatusResult>(await SendAsync(Protocol.CmdRecoveryOfflinePlan,
            new OfflinePlanPayload { TargetRoot = targetRoot, ThreatPath = threatPath }, ct).ConfigureAwait(false));

    /// <summary>Low-level send used by the typed methods; also handy for protocol tests.
    /// <paramref name="responseTimeoutMs"/> overrides the response window for the rare
    /// synchronous long-running command (recovery.execute); 0 keeps the default.</summary>
    public async Task<IpcResponse> SendAsync(string command, object? payload, CancellationToken ct = default, int responseTimeoutMs = 0)
    {
        var request = new IpcRequest
        {
            Id = Guid.NewGuid().ToString("N"),
            Command = command,
            Payload = payload == null ? null : JsonSerializer.SerializeToElement(payload, JsonOptions.Default)
        };
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(request, JsonOptions.Default);
        if (bytes.Length > Protocol.MaxMessageBytes)
            throw new InvalidOperationException("IPC request exceeds the 64 KiB protocol limit.");

        // TokenImpersonationLevel.Impersonation is EXPLICIT and load-bearing:
        // the (serverName, pipeName, direction, options) overload defaults to
        // TokenImpersonationLevel.None in .NET (unlike .NET Framework), and
        // with None the service cannot impersonate the client to establish
        // its identity (P1-001), so it denies every command — the v0.2.0
        // release gate caught exactly that ("Client identity could not be
        // verified" on a healthy local connection).
        using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Impersonation);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(responseTimeoutMs > 0 ? responseTimeoutMs : _connectTimeoutMs + 10000);
        await pipe.ConnectAsync(_connectTimeoutMs).ConfigureAwait(false);
        await Framing.WriteMessageAsync(pipe, bytes, timeout.Token).ConfigureAwait(false);
        byte[]? responseBytes = await Framing.ReadMessageAsync(pipe, timeout.Token).ConfigureAwait(false);
        if (responseBytes == null)
            throw new IOException("The NOVA Clean service closed the IPC connection without responding.");
        var response = JsonSerializer.Deserialize<IpcResponse>(Encoding.UTF8.GetString(responseBytes), JsonOptions.Default);
        if (response == null)
            throw new IOException("The NOVA Clean service returned an unreadable IPC response.");
        return response;
    }

    private static void RequireOk(IpcResponse response)
    {
        if (!response.Ok)
            throw new IpcException(response.ErrorCode ?? ErrorCodes.Internal,
                response.ErrorMessage ?? "The service reported an unknown error.");
    }

    private static T RequireResult<T>(IpcResponse response)
    {
        RequireOk(response);
        if (response.Result == null)
            throw new IpcException(ErrorCodes.Internal, "The service returned an empty result.");
        var value = response.Result.Value.Deserialize<T>(JsonOptions.Default);
        if (value == null)
            throw new IpcException(ErrorCodes.Internal, "The service returned an unreadable result.");
        return value;
    }
}

/// <summary>An error the service returned in-band (ok=false), as opposed to a transport failure.</summary>
public sealed class IpcException : Exception
{
    public string Code { get; }
    public IpcException(string code, string message) : base(message) { Code = code; }
}

/// <summary>Builds a settings.set dictionary with correctly-typed JSON values.</summary>
public sealed class SettingsChangeBuilder
{
    private readonly Dictionary<string, JsonElement> _values = new Dictionary<string, JsonElement>();

    public SettingsChangeBuilder Set(string key, bool value) { _values[key] = JsonSerializer.SerializeToElement(value); return this; }
    public SettingsChangeBuilder Set(string key, string value) { _values[key] = JsonSerializer.SerializeToElement(value); return this; }
    public SettingsChangeBuilder Set(string key, string[] value) { _values[key] = JsonSerializer.SerializeToElement(value); return this; }

    public Dictionary<string, JsonElement> ToDictionary() => new Dictionary<string, JsonElement>(_values);
}

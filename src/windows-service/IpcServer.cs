using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Per-command IPC authorization (P1-001). Pure functions — no I/O, no
/// service state — so they can be unit-tested directly.
///
/// Two tiers over the fixed command set in <see cref="Protocol"/>:
///  - READ-ONLY: any authenticated LOCAL client identity (a known client SID).
///  - PRIVILEGED: the client is LocalSystem, OR is in BuiltinAdministrators,
///    OR its SID equals the owner SID recorded at install time (owner.sid).
/// An unknown client identity (null SID) is authorized for NOTHING.
/// </summary>
public static class PipeAuthorization
{
    /// <summary>Commands any authenticated local client may call.</summary>
    public static readonly string[] ReadOnlyCommands =
    {
        Protocol.CmdHealth, Protocol.CmdScanStatus, Protocol.CmdQuarantineList,
        Protocol.CmdEventsList, Protocol.CmdSettingsGet, Protocol.CmdAgentStatus,
        Protocol.CmdProcessInspect, Protocol.CmdProtectionIncidents, Protocol.CmdUsbList,
        Protocol.CmdRecoveryInvestigate, Protocol.CmdRecoveryStatus
    };

    /// <summary>Commands restricted to SYSTEM / Administrators / the recorded owner SID.</summary>
    public static readonly string[] PrivilegedCommands =
    {
        Protocol.CmdSettingsSet, Protocol.CmdScanStart, Protocol.CmdScanCancel,
        Protocol.CmdQuarantineRestore, Protocol.CmdQuarantineDelete, Protocol.CmdUpdatesCheck,
        Protocol.CmdAgentConsent, Protocol.CmdAgentKillSwitch, Protocol.CmdAgentRotateToken,
        Protocol.CmdAgentAudit, Protocol.CmdUsbImmunize,
        Protocol.CmdRecoveryPlan, Protocol.CmdRecoveryExecute, Protocol.CmdRecoveryRollback,
        Protocol.CmdRecoveryOfflineInvestigate, Protocol.CmdRecoveryOfflinePlan
    };

    /// <summary>True when <paramref name="command"/> is in the privileged tier.</summary>
    public static bool IsPrivilegedCommand(string command)
    {
        return PrivilegedCommands.Contains(command);
    }

    /// <summary>
    /// The authorization decision for one command from one identified client.
    /// Privileged: <paramref name="clientIsSystem"/> OR
    /// <paramref name="clientIsAdmin"/> OR client SID == owner SID.
    /// Read-only: any known (non-null) client SID. Unknown identity: nothing.
    /// </summary>
    public static bool IsAuthorized(string command, string? clientSid, bool clientIsAdmin, bool clientIsSystem, string? ownerSid)
    {
        if (IsPrivilegedCommand(command))
        {
            if (clientIsSystem || clientIsAdmin) return true;
            return ownerSid != null && clientSid != null
                && string.Equals(clientSid, ownerSid, StringComparison.OrdinalIgnoreCase);
        }
        // Fail closed: a command in NEITHER tier list is authorized for no
        // one — an earlier fall-through granted it to any identified user
        // (caught by PipeAuthorizationTests.UnknownCommand_IsDenied).
        if (!ReadOnlyCommands.Contains(command)) return false;
        return clientSid != null;
    }
}

/// <summary>
/// Named-pipe IPC server (pipe: NovaClean.Service.v1).
///
/// SECURITY MODEL — two layers (see docs/IPC_PROTOCOL.md):
///  1. Pipe ACL (connect gate): FullControl to LocalSystem and
///     BuiltinAdministrators, ReadWrite to Authenticated Users — the desktop
///     UI runs as the logged-on user, NOT as the service account, so the
///     interactive user must be granted pipe access or the UI can never
///     connect (v0.1.1 owner-found fault: the ACL granted only the service's
///     own account and the owner's UI got "Access to the path is denied").
///  2. Per-command authorization in Dispatch (P1-001): the ACL alone does
///     NOT authorize commands. Every session's client is identified at
///     session start (pipe impersonation snapshot + client process id), and
///     <see cref="PipeAuthorization"/> decides per command: read-only
///     commands for any authenticated local identity, privileged commands
///     only for SYSTEM, Administrators, or the install-time owner SID.
///     Denials return error code "forbidden". Every privileged call —
///     allowed AND denied — is audit-logged with the client SID.
///
/// REMOTE CLIENTS (P1-021): a session whose client process id cannot be
/// obtained (GetNamedPipeClientProcessId fails / returns 0) is rejected
/// outright — that is the signature of a non-local (SMB) pipe client.
///
/// SESSION POLICY (P1-023): up to 4 concurrent pipe instances; a session
/// that produces no complete framed message for 60 s is dropped; Dispatch
/// execution is serialized through one semaphore so concurrent sessions
/// cannot interleave privileged operations.
///
/// VALIDATION: every field of every command is validated; an unknown command,
/// an unknown settings key, or a wrongly-typed value rejects the whole request.
/// There is no arbitrary command execution and no arbitrary file access:
/// quarantine operations take an opaque id resolved inside the store only.
/// </summary>
public sealed class IpcServer
{
    private const int MaxPipeInstances = 4;
    private static readonly TimeSpan SessionIdleTimeout = TimeSpan.FromSeconds(60);

    private readonly ServiceCore _core;
    private readonly SemaphoreSlim _dispatchLock = new SemaphoreSlim(1, 1);
    private CancellationTokenSource? _cts;

    public IpcServer(ServiceCore core) { _core = core; }

    public void Start()
    {
        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        Task.Run(delegate { AcceptLoop(token); });
    }

    public void Stop() { try { _cts?.Cancel(); } catch (Exception) { } }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle Pipe, out uint ClientProcessId);

    /// <summary>Identity snapshot of one pipe client, taken at session start.</summary>
    private sealed class ClientIdentity
    {
        public string? Sid;
        public bool IsAdmin;
        public bool IsSystem;
        public uint ProcessId;
    }

    private static PipeSecurity BuildPipeSecurity()
    {
        var security = new PipeSecurity();
        // SYSTEM + Administrators: full control (service management, diagnostics).
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        // Authenticated Users may CONNECT (the desktop UI runs as the
        // logged-on user). Connecting is not authorizing: per-command
        // authorization lives in Dispatch via PipeAuthorization (P1-001).
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return security;
    }

    private async Task AcceptLoop(CancellationToken ct)
    {
        var security = BuildPipeSecurity();
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                // NamedPipeServerStreamAcl.Create is the .NET (Core) way to pass a
                // PipeSecurity; the PipeSecurity constructor overload exists only
                // on .NET Framework. Up to MaxPipeInstances concurrent sessions
                // (P1-023); extra connections wait in the pipe backlog.
                server = NamedPipeServerStreamAcl.Create(Protocol.PipeName, PipeDirection.InOut, MaxPipeInstances,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                // Serve concurrently; Dispatch itself is serialized inside ServeSession.
                var session = server;
                _ = Task.Run(delegate { return ServeSession(session, ct); });
                server = null; // ownership moved to the session task
            }
            catch (OperationCanceledException) { server?.Dispose(); return; }
            catch (Exception ex)
            {
                _core.Log.Append("service", "IPC session error: " + ex.Message);
                server?.Dispose();
            }
        }
    }

    /// <summary>
    /// Identifies the connected client. Returns null when the client must be
    /// rejected outright: GetNamedPipeClientProcessId failing or returning 0
    /// means the client is not a local process (P1-021, remote pipe client).
    /// When impersonation is unavailable the identity is returned with a null
    /// SID, which PipeAuthorization treats as unauthenticated (nothing allowed).
    /// </summary>
    private ClientIdentity? IdentifyClient(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) || pid == 0)
            return null;
        var identity = new ClientIdentity { ProcessId = pid };
        try
        {
            pipe.RunAsClient(delegate
            {
                using var who = WindowsIdentity.GetCurrent();
                identity.Sid = who.User?.Value;
                identity.IsSystem = who.IsSystem;
                var principal = new WindowsPrincipal(who);
                identity.IsAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
            });
        }
        catch (Exception ex)
        {
            // Identity unavailable: leave Sid null (unauthenticated) — but
            // never swallow the reason silently; the v0.2.0 gate spent a
            // release cycle on an unlogged impersonation failure.
            _core.Log.Append("service", "IPC client impersonation failed for pid " + pid + ": " + ex.Message);
        }
        return identity;
    }

    private async Task ServeSession(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using (pipe)
        {
            ClientIdentity? identity = IdentifyClient(pipe);
            if (identity == null)
            {
                _core.Log.Append("service", "IPC session rejected: could not obtain a local client process id (possible remote pipe client).");
                return;
            }
            if (identity.Sid == null)
                _core.Log.Append("service", "IPC session started with an unverifiable client identity; all commands will be denied.");
            while (pipe.IsConnected && !ct.IsCancellationRequested)
            {
                byte[]? payload;
                // Per-session idle timeout (P1-023): 60 s without a complete
                // framed message drops the session.
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                idle.CancelAfter(SessionIdleTimeout);
                try { payload = await Framing.ReadMessageAsync(pipe, idle.Token).ConfigureAwait(false); }
                catch (InvalidDataException)
                {
                    // Oversized or malformed frame: protocol violation — drop the session.
                    _core.Log.Append("service", "IPC client sent an oversized/malformed frame; session dropped.");
                    return;
                }
                catch (OperationCanceledException)
                {
                    if (!ct.IsCancellationRequested)
                        _core.Log.Append("service", "IPC session idle for 60s with no complete message; session dropped (debug).");
                    return;
                }
                if (payload == null) return;
                IpcResponse response;
                await _dispatchLock.WaitAsync(ct).ConfigureAwait(false);
                try { response = Dispatch(payload, identity); }
                finally { _dispatchLock.Release(); }
                byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(response, JsonOptions.Default);
                await Framing.WriteMessageAsync(pipe, bytes, ct).ConfigureAwait(false);
            }
        }
    }

    // ---------------- Dispatch + validation ----------------

    private IpcResponse Dispatch(byte[] payload, ClientIdentity identity)
    {
        IpcRequest? request;
        try
        {
            request = JsonSerializer.Deserialize<IpcRequest>(Encoding.UTF8.GetString(payload), JsonOptions.Default);
        }
        catch (Exception)
        {
            return IpcResponse.Error("", ErrorCodes.InvalidRequest, "Request is not valid protocol JSON.");
        }
        if (request == null || string.IsNullOrWhiteSpace(request.Command))
            return IpcResponse.Error(request?.Id ?? "", ErrorCodes.InvalidRequest, "Request has no command.");
        string id = request.Id ?? "";
        // P1-001 authorization gate: known commands only (unknown commands
        // fall through to the switch's unknown_command error). Privileged
        // calls are audit-logged allowed AND denied, with the client SID.
        if (Protocol.AllCommands.Contains(request.Command))
        {
            bool privileged = PipeAuthorization.IsPrivilegedCommand(request.Command);
            bool authorized = PipeAuthorization.IsAuthorized(request.Command,
                identity.Sid, identity.IsAdmin, identity.IsSystem, _core.OwnerSid);
            if (privileged)
            {
                _core.Log.Append("service", "IPC privileged command '" + request.Command + "' " +
                    (authorized ? "allowed" : "DENIED") + " for client SID " +
                    (identity.Sid ?? "(unknown)") + " (pid " + identity.ProcessId + ").");
            }
            if (!authorized)
            {
                return IpcResponse.Error(id, ErrorCodes.Forbidden, privileged
                    ? "This command requires the PC owner or an administrator."
                    : "Client identity could not be verified.");
            }
        }
        try
        {
            switch (request.Command)
            {
                case Protocol.CmdHealth:
                    NoPayload(request);
                    return IpcResponse.Success(id, _core.BuildHealth());
                case Protocol.CmdScanStart:
                    return IpcResponse.Success(id, HandleScanStart(request));
                case Protocol.CmdScanCancel:
                    NoPayload(request);
                    return IpcResponse.Success(id, _core.Scans.Cancel());
                case Protocol.CmdScanStatus:
                    NoPayload(request);
                    return IpcResponse.Success(id, _core.Scans.Status);
                case Protocol.CmdQuarantineList:
                    NoPayload(request);
                    return IpcResponse.Success(id, new QuarantineListResult { Items = _core.Quarantine.List() });
                case Protocol.CmdQuarantineRestore:
                    return IpcResponse.Success(id, HandleQuarantine(request, restore: true));
                case Protocol.CmdQuarantineDelete:
                    return IpcResponse.Success(id, HandleQuarantine(request, restore: false));
                case Protocol.CmdSettingsGet:
                    NoPayload(request);
                    return IpcResponse.Success(id, _core.State.GetSettings());
                case Protocol.CmdSettingsSet:
                    return IpcResponse.Success(id, HandleSettingsSet(request));
                case Protocol.CmdEventsList:
                    return IpcResponse.Success(id, HandleEventsList(request));
                case Protocol.CmdUpdatesCheck:
                    NoPayload(request);
                    return IpcResponse.Success(id, HandleUpdatesCheck());
                case Protocol.CmdAgentStatus:
                    NoPayload(request);
                    return IpcResponse.Success(id, _core.BuildAgentStatus());
                case Protocol.CmdAgentConsent:
                    return IpcResponse.Success(id, HandleAgentConsent(request));
                case Protocol.CmdAgentKillSwitch:
                    NoPayload(request);
                    return IpcResponse.Success(id, HandleAgentKillSwitch());
                case Protocol.CmdAgentRotateToken:
                    NoPayload(request);
                    return IpcResponse.Success(id, HandleAgentRotateToken());
                case Protocol.CmdAgentAudit:
                    return IpcResponse.Success(id, HandleAgentAudit(request));
                case Protocol.CmdProcessInspect:
                    return IpcResponse.Success(id, HandleProcessInspect(request));
                case Protocol.CmdProtectionIncidents:
                    NoPayload(request);
                    return IpcResponse.Success(id, new ProtectionIncidentsResult
                    {
                        Incidents = _core.Guard.RecentIncidents(50),
                        TotalCount = _core.Guard.IncidentCount
                    });
                case Protocol.CmdUsbList:
                    NoPayload(request);
                    return IpcResponse.Success(id, new UsbListResult
                    {
                        Volumes = _core.Removable.CurrentVolumes(),
                        Scans = _core.Removable.ScanRecords,
                        ScanOnConnectEnabled = _core.State.GetSettings().UsbScanOnConnect
                    });
                case Protocol.CmdUsbImmunize:
                    return IpcResponse.Success(id, HandleUsbImmunize(request));
                case Protocol.CmdRecoveryInvestigate:
                    NoPayload(request);
                    return IpcResponse.Success(id, _core.Remediation.InvestigateLive());
                case Protocol.CmdRecoveryStatus:
                    NoPayload(request);
                    return IpcResponse.Success(id, _core.Remediation.Status(
                        _core.SelfProtection.Status + " — " + _core.SelfProtection.Detail));
                case Protocol.CmdRecoveryPlan:
                    return IpcResponse.Success(id, HandleRecoveryPlan(request));
                case Protocol.CmdRecoveryExecute:
                    return IpcResponse.Success(id, HandleRecoveryExecute(request));
                case Protocol.CmdRecoveryRollback:
                    NoPayload(request);
                    return IpcResponse.Success(id, HandleRecoveryRollback());
                case Protocol.CmdRecoveryOfflineInvestigate:
                    return IpcResponse.Success(id, HandleOfflineInvestigate(request));
                case Protocol.CmdRecoveryOfflinePlan:
                    return IpcResponse.Success(id, HandleOfflinePlan(request));
                default:
                    return IpcResponse.Error(id, ErrorCodes.UnknownCommand, "Unknown command: " + request.Command);
            }
        }
        catch (RequestException ex)
        {
            return IpcResponse.Error(id, ex.Code, ex.Message);
        }
        catch (Exception ex)
        {
            return IpcResponse.Error(id, ErrorCodes.Internal, "Internal error: " + ex.Message);
        }
    }

    private sealed class RequestException : Exception
    {
        public string Code { get; }
        public RequestException(string code, string message) : base(message) { Code = code; }
    }

    private static void NoPayload(IpcRequest request)
    {
        if (request.Payload != null && request.Payload.Value.ValueKind == JsonValueKind.Object)
        {
            foreach (var _ in request.Payload.Value.EnumerateObject())
                throw new RequestException(ErrorCodes.InvalidField, "Command '" + request.Command + "' takes no payload fields.");
        }
    }

    private static T RequirePayload<T>(IpcRequest request) where T : class
    {
        if (request.Payload == null)
            throw new RequestException(ErrorCodes.InvalidRequest, "Command '" + request.Command + "' requires a payload.");
        var value = request.Payload.Value.Deserialize<T>(JsonOptions.Default);
        if (value == null)
            throw new RequestException(ErrorCodes.InvalidRequest, "Payload could not be read.");
        return value;
    }

    private ScanStatusResult HandleScanStart(IpcRequest request)
    {
        var payload = RequirePayload<ScanStartPayload>(request);
        if (payload.Mode != "quick" && payload.Mode != "full" && payload.Mode != "custom")
            throw new RequestException(ErrorCodes.InvalidField, "scan.start mode must be quick, full or custom.");
        if (payload.Mode != "custom" && payload.Paths != null && payload.Paths.Length > 0)
            throw new RequestException(ErrorCodes.InvalidField, "scan.start paths are only allowed for custom mode.");
        if (payload.Paths != null)
            foreach (string p in payload.Paths)
                if (string.IsNullOrWhiteSpace(p) || p.Length > 1024)
                    throw new RequestException(ErrorCodes.InvalidField, "Invalid scan path entry.");
        try
        {
            return _core.Scans.Start(payload.Mode, payload.Paths, payload.Resume);
        }
        catch (ArgumentException ex)
        {
            throw new RequestException(ErrorCodes.InvalidField, ex.Message);
        }
        catch (InvalidOperationException ex)
        {
            throw new RequestException(ErrorCodes.Conflict, ex.Message);
        }
    }

    /// <summary>Phase 4: owner-invoked USB immunization. Privileged tier —
    /// it writes to removable media, and only ever the single autorun.inf
    /// directory documented in RemovableMediaMonitor.Immunize.</summary>
    private UsbImmunizeResult HandleUsbImmunize(IpcRequest request)
    {
        var payload = RequirePayload<UsbImmunizePayload>(request);
        if (string.IsNullOrWhiteSpace(payload.Root) || payload.Root.Length > 260)
            throw new RequestException(ErrorCodes.InvalidField, "usb.immunize requires a volume root.");
        var result = _core.Removable.Immunize(payload.Root);
        _core.Log.Append("monitor", "USB immunization " + (result.Ok ? "completed" : "refused/failed") +
            " for " + result.Root + ": " + result.Message);
        return result;
    }

    private ProcessInspectionResult HandleProcessInspect(IpcRequest request)
    {
        bool start = false;
        if (request.Payload != null && request.Payload.Value.ValueKind == JsonValueKind.Object)
        {
            var payload = RequirePayload<ProcessInspectPayload>(request);
            start = payload.Start;
        }
        return _core.Processes.GetOrStart(start);
    }

    private object HandleQuarantine(IpcRequest request, bool restore)
    {
        var payload = RequirePayload<IdPayload>(request);
        if (string.IsNullOrWhiteSpace(payload.Id) || payload.Id.Length > 64)
            throw new RequestException(ErrorCodes.InvalidField, "A quarantine id is required.");
        bool ok = restore
            ? _core.Quarantine.Restore(payload.Id, out string error)
            : _core.Quarantine.Delete(payload.Id, out error);
        if (!ok)
            throw new RequestException(ErrorCodes.NotFound, error);
        _core.Log.Append("quarantine", "Quarantine item " + payload.Id + (restore ? " restored." : " deleted."));
        return new Dictionary<string, object> { { "ok", true }, { "id", payload.Id } };
    }

    private SettingsDto HandleSettingsSet(IpcRequest request)
    {
        var payload = RequirePayload<SettingsSetPayload>(request);
        if (payload.Settings.Count == 0)
            throw new RequestException(ErrorCodes.InvalidField, "settings.set requires at least one setting.");
        var settings = _core.State.GetSettings();
        foreach (var pair in payload.Settings)
        {
            if (!Protocol.SettingsAllowList.Contains(pair.Key))
                throw new RequestException(ErrorCodes.InvalidField, "Unknown or non-settable setting key: " + pair.Key);
            switch (pair.Key)
            {
                case "realTimeProtection": settings.RealTimeProtection = RequireBool(pair.Key, pair.Value); break;
                case "scheduledScanEnabled": settings.ScheduledScanEnabled = RequireBool(pair.Key, pair.Value); break;
                case "cloudReputation": settings.CloudReputation = RequireBool(pair.Key, pair.Value); break;
                case "agentAccessEnabled":
                    settings.AgentAccessEnabled = RequireBool(pair.Key, pair.Value);
                    if (settings.AgentAccessEnabled)
                        _core.State.KillSwitchEngaged = false; // owner re-enabling in Settings is the only way back from a kill switch
                    break;
                case "bootScanEnabled": settings.BootScanEnabled = RequireBool(pair.Key, pair.Value); break;
                case "agentTunnelEnabled": settings.AgentTunnelEnabled = RequireBool(pair.Key, pair.Value); break;
                case "fullScanIncludeRemovable": settings.FullScanIncludeRemovable = RequireBool(pair.Key, pair.Value); break;
                case "scanLowPriority": settings.ScanLowPriority = RequireBool(pair.Key, pair.Value); break;
                case "usbScanOnConnect": settings.UsbScanOnConnect = RequireBool(pair.Key, pair.Value); break;
                case "ransomwareGuardEnabled": settings.RansomwareGuardEnabled = RequireBool(pair.Key, pair.Value); break;
                case "processWatchEnabled": settings.ProcessWatchEnabled = RequireBool(pair.Key, pair.Value); break;
                case "definitionsUpdateUrl":
                    {
                        string v = RequireString(pair.Key, pair.Value).Trim();
                        if (v.Length > 0 && !OnlineUpdateSource.Validate(v, out _, out string urlError))
                            throw new RequestException(ErrorCodes.InvalidField,
                                "definitionsUpdateUrl rejected: " + urlError + ".");
                        settings.DefinitionsUpdateUrl = v;
                        break;
                    }
                case "agentTunnelHostname":
                    {
                        string v = RequireString(pair.Key, pair.Value).Trim();
                        if (v.Length < 4 || v.Length > 253 || !v.Contains('.') || v.Contains("://") ||
                            v.Any(ch => !(char.IsLetterOrDigit(ch) || ch == '.' || ch == '-')))
                            throw new RequestException(ErrorCodes.InvalidField,
                                "agentTunnelHostname must be a plain hostname like win-agt.novamail.store (no scheme, no path).");
                        settings.AgentTunnelHostname = v;
                        break;
                    }
                case "scheduledScanTime":
                    {
                        string v = RequireString(pair.Key, pair.Value);
                        if (v.Length != 5 || !TimeSpan.TryParse(v, out _))
                            throw new RequestException(ErrorCodes.InvalidField, "scheduledScanTime must be HH:mm (24-hour).");
                        settings.ScheduledScanTime = v;
                        break;
                    }
                case "exclusions":
                    settings.Exclusions = RequireStringArray(pair.Key, pair.Value);
                    break;
            }
        }
        _core.State.SaveSettings(settings);
        _core.ApplySettingsSideEffects();
        _core.Log.Append("settings", "Settings updated via IPC.");
        return _core.State.GetSettings();
    }

    private static bool RequireBool(string key, JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.True && value.ValueKind != JsonValueKind.False)
            throw new RequestException(ErrorCodes.InvalidField, "Setting '" + key + "' must be a boolean.");
        return value.GetBoolean();
    }

    private static string RequireString(string key, JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String)
            throw new RequestException(ErrorCodes.InvalidField, "Setting '" + key + "' must be a string.");
        return value.GetString() ?? "";
    }

    private static string[] RequireStringArray(string key, JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Array)
            throw new RequestException(ErrorCodes.InvalidField, "Setting '" + key + "' must be an array of strings.");
        var list = new List<string>();
        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
                throw new RequestException(ErrorCodes.InvalidField, "Setting '" + key + "' must contain only strings.");
            string s = item.GetString() ?? "";
            if (s.Length > 1024) throw new RequestException(ErrorCodes.InvalidField, "Exclusion entry too long.");
            list.Add(s);
            if (list.Count > 100) throw new RequestException(ErrorCodes.InvalidField, "Too many exclusions (max 100).");
        }
        return list.ToArray();
    }

    private EventsListResult HandleEventsList(IpcRequest request)
    {
        long since = 0;
        string? type = null;
        if (request.Payload != null)
        {
            var payload = RequirePayload<EventsListPayload>(request);
            if (payload.SinceSequence < 0)
                throw new RequestException(ErrorCodes.InvalidField, "sinceSequence must be >= 0.");
            since = payload.SinceSequence;
            type = payload.Type;
        }
        return _core.Log.List(since, type);
    }

    private UpdatesCheckResult HandleUpdatesCheck() => _core.CheckUpdates();

    // ---- Phase 9 owner controls. Reachable ONLY on this ACL'd named pipe. ----

    private AgentStatusResult HandleAgentConsent(IpcRequest request)
    {
        var payload = RequirePayload<AgentConsentPayload>(request);
        if (string.IsNullOrWhiteSpace(payload.PlanId))
            throw new RequestException(ErrorCodes.InvalidField, "agent.consent requires a planId.");
        if (!_core.Gate.SetConsent(payload.Granted, payload.PlanId, out string error))
            throw new RequestException(ErrorCodes.Conflict, error);
        _core.AgentAudit.Append("allowed", "IPC", "agent.consent",
            "Owner " + (payload.Granted ? "GRANTED" : "REVOKED") + " consent for plan " + payload.PlanId + " from the local UI.");
        _core.Log.Append("service", "Agent Access: owner consent " + (payload.Granted ? "granted" : "revoked") + " for plan " + payload.PlanId + ".");
        return _core.BuildAgentStatus();
    }

    private AgentStatusResult HandleAgentKillSwitch()
    {
        _core.Gate.Clear();
        _core.Sessions.RevokeAll();
        _core.State.KillSwitchEngaged = true;
        var settings = _core.State.GetSettings();
        settings.AgentAccessEnabled = false;
        _core.State.SaveSettings(settings);
        _core.ReconcileAgentListener();
        _core.ReconcileTunnel(); // kill switch also stops the tunnel, immediately
        _core.AgentAudit.Append("executed", "IPC", "agent.killswitch",
            "Owner engaged the Agent Access kill switch from the local UI: plan+consent cleared, listener stopped, Agent Access disabled.");
        _core.Log.Append("service", "Agent Access kill switch engaged by owner.");
        return _core.BuildAgentStatus();
    }

    private AgentStatusResult HandleAgentRotateToken()
    {
        _core.Tokens.Rotate(); // old token invalid from this moment
        _core.Sessions.RevokeAll(); // paired sessions were issued under the old token
        _core.AgentAudit.Append("executed", "IPC", "agent.rotateToken",
            "Owner rotated the Agent API token from the local UI. The previous token is invalid.");
        _core.Log.Append("service", "Agent Access token rotated by owner.");
        return _core.BuildAgentStatus();
    }

    // ---- Phase 5: recovery & remediation handlers ----

    private AgentStatusResult HandleRecoveryPlan(IpcRequest request)
    {
        var payload = RequirePayload<RecoveryPlanPayload>(request);
        if (string.IsNullOrWhiteSpace(payload.DetectionPath) || payload.DetectionPath.Length > 1024)
            throw new RequestException(ErrorCodes.InvalidField, "recovery.plan requires a detectionPath from the last scan's detections.");
        try
        {
            var plan = _core.Remediation.ProposeLivePlan(payload.DetectionPath);
            _core.AgentAudit.Append("allowed", "IPC", "recovery.plan",
                "Remediation plan proposed for '" + payload.DetectionPath + "' (plan " + plan.PlanId + "). Execution still requires owner consent.");
            return _core.BuildAgentStatus();
        }
        catch (ArgumentException ex) { throw new RequestException(ErrorCodes.InvalidField, ex.Message); }
        catch (InvalidOperationException ex) { throw new RequestException(ErrorCodes.Conflict, ex.Message); }
    }

    private RecoveryExecuteResult HandleRecoveryExecute(IpcRequest request)
    {
        var payload = RequirePayload<RecoveryExecutePayload>(request);
        if (string.IsNullOrWhiteSpace(payload.PlanId))
            throw new RequestException(ErrorCodes.InvalidField, "recovery.execute requires a planId.");
        try
        {
            var result = _core.Remediation.Execute(payload.PlanId);
            _core.AgentAudit.Append("executed", "IPC", "recovery.execute",
                "Remediation plan " + payload.PlanId + " executed: verification " + result.VerificationState +
                ", traces remaining " + result.TracesRemaining + ".");
            return result;
        }
        catch (ArgumentException ex) { throw new RequestException(ErrorCodes.InvalidField, ex.Message); }
        catch (InvalidOperationException ex)
        {
            _core.AgentAudit.Append("refused", "IPC", "recovery.execute",
                "Remediation plan " + payload.PlanId + " refused: " + ex.Message);
            throw new RequestException(ErrorCodes.Conflict, ex.Message);
        }
    }

    private RecoveryRollbackResult HandleRecoveryRollback()
    {
        var result = _core.Remediation.RollbackLast();
        _core.AgentAudit.Append(result.Ok ? "executed" : "refused", "IPC", "recovery.rollback",
            "Remediation rollback: " + result.Message);
        return result;
    }

    private InvestigationResult HandleOfflineInvestigate(IpcRequest request)
    {
        var payload = RequirePayload<OfflineTargetPayload>(request);
        try
        {
            return _core.Remediation.InvestigateOffline(payload.TargetRoot);
        }
        catch (ArgumentException ex) { throw new RequestException(ErrorCodes.InvalidField, ex.Message); }
    }

    private AgentStatusResult HandleOfflinePlan(IpcRequest request)
    {
        var payload = RequirePayload<OfflinePlanPayload>(request);
        if (string.IsNullOrWhiteSpace(payload.ThreatPath) || payload.ThreatPath.Length > 1024)
            throw new RequestException(ErrorCodes.InvalidField, "recovery.offlinePlan requires a threatPath from the offline scan's detections.");
        try
        {
            var plan = _core.Remediation.ProposeOfflinePlan(payload.TargetRoot, payload.ThreatPath);
            _core.AgentAudit.Append("allowed", "IPC", "recovery.offlinePlan",
                "Offline remediation plan proposed for target '" + payload.TargetRoot + "' (plan " + plan.PlanId + "). Execution still requires owner consent.");
            return _core.BuildAgentStatus();
        }
        catch (ArgumentException ex) { throw new RequestException(ErrorCodes.InvalidField, ex.Message); }
        catch (InvalidOperationException ex) { throw new RequestException(ErrorCodes.Conflict, ex.Message); }
    }

    private AgentAuditResult HandleAgentAudit(IpcRequest request)
    {
        int max = 50;
        if (request.Payload != null)
        {
            var payload = RequirePayload<AgentAuditPayload>(request);
            max = payload.Max;
        }
        return new AgentAuditResult { Entries = _core.AgentAudit.ReadRecent(max) };
    }
}

using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Named-pipe IPC server (pipe: NovaClean.Service.v1).
///
/// SECURITY MODEL — the pipe ACL is the authorization boundary (see
/// docs/IPC_PROTOCOL.md): the PipeSecurity grants FullControl to LocalSystem
/// and BuiltinAdministrators, and ReadWrite to Authenticated Users — the
/// desktop UI runs as the logged-on user, NOT as the service account, so the
/// interactive user must be granted pipe access or the UI can never connect
/// (v0.1.1 owner-found fault: the ACL granted only the service's own account,
/// and the owner's UI got "Access to the path is denied" on every screen).
/// Anonymous / unauthenticated principals get nothing: an authenticated local
/// session is required to even open the pipe, and the fixed command set plus
/// total field validation remains the boundary for what any connected client
/// can actually do.
///
/// SESSION POLICY: one client session at a time. The accept loop is strictly
/// sequential — a second concurrent connection waits in the pipe backlog until
/// the first session closes. Privileged operations are therefore never
/// interleaved between two UI sessions.
///
/// VALIDATION: every field of every command is validated; an unknown command,
/// an unknown settings key, or a wrongly-typed value rejects the whole request.
/// There is no arbitrary command execution and no arbitrary file access:
/// quarantine operations take an opaque id resolved inside the store only.
/// </summary>
public sealed class IpcServer
{
    private readonly ServiceCore _core;
    private CancellationTokenSource? _cts;

    public IpcServer(ServiceCore core) { _core = core; }

    public void Start()
    {
        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        Task.Run(delegate { AcceptLoop(token); });
    }

    public void Stop() { try { _cts?.Cancel(); } catch (Exception) { } }

    private static PipeSecurity BuildPipeSecurity()
    {
        var security = new PipeSecurity();
        // SYSTEM + Administrators: full control (service management, diagnostics).
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        // v0.1.2 ROOT FIX (owner-found on his own PC, v0.1.1): the previous ACL
        // granted access only to "the current user" — which, inside the
        // service, is the SERVICE account (LocalSystem), not the human at the
        // keyboard. The desktop UI runs as the logged-on user and was denied
        // ("Access to the path is denied"), so every screen sat in the honest
        // offline state and nothing worked. The logged-on user's session is an
        // Authenticated User: grant Authenticated Users read/write so the
        // owner's UI can connect. Deliberately NOT Everyone and NOT anonymous —
        // an authenticated local session is required to open the pipe at all,
        // and once connected, the fixed command set + total validation in
        // Dispatch() is the boundary on what any client can do.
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
                // on .NET Framework.
                server = NamedPipeServerStreamAcl.Create(Protocol.PipeName, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                await ServeSession(server, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { server?.Dispose(); return; }
            catch (Exception ex)
            {
                _core.Log.Append("service", "IPC session error: " + ex.Message);
                server?.Dispose();
            }
        }
    }

    private async Task ServeSession(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using (pipe)
        {
            while (pipe.IsConnected && !ct.IsCancellationRequested)
            {
                byte[]? payload;
                try { payload = await Framing.ReadMessageAsync(pipe, ct).ConfigureAwait(false); }
                catch (InvalidDataException)
                {
                    // Oversized or malformed frame: protocol violation — drop the session.
                    _core.Log.Append("service", "IPC client sent an oversized/malformed frame; session dropped.");
                    return;
                }
                if (payload == null) return;
                IpcResponse response = Dispatch(payload);
                byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(response, JsonOptions.Default);
                await Framing.WriteMessageAsync(pipe, bytes, ct).ConfigureAwait(false);
            }
        }
    }

    // ---------------- Dispatch + validation ----------------

    private IpcResponse Dispatch(byte[] payload)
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
            return _core.Scans.Start(payload.Mode, payload.Paths);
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

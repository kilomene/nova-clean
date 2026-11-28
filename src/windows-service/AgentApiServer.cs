using System.Net;
using System.Text;
using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Phase 9: localhost-only Agent Deep-Clean API.
///
/// - Binds ONLY http://127.0.0.1:47821/ — loopback, never a LAN/public address.
///   Remote reachability exists only through the service-supervised
///   cloudflared tunnel (TunnelSupervisor), which forwards the public
///   hostname to this loopback listener and nothing else.
/// - The listener does not even start unless the owner enabled Agent Access
///   (agentAccessEnabled setting, default FALSE) and the kill switch is off.
/// - Every request requires "Authorization: Bearer &lt;per-install token&gt;".
/// - EVERY request, allowed or denied, is appended to the audit log.
/// - The API can READ approval-gate state but can NEVER set consent, disengage
///   the kill switch, or rotate the token — those are named-pipe IPC commands
///   issued from the owner's local UI only.
/// </summary>
public sealed class AgentApiServer
{
    public const int Port = 47821;

    private readonly ServiceCore _core;
    private readonly AgentTokenStore _tokens;
    private readonly AgentAuditLog _audit;
    private HttpListener? _listener;
    private CancellationTokenSource? _cts;

    public AgentApiServer(ServiceCore core, AgentTokenStore tokens, AgentAuditLog audit)
    {
        _core = core;
        _tokens = tokens;
        _audit = audit;
    }

    public bool IsRunning => _listener != null && _listener.IsListening;

    public void Start()
    {
        if (IsRunning) return;
        _cts = new CancellationTokenSource();
        _listener = new HttpListener();
        _listener.Prefixes.Add("http://127.0.0.1:" + Port + "/");
        _listener.Start();
        var token = _cts.Token;
        Task.Run(delegate { AcceptLoop(token); });
        _audit.Append("allowed", "SYSTEM", "/agent/listener", "Agent API listener started on 127.0.0.1:" + Port + " (localhost only).");
    }

    public void Stop()
    {
        _core.Sessions.RevokeAll(); // listener down = every paired session revoked
        try { _cts?.Cancel(); } catch (Exception) { }
        try { _listener?.Stop(); } catch (Exception) { }
        try { _listener?.Close(); } catch (Exception) { }
        _listener = null;
    }

    private async Task AcceptLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener != null)
        {
            HttpListenerContext context;
            try { context = await _listener.GetContextAsync().ConfigureAwait(false); }
            catch (Exception) { return; } // listener stopped
            try { Handle(context); }
            catch (Exception ex)
            {
                _audit.Append("denied", context.Request.HttpMethod, context.Request.Url?.AbsolutePath ?? "",
                    "Unhandled handler error: " + ex.Message);
                TryWrite(context, 500, ErrorJson("internal_error", "Internal error."));
            }
        }
    }

    private void Handle(HttpListenerContext context)
    {
        var request = context.Request;
        string method = request.HttpMethod;
        string path = request.Url?.AbsolutePath ?? "";

        // --- Pairing exchange: the ONLY route that does not take a Bearer
        // header. The agent presents the per-install pairing token in the
        // body once and receives a 24-hour session token. Every attempt,
        // allowed or denied, is audited.
        if (method == "POST" && path == "/agent/pair")
        {
            HandlePair(context, method, path);
            return;
        }

        // --- Auth: the per-install token OR a live paired session token.
        // Denied requests are audited exactly like allowed ones.
        string? auth = request.Headers["Authorization"];
        string? presented = null;
        if (auth != null && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            presented = auth.Substring("Bearer ".Length).Trim();
        if (!_tokens.Validate(presented) && !_core.Sessions.Validate(presented))
        {
            _audit.Append("denied", method, path, "Missing or invalid bearer token.");
            TryWrite(context, 401, ErrorJson("unauthorized", "A valid Agent API bearer token is required."));
            return;
        }

        try
        {
            Route(context, method, path);
        }
        catch (Exception ex)
        {
            _audit.Append("denied", method, path, "Handler error: " + ex.Message);
            TryWrite(context, 500, ErrorJson("internal_error", "Internal error."));
        }
    }

    private void Route(HttpListenerContext context, string method, string path)
    {
        switch (method + " " + path)
        {
            case "GET /agent/health":
                _audit.Append("allowed", method, path, "Health report served.");
                TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(_core.BuildHealth(), JsonOptions.Default));
                break;

            case "POST /agent/scan":
                try
                {
                    var status = _core.Scans.Start("full", null); // deep clean = full scan
                    _audit.Append("allowed", method, path, "Deep scan (full) started.");
                    TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(status, JsonOptions.Default));
                }
                catch (InvalidOperationException ex)
                {
                    _audit.Append("refused", method, path, ex.Message);
                    TryWrite(context, 409, ErrorJson("conflict", ex.Message));
                }
                break;

            case "GET /agent/scan/status":
                _audit.Append("allowed", method, path, "Scan status served.");
                TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(_core.Scans.Status, JsonOptions.Default));
                break;

            case "GET /agent/traces":
                {
                    // Latest trace map = the detections of the most recent scan.
                    // Empty when no scan has produced detections — never fabricated.
                    var traces = _core.Scans.Status.Detections;
                    var payload = new Dictionary<string, object>
                    {
                        { "traces", traces },
                        { "note", "Trace map from the most recent scan. Empty when the last scan found nothing or no scan has run." }
                    };
                    _audit.Append("allowed", method, path, "Trace map served (" + traces.Length + " trace(s)).");
                    TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions.Default));
                    break;
                }

            case "POST /agent/remediation/propose":
                {
                    var plan = _core.Gate.Propose(_core.Scans.Status.Detections);
                    var payload = new Dictionary<string, object>
                    {
                        { "planId", plan.PlanId },
                        { "summary", plan.Summary },
                        { "actions", plan.Actions.Select(a => new Dictionary<string, string>
                            { { "type", a.Type }, { "path", a.Path }, { "reason", a.Reason } }).ToArray() },
                        { "consentRequired", true },
                        { "note", "Execution requires owner consent granted from the local NOVA Clean UI. The Agent API cannot grant consent." }
                    };
                    _audit.Append("allowed", method, path, "Remediation plan proposed: " + plan.PlanId + " (" + plan.Actions.Length + " action(s)).");
                    TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions.Default));
                    break;
                }

            case "POST /agent/remediation/execute":
                ExecuteRemediation(context, method, path);
                break;

            case "POST /agent/quarantine/list":
                _audit.Append("allowed", method, path, "Quarantine list served.");
                TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(
                    new QuarantineListResult { Items = _core.Quarantine.List() }, JsonOptions.Default));
                break;

            case "POST /agent/quarantine/restore":
            case "POST /agent/quarantine/delete":
                {
                    string? id = ReadIdField(context);
                    if (string.IsNullOrWhiteSpace(id))
                    {
                        _audit.Append("denied", method, path, "Missing id field.");
                        TryWrite(context, 400, ErrorJson("invalid_request", "Body must be JSON with an 'id' field (opaque quarantine id)."));
                        break;
                    }
                    bool ok;
                    string error;
                    if (path.EndsWith("restore", StringComparison.Ordinal))
                        ok = _core.Quarantine.Restore(id, out error);
                    else
                        ok = _core.Quarantine.Delete(id, out error);
                    if (!ok)
                    {
                        _audit.Append("refused", method, path, error);
                        TryWrite(context, 404, ErrorJson("not_found", error));
                        break;
                    }
                    _audit.Append("executed", method, path, "Quarantine item " + id + " " +
                        (path.EndsWith("restore", StringComparison.Ordinal) ? "restored." : "deleted."));
                    TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(
                        new Dictionary<string, object> { { "ok", true }, { "id", id } }, JsonOptions.Default));
                    break;
                }

            default:
                _audit.Append("denied", method, path, "Unknown agent endpoint.");
                TryWrite(context, 404, ErrorJson("not_found", "Unknown agent endpoint."));
                break;
        }
    }

    private void HandlePair(HttpListenerContext context, string method, string path)
    {
        string? pairingToken = ReadStringField(context, "pairingToken");
        if (string.IsNullOrEmpty(pairingToken) || !_tokens.Validate(pairingToken))
        {
            _audit.Append("denied", method, path, "Pairing refused: missing or invalid pairing token.");
            TryWrite(context, 401, ErrorJson("unauthorized", "Pairing requires the per-install pairing token."));
            return;
        }
        string session = _core.Sessions.Issue();
        var expiry = _core.Sessions.ExpiryOf(session);
        var settings = _core.State.GetSettings();
        var payload = new Dictionary<string, object>
        {
            { "sessionToken", session },
            { "expiresAtUtc", expiry?.ToString("o") ?? "" },
            { "hostname", settings.AgentTunnelHostname },
            { "apiBase", "http://127.0.0.1:" + Port },
            { "note", "Session valid 24 hours or until token rotation, kill switch, or listener stop — whichever comes first. Remediation execution still requires per-plan owner consent from the local UI." }
        };
        _audit.Append("allowed", method, path, "Pairing succeeded: session issued (expires " +
            (expiry?.ToString("o") ?? "unknown") + "). Pairing token itself is not stored by the agent beyond this exchange.");
        TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions.Default));
    }

    private void ExecuteRemediation(HttpListenerContext context, string method, string path)
    {
        string? planId = ReadStringField(context, "planId");
        if (string.IsNullOrWhiteSpace(planId))
        {
            _audit.Append("denied", method, path, "Execute called without planId.");
            TryWrite(context, 400, ErrorJson("invalid_request", "Body must be JSON with a 'planId' field."));
            return;
        }
        // The gate decides. The API holds no way to open it from here.
        if (!_core.Gate.TryConsumeForExecution(planId, out var actions, out string error))
        {
            _audit.Append("refused", method, path, "Execution refused: " + error);
            TryWrite(context, 403, ErrorJson("approval_gate_closed", error));
            return;
        }
        var results = new List<Dictionary<string, object>>();
        foreach (var action in actions)
        {
            var entry = new Dictionary<string, object> { { "type", action.Type }, { "path", action.Path } };
            try
            {
                if (action.Type == "quarantine-file" && File.Exists(action.Path))
                {
                    var item = _core.Quarantine.Add(action.Path, action.Reason);
                    entry["result"] = "quarantined";
                    entry["quarantineId"] = item.Id;
                }
                else
                {
                    entry["result"] = "skipped-file-not-present";
                }
            }
            catch (Exception ex)
            {
                entry["result"] = "failed: " + ex.Message;
            }
            results.Add(entry);
        }
        _audit.Append("executed", method, path, "Plan " + planId + " executed with owner consent (" +
            results.Count + " action(s)). Consent consumed.");
        var payload = new Dictionary<string, object>
        {
            { "planId", planId },
            { "executed", true },
            { "results", results.ToArray() },
            { "note", "Consent was consumed by this execution. A new plan and a new owner approval are required for any further remediation." }
        };
        TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions.Default));
    }

    private static string? ReadStringField(HttpListenerContext context, string field)
    {
        try
        {
            using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
            string body = reader.ReadToEnd();
            if (string.IsNullOrWhiteSpace(body)) return null;
            if (body.Length > Protocol.MaxMessageBytes) return null;
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
            if (doc.RootElement.TryGetProperty(field, out var value) && value.ValueKind == JsonValueKind.String)
                return value.GetString();
            return null;
        }
        catch (Exception) { return null; }
    }

    private static string? ReadIdField(HttpListenerContext context) => ReadStringField(context, "id");

    private static byte[] ErrorJson(string code, string message) =>
        JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            { "ok", false }, { "errorCode", code }, { "errorMessage", message }
        }, JsonOptions.Default);

    private static void TryWrite(HttpListenerContext context, int status, byte[] body)
    {
        try
        {
            context.Response.StatusCode = status;
            context.Response.ContentType = "application/json";
            context.Response.ContentLength64 = body.Length;
            context.Response.OutputStream.Write(body, 0, body.Length);
            context.Response.OutputStream.Close();
        }
        catch (Exception) { /* client disconnected */ }
    }
}

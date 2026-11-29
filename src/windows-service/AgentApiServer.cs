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
/// - Auth boundary (P1-005): the per-install token authenticates ONLY
///   POST /agent/pair. Every other route requires a live paired SESSION
///   token (AgentSessionStore) — the install token presented anywhere else
///   is a 401, exactly like any other invalid bearer.
/// - EVERY request, allowed or denied, is appended to the audit log.
/// - The API can READ approval-gate state but can NEVER set consent, disengage
///   the kill switch, or rotate the token — those are named-pipe IPC commands
///   issued from the owner's local UI only.
/// - Quarantine restore/delete (P1-004) are NOT direct routes: they are plan
///   actions (POST /agent/quarantine/plan) that execute only through
///   /agent/remediation/execute with owner consent. The old direct routes
///   remain as explicit 403 refusals so bearer-only attempts are auditable.
/// - Hardening (P1-014): requests are handled on worker tasks bounded by a
///   semaphore (8 concurrent); request bodies are capped at 64 KiB BEFORE
///   buffering (Content-Length pre-check + a capped streaming reader);
///   failed auth/pair attempts are rate-limited per remote endpoint
///   (5 failures within 10 minutes → 10-minute lockout, 429 + audit);
///   each request runs under a ~30 s timeout token.
/// </summary>
public sealed class AgentApiServer
{
    public const int Port = 47821;
    private const int MaxBodyBytes = Protocol.MaxMessageBytes; // 64 KiB, enforced before buffering
    private const int MaxConcurrentRequests = 8;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);

    private readonly ServiceCore _core;
    private readonly AgentTokenStore _tokens;
    private readonly AgentAuditLog _audit;
    private readonly SemaphoreSlim _workers = new SemaphoreSlim(MaxConcurrentRequests, MaxConcurrentRequests);
    private readonly AuthRateLimiter _rateLimiter = new AuthRateLimiter();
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
            try { await _workers.WaitAsync(ct).ConfigureAwait(false); }
            catch (Exception) { return; } // shutting down with a context in hand: drop it
            _ = Task.Run(async delegate
            {
                try
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(RequestTimeout);
                    await HandleAsync(context, timeout.Token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _audit.AppendOperation("", "anonymous", "none", "denied", context.Request.HttpMethod, context.Request.Url?.AbsolutePath ?? "",
                        "Unhandled handler error: " + ex.Message);
                    TryWrite(context, 500, ErrorJson("internal_error", "Internal error."));
                }
                finally { _workers.Release(); }
            });
        }
    }

    private async Task HandleAsync(HttpListenerContext context, CancellationToken ct)
    {
        var request = context.Request;
        string method = request.HttpMethod;
        string path = request.Url?.AbsolutePath ?? "";
        string endpoint = request.RemoteEndPoint?.ToString() ?? "unknown";
        var ctx = new OpContext
        {
            OperationId = IsValidOperationId(request.Headers["X-Nova-Operation-Id"])
                ? request.Headers["X-Nova-Operation-Id"]!
                : Guid.NewGuid().ToString("N"),
            Permission = PermissionFor(method, path)
        };
        try { context.Response.AddHeader("X-Nova-Operation-Id", ctx.OperationId); } catch (Exception) { }

        // Rate-limit lockout applies to every route, pairing included.
        if (_rateLimiter.IsLockedOut(endpoint))
        {
            _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Rate limit: endpoint " + endpoint + " is locked out after repeated failed auth/pair attempts.");
            TryWrite(context, 429, ErrorJson("rate_limited", "Too many failed authentication attempts. Try again later."));
            return;
        }

        // Body first (POST routes): the 64 KiB cap is enforced BEFORE the
        // body is buffered — oversized requests are rejected unread/uncounted.
        JsonDocument? body = null;
        if (method == "POST")
        {
            string? raw = await ReadBodyCappedAsync(context, ct).ConfigureAwait(false);
            if (raw == null)
            {
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Request body exceeded the 64 KiB cap or the request timed out; rejected before buffering.");
                TryWrite(context, 413, ErrorJson("body_too_large", "Request body exceeds the 64 KiB limit."));
                return;
            }
            if (!string.IsNullOrWhiteSpace(raw))
            {
                try { body = JsonDocument.Parse(raw); }
                catch (Exception) { body = null; } // malformed JSON: field reads below return null, routes refuse
            }
        }

        try
        {
            // --- Pairing exchange: the ONLY route the install token
            // authenticates, and the only route without a Bearer header. The
            // agent presents the per-install pairing token in the body once
            // and receives a 24-hour session token. Every attempt audited.
            if (method == "POST" && path == "/agent/pair")
            {
                HandlePair(context, method, path, endpoint, body, ctx);
                return;
            }

            // --- Auth: a live paired SESSION token only (P1-005). The
            // install token is NOT a bearer credential here.
            string? auth = request.Headers["Authorization"];
            string? presented = null;
            if (auth != null && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                presented = auth.Substring("Bearer ".Length).Trim();
            if (!_core.Sessions.TryValidate(presented, out string identity))
            {
                bool lockedNow = _rateLimiter.RecordFailure(endpoint);
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Missing or invalid session token." +
                    (lockedNow ? " Endpoint " + endpoint + " locked out for 10 minutes after repeated failures." : ""));
                TryWrite(context, 401, ErrorJson("unauthorized", "A valid paired session token is required. The install token only authenticates POST /agent/pair."));
                return;
            }
            ctx.Identity = identity;

            Route(context, method, path, body, ctx);
        }
        catch (Exception ex)
        {
            _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Handler error: " + ex.Message);
            TryWrite(context, 500, ErrorJson("internal_error", "Internal error."));
        }
        finally { body?.Dispose(); }
    }

    /// <summary>
    /// Reads a request body under the hard cap. Returns null when the body is
    /// over the cap (or the request times out): a declared Content-Length over
    /// the cap is rejected WITHOUT reading; an unknown length is streamed
    /// through a counting reader that aborts the moment the cap is passed —
    /// the body is never buffered unbounded.
    /// </summary>
    private static async Task<string?> ReadBodyCappedAsync(HttpListenerContext context, CancellationToken ct)
    {
        var request = context.Request;
        if (request.ContentLength64 > MaxBodyBytes) return null;
        try
        {
            using var ms = new MemoryStream();
            byte[] buffer = new byte[8192];
            long total = 0;
            while (true)
            {
                int n = await request.InputStream.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false);
                if (n == 0) break;
                total += n;
                if (total > MaxBodyBytes) return null;
                ms.Write(buffer, 0, n);
            }
            return Encoding.UTF8.GetString(ms.ToArray());
        }
        catch (Exception) { return null; }
    }

    private void Route(HttpListenerContext context, string method, string path, JsonDocument? body, OpContext ctx)
    {
        switch (method + " " + path)
        {
            case "GET /agent/health":
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Health report served.");
                TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(_core.BuildHealth(), JsonOptions.Default));
                break;

            case "POST /agent/scan":
                {
                    // Phase 7 section 3/4: the scan request is VALIDATED.
                    // mode is quick | full | custom (default full, the
                    // historical deep clean); custom requires a bounded
                    // paths array and hands it to the same ScanManager
                    // rules the local UI uses (max 32 paths, real
                    // directories only). Anything else is refused and
                    // audited, and nothing starts.
                    string mode = GetStringField(body, "mode") ?? "full";
                    string[]? scanPaths = null;
                    string? scanError = null;
                    if (mode != "quick" && mode != "full" && mode != "custom")
                        scanError = "mode must be \"quick\", \"full\" or \"custom\".";
                    else if (mode == "custom")
                    {
                        var list = GetStringArrayField(body, "paths");
                        if (list == null || list.Length == 0 || list.Length > Protocol.MaxCustomPaths ||
                            list.Any(s => string.IsNullOrWhiteSpace(s) || s.Length > 512))
                            scanError = "custom mode requires a 'paths' array of 1.." + Protocol.MaxCustomPaths + " non-empty paths (max 512 chars each).";
                        else scanPaths = list;
                    }
                    else if (GetStringArrayField(body, "paths") is { Length: > 0 })
                        scanError = "paths may only be supplied with mode \"custom\".";
                    if (scanError != null)
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Scan request refused validation: " + scanError);
                        TryWrite(context, 400, ErrorJson("invalid_request", scanError));
                        break;
                    }
                    try
                    {
                        var status = _core.Scans.Start(mode, scanPaths);
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Scan started (mode " + mode + ") by operation " + ctx.OperationId + ".");
                        TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(status, JsonOptions.Default));
                    }
                    catch (InvalidOperationException ex)
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "refused", method, path, ex.Message);
                        TryWrite(context, 409, ErrorJson("conflict", ex.Message));
                    }
                    catch (ArgumentException ex)
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Scan request refused: " + ex.Message);
                        TryWrite(context, 400, ErrorJson("invalid_request", ex.Message));
                    }
                    break;
                }

            case "GET /agent/scan/status":
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Scan status served.");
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
                    _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Trace map served (" + traces.Length + " trace(s)).");
                    TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions.Default));
                    break;
                }

            case "POST /agent/remediation/propose":
                {
                    var plan = _core.Gate.Propose(_core.Scans.Status.Detections);
                    _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Remediation plan proposed: " + plan.PlanId + " (" + plan.Actions.Length + " action(s)).");
                    TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(PlanPayload(plan), JsonOptions.Default));
                    break;
                }

            case "POST /agent/investigate":
                {
                    // Phase 7 section 3: evidence collection + persistence
                    // analysis through the real Phase 5 investigation path
                    // (live persistence collection, detection attribution,
                    // security findings). Read-only: it changes nothing.
                    try
                    {
                        var investigation = _core.Remediation.InvestigateLive();
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Persistence investigation served: " + investigation.TotalEntries +
                            " entries, " + investigation.AttributedCount + " attributed to detections, assessment " + investigation.SevereAssessment + ".");
                        TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(investigation, JsonOptions.Default));
                    }
                    catch (Exception ex)
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Investigation failed: " + ex.Message);
                        TryWrite(context, 500, ErrorJson("internal_error", "Investigation failed: " + ex.Message));
                    }
                    break;
                }

            case "POST /agent/remediation/plan":
                {
                    // Phase 7 section 3: a full remediation plan for one
                    // of the last scan's detections, built by the Phase 5
                    // remediation service (engine trace map, persistence
                    // attribution, hash bound identities). Proposing
                    // changes nothing; execution still needs owner
                    // consent for THIS plan id.
                    string? detectionPath = GetStringField(body, "detectionPath");
                    if (string.IsNullOrWhiteSpace(detectionPath))
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Remediation plan request missing detectionPath.");
                        TryWrite(context, 400, ErrorJson("invalid_request", "Body must be JSON with a 'detectionPath' field naming one of the last scan's detections."));
                        break;
                    }
                    try
                    {
                        var plan = _core.Remediation.ProposeLivePlan(detectionPath);
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Remediation plan proposed: " + plan.PlanId + " (" + plan.Actions.Length + " action(s)) for " + detectionPath + ". Execution requires owner consent.");
                        TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(PlanPayload(plan), JsonOptions.Default));
                    }
                    catch (ArgumentException ex)
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "refused", method, path, "Remediation plan refused: " + ex.Message);
                        TryWrite(context, 404, ErrorJson("not_found", ex.Message));
                    }
                    catch (InvalidOperationException ex)
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "refused", method, path, "Remediation plan refused: " + ex.Message);
                        TryWrite(context, 409, ErrorJson("conflict", ex.Message));
                    }
                    break;
                }

            case "POST /agent/report":
                {
                    // Phase 7 section 3: the agent's report — assembled
                    // ONLY from live service state (health, scan status,
                    // agent status, remediation status). It claims
                    // exactly what the service reports, nothing more.
                    var report = new Dictionary<string, object>
                    {
                        { "operationId", ctx.OperationId },
                        { "identity", ctx.Identity },
                        { "generatedAtUtc", DateTimeOffset.UtcNow.ToString("o") },
                        { "health", _core.BuildHealth() },
                        { "scanStatus", _core.Scans.Status },
                        { "agentStatus", _core.BuildAgentStatus() },
                        { "remediationStatus", _core.Remediation.Status(
                            _core.SelfProtection.Status + " — " + _core.SelfProtection.Detail) },
                        { "note", "Every value in this report was read from the running service at generation time. The agent performed no operation to produce it and claims none." }
                    };
                    _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Agent report served (operation " + ctx.OperationId + ").");
                    TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(report, JsonOptions.Default));
                    break;
                }

            case "POST /agent/remediation/execute":
                ExecuteRemediation(context, method, path, body, ctx);
                break;

            case "POST /agent/quarantine/list":
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Quarantine list served.");
                TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(
                    new QuarantineListResult { Items = _core.Quarantine.List() }, JsonOptions.Default));
                break;

            case "POST /agent/quarantine/plan":
                {
                    // P1-004: restore/delete are proposed as plan actions and
                    // execute ONLY through /agent/remediation/execute with
                    // owner consent. This route changes nothing by itself.
                    string? id = GetStringField(body, "id");
                    string? action = GetStringField(body, "action");
                    if (string.IsNullOrWhiteSpace(id) || (action != "restore" && action != "delete"))
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Quarantine plan request missing a valid id/action.");
                        TryWrite(context, 400, ErrorJson("invalid_request", "Body must be JSON with an 'id' field (opaque quarantine id) and an 'action' field: \"restore\" or \"delete\"."));
                        break;
                    }
                    var item = _core.Quarantine.List().FirstOrDefault(i => i.Id == id);
                    if (item == null)
                    {
                        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "refused", method, path, "Quarantine plan refused: no item with id " + id + ".");
                        TryWrite(context, 404, ErrorJson("not_found", "No quarantine item with that id."));
                        break;
                    }
                    var plan = _core.Gate.ProposeQuarantineAction(action == "restore" ? "quarantine-restore" : "quarantine-delete", item);
                    _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Quarantine " + action + " plan proposed: " + plan.PlanId + " for item " + id + " (" + item.OriginalPath + ", sha256 " + item.Sha256 + "). Execution requires owner consent.");
                    TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(PlanPayload(plan), JsonOptions.Default));
                    break;
                }

            case "POST /agent/quarantine/restore":
            case "POST /agent/quarantine/delete":
                // P1-004: bearer auth alone must NEVER restore or delete.
                // These routes exist only as explicit, audited refusals.
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "refused", method, path, "Direct quarantine " +
                    (path.EndsWith("restore", StringComparison.Ordinal) ? "restore" : "delete") +
                    " refused: restore/delete require a consented plan (POST /agent/quarantine/plan, then /agent/remediation/execute after owner consent).");
                TryWrite(context, 403, ErrorJson("approval_gate_closed",
                    "Quarantine restore/delete cannot execute on bearer auth alone. Propose a plan via POST /agent/quarantine/plan and execute it with owner consent."));
                break;

            default:
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Unknown agent endpoint.");
                TryWrite(context, 404, ErrorJson("not_found", "Unknown agent endpoint."));
                break;
        }
    }

    private static Dictionary<string, object> PlanPayload(AgentGate.PlanSnapshot plan)
    {
        return new Dictionary<string, object>
        {
            { "planId", plan.PlanId },
            { "summary", plan.Summary },
            { "proposedAtUtc", plan.ProposedAtUtc.ToString("o") },
            { "expiresAtUtc", plan.ExpiresAtUtc.ToString("o") },
            { "actions", plan.Actions.Select(a => new Dictionary<string, object?>
                {
                    { "type", a.Type }, { "path", a.Path }, { "reason", a.Reason },
                    { "quarantineId", a.QuarantineId }, { "sha256", a.Sha256 },
                    { "sizeBytes", a.SizeBytes }, { "detectionName", a.DetectionName },
                    { "severity", a.Severity }, { "confidence", a.Confidence },
                    { "impact", a.Impact }, { "recovery", a.Recovery }
                }).ToArray() },
            { "consentRequired", true },
            { "note", "Execution requires owner consent granted from the local NOVA Clean UI, within 15 minutes of proposal. The Agent API cannot grant consent." }
        };
    }

    private void HandlePair(HttpListenerContext context, string method, string path, string endpoint, JsonDocument? body, OpContext ctx)
    {
        string? pairingToken = GetStringField(body, "pairingToken");
        if (string.IsNullOrEmpty(pairingToken) || !_tokens.Validate(pairingToken))
        {
            bool lockedNow = _rateLimiter.RecordFailure(endpoint);
            _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Pairing refused: missing or invalid pairing token." +
                (lockedNow ? " Endpoint " + endpoint + " locked out for 10 minutes after repeated failures." : ""));
            TryWrite(context, 401, ErrorJson("unauthorized", "Pairing requires the per-install pairing token."));
            return;
        }
        string session = _core.Sessions.Issue();
        ctx.Identity = AgentSessionStore.Fingerprint(session);
        var expiry = _core.Sessions.ExpiryOf(session);
        var settings = _core.State.GetSettings();
        var payload = new Dictionary<string, object>
        {
            { "operationId", ctx.OperationId },
            { "identity", ctx.Identity },
            { "sessionToken", session },
            { "expiresAtUtc", expiry?.ToString("o") ?? "" },
            { "hostname", settings.AgentTunnelHostname },
            { "apiBase", "http://127.0.0.1:" + Port },
            { "note", "Session valid 24 hours or until token rotation, kill switch, or listener stop — whichever comes first. Remediation execution still requires per-plan owner consent from the local UI." }
        };
        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "allowed", method, path, "Pairing succeeded: session issued (expires " +
            (expiry?.ToString("o") ?? "unknown") + "). Pairing token itself is not stored by the agent beyond this exchange.");
        TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions.Default));
    }

    private void ExecuteRemediation(HttpListenerContext context, string method, string path, JsonDocument? body, OpContext ctx)
    {
        string? planId = GetStringField(body, "planId");
        if (string.IsNullOrWhiteSpace(planId))
        {
            _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Execute called without planId.");
            TryWrite(context, 400, ErrorJson("invalid_request", "Body must be JSON with a 'planId' field."));
            return;
        }
        // Phase 5: a remediation plan (built by the engine's trace map and
        // proposed via recovery.plan / recovery.offlinePlan) executes
        // through the remediation service — journaling, backups and
        // post-clean verification live there. It consumes the gate itself,
        // under exactly the same consent + identity rules.
        if (_core.Remediation.HasContext(planId))
        {
            try
            {
                var outcome = _core.Remediation.Execute(planId);
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "executed", method, path, "Remediation plan " + planId +
                    " executed with owner consent: verification " + outcome.VerificationState +
                    ", traces remaining " + outcome.TracesRemaining + ". Consent consumed.");
                var remediationPayload = new Dictionary<string, object>
                {
                    { "planId", planId },
                    { "executed", true },
                    { "results", outcome.ActionResults },
                    { "verificationState", outcome.VerificationState },
                    { "tracesRemaining", outcome.TracesRemaining },
                    { "remainingTraces", outcome.RemainingTraces },
                    { "pendingBootActions", outcome.PendingBootActions },
                    { "note", outcome.Message }
                };
                TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(remediationPayload, JsonOptions.Default));
            }
            catch (InvalidOperationException ex)
            {
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "refused", method, path, "Remediation execution refused: " + ex.Message);
                TryWrite(context, 403, ErrorJson("approval_gate_closed", ex.Message));
            }
            catch (ArgumentException ex)
            {
                _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "denied", method, path, "Remediation execution refused: " + ex.Message);
                TryWrite(context, 400, ErrorJson("invalid_request", ex.Message));
            }
            return;
        }
        // The gate decides — and re-verifies plan expiry and every file
        // target's hash before consuming. The API holds no way to open it.
        if (!_core.Gate.TryConsumeForExecution(planId, out var actions, out string error))
        {
            _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "refused", method, path, "Execution refused: " + error);
            TryWrite(context, 403, ErrorJson("approval_gate_closed", error));
            return;
        }
        var results = new List<Dictionary<string, object>>();
        foreach (var action in actions)
        {
            var entry = new Dictionary<string, object>
            {
                { "type", action.Type }, { "path", action.Path }, { "sha256", action.Sha256 ?? "" }
            };
            try
            {
                if (action.Type == "quarantine-file")
                {
                    if (File.Exists(action.Path))
                    {
                        var item = _core.Quarantine.Add(action.Path, action.Reason);
                        entry["result"] = "quarantined";
                        entry["quarantineId"] = item.Id;
                    }
                    else entry["result"] = "skipped-file-not-present";
                }
                else if (action.Type == "quarantine-restore" || action.Type == "quarantine-delete")
                {
                    entry["quarantineId"] = action.QuarantineId;
                    var item = _core.Quarantine.List().FirstOrDefault(i => i.Id == action.QuarantineId);
                    if (item == null)
                    {
                        entry["result"] = "failed: quarantine item no longer exists";
                    }
                    else if (action.Sha256 != null &&
                             !string.Equals(item.Sha256, action.Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        entry["result"] = "refused: quarantine index hash no longer matches the approved hash";
                    }
                    else if (action.Type == "quarantine-restore" && action.Sha256 != null &&
                             !VerifyStoredObjectHash(action.QuarantineId, action.Sha256))
                    {
                        // Belt and braces (the store's Restore also verifies):
                        // the stored object's CURRENT bytes must still be the
                        // exact bytes the owner approved.
                        entry["result"] = "refused: stored object hash mismatch";
                    }
                    else
                    {
                        bool ok = action.Type == "quarantine-restore"
                            ? _core.Quarantine.Restore(action.QuarantineId, out string rErr)
                            : _core.Quarantine.Delete(action.QuarantineId, out rErr);
                        entry["result"] = ok
                            ? (action.Type == "quarantine-restore" ? "restored" : "deleted")
                            : "failed: " + rErr;
                    }
                }
                else entry["result"] = "skipped-unknown-action-type";
            }
            catch (Exception ex)
            {
                entry["result"] = "failed: " + ex.Message;
            }
            results.Add(entry);
        }
        // The audit record for an executed plan carries every action's hash,
        // so the trail proves WHICH bytes the owner's approval covered.
        string hashTrail = string.Join("; ", actions.Select(a =>
            a.Type + " " + (a.Type == "quarantine-file" ? a.Path : a.QuarantineId) + " sha256=" + (a.Sha256 ?? "none")));
        _audit.AppendOperation(ctx.OperationId, ctx.Identity, ctx.Permission, "executed", method, path, "Plan " + planId + " executed with owner consent (" +
            results.Count + " action(s)). Consent consumed. Actions: " + hashTrail);
        var payload = new Dictionary<string, object>
        {
            { "planId", planId },
            { "executed", true },
            { "results", results.ToArray() },
            { "note", "Consent was consumed by this execution. A new plan and a new owner approval are required for any further remediation." }
        };
        TryWrite(context, 200, JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions.Default));
    }

    /// <summary>Hashes the stored quarantine object (streaming) and compares it to the approved hash.</summary>
    private bool VerifyStoredObjectHash(string quarantineId, string expectedSha256)
    {
        string stored = Path.Combine(_core.DataDir, "quarantine", quarantineId + ".quarantined");
        return AgentGate.TryHashFile(stored, out string current, out _) &&
               string.Equals(current, expectedSha256, StringComparison.OrdinalIgnoreCase);
    }

    private static string[]? GetStringArrayField(JsonDocument? body, string field)
    {
        if (body == null || body.RootElement.ValueKind != JsonValueKind.Object) return null;
        if (!body.RootElement.TryGetProperty(field, out var value) || value.ValueKind != JsonValueKind.Array) return null;
        var list = new List<string>();
        foreach (var el in value.EnumerateArray())
        {
            if (el.ValueKind != JsonValueKind.String) return null;
            list.Add(el.GetString() ?? "");
        }
        return list.ToArray();
    }

    private static string? GetStringField(JsonDocument? body, string field)
    {
        if (body == null || body.RootElement.ValueKind != JsonValueKind.Object) return null;
        if (body.RootElement.TryGetProperty(field, out var value) && value.ValueKind == JsonValueKind.String)
            return value.GetString();
        return null;
    }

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

    /// <summary>
    /// Phase 7 section 4: the per-operation record context. EVERY remote
    /// operation carries an operation id (the client's
    /// X-Nova-Operation-Id header when it is a bounded token, otherwise a
    /// service generated GUID), the authenticated identity behind it (a
    /// session fingerprint, never a token) and the permission level it
    /// runs under. The id is echoed in the X-Nova-Operation-Id response
    /// header and written into every audit record the operation produces,
    /// so a client can prove from the log alone what ran, for whom, at
    /// what level, and how it ended.
    /// </summary>
    private sealed class OpContext
    {
        public string OperationId = "";
        public string Identity = "anonymous";
        public string Permission = "none";
    }

    private static string PermissionFor(string method, string path) => path switch
    {
        "/agent/pair" => "pairing",
        "/agent/remediation/execute" => "session-execute-consented",
        "/agent/quarantine/restore" or "/agent/quarantine/delete" => "session-execute-consented",
        "/agent/scan" => "session-operate",
        "/agent/investigate" => "session-investigate",
        "/agent/remediation/propose" or "/agent/remediation/plan" or "/agent/quarantine/plan" => "session-plan",
        _ => method == "GET" || path == "/agent/quarantine/list" || path == "/agent/report"
            ? "session-read" : "session-operate",
    };

    private static bool IsValidOperationId(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64) return false;
        foreach (char c in value)
            if (!char.IsLetterOrDigit(c) && c != '-' && c != '_' && c != '.') return false;
        return true;
    }

    /// <summary>
    /// Per-endpoint failed-auth lockout (P1-014): 5 failed auth/pair attempts
    /// within a 10-minute window lock the endpoint out for 10 minutes.
    /// </summary>
    private sealed class AuthRateLimiter
    {
        private const int MaxFailures = 5;
        private static readonly TimeSpan Window = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan Lockout = TimeSpan.FromMinutes(10);

        private sealed class Entry
        {
            public readonly List<DateTimeOffset> Failures = new List<DateTimeOffset>();
            public DateTimeOffset LockedUntil;
        }

        private readonly object _lock = new object();
        private readonly Dictionary<string, Entry> _entries = new Dictionary<string, Entry>();

        public bool IsLockedOut(string endpoint)
        {
            lock (_lock)
            {
                return _entries.TryGetValue(endpoint, out var e) && e.LockedUntil > DateTimeOffset.UtcNow;
            }
        }

        /// <summary>Records a failure. Returns true when THIS failure triggered the lockout.</summary>
        public bool RecordFailure(string endpoint)
        {
            lock (_lock)
            {
                var now = DateTimeOffset.UtcNow;
                if (!_entries.TryGetValue(endpoint, out var e)) { e = new Entry(); _entries[endpoint] = e; }
                if (e.LockedUntil > now) return false; // already locked; don't extend on every hit
                e.Failures.RemoveAll(t => now - t > Window);
                e.Failures.Add(now);
                if (e.Failures.Count >= MaxFailures)
                {
                    e.LockedUntil = now.Add(Lockout);
                    e.Failures.Clear();
                    return true;
                }
                return false;
            }
        }
    }
}

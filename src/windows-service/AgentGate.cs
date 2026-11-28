using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Per-install Agent API token. Generated on first run (32 random bytes, hex),
/// stored ONLY in agent-token.txt inside the service data dir, never logged,
/// never returned by any API. Rotation replaces the file; the old token stops
/// working immediately because the server reads the current value per request.
/// </summary>
public sealed class AgentTokenStore
{
    private readonly string _path;
    private readonly object _lock = new object();

    public AgentTokenStore(string dataDir)
    {
        Directory.CreateDirectory(dataDir);
        _path = Path.Combine(dataDir, "agent-token.txt");
        EnsureExists();
    }

    private void EnsureExists()
    {
        lock (_lock)
        {
            if (!File.Exists(_path) || string.IsNullOrWhiteSpace(File.ReadAllText(_path)))
                WriteNewLocked();
        }
    }

    private void WriteNewLocked()
    {
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string tmp = _path + ".tmp";
        File.WriteAllText(tmp, token);
        File.Move(tmp, _path, true);
    }

    public string Current
    {
        get { lock (_lock) { return File.ReadAllText(_path).Trim(); } }
    }

    public void Rotate()
    {
        lock (_lock) { WriteNewLocked(); }
    }

    /// <summary>Length check, then a fixed-time comparison over the token bytes.</summary>
    public bool Validate(string? presented)
    {
        if (string.IsNullOrEmpty(presented)) return false;
        string current = Current;
        byte[] a = Encoding.UTF8.GetBytes(presented);
        byte[] b = Encoding.UTF8.GetBytes(current);
        if (a.Length != b.Length) return false;
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}

/// <summary>
/// Append-only JSONL audit log for the Agent API (agent-audit.jsonl).
/// EVERY request — allowed or denied — is recorded before routing completes.
/// </summary>
public sealed class AgentAuditLog
{
    private readonly string _path;
    private readonly object _lock = new object();

    public AgentAuditLog(string dataDir)
    {
        Directory.CreateDirectory(dataDir);
        _path = Path.Combine(dataDir, "agent-audit.jsonl");
    }

    public void Append(string outcome, string method, string path, string detail)
    {
        var entry = new AuditEntryDto
        {
            AtUtc = DateTimeOffset.UtcNow,
            Outcome = outcome,
            Method = method,
            Path = path,
            Detail = detail
        };
        lock (_lock)
        {
            try { File.AppendAllText(_path, JsonSerializer.Serialize(entry, JsonOptions.Default) + "\n"); }
            catch (Exception) { /* audit write failure must not crash the API; IPC status still reports state */ }
        }
    }

    public AuditEntryDto[] ReadRecent(int max)
    {
        if (max < 1) max = 1;
        if (max > 200) max = 200;
        var all = new List<AuditEntryDto>();
        lock (_lock)
        {
            try
            {
                if (!File.Exists(_path)) return Array.Empty<AuditEntryDto>();
                foreach (string line in File.ReadLines(_path))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    var e = JsonSerializer.Deserialize<AuditEntryDto>(line, JsonOptions.Default);
                    if (e != null) all.Add(e);
                }
            }
            catch (Exception) { return Array.Empty<AuditEntryDto>(); }
        }
        if (all.Count > max) all.RemoveRange(0, all.Count - max);
        return all.ToArray();
    }
}

/// <summary>
/// THE APPROVAL GATE — the core Phase 9 safety design.
///
/// Remediation execution through the Agent API is refused unless BOTH hold:
///   (a) a plan was proposed in this service session, and
///   (b) the owner consent flag is set FOR THAT PLAN.
/// Consent can only be set from the local UI over the named-pipe IPC
/// (agent.consent) — the Agent API exposes no route that sets it; it can only
/// read gate state. One plan = one consent: execution consumes the consent and
/// clears the proposed plan, so a second execution needs a fresh propose and a
/// fresh owner approval. The kill switch (agent.killswitch via IPC) clears the
/// plan + consent and blocks the API until the owner re-enables Agent Access.
/// </summary>
public sealed class AgentGate
{
    private readonly object _lock = new object();
    private string _planId = "";
    private string _planSummary = "";
    private List<PlanAction> _actions = new List<PlanAction>();
    private bool _consentGranted;

    public sealed class PlanAction
    {
        /// <summary>quarantine-file: move a path FROM THE SERVICE'S OWN last-scan detections into quarantine.</summary>
        public string Type = "";
        public string Path = "";
        public string Reason = "";
    }

    public sealed class PlanSnapshot
    {
        public string PlanId = "";
        public string Summary = "";
        public PlanAction[] Actions = Array.Empty<PlanAction>();
    }

    /// <summary>Creates a plan from the service's own last-scan detections. Agent input never names the paths.</summary>
    public PlanSnapshot Propose(DetectionDto[] detections)
    {
        var actions = new List<PlanAction>();
        foreach (var d in detections)
        {
            if (File.Exists(d.Path))
                actions.Add(new PlanAction { Type = "quarantine-file", Path = d.Path, Reason = "Agent remediation: " + d.Name });
        }
        string summary = actions.Count == 0
            ? "No remediation actions available: the last scan reported no detections with files still present. Executing this plan changes nothing."
            : "Quarantine " + actions.Count + " file(s) detected by the last scan.";
        lock (_lock)
        {
            _planId = Guid.NewGuid().ToString("N");
            _planSummary = summary;
            _actions = actions;
            _consentGranted = false; // a new plan always starts unconsented
            return SnapshotLocked();
        }
    }

    private PlanSnapshot SnapshotLocked() => new PlanSnapshot
    {
        PlanId = _planId,
        Summary = _planSummary,
        Actions = _actions.ToArray()
    };

    public PlanSnapshot? CurrentPlan
    {
        get { lock (_lock) { return _planId.Length == 0 ? null : SnapshotLocked(); } }
    }

    public bool ConsentGranted
    {
        get { lock (_lock) { return _consentGranted && _planId.Length > 0; } }
    }

    /// <summary>Owner-only, called exclusively from the IPC handler. Consent binds to one plan id.</summary>
    public bool SetConsent(bool granted, string planId, out string error)
    {
        error = "";
        lock (_lock)
        {
            if (_planId.Length == 0) { error = "No plan has been proposed in this session."; return false; }
            if (planId != _planId) { error = "Consent planId does not match the pending plan."; return false; }
            _consentGranted = granted;
            return true;
        }
    }

    /// <summary>Atomically checks the gate and, if open, consumes consent + plan and returns the actions.</summary>
    public bool TryConsumeForExecution(string planId, out PlanAction[] actions, out string error)
    {
        actions = Array.Empty<PlanAction>();
        error = "";
        lock (_lock)
        {
            if (_planId.Length == 0) { error = "No plan has been proposed in this session."; return false; }
            if (planId != _planId) { error = "planId does not match the pending plan."; return false; }
            if (!_consentGranted) { error = "Owner consent has not been granted for this plan. Consent is set only from the local NOVA Clean UI."; return false; }
            actions = _actions.ToArray();
            // One plan = one consent: both are consumed by this execution.
            _planId = "";
            _planSummary = "";
            _actions = new List<PlanAction>();
            _consentGranted = false;
            return true;
        }
    }

    /// <summary>Kill switch / shutdown: clears plan and consent.</summary>
    public void Clear()
    {
        lock (_lock)
        {
            _planId = "";
            _planSummary = "";
            _actions = new List<PlanAction>();
            _consentGranted = false;
        }
    }
}

/// <summary>
/// Paired agent sessions (Phase 9 tunnel milestone — pairing flow).
///
/// Pairing exchange: the agent presents the per-install pairing token ONCE
/// to POST /agent/pair and receives a session token (32 random bytes, hex).
/// Sessions live in memory only, expire after 24 hours, and are revoked in
/// bulk by token rotation, the kill switch, or listener stop — a service
/// restart also drops them, which fails safe. Validation is constant-time
/// per candidate. Mirrors the Rust reference state machine
/// (agent_proto.rs: pair / paired_session_valid / revocation on rotate and
/// kill switch), whose integration test proves the flow's safety rules.
/// </summary>
public sealed class AgentSessionStore
{
    private sealed class Session
    {
        public string Token = "";
        public DateTimeOffset ExpiresAtUtc;
    }

    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);
    private readonly object _lock = new object();
    private readonly List<Session> _sessions = new List<Session>();

    public string Issue()
    {
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        lock (_lock)
        {
            PruneLocked();
            _sessions.Add(new Session { Token = token, ExpiresAtUtc = DateTimeOffset.UtcNow.Add(Lifetime) });
        }
        return token;
    }

    public DateTimeOffset? ExpiryOf(string token)
    {
        lock (_lock)
        {
            foreach (var s in _sessions)
                if (FixedEquals(s.Token, token)) return s.ExpiresAtUtc;
            return null;
        }
    }

    public bool Validate(string? presented)
    {
        if (string.IsNullOrEmpty(presented)) return false;
        lock (_lock)
        {
            PruneLocked();
            foreach (var s in _sessions)
                if (FixedEquals(s.Token, presented)) return true;
            return false;
        }
    }

    public int ActiveCount
    {
        get { lock (_lock) { PruneLocked(); return _sessions.Count; } }
    }

    public void RevokeAll()
    {
        lock (_lock) { _sessions.Clear(); }
    }

    private void PruneLocked()
    {
        var now = DateTimeOffset.UtcNow;
        _sessions.RemoveAll(s => s.ExpiresAtUtc <= now);
    }

    private static bool FixedEquals(string a, string b)
    {
        byte[] x = Encoding.UTF8.GetBytes(a);
        byte[] y = Encoding.UTF8.GetBytes(b);
        return x.Length == y.Length && CryptographicOperations.FixedTimeEquals(x, y);
    }
}

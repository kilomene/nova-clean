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
///
/// P1-005: the stored token is protected at rest with DPAPI
/// (CryptProtectData with CRYPTPROTECT_LOCAL_MACHINE = LocalMachine scope)
/// — the file holds the base64 of the protected bytes, never the plaintext
/// token. Migration: a legacy plaintext token file (64 hex chars) is still
/// honoured ONCE — it is read, then immediately rewritten in protected form.
/// NOTE: System.Security.Cryptography.ProtectedData does NOT compile in
/// this zero-package project (it is a NuGet package, CS0103 — verified by
/// build), so DPAPI is reached by P/Invoke to crypt32.dll instead, the same
/// pattern ScmHost uses for advapi32. No package was added.
/// The install token authenticates ONLY the pairing exchange
/// (POST /agent/pair); every other Agent API route requires a session token
/// (enforced in AgentApiServer).
/// </summary>
public sealed class AgentTokenStore
{
    private readonly string _path;
    private readonly object _lock = new object();
    private bool _healthy = true;
    private string? _lastError;

    /// <summary>
    /// False when the token file could not be read, created or migrated
    /// (at construction, or on a later access). While false, pairing is
    /// unavailable: <see cref="Validate"/> fails closed and
    /// <see cref="Current"/> is empty. ServiceCore surfaces this in the
    /// agent status and health, and holds the Agent API listener down —
    /// the agent surface degrades, the rest of the service runs normally.
    /// Mirrors AgentAuditLog's Healthy/LastError reporting pattern.
    /// </summary>
    public bool Healthy { get { lock (_lock) { return _healthy; } } }

    /// <summary>Why the store is unhealthy, or null while healthy.</summary>
    public string? LastError { get { lock (_lock) { return _lastError; } } }

    public AgentTokenStore(string dataDir)
    {
        _path = Path.Combine(dataDir, "agent-token.txt");
        // v0.9.1: construction must NEVER throw. On the owner's PC a
        // locked agent-token.txt (its state changed during permission
        // repair work on the data directory) threw out of this
        // constructor — File.ReadAllText in EnsureExists — and took the
        // ENTIRE service down inside ServiceCore construction, antivirus
        // protection included, before ScmHost even ran. A token file
        // that cannot be read, created or migrated is a state to report
        // (Healthy == false with the reason), never an exception to
        // propagate: the agent surface degrades, everything else runs.
        try
        {
            Directory.CreateDirectory(dataDir);
            EnsureExists();
        }
        catch (Exception ex)
        {
            _healthy = false;
            _lastError = "agent-token.txt could not be read, created or migrated: " + ex.Message;
        }
    }

    private void EnsureExists()
    {
        lock (_lock)
        {
            if (!File.Exists(_path) || string.IsNullOrWhiteSpace(File.ReadAllText(_path)))
                WriteNewLocked();
            else
                _ = ReadTokenLocked(); // triggers the one-time plaintext -> DPAPI migration rewrite
        }
    }

    private static string NewToken() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    private static bool LooksLikeToken(string value)
    {
        if (value.Length != 64) return false;
        foreach (char c in value)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    // ---- DPAPI via crypt32 P/Invoke (see class note: the managed
    // ProtectedData API is a NuGet package and cannot be used here). ----
    private const int CryptProtectLocalMachine = 0x00000004; // CRYPTPROTECT_LOCAL_MACHINE == DataProtectionScope.LocalMachine

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct DataBlob
    {
        public uint CbData;
        public IntPtr PbData;
    }

    [System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob pDataIn, string? szDataDescr, IntPtr pOptionalEntropy,
        IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, out DataBlob pDataOut);

    [System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob pDataIn, IntPtr ppszDataDescr, IntPtr pOptionalEntropy,
        IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, out DataBlob pDataOut);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static byte[]? DpapiTransform(byte[] input, bool protect)
    {
        if (!OperatingSystem.IsWindows()) return null;
        IntPtr inPtr = System.Runtime.InteropServices.Marshal.AllocHGlobal(input.Length);
        try
        {
            System.Runtime.InteropServices.Marshal.Copy(input, 0, inPtr, input.Length);
            var inBlob = new DataBlob { CbData = (uint)input.Length, PbData = inPtr };
            bool ok = protect
                ? CryptProtectData(ref inBlob, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectLocalMachine, out var outBlob)
                : CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectLocalMachine, out outBlob);
            if (!ok) return null;
            try
            {
                var result = new byte[outBlob.CbData];
                System.Runtime.InteropServices.Marshal.Copy(outBlob.PbData, result, 0, result.Length);
                return result;
            }
            finally { LocalFree(outBlob.PbData); }
        }
        catch (Exception) { return null; }
        finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(inPtr); }
    }

    /// <summary>DPAPI-protect (machine scope). Returns null when DPAPI is unavailable on this platform.</summary>
    private static string? Protect(string token)
    {
        byte[]? protectedBytes = DpapiTransform(Encoding.UTF8.GetBytes(token), protect: true);
        return protectedBytes == null ? null : Convert.ToBase64String(protectedBytes);
    }

    /// <summary>Inverse of Protect. Returns null when the value is not valid DPAPI output.</summary>
    private static string? Unprotect(string stored)
    {
        byte[] protectedBytes;
        try { protectedBytes = Convert.FromBase64String(stored); }
        catch (Exception) { return null; }
        byte[]? plain = DpapiTransform(protectedBytes, protect: false);
        return plain == null ? null : Encoding.UTF8.GetString(plain);
    }

    private void WriteTokenLocked(string token)
    {
        string stored = Protect(token) ?? token; // non-Windows fallback only; on Windows DPAPI is always used
        string tmp = _path + ".tmp";
        File.WriteAllText(tmp, stored);
        File.Move(tmp, _path, true);
    }

    private void WriteNewLocked() => WriteTokenLocked(NewToken());

    private string ReadTokenLocked()
    {
        string raw = File.ReadAllText(_path).Trim();
        string? unprotected = Unprotect(raw);
        if (unprotected != null && LooksLikeToken(unprotected)) return unprotected;
        if (LooksLikeToken(raw))
        {
            // Legacy plaintext file: honour it this once, then rewrite protected.
            WriteTokenLocked(raw);
            return raw;
        }
        // Unreadable/corrupt content: fail safe with a fresh token (old one is unusable anyway).
        WriteNewLocked();
        return ReadTokenLocked();
    }

    public string Current
    {
        get
        {
            lock (_lock)
            {
                // v0.9.1: while unhealthy, never touch the file again on
                // the request path — pairing fails closed on the empty
                // token, and a still-locked file is not hammered per
                // request. A successful Rotate() is the recovery path.
                if (!_healthy) return "";
                try { return ReadTokenLocked(); }
                catch (Exception ex)
                {
                    _healthy = false;
                    _lastError = "agent-token.txt could not be read: " + ex.Message;
                    return "";
                }
            }
        }
    }

    public void Rotate()
    {
        lock (_lock)
        {
            // v0.9.1: rotation must not throw into the IPC handler. A
            // failed write marks the store unhealthy (pairing fails
            // closed, status reports the reason); a successful write
            // after an earlier failure restores health — this is how a
            // transiently locked token file recovers without a restart.
            try
            {
                WriteNewLocked();
                _healthy = true;
                _lastError = null;
            }
            catch (Exception ex)
            {
                _healthy = false;
                _lastError = "agent-token.txt could not be rewritten during rotation: " + ex.Message;
            }
        }
    }

    /// <summary>Length check, then a fixed-time comparison over the token bytes.</summary>
    public bool Validate(string? presented)
    {
        if (string.IsNullOrEmpty(presented)) return false;
        if (!Healthy) return false; // v0.9.1: fail closed while the store is degraded — never throw, never pair
        string current = Current;
        if (current.Length == 0) return false;
        byte[] a = Encoding.UTF8.GetBytes(presented);
        byte[] b = Encoding.UTF8.GetBytes(current);
        if (a.Length != b.Length) return false;
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}

/// <summary>
/// Append-only JSONL audit log for the Agent API (agent-audit.jsonl).
/// EVERY request — allowed or denied — is recorded before routing completes.
///
/// P1-029: the file rotates at 5 MB keeping 3 generations
/// (agent-audit.jsonl.1/.2/.3), and a write failure is no longer swallowed:
/// Healthy flips to false and LastError records why, until the next
/// successful append clears them. ServiceCore surfaces this in health.
/// </summary>
public sealed class AgentAuditLog
{
    private const long MaxBytes = 5L * 1024 * 1024;
    private const int Generations = 3;

    private readonly string _path;
    private readonly object _lock = new object();
    private bool _healthy = true;
    private string? _lastError;

    public AgentAuditLog(string dataDir)
    {
        Directory.CreateDirectory(dataDir);
        _path = Path.Combine(dataDir, "agent-audit.jsonl");
    }

    /// <summary>False after an audit write failure, until the next successful append.</summary>
    public bool Healthy { get { lock (_lock) { return _healthy; } } }

    /// <summary>The most recent audit write failure, or null while healthy.</summary>
    public string? LastError { get { lock (_lock) { return _lastError; } } }

    public void Append(string outcome, string method, string path, string detail) =>
        AppendOperation("", "", "", outcome, method, path, detail);

    /// <summary>Phase 7 section 4: every REMOTE operation is audited with
    /// its operation id, the authenticated identity behind it and the
    /// permission level it ran under, alongside the outcome. The identity
    /// is a session fingerprint (see AgentSessionStore.Fingerprint) —
    /// a token itself is never written to the log.</summary>
    public void AppendOperation(string operationId, string identity, string permissionLevel,
        string outcome, string method, string path, string detail)
    {
        var entry = new AuditEntryDto
        {
            AtUtc = DateTimeOffset.UtcNow,
            OperationId = operationId ?? "",
            Identity = identity ?? "",
            PermissionLevel = permissionLevel ?? "",
            Outcome = outcome,
            Method = method,
            Path = path,
            Detail = detail
        };
        string line = JsonSerializer.Serialize(entry, JsonOptions.Default) + "\n";
        lock (_lock)
        {
            try
            {
                RotateIfNeededLocked(Encoding.UTF8.GetByteCount(line));
                File.AppendAllText(_path, line);
                _healthy = true;
                _lastError = null;
            }
            catch (Exception ex)
            {
                // The failure must surface (health), never crash the API and never vanish silently.
                _healthy = false;
                _lastError = "agent-audit.jsonl write failed: " + ex.Message;
            }
        }
    }

    private void RotateIfNeededLocked(int incomingBytes)
    {
        var info = new FileInfo(_path);
        if (!info.Exists || info.Length + incomingBytes <= MaxBytes) return;
        string oldest = _path + "." + Generations;
        if (File.Exists(oldest)) File.Delete(oldest);
        for (int i = Generations - 1; i >= 1; i--)
        {
            string src = _path + "." + i;
            if (File.Exists(src)) File.Move(src, _path + "." + (i + 1));
        }
        File.Move(_path, _path + ".1");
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
///
/// P1-007: approval is bound to file IDENTITY, not just paths. At propose
/// time every action records the file's SHA-256 (streamed, never loaded
/// whole), size, detection name/severity/confidence, an impact note and a
/// recovery note — exactly what the owner's consent prompt displays. Plans
/// expire 15 minutes after proposal; TryConsumeForExecution refuses expired
/// plans (and invalidates them) and re-hashes every file target before
/// consuming: ANY mismatch refuses the whole execution and invalidates the
/// plan, so a file swapped after consent can never ride the old approval.
/// </summary>
public sealed class AgentGate
{
    /// <summary>Plans live for 15 minutes from proposal; consent after that is void.</summary>
    public static readonly TimeSpan PlanLifetime = TimeSpan.FromMinutes(15);

    private readonly object _lock = new object();
    private string _planId = "";
    private string _planSummary = "";
    private List<PlanAction> _actions = new List<PlanAction>();
    private bool _consentGranted;
    private DateTimeOffset _proposedAtUtc;
    private DateTimeOffset _expiresAtUtc;

    /// <summary>Settable clock used for plan TTL (test seam). Defaults to the real UTC clock.</summary>
    public Func<DateTimeOffset> UtcNowProvider { get; set; } = static () => DateTimeOffset.UtcNow;

    /// <summary>
    /// Phase 5: identity re-verification for the remediation action types
    /// (stop-process, remove-persistence, restore-setting, remove-task-file,
    /// remove-startup-file, boot-pending). The gate cannot read the platform
    /// itself, so ServiceCore wires this to the remediation service: given
    /// an action, return null when the target is still EXACTLY what the
    /// owner approved (or is already gone, which the executor records), or
    /// an error string when it changed — any error refuses the WHOLE
    /// execution and invalidates the plan, exactly like a file-hash
    /// mismatch. When the hook is not wired, Phase 5 action types are
    /// refused (fail closed): an unverifiable approval is not an approval.
    /// </summary>
    public Func<PlanAction, string?>? IdentityRecheck { get; set; }

    /// <summary>The action types whose identity this gate re-verifies through <see cref="IdentityRecheck"/>.</summary>
    internal static bool IsRemediationAction(string type) =>
        type is "stop-process" or "remove-persistence" or "restore-setting"
            or "remove-task-file" or "remove-startup-file" or "boot-pending";

    /// <summary>
    /// The audit log whose health this gate reports (P1-029). ServiceCore
    /// wires this to the same AgentAuditLog the API writes to; until wired,
    /// the gate reports healthy (no writes have been attempted through it).
    /// </summary>
    public AgentAuditLog? AuditLog { get; set; }

    /// <summary>False when the last agent-audit.jsonl write failed (P1-029).</summary>
    public bool AuditLogHealthy => AuditLog?.Healthy ?? true;

    /// <summary>The audit-write failure detail, or null while the audit log is healthy.</summary>
    public string? AuditLogError => AuditLog?.LastError;

    public sealed class PlanAction
    {
        /// <summary>quarantine-file: move a path FROM THE SERVICE'S OWN last-scan detections into quarantine.
        /// quarantine-restore / quarantine-delete: act on the quarantine item named by QuarantineId.</summary>
        public string Type = "";
        public string Path = "";
        public string Reason = "";
        /// <summary>Opaque quarantine id for quarantine-restore/quarantine-delete actions.</summary>
        public string QuarantineId = "";
        /// <summary>SHA-256 (hex) captured at propose time; execution re-verifies it before acting.</summary>
        public string? Sha256;
        public long SizeBytes;
        public string? DetectionName;
        /// <summary>critical | high | medium | low, when the action came from a detection.</summary>
        public string? Severity;
        public double? Confidence;
        /// <summary>Plain-language impact note shown to the owner before approval.</summary>
        public string Impact = "";
        /// <summary>Plain-language recovery note shown to the owner before approval.</summary>
        public string Recovery = "";
        /// <summary>Phase 5: persistence entry id for remove-persistence / boot-pending actions.</summary>
        public string EntryId = "";
        /// <summary>Phase 5: setting key for restore-setting actions.</summary>
        public string SettingKey = "";
        /// <summary>Phase 5: the clean value a restore-setting action will write.</summary>
        public string? CleanValue;
        /// <summary>Phase 5: SHA-256 (hex) binding the action to the exact target
        /// state approved (persistence entry identity, setting's tampered value,
        /// or file content for offline task/startup files). Re-verified at
        /// execution through <see cref="AgentGate.IdentityRecheck"/>.</summary>
        public string? TargetHash;
    }

    public sealed class PlanSnapshot
    {
        public string PlanId = "";
        public string Summary = "";
        public PlanAction[] Actions = Array.Empty<PlanAction>();
        public DateTimeOffset ProposedAtUtc;
        public DateTimeOffset ExpiresAtUtc;
    }

    /// <summary>Streams a file through SHA-256 (never ReadAllBytes). False when the file cannot be read.</summary>
    internal static bool TryHashFile(string path, out string sha256Hex, out long sizeBytes)
    {
        sha256Hex = "";
        sizeBytes = 0;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var sha = SHA256.Create();
            byte[] hash = sha.ComputeHash(stream);
            sha256Hex = Convert.ToHexString(hash).ToLowerInvariant();
            sizeBytes = stream.Length;
            return true;
        }
        catch (Exception) { return false; }
    }

    /// <summary>Creates a plan from the service's own last-scan detections. Agent input never names the paths.</summary>
    public PlanSnapshot Propose(DetectionDto[] detections)
    {
        var actions = new List<PlanAction>();
        foreach (var d in detections)
        {
            if (!File.Exists(d.Path)) continue;
            // Always compute at propose time; the plan binds to OUR hash.
            // (When the scan side supplied a Sha256 it is expected to match;
            // the computed value is authoritative either way.)
            if (!TryHashFile(d.Path, out string sha, out long size)) continue;
            actions.Add(new PlanAction
            {
                Type = "quarantine-file",
                Path = d.Path,
                Reason = "Agent remediation: " + d.Name,
                Sha256 = sha,
                SizeBytes = size,
                DetectionName = d.Name,
                Severity = d.Severity,
                Confidence = d.Confidence,
                Impact = "File will be moved to quarantine; the application that uses it may stop working.",
                Recovery = "Restorable from Quarantine until permanently deleted by the owner."
            });
        }
        string summary = actions.Count == 0
            ? "No remediation actions available: the last scan reported no detections with files still present. Executing this plan changes nothing."
            : "Quarantine " + actions.Count + " file(s) detected by the last scan.";
        return StorePlanLocked(summary, actions);
    }

    /// <summary>
    /// Creates a single-action plan for a quarantine restore or permanent
    /// delete (P1-004). The action names only the opaque quarantine id; the
    /// recorded SHA-256 and original path are captured from the store index
    /// item the service itself supplies — agent input never names them.
    /// </summary>
    public PlanSnapshot ProposeQuarantineAction(string actionType, QuarantineItemDto item)
    {
        if (actionType != "quarantine-restore" && actionType != "quarantine-delete")
            throw new ArgumentException("actionType must be quarantine-restore or quarantine-delete.", nameof(actionType));
        bool restore = actionType == "quarantine-restore";
        var action = new PlanAction
        {
            Type = actionType,
            Path = item.OriginalPath,
            QuarantineId = item.Id,
            Reason = restore ? "Agent-requested quarantine restore." : "Agent-requested permanent quarantine delete.",
            Sha256 = string.IsNullOrWhiteSpace(item.Sha256) ? null : item.Sha256,
            SizeBytes = item.SizeBytes,
            DetectionName = null,
            Severity = null,
            Confidence = null,
            Impact = restore
                ? "The quarantined file will be returned to its original location (" + item.OriginalPath + ") and will be present on disk again; if it is malicious, anything that executes it can run it."
                : "The quarantined file will be permanently deleted from the quarantine store.",
            Recovery = restore
                ? "After restore the file is back at its original path; it can be quarantined again by a new scan and a new plan."
                : "None — permanent deletion is irreversible."
        };
        string summary = restore
            ? "Restore 1 quarantined file to " + item.OriginalPath + "."
            : "Permanently delete 1 quarantined file (" + item.OriginalPath + ").";
        return StorePlanLocked(summary, new List<PlanAction> { action });
    }

    /// <summary>
    /// Phase 5: stores a fully-built plan (remediation plans are assembled
    /// by the remediation service from the ENGINE's trace map + plan, with
    /// every action's identity fields already bound). Same rules as every
    /// other plan: starts unconsented, expires in 15 minutes, one consent
    /// covers exactly this plan, execution consumes it.
    /// </summary>
    public PlanSnapshot ProposeCustom(string summary, List<PlanAction> actions)
    {
        if (actions == null) throw new ArgumentNullException(nameof(actions));
        return StorePlanLocked(summary, actions);
    }

    private PlanSnapshot StorePlanLocked(string summary, List<PlanAction> actions)
    {
        lock (_lock)
        {
            _planId = Guid.NewGuid().ToString("N");
            _planSummary = summary;
            _actions = actions;
            _consentGranted = false; // a new plan always starts unconsented
            _proposedAtUtc = UtcNowProvider();
            _expiresAtUtc = _proposedAtUtc.Add(PlanLifetime);
            return SnapshotLocked();
        }
    }

    private PlanSnapshot SnapshotLocked() => new PlanSnapshot
    {
        PlanId = _planId,
        Summary = _planSummary,
        Actions = _actions.ToArray(),
        ProposedAtUtc = _proposedAtUtc,
        ExpiresAtUtc = _expiresAtUtc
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
            if (granted && UtcNowProvider() > _expiresAtUtc)
            {
                error = "This plan expired at " + _expiresAtUtc.ToString("o") + "; propose a new plan.";
                ClearLocked();
                return false;
            }
            _consentGranted = granted;
            return true;
        }
    }

    /// <summary>
    /// Atomically checks the gate and, if open, consumes consent + plan and returns the actions.
    /// Refuses (and invalidates the plan) when the plan has expired, or when any
    /// quarantine-file target's current SHA-256 differs from the hash recorded
    /// at propose time — the refusal error names the mismatched path.
    /// </summary>
    public bool TryConsumeForExecution(string planId, out PlanAction[] actions, out string error)
    {
        actions = Array.Empty<PlanAction>();
        error = "";
        lock (_lock)
        {
            if (_planId.Length == 0) { error = "No plan has been proposed in this session."; return false; }
            if (planId != _planId) { error = "planId does not match the pending plan."; return false; }
            if (UtcNowProvider() > _expiresAtUtc)
            {
                error = "Plan " + _planId + " expired at " + _expiresAtUtc.ToString("o") + " (15-minute limit). Plan invalidated; propose a new plan.";
                ClearLocked();
                return false;
            }
            if (!_consentGranted) { error = "Owner consent has not been granted for this plan. Consent is set only from the local NOVA Clean UI."; return false; }

            // Identity re-verification: every file target must still be the
            // exact file the owner approved. Any mismatch refuses EVERYTHING.
            foreach (var action in _actions)
            {
                if (action.Type != "quarantine-file") continue;
                if (action.Sha256 == null || !TryHashFile(action.Path, out string current, out _) ||
                    !string.Equals(current, action.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    error = "File changed since approval (SHA-256 mismatch): " + action.Path +
                            ". Execution refused and plan invalidated.";
                    ClearLocked();
                    return false;
                }
            }

            // Phase 5: remediation actions are re-verified through the
            // platform hook (persistence entries, settings, offline files).
            // Fail closed when no hook is wired.
            foreach (var action in _actions)
            {
                if (!IsRemediationAction(action.Type)) continue;
                if (IdentityRecheck == null)
                {
                    error = "Plan contains a '" + action.Type + "' action but no identity re-verification is wired. Execution refused and plan invalidated.";
                    ClearLocked();
                    return false;
                }
                string? problem = IdentityRecheck(action);
                if (problem != null)
                {
                    error = problem + " Execution refused and plan invalidated.";
                    ClearLocked();
                    return false;
                }
            }

            actions = _actions.ToArray();
            // One plan = one consent: both are consumed by this execution.
            ClearLocked();
            return true;
        }
    }

    /// <summary>Kill switch / shutdown: clears plan and consent.</summary>
    public void Clear()
    {
        lock (_lock) { ClearLocked(); }
    }

    private void ClearLocked()
    {
        _planId = "";
        _planSummary = "";
        _actions = new List<PlanAction>();
        _consentGranted = false;
        _proposedAtUtc = default;
        _expiresAtUtc = default;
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

    public bool Validate(string? presented) => TryValidate(presented, out _);

    /// <summary>Phase 7 section 4: validation that also yields the
    /// operation identity for the session — a stable fingerprint
    /// ("agent-session:" + the first 16 hex chars of the token's
    /// SHA-256). The fingerprint identifies the session in audit records
    /// and reports without ever exposing or storing the token.</summary>
    public bool TryValidate(string? presented, out string identity)
    {
        identity = "";
        if (string.IsNullOrEmpty(presented)) return false;
        lock (_lock)
        {
            PruneLocked();
            foreach (var s in _sessions)
                if (FixedEquals(s.Token, presented))
                {
                    identity = Fingerprint(presented);
                    return true;
                }
            return false;
        }
    }

    /// <summary>The audit/report identity for a session token.</summary>
    public static string Fingerprint(string token) =>
        "agent-session:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)))
            .ToLowerInvariant().Substring(0, 16);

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

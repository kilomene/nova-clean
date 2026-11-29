using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Phase 5: trusted remediation orchestration — investigation, planning,
/// consent-gated execution, journaling/rollback, and post-clean
/// verification, for the LIVE system and for OFFLINE targets.
///
/// Division of labour (the wiring the Phase 1 audit found missing):
///   * The RUST ENGINE is the brain: given a platform snapshot the service
///     collects, the engine builds the trace map (attribution), the
///     ordered plan, and the confirmed-only policy decision, and later
///     counts traces remaining over a fresh snapshot (serve commands
///     remediation-trace / remediation-verify).
///   * THIS SERVICE is the hands: it collects the snapshot from Windows,
///     binds the engine's plan into the Phase 1 approval gate (hash-bound,
///     15-minute expiry, single use, owner consent in the local UI only),
///     executes the steps against the platform, journals every step with
///     its backup BEFORE relying on it, and rolls back from the journal.
///   * NOTHING here executes a file from the system under investigation,
///     and nothing runs without the gate's consent + identity re-check.
///
/// Verification states (spec §5) — never stronger than the evidence:
///   remediated-verified     all actions succeeded, engine traces = 0,
///                           rescan clean, quarantine integrity verified.
///   remediated-unverified   actions succeeded and traces = 0, but some
///                           verification element could not be completed.
///   partially-remediated    an action failed, or traces remain (offline
///                           plans with pending-boot registry actions land
///                           here by design — those traces still exist on
///                           the offline disk until the booted system's
///                           owner consents to their removal).
///   verification-incomplete the verification itself could not run.
/// </summary>
public sealed class RemediationService
{
    private const int MaxInvestigationEntriesOverIpc = 100;

    private readonly string _dataDir;
    private readonly EngineBridge _engine;
    private readonly ScanManager _scans;
    private readonly QuarantineStore _quarantine;
    private readonly AgentGate _gate;
    private readonly EventLog _log;
    private readonly object _lock = new object();

    private InvestigationResult? _lastInvestigation;
    private List<PersistenceEntryInfo> _lastInvestigationEntries = new List<PersistenceEntryInfo>();
    private readonly Dictionary<string, PlanContext> _planContexts = new Dictionary<string, PlanContext>(StringComparer.OrdinalIgnoreCase);
    private readonly List<ExecutionRecord> _executions = new List<ExecutionRecord>();
    private string _lastOfflineTargetRoot = "";

    internal sealed class PlanContext
    {
        public string PlanId = "";
        public string Mode = "live"; // live | offline
        public string ThreatName = "";
        public string Classification = "";
        public bool Executable;
        public string Refusal = "";
        public string[] ThreatFiles = Array.Empty<string>(); // live paths, or Windows paths for offline
        public List<PersistenceEntryInfo> SnapshotEntries = new List<PersistenceEntryInfo>();
        public string TargetRoot = ""; // offline only
    }

    public sealed class ActionBackup
    {
        public string Type { get; set; } = "";
        public string EntryId { get; set; } = "";
        /// <summary>Registry value name / service name / task name / setting key, per Type.</summary>
        public string Subject { get; set; } = "";
        /// <summary>Registry key location (live registry actions).</summary>
        public string Location { get; set; } = "";
        /// <summary>Prior value: registry string, service Start dword, setting value, hosts line, task XML, or quarantine id.</summary>
        public string PriorValue { get; set; } = "";
    }

    public sealed class ExecutionRecord
    {
        public string Id { get; set; } = "";
        public string PlanId { get; set; } = "";
        public string Mode { get; set; } = "live";
        public string ThreatName { get; set; } = "";
        public string TargetRoot { get; set; } = "";
        public DateTimeOffset ExecutedAtUtc { get; set; }
        public string[] ActionResults { get; set; } = Array.Empty<string>();
        public string VerificationState { get; set; } = "";
        public int TracesRemaining { get; set; }
        public string[] RemainingTraces { get; set; } = Array.Empty<string>();
        public int PendingBootActions { get; set; }
        /// <summary>Entry ids this execution added to a pending-boot proposal file (rollback withdraws exactly these).</summary>
        public string[] PendingBootEntryIds { get; set; } = Array.Empty<string>();
        public List<ActionBackup> Backups { get; set; } = new List<ActionBackup>();
        public bool RolledBack { get; set; }
    }

    private sealed class RecoveryStateFile
    {
        public List<ExecutionRecord> Executions { get; set; } = new List<ExecutionRecord>();
        public string LastOfflineTargetRoot { get; set; } = "";
        public string LastInvestigationScope { get; set; } = "";
        public DateTimeOffset? LastInvestigationUtc { get; set; }
        public int LastInvestigationEntries { get; set; }
        public int LastAttributed { get; set; }
        public int LastSuspicious { get; set; }
        public string LastSevereAssessment { get; set; } = "";
        public string[] LastSevereEvidence { get; set; } = Array.Empty<string>();
    }

    private RecoveryStateFile _state = new RecoveryStateFile();

    public RemediationService(string dataDir, EngineBridge engine, ScanManager scans,
        QuarantineStore quarantine, AgentGate gate, EventLog log)
    {
        _dataDir = dataDir;
        _engine = engine;
        _scans = scans;
        _quarantine = quarantine;
        _gate = gate;
        _log = log;
        LoadState();
        // The approval gate re-verifies Phase 5 action identities through us.
        _gate.IdentityRecheck = RecheckAction;
    }

    // ---------------- identity hash ----------------

    /// <summary>SHA-256 binding a persistence entry's identity (id + target
    /// + location). The same scheme protects pending-boot proposals.</summary>
    internal static string EntryIdentityHash(PersistenceEntryInfo e) =>
        Sha256Hex(e.Id + "\n" + e.Target + "\n" + e.Location);

    internal static string Sha256Hex(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    // ---------------- investigation ----------------

    public InvestigationResult InvestigateLive()
    {
        var detections = _scans.Status.Detections;
        var detectionPaths = detections.Select(d => d.Path).ToArray();
        var data = LivePersistence.Collect(detectionPaths);
        var (assessment, evidence) = LivePersistence.AssessSeverity(data, detectionPaths);
        var result = BuildInvestigationResult("live-system", "", data.Entries, data.Notes,
            data.SecurityFindings, assessment, evidence);
        lock (_lock)
        {
            _lastInvestigation = result;
            _lastInvestigationEntries = data.Entries;
            _state.LastInvestigationScope = "live-system";
            _state.LastInvestigationUtc = result.InvestigatedAtUtc;
            _state.LastInvestigationEntries = data.Entries.Count;
            _state.LastAttributed = result.AttributedCount;
            _state.LastSuspicious = result.SuspiciousCount;
            _state.LastSevereAssessment = assessment;
            _state.LastSevereEvidence = evidence.ToArray();
            SaveStateLocked();
        }
        _log.Append("recovery", "Persistence investigation (live): " + data.Entries.Count + " entries, " +
            result.AttributedCount + " attributed, " + result.SuspiciousCount + " suspicious-location. Assessment: " + assessment + ".");
        return result;
    }

    public InvestigationResult InvestigateOffline(string targetRoot)
    {
        targetRoot = ValidateTargetRoot(targetRoot);
        var data = OfflinePersistence.Collect(targetRoot);
        var result = BuildInvestigationResult("offline-target", targetRoot, data.Entries, data.Notes,
            data.SecurityFindings, "no-severe-indicators", new List<string>());
        // Offline severe assessment: Defender findings from the hives are
        // security-configuration evidence; a disabled-by-policy Defender in
        // the offline SOFTWARE hive is reported as a finding (above) and
        // counts toward the assessment when combined with any attributed
        // entry — offline attribution needs a scan, so the assessment here
        // stays conservative: findings are listed, the verdict is only
        // raised by the offline plan/verify flow's evidence.
        lock (_lock)
        {
            _lastInvestigation = result;
            _lastInvestigationEntries = data.Entries;
            _lastOfflineTargetRoot = targetRoot;
            _state.LastOfflineTargetRoot = targetRoot;
            _state.LastInvestigationScope = "offline-target";
            _state.LastInvestigationUtc = result.InvestigatedAtUtc;
            _state.LastInvestigationEntries = data.Entries.Count;
            _state.LastAttributed = 0;
            _state.LastSuspicious = result.SuspiciousCount;
            _state.LastSevereAssessment = result.SevereAssessment;
            _state.LastSevereEvidence = Array.Empty<string>();
            SaveStateLocked();
        }
        _log.Append("recovery", "Persistence investigation (offline target " + targetRoot + "): " +
            data.Entries.Count + " entries collected from hives, tasks, startup folders and hosts.");
        return result;
    }

    private InvestigationResult BuildInvestigationResult(string scope, string targetRoot,
        List<PersistenceEntryInfo> entries, List<string> notes, List<string> securityFindings,
        string assessment, List<string> evidence)
    {
        int Rank(PersistenceEntryInfo e) => e.Classification switch
        {
            "attributed-to-detection" => 0,
            "suspicious-location" => 1,
            _ => 2
        };
        var ordered = entries.OrderBy(Rank).ToList();
        var dto = ordered.Take(MaxInvestigationEntriesOverIpc).Select(ToDto).ToArray();
        return new InvestigationResult
        {
            Scope = scope,
            TargetRoot = targetRoot,
            InvestigatedAtUtc = DateTimeOffset.UtcNow,
            Entries = dto,
            TotalEntries = entries.Count,
            Truncated = entries.Count > dto.Length,
            AttributedCount = entries.Count(e => e.Classification == "attributed-to-detection"),
            SuspiciousCount = entries.Count(e => e.Classification == "suspicious-location"),
            SecurityFindings = securityFindings.Take(50).ToArray(),
            SevereAssessment = assessment,
            SevereEvidence = evidence.ToArray(),
            SevereGuidance = assessment == "severe-compromise-suspected" ? LivePersistence.SevereGuidance : "",
            Notes = notes.Take(50).ToArray()
        };
    }

    internal static PersistenceEntryDto ToDto(PersistenceEntryInfo e) => new PersistenceEntryDto
    {
        Id = e.Id, Kind = e.Kind, Name = e.Name, Target = e.Target, Location = e.Location,
        TargetPath = e.TargetPath, TargetExists = e.TargetExists,
        Classification = e.Classification, Evidence = e.Evidence
    };

    private static string ValidateTargetRoot(string targetRoot)
    {
        if (string.IsNullOrWhiteSpace(targetRoot) || targetRoot.Length > 512 || !Path.IsPathFullyQualified(targetRoot))
            throw new ArgumentException("targetRoot must be an absolute path (max 512 chars).");
        string root = Path.GetFullPath(targetRoot.Trim());
        if (!OfflinePersistence.LooksLikeWindowsInstall(root, out string reason))
            throw new ArgumentException("The target does not look like a Windows installation: " + reason);
        return root;
    }

    // ---------------- engine plumbing ----------------

    private sealed class EngineThreat
    {
        public string Name = "";
        public string Classification = "";
        public List<string> Files = new List<string>();
        public List<string> Processes = new List<string>();
        public List<(string Key, string Clean)> Settings = new List<(string, string)>();
    }

    private static object ThreatJson(EngineThreat t) => new Dictionary<string, object>
    {
        { "name", t.Name },
        { "classification", t.Classification },
        { "files", t.Files },
        { "processes", t.Processes },
        { "settings", t.Settings.Select(s => new[] { s.Key, s.Clean }).ToArray() }
    };

    private static object SnapshotJson(List<PersistenceEntryInfo> entries, List<(string Key, string Value)> settings,
        IEnumerable<string> existingFiles, IEnumerable<string> runningProcesses) => new Dictionary<string, object>
    {
        { "persistence", entries.Select(e => new Dictionary<string, object>
            {
                { "id", e.Id }, { "kind", e.Kind }, { "name", e.Name },
                { "target", e.Target }, { "location", e.Location }
            }).ToArray() },
        { "settings", settings.Select(s => new[] { s.Key, s.Value }).ToArray() },
        { "files", existingFiles.Distinct(StringComparer.OrdinalIgnoreCase).ToArray() },
        { "processes", runningProcesses.Distinct(StringComparer.OrdinalIgnoreCase).ToArray() }
    };

    private string EngineRequestJson(EngineThreat threat, object snapshot) =>
        JsonSerializer.Serialize(new Dictionary<string, object>
        {
            { "threat", ThreatJson(threat) },
            { "snapshot", snapshot }
        }, JsonOptions.Default);

    private sealed class TraceOutcome
    {
        public bool Executable;
        public string Refusal = "";
        public List<JsonElement> PlanSteps = new List<JsonElement>();
        public List<PersistenceEntryInfo> AttributedEntries = new List<PersistenceEntryInfo>();
    }

    private TraceOutcome EngineTrace(EngineThreat threat, object snapshot)
    {
        string response = _engine.RemediationTrace(EngineRequestJson(threat, snapshot));
        using var doc = JsonDocument.Parse(response);
        var root = doc.RootElement;
        if (!root.TryGetProperty("ok", out var ok) || !ok.GetBoolean())
            throw new InvalidOperationException("Engine remediation-trace failed: " +
                (root.TryGetProperty("error", out var err) ? err.GetString() : "unknown engine error"));
        var outcome = new TraceOutcome
        {
            Executable = root.TryGetProperty("executable", out var ex) && ex.GetBoolean(),
            Refusal = root.TryGetProperty("refusal", out var rf) ? rf.GetString() ?? "" : ""
        };
        if (root.TryGetProperty("trace", out var trace) && trace.TryGetProperty("persistence", out var pers))
        {
            foreach (var p in pers.EnumerateArray())
                outcome.AttributedEntries.Add(ParseEntry(p));
        }
        if (root.TryGetProperty("plan", out var plan))
        {
            foreach (var step in plan.EnumerateArray())
                outcome.PlanSteps.Add(step.Clone());
        }
        return outcome;
    }

    private (int TracesRemaining, string[] Remaining) EngineVerify(EngineThreat threat, object snapshot)
    {
        string response = _engine.RemediationVerify(EngineRequestJson(threat, snapshot));
        using var doc = JsonDocument.Parse(response);
        var root = doc.RootElement;
        if (!root.TryGetProperty("ok", out var ok) || !ok.GetBoolean())
            throw new InvalidOperationException("Engine remediation-verify failed: " +
                (root.TryGetProperty("error", out var err) ? err.GetString() : "unknown engine error"));
        int traces = root.TryGetProperty("tracesRemaining", out var tr) ? tr.GetInt32() : -1;
        var remaining = new List<string>();
        if (root.TryGetProperty("remaining", out var rem))
            foreach (var r in rem.EnumerateArray()) remaining.Add(r.GetString() ?? "");
        return (traces, remaining.ToArray());
    }

    private static PersistenceEntryInfo ParseEntry(JsonElement p) => new PersistenceEntryInfo
    {
        Id = p.TryGetProperty("id", out var id) ? id.GetString() ?? "" : "",
        Kind = p.TryGetProperty("kind", out var k) ? k.GetString() ?? "" : "",
        Name = p.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "",
        Target = p.TryGetProperty("target", out var t) ? t.GetString() ?? "" : "",
        Location = p.TryGetProperty("location", out var l) ? l.GetString() ?? "" : ""
    };

    private static string StepKind(JsonElement step) =>
        step.TryGetProperty("step", out var s) ? s.GetString() ?? "" : "";

    // ---------------- planning: live ----------------

    public AgentGate.PlanSnapshot ProposeLivePlan(string detectionPath)
    {
        if (!_engine.Available)
            throw new InvalidOperationException("The detection engine is not installed; remediation planning is unavailable.");
        var detections = _scans.Status.Detections;
        var detection = detections.FirstOrDefault(d =>
            string.Equals(d.Path, detectionPath, StringComparison.OrdinalIgnoreCase));
        if (detection == null)
            throw new ArgumentException("That file is not among the last scan's detections. Plans are built only from the service's own scan results.");
        // Threat = every detection sharing this detection's name (dropped copies).
        var threatFiles = detections
            .Where(d => string.Equals(d.Name, detection.Name, StringComparison.OrdinalIgnoreCase))
            .Select(d => d.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var data = LivePersistence.Collect(threatFiles);
        var running = LivePersistence.RunningProcesses();
        var threatProcesses = running
            .Where(p => p.Path.Length > 0 && threatFiles.Contains(p.Path, StringComparer.OrdinalIgnoreCase))
            .Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        // Settings the threat plausibly tampered with: Defender exclusions
        // covering a threat file (its directory or the file itself). The
        // clean value is the exclusion set WITHOUT the covering entries.
        var settings = new List<(string Key, string Clean)>();
        string currentExclusions = LivePersistence.ReadSetting(LivePersistence.DefenderExclusionsSetting);
        if (currentExclusions.Length > 0)
        {
            var covering = data.DefenderExclusions.Where(ex =>
                threatFiles.Any(f => f.Equals(ex, StringComparison.OrdinalIgnoreCase) ||
                                     (Path.GetDirectoryName(f) ?? "").Equals(ex, StringComparison.OrdinalIgnoreCase))).ToList();
            if (covering.Count > 0)
            {
                string clean = string.Join(";", data.DefenderExclusions
                    .Where(ex => !covering.Contains(ex, StringComparer.OrdinalIgnoreCase))
                    .OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
                settings.Add((LivePersistence.DefenderExclusionsSetting, clean));
            }
        }

        var threat = new EngineThreat
        {
            Name = detection.Name,
            Classification = detection.Classification ?? "",
            Files = threatFiles,
            Processes = threatProcesses,
            Settings = settings
        };
        var snapshotSettings = new List<(string, string)>();
        if (currentExclusions.Length > 0 || settings.Count > 0)
            snapshotSettings.Add((LivePersistence.DefenderExclusionsSetting, currentExclusions));
        var existingFiles = threatFiles.Where(File.Exists)
            .Concat(data.Entries.Select(e => e.TargetPath).Where(p => p.Length > 0 && File.Exists(p)));
        var snapshot = SnapshotJson(data.Entries, snapshotSettings, existingFiles, running.Select(p => p.Name));
        var trace = EngineTrace(threat, snapshot);
        if (!trace.Executable)
            throw new InvalidOperationException("The engine refused to build an executable plan for this detection: " + trace.Refusal +
                " Heuristic-only detections stay on the quarantine + owner-confirm path.");

        var actions = ConvertLiveSteps(trace, threat, data.Entries);
        string summary = "Remediate '" + threat.Name + "': " + actions.Count + " action(s) — " +
            string.Join(", ", actions.GroupBy(a => a.Type).Select(g => g.Count() + "× " + g.Key)) +
            ". Post-clean verification (engine trace recount + rescan + quarantine integrity) runs after execution.";
        var plan = _gate.ProposeCustom(summary, actions);
        lock (_lock)
        {
            _planContexts[plan.PlanId] = new PlanContext
            {
                PlanId = plan.PlanId, Mode = "live", ThreatName = threat.Name,
                Classification = threat.Classification, Executable = true,
                ThreatFiles = threatFiles.ToArray(), SnapshotEntries = data.Entries
            };
        }
        _log.Append("recovery", "Remediation plan proposed for '" + threat.Name + "' (plan " + plan.PlanId + ", " +
            actions.Count + " actions). Awaiting owner consent in the local UI.");
        return plan;
    }

    private List<AgentGate.PlanAction> ConvertLiveSteps(TraceOutcome trace, EngineThreat threat,
        List<PersistenceEntryInfo> snapshotEntries)
    {
        var actions = new List<AgentGate.PlanAction>();
        foreach (var step in trace.PlanSteps)
        {
            switch (StepKind(step))
            {
                case "stop-process":
                {
                    string name = step.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                    actions.Add(new AgentGate.PlanAction
                    {
                        Type = "stop-process",
                        Path = name,
                        Reason = "Stop the running threat process " + name + ".",
                        DetectionName = threat.Name,
                        Impact = "The process is terminated. Anything it was doing stops immediately.",
                        Recovery = "The process is not restarted by NOVA Clean; its file is handled by the quarantine step."
                    });
                    break;
                }
                case "remove-persistence":
                {
                    var entry = ParseEntry(step.GetProperty("entry"));
                    var full = snapshotEntries.FirstOrDefault(e => e.Id == entry.Id) ?? entry;
                    actions.Add(new AgentGate.PlanAction
                    {
                        Type = "remove-persistence",
                        EntryId = entry.Id,
                        Path = full.TargetPath,
                        TargetHash = EntryIdentityHash(full),
                        Reason = "Remove persistence (" + entry.Kind + "): " + entry.Name + " at " + entry.Location + ".",
                        DetectionName = threat.Name,
                        Impact = DescribePersistenceImpact(entry.Kind),
                        Recovery = "The entry's full prior value is journaled before removal; 'Roll back remediation' restores it. Services are disabled (Start=4), never deleted, and re-enabled on rollback."
                    });
                    break;
                }
                case "quarantine-file":
                {
                    string path = step.TryGetProperty("path", out var p) ? p.GetString() ?? "" : "";
                    if (!AgentGate.TryHashFile(path, out string sha, out long size)) break; // vanished since the trace — nothing to bind
                    actions.Add(new AgentGate.PlanAction
                    {
                        Type = "quarantine-file",
                        Path = path,
                        Sha256 = sha,
                        SizeBytes = size,
                        Reason = "Quarantine the detected file (" + threat.Name + ").",
                        DetectionName = threat.Name,
                        Impact = "File will be moved to quarantine; the application that uses it may stop working.",
                        Recovery = "Restorable from Quarantine until permanently deleted by the owner."
                    });
                    break;
                }
                case "restore-setting":
                {
                    string key = step.TryGetProperty("key", out var k) ? k.GetString() ?? "" : "";
                    string clean = step.TryGetProperty("cleanValue", out var cv) ? cv.GetString() ?? "" : "";
                    string current = LivePersistence.ReadSetting(key);
                    actions.Add(new AgentGate.PlanAction
                    {
                        Type = "restore-setting",
                        SettingKey = key,
                        CleanValue = clean,
                        Sha256 = Sha256Hex(current),
                        Reason = "Restore setting '" + key + "' from its tampered value to the clean value.",
                        DetectionName = threat.Name,
                        Impact = "The tampered setting (e.g. a Defender exclusion hiding the threat) is replaced with the clean value shown.",
                        Recovery = "The prior value is journaled before the change; 'Roll back remediation' restores it."
                    });
                    break;
                }
                // verify-clean is not a gate action: verification is part of Execute.
            }
        }
        return actions;
    }

    private static string DescribePersistenceImpact(string kind) => kind switch
    {
        "service" => "The service is stopped and disabled (Start=4). It is NOT deleted; rollback re-enables it.",
        "driver" => "The driver service entry is disabled (Start=4). It is NOT deleted; a reboot may be required for full effect. Rollback re-enables it.",
        "scheduled-task" => "The scheduled task is deleted from the task store. Its XML is journaled first; rollback re-creates it.",
        "startup-folder" => "The startup file is moved to quarantine (reversible).",
        "hosts-entry" => "The hosts line is removed. The original line is journaled; rollback re-adds it.",
        _ => "The registry persistence value is deleted. Its prior value is journaled; rollback restores it."
    };

    // ---------------- planning: offline ----------------

    public AgentGate.PlanSnapshot ProposeOfflinePlan(string targetRoot, string threatPath)
    {
        if (!_engine.Available)
            throw new InvalidOperationException("The detection engine is not installed; remediation planning is unavailable.");
        targetRoot = ValidateTargetRoot(targetRoot);
        // The threat must be one of the service's own detections for this
        // target (from an offline/custom scan): accept the path either as
        // recorded on the offline system (C:\...) or target-rooted.
        string? rooted = null;
        if (!string.IsNullOrWhiteSpace(threatPath) && File.Exists(threatPath)) rooted = threatPath;
        else if (!string.IsNullOrWhiteSpace(threatPath))
            rooted = OfflineRemediation.MapToTargetRoot(targetRoot, threatPath);
        var detection = _scans.Status.Detections.FirstOrDefault(d =>
            rooted != null && string.Equals(d.Path, rooted, StringComparison.OrdinalIgnoreCase));
        if (detection == null || rooted == null)
            throw new ArgumentException("That file is not among the last scan's detections for this target. Scan the offline target first; plans are built only from the service's own scan results.");
        string windowsPath = OfflineRemediation.MapToWindowsPath(targetRoot, rooted);

        // The threat is EVERY file the last scan detected under this name
        // on this target — never just the one file the caller named. A
        // plan (and, critically, the post-clean verification) built on a
        // single file would leave same-name siblings behind (a second
        // copy in a Startup folder, say) and still report
        // remediated-verified. The live path has always taken all
        // same-name detections; the offline path must too.
        var threatWindowsFiles = _scans.Status.Detections
            .Where(d => string.Equals(d.Name, detection.Name, StringComparison.OrdinalIgnoreCase)
                        && d.Path.StartsWith(targetRoot, StringComparison.OrdinalIgnoreCase))
            .Select(d => OfflineRemediation.MapToWindowsPath(targetRoot, d.Path))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (!threatWindowsFiles.Contains(windowsPath, StringComparer.OrdinalIgnoreCase))
            threatWindowsFiles.Add(windowsPath);

        var data = OfflinePersistence.Collect(targetRoot);
        var threat = new EngineThreat
        {
            Name = detection.Name,
            Classification = detection.Classification ?? "",
            Files = threatWindowsFiles,
            Processes = new List<string>(),
            Settings = new List<(string, string)>()
        };
        var existingFiles = new List<string>();
        foreach (string wf in threatWindowsFiles)
        {
            string? r = OfflineRemediation.MapToTargetRoot(targetRoot, wf);
            if (r != null && File.Exists(r)) existingFiles.Add(wf);
        }
        var snapshot = SnapshotJson(data.Entries, new List<(string, string)>(), existingFiles, Array.Empty<string>());
        var trace = EngineTrace(threat, snapshot);
        if (!trace.Executable)
            throw new InvalidOperationException("The engine refused to build an executable plan for this detection: " + trace.Refusal);

        var actions = ConvertOfflineSteps(trace, threat, data.Entries, targetRoot);
        string summary = "Offline remediation for '" + threat.Name + "' on target " + targetRoot + ": " + actions.Count + " action(s) — " +
            string.Join(", ", actions.GroupBy(a => a.Type).Select(g => g.Count() + "× " + g.Key)) +
            ". Files are quarantined into the target's own NovaCleanRecovery store; registry persistence cannot be edited offline and is recorded as pending-boot proposals.";
        var plan = _gate.ProposeCustom(summary, actions);
        lock (_lock)
        {
            _planContexts[plan.PlanId] = new PlanContext
            {
                PlanId = plan.PlanId, Mode = "offline", ThreatName = threat.Name,
                Classification = threat.Classification, Executable = true,
                ThreatFiles = threatWindowsFiles.ToArray(), SnapshotEntries = data.Entries,
                TargetRoot = targetRoot
            };
            _lastOfflineTargetRoot = targetRoot;
            _state.LastOfflineTargetRoot = targetRoot;
            SaveStateLocked();
        }
        _log.Append("recovery", "Offline remediation plan proposed for '" + threat.Name + "' on " + targetRoot +
            " (plan " + plan.PlanId + ", " + actions.Count + " actions). Awaiting owner consent in the local UI.");
        return plan;
    }

    private List<AgentGate.PlanAction> ConvertOfflineSteps(TraceOutcome trace, EngineThreat threat,
        List<PersistenceEntryInfo> snapshotEntries, string targetRoot)
    {
        var actions = new List<AgentGate.PlanAction>();
        foreach (var step in trace.PlanSteps)
        {
            switch (StepKind(step))
            {
                case "quarantine-file":
                {
                    string windowsPath = step.TryGetProperty("path", out var p) ? p.GetString() ?? "" : "";
                    string? rooted = OfflineRemediation.MapToTargetRoot(targetRoot, windowsPath);
                    if (rooted == null || !AgentGate.TryHashFile(rooted, out string sha, out long size)) break;
                    actions.Add(new AgentGate.PlanAction
                    {
                        Type = "quarantine-file",
                        Path = rooted,
                        Sha256 = sha,
                        SizeBytes = size,
                        Reason = "Quarantine the detected file on the offline target (" + windowsPath + ").",
                        DetectionName = threat.Name,
                        Impact = "The file is moved into the target's NovaCleanRecovery quarantine (hash-verified copy first). The offline system loses the file; nothing else on the target changes.",
                        Recovery = "Restorable byte-for-byte from the target's NovaCleanRecovery store."
                    });
                    break;
                }
                case "remove-persistence":
                {
                    var entry = ParseEntry(step.GetProperty("entry"));
                    var full = snapshotEntries.FirstOrDefault(e => e.Id == entry.Id) ?? entry;
                    if (entry.Kind == "scheduled-task")
                    {
                        // Id grammar: offline:task:<relative path under the Tasks store>
                        string rel = entry.Id.Substring("offline:task:".Length);
                        string rooted = Path.Combine(targetRoot, "Windows", "System32", "Tasks", rel);
                        if (!AgentGate.TryHashFile(rooted, out string sha, out long size)) break;
                        actions.Add(new AgentGate.PlanAction
                        {
                            Type = "remove-task-file",
                            EntryId = entry.Id,
                            Path = rooted,
                            Sha256 = sha,
                            SizeBytes = size,
                            Reason = "Remove the scheduled-task file '" + entry.Name + "' from the offline target.",
                            DetectionName = threat.Name,
                            Impact = "The task definition file is quarantined into the target's NovaCleanRecovery store; the task can never run again unless restored.",
                            Recovery = "Restorable byte-for-byte from the target's NovaCleanRecovery store."
                        });
                    }
                    else if (entry.Kind == "startup-folder")
                    {
                        string rooted = full.Target; // offline startup entries carry the target-rooted path
                        if (!AgentGate.TryHashFile(rooted, out string sha, out long size)) break;
                        actions.Add(new AgentGate.PlanAction
                        {
                            Type = "remove-startup-file",
                            EntryId = entry.Id,
                            Path = rooted,
                            Sha256 = sha,
                            SizeBytes = size,
                            Reason = "Remove the startup file '" + entry.Name + "' from the offline target.",
                            DetectionName = threat.Name,
                            Impact = "The startup file is quarantined into the target's NovaCleanRecovery store.",
                            Recovery = "Restorable byte-for-byte from the target's NovaCleanRecovery store."
                        });
                    }
                    else
                    {
                        // Registry-backed persistence (hives are read-only to
                        // this product) + services/drivers/hosts: recorded
                        // as pending-boot proposals, never edited offline.
                        actions.Add(new AgentGate.PlanAction
                        {
                            Type = "boot-pending",
                            EntryId = entry.Id,
                            Path = full.TargetPath,
                            TargetHash = EntryIdentityHash(full),
                            Reason = "Record " + entry.Kind + " persistence '" + entry.Name + "' (" + entry.Location + ") as a pending-boot proposal.",
                            DetectionName = threat.Name,
                            Impact = "Nothing on the offline disk changes for this entry. The proposal is written to the target's NovaCleanRecovery folder; the booted system's owner must re-verify and freshly consent before the installed service removes it.",
                            Recovery = "The proposal can be withdrawn by rollback; the entry itself is untouched."
                        });
                    }
                    break;
                }
                // stop-process / restore-setting cannot occur offline
                // (no processes run and no settings are collected there).
            }
        }
        return actions;
    }

    // ---------------- identity re-verification (gate hook) ----------------

    /// <summary>The approval gate calls this for every Phase 5 action
    /// before consuming consent. Null = identity intact (or target already
    /// gone, which the executor records); non-null = refuse everything.</summary>
    public string? RecheckAction(AgentGate.PlanAction action)
    {
        try
        {
            switch (action.Type)
            {
                case "stop-process":
                    return null; // the executor stops only processes whose image path matches the threat; a process that already exited is recorded, not a mismatch
                case "remove-persistence":
                {
                    if (!LivePersistence.TryGetEntry(action.EntryId, out var current) || current == null)
                        return null; // already gone — executor records it
                    string hash = EntryIdentityHash(current);
                    return string.Equals(hash, action.TargetHash, StringComparison.OrdinalIgnoreCase)
                        ? null
                        : "Persistence entry changed since approval: " + action.EntryId + ".";
                }
                case "restore-setting":
                {
                    string current = LivePersistence.ReadSetting(action.SettingKey);
                    return string.Equals(Sha256Hex(current), action.Sha256, StringComparison.OrdinalIgnoreCase)
                        ? null
                        : "Setting '" + action.SettingKey + "' changed since approval.";
                }
                case "remove-task-file":
                case "remove-startup-file":
                {
                    if (!File.Exists(action.Path)) return null; // already gone
                    if (action.Sha256 == null || !AgentGate.TryHashFile(action.Path, out string sha, out _) ||
                        !string.Equals(sha, action.Sha256, StringComparison.OrdinalIgnoreCase))
                        return "File changed since approval (SHA-256 mismatch): " + action.Path + ".";
                    return null;
                }
                case "boot-pending":
                {
                    // Boot-pending actions change nothing at execution time;
                    // their identity was bound at proposal and is re-verified
                    // again by the booted system before any real removal.
                    return null;
                }
                default:
                    return "Unknown remediation action type '" + action.Type + "'.";
            }
        }
        catch (Exception ex)
        {
            return "Identity re-verification failed for " + action.Type + ": " + ex.Message;
        }
    }

    /// <summary>True when this service session holds the plan context for
    /// <paramref name="planId"/> (a Phase 5 remediation plan). The Agent API
    /// uses this to route execution here — where journaling, backups and
    /// post-clean verification live — instead of its quarantine-only path.</summary>
    public bool HasContext(string planId)
    {
        lock (_lock) { return _planContexts.ContainsKey(planId); }
    }

    // ---------------- execution ----------------

    public RecoveryExecuteResult Execute(string planId)
    {
        PlanContext? context;
        lock (_lock) { _planContexts.TryGetValue(planId, out context); }
        if (context == null)
            throw new ArgumentException("Unknown plan for this service session. Plans are proposed in-session; propose the remediation again.");
        if (!_gate.TryConsumeForExecution(planId, out var actions, out string error))
            throw new InvalidOperationException(error);

        var record = new ExecutionRecord
        {
            Id = Guid.NewGuid().ToString("N"),
            PlanId = planId,
            Mode = context.Mode,
            ThreatName = context.ThreatName,
            TargetRoot = context.TargetRoot,
            ExecutedAtUtc = DateTimeOffset.UtcNow
        };
        var results = new List<string>();
        bool anyFailed = false;
        var pendingEntries = new List<OfflineRemediation.PendingBootEntry>();

        foreach (var action in actions)
        {
            string line;
            bool ok;
            if (context.Mode == "live") (ok, line) = ExecuteLiveAction(action, context, record);
            else (ok, line) = ExecuteOfflineAction(action, context, record, pendingEntries);
            results.Add(line);
            if (!ok) anyFailed = true;
        }
        if (context.Mode == "offline" && pendingEntries.Count > 0)
        {
            OfflineRemediation.AddPendingBootEntries(context.TargetRoot, context.ThreatName, pendingEntries);
            record.PendingBootActions = pendingEntries.Count;
            record.PendingBootEntryIds = pendingEntries.Select(e => e.Id).ToArray();
            results.Add("boot-pending: " + pendingEntries.Count + " registry persistence entr(ies) recorded as pending-boot proposals in " +
                OfflineRemediation.PendingBootPath(context.TargetRoot) + " (fresh owner consent required on the booted system).");
        }
        record.ActionResults = results.ToArray();

        // ---- post-clean verification (spec §5) ----
        var verification = Verify(context, record, anyFailed);
        record.VerificationState = verification.State;
        record.TracesRemaining = verification.Traces;
        record.RemainingTraces = verification.Remaining;

        lock (_lock)
        {
            _executions.Add(record);
            while (_executions.Count > 10) _executions.RemoveAt(0);
            _state.Executions = _executions.ToList();
            SaveStateLocked();
        }
        _log.Append("recovery", "Remediation executed for '" + context.ThreatName + "' (plan " + planId + "): " +
            results.Count + " action(s), verification: " + record.VerificationState +
            ", traces remaining: " + record.TracesRemaining + ".");
        return new RecoveryExecuteResult
        {
            Ok = !anyFailed,
            PlanId = planId,
            ActionResults = record.ActionResults,
            VerificationState = record.VerificationState,
            TracesRemaining = record.TracesRemaining,
            RemainingTraces = record.RemainingTraces,
            PendingBootActions = record.PendingBootActions,
            Message = VerificationMessage(record)
        };
    }

    private static string VerificationMessage(ExecutionRecord r) => r.VerificationState switch
    {
        "remediated-verified" => "Remediation complete and VERIFIED: the engine's trace recount found no traces of '" + r.ThreatName + "' remaining, affected files rescan clean, and quarantine integrity verified.",
        "remediated-unverified" => "Remediation executed and the engine found no traces remaining, but part of the verification could not be completed — the result is reported as UNVERIFIED, not as proven clean.",
        "partially-remediated" => "Remediation is PARTIAL: " + r.TracesRemaining + " trace(s) remain" +
            (r.PendingBootActions > 0 ? " (including registry persistence recorded as pending-boot proposals — it still exists in the offline hives until the booted system's owner consents to its removal)" : "") +
            ". Remaining: " + string.Join("; ", r.RemainingTraces.Take(10)),
        _ => "Verification could not be completed; no eradication claim is made. See the service log for the failure."
    };

    private (bool Ok, string Line) ExecuteLiveAction(AgentGate.PlanAction action, PlanContext context, ExecutionRecord record)
    {
        try
        {
            switch (action.Type)
            {
                case "stop-process":
                {
                    // Stop ONLY processes whose image path is one of the
                    // threat's files — a name alone is never enough (an
                    // unrelated process may share the name).
                    int stopped = 0;
                    foreach (var proc in Process.GetProcesses())
                    {
                        try
                        {
                            if (!(proc.ProcessName + ".exe").Equals(action.Path, StringComparison.OrdinalIgnoreCase)) continue;
                            string procPath = "";
                            try { procPath = proc.MainModule?.FileName ?? ""; } catch (Exception) { }
                            if (procPath.Length == 0 || !context.ThreatFiles.Contains(procPath, StringComparer.OrdinalIgnoreCase)) continue;
                            proc.Kill();
                            stopped++;
                        }
                        catch (Exception) { }
                        finally { proc.Dispose(); }
                    }
                    return (true, stopped > 0
                        ? "stop-process: terminated " + stopped + " process(es) named " + action.Path + " running from a threat file."
                        : "stop-process: no running process matched " + action.Path + " from a threat path (already exited).");
                }
                case "quarantine-file":
                {
                    if (!File.Exists(action.Path)) return (true, "quarantine: skipped — file no longer present: " + action.Path);
                    var item = _quarantine.Add(action.Path, action.Reason);
                    record.Backups.Add(new ActionBackup { Type = "quarantine-file", Subject = item.Id, PriorValue = action.Path });
                    return (true, "quarantine: " + action.Path + " quarantined (id " + item.Id + ").");
                }
                case "remove-persistence":
                    return ExecuteLiveRemovePersistence(action, context, record);
                case "restore-setting":
                {
                    string prior = LivePersistence.ReadSetting(action.SettingKey);
                    record.Backups.Add(new ActionBackup
                    {
                        Type = "restore-setting", Subject = action.SettingKey, PriorValue = prior
                    });
                    if (!LivePersistence.RestoreSetting(action.SettingKey, action.CleanValue ?? "", out string error))
                        return (false, "restore-setting: FAILED for '" + action.SettingKey + "': " + error);
                    return (true, "restore-setting: '" + action.SettingKey + "' restored (prior tampered value journaled).");
                }
                default:
                    return (false, action.Type + ": not executable against the live system.");
            }
        }
        catch (Exception ex)
        {
            return (false, action.Type + ": FAILED — " + ex.Message);
        }
    }

    private (bool Ok, string Line) ExecuteLiveRemovePersistence(AgentGate.PlanAction action, PlanContext context, ExecutionRecord record)
    {
        var entry = context.SnapshotEntries.FirstOrDefault(e => e.Id == action.EntryId);
        if (entry == null) return (false, "remove-persistence: entry " + action.EntryId + " not found in the plan snapshot.");
        if (!LivePersistence.TryGetEntry(action.EntryId, out var current) || current == null)
            return (true, "remove-persistence: already gone — " + action.EntryId);
        switch (entry.Kind)
        {
            case "service":
            case "driver":
            {
                // Stop (best effort via sc.exe — a Windows component at a
                // fixed path) + disable via the Start value. NEVER delete:
                // reversible-first, rollback re-enables.
                int priorStart = -1;
                using (RegistryKey? svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + entry.Name))
                {
                    try { priorStart = Convert.ToInt32(svc?.GetValue("Start", -1) ?? -1); } catch (Exception) { }
                }
                record.Backups.Add(new ActionBackup
                {
                    Type = "service-start", Subject = entry.Name, PriorValue = priorStart.ToString()
                });
                RunWindowsTool("sc.exe", "stop \"" + entry.Name + "\"");
                using (RegistryKey? svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + entry.Name, writable: true))
                {
                    if (svc == null) return (false, "remove-persistence: service key could not be opened for writing: " + entry.Name);
                    svc.SetValue("Start", 4, RegistryValueKind.DWord);
                }
                return (true, "remove-persistence: service '" + entry.Name + "' stopped and disabled (Start=4; prior Start=" + priorStart + " journaled). The service was NOT deleted.");
            }
            case "scheduled-task":
            {
                string xml = "";
                try { if (File.Exists(entry.Location)) xml = File.ReadAllText(entry.Location); } catch (Exception) { }
                if (xml.Length > 262144) xml = xml.Substring(0, 262144);
                record.Backups.Add(new ActionBackup
                {
                    Type = "scheduled-task", Subject = entry.Name, PriorValue = xml
                });
                int exit = RunWindowsTool("schtasks.exe", "/delete /tn \"\\" + entry.Name + "\" /f");
                bool gone = !File.Exists(entry.Location);
                if (!gone && exit != 0)
                    return (false, "remove-persistence: scheduled task '" + entry.Name + "' could not be deleted (schtasks exit " + exit + ") and its XML is still present.");
                return (true, "remove-persistence: scheduled task '" + entry.Name + "' deleted (XML journaled for rollback).");
            }
            case "startup-folder":
            {
                if (!File.Exists(entry.Target)) return (true, "remove-persistence: startup file already gone — " + entry.Target);
                var item = _quarantine.Add(entry.Target, action.Reason);
                record.Backups.Add(new ActionBackup { Type = "quarantine-file", Subject = item.Id, PriorValue = entry.Target });
                return (true, "remove-persistence: startup file quarantined (id " + item.Id + "): " + entry.Target);
            }
            case "hosts-entry":
            {
                record.Backups.Add(new ActionBackup
                {
                    Type = "hosts-entry", Subject = entry.Name, PriorValue = entry.Target
                });
                string hostsPath = entry.Location;
                var lines = File.ReadAllLines(hostsPath).ToList();
                int removed = lines.RemoveAll(l => l.Trim().Equals(entry.Target.Trim(), StringComparison.Ordinal));
                if (removed == 0) return (false, "remove-persistence: hosts line not found verbatim; nothing changed.");
                File.WriteAllLines(hostsPath, lines);
                return (true, "remove-persistence: hosts line removed for '" + entry.Name + "' (original line journaled).");
            }
            default:
            {
                // Registry value kinds: registry-run, registry-run-once,
                // ifeo-debugger, app-init, winlogon entries.
                string valueName = action.EntryId.Substring(action.EntryId.LastIndexOf("::", StringComparison.Ordinal) + 2);
                if (!LivePersistence.TryOpenLocation(entry.Location, writable: true, out RegistryKey? root, out string subPath) || root == null)
                    return (false, "remove-persistence: cannot open registry location " + entry.Location);
                using (root)
                using (RegistryKey? key = root.OpenSubKey(subPath, writable: true))
                {
                    if (key == null) return (false, "remove-persistence: registry key not found: " + entry.Location);
                    object? prior = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    record.Backups.Add(new ActionBackup
                    {
                        Type = "registry-value", Subject = valueName, Location = entry.Location,
                        PriorValue = prior?.ToString() ?? ""
                    });
                    key.DeleteValue(valueName, throwOnMissingValue: false);
                }
                return (true, "remove-persistence: registry value '" + valueName + "' deleted at " + entry.Location + " (prior value journaled).");
            }
        }
    }

    private (bool Ok, string Line) ExecuteOfflineAction(AgentGate.PlanAction action, PlanContext context,
        ExecutionRecord record, List<OfflineRemediation.PendingBootEntry> pendingEntries)
    {
        try
        {
            switch (action.Type)
            {
                case "quarantine-file":
                case "remove-task-file":
                case "remove-startup-file":
                {
                    if (!File.Exists(action.Path)) return (true, action.Type + ": skipped — file no longer present: " + action.Path);
                    var item = OfflineRemediation.QuarantineFile(context.TargetRoot, action.Path, action.Reason);
                    record.Backups.Add(new ActionBackup
                    {
                        Type = "offline-quarantine", Subject = item.Id, PriorValue = item.TargetRootedPath
                    });
                    return (true, action.Type + ": " + action.Path + " quarantined into the target's NovaCleanRecovery store (id " + item.Id + ", hash verified).");
                }
                case "boot-pending":
                {
                    var entry = context.SnapshotEntries.FirstOrDefault(e => e.Id == action.EntryId);
                    if (entry == null) return (false, "boot-pending: entry " + action.EntryId + " not found in the plan snapshot.");
                    pendingEntries.Add(new OfflineRemediation.PendingBootEntry
                    {
                        Id = entry.Id, Kind = entry.Kind, Name = entry.Name,
                        Target = entry.Target, Location = entry.Location,
                        TargetHash = EntryIdentityHash(entry)
                    });
                    return (true, "boot-pending: " + entry.Kind + " '" + entry.Name + "' will be recorded as a pending-boot proposal (offline hives are never edited).");
                }
                default:
                    return (false, action.Type + ": not executable against an offline target.");
            }
        }
        catch (Exception ex)
        {
            return (false, action.Type + ": FAILED — " + ex.Message);
        }
    }

    /// <summary>Runs a Windows component tool from its fixed System32 path
    /// (never PATH resolution). Returns the exit code, or -1 when the tool
    /// could not run at all. Output is drained (P1-009 discipline).</summary>
    private static int RunWindowsTool(string fileName, string arguments)
    {
        try
        {
            string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", fileName);
            var psi = new ProcessStartInfo
            {
                FileName = path,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p == null) return -1;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(30000))
            {
                try { p.Kill(entireProcessTree: true); } catch (Exception) { }
                return -1;
            }
            try { stdout.Wait(5000); stderr.Wait(5000); } catch (Exception) { }
            return p.ExitCode;
        }
        catch (Exception) { return -1; }
    }

    // ---------------- verification ----------------

    private sealed class VerificationOutcome
    {
        public string State = "verification-incomplete";
        public int Traces;
        public string[] Remaining = Array.Empty<string>();
    }

    private VerificationOutcome Verify(PlanContext context, ExecutionRecord record, bool anyFailed)
    {
        var outcome = new VerificationOutcome();
        bool verifyRan = false;
        bool incomplete = false;
        bool threatStillDetected = false;
        int integrityFailures = 0;
        try
        {
            EngineThreat threat;
            object snapshot;
            if (context.Mode == "live")
            {
                var data = LivePersistence.Collect(context.ThreatFiles);
                var running = LivePersistence.RunningProcesses();
                threat = new EngineThreat
                {
                    Name = context.ThreatName,
                    Classification = context.Classification,
                    Files = context.ThreatFiles.ToList(),
                    Processes = running
                        .Where(p => p.Path.Length > 0 && context.ThreatFiles.Contains(p.Path, StringComparer.OrdinalIgnoreCase))
                        .Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                    Settings = new List<(string, string)>()
                };
                // Settings in the verify threat are intentionally EMPTY:
                // a restored setting is proven by the executor's journal
                // and the gate's pre-execution re-check (the setting's
                // tampered-value hash), not by the trace recount — the
                // recount covers files, processes and persistence, and a
                // FAILED restore already forces partially-remediated via
                // anyFailed. Claiming the recount covers settings too
                // would overstate the verification.
                string currentExclusions = LivePersistence.ReadSetting(LivePersistence.DefenderExclusionsSetting);
                var snapSettings = new List<(string, string)>();
                if (currentExclusions.Length > 0) snapSettings.Add((LivePersistence.DefenderExclusionsSetting, currentExclusions));
                var existingFiles = context.ThreatFiles.Where(File.Exists)
                    .Concat(data.Entries.Select(e => e.TargetPath).Where(p => p.Length > 0 && File.Exists(p)));
                snapshot = SnapshotJson(data.Entries, snapSettings, existingFiles, running.Select(p => p.Name));
            }
            else
            {
                var data = OfflinePersistence.Collect(context.TargetRoot);
                threat = new EngineThreat
                {
                    Name = context.ThreatName,
                    Classification = context.Classification,
                    Files = context.ThreatFiles.ToList(),
                    Processes = new List<string>(),
                    Settings = new List<(string, string)>()
                };
                var existing = new List<string>();
                foreach (string wf in context.ThreatFiles)
                {
                    string? rooted = OfflineRemediation.MapToTargetRoot(context.TargetRoot, wf);
                    if (rooted != null && File.Exists(rooted)) existing.Add(wf);
                }
                snapshot = SnapshotJson(data.Entries, new List<(string, string)>(), existing, Array.Empty<string>());
            }
            var (traces, remaining) = EngineVerify(threat, snapshot);
            if (traces < 0) throw new InvalidOperationException("Engine returned an invalid trace count.");
            outcome.Traces = traces;
            outcome.Remaining = remaining;
            verifyRan = true;

            // Rescan: every threat file that still exists gets a fresh
            // engine verdict. A surviving malicious verdict is a trace the
            // snapshot recount cannot see (it only checks existence).
            foreach (string f in context.ThreatFiles)
            {
                string path = context.Mode == "live" ? f
                    : OfflineRemediation.MapToTargetRoot(context.TargetRoot, f) ?? "";
                if (path.Length == 0 || !File.Exists(path)) continue;
                var verdict = _engine.ScanFile(path);
                if (verdict.Verdict == "malicious") threatStillDetected = true;
                else if (verdict.Verdict is "error" or "timeout" or "cancelled") incomplete = true;
            }

            // Quarantine integrity: the store(s) this execution used.
            if (context.Mode == "live")
            {
                var (checkedCount, failed) = _quarantine.VerifyAllIntegrity();
                integrityFailures = failed;
            }
            else
            {
                var (checkedCount, failed) = OfflineRemediation.VerifyQuarantineIntegrity(context.TargetRoot);
                integrityFailures = failed;
            }
        }
        catch (Exception ex)
        {
            _log.Append("recovery", "Post-clean verification could not complete for '" + context.ThreatName + "': " + ex.Message);
            outcome.State = "verification-incomplete";
            outcome.Traces = -1;
            return outcome;
        }
        outcome.State = ComputeVerificationState(anyFailed, verifyRan, incomplete, outcome.Traces, threatStillDetected, integrityFailures);
        return outcome;
    }

    /// <summary>The Phase 5 verification state machine — pure, unit-tested.
    /// Never upgrades past the evidence.</summary>
    public static string ComputeVerificationState(bool anyActionFailed, bool verifyRan, bool verifyIncomplete,
        int tracesRemaining, bool threatStillDetected, int quarantineIntegrityFailures)
    {
        if (!verifyRan) return "verification-incomplete";
        if (anyActionFailed || tracesRemaining > 0 || threatStillDetected) return "partially-remediated";
        if (verifyIncomplete || quarantineIntegrityFailures > 0) return "remediated-unverified";
        return "remediated-verified";
    }

    // ---------------- rollback ----------------

    public RecoveryRollbackResult RollbackLast()
    {
        ExecutionRecord? record;
        lock (_lock)
        {
            record = _executions.LastOrDefault(e => !e.RolledBack);
        }
        if (record == null)
            return new RecoveryRollbackResult { Ok = false, Message = "No executed remediation is available to roll back." };
        var restored = new List<string>();
        var problems = new List<string>();
        foreach (var backup in record.Backups.AsEnumerable().Reverse())
        {
            try
            {
                switch (backup.Type)
                {
                    case "registry-value":
                    {
                        if (!LivePersistence.TryOpenLocation(backup.Location, writable: true, out RegistryKey? root, out string subPath) || root == null)
                        { problems.Add("registry location unopenable: " + backup.Location); break; }
                        using (root)
                        using (RegistryKey? key = root.OpenSubKey(subPath, writable: true) ?? root.CreateSubKey(subPath))
                        {
                            if (key == null) { problems.Add("registry key unopenable: " + backup.Location); break; }
                            key.SetValue(backup.Subject, backup.PriorValue, RegistryValueKind.String);
                            restored.Add("registry value '" + backup.Subject + "' at " + backup.Location);
                        }
                        break;
                    }
                    case "service-start":
                    {
                        using RegistryKey? svc = Registry.LocalMachine.OpenSubKey(
                            @"SYSTEM\CurrentControlSet\Services\" + backup.Subject, writable: true);
                        if (svc == null) { problems.Add("service key missing: " + backup.Subject); break; }
                        if (int.TryParse(backup.PriorValue, out int start) && start >= 0)
                        {
                            svc.SetValue("Start", start, RegistryValueKind.DWord);
                            restored.Add("service '" + backup.Subject + "' Start restored to " + start + " (not auto-started by rollback)");
                        }
                        break;
                    }
                    case "scheduled-task":
                    {
                        if (backup.PriorValue.Length == 0) { problems.Add("task '" + backup.Subject + "' has no journaled XML to restore from."); break; }
                        string tmp = Path.Combine(Path.GetTempPath(), "novaclean-task-restore-" + Guid.NewGuid().ToString("N") + ".xml");
                        File.WriteAllText(tmp, backup.PriorValue);
                        int exit = RunWindowsTool("schtasks.exe", "/create /tn \"\\" + backup.Subject + "\" /xml \"" + tmp + "\" /f");
                        try { File.Delete(tmp); } catch (Exception) { }
                        if (exit == 0) restored.Add("scheduled task '" + backup.Subject + "' re-created from its journaled XML");
                        else problems.Add("scheduled task '" + backup.Subject + "' re-create failed (schtasks exit " + exit + ").");
                        break;
                    }
                    case "restore-setting":
                    {
                        if (LivePersistence.RestoreSetting(backup.Subject, backup.PriorValue, out string error))
                            restored.Add("setting '" + backup.Subject + "' reverted to its prior value");
                        else problems.Add("setting '" + backup.Subject + "' revert failed: " + error);
                        break;
                    }
                    case "hosts-entry":
                    {
                        string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                            "System32", "drivers", "etc", "hosts");
                        var lines = File.ReadAllLines(hostsPath).ToList();
                        if (!lines.Any(l => l.Trim().Equals(backup.PriorValue.Trim(), StringComparison.Ordinal)))
                        {
                            lines.Add(backup.PriorValue);
                            File.WriteAllLines(hostsPath, lines);
                        }
                        restored.Add("hosts line re-added for '" + backup.Subject + "'");
                        break;
                    }
                    case "offline-quarantine":
                    {
                        if (OfflineRemediation.RestoreFile(record.TargetRoot, backup.Subject, out string error))
                            restored.Add("offline quarantined file restored: " + backup.PriorValue);
                        else problems.Add("offline restore failed for " + backup.PriorValue + ": " + error);
                        break;
                    }
                    case "quarantine-file":
                        // Deliberately NOT auto-restored: putting a detected
                        // file back is the owner's explicit Quarantine
                        // restore decision, never a rollback side effect.
                        restored.Add("quarantine item " + backup.Subject + " left in quarantine by design (restore it explicitly from Quarantine if wanted)");
                        break;
                }
            }
            catch (Exception ex) { problems.Add(backup.Type + " (" + backup.Subject + "): " + ex.Message); }
        }
        // Withdraw exactly the pending-boot proposals THIS execution added.
        if (record.Mode == "offline" && record.PendingBootEntryIds.Length > 0)
        {
            int removed = OfflineRemediation.RemovePendingBootEntries(record.TargetRoot, record.PendingBootEntryIds);
            if (removed > 0) restored.Add(removed + " pending-boot proposal(s) withdrawn");
        }
        lock (_lock)
        {
            record.RolledBack = true;
            _state.Executions = _executions.ToList();
            SaveStateLocked();
        }
        _log.Append("recovery", "Remediation rollback for '" + record.ThreatName + "': " + restored.Count +
            " item(s) restored, " + problems.Count + " problem(s).");
        return new RecoveryRollbackResult
        {
            Ok = problems.Count == 0,
            Restored = restored.ToArray(),
            Message = problems.Count == 0
                ? "Rollback complete: every journaled backup was restored."
                : "Rollback finished with problems: " + string.Join("; ", problems)
        };
    }

    // ---------------- status ----------------

    public RecoveryStatusResult Status(string componentVerification)
    {
        lock (_lock)
        {
            var last = _executions.LastOrDefault();
            int pendingCount = 0;
            bool pendingPresent = false;
            // A pending-boot proposal on the SYSTEM drive root is how an
            // offline session's proposals meet the booted installation.
            string sysRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? "C:\\";
            var sysPending = OfflineRemediation.ReadPendingBoot(sysRoot);
            if (sysPending != null && sysPending.Entries.Count > 0)
            {
                pendingPresent = true;
                pendingCount += sysPending.Entries.Count;
            }
            if (_lastOfflineTargetRoot.Length > 0)
            {
                var targetPending = OfflineRemediation.ReadPendingBoot(_lastOfflineTargetRoot);
                if (targetPending != null && targetPending.Entries.Count > 0)
                {
                    pendingPresent = true;
                    pendingCount += targetPending.Entries.Count;
                }
            }
            return new RecoveryStatusResult
            {
                InvestigationState = _state.LastInvestigationUtc == null ? "never-run" : "completed",
                LastInvestigationUtc = _state.LastInvestigationUtc,
                PersistenceEntries = _state.LastInvestigationEntries,
                AttributedCount = _state.LastAttributed,
                SuspiciousCount = _state.LastSuspicious,
                SevereAssessment = _state.LastSevereAssessment.Length == 0 ? "not-assessed" : _state.LastSevereAssessment,
                SevereEvidence = _state.LastSevereEvidence,
                LastPlanSummary = _gate.CurrentPlan?.Summary ?? "",
                LastVerificationState = last?.VerificationState ?? "none",
                LastTracesRemaining = last?.TracesRemaining ?? 0,
                LastRemainingTraces = last?.RemainingTraces ?? Array.Empty<string>(),
                LastExecutionUtc = last?.ExecutedAtUtc,
                PendingBootActionsPresent = pendingPresent,
                PendingBootActionCount = pendingCount,
                OfflineTargetRoot = _lastOfflineTargetRoot,
                ComponentVerification = componentVerification,
                Notes = pendingPresent
                    ? new[] { "Pending-boot proposals exist. They authorize nothing: the installed service must re-verify each entry against the live system and obtain fresh owner consent before removing any of them." }
                    : Array.Empty<string>()
            };
        }
    }

    // ---------------- state persistence ----------------

    private string StatePath => Path.Combine(_dataDir, "recovery-state.json");

    private void LoadState()
    {
        try
        {
            if (!File.Exists(StatePath)) return;
            var state = JsonSerializer.Deserialize<RecoveryStateFile>(File.ReadAllText(StatePath), JsonOptions.Default);
            if (state == null) return;
            _state = state;
            _executions.AddRange(state.Executions);
            _lastOfflineTargetRoot = state.LastOfflineTargetRoot;
        }
        catch (Exception) { /* a damaged recovery state must not stop the service; it is rebuilt from live facts */ }
    }

    private void SaveStateLocked()
    {
        try
        {
            _state.Executions = _executions.ToList();
            string tmp = StatePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(_state, JsonOptions.Default));
            File.Move(tmp, StatePath, overwrite: true);
        }
        catch (Exception) { /* status persistence is best-effort; the journal + quarantine stores are the durable records */ }
    }
}

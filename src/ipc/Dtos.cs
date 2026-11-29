using System.Text.Json;
using System.Text.Json.Serialization;

namespace NovaClean.Ipc;

/// <summary>Request envelope: one JSON object per frame.</summary>
public sealed class IpcRequest
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("command")] public string Command { get; set; } = "";
    /// <summary>Command-specific payload object; absent/null for parameterless commands.</summary>
    [JsonPropertyName("payload")] public JsonElement? Payload { get; set; }
}

/// <summary>Response envelope: exactly one response per request, same id echoed back.</summary>
public sealed class IpcResponse
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("ok")] public bool Ok { get; set; }
    [JsonPropertyName("errorCode")] public string? ErrorCode { get; set; }
    [JsonPropertyName("errorMessage")] public string? ErrorMessage { get; set; }
    [JsonPropertyName("result")] public JsonElement? Result { get; set; }

    public static IpcResponse Success(string id, object? result)
    {
        JsonElement? element = null;
        if (result != null)
            element = JsonSerializer.SerializeToElement(result, JsonOptions.Default);
        return new IpcResponse { Id = id, Ok = true, Result = element };
    }

    public static IpcResponse Error(string id, string code, string message) =>
        new IpcResponse { Id = id, Ok = false, ErrorCode = code, ErrorMessage = message };
}

/// <summary>Shared serializer options: camelCase on the wire, case-insensitive reads.</summary>
public static class JsonOptions
{
    public static readonly JsonSerializerOptions Default = new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };
}

// ---- Command payloads ----

public sealed class ScanStartPayload
{
    /// <summary>quick | full | custom</summary>
    public string Mode { get; set; } = "";
    /// <summary>Required (non-empty) for custom; must be empty/absent otherwise. Each path must exist.</summary>
    public string[]? Paths { get; set; }
}

public sealed class IdPayload
{
    /// <summary>Opaque quarantine item id. Never a filesystem path.</summary>
    public string Id { get; set; } = "";
}

public sealed class SettingsSetPayload
{
    /// <summary>Only keys from Protocol.SettingsAllowList; values must match the documented types.</summary>
    public Dictionary<string, JsonElement> Settings { get; set; } = new Dictionary<string, JsonElement>();
}

public sealed class EventsListPayload
{
    /// <summary>Return events with sequence greater than this value (0 = from the start of the retained log).</summary>
    public long SinceSequence { get; set; }
    /// <summary>Optional event-type filter, e.g. "detection". Empty = all types.</summary>
    public string? Type { get; set; }
}

// ---- Command results ----

public sealed class HealthResult
{
    public string ServiceState { get; set; } = "unknown"; // running | degraded
    public string ServiceVersion { get; set; } = "";
    public int ProtocolVersion { get; set; }
    public bool EngineAvailable { get; set; }
    /// <summary>Honest engine state: "available", or the reason it is not (e.g. "engine binary not installed").</summary>
    public string EngineState { get; set; } = "";
    public string EngineVersion { get; set; } = "";
    public string DefinitionsVersion { get; set; } = "";
    /// <summary>Phase 2: state of the signed definitions package as verified by the engine:
    /// current | expired | recovered-previous | missing | invalid | not-configured | engine-unavailable.
    /// Empty on pre-Phase-2 services.</summary>
    public string DefinitionsStatus { get; set; } = "";
    /// <summary>Phase 2: total verified rules (hash + pattern) in the active definitions package.</summary>
    public int DefinitionRuleCount { get; set; }
    /// <summary>USER-MODE monitoring state (FileSystemWatcher). This is NOT kernel/minifilter interception.</summary>
    public MonitorState Monitor { get; set; } = new MonitorState();
    public GuardState Guards { get; set; } = new GuardState();
    public int QuarantineCount { get; set; }
    public DateTimeOffset UtcNow { get; set; }
}

public sealed class MonitorState
{
    /// <summary>True only while the user-mode FileSystemWatcher monitor is actually running.</summary>
    public bool Running { get; set; }
    /// <summary>Always "user-mode-filesystem-watcher" — the honest mechanism label.</summary>
    public string Mode { get; set; } = "user-mode-filesystem-watcher";
    public string[] WatchedFolders { get; set; } = Array.Empty<string>();
    public long DroppedEventCount { get; set; }
}

public sealed class GuardState
{
    /// <summary>User-mode behavioural ransomware guard: heuristic observation of rename/write bursts in watched folders.</summary>
    public bool RansomwareGuardRunning { get; set; }
    public string RansomwareGuardMode { get; set; } = "user-mode-behavioural";
    public string RansomwareGuardNote { get; set; } =
        "User-mode observation only. NOVA Clean has no kernel driver and cannot block writes before they happen.";
}

public sealed class DetectionDto
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    /// <summary>critical | high | medium | low</summary>
    public string Severity { get; set; } = "";
    public string Detail { get; set; } = "";
    public DateTimeOffset DetectedAtUtc { get; set; }
    /// <summary>Phase 2 §5 classification, kept distinct in reporting:
    /// malware | pua | suspicious. Empty on pre-Phase-2 scan paths.</summary>
    public string Classification { get; set; } = "";
    /// <summary>SHA-256 (hex) of the detected file, when the scan side computed one. The approval gate always re-computes at propose time and binds the plan to its own computed value.</summary>
    public string? Sha256 { get; set; }
    /// <summary>Detection confidence (0..1) when the scan side reports one; shown to the owner in the consent prompt.</summary>
    public double? Confidence { get; set; }
}

public sealed class ScanStatusResult
{
    /// <summary>idle | running | completed | cancelled | failed | engine-unavailable</summary>
    public string State { get; set; } = "idle";
    public string Mode { get; set; } = "";
    public long FilesScanned { get; set; }
    public long FilesTotal { get; set; } // 0 when the total is not known yet
    public string CurrentPath { get; set; } = "";
    public DateTimeOffset? StartedAtUtc { get; set; }
    public DateTimeOffset? FinishedAtUtc { get; set; }
    public string Message { get; set; } = "";
    public DetectionDto[] Detections { get; set; } = Array.Empty<DetectionDto>();
    /// <summary>Files the engine errored on — never counted as scanned (P1-010).</summary>
    public int FilesErrored { get; set; }
    /// <summary>Directories the walk could not enter (access denied etc.) (P1-010).</summary>
    public int DirectoriesInaccessible { get; set; }
    /// <summary>Files skipped because of owner exclusions — never counted as scanned (P1-010).</summary>
    public int FilesExcluded { get; set; }
    /// <summary>Files only partly inspected (e.g. archives with unscanned entries) (P1-010/P1-022).</summary>
    public int FilesPartiallyScanned { get; set; }
}

public sealed class QuarantineItemDto
{
    /// <summary>Opaque id used by quarantine.restore / quarantine.delete.</summary>
    public string Id { get; set; } = "";
    public string OriginalPath { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public long SizeBytes { get; set; }
    public string Sha256 { get; set; } = "";
    public string Reason { get; set; } = "";
    public DateTimeOffset QuarantinedAtUtc { get; set; }
}

public sealed class QuarantineListResult
{
    public QuarantineItemDto[] Items { get; set; } = Array.Empty<QuarantineItemDto>();
}

public sealed class SettingsDto
{
    public bool RealTimeProtection { get; set; }
    public bool ScheduledScanEnabled { get; set; }
    public string ScheduledScanTime { get; set; } = "02:00";
    public bool CloudReputation { get; set; }
    public string[] Exclusions { get; set; } = Array.Empty<string>();
    /// <summary>Phase 9: owner opt-in for the localhost Agent Access API. Default false.</summary>
    public bool AgentAccessEnabled { get; set; }
    /// <summary>Run one quick scan automatically when the service starts (boot/quick-start scan). Default false.</summary>
    public bool BootScanEnabled { get; set; }
    /// <summary>Phase 9 tunnel milestone: owner opt-in for the Cloudflare tunnel supervisor. Default false.</summary>
    public bool AgentTunnelEnabled { get; set; }
    /// <summary>Public tunnel hostname (owner decision 2026-11-28). The DNS record is created at install time, never by the app.</summary>
    public string AgentTunnelHostname { get; set; } = "win-agt.novamail.store";
}

public sealed class EventDto
{
    public long Sequence { get; set; }
    public DateTimeOffset AtUtc { get; set; }
    /// <summary>monitor | detection | scan | settings | service | update | guard</summary>
    public string Type { get; set; } = "";
    public string Message { get; set; } = "";
    public string Path { get; set; } = "";
}

public sealed class EventsListResult
{
    public EventDto[] Events { get; set; } = Array.Empty<EventDto>();
    /// <summary>Sequence of the newest retained event, for the next sinceSequence poll.</summary>
    public long LatestSequence { get; set; }
}

// ---- Phase 9: Agent Access ----

public sealed class AgentConsentPayload
{
    public bool Granted { get; set; }
    /// <summary>The plan id this consent applies to. One plan = one consent; execution consumes it.</summary>
    public string PlanId { get; set; } = "";
}

public sealed class AgentAuditPayload
{
    /// <summary>Maximum entries to return (1..200, newest last).</summary>
    public int Max { get; set; } = 50;
}

public sealed class AgentStatusResult
{
    /// <summary>Owner setting: Agent Access enabled in Settings.</summary>
    public bool Enabled { get; set; }
    /// <summary>True only while the localhost listener is actually running.</summary>
    public bool ListenerRunning { get; set; }
    /// <summary>Always "127.0.0.1" — the listener binds loopback only.</summary>
    public string BindAddress { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 47821;
    /// <summary>True after agent.killswitch until the owner re-enables Agent Access in Settings.</summary>
    public bool KillSwitchEngaged { get; set; }
    /// <summary>Approval gate: a plan has been proposed in this service session.</summary>
    public bool PlanProposed { get; set; }
    public string PendingPlanId { get; set; } = "";
    public string PendingPlanSummary { get; set; } = "";
    /// <summary>Owner consent recorded for PendingPlanId via the local UI only.</summary>
    public bool ConsentGranted { get; set; }
    /// <summary>When the pending plan was proposed (UTC); empty/null when no plan is pending.</summary>
    public DateTimeOffset? PendingPlanProposedAtUtc { get; set; }
    /// <summary>When the pending plan expires (proposed + 15 minutes). Execution after this is refused and the plan invalidated.</summary>
    public DateTimeOffset? PendingPlanExpiresAtUtc { get; set; }
    /// <summary>Full per-action detail of the pending plan — path, hash, detection name, confidence, action, impact, recovery — so the UI consent prompt can show the owner exactly what was approved (spec §3 display list).</summary>
    public PlanActionDto[] PendingPlanActions { get; set; } = Array.Empty<PlanActionDto>();
    /// <summary>False when the last agent-audit.jsonl write failed (P1-029); health surfaces this as degraded.</summary>
    public bool AuditLogHealthy { get; set; } = true;
    /// <summary>The audit-write failure, when AuditLogHealthy is false.</summary>
    public string? AuditLogError { get; set; }
    /// <summary>stopped | process-running | connected | failed | not-configured — from the tunnel supervisor. "connected" is set only after cloudflared reports a registered tunnel connection.</summary>
    public string TunnelState { get; set; } = "disabled";
    /// <summary>Configured public tunnel hostname (win-agt.novamail.store by decision of the owner).</summary>
    public string TunnelHostname { get; set; } = "win-agt.novamail.store";
    /// <summary>Human-readable tunnel detail (e.g. why it is not-configured).</summary>
    public string TunnelDetail { get; set; } = "";
    /// <summary>Currently valid paired agent sessions.</summary>
    public int PairedSessions { get; set; }
}

/// <summary>One action of a pending remediation plan, as shown to the owner in the consent prompt.</summary>
public sealed class PlanActionDto
{
    /// <summary>quarantine-file | quarantine-restore | quarantine-delete</summary>
    public string Type { get; set; } = "";
    /// <summary>File path for quarantine-file; the recorded original path for quarantine-restore/delete.</summary>
    public string Path { get; set; } = "";
    /// <summary>Opaque quarantine id for quarantine-restore/delete actions; empty otherwise.</summary>
    public string QuarantineId { get; set; } = "";
    public string Reason { get; set; } = "";
    /// <summary>SHA-256 (hex) the approval is bound to, captured at propose time.</summary>
    public string? Sha256 { get; set; }
    public long SizeBytes { get; set; }
    public string? DetectionName { get; set; }
    /// <summary>critical | high | medium | low, when the action came from a detection.</summary>
    public string? Severity { get; set; }
    public double? Confidence { get; set; }
    /// <summary>Plain-language impact note shown before approval.</summary>
    public string Impact { get; set; } = "";
    /// <summary>Plain-language recovery note shown before approval.</summary>
    public string Recovery { get; set; } = "";
}

public sealed class AuditEntryDto
{
    public DateTimeOffset AtUtc { get; set; }
    /// <summary>allowed | denied | executed | refused</summary>
    public string Outcome { get; set; } = "";
    public string Method { get; set; } = "";
    public string Path { get; set; } = "";
    public string Detail { get; set; } = "";
}

public sealed class AgentAuditResult
{
    public AuditEntryDto[] Entries { get; set; } = Array.Empty<AuditEntryDto>();
}

public sealed class UpdatesCheckResult
{
    /// <summary>not-configured | up-to-date | update-available | check-failed</summary>
    public string State { get; set; } = "not-configured";
    public string Message { get; set; } = "";
    public string CurrentDefinitionsVersion { get; set; } = "";
    public string CurrentEngineVersion { get; set; } = "";
}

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
    /// <summary>Phase 3: resume the interrupted scan recorded in the service's
    /// scan checkpoint (same mode/roots; enumeration is repeated and the
    /// already-processed prefix is skipped). Ignored when no checkpoint exists
    /// for the requested mode — the service then starts a fresh scan.</summary>
    public bool Resume { get; set; }
}

/// <summary>Payload for process.inspect. Start=true begins an inspection when
/// none is running; the call always returns the latest inspection state.</summary>
public sealed class ProcessInspectPayload
{
    public bool Start { get; set; }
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
    /// <summary>v0.9.1: the P1-002 data-directory DACL policy state, exposed so the desktop's first-run self check can report the data dir security item precisely instead of inferring it from the degraded flag. True on pre-v0.9.1 services only when the field is absent — the desktop treats a missing field as unknown, not as secure.</summary>
    public bool DataDirSecure { get; set; }
    /// <summary>v0.9.1: why the data-dir DACL policy check failed, when DataDirSecure is false.</summary>
    public string? DataDirSecurityError { get; set; }
    /// <summary>USER-MODE layered monitoring state. This is NOT kernel/minifilter interception.</summary>
    public MonitorState Monitor { get; set; } = new MonitorState();
    public GuardState Guards { get; set; } = new GuardState();
    /// <summary>Phase 4: integrity verification of the product's own files (self-protection).</summary>
    public SelfProtectionState SelfProtection { get; set; } = new SelfProtectionState();
    public int QuarantineCount { get; set; }
    public DateTimeOffset UtcNow { get; set; }
}

public sealed class MonitorState
{
    /// <summary>True only while the user-mode layered monitor is actually running.</summary>
    public bool Running { get; set; }
    /// <summary>Always "user-mode-layered" — the honest mechanism label (Phase 4:
    /// FileSystemWatcher + process-start observation + persistence watch +
    /// periodic reconciliation; still NOT kernel interception).</summary>
    public string Mode { get; set; } = "user-mode-layered";
    public string[] WatchedFolders { get; set; } = Array.Empty<string>();
    /// <summary>Events dropped from the bounded queue (drop-oldest) since the counter began.</summary>
    public long DroppedEventCount { get; set; }
    /// <summary>Phase 4: watcher error/overflow events — each one means live events
    /// may have been lost and a reconciliation sweep was run to recover them.</summary>
    public long OverflowEventCount { get; set; }
    /// <summary>Phase 4: files recovered LATE by reconciliation sweeps (missed by
    /// live watching — overflow, downtime, or drift) and processed after the fact.</summary>
    public long ReconciledEventCount { get; set; }
    /// <summary>Phase 4: when the last reconciliation sweep ran (null when none has).</summary>
    public DateTimeOffset? LastReconciliationUtc { get; set; }
    /// <summary>Phase 4: true while the process-start observation layer is running.</summary>
    public bool ProcessWatchRunning { get; set; }
    /// <summary>Phase 4: true while the removable-media monitor is running.</summary>
    public bool RemovableMediaRunning { get; set; }
}

public sealed class GuardState
{
    /// <summary>User-mode behavioural ransomware guard: multi-signal scoring over monitor observations.</summary>
    public bool RansomwareGuardRunning { get; set; }
    public string RansomwareGuardMode { get; set; } = "user-mode-behavioural-multisignal";
    public string RansomwareGuardNote { get; set; } =
        "User-mode observation only. NOVA Clean has no kernel driver and cannot block writes before they happen. Containment is reactive: quarantine (reversible) and process suspension after a multi-signal incident.";
    /// <summary>Phase 4: current behavioural score inside the sliding window.</summary>
    public int CurrentScore { get; set; }
    /// <summary>Phase 4: score at which the guard raises an alert (event log only).</summary>
    public int AlertThreshold { get; set; }
    /// <summary>Phase 4: score (with ≥2 distinct signals) at which containment runs.</summary>
    public int IncidentThreshold { get; set; }
    /// <summary>Phase 4: total recorded ransomware incidents.</summary>
    public int IncidentCount { get; set; }
    /// <summary>Phase 4: when the most recent incident was recorded (null when none).</summary>
    public DateTimeOffset? LastIncidentUtc { get; set; }
}

/// <summary>Phase 4: self-protection integrity verification state.</summary>
public sealed class SelfProtectionState
{
    /// <summary>ok | baseline-created | tamper-detected | unavailable | not-run</summary>
    public string Status { get; set; } = "not-run";
    public string Detail { get; set; } = "";
    public int CheckedCount { get; set; }
    public string[] TamperedEntries { get; set; } = Array.Empty<string>();
    public DateTimeOffset? LastCheckUtc { get; set; }
}

/// <summary>Phase 4: one ransomware incident record, as persisted by the guard.</summary>
public sealed class IncidentDto
{
    public string Id { get; set; } = "";
    public DateTimeOffset DetectedAtUtc { get; set; }
    public int Score { get; set; }
    /// <summary>Distinct behavioural signals that produced the score.</summary>
    public string[] Signals { get; set; } = Array.Empty<string>();
    /// <summary>Files involved in the incident's burst (the containment set).</summary>
    public string[] AffectedFiles { get; set; } = Array.Empty<string>();
    /// <summary>What containment actually did, per file/process, with outcomes.</summary>
    public string[] ContainmentActions { get; set; } = Array.Empty<string>();
    /// <summary>Which process was suspended and why — or why none could be attributed.</summary>
    public string ProcessAttribution { get; set; } = "";
    /// <summary>contained | detected</summary>
    public string Status { get; set; } = "";
    public string RecoveryGuidance { get; set; } = "";
}

public sealed class ProtectionIncidentsResult
{
    public IncidentDto[] Incidents { get; set; } = Array.Empty<IncidentDto>();
    public int TotalCount { get; set; }
}

/// <summary>Phase 4: one currently connected removable volume.</summary>
public sealed class RemovableVolumeDto
{
    public string Root { get; set; } = "";
    public string Label { get; set; } = "";
    public long TotalBytes { get; set; }
    public bool AutorunPresent { get; set; }
    public bool AutorunSuspicious { get; set; }
}

/// <summary>Phase 4: the recorded outcome of one removable-volume arrival.</summary>
public sealed class RemovableScanDto
{
    public string Root { get; set; } = "";
    public DateTimeOffset ArrivedAtUtc { get; set; }
    public string[] AutorunFindings { get; set; } = Array.Empty<string>();
    /// <summary>started | deferred | policy-off | unavailable | failed | not-requested</summary>
    public string ScanState { get; set; } = "";
    public string ScanMessage { get; set; } = "";
}

public sealed class UsbListResult
{
    public RemovableVolumeDto[] Volumes { get; set; } = Array.Empty<RemovableVolumeDto>();
    public RemovableScanDto[] Scans { get; set; } = Array.Empty<RemovableScanDto>();
    public bool ScanOnConnectEnabled { get; set; }
}

public sealed class UsbImmunizePayload
{
    /// <summary>Root of a currently connected removable volume, e.g. "E:\\".</summary>
    public string Root { get; set; } = "";
}

public sealed class UsbImmunizeResult
{
    public bool Ok { get; set; }
    public string Root { get; set; } = "";
    public string Message { get; set; } = "";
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
    /// <summary>v0.9.2: the measured scan rate in files per second, computed by the service from real progress samples over a rolling window. Null while the rate cannot be computed yet (the scan just started, or the count has not moved) — never a fabricated figure; the UI says the rate is still being measured.</summary>
    public double? ScanRateFilesPerSecond { get; set; }
    /// <summary>v0.9.2: estimated seconds remaining, derived from the measured rate and the remaining file count. Null when the rate or the total is not known yet. Always an estimate, and labelled as one in the UI.</summary>
    public double? ScanEtaSeconds { get; set; }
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
    /// <summary>Phase 3: full coverage accounting for this scan (volumes,
    /// directories, files by analysis depth, streams, exclusions, system
    /// areas, final status in the spec vocabulary). Null for idle status
    /// before any scan and on pre-Phase-3 services.</summary>
    public ScanCoverageDto? Coverage { get; set; }
    /// <summary>Phase 3: true when a previous scan of some mode was
    /// interrupted (cancelled/failed/service stopped) and left a checkpoint
    /// that scan.start with resume=true can continue.</summary>
    public bool InterruptedScanAvailable { get; set; }
    /// <summary>Human-readable detail about the interrupted scan (mode, progress, when).</summary>
    public string? InterruptedScanDetail { get; set; }
    /// <summary>The interrupted scan's mode (quick | full | custom), for a resume request. Null when none.</summary>
    public string? InterruptedScanMode { get; set; }
}

// ---- Phase 3: coverage reporting ----

/// <summary>Per-volume (per-root) coverage for one scan.</summary>
public sealed class ScanVolumeCoverageDto
{
    /// <summary>Volume root, e.g. "C:\". For quick/custom scans this is the scan root itself.</summary>
    public string Root { get; set; } = "";
    public string Label { get; set; } = "";
    /// <summary>NTFS | FAT32 | exFAT | ReFS | "" when unknown.</summary>
    public string Format { get; set; } = "";
    public bool Scanned { get; set; }
    /// <summary>Why this volume/root was not scanned (not-ready, policy, duplicate physical volume…). Null when scanned.</summary>
    public string? SkipReason { get; set; }
    public long FilesDiscovered { get; set; }
    public long FilesFullyAnalyzed { get; set; }
    public long FilesInaccessible { get; set; }
    public long DirectoriesInaccessible { get; set; }
}

/// <summary>Phase 3 §4: special system areas investigated by a Full Scan,
/// from trusted metadata (registry, task store, boot files). Read-only —
/// the probe never modifies any of it.</summary>
public sealed class SystemAreasCoverageDto
{
    public int ServicesExamined { get; set; }
    public int DriversExamined { get; set; }
    public int ScheduledTasksExamined { get; set; }
    public int StartupEntriesExamined { get; set; }
    /// <summary>Windows boot loader files (winload) were found present. Absence is a finding, never an automatic repair.</summary>
    public bool BootFilesPresent { get; set; }
    /// <summary>mounted | not-mounted | inaccessible — EFI system partition reachability from the OS.</summary>
    public string EfiStatus { get; set; } = "";
    /// <summary>Bounded findings (missing binaries, binaries in user-writable locations, …).</summary>
    public string[] Findings { get; set; } = Array.Empty<string>();
    /// <summary>Windows security configuration observations (e.g. Defender policy values). Reported, never changed.</summary>
    public string[] SecurityFindings { get; set; } = Array.Empty<string>();
}

/// <summary>
/// Phase 3 §3 coverage report. Counts are measured, never estimated, and
/// never rounded up: a file is "fully analyzed" only when the engine
/// returned a definitive verdict for it. Categories are coverage
/// dimensions, not a partition — a file that changed during its scan, for
/// example, is counted both as analyzed and as changed.
/// </summary>
public sealed class ScanCoverageDto
{
    public int VolumesDiscovered { get; set; }
    public int VolumesScanned { get; set; }
    public ScanVolumeCoverageDto[] Volumes { get; set; } = Array.Empty<ScanVolumeCoverageDto>();
    public long DirectoriesDiscovered { get; set; }
    public long DirectoriesScanned { get; set; }
    public long DirectoriesInaccessible { get; set; }
    /// <summary>Directory reparse points (junctions/symlinks) NOT descended, by traversal policy (loop prevention).</summary>
    public long DirectoriesSkippedReparse { get; set; }
    public long FilesDiscovered { get; set; }
    /// <summary>Files with a definitive engine verdict (clean or a detection).</summary>
    public long FilesFullyAnalyzed { get; set; }
    /// <summary>Files the engine could only partially analyze (archive entry caps, oversized hash-only is NOT partial — it is fully analyzed by hash).</summary>
    public long FilesPartiallyAnalyzed { get; set; }
    /// <summary>Files discovered but not readable at scan time (locked, access denied, vanished).</summary>
    public long FilesInaccessible { get; set; }
    /// <summary>Subset of partially analyzed files whose partiality is due to unsupported content (e.g. archive entries that could not be enumerated).</summary>
    public long FilesUnsupported { get; set; }
    /// <summary>Files skipped by policy: exact duplicates reached through overlapping roots (the physical file was scanned once).</summary>
    public long FilesSkipped { get; set; }
    /// <summary>Files whose size/mtime changed while they were being scanned.</summary>
    public long FilesChangedDuringScan { get; set; }
    /// <summary>Total recorded scan errors (files errored + directories inaccessible).</summary>
    public long ScanErrors { get; set; }
    public int ThreatsDetected { get; set; }
    /// <summary>Detections quarantined as part of this scan. Scan detections are
    /// quarantined only through the owner's remediation actions, so this is
    /// normally 0 for a scan and "Threats remediated" does not apply.</summary>
    public int ThreatsQuarantined { get; set; }
    /// <summary>NTFS alternate data streams discovered on scanned files (named streams only).</summary>
    public long StreamsDiscovered { get; set; }
    public long StreamsScanned { get; set; }
    /// <summary>Streams flagged suspicious (engine detection on a stream, or executable content hidden in a stream on a non-executable file).</summary>
    public long StreamsSuspicious { get; set; }
    /// <summary>Quarantine-store objects whose stored bytes were re-hashed and verified during this scan (the quarantine directory itself is excluded from recursive scanning — see ExclusionsApplied).</summary>
    public int QuarantineItemsIntegrityChecked { get; set; }
    public int QuarantineIntegrityFailures { get; set; }
    /// <summary>Every exclusion in force for this scan, named — owner exclusions and the built-in quarantine-store exclusion. Nothing is excluded silently.</summary>
    public string[] ExclusionsApplied { get; set; } = Array.Empty<string>();
    /// <summary>Bounded honesty notes: what this scan does not cover (memory, firmware, unmounted EFI, raw disk…).</summary>
    public string[] Notes { get; set; } = Array.Empty<string>();
    /// <summary>Full scans only: special system areas investigated (§4). Null for quick/custom scans.</summary>
    public SystemAreasCoverageDto? SystemAreas { get; set; }
    /// <summary>Final status in the Phase 3 vocabulary: "&lt;Mode&gt; scan completed" |
    /// "… with exclusions" | "… with inaccessible files" | "… incomplete" | "… cancelled" |
    /// "Threats detected" | "Threats remediated" | "Verification required".</summary>
    public string FinalStatus { get; set; } = "";
    /// <summary>True when this run resumed an interrupted scan from its checkpoint.</summary>
    public bool Resumed { get; set; }
    /// <summary>True when enumeration hit the per-scan file bound and stopped early — coverage is knowingly partial.</summary>
    public bool EnumerationTruncated { get; set; }
}

// ---- Phase 3: process inspection (separate from disk scans) ----

public sealed class ProcessInfoDto
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    /// <summary>Executable path; null when the OS would not disclose it (protected process / access denied) — counted in ProcessesInaccessible.</summary>
    public string? ExecutablePath { get; set; }
    /// <summary>SHA-256 of the executable file on disk, when readable.</summary>
    public string? Sha256 { get; set; }
    public int ModuleCount { get; set; }
    public bool ModulesReadable { get; set; }
    /// <summary>Observable indicators: executable-in-temp, executable-in-downloads,
    /// executable-missing-from-disk, module-loaded-from-temp. Metadata
    /// indicators only — no memory contents are read.</summary>
    public string[] Flags { get; set; } = Array.Empty<string>();
}

public sealed class ProcessInspectionResult
{
    /// <summary>never-run | running | completed | failed</summary>
    public string State { get; set; } = "never-run";
    public DateTimeOffset? StartedAtUtc { get; set; }
    public DateTimeOffset? FinishedAtUtc { get; set; }
    public ProcessInfoDto[] Processes { get; set; } = Array.Empty<ProcessInfoDto>();
    /// <summary>Processes whose executable path the OS would not disclose.</summary>
    public int ProcessesInaccessible { get; set; }
    public bool Truncated { get; set; }
    public string Message { get; set; } = "";
    /// <summary>Fixed honest label: what this inspection is and is not.</summary>
    public string Label { get; set; } =
        "Process inspection: metadata of running processes (executable paths, hashes, loaded modules, indicators). " +
        "This is NOT a memory scan — process RAM contents are not read — and it is not part of Full Scan disk coverage.";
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
    /// <summary>Phase 9: the localhost Agent Access API. Default TRUE since v0.9.1 (owner order 2026-11-29: "it is supposed to be automatically on") — the initializer matters for the same reason as UsbScanOnConnect below: a state payload lacking this key must not silently turn Agent Access off. The kill switch and the fail-secure gates still hold the listener down; remote EXECUTION still needs the owner's per-plan consent.</summary>
    public bool AgentAccessEnabled { get; set; } = true;
    /// <summary>Run one quick scan automatically when the service starts (boot/quick-start scan). Default false.</summary>
    public bool BootScanEnabled { get; set; }
    /// <summary>Phase 9 tunnel milestone: the Cloudflare tunnel supervisor. Default TRUE since v0.9.1 (owner order, same as AgentAccessEnabled): with the tunnel config files present in the tunnel folder the tunnel comes up on its own at service start; without them the supervisor reports not-configured and the Agent Access screen says plainly that the files are missing.</summary>
    public bool AgentTunnelEnabled { get; set; } = true;
    /// <summary>Public tunnel hostname (owner decision 2026-11-28). The DNS record is created at install time, never by the app.</summary>
    public string AgentTunnelHostname { get; set; } = "win-agt.novamail.store";
    /// <summary>Phase 3: Full Scan also enumerates ready removable volumes (USB drives). Default false; the choice and its effect are always visible in the coverage report.</summary>
    public bool FullScanIncludeRemovable { get; set; }
    /// <summary>Phase 3: run scans on a below-normal-priority thread (low-priority background mode). Default false.</summary>
    public bool ScanLowPriority { get; set; }
    /// <summary>Phase 4: scan a removable volume when it connects. Default TRUE (initializer matters: state files written before Phase 4 lack this key and must not silently turn protection off).</summary>
    public bool UsbScanOnConnect { get; set; } = true;
    /// <summary>Phase 4: multi-signal ransomware scoring + containment. Default TRUE (see UsbScanOnConnect for why the initializer matters).</summary>
    public bool RansomwareGuardEnabled { get; set; } = true;
    /// <summary>Phase 4: process-start observation layer. Default TRUE (see UsbScanOnConnect for why the initializer matters).</summary>
    public bool ProcessWatchEnabled { get; set; } = true;
    /// <summary>Phase 7 section 1: the ONE online definitions update source URL (HTTPS, or loopback HTTP for local test mocks). Empty (the default) = no online source; checks then report not-configured and local definitions run unchanged. Set only from the local UI over privileged IPC; validated before it is stored.</summary>
    public string DefinitionsUpdateUrl { get; set; } = "";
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
    /// <summary>False when the agent token store failed to initialize (v0.9.1: the token file could not be read, created or migrated). Pairing is then unavailable and the listener is held down, while the rest of the service runs normally; health surfaces this as degraded.</summary>
    public bool TokenStoreHealthy { get; set; } = true;
    /// <summary>The token-store initialization failure, when TokenStoreHealthy is false.</summary>
    public string? TokenStoreError { get; set; }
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
    /// <summary>quarantine-file | quarantine-restore | quarantine-delete |
    /// stop-process | remove-persistence | restore-setting |
    /// remove-task-file | remove-startup-file | boot-pending (Phase 5)</summary>
    public string Type { get; set; } = "";
    /// <summary>File path for quarantine-file; the recorded original path for quarantine-restore/delete.</summary>
    public string Path { get; set; } = "";
    /// <summary>Opaque quarantine id for quarantine-restore/delete actions; empty otherwise.</summary>
    public string QuarantineId { get; set; } = "";
    /// <summary>Phase 5: persistence entry id for remove-persistence / boot-pending actions; empty otherwise.</summary>
    public string EntryId { get; set; } = "";
    /// <summary>Phase 5: setting key for restore-setting actions; empty otherwise.</summary>
    public string SettingKey { get; set; } = "";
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
    /// <summary>Phase 7 section 4: the operation id of the remote operation this record belongs to (client supplied X-Nova-Operation-Id or service generated). Empty for local SYSTEM records that are not remote operations.</summary>
    public string OperationId { get; set; } = "";
    /// <summary>Phase 7 section 4: the authenticated identity behind the operation (a session fingerprint, never a token). Empty for SYSTEM records.</summary>
    public string Identity { get; set; } = "";
    /// <summary>Phase 7 section 4: the permission level the operation ran under (pairing | session-read | session-investigate | session-operate | session-plan | session-execute-consented).</summary>
    public string PermissionLevel { get; set; } = "";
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
    /// <summary>not-configured | applied | rejected | verified | invalid | engine-unavailable | update-server-unavailable | check-failed</summary>
    public string State { get; set; } = "not-configured";
    public string Message { get; set; } = "";
    public string CurrentDefinitionsVersion { get; set; } = "";
    public string CurrentEngineVersion { get; set; } = "";
    /// <summary>Phase 7 section 1: true when an online definitions source URL is configured.</summary>
    public bool SourceConfigured { get; set; }
    /// <summary>Phase 7 section 1: where this check looked: manual-stage | https | loopback-http | legacy-manifest | none.</summary>
    public string SourceKind { get; set; } = "none";
    /// <summary>Phase 7 section 1: when this check ran (UTC).</summary>
    public DateTimeOffset? LastCheckedUtc { get; set; }
}

// ---- Phase 5: offline recovery & trusted remediation ----

/// <summary>One persistence entry found by an investigation (live system or
/// offline target). Classification is evidence-based and never a conviction:
/// "attributed-to-detection" requires the entry's target to match a real
/// detection; presence alone is reported, not condemned.</summary>
public sealed class PersistenceEntryDto
{
    /// <summary>Stable id within the investigation scope, e.g. "live:registry:HKLM\...\Run::Evil" or "offline:task:NcP5EvilTask".</summary>
    public string Id { get; set; } = "";
    /// <summary>registry-run | registry-run-once | startup-folder | scheduled-task | service | driver |
    /// wmi-subscription | ifeo-debugger | app-init | shell-extension | browser-extension | hosts-entry |
    /// proxy-setting | dns-setting | firewall-rule | defender-exclusion</summary>
    public string Kind { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>The entry's raw target/value as recorded by the system (command line, image path, hosts line…).</summary>
    public string Target { get; set; } = "";
    /// <summary>Where the entry lives (registry key path, task store path, hive file…). </summary>
    public string Location { get; set; } = "";
    /// <summary>Executable path extracted from Target; empty when none could be extracted.</summary>
    public string TargetPath { get; set; } = "";
    public bool TargetExists { get; set; }
    /// <summary>attributed-to-detection | suspicious-location | known-system-location | unattributed</summary>
    public string Classification { get; set; } = "";
    /// <summary>One plain sentence naming the fact that decided the classification.</summary>
    public string Evidence { get; set; } = "";
}

/// <summary>Result of recovery.investigate (live) or recovery.offlineInvestigate.</summary>
public sealed class InvestigationResult
{
    /// <summary>live-system | offline-target</summary>
    public string Scope { get; set; } = "";
    /// <summary>The offline target root; empty for a live investigation.</summary>
    public string TargetRoot { get; set; } = "";
    public DateTimeOffset InvestigatedAtUtc { get; set; }
    /// <summary>Entries, worst-first (attributed, then suspicious, then the rest). Bounded for the IPC frame;
    /// TotalEntries carries the true count and Truncated says when Entries is a prefix.</summary>
    public PersistenceEntryDto[] Entries { get; set; } = Array.Empty<PersistenceEntryDto>();
    public int TotalEntries { get; set; }
    public bool Truncated { get; set; }
    public int AttributedCount { get; set; }
    public int SuspiciousCount { get; set; }
    /// <summary>Security-configuration findings (Defender tampering, exclusions, WMI indicators…) — evidence, never auto-acted on.</summary>
    public string[] SecurityFindings { get; set; } = Array.Empty<string>();
    /// <summary>no-severe-indicators | severe-compromise-suspected</summary>
    public string SevereAssessment { get; set; } = "no-severe-indicators";
    /// <summary>The evidence behind a severe-compromise assessment; empty when none.</summary>
    public string[] SevereEvidence { get; set; } = Array.Empty<string>();
    /// <summary>What to do when SevereAssessment is severe-compromise-suspected; empty otherwise.</summary>
    public string SevereGuidance { get; set; } = "";
    /// <summary>Bounded honesty notes (unreadable hives, locked repository files, caps reached…).</summary>
    public string[] Notes { get; set; } = Array.Empty<string>();
}

/// <summary>recovery.plan payload: build a remediation plan for one file the
/// last scan detected. The path is only a lookup key — the service builds
/// the plan from its OWN scan results and investigation, never from
/// caller-supplied actions.</summary>
public sealed class RecoveryPlanPayload
{
    public string DetectionPath { get; set; } = "";
}

/// <summary>recovery.offlineInvestigate payload.</summary>
public sealed class OfflineTargetPayload
{
    /// <summary>Absolute path of the offline Windows installation root (the
    /// directory that contains Windows\, Users\, ProgramData\).</summary>
    public string TargetRoot { get; set; } = "";
}

/// <summary>recovery.offlinePlan payload.</summary>
public sealed class OfflinePlanPayload
{
    public string TargetRoot { get; set; } = "";
    /// <summary>The detected file's path AS RECORDED ON THE OFFLINE SYSTEM
    /// (e.g. C:\Users\Victim\Downloads\evil.exe) — matched against the
    /// offline scan's detections held by the service.</summary>
    public string ThreatPath { get; set; } = "";
}

/// <summary>recovery.execute payload.</summary>
public sealed class RecoveryExecutePayload
{
    public string PlanId { get; set; } = "";
}

/// <summary>Outcome of recovery.execute: per-action results plus the
/// post-clean verification, in the Phase 5 state vocabulary.</summary>
public sealed class RecoveryExecuteResult
{
    public bool Ok { get; set; }
    public string PlanId { get; set; } = "";
    /// <summary>One human-readable line per executed action, in plan order.</summary>
    public string[] ActionResults { get; set; } = Array.Empty<string>();
    /// <summary>remediated-verified | remediated-unverified | partially-remediated | verification-incomplete</summary>
    public string VerificationState { get; set; } = "";
    /// <summary>Traces the ENGINE's verification still attributes to the threat after execution.</summary>
    public int TracesRemaining { get; set; }
    public string[] RemainingTraces { get; set; } = Array.Empty<string>();
    /// <summary>Offline plans only: registry persistence that cannot be edited offline and is
    /// recorded as a pending-boot proposal for the installed service (fresh owner consent required there).</summary>
    public int PendingBootActions { get; set; }
    public string Message { get; set; } = "";
}

/// <summary>Outcome of recovery.rollback.</summary>
public sealed class RecoveryRollbackResult
{
    public bool Ok { get; set; }
    public string Message { get; set; } = "";
    /// <summary>What was restored (persistence entries re-added, settings reverted, services re-enabled).</summary>
    public string[] Restored { get; set; } = Array.Empty<string>();
}

/// <summary>recovery.status: the recovery subsystem's current picture.</summary>
public sealed class RecoveryStatusResult
{
    /// <summary>never-run | completed | failed</summary>
    public string InvestigationState { get; set; } = "never-run";
    public DateTimeOffset? LastInvestigationUtc { get; set; }
    public int PersistenceEntries { get; set; }
    public int AttributedCount { get; set; }
    public int SuspiciousCount { get; set; }
    /// <summary>no-severe-indicators | severe-compromise-suspected | not-assessed</summary>
    public string SevereAssessment { get; set; } = "not-assessed";
    public string[] SevereEvidence { get; set; } = Array.Empty<string>();
    public string LastPlanSummary { get; set; } = "";
    /// <summary>remediated-verified | remediated-unverified | partially-remediated | verification-incomplete | none</summary>
    public string LastVerificationState { get; set; } = "none";
    public int LastTracesRemaining { get; set; }
    public string[] LastRemainingTraces { get; set; } = Array.Empty<string>();
    public DateTimeOffset? LastExecutionUtc { get; set; }
    /// <summary>True when a pending-boot proposal file exists (on this system or recorded from an offline target).</summary>
    public bool PendingBootActionsPresent { get; set; }
    public int PendingBootActionCount { get; set; }
    /// <summary>The most recent offline target root investigated/planned; empty when none.</summary>
    public string OfflineTargetRoot { get; set; } = "";
    /// <summary>Self-protection status of the product's own components (incl. the recovery tool):
    /// the recovery environment only trusts components this verification covers.</summary>
    public string ComponentVerification { get; set; } = "";
    public string[] Notes { get; set; } = Array.Empty<string>();
}

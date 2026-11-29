namespace NovaClean.Ipc;

/// <summary>
/// Wire constants for the NOVA Clean service IPC protocol, version 1.
/// Full specification: docs/IPC_PROTOCOL.md. Any change here MUST update that document.
/// </summary>
public static class Protocol
{
    /// <summary>Named pipe name (without the \\.\pipe\ prefix).</summary>
    public const string PipeName = "NovaClean.Service.v1";

    /// <summary>Protocol version reported in health responses.</summary>
    public const int Version = 1;

    /// <summary>Maximum framed message size: 64 KiB of UTF-8 JSON payload. Larger frames are rejected.</summary>
    public const int MaxMessageBytes = 64 * 1024;

    /// <summary>Framing: 4-byte little-endian unsigned length prefix, then that many bytes of UTF-8 JSON.</summary>
    public const int LengthPrefixBytes = 4;

    /// <summary>Maximum number of events returned by one events.list call.</summary>
    public const int MaxEventsPerCall = 100;

    /// <summary>Maximum number of custom scan paths accepted by scan.start.</summary>
    public const int MaxCustomPaths = 32;

    // Fixed command set. There is deliberately no generic/exec command and no
    // command that takes an arbitrary filesystem path for read/write/delete.
    public const string CmdHealth = "health";
    public const string CmdScanStart = "scan.start";
    public const string CmdScanCancel = "scan.cancel";
    public const string CmdScanStatus = "scan.status";
    public const string CmdQuarantineList = "quarantine.list";
    public const string CmdQuarantineRestore = "quarantine.restore";
    public const string CmdQuarantineDelete = "quarantine.delete";
    public const string CmdSettingsGet = "settings.get";
    public const string CmdSettingsSet = "settings.set";
    public const string CmdEventsList = "events.list";
    public const string CmdUpdatesCheck = "updates.check";
    // Phase 9 — Agent Access owner controls. These exist ONLY on the named pipe
    // (the owner's local UI). The localhost Agent API can never invoke them:
    // consent, the kill switch and token rotation are physically UI-side actions.
    public const string CmdAgentConsent = "agent.consent";
    public const string CmdAgentKillSwitch = "agent.killswitch";
    public const string CmdAgentRotateToken = "agent.rotateToken";
    public const string CmdAgentAudit = "agent.audit";
    public const string CmdAgentStatus = "agent.status";
    // Phase 3 — separate, clearly labelled process inspection. Read-only:
    // returns metadata about running processes (paths, hashes, modules,
    // indicators). It is NOT a memory scan and is never part of Full Scan
    // disk coverage.
    public const string CmdProcessInspect = "process.inspect";
    // Phase 4 — real-time protection surface. Incidents and USB state are
    // read-only; immunization MODIFIES removable media and is therefore
    // privileged (owner/admin tier) and owner-invoked only.
    public const string CmdProtectionIncidents = "protection.incidents";
    public const string CmdUsbList = "usb.list";
    public const string CmdUsbImmunize = "usb.immunize";
    // Phase 5 — offline recovery & trusted remediation. Investigation and
    // status are read-only (they change nothing). Planning, execution,
    // rollback and every offline-target operation are privileged: planning
    // creates a hash-bound approval plan, execution consumes owner consent,
    // and offline operations act on another installation's disk.
    public const string CmdRecoveryInvestigate = "recovery.investigate";
    public const string CmdRecoveryStatus = "recovery.status";
    public const string CmdRecoveryPlan = "recovery.plan";
    public const string CmdRecoveryExecute = "recovery.execute";
    public const string CmdRecoveryRollback = "recovery.rollback";
    public const string CmdRecoveryOfflineInvestigate = "recovery.offlineInvestigate";
    public const string CmdRecoveryOfflinePlan = "recovery.offlinePlan";

    /// <summary>Every command the server will ever dispatch. Anything else is an error.</summary>
    public static readonly string[] AllCommands =
    {
        CmdHealth, CmdScanStart, CmdScanCancel, CmdScanStatus,
        CmdQuarantineList, CmdQuarantineRestore, CmdQuarantineDelete,
        CmdSettingsGet, CmdSettingsSet, CmdEventsList, CmdUpdatesCheck,
        CmdAgentConsent, CmdAgentKillSwitch, CmdAgentRotateToken, CmdAgentAudit, CmdAgentStatus,
        CmdProcessInspect, CmdProtectionIncidents, CmdUsbList, CmdUsbImmunize,
        CmdRecoveryInvestigate, CmdRecoveryStatus, CmdRecoveryPlan, CmdRecoveryExecute,
        CmdRecoveryRollback, CmdRecoveryOfflineInvestigate, CmdRecoveryOfflinePlan
    };

    /// <summary>
    /// The ONLY keys settings.set may write. Any other key in a settings.set
    /// payload rejects the whole request. Keep in sync with docs/IPC_PROTOCOL.md.
    /// </summary>
    public static readonly string[] SettingsAllowList =
    {
        "realTimeProtection",   // bool   - user-mode FileSystemWatcher monitoring on/off
        "scheduledScanEnabled", // bool
        "scheduledScanTime",    // string - "HH:mm" 24-hour local time
        "cloudReputation",       // bool   - recorded preference; no cloud lookup is performed by the service itself
        "exclusions",           // string[] - paths excluded from scheduled/monitor event handling
        "agentAccessEnabled",   // bool   - Phase 9: localhost Agent API listener runs only when true (default TRUE since v0.9.1, owner order; kill switch + fail-secure gates still apply)
        "bootScanEnabled",      // bool   - run one quick scan when the service starts (default false)
        "agentTunnelEnabled",   // bool   - Phase 9: Cloudflare tunnel supervisor runs only when true AND Agent Access is on (default TRUE since v0.9.1, owner order)
        "agentTunnelHostname",  // string - public tunnel hostname (default win-agt.novamail.store); DNS is an install-time owner action
        "fullScanIncludeRemovable", // bool - Phase 3: Full Scan also covers ready removable volumes (default false — policy choice, always visible in the coverage report)
        "scanLowPriority",      // bool   - Phase 3: run scans at below-normal thread priority (background mode, default false)
        "usbScanOnConnect",     // bool   - Phase 4: scan a removable volume when it connects (default true)
        "ransomwareGuardEnabled", // bool - Phase 4: multi-signal ransomware scoring + containment (default true)
        "processWatchEnabled",  // bool   - Phase 4: process-start observation layer (default true)
        "definitionsUpdateUrl"  // string - Phase 7: the ONE online definitions update source URL (HTTPS or loopback HTTP; empty = no online source, default)
    };
}

/// <summary>Stable error codes returned in <see cref="IpcResponse.ErrorCode"/>.</summary>
public static class ErrorCodes
{
    public const string UnknownCommand = "unknown_command";
    public const string InvalidRequest = "invalid_request";
    public const string MessageTooLarge = "message_too_large";
    public const string InvalidField = "invalid_field";
    public const string NotFound = "not_found";
    /// <summary>Client is authenticated but not authorized for a privileged command (P1-001).</summary>
    public const string Forbidden = "forbidden";
    public const string Conflict = "conflict";
    public const string EngineUnavailable = "engine_unavailable";
    public const string Internal = "internal_error";
}

using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace NovaClean.Service;

/// <summary>
/// P1-002: ACL policy for the service data directory
/// (%ProgramData%\NovaClean) and its subdirectories.
///
/// POLICY (exact):
///  - Root and every subdir EXCEPT logs: inheritance disabled; Allow ACEs for
///    LocalSystem (FullControl, OI+CI) and BuiltinAdministrators (FullControl,
///    OI+CI) ONLY. No Authenticated Users / Everyone ACE of any kind.
///  - logs: inheritance disabled; LocalSystem FullControl (OI+CI);
///    BuiltinAdministrators FullControl (OI+CI); CREATOR OWNER FullControl
///    (OI+CI) — so the interactive user who creates ui-crash.log /
///    ui-startup.log / smoke-result.json there owns and can read back their
///    own files; plus ONE folder-level (NO inherit) Authenticated Users ACE
///    granting WriteData+AppendData ONLY — enough to create files in the
///    folder, no read/list/delete of anything.
///
/// The service runs as LocalSystem, so it can repair a too-wide DACL at
/// startup. <see cref="EnsurePolicy"/> returns false when a directory cannot
/// be brought into (or verified against) policy; the caller must then fail
/// securely (no Agent API listener, no tunnel) and log loudly.
///
/// CREATOR OWNER MATERIALIZATION (v0.9.1, owner-PC bug): when a DACL
/// containing CREATOR OWNER is applied to a directory, Windows
/// materializes that ACE in the directory's OWN DACL as the SID of the
/// directory's owner. On a real owner install the data directories are
/// owned by the owner (the elevated installer ran as his admin account),
/// so verification of the logs directory reads back a FullControl Allow
/// ACE for the owner's SID where the policy wrote CREATOR OWNER — and
/// v0.9.0 rejected it as "unexpected", so repair could never converge
/// and the service ran degraded at every start (no Agent API listener,
/// no tunnel). On SYSTEM installs CREATOR OWNER materializes as the
/// SYSTEM SID, an ACE the policy already allows, which is why the CI
/// gate never saw it. Verification therefore accepts, FOR THE LOGS
/// DIRECTORY ONLY, an Allow FullControl ACE held by the directory's
/// current owner as the materialized CREATOR OWNER entry. Nothing else
/// is loosened: the same ACE on any other directory, or held by anyone
/// other than the owner, or at less than FullControl, still fails.
///
/// Honest limit: this is a DACL check/repair, not a proof against an
/// administrator or SYSTEM process that deliberately rewrites ACLs later.
/// </summary>
public static class DataDirSecurity
{
    /// <summary>Subdirectories of the data dir covered by the policy (root itself is always covered).</summary>
    public static readonly string[] PolicySubdirectories = { "quarantine", "logs", "updates", "tunnel", "definitions" };

    private static readonly SecurityIdentifier SystemSid =
        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdministratorsSid =
        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier CreatorOwnerSid =
        new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null);
    private static readonly SecurityIdentifier AuthenticatedUsersSid =
        new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
    private static readonly SecurityIdentifier EveryoneSid =
        new SecurityIdentifier(WellKnownSidType.WorldSid, null);

    /// <summary>File name (inside the data dir) holding the install-time owner SID.</summary>
    public const string OwnerSidFileName = "owner.sid";

    /// <summary>
    /// Reads the owner SID recorded by the installer. Missing/unreadable/
    /// malformed file returns null (privileged tier is then SYSTEM +
    /// Administrators only). Never throws.
    /// </summary>
    public static string? ReadOwnerSid(string dataDir)
    {
        try
        {
            string path = Path.Combine(dataDir, OwnerSidFileName);
            if (!File.Exists(path)) return null;
            string sid = File.ReadAllText(path).Trim();
            if (sid.Length < 8 || !sid.StartsWith("S-1-", StringComparison.Ordinal)) return null;
            // Validate it parses as a SID.
            _ = new SecurityIdentifier(sid);
            return sid;
        }
        catch (Exception) { return null; }
    }

    /// <summary>Builds the exact policy DACL for one directory.</summary>
    public static DirectorySecurity BuildPolicySecurity(bool isLogsDir)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl,
            inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(AdministratorsSid, FileSystemRights.FullControl,
            inherit, PropagationFlags.None, AccessControlType.Allow));
        if (isLogsDir)
        {
            // The file's creator (the interactive user, for UI logs) owns and
            // can read back the files they create in logs.
            security.AddAccessRule(new FileSystemAccessRule(CreatorOwnerSid, FileSystemRights.FullControl,
                inherit, PropagationFlags.None, AccessControlType.Allow));
            // Folder-level ONLY (no inherit): create/write files, nothing else.
            security.AddAccessRule(new FileSystemAccessRule(AuthenticatedUsersSid,
                FileSystemRights.WriteData | FileSystemRights.AppendData,
                InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        }
        return security;
    }

    /// <summary>
    /// True when <paramref name="security"/> matches the policy for the
    /// directory kind exactly: inheritance disabled, the required FullControl
    /// ACEs present, and no Allow ACE beyond the policy set (in particular no
    /// Authenticated Users / Everyone read anywhere, and on logs no
    /// Authenticated Users ACE other than the folder-level write-only one).
    /// One materialized form is recognized (v0.9.1, see the class remarks):
    /// on the logs directory, an Allow FullControl ACE held by the
    /// directory's current owner — taken from the descriptor's owner field,
    /// which for an on-disk read is the directory's real owner — counts as
    /// the CREATOR OWNER entry, because that is what Windows turns the
    /// CREATOR OWNER ACE into in the directory's own DACL.
    /// </summary>
    public static bool IsPolicyCompliant(DirectorySecurity security, bool isLogsDir, out string reason)
    {
        if (!security.AreAccessRulesProtected)
        {
            reason = "inheritance is enabled";
            return false;
        }
        SecurityIdentifier? ownerSid = null;
        try { ownerSid = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier; }
        catch (Exception) { /* an in-memory descriptor may carry no owner; then no materialized ACE can be recognized */ }
        bool hasSystem = false, hasAdmins = false, hasCreatorOwner = false, hasAuWriteOnly = false;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue; // deny rules only restrict further
            var sid = (SecurityIdentifier)rule.IdentityReference;
            // Windows may surface the Synchronize bit alongside the granted
            // rights on read-back; it confers no read/write capability, so it
            // is ignored for the policy comparison.
            FileSystemRights rights = rule.FileSystemRights & ~FileSystemRights.Synchronize;
            FileSystemRights fullControl = FileSystemRights.FullControl & ~FileSystemRights.Synchronize;
            if (sid == SystemSid && rights == fullControl) { hasSystem = true; continue; }
            if (sid == AdministratorsSid && rights == fullControl) { hasAdmins = true; continue; }
            if (isLogsDir && sid == CreatorOwnerSid && rights == fullControl) { hasCreatorOwner = true; continue; }
            // The materialized CREATOR OWNER entry (v0.9.1): logs only,
            // the directory's current owner only, FullControl only. The
            // same ACE anywhere else, held by anyone else, or weaker,
            // falls through to "unexpected" below.
            if (isLogsDir && ownerSid != null && sid == ownerSid && rights == fullControl)
            { hasCreatorOwner = true; continue; }
            if (isLogsDir && sid == AuthenticatedUsersSid
                && rights == (FileSystemRights.WriteData | FileSystemRights.AppendData)
                && rule.InheritanceFlags == InheritanceFlags.None)
            { hasAuWriteOnly = true; continue; }
            reason = "unexpected Allow ACE for " + sid.Value + " with rights " + rights +
                (sid == AuthenticatedUsersSid || sid == EveryoneSid ? " (broad principal)" : "");
            return false;
        }
        if (!hasSystem) { reason = "SYSTEM FullControl ACE missing"; return false; }
        if (!hasAdmins) { reason = "Administrators FullControl ACE missing"; return false; }
        if (isLogsDir && !hasCreatorOwner) { reason = "logs: CREATOR OWNER FullControl ACE missing"; return false; }
        if (isLogsDir && !hasAuWriteOnly) { reason = "logs: Authenticated Users folder-level write-only ACE missing"; return false; }
        reason = "";
        return true;
    }

    /// <summary>Checks one directory's current DACL against policy. Never throws.</summary>
    public static bool CheckDirectory(string path, bool isLogsDir, out string reason)
    {
        try
        {
            var security = new DirectoryInfo(path).GetAccessControl();
            return IsPolicyCompliant(security, isLogsDir, out reason);
        }
        catch (Exception ex)
        {
            reason = "could not read DACL: " + ex.Message;
            return false;
        }
    }

    /// <summary>
    /// Ensures the data dir and its policy subdirectories exist and carry the
    /// policy DACL. A non-compliant DACL is repaired by setting the policy
    /// DACL (the service runs as SYSTEM and can), then re-verified.
    /// Returns false (with <paramref name="reason"/>) if any directory cannot
    /// be brought into policy — the caller must fail securely.
    /// </summary>
    // =====================================================================
    // Token privileges (v0.9.2, learned from the first SMOKE 5.6 gate
    // run): LocalSystem HOLDS SeTakeOwnershipPrivilege and
    // SeSecurityPrivilege, but both are DISABLED in the service token
    // until something enables them — takeown.exe and icacls enable
    // them internally, which is why the installer's repair steps could
    // fix the owner's machine while the service, facing the same owner
    // only DACL, could not even READ the wounded file's permissions,
    // let alone repair them or move the file aside. Enabling them is
    // part of running as LocalSystem with repair duties: the security
    // privilege grants reading a DACL the caller has no ACE in, and
    // take ownership grants setting a new owner regardless of the
    // DACL. Nothing about the POLICY changes; this only gives the
    // repair the reach the operating system already assigns to the
    // account. Best effort and attempted once per process: whatever
    // still fails afterwards is reported honestly by the heal passes.
    // =====================================================================

    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string? systemName, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr tokenHandle, bool disableAllPrivileges, ref TokenPrivileges newState, int bufferLength, IntPtr previousState, IntPtr returnLength);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    private static bool _privilegesAttempted;
    private static readonly object _privilegeLock = new object();

    /// <summary>Enables SeTakeOwnershipPrivilege and SeSecurityPrivilege on the current process token (see the section remarks). Attempted once per process; never throws.</summary>
    internal static void EnableSecurityPrivileges()
    {
        lock (_privilegeLock)
        {
            if (_privilegesAttempted) return;
            _privilegesAttempted = true;
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out IntPtr token)) return;
                try
                {
                    foreach (string name in new[] { "SeTakeOwnershipPrivilege", "SeSecurityPrivilege" })
                    {
                        if (!LookupPrivilegeValue(null, name, out Luid luid)) continue;
                        var privileges = new TokenPrivileges { PrivilegeCount = 1, Luid = luid, Attributes = SePrivilegeEnabled };
                        AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero);
                    }
                }
                finally { CloseHandle(token); }
            }
            catch (Exception) { /* best effort — the heal passes report whatever still fails */ }
        }
    }

    public static bool EnsurePolicy(string dataDir, out string reason)
    {
        EnableSecurityPrivileges();
        var targets = new List<(string Path, bool IsLogs)>
        {
            (dataDir, false)
        };
        foreach (string sub in PolicySubdirectories)
            targets.Add((Path.Combine(dataDir, sub), sub == "logs"));

        foreach (var (path, isLogs) in targets)
        {
            try { Directory.CreateDirectory(path); }
            catch (Exception ex)
            {
                reason = "could not create directory " + path + ": " + ex.Message;
                return false;
            }
            if (CheckDirectory(path, isLogs, out string checkReason))
                continue;
            // Wider (or different) than policy: attempt to set the exact policy DACL.
            try
            {
                new DirectoryInfo(path).SetAccessControl(BuildPolicySecurity(isLogs));
            }
            catch (Exception ex)
            {
                reason = "could not set policy DACL on " + path + " (" + checkReason + "): " + ex.Message;
                return false;
            }
            if (!CheckDirectory(path, isLogs, out string verifyReason))
            {
                reason = "policy DACL verification failed on " + path + ": " + verifyReason;
                return false;
            }
        }
        reason = "";
        return true;
    }

    // =====================================================================
    // v0.9.2: FILE-level policy — data directory self healing.
    //
    // The folder policy above never looked at the FILES inside the
    // folders. On the owner's Dell (v0.9.1) the service ran with the
    // folders fully in policy while agent-token.txt and
    // definitions\defs.db carried file DACLs from a morning of manual
    // permission repair (takeown + recursive icacls) that shut
    // LocalSystem out: the token store reported FAILED (pairing dead)
    // and the engine could not read its definitions package and
    // reported it "invalid" — two file-level wounds the folder policy
    // could neither see nor heal. EnsureFilePolicy closes that gap at
    // startup, BEFORE the components that consume the files initialize:
    // every service-owned file is checked against the file policy and
    // for actual openability, deviations are repaired (as LocalSystem,
    // the same philosophy as EnsurePolicy), and every repair is
    // reported in plain words through the caller's report callback.
    //
    // FILE POLICY (exact): a service-owned file is compliant when its
    // DACL is NOT protected (the file inherits its locked parent
    // folder's DACL — the expected shape once folders are in policy)
    // and its effective Allow set is exactly SYSTEM FullControl +
    // Administrators FullControl + the file owner's FullControl (the
    // materialized CREATOR OWNER entry — the folder policy preserves
    // the data folder owner's access, so files born in those folders
    // legitimately carry it; the folder check applies the same
    // recognition). Anything else — a severed (protected) DACL, a
    // missing SYSTEM/Administrators entry, or an Allow ACE for anyone
    // else (a broad principal above all) — is a deviation.
    // =====================================================================

    /// <summary>
    /// Service-owned files in the data-dir ROOT covered by the file
    /// policy. This is the Phase 6 uninstall-contract inventory (the
    /// root-level files the service creates), re-verified against the
    /// code: state (StateStore), events (EventLog), agent audit
    /// (AgentAuditLog), agent token (AgentTokenStore), quarantine
    /// index + journal (QuarantineStore), incidents (RansomwareGuard),
    /// integrity baseline (SelfProtection), recovery state
    /// (RemediationService), the shared state-integrity key
    /// (StateStore/SelfProtection), the installer-recorded owner SID,
    /// the scan checkpoint (ScanManager) and the monitor state
    /// (UserModeMonitor).
    /// </summary>
    public static readonly string[] PolicyRootFiles =
    {
        "agent-token.txt", "agent-audit.jsonl", "owner.sid", "state.json",
        "state-integrity.key", "events.jsonl", "quarantine-index.json",
        "quarantine-journal.jsonl", "protection-incidents.jsonl",
        "integrity-baseline.json", "recovery-state.json",
        "scan-checkpoint.json", "monitor-state.json"
    };

    /// <summary>The agent token file name (data-dir root).</summary>
    public const string TokenFileName = "agent-token.txt";

    /// <summary>
    /// True when a file's DACL matches the file policy exactly (see the
    /// section remarks): inheritance enabled, SYSTEM + Administrators
    /// FullControl present in the effective set, and no other Allow ACE
    /// — except the file owner's FullControl (the materialized CREATOR
    /// OWNER entry the folder policy itself produces). Pure: compares
    /// the descriptor only, touches nothing on disk.
    /// </summary>
    public static bool IsFilePolicyCompliant(FileSecurity security, out string reason)
    {
        if (security.AreAccessRulesProtected)
        {
            reason = "the file's DACL is protected (inheritance severed — the file does not follow its folder's policy)";
            return false;
        }
        SecurityIdentifier? ownerSid = null;
        try { ownerSid = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier; }
        catch (Exception) { /* an in-memory descriptor may carry no owner */ }
        bool hasSystem = false, hasAdmins = false;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue; // deny rules only restrict further; the open probe below is the ground truth for those
            var sid = (SecurityIdentifier)rule.IdentityReference;
            FileSystemRights rights = rule.FileSystemRights & ~FileSystemRights.Synchronize;
            FileSystemRights fullControl = FileSystemRights.FullControl & ~FileSystemRights.Synchronize;
            if (sid == SystemSid && rights == fullControl) { hasSystem = true; continue; }
            if (sid == AdministratorsSid && rights == fullControl) { hasAdmins = true; continue; }
            // The materialized CREATOR OWNER entry — the same
            // recognition as the folder check (v0.9.1).
            if (ownerSid != null && sid == ownerSid && rights == fullControl) continue;
            reason = "unexpected Allow ACE for " + sid.Value + " with rights " + rights +
                (sid == AuthenticatedUsersSid || sid == EveryoneSid ? " (broad principal)" : "");
            return false;
        }
        if (!hasSystem) { reason = "SYSTEM FullControl ACE missing from the file's effective permissions"; return false; }
        if (!hasAdmins) { reason = "Administrators FullControl ACE missing from the file's effective permissions"; return false; }
        reason = "";
        return true;
    }

    private enum FileProbe { Ok, AccessDenied, SharingViolation, Error }

    /// <summary>
    /// Opens the file the way its consumer needs and reports HOW it
    /// failed when it fails. The distinction matters: AccessDenied is a
    /// permissions wound (repairable, and for the token file the
    /// recreate path); a sharing violation means another process holds
    /// the file right now — a transient lock is NOT unreadability and
    /// must never trigger a repair or a recreate.
    /// </summary>
    private static FileProbe ProbeFile(string path, FileAccess access, out string detail)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, access, FileShare.ReadWrite);
            detail = "";
            return FileProbe.Ok;
        }
        catch (UnauthorizedAccessException ex) { detail = ex.Message; return FileProbe.AccessDenied; }
        catch (IOException ex)
        {
            detail = ex.Message;
            // ERROR_SHARING_VIOLATION (0x80070020) / ERROR_LOCK_VIOLATION (0x80070021).
            return ex.HResult == unchecked((int)0x80070020) || ex.HResult == unchecked((int)0x80070021)
                ? FileProbe.SharingViolation : FileProbe.Error;
        }
        catch (Exception ex) { detail = ex.Message; return FileProbe.Error; }
    }

    /// <summary>
    /// Resets one file's DACL to the inherited shape: every explicit
    /// rule removed, inheritance re-enabled, so the file takes its
    /// (already policy-locked) parent folder's permissions. When even
    /// that is refused — a DACL that shuts SYSTEM out of changing it —
    /// ownership is taken first (the takeown step an administrator
    /// would run; the passes enable LocalSystem's take ownership and
    /// security privileges first, see EnableSecurityPrivileges), then
    /// the reset is retried. When even READING the DACL is refused,
    /// ownership is set blind, from a fresh descriptor carrying only
    /// the new owner. Throws when every path fails.
    /// </summary>
    private static void RepairFileDacl(string path)
    {
        try { StripFileToInherited(path); return; }
        catch (UnauthorizedAccessException) { /* fall through to take-ownership */ }
        var info = new FileInfo(path);
        try
        {
            FileSecurity ownerOnly = info.GetAccessControl();
            ownerOnly.SetOwner(SystemSid);
            info.SetAccessControl(ownerOnly);
        }
        catch (UnauthorizedAccessException)
        {
            var blind = new FileSecurity();
            blind.SetOwner(SystemSid);
            info.SetAccessControl(blind);
        }
        StripFileToInherited(path);
    }

    private static void StripFileToInherited(string path)
    {
        var info = new FileInfo(path);
        FileSecurity security = info.GetAccessControl();
        var explicitRules = security.GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().ToList();
        foreach (FileSystemAccessRule rule in explicitRules)
            security.RemoveAccessRule(rule);
        security.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
        info.SetAccessControl(security);
    }

    /// <summary>One file covered by the startup file healing.</summary>
    private sealed class FileTarget
    {
        public required string Path;
        /// <summary>Data-dir-relative name used in reports (e.g. "definitions\defs.db").</summary>
        public required string Name;
        public required FileAccess Access;
        public bool IsToken;
    }

    private static IEnumerable<FileTarget> FileTargets(string dataDir)
    {
        foreach (string name in PolicyRootFiles)
        {
            yield return new FileTarget
            {
                Path = Path.Combine(dataDir, name),
                Name = name,
                // owner.sid is only ever READ by the service (the
                // installer writes it); everything else is read+written.
                Access = name == OwnerSidFileName ? FileAccess.Read : FileAccess.ReadWrite,
                IsToken = name == TokenFileName
            };
        }
        // The engine's definitions store: the active package and the
        // one-step rollback package (defdb.rs names both).
        yield return new FileTarget { Path = Path.Combine(dataDir, "definitions", "defs.db"), Name = "definitions\\defs.db", Access = FileAccess.ReadWrite };
        yield return new FileTarget { Path = Path.Combine(dataDir, "definitions", "defs.previous.db"), Name = "definitions\\defs.previous.db", Access = FileAccess.ReadWrite };
        // The service's own startup trace — the file whose blinding hid
        // the owner's v0.9.0 failure for an hour (a replace-grant had
        // left it readable by the owner only).
        yield return new FileTarget { Path = Path.Combine(dataDir, "logs", "service-startup.log"), Name = "logs\\service-startup.log", Access = FileAccess.ReadWrite };
        // Quarantine payloads (QuarantineStore's stored objects) and
        // the tunnel folder's files (the owner's config + credentials
        // and cloudflared's log): every file present belongs to the
        // product's locked-folder model — the installer places the
        // tunnel files BEFORE the folder lock is applied, so they are
        // born carrying the wider ProgramData permissions the folder
        // policy exists to replace.
        string quarantineDir = Path.Combine(dataDir, "quarantine");
        if (Directory.Exists(quarantineDir))
            foreach (string file in Directory.GetFiles(quarantineDir))
                yield return new FileTarget { Path = file, Name = "quarantine\\" + Path.GetFileName(file), Access = FileAccess.Read };
        string tunnelDir = Path.Combine(dataDir, "tunnel");
        if (Directory.Exists(tunnelDir))
            foreach (string file in Directory.GetFiles(tunnelDir))
                yield return new FileTarget { Path = file, Name = "tunnel\\" + Path.GetFileName(file), Access = FileAccess.Read };
    }

    /// <summary>
    /// v0.9.2 startup file healing. For every service-owned file that
    /// EXISTS: verify its DACL against the file policy and probe that
    /// the service can actually open it the way its consumer needs.
    /// Deviations are repaired (DACL reset to the inherited folder
    /// policy, ownership taken first when the DACL refuses even that),
    /// then re-verified. Special case, the agent token file: when it
    /// remains ACCESS-DENIED after repair it is treated as a corrupt
    /// token store — moved aside to a timestamped forensic copy
    /// (agent-token.txt.unreadable-*, never silently destroyed) so the
    /// token store creates a fresh token; pairing is thereby reset and
    /// the report says so. A sharing violation is never repaired and
    /// never recreated: the file is reported as locked and left alone.
    /// Every repair, reset and unresolved problem is reported through
    /// <paramref name="report"/> in plain words. Never throws.
    /// MUST run after <see cref="EnsurePolicy"/> (file repair inherits
    /// the folders' repaired DACLs) and before the file consumers
    /// initialize.
    /// </summary>
    public static void EnsureFilePolicy(string dataDir, Action<string> report)
    {
        EnableSecurityPrivileges();
        foreach (FileTarget target in FileTargets(dataDir))
        {
            try { HealOneFile(target, report); }
            catch (Exception ex)
            {
                try { report("DATA DIR FILE NOT REPAIRED: " + target.Name + " — the healing pass itself failed: " + ex.Message); }
                catch (Exception) { }
            }
        }
    }

    private static void HealOneFile(FileTarget target, Action<string> report)
    {
        if (!File.Exists(target.Path)) return;
        bool shapeOk;
        string shapeReason;
        try
        {
            var security = new FileInfo(target.Path).GetAccessControl();
            shapeOk = IsFilePolicyCompliant(security, out shapeReason);
        }
        catch (UnauthorizedAccessException ex)
        {
            // Even reading the DACL is refused — a wound by definition.
            shapeOk = false;
            shapeReason = "the file's permissions could not even be read (" + ex.Message + ")";
        }
        catch (Exception ex)
        {
            report("DATA DIR FILE NOT REPAIRED: " + target.Name + " — its permissions could not be checked: " + ex.Message);
            return;
        }
        FileProbe probe = ProbeFile(target.Path, target.Access, out string probeDetail);
        if (probe == FileProbe.SharingViolation)
        {
            report("DATA DIR FILE LEFT ALONE: " + target.Name + " is locked by another process right now (" + probeDetail + "). A lock is not a permissions wound; nothing was changed.");
            return;
        }
        if (shapeOk && probe == FileProbe.Ok) return;
        string problem = !shapeOk
            ? shapeReason
            : "the service could not open it (" + probeDetail + ")";

        // Repair: reset the DACL to the inherited folder policy.
        try { RepairFileDacl(target.Path); }
        catch (Exception ex)
        {
            if (target.IsToken && probe == FileProbe.AccessDenied)
            {
                ResetUnreadableToken(target, problem + "; and its permissions could not be repaired (" + ex.Message + ")", report);
                return;
            }
            report("DATA DIR FILE NOT REPAIRED: " + target.Name + " — " + problem + "; the permissions repair failed: " + ex.Message);
            return;
        }
        // Re-verify: shape and openability, the same two checks.
        bool healedShape;
        string healedReason = "";
        try
        {
            var security = new FileInfo(target.Path).GetAccessControl();
            healedShape = IsFilePolicyCompliant(security, out healedReason);
        }
        catch (Exception) { healedShape = false; }
        FileProbe healedProbe = ProbeFile(target.Path, target.Access, out string healedProbeDetail);
        if (healedProbe == FileProbe.SharingViolation)
        {
            report("DATA DIR FILE LEFT ALONE: " + target.Name + " became locked by another process during repair (" + healedProbeDetail + "). Its permissions were reset; the lock itself was left alone.");
            return;
        }
        if (healedShape && healedProbe == FileProbe.Ok)
        {
            report("DATA DIR FILE REPAIRED: " + target.Name + " — " + problem + "; its permissions were reset to follow the data folder policy and the service can open it again.");
            return;
        }
        if (target.IsToken && healedProbe == FileProbe.AccessDenied)
        {
            ResetUnreadableToken(target, problem, report);
            return;
        }
        report("DATA DIR FILE NOT REPAIRED: " + target.Name + " — " + problem +
            "; after the permissions repair the file is still not usable (" +
            (!healedShape ? healedReason : "the service could not open it (" + healedProbeDetail + ")") + ").");
    }

    /// <summary>
    /// The token file remains access-denied after its DACL repair:
    /// treat it as a corrupt token store. The unreadable file is moved
    /// aside to a timestamped forensic copy — never silently
    /// destroyed — so AgentTokenStore (constructed after healing)
    /// creates a fresh token. Pairing is reset by this: previously
    /// paired sessions must pair again, and the report line says so.
    /// Only the access-denied path reaches here; a sharing lock never
    /// does (see EnsureFilePolicy).
    /// </summary>
    private static void ResetUnreadableToken(FileTarget target, string problem, Action<string> report)
    {
        string forensicName = TokenFileName + ".unreadable-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss");
        string forensicPath = Path.Combine(Path.GetDirectoryName(target.Path)!, forensicName);
        try
        {
            File.Move(target.Path, forensicPath);
            report("DATA DIR FILE REPAIRED: " + target.Name + " — " + problem +
                "; the file stayed unreadable after its permissions were repaired, so it was treated as a corrupt token store: the unreadable file was moved aside to " + forensicName +
                " (nothing was deleted) and a fresh pairing token will be created. Pairing was reset — previously paired agent sessions must pair again.");
        }
        catch (Exception ex)
        {
            report("DATA DIR FILE NOT REPAIRED: " + target.Name + " — " + problem +
                "; it stayed unreadable after its permissions were repaired and could not be moved aside either (" + ex.Message +
                "). The token store will report its degraded state; pairing stays unavailable until the file can be read.");
        }
    }
}

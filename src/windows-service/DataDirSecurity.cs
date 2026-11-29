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
    public static bool EnsurePolicy(string dataDir, out string reason)
    {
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
}

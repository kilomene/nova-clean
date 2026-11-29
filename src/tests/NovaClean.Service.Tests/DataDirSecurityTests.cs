using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10-adjacent proof for the data-directory ACL policy (P1-002): the
/// policy DACL built by DataDirSecurity is compliant by construction, and
/// adding a broad-principal read ACE (Authenticated Users) breaks
/// compliance for a non-logs directory. DirectorySecurity objects are
/// built and compared entirely in memory — no directory on disk is
/// touched.
/// </summary>
public class DataDirSecurityTests
{
    [Fact]
    public void PolicyDacl_ForNonLogsDir_IsCompliant()
    {
        var security = DataDirSecurity.BuildPolicySecurity(isLogsDir: false);
        Assert.True(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: false, out string reason), reason);
    }

    [Fact]
    public void PolicyDacl_PlusAuthenticatedUsersRead_IsNotCompliant_ForNonLogsDir()
    {
        var security = DataDirSecurity.BuildPolicySecurity(isLogsDir: false);
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));

        Assert.False(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: false, out string reason));
        // The refusal names the offending broad principal (by SID) and
        // flags it as broad — see IsPolicyCompliant's reason wording.
        Assert.Contains("broad principal", reason);
    }

    [Fact]
    public void LogsPolicyDacl_IsCompliantForLogs_ButNotAsNonLogsDir()
    {
        var security = DataDirSecurity.BuildPolicySecurity(isLogsDir: true);
        Assert.True(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: true, out string reason), reason);
        // The same DACL judged as a non-logs directory must fail: the
        // CREATOR OWNER ACE and the Authenticated Users write-only ACE
        // are logs-only exceptions.
        Assert.False(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: false, out _));
    }

    // ---- v0.9.1: CREATOR OWNER materialization (the owner-PC bug) ----
    // On a real owner install the data directories are owned by the
    // owner, and Windows materializes the logs policy's CREATOR OWNER
    // ACE in the directory's own DACL as the owner's SID (the owner's
    // Dell read back S-1-5-21-...-1001 with FullControl where the policy
    // wrote CREATOR OWNER, and v0.9.0 rejected it at every start). The
    // tests below build that read-back shape in memory: a policy DACL
    // whose descriptor owner is the owner's SID, with a FullControl ACE
    // for that SID in place of — or alongside — the CREATOR OWNER ACE.

    private static readonly SecurityIdentifier OwnerUserSid =
        new SecurityIdentifier("S-1-5-21-1715827389-3265896806-4085729855-1001");
    private static readonly SecurityIdentifier OtherUserSid =
        new SecurityIdentifier("S-1-5-21-1715827389-3265896806-4085729855-1002");

    private const InheritanceFlags Inherit =
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

    private static DirectorySecurity MaterializedLogsDacl(bool keepCreatorOwner)
    {
        var security = DataDirSecurity.BuildPolicySecurity(isLogsDir: true);
        if (!keepCreatorOwner)
        {
            security.RemoveAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null),
                FileSystemRights.FullControl, Inherit,
                PropagationFlags.None, AccessControlType.Allow));
        }
        security.AddAccessRule(new FileSystemAccessRule(OwnerUserSid,
            FileSystemRights.FullControl, Inherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.SetOwner(OwnerUserSid);
        return security;
    }

    [Fact]
    public void LogsDacl_CreatorOwnerMaterializedAsOwnerSid_IsCompliant()
    {
        var security = MaterializedLogsDacl(keepCreatorOwner: false);
        Assert.True(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: true, out string reason), reason);
    }

    [Fact]
    public void LogsDacl_CreatorOwnerAlongsideOwnerSid_IsCompliant()
    {
        var security = MaterializedLogsDacl(keepCreatorOwner: true);
        Assert.True(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: true, out string reason), reason);
    }

    [Fact]
    public void OwnerSidAce_OnNonLogsDir_StillFails()
    {
        // The materialization exception is logs-only: the identical
        // owner-SID FullControl ACE on a non-logs directory is still an
        // unexpected ACE, even when the descriptor's owner matches it.
        var security = DataDirSecurity.BuildPolicySecurity(isLogsDir: false);
        security.AddAccessRule(new FileSystemAccessRule(OwnerUserSid,
            FileSystemRights.FullControl, Inherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.SetOwner(OwnerUserSid);

        Assert.False(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: false, out string reason));
        Assert.Contains("unexpected Allow ACE", reason);
    }

    [Fact]
    public void LogsDacl_UnrelatedExtraAce_StillFails()
    {
        // A FullControl ACE for a DIFFERENT user (not the directory's
        // owner) on the logs directory is not a materialized CREATOR
        // OWNER entry and must still fail.
        var security = MaterializedLogsDacl(keepCreatorOwner: false);
        security.AddAccessRule(new FileSystemAccessRule(OtherUserSid,
            FileSystemRights.FullControl, Inherit,
            PropagationFlags.None, AccessControlType.Allow));

        Assert.False(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: true, out string reason));
        Assert.Contains("unexpected Allow ACE", reason);
    }

    [Fact]
    public void LogsDacl_OwnerAceBelowFullControl_DoesNotCount()
    {
        // Only a FullControl owner ACE is the materialized entry; a
        // weaker owner ACE neither satisfies the creator-owner
        // requirement nor slips past the unexpected-ACE check.
        var security = DataDirSecurity.BuildPolicySecurity(isLogsDir: true);
        security.RemoveAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null),
            FileSystemRights.FullControl, Inherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(OwnerUserSid,
            FileSystemRights.Modify, Inherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.SetOwner(OwnerUserSid);

        Assert.False(DataDirSecurity.IsPolicyCompliant(security, isLogsDir: true, out string reason));
        Assert.Contains("unexpected Allow ACE", reason);
    }

    [Fact]
    public void EnsurePolicy_OnUserOwnedDataDir_Converges()
    {
        // On-disk version of the owner-PC context: a data directory
        // created by THIS test process is owned by the interactive user
        // (exactly like the owner's installer-owned tree), so
        // EnsurePolicy's apply-then-verify cycle runs against a
        // user-owned logs directory. At v0.9.0 this could never
        // converge on such a machine; it must now succeed, and a second
        // run (the next service start) must verify clean.
        string root = Path.Combine(Path.GetTempPath(),
            "novaclean-datadir-" + Guid.NewGuid().ToString("N"));
        try
        {
            Assert.True(DataDirSecurity.EnsurePolicy(root, out string reason), reason);
            Assert.True(DataDirSecurity.EnsurePolicy(root, out string reason2), reason2);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch (Exception) { }
        }
    }
}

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
}

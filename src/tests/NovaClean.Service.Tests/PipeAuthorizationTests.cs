using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10 proof: "unauthorized IPC rejected" (P1-001). Exercises the pure
/// per-command authorization function the IPC server gates every dispatch
/// on: privileged commands are for LocalSystem, BuiltinAdministrators, or
/// the install-time owner SID only; read-only commands are for any
/// identified local client; an unidentified (null-SID) client gets nothing.
/// </summary>
public class PipeAuthorizationTests
{
    private const string OwnerSid = "S-1-5-21-3623811015-3361044348-30300820-1013";
    private const string StandardUserSid = "S-1-5-21-3623811015-3361044348-30300820-1014";
    private const string AdminUserSid = "S-1-5-21-3623811015-3361044348-30300820-1015";
    private const string SystemSid = "S-1-5-18";

    public static IEnumerable<object[]> PrivilegedCommands =>
        PipeAuthorization.PrivilegedCommands.Select(c => new object[] { c });

    public static IEnumerable<object[]> ReadOnlyCommands =>
        PipeAuthorization.ReadOnlyCommands.Select(c => new object[] { c });

    public static IEnumerable<object[]> AllCommands =>
        Protocol.AllCommands.Select(c => new object[] { c });

    [Theory]
    [MemberData(nameof(PrivilegedCommands))]
    public void PrivilegedCommand_DeniedForStandardUser_WhoIsNeitherAdminNorOwner(string command)
    {
        Assert.False(PipeAuthorization.IsAuthorized(command, StandardUserSid,
            clientIsAdmin: false, clientIsSystem: false, ownerSid: OwnerSid));
    }

    [Theory]
    [MemberData(nameof(PrivilegedCommands))]
    public void PrivilegedCommand_AllowedForAdmin(string command)
    {
        Assert.True(PipeAuthorization.IsAuthorized(command, AdminUserSid,
            clientIsAdmin: true, clientIsSystem: false, ownerSid: OwnerSid));
    }

    [Theory]
    [MemberData(nameof(PrivilegedCommands))]
    public void PrivilegedCommand_AllowedForOwnerSid(string command)
    {
        Assert.True(PipeAuthorization.IsAuthorized(command, OwnerSid,
            clientIsAdmin: false, clientIsSystem: false, ownerSid: OwnerSid));
    }

    [Theory]
    [MemberData(nameof(PrivilegedCommands))]
    public void PrivilegedCommand_AllowedForSystem(string command)
    {
        Assert.True(PipeAuthorization.IsAuthorized(command, SystemSid,
            clientIsAdmin: false, clientIsSystem: true, ownerSid: OwnerSid));
    }

    [Theory]
    [MemberData(nameof(ReadOnlyCommands))]
    public void ReadOnlyCommand_AllowedForAnyIdentifiedUser(string command)
    {
        Assert.True(PipeAuthorization.IsAuthorized(command, StandardUserSid,
            clientIsAdmin: false, clientIsSystem: false, ownerSid: OwnerSid));
    }

    [Theory]
    [MemberData(nameof(AllCommands))]
    public void NullIdentity_EverythingDenied(string command)
    {
        Assert.False(PipeAuthorization.IsAuthorized(command, clientSid: null,
            clientIsAdmin: false, clientIsSystem: false, ownerSid: OwnerSid));
    }

    [Fact]
    public void UnknownCommand_IsDenied()
    {
        // Only the fixed Protocol.AllCommands set may ever be authorized;
        // anything else must be denied even for an identified local user.
        // (In the running server, IpcServer.Dispatch additionally rejects
        // unknown commands before dispatch; this asserts the authorization
        // function itself fails closed.)
        Assert.False(PipeAuthorization.IsAuthorized("no.such.command", StandardUserSid,
            clientIsAdmin: false, clientIsSystem: false, ownerSid: OwnerSid));
        Assert.False(PipeAuthorization.IsAuthorized("no.such.command", clientSid: null,
            clientIsAdmin: false, clientIsSystem: false, ownerSid: OwnerSid));
    }
}

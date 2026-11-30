using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// v0.9.2 proof for the data-directory FILE-level policy and startup
/// self healing (DataDirSecurity.IsFilePolicyCompliant /
/// EnsureFilePolicy). The owner's v0.9.1 Dell is the wound this pins:
/// folders fully in policy while agent-token.txt and defs.db carried
/// file DACLs that shut LocalSystem out — token store FAILED,
/// definitions "invalid". Shape tests are pure in-memory descriptor
/// comparisons; healing tests run on disk the way the service runs
/// them: folder policy first (EnsurePolicy), then the file pass.
/// </summary>
public class DataDirFileSecurityTests
{
    private static readonly SecurityIdentifier SystemSid =
        new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminsSid =
        new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier AuthenticatedUsersSid =
        new(WellKnownSidType.AuthenticatedUserSid, null);
    private static readonly SecurityIdentifier OwnerUserSid = new("S-1-5-21-100-200-300-1001");
    private static readonly SecurityIdentifier OtherUserSid = new("S-1-5-21-100-200-300-1002");

    private static FileSecurity BuildFileAcl(
        SecurityIdentifier owner,
        bool isProtected,
        params (SecurityIdentifier Sid, FileSystemRights Rights)[] rules)
    {
        var security = new FileSecurity();
        security.SetOwner(owner);
        security.SetAccessRuleProtection(isProtected, preserveInheritance: false);
        foreach (var (sid, rights) in rules)
            security.AddAccessRule(new FileSystemAccessRule(sid, rights, AccessControlType.Allow));
        return security;
    }

    // ---- the file policy shape (pure) ----

    [Fact]
    public void FilePolicy_PolicyShape_IsCompliant()
    {
        var security = BuildFileAcl(OwnerUserSid, isProtected: false,
            (SystemSid, FileSystemRights.FullControl),
            (AdminsSid, FileSystemRights.FullControl),
            (OwnerUserSid, FileSystemRights.FullControl));
        Assert.True(DataDirSecurity.IsFilePolicyCompliant(security, out string reason), reason);
    }

    [Fact]
    public void FilePolicy_OwnerOnlyProtectedDacl_IsNotCompliant()
    {
        // The upgrade wound exactly as the gate applies it: DACL
        // severed from the parent, the owner user only, SYSTEM denied
        // by absence.
        var security = BuildFileAcl(OwnerUserSid, isProtected: true,
            (OwnerUserSid, FileSystemRights.FullControl));
        Assert.False(DataDirSecurity.IsFilePolicyCompliant(security, out string reason));
        Assert.False(string.IsNullOrWhiteSpace(reason));
    }

    [Fact]
    public void FilePolicy_BroadPrincipalAce_IsNotCompliant()
    {
        var security = BuildFileAcl(OwnerUserSid, isProtected: false,
            (SystemSid, FileSystemRights.FullControl),
            (AdminsSid, FileSystemRights.FullControl),
            (AuthenticatedUsersSid, FileSystemRights.ReadAndExecute));
        Assert.False(DataDirSecurity.IsFilePolicyCompliant(security, out _));
    }

    [Fact]
    public void FilePolicy_MissingAdministrators_IsNotCompliant()
    {
        var security = BuildFileAcl(SystemSid, isProtected: false,
            (SystemSid, FileSystemRights.FullControl));
        Assert.False(DataDirSecurity.IsFilePolicyCompliant(security, out string reason));
        Assert.Contains("Administrators", reason);
    }

    [Fact]
    public void FilePolicy_StrangerUserAce_IsNotCompliant()
    {
        // An Allow ACE for a user who is not the file's owner is a
        // deviation even alongside SYSTEM + Administrators.
        var security = BuildFileAcl(OwnerUserSid, isProtected: false,
            (SystemSid, FileSystemRights.FullControl),
            (AdminsSid, FileSystemRights.FullControl),
            (OtherUserSid, FileSystemRights.Read));
        Assert.False(DataDirSecurity.IsFilePolicyCompliant(security, out _));
    }

    [Fact]
    public void PolicyRootFiles_CoversTheThirteenContractFiles()
    {
        // The Phase 6 uninstall contract inventory — the root files the
        // service creates. The file policy must cover exactly these.
        Assert.Equal(13, DataDirSecurity.PolicyRootFiles.Length);
        foreach (string name in new[]
        {
            "agent-token.txt", "agent-audit.jsonl", "owner.sid", "state.json",
            "state-integrity.key", "events.jsonl", "quarantine-index.json",
            "quarantine-journal.jsonl", "protection-incidents.jsonl",
            "integrity-baseline.json", "recovery-state.json",
            "scan-checkpoint.json", "monitor-state.json"
        })
            Assert.Contains(name, DataDirSecurity.PolicyRootFiles);
    }

    [Fact]
    public void EnableSecurityPrivileges_IsIdempotent_AndNeverThrows()
    {
        // The passes enable LocalSystem's take ownership and security
        // privileges before repairing (disabled in the token until
        // enabled — the first SMOKE 5.6 gate run proved the repair has
        // no reach without this). From a test process the call must be
        // a harmless no-op-or-enable, safe to make repeatedly.
        DataDirSecurity.EnableSecurityPrivileges();
        DataDirSecurity.EnableSecurityPrivileges();
    }

    // ---- the healing pass (on disk, folder policy first) ----

    private static SecurityIdentifier CurrentUserSid() =>
        WindowsIdentity.GetCurrent().User!;

    private static string LockedDataDir(TempDir dir)
    {
        Assert.True(DataDirSecurity.EnsurePolicy(dir.Root, out string reason), reason);
        return dir.Root;
    }

    [Fact]
    public void EnsureFilePolicy_OnEmptyPolicyDataDir_ReportsNothing()
    {
        using var dir = new TempDir();
        string dataDir = LockedDataDir(dir);
        var reports = new List<string>();
        DataDirSecurity.EnsureFilePolicy(dataDir, reports.Add);
        Assert.Empty(reports);
    }

    [Fact]
    public void EnsureFilePolicy_RepairsOwnerOnlyDacl_OnTokenFile()
    {
        using var dir = new TempDir();
        string dataDir = LockedDataDir(dir);
        string tokenPath = Path.Combine(dataDir, "agent-token.txt");
        File.WriteAllText(tokenPath, "paired-token-content");
        // Wound: severed DACL, current (owner) user only — SYSTEM shut
        // out, exactly the gate's wound and the owner's morning.
        var wound = new FileSecurity();
        wound.SetOwner(CurrentUserSid());
        wound.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        wound.AddAccessRule(new FileSystemAccessRule(
            CurrentUserSid(), FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(tokenPath).SetAccessControl(wound);
        Assert.False(DataDirSecurity.IsFilePolicyCompliant(
            new FileInfo(tokenPath).GetAccessControl(), out _));

        var reports = new List<string>();
        DataDirSecurity.EnsureFilePolicy(dataDir, reports.Add);

        Assert.Contains(reports, r => r.StartsWith("DATA DIR FILE REPAIRED: agent-token.txt"));
        // Healed in place: same content, policy DACL, openable read+write,
        // and NO forensic copy — a repaired file is not a reset.
        Assert.Equal("paired-token-content", File.ReadAllText(tokenPath));
        Assert.True(DataDirSecurity.IsFilePolicyCompliant(
            new FileInfo(tokenPath).GetAccessControl(), out string reason), reason);
        using (var stream = new FileStream(tokenPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite)) { }
        Assert.Empty(Directory.GetFiles(dataDir, "agent-token.txt.unreadable-*"));
    }

    [Fact]
    public void EnsureFilePolicy_UnreadableToken_MovedAsideForensic_AndStoreRecreates()
    {
        using var dir = new TempDir();
        string dataDir = LockedDataDir(dir);
        string tokenPath = Path.Combine(dataDir, "agent-token.txt");
        // A token file no DACL repair can make readable: the read-only
        // attribute refuses every write open (access denied) while its
        // DACL is fully in policy — the corrupt-store shape.
        File.WriteAllText(tokenPath, "not-a-real-token");
        File.SetAttributes(tokenPath, FileAttributes.ReadOnly);
        try
        {
            var reports = new List<string>();
            DataDirSecurity.EnsureFilePolicy(dataDir, reports.Add);

            Assert.Contains(reports, r => r.StartsWith("DATA DIR FILE REPAIRED: agent-token.txt")
                && r.Contains("Pairing was reset"));
            Assert.False(File.Exists(tokenPath));
            string[] forensic = Directory.GetFiles(dataDir, "agent-token.txt.unreadable-*");
            Assert.Single(forensic);
            Assert.Equal("not-a-real-token", File.ReadAllText(forensic[0]));
            // The store, constructed after healing (the service's
            // order), creates a fresh token and reports healthy.
            var store = new AgentTokenStore(dataDir);
            Assert.True(store.Healthy);
            Assert.False(string.IsNullOrWhiteSpace(store.Current));
        }
        finally
        {
            foreach (string file in Directory.GetFiles(dataDir, "agent-token.txt.unreadable-*"))
                File.SetAttributes(file, FileAttributes.Normal);
        }
    }

    [Fact]
    public void EnsureFilePolicy_SharingLockedToken_IsLeftAlone()
    {
        using var dir = new TempDir();
        string dataDir = LockedDataDir(dir);
        string tokenPath = Path.Combine(dataDir, "agent-token.txt");
        File.WriteAllText(tokenPath, "live-token-content");
        // A transient sharing lock is NOT unreadability: the file must
        // be reported as locked and left completely untouched — no
        // repair, no forensic move, no pairing reset.
        var reports = new List<string>();
        using (var held = new FileStream(tokenPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            DataDirSecurity.EnsureFilePolicy(dataDir, reports.Add);
        }
        Assert.Contains(reports, r => r.Contains("agent-token.txt") && r.Contains("locked by another process"));
        Assert.DoesNotContain(reports, r => r.Contains("Pairing was reset"));
        Assert.Equal("live-token-content", File.ReadAllText(tokenPath));
        Assert.Empty(Directory.GetFiles(dataDir, "agent-token.txt.unreadable-*"));
    }

    // ---- the definitions seed restore mechanics ----

    [Fact]
    public void TryRestoreSeedFile_ReplacesCorruptPackage_WithSeed()
    {
        using var dir = new TempDir();
        string seed = dir.Combine("defs-seed.db");
        string dest = dir.Combine("definitions", "defs.db");
        File.WriteAllText(seed, "header\nversion 2026.11.29\n");
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        File.WriteAllText(dest, "garbage that is not a package");

        Assert.True(ServiceCore.TryRestoreSeedFile(dest, seed, out string error), error);
        Assert.Equal(File.ReadAllText(seed), File.ReadAllText(dest));
    }

    [Fact]
    public void TryRestoreSeedFile_MissingSeed_FailsHonestly()
    {
        using var dir = new TempDir();
        string dest = dir.Combine("definitions", "defs.db");
        Assert.False(ServiceCore.TryRestoreSeedFile(dest, dir.Combine("no-seed.db"), out string error));
        Assert.False(string.IsNullOrWhiteSpace(error));
        Assert.False(File.Exists(dest));
    }

    // ---- end to end at the service level ----

    [Fact]
    public void ServiceCore_HealsUnreadableToken_BeforeTokenStoreInitializes()
    {
        using var dir = new TempDir();
        string tokenPath = Path.Combine(dir.Root, "agent-token.txt");
        File.WriteAllText(tokenPath, "not-a-real-token");
        File.SetAttributes(tokenPath, FileAttributes.ReadOnly);
        try
        {
            var core = new ServiceCore(dir.Root);
            Assert.True(core.DataDirSecure);
            // The unreadable file was moved aside during construction,
            // so the token store built afterwards is healthy and the
            // agent status the self check reads says so.
            Assert.Single(Directory.GetFiles(dir.Root, "agent-token.txt.unreadable-*"));
            Assert.True(core.Tokens.Healthy);
            Assert.True(core.BuildAgentStatus().TokenStoreHealthy);
        }
        finally
        {
            foreach (string file in Directory.GetFiles(dir.Root, "agent-token.txt.unreadable-*"))
                File.SetAttributes(file, FileAttributes.Normal);
            if (File.Exists(tokenPath)) File.SetAttributes(tokenPath, FileAttributes.Normal);
        }
    }
}

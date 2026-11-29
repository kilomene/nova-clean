using NovaClean.Service;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// v0.9.1 regression (reporting surface): when the agent token store
/// fails to initialize, the failure is REPORTED — Healthy/LastError on
/// the store, TokenStoreHealthy/TokenStoreError on the IPC agent
/// status, and "degraded" in health — while ServiceCore itself
/// constructs and the rest of the service is unaffected. Companion to
/// AgentTokenStoreTests, which pins the containment contract itself
/// using only the pre-existing public API.
/// </summary>
public class AgentTokenStoreHealthTests
{
    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "novaclean-tokenhealth-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDelete(string dir)
    {
        try { Directory.Delete(dir, true); } catch (Exception) { }
    }

    [Fact]
    public void HealthyStore_ReportsHealthy_WithNoError()
    {
        string dir = NewTempDir();
        try
        {
            var store = new AgentTokenStore(dir);
            Assert.True(store.Healthy);
            Assert.Null(store.LastError);
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void LockedTokenFile_ReportsUnhealthy_WithTheReason()
    {
        string dir = NewTempDir();
        string path = Path.Combine(dir, "agent-token.txt");
        File.WriteAllText(path, new string('a', 64));
        try
        {
            using var held = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            var store = new AgentTokenStore(dir);
            Assert.False(store.Healthy);
            Assert.False(string.IsNullOrWhiteSpace(store.LastError));
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void ServiceCore_Constructs_WithLockedTokenFile_AndReportsTheDegradation()
    {
        // The owner-PC v0.9.0 crash, reproduced at the ServiceCore
        // level: construction threw before ScmHost ran. Now the core
        // constructs, the token store reports failed with its reason,
        // the IPC agent status carries both, and health is degraded —
        // while the core's other components exist and are usable.
        string dir = NewTempDir();
        string path = Path.Combine(dir, "agent-token.txt");
        File.WriteAllText(path, new string('a', 64));
        try
        {
            using var held = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            var core = new ServiceCore(dir); // must NOT throw
            Assert.False(core.Tokens.Healthy);
            Assert.NotNull(core.State);
            Assert.NotNull(core.Scans);
            Assert.NotNull(core.Quarantine);

            var status = core.BuildAgentStatus();
            Assert.False(status.TokenStoreHealthy);
            Assert.False(string.IsNullOrWhiteSpace(status.TokenStoreError));
            Assert.False(status.ListenerRunning);

            var health = core.BuildHealth();
            Assert.Equal("degraded", health.ServiceState);
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void ServiceCore_WithHealthyTokenFile_ReportsTokenStoreHealthy()
    {
        string dir = NewTempDir();
        try
        {
            var core = new ServiceCore(dir);
            var status = core.BuildAgentStatus();
            Assert.True(status.TokenStoreHealthy);
            Assert.Null(status.TokenStoreError);
            Assert.True(core.Tokens.Validate(core.Tokens.Current));
        }
        finally { TryDelete(dir); }
    }
}

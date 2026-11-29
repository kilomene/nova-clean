using NovaClean.Service;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// v0.9.1 — the owner's standing law: internet wraps around everything.
/// When an online definitions source is configured, the service checks
/// it BY ITSELF (RunDefinitionsAutoCheck is what the start/recurring
/// timer calls) through the same verified Phase 7 channel as a manual
/// check. When offline or the source is unreachable, the current
/// verified definitions stay and nothing degrades. These tests pin the
/// no-op and no-change halves; the gate proves the online half against
/// the installed product (loopback mock + a service restart).
/// </summary>
public class DefinitionsAutoCheckTests
{
    [Fact]
    public void AutoCheck_NoSourceConfigured_IsASilentNoOp()
    {
        using var tmp = new TempDir();
        var core = new ServiceCore(tmp.Combine("data"));
        var result = core.RunDefinitionsAutoCheck("test");
        Assert.Null(result);
    }

    [Fact]
    public void AutoCheck_UnreachableSource_ChangesNothing_AndDoesNotThrow()
    {
        using var tmp = new TempDir();
        var core = new ServiceCore(tmp.Combine("data"));
        string versionBefore = core.Engine.DefinitionsVersion;
        var settings = core.State.GetSettings();
        settings.DefinitionsUpdateUrl = "http://127.0.0.1:9/defs.db"; // loopback, nothing listening: connection refused
        core.State.SaveSettings(settings);

        var result = core.RunDefinitionsAutoCheck("test");

        Assert.NotNull(result);
        // Honest no-change states only: the source could not be used
        // (unreachable, or the engine is unavailable in this test host),
        // and in every case the local definitions are untouched.
        Assert.Contains(result!.State, new[] { "update-server-unavailable", "engine-unavailable", "check-failed" });
        Assert.Equal(versionBefore, core.Engine.DefinitionsVersion);
        // And the service is not degraded BY the failed auto-check:
        // health degradation comes only from the standing gates.
        var status = core.BuildAgentStatus();
        Assert.True(status.TokenStoreHealthy);
    }

    [Fact]
    public void AutoCheck_AfterSourceIsCleared_IsANoOpAgain()
    {
        using var tmp = new TempDir();
        var core = new ServiceCore(tmp.Combine("data"));
        var settings = core.State.GetSettings();
        settings.DefinitionsUpdateUrl = "http://127.0.0.1:9/defs.db";
        core.State.SaveSettings(settings);
        Assert.NotNull(core.RunDefinitionsAutoCheck("test"));

        settings = core.State.GetSettings();
        settings.DefinitionsUpdateUrl = "";
        core.State.SaveSettings(settings);
        Assert.Null(core.RunDefinitionsAutoCheck("test"));
    }
}

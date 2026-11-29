using NovaClean.Service;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// v0.9.1 (owner order 2026-11-29): Agent Access and the tunnel are ON
/// BY DEFAULT on a fresh install — "it is supposed to be automatically
/// on". These tests pin the new default contract:
///  - fresh state carries AgentAccessEnabled and AgentTunnelEnabled
///    true, with the kill switch off;
///  - a started ServiceCore on a fresh data dir reconciles the Agent
///    API listener UP on its own (no toggle hunting), while the
///    fail-secure gates (DataDirSecure, token store, kill switch) are
///    all satisfied by the healthy fresh install;
///  - with no tunnel files present, the tunnel honestly reports
///    not-configured naming the missing config;
///  - with config.yml present in the tunnel folder, the supervisor
///    engages past the config check (and honestly reports the next
///    missing prerequisite instead).
/// The tamper fail-safe is unchanged and pinned elsewhere
/// (StateStoreTests): a degraded load still forces Agent Access OFF
/// with the kill switch engaged.
/// </summary>
public class AgentAccessDefaultTests
{
    [Fact]
    public void FreshState_AgentAccessAndTunnel_DefaultOn_KillSwitchOff()
    {
        using var tmp = new TempDir();
        var store = new StateStore(tmp.Combine("data"));
        var settings = store.GetSettings();
        Assert.True(settings.AgentAccessEnabled);
        Assert.True(settings.AgentTunnelEnabled);
        Assert.False(store.KillSwitchEngaged);
        Assert.False(store.LoadDegraded);
    }

    [Fact]
    public void FreshInstall_Start_ReconcilesListenerUp_TunnelReportsMissingConfig()
    {
        using var tmp = new TempDir();
        var core = new ServiceCore(tmp.Combine("data"));
        try
        {
            core.Start();
            var status = core.BuildAgentStatus();
            Assert.True(status.Enabled);
            Assert.True(core.DataDirSecure);
            Assert.True(status.ListenerRunning);
            Assert.Equal("not-configured", status.TunnelState);
            Assert.Contains("config", status.TunnelDetail, StringComparison.OrdinalIgnoreCase);
        }
        finally { core.Stop(); }
    }

    [Fact]
    public void FreshInstall_WithTunnelConfigPresent_SupervisorEngagesPastTheConfigCheck()
    {
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        Directory.CreateDirectory(Path.Combine(dataDir, "tunnel"));
        File.WriteAllText(Path.Combine(dataDir, "tunnel", "config.yml"),
            "tunnel: test\ncredentials-file: creds.json\ningress:\n  - hostname: win-agt.novamail.store\n    service: http://127.0.0.1:47821\n  - service: http_status:404\n");
        var core = new ServiceCore(dataDir);
        try
        {
            core.Start();
            var status = core.BuildAgentStatus();
            Assert.True(status.ListenerRunning);
            Assert.Equal("not-configured", status.TunnelState);
            Assert.DoesNotContain("No tunnel config", status.TunnelDetail);
        }
        finally { core.Stop(); }
    }

    [Fact]
    public void KillSwitch_StillHoldsTheListenerDown_WithDefaultOnSettings()
    {
        using var tmp = new TempDir();
        var core = new ServiceCore(tmp.Combine("data"));
        try
        {
            core.Start();
            Assert.True(core.BuildAgentStatus().ListenerRunning);
            core.State.KillSwitchEngaged = true;
            core.ReconcileAgentListener();
            Assert.False(core.BuildAgentStatus().ListenerRunning);
        }
        finally { core.Stop(); }
    }
}

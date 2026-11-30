using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// v0.9.2 proof for the ONE TIME Agent Access carried state migration
/// (StateStore.ApplyAgentAccessAutoMigration). The owner's Dell is the
/// case: a v0.9.1 UPGRADE over a state.json written in the v0.9.0
/// broken save era kept Agent Access off and the kill switch engaged,
/// values he never truly chose, while the v0.9.1 default-on flip only
/// covered fresh state. The migration applies his standing order
/// (Agent Access connects automatically) to carried state exactly
/// once; after that the switches are his alone.
/// </summary>
public class AgentAccessMigrationTests
{
    /// <summary>
    /// Writes a carried state file through the normal save path with
    /// the migration marker absent (false), as any pre v0.9.2 build
    /// would have left it.
    /// </summary>
    private static void SeedCarriedState(TempDir dir, bool agentAccess, bool killSwitch)
    {
        var store = new StateStore(dir.Root);
        var settings = store.GetSettings();
        settings.AgentAccessEnabled = agentAccess;
        store.SaveSettings(settings);
        store.KillSwitchEngaged = killSwitch;
        Assert.False(store.AgentAccessAutoMigrationApplied);
    }

    [Fact]
    public void Migration_FlipsCarriedOffState_AndPersistsTheMarker()
    {
        using var dir = new TempDir();
        SeedCarriedState(dir, agentAccess: false, killSwitch: true);

        var store = new StateStore(dir.Root);
        Assert.True(store.ApplyAgentAccessAutoMigration());
        Assert.True(store.GetSettings().AgentAccessEnabled);
        Assert.False(store.KillSwitchEngaged);
        Assert.True(store.AgentAccessAutoMigrationApplied);

        // The marker rode the same integrity wrapped save: a fresh
        // store over the migrated file sees the flipped values and the
        // migration does not run again.
        var reloaded = new StateStore(dir.Root);
        Assert.True(reloaded.AgentAccessAutoMigrationApplied);
        Assert.True(reloaded.GetSettings().AgentAccessEnabled);
        Assert.False(reloaded.KillSwitchEngaged);
        Assert.False(reloaded.ApplyAgentAccessAutoMigration());
    }

    [Fact]
    public void Migration_NeverReflips_TheOwnersOwnChanges()
    {
        using var dir = new TempDir();
        SeedCarriedState(dir, agentAccess: false, killSwitch: true);
        var store = new StateStore(dir.Root);
        Assert.True(store.ApplyAgentAccessAutoMigration());

        // The owner now turns Agent Access off and engages the kill
        // switch himself. Those choices must survive every later start.
        var settings = store.GetSettings();
        settings.AgentAccessEnabled = false;
        store.SaveSettings(settings);
        store.KillSwitchEngaged = true;

        var reloaded = new StateStore(dir.Root);
        Assert.False(reloaded.ApplyAgentAccessAutoMigration());
        Assert.False(reloaded.GetSettings().AgentAccessEnabled);
        Assert.True(reloaded.KillSwitchEngaged);
    }

    [Fact]
    public void Migration_FreshInstall_FlipsNothing_AndWritesNothing()
    {
        using var dir = new TempDir();
        var store = new StateStore(dir.Root);
        // Fresh state already carries the v0.9.1 defaults (Agent
        // Access on, kill switch disengaged); the migration must not
        // fire and must not write a state file of its own.
        Assert.False(store.ApplyAgentAccessAutoMigration());
        Assert.True(store.GetSettings().AgentAccessEnabled);
        Assert.False(store.KillSwitchEngaged);
        Assert.False(File.Exists(Path.Combine(dir.Root, "state.json")));
    }

    [Fact]
    public void Migration_MarkerAlreadyStamped_LeavesCarriedValuesAlone()
    {
        using var dir = new TempDir();
        // A data directory whose migration was already settled (here:
        // stamped on a fresh store, the way a first v0.9.2 start
        // leaves it) and where the owner then chose off + engaged.
        var first = new StateStore(dir.Root);
        Assert.False(first.ApplyAgentAccessAutoMigration());
        var settings = first.GetSettings();
        settings.AgentAccessEnabled = false;
        first.SaveSettings(settings);
        first.KillSwitchEngaged = true;

        var reloaded = new StateStore(dir.Root);
        Assert.True(reloaded.AgentAccessAutoMigrationApplied);
        Assert.False(reloaded.ApplyAgentAccessAutoMigration());
        Assert.False(reloaded.GetSettings().AgentAccessEnabled);
        Assert.True(reloaded.KillSwitchEngaged);
    }

    [Fact]
    public void ServiceCore_RunsTheMigration_DuringConstruction()
    {
        using var dir = new TempDir();
        SeedCarriedState(dir, agentAccess: false, killSwitch: true);

        var core = new ServiceCore(dir.Root);
        Assert.True(core.State.AgentAccessAutoMigrationApplied);
        Assert.True(core.State.GetSettings().AgentAccessEnabled);
        Assert.False(core.State.KillSwitchEngaged);
        // The status the Agent Access screen reads agrees.
        var status = core.BuildAgentStatus();
        Assert.True(status.Enabled);
        Assert.False(status.KillSwitchEngaged);
    }
}

using System.Text.Json;
using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10-adjacent proof for the state store fail-safe (P1-019): a state.json
/// whose payload was tampered with (HMAC mismatch) or whose integrity
/// field was removed must NOT be honoured — the store loads DEGRADED and
/// falls back to fail-safe values with the agent kill switch ENGAGED.
/// </summary>
public class StateStoreTests
{
    private static string WriteValidState(TempDir tmp)
    {
        string dataDir = tmp.Combine("data");
        var store = new StateStore(dataDir);
        Assert.False(store.LoadDegraded); // first run: factory defaults, not degraded
        store.SaveSettings(store.GetSettings()); // forces state.json (payload + integrity) to disk
        string statePath = Path.Combine(dataDir, "state.json");
        Assert.True(File.Exists(statePath));
        return dataDir;
    }

    [Fact]
    public void FreshStore_OnEmptyDir_IsNotDegraded()
    {
        using var tmp = new TempDir();
        var store = new StateStore(tmp.Combine("data"));
        Assert.False(store.LoadDegraded);
        Assert.False(store.KillSwitchEngaged);
    }

    [Fact]
    public void SavedSettings_SurviveAStoreRestart_EveryValueIntact()
    {
        // v0.9.1 (owner report: "settings do not save"): the service
        // side of the settings path must round-trip EVERY value through
        // state.json — a fresh StateStore over the same directory (the
        // service-restart shape) reads back exactly what was saved,
        // including a multi-key batch of the kind the Settings screen
        // sends one toggle at a time.
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        var store = new StateStore(dataDir);
        var s = store.GetSettings();
        s.RealTimeProtection = false;
        s.CloudReputation = true;
        s.FullScanIncludeRemovable = true;
        s.ScanLowPriority = true;
        s.ScheduledScanEnabled = true;
        s.ScheduledScanTime = "03:30";
        s.RansomwareGuardEnabled = false;
        s.UsbScanOnConnect = false;
        s.Exclusions = new[] { "C:\\owner\\example" };
        store.SaveSettings(s);

        var reloaded = new StateStore(dataDir);
        Assert.False(reloaded.LoadDegraded);
        var r = reloaded.GetSettings();
        Assert.False(r.RealTimeProtection);
        Assert.True(r.CloudReputation);
        Assert.True(r.FullScanIncludeRemovable);
        Assert.True(r.ScanLowPriority);
        Assert.True(r.ScheduledScanEnabled);
        Assert.Equal("03:30", r.ScheduledScanTime);
        Assert.False(r.RansomwareGuardEnabled);
        Assert.False(r.UsbScanOnConnect);
        Assert.Equal(new[] { "C:\\owner\\example" }, r.Exclusions);
    }

    [Fact]
    public void SequentialSingleKeySaves_Compose_NoLostUpdates()
    {
        // The Settings screen saves one key per call from a fresh
        // GetSettings clone (the IPC handler's shape): seven sequential
        // single-key saves must ALL survive — none may be overwritten
        // by a stale snapshot carrying defaults.
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        var store = new StateStore(dataDir);
        void SaveOne(Action<SettingsDto> mutate)
        {
            var current = store.GetSettings();
            mutate(current);
            store.SaveSettings(current);
        }
        SaveOne(x => x.CloudReputation = true);
        SaveOne(x => x.ScanLowPriority = true);
        SaveOne(x => x.FullScanIncludeRemovable = true);
        SaveOne(x => x.ScheduledScanEnabled = true);
        SaveOne(x => x.RansomwareGuardEnabled = false);
        SaveOne(x => x.UsbScanOnConnect = false);
        SaveOne(x => x.BootScanEnabled = true);

        var reloaded = new StateStore(dataDir).GetSettings();
        Assert.True(reloaded.CloudReputation);
        Assert.True(reloaded.ScanLowPriority);
        Assert.True(reloaded.FullScanIncludeRemovable);
        Assert.True(reloaded.ScheduledScanEnabled);
        Assert.False(reloaded.RansomwareGuardEnabled);
        Assert.False(reloaded.UsbScanOnConnect);
        Assert.True(reloaded.BootScanEnabled);
    }

    [Fact]
    public void CorruptedPayload_LoadsDegraded_WithKillSwitchEngaged()
    {
        using var tmp = new TempDir();
        string dataDir = WriteValidState(tmp);
        string statePath = Path.Combine(dataDir, "state.json");

        // Flip one character inside the payload region of the file.
        string text = File.ReadAllText(statePath);
        int payloadStart = text.IndexOf("\"payload\"", StringComparison.Ordinal);
        Assert.True(payloadStart >= 0);
        int pos = payloadStart + 40;
        Assert.True(pos < text.Length);
        char flipped = text[pos] == 'A' ? 'B' : 'A';
        File.WriteAllText(statePath, text.Substring(0, pos) + flipped + text.Substring(pos + 1));

        var reloaded = new StateStore(dataDir);
        Assert.True(reloaded.LoadDegraded);
        Assert.True(reloaded.KillSwitchEngaged); // fail-safe, never silently off
        Assert.False(reloaded.GetSettings().AgentAccessEnabled);
    }

    [Fact]
    public void MissingIntegrityField_LoadsDegraded_WithKillSwitchEngaged()
    {
        using var tmp = new TempDir();
        string dataDir = WriteValidState(tmp);
        string statePath = Path.Combine(dataDir, "state.json");

        // Rewrite the file as the bare payload, with no integrity field.
        using var doc = JsonDocument.Parse(File.ReadAllText(statePath));
        string payloadRaw = doc.RootElement.GetProperty("payload").GetRawText();
        File.WriteAllText(statePath, "{\"payload\":" + payloadRaw + "}");

        var reloaded = new StateStore(dataDir);
        Assert.True(reloaded.LoadDegraded);
        Assert.True(reloaded.KillSwitchEngaged);
        Assert.False(reloaded.GetSettings().AgentAccessEnabled);
    }
}

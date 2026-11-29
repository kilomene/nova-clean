using System.Text.Json;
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

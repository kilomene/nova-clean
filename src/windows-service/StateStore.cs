using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Protection-state store: one JSON file (state.json) in the service data dir.
/// Writes are atomic: serialize to a temp file in the same directory, then
/// replace. All access is serialized through one lock; the file is small.
///
/// INTEGRITY (P1-019): the file on disk is a wrapper
/// { "payload": &lt;ServiceState JSON&gt;, "integrity": "&lt;hex HMAC-SHA256&gt;" }
/// where the HMAC is computed over the exact payload text with a random
/// 32-byte machine key stored beside it in state-integrity.key. The key is
/// protected ONLY by the data-directory DACL (see DataDirSecurity) — it is
/// not DPAPI-wrapped; that is stated honestly rather than implied.
///
/// LOAD FAILURE POLICY: a missing checksum, a checksum mismatch, or any
/// parse failure is NOT silently absorbed. <see cref="LoadDegraded"/> is set
/// with <see cref="LoadError"/>, and the in-memory state falls back to
/// FAIL-SAFE values: the agent kill switch is ENGAGED and Agent Access is
/// OFF (factory defaults for the remaining settings). The owner must
/// explicitly re-configure / clear the kill switch from the local UI.
/// ServiceCore surfaces LoadDegraded in health and logs it loudly.
/// </summary>
public sealed class StateStore
{
    private readonly string _filePath;
    private readonly string _keyPath;
    private readonly object _lock = new object();
    private ServiceState _state;

    /// <summary>True when state.json failed integrity verification or parsing at load.</summary>
    public bool LoadDegraded { get; private set; }

    /// <summary>Why the load degraded (empty when the load was clean).</summary>
    public string LoadError { get; private set; } = "";

    /// <summary>The service data directory (Phase 3: scan checkpoints live here).</summary>
    public string DataDirectory { get; }

    public StateStore(string dataDir)
    {
        DataDirectory = dataDir;
        Directory.CreateDirectory(dataDir);
        _filePath = Path.Combine(dataDir, "state.json");
        _keyPath = Path.Combine(dataDir, "state-integrity.key");
        _state = Load();
    }

    private ServiceState Load()
    {
        try
        {
            if (!File.Exists(_filePath))
                return new ServiceState(); // first run: factory defaults, not degraded
            string text = File.ReadAllText(_filePath);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("payload", out var payloadElement)
                || !root.TryGetProperty("integrity", out var integrityElement)
                || integrityElement.ValueKind != JsonValueKind.String)
            {
                return Degraded("state.json has no integrity field (missing checksum); refusing to honor its contents.");
            }
            string payloadJson = payloadElement.GetRawText();
            string expected = integrityElement.GetString() ?? "";
            string actual = ComputeIntegrity(payloadJson);
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(actual), Encoding.ASCII.GetBytes(expected)))
            {
                return Degraded("state.json integrity check FAILED (checksum mismatch); refusing to honor its contents.");
            }
            var loaded = JsonSerializer.Deserialize<ServiceState>(payloadJson, JsonOptions.Default);
            if (loaded == null)
                return Degraded("state.json payload could not be deserialized.");
            loaded.Settings ??= new SettingsDto();
            return loaded;
        }
        catch (Exception ex)
        {
            return Degraded("state.json could not be loaded: " + ex.Message);
        }
    }

    /// <summary>Fail-safe state for a degraded load: kill switch ENGAGED, Agent Access OFF, factory defaults otherwise.</summary>
    private ServiceState Degraded(string error)
    {
        LoadDegraded = true;
        LoadError = error;
        var state = new ServiceState();
        state.AgentKillSwitchEngaged = true;      // never silently forget an engaged emergency stop
        state.Settings.AgentAccessEnabled = false; // already the default; stated explicitly for the fail-safe contract
        return state;
    }

    private byte[] LoadOrCreateKey()
    {
        if (File.Exists(_keyPath))
        {
            byte[] key = File.ReadAllBytes(_keyPath);
            if (key.Length == 32) return key;
        }
        byte[] fresh = RandomNumberGenerator.GetBytes(32);
        File.WriteAllBytes(_keyPath, fresh);
        return fresh;
    }

    private string ComputeIntegrity(string payloadJson)
    {
        using var hmac = new HMACSHA256(LoadOrCreateKey());
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(payloadJson))).ToLowerInvariant();
    }

    public SettingsDto GetSettings()
    {
        lock (_lock) { return Clone(_state.Settings); }
    }

    public void SaveSettings(SettingsDto settings)
    {
        lock (_lock) { _state.Settings = Clone(settings); SaveLocked(); }
    }

    public DateTimeOffset? LastScheduledScanDate
    {
        get { lock (_lock) { return _state.LastScheduledScanDate; } }
        set { lock (_lock) { _state.LastScheduledScanDate = value; SaveLocked(); } }
    }

    public bool KillSwitchEngaged
    {
        get { lock (_lock) { return _state.AgentKillSwitchEngaged; } }
        set { lock (_lock) { _state.AgentKillSwitchEngaged = value; SaveLocked(); } }
    }

    private void SaveLocked()
    {
        string payloadJson = JsonSerializer.Serialize(_state, JsonOptions.Default);
        string wrapped = "{\"payload\":" + payloadJson + ",\"integrity\":\"" + ComputeIntegrity(payloadJson) + "\"}";
        string tmp = _filePath + ".tmp";
        File.WriteAllText(tmp, wrapped);
        File.Move(tmp, _filePath, true);
    }

    private static SettingsDto Clone(SettingsDto s) => new SettingsDto
    {
        RealTimeProtection = s.RealTimeProtection,
        ScheduledScanEnabled = s.ScheduledScanEnabled,
        ScheduledScanTime = s.ScheduledScanTime,
        CloudReputation = s.CloudReputation,
        Exclusions = (string[])(s.Exclusions ?? Array.Empty<string>()).Clone(),
        AgentAccessEnabled = s.AgentAccessEnabled,
        BootScanEnabled = s.BootScanEnabled,
        AgentTunnelEnabled = s.AgentTunnelEnabled,
        AgentTunnelHostname = s.AgentTunnelHostname,
        FullScanIncludeRemovable = s.FullScanIncludeRemovable,
        ScanLowPriority = s.ScanLowPriority,
        UsbScanOnConnect = s.UsbScanOnConnect,
        RansomwareGuardEnabled = s.RansomwareGuardEnabled,
        ProcessWatchEnabled = s.ProcessWatchEnabled,
        DefinitionsUpdateUrl = s.DefinitionsUpdateUrl ?? ""
    };
}

/// <summary>Persisted service state. Defaults are deliberate and safe.</summary>
public sealed class ServiceState
{
    public SettingsDto Settings { get; set; } = new SettingsDto
    {
        RealTimeProtection = true,
        ScheduledScanEnabled = false,
        ScheduledScanTime = "02:00",
        CloudReputation = false,
        Exclusions = Array.Empty<string>(),
        AgentAccessEnabled = true, // v0.9.1 (owner order 2026-11-29): ON by default on a fresh install — "it is supposed to be automatically on". The kill switch, the P1-002 DACL gate and the token-store gate still hold the listener down when engaged/unhealthy, and the Phase 1 consent gate for remote EXECUTION is unchanged. A tamper-degraded load still forces it OFF (see Degraded()).
        BootScanEnabled = false, // Boot quick-scan: OFF until the owner enables it in Settings.
        AgentTunnelEnabled = true, // v0.9.1 (owner order 2026-11-29): ON by default — when the tunnel config files are present in the tunnel folder the supervisor brings the tunnel up on its own at start; when they are absent it reports not-configured with the reason, and the Agent Access screen says so plainly.
        AgentTunnelHostname = "win-agt.novamail.store",
        UsbScanOnConnect = true, // Phase 4: scan removable media on connect.
        RansomwareGuardEnabled = true, // Phase 4: multi-signal ransomware guard.
        ProcessWatchEnabled = true // Phase 4: process-start observation layer.
    };
    public DateTimeOffset? LastScheduledScanDate { get; set; }
    public bool AgentKillSwitchEngaged { get; set; }
}

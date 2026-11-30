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

    /// <summary>True when the state was loaded from an existing state.json that passed integrity verification (false on a first run and on a degraded load).</summary>
    private bool _loadedFromExistingFile;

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
            _loadedFromExistingFile = true;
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

    /// <summary>Whether the v0.9.2 one time Agent Access migration has been applied (or ruled unnecessary) on this data directory.</summary>
    public bool AgentAccessAutoMigrationApplied
    {
        get { lock (_lock) { return _state.AgentAccessAutoMigrationApplied; } }
    }

    /// <summary>
    /// v0.9.2 ONE TIME upgrade migration (owner's standing order,
    /// repeated 2026-11-30: Agent Access connects automatically). The
    /// v0.9.1 default-on flip only covered FRESH state; an install that
    /// upgraded over a state.json written earlier (on the owner's Dell,
    /// values saved in the v0.9.0 broken-save era that he never truly
    /// chose) kept Agent Access off and the kill switch engaged
    /// forever. When the stored state was loaded cleanly from an
    /// existing file and the migration marker is absent, this applies
    /// the owner's order to the carried state ONCE: Agent Access on,
    /// kill switch disengaged, persisted through the normal integrity
    /// wrapped save, marker stamped in the same save. It can never run
    /// twice: the marker lives inside the integrity wrapped payload.
    /// A fresh install (no state file: the v0.9.1 defaults already
    /// apply) and a degraded load (contents refused on integrity
    /// grounds; the fail-safe stands until the owner re-configures)
    /// are NOT flipped — the marker is stamped in memory only, so the
    /// first owner save persists it and no later start can flip the
    /// owner's own choices either. Returns true only when the carried
    /// state was actually migrated and saved.
    /// </summary>
    public bool ApplyAgentAccessAutoMigration()
    {
        lock (_lock)
        {
            if (_state.AgentAccessAutoMigrationApplied) return false;
            _state.AgentAccessAutoMigrationApplied = true;
            if (LoadDegraded || !_loadedFromExistingFile) return false;
            _state.Settings.AgentAccessEnabled = true;
            _state.AgentKillSwitchEngaged = false;
            SaveLocked();
            return true;
        }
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
    /// <summary>v0.9.2: marker for the ONE TIME Agent Access carried state migration (see StateStore.ApplyAgentAccessAutoMigration). Absent (false) in every state file written before v0.9.2; stamped true by the migration itself, or in memory on fresh installs and degraded loads so the first save persists it. Once true, nothing may flip the owner's Agent Access switches on his behalf again.</summary>
    public bool AgentAccessAutoMigrationApplied { get; set; }
}

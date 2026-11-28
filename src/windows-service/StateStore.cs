using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Protection-state store: one JSON file (state.json) in the service data dir.
/// Writes are atomic: serialize to a temp file in the same directory, then
/// replace. All access is serialized through one lock; the file is small.
/// </summary>
public sealed class StateStore
{
    private readonly string _filePath;
    private readonly object _lock = new object();
    private ServiceState _state;

    public StateStore(string dataDir)
    {
        Directory.CreateDirectory(dataDir);
        _filePath = Path.Combine(dataDir, "state.json");
        _state = Load();
    }

    private ServiceState Load()
    {
        try
        {
            if (File.Exists(_filePath))
            {
                var loaded = JsonSerializer.Deserialize<ServiceState>(File.ReadAllText(_filePath), JsonOptions.Default);
                if (loaded != null)
                {
                    loaded.Settings ??= new SettingsDto();
                    return loaded;
                }
            }
        }
        catch (Exception)
        {
            // Corrupt state must never stop the service: fall back to defaults and
            // let the next save rewrite a clean file. Defaults are the safe ones
            // (monitoring intent on, agent access OFF).
        }
        return new ServiceState();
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
        string tmp = _filePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_state, JsonOptions.Default));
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
        AgentTunnelHostname = s.AgentTunnelHostname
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
        AgentAccessEnabled = false, // Phase 9: OFF until the owner enables it in Settings.
        BootScanEnabled = false, // Boot quick-scan: OFF until the owner enables it in Settings.
        AgentTunnelEnabled = false, // Tunnel: OFF until the owner enables it on the Agent Access screen.
        AgentTunnelHostname = "win-agt.novamail.store"
    };
    public DateTimeOffset? LastScheduledScanDate { get; set; }
    public bool AgentKillSwitchEngaged { get; set; }
}

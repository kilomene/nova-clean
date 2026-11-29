namespace NovaClean.Desktop.ViewModels;

public sealed class UpdatesViewModel : ViewModelBase
{
    private string _engineVersion = "—";
    public string EngineVersion { get => _engineVersion; private set => Set(ref _engineVersion, value); }

    private string _definitionsVersion = "—";
    public string DefinitionsVersion { get => _definitionsVersion; private set => Set(ref _definitionsVersion, value); }

    private string _checkResult = "No update check has been run in this session.";
    public string CheckResult { get => _checkResult; private set => Set(ref _checkResult, value); }

    private string _serviceVersion = "—";
    public string ServiceVersion { get => _serviceVersion; private set => Set(ref _serviceVersion, value); }

    /// <summary>
    /// Phase 7 §1/§5: the online-intelligence state, stated plainly and
    /// NOT as an error. There is still no cloud reputation service. What
    /// Phase 7 adds is an owner configured ONLINE DEFINITIONS channel: set
    /// a source URL and a check downloads only the signed definitions
    /// package, which the engine verifies (Ed25519 signature, content
    /// hash, expiration, monotonic counter) and applies atomically. The
    /// text is set from the real configured state read from the service —
    /// never assumed.
    /// </summary>
    private string _onlineIntelligence = "Not yet reported — the service has not been contacted in this session.";
    public string OnlineIntelligence { get => _onlineIntelligence; private set => Set(ref _onlineIntelligence, value); }

    public const string OnlineIntelligenceUnavailableText =
        "Not configured — no cloud reputation service exists and no definitions update source URL " +
        "has been set by the owner. This is not an error: scanning, real-time monitoring, quarantine " +
        "and remediation run entirely on this PC with the bundled, signature-verified definitions.";

    public const string OnlineIntelligenceConfiguredText =
        "Configured — a definitions update source URL is set. A check downloads only the signed " +
        "definitions package from it; the engine verifies the Ed25519 signature, content hash, " +
        "expiration and monotonic counter and applies it atomically, keeping the previous package " +
        "for rollback. An unreachable or invalid source changes nothing, and no program binary is " +
        "ever downloaded or applied by an update check.";

    /// <summary>Phase 7 §1: the owner configured definitions update source
    /// URL, mirrored from the service settings. Saving writes it through
    /// privileged IPC, where the service validates it (HTTPS, or loopback
    /// HTTP only) and refuses an invalid value with the reason.</summary>
    private string _updateSourceUrl = "";
    public string UpdateSourceUrl { get => _updateSourceUrl; set => Set(ref _updateSourceUrl, value); }

    public AsyncRelayCommand CheckCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand SaveSourceCommand { get; }

    public UpdatesViewModel()
    {
        CheckCommand = new AsyncRelayCommand(delegate (object? _) { return CheckAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        SaveSourceCommand = new AsyncRelayCommand(delegate (object? _) { return SaveSourceAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
    }

    private async Task SaveSourceAsync()
    {
        string url = (UpdateSourceUrl ?? "").Trim();
        bool saved = await TryServiceAsync(async delegate
        {
            await Client.SetSettingsAsync(b => b.Set("definitionsUpdateUrl", url));
            StatusMessage = url.Length == 0
                ? "Online definitions source cleared. Checks now report not-configured unless a package is staged."
                : "Online definitions source saved. The next check downloads only the signed definitions package from it and verifies it in the engine before applying anything.";
        });
        if (saved) await LoadAsync();
    }

    public override async Task LoadAsync()
    {
        bool reached = await TryServiceAsync(async delegate
        {
            var health = await Client.HealthAsync();
            EngineVersion = health.EngineAvailable
                ? (health.EngineVersion.Length > 0 ? health.EngineVersion : "Available (version not reported)")
                : "Not installed — " + health.EngineState;
            // Phase 2: the definitions line reports the VERIFIED package
            // version, its signature-verification state and its rule count
            // — all from the service health, all engine-verified. A package
            // that did not verify reports its honest state, never a version.
            DefinitionsVersion = health.DefinitionsVersion.Length > 0
                ? health.DefinitionsVersion + " · " + health.DefinitionRuleCount + " verified rules · state: " + health.DefinitionsStatus
                : "No verified definitions package — state: " + (health.DefinitionsStatus.Length > 0 ? health.DefinitionsStatus : "not reported");
            ServiceVersion = (health.ServiceVersion.Length > 0 ? "v" + health.ServiceVersion : "—") +
                " · state: " + health.ServiceState + " · protocol " + health.ProtocolVersion;
            var settings = await Client.GetSettingsAsync();
            UpdateSourceUrl = settings.DefinitionsUpdateUrl;
            OnlineIntelligence = string.IsNullOrWhiteSpace(settings.DefinitionsUpdateUrl)
                ? OnlineIntelligenceUnavailableText
                : OnlineIntelligenceConfiguredText;
        });
        if (!reached && IsOffline)
            OnlineIntelligence = "Cannot be reported — the NOVA Clean service is not reachable from this screen.";
        if (IsPreview)
        {
            EngineVersion = "0.1.0 (SAMPLE)";
            DefinitionsVersion = "SAMPLE-2026.11.28";
            ServiceVersion = "v0.1.2 · state: running · protocol 1 (SAMPLE)";
            OnlineIntelligence = "SAMPLE — " + OnlineIntelligenceUnavailableText;
        }
    }

    private async Task CheckAsync()
    {
        await TryServiceAsync(async delegate
        {
            var result = await Client.UpdatesCheckAsync();
            CheckResult = "[" + result.State + "] " + result.Message +
                (result.SourceConfigured ? " (source: " + result.SourceKind + ")" : "") +
                (result.LastCheckedUtc.HasValue ? " Checked " + result.LastCheckedUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") + "." : "");
            DefinitionsVersion = result.CurrentDefinitionsVersion.Length > 0
                ? result.CurrentDefinitionsVersion : DefinitionsVersion;
        });
        if (IsOffline) CheckResult = "Service offline — no update check was performed.";
        if (IsPreview) CheckResult = "[not-configured] DESIGN PREVIEW sample: no update source is configured.";
    }
}

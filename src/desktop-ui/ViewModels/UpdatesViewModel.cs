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
    /// Phase 6 §5: the online-intelligence state, stated plainly and NOT as
    /// an error. This build has no cloud reputation service and no online
    /// update source; local protection does not depend on either. The text
    /// is set from the real load outcome (service reached / not reached /
    /// design preview) — never assumed.
    /// </summary>
    private string _onlineIntelligence = "Not yet reported — the service has not been contacted in this session.";
    public string OnlineIntelligence { get => _onlineIntelligence; private set => Set(ref _onlineIntelligence, value); }

    public const string OnlineIntelligenceUnavailableText =
        "Unavailable in this build — no cloud reputation service and no update server are configured. " +
        "This is not an error: scanning, real-time monitoring, quarantine and remediation run entirely " +
        "on this PC with the bundled, signature-verified definitions.";

    public AsyncRelayCommand CheckCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }

    public UpdatesViewModel()
    {
        CheckCommand = new AsyncRelayCommand(delegate (object? _) { return CheckAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, delegate (Exception ex) { StatusMessage = ex.Message; });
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
            OnlineIntelligence = OnlineIntelligenceUnavailableText;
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
            CheckResult = "[" + result.State + "] " + result.Message;
        });
        if (IsOffline) CheckResult = "Service offline — no update check was performed.";
        if (IsPreview) CheckResult = "[not-configured] DESIGN PREVIEW sample: no update source is configured.";
    }
}

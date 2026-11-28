using System.Collections.ObjectModel;
using System.Windows;
using NovaClean.Ipc;

namespace NovaClean.Desktop.ViewModels;

/// <summary>
/// Phase 9 — Agent Access screen. This screen is the OWNER's control surface:
/// enabling Agent Access, approving a proposed remediation plan (the consent
/// action that opens the approval gate), the kill switch, token rotation, and
/// the audit log. Consent can be set ONLY here, over the named-pipe IPC —
/// the Agent API itself has no way to grant it.
/// </summary>
public sealed class AgentAccessViewModel : ViewModelBase
{
    private bool _loading;

    private bool _enabled;
    public bool Enabled
    {
        get => _enabled;
        set { if (Set(ref _enabled, value) && !_loading) _ = SaveEnabledAsync(value); }
    }

    private string _listenerState = "Unknown";
    public string ListenerState { get => _listenerState; private set => Set(ref _listenerState, value); }

    private string _tunnelState = "Tunnel: unknown";
    public string TunnelState { get => _tunnelState; private set => Set(ref _tunnelState, value); }

    private bool _tunnelEnabled;
    public bool TunnelEnabled
    {
        get => _tunnelEnabled;
        set { if (Set(ref _tunnelEnabled, value) && !_loading) _ = SaveTunnelEnabledAsync(value); }
    }

    private string _gateState = "Unknown";
    public string GateState { get => _gateState; private set => Set(ref _gateState, value); }

    private string _pendingPlanSummary = "No plan has been proposed in this service session.";
    public string PendingPlanSummary { get => _pendingPlanSummary; private set => Set(ref _pendingPlanSummary, value); }

    public string PendingPlanId { get; private set; } = "";
    public bool HasPendingPlan => PendingPlanId.Length > 0;

    public ObservableCollection<AuditEntryDto> AuditEntries { get; } = new ObservableCollection<AuditEntryDto>();

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand ApproveCommand { get; }
    public AsyncRelayCommand RevokeCommand { get; }
    public AsyncRelayCommand KillSwitchCommand { get; }
    public AsyncRelayCommand RotateTokenCommand { get; }

    public AgentAccessViewModel()
    {
        RefreshCommand = new AsyncRelayCommand(delegate (object? _) { return LoadAsync(); }, OnError);
        ApproveCommand = new AsyncRelayCommand(async delegate
        {
            if (!HasPendingPlan) { StatusMessage = "There is no pending plan to approve."; return; }
            var answer = MessageBox.Show(
                "Approve this remediation plan?\n\n" + PendingPlanSummary +
                "\n\nPlan id: " + PendingPlanId +
                "\n\nApproval lets the agent execute THIS plan exactly once. Consent is consumed by execution.",
                "Approve remediation plan", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (answer != MessageBoxResult.Yes) return;
            await TryServiceAsync(async delegate { ApplyStatus(await Client.AgentConsentAsync(true, PendingPlanId)); });
        }, OnError);
        RevokeCommand = new AsyncRelayCommand(async delegate
        {
            if (!HasPendingPlan) return;
            await TryServiceAsync(async delegate { ApplyStatus(await Client.AgentConsentAsync(false, PendingPlanId)); });
        }, OnError);
        KillSwitchCommand = new AsyncRelayCommand(async delegate
        {
            var answer = MessageBox.Show(
                "Engage the Agent Access KILL SWITCH?\n\nThis clears any pending plan and consent, stops the Agent API listener, and disables Agent Access until you re-enable it here.",
                "Kill switch", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (answer != MessageBoxResult.Yes) return;
            await TryServiceAsync(async delegate { ApplyStatus(await Client.AgentKillSwitchAsync()); });
        }, OnError);
        RotateTokenCommand = new AsyncRelayCommand(async delegate
        {
            var answer = MessageBox.Show(
                "Rotate the Agent API token? The current token stops working immediately. The new token is stored in the service data directory (agent-token.txt) — it is never shown here.",
                "Rotate token", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (answer != MessageBoxResult.Yes) return;
            await TryServiceAsync(async delegate
            {
                ApplyStatus(await Client.AgentRotateTokenAsync());
                StatusMessage = "Token rotated. The previous token is invalid.";
            });
        }, OnError);
    }

    private void OnError(Exception ex) { StatusMessage = ex.Message; }

    private bool _tunnelEnabledSetting;

    public override async Task LoadAsync()
    {
        _loading = true;
        AgentStatusResult? status = null;
        bool ok = await TryServiceAsync(async delegate
        {
            var settings = await Client.GetSettingsAsync();
            _tunnelEnabledSetting = settings.AgentTunnelEnabled;
            status = await Client.AgentStatusAsync();
            var audit = await Client.AgentAuditAsync(50);
            AuditEntries.Clear();
            foreach (var e in audit.Entries) AuditEntries.Add(e);
        });
        // Apply only on a fully successful batch: applying live data after
        // a partial failure would show it under the offline banner (the
        // mixed-state fault the v0.1.2 smoke screenshot caught on the
        // Dashboard).
        if (ok && status != null) ApplyStatus(status);
        _loading = false;
    }

    private void ApplyStatus(AgentStatusResult status)
    {
        _loading = true;
        Enabled = status.Enabled;
        _loading = false;
        ListenerState = status.KillSwitchEngaged
            ? "KILL SWITCH ENGAGED — listener stopped. Re-enable Agent Access below to clear it."
            : status.ListenerRunning
                ? "RUNNING on http://" + status.BindAddress + ":" + status.Port + " (localhost only)"
                : "Not running (Agent Access is " + (status.Enabled ? "enabled but the listener is down" : "disabled") + ").";
        TunnelState = "Tunnel [" + status.TunnelState + "] " + status.TunnelHostname +
            (status.PairedSessions > 0 ? " · paired agent sessions: " + status.PairedSessions : "") +
            (string.IsNullOrWhiteSpace(status.TunnelDetail) ? "" : " — " + status.TunnelDetail);
        _loading = true;
        TunnelEnabled = _tunnelEnabledSetting;
        _loading = false;
        PendingPlanId = status.PendingPlanId;
        Raise(nameof(HasPendingPlan));
        PendingPlanSummary = status.PlanProposed
            ? status.PendingPlanSummary + "  [plan " + status.PendingPlanId + "]"
            : "No plan has been proposed in this service session.";
        GateState = !status.PlanProposed
            ? "Gate CLOSED — no plan proposed."
            : status.ConsentGranted
                ? "Gate OPEN — you approved this plan. The agent may execute it once; consent is then consumed."
                : "Gate CLOSED — a plan is proposed and waiting for YOUR approval here. The agent cannot approve its own plan.";
    }

    private async Task SaveTunnelEnabledAsync(bool value)
    {
        _tunnelEnabledSetting = value;
        await TryServiceAsync(async delegate
        {
            await Client.SetSettingsAsync(b => b.Set("agentTunnelEnabled", value));
            StatusMessage = value
                ? "Tunnel enabled — the service supervises cloudflared for win-agt.novamail.store (state shown above; missing cloudflared/config is reported honestly)."
                : "Tunnel disabled — cloudflared is stopped; the API is reachable from this machine only.";
        });
        await LoadAsync();
    }

    private async Task SaveEnabledAsync(bool value)
    {
        await TryServiceAsync(async delegate
        {
            await Client.SetSettingsAsync(b => b.Set("agentAccessEnabled", value));
            StatusMessage = value
                ? "Agent Access enabled — the localhost API listener state is shown above."
                : "Agent Access disabled — the API listener is stopped.";
        });
        await LoadAsync();
    }

    protected override void ApplyPreviewData()
    {
        _loading = true;
        Enabled = false;
        _loading = false;
        ListenerState = "Not running (SAMPLE).";
        GateState = "Gate CLOSED — no plan proposed. (SAMPLE)";
        PendingPlanSummary = "No plan has been proposed. (SAMPLE)";
    }
}

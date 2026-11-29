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

    private string _tunnelFilesMessage = "";

    /// <summary>
    /// v0.9.1: when the tunnel cannot start because its files are
    /// missing, the screen says so PLAINLY — what is missing, what it
    /// means (remote access off, local Agent Access unaffected), and
    /// who provides the files — instead of leaving a dead toggle state
    /// for the owner to puzzle over. Empty in every other tunnel state.
    /// </summary>
    public string TunnelFilesMessage { get => _tunnelFilesMessage; private set => Set(ref _tunnelFilesMessage, value); }

    /// <summary>True while TunnelFilesMessage is non-empty (drives the message's visibility).</summary>
    public bool TunnelFilesMissing => _tunnelFilesMessage.Length > 0;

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

    /// <summary>Per-action consent detail for the pending plan (P1-007 UI half):
    /// exactly what the owner is being asked to approve, one row per action.</summary>
    public ObservableCollection<PlanActionDisplay> PendingPlanActions { get; } = new ObservableCollection<PlanActionDisplay>();

    private DateTimeOffset? _pendingPlanExpiresAtUtc;
    public DateTimeOffset? PendingPlanExpiresAtUtc
    {
        get => _pendingPlanExpiresAtUtc;
        private set { if (Set(ref _pendingPlanExpiresAtUtc, value)) Raise(nameof(PendingPlanExpiryText)); }
    }

    /// <summary>"Expires at" + countdown line for the pending plan; empty when no plan is pending.</summary>
    public string PendingPlanExpiryText
    {
        get
        {
            if (_pendingPlanExpiresAtUtc is not { } expiry) return "";
            var remaining = expiry - DateTimeOffset.UtcNow;
            string when = "Plan expires at " + expiry.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") + " local (" + expiry.ToString("HH:mm:ss") + " UTC)";
            return remaining <= TimeSpan.Zero
                ? when + " — EXPIRED. Execution will be refused."
                : when + " — in about " + (int)Math.Ceiling(remaining.TotalMinutes) + " minute(s). Approval after expiry is useless: execution is refused and the plan is invalidated.";
        }
    }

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
        TunnelFilesMessage = status.TunnelState == "not-configured"
            ? "TUNNEL FILES ARE MISSING, so the public tunnel cannot start. What that means: remote access through " +
              status.TunnelHostname + " is off, while Agent Access on this PC keeps working locally (the listener above). " +
              "The tunnel needs its files in the service data folder's tunnel subfolder — config.yml and the credentials file it names. " +
              "You place them there; NOVA Clean never creates Cloudflare resources and never downloads them."
            : "";
        Raise(nameof(TunnelFilesMissing));
        _loading = true;
        TunnelEnabled = _tunnelEnabledSetting;
        _loading = false;
        PendingPlanId = status.PendingPlanId;
        Raise(nameof(HasPendingPlan));
        PendingPlanExpiresAtUtc = status.PlanProposed ? status.PendingPlanExpiresAtUtc : null;
        PendingPlanActions.Clear();
        if (status.PlanProposed)
            foreach (var action in status.PendingPlanActions) PendingPlanActions.Add(new PlanActionDisplay(action));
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
            await SaveSettingsConfirmedAsync(b => b.Set("agentTunnelEnabled", value));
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
            await SaveSettingsConfirmedAsync(b => b.Set("agentAccessEnabled", value));
            StatusMessage = value
                ? "Agent Access enabled — the localhost API listener state is shown above."
                : "Agent Access disabled — the API listener is stopped.";
        });
        await LoadAsync();
    }

    protected override void ApplyPreviewData()
    {
        _loading = true;
        Enabled = true; // sample data mirrors the v0.9.1 default-on shape
        _loading = false;
        ListenerState = "Not running (SAMPLE).";
        GateState = "Gate CLOSED — no plan proposed. (SAMPLE)";
        PendingPlanSummary = "No plan has been proposed. (SAMPLE)";
        PendingPlanExpiresAtUtc = null;
        PendingPlanActions.Clear();
    }
}

/// <summary>One pending-plan action as displayed in the consent area. Wraps the
/// IPC DTO so the view can show a shortened hash while the full SHA-256 stays
/// available (tooltip / approval record).</summary>
public sealed class PlanActionDisplay
{
    public PlanActionDisplay(PlanActionDto action)
    {
        Type = action.Type;
        Path = action.Path;
        QuarantineId = action.QuarantineId;
        Sha256 = action.Sha256 ?? "";
        DetectionName = string.IsNullOrWhiteSpace(action.DetectionName) ? "—" : action.DetectionName!;
        Severity = action.Severity ?? "";
        ConfidenceText = action.Confidence.HasValue
            ? action.Confidence.Value.ToString("0.##") + " (" + (action.Confidence.Value * 100).ToString("0") + "%)"
            : "not reported";
        Impact = action.Impact;
        Recovery = action.Recovery;
        Reason = action.Reason;
    }

    public string Type { get; }
    public string Path { get; }
    public string QuarantineId { get; }
    /// <summary>Full SHA-256 the approval is bound to (shown in the tooltip).</summary>
    public string Sha256 { get; }
    /// <summary>Middle-truncated SHA-256 for display; the full hash is in <see cref="Sha256"/>.</summary>
    public string Sha256Short => Sha256.Length <= 20 ? (Sha256.Length == 0 ? "—" : Sha256) : Sha256.Substring(0, 10) + "…" + Sha256.Substring(Sha256.Length - 10);
    /// <summary>File path, or quarantine id + original path for restore/delete actions.</summary>
    public string PathDisplay => string.IsNullOrWhiteSpace(QuarantineId) ? Path : "Quarantine " + QuarantineId + " — " + Path;
    public string DetectionName { get; }
    public string Severity { get; }
    public string ConfidenceText { get; }
    public string Impact { get; }
    public string Recovery { get; }
    public string Reason { get; }
}

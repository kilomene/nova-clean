using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10 proofs for the agent approval gate (P1-004/P1-007): "approval cannot
/// be reused", "approval expires", "file replacement invalidates approval",
/// and unauthorized (unconsented) remote operations are rejected. Plans are
/// proposed from DetectionDto entries pointing at real temp files, exactly
/// the way AgentApiServer proposes from the service's last-scan detections.
/// </summary>
public class AgentGateTests
{
    private static DetectionDto DetectionFor(string path) => new DetectionDto
    {
        Name = "Trojan.TestStub",
        Path = path,
        Severity = "high",
        Detail = "test detection",
        DetectedAtUtc = DateTimeOffset.UtcNow,
        Confidence = 0.9
    };

    private static string WriteTarget(TempDir tmp, string content)
    {
        string path = tmp.Combine("detected.bin");
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void Propose_Consent_Execute_Succeeds_AndPlanDataContainsSha256()
    {
        using var tmp = new TempDir();
        string target = WriteTarget(tmp, "pretend-malware-payload");
        string expectedSha = Hashing.Sha256HexOfFile(target);

        var gate = new AgentGate();
        var plan = gate.Propose(new[] { DetectionFor(target) });

        Assert.Single(plan.Actions);
        // The approval is bound to the file's SHA-256, captured at propose time.
        Assert.Equal(expectedSha, plan.Actions[0].Sha256);
        Assert.Equal("Trojan.TestStub", plan.Actions[0].DetectionName);

        Assert.True(gate.SetConsent(true, plan.PlanId, out string consentError), consentError);
        Assert.True(gate.TryConsumeForExecution(plan.PlanId, out var actions, out string error), error);
        Assert.Single(actions);
        // The executed plan data carries the same SHA-256 the owner approved.
        Assert.Equal(expectedSha, actions[0].Sha256);
        Assert.Equal(target, actions[0].Path);
    }

    [Fact]
    public void Execute_ConsumesApproval_SecondExecuteAttemptFails()
    {
        using var tmp = new TempDir();
        string target = WriteTarget(tmp, "one-shot-payload");

        var gate = new AgentGate();
        var plan = gate.Propose(new[] { DetectionFor(target) });
        Assert.True(gate.SetConsent(true, plan.PlanId, out _));

        Assert.True(gate.TryConsumeForExecution(plan.PlanId, out _, out string firstError), firstError);
        // One plan = one consent: the approval was consumed by the first
        // execution, so replaying the same plan id must fail.
        Assert.False(gate.TryConsumeForExecution(plan.PlanId, out _, out _));
        Assert.Null(gate.CurrentPlan);
    }

    [Fact]
    public void Execute_WithoutConsent_Fails()
    {
        using var tmp = new TempDir();
        string target = WriteTarget(tmp, "unconsented-payload");

        var gate = new AgentGate();
        var plan = gate.Propose(new[] { DetectionFor(target) });

        Assert.False(gate.TryConsumeForExecution(plan.PlanId, out _, out string error));
        Assert.Contains("consent", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Execute_AfterPlanLifetime_Fails_ApprovalExpires()
    {
        using var tmp = new TempDir();
        string target = WriteTarget(tmp, "expiring-payload");

        var gate = new AgentGate();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        gate.UtcNowProvider = () => now;

        var plan = gate.Propose(new[] { DetectionFor(target) });
        Assert.True(gate.SetConsent(true, plan.PlanId, out _));

        // Advance the gate's clock past the 15-minute plan lifetime.
        now = now.AddMinutes(16);

        Assert.False(gate.TryConsumeForExecution(plan.PlanId, out _, out string error));
        Assert.Contains("expired", error, StringComparison.OrdinalIgnoreCase);
        Assert.Null(gate.CurrentPlan);
    }

    [Fact]
    public void FileModifiedAfterConsent_ExecuteFails_AndPlanInvalidated()
    {
        using var tmp = new TempDir();
        string target = WriteTarget(tmp, "original-approved-bytes");

        var gate = new AgentGate();
        var plan = gate.Propose(new[] { DetectionFor(target) });
        Assert.True(gate.SetConsent(true, plan.PlanId, out _));

        // Replace the file's content after approval: the SHA-256 the owner
        // consented to no longer matches the file on disk.
        File.WriteAllText(target, "swapped-in-after-consent!");

        Assert.False(gate.TryConsumeForExecution(plan.PlanId, out _, out string error));
        Assert.Contains("SHA-256 mismatch", error);
        // The plan is invalidated, not merely refused once.
        Assert.Null(gate.CurrentPlan);
        Assert.False(gate.ConsentGranted);
    }

    [Fact]
    public void Consent_ForWrongPlanId_Fails()
    {
        using var tmp = new TempDir();
        string target = WriteTarget(tmp, "wrong-plan-payload");

        var gate = new AgentGate();
        var plan = gate.Propose(new[] { DetectionFor(target) });

        Assert.False(gate.SetConsent(true, "00000000000000000000000000000000", out _));
        Assert.False(gate.ConsentGranted);
        Assert.False(gate.TryConsumeForExecution(plan.PlanId, out _, out _));
    }
}

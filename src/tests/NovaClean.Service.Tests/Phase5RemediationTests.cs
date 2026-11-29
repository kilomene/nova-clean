using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// Phase 5 proofs: the verification state machine never overclaims; the
/// plan gate's identity re-verification fails CLOSED for remediation
/// actions; the offline target-local store keeps its hash discipline; and
/// pending-boot rollback withdraws exactly the entries one execution
/// added — never another plan's.
/// </summary>
public class Phase5RemediationTests
{
    // ---------------- verification state machine ----------------

    [Theory]
    // verifyRan, anyFailed, incomplete, traces, stillDetected, integrityFailures -> expected
    [InlineData(false, false, false, 0, false, 0, "verification-incomplete")]
    [InlineData(false, true, false, 0, false, 0, "verification-incomplete")] // no verify run: failure cannot upgrade the claim
    [InlineData(true, true, false, 0, false, 0, "partially-remediated")]
    [InlineData(true, false, false, 2, false, 0, "partially-remediated")]
    [InlineData(true, false, false, 0, true, 0, "partially-remediated")]
    [InlineData(true, false, true, 0, false, 0, "remediated-unverified")]
    [InlineData(true, false, false, 0, false, 1, "remediated-unverified")]
    [InlineData(true, false, false, 0, false, 0, "remediated-verified")]
    public void VerificationState_NeverOverclaims(bool verifyRan, bool anyFailed, bool incomplete,
        int traces, bool stillDetected, int integrityFailures, string expected)
    {
        string actual = RemediationService.ComputeVerificationState(
            anyFailed, verifyRan, incomplete, traces, stillDetected, integrityFailures);
        Assert.Equal(expected, actual);
    }

    // ---------------- gate identity recheck (fail-closed) ----------------

    private static AgentGate.PlanAction PersistenceAction() => new AgentGate.PlanAction
    {
        Type = "remove-persistence",
        EntryId = "live:registry:HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run::Evil",
        TargetHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        Reason = "test"
    };

    [Fact]
    public void RemediationAction_WithoutRecheckHook_IsRefusedEvenWithConsent()
    {
        var gate = new AgentGate();
        var plan = gate.ProposeCustom("test plan", new List<AgentGate.PlanAction> { PersistenceAction() });
        Assert.True(gate.SetConsent(true, plan.PlanId, out string consentError), consentError);
        // No IdentityRecheck wired: the gate must fail CLOSED, not open.
        Assert.False(gate.TryConsumeForExecution(plan.PlanId, out _, out string error));
        Assert.Contains("re-verification", error);
    }

    [Fact]
    public void RemediationAction_WithMismatchedIdentity_IsRefused()
    {
        var gate = new AgentGate { IdentityRecheck = _ => "the entry changed since approval" };
        var plan = gate.ProposeCustom("test plan", new List<AgentGate.PlanAction> { PersistenceAction() });
        Assert.True(gate.SetConsent(true, plan.PlanId, out string consentError), consentError);
        Assert.False(gate.TryConsumeForExecution(plan.PlanId, out _, out string error));
        Assert.Contains("changed since approval", error);
    }

    [Fact]
    public void RemediationAction_WithMatchingIdentity_Executes()
    {
        var gate = new AgentGate { IdentityRecheck = _ => null };
        var plan = gate.ProposeCustom("test plan", new List<AgentGate.PlanAction> { PersistenceAction() });
        Assert.True(gate.SetConsent(true, plan.PlanId, out string consentError), consentError);
        Assert.True(gate.TryConsumeForExecution(plan.PlanId, out var actions, out string error), error);
        Assert.Single(actions);
        Assert.Equal("remove-persistence", actions[0].Type);
    }

    [Fact]
    public void QuarantineAction_UnaffectedByMissingRecheckHook()
    {
        using var tmp = new TempDir();
        string target = tmp.Combine("detected.bin");
        File.WriteAllText(target, "pretend-malware-payload");
        var gate = new AgentGate();
        var plan = gate.Propose(new[]
        {
            new DetectionDto
            {
                Name = "Trojan.TestStub", Path = target, Severity = "high",
                Detail = "test", DetectedAtUtc = DateTimeOffset.UtcNow, Confidence = 0.9
            }
        });
        Assert.True(gate.SetConsent(true, plan.PlanId, out string consentError), consentError);
        Assert.True(gate.TryConsumeForExecution(plan.PlanId, out _, out string error), error);
    }

    // ---------------- offline store discipline ----------------

    [Fact]
    public void OfflineQuarantine_RoundTripsByteForByte_AndVerifies()
    {
        using var tmp = new TempDir();
        string targetRoot = tmp.Combine("target");
        string file = Path.Combine(targetRoot, "Users", "Victim", "evil.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        byte[] payload = new byte[5000];
        new Random(42).NextBytes(payload);
        File.WriteAllBytes(file, payload);
        string expectedHash = Hashing.Sha256Hex(payload);

        var item = OfflineRemediation.QuarantineFile(targetRoot, file, "test remediation");
        Assert.False(File.Exists(file));
        Assert.Equal(expectedHash, item.Sha256);
        Assert.EndsWith("evil.exe", item.OriginalWindowsPath);
        var (checkedCount, failed) = OfflineRemediation.VerifyQuarantineIntegrity(targetRoot);
        Assert.Equal(1, checkedCount);
        Assert.Equal(0, failed);

        Assert.True(OfflineRemediation.RestoreFile(targetRoot, item.Id, out string error), error);
        Assert.True(File.Exists(file));
        Assert.Equal(payload, File.ReadAllBytes(file));
    }

    [Fact]
    public void OfflineQuarantine_RestoreRefusesWhenDestinationOccupied()
    {
        using var tmp = new TempDir();
        string targetRoot = tmp.Combine("target");
        string file = Path.Combine(targetRoot, "evil.exe");
        Directory.CreateDirectory(targetRoot);
        File.WriteAllText(file, "original");
        var item = OfflineRemediation.QuarantineFile(targetRoot, file, "test");
        File.WriteAllText(file, "a different file now lives here");
        Assert.False(OfflineRemediation.RestoreFile(targetRoot, item.Id, out string error));
        Assert.Contains("already exists", error);
        // The occupying file was NOT overwritten.
        Assert.Equal("a different file now lives here", File.ReadAllText(file));
    }

    [Fact]
    public void OfflineQuarantine_IntegrityCheckCatchesTamperedStoredCopy()
    {
        using var tmp = new TempDir();
        string targetRoot = tmp.Combine("target");
        string file = Path.Combine(targetRoot, "evil.exe");
        Directory.CreateDirectory(targetRoot);
        File.WriteAllText(file, "payload-bytes");
        var item = OfflineRemediation.QuarantineFile(targetRoot, file, "test");
        string stored = Path.Combine(OfflineRemediation.QuarantineDir(targetRoot), item.StoredName);
        byte[] bytes = File.ReadAllBytes(stored);
        bytes[0] ^= 0xFF;
        File.WriteAllBytes(stored, bytes);
        var (_, failed) = OfflineRemediation.VerifyQuarantineIntegrity(targetRoot);
        Assert.Equal(1, failed);
        // And restore of the tampered copy is refused, not served.
        Assert.False(OfflineRemediation.RestoreFile(targetRoot, item.Id, out _));
    }

    [Fact]
    public void PendingBoot_RollbackWithdrawsOnlyItsOwnEntries()
    {
        using var tmp = new TempDir();
        string targetRoot = tmp.Combine("target");
        Directory.CreateDirectory(targetRoot);
        OfflineRemediation.PendingBootEntry Entry(string id) => new OfflineRemediation.PendingBootEntry
        {
            Id = id, Kind = "registry-run", Name = id, Target = "C:\\evil.exe",
            Location = "HKLM\\Run", TargetHash = "abc"
        };
        OfflineRemediation.AddPendingBootEntries(targetRoot, "Threat.A", new[] { Entry("e1"), Entry("e2") });
        OfflineRemediation.AddPendingBootEntries(targetRoot, "Threat.B", new[] { Entry("e3") });

        int removed = OfflineRemediation.RemovePendingBootEntries(targetRoot, new[] { "e1" });
        Assert.Equal(1, removed);
        var remaining = OfflineRemediation.ReadPendingBoot(targetRoot);
        Assert.NotNull(remaining);
        Assert.Equal(2, remaining!.Entries.Count);
        Assert.DoesNotContain(remaining.Entries, e => e.Id == "e1");

        removed = OfflineRemediation.RemovePendingBootEntries(targetRoot, new[] { "e2", "e3" });
        Assert.Equal(2, removed);
        Assert.Null(OfflineRemediation.ReadPendingBoot(targetRoot));
        Assert.False(File.Exists(OfflineRemediation.PendingBootPath(targetRoot)));
    }

    // ---------------- live task decoding (gate regression) ----------------

    [Fact]
    public void Utf16TaskXml_DecodesAndExtracts_ItsExecCommand()
    {
        // Real Windows task files are UTF-16LE with a BOM. The Phase 5
        // gate planted a task with schtasks and the live plan came back
        // without a task action: the bounded reader decoded the file as
        // UTF-8, the XML parse failed silently, and the task was
        // skipped. This test pins the BOM-aware decode + extraction.
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n" +
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" +
            "<Actions Context=\"Author\"><Exec><Command>\"C:\\evil\\payload.exe\"</Command></Exec></Actions></Task>";
        byte[] bytes = System.Text.Encoding.Unicode.GetPreamble()
            .Concat(System.Text.Encoding.Unicode.GetBytes(xml)).ToArray();
        string decoded = LivePersistence.DecodeText(bytes, bytes.Length);
        var (command, _) = LivePersistence.ExtractTaskExec(decoded);
        Assert.Equal("\"C:\\evil\\payload.exe\"", command);
    }

    [Fact]
    public void Utf8Text_StillDecodes_AsBefore()
    {
        byte[] bytes = System.Text.Encoding.UTF8.GetBytes("plain hosts line 1.2.3.4 example");
        Assert.Equal("plain hosts line 1.2.3.4 example", LivePersistence.DecodeText(bytes, bytes.Length));
    }

    // ---------------- identity hash agreement ----------------

    [Fact]
    public void EntryIdentityHash_MatchesTheDocumentedBinding()
    {
        var entry = new PersistenceEntryInfo
        {
            Id = "live:service:EvilSvc",
            Target = "\"C:\\evil\\svc.exe\" /run",
            Location = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EvilSvc"
        };
        string expected = Hashing.Sha256Hex(System.Text.Encoding.UTF8.GetBytes(
            entry.Id + "\n" + entry.Target + "\n" + entry.Location));
        Assert.Equal(expected, RemediationService.EntryIdentityHash(entry));
    }
}

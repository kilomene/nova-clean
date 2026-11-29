using System.Diagnostics;
using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// Phase 2 proofs for the signed definitions pipeline on the service side:
/// the bridge reports the engine-verified definitions state/version/rule
/// count (and reports NO version when the package did not verify), staged
/// package activation goes through the engine's verifier, and a PUA
/// verdict from the engine is recorded as a detection with its own
/// classification — never merged into malware, never counted clean.
/// Uses the NovaClean.StubEngine test double, which implements the
/// defs-info / defs-apply / serve contract.
/// </summary>
public class DefinitionsTests
{
    private static EngineBridge BridgeOverStub(TempDir tmp)
    {
        string serviceDir = tmp.Combine("service");
        StubEngineInstaller.InstallAsEngine(serviceDir);
        return new EngineBridge(serviceDir);
    }

    [Fact]
    public void DefsInfo_VerifiedPackage_ReportsVersionAndRuleCount()
    {
        using var tmp = new TempDir();
        Environment.SetEnvironmentVariable("NOVACLEAN_STUB_DEFS_STATE", null);
        var bridge = BridgeOverStub(tmp);
        var info = bridge.DefinitionsInfo;
        Assert.Equal("current", info.State);
        Assert.Equal("2099.01.01", info.Version);
        Assert.Equal(7, info.Counter);
        Assert.Equal(9, info.TotalRules);
        Assert.Equal("2099.01.01", bridge.DefinitionsVersion);
        Assert.Equal("current", bridge.DefinitionsStatus);
        Assert.Equal(9, bridge.DefinitionRuleCount);
    }

    [Fact]
    public void DefsInfo_UnverifiedPackage_ReportsNoVersion()
    {
        using var tmp = new TempDir();
        try
        {
            Environment.SetEnvironmentVariable("NOVACLEAN_STUB_DEFS_STATE", "invalid");
            var bridge = BridgeOverStub(tmp);
            Assert.Equal("invalid", bridge.DefinitionsStatus);
            // The honesty rule: no version and no rule count are reported
            // for a package that failed verification.
            Assert.Equal("", bridge.DefinitionsVersion);
            Assert.Equal(0, bridge.DefinitionRuleCount);
        }
        finally { Environment.SetEnvironmentVariable("NOVACLEAN_STUB_DEFS_STATE", null); }
    }

    [Fact]
    public void ApplyDefinitionsPackage_AcceptedAndRejected()
    {
        using var tmp = new TempDir();
        string pkg = tmp.Combine("definitions-package.db");
        File.WriteAllText(pkg, "stub package content");
        try
        {
            Environment.SetEnvironmentVariable("NOVACLEAN_STUB_DEFS_APPLY", "ok");
            var bridge = BridgeOverStub(tmp);
            var (applied, detail) = bridge.ApplyDefinitionsPackage(pkg);
            Assert.True(applied);
            Assert.Contains("2099.01.02", detail);

            Environment.SetEnvironmentVariable("NOVACLEAN_STUB_DEFS_APPLY", null);
            var (applied2, detail2) = bridge.ApplyDefinitionsPackage(pkg);
            Assert.False(applied2);
            Assert.Contains("BadSignature", detail2);
        }
        finally { Environment.SetEnvironmentVariable("NOVACLEAN_STUB_DEFS_APPLY", null); }
    }

    [Fact]
    public void PuaDetection_IsRecorded_WithPuaClassification()
    {
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        Directory.CreateDirectory(dataDir);
        string scanDir = tmp.Combine("scan");
        Directory.CreateDirectory(scanDir);
        string bundle = Path.Combine(scanDir, "bundle-setup.exe");
        File.WriteAllText(bundle, "scripted pua content");
        File.WriteAllText(Path.Combine(scanDir, "notes.txt"), "perfectly clean");

        var fake = new FakeEngineBridge((path, ct) =>
        {
            if (Path.GetFileName(path) == "bundle-setup.exe")
                return new EngineBridge.FileVerdict
                {
                    Verdict = "pua",
                    Name = "Test.PUA.SynthGamma",
                    Severity = "low",
                    Detail = "scripted pua detection",
                    Classification = "pua",
                    Confidence = 0.95
                };
            return new EngineBridge.FileVerdict { Verdict = "clean" };
        });

        var manager = new ScanManager(new EventLog(dataDir), new QuarantineStore(dataDir),
            new StateStore(dataDir), fake);
        manager.Start("custom", new[] { scanDir });
        var sw = Stopwatch.StartNew();
        ScanStatusResult status = manager.Status;
        while (sw.Elapsed < TimeSpan.FromSeconds(30))
        {
            status = manager.Status;
            if (status.State != "running" && status.State != "idle") break;
            Thread.Sleep(50);
        }

        Assert.Equal("completed", status.State);
        Assert.Equal(2, status.FilesScanned);
        var detection = Assert.Single(status.Detections);
        Assert.Equal("Test.PUA.SynthGamma", detection.Name);
        Assert.Equal("pua", detection.Classification);
        Assert.Equal(0.95, detection.Confidence);
    }
}

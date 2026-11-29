using System.Diagnostics;
using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10 proofs for scan honesty (P1-010): "access-denied files not reported
/// clean" / "partially scanned files not reported clean" — errored,
/// partial and excluded files are counted in their own counters, never in
/// FilesScanned, and any of them downgrades the terminal state to
/// "completed-with-errors". A fully-covered scan WITH a detection still
/// ends exactly "completed", and the detection carries its SHA-256.
/// Cancellation (§10: "cancellation works") terminates the scan promptly.
/// Uses ScanManager's internal fake-engine constructor (P1-009 seam).
/// </summary>
public class ScanAccountingTests
{
    private static ScanManager CreateManager(TempDir tmp, FakeEngineBridge fake, string[]? exclusions = null)
    {
        string dataDir = tmp.Combine("data");
        Directory.CreateDirectory(dataDir);
        var log = new EventLog(dataDir);
        var quarantine = new QuarantineStore(dataDir);
        var state = new StateStore(dataDir);
        if (exclusions != null)
        {
            var settings = state.GetSettings();
            settings.Exclusions = exclusions;
            state.SaveSettings(settings);
        }
        return new ScanManager(log, quarantine, state, fake);
    }

    private static string WriteScanFile(TempDir tmp, string name, string content)
    {
        string dir = tmp.Combine("scan");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    private static ScanStatusResult WaitForTerminal(ScanManager manager, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            var status = manager.Status;
            if (status.State != "running" && status.State != "idle") return status;
            Thread.Sleep(50);
        }
        return manager.Status;
    }

    [Fact]
    public void ErrorPartialAndExcludedFiles_AreCountedSeparately_NeverAsScanned()
    {
        using var tmp = new TempDir();
        string errorFile = WriteScanFile(tmp, "error.bin", "engine will error on this");
        string partialFile = WriteScanFile(tmp, "partial.bin", "engine will partially scan this");
        string excludedFile = WriteScanFile(tmp, "excluded.bin", "owner excluded this");
        string scanDir = tmp.Combine("scan");

        var fake = new FakeEngineBridge((path, ct) =>
        {
            string name = Path.GetFileName(path);
            if (name == "error.bin")
                return new EngineBridge.FileVerdict { Verdict = "error", Detail = "scripted engine error" };
            if (name == "partial.bin")
                return new EngineBridge.FileVerdict { Verdict = "partial", Detail = "scripted partial scan" };
            return new EngineBridge.FileVerdict { Verdict = "clean" };
        });

        var manager = CreateManager(tmp, fake, exclusions: new[] { excludedFile });
        manager.Start("custom", new[] { scanDir });
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        Assert.Equal("completed-with-errors", status.State);
        Assert.Equal(1, status.FilesErrored);
        Assert.Equal(1, status.FilesPartiallyScanned);
        Assert.Equal(1, status.FilesExcluded);
        // Neither the errored nor the partially scanned file may be
        // counted as scanned (there were no clean files in this scan).
        Assert.Equal(0, status.FilesScanned);
        Assert.Empty(status.Detections);
    }

    [Fact]
    public void CleanFilesPlusOneDetection_Completes_DetectionCarriesSha256()
    {
        using var tmp = new TempDir();
        WriteScanFile(tmp, "clean-a.txt", "perfectly clean a");
        WriteScanFile(tmp, "clean-b.txt", "perfectly clean b");
        string evil = WriteScanFile(tmp, "evil.bin", "scripted malicious content");
        string scanDir = tmp.Combine("scan");
        string expectedSha = Hashing.Sha256HexOfFile(evil);

        var fake = new FakeEngineBridge((path, ct) =>
        {
            if (Path.GetFileName(path) == "evil.bin")
                return new EngineBridge.FileVerdict
                {
                    Verdict = "malicious",
                    Name = "Trojan.Scripted",
                    Severity = "critical",
                    Detail = "scripted detection",
                    Score = 0.98
                };
            return new EngineBridge.FileVerdict { Verdict = "clean" };
        });

        var manager = CreateManager(tmp, fake);
        manager.Start("custom", new[] { scanDir });
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        // Detections do NOT downgrade a fully-covered scan.
        Assert.Equal("completed", status.State);
        Assert.Equal(3, status.FilesScanned);
        Assert.Equal(0, status.FilesErrored);
        Assert.Equal(0, status.FilesPartiallyScanned);
        var detection = Assert.Single(status.Detections);
        Assert.Equal("Trojan.Scripted", detection.Name);
        Assert.Equal(evil, detection.Path);
        Assert.Equal(expectedSha, detection.Sha256);
    }

    [Fact]
    public void Cancel_DuringBlockingEngineCall_TerminatesScanAsCancelled()
    {
        using var tmp = new TempDir();
        WriteScanFile(tmp, "slow.bin", "the engine call blocks on this one");
        string scanDir = tmp.Combine("scan");
        var engineEntered = new ManualResetEventSlim(false);

        var fake = new FakeEngineBridge((path, ct) =>
        {
            engineEntered.Set();
            // Block until ScanManager's cancellation token fires — the
            // same contract the real bridge honours by killing the engine
            // process and returning a "cancelled" verdict.
            ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(60));
            return new EngineBridge.FileVerdict { Verdict = "cancelled", Detail = "scripted cancellation" };
        });

        var manager = CreateManager(tmp, fake);
        manager.Start("custom", new[] { scanDir });
        Assert.True(engineEntered.Wait(TimeSpan.FromSeconds(10)), "fake engine was never called");

        var sw = Stopwatch.StartNew();
        manager.Cancel();
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(15));
        sw.Stop();

        Assert.Equal("cancelled", status.State);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10),
            "cancellation took " + sw.Elapsed + " to reach the cancelled state");
    }
}

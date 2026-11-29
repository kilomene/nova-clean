using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// Phase 3 §10 proofs: safe traversal (reparse policy, dedupe, long paths,
/// hidden/system entries, inaccessible directories), coverage accounting
/// (locked files, changed files, unsupported partials, quarantine
/// exclusion + integrity), the final-status vocabulary, ADS scanning,
/// resume from checkpoint, and the process-inspection authorization tier.
/// Windows-only fixtures (junctions, ADS, ACLs) guard themselves and
/// return early when the environment cannot create them — the release
/// gate runs this suite on windows-latest where they can.
/// </summary>
public class FullScanWalkerTests
{
    private static string WriteFile(string dir, string name, string content = "sample")
    {
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void DiscoversNestedHiddenSystemAndUnicodeFiles()
    {
        using var tmp = new TempDir();
        string root = tmp.Combine("tree");
        string deep = Path.Combine(root, "a", "b", "c");
        WriteFile(root, "top.txt");
        WriteFile(deep, "deep.txt");
        string hidden = WriteFile(root, "hidden.txt");
        string unicode = WriteFile(root, "données-üñïçødé.txt");
        int expectedFiles = 4;
        if (OperatingSystem.IsWindows())
        {
            File.SetAttributes(hidden, FileAttributes.Hidden);
            string sys = WriteFile(root, "system.txt");
            File.SetAttributes(sys, FileAttributes.System);
            expectedFiles = 5;
        }

        var outcome = FullScanWalker.Walk(new[] { root }, CancellationToken.None);

        Assert.Contains(outcome.Files, f => f.EndsWith("top.txt"));
        Assert.Contains(outcome.Files, f => f.EndsWith("deep.txt"));
        Assert.Contains(outcome.Files, f => f.EndsWith("hidden.txt"));
        Assert.Contains(outcome.Files, f => f.EndsWith("données-üñïçødé.txt"));
        Assert.Equal(expectedFiles, outcome.Files.Count);
        Assert.Equal(4, outcome.DirsDiscovered); // root + a + b + c
        Assert.Equal(0, outcome.DirsInaccessible);
    }

    [Fact]
    public void OverlappingRootsScanEachFileOnce()
    {
        using var tmp = new TempDir();
        string root = tmp.Combine("tree");
        string sub = Path.Combine(root, "sub");
        WriteFile(root, "a.txt");
        WriteFile(sub, "b.txt");
        WriteFile(sub, "c.txt");

        var outcome = FullScanWalker.Walk(new[] { root, sub }, CancellationToken.None);

        Assert.Equal(3, outcome.Files.Count);
        Assert.Equal(3, outcome.Files.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void JunctionLoopIsNotDescendedAndIsRecorded()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var tmp = new TempDir();
        string root = tmp.Combine("tree");
        string sub = Path.Combine(root, "sub");
        WriteFile(root, "a.txt");
        WriteFile(sub, "b.txt");
        string link = Path.Combine(sub, "loop");
        // A junction back to the root: descending it would loop forever.
        var psi = new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + link + "\" \"" + root + "\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using (var p = Process.Start(psi)!)
        {
            p.WaitForExit(15000);
            if (p.ExitCode != 0) return; // environment cannot create junctions
        }

        var outcome = FullScanWalker.Walk(new[] { root }, CancellationToken.None);

        Assert.Equal(2, outcome.Files.Count); // a.txt + b.txt, each once — the walk terminated
        Assert.True(outcome.SkippedReparseDirectories >= 1, "the junction skip must be recorded");
        Assert.Contains(outcome.Skips, s => s.Reason == "reparse-directory");
    }

    [Fact]
    public void LongPathsBeyondMaxPathAreDiscovered()
    {
        using var tmp = new TempDir();
        string dir = tmp.Combine("tree");
        Directory.CreateDirectory(dir);
        // Build a path well beyond 260 characters using verbatim API paths.
        string current = dir;
        for (int i = 0; i < 12; i++)
        {
            current = Path.Combine(current, "segment-" + i.ToString("D2") + "-abcdefghij");
            Directory.CreateDirectory(LongPath.ForApi(current));
        }
        string file = Path.Combine(current, "leaf.txt");
        Assert.True(file.Length > 260, "fixture path must exceed MAX_PATH, got " + file.Length);
        File.WriteAllText(LongPath.ForApi(file), "deep content");

        var outcome = FullScanWalker.Walk(new[] { dir }, CancellationToken.None);

        Assert.Contains(outcome.Files, f => f.EndsWith("leaf.txt"));
        Assert.DoesNotContain(outcome.Files, f => f.StartsWith(@"\\?\"));
    }

    [Fact]
    public void InaccessibleDirectoryIsCountedWithReason()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var tmp = new TempDir();
        string root = tmp.Combine("tree");
        string denied = Path.Combine(root, "denied");
        WriteFile(root, "ok.txt");
        WriteFile(denied, "secret.txt");

        var dirInfo = new DirectoryInfo(denied);
        DirectorySecurity security = dirInfo.GetAccessControl();
        var denyRule = new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            FileSystemRights.ListDirectory | FileSystemRights.ReadData,
            AccessControlType.Deny);
        security.AddAccessRule(denyRule);
        dirInfo.SetAccessControl(security);
        try
        {
            bool actuallyDenied;
            try { Directory.GetFiles(denied); actuallyDenied = false; }
            catch (UnauthorizedAccessException) { actuallyDenied = true; }
            if (!actuallyDenied) return; // this identity bypasses deny ACEs; cannot simulate here

            var outcome = FullScanWalker.Walk(new[] { root }, CancellationToken.None);

            Assert.Equal(1, outcome.DirsInaccessible);
            Assert.Contains(outcome.Skips, s => s.Reason == "access-denied");
            Assert.Contains(outcome.Files, f => f.EndsWith("ok.txt"));
            Assert.DoesNotContain(outcome.Files, f => f.EndsWith("secret.txt"));
        }
        finally
        {
            security.RemoveAccessRule(denyRule);
            dirInfo.SetAccessControl(security);
        }
    }

    [Fact]
    public void ExcludedDirectoryPredicateIsRecordedAsSystemExclusion()
    {
        using var tmp = new TempDir();
        string root = tmp.Combine("tree");
        string vault = Path.Combine(root, "vault");
        WriteFile(root, "ok.txt");
        WriteFile(vault, "stored.bin");

        var outcome = FullScanWalker.Walk(new[] { root }, CancellationToken.None,
            dir => string.Equals(dir, vault, StringComparison.OrdinalIgnoreCase));

        Assert.Contains(outcome.Files, f => f.EndsWith("ok.txt"));
        Assert.DoesNotContain(outcome.Files, f => f.EndsWith("stored.bin"));
        Assert.Contains(outcome.Skips, s => s.Reason == "system-exclusion");
    }
}

public class ScanFinalStatusTests
{
    private static string Compute(
        string mode = "full", bool cancelled = false, int detections = 0, int quarantined = 0,
        bool verification = false, bool truncated = false, long partial = 0,
        long filesInaccessible = 0, long dirsInaccessible = 0, bool exclusions = false) =>
        ScanFinalStatus.Compute(mode, cancelled, detections, quarantined, verification,
            truncated, partial, filesInaccessible, dirsInaccessible, exclusions);

    [Fact]
    public void CleanFullCoverage_IsPlainCompleted()
    {
        Assert.Equal("Full scan completed", Compute());
        Assert.Equal("Quick scan completed", Compute(mode: "quick"));
        Assert.Equal("Custom scan completed", Compute(mode: "custom"));
    }

    [Fact]
    public void Exclusions_QualifyTheStatus()
    {
        Assert.Equal("Full scan completed with exclusions", Compute(exclusions: true));
    }

    [Fact]
    public void InaccessibleFiles_QualifyTheStatus()
    {
        Assert.Equal("Full scan completed with inaccessible files", Compute(filesInaccessible: 1));
        Assert.Equal("Full scan completed with inaccessible files", Compute(dirsInaccessible: 2));
    }

    [Fact]
    public void TruncationOrPartial_IsIncomplete()
    {
        Assert.Equal("Full scan incomplete", Compute(truncated: true));
        Assert.Equal("Full scan incomplete", Compute(partial: 1));
    }

    [Fact]
    public void Threats_OutrankCoverageLabels()
    {
        Assert.Equal("Threats detected", Compute(detections: 2, quarantined: 0));
        Assert.Equal("Threats detected", Compute(detections: 2, filesInaccessible: 5));
        Assert.Equal("Threats remediated", Compute(detections: 2, quarantined: 2));
    }

    [Fact]
    public void VerificationRequired_OutranksThreats()
    {
        Assert.Equal("Verification required", Compute(detections: 1, verification: true));
    }

    [Fact]
    public void Cancelled_OutranksEverything()
    {
        Assert.Equal("Full scan cancelled", Compute(cancelled: true, detections: 3, verification: true));
    }
}

public class ProcessInspectorTests
{
    [Fact]
    public void InspectionFindsThisProcessWithPathAndHash()
    {
        var inspector = new ProcessInspector();
        var result = inspector.GetOrStart(true);
        var sw = Stopwatch.StartNew();
        while (result.State == "running" && sw.Elapsed < TimeSpan.FromSeconds(60))
        {
            Thread.Sleep(100);
            result = inspector.GetOrStart(false);
        }
        Assert.Equal("completed", result.State);
        Assert.Contains("NOT a memory scan", result.Label);
        var self = result.Processes.FirstOrDefault(p => p.Id == Environment.ProcessId);
        Assert.NotNull(self);
        Assert.False(string.IsNullOrEmpty(self!.ExecutablePath));
        Assert.NotNull(self.Sha256);
        Assert.Equal(64, self.Sha256!.Length);
    }

    [Fact]
    public void ProcessInspect_IsReadOnlyTier_NotPrivileged()
    {
        Assert.Contains(Protocol.CmdProcessInspect, PipeAuthorization.ReadOnlyCommands);
        Assert.False(PipeAuthorization.IsPrivilegedCommand(Protocol.CmdProcessInspect));
        Assert.True(PipeAuthorization.IsAuthorized(Protocol.CmdProcessInspect,
            "S-1-5-21-1-2-3-1001", false, false, null));
        Assert.False(PipeAuthorization.IsAuthorized(Protocol.CmdProcessInspect,
            null, false, false, null));
    }
}

public class ScanManagerPhase3Tests
{
    private static ScanManager CreateManager(TempDir tmp, FakeEngineBridge fake, string? dataDir = null)
    {
        dataDir ??= tmp.Combine("data");
        Directory.CreateDirectory(dataDir);
        var log = new EventLog(dataDir);
        var quarantine = new QuarantineStore(dataDir);
        var state = new StateStore(dataDir);
        return new ScanManager(log, quarantine, state, fake);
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

    private static string Plant(TempDir tmp, string subdir, string name, string content = "content")
    {
        string dir = tmp.Combine(subdir);
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void CoverageIsPopulatedAndHonestForCleanCustomScan()
    {
        using var tmp = new TempDir();
        Plant(tmp, "scan", "a.txt");
        Plant(tmp, "scan", "b.txt");
        Plant(tmp, "scan\\nested", "c.txt");
        var fake = new FakeEngineBridge((path, ct) => new EngineBridge.FileVerdict { Verdict = "clean" });
        var manager = CreateManager(tmp, fake);

        manager.Start("custom", new[] { tmp.Combine("scan") });
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        Assert.Equal("completed", status.State);
        Assert.NotNull(status.Coverage);
        var cov = status.Coverage!;
        Assert.Equal(3, cov.FilesDiscovered);
        Assert.Equal(3, cov.FilesFullyAnalyzed);
        Assert.Equal(0, cov.FilesInaccessible);
        Assert.Equal(1, cov.VolumesDiscovered);
        Assert.Equal(1, cov.VolumesScanned);
        Assert.Equal("Custom scan completed", cov.FinalStatus);
        Assert.False(status.InterruptedScanAvailable);
    }

    [Fact]
    public void LockedFileIsReportedInaccessible_NeverScanned()
    {
        using var tmp = new TempDir();
        string locked = Plant(tmp, "scan", "locked.bin");
        Plant(tmp, "scan", "fine.txt");
        // Hold the file with no sharing: any read attempt fails, exactly
        // like a file locked by another process on a real machine.
        using var hold = new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.None);
        var fake = new FakeEngineBridge((path, ct) =>
        {
            // The fake behaves like a real engine: it must READ the file.
            using var fs = File.OpenRead(path);
            _ = fs.Length;
            return new EngineBridge.FileVerdict { Verdict = "clean" };
        });
        var manager = CreateManager(tmp, fake);

        manager.Start("custom", new[] { tmp.Combine("scan") });
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        Assert.Equal("completed-with-errors", status.State);
        Assert.Equal(1, status.FilesScanned);
        Assert.Equal(1, status.FilesErrored);
        Assert.NotNull(status.Coverage);
        Assert.Equal(1, status.Coverage!.FilesInaccessible);
        Assert.Equal("Custom scan completed with inaccessible files", status.Coverage.FinalStatus);
    }

    [Fact]
    public void UnsupportedPartialCountsAsUnsupported_AndIncomplete()
    {
        using var tmp = new TempDir();
        Plant(tmp, "scan", "archive.bin");
        var fake = new FakeEngineBridge((path, ct) => new EngineBridge.FileVerdict
        {
            Verdict = "partial",
            Detail = "sha256=x score=0 method=archive archive=entries_scanned=3 entries_not_enumerated=7"
        });
        var manager = CreateManager(tmp, fake);

        manager.Start("custom", new[] { tmp.Combine("scan") });
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        Assert.NotNull(status.Coverage);
        Assert.Equal(1, status.Coverage!.FilesPartiallyAnalyzed);
        Assert.Equal(1, status.Coverage.FilesUnsupported);
        Assert.Equal("Custom scan incomplete", status.Coverage.FinalStatus);
    }

    [Fact]
    public void FileChangedDuringScanIsCounted()
    {
        using var tmp = new TempDir();
        string target = Plant(tmp, "scan", "changing.txt", "before");
        Plant(tmp, "scan", "stable.txt");
        var fake = new FakeEngineBridge((path, ct) =>
        {
            if (string.Equals(path, target, StringComparison.OrdinalIgnoreCase))
                File.AppendAllText(path, "-after"); // the file moves mid-scan
            return new EngineBridge.FileVerdict { Verdict = "clean" };
        });
        var manager = CreateManager(tmp, fake);

        manager.Start("custom", new[] { tmp.Combine("scan") });
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        Assert.NotNull(status.Coverage);
        Assert.Equal(1, status.Coverage!.FilesChangedDuringScan);
    }

    [Fact]
    public void QuarantineStoreIsExcludedFromScan_AndIntegrityIsCounted()
    {
        using var tmp = new TempDir();
        string scanRoot = tmp.Combine("scan");
        string dataDir = Path.Combine(scanRoot, "data");
        Directory.CreateDirectory(dataDir);
        var log = new EventLog(dataDir);
        var quarantine = new QuarantineStore(dataDir);
        var state = new StateStore(dataDir);
        // One real item in the store.
        string suspect = Plant(tmp, "elsewhere", "suspect.bin", "quarantine me");
        quarantine.Add(suspect, "test fixture");
        Assert.Equal(1, quarantine.Count);
        Plant(tmp, "scan", "regular.txt");

        var seenPaths = new List<string>();
        var fake = new FakeEngineBridge((path, ct) =>
        {
            lock (seenPaths) seenPaths.Add(path);
            return new EngineBridge.FileVerdict { Verdict = "clean" };
        });
        var manager = new ScanManager(log, quarantine, state, fake);

        // Positive control: the store really holds a stored object that
        // the scan could have (wrongly) reached.
        Assert.True(Directory.EnumerateFiles(quarantine.StoreDirectory).Any(),
            "fixture broken: the quarantine store is empty");

        manager.Start("custom", new[] { scanRoot });
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        // Nothing UNDER the store directory is scanned. (The data dir's
        // quarantine-index.json / quarantine-journal.jsonl are ordinary
        // bookkeeping files outside the store and are scanned normally —
        // only the neutralised stored objects are excluded, per §8.)
        string storePrefix = quarantine.StoreDirectory + Path.DirectorySeparatorChar;
        Assert.DoesNotContain(seenPaths, p => p.StartsWith(storePrefix, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(seenPaths, p => p.EndsWith("regular.txt"));
        Assert.NotNull(status.Coverage);
        Assert.Equal(1, status.Coverage!.QuarantineItemsIntegrityChecked);
        Assert.Equal(0, status.Coverage.QuarantineIntegrityFailures);
        Assert.Contains(status.Coverage.ExclusionsApplied, e => e.Contains("Quarantine store"));
    }

    [Fact]
    public void AlternateDataStreamDetectionIsScannedAndCounted()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var tmp = new TempDir();
        string host = Plant(tmp, "scan", "notes.txt", "innocent text");
        try { File.WriteAllText(host + ":payload", "stream content"); }
        catch (Exception) { return; } // not NTFS here — the gate machine is
        var fake = new FakeEngineBridge((path, ct) =>
        {
            if (path.Contains(":payload"))
                return new EngineBridge.FileVerdict
                {
                    Verdict = "malicious",
                    Name = "Test.StreamThreat",
                    Severity = "high",
                    Detail = "scripted stream detection",
                    Classification = "malware"
                };
            return new EngineBridge.FileVerdict { Verdict = "clean" };
        });
        var manager = CreateManager(tmp, fake);

        manager.Start("custom", new[] { tmp.Combine("scan") });
        var status = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        Assert.NotNull(status.Coverage);
        Assert.True(status.Coverage!.StreamsDiscovered >= 1, "the named stream must be discovered");
        Assert.True(status.Coverage.StreamsScanned >= 1, "the named stream must be scanned");
        Assert.True(status.Coverage.StreamsSuspicious >= 1);
        Assert.Contains(status.Detections, d => d.Path.Contains(":payload"));
        Assert.Equal("Threats detected", status.Coverage.FinalStatus);
    }

    [Fact]
    public void CancelledScanLeavesCheckpoint_ResumeScansEachFileExactlyOnce()
    {
        using var tmp = new TempDir();
        for (int i = 0; i < 6; i++) Plant(tmp, "scan", "f" + i + ".txt");
        var calls = new List<string>();
        ScanManager? manager = null;
        var fake = new FakeEngineBridge((path, ct) =>
        {
            lock (calls) calls.Add(path);
            if (calls.Count == 3) manager!.Cancel();
            return new EngineBridge.FileVerdict { Verdict = "clean" };
        });
        manager = CreateManager(tmp, fake);

        manager.Start("custom", new[] { tmp.Combine("scan") });
        var first = WaitForTerminal(manager, TimeSpan.FromSeconds(30));
        Assert.Equal("cancelled", first.State);

        // The checkpoint write lands with the terminal transition; poll for it.
        var sw = Stopwatch.StartNew();
        while (!manager.Status.InterruptedScanAvailable && sw.Elapsed < TimeSpan.FromSeconds(10))
            Thread.Sleep(50);
        Assert.True(manager.Status.InterruptedScanAvailable, "a cancelled scan must be resumable");

        manager.Start("custom", null, resume: true);
        var second = WaitForTerminal(manager, TimeSpan.FromSeconds(30));

        Assert.Equal("completed", second.State);
        Assert.NotNull(second.Coverage);
        Assert.True(second.Coverage!.Resumed);
        Assert.False(second.InterruptedScanAvailable, "a completed scan clears its checkpoint");
        List<string> snapshot;
        lock (calls) snapshot = calls.ToList();
        Assert.Equal(6, snapshot.Count);
        Assert.Equal(6, snapshot.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }
}

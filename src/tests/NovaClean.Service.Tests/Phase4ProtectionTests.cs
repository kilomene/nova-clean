using System.Security.Cryptography;
using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// Phase 4 proofs: multi-signal ransomware scoring (a single signal can
/// NEVER trigger containment), containment that quarantines but never
/// deletes, incident persistence, autorun inspection, removable-media
/// arrival/immunization with a simulated volume provider, self-protection
/// integrity (baseline, tamper, baseline-HMAC tamper), process-start
/// diffing (incl. pid reuse), persistence diff/target extraction, and the
/// monitor's downtime reconciliation (a file planted while the monitor
/// was stopped is recovered late and quarantined after restart).
/// All fixtures are harmless; no real malware or ransomware is involved.
/// </summary>
public class RansomwareScorerTests
{
    private static readonly DateTimeOffset T0 = DateTimeOffset.UtcNow;

    private static void RenameBurst(RansomwareScorer scorer, int count, int churn = 0, int atSecond = 0)
    {
        for (int i = 0; i < count; i++)
        {
            string oldPath = @"C:\Users\a\Documents\file" + i + ".txt";
            string newPath = i < churn
                ? @"C:\Users\a\Documents\file" + i + ".txt.locked"
                : @"C:\Users\a\Documents\renamed" + i + ".txt";
            scorer.ObserveRename(oldPath, newPath, T0.AddSeconds(atSecond));
        }
    }

    [Fact]
    public void SingleSignal_NeverTriggersContainment()
    {
        // The strongest single signal (a ransom note, 30 points) is far
        // below the incident threshold — by construction.
        var noteOnly = new RansomwareScorer();
        noteOnly.ObserveCreate(@"C:\Users\a\Desktop\HOW_TO_RECOVER.txt", T0);
        Assert.Equal(30, noteOnly.Score(T0));
        Assert.False(noteOnly.ShouldContain(T0));

        var renameOnly = new RansomwareScorer();
        RenameBurst(renameOnly, 40);
        Assert.Equal(RansomwareScorer.PointsRenameBurst, renameOnly.Score(T0));
        Assert.False(renameOnly.ShouldContain(T0));

        var sabotageOnly = new RansomwareScorer();
        sabotageOnly.ObserveProcessStart("vssadmin.exe", T0);
        Assert.Equal(RansomwareScorer.PointsSabotageTool, sabotageOnly.Score(T0));
        Assert.False(sabotageOnly.ShouldContain(T0));
    }

    [Fact]
    public void LegitBulkRename_StaysBelowAlert()
    {
        // A photo renamer: many renames, no churn, no entropy, no notes.
        var scorer = new RansomwareScorer();
        RenameBurst(scorer, 60);
        Assert.True(scorer.Score(T0) < RansomwareScorer.AlertThreshold);
        Assert.False(scorer.ShouldContain(T0));
    }

    [Fact]
    public void CombinedSignals_TriggerIncident()
    {
        var scorer = new RansomwareScorer();
        RenameBurst(scorer, 25, churn: 6);
        for (int i = 0; i < 6; i++)
            scorer.ObserveWrite(@"C:\Users\a\Documents\file" + i + ".txt", 7.9, T0);
        var signals = scorer.ActiveSignals(T0);
        Assert.True(signals.Length >= 3);
        Assert.Equal(75, scorer.Score(T0));
        Assert.True(scorer.ShouldContain(T0));
        Assert.Contains(scorer.AffectedFiles(T0), p => p.EndsWith(".locked"));
    }

    [Fact]
    public void WindowExpiry_DecaysScore()
    {
        var scorer = new RansomwareScorer();
        RenameBurst(scorer, 25, churn: 6);
        Assert.True(scorer.Score(T0) > 0);
        Assert.Equal(0, scorer.Score(T0.AddSeconds(RansomwareScorer.WindowSeconds + 1)));
    }

    [Fact]
    public void BackupDeletion_NeedsThreshold_AndCannotContainAlone()
    {
        var scorer = new RansomwareScorer();
        for (int i = 0; i < RansomwareScorer.BackupDeletionThreshold - 1; i++)
            scorer.ObserveDelete(@"C:\Users\a\backups\day" + i + ".bak", T0);
        Assert.Equal(0, scorer.Score(T0));
        scorer.ObserveDelete(@"C:\Users\a\backups\last.bak", T0);
        Assert.Equal(RansomwareScorer.PointsBackupDeletion, scorer.Score(T0));
        Assert.False(scorer.ShouldContain(T0));
    }

    [Theory]
    [InlineData(@"C:\a\photo.jpg", @"C:\a\photo.jpg.locked", true)]   // appended ransom extension
    [InlineData(@"C:\a\report.docx", @"C:\a\report.docx.enc", true)]  // double extension
    [InlineData(@"C:\a\notes.txt", @"C:\a\notes.locked", true)]       // replaced with ransom extension
    [InlineData(@"C:\a\notes.txt", @"C:\a\notes.md", false)]          // ordinary extension change
    [InlineData(@"C:\a\notes.txt", @"C:\a\renamed.txt", false)]       // plain rename
    public void ExtensionChurn_Detection(string oldPath, string newPath, bool expected)
    {
        Assert.Equal(expected, RansomwareScorer.IsExtensionChurn(oldPath, newPath));
    }

    [Theory]
    [InlineData(@"C:\a\HOW_TO_RECOVER.txt", true)]
    [InlineData(@"C:\a\decrypt_instructions.html", true)]
    [InlineData(@"C:\a\RESTORE_FILES.txt", true)]
    [InlineData(@"C:\a\meeting-notes.txt", false)]
    [InlineData(@"C:\a\recovery-plan.docx", false)]
    public void RansomNoteName_Detection(string path, bool expected)
    {
        Assert.Equal(expected, RansomwareScorer.IsRansomNoteName(path));
    }
}

public class EntropySamplerTests
{
    [Fact]
    public void KnownEntropyValues()
    {
        Assert.Equal(0, EntropySampler.ShannonEntropy(new byte[4096]));
        byte[] text = System.Text.Encoding.UTF8.GetBytes(
            string.Concat(Enumerable.Repeat("the quick brown fox jumps over the lazy dog. ", 200)));
        double textEntropy = EntropySampler.ShannonEntropy(text);
        Assert.InRange(textEntropy, 3.0, 7.0);
        byte[] random = RandomNumberGenerator.GetBytes(32 * 1024);
        Assert.True(EntropySampler.ShannonEntropy(random) > RansomwareScorer.HighEntropyBits,
            "random data must exceed the high-entropy signal threshold");
    }

    [Fact]
    public void SampleFileEntropy_ReadsHeadOnly_AndHandlesMissing()
    {
        using var tmp = new TempDir();
        string randomPath = tmp.Combine("random.bin");
        File.WriteAllBytes(randomPath, RandomNumberGenerator.GetBytes(64 * 1024));
        Assert.True(EntropySampler.SampleFileEntropy(randomPath) > 7.5);
        string textPath = tmp.Combine("text.txt");
        File.WriteAllText(textPath, string.Concat(Enumerable.Repeat("plain text content ", 500)));
        Assert.True(EntropySampler.SampleFileEntropy(textPath) < 7.5);
        Assert.Null(EntropySampler.SampleFileEntropy(tmp.Combine("missing.bin")));
    }
}

public class RansomwareGuardTests
{
    private sealed class GuardRig : IDisposable
    {
        public TempDir Data = new TempDir();
        public EventLog Log;
        public RansomwareGuard Guard;
        public List<string> Quarantined = new List<string>();
        public List<int> Suspended = new List<int>();

        public GuardRig()
        {
            Log = new EventLog(Data.Root);
            Guard = new RansomwareGuard(Data.Root, Log);
            Guard.QuarantineFile = path =>
            {
                Quarantined.Add(path);
                return "quarantined " + path + " (quarantine id test)";
            };
            Guard.SuspendProcess = pid =>
            {
                Suspended.Add(pid);
                return "was SUSPENDED by the ransomware guard (test)";
            };
            Guard.AttributionCandidates = () => Array.Empty<(int, string, string?)>();
            Guard.WatchedFoldersProvider = () => Array.Empty<string>();
        }

        public void FullBurst()
        {
            for (int i = 0; i < 25; i++)
            {
                string oldPath = @"C:\Users\a\Documents\file" + i + ".txt";
                string newPath = i < 6 ? oldPath + ".locked" : @"C:\Users\a\Documents\renamed" + i + ".txt";
                Guard.ObserveRename(oldPath, newPath);
            }
            for (int i = 0; i < 6; i++)
                Guard.ObserveWrite(@"C:\Users\a\Documents\file" + i + ".txt", 7.9);
        }

        public void Dispose() => Data.Dispose();
    }

    [Fact]
    public void Incident_QuarantinesAffectedFiles_AndPersists()
    {
        using var rig = new GuardRig();
        rig.FullBurst();
        Assert.Equal(1, rig.Guard.IncidentCount);
        var incident = Assert.Single(rig.Guard.RecentIncidents(10));
        Assert.Equal("contained", incident.Status);
        Assert.True(incident.Score >= RansomwareScorer.IncidentThreshold);
        Assert.True(incident.Signals.Length >= 2);
        // Every affected file was offered to quarantine; nothing else was touched.
        Assert.Equal(incident.AffectedFiles.OrderBy(p => p), rig.Quarantined.OrderBy(p => p));
        // The incident survives a restart (a fresh guard over the same data dir).
        var reloaded = new RansomwareGuard(rig.Data.Root, rig.Log);
        Assert.Equal(1, reloaded.IncidentCount);
        Assert.Contains("quarantine", incident.RecoveryGuidance, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AlertWithoutIncident_NoContainment()
    {
        using var rig = new GuardRig();
        rig.Guard.ObserveCreate(@"C:\Users\a\Desktop\HOW_TO_RECOVER.txt"); // 30
        for (int i = 0; i < 25; i++)
            rig.Guard.ObserveRename(@"C:\a\f" + i + ".txt", @"C:\a\g" + i + ".txt"); // +25 = 55: alert only
        Assert.Equal(0, rig.Guard.IncidentCount);
        Assert.Empty(rig.Quarantined);
        Assert.Empty(rig.Suspended);
    }

    [Fact]
    public void Cooldown_SuppressesSecondIncident()
    {
        using var rig = new GuardRig();
        rig.FullBurst();
        Assert.Equal(1, rig.Guard.IncidentCount);
        int quarantinedAfterFirst = rig.Quarantined.Count;
        rig.FullBurst(); // immediate second burst: still inside the cooldown
        Assert.Equal(1, rig.Guard.IncidentCount);
        Assert.Equal(quarantinedAfterFirst, rig.Quarantined.Count);
    }

    [Fact]
    public void Attribution_SuspendsSabotageToolProcess()
    {
        using var rig = new GuardRig();
        rig.Guard.AttributionCandidates = () => new[] { (4242, "vssadmin", (string?)@"C:\Windows\System32\vssadmin.exe") };
        rig.FullBurst();
        var incident = Assert.Single(rig.Guard.RecentIncidents(10));
        Assert.Equal(new[] { 4242 }, rig.Suspended.ToArray());
        Assert.Contains("vssadmin", incident.ProcessAttribution);
    }

    [Fact]
    public void Attribution_NoneAvailable_IsRecordedHonestly()
    {
        using var rig = new GuardRig();
        rig.FullBurst();
        var incident = Assert.Single(rig.Guard.RecentIncidents(10));
        Assert.Empty(rig.Suspended);
        Assert.Contains("no process could be attributed", incident.ProcessAttribution);
    }
}

public class RemovableMediaTests
{
    private sealed class FakeProvider : IRemovableVolumeProvider
    {
        public List<RemovableVolumeInfo> Volumes = new List<RemovableVolumeInfo>();
        public RemovableVolumeInfo[] GetReadyVolumes() => Volumes.ToArray();
    }

    private static RemovableVolumeInfo Volume(string root) =>
        new RemovableVolumeInfo { Root = root, Label = "TESTUSB", TotalBytes = 1_000_000 };

    [Fact]
    public void Autorun_BenignMetadataOnly()
    {
        var findings = AutorunInspector.InspectContent("[autorun]\nlabel=Backup Drive\nicon=icon.ico\n");
        Assert.NotEmpty(findings);
        Assert.All(findings, f => Assert.False(f.Suspicious));
    }

    [Fact]
    public void Autorun_OpenDirective_IsSuspicious()
    {
        var findings = AutorunInspector.InspectContent("[autorun]\nopen=setup.exe\nlabel=Drive\n");
        Assert.Contains(findings, f => f.Suspicious && f.Directive == "open");
    }

    [Fact]
    public void Autorun_ShellCommand_IsSuspicious()
    {
        var findings = AutorunInspector.InspectContent("[autorun]\nshell\\open\\command=evil.exe\n");
        Assert.Contains(findings, f => f.Suspicious);
    }

    [Fact]
    public void Arrival_ScansOnConnect_WhenPolicyOn()
    {
        using var tmp = new TempDir();
        var log = new EventLog(tmp.Root);
        var provider = new FakeProvider();
        var monitor = new RemovableMediaMonitor(provider, log);
        int scanCalls = 0;
        monitor.ScanOnConnectEnabled = () => true;
        monitor.OnArrivalScan = (v, findings) => { scanCalls++; return "scan started for " + v.Root + " (scan state: running)"; };
        monitor.Start();
        monitor.PollOnce(); // baseline: nothing connected
        Assert.Empty(monitor.ScanRecords);
        provider.Volumes.Add(Volume(tmp.Combine("usb")));
        monitor.PollOnce(); // arrival
        Assert.Equal(1, scanCalls);
        var record = Assert.Single(monitor.ScanRecords);
        Assert.Equal("started", record.ScanState);
        monitor.PollOnce(); // no duplicate arrival
        Assert.Single(monitor.ScanRecords);
        monitor.Stop();
    }

    [Fact]
    public void Arrival_PolicyOff_RecordsPolicyOff_AndDoesNotScan()
    {
        using var tmp = new TempDir();
        var log = new EventLog(tmp.Root);
        var provider = new FakeProvider();
        var monitor = new RemovableMediaMonitor(provider, log);
        int scanCalls = 0;
        monitor.ScanOnConnectEnabled = () => false;
        monitor.OnArrivalScan = (v, findings) => { scanCalls++; return "scan started"; };
        monitor.Start();
        monitor.PollOnce();
        provider.Volumes.Add(Volume(tmp.Combine("usb")));
        monitor.PollOnce();
        Assert.Equal(0, scanCalls);
        Assert.Equal("policy-off", Assert.Single(monitor.ScanRecords).ScanState);
        monitor.Stop();
    }

    [Fact]
    public void Immunize_CreatesAutorunDirectory()
    {
        using var tmp = new TempDir();
        var log = new EventLog(tmp.Root);
        string root = tmp.Combine("usb") + Path.DirectorySeparatorChar;
        Directory.CreateDirectory(root);
        var provider = new FakeProvider();
        provider.Volumes.Add(Volume(root));
        var monitor = new RemovableMediaMonitor(provider, log);
        var result = monitor.Immunize(root);
        Assert.True(result.Ok, result.Message);
        Assert.True(Directory.Exists(Path.Combine(root, "autorun.inf")));
        var again = monitor.Immunize(root);
        Assert.True(again.Ok);
        Assert.Contains("Already immunized", again.Message);
    }

    [Fact]
    public void Immunize_RefusesWhenAutorunFileExists_AndDeletesNothing()
    {
        using var tmp = new TempDir();
        var log = new EventLog(tmp.Root);
        string root = tmp.Combine("usb") + Path.DirectorySeparatorChar;
        Directory.CreateDirectory(root);
        string autorun = Path.Combine(root, "autorun.inf");
        File.WriteAllText(autorun, "[autorun]\nopen=setup.exe\n");
        var provider = new FakeProvider();
        provider.Volumes.Add(Volume(root));
        var monitor = new RemovableMediaMonitor(provider, log);
        var result = monitor.Immunize(root);
        Assert.False(result.Ok);
        Assert.True(File.Exists(autorun)); // the file was NOT deleted by immunization
        Assert.False(Directory.Exists(autorun));
    }

    [Fact]
    public void Immunize_RejectsRootThatIsNotARemovableVolume()
    {
        using var tmp = new TempDir();
        var log = new EventLog(tmp.Root);
        var monitor = new RemovableMediaMonitor(new FakeProvider(), log);
        var result = monitor.Immunize(tmp.Combine("not-a-volume"));
        Assert.False(result.Ok);
    }
}

public class SelfProtectionTests
{
    private sealed class Rig : IDisposable
    {
        public TempDir Root = new TempDir();
        public string DataDir;
        public string ServiceDir;

        public Rig()
        {
            DataDir = Root.Combine("data");
            ServiceDir = Root.Combine("app", "service");
            Directory.CreateDirectory(Path.Combine(DataDir, "definitions"));
            Directory.CreateDirectory(Path.Combine(ServiceDir, "engine"));
            Directory.CreateDirectory(Root.Combine("app"));
            File.WriteAllText(Path.Combine(ServiceDir, "NovaCleanService.exe"), "service-exe-v1");
            File.WriteAllText(Path.Combine(ServiceDir, "NovaCleanService.dll"), "service-dll-v1");
            File.WriteAllText(Path.Combine(ServiceDir, "NovaClean.Ipc.dll"), "ipc-dll-v1");
            File.WriteAllText(Path.Combine(ServiceDir, "engine", "nova-clean-engine.exe"), "engine-v1");
            File.WriteAllText(Path.Combine(Root.Combine("app"), "NovaClean.exe"), "desktop-exe-v1");
            File.WriteAllText(Path.Combine(Root.Combine("app"), "NovaClean.dll"), "desktop-dll-v1");
            File.WriteAllText(Path.Combine(DataDir, "definitions", "defs.db"), "defs-v1");
            // The state-integrity key exists in production before
            // self-protection runs (StateStore); create it the same way.
            File.WriteAllBytes(Path.Combine(DataDir, "state-integrity.key"), RandomNumberGenerator.GetBytes(32));
        }

        public SelfProtection New() => new SelfProtection(DataDir, ServiceDir);
        public void Dispose() => Root.Dispose();
    }

    [Fact]
    public void BaselineCreated_ThenVerifiesOk()
    {
        using var rig = new Rig();
        var first = rig.New();
        first.VerifyAtStartup();
        Assert.Equal("baseline-created", first.Status);
        Assert.Equal(7, first.CheckedCount);
        var second = rig.New();
        second.VerifyAtStartup();
        Assert.Equal("ok", second.Status);
        Assert.Empty(second.TamperedEntries);
    }

    [Fact]
    public void TamperedFile_IsDetectedAndNamed()
    {
        using var rig = new Rig();
        rig.New().VerifyAtStartup();
        File.WriteAllText(Path.Combine(rig.ServiceDir, "engine", "nova-clean-engine.exe"), "engine-TAMPERED");
        var check = rig.New();
        check.VerifyAtStartup();
        Assert.Equal("tamper-detected", check.Status);
        Assert.Contains(check.TamperedEntries, e => e.Contains("engine"));
    }

    [Fact]
    public void MissingFile_IsDetected()
    {
        using var rig = new Rig();
        rig.New().VerifyAtStartup();
        File.Delete(Path.Combine(rig.Root.Combine("app"), "NovaClean.dll"));
        var check = rig.New();
        check.VerifyAtStartup();
        Assert.Equal("tamper-detected", check.Status);
        Assert.Contains(check.TamperedEntries, e => e.Contains("desktop-assembly"));
    }

    [Fact]
    public void BaselineItselfTampered_IsDetected_AndNotRecreated()
    {
        using var rig = new Rig();
        rig.New().VerifyAtStartup();
        string baselinePath = Path.Combine(rig.DataDir, "integrity-baseline.json");
        string text = File.ReadAllText(baselinePath);
        // Flip a character inside the first recorded hash: the baseline's
        // own HMAC no longer matches its contents.
        int idx = text.IndexOf("\"sha256\":\"", StringComparison.OrdinalIgnoreCase);
        Assert.True(idx > 0);
        int pos = idx + "\"sha256\":\"".Length;
        char replacement = text[pos] == 'a' ? 'b' : 'a';
        File.WriteAllText(baselinePath, text.Substring(0, pos) + replacement + text.Substring(pos + 1));
        var check = rig.New();
        check.VerifyAtStartup();
        Assert.Equal("tamper-detected", check.Status);
        Assert.Contains(check.TamperedEntries, e => e.Contains("HMAC"));
        // Still tamper-detected on the next start: NOT silently recreated.
        var again = rig.New();
        again.VerifyAtStartup();
        Assert.Equal("tamper-detected", again.Status);
    }
}

public class ProcessWatchDiffTests
{
    [Fact]
    public void DiffNew_DetectsNewProcesses_AndPidReuse()
    {
        var t0 = DateTime.UtcNow;
        var before = new Dictionary<int, DateTime> { { 100, t0 }, { 200, t0 } };
        var after = new Dictionary<int, DateTime>
        {
            { 100, t0 },                 // unchanged
            { 200, t0.AddSeconds(30) },  // pid REUSED by a new process
            { 300, t0.AddSeconds(5) }    // brand new pid
        };
        var fresh = ProcessWatch.DiffNew(before, after);
        Assert.Equal(new[] { 200, 300 }, fresh.OrderBy(p => p).ToArray());
    }

    [Fact]
    public void DiffNew_NoChanges_IsEmpty()
    {
        var t0 = DateTime.UtcNow;
        var map = new Dictionary<int, DateTime> { { 1, t0 }, { 2, t0 } };
        Assert.Empty(ProcessWatch.DiffNew(map, new Dictionary<int, DateTime>(map)));
    }
}

public class PersistenceWatchTests
{
    [Fact]
    public void Diff_ReportsAddChangeRemove()
    {
        var before = new Dictionary<string, string>
        {
            { @"HKLM\Run :: A", "a.exe" },
            { @"HKLM\Run :: B", "b.exe" },
            { @"HKLM\Run :: C", "c.exe" }
        };
        var after = new Dictionary<string, string>
        {
            { @"HKLM\Run :: A", "a.exe" },       // unchanged
            { @"HKLM\Run :: B", "b2.exe" },      // changed
            { @"HKLM\Run :: D", "d.exe" }        // added (C removed)
        };
        var changes = PersistenceWatch.Diff(before, after);
        Assert.Equal(3, changes.Length);
        Assert.Contains(changes, c => c.Location.EndsWith("B") && c.OldValue == "b.exe" && c.NewValue == "b2.exe");
        Assert.Contains(changes, c => c.Location.EndsWith("C") && c.NewValue == null);
        Assert.Contains(changes, c => c.Location.EndsWith("D") && c.OldValue == null);
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\App\\app.exe\" /silent", @"C:\Program Files\App\app.exe")]
    [InlineData("C:\\Tools\\run.exe --flag", @"C:\Tools\run.exe")]
    [InlineData("bare-name.exe /x", null)] // not an absolute path: reported, not guessed
    public void ExtractTargetPath_Cases(string command, string? expected)
    {
        Assert.Equal(expected, PersistenceWatch.ExtractTargetPath(command));
    }
}

public class MonitorReconciliationTests
{
    [Fact]
    public void FilePlantedWhileStopped_IsRecoveredLateAndQuarantinedAfterRestart()
    {
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        string watched = tmp.Combine("watched");
        Directory.CreateDirectory(dataDir);
        Directory.CreateDirectory(watched);
        var log = new EventLog(dataDir);
        var quarantine = new QuarantineStore(dataDir);
        var state = new StateStore(dataDir);
        var engine = new FakeEngineBridge((path, ct) => new EngineBridge.FileVerdict
        {
            Verdict = path.Contains("planted") ? "malicious" : "clean",
            Name = path.Contains("planted") ? "Test.Planted" : ""
        });

        // First run: start + stop, which writes the last-stop marker.
        var first = new UserModeMonitor(log, state, engine, quarantine, new[] { watched });
        first.Start();
        first.Stop();

        // Planted while the service was stopped: no watcher can have seen it.
        string planted = Path.Combine(watched, "planted-evil.bin");
        File.WriteAllText(planted, "harmless test content; the fake engine calls it malicious");

        // Restart: the start-up reconciliation sweep must find it, mark it
        // recovered late, scan it and quarantine it.
        var second = new UserModeMonitor(log, state, engine, quarantine, new[] { watched });
        second.Start();
        try
        {
            // v0.9.1 robustness fix (test only, assertion unchanged):
            // the proof is that the planted file IS recovered late and
            // quarantined — not the stopwatch. The original 20 s
            // deadline flaked twice under shared-runner load (test
            // workflow at the v0.9.1 additions head, and the v0.9.1
            // release job's own test step, both 296/297 with this test
            // the only failure) while the suite grew heavier. 90 s of
            // headroom keeps the same proof without the coin flip.
            var deadline = DateTime.UtcNow.AddSeconds(90);
            while (DateTime.UtcNow < deadline && quarantine.Count == 0)
                Thread.Sleep(250);
            Assert.Equal(1, quarantine.Count);
            Assert.True(second.ReconciledCount >= 1,
                "the planted file must be counted as recovered late, got " + second.ReconciledCount);
            Assert.False(File.Exists(planted)); // quarantined = moved, with a verified stored copy
        }
        finally { second.Stop(); }
    }
}

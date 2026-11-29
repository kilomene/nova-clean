using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Phase 4 §2: ransomware BEHAVIOUR detection with multi-signal scoring.
///
/// The scorer is a pure, deterministic state machine over a 60-second
/// sliding window. It consumes behavioural observations from the layered
/// monitor (file renames, writes with sampled entropy, deletions, creates,
/// process starts) and derives SIGNALS, each worth a documented number of
/// points:
///
///   rename burst        ≥20 renames in the window                    25
///   write burst         ≥40 writes in the window                     20
///   extension churn     ≥5 renames that change/append an extension   25
///   high-entropy writes ≥5 writes with sampled entropy ≥ 7.5 bits    25
///   ransom-note file    ≥1 created file matching note patterns       30
///   backup deletion     ≥5 deleted files with backup extensions      20
///   sabotage tool       ≥1 start of vssadmin/bcdedit/wbadmin/wmic    20
///
/// ALERT at score ≥ 40 (event log only). INCIDENT (containment) at
/// score ≥ 70 with at least TWO distinct signals active. The strongest
/// single signal is worth 30, so NO single signal — and no pair of the
/// two weakest — can ever trigger containment: a legitimate bulk
/// operation (a photo renamer, a backup job) produces at most one or two
/// of these patterns, never the combination. Containment is reversible
/// isolation only: affected files are QUARANTINED (hash-verified,
/// restorable), an attributable process may be SUSPENDED (never killed),
/// and NOTHING is ever deleted by the guard.
/// </summary>
public sealed class RansomwareScorer
{
    public const int WindowSeconds = 60;
    public const int AlertThreshold = 40;
    public const int IncidentThreshold = 70;

    public const int RenameBurstThreshold = 20;
    public const int WriteBurstThreshold = 40;
    public const int ExtensionChurnThreshold = 5;
    public const int HighEntropyThreshold = 5;
    public const double HighEntropyBits = 7.5;
    public const int BackupDeletionThreshold = 5;

    public const int PointsRenameBurst = 25;
    public const int PointsWriteBurst = 20;
    public const int PointsExtensionChurn = 25;
    public const int PointsHighEntropy = 25;
    public const int PointsRansomNote = 30;
    public const int PointsBackupDeletion = 20;
    public const int PointsSabotageTool = 20;

    /// <summary>Extensions ransomware commonly appends or renames to.</summary>
    private static readonly HashSet<string> ChurnExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".locked", ".encrypted", ".enc", ".crypto", ".crypt", ".crypted",
        ".locky", ".zepto", ".cerber", ".aesir", ".thor", ".zzzzz",
        ".wallet", ".onion", ".wncry", ".wcry", ".ransom", ".pay", ".dev"
    };

    /// <summary>Extensions whose mass deletion suggests backup destruction.</summary>
    private static readonly HashSet<string> BackupExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".bak", ".backup", ".vhd", ".vhdx", ".vmdk", ".iso", ".tib", ".gho", ".bkp", ".old"
    };

    /// <summary>File-name fragments typical of ransom notes.</summary>
    private static readonly string[] RansomNoteFragments =
    {
        "decrypt", "recover_files", "recover-files", "ransom", "how_to_recover",
        "how-to-recover", "restore_files", "restore-files", "files_encrypted",
        "read_me", "readme_for_decrypt", "unlock_files", "payment_instructions"
    };

    /// <summary>Tools abused to destroy shadow copies / backups (observed by process NAME only).</summary>
    public static readonly HashSet<string> SabotageToolNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "vssadmin", "vssadmin.exe", "bcdedit", "bcdedit.exe",
        "wbadmin", "wbadmin.exe", "wmic", "wmic.exe"
    };

    private sealed class TimedPath { public DateTimeOffset At; public string Path = ""; }

    private readonly List<TimedPath> _renames = new List<TimedPath>();
    private readonly List<DateTimeOffset> _writes = new List<DateTimeOffset>();
    private readonly List<TimedPath> _churns = new List<TimedPath>();
    private readonly List<TimedPath> _highEntropy = new List<TimedPath>();
    private readonly List<TimedPath> _notes = new List<TimedPath>();
    private readonly List<DateTimeOffset> _backupDeletions = new List<DateTimeOffset>();
    private readonly List<DateTimeOffset> _sabotage = new List<DateTimeOffset>();
    private readonly HashSet<string> _affected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _signalsNoticed = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>A rename of <paramref name="newPath"/> (from <paramref name="oldPath"/> when known).</summary>
    public void ObserveRename(string? oldPath, string newPath, DateTimeOffset at)
    {
        Prune(at);
        _renames.Add(new TimedPath { At = at, Path = newPath });
        _affected.Add(newPath);
        if (oldPath != null && IsExtensionChurn(oldPath, newPath))
            _churns.Add(new TimedPath { At = at, Path = newPath });
    }

    /// <summary>A create/modify of <paramref name="path"/>; <paramref name="entropyBits"/>
    /// is the sampled Shannon entropy of the file's head, or null when not sampled.</summary>
    public void ObserveWrite(string path, double? entropyBits, DateTimeOffset at)
    {
        Prune(at);
        _writes.Add(at);
        if (entropyBits.HasValue && entropyBits.Value >= HighEntropyBits)
        {
            _highEntropy.Add(new TimedPath { At = at, Path = path });
            _affected.Add(path);
        }
    }

    /// <summary>A file creation; ransom-note artefacts are recognised by name.</summary>
    public void ObserveCreate(string path, DateTimeOffset at)
    {
        Prune(at);
        if (IsRansomNoteName(path))
            _notes.Add(new TimedPath { At = at, Path = path });
    }

    /// <summary>A deletion; backup-extension deletions are a sabotage signal.</summary>
    public void ObserveDelete(string path, DateTimeOffset at)
    {
        Prune(at);
        if (BackupExtensions.Contains(Path.GetExtension(path)))
            _backupDeletions.Add(at);
    }

    /// <summary>A process start, by executable name (no command line is read).</summary>
    public void ObserveProcessStart(string processName, DateTimeOffset at)
    {
        Prune(at);
        if (SabotageToolNames.Contains(processName) || SabotageToolNames.Contains(Path.GetFileName(processName)))
            _sabotage.Add(at);
    }

    /// <summary>True when a rename changes the extension to a known ransom
    /// extension, appends a second extension, or replaces a document
    /// extension with a non-document one in a suspicious way.</summary>
    public static bool IsExtensionChurn(string oldPath, string newPath)
    {
        string oldExt = Path.GetExtension(oldPath);
        string newExt = Path.GetExtension(newPath);
        if (ChurnExtensions.Contains(newExt) && !string.Equals(oldExt, newExt, StringComparison.OrdinalIgnoreCase))
            return true;
        // Double extension: photo.jpg.locked, report.docx.enc — the new
        // name keeps the old extension as an inner extension.
        string inner = Path.GetExtension(Path.GetFileNameWithoutExtension(newPath));
        if (inner.Length > 0 && string.Equals(inner, oldExt, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(oldExt, newExt, StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    /// <summary>True when a created file's name matches ransom-note patterns.</summary>
    public static bool IsRansomNoteName(string path)
    {
        string name = Path.GetFileName(path).ToLowerInvariant();
        foreach (string fragment in RansomNoteFragments)
            if (name.Contains(fragment)) return true;
        return false;
    }

    /// <summary>The signals active at <paramref name="now"/>, as (name, points) pairs.</summary>
    public (string Name, int Points)[] ActiveSignals(DateTimeOffset now)
    {
        Prune(now);
        var signals = new List<(string, int)>();
        if (_renames.Count >= RenameBurstThreshold) signals.Add(("rename-burst", PointsRenameBurst));
        if (_writes.Count >= WriteBurstThreshold) signals.Add(("write-burst", PointsWriteBurst));
        if (_churns.Count >= ExtensionChurnThreshold) signals.Add(("extension-churn", PointsExtensionChurn));
        if (_highEntropy.Count >= HighEntropyThreshold) signals.Add(("high-entropy-writes", PointsHighEntropy));
        if (_notes.Count >= 1) signals.Add(("ransom-note", PointsRansomNote));
        if (_backupDeletions.Count >= BackupDeletionThreshold) signals.Add(("backup-deletion", PointsBackupDeletion));
        if (_sabotage.Count >= 1) signals.Add(("sabotage-tool", PointsSabotageTool));
        return signals.ToArray();
    }

    /// <summary>Signals that became active since the last call (for one-time notices).</summary>
    public string[] NewlyActiveSignals(DateTimeOffset now)
    {
        var nowActive = ActiveSignals(now).Select(s => s.Name).ToArray();
        var fresh = nowActive.Where(n => !_signalsNoticed.Contains(n)).ToArray();
        foreach (string n in nowActive) _signalsNoticed.Add(n);
        // Forget signals that are no longer active so a later re-activation notices again.
        _signalsNoticed.RemoveWhere(n => !nowActive.Contains(n));
        return fresh;
    }

    /// <summary>Current window score at <paramref name="now"/>.</summary>
    public int Score(DateTimeOffset now) => ActiveSignals(now).Sum(s => s.Points);

    /// <summary>Containment requires the incident score AND at least two distinct signals.</summary>
    public bool ShouldContain(DateTimeOffset now)
    {
        var signals = ActiveSignals(now);
        return signals.Sum(s => s.Points) >= IncidentThreshold && signals.Length >= 2;
    }

    /// <summary>Files involved in churn / high-entropy observations inside the window (bounded).</summary>
    public string[] AffectedFiles(DateTimeOffset now)
    {
        Prune(now);
        return _affected.Take(200).ToArray();
    }

    private void Prune(DateTimeOffset now)
    {
        DateTimeOffset cutoff = now.AddSeconds(-WindowSeconds);
        _renames.RemoveAll(t => t.At < cutoff);
        _writes.RemoveAll(t => t < cutoff);
        _churns.RemoveAll(t => t.At < cutoff);
        _highEntropy.RemoveAll(t => t.At < cutoff);
        _notes.RemoveAll(t => t.At < cutoff);
        _backupDeletions.RemoveAll(t => t < cutoff);
        _sabotage.RemoveAll(t => t < cutoff);
        // The affected set is exactly the paths of the surviving timed
        // observations (rename targets, churns, high-entropy writes,
        // notes) — rebuilt on every prune so it can never go stale.
        _affected.Clear();
        foreach (var t in _renames) _affected.Add(t.Path);
        foreach (var t in _churns) _affected.Add(t.Path);
        foreach (var t in _highEntropy) _affected.Add(t.Path);
        foreach (var t in _notes) _affected.Add(t.Path);
    }
}

/// <summary>Shannon entropy sampling for the guard's high-entropy signal.</summary>
public static class EntropySampler
{
    /// <summary>Shannon entropy in bits/byte of a sample (0 for empty).</summary>
    public static double ShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (byte b in data) counts[b]++;
        double entropy = 0;
        foreach (int c in counts)
        {
            if (c == 0) continue;
            double p = (double)c / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    /// <summary>Reads at most <paramref name="maxBytes"/> from the head of a
    /// file and returns its entropy, or null when the file cannot be read
    /// (locked, vanished). Never throws.</summary>
    public static double? SampleFileEntropy(string path, int maxBytes = 32 * 1024)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            int wanted = (int)Math.Min(maxBytes, Math.Max(0, fs.Length));
            if (wanted == 0) return null;
            byte[] buffer = new byte[wanted];
            int read = 0;
            while (read < wanted)
            {
                int n = fs.Read(buffer, read, wanted - read);
                if (n <= 0) break;
                read += n;
            }
            if (read == 0) return null;
            return ShannonEntropy(buffer.AsSpan(0, read));
        }
        catch (Exception) { return null; }
    }
}

/// <summary>
/// The runtime ransomware guard: wraps the scorer, persists incident
/// records (JSONL in the data dir), raises event-log alerts, and executes
/// CONTAINMENT for incident-level assessments. Containment is delegated
/// (quarantine + process suspension) so it is fully testable and so the
/// guard itself never touches a file except its own incident log.
/// A 120-second cooldown after an incident prevents containment storms;
/// observations during cooldown still score and alert.
/// </summary>
public sealed class RansomwareGuard
{
    public const int CooldownSeconds = 120;
    public const string RecoveryGuidanceText =
        "Recovery: the affected files were moved to quarantine (reversible, hash-verified) — review them on the Quarantine screen and restore any that are legitimate. " +
        "If this was real ransomware: disconnect the PC from the network, do not pay any ransom, restore documents from a backup that was not connected during the incident, " +
        "and run a Full Scan before reconnecting. If this was a legitimate bulk operation (photo renamer, backup tool), restore the files from quarantine and add the tool's folder to exclusions.";

    private readonly object _lock = new object();
    private readonly RansomwareScorer _scorer = new RansomwareScorer();
    private readonly string _incidentsPath;
    private readonly EventLog _log;
    private readonly List<IncidentDto> _incidents = new List<IncidentDto>();
    private DateTimeOffset _cooldownUntil = DateTimeOffset.MinValue;
    private bool _alertActive;

    /// <summary>Quarantines one file; returns a human-readable outcome. Set by ServiceCore.</summary>
    public Func<string, string>? QuarantineFile { get; set; }

    /// <summary>Suspends one process by pid; returns a human-readable outcome. Set by ServiceCore.</summary>
    public Func<int, string>? SuspendProcess { get; set; }

    /// <summary>Candidate processes for attribution: (pid, name, exe path). Set by ServiceCore (ProcessWatch).</summary>
    public Func<IReadOnlyList<(int Pid, string Name, string? ExePath)>>? AttributionCandidates { get; set; }

    /// <summary>Folders considered "watched" for attribution (a process whose exe lives under one is attributable).</summary>
    public Func<string[]>? WatchedFoldersProvider { get; set; }

    public RansomwareGuard(string dataDir, EventLog log)
    {
        _log = log;
        Directory.CreateDirectory(dataDir);
        _incidentsPath = Path.Combine(dataDir, "protection-incidents.jsonl");
        LoadIncidents();
    }

    public int IncidentCount { get { lock (_lock) { return _incidents.Count; } } }
    public DateTimeOffset? LastIncidentUtc { get { lock (_lock) { return _incidents.Count > 0 ? _incidents[_incidents.Count - 1].DetectedAtUtc : null; } } }
    public int CurrentScore { get { lock (_lock) { return _scorer.Score(DateTimeOffset.UtcNow); } } }

    public IncidentDto[] RecentIncidents(int max)
    {
        lock (_lock)
        {
            int take = Math.Min(max, _incidents.Count);
            return _incidents.Skip(_incidents.Count - take).ToArray();
        }
    }

    private void LoadIncidents()
    {
        try
        {
            if (!File.Exists(_incidentsPath)) return;
            foreach (string line in File.ReadLines(_incidentsPath))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var dto = JsonSerializer.Deserialize<IncidentDto>(line, JsonOptions.Default);
                if (dto != null) _incidents.Add(dto);
            }
            if (_incidents.Count > 500) _incidents.RemoveRange(0, _incidents.Count - 500);
        }
        catch (Exception) { /* a damaged incident tail must not stop the service */ }
    }

    // ---- Observation entry points (called by the monitor / process watch) ----

    public void ObserveRename(string? oldPath, string newPath) => Observe(() => _scorer.ObserveRename(oldPath, newPath, DateTimeOffset.UtcNow));
    public void ObserveWrite(string path, double? entropyBits) => Observe(() => _scorer.ObserveWrite(path, entropyBits, DateTimeOffset.UtcNow));
    public void ObserveCreate(string path) => Observe(() => _scorer.ObserveCreate(path, DateTimeOffset.UtcNow));
    public void ObserveDelete(string path) => Observe(() => _scorer.ObserveDelete(path, DateTimeOffset.UtcNow));
    public void ObserveProcessStart(string processName) => Observe(() => _scorer.ObserveProcessStart(processName, DateTimeOffset.UtcNow));

    private void Observe(Action feed)
    {
        IncidentDto? incident = null;
        lock (_lock)
        {
            feed();
            DateTimeOffset now = DateTimeOffset.UtcNow;
            foreach (string fresh in _scorer.NewlyActiveSignals(now))
                _log.Append("guard", "Ransomware guard signal active: " + fresh +
                    " (user-mode behavioural scoring; no action taken on a single signal).");
            int score = _scorer.Score(now);
            if (score >= RansomwareScorer.AlertThreshold && !_alertActive)
            {
                _alertActive = true;
                _log.Append("guard", "Ransomware guard ALERT: behavioural score " + score +
                    " from signals [" + string.Join(", ", _scorer.ActiveSignals(now).Select(s => s.Name)) +
                    "]. Watching closely; containment requires score ≥ " + RansomwareScorer.IncidentThreshold +
                    " with at least two distinct signals.");
            }
            if (score < RansomwareScorer.AlertThreshold) _alertActive = false;
            if (_scorer.ShouldContain(now) && now >= _cooldownUntil)
            {
                _cooldownUntil = now.AddSeconds(CooldownSeconds);
                incident = BuildIncident(now);
            }
        }
        // Containment runs OUTSIDE the scorer lock (quarantine can be slow)
        // but the incident is only persisted once its actions are known.
        if (incident != null) ExecuteContainment(incident);
    }

    private IncidentDto BuildIncident(DateTimeOffset now)
    {
        var signals = _scorer.ActiveSignals(now);
        return new IncidentDto
        {
            Id = Guid.NewGuid().ToString("N"),
            DetectedAtUtc = now,
            Score = signals.Sum(s => s.Points),
            Signals = signals.Select(s => s.Name).ToArray(),
            AffectedFiles = _scorer.AffectedFiles(now),
            ContainmentActions = Array.Empty<string>(),
            ProcessAttribution = "not evaluated",
            Status = "detected",
            RecoveryGuidance = RecoveryGuidanceText
        };
    }

    /// <summary>
    /// Containment: quarantine the affected files (reversible isolation —
    /// never deletion) and suspend ONE attributable process when one can
    /// be identified with reasonable confidence (its executable lives
    /// under a watched folder, or it is a shadow-copy sabotage tool).
    /// Every action's outcome is recorded on the incident.
    /// </summary>
    private void ExecuteContainment(IncidentDto incident)
    {
        var actions = new List<string>();
        int quarantined = 0, failed = 0;
        if (QuarantineFile != null)
        {
            foreach (string path in incident.AffectedFiles)
            {
                try
                {
                    string outcome = QuarantineFile(path);
                    actions.Add(outcome);
                    if (outcome.StartsWith("quarantined", StringComparison.OrdinalIgnoreCase)) quarantined++;
                    else failed++;
                }
                catch (Exception ex)
                {
                    actions.Add("quarantine failed for " + path + ": " + ex.Message);
                    failed++;
                }
            }
        }
        else
        {
            actions.Add("no quarantine delegate configured; no files were isolated");
        }

        string attribution = "no process could be attributed with confidence; no process was suspended";
        if (AttributionCandidates != null && SuspendProcess != null)
        {
            string[] watched = WatchedFoldersProvider?.Invoke() ?? Array.Empty<string>();
            foreach (var (pid, name, exePath) in AttributionCandidates())
            {
                bool sabotage = RansomwareScorer.SabotageToolNames.Contains(name);
                // Location attribution is deliberately narrow: ransomware
                // runs from USER-WRITABLE locations. A process running from
                // Program Files or the Windows directory (which require
                // admin rights to write) is never attributed by location —
                // that also means the guard can never suspend the product's
                // own desktop app or a system tool by location alone.
                bool underWatched = exePath != null
                    && !IsSystemInstallLocation(exePath)
                    && watched.Any(w =>
                        exePath.StartsWith(w.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                            StringComparison.OrdinalIgnoreCase));
                if (!sabotage && !underWatched) continue;
                try
                {
                    string outcome = SuspendProcess(pid);
                    attribution = "process " + name + " (pid " + pid + ") " + outcome +
                        (sabotage ? " — shadow-copy/backup sabotage tool" : " — executable inside a watched folder");
                    actions.Add(attribution);
                }
                catch (Exception ex)
                {
                    attribution = "process " + name + " (pid " + pid + ") could not be suspended: " + ex.Message;
                    actions.Add(attribution);
                }
                break; // suspend at most one process per incident — the least surprising containment
            }
        }

        incident.ContainmentActions = actions.ToArray();
        incident.ProcessAttribution = attribution;
        incident.Status = quarantined > 0 ? "contained" : "detected";
        lock (_lock)
        {
            _incidents.Add(incident);
            if (_incidents.Count > 500) _incidents.RemoveRange(0, _incidents.Count - 500);
            try { File.AppendAllText(_incidentsPath, JsonSerializer.Serialize(incident, JsonOptions.Default) + "\n"); }
            catch (Exception) { /* the in-memory record + event log still carry it */ }
        }
        _log.Append("guard", "Ransomware guard INCIDENT " + incident.Id + ": score " + incident.Score +
            ", signals [" + string.Join(", ", incident.Signals) + "]. Containment: " + quarantined +
            " file(s) quarantined (reversible), " + failed + " failed. " + attribution +
            ". NOTHING was deleted. See the Protection screen for the incident record and recovery guidance.");
    }

    /// <summary>True for the admin-writable system install locations
    /// (Program Files, Program Files (x86), the Windows directory).</summary>
    internal static bool IsSystemInstallLocation(string path)
    {
        string[] roots =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        };
        foreach (string root in roots)
        {
            if (root.Length == 0) continue;
            if (path.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}

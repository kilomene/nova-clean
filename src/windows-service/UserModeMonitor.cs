using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// USER-MODE LAYERED real-time monitoring (Phase 4). Layers:
///   1. FileSystemWatcher observation of REAL user profiles' Desktop,
///      Documents, Downloads, Startup and Temp folders (enumerated from
///      the registry ProfileList — P1-003 — never the LocalSystem service
///      profile) PLUS machine-wide locations: the common Startup folder
///      and both Program Files trees (installation locations).
///   2. Process-start observation (ProcessWatch) — executables of new
///      processes are scanned on sight; sabotage-tool starts feed the
///      ransomware guard.
///   3. Persistence watch (PersistenceWatch) — Run/RunOnce registry keys
///      are polled and diffed; changes are reported and their targets
///      scanned on sight.
///   4. Reconciliation — periodic sweeps (every 5 minutes), sweeps after
///      watcher errors, and a start-up sweep for the service-downtime
///      gap; files found this way are processed as RECOVERED LATE and
///      counted, never silently absorbed.
/// It is NOT a kernel minifilter, NOT a driver, and it cannot intercept
/// or block file operations before they happen — UI strings, docs and
/// health responses must always label it "user-mode".
///
/// Pipeline: watcher callbacks push raw events into a bounded queue (512,
/// drop-oldest with a counter) so a burst can never grow memory without limit;
/// a worker thread debounces/dedups by path over 500 ms, retries reads on
/// locked files, appends surviving events to the JSONL event log, feeds
/// the multi-signal ransomware guard (Phase 4 §2), and scans surviving
/// files on sight through the persistent engine path.
///
/// Robustness (P1-020 + Phase 4): a watcher Error (e.g. internal-buffer
/// overflow) is COUNTED as an overflow event, recreates the watchers AND
/// runs a bounded reconciliation sweep against the in-memory last-seen
/// index, so events lost in the overflow are still scanned. On start,
/// changes made while the service was stopped are reconciled against
/// the last-stop marker the monitor writes on Stop
/// (&lt;dataDir&gt;\monitor-state.json — timestamp + cumulative counters).
/// </summary>
public sealed class UserModeMonitor : IDisposable
{
    private const int QueueCapacity = 512;
    private const int DebounceMs = 500;
    private const int SweepFileCap = 500;             // reconciliation sweep bound (P1-020)
    private const int PeriodicSweepMinutes = 5;
    private const int PersistencePollSeconds = 60;

    private readonly EventLog _log;
    private readonly StateStore _state;
    private readonly EngineBridge _engine;
    private readonly QuarantineStore _quarantine;
    private readonly string[]? _folderOverride;
    private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
    private readonly Queue<MonitorEvent> _queue = new Queue<MonitorEvent>();
    private readonly object _queueLock = new object();
    private readonly Dictionary<string, DateTime> _lastSeenByPath = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
    private Thread? _worker;
    private volatile bool _running;
    private long _dropped;
    private long _overflow;
    private long _reconciled;
    private DateTimeOffset? _lastSweepUtc;
    private DateTimeOffset _lastStopUtc; // the marker as loaded at start; only Stop() advances it
    private Timer? _sweepTimer;
    private Timer? _persistenceTimer;
    private Dictionary<string, string>? _persistenceSnapshot;

    /// <summary>The multi-signal ransomware guard fed by this monitor (Phase 4 §2). Set by ServiceCore.</summary>
    public RansomwareGuard? Guard { get; set; }

    // Reconciliation index: path -> (length, lastWriteUtc), built at start
    // and maintained as events are processed (P1-020).
    private readonly Dictionary<string, (long Length, DateTime LastWriteUtc)> _index =
        new Dictionary<string, (long, DateTime)>(StringComparer.OrdinalIgnoreCase);
    private readonly object _indexLock = new object();

    private sealed class MonitorEvent
    {
        public string Kind = ""; // created | changed | renamed | deleted
        public string Path = "";
        public string? OldPath; // renames only
        public bool RecoveredLate; // found by a reconciliation sweep, not live watching
        public DateTime At = DateTime.UtcNow;
    }

    private sealed class MonitorStateFile
    {
        public DateTimeOffset LastStopUtc { get; set; }
        public long DroppedEvents { get; set; }
        public long OverflowEvents { get; set; }
        public long ReconciledEvents { get; set; }
    }

    public UserModeMonitor(EventLog log, StateStore state, EngineBridge engine, QuarantineStore quarantine)
        : this(log, state, engine, quarantine, null)
    {
    }

    /// <summary>Test seam: an explicit watched-folder set replaces profile +
    /// machine enumeration (the production constructor passes null).</summary>
    internal UserModeMonitor(EventLog log, StateStore state, EngineBridge engine, QuarantineStore quarantine,
        string[]? folderOverride)
    {
        _log = log;
        _state = state;
        _engine = engine;
        _quarantine = quarantine;
        _folderOverride = folderOverride;
    }

    public bool Running => _running;
    public long DroppedCount => Interlocked.Read(ref _dropped);
    /// <summary>Watcher error/overflow events (each triggered a reconciliation sweep).</summary>
    public long OverflowCount => Interlocked.Read(ref _overflow);
    /// <summary>Files recovered late by reconciliation sweeps and processed after the fact.</summary>
    public long ReconciledCount => Interlocked.Read(ref _reconciled);
    /// <summary>When the last reconciliation sweep ran.</summary>
    public DateTimeOffset? LastSweepUtc => _lastSweepUtc;
    public string[] WatchedFolders { get; private set; } = Array.Empty<string>();

    /// <summary>The watched set, per real user profile (P1-003).</summary>
    public UserProfileFolders[] WatchedProfiles { get; private set; } = Array.Empty<UserProfileFolders>();

    /// <summary>
    /// Monitor health state: "running" only when actually watching at least
    /// one folder; "degraded" when running but the watched set is EMPTY
    /// (P1-003 — an empty watched set must never present as fine);
    /// "stopped" when not running.
    /// </summary>
    public string State
    {
        get
        {
            if (!_running) return "stopped";
            return WatchedFolders.Length == 0 ? "degraded" : "running";
        }
    }

    /// <summary>All watched folders across all real user profiles.</summary>
    public static string[] DefaultFolders()
    {
        return UserProfiles.AllKnownFolders();
    }

    /// <summary>
    /// Machine-wide watched locations (Phase 4 §1): the common Startup
    /// folder and both Program Files trees (application installation
    /// locations). These are machine paths, identical for every user —
    /// resolving them in the service process is correct, unlike profile
    /// folders (P1-003).
    /// </summary>
    public static string[] MachineFolders()
    {
        var folders = new List<string>();
        try
        {
            string commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
            if (!string.IsNullOrEmpty(commonStartup) && Directory.Exists(commonStartup)) folders.Add(commonStartup);
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!string.IsNullOrEmpty(programFiles) && Directory.Exists(programFiles)) folders.Add(programFiles);
            string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            if (!string.IsNullOrEmpty(programFilesX86) && Directory.Exists(programFilesX86)
                && !programFilesX86.Equals(programFiles, StringComparison.OrdinalIgnoreCase)) folders.Add(programFilesX86);
        }
        catch (Exception) { }
        return folders.ToArray();
    }

    private string MonitorStatePath => Path.Combine(_quarantine.DataDir, "monitor-state.json");

    public void Start()
    {
        if (_running) return;
        LoadCounters();
        if (_folderOverride != null)
        {
            WatchedProfiles = Array.Empty<UserProfileFolders>();
            WatchedFolders = _folderOverride;
        }
        else
        {
            WatchedProfiles = UserProfiles.Enumerate();
            WatchedFolders = WatchedProfiles.SelectMany(p => p.Folders)
                .Concat(MachineFolders())
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }
        CreateWatchers();
        _running = true;
        _worker = new Thread(WorkLoop) { IsBackground = true, Name = "NovaCleanUserModeMonitor" };
        _worker.Start();
        if (WatchedFolders.Length == 0)
        {
            _log.Append("monitor", "User-mode monitoring DEGRADED: no real user profile folders could be watched " +
                "(profile enumeration found none). Monitoring is running but observing nothing.");
        }
        else
        {
            _log.Append("monitor", "User-mode layered monitoring started (FileSystemWatcher + process-start observation + persistence watch; not kernel interception). Watched: " +
                string.Join("; ", WatchedFolders));
        }
        // Build the reconciliation index, then reconcile anything that
        // changed while the service was stopped (P1-020).
        BuildIndex();
        ReconcileSinceLastStop();
        // Phase 4: periodic reconciliation + persistence polling. The
        // persistence baseline is taken NOW so pre-existing Run entries
        // are not reported as changes.
        _persistenceSnapshot = PersistenceWatch.Snapshot();
        _sweepTimer = new Timer(_ => PeriodicSweep(), null,
            TimeSpan.FromMinutes(PeriodicSweepMinutes), TimeSpan.FromMinutes(PeriodicSweepMinutes));
        _persistenceTimer = new Timer(_ => PollPersistence(), null,
            TimeSpan.FromSeconds(PersistencePollSeconds), TimeSpan.FromSeconds(PersistencePollSeconds));
    }

    private void PeriodicSweep()
    {
        if (!_running) return;
        try { RunReconciliationSweep("periodic"); }
        catch (Exception ex) { _log.Append("monitor", "Periodic reconciliation sweep failed: " + ex.Message); }
    }

    /// <summary>
    /// Persistence layer poll: diff the Run/RunOnce snapshot; additions
    /// and changes are reported and their target executables scanned on
    /// sight. REPORT-ONLY — the registry is never edited and a target is
    /// never quarantined by this layer (see PersistenceWatch).
    /// </summary>
    private void PollPersistence()
    {
        if (!_running) return;
        try
        {
            var current = PersistenceWatch.Snapshot();
            var before = _persistenceSnapshot;
            _persistenceSnapshot = current;
            if (before == null) return;
            foreach (var change in PersistenceWatch.Diff(before, current))
            {
                if (change.NewValue == null)
                {
                    _log.Append("monitor", "Persistence entry REMOVED: " + change.Location + " (was: " + change.OldValue + ").");
                    continue;
                }
                _log.Append("monitor", "Persistence entry " + (change.OldValue == null ? "ADDED" : "CHANGED") +
                    ": " + change.Location + " -> " + change.NewValue + ".");
                if (change.TargetPath != null && _engine.Available && File.Exists(change.TargetPath))
                {
                    try
                    {
                        var verdict = _engine.ScanFile(change.TargetPath);
                        if (verdict.Verdict == "malicious")
                        {
                            _log.Append("detection", "Persistence target is MALICIOUS (" + verdict.Name +
                                ") — reported only; removing persistence entries is a remediation decision, not a watcher action.", change.TargetPath);
                        }
                    }
                    catch (Exception ex)
                    {
                        _log.Append("monitor", "Persistence target scan failed: " + ex.Message, change.TargetPath);
                    }
                }
            }
        }
        catch (Exception) { /* a failed poll retries next interval; it must never kill the monitor */ }
    }

    private void CreateWatchers()
    {
        foreach (string folder in WatchedFolders)
        {
            var w = new FileSystemWatcher(folder)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = 65536
            };
            w.Created += delegate (object s, FileSystemEventArgs e) { Enqueue("created", e.FullPath); };
            w.Changed += delegate (object s, FileSystemEventArgs e) { Enqueue("changed", e.FullPath); };
            w.Renamed += delegate (object s, RenamedEventArgs e) { Enqueue("renamed", e.FullPath, e.OldFullPath); };
            w.Deleted += delegate (object s, FileSystemEventArgs e) { Enqueue("deleted", e.FullPath); };
            w.Error += delegate (object s, ErrorEventArgs e) { OnWatcherError(e); };
            w.EnableRaisingEvents = true;
            _watchers.Add(w);
        }
    }

    private void DisposeWatchers()
    {
        foreach (var w in _watchers) { try { w.EnableRaisingEvents = false; w.Dispose(); } catch (Exception) { } }
        _watchers.Clear();
    }

    /// <summary>
    /// Watcher failure (buffer overflow etc.): the events lost are NOT
    /// silently dropped — watchers are recreated and a bounded
    /// reconciliation sweep scans whatever changed since the index (P1-020).
    /// </summary>
    private void OnWatcherError(ErrorEventArgs e)
    {
        // Phase 4: an overflow/error means live events were LOST. That is
        // counted (health.monitor.overflowEventCount), never silent; the
        // reconciliation sweep below is what recovers the lost files.
        Interlocked.Increment(ref _overflow);
        _log.Append("monitor", "User-mode monitor watcher error (overflow #" + OverflowCount + "): " + e.GetException().Message +
            " — events may have been lost; recreating watchers and running a reconciliation sweep to recover them.");
        try
        {
            DisposeWatchers();
            if (_running) CreateWatchers();
        }
        catch (Exception ex)
        {
            _log.Append("monitor", "Watcher recreation failed: " + ex.Message);
        }
        RunReconciliationSweep("watcher-error");
    }

    public void Stop()
    {
        _running = false;
        try { _sweepTimer?.Dispose(); } catch (Exception) { }
        try { _persistenceTimer?.Dispose(); } catch (Exception) { }
        _sweepTimer = null;
        _persistenceTimer = null;
        DisposeWatchers();
        _lastStopUtc = DateTimeOffset.UtcNow; // only a real stop advances the downtime marker
        WriteStateFile();
    }

    /// <summary>Persists the last-stop timestamp AND the cumulative
    /// missed-event counters, so overflow/reconciliation accounting
    /// survives service restarts (Phase 4). Called by sweeps to persist
    /// counters — the last-stop timestamp is written as loaded, never
    /// advanced, except by Stop().</summary>
    private void WriteStateFile()
    {
        try
        {
            var marker = new MonitorStateFile
            {
                LastStopUtc = _lastStopUtc,
                DroppedEvents = DroppedCount,
                OverflowEvents = OverflowCount,
                ReconciledEvents = ReconciledCount
            };
            string tmp = MonitorStatePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(marker, JsonOptions.Default));
            File.Move(tmp, MonitorStatePath, true);
        }
        catch (Exception) { /* the marker is best-effort; start-reconciliation simply finds nothing */ }
    }

    private MonitorStateFile? ReadStateFile()
    {
        try
        {
            if (!File.Exists(MonitorStatePath)) return null;
            return JsonSerializer.Deserialize<MonitorStateFile>(File.ReadAllText(MonitorStatePath), JsonOptions.Default);
        }
        catch (Exception) { return null; }
    }

    private void LoadCounters()
    {
        var marker = ReadStateFile();
        if (marker == null) return;
        Interlocked.Exchange(ref _dropped, marker.DroppedEvents);
        Interlocked.Exchange(ref _overflow, marker.OverflowEvents);
        Interlocked.Exchange(ref _reconciled, marker.ReconciledEvents);
        _lastStopUtc = marker.LastStopUtc;
    }

    private DateTimeOffset? ReadLastStopMarker()
    {
        var marker = ReadStateFile();
        return marker != null && marker.LastStopUtc != default ? marker.LastStopUtc : null;
    }

    // ---- Reconciliation (P1-020) ---------------------------------------------

    private void BuildIndex()
    {
        lock (_indexLock)
        {
            _index.Clear();
            foreach (string folder in WatchedFolders)
                IndexTree(folder, int.MaxValue);
        }
    }

    private void IndexTree(string root, int cap)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        int added = 0;
        while (stack.Count > 0 && added < cap)
        {
            string dir = stack.Pop();
            try
            {
                foreach (string f in Directory.EnumerateFiles(dir))
                {
                    try
                    {
                        var info = new FileInfo(f);
                        _index[f] = (info.Length, info.LastWriteTimeUtc);
                        added++;
                    }
                    catch (Exception) { }
                }
                foreach (string d in Directory.EnumerateDirectories(dir)) stack.Push(d);
            }
            catch (Exception) { }
        }
    }

    /// <summary>Start-of-service reconciliation: files whose mtime is newer
    /// than the recorded last stop are processed (bounded, P1-020).</summary>
    private void ReconcileSinceLastStop()
    {
        DateTimeOffset? lastStop = ReadLastStopMarker();
        if (lastStop == null) return;
        DateTime cutoffUtc = lastStop.Value.UtcDateTime;
        var candidates = new List<string>();
        foreach (string folder in WatchedFolders)
        {
            var stack = new Stack<string>();
            stack.Push(folder);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                try
                {
                    foreach (string f in Directory.EnumerateFiles(dir))
                    {
                        try { if (new FileInfo(f).LastWriteTimeUtc > cutoffUtc) candidates.Add(f); }
                        catch (Exception) { }
                    }
                    foreach (string d in Directory.EnumerateDirectories(dir)) stack.Push(d);
                }
                catch (Exception) { }
            }
        }
        EnqueueSweep(candidates, "service-start (changes since last stop " + lastStop.Value.ToString("o") + ")");
    }

    /// <summary>
    /// Bounded sweep: files new/changed relative to the in-memory index are
    /// enqueued for processing — at most SweepFileCap per sweep, with the
    /// count and any overflow logged (P1-020).
    /// </summary>
    private void RunReconciliationSweep(string reason)
    {
        var changed = new List<string>();
        foreach (string folder in WatchedFolders)
        {
            var stack = new Stack<string>();
            stack.Push(folder);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                try
                {
                    foreach (string f in Directory.EnumerateFiles(dir))
                    {
                        try
                        {
                            var info = new FileInfo(f);
                            lock (_indexLock)
                            {
                                if (!_index.TryGetValue(f, out var seen) ||
                                    seen.Length != info.Length || seen.LastWriteUtc != info.LastWriteTimeUtc)
                                    changed.Add(f);
                            }
                        }
                        catch (Exception) { }
                    }
                    foreach (string d in Directory.EnumerateDirectories(dir)) stack.Push(d);
                }
                catch (Exception) { }
            }
        }
        EnqueueSweep(changed, reason);
    }

    private void EnqueueSweep(List<string> candidates, string reason)
    {
        _lastSweepUtc = DateTimeOffset.UtcNow;
        int overflow = Math.Max(0, candidates.Count - SweepFileCap);
        int take = Math.Min(candidates.Count, SweepFileCap);
        for (int i = 0; i < take; i++)
            Enqueue("changed", candidates[i], null, recoveredLate: true);
        _log.Append("monitor", "Reconciliation sweep (" + reason + "): " + candidates.Count +
            " new/changed file(s) found, " + take + " queued for processing as RECOVERED LATE" +
            (overflow > 0 ? ", " + overflow + " beyond the " + SweepFileCap + "-file sweep cap (will be picked up by the next sweep)" : "") + ".");
        WriteStateFile();
    }

    // ---- Event pipeline --------------------------------------------------------

    private void Enqueue(string kind, string path, string? oldPath = null, bool recoveredLate = false)
    {
        lock (_queueLock)
        {
            if (_queue.Count >= QueueCapacity)
            {
                _queue.Dequeue(); // drop-oldest, counted — never unbounded growth
                Interlocked.Increment(ref _dropped);
            }
            _queue.Enqueue(new MonitorEvent { Kind = kind, Path = path, OldPath = oldPath, RecoveredLate = recoveredLate, At = DateTime.UtcNow });
            Monitor.Pulse(_queueLock);
        }
    }

    private void WorkLoop()
    {
        while (_running)
        {
            MonitorEvent ev;
            lock (_queueLock)
            {
                while (_running && _queue.Count == 0)
                    Monitor.Wait(_queueLock, 500);
                if (!_running) return;
                ev = _queue.Dequeue();
            }
            try { Process(ev); }
            catch (Exception ex) { _log.Append("monitor", "Monitor event handling failed: " + ex.Message, ev.Path); }
        }
    }

    private void Process(MonitorEvent ev)
    {
        // Debounce/dedup: the same path firing repeatedly inside 500 ms is one event.
        DateTime now = DateTime.UtcNow;
        if (_lastSeenByPath.TryGetValue(ev.Path, out var last) && (now - last).TotalMilliseconds < DebounceMs)
            return;
        _lastSeenByPath[ev.Path] = now;
        if (_lastSeenByPath.Count > 4096) _lastSeenByPath.Clear();

        var settings = _state.GetSettings();
        if (ScanManager.IsExcluded(ev.Path, settings.Exclusions)) return;

        if (ev.RecoveredLate)
        {
            Interlocked.Increment(ref _reconciled);
            _log.Append("monitor", "File " + ev.Kind + " (RECOVERED LATE by reconciliation — live watching missed it; processed after the fact).", ev.Path);
        }
        else
        {
            _log.Append("monitor", "File " + ev.Kind + " (user-mode observation).", ev.Path);
        }

        // Phase 4 §2: feed the multi-signal ransomware guard. Entropy is
        // sampled (head of file only, bounded) for created/changed files;
        // the guard — never a single signal — decides what it means.
        if (Guard != null && settings.RansomwareGuardEnabled)
        {
            try
            {
                switch (ev.Kind)
                {
                    case "created":
                        Guard.ObserveCreate(ev.Path);
                        Guard.ObserveWrite(ev.Path, SampleEntropy(ev.Path));
                        break;
                    case "changed":
                        Guard.ObserveWrite(ev.Path, SampleEntropy(ev.Path));
                        break;
                    case "renamed":
                        Guard.ObserveRename(ev.OldPath, ev.Path);
                        break;
                    case "deleted":
                        Guard.ObserveDelete(ev.Path);
                        break;
                }
            }
            catch (Exception ex) { _log.Append("monitor", "Ransomware guard feed failed: " + ex.Message, ev.Path); }
        }

        // Keep the reconciliation index current for processed files.
        try
        {
            if (ev.Kind == "deleted")
            {
                lock (_indexLock) { _index.Remove(ev.Path); }
            }
            else if (File.Exists(ev.Path))
            {
                var info = new FileInfo(ev.Path);
                lock (_indexLock) { _index[ev.Path] = (info.Length, info.LastWriteTimeUtc); }
            }
        }
        catch (Exception) { }

        // If the engine is installed, new/changed files are scanned on sight;
        // a malicious verdict is quarantined. With no engine, observation only —
        // the event above is the honest extent of what user-mode monitoring did.
        if ((ev.Kind == "created" || ev.Kind == "changed" || ev.Kind == "renamed") &&
            _engine.Available && File.Exists(ev.Path))
        {
            try
            {
                // Lightweight probe only (P1-020): length + a share-mode
                // try-open. The file's content is NOT read into memory here —
                // the engine reads it itself during the scan.
                long length = QuarantineStore.ProbeFileLength(ev.Path);
                if (length <= 0) return;
                var verdict = _engine.ScanFile(ev.Path);
                if (verdict.Verdict == "malicious")
                {
                    var item = _quarantine.Add(ev.Path, "Real-time (user-mode) detection: " + verdict.Name);
                    _log.Append("detection", "Detected and quarantined (id " + item.Id + "): " +
                        (verdict.Name.Length > 0 ? verdict.Name : "malicious file"), ev.Path);
                }
                else if (verdict.Verdict == "pua")
                {
                    // Phase 2 §5: a potentially unwanted program is
                    // REPORTED, not silently removed — whether to keep or
                    // remove PUA is the owner's decision, so the watcher
                    // records the detection and leaves the file in place.
                    _log.Append("detection", "Potentially unwanted software detected (not quarantined — owner decision): " +
                        (verdict.Name.Length > 0 ? verdict.Name : "potentially unwanted software"), ev.Path);
                }
            }
            catch (Exception ex)
            {
                _log.Append("monitor", "On-sight scan failed: " + ex.Message, ev.Path);
            }
        }
    }

    /// <summary>Entropy sample for the guard's high-entropy signal: head of
    /// file only, skipped for very large files (the write still counts —
    /// only the entropy signal is forgone, and that is by design).</summary>
    private static double? SampleEntropy(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            long length = new FileInfo(path).Length;
            if (length <= 0 || length > 64L * 1024 * 1024) return null;
            return EntropySampler.SampleFileEntropy(path);
        }
        catch (Exception) { return null; }
    }

    public void Dispose() { Stop(); }
}

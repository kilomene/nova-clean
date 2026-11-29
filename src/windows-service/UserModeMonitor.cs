using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// USER-MODE real-time monitoring. This is FileSystemWatcher-based observation
/// of REAL user profiles' Desktop, Documents, Downloads, Startup and Temp
/// folders (enumerated from the registry ProfileList — P1-003 — never the
/// LocalSystem service profile) from an ordinary user-mode process. It is
/// NOT a kernel minifilter, NOT a driver, and it cannot intercept or block
/// file operations before they happen — UI strings, docs and health
/// responses must always label it "user-mode".
///
/// Pipeline: watcher callbacks push raw events into a bounded queue (512,
/// drop-oldest with a counter) so a burst can never grow memory without limit;
/// a worker thread debounces/dedups by path over 500 ms, retries reads on
/// locked files, appends surviving events to the JSONL event log, and applies
/// the user-mode ransomware behavioural heuristic (rename/write bursts).
///
/// Robustness (P1-020): a watcher Error (e.g. internal-buffer overflow)
/// recreates the watchers AND runs a bounded reconciliation sweep against
/// the in-memory last-seen index, so events lost in the overflow are still
/// scanned. On start, changes made while the service was stopped are
/// reconciled against the last-stop marker the monitor writes on Stop
/// (&lt;dataDir&gt;\monitor-state.json — only the timestamp is persisted).
/// </summary>
public sealed class UserModeMonitor : IDisposable
{
    private const int QueueCapacity = 512;
    private const int DebounceMs = 500;
    private const int RenameBurstThreshold = 20;      // renames within the window...
    private const int RenameBurstWindowSeconds = 10;  // ...counts as a burst
    private const int SweepFileCap = 500;             // reconciliation sweep bound (P1-020)

    private readonly EventLog _log;
    private readonly StateStore _state;
    private readonly EngineBridge _engine;
    private readonly QuarantineStore _quarantine;
    private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
    private readonly Queue<MonitorEvent> _queue = new Queue<MonitorEvent>();
    private readonly object _queueLock = new object();
    private readonly Dictionary<string, DateTime> _lastSeenByPath = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
    private readonly List<DateTime> _renameTimes = new List<DateTime>();
    private Thread? _worker;
    private volatile bool _running;
    private long _dropped;
    private bool _burstAlreadyReported;

    // Reconciliation index: path -> (length, lastWriteUtc), built at start
    // and maintained as events are processed (P1-020).
    private readonly Dictionary<string, (long Length, DateTime LastWriteUtc)> _index =
        new Dictionary<string, (long, DateTime)>(StringComparer.OrdinalIgnoreCase);
    private readonly object _indexLock = new object();

    private sealed class MonitorEvent
    {
        public string Kind = ""; // created | changed | renamed | deleted
        public string Path = "";
        public DateTime At = DateTime.UtcNow;
    }

    private sealed class MonitorStateFile
    {
        public DateTimeOffset LastStopUtc { get; set; }
    }

    public UserModeMonitor(EventLog log, StateStore state, EngineBridge engine, QuarantineStore quarantine)
    {
        _log = log;
        _state = state;
        _engine = engine;
        _quarantine = quarantine;
    }

    public bool Running => _running;
    public long DroppedCount => Interlocked.Read(ref _dropped);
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

    private string MonitorStatePath => Path.Combine(_quarantine.DataDir, "monitor-state.json");

    public void Start()
    {
        if (_running) return;
        WatchedProfiles = UserProfiles.Enumerate();
        WatchedFolders = WatchedProfiles.SelectMany(p => p.Folders)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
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
            _log.Append("monitor", "User-mode monitoring started (FileSystemWatcher; not kernel interception). Watched: " +
                string.Join("; ", WatchedFolders));
        }
        // Build the reconciliation index, then reconcile anything that
        // changed while the service was stopped (P1-020).
        BuildIndex();
        ReconcileSinceLastStop();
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
            w.Renamed += delegate (object s, RenamedEventArgs e) { Enqueue("renamed", e.FullPath); };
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
        _log.Append("monitor", "User-mode monitor watcher error: " + e.GetException().Message +
            " — recreating watchers and running a reconciliation sweep.");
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
        DisposeWatchers();
        WriteLastStopMarker();
    }

    private void WriteLastStopMarker()
    {
        try
        {
            var marker = new MonitorStateFile { LastStopUtc = DateTimeOffset.UtcNow };
            string tmp = MonitorStatePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(marker, JsonOptions.Default));
            File.Move(tmp, MonitorStatePath, true);
        }
        catch (Exception) { /* the marker is best-effort; start-reconciliation simply finds nothing */ }
    }

    private DateTimeOffset? ReadLastStopMarker()
    {
        try
        {
            if (!File.Exists(MonitorStatePath)) return null;
            var marker = JsonSerializer.Deserialize<MonitorStateFile>(File.ReadAllText(MonitorStatePath), JsonOptions.Default);
            return marker?.LastStopUtc;
        }
        catch (Exception) { return null; }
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
        int overflow = Math.Max(0, candidates.Count - SweepFileCap);
        int take = Math.Min(candidates.Count, SweepFileCap);
        for (int i = 0; i < take; i++)
            Enqueue("changed", candidates[i]);
        _log.Append("monitor", "Reconciliation sweep (" + reason + "): " + candidates.Count +
            " new/changed file(s) found, " + take + " queued for processing" +
            (overflow > 0 ? ", " + overflow + " beyond the " + SweepFileCap + "-file sweep cap (will be picked up by the next sweep)" : "") + ".");
    }

    // ---- Event pipeline --------------------------------------------------------

    private void Enqueue(string kind, string path)
    {
        lock (_queueLock)
        {
            if (_queue.Count >= QueueCapacity)
            {
                _queue.Dequeue(); // drop-oldest, counted — never unbounded growth
                Interlocked.Increment(ref _dropped);
            }
            _queue.Enqueue(new MonitorEvent { Kind = kind, Path = path, At = DateTime.UtcNow });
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

        _log.Append("monitor", "File " + ev.Kind + " (user-mode observation).", ev.Path);

        if (ev.Kind == "renamed")
            CheckRenameBurst(now);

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

    private void CheckRenameBurst(DateTime now)
    {
        // User-mode behavioural ransomware heuristic: a burst of renames in the
        // watched folders is REPORTED. A user-mode guard cannot block the writes;
        // claiming otherwise would be false, so the event says exactly that.
        _renameTimes.Add(now);
        _renameTimes.RemoveAll(t => (now - t).TotalSeconds > RenameBurstWindowSeconds);
        if (_renameTimes.Count >= RenameBurstThreshold && !_burstAlreadyReported)
        {
            _burstAlreadyReported = true;
            _log.Append("guard", "Ransomware guard (user-mode behavioural): rename burst detected — " +
                _renameTimes.Count + " renames in " + RenameBurstWindowSeconds +
                "s. This user-mode guard can report but cannot block writes; no kernel driver is installed.");
        }
        if (_renameTimes.Count < RenameBurstThreshold / 2)
            _burstAlreadyReported = false;
    }

    public void Dispose() { Stop(); }
}

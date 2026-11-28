namespace NovaClean.Service;

/// <summary>
/// USER-MODE real-time monitoring. This is FileSystemWatcher-based observation
/// of the user's Desktop, Documents and Downloads folders from an ordinary
/// user-mode process. It is NOT a kernel minifilter, NOT a driver, and it
/// cannot intercept or block file operations before they happen — UI strings,
/// docs and health responses must always label it "user-mode".
///
/// Pipeline: watcher callbacks push raw events into a bounded queue (512,
/// drop-oldest with a counter) so a burst can never grow memory without limit;
/// a worker thread debounces/dedups by path over 500 ms, retries reads on
/// locked files, appends surviving events to the JSONL event log, and applies
/// the user-mode ransomware behavioural heuristic (rename/write bursts).
/// </summary>
public sealed class UserModeMonitor : IDisposable
{
    private const int QueueCapacity = 512;
    private const int DebounceMs = 500;
    private const int RenameBurstThreshold = 20;      // renames within the window...
    private const int RenameBurstWindowSeconds = 10;  // ...counts as a burst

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

    private sealed class MonitorEvent
    {
        public string Kind = ""; // created | changed | renamed | deleted
        public string Path = "";
        public DateTime At = DateTime.UtcNow;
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

    public static string[] DefaultFolders()
    {
        string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        return new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            downloads
        }.Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p)).Distinct().ToArray();
    }

    public void Start()
    {
        if (_running) return;
        WatchedFolders = DefaultFolders();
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
            w.Error += delegate (object s, ErrorEventArgs e)
            {
                _log.Append("monitor", "User-mode monitor watcher error: " + e.GetException().Message);
            };
            w.EnableRaisingEvents = true;
            _watchers.Add(w);
        }
        _running = true;
        _worker = new Thread(WorkLoop) { IsBackground = true, Name = "NovaCleanUserModeMonitor" };
        _worker.Start();
        _log.Append("monitor", "User-mode monitoring started (FileSystemWatcher; not kernel interception). Watched: " +
            string.Join("; ", WatchedFolders));
    }

    public void Stop()
    {
        _running = false;
        foreach (var w in _watchers) { w.EnableRaisingEvents = false; w.Dispose(); }
        _watchers.Clear();
    }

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

        // If the engine is installed, new/changed files are scanned on sight;
        // a malicious verdict is quarantined. With no engine, observation only —
        // the event above is the honest extent of what user-mode monitoring did.
        if ((ev.Kind == "created" || ev.Kind == "changed" || ev.Kind == "renamed") &&
            _engine.Available && File.Exists(ev.Path))
        {
            try
            {
                // Retry-on-lock: writers may still hold the file.
                byte[] probe = QuarantineStore.ReadWithRetry(ev.Path);
                if (probe.LongLength == 0) return;
                var verdict = _engine.ScanFile(ev.Path);
                if (verdict.Verdict == "malicious")
                {
                    var item = _quarantine.Add(ev.Path, "Real-time (user-mode) detection: " + verdict.Name);
                    _log.Append("detection", "Detected and quarantined (id " + item.Id + "): " +
                        (verdict.Name.Length > 0 ? verdict.Name : "malicious file"), ev.Path);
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

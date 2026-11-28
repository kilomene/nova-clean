using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Owns scan lifecycle: at most one scan at a time, cooperative cancellation,
/// progress state for scan.status polls, and the scheduled-scan timer.
/// When the engine binary is absent a scan ends in the honest
/// "engine-unavailable" state with zero files scanned — never a fake result.
/// </summary>
public sealed class ScanManager
{
    private readonly EngineBridge _engine;
    private readonly EventLog _log;
    private readonly QuarantineStore _quarantine;
    private readonly StateStore _state;
    private readonly object _lock = new object();
    private ScanStatusResult _status = new ScanStatusResult { State = "idle", Message = "No scan has run yet." };
    private CancellationTokenSource? _scanCts;
    private Timer? _scheduleTimer;

    public ScanManager(EngineBridge engine, EventLog log, QuarantineStore quarantine, StateStore state)
    {
        _engine = engine;
        _log = log;
        _quarantine = quarantine;
        _state = state;
    }

    public ScanStatusResult Status
    {
        get { lock (_lock) { return Clone(_status); } }
    }

    public bool IsRunning
    {
        get { lock (_lock) { return _status.State == "running"; } }
    }

    /// <summary>Starts a scan. Throws InvalidOperationException when one is already running or the request is invalid.</summary>
    public ScanStatusResult Start(string mode, string[]? paths)
    {
        string[] roots = ResolveRoots(mode, paths);
        lock (_lock)
        {
            if (_status.State == "running")
                throw new InvalidOperationException("A scan is already running.");
            _scanCts = new CancellationTokenSource();
            _status = new ScanStatusResult
            {
                State = "running",
                Mode = mode,
                StartedAtUtc = DateTimeOffset.UtcNow,
                Message = _engine.Available ? "Scan running." : "Engine unavailable."
            };
        }
        _log.Append("scan", "Scan started (" + mode + ").");
        var cts = _scanCts!;
        Task.Run(delegate { RunScan(mode, roots, cts.Token); });
        return Status;
    }

    public ScanStatusResult Cancel()
    {
        lock (_lock) { _scanCts?.Cancel(); }
        return Status;
    }

    private static string[] ResolveRoots(string mode, string[]? paths)
    {
        switch (mode)
        {
            case "quick":
                return new[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                    Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) + Path.DirectorySeparatorChar + "Downloads"
                }.Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p)).ToArray();
            case "full":
                return DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed)
                    .Select(d => d.RootDirectory.FullName).ToArray();
            case "custom":
                if (paths == null || paths.Length == 0)
                    throw new ArgumentException("A custom scan requires at least one path.");
                if (paths.Length > Protocol.MaxCustomPaths)
                    throw new ArgumentException("Too many custom paths (max " + Protocol.MaxCustomPaths + ").");
                foreach (string p in paths)
                    if (!Directory.Exists(p) && !File.Exists(p))
                        throw new ArgumentException("Scan path does not exist: " + p);
                return paths;
            default:
                throw new ArgumentException("Unknown scan mode: " + mode);
        }
    }

    private void RunScan(string mode, string[] roots, CancellationToken ct)
    {
        var detections = new List<DetectionDto>();
        long scanned = 0;
        try
        {
            if (!_engine.Available)
            {
                // Honest terminal state: nothing was scanned, nothing was found,
                // because there is no engine to scan with.
                SetStatus(delegate (ScanStatusResult s)
                {
                    s.State = "engine-unavailable";
                    s.FinishedAtUtc = DateTimeOffset.UtcNow;
                    s.Message = "The detection engine binary is not installed, so no files were scanned.";
                });
                _log.Append("scan", "Scan aborted: engine binary not installed.");
                return;
            }

            var files = new List<string>();
            foreach (string root in roots)
            {
                if (ct.IsCancellationRequested) break;
                if (File.Exists(root)) { files.Add(root); continue; }
                CollectFiles(root, files, ct);
            }
            SetStatus(delegate (ScanStatusResult s) { s.FilesTotal = files.Count; });

            var exclusions = _state.GetSettings().Exclusions;
            foreach (string file in files)
            {
                if (ct.IsCancellationRequested) break;
                if (IsExcluded(file, exclusions)) { scanned++; continue; }
                SetStatus(delegate (ScanStatusResult s) { s.CurrentPath = file; });
                try
                {
                    var verdict = _engine.ScanFile(file);
                    if (verdict.Verdict == "malicious" || verdict.Verdict == "suspicious")
                    {
                        var d = new DetectionDto
                        {
                            Name = verdict.Name.Length > 0 ? verdict.Name : "Unnamed detection",
                            Path = file,
                            Severity = verdict.Severity.Length > 0 ? verdict.Severity : "high",
                            Detail = verdict.Detail,
                            DetectedAtUtc = DateTimeOffset.UtcNow
                        };
                        detections.Add(d);
                        _log.Append("detection", d.Name + " detected.", file);
                    }
                }
                catch (Exception ex)
                {
                    _log.Append("scan", "Engine error on file: " + ex.Message, file);
                }
                scanned++;
                long done = scanned;
                SetStatus(delegate (ScanStatusResult s) { s.FilesScanned = done; });
            }

            bool cancelled = ct.IsCancellationRequested;
            SetStatus(delegate (ScanStatusResult s)
            {
                s.State = cancelled ? "cancelled" : "completed";
                s.FinishedAtUtc = DateTimeOffset.UtcNow;
                s.CurrentPath = "";
                s.Detections = detections.ToArray();
                s.Message = cancelled ? "Scan cancelled by request." :
                    "Scan completed. " + detections.Count + " detection(s).";
            });
            _log.Append("scan", "Scan " + (cancelled ? "cancelled" : "completed") + " (" + mode + "): " +
                scanned + " file(s), " + detections.Count + " detection(s).");
        }
        catch (Exception ex)
        {
            SetStatus(delegate (ScanStatusResult s)
            {
                s.State = "failed";
                s.FinishedAtUtc = DateTimeOffset.UtcNow;
                s.Message = "Scan failed: " + ex.Message;
            });
            _log.Append("scan", "Scan failed: " + ex.Message);
        }
    }

    private static void CollectFiles(string root, List<string> files, CancellationToken ct)
    {
        // Bounded iterative walk: unreadable directories are skipped, never fatal.
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            if (ct.IsCancellationRequested) return;
            string dir = stack.Pop();
            try
            {
                foreach (string f in Directory.EnumerateFiles(dir)) files.Add(f);
                foreach (string d in Directory.EnumerateDirectories(dir)) stack.Push(d);
            }
            catch (Exception) { /* access denied etc. — skip this subtree */ }
            if (files.Count > 500000) return; // hard bound for one scan
        }
    }

    internal static bool IsExcluded(string path, string[] exclusions)
    {
        foreach (string ex in exclusions)
        {
            if (string.IsNullOrWhiteSpace(ex)) continue;
            string full = Path.GetFullPath(ex);
            if (path.StartsWith(full, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private void SetStatus(Action<ScanStatusResult> update)
    {
        lock (_lock) { update(_status); }
    }

    private static ScanStatusResult Clone(ScanStatusResult s) => new ScanStatusResult
    {
        State = s.State, Mode = s.Mode, FilesScanned = s.FilesScanned, FilesTotal = s.FilesTotal,
        CurrentPath = s.CurrentPath, StartedAtUtc = s.StartedAtUtc, FinishedAtUtc = s.FinishedAtUtc,
        Message = s.Message, Detections = s.Detections
    };

    // ---- Scheduled scan: checked once a minute; fires a quick scan at the
    // configured local time when enabled. If the engine is unavailable the scan
    // machinery records that honestly in the event log (state engine-unavailable).
    public void StartScheduler()
    {
        _scheduleTimer = new Timer(delegate { CheckSchedule(); }, null, TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(1));
    }

    private void CheckSchedule()
    {
        try
        {
            var settings = _state.GetSettings();
            if (!settings.ScheduledScanEnabled) return;
            if (!TimeSpan.TryParse(settings.ScheduledScanTime, out var at)) return;
            var now = DateTimeOffset.Now;
            var today = new DateTimeOffset(now.Date, now.Offset);
            if (_state.LastScheduledScanDate?.Date == today.Date) return;
            if (now.TimeOfDay < at || now.TimeOfDay > at.Add(TimeSpan.FromMinutes(2))) return;
            if (IsRunning) return;
            _state.LastScheduledScanDate = today;
            _log.Append("scan", "Scheduled quick scan triggered at " + settings.ScheduledScanTime + ".");
            Start("quick", null);
        }
        catch (Exception ex)
        {
            _log.Append("scan", "Scheduled scan check failed: " + ex.Message);
        }
    }

    public void DisposeScheduler() { _scheduleTimer?.Dispose(); }
}

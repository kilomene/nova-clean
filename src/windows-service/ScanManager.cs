using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Owns scan lifecycle: at most one scan at a time, cooperative cancellation,
/// progress state for scan.status polls, and the scheduled-scan timer.
/// When the engine binary is absent a scan ends in the honest
/// "engine-unavailable" state with zero files scanned — never a fake result.
///
/// Scan honesty (P1-010): coverage is accounted, never overstated. Files the
/// engine errored/timed out on, directories that could not be walked, files
/// excluded by the owner, and files only partially scanned are each counted
/// separately and are NEVER counted in FilesScanned. The terminal state is
/// "completed" ONLY when every counter of incomplete coverage is zero —
/// detections alone do NOT downgrade it (a fully-covered scan that found
/// threats completed). Otherwise the terminal state is
/// "completed-with-errors" and the completion message carries the counts.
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

    /// <summary>
    /// Test seam (P1-009): allows a test to substitute a fake EngineBridge
    /// (EngineBridge.ScanFile is virtual). Production code uses the primary
    /// constructor with a real bridge.
    /// </summary>
    internal ScanManager(EventLog log, QuarantineStore quarantine, StateStore state, EngineBridge? engine = null)
        : this(engine ?? new EngineBridge(Path.GetTempPath()), log, quarantine, state)
    {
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
                // Real user profiles' high-risk folders (P1-003) — NOT the
                // service process's own (LocalSystem) special folders.
                return UserProfiles.QuickScanRoots();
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
        long filesErrored = 0;
        long filesExcluded = 0;
        long filesPartiallyScanned = 0;
        int directoriesInaccessible = 0;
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
                directoriesInaccessible += CollectFiles(root, files, ct);
            }
            int inaccessibleSnapshot = directoriesInaccessible;
            SetStatus(delegate (ScanStatusResult s)
            {
                s.FilesTotal = files.Count;
                s.DirectoriesInaccessible = inaccessibleSnapshot;
            });

            var exclusions = _state.GetSettings().Exclusions;
            foreach (string file in files)
            {
                if (ct.IsCancellationRequested) break;
                if (IsExcluded(file, exclusions))
                {
                    // Excluded files are NOT scanned and must not be counted
                    // as scanned (P1-010) — they have their own counter.
                    filesExcluded++;
                    long excludedSnapshot = filesExcluded;
                    SetStatus(delegate (ScanStatusResult s) { s.FilesExcluded = (int)excludedSnapshot; });
                    continue;
                }
                SetStatus(delegate (ScanStatusResult s) { s.CurrentPath = file; });
                try
                {
                    // The scan cancellation token is threaded into the bridge
                    // so cancelling kills the in-flight engine process (P1-009).
                    var verdict = _engine.ScanFile(file, ct);
                    if (verdict.Verdict == "timeout" || verdict.Verdict == "error")
                    {
                        filesErrored++;
                        _log.Append("scan", "Engine " + verdict.Verdict + " on file: " + verdict.Detail, file);
                    }
                    else if (verdict.Verdict == "cancelled")
                    {
                        // Cancellation landed mid-file: the file was not
                        // scanned and is not counted anywhere; the terminal
                        // state will be "cancelled".
                        _log.Append("scan", "Engine call cancelled on file.", file);
                        break;
                    }
                    else if (verdict.Verdict == "partial")
                    {
                        // Partially scanned is never counted as clean
                        // (P1-010/P1-022): its own counter, and the file is
                        // not added to FilesScanned.
                        filesPartiallyScanned++;
                    }
                    else if (verdict.Verdict == "malicious" || verdict.Verdict == "suspicious" || verdict.Verdict == "pua")
                    {
                        // Phase 2 §5: confirmed malware, potentially
                        // unwanted and suspicious/heuristic results are
                        // detections and stay classified separately — a
                        // PUA is never reported as malware.
                        var d = new DetectionDto
                        {
                            Name = verdict.Name.Length > 0 ? verdict.Name : "Unnamed detection",
                            Path = file,
                            Severity = verdict.Severity.Length > 0 ? verdict.Severity : "high",
                            Detail = verdict.Detail,
                            DetectedAtUtc = DateTimeOffset.UtcNow,
                            // Hash the detected file at detection time
                            // (streaming — never a whole-file load).
                            Sha256 = TryHashFile(file),
                            // Phase 2 confidence (0..1) when the engine
                            // reports it; the legacy heuristic score is the
                            // fallback for older engines.
                            Confidence = verdict.Confidence ?? verdict.Score,
                            Classification = verdict.Classification.Length > 0 ? verdict.Classification
                                : verdict.Verdict == "malicious" ? "malware"
                                : verdict.Verdict == "pua" ? "pua"
                                : "suspicious"
                        };
                        detections.Add(d);
                        _log.Append("detection", d.Name + " detected.", file);
                        scanned++;
                    }
                    else
                    {
                        // clean (and any other definitive verdict)
                        scanned++;
                    }
                }
                catch (Exception ex)
                {
                    filesErrored++;
                    _log.Append("scan", "Engine error on file: " + ex.Message, file);
                }
                long done = scanned;
                long erroredSnapshot = filesErrored;
                long partialSnapshot = filesPartiallyScanned;
                SetStatus(delegate (ScanStatusResult s)
                {
                    s.FilesScanned = done;
                    s.FilesErrored = (int)erroredSnapshot;
                    s.FilesPartiallyScanned = (int)partialSnapshot;
                });
            }

            bool cancelled = ct.IsCancellationRequested;
            // Terminal-state rule (P1-010 + smoke-gate constraint): plain
            // "completed" ONLY when coverage was complete — no errored
            // files, no inaccessible directories, no partial files.
            // DETECTIONS DO NOT downgrade the state: a fully-covered scan
            // that found threats still completed.
            bool fullCoverage = filesErrored == 0 && directoriesInaccessible == 0 && filesPartiallyScanned == 0;
            string terminalState = cancelled ? "cancelled" : (fullCoverage ? "completed" : "completed-with-errors");
            string counts = scanned + " scanned, " + detections.Count + " detection(s), " +
                filesErrored + " errored, " + directoriesInaccessible + " inaccessible director(ies), " +
                filesExcluded + " excluded, " + filesPartiallyScanned + " partially scanned";
            SetStatus(delegate (ScanStatusResult s)
            {
                s.State = terminalState;
                s.FinishedAtUtc = DateTimeOffset.UtcNow;
                s.CurrentPath = "";
                s.Detections = detections.ToArray();
                s.FilesScanned = scanned;
                s.FilesErrored = (int)filesErrored;
                s.DirectoriesInaccessible = directoriesInaccessible;
                s.FilesExcluded = (int)filesExcluded;
                s.FilesPartiallyScanned = (int)filesPartiallyScanned;
                s.Message = cancelled ? "Scan cancelled by request. " + counts + "." :
                    (fullCoverage
                        ? "Scan completed. " + detections.Count + " detection(s). " + counts + "."
                        : "Scan completed with errors. " + counts + ".");
            });
            _log.Append("scan", "Scan " + terminalState + " (" + mode + "): " + counts + ".");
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

    private static string? TryHashFile(string file)
    {
        try { return QuarantineStore.HashFileStreaming(file); }
        catch (Exception) { return null; }
    }

    /// <summary>
    /// Bounded iterative walk. Returns the number of directories that could
    /// not be walked: UnauthorizedAccessException is counted and logged as
    /// an inaccessible directory; any other exception is counted as an
    /// inaccessible-with-error directory and logged — never silently
    /// swallowed (P1-010).
    /// </summary>
    private int CollectFiles(string root, List<string> files, CancellationToken ct)
    {
        int inaccessible = 0;
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            if (ct.IsCancellationRequested) return inaccessible;
            string dir = stack.Pop();
            try
            {
                foreach (string f in Directory.EnumerateFiles(dir)) files.Add(f);
                foreach (string d in Directory.EnumerateDirectories(dir)) stack.Push(d);
            }
            catch (UnauthorizedAccessException)
            {
                inaccessible++;
                _log.Append("scan", "Directory inaccessible (access denied); subtree skipped.", dir);
            }
            catch (Exception ex)
            {
                inaccessible++;
                _log.Append("scan", "Directory inaccessible (" + ex.GetType().Name + ": " + ex.Message + "); subtree skipped.", dir);
            }
            if (files.Count > 500000) return inaccessible; // hard bound for one scan
        }
        return inaccessible;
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
        Message = s.Message, Detections = s.Detections,
        FilesErrored = s.FilesErrored, DirectoriesInaccessible = s.DirectoriesInaccessible,
        FilesExcluded = s.FilesExcluded, FilesPartiallyScanned = s.FilesPartiallyScanned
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
